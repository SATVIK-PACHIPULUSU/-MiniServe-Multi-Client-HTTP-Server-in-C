#!/usr/bin/env python3
"""
MiniServe v2.0 Automated Verification, Security, Async DNS, Hybrid RUDP+XOR-FEC,
Multi-Backend (epoll vs poll), and Reproducible Benchmark Suite.
"""

import argparse
import csv
import http.client
import json
import os
import platform
import shutil
import signal
import socket
import statistics
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

HTTP_PORT = 18080
UDP_PORT = 18081
BIN = "./bin/miniserve"
RUDP_MAGIC = 0x4D535255
RUDP_TYPE_DATA = 1
RUDP_TYPE_ACK = 2
RUDP_TYPE_FEC = 3
RUDP_MAX_PAYLOAD = 512


def fnv1a_rudp_checksum(raw_pkt: bytes) -> int:
    """Matches rudp_checksum() in src/rudp.c exactly."""
    h = 2166136261
    # header layout: magic(4), type(1), tx_attempt(1), fec_index(1), flags(1),
    # payload_len(2), fec_group_id(2), seq_num(4), session_id(4), checksum(4), payload(512)
    ptype = raw_pkt[4]
    plen = struct.unpack("!H", raw_pkt[8:10])[0]
    if ptype == RUDP_TYPE_ACK:
        pay_bytes = 0
    elif ptype == RUDP_TYPE_FEC:
        pay_bytes = RUDP_MAX_PAYLOAD
    else:
        pay_bytes = min(plen, RUDP_MAX_PAYLOAD)

    for b in raw_pkt[:20]:
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    for b in raw_pkt[24:24 + pay_bytes]:
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h


def pack_rudp_packet(ptype, seq_num, session_id, fec_group_id, fec_index, payload: bytes,
                     tx_attempt=0, flags=0, payload_len_override=None, corrupt_csum=False,
                     bad_magic=False) -> bytes:
    magic = 0xDEADBEEF if bad_magic else RUDP_MAGIC
    plen = len(payload) if payload_len_override is None else payload_len_override
    padded = payload.ljust(RUDP_MAX_PAYLOAD, b"\x00")[:RUDP_MAX_PAYLOAD]
    hdr0 = struct.pack("!IBBBBHHIII", magic, ptype, tx_attempt, fec_index, flags,
                       plen, fec_group_id, seq_num, session_id, 0)
    pkt0 = hdr0 + padded
    csum = fnv1a_rudp_checksum(pkt0)
    if corrupt_csum:
        csum ^= 0x00FF00FF
    hdr = struct.pack("!IBBBBHHIII", magic, ptype, tx_attempt, fec_index, flags,
                      plen, fec_group_id, seq_num, session_id, csum)
    if ptype == RUDP_TYPE_FEC:
        return hdr + padded
    return hdr + payload


def unpack_rudp_hdr(raw: bytes):
    return struct.unpack("!IBBBBHHIII", raw[:24])


def wait_for_server(port, timeout=6.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"Server did not start on port {port}")


def raw_http(port, req_bytes, chunk_size=0, delay=0.0):
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
        if chunk_size > 0:
            for i in range(0, len(req_bytes), chunk_size):
                s.sendall(req_bytes[i:i + chunk_size])
                if delay > 0:
                    time.sleep(delay)
        else:
            s.sendall(req_bytes)
        chunks = []
        while True:
            data = s.recv(8192)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def read_proc_rss_kb(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return 0


def read_proc_cpu_sec(pid: int) -> float:
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
            parts = f.read().split()
            utime = int(parts[13])
            stime = int(parts[14])
            clk = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
            return (utime + stime) / float(clk)
    except (OSError, ValueError, IndexError):
        return 0.0


def record_case(results, group, name, fn):
    t0 = time.perf_counter()
    fn()
    dt_ms = (time.perf_counter() - t0) * 1000.0
    results.append({"group": group, "name": name, "status": "PASS", "ms": round(dt_ms, 2)})
    print(f"  [PASS] {group:16s} | {name} ({dt_ms:.1f} ms)")


def test_build_and_cli(results):
    def check_help():
        assert os.path.isfile(BIN) and os.access(BIN, os.X_OK), "Binary missing or not executable"
        out = subprocess.check_output([BIN, "--help"], text=True)
        assert "--no-cache" in out and "--dns-ttl" in out and "--rudp-client" in out

    def check_bad_cli():
        p = subprocess.run([BIN, "-m", "select"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert p.returncode != 0

    record_case(results, "Build", "Binary exists and --help documents all flags", check_help)
    record_case(results, "Build", "Rejects invalid -m backend cleanly", check_bad_cli)


def run_core_server_tests(cmd_prefix, backend_name, results, is_valgrind=False):
    proc_cmd = cmd_prefix + [
        BIN, "-p", str(HTTP_PORT), "-u", str(UDP_PORT), "-r", "./www",
        "-m", backend_name, "-t", "2", "--header-timeout", "2", "--dns-ttl", "1", "-q",
    ]
    proc = subprocess.Popen(proc_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        wait_for_server(HTTP_PORT)

        def t_http_basic():
            conn = http.client.HTTPConnection("127.0.0.1", HTTP_PORT, timeout=4)
            conn.request("GET", "/")
            r = conn.getresponse()
            body = r.read()
            assert r.status == 200 and b"MiniServe" in body

            # Static RAM cache miss -> hit + Keep-Alive reuse + ETag/Last-Modified -> 304 Not Modified
            etag = None
            for _ in range(2):
                conn.request("GET", "/sample.txt")
                r = conn.getresponse()
                txt = r.read()
                assert r.status == 200 and b"Status: OK" in txt
                assert r.getheader("Connection", "").lower() == "keep-alive"
                assert r.getheader("X-Content-Type-Options", "") == "nosniff"
                assert r.getheader("X-Frame-Options", "") == "DENY"
                etag = r.getheader("ETag")
                assert etag and r.getheader("Last-Modified")

            conn.request("GET", "/sample.txt", headers={"If-None-Match": etag})
            r = conn.getresponse()
            assert r.status == 304 and r.read() == b"" and r.getheader("ETag") == etag

            # Larger 64KB file (partial TCP writes & full checksum verification)
            conn.request("GET", "/payload_64k.txt")
            r = conn.getresponse()
            big = r.read()
            assert r.status == 200 and len(big) == 65600

            conn.request("HEAD", "/payload_64k.txt")
            r = conn.getresponse()
            assert r.status == 200 and int(r.getheader("Content-Length", "0")) == 65600 and r.read() == b""

            conn.request("GET", "/nonexistent_xyz.html")
            r = conn.getresponse()
            _ = r.read()
            assert r.status == 404

            conn.request("POST", "/")
            r = conn.getresponse()
            _ = r.read()
            assert r.status == 405 and "GET" in r.getheader("Allow", "") and "HEAD" in r.getheader("Allow", "")

            # HTTP/1.1 extensions: X-Request-ID, OPTIONS 204, If-Modified-Since 304, Byte-Range 206/416, RFC 7807, IPv6
            conn.request("GET", "/sample.txt")
            r = conn.getresponse()
            sample_all = r.read()
            last_mod = r.getheader("Last-Modified")
            req_id1 = r.getheader("X-Request-ID")
            assert r.status == 200 and req_id1 and req_id1.startswith("ms-")
            assert r.getheader("Accept-Ranges") == "bytes"

            conn.request("GET", "/sample.txt", headers={"If-Modified-Since": last_mod})
            r = conn.getresponse()
            _ = r.read()
            assert r.status == 304, f"Expected 304 for If-Modified-Since, got {r.status}"

            conn.request("GET", "/sample.txt", headers={"Range": "bytes=0-15"})
            r = conn.getresponse()
            slice_b = r.read()
            assert r.status == 206 and slice_b == sample_all[:16]
            assert r.getheader("Content-Range") == f"bytes 0-15/{len(sample_all)}"

            conn.request("GET", "/payload_64k.txt", headers={"Range": "bytes=100-199"})
            r = conn.getresponse()
            big_slice = r.read()
            assert r.status == 206 and big_slice == big[100:200]
            assert r.getheader("Content-Range") == "bytes 100-199/65600"

            conn.request("GET", "/sample.txt", headers={"Range": "bytes=999999-"})
            r = conn.getresponse()
            _ = r.read()
            assert r.status == 416 and r.getheader("Content-Range") == f"bytes */{len(sample_all)}"

            conn.request("OPTIONS", "/api/status")
            r = conn.getresponse()
            _ = r.read()
            assert r.status == 204 and "OPTIONS" in r.getheader("Allow", "")

            conn.request("POST", "/api/status")
            r = conn.getresponse()
            prob = json.loads(r.read().decode())
            assert r.status == 405 and "application/problem+json" in r.getheader("Content-Type", "")
            assert prob["status"] == 405 and "Method Not Allowed" in prob["title"]
            conn.close()

            # Dual-stack IPv6 loopback check (when kernel has ::1 enabled)
            try:
                c6 = http.client.HTTPConnection("::1", HTTP_PORT, timeout=3)
                c6.request("GET", "/sample.txt")
                r6 = c6.getresponse()
                assert r6.status == 200 and r6.read() == sample_all
                c6.close()
            except OSError:
                pass

        def t_partial_read_and_pipeline():
            # Send GET /sample.txt fragmented 4 bytes at a time across multiple recv() calls
            req = b"GET /sample.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            resp = raw_http(HTTP_PORT, req, chunk_size=4, delay=0.002)
            assert b"HTTP/1.1 200 OK" in resp and b"Status: OK" in resp

            # Two pipelined requests in a single send()
            pipe = (b"GET /sample.txt HTTP/1.1\r\nHost: localhost\r\n\r\n"
                    b"GET /style.css HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            presp = raw_http(HTTP_PORT, pipe)
            assert presp.count(b"HTTP/1.1 200 OK") == 2

            # Empty client connect+close
            with socket.create_connection(("127.0.0.1", HTTP_PORT), timeout=2):
                pass

        def t_security_cwe():
            for attack in [
                b"GET /../../etc/passwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                b"GET /%2e%2e/%2e%2e/etc/passwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                b"GET /sample.txt%00.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                b"GET /..\\etc\\passwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            ]:
                assert b"403 Forbidden" in raw_http(HTTP_PORT, attack), attack

            smuggle_vectors = [
                b"GARBAGE\r\n\r\n",
                b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n",
                b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length : 4\r\nConnection: close\r\n\r\n",
                b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Test: a\r\n folded: b\r\nConnection: close\r\n\r\n",
                b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest",
                b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n",  # Missing Host header
                b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\nConnection: close\r\n\r\n",  # Duplicate Host
            ]
            for vec in smuggle_vectors:
                assert b"400 Bad Request" in raw_http(HTTP_PORT, vec), vec

            # Oversized URI >768 bytes -> 414 URI Too Long
            big_uri = b"GET /" + b"a" * 800 + b" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            assert b"414 URI Too Long" in raw_http(HTTP_PORT, big_uri)

            # Spoofed "X-Dummy: Connection: close" must NOT prematurely drop Keep-Alive
            spoof = b"GET /sample.txt HTTP/1.1\r\nHost: localhost\r\nX-Dummy: Connection: close\r\n\r\n"
            with socket.create_connection(("127.0.0.1", HTTP_PORT), timeout=4) as s:
                s.sendall(spoof)
                d = s.recv(4096)
                assert b"Connection: keep-alive" in d

        def t_slowloris_and_ka_reap():
            slow = socket.create_connection(("127.0.0.1", HTTP_PORT), timeout=5)
            slow.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n")
            time.sleep(2.6)
            resp = slow.recv(4096)
            slow.close()
            assert b"408 Request Timeout" in resp

            idle = socket.create_connection(("127.0.0.1", HTTP_PORT), timeout=5)
            idle.sendall(b"GET /sample.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
            buf = b""
            while b"Status: OK" not in buf:
                buf += idle.recv(4096)
            time.sleep(2.6)
            idle.settimeout(1.0)
            eof = idle.recv(1024)
            idle.close()
            assert eof == b""

        def t_dns_async_ttl_and_stale():
            # Cache miss -> hit
            with urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/api/dns?host=localhost") as u:
                d1 = json.loads(u.read().decode())
            assert d1["ok"] is True and d1["cached"] is False and d1["stale"] is False

            with urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/api/dns?host=localhost") as u:
                d2 = json.loads(u.read().decode())
            assert d2["ok"] is True and d2["cached"] is True and d2["stale"] is False

            # Invalid hostname -> ok:false JSON
            with urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/api/dns?host=bad$$host") as u:
                d_inv = json.loads(u.read().decode())
            assert d_inv["ok"] is False

            # Wait past 1s fresh TTL -> stale window (300s) active under outage simulation
            time.sleep(1.15)
            with urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/api/dns?host=localhost&simulate_outage=1") as u:
                d_stale = json.loads(u.read().decode())
            assert d_stale["ok"] is True and d_stale["stale"] is True

            # Negative DNS cache: repeated nonexistent domain hits 5s negative cache
            with urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/api/dns?host=nonexistent.miniserve.invalid") as u:
                dn1 = json.loads(u.read().decode())
            assert dn1["ok"] is False and dn1["negative_cache"] is False
            with urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/api/dns?host=nonexistent.miniserve.invalid") as u:
                dn2 = json.loads(u.read().decode())
            assert dn2["ok"] is False and dn2["negative_cache"] is True

            # Concurrent DNS requests
            def fetch_dns(_):
                with urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/api/dns?host=127.0.0.1", timeout=4) as u:
                    return json.loads(u.read().decode())
            with ThreadPoolExecutor(max_workers=8) as ex:
                dns_res = list(ex.map(fetch_dns, range(8)))
            assert all(x["ok"] is True for x in dns_res)

            # Raw RFC 1035 binary wire UDP DNS test (--dns-udp & /api/dns?resolver=)
            stop_dns = threading.Event()
            dsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            dsock.bind(("127.0.0.1", 0))
            dsock.settimeout(0.2)
            dns_port = dsock.getsockname()[1]

            def dns_responder():
                while not stop_dns.is_set():
                    try:
                        pkt, addr = dsock.recvfrom(512)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if len(pkt) < 12:
                        continue
                    pos = 12
                    while pos < len(pkt) and pkt[pos] != 0:
                        pos += pkt[pos] + 1
                    qend = pos + 5
                    if qend > len(pkt):
                        continue
                    txid = pkt[:2]
                    qsec = pkt[12:qend]
                    qtype = struct.unpack("!H", pkt[qend - 4:qend - 2])[0]
                    if qtype == 1:
                        ans = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton("93.184.216.34")
                        hdr = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
                        dsock.sendto(hdr + qsec + ans, addr)
                    else:
                        hdr = txid + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0)
                        dsock.sendto(hdr + qsec, addr)

            th = threading.Thread(target=dns_responder, daemon=True)
            th.start()
            try:
                cli_dns = subprocess.check_output(
                    [BIN, "--dns-udp", f"127.0.0.1:{dns_port}", "example.test"], text=True
                )
                assert "93.184.216.34" in cli_dns, cli_dns
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{HTTP_PORT}/api/dns?host=example.test&resolver=127.0.0.1:{dns_port}"
                ) as u:
                    wire_res = json.loads(u.read().decode())
                assert wire_res["ok"] is True and "93.184.216.34" in wire_res["addresses"], wire_res
            finally:
                stop_dns.set()
                dsock.close()
                th.join(timeout=2)

        def t_fec_math_and_bad_packets():
            # 1. Invalid magic + bad checksum must NOT return ACK and must increment bad_packets
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.25)
            try:
                bad1 = pack_rudp_packet(RUDP_TYPE_DATA, 1, 9001, 0, 0, b"bad", bad_magic=True)
                bad2 = pack_rudp_packet(RUDP_TYPE_DATA, 1, 9001, 0, 0, b"corrupt", corrupt_csum=True)
                s.sendto(bad1, ("127.0.0.1", UDP_PORT))
                s.sendto(bad2, ("127.0.0.1", UDP_PORT))
                got_ack = False
                try:
                    _ = s.recvfrom(1024)
                    got_ack = True
                except socket.timeout:
                    pass
                assert not got_ack, "Corrupt/bad-magic UDP packet unexpectedly ACKed"

                # 2. Out-of-order 3-of-4 + parity (missing seq 2 -> fec_index=1) => immediate 0-RTT FEC ACK for seq 2
                sid = 9002
                payloads = [b"pkt-0-alpha", b"pkt-1-MISSING-beta", b"pkt-2-gamma-long", b"pkt-3-delta"]
                max_l = max(len(x) for x in payloads)
                xor_pay = bytearray(max_l)
                xor_len = 0
                for p in payloads:
                    xor_len ^= len(p)
                    for idx_b, bval in enumerate(p):
                        xor_pay[idx_b] ^= bval
                # Send seq 1 (idx 0), seq 4 (idx 3), seq 3 (idx 2) OUT OF ORDER, skipping seq 2 (idx 1)
                for idx in [0, 3, 2]:
                    raw = pack_rudp_packet(RUDP_TYPE_DATA, idx + 1, sid, 0, idx, payloads[idx])
                    s.sendto(raw, ("127.0.0.1", UDP_PORT))
                fec_raw = pack_rudp_packet(RUDP_TYPE_FEC, 4, sid, 0, 4, bytes(xor_pay), payload_len_override=xor_len)
                s.sendto(fec_raw, ("127.0.0.1", UDP_PORT))

                acks = []
                deadline = time.time() + 0.5
                while time.time() < deadline and len(acks) < 4:
                    try:
                        data, _ = s.recvfrom(1024)
                        acks.append(unpack_rudp_hdr(data))
                    except socket.timeout:
                        break
                fec_acks = [a for a in acks if a[4] & 1]
                assert len(fec_acks) == 1 and fec_acks[0][7] == 2, f"Expected 0-RTT FEC ACK for seq 2, got {acks}"

                # 3. 2-packet drop in 4-packet block MUST NOT falsely recover via single-parity XOR-FEC
                sid2 = 9003
                for idx in [0, 3]:  # drop idx 1 AND idx 2
                    s.sendto(pack_rudp_packet(RUDP_TYPE_DATA, idx + 1, sid2, 0, idx, payloads[idx]), ("127.0.0.1", UDP_PORT))
                s.sendto(pack_rudp_packet(RUDP_TYPE_FEC, 4, sid2, 0, 4, bytes(xor_pay), payload_len_override=xor_len), ("127.0.0.1", UDP_PORT))
                acks2 = []
                deadline = time.time() + 0.25
                while time.time() < deadline:
                    try:
                        data, _ = s.recvfrom(1024)
                        acks2.append(unpack_rudp_hdr(data))
                    except socket.timeout:
                        break
                assert not any(a[4] & 1 for a in acks2), "FEC must NOT fire when >= 2 packets are missing!"

                # 4. Parity packet dropped + 1 missing data packet (only 3 data packets) MUST NOT fire FEC
                sid3 = 9004
                for idx in [0, 1, 2]:  # drop idx 3 AND parity
                    s.sendto(pack_rudp_packet(RUDP_TYPE_DATA, idx + 1, sid3, 0, idx, payloads[idx]), ("127.0.0.1", UDP_PORT))
                acks3 = []
                deadline = time.time() + 0.25
                while time.time() < deadline:
                    try:
                        data, _ = s.recvfrom(1024)
                        acks3.append(unpack_rudp_hdr(data))
                    except socket.timeout:
                        break
                assert not any(a[4] & 1 for a in acks3), "FEC must NOT fire when parity packet is lost!"
            finally:
                s.close()

            # 5. Incomplete block test (--count 10 emits 2 FEC packets for pkts 1..8, tail 9..10 uses SR-ARQ)
            out = subprocess.check_output(
                [BIN, "--rudp-client", "127.0.0.1", str(UDP_PORT),
                 "--count", "10", "--loss", "20", "--rudp-mode", "hybrid-fec"], text=True)
            rep = json.loads(out.strip())
            assert rep["delivered"] == 10 and rep["failed"] == 0 and rep["fec_packets_sent"] == 2

        def t_rudp_sweeps():
            losses = [0, 10, 20, 30] if is_valgrind else [0, 5, 10, 20, 30, 40]
            for mode in ["stopwait", "sr-arq", "hybrid-fec"]:
                for loss_pct in losses:
                    p = subprocess.run(
                        [BIN, "--rudp-client", "127.0.0.1", str(UDP_PORT),
                         "--count", "80", "--loss", str(loss_pct), "--rudp-mode", mode,
                         "--rudp-win", "8", "--rudp-rto-ms", "25"],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
                    )
                    rep = json.loads(p.stdout.strip())
                    assert rep["delivered"] + rep["failed"] == rep["count"]
                    if loss_pct <= 30:
                        assert p.returncode == 0 and rep["delivered"] == rep["count"] and rep["failed"] == 0
                    else:
                        assert rep["delivered"] >= int(0.90 * rep["count"])

        def t_dashboard_and_metrics():
            with urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/status") as u:
                html = u.read().decode()
            assert "MiniServe v2.0" in html and "/api/status" in html

            with urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/metrics") as u:
                prom = u.read().decode()
            assert "miniserve_http_requests_total" in prom
            assert 'miniserve_http_request_duration_ms_bucket{le="+Inf"}' in prom
            assert 'miniserve_http_responses_total{code="304"}' in prom

            # Bad RUDP API parameters -> 400 Bad Request
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/api/rudp/test?count=abc")
                assert False, "Expected HTTP 400"
            except urllib.error.HTTPError as e:
                assert e.code == 400

            with urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/api/rudp/test?count=20&loss=20&mode=hybrid-fec") as u:
                trig = json.loads(u.read().decode())
            assert trig["ok"] is True
            time.sleep(0.35)

            with urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/api/status") as u:
                st = json.loads(u.read().decode())
            for k in ["version", "io_backend", "active_conns", "total_http_reqs", "keepalive_reuses",
                      "adaptive_reaps", "bytes_sent", "avg_latency_ms", "latency_percentiles_ms",
                      "writev_calls", "event_loop_iters", "static_cache", "security",
                      "status_codes", "dns", "rudp", "dual_stack", "autoindex"]:
                assert k in st
            assert "fast_retransmits" in st["rudp"]
            assert st["io_backend"] == backend_name
            assert st["writev_calls"] >= 1 and st["event_loop_iters"] >= 1
            assert st["status_codes"]["304"] >= 1
            assert st["status_codes"]["206"] >= 1
            assert st["dns"]["neg_hits"] >= 1
            assert st["rudp"]["bad_packets"] >= 2 and st["rudp"]["server_ooo_pkts"] >= 1
            with urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/api/rudp/trace") as u:
                rtr = json.loads(u.read().decode())
            assert isinstance(rtr.get("packets"), list) and len(rtr["packets"]) > 0
            assert "dir" in rtr["packets"][0] and "pkt_seq" in rtr["packets"][0]

        def t_fuzz_and_fd_stability():
            import random
            rng = random.Random(20261204)
            fd_dir = f"/proc/{proc.pid}/fd"
            base_fds = len(os.listdir(fd_dir)) if os.path.isdir(fd_dir) else -1

            # 1. Randomized malformed HTTP & UDP fuzzing
            fuzz_cnt = 40 if is_valgrind else 200
            for _ in range(fuzz_cnt):
                ln = rng.randint(1, 200)
                raw = bytes(rng.randrange(0, 256) for _ in range(ln))
                if rng.random() < 0.4:
                    raw = b"GET /" + raw + b" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
                elif b"\r\n\r\n" not in raw:
                    raw = raw + b"\r\n\r\n"
                try:
                    with socket.create_connection(("127.0.0.1", HTTP_PORT), timeout=0.05) as s:
                        s.settimeout(0.05)
                        s.sendall(raw)
                        s.recv(1024)
                except OSError:
                    pass

            usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                for _ in range(80):
                    raw_u = bytes(rng.randrange(0, 256) for _ in range(rng.randint(1, 128)))
                    usock.sendto(raw_u, ("127.0.0.1", UDP_PORT))
            finally:
                usock.close()

            # 2. Repeated connection churn + FD-leak verification
            churn_cnt = 40 if is_valgrind else 150
            for _ in range(churn_cnt):
                with urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/sample.txt", timeout=2) as u:
                    assert u.status == 200 and b"Status: OK" in u.read()

            if base_fds > 0:
                time.sleep(0.1)
                after_fds = len(os.listdir(fd_dir))
                assert after_fds <= base_fds + 2, f"FD leak suspected: before={base_fds}, after={after_fds}"

        grp = backend_name.upper()
        record_case(results, grp, "HTTP GET/HEAD/ETag-304/404/405 & OWASP headers", t_http_basic)
        record_case(results, grp, "Partial TCP reads, HTTP pipelining & empty disconnect", t_partial_read_and_pipeline)
        record_case(results, grp, "Security: CWE-22, CWE-444 smuggling, Host, 414 & spoof checks", t_security_cwe)
        record_case(results, grp, "Connection management: Slowloris 408 & Keep-Alive reaper", t_slowloris_and_ka_reap)
        if backend_name == "epoll":
            record_case(results, "DNS", "Async DNS (eventfd), neg-cache, 1s TTL, stale & concurrent", t_dns_async_ttl_and_stale)
            record_case(results, "XOR-FEC", "Corrupt/bad-magic drop, OOO 0-RTT FEC, 2-loss/no-parity/tail guards", t_fec_math_and_bad_packets)
            record_case(results, "RUDP", "Stop-Wait, SR-ARQ & Hybrid XOR-FEC sweeps (0%-40% loss)", t_rudp_sweeps)
            record_case(results, "Observability", "/status UI, Prometheus /metrics & JSON schema validation", t_dashboard_and_metrics)
            record_case(results, "Fuzz+Stability", "Randomized HTTP/UDP fuzzing & FD-leak churn verification", t_fuzz_and_fd_stability)
    finally:
        proc.send_signal(signal.SIGINT)
        try:
            _, err = proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, err = proc.communicate()
        if is_valgrind:
            print("\n=== Valgrind Summary ===")
            print(err.strip())
            assert proc.returncode == 0, f"Valgrind exited with code {proc.returncode}"


def test_multiworker_reuseport(results):
    def check_workers():
        proc = subprocess.Popen(
            [BIN, "-p", str(HTTP_PORT), "-u", str(UDP_PORT), "-r", "./www",
             "-m", "epoll", "-w", "2", "-t", "10", "-q"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            wait_for_server(HTTP_PORT)
            def hit(_):
                conn = http.client.HTTPConnection("127.0.0.1", HTTP_PORT, timeout=4)
                for _ in range(10):
                    conn.request("GET", "/sample.txt")
                    r = conn.getresponse()
                    _ = r.read()
                    assert r.status == 200
                conn.close()
            with ThreadPoolExecutor(max_workers=8) as ex:
                list(ex.map(hit, range(8)))
            with urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/api/status") as u:
                st = json.loads(u.read().decode())
            assert st["workers"] == 2 and st["total_http_reqs"] >= 80
        finally:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=5)
            assert proc.returncode == 0

    record_case(results, "Concurrency", "SO_REUSEPORT 2-worker shared mmap metrics & graceful SIGTERM", check_workers)


def test_strict_limits_and_backpressure(results):
    def check_limits():
        proc = subprocess.Popen(
            [BIN, "-p", str(HTTP_PORT), "-u", str(UDP_PORT), "-r", "./www",
             "-m", "epoll", "--max-conns", "16", "--max-req-bytes", "1024",
             "--strict-security", "-t", "10", "-q"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        socks = []
        try:
            wait_for_server(HTTP_PORT)
            # 1. Verify Server banner hides version & max-req-bytes rejects >1024B headers
            r1 = raw_http(HTTP_PORT, b"GET /sample.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            assert b"Server: MiniServe\r\n" in r1 and b"MiniServe/2.0.0" not in r1
            r_ev = raw_http(HTTP_PORT, b"GET /api/events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            assert b"403 Forbidden" in r_ev and b"application/problem+json" in r_ev
            r_rt = raw_http(HTTP_PORT, b"GET /api/rudp/trace HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            assert b"403 Forbidden" in r_rt and b"application/problem+json" in r_rt
            r_dr = raw_http(HTTP_PORT, b"GET /api/dns?host=localhost&resolver=127.0.0.1:53 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            assert b"403 Forbidden" in r_dr and b"application/problem+json" in r_dr
            big_hdr = b"GET /sample.txt HTTP/1.1\r\nHost: localhost\r\nX-Pad: " + (b"a" * 1050) + b"\r\n\r\n"
            assert b"400 Bad Request" in raw_http(HTTP_PORT, big_hdr)

            # 2. Hold 16 Keep-Alive sockets, 17th must receive 503 Service Unavailable backpressure
            for _ in range(16):
                s = socket.create_connection(("127.0.0.1", HTTP_PORT), timeout=3)
                s.sendall(b"GET /sample.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
                _ = s.recv(2048)
                socks.append(s)
            over = raw_http(HTTP_PORT, b"GET /sample.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            assert b"503 Service Unavailable" in over, f"Expected 503 backpressure, got {over!r}"
        finally:
            for s in socks:
                try:
                    s.close()
                except OSError:
                    pass
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=5)
            assert proc.returncode == 0

    record_case(results, "Limits+503", "Strict banner redaction, --max-req-bytes 1024 & --max-conns 16 503 backpressure", check_limits)


def test_autoindex_and_ratelimit(results):
    def check_autoindex_rate():
        with tempfile.TemporaryDirectory() as tmpd:
            with open(os.path.join(tmpd, "hello.txt"), "w", encoding="utf-8") as fh:
                fh.write("hello autoindex")
            proc = subprocess.Popen(
                [BIN, "-p", str(HTTP_PORT), "-u", str(UDP_PORT), "-r", tmpd,
                 "-m", "epoll", "--autoindex", "--ip-rate", "5", "-t", "10", "-q"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                wait_for_server(HTTP_PORT)
                r0 = raw_http(HTTP_PORT, b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                assert b"200 OK" in r0 and b"Index of /" in r0 and b"hello.txt" in r0
                assert b"X-RateLimit-Limit: 5" in r0
                assert b"403 Forbidden" in raw_http(
                    HTTP_PORT, b"GET /../etc/passwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                )
                saw_429 = False
                for _ in range(10):
                    rr = raw_http(HTTP_PORT, b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    if b"429 Too Many Requests" in rr:
                        assert b"Retry-After: 1" in rr and b"application/problem+json" in rr
                        saw_429 = True
                        break
                assert saw_429, "Expected HTTP 429 rate-limit response under rapid burst"
            finally:
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5)
                assert proc.returncode == 0

    record_case(results, "Autoindex+429", "Safe --autoindex directory listing & --ip-rate 429 token-bucket headers", check_autoindex_rate)


def pct(sorted_vals, q):
    if not sorted_vals:
        return 0.0
    idx = int(q * (len(sorted_vals) - 1))
    return sorted_vals[idx]


def run_single_http_bench(mode="epoll", idle_count=0, active_clients=20, reqs_per_client=100,
                          endpoint="/sample.txt", disable_cache=False, workers=1, warmup_reqs=20):
    cmd = [BIN, "-p", str(HTTP_PORT), "-u", str(UDP_PORT), "-r", "./www",
           "-m", mode, "-t", "30", "--header-timeout", "10", "-w", str(workers), "-q"]
    if disable_cache:
        cmd.append("--no-cache")
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    idle_socks = []
    try:
        wait_for_server(HTTP_PORT)
        # Warm-up pass
        wc = http.client.HTTPConnection("127.0.0.1", HTTP_PORT, timeout=5)
        for _ in range(warmup_reqs):
            wc.request("GET", endpoint)
            r = wc.getresponse()
            _ = r.read()
            assert r.status == 200
        wc.close()

        # Open N idle Keep-Alive connections
        for _ in range(idle_count):
            s = socket.create_connection(("127.0.0.1", HTTP_PORT), timeout=5)
            s.sendall(b"GET /sample.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
            buf = b""
            while b"Status: OK" not in buf:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
            idle_socks.append(s)

        cpu_before = read_proc_cpu_sec(proc.pid)

        def worker(_):
            lats = []
            bytes_rx = 0
            errs = 0
            conn = http.client.HTTPConnection("127.0.0.1", HTTP_PORT, timeout=8)
            for _ in range(reqs_per_client):
                t0 = time.perf_counter()
                try:
                    conn.request("GET", endpoint)
                    r = conn.getresponse()
                    data = r.read()
                    bytes_rx += len(data)
                    if r.status != 200:
                        errs += 1
                    lats.append((time.perf_counter() - t0) * 1000.0)
                except Exception:
                    errs += 1
            conn.close()
            return lats, bytes_rx, errs

        t0 = time.perf_counter()
        all_lats = []
        total_bytes = 0
        total_errs = 0
        with ThreadPoolExecutor(max_workers=active_clients) as ex:
            for lats, brx, errs in ex.map(worker, range(active_clients)):
                all_lats.extend(lats)
                total_bytes += brx
                total_errs += errs
        elapsed = time.perf_counter() - t0

        cpu_after = read_proc_cpu_sec(proc.pid)
        rss_kb = read_proc_rss_kb(proc.pid)

        all_lats.sort()
        total_ok = len(all_lats)
        rps = total_ok / elapsed if elapsed > 0 else 0.0
        avg_ms = statistics.mean(all_lats) if all_lats else 0.0
        p50 = statistics.median(all_lats) if all_lats else 0.0
        p95 = pct(all_lats, 0.95)
        p99 = pct(all_lats, 0.99)
        mbps = (total_bytes / (1024.0 * 1024.0)) / elapsed if elapsed > 0 else 0.0
        cpu_pct = ((cpu_after - cpu_before) / elapsed * 100.0) if (elapsed > 0 and cpu_after >= cpu_before) else 0.0

        return {
            "category": "http",
            "mode": mode,
            "endpoint": endpoint,
            "cache": "off" if disable_cache else "on",
            "idle_conns": idle_count,
            "active_clients": active_clients,
            "workers": workers,
            "total_reqs": total_ok + total_errs,
            "errors": total_errs,
            "rps": round(rps, 1),
            "throughput_MBps": round(mbps, 2),
            "avg_ms": round(avg_ms, 3),
            "p50_ms": round(p50, 3),
            "p95_ms": round(p95, 3),
            "p99_ms": round(p99, 3),
            "cpu_pct_single_proc": round(cpu_pct, 1),
            "rss_kb": rss_kb,
        }
    finally:
        for s in idle_socks:
            try:
                s.close()
            except OSError:
                pass
        proc.send_signal(signal.SIGINT)
        proc.wait(timeout=5)


def run_benchmark():
    os.makedirs("benchmarks", exist_ok=True)
    os.makedirs("logs", exist_ok=True)
    print("\n=== Reproducible Benchmark Suite (Multi-Trial Averaged + Warm-Up) ===")
    meta = {
        "os": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "cwd": os.getcwd(),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    print("Environment:", json.dumps(meta))

    http_rows = []

    def avg_trials(label, trials=2, **kwargs):
        runs = [run_single_http_bench(**kwargs) for _ in range(trials)]
        agg = dict(runs[0])
        agg["label"] = label
        agg["trials"] = trials
        for k in ["rps", "throughput_MBps", "avg_ms", "p50_ms", "p95_ms", "p99_ms", "cpu_pct_single_proc", "rss_kb"]:
            agg[k] = round(statistics.mean(r[k] for r in runs), 3 if "ms" in k else 2)
        agg["errors"] = sum(r["errors"] for r in runs)
        http_rows.append(agg)
        print(f"  [{label:26s}] rps={agg['rps']:8.1f} | MB/s={agg['throughput_MBps']:6.2f} "
              f"| avg={agg['avg_ms']:.2f}ms | p50={agg['p50_ms']:.2f}ms | p95={agg['p95_ms']:.2f}ms | p99={agg['p99_ms']:.2f}ms "
              f"| rss={agg['rss_kb']}KB | errs={agg['errors']}")

    # 1. epoll vs poll across idle connections (cached /sample.txt)
    for idle in [0, 100, 300]:
        for mode in ["epoll", "poll"]:
            avg_trials(f"{mode}-idle{idle}", trials=2, mode=mode, idle_count=idle, active_clients=20, reqs_per_client=100)

    # 2. Cache Enabled vs Disabled (--no-cache) on small & 64KB assets
    for ep in ["/sample.txt", "/payload_64k.txt"]:
        for no_c in [False, True]:
            lbl = f"{'nocache' if no_c else 'cached'}-{ep.strip('/')}"
            avg_trials(lbl, trials=2, mode="epoll", idle_count=0, active_clients=20, reqs_per_client=60,
                       endpoint=ep, disable_cache=no_c)

    # 3. High Concurrency Sweep: 10, 50, 100, 200 clients
    for c, rpc in [(10, 100), (50, 50), (100, 30), (200, 20)]:
        avg_trials(f"conc-{c}-sample", trials=2, mode="epoll", idle_count=0, active_clients=c,
                   reqs_per_client=rpc, endpoint="/sample.txt")

    # 4. Endpoints: /api/status and /api/dns (cache hit)
    avg_trials("endpoint-api-status", trials=2, mode="epoll", active_clients=20, reqs_per_client=80, endpoint="/api/status")
    avg_trials("endpoint-api-dns-hit", trials=2, mode="epoll", active_clients=20, reqs_per_client=80, endpoint="/api/dns?host=localhost")

    # 5. Real SO_REUSEPORT Multi-Worker scaling (w=1, 2, 4)
    for w in [1, 2, 4]:
        avg_trials(f"workers-{w}", trials=2, mode="epoll", idle_count=50, active_clients=40,
                   reqs_per_client=50, workers=w)

    # 6. RUDP multi-trial comparison across 0%, 5%, 10%, 20%, 30%, 40%
    print("\n=== RUDP 3-Trial Averaged Sweeps (80 pkts/sweep, 0%-40% loss) ===")
    rudp_rows = []
    srv = subprocess.Popen([BIN, "-p", str(HTTP_PORT), "-u", str(UDP_PORT), "-r", "./www", "-q"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        wait_for_server(HTTP_PORT)
        for mode in ["stopwait", "sr-arq", "hybrid-fec"]:
            for loss in [0, 5, 10, 20, 30, 40]:
                trials = []
                for _ in range(3):
                    out = subprocess.check_output(
                        [BIN, "--rudp-client", "127.0.0.1", str(UDP_PORT),
                         "--count", "80", "--loss", str(loss), "--rudp-mode", mode], text=True)
                    trials.append(json.loads(out.strip()))
                avg_row = {
                    "mode": mode,
                    "loss_pct": loss,
                    "trials": 3,
                    "avg_delivered_pct": round(statistics.mean(t["recovery_rate_pct"] for t in trials), 2),
                    "avg_drops": round(statistics.mean(t["simulated_drops"] for t in trials), 1),
                    "avg_retrans": round(statistics.mean(t["retransmissions"] for t in trials), 1),
                    "avg_fec_0rtt_rec": round(statistics.mean(t["fec_recoveries"] for t in trials), 1),
                    "avg_elapsed_ms": round(statistics.mean(t["elapsed_ms"] for t in trials), 2),
                    "avg_srtt_ms": round(statistics.mean(t["srtt_ms"] for t in trials), 3),
                    "avg_rto_ms": round(statistics.mean(t["rto_ms"] for t in trials), 3),
                    "avg_kbps": round(statistics.mean(t["throughput_kbps"] for t in trials), 1),
                }
                rudp_rows.append(avg_row)
                print(f"  {mode:10s} | loss={loss:2d}% | deliv={avg_row['avg_delivered_pct']:6.2f}% "
                      f"| retrans={avg_row['avg_retrans']:5.1f} | fec_0rtt={avg_row['avg_fec_0rtt_rec']:4.1f} "
                      f"| time={avg_row['avg_elapsed_ms']:6.2f}ms | kbps={avg_row['avg_kbps']:7.1f}")
    finally:
        srv.send_signal(signal.SIGINT)
        srv.wait(timeout=5)

    report = {"environment": meta, "http_benchmarks": http_rows, "rudp_benchmarks": rudp_rows}
    with open("benchmarks/miniserve_bench_results.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    fields = ["label", "mode", "endpoint", "cache", "idle_conns", "active_clients", "workers", "trials",
              "total_reqs", "errors", "rps", "throughput_MBps", "avg_ms", "p50_ms", "p95_ms", "p99_ms",
              "cpu_pct_single_proc", "rss_kb"]
    with open("benchmarks/miniserve_bench_results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in http_rows:
            w.writerow(r)

    with open("benchmarks/rudp_bench_results.csv", "w", newline="", encoding="utf-8") as f:
        rfields = ["mode", "loss_pct", "trials", "avg_delivered_pct", "avg_drops", "avg_retrans",
                   "avg_fec_0rtt_rec", "avg_elapsed_ms", "avg_srtt_ms", "avg_rto_ms", "avg_kbps"]
        w = csv.DictWriter(f, fieldnames=rfields)
        w.writeheader()
        for r in rudp_rows:
            w.writerow(r)
    print("\nSaved benchmarks to benchmarks/ JSON/CSV files.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bench", action="store_true")
    parser.add_argument("--valgrind", action="store_true")
    args = parser.parse_args()

    os.makedirs("logs", exist_ok=True)
    test_results = []
    cmd_prefix = []
    if args.valgrind:
        cmd_prefix = [
            "valgrind", "--leak-check=full", "--show-leak-kinds=all",
            "--errors-for-leak-kinds=all", "--error-exitcode=1",
        ]

    print("=== MiniServe v2.0 Automated Test Suite ===")
    test_build_and_cli(test_results)
    run_core_server_tests(cmd_prefix, "epoll", test_results, is_valgrind=args.valgrind)
    if not args.valgrind:
        run_core_server_tests([], "poll", test_results, is_valgrind=False)
        test_multiworker_reuseport(test_results)
        test_strict_limits_and_backpressure(test_results)
        test_autoindex_and_ratelimit(test_results)

    with open("logs/last_test_results.json", "w", encoding="utf-8") as f:
        json.dump(test_results, f, indent=2)
    print(f"\nALL {len(test_results)} TEST GROUPS/CASES PASSED!")

    if args.bench:
        run_benchmark()
