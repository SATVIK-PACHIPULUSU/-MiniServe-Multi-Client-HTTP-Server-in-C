"""Integration test against a real local MiniServe C binary (Linux/WSL)."""
from contextlib import contextmanager
from pathlib import Path
import http.client
import json
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
PAGE = "/MiniServe_Analyzer.html"
HOST = "127.0.0.1"


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def request(port, path, method="GET", headers=None):
    connection = http.client.HTTPConnection(HOST, port, timeout=8)
    try:
        connection.request(method, path, headers=headers or {})
        response = connection.getresponse()
        return response.status, dict((k.lower(), v) for k, v in response.getheaders()), response.read()
    finally:
        connection.close()


def get_json(port, path):
    code, headers, body = request(port, path)
    assert code == 200, (path, code, body[:300])
    assert "application/json" in headers.get("content-type", ""), headers
    return json.loads(body)


@contextmanager
def running(backend, extra):
    tcp, udp = free_port(socket.SOCK_STREAM), free_port(socket.SOCK_DGRAM)
    command = [str(ROOT / "bin/miniserve"), "-q", "-p", str(tcp),
               "-u", str(udp), "-r", str(ROOT / "www"), "-m", backend, *extra]
    with tempfile.TemporaryFile() as output:
        process = subprocess.Popen(command, cwd=ROOT, stdout=output, stderr=output)
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError("MiniServe exited during startup")
                try:
                    status = get_json(tcp, "/api/status")
                except (OSError, http.client.HTTPException):
                    time.sleep(.05)
                    continue
                assert status["io_backend"] == backend
                assert status["http_port"] == tcp and status["udp_port"] == udp
                break
            else:
                raise TimeoutError("MiniServe did not become ready")
            yield tcp
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                exit_code = process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise RuntimeError("MiniServe did not shut down cleanly")
            output.seek(0)
            logs = output.read().decode("utf-8", errors="replace")
            if exit_code != 0 or "AddressSanitizer" in logs or "runtime error:" in logs:
                raise RuntimeError(f"Server exited {exit_code}\n{logs}")


def check_page(port):
    source = (ROOT / "www" / PAGE[1:]).read_bytes()
    code, headers, body = request(port, PAGE)
    assert code == 200 and body == source, (code, len(body), len(source))
    assert "text/html" in headers.get("content-type", ""), headers
    assert "MiniServe" in body.decode("utf-8")
    assert "etag" in headers, headers
    code, head, body = request(port, PAGE, "HEAD")
    assert code == 200 and not body and int(head["content-length"]) == len(source)
    code, opt_h, opt_b = request(port, "/api/status", "OPTIONS")
    assert code == 204 and not opt_b and "OPTIONS" in opt_h.get("allow", "")
    code, rng_h, rng_b = request(port, PAGE, headers={"Range": "bytes=0-63"})
    assert code == 206 and rng_b == source[:64], (code, len(rng_b))
    assert rng_h.get("content-range", "").startswith("bytes 0-63/"), rng_h
    code, _, body = request(port, PAGE, headers={"If-None-Match": headers["etag"]})
    assert code == 304 and not body
    code, _, body = request(port, "/")
    assert code == 200 and PAGE[1:].encode() in body
    for path, expected in (("/sample.txt", 200), ("/__miniserve_lab_missing__", 404),
                           ("/metrics", 200)):
        code, _, body = request(port, path)
        assert code == expected, (path, code)
        if path == "/metrics":
            assert b"miniserve_" in body


def check_telemetry(port):
    before = get_json(port, "/api/status")
    required = {"active_conns", "total_http_reqs", "avg_latency_ms", "static_cache",
                "dns", "security", "status_codes", "rudp", "io_backend", "workers",
                "cache_enabled", "http_port", "udp_port", "uptime_sec"}
    assert required <= before.keys(), required - before.keys()
    for _ in range(3):
        assert request(port, "/sample.txt")[0] == 200
    after = get_json(port, "/api/status")
    assert after["total_http_reqs"] >= before["total_http_reqs"] + 3
    first = get_json(port, "/api/dns?host=localhost")
    second = get_json(port, "/api/dns?host=localhost")
    assert first["ok"] and first["addresses"]
    assert second["ok"] and second["cached"]
    events = get_json(port, "/api/events")
    assert {"uptime_ms", "total_events", "capacity", "events"} <= events.keys()
    assert events["total_events"] >= 4 and len(events["events"]) >= 4
    sample_evs = [e for e in events["events"] if e["target"] == "/sample.txt"]
    assert sample_evs and all(e["status"] == 200 and e["kind"] == "HTTP" for e in sample_evs)
    dns_evs = [e for e in events["events"] if e["kind"] == "DNS" and e["target"] == "localhost"]
    assert dns_evs, events["events"]


def check_rudp(port):
    for mode in ("stopwait", "sr-arq", "hybrid-fec"):
        before = get_json(port, "/api/status")["rudp"]
        result = get_json(port, f"/api/rudp/test?count=12&loss=0&mode={mode}")
        assert result["ok"] and result["status"] == "started"
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            after = get_json(port, "/api/status")["rudp"]
            if not after["running"]:
                break
            time.sleep(.05)
        else:
            raise TimeoutError(f"{mode} did not finish")
        assert after["orig_sent"] - before["orig_sent"] == 12, after
        assert after["acked"] - before["acked"] == 12, after
        assert after["failed"] == before["failed"], after
    events = get_json(port, "/api/events")
    rudp_evs = [e for e in events["events"] if e["kind"] == "RUDP" and e["method"] == "RUDP"]
    assert len(rudp_evs) >= 3, events["events"]
    rtrace = get_json(port, "/api/rudp/trace")
    assert {"running", "total_packets", "capacity", "packets"} <= rtrace.keys(), rtrace.keys()
    assert len(rtrace["packets"]) >= 12, rtrace["packets"][:3]


def main():
    assert (ROOT / "bin/miniserve").is_file(), "Run make release first"
    assert (ROOT / "www" / PAGE[1:]).is_file(), "Apply analyzer integration first"
    for backend in ("poll", "epoll"):
        for flags in ([], ["--no-cache"]):
            with running(backend, flags) as port:
                check_page(port)
                check_telemetry(port)
                check_rudp(port)
            print(f"PASS {backend} {'uncached' if flags else 'cached'}: analyzer GET/HEAD/304, navigation, JSON/metrics/DNS, RUDP 3 modes")
    print("ALL 4 ANALYZER REAL-SERVER CONFIGURATIONS PASSED")


if __name__ == "__main__":
    main()
