# MiniServe v2.0 — Engineering Audit, Security Assessment & Reproducible Benchmark Report

**Project:** `MiniServe: Multi-Client HTTP Server in C` (`MiniServe v2.0`)  
**Course:** CNNP (`25CS2208E`) | KL University Hyderabad | Section A7, Group G-1

---

## 1. Phase 1 Codebase Audit & Remediated Defects

All modules (`src/*.c`, `include/*.h`, `tests/test_suite.py`, `Makefile`) were audited line-by-line before editing. Verified findings and fixes applied:

| Severity | Finding & Root Cause | Module / Location | Remediation Applied & Verified |
|---|---|---|---|
| **High** | `test_suite.py` multi-worker loop passed `-w 1` three times and labeled results `workers=1,2,4` | `tests/test_suite.py` | Rewrote benchmark harness to pass real `-w 1, 2, 4` and verify `SO_REUSEPORT` via `/api/status`. |
| **High** | `SO_REUSEPORT` `-w` workers used process-private stack `server_metrics_t` and overwrote `cfg->workers=1` | `src/main.c`, `src/server_epoll.c` | Allocated `server_metrics_t` in `mmap(MAP_SHARED | MAP_ANONYMOUS)` when `workers > 1`; split `server_run_worker()` preserving `cfg->workers`. |
| **High** | Client `rudp_checksum(&ack)` could read uninitialized stack bytes if a malformed ACK had non-zero `payload_len` | `src/rudp.c` | Zero-initialized `pkt`/`ack` buffers, forced `pay_bytes = 0` for `ACK`, rejected `ntohs(ack.payload_len) != 0` before checksumming, added `bad_packets` metric. |
| **High** | Static file open had `realpath()`/`stat()`-to-`fopen()` TOCTOU window and lacked file size bound | `src/http.c` | Replaced `fopen()` with `open(resolved, O_RDONLY \| O_NOFOLLOW \| O_CLOEXEC)` + `fstat()` `S_ISREG` + `16 MiB` limit; bypassed cache when path contains `..`, `\`, or `%`. |
| **High** | `Connection:` check used substring search (`ci_contains`) over whole header buffer; `CWE-444` missed obs-fold & pre-colon whitespace | `src/http.c` | Implemented strict RFC 9112 line-by-line parser (`parse_http_headers`): rejects pre-colon whitespace (`Content-Length :`), obs-fold, bare LF, duplicate `Host`/missing `HTTP/1.1` `Host`, bad request-line grammar (`400`/`414`). |
| **High** | Async DNS `done` queue could silently drop results if full, lacked FD-reuse guard, and single worker could stall behind one `getaddrinfo()` | `src/dns.c`, `include/http.h`, `src/server_epoll.c` | Added 2-thread worker pool with capacity reservation across `queued + active + done`, monotonic `conn_id` validation, and 15 s reaper timeout (`504 Gateway Timeout`). |
| **Medium** | Pipelined HTTP requests used mutual recursion (`handle_client_write` -> `http_process_request` -> `handle_client_write`); `405` lacked `Allow` header | `src/server_epoll.c`, `src/http.c` | Converted write pipeline to iterative `for (;;)` loop; added `Allow: GET, HEAD` on `405`; added 503 backpressure on `cfd >= MAX_CONNS`. |
| **Medium** | `Makefile` lacked `_XOPEN_SOURCE=700` alongside `_POSIX_C_SOURCE=200809L` for strict portable `realpath()` declaration and lacked `.d` dependency tracking | `Makefile` | Added `-D_XOPEN_SOURCE=700 -MMD -MP` + `-include $(DEPS)` plus `debug` and `ubsan` targets. |

---

## 2. Security & Boundary Verification Summary

Tested programmatically by `tests/test_suite.py` (`run_core_server_tests`):
- **`CWE-22` Path Traversal:** `/../../etc/passwd`, `/%2e%2e/%2e%2e/etc/passwd`, `/sample.txt%00.html`, and `/..\etc\passwd` all return `403 Forbidden`; canonical paths are opened with `O_NOFOLLOW | O_CLOEXEC`.
- **`CWE-444` Request Smuggling & Framing:** Rejected `CL+TE`, duplicate `CL`, pre-colon space `Content-Length : 4`, obs-fold `\r\n folded:`, body-bearing `GET` (`CL: 4`), missing/duplicate `HTTP/1.1 Host`, malformed syntax (`400 Bad Request`), and URIs >767 bytes (`414 URI Too Long`). Verified spoofed `X-Dummy: Connection: close` cannot terminate Keep-Alive.
- **Availability / Slowloris / Exhaustion:** Partial headers stalled past `--header-timeout` receive `408 Request Timeout`; idle sockets reap dynamically (`eff_ka_ms`); `CONN_WAIT_DNS` past 15 s returns `504 Gateway Timeout`; `cfd >= MAX_CONNS` receives non-blocking `503 Service Unavailable`.

---

## 3. Reproducible Multi-Trial Benchmarks (WSL2 `6.6.87.2`, GCC `15.2.0`, x86_64)

- **Configuration:** Loopback `127.0.0.1`, Python `3.14.4` `ThreadPoolExecutor` HTTP load generator with 20 warm-up requests and 2 trials per HTTP config (3 trials per RUDP config); static files hosted under `/mnt/e/Projects/MiniServe/www` (WSL2 9P cross-OS filesystem).

| Benchmark Case | Avg RPS | MB/s | Avg (ms) | P50 (ms) | P95 (ms) | P99 (ms) | RSS (KB) | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `epoll-idle0` (20c) | 2,911.8 | 0.36 | 6.38 | 5.41 | 13.97 | 19.90 | 2,432 | 0 |
| `poll-idle0` (20c) | 2,827.7 | 0.35 | 6.59 | 5.52 | 15.16 | 20.51 | 2,432 | 0 |
| `epoll-idle100` (20c) | 2,799.0 | 0.35 | 6.65 | 5.59 | 14.66 | 19.80 | 3,520 | 0 |
| `poll-idle100` (20c) | 2,696.7 | 0.34 | 6.91 | 5.72 | 16.04 | 21.72 | 3,456 | 0 |
| `epoll-idle300` (20c) | 2,744.9 | 0.35 | 6.81 | 5.72 | 15.71 | 21.39 | 5,568 | 0 |
| `poll-idle300` (20c) | 2,525.9 | 0.32 | 7.35 | 6.12 | 17.36 | 23.55 | 5,376 | 0 |
| `cached-sample.txt` (132 B) | 2,722.5 | 0.34 | 6.47 | 5.46 | 15.00 | 20.37 | 2,432 | 0 |
| `nocache-sample.txt` (`--no-cache`) | 113.3 | 0.01 | 168.27 | 153.62 | 317.92 | 454.72 | 2,560 | 0 |
| `cached-payload_64k.txt` (65.6 KB) | 2,547.8 | 159.39 | 7.12 | 6.06 | 15.34 | 20.73 | 2,560 | 0 |
| `nocache-payload_64k.txt` | 127.0 | 7.95 | 148.66 | 146.47 | 277.86 | 304.20 | 2,484 | 0 |
| `conc-10-sample` | 2,838.2 | 0.36 | 3.38 | 2.93 | 7.02 | 9.38 | 2,432 | 0 |
| `conc-50-sample` | 2,658.2 | 0.34 | 14.97 | 12.85 | 35.84 | 51.16 | 2,468 | 0 |
| `conc-100-sample` | 2,605.8 | 0.33 | 18.76 | 15.04 | 48.37 | 73.64 | 2,396 | 0 |
| `conc-200-sample` | 2,021.3 | 0.26 | 30.65 | 20.50 | 93.09 | 152.15 | 2,386 | 0 |
| `endpoint-api-status` | 2,275.7 | 1.83 | 7.99 | 6.07 | 21.04 | 33.35 | 2,432 | 0 |
| `endpoint-api-dns-hit` | 2,082.4 | 0.27 | 8.75 | 7.06 | 22.18 | 31.59 | 2,688 | 0 |
| `workers-1` / `workers-2` / `workers-4` (40c) | 2,335.8 / 2,094.7 / 2,188.3 | 0.29 / 0.27 / 0.28 | 15.0–16.6 | 12.4–13.7 | 35.6–41.2 | 50.3–58.6 | 2,980 / 2,304 | 0 |

### RUDP Loss Recovery (80 Packets/Sweep, 3-Trial Averages, `0%–40%` Loss)

| Loss % | Stop-Wait Time (ms) / Retrans | SR-ARQ Time (ms) / Retrans | Hybrid XOR-FEC Time (ms) / Retrans / 0-RTT FEC | Delivery (%) |
|---:|---|---|---|---:|
| **0%** | 8.14 ms / 0.0 | 0.76 ms / 0.0 | 0.93 ms / 0.0 / 0.0 | 100.00% |
| **5%** | 61.85 ms / 4.3 | 39.53 ms / 3.7 | **11.85 ms / 2.0 / 2.7** | 100.00% |
| **10%** | 109.40 ms / 9.3 | 95.57 ms / 9.3 | **24.75 ms / 3.0 / 5.3** | 100.00% |
| **20%** | 283.04 ms / 17.7 | 187.84 ms / 25.7 | **78.27 ms / 12.3 / 9.3** | 100.00% |
| **30%** | 660.94 ms / 38.3 | 311.97 ms / 34.3 | **141.77 ms / 21.7 / 11.7** | 100.00% |
| **40%** | 1196.96 ms / 51.3 | 395.56 ms / 48.3 | 1022.77 ms / 42.0 / 10.0 | 100.00% |

---

## 4. Scientific Boundaries, Novelty Distinction & Known Limitations

- **Existing Algorithms/RFCs:** `epoll`/`poll`, HTTP/1.1 (RFC 9110/9112), `getaddrinfo()` (RFC 3493), Serve-Stale (RFC 8767), Selective-Repeat ARQ + RTO (RFC 6298), anti-ambiguity RTT rules (RFC 9002), and XOR-FEC (RFC 9265) are established standards.
- **Our Engineering Contribution:** Tight C11 integration unifying dual `epoll`/`poll` multiplexing, load-conditioned HTTP reaping, `eventfd` DNS Serve-Stale offload, and Hybrid ARQ+XOR-FEC over UDP with live atomic `/api/status` observability in <2,100 LOC, zero leaks, and full ASan/Valgrind cleanliness.
- **Known Limitations:**
  1. Single-parity XOR-FEC ($K=4$) can mathematically recover **at most 1 lost packet per 4-packet group**; at `>= 40%` loss, multi-drop blocks fall back to exponential-backoff SR-ARQ (verified explicitly in raw UDP tests and 40% sweeps).
  2. `getaddrinfo()` has no POSIX per-call timeout inside glibc; MiniServe guards HTTP clients with a 15 s reaper timeout (`504`) and a 2-thread pool, whereas a custom wire-DNS UDP stub would allow sub-second resolver cancellation (future work).
  3. Cache speedup (~20×–24× vs. `--no-cache`) is measured specifically on WSL2 cross-OS 9P (`/mnt/e`), where uncached filesystem syscalls cross the VM boundary; native Linux tmpfs/ext4 page cache gaps are smaller.
  4. Loopback `ThreadPoolExecutor` in Python hits Python client/GIL overhead near ~2,900 req/s, limiting observed scaling of multi-process `SO_REUSEPORT` workers (`-w 2/4`).
  5. IPv4 UDP listener (`AF_INET`) in `rudp.c`; HTTP/1.1 server uses plain TCP (TLS termination out of scope).

---

## 5. Phase 2 Review-3 Audit, Analyzer Integration & Corrected `tc netem` Verification (Dec 30, 2026)

### Remediated Defects in Phase 2
1. **Karn's Algorithm RTT Poisoning (`src/rudp.c`):** On links where `RTT > RUDP_INIT_RTO_US` (e.g., `delay_20ms` where `RTT = 40 ms > 25 ms`), overwriting `slots[i].last_send_us` on timeout retransmission caused incoming `tx_attempt == 0` ACKs to measure `40 - 25 = 15 ms`, poisoning `srtt_ms` to `~16.7 ms` and triggering `60/60` spurious retransmissions. Adding `first_send_us` to `tx_slot_t` restored accurate `40.7 ms` SRTT and cut `delay_20ms` `sr-arq`/`hybrid-fec` retransmissions from `60` to `8`.
2. **Zero-Loss `tc netem` Burst Profile (`scripts/netem_bench.sh`):** `gemodel 15% 50% 0% 0%` configured `1-h = 0%` (zero loss in Bad state). Correcting to `gemodel 10% 50% 90% 0%` produced genuine 15% steady-state Markov burst loss (mean burst length `2.0` packets).
3. **Live Event Instrumentation (`GET /api/events`):** Added a `MAP_SHARED`-safe 64-slot CWE-117-sanitized event ring buffer (`ms_trace_event_t`) in `include/miniserve.h`, `src/http.c`, `src/server_epoll.c`, and `src/rudp.c` (disabled with `403` under `--strict-security`).

### Corrected `tc netem` Transport Results (`benchmarks/netem.1vVQjj/`, 3 Trials × 60 Packets)

| Profile | Mode | Delivered | Mean Time (ms) | Mean Retrans | Mean 0-RTT FEC | Mean SRTT (ms) | Mean Kbps |
|---|---|---:|---:|---:|---:|---:|---:|
| `delay_20ms` | `stopwait` | 100.0% | 2,443.5 | 1.0 | 0.0 | 40.81 | 7.04 |
| `delay_20ms` | `sr-arq` | 100.0% | 326.8 | 8.0 | 0.0 | 40.77 | 49.72 |
| `delay_20ms` | `hybrid-fec` | 100.0% | 325.8 | 8.0 | 0.0 | 40.85 | 55.76 |
| `jitter_20ms_5ms` | `stopwait` | 100.0% | 2,441.7 | 1.0 | 0.0 | 39.58 | 7.05 |
| `jitter_20ms_5ms` | `sr-arq` | 100.0% | 354.2 | 8.3 | 0.0 | 42.41 | 45.93 |
| `jitter_20ms_5ms` | `hybrid-fec` | 100.0% | 342.3 | 7.7 | 7.7 | 39.92 | 53.17 |
| `reorder_25pct` | `stopwait` | 100.0% | 1,169.3 | 0.0 | 0.0 | 19.83 | 14.74 |
| `reorder_25pct` | `sr-arq` | 100.0% | 165.7 | 0.0 | 0.0 | 20.19 | 98.03 |
| `reorder_25pct` | `hybrid-fec` | 100.0% | 165.2 | 0.0 | 1.0 | 19.86 | 109.97 |
| `burst_loss_15pct` | `stopwait` | 100.0% | 722.3 | 18.3 | 0.0 | 0.22 | 41.09 |
| `burst_loss_15pct` | `sr-arq` | 100.0% | 269.3 | 24.3 | 0.0 | 0.11 | 74.64 |
| `burst_loss_15pct` | `hybrid-fec` | 100.0% | 1,636.9 | 27.0 | 3.7 | 0.13 | 60.67 |

*Note on `burst_loss_15pct`:* One `hybrid-fec` trial encountered consecutive burst drops on a retransmitted packet triggering exponential RTO backoff (`4,488.6 ms` tail), illustrating why 1-in-4 single-parity XOR-FEC recovers isolated drops in 0 RTT (`3.7` mean repairs) while multi-packet bursts fall back to ARQ.

### Final Verification Summary (Dec 30, 2026)
- **10 Production Protocol/Transport Upgrades Verified:** Dual-stack `AF_INET6` IPv6/IPv4 listeners, HTTP Byte-Range `206`/`416` (`sendfile(fd, &offset)` & RAM cache), `If-Modified-Since` `304`, CORS `OPTIONS` `204`, RFC 7807 `application/problem+json` API errors + `X-Request-ID`, `X-RateLimit-*`/`Retry-After` `429` headers, opt-in `--autoindex`, raw RFC 1035 binary UDP wire DNS (`--dns-udp` & `?resolver=`), RUDP 3-DupACK Fast Retransmit (`RFC 5681`), and live socket packet trace (`GET /api/rudp/trace`).
- `make release && make test`, `make asan && make test`, `make ubsan && make test`: **18/18** `test_suite.py` groups + `review3.py` + **4/4** `analyzer_integration.py` passed (`0` errors).
- `make release && make valgrind`: **11/11** groups passed, `299 allocs, 299 frees, 1,589,332 bytes`, **`0` leaks, `0` errors**.
- **Real-Browser Playwright QA:** Verified `/`, `/status`, `/MiniServe_Analyzer.html` (4 tabs, 6 topology nodes, packet inspector, XOR worksheet, live `/api/events`, live `/api/rudp/trace`, dual charts, Viva Demo Mode, `Range 206`, `OPTIONS 204`, **9/9** smoke checks, diagnostic bundle + JSON exports) against live `./bin/miniserve` (`0` console/page errors).
