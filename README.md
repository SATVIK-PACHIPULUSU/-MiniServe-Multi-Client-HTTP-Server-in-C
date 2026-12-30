# MiniServe v2.0 — Adaptive Event-Driven HTTP/1.1 Server in C

**Official Course Project Title:** `MiniServe: Multi-Client HTTP Server in C`  
**Implementation Artifact:** `MiniServe v2.0` (C11, Linux / WSL2)  
**Course:** Computer Networks & Network Programming (CNNP — `25CS2208E`)  
**Institution:** KL University Hyderabad (B.Tech CSE, Section A7, Group G-1)  
**Supervisor:** Prof. (Dr.) P. Lalitha Surya Kumari  
**Team:** Satvik Pachipulusu (`2510030227`) • Konda Venkata Srinath (`2510030106`) • Padmavati Kovvali (`2510030085`)

---

## Network Analysis Lab

Open **Network Analyzer** from the homepage, or visit `http://127.0.0.1:8080/MiniServe_Analyzer.html` after starting the server with `-r ./www`.

- **Interactive 6-Node Topology:** Selectable Client, `tc netem` Channel, `epoll`/`poll` Edge & Security, Static Cache/`sendfile`, Async `eventfd` DNS, and Hybrid RUDP+FEC nodes with live C11 telemetry binding.
- **Packet Simulator & Wire Inspector:** Deterministic seeded loss across Stop-Wait, Selective Repeat, and Hybrid XOR-FEC (`K=4`), clickable 24-frame wire header inspector (`rudp_packet_t`), protocol comparison table, and interactive XOR parity recovery worksheet.
- **Live Analyzer & Instrumented Trace Visualizer:** Dual real-time charts (sampled `req/s` + `KB/s` throughput, and Avg + P95 latency), cache/DNS/security/429/RUDP counters, actual server request/response traces from `GET /api/events`, and real RUDP socket wire frames (`TX`/`RX`/`DROP`/`FEC_REC`/`FAST_RTX`) from `GET /api/rudp/trace` (both disabled with `403` under `--strict-security`), plus single-click Full Diagnostic Bundle JSON export.
- **Measured Benchmarks & Retransmission Analysis:** Recorded `wrk` HTTP benchmarks (`benchmarks/review3-20261228-060530/`) and 36 live `tc netem` trials (`benchmarks/netem.1vVQjj/`) including corrected 15% Markov burst loss.
- **Diagnostics & Viva Demo Mode:** Interactive HTTP (`GET`/`HEAD`/`OPTIONS`), Byte-Range (`206`), DNS (`getaddrinfo` + raw RFC 1035 UDP `?resolver=`), serve-stale probes, live UDP burst launcher, 9-check browser smoke suite, JSON exports, and a 6-step guided Viva walkthrough.

The educational simulator uses ideal acknowledgements, round-based retries, and simplified parity; live telemetry (`/api/status`, `/api/events`, `/api/rudp/trace`, `/metrics`) comes directly from instrumented C11 server atomics and socket ring buffers (never fabricated packet captures).

Run `make release && make test` on Linux/WSL to verify `test_suite.py` (18 groups), `review3.py`, and `analyzer_integration.py` across `poll` and `epoll` with caching enabled and disabled. Real-browser Playwright QA was also verified directly against the running C11 server (`http://127.0.0.1:18888/MiniServe_Analyzer.html`).

## 1. Architecture & Integrated Capabilities

`MiniServe v2.0` unifies five core systems-engineering mechanisms plus ten production-grade protocol/transport extensions into one compact C11 codebase (`src/*.c`, `include/*.h`):

1. **Dual-Stack Dual-Backend Event Loop (`AF_INET6` IPv6/IPv4, `-m epoll | -m poll`) + `SO_REUSEPORT` + LRU/mtime Cache:**
   - Binds dual-stack IPv6/IPv4 (`IPV6_V6ONLY=0` with IPv4 fallback), switches between Linux `epoll` (`O(1)`) and POSIX `poll` (`O(N)`), supports `SO_REUSEPORT` `fork()` workers (`-w`) with lock-free `MAP_SHARED` atomics, `writev()`, `sendfile(fd, &offset)` byte-range streaming (`206`/`416`), `ETag`/`If-Modified-Since` `304`, `OPTIONS` `204` CORS preflight, and opt-in `--autoindex` directory HTML (disallowed in `--strict-security`).
2. **Hardened HTTP/1.1 State Machine, Rate Limiting & RFC 7807 API Diagnostics:**
   - Handles non-blocking partial TCP `recv()` / `writev()` (`EAGAIN`/`EWOULDBLOCK`) and iterative Keep-Alive pipelining.
   - Enforces Slowloris partial-header deadlines (`408`), load-conditioned idle Keep-Alive timeouts ($T_{\text{eff}} = \max(1000\text{ ms}, T_{\text{base}}(1 - 0.75\rho))$), strict RFC 9112 parsing (`400`/`414`/`405`), `CWE-444` smuggling rejection, `CWE-22` `realpath()` + `open(O_NOFOLLOW)`, `CWE-117` log sanitization, `X-Request-ID`, `X-RateLimit-*` / `Retry-After` (`429`), `--max-conns` `503` backpressure, and RFC 7807 `application/problem+json` on `/api/*` errors.
3. **Async `eventfd` DNS Pool + RFC 1035 Binary UDP Wire Stub (`--dns-udp` / `?resolver=`):**
   - Offloads cache-miss `getaddrinfo()` (RFC 3493) calls cleanly off the loop (`conn_id` FD-reuse protection + 15 s `504` timeout), caches failures for `5 s`, applies RFC 8767 Serve-Stale (`300 s`, configurable `--dns-ttl`), and provides a zero-dependency RFC 1035 UDP DNS packet encoder/parser (`A`/`AAAA` with `0xC0` pointer compression).
4. **UDP Reliable Transport Testbed: Stop-Wait | SR-ARQ | Hybrid XOR-FEC (`K=4`) + 3-DupACK Fast Retransmit:**
   - Validates FNV-1a checksums (`bad_packets`), RFC 1982 wraparound, RFC 5681 3-DupACK Fast Retransmit (`fast_retransmits`), duplicate-ACK & out-of-order telemetry, RFC 6298 + RFC 9002 RTT gating, 0-RTT XOR parity recovery, and live `128`-slot socket frame tracing (`/api/rudp/trace`).
5. **Embedded Live Telemetry (`/status`, `/api/status`, `/api/events`, `/api/rudp/trace` & Prometheus `/metrics`):**
   - HTML UI, structured JSON, server-side latency histogram (`P50`/`P90`/`P95`/`P99` upper bounds), and Prometheus `text/plain` `/metrics`.

---

## 2. Directory Layout

```text
MiniServe/
├── include/       # Public module headers (miniserve.h, server.h, http.h, dns.h, rudp.h)
├── src/           # C11 implementation (main.c, server_epoll.c, http.c, dns.c, rudp.c)
├── tests/         # 17-group automated verification, raw FEC math & benchmark suite (test_suite.py)
├── www/           # Static web root (index.html, app.js, style.css, sample.txt, payload_64k.txt)
├── benchmarks/    # Reproducible CSV/JSON outputs (miniserve_bench_results.*, rudp_bench_results.csv)
├── logs/          # Verification & benchmark logs (bench_v2_final.log, test_asan_v2.log, test_valgrind_v2.log)
├── docs/          # Literature survey, audit, benchmark report, IEEE paper draft, viva Q&A
├── bin/           # Compiled executable (created by make)
├── Dockerfile     # Two-stage Ubuntu 24.04 C11 container build (:8080 TCP, :8081 UDP)
├── Makefile       # C11 (-Wall -Wextra -Werror -MMD -MP) release, debug, asan, ubsan, test, bench, valgrind
└── CODE_WALKTHROUGH.md
```

---

## 3. Build, Run & Verification (WSL2 / Linux)

```bash
# 1. Build targets (-std=c11 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L -D_XOPEN_SOURCE=700)
make              # Optimized -O2 release binary (./bin/miniserve)
make debug        # Debug symbols (-g -O0 -DMINISERVE_DEBUG)
make asan         # AddressSanitizer + UndefinedBehaviorSanitizer
make ubsan        # UndefinedBehaviorSanitizer only

# 2. Run server (HTTP :8080, UDP RUDP :8081, epoll backend, adaptive timeouts)
./bin/miniserve -p 8080 -u 8081 -r ./www -m epoll -t 10 --header-timeout 3

# Optional flags: --no-cache, --autoindex, --dns-ttl <sec>, --ip-rate <rps>, -w <workers>, -q | -v
# Standalone raw RFC 1035 wire UDP DNS query & RUDP burst client:
./bin/miniserve --dns-udp 1.1.1.1 example.com
./bin/miniserve --rudp-client 127.0.0.1 8081 --count 80 --loss 20 --rudp-mode hybrid-fec

# 3. Automated test & benchmark suite
make test         # 18 functional, Range/IMS/OPTIONS, RFC 1035 DNS, XOR-FEC, Fast-RTX & multi-worker groups
make bench        # Full multi-trial averaged HTTP + RUDP benchmark suite -> benchmarks/
make valgrind     # Full Memcheck leak & invalid-memory verification
```

---

## 4. Verified Results Summary (WSL2 `6.6.87.2`, GCC `15.2.0`, glibc `2.43`)

- **Test Suite (`make release && make test`, `make asan && make test`, `make ubsan && make test`, `make valgrind`):**
  - Release, ASan & UBSan: **18/18** `test_suite.py` groups + `review3.py` (`poll`/`epoll`, quotas, `sendfile`, coalesced DNS) + **4/4** `analyzer_integration.py` configs (`poll`/`epoll`, cached/`--no-cache`, `Range 206`, `OPTIONS 204`, `/api/events`, `/api/rudp/trace`, `/api/dns`, `/api/rudp/test`, `/metrics`) passed with `0` sanitizer errors.
  - Valgrind (`valgrind-3.26.0`, `--leak-check=full`): **11/11** groups passed, `299 allocs, 299 frees, 1,589,332 bytes allocated`, `in use at exit: 0 bytes in 0 blocks`, **`ERROR SUMMARY: 0 errors from 0 contexts`**.
- **Review-3 `wrk` Loopback Suite (`benchmarks/review3-20261228-060530/`):**
  - Peak cached throughput: **50,858.03 req/s** (`/sample.txt`, 50 clients) vs. **157.06 req/s** (`--no-cache` on `/mnt/e` 9P) and **29,067.43 req/s** cached vs. **16,493.59 req/s** (`--no-cache`) on `/tmp`.
  - Keep-Alive vs. `Connection: close` (100 clients): **47,857.94** vs. **16,382.90 req/s** (**2.92×**).
  - Per-IP quota isolation (`--ip-limit 64`): **50/50** legitimate HTTP `200` responses during `800` idle connections from `127.0.0.2`.
- **Corrected Live `tc netem` Transport Suite (`benchmarks/netem.1vVQjj/`, `unshare -r -n`, 36 valid trials):**
  - With Karn-safe `first_send_us` RTT tracking in `src/rudp.c` and corrected `gemodel 10% 50% 90% 0%` burst loss in `scripts/netem_bench.sh`, **2,160 / 2,160** messages (100.0%) were delivered across `delay_20ms`, `jitter_20ms_5ms`, `reorder_25pct`, and `burst_loss_15pct` (`delay_20ms` spurious `sr-arq`/`hybrid-fec` retransmissions dropped from `60` to `8`, true SRTT `40.7 ms`).

Detailed reports: [`CODE_WALKTHROUGH.md`](CODE_WALKTHROUGH.md), [`docs/06_Engineering_Audit_Security_and_Benchmark_Report.md`](docs/06_Engineering_Audit_Security_and_Benchmark_Report.md), [`docs/07_Demo_Runbook_and_Viva_QA.md`](docs/07_Demo_Runbook_and_Viva_QA.md), [`docs/08_Advanced_Enhancement_Evaluation_and_Roadmap.md`](docs/08_Advanced_Enhancement_Evaluation_and_Roadmap.md).
