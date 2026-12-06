# MiniServe v2.0 — Adaptive Event-Driven HTTP/1.1 Server in C

**Official Course Project Title:** `MiniServe: Multi-Client HTTP Server in C`  
**Implementation Artifact:** `MiniServe v2.0` (C11, Linux / WSL2)  
**Course:** Computer Networks & Network Programming (CNNP — `25CS2208E`)  
**Institution:** KL University Hyderabad (B.Tech CSE, Section A7, Group G-1)  
**Supervisor:** Prof. (Dr.) P. Lalitha Surya Kumari  
**Team:** Satvik Pachipulusu (`2510030227`) • Konda Venkata Srinath (`2510030106`) • Padmavati Kovvali (`2510030085`)

---

## 1. Architecture & Integrated Capabilities

`MiniServe v2.0` unifies five core systems-engineering mechanisms into one compact C11 codebase (`src/*.c`, `include/*.h`):

1. **Dual-Backend Event Loop (`-m epoll | -m poll`) + `SO_REUSEPORT` + LRU/mtime Static Cache:**
   - Supports runtime switching between Linux `epoll` (`O(1)`) and POSIX `poll` (`O(N)`), `SO_REUSEPORT` `fork()` workers (`-w`) with lock-free `MAP_SHARED` atomics, `TCP_NODELAY`, `SO_KEEPALIVE`, single-syscall `writev()` header+body transmission, bounded graceful connection drain, and a 16-slot LRU/mtime RAM cache supporting `ETag`/`Last-Modified` -> `304 Not Modified` (bypassable with `--no-cache`).
2. **Hardened HTTP/1.1 State Machine & Adaptive Connection Reaper:**
   - Handles non-blocking partial TCP `recv()` / `writev()` (`EAGAIN`/`EWOULDBLOCK`) and iterative Keep-Alive pipelining.
   - Enforces Slowloris partial-header deadlines (`408`), load-conditioned idle Keep-Alive timeouts ($T_{\text{eff}} = \max(1000\text{ ms}, T_{\text{base}}(1 - 0.75\rho))$), strict RFC 9112 parsing (`400`/`414`/`405`), `CWE-444` smuggling rejection, `CWE-22` `realpath()` + `open(O_NOFOLLOW)`, `CWE-117` log sanitization, OWASP security headers (`nosniff`, `DENY`), `--max-conns` `503` backpressure, and `--strict-security` mode.
3. **Non-Blocking 2-Thread `eventfd` DNS Pool + Negative & RFC 8767 Serve-Stale Cache:**
   - Offloads cache-miss `getaddrinfo()` (RFC 3493) calls cleanly off the loop (`conn_id` FD-reuse protection + 15 s `504` timeout), caches lookup failures for `5 s` (negative cache), and applies RFC 8767 Serve-Stale (`300 s`, configurable `--dns-ttl`). *(Uses local `getaddrinfo()`, not DoQ.)*
4. **UDP Reliable Transport Testbed: Stop-Wait | SR-ARQ | Hybrid XOR-FEC (`K=4`):**
   - Validates FNV-1a checksums (`bad_packets`), RFC 1982 wraparound, duplicate-ACK & out-of-order telemetry, configurable `--rudp-win` / `--rudp-rto-ms`, RFC 6298 + RFC 9002 RTT gating, and 0-RTT 1-in-4 XOR parity recovery, plus `scripts/netem_bench.sh` (`tc netem`).
5. **Embedded Live Telemetry (`/status`, `/api/status` & Prometheus `/metrics`):**
   - HTML UI, structured JSON, server-side latency histogram (`P50`/`P90`/`P95`/`P99` upper bounds), and Prometheus `text/plain` `/metrics`.

---

## 2. Directory Layout

```text
MiniServe/
├── include/       # Public module headers (miniserve.h, server.h, http.h, dns.h, rudp.h)
├── src/           # C11 implementation (main.c, server_epoll.c, http.c, dns.c, rudp.c)
├── tests/         # 15-group automated verification, raw FEC math & benchmark suite (test_suite.py)
├── www/           # Static web root (index.html, style.css, sample.txt, payload_64k.txt)
├── benchmarks/    # Reproducible CSV/JSON outputs (miniserve_bench_results.*, rudp_bench_results.csv)
├── logs/          # Verification & benchmark logs (bench_release.log, test_asan.log, test_valgrind.log)
├── docs/          # Literature survey, audit, benchmark report, IEEE paper draft, viva Q&A
├── bin/           # Compiled executable (created by make)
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

# Optional flags: --no-cache (bypass static RAM cache), --dns-ttl <sec>, -w <workers>, -q | -v
# Standalone RUDP burst test against running server:
./bin/miniserve --rudp-client 127.0.0.1 8081 --count 80 --loss 20 --rudp-mode hybrid-fec

# 3. Automated test & benchmark suite
make test         # 15 functional, security, DNS, XOR-FEC math, epoll/poll & multi-worker groups
make bench        # Full multi-trial averaged HTTP + RUDP benchmark suite -> benchmarks/
make valgrind     # Full Memcheck leak & invalid-memory verification
```

---

## 4. Verified Results Summary (WSL2 `6.6.87.2`, GCC `15.2.0`, glibc `2.43`)

- **Test Suite (`make test`, `make asan`, `make valgrind`):**
  - Release & ASan/UBSan: **17/17 test groups passed** (`0` sanitizer errors, including randomized HTTP/UDP fuzzing, FD-leak churn checks, `ETag`/`304`, `/metrics`, and `--max-conns` `503`).
  - Valgrind (`valgrind-3.26.0`, `--leak-check=full`): **11/11 test groups passed**, `289 allocs, 289 frees, 1,595,962 bytes allocated`, `in use at exit: 0 bytes in 0 blocks`, **`ERROR SUMMARY: 0 errors from 0 contexts`**.
- **Static Cache A/B on WSL2 9P (`/mnt/e`, 2-trial avg, 20 clients):**
  - `/sample.txt` (132 B): **2,686.2 req/s** (`avg 6.65 ms`) cached vs. **134.8 req/s** (`avg 139.90 ms`) `--no-cache` *(speedup reflects eliminating cross-OS 9P filesystem syscalls in WSL2 rather than native ext4)*.
  - `/payload_64k.txt` (65,600 B): **2,337.3 req/s (`146.22 MB/s`)** cached vs. **116.8 req/s (`7.30 MB/s`)** `--no-cache`.
- **`epoll` vs. `poll` Idle-Connection Scaling (20 active clients):**
  - `0` idle: `2,759.8` vs. `2,681.1 req/s`; `100` idle: `2,722.3` vs. `2,604.2 req/s`; `300` idle: **2,711.3** vs. **2,379.4 req/s** (`p99: 21.59` vs. `24.78 ms`, `-12.2%`).
- **RUDP Loss Recovery (`80` pkts/sweep, 3-trial mean across `0%–40%` loss):**
  - `10%` loss: `hybrid-fec` **29.77 ms** (`4.7` retrans, `7.3` 0-RTT FEC) vs. `sr-arq` `75.14 ms` vs. `stopwait` `124.38 ms`.
  - `30%` loss: `hybrid-fec` **181.91 ms** (`19.0` retrans, `9.7` 0-RTT FEC) vs. `sr-arq` `298.14 ms` vs. `stopwait` `1,002.70 ms`.
  - `40%` loss: `hybrid-fec` **416.76 ms** (`41.7` retrans, `7.0` 0-RTT FEC) vs. `sr-arq` `2,345.38 ms` (`64.7` retrans), **100.00%** delivered across all runs.

Detailed reports: [`CODE_WALKTHROUGH.md`](CODE_WALKTHROUGH.md), [`docs/06_Engineering_Audit_Security_and_Benchmark_Report.md`](docs/06_Engineering_Audit_Security_and_Benchmark_Report.md), [`docs/07_Demo_Runbook_and_Viva_QA.md`](docs/07_Demo_Runbook_and_Viva_QA.md), [`docs/08_Advanced_Enhancement_Evaluation_and_Roadmap.md`](docs/08_Advanced_Enhancement_Evaluation_and_Roadmap.md).
