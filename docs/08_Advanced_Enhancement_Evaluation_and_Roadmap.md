# MiniServe v2.0 — Advanced Enhancement Evaluation, Threat Model & Prioritized Roadmap

**Course Project:** `MiniServe: Multi-Client HTTP Server in C` (`25CS2208E`)  
**Baseline Evaluated:** `MiniServe v2.0` (`2,996` C lines across `5` `.h` + `5` `.c` files, `15/15` tests & `valgrind` `0` leaks passing)  
**Target Platform Checked:** `Linux 6.6.87.2-microsoft-standard-WSL2` (`gcc 15.2.0`, `glibc 2.43`, `/usr/sbin/tc` + `sch_netem.ko` present, `<zlib.h>` absent, `<liburing.h>` absent)

---

## 1. Existing vs. Candidate Feature Inventory (Baseline Audit)

| Area | Already Implemented in `MiniServe v2.0` | Not Yet Implemented (Evaluated Below) |
|---|---|---|
| **HTTP Server** | HTTP/1.1 GET/HEAD, iterative Keep-Alive pipelining, 10 MIME types, 16-slot 5s static cache (`--no-cache`), strict `CWE-444`/`Host`/`414`/`405 Allow` | Conditional GET (`ETag` / `Last-Modified` -> `304`), `Range` (`206`), `gzip` (no `zlib.h`), runtime-configurable `MAX_CONNS`/`MAX_REQ_SIZE`, per-IP rate/conn limits |
| **TCP & UDP** | `TCP_NODELAY`, `MSG_MORE`, `503` FD-limit backpressure, Stop-Wait \| SR-ARQ (`W=8`) \| XOR-FEC (`K=4`), RFC 6298 RTO, RFC 9002 RTT gating, `bad_packets` | `SO_KEEPALIVE`, `SO_SNDBUF`/`RCVBUF` tuning, graceful drain on `SIGTERM`, RUDP sequence wraparound guard, dup-ACK/reordering telemetry, runtime-configurable `W`/`RTO`, `tc netem` harness |
| **DNS** | 2-thread `getaddrinfo()` + `eventfd`, `conn_id` race guard, 64-slot mutex cache, `--dns-ttl`, RFC 8767 Serve-Stale, `504` stall timeout | Negative caching (`EAI_NONAME`), in-flight query coalescing, DNS latency histogram, `MAX_DNS_QUEUE` rejection metric |
| **Security** | `CWE-22` (`realpath` + `O_NOFOLLOW`), `CWE-444` (`CL`/`TE`/obs-fold/space-before-`:`), Slowloris `408`, 16 MiB cap, `json_escape` | Per-IP rate/conn quotas, OWASP HTTP security headers (`nosniff`, `X-Frame-Options`), log-injection sanitization (`\r`/`\n` stripping), redacted error mode |
| **Performance** | Bounded 16-slot static RAM cache eliminating WSL2 9P syscalls | `writev()` header+body vector send, `sendfile()` uncached path, cache `mtime`/inode validation + strict LRU, `malloc`-free connection pool, `timerfd`/heap timers, `io_uring` |
| **Observability** | `MS_LOG()` levels (`-q`/`-v`), `/status` HTML UI, `/api/status` JSON metrics | Latency histogram buckets (`P50`/`P90`/`P95`/`P99` in C), Prometheus `/metrics` endpoint, event-loop iteration/RSS telemetry inside server, protected monitoring option |

---

## 2. Section-by-Section Technical Feasibility & Architectural Evaluation

### 2.1 Advanced HTTP Server Features (Section 1)
- **Conditional GET (`ETag` / `Last-Modified` → `304 Not Modified`) — Category A:** Computing weak/strong `ETag` (`"<ino>-<size>-<mtime>"`) from `struct stat` cached alongside static assets enables true `304` responses (0 body bytes sent) and prevents 5s cache staleness on modified files. Zero external libraries; tiny regression risk (`http.c`).
- **`writev()` Vectored Header+Body Transfer — Category A:** Replaces two `send()` syscalls (`resp_hdr` + `resp_body`) + `MSG_MORE` toggle with single-syscall `writev()` (`<sys/uio.h>`, already present in glibc), improving partial-write accounting.
- **Configurable `MAX_CONNS`, `MAX_REQ_SIZE` & Per-IP Quotas — Category B:** Exposing runtime CLI caps (`--max-conns`, `--max-per-ip`, `--rate-limit`) plus a lightweight token-bucket / IP counter table strengthens DoS resistance cleanly without altering hot-path HTTP grammar.
- **HTTP Byte-Range Requests (`Range: bytes=...` → `206` / `416`) — Category B:** Demonstrates practical partial-content transfer (`Content-Range`) cleanly for static assets in ~80 LOC, but increases response state complexity slightly.
- **Gzip Compression (`zlib`) & HTTP/2 / HTTP/3 — Category E (Rejected):** `/usr/include/zlib.h` is **absent** in the target Ubuntu/WSL2 environment (breaks zero-dep `make`), and HTTP/2/HTTP/3 QUIC would triple codebase size cleanly beyond an instructional C11 scope.

### 2.2 Advanced Networking & `tc netem` Simulation (Section 2)
- **TCP Lifecycle Tuning (`SO_KEEPALIVE`, Graceful Draining) — Category A/B:** Adding `SO_KEEPALIVE` (`TCP_KEEPIDLE`/`INTVL`/`CNT`) catches silent half-open peer drops; adding a bounded **graceful shutdown drain phase** (close listening `tcp_fd` on `SIGINT`/`SIGTERM`, finish in-flight `CONN_WRITE_RESP`/`CONN_WAIT_DNS` up to 2s) prevents mid-response RSTs.
- **UDP Protocol Hardening (Wraparound, Duplicate ACK Telemetry, Runtime `-W` / `--rto-ms`, Paced Rate) — Category A/B:** Guarding 32-bit `seq_num` wraparound via modular serial arithmetic `(int32_t)(a - b)` (RFC 1982), counting duplicate ACKs and out-of-order arrivals explicitly, and exposing window size / initial RTO via CLI enables reproducible transport ablation experiments.
- **`tc netem` Network Simulation Harness — Category B:** Confirmed `/usr/sbin/tc` and `sch_netem.ko` exist in WSL2 `6.6.87.2`. A standalone reproducible script (`scripts/netem_bench.sh` with `--dry-run` fallback) can sweep kernel-level delay (`20ms`), jitter (`±5ms`), reordering (`25%`), bandwidth (`tbf 1mbit`), and Gilbert-Elliott burst loss—always cleanly resetting `tc qdisc del dev lo root` on exit trap. *(Note: requires `CAP_NET_ADMIN` / `sudo` in Linux; keep `rudp.c`'s unprivileged probabilistic drop fallback intact.)*

### 2.3 Advanced DNS Features (Section 3)
- **Negative DNS Caching & In-Flight Query Coalescing — Category B:** Caching failed `EAI_NONAME` lookups for a short negative TTL (e.g., `5s`) prevents repeated worker blocking on typo/scanner domains; coalescing concurrent `/api/dns?host=example.com` misses avoids duplicate `getaddrinfo()` threads.
- **DNS Latency Percentile Tracking & Strict Separation — Category A:** Track min/mean/P95/P99 DNS lookup latency directly in `server_metrics_t`. Keep clear separation: MiniServe uses asynchronous `getaddrinfo()` (RFC 3493) + RFC 8767 Serve-Stale cache, **not** raw RFC 1035 wire packets or DNS-over-QUIC.

### 2.4 Security Threat Model & Controls (Section 4)

| Threat / Attack Vector | OWASP / CWE Reference | Current Defense | Proposed Additional Control |
|---|---|---|---|
| Directory Traversal & Symlink TOCTOU | `CWE-22`, OWASP A01 | `realpath()`, `..`/`\`/`%00` block, `open(O_NOFOLLOW)` | Canonical `ETag`/`stat` check + verify `S_ISDIR` returns `index.html` or `403` (never directory listing!) |
| Request Smuggling & Header Desync | `CWE-444`, RFC 9112 | Line-by-line parser, `CL+TE`, obs-fold, pre-`:` space, `Host` check | Configurable `--max-req-bytes` (`431`) + strict header-count cap (e.g. `64` headers) |
| Slowloris & Resource Exhaustion | `CWE-400`, `CWE-770` | `408` header deadline, `eff_ka_ms`, `503` at `MAX_CONNS`, `16 MiB` cap | **Per-IP max connections** + **token-bucket request-rate limit (`429 Too Many Requests`)** |
| Log Injection & Info Disclosure | `CWE-117`, `CWE-200`, OWASP A05 | `/api/status` has no paths/secrets | Sanitize non-ASCII/CRLF (`CWE-117`) in `MS_LOG()`, add `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `--strict-security` hiding `Server:` version & gating `/api/status` + `/api/rudp/test` via loopback/token |

### 2.5 Performance Optimization (Section 5)
- **Evaluated Strong Wins:** `writev()` (eliminates header+body dual `send()` syscall), cache `mtime`+strict LRU eviction (prevents 5s stale edits + better hit ratio under >16 files), pre-allocated `http_conn_t` slab/pool (eliminates per-connection `calloc`/`free` fragmentation under high churn), and `sendfile()` strictly for `--no-cache` or oversized `>64 KB` disk transfers (since RAM cache already avoids 9P/disk syscalls for hot assets!).
- **Rejected / Deferred:** Full `io_uring` backend (Category D — `<liburing.h>` missing, high kernel/code risk at `N <= 1024` where `epoll` already saturates loopback), custom heap timers (Category C — linear `MAX_CONNS=1024` reaper runs only every 500 ms taking microseconds).

### 2.6 Observability, Fault Tolerance & Testing (Sections 6–9)
- **Observability (Category A/B):** Add lightweight log-space latency histogram buckets in `server_metrics_t` (`<=0.5, 1, 2, 5, 10, 25, 50, >50 ms`) + `GET /metrics` Prometheus text exposition + event-loop iteration & `/proc/self/statm` RSS reporting + optional loopback-only/bearer guard on `/status`, `/api/status`, `/metrics`.
- **Advanced Testing (Category A/B):** Add standalone **libFuzzer/randomized HTTP parser fuzzer harness** (clean compile target `make fuzz` / deterministic Python mutation fuzzer driving 1,000+ malformed HTTP/UDP inputs), repeated 1,000-conn churn FD-leak test (`ls /proc/<pid>/fd`), and `CONN_WAIT_DNS` worker saturation test.
- **Architecture (Section 9):** Keep the existing clean 5-module layout (`main`, `server_epoll`, `http`, `dns`, `rudp`); extract small helpers cleanly inside modules rather than fragmenting into 12+ files.

---

## 3. Research-Worthy Comparative Experiment Designs (Section 10)

All hypotheses below are planned experiments—**not yet executed** unless marked in existing benchmarks (`06_Engineering_Audit_Security_and_Benchmark_Report.md`):

| # | Research Question | Hypothesis | Independent / Dependent / Controlled Vars | Setup & Expected Limitation |
|---|---|---|---|---|
| **E1** | How does `epoll` vs. `poll` scale from 0 to 1,000 idle Keep-Alive sockets? | `poll` RPS drops monotonically as `pollfd[]` grows while `epoll` stays near-flat. | **IV:** backend (`epoll`, `poll`), `N_idle ∈ {0,100,300,600,900}` **DV:** RPS, P99, CPU% **CV:** 20 active clients, cached 132 B. | Needs `ulimit -n >= 2048`; Python client shares loopback NIC. |
| **E2** | RAM cache vs. `--no-cache` buffered `read()` vs. `--no-cache sendfile()`? | On disk/9P, cache dominates; on native `tmpfs`/larger payloads, `sendfile()` approaches cached zero-copy speed. | **IV:** transfer mode × payload (`132 B`, `64 KB`, `1 MB`) × FS (`9P /mnt/e` vs `/tmp ext4/tmpfs`). **DV:** MB/s, CPU%, syscalls (`strace -c`). | WSL2 9P exaggerates disk penalty compared to bare-metal NVMe. |
| **E3** | Keep-Alive enabled vs. disabled (`Connection: close`) under concurrency? | Keep-Alive cuts TCP 3-way handshake & TIME_WAIT churn, boosting throughput `>2×`. | **IV:** Keep-Alive on vs. off, concurrency `10..100`. **DV:** RPS, TCP conns, P99. | Loopback ephemeral ports can hit `TIME_WAIT` exhaustion under `Connection: close`. |
| **E4** | Async `eventfd` DNS cache enabled vs. uncached concurrent lookups? | Uncached `getaddrinfo()` saturates worker threads under bursts; cache keeps latency `<0.5 ms`. | **IV:** cached vs. uncached DNS misses, 16 concurrent threads. **DV:** RPS, P50/P99 latency, HTTP interference. | Local `/etc/hosts` resolves fast; requires upstream delay or `tc netem` for realism. |
| **E5** | Stop-Wait vs. SR-ARQ vs. Hybrid XOR-FEC under random vs. `tc netem` burst loss? | Hybrid XOR-FEC excels under uniform `5%–30%` loss, whereas burst loss (`>=2` consecutive drops) degrades FEC back toward SR-ARQ. | **IV:** mode × loss pattern (uniform vs. burst/reorder via `tc netem`). **DV:** completion ms, retrans, 0-RTT FEC, `SRTT`. | Single-parity $K=4$ cannot solve burst runs $\ge 2$ without interleaving. |
| **E6** | Adaptive load-scaled Keep-Alive vs. fixed 10s Keep-Alive under slow-idle flood? | Adaptive shrinking reaps idle sockets earlier above 50% capacity, keeping slots open for genuine clients. | **IV:** adaptive reaper vs. fixed `-t 10` under `800` idle + `50` active clients. **DV:** `rejected_conns` (`503`), active slot availability. | Loopback tests require separate IP/port bindings carefully below `MAX_CONNS`. |

---

## 4. Prioritized Enhancement Recommendation Table (Section 11)

| Feature | Technical Benefit | Academic Value | Difficulty | Regression Risk | Dependencies | Priority Class |
|---|---|---|---|---|---|---|
| **Conditional GET (`ETag` + `Last-Modified` + `304`) + Cache `mtime`** | Prevents stale 5s cache & cuts repeat traffic bytes to zero | Standard RFC 9110 caching semantics | Low | Low | `http.c` | **A — Essential** |
| **`writev()` Vectored HTTP Response + `strace` Verification** | Merges header+body syscalls into 1 `writev()` call | Classic OS syscall optimization | Low | Low | `server_epoll.c`, `<sys/uio.h>` | **A — Essential** |
| **Prometheus `/metrics` + Server Latency Histogram (`P50/P90/P95/P99`)** | Machine-readable telemetry & real-time latency percentiles | Systems observability best practice | Low | Very Low | `miniserve.h`, `http.c` | **A — Essential** |
| **Security Hardening: OWASP Headers, Log Sanitization (`CWE-117`), Error Redaction & Graceful Shutdown Drain** | Prevents log injection, MIME sniffing, info leaks & RST on shutdown | Directly maps to OWASP / CWE rubric | Low–Med | Low | `http.c`, `server_epoll.c`, `main.c` | **A — Essential** |
| **Randomized Input / Mutation Fuzzing & FD-Leak Churn Tests** | Exercises parser edge cases & long-run FD stability | Proves memory/parser robustness | Low | None | `tests/test_suite.py` | **A — Essential** |
| **RUDP Enhancements: Sequence Wraparound, Dup-ACK/Reorder Counters, Configurable `-W` / `--rto-ms`** | Enables deeper transport experiments & wraparound correctness | Strong CNNP transport depth | Low–Med | Low | `rudp.h`, `rudp.c`, `main.c` | **B — High-Value** |
| **Per-IP Conn Quota + Token-Bucket Rate Limit (`429`)** | Mitigates single-source DoS / connection-table exhaustion | Practical L7 DDoS mitigation | Medium | Low–Med | `server_epoll.c`, `http.c` | **B — High-Value** |
| **`sendfile()` Fallback (`>64 KB` / `--no-cache`) + `tc netem` Script** | True zero-copy comparison & real kernel delay/jitter/burst sweeps | Enables Experiments E2 & E5 | Medium | Low | `server_epoll.c`, `tc` (`root`) | **B — High-Value** |
| **Negative DNS Caching + Query Coalescing** | Avoids repeated lookups for NXDOMAIN / concurrent storms | Strengthens DNS subsystem | Medium | Medium | `dns.c` | **B — High-Value** |
| **HTTP `Range` (`206 Partial Content`) + Connection Slab Pool** | Supports resumable downloads & zero-alloc hot loops | Good systems polish | Medium | Medium | `http.c`, `server_epoll.c` | **C — Optional** |
| **Optional `io_uring` Backend / Raw RFC 1035 DNS Stub** | Cutting-edge async kernel queue / wire protocol | High research complexity | High | High | `<liburing.h>`, DNS parser | **D — Future Research** |
| **HTTP `gzip`, HTTP/2, HTTP/3 QUIC, 12-File Split Refactor** | Compression/multiplexing or cosmetic module fragmentation | Over-engineering / uninstalled `zlib` | Very High | High | `zlib1g-dev`, TLS 1.3 | **E — Not Recommended** |

---

## 5. Implementation Status Ledger (Stage A + Stage B Approved & Verified)

Following approval of the Stage A + Stage B plan, the following enhancements were implemented, compiled under `-Wall -Wextra -Werror`, and verified across **17/17 release test groups**, **17/17 ASan+UBSan test groups**, and **11/11 Valgrind Memcheck groups** (`289 allocs, 289 frees, 1,595,962 B`, `0 bytes in 0 blocks`, `0 errors`):

| Feature | Final Status | Verified Evidence / Scope |
|---|---|---|
| **Conditional GET (`ETag` + `Last-Modified` -> `304`) & Cache `mtime`/LRU** | **Implemented & Tested** | `EPOLL`/`POLL` tests assert `ETag` + `Last-Modified` on `/sample.txt`, `If-None-Match` returns `304`, `status_codes["304"] >= 1`. |
| **Vectored `writev()` Header+Body I/O & `SO_KEEPALIVE`** | **Implemented & Tested** | `handle_client_write()` batches headers + body in single `writev()`; `writev_calls >= 1` verified in `/api/status`. |
| **OWASP Security Headers, `--strict-security`, `--max-conns`, `--max-req-bytes`, `CWE-117` Log Sanitizer** | **Implemented & Tested** | Verified `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, version banner redaction (`Server: MiniServe`), header cap `400`, and `503 Service Unavailable` with clean unread-RX drain at 17th concurrent client on `--max-conns 16`. |
| **Prometheus `GET /metrics` & Server Latency Histogram (`P50/P90/P95/P99`)** | **Implemented & Tested** | Verified `miniserve_http_requests_total`, histogram buckets, `_sum`/`_count`, `event_loop_iters`, and `rss_kb` in `/api/status`. |
| **Graceful Shutdown Connection Drain (`<= 1 s`)** | **Implemented & Tested** | Closes listening `tcp_fd` on `SIGINT`/`SIGTERM` and drains in-flight `CONN_WRITE_RESP`/`CONN_WAIT_DNS` sockets cleanly. |
| **RUDP RFC 1982 Wraparound, Dup-ACK/OOO Counters, `--rudp-win` / `--rudp-rto-ms` & `tc netem` Script** | **Implemented & Tested** | Raw OOO/dup-ACK metrics asserted (`server_ooo_pkts >= 1`); 0%–40% 3-trial sweeps (`100.00%` delivery, `hybrid-fec` `416.76 ms` vs `sr-arq` `2,345.38 ms` at 40%); [`scripts/netem_bench.sh`](../scripts/netem_bench.sh) verified via `--dry-run` (live `tc` requires root/`CAP_NET_ADMIN`). |
| **5 s Negative DNS Cache & DNS Latency Metrics** | **Implemented & Tested** | Repeated `nonexistent.miniserve.invalid` returns `"negative_cache": true` and increments `dns.neg_hits >= 1`. |
| **Randomized HTTP/UDP Fuzzing & FD-Leak Churn Tests** | **Implemented & Tested** | `200` malformed HTTP + `80` malformed UDP inputs + `150` connect/close cycles with `/proc/<pid>/fd` leak check (`<= +2` delta) clean under Release, ASan/UBSan, and Valgrind. |
| **Per-IP Rate Limits, `sendfile()`, Connection Slab Pool, `Range` (`206`), DNS Query Coalescing** | **Deferred** | Planned as Category B/C future extensions; not needed for current academic rubric stability. |
| **HTTP `gzip`, HTTP/2, HTTP/3 QUIC, `io_uring`, 12-File Split** | **Rejected / Future** | `<zlib.h>` and `<liburing.h>` absent in environment; HTTP/2/3 out of C11 scope. |
