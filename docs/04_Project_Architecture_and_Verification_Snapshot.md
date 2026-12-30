# MiniServe v2.0: Architecture & Verification Snapshot

**Official Course Project:** `MiniServe: Multi-Client HTTP Server in C`  
**Course:** CNNP (`25CS2208E`) | **KL University Hyderabad** | **Section A7, Group G-1**  
**Supervisor:** Prof. (Dr.) P. Lalitha Surya Kumari

---

## 1. System Architecture Diagram & Summary

```mermaid
flowchart LR
    C["Dual-Stack TCP/UDP Clients<br/>(IPv6/v4 · wrk · Analyzer)"] --> E["Dual-Stack Event Loop & Sec<br/>(epoll/poll · REUSEPORT · 429 · CWE-22/444)"]
    E -->|"Small <=64KiB / 206 / 304"| SC["16-Slot LRU RAM Cache<br/>(writev · ETag/IMS · OPTIONS 204)"]
    E -->|"Large >64KiB / Range / --no-cache"| SF["Zero-Copy sendfile(&off)<br/>(O_NOFOLLOW · 16 MiB · --autoindex)"]
    E -->|"/api/dns (?resolver=)"| DNS["eventfd DNS Pool + RFC 1035 UDP<br/>(A/AAAA Wire · Neg + RFC 8767 Stale)"]
    U["Dual-Stack UDP :8081 / netem"] --> RUDP["Hybrid RUDP + K=4 XOR-FEC<br/>(3-DupACK Fast RTX · Karn RTT)"]
    E & DNS & RUDP --> OBS["Atomic MAP_SHARED Telemetry<br/>(/api/status · /api/events · /api/rudp/trace · /metrics)"]
```

1. **Dual-Stack Non-Blocking Event Loop (`AF_INET6` IPv6/IPv4, `-m epoll | -m poll`) + `SO_REUSEPORT` (`-w`) + Static Cache + `sendfile(&offset)`:** Eliminates cross-OS 9P syscalls in WSL2 (`50,858.03 req/s` cached vs. `157.06 req/s` uncached on `/mnt/e`; `29,067.43` vs. `16,493.59 req/s` on `/tmp`, 0 errors) and supports HTTP Byte-Range (`206`/`416`), `If-Modified-Since` (`304`), `OPTIONS` (`204`), and opt-in `--autoindex`.
2. **Adaptive Connection Control, Security & RFC 7807 Problem JSON:** 4-stage reaper enforcing Slowloris `408`, stalled DNS `504`, write stalls, and load-scaled Keep-Alive timeouts, plus `CWE-22`/`444` guards, `X-Request-ID`, `X-RateLimit-*` / `Retry-After` `429`, `--max-conns` `503`, and RFC 7807 `application/problem+json` API errors.
3. **Non-Blocking 2-Thread `eventfd` DNS Pool + Raw RFC 1035 UDP Wire Resolver:** Offloads and coalesces `getaddrinfo()` misses (`conn_id` FD-reuse protection + `300 s` RFC 8767 Serve-Stale), and adds a zero-dependency RFC 1035 binary UDP DNS client (`--dns-udp` CLI & `/api/dns?resolver=`).
4. **Hybrid SR-ARQ ($W=8$) + Block XOR-FEC ($K=4$) + 3-DupACK Fast Retransmit:** Recovers 1-in-4 block drops in **0 RTT**, triggers RFC 5681 Fast Retransmit on 3 duplicate ACKs, validates FNV-1a checksums, and guards RTT/RTO via Karn-safe `first_send_us`.
5. **Interactive Network Analysis Lab (`/MiniServe_Analyzer.html`):** Combines seeded simulation, live `/api/status` + `/api/events` + `/api/rudp/trace` visualizers, `Range 206`/`OPTIONS 204`/UDP DNS probes, 9/9 live smoke checks, recorded `wrk`/`netem` benchmarks, and Viva Demo Mode.

---

## 2. Final Post-Hardening Verification (Dec 30, 2026 — WSL2 `6.6.87.2`, GCC `15.2.0`, glibc `2.43`)

- **Build (`make release` / `debug` / `asan` / `ubsan`):** `-std=c11 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L -D_XOPEN_SOURCE=700 -MMD -MP` — **0 warnings, 0 errors**.
- **Automated Tests (`make release && make test`, `make asan && make test`, `make ubsan && make test`):** **18/18** `test_suite.py` groups + `review3.py` (`poll`/`epoll`, rate/conn limits, `sendfile`, coalesced DNS) + **4/4** `analyzer_integration.py` configs passed with `0` sanitizer errors.
- **Valgrind (`valgrind-3.26.0`, `make valgrind`):** **11/11 groups passed**, `299 allocs, 299 frees, 1,589,332 bytes allocated`, `in use at exit: 0 bytes in 0 blocks`, **`ERROR SUMMARY: 0 errors from 0 contexts`**.
- **Real-Browser Playwright QA (`1440×900` & `390×844`):** Verified `/`, `/status`, `/MiniServe_Analyzer.html`, 6-node topology, Viva Demo Mode, frame/wire inspector, XOR worksheet, live `/api/events` & `/api/rudp/trace` tables, dual charts, bundle/JSON exports, `Range 206`, `OPTIONS 204`, and **9/9** smoke checks against live `./bin/miniserve` with `0` console/page errors.
- **Corrected Live `tc netem` Transport Runs (`benchmarks/netem.1vVQjj/`, 36 valid trials, 60 pkts/trial):** **2,160 / 2,160 (100.0%)** delivered across `delay_20ms` (`srtt` `40.7 ms`, `8` initial-window retransmissions in `sr-arq`/`hybrid-fec`), `jitter_20ms_5ms`, `reorder_25pct`, and `burst_loss_15pct` (`gemodel 10% 50% 90% 0%`, `3–4` 0-RTT FEC recoveries per `hybrid-fec` trial).
