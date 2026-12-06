# MiniServe v2.0: Architecture & Verification Snapshot

**Official Course Project:** `MiniServe: Multi-Client HTTP Server in C`  
**Course:** CNNP (`25CS2208E`) | **KL University Hyderabad** | **Section A7, Group G-1**  
**Supervisor:** Prof. (Dr.) P. Lalitha Surya Kumari

---

## 1. System Architecture Summary

1. **Dual-Backend Non-Blocking Event Loop (`-m epoll | -m poll`) + `SO_REUSEPORT` (`-w`) + Static RAM Cache:** Eliminates cross-OS 9P filesystem `realpath()`/`open()`/`read()` syscalls in WSL2 (`/sample.txt`: **113.3 → 2,722.5 req/s** cached vs. `--no-cache`; `/payload_64k.txt`: **127.0 → 2,547.8 req/s** / **159.39 MB/s**, 0 errors).
2. **Adaptive Connection Control & RFC 9112 Security:** 4-stage reaper enforcing Slowloris `408`, stalled async DNS `504`, write stalls, and load-scaled Keep-Alive timeouts, plus `CWE-22` (`realpath()` + `O_NOFOLLOW`) and `CWE-444` strict line-by-line smuggling guards.
3. **Non-Blocking 2-Thread `eventfd` DNS Pool + RFC 8767 Serve-Stale:** Offloads `getaddrinfo()` cache misses off the event loop with `(fd, conn_id)` FD-reuse protection and `300 s` Serve-Stale fallback on outage (`?simulate_outage=1` or post-TTL expiry).
4. **Hybrid Selective-Repeat ARQ ($W=8$) + Block XOR-FEC ($K=4$):** Recovers 1-in-4 block drops in **0 RTT** (verified with raw UDP wire tests for out-of-order recovery and negative bounds on `>= 2` drops, lost parity, and incomplete tail blocks) alongside RFC 6298 RTO and RFC 9002 anti-ambiguity RTT gating.

---

## 2. Final Post-Hardening Verification (WSL2 `6.6.87.2`, GCC `15.2.0`, glibc `2.43`)

- **Build (`make release` / `debug` / `asan` / `ubsan`):** `-std=c11 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L -D_XOPEN_SOURCE=700 -MMD -MP` — **0 warnings, 0 errors**.
- **Automated Tests (`make test` & `make asan`):** **15/15 test groups/cases passed** (`Build`, `EPOLL`, `POLL`, `Security`, `Connection management`, `DNS`, `XOR-FEC`, `RUDP`, `Dashboard`, `Concurrency -w 2`).
- **Valgrind (`valgrind-3.26.0`, `make valgrind`):** **10/10 groups passed**, `124 allocs, 124 frees, 646,199 bytes allocated`, `in use at exit: 0 bytes in 0 blocks`, **`ERROR SUMMARY: 0 errors from 0 contexts`**.
- **RUDP 3-Trial Mean Comparison (80 pkts/sweep, 100.00% delivery across 0%–40% loss):**
  - `10%` loss: `stopwait` = `109.40 ms`, `sr-arq` = `95.57 ms`, **`hybrid-fec` = `24.75 ms`** (`3.0` retrans, `5.3` 0-RTT FEC recoveries).
  - `30%` loss: `stopwait` = `660.94 ms`, `sr-arq` = `311.97 ms`, **`hybrid-fec` = `141.77 ms`** (`21.7` retrans, `11.7` 0-RTT FEC recoveries).
- **`epoll` vs. `poll` Idle Scaling (20 active clients):** `300` idle sockets → `epoll` **2,744.9 req/s** (`p99 21.39 ms`) vs. `poll` **2,525.9 req/s** (`p99 23.55 ms`).
