# MiniServe: Comprehensive Literature Review, Architecture & Empirical Evaluation

**Course:** 25CS2208E — Computer Networks & Network Programming (CNNP)  
**System Title:** MiniServe v2.0: Adaptive Event-Driven HTTP/1.1 Server with Async Serve-Stale DNS and Hybrid ARQ+XOR-FEC UDP Loss Recovery  
**Team:** Satvik Pachipulusu (2510030227), Konda Venkata Srinath (2510030106), Padmavati Kovvali (2510030085)  
**Supervisor:** Prof. (Dr.) P. Lalitha Surya Kumari | **Department:** CSE, KL University Hyderabad (KLH)  
**Scope:** State-of-the-Art Literature Review (26 Verified Sources, 1987–2026), Gap Analysis, Architectural Novelty & Empirical Benchmarks

---

## 1. Introduction & Review Methodology

Modern networked servers must coordinate operating-system I/O multiplexing, TCP/UDP transport reliability, HTTP/1.1 connection lifecycle management, non-blocking DNS resolution, and memory-safe request parsing. While industrial proxies such as Nginx and QUIC-enabled stacks achieve high throughput, their >100K-line codebases obscure Layer 4 packet-loss recovery inside kernel or monolithic abstractions. Conversely, lightweight and educational C HTTP servers commonly exhibit five systemic flaws: blocking `fork()`/`pthread` or `O(N)` `select()`/`poll()` loops with high per-file syscall overhead; static Keep-Alive timeouts vulnerable to Slowloris (`408`) exhaustion; susceptibility to `CWE-22` path traversal and `CWE-444` HTTP request smuggling; synchronous blocking DNS lookups that fail outright during upstream outages; and zero visibility into user-space UDP packet-loss recovery.

To establish a rigorous foundation for **MiniServe v2.0**, we reviewed **26 verified primary sources** spanning **15 recent 2020–2026 standards and peer-reviewed papers** (USENIX OSDI, USENIX Security, ACM CCS, IEEE/ACM Transactions on Networking, PVLDB, and IETF RFCs) alongside **11 foundational systems baselines (1987–2012)**. Every study maps directly to a core pillar and implemented C11 module in `MiniServe` (Table 1).

### Table 1: Literature Review Taxonomy Across System Pillars and `MiniServe` Modules

| Research Pillar | `MiniServe` Module Mapping | Verified Primary Studies (1987–2026) | Core Technical Focus |
|---|---|---|---|
| **1. Async I/O & Syscall Efficiency** | `server_epoll.c` (`epoll` \| `poll` + `SO_REUSEPORT`), `http.c` (Static RAM Cache) | Kegel ('99); Pai et al. (USENIX '99); Welsh et al. (SOSP '01); Gammo et al. (OLS '04); Pariag et al. (EuroSys '07); Alexeev ('12); Zhou et al. (OSDI '23); Jasny et al. (PVLDB '25–'26) | C10K concurrency, AMPED/SEDA load conditioning, `O(1)` `epoll` vs. `O(N)` `poll`, user-kernel syscall reduction & hot-buffer caching |
| **2. HTTP Semantics, Desync & Resilient DNS** | `http.c` (Parser, `CWE-22`, `CWE-444`, `408`), `dns.c` (`eventfd` + RFC 8767) | RFC 9110, 9112, 9114 ('22); Jabiyev et al. (CCS '21); Mu et al. (USENIX Sec '25); MITRE CWE-22/444; RFC 1035 ('87); RFC 3493 ('03); RFC 8767 ('20); RFC 9250 ('22); RFC 9499 ('24) | Default Keep-Alive framing, HTTP desync/smuggling fuzzing, path canonicalization, `getaddrinfo()`, async DNS & Serve-Stale resiliency |
| **3. Transport Reliability & Hybrid FEC+ARQ** | `rudp.c` (`stopwait` \| `sr-arq` \| `hybrid-fec`), `/status` telemetry | Bova RUDP ('99); RFC 5681 ('09); RFC 6298 ('11); RFC 8985 ('21); RFC 9000/9002 ('21); RFC 9265 ('22); Michel et al. (ToN '23, '24) | Adaptive `SRTT`/`RTTVAR`/`RTO`, RACK-TLP, monotonic anti-ambiguity RTT, proactive XOR-FEC + Selective-Repeat ARQ |

---

## 2. Pillar 1: Asynchronous I/O, Event Multiplexing & Syscall Efficiency

### 2.1 Concurrency Evolution: From C10K to `epoll` & Nginx (1999–2012)
**Kegel (1999)** coined **"The C10K Problem"** to show why `fork()`-per-client and `pthread`-per-client servers hit thread-stack exhaustion and scheduler thrashing near 10,000 connections, advocating non-blocking event loops. **Pai, Druschel, and Zwaenepoel (USENIX ATC '99)** introduced **Flash** (AMPED architecture), pairing an event-driven core with helper workers plus pathname-translation and header caching. **Welsh, Culler, and Brewer (ACM SOSP '01)** formalized **SEDA**, preventing saturation collapse via bounded queues and dynamic load-shedding controllers. Crucially, **Gammo, Brecht, Shukla, and Pariag (OLS '04)** benchmarked `select`, `poll`, and `epoll` in `µserver`, proving **`select` and `poll` degrade by up to 79% when large numbers of idle persistent connections are present**, whereas `epoll` scales at `O(1)` per ready event. **Pariag et al. (EuroSys '07)** and **Alexeev (AOSA Vol. II, 2012)** (*Nginx*) confirmed that minimizing syscalls and state copies drives peak event-loop performance.

### 2.2 Syscall & VFS Bottlenecks in Modern Systems (2023–2026)
Recent 2023–2026 literature targets per-request user-kernel boundary overhead rather than socket API syntax alone:
- **Zhou, Bi, Wan, Zhou, and Li (USENIX OSDI '23)** (*"Userspace Bypass"*) demonstrated that frequent syscalls under KPTI impose severe latency taxes, accelerating I/O microbenchmarks by **30.3%–88.3%** and Redis `GET` throughput by **4.4%–10.8%** via in-kernel SFI execution.
- **Jasny, El-Hindi, Ziegler, Leis, and Binnig (PVLDB Vol. 19, No. 9, 2025–2026; `arXiv:2512.04859`)** evaluated Linux `io_uring` across storage and network-shuffling workloads, proving that **naive 1-to-1 replacement of `epoll` yields only ~1.06×–1.10× gains**, whereas architectural buffer caching and eliminating repetitive VFS traversal yielded a **14% end-to-end gain** in PostgreSQL.

`MiniServe v2.0` operationalizes both lessons: it supports runtime-selectable `-m epoll` and `-m poll` backends (plus `-w` `SO_REUSEPORT` workers), coalesces TCP headers/bodies via `TCP_NODELAY` and `MSG_MORE`, and serves validated static files from a bounded RAM cache to eliminate cross-OS 9P/VFS `realpath()`/`fopen()` syscalls.

---

## 3. Pillar 2: HTTP Semantics, Desync Security & Resilient DNS

### 3.1 HTTP/1.1–HTTP/3 Standards & Request Smuggling (2021–2025)
**RFC 9110** and **RFC 9112** (Fielding et al., June 2022; obsoleting RFC 7230) establish **persistent Keep-Alive connections as the HTTP/1.1 default** and tighten `Content-Length` / `Transfer-Encoding` framing rules, while **RFC 9114** (Bishop, June 2022) maps HTTP/3 onto QUIC streams. However, **Jabiyev et al. (ACM CCS '21)** (*T-Reqs*) and **Mu, Chen, Zhuge, Li, Duan, and Feamster (34th USENIX Security Symp., Aug 2025)** (*HDHUNTER*) proved HTTP/1.1 parsing discrepancies remain widespread: evaluating **19 HTTP implementations**, HDHUNTER uncovered **17 new HTTP Desync vulnerabilities** and **9 CVEs** across Apache, Tomcat, and Squid caused by duplicate or conflicting length headers (`CWE-444`). Alongside classical `CWE-22` path traversal (`../`, `%2e%2e`, `%00`) and Slowloris header-stalling attacks, lightweight C servers require strict framing validation, `realpath()` containment, and independent header-read deadlines (`408`).

### 3.2 Resilient, Non-Blocking DNS Resolution (1987–2024)
**RFC 1035** (Mockapetris, 1987) standardized hierarchical DNS and TTL caching, and **RFC 3493** (Gilligan et al., 2003) replaced IPv4-only `gethostbyname()` with thread-safe, dual-stack `getaddrinfo()`. Modernized by **RFC 9499** (Hoffman & Fujiwara, Mar 2024) and **RFC 9250** (DoQ, May 2022), DNS resiliency was transformed by **Lawrence, Kumari, and Sood (RFC 8767, Mar 2020)** (*Serve-Stale*), allowing resolvers to return expired cached records within a bounded grace window during authoritative outages or DoS attacks. To prevent blocking `getaddrinfo()` calls from stalling `epoll`, `MiniServe` pairs an in-memory TTL cache with **Linux `eventfd()` worker offload** and **RFC 8767 Serve-Stale fallback**.

---

## 4. Pillar 3: Transport Reliability, Timers & Hybrid FEC+ARQ

**Bova and Krivoruchka (1999)** introduced Reliable UDP (**RUDP**), while **RFC 5681** (2009) and **RFC 6298** (Paxson et al., 2011) formalized TCP congestion control and adaptive `SRTT`/`RTTVAR`/`RTO` estimation (`RTO = SRTT + max(G, 4 × RTTVAR)`). Between **2021 and 2024**, UDP transport reliability advanced rapidly:
- **Cheng et al. (RFC 8985, Feb 2021)** introduced **RACK-TLP**, replacing rigid 3-DupAck heuristics with timestamp-based loss inference and Tail Loss Probes.
- **Iyengar, Thomson, and Swett (RFC 9000 & RFC 9002, May 2021)** standardized **QUIC**, solving TCP's **retransmission ambiguity** via monotonically increasing packet numbers so retransmitted packets never corrupt `SRTT`.
- **Kuhn, Lochin, Michel, and Welzl (IRTF RFC 9265, July 2022)** formalized guidelines for pairing Forward Erasure Correction (FEC) with congestion control without masking congestion signals.
- **Michel et al. (IEEE/ACM Trans. Netw. 31(2), Apr 2023)** (*FlEC*) and **Michel & Bonaventure (IEEE/ACM Trans. Netw. 32(6), Dec 2024)** (*QUIRL*) proved that coupling Selective-Repeat ARQ with proactive erasure coding eliminates multi-RTT RTO stalls on single-packet drops.

---

## 5. Comprehensive Synthesis & System Positioning

### Table 2: Master Comparative Synthesis of Reviewed Literature Pillars

| Study / Standard (Year / Venue) | Domain | Core Mechanism | Key Verified Finding | Integration in `MiniServe v2.0` |
|---|---|---|---|---|
| **Kegel ('99) & Gammo et al. (OLS '04)** | I/O | `epoll` vs. `select`/`poll` benchmarks | `select`/`poll` degrade up to **79%** under idle sockets | Dual `-m epoll` \| `-m poll` backend comparison |
| **Pai et al. (USENIX '99) & Welsh ('01)** | I/O | AMPED path caching; SEDA load conditioning | Caching + bounded queues prevent saturation collapse | Bounded static RAM cache + load-scaled Keep-Alive |
| **Pariag (EuroSys '07) & Alexeev ('12)** | I/O | Syscall minimization & Nginx `epoll` state machine | Implementation discipline drives throughput | Non-blocking state machine + `SO_REUSEPORT` workers |
| **Zhou et al. (OSDI '23) & Jasny ('25–'26)** | I/O | Userspace Bypass & `io_uring` DBMS/network study | Reducing VFS/syscalls yields 30–88% / 14% gains | `TCP_NODELAY`/`MSG_MORE` + zero-VFS RAM cache |
| **RFC 9110/9112/9114 (2022)** | HTTP | Modular HTTP/1.1 & HTTP/3 semantics | Persistent `Keep-Alive` default; strict framing | `GET`/`HEAD`, Keep-Alive reuse, `Content-Length` |
| **Jabiyev ('21) & Mu (USENIX Sec '25)** | Security | `T-Reqs` & `HDHUNTER` HTTP desync fuzzing | 17 new desync bugs / 9 CVEs in production servers | `CWE-444` duplicate/conflicting `CL`/`TE` reject (`400`) |
| **MITRE CWE-22** | Security | Directory-traversal containment | `../` & `%00` escape naive string concatenation | URL decode + null reject + `realpath()` check (`403`) |
| **RFC 1035 ('87), 3493 ('03), 8767 ('20), 9499 ('24)** | DNS | `getaddrinfo()`, Serve-Stale, DNS terminology | Serve-Stale prevents outages during upstream DoS | `eventfd` async offload + 300s RFC 8767 Serve-Stale |
| **Bova ('99), RFC 5681/6298, RFC 8985/9002 ('21)** | Transport | RUDP, `SRTT`/`RTO`, RACK-TLP, QUIC anti-ambiguity | Monotonic tracking isolates RTT from retransmissions | RFC 6298 RTO + `tx_attempt == 0` anti-ambiguity |
| **RFC 9265 ('22) & Michel (ToN '23, '24)** | Transport | *FlEC* / *QUIRL* hybrid FEC + ARQ | Proactive parity recovers 1-loss bursts at 0 RTT | Hybrid SR-ARQ (`W=8`) + Block XOR-FEC (`K=4`) |

### Table 3: Positioning Against Legacy and Contemporary Servers

| Evaluation Dimension | Naive `pthread` / `select` Toy Server | Production Nginx (`epoll`) | `MiniServe v2.0` (This Work) |
|---|---|---|---|
| **Scalability & Syscalls** | `O(N)` `select` or heavy stacks; uncached disk I/O | Multi-worker `epoll` + `sendfile()` (>100K LOC) | **Dual `epoll` \| `poll` + `SO_REUSEPORT` + static RAM cache** |
| **Connection & Security** | Static timeouts; vulnerable to `CWE-22`/`444`/Slowloris | Production-hardened reverse proxy | **Dual-timer `408` + load-scaled KA + `CWE-22`/`CWE-444`** |
| **DNS Resiliency** | Blocking `gethostbyname()`, IPv4-only | Custom async UDP resolver | **`eventfd` Async `getaddrinfo()` + RFC 8767 Serve-Stale** |
| **UDP Loss Recovery** | None (kernel TCP only) | HTTP/3 QUIC (no educational RUDP testbed) | **Selectable Stop-Wait \| SR-ARQ \| Hybrid XOR-FEC (`K=4`)** |
| **Observability & Safety** | `printf` logs; unverified memory leaks | Stub status / external logs | **Live `/status` UI + Valgrind (`0` leaks) + ASan/UBSan clean** |

---

## 6. Five Critical Research Gaps Identified

1. **Gap 1 — I/O Multiplexing & Cross-OS Filesystem Syscall Bottlenecks:** Lightweight C servers either rely on `select()`/`poll()` (degrading under idle Keep-Alive sockets) or execute repeated `realpath()`/`fopen()` VFS syscalls per request, stalling throughput on virtualized filesystems.
2. **Gap 2 — Unconditioned Keep-Alive & Desync/Slowloris Exposure:** Textbook servers lack dual deadlines to evict partial-header Slowloris sockets (`408`) independently of load-scaled Keep-Alive timeouts, and fail to guard against `CWE-22` traversal and `CWE-444` `Content-Length`/`Transfer-Encoding` smuggling.
3. **Gap 3 — Synchronous Blocking DNS & Upstream Outage Failure:** Calling `getaddrinfo()` synchronously inside an `epoll` loop freezes all concurrent HTTP clients during external lookups, and expired TTL entries fail hard during upstream outages instead of applying **RFC 8767** Serve-Stale resiliency.
4. **Gap 4 — Pure-ARQ Stalls & Invisible Kernel TCP Recovery:** Standard HTTP servers hide packet recovery inside kernel TCP, while simple UDP ARQ stalls for full RTO periods on every single dropped datagram rather than recovering single drops proactively at 0 RTT via FEC coding.
5. **Gap 5 — Black-Box Execution Without Live Telemetry:** Educational C servers provide no real-time visibility into concurrency, security blocks, DNS cache hits, or packet-loss recovery rates.

---

## 7. Proposed Novelty & Empirical Validation (`MiniServe v2.0`)

To resolve Gaps 1–5 within a compact, auditable C11 codebase (`~1,800` LOC across 5 modules), **`MiniServe v2.0`** introduces five unified engineering novelties (Figure 1):

![MiniServe v2.0 Unified Event-Driven Architecture](figures/fig1.png)

1. **Dual `epoll`/`poll` Testbed + `CWE-22`-Validated Static RAM Cache:** Runtime-selectable `-m epoll` and `-m poll` backends (plus `-w` `SO_REUSEPORT` workers with `MAP_SHARED` metrics) paired with `TCP_NODELAY`/`MSG_MORE` coalescing, `O_NOFOLLOW` safe opening, and a 16-slot RAM cache (bypassable via `--no-cache`).
2. **Dual-Timer Load-Conditioned Reaper & Dual-CWE Hardening:** Enforces `T_hdr = 3 s` (`408`) alongside adaptive Keep-Alive `T_eff = max(1000 ms, T_base × (1 − 0.75 × ρ))` (`ρ = N_active / N_max`), plus strict RFC 9112 `CWE-22` (`403`) and `CWE-444` (`400`/`414`) parser guards.
3. **Non-Blocking `eventfd` DNS Pool + RFC 8767 Serve-Stale:** Cache misses transition to `CONN_WAIT_DNS`, execute `getaddrinfo()` on a 2-thread worker pool waking `epoll`/`poll` via `eventfd()` (guarded by monotonic `conn_id` + 15 s `504` timeout), and serve stale records (`300s` grace) after TTL expiration or simulated outages (`?simulate_outage=1`).
4. **Hybrid Selective-Repeat ARQ (`W=8`) + Block XOR-FEC (`K=4`):** Emits 1 XOR parity frame `F_g` per 4 data packets (`L(F_g) = ⊕ len(p_k)`, `F_g[b] = ⊕ p_k[b]`), reconstructing 1-in-4 drops instantaneously in **0 RTT** (`p_m = F_g ⊕ (⊕_{k ≠ m} p_k)`) while gating RFC 6298 RTT updates on `tx_attempt == 0 && !(flags & 1)` (RFC 9002).
5. **Live `/status` Telemetry & Zero-Leak Memory Verification:** Embedded HTML/JSON dashboard plus strict `-Wall -Wextra -Werror`, AddressSanitizer/UBSan, and Valgrind verification.

### Table 4: Gap-to-Novelty Traceability & Observed Verification Summary

| Gap | `MiniServe` Novelty | Verification Suite Check | Observed Verified Result (WSL2 Linux `6.6.87.2`, GCC `15.2.0`) |
|---|---|---|---|
| **G1** | `epoll` \| `poll` + Static RAM Cache | `test_suite.py --bench` | WSL2 9P A/B: `/sample.txt` **113.3 → 2,722.5 req/s**, `64KB` **127.0 → 2,547.8 req/s** (`159.4 MB/s`); 200c: **2,021.3 req/s** |
| **G2** | Dual-timer `408`/KA + `CWE-22`/`444` | `test_suite.py` security & reaper | `403` blocked `../`, `%2e%2e`, `%00`, `\`; `400`/`414` blocked `CL+TE`, obs-fold, `CL :`; `408` evicted Slowloris; idle KA reaped |
| **G3** | `eventfd` DNS Pool + RFC 8767 Stale | `--dns-ttl 1` & `?simulate_outage=1` | Miss offloaded (`eventfd`), hit served from RAM, 1s TTL expiry + outage returned `"stale": true`; 8x concurrent clean |
| **G4** | Hybrid SR-ARQ (`W=8`) + XOR-FEC (`K=4`) | 80-pkt 3-trial sweeps (`0%–40%`) | **100.00% delivery**; 30% mean cut **660.94 ms** (`stopwait`) / **311.97 ms** (`sr-arq`) → **141.77 ms** (`11.7` 0-RTT FEC); raw 2-loss/no-parity/tail bounds verified |
| **G5** | Live `/status` + Valgrind / ASan | `--valgrind` & `make asan` | **Valgrind:** `289 allocs, 289 frees, 1,675,819 B`, **`0 bytes in 0 blocks`**, **`0 errors`** (`11/11`); **17/17 ASan/UBSan** cases clean |

![MiniServe Empirical Benchmarks: HTTP/1.1 Concurrency Throughput and RUDP Hybrid ARQ+XOR-FEC Recovery](figures/fig23.png)

**Key Empirical Takeaways:** (1) In our WSL2 cross-OS 9P environment (`/mnt/e`), bypassing repeated filesystem syscalls via the `CWE-22`-validated static RAM cache lifted `/sample.txt` from `113.3` (`--no-cache`) to **2,722.5 req/s** (`0` errors up to 200 concurrent clients); (2) at 300 idle sockets, `poll` degraded by 7.9% vs. `epoll` (**2,525.9** vs. **2,744.9 req/s**) as predicted by Gammo et al. [22] and Jasny et al. [15]; and (3) `hybrid-fec` 3-trial means outperformed SR-ARQ from 5%–30% loss (**11.85–141.77 ms** vs. **39.53–311.97 ms**), while 40% loss exposed single-parity FEC's mathematical `1-in-4` boundary where multi-drop blocks rely on ARQ.

---

## 8. Verified References (26 Primary Sources)

1. D. Lawrence, W. Kumari, and P. Sood, "Serving Stale Data to Improve DNS Resiliency," IETF [RFC 8767](https://www.rfc-editor.org/rfc/rfc8767.txt), Mar. 2020.
2. Y. Cheng, N. Cardwell, N. Dukkipati, and P. Jha, "The RACK-TLP Loss Detection Algorithm for TCP," IETF [RFC 8985](https://www.rfc-editor.org/rfc/rfc8985.txt), Feb. 2021.
3. J. Iyengar and M. Thomson (Eds.), "QUIC: A UDP-Based Multiplexed and Secure Transport," IETF [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.txt), May 2021.
4. J. Iyengar and I. Swett (Eds.), "QUIC Loss Detection and Congestion Control," IETF [RFC 9002](https://www.rfc-editor.org/rfc/rfc9002.txt), May 2021.
5. B. Jabiyev, S. Sprecher, K. Onarlioglu, and E. Kirda, "T-Reqs: HTTP Request Smuggling with Differential Fuzzing," *Proc. ACM CCS '21*, 2021.
6. C. Huitema, S. Dickinson, and A. Mankin, "DNS over Dedicated QUIC Connections," IETF [RFC 9250](https://www.rfc-editor.org/rfc/rfc9250.txt), May 2022.
7. R. Fielding, M. Nottingham, and J. Reschke (Eds.), "HTTP Semantics" ([RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.txt)) & "HTTP/1.1" ([RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.txt)), IETF, June 2022.
8. M. Bishop (Ed.), "HTTP/3," IETF [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114.txt), June 2022.
9. N. Kuhn, E. Lochin, F. Michel, and M. Welzl, "Forward Erasure Correction (FEC) Coding and Congestion Control in Transport," IRTF [RFC 9265](https://www.rfc-editor.org/rfc/rfc9265.txt), July 2022.
10. Z. Zhou, Y. Bi, J. Wan, Y. Zhou, and Z. Li, "Userspace Bypass: Accelerating Syscall-intensive Applications," *Proc. USENIX OSDI '23*, July 2023 ([PDF](https://www.usenix.org/system/files/osdi23-zhou-zhe.pdf)).
11. F. Michel, A. Cohen, D. Malak, Q. De Coninck, M. Médard, and O. Bonaventure, "FlEC: Enhancing QUIC With Application-Tailored Reliability Mechanisms," *IEEE/ACM Trans. Netw.*, vol. 31, no. 2, pp. 606–619, Apr. 2023.
12. P. E. Hoffman and K. Fujiwara, "DNS Terminology," IETF [RFC 9499](https://www.rfc-editor.org/rfc/rfc9499.txt) (BCP 219), Mar. 2024.
13. F. Michel and O. Bonaventure, "QUIRL: Flexible QUIC Loss Recovery for Low Latency Applications," *IEEE/ACM Trans. Netw.*, vol. 32, no. 6, pp. 5204–5215, Dec. 2024.
14. K. Mu, J. Chen, J. Zhuge, Q. Li, H. Duan, and N. Feamster, "The Silent Danger in HTTP: Identifying HTTP Desync Vulnerabilities with Gray-box Testing," *Proc. 34th USENIX Security Symp.*, Aug. 2025 ([PDF](https://www.usenix.org/system/files/usenixsecurity25-mu.pdf)).
15. M. Jasny, M. El-Hindi, T. Ziegler, V. Leis, and C. Binnig, "High-Performance DBMSs with io_uring: When and How to Use It," *PVLDB*, vol. 19, no. 9, pp. 2317–2330, 2025–2026 ([arXiv:2512.04859](https://arxiv.org/abs/2512.04859)).
16. P. Mockapetris, "Domain Names — Implementation and Specification," IETF [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.txt), Nov. 1987.
17. D. Kegel, "[The C10K Problem](https://www.kegel.com/c10k.html)," 1999.
18. V. S. Pai, P. Druschel, and W. Zwaenepoel, "Flash: An Efficient and Portable Web Server," *Proc. USENIX ATC '99*, June 1999 ([PDF](https://www.usenix.org/legacy/events/usenix99/full_papers/pai/pai.pdf)).
19. T. Bova and T. Krivoruchka, "Reliable UDP Protocol," IETF SIGTRAN Draft [draft-ietf-sigtran-reliable-udp-00](https://www.ietf.org/archive/id/draft-ietf-sigtran-reliable-udp-00.txt), Feb. 1999.
20. M. Welsh, D. Culler, and E. Brewer, "SEDA: An Architecture for Well-Conditioned, Scalable Internet Services," *Proc. 18th ACM SOSP '01*, Oct. 2001 ([PDF](https://sosp.org/2001/papers/welsh.pdf)).
21. R. Gilligan, S. Thomson, J. Bound, J. McCann, and W. Stevens, "Basic Socket Interface Extensions for IPv6," IETF [RFC 3493](https://www.rfc-editor.org/rfc/rfc3493.txt), Mar. 2003.
22. L. Gammo, T. Brecht, A. Shukla, and D. Pariag, "Comparing and Evaluating epoll, select, and poll Event Mechanisms," *Proc. OLS '04*, pp. 215–226, July 2004 ([PDF](https://www.kernel.org/doc/ols/2004/ols2004v1-pages-215-226.pdf)).
23. D. Pariag, T. Brecht, A. Harji, P. Buhr, and A. Shukla, "Comparing the Performance of Web Server Architectures," *Proc. 2nd ACM EuroSys Conf.*, pp. 231–243, Mar. 2007 ([DOI](https://doi.org/10.1145/1272998.1273021)).
24. M. Allman, V. Paxson, and E. Blanton, "TCP Congestion Control" ([RFC 5681](https://www.rfc-editor.org/rfc/rfc5681.txt)), 2009; V. Paxson et al., "Computing TCP's Retransmission Timer" ([RFC 6298](https://www.rfc-editor.org/rfc/rfc6298.txt)), June 2011.
25. A. Alexeev, "[Nginx](https://aosabook.org/en/v2/nginx.html)," in *The Architecture of Open Source Applications*, vol. II, 2012.
26. MITRE Corporation, "[CWE-22: Path Traversal](https://cwe.mitre.org/data/definitions/22.html)" & "CWE-444: Inconsistent Interpretation of HTTP Requests."
