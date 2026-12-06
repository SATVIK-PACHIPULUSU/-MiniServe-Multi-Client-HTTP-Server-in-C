# Comprehensive Literature Survey, Critical Gap Analysis & Novelty Formulation — MiniServe v2.0

**Project Title:** `MiniServe: Multi-Client HTTP Server in C`  
**Course:** Computer Networks & Network Programming (CNNP — `25CS2208E`) | **KL University Hyderabad** (B.Tech CSE, Sec A7, Group G-1)  
**Supervisor:** Prof. (Dr.) P. Lalitha Surya Kumari  
**Authors:** Satvik Pachipulusu (`2510030227`), Konda Venkata Srinath (`2510030106`), Padmavati Kovvali (`2510030085`)  
**Official Problem Statement:** *"Develop a multi-client HTTP server with TCP/UDP communication, DNS resolution, asynchronous I/O, connection management and packet-loss recovery."*

---

## 1. Introduction & Review Methodology

Building a resilient multi-client server in C requires coordinating OS I/O multiplexing, TCP/UDP loss recovery, HTTP/1.1 lifecycle control, and non-blocking DNS. Between **2020 and 2026**, IETF standards and systems venues reshaped best practices across every layer—from syscall reduction and HTTP desync defense to stale-record DNS resiliency and hybrid FEC+ARQ. We surveyed **26 verified primary sources**: **15 recent works (2020–2026)** across USENIX OSDI, USENIX Security, ACM CCS, IEEE/ACM ToN, PVLDB, and IETF RFCs, plus **11 foundational baselines (1987–2012)**.

| Theme | Scope | Latest 2020–2026 Sources | Foundational Baselines |
|---|---|---|---|
| **I. Concurrency & Async I/O** | Event loops, `epoll` vs. `poll`, syscall tax, caching | Zhou et al. (OSDI '23); Jasny et al. (PVLDB '25–'26) | Kegel (1999); Pai et al. (USENIX '99); Welsh et al. (SOSP '01); Gammo et al. (OLS '04); Pariag et al. (EuroSys '07); Alexeev ('12) |
| **II. HTTP & Desync Security** | HTTP/1.1 Keep-Alive, HTTP/3, `CWE-22`, `CWE-444`, Slowloris | RFC 9110, 9112, 9114 ('22); Jabiyev et al. (CCS '21); Mu et al. (USENIX Sec '25) | MITRE CWE-22 & CWE-444 |
| **III. Resilient DNS** | `getaddrinfo()`, TTL cache, Serve-Stale, DoQ | RFC 8767 ('20); RFC 9250 ('22); RFC 9499 ('24) | Mockapetris RFC 1035 ('87); Gilligan et al. RFC 3493 ('03) |
| **IV. Loss Recovery & FEC** | RACK-TLP, QUIC anti-ambiguity, FEC + SR-ARQ | RFC 8985 ('21); RFC 9000/9002 ('21); RFC 9265 ('22); Michel et al. (ToN '23, '24) | Bova RUDP ('99); RFC 5681 ('09); RFC 6298 ('11) |

---

## 2. Theme I: Multi-Client Concurrency, Asynchronous I/O & Syscall Efficiency

### 2.1 Foundational Concurrency Models (1999–2012)
**Dan Kegel (1999)** coined **"The C10K Problem"** to explain why process-per-connection (`fork()`) and thread-per-connection (`pthread`) architectures collapse near 10,000 concurrent clients due to per-thread stack exhaustion and OS context-switching overhead, motivating non-blocking I/O multiplexing (`select`, `poll`, `epoll`, `kqueue`). **Pai, Druschel, and Zwaenepoel (USENIX ATC '99)** evaluated Multi-Process, Multi-Threaded, and Single-Process Event-Driven (SPED) designs in **Flash**, proposing the Asymmetric Multi-Process Event-Driven (**AMPED**) model alongside pathname-translation caching and pre-computed HTTP headers to prevent disk I/O from stalling network multiplexing.

**Welsh, Culler, and Brewer (ACM SOSP '01)** introduced **SEDA** (*Staged Event-Driven Architecture*), demonstrating that unconditioned servers suffer catastrophic throughput collapse past saturation; SEDA maintains "well-conditioned" graceful degradation through bounded stage queues and dynamic load-shedding controllers. **Gammo, Brecht, Shukla, and Pariag (OLS '04)** empirically benchmarked Linux `select`, `poll`, and `epoll` in `µserver`, proving that while `select`/`poll` match `epoll` when all sockets are active, **introducing many idle Keep-Alive connections degrades `select`/`poll` throughput by up to 79%** due to `O(N)` descriptor copying and scanning, whereas `epoll` sustains `O(1)` readiness delivery. Subsequently, **Pariag et al. (ACM EuroSys '07)** compared `µserver` (SPED), `Knot` (user-level threads), `WatPipe` (hybrid), and `SYMPED`, establishing that minimizing system calls and buffer copies matters more than theoretical model labels—a philosophy realized at scale in **Nginx** (**Alexeev, AOSA Vol. II, 2012**).

### 2.2 Latest Syscall & Asynchronous I/O Research (2023–2026)
Recent systems research shifted focus from raw descriptor limits to **minimizing user-kernel crossings and VFS traversal overhead**:
- **Zhou, Bi, Wan, Zhou, and Li (USENIX OSDI '23)** in *"Userspace Bypass: Accelerating Syscall-intensive Applications"* showed that frequent user-kernel transitions—amplified by Kernel Page-Table Isolation (KPTI)—severely bottleneck small-I/O servers. Moving short userspace execution paths between consecutive syscalls into Software-Fault-Isolated kernel blocks accelerated I/O microbenchmarks by **30.3%–88.3%** and Redis `GET` throughput by **4.4%–10.8%**. For standard userspace C servers, this underscores the necessity of coalescing socket writes (`TCP_NODELAY`, `MSG_MORE`) and eliminating redundant filesystem syscalls.
- **Jasny, El-Hindi, Ziegler, Leis, and Binnig (PVLDB Vol. 19, No. 9, 2025–2026; `arXiv:2512.04859`)** evaluated Linux `io_uring` across storage buffer managers and network data shuffling. Crucially, they proved that **naively swapping `epoll` or standard I/O 1-to-1 for `io_uring` yields only minor gains (~1.06×–1.10×)**; real speedups (validated via a **14% improvement in PostgreSQL**) come from architectural discipline—keeping hot buffers cached/registered in memory and eliminating repetitive VFS path lookups.

**Takeaway:** `MiniServe` pairs `epoll` (with selectable `poll`) and a **validated static RAM cache** + `TCP_NODELAY`/`MSG_MORE`.

---

## 3. Theme II: HTTP/1.1–HTTP/3 Semantics, Connection Lifecycle & Desync Security

### 3.1 Modular HTTP Standards (2022)
In June 2022, the IETF obsoleted RFC 7230–7235 with modular specifications: **RFC 9110** (*HTTP Semantics*, Fielding et al.) defines methods, idempotency, and status codes (`200`, `400`, `403`, `404`, `405`, `408`); **RFC 9112** (*HTTP/1.1*, Fielding et al.) standardizes **persistent Keep-Alive connections by default** (unless `Connection: close` is present) and strict `Content-Length` / `Transfer-Encoding` framing rules; and **RFC 9114** (*HTTP/3*, Bishop) maps HTTP semantics onto multiplexed QUIC streams with QPACK header compression, though back-end origin servers still largely receive HTTP/1.1 translated by edge proxies.

### 3.2 Request Smuggling (`CWE-444`), Path Traversal (`CWE-22`) & Slowloris (2021–2025)
- **Jabiyev, Sprecher, Onarlioglu, and Kirda (ACM CCS '21)** introduced **T-Reqs**, a grammar-based differential fuzzer that exposed widespread **CWE-444** (*HTTP Request Smuggling*) parser discrepancies across proxies and HTTP/1.1 servers.
- **Mu, Chen, Zhuge, Li, Duan, and Feamster (USENIX Security '25)** extended this with **HDHUNTER**, a gray-box coverage-directed differential testing framework evaluating **19 HTTP implementations**. HDHUNTER uncovered **17 new HTTP Desync vulnerabilities**, earning **9 CVEs** across Apache, Tomcat, and Squid caused by ambiguous duplicate `Content-Length` headers, simultaneous `Content-Length` + `Transfer-Encoding` headers, and malformed responses.
- **MITRE CWE-22** catalogs directory-escape vectors (`../`, `%2e%2e%2f`, `%00` null-byte truncation) seen in lightweight C servers (`thttpd`, early `lighttpd` modules), requiring URL decoding and canonical `realpath()` prefix checks. Meanwhile, Slowloris partial-header attacks exploit missing header-read deadlines to pin server connection slots indefinitely.

**Takeaway:** `MiniServe` enforces RFC 9112 Keep-Alive defaults, Slowloris `408` deadlines, `CWE-444` (`400`), and `realpath()` `CWE-22` (`403`).

---

## 4. Theme III: Resilient & Non-Blocking DNS Resolution (1987–2024)

**Mockapetris (RFC 1035, 1987)** defined the DNS hierarchy, `A`/`NS`/`CNAME` records, and TTL caching, while **Gilligan et al. (RFC 3493, 2003)** replaced IPv4-only, non-reentrant `gethostbyname()` with protocol-independent `getaddrinfo()`. Three recent standards modernized DNS resiliency and transport:
- **Lawrence, Kumari, and Sood (RFC 8767, Mar 2020)** defined **Serve-Stale** (*Serving Stale Data to Improve DNS Resiliency*), updating RFCs 1034, 1035, and 2181 so resolvers retain expired records within a bounded grace window (suggesting up to 7 days) and serve stale answers when authoritative servers are unreachable under outage or DoS.
- **Huitema, Dickinson, and Mankin (RFC 9250, May 2022)** standardized **DNS over Dedicated QUIC Connections (DoQ)** for encrypted, head-of-line-free resolution.
- **Hoffman and Fujiwara (RFC 9499, Mar 2024, BCP 219)** obsoleted RFC 8499 to consolidate modern DNS terminology.

**Takeaway:** `MiniServe` avoids blocking `epoll` by combining a TTL cache, **`eventfd()`** async worker offload, and **RFC 8767 Serve-Stale** fallback.

---

## 5. Theme IV: Packet-Loss Recovery, Timers & Hybrid FEC+ARQ (1999–2024)

**Bova and Krivoruchka (1999, `draft-ietf-sigtran-reliable-udp-00`)** specified **RUDP** over UDP using sequence numbers, ACKs, and capped retransmissions, while **Allman et al. (RFC 5681, 2009)** and **Paxson et al. (RFC 6298, 2011)** formalized TCP congestion control and adaptive `SRTT`/`RTTVAR`/`RTO` timers:

    RTTVAR ← 0.75 × RTTVAR + 0.25 × |SRTT − R| ;   SRTT ← 0.875 × SRTT + 0.125 × R ;   RTO ← SRTT + max(G, 4 × RTTVAR)

Between **2021 and 2024**, transport research transformed loss recovery over UDP:
- **Cheng, Cardwell, Dukkipati, and Jha (RFC 8985, Feb 2021)** introduced **RACK-TLP**, replacing rigid 3-DupAck heuristics with per-packet transmit-timestamp inferences and Tail Loss Probes.
- **Iyengar, Thomson, and Swett (RFC 9000 & RFC 9002, May 2021)** standardized **QUIC**, solving TCP's retransmission ambiguity via monotonic packet numbering so RTT samples never mix original transmissions and retransmissions.
- **Kuhn, Lochin, Michel, and Welzl (IRTF RFC 9265, July 2022)** analyzed combining Forward Erasure Correction (FEC) with congestion control so non-congestion/tail losses recover proactively without hiding congestion signals.
- **Michel et al. (IEEE/ACM Trans. Netw., Vol. 31, No. 2, Apr 2023)** (*FlEC*) and **Michel & Bonaventure (IEEE/ACM Trans. Netw., Vol. 32, No. 6, Dec 2024)** (*QUIRL*) demonstrated that pairing Selective-Repeat ARQ with lightweight erasure coding eliminates multi-RTT RTO stalls for single-packet drops in latency-sensitive flows.

---

## 6. Comparative Synthesis Across Surveyed Architectures & Protocols

| Architecture / Model | Concurrency & Syscall Handling | Connection & Security Hardening | DNS & Transport Reliability | Observability |
|---|---|---|---|---|
| **Apache Prefork / Naive `pthread`** | Process/thread per client; high RAM; repeated disk `read()` | Basic or missing `CWE-22`/`CWE-444` guards | Blocking DNS; kernel TCP only | External logs / stdout |
| **Textbook `select` / `poll` Server** | `O(N)` scan (up to 79% idle drop); uncached `fopen()` | Static or missing timeouts; vulnerable to Slowloris | Blocking `gethostbyname()`; no UDP recovery | `printf` debugging |
| **Flash (AMPED '99) / SEDA ('01)** | Event loop + disk helpers / staged queues; pathname cache | Load-conditioned queues; pre-2021 HTTP threat model | Kernel TCP only | Offline benchmarks |
| **Nginx (Production C)** | Multi-worker `epoll` + `sendfile()` + page cache | Production-hardened (>100K LOC) | Async resolver; HTTP/3 QUIC in modern builds | Stub status / logs |
| **MiniServe v2.0 (Proposed)** | **Dual `epoll` \| `poll` + `SO_REUSEPORT` + static RAM cache** | **Dual-timer `408` + load-scaled KA + `CWE-22`/`CWE-444`** | **`eventfd` Async DNS + RFC 8767 + Hybrid SR-ARQ+XOR-FEC** | **Live `/status` & `/api/status`** |

---

## 7. Consolidated Research Gap Analysis (G1–G6)

| Gap ID | Deficiency in Lightweight / Educational Servers | 2020–2026 & Foundational Evidence | `MiniServe v2.0` Resolution |
|---|---|---|---|
| **G1** | `select`/`poll`/threaded bottlenecks & repeated `realpath()`/`fopen()` VFS syscalls | Kegel [17]; Gammo [22] (79% drop); Zhou (OSDI '23) [10]; Jasny (PVLDB '26) [15] | Selectable **`epoll` \| `poll`**, `SO_REUSEPORT` workers, `TCP_NODELAY`/`MSG_MORE`, **`CWE-22`-validated RAM cache** |
| **G2** | Static Keep-Alive & Slowloris connection exhaustion | Welsh (SOSP '01) [20]; Fielding RFC 9112 (2022) [7] | **Dual-timer adaptive reaper**: `header_timeout_sec` (`408`) + load-scaled Keep-Alive `T_eff` |
| **G3** | `CWE-22` directory escapes & `CWE-444` request smuggling | MITRE CWE-22 [26]; Jabiyev (CCS '21) [5]; Mu (USENIX Sec '25) [14] | URL decode + null-byte reject + `realpath()` containment (`403`) + strict `CL`/`TE` conflict reject (`400`) |
| **G4** | Blocking DNS stalls & hard outages on upstream failure | Mockapetris RFC 1035; Gilligan RFC 3493; Lawrence **RFC 8767** ('20) [1]; RFC 9499 ('24) | Non-blocking **`eventfd` DNS worker** + 30s fresh / 300s **RFC 8767 Serve-Stale** cache |
| **G5** | Invisible kernel TCP or pure-ARQ RTO stalls on UDP drops | Bova [19]; Paxson RFC 6298; RFC 9002 [4]; RFC 9265 [9]; Michel (ToN '23, '24) [11, 13] | **Hybrid SR-ARQ (`W=8`) + Block XOR-FEC (`K=4`)** for **0-RTT** single-loss recovery + RFC 6298 RTO |
| **G6** | Opaque execution with no live runtime telemetry | Industry observability & reproducibility standards | Built-in **`/status` HTML dashboard** & `/api/status` JSON metrics API |

---

## 8. Project Novelty & Architectural Contributions (`MiniServe v2.0`)

Whereas typical educational C servers implement only blocking TCP file serving and enterprise proxies span >100K LOC, **the novelty of `MiniServe v2.0` is its unified, empirically verified C11 micro-architecture (~1,800 LOC)** integrating five 2020–2026 advances:

![MiniServe v2.0 Unified Event-Driven Architecture](figures/fig1.png)

1. **Validated Zero-Syscall Static Cache + Dual `epoll`/`poll` Testbed:** Runs identical Layer 7, DNS, and RUDP pipelines across `-m epoll` and `-m poll` (plus `-w` `SO_REUSEPORT` workers) and caches static assets in RAM only after `realpath()` verification. On WSL2 Linux `6.6.87.2`, this accelerated `/sample.txt` from `74.9–138.7 req/s` (`p50 = 100.07–689.95 ms`) to **2,838.8 req/s** (`10` clients), **2,973.2 req/s** (`50` clients), and **2,769.4 req/s** (`100` clients, `0` errors)—a **20×–37× speedup**, while `/api/status` reached **3,081.0 req/s**.
2. **Dual-Timer Load-Conditioned Connection Control & Dual-CWE Hardening:** Enforces Slowloris `T_hdr = 3 s` (`408`) independently of adaptive Keep-Alive `T_eff = max(1000 ms, T_base × (1 − 0.75 × ρ))` (`ρ = N_active / N_max`), while blocking both `CWE-22` path traversal (`403`) and `CWE-444` duplicate/conflicting `Content-Length`/`Transfer-Encoding` smuggling (`400`).
3. **Non-Blocking `eventfd` Asynchronous DNS + RFC 8767 Serve-Stale:** Transitions cache misses to `CONN_WAIT_DNS`, resolves `getaddrinfo()` off-loop via a worker thread waking `epoll`/`poll` through `eventfd()`, and serves expired records within a 300s grace window during simulated outages (`?simulate_outage=1`).
4. **Hybrid Selective-Repeat ARQ (`W=8`) + Block XOR-FEC (`K=4`) Over Real UDP:** Emits one XOR parity packet `F_g` per 4-packet block (`L(F_g) = ⊕ len(p_k)`, `F_g[b] = ⊕ p_k[b]`), enabling **0-RTT** single-packet reconstruction `p_m = F_g ⊕ (⊕_{k ≠ m} p_k)` without waiting for RTO expiry, while gating RTT updates strictly on `tx_attempt == 0 && !(flags & 1)` (RFC 9002). Across 80-packet sweeps, **`hybrid-fec` achieved 100.00% delivery (0%–30% loss)**, cutting `30%`-loss latency from **765.11 ms** (`stopwait`) and **367.66 ms** (`sr-arq`) to **204.85 ms** (`24` retrans, **10 0-RTT FEC recoveries**) and **51.01 ms** (`5` retrans, `7` FEC recoveries) at `10%` loss.
5. **Memory-Safe Engineering & Live Observability:** Verified with `-std=c11 -Wall -Wextra -Werror`, **AddressSanitizer + UBSan** (`0` errors), and **Valgrind 3.26.0** (`82 allocs, 82 frees, 219,094 bytes allocated`, `in use at exit: 0 bytes in 0 blocks`, `ERROR SUMMARY: 0 errors from 0 contexts`), with live metrics exposed at `/status`.

### 8.1 Novelty Positioning Matrix vs. Prior Systems

| System / Work | Concurrency & I/O | HTTP Security (`CWE-22` / `CWE-444` / `408`) | DNS Resilience | UDP Loss Recovery | Compact Educational Scope |
|---|---|---|---|---|---|
| **`thttpd` / Toy C Servers** | Single-loop `select`/`poll` or blocking `fork()` | Minimal (`chroot` only; no `CWE-444` guard) | Synchronous `gethostbyname()` | None | Yes (~1–5K LOC) |
| **Flash (USENIX '99)** | AMPED event loop + helpers | Pre-2021 HTTP model | Legacy blocking | None | Research prototype |
| **`µserver` (OLS '04 / EuroSys '07)** | SPED / SYMPED `epoll` | Static benchmark focus | None | None | Benchmark only |
| **Nginx (Production)** | Multi-worker `epoll` | Full enterprise hardening | Async resolver | Kernel TCP / HTTP/3 QUIC | No (>100K LOC) |
| **FlEC / QUIRL (IEEE/ACM ToN '23–'24)** | QUIC UDP transport | N/A (transport layer) | N/A | Adaptive FEC + ARQ | QUIC-only |
| **`MiniServe v2.0` (This Work)** | **Dual `epoll` \| `poll` + `SO_REUSEPORT` + static RAM cache** | **`realpath()` (`403`) + `CWE-444` (`400`) + Slowloris (`408`)** | **`eventfd` Async + RFC 8767 Serve-Stale** | **Stop-Wait \| SR-ARQ \| Hybrid XOR-FEC (`K=4`)** | **Yes (~1,800 LOC, Valgrind-clean)** |

### 8.2 Future Extensions (`MiniServe v3.0`)
Planned extensions include a Linux `io_uring` (`SQPOLL`) backend, **RFC 8985** RACK-TLP SACKs with adaptive FEC coding, `sendfile()` + HTTP `Range` (`206`) / `ETag` (`304`), and non-blocking TLS 1.3 / **RFC 9250** DoQ.

## 9. Conclusion & Verified References (26 Sources)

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
