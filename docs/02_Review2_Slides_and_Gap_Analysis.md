# Review 2 Presentation Pack (2020–2026 Literature, Novelty & Gap Analysis)

**Course:** Computer Networks & Network Programming (CNNP — `25CS2208E`)  
**Project Title:** `MiniServe: Multi-Client HTTP Server in C`  
**Supervisor:** Prof. (Dr.) P. Lalitha Surya Kumari | **Team (Sec A7, G-1):** Satvik (`2510030227`), Srinath (`2510030106`), Padmavati (`2510030085`)  
**Research Paper Draft:** `docs/05_Research_Paper_IEEE_Draft.md`

---

## Slide-by-Slide Content & Speaker Notes (Updated for 2020–2026 State of the Art)

### Slide 1–3: Title, Problem Scope & Evolution through 2026 *(Presenter: Satvik)*
- **6 Problem Statement Pillars:** Multi-client HTTP/1.1, Async I/O, Adaptive Connection Management, TCP+UDP Dual-Transport, Resilient DNS, and Packet-Loss Recovery.
- **2020–2026 Context:** Traces from foundational C10K/Flash/SEDA/OLS '04 models into modern **RFC 8767 (2020)**, **RFC 8985/9002 (2021)**, **RFC 9112/9114/9265 (2022)**, **OSDI '23 / ToN '23–'24**, **RFC 9499 (2024)**, **USENIX Security '25**, and **PVLDB 2025–2026**.

### Slide 4–6: Latest Literature Review (2020–2026) *(Satvik / Srinath / Padmavati)*
1. **I/O & Syscall Overhead (2023–2026):** Zhou et al. (*Userspace Bypass*, USENIX OSDI '23); Jasny et al. (*`io_uring`*, PVLDB 2025–2026, `arXiv:2512.04859`) — minimizing per-request VFS/syscall overhead matters more than raw API swapping.
2. **HTTP Semantics & Desync Security (2021–2025):** RFC 9110/9112/9114 (2022); Jabiyev et al. (*T-Reqs*, ACM CCS '21); Mu et al. (*HDHUNTER*, USENIX Security '25) — preventing `CWE-444` request smuggling and `CWE-22` path escapes.
3. **Resilient DNS (2020–2024):** RFC 8767 (2020) *Serve-Stale* resiliency; RFC 9250 (2022) *DoQ*; RFC 9499 (2024) *DNS Terminology*.
4. **Hybrid FEC+ARQ Loss Recovery (2021–2024):** RFC 8985 (2021) *RACK-TLP*; RFC 9000/9002 (2021) *QUIC*; RFC 9265 (2022) *FEC+CC*; Michel et al. (*FlEC*, IEEE/ACM ToN '23) & Michel & Bonaventure (*QUIRL*, IEEE/ACM ToN '24).

### Slide 7–8: Comparative Synthesis Matrix & Novel Architecture *(Srinath)*
- Contrasts Legacy `pthread`/`select` Toy Servers, Flash (1999), Production Nginx, and **`MiniServe v2.0`**, highlighting our **5-in-1 integration**:
  - Dual `epoll`/`poll` backend + `CWE-22`-validated static RAM cache (**~20×–24×** vs. `--no-cache` on WSL2 9P)
  - Adaptive load-conditioned Keep-Alive + Slowloris `408` + `CWE-444` smuggling guard
  - Non-blocking `eventfd` DNS worker + **RFC 8767 Serve-Stale** cache
  - **Hybrid Selective-Repeat ARQ ($W=8$) + Block XOR-FEC ($K=4$)** over UDP (0-RTT single-loss recovery)
  - Embedded live `/status` telemetry dashboard

### Slide 9: Comprehensive Research Gap Table *(Padmavati)*

| Gap | Limitation in Existing Servers | 2020–2026 Reference | `MiniServe v2.0` Novel Solution |
|---|---|---|---|
| **G1** | Blocking I/O or uncached repeated filesystem syscalls | OSDI '23 [10], PVLDB '26 [15] | Dual `epoll`/`poll` loop + `TCP_NODELAY`/`MSG_MORE` + bounded static RAM cache |
| **G2** | Static Keep-Alive & Slowloris / `CWE-444` / `CWE-22` risks | RFC 9112, CCS '21, USENIX Sec '25 [14] | Dual-timer adaptive Keep-Alive + `408` deadline + `CWE-444` & `realpath()` guards |
| **G3** | Synchronous blocking DNS + outage failures | RFC 8767 (2020), RFC 9499 (2024) | Non-blocking `eventfd` worker + **RFC 8767** 300s Serve-Stale fallback |
| **G4** | Pure-ARQ / TCP stalls waiting for RTO on every loss | RFC 9002, RFC 9265, IEEE/ACM ToN '23/'24 | **Hybrid SR-ARQ + XOR-FEC ($K=4$)** 0-RTT recovery + RFC 6298 RTO |
| **G5** | No live runtime observability | Production telemetry practices | Live `/status` interactive HTML & `/api/status` JSON API |

### Slide 10–12: Empirical Proof, Roadmap & Viva Q&A *(All)*
- **Verified Observed Results (WSL2 Linux 6.6.87.2, GCC 15.2.0, Multi-Trial Means):**
  - Static RAM Cache (WSL2 9P A/B): `/sample.txt` `113.3 req/s` (`--no-cache`) → **2,722.5 req/s** (`0` errors up to 200c); `/payload_64k.txt` `127.0` → **2,547.8 req/s** (**159.39 MB/s**).
  - RUDP 30% Packet Loss (80 pkts, 3-trial mean): `hybrid-fec` achieves **100.00% delivery in 141.77 ms** (recovering **11.7 packets at 0-RTT via XOR-FEC**) vs. `660.94 ms` (`stopwait`) and `311.97 ms` (`sr-arq`).
  - Memory Safety: **Valgrind** `0 bytes in 0 blocks` leaked (`124 allocs, 124 frees, 646,199 B`, `0 errors`) + **ASan/UBSan** **15/15 test groups** clean.
