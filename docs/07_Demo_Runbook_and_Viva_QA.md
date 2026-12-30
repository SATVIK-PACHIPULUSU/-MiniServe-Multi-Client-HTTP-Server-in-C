# MiniServe v2.0 — Final Demonstration Runbook, Verification Checklist & Viva Q&A

**Course:** Computer Networks & Network Programming (`25CS2208E`) | KL University Hyderabad | Group G-1 (Sec A7)

---

## 1. Live Demonstration Commands (WSL2 / Linux)

```bash
cd /mnt/e/Projects/MiniServe

# Step 1: Clean Release Build
make clean && make

# Step 2: Start MiniServe (HTTP :8080, UDP RUDP :8081, epoll backend)
./bin/miniserve -p 8080 -u 8081 -r ./www -m epoll -t 10 --header-timeout 3
```

In a second terminal:
```bash
# Step 3: Browser Analyzer Lab, Dashboard & HTTP Protocol Probes
curl -i http://127.0.0.1:8080/sample.txt
curl -i -H "Range: bytes=0-15" http://127.0.0.1:8080/sample.txt   # Expect 206 Partial Content
curl -i -X OPTIONS http://127.0.0.1:8080/api/status               # Expect 204 No Content + Allow
curl -s http://127.0.0.1:8080/api/status | python3 -m json.tool
curl -s http://127.0.0.1:8080/api/events | python3 -m json.tool
curl -s http://127.0.0.1:8080/api/rudp/trace | python3 -m json.tool
# Open http://127.0.0.1:8080/MiniServe_Analyzer.html in browser (click "Viva Demo Mode" & "Live analyzer" -> Connect)
# Or open http://127.0.0.1:8080/status for the embedded single-page dashboard

# Step 4: Security Proofs (CWE-22, CWE-444, RFC 7807 API Error)
curl -i --path-as-is http://127.0.0.1:8080/../../etc/passwd      # Expect 403 Forbidden
curl -i -X POST http://127.0.0.1:8080/api/status                  # Expect 405 application/problem+json
printf "GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" | nc -q1 127.0.0.1 8080  # Expect 400 Bad Request

# Step 5: Async DNS + RFC 8767 Serve-Stale + Raw RFC 1035 Wire UDP DNS
curl -s "http://127.0.0.1:8080/api/dns?host=localhost"
curl -s "http://127.0.0.1:8080/api/dns?host=localhost&simulate_outage=1"   # Expect "stale":true
./bin/miniserve --dns-udp 1.1.1.1 example.com

# Step 6: Hybrid SR-ARQ + XOR-FEC Packet-Loss Recovery
./bin/miniserve --rudp-client 127.0.0.1 8081 --count 80 --loss 20 --rudp-mode stopwait
./bin/miniserve --rudp-client 127.0.0.1 8081 --count 80 --loss 20 --rudp-mode sr-arq
./bin/miniserve --rudp-client 127.0.0.1 8081 --count 80 --loss 20 --rudp-mode hybrid-fec

# Step 7: Automated Test, Sanitizer, Valgrind & Live Netem Suite
make release && make test
make asan && make test
make ubsan && make test
make release && make valgrind
unshare -r -n bash -c 'ip link set lo up && bash scripts/netem_bench.sh'
```

---

## 2. Final Verification Checklist

- [x] `make` (`-std=c11 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L -D_XOPEN_SOURCE=700 -MMD -MP -O2`): 0 warnings, 0 errors
- [x] `make release && make test`, `make asan && make test`, `make ubsan && make test`: **18/18** `test_suite.py` + `review3.py` (`poll`/`epoll`) + **4/4** `analyzer_integration.py` configs passed (`0` sanitizer errors)
- [x] `make valgrind`: **11/11** test groups pass, `299 allocs, 299 frees, 1,589,332 bytes`, `0 bytes in 0 blocks`, `0 errors`
- [x] Real-browser Playwright QA passed against live `./bin/miniserve` (`MiniServe_Analyzer.html` topology, Viva mode, `/api/events`, `/api/rudp/trace`, `Range 206`, `OPTIONS 204`, charts, exports, **9/9** smoke checks)
- [x] Live `tc netem` sweep (`benchmarks/netem.1vVQjj/`) verified across 36 valid trials (`delay_20ms`, `jitter_20ms_5ms`, `reorder_25pct`, `burst_loss_15pct` with `gemodel 10% 50% 90% 0%`)
- [x] Benchmark CSV/JSON saved in `benchmarks/` and logs saved in `logs/`

---

## 3. Viva Preparation Questions & Answers

1. **Q: Why does `Makefile` define both `-D_POSIX_C_SOURCE=200809L` and `-D_XOPEN_SOURCE=700` under `-std=c11`?**  
   **A:** On strict POSIX C11 toolchains, glibc guards XSI functions like `realpath()` behind `__USE_MISC || __USE_XOPEN_EXTENDED`. Defining `_XOPEN_SOURCE=700` guarantees `realpath()`, `fileno()`, `rand_r()`, and `clock_gettime()` are cleanly declared without loosening `-Werror`.

2. **Q: How do you prevent `recv()` and `send()` from failing or truncating on non-blocking sockets?**  
   **A:** `handle_client_read()` loops until `EAGAIN`/`EWOULDBLOCK`, keeping partial headers buffered until `\r\n\r\n` arrives. `handle_client_write()` tracks `resp_hdr_sent` and `resp_body_sent` offsets; on `EAGAIN`, `epoll` arms `EPOLLOUT` (and `poll` sets `POLLOUT`) to resume cleanly.

3. **Q: How does `MiniServe` prevent `CWE-22` path traversal and TOCTOU symlink races?**  
   **A:** `http_sanitize_path()` decodes `%XX`, rejects `%00`, backslashes `\`, control characters, and `..`, resolves canonical `doc_root` and target with `realpath()`, verifies prefix containment, and `http_process_request()` opens the canonical path using `open(..., O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` followed by `fstat()`.

4. **Q: What `CWE-444` HTTP request-smuggling vectors does the parser block?**  
   **A:** `parse_http_headers()` rejects conflicting `Content-Length` + `Transfer-Encoding`, multiple `Content-Length` headers, non-digit lengths, whitespace before `:` (`Content-Length :`), obsolete line folding (`obs-fold`), bare LF, missing/duplicate `Host` in HTTP/1.1, and body-carrying `GET`/`HEAD` requests.

5. **Q: How does the dual-timer adaptive reaper protect against both Slowloris and idle socket exhaustion?**  
   **A:** When partial headers (`req_len > 0`) exceed `--header-timeout` (`header_timeout_sec`), the reaper emits `408 Request Timeout` and closes the socket. For idle Keep-Alive sockets (`req_len == 0`), it shrinks the idle limit dynamically via $T_{\text{eff}} = \max(1000\text{ ms}, T_{\text{base}}(1 - 0.75 \cdot N_{\text{active}}/N_{\text{max}}))$.

6. **Q: Why is `getaddrinfo()` offloaded to a worker thread pool with `eventfd`?**  
   **A:** `getaddrinfo()` performs synchronous network I/O and would freeze all other TCP/UDP clients inside the single-threaded `epoll`/`poll` loop. Worker threads run `getaddrinfo()` off-loop and write to `eventfd` so the multiplexer wakes immediately; `conn_id` checks prevent stale completions from affecting recycled FDs.

7. **Q: Is `MiniServe`'s DNS subsystem limited to `getaddrinfo()`, or does it also speak wire DNS?**  
   **A:** Both! Normal `/api/dns` caching uses `getaddrinfo()` offloaded to a 2-thread `eventfd` pool with a 64-slot **RFC 8767 Serve-Stale** (`300 s`) + `5 s` negative cache, while `dns_resolve_wire_udp()` (`--dns-udp <ip[:port]> <host>` CLI and `/api/dns?resolver=`) builds and parses raw **RFC 1035 binary UDP DNS** packets (`A`/`AAAA` + `0xC0` pointer compression) with zero external libraries.

8. **Q: Explain mathematically when `K=4` XOR-FEC recovers a packet and when it cannot.**  
   **A:** With 1 parity packet $F_g = p_0 \oplus p_1 \oplus p_2 \oplus p_3$ (and XORed length), if **exact 1** data packet $p_m$ is missing and the other 3 data packets plus $F_g$ arrive, $p_m = F_g \oplus \bigoplus_{k \ne m} p_k$ recovers in **0 RTT**. If $\ge 2$ packets or the parity packet drops—or in an incomplete `<4` tail block—XOR algebra cannot solve two unknowns; `try_fec_recover()` refuses recovery and SR-ARQ retransmits safely.

9. **Q: How does RFC 9002 anti-ambiguity prevent `SRTT`/`RTO` corruption in RUDP?**  
   **A:** Every packet carries `tx_attempt` (`0` = first send, `>0` = retransmit) and every ACK carries `flags` (`bit 0` = recovered via FEC). `update_rtt()` only ingests RTT samples when `tx_attempt == 0 && !(flags & 1)`, preventing Karn's ambiguity and artificial 0-RTT FEC spikes from biasing `RTO`.

10. **Q: Why did the static RAM cache yield ~20×–24× higher throughput in your benchmark, and would that hold everywhere?**  
    **A:** In WSL2 (`/mnt/e`), uncached `realpath()`/`open()`/`fstat()`/`read()` calls cross the Windows/Linux 9P VM boundary (`113–127 req/s`). Serving validated files from the 16-slot RAM cache avoids 9P traversal (`2,547–2,722 req/s`). On native Linux ext4/tmpfs page cache, the uncached baseline is much faster, so the ratio is WSL2-9P-specific.

11. **Q: Why do forked `-w` (`SO_REUSEPORT`) workers share accurate telemetry in `/api/status`?**  
    **A:** When `workers > 1`, `main.c` allocates `server_metrics_t` in `mmap(MAP_SHARED | MAP_ANONYMOUS)` memory and all counters use C11 `<stdatomic.h>` atomics, so every worker updates the same shared counters.

12. **Q: How do you prove `MiniServe` has zero memory leaks and undefined behavior?**  
    **A:** By building under `-fsanitize=address,undefined` (`make asan`) and `-fsanitize=undefined` (`make ubsan`) with all 18 test groups, `review3.py`, and 4 analyzer configs passing, plus full Valgrind Memcheck (`make valgrind`) confirming `299 allocs, 299 frees, 1,589,332 bytes`, `0 bytes in 0 blocks` leaked, and `0 errors`.
