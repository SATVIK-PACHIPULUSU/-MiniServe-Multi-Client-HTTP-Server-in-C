# MiniServe v2.0 — Codebase Walkthrough & File Guide

This guide explains how every file in **MiniServe v2.0** (implementing the course project `MiniServe: Multi-Client HTTP Server in C`) works, how requests flow through the C11 codebase, and how to compile, harden-test, and benchmark it on Linux / WSL2.

---

## 1. Repository Map

| Path | Role | Key Symbols & Responsibilities |
|---|---|---|
| [`Makefile`](Makefile) | Build & Verification | C11 (`-std=c11 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L -D_XOPEN_SOURCE=700 -MMD -MP`), `release` (`-O2`), `debug`, `asan`, `ubsan`, `test`, `valgrind`, `bench`. |
| [`README.md`](README.md) | Project Overview | Capabilities, layout, build commands, and verified multi-trial WSL2 benchmarks. |
| [`include/miniserve.h`](include/miniserve.h) | Shared Config, Metrics & Tracing | `server_config_t` (`autoindex`), `server_metrics_t` (`<stdatomic.h>` counters + `MS_EVENT_RING_CAP 64` + `MS_RUDP_TRACE_CAP 128` rings), `ms_record_event()`, `ms_record_rudp_trace()`, `ms_log_sanitize()`, `MAX_CONNS 1024`. |
| [`include/server.h`](include/server.h) | Server Entry Header | Declares `server_run(const server_config_t *cfg, server_metrics_t *metrics)`. |
| [`include/http.h`](include/http.h) | HTTP State & Parser API | `conn_state_t`, `http_conn_t` (`conn_id`, `stream_offset`, `req_id`, `rate_limit`, `rate_remaining`, `dns_wait_start_ms`), `http_process_request()`, `http_sanitize_path()`, `http_build_timeout_408()`, `http_build_dns_timeout_504()`. |
| [`include/dns.h`](include/dns.h) | Async & Wire DNS API | `dns_result_t`, `dns_async_done_t` (`conn_id`), `DNS_CACHE_TTL_SEC 30`, `DNS_STALE_TTL_SEC 300`, `DNS_ASYNC_TIMEOUT_MS 15000ULL`, `dns_resolve_wire_udp()`, `dns_async_init()`, `dns_async_submit()`. |
| [`include/rudp.h`](include/rudp.h) | RUDP + XOR-FEC Wire Format | `rudp_mode_t` (`stopwait`, `sr-arq`, `hybrid-fec`), packed wire header `rudp_packet_t` (`RUDP_MAGIC 0x4D535255`), `RUDP_FEC_K 4`, `RUDP_WINDOW_SIZE 8`, `RUDP_MAX_RETRIES 10`, `rudp_report_t` (`fast_retransmits`, `throughput_kbps`). |
| [`src/main.c`](src/main.c) | CLI & Shared-Memory Bootstrap | Parses `-p`, `-u`, `-r`, `-m <epoll\|poll>`, `-t`, `--header-timeout`, `--dns-ttl`, `--no-cache`, `--autoindex`, `--ip-limit`, `--ip-rate`, `-w`, `-q`/`-v`, `--dns`, `--dns-udp`, `--rudp-client`; allocates `server_metrics_t` in `mmap(MAP_SHARED)` when `workers > 1`. |
| [`src/server_epoll.c`](src/server_epoll.c) | Dual-Stack Event Loop & Reaper | Binds dual-stack `AF_INET6` (`IPV6_V6ONLY=0`) TCP/UDP sockets, spawns `-w` workers, runs `epoll`/`poll`, handles non-blocking `writev()` & `sendfile(fd, &stream_offset)`, `conn_id` DNS wakeups, `503`/`429`, and 4-stage `run_adaptive_reaper()`. |
| [`src/http.c`](src/http.c) | HTTP/1.1 Parser, Extensions & APIs | RFC 9112 parser (`CWE-444`), `CWE-22` `realpath()`+`O_NOFOLLOW`, RAM cache + `sendfile()`, `Range 206`/`416`, `If-Modified-Since 304`, `OPTIONS 204`, `X-Request-ID`, `X-RateLimit-*` `429`, RFC 7807 `problem+json`, `--autoindex`, `/status`, `/api/status`, `/api/events`, `/api/rudp/trace`, `/metrics`, `/api/dns`, `/api/rudp/test`. |
| [`src/dns.c`](src/dns.c) | Async DNS Pool & RFC 1035 Wire Stub | 64-entry TTL + 300 s Serve-Stale cache, 2-thread `getaddrinfo()` worker pool with request coalescing & `eventfd`, plus raw RFC 1035 UDP DNS query/response parser (`dns_resolve_wire_udp()`). |
| [`src/rudp.c`](src/rudp.c) | Reliable UDP + XOR-FEC Engine | Dual-stack UDP client/server, zero-initialized packets, `bad_packets`, Stop-Wait, SR-ARQ (`W=8`), Hybrid XOR-FEC (`K=4`), RFC 5681 3-DupACK Fast Retransmit, Karn-safe `first_send_us` RTT/RTO gating, live `ms_record_rudp_trace()`. |
| [`tests/`](tests/) | Verification & Benchmark Suites | `test_suite.py` (18 groups + `--valgrind`/`--bench`), `review3.py` (quotas, `sendfile`, coalesced DNS), `analyzer_integration.py` (4 configs), and `review3_bench.py` (`wrk` + `strace`). |
| [`scripts/netem_bench.sh`](scripts/netem_bench.sh) | `tc netem` Transport Harness | Isolated namespace loopback sweep across delay, jitter, 25% reorder, and 15% Markov burst loss (`gemodel 10% 50% 90% 0%`). |
| [`www/`](www/) | Static Assets & Visual Analyzer | `index.html`, `MiniServe_Analyzer.html` (interactive topology, RUDP simulator, live `/api/events` trace, dual charts, Viva mode), `app.js`, `style.css`, `sample.txt`, `payload_64k.txt`. |
| [`Dockerfile`](Dockerfile) | Container Build | Two-stage Ubuntu 24.04 C11 build & runtime image exposing `8080/tcp` and `8081/udp`. |

---

## 2. End-to-End Request Lifecycle

1. **Startup:** `main()` validates arguments, initializes shared/private `server_metrics_t` and caches, and invokes `server_run()`. With `-w > 1`, `fork()` launches worker processes sharing `SO_REUSEPORT` TCP/UDP sockets and `MAP_SHARED` atomic metrics.
2. **Non-Blocking Read & Parse:** `handle_client_read()` drains `recv()` until `EAGAIN`. Once `\r\n\r\n` arrives, `http_process_request()` validates the strict `METHOD SP target SP HTTP/1.[01]` request line and line-by-line headers (`parse_http_headers`).
3. **Dispatch & Security:**
   - `/status` & `/api/status`: HTML telemetry UI and atomic JSON metrics.
   - `/api/dns`: Fresh cache hits reply immediately; misses enqueue a `(fd, conn_id)` job into the 2-thread DNS pool (`CONN_WAIT_DNS`), waking the multiplexer via `eventfd`.
   - `/api/rudp/test`: Strictly validates `count`, `loss`, and `mode`, launching a background UDP burst test.
   - Static files: Uses the 16-slot RAM cache unless `--no-cache` is set or path contains `..`/`\`/`%`; misses run `http_sanitize_path()` + `open(..., O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` + `fstat()` (`16 MiB` limit).
4. **Iterative Write & Reaper:** `handle_client_write()` flushes headers (`MSG_MORE`) and body cleanly across `EAGAIN` boundaries and iterates synchronously over any pipelined request buffered on Keep-Alive sockets. Every ~500 ms, `run_adaptive_reaper()` enforces Slowloris (`408`), stalled DNS (`504`), stalled writes, and load-scaled idle Keep-Alive timeouts.
