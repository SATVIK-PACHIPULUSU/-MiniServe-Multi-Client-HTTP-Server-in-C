# MiniServe v2.0 — Codebase Walkthrough & File Guide

This guide explains how every file in **MiniServe v2.0** (implementing the course project `MiniServe: Multi-Client HTTP Server in C`) works, how requests flow through the C11 codebase, and how to compile, harden-test, and benchmark it on Linux / WSL2.

---

## 1. Repository Map

| Path | Role | Key Symbols & Responsibilities |
|---|---|---|
| [`Makefile`](Makefile) | Build & Verification | C11 (`-std=c11 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L -D_XOPEN_SOURCE=700 -MMD -MP`), `release` (`-O2`), `debug`, `asan`, `ubsan`, `test`, `valgrind`, `bench`. |
| [`README.md`](README.md) | Project Overview | Capabilities, layout, build commands, and verified multi-trial WSL2 benchmarks. |
| [`include/miniserve.h`](include/miniserve.h) | Shared Config, Metrics & Logging | `server_config_t`, `server_metrics_t` (`<stdatomic.h>` counters), `MS_LOG()` (`LOG_ERR`/`WARN`/`INFO`/`DBG`), `MAX_STATIC_SERVE_BYTES` (`16 MiB`), `MAX_CONNS 1024`, monotonic `ms_now_ms()`/`ms_now_us()`. |
| [`include/server.h`](include/server.h) | Server Entry Header | Declares `server_run(const server_config_t *cfg, server_metrics_t *metrics)`. |
| [`include/http.h`](include/http.h) | HTTP State & Parser API | `conn_state_t` (`CONN_READ_REQ`, `CONN_WAIT_DNS`, `CONN_WRITE_RESP`, `CONN_CLOSE`), `http_conn_t` (with monotonic `conn_id` + `dns_wait_start_ms`), `http_process_request()`, `http_sanitize_path()`, `http_build_timeout_408()`, `http_build_dns_timeout_504()`, `http_finish_async_dns()`. |
| [`include/dns.h`](include/dns.h) | Async DNS & Serve-Stale API | `dns_result_t`, `dns_async_done_t` (`conn_id`), `DNS_CACHE_TTL_SEC 30`, `DNS_STALE_TTL_SEC 300`, `DNS_ASYNC_TIMEOUT_MS 15000ULL`, `dns_cache_configure()`, `dns_async_init()`, `dns_async_submit()`. |
| [`include/rudp.h`](include/rudp.h) | RUDP + XOR-FEC Wire Format | `rudp_mode_t` (`stopwait`, `sr-arq`, `hybrid-fec`), packed wire header `rudp_packet_t` (`RUDP_MAGIC 0x4D535255`), `RUDP_FEC_K 4`, `RUDP_WINDOW_SIZE 8`, `RUDP_MAX_RETRIES 10`, `rudp_report_t` (with `throughput_kbps`). |
| [`src/main.c`](src/main.c) | CLI & Shared-Memory Bootstrap | Parses `-p`, `-u`, `-r`, `-m <epoll\|poll>`, `-t`, `--header-timeout`, `--dns-ttl`, `--no-cache`, `-l`, `-w`, `-q`/`-v`, `--dns`, `--rudp-client`; allocates `server_metrics_t` in `mmap(MAP_SHARED)` when `workers > 1`. |
| [`src/server_epoll.c`](src/server_epoll.c) | Dual Event Loop & Adaptive Reaper | Spawns `-w` workers via `server_run_worker()`, runs `epoll` or `poll` loop, handles non-blocking `recv()`/`send()` (`EAGAIN`), iterative pipelining, `conn_id`-guarded DNS wakeups, `503` backpressure, and 4-stage `run_adaptive_reaper()`. |
| [`src/http.c`](src/http.c) | HTTP/1.1 Parser, Security & Telemetry | RFC 9112 line-by-line header/Host/grammar validator (`CWE-444` obs-fold & pre-colon space blocks, `405 Allow`, `414`), `CWE-22` `realpath()` + race-free `open(O_NOFOLLOW \| O_CLOEXEC)`, 16-slot RAM cache, `/status`, `/api/status`, `/api/dns`, `/api/rudp/test`. |
| [`src/dns.c`](src/dns.c) | Async DNS Pool & RFC 8767 Cache | 64-entry mutex-protected TTL cache + 300 s Serve-Stale grace window, 2-thread `getaddrinfo()` worker pool with capacity reservation and `eventfd` wakeup. |
| [`src/rudp.c`](src/rudp.c) | Reliable UDP + XOR-FEC Engine | Zero-initialized packet handling, `bad_packets` validation, Stop-Wait, SR-ARQ (`W=8`), Hybrid XOR-FEC (`K=4`) for 0-RTT 1-in-4 recovery (refusing impossible `>= 2`-loss/missing-parity/partial-block recoveries), RFC 6298 + RFC 9002 RTT gating. |
| [`tests/test_suite.py`](tests/test_suite.py) | Verification & Benchmark Suite | 15 test cases across build, `epoll`/`poll`, security, DNS, raw UDP XOR-FEC guards, dashboard, and `SO_REUSEPORT`, plus multi-trial `--bench` harness writing to `benchmarks/`. |
| [`www/`](www/) | Static Assets | `index.html`, `style.css`, `sample.txt` (132 B), `payload_64k.txt` (65,600 B). |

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
