# MiniServe review 3

Run on Linux with GCC, make, Python 3.9+, wrk, strace and iproute2.
Use a disposable machine for load tests. Run from the repository root.

    make release && make test
    make asan && make test
    make release && python3 tests/review3_bench.py
    bash scripts/netem_bench.sh --dry-run

For live trials isolate loopback in a new network namespace after building (unprivileged `unshare -r -n` works on WSL2/Ubuntu without sudo when user namespaces are enabled):

    unshare -r -n bash -c 'ip link set lo up && bash scripts/netem_bench.sh'

Inspect `benchmarks/review3-20261228-060530/` for raw `wrk` output, errors, syscall summaries, and `quota.json`, and `benchmarks/netem.1vVQjj/` for the 36 corrected transport trials (including `burst_loss_15pct` via `gemodel 10% 50% 90% 0%` and Karn-safe `first_send_us` RTT tracking in `src/rudp.c`).
The native comparison uses `/tmp`. Check the mount type before drawing conclusions.
The quota experiment attempts 800 idle sockets from `127.0.0.2` and 50 requests from `127.0.0.1`.

Both `--ip-limit` and `--ip-rate` default to zero (disabled). Limits are per worker.
Use one worker for a single budget. The TCP and UDP listeners use dual-stack `AF_INET6` (`IPV6_V6ONLY=0`) with automatic IPv4 fallback.
The rate bucket refills each second continuously up to one second of requests and emits `X-RateLimit-*` / `Retry-After` headers.
The DNS pool shares identical host and outage-mode requests within a worker, and `--dns-udp` / `/api/dns?resolver=` provides an opt-in raw RFC 1035 wire UDP stub (blocked in `--strict-security`).
The 64 pending/completed slot limit includes followers. Large files above 64 KiB, `206` byte ranges, and uncached nonempty GET responses use `sendfile`. Keep static files immutable
during transfer. The existing 16 MiB maximum remains in effect.
`GET /api/events` (64-slot ring) and `GET /api/rudp/trace` (128-slot UDP frame ring) expose CWE-117-sanitized `MAP_SHARED` live server traces for `www/MiniServe_Analyzer.html` (returning RFC 7807 `403 Forbidden` under `--strict-security`).
Run `python3 tests/analyzer_integration.py` (or `make test`) to verify `MiniServe_Analyzer.html`, `Range 206`, `OPTIONS 204`, `/api/status`, `/api/events`, `/api/rudp/trace`, `/metrics`, `/api/dns`, and `/api/rudp/test` across `poll` and `epoll` (cached and `--no-cache`).
