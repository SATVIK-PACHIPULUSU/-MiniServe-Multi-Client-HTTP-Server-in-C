#include "miniserve.h"
#include "dns.h"
#include "http.h"
#include "rudp.h"
#include "server.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

int g_log_level = LOG_INFO;

static void print_usage(const char *prog) {
    printf("MiniServe %s - Adaptive Event-Driven HTTP/1.1 + Async DNS + Hybrid RUDP Server\n"
           "Usage:\n"
           "  %s [options]\n\n"
           "Server Options:\n"
           "  -p, --port <port>           HTTP TCP port (default: %d)\n"
           "  -u, --udp-port <port>       UDP RUDP port (default: %d)\n"
           "  -r, --root <dir>            Document root directory (default: %s)\n"
           "  -m, --mode <epoll|poll>     I/O multiplexing backend (default: epoll)\n"
           "  -t, --timeout <sec>         Keep-Alive idle timeout in seconds (default: %d)\n"
           "  --header-timeout <sec>      Header-read Slowloris deadline in seconds (default: %d)\n"
           "  --ip-limit <n>              Connections per IP per worker (0 disables)\n"
           "  --ip-rate <n>               Requests/sec per IP per worker (one second burst)\n"
           "  --max-conns <num>           Max concurrent TCP connections (16..%d, default: %d)\n"
           "  --max-req-bytes <bytes>     Max HTTP request header block (1024..8191, default: 8191)\n"
           "  --dns-ttl <sec>             Fresh DNS cache TTL in seconds (default: %d)\n"
           "  --no-cache                  Disable static file RAM cache (benchmark/testing)\n"
           "  --strict-security           Minimize Server banner and error details\n"
           "  --autoindex                 Enable directory listing when index.html is absent\n"
           "  -l, --loss <pct>            Simulated server-side UDP loss %% (default: %d)\n"
           "  -w, --workers <num>         Number of SO_REUSEPORT worker processes (default: %d)\n"
           "  -q, --quiet                 Only log errors and warnings\n"
           "  -v, --verbose               Enable debug logging\n\n"
           "Utility / Client Modes:\n"
           "  --dns <hostname>            Resolve hostname via getaddrinfo() + RFC 8767 cache\n"
           "  --dns-udp <ip[:port]> <h>   Resolve hostname via raw RFC 1035 UDP wire query\n"
           "  --rudp-client <ip> <port> [--count N] [--loss P] [--rudp-mode stopwait|sr-arq|hybrid-fec]\n"
           "                              [--rudp-win W] [--rudp-rto-ms MS]\n"
           "                              Run RUDP packet-loss recovery burst against server\n"
           "  -h, --help                  Show this help\n",
           MINISERVE_VERSION, prog, DEFAULT_HTTP_PORT, DEFAULT_UDP_PORT,
           DEFAULT_DOC_ROOT, DEFAULT_KEEPALIVE_TIMEOUT_SEC, DEFAULT_HEADER_TIMEOUT_SEC,
           MAX_CONNS, MAX_CONNS, DNS_CACHE_TTL_SEC, 0, 1);
}

int main(int argc, char **argv) {
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.http_port = DEFAULT_HTTP_PORT;
    cfg.udp_port = DEFAULT_UDP_PORT;
    snprintf(cfg.doc_root, sizeof(cfg.doc_root), "%s", DEFAULT_DOC_ROOT);
    cfg.keepalive_timeout_sec = DEFAULT_KEEPALIVE_TIMEOUT_SEC;
    cfg.header_timeout_sec = DEFAULT_HEADER_TIMEOUT_SEC;
    cfg.keepalive_max_reqs = DEFAULT_KEEPALIVE_MAX_REQS;
    cfg.max_conns = MAX_CONNS;
    cfg.max_req_bytes = HTTP_REQ_BUF_SIZE - 1;
    cfg.udp_loss_pct = 0;
    cfg.rudp_window = RUDP_WINDOW_SIZE;
    cfg.rudp_init_rto_ms = (int)(RUDP_INIT_RTO_US / 1000ULL);
    cfg.io_mode = IO_EPOLL;
    cfg.workers = 1;
    cfg.disable_cache = false;
    cfg.strict_security = false;
    cfg.log_level = LOG_INFO;

    const char *dns_host = NULL;
    const char *dns_udp_srv = NULL;
    const char *dns_udp_host = NULL;
    const char *rudp_host = NULL;
    uint16_t rudp_port = DEFAULT_UDP_PORT;
    int rudp_count = 60;
    int rudp_loss = 20;
    rudp_mode_t rudp_mode = RUDP_MODE_HYBRID_FEC;
    int dns_ttl_sec = DNS_CACHE_TTL_SEC;

    for (int i = 1; i < argc; i++) {
        if ((strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--port") == 0) && i + 1 < argc) {
            cfg.http_port = (uint16_t)atoi(argv[++i]);
        } else if ((strcmp(argv[i], "-u") == 0 || strcmp(argv[i], "--udp-port") == 0) && i + 1 < argc) {
            cfg.udp_port = (uint16_t)atoi(argv[++i]);
        } else if ((strcmp(argv[i], "-r") == 0 || strcmp(argv[i], "--root") == 0) && i + 1 < argc) {
            snprintf(cfg.doc_root, sizeof(cfg.doc_root), "%s", argv[++i]);
        } else if ((strcmp(argv[i], "-m") == 0 || strcmp(argv[i], "--mode") == 0) && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "poll") == 0) cfg.io_mode = IO_POLL;
            else if (strcmp(m, "epoll") == 0) cfg.io_mode = IO_EPOLL;
            else {
                fprintf(stderr, "Invalid I/O mode: %s (expected epoll or poll)\n", m);
                return 1;
            }
        } else if ((strcmp(argv[i], "-t") == 0 || strcmp(argv[i], "--timeout") == 0) && i + 1 < argc) {
            cfg.keepalive_timeout_sec = atoi(argv[++i]);
            if (cfg.keepalive_timeout_sec < 1) cfg.keepalive_timeout_sec = 1;
        } else if (strcmp(argv[i], "--header-timeout") == 0 && i + 1 < argc) {
            cfg.header_timeout_sec = atoi(argv[++i]);
            if (cfg.header_timeout_sec < 1) cfg.header_timeout_sec = 1;
        } else if ((!strcmp(argv[i], "--ip-limit") || !strcmp(argv[i], "--ip-rate")) && i + 1 < argc) {
            int *value = !strcmp(argv[i], "--ip-limit") ? &cfg.ip_limit : &cfg.ip_rate;
            char *end;
            const char *arg = argv[++i];
            long n = strtol(arg, &end, 10);
            if (end == arg || *end || n < 0 || n > 1000000) return 1;
            *value = (int)n;
        } else if (strcmp(argv[i], "--max-conns") == 0 && i + 1 < argc) {
            cfg.max_conns = atoi(argv[++i]);
            if (cfg.max_conns < 16) cfg.max_conns = 16;
            if (cfg.max_conns > MAX_CONNS) cfg.max_conns = MAX_CONNS;
        } else if (strcmp(argv[i], "--max-req-bytes") == 0 && i + 1 < argc) {
            cfg.max_req_bytes = atoi(argv[++i]);
            if (cfg.max_req_bytes < 1024) cfg.max_req_bytes = 1024;
            if (cfg.max_req_bytes >= HTTP_REQ_BUF_SIZE) cfg.max_req_bytes = HTTP_REQ_BUF_SIZE - 1;
        } else if (strcmp(argv[i], "--dns-ttl") == 0 && i + 1 < argc) {
            dns_ttl_sec = atoi(argv[++i]);
            if (dns_ttl_sec < 1) dns_ttl_sec = 1;
        } else if (strcmp(argv[i], "--no-cache") == 0) {
            cfg.disable_cache = true;
        } else if (strcmp(argv[i], "--strict-security") == 0) {
            cfg.strict_security = true;
        } else if (strcmp(argv[i], "--autoindex") == 0) {
            cfg.autoindex = true;
        } else if ((strcmp(argv[i], "-l") == 0 || strcmp(argv[i], "--loss") == 0) && i + 1 < argc) {
            int l = atoi(argv[++i]);
            if (l < 0) l = 0;
            if (l > 90) l = 90;
            cfg.udp_loss_pct = l;
            rudp_loss = l;
        } else if ((strcmp(argv[i], "-w") == 0 || strcmp(argv[i], "--workers") == 0) && i + 1 < argc) {
            cfg.workers = atoi(argv[++i]);
            if (cfg.workers < 1) cfg.workers = 1;
            if (cfg.workers > 32) cfg.workers = 32;
        } else if (strcmp(argv[i], "-q") == 0 || strcmp(argv[i], "--quiet") == 0) {
            cfg.log_level = LOG_WARN;
        } else if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0) {
            cfg.log_level = LOG_DBG;
        } else if (strcmp(argv[i], "--dns") == 0 && i + 1 < argc) {
            dns_host = argv[++i];
        } else if (strcmp(argv[i], "--dns-udp") == 0 && i + 2 < argc) {
            dns_udp_srv = argv[++i];
            dns_udp_host = argv[++i];
        } else if (strcmp(argv[i], "--rudp-client") == 0 && i + 2 < argc) {
            rudp_host = argv[++i];
            rudp_port = (uint16_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--count") == 0 && i + 1 < argc) {
            rudp_count = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--rudp-mode") == 0 && i + 1 < argc) {
            rudp_mode = rudp_parse_mode(argv[++i]);
        } else if (strcmp(argv[i], "--rudp-win") == 0 && i + 1 < argc) {
            cfg.rudp_window = atoi(argv[++i]);
            if (cfg.rudp_window < 1) cfg.rudp_window = 1;
            if (cfg.rudp_window > 32) cfg.rudp_window = 32;
        } else if (strcmp(argv[i], "--rudp-rto-ms") == 0 && i + 1 < argc) {
            cfg.rudp_init_rto_ms = atoi(argv[++i]);
            if (cfg.rudp_init_rto_ms < 5) cfg.rudp_init_rto_ms = 5;
            if (cfg.rudp_init_rto_ms > 5000) cfg.rudp_init_rto_ms = 5000;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown or incomplete argument: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }

    g_log_level = cfg.log_level;
    rudp_set_config(cfg.rudp_window, cfg.rudp_init_rto_ms);

    bool shared_mmap = (cfg.workers > 1 && !dns_host && !rudp_host);
    server_metrics_t *metrics = NULL;
    if (shared_mmap) {
        metrics = mmap(NULL, sizeof(server_metrics_t), PROT_READ | PROT_WRITE,
                       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (metrics == MAP_FAILED) metrics = NULL;
        if (metrics) memset(metrics, 0, sizeof(*metrics));
    }
    if (!metrics) {
        shared_mmap = false;
        metrics = calloc(1, sizeof(server_metrics_t));
        if (!metrics) {
            perror("calloc metrics");
            return 1;
        }
    }

    metrics->start_time_ms = ms_now_ms();
    dns_cache_init();
    dns_cache_configure(dns_ttl_sec, (dns_ttl_sec > DNS_STALE_TTL_SEC) ? dns_ttl_sec * 2 : DNS_STALE_TTL_SEC);
    http_cache_init();

    int rc = 0;
    if (dns_udp_srv && dns_udp_host) {
        dns_result_t res;
        char err[128], json[1024];
        rc = dns_resolve_wire_udp(dns_udp_srv, dns_udp_host, &res, metrics, err, sizeof(err));
        dns_result_to_json(&res, rc == 0 ? "" : err, json, sizeof(json));
        printf("%s\n", json);
        rc = (rc == 0) ? 0 : 1;
    } else if (dns_host) {
        dns_result_t res;
        char err[128], json[1024];
        rc = dns_resolve_host(dns_host, false, &res, metrics, err, sizeof(err));
        dns_result_to_json(&res, rc == 0 ? "" : err, json, sizeof(json));
        printf("%s\n", json);
        rc = dns_resolve_host(dns_host, false, &res, metrics, err, sizeof(err));
        dns_result_to_json(&res, rc == 0 ? "" : err, json, sizeof(json));
        printf("%s\n", json);
        rc = (rc == 0) ? 0 : 1;
    } else if (rudp_host) {
        rudp_report_t rep;
        if (rudp_run_burst(rudp_host, rudp_port, rudp_count, rudp_loss, rudp_mode, metrics, &rep) != 0) {
            fprintf(stderr, "RUDP burst failed.\n");
            rc = 1;
        } else {
            printf("{\"mode\":\"%s\",\"count\":%d,\"loss_pct\":%d,\"delivered\":%d,"
                   "\"simulated_drops\":%d,\"retransmissions\":%d,\"fast_retransmits\":%d,\"dup_acks\":%d,\"fec_packets_sent\":%d,"
                   "\"fec_recoveries\":%d,\"failed\":%d,\"recovery_rate_pct\":%.2f,"
                   "\"srtt_ms\":%.3f,\"rto_ms\":%.3f,\"elapsed_ms\":%.3f,\"throughput_kbps\":%.2f}\n",
                   rudp_mode_str(rep.mode), rep.count, rep.loss_pct, rep.delivered,
                   rep.simulated_drops, rep.retransmissions, rep.fast_retransmits, rep.dup_acks, rep.fec_packets_sent,
                   rep.fec_recoveries, rep.failed, rep.recovery_rate_pct,
                   rep.srtt_ms, rep.rto_ms, rep.elapsed_ms, rep.throughput_kbps);
            rc = (rep.failed == 0) ? 0 : 1;
        }
    } else {
        rc = server_run(&cfg, metrics);
    }

    http_cache_destroy();
    dns_cache_destroy();
    if (shared_mmap) munmap(metrics, sizeof(server_metrics_t));
    else free(metrics);
    return rc;
}
