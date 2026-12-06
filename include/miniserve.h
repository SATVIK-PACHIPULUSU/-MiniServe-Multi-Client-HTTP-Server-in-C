#ifndef MINISERVE_H
#define MINISERVE_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define MINISERVE_VERSION "2.0.0"
#define DEFAULT_HTTP_PORT 8080
#define DEFAULT_UDP_PORT 8081
#define DEFAULT_DOC_ROOT "./www"
#define DEFAULT_KEEPALIVE_TIMEOUT_SEC 10
#define DEFAULT_HEADER_TIMEOUT_SEC 3
#define DEFAULT_KEEPALIVE_MAX_REQS 100
#define MAX_EVENTS 128
#define MAX_CONNS 1024
#define MAX_STATIC_SERVE_BYTES (16U * 1024U * 1024U)
#define LAT_HIST_BUCKETS 8 /* <=500us, 1ms, 2ms, 5ms, 10ms, 25ms, 50ms, +Inf */

typedef enum {
    IO_EPOLL = 0,
    IO_POLL  = 1
} io_mode_t;

typedef enum {
    LOG_ERR  = 0,
    LOG_WARN = 1,
    LOG_INFO = 2,
    LOG_DBG  = 3
} log_level_t;

extern int g_log_level;

/* CWE-117 safe single-line sanitizer for untrusted log strings */
static inline void ms_log_sanitize(const char *src, char *dst, size_t dst_sz) {
    if (!dst || dst_sz == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 1 < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[j++] = (c >= 0x20 && c < 0x7f) ? (char)c : '_';
    }
    dst[j] = '\0';
}

#define MS_LOG(lvl, fmt, ...)                                                   \
    do {                                                                        \
        if ((lvl) <= g_log_level) {                                             \
            const char *tag_ = ((lvl) == LOG_ERR)  ? "ERR"  :                   \
                               ((lvl) == LOG_WARN) ? "WARN" :                   \
                               ((lvl) == LOG_INFO) ? "INFO" : "DBG";            \
            FILE *out_ = ((lvl) <= LOG_WARN) ? stderr : stdout;                 \
            fprintf(out_, "[MiniServe %s] " fmt "\n", tag_, ##__VA_ARGS__);     \
            fflush(out_);                                                       \
        }                                                                       \
    } while (0)

typedef struct {
    uint16_t http_port;
    uint16_t udp_port;
    char doc_root[512];
    int keepalive_timeout_sec;
    int header_timeout_sec;
    int keepalive_max_reqs;
    int max_conns;
    int max_req_bytes;
    int udp_loss_pct;
    int rudp_window;
    int rudp_init_rto_ms;
    io_mode_t io_mode;
    int workers;
    bool disable_cache;
    bool strict_security;
    int log_level;
} server_config_t;

typedef struct {
    uint64_t start_time_ms;
    atomic_uint_fast64_t active_conns;
    atomic_uint_fast64_t rejected_conns;
    atomic_uint_fast64_t total_tcp_conns;
    atomic_uint_fast64_t total_http_reqs;
    atomic_uint_fast64_t keepalive_reuses;
    atomic_uint_fast64_t adaptive_reaps;
    atomic_uint_fast64_t effective_ka_ms;
    atomic_uint_fast64_t event_loop_iters;
    atomic_uint_fast64_t writev_calls;
    atomic_uint_fast64_t resp_200;
    atomic_uint_fast64_t resp_304;
    atomic_uint_fast64_t resp_400;
    atomic_uint_fast64_t resp_403;
    atomic_uint_fast64_t resp_404;
    atomic_uint_fast64_t resp_405;
    atomic_uint_fast64_t resp_408;
    atomic_uint_fast64_t resp_503;
    atomic_uint_fast64_t resp_504;
    atomic_uint_fast64_t smuggling_blocks;
    atomic_uint_fast64_t static_cache_hits;
    atomic_uint_fast64_t static_cache_misses;
    atomic_uint_fast64_t static_cache_stale_reloads;
    atomic_uint_fast64_t bytes_sent;
    atomic_uint_fast64_t total_latency_us;
    atomic_uint_fast64_t lat_hist[LAT_HIST_BUCKETS];

    /* DNS Cache & Async Offload Metrics */
    atomic_uint_fast64_t dns_queries;
    atomic_uint_fast64_t dns_cache_hits;
    atomic_uint_fast64_t dns_neg_hits;
    atomic_uint_fast64_t dns_cache_misses;
    atomic_uint_fast64_t dns_stale_hits;
    atomic_uint_fast64_t dns_async_offloads;
    atomic_uint_fast64_t dns_errors;
    atomic_uint_fast64_t dns_timeouts;
    atomic_uint_fast64_t dns_total_latency_us;

    /* RUDP Packet-Loss & Hybrid FEC Recovery Metrics */
    atomic_uint_fast64_t rudp_server_rx;
    atomic_uint_fast64_t rudp_server_drops;
    atomic_uint_fast64_t rudp_server_acks;
    atomic_uint_fast64_t rudp_server_dup_acks;
    atomic_uint_fast64_t rudp_server_ooo_pkts;
    atomic_uint_fast64_t rudp_server_bad_pkts;
    atomic_uint_fast64_t rudp_fec_sent;
    atomic_uint_fast64_t rudp_fec_recoveries;
    atomic_uint_fast64_t rudp_client_pkts_orig;
    atomic_uint_fast64_t rudp_client_pkts_retrans;
    atomic_uint_fast64_t rudp_client_pkts_acked;
    atomic_uint_fast64_t rudp_client_dup_acks;
    atomic_uint_fast64_t rudp_client_pkts_failed;
    atomic_uint_fast64_t rudp_last_srtt_us;
    atomic_uint_fast64_t rudp_last_rto_us;
    atomic_int rudp_test_running;
} server_metrics_t;

static inline uint64_t ms_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

static inline uint64_t ms_now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000ULL);
}

static inline void ms_record_latency(server_metrics_t *m, uint64_t lat_us) {
    static const uint64_t bounds[LAT_HIST_BUCKETS - 1] = {
        500ULL, 1000ULL, 2000ULL, 5000ULL, 10000ULL, 25000ULL, 50000ULL
    };
    if (!m) return;
    atomic_fetch_add(&m->total_latency_us, lat_us);
    int b = LAT_HIST_BUCKETS - 1;
    for (int i = 0; i < LAT_HIST_BUCKETS - 1; i++) {
        if (lat_us <= bounds[i]) {
            b = i;
            break;
        }
    }
    atomic_fetch_add(&m->lat_hist[b], 1);
}

#endif /* MINISERVE_H */
