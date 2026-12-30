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
#define MS_EVENT_RING_CAP 64
#define MS_RUDP_TRACE_CAP 128

typedef enum {
    MS_EVT_HTTP = 1,
    MS_EVT_DNS  = 2,
    MS_EVT_RUDP = 3,
    MS_EVT_SEC  = 4
} ms_event_kind_t;

typedef struct {
    uint64_t seq;
    uint64_t ts_ms;
    uint32_t lat_us;
    uint16_t status;
    uint8_t  kind;
    uint8_t  cache_hit;
    uint32_t bytes;
    char     method[8];
    char     target[64];
    char     detail[64];
} ms_trace_event_t;

typedef struct {
    uint64_t seq;
    uint64_t ts_us;
    uint32_t seq_num;
    uint16_t fec_group_id;
    uint16_t payload_len;
    uint8_t  dir;        /* 1=TX, 2=RX, 3=DROP, 4=FEC_REC, 5=FAST_RTX */
    uint8_t  pkt_type;   /* 1=DATA, 2=ACK, 3=FEC */
    uint8_t  fec_index;
    uint8_t  tx_attempt;
    uint8_t  flags;
} ms_rudp_trace_t;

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
    int ip_limit, ip_rate;
    int max_req_bytes;
    int udp_loss_pct;
    int rudp_window;
    int rudp_init_rto_ms;
    io_mode_t io_mode;
    int workers;
    bool disable_cache;
    bool strict_security;
    bool autoindex;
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
    atomic_uint_fast64_t resp_206;
    atomic_uint_fast64_t resp_304;
    atomic_uint_fast64_t resp_400;
    atomic_uint_fast64_t resp_403;
    atomic_uint_fast64_t resp_404;
    atomic_uint_fast64_t resp_405;
    atomic_uint_fast64_t resp_408;
    atomic_uint_fast64_t resp_416;
    atomic_uint_fast64_t resp_429;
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
    atomic_uint_fast64_t rudp_fast_retrans;
    atomic_uint_fast64_t rudp_client_pkts_acked;
    atomic_uint_fast64_t rudp_client_dup_acks;
    atomic_uint_fast64_t rudp_client_pkts_failed;
    atomic_uint_fast64_t rudp_last_srtt_us;
    atomic_uint_fast64_t rudp_last_rto_us;
    atomic_int rudp_test_running;
    atomic_int dual_stack_enabled;

    /* Instrumented live server event ring buffer (MAP_SHARED safe) */
    atomic_flag event_lock;
    atomic_uint_fast64_t event_seq;
    ms_trace_event_t events[MS_EVENT_RING_CAP];

    /* Real RUDP socket wire trace ring buffer (MAP_SHARED safe) */
    atomic_flag rudp_trace_lock;
    atomic_uint_fast64_t rudp_trace_seq;
    ms_rudp_trace_t rudp_traces[MS_RUDP_TRACE_CAP];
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

static inline void ms_record_event(server_metrics_t *m, uint8_t kind, uint16_t status,
                                   uint8_t cache_hit, uint32_t lat_us, uint32_t bytes,
                                   const char *method, const char *target, const char *detail) {
    if (!m) return;
    while (atomic_flag_test_and_set_explicit(&m->event_lock, memory_order_acquire)) {
    }
    uint64_t seq = atomic_fetch_add(&m->event_seq, 1) + 1ULL;
    ms_trace_event_t *ev = &m->events[(seq - 1ULL) % MS_EVENT_RING_CAP];
    ev->seq = seq;
    uint64_t now = ms_now_ms();
    ev->ts_ms = (now >= m->start_time_ms) ? (now - m->start_time_ms) : 0ULL;
    ev->lat_us = lat_us;
    ev->status = status;
    ev->kind = kind;
    ev->cache_hit = cache_hit;
    ev->bytes = bytes;
    ms_log_sanitize(method ? method : "", ev->method, sizeof(ev->method));
    ms_log_sanitize(target ? target : "", ev->target, sizeof(ev->target));
    ms_log_sanitize(detail ? detail : "", ev->detail, sizeof(ev->detail));
    atomic_flag_clear_explicit(&m->event_lock, memory_order_release);
}

static inline void ms_record_rudp_trace(server_metrics_t *m, uint8_t dir, uint8_t pkt_type,
                                        uint32_t seq_num, uint16_t fec_group_id,
                                        uint8_t fec_index, uint8_t tx_attempt,
                                        uint8_t flags, uint16_t payload_len) {
    if (!m) return;
    while (atomic_flag_test_and_set_explicit(&m->rudp_trace_lock, memory_order_acquire)) {
    }
    uint64_t seq = atomic_fetch_add(&m->rudp_trace_seq, 1) + 1ULL;
    ms_rudp_trace_t *t = &m->rudp_traces[(seq - 1ULL) % MS_RUDP_TRACE_CAP];
    t->seq = seq;
    t->ts_us = ms_now_us();
    t->seq_num = seq_num;
    t->fec_group_id = fec_group_id;
    t->payload_len = payload_len;
    t->dir = dir;
    t->pkt_type = pkt_type;
    t->fec_index = fec_index;
    t->tx_attempt = tx_attempt;
    t->flags = flags;
    atomic_flag_clear_explicit(&m->rudp_trace_lock, memory_order_release);
}

#endif /* MINISERVE_H */
