#ifndef MINISERVE_HTTP_H
#define MINISERVE_HTTP_H

#include "miniserve.h"
#include <sys/types.h>

#define HTTP_REQ_BUF_SIZE 8192
#define HTTP_HDR_BUF_SIZE 2048

typedef enum {
    CONN_READ_REQ = 0,
    CONN_WAIT_DNS,
    CONN_WRITE_RESP,
    CONN_CLOSE
} conn_state_t;

typedef struct {
    int fd;
    int stream_fd;
    off_t stream_offset;
    struct peer_budget {
        unsigned char key[16];
        int active;
        uint64_t updated;
        double tokens;
    } *peer;
    uint64_t conn_id;      /* Monotonic ID to guard async DNS completions against FD reuse */
    conn_state_t state;
    char req_buf[HTTP_REQ_BUF_SIZE];
    size_t req_len;
    size_t req_consumed;

    char resp_hdr[HTTP_HDR_BUF_SIZE];
    size_t resp_hdr_len;
    size_t resp_hdr_sent;

    char *resp_body;       /* Heap-allocated body (dynamic JSON/HTML or file buffer) */
    size_t resp_body_len;
    size_t resp_body_sent;

    bool keep_alive;
    bool pending_is_head;
    int reqs_on_conn;
    uint64_t last_active_ms;
    uint64_t req_first_byte_ms;
    uint64_t dns_wait_start_ms;
    uint64_t req_start_us;

    /* Pending instrumented trace metadata for this response */
    bool     trace_pending;
    uint8_t  trace_kind;
    uint8_t  trace_cache_hit;
    uint16_t trace_status;
    uint64_t req_id;
    int      rate_limit;
    int      rate_remaining;
    char     trace_method[8];
    char     trace_target[64];
    char     trace_detail[64];
} http_conn_t;

void http_cache_init(void);
void http_cache_destroy(void);

void http_conn_reset_for_next(http_conn_t *c);
void http_conn_free_body(http_conn_t *c);

/* Resolves and validates URL path against canonical doc_root (mitigates CWE-22).
 * Returns: 0 = valid regular file inside doc_root, -1 = forbidden/traversal (403), -2 = not found (404). */
int http_sanitize_path(const char *doc_root, const char *url_path, char *resolved_out, size_t out_sz);

const char *http_mime_type(const char *path);

/* Parses complete HTTP request in c->req_buf and prepares response header + body.
 * Returns: 1 = response ready, 0 = incomplete request, 2 = async DNS pending (CONN_WAIT_DNS). */
int http_process_request(http_conn_t *c, const server_config_t *cfg, server_metrics_t *metrics);

/* Builds 408 Request Timeout response for Slowloris mitigation. */
void http_build_timeout_408(http_conn_t *c, const server_config_t *cfg, server_metrics_t *metrics);

/* Builds 504 Gateway Timeout JSON response if an async DNS lookup exceeds deadline. */
void http_build_dns_timeout_504(http_conn_t *c, const server_config_t *cfg, server_metrics_t *metrics);

/* Completes an async DNS request once eventfd fires. */
void http_finish_async_dns(http_conn_t *c, const char *json_body,
                           const server_config_t *cfg, server_metrics_t *metrics);

#endif /* MINISERVE_HTTP_H */
