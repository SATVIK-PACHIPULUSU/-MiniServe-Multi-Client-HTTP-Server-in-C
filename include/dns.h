#ifndef MINISERVE_DNS_H
#define MINISERVE_DNS_H

#include "miniserve.h"

#define DNS_CACHE_CAPACITY 64
#define DNS_CACHE_TTL_SEC 30
#define DNS_NEG_TTL_SEC 5
#define DNS_STALE_TTL_SEC 300 /* RFC 8767 serve-stale window */
#define DNS_MAX_IPS 4
#define DNS_HOST_LEN 256
#define DNS_ADDR_LEN 64
#define DNS_ASYNC_TIMEOUT_MS 15000ULL

typedef struct {
    char host[DNS_HOST_LEN];
    char ips[DNS_MAX_IPS][DNS_ADDR_LEN];
    int ip_count;
    uint64_t fresh_until_ms;
    uint64_t stale_until_ms;
    bool from_cache;
    bool is_stale;
    bool is_negative;
    char neg_err[128];
    double lookup_ms;
} dns_result_t;

typedef struct {
    int client_fd;
    uint64_t conn_id;
    int rc;
    dns_result_t res;
    char err_msg[128];
} dns_async_done_t;

void dns_cache_init(void);
void dns_cache_destroy(void);
void dns_cache_configure(int fresh_ttl_sec, int stale_ttl_sec);

/* Fast cache-only lookup (non-blocking).
 * Returns: 1 = fresh positive hit, -1 = fresh negative hit (neg_err set), 0 = miss/needs lookup. */
int dns_cache_lookup_fresh(const char *hostname, dns_result_t *out, server_metrics_t *metrics);

/* Resolves hostname via TTL cache or getaddrinfo() (RFC 3493) + RFC 8767 serve-stale fallback.
 * simulate_outage forces upstream lookup failure to demonstrate RFC 8767 serve-stale resilience. */
int dns_resolve_host(const char *hostname, bool simulate_outage, dns_result_t *out,
                     server_metrics_t *metrics, char *err_buf, size_t err_sz);

int dns_result_to_json(const dns_result_t *res, const char *err_msg, char *dst, size_t dst_sz);

/* Resolves hostname via RFC 1035 raw UDP wire query to resolver_ip (port 53 or host:port). */
int dns_resolve_wire_udp(const char *resolver_spec, const char *hostname, dns_result_t *out,
                         server_metrics_t *metrics, char *err_buf, size_t err_sz);

/* Non-blocking async DNS worker pool + eventfd notification into epoll/poll loop */
int dns_async_init(server_metrics_t *metrics);
void dns_async_shutdown(void);
int dns_async_get_fd(void);
int dns_async_submit(int client_fd, uint64_t conn_id, const char *hostname, bool simulate_outage);
int dns_async_pop_done(dns_async_done_t *out);

#endif /* MINISERVE_DNS_H */
