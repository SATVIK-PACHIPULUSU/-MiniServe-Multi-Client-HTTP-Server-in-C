#include "dns.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

typedef struct {
    bool used;
    dns_result_t data;
} dns_cache_entry_t;

static dns_cache_entry_t g_dns_cache[DNS_CACHE_CAPACITY];
static pthread_mutex_t g_dns_mutex = PTHREAD_MUTEX_INITIALIZER;
static int g_dns_fresh_ttl_sec = DNS_CACHE_TTL_SEC;
static int g_dns_stale_ttl_sec = DNS_STALE_TTL_SEC;

#define DNS_JOB_CAP 64
#define DNS_NUM_WORKERS 2

typedef struct {
    int client_fd;
    uint64_t conn_id;
    char host[DNS_HOST_LEN];
    bool simulate_outage;
} dns_job_t;

static struct {
    bool initialized;
    bool stop;
    int efd;
    int worker_count;
    int active_workers;
    server_metrics_t *metrics;
    pthread_t workers[DNS_NUM_WORKERS];
    pthread_mutex_t mtx;
    pthread_cond_t cv;
    /* Includes queued and running requests, guarded by mtx. */
    dns_job_t pending[DNS_JOB_CAP];
    int pending_count;
    dns_job_t jobs[DNS_JOB_CAP];
    int job_head, job_tail, job_count;
    dns_async_done_t done[DNS_JOB_CAP];
    int done_head, done_tail, done_count;
} g_async = { .efd = -1 };

void dns_cache_init(void) {
    pthread_mutex_lock(&g_dns_mutex);
    memset(g_dns_cache, 0, sizeof(g_dns_cache));
    g_dns_fresh_ttl_sec = DNS_CACHE_TTL_SEC;
    g_dns_stale_ttl_sec = DNS_STALE_TTL_SEC;
    pthread_mutex_unlock(&g_dns_mutex);
}

void dns_cache_configure(int fresh_ttl_sec, int stale_ttl_sec) {
    pthread_mutex_lock(&g_dns_mutex);
    if (fresh_ttl_sec >= 1) g_dns_fresh_ttl_sec = fresh_ttl_sec;
    if (stale_ttl_sec >= fresh_ttl_sec) g_dns_stale_ttl_sec = stale_ttl_sec;
    else if (stale_ttl_sec >= 1) g_dns_stale_ttl_sec = fresh_ttl_sec;
    pthread_mutex_unlock(&g_dns_mutex);
}

void dns_cache_destroy(void) {
    pthread_mutex_lock(&g_dns_mutex);
    memset(g_dns_cache, 0, sizeof(g_dns_cache));
    pthread_mutex_unlock(&g_dns_mutex);
}

static bool valid_hostname(const char *host) {
    if (!host || host[0] == '\0') return false;
    size_t len = strlen(host);
    if (len >= DNS_HOST_LEN) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)host[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '-' || c == ':' || c == '_';
        if (!ok) return false;
    }
    return true;
}

static void cache_store_locked(const char *hostname, const dns_result_t *entry, uint64_t now_ms) {
    int slot = -1;
    uint64_t oldest_exp = UINT64_MAX;
    int oldest_idx = 0;
    for (int i = 0; i < DNS_CACHE_CAPACITY; i++) {
        if (!g_dns_cache[i].used || g_dns_cache[i].data.stale_until_ms <= now_ms ||
            strcmp(g_dns_cache[i].data.host, hostname) == 0) {
            slot = i;
            break;
        }
        if (g_dns_cache[i].data.fresh_until_ms < oldest_exp) {
            oldest_exp = g_dns_cache[i].data.fresh_until_ms;
            oldest_idx = i;
        }
    }
    if (slot < 0) slot = oldest_idx;
    g_dns_cache[slot].used = true;
    g_dns_cache[slot].data = *entry;
}

int dns_cache_lookup_fresh(const char *hostname, dns_result_t *out, server_metrics_t *metrics) {
    if (!valid_hostname(hostname) || !out) return 0;
    uint64_t t0_us = ms_now_us();
    uint64_t now_ms = ms_now_ms();

    pthread_mutex_lock(&g_dns_mutex);
    for (int i = 0; i < DNS_CACHE_CAPACITY; i++) {
        if (g_dns_cache[i].used &&
            strcmp(g_dns_cache[i].data.host, hostname) == 0 &&
            g_dns_cache[i].data.fresh_until_ms > now_ms) {
            *out = g_dns_cache[i].data;
            out->from_cache = true;
            out->is_stale = false;
            uint64_t dt_us = ms_now_us() - t0_us;
            out->lookup_ms = (double)dt_us / 1000.0;
            bool is_neg = out->is_negative;
            pthread_mutex_unlock(&g_dns_mutex);
            if (metrics) {
                atomic_fetch_add(&metrics->dns_queries, 1);
                atomic_fetch_add(&metrics->dns_total_latency_us, dt_us);
                if (is_neg) {
                    atomic_fetch_add(&metrics->dns_neg_hits, 1);
                    atomic_fetch_add(&metrics->dns_errors, 1);
                } else {
                    atomic_fetch_add(&metrics->dns_cache_hits, 1);
                }
            }
            return is_neg ? -1 : 1;
        }
    }
    pthread_mutex_unlock(&g_dns_mutex);
    return 0;
}

int dns_resolve_host(const char *hostname, bool simulate_outage, dns_result_t *out,
                     server_metrics_t *metrics, char *err_buf, size_t err_sz) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (err_buf && err_sz > 0) err_buf[0] = '\0';

    if (!valid_hostname(hostname)) {
        if (metrics) atomic_fetch_add(&metrics->dns_errors, 1);
        if (err_buf && err_sz > 0) snprintf(err_buf, err_sz, "invalid hostname");
        return -1;
    }

    if (metrics) atomic_fetch_add(&metrics->dns_queries, 1);

    uint64_t t0_us = ms_now_us();
    uint64_t now_ms = ms_now_ms();
    bool have_stale = false;
    dns_result_t stale_copy;
    memset(&stale_copy, 0, sizeof(stale_copy));

    pthread_mutex_lock(&g_dns_mutex);
    int fresh_ttl_sec = g_dns_fresh_ttl_sec;
    int stale_ttl_sec = g_dns_stale_ttl_sec;
    for (int i = 0; i < DNS_CACHE_CAPACITY; i++) {
        if (g_dns_cache[i].used && strcmp(g_dns_cache[i].data.host, hostname) == 0) {
            if (!simulate_outage && g_dns_cache[i].data.fresh_until_ms > now_ms) {
                *out = g_dns_cache[i].data;
                out->from_cache = true;
                out->is_stale = false;
                uint64_t dt_us = ms_now_us() - t0_us;
                out->lookup_ms = (double)dt_us / 1000.0;
                bool is_neg = out->is_negative;
                pthread_mutex_unlock(&g_dns_mutex);
                if (metrics) atomic_fetch_add(&metrics->dns_total_latency_us, dt_us);
                if (is_neg) {
                    if (metrics) {
                        atomic_fetch_add(&metrics->dns_neg_hits, 1);
                        atomic_fetch_add(&metrics->dns_errors, 1);
                    }
                    if (err_buf && err_sz > 0) snprintf(err_buf, err_sz, "%s", out->neg_err);
                    return -1;
                }
                if (metrics) atomic_fetch_add(&metrics->dns_cache_hits, 1);
                return 0;
            }
            if (!g_dns_cache[i].data.is_negative && g_dns_cache[i].data.stale_until_ms > now_ms) {
                stale_copy = g_dns_cache[i].data;
                have_stale = true;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_dns_mutex);

    if (metrics) atomic_fetch_add(&metrics->dns_cache_misses, 1);

    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    int rc = simulate_outage ? EAI_AGAIN : getaddrinfo(hostname, NULL, &hints, &res);
    if (rc != 0 || !res) {
        uint64_t dt_us = ms_now_us() - t0_us;
        if (metrics) atomic_fetch_add(&metrics->dns_total_latency_us, dt_us);

        if (have_stale) {
            *out = stale_copy;
            out->from_cache = true;
            out->is_stale = true;
            out->lookup_ms = (double)dt_us / 1000.0;
            if (metrics) atomic_fetch_add(&metrics->dns_stale_hits, 1);
            return 0;
        }

        const char *msg = simulate_outage ? "simulated upstream DNS outage (no stale entry)" : gai_strerror(rc);
        if (metrics) atomic_fetch_add(&metrics->dns_errors, 1);
        if (err_buf && err_sz > 0) snprintf(err_buf, err_sz, "%s", msg);

        if (!simulate_outage) {
            uint64_t done_ms = ms_now_ms();
            dns_result_t neg;
            memset(&neg, 0, sizeof(neg));
            snprintf(neg.host, sizeof(neg.host), "%s", hostname);
            neg.is_negative = true;
            snprintf(neg.neg_err, sizeof(neg.neg_err), "%s", msg);
            neg.fresh_until_ms = done_ms + (uint64_t)DNS_NEG_TTL_SEC * 1000ULL;
            neg.stale_until_ms = neg.fresh_until_ms;
            pthread_mutex_lock(&g_dns_mutex);
            cache_store_locked(hostname, &neg, done_ms);
            pthread_mutex_unlock(&g_dns_mutex);
        }
        return -1;
    }

    snprintf(out->host, sizeof(out->host), "%s", hostname);
    out->ip_count = 0;
    for (struct addrinfo *rp = res; rp != NULL && out->ip_count < DNS_MAX_IPS; rp = rp->ai_next) {
        char addr_str[DNS_ADDR_LEN];
        if (getnameinfo(rp->ai_addr, rp->ai_addrlen, addr_str, sizeof(addr_str),
                        NULL, 0, NI_NUMERICHOST) == 0) {
            bool dup = false;
            for (int j = 0; j < out->ip_count; j++) {
                if (strcmp(out->ips[j], addr_str) == 0) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                snprintf(out->ips[out->ip_count], DNS_ADDR_LEN, "%s", addr_str);
                out->ip_count++;
            }
        }
    }
    freeaddrinfo(res);

    uint64_t dt_us = ms_now_us() - t0_us;
    if (metrics) atomic_fetch_add(&metrics->dns_total_latency_us, dt_us);

    if (out->ip_count == 0) {
        if (have_stale) {
            *out = stale_copy;
            out->from_cache = true;
            out->is_stale = true;
            out->lookup_ms = (double)dt_us / 1000.0;
            if (metrics) atomic_fetch_add(&metrics->dns_stale_hits, 1);
            return 0;
        }
        if (metrics) atomic_fetch_add(&metrics->dns_errors, 1);
        if (err_buf && err_sz > 0) snprintf(err_buf, err_sz, "no addresses resolved");
        return -1;
    }

    uint64_t done_ms = ms_now_ms();
    out->fresh_until_ms = done_ms + (uint64_t)fresh_ttl_sec * 1000ULL;
    out->stale_until_ms = done_ms + (uint64_t)stale_ttl_sec * 1000ULL;
    out->from_cache = false;
    out->is_stale = false;
    out->is_negative = false;
    out->lookup_ms = (double)dt_us / 1000.0;

    pthread_mutex_lock(&g_dns_mutex);
    cache_store_locked(hostname, out, done_ms);
    pthread_mutex_unlock(&g_dns_mutex);

    return 0;
}

static void json_escape(const char *src, char *dst, size_t dst_sz) {
    size_t j = 0;
    if (!src || dst_sz == 0) return;
    for (size_t i = 0; src[i] != '\0' && j + 2 < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (j + 3 >= dst_sz) break;
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c >= 0x20) {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

int dns_result_to_json(const dns_result_t *res, const char *err_msg, char *dst, size_t dst_sz) {
    if (!dst || dst_sz == 0) return -1;
    if (err_msg && err_msg[0] != '\0') {
        char esc[256];
        json_escape(err_msg, esc, sizeof(esc));
        bool cached_neg = (res && res->from_cache && res->is_negative);
        return snprintf(dst, dst_sz,
                        "{\"ok\":false,\"cached\":%s,\"negative_cache\":%s,\"error\":\"%s\"}",
                        cached_neg ? "true" : "false",
                        cached_neg ? "true" : "false",
                        esc);
    }

    pthread_mutex_lock(&g_dns_mutex);
    int fresh_ttl_sec = g_dns_fresh_ttl_sec;
    int stale_ttl_sec = g_dns_stale_ttl_sec;
    pthread_mutex_unlock(&g_dns_mutex);

    char esc_host[DNS_HOST_LEN * 2];
    json_escape(res->host, esc_host, sizeof(esc_host));

    char ips_json[512];
    size_t pos = 0;
    pos += (size_t)snprintf(ips_json + pos, sizeof(ips_json) - pos, "[");
    for (int i = 0; i < res->ip_count && pos + 8 < sizeof(ips_json); i++) {
        char esc_ip[DNS_ADDR_LEN * 2];
        json_escape(res->ips[i], esc_ip, sizeof(esc_ip));
        pos += (size_t)snprintf(ips_json + pos, sizeof(ips_json) - pos,
                                "%s\"%s\"", (i > 0 ? "," : ""), esc_ip);
    }
    snprintf(ips_json + pos, sizeof(ips_json) - pos, "]");

    return snprintf(dst, dst_sz,
                    "{\"ok\":true,\"host\":\"%s\",\"cached\":%s,\"stale\":%s,"
                    "\"ttl_sec\":%d,\"stale_ttl_sec\":%d,\"lookup_ms\":%.3f,\"addresses\":%s}",
                    esc_host, res->from_cache ? "true" : "false",
                    res->is_stale ? "true" : "false",
                    fresh_ttl_sec, stale_ttl_sec, res->lookup_ms, ips_json);
}

static void *dns_async_worker(void *arg) {
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&g_async.mtx);
        while (!g_async.stop && g_async.job_count == 0) {
            pthread_cond_wait(&g_async.cv, &g_async.mtx);
        }
        if (g_async.stop && g_async.job_count == 0) {
            pthread_mutex_unlock(&g_async.mtx);
            break;
        }
        dns_job_t job = g_async.jobs[g_async.job_head];
        g_async.job_head = (g_async.job_head + 1) % DNS_JOB_CAP;
        g_async.job_count--;
        g_async.active_workers++;
        pthread_mutex_unlock(&g_async.mtx);

        dns_async_done_t done;
        memset(&done, 0, sizeof(done));
        done.client_fd = job.client_fd;
        done.conn_id = job.conn_id;
        done.rc = dns_resolve_host(job.host, job.simulate_outage, &done.res,
                                   g_async.metrics, done.err_msg, sizeof(done.err_msg));

        pthread_mutex_lock(&g_async.mtx);
        g_async.active_workers--;
        for (int i = 0; i < g_async.pending_count;) {
            dns_job_t *p = &g_async.pending[i];
            if (p->simulate_outage != job.simulate_outage || strcmp(p->host, job.host)) {
                ++i;
                continue;
            }
            done.client_fd = p->client_fd;
            done.conn_id = p->conn_id;
            *p = g_async.pending[--g_async.pending_count];
            g_async.done[g_async.done_tail] = done;
            g_async.done_tail = (g_async.done_tail + 1) % DNS_JOB_CAP;
            g_async.done_count++;
        }
        pthread_mutex_unlock(&g_async.mtx);

        uint64_t one = 1;
        ssize_t wr = write(g_async.efd, &one, sizeof(one));
        (void)wr;
    }
    return NULL;
}

int dns_async_init(server_metrics_t *metrics) {
    memset(&g_async, 0, sizeof(g_async));
    g_async.efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (g_async.efd < 0) return -1;
    g_async.metrics = metrics;
    pthread_mutex_init(&g_async.mtx, NULL);
    pthread_cond_init(&g_async.cv, NULL);

    for (int i = 0; i < DNS_NUM_WORKERS; i++) {
        if (pthread_create(&g_async.workers[i], NULL, dns_async_worker, NULL) != 0) {
            pthread_mutex_lock(&g_async.mtx);
            g_async.stop = true;
            pthread_cond_broadcast(&g_async.cv);
            pthread_mutex_unlock(&g_async.mtx);
            for (int j = 0; j < i; j++) {
                pthread_join(g_async.workers[j], NULL);
            }
            close(g_async.efd);
            g_async.efd = -1;
            pthread_mutex_destroy(&g_async.mtx);
            pthread_cond_destroy(&g_async.cv);
            return -1;
        }
        g_async.worker_count++;
    }
    g_async.initialized = true;
    return 0;
}

void dns_async_shutdown(void) {
    if (!g_async.initialized) return;
    pthread_mutex_lock(&g_async.mtx);
    g_async.stop = true;
    pthread_cond_broadcast(&g_async.cv);
    pthread_mutex_unlock(&g_async.mtx);

    for (int i = 0; i < g_async.worker_count; i++) {
        pthread_join(g_async.workers[i], NULL);
    }
    g_async.worker_count = 0;
    if (g_async.efd >= 0) {
        close(g_async.efd);
        g_async.efd = -1;
    }
    pthread_mutex_destroy(&g_async.mtx);
    pthread_cond_destroy(&g_async.cv);
    g_async.initialized = false;
}

int dns_async_get_fd(void) {
    return g_async.efd;
}

int dns_async_submit(int client_fd, uint64_t conn_id, const char *hostname, bool simulate_outage) {
    if (!g_async.initialized || !hostname) return -1;
    pthread_mutex_lock(&g_async.mtx);
    int total_reserved = g_async.pending_count + g_async.done_count;
    if (g_async.stop || total_reserved >= DNS_JOB_CAP) {
        pthread_mutex_unlock(&g_async.mtx);
        return -1;
    }
    dns_job_t *j = &g_async.jobs[g_async.job_tail];
    j->client_fd = client_fd;
    j->conn_id = conn_id;
    snprintf(j->host, sizeof(j->host), "%s", hostname);
    j->simulate_outage = simulate_outage;
    bool joined = false;
    for (int i = 0; i < g_async.pending_count; i++) {
        dns_job_t *p = &g_async.pending[i];
        if (p->simulate_outage == simulate_outage && !strcmp(p->host, j->host)) {
            joined = true;
            break;
        }
    }
    g_async.pending[g_async.pending_count++] = *j;
    if (joined) {
        pthread_mutex_unlock(&g_async.mtx);
        return 0;
    }
    g_async.job_tail = (g_async.job_tail + 1) % DNS_JOB_CAP;
    g_async.job_count++;
    pthread_cond_signal(&g_async.cv);
    pthread_mutex_unlock(&g_async.mtx);
    if (g_async.metrics) atomic_fetch_add(&g_async.metrics->dns_async_offloads, 1);
    return 0;
}

int dns_async_pop_done(dns_async_done_t *out) {
    if (!g_async.initialized || !out) return 0;
    pthread_mutex_lock(&g_async.mtx);
    if (g_async.done_count == 0) {
        uint64_t drain = 0;
        ssize_t rr = read(g_async.efd, &drain, sizeof(drain));
        (void)rr;
        pthread_mutex_unlock(&g_async.mtx);
        return 0;
    }
    *out = g_async.done[g_async.done_head];
    g_async.done_head = (g_async.done_head + 1) % DNS_JOB_CAP;
    g_async.done_count--;
    if (g_async.done_count == 0) {
        uint64_t drain = 0;
        ssize_t rr = read(g_async.efd, &drain, sizeof(drain));
        (void)rr;
    }
    pthread_mutex_unlock(&g_async.mtx);
    return 1;
}

static int skip_dns_name(const uint8_t *buf, size_t len, size_t *off) {
    size_t pos = *off;
    int jumps = 0;
    while (pos < len) {
        uint8_t c = buf[pos];
        if (c == 0) {
            *off = pos + 1;
            return 0;
        }
        if ((c & 0xC0U) == 0xC0U) {
            if (pos + 1 >= len) return -1;
            *off = pos + 2;
            return 0;
        }
        if (c > 63 || pos + 1 + c >= len || ++jumps > 64) return -1;
        pos += 1U + c;
    }
    return -1;
}

static int build_dns_wire_query(const char *hostname, uint16_t txid, uint16_t qtype,
                                uint8_t *pkt, size_t pkt_cap) {
    if (!hostname || pkt_cap < 64) return -1;
    memset(pkt, 0, 12);
    pkt[0] = (uint8_t)(txid >> 8);
    pkt[1] = (uint8_t)(txid & 0xFFU);
    pkt[2] = 0x01; /* RD = 1 */
    pkt[5] = 0x01; /* QDCOUNT = 1 */

    size_t pos = 12;
    const char *p = hostname;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t lbl = dot ? (size_t)(dot - p) : strlen(p);
        if (lbl == 0) {
            if (dot) { p = dot + 1; continue; }
            break;
        }
        if (lbl > 63 || pos + 1 + lbl + 5 >= pkt_cap) return -1;
        pkt[pos++] = (uint8_t)lbl;
        memcpy(pkt + pos, p, lbl);
        pos += lbl;
        if (!dot) break;
        p = dot + 1;
    }
    if (pos + 5 >= pkt_cap) return -1;
    pkt[pos++] = 0x00;
    pkt[pos++] = (uint8_t)(qtype >> 8);
    pkt[pos++] = (uint8_t)(qtype & 0xFFU);
    pkt[pos++] = 0x00;
    pkt[pos++] = 0x01; /* IN */
    return (int)pos;
}

int dns_resolve_wire_udp(const char *resolver_spec, const char *hostname, dns_result_t *out,
                         server_metrics_t *metrics, char *err_buf, size_t err_sz) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (err_buf && err_sz > 0) err_buf[0] = '\0';
    if (!resolver_spec || !valid_hostname(hostname)) {
        if (metrics) atomic_fetch_add(&metrics->dns_errors, 1);
        if (err_buf && err_sz > 0) snprintf(err_buf, err_sz, "invalid resolver or hostname");
        return -1;
    }

    char ip_buf[64] = {0};
    char port_buf[16] = "53";
    const char *colon = strrchr(resolver_spec, ':');
    const char *rbracket = strchr(resolver_spec, ']');
    if (resolver_spec[0] == '[' && rbracket) {
        size_t ilen = (size_t)(rbracket - (resolver_spec + 1));
        if (ilen >= sizeof(ip_buf)) ilen = sizeof(ip_buf) - 1;
        memcpy(ip_buf, resolver_spec + 1, ilen);
        if (rbracket[1] == ':' && rbracket[2] != '\0') snprintf(port_buf, sizeof(port_buf), "%s", rbracket + 2);
    } else if (colon && strchr(resolver_spec, ':') == colon) {
        size_t ilen = (size_t)(colon - resolver_spec);
        if (ilen >= sizeof(ip_buf)) ilen = sizeof(ip_buf) - 1;
        memcpy(ip_buf, resolver_spec, ilen);
        if (colon[1] != '\0') snprintf(port_buf, sizeof(port_buf), "%s", colon + 1);
    } else {
        snprintf(ip_buf, sizeof(ip_buf), "%s", resolver_spec);
    }

    struct addrinfo hints, *srv = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(ip_buf, port_buf, &hints, &srv) != 0 || !srv) {
        if (metrics) atomic_fetch_add(&metrics->dns_errors, 1);
        if (err_buf && err_sz > 0) snprintf(err_buf, err_sz, "invalid resolver address");
        return -1;
    }

    if (metrics) atomic_fetch_add(&metrics->dns_queries, 1);
    uint64_t t0_us = ms_now_us();

    int fd = socket(srv->ai_family, SOCK_DGRAM, 0);
    if (fd < 0) {
        freeaddrinfo(srv);
        if (metrics) atomic_fetch_add(&metrics->dns_errors, 1);
        if (err_buf && err_sz > 0) snprintf(err_buf, err_sz, "UDP socket failed");
        return -1;
    }

    uint8_t query[512];
    uint16_t txid = (uint16_t)((t0_us ^ (uint64_t)getpid()) & 0xFFFFU);
    int qlen = build_dns_wire_query(hostname, txid, 1 /* A */, query, sizeof(query));
    if (qlen < 0 || sendto(fd, query, (size_t)qlen, 0, srv->ai_addr, srv->ai_addrlen) < 0) {
        close(fd);
        freeaddrinfo(srv);
        if (metrics) atomic_fetch_add(&metrics->dns_errors, 1);
        if (err_buf && err_sz > 0) snprintf(err_buf, err_sz, "UDP DNS send failed");
        return -1;
    }
    freeaddrinfo(srv);

    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int pr = poll(&pfd, 1, 2000);
    uint8_t resp[1500];
    ssize_t rlen = (pr > 0) ? recvfrom(fd, resp, sizeof(resp), 0, NULL, NULL) : -1;
    close(fd);

    uint64_t dt_us = ms_now_us() - t0_us;
    if (metrics) atomic_fetch_add(&metrics->dns_total_latency_us, dt_us);
    if (rlen < 12) {
        if (metrics) atomic_fetch_add(&metrics->dns_errors, 1);
        if (err_buf && err_sz > 0) snprintf(err_buf, err_sz, pr == 0 ? "RFC 1035 wire query timed out" : "short DNS wire response");
        return -1;
    }

    uint16_t rxid = (uint16_t)((resp[0] << 8) | resp[1]);
    uint16_t flags = (uint16_t)((resp[2] << 8) | resp[3]);
    uint16_t qdcount = (uint16_t)((resp[4] << 8) | resp[5]);
    uint16_t ancount = (uint16_t)((resp[6] << 8) | resp[7]);
    int rcode = flags & 0x0FU;
    if (rxid != txid || (flags & 0x8000U) == 0 || rcode != 0) {
        if (metrics) atomic_fetch_add(&metrics->dns_errors, 1);
        if (err_buf && err_sz > 0) snprintf(err_buf, err_sz, "DNS wire error rcode=%d", rcode);
        return -1;
    }

    size_t off = 12;
    for (uint16_t q = 0; q < qdcount; q++) {
        if (skip_dns_name(resp, (size_t)rlen, &off) != 0 || off + 4 > (size_t)rlen) {
            if (metrics) atomic_fetch_add(&metrics->dns_errors, 1);
            if (err_buf && err_sz > 0) snprintf(err_buf, err_sz, "malformed DNS question");
            return -1;
        }
        off += 4;
    }

    snprintf(out->host, sizeof(out->host), "%s", hostname);
    out->ip_count = 0;
    for (uint16_t a = 0; a < ancount && out->ip_count < DNS_MAX_IPS; a++) {
        if (skip_dns_name(resp, (size_t)rlen, &off) != 0 || off + 10 > (size_t)rlen) break;
        uint16_t rtype = (uint16_t)((resp[off] << 8) | resp[off + 1]);
        uint16_t rclass = (uint16_t)((resp[off + 2] << 8) | resp[off + 3]);
        uint16_t rdlen = (uint16_t)((resp[off + 8] << 8) | resp[off + 9]);
        off += 10;
        if (off + rdlen > (size_t)rlen) break;
        if (rclass == 1 && rtype == 1 && rdlen == 4) {
            inet_ntop(AF_INET, resp + off, out->ips[out->ip_count], DNS_ADDR_LEN);
            out->ip_count++;
        } else if (rclass == 1 && rtype == 28 && rdlen == 16) {
            inet_ntop(AF_INET6, resp + off, out->ips[out->ip_count], DNS_ADDR_LEN);
            out->ip_count++;
        }
        off += rdlen;
    }

    if (out->ip_count == 0) {
        if (metrics) atomic_fetch_add(&metrics->dns_errors, 1);
        if (err_buf && err_sz > 0) snprintf(err_buf, err_sz, "no A/AAAA records in wire response");
        return -1;
    }
    out->lookup_ms = (double)dt_us / 1000.0;
    return 0;
}
