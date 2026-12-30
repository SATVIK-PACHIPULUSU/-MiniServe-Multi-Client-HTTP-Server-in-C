#include "http.h"
#include "dns.h"
#include "rudp.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define STATIC_CACHE_CAP 16
#define STATIC_CACHE_TTL_MS 5000ULL
#define STATIC_CACHE_MAX_FILE (512U * 1024U)

typedef struct {
    bool used;
    char url_path[768];
    char resolved[PATH_MAX];
    char mime[64];
    char etag[80];
    char last_modified[48];
    time_t mtime_sec;
    ino_t ino;
    char *data;
    size_t len;
    uint64_t expires_ms;
    uint64_t last_hit_ms;
} static_cache_entry_t;

static static_cache_entry_t g_static_cache[STATIC_CACHE_CAP];

void http_cache_init(void) {
    memset(g_static_cache, 0, sizeof(g_static_cache));
}

void http_cache_destroy(void) {
    for (int i = 0; i < STATIC_CACHE_CAP; i++) {
        if (g_static_cache[i].data) {
            free(g_static_cache[i].data);
            g_static_cache[i].data = NULL;
        }
        g_static_cache[i].used = false;
    }
}

static bool ci_eq_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return false;
    }
    return true;
}

static bool is_tchar(unsigned char c) {
    if (isalnum(c)) return true;
    return strchr("!#$%&'*+-.^_`|~", (char)c) != NULL;
}

static bool token_list_has(const char *val, size_t vlen, const char *token) {
    size_t tlen = strlen(token);
    size_t i = 0;
    while (i < vlen) {
        while (i < vlen && (val[i] == ' ' || val[i] == '\t' || val[i] == ',')) i++;
        size_t start = i;
        while (i < vlen && val[i] != ',') i++;
        size_t end = i;
        while (end > start && (val[end - 1] == ' ' || val[end - 1] == '\t')) end--;
        if (end - start == tlen && ci_eq_n(val + start, token, tlen)) {
            return true;
        }
    }
    return false;
}

static void format_stat_validators(const struct stat *st, char *etag_out, size_t etag_sz,
                                   char *lm_out, size_t lm_sz) {
    snprintf(etag_out, etag_sz, "\"%llx-%llx-%llx\"",
             (unsigned long long)st->st_ino,
             (unsigned long long)st->st_size,
             (unsigned long long)st->st_mtime);
    struct tm tm_utc;
    if (gmtime_r(&st->st_mtime, &tm_utc)) {
        strftime(lm_out, lm_sz, "%a, %d %b %Y %H:%M:%S GMT", &tm_utc);
    } else {
        snprintf(lm_out, lm_sz, "Thu, 01 Jan 1970 00:00:00 GMT");
    }
}

static bool etag_matches(const char *if_none_match, const char *etag) {
    if (!if_none_match || if_none_match[0] == '\0' || !etag || etag[0] == '\0') return false;
    if (strcmp(if_none_match, "*") == 0) return true;
    return strstr(if_none_match, etag) != NULL;
}

typedef struct {
    bool syntax_bad;
    bool smuggling_detected;
    bool has_unsupported_body;
    int host_count;
    bool conn_close;
    bool conn_keep_alive;
    char if_none_match[128];
    char if_modified_since[64];
    char range_hdr[128];
} parsed_headers_t;

/* RFC 9112 Sec 5 & 6 header validation + CWE-444 smuggling defense */
static void parse_http_headers(const char *hdr_block, size_t hdr_block_len, parsed_headers_t *out) {
    memset(out, 0, sizeof(*out));
    const char *end = hdr_block + hdr_block_len;
    const char *line = strstr(hdr_block, "\r\n");
    if (!line || line >= end) {
        out->syntax_bad = true;
        return;
    }
    line += 2;

    int cl_count = 0;
    int te_count = 0;
    int hdr_count = 0;

    while (line < end) {
        const char *next = strstr(line, "\r\n");
        size_t llen = next ? (size_t)(next - line) : (size_t)(end - line);
        if (llen == 0) break;
        if (++hdr_count > 64) {
            out->syntax_bad = true;
            return;
        }

        if (memchr(line, '\n', llen) != NULL || memchr(line, '\r', llen) != NULL) {
            out->syntax_bad = true;
            out->smuggling_detected = true;
            return;
        }
        if (line[0] == ' ' || line[0] == '\t') {
            out->syntax_bad = true;
            out->smuggling_detected = true;
            return;
        }

        const char *colon = memchr(line, ':', llen);
        if (!colon || colon == line) {
            out->syntax_bad = true;
            return;
        }

        size_t name_len = (size_t)(colon - line);
        for (size_t i = 0; i < name_len; i++) {
            if (!is_tchar((unsigned char)line[i])) {
                if (line[i] == ' ' || line[i] == '\t') out->smuggling_detected = true;
                out->syntax_bad = true;
                return;
            }
        }

        const char *val = colon + 1;
        size_t vlen = llen - name_len - 1;
        while (vlen > 0 && (*val == ' ' || *val == '\t')) {
            val++;
            vlen--;
        }
        while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t')) {
            vlen--;
        }

        for (size_t i = 0; i < vlen; i++) {
            unsigned char ch = (unsigned char)val[i];
            if ((ch < 0x20 && ch != '\t') || ch == 0x7f) {
                out->syntax_bad = true;
                out->smuggling_detected = true;
                return;
            }
        }

        if (name_len == 14 && ci_eq_n(line, "Content-Length", 14)) {
            cl_count++;
            if (vlen == 0) {
                out->syntax_bad = true;
                out->smuggling_detected = true;
                return;
            }
            for (size_t i = 0; i < vlen; i++) {
                if (val[i] < '0' || val[i] > '9') {
                    out->syntax_bad = true;
                    out->smuggling_detected = true;
                    return;
                }
                if (val[i] != '0') out->has_unsupported_body = true;
            }
        } else if (name_len == 17 && ci_eq_n(line, "Transfer-Encoding", 17)) {
            te_count++;
            out->has_unsupported_body = true;
        } else if (name_len == 4 && ci_eq_n(line, "Host", 4)) {
            out->host_count++;
            if (vlen == 0 || memchr(val, ' ', vlen) != NULL || memchr(val, '@', vlen) != NULL) {
                out->syntax_bad = true;
                return;
            }
        } else if (name_len == 10 && ci_eq_n(line, "Connection", 10)) {
            if (token_list_has(val, vlen, "close")) out->conn_close = true;
            if (token_list_has(val, vlen, "keep-alive")) out->conn_keep_alive = true;
        } else if (name_len == 13 && ci_eq_n(line, "If-None-Match", 13)) {
            size_t cpy = (vlen < sizeof(out->if_none_match) - 1) ? vlen : sizeof(out->if_none_match) - 1;
            memcpy(out->if_none_match, val, cpy);
            out->if_none_match[cpy] = '\0';
        } else if (name_len == 17 && ci_eq_n(line, "If-Modified-Since", 17)) {
            size_t cpy = (vlen < sizeof(out->if_modified_since) - 1) ? vlen : sizeof(out->if_modified_since) - 1;
            memcpy(out->if_modified_since, val, cpy);
            out->if_modified_since[cpy] = '\0';
        } else if (name_len == 5 && ci_eq_n(line, "Range", 5)) {
            size_t cpy = (vlen < sizeof(out->range_hdr) - 1) ? vlen : sizeof(out->range_hdr) - 1;
            memcpy(out->range_hdr, val, cpy);
            out->range_hdr[cpy] = '\0';
        }

        if (!next) break;
        line = next + 2;
    }

    if (cl_count > 1 || (cl_count >= 1 && te_count >= 1) || te_count > 1) {
        out->smuggling_detected = true;
        out->syntax_bad = true;
    }
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool url_decode(const char *src, char *dst, size_t dst_sz) {
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0'; i++) {
        if (j + 1 >= dst_sz) return false;
        if (src[i] == '%') {
            int h1 = hex_val(src[i + 1]);
            int h2 = (h1 >= 0) ? hex_val(src[i + 2]) : -1;
            if (h1 < 0 || h2 < 0) return false;
            unsigned char ch = (unsigned char)((h1 << 4) | h2);
            if (ch == '\0') return false;
            dst[j++] = (char)ch;
            i += 2;
        } else if (src[i] == '+') {
            dst[j++] = ' ';
        } else {
            dst[j++] = src[i];
        }
    }
    dst[j] = '\0';
    return true;
}

static bool extract_query_param(const char *query, const char *key, char *out, size_t out_sz) {
    if (!query || !key || !out || out_sz == 0) return false;
    size_t klen = strlen(key);
    const char *p = query;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
        if (seg_len > klen + 1 && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            char raw[256];
            size_t vlen = seg_len - (klen + 1);
            if (vlen >= sizeof(raw)) vlen = sizeof(raw) - 1;
            memcpy(raw, p + klen + 1, vlen);
            raw[vlen] = '\0';
            return url_decode(raw, out, out_sz);
        }
        if (!amp) break;
        p = amp + 1;
    }
    return false;
}

static bool parse_strict_int(const char *s, int *out) {
    if (!s || *s == '\0') return false;
    char *endp = NULL;
    errno = 0;
    long v = strtol(s, &endp, 10);
    if (errno != 0 || !endp || *endp != '\0' || v < INT_MIN || v > INT_MAX) return false;
    *out = (int)v;
    return true;
}

void http_conn_free_body(http_conn_t *c) {
    if (c->stream_fd >= 0) {
        close(c->stream_fd);
        c->stream_fd = -1;
    }
    c->stream_offset = 0;
    if (c->resp_body) {
        free(c->resp_body);
        c->resp_body = NULL;
    }
    c->resp_body_len = 0;
    c->resp_body_sent = 0;
}

void http_conn_reset_for_next(http_conn_t *c) {
    http_conn_free_body(c);
    size_t remaining = (c->req_consumed <= c->req_len) ? c->req_len - c->req_consumed : 0;
    if (remaining > 0) {
        memmove(c->req_buf, c->req_buf + c->req_consumed, remaining);
    }
    c->req_len = remaining;
    c->req_consumed = 0;
    c->req_first_byte_ms = (remaining > 0) ? ms_now_ms() : 0;
    c->dns_wait_start_ms = 0;
    c->resp_hdr_len = 0;
    c->resp_hdr_sent = 0;
    c->pending_is_head = false;
    c->trace_pending = false;
    c->req_id = 0;
    c->rate_limit = 0;
    c->rate_remaining = 0;
    c->state = CONN_READ_REQ;
}

const char *http_mime_type(const char *path) {
    const char *dot = strrchr(path, '.');
    if (!dot) return "application/octet-stream";
    if (strcmp(dot, ".html") == 0 || strcmp(dot, ".htm") == 0) return "text/html; charset=utf-8";
    if (strcmp(dot, ".css") == 0)  return "text/css; charset=utf-8";
    if (strcmp(dot, ".js") == 0)   return "application/javascript; charset=utf-8";
    if (strcmp(dot, ".json") == 0) return "application/json; charset=utf-8";
    if (strcmp(dot, ".txt") == 0)  return "text/plain; charset=utf-8";
    if (strcmp(dot, ".png") == 0)  return "image/png";
    if (strcmp(dot, ".jpg") == 0 || strcmp(dot, ".jpeg") == 0) return "image/jpeg";
    if (strcmp(dot, ".svg") == 0)  return "image/svg+xml";
    return "application/octet-stream";
}

int http_sanitize_path(const char *doc_root, const char *url_path, char *resolved_out, size_t out_sz) {
    char decoded[1024];
    if (!url_decode(url_path, decoded, sizeof(decoded))) return -1;
    if (strchr(decoded, '\\') != NULL) return -1;
    for (size_t i = 0; decoded[i] != '\0'; i++) {
        unsigned char ch = (unsigned char)decoded[i];
        if (ch < 0x20 || ch == 0x7f) return -1;
    }

    if (strstr(decoded, "..") != NULL) return -1;

    char root_real[PATH_MAX];
    if (!realpath(doc_root, root_real)) return -2;

    char candidate[PATH_MAX + 1024];
    const char *rel = (decoded[0] == '/') ? decoded + 1 : decoded;
    int cand_n;
    if (rel[0] == '\0') {
        cand_n = snprintf(candidate, sizeof(candidate), "%s/index.html", root_real);
    } else {
        cand_n = snprintf(candidate, sizeof(candidate), "%s/%s", root_real, rel);
    }
    if (cand_n < 0 || (size_t)cand_n >= sizeof(candidate)) return -1;

    char target_real[PATH_MAX];
    if (!realpath(candidate, target_real)) {
        return (errno == EACCES || errno == EPERM) ? -1 : -2;
    }

    size_t rlen = strlen(root_real);
    if (strncmp(target_real, root_real, rlen) != 0 ||
        (target_real[rlen] != '/' && target_real[rlen] != '\0')) {
        return -1;
    }

    struct stat st;
    if (stat(target_real, &st) != 0) return -2;
    if (S_ISDIR(st.st_mode)) {
        char idx_cand[PATH_MAX + 32];
        int idx_n = snprintf(idx_cand, sizeof(idx_cand), "%s/index.html", target_real);
        if (idx_n < 0 || (size_t)idx_n >= sizeof(idx_cand)) return -1;
        if (!realpath(idx_cand, target_real)) return -2;
        if (strncmp(target_real, root_real, rlen) != 0 ||
            (target_real[rlen] != '/' && target_real[rlen] != '\0')) {
            return -1;
        }
        if (stat(target_real, &st) != 0 || !S_ISREG(st.st_mode)) return -2;
    } else if (!S_ISREG(st.st_mode)) {
        return -1;
    }

    if (strlen(target_real) + 1 > out_sz) return -1;
    snprintf(resolved_out, out_sz, "%s", target_real);
    return 0;
}

static int64_t days_from_civil(int y, unsigned m, unsigned d) {
    y -= m <= 2;
    int era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153U * (m + (m > 2 ? (unsigned)-3 : 9U)) + 2U) / 5U + d - 1U;
    unsigned doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
    return (int64_t)era * 146097LL + (int64_t)doe - 719468LL;
}

static bool parse_http_date(const char *s, time_t *out) {
    if (!s || s[0] == '\0' || !out) return false;
    struct tm tm_v;
    memset(&tm_v, 0, sizeof(tm_v));
    const char *res = strptime(s, "%a, %d %b %Y %H:%M:%S GMT", &tm_v);
    if (!res || *res != '\0') return false;
    int64_t days = days_from_civil(tm_v.tm_year + 1900, (unsigned)(tm_v.tm_mon + 1), (unsigned)tm_v.tm_mday);
    int64_t secs = days * 86400LL + (int64_t)tm_v.tm_hour * 3600LL +
                   (int64_t)tm_v.tm_min * 60LL + (int64_t)tm_v.tm_sec;
    *out = (time_t)secs;
    return true;
}

/* Returns: 0 = no Range header, 1 = valid single byte range, -1 = invalid syntax, -2 = 416 unsatisfiable */
static int parse_byte_range(const char *hdr, size_t total_len, size_t *start_out, size_t *end_out) {
    if (!hdr || hdr[0] == '\0') return 0;
    if (strncmp(hdr, "bytes=", 6) != 0) return -1;
    const char *spec = hdr + 6;
    if (strchr(spec, ',') != NULL) return -1; /* single range only */
    const char *dash = strchr(spec, '-');
    if (!dash) return -1;
    if (total_len == 0) return -2;

    if (dash == spec) {
        /* Suffix range: bytes=-N */
        if (dash[1] == '\0') return -1;
        char *endp = NULL;
        errno = 0;
        unsigned long long suf = strtoull(dash + 1, &endp, 10);
        if (errno != 0 || !endp || *endp != '\0' || suf == 0) return -2;
        size_t take = (suf >= (unsigned long long)total_len) ? total_len : (size_t)suf;
        *start_out = total_len - take;
        *end_out = total_len - 1;
        return 1;
    }

    char start_buf[32];
    size_t slen = (size_t)(dash - spec);
    if (slen == 0 || slen >= sizeof(start_buf)) return -1;
    memcpy(start_buf, spec, slen);
    start_buf[slen] = '\0';
    for (size_t i = 0; i < slen; i++) {
        if (!isdigit((unsigned char)start_buf[i])) return -1;
    }
    char *endp = NULL;
    errno = 0;
    unsigned long long s_val = strtoull(start_buf, &endp, 10);
    if (errno != 0 || !endp || *endp != '\0') return -1;
    if (s_val >= (unsigned long long)total_len) return -2;

    size_t e_val = total_len - 1;
    if (dash[1] != '\0') {
        for (size_t i = 1; dash[i] != '\0'; i++) {
            if (!isdigit((unsigned char)dash[i])) return -1;
        }
        errno = 0;
        unsigned long long ev = strtoull(dash + 1, &endp, 10);
        if (errno != 0 || !endp || *endp != '\0' || ev < s_val) return -2;
        e_val = (ev >= (unsigned long long)total_len) ? (total_len - 1) : (size_t)ev;
    }
    *start_out = (size_t)s_val;
    *end_out = e_val;
    return 1;
}

static void build_response_ex(http_conn_t *c, int code, const char *reason,
                              const char *content_type, const char *body, size_t body_len,
                              const char *etag, const char *last_mod, const char *content_range,
                              bool accept_ranges, bool is_head,
                              const server_config_t *cfg, server_metrics_t *metrics) {
    if (code == 200) atomic_fetch_add(&metrics->resp_200, 1);
    else if (code == 206) atomic_fetch_add(&metrics->resp_206, 1);
    else if (code == 304) atomic_fetch_add(&metrics->resp_304, 1);
    else if (code == 400 || code == 413 || code == 414 || code == 431) atomic_fetch_add(&metrics->resp_400, 1);
    else if (code == 403) atomic_fetch_add(&metrics->resp_403, 1);
    else if (code == 404) atomic_fetch_add(&metrics->resp_404, 1);
    else if (code == 405) atomic_fetch_add(&metrics->resp_405, 1);
    else if (code == 408) atomic_fetch_add(&metrics->resp_408, 1);
    else if (code == 416) atomic_fetch_add(&metrics->resp_416, 1);
    else if (code == 429) atomic_fetch_add(&metrics->resp_429, 1);
    else if (code == 503) atomic_fetch_add(&metrics->resp_503, 1);
    else if (code == 504) atomic_fetch_add(&metrics->resp_504, 1);

    http_conn_free_body(c);
    if (code == 304 || code == 204) {
        c->resp_body_len = 0;
    } else if (!is_head && body && body_len > 0) {
        c->resp_body = malloc(body_len);
        if (c->resp_body) {
            memcpy(c->resp_body, body, body_len);
            c->resp_body_len = body_len;
        } else {
            body_len = 0;
        }
    } else {
        c->resp_body_len = 0;
    }
    c->resp_body_sent = 0;

    char server_hdr[64];
    if (cfg->strict_security) snprintf(server_hdr, sizeof(server_hdr), "MiniServe");
    else snprintf(server_hdr, sizeof(server_hdr), "MiniServe/%s", MINISERVE_VERSION);

    char extra_hdrs[640];
    size_t epos = 0;
    extra_hdrs[0] = '\0';
    if (c->req_id > 0 && !cfg->strict_security) {
        epos += (size_t)snprintf(extra_hdrs + epos, sizeof(extra_hdrs) - epos,
                                 "X-Request-ID: ms-%llu\r\n", (unsigned long long)c->req_id);
    }
    if (c->rate_limit > 0) {
        epos += (size_t)snprintf(extra_hdrs + epos, sizeof(extra_hdrs) - epos,
                                 "X-RateLimit-Limit: %d\r\nX-RateLimit-Remaining: %d\r\n",
                                 c->rate_limit, c->rate_remaining);
    }
    if (code == 429)
        epos += (size_t)snprintf(extra_hdrs + epos, sizeof(extra_hdrs) - epos, "Retry-After: 1\r\n");
    if (code == 405 || code == 204) {
        epos += (size_t)snprintf(extra_hdrs + epos, sizeof(extra_hdrs) - epos, "Allow: GET, HEAD, OPTIONS\r\n");
    }
    if (accept_ranges) {
        epos += (size_t)snprintf(extra_hdrs + epos, sizeof(extra_hdrs) - epos, "Accept-Ranges: bytes\r\n");
    }
    if (content_range && content_range[0] != '\0') {
        epos += (size_t)snprintf(extra_hdrs + epos, sizeof(extra_hdrs) - epos, "Content-Range: %s\r\n", content_range);
    }
    if (!cfg->strict_security &&
        (code == 204 || (content_type &&
         (strncmp(content_type, "application/json", 16) == 0 ||
          strncmp(content_type, "application/problem+json", 24) == 0 ||
          strncmp(content_type, "text/plain; version=0.0.4", 25) == 0)))) {
        epos += (size_t)snprintf(extra_hdrs + epos, sizeof(extra_hdrs) - epos,
                                 "Access-Control-Allow-Origin: *\r\n"
                                 "Access-Control-Allow-Methods: GET, HEAD, OPTIONS\r\n"
                                 "Access-Control-Allow-Private-Network: true\r\n");
    }
    if (etag && etag[0] != '\0') {
        epos += (size_t)snprintf(extra_hdrs + epos, sizeof(extra_hdrs) - epos, "ETag: %s\r\n", etag);
    }
    if (last_mod && last_mod[0] != '\0') {
        epos += (size_t)snprintf(extra_hdrs + epos, sizeof(extra_hdrs) - epos, "Last-Modified: %s\r\n", last_mod);
    }

    int hdr_len;
    if (code == 304 || code == 204) {
        hdr_len = snprintf(c->resp_hdr, sizeof(c->resp_hdr),
                           "HTTP/1.1 %d %s\r\n"
                           "Server: %s\r\n"
                           "%s"
                           "X-Content-Type-Options: nosniff\r\n"
                           "X-Frame-Options: DENY\r\n"
                           "%s"
                           "Connection: %s\r\n"
                           "\r\n",
                           code, reason, server_hdr, extra_hdrs,
                           (code == 204) ? "Content-Length: 0\r\n" : "",
                           c->keep_alive ? "keep-alive" : "close");
    } else if (c->keep_alive) {
        hdr_len = snprintf(c->resp_hdr, sizeof(c->resp_hdr),
                           "HTTP/1.1 %d %s\r\n"
                           "Server: %s\r\n"
                           "%s"
                           "X-Content-Type-Options: nosniff\r\n"
                           "X-Frame-Options: DENY\r\n"
                           "Content-Type: %s\r\n"
                           "Content-Length: %zu\r\n"
                           "Connection: keep-alive\r\n"
                           "Keep-Alive: timeout=%d, max=%d\r\n"
                           "%s"
                           "\r\n",
                           code, reason, server_hdr, extra_hdrs, content_type, body_len,
                           cfg->keepalive_timeout_sec, cfg->keepalive_max_reqs,
                           (etag && etag[0]) ? "Cache-Control: public, max-age=5\r\n" : "Cache-Control: no-store\r\n");
    } else {
        hdr_len = snprintf(c->resp_hdr, sizeof(c->resp_hdr),
                           "HTTP/1.1 %d %s\r\n"
                           "Server: %s\r\n"
                           "%s"
                           "X-Content-Type-Options: nosniff\r\n"
                           "X-Frame-Options: DENY\r\n"
                           "Content-Type: %s\r\n"
                           "Content-Length: %zu\r\n"
                           "Connection: close\r\n"
                           "\r\n",
                           code, reason, server_hdr, extra_hdrs, content_type, body_len);
    }

    c->resp_hdr_len = (hdr_len > 0 && (size_t)hdr_len < sizeof(c->resp_hdr))
                          ? (size_t)hdr_len : sizeof(c->resp_hdr) - 1;
    c->resp_hdr_sent = 0;
    c->state = CONN_WRITE_RESP;
}

static void set_trace(http_conn_t *c, uint8_t kind, uint16_t status, uint8_t cache_hit,
                      const char *method, const char *target, const char *detail) {
    if (!c) return;
    c->trace_pending = true;
    c->trace_kind = kind;
    c->trace_status = status;
    c->trace_cache_hit = cache_hit;
    ms_log_sanitize(method ? method : "HTTP", c->trace_method, sizeof(c->trace_method));
    ms_log_sanitize(target ? target : "/", c->trace_target, sizeof(c->trace_target));
    ms_log_sanitize(detail ? detail : "", c->trace_detail, sizeof(c->trace_detail));
}

static void build_response(http_conn_t *c, int code, const char *reason,
                           const char *content_type, const char *body, size_t body_len,
                           bool is_head, const server_config_t *cfg, server_metrics_t *metrics) {
    build_response_ex(c, code, reason, content_type, body, body_len, NULL, NULL, NULL, false, is_head, cfg, metrics);
}

static void build_error(http_conn_t *c, int code, const char *reason, const char *msg,
                        bool is_head, const server_config_t *cfg, server_metrics_t *metrics) {
    const char *safe_msg = cfg->strict_security ? reason : msg;
    char body[640];
    if (strncmp(c->trace_target, "/api/", 5) == 0) {
        int n = snprintf(body, sizeof(body),
                         "{\"type\":\"about:blank\",\"title\":\"%s\",\"status\":%d,\"detail\":\"%s\"}",
                         reason, code, safe_msg);
        size_t blen = (n > 0 && (size_t)n < sizeof(body)) ? (size_t)n : strlen(body);
        build_response(c, code, reason, "application/problem+json; charset=utf-8", body, blen, is_head, cfg, metrics);
        return;
    }
    int n = snprintf(body, sizeof(body),
                     "<!DOCTYPE html><html><head><title>%d %s</title></head>"
                     "<body style=\"font-family:sans-serif;padding:2rem\">"
                     "<h1>%d %s</h1><p>%s</p><hr><small>MiniServe (CNNP 25CS2208E)</small>"
                     "</body></html>",
                     code, reason, code, reason, safe_msg);
    size_t blen = (n > 0 && (size_t)n < sizeof(body)) ? (size_t)n : strlen(body);
    build_response(c, code, reason, "text/html; charset=utf-8", body, blen, is_head, cfg, metrics);
}

void http_build_timeout_408(http_conn_t *c, const server_config_t *cfg, server_metrics_t *metrics) {
    c->keep_alive = false;
    c->req_start_us = ms_now_us();
    atomic_fetch_add(&metrics->total_http_reqs, 1);
    set_trace(c, MS_EVT_SEC, 408, 0, "HTTP", "/timeout", "slowloris-408");
    build_error(c, 408, "Request Timeout", "Header read deadline exceeded (Slowloris defense).",
                false, cfg, metrics);
}

void http_build_dns_timeout_504(http_conn_t *c, const server_config_t *cfg, server_metrics_t *metrics) {
    const char *json = "{\"ok\":false,\"error\":\"async DNS resolution deadline exceeded\"}";
    c->keep_alive = false;
    atomic_fetch_add(&metrics->dns_timeouts, 1);
    set_trace(c, MS_EVT_DNS, 504, 0, "DNS", c->trace_target[0] ? c->trace_target : "/api/dns", "dns-timeout-504");
    build_response(c, 504, "Gateway Timeout", "application/json; charset=utf-8",
                   json, strlen(json), c->pending_is_head, cfg, metrics);
}

void http_finish_async_dns(http_conn_t *c, const char *json_body,
                           const server_config_t *cfg, server_metrics_t *metrics) {
    uint8_t hit = (json_body && strstr(json_body, "\"cached\":true")) ? 1 : 0;
    const char *det = (json_body && strstr(json_body, "\"stale\":true")) ? "rfc8767-stale"
                      : (hit ? "dns-cache" : "async-getaddrinfo");
    set_trace(c, MS_EVT_DNS, 200, hit, "DNS", c->trace_target[0] ? c->trace_target : "/api/dns", det);
    build_response(c, 200, "OK", "application/json; charset=utf-8",
                   json_body, strlen(json_body), c->pending_is_head, cfg, metrics);
}

static double hist_quantile_ms(const uint64_t counts[LAT_HIST_BUCKETS], double q) {
    static const double upper_ms[LAT_HIST_BUCKETS] = { 0.5, 1.0, 2.0, 5.0, 10.0, 25.0, 50.0, 100.0 };
    uint64_t total = 0;
    for (int i = 0; i < LAT_HIST_BUCKETS; i++) total += counts[i];
    if (total == 0) return 0.0;
    uint64_t target = (uint64_t)(q * (double)total);
    if (target == 0) target = 1;
    uint64_t cum = 0;
    for (int i = 0; i < LAT_HIST_BUCKETS; i++) {
        cum += counts[i];
        if (cum >= target) return upper_ms[i];
    }
    return upper_ms[LAT_HIST_BUCKETS - 1];
}

static unsigned long read_self_rss_kb(void) {
    FILE *f = fopen("/proc/self/statm", "r");
    if (!f) return 0;
    unsigned long size_pg = 0, rss_pg = 0;
    int got = fscanf(f, "%lu %lu", &size_pg, &rss_pg);
    fclose(f);
    if (got != 2) return 0;
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 4096;
    return (unsigned long)((rss_pg * (unsigned long)ps) / 1024UL);
}

static void build_status_json(char *dst, size_t dst_sz, const server_config_t *cfg,
                              server_metrics_t *m) {
    uint64_t up_ms = ms_now_ms() - m->start_time_ms;
    uint64_t reqs = atomic_load(&m->total_http_reqs);
    uint64_t lat_us = atomic_load(&m->total_latency_us);
    double avg_lat_ms = (reqs > 0) ? ((double)lat_us / (double)reqs / 1000.0) : 0.0;

    uint64_t h[LAT_HIST_BUCKETS];
    for (int i = 0; i < LAT_HIST_BUCKETS; i++) h[i] = atomic_load(&m->lat_hist[i]);

    uint64_t r_orig = atomic_load(&m->rudp_client_pkts_orig);
    uint64_t r_acked = atomic_load(&m->rudp_client_pkts_acked);
    uint64_t r_retrans = atomic_load(&m->rudp_client_pkts_retrans);
    uint64_t r_drops = atomic_load(&m->rudp_server_drops);
    double rec_rate = (r_orig > 0) ? (100.0 * (double)r_acked / (double)r_orig) : 100.0;
    if (rec_rate > 100.0) rec_rate = 100.0;

    uint64_t d_q = atomic_load(&m->dns_queries);
    double dns_avg_ms = (d_q > 0) ? ((double)atomic_load(&m->dns_total_latency_us) / (double)d_q / 1000.0) : 0.0;

    snprintf(dst, dst_sz,
             "{"
             "\"version\":\"%s\","
             "\"io_backend\":\"%s\","
             "\"workers\":%d,"
             "\"cache_enabled\":%s,"
             "\"dual_stack\":%s,"
             "\"autoindex\":%s,"
             "\"http_port\":%u,\"udp_port\":%u,"
             "\"uptime_sec\":%.2f,"
             "\"rss_kb\":%lu,"
             "\"event_loop_iters\":%llu,"
             "\"writev_calls\":%llu,"
             "\"active_conns\":%llu,"
             "\"rejected_conns\":%llu,"
             "\"effective_ka_ms\":%llu,"
             "\"adaptive_reaps\":%llu,"
             "\"total_tcp_conns\":%llu,"
             "\"total_http_reqs\":%llu,"
             "\"keepalive_reuses\":%llu,"
             "\"bytes_sent\":%llu,"
             "\"avg_latency_ms\":%.3f,"
             "\"latency_percentiles_ms\":{\"p50_le\":%.1f,\"p90_le\":%.1f,\"p95_le\":%.1f,\"p99_le\":%.1f},"
             "\"static_cache\":{\"hits\":%llu,\"misses\":%llu,\"stale_reloads\":%llu},"
             "\"security\":{\"cwe22_blocks\":%llu,\"cwe444_smuggling_blocks\":%llu,\"slowloris_408\":%llu,\"rate_limits_429\":%llu},"
             "\"status_codes\":{\"200\":%llu,\"206\":%llu,\"304\":%llu,\"400\":%llu,\"403\":%llu,\"404\":%llu,\"405\":%llu,\"408\":%llu,\"416\":%llu,\"429\":%llu,\"503\":%llu,\"504\":%llu},"
             "\"dns\":{\"queries\":%llu,\"hits\":%llu,\"neg_hits\":%llu,\"misses\":%llu,\"stale_hits\":%llu,\"async_offloads\":%llu,\"errors\":%llu,\"timeouts\":%llu,\"avg_ms\":%.3f},"
             "\"rudp\":{"
             "\"running\":%s,"
             "\"server_rx\":%llu,\"server_acks\":%llu,\"server_dup_acks\":%llu,\"server_ooo_pkts\":%llu,"
             "\"simulated_drops\":%llu,\"bad_packets\":%llu,"
             "\"fec_sent\":%llu,\"fec_recoveries\":%llu,"
             "\"orig_sent\":%llu,\"retransmissions\":%llu,\"fast_retransmits\":%llu,\"acked\":%llu,\"dup_acks\":%llu,\"failed\":%llu,"
             "\"recovery_rate_pct\":%.2f,"
             "\"srtt_ms\":%.3f,\"rto_ms\":%.3f"
             "}"
             "}",
             cfg->strict_security ? "2.0" : MINISERVE_VERSION,
             (cfg->io_mode == IO_POLL) ? "poll" : "epoll",
             cfg->workers,
             cfg->disable_cache ? "false" : "true",
             atomic_load(&m->dual_stack_enabled) ? "true" : "false",
             (cfg->autoindex && !cfg->strict_security) ? "true" : "false",
             cfg->http_port, cfg->udp_port,
             (double)up_ms / 1000.0,
             read_self_rss_kb(),
             (unsigned long long)atomic_load(&m->event_loop_iters),
             (unsigned long long)atomic_load(&m->writev_calls),
             (unsigned long long)atomic_load(&m->active_conns),
             (unsigned long long)atomic_load(&m->rejected_conns),
             (unsigned long long)atomic_load(&m->effective_ka_ms),
             (unsigned long long)atomic_load(&m->adaptive_reaps),
             (unsigned long long)atomic_load(&m->total_tcp_conns),
             (unsigned long long)reqs,
             (unsigned long long)atomic_load(&m->keepalive_reuses),
             (unsigned long long)atomic_load(&m->bytes_sent),
             avg_lat_ms,
             hist_quantile_ms(h, 0.50), hist_quantile_ms(h, 0.90),
             hist_quantile_ms(h, 0.95), hist_quantile_ms(h, 0.99),
             (unsigned long long)atomic_load(&m->static_cache_hits),
             (unsigned long long)atomic_load(&m->static_cache_misses),
             (unsigned long long)atomic_load(&m->static_cache_stale_reloads),
             (unsigned long long)atomic_load(&m->resp_403),
             (unsigned long long)atomic_load(&m->smuggling_blocks),
             (unsigned long long)atomic_load(&m->resp_408),
             (unsigned long long)atomic_load(&m->resp_429),
             (unsigned long long)atomic_load(&m->resp_200),
             (unsigned long long)atomic_load(&m->resp_206),
             (unsigned long long)atomic_load(&m->resp_304),
             (unsigned long long)atomic_load(&m->resp_400),
             (unsigned long long)atomic_load(&m->resp_403),
             (unsigned long long)atomic_load(&m->resp_404),
             (unsigned long long)atomic_load(&m->resp_405),
             (unsigned long long)atomic_load(&m->resp_408),
             (unsigned long long)atomic_load(&m->resp_416),
             (unsigned long long)atomic_load(&m->resp_429),
             (unsigned long long)atomic_load(&m->resp_503),
             (unsigned long long)atomic_load(&m->resp_504),
             (unsigned long long)d_q,
             (unsigned long long)atomic_load(&m->dns_cache_hits),
             (unsigned long long)atomic_load(&m->dns_neg_hits),
             (unsigned long long)atomic_load(&m->dns_cache_misses),
             (unsigned long long)atomic_load(&m->dns_stale_hits),
             (unsigned long long)atomic_load(&m->dns_async_offloads),
             (unsigned long long)atomic_load(&m->dns_errors),
             (unsigned long long)atomic_load(&m->dns_timeouts),
             dns_avg_ms,
             atomic_load(&m->rudp_test_running) ? "true" : "false",
             (unsigned long long)atomic_load(&m->rudp_server_rx),
             (unsigned long long)atomic_load(&m->rudp_server_acks),
             (unsigned long long)atomic_load(&m->rudp_server_dup_acks),
             (unsigned long long)atomic_load(&m->rudp_server_ooo_pkts),
             (unsigned long long)r_drops,
             (unsigned long long)atomic_load(&m->rudp_server_bad_pkts),
             (unsigned long long)atomic_load(&m->rudp_fec_sent),
             (unsigned long long)atomic_load(&m->rudp_fec_recoveries),
             (unsigned long long)r_orig,
             (unsigned long long)r_retrans,
             (unsigned long long)atomic_load(&m->rudp_fast_retrans),
             (unsigned long long)r_acked,
             (unsigned long long)atomic_load(&m->rudp_client_dup_acks),
             (unsigned long long)atomic_load(&m->rudp_client_pkts_failed),
             rec_rate,
             (double)atomic_load(&m->rudp_last_srtt_us) / 1000.0,
             (double)atomic_load(&m->rudp_last_rto_us) / 1000.0);
}

static void build_prometheus_metrics(char *dst, size_t dst_sz, server_metrics_t *m) {
    static const char *le_labels[LAT_HIST_BUCKETS] = {
        "0.5", "1", "2", "5", "10", "25", "50", "+Inf"
    };
    uint64_t cum = 0;
    size_t pos = 0;
    pos += (size_t)snprintf(dst + pos, dst_sz - pos,
                            "# TYPE miniserve_http_requests_total counter\n"
                            "miniserve_http_requests_total %llu\n"
                            "# TYPE miniserve_http_responses_total counter\n"
                            "miniserve_http_responses_total{code=\"200\"} %llu\n"
                            "miniserve_http_responses_total{code=\"206\"} %llu\n"
                            "miniserve_http_responses_total{code=\"304\"} %llu\n"
                            "miniserve_http_responses_total{code=\"400\"} %llu\n"
                            "miniserve_http_responses_total{code=\"403\"} %llu\n"
                            "miniserve_http_responses_total{code=\"404\"} %llu\n"
                            "miniserve_http_responses_total{code=\"405\"} %llu\n"
                            "miniserve_http_responses_total{code=\"408\"} %llu\n"
                            "miniserve_http_responses_total{code=\"416\"} %llu\n"
                            "miniserve_http_responses_total{code=\"429\"} %llu\n"
                            "miniserve_http_responses_total{code=\"503\"} %llu\n"
                            "miniserve_http_responses_total{code=\"504\"} %llu\n"
                            "# TYPE miniserve_active_connections gauge\n"
                            "miniserve_active_connections %llu\n"
                            "# TYPE miniserve_bytes_sent_total counter\n"
                            "miniserve_bytes_sent_total %llu\n"
                            "# TYPE miniserve_static_cache_hits_total counter\n"
                            "miniserve_static_cache_hits_total %llu\n"
                            "# TYPE miniserve_dns_queries_total counter\n"
                            "miniserve_dns_queries_total %llu\n"
                            "# TYPE miniserve_dns_stale_hits_total counter\n"
                            "miniserve_dns_stale_hits_total %llu\n"
                            "# TYPE miniserve_rudp_fec_recoveries_total counter\n"
                            "miniserve_rudp_fec_recoveries_total %llu\n"
                            "# TYPE miniserve_rudp_fast_retransmits_total counter\n"
                            "miniserve_rudp_fast_retransmits_total %llu\n"
                            "# TYPE miniserve_http_request_duration_ms histogram\n",
                            (unsigned long long)atomic_load(&m->total_http_reqs),
                            (unsigned long long)atomic_load(&m->resp_200),
                            (unsigned long long)atomic_load(&m->resp_206),
                            (unsigned long long)atomic_load(&m->resp_304),
                            (unsigned long long)atomic_load(&m->resp_400),
                            (unsigned long long)atomic_load(&m->resp_403),
                            (unsigned long long)atomic_load(&m->resp_404),
                            (unsigned long long)atomic_load(&m->resp_405),
                            (unsigned long long)atomic_load(&m->resp_408),
                            (unsigned long long)atomic_load(&m->resp_416),
                            (unsigned long long)atomic_load(&m->resp_429),
                            (unsigned long long)atomic_load(&m->resp_503),
                            (unsigned long long)atomic_load(&m->resp_504),
                            (unsigned long long)atomic_load(&m->active_conns),
                            (unsigned long long)atomic_load(&m->bytes_sent),
                            (unsigned long long)atomic_load(&m->static_cache_hits),
                            (unsigned long long)atomic_load(&m->dns_queries),
                            (unsigned long long)atomic_load(&m->dns_stale_hits),
                            (unsigned long long)atomic_load(&m->rudp_fec_recoveries),
                            (unsigned long long)atomic_load(&m->rudp_fast_retrans));

    for (int i = 0; i < LAT_HIST_BUCKETS && pos + 64 < dst_sz; i++) {
        cum += atomic_load(&m->lat_hist[i]);
        pos += (size_t)snprintf(dst + pos, dst_sz - pos,
                                "miniserve_http_request_duration_ms_bucket{le=\"%s\"} %llu\n",
                                le_labels[i], (unsigned long long)cum);
    }
    if (pos + 128 < dst_sz) {
        snprintf(dst + pos, dst_sz - pos,
                 "miniserve_http_request_duration_ms_sum %.3f\n"
                 "miniserve_http_request_duration_ms_count %llu\n",
                 (double)atomic_load(&m->total_latency_us) / 1000.0,
                 (unsigned long long)cum);
    }
}

static size_t json_esc_append(char *dst, size_t dst_sz, size_t pos, const char *src) {
    if (!src || pos >= dst_sz) return pos;
    for (size_t i = 0; src[i] != '\0' && pos + 3 < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            dst[pos++] = '\\';
            dst[pos++] = (char)c;
        } else if (c >= 0x20 && c < 0x7f) {
            dst[pos++] = (char)c;
        }
    }
    if (pos < dst_sz) dst[pos] = '\0';
    return pos;
}

static const char *event_kind_str(uint8_t k) {
    switch (k) {
        case MS_EVT_HTTP: return "HTTP";
        case MS_EVT_DNS:  return "DNS";
        case MS_EVT_RUDP: return "RUDP";
        case MS_EVT_SEC:  return "SECURITY";
        default:          return "HTTP";
    }
}

static void build_events_json(char *dst, size_t dst_sz, server_metrics_t *m) {
    ms_trace_event_t snap[MS_EVENT_RING_CAP];
    while (atomic_flag_test_and_set_explicit(&m->event_lock, memory_order_acquire)) {
    }
    uint64_t total = atomic_load(&m->event_seq);
    uint64_t count = (total < MS_EVENT_RING_CAP) ? total : MS_EVENT_RING_CAP;
    for (uint64_t i = 0; i < count; i++) {
        uint64_t seq = total - i;
        snap[i] = m->events[(seq - 1ULL) % MS_EVENT_RING_CAP];
    }
    atomic_flag_clear_explicit(&m->event_lock, memory_order_release);

    uint64_t up_ms = ms_now_ms() - m->start_time_ms;
    size_t pos = (size_t)snprintf(dst, dst_sz,
                                  "{\"uptime_ms\":%llu,\"total_events\":%llu,\"capacity\":%d,\"events\":[",
                                  (unsigned long long)up_ms, (unsigned long long)total, MS_EVENT_RING_CAP);
    for (uint64_t i = 0; i < count && pos + 320 < dst_sz; i++) {
        ms_trace_event_t *e = &snap[i];
        pos += (size_t)snprintf(dst + pos, dst_sz - pos,
                                "%s{\"seq\":%llu,\"ts_ms\":%llu,\"kind\":\"%s\",\"method\":\"",
                                (i > 0) ? "," : "",
                                (unsigned long long)e->seq,
                                (unsigned long long)e->ts_ms,
                                event_kind_str(e->kind));
        pos = json_esc_append(dst, dst_sz, pos, e->method);
        pos += (size_t)snprintf(dst + pos, dst_sz - pos, "\",\"target\":\"");
        pos = json_esc_append(dst, dst_sz, pos, e->target);
        pos += (size_t)snprintf(dst + pos, dst_sz - pos,
                                "\",\"status\":%u,\"cache_hit\":%s,\"lat_us\":%u,\"bytes\":%u,\"detail\":\"",
                                (unsigned)e->status,
                                e->cache_hit ? "true" : "false",
                                (unsigned)e->lat_us,
                                (unsigned)e->bytes);
        pos = json_esc_append(dst, dst_sz, pos, e->detail);
        pos += (size_t)snprintf(dst + pos, dst_sz - pos, "\"}");
    }
    if (pos + 4 < dst_sz) {
        snprintf(dst + pos, dst_sz - pos, "]}");
    }
}

static const char *rudp_dir_str(uint8_t d) {
    switch (d) {
        case 1:  return "TX";
        case 2:  return "RX";
        case 3:  return "DROP";
        case 4:  return "FEC_REC";
        case 5:  return "FAST_RTX";
        default: return "PKT";
    }
}

static const char *rudp_pkt_str(uint8_t p) {
    switch (p) {
        case 1:  return "DATA";
        case 2:  return "ACK";
        case 3:  return "FEC";
        default: return "UNK";
    }
}

static void build_rudp_trace_json(char *dst, size_t dst_sz, server_metrics_t *m) {
    ms_rudp_trace_t snap[MS_RUDP_TRACE_CAP];
    while (atomic_flag_test_and_set_explicit(&m->rudp_trace_lock, memory_order_acquire)) {
    }
    uint64_t total = atomic_load(&m->rudp_trace_seq);
    uint64_t count = (total < MS_RUDP_TRACE_CAP) ? total : MS_RUDP_TRACE_CAP;
    for (uint64_t i = 0; i < count; i++) {
        uint64_t seq = total - i;
        snap[i] = m->rudp_traces[(seq - 1ULL) % MS_RUDP_TRACE_CAP];
    }
    atomic_flag_clear_explicit(&m->rudp_trace_lock, memory_order_release);

    size_t pos = (size_t)snprintf(dst, dst_sz,
                                  "{\"running\":%s,\"total_packets\":%llu,\"capacity\":%d,\"packets\":[",
                                  atomic_load(&m->rudp_test_running) ? "true" : "false",
                                  (unsigned long long)total, MS_RUDP_TRACE_CAP);
    for (uint64_t i = 0; i < count && pos + 200 < dst_sz; i++) {
        ms_rudp_trace_t *t = &snap[i];
        pos += (size_t)snprintf(dst + pos, dst_sz - pos,
                                "%s{\"seq\":%llu,\"ts_us\":%llu,\"dir\":\"%s\",\"type\":\"%s\","
                                "\"pkt_seq\":%u,\"fec_group\":%u,\"fec_index\":%u,\"attempt\":%u,\"flags\":%u,\"bytes\":%u}",
                                (i > 0) ? "," : "",
                                (unsigned long long)t->seq,
                                (unsigned long long)t->ts_us,
                                rudp_dir_str(t->dir),
                                rudp_pkt_str(t->pkt_type),
                                (unsigned)t->seq_num,
                                (unsigned)t->fec_group_id,
                                (unsigned)t->fec_index,
                                (unsigned)t->tx_attempt,
                                (unsigned)t->flags,
                                (unsigned)t->payload_len);
    }
    if (pos + 4 < dst_sz) {
        snprintf(dst + pos, dst_sz - pos, "]}");
    }
}

static const char *DASHBOARD_HTML =
"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
"<meta name='viewport' content='width=device-width,initial-scale=1'>"
"<title>MiniServe v2.0 Telemetry Dashboard</title>"
"<style>"
"body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px}"
".wrap{max-width:1120px;margin:0 auto}"
"h1{margin:0 0 4px;font-size:1.6rem;color:#38bdf8}.sub{color:#94a3b8;font-size:.9rem;margin-bottom:20px}"
".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin-bottom:20px}"
".card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:14px 16px}"
".lbl{font-size:.73rem;text-transform:uppercase;letter-spacing:.05em;color:#94a3b8}"
".val{font-size:1.45rem;font-weight:700;margin-top:6px;color:#f8fafc}"
".panel{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:16px}"
".panel h2{margin:0 0 12px;font-size:1.05rem;color:#7dd3fc}"
"input,select,button{padding:8px 12px;border-radius:6px;border:1px solid #475569;background:#0f172a;color:#f8fafc}"
"button{background:#0284c7;border-color:#0284c7;cursor:pointer;font-weight:600}button:hover{background:#0369a1}"
"pre{background:#020617;padding:12px;border-radius:8px;overflow:auto;font-size:.82rem;color:#a5f3fc}"
".ok{color:#4ade80}"
"</style></head><body><div class='wrap'>"
"<h1>MiniServe v2.0 — Live Network Telemetry Dashboard</h1>"
"<div class='sub'>KL University Hyderabad | CNNP (25CS2208E) | Group G-1 (Sec A7) | Adaptive epoll/poll + ETag/304 + Async DNS + Hybrid ARQ+XOR-FEC</div>"
"<div class='grid'>"
"<div class='card'><div class='lbl'>Active Conns / Eff KA</div><div class='val' id='active'>-</div></div>"
"<div class='card'><div class='lbl'>HTTP Reqs / P95 Lat</div><div class='val' id='reqs'>-</div></div>"
"<div class='card'><div class='lbl'>Keep-Alive / Static Hits</div><div class='val' id='ka'>-</div></div>"
"<div class='card'><div class='lbl'>Security Blocks (22/444/408)</div><div class='val' id='sec'>-</div></div>"
"<div class='card'><div class='lbl'>DNS Hits / Stale / Err</div><div class='val' id='dns'>-</div></div>"
"<div class='card'><div class='lbl'>RUDP Recovery / 0-RTT FEC</div><div class='val ok' id='rec'>-</div></div>"
"</div>"
"<div class='panel'><h2>Hybrid ARQ + XOR-FEC Packet-Loss Recovery Experiment</h2>"
"<label>Mode: <select id='mode'><option value='hybrid-fec'>hybrid-fec (Window+XOR-FEC)</option>"
"<option value='sr-arq'>sr-arq (Selective Repeat)</option>"
"<option value='stopwait'>stopwait (Baseline ARQ)</option></select></label> "
"<label>Packets: <input id='cnt' type='number' value='60' min='4' max='500' style='width:70px'></label> "
"<label>Loss %: <input id='loss' type='number' value='20' min='0' max='70' style='width:65px'></label> "
"<button onclick='runRudp()'>Run Loss-Recovery Burst</button> "
"<span id='rudpState' style='margin-left:10px;color:#fbbf24'></span>"
"<pre id='rudpOut'>Loading...</pre></div>"
"<div class='panel'><h2>Non-Blocking Async DNS (eventfd + getaddrinfo + RFC 8767 Serve-Stale)</h2>"
"<input id='host' type='text' value='localhost' style='width:220px'> "
"<label><input id='outage' type='checkbox'> Simulate Outage (Serve-Stale)</label> "
"<button onclick='runDns()'>Resolve Host</button>"
"<pre id='dnsOut'>Enter a hostname and click Resolve Host.</pre></div>"
"<div class='panel'><h2>Raw Telemetry (/api/status | <a href='/metrics' style='color:#38bdf8'>/metrics Prometheus</a>)</h2><pre id='raw'>Loading...</pre></div>"
"</div><script>"
"async function poll(){try{const r=await fetch('/api/status');const d=await r.json();"
"document.getElementById('active').textContent=d.active_conns+' / '+(d.effective_ka_ms/1000).toFixed(1)+'s';"
"document.getElementById('reqs').textContent=d.total_http_reqs+' (<='+d.latency_percentiles_ms.p95_le+'ms)';"
"document.getElementById('ka').textContent=d.keepalive_reuses+' / '+d.static_cache.hits;"
"document.getElementById('sec').textContent=d.security.cwe22_blocks+'/'+d.security.cwe444_smuggling_blocks+'/'+d.security.slowloris_408;"
"document.getElementById('dns').textContent=d.dns.hits+' / '+d.dns.stale_hits+' / '+d.dns.errors;"
"document.getElementById('rec').textContent=d.rudp.recovery_rate_pct.toFixed(1)+'% ('+d.rudp.fec_recoveries+')';"
"document.getElementById('rudpState').textContent=d.rudp.running?'Running RUDP burst...':'Idle';"
"document.getElementById('rudpOut').textContent=JSON.stringify(d.rudp,null,2);"
"document.getElementById('raw').textContent=JSON.stringify(d,null,2);}catch(e){}}"
"async function runRudp(){const m=document.getElementById('mode').value;const c=document.getElementById('cnt').value;"
"const l=document.getElementById('loss').value;await fetch('/api/rudp/test?count='+c+'&loss='+l+'&mode='+m);setTimeout(poll,120);}"
"async function runDns(){const h=encodeURIComponent(document.getElementById('host').value);"
"const o=document.getElementById('outage').checked?'&simulate_outage=1':'';"
"const r=await fetch('/api/dns?host='+h+o);document.getElementById('dnsOut').textContent=JSON.stringify(await r.json(),null,2);poll();}"
"poll();setInterval(poll,1200);"
"</script></body></html>";

static size_t html_esc_append(char *dst, size_t dst_sz, size_t pos, const char *src) {
    if (!src || pos >= dst_sz) return pos;
    for (size_t i = 0; src[i] != '\0' && pos + 8 < dst_sz; i++) {
        char c = src[i];
        if (c == '&') pos += (size_t)snprintf(dst + pos, dst_sz - pos, "&amp;");
        else if (c == '<') pos += (size_t)snprintf(dst + pos, dst_sz - pos, "&lt;");
        else if (c == '>') pos += (size_t)snprintf(dst + pos, dst_sz - pos, "&gt;");
        else if (c == '"') pos += (size_t)snprintf(dst + pos, dst_sz - pos, "&quot;");
        else dst[pos++] = c;
    }
    if (pos < dst_sz) dst[pos] = '\0';
    return pos;
}

static int try_serve_autoindex(http_conn_t *c, const char *url_path, bool is_head,
                               const server_config_t *cfg, server_metrics_t *metrics) {
    if (!cfg->autoindex || cfg->strict_security) return 0;
    char decoded[1024];
    if (!url_decode(url_path, decoded, sizeof(decoded))) return 0;
    if (strchr(decoded, '\\') != NULL || strstr(decoded, "..") != NULL) return 0;

    char root_real[PATH_MAX];
    if (!realpath(cfg->doc_root, root_real)) return 0;
    char candidate[PATH_MAX + 1024];
    const char *rel = (decoded[0] == '/') ? decoded + 1 : decoded;
    int cn = (rel[0] == '\0')
                 ? snprintf(candidate, sizeof(candidate), "%s", root_real)
                 : snprintf(candidate, sizeof(candidate), "%s/%s", root_real, rel);
    if (cn < 0 || (size_t)cn >= sizeof(candidate)) return 0;

    char dir_real[PATH_MAX];
    if (!realpath(candidate, dir_real)) return 0;
    size_t rlen = strlen(root_real);
    if (strncmp(dir_real, root_real, rlen) != 0 ||
        (dir_real[rlen] != '/' && dir_real[rlen] != '\0')) {
        return 0;
    }

    struct stat st;
    if (stat(dir_real, &st) != 0 || !S_ISDIR(st.st_mode)) return 0;
    DIR *dp = opendir(dir_real);
    if (!dp) return 0;

    char *html = malloc(32768);
    if (!html) {
        closedir(dp);
        return 0;
    }
    size_t pos = (size_t)snprintf(html, 32768,
                                  "<!DOCTYPE html><html><head><meta charset='utf-8'>"
                                  "<title>Index of ");
    pos = html_esc_append(html, 32768, pos, decoded);
    pos += (size_t)snprintf(html + pos, 32768 - pos,
                            "</title><style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:24px;max-width:860px;margin:0 auto}"
                            "h1{color:#38bdf8;font-size:1.3rem}table{width:100%%;border-collapse:collapse;margin-top:14px}"
                            "th,td{padding:8px 10px;border-bottom:1px solid #334155;text-align:left}a{color:#7dd3fc;text-decoration:none}a:hover{text-decoration:underline}</style>"
                            "</head><body><h1>Index of ");
    pos = html_esc_append(html, 32768, pos, decoded);
    pos += (size_t)snprintf(html + pos, 32768 - pos,
                            "</h1><table><thead><tr><th>Name</th><th>Type</th><th>Size</th></tr></thead><tbody>");

    bool has_trailing_slash = (decoded[0] != '\0' && decoded[strlen(decoded) - 1] == '/');
    struct dirent *de;
    while ((de = readdir(dp)) != NULL && pos + 512 < 32768) {
        if (strcmp(de->d_name, ".") == 0) continue;
        if (de->d_name[0] == '.' && strcmp(de->d_name, "..") != 0) continue;
        if (strcmp(de->d_name, "..") == 0 && strcmp(dir_real, root_real) == 0) continue;

        char ep[PATH_MAX + 300];
        snprintf(ep, sizeof(ep), "%s/%s", dir_real, de->d_name);
        struct stat est;
        bool is_dir = (stat(ep, &est) == 0 && S_ISDIR(est.st_mode));
        pos += (size_t)snprintf(html + pos, 32768 - pos, "<tr><td><a href=\"");
        pos = html_esc_append(html, 32768, pos, decoded);
        if (!has_trailing_slash) pos += (size_t)snprintf(html + pos, 32768 - pos, "/");
        pos = html_esc_append(html, 32768, pos, de->d_name);
        if (is_dir) pos += (size_t)snprintf(html + pos, 32768 - pos, "/");
        pos += (size_t)snprintf(html + pos, 32768 - pos, "\">");
        pos = html_esc_append(html, 32768, pos, de->d_name);
        if (is_dir) pos += (size_t)snprintf(html + pos, 32768 - pos, "/");
        pos += (size_t)snprintf(html + pos, 32768 - pos, "</a></td><td>%s</td><td>%llu B</td></tr>",
                                is_dir ? "dir" : "file",
                                is_dir ? 0ULL : (unsigned long long)est.st_size);
    }
    closedir(dp);
    pos += (size_t)snprintf(html + pos, 32768 - pos, "</tbody></table></body></html>");

    set_trace(c, MS_EVT_HTTP, 200, 0, is_head ? "HEAD" : "GET", url_path, "autoindex");
    build_response(c, 200, "OK", "text/html; charset=utf-8", html, pos, is_head, cfg, metrics);
    free(html);
    return 1;
}

static int try_serve_cached_static(http_conn_t *c, const char *url_path,
                                   const char *if_none_match, const char *if_modified_since,
                                   const char *range_hdr, bool is_head,
                                   const server_config_t *cfg, server_metrics_t *metrics) {
    if (cfg->disable_cache) return 0;
    uint64_t now = ms_now_ms();
    for (int i = 0; i < STATIC_CACHE_CAP; i++) {
        if (!g_static_cache[i].used || strcmp(g_static_cache[i].url_path, url_path) != 0) continue;

        /* Within 5s TTL, serve directly from RAM (no VFS syscalls). When expired, re-stat mtime/ino. */
        if (g_static_cache[i].expires_ms <= now) {
            struct stat st;
            if (stat(g_static_cache[i].resolved, &st) == 0 &&
                S_ISREG(st.st_mode) &&
                st.st_mtime == g_static_cache[i].mtime_sec &&
                st.st_ino == g_static_cache[i].ino &&
                (size_t)st.st_size == g_static_cache[i].len) {
                g_static_cache[i].expires_ms = now + STATIC_CACHE_TTL_MS;
            } else {
                atomic_fetch_add(&metrics->static_cache_stale_reloads, 1);
                return 0;
            }
        }

        g_static_cache[i].last_hit_ms = now;
        atomic_fetch_add(&metrics->static_cache_hits, 1);
        time_t ims_t = 0;
        if (etag_matches(if_none_match, g_static_cache[i].etag)) {
            set_trace(c, MS_EVT_HTTP, 304, 1, is_head ? "HEAD" : "GET", url_path, "ram-cache-304");
            build_response_ex(c, 304, "Not Modified", g_static_cache[i].mime, NULL, 0,
                              g_static_cache[i].etag, g_static_cache[i].last_modified,
                              NULL, true, is_head, cfg, metrics);
        } else if ((!if_none_match || if_none_match[0] == '\0') &&
                   parse_http_date(if_modified_since, &ims_t) &&
                   g_static_cache[i].mtime_sec <= ims_t) {
            set_trace(c, MS_EVT_HTTP, 304, 1, is_head ? "HEAD" : "GET", url_path, "ram-cache-ims-304");
            build_response_ex(c, 304, "Not Modified", g_static_cache[i].mime, NULL, 0,
                              g_static_cache[i].etag, g_static_cache[i].last_modified,
                              NULL, true, is_head, cfg, metrics);
        } else if (!is_head && range_hdr && range_hdr[0] != '\0') {
            size_t r_start = 0, r_end = 0;
            int rrc = parse_byte_range(range_hdr, g_static_cache[i].len, &r_start, &r_end);
            if (rrc == -2) {
                char cr[64];
                snprintf(cr, sizeof(cr), "bytes */%zu", g_static_cache[i].len);
                set_trace(c, MS_EVT_HTTP, 416, 1, "GET", url_path, "ram-range-416");
                build_response_ex(c, 416, "Range Not Satisfiable", "text/plain; charset=utf-8",
                                  "Range Not Satisfiable", 21, g_static_cache[i].etag,
                                  g_static_cache[i].last_modified, cr, true, false, cfg, metrics);
            } else if (rrc == 1) {
                char cr[96];
                size_t slice_len = r_end - r_start + 1;
                snprintf(cr, sizeof(cr), "bytes %zu-%zu/%zu", r_start, r_end, g_static_cache[i].len);
                set_trace(c, MS_EVT_HTTP, 206, 1, "GET", url_path, "ram-cache-206");
                build_response_ex(c, 206, "Partial Content", g_static_cache[i].mime,
                                  g_static_cache[i].data + r_start, slice_len,
                                  g_static_cache[i].etag, g_static_cache[i].last_modified,
                                  cr, true, false, cfg, metrics);
            } else {
                set_trace(c, MS_EVT_HTTP, 200, 1, "GET", url_path, "ram-cache-hit");
                build_response_ex(c, 200, "OK", g_static_cache[i].mime,
                                  g_static_cache[i].data, g_static_cache[i].len,
                                  g_static_cache[i].etag, g_static_cache[i].last_modified,
                                  NULL, true, false, cfg, metrics);
            }
        } else {
            set_trace(c, MS_EVT_HTTP, 200, 1, is_head ? "HEAD" : "GET", url_path, "ram-cache-hit");
            build_response_ex(c, 200, "OK", g_static_cache[i].mime,
                              g_static_cache[i].data, g_static_cache[i].len,
                              g_static_cache[i].etag, g_static_cache[i].last_modified,
                              NULL, true, is_head, cfg, metrics);
        }
        return 1;
    }
    return 0;
}

static void store_static_cache(const char *url_path, const char *resolved, const char *mime,
                               const char *etag, const char *last_mod, const struct stat *st,
                               const char *data, size_t len) {
    if (!url_path || !resolved || !data || len == 0 || len > STATIC_CACHE_MAX_FILE) return;
    if (strlen(url_path) >= sizeof(g_static_cache[0].url_path)) return;
    if (strlen(resolved) >= sizeof(g_static_cache[0].resolved)) return;

    uint64_t now = ms_now_ms();
    int slot = -1;
    uint64_t oldest_lru = UINT64_MAX;
    int lru_idx = 0;
    for (int i = 0; i < STATIC_CACHE_CAP; i++) {
        if (!g_static_cache[i].used || strcmp(g_static_cache[i].url_path, url_path) == 0) {
            slot = i;
            break;
        }
        if (g_static_cache[i].last_hit_ms < oldest_lru) {
            oldest_lru = g_static_cache[i].last_hit_ms;
            lru_idx = i;
        }
    }
    if (slot < 0) slot = lru_idx;
    if (g_static_cache[slot].data) {
        free(g_static_cache[slot].data);
        g_static_cache[slot].data = NULL;
    }
    char *copy = malloc(len);
    if (!copy) return;
    memcpy(copy, data, len);
    g_static_cache[slot].used = true;
    snprintf(g_static_cache[slot].url_path, sizeof(g_static_cache[slot].url_path), "%s", url_path);
    snprintf(g_static_cache[slot].resolved, sizeof(g_static_cache[slot].resolved), "%s", resolved);
    snprintf(g_static_cache[slot].mime, sizeof(g_static_cache[slot].mime), "%s", mime);
    snprintf(g_static_cache[slot].etag, sizeof(g_static_cache[slot].etag), "%s", etag);
    snprintf(g_static_cache[slot].last_modified, sizeof(g_static_cache[slot].last_modified), "%s", last_mod);
    g_static_cache[slot].mtime_sec = st->st_mtime;
    g_static_cache[slot].ino = st->st_ino;
    g_static_cache[slot].data = copy;
    g_static_cache[slot].len = len;
    g_static_cache[slot].expires_ms = now + STATIC_CACHE_TTL_MS;
    g_static_cache[slot].last_hit_ms = now;
}

int http_process_request(http_conn_t *c, const server_config_t *cfg, server_metrics_t *metrics) {
    c->req_id = 0;
    c->rate_limit = 0;
    c->rate_remaining = 0;
    c->stream_offset = 0;
    c->trace_target[0] = '\0';
    c->req_buf[c->req_len] = '\0';
    size_t max_req = (cfg->max_req_bytes > 0 && cfg->max_req_bytes < HTTP_REQ_BUF_SIZE)
                         ? (size_t)cfg->max_req_bytes : (size_t)(HTTP_REQ_BUF_SIZE - 1);

    char *hdr_end = strstr(c->req_buf, "\r\n\r\n");
    if (!hdr_end) {
        if (c->req_len >= max_req) {
            c->req_consumed = c->req_len;
            c->req_start_us = ms_now_us();
            c->req_id = atomic_fetch_add(&metrics->total_http_reqs, 1) + 1;
            c->keep_alive = false;
            build_error(c, 400, "Bad Request", "Request headers exceed configured limit.", false, cfg, metrics);
            return 1;
        }
        return 0;
    }

    c->req_consumed = (size_t)(hdr_end + 4 - c->req_buf);
    if (c->req_consumed > max_req) {
        c->req_start_us = ms_now_us();
        c->req_id = atomic_fetch_add(&metrics->total_http_reqs, 1) + 1;
        c->keep_alive = false;
        build_error(c, 400, "Bad Request", "Request headers exceed configured limit.", false, cfg, metrics);
        return 1;
    }

    c->req_start_us = ms_now_us();
    c->req_id = atomic_fetch_add(&metrics->total_http_reqs, 1) + 1;

    char *line_end = strstr(c->req_buf, "\r\n");
    if (!line_end || line_end == c->req_buf) {
        c->keep_alive = false;
        build_error(c, 400, "Bad Request", "Malformed request line.", false, cfg, metrics);
        return 1;
    }

    size_t rlen = (size_t)(line_end - c->req_buf);
    if (rlen >= 1024) {
        c->keep_alive = false;
        build_error(c, 414, "URI Too Long", "Request line exceeds limit.", false, cfg, metrics);
        return 1;
    }

    char req_line[1024];
    memcpy(req_line, c->req_buf, rlen);
    req_line[rlen] = '\0';

    for (size_t i = 0; i < rlen; i++) {
        unsigned char ch = (unsigned char)req_line[i];
        if (ch < 0x20 || ch == 0x7f) {
            c->keep_alive = false;
            build_error(c, 400, "Bad Request", "Invalid control character in request line.", false, cfg, metrics);
            return 1;
        }
    }

    char *sp1 = strchr(req_line, ' ');
    char *sp2 = sp1 ? strchr(sp1 + 1, ' ') : NULL;
    char *sp3 = sp2 ? strchr(sp2 + 1, ' ') : NULL;
    if (!sp1 || !sp2 || sp3 != NULL) {
        c->keep_alive = false;
        build_error(c, 400, "Bad Request", "Invalid HTTP request line syntax.", false, cfg, metrics);
        return 1;
    }

    size_t mlen = (size_t)(sp1 - req_line);
    size_t tlen = (size_t)(sp2 - (sp1 + 1));
    size_t vlen = strlen(sp2 + 1);
    if (mlen == 0 || mlen >= 16 || tlen == 0 || vlen >= 16) {
        c->keep_alive = false;
        build_error(c, 400, "Bad Request", "Invalid HTTP request line fields.", false, cfg, metrics);
        return 1;
    }
    if (tlen >= 768) {
        c->keep_alive = false;
        build_error(c, 414, "URI Too Long", "Request target exceeds 767 bytes.", false, cfg, metrics);
        return 1;
    }

    char method[16] = {0}, target[768] = {0}, version[16] = {0};
    memcpy(method, req_line, mlen);
    memcpy(target, sp1 + 1, tlen);
    memcpy(version, sp2 + 1, vlen);

    for (size_t i = 0; i < mlen; i++) {
        if (!isupper((unsigned char)method[i])) {
            c->keep_alive = false;
            build_error(c, 400, "Bad Request", "Invalid HTTP method token.", false, cfg, metrics);
            return 1;
        }
    }
    if (strcmp(version, "HTTP/1.1") != 0 && strcmp(version, "HTTP/1.0") != 0) {
        c->keep_alive = false;
        build_error(c, 400, "Bad Request", "Unsupported HTTP version.", false, cfg, metrics);
        return 1;
    }

    size_t hdr_block_len = (size_t)(hdr_end - c->req_buf);
    parsed_headers_t ph;
    parse_http_headers(c->req_buf, hdr_block_len, &ph);

    if (ph.smuggling_detected) {
        c->keep_alive = false;
        atomic_fetch_add(&metrics->smuggling_blocks, 1);
        set_trace(c, MS_EVT_SEC, 400, 0, method, target, "cwe444-smuggling");
        build_error(c, 400, "Bad Request", "Ambiguous framing headers rejected (CWE-444).", false, cfg, metrics);
        return 1;
    }
    if (ph.syntax_bad) {
        c->keep_alive = false;
        build_error(c, 400, "Bad Request", "Malformed HTTP header syntax.", false, cfg, metrics);
        return 1;
    }
    if (strcmp(version, "HTTP/1.1") == 0 && ph.host_count != 1) {
        c->keep_alive = false;
        build_error(c, 400, "Bad Request", "HTTP/1.1 requires exactly one valid Host header.", false, cfg, metrics);
        return 1;
    }
    if (ph.has_unsupported_body) {
        c->keep_alive = false;
        build_error(c, 400, "Bad Request", "Request bodies are not supported.", false, cfg, metrics);
        return 1;
    }

    if (strcmp(version, "HTTP/1.1") == 0) {
        c->keep_alive = !ph.conn_close;
    } else {
        c->keep_alive = ph.conn_keep_alive && !ph.conn_close;
    }
    if (c->reqs_on_conn + 1 >= cfg->keepalive_max_reqs) {
        c->keep_alive = false;
    }
    if (c->reqs_on_conn > 0) {
        atomic_fetch_add(&metrics->keepalive_reuses, 1);
    }
    c->reqs_on_conn++;

    char path_part[768];
    char query_part[512] = {0};
    char *qmark = strchr(target, '?');
    if (qmark) {
        size_t plen = (size_t)(qmark - target);
        if (plen >= sizeof(path_part)) plen = sizeof(path_part) - 1;
        memcpy(path_part, target, plen);
        path_part[plen] = '\0';
        snprintf(query_part, sizeof(query_part), "%s", qmark + 1);
    } else {
        snprintf(path_part, sizeof(path_part), "%s", target);
    }
    ms_log_sanitize(path_part, c->trace_target, sizeof(c->trace_target));

    bool is_head = (strcmp(method, "HEAD") == 0);
    bool is_options = (strcmp(method, "OPTIONS") == 0);
    if (cfg->ip_rate && c->peer) {
        struct peer_budget *p = c->peer;
        uint64_t now = ms_now_ms();
        p->tokens += (now - p->updated) * (double)cfg->ip_rate / 1000.0;
        p->updated = now;
        if (p->tokens > cfg->ip_rate) p->tokens = cfg->ip_rate;
        c->rate_limit = cfg->ip_rate;
        if (p->tokens < 1) {
            c->rate_remaining = 0;
            c->keep_alive = false;
            set_trace(c, MS_EVT_SEC, 429, 0, method, path_part, "rate-limit-429");
            build_error(c, 429, "Too Many Requests", "Request rate exceeded.", is_head, cfg, metrics);
            return 1;
        }
        p->tokens -= 1;
        c->rate_remaining = (int)p->tokens;
    }
    bool is_get  = (strcmp(method, "GET") == 0);
    if (!is_get && !is_head && !is_options) {
        set_trace(c, MS_EVT_HTTP, 405, 0, method, path_part, "method-not-allowed");
        build_error(c, 405, "Method Not Allowed", "MiniServe supports GET, HEAD, and OPTIONS.", is_head, cfg, metrics);
        return 1;
    }

    if (is_options) {
        set_trace(c, MS_EVT_HTTP, 204, 0, method, path_part, "options-preflight");
        build_response_ex(c, 204, "No Content", NULL, NULL, 0, NULL, NULL, NULL, false, true, cfg, metrics);
        return 1;
    }

    if (g_log_level >= LOG_DBG) {
        char safe_m[24], safe_p[128];
        ms_log_sanitize(method, safe_m, sizeof(safe_m));
        ms_log_sanitize(path_part, safe_p, sizeof(safe_p));
        MS_LOG(LOG_DBG, "fd=%d %s %s", c->fd, safe_m, safe_p);
    }

    if (strcmp(path_part, "/status") == 0) {
        set_trace(c, MS_EVT_HTTP, 200, 0, method, path_part, "embedded-dashboard");
        build_response(c, 200, "OK", "text/html; charset=utf-8",
                       DASHBOARD_HTML, strlen(DASHBOARD_HTML), is_head, cfg, metrics);
        return 1;
    }

    if (strcmp(path_part, "/api/status") == 0) {
        char json[4096];
        build_status_json(json, sizeof(json), cfg, metrics);
        set_trace(c, MS_EVT_HTTP, 200, 0, method, path_part, "telemetry-poll");
        build_response(c, 200, "OK", "application/json; charset=utf-8",
                       json, strlen(json), is_head, cfg, metrics);
        return 1;
    }

    if (strcmp(path_part, "/api/events") == 0) {
        if (cfg->strict_security) {
            build_error(c, 403, "Forbidden", "Event trace disabled in strict security mode.", is_head, cfg, metrics);
            return 1;
        }
        char *json = malloc(16384);
        if (!json) {
            build_error(c, 500, "Internal Server Error", "Out of memory.", is_head, cfg, metrics);
            return 1;
        }
        build_events_json(json, 16384, metrics);
        build_response(c, 200, "OK", "application/json; charset=utf-8",
                       json, strlen(json), is_head, cfg, metrics);
        free(json);
        return 1;
    }

    if (strcmp(path_part, "/api/rudp/trace") == 0) {
        if (cfg->strict_security) {
            build_error(c, 403, "Forbidden", "RUDP packet trace disabled in strict security mode.", is_head, cfg, metrics);
            return 1;
        }
        char *json = malloc(24576);
        if (!json) {
            build_error(c, 500, "Internal Server Error", "Out of memory.", is_head, cfg, metrics);
            return 1;
        }
        build_rudp_trace_json(json, 24576, metrics);
        build_response(c, 200, "OK", "application/json; charset=utf-8",
                       json, strlen(json), is_head, cfg, metrics);
        free(json);
        return 1;
    }

    if (strcmp(path_part, "/metrics") == 0) {
        char prom[4096];
        build_prometheus_metrics(prom, sizeof(prom), metrics);
        set_trace(c, MS_EVT_HTTP, 200, 0, method, path_part, "prometheus");
        build_response(c, 200, "OK", "text/plain; version=0.0.4; charset=utf-8",
                       prom, strlen(prom), is_head, cfg, metrics);
        return 1;
    }

    if (strcmp(path_part, "/api/dns") == 0) {
        char host[DNS_HOST_LEN] = {0};
        char outage_s[8] = {0};
        char resolver[96] = {0};
        if (!extract_query_param(query_part, "host", host, sizeof(host))) {
            const char *err = "{\"ok\":false,\"error\":\"missing host query parameter\"}";
            set_trace(c, MS_EVT_DNS, 400, 0, "DNS", "/api/dns", "missing-host");
            build_response(c, 400, "Bad Request", "application/json; charset=utf-8",
                           err, strlen(err), is_head, cfg, metrics);
            return 1;
        }
        if (extract_query_param(query_part, "resolver", resolver, sizeof(resolver)) && resolver[0] != '\0') {
            if (cfg->strict_security) {
                set_trace(c, MS_EVT_SEC, 403, 0, "DNS", "/api/dns", "resolver-blocked-strict");
                build_error(c, 403, "Forbidden", "Custom DNS resolver disabled in strict security mode.", is_head, cfg, metrics);
                return 1;
            }
            dns_result_t dres;
            char err_buf[128], json[1024];
            int rc = dns_resolve_wire_udp(resolver, host, &dres, metrics, err_buf, sizeof(err_buf));
            dns_result_to_json(&dres, rc == 0 ? "" : err_buf, json, sizeof(json));
            set_trace(c, MS_EVT_DNS, 200, 0, "DNS", host, rc == 0 ? "rfc1035-udp-wire" : "rfc1035-udp-err");
            build_response(c, 200, "OK", "application/json; charset=utf-8",
                           json, strlen(json), is_head, cfg, metrics);
            return 1;
        }
        bool sim_outage = extract_query_param(query_part, "simulate_outage", outage_s, sizeof(outage_s)) &&
                          strcmp(outage_s, "1") == 0;

        dns_result_t dres;
        if (!sim_outage) {
            int fhit = dns_cache_lookup_fresh(host, &dres, metrics);
            if (fhit == 1 || fhit == -1) {
                char json[1024];
                dns_result_to_json(&dres, (fhit == -1) ? dres.neg_err : "", json, sizeof(json));
                set_trace(c, MS_EVT_DNS, 200, 1, "DNS", host, (fhit == -1) ? "neg-cache" : "dns-cache");
                build_response(c, 200, "OK", "application/json; charset=utf-8",
                               json, strlen(json), is_head, cfg, metrics);
                return 1;
            }
        }

        if (dns_async_get_fd() >= 0 && dns_async_submit(c->fd, c->conn_id, host, sim_outage) == 0) {
            c->pending_is_head = is_head;
            ms_log_sanitize(host, c->trace_target, sizeof(c->trace_target));
            c->dns_wait_start_ms = ms_now_ms();
            c->state = CONN_WAIT_DNS;
            return 2;
        }

        char err_buf[128], json[1024];
        int rc = dns_resolve_host(host, sim_outage, &dres, metrics, err_buf, sizeof(err_buf));
        dns_result_to_json(&dres, rc == 0 ? "" : err_buf, json, sizeof(json));
        set_trace(c, MS_EVT_DNS, 200, dres.from_cache ? 1 : 0, "DNS", host,
                  dres.is_stale ? "rfc8767-stale" : (rc == 0 ? "sync-getaddrinfo" : "dns-error"));
        build_response(c, 200, "OK", "application/json; charset=utf-8",
                       json, strlen(json), is_head, cfg, metrics);
        return 1;
    }

    if (strcmp(path_part, "/api/rudp/test") == 0) {
        char cnt_s[16] = {0}, loss_s[16] = {0}, mode_s[24] = {0};
        int count = 60, loss = 20;
        rudp_mode_t mode = RUDP_MODE_HYBRID_FEC;

        if (extract_query_param(query_part, "count", cnt_s, sizeof(cnt_s))) {
            if (!parse_strict_int(cnt_s, &count)) {
                const char *err = "{\"ok\":false,\"error\":\"invalid count parameter\"}";
                build_response(c, 400, "Bad Request", "application/json; charset=utf-8",
                               err, strlen(err), is_head, cfg, metrics);
                return 1;
            }
        }
        if (extract_query_param(query_part, "loss", loss_s, sizeof(loss_s))) {
            if (!parse_strict_int(loss_s, &loss)) {
                const char *err = "{\"ok\":false,\"error\":\"invalid loss parameter\"}";
                build_response(c, 400, "Bad Request", "application/json; charset=utf-8",
                               err, strlen(err), is_head, cfg, metrics);
                return 1;
            }
        }
        if (extract_query_param(query_part, "mode", mode_s, sizeof(mode_s))) {
            if (strcmp(mode_s, "stopwait") != 0 &&
                strcmp(mode_s, "sr-arq") != 0 &&
                strcmp(mode_s, "hybrid-fec") != 0) {
                const char *err = "{\"ok\":false,\"error\":\"invalid mode (use stopwait, sr-arq, or hybrid-fec)\"}";
                build_response(c, 400, "Bad Request", "application/json; charset=utf-8",
                               err, strlen(err), is_head, cfg, metrics);
                return 1;
            }
            mode = rudp_parse_mode(mode_s);
        }
        if (count < 1) count = 1;
        if (count > 500) count = 500;
        if (loss < 0) loss = 0;
        if (loss > 80) loss = 80;

        int rc = rudp_start_async_test(cfg->udp_port, count, loss, mode, metrics);
        char json[256];
        if (rc == 0) {
            snprintf(json, sizeof(json),
                     "{\"ok\":true,\"status\":\"started\",\"mode\":\"%s\",\"count\":%d,\"loss_pct\":%d}",
                     rudp_mode_str(mode), count, loss);
            set_trace(c, MS_EVT_RUDP, 200, 0, method, "/api/rudp/test", rudp_mode_str(mode));
            build_response(c, 200, "OK", "application/json; charset=utf-8",
                           json, strlen(json), is_head, cfg, metrics);
        } else {
            snprintf(json, sizeof(json),
                     "{\"ok\":false,\"status\":\"busy\",\"message\":\"RUDP test already running\"}");
            set_trace(c, MS_EVT_RUDP, 409, 0, method, "/api/rudp/test", "busy-409");
            build_response(c, 409, "Conflict", "application/json; charset=utf-8",
                           json, strlen(json), is_head, cfg, metrics);
        }
        return 1;
    }

    /* Fast path: bounded LRU RAM cache (mtime-checked on 5s expiry, ETag/IMS/Range aware) */
    if (!cfg->disable_cache &&
        strstr(path_part, "..") == NULL &&
        strchr(path_part, '\\') == NULL &&
        strchr(path_part, '%') == NULL) {
        c->pending_is_head = is_head;
        if (try_serve_cached_static(c, path_part, ph.if_none_match, ph.if_modified_since,
                                    ph.range_hdr, is_head, cfg, metrics) == 1) {
            return 1;
        }
    }

    /* Static file serving with CWE-22 path traversal sanitization */
    char resolved[PATH_MAX];
    int sres = http_sanitize_path(cfg->doc_root, path_part, resolved, sizeof(resolved));
    if (sres == -1) {
        set_trace(c, MS_EVT_SEC, 403, 0, method, path_part, "cwe22-blocked");
        build_error(c, 403, "Forbidden", "Access denied (path traversal blocked).", is_head, cfg, metrics);
        return 1;
    }
    if (sres == -2) {
        if (try_serve_autoindex(c, path_part, is_head, cfg, metrics) == 1) {
            return 1;
        }
        set_trace(c, MS_EVT_HTTP, 404, 0, method, path_part, "not-found");
        build_error(c, 404, "Not Found", "Requested resource does not exist.", is_head, cfg, metrics);
        return 1;
    }

    atomic_fetch_add(&metrics->static_cache_misses, 1);

    int file_fd = open(resolved, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (file_fd < 0) {
        if (errno == ELOOP || errno == EACCES || errno == EPERM) {
            build_error(c, 403, "Forbidden", "Unable to open file.", is_head, cfg, metrics);
        } else {
            build_error(c, 404, "Not Found", "Requested resource does not exist.", is_head, cfg, metrics);
        }
        return 1;
    }

    struct stat st;
    if (fstat(file_fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(file_fd);
        build_error(c, 404, "Not Found", "Unable to stat regular file.", is_head, cfg, metrics);
        return 1;
    }
    if ((uint64_t)st.st_size > MAX_STATIC_SERVE_BYTES) {
        close(file_fd);
        build_error(c, 413, "Content Too Large", "Static asset exceeds 16 MiB serve limit.", is_head, cfg, metrics);
        return 1;
    }

    char etag[80], last_mod[48];
    format_stat_validators(&st, etag, sizeof(etag), last_mod, sizeof(last_mod));
    const char *mime = http_mime_type(resolved);

    time_t ims_t = 0;
    if (etag_matches(ph.if_none_match, etag)) {
        close(file_fd);
        set_trace(c, MS_EVT_HTTP, 304, 0, method, path_part, "disk-etag-304");
        build_response_ex(c, 304, "Not Modified", mime, NULL, 0, etag, last_mod, NULL, true, is_head, cfg, metrics);
        return 1;
    }
    if (ph.if_none_match[0] == '\0' && parse_http_date(ph.if_modified_since, &ims_t) && st.st_mtime <= ims_t) {
        close(file_fd);
        set_trace(c, MS_EVT_HTTP, 304, 0, method, path_part, "disk-ims-304");
        build_response_ex(c, 304, "Not Modified", mime, NULL, 0, etag, last_mod, NULL, true, is_head, cfg, metrics);
        return 1;
    }

    size_t fsize = (size_t)st.st_size;
    if (!is_head && ph.range_hdr[0] != '\0') {
        size_t r_start = 0, r_end = 0;
        int rrc = parse_byte_range(ph.range_hdr, fsize, &r_start, &r_end);
        if (rrc == -2) {
            close(file_fd);
            char cr[64];
            snprintf(cr, sizeof(cr), "bytes */%zu", fsize);
            set_trace(c, MS_EVT_HTTP, 416, 0, "GET", path_part, "disk-range-416");
            build_response_ex(c, 416, "Range Not Satisfiable", "text/plain; charset=utf-8",
                              "Range Not Satisfiable", 21, etag, last_mod, cr, true, false, cfg, metrics);
            return 1;
        } else if (rrc == 1) {
            size_t slice_len = r_end - r_start + 1;
            char cr[96];
            snprintf(cr, sizeof(cr), "bytes %zu-%zu/%zu", r_start, r_end, fsize);
            set_trace(c, MS_EVT_HTTP, 206, 0, "GET", path_part, "sendfile-206");
            build_response_ex(c, 206, "Partial Content", mime, NULL, slice_len, etag, last_mod, cr, true, false, cfg, metrics);
            c->stream_offset = (off_t)r_start;
            c->stream_fd = file_fd;
            c->resp_body_len = slice_len;
            return 1;
        }
    }

    if (!is_head && fsize && (cfg->disable_cache || fsize > 65536)) {
        set_trace(c, MS_EVT_HTTP, 200, 0, method, path_part, cfg->disable_cache ? "sendfile-nocache" : "sendfile-large");
        build_response_ex(c, 200, "OK", mime, NULL, fsize, etag, last_mod, NULL, true, false, cfg, metrics);
        c->stream_offset = 0;
        c->stream_fd = file_fd;
        c->resp_body_len = fsize;
        return 1;
    }
    char *fbuf = NULL;
    if (fsize > 0 && !is_head) {
        fbuf = malloc(fsize);
        if (!fbuf) {
            close(file_fd);
            build_error(c, 500, "Internal Server Error", "Out of memory.", is_head, cfg, metrics);
            return 1;
        }
        size_t off = 0;
        while (off < fsize) {
            ssize_t nr = read(file_fd, fbuf + off, fsize - off);
            if (nr > 0) {
                off += (size_t)nr;
            } else if (nr < 0 && errno == EINTR) {
                continue;
            } else {
                free(fbuf);
                close(file_fd);
                build_error(c, 500, "Internal Server Error", "File read error.", is_head, cfg, metrics);
                return 1;
            }
        }
    }
    close(file_fd);

    if (!cfg->disable_cache && fbuf && fsize > 0 &&
        strstr(path_part, "..") == NULL && strchr(path_part, '%') == NULL) {
        store_static_cache(path_part, resolved, mime, etag, last_mod, &st, fbuf, fsize);
    }
    set_trace(c, MS_EVT_HTTP, 200, 0, method, path_part, is_head ? "head-stat" : "cache-miss-fill");
    build_response_ex(c, 200, "OK", mime, fbuf, fsize, etag, last_mod, NULL, true, is_head, cfg, metrics);
    free(fbuf);
    return 1;
}
