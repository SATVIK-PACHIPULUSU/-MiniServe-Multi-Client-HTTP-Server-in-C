#include "server.h"
#include "dns.h"
#include "http.h"
#include "rudp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/sendfile.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop_requested = 0;

static void handle_sig(int sig) {
    (void)sig;
    g_stop_requested = 1;
}

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int create_tcp_listener(uint16_t port, bool *dual_stack_out) {
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd >= 0) {
        int opt = 1;
        int v6only = 0;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#ifdef SO_REUSEPORT
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
#endif
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) == 0) {
            struct sockaddr_in6 addr6;
            memset(&addr6, 0, sizeof(addr6));
            addr6.sin6_family = AF_INET6;
            addr6.sin6_addr = in6addr_any;
            addr6.sin6_port = htons(port);
            if (bind(fd, (struct sockaddr *)&addr6, sizeof(addr6)) == 0 &&
                listen(fd, 512) == 0 &&
                set_nonblocking(fd) == 0) {
                if (dual_stack_out) *dual_stack_out = true;
                return fd;
            }
        }
        close(fd);
    }

    if (dual_stack_out) *dual_stack_out = false;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
#endif

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        listen(fd, 512) < 0 ||
        set_nonblocking(fd) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int create_udp_listener(uint16_t port) {
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd >= 0) {
        int opt = 1;
        int v6only = 0;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#ifdef SO_REUSEPORT
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
#endif
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) == 0) {
            struct sockaddr_in6 addr6;
            memset(&addr6, 0, sizeof(addr6));
            addr6.sin6_family = AF_INET6;
            addr6.sin6_addr = in6addr_any;
            addr6.sin6_port = htons(port);
            if (bind(fd, (struct sockaddr *)&addr6, sizeof(addr6)) == 0 &&
                set_nonblocking(fd) == 0) {
                return fd;
            }
        }
        close(fd);
    }

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
#endif

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        set_nonblocking(fd) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void update_epoll_events(int epfd, int fd, uint32_t events) {
    if (epfd < 0) return;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = events;
    ev.data.fd = fd;
    epoll_ctl(epfd, EPOLL_CTL_MOD, fd, &ev);
}

static void close_client(int epfd, http_conn_t **conns, int fd, server_metrics_t *metrics) {
    if (fd < 0 || fd >= MAX_CONNS || !conns[fd]) return;
    if (epfd >= 0) epoll_ctl(epfd, EPOLL_CTL_DEL, fd, NULL);
    close(fd);
    http_conn_free_body(conns[fd]);
    if (conns[fd]->peer) conns[fd]->peer->active--;
    free(conns[fd]);
    conns[fd] = NULL;
    atomic_fetch_sub(&metrics->active_conns, 1);
}

static void handle_client_write(int epfd, http_conn_t **conns, int fd,
                                const server_config_t *cfg, server_metrics_t *metrics) {
    for (;;) {
        http_conn_t *c = conns[fd];
        if (!c || c->state != CONN_WRITE_RESP) return;

        while (c->resp_hdr_sent < c->resp_hdr_len ||
               ((c->resp_body || c->stream_fd >= 0) && c->resp_body_sent < c->resp_body_len)) {
            struct iovec iov[2];
            int iovcnt = 0;
            size_t hdr_rem = (c->resp_hdr_sent < c->resp_hdr_len)
                                 ? (c->resp_hdr_len - c->resp_hdr_sent) : 0;
            size_t body_rem = (c->resp_body_sent < c->resp_body_len)
                                  ? (c->resp_body_len - c->resp_body_sent) : 0;
            if (hdr_rem > 0) {
                iov[iovcnt].iov_base = c->resp_hdr + c->resp_hdr_sent;
                iov[iovcnt].iov_len = hdr_rem;
                iovcnt++;
            }
            if (body_rem > 0 && c->resp_body) {
                iov[iovcnt].iov_base = c->resp_body + c->resp_body_sent;
                iov[iovcnt].iov_len = body_rem;
                iovcnt++;
            }

            ssize_t n = iovcnt ? writev(fd, iov, iovcnt)
                               : sendfile(fd, c->stream_fd, &c->stream_offset, body_rem);
            if (n > 0) {
                if (iovcnt) atomic_fetch_add(&metrics->writev_calls, 1);
                atomic_fetch_add(&metrics->bytes_sent, (uint64_t)n);
                c->last_active_ms = ms_now_ms();
                size_t wrote = (size_t)n;
                if (hdr_rem > 0) {
                    size_t h_step = (wrote < hdr_rem) ? wrote : hdr_rem;
                    c->resp_hdr_sent += h_step;
                    wrote -= h_step;
                }
                if (wrote > 0 && body_rem > 0) {
                    size_t b_step = (wrote < body_rem) ? wrote : body_rem;
                    c->resp_body_sent += b_step;
                }
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    update_epoll_events(epfd, fd, EPOLLOUT | EPOLLRDHUP);
                    return;
                }
                close_client(epfd, conns, fd, metrics);
                return;
            }
        }

        if (c->req_start_us > 0) {
            uint64_t lat_us = ms_now_us() - c->req_start_us;
            ms_record_latency(metrics, lat_us);
            if (c->trace_pending) {
                uint32_t total_bytes = (uint32_t)(c->resp_hdr_len + (c->pending_is_head ? 0 : c->resp_body_len));
                ms_record_event(metrics, c->trace_kind, c->trace_status, c->trace_cache_hit,
                                (uint32_t)lat_us, total_bytes,
                                c->trace_method, c->trace_target, c->trace_detail);
                c->trace_pending = false;
            }
            c->req_start_us = 0;
        }

        if (!c->keep_alive || g_stop_requested) {
            close_client(epfd, conns, fd, metrics);
            return;
        }

        http_conn_reset_for_next(c);
        update_epoll_events(epfd, fd, EPOLLIN | EPOLLRDHUP);
        if (c->req_len == 0) return;

        int rc = http_process_request(c, cfg, metrics);
        if (rc != 1) return;
    }
}

static void handle_client_read(int epfd, http_conn_t **conns, int fd,
                               const server_config_t *cfg, server_metrics_t *metrics) {
    http_conn_t *c = conns[fd];
    if (!c) return;

    for (;;) {
        size_t avail = sizeof(c->req_buf) - 1 - c->req_len;
        if (avail == 0) break;
        ssize_t n = recv(fd, c->req_buf + c->req_len, avail, 0);
        if (n > 0) {
            if (c->req_len == 0) c->req_first_byte_ms = ms_now_ms();
            c->req_len += (size_t)n;
            c->last_active_ms = ms_now_ms();
        } else if (n == 0) {
            close_client(epfd, conns, fd, metrics);
            return;
        } else {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            close_client(epfd, conns, fd, metrics);
            return;
        }
    }

    if (c->req_len > 0) {
        int rc = http_process_request(c, cfg, metrics);
        if (rc == 1) {
            handle_client_write(epfd, conns, fd, cfg, metrics);
        }
    }
}

static void handle_dns_completions(int epfd, http_conn_t **conns,
                                   const server_config_t *cfg, server_metrics_t *metrics) {
    dns_async_done_t done;
    while (dns_async_pop_done(&done) == 1) {
        int fd = done.client_fd;
        if (fd >= 0 && fd < MAX_CONNS && conns[fd] &&
            conns[fd]->state == CONN_WAIT_DNS &&
            conns[fd]->conn_id == done.conn_id) {
            char json[1024];
            dns_result_to_json(&done.res, done.rc == 0 ? "" : done.err_msg, json, sizeof(json));
            http_finish_async_dns(conns[fd], json, cfg, metrics);
            handle_client_write(epfd, conns, fd, cfg, metrics);
        }
    }
}

/* Owned by the event loop. Never evict a budget with a live connection. */
static struct peer_budget *budget_for(const struct sockaddr_storage *addr, int rate) {
    static struct peer_budget peers[2 * MAX_CONNS];
    unsigned char key[16] = {0};
    if (addr->ss_family == AF_INET) {
        key[10] = key[11] = 255;
        memcpy(key + 12, &((const struct sockaddr_in *)addr)->sin_addr, 4);
    } else {
        memcpy(key, &((const struct sockaddr_in6 *)addr)->sin6_addr, 16);
    }
    struct peer_budget *slot = NULL;
    for (int i = 0; i < 2 * MAX_CONNS; ++i) {
        struct peer_budget *p = &peers[i];
        if (p->updated && !memcmp(p->key, key, sizeof(key))) return p;
        if (!p->active && (!slot || p->updated < slot->updated)) slot = p;
    }
    if (slot) {
        memcpy(slot->key, key, sizeof(key));
        slot->updated = ms_now_ms();
        slot->tokens = rate;
    }
    return slot;
}

static void accept_new_clients(int epfd, int tcp_fd, http_conn_t **conns,
                               const server_config_t *cfg, server_metrics_t *metrics,
                               uint64_t *next_conn_id) {
    static const char busy_resp[] =
        "HTTP/1.1 503 Service Unavailable\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "Content-Length: 19\r\n"
        "Connection: close\r\n"
        "\r\n"
        "Service Unavailable";

    int max_cap = (cfg->max_conns > 0 && cfg->max_conns <= MAX_CONNS) ? cfg->max_conns : MAX_CONNS;

    for (;;) {
        struct sockaddr_storage cli;
        socklen_t clen = sizeof(cli);
        int cfd = accept(tcp_fd, (struct sockaddr *)&cli, &clen);
        if (cfd < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                MS_LOG(LOG_WARN, "accept error: %s", strerror(errno));
            }
            break;
        }

        uint64_t cur_active = atomic_load(&metrics->active_conns);
        if (cfd >= MAX_CONNS || cur_active >= (uint64_t)max_cap) {
            atomic_fetch_add(&metrics->rejected_conns, 1);
            atomic_fetch_add(&metrics->resp_503, 1);
            ms_record_event(metrics, MS_EVT_SEC, 503, 0, 0, (uint32_t)(sizeof(busy_resp) - 1),
                            "TCP", "/accept", "max-conns-503");
            char drain[256];
            ssize_t dr = recv(cfd, drain, sizeof(drain), MSG_DONTWAIT);
            (void)dr;
            ssize_t sr = send(cfd, busy_resp, sizeof(busy_resp) - 1, MSG_DONTWAIT | MSG_NOSIGNAL);
            (void)sr;
            shutdown(cfd, SHUT_WR);
            close(cfd);
            continue;
        }
        if (set_nonblocking(cfd) < 0) {
            close(cfd);
            continue;
        }
        struct peer_budget *peer = NULL;
        if (cfg->ip_limit || cfg->ip_rate) {
            peer = budget_for(&cli, cfg->ip_rate);
            if (!peer || (cfg->ip_limit && peer->active >= cfg->ip_limit)) {
                static const char limited[] = "HTTP/1.1 429 Too Many Requests\r\n"
                    "Connection: close\r\nRetry-After: 1\r\nContent-Length: 0\r\n\r\n";
                char buf[1024];
                ssize_t ignored = recv(cfd, buf, sizeof(buf), MSG_DONTWAIT);
                (void)ignored;
                ignored = send(cfd, limited, sizeof(limited)-1, MSG_NOSIGNAL);
                shutdown(cfd, SHUT_WR);
                close(cfd);
                atomic_fetch_add(&metrics->rejected_conns, 1);
                atomic_fetch_add(&metrics->resp_429, 1);
                ms_record_event(metrics, MS_EVT_SEC, 429, 0, 0, (uint32_t)(sizeof(limited) - 1),
                                "TCP", "/accept", "ip-limit-429");
                continue;
            }
        }
        int opt = 1;
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));
        setsockopt(cfd, SOL_SOCKET, SO_KEEPALIVE, &opt, sizeof(opt));
#ifdef TCP_KEEPIDLE
        int keepidle = 30, keepintvl = 10, keepcnt = 3;
        setsockopt(cfd, IPPROTO_TCP, TCP_KEEPIDLE, &keepidle, sizeof(keepidle));
        setsockopt(cfd, IPPROTO_TCP, TCP_KEEPINTVL, &keepintvl, sizeof(keepintvl));
        setsockopt(cfd, IPPROTO_TCP, TCP_KEEPCNT, &keepcnt, sizeof(keepcnt));
#endif

        http_conn_t *c = calloc(1, sizeof(http_conn_t));
        if (!c) {
            close(cfd);
            continue;
        }
        c->fd = cfd;
        c->stream_fd = -1;
        c->peer = peer;
        c->conn_id = (*next_conn_id)++;
        c->state = CONN_READ_REQ;
        c->last_active_ms = ms_now_ms();
        conns[cfd] = c;

        if (epfd >= 0) {
            struct epoll_event cev;
            memset(&cev, 0, sizeof(cev));
            cev.events = EPOLLIN | EPOLLRDHUP;
            cev.data.fd = cfd;
            if (epoll_ctl(epfd, EPOLL_CTL_ADD, cfd, &cev) < 0) {
                conns[cfd] = NULL;
                free(c);
                close(cfd);
                continue;
            }
        }

        if (peer) peer->active++;
        atomic_fetch_add(&metrics->active_conns, 1);
        atomic_fetch_add(&metrics->total_tcp_conns, 1);
    }
}

static void run_adaptive_reaper(int epfd, http_conn_t **conns,
                                const server_config_t *cfg, server_metrics_t *metrics) {
    uint64_t now_ms = ms_now_ms();
    uint64_t base_ka_ms = (uint64_t)cfg->keepalive_timeout_sec * 1000ULL;
    uint64_t hdr_to_ms = (uint64_t)cfg->header_timeout_sec * 1000ULL;
    uint64_t write_to_ms = (base_ka_ms > 10000ULL) ? base_ka_ms : 10000ULL;
    uint64_t active = atomic_load(&metrics->active_conns);
    int max_cap = (cfg->max_conns > 0 && cfg->max_conns <= MAX_CONNS) ? cfg->max_conns : MAX_CONNS;

    double load = (double)active / (double)max_cap;
    if (load > 1.0) load = 1.0;
    uint64_t eff_ka_ms = (uint64_t)((double)base_ka_ms * (1.0 - 0.75 * load));
    if (eff_ka_ms < 1000ULL && base_ka_ms >= 1000ULL) eff_ka_ms = 1000ULL;
    if (eff_ka_ms > base_ka_ms) eff_ka_ms = base_ka_ms;
    atomic_store(&metrics->effective_ka_ms, eff_ka_ms);

    for (int fd = 0; fd < MAX_CONNS; fd++) {
        http_conn_t *c = conns[fd];
        if (!c) continue;

        if (c->state == CONN_READ_REQ && c->req_len > 0 && c->req_first_byte_ms > 0 &&
            (now_ms - c->req_first_byte_ms) >= hdr_to_ms) {
            http_build_timeout_408(c, cfg, metrics);
            handle_client_write(epfd, conns, fd, cfg, metrics);
            continue;
        }

        if (c->state == CONN_WAIT_DNS && c->dns_wait_start_ms > 0 &&
            (now_ms - c->dns_wait_start_ms) >= DNS_ASYNC_TIMEOUT_MS) {
            http_build_dns_timeout_504(c, cfg, metrics);
            handle_client_write(epfd, conns, fd, cfg, metrics);
            continue;
        }

        if (c->state == CONN_WRITE_RESP && (now_ms - c->last_active_ms) >= write_to_ms) {
            atomic_fetch_add(&metrics->adaptive_reaps, 1);
            close_client(epfd, conns, fd, metrics);
            continue;
        }

        if (c->state == CONN_READ_REQ && c->req_len == 0 &&
            (now_ms - c->last_active_ms) >= eff_ka_ms) {
            atomic_fetch_add(&metrics->adaptive_reaps, 1);
            close_client(epfd, conns, fd, metrics);
        }
    }
}

static bool has_inflight_responses(http_conn_t **conns) {
    for (int fd = 0; fd < MAX_CONNS; fd++) {
        if (conns[fd] && (conns[fd]->state == CONN_WRITE_RESP || conns[fd]->state == CONN_WAIT_DNS)) {
            return true;
        }
    }
    return false;
}

static int server_run_worker(const server_config_t *cfg, server_metrics_t *metrics);

int server_run(const server_config_t *cfg, server_metrics_t *metrics) {
    if (cfg->workers > 1) {
        MS_LOG(LOG_INFO, "Spawning %d SO_REUSEPORT worker processes...", cfg->workers);
        pid_t children[32];
        int spawned = 0;
        for (int w = 0; w < cfg->workers; w++) {
            pid_t pid = fork();
            if (pid < 0) {
                MS_LOG(LOG_ERR, "fork failed: %s", strerror(errno));
                break;
            } else if (pid == 0) {
                return server_run_worker(cfg, metrics);
            } else {
                children[spawned++] = pid;
            }
        }
        signal(SIGPIPE, SIG_IGN);
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = handle_sig;
        sigaction(SIGINT, &sa, NULL);
        sigaction(SIGTERM, &sa, NULL);

        while (!g_stop_requested) {
            int status = 0;
            pid_t p = wait(&status);
            if (p < 0) {
                if (errno == EINTR) continue;
                break;
            }
        }
        for (int w = 0; w < spawned; w++) {
            kill(children[w], SIGTERM);
        }
        for (int w = 0; w < spawned; w++) {
            int status = 0;
            waitpid(children[w], &status, 0);
        }
        return 0;
    }
    return server_run_worker(cfg, metrics);
}

static int server_run_worker(const server_config_t *cfg, server_metrics_t *metrics) {
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sig;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    bool dual_stack = false;
    int tcp_fd = create_tcp_listener(cfg->http_port, &dual_stack);
    if (tcp_fd < 0) {
        MS_LOG(LOG_ERR, "create_tcp_listener(%u) failed: %s", cfg->http_port, strerror(errno));
        return 1;
    }
    atomic_store(&metrics->dual_stack_enabled, dual_stack ? 1 : 0);
    int udp_fd = create_udp_listener(cfg->udp_port);
    if (udp_fd < 0) {
        MS_LOG(LOG_ERR, "create_udp_listener(%u) failed: %s", cfg->udp_port, strerror(errno));
        close(tcp_fd);
        return 1;
    }
    if (dns_async_init(metrics) != 0) {
        MS_LOG(LOG_ERR, "dns_async_init failed: %s", strerror(errno));
        close(tcp_fd);
        close(udp_fd);
        return 1;
    }
    int dns_efd = dns_async_get_fd();

    http_conn_t **conns = calloc(MAX_CONNS, sizeof(http_conn_t *));
    if (!conns) {
        dns_async_shutdown();
        close(tcp_fd);
        close(udp_fd);
        return 1;
    }

    int epfd = -1;
    if (cfg->io_mode == IO_EPOLL) {
        epfd = epoll_create1(0);
        if (epfd < 0) {
            MS_LOG(LOG_ERR, "epoll_create1 failed: %s", strerror(errno));
            free(conns);
            dns_async_shutdown();
            close(tcp_fd);
            close(udp_fd);
            return 1;
        }
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN;
        ev.data.fd = tcp_fd;
        epoll_ctl(epfd, EPOLL_CTL_ADD, tcp_fd, &ev);
        ev.data.fd = udp_fd;
        epoll_ctl(epfd, EPOLL_CTL_ADD, udp_fd, &ev);
        ev.data.fd = dns_efd;
        epoll_ctl(epfd, EPOLL_CTL_ADD, dns_efd, &ev);
    }

    atomic_store(&metrics->effective_ka_ms, (uint64_t)cfg->keepalive_timeout_sec * 1000ULL);
    MS_LOG(LOG_INFO, "HTTP on http://0.0.0.0:%u (backend=%s, cache=%s, max_conns=%d, root=%s)",
           cfg->http_port, (cfg->io_mode == IO_POLL) ? "poll" : "epoll",
           cfg->disable_cache ? "off" : "on",
           (cfg->max_conns > 0) ? cfg->max_conns : MAX_CONNS, cfg->doc_root);
    MS_LOG(LOG_INFO, "Live Dashboard: http://127.0.0.1:%u/status | Metrics: /metrics", cfg->http_port);
    MS_LOG(LOG_INFO, "UDP RUDP endpoint on port %u (server_loss=%d%%)", cfg->udp_port, cfg->udp_loss_pct);

    uint64_t next_conn_id = 1;
    uint64_t last_reap_ms = ms_now_ms();
    struct pollfd *pfds = (cfg->io_mode == IO_POLL) ? calloc(MAX_CONNS + 3, sizeof(struct pollfd)) : NULL;
    if (cfg->io_mode == IO_POLL && !pfds) {
        free(conns);
        dns_async_shutdown();
        close(tcp_fd);
        close(udp_fd);
        return 1;
    }

    while (!g_stop_requested) {
        atomic_fetch_add(&metrics->event_loop_iters, 1);
        if (cfg->io_mode == IO_EPOLL) {
            struct epoll_event events[MAX_EVENTS];
            int nfds = epoll_wait(epfd, events, MAX_EVENTS, 400);
            if (nfds < 0) {
                if (errno == EINTR) continue;
                MS_LOG(LOG_ERR, "epoll_wait failed: %s", strerror(errno));
                break;
            }
            for (int i = 0; i < nfds; i++) {
                int fd = events[i].data.fd;
                uint32_t rev = events[i].events;

                if (fd == tcp_fd) {
                    accept_new_clients(epfd, tcp_fd, conns, cfg, metrics, &next_conn_id);
                } else if (fd == udp_fd) {
                    rudp_server_handle_readable(udp_fd, cfg->udp_loss_pct, metrics);
                } else if (fd == dns_efd) {
                    handle_dns_completions(epfd, conns, cfg, metrics);
                } else if (fd >= 0 && fd < MAX_CONNS && conns[fd]) {
                    if (rev & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) {
                        close_client(epfd, conns, fd, metrics);
                        continue;
                    }
                    if ((rev & EPOLLIN) && conns[fd]->state == CONN_READ_REQ) {
                        handle_client_read(epfd, conns, fd, cfg, metrics);
                    }
                    if (conns[fd] && (rev & EPOLLOUT) && conns[fd]->state == CONN_WRITE_RESP) {
                        handle_client_write(epfd, conns, fd, cfg, metrics);
                    }
                }
            }
        } else {
            int nfds = 0;
            pfds[nfds++] = (struct pollfd){ .fd = tcp_fd, .events = POLLIN, .revents = 0 };
            pfds[nfds++] = (struct pollfd){ .fd = udp_fd, .events = POLLIN, .revents = 0 };
            pfds[nfds++] = (struct pollfd){ .fd = dns_efd, .events = POLLIN, .revents = 0 };
            for (int fd = 0; fd < MAX_CONNS; fd++) {
                if (!conns[fd]) continue;
                short ev_mask = 0;
                if (conns[fd]->state == CONN_READ_REQ) ev_mask = POLLIN;
                else if (conns[fd]->state == CONN_WRITE_RESP) ev_mask = POLLOUT;
                pfds[nfds++] = (struct pollfd){ .fd = fd, .events = ev_mask, .revents = 0 };
            }

            int pr = poll(pfds, (nfds_t)nfds, 400);
            if (pr < 0) {
                if (errno == EINTR) continue;
                MS_LOG(LOG_ERR, "poll failed: %s", strerror(errno));
                break;
            }
            for (int i = 0; i < nfds; i++) {
                if (pfds[i].revents == 0) continue;
                int fd = pfds[i].fd;
                short rev = pfds[i].revents;

                if (fd == tcp_fd) {
                    accept_new_clients(-1, tcp_fd, conns, cfg, metrics, &next_conn_id);
                } else if (fd == udp_fd) {
                    rudp_server_handle_readable(udp_fd, cfg->udp_loss_pct, metrics);
                } else if (fd == dns_efd) {
                    handle_dns_completions(-1, conns, cfg, metrics);
                } else if (fd >= 0 && fd < MAX_CONNS && conns[fd]) {
                    if (rev & (POLLERR | POLLHUP | POLLNVAL)) {
                        close_client(-1, conns, fd, metrics);
                        continue;
                    }
                    if ((rev & POLLIN) && conns[fd]->state == CONN_READ_REQ) {
                        handle_client_read(-1, conns, fd, cfg, metrics);
                    }
                    if (conns[fd] && (rev & POLLOUT) && conns[fd]->state == CONN_WRITE_RESP) {
                        handle_client_write(-1, conns, fd, cfg, metrics);
                    }
                }
            }
        }

        uint64_t now_ms = ms_now_ms();
        if (now_ms - last_reap_ms >= 500) {
            last_reap_ms = now_ms;
            run_adaptive_reaper(epfd, conns, cfg, metrics);
        }
    }

    /* Graceful connection drain: stop accepting new TCP connections and flush active responses (<=1s) */
    if (epfd >= 0) epoll_ctl(epfd, EPOLL_CTL_DEL, tcp_fd, NULL);
    close(tcp_fd);
    uint64_t drain_deadline = ms_now_ms() + 1000ULL;
    while (has_inflight_responses(conns) && ms_now_ms() < drain_deadline) {
        if (cfg->io_mode == IO_EPOLL) {
            struct epoll_event evs[MAX_EVENTS];
            int n = epoll_wait(epfd, evs, MAX_EVENTS, 50);
            if (n <= 0) continue;
            for (int i = 0; i < n; i++) {
                int fd = evs[i].data.fd;
                if (fd == dns_efd) handle_dns_completions(epfd, conns, cfg, metrics);
                else if (fd >= 0 && fd < MAX_CONNS && conns[fd] && conns[fd]->state == CONN_WRITE_RESP) {
                    handle_client_write(epfd, conns, fd, cfg, metrics);
                }
            }
        } else {
            int nfds = 0;
            pfds[nfds++] = (struct pollfd){ .fd = dns_efd, .events = POLLIN, .revents = 0 };
            for (int fd = 0; fd < MAX_CONNS; fd++) {
                if (conns[fd] && conns[fd]->state == CONN_WRITE_RESP) {
                    pfds[nfds++] = (struct pollfd){ .fd = fd, .events = POLLOUT, .revents = 0 };
                }
            }
            if (nfds <= 1 && !has_inflight_responses(conns)) break;
            int pr = poll(pfds, (nfds_t)nfds, 50);
            if (pr <= 0) continue;
            for (int i = 0; i < nfds; i++) {
                if (pfds[i].revents == 0) continue;
                int fd = pfds[i].fd;
                if (fd == dns_efd) handle_dns_completions(-1, conns, cfg, metrics);
                else if (fd >= 0 && fd < MAX_CONNS && conns[fd] && conns[fd]->state == CONN_WRITE_RESP) {
                    handle_client_write(-1, conns, fd, cfg, metrics);
                }
            }
        }
    }

    MS_LOG(LOG_INFO, "Shutting down cleanly...");
    rudp_wait_async_test();
    dns_async_shutdown();
    for (int fd = 0; fd < MAX_CONNS; fd++) {
        if (conns[fd]) close_client(epfd, conns, fd, metrics);
    }
    free(pfds);
    free(conns);
    if (epfd >= 0) close(epfd);
    close(udp_fd);
    return 0;
}
