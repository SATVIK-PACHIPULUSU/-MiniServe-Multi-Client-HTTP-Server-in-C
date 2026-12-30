#include "rudp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct {
    uint16_t udp_port;
    int count;
    int loss_pct;
    rudp_mode_t mode;
    server_metrics_t *metrics;
} async_rudp_args_t;

typedef struct {
    bool used;
    uint32_t session_id;
    uint16_t fec_group_id;
    uint64_t last_ms;
    uint8_t got_mask; /* bits 0..(K-1) for data packets */
    bool recovered;
    bool has_fec;
    uint16_t lengths[RUDP_FEC_K];
    uint8_t data[RUDP_FEC_K][RUDP_MAX_PAYLOAD];
    uint16_t fec_len;
    uint8_t fec_data[RUDP_MAX_PAYLOAD];
} fec_rx_slot_t;

typedef struct {
    bool used;
    uint32_t session_id;
    uint32_t highest_seq;
} session_rx_t;

static fec_rx_slot_t g_fec_rx[32];
static session_rx_t g_sess_rx[16];
static int g_cfg_window = RUDP_WINDOW_SIZE;
static uint64_t g_cfg_init_rto_us = RUDP_INIT_RTO_US;
static pthread_mutex_t g_rudp_thread_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_t g_rudp_thread;
static bool g_rudp_thread_joinable = false;

void rudp_set_config(int window_size, int init_rto_ms) {
    if (window_size >= 1 && window_size <= 32) g_cfg_window = window_size;
    if (init_rto_ms >= 5 && init_rto_ms <= 5000) g_cfg_init_rto_us = (uint64_t)init_rto_ms * 1000ULL;
}

const char *rudp_mode_str(rudp_mode_t m) {
    switch (m) {
        case RUDP_MODE_STOPWAIT:   return "stopwait";
        case RUDP_MODE_SR_ARQ:     return "sr-arq";
        case RUDP_MODE_HYBRID_FEC: return "hybrid-fec";
        default:                   return "hybrid-fec";
    }
}

rudp_mode_t rudp_parse_mode(const char *s) {
    if (!s) return RUDP_MODE_HYBRID_FEC;
    if (strcmp(s, "stopwait") == 0) return RUDP_MODE_STOPWAIT;
    if (strcmp(s, "sr-arq") == 0)   return RUDP_MODE_SR_ARQ;
    return RUDP_MODE_HYBRID_FEC;
}

uint32_t rudp_checksum(const rudp_packet_t *pkt) {
    uint32_t h = 2166136261U;
    const uint8_t *raw = (const uint8_t *)pkt;
    size_t hdr_before_csum = offsetof(rudp_packet_t, checksum);
    size_t hdr_after_csum = offsetof(rudp_packet_t, payload);
    uint16_t plen = ntohs(pkt->payload_len);
    size_t pay_bytes = (pkt->type == RUDP_TYPE_FEC) ? RUDP_MAX_PAYLOAD : (size_t)plen;
    if (pkt->type == RUDP_TYPE_ACK) pay_bytes = 0;
    if (pay_bytes > RUDP_MAX_PAYLOAD) pay_bytes = RUDP_MAX_PAYLOAD;

    for (size_t i = 0; i < hdr_before_csum; i++) {
        h ^= raw[i];
        h *= 16777619U;
    }
    for (size_t i = hdr_after_csum; i < hdr_after_csum + pay_bytes; i++) {
        h ^= raw[i];
        h *= 16777619U;
    }
    return h;
}

static fec_rx_slot_t *find_or_alloc_fec_slot(uint32_t session_id, uint16_t group_id) {
    uint64_t now = ms_now_ms();
    int free_idx = -1;
    int oldest_idx = 0;
    uint64_t oldest_ms = UINT64_MAX;

    for (int i = 0; i < 32; i++) {
        if (g_fec_rx[i].used &&
            g_fec_rx[i].session_id == session_id &&
            g_fec_rx[i].fec_group_id == group_id) {
            g_fec_rx[i].last_ms = now;
            return &g_fec_rx[i];
        }
        if (!g_fec_rx[i].used && free_idx < 0) free_idx = i;
        if (g_fec_rx[i].last_ms < oldest_ms) {
            oldest_ms = g_fec_rx[i].last_ms;
            oldest_idx = i;
        }
    }
    int idx = (free_idx >= 0) ? free_idx : oldest_idx;
    memset(&g_fec_rx[idx], 0, sizeof(g_fec_rx[idx]));
    g_fec_rx[idx].used = true;
    g_fec_rx[idx].session_id = session_id;
    g_fec_rx[idx].fec_group_id = group_id;
    g_fec_rx[idx].last_ms = now;
    return &g_fec_rx[idx];
}

static void track_ooo_sequence(uint32_t session_id, uint32_t seq, server_metrics_t *metrics) {
    int slot = -1;
    for (int i = 0; i < 16; i++) {
        if (g_sess_rx[i].used && g_sess_rx[i].session_id == session_id) {
            if (rudp_seq_lt(seq, g_sess_rx[i].highest_seq)) {
                if (metrics) atomic_fetch_add(&metrics->rudp_server_ooo_pkts, 1);
            } else {
                g_sess_rx[i].highest_seq = seq;
            }
            return;
        }
        if (!g_sess_rx[i].used && slot < 0) slot = i;
    }
    if (slot < 0) slot = (int)(session_id % 16U);
    g_sess_rx[slot].used = true;
    g_sess_rx[slot].session_id = session_id;
    g_sess_rx[slot].highest_seq = seq;
}

static void send_ack(int udp_fd, const struct sockaddr *peer, socklen_t peer_len,
                     uint32_t seq_net, uint32_t sess_net, uint8_t tx_attempt,
                     uint8_t flags, server_metrics_t *metrics) {
    rudp_packet_t ack;
    memset(&ack, 0, sizeof(ack));
    ack.magic = htonl(RUDP_MAGIC);
    ack.type = RUDP_TYPE_ACK;
    ack.tx_attempt = tx_attempt;
    ack.flags = flags;
    ack.payload_len = 0;
    ack.seq_num = seq_net;
    ack.session_id = sess_net;
    ack.checksum = htonl(rudp_checksum(&ack));

    sendto(udp_fd, &ack, offsetof(rudp_packet_t, payload), 0, peer, peer_len);
    if (metrics) atomic_fetch_add(&metrics->rudp_server_acks, 1);
}

static void try_fec_recover(int udp_fd, const struct sockaddr *peer, socklen_t peer_len,
                            fec_rx_slot_t *slot, uint32_t sess_net, server_metrics_t *metrics) {
    if (!slot || !slot->has_fec || slot->recovered) return;
    int got_cnt = 0;
    int miss_idx = -1;
    for (int k = 0; k < RUDP_FEC_K; k++) {
        if (slot->got_mask & (1U << k)) got_cnt++;
        else miss_idx = k;
    }
    if (got_cnt != RUDP_FEC_K - 1 || miss_idx < 0) return;

    uint16_t rec_len = slot->fec_len;
    for (int k = 0; k < RUDP_FEC_K; k++) {
        if (k != miss_idx) rec_len ^= slot->lengths[k];
    }
    if (rec_len > RUDP_MAX_PAYLOAD) return;

    memset(slot->data[miss_idx], 0, RUDP_MAX_PAYLOAD);
    for (size_t b = 0; b < rec_len; b++) {
        uint8_t val = slot->fec_data[b];
        for (int k = 0; k < RUDP_FEC_K; k++) {
            if (k != miss_idx) val ^= slot->data[k][b];
        }
        slot->data[miss_idx][b] = val;
    }
    slot->lengths[miss_idx] = rec_len;
    slot->got_mask |= (uint8_t)(1U << miss_idx);
    slot->recovered = true;

    if (metrics) atomic_fetch_add(&metrics->rudp_fec_recoveries, 1);
    uint32_t rec_seq = (uint32_t)slot->fec_group_id * RUDP_FEC_K + (uint32_t)miss_idx + 1U;
    ms_record_rudp_trace(metrics, 4 /* FEC_REC */, RUDP_TYPE_FEC, rec_seq, slot->fec_group_id, (uint8_t)miss_idx, 0, 1, rec_len);
    send_ack(udp_fd, peer, peer_len, htonl(rec_seq), sess_net, 0, 1 /* FEC recovered */, metrics);
}

void rudp_server_handle_readable(int udp_fd, int loss_pct, server_metrics_t *metrics) {
    static unsigned int s_seed = 0x5A17C0DEu;
    for (;;) {
        rudp_packet_t pkt;
        memset(&pkt, 0, sizeof(pkt));
        struct sockaddr_storage peer;
        socklen_t peer_len = sizeof(peer);
        ssize_t n = recvfrom(udp_fd, &pkt, sizeof(pkt), MSG_DONTWAIT,
                             (struct sockaddr *)&peer, &peer_len);
        if (n < 0) break;

        size_t min_sz = offsetof(rudp_packet_t, payload);
        if ((size_t)n < min_sz || ntohl(pkt.magic) != RUDP_MAGIC) {
            if (metrics) atomic_fetch_add(&metrics->rudp_server_bad_pkts, 1);
            continue;
        }
        if (pkt.type != RUDP_TYPE_DATA && pkt.type != RUDP_TYPE_FEC) {
            if (metrics) atomic_fetch_add(&metrics->rudp_server_bad_pkts, 1);
            continue;
        }
        if ((pkt.type == RUDP_TYPE_DATA && pkt.fec_index >= RUDP_FEC_K) ||
            (pkt.type == RUDP_TYPE_FEC && pkt.fec_index != RUDP_FEC_K)) {
            if (metrics) atomic_fetch_add(&metrics->rudp_server_bad_pkts, 1);
            continue;
        }

        uint16_t plen = ntohs(pkt.payload_len);
        size_t expected_pay = (pkt.type == RUDP_TYPE_FEC) ? RUDP_MAX_PAYLOAD : (size_t)plen;
        if (expected_pay > RUDP_MAX_PAYLOAD || (size_t)n < min_sz + expected_pay) {
            if (metrics) atomic_fetch_add(&metrics->rudp_server_bad_pkts, 1);
            continue;
        }
        if (ntohl(pkt.checksum) != rudp_checksum(&pkt)) {
            if (metrics) atomic_fetch_add(&metrics->rudp_server_bad_pkts, 1);
            continue;
        }

        if (metrics) atomic_fetch_add(&metrics->rudp_server_rx, 1);

        if (loss_pct > 0 && (int)(rand_r(&s_seed) % 100U) < loss_pct) {
            if (metrics) atomic_fetch_add(&metrics->rudp_server_drops, 1);
            ms_record_rudp_trace(metrics, 3 /* DROP */, pkt.type, ntohl(pkt.seq_num), ntohs(pkt.fec_group_id),
                                 pkt.fec_index, pkt.tx_attempt, pkt.flags, plen);
            continue;
        }

        uint32_t sid = ntohl(pkt.session_id);
        uint16_t gid = ntohs(pkt.fec_group_id);
        uint32_t seq = ntohl(pkt.seq_num);
        ms_record_rudp_trace(metrics, 2 /* RX */, pkt.type, seq, gid, pkt.fec_index, pkt.tx_attempt, pkt.flags, plen);

        if (pkt.type == RUDP_TYPE_DATA) {
            track_ooo_sequence(sid, seq, metrics);
            fec_rx_slot_t *slot = find_or_alloc_fec_slot(sid, gid);
            bool already_got = (slot->got_mask & (1U << pkt.fec_index)) != 0;
            if (already_got && metrics) {
                atomic_fetch_add(&metrics->rudp_server_dup_acks, 1);
            }
            send_ack(udp_fd, (struct sockaddr *)&peer, peer_len,
                     pkt.seq_num, pkt.session_id, pkt.tx_attempt, 0, metrics);

            if (!already_got) {
                slot->lengths[pkt.fec_index] = plen;
                memset(slot->data[pkt.fec_index], 0, RUDP_MAX_PAYLOAD);
                if (plen > 0) memcpy(slot->data[pkt.fec_index], pkt.payload, plen);
                slot->got_mask |= (uint8_t)(1U << pkt.fec_index);
            }
            try_fec_recover(udp_fd, (struct sockaddr *)&peer, peer_len, slot, pkt.session_id, metrics);
        } else {
            fec_rx_slot_t *slot = find_or_alloc_fec_slot(sid, gid);
            if (!slot->has_fec) {
                slot->has_fec = true;
                slot->fec_len = plen;
                memcpy(slot->fec_data, pkt.payload, RUDP_MAX_PAYLOAD);
            }
            try_fec_recover(udp_fd, (struct sockaddr *)&peer, peer_len, slot, pkt.session_id, metrics);
        }
    }
}

typedef struct {
    bool acked;
    bool failed;
    bool fec_recovered;
    int attempts;
    int higher_acks_seen;
    uint16_t len;
    uint8_t payload[RUDP_MAX_PAYLOAD];
    uint64_t first_send_us;
    uint64_t last_send_us;
    double rto_us;
} tx_slot_t;

static void update_rtt(double sample_us, bool *has_rtt, double *srtt_us, double *rttvar_us,
                       double *rto_us, server_metrics_t *metrics) {
    if (sample_us < 100.0) sample_us = 100.0;
    if (!(*has_rtt)) {
        *srtt_us = sample_us;
        *rttvar_us = sample_us / 2.0;
        *has_rtt = true;
    } else {
        *rttvar_us = 0.75 * (*rttvar_us) + 0.25 * fabs((*srtt_us) - sample_us);
        *srtt_us = 0.875 * (*srtt_us) + 0.125 * sample_us;
    }
    double var_term = 4.0 * (*rttvar_us);
    if (var_term < 5000.0) var_term = 5000.0;
    *rto_us = (*srtt_us) + var_term;
    if (*rto_us < (double)RUDP_MIN_RTO_US) *rto_us = (double)RUDP_MIN_RTO_US;
    if (*rto_us > (double)RUDP_MAX_RTO_US) *rto_us = (double)RUDP_MAX_RTO_US;
    if (metrics) {
        atomic_store(&metrics->rudp_last_srtt_us, (uint64_t)(*srtt_us));
        atomic_store(&metrics->rudp_last_rto_us, (uint64_t)(*rto_us));
    }
}

static void send_data_slot(int fd, const struct sockaddr *dst, socklen_t dst_len, uint32_t session_id,
                           int idx, tx_slot_t *slot, int loss_pct, unsigned int *seed,
                           int *sim_drops, int *retrans, bool is_fast_rtx, server_metrics_t *metrics) {
    rudp_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.magic = htonl(RUDP_MAGIC);
    pkt.type = RUDP_TYPE_DATA;
    pkt.tx_attempt = (uint8_t)slot->attempts;
    pkt.fec_index = (uint8_t)(idx % RUDP_FEC_K);
    pkt.fec_group_id = htons((uint16_t)(idx / RUDP_FEC_K));
    pkt.seq_num = htonl((uint32_t)(idx + 1));
    pkt.session_id = htonl(session_id);
    pkt.payload_len = htons(slot->len);
    memcpy(pkt.payload, slot->payload, slot->len);
    pkt.checksum = htonl(rudp_checksum(&pkt));

    if (slot->attempts == 0) {
        if (metrics) atomic_fetch_add(&metrics->rudp_client_pkts_orig, 1);
    } else {
        (*retrans)++;
        if (metrics) atomic_fetch_add(&metrics->rudp_client_pkts_retrans, 1);
    }

    slot->last_send_us = ms_now_us();
    if (slot->attempts == 0) {
        slot->first_send_us = slot->last_send_us;
    }
    bool drop = (loss_pct > 0) && ((int)(rand_r(seed) % 100U) < loss_pct);
    ms_record_rudp_trace(metrics, (uint8_t)(drop ? 3 : (is_fast_rtx ? 5 : 1)), RUDP_TYPE_DATA,
                         (uint32_t)(idx + 1), (uint16_t)(idx / RUDP_FEC_K),
                         (uint8_t)(idx % RUDP_FEC_K), (uint8_t)slot->attempts, 0, slot->len);
    if (drop) {
        (*sim_drops)++;
        if (metrics) atomic_fetch_add(&metrics->rudp_server_drops, 1);
    } else {
        size_t wlen = offsetof(rudp_packet_t, payload) + slot->len;
        sendto(fd, &pkt, wlen, 0, dst, dst_len);
    }
}

static void send_fec_group(int fd, const struct sockaddr *dst, socklen_t dst_len, uint32_t session_id,
                           int group_start_idx, const tx_slot_t *slots, int loss_pct,
                           unsigned int *seed, int *sim_drops, int *fec_sent,
                           server_metrics_t *metrics) {
    rudp_packet_t fec;
    memset(&fec, 0, sizeof(fec));
    fec.magic = htonl(RUDP_MAGIC);
    fec.type = RUDP_TYPE_FEC;
    fec.fec_index = RUDP_FEC_K;
    fec.fec_group_id = htons((uint16_t)(group_start_idx / RUDP_FEC_K));
    fec.seq_num = htonl((uint32_t)(group_start_idx + RUDP_FEC_K));
    fec.session_id = htonl(session_id);

    uint16_t xor_len = 0;
    for (int k = 0; k < RUDP_FEC_K; k++) {
        xor_len ^= slots[group_start_idx + k].len;
        for (size_t b = 0; b < RUDP_MAX_PAYLOAD; b++) {
            fec.payload[b] ^= slots[group_start_idx + k].payload[b];
        }
    }
    fec.payload_len = htons(xor_len);
    fec.checksum = htonl(rudp_checksum(&fec));

    (*fec_sent)++;
    if (metrics) atomic_fetch_add(&metrics->rudp_fec_sent, 1);

    bool drop = (loss_pct > 0) && ((int)(rand_r(seed) % 100U) < loss_pct);
    ms_record_rudp_trace(metrics, (uint8_t)(drop ? 3 : 1), RUDP_TYPE_FEC,
                         (uint32_t)(group_start_idx + RUDP_FEC_K), (uint16_t)(group_start_idx / RUDP_FEC_K),
                         RUDP_FEC_K, 0, 0, xor_len);
    if (drop) {
        (*sim_drops)++;
        if (metrics) atomic_fetch_add(&metrics->rudp_server_drops, 1);
    } else {
        sendto(fd, &fec, sizeof(fec), 0, dst, dst_len);
    }
}

int rudp_run_burst(const char *host, uint16_t port, int count, int loss_pct, rudp_mode_t mode,
                   server_metrics_t *metrics, rudp_report_t *report) {
    if (count <= 0) count = 60;
    if (count > 500) count = 500;
    if (loss_pct < 0) loss_pct = 0;
    if (loss_pct > 90) loss_pct = 90;

    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%u", (unsigned)port);
    struct addrinfo hints, *dst_res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, port_s, &hints, &dst_res) != 0 || !dst_res) {
        return -1;
    }

    int fd = socket(dst_res->ai_family, SOCK_DGRAM, 0);
    if (fd < 0) {
        freeaddrinfo(dst_res);
        return -1;
    }
    struct sockaddr_storage dst_ss;
    socklen_t dst_len = dst_res->ai_addrlen;
    memcpy(&dst_ss, dst_res->ai_addr, dst_len);
    freeaddrinfo(dst_res);
    const struct sockaddr *dst_ptr = (const struct sockaddr *)&dst_ss;

    tx_slot_t *slots = calloc((size_t)count, sizeof(tx_slot_t));
    if (!slots) {
        close(fd);
        return -1;
    }

    uint64_t payload_bytes_total = 0;
    for (int i = 0; i < count; i++) {
        int mlen = snprintf((char *)slots[i].payload, RUDP_MAX_PAYLOAD,
                            "MiniServe-RUDP-Mode(%s)-Seq-%d", rudp_mode_str(mode), i + 1);
        slots[i].len = (uint16_t)mlen;
        slots[i].rto_us = (double)g_cfg_init_rto_us;
        payload_bytes_total += (uint64_t)mlen;
    }

    unsigned int seed = (unsigned int)(ms_now_us() ^ (uint64_t)getpid());
    uint32_t session_id = (uint32_t)rand_r(&seed) ^ 0xA55A0001U;

    bool has_rtt = false;
    double srtt_us = (double)g_cfg_init_rto_us * 0.8;
    double rttvar_us = (double)g_cfg_init_rto_us * 0.4;
    double rto_us = (double)g_cfg_init_rto_us;

    int delivered = 0, failed = 0, sim_drops = 0, retrans = 0, fast_retrans = 0, dup_acks = 0, fec_sent = 0, fec_rec = 0;
    int win = (mode == RUDP_MODE_STOPWAIT) ? 1 : g_cfg_window;
    int base = 0, next_send = 0;

    uint64_t burst_start_us = ms_now_us();

    while (delivered + failed < count) {
        while (next_send < count && (next_send - base) < win) {
            slots[next_send].rto_us = rto_us;
            send_data_slot(fd, dst_ptr, dst_len, session_id, next_send, &slots[next_send],
                           loss_pct, &seed, &sim_drops, &retrans, false, metrics);
            if (mode == RUDP_MODE_HYBRID_FEC && ((next_send + 1) % RUDP_FEC_K == 0)) {
                send_fec_group(fd, dst_ptr, dst_len, session_id, next_send - (RUDP_FEC_K - 1),
                               slots, loss_pct, &seed, &sim_drops, &fec_sent, metrics);
            }
            next_send++;
        }

        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 2);
        if (pr > 0) {
            for (;;) {
                rudp_packet_t ack;
                memset(&ack, 0, sizeof(ack));
                ssize_t rn = recvfrom(fd, &ack, sizeof(ack), MSG_DONTWAIT, NULL, NULL);
                if (rn < (ssize_t)offsetof(rudp_packet_t, payload)) break;
                if (ntohl(ack.magic) != RUDP_MAGIC || ack.type != RUDP_TYPE_ACK) continue;
                if (ntohs(ack.payload_len) != 0) continue;
                if (ntohl(ack.session_id) != session_id) continue;
                if (ntohl(ack.checksum) != rudp_checksum(&ack)) continue;

                uint32_t seq = ntohl(ack.seq_num);
                if (seq == 0 || seq > (uint32_t)count) continue;
                int idx = (int)(seq - 1);
                if (slots[idx].acked) {
                    dup_acks++;
                    if (metrics) atomic_fetch_add(&metrics->rudp_client_dup_acks, 1);
                } else if (!slots[idx].failed) {
                    slots[idx].acked = true;
                    delivered++;
                    if (metrics) atomic_fetch_add(&metrics->rudp_client_pkts_acked, 1);
                    if (ack.flags & 1) {
                        slots[idx].fec_recovered = true;
                        fec_rec++;
                    } else if (ack.tx_attempt == 0) {
                        update_rtt((double)(ms_now_us() - slots[idx].first_send_us),
                                   &has_rtt, &srtt_us, &rttvar_us, &rto_us, metrics);
                    }
                    /* RFC 5681 Fast Retransmit: 3 higher-seq ACKs while base is still unacked */
                    if (idx > base && base < count && !slots[base].acked && !slots[base].failed) {
                        slots[base].higher_acks_seen++;
                        if (slots[base].higher_acks_seen == 3 && slots[base].attempts < RUDP_MAX_RETRIES) {
                            slots[base].attempts++;
                            fast_retrans++;
                            if (metrics) atomic_fetch_add(&metrics->rudp_fast_retrans, 1);
                            send_data_slot(fd, dst_ptr, dst_len, session_id, base, &slots[base],
                                           loss_pct, &seed, &sim_drops, &retrans, true, metrics);
                        }
                    }
                }
            }
        }

        while (base < count && (slots[base].acked || slots[base].failed)) {
            base++;
        }

        uint64_t now_us = ms_now_us();
        for (int i = base; i < next_send; i++) {
            if (slots[i].acked || slots[i].failed) continue;
            if ((double)(now_us - slots[i].last_send_us) >= slots[i].rto_us) {
                if (slots[i].attempts >= RUDP_MAX_RETRIES) {
                    slots[i].failed = true;
                    failed++;
                    if (metrics) atomic_fetch_add(&metrics->rudp_client_pkts_failed, 1);
                } else {
                    slots[i].attempts++;
                    slots[i].rto_us = fmin(slots[i].rto_us * 2.0, (double)RUDP_MAX_RTO_US);
                    send_data_slot(fd, dst_ptr, dst_len, session_id, i, &slots[i],
                                   loss_pct, &seed, &sim_drops, &retrans, false, metrics);
                }
            }
        }
    }

    free(slots);
    close(fd);

    double elapsed_ms = (double)(ms_now_us() - burst_start_us) / 1000.0;
    if (elapsed_ms < 0.001) elapsed_ms = 0.001;
    double delivered_bytes = (count > 0) ? (double)payload_bytes_total * ((double)delivered / (double)count) : 0.0;

    if (report) {
        report->mode = mode;
        report->count = count;
        report->loss_pct = loss_pct;
        report->delivered = delivered;
        report->simulated_drops = sim_drops;
        report->retransmissions = retrans;
        report->fast_retransmits = fast_retrans;
        report->dup_acks = dup_acks;
        report->fec_packets_sent = fec_sent;
        report->fec_recoveries = fec_rec;
        report->failed = failed;
        report->srtt_ms = srtt_us / 1000.0;
        report->rto_ms = rto_us / 1000.0;
        report->elapsed_ms = elapsed_ms;
        report->throughput_kbps = (delivered_bytes * 8.0) / elapsed_ms;
        report->recovery_rate_pct = (count > 0) ? (100.0 * delivered / (double)count) : 100.0;
    }
    if (metrics) {
        char det[64];
        snprintf(det, sizeof(det), "deliv=%d/%d loss=%d%% retrans=%d fec=%d",
                 delivered, count, loss_pct, retrans, fec_rec);
        ms_record_event(metrics, MS_EVT_RUDP, (uint16_t)(failed == 0 ? 200 : 500),
                        (uint8_t)(fec_rec > 0 ? 1 : 0),
                        (uint32_t)(elapsed_ms * 1000.0), (uint32_t)delivered_bytes,
                        "RUDP", rudp_mode_str(mode), det);
    }
    return 0;
}

static void *rudp_async_worker(void *arg) {
    async_rudp_args_t *a = (async_rudp_args_t *)arg;
    rudp_report_t rep;
    rudp_run_burst("127.0.0.1", a->udp_port, a->count, a->loss_pct, a->mode, a->metrics, &rep);
    atomic_store(&a->metrics->rudp_test_running, 0);
    free(a);
    return NULL;
}

int rudp_start_async_test(uint16_t udp_port, int count, int loss_pct, rudp_mode_t mode,
                          server_metrics_t *metrics) {
    pthread_mutex_lock(&g_rudp_thread_mtx);
    if (atomic_load(&metrics->rudp_test_running) != 0) {
        pthread_mutex_unlock(&g_rudp_thread_mtx);
        return -1;
    }
    if (g_rudp_thread_joinable) {
        pthread_join(g_rudp_thread, NULL);
        g_rudp_thread_joinable = false;
    }

    async_rudp_args_t *args = malloc(sizeof(*args));
    if (!args) {
        pthread_mutex_unlock(&g_rudp_thread_mtx);
        return -2;
    }
    args->udp_port = udp_port;
    args->count = count;
    args->loss_pct = loss_pct;
    args->mode = mode;
    args->metrics = metrics;

    atomic_store(&metrics->rudp_test_running, 1);
    if (pthread_create(&g_rudp_thread, NULL, rudp_async_worker, args) != 0) {
        atomic_store(&metrics->rudp_test_running, 0);
        free(args);
        pthread_mutex_unlock(&g_rudp_thread_mtx);
        return -2;
    }
    g_rudp_thread_joinable = true;
    pthread_mutex_unlock(&g_rudp_thread_mtx);
    return 0;
}

void rudp_wait_async_test(void) {
    pthread_mutex_lock(&g_rudp_thread_mtx);
    if (g_rudp_thread_joinable) {
        pthread_join(g_rudp_thread, NULL);
        g_rudp_thread_joinable = false;
    }
    pthread_mutex_unlock(&g_rudp_thread_mtx);
}
