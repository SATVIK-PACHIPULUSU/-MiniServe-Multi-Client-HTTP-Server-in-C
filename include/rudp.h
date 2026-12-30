#ifndef MINISERVE_RUDP_H
#define MINISERVE_RUDP_H

#include "miniserve.h"

#define RUDP_MAGIC 0x4D535255U /* "MSRU" */
#define RUDP_TYPE_DATA 1
#define RUDP_TYPE_ACK  2
#define RUDP_TYPE_FEC  3
#define RUDP_MAX_PAYLOAD 512
#define RUDP_MAX_RETRIES 12
#define RUDP_FEC_K 4
#define RUDP_WINDOW_SIZE 8

/* Responsive local/LAN RTO bounds (RFC 6298 structure) */
#define RUDP_INIT_RTO_US 25000ULL
#define RUDP_MIN_RTO_US  10000ULL
#define RUDP_MAX_RTO_US  1000000ULL

typedef enum {
    RUDP_MODE_STOPWAIT = 0,
    RUDP_MODE_SR_ARQ = 1,
    RUDP_MODE_HYBRID_FEC = 2
} rudp_mode_t;

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint8_t  type;
    uint8_t  tx_attempt;   /* 0 = original, >0 = retransmission (RFC 9002 anti-ambiguity) */
    uint8_t  fec_index;    /* 0..(K-1) for data in FEC group, K for parity packet */
    uint8_t  flags;        /* bit 0: fec_recovered in ACK */
    uint16_t payload_len;  /* for DATA: byte len; for FEC: XOR of data lengths */
    uint16_t fec_group_id;
    uint32_t seq_num;
    uint32_t session_id;
    uint32_t checksum;
    uint8_t  payload[RUDP_MAX_PAYLOAD];
} rudp_packet_t;

typedef struct {
    rudp_mode_t mode;
    int count;
    int loss_pct;
    int delivered;
    int simulated_drops;
    int retransmissions;
    int fast_retransmits;
    int dup_acks;
    int fec_packets_sent;
    int fec_recoveries;
    int failed;
    double srtt_ms;
    double rto_ms;
    double elapsed_ms;
    double throughput_kbps;
    double recovery_rate_pct;
} rudp_report_t;

const char *rudp_mode_str(rudp_mode_t m);
rudp_mode_t rudp_parse_mode(const char *s);
uint32_t rudp_checksum(const rudp_packet_t *pkt);
void rudp_set_config(int window_size, int init_rto_ms);

/* RFC 1982 serial number comparison resilient to 32-bit sequence wraparound */
static inline bool rudp_seq_lt(uint32_t a, uint32_t b) {
    return (int32_t)(a - b) < 0;
}

/* Server-side epoll/poll handler: processes DATA + FEC packets, reconstructs 1-loss groups in 0 RTT. */
void rudp_server_handle_readable(int udp_fd, int loss_pct, server_metrics_t *metrics);

/* Runs a real UDP RUDP burst against host:port in stopwait, sr-arq, or hybrid-fec mode. */
int rudp_run_burst(const char *host, uint16_t port, int count, int loss_pct, rudp_mode_t mode,
                   server_metrics_t *metrics, rudp_report_t *report);

/* Starts an asynchronous loopback RUDP test against 127.0.0.1:udp_port (non-blocking for HTTP). */
int rudp_start_async_test(uint16_t udp_port, int count, int loss_pct, rudp_mode_t mode,
                          server_metrics_t *metrics);
void rudp_wait_async_test(void);

#endif /* MINISERVE_RUDP_H */
