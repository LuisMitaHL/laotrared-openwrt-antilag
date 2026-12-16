#ifndef TCP_TC_H
#define TCP_TC_H

#include <stddef.h>
#include <stdint.h>

/* Snapshot of the aggregate BPF counters plus userspace policy result. */
typedef struct {
    int      ok;                /* loader attached and maps readable */
    char     reason[160];       /* failure/fallback explanation */
    int      shadow;
    int      delay_attribution;
    int      ul_congest_ack_share;
    uint32_t ack_priority;

    uint64_t packets;
    uint64_t bytes;
    uint64_t tcp_packets;
    uint64_t pure_ack_packets;
    uint64_t pure_ack_bytes;
    uint64_t rtt_samples;
    uint64_t rtt_sum_us;
    uint64_t rtt_min_us;
    uint64_t rtt_max_us;
    uint32_t rtt_last_us;
} tcp_tc_stats_t;

typedef struct tcp_tc tcp_tc_t;

/* Pure policy helpers (no libbpf dependency, unit-testable). */
uint32_t tcp_tc_ack_minor(int cake_diffserv);
uint32_t tcp_tc_ack_priority(int cake_diffserv);
int tcp_tc_blame_direction(const tcp_tc_stats_t *st,
                           uint32_t dl_qdelay_us, int have_dl,
                           uint32_t ul_qdelay_us, int have_ul,
                           int *blamed);
const char *tcp_tc_blamed_name(int blamed);

/*
 * Open/load/attach the TC BPF object to WAN clsact ingress+egress.
 * Returns NULL with err filled on any failure; the daemon must continue
 * shaping with echo OWD in that case (BPF is opt-in and fail-open).
 */
tcp_tc_t *tcp_tc_start(const char *ifname, const char *bpf_obj_path,
                       int shadow, int delay_attribution,
                       uint32_t ack_priority, int ack_enabled,
                       char *err, size_t errlen);
void tcp_tc_stop(tcp_tc_t *ctx);
int  tcp_tc_poll(tcp_tc_t *ctx, tcp_tc_stats_t *out);

#endif /* TCP_TC_H */
