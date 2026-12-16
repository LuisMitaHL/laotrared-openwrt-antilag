#ifndef ANTILAG_TCP_CENSUS_H
#define ANTILAG_TCP_CENSUS_H

#include <stdint.h>

/*
 * Aggregate, read-only TCP socket census from NETLINK_SOCK_DIAG.
 * No addresses, ports, or per-flow data are retained.
 */
typedef struct {
    int      available;          /* 1 when sock_diag succeeded */
    uint32_t sockets;            /* established TCP sockets seen */
    uint32_t rtt_p50_us;
    uint32_t rtt_p90_us;
    uint32_t rttvar_avg_us;
    uint64_t retrans;            /* sum of tcpi_total_retrans */
    uint64_t unacked;            /* sum of tcpi_unacked packets */
    uint64_t notsent_bytes;      /* sum of tcpi_notsent_bytes */
    uint64_t rqueue_bytes;       /* sum of idiag_rqueue */
    uint64_t wqueue_bytes;       /* sum of idiag_wqueue */
} tcp_census_t;

/* Returns 0 on success (even with zero sockets), -1 if unavailable. */
int tcp_census_collect(tcp_census_t *out);

#endif
