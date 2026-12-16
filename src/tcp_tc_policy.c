#include "tcp_tc.h"

#include <string.h>

uint32_t tcp_tc_ack_minor(int cake_diffserv)
{
    /*
     * CAKE maps the skb->priority minor through tin_order[] before
     * selecting the internal tin.  The highest-priority (voice /
     * network-control) tin is internal tin tin_cnt-1:
     *   diffserv3 -> tin 2, so minor 3 via bulk_order {1,0,2}
     *   diffserv4 -> tin 3, so minor 4 via bulk_order {1,0,2,3}
     *   diffserv8/precedence -> tin 7, so minor 8 via normal_order
     *   besteffort -> single tin 0, so minor 1
     */
    switch (cake_diffserv) {
    case 0: return 3;          /* diffserv3: internal tin 2 (voice) */
    case 1: return 4;          /* diffserv4: internal tin 3 (voice) */
    case 2: return 8;          /* diffserv8: internal tin 7 (voice) */
    case 3: return 1;          /* besteffort: single tin */
    case 4: return 8;          /* precedence: internal tin 7 */
    default: return 1;
    }
}

uint32_t tcp_tc_ack_priority(int cake_diffserv)
{
    /* CAKE root qdisc is created with handle 1: by tc_netlink.c. */
    return (0x00010000U | (tcp_tc_ack_minor(cake_diffserv) & 0xFFFFU));
}

int tcp_tc_blame_direction(const tcp_tc_stats_t *st,
                           uint32_t dl_qdelay_us, int have_dl,
                           uint32_t ul_qdelay_us, int have_ul,
                           int *blamed)
{
    if (blamed)
        *blamed = -1;
    if (!st || !st->ok || !have_dl || !have_ul || !blamed)
        return -1;
    /* Fail closed to echo OWD until TCP timestamp samples are fresh/plenty. */
    if (st->tcp_packets < 8 || st->rtt_samples < 2)
        return -1;

    const uint32_t threshold_us = 2000;
    const uint32_t margin_us = 1000;
    int dl_high = dl_qdelay_us >= threshold_us;
    int ul_high = ul_qdelay_us >= threshold_us;

    if (dl_high && (!ul_high || dl_qdelay_us > ul_qdelay_us + margin_us)) {
        *blamed = 0;
        return 0;
    }
    if (ul_high && (!dl_high || ul_qdelay_us > dl_qdelay_us + margin_us)) {
        *blamed = 1;
        return 0;
    }
    return -1;
}

const char *tcp_tc_blamed_name(int blamed)
{
    if (blamed == 0) return "dl";
    if (blamed == 1) return "ul";
    return "none";
}
