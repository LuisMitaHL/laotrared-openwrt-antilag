#define _GNU_SOURCE
#include "tcp_census.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <linux/tcp.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#ifndef NETLINK_SOCK_DIAG
#define NETLINK_SOCK_DIAG 4
#endif

#define TCP_STATE_ESTABLISHED 1

struct diag_req {
    struct nlmsghdr nlh;
    struct inet_diag_req_v2 req;
};

struct agg {
    uint32_t sockets;
    uint32_t *rtts;
    size_t nrtt;
    size_t cap;
    uint64_t rttvar_sum;
    uint64_t rttvar_n;
    uint64_t retrans;
    uint64_t unacked;
    uint64_t notsent;
    uint64_t rqueue;
    uint64_t wqueue;
};

static void add_rtt(struct agg *a, uint32_t rtt)
{
    if (a->nrtt == a->cap) {
        size_t ncap = a->cap ? a->cap * 2 : 64;
        uint32_t *p = realloc(a->rtts, ncap * sizeof(*p));
        if (!p)
            return;
        a->rtts = p;
        a->cap = ncap;
    }
    a->rtts[a->nrtt++] = rtt;
}

static int cmp_u32(const void *pa, const void *pb)
{
    uint32_t a = *(const uint32_t *)pa;
    uint32_t b = *(const uint32_t *)pb;
    return (a > b) - (a < b);
}

static uint32_t percentile(const uint32_t *v, size_t n, unsigned pct)
{
    if (!n)
        return 0;
    size_t idx = ((n - 1) * pct) / 100;
    return v[idx];
}

static int collect_family(int fd, uint8_t family, uint32_t seq,
                          struct agg *a, int *kernel_err)
{
    struct diag_req dreq;
    memset(&dreq, 0, sizeof(dreq));
    dreq.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(dreq.req));
    dreq.nlh.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    dreq.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    dreq.nlh.nlmsg_seq = seq;
    dreq.req.sdiag_family = family;
    dreq.req.sdiag_protocol = IPPROTO_TCP;
    dreq.req.idiag_ext = (uint8_t)(1u << (INET_DIAG_INFO - 1));
    dreq.req.idiag_states = (1u << TCP_STATE_ESTABLISHED);

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;

    ssize_t sent;
    do {
        sent = sendto(fd, &dreq, dreq.nlh.nlmsg_len, 0,
                      (struct sockaddr *)&dst, sizeof(dst));
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) {
        *kernel_err = errno;
        return -1;
    }

    char buf[32768];
    int done = 0;
    while (!done) {
        ssize_t n;
        do {
            n = recv(fd, buf, sizeof(buf), 0);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            *kernel_err = errno;
            return -1;
        }
        if (n == 0) {
            *kernel_err = EPIPE;
            return -1;
        }

        int rem = (int)n;
        for (struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
             NLMSG_OK(nlh, rem);
             nlh = NLMSG_NEXT(nlh, rem)) {
            if (nlh->nlmsg_seq != seq)
                continue;

            if (nlh->nlmsg_type == NLMSG_DONE) {
                done = 1;
                break;
            }
            if (nlh->nlmsg_type == NLMSG_ERROR) {
                if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
                    *kernel_err = EPROTO;
                    return -1;
                }
                const struct nlmsgerr *ne = NLMSG_DATA(nlh);
                if (ne->error != 0) {
                    *kernel_err = -ne->error;
                    return -1;
                }
                done = 1;
                break;
            }
            if (nlh->nlmsg_type != SOCK_DIAG_BY_FAMILY)
                continue;
            if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct inet_diag_msg)))
                continue;

            const struct inet_diag_msg *diag = NLMSG_DATA(nlh);
            if (diag->idiag_state != TCP_STATE_ESTABLISHED)
                continue;

            a->sockets++;
            a->rqueue += diag->idiag_rqueue;
            a->wqueue += diag->idiag_wqueue;

            int alen = (int)nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*diag));
            if (alen <= 0)
                continue;
            const struct rtattr *attr =
                (const struct rtattr *)((const char *)diag +
                                        NLMSG_ALIGN(sizeof(*diag)));
            for (; RTA_OK(attr, alen); attr = RTA_NEXT(attr, alen)) {
                if (attr->rta_type != INET_DIAG_INFO)
                    continue;
                size_t plen = RTA_PAYLOAD(attr);
                struct tcp_info ti;
                memset(&ti, 0, sizeof(ti));
                if (plen > sizeof(ti))
                    plen = sizeof(ti);
                if (plen < offsetof(struct tcp_info, tcpi_rtt) +
                           sizeof(ti.tcpi_rtt))
                    continue;
                memcpy(&ti, RTA_DATA(attr), plen);
                if (ti.tcpi_rtt > 0)
                    add_rtt(a, ti.tcpi_rtt);
                a->rttvar_sum += ti.tcpi_rttvar;
                a->rttvar_n++;
                a->retrans += ti.tcpi_total_retrans;
                a->unacked += ti.tcpi_unacked;
                a->notsent += ti.tcpi_notsent_bytes;
            }
        }
    }
    return 0;
}

int tcp_census_collect(tcp_census_t *out)
{
    if (!out)
        return -1;
    memset(out, 0, sizeof(*out));

    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (fd < 0)
        return -1;

    struct sockaddr_nl local;
    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
        close(fd);
        return -1;
    }

    struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct agg a;
    memset(&a, 0, sizeof(a));
    int any_ok = 0;
    uint32_t seq = (uint32_t)getpid();
    int err = 0;

    if (collect_family(fd, AF_INET, ++seq, &a, &err) == 0)
        any_ok = 1;
    if (collect_family(fd, AF_INET6, ++seq, &a, &err) == 0)
        any_ok = 1;

    close(fd);

    if (!any_ok) {
        free(a.rtts);
        return -1;
    }

    out->available = 1;
    out->sockets = a.sockets;
    if (a.nrtt > 0) {
        qsort(a.rtts, a.nrtt, sizeof(a.rtts[0]), cmp_u32);
        out->rtt_p50_us = percentile(a.rtts, a.nrtt, 50);
        out->rtt_p90_us = percentile(a.rtts, a.nrtt, 90);
    }
    if (a.rttvar_n > 0)
        out->rttvar_avg_us = (uint32_t)(a.rttvar_sum / a.rttvar_n);
    out->retrans = a.retrans;
    out->unacked = a.unacked;
    out->notsent_bytes = a.notsent;
    out->rqueue_bytes = a.rqueue;
    out->wqueue_bytes = a.wqueue;

    free(a.rtts);
    return 0;
}
