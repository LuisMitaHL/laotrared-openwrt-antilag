/*
 * tc_netlink.c  –  Standalone CAKE qdisc management via raw NETLINK_ROUTE
 *
 * Replaces the SQM scripts dependency with in-process netlink calls:
 *
 *   IFB management   –  RTM_NEWLINK / RTM_DELLINK
 *   Qdisc management –  RTM_NEWQDISC / RTM_DELQDISC
 *   Filter/action    –  RTM_NEWTFILTER (u32 match-all + tc_mirred redirect)
 *
 * All messages use the same persistent NETLINK_ROUTE socket opened at
 * startup.  No fork, no exec, no shell, no dependency on tc or ip binaries.
 *
 * References:
 *   iproute2 tc/q_cake.c, tc/f_u32.c, tc/m_mirred.c, ip/link.c
 *   linux/net/sched/sch_cake.c
 *   linux/net/sched/cls_u32.c
 *   linux/net/sched/act_mirred.c
 */

#define _GNU_SOURCE
#include "tc_netlink.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <syslog.h>
#include <limits.h>

#include <net/if.h>                   /* if_nametoindex, IFF_UP          */
#include <sys/socket.h>
#include <sys/time.h>
#include <arpa/inet.h>                /* htons                            */

#include <linux/netlink.h>            /* NETLINK_ROUTE, nlmsghdr          */
#include <linux/rtnetlink.h>          /* RTM_*, tcmsg, ifinfomsg, TCA_*   */
#include <linux/if_link.h>            /* IFLA_IFNAME, IFLA_LINKINFO, …    */
#include <linux/pkt_sched.h>          /* TC_H_ROOT, TC_H_INGRESS, TCA_*   */
#include <linux/tc_act/tc_mirred.h>   /* TCA_MIRRED_PARMS, TCA_EGRESS_REDIR */
#include <linux/if_ether.h>           /* ETH_P_ALL                        */

/* ── Link attribute guards (older kernel header snapshots) ───────────── */
#ifndef IFLA_OPERSTATE
#define IFLA_OPERSTATE 16
#endif
#ifndef IFLA_CARRIER
#define IFLA_CARRIER 33
#endif
#ifndef IF_OPER_UP
#define IF_OPER_UP 6
#endif

/* ── CAKE attribute guards ───────────────────────────────────────────── */

#ifndef NETLINK_EXT_ACK
#define NETLINK_EXT_ACK 11
#endif
#ifndef NETLINK_CAP_ACK
#define NETLINK_CAP_ACK 10
#endif
#ifndef NLM_F_CAPPED
#define NLM_F_CAPPED 0x100
#endif
#ifndef NLM_F_ACK_TLVS
#define NLM_F_ACK_TLVS 0x200
#endif
#ifndef NLMSGERR_ATTR_MSG
#define NLMSGERR_ATTR_MSG 1
#endif

#ifndef TCA_CAKE_BASE_RATE64
#define TCA_CAKE_BASE_RATE64    2
#endif
#ifndef TCA_CAKE_DIFFSERV_MODE
#define TCA_CAKE_DIFFSERV_MODE  3
#define TCA_CAKE_ATM            4
#define TCA_CAKE_FLOW_MODE      5
#define TCA_CAKE_OVERHEAD       6
#define TCA_CAKE_RTT            7
#define TCA_CAKE_TARGET         8
#define TCA_CAKE_AUTORATE_ING   9
#define TCA_CAKE_MEMORY         10
#define TCA_CAKE_NAT            11
#define TCA_CAKE_WASH           13
#define TCA_CAKE_MPU            14
#define TCA_CAKE_INGRESS        15
#define TCA_CAKE_ACK_FILTER     16
#define TCA_CAKE_SPLIT_GSO      17
#endif

/* TC_H_INGRESS might not be in older linux/pkt_sched.h snapshots */
#ifndef TC_H_INGRESS
#define TC_H_INGRESS  0xFFFFFFF1U
#endif
#ifndef TC_H_CLSACT
#define TC_H_CLSACT   0xFFFFFFF1U
#endif
#ifndef TC_H_MIN_INGRESS
#define TC_H_MIN_INGRESS 0xFFF2U
#endif
#ifndef TC_H_MIN_EGRESS
#define TC_H_MIN_EGRESS 0xFFF3U
#endif

/* TC_ACT_* may not be present in pkt_cls.h on very old headers */
#ifndef TC_ACT_STOLEN
#define TC_ACT_STOLEN  4
#endif

/* TCA_EGRESS_REDIR: mirred action – redirect to egress of another interface */
#ifndef TCA_EGRESS_REDIR
#define TCA_EGRESS_REDIR  1
#endif

/* TCA_STATS_BASIC: basic qdisc byte/packet counters inside TCA_STATS2 */
#ifndef TCA_STATS_BASIC
#define TCA_STATS_BASIC  1
#endif

/*
 * TCA_MATCHALL_ACT – the only matchall option we use.
 * matchall is purpose-built for "match every packet"; unlike u32 it has no
 * hash-table lookup and does not inspect packet data at all.
 * Value 2 is stable since kernel 4.12 (linux/pkt_cls.h).
 */
#ifndef TCA_MATCHALL_ACT
#define TCA_MATCHALL_ACT  2
#endif

/* ── Internal state ──────────────────────────────────────────────────── */

/*
 * Cache the qdisc opts per interface so that the emergency
 * fallback "add" path in tc_cake_set_bandwidth() can recreate the qdisc
 * with all CAKE options preserved (diffserv, flow mode, NAT, wash, etc.)
 * rather than a bare bandwidth-only qdisc.
 *
 * We store up to NL_CACHED_IFACES (ifindex, opts) pairs.  In practice
 * the daemon uses at most 2 (DL IFB + UL WAN).
 */
#define NL_CACHED_IFACES 4

struct tc_nl_ctx {
    int      fd;
    uint32_t seq;
    char     err[160];

    /* Per-interface opts cache (populated by tc_dl_setup / tc_ul_setup) */
    unsigned int      cached_ifindex[NL_CACHED_IFACES];
    cake_qdisc_opts_t cached_opts[NL_CACHED_IFACES];
    unsigned char     cached_mq[NL_CACHED_IFACES];
    int               cached_count;
};

/* ── Buffer sizes ────────────────────────────────────────────────────── */

/*
 * 1024 bytes is generous for all message types we send.
 * Largest is the u32 mirred filter (~400 bytes incl. all nesting).
 */
#define NL_BUF_SIZE   1024
#define NL_RECV_SIZE   4096

/* ── Low-level nlattr helpers ────────────────────────────────────────── */

/*
 * nla_stripped_type – attribute type without the NLA_F_NESTED flag.
 * The kernel sets 0x8000 on every nested attribute it sends
 * (TCA_STATS2, TCA_STATS_APP, TCA_CAKE_STATS_TIN_STATS, per-tin
 * nests), so raw comparisons against TCA_* constants never match
 * on the parse path. iproute2 masks the same way.
 */
static inline uint16_t nla_stripped_type(const struct nlattr *a)
{
    return (uint16_t)(a->nla_type & NLA_TYPE_MASK);
}

static void nl_put_attr(char *buf, int *pos,
                        uint16_t type, const void *data, uint16_t dlen)
{
    if (*pos < 0)
        return;
    size_t total = NLA_ALIGN((size_t)NLA_HDRLEN + dlen);
    if ((size_t)*pos + total > NL_BUF_SIZE) {
        *pos = -1;
        return;
    }
    struct nlattr *nla = (struct nlattr *)(buf + *pos);
    nla->nla_type = type;
    nla->nla_len  = (uint16_t)(NLA_HDRLEN + dlen);
    if (dlen && data)
        memcpy((char *)nla + NLA_HDRLEN, data, dlen);
    size_t pad = total - nla->nla_len;
    if (pad > 0)
        memset((char *)nla + nla->nla_len, 0, pad);
    *pos += (int)total;
}

static void nl_put_u32(char *buf, int *pos, uint16_t type, uint32_t val)
{
    nl_put_attr(buf, pos, type, &val, sizeof(val));
}

static void nl_put_s32(char *buf, int *pos, uint16_t type, int32_t val)
{
    nl_put_attr(buf, pos, type, &val, sizeof(val));
}

static void nl_put_u64(char *buf, int *pos, uint16_t type, uint64_t val)
{
    nl_put_attr(buf, pos, type, &val, sizeof(val));
}

static void nl_put_str(char *buf, int *pos, uint16_t type, const char *s)
{
    nl_put_attr(buf, pos, type, s, (uint16_t)(strlen(s) + 1));
}

static int nl_nest_start(char *buf, int *pos, uint16_t type)
{
    if (*pos < 0 || *pos + NLA_HDRLEN > NL_BUF_SIZE) {
        *pos = -1;
        return -1;
    }
    int off = *pos;
    struct nlattr *nla = (struct nlattr *)(buf + off);
    nla->nla_type = type | NLA_F_NESTED;
    nla->nla_len  = NLA_HDRLEN;
    *pos += NLA_HDRLEN;
    return off;
}

static void nl_nest_end(char *buf, int *pos, int nest_off)
{
    if (*pos < 0 || nest_off < 0 || nest_off > *pos)
        return;
    struct nlattr *nla = (struct nlattr *)(buf + nest_off);
    nla->nla_len = (uint16_t)(*pos - nest_off);
}

/* ── Error reporting / core transact helper ──────────────────────────── */

static void tc__set_err(tc_nl_ctx_t *ctx, int err, const char *ext)
{
    if (!ctx)
        return;
    if (ext && ext[0])
        snprintf(ctx->err, sizeof(ctx->err), "%s (%s)", ext, strerror(err));
    else
        snprintf(ctx->err, sizeof(ctx->err), "%s", strerror(err));
}

const char *tc_nl_last_error(tc_nl_ctx_t *ctx)
{
    return (ctx && ctx->err[0]) ? ctx->err : "";
}

static void tc__parse_extack(tc_nl_ctx_t *ctx, const struct nlmsghdr *n, int err)
{
    const char *ext = NULL;
    if ((n->nlmsg_flags & NLM_F_ACK_TLVS) &&
        n->nlmsg_len >= NLMSG_HDRLEN + sizeof(struct nlmsgerr)) {
        const struct nlmsgerr *e = (const struct nlmsgerr *)NLMSG_DATA(n);
        size_t off = sizeof(*e);
        if (!(n->nlmsg_flags & NLM_F_CAPPED)) {
            if (e->msg.nlmsg_len >= NLMSG_HDRLEN)
                off += e->msg.nlmsg_len - NLMSG_HDRLEN;
        }
        const char *p = (const char *)e + off;
        const char *end = (const char *)n + n->nlmsg_len;
        while (p + NLA_HDRLEN <= end) {
            const struct nlattr *a = (const struct nlattr *)p;
            if (a->nla_len < NLA_HDRLEN || p + a->nla_len > end)
                break;
            if ((a->nla_type & NLA_TYPE_MASK) == NLMSGERR_ATTR_MSG)
                ext = p + NLA_HDRLEN;
            p += NLA_ALIGN(a->nla_len);
        }
    }
    tc__set_err(ctx, err, ext);
}

/*
 * nl_transact – patch message length + seq, send, receive ACK.
 *
 * Returns  0       success
 *         -errno   kernel error (errno also set)
 *         -1       local send/recv error (errno set)
 */
static int nl_transact(tc_nl_ctx_t *ctx, char *buf, int msg_len)
{
    if (msg_len < NLMSG_HDRLEN || msg_len > NL_BUF_SIZE) {
        errno = EMSGSIZE;
        tc__set_err(ctx, EMSGSIZE, "netlink message overflow");
        return -EMSGSIZE;
    }
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_len = (uint32_t)msg_len;
    nlh->nlmsg_seq = ctx->seq++;
    nlh->nlmsg_pid = 0;
    /*
     * Do NOT set NLM_F_ACK_TLVS on requests. It shares bit 0x200 with
     * NLM_F_EXCL (NEW requests) and NLM_F_BULK (DELETE requests):
     * setting it made RTM_NEWLINK on an existing link fail with EEXIST
     * and made RTM_DELQDISC/RTM_DELLINK fail with "Bulk delete is not
     * supported". Extended ACK TVLs are requested by NETLINK_EXT_ACK
     * (already enabled on the socket) and parsed from reply flags.
     */

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;

    if (sendto(ctx->fd, buf, (size_t)msg_len, 0,
               (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        int e = errno;
        tc__set_err(ctx, e, "netlink send failed");
        return -e;
    }

    uint32_t sent_seq = nlh->nlmsg_seq;
    char rbuf[NL_RECV_SIZE];
    for (;;) {
        ssize_t n = recv(ctx->fd, rbuf, sizeof(rbuf), 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            int e = errno;
            tc__set_err(ctx, e, "netlink receive failed");
            return -e;
        }
        if (n < (ssize_t)NLMSG_HDRLEN) {
            errno = EBADMSG;
            tc__set_err(ctx, EBADMSG, "short netlink reply");
            return -EBADMSG;
        }

        int rem = (int)n;
        for (struct nlmsghdr *ack = (struct nlmsghdr *)rbuf;
             NLMSG_OK(ack, rem); ack = NLMSG_NEXT(ack, rem)) {
            if (ack->nlmsg_seq != sent_seq)
                continue;
            if (ack->nlmsg_type == NLMSG_DONE)
                return 0;
            if (ack->nlmsg_type != NLMSG_ERROR)
                continue;
            if (ack->nlmsg_len < NLMSG_HDRLEN + sizeof(struct nlmsgerr)) {
                errno = EBADMSG;
                return -EBADMSG;
            }
            struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(ack);
            if (err->error != 0) {
                int e = -err->error;
                errno = e;
                tc__parse_extack(ctx, ack, e);
                return err->error;
            }
            ctx->err[0] = '\0';
            return 0;
        }
    }
}

/* ── Socket lifecycle ────────────────────────────────────────────────── */

/* Store opts for an interface, replacing any existing entry for that ifindex */
static void tc__cache_opts(tc_nl_ctx_t *ctx, unsigned int ifindex,
                            const cake_qdisc_opts_t *opts, int used_mq)
{
    if (!opts) return;

    /* Update existing entry if present */
    for (int i = 0; i < ctx->cached_count; i++) {
        if (ctx->cached_ifindex[i] == ifindex) {
            ctx->cached_opts[i] = *opts;
            ctx->cached_mq[i]   = (unsigned char)(used_mq ? 1 : 0);
            return;
        }
    }

    /* Add new entry if there is room */
    if (ctx->cached_count < NL_CACHED_IFACES) {
        int i = ctx->cached_count++;
        ctx->cached_ifindex[i] = ifindex;
        ctx->cached_opts[i]    = *opts;
        ctx->cached_mq[i]      = (unsigned char)(used_mq ? 1 : 0);
    }
}

static int tc__lookup_mq(const tc_nl_ctx_t *ctx, unsigned int ifindex)
{
    for (int i = 0; i < ctx->cached_count; i++) {
        if (ctx->cached_ifindex[i] == ifindex)
            return ctx->cached_mq[i] ? 1 : 0;
    }
    return 0;
}

/* Look up cached opts for an ifindex; returns NULL if not found */
static const cake_qdisc_opts_t *tc__lookup_opts(const tc_nl_ctx_t *ctx,
                                                  unsigned int ifindex)
{
    for (int i = 0; i < ctx->cached_count; i++) {
        if (ctx->cached_ifindex[i] == ifindex)
            return &ctx->cached_opts[i];
    }
    return NULL;
}

tc_nl_ctx_t *tc_nl_open(void)
{
    tc_nl_ctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx)
        return NULL;

    ctx->fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (ctx->fd < 0) {
        syslog(LOG_ERR, "tc_netlink: socket(): %m");
        free(ctx);
        return NULL;
    }

    int one = 1;
    setsockopt(ctx->fd, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof(one));
    setsockopt(ctx->fd, SOL_NETLINK, NETLINK_CAP_ACK, &one, sizeof(one));
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(ctx->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;

    if (bind(ctx->fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        syslog(LOG_ERR, "tc_netlink: bind(): %m");
        close(ctx->fd);
        free(ctx);
        return NULL;
    }

    ctx->seq = 1;
    return ctx;
}

void tc_nl_close(tc_nl_ctx_t *ctx)
{
    if (!ctx)
        return;
    close(ctx->fd);
    free(ctx);
}

/* ════════════════════════════════════════════════════════════════════════
 * Link management helpers (IFB create / set-up / delete)
 * ════════════════════════════════════════════════════════════════════════ */

/*
 * tc__link_create_ifb  –  RTM_NEWLINK + NLM_F_CREATE|NLM_F_EXCL
 *
 * Equivalent to:  ip link add <name> type ifb
 * Returns 0 on success, -EEXIST if already present, other -errno on error.
 */
static int tc__link_create_ifb(tc_nl_ctx_t *ctx, const char *name)
{
    char buf[NL_BUF_SIZE];
    memset(buf, 0, sizeof(buf));

    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type  = RTM_NEWLINK;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;

    int pos = NLMSG_HDRLEN;

    struct ifinfomsg *ifi = (struct ifinfomsg *)(buf + pos);
    ifi->ifi_family = AF_UNSPEC;
    pos += (int)NLMSG_ALIGN(sizeof(*ifi));

    nl_put_str(buf, &pos, IFLA_IFNAME, name);

    /* IFLA_LINKINFO { IFLA_INFO_KIND = "ifb" } */
    int li = nl_nest_start(buf, &pos, IFLA_LINKINFO);
    nl_put_str(buf, &pos, IFLA_INFO_KIND, "ifb");
    nl_nest_end(buf, &pos, li);

    return nl_transact(ctx, buf, pos);
}

/*
 * tc__link_set_up  –  bring an interface UP via RTM_NEWLINK.
 *
 * Equivalent to:  ip link set <name> up
 */
static int tc__link_set_up(tc_nl_ctx_t *ctx, const char *name)
{
    unsigned int ifindex = if_nametoindex(name);
    if (!ifindex) {
        errno = ENODEV;
        return -1;
    }

    char buf[NL_BUF_SIZE];
    memset(buf, 0, sizeof(buf));

    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type  = RTM_NEWLINK;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;

    int pos = NLMSG_HDRLEN;

    struct ifinfomsg *ifi = (struct ifinfomsg *)(buf + pos);
    ifi->ifi_family  = AF_UNSPEC;
    ifi->ifi_index   = (int)ifindex;
    ifi->ifi_flags   = IFF_UP;
    ifi->ifi_change  = IFF_UP;
    pos += (int)NLMSG_ALIGN(sizeof(*ifi));

    return nl_transact(ctx, buf, pos);
}

/*
 * tc__link_delete  –  RTM_DELLINK.
 *
 * Equivalent to:  ip link del <name>
 * Silently returns 0 if the interface does not exist.
 */
static int tc__link_delete(tc_nl_ctx_t *ctx, const char *name)
{
    unsigned int ifindex = if_nametoindex(name);
    if (!ifindex)
        return 0;   /* already gone */

    char buf[NL_BUF_SIZE];
    memset(buf, 0, sizeof(buf));

    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type  = RTM_DELLINK;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;

    int pos = NLMSG_HDRLEN;

    struct ifinfomsg *ifi = (struct ifinfomsg *)(buf + pos);
    ifi->ifi_family = AF_UNSPEC;
    ifi->ifi_index  = (int)ifindex;
    pos += (int)NLMSG_ALIGN(sizeof(*ifi));

    int ret = nl_transact(ctx, buf, pos);
    return (ret == -ENODEV || ret == -ENOENT) ? 0 : ret;
}

/* ════════════════════════════════════════════════════════════════════════
 * CAKE qdisc helpers
 * ════════════════════════════════════════════════════════════════════════ */

/*
 * Build the TCA_OPTIONS nested attribute block for CAKE with all opts.
 * Called by both the "add" and "change" paths.
 */
static void tc__cake_fill_opts(char *buf, int *pos,
                               uint64_t rate_Bps,
                               const cake_qdisc_opts_t *opts)
{
    int o = nl_nest_start(buf, pos, TCA_OPTIONS);

    nl_put_u64(buf, pos, TCA_CAKE_BASE_RATE64, rate_Bps);

    if (opts) {
        nl_put_u32(buf, pos, TCA_CAKE_DIFFSERV_MODE, opts->diffserv);
        nl_put_u32(buf, pos, TCA_CAKE_ATM,           opts->atm);
        nl_put_u32(buf, pos, TCA_CAKE_FLOW_MODE,     opts->flow_mode);

        /* overhead: omit if INT32_MIN (let CAKE keep its default of 0) */
        if (opts->overhead != INT32_MIN)
            nl_put_s32(buf, pos, TCA_CAKE_OVERHEAD, opts->overhead);

        if (opts->mpu)
            nl_put_u32(buf, pos, TCA_CAKE_MPU, opts->mpu);

        nl_put_u32(buf, pos, TCA_CAKE_NAT,        opts->nat);
        nl_put_u32(buf, pos, TCA_CAKE_WASH,        opts->wash);
        nl_put_u32(buf, pos, TCA_CAKE_INGRESS,     opts->ingress);
        nl_put_u32(buf, pos, TCA_CAKE_ACK_FILTER,  opts->ack_filter);
        nl_put_u32(buf, pos, TCA_CAKE_SPLIT_GSO,   opts->split_gso);

        if (opts->rtt_us)
            nl_put_u32(buf, pos, TCA_CAKE_RTT, opts->rtt_us);

        if (opts->memlimit_bytes)
            nl_put_u32(buf, pos, TCA_CAKE_MEMORY, opts->memlimit_bytes);
    }

    nl_nest_end(buf, pos, o);
}

/*
 * tc__cake_qdisc_op  –  send one RTM_NEWQDISC for CAKE.
 *
 *   nl_flags = 0                            → qdisc change (modify in-place)
 *   nl_flags = NLM_F_CREATE | NLM_F_EXCL   → qdisc add   (new qdisc)
 *   nl_flags = NLM_F_CREATE                 → qdisc replace
 */
static int tc__cake_qdisc_op(tc_nl_ctx_t *ctx,
                              unsigned int ifindex, uint32_t parent,
                              uint64_t rate_Bps,
                              const cake_qdisc_opts_t *opts,
                              const char *kind,
                              uint16_t nl_flags)
{
    char buf[NL_BUF_SIZE];
    memset(buf, 0, sizeof(buf));

    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type  = RTM_NEWQDISC;
    nlh->nlmsg_flags = (uint16_t)(NLM_F_REQUEST | NLM_F_ACK | nl_flags);

    int pos = NLMSG_HDRLEN;

    struct tcmsg *tc = (struct tcmsg *)(buf + pos);
    tc->tcm_family  = AF_UNSPEC;
    tc->tcm_ifindex = (int)ifindex;
    /* Explicit 1: handle so TC BPF can mark packets for this qdisc via
     * skb->priority major == 1. */
    tc->tcm_handle  = (parent == TC_H_ROOT) ? 0x00010000U : 0;
    tc->tcm_parent  = parent;
    pos += (int)NLMSG_ALIGN(sizeof(*tc));

    nl_put_str(buf, &pos, TCA_KIND, kind ? kind : "cake");
    tc__cake_fill_opts(buf, &pos, rate_Bps, opts);

    return nl_transact(ctx, buf, pos);
}

/*
 * tc__cake_create – create a root CAKE qdisc, optionally trying cake_mq
 * first and falling back to plain cake when the kernel rejects the kind.
 */
static int tc__cake_create(tc_nl_ctx_t *ctx, unsigned int ifindex,
                           uint64_t rate_Bps,
                           const cake_qdisc_opts_t *opts,
                           int allow_mq, int *used_mq)
{
    int ret;

    if (used_mq)
        *used_mq = 0;

    if (allow_mq && opts && opts->try_cake_mq) {
        ret = tc__cake_qdisc_op(ctx, ifindex, TC_H_ROOT, rate_Bps, opts,
                                "cake_mq", NLM_F_CREATE | NLM_F_EXCL);
        if (ret == 0) {
            if (used_mq)
                *used_mq = 1;
            return 0;
        }
        if (ret != -ENOENT && ret != -EOPNOTSUPP && ret != -EINVAL)
            return ret;
        syslog(LOG_WARNING,
               "tc_netlink: cake_mq unavailable on ifindex %u, falling back to cake: %s",
               ifindex, tc_nl_last_error(ctx));
    }

    return tc__cake_qdisc_op(ctx, ifindex, TC_H_ROOT, rate_Bps, opts,
                             "cake", NLM_F_CREATE | NLM_F_EXCL);
}

/*
 * tc__qdisc_del  –  RTM_DELQDISC for any qdisc type.
 * Silently returns 0 for ENOENT / EINVAL (qdisc not present).
 */
static int tc__qdisc_del(tc_nl_ctx_t *ctx,
                          unsigned int ifindex,
                          uint32_t parent, uint32_t handle)
{
    char buf[NL_BUF_SIZE];
    memset(buf, 0, sizeof(buf));

    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type  = RTM_DELQDISC;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;

    int pos = NLMSG_HDRLEN;

    struct tcmsg *tc = (struct tcmsg *)(buf + pos);
    tc->tcm_family  = AF_UNSPEC;
    tc->tcm_ifindex = (int)ifindex;
    tc->tcm_handle  = handle;
    tc->tcm_parent  = parent;
    pos += (int)NLMSG_ALIGN(sizeof(*tc));

    int ret = nl_transact(ctx, buf, pos);
    if (ret == -ENOENT || ret == -EINVAL)
        return 0;
    return ret;
}

/* ════════════════════════════════════════════════════════════════════════
 * Ingress qdisc
 * ════════════════════════════════════════════════════════════════════════ */

/*
 * tc__ingress_add  –  attach the clsact qdisc to <ifindex>.
 *
 * We use clsact (not legacy ingress) so the TC-BPF programs can live at
 * ingress and egress while the matchall mirred filter still redirects
 * download traffic to the IFB.
 *
 * Equivalent to:  tc qdisc add dev <if> clsact
 */
static int tc__ingress_add(tc_nl_ctx_t *ctx, unsigned int ifindex)
{
    char buf[NL_BUF_SIZE];
    memset(buf, 0, sizeof(buf));

    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type  = RTM_NEWQDISC;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;

    int pos = NLMSG_HDRLEN;

    struct tcmsg *tc = (struct tcmsg *)(buf + pos);
    tc->tcm_family  = AF_UNSPEC;
    tc->tcm_ifindex = (int)ifindex;
    tc->tcm_handle  = 0xFFFF0000U;   /* standard clsact/ingress handle */
    tc->tcm_parent  = TC_H_CLSACT;
    pos += (int)NLMSG_ALIGN(sizeof(*tc));

    nl_put_str(buf, &pos, TCA_KIND, "clsact");

    int ret = nl_transact(ctx, buf, pos);
    if (ret == -EEXIST)
        return 0;   /* already present is fine */
    return ret;
}

/*
 * tc__ingress_del  –  remove the ingress qdisc from <ifindex>.
 * Silently succeeds if not present.
 */
static int tc__ingress_del(tc_nl_ctx_t *ctx, unsigned int ifindex)
{
    return tc__qdisc_del(ctx, ifindex, TC_H_INGRESS, 0xFFFF0000U);
}

/* ════════════════════════════════════════════════════════════════════════
 * matchall + mirred egress redirect filter
 * ════════════════════════════════════════════════════════════════════════ */

/*
 * tc__mirred_filter_add  –  attach a matchall filter on the ingress qdisc
 * of <src_ifindex> that redirects all traffic to <dst_ifindex>.
 *
 * We use the "matchall" classifier (cls_matchall, kernel 4.12+) rather than
 * "u32 match u32 0 0" because:
 *   • matchall is purpose-built for this exact use case
 *   • it never inspects packet data and has no hash-table overhead
 *   • u32's implicit hash-table creation can silently mis-match on some
 *     kernel configs, leaving the ingress qdisc with no active filter
 *     (which is exactly the symptom: IFB tx_bytes stays at 0)
 *
 * Equivalent tc command:
 *   tc filter add dev <src> parent ffff: protocol all \
 *       matchall action mirred egress redirect dev <dst>
 */
static int tc__mirred_filter_add(tc_nl_ctx_t *ctx,
                                  unsigned int src_ifindex,
                                  unsigned int dst_ifindex)
{
    char buf[NL_BUF_SIZE];
    memset(buf, 0, sizeof(buf));

    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type  = RTM_NEWTFILTER;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;

    int pos = NLMSG_HDRLEN;

    struct tcmsg *tc = (struct tcmsg *)(buf + pos);
    tc->tcm_family  = AF_UNSPEC;
    tc->tcm_ifindex = (int)src_ifindex;
    tc->tcm_handle  = 0;
    /* clsact ingress classifier parent: ffff:fff2 */
    tc->tcm_parent  = TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS);
    /*
     * tcm_info encodes (prio << 16) | protocol (network byte order).
     * Use priority 10 so it never collides with the libbpf TC-BPF filters
     * attached at priority 1. protocol = ETH_P_ALL in network byte order.
     */
    tc->tcm_info = TC_H_MAKE(10U << 16, (uint32_t)htons(ETH_P_ALL));
    pos += (int)NLMSG_ALIGN(sizeof(*tc));

    /* ── Classifier: matchall ────────────────────────────────────── */
    nl_put_str(buf, &pos, TCA_KIND, "matchall");

    int opts = nl_nest_start(buf, &pos, TCA_OPTIONS);

    /* ── Action list nested inside TCA_OPTIONS ───────────────────── */
    int act_list = nl_nest_start(buf, &pos, TCA_MATCHALL_ACT);
    int act1     = nl_nest_start(buf, &pos, 1);  /* first action slot */

    nl_put_str(buf, &pos, TCA_ACT_KIND, "mirred");

    int mact_opts = nl_nest_start(buf, &pos, TCA_ACT_OPTIONS);

    /*
     * struct tc_mirred wire layout (kernel UAPI, linux/tc_act/tc_mirred.h):
     *   uint32  index    – 0 = kernel assigns
     *   uint32  capab    – 0
     *   int32   action   – TC_ACT_STOLEN (4): packet is consumed by the action
     *   int32   refcnt   – 0
     *   int32   bindcnt  – 0
     *   int32   eaction  – TCA_EGRESS_REDIR (1)
     *   uint32  ifindex  – destination interface
     */
    struct {
        uint32_t index;
        uint32_t capab;
        int32_t  action;
        int32_t  refcnt;
        int32_t  bindcnt;
        int32_t  eaction;
        uint32_t ifindex;
    } mp;
    memset(&mp, 0, sizeof(mp));
    mp.action  = TC_ACT_STOLEN;
    mp.eaction = TCA_EGRESS_REDIR;
    mp.ifindex = dst_ifindex;

    nl_put_attr(buf, &pos, TCA_MIRRED_PARMS, &mp, sizeof(mp));

    nl_nest_end(buf, &pos, mact_opts);
    nl_nest_end(buf, &pos, act1);
    nl_nest_end(buf, &pos, act_list);
    nl_nest_end(buf, &pos, opts);

    int ret = nl_transact(ctx, buf, pos);
    if (ret == -EEXIST)
        return 0;
    return ret;
}

/* ════════════════════════════════════════════════════════════════════════
 * Netlink dump helper + self-healing queries
 * ════════════════════════════════════════════════════════════════════════ */

typedef void (*tc_dump_cb_t)(const struct nlmsghdr *n, void *arg);

/* Send a dump request and feed matching replies to cb until NLMSG_DONE. */
static int tc__dump_request(tc_nl_ctx_t *ctx, char *buf, int msg_len,
                            tc_dump_cb_t cb, void *arg)
{
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_len = (uint32_t)msg_len;
    nlh->nlmsg_seq = ctx->seq++;
    nlh->nlmsg_pid = 0;

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    if (sendto(ctx->fd, buf, (size_t)msg_len, 0,
               (struct sockaddr *)&dst, sizeof(dst)) < 0) {
        int e = errno;
        tc__set_err(ctx, e, "netlink dump send failed");
        return -e;
    }

    uint32_t seq = nlh->nlmsg_seq;
    char rbuf[NL_RECV_SIZE];
    for (;;) {
        ssize_t n = recv(ctx->fd, rbuf, sizeof(rbuf), 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            int e = errno;
            if (e == EAGAIN || e == EWOULDBLOCK) {
                tc__set_err(ctx, ETIMEDOUT, "netlink dump timed out");
                return -ETIMEDOUT;
            }
            tc__set_err(ctx, e, "netlink dump receive failed");
            return -e;
        }
        int rem = (int)n;
        for (struct nlmsghdr *h = (struct nlmsghdr *)rbuf;
             NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
            if (h->nlmsg_seq != seq)
                continue;
            if (h->nlmsg_type == NLMSG_DONE)
                return 0;
            if (h->nlmsg_type == NLMSG_ERROR) {
                if (h->nlmsg_len < NLMSG_HDRLEN + sizeof(struct nlmsgerr)) {
                    tc__set_err(ctx, EBADMSG, "short netlink error");
                    return -EBADMSG;
                }
                const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(h);
                if (!err->error)
                    return 0;
                int e = -err->error;
                errno = e;
                tc__parse_extack(ctx, h, e);
                return -e;
            }
            if (cb)
                cb(h, arg);
        }
    }
}

struct tc_kind_query {
    unsigned int ifindex;
    int          found;
    char         kind[32];
};

static void tc__link_kind_cb(const struct nlmsghdr *n, void *arg)
{
    if (n->nlmsg_type != RTM_NEWLINK)
        return;
    const struct ifinfomsg *ifi = (const struct ifinfomsg *)NLMSG_DATA(n);
    struct tc_kind_query *q = arg;
    if (q->ifindex && (unsigned int)ifi->ifi_index != q->ifindex)
        return;

    int len = (int)n->nlmsg_len - (int)NLMSG_LENGTH(sizeof(*ifi));
    const struct rtattr *rta = IFLA_RTA(ifi);
    for (; RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
        if ((rta->rta_type & NLA_TYPE_MASK) != IFLA_LINKINFO)
            continue;
        int ilen = (int)RTA_PAYLOAD(rta);
        const struct rtattr *in = (const struct rtattr *)RTA_DATA(rta);
        for (; RTA_OK(in, ilen); in = RTA_NEXT(in, ilen)) {
            if ((in->rta_type & NLA_TYPE_MASK) == IFLA_INFO_KIND) {
                snprintf(q->kind, sizeof(q->kind), "%s",
                         (const char *)RTA_DATA(in));
                q->found = 1;
            }
        }
    }
    if (!q->found && ifi->ifi_index && (unsigned int)ifi->ifi_index == q->ifindex)
        q->found = 1;
}

int tc_link_is_ifb(tc_nl_ctx_t *ctx, const char *name)
{
    if (!ctx || !name || !name[0]) {
        errno = EINVAL;
        return -1;
    }
    unsigned int idx = if_nametoindex(name);
    if (!idx) {
        errno = ENODEV;
        tc__set_err(ctx, ENODEV, "interface not found");
        return -1;
    }
    char buf[128];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type = RTM_GETLINK;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    int pos = NLMSG_HDRLEN;
    struct ifinfomsg *ifi = (struct ifinfomsg *)(buf + pos);
    ifi->ifi_family = AF_UNSPEC;
    pos += (int)NLMSG_ALIGN(sizeof(*ifi));

    struct tc_kind_query q = { .ifindex = idx };
    int r = tc__dump_request(ctx, buf, pos, tc__link_kind_cb, &q);
    if (r < 0)
        return -1;
    if (!q.found)
        return 0;
    return strcmp(q.kind, "ifb") == 0 ? 1 : 0;
}

struct qcheck {
    unsigned int ul_idx, dl_idx;
    int ul_cake, dl_cake, ingress;
};

static void tc__verify_cb(const struct nlmsghdr *n, void *arg)
{
    if (n->nlmsg_type != RTM_NEWQDISC)
        return;
    struct qcheck *q = arg;
    const struct tcmsg *t = (const struct tcmsg *)NLMSG_DATA(n);
    int len = (int)n->nlmsg_len - (int)NLMSG_LENGTH(sizeof(*t));
    const struct rtattr *rta =
        (const struct rtattr *)((const char *)t + NLMSG_ALIGN(sizeof(*t)));
    const char *kind = NULL;
    for (; RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
        if ((rta->rta_type & NLA_TYPE_MASK) == TCA_KIND)
            kind = (const char *)RTA_DATA(rta);
    }
    if (!kind)
        return;
    unsigned int idx = (unsigned int)t->tcm_ifindex;
    int cake = !strcmp(kind, "cake") || !strcmp(kind, "cake_mq");
    if (t->tcm_parent == TC_H_ROOT && cake) {
        if (idx == q->ul_idx) q->ul_cake = 1;
        if (idx == q->dl_idx) q->dl_cake = 1;
    }
    if (t->tcm_parent == TC_H_CLSACT && idx == q->ul_idx &&
        (!strcmp(kind, "ingress") || !strcmp(kind, "clsact")))
        q->ingress = 1;
}

int tc_verify(tc_nl_ctx_t *ctx, const char *wan_if, const char *dl_if,
              int check_ul, int check_dl)
{
    if (!ctx || !wan_if || (check_dl && (!dl_if || !dl_if[0]))) {
        errno = EINVAL;
        return -1;
    }
    struct qcheck q;
    memset(&q, 0, sizeof(q));
    if (check_ul || check_dl) {
        q.ul_idx = if_nametoindex(wan_if);
        if (!q.ul_idx) {
            tc__set_err(ctx, ENODEV, wan_if);
            errno = ENODEV;
            return -1;
        }
    }
    if (check_dl) {
        q.dl_idx = if_nametoindex(dl_if);
        if (!q.dl_idx) {
            tc__set_err(ctx, ENODEV, dl_if);
            errno = ENODEV;
            return -1;
        }
    }

    char buf[128];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type = RTM_GETQDISC;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    int pos = NLMSG_HDRLEN;
    struct tcmsg *t = (struct tcmsg *)(buf + pos);
    t->tcm_family = AF_UNSPEC;
    pos += (int)NLMSG_ALIGN(sizeof(*t));

    if (tc__dump_request(ctx, buf, pos, tc__verify_cb, &q) < 0)
        return -1;
    if (check_ul && !q.ul_cake) {
        char msg[96];
        snprintf(msg, sizeof(msg), "CAKE on %s was removed", wan_if);
        tc__set_err(ctx, ENOENT, msg);
        return 0;
    }
    if (check_dl && !q.dl_cake) {
        char msg[96];
        snprintf(msg, sizeof(msg), "CAKE on %s was removed", dl_if);
        tc__set_err(ctx, ENOENT, msg);
        return 0;
    }
    if (check_dl && !q.ingress) {
        char msg[96];
        snprintf(msg, sizeof(msg), "ingress/clsact redirect on %s was removed", wan_if);
        tc__set_err(ctx, ENOENT, msg);
        return 0;
    }
    return 1;
}

int tc_link_monitor_open(void)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                    NETLINK_ROUTE);
    if (fd < 0)
        return -1;
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    sa.nl_groups = RTMGRP_LINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void tc__parse_link_msg(const struct nlmsghdr *nlh,
                               tc_link_event_t *ev)
{
    const struct ifinfomsg *ifi = (const struct ifinfomsg *)NLMSG_DATA(nlh);
    memset(ev, 0, sizeof(*ev));
    ev->ifindex = (uint32_t)ifi->ifi_index;
    ev->gone    = (nlh->nlmsg_type == RTM_DELLINK);
    ev->if_up   = ev->gone ? 0 : !!(ifi->ifi_flags & IFF_UP);
    ev->carrier = ev->gone ? 0 : !!(ifi->ifi_flags & IFF_RUNNING);

    int have_carrier = 0;
    int rem = (int)NLMSG_PAYLOAD(nlh, sizeof(struct ifinfomsg));
    const struct nlattr *a =
        (const struct nlattr *)((const char *)NLMSG_DATA(nlh) +
                                NLMSG_ALIGN(sizeof(struct ifinfomsg)));

    while (rem >= (int)sizeof(*a) &&
           a->nla_len >= NLA_HDRLEN && a->nla_len <= rem) {
        switch (nla_stripped_type(a)) {
        case IFLA_IFNAME:
            snprintf(ev->ifname, sizeof(ev->ifname), "%s",
                     (const char *)a + NLA_HDRLEN);
            break;
        case IFLA_CARRIER:
            if (a->nla_len >= NLA_HDRLEN + 1) {
                ev->carrier = *((const uint8_t *)a + NLA_HDRLEN) ? 1 : 0;
                have_carrier = 1;
            }
            break;
        case IFLA_OPERSTATE:
            if (!have_carrier && a->nla_len >= NLA_HDRLEN + 1) {
                uint8_t state = *((const uint8_t *)a + NLA_HDRLEN);
                ev->carrier = (state == IF_OPER_UP) ? 1 : 0;
            }
            break;
        default:
            break;
        }
        rem -= (int)NLA_ALIGN(a->nla_len);
        a = (const struct nlattr *)((const char *)a + NLA_ALIGN(a->nla_len));
    }
}

int tc_link_monitor_read(int fd, tc_link_event_t *events, int max_events)
{
    if (fd < 0 || !events || max_events <= 0)
        return 0;

    char buf[4096];
    int count = 0;
    int overflow = 0;

    for (;;) {
        ssize_t r = recv(fd, buf, sizeof(buf), 0);
        if (r > 0) {
            struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
            int rem = (int)r;
            for (; NLMSG_OK(nlh, rem); nlh = NLMSG_NEXT(nlh, rem)) {
                if (nlh->nlmsg_type != RTM_NEWLINK &&
                    nlh->nlmsg_type != RTM_DELLINK)
                    continue;
                if (nlh->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg)))
                    continue;
                if (count < max_events) {
                    tc__parse_link_msg(nlh, &events[count]);
                    count++;
                } else {
                    overflow = 1;
                }
            }
            continue;
        }
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0 && errno == ENOBUFS) {
            /* Event queue overran: report a synthetic wakeup so the
             * daemon re-checks interface state from sysfs. */
            if (count < max_events) {
                memset(&events[count], 0, sizeof(events[count]));
                events[count].ifname[0] = '\0';
                events[count].gone = -1; /* wildcard / resync marker */
                count++;
            }
            continue;
        }
        break;
    }

    (void)overflow;
    return count;
}

int tc_link_monitor_drain(int fd)
{
    tc_link_event_t ev[16];
    return tc_link_monitor_read(fd, ev, 16) > 0;
}

/* ════════════════════════════════════════════════════════════════════════
 * Public: runtime rate control
 * ════════════════════════════════════════════════════════════════════════ */

int tc_cake_set_bandwidth(tc_nl_ctx_t *ctx,
                          const char  *iface,
                          uint32_t     rate_kbps)
{
    if (!ctx || !iface || !iface[0]) {
        errno = EINVAL;
        return -1;
    }

    unsigned int ifindex = if_nametoindex(iface);
    if (!ifindex) {
        syslog(LOG_WARNING, "tc_netlink: unknown interface '%s'", iface);
        errno = ENODEV;
        return -1;
    }

    /* kbps → bytes/sec: kbps * 1000 / 8 = kbps * 125 */
    uint64_t rate_Bps = (uint64_t)rate_kbps * 125ULL;

    const char *kind = tc__lookup_mq(ctx, ifindex) ? "cake_mq" : "cake";

    /* Modify existing root CAKE qdisc in-place (no NLM_F_CREATE). */
    int ret = tc__cake_qdisc_op(ctx, ifindex, TC_H_ROOT, rate_Bps, NULL,
                                kind, 0);
    if (ret == 0)
        return 0;

    /*
     * Use cached opts so all CAKE options (diffserv, flow mode,
     * NAT, wash, overhead, etc.) are preserved – not just the rate.
     */
    if (errno == ENOENT) {
        const cake_qdisc_opts_t *saved = tc__lookup_opts(ctx, ifindex);
        ret = tc__cake_qdisc_op(ctx, ifindex, TC_H_ROOT, rate_Bps, saved,
                                kind, NLM_F_CREATE | NLM_F_EXCL);
        if (ret == 0)
            return 0;
    }

    syslog(LOG_WARNING,
           "tc_netlink: failed to set CAKE bandwidth on '%s' to %u kbps: %s",
           iface, rate_kbps, tc_nl_last_error(ctx));
    return -1;
}

/* ════════════════════════════════════════════════════════════════════════
 * Public: download path lifecycle
 * ════════════════════════════════════════════════════════════════════════ */

int tc_dl_setup(tc_nl_ctx_t            *ctx,
                const char             *wan_if,
                const char             *ifb_if,
                uint32_t                rate_kbps,
                const cake_qdisc_opts_t *opts_dl,
                int                    *created_ifb)
{
    if (created_ifb)
        *created_ifb = 0;
    if (!ctx || !wan_if || !wan_if[0] || !ifb_if || !ifb_if[0] ||
        !opts_dl) {
        errno = EINVAL;
        return -1;
    }

    int ret;
    uint64_t rate_Bps = (uint64_t)rate_kbps * 125ULL;

    unsigned int wan_idx = if_nametoindex(wan_if);
    if (!wan_idx) {
        errno = ENODEV;
        tc__set_err(ctx, ENODEV, wan_if);
        syslog(LOG_ERR, "tc_dl_setup: unknown WAN interface '%s'", wan_if);
        return -1;
    }

    /* ── 1. Create or validate the IFB interface ─────────────── */
    unsigned int ifb_idx = if_nametoindex(ifb_if);
    int created = 0;
    if (!ifb_idx) {
        ret = tc__link_create_ifb(ctx, ifb_if);
        if (ret < 0 && ret != -EEXIST) {
            if (ret == -EOPNOTSUPP || ret == -ENOENT)
                tc__set_err(ctx, -ret,
                            "cannot create IFB device - install kmod-ifb");
            syslog(LOG_ERR, "tc_dl_setup: create IFB '%s': %s",
                   ifb_if, tc_nl_last_error(ctx));
            return -1;
        }
        created = (ret == 0);
        ifb_idx = if_nametoindex(ifb_if);
        if (!ifb_idx) {
            errno = ENODEV;
            tc__set_err(ctx, ENODEV, ifb_if);
            return -1;
        }
    } else {
        int is_ifb = tc_link_is_ifb(ctx, ifb_if);
        if (is_ifb < 0)
            return -1;
        if (is_ifb != 1) {
            errno = EINVAL;
            tc__set_err(ctx, EINVAL, "dl_if exists but is not an IFB device");
            syslog(LOG_ERR, "tc_dl_setup: '%s' is not an IFB device", ifb_if);
            return -1;
        }
    }
    if (created_ifb)
        *created_ifb = created;

    /* ── 2. Bring IFB up ─────────────────────────────────────── */
    ret = tc__link_set_up(ctx, ifb_if);
    if (ret < 0) {
        syslog(LOG_ERR, "tc_dl_setup: set IFB '%s' up: %s",
               ifb_if, tc_nl_last_error(ctx));
        goto fail;
    }

    /* ── 3. Fresh CAKE root qdisc on IFB ─────────────────────── */
    tc__qdisc_del(ctx, ifb_idx, TC_H_ROOT, 0);
    int used_mq = 0;
    ret = tc__cake_create(ctx, ifb_idx, rate_Bps, opts_dl, 0, &used_mq);
    if (ret == -EEXIST) {
        tc__qdisc_del(ctx, ifb_idx, TC_H_ROOT, 0);
        ret = tc__cake_create(ctx, ifb_idx, rate_Bps, opts_dl, 0, &used_mq);
    }
    if (ret < 0) {
        if (ret == -ENOENT && strstr(tc_nl_last_error(ctx), "nknown"))
            tc__set_err(ctx, -ret, "CAKE unavailable - install kmod-sched-cake");
        syslog(LOG_ERR, "tc_dl_setup: CAKE qdisc on '%s': %s",
               ifb_if, tc_nl_last_error(ctx));
        goto fail;
    }
    tc__cache_opts(ctx, ifb_idx, opts_dl, used_mq);

    /* ── 4. Fresh ingress qdisc on WAN + redirect filter ─────── */
    tc__ingress_del(ctx, wan_idx);
    ret = tc__ingress_add(ctx, wan_idx);
    if (ret < 0) {
        syslog(LOG_ERR, "tc_dl_setup: ingress qdisc on '%s': %s",
               wan_if, tc_nl_last_error(ctx));
        goto fail;
    }
    ret = tc__mirred_filter_add(ctx, wan_idx, ifb_idx);
    if (ret < 0) {
        syslog(LOG_ERR, "tc_dl_setup: mirred filter '%s'->'%s': %s",
               wan_if, ifb_if, tc_nl_last_error(ctx));
        goto fail;
    }

    syslog(LOG_INFO, "tc_dl_setup: DL path ready (%s->%s @ %u kbps)",
           wan_if, ifb_if, rate_kbps);
    return 0;

fail:
    if (wan_idx)
        tc__ingress_del(ctx, wan_idx);
    if (created)
        tc__link_delete(ctx, ifb_if);
    else if (ifb_idx)
        tc__qdisc_del(ctx, ifb_idx, TC_H_ROOT, 0);
    if (created_ifb)
        *created_ifb = 0;
    return -1;
}

void tc_dl_teardown(tc_nl_ctx_t *ctx,
                    const char  *wan_if,
                    const char  *ifb_if,
                    int          delete_ifb)
{
    if (!ctx)
        return;

    if (wan_if && wan_if[0]) {
        unsigned int wan_idx = if_nametoindex(wan_if);
        if (wan_idx)
            tc__ingress_del(ctx, wan_idx);
    }

    if (ifb_if && ifb_if[0]) {
        if (delete_ifb) {
            tc__link_delete(ctx, ifb_if);
        } else {
            unsigned int ifb_idx = if_nametoindex(ifb_if);
            if (ifb_idx)
                tc__qdisc_del(ctx, ifb_idx, TC_H_ROOT, 0);
        }
    }

    syslog(LOG_INFO, "tc_dl_teardown: DL path removed (%s / %s)",
           wan_if ? wan_if : "?", ifb_if ? ifb_if : "?");
}

/* ════════════════════════════════════════════════════════════════════════
 * Public: upload path lifecycle
 * ════════════════════════════════════════════════════════════════════════ */

int tc_ul_setup(tc_nl_ctx_t            *ctx,
                const char             *wan_if,
                uint32_t                rate_kbps,
                const cake_qdisc_opts_t *opts_ul)
{
    if (!ctx || !wan_if || !wan_if[0]) {
        errno = EINVAL;
        return -1;
    }

    unsigned int wan_idx = if_nametoindex(wan_if);
    if (!wan_idx) {
        syslog(LOG_ERR, "tc_ul_setup: unknown interface '%s'", wan_if);
        errno = ENODEV;
        tc__set_err(ctx, ENODEV, wan_if);
        return -1;
    }

    uint64_t rate_Bps = (uint64_t)rate_kbps * 125ULL;

    /*
     * Always delete any existing root qdisc before creating our CAKE qdisc.
     *
     * Rationale: the "change" path (RTM_NEWQDISC without NLM_F_CREATE) is
     * unreliable for ensuring all CAKE opts are applied when:
     *  (a) The existing qdisc is a different type (pfifo_fast, fq_codel …)
     *      – the kernel returns 0 after a no-op or EINVAL, leaving the
     *        wrong qdisc in place.
     *  (b) The existing qdisc is CAKE but was created by SQM scripts without
     *      overhead/MPU – CAKE's cake_change() may not reset already-zero
     *      fields when the attribute is sent explicitly as 0.
     *  (c) Wireless interfaces (phy/wlan) on OpenWrt often have a
     *      per-driver default qdisc that is NOT replaced by a plain "change".
     *
     * Deleting first and creating fresh guarantees all opts are always applied.
     * The brief moment without a shaper during setup is acceptable since this
     * only runs at daemon start or interface recovery.
     */
    tc__qdisc_del(ctx, wan_idx, TC_H_ROOT, 0);  /* silently ignores ENOENT */

    int used_mq = 0;
    int ret = tc__cake_create(ctx, wan_idx, rate_Bps, opts_ul, 1, &used_mq);
    if (ret == -EEXIST) {
        tc__qdisc_del(ctx, wan_idx, TC_H_ROOT, 0);
        used_mq = 0;
        ret = tc__cake_create(ctx, wan_idx, rate_Bps, opts_ul, 1, &used_mq);
    }

    if (ret < 0) {
        if (ret == -ENOENT && strstr(tc_nl_last_error(ctx), "nknown"))
            tc__set_err(ctx, -ret, "CAKE unavailable - install kmod-sched-cake");
        syslog(LOG_ERR, "tc_ul_setup: CAKE qdisc on '%s': %s",
               wan_if, tc_nl_last_error(ctx));
        return -1;
    }

    /* Cache the UL opts so tc_cake_set_bandwidth fallback can use them */
    if (opts_ul)
        tc__cache_opts(ctx, wan_idx, opts_ul, used_mq);

    syslog(LOG_INFO, "tc_ul_setup: UL path ready (%s @ %u kbps)",
           wan_if, rate_kbps);
    return 0;
}

void tc_ul_teardown(tc_nl_ctx_t *ctx, const char *wan_if)
{
    if (!ctx || !wan_if || !wan_if[0])
        return;

    unsigned int wan_idx = if_nametoindex(wan_if);
    if (wan_idx)
        tc__qdisc_del(ctx, wan_idx, TC_H_ROOT, 0);

    syslog(LOG_INFO, "tc_ul_teardown: UL path removed (%s)", wan_if);
}

/* ════════════════════════════════════════════════════════════════════════
 * Public: qdisc statistics dump (per-tin stats)
 * ════════════════════════════════════════════════════════════════════════ */

/*
 * sch_cake exposes statistics through the TCA_STATS2 → TCA_STATS_APP
 * netlink attribute nest, produced by its .dump_stats callback:
 *
 *   TCA_STATS2
 *     TCA_STATS_APP
 *       TCA_CAKE_STATS_*            (qdisc-wide: capacity, memory, …)
 *       TCA_CAKE_STATS_TIN_STATS    (nest)
 *         [1..N]                    (one nest per tin)
 *           TCA_CAKE_TIN_STATS_*    (u32, or u64 with PAD)
 *
 * This is the netlink equivalent of `tc -s qdisc show dev <if> cake`.
 * Note: only plain "cake" implements .dump_stats — a cake-mq root qdisc
 * has no per-tin statistics at all.
 */

/* TCA_CAKE_STATS_* attribute values (linux/pkt_sched.h). */
#ifndef TCA_CAKE_STATS_TIN_STATS
#define TCA_CAKE_STATS_PAD              1
#define TCA_CAKE_STATS_CAPACITY_ESTIMATE64 2
#define TCA_CAKE_STATS_MEMORY_LIMIT     3
#define TCA_CAKE_STATS_MEMORY_USED      4
#define TCA_CAKE_STATS_TIN_STATS        10
#define TCA_CAKE_STATS_ACTIVE_QUEUES    17
#endif

/* TCA_CAKE_TIN_STATS_* attribute values (linux/pkt_sched.h). */
#ifndef TCA_CAKE_TIN_STATS_PAD
#define TCA_CAKE_TIN_STATS_PAD                  1
#define TCA_CAKE_TIN_STATS_SENT_PACKETS         2
#define TCA_CAKE_TIN_STATS_SENT_BYTES64         3
#define TCA_CAKE_TIN_STATS_DROPPED_PACKETS      4
#define TCA_CAKE_TIN_STATS_DROPPED_BYTES64      5
#define TCA_CAKE_TIN_STATS_ECN_MARKED_PACKETS   8
#define TCA_CAKE_TIN_STATS_ECN_MARKED_BYTES64   9
#define TCA_CAKE_TIN_STATS_BACKLOG_BYTES        11
#define TCA_CAKE_TIN_STATS_THRESHOLD_RATE64     12
#define TCA_CAKE_TIN_STATS_TARGET_US            13
#define TCA_CAKE_TIN_STATS_INTERVAL_US          14
#define TCA_CAKE_TIN_STATS_WAY_MISSES           16
#define TCA_CAKE_TIN_STATS_WAY_COLLISIONS       17
#define TCA_CAKE_TIN_STATS_PEAK_DELAY_US        18
#define TCA_CAKE_TIN_STATS_AVG_DELAY_US         19
#define TCA_CAKE_TIN_STATS_BASE_DELAY_US        20
#define TCA_CAKE_TIN_STATS_SPARSE_FLOWS         21
#define TCA_CAKE_TIN_STATS_BULK_FLOWS           22
#define TCA_CAKE_TIN_STATS_UNRESPONSIVE_FLOWS   23
#endif

#ifndef TCA_STATS_APP
#define TCA_STATS_APP 4
#endif

/* Largest possible dump reply: 8 tins × ~25 attrs ≈ 3 KiB. */
#define CAKE_DUMP_BUF_SIZE 8192

static uint32_t nla_get_u32_val(const struct nlattr *a)
{
    uint32_t v;
    memcpy(&v, (const char *)a + NLA_HDRLEN, sizeof(v));
    return v;
}

static uint64_t nla_get_u64_val(const struct nlattr *a)
{
    uint64_t v;
    memcpy(&v, (const char *)a + NLA_HDRLEN, sizeof(v));
    return v;
}

/* Decode one TCA_CAKE_TIN_STATS_* attribute list into a tin struct. */
static void tc__parse_tin(const struct nlattr *tin, cake_tin_stats_t *t)
{
    memset(t, 0, sizeof(*t));

    int rem = tin->nla_len - NLA_HDRLEN;
    const struct nlattr *a =
        (const struct nlattr *)((const char *)tin + NLA_HDRLEN);

    while (rem >= (int)sizeof(*a) &&
           a->nla_len >= NLA_HDRLEN && a->nla_len <= rem) {
        switch (nla_stripped_type(a)) {
        case TCA_CAKE_TIN_STATS_THRESHOLD_RATE64:    t->threshold_bps     = nla_get_u64_val(a); break;
        case TCA_CAKE_TIN_STATS_SENT_PACKETS:        t->sent_packets      = nla_get_u32_val(a); break;
        case TCA_CAKE_TIN_STATS_SENT_BYTES64:        t->sent_bytes        = nla_get_u64_val(a); break;
        case TCA_CAKE_TIN_STATS_DROPPED_PACKETS:     t->dropped_packets   = nla_get_u32_val(a); break;
        case TCA_CAKE_TIN_STATS_DROPPED_BYTES64:     t->dropped_bytes     = nla_get_u64_val(a); break;
        case TCA_CAKE_TIN_STATS_ECN_MARKED_PACKETS:  t->ecn_packets       = nla_get_u32_val(a); break;
        case TCA_CAKE_TIN_STATS_ECN_MARKED_BYTES64:  t->ecn_bytes         = nla_get_u64_val(a); break;
        case TCA_CAKE_TIN_STATS_BACKLOG_BYTES:       t->backlog_bytes     = nla_get_u32_val(a); break;
        case TCA_CAKE_TIN_STATS_TARGET_US:           t->target_us         = nla_get_u32_val(a); break;
        case TCA_CAKE_TIN_STATS_INTERVAL_US:         t->interval_us       = nla_get_u32_val(a); break;
        case TCA_CAKE_TIN_STATS_PEAK_DELAY_US:       t->peak_delay_us     = nla_get_u32_val(a); break;
        case TCA_CAKE_TIN_STATS_AVG_DELAY_US:        t->avg_delay_us      = nla_get_u32_val(a); break;
        case TCA_CAKE_TIN_STATS_BASE_DELAY_US:       t->base_delay_us     = nla_get_u32_val(a); break;
        case TCA_CAKE_TIN_STATS_WAY_MISSES:          t->way_misses        = nla_get_u32_val(a); break;
        case TCA_CAKE_TIN_STATS_WAY_COLLISIONS:      t->way_collisions    = nla_get_u32_val(a); break;
        case TCA_CAKE_TIN_STATS_SPARSE_FLOWS:        t->sparse_flows      = nla_get_u32_val(a); break;
        case TCA_CAKE_TIN_STATS_BULK_FLOWS:          t->bulk_flows        = nla_get_u32_val(a); break;
        case TCA_CAKE_TIN_STATS_UNRESPONSIVE_FLOWS:  t->unresp_flows      = nla_get_u32_val(a); break;
        default: break;
        }

        rem -= (int)NLA_ALIGN(a->nla_len);
        a = (const struct nlattr *)((const char *)a + NLA_ALIGN(a->nla_len));
    }
}

/* Decode the TCA_STATS_APP nest (qdisc-wide stats + tin stats nest). */
static void tc__parse_cake_app(const struct nlattr *app, cake_qdisc_stats_t *out)
{
    int rem = app->nla_len - NLA_HDRLEN;
    const struct nlattr *a =
        (const struct nlattr *)((const char *)app + NLA_HDRLEN);

    while (rem >= (int)sizeof(*a) &&
           a->nla_len >= NLA_HDRLEN && a->nla_len <= rem) {
        switch (nla_stripped_type(a)) {
        case TCA_CAKE_STATS_CAPACITY_ESTIMATE64:
            out->capacity_bps = nla_get_u64_val(a);
            break;
        case TCA_CAKE_STATS_MEMORY_LIMIT:
            out->memory_limit = nla_get_u32_val(a);
            break;
        case TCA_CAKE_STATS_MEMORY_USED:
            out->memory_used = nla_get_u32_val(a);
            break;
        case TCA_CAKE_STATS_ACTIVE_QUEUES:
            out->active_queues = nla_get_u32_val(a);
            break;
        case TCA_CAKE_STATS_TIN_STATS: {
            /* Per-tin nests carry nla_type 1..N; kernel emits them
             * in tin display order (bulk … voice). */
            int trem = a->nla_len - NLA_HDRLEN;
            const struct nlattr *ta =
                (const struct nlattr *)((const char *)a + NLA_HDRLEN);

            while (trem >= (int)sizeof(*ta) &&
                   ta->nla_len >= NLA_HDRLEN && ta->nla_len <= trem) {
                unsigned int idx = nla_stripped_type(ta);   /* 1-based */
                if (idx >= 1 && idx <= 8 &&
                    out->tin_cnt < 8) {
                    tc__parse_tin(ta, &out->tins[out->tin_cnt]);
                    out->tin_cnt++;
                }
                trem -= (int)NLA_ALIGN(ta->nla_len);
                ta = (const struct nlattr *)((const char *)ta + NLA_ALIGN(ta->nla_len));
            }
            break;
        }
        default: break;
        }

        rem -= (int)NLA_ALIGN(a->nla_len);
        a = (const struct nlattr *)((const char *)a + NLA_ALIGN(a->nla_len));
    }
}

/*
 * Decode one RTM_NEWQDISC reply message.
 * Only messages for req_ifindex are considered: the kernel ignores
 * tcm_ifindex on GETQDISC dumps and returns every qdisc in the system
 * (like `tc qdisc show` without dev filter), so userspace must filter
 * (like iproute2 does for `tc qdisc show dev <if>`).
 * Returns 1 if it was this interface's plain CAKE qdisc (stats decoded),
 * 0 otherwise.
 */
static int tc__parse_qdisc_msg(const struct nlmsghdr *nlh,
                               unsigned int req_ifindex,
                               cake_qdisc_stats_t *out)
{
    const struct tcmsg *tcm = (const struct tcmsg *)NLMSG_DATA(nlh);
    if ((unsigned int)tcm->tcm_ifindex != req_ifindex)
        return 0;

    char kind[32] = "";
    const struct nlattr *stats2 = NULL;

    int rem = (int)NLMSG_PAYLOAD(nlh, sizeof(struct tcmsg));
    /* Attributes start AFTER the tcmsg header (iproute2: NLMSG_DATA + ALIGN(sizeof tcmsg)). */
    const struct nlattr *a =
        (const struct nlattr *)((const char *)NLMSG_DATA(nlh) +
                                NLMSG_ALIGN(sizeof(struct tcmsg)));

    while (rem >= (int)sizeof(*a) &&
           a->nla_len >= NLA_HDRLEN && a->nla_len <= rem) {
        switch (nla_stripped_type(a)) {
        case TCA_KIND:
            snprintf(kind, sizeof(kind), "%s", (const char *)a + NLA_HDRLEN);
            break;
        case TCA_STATS2:
            stats2 = a;
            break;
        default: break;
        }

        rem -= (int)NLA_ALIGN(a->nla_len);
        a = (const struct nlattr *)((const char *)a + NLA_ALIGN(a->nla_len));
    }

    /* Accept both plain cake and multiqueue cake_mq (same stats layout). */
    if ((strcmp(kind, "cake") != 0 && strcmp(kind, "cake_mq") != 0) || !stats2)
        return 0;

    int rem2 = stats2->nla_len - NLA_HDRLEN;
    const struct nlattr *s =
        (const struct nlattr *)((const char *)stats2 + NLA_HDRLEN);

    while (rem2 >= (int)sizeof(*s) &&
           s->nla_len >= NLA_HDRLEN && s->nla_len <= rem2) {
        uint16_t stype = nla_stripped_type(s);
        if (stype == TCA_STATS_BASIC) {
            /* struct gnet_stats_basic { __u64 bytes; __u32 packets; } */
            uint16_t plen = (uint16_t)(s->nla_len - NLA_HDRLEN);
            if (plen >= sizeof(uint64_t)) {
                memcpy(&out->sent_bytes, (const char *)s + NLA_HDRLEN,
                       sizeof(out->sent_bytes));
            }
            if (plen >= sizeof(uint64_t) + sizeof(uint32_t)) {
                memcpy(&out->sent_packets,
                       (const char *)s + NLA_HDRLEN + sizeof(uint64_t),
                       sizeof(out->sent_packets));
            }
        } else if (stype == TCA_STATS_APP) {
            snprintf(out->kind, sizeof(out->kind), "%s", kind);
            tc__parse_cake_app(s, out);
            if (out->sent_bytes == 0) {
                /* Older kernels may omit TCA_STATS_BASIC; fall back to tin totals. */
                for (int i = 0; i < out->tin_cnt; i++) {
                    out->sent_bytes += out->tins[i].sent_bytes;
                    out->sent_packets += out->tins[i].sent_packets;
                }
            }
            return 1;
        }
        rem2 -= (int)NLA_ALIGN(s->nla_len);
        s = (const struct nlattr *)((const char *)s + NLA_ALIGN(s->nla_len));
    }

    return 0;
}

int tc_cake_get_stats(tc_nl_ctx_t *ctx, const char *iface,
                      cake_qdisc_stats_t *out)
{
    if (!ctx || !iface || !iface[0] || !out) {
        errno = EINVAL;
        return -1;
    }

    unsigned int ifindex = if_nametoindex(iface);
    if (!ifindex) {
        errno = ENODEV;
        return -1;
    }

    /* ── RTM_GETQDISC dump request, filtered by ifindex ──────── */
    char buf[128];
    memset(buf, 0, sizeof(buf));

    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    nlh->nlmsg_type  = RTM_GETQDISC;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;

    int pos = NLMSG_HDRLEN;
    struct tcmsg *tc = (struct tcmsg *)(buf + pos);
    tc->tcm_family  = AF_UNSPEC;
    tc->tcm_ifindex = (int)ifindex;
    pos += (int)NLMSG_ALIGN(sizeof(*tc));

    nlh->nlmsg_len = (uint32_t)pos;
    nlh->nlmsg_seq = ctx->seq++;
    nlh->nlmsg_pid = 0;

    struct sockaddr_nl dst;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;

    if (sendto(ctx->fd, buf, pos, 0,
               (struct sockaddr *)&dst, sizeof(dst)) < 0)
        return -1;

    /* ── Collect replies until NLMSG_DONE ──────────────────────
     *
     * A dump reply is multipart: one recv() datagram can pack several
     * RTM_NEWQDISC messages plus the terminating NLMSG_DONE, so every
     * message in the buffer must be walked (NLMSG_OK / NLMSG_NEXT).
     * Parsing only the first header per recv() silently drops the rest
     * (e.g. cake arriving after ingress on the same interface).
     */
    memset(out, 0, sizeof(*out));
    int found = 0;
    int done = 0;

    uint8_t rbuf[CAKE_DUMP_BUF_SIZE];
    while (!done) {
        ssize_t n = recv(ctx->fd, rbuf, sizeof(rbuf), 0);
        if (n < (ssize_t)NLMSG_HDRLEN)
            break;

        struct nlmsghdr *h = (struct nlmsghdr *)rbuf;
        int rem = (int)n;

        for (; NLMSG_OK(h, rem); h = NLMSG_NEXT(h, rem)) {
            /* Skip unsolicited notifications (link events etc.) */
            if (h->nlmsg_seq != nlh->nlmsg_seq)
                continue;

            if (h->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(h);
                if (err->error) {
                    errno = -err->error;
                    return -1;
                }
                done = 1;
                break;
            }

            if (h->nlmsg_type == NLMSG_DONE) {
                done = 1;
                break;
            }

            if (h->nlmsg_type == RTM_NEWQDISC)
                found |= tc__parse_qdisc_msg(h, ifindex, out);
        }
    }

    if (!found) {
        errno = ENOENT;
        return -1;
    }

    return 0;
}
