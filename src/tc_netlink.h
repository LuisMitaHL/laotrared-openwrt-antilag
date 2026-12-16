/*
 * tc_netlink.h  –  Standalone CAKE qdisc management via raw NETLINK_ROUTE
 *
 * Provides two layers of functionality:
 *
 *  1. RUNTIME rate control  – tc_cake_set_bandwidth()
 *     Fast in-place bandwidth adjustment; called thousands of times per day.
 *     Uses a single persistent socket, no fork/exec.
 *
 *  2. LIFECYCLE setup/teardown  – tc_dl_setup() / tc_ul_setup() / …
 *     Creates and destroys the full CAKE + IFB plumbing at daemon
 *     start/stop, replacing what SQM scripts previously did:
 *
 *       DL path:
 *         ip link add ifb-wan type ifb
 *         ip link set ifb-wan up
 *         tc qdisc add dev ifb-wan  root cake bandwidth <X>kbit [opts]
 *         tc qdisc add dev wan      ingress
 *         tc filter add dev wan     parent ffff: matchall \
 *                                     action mirred egress redirect dev ifb-wan
 *
 *       UL path:
 *         tc qdisc add dev wan root cake bandwidth <X>kbit [opts]
 *
 * Dependencies: standard C library + Linux kernel headers only.
 * No libnl, no libnl-tiny, no tc binary at runtime, no sqm-scripts.
 */

#ifndef TC_NETLINK_H
#define TC_NETLINK_H

#include <stdint.h>

/* ── CAKE mode constants ────────────────────────────────────────
 *
 * These are defined as enum values in linux/pkt_sched.h (kernel 4.19+).
 * Do NOT redefine them here with #define – the compiler rejects a macro
 * redefinition of an enum member name ("expected identifier before
 * numeric constant").
 *
 * Values for reference (pass as plain integers to cake_qdisc_opts_t):
 *
 *   Diffserv / tin structure (cake_diffserv):
 *     CAKE_DIFFSERV_DIFFSERV3  = 0  (deprecated 3-tin)
 *     CAKE_DIFFSERV_DIFFSERV4  = 1  (bulk/streaming/video/voice) ← default
 *     CAKE_DIFFSERV_DIFFSERV8  = 2  (8-tin CS0–CS7)
 *     CAKE_DIFFSERV_BESTEFFORT = 3  (single tin)
 *     CAKE_DIFFSERV_PRECEDENCE = 4  (legacy IP precedence)
 *
 *   Flow isolation (cake_flow_mode):
 *     CAKE_FLOW_NONE     = 0
 *     CAKE_FLOW_SRC_IP   = 1
 *     CAKE_FLOW_DST_IP   = 2
 *     CAKE_FLOW_HOSTS    = 3
 *     CAKE_FLOW_FLOWS    = 4
 *     CAKE_FLOW_DUAL_SRC = 5
 *     CAKE_FLOW_DUAL_DST = 6
 *     CAKE_FLOW_TRIPLE   = 7  ← default (src+dst host + 5-tuple)
 *
 *   ATM/PTM compensation (cake_atm):
 *     CAKE_ATM_NONE = 0  ← default
 *     CAKE_ATM_ATM  = 1  (48-byte cell rounding, ADSL)
 *     CAKE_ATM_PTM  = 2  (64-byte expansion, VDSL2)
 *
 *   ACK filter (cake_ack_filter):
 *     CAKE_ACK_NONE       = 0  ← default
 *     CAKE_ACK_FILTER     = 1
 *     CAKE_ACK_AGGRESSIVE = 2
 */

/* ── CAKE qdisc creation options ────────────────────────────── */

/*
 * cake_qdisc_opts_t – options for tc_dl_setup / tc_ul_setup.
 *
 * These mirror the flags accepted by `tc qdisc add … cake …`.
 * All fields use CAKE's own defaults when left at 0 / INT32_MIN.
 */
typedef struct {
    /*
     * overhead – per-packet byte overhead added before rate calculation.
     *   Positive: ADSL/VDSL framing overhead (e.g. 8 for PPPoE over PTM,
     *             18 for ATM LLC).
     *   Negative: unusual (strip headers).
     *   INT32_MIN: omit attribute entirely → CAKE default (0).
     */
    int32_t  overhead;

    /*
     * mpu – minimum packet unit in bytes; packets shorter than this are
     * padded to mpu before rate accounting.  0 = CAKE default.
     */
    uint32_t mpu;

    /* nat – enable NAT-aware flow hashing (peek inside masquerade).
     * Strongly recommended for home routers doing SNAT. */
    uint32_t nat;

    /* wash – strip DSCP markings on egress so ISPs see unmarked traffic.
     * Set on the UL (WAN-facing) qdisc; typically off on the DL (IFB). */
    uint32_t wash;

    /* ingress – tell CAKE this qdisc is on an IFB / ingress path.
     * Must be set on the IFB CAKE qdisc for correct RTT estimation. */
    uint32_t ingress;

    /* ack_filter – suppress pure TCP ACKs to reclaim capacity.
     * CAKE_ACK_NONE / CAKE_ACK_FILTER / CAKE_ACK_AGGRESSIVE */
    uint32_t ack_filter;

    /* diffserv – tin structure: CAKE_DIFFSERV_* */
    uint32_t diffserv;

    /* flow_mode – isolation: CAKE_FLOW_* */
    uint32_t flow_mode;

    /* atm – cell-size compensation: CAKE_ATM_* */
    uint32_t atm;

    /* rtt_us – target RTT for AQM in microseconds.
     * 0 = CAKE default (100 ms = 100000 µs). */
    uint32_t rtt_us;

    /* split_gso – split GSO super-packets before scheduling (recommended). */
    uint32_t split_gso;

    /* memlimit_bytes – CAKE memory limit in bytes (0 = CAKE default). */
    uint32_t memlimit_bytes;

    /* try_cake_mq – try "cake_mq" first, falling back to plain "cake".
     * Used on the upload/egress root qdisc only. */
    uint32_t try_cake_mq;
} cake_qdisc_opts_t;

/* ── Opaque handle ──────────────────────────────────────────── */

/* Owns a cached NETLINK_ROUTE socket. */
typedef struct tc_nl_ctx tc_nl_ctx_t;

/* ── Socket lifecycle ───────────────────────────────────────── */

/*
 * tc_nl_open  –  open and bind a NETLINK_ROUTE socket.
 * Returns a heap-allocated handle, or NULL on failure.
 * Call once at startup.
 */
tc_nl_ctx_t *tc_nl_open(void);

/*
 * tc_nl_close  –  close the socket and free the handle.
 * Safe to call with NULL.
 */
void tc_nl_close(tc_nl_ctx_t *ctx);

/*
 * tc_nl_last_error  –  human-readable detail for the last failed operation
 * (includes kernel extended-ACK message when available).
 */
const char *tc_nl_last_error(tc_nl_ctx_t *ctx);

/* ── Per-tin runtime statistics ─────────────────────────────── */

/*
 * Statistics snapshot for one CAKE tin, decoded from the kernel's
 * TCA_CAKE_TIN_STATS_* netlink attributes (RTM_GETQDISC dump).
 */
typedef struct {
    uint64_t threshold_bps;      /* configured tin rate (share of bandwidth) */
    uint32_t sent_packets;
    uint64_t sent_bytes;
    uint32_t dropped_packets;
    uint64_t dropped_bytes;
    uint32_t ecn_packets;        /* ECN marked */
    uint64_t ecn_bytes;
    uint32_t backlog_bytes;
    uint32_t target_us;          /* AQM target */
    uint32_t interval_us;        /* AQM interval */
    uint32_t peak_delay_us;
    uint32_t avg_delay_us;
    uint32_t base_delay_us;
    uint32_t way_misses;         /* flow hash lookups */
    uint32_t way_collisions;
    uint32_t sparse_flows;
    uint32_t bulk_flows;
    uint32_t unresp_flows;       /* unresponsive flows */
} cake_tin_stats_t;

/*
 * Statistics snapshot for one CAKE qdisc, decoded from TCA_STATS2 /
 * TCA_STATS_APP (sch_cake .dump_stats).
 */
typedef struct {
    char     kind[16];           /* qdisc kind, "cake" */
    int      tin_cnt;            /* number of populated tins (0..8) */
    uint64_t sent_bytes;         /* TCA_STATS_BASIC cumulative bytes */
    uint32_t sent_packets;       /* TCA_STATS_BASIC cumulative packets */
    uint64_t capacity_bps;      /* CAKE capacity estimate */
    uint32_t memory_limit;      /* bytes */
    uint32_t memory_used;       /* bytes */
    uint32_t active_queues;
    cake_tin_stats_t tins[8];
} cake_qdisc_stats_t;

/*
 * tc_cake_get_stats  –  query live CAKE qdisc + per-tin statistics.
 *
 * Performs an RTM_GETQDISC dump filtered on <iface> and decodes the
 * kernel's per-tin statistics (equivalent of `tc -s qdisc show`).
 *
 * Returns 0 and fills *out on success.
 * Returns -1 with errno set when the interface does not exist (ENODEV)
 * or no plain "cake" qdisc is attached (ENOENT) — e.g. while the qdisc
 * is down or a foreign qdisc is installed.
 */
int tc_cake_get_stats(tc_nl_ctx_t *ctx, const char *iface,
                      cake_qdisc_stats_t *out);

/* ── Link monitor events ────────────────────────────────────── */

/*
 * Decoded RTM_NEWLINK / RTM_DELLINK event.  The daemon uses this to
 * react immediately to WAN carrier/interface changes instead of waiting
 * for the polling timer, and to rebind the ICMP socket after a
 * down/up cycle.
 */
typedef struct {
    uint32_t ifindex;
    int      if_up;      /* IFF_UP flag */
    int      carrier;    /* IFLA_CARRIER / operstate if present, else IFF_RUNNING */
    int      gone;       /* RTM_DELLINK */
    char     ifname[16];
} tc_link_event_t;

/*
 * tc_link_monitor_read – drain pending link events into events[].
 * Returns number of events decoded (0 when none / EAGAIN).
 */
int tc_link_monitor_read(int fd, tc_link_event_t *events, int max_events);

/* ── Runtime rate control ───────────────────────────────────── */

/*
 * tc_cake_set_bandwidth  –  update the CAKE root qdisc bandwidth on <iface>.
 *
 *   rate_kbps == 0  →  unlimited (CAKE rate_bps = 0 disables shaping)
 *
 * Strategy:
 *   1. RTM_NEWQDISC (change)  →  modifies existing root CAKE qdisc in-place.
 *   2. Falls back to RTM_NEWQDISC (add/create) only if step 1 returns ENOENT.
 *
 * All existing CAKE options are preserved; only TCA_CAKE_BASE_RATE64 changes.
 *
 * Returns 0 on success, -1 on error (errno set).
 */
int tc_cake_set_bandwidth(tc_nl_ctx_t *ctx,
                          const char  *iface,
                          uint32_t     rate_kbps);

/* ── Lifecycle: download path setup/teardown ────────────────── */

/*
 * tc_dl_setup  –  build the full download shaping path from scratch.
 *
 * Equivalent to:
 *   ip  link add  <ifb_if> type ifb
 *   ip  link set  <ifb_if> up
 *   tc  qdisc add dev <ifb_if>  root     cake bandwidth <rate>kbit [opts_dl]
 *   tc  qdisc add dev <wan_if>  ingress
 *   tc  filter add dev <wan_if> parent ffff: protocol all u32 match u32 0 0 \
 *                               action mirred egress redirect dev <ifb_if>
 *
 * opts_dl should have .ingress = 1 set (IFB carries ingress traffic).
 *
 * Returns 0 on success, -1 on error.
 * Idempotent: silently ignores EEXIST for the IFB interface and qdiscs.
 */
int tc_dl_setup(tc_nl_ctx_t            *ctx,
                const char             *wan_if,
                const char             *ifb_if,
                uint32_t                rate_kbps,
                const cake_qdisc_opts_t *opts_dl,
                int                    *created_ifb);

/*
 * tc_dl_teardown  –  remove the download shaping path.
 *
 * Equivalent to:
 *   tc   qdisc del dev <wan_if>  ingress
 *   tc   qdisc del dev <ifb_if>  root
 *   ip   link   del <ifb_if>
 *
 * Safe to call even if only some of the pieces exist.
 */
void tc_dl_teardown(tc_nl_ctx_t *ctx,
                    const char  *wan_if,
                    const char  *ifb_if,
                    int          delete_ifb);

/* ── Lifecycle: upload path setup/teardown ──────────────────── */

/*
 * tc_ul_setup  –  attach a CAKE root qdisc to <wan_if>.
 *
 * Equivalent to:
 *   tc qdisc add dev <wan_if> root cake bandwidth <rate>kbit [opts_ul]
 *
 * Returns 0 on success, -1 on error.
 * Idempotent: replaces an existing root qdisc (EEXIST → delete + re-add).
 */
int tc_ul_setup(tc_nl_ctx_t            *ctx,
                const char             *wan_if,
                uint32_t                rate_kbps,
                const cake_qdisc_opts_t *opts_ul);

/*
 * tc_ul_teardown  –  remove the CAKE root qdisc from <wan_if>.
 *
 * Equivalent to:
 *   tc qdisc del dev <wan_if> root
 */
void tc_ul_teardown(tc_nl_ctx_t *ctx, const char *wan_if);

/* ── Self-healing helpers ───────────────────────────────────── */

/* Returns 1 if name is an IFB device, 0 if another kind, -1 on error. */
int tc_link_is_ifb(tc_nl_ctx_t *ctx, const char *name);

/*
 * Verify the installed topology:
 * returns 1 when UL CAKE, DL CAKE and (for IFB DL) WAN ingress all exist,
 * 0 when something was removed (tc_nl_last_error explains what),
 * -1 on an interface lookup or netlink error.
 */
int tc_verify(tc_nl_ctx_t *ctx, const char *wan_if, const char *dl_if,
              int check_ul, int check_dl);

/* Open a non-blocking NETLINK_ROUTE socket subscribed to link events. */
int tc_link_monitor_open(void);

/* Drain pending link-event messages; returns 1 if any event arrived. */
int tc_link_monitor_drain(int fd);

#endif /* TC_NETLINK_H */
