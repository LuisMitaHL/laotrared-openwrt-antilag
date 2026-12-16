/*
 * cake-autorate – C rewrite for OpenWrt
 *
 * Standalone CAKE autorate daemon: no SQM scripts required.
 *
 * Two instance modes (per UCI section, `option mode`):
 *   dynamic – adaptive OWD-driven shaping, run as a procd daemon
 *   static  – fixed target rate, no reflectors/live changes, applied
 *             one-shot at service start and by the iface hotplug hook
 *
 * Lifecycle managed entirely in-process via tc_netlink.c:
 *   Startup  → tc_dl_setup() + tc_ul_setup()   (creates IFB, qdiscs, filters)
 *   Runtime  → tc_cake_set_bandwidth()          (adjusts rates in-place)
 *   Shutdown → tc_dl_teardown() + tc_ul_teardown() (removes all TC objects)
 *
 * Subcommands:
 *   antilag run   <section>  adaptive daemon (dynamic instances)
 *   antilag apply <section>  one-shot install of a static instance
 *   antilag stop  <section>  tear down an instance's qdiscs
 *
 * Algorithm mirrors cake-autorate.sh:
 *   • ICMP ping via raw IPv4 socket (in-process, no external pinger binary)
 *     – ping_type 0: ICMP Echo (type 8/0) – RTT/2, symmetric assumption
 *     – ping_type 1: ICMP Timestamp (type 13/14) – true per-direction OWD
 *   • Rate monitor via /sys/class/net polling
 *   • OWD EWMA baseline + delta sliding window for bufferbloat detection
 *   • Reflector health monitoring with automatic replacement
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <syslog.h>
#include <time.h>
#include <limits.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <sys/utsname.h>
#include <linux/filter.h>

#include <libubox/uloop.h>
#include <libubox/blobmsg.h>

#include "config.h"
#include "control.h"
#include "records.h"
#include "history.h"
#include "instance_lock.h"
#include "rate_monitor.h"
#include "tcp_census.h"
#include "tcp_tc.h"
#include "tc_netlink.h"
#include "ubus_status.h"

/* ────────────────────────────────────────────────────────────── */
/*  Constants                                                     */
/* ────────────────────────────────────────────────────────────── */
#define DIR_DL 0
#define DIR_UL 1

#ifndef ANTILAG_VERSION
#define ANTILAG_VERSION "1.0.0"
#endif

#ifndef ANTILAG_TC_BPF_OBJ
#define ANTILAG_TC_BPF_OBJ "/usr/lib/bpf/antilag_tc.o"
#endif

#define LOAD_IDLE 0
#define LOAD_LOW  1
#define LOAD_HIGH 2
#define LOAD_BB   3  /* bufferbloat */

#define STATE_RUNNING 0
#define STATE_IDLE    1
#define STATE_STALL   2
#define STATE_WAITING 3

/* Hard cap on the misbehaving-detection window (offences[] array size). */
#define MAX_OFFENCE_WINDOW 64

/* ────────────────────────────────────────────────────────────── */
/*  ICMP type 13/14 (Timestamp) definitions                       */
/* ────────────────────────────────────────────────────────────── */

/* Guard: some older OpenWrt SDK header snapshots omit these. */
#ifndef ICMP_TIMESTAMP
#define ICMP_TIMESTAMP      13
#define ICMP_TIMESTAMPREPLY 14
#endif

/*
 * ICMP Timestamp wire format (RFC 792).
 * All timestamp fields are milliseconds since midnight UT, big-endian.
 * Follows the standard icmphdr (8 bytes).
 */
struct icmp_ts_body {
    uint32_t originate;  /* sender's transmit time (echoed back by reflector) */
    uint32_t receive;    /* reflector receive time  (0 in request)             */
    uint32_t transmit;   /* reflector transmit time (0 in request)             */
};

/* Milliseconds per day – timestamp wraps at this value */
#define MS_PER_DAY 86400000UL

/*
 * PING_SEQ_RING – sequence number ring for correlating type-13 replies.
 *
 * For ICMP echo we embed a monotonic timestamp directly in the payload.
 * For ICMP timestamp the 32-bit originate field holds ms-since-midnight,
 * which is too coarse and doesn't encode reflector index.  Instead we
 * store per-sequence metadata here, keyed by (seq % PING_SEQ_RING).
 *
 * With pings every ~50 ms and max RTT < 2 s we have ≤40 in-flight pings;
 * 256 slots provides a comfortable safety margin before wrap collision.
 */
#define PING_SEQ_RING 256

typedef struct {
    int64_t  t_sent_us;      /* monotonic µs at send time (for RTT if needed) */
    uint32_t originate_ms;   /* ms-since-midnight sent in originate field      */
    int      reflector_idx;  /* which active reflector this ping was sent to   */
    uint16_t seq;            /* sequence stored in this slot (wrap guard)      */
    int      active;         /* slot holds an outstanding ping                 */
} ping_seq_slot_t;

/* ────────────────────────────────────────────────────────────── */
/*  Per-reflector runtime state                                   */
/* ────────────────────────────────────────────────────────────── */
typedef struct {
    char    addr[64];
    uint32_t addr_be;
    int     baseline_valid;
    int64_t dl_owd_baseline_us;
    int64_t ul_owd_baseline_us;
    int64_t dl_owd_delta_ewma_us;
    int64_t ul_owd_delta_ewma_us;
    int64_t last_response_us;        /* 0 = no response yet */
    uint32_t replies;                /* valid ping replies processed */
    uint32_t missed;                 /* health checks missing deadline */
    int     offences[MAX_OFFENCE_WINDOW];
    int     offences_idx;
    int     sum_offences;
} reflector_t;

typedef struct {
    int     valid;
    int64_t dl_owd_baseline_us;
    int64_t ul_owd_baseline_us;
    int64_t dl_owd_delta_ewma_us;
    int64_t ul_owd_delta_ewma_us;
} retained_reflector_t;

/* ────────────────────────────────────────────────────────────── */
/*  Global application state                                      */
/* ────────────────────────────────────────────────────────────── */
typedef struct {
    cake_config_t   cfg;
    rate_monitor_t  rm;
    tc_nl_ctx_t    *tc_nl;

    /* TCP/TC observation + policy state */
    tcp_tc_t       *tcp_tc;
    tcp_tc_stats_t  tcp_tc_stats;
    int             tcp_tc_blamed;      /* -1 = fail closed/none, 0 = DL, 1 = UL */
    char            tcp_tc_error[160];

    /* Shaper rates (kbps) */
    uint32_t shaper_rate_kbps[2];
    uint32_t last_shaper_rate_kbps[2];

    /* Achieved rates */
    uint32_t achieved_rate_kbps[2];
    int      achieved_rate_updated[2];

    /* Kernel CAKE byte-counter sampling for achieved rates */
    uint64_t cake_prev_sent_bytes[2];
    int64_t  cake_prev_sent_us[2];
    int      cake_prev_sent_valid[2];

    /* Load classification */
    int      load_condition[2];
    int      bufferbloat_detected[2];
    int64_t  t_last_bufferbloat_us[2];
    int64_t  t_last_decay_us[2];

    /* OWD sliding window (allocated to cfg.bufferbloat_detection_window) */
    int     *dl_delays;
    int     *ul_delays;
    int64_t *dl_owd_deltas_us;
    int64_t *ul_owd_deltas_us;
    int      delays_idx;
    int      delays_fill;
    int64_t  sum_dl_delays;
    int64_t  sum_ul_delays;
    int64_t  sum_dl_owd_deltas_us;
    int64_t  sum_ul_owd_deltas_us;
    int64_t  avg_owd_delta_us[2];

    /* Reflectors */
    reflector_t reflectors[MAX_REFLECTORS];
    int         no_active_reflectors;  /* = min(cfg.no_pingers, cfg.no_reflectors) */
    int         pool_order[MAX_REFLECTORS];
    int         pool_n;
    retained_reflector_t retained[MAX_REFLECTORS];
    int64_t     t_last_replacement_us;
    int64_t     t_last_comparison_us;
    int64_t     t_last_reflector_health_us;
    int64_t     global_last_response_us;
    uint32_t    reflector_replacements;

    /* Integrated ICMP pinger (IPv4 raw socket) */
    int               icmp_sock;
    struct uloop_fd   icmp_ufd;
    struct uloop_timeout ping_timer;
    uint16_t          ping_id;
    uint16_t          ping_seq;
    int               ping_rr_idx;  /* round-robin reflector index */

    /* Per-sequence state for ICMP timestamp mode (type 13) */
    ping_seq_slot_t   ping_seq_ring[PING_SEQ_RING];

    /* Timers */
    struct uloop_timeout rate_timer;
    struct uloop_timeout health_timer;

    /* State machine */
    int main_state;

    /* Ping response interval (µs): ping_interval / no_pingers */
    int64_t ping_response_interval_us;

    /* Packet-size derived compensation and deadline-driven timers */
    uint32_t max_wire_bits[2];
    int64_t  comp_delay_thr_us[2];
    int64_t  comp_up_thr_us[2];
    int64_t  comp_down_thr_us[2];
    int64_t  monitor_interval_us;
    int64_t  t_next_ping_us;
    int64_t  t_next_rate_us;
    int64_t  t_last_start_pinger_us;
    int64_t  t_last_summary_us;
    int64_t  t_last_census_us;

    /* Idle sleep and global response timeout */
    int     global_timeout;
    int     sustained_idle;
    int64_t t_sustained_idle_us;
    int64_t t_last_idle_us;

    /* Track whether setup succeeded (for teardown) */
    int dl_setup_done;
    int ul_setup_done;
    int created_ifb;          /* 1 when this daemon created dl_if (IFB) */
    char last_error[192];     /* last lifecycle error, for status JSON */

    /* Feature: interface up/down recovery (if_up_check_interval_us) */
    struct uloop_timeout if_up_timer;
    struct uloop_timeout startup_timer;
    struct uloop_fd      link_ufd;
    int                  link_fd;
    int                  link_up;
    int                  startup_done;        /* 1 = WAN interface is currently up */
    int                  stall_fresh;    /* 1 = a ping reply was seen since the
                                          * current stall began */

    /* Status file – written every rate-monitor tick for LuCI display.
     * Per instance so multiple daemons (multi-WAN) don't collide. */
    char status_path[96];       /* /var/run/antilag-<instance>.json     */
    char status_tmp_path[104];  /* /var/run/antilag-<instance>.json.tmp */
    int64_t t_started_us;       /* monotonic start time for uptime   */

    /* Bounded live-history ring exposed to LuCI charts */
    history_t history;
} autorate_t;

/* ────────────────────────────────────────────────────────────── */
/*  Helpers                                                       */
/* ────────────────────────────────────────────────────────────── */
static int64_t now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000LL + ts.tv_nsec / 1000LL;
}

static void set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/*
 * instance_id_valid – UCI section names should already be limited to
 * [A-Za-z0-9_], but the daemon receives the section name from argv and
 * embeds it in a filesystem path.  Enforce the safe charset here so a
 * crafted value can never escape /var/run.
 */
static int instance_id_valid(const char *id)
{
    if (!id || !*id)
        return 0;
    for (const char *p = id; *p; p++) {
        char c = *p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

/* ────────────────────────────────────────────────────────────── */
/*  Static-instance state file                                    */
/*                                                                */
/*  Static instances have no daemon to remember which interfaces  */
/*  they shaped, so apply writes them to                       */
/*  /var/run/antilag-<section>.state.  stop reads that file so it */
/*  can tear the qdiscs down even after the UCI section is gone.  */
/*  Mirrors sqm-scripts' /var/run/SQM state files.                */
/* ────────────────────────────────────────────────────────────── */

static void state_path_for(const char *section, char *out, size_t n)
{
    snprintf(out, n, "/var/run/antilag-%s.state", section);
}

static void write_state_file(const cake_config_t *c,
                             int dl_active, int ul_active,
                             int created_ifb)
{
    char path[96];
    state_path_for(c->instance_id, path, sizeof(path));

    FILE *f = fopen(path, "w");
    if (!f)
        return;
    fprintf(f, "dl_if=%s\nul_if=%s\ndl_active=%d\nul_active=%d\ncreated_ifb=%d\n",
            c->dl_if, c->ul_if, dl_active ? 1 : 0, ul_active ? 1 : 0,
            created_ifb ? 1 : 0);
    fclose(f);
}

/*
 * read_state_file – load dl_if/ul_if from the per-section state file.
 * Returns 0 when at least one field was read, -1 otherwise.
 */
static int read_state_file(const char *section,
                           char *dl_if, size_t dl_n,
                           char *ul_if, size_t ul_n,
                           int *dl_active, int *ul_active,
                           int *created_ifb)
{
    char path[96];
    state_path_for(section, path, sizeof(path));

    *dl_active = 1;
    *ul_active = 1;
    *created_ifb = 1;  /* backwards-compatible with old state files */

    FILE *f = fopen(path, "r");
    if (!f)
        return -1;

    char line[128];
    int  got = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "dl_if=", 6) == 0) {
            snprintf(dl_if, dl_n, "%s", line + 6);
            /* strip trailing whitespace/newline */
            for (char *p = dl_if; *p; p++)
                if (*p == '\n' || *p == '\r' || *p == ' ' || *p == '\t') { *p = '\0'; break; }
            got++;
        } else if (strncmp(line, "ul_if=", 6) == 0) {
            snprintf(ul_if, ul_n, "%s", line + 6);
            for (char *p = ul_if; *p; p++)
                if (*p == '\n' || *p == '\r' || *p == ' ' || *p == '\t') { *p = '\0'; break; }
            got++;
        } else if (strncmp(line, "dl_active=", 10) == 0) {
            *dl_active = atoi(line + 10) ? 1 : 0;
        } else if (strncmp(line, "ul_active=", 10) == 0) {
            *ul_active = atoi(line + 10) ? 1 : 0;
        } else if (strncmp(line, "created_ifb=", 12) == 0) {
            *created_ifb = atoi(line + 12) ? 1 : 0;
        }
    }
    fclose(f);
    return got ? 0 : -1;
}

/* ────────────────────────────────────────────────────────────── */
/*  Runtime status file  (/var/run/antilag-<instance>.json)          */
/*                                                                */
/*  Written on every rate-monitor tick (~200 ms).                 */
/*  Read by the LuCI Overview widget via file.read RPC.           */
/*  Uses atomic rename(tmp→final) to avoid partial reads.         */
/* ────────────────────────────────────────────────────────────── */

static const char *load_str(int cond)
{
    switch (cond) {
        case LOAD_LOW:  return "low";
        case LOAD_HIGH: return "high";
        case LOAD_BB:   return "bufferbloat";
        default:        return "idle";
    }
}

static const char *state_str(int s)
{
    switch (s) {
        case STATE_IDLE:  return "idle";
        case STATE_STALL: return "stall";
        case STATE_WAITING: return "waiting";
        default:          return "running";
    }
}

static void reflector_baseline_avg_ms10(const autorate_t *ar,
                                        int32_t *dl_ms10, int32_t *ul_ms10)
{
    int64_t sum_dl = 0, sum_ul = 0;
    int n = 0;

    for (int i = 0; i < ar->no_active_reflectors; i++) {
        if (ar->reflectors[i].baseline_valid) {
            sum_dl += ar->reflectors[i].dl_owd_baseline_us;
            sum_ul += ar->reflectors[i].ul_owd_baseline_us;
            n++;
        }
    }

    if (n > 0) {
        *dl_ms10 = (int32_t)((sum_dl / n + 50LL) / 100LL);
        *ul_ms10 = (int32_t)((sum_ul / n + 50LL) / 100LL);
    } else {
        *dl_ms10 = 0;
        *ul_ms10 = 0;
    }
}

static void history_capture(autorate_t *ar)
{
    int32_t base_dl_ms10, base_ul_ms10;
    reflector_baseline_avg_ms10(ar, &base_dl_ms10, &base_ul_ms10);

    int32_t active = ar->no_active_reflectors;
    if (active < 0)
        active = 0;
    if (active > UINT16_MAX)
        active = UINT16_MAX;

    int32_t spare = ar->pool_n > ar->no_active_reflectors
                  ? ar->pool_n - ar->no_active_reflectors : 0;
    if (spare < 0)
        spare = 0;
    if (spare > UINT16_MAX)
        spare = UINT16_MAX;

    history_sample_t s = {
        .ts_ms = records_now_ms(),
        .shaper_dl_kbps = ar->shaper_rate_kbps[DIR_DL],
        .shaper_ul_kbps = ar->shaper_rate_kbps[DIR_UL],
        .achieved_dl_kbps = ar->achieved_rate_kbps[DIR_DL],
        .achieved_ul_kbps = ar->achieved_rate_kbps[DIR_UL],
        .baseline_dl_ms10 = base_dl_ms10,
        .baseline_ul_ms10 = base_ul_ms10,
        .delta_dl_ms10 = (int32_t)((ar->avg_owd_delta_us[DIR_DL] + 50LL) / 100LL),
        .delta_ul_ms10 = (int32_t)((ar->avg_owd_delta_us[DIR_UL] + 50LL) / 100LL),
        .load_dl = (uint8_t)ar->load_condition[DIR_DL],
        .load_ul = (uint8_t)ar->load_condition[DIR_UL],
        .bb_dl = (uint8_t)(ar->bufferbloat_detected[DIR_DL] ? 1 : 0),
        .bb_ul = (uint8_t)(ar->bufferbloat_detected[DIR_UL] ? 1 : 0),
        .active_reflectors = (uint16_t)active,
        .spare_reflectors = (uint16_t)spare,
    };
    history_add(&ar->history, &s, HISTORY_INTERVAL_MS);
}

static void cake_census_totals(const cake_qdisc_stats_t *st, int have,
                               uint32_t *capacity_bps,
                               uint64_t *mem_used, uint64_t *mem_limit,
                               uint64_t *backlog, uint64_t *drops,
                               uint64_t *ecn, uint32_t *delay_us)
{
    *capacity_bps = 0;
    *mem_used = 0;
    *mem_limit = 0;
    *backlog = 0;
    *drops = 0;
    *ecn = 0;
    *delay_us = 0;
    if (!have)
        return;
    *capacity_bps = (uint32_t)(st->capacity_bps > UINT32_MAX
                              ? UINT32_MAX : st->capacity_bps);
    *mem_used = st->memory_used;
    *mem_limit = st->memory_limit;
    for (int i = 0; i < st->tin_cnt && i < 8; i++) {
        const cake_tin_stats_t *t = &st->tins[i];
        *backlog += t->backlog_bytes;
        *drops += t->dropped_packets;
        *ecn += t->ecn_packets;
        if (t->avg_delay_us > *delay_us)
            *delay_us = t->avg_delay_us;
    }
}

static void emit_meta(autorate_t *ar)
{
    if (!ar->cfg.log_census)
        return;

    struct utsname u;
    const char *kernel = "-";
    if (uname(&u) == 0 && u.release[0])
        kernel = u.release;

    tcp_census_t tc;
    int tcp_ok = (tcp_census_collect(&tc) == 0);

    records_meta_t rec = {
        .ts_ms = records_now_ms(),
        .version = ANTILAG_VERSION,
        .kernel = kernel,
        .dl_if = ar->cfg.dl_if,
        .ul_if = ar->cfg.ul_if,
        .ping_type = ar->cfg.ping_type == 1 ? "timestamp" : "echo",
        .ping_dscp = ar->cfg.ping_dscp,
        .no_reflectors = ar->cfg.no_reflectors,
        .no_pingers = ar->cfg.no_pingers,
        .cake_overhead = ar->cfg.cake_overhead,
        .cake_mpu = ar->cfg.cake_mpu,
        .cake_diffserv = ar->cfg.cake_diffserv,
        .cake_dl_flow = ar->cfg.cake_dl_flow_mode,
        .cake_ul_flow = ar->cfg.cake_ul_flow_mode,
        .cake_rtt_us = ar->cfg.cake_rtt_us,
        .cake_memlimit = ar->cfg.cake_memlimit_bytes,
        .base_dl_kbps = ar->cfg.base_dl_shaper_rate_kbps,
        .base_ul_kbps = ar->cfg.base_ul_shaper_rate_kbps,
        .max_dl_kbps = ar->cfg.max_dl_shaper_rate_kbps,
        .max_ul_kbps = ar->cfg.max_ul_shaper_rate_kbps,
        .tcp_census = tcp_ok ? 1 : 0,
    };
    char buf[768];
    if (records_format_meta(buf, sizeof(buf), &rec) > 0)
        records_emit(1, buf);
}

static void emit_census(autorate_t *ar, int64_t now)
{
    if (!ar->cfg.log_census)
        return;

    cake_qdisc_stats_t dl = { 0 }, ul = { 0 };
    int have_dl = 0, have_ul = 0;
    if (ar->tc_nl && ar->dl_setup_done)
        have_dl = (tc_cake_get_stats(ar->tc_nl, ar->cfg.dl_if, &dl) == 0);
    if (ar->tc_nl && ar->ul_setup_done)
        have_ul = (tc_cake_get_stats(ar->tc_nl, ar->cfg.ul_if, &ul) == 0);

    tcp_census_t tc;
    int tcp_ok = (tcp_census_collect(&tc) == 0);

    int32_t base_dl_ms10 = 0, base_ul_ms10 = 0;
    reflector_baseline_avg_ms10(ar, &base_dl_ms10, &base_ul_ms10);
    int spare = ar->pool_n > ar->no_active_reflectors
              ? ar->pool_n - ar->no_active_reflectors : 0;

    records_census_t rec = {
        .ts_ms = records_now_ms(),
        .uptime_s = (now - ar->t_started_us) / 1000000LL,
        .state = state_str(ar->main_state),
        .dl_kbps = ar->shaper_rate_kbps[DIR_DL],
        .ul_kbps = ar->shaper_rate_kbps[DIR_UL],
        .achieved_dl_kbps = ar->achieved_rate_kbps[DIR_DL],
        .achieved_ul_kbps = ar->achieved_rate_kbps[DIR_UL],
        .load_dl = load_str(ar->load_condition[DIR_DL]),
        .load_ul = load_str(ar->load_condition[DIR_UL]),
        .dl_owd_ms = base_dl_ms10 / 10.0,
        .ul_owd_ms = base_ul_ms10 / 10.0,
        .dl_owd_delta_ms = ar->avg_owd_delta_us[DIR_DL] / 1000.0,
        .ul_owd_delta_ms = ar->avg_owd_delta_us[DIR_UL] / 1000.0,
        .active = ar->no_active_reflectors,
        .spare = spare,
        .replacements = ar->reflector_replacements,
        .tcp_census = tcp_ok ? 1 : 0,
        .tcp_sockets = tcp_ok ? tc.sockets : 0,
        .tcp_rtt_p50_us = tcp_ok ? tc.rtt_p50_us : 0,
        .tcp_rtt_p90_us = tcp_ok ? tc.rtt_p90_us : 0,
        .tcp_rttvar_us = tcp_ok ? tc.rttvar_avg_us : 0,
        .tcp_retrans = tcp_ok ? tc.retrans : 0,
        .tcp_unacked = tcp_ok ? tc.unacked : 0,
        .tcp_notsent_bytes = tcp_ok ? tc.notsent_bytes : 0,
        .tcp_rqueue_bytes = tcp_ok ? tc.rqueue_bytes : 0,
        .tcp_wqueue_bytes = tcp_ok ? tc.wqueue_bytes : 0,
    };
    cake_census_totals(&dl, have_dl,
                       &rec.cake_dl_capacity_bps,
                       &rec.cake_dl_mem_used, &rec.cake_dl_mem_limit,
                       &rec.cake_dl_backlog_bytes,
                       &rec.cake_dl_dropped_packets,
                       &rec.cake_dl_ecn_packets,
                       &rec.cake_dl_avg_delay_us);
    cake_census_totals(&ul, have_ul,
                       &rec.cake_ul_capacity_bps,
                       &rec.cake_ul_mem_used, &rec.cake_ul_mem_limit,
                       &rec.cake_ul_backlog_bytes,
                       &rec.cake_ul_dropped_packets,
                       &rec.cake_ul_ecn_packets,
                       &rec.cake_ul_avg_delay_us);

    char buf[2048];
    if (records_format_census(buf, sizeof(buf), &rec) > 0)
        records_emit(1, buf);
}

static void maybe_emit_census(autorate_t *ar, int64_t now)
{
    if (!ar->cfg.log_census)
        return;
    if (now - ar->t_last_census_us < 5000000LL)
        return;
    emit_census(ar, now);
    ar->t_last_census_us = now;
}

/*
 * fprint_qdisc_stats – emit live per-tin CAKE statistics as a JSON object.
 * Called for each direction (dl/ul) that has a running CAKE qdisc.
 * Preceded by a comma so it slots into the status document directly.
 */
static void fprint_qdisc_stats(FILE *f, const char *key,
                               const cake_qdisc_stats_t *st)
{
    fprintf(f,
        ",\n"
        "  \"%s\": {\n"
        "    \"kind\": \"%s\",\n"
        "    \"tin_cnt\": %d,\n"
        "    \"capacity_bps\": %llu,\n"
        "    \"memory_limit\": %u,\n"
        "    \"memory_used\": %u,\n"
        "    \"active_queues\": %u,\n"
        "    \"tins\": [\n",
        key, st->kind, st->tin_cnt,
        (unsigned long long)st->capacity_bps,
        st->memory_limit, st->memory_used, st->active_queues);

    for (int i = 0; i < st->tin_cnt; i++) {
        const cake_tin_stats_t *t = &st->tins[i];
        fprintf(f,
            "      { \"threshold_bps\": %llu, \"sent_packets\": %u, \"sent_bytes\": %llu, "
            "\"dropped_packets\": %u, \"dropped_bytes\": %llu, "
            "\"ecn_packets\": %u, \"ecn_bytes\": %llu, "
            "\"backlog_bytes\": %u, \"target_us\": %u, \"interval_us\": %u, "
            "\"peak_delay_us\": %u, \"avg_delay_us\": %u, \"base_delay_us\": %u, "
            "\"way_misses\": %u, \"way_collisions\": %u, "
            "\"sparse_flows\": %u, \"bulk_flows\": %u, \"unresp_flows\": %u }%s\n",
            (unsigned long long)t->threshold_bps,
            t->sent_packets, (unsigned long long)t->sent_bytes,
            t->dropped_packets, (unsigned long long)t->dropped_bytes,
            t->ecn_packets, (unsigned long long)t->ecn_bytes,
            t->backlog_bytes, t->target_us, t->interval_us,
            t->peak_delay_us, t->avg_delay_us, t->base_delay_us,
            t->way_misses, t->way_collisions,
            t->sparse_flows, t->bulk_flows, t->unresp_flows,
            (i + 1 < st->tin_cnt) ? "," : "");
    }

    fprintf(f, "    ]\n  }");
}

static void fprint_json_string(FILE *f, const char *s)
{
    fputc('"', f);
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            fputc('\\', f);
            fputc(c, f);
        } else if (c == '\n') {
            fputs("\\n", f);
        } else if (c == '\r') {
            fputs("\\r", f);
        } else if (c == '\t') {
            fputs("\\t", f);
        } else if (c < 0x20) {
            fprintf(f, "\\u%04x", c);
        } else {
            fputc(c, f);
        }
    }
    fputc('"', f);
}

static int tcp_tc_enabled(const autorate_t *ar)
{
    return ar->cfg.tcp_tc_shadow || ar->cfg.tcp_delay_attribution ||
           ar->cfg.ul_congest_ack_share;
}

static void fprint_tcp_tc_status(FILE *f, const autorate_t *ar)
{
    const tcp_tc_stats_t *s = &ar->tcp_tc_stats;
    const char *reason = s->reason[0] ? s->reason
        : ar->tcp_tc_error[0] ? ar->tcp_tc_error
        : tcp_tc_enabled(ar) ? "not attached" : "disabled";
    uint64_t rtt_avg = s->rtt_samples ? s->rtt_sum_us / s->rtt_samples : 0;

    fprintf(f,
        ",\n"
        "  \"tcp_tc\": {\n"
        "    \"enabled\": %d,\n"
        "    \"ok\": %d,\n"
        "    \"shadow\": %d,\n"
        "    \"delay_attribution\": %d,\n"
        "    \"ul_congest_ack_share\": %d,\n"
        "    \"ack_priority\": %u,\n"
        "    \"blamed\": \"%s\",\n"
        "    \"packets\": %llu,\n"
        "    \"bytes\": %llu,\n"
        "    \"tcp_packets\": %llu,\n"
        "    \"pure_ack_packets\": %llu,\n"
        "    \"pure_ack_bytes\": %llu,\n"
        "    \"rtt_samples\": %llu,\n"
        "    \"rtt_sum_us\": %llu,\n"
        "    \"rtt_avg_us\": %llu,\n"
        "    \"rtt_min_us\": %llu,\n"
        "    \"rtt_max_us\": %llu,\n"
        "    \"rtt_last_us\": %u,\n"
        "    \"reason\": ",
        tcp_tc_enabled(ar) ? 1 : 0, s->ok ? 1 : 0,
        ar->cfg.tcp_tc_shadow ? 1 : 0,
        ar->cfg.tcp_delay_attribution ? 1 : 0,
        ar->cfg.ul_congest_ack_share ? 1 : 0,
        s->ack_priority,
        tcp_tc_blamed_name(ar->tcp_tc_blamed),
        (unsigned long long)s->packets,
        (unsigned long long)s->bytes,
        (unsigned long long)s->tcp_packets,
        (unsigned long long)s->pure_ack_packets,
        (unsigned long long)s->pure_ack_bytes,
        (unsigned long long)s->rtt_samples,
        (unsigned long long)s->rtt_sum_us,
        (unsigned long long)rtt_avg,
        (unsigned long long)s->rtt_min_us,
        (unsigned long long)s->rtt_max_us,
        s->rtt_last_us);
    fprint_json_string(f, reason);
    fprintf(f, "\n  }");
}

static void write_status_file(autorate_t *ar)
{
    /*
     * Query live qdisc statistics from the kernel for each direction.
     * Failures (qdisc not up yet, interface gone, foreign qdisc) simply
     * omit the respective section; the widget degrades gracefully.
     */
    cake_qdisc_stats_t dl_stats = { 0 }, ul_stats = { 0 };
    int have_dl = 0, have_ul = 0;

    /*
     * Gated debug: when qdisc_stats_debug is set, log each failed
     * stats read once per failure streak (errno + tin_cnt) so a
     * future debugging session can see why per-tin tables are empty.
     * Silent by default.
     */
    static int dbg_dl_logged = 0, dbg_ul_logged = 0;

    if (ar->tc_nl && ar->dl_setup_done) {
        int dl_err = 0;
        have_dl = (tc_cake_get_stats(ar->tc_nl, ar->cfg.dl_if, &dl_stats) == 0);
        if (!have_dl)
            dl_err = errno;
        if (ar->cfg.qdisc_stats_debug && !have_dl && !dbg_dl_logged) {
            dbg_dl_logged = 1;
            errno = dl_err;
            syslog(LOG_WARNING,
                   "qdisc_stats: DL %s read failed: %m (tin_cnt=%d)",
                   ar->cfg.dl_if, dl_stats.tin_cnt);
        } else if (have_dl) {
            dbg_dl_logged = 0;
        }
    }
    if (ar->tc_nl && ar->ul_setup_done) {
        int ul_err = 0;
        have_ul = (tc_cake_get_stats(ar->tc_nl, ar->cfg.ul_if, &ul_stats) == 0);
        if (!have_ul)
            ul_err = errno;
        if (ar->cfg.qdisc_stats_debug && !have_ul && !dbg_ul_logged) {
            dbg_ul_logged = 1;
            errno = ul_err;
            syslog(LOG_WARNING,
                   "qdisc_stats: UL %s read failed: %m (tin_cnt=%d)",
                   ar->cfg.ul_if, ul_stats.tin_cnt);
        } else if (have_ul) {
            dbg_ul_logged = 0;
        }
    }

    FILE *f = fopen(ar->status_tmp_path, "w");
    if (!f)
        return;

    int64_t now_us_val = now_us();
    int64_t uptime_s   = (now_us_val - ar->t_started_us) / 1000000LL;
    long dl_owd_ms10   = (long)((ar->avg_owd_delta_us[DIR_DL] + 50LL) / 100LL);
    long ul_owd_ms10   = (long)((ar->avg_owd_delta_us[DIR_UL] + 50LL) / 100LL);
    int spare = ar->pool_n > ar->no_active_reflectors
              ? ar->pool_n - ar->no_active_reflectors : 0;
    long long global_last_ms = (ar->global_last_response_us > 0 &&
                                now_us_val > ar->global_last_response_us)
        ? (long long)((now_us_val - ar->global_last_response_us) / 1000LL) : 0;

    fprintf(f,
        "{\n"
        "  \"instance\": \"%s\",\n"
        "  \"mode\": \"dynamic\",\n"
        "  \"state\": \"%s\",\n"
        "  \"link_up\": %d,\n"
        "  \"dl_if\": \"%s\",\n"
        "  \"ul_if\": \"%s\",\n"
        "  \"shaper_dl_kbps\": %u,\n"
        "  \"shaper_ul_kbps\": %u,\n"
        "  \"achieved_dl_kbps\": %u,\n"
        "  \"achieved_ul_kbps\": %u,\n"
        "  \"load_dl\": \"%s\",\n"
        "  \"load_ul\": \"%s\",\n"
        "  \"bb_dl\": %d,\n"
        "  \"bb_ul\": %d,\n"
        "  \"avg_owd_dl_ms10\": %ld,\n"
        "  \"avg_owd_ul_ms10\": %ld,\n"
        "  \"active_reflectors\": %d,\n"
        "  \"spare_reflectors\": %d,\n"
        "  \"global_timeout\": %d,\n"
        "  \"global_response_seen\": %d,\n"
        "  \"global_last_response_ms\": %lld,\n"
        "  \"reflector_replacements\": %u,\n"
        "  \"ping_type\": \"%s\",\n"
        "  \"ping_dscp\": %d,\n"
        "  \"uptime_s\": %lld,\n",
        ar->cfg.instance_id,
        state_str(ar->main_state),
        ar->link_up,
        ar->cfg.dl_if,
        ar->cfg.ul_if,
        ar->shaper_rate_kbps[DIR_DL],
        ar->shaper_rate_kbps[DIR_UL],
        ar->achieved_rate_kbps[DIR_DL],
        ar->achieved_rate_kbps[DIR_UL],
        load_str(ar->load_condition[DIR_DL]),
        load_str(ar->load_condition[DIR_UL]),
        ar->bufferbloat_detected[DIR_DL],
        ar->bufferbloat_detected[DIR_UL],
        dl_owd_ms10,
        ul_owd_ms10,
        ar->no_active_reflectors,
        spare,
        ar->global_timeout,
        ar->global_last_response_us > 0 ? 1 : 0,
        global_last_ms,
        ar->reflector_replacements,
        ar->cfg.ping_type == 1 ? "timestamp" : "echo",
        ar->cfg.ping_dscp,
        (long long)uptime_s
    );
    fprintf(f, "  \"error\": ");
    fprint_json_string(f, ar->last_error);
    fprintf(f, ",\n  \"reflectors\": [\n");
    for (int i = 0; i < ar->no_active_reflectors; i++) {
        const reflector_t *r = &ar->reflectors[i];
        long long last_ms = (r->last_response_us > 0 &&
                             now_us_val > r->last_response_us)
            ? (long long)((now_us_val - r->last_response_us) / 1000LL) : 0;
        fprintf(f, "    { \"address\": ");
        fprint_json_string(f, r->addr);
        fprintf(f,
            ", \"valid\": %d, \"dl_baseline_us\": %lld, "
            "\"ul_baseline_us\": %lld, \"dl_delta_ewma_us\": %lld, "
            "\"ul_delta_ewma_us\": %lld, \"offences\": %d, "
            "\"replies\": %u, \"missed\": %u, "
            "\"responded\": %d, \"last_response_ms\": %lld }%s\n",
            r->baseline_valid,
            (long long)r->dl_owd_baseline_us,
            (long long)r->ul_owd_baseline_us,
            (long long)r->dl_owd_delta_ewma_us,
            (long long)r->ul_owd_delta_ewma_us,
            r->sum_offences, r->replies, r->missed,
            r->last_response_us > 0 ? 1 : 0, last_ms,
            (i + 1 < ar->no_active_reflectors) ? "," : "");
    }
    fprintf(f, "  ],\n  \"history\": [\n");

    size_t hcount = history_count(&ar->history);
    for (size_t i = 0; i < hcount; i++) {
        const history_sample_t *s = history_at(&ar->history, i);
        fprintf(f,
            "    { \"ts_ms\": %lld, \"shaper_dl_kbps\": %u, "
            "\"shaper_ul_kbps\": %u, \"achieved_dl_kbps\": %u, "
            "\"achieved_ul_kbps\": %u, \"baseline_dl_ms10\": %d, "
            "\"baseline_ul_ms10\": %d, \"delta_dl_ms10\": %d, "
            "\"delta_ul_ms10\": %d, \"load_dl\": \"%s\", "
            "\"load_ul\": \"%s\", \"bb_dl\": %u, \"bb_ul\": %u, "
            "\"active_reflectors\": %u, \"spare_reflectors\": %u }%s\n",
            (long long)s->ts_ms, s->shaper_dl_kbps, s->shaper_ul_kbps,
            s->achieved_dl_kbps, s->achieved_ul_kbps,
            s->baseline_dl_ms10, s->baseline_ul_ms10,
            s->delta_dl_ms10, s->delta_ul_ms10,
            history_load_name(s->load_dl), history_load_name(s->load_ul),
            s->bb_dl, s->bb_ul, s->active_reflectors, s->spare_reflectors,
            (i + 1 < hcount) ? "," : "");
    }
    fprintf(f, "  ]\n");

    if (have_dl)
        fprint_qdisc_stats(f, "cake_dl", &dl_stats);
    if (have_ul)
        fprint_qdisc_stats(f, "cake_ul", &ul_stats);

    fprint_tcp_tc_status(f, ar);

    fprintf(f, "\n}\n");

    fclose(f);
    rename(ar->status_tmp_path, ar->status_path);
}

/*
 * fill_ubus_status – payload for `ubus call antilag.<instance> status`.
 * Mirrors the JSON status document, with nested per-direction tables and
 * live CAKE qdisc statistics when the qdisc is reachable.
 */
static void ubus_add_tins(struct blob_buf *b, const cake_qdisc_stats_t *st)
{
    void *tins = blobmsg_open_array(b, "tins");
    for (int i = 0; i < st->tin_cnt; i++) {
        const cake_tin_stats_t *t = &st->tins[i];
        void *tin = blobmsg_open_table(b, NULL);
        blobmsg_add_u64(b, "threshold_bps", t->threshold_bps);
        blobmsg_add_u32(b, "sent_packets", t->sent_packets);
        blobmsg_add_u64(b, "sent_bytes", t->sent_bytes);
        blobmsg_add_u32(b, "dropped_packets", t->dropped_packets);
        blobmsg_add_u64(b, "dropped_bytes", t->dropped_bytes);
        blobmsg_add_u32(b, "ecn_packets", t->ecn_packets);
        blobmsg_add_u64(b, "ecn_bytes", t->ecn_bytes);
        blobmsg_add_u32(b, "backlog_bytes", t->backlog_bytes);
        blobmsg_add_u32(b, "target_us", t->target_us);
        blobmsg_add_u32(b, "interval_us", t->interval_us);
        blobmsg_add_u32(b, "peak_delay_us", t->peak_delay_us);
        blobmsg_add_u32(b, "avg_delay_us", t->avg_delay_us);
        blobmsg_add_u32(b, "base_delay_us", t->base_delay_us);
        blobmsg_add_u32(b, "way_misses", t->way_misses);
        blobmsg_add_u32(b, "way_collisions", t->way_collisions);
        blobmsg_add_u32(b, "sparse_flows", t->sparse_flows);
        blobmsg_add_u32(b, "bulk_flows", t->bulk_flows);
        blobmsg_add_u32(b, "unresp_flows", t->unresp_flows);
        blobmsg_close_table(b, tin);
    }
    blobmsg_close_array(b, tins);
}

static void ubus_add_dir(struct blob_buf *b, const char *name, autorate_t *ar,
                         int dir, const cake_qdisc_stats_t *st, int have_st)
{
    const cake_config_t *c = &ar->cfg;
    void *t = blobmsg_open_table(b, name);

    blobmsg_add_string(b, "interface", dir == DIR_DL ? c->dl_if : c->ul_if);
    blobmsg_add_u8(b, "adjust",
                   dir == DIR_DL ? c->adjust_dl_shaper_rate
                                 : c->adjust_ul_shaper_rate);
    blobmsg_add_string(b, "qdisc", have_st ? st->kind : "");
    blobmsg_add_u32(b, "shaper_kbps", ar->shaper_rate_kbps[dir]);
    blobmsg_add_u32(b, "achieved_kbps", ar->achieved_rate_kbps[dir]);
    blobmsg_add_u32(b, "min_kbps",
                    dir == DIR_DL ? c->min_dl_shaper_rate_kbps
                                  : c->min_ul_shaper_rate_kbps);
    blobmsg_add_u32(b, "base_kbps",
                    dir == DIR_DL ? c->base_dl_shaper_rate_kbps
                                  : c->base_ul_shaper_rate_kbps);
    blobmsg_add_u32(b, "max_kbps",
                    dir == DIR_DL ? c->max_dl_shaper_rate_kbps
                                  : c->max_ul_shaper_rate_kbps);
    blobmsg_add_string(b, "load", load_str(ar->load_condition[dir]));
    blobmsg_add_u8(b, "bufferbloat", ar->bufferbloat_detected[dir]);
    blobmsg_add_u64(b, "avg_owd_delta_us",
                    (uint64_t)ar->avg_owd_delta_us[dir]);
    blobmsg_add_u64(b, "delay_thr_us",
                    (uint64_t)ar->comp_delay_thr_us[dir]);
    blobmsg_add_u64(b, "max_adjust_up_thr_us",
                    (uint64_t)ar->comp_up_thr_us[dir]);
    blobmsg_add_u64(b, "max_adjust_down_thr_us",
                    (uint64_t)ar->comp_down_thr_us[dir]);
    if (have_st) {
        blobmsg_add_u64(b, "capacity_bps", st->capacity_bps);
        blobmsg_add_u32(b, "memory_limit", st->memory_limit);
        blobmsg_add_u32(b, "memory_used", st->memory_used);
        blobmsg_add_u32(b, "active_queues", st->active_queues);
        ubus_add_tins(b, st);
    }
    blobmsg_close_table(b, t);
}

static void ubus_add_tcp_tc(struct blob_buf *b, const autorate_t *ar)
{
    const tcp_tc_stats_t *s = &ar->tcp_tc_stats;
    const char *reason = s->reason[0] ? s->reason
        : ar->tcp_tc_error[0] ? ar->tcp_tc_error
        : tcp_tc_enabled(ar) ? "not attached" : "disabled";
    uint64_t rtt_avg = s->rtt_samples ? s->rtt_sum_us / s->rtt_samples : 0;

    void *t = blobmsg_open_table(b, "tcp_tc");
    blobmsg_add_u8(b, "enabled", tcp_tc_enabled(ar) ? 1 : 0);
    blobmsg_add_u8(b, "ok", s->ok ? 1 : 0);
    blobmsg_add_u8(b, "shadow", ar->cfg.tcp_tc_shadow ? 1 : 0);
    blobmsg_add_u8(b, "delay_attribution",
                   ar->cfg.tcp_delay_attribution ? 1 : 0);
    blobmsg_add_u8(b, "ul_congest_ack_share",
                   ar->cfg.ul_congest_ack_share ? 1 : 0);
    blobmsg_add_u32(b, "ack_priority", s->ack_priority);
    blobmsg_add_string(b, "blamed", tcp_tc_blamed_name(ar->tcp_tc_blamed));
    blobmsg_add_u64(b, "packets", s->packets);
    blobmsg_add_u64(b, "bytes", s->bytes);
    blobmsg_add_u64(b, "tcp_packets", s->tcp_packets);
    blobmsg_add_u64(b, "pure_ack_packets", s->pure_ack_packets);
    blobmsg_add_u64(b, "pure_ack_bytes", s->pure_ack_bytes);
    blobmsg_add_u64(b, "rtt_samples", s->rtt_samples);
    blobmsg_add_u64(b, "rtt_sum_us", s->rtt_sum_us);
    blobmsg_add_u64(b, "rtt_avg_us", rtt_avg);
    blobmsg_add_u64(b, "rtt_min_us", s->rtt_min_us);
    blobmsg_add_u64(b, "rtt_max_us", s->rtt_max_us);
    blobmsg_add_u32(b, "rtt_last_us", s->rtt_last_us);
    blobmsg_add_string(b, "reason", reason);
    blobmsg_close_table(b, t);
}

static int fill_ubus_status(struct blob_buf *b, void *priv)
{
    autorate_t *ar = priv;
    cake_qdisc_stats_t dl_stats = { 0 }, ul_stats = { 0 };
    int have_dl = 0, have_ul = 0;

    if (ar->tc_nl && ar->dl_setup_done)
        have_dl = tc_cake_get_stats(ar->tc_nl, ar->cfg.dl_if, &dl_stats) == 0;
    if (ar->tc_nl && ar->ul_setup_done)
        have_ul = tc_cake_get_stats(ar->tc_nl, ar->cfg.ul_if, &ul_stats) == 0;

    int64_t t_now = now_us();
    int64_t uptime_s = (t_now - ar->t_started_us) / 1000000LL;
    long dl_owd_ms10 = (long)((ar->avg_owd_delta_us[DIR_DL] + 50LL) / 100LL);
    long ul_owd_ms10 = (long)((ar->avg_owd_delta_us[DIR_UL] + 50LL) / 100LL);
    int spare = ar->pool_n > ar->no_active_reflectors
              ? ar->pool_n - ar->no_active_reflectors : 0;

    blobmsg_add_string(b, "instance", ar->cfg.instance_id);
    blobmsg_add_string(b, "mode", "dynamic");
    blobmsg_add_string(b, "state", state_str(ar->main_state));
    blobmsg_add_u8(b, "link_up", ar->link_up);
    blobmsg_add_string(b, "dl_if", ar->cfg.dl_if);
    blobmsg_add_string(b, "ul_if", ar->cfg.ul_if);
    blobmsg_add_u32(b, "shaper_dl_kbps", ar->shaper_rate_kbps[DIR_DL]);
    blobmsg_add_u32(b, "shaper_ul_kbps", ar->shaper_rate_kbps[DIR_UL]);
    blobmsg_add_u32(b, "achieved_dl_kbps", ar->achieved_rate_kbps[DIR_DL]);
    blobmsg_add_u32(b, "achieved_ul_kbps", ar->achieved_rate_kbps[DIR_UL]);
    blobmsg_add_string(b, "load_dl", load_str(ar->load_condition[DIR_DL]));
    blobmsg_add_string(b, "load_ul", load_str(ar->load_condition[DIR_UL]));
    blobmsg_add_u8(b, "bb_dl", ar->bufferbloat_detected[DIR_DL]);
    blobmsg_add_u8(b, "bb_ul", ar->bufferbloat_detected[DIR_UL]);
    blobmsg_add_u64(b, "avg_owd_dl_ms10", (uint64_t)(int64_t)dl_owd_ms10);
    blobmsg_add_u64(b, "avg_owd_ul_ms10", (uint64_t)(int64_t)ul_owd_ms10);
    blobmsg_add_u32(b, "active_reflectors", (uint32_t)ar->no_active_reflectors);
    blobmsg_add_u32(b, "spare_reflectors", (uint32_t)spare);
    blobmsg_add_u8(b, "global_timeout", ar->global_timeout ? 1 : 0);
    blobmsg_add_u8(b, "global_response_seen",
                   ar->global_last_response_us > 0 ? 1 : 0);
    blobmsg_add_u64(b, "global_last_response_ms",
                    ar->global_last_response_us > 0 &&
                    t_now > ar->global_last_response_us
                    ? (uint64_t)((t_now - ar->global_last_response_us) / 1000)
                    : 0);
    blobmsg_add_u32(b, "reflector_replacements",
                    ar->reflector_replacements);
    blobmsg_add_u64(b, "uptime_s", (uint64_t)(uptime_s > 0 ? uptime_s : 0));
    blobmsg_add_string(b, "error", ar->last_error);
    blobmsg_add_string(b, "ping_type",
                       ar->cfg.ping_type == 1 ? "timestamp" : "echo");
    blobmsg_add_u32(b, "ping_dscp", (uint32_t)ar->cfg.ping_dscp);

    ubus_add_dir(b, "download", ar, DIR_DL, &dl_stats, have_dl);
    ubus_add_dir(b, "upload", ar, DIR_UL, &ul_stats, have_ul);

    void *arr = blobmsg_open_array(b, "reflectors");
    for (int i = 0; i < ar->no_active_reflectors; i++) {
        const reflector_t *r = &ar->reflectors[i];
        void *rt = blobmsg_open_table(b, NULL);
        blobmsg_add_string(b, "address", r->addr);
        blobmsg_add_u8(b, "valid", r->baseline_valid);
        blobmsg_add_u64(b, "dl_baseline_us",
                        (uint64_t)r->dl_owd_baseline_us);
        blobmsg_add_u64(b, "ul_baseline_us",
                        (uint64_t)r->ul_owd_baseline_us);
        blobmsg_add_u64(b, "dl_delta_ewma_us",
                        (uint64_t)r->dl_owd_delta_ewma_us);
        blobmsg_add_u64(b, "ul_delta_ewma_us",
                        (uint64_t)r->ul_owd_delta_ewma_us);
        blobmsg_add_u32(b, "offences", (uint32_t)r->sum_offences);
        blobmsg_add_u32(b, "replies", r->replies);
        blobmsg_add_u32(b, "missed", r->missed);
        blobmsg_add_u8(b, "responded", r->last_response_us > 0 ? 1 : 0);
        blobmsg_add_u32(b, "last_response_ms",
                        r->last_response_us > 0 && t_now > r->last_response_us
                        ? (uint32_t)((t_now - r->last_response_us) / 1000)
                        : 0);
        blobmsg_close_table(b, rt);
    }
    blobmsg_close_array(b, arr);

    size_t hcount = history_count(&ar->history);
    void *harr = blobmsg_open_array(b, "history");
    for (size_t i = 0; i < hcount; i++) {
        const history_sample_t *s = history_at(&ar->history, i);
        void *ht = blobmsg_open_table(b, NULL);
        blobmsg_add_u64(b, "ts_ms", (uint64_t)s->ts_ms);
        blobmsg_add_u32(b, "shaper_dl_kbps", s->shaper_dl_kbps);
        blobmsg_add_u32(b, "shaper_ul_kbps", s->shaper_ul_kbps);
        blobmsg_add_u32(b, "achieved_dl_kbps", s->achieved_dl_kbps);
        blobmsg_add_u32(b, "achieved_ul_kbps", s->achieved_ul_kbps);
        blobmsg_add_u32(b, "baseline_dl_ms10",
                        (uint32_t)s->baseline_dl_ms10);
        blobmsg_add_u32(b, "baseline_ul_ms10",
                        (uint32_t)s->baseline_ul_ms10);
        blobmsg_add_u32(b, "delta_dl_ms10", (uint32_t)s->delta_dl_ms10);
        blobmsg_add_u32(b, "delta_ul_ms10", (uint32_t)s->delta_ul_ms10);
        blobmsg_add_string(b, "load_dl", history_load_name(s->load_dl));
        blobmsg_add_string(b, "load_ul", history_load_name(s->load_ul));
        blobmsg_add_u8(b, "bb_dl", s->bb_dl);
        blobmsg_add_u8(b, "bb_ul", s->bb_ul);
        blobmsg_add_u32(b, "active_reflectors", s->active_reflectors);
        blobmsg_add_u32(b, "spare_reflectors", s->spare_reflectors);
        blobmsg_close_table(b, ht);
    }
    blobmsg_close_array(b, harr);
    ubus_add_tcp_tc(b, ar);
    return 0;
}

/*
 * write_static_status – minimal status document for a stateless static
 * instance.  There is no daemon to refresh it, so it contains only the
 * fixed shaper rates and which directions were installed; the LuCI
 * widget renders it as a compact "Static" block without live metrics.
 */
static void write_static_status(const cake_config_t *c, int dl_up, int ul_up)
{
    char path[96], tmp[104];
    snprintf(path, sizeof(path), "/var/run/antilag-%s.json", c->instance_id);
    snprintf(tmp,  sizeof(tmp),  "/var/run/antilag-%s.json.tmp", c->instance_id);

    FILE *f = fopen(tmp, "w");
    if (!f)
        return;

    fprintf(f,
        "{\n"
        "  \"instance\": \"%s\",\n"
        "  \"mode\": \"static\",\n"
        "  \"state\": \"static\",\n"
        "  \"link_up\": %d,\n"
        "  \"dl_if\": \"%s\",\n"
        "  \"ul_if\": \"%s\",\n"
        "  \"shaper_dl_kbps\": %u,\n"
        "  \"shaper_ul_kbps\": %u,\n"
        "  \"achieved_dl_kbps\": 0,\n"
        "  \"achieved_ul_kbps\": 0,\n"
        "  \"load_dl\": \"idle\",\n"
        "  \"load_ul\": \"idle\",\n"
        "  \"bb_dl\": 0,\n"
        "  \"bb_ul\": 0,\n"
        "  \"avg_owd_dl_ms10\": 0,\n"
        "  \"avg_owd_ul_ms10\": 0,\n"
        "  \"active_reflectors\": 0,\n"
        "  \"uptime_s\": 0,\n"
        "  \"dl_active\": %d,\n"
        "  \"ul_active\": %d\n"
        "}\n",
        c->instance_id,
        (dl_up || ul_up) ? 1 : 0,
        c->dl_if, c->ul_if,
        dl_up ? c->base_dl_shaper_rate_kbps : 0,
        ul_up ? c->base_ul_shaper_rate_kbps : 0,
        dl_up, ul_up);

    fclose(f);
    rename(tmp, path);
}

/* ────────────────────────────────────────────────────────────── */
/*  Build cake_qdisc_opts_t from config                           */
/* ────────────────────────────────────────────────────────────── */

/*
 * make_dl_opts – options for the IFB (download) CAKE qdisc.
 *
 *  .ingress = 1  tells CAKE it is on an ingress (IFB) path.
 *  .wash    = 0  we preserve DSCP on DL so the local stack still
 *               sees original markings; washing only makes sense UL.
 */
static cake_qdisc_opts_t make_dl_opts(const cake_config_t *c)
{
    cake_qdisc_opts_t o;
    memset(&o, 0, sizeof(o));
    o.overhead   = c->cake_overhead;
    o.mpu        = c->cake_mpu;
    o.nat        = c->cake_nat;
    o.wash       = 0;                 /* never wash on DL/IFB */
    o.ingress    = 1;                 /* always set for IFB   */
    o.ack_filter = 0;                 /* ACK filtering is UL-only */
    o.diffserv   = (uint32_t)c->cake_diffserv;
    o.flow_mode  = (uint32_t)c->cake_dl_flow_mode;
    o.atm        = (uint32_t)c->cake_atm;
    o.rtt_us     = c->cake_rtt_us;
    o.split_gso  = (uint32_t)c->cake_split_gso;
    o.memlimit_bytes = c->cake_memlimit_bytes;
    o.try_cake_mq = 0;                /* cake_mq is egress/root only */
    return o;
}

/*
 * make_ul_opts – options for the WAN (upload) CAKE qdisc.
 *
 *  .ingress = 0  normal egress qdisc.
 *  .wash    = per-config (strip DSCP on UL by default).
 */
static cake_qdisc_opts_t make_ul_opts(const cake_config_t *c)
{
    cake_qdisc_opts_t o;
    memset(&o, 0, sizeof(o));
    o.overhead   = c->cake_overhead;
    o.mpu        = c->cake_mpu;
    o.nat        = c->cake_nat;
    o.wash       = (uint32_t)c->cake_wash;
    o.ingress    = 0;
    o.ack_filter = (uint32_t)c->cake_ack_filter;
    o.diffserv   = (uint32_t)c->cake_diffserv;
    o.flow_mode  = (uint32_t)c->cake_ul_flow_mode;
    o.atm        = (uint32_t)c->cake_atm;
    o.rtt_us     = c->cake_rtt_us;
    o.split_gso  = (uint32_t)c->cake_split_gso;
    o.memlimit_bytes = c->cake_memlimit_bytes;
    o.try_cake_mq = (uint32_t)c->cake_mq;
    return o;
}

/* ────────────────────────────────────────────────────────────── */
/*  CAKE setup / teardown                                         */
/* ────────────────────────────────────────────────────────────── */

static void ar_clear_error(autorate_t *ar)
{
    ar->last_error[0] = '\0';
}

static void ar_set_error(autorate_t *ar, const char *fmt, ...)
{
    char buf[sizeof(ar->last_error)];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (strcmp(buf, ar->last_error) != 0) {
        snprintf(ar->last_error, sizeof(ar->last_error), "%s", buf);
        syslog(LOG_WARNING, "instance '%s': %s", ar->cfg.instance_id, buf);
    }
}

/*
 * cake_setup – create the full DL + UL CAKE plumbing.
 *
 * DL: IFB created, brought up, CAKE attached, ingress qdisc on WAN,
 *     match-all mirred redirect filter WAN→IFB.
 * UL: CAKE root qdisc attached to WAN.
 *
 * Sets ar->dl_setup_done / ul_setup_done / created_ifb so teardown can
 * undo exactly what was actually installed.
 */
static int cake_setup(autorate_t *ar)
{
    cake_config_t *c = &ar->cfg;
    int need_dl = c->adjust_dl_shaper_rate && c->dl_if[0];
    int need_ul = c->adjust_ul_shaper_rate && c->ul_if[0];
    int ok_dl = 0, ok_ul = 0;

    ar->dl_setup_done = 0;
    ar->ul_setup_done = 0;
    ar->created_ifb = 0;
    ar_clear_error(ar);

    if (!c->ul_if[0]) {
        ar_set_error(ar, "no WAN interface configured (ul_if)");
        return -1;
    }
    if (!if_nametoindex(c->ul_if)) {
        ar_set_error(ar, "WAN interface '%s' is not present", c->ul_if);
        return -1;
    }

    if (need_dl) {
        cake_qdisc_opts_t dl_opts = make_dl_opts(c);
        if (tc_dl_setup(ar->tc_nl,
                        c->ul_if,          /* WAN interface */
                        c->dl_if,          /* IFB interface */
                        ar->shaper_rate_kbps[DIR_DL],
                        &dl_opts,
                        &ar->created_ifb) < 0) {
            ar_set_error(ar, "DL setup on %s (ifb %s) failed: %s",
                         c->ul_if, c->dl_if, tc_nl_last_error(ar->tc_nl));
            return -1;
        }
        ok_dl = 1;
        ar->dl_setup_done = 1;
        ar->last_shaper_rate_kbps[DIR_DL] = ar->shaper_rate_kbps[DIR_DL];
    }

    if (need_ul) {
        cake_qdisc_opts_t ul_opts = make_ul_opts(c);
        if (tc_ul_setup(ar->tc_nl,
                        c->ul_if,
                        ar->shaper_rate_kbps[DIR_UL],
                        &ul_opts) < 0) {
            ar_set_error(ar, "UL setup on %s failed: %s",
                         c->ul_if, tc_nl_last_error(ar->tc_nl));
        } else {
            ok_ul = 1;
            ar->ul_setup_done = 1;
            ar->last_shaper_rate_kbps[DIR_UL] = ar->shaper_rate_kbps[DIR_UL];
        }
    }

    if ((need_dl || need_ul) && !ok_dl && !ok_ul) {
        if (ar->dl_setup_done) {
            tc_dl_teardown(ar->tc_nl, c->ul_if, c->dl_if, ar->created_ifb);
            ar->dl_setup_done = 0;
            ar->created_ifb = 0;
        }
        return -1;
    }
    if (ok_ul || (ok_dl && !need_ul))
        ar_clear_error(ar);

    /*
     * Attach the passive TC observer after the CAKE/clsact plumbing is
     * in place.  Failure is reported in status/ubus but never blocks
     * shaping: the ICMP/echo control loop is the always-available
     * fallback.
     */
    if (tcp_tc_enabled(ar)) {
        char err[sizeof(ar->tcp_tc_error)] = "";
        uint32_t prio = tcp_tc_ack_priority(c->cake_diffserv);
        ar->tcp_tc = tcp_tc_start(c->ul_if, ANTILAG_TC_BPF_OBJ,
                                  c->tcp_tc_shadow,
                                  c->tcp_delay_attribution,
                                  prio, c->ul_congest_ack_share,
                                  err, sizeof(err));
        memset(&ar->tcp_tc_stats, 0, sizeof(ar->tcp_tc_stats));
        ar->tcp_tc_stats.shadow = c->tcp_tc_shadow;
        ar->tcp_tc_stats.delay_attribution = c->tcp_delay_attribution;
        ar->tcp_tc_stats.ul_congest_ack_share = c->ul_congest_ack_share;
        ar->tcp_tc_stats.ack_priority = prio;
        ar->tcp_tc_blamed = -1;
        if (!ar->tcp_tc) {
            snprintf(ar->tcp_tc_error, sizeof(ar->tcp_tc_error), "%s",
                     err[0] ? err : "TC BPF setup failed");
            snprintf(ar->tcp_tc_stats.reason,
                     sizeof(ar->tcp_tc_stats.reason), "%s",
                     ar->tcp_tc_error);
            syslog(LOG_WARNING,
                   "instance '%s': TCP TC BPF unavailable on %s (echo fallback): %s",
                   ar->cfg.instance_id, c->ul_if, ar->tcp_tc_error);
        } else {
            ar->tcp_tc_error[0] = '\0';
            ar->tcp_tc_stats.ok = 1;
            snprintf(ar->tcp_tc_stats.reason,
                     sizeof(ar->tcp_tc_stats.reason), "attached");
        }
    }
    return 0;
}

/*
 * cake_teardown – remove all CAKE TC objects created by cake_setup().
 *
 * Only deletes the IFB when this daemon created it; a user-managed IFB
 * keeps its link and only our root CAKE qdisc is removed.
 */
static void cake_teardown(autorate_t *ar)
{
    cake_config_t *c = &ar->cfg;

    if (ar->tcp_tc) {
        tcp_tc_stop(ar->tcp_tc);
        ar->tcp_tc = NULL;
    }
    memset(&ar->tcp_tc_stats, 0, sizeof(ar->tcp_tc_stats));
    ar->tcp_tc_blamed = -1;
    if (tcp_tc_enabled(ar))
        snprintf(ar->tcp_tc_stats.reason,
                 sizeof(ar->tcp_tc_stats.reason), "detached");

    if (ar->dl_setup_done) {
        tc_dl_teardown(ar->tc_nl, c->ul_if, c->dl_if, ar->created_ifb);
        ar->dl_setup_done = 0;
        ar->created_ifb = 0;
    }

    if (ar->ul_setup_done) {
        tc_ul_teardown(ar->tc_nl, c->ul_if);
        ar->ul_setup_done = 0;
    }
}

/* ────────────────────────────────────────────────────────────── */
/*  Static instances – one-shot apply / stop                      */
/*                                                                */
/*  Static instances are the sqm-scripts model: a fixed target    */
/*  download/upload rate, no reflectors, no live adjustment and   */
/*  no long-running daemon.  The init script applies them at      */
/*  service start and the interface hotplug hook re-applies them  */
/*  whenever the WAN interface comes back up.                     */
/* ────────────────────────────────────────────────────────────── */

/*
 * instance_stop – remove the CAKE plumbing for a section.
 *
 * Interface names come from UCI when the section still exists, and
 * otherwise from the state file written by static_apply().  This lets
 * `stop` clean up after a section has been deleted from the config.
 * Safe to call with no qdiscs present.
 */
static int instance_stop(const char *section)
{
    cake_config_t c;
    char dl_if[MAX_IF_NAME] = "";
    char ul_if[MAX_IF_NAME] = "";
    char path[96];
    int  have = 0;
    int  dl_active = 1, ul_active = 1, created_ifb = 1;

    if (!instance_id_valid(section)) {
        syslog(LOG_ERR, "stop: invalid section name '%s'", section);
        return 1;
    }

    if (config_load(section, &c) == 0) {
        snprintf(dl_if, sizeof(dl_if), "%s", c.dl_if);
        snprintf(ul_if, sizeof(ul_if), "%s", c.ul_if);
        have = 1;
    }
    if (read_state_file(section, dl_if, sizeof(dl_if),
                        ul_if, sizeof(ul_if),
                        &dl_active, &ul_active, &created_ifb) == 0)
        have = 1;

    if (have && ul_if[0]) {
        tc_nl_ctx_t *nl = tc_nl_open();
        if (!nl) {
            syslog(LOG_ERR, "stop: netlink open failed: %m");
        } else {
            if (dl_active && dl_if[0])
                tc_dl_teardown(nl, ul_if, dl_if, created_ifb);
            if (ul_active)
                tc_ul_teardown(nl, ul_if);
            tc_nl_close(nl);
        }
    }

    snprintf(path, sizeof(path), "/var/run/antilag-%s.json", section);
    unlink(path);
    state_path_for(section, path, sizeof(path));
    unlink(path);

    return 0;
}

/*
 * static_apply – install the fixed-rate CAKE qdiscs for one static
 * instance and exit.  Idempotent: the underlying tc_dl_setup /
 * tc_ul_setup calls tolerate existing objects, so a hotplug re-apply
 * is safe.
 */
static int static_apply(const char *section)
{
    cake_config_t c;
    tc_nl_ctx_t  *nl;
    int           dl_done = 0;
    int           ul_done = 0;
    int           created_ifb = 0;

    if (!instance_id_valid(section)) {
        syslog(LOG_ERR, "apply: invalid section name '%s'", section);
        return 1;
    }

    if (config_load(section, &c) < 0) {
        syslog(LOG_ERR, "apply: cannot load config section '%s'", section);
        return 1;
    }

    /* Dynamic instances are owned by the procd daemon. */
    if (c.mode != MODE_STATIC)
        return 0;

    if (!c.enabled)
        return instance_stop(section);

    if (!c.ul_if[0]) {
        syslog(LOG_ERR, "apply: static instance '%s' has no ul_if", section);
        return 1;
    }

    char lock_path[96];
    int  lock_fd = -1;
    int  lock_rc;
    int  lock_wait_ms;
    snprintf(lock_path, sizeof(lock_path), "/var/run/antilag-%s.lock", section);
    /* On a dynamic -> static switch the old daemon may still be
     * tearing down and releasing its lock.  Wait briefly for it. */
    for (lock_wait_ms = 0; lock_wait_ms <= 2000; lock_wait_ms += 50) {
        lock_rc = instance_lock_acquire(lock_path, &lock_fd);
        if (lock_rc != 1)
            break;
        if (lock_wait_ms == 2000)
            break;
        {
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 50000000L };
            nanosleep(&ts, NULL);
        }
    }
    if (lock_rc == 1) {
        syslog(LOG_WARNING,
               "apply: instance '%s' is already active (lock %s busy)",
               section, lock_path);
        return 1;
    }
    if (lock_rc < 0) {
        syslog(LOG_ERR, "apply: cannot lock '%s': %m", lock_path);
        return 1;
    }

    nl = tc_nl_open();
    if (!nl) {
        syslog(LOG_ERR, "apply: netlink open failed: %m");
        instance_lock_release(&lock_fd);
        return 1;
    }

    if (c.dl_if[0]) {
        cake_qdisc_opts_t o = make_dl_opts(&c);
        if (tc_dl_setup(nl, c.ul_if, c.dl_if,
                        c.base_dl_shaper_rate_kbps, &o, &created_ifb) < 0)
            syslog(LOG_ERR, "apply: DL setup failed on %s (ifb %s): %m",
                   c.ul_if, c.dl_if);
        else
            dl_done = 1;
    }

    {
        cake_qdisc_opts_t o = make_ul_opts(&c);
        if (tc_ul_setup(nl, c.ul_if, c.base_ul_shaper_rate_kbps, &o) < 0)
            syslog(LOG_ERR, "apply: UL setup failed on %s: %m", c.ul_if);
        else
            ul_done = 1;
    }

    tc_nl_close(nl);

    if (!dl_done && !ul_done) {
        syslog(LOG_ERR,
               "apply: no CAKE qdisc could be installed for '%s' "
               "(interface down?)", section);
        instance_lock_release(&lock_fd);
        return 1;
    }

    write_state_file(&c, dl_done, ul_done, created_ifb);
    write_static_status(&c, dl_done, ul_done);

    syslog(LOG_INFO,
           "static shaping applied: '%s' dl=%s/%ukbps ul=%s/%ukbps",
           section,
           dl_done ? c.dl_if : "-",
           dl_done ? c.base_dl_shaper_rate_kbps : 0,
           ul_done ? c.ul_if : "-",
           ul_done ? c.base_ul_shaper_rate_kbps : 0);
    instance_lock_release(&lock_fd);
    return 0;
}

/* ────────────────────────────────────────────────────────────── */
/*  CAKE rate control                                             */
/* ────────────────────────────────────────────────────────────── */
static void clamp_shaper_rate(autorate_t *ar, int dir)
{
    uint32_t mn = (dir == DIR_DL) ? ar->cfg.min_dl_shaper_rate_kbps
                                  : ar->cfg.min_ul_shaper_rate_kbps;
    uint32_t mx = (dir == DIR_DL) ? ar->cfg.max_dl_shaper_rate_kbps
                                  : ar->cfg.max_ul_shaper_rate_kbps;
    if (ar->shaper_rate_kbps[dir] < mn) ar->shaper_rate_kbps[dir] = mn;
    if (ar->shaper_rate_kbps[dir] > mx) ar->shaper_rate_kbps[dir] = mx;
}

static void set_shaper_rate(autorate_t *ar, int dir)
{
    uint32_t rate     = ar->shaper_rate_kbps[dir];
    uint32_t old_rate = ar->last_shaper_rate_kbps[dir];

    if (rate == old_rate)
        return;

    /* Hysteresis: skip trivial changes (< 0.5%) unless hitting a rail. */
    uint32_t min_limit = (dir == DIR_DL) ? ar->cfg.min_dl_shaper_rate_kbps
                                         : ar->cfg.min_ul_shaper_rate_kbps;
    uint32_t max_limit = (dir == DIR_DL) ? ar->cfg.max_dl_shaper_rate_kbps
                                         : ar->cfg.max_ul_shaper_rate_kbps;

    uint32_t diff = (rate > old_rate) ? (rate - old_rate) : (old_rate - rate);
    uint32_t base = old_rate ? old_rate : rate;
    uint32_t threshold = base / 200;
    uint32_t floor_val = (base < 5000) ? (base / 100) : 50;
    if (threshold < floor_val) threshold = floor_val;

    if (diff < threshold && rate != min_limit && rate != max_limit)
        return;

    const char *iface  = (dir == DIR_DL) ? ar->cfg.dl_if : ar->cfg.ul_if;
    int         adjust = (dir == DIR_DL) ? ar->cfg.adjust_dl_shaper_rate
                                         : ar->cfg.adjust_ul_shaper_rate;

    if (adjust && iface[0] != '\0') {
        if (tc_cake_set_bandwidth(ar->tc_nl, iface, rate) < 0)
            return;
    }

    ar->last_shaper_rate_kbps[dir] = rate;

    if (ar->cfg.log_records) {
        char buf[256];
        records_shaper_t rec = {
            .ts_ms = records_now_ms(),
            .dir = dir,
            .iface = iface,
            .old_kbps = old_rate,
            .new_kbps = rate,
            .load = load_str(ar->load_condition[dir]),
        };
        if (records_format_shaper(buf, sizeof(buf), &rec) > 0)
            records_emit(1, buf);
    }
}

static void update_compensation(autorate_t *ar);

static void set_min_shaper_rates(autorate_t *ar)
{
    ar->shaper_rate_kbps[DIR_DL] = ar->cfg.min_dl_shaper_rate_kbps;
    ar->shaper_rate_kbps[DIR_UL] = ar->cfg.min_ul_shaper_rate_kbps;
    set_shaper_rate(ar, DIR_DL);
    set_shaper_rate(ar, DIR_UL);
    update_compensation(ar);
}

static uint32_t read_mtu(const char *ifname)
{
    char path[64], buf[16];
    snprintf(path, sizeof(path), "/sys/class/net/%s/mtu", ifname);
    FILE *f = fopen(path, "re");
    uint32_t mtu = 1500;
    if (f) {
        if (fgets(buf, sizeof(buf), f))
            mtu = (uint32_t)strtoul(buf, NULL, 10);
        fclose(f);
    }
    return mtu ? mtu : 1500;
}

static void compute_max_wire_bits(autorate_t *ar)
{
    const cake_config_t *c = &ar->cfg;
    for (int d = 0; d < 2; d++) {
        const char *ifname = (d == DIR_DL) ? c->dl_if : c->ul_if;
        ar->max_wire_bits[d] = control_max_wire_bits(
            read_mtu(ifname), c->cake_overhead, c->cake_atm);
    }
}

/* Add the serialisation delay of one full wire packet to the thresholds. */
static void update_compensation(autorate_t *ar)
{
    const cake_config_t *c = &ar->cfg;
    int64_t comp[2];

    for (int d = 0; d < 2; d++) {
        comp[d] = control_serialization_us(ar->shaper_rate_kbps[d],
                                           ar->max_wire_bits[d]);
        if (d == DIR_DL) {
            ar->comp_delay_thr_us[d] = c->dl_owd_delta_delay_thr_us + comp[d];
            ar->comp_up_thr_us[d] = c->dl_avg_owd_delta_max_adjust_up_thr_us + comp[d];
            ar->comp_down_thr_us[d] = c->dl_avg_owd_delta_max_adjust_down_thr_us + comp[d];
        } else {
            ar->comp_delay_thr_us[d] = c->ul_owd_delta_delay_thr_us + comp[d];
            ar->comp_up_thr_us[d] = c->ul_avg_owd_delta_max_adjust_up_thr_us + comp[d];
            ar->comp_down_thr_us[d] = c->ul_avg_owd_delta_max_adjust_down_thr_us + comp[d];
        }
    }

    ar->monitor_interval_us = control_monitor_interval(
        c->monitor_achieved_rates_interval_us, comp[DIR_DL], comp[DIR_UL]);
}

/* ────────────────────────────────────────────────────────────── */
/*  Rate adjustment                                               */
/* ────────────────────────────────────────────────────────────── */
static void adjust_shaper_rate(autorate_t *ar, int dir, int64_t t_now_us,
                               int skip_bb_down)
{
    cake_config_t *c    = &ar->cfg;
    uint32_t base       = (dir == DIR_DL) ? c->base_dl_shaper_rate_kbps
                                           : c->base_ul_shaper_rate_kbps;
    int64_t delay_thr    = ar->comp_delay_thr_us[dir];
    int64_t max_up_thr   = ar->comp_up_thr_us[dir];
    int64_t max_down_thr = ar->comp_down_thr_us[dir];

    switch (ar->load_condition[dir]) {

    case LOAD_BB: {
        if (skip_bb_down)
            break;
        if (t_now_us - ar->t_last_bufferbloat_us[dir] <
                c->bufferbloat_refractory_period_us)
            break;

        int64_t avg = ar->avg_owd_delta_us[dir];
        int64_t f;
        if (max_down_thr <= delay_thr) {
            f = CONTROL_FP;
        } else if (avg > delay_thr) {
            f = CONTROL_FP * (avg - delay_thr)
                / (max_down_thr - delay_thr);
            if (f < 0) f = 0;
            if (f > CONTROL_FP) f = CONTROL_FP;
        } else {
            f = 0;
        }
        int64_t factor = c->shaper_rate_min_adjust_down_bufferbloat
            - f * (c->shaper_rate_min_adjust_down_bufferbloat
                   - c->shaper_rate_max_adjust_down_bufferbloat) / CONTROL_FP;

        ar->shaper_rate_kbps[dir] =
            control_scale_rate(ar->shaper_rate_kbps[dir], factor);
        ar->t_last_bufferbloat_us[dir] = t_now_us;
        ar->t_last_decay_us[dir]       = t_now_us;
        break;
    }

    case LOAD_HIGH: {
        if (!ar->achieved_rate_updated[dir])
            break;
        if (t_now_us - ar->t_last_bufferbloat_us[dir] <
                c->bufferbloat_refractory_period_us)
            break;

        int64_t avg = ar->avg_owd_delta_us[dir];
        int64_t f;
        /*
         *   avg <= max_up_thr → full rate increase
         *   max_up_thr < avg < delay_thr → interpolate down
         *   avg >= delay_thr → no increase
         */
        if (max_up_thr <= delay_thr) {
            f = CONTROL_FP;
        } else if (avg > max_up_thr) {
            f = CONTROL_FP * (delay_thr - avg) / (delay_thr - max_up_thr);
            if (f < 0) f = 0;
            if (f > CONTROL_FP) f = CONTROL_FP;
        } else {
            f = 0;
        }
        int64_t factor = c->shaper_rate_min_adjust_up_load_high
            + f * (c->shaper_rate_max_adjust_up_load_high
                   - c->shaper_rate_min_adjust_up_load_high) / CONTROL_FP;

        ar->shaper_rate_kbps[dir] =
            control_scale_rate(ar->shaper_rate_kbps[dir], factor);
        ar->achieved_rate_updated[dir] = 0;
        ar->t_last_decay_us[dir]       = t_now_us;
        break;
    }

    case LOAD_LOW:
    case LOAD_IDLE: {
        if (t_now_us - ar->t_last_decay_us[dir] < c->decay_refractory_period_us)
            break;

        uint32_t rate = ar->shaper_rate_kbps[dir];
        if (rate > base) {
            int64_t f = c->shaper_rate_adjust_down_load_low;
            rate = control_scale_rate(rate, f);
            ar->shaper_rate_kbps[dir] = (rate < base) ? base : rate;
        } else if (rate < base) {
            int64_t f = c->shaper_rate_adjust_up_load_low;
            rate = control_scale_rate(rate, f);
            ar->shaper_rate_kbps[dir] = (rate > base) ? base : rate;
        }
        ar->t_last_decay_us[dir] = t_now_us;
        break;
    }
    }

    clamp_shaper_rate(ar, dir);
    set_shaper_rate(ar, dir);
    update_compensation(ar);
}

static int start_pinger(autorate_t *ar);
static void stop_pinger(autorate_t *ar);

static void enter_idle(autorate_t *ar)
{
    ar->main_state = STATE_IDLE;
    syslog(LOG_INFO, "connection idle, pingers sleeping");
    if (ar->cfg.min_shaper_rates_enforcement)
        set_min_shaper_rates(ar);
    stop_pinger(ar);
    ar->sustained_idle = 0;
    ar->t_sustained_idle_us = 0;
}

static int64_t last_ping_activity_us(const autorate_t *ar)
{
    int64_t start = ar->t_last_start_pinger_us > 0
        ? ar->t_last_start_pinger_us : ar->t_started_us;
    return ar->global_last_response_us > start
        ? ar->global_last_response_us : start;
}

static void handle_global_ping_response_timeout(autorate_t *ar, int64_t t)
{
    const cake_config_t *c = &ar->cfg;

    if (t - last_ping_activity_us(ar) < c->global_ping_response_timeout_us)
        return;

    if (!ar->global_timeout) {
        ar->global_timeout = 1;
        if (c->min_shaper_rates_enforcement)
            set_min_shaper_rates(ar);
        syslog(LOG_WARNING, "no reflector response for %lld s%s",
               (long long)(c->global_ping_response_timeout_us / 1000000),
               c->ping_type == 1
                   ? " (do your reflectors answer ICMP timestamp requests?)" : "");
    }

    if (t - ar->t_last_start_pinger_us >= c->global_ping_response_timeout_us) {
        syslog(LOG_DEBUG, "restarting pingers after global timeout");
        stop_pinger(ar);
        if (start_pinger(ar) < 0)
            syslog(LOG_ERR, "failed to restart pingers: %m");
    }
}

/* ────────────────────────────────────────────────────────────── */
/*  OWD processing (called for each received ping response)       */
/* ────────────────────────────────────────────────────────────── */
static void process_owd(autorate_t *ar,
                        int reflector_idx,
                        int64_t dl_owd_us,
                        int64_t ul_owd_us,
                        int64_t t_now_us)
{
    cake_config_t *c = &ar->cfg;
    reflector_t   *r = &ar->reflectors[reflector_idx];

    if (reflector_idx >= 0 && reflector_idx < ar->no_active_reflectors)
        ar->reflectors[reflector_idx].replies++;

    if (!r->baseline_valid) {
        r->baseline_valid     = 1;
        r->dl_owd_baseline_us = dl_owd_us;
        r->ul_owd_baseline_us = ul_owd_us;
        r->last_response_us   = t_now_us;
        ar->global_last_response_us = t_now_us;
        ar->global_timeout = 0;
        ar->stall_fresh = 1;
        return;
    }

    if (control_clock_step(c->ping_type, dl_owd_us, ul_owd_us,
                           r->dl_owd_baseline_us, r->ul_owd_baseline_us)) {
        r->dl_owd_baseline_us = dl_owd_us;
        r->ul_owd_baseline_us = ul_owd_us;
        r->last_response_us   = t_now_us;
        ar->global_last_response_us = t_now_us;
        ar->global_timeout = 0;
        ar->stall_fresh = 1;
        return;
    }

    int64_t dl_alpha = (dl_owd_us > r->dl_owd_baseline_us)
        ? c->alpha_baseline_increase
        : c->alpha_baseline_decrease;
    int64_t ul_alpha = (ul_owd_us > r->ul_owd_baseline_us)
        ? c->alpha_baseline_increase
        : c->alpha_baseline_decrease;

    r->dl_owd_baseline_us =
          dl_alpha * dl_owd_us           / 1000000LL
        + (1000000LL - dl_alpha) * r->dl_owd_baseline_us / 1000000LL;
    r->ul_owd_baseline_us =
          ul_alpha * ul_owd_us           / 1000000LL
        + (1000000LL - ul_alpha) * r->ul_owd_baseline_us / 1000000LL;

    int64_t dl_delta = dl_owd_us - r->dl_owd_baseline_us;
    int64_t ul_delta = ul_owd_us - r->ul_owd_baseline_us;

    uint32_t dl_pct = ar->shaper_rate_kbps[DIR_DL]
        ? ar->achieved_rate_kbps[DIR_DL] * 100u / ar->shaper_rate_kbps[DIR_DL]
        : 0;
    uint32_t ul_pct = ar->shaper_rate_kbps[DIR_UL]
        ? ar->achieved_rate_kbps[DIR_UL] * 100u / ar->shaper_rate_kbps[DIR_UL]
        : 0;
    uint32_t high_load_pct = (uint32_t)(c->high_load_thr / 10000);
    if (dl_pct < high_load_pct && ul_pct < high_load_pct) {
        int64_t ae = c->alpha_delta_ewma;
        r->dl_owd_delta_ewma_us =
              ae * dl_delta             / 1000000LL
            + (1000000LL - ae) * r->dl_owd_delta_ewma_us / 1000000LL;
        r->ul_owd_delta_ewma_us =
              ae * ul_delta             / 1000000LL
            + (1000000LL - ae) * r->ul_owd_delta_ewma_us / 1000000LL;
    }

    int bdw = c->bufferbloat_detection_window;
    int idx = ar->delays_idx;

    ar->sum_dl_delays -= ar->dl_delays[idx];
    ar->dl_delays[idx] = (dl_delta > ar->comp_delay_thr_us[DIR_DL]) ? 1 : 0;
    ar->sum_dl_delays += ar->dl_delays[idx];

    ar->sum_ul_delays -= ar->ul_delays[idx];
    ar->ul_delays[idx] = (ul_delta > ar->comp_delay_thr_us[DIR_UL]) ? 1 : 0;
    ar->sum_ul_delays += ar->ul_delays[idx];

    ar->sum_dl_owd_deltas_us -= ar->dl_owd_deltas_us[idx];
    ar->dl_owd_deltas_us[idx] = dl_delta;
    ar->sum_dl_owd_deltas_us += dl_delta;

    ar->sum_ul_owd_deltas_us -= ar->ul_owd_deltas_us[idx];
    ar->ul_owd_deltas_us[idx] = ul_delta;
    ar->sum_ul_owd_deltas_us += ul_delta;

    ar->delays_idx = (idx + 1) % bdw;

    if (ar->delays_fill < bdw)
        ar->delays_fill++;

    ar->avg_owd_delta_us[DIR_DL] = ar->sum_dl_owd_deltas_us / bdw;
    ar->avg_owd_delta_us[DIR_UL] = ar->sum_ul_owd_deltas_us / bdw;

    ar->bufferbloat_detected[DIR_DL] =
        (ar->sum_dl_delays >= c->bufferbloat_detection_thr);
    ar->bufferbloat_detected[DIR_UL] =
        (ar->sum_ul_delays >= c->bufferbloat_detection_thr);

    uint32_t high_thr_dl = (uint32_t)((uint64_t)ar->shaper_rate_kbps[DIR_DL]
                                      * (uint64_t)c->high_load_thr / 1000000ULL);
    uint32_t high_thr_ul = (uint32_t)((uint64_t)ar->shaper_rate_kbps[DIR_UL]
                                      * (uint64_t)c->high_load_thr / 1000000ULL);

    int old_load[2] = { ar->load_condition[DIR_DL], ar->load_condition[DIR_UL] };

    for (int d = 0; d < 2; d++) {
        uint32_t ach = ar->achieved_rate_kbps[d];
        uint32_t thr = (d == DIR_DL) ? high_thr_dl : high_thr_ul;
        if (ar->bufferbloat_detected[d])
            ar->load_condition[d] = LOAD_BB;
        else if (ach >= thr)
            ar->load_condition[d] = LOAD_HIGH;
        else if (ach >= c->connection_active_thr_kbps)
            ar->load_condition[d] = LOAD_LOW;
        else
            ar->load_condition[d] = LOAD_IDLE;
    }

    if (c->log_records) {
        char buf[256];
        int64_t ts = records_now_ms();

        for (int d = 0; d < 2; d++) {
            if (ar->load_condition[d] != old_load[d]) {
                records_load_t lrec = {
                    .ts_ms = ts,
                    .dir = d,
                    .old_load = load_str(old_load[d]),
                    .new_load = load_str(ar->load_condition[d]),
                };
                if (records_format_load(buf, sizeof(buf), &lrec) > 0)
                    records_emit(1, buf);
            }
        }

        for (int d = 0; d < 2; d++) {
            int64_t owd_us = (d == DIR_DL) ? dl_owd_us : ul_owd_us;
            int64_t delta_us = (d == DIR_DL) ? dl_delta : ul_delta;
            int64_t comp_us = control_serialization_us(
                ar->shaper_rate_kbps[d], ar->max_wire_bits[d]);
            records_data_t drec = {
                .ts_ms = ts,
                .dir = d,
                .reflector = r->addr,
                .owd_ms = (double)owd_us / 1000.0,
                .owd_delta_ms = (double)delta_us / 1000.0,
                .comp_rtt_ms = (double)(owd_us + comp_us) / 1000.0,
                .load = load_str(ar->load_condition[d]),
            };
            if (records_format_data(buf, sizeof(buf), &drec) > 0)
                records_emit(1, buf);
        }
    }

    r->last_response_us            = t_now_us;
    ar->global_last_response_us    = t_now_us;
    ar->global_timeout             = 0;
    ar->stall_fresh                = 1;

    /*
     * 5c fail-closed attribution: when TCP timestamps have fresh
     * coverage and CAKE per-direction delay names one side, only that
     * side may down-adjust for bufferbloat.  Otherwise (-1) both
     * directions keep the original echo-OWD behavior.
     */
    int attr_active = c->tcp_delay_attribution && ar->tcp_tc &&
                      ar->tcp_tc_blamed >= 0;
    adjust_shaper_rate(ar, DIR_DL, t_now_us,
                       attr_active && ar->tcp_tc_blamed != DIR_DL);
    adjust_shaper_rate(ar, DIR_UL, t_now_us,
                       attr_active && ar->tcp_tc_blamed != DIR_UL);

    if (c->enable_sleep_function) {
        if (ar->load_condition[DIR_DL] == LOAD_IDLE &&
            ar->load_condition[DIR_UL] == LOAD_IDLE) {
            if (ar->sustained_idle) {
                ar->t_sustained_idle_us += t_now_us - ar->t_last_idle_us;
                ar->t_last_idle_us = t_now_us;
            } else {
                ar->sustained_idle = 1;
                ar->t_last_idle_us = t_now_us;
            }
            if (ar->t_sustained_idle_us >
                c->sustained_idle_sleep_thr_us)
                enter_idle(ar);
        } else {
            ar->sustained_idle = 0;
            ar->t_sustained_idle_us = 0;
        }
    }
}

/* ────────────────────────────────────────────────────────────── */
/*  ICMP pinger – shared helpers                                  */
/* ────────────────────────────────────────────────────────────── */

#define PING_PAYLOAD_MAGIC 0xCACEB00Bu

/*
 * csum16 – RFC 1071 Internet checksum.
 */
static uint16_t csum16(const void *data, size_t len)
{
    const uint16_t *word = (const uint16_t *)data;
    uint32_t sum = 0;
    while (len > 1) {
        sum += *word++;
        len -= 2;
    }
    if (len == 1) {
        uint16_t last = 0;
        *(uint8_t *)&last = *(const uint8_t *)word;
        sum += last;
    }
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    return (uint16_t)~sum;
}

static void write_be64(uint8_t out[8], uint64_t v)
{
    out[0]=(uint8_t)(v>>56); out[1]=(uint8_t)(v>>48);
    out[2]=(uint8_t)(v>>40); out[3]=(uint8_t)(v>>32);
    out[4]=(uint8_t)(v>>24); out[5]=(uint8_t)(v>>16);
    out[6]=(uint8_t)(v>> 8); out[7]=(uint8_t)(v);
}

static uint64_t read_be64(const uint8_t in[8])
{
    return ((uint64_t)in[0]<<56)|((uint64_t)in[1]<<48)|
           ((uint64_t)in[2]<<40)|((uint64_t)in[3]<<32)|
           ((uint64_t)in[4]<<24)|((uint64_t)in[5]<<16)|
           ((uint64_t)in[6]<< 8)|((uint64_t)in[7]);
}

/*
 * ms_since_midnight_realtime – milliseconds since 00:00:00 UTC today.
 * Used for the ICMP Timestamp originate field (RFC 792).
 * CLOCK_REALTIME is required because the reflector's timestamps are
 * also wall-clock based.
 */
static uint32_t ms_since_midnight_realtime(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t ms = (uint64_t)ts.tv_sec * 1000ULL
                + (uint64_t)ts.tv_nsec / 1000000ULL;
    return (uint32_t)(ms % MS_PER_DAY);
}

static int64_t realtime_now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000000LL + ts.tv_nsec / 1000LL;
}

static uint32_t ms_since_midnight_wall_us(int64_t wall_us)
{
    uint64_t ms = (uint64_t)(wall_us / 1000LL);
    return (uint32_t)(ms % MS_PER_DAY);
}

/*
 * ts_diff_ms – signed difference between two ms-since-midnight values.
 *
 * Handles midnight rollover: if the raw difference exceeds ±12 hours,
 * we assume the day boundary was crossed and correct by ±86400000.
 * For valid ping RTTs (< a few seconds) this is always correct.
 */
static int32_t ts_diff_ms(uint32_t later, uint32_t earlier)
{
    int32_t d = (int32_t)((int64_t)later - (int64_t)earlier);
    if (d >  43200000) d -= (int32_t)MS_PER_DAY;
    if (d < -43200000) d += (int32_t)MS_PER_DAY;
    return d;
}

/* ── ICMP Echo payload (type 8, ping_type 0) ──────────────────
 *
 * We embed a magic number and a 64-bit monotonic send timestamp so
 * that any reply that doesn't carry our payload is silently ignored.
 * No ring-buffer lookup needed – the timestamp is in the payload.
 */
struct ping_payload {
    uint32_t magic_be;
    uint16_t ridx_be;       /* reflector index (sanity check) */
    uint16_t reserved_be;
    uint8_t  t_sent_be64[8];
};

/* ────────────────────────────────────────────────────────────── */
/*  ICMP reply callback (handles both type 0 and type 14)         */
/* ────────────────────────────────────────────────────────────── */
static void icmp_reply_cb(struct uloop_fd *ufd, unsigned int events)
{
    (void)events;
    autorate_t *ar = container_of(ufd, autorate_t, icmp_ufd);

    for (;;) {
        uint8_t buf[1500];  /* full Ethernet MTU – prevents silent truncation */
        struct sockaddr_in src;
        struct iovec iov;
        struct msghdr msg;
        char cbuf[128];
        struct timespec rx_ts;
        int rx_ts_valid = 0;
        int64_t rx_wall_us = 0;

        memset(&msg, 0, sizeof(msg));
        memset(&src, 0, sizeof(src));
        iov.iov_base = buf;
        iov.iov_len = sizeof(buf);
        msg.msg_name = &src;
        msg.msg_namelen = sizeof(src);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);

        ssize_t n = recvmsg(ufd->fd, &msg, 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            return;
        }

        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm;
             cm = CMSG_NXTHDR(&msg, cm)) {
            if (cm->cmsg_level == SOL_SOCKET &&
                cm->cmsg_type == SCM_TIMESTAMPNS &&
                cm->cmsg_len >= CMSG_LEN(sizeof(rx_ts))) {
                memcpy(&rx_ts, CMSG_DATA(cm), sizeof(rx_ts));
                rx_wall_us = (int64_t)rx_ts.tv_sec * 1000000LL
                           + rx_ts.tv_nsec / 1000LL;
                rx_ts_valid = 1;
                break;
            }
        }

        if ((size_t)n < sizeof(struct iphdr)) continue;

        struct iphdr *iph = (struct iphdr *)buf;
        int ip_hlen = iph->ihl * 4;
        if (ip_hlen < 20 ||
            (size_t)n < (size_t)ip_hlen + sizeof(struct icmphdr))
            continue;

        struct icmphdr *icmph = (struct icmphdr *)(buf + ip_hlen);

        /* Filter by our ping ID */
        if (ntohs(icmph->un.echo.id) != ar->ping_id) continue;

        int64_t t_now_us = now_us();
        if (rx_ts_valid) {
            /*
             * SO_TIMESTAMPNS stamps packet arrival in the kernel using
             * CLOCK_REALTIME, before userspace scheduling delay.  Map it
             * onto the monotonic timeline for RTT/EWMA calculations.
             */
            int64_t now_wall_us = realtime_now_us();
            int64_t delay_us = now_wall_us - rx_wall_us;
            if (delay_us >= 0 && delay_us < 2000000LL)
                t_now_us -= delay_us;
        }

        /* ── ICMP Echo Reply (type 0) – ping_type 0 ─────────── */
        if (icmph->type == ICMP_ECHOREPLY) {

            const uint8_t *payload = (const uint8_t *)(icmph + 1);
            size_t plen = (size_t)n - (size_t)ip_hlen - sizeof(*icmph);
            if (plen < sizeof(struct ping_payload)) continue;

            const struct ping_payload *pl = (const struct ping_payload *)payload;
            if (pl->magic_be != htonl(PING_PAYLOAD_MAGIC)) continue;

            /* Match reflector by source IP */
            uint32_t src_be = src.sin_addr.s_addr;
            int ridx = -1;
            for (int i = 0; i < ar->no_active_reflectors; i++) {
                if (ar->reflectors[i].addr_be == src_be) { ridx = i; break; }
            }
            if (ridx < 0) continue;

            /* Reject a spoofed/reflected reply whose payload names another
             * reflector (ridx_be is corrupted or not from our request). */
            if (ntohs(pl->ridx_be) != (uint16_t)ridx) continue;

            int64_t t_sent_us = (int64_t)read_be64(pl->t_sent_be64);
            int64_t rtt_us    = t_now_us - t_sent_us;
            if (rtt_us <= 0 || rtt_us > 30000000LL) continue;

            /* RTT/2 – symmetric OWD estimate */
            int64_t owd_us = rtt_us / 2;
            process_owd(ar, ridx, owd_us, owd_us, t_now_us);
        }

        /* ── ICMP Timestamp Reply (type 14) – ping_type 1 ──────
         *
         * True per-direction OWD via RFC 792 ICMP Timestamp:
         *
         *   T1 = originate_ms  (our clock, ms-since-midnight)
         *   T2 = receive_ms    (reflector clock, ms-since-midnight)
         *   T3 = transmit_ms   (reflector clock, ms-since-midnight)
         *   T4 = local_rx_ms   (our clock, ms-since-midnight NOW)
         *
         *   UL raw  = T2 - T1   (absorbs clock offset θ as constant)
         *   DL raw  = T4 - T3   (absorbs -θ as constant)
         *
         * Because we use an asymmetric EWMA baseline that tracks the
         * running minimum, the constant clock offset cancels when
         * computing the delta from baseline.  No NTP synchronisation
         * with the reflector is required.
         *
         * If the reflector sets transmit = receive (zero processing
         * time), T3-T2 = 0 and the calculation degrades gracefully to
         * RTT/2 split by the measured asymmetry ratio.
         */
        else if (icmph->type == ICMP_TIMESTAMPREPLY) {

            size_t ts_body_off = (size_t)ip_hlen + sizeof(*icmph);
            if ((size_t)n < ts_body_off + sizeof(struct icmp_ts_body)) continue;

            const struct icmp_ts_body *tsb =
                (const struct icmp_ts_body *)(buf + ts_body_off);

            uint16_t seq = ntohs(icmph->un.echo.sequence);
            ping_seq_slot_t *slot = &ar->ping_seq_ring[seq % PING_SEQ_RING];

            /* Validate that this reply matches the slot we stored */
            if (!slot->active || slot->seq != seq ||
                slot->reflector_idx < 0 || slot->t_sent_us == 0)
                continue;

            /* Verify source IP matches what we expected for this slot */
            int ridx = slot->reflector_idx;
            if (ridx >= ar->no_active_reflectors ||
                ar->reflectors[ridx].addr_be != src.sin_addr.s_addr)
                continue;

            uint32_t orig_ms   = slot->originate_ms;
            uint32_t recv_ms   = ntohl(tsb->receive);
            uint32_t tx_ms     = ntohl(tsb->transmit);
            uint32_t local_ms  = rx_ts_valid
                ? ms_since_midnight_wall_us(rx_wall_us)
                : ms_since_midnight_realtime();

            /* RFC 792: the reflector echoes originate verbatim. */
            if (ntohl(tsb->originate) != orig_ms)
                continue;
            if (recv_ms == 0 || tx_ms == 0)
                continue;

            /*
             * Sanity: reject if receive < originate by more than 5 s
             * (would imply clocks are wildly out of sync or the reflector
             * is broken).  A 5 second tolerance covers any reasonable RTT.
             */
            int32_t ul_ms = ts_diff_ms(recv_ms, orig_ms);
            int32_t dl_ms = ts_diff_ms(local_ms, tx_ms);

            if (ul_ms < -5000 || ul_ms > 30000) continue;
            if (dl_ms < -5000 || dl_ms > 30000) continue;

            int64_t ul_owd_us = (int64_t)ul_ms * 1000LL;
            int64_t dl_owd_us = (int64_t)dl_ms * 1000LL;

            /* Consume slot so stale replies don't double-count */
            slot->t_sent_us     = 0;
            slot->reflector_idx = -1;
            slot->seq           = 0;
            slot->active        = 0;

            process_owd(ar, ridx, dl_owd_us, ul_owd_us, t_now_us);
        }
    }
}

/* ────────────────────────────────────────────────────────────── */
/*  Ping timer callback – send one ping (echo or timestamp)       */
/* ────────────────────────────────────────────────────────────── */
static void ping_timer_cb(struct uloop_timeout *t)
{
    autorate_t    *ar = container_of(t, autorate_t, ping_timer);
    cake_config_t *c  = &ar->cfg;

    if (ar->no_active_reflectors <= 0 || ar->icmp_sock < 0) {
        uloop_timeout_set(&ar->ping_timer, 1000);
        return;
    }

    if (ar->ping_rr_idx >= ar->no_active_reflectors)
        ar->ping_rr_idx = 0;

    int ridx = ar->ping_rr_idx++;
    reflector_t *r = &ar->reflectors[ridx];

    if (r->addr_be == 0) goto out;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family      = AF_INET;
    dst.sin_addr.s_addr = r->addr_be;

    uint16_t seq = ++ar->ping_seq;
    int64_t  t_sent_us = now_us();

    if (c->ping_type == 1) {
        /* ── ICMP Timestamp Request (type 13) ────────────────── */
        uint8_t pkt[sizeof(struct icmphdr) + sizeof(struct icmp_ts_body)];
        memset(pkt, 0, sizeof(pkt));

        struct icmphdr      *h   = (struct icmphdr *)pkt;
        struct icmp_ts_body *tsb = (struct icmp_ts_body *)(h + 1);

        h->type               = ICMP_TIMESTAMP;
        h->code               = 0;
        h->un.echo.id         = htons(ar->ping_id);
        h->un.echo.sequence   = htons(seq);

        uint32_t orig_ms = ms_since_midnight_realtime();
        tsb->originate = htonl(orig_ms);
        tsb->receive   = 0;
        tsb->transmit  = 0;

        h->checksum = 0;
        h->checksum = csum16(pkt, sizeof(pkt));

        /* Store in ring for reply correlation */
        ping_seq_slot_t *slot = &ar->ping_seq_ring[seq % PING_SEQ_RING];
        slot->t_sent_us     = t_sent_us;
        slot->originate_ms  = orig_ms;
        slot->reflector_idx = ridx;
        slot->seq           = seq;
        slot->active        = 1;

        (void)sendto(ar->icmp_sock, pkt, sizeof(pkt), 0,
                     (struct sockaddr *)&dst, sizeof(dst));

    } else {
        /* ── ICMP Echo Request (type 8) ──────────────────────── */
        uint8_t pkt[sizeof(struct icmphdr) + sizeof(struct ping_payload)];
        memset(pkt, 0, sizeof(pkt));

        struct icmphdr      *h  = (struct icmphdr *)pkt;
        struct ping_payload *pl = (struct ping_payload *)(h + 1);

        h->type             = ICMP_ECHO;
        h->code             = 0;
        h->un.echo.id       = htons(ar->ping_id);
        h->un.echo.sequence = htons(seq);

        pl->magic_be    = htonl(PING_PAYLOAD_MAGIC);
        pl->ridx_be     = htons((uint16_t)ridx);
        pl->reserved_be = 0;
        write_be64(pl->t_sent_be64, (uint64_t)t_sent_us);

        h->checksum = 0;
        h->checksum = csum16(pkt, sizeof(pkt));

        (void)sendto(ar->icmp_sock, pkt, sizeof(pkt), 0,
                     (struct sockaddr *)&dst, sizeof(dst));
    }

out:
    {
        int64_t now = now_us();
        int64_t step = ar->cfg.reflector_ping_interval_us /
                       ar->no_active_reflectors;
        if (step < 1) step = 1;
        ar->t_next_ping_us += step;
        if (ar->t_next_ping_us < now ||
            ar->t_next_ping_us > now + 2 * step)
            ar->t_next_ping_us = now + step;
        int ms = (int)((ar->t_next_ping_us - now + 999) / 1000);
        if (ms < 1) ms = 1;
        uloop_timeout_set(&ar->ping_timer, ms);
    }
}

static void refresh_reflector_addrs(autorate_t *ar)
{
    for (int i = 0; i < ar->no_active_reflectors; i++) {
        struct in_addr a;
        if (inet_pton(AF_INET, ar->reflectors[i].addr, &a) == 1)
            ar->reflectors[i].addr_be = a.s_addr;
        else
            ar->reflectors[i].addr_be = 0;
    }
}

static int start_pinger(autorate_t *ar)
{
    /* Use getpid() only — PIDs are unique per instance, so XOR-ing
     * with time(NULL) only introduces collision risk on fast reboots. */
    ar->ping_id     = (uint16_t)(getpid() & 0xFFFF);
    ar->ping_seq    = 0;
    ar->ping_rr_idx = 0;

    ar->icmp_sock = socket(AF_INET,
                           SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                           IPPROTO_ICMP);
    if (ar->icmp_sock < 0)
        return -1;

    if (ar->cfg.ping_dscp > 0) {
        int tos = (ar->cfg.ping_dscp & 0x3f) << 2;
        if (setsockopt(ar->icmp_sock, IPPROTO_IP, IP_TOS,
                       &tos, sizeof(tos)) < 0)
            syslog(LOG_WARNING, "ping DSCP %d (TOS 0x%02x): %m",
                   ar->cfg.ping_dscp, tos);
    }

    {
        int one = 1;
        if (setsockopt(ar->icmp_sock, SOL_SOCKET, SO_TIMESTAMPNS,
                       &one, sizeof(one)) < 0)
            syslog(LOG_DEBUG, "icmp: SO_TIMESTAMPNS: %m");
    }

    /*
     * Optional device binding (multi-WAN).  Without it, policy routing
     * (mwan3) may steer reflector pings out an arbitrary WAN, corrupting
     * the per-instance OWD measurement.  SO_BINDTODEVICE pins both the
     * outgoing pings and the accepted replies to this interface.
     */
    if (ar->cfg.ping_bind_if[0]) {
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ar->cfg.ping_bind_if);
        if (setsockopt(ar->icmp_sock, SOL_SOCKET, SO_BINDTODEVICE,
                       &ifr, sizeof(ifr)) < 0) {
            syslog(LOG_ERR, "ping bind to '%s': %m", ar->cfg.ping_bind_if);
            close(ar->icmp_sock);
            ar->icmp_sock = -1;
            return -1;
        }
    }

    /*
     * Kernel-side filtering: only our echo/timestamp replies for this
     * ping ID should wake the event loop.  Filtering in BPF avoids
     * waking this daemon for every reply belonging to other processes
     * (busy routers with several ping-based tools).
     */
    {
        struct {
            uint32_t data;
        } icmp_filt;
        icmp_filt.data = ~((1u << ICMP_ECHOREPLY) |
                           (1u << ICMP_TIMESTAMPREPLY));
        if (setsockopt(ar->icmp_sock, SOL_RAW, 1 /* ICMP_FILTER */,
                       &icmp_filt, sizeof(icmp_filt)) < 0)
            syslog(LOG_DEBUG, "icmp: ICMP_FILTER: %m");

        struct sock_filter code[] = {
            BPF_STMT(BPF_LDX | BPF_B | BPF_MSH, 0),
            BPF_STMT(BPF_LD | BPF_B | BPF_IND, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ICMP_ECHOREPLY, 1, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ICMP_TIMESTAMPREPLY, 0, 3),
            BPF_STMT(BPF_LD | BPF_H | BPF_IND, 4),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ar->ping_id, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, 0xffff),
            BPF_STMT(BPF_RET | BPF_K, 0),
        };
        struct sock_fprog prog = {
            .len = (unsigned short)(sizeof(code) / sizeof(code[0])),
            .filter = code,
        };
        if (setsockopt(ar->icmp_sock, SOL_SOCKET, SO_ATTACH_FILTER,
                       &prog, sizeof(prog)) < 0)
            syslog(LOG_DEBUG, "icmp: SO_ATTACH_FILTER: %m");

        /* Drain anything queued before the filter was installed. */
        char junk[512];
        while (recv(ar->icmp_sock, junk, sizeof(junk), 0) > 0)
            ;
    }

    set_nonblocking(ar->icmp_sock);

    ar->icmp_ufd.fd = ar->icmp_sock;
    ar->icmp_ufd.cb = icmp_reply_cb;
    uloop_fd_add(&ar->icmp_ufd, ULOOP_READ | ULOOP_EDGE_TRIGGER);

    /* Mark all ring slots as unused */
    for (int i = 0; i < PING_SEQ_RING; i++) {
        ar->ping_seq_ring[i].t_sent_us     = 0;
        ar->ping_seq_ring[i].reflector_idx = -1;
        ar->ping_seq_ring[i].seq           = 0;
        ar->ping_seq_ring[i].active        = 0;
    }

    refresh_reflector_addrs(ar);

    {
        int64_t now = now_us();
        ar->t_last_start_pinger_us = now;
        for (int i = 0; i < ar->no_active_reflectors; i++)
            ar->reflectors[i].last_response_us = now;
        ar->ping_timer.cb = ping_timer_cb;
        ar->t_next_ping_us = now;
        uloop_timeout_set(&ar->ping_timer, 1);
    }
    return 0;
}

static void stop_pinger(autorate_t *ar)
{
    uloop_timeout_cancel(&ar->ping_timer);

    if (ar->icmp_ufd.registered)
        uloop_fd_delete(&ar->icmp_ufd);

    if (ar->icmp_sock >= 0) {
        close(ar->icmp_sock);
        ar->icmp_sock = -1;
    }
}

/* ────────────────────────────────────────────────────────────── */
/*  Reflector pool lifecycle                                      */
/* ────────────────────────────────────────────────────────────── */
static void assign_reflector(autorate_t *ar, int ridx, int pool_idx,
                             int64_t t_now_us)
{
    reflector_t *r = &ar->reflectors[ridx];
    retained_reflector_t *rt = &ar->retained[pool_idx];

    memset(r, 0, sizeof(*r));
    snprintf(r->addr, sizeof(r->addr), "%s", ar->cfg.reflectors[pool_idx]);
    r->last_response_us = t_now_us;

    if (ar->cfg.retain_reflector_stats && rt->valid) {
        r->baseline_valid = 1;
        r->dl_owd_baseline_us = rt->dl_owd_baseline_us;
        r->ul_owd_baseline_us = rt->ul_owd_baseline_us;
        r->dl_owd_delta_ewma_us = rt->dl_owd_delta_ewma_us;
        r->ul_owd_delta_ewma_us = rt->ul_owd_delta_ewma_us;
    }
}

static int64_t reflector_baseline_sum_us(const reflector_t *r)
{
    return r->dl_owd_baseline_us + r->ul_owd_baseline_us;
}

static int64_t retained_ewma_sum_us(const retained_reflector_t *rt)
{
    return rt->dl_owd_delta_ewma_us + rt->ul_owd_delta_ewma_us;
}

/* Find the spare with the lowest baseline sum.  Only spares with retained
 * stats are ranked; an unmeasured spare is not assumed to be better. */
static int best_spare_by_baseline(const autorate_t *ar, int64_t *best_us)
{
    int n = ar->no_active_reflectors;
    int best_pos = -1;
    int64_t best = INT64_MAX;

    for (int k = n; k < ar->pool_n; k++) {
        const retained_reflector_t *rt =
            &ar->retained[ar->pool_order[k]];
        if (!rt->valid)
            continue;
        int64_t sum = rt->dl_owd_baseline_us + rt->ul_owd_baseline_us;
        if (sum < best) {
            best = sum;
            best_pos = k;
        }
    }

    *best_us = best;
    return best_pos;
}

static int best_spare_by_ewma(const autorate_t *ar, int64_t *best_us)
{
    int n = ar->no_active_reflectors;
    int best_pos = -1;
    int64_t best = INT64_MAX;

    for (int k = n; k < ar->pool_n; k++) {
        const retained_reflector_t *rt =
            &ar->retained[ar->pool_order[k]];
        if (!rt->valid)
            continue;
        int64_t sum = retained_ewma_sum_us(rt);
        if (sum < best) {
            best = sum;
            best_pos = k;
        }
    }

    *best_us = best;
    return best_pos;
}

/* Swap the selected spare into slot p; the replaced pool entry goes to
 * the back of the queue and its baseline/EWMA stats are retained by pool
 * index.  spare_pos is an index into pool_order (active count .. pool_n-1). */
static int replace_reflector(autorate_t *ar, int p, int spare_pos,
                             int64_t t_now_us, const char *why)
{
    int n = ar->no_active_reflectors;
    reflector_t *r = &ar->reflectors[p];

    if (ar->pool_n <= n) {
        syslog(LOG_INFO, "reflector %s %s, but no spare reflectors",
               r->addr, why);
        if (ar->cfg.log_records) {
            char buf[256];
            records_reflector_t rec = {
                .ts_ms = records_now_ms(),
                .reflector = r->addr,
                .replacement = NULL,
                .event = "unavailable",
                .reason = why,
                .spare = 0,
            };
            if (records_format_reflector(buf, sizeof(buf), &rec) > 0)
                records_emit(1, buf);
        }
        memset(r->offences, 0, sizeof(r->offences));
        r->sum_offences = 0;
        r->offences_idx = 0;
        return 0;
    }

    if (spare_pos < n || spare_pos >= ar->pool_n)
        spare_pos = n;

    int bad = ar->pool_order[p];
    int fresh = ar->pool_order[spare_pos];
    retained_reflector_t *rt = &ar->retained[bad];

    rt->valid = ar->cfg.retain_reflector_stats && r->baseline_valid;
    rt->dl_owd_baseline_us = r->dl_owd_baseline_us;
    rt->ul_owd_baseline_us = r->ul_owd_baseline_us;
    rt->dl_owd_delta_ewma_us = r->dl_owd_delta_ewma_us;
    rt->ul_owd_delta_ewma_us = r->ul_owd_delta_ewma_us;

    memmove(&ar->pool_order[spare_pos], &ar->pool_order[spare_pos + 1],
            (size_t)(ar->pool_n - spare_pos - 1) * sizeof(int));
    ar->pool_order[ar->pool_n - 1] = bad;
    ar->pool_order[p] = fresh;

    syslog(LOG_INFO, "reflector %s %s, replaced by %s",
           r->addr, why, ar->cfg.reflectors[fresh]);
    if (ar->cfg.log_records) {
        char buf[256];
        records_reflector_t rec = {
            .ts_ms = records_now_ms(),
            .reflector = r->addr,
            .replacement = ar->cfg.reflectors[fresh],
            .event = "replace",
            .reason = why,
            .spare = ar->pool_n - n,
        };
        if (records_format_reflector(buf, sizeof(buf), &rec) > 0)
            records_emit(1, buf);
    }
    ar->reflector_replacements++;
    assign_reflector(ar, p, fresh, t_now_us);
    return 1;
}

/* ────────────────────────────────────────────────────────────── */
/*  Reflector health check timer                                  */
/* ────────────────────────────────────────────────────────────── */
static void health_timer_cb(struct uloop_timeout *t)
{
    autorate_t    *ar  = container_of(t, autorate_t, health_timer);
    cake_config_t *c   = &ar->cfg;
    int64_t        now = now_us();
    int            win = c->reflector_misbehaving_detection_window;
    int            replaced = 0;

    /*
     * No carrier means every reflector is unreachable: counting that as
     * misbehaviour would burn through the spare reflector list during a
     * plain cable unplug (they would all be "replaced" and the pinger left
     * with none).  if_up_timer_cb resumes this check once the carrier
     * returns.
     */
    if (!ar->link_up || ar->main_state != STATE_RUNNING)
        goto rearm;

    if (win <= 0 || win > MAX_OFFENCE_WINDOW)
        win = MAX_OFFENCE_WINDOW;

    /* Periodic random rotation: at most one replacement per check. */
    if (now > ar->t_last_replacement_us +
              c->reflector_replacement_interval_us) {
        ar->t_last_replacement_us = now;
        if (ar->no_active_reflectors > 0) {
            int p = (int)(config_random() %
                          (uint32_t)ar->no_active_reflectors);
            if (replace_reflector(ar, p, ar->no_active_reflectors, now,
                                  "rotated (periodic)"))
                refresh_reflector_addrs(ar);
        }
        goto rearm;
    }

    /* Compare each active reflector against the best known spare.  Rank by
     * retained stats only: replacing with an unmeasured spare caused the pool
     * to rotate every comparison interval without knowing it was better. */
    if (now > ar->t_last_comparison_us + c->reflector_comparison_interval_us) {
        ar->t_last_comparison_us = now;

        int n = ar->no_active_reflectors;
        int all_valid = 1;
        for (int i = 0; i < n; i++)
            all_valid &= ar->reflectors[i].baseline_valid;

        if (all_valid && n > 0 && ar->pool_n > n) {
            int64_t best_baseline_us = INT64_MAX;
            int64_t best_ewma_us = INT64_MAX;
            int best_baseline_pos =
                best_spare_by_baseline(ar, &best_baseline_us);
            int best_ewma_pos =
                best_spare_by_ewma(ar, &best_ewma_us);

            for (int i = 0; i < n; i++) {
                reflector_t *r = &ar->reflectors[i];
                int64_t base_sum = reflector_baseline_sum_us(r);
                int64_t ewma_sum = r->dl_owd_delta_ewma_us +
                                   r->ul_owd_delta_ewma_us;

                if (best_baseline_pos >= 0 &&
                    base_sum - best_baseline_us >
                        c->reflector_sum_owd_baselines_delta_thr_us) {
                    if (replace_reflector(ar, i, best_baseline_pos, now,
                                          "has a high baseline"))
                        refresh_reflector_addrs(ar);
                    goto rearm;
                }
                if (best_ewma_pos >= 0 &&
                    ewma_sum - best_ewma_us >
                        c->reflector_owd_delta_ewma_delta_thr_us) {
                    const char *why =
                        (r->dl_owd_delta_ewma_us >= r->ul_owd_delta_ewma_us)
                        ? "is jittery (download)"
                        : "is jittery (upload)";
                    if (replace_reflector(ar, i, best_ewma_pos, now, why))
                        refresh_reflector_addrs(ar);
                    goto rearm;
                }
            }
        }
    }

    for (int i = 0; i < ar->no_active_reflectors; i++) {
        reflector_t *r = &ar->reflectors[i];

        if (r->last_response_us == 0)
            continue;

        int offence = (now - r->last_response_us >
                       c->reflector_response_deadline_us) ? 1 : 0;
        if (offence)
            r->missed++;

        int widx = r->offences_idx;
        r->sum_offences  -= r->offences[widx];
        r->offences[widx] = offence;
        r->sum_offences  += offence;
        r->offences_idx   = (widx + 1) % win;

        if (r->sum_offences >= c->reflector_misbehaving_detection_thr) {
            if (replace_reflector(ar, i, ar->no_active_reflectors, now,
                                  "is not responding"))
                replaced = 1;
            break;  /* at most one replacement per check */
        }
    }

    if (replaced)
        refresh_reflector_addrs(ar);

rearm:
    uloop_timeout_set(t, (int)(c->reflector_health_check_interval_us / 1000));
}

/* ────────────────────────────────────────────────────────────── */
/*  Rate-monitor timer callback (~200 ms)                         */
/* ────────────────────────────────────────────────────────────── */
static uint32_t delta_bytes_to_kbps(uint64_t bytes, int64_t elapsed_us)
{
    if (elapsed_us <= 0)
        elapsed_us = 1;
    uint64_t e = (uint64_t)elapsed_us;
    uint64_t q = bytes / e;
    uint64_t r = bytes % e;

    if (q > UINT32_MAX / 8000ULL)
        return UINT32_MAX;
    uint64_t kbps = q * 8000ULL;
    if (r) {
        if (r > UINT64_MAX / 8000ULL)
            return UINT32_MAX;
        kbps += (r * 8000ULL) / e;
    }
    return kbps > UINT32_MAX ? UINT32_MAX : (uint32_t)kbps;
}

/*
 * Sample cumulative CAKE sent_bytes for both qdiscs and override the
 * sysfs rate when a kernel counter delta is available.  The sysfs sample
 * remains as the fallback for missing qdiscs, startups, and counter resets.
 */
static void sample_cake_achieved_rates(autorate_t *ar, int64_t now)
{
    const char *ifs[2] = { ar->cfg.dl_if, ar->cfg.ul_if };
    int ready[2] = { ar->dl_setup_done, ar->ul_setup_done };

    for (int d = 0; d < 2; d++) {
        if (!ar->tc_nl || !ready[d]) {
            ar->cake_prev_sent_valid[d] = 0;
            continue;
        }
        cake_qdisc_stats_t st = { 0 };
        if (tc_cake_get_stats(ar->tc_nl, ifs[d], &st) < 0) {
            ar->cake_prev_sent_valid[d] = 0;
            continue;
        }
        if (ar->cake_prev_sent_valid[d]) {
            int64_t elapsed = now - ar->cake_prev_sent_us[d];
            if (st.sent_bytes >= ar->cake_prev_sent_bytes[d]) {
                uint64_t delta = st.sent_bytes - ar->cake_prev_sent_bytes[d];
                ar->achieved_rate_kbps[d] = delta_bytes_to_kbps(delta, elapsed);
            }
        }
        ar->cake_prev_sent_bytes[d] = st.sent_bytes;
        ar->cake_prev_sent_us[d] = now;
        ar->cake_prev_sent_valid[d] = 1;
    }
}

static void sample_tcp_tc(autorate_t *ar)
{
    tcp_tc_stats_t prev = ar->tcp_tc_stats;
    if (!tcp_tc_enabled(ar)) {
        ar->tcp_tc_stats.ok = 0;
        snprintf(ar->tcp_tc_stats.reason,
                 sizeof(ar->tcp_tc_stats.reason), "disabled");
        ar->tcp_tc_blamed = -1;
        return;
    }
    if (!ar->tcp_tc) {
        ar->tcp_tc_stats.ok = 0;
        ar->tcp_tc_blamed = -1;
        return;
    }

    tcp_tc_stats_t poll = ar->tcp_tc_stats;
    poll.shadow = ar->cfg.tcp_tc_shadow;
    poll.delay_attribution = ar->cfg.tcp_delay_attribution;
    poll.ul_congest_ack_share = ar->cfg.ul_congest_ack_share;
    poll.ack_priority = tcp_tc_ack_priority(ar->cfg.cake_diffserv);
    if (!poll.reason[0])
        snprintf(poll.reason, sizeof(poll.reason), "attached");
    if (tcp_tc_poll(ar->tcp_tc, &poll) < 0) {
        ar->tcp_tc_stats.ok = 0;
        snprintf(ar->tcp_tc_stats.reason,
                 sizeof(ar->tcp_tc_stats.reason), "stats read failed");
        ar->tcp_tc_blamed = -1;
        return;
    }
    poll.ok = 1;
    if (!poll.reason[0])
        snprintf(poll.reason, sizeof(poll.reason), "attached");
    ar->tcp_tc_stats = poll;

    /* Window deltas prove fresh coverage for attribution; counters are
     * cumulative in status, but stale samples must not keep blaming. */
    tcp_tc_stats_t win = poll;
    win.packets = poll.packets >= prev.packets
                ? poll.packets - prev.packets : poll.packets;
    win.bytes = poll.bytes >= prev.bytes
              ? poll.bytes - prev.bytes : poll.bytes;
    win.tcp_packets = poll.tcp_packets >= prev.tcp_packets
                    ? poll.tcp_packets - prev.tcp_packets : poll.tcp_packets;
    win.rtt_samples = poll.rtt_samples >= prev.rtt_samples
                    ? poll.rtt_samples - prev.rtt_samples : poll.rtt_samples;
    win.rtt_sum_us = poll.rtt_sum_us >= prev.rtt_sum_us
                   ? poll.rtt_sum_us - prev.rtt_sum_us : poll.rtt_sum_us;
    win.pure_ack_packets = poll.pure_ack_packets >= prev.pure_ack_packets
                         ? poll.pure_ack_packets - prev.pure_ack_packets
                         : poll.pure_ack_packets;

    ar->tcp_tc_blamed = -1;
    if (!ar->cfg.tcp_delay_attribution || !ar->tc_nl)
        return;

    cake_qdisc_stats_t dl = { 0 }, ul = { 0 };
    int have_dl = ar->dl_setup_done &&
        tc_cake_get_stats(ar->tc_nl, ar->cfg.dl_if, &dl) == 0;
    int have_ul = ar->ul_setup_done &&
        tc_cake_get_stats(ar->tc_nl, ar->cfg.ul_if, &ul) == 0;
    if (!have_dl || !have_ul)
        return;

    uint32_t dl_delay = 0, ul_delay = 0;
    for (int i = 0; i < dl.tin_cnt && i < 8; i++)
        if (dl.tins[i].avg_delay_us > dl_delay)
            dl_delay = dl.tins[i].avg_delay_us;
    for (int i = 0; i < ul.tin_cnt && i < 8; i++)
        if (ul.tins[i].avg_delay_us > ul_delay)
            ul_delay = ul.tins[i].avg_delay_us;

    int blamed = -1;
    if (tcp_tc_blame_direction(&win, dl_delay, have_dl,
                               ul_delay, have_ul, &blamed) == 0)
        ar->tcp_tc_blamed = blamed;
}

static void rate_timer_cb(struct uloop_timeout *t)
{
    autorate_t    *ar = container_of(t, autorate_t, rate_timer);
    cake_config_t *c  = &ar->cfg;

    /*
     * While the uplink has no carrier there is no traffic to sample and no
     * reply worth counting: freeze the rate samples and skip stall
     * evaluation entirely.  Without this the last "link still there" reply
     * timestamp stays fresh enough to flip the state between STALL and
     * RUNNING on alternate ticks, logging a stall/recovery storm for as
     * long as the cable is unplugged.
     */
    if (!ar->link_up) {
        ar->achieved_rate_updated[DIR_DL] = 1;
        ar->achieved_rate_updated[DIR_UL] = 1;
        ar->global_timeout = 0;
        ar->sustained_idle = 0;
        ar->t_sustained_idle_us = 0;
        history_capture(ar);
        write_status_file(ar);
        maybe_emit_census(ar, now_us());
        goto rearm;
    }

    (void)rate_monitor_update(&ar->rm,
                              &ar->achieved_rate_kbps[DIR_DL],
                              &ar->achieved_rate_kbps[DIR_UL]);

    int64_t now = now_us();
    sample_cake_achieved_rates(ar, now);
    sample_tcp_tc(ar);

    ar->achieved_rate_updated[DIR_DL] = 1;
    ar->achieved_rate_updated[DIR_UL] = 1;

    if (ar->main_state == STATE_IDLE) {
        if (ar->achieved_rate_kbps[DIR_DL] > c->connection_active_thr_kbps ||
            ar->achieved_rate_kbps[DIR_UL] > c->connection_active_thr_kbps) {
            syslog(LOG_INFO, "traffic resumed (%u/%u kbit/s), waking pingers",
                   ar->achieved_rate_kbps[DIR_DL],
                   ar->achieved_rate_kbps[DIR_UL]);
            ar->main_state = STATE_RUNNING;
            ar->global_timeout = 0;
            ar->sustained_idle = 0;
            ar->t_sustained_idle_us = 0;
            ar->t_last_replacement_us = now;
            ar->t_last_comparison_us = now;
            if (start_pinger(ar) < 0)
                syslog(LOG_ERR, "failed to restart pingers on wake: %m");
        }
    } else {
        handle_global_ping_response_timeout(ar, now);

        /* Stall detection
         *
         * The threshold must be based on the per-reflector ping interval, not
         * the global interval divided by reflector count.  Each reflector is
         * pinged every reflector_ping_interval_s seconds; if none of them have
         * replied for (stall_detection_thr × per-reflector interval) we declare
         * a stall.  Using the short global interval caused false stalls whenever
         * a single reflector missed one response.
         *
         * We also require the rate check to persist for two consecutive monitor
         * intervals before logging, which suppresses single-sample glitches.
         */
        int64_t per_reflector_interval_us = c->reflector_ping_interval_us;
        int64_t stall_thr_us =
            (int64_t)c->stall_detection_thr * per_reflector_interval_us;

        int64_t last_response = last_ping_activity_us(ar);

        if (now - last_response > stall_thr_us &&
            ar->achieved_rate_kbps[DIR_DL] < c->connection_stall_thr_kbps &&
            ar->achieved_rate_kbps[DIR_UL] < c->connection_stall_thr_kbps) {
            if (ar->main_state != STATE_STALL) {
                ar->main_state  = STATE_STALL;
                ar->stall_fresh = 0;
                if (ar->global_last_response_us == 0)
                    syslog(LOG_WARNING,
                           "no ping responses received since startup "
                           "(ping_type=%d) – reflectors may not support "
                           "this ICMP type; check reflector list or set "
                           "ping_type=0 for ICMP Echo",
                           c->ping_type);
                else
                    syslog(LOG_WARNING, "connection stall detected");
            }
        } else if (ar->main_state == STATE_STALL && ar->stall_fresh) {
            /*
             * Recovery requires a reply that arrived *after* the stall was
             * declared.  Checking global_last_response_us alone let a stale
             * timestamp (from before the outage) end the stall on the very
             * next tick, which is what produced the once-per-second
             * "detected"/"recovered" log storm on a dead uplink.
             */
            ar->main_state  = STATE_RUNNING;
            ar->stall_fresh = 0;
            syslog(LOG_INFO, "connection recovered from stall");
        }
    }

    if (c->log_records && now - ar->t_last_summary_us >= 5000000LL) {
        char buf[256];
        int n = ar->no_active_reflectors;
        int64_t sum_dl = 0, sum_ul = 0;
        int baselines = 0;
        for (int i = 0; i < n; i++) {
            if (ar->reflectors[i].baseline_valid) {
                sum_dl += ar->reflectors[i].dl_owd_baseline_us;
                sum_ul += ar->reflectors[i].ul_owd_baseline_us;
                baselines++;
            }
        }
        int spare = ar->pool_n > n ? ar->pool_n - n : 0;
        records_summary_t rec = {
            .ts_ms = records_now_ms(),
            .uptime_s = (now - ar->t_started_us) / 1000000LL,
            .dl_kbps = ar->shaper_rate_kbps[DIR_DL],
            .ul_kbps = ar->shaper_rate_kbps[DIR_UL],
            .dl_owd_ms = baselines ? (double)sum_dl / baselines / 1000.0 : 0.0,
            .ul_owd_ms = baselines ? (double)sum_ul / baselines / 1000.0 : 0.0,
            .active = n,
            .spare = spare,
            .replacements = ar->reflector_replacements,
            .state = state_str(ar->main_state),
        };
        if (records_format_summary(buf, sizeof(buf), &rec) > 0)
            records_emit(1, buf);
        ar->t_last_summary_us = now;
    }

    /* Capture one live-history sample per second */
    history_capture(ar);

    /* Update LuCI status file every rate-monitor tick */
    write_status_file(ar);
    maybe_emit_census(ar, now);

rearm:
    {
        int64_t now = now_us();
        int64_t interval = ar->monitor_interval_us > 0
            ? ar->monitor_interval_us
            : c->monitor_achieved_rates_interval_us;
        if (interval < 1) interval = 1;
        ar->t_next_rate_us += interval;
        if (ar->t_next_rate_us < now ||
            ar->t_next_rate_us > now + 2 * interval)
            ar->t_next_rate_us = now + interval;
        int ms = (int)((ar->t_next_rate_us - now + 999) / 1000);
        if (ms < 1) ms = 1;
        uloop_timeout_set(t, ms);
    }
}

/* ────────────────────────────────────────────────────────────── */
/*  Sliding-window allocation                                     */
/* ────────────────────────────────────────────────────────────── */
static int init_windows(autorate_t *ar)
{
    int w = ar->cfg.bufferbloat_detection_window;
    ar->dl_delays        = calloc((size_t)w, sizeof(int));
    ar->ul_delays        = calloc((size_t)w, sizeof(int));
    ar->dl_owd_deltas_us = calloc((size_t)w, sizeof(int64_t));
    ar->ul_owd_deltas_us = calloc((size_t)w, sizeof(int64_t));
    return (ar->dl_delays && ar->ul_delays &&
            ar->dl_owd_deltas_us && ar->ul_owd_deltas_us) ? 0 : -1;
}

/* ────────────────────────────────────────────────────────────── */
/*  Signal handler                                                */
/* ────────────────────────────────────────────────────────────── */
static void handle_signal(int sig)
{
    (void)sig;
    uloop_end();
}

/* ────────────────────────────────────────────────────────────── */
/*  Interface up/down recovery (if_up_check_interval_us)          */
/* ────────────────────────────────────────────────────────────── */
/*
 * uplink_has_carrier – 0 when the uplink netdev has lost carrier.
 *
 * PPPoE/DHCP reconnects can make the interface disappear, but an ethernet
 * port whose cable is pulled (or the VLAN on top of it) keeps its name and
 * address while being unable to pass a single packet.  Presence alone is
 * therefore not enough: read the sysfs carrier/operstate flags too.  Both
 * are read in one open() per check, which keeps this cheap on slow CPUs.
 */
static int uplink_has_carrier(const char *ifname)
{
    char          path[96];
    char          buf[16];
    ssize_t       n;
    int           fd;

    snprintf(path, sizeof(path), "/sys/class/net/%s/carrier", ifname);
    fd = open(path, O_RDONLY);
    if (fd >= 0) {
        n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            if (buf[0] == '0')
                return 0;
        }
    }

    snprintf(path, sizeof(path), "/sys/class/net/%s/operstate", ifname);
    fd = open(path, O_RDONLY);
    if (fd >= 0) {
        n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            if (strncmp(buf, "down", 4) == 0)
                return 0;
        }
    }

    return 1;
}

static int link_is_available(const autorate_t *ar)
{
    if (!if_nametoindex(ar->cfg.ul_if))
        return 0;
    return uplink_has_carrier(ar->cfg.ul_if) ? 1 : 0;
}

static void cancel_control_timers(autorate_t *ar)
{
    uloop_timeout_cancel(&ar->rate_timer);
    uloop_timeout_cancel(&ar->health_timer);
}

static void arm_control_timers(autorate_t *ar)
{
    const cake_config_t *c = &ar->cfg;
    int64_t interval = ar->monitor_interval_us > 0
        ? ar->monitor_interval_us
        : c->monitor_achieved_rates_interval_us;
    if (interval < 1)
        interval = 1;

    ar->rate_timer.cb = rate_timer_cb;
    ar->t_next_rate_us = now_us() + interval;
    int ms = (int)((interval + 999) / 1000);
    if (ms < 1) ms = 1;
    uloop_timeout_set(&ar->rate_timer, ms);

    ar->health_timer.cb = health_timer_cb;
    int hms = (int)(c->reflector_health_check_interval_us / 1000);
    if (hms < 1) hms = 1;
    uloop_timeout_set(&ar->health_timer, hms);
}

static void reset_link_metrics(autorate_t *ar)
{
    const cake_config_t *c = &ar->cfg;
    int bdw = c->bufferbloat_detection_window;

    memset(ar->dl_delays,        0, (size_t)bdw * sizeof(*ar->dl_delays));
    memset(ar->ul_delays,        0, (size_t)bdw * sizeof(*ar->ul_delays));
    memset(ar->dl_owd_deltas_us, 0, (size_t)bdw * sizeof(*ar->dl_owd_deltas_us));
    memset(ar->ul_owd_deltas_us, 0, (size_t)bdw * sizeof(*ar->ul_owd_deltas_us));
    ar->main_state             = STATE_RUNNING;
    ar->stall_fresh            = 0;
    ar->global_timeout         = 0;
    ar->sustained_idle         = 0;
    ar->t_sustained_idle_us    = 0;
    ar->delays_idx             = 0;
    ar->delays_fill            = 0;
    ar->sum_dl_delays          = 0;
    ar->sum_ul_delays          = 0;
    ar->sum_dl_owd_deltas_us   = 0;
    ar->sum_ul_owd_deltas_us   = 0;
    ar->avg_owd_delta_us[DIR_DL] = 0;
    ar->avg_owd_delta_us[DIR_UL] = 0;
    ar->global_last_response_us = 0;

    for (int i = 0; i < ar->no_active_reflectors; i++) {
        reflector_t *r = &ar->reflectors[i];
        r->baseline_valid       = 0;
        r->dl_owd_baseline_us   = 0;
        r->ul_owd_baseline_us   = 0;
        r->dl_owd_delta_ewma_us = 0;
        r->ul_owd_delta_ewma_us = 0;
        r->last_response_us     = 0;
        memset(r->offences, 0, sizeof(r->offences));
        r->sum_offences = 0;
        r->offences_idx = 0;
    }
    for (int i = 0; i < ar->pool_n; i++)
        ar->retained[i].valid = 0;
    int64_t now = now_us();
    ar->t_last_replacement_us = now;
    ar->t_last_comparison_us  = now;
}

static void enter_running(autorate_t *ar, int fresh_link)
{
    ar->link_up = 1;
    ar->main_state = STATE_RUNNING;

    if (fresh_link)
        reset_link_metrics(ar);

    compute_max_wire_bits(ar);
    update_compensation(ar);

    if (ar->icmp_sock < 0 && start_pinger(ar) < 0)
        ar_set_error(ar, "failed to start integrated pinger: %m");

    arm_control_timers(ar);
}

static void leave_running(autorate_t *ar, const char *reason)
{
    cancel_control_timers(ar);
    stop_pinger(ar);
    cake_teardown(ar);
    ar->link_up = 0;
    ar->main_state = STATE_WAITING;
    ar->shaper_rate_kbps[DIR_DL] = ar->cfg.base_dl_shaper_rate_kbps;
    ar->shaper_rate_kbps[DIR_UL] = ar->cfg.base_ul_shaper_rate_kbps;
    if (reason)
        ar_set_error(ar, "%s", reason);
    write_status_file(ar);
}

/*
 * try_start – attempt CAKE setup while the WAN is available.
 * Returns 0 when at least one needed path is running, -1 otherwise.
 */
static int try_start(autorate_t *ar)
{
    const cake_config_t *c = &ar->cfg;

    if (!link_is_available(ar)) {
        char msg[sizeof(ar->last_error)];
        snprintf(msg, sizeof(msg), "waiting for WAN interface '%s' (%s)",
                 c->ul_if,
                 if_nametoindex(c->ul_if) ? "no carrier" : "not present");
        ar_set_error(ar, "%s", msg);
        ar->main_state = STATE_WAITING;
        ar->link_up = 0;
        write_status_file(ar);
        return -1;
    }

    if (cake_setup(ar) < 0) {
        ar->main_state = STATE_WAITING;
        ar->link_up = 0;
        write_status_file(ar);
        return -1;
    }

    enter_running(ar, 1);
    return 0;
}

static void arm_if_up_timer(autorate_t *ar)
{
    int ms;
    if (ar->main_state == STATE_WAITING)
        ms = 1000;
    else
        ms = (int)(ar->cfg.if_up_check_interval_us / 1000);
    if (ms < 1000)
        ms = 1000;
    uloop_timeout_set(&ar->if_up_timer, ms);
}

/*
 * if_up_timer_cb – polls the WAN interface state and verifies qdisc
 * topology.  WAITING mode retries every second; running mode uses
 * if_up_check_interval_us.  Link-monitor events call this early.
 */
static void if_up_timer_cb(struct uloop_timeout *t)
{
    autorate_t    *ar = container_of(t, autorate_t, if_up_timer);
    cake_config_t *c  = &ar->cfg;

    int iface_present = (if_nametoindex(c->ul_if) != 0);
    if (iface_present && !uplink_has_carrier(c->ul_if))
        iface_present = 0;

    if (!iface_present) {
        if (ar->link_up) {
            char msg[128];
            syslog(LOG_WARNING,
                   "WAN interface '%s' %s – pausing rate control",
                   c->ul_if,
                   if_nametoindex(c->ul_if) ? "lost carrier" : "disappeared");
            snprintf(msg, sizeof(msg), "WAN interface '%s' %s",
                     c->ul_if,
                     if_nametoindex(c->ul_if) ? "has no carrier" : "is not present");
            leave_running(ar, msg);
        } else {
            char msg[128];
            snprintf(msg, sizeof(msg), "waiting for WAN interface '%s' (%s)",
                     c->ul_if,
                     if_nametoindex(c->ul_if) ? "no carrier" : "not present");
            ar_set_error(ar, "%s", msg);
            ar->main_state = STATE_WAITING;
            write_status_file(ar);
        }
    } else if (!ar->link_up) {
        syslog(LOG_INFO,
               "WAN interface '%s' available – starting rate control",
               c->ul_if);
        if (try_start(ar) == 0)
            syslog(LOG_INFO,
                   "started instance '%s' dl=%s ul=%s ping_type=%s ping_bind=%s",
                   c->instance_id, c->dl_if, c->ul_if,
                   c->ping_type == 1 ? "ICMP-timestamp(13)" : "ICMP-echo(8)",
                   c->ping_bind_if[0] ? c->ping_bind_if : "(unbound)");
    } else {
        /* Deferred UL path retry (e.g. CAKE kmod loaded late). */
        if (!ar->ul_setup_done && c->adjust_ul_shaper_rate && c->ul_if[0]) {
            cake_qdisc_opts_t ul_opts = make_ul_opts(c);
            if (tc_ul_setup(ar->tc_nl, c->ul_if,
                            ar->shaper_rate_kbps[DIR_UL], &ul_opts) == 0) {
                ar->ul_setup_done = 1;
                ar->last_shaper_rate_kbps[DIR_UL] = ar->shaper_rate_kbps[DIR_UL];
                syslog(LOG_INFO, "if_up: UL path ready on '%s'", c->ul_if);
                if (ar->dl_setup_done || !(c->adjust_dl_shaper_rate && c->dl_if[0]))
                    ar_clear_error(ar);
            }
        }

        /* Self-heal: detect external deletion of our CAKE topology. */
        int check_dl = ar->dl_setup_done;
        int check_ul = ar->ul_setup_done;
        if (check_dl || check_ul) {
            int v = tc_verify(ar->tc_nl, c->ul_if, c->dl_if,
                              check_ul, check_dl);
            if (v == 0) {
                ar_set_error(ar, "CAKE topology changed: %s",
                             tc_nl_last_error(ar->tc_nl));
                cancel_control_timers(ar);
                stop_pinger(ar);
                cake_teardown(ar);
                ar->shaper_rate_kbps[DIR_DL] = c->base_dl_shaper_rate_kbps;
                ar->shaper_rate_kbps[DIR_UL] = c->base_ul_shaper_rate_kbps;
                if (try_start(ar) == 0)
                    syslog(LOG_INFO, "recreated CAKE topology on '%s'", c->ul_if);
            } else if (v < 0 && errno == ENODEV) {
                leave_running(ar, "WAN or IFB interface disappeared");
            }
        }
    }

    arm_if_up_timer(ar);
}

static void startup_timer_cb(struct uloop_timeout *t)
{
    autorate_t *ar = container_of(t, autorate_t, startup_timer);
    const cake_config_t *c = &ar->cfg;

    ar->startup_done = 1;

    if (!link_is_available(ar)) {
        if (!ar->last_error[0])
            ar_set_error(ar, "waiting for WAN interface '%s' (%s)",
                         c->ul_if,
                         if_nametoindex(c->ul_if) ? "no carrier" : "not present");
        ar->main_state = STATE_WAITING;
        ar->link_up = 0;
        write_status_file(ar);
        syslog(LOG_INFO, "instance '%s' waiting for WAN '%s'",
               ar->cfg.instance_id, c->ul_if);
    } else if (try_start(ar) == 0) {
        syslog(LOG_INFO,
               "started instance '%s' dl=%s ul=%s ping_type=%s ping_bind=%s",
               c->instance_id, c->dl_if, c->ul_if,
               c->ping_type == 1 ? "ICMP-timestamp(13)" : "ICMP-echo(8)",
               c->ping_bind_if[0] ? c->ping_bind_if : "(unbound)");
    } else {
        syslog(LOG_WARNING, "instance '%s' startup deferred: %s",
               c->instance_id, ar->last_error);
    }

    arm_if_up_timer(ar);
}

static void link_event_cb(struct uloop_fd *u, unsigned int events)
{
    (void)events;
    autorate_t *ar = container_of(u, autorate_t, link_ufd);
    tc_link_event_t ev[32];
    int n = tc_link_monitor_read(ar->link_fd, ev, 32);
    if (n <= 0)
        return;

    int relevant = 0;
    unsigned int ul_idx = if_nametoindex(ar->cfg.ul_if);
    unsigned int dl_idx = ar->cfg.dl_if[0] ? if_nametoindex(ar->cfg.dl_if) : 0;
    unsigned int bind_idx = ar->cfg.ping_bind_if[0]
        ? if_nametoindex(ar->cfg.ping_bind_if) : 0;

    for (int i = 0; i < n; i++) {
        tc_link_event_t *e = &ev[i];
        if (e->gone < 0) {            /* ENOBUFS resync marker */
            relevant = 1;
            break;
        }
        if ((ul_idx && e->ifindex == ul_idx) ||
            (dl_idx && e->ifindex == dl_idx) ||
            (bind_idx && e->ifindex == bind_idx) ||
            (e->ifname[0] &&
             (strcmp(e->ifname, ar->cfg.ul_if) == 0 ||
              strcmp(e->ifname, ar->cfg.dl_if) == 0 ||
              (ar->cfg.ping_bind_if[0] &&
               strcmp(e->ifname, ar->cfg.ping_bind_if) == 0)))) {
            relevant = 1;
            break;
        }
    }

    if (!relevant || !ar->startup_done)
        return;

    /*
     * React immediately to carrier/interface transitions instead of
     * waiting for if_up_check_interval.  A down/up cycle tears down the
     * old socket via leave_running() and lets try_start() reopen and
     * rebind the ICMP socket to the current interface.
     */
    if_up_timer_cb(&ar->if_up_timer);
}

/* ────────────────────────────────────────────────────────────── */
/*  Daemon entry point – dynamic (adaptive) instances             */
/* ────────────────────────────────────────────────────────────── */
static int daemon_run(const char *section)
{
    autorate_t ar;
    memset(&ar, 0, sizeof(ar));
    ar.icmp_sock  = -1;
    ar.rm.rx_fd   = -1;
    ar.rm.tx_fd   = -1;
    ar.link_fd    = -1;
    ar.main_state = STATE_WAITING;
    history_init(&ar.history);

    /* ── Load configuration ──────────────────────────────────── */
    if (config_load(section, &ar.cfg) < 0) {
        fprintf(stderr, "antilag: failed to load UCI config '%s'\n",
                section);
        syslog(LOG_ERR, "failed to load UCI config section '%s'", section);
        return 1;
    }

    if (!ar.cfg.enabled) {
        syslog(LOG_INFO, "instance '%s' disabled, exiting", section);
        return 0;
    }

    /*
     * Static instances do not run a daemon: install the fixed-rate qdiscs
     * now and exit.  This keeps the legacy `antilag <section>` invocation
     * working if an old init script is still in place.
     */
    if (ar.cfg.mode == MODE_STATIC)
        return static_apply(section);

    /* ── Per-instance status file paths ──────────────────────── */
    if (!instance_id_valid(ar.cfg.instance_id)) {
        syslog(LOG_ERR, "invalid section name '%s' – use [A-Za-z0-9_-] only",
               ar.cfg.instance_id);
        return 1;
    }
    snprintf(ar.status_path, sizeof(ar.status_path),
             "/var/run/antilag-%s.json", ar.cfg.instance_id);
    snprintf(ar.status_tmp_path, sizeof(ar.status_tmp_path),
             "/var/run/antilag-%s.json.tmp", ar.cfg.instance_id);

    if (ar.cfg.no_pingers < 1) {
        syslog(LOG_ERR, "no_pingers must be >= 1");
        return 1;
    }

    /* ── Per-section daemon lock (prevents duplicate daemons) ── */
    char lock_path[96];
    int  lock_fd = -1;
    int  lock_rc;
    snprintf(lock_path, sizeof(lock_path), "/var/run/antilag-%s.lock",
             ar.cfg.instance_id);
    lock_rc = instance_lock_acquire(lock_path, &lock_fd);
    if (lock_rc == 1) {
        syslog(LOG_WARNING,
               "instance '%s' already running (lock %s busy)",
               section, lock_path);
        return 0;
    }
    if (lock_rc < 0) {
        syslog(LOG_ERR, "cannot lock '%s': %m", lock_path);
        return 1;
    }

    /* ── Allocate OWD sliding windows ────────────────────────── */
    if (init_windows(&ar) < 0) {
        syslog(LOG_ERR, "out of memory allocating OWD windows");
        instance_lock_release(&lock_fd);
        return 1;
    }

    /* Active reflectors = first min(no_pingers, no_reflectors) entries. */
    ar.no_active_reflectors =
        (ar.cfg.no_pingers < ar.cfg.no_reflectors)
        ? ar.cfg.no_pingers
        : ar.cfg.no_reflectors;
    ar.pool_n = ar.cfg.no_reflectors;
    for (int i = 0; i < ar.pool_n; i++) {
        ar.pool_order[i] = i;
        ar.retained[i].valid = 0;
    }

    for (int i = 0; i < ar.no_active_reflectors; i++)
        snprintf(ar.reflectors[i].addr, 64, "%s", ar.cfg.reflectors[i]);

    /* Initial shaper rates */
    ar.shaper_rate_kbps[DIR_DL] = ar.cfg.base_dl_shaper_rate_kbps;
    ar.shaper_rate_kbps[DIR_UL] = ar.cfg.base_ul_shaper_rate_kbps;

    /* Status file for LuCI */
    ar.t_started_us = now_us();
    ar.t_last_summary_us       = ar.t_started_us;
    ar.t_last_census_us        = ar.t_started_us;
    ar.t_last_replacement_us = ar.t_started_us;
    ar.t_last_comparison_us  = ar.t_started_us;

    ar.ping_response_interval_us =
        ar.cfg.reflector_ping_interval_us / ar.no_active_reflectors;
    ar.tcp_tc_blamed = -1;

    /* ── Open netlink socket ─────────────────────────────────── */
    ar.tc_nl = tc_nl_open();
    if (!ar.tc_nl) {
        syslog(LOG_ERR, "tc_netlink: failed to open netlink socket");
        free(ar.dl_delays);
        free(ar.ul_delays);
        free(ar.dl_owd_deltas_us);
        free(ar.ul_owd_deltas_us);
        instance_lock_release(&lock_fd);
        return 1;
    }

    /* ── Initialise rate monitor and compensation ────────────── */
    rate_monitor_init(&ar.rm, ar.cfg.dl_if, ar.cfg.ul_if);
    compute_max_wire_bits(&ar);
    update_compensation(&ar);

    /* ── uloop event loop ────────────────────────────────────── */
    uloop_init();
    signal(SIGINT,  handle_signal);
    signal(SIGTERM, handle_signal);

    antilag_ubus_init(ar.cfg.instance_id, fill_ubus_status, &ar);
    emit_meta(&ar);

    ar.if_up_timer.cb = if_up_timer_cb;
    ar.startup_timer.cb = startup_timer_cb;

    ar.link_fd = tc_link_monitor_open();
    if (ar.link_fd >= 0) {
        ar.link_ufd.fd = ar.link_fd;
        ar.link_ufd.cb = link_event_cb;
        if (uloop_fd_add(&ar.link_ufd, ULOOP_READ) < 0) {
            close(ar.link_fd);
            ar.link_fd = -1;
        }
    }

    /*
     * Startup wait is non-blocking: the event loop runs (and can react
     * to WAN/link events) while the timer elapses.
     */
    if (ar.cfg.startup_wait_us > 0) {
        int ms = (int)((ar.cfg.startup_wait_us + 999) / 1000);
        if (ms < 1) ms = 1;
        uloop_timeout_set(&ar.startup_timer, ms);
    } else {
        startup_timer_cb(&ar.startup_timer);
    }

    uloop_run();
    antilag_ubus_shutdown();
    uloop_done();

    /* ── Graceful shutdown ───────────────────────────────────── */
    syslog(LOG_INFO, "shutting down instance '%s'", section);

    uloop_timeout_cancel(&ar.startup_timer);
    uloop_timeout_cancel(&ar.if_up_timer);
    cancel_control_timers(&ar);
    stop_pinger(&ar);
    cake_teardown(&ar);

    if (ar.link_ufd.registered)
        uloop_fd_delete(&ar.link_ufd);
    if (ar.link_fd >= 0)
        close(ar.link_fd);

    /* Remove status file so LuCI shows the service as stopped */
    unlink(ar.status_path);

    tc_nl_close(ar.tc_nl);
    ar.tc_nl = NULL;
    rate_monitor_cleanup(&ar.rm);

    free(ar.dl_delays);
    free(ar.ul_delays);
    free(ar.dl_owd_deltas_us);
    free(ar.ul_owd_deltas_us);
    instance_lock_release(&lock_fd);

    return 0;
}

/* ────────────────────────────────────────────────────────────── */
/*  main – subcommand dispatch                                    */
/*                                                                */
/*    antilag run      <section> run the adaptive daemon          */
/*    antilag apply    <section> one-shot install of a static     */
/*                               instance (init + iface hotplug)  */
/*    antilag stop     <section> tear down an instance's qdiscs   */
/*    antilag validate <section> validate UCI config without      */
/*                               touching the running instance    */
/*    antilag <section>          legacy alias for `run`           */
/* ────────────────────────────────────────────────────────────── */
static int validate_instance(const char *section)
{
    cake_config_t cfg;
    int rc;

    config_set_verbose(1);
    rc = config_load(section, &cfg);
    config_set_verbose(0);
    if (rc < 0) {
        fprintf(stderr, "antilag: config section '%s' is invalid\n", section);
        return 1;
    }
    printf("antilag: config section '%s' is valid (%s, %s)\n", section,
           cfg.mode == MODE_STATIC ? "static" : "dynamic",
           cfg.enabled ? "enabled" : "disabled");
    return 0;
}

int main(int argc, char *argv[])
{
    const char *action  = "run";
    const char *section = "wan";
    int         rc;

    openlog("antilag", LOG_PID | LOG_NDELAY, LOG_DAEMON);

    if (argc > 1 &&
        (strcmp(argv[1], "run")      == 0 ||
         strcmp(argv[1], "apply")    == 0 ||
         strcmp(argv[1], "stop")     == 0 ||
         strcmp(argv[1], "validate") == 0)) {
        action = argv[1];
        if (argc > 2 && argv[2][0])
            section = argv[2];
    } else if (argc > 1 && argv[1][0]) {
        section = argv[1];          /* legacy: `antilag <section>` */
    }

    if (strcmp(action, "apply") == 0)
        rc = static_apply(section);
    else if (strcmp(action, "stop") == 0)
        rc = instance_stop(section);
    else if (strcmp(action, "validate") == 0)
        rc = validate_instance(section);
    else
        rc = daemon_run(section);

    closelog();
    return rc;
}
