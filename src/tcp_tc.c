/*
 * tcp_tc.c – libbpf loader for antilag_tc.bpf.c.
 *
 * Deliberately optional: if the kernel lacks CONFIG_NET_CLS_BPF, the BPF
 * object is missing, or loading fails, the caller keeps running with the
 * existing ICMP/CAKE control loop and reports the reason in status/ubus.
 */
#define _GNU_SOURCE
#include "tcp_tc.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <sys/resource.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <linux/pkt_sched.h>
#include <net/if.h>

struct tcp_tc {
    struct bpf_object *obj;
    int prog_ingress_fd;
    int prog_egress_fd;
    int stats_fd;
    int cfg_fd;
    int ifindex;
    struct bpf_tc_opts ingress_opts;
    struct bpf_tc_opts egress_opts;
    int attached_ingress;
    int attached_egress;
    int cpus;
    struct tc_stats_u *buf;
};

/* Must match antilag_tc.bpf.c */
struct tc_stats_u {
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
    uint32_t pad;
};

struct tc_cfg_u {
    uint32_t ack_priority;
    uint32_t flags;
};

static void set_err(char *err, size_t errlen, const char *msg)
{
    if (err && errlen)
        snprintf(err, errlen, "%s", msg);
}

static struct bpf_program *find_prog(struct bpf_object *obj, const char *name)
{
    struct bpf_program *p = bpf_object__find_program_by_name(obj, name);
    if (p)
        return p;
    /* Some libbpf versions use the section suffix as the name. */
    struct bpf_program *prog;
    bpf_object__for_each_program(prog, obj) {
        const char *sec = bpf_program__section_name(prog);
        if (sec && strstr(sec, name))
            return prog;
    }
    return NULL;
}

static int detach_one(struct tcp_tc *ctx, int ingress)
{
    struct bpf_tc_hook hook = {
        .sz = sizeof(hook),
        .ifindex = ctx->ifindex,
        .attach_point = ingress ? BPF_TC_INGRESS : BPF_TC_EGRESS,
    };
    struct bpf_tc_opts *opts = ingress ? &ctx->ingress_opts : &ctx->egress_opts;
    int r = bpf_tc_detach(&hook, opts);
    if (r && r != -ENOENT && r != -EINVAL)
        return r;
    return 0;
}

void tcp_tc_stop(tcp_tc_t *ctx)
{
    if (!ctx)
        return;
    if (ctx->attached_ingress)
        detach_one(ctx, 1);
    if (ctx->attached_egress)
        detach_one(ctx, 0);
    if (ctx->obj)
        bpf_object__close(ctx->obj);
    free(ctx->buf);
    free(ctx);
}

tcp_tc_t *tcp_tc_start(const char *ifname, const char *bpf_obj_path,
                       int shadow, int delay_attribution,
                       uint32_t ack_priority, int ack_enabled,
                       char *err, size_t errlen)
{
    (void)shadow;
    if (err && errlen)
        err[0] = '\0';
    if (!ifname || !bpf_obj_path) {
        set_err(err, errlen, "missing interface or BPF object path");
        return NULL;
    }
    int ifindex = if_nametoindex(ifname);
    if (!ifindex) {
        set_err(err, errlen, "WAN interface not present");
        return NULL;
    }

    tcp_tc_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) {
        set_err(err, errlen, "out of memory");
        return NULL;
    }
    ctx->ifindex = ifindex;
    /* Best-effort: BPF map/program memory limits on older kernels. */
    struct rlimit rlim = { RLIM_INFINITY, RLIM_INFINITY };
    setrlimit(RLIMIT_MEMLOCK, &rlim);
    ctx->prog_ingress_fd = -1;
    ctx->prog_egress_fd = -1;
    ctx->stats_fd = -1;
    ctx->cfg_fd = -1;

    ctx->obj = bpf_object__open_file(bpf_obj_path, NULL);
    long oerr = libbpf_get_error(ctx->obj);
    if (oerr) {
        char m[160];
        snprintf(m, sizeof(m), "open %s: %s", bpf_obj_path, strerror((int)-oerr));
        set_err(err, errlen, m);
        ctx->obj = NULL;
        goto fail;
    }

    struct bpf_program *pin = find_prog(ctx->obj, "antilag_ingress");
    struct bpf_program *peg = find_prog(ctx->obj, "antilag_egress");
    if (!pin || !peg) {
        set_err(err, errlen, "BPF programs antilag_ingress/antilag_egress not found");
        goto fail;
    }
    bpf_program__set_type(pin, BPF_PROG_TYPE_SCHED_CLS);
    bpf_program__set_type(peg, BPF_PROG_TYPE_SCHED_CLS);

    int r = bpf_object__load(ctx->obj);
    if (r) {
        char m[160];
        snprintf(m, sizeof(m), "load BPF object: %s", strerror(-r));
        set_err(err, errlen, m);
        goto fail;
    }

    struct bpf_map *stats_map = bpf_object__find_map_by_name(ctx->obj, "stats_map");
    struct bpf_map *cfg_map = bpf_object__find_map_by_name(ctx->obj, "cfg_map");
    if (!stats_map || !cfg_map) {
        set_err(err, errlen, "BPF maps stats_map/cfg_map not found");
        goto fail;
    }
    ctx->stats_fd = bpf_map__fd(stats_map);
    ctx->cfg_fd = bpf_map__fd(cfg_map);
    ctx->prog_ingress_fd = bpf_program__fd(pin);
    ctx->prog_egress_fd = bpf_program__fd(peg);
    if (ctx->stats_fd < 0 || ctx->cfg_fd < 0 ||
        ctx->prog_ingress_fd < 0 || ctx->prog_egress_fd < 0) {
        set_err(err, errlen, "invalid BPF fd after load");
        goto fail;
    }

    uint32_t zero = 0;
    struct tc_cfg_u cfg = {
        .ack_priority = ack_priority,
        .flags = ack_enabled ? 1U : 0U,
    };
    if (bpf_map_update_elem(ctx->cfg_fd, &zero, &cfg, BPF_ANY) < 0) {
        char m[160];
        snprintf(m, sizeof(m), "update cfg_map: %s", strerror(errno));
        set_err(err, errlen, m);
        goto fail;
    }

    struct bpf_tc_hook hook = {
        .sz = sizeof(hook),
        .ifindex = ifindex,
        .attach_point = BPF_TC_INGRESS | BPF_TC_EGRESS,
    };
    r = bpf_tc_hook_create(&hook);
    if (r && r != -EEXIST) {
        char m[160];
        snprintf(m, sizeof(m), "create clsact: %s", strerror(-r));
        set_err(err, errlen, m);
        goto fail;
    }

    struct bpf_tc_hook ihook = {
        .sz = sizeof(ihook),
        .ifindex = ifindex,
        .attach_point = BPF_TC_INGRESS,
    };
    struct bpf_tc_hook ehook = {
        .sz = sizeof(ehook),
        .ifindex = ifindex,
        .attach_point = BPF_TC_EGRESS,
    };
    /*
     * Priority 1 makes these run before the mirred ingress redirect
     * (priority 10 in tc_netlink.c), which would otherwise consume the
     * packet before the ingress observer sees it.  Explicit handles let
     * detach remove exactly the filter we attached.
     */
    ctx->ingress_opts.sz = sizeof(ctx->ingress_opts);
    ctx->ingress_opts.prog_fd = ctx->prog_ingress_fd;
    ctx->ingress_opts.handle = 1;
    ctx->ingress_opts.priority = 1;
    ctx->egress_opts.sz = sizeof(ctx->egress_opts);
    ctx->egress_opts.prog_fd = ctx->prog_egress_fd;
    ctx->egress_opts.handle = 1;
    ctx->egress_opts.priority = 1;

    r = bpf_tc_attach(&ihook, &ctx->ingress_opts);
    if (r) {
        char m[160];
        snprintf(m, sizeof(m), "attach ingress: %s", strerror(-r));
        set_err(err, errlen, m);
        goto fail;
    }
    ctx->attached_ingress = 1;

    r = bpf_tc_attach(&ehook, &ctx->egress_opts);
    if (r) {
        char m[160];
        snprintf(m, sizeof(m), "attach egress: %s", strerror(-r));
        set_err(err, errlen, m);
        goto fail;
    }
    ctx->attached_egress = 1;

    ctx->cpus = libbpf_num_possible_cpus();
    if (ctx->cpus <= 0) {
        set_err(err, errlen, "cannot determine CPU count for BPF stats");
        goto fail;
    }
    ctx->buf = calloc((size_t)ctx->cpus, sizeof(*ctx->buf));
    if (!ctx->buf) {
        set_err(err, errlen, "out of memory for BPF stats");
        goto fail;
    }

    syslog(LOG_INFO,
           "tcp_tc: attached to %s (shadow=%d attribution=%d ack_share=%s priority=0x%x)",
           ifname, shadow, delay_attribution,
           ack_enabled ? "on" : "off", ack_priority);
    return ctx;

fail:
    /* Preserve error text while cleaning up. */
    char saved[160];
    snprintf(saved, sizeof(saved), "%s", (err && err[0]) ? err : "BPF setup failed");
    tcp_tc_stop(ctx);
    set_err(err, errlen, saved);
    return NULL;
}

int tcp_tc_poll(tcp_tc_t *ctx, tcp_tc_stats_t *out)
{
    if (!ctx || !out)
        return -1;
    uint32_t zero = 0;
    if (bpf_map_lookup_elem(ctx->stats_fd, &zero, ctx->buf) < 0)
        return -1;

    tcp_tc_stats_t s;
    memset(&s, 0, sizeof(s));
    s.ok = 1;
    s.rtt_min_us = 0;
    for (int i = 0; i < ctx->cpus; i++) {
        struct tc_stats_u *c = &ctx->buf[i];
        s.packets += c->packets;
        s.bytes += c->bytes;
        s.tcp_packets += c->tcp_packets;
        s.pure_ack_packets += c->pure_ack_packets;
        s.pure_ack_bytes += c->pure_ack_bytes;
        s.rtt_samples += c->rtt_samples;
        s.rtt_sum_us += c->rtt_sum_us;
        if (c->rtt_min_us && (s.rtt_min_us == 0 || c->rtt_min_us < s.rtt_min_us))
            s.rtt_min_us = c->rtt_min_us;
        if (c->rtt_max_us > s.rtt_max_us)
            s.rtt_max_us = c->rtt_max_us;
        if (c->rtt_last_us > s.rtt_last_us)
            s.rtt_last_us = c->rtt_last_us;
    }
    s.shadow = out->shadow;
    s.delay_attribution = out->delay_attribution;
    s.ul_congest_ack_share = out->ul_congest_ack_share;
    s.ack_priority = out->ack_priority;
    snprintf(s.reason, sizeof(s.reason), "%s", out->reason);
    *out = s;
    return 0;
}
