#define _GNU_SOURCE
#include "config.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <uci.h>

/* ── helpers ─────────────────────────────────────────────────── */

static const char *uci_get(struct uci_context *ctx,
                            struct uci_section *s, const char *opt)
{
    struct uci_option *o = uci_lookup_option(ctx, s, opt);
    if (o && o->type == UCI_TYPE_STRING && o->v.string && o->v.string[0])
        return o->v.string;
    return NULL;
}

static int config_verbose;

void config_set_verbose(int enabled)
{
    config_verbose = enabled ? 1 : 0;
}

static void config_log(int priority, const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vsyslog(priority, fmt, ap);
    va_end(ap);

    if (config_verbose && priority <= LOG_WARNING) {
        fputs("antilag: ", stderr);
        va_start(ap, fmt);
        vfprintf(stderr, fmt, ap);
        va_end(ap);
        fputc('\n', stderr);
    }
}

static void log_bad_value(const char *name, const char *value)
{
    config_log(LOG_WARNING,
               "config: ignoring invalid value '%s' for option '%s'",
               value ? value : "", name);
}

/*
 * derive_dl_if – shorten the download-IFB name when it exceeds the
 * kernel's 15-character interface-name limit (IFNAMSIZ - 1).
 *
 * "ifb-<ul_if>" normally fits.  When ul_if is so long that the derived
 * name does not (e.g. pppoe-wentel6 -> 17 chars, which RTM_NEWLINK
 * rejects with EINVAL), fall back to "ifb" + the first 8 characters of
 * ul_if + 4 hex digits of a djb2 hash of the full name (3 + 8 + 4 = 15),
 * so distinct long names stay distinct.  Deterministic across boots.
 * Keep in sync with the LuCI deriveDlIf() helper in luci-app-antilag/
 * www/luci-static/resources/view/antilag.js.
 */
static void derive_dl_if(cake_config_t *cfg)
{
    char name[16];
    unsigned long h = 5381;
    const char *p;

    if (strlen(cfg->dl_if) <= 15 || !cfg->ul_if[0])
        return;

    for (p = cfg->ul_if; *p; p++)
        h = (h * 33 + (unsigned char)*p) & 0xffffffffUL;

    snprintf(name, sizeof(name), "ifb%.8s%04lx",
             cfg->ul_if, h & 0xffffUL);

    config_log(LOG_WARNING,
           "config: dl_if '%s' exceeds the kernel's 15-character "
           "interface-name limit, using '%s' (derived from ul_if '%s')",
           cfg->dl_if, name, cfg->ul_if);

    snprintf(cfg->dl_if, sizeof(cfg->dl_if), "%s", name);
}

static const char *skip_space(const char *s)
{
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
        s++;
    return s;
}

static int parse_long_strict(const char *s, long *out)
{
    char *end;
    long v;

    if (!s || !*skip_space(s))
        return -1;
    errno = 0;
    v = strtol(s, &end, 10);
    if (errno == ERANGE || end == s)
        return -1;
    end = (char *)skip_space(end);
    if (*end)
        return -1;
    *out = v;
    return 0;
}

static int parse_uint32_strict(const char *s, uint32_t *out)
{
    char *end;
    unsigned long v;
    const char *p;

    if (!s || !(p = skip_space(s)) || !*p || *p == '-')
        return -1;
    errno = 0;
    v = strtoul(s, &end, 10);
    if (errno == ERANGE || end == s || v > UINT32_MAX)
        return -1;
    end = (char *)skip_space(end);
    if (*end)
        return -1;
    *out = (uint32_t)v;
    return 0;
}

/*
 * parse_fixed – convert a decimal string to integer with a given scale.
 *
 *   parse_fixed("0.3",  1000000) == 300000   (0.3 s > µs)
 *   parse_fixed("0.001",1000000) == 1000     (α = 0.001 in _fp)
 *   parse_fixed("10",   1000000) == 10000000 (10 s > µs)
 *   parse_fixed("1.04", 1000000) == 1040000  (rate multiplier)
 *
 * No floating-point instructions are generated.  Rejects junk, multiple
 * decimal points, and overflow instead of silently truncating.
 */
static int parse_fixed(const char *s, int64_t scale, int64_t *out)
{
    int neg = 0;
    int64_t intpart = 0, fracpart = 0, fracdiv = 1;
    int fracdigits = 0;

    if (!s)
        return -1;
    s = skip_space(s);

    if (*s == '-') { neg = 1; s++; }
    else if (*s == '+') s++;

    if (*s < '0' || *s > '9')
        return -1;

    while (*s >= '0' && *s <= '9') {
        int d = *s++ - '0';
        if (intpart > (INT64_MAX - d) / 10)
            return -1;
        intpart = intpart * 10 + d;
    }

    if (*s == '.') {
        s++;
        if (*s < '0' || *s > '9')
            return -1;
        while (*s >= '0' && *s <= '9') {
            if (fracdigits < 9) {
                fracpart = fracpart * 10 + (*s - '0');
                fracdiv *= 10;
            }
            fracdigits++;
            s++;
        }
    }

    s = skip_space(s);
    if (*s)
        return -1;

    if (intpart > (INT64_MAX / scale))
        return -1;
    int64_t frac = fracpart * scale / fracdiv;
    if (frac > INT64_MAX - intpart * scale)
        return -1;
    int64_t result = intpart * scale + frac;
    *out = neg ? -result : result;
    return 0;
}

#define UCI_STR(field, name) \
    do { const char *_v = uci_get(ctx, sec, name); \
         if (_v) snprintf(cfg->field, sizeof(cfg->field), "%s", _v); } while (0)

#define UCI_INT(field, name) \
    do { const char *_v = uci_get(ctx, sec, name); \
         if (_v) { long _n; \
             if (parse_long_strict(_v, &_n) == 0 && \
                 _n >= INT_MIN && _n <= INT_MAX) \
                 cfg->field = (int)_n; \
             else log_bad_value(name, _v); \
         } } while (0)

#define UCI_U32(field, name) \
    do { const char *_v = uci_get(ctx, sec, name); \
         if (_v) { uint32_t _n; \
             if (parse_uint32_strict(_v, &_n) == 0) cfg->field = _n; \
             else log_bad_value(name, _v); \
         } } while (0)

#define UCI_MS_US(field, name) \
    do { const char *_v = uci_get(ctx, sec, name); \
         if (_v) { int64_t _n; \
             if (parse_fixed(_v, 1000LL, &_n) == 0) cfg->field = _n; \
             else log_bad_value(name, _v); \
         } } while (0)

#define UCI_S_US(field, name) \
    do { const char *_v = uci_get(ctx, sec, name); \
         if (_v) { int64_t _n; \
             if (parse_fixed(_v, 1000000LL, &_n) == 0) cfg->field = _n; \
             else log_bad_value(name, _v); \
         } } while (0)

#define UCI_FP(field, name) \
    do { const char *_v = uci_get(ctx, sec, name); \
         if (_v) { int64_t _n; \
             if (parse_fixed(_v, 1000000LL, &_n) == 0) cfg->field = _n; \
             else log_bad_value(name, _v); \
         } } while (0)

/* ── defaults ────────────────────────────────────────────────── */

const char *config_mode_name(int mode)
{
    return (mode == MODE_STATIC) ? "static" : "dynamic";
}

static const char *const default_reflectors[] = {
    "1.1.1.1", "1.0.0.1",
    "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "9.9.9.10",
    "94.140.14.15",  "94.140.14.140",
    "208.67.220.220","208.67.222.222",
    NULL
};

static void set_default_reflectors(cake_config_t *cfg)
{
    cfg->no_reflectors = 0;
    for (int i = 0; default_reflectors[i] && i < MAX_REFLECTORS; i++) {
        snprintf(cfg->reflectors[i], sizeof(cfg->reflectors[i]), "%s",
                 default_reflectors[i]);
        cfg->no_reflectors++;
    }
}

void config_set_defaults(cake_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));

    snprintf(cfg->dl_if, sizeof(cfg->dl_if), "ifb-wan");
    snprintf(cfg->ul_if, sizeof(cfg->ul_if), "wan");
    cfg->ping_bind_if[0] = '\0';          /* unbound; follow routing */

    cfg->enabled                 = 0;
    cfg->mode                    = MODE_DYNAMIC;
    cfg->adjust_dl_shaper_rate   = 1;
    cfg->adjust_ul_shaper_rate   = 1;
    cfg->min_dl_shaper_rate_kbps  = 5000;
    cfg->base_dl_shaper_rate_kbps = 20000;
    cfg->max_dl_shaper_rate_kbps  = 80000;
    cfg->min_ul_shaper_rate_kbps  = 5000;
    cfg->base_ul_shaper_rate_kbps = 20000;
    cfg->max_ul_shaper_rate_kbps  = 35000;
    cfg->connection_active_thr_kbps = 2000;

    cfg->no_pingers                 = 6;
    cfg->reflector_ping_interval_us = 1000000;  /* 1.0 s, per reflector */

    /* Built-in reflectors */
    set_default_reflectors(cfg);

    /* OWD thresholds (µs) */
    cfg->dl_avg_owd_delta_max_adjust_up_thr_us   = 8000;
    cfg->ul_avg_owd_delta_max_adjust_up_thr_us   = 8000;
    cfg->dl_owd_delta_delay_thr_us               = 20000;
    cfg->ul_owd_delta_delay_thr_us               = 20000;
    cfg->dl_avg_owd_delta_max_adjust_down_thr_us = 40000;
    cfg->ul_avg_owd_delta_max_adjust_down_thr_us = 40000;

    /* EWMA alphas (_fp = value * 1,000,000) */
    cfg->alpha_baseline_increase =    1000;   /* 0.001 */
    cfg->alpha_baseline_decrease = 900000;    /* 0.9   */
    cfg->alpha_delta_ewma        = 150000;    /* 0.15  */

    /* Rate multipliers (_fp) */
    cfg->shaper_rate_min_adjust_down_bufferbloat = 990000;   /* 0.99 */
    cfg->shaper_rate_max_adjust_down_bufferbloat = 750000;   /* 0.75 */
    cfg->shaper_rate_min_adjust_up_load_high     = 1000000;  /* 1.00 */
    cfg->shaper_rate_max_adjust_up_load_high     = 1040000;  /* 1.04 */
    cfg->shaper_rate_adjust_down_load_low        = 990000;   /* 0.99 */
    cfg->shaper_rate_adjust_up_load_low          = 1010000;  /* 1.01 */

    /* Detection */
    cfg->bufferbloat_detection_window = 6;
    cfg->bufferbloat_detection_thr    = 3;
    cfg->high_load_thr                = 750000;  /* 0.75 _fp */

    /* Refractory periods (µs) */
    cfg->bufferbloat_refractory_period_us = 1000000;         /* 1 s    */
    cfg->decay_refractory_period_us       = 1000000;         /* 1 s    */

    /* Reflector health */
    cfg->reflector_health_check_interval_us     = 1000000;            /* 1 s   */
    cfg->reflector_response_deadline_us         = 3000000;            /* 3 s   */
    cfg->reflector_misbehaving_detection_window = 60;
    cfg->reflector_misbehaving_detection_thr    = 3;
    cfg->reflector_replacement_interval_us      = 3600LL * 1000000LL; /* 1 hr  */
    cfg->reflector_comparison_interval_us       =   60LL * 1000000LL; /* 1 min */
    cfg->reflector_sum_owd_baselines_delta_thr_us = 50000;  /* 50 ms */
    cfg->reflector_owd_delta_ewma_delta_thr_us    = 20000;  /* 20 ms */
    cfg->retain_reflector_stats                   = 1;

    /* Stall */
    cfg->stall_detection_thr             = 5;
    cfg->connection_stall_thr_kbps       = 10;
    cfg->global_ping_response_timeout_us = 10000000;  /* 10 s */

    /* Misc */
    cfg->sustained_idle_sleep_thr_us         = 60000000;  /* 60 s   */
    cfg->min_shaper_rates_enforcement        = 0;
    cfg->enable_sleep_function               = 1;
    cfg->startup_wait_us                     = 0;
    cfg->monitor_achieved_rates_interval_us  = 200000;   /* 200 ms */
    cfg->if_up_check_interval_us             = 10000000; /* 10 s   */
    cfg->qdisc_stats_debug                   = 0;        /* silent */
    cfg->log_records                         = 0;        /* opt-in */
    cfg->log_census                          = 0;        /* opt-in */
    cfg->tcp_tc_shadow                       = 0;        /* opt-in */
    cfg->tcp_delay_attribution               = 0;        /* opt-in */
    cfg->ul_congest_ack_share                = 0;        /* opt-in */

    /* ── CAKE qdisc options – "piece of cake" defaults ────────── */
    cfg->cake_overhead   = 0;              /* no overhead compensation */
    cfg->cake_mpu        = 0;              /* CAKE default             */
    cfg->cake_nat        = 1;              /* NAT-aware hashing ON     */
    cfg->cake_wash       = 1;             /* DSCP wash ON (UL)        */
    cfg->cake_ack_filter = 0;   /* CAKE_ACK_NONE       – off; safest default */
    cfg->cake_diffserv   = 1;   /* CAKE_DIFFSERV_DIFFSERV4 – 4-tin           */
    cfg->cake_flow_mode  = 7;   /* CAKE_FLOW_TRIPLE    – triple isolation     */
    cfg->cake_dl_flow_mode = -1; /* -1 = inherit from cake_flow_mode          */
    cfg->cake_ul_flow_mode = -1; /* -1 = inherit from cake_flow_mode          */
    cfg->cake_atm        = 0;   /* CAKE_ATM_NONE       – no ATM cells         */
    cfg->cake_rtt_us     = 0;              /* CAKE default 100 ms      */
    cfg->cake_split_gso  = 1;             /* split GSO ON             */
    cfg->cake_mq         = 0;             /* plain cake by default    */
    cfg->cake_memlimit_bytes = 0;         /* CAKE default memory      */

    /* Pinger mode */
    cfg->ping_type = 0;                   /* ICMP echo (works everywhere) */
    cfg->ping_dscp = 0;                   /* no DSCP marking              */
    cfg->reflectors_file[0] = '\0';       /* disabled; use UCI list       */
}

/* ── reflector pool ─────────────────────────────────────────── */

static uint32_t rng_state;

static uint32_t rng_next(void)
{
    uint32_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return rng_state = x;
}

static void rng_seed(void)
{
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0 || read(fd, &rng_state, sizeof(rng_state)) != sizeof(rng_state))
        rng_state = (uint32_t)time(NULL) ^ (uint32_t)getpid();
    if (fd >= 0)
        close(fd);
    if (!rng_state)
        rng_state = 0x9e3779b9u;
}

uint32_t config_random(void)
{
    return rng_next();
}

static int add_reflector(cake_config_t *cfg, const char *s, int *seen, int quiet)
{
    struct in_addr a;
    char buf[64], canon[INET_ADDRSTRLEN];
    size_t n = strcspn(s, " \t\r\n#,;");

    if (n == 0 || n >= sizeof(buf))
        return -1;
    memcpy(buf, s, n);
    buf[n] = '\0';

    if (inet_pton(AF_INET, buf, &a) != 1) {
        if (!quiet)
            config_log(LOG_WARNING,
                   "config: ignoring reflector '%s' (IPv4 address required)",
                   buf);
        return -1;
    }

    if (!inet_ntop(AF_INET, &a, canon, sizeof(canon)))
        return -1;

    for (int i = 0; i < cfg->no_reflectors; i++)
        if (strcmp(cfg->reflectors[i], canon) == 0)
            return 0;

    (*seen)++;
    if (cfg->no_reflectors < MAX_REFLECTORS) {
        snprintf(cfg->reflectors[cfg->no_reflectors],
                 sizeof(cfg->reflectors[cfg->no_reflectors]), "%s", canon);
        cfg->no_reflectors++;
    } else {
        /* Reservoir sampling: random subset of large lists. */
        uint32_t j = rng_next() % (uint32_t)*seen;
        if (j < (uint32_t)MAX_REFLECTORS)
            snprintf(cfg->reflectors[j],
                     sizeof(cfg->reflectors[j]), "%s", canon);
    }
    return 1;
}

static void shuffle_reflectors(cake_config_t *cfg)
{
    for (int i = cfg->no_reflectors - 1; i > 0; i--) {
        int j = (int)(rng_next() % (uint32_t)(i + 1));
        char tmp[64];
        memcpy(tmp, cfg->reflectors[i], sizeof(tmp));
        memcpy(cfg->reflectors[i], cfg->reflectors[j], sizeof(tmp));
        memcpy(cfg->reflectors[j], tmp, sizeof(tmp));
    }
}

static void load_reflectors_file(cake_config_t *cfg)
{
    FILE *fp = fopen(cfg->reflectors_file, "re");
    char line[256];
    int seen = 0, before = cfg->no_reflectors, bad = 0;

    if (!fp) {
        config_log(LOG_WARNING,
               "config: cannot open reflectors_file '%s', using reflector list",
               cfg->reflectors_file);
        return;
    }

    cfg->no_reflectors = 0;
    while (fgets(line, sizeof(line), fp)) {
        char *p = line;
        for (;;) {
            while (*p == ' ' || *p == '\t' || *p == '\r' ||
                   *p == '\n' || *p == ',' || *p == ';')
                p++;
            if (!*p || *p == '#')
                break;
            char *tok = p;
            while (*p && *p != ' ' && *p != '\t' && *p != '\r' &&
                   *p != '\n' && *p != ',' && *p != ';' && *p != '#')
                p++;
            if (*p)
                *p++ = '\0';
            if (add_reflector(cfg, tok, &seen, 1) < 0)
                bad++;
        }
    }
    fclose(fp);

    if (bad)
        config_log(LOG_INFO,
               "config: %s: skipped %d entries without a valid IPv4 address",
               cfg->reflectors_file, bad);

    if (cfg->no_reflectors == 0) {
        config_log(LOG_WARNING,
               "config: reflectors_file '%s' has no usable IPv4 entries",
               cfg->reflectors_file);
        cfg->no_reflectors = before;
    } else {
        config_log(LOG_INFO,
               "config: loaded %d reflectors from '%s' (%d unique candidates)",
               cfg->no_reflectors, cfg->reflectors_file, seen);
        shuffle_reflectors(cfg);
    }
}

/* ── validation ─────────────────────────────────────────────── */

#define CLAMP(v, lo, hi) do { if ((v) < (lo)) (v) = (lo); \
                              if ((v) > (hi)) (v) = (hi); } while (0)

static int config_validate(cake_config_t *cfg)
{
    int ok = 1;

    if (!cfg->ul_if[0] || !cfg->dl_if[0]) {
        config_log(LOG_ERR, "config: dl_if and ul_if must be set");
        ok = 0;
    }
    if (strcmp(cfg->ul_if, cfg->dl_if) == 0) {
        config_log(LOG_ERR, "config: dl_if and ul_if must differ");
        ok = 0;
    }

    if (cfg->mode == MODE_DYNAMIC) {
#define CHECK_RATES(d) \
        if (cfg->min_##d##_shaper_rate_kbps < 64) \
            cfg->min_##d##_shaper_rate_kbps = 64; \
        if (cfg->min_##d##_shaper_rate_kbps > cfg->max_##d##_shaper_rate_kbps) { \
            config_log(LOG_ERR, "config: min_" #d "_shaper_rate_kbps (%u) > max (%u)", \
                   cfg->min_##d##_shaper_rate_kbps, \
                   cfg->max_##d##_shaper_rate_kbps); \
            ok = 0; \
        } else { \
            CLAMP(cfg->base_##d##_shaper_rate_kbps, \
                  cfg->min_##d##_shaper_rate_kbps, \
                  cfg->max_##d##_shaper_rate_kbps); \
        }
        CHECK_RATES(dl)
        CHECK_RATES(ul)
#undef CHECK_RATES
    } else {
        /* Static mode ignores the dynamic min/max envelope; those
         * options are hidden in the UI and default to 80/35 Mbps. */
        if (cfg->base_dl_shaper_rate_kbps < 64)
            cfg->base_dl_shaper_rate_kbps = 64;
        if (cfg->base_ul_shaper_rate_kbps < 64)
            cfg->base_ul_shaper_rate_kbps = 64;
    }

    if (cfg->no_reflectors < 1) {
        config_log(LOG_ERR, "config: no usable reflectors");
        ok = 0;
    }
    CLAMP(cfg->no_pingers, 1, MAX_PINGERS);
    if (cfg->no_pingers > cfg->no_reflectors && cfg->no_reflectors > 0) {
        config_log(LOG_WARNING,
               "config: no_pingers %d > reflectors %d, reducing",
               cfg->no_pingers, cfg->no_reflectors);
        cfg->no_pingers = cfg->no_reflectors;
    }
    if (cfg->ping_type != 0 && cfg->ping_type != 1)
        cfg->ping_type = 0;
    CLAMP(cfg->ping_dscp, 0, 63);

    CLAMP(cfg->reflector_ping_interval_us, 10000, 10000000);
    CLAMP(cfg->bufferbloat_detection_window, 1, 64);
    CLAMP(cfg->bufferbloat_detection_thr, 1,
          cfg->bufferbloat_detection_window);
    CLAMP(cfg->reflector_misbehaving_detection_window, 1, 64);
    CLAMP(cfg->reflector_misbehaving_detection_thr, 1,
          cfg->reflector_misbehaving_detection_window);
    CLAMP(cfg->stall_detection_thr, 1, 1000);

    CLAMP(cfg->alpha_baseline_increase, 1, 1000000);
    CLAMP(cfg->alpha_baseline_decrease, 1, 1000000);
    CLAMP(cfg->alpha_delta_ewma, 1, 1000000);
    CLAMP(cfg->high_load_thr, 10000, 1000000);

    CLAMP(cfg->shaper_rate_min_adjust_down_bufferbloat, 100000, 1000000);
    CLAMP(cfg->shaper_rate_max_adjust_down_bufferbloat, 100000, 1000000);
    CLAMP(cfg->shaper_rate_min_adjust_up_load_high, 1000000, 2000000);
    CLAMP(cfg->shaper_rate_max_adjust_up_load_high, 1000000, 2000000);
    CLAMP(cfg->shaper_rate_adjust_down_load_low, 100000, 1000000);
    CLAMP(cfg->shaper_rate_adjust_up_load_low, 1000000, 2000000);

    CLAMP(cfg->monitor_achieved_rates_interval_us, 50000, 10000000);
    CLAMP(cfg->reflector_health_check_interval_us, 100000, 3600000000LL);
    CLAMP(cfg->if_up_check_interval_us, 1000000, 3600000000LL);
    CLAMP(cfg->startup_wait_us, 0, 3600000000LL);
    if (cfg->reflector_replacement_interval_us < 60000000)
        cfg->reflector_replacement_interval_us = 60000000;
    CLAMP(cfg->retain_reflector_stats, 0, 1);
    if (cfg->reflector_comparison_interval_us < 1000000)
        cfg->reflector_comparison_interval_us = 1000000;

    CLAMP(cfg->cake_diffserv, 0, 4);
    CLAMP(cfg->cake_dl_flow_mode, 0, 7);
    CLAMP(cfg->cake_ul_flow_mode, 0, 7);
    CLAMP(cfg->cake_atm, 0, 2);
    CLAMP(cfg->cake_ack_filter, 0, 2);
    CLAMP(cfg->cake_mq, 0, 1);
    CLAMP(cfg->log_records, 0, 1);
    CLAMP(cfg->log_census, 0, 1);
    CLAMP(cfg->tcp_tc_shadow, 0, 1);
    CLAMP(cfg->tcp_delay_attribution, 0, 1);
    CLAMP(cfg->ul_congest_ack_share, 0, 1);

    return ok ? 0 : -1;
}

/* ── symbolic CAKE option parsing ───────────────────────────── */

struct name_val { const char *name; int val; };

static const struct name_val diffserv_tbl[] = {
    { "diffserv3", 0 }, { "diffserv4", 1 }, { "diffserv8", 2 },
    { "besteffort", 3 }, { "precedence", 4 }, { NULL, 0 }
};

static const struct name_val flow_tbl[] = {
    { "flowblind", 0 }, { "none", 0 }, { "srchost", 1 }, { "dsthost", 2 },
    { "hosts", 3 }, { "flows", 4 }, { "dual-srchost", 5 },
    { "dual-dsthost", 6 }, { "triple-isolate", 7 }, { "triple", 7 },
    { NULL, 0 }
};

static const struct name_val ack_tbl[] = {
    { "no-ack-filter", 0 }, { "off", 0 }, { "none", 0 },
    { "ack-filter", 1 }, { "ack-filter-aggressive", 2 },
    { "aggressive", 2 }, { NULL, 0 }
};

static const struct name_val atm_tbl[] = {
    { "noatm", 0 }, { "none", 0 }, { "atm", 1 }, { "ptm", 2 }, { NULL, 0 }
};

static const struct name_val dscp_tbl[] = {
    { "default", 0 }, { "be", 0 }, { "cs0", 0 },
    { "le", 1 }, { "cs1", 8 }, { "af11", 10 }, { "af12", 12 }, { "af13", 14 },
    { "cs2", 16 }, { "af21", 18 }, { "af22", 20 }, { "af23", 22 },
    { "cs3", 24 }, { "af31", 26 }, { "af32", 28 }, { "af33", 30 },
    { "cs4", 32 }, { "af41", 34 }, { "af42", 36 }, { "af43", 38 },
    { "cs5", 40 }, { "ef", 46 }, { "cs6", 48 }, { "cs7", 56 },
    { NULL, 0 }
};

struct link_preset {
    const char *name;
    int32_t     overhead;
    uint32_t    mpu;
    int         atm;
};

/* Values from tc-cake(8).  INT32_MIN means omit overhead (CAKE default). */
static const struct link_preset link_presets[] = {
    { "raw",             INT32_MIN, 0,  0 },
    { "ethernet",        38,        84, 0 },
    { "ethernet-vlan",   42,        84, 0 },
    { "docsis",          18,        64, 0 },
    { "pppoe-ptm",       30,        0,  2 },
    { "bridged-ptm",     22,        0,  2 },
    { "pppoe-llcsnap",   40,        0,  1 },
    { "pppoe-vcmux",     32,        0,  1 },
    { "pppoa-llc",       14,        0,  1 },
    { "pppoa-vcmux",     10,        0,  1 },
    { "bridged-llcsnap", 32,        0,  1 },
    { "bridged-vcmux",   24,        0,  1 },
    { "ipoa-llcsnap",    16,        0,  1 },
    { "ipoa-vcmux",      8,         0,  1 },
    { NULL, 0, 0, 0 }
};

/*
 * parse_enum_strict – parse a UCI enum option that may be EITHER a
 * legacy integer string or a symbolic name.  Numeric out-of-range
 * values are still returned so config_validate() can clamp them as
 * before; unknown symbolic names log a warning and keep the default.
 */
static int parse_enum_strict(const char *opt, const char *v,
                             const struct name_val *tbl, int def)
{
    const char *p = skip_space(v);
    long n;
    const struct name_val *e;

    if (!v || !*p)
        return def;

    if ((*p >= '0' && *p <= '9') || *p == '-' || *p == '+') {
        if (parse_long_strict(v, &n) == 0 && n >= INT_MIN && n <= INT_MAX)
            return (int)n;
        log_bad_value(opt, v);
        return def;
    }

    for (e = tbl; e->name; e++)
        if (strcasecmp(p, e->name) == 0)
            return e->val;

    log_bad_value(opt, v);
    return def;
}

/* ── UCI load ────────────────────────────────────────────────── */

int config_load(const char *section_name, cake_config_t *cfg)
{
    struct uci_context *ctx;
    struct uci_package *pkg;
    struct uci_section *sec;
    const char *v;
    int invalid_mode = 0;

    config_set_defaults(cfg);
    rng_seed();

    ctx = uci_alloc_context();
    if (!ctx) return -1;

    if (uci_load(ctx, "antilag", &pkg) != UCI_OK) {
        config_log(LOG_ERR, "config: cannot load UCI package 'antilag'");
        uci_free_context(ctx);
        return -1;
    }

    sec = uci_lookup_section(ctx, pkg, section_name);
    if (!sec) {
        config_log(LOG_ERR, "config: UCI section 'antilag.%s' not found",
               section_name);
        uci_unload(ctx, pkg);
        uci_free_context(ctx);
        return -1;
    }

    snprintf(cfg->instance_id, sizeof(cfg->instance_id), "%s", section_name);

    /* Basic */
    UCI_INT(enabled,                    "enabled");

    /*
     * mode: "dynamic" (default) or "static".  Parsed as a string so that
     * an unknown/typo value falls back to the safe dynamic default instead
     * of silently becoming static.
     */
    v = uci_get(ctx, sec, "mode");
    if (v) {
        if (strcmp(v, "static") == 0)
            cfg->mode = MODE_STATIC;
        else if (strcmp(v, "dynamic") == 0)
            cfg->mode = MODE_DYNAMIC;
        else {
            log_bad_value("mode", v);
            cfg->mode = MODE_DYNAMIC;
            invalid_mode = 1;
        }
    }

    UCI_STR(dl_if,                      "dl_if");
    UCI_STR(ul_if,                      "ul_if");
    derive_dl_if(cfg);
    UCI_STR(ping_bind_if,               "ping_bind_if");
    UCI_INT(adjust_dl_shaper_rate,      "adjust_dl_shaper_rate");
    UCI_INT(adjust_ul_shaper_rate,      "adjust_ul_shaper_rate");
    UCI_U32(min_dl_shaper_rate_kbps,    "min_dl_shaper_rate_kbps");
    UCI_U32(base_dl_shaper_rate_kbps,   "base_dl_shaper_rate_kbps");
    UCI_U32(max_dl_shaper_rate_kbps,    "max_dl_shaper_rate_kbps");
    UCI_U32(min_ul_shaper_rate_kbps,    "min_ul_shaper_rate_kbps");
    UCI_U32(base_ul_shaper_rate_kbps,   "base_ul_shaper_rate_kbps");
    UCI_U32(max_ul_shaper_rate_kbps,    "max_ul_shaper_rate_kbps");
    UCI_U32(connection_active_thr_kbps, "connection_active_thr_kbps");

    /* Pinger – UCI value is in seconds */
    UCI_INT(no_pingers,                  "no_pingers");
    UCI_S_US(reflector_ping_interval_us, "reflector_ping_interval_s");

    v = uci_get(ctx, sec, "ping_type");
    if (v) {
        if (strcasecmp(v, "timestamp") == 0 || strcmp(v, "1") == 0)
            cfg->ping_type = 1;
        else if (strcasecmp(v, "echo") == 0 || strcmp(v, "0") == 0)
            cfg->ping_type = 0;
        else {
            log_bad_value("ping_type", v);
            cfg->ping_type = 0;
        }
    }

    v = uci_get(ctx, sec, "ping_dscp");
    if (v)
        cfg->ping_dscp = parse_enum_strict("ping_dscp", v, dscp_tbl, 0);

    /*
     * Reflectors list: accept both repeated UCI list entries and a single
     * whitespace/comma/semicolon-separated string.  Invalid entries are
     * skipped and duplicates removed; if the list yields nothing usable,
     * retain the built-in defaults.
     */
    {
        struct uci_option *refl_opt =
            uci_lookup_option(ctx, sec, "reflectors");
        int seen = 0;
        if (refl_opt && refl_opt->type == UCI_TYPE_LIST) {
            cfg->no_reflectors = 0;
            struct uci_element *e;
            uci_foreach_element(&refl_opt->v.list, e)
                (void)add_reflector(cfg, e->name, &seen, 0);
        } else if (refl_opt && refl_opt->type == UCI_TYPE_STRING &&
                   refl_opt->v.string) {
            char *dup = strdup(refl_opt->v.string);
            if (dup) {
                cfg->no_reflectors = 0;
                char *save = NULL;
                for (char *tok = strtok_r(dup, " \t\r\n#,;", &save);
                     tok; tok = strtok_r(NULL, " \t\r\n#,;", &save))
                    (void)add_reflector(cfg, tok, &seen, 0);
                free(dup);
            }
        }
        if (cfg->no_reflectors == 0)
            set_default_reflectors(cfg);
    }

    /* OWD thresholds: UCI in ms > µs */
    UCI_MS_US(dl_avg_owd_delta_max_adjust_up_thr_us,   "dl_avg_owd_delta_max_adjust_up_thr_ms");
    UCI_MS_US(ul_avg_owd_delta_max_adjust_up_thr_us,   "ul_avg_owd_delta_max_adjust_up_thr_ms");
    UCI_MS_US(dl_owd_delta_delay_thr_us,               "dl_owd_delta_delay_thr_ms");
    UCI_MS_US(ul_owd_delta_delay_thr_us,               "ul_owd_delta_delay_thr_ms");
    UCI_MS_US(dl_avg_owd_delta_max_adjust_down_thr_us, "dl_avg_owd_delta_max_adjust_down_thr_ms");
    UCI_MS_US(ul_avg_owd_delta_max_adjust_down_thr_us, "ul_avg_owd_delta_max_adjust_down_thr_ms");

    /* EWMA alphas: UCI is a plain ratio (e.g. "0.001") > _fp */
    UCI_FP(alpha_baseline_increase, "alpha_baseline_increase");
    UCI_FP(alpha_baseline_decrease, "alpha_baseline_decrease");
    UCI_FP(alpha_delta_ewma,        "alpha_delta_ewma");

    /* Rate multipliers: UCI is a plain ratio (e.g. "0.99") > _fp */
    UCI_FP(shaper_rate_min_adjust_down_bufferbloat, "shaper_rate_min_adjust_down_bufferbloat");
    UCI_FP(shaper_rate_max_adjust_down_bufferbloat, "shaper_rate_max_adjust_down_bufferbloat");
    UCI_FP(shaper_rate_min_adjust_up_load_high,     "shaper_rate_min_adjust_up_load_high");
    UCI_FP(shaper_rate_max_adjust_up_load_high,     "shaper_rate_max_adjust_up_load_high");
    UCI_FP(shaper_rate_adjust_down_load_low,        "shaper_rate_adjust_down_load_low");
    UCI_FP(shaper_rate_adjust_up_load_low,          "shaper_rate_adjust_up_load_low");

    /* Detection */
    UCI_INT(bufferbloat_detection_window, "bufferbloat_detection_window");
    UCI_INT(bufferbloat_detection_thr,    "bufferbloat_detection_thr");
    UCI_FP (high_load_thr,                "high_load_thr");

    /* Refractory periods: UCI in ms > µs */
    UCI_MS_US(bufferbloat_refractory_period_us, "bufferbloat_refractory_period_ms");
    UCI_MS_US(decay_refractory_period_us,       "decay_refractory_period_ms");

    /* Reflector health: UCI in seconds > µs */
    UCI_S_US(reflector_health_check_interval_us,     "reflector_health_check_interval_s");
    UCI_S_US(reflector_response_deadline_us,         "reflector_response_deadline_s");
    UCI_INT (reflector_misbehaving_detection_window, "reflector_misbehaving_detection_window");
    UCI_INT (reflector_misbehaving_detection_thr,    "reflector_misbehaving_detection_thr");
    UCI_S_US(reflector_replacement_interval_us,      "reflector_replacement_interval_s");
    UCI_S_US(reflector_comparison_interval_us,       "reflector_comparison_interval_s");
    UCI_MS_US(reflector_sum_owd_baselines_delta_thr_us, "reflector_sum_owd_baselines_delta_thr_ms");
    UCI_MS_US(reflector_owd_delta_ewma_delta_thr_us,    "reflector_owd_delta_ewma_delta_thr_ms");
    UCI_INT  (retain_reflector_stats,                   "retain_reflector_stats");

    /* Stall */
    UCI_INT  (stall_detection_thr,             "stall_detection_thr");
    UCI_U32  (connection_stall_thr_kbps,       "connection_stall_thr_kbps");
    UCI_S_US (global_ping_response_timeout_us, "global_ping_response_timeout_s");

    /* Misc */
    UCI_S_US (sustained_idle_sleep_thr_us,         "sustained_idle_sleep_thr_s");
    UCI_INT  (min_shaper_rates_enforcement,         "min_shaper_rates_enforcement");
    UCI_INT  (enable_sleep_function,                "enable_sleep_function");
    UCI_S_US (startup_wait_us,                      "startup_wait_s");
    UCI_MS_US(monitor_achieved_rates_interval_us,   "monitor_achieved_rates_interval_ms");
    UCI_S_US (if_up_check_interval_us,              "if_up_check_interval_s");
    UCI_INT  (qdisc_stats_debug,                    "qdisc_stats_debug");
    UCI_INT  (log_records,                          "log_records");
    UCI_INT  (log_census,                           "log_census");
    UCI_INT  (tcp_tc_shadow,                        "tcp_tc_shadow");
    UCI_INT  (tcp_delay_attribution,                "tcp_delay_attribution");
    UCI_INT  (ul_congest_ack_share,                 "ul_congest_ack_share");

    /* ── CAKE qdisc options ─────────────────────────────────── */
    v = uci_get(ctx, sec, "cake_overhead");
    if (v) {
        long n;
        if (parse_long_strict(v, &n) == 0 && n >= INT32_MIN && n <= INT32_MAX)
            cfg->cake_overhead = (int32_t)n;
        else
            log_bad_value("cake_overhead", v);
    }

    UCI_U32(cake_mpu,        "cake_mpu");
    UCI_INT(cake_nat,        "cake_nat");
    UCI_INT(cake_wash,       "cake_wash");
    UCI_INT(cake_split_gso,  "cake_split_gso");
    UCI_INT(cake_mq,         "cake_mq");

    /*
     * Symbolic enum values are accepted alongside the legacy numeric
     * values.  Invalid strings fall back to the previous defaults.
     */
    v = uci_get(ctx, sec, "cake_diffserv");
    if (v)
        cfg->cake_diffserv = parse_enum_strict("cake_diffserv", v,
                                               diffserv_tbl,
                                               cfg->cake_diffserv);
    v = uci_get(ctx, sec, "cake_ack_filter");
    if (v)
        cfg->cake_ack_filter = parse_enum_strict("cake_ack_filter", v,
                                                 ack_tbl,
                                                 cfg->cake_ack_filter);
    v = uci_get(ctx, sec, "cake_flow_mode");
    if (v)
        cfg->cake_flow_mode = parse_enum_strict("cake_flow_mode", v,
                                                flow_tbl,
                                                cfg->cake_flow_mode);

    v = uci_get(ctx, sec, "cake_dl_flow_mode");
    if (v) {
        if (strcasecmp(skip_space(v), "inherit") == 0)
            cfg->cake_dl_flow_mode = -1;
        else
            cfg->cake_dl_flow_mode = parse_enum_strict("cake_dl_flow_mode", v,
                                                       flow_tbl,
                                                       cfg->cake_dl_flow_mode);
    }
    v = uci_get(ctx, sec, "cake_ul_flow_mode");
    if (v) {
        if (strcasecmp(skip_space(v), "inherit") == 0)
            cfg->cake_ul_flow_mode = -1;
        else
            cfg->cake_ul_flow_mode = parse_enum_strict("cake_ul_flow_mode", v,
                                                       flow_tbl,
                                                       cfg->cake_ul_flow_mode);
    }

    v = uci_get(ctx, sec, "cake_atm");
    if (v)
        cfg->cake_atm = parse_enum_strict("cake_atm", v, atm_tbl,
                                          cfg->cake_atm);

    /*
     * link_layer – tc-cake link-layer preset.  Absent ("custom" legacy
     * behaviour) keeps the explicit cake_overhead/cake_mpu/cake_atm
     * options loaded above.  A recognised preset overrides them.
     */
    v = uci_get(ctx, sec, "link_layer");
    if (v && strcasecmp(skip_space(v), "custom") != 0) {
        const struct link_preset *p;
        for (p = link_presets; p->name; p++)
            if (strcasecmp(skip_space(v), p->name) == 0)
                break;
        if (p->name) {
            cfg->cake_overhead = p->overhead;
            cfg->cake_mpu      = p->mpu;
            cfg->cake_atm      = p->atm;
        } else {
            log_bad_value("link_layer", v);
        }
    }

    /* Resolve direction-specific values: fall back to cake_flow_mode if -1 */
    if (cfg->cake_dl_flow_mode < 0)
        cfg->cake_dl_flow_mode = cfg->cake_flow_mode;
    if (cfg->cake_ul_flow_mode < 0)
        cfg->cake_ul_flow_mode = cfg->cake_flow_mode;

    /* cake_rtt_ms: UCI in ms > stored as µs (uint32_t) */
    v = uci_get(ctx, sec, "cake_rtt_ms");
    if (v) {
        int64_t n;
        if (parse_fixed(v, 1000LL, &n) == 0 &&
            n >= 0 && n <= (int64_t)UINT32_MAX)
            cfg->cake_rtt_us = (uint32_t)n;
        else
            log_bad_value("cake_rtt_ms", v);
    }

    /* cake_memlimit_kb: UCI in KiB > stored as bytes (uint32_t) */
    v = uci_get(ctx, sec, "cake_memlimit_kb");
    if (v) {
        uint32_t kb;
        if (parse_uint32_strict(v, &kb) == 0 &&
            kb <= UINT32_MAX / 1024u)
            cfg->cake_memlimit_bytes = kb * 1024u;
        else
            log_bad_value("cake_memlimit_kb", v);
    }

    UCI_STR(reflectors_file, "reflectors_file");

    uci_unload(ctx, pkg);
    uci_free_context(ctx);

    if (cfg->reflectors_file[0])
        load_reflectors_file(cfg);

    if (invalid_mode)
        return -1;
    return config_validate(cfg);
}
