#ifndef ANTILAG_RECORDS_H
#define ANTILAG_RECORDS_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    int64_t     ts_ms;
    int         dir;       /* DIR_DL / DIR_UL */
    const char *reflector;
    double      owd_ms;
    double      owd_delta_ms;
    double      comp_rtt_ms;
    const char *load;
} records_data_t;

typedef struct {
    int64_t     ts_ms;
    int         dir;
    const char *iface;
    uint32_t    old_kbps;
    uint32_t    new_kbps;
    const char *load;
} records_shaper_t;

typedef struct {
    int64_t     ts_ms;
    int         dir;
    const char *old_load;
    const char *new_load;
} records_load_t;

typedef struct {
    int64_t     ts_ms;
    const char *reflector;
    const char *replacement;
    const char *event;
    const char *reason;
    int         spare;
} records_reflector_t;

typedef struct {
    int64_t     ts_ms;
    int64_t     uptime_s;
    uint32_t    dl_kbps;
    uint32_t    ul_kbps;
    double      dl_owd_ms;
    double      ul_owd_ms;
    int         active;
    int         spare;
    uint32_t    replacements;
    const char *state;
} records_summary_t;

typedef struct {
    int64_t     ts_ms;
    const char *version;
    const char *kernel;
    const char *dl_if;
    const char *ul_if;
    const char *ping_type;
    int         ping_dscp;
    int         no_reflectors;
    int         no_pingers;
    int         cake_overhead;
    uint32_t    cake_mpu;
    int         cake_diffserv;
    int         cake_dl_flow;
    int         cake_ul_flow;
    uint32_t    cake_rtt_us;
    uint32_t    cake_memlimit;
    uint32_t    base_dl_kbps;
    uint32_t    base_ul_kbps;
    uint32_t    max_dl_kbps;
    uint32_t    max_ul_kbps;
    int         tcp_census;      /* 1 = sock_diag available */
} records_meta_t;

typedef struct {
    int64_t     ts_ms;
    int64_t     uptime_s;
    const char *state;
    uint32_t    dl_kbps;
    uint32_t    ul_kbps;
    uint32_t    achieved_dl_kbps;
    uint32_t    achieved_ul_kbps;
    const char *load_dl;
    const char *load_ul;
    double      dl_owd_ms;
    double      ul_owd_ms;
    double      dl_owd_delta_ms;
    double      ul_owd_delta_ms;
    int         active;
    int         spare;
    uint32_t    replacements;
    uint32_t    cake_dl_capacity_bps;
    uint32_t    cake_ul_capacity_bps;
    uint64_t    cake_dl_mem_used;
    uint64_t    cake_dl_mem_limit;
    uint64_t    cake_ul_mem_used;
    uint64_t    cake_ul_mem_limit;
    uint64_t    cake_dl_backlog_bytes;
    uint64_t    cake_ul_backlog_bytes;
    uint64_t    cake_dl_dropped_packets;
    uint64_t    cake_ul_dropped_packets;
    uint64_t    cake_dl_ecn_packets;
    uint64_t    cake_ul_ecn_packets;
    uint32_t    cake_dl_avg_delay_us;
    uint32_t    cake_ul_avg_delay_us;
    int         tcp_census;      /* 1 = values populated */
    uint32_t    tcp_sockets;
    uint32_t    tcp_rtt_p50_us;
    uint32_t    tcp_rtt_p90_us;
    uint32_t    tcp_rttvar_us;
    uint64_t    tcp_retrans;
    uint64_t    tcp_unacked;
    uint64_t    tcp_notsent_bytes;
    uint64_t    tcp_rqueue_bytes;
    uint64_t    tcp_wqueue_bytes;
} records_census_t;

int64_t records_now_ms(void);

int records_format_data(char *buf, size_t len, const records_data_t *r);
int records_format_shaper(char *buf, size_t len, const records_shaper_t *r);
int records_format_load(char *buf, size_t len, const records_load_t *r);
int records_format_reflector(char *buf, size_t len, const records_reflector_t *r);
int records_format_summary(char *buf, size_t len, const records_summary_t *r);
int records_format_meta(char *buf, size_t len, const records_meta_t *r);
int records_format_census(char *buf, size_t len, const records_census_t *r);

/* Emit a formatted record to syslog only when enabled. */
void records_emit(int enabled, const char *line);

#endif
