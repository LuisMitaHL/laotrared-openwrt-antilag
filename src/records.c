#define _POSIX_C_SOURCE 200809L

#include "records.h"

#include <stdio.h>
#include <syslog.h>
#include <time.h>

int64_t records_now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
        return 0;
    return (int64_t)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static const char *dir_name(int dir)
{
    return dir == 1 ? "ul" : "dl";
}

int records_format_data(char *buf, size_t len, const records_data_t *r)
{
    return snprintf(buf, len,
        "DATA ts_ms=%lld dir=%s reflector=%s owd_ms=%.2f "
        "owd_delta_ms=%.2f comp_rtt_ms=%.2f load=%s",
        (long long)r->ts_ms, dir_name(r->dir),
        r->reflector ? r->reflector : "-",
        r->owd_ms, r->owd_delta_ms, r->comp_rtt_ms,
        r->load ? r->load : "-");
}

int records_format_shaper(char *buf, size_t len, const records_shaper_t *r)
{
    return snprintf(buf, len,
        "SHAPER ts_ms=%lld dir=%s iface=%s old_kbps=%u new_kbps=%u load=%s",
        (long long)r->ts_ms, dir_name(r->dir),
        r->iface ? r->iface : "-", r->old_kbps, r->new_kbps,
        r->load ? r->load : "-");
}

int records_format_load(char *buf, size_t len, const records_load_t *r)
{
    return snprintf(buf, len,
        "LOAD ts_ms=%lld dir=%s old=%s new=%s",
        (long long)r->ts_ms, dir_name(r->dir),
        r->old_load ? r->old_load : "-",
        r->new_load ? r->new_load : "-");
}

int records_format_reflector(char *buf, size_t len, const records_reflector_t *r)
{
    return snprintf(buf, len,
        "REFLECTOR ts_ms=%lld reflector=%s replacement=%s event=%s "
        "reason=%s spare=%d",
        (long long)r->ts_ms, r->reflector ? r->reflector : "-",
        r->replacement ? r->replacement : "-",
        r->event ? r->event : "-", r->reason ? r->reason : "-",
        r->spare);
}

int records_format_summary(char *buf, size_t len, const records_summary_t *r)
{
    return snprintf(buf, len,
        "SUMMARY ts_ms=%lld uptime_s=%lld dl_kbps=%u ul_kbps=%u "
        "dl_owd_ms=%.2f ul_owd_ms=%.2f active=%d spare=%d "
        "replacements=%u state=%s",
        (long long)r->ts_ms, (long long)r->uptime_s,
        r->dl_kbps, r->ul_kbps, r->dl_owd_ms, r->ul_owd_ms,
        r->active, r->spare, r->replacements,
        r->state ? r->state : "-");
}

int records_format_meta(char *buf, size_t len, const records_meta_t *r)
{
    return snprintf(buf, len,
        "META ts_ms=%lld version=%s kernel=%s dl_if=%s ul_if=%s "
        "base_dl_kbps=%u base_ul_kbps=%u max_dl_kbps=%u max_ul_kbps=%u "
        "ping_type=%s ping_dscp=%d no_reflectors=%d no_pingers=%d "
        "cake_overhead=%d cake_mpu=%u cake_diffserv=%d cake_dl_flow=%d "
        "cake_ul_flow=%d cake_rtt_us=%u cake_memlimit=%u tcp_census=%d",
        (long long)r->ts_ms,
        r->version ? r->version : "-",
        r->kernel ? r->kernel : "-",
        r->dl_if ? r->dl_if : "-",
        r->ul_if ? r->ul_if : "-",
        r->base_dl_kbps, r->base_ul_kbps,
        r->max_dl_kbps, r->max_ul_kbps,
        r->ping_type ? r->ping_type : "-", r->ping_dscp,
        r->no_reflectors, r->no_pingers,
        r->cake_overhead, r->cake_mpu, r->cake_diffserv,
        r->cake_dl_flow, r->cake_ul_flow,
        r->cake_rtt_us, r->cake_memlimit, r->tcp_census);
}

int records_format_census(char *buf, size_t len, const records_census_t *r)
{
    return snprintf(buf, len,
        "CENSUS ts_ms=%lld uptime_s=%lld state=%s "
        "shaper_dl=%u shaper_ul=%u achieved_dl=%u achieved_ul=%u "
        "load_dl=%s load_ul=%s dl_owd_ms=%.2f ul_owd_ms=%.2f "
        "dl_delta_ms=%.2f ul_delta_ms=%.2f active=%d spare=%d repl=%u "
        "cake_dl_cap=%u cake_ul_cap=%u "
        "cake_dl_mem=%llu/%llu cake_ul_mem=%llu/%llu "
        "cake_dl_backlog=%llu cake_ul_backlog=%llu "
        "cake_dl_drops=%llu cake_ul_drops=%llu "
        "cake_dl_ecn=%llu cake_ul_ecn=%llu "
        "cake_dl_delay_us=%u cake_ul_delay_us=%u "
        "tcp_ok=%d tcp_sockets=%u tcp_rtt_p50_us=%u tcp_rtt_p90_us=%u "
        "tcp_rttvar_us=%u tcp_retrans=%llu tcp_unacked=%llu "
        "tcp_notsent=%llu tcp_rqueue=%llu tcp_wqueue=%llu",
        (long long)r->ts_ms, (long long)r->uptime_s,
        r->state ? r->state : "-",
        r->dl_kbps, r->ul_kbps, r->achieved_dl_kbps, r->achieved_ul_kbps,
        r->load_dl ? r->load_dl : "-", r->load_ul ? r->load_ul : "-",
        r->dl_owd_ms, r->ul_owd_ms,
        r->dl_owd_delta_ms, r->ul_owd_delta_ms,
        r->active, r->spare, r->replacements,
        r->cake_dl_capacity_bps, r->cake_ul_capacity_bps,
        (unsigned long long)r->cake_dl_mem_used,
        (unsigned long long)r->cake_dl_mem_limit,
        (unsigned long long)r->cake_ul_mem_used,
        (unsigned long long)r->cake_ul_mem_limit,
        (unsigned long long)r->cake_dl_backlog_bytes,
        (unsigned long long)r->cake_ul_backlog_bytes,
        (unsigned long long)r->cake_dl_dropped_packets,
        (unsigned long long)r->cake_ul_dropped_packets,
        (unsigned long long)r->cake_dl_ecn_packets,
        (unsigned long long)r->cake_ul_ecn_packets,
        r->cake_dl_avg_delay_us, r->cake_ul_avg_delay_us,
        r->tcp_census, r->tcp_sockets,
        r->tcp_rtt_p50_us, r->tcp_rtt_p90_us, r->tcp_rttvar_us,
        (unsigned long long)r->tcp_retrans,
        (unsigned long long)r->tcp_unacked,
        (unsigned long long)r->tcp_notsent_bytes,
        (unsigned long long)r->tcp_rqueue_bytes,
        (unsigned long long)r->tcp_wqueue_bytes);
}

void records_emit(int enabled, const char *line)
{
    if (enabled && line && line[0])
        syslog(LOG_INFO, "%s", line);
}
