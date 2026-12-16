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

/* Compact single-line JSON records.  The leading letter identifies the
 * record type; all times, rates and delays are integers/floats as noted in
 * README.md so captures stay small enough for log ingestion. */
int records_format_data(char *buf, size_t len, const records_data_t *r)
{
    return snprintf(buf, len,
        "D{\"ts\":%lld,\"d\":\"%s\",\"r\":\"%s\",\"o\":%.2f,"
        "\"do\":%.2f,\"cr\":%.2f,\"l\":\"%s\"}",
        (long long)r->ts_ms, dir_name(r->dir),
        r->reflector ? r->reflector : "-",
        r->owd_ms, r->owd_delta_ms, r->comp_rtt_ms,
        r->load ? r->load : "-");
}

int records_format_shaper(char *buf, size_t len, const records_shaper_t *r)
{
    return snprintf(buf, len,
        "S{\"ts\":%lld,\"d\":\"%s\",\"i\":\"%s\",\"old\":%u,"
        "\"new\":%u,\"l\":\"%s\"}",
        (long long)r->ts_ms, dir_name(r->dir),
        r->iface ? r->iface : "-", r->old_kbps, r->new_kbps,
        r->load ? r->load : "-");
}

int records_format_load(char *buf, size_t len, const records_load_t *r)
{
    return snprintf(buf, len,
        "L{\"ts\":%lld,\"d\":\"%s\",\"old\":\"%s\",\"new\":\"%s\"}",
        (long long)r->ts_ms, dir_name(r->dir),
        r->old_load ? r->old_load : "-",
        r->new_load ? r->new_load : "-");
}

int records_format_reflector(char *buf, size_t len, const records_reflector_t *r)
{
    return snprintf(buf, len,
        "R{\"ts\":%lld,\"r\":\"%s\",\"to\":\"%s\",\"ev\":\"%s\","
        "\"why\":\"%s\",\"sp\":%d}",
        (long long)r->ts_ms, r->reflector ? r->reflector : "-",
        r->replacement ? r->replacement : "-",
        r->event ? r->event : "-", r->reason ? r->reason : "-",
        r->spare);
}

int records_format_summary(char *buf, size_t len, const records_summary_t *r)
{
    return snprintf(buf, len,
        "U{\"ts\":%lld,\"up\":%lld,\"dl\":%u,\"ul\":%u,"
        "\"dlo\":%.2f,\"ulo\":%.2f,\"n\":%d,\"sp\":%d,"
        "\"rep\":%u,\"st\":\"%s\"}",
        (long long)r->ts_ms, (long long)r->uptime_s,
        r->dl_kbps, r->ul_kbps, r->dl_owd_ms, r->ul_owd_ms,
        r->active, r->spare, r->replacements,
        r->state ? r->state : "-");
}

int records_format_meta(char *buf, size_t len, const records_meta_t *r)
{
    return snprintf(buf, len,
        "M{\"ts\":%lld,\"v\":\"%s\",\"k\":\"%s\",\"dlif\":\"%s\","
        "\"ulif\":\"%s\",\"pt\":\"%s\",\"pd\":%d,\"nr\":%d,\"np\":%d,"
        "\"ov\":%d,\"mpu\":%u,\"diff\":%d,\"dlf\":%d,\"ulf\":%d,"
        "\"rtt\":%u,\"mem\":%u,\"dlb\":%u,\"ulb\":%u,\"dlx\":%u,"
        "\"ulx\":%u,\"tcp\":%d}",
        (long long)r->ts_ms,
        r->version ? r->version : "-",
        r->kernel ? r->kernel : "-",
        r->dl_if ? r->dl_if : "-",
        r->ul_if ? r->ul_if : "-",
        r->ping_type ? r->ping_type : "-", r->ping_dscp,
        r->no_reflectors, r->no_pingers,
        r->cake_overhead, r->cake_mpu, r->cake_diffserv,
        r->cake_dl_flow, r->cake_ul_flow,
        r->cake_rtt_us, r->cake_memlimit,
        r->base_dl_kbps, r->base_ul_kbps,
        r->max_dl_kbps, r->max_ul_kbps, r->tcp_census);
}

int records_format_census(char *buf, size_t len, const records_census_t *r)
{
    return snprintf(buf, len,
        "C{\"ts\":%lld,\"up\":%lld,\"st\":\"%s\","
        "\"sh\":[%u,%u],\"ac\":[%u,%u],\"ld\":[\"%s\",\"%s\"],"
        "\"owd\":[%.2f,%.2f],\"dlt\":[%.2f,%.2f],"
        "\"rf\":[%d,%d,%u],"
        "\"ck\":{\"cap\":[%u,%u],"
        "\"mem\":[[%llu,%llu],[%llu,%llu]],"
        "\"bk\":[%llu,%llu],\"dr\":[%llu,%llu],"
        "\"ecn\":[%llu,%llu],\"dly\":[%u,%u]},"
        "\"tcp\":{\"ok\":%d,\"n\":%u,\"p50\":%u,\"p90\":%u,\"var\":%u,"
        "\"rtx\":%llu,\"un\":%llu,\"ns\":%llu,\"rq\":%llu,\"wq\":%llu}}",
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
