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

void records_emit(int enabled, const char *line)
{
    if (enabled && line && line[0])
        syslog(LOG_INFO, "%s", line);
}
