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

int64_t records_now_ms(void);

int records_format_data(char *buf, size_t len, const records_data_t *r);
int records_format_shaper(char *buf, size_t len, const records_shaper_t *r);
int records_format_load(char *buf, size_t len, const records_load_t *r);
int records_format_reflector(char *buf, size_t len, const records_reflector_t *r);
int records_format_summary(char *buf, size_t len, const records_summary_t *r);

/* Emit a formatted record to syslog only when enabled. */
void records_emit(int enabled, const char *line);

#endif
