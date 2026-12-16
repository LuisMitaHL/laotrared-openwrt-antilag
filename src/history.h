#ifndef ANTILAG_HISTORY_H
#define ANTILAG_HISTORY_H

#include <stddef.h>
#include <stdint.h>

/*
 * Bounded in-memory live-history ring for the LuCI status charts.
 *
 * Samples are stored chronologically (oldest first via history_at()) and
 * the ring never allocates.  120 samples at one per second cover the last
 * two minutes while keeping the ubus status reply comfortably small.
 */
#define HISTORY_CAPACITY 120
#define HISTORY_INTERVAL_MS 1000

/* Load levels match the daemon's LOAD_* constants. */
#define HISTORY_LOAD_IDLE       0
#define HISTORY_LOAD_LOW        1
#define HISTORY_LOAD_HIGH       2
#define HISTORY_LOAD_BUFFERBLOAT 3

typedef struct {
    int64_t  ts_ms;
    uint32_t shaper_dl_kbps;
    uint32_t shaper_ul_kbps;
    uint32_t achieved_dl_kbps;
    uint32_t achieved_ul_kbps;
    int32_t  baseline_dl_ms10;
    int32_t  baseline_ul_ms10;
    int32_t  delta_dl_ms10;
    int32_t  delta_ul_ms10;
    uint8_t  load_dl;
    uint8_t  load_ul;
    uint8_t  bb_dl;
    uint8_t  bb_ul;
    uint16_t active_reflectors;
    uint16_t spare_reflectors;
} history_sample_t;

typedef struct {
    history_sample_t samples[HISTORY_CAPACITY];
    size_t           count;
    size_t           next;
    int64_t          last_ts_ms;
} history_t;

void history_init(history_t *h);

/*
 * Append a sample if min_interval_ms has elapsed since the last accepted
 * sample.  Returns 1 when stored, 0 when skipped (too soon), -1 on bad args.
 */
int history_add(history_t *h, const history_sample_t *sample,
                int64_t min_interval_ms);

size_t history_count(const history_t *h);
const history_sample_t *history_at(const history_t *h, size_t index);
const char *history_load_name(uint8_t load);

#endif /* ANTILAG_HISTORY_H */
