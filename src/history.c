#include "history.h"

#include <string.h>

void history_init(history_t *h)
{
    if (!h)
        return;
    memset(h, 0, sizeof(*h));
}

int history_add(history_t *h, const history_sample_t *sample,
                int64_t min_interval_ms)
{
    if (!h || !sample)
        return -1;

    if (min_interval_ms > 0 && h->count > 0 &&
        sample->ts_ms >= h->last_ts_ms &&
        sample->ts_ms - h->last_ts_ms < min_interval_ms)
        return 0;

    h->samples[h->next] = *sample;
    h->last_ts_ms = sample->ts_ms;
    h->next = (h->next + 1) % HISTORY_CAPACITY;
    if (h->count < HISTORY_CAPACITY)
        h->count++;
    return 1;
}

size_t history_count(const history_t *h)
{
    return h ? h->count : 0;
}

const history_sample_t *history_at(const history_t *h, size_t index)
{
    if (!h || index >= h->count)
        return NULL;
    size_t start = 0;
    if (h->count == HISTORY_CAPACITY)
        start = h->next;
    return &h->samples[(start + index) % HISTORY_CAPACITY];
}

const char *history_load_name(uint8_t load)
{
    switch (load) {
        case HISTORY_LOAD_LOW:         return "low";
        case HISTORY_LOAD_HIGH:        return "high";
        case HISTORY_LOAD_BUFFERBLOAT: return "bufferbloat";
        default:                       return "idle";
    }
}
