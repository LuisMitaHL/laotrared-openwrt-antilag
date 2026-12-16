#include "history.h"

#include <stdio.h>
#include <string.h>

static int failures;
static int checks;

#define CHECK(cond) do { \
    checks++; \
    if (!(cond)) { \
        failures++; \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

static history_sample_t sample(int64_t ts, uint32_t rate)
{
    history_sample_t s;
    memset(&s, 0, sizeof(s));
    s.ts_ms = ts;
    s.achieved_dl_kbps = rate;
    s.shaper_dl_kbps = rate + 100;
    s.load_dl = HISTORY_LOAD_HIGH;
    return s;
}

int main(void)
{
    history_t h;

    history_init(NULL);
    CHECK(history_add(NULL, NULL, 0) == -1);

    history_init(&h);
    CHECK(history_count(&h) == 0);
    CHECK(history_at(&h, 0) == NULL);

    history_sample_t a = sample(1000, 10);
    CHECK(history_add(&h, &a, HISTORY_INTERVAL_MS) == 1);
    CHECK(history_count(&h) == 1);
    CHECK(history_at(&h, 0) && history_at(&h, 0)->achieved_dl_kbps == 10);
    CHECK(history_at(&h, 1) == NULL);

    /* Throttled until the interval has elapsed. */
    history_sample_t b = sample(1500, 20);
    CHECK(history_add(&h, &b, HISTORY_INTERVAL_MS) == 0);
    CHECK(history_count(&h) == 1);

    history_sample_t c = sample(2000, 30);
    CHECK(history_add(&h, &c, HISTORY_INTERVAL_MS) == 1);
    CHECK(history_count(&h) == 2);
    CHECK(history_at(&h, 0)->ts_ms == 1000);
    CHECK(history_at(&h, 1)->ts_ms == 2000);

    /* A backwards clock jump is accepted and resets the throttle point. */
    history_sample_t back = sample(500, 25);
    CHECK(history_add(&h, &back, HISTORY_INTERVAL_MS) == 1);
    CHECK(history_at(&h, 2)->ts_ms == 500);

    /* Fill past capacity: oldest samples fall off, order stays chronological. */
    history_init(&h);
    for (int i = 0; i < HISTORY_CAPACITY + 5; i++) {
        history_sample_t s = sample((int64_t)(i + 1) * 1000,
                                    (uint32_t)(i + 1));
        CHECK(history_add(&h, &s, HISTORY_INTERVAL_MS) == 1);
    }
    CHECK(history_count(&h) == HISTORY_CAPACITY);
    CHECK(history_at(&h, 0)->ts_ms == 6000);
    CHECK(history_at(&h, 0)->achieved_dl_kbps == 6);
    CHECK(history_at(&h, HISTORY_CAPACITY - 1)->ts_ms ==
          (int64_t)(HISTORY_CAPACITY + 5) * 1000);
    CHECK(history_at(&h, HISTORY_CAPACITY) == NULL);

    /* zero interval disables throttling */
    history_init(&h);
    history_sample_t z1 = sample(10, 1), z2 = sample(10, 2);
    CHECK(history_add(&h, &z1, 0) == 1);
    CHECK(history_add(&h, &z2, 0) == 1);
    CHECK(history_count(&h) == 2);

    CHECK(strcmp(history_load_name(HISTORY_LOAD_IDLE), "idle") == 0);
    CHECK(strcmp(history_load_name(HISTORY_LOAD_LOW), "low") == 0);
    CHECK(strcmp(history_load_name(HISTORY_LOAD_HIGH), "high") == 0);
    CHECK(strcmp(history_load_name(HISTORY_LOAD_BUFFERBLOAT),
                 "bufferbloat") == 0);

    printf("test_history: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
