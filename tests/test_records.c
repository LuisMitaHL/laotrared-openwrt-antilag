#include "records.h"

#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(x) do { \
    if (!(x)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x); failures++; } \
} while (0)

static void check_contains(const char *s, const char *needle)
{
    if (!strstr(s, needle)) {
        fprintf(stderr, "FAIL missing '%s' in '%s'\n", needle, s);
        failures++;
    }
}

int main(void)
{
    char buf[256];

    records_data_t d = {
        .ts_ms = 1700000000000LL, .dir = 0, .reflector = "1.1.1.1",
        .owd_ms = 12.345, .owd_delta_ms = 1.5, .comp_rtt_ms = 13.0,
        .load = "high",
    };
    CHECK(records_format_data(buf, sizeof(buf), &d) > 0);
    check_contains(buf, "DATA ts_ms=1700000000000 dir=dl reflector=1.1.1.1");
    check_contains(buf, "owd_ms=12.35 owd_delta_ms=1.50 comp_rtt_ms=13.00 load=high");

    records_shaper_t s = {
        .ts_ms = 42, .dir = 1, .iface = "wan", .old_kbps = 10000,
        .new_kbps = 12000, .load = "low",
    };
    CHECK(records_format_shaper(buf, sizeof(buf), &s) > 0);
    check_contains(buf, "SHAPER ts_ms=42 dir=ul iface=wan old_kbps=10000 new_kbps=12000 load=low");

    records_load_t l = {
        .ts_ms = 43, .dir = 0, .old_load = "idle", .new_load = "high",
    };
    CHECK(records_format_load(buf, sizeof(buf), &l) > 0);
    check_contains(buf, "LOAD ts_ms=43 dir=dl old=idle new=high");

    records_reflector_t r = {
        .ts_ms = 44, .reflector = "8.8.8.8", .replacement = "1.0.0.1",
        .event = "replace", .reason = "timeout", .spare = 3,
    };
    CHECK(records_format_reflector(buf, sizeof(buf), &r) > 0);
    check_contains(buf, "REFLECTOR ts_ms=44 reflector=8.8.8.8 replacement=1.0.0.1 event=replace reason=timeout spare=3");

    records_summary_t sm = {
        .ts_ms = 45, .uptime_s = 10, .dl_kbps = 20000, .ul_kbps = 15000,
        .dl_owd_ms = 10.5, .ul_owd_ms = 11.25, .active = 6, .spare = 4,
        .replacements = 2, .state = "running",
    };
    CHECK(records_format_summary(buf, sizeof(buf), &sm) > 0);
    check_contains(buf, "SUMMARY ts_ms=45 uptime_s=10 dl_kbps=20000 ul_kbps=15000");
    check_contains(buf, "dl_owd_ms=10.50 ul_owd_ms=11.25 active=6 spare=4 replacements=2 state=running");

    CHECK(records_now_ms() > 1000000000000LL);

    records_data_t n = { .reflector = NULL, .load = NULL };
    CHECK(records_format_data(buf, sizeof(buf), &n) > 0);
    check_contains(buf, "reflector=-");
    check_contains(buf, "load=-");

    CHECK(records_format_data(buf, 8, &d) > 7);
    CHECK(strlen(buf) == 7);

    if (failures) {
        fprintf(stderr, "test_records: %d failures\n", failures);
        return 1;
    }
    puts("test_records: ok");
    return 0;
}
