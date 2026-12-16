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
    check_contains(buf, "D{\"ts\":1700000000000,\"d\":\"dl\",\"r\":\"1.1.1.1\"");
    check_contains(buf, "\"o\":12.35,\"do\":1.50,\"cr\":13.00,\"l\":\"high\"}");

    records_shaper_t s = {
        .ts_ms = 42, .dir = 1, .iface = "wan", .old_kbps = 10000,
        .new_kbps = 12000, .load = "low",
    };
    CHECK(records_format_shaper(buf, sizeof(buf), &s) > 0);
    check_contains(buf, "S{\"ts\":42,\"d\":\"ul\",\"i\":\"wan\",\"old\":10000,\"new\":12000,\"l\":\"low\"}");

    records_load_t l = {
        .ts_ms = 43, .dir = 0, .old_load = "idle", .new_load = "high",
    };
    CHECK(records_format_load(buf, sizeof(buf), &l) > 0);
    check_contains(buf, "L{\"ts\":43,\"d\":\"dl\",\"old\":\"idle\",\"new\":\"high\"}");

    records_reflector_t r = {
        .ts_ms = 44, .reflector = "8.8.8.8", .replacement = "1.0.0.1",
        .event = "replace", .reason = "timeout", .spare = 3,
    };
    CHECK(records_format_reflector(buf, sizeof(buf), &r) > 0);
    check_contains(buf, "R{\"ts\":44,\"r\":\"8.8.8.8\",\"to\":\"1.0.0.1\",\"ev\":\"replace\",\"why\":\"timeout\",\"sp\":3}");

    records_summary_t sm = {
        .ts_ms = 45, .uptime_s = 10, .dl_kbps = 20000, .ul_kbps = 15000,
        .dl_owd_ms = 10.5, .ul_owd_ms = 11.25, .active = 6, .spare = 4,
        .replacements = 2, .state = "running",
    };
    CHECK(records_format_summary(buf, sizeof(buf), &sm) > 0);
    check_contains(buf, "U{\"ts\":45,\"up\":10,\"dl\":20000,\"ul\":15000");
    check_contains(buf, "\"dlo\":10.50,\"ulo\":11.25,\"n\":6,\"sp\":4,\"rep\":2,\"st\":\"running\"}");


    char cbuf[2048];
    records_meta_t meta = {
        .ts_ms = 46, .version = "1.0.0-4", .kernel = "6.12.112",
        .dl_if = "ifb-wan", .ul_if = "wan", .ping_type = "timestamp",
        .ping_dscp = 46, .no_reflectors = 10, .no_pingers = 6,
        .cake_overhead = 8, .cake_mpu = 64, .cake_diffserv = 1,
        .cake_dl_flow = 7, .cake_ul_flow = 7, .cake_rtt_us = 40000,
        .cake_memlimit = 131072, .base_dl_kbps = 50000,
        .base_ul_kbps = 20000, .max_dl_kbps = 100000,
        .max_ul_kbps = 35000, .tcp_census = 1,
    };
    CHECK(records_format_meta(cbuf, sizeof(cbuf), &meta) > 0);
    check_contains(cbuf, "M{\"ts\":46,\"v\":\"1.0.0-4\",\"k\":\"6.12.112\",\"dlif\":\"ifb-wan\",\"ulif\":\"wan\"");
    check_contains(cbuf, "\"dlb\":50000,\"ulb\":20000,\"dlx\":100000,\"ulx\":35000");
    check_contains(cbuf, "\"ov\":8,\"mpu\":64,\"diff\":1,\"dlf\":7,\"ulf\":7");
    check_contains(cbuf, "\"tcp\":1}");

    records_census_t census = {
        .ts_ms = 47, .uptime_s = 11, .state = "running",
        .dl_kbps = 20000, .ul_kbps = 15000, .achieved_dl_kbps = 18000,
        .achieved_ul_kbps = 12000, .load_dl = "low", .load_ul = "high",
        .dl_owd_ms = 10.5, .ul_owd_ms = 11.25,
        .dl_owd_delta_ms = 0.5, .ul_owd_delta_ms = 1.25,
        .active = 6, .spare = 4, .replacements = 2,
        .cake_dl_capacity_bps = 100000000, .cake_ul_capacity_bps = 30000000,
        .cake_dl_mem_used = 1024, .cake_dl_mem_limit = 65536,
        .cake_ul_mem_used = 512, .cake_ul_mem_limit = 32768,
        .cake_dl_backlog_bytes = 2048, .cake_ul_backlog_bytes = 1024,
        .cake_dl_dropped_packets = 3, .cake_ul_dropped_packets = 4,
        .cake_dl_ecn_packets = 5, .cake_ul_ecn_packets = 6,
        .cake_dl_avg_delay_us = 7000, .cake_ul_avg_delay_us = 8000,
        .tcp_census = 1, .tcp_sockets = 12, .tcp_rtt_p50_us = 9000,
        .tcp_rtt_p90_us = 25000, .tcp_rttvar_us = 2000,
        .tcp_retrans = 7, .tcp_unacked = 8, .tcp_notsent_bytes = 9,
        .tcp_rqueue_bytes = 10, .tcp_wqueue_bytes = 11,
    };
    CHECK(records_format_census(cbuf, sizeof(cbuf), &census) > 0);
    check_contains(cbuf, "C{\"ts\":47,\"up\":11,\"st\":\"running\",\"sh\":[20000,15000],\"ac\":[18000,12000],\"ld\":[\"low\",\"high\"]");
    check_contains(cbuf, "\"owd\":[10.50,11.25],\"dlt\":[0.50,1.25],\"rf\":[6,4,2]");
    check_contains(cbuf, "\"ck\":{\"cap\":[100000000,30000000],\"mem\":[[1024,65536],[512,32768]]");
    check_contains(cbuf, "\"bk\":[2048,1024],\"dr\":[3,4],\"ecn\":[5,6],\"dly\":[7000,8000]}");
    check_contains(cbuf, "\"tcp\":{\"ok\":1,\"n\":12,\"p50\":9000,\"p90\":25000,\"var\":2000");
    check_contains(cbuf, "\"rtx\":7,\"un\":8,\"ns\":9,\"rq\":10,\"wq\":11}}");

    CHECK(records_now_ms() > 1000000000000LL);

    records_data_t n = { .reflector = NULL, .load = NULL };
    CHECK(records_format_data(buf, sizeof(buf), &n) > 0);
    check_contains(buf, "\"r\":\"-\"");
    check_contains(buf, "\"l\":\"-\"");

    CHECK(records_format_data(buf, 8, &d) > 7);
    CHECK(strlen(buf) == 7);

    if (failures) {
        fprintf(stderr, "test_records: %d failures\n", failures);
        return 1;
    }
    puts("test_records: ok");
    return 0;
}
