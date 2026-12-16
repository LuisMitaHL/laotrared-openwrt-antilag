#include "config.h"
#include "uci.h"

#include <stdio.h>
#include <stdlib.h>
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

static int has_reflector(const cake_config_t *c, const char *ip)
{
    for (int i = 0; i < c->no_reflectors; i++)
        if (strcmp(c->reflectors[i], ip) == 0)
            return 1;
    return 0;
}

static void assert_unique_valid_reflectors(const cake_config_t *c)
{
    CHECK(c->no_reflectors <= MAX_REFLECTORS);
    for (int i = 0; i < c->no_reflectors; i++) {
        unsigned a, b, d, e;
        char extra;
        CHECK(sscanf(c->reflectors[i], "%u.%u.%u.%u%c",
                     &a, &b, &d, &e, &extra) == 4);
        CHECK(a <= 255 && b <= 255 && d <= 255 && e <= 255);
        for (int j = 0; j < i; j++)
            CHECK(strcmp(c->reflectors[i], c->reflectors[j]) != 0);
    }
}

static void test_defaults(void)
{
    cake_config_t c;
    uci_test_reset();
    CHECK(config_load("wan", &c) == 0);
    CHECK(strcmp(c.instance_id, "wan") == 0);
    CHECK(strcmp(c.dl_if, "ifb-wan") == 0);
    CHECK(strcmp(c.ul_if, "wan") == 0);
    CHECK(c.no_reflectors == 10);
    CHECK(c.no_pingers == 6);
    CHECK(c.ping_type == 0);
    CHECK(c.ping_dscp == 0);
    CHECK(c.reflector_ping_interval_us == 1000000);
    CHECK(c.dl_avg_owd_delta_max_adjust_up_thr_us == 8000);
    CHECK(c.ul_avg_owd_delta_max_adjust_up_thr_us == 8000);
    CHECK(c.dl_owd_delta_delay_thr_us == 20000);
    CHECK(c.ul_owd_delta_delay_thr_us == 20000);
    CHECK(c.dl_avg_owd_delta_max_adjust_down_thr_us == 40000);
    CHECK(c.ul_avg_owd_delta_max_adjust_down_thr_us == 40000);
    CHECK(c.alpha_delta_ewma == 150000);
    CHECK(c.bufferbloat_refractory_period_us == 1000000);
    CHECK(c.reflector_response_deadline_us == 3000000);
    CHECK(c.cake_overhead == 0);
    CHECK(c.cake_mpu == 0);
    CHECK(c.cake_flow_mode == 7);
    CHECK(c.cake_dl_flow_mode == 7);
    CHECK(c.cake_ul_flow_mode == 7);
    CHECK(c.retain_reflector_stats == 1);
    CHECK(c.reflector_sum_owd_baselines_delta_thr_us == 50000);
    CHECK(c.reflector_owd_delta_ewma_delta_thr_us == 20000);
    CHECK(c.log_records == 0);
    CHECK(c.log_census == 0);
    CHECK(c.tcp_tc_shadow == 0);
    CHECK(c.tcp_delay_attribution == 0);
    CHECK(c.ul_congest_ack_share == 0);
    assert_unique_valid_reflectors(&c);
}

static void test_safe_parsing_and_clamps(void)
{
    cake_config_t c;
    uci_test_reset();
    uci_test_set_string("reflector_ping_interval_s", "abc");
    uci_test_set_string("monitor_achieved_rates_interval_ms", " 200.5 ");
    uci_test_set_string("high_load_thr", "0");
    uci_test_set_string("alpha_delta_ewma", "99999999999999999999999999");
    uci_test_set_string("no_pingers", "999");
    uci_test_set_string("bufferbloat_detection_window", "100");
    uci_test_set_string("bufferbloat_detection_thr", "100");
    uci_test_set_string("cake_diffserv", "99");
    uci_test_set_string("cake_ack_filter", "-3");
    uci_test_set_string("cake_rtt_ms", "12.5");
    uci_test_set_string("retain_reflector_stats", "7");
    uci_test_set_string("log_records", "7");
    uci_test_set_string("log_census", "7");
    uci_test_set_string("tcp_tc_shadow", "2");
    uci_test_set_string("tcp_delay_attribution", "2");
    uci_test_set_string("ul_congest_ack_share", "2");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.reflector_ping_interval_us == 1000000);
    CHECK(c.monitor_achieved_rates_interval_us == 200500);
    CHECK(c.high_load_thr == 10000);
    CHECK(c.alpha_delta_ewma == 150000);
    CHECK(c.no_pingers == 10);
    CHECK(c.bufferbloat_detection_window == 64);
    CHECK(c.bufferbloat_detection_thr == 64);
    CHECK(c.cake_diffserv == 4);
    CHECK(c.cake_ack_filter == 0);
    CHECK(c.cake_rtt_us == 12500);
    CHECK(c.retain_reflector_stats == 1);
    CHECK(c.log_records == 1);
    CHECK(c.log_census == 1);
    CHECK(c.tcp_tc_shadow == 1);
    CHECK(c.tcp_delay_attribution == 1);
    CHECK(c.ul_congest_ack_share == 1);
}

static void test_invalid_rejected(void)
{
    cake_config_t c;
    uci_test_reset();
    uci_test_set_string("min_dl_shaper_rate_kbps", "90000");
    uci_test_set_string("max_dl_shaper_rate_kbps", "80000");
    CHECK(config_load("wan", &c) == -1);

    uci_test_reset();
    uci_test_set_string("dl_if", "wan");
    uci_test_set_string("ul_if", "wan");
    CHECK(config_load("wan", &c) == -1);

    uci_test_reset();
    uci_test_set_missing_section(1);
    CHECK(config_load("missing", &c) == -1);

    uci_test_reset();
    uci_test_set_string("mode", "statik");
    CHECK(config_load("wan", &c) == -1);
}

static void test_reflectors_uci_string(void)
{
    cake_config_t c;
    uci_test_reset();
    uci_test_set_string("reflectors",
                        "1.1.1.1, 8.8.8.8 bad 1.1.1.1; 9.9.9.9 # comment");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.no_reflectors == 3);
    CHECK(has_reflector(&c, "1.1.1.1"));
    CHECK(has_reflector(&c, "8.8.8.8"));
    CHECK(has_reflector(&c, "9.9.9.9"));
    assert_unique_valid_reflectors(&c);

    uci_test_reset();
    uci_test_set_string("reflectors", "not-an-ip, 999.1.1.1");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.no_reflectors == 10); /* fallback to built-in defaults */
    assert_unique_valid_reflectors(&c);
}

static void test_reflectors_uci_list_reservoir(void)
{
    cake_config_t c;
    uci_test_reset();
    for (int i = 0; i < 150; i++) {
        char ip[32];
        snprintf(ip, sizeof(ip), "100.%d.%d.1", i / 256, i % 256);
        uci_test_add_list("reflectors", ip);
        if (i < 10)
            uci_test_add_list("reflectors", ip); /* duplicates */
    }
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.no_reflectors == MAX_REFLECTORS);
    assert_unique_valid_reflectors(&c);
}

static void test_reflectors_file(void)
{
    const char *path = "/tmp/opencode/antilag-test-reflectors.txt";
    FILE *fp = fopen(path, "w");
    CHECK(fp != NULL);
    if (!fp)
        return;
    fprintf(fp, "# timestamp reflector pool\n\n");
    fprintf(fp, "not-an-ip\n");
    for (int i = 0; i < 200; i++) {
        if (i % 3 == 0)
            fprintf(fp, "101.%d.%d.1, 102.%d.%d.2\n",
                    i / 256, i % 256, i / 256, i % 256);
        else
            fprintf(fp, "103.%d.%d.1 103.%d.%d.1\n",
                    i / 256, i % 256, i / 256, i % 256);
    }
    fclose(fp);

    cake_config_t c;
    uci_test_reset();
    uci_test_set_string("reflectors", "4.4.4.4 5.5.5.5");
    uci_test_set_string("reflectors_file", path);
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.no_reflectors > 64 && c.no_reflectors <= MAX_REFLECTORS);
    assert_unique_valid_reflectors(&c);

    /* Invalid-only file falls back to UCI list. */
    fp = fopen(path, "w");
    CHECK(fp != NULL);
    if (fp) {
        fprintf(fp, "# only junk\n999.1.1.1\nfoo,bar\n");
        fclose(fp);
    }
    uci_test_reset();
    uci_test_set_string("reflectors", "4.4.4.4 5.5.5.5");
    uci_test_set_string("reflectors_file", path);
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.no_reflectors == 2);
    CHECK(has_reflector(&c, "4.4.4.4"));
    CHECK(has_reflector(&c, "5.5.5.5"));

    /* Missing file also falls back, no crash. */
    uci_test_reset();
    uci_test_set_string("reflectors", "6.6.6.6");
    uci_test_set_string("reflectors_file", "/tmp/opencode/does-not-exist");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.no_reflectors == 1);
    CHECK(has_reflector(&c, "6.6.6.6"));
    remove(path);
}

static void test_static_mode_and_derive(void)
{
    cake_config_t c;
    uci_test_reset();
    uci_test_set_section("guest");
    uci_test_set_string("mode", "static");
    uci_test_set_string("enabled", "1");
    uci_test_set_string("dl_if", "ifb-guest");
    uci_test_set_string("ul_if", "br-guest");
    uci_test_set_string("base_dl_shaper_rate_kbps", "50000");
    uci_test_set_string("base_ul_shaper_rate_kbps", "20000");
    CHECK(config_load("guest", &c) == 0);
    CHECK(c.mode == MODE_STATIC);
    CHECK(strcmp(c.instance_id, "guest") == 0);
    CHECK(strcmp(c.dl_if, "ifb-guest") == 0);
    CHECK(c.base_dl_shaper_rate_kbps == 50000);
    CHECK(c.base_ul_shaper_rate_kbps == 20000);

    /* Static mode must not clamp fixed rates to the dynamic max defaults. */
    uci_test_reset();
    uci_test_set_section("wan");
    uci_test_set_string("mode", "static");
    uci_test_set_string("enabled", "1");
    uci_test_set_string("dl_if", "ifb-wan");
    uci_test_set_string("ul_if", "pppoe-wan");
    uci_test_set_string("base_dl_shaper_rate_kbps", "150000");
    uci_test_set_string("base_ul_shaper_rate_kbps", "73000");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.mode == MODE_STATIC);
    CHECK(c.base_dl_shaper_rate_kbps == 150000);
    CHECK(c.base_ul_shaper_rate_kbps == 73000);

    /* Dynamic mode still enforces the min/max envelope. */
    uci_test_reset();
    uci_test_set_section("wan");
    uci_test_set_string("mode", "dynamic");
    uci_test_set_string("enabled", "1");
    uci_test_set_string("dl_if", "ifb-wan");
    uci_test_set_string("ul_if", "pppoe-wan");
    uci_test_set_string("base_dl_shaper_rate_kbps", "150000");
    uci_test_set_string("base_ul_shaper_rate_kbps", "73000");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.mode == MODE_DYNAMIC);
    CHECK(c.base_dl_shaper_rate_kbps == 80000);
    CHECK(c.base_ul_shaper_rate_kbps == 35000);

    uci_test_reset();
    uci_test_set_string("dl_if", "ifb-pppoe-wentel6");
    uci_test_set_string("ul_if", "pppoe-wentel6");
    CHECK(config_load("wan", &c) == 0);
    CHECK(strlen(c.dl_if) <= 15);
    CHECK(strncmp(c.dl_if, "ifb", 3) == 0);
    CHECK(c.dl_if[0] != '\0');

    uci_test_reset();
    uci_test_set_string("ping_type", "timestamp");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.ping_type == 1);
    uci_test_reset();
    uci_test_set_string("ping_type", "1");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.ping_type == 1);
    uci_test_reset();
    uci_test_set_string("ping_type", "garbage");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.ping_type == 0);

    uci_test_reset();
    uci_test_set_string("ping_dscp", "ef");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.ping_dscp == 46);
    uci_test_reset();
    uci_test_set_string("ping_dscp", "AF41");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.ping_dscp == 34);
    uci_test_reset();
    uci_test_set_string("ping_dscp", "63");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.ping_dscp == 63);
    uci_test_reset();
    uci_test_set_string("ping_dscp", "99");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.ping_dscp == 63);
    uci_test_reset();
    uci_test_set_string("ping_dscp", "garbage");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.ping_dscp == 0);
}

static void test_cake_string_enums_and_presets(void)
{
    cake_config_t c;
    uci_test_reset();
    uci_test_set_string("cake_diffserv", "besteffort");
    uci_test_set_string("cake_flow_mode", "dual-srchost");
    uci_test_set_string("cake_dl_flow_mode", "dual-dsthost");
    uci_test_set_string("cake_ul_flow_mode", "inherit");
    uci_test_set_string("cake_atm", "ptm");
    uci_test_set_string("cake_ack_filter", "ack-filter-aggressive");
    uci_test_set_string("cake_mq", "1");
    uci_test_set_string("cake_memlimit_kb", "32768");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.cake_diffserv == 3);
    CHECK(c.cake_flow_mode == 5);
    CHECK(c.cake_dl_flow_mode == 6);
    CHECK(c.cake_ul_flow_mode == 5);
    CHECK(c.cake_atm == 2);
    CHECK(c.cake_ack_filter == 2);
    CHECK(c.cake_mq == 1);
    CHECK(c.cake_memlimit_bytes == 32768u * 1024u);

    /* Legacy numeric values still work. */
    uci_test_reset();
    uci_test_set_string("cake_diffserv", "1");
    uci_test_set_string("cake_flow_mode", "7");
    uci_test_set_string("cake_dl_flow_mode", "-1");
    uci_test_set_string("cake_ul_flow_mode", "-1");
    uci_test_set_string("cake_atm", "1");
    uci_test_set_string("cake_ack_filter", "1");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.cake_diffserv == 1);
    CHECK(c.cake_dl_flow_mode == 7);
    CHECK(c.cake_ul_flow_mode == 7);
    CHECK(c.cake_atm == 1);
    CHECK(c.cake_ack_filter == 1);

    /* Unknown symbolic values keep defaults; overflow memlimit rejected. */
    uci_test_reset();
    uci_test_set_string("cake_diffserv", "not-a-mode");
    uci_test_set_string("cake_atm", "not-atm");
    uci_test_set_string("cake_memlimit_kb", "4294967295");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.cake_diffserv == 1);
    CHECK(c.cake_atm == 0);
    CHECK(c.cake_memlimit_bytes == 0);

    /* link_layer presets override explicit overhead/mpu/atm. */
    uci_test_reset();
    uci_test_set_string("link_layer", "pppoe-ptm");
    uci_test_set_string("cake_overhead", "99");
    uci_test_set_string("cake_mpu", "99");
    uci_test_set_string("cake_atm", "0");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.cake_overhead == 30);
    CHECK(c.cake_mpu == 0);
    CHECK(c.cake_atm == 2);

    uci_test_reset();
    uci_test_set_string("link_layer", "ethernet");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.cake_overhead == 38);
    CHECK(c.cake_mpu == 84);
    CHECK(c.cake_atm == 0);

    /* Legacy config with no link_layer preserves explicit values. */
    uci_test_reset();
    uci_test_set_string("cake_overhead", "18");
    uci_test_set_string("cake_mpu", "64");
    uci_test_set_string("cake_atm", "1");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.cake_overhead == 18);
    CHECK(c.cake_mpu == 64);
    CHECK(c.cake_atm == 1);

    /* Unknown preset keeps explicit values, does not crash. */
    uci_test_reset();
    uci_test_set_string("link_layer", "bogus");
    uci_test_set_string("cake_overhead", "8");
    CHECK(config_load("wan", &c) == 0);
    CHECK(c.cake_overhead == 8);
}

int main(void)
{
    test_defaults();
    test_safe_parsing_and_clamps();
    test_invalid_rejected();
    test_reflectors_uci_string();
    test_reflectors_uci_list_reservoir();
    test_reflectors_file();
    test_static_mode_and_derive();
    test_cake_string_enums_and_presets();
    printf("test_config: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
