#include "control.h"

#include <limits.h>
#include <stdio.h>

static int failures;
static int checks;

#define CHECK(cond) do { \
    checks++; \
    if (!(cond)) { \
        failures++; \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

static void test_scale_rate(void)
{
    CHECK(control_scale_rate(10000, 990000) == 9900);
    CHECK(control_scale_rate(10000, 1040000) == 10400);
    CHECK(control_scale_rate(100, 990000) == 99);
    CHECK(control_scale_rate(100, 1040000) == 104);
    CHECK(control_scale_rate(100, 1000000) == 100);
    /* Floor-to-same must still move by 1 kbit/s. */
    CHECK(control_scale_rate(1, 1040000) == 2);
    CHECK(control_scale_rate(1000000, 1000001) == 1000001);
    /* Clamp to uint32 and safe zero. */
    CHECK(control_scale_rate(0, 1040000) == 0);
    CHECK(control_scale_rate(100, 0) == 0);
    CHECK(control_scale_rate(100, -100) == 0);
    CHECK(control_scale_rate(UINT32_MAX, 1040000) == UINT32_MAX);
}

static void test_wire_bits_and_compensation(void)
{
    CHECK(control_max_wire_bits(1500, 0, 0) == 12000);
    CHECK(control_max_wire_bits(1500, 8, 0) == 12064);
    CHECK(control_max_wire_bits(1500, 18, 0) == 12144);
    CHECK(control_max_wire_bits(1500, INT32_MIN, 0) == 12112);
    /* ATM: 12064 bits -> 32 cells of 424 bits. */
    CHECK(control_max_wire_bits(1500, 8, 1) == 13568);

    CHECK(control_serialization_us(0, 12112) == 0);
    CHECK(control_serialization_us(100000, 12112) == 121);
    CHECK(control_serialization_us(100000000, 12112) == 0);

    CHECK(control_monitor_interval(200000, 1000, 2000) == 200000);
    CHECK(control_monitor_interval(50000, 10000, 10000) == 200000);
    CHECK(control_monitor_interval(200000, 10000, 10000) == 200000);
    CHECK(control_monitor_interval(50000, 15000, 15000) == 300000);
}

static void test_clock_step(void)
{
    /* Echo mode never triggers timestamp-specific reseed. */
    CHECK(control_clock_step(0, 0, 0, 5000000, -5000000) == 0);
    /* Opposite shifts > 1 s both sides. */
    CHECK(control_clock_step(1, 2500000, -2500000, 0, 0) == 1);
    CHECK(control_clock_step(1, -2500000, 2500000, 0, 0) == 1);
    /* One small side does not. */
    CHECK(control_clock_step(1, 2500000, -500000, 0, 0) == 0);
    /* Same-direction shift below 3 s total does not. */
    CHECK(control_clock_step(1, 1200000, 1200000, 0, 0) == 0);
    /* Large total shift even same direction triggers. */
    CHECK(control_clock_step(1, 2100000000LL, 1200000000LL, 0, 0) == 1);
    CHECK(control_clock_step(1, 500000, 500000, 0, 0) == 0);
}

int main(void)
{
    test_scale_rate();
    test_wire_bits_and_compensation();
    test_clock_step();
    printf("test_control: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
