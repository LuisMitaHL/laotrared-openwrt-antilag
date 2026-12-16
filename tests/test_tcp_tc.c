#include "tcp_tc.h"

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

static void test_ack_priority(void)
{
    /* CAKE tin_order[] indirection: highest-priority tin per mode. */
    CHECK(tcp_tc_ack_minor(0) == 3);
    CHECK(tcp_tc_ack_minor(1) == 4);
    CHECK(tcp_tc_ack_minor(2) == 8);
    CHECK(tcp_tc_ack_minor(3) == 1);
    CHECK(tcp_tc_ack_minor(4) == 8);
    CHECK(tcp_tc_ack_minor(99) == 1);
    CHECK(tcp_tc_ack_priority(1) == 0x00010004U);
    CHECK(tcp_tc_ack_priority(2) == 0x00010008U);
}

static void test_blame_direction(void)
{
    tcp_tc_stats_t st;
    int blamed = 99;

    memset(&st, 0, sizeof(st));
    st.ok = 1;
    st.tcp_packets = 20;
    st.rtt_samples = 5;

    /* Low coverage fails closed to echo. */
    CHECK(tcp_tc_blame_direction(&st, 5000, 1, 5000, 1, &blamed) == -1);
    CHECK(blamed == -1);

    st.tcp_packets = 7;
    CHECK(tcp_tc_blame_direction(&st, 5000, 1, 100, 1, &blamed) == -1);
    st.tcp_packets = 20;
    st.rtt_samples = 1;
    CHECK(tcp_tc_blame_direction(&st, 5000, 1, 100, 1, &blamed) == -1);
    st.rtt_samples = 5;

    /* Only one side high: blame it. */
    CHECK(tcp_tc_blame_direction(&st, 5000, 1, 100, 1, &blamed) == 0);
    CHECK(blamed == 0);
    CHECK(tcp_tc_blame_direction(&st, 100, 1, 5000, 1, &blamed) == 0);
    CHECK(blamed == 1);

    /* Close high values are ambiguous: echo fallback. */
    CHECK(tcp_tc_blame_direction(&st, 3000, 1, 2500, 1, &blamed) == -1);
    CHECK(blamed == -1);

    /* Below threshold or missing CAKE direction: fallback. */
    CHECK(tcp_tc_blame_direction(&st, 500, 1, 100, 1, &blamed) == -1);
    CHECK(tcp_tc_blame_direction(&st, 5000, 0, 100, 1, &blamed) == -1);

    /* Not attached / NULL safety. */
    st.ok = 0;
    CHECK(tcp_tc_blame_direction(&st, 5000, 1, 100, 1, &blamed) == -1);
    CHECK(tcp_tc_blame_direction(NULL, 5000, 1, 100, 1, &blamed) == -1);

    CHECK(strcmp(tcp_tc_blamed_name(0), "dl") == 0);
    CHECK(strcmp(tcp_tc_blamed_name(1), "ul") == 0);
    CHECK(strcmp(tcp_tc_blamed_name(-1), "none") == 0);
}

int main(void)
{
    test_ack_priority();
    test_blame_direction();
    if (failures) {
        fprintf(stderr, "%d/%d checks failed\n", failures, checks);
        return 1;
    }
    printf("test_tcp_tc: %d checks passed\n", checks);
    return 0;
}
