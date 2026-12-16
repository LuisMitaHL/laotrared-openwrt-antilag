#define _POSIX_C_SOURCE 200809L
#include "rate_monitor.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int failures;
static int checks;
#define CHECK(cond) do { \
    checks++; \
    if (!(cond)) { \
        failures++; \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

static void put_counter(const char *iface, const char *kind, const char *val)
{
    char path[256];
    snprintf(path, sizeof(path),
             "/tmp/opencode/antilag-test-net/%s/statistics/%s",
             iface, kind);
    FILE *fp = fopen(path, "w");
    if (!fp) {
        perror(path);
        return;
    }
    fputs(val, fp);
    fclose(fp);
}

static void put_u64(const char *iface, const char *kind, uint64_t v)
{
    char buf[32];
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)v);
    put_counter(iface, kind, buf);
}

static void msleep(int ms)
{
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

int main(void)
{
    rate_monitor_t rm;

    /* IFB DL uses tx_bytes; WAN UL uses tx_bytes. */
    put_u64("ifb0", "tx_bytes", 100000);
    put_u64("ifb0", "rx_bytes", 999999999ULL);
    put_u64("wan", "tx_bytes", 200000);
    put_u64("wan", "rx_bytes", 999999999ULL);

    rate_monitor_init(&rm, "ifb0", "wan");
    CHECK(strstr(rm.rx_path, "/ifb0/statistics/tx_bytes") != NULL);
    CHECK(strstr(rm.tx_path, "/wan/statistics/tx_bytes") != NULL);

    msleep(100);
    put_u64("ifb0", "tx_bytes", 112500); /* +12500 bytes over ~100ms */
    uint32_t dl = 0, ul = 0;
    int64_t elapsed = rate_monitor_update(&rm, &dl, &ul);
    CHECK(elapsed >= 50000);
    CHECK(dl > 500 && dl < 2000);
    CHECK(ul == 0);

    /* Non-IFB DL uses rx_bytes. */
    put_u64("eth0", "rx_bytes", 5000);
    put_u64("eth0", "tx_bytes", 777);
    put_u64("wan", "tx_bytes", 200000);
    rate_monitor_init(&rm, "eth0", "wan");
    CHECK(strstr(rm.rx_path, "/eth0/statistics/rx_bytes") != NULL);
    msleep(100);
    put_u64("eth0", "rx_bytes", 6250); /* +1250 bytes -> ~100 Mbit/s */
    dl = ul = 0;
    rate_monitor_update(&rm, &dl, &ul);
    CHECK(dl > 50 && dl < 200);
    CHECK(ul == 0);

    /* Huge counter jump saturates rather than wrapping. */
    put_u64("eth0", "rx_bytes", UINT64_MAX);
    rate_monitor_update(&rm, &dl, &ul);
    CHECK(dl == UINT32_MAX);

    /* Counter reset (interface recreated) yields 0, never underflow. */
    put_u64("eth0", "rx_bytes", 0);
    rate_monitor_update(&rm, &dl, &ul);
    CHECK(dl == 0);

    /* Missing sysfs file: update reports 0, reopens when it returns. */
    rate_monitor_cleanup(&rm);
    put_u64("eth0", "rx_bytes", 1000);
    rate_monitor_init(&rm, "eth0", "wan");
    unlink("/tmp/opencode/antilag-test-net/eth0/statistics/rx_bytes");
    msleep(20);
    rate_monitor_update(&rm, &dl, &ul);
    CHECK(dl == 0);
    put_u64("eth0", "rx_bytes", 1000);
    msleep(20);
    rate_monitor_update(&rm, &dl, &ul);
    CHECK(dl == 0);
    put_u64("eth0", "rx_bytes", 2500);
    msleep(100);
    rate_monitor_update(&rm, &dl, &ul);
    CHECK(dl > 50 && dl < 200);

    rate_monitor_cleanup(&rm);
    printf("test_rate_monitor: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
