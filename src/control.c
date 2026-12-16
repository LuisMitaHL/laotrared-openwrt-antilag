#include "control.h"

#include <limits.h>

uint32_t control_scale_rate(uint32_t rate, int64_t factor_fp)
{
    if (!rate || factor_fp <= 0)
        return 0;

    uint64_t r = (uint64_t)rate * (uint64_t)factor_fp / (uint64_t)CONTROL_FP;
    if (r > UINT32_MAX)
        return UINT32_MAX;
    if (r == rate && factor_fp > CONTROL_FP)
        r++;
    else if (r == rate && factor_fp < CONTROL_FP && r > 0)
        r--;
    return r > UINT32_MAX ? UINT32_MAX : (uint32_t)r;
}

uint32_t control_max_wire_bits(uint32_t mtu, int32_t overhead, int cake_atm)
{
    int64_t bytes = (int64_t)mtu +
        (overhead == INT32_MIN ? 14 : (int64_t)overhead);
    if (bytes < 1)
        bytes = 1;

    int64_t bits = 8 * bytes;
    if (cake_atm == 1)
        bits = 424 * ((bits + 376) / 384);
    return bits > UINT32_MAX ? UINT32_MAX : (uint32_t)bits;
}

int64_t control_serialization_us(uint32_t shaper_kbps,
                                 uint32_t max_wire_bits)
{
    if (!shaper_kbps)
        return 0;
    return 1000LL * (int64_t)max_wire_bits / (int64_t)shaper_kbps;
}

int64_t control_monitor_interval(int64_t configured_us,
                                 int64_t comp_dl_us,
                                 int64_t comp_ul_us)
{
    int64_t stretched = 10 * (comp_dl_us + comp_ul_us);
    return configured_us > stretched ? configured_us : stretched;
}

int control_clock_step(int ping_type,
                       int64_t dl_owd_us, int64_t ul_owd_us,
                       int64_t dl_baseline_us, int64_t ul_baseline_us)
{
    if (ping_type != 1)
        return 0;

    int64_t d0 = dl_owd_us - dl_baseline_us;
    int64_t d1 = ul_owd_us - ul_baseline_us;
    int64_t a0 = d0 < 0 ? -d0 : d0;
    int64_t a1 = d1 < 0 ? -d1 : d1;

    if (a0 > 1000000LL && a1 > 1000000LL && (d0 > 0) != (d1 > 0))
        return 1;
    return a0 + a1 > 3000000000LL;
}
