#ifndef CONTROL_H
#define CONTROL_H

#include <stdint.h>

#define CONTROL_FP 1000000LL

/* Multiply a shaper rate by a fixed-point factor, rounding away from the
 * input by at least 1 kbit/s when clipped by integer division. */
uint32_t control_scale_rate(uint32_t rate, int64_t factor_fp);

/* CAKE wire packet size: MTU + overhead, including ATM cell padding. */
uint32_t control_max_wire_bits(uint32_t mtu, int32_t overhead, int cake_atm);

/* Serialisation delay of one max-size wire packet at a shaper rate. */
int64_t control_serialization_us(uint32_t shaper_kbps,
                                 uint32_t max_wire_bits);

/* Rate-monitor interval, stretched to at least 10x the compensation RTT. */
int64_t control_monitor_interval(int64_t configured_us,
                                 int64_t comp_dl_us,
                                 int64_t comp_ul_us);

/* Detect an ICMP timestamp clock step on either side of the path. */
int control_clock_step(int ping_type,
                       int64_t dl_owd_us, int64_t ul_owd_us,
                       int64_t dl_baseline_us, int64_t ul_baseline_us);

#endif /* CONTROL_H */
