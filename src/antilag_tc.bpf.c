// SPDX-License-Identifier: GPL-2.0
/*
 * antilag_tc.bpf.c – minimal TC-only TCP visibility and uplink ACK marker.
 *
 * Attached to WAN clsact ingress/egress by tcp_tc.c.  It never drops or
 * redirects packets.  It collects:
 *   - aggregate TCP packet/byte counts,
 *   - pure uplink TCP ACK counts,
 *   - header-inferred RTT samples from TCP timestamp options.
 * On uplink egress only, when enabled by userspace, pure ACKs get a CAKE
 * priority value so CAKE can place them in its latency-sensitive tin.
 */
#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define MAX_FLOWS 4096
#define VLAN_MAX 2
#define PKT_BUF 128

struct flow_key {
    __u32 ip_a[4];
    __u32 ip_b[4];
    __u16 port_a;
    __u16 port_b;
    __u8  family;
    __u8  pad[3];
};

struct flow_val {
    __u64 packets;
    __u64 bytes;
    __u64 eg_ns;
    __u64 in_ns;
    __u32 eg_tsval;
    __u32 in_tsval;
    __u32 eg_acked_tsval;
    __u32 in_acked_tsval;
    __u32 last_rtt_us;
};

struct antilag_tc_stats {
    __u64 packets;
    __u64 bytes;
    __u64 tcp_packets;
    __u64 pure_ack_packets;
    __u64 pure_ack_bytes;
    __u64 rtt_samples;
    __u64 rtt_sum_us;
    __u64 rtt_min_us;
    __u64 rtt_max_us;
    __u32 rtt_last_us;
    __u32 pad;
};

struct tc_cfg {
    __u32 ack_priority;
    __u32 flags;          /* bit 0: uplink pure-ACK tin marking */
};

/* BTF-defined maps: libbpf v1.0+ rejects legacy SEC("maps") definitions. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_FLOWS);
    __type(key, struct flow_key);
    __type(value, struct flow_val);
} flow_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct antilag_tc_stats);
} stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tc_cfg);
} cfg_map SEC(".maps");

static __always_inline __u16 rd16(const unsigned char *p)
{
    return ((__u16)p[0] << 8) | p[1];
}

static __always_inline __u32 rd32(const unsigned char *p)
{
    return ((__u32)p[0] << 24) | ((__u32)p[1] << 16) |
           ((__u32)p[2] << 8) | p[3];
}

static __always_inline void inc_rtt(struct antilag_tc_stats *st, __u32 us)
{
    st->rtt_samples++;
    st->rtt_sum_us += us;
    if (st->rtt_min_us == 0 || us < st->rtt_min_us)
        st->rtt_min_us = us;
    if (us > st->rtt_max_us)
        st->rtt_max_us = us;
    st->rtt_last_us = us;
}

static __always_inline int process_tcp(struct __sk_buff *skb, int is_egress,
                                       const unsigned char *buf, __u32 len,
                                       __u32 l3off, int family, __u16 proto,
                                       __u16 l3_total_len, __u32 src0, __u32 src1,
                                       __u32 src2, __u32 src3, __u32 dst0,
                                       __u32 dst1, __u32 dst2, __u32 dst3,
                                       __u16 ip_payload_len)
{
    (void)proto;
    (void)l3_total_len;
    (void)l3off;

    __u32 tcpoff;
    __u32 iphdr_len;

    if (family == 4) {
        iphdr_len = (buf[l3off] & 0x0f) * 4;
        if (iphdr_len < 20 || l3off + iphdr_len + 20 > len)
            return TC_ACT_OK;
        tcpoff = l3off + iphdr_len;
        ip_payload_len = rd16(buf + l3off + 2) - iphdr_len;
    } else {
        if (l3off + 40 + 20 > len)
            return TC_ACT_OK;
        tcpoff = l3off + 40;
        ip_payload_len = rd16(buf + l3off + 4);
    }

    if (tcpoff + 20 > len)
        return TC_ACT_OK;

    __u32 tcp_hlen = (buf[tcpoff + 12] >> 4) * 4;
    if (tcp_hlen < 20 || tcpoff + tcp_hlen > len)
        return TC_ACT_OK;
    if (ip_payload_len < tcp_hlen)
        return TC_ACT_OK;

    __u32 payload_len = ip_payload_len - tcp_hlen;
    __u16 sport = rd16(buf + tcpoff);
    __u16 dport = rd16(buf + tcpoff + 2);
    __u32 seq = rd32(buf + tcpoff + 4);
    __u32 ack = rd32(buf + tcpoff + 8);
    __u8 flags = buf[tcpoff + 13];
    (void)seq;
    (void)ack;

    __u32 tsval = 0, tsecr = 0;
    int has_ts = 0;
    __u32 optoff = tcpoff + 20;
    __u32 optend = tcpoff + tcp_hlen;
    #pragma clang loop unroll(disable)
    for (int i = 0; i < 10 && optoff < optend; i++) {
        __u8 kind = buf[optoff];
        if (kind == 0)
            break;
        if (kind == 1) {
            optoff++;
            continue;
        }
        if (optoff + 1 >= optend)
            break;
        __u8 olen = buf[optoff + 1];
        if (olen < 2 || optoff + olen > optend)
            break;
        if (kind == 8 && olen == 10) {
            tsval = rd32(buf + optoff + 2);
            tsecr = rd32(buf + optoff + 6);
            has_ts = 1;
        }
        optoff += olen;
    }

    struct flow_key key = {0};
    int swap = 0;
    if (src0 != dst0) swap = src0 > dst0;
    else if (src1 != dst1) swap = src1 > dst1;
    else if (src2 != dst2) swap = src2 > dst2;
    else if (src3 != dst3) swap = src3 > dst3;
    else swap = sport > dport;
    if (swap) {
        key.ip_a[0] = dst0; key.ip_b[0] = src0;
        key.ip_a[1] = dst1; key.ip_b[1] = src1;
        key.ip_a[2] = dst2; key.ip_b[2] = src2;
        key.ip_a[3] = dst3; key.ip_b[3] = src3;
        key.port_a = dport;
        key.port_b = sport;
    } else {
        key.ip_a[0] = src0; key.ip_b[0] = dst0;
        key.ip_a[1] = src1; key.ip_b[1] = dst1;
        key.ip_a[2] = src2; key.ip_b[2] = dst2;
        key.ip_a[3] = src3; key.ip_b[3] = dst3;
        key.port_a = sport;
        key.port_b = dport;
    }
    key.family = (__u8)family;

    __u32 zero = 0;
    struct antilag_tc_stats *st = bpf_map_lookup_elem(&stats_map, &zero);
    struct tc_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
    __u64 now = bpf_ktime_get_ns();

    int pure_ack = ((flags & 0x10) && !(flags & 0x07) && payload_len == 0);
    if (st) {
        st->packets++;
        st->bytes += skb->len;
        st->tcp_packets++;
        if (is_egress && pure_ack) {
            st->pure_ack_packets++;
            st->pure_ack_bytes += skb->len;
        }
    }

    if (is_egress && pure_ack && cfg && (cfg->flags & 1) && cfg->ack_priority)
        skb->priority = cfg->ack_priority;

    struct flow_val *fv = bpf_map_lookup_elem(&flow_map, &key);
    if (!fv) {
        struct flow_val init = {0};
        init.packets = 1;
        init.bytes = skb->len;
        bpf_map_update_elem(&flow_map, &key, &init, BPF_ANY);
        fv = bpf_map_lookup_elem(&flow_map, &key);
    }
    if (!fv)
        return TC_ACT_OK;

    fv->packets++;
    fv->bytes += skb->len;

    if (has_ts && payload_len > 0) {
        if (is_egress) {
            fv->eg_tsval = tsval;
            fv->eg_ns = now;
        } else {
            fv->in_tsval = tsval;
            fv->in_ns = now;
        }
    }

    if (has_ts && (flags & 0x10)) {
        __u64 base_ns = 0;
        __u32 ack_token = 0;
        int have = 0;
        if (is_egress) {
            if (fv->in_tsval && tsecr == fv->in_tsval &&
                fv->in_ns && tsecr != fv->in_acked_tsval) {
                base_ns = fv->in_ns;
                ack_token = tsecr;
                have = 1;
            }
        } else {
            if (fv->eg_tsval && tsecr == fv->eg_tsval &&
                fv->eg_ns && tsecr != fv->eg_acked_tsval) {
                base_ns = fv->eg_ns;
                ack_token = tsecr;
                have = 1;
            }
        }
        if (have && now > base_ns) {
            __u64 d = now - base_ns;
            if (d >= 50000ULL && d <= 5000000000ULL) {
                __u32 us = (__u32)(d / 1000ULL);
                if (is_egress)
                    fv->in_acked_tsval = ack_token;
                else
                    fv->eg_acked_tsval = ack_token;
                fv->last_rtt_us = us;
                if (st)
                    inc_rtt(st, us);
            }
        }
    }

    return TC_ACT_OK;
}

static __always_inline int handle_pkt(struct __sk_buff *skb, int is_egress)
{
    unsigned char buf[PKT_BUF];
    __u32 len = skb->len;
    if (len < 20)
        return TC_ACT_OK;
    if (len > PKT_BUF)
        len = PKT_BUF;
    if (bpf_skb_load_bytes(skb, 0, buf, len) < 0)
        return TC_ACT_OK;

    __u32 off = 14;
    __u16 eth = 0;
    int have_l2 = 0;

    if (len >= 14) {
        __u16 etype = rd16(buf + 12);
        if (etype == 0x0800 || etype == 0x86dd || etype == 0x8100 ||
            etype == 0x88a8 || etype == 0x8864) {
            eth = etype;
            have_l2 = 1;
        }
    }

    if (have_l2) {
        #pragma clang loop unroll(disable)
        for (int i = 0; i < VLAN_MAX; i++) {
            if (eth != 0x8100 && eth != 0x88a8)
                break;
            if (off + 4 > len)
                return TC_ACT_OK;
            eth = rd16(buf + off + 2);
            off += 4;
        }

        /* PPPoE session: Ethernet + PPPoE 6 bytes + PPP protocol 2 bytes. */
        if (eth == 0x8864) {
            if (off + 8 > len)
                return TC_ACT_OK;
            __u16 ppp = rd16(buf + off + 6);
            off += 8;
            if (ppp == 0x0021)
                eth = 0x0800;
            else if (ppp == 0x0057)
                eth = 0x86dd;
            else
                return TC_ACT_OK;
        }
    } else {
        /*
         * PPP/netdev interfaces (e.g. pppoe-wan) and other L3-only devices
         * carry the IP packet directly, with no Ethernet header.  Some
         * paths may still include a 2-byte PPP protocol field.
         */
        if (len >= 2) {
            __u16 ppp = rd16(buf);
            if (ppp == 0x0021) {
                eth = 0x0800;
                off = 2;
                have_l2 = 1;
            } else if (ppp == 0x0057) {
                eth = 0x86dd;
                off = 2;
                have_l2 = 1;
            }
        }
        if (!have_l2) {
            __u8 v = buf[0] >> 4;
            if (v == 4) {
                eth = 0x0800;
                off = 0;
                have_l2 = 1;
            } else if (v == 6) {
                eth = 0x86dd;
                off = 0;
                have_l2 = 1;
            } else {
                return TC_ACT_OK;
            }
        }
    }

    __u32 l3off = off;
    int family;
    __u16 proto;
    __u16 l3_total_len = 0;
    __u32 src0 = 0, src1 = 0, src2 = 0, src3 = 0;
    __u32 dst0 = 0, dst1 = 0, dst2 = 0, dst3 = 0;
    __u16 ip_payload_len = 0;

    if (eth == 0x0800) {
        if (l3off + 20 > len)
            return TC_ACT_OK;
        __u32 ihl = (buf[l3off] & 0x0f) * 4;
        if (ihl < 20 || l3off + ihl > len)
            return TC_ACT_OK;
        proto = buf[l3off + 9];
        if (proto != 6)
            return TC_ACT_OK;
        family = 4;
        l3_total_len = rd16(buf + l3off + 2);
        src0 = rd32(buf + l3off + 12);
        dst0 = rd32(buf + l3off + 16);
        if (l3off + ihl + 20 > len)
            return TC_ACT_OK;
        __u16 tcp_hlen = (buf[l3off + ihl + 12] >> 4) * 4;
        if (tcp_hlen < 20 || l3off + ihl + tcp_hlen > len)
            return TC_ACT_OK;
        if (l3_total_len < ihl + tcp_hlen)
            return TC_ACT_OK;
        ip_payload_len = l3_total_len - ihl;
    } else if (eth == 0x86dd) {
        if (l3off + 40 > len)
            return TC_ACT_OK;
        proto = buf[l3off + 6];
        if (proto != 6)
            return TC_ACT_OK;
        family = 6;
        l3_total_len = rd16(buf + l3off + 4);
        src0 = rd32(buf + l3off + 8);
        src1 = rd32(buf + l3off + 12);
        src2 = rd32(buf + l3off + 16);
        src3 = rd32(buf + l3off + 20);
        dst0 = rd32(buf + l3off + 24);
        dst1 = rd32(buf + l3off + 28);
        dst2 = rd32(buf + l3off + 32);
        dst3 = rd32(buf + l3off + 36);
        if (l3off + 40 + 20 > len)
            return TC_ACT_OK;
        __u16 tcp_hlen = (buf[l3off + 40 + 12] >> 4) * 4;
        if (tcp_hlen < 20 || l3off + 40 + tcp_hlen > len)
            return TC_ACT_OK;
        if (l3_total_len < tcp_hlen)
            return TC_ACT_OK;
        ip_payload_len = l3_total_len;
    } else {
        return TC_ACT_OK;
    }

    return process_tcp(skb, is_egress, buf, len, l3off, family, proto,
                       l3_total_len, src0, src1, src2, src3,
                       dst0, dst1, dst2, dst3, ip_payload_len);
}

SEC("classifier")
int antilag_ingress(struct __sk_buff *skb)
{
    return handle_pkt(skb, 0);
}

SEC("classifier")
int antilag_egress(struct __sk_buff *skb)
{
    return handle_pkt(skb, 1);
}

char LICENSE[] SEC("license") = "GPL";
