#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include <linux/gen_stats.h>
#include <linux/pkt_sched.h>

#include "../src/tc_netlink.c"

static char msg[1024];
static struct nlmsghdr *nlh;
static struct tcmsg *tcm;
static int pos;

static void msg_init(unsigned int ifindex)
{
    memset(msg, 0, sizeof(msg));
    nlh = (struct nlmsghdr *)msg;
    nlh->nlmsg_type = RTM_NEWQDISC;
    nlh->nlmsg_flags = NLM_F_MULTI;
    tcm = (struct tcmsg *)(msg + NLMSG_HDRLEN);
    tcm->tcm_family = AF_UNSPEC;
    tcm->tcm_ifindex = (int)ifindex;
    pos = NLMSG_HDRLEN + (int)NLMSG_ALIGN(sizeof(*tcm));
}

static void msg_finish(void)
{
    nlh->nlmsg_len = (uint32_t)pos;
}

static void test_basic_counters(void)
{
    msg_init(7);
    nl_put_str(msg, &pos, TCA_KIND, "cake");
    int stats2 = nl_nest_start(msg, &pos, TCA_STATS2);
    struct gnet_stats_basic basic = { .bytes = 123456789ULL, .packets = 42 };
    nl_put_attr(msg, &pos, TCA_STATS_BASIC, &basic, sizeof(basic));
    int app = nl_nest_start(msg, &pos, TCA_STATS_APP);
    nl_put_u64(msg, &pos, TCA_CAKE_STATS_CAPACITY_ESTIMATE64, 500000000ULL);
    nl_nest_end(msg, &pos, app);
    nl_nest_end(msg, &pos, stats2);
    msg_finish();

    cake_qdisc_stats_t st;
    memset(&st, 0, sizeof(st));
    assert(tc__parse_qdisc_msg(nlh, 7, &st) == 1);
    assert(strcmp(st.kind, "cake") == 0);
    assert(st.sent_bytes == 123456789ULL);
    assert(st.sent_packets == 42);
    assert(st.capacity_bps == 500000000ULL);

    memset(&st, 0, sizeof(st));
    assert(tc__parse_qdisc_msg(nlh, 8, &st) == 0);
}

static void test_tin_fallback(void)
{
    msg_init(9);
    nl_put_str(msg, &pos, TCA_KIND, "cake");
    int stats2 = nl_nest_start(msg, &pos, TCA_STATS2);
    int app = nl_nest_start(msg, &pos, TCA_STATS_APP);
    int tins = nl_nest_start(msg, &pos, TCA_CAKE_STATS_TIN_STATS);
    int tin1 = nl_nest_start(msg, &pos, 1);
    nl_put_u64(msg, &pos, TCA_CAKE_TIN_STATS_SENT_BYTES64, 9000ULL);
    nl_put_u32(msg, &pos, TCA_CAKE_TIN_STATS_SENT_PACKETS, 10);
    nl_nest_end(msg, &pos, tin1);
    int tin2 = nl_nest_start(msg, &pos, 2);
    nl_put_u64(msg, &pos, TCA_CAKE_TIN_STATS_SENT_BYTES64, 1100ULL);
    nl_put_u32(msg, &pos, TCA_CAKE_TIN_STATS_SENT_PACKETS, 3);
    nl_nest_end(msg, &pos, tin2);
    nl_nest_end(msg, &pos, tins);
    nl_nest_end(msg, &pos, app);
    nl_nest_end(msg, &pos, stats2);
    msg_finish();

    cake_qdisc_stats_t st;
    memset(&st, 0, sizeof(st));
    assert(tc__parse_qdisc_msg(nlh, 9, &st) == 1);
    assert(st.tin_cnt == 2);
    assert(st.sent_bytes == 10100ULL);
    assert(st.sent_packets == 13);
}

int main(void)
{
    test_basic_counters();
    test_tin_fallback();
    printf("test_tc_stats: ok\n");
    return 0;
}
