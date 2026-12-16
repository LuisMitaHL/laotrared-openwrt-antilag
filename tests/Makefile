CC ?= gcc
CFLAGS ?= -O2 -g -Wall -Wextra -std=c11
SANFLAGS ?= -fsanitize=address,undefined -fno-omit-frame-pointer
TESTNET := /tmp/opencode/antilag-test-net

.PHONY: all test clean

all: test

test_config: test_config.c uci_stub.c ../src/config.c stub/uci.h ../src/config.h
	$(CC) $(CFLAGS) -Istub -I../src -o $@ \
		test_config.c uci_stub.c ../src/config.c

test_rate_monitor: test_rate_monitor.c ../src/rate_monitor.c \
	../src/rate_monitor.h
	$(CC) $(CFLAGS) -I../src -DRATE_MONITOR_SYSFS=\"$(TESTNET)\" \
		-o $@ test_rate_monitor.c ../src/rate_monitor.c

test_control: test_control.c ../src/control.c ../src/control.h
	$(CC) $(CFLAGS) -I../src -o $@ test_control.c ../src/control.c

test_ubus_status: test_ubus_status.c ../src/ubus_status.c ../src/ubus_status.h \
	stub/libubus.h stub/libubox/blobmsg.h
	$(CC) $(CFLAGS) -Istub -I../src -o $@ \
		test_ubus_status.c ../src/ubus_status.c

test_tc_stats: test_tc_stats.c ../src/tc_netlink.c ../src/tc_netlink.h
	$(CC) $(CFLAGS) -I../src -o $@ test_tc_stats.c

test_instance_lock: test_instance_lock.c ../src/instance_lock.c ../src/instance_lock.h
	$(CC) $(CFLAGS) -I../src -o $@ test_instance_lock.c ../src/instance_lock.c

test_records: test_records.c ../src/records.c ../src/records.h
	$(CC) $(CFLAGS) -I../src -o $@ test_records.c ../src/records.c

test_history: test_history.c ../src/history.c ../src/history.h
	$(CC) $(CFLAGS) -I../src -o $@ test_history.c ../src/history.c

test_tcp_census: test_tcp_census.c ../src/tcp_census.c ../src/tcp_census.h
	$(CC) $(CFLAGS) -I../src -o $@ test_tcp_census.c ../src/tcp_census.c

test_tcp_tc: test_tcp_tc.c ../src/tcp_tc_policy.c ../src/tcp_tc.h
	$(CC) $(CFLAGS) -I../src -o $@ test_tcp_tc.c ../src/tcp_tc_policy.c

test: test_config test_rate_monitor test_control test_ubus_status test_tc_stats test_instance_lock test_records test_history test_tcp_census test_tcp_tc
	mkdir -p $(TESTNET)/ifb0/statistics \
	         $(TESTNET)/wan/statistics \
	         $(TESTNET)/eth0/statistics
	./test_config
	./test_rate_monitor
	./test_control
	./test_ubus_status
	./test_tc_stats
	./test_instance_lock
	./test_records
	./test_history
	./test_tcp_census test_tcp_tc
	./test_tcp_tc
	if command -v node >/dev/null 2>&1; then \
		node test_status_charts.js; \
	else \
		echo "test_status_charts: skipped (node not installed)"; \
	fi

clean:
	rm -f test_config test_rate_monitor test_control test_ubus_status test_tc_stats test_instance_lock test_records test_history test_tcp_census test_tcp_tc
