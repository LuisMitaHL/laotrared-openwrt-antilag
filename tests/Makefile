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

test: test_config test_rate_monitor
	mkdir -p $(TESTNET)/ifb0/statistics \
	         $(TESTNET)/wan/statistics \
	         $(TESTNET)/eth0/statistics
	./test_config
	./test_rate_monitor

clean:
	rm -f test_config test_rate_monitor
