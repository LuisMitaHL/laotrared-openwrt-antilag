#define _GNU_SOURCE
#include "tcp_census.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures;
#define CHECK(x) do { \
    if (!(x)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x); failures++; } \
} while (0)

int main(void)
{
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(ls >= 0);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    CHECK(listen(ls, 4) == 0);
    socklen_t alen = sizeof(addr);
    CHECK(getsockname(ls, (struct sockaddr *)&addr, &alen) == 0);

    int cs = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(cs >= 0);
    CHECK(connect(cs, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    int as = accept(ls, NULL, NULL);
    CHECK(as >= 0);

    char x = 'x';
    CHECK(send(cs, &x, 1, 0) == 1);
    CHECK(recv(as, &x, 1, 0) == 1);
    CHECK(send(as, &x, 1, 0) == 1);
    CHECK(recv(cs, &x, 1, 0) == 1);

    tcp_census_t c;
    CHECK(tcp_census_collect(&c) == 0);
    CHECK(c.available == 1);
    CHECK(c.sockets >= 2);
    CHECK(c.rtt_p90_us >= c.rtt_p50_us);

    tcp_census_t nullc;
    CHECK(tcp_census_collect(&nullc) == 0);
    CHECK(nullc.available == 1);

    close(cs);
    close(as);
    close(ls);

    if (failures) {
        fprintf(stderr, "test_tcp_census: %d failures\n", failures);
        return 1;
    }
    puts("test_tcp_census: ok");
    return 0;
}
