#define _GNU_SOURCE
#include "instance_lock.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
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

int main(void)
{
    char dir[] = "/tmp/opencode/antilag-lock-XXXXXX";
    char path[256];
    char buf[64];
    int fd = -1;
    FILE *f;

    CHECK(mkdtemp(dir) != NULL);
    snprintf(path, sizeof(path), "%s/antilag-wan.lock", dir);

    /* First owner acquires and records its PID. */
    CHECK(instance_lock_acquire(path, &fd) == 0);
    CHECK(fd >= 0);
    f = fopen(path, "r");
    CHECK(f != NULL);
    if (f) {
        CHECK(fgets(buf, sizeof(buf), f) != NULL);
        fclose(f);
        CHECK(atoi(buf) == (int)getpid());
    }

    /* A second process cannot acquire the same section lock. */
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        int fd2 = -1;
        int rc = instance_lock_acquire(path, &fd2);
        _exit((rc == 1) ? 0 : 1);
    } else if (pid > 0) {
        int status = 0;
        waitpid(pid, &status, 0);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }

    /* Releasing allows a new owner. */
    instance_lock_release(&fd);
    CHECK(fd == -1);
    CHECK(instance_lock_acquire(path, &fd) == 0);
    instance_lock_release(&fd);

    unlink(path);
    rmdir(dir);
    printf("test_instance_lock: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
