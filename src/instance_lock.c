#define _GNU_SOURCE
#include "instance_lock.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/file.h>
#include <unistd.h>

int instance_lock_acquire(const char *path, int *fd)
{
    char pidbuf[32];
    int n;

    *fd = -1;
    int fd_ = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (fd_ < 0)
        return -1;

    if (flock(fd_, LOCK_EX | LOCK_NB) < 0) {
        int saved = errno;
        close(fd_);
        errno = saved;
        return saved == EWOULDBLOCK ? 1 : -1;
    }

    if (ftruncate(fd_, 0) == 0) {
        n = snprintf(pidbuf, sizeof(pidbuf), "%ld\n", (long)getpid());
        if (n > 0) {
            ssize_t ignored = write(fd_, pidbuf, (size_t)n);
            (void)ignored;
        }
        lseek(fd_, 0, SEEK_SET);
    }

    *fd = fd_;
    return 0;
}

void instance_lock_release(int *fd)
{
    if (!fd || *fd < 0)
        return;
    close(*fd);
    *fd = -1;
}
