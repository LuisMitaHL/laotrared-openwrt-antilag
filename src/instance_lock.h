#ifndef ANTILAG_INSTANCE_LOCK_H
#define ANTILAG_INSTANCE_LOCK_H

/*
 * Per-section advisory lock backed by flock(2).
 *
 * Returns 0 when acquired, 1 when another process holds the lock, and -1 on
 * other errors (errno is preserved).  The lock file holds the owner PID; it is
 * deliberately left in place on release because unlinking an flock file is
 * racy.  /var/run is a tmpfs on OpenWrt, so stale files disappear on reboot.
 */
int instance_lock_acquire(const char *path, int *fd);
void instance_lock_release(int *fd);

#endif
