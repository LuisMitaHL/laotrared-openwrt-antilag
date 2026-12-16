#ifndef UBUS_STATUS_H
#define UBUS_STATUS_H

#include <stdint.h>

struct blob_buf;

typedef int (*antilag_ubus_status_fn)(struct blob_buf *b, void *priv);

int antilag_ubus_init(const char *instance, antilag_ubus_status_fn fill,
                      void *priv);
void antilag_ubus_shutdown(void);

#endif /* UBUS_STATUS_H */
