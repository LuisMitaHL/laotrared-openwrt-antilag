#ifndef STUB_LIBUBUS_H
#define STUB_LIBUBUS_H

#include "libubox/blobmsg.h"

struct ubus_context { int dummy; };
struct ubus_request_data { int dummy; };
struct ubus_object;

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(_a) (sizeof(_a) / sizeof((_a)[0]))
#endif

struct ubus_method {
    const char *name;
    int (*handler)(struct ubus_context *ctx, struct ubus_object *obj,
                   struct ubus_request_data *req, const char *method,
                   struct blob_attr *msg);
};

struct ubus_object_type {
    const char *name;
    const struct ubus_method *methods;
    int n_methods;
};

struct ubus_object {
    const char *name;
    struct ubus_object_type *type;
    const struct ubus_method *methods;
    int n_methods;
};

struct ubus_auto_conn {
    struct ubus_context *ctx;
    void (*cb)(struct ubus_context *ctx);
};

#define UBUS_METHOD_NOARG(_name, _handler) \
    { .name = _name, .handler = _handler }

#define UBUS_OBJECT_TYPE(_name, _methods) \
    { .name = _name, .methods = _methods, \
      .n_methods = (int)(sizeof(_methods) / sizeof((_methods)[0])) }

#define UBUS_STATUS_UNKNOWN_ERROR 1

void ubus_auto_connect(struct ubus_auto_conn *conn);
void ubus_auto_shutdown(struct ubus_auto_conn *conn);
int ubus_add_object(struct ubus_context *ctx, struct ubus_object *obj);
int ubus_send_reply(struct ubus_context *ctx, struct ubus_request_data *req,
                    struct blob_attr *msg);
const char *ubus_strerror(int error);

#endif
