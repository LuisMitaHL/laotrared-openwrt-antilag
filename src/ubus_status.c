#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <syslog.h>

#include <libubox/blobmsg.h>
#include <libubus.h>

#include "ubus_status.h"

static struct ubus_auto_conn conn;
static struct blob_buf b;
static antilag_ubus_status_fn g_fill;
static void *g_priv;
static char obj_name[64];
static int g_initialised;

static int status_cb(struct ubus_context *ctx, struct ubus_object *obj,
                     struct ubus_request_data *req, const char *method,
                     struct blob_attr *msg)
{
    (void)obj;
    (void)method;
    (void)msg;

    blob_buf_init(&b, 0);
    if (!g_fill || g_fill(&b, g_priv) < 0)
        return UBUS_STATUS_UNKNOWN_ERROR;
    ubus_send_reply(ctx, req, b.head);
    return 0;
}

static const struct ubus_method methods[] = {
    UBUS_METHOD_NOARG("status", status_cb),
};

static struct ubus_object_type obj_type =
    UBUS_OBJECT_TYPE("antilag", methods);

static struct ubus_object obj = {
    .name = obj_name,
    .type = &obj_type,
    .methods = methods,
    .n_methods = ARRAY_SIZE(methods),
};

static void connect_cb(struct ubus_context *ctx)
{
    int r = ubus_add_object(ctx, &obj);
    if (r)
        syslog(LOG_WARNING, "ubus: cannot register %s: %s",
               obj_name, ubus_strerror(r));
}

int antilag_ubus_init(const char *instance, antilag_ubus_status_fn fill,
                      void *priv)
{
    if (!instance || !instance[0] || !fill)
        return -1;
    if (g_initialised)
        return 0;

    g_fill = fill;
    g_priv = priv;
    snprintf(obj_name, sizeof(obj_name), "antilag.%s", instance);
    conn.cb = connect_cb;
    g_initialised = 1;
    ubus_auto_connect(&conn);
    return 0;
}

void antilag_ubus_shutdown(void)
{
    if (!g_initialised)
        return;
    ubus_auto_shutdown(&conn);
    blob_buf_free(&b);
    g_initialised = 0;
}
