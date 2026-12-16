#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "libubus.h"
#include "ubus_status.h"

static struct ubus_auto_conn *g_conn;
static struct ubus_object *g_obj;
static int g_connect_calls, g_shutdown_calls, g_add_calls;
static int g_reply_calls, g_buf_init_calls, g_buf_free_calls;
static struct ubus_context fake_ctx;
static struct ubus_request_data fake_req;

void ubus_auto_connect(struct ubus_auto_conn *conn)
{
    g_conn = conn;
    g_connect_calls++;
}

void ubus_auto_shutdown(struct ubus_auto_conn *conn)
{
    assert(conn == g_conn);
    g_shutdown_calls++;
}

int ubus_add_object(struct ubus_context *ctx, struct ubus_object *obj)
{
    (void)ctx;
    g_obj = obj;
    g_add_calls++;
    return 0;
}

int ubus_send_reply(struct ubus_context *ctx, struct ubus_request_data *req,
                    struct blob_attr *msg)
{
    assert(ctx == &fake_ctx);
    assert(req == &fake_req);
    (void)msg;
    g_reply_calls++;
    return 0;
}

const char *ubus_strerror(int error)
{
    (void)error;
    return "stub error";
}

void blob_buf_init(struct blob_buf *b, int id)
{
    (void)b;
    (void)id;
    g_buf_init_calls++;
}

void blob_buf_free(struct blob_buf *b)
{
    (void)b;
    g_buf_free_calls++;
}

static int calls;
static int fill_ok(struct blob_buf *b, void *priv)
{
    (void)b;
    assert(priv == (void *)0x1234);
    calls++;
    return 0;
}

static int fill_fail(struct blob_buf *b, void *priv)
{
    (void)b;
    (void)priv;
    calls++;
    return -1;
}

int main(void)
{
    assert(antilag_ubus_init(NULL, fill_ok, (void *)0x1234) < 0);
    assert(antilag_ubus_init("wan", NULL, NULL) < 0);
    assert(antilag_ubus_init("wan", fill_ok, (void *)0x1234) == 0);
    assert(g_connect_calls == 1);
    assert(antilag_ubus_init("wan", fill_ok, (void *)0x1234) == 0);
    assert(g_connect_calls == 1);

    assert(g_conn && g_conn->cb);
    g_conn->cb(&fake_ctx);
    assert(g_add_calls == 1);
    assert(g_obj);
    assert(strcmp(g_obj->name, "antilag.wan") == 0);
    assert(g_obj->type && strcmp(g_obj->type->name, "antilag") == 0);
    assert(g_obj->n_methods == 1);
    assert(strcmp(g_obj->methods[0].name, "status") == 0);

    const struct ubus_method *m = &g_obj->methods[0];
    assert(m->handler(&fake_ctx, g_obj, &fake_req, "status", NULL) == 0);
    assert(calls == 1);
    assert(g_reply_calls == 1);
    assert(g_buf_init_calls == 1);

    antilag_ubus_shutdown();
    assert(g_shutdown_calls == 1);
    assert(g_buf_free_calls == 1);
    antilag_ubus_shutdown();
    assert(g_shutdown_calls == 1);

    assert(antilag_ubus_init("wan", fill_fail, NULL) == 0);
    assert(g_connect_calls == 2);
    g_conn->cb(&fake_ctx);
    assert(m->handler(&fake_ctx, g_obj, &fake_req, "status", NULL)
           == UBUS_STATUS_UNKNOWN_ERROR);
    assert(calls == 2);
    assert(g_reply_calls == 1);
    antilag_ubus_shutdown();
    assert(g_shutdown_calls == 2);

    assert(antilag_ubus_init("eth1", fill_ok, (void *)0x1234) == 0);
    assert(g_connect_calls == 3);
    g_conn->cb(&fake_ctx);
    assert(strcmp(g_obj->name, "antilag.eth1") == 0);
    assert(m->handler(&fake_ctx, g_obj, &fake_req, "status", NULL) == 0);
    assert(calls == 3);
    assert(g_reply_calls == 2);
    antilag_ubus_shutdown();

    printf("test_ubus_status: ok\n");
    return 0;
}
