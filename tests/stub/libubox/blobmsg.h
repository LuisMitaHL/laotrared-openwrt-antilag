#ifndef STUB_LIBUBOX_BLOBMSG_H
#define STUB_LIBUBOX_BLOBMSG_H

struct blob_attr { int dummy; };

struct blob_buf {
    void *head;
    int buflen;
    void *buf;
};

void blob_buf_init(struct blob_buf *b, int id);
void blob_buf_free(struct blob_buf *b);

#endif
