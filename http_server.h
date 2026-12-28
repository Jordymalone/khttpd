#ifndef KHTTPD_HTTP_SERVER_H
#define KHTTPD_HTTP_SERVER_H

#define MODULE_NAME "khttpd"

#include <linux/list.h>
#include <linux/mempool.h>
#include <linux/path.h>
#include <linux/slab.h>
#include <linux/workqueue.h>
#include <net/sock.h>

#define RECV_BUFFER_SIZE 4096
extern mempool_t *http_buf_pool;

struct http_server_param {
    struct socket *listen_socket;
};

struct httpd_service {
    bool is_stopped;
    /* doc_root object: where lookups start and stay */
    struct path root;
    struct list_head head;
};

extern int http_server_daemon(void *arg);

static inline void *http_buf_alloc(gfp_t gfp_mask, void *pool_data)
{
    return kzalloc(RECV_BUFFER_SIZE, gfp_mask);
}

static inline void http_buf_free(void *element, void *pool_data)
{
    kfree(element);
}

#endif
