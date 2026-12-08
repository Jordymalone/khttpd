#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/cred.h>  // for current_cred
#include <linux/fs.h>
#include <linux/kthread.h>
#include <linux/mutex.h>
#include <linux/namei.h>  // for kern_path
#include <linux/path.h>   // for struct path
#include <linux/sched/signal.h>
#include <linux/stat.h>  // for S_ISDIR, S_ISREG
#include <linux/tcp.h>

#include "http_parser.h"
#include "http_server.h"
#include "mime_type.h"

#define RECV_BUFFER_SIZE 4096
#define SEND_BUFFER_SIZE 256
#define FILE_READ_BUFFER_SIZE \
    4096  // Define a buffer size for reading file chunks

/* Define fixed HTML content as constants for readability and efficiency */
static const char HTML_DOC_HEADER[] =
    "<html><head><style>\r\n"
    "body{font-family: monospace; font-size: 15px;}\r\n"
    "td {padding: 1.5px 6px;}\r\n"
    "</style></head><body><table>\r\n";

static const char HTML_DOC_FOOTER[] = "</table></body></html>\r\n";

extern struct workqueue_struct *khttpd_wq;
struct httpd_service daemon_list = {.is_stopped = false};
/* Protects daemon_list.head: the daemon adds, workers remove. */
static DEFINE_MUTEX(daemon_list_lock);

struct http_request {
    struct socket *socket;
    enum http_method method;
    char request_url[128];
    size_t request_url_len; /* excludes the terminating NUL */
    int complete;
    bool keep_alive; /* keep the connection after this response */
    bool chunked;    /* client speaks HTTP/1.1, so chunked bodies are allowed */
    struct list_head node;           // for list management
    struct work_struct khttpd_work;  // workitem for workqueue
    struct dir_context dir_context;
};

static int http_server_recv(struct socket *sock, char *buf, size_t size)
{
    struct kvec iov = {.iov_base = (void *) buf, .iov_len = size};
    struct msghdr msg = {
        .msg_name = 0,
        .msg_namelen = 0,
        .msg_control = NULL,
        .msg_controllen = 0,
        .msg_flags = 0,
    };
    return kernel_recvmsg(sock, &msg, &iov, 1, size, msg.msg_flags);
}

static int http_server_send(struct socket *sock, const char *buf, size_t size)
{
    struct msghdr msg = {
        .msg_name = NULL,
        .msg_namelen = 0,
        .msg_control = NULL,
        .msg_controllen = 0,
        .msg_flags = 0,
    };
    int done = 0;
    while (done < size) {
        struct kvec iov = {
            .iov_base = (void *) ((char *) buf + done),
            .iov_len = size - done,
        };
        int length = kernel_sendmsg(sock, &msg, &iov, 1, iov.iov_len);
        if (length < 0) {
            /* -EPIPE or -ECONNRESET: the client went away, which is normal. */
            if (length != -EPIPE && length != -ECONNRESET)
                pr_err("write error: %d\n", length);
            return length;
        }
        if (length == 0) /* not expected from TCP; never loop forever */
            return -EIO;
        done += length;
    }
    return done;
}

/**
 * http_server_send_chunk - formats and sends a data chunk for chunked encoding.
 * @sock: The socket to send the chunk to.
 * @data: The data buffer to send. Can be NULL if len is 0.
 * @len: The size of the data buffer. If 0, sends the terminating chunk.
 *
 * This function handles the chunk formatting (size in hex, CRLFs)
 * automatically. Returns 0 on success, or a negative error code.
 */
static int http_server_send_chunk(struct socket *sock,
                                  const char *data,
                                  size_t len)
{
    int ret;

    if (len > 0) {
        char size_hex[16];
        int hex_len;
        // For a data chunk:
        // 1. Format the chunk size in hexadecimal, followed by \r\n.
        hex_len = snprintf(size_hex, sizeof(size_hex), "%zx\r\n", len);

        // 2. Send the hexadecimal size.
        ret = http_server_send(sock, size_hex, hex_len);
        if (ret < 0)
            return ret;

        // 3. Send the actual data.
        ret = http_server_send(sock, data, len);
        if (ret < 0)
            return ret;

        // 4. Send the terminating \r\n for the chunk.
        ret = http_server_send(sock, "\r\n", 2);
        if (ret < 0)
            return ret;
    } else {
        // For the final, zero-length chunk: send "0\r\n\r\n".
        ret = http_server_send(sock, "0\r\n\r\n", 5);
        if (ret < 0)
            return ret;
    }
    return 0;
}

/*
 * The Connection header always matches what the worker will do: it closes
 * the connection after this response unless request->keep_alive is set.
 * A negative content_len means the length is unknown: the body is chunked
 * for HTTP/1.1 clients, and ends when the connection closes for HTTP/1.0
 * clients, which must not be sent chunked bodies (RFC 9112, section 6.1).
 */
static void send_http_header(struct http_request *request,
                             int status,
                             const char *status_msg,
                             const char *content_type,
                             loff_t content_len)
{
    char header[SEND_BUFFER_SIZE];
    int len;

    len = snprintf(header, sizeof(header),
                   "HTTP/1.1 %d %s\r\n"
                   "Content-Type: %s\r\n"
                   "Connection: %s\r\n",
                   status, status_msg, content_type,
                   request->keep_alive ? "Keep-Alive" : "Close");
    if (content_len >= 0)
        len += snprintf(header + len, sizeof(header) - len,
                        "Content-Length: %lld\r\n", content_len);
    else if (request->chunked)
        len += snprintf(header + len, sizeof(header) - len,
                        "Transfer-Encoding: chunked\r\n");
    snprintf(header + len, sizeof(header) - len, "\r\n");
    http_server_send(request->socket, header, strlen(header));
}

/* Send part of a body whose length was unknown when the header was sent. */
static int send_body(struct http_request *request, const char *data, size_t len)
{
    int ret;

    if (request->chunked)
        return http_server_send_chunk(request->socket, data, len);
    if (len == 0) /* the closing connection ends the body */
        return 0;
    ret = http_server_send(request->socket, data, len);
    return ret < 0 ? ret : 0;
}

static void send_error(struct http_request *request,
                       int status,
                       const char *status_msg,
                       const char *body)
{
    size_t len = strlen(body);

    send_http_header(request, status, status_msg, "text/plain", (loff_t) len);
    http_server_send(request->socket, body, len);
}

// callback for 'iterate_dir', trace entry.
static bool tracedir(struct dir_context *dir_context,
                     const char *name,
                     int namelen,
                     loff_t offset,
                     u64 ino,
                     unsigned int d_type)
{
    struct http_request *request =
        container_of(dir_context, struct http_request, dir_context);
    char buf[SEND_BUFFER_SIZE] = {0};

    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return true;
    }
    /* * Based on the entry type, format the link appropriately.
     * The href attribute should be relative to the current directory.
     */
    if (d_type == DT_DIR) {
        snprintf(buf, SEND_BUFFER_SIZE,
                 "<tr><td><a href=\"%s/\">%s/</a></td></tr>\r\n", name, name);
    } else {
        snprintf(buf, SEND_BUFFER_SIZE,
                 "<tr><td><a href=\"%s\">%s</a></td></tr>\r\n", name, name);
    }
    // Send each directory entry as a separate chunk; stop once sending fails.
    return send_body(request, buf, strlen(buf)) == 0;
}

static int handle_directory(struct http_request *request,
                            const struct path *path)
{
    struct file *fp;

    request->dir_context.actor = tracedir;
    if (request->method != HTTP_GET) {
        send_error(request, 501, "Not Implemented", "501 Not Implemented");
        return -EOPNOTSUPP;
    }

    /* Open the directory that was looked up; never look the name up again. */
    fp = dentry_open(path, O_RDONLY | O_DIRECTORY, current_cred());
    if (IS_ERR(fp)) {
        pr_info("open directory '%s' failed: %ld\n", request->request_url,
                PTR_ERR(fp));
        send_error(request, 403, "Forbidden", "Forbidden");
        return PTR_ERR(fp);
    }

    send_http_header(request, 200, "OK", "text/html", -1);
    send_body(request, HTML_DOC_HEADER, sizeof(HTML_DOC_HEADER) - 1);

    if (strcmp(request->request_url, "/") != 0) {
        static const char parent[] =
            "<tr><td><a href=\"..\">..</a></td></tr>\r\n";
        send_body(request, parent, sizeof(parent) - 1);
    }

    iterate_dir(fp, &request->dir_context);
    filp_close(fp, NULL);
    send_body(request, HTML_DOC_FOOTER, sizeof(HTML_DOC_FOOTER) - 1);

    // Send the final, zero-length chunk.
    send_body(request, NULL, 0);
    return 0;
}

static int handle_file(struct http_request *request, const struct path *path)
{
    struct file *fp;
    char *read_buf;
    int ret;

    /* Open the file that was looked up; never look the name up again. */
    fp = dentry_open(path, O_RDONLY, current_cred());
    if (IS_ERR(fp)) {
        send_error(request, 403, "Forbidden", "Forbidden");
        return PTR_ERR(fp);
    }

    read_buf = kmalloc(FILE_READ_BUFFER_SIZE, GFP_KERNEL);
    if (!read_buf) {
        pr_err("khttpd: Failed to allocate file read buffer\n");
        send_error(request, 500, "Internal Server Error",
                   "500 Internal Server Error");
        filp_close(fp, NULL);
        return -ENOMEM;
    }

    // 1. Send the header; the body is chunked for HTTP/1.1 clients.
    send_http_header(request, 200, "OK",
                     get_mime_type_from_path(request->request_url), -1);

    // 2. Loop to read the file and send it piece by piece.
    while ((ret = kernel_read(fp, read_buf, FILE_READ_BUFFER_SIZE,
                              &fp->f_pos)) > 0) {
        if (send_body(request, read_buf, ret) < 0) {
            pr_err("khttpd: Send file chunk failed\n");
            break;  // Stop if sending fails
        }
    }
    kfree(read_buf);
    // 3. Send the final, zero-length chunk to signify the end of the response.
    send_body(request, NULL, 0);
    filp_close(fp, NULL);
    return 0;
}

static int http_server_response(struct http_request *request)
{
    struct path path;
    struct inode *inode;
    int ret;

    /*
     * Look the URL up beneath doc_root. LOOKUP_BENEATH makes the walk fail
     * with -EXDEV instead of leaving doc_root, whether through "..", an
     * absolute symlink, a relative symlink or a /proc magic link, and with
     * -EAGAIN when a concurrent rename or mount makes ".." unsafe to trust.
     * The leading '/' of the URL is skipped because the walk starts at
     * doc_root, and no path string is built, so nothing can be truncated.
     */
    ret = vfs_path_lookup(daemon_list.root.dentry, daemon_list.root.mnt,
                          request->request_url, LOOKUP_FOLLOW | LOOKUP_BENEATH,
                          &path);
    if (ret == -EXDEV) {
        send_error(request, 403, "Forbidden", "Forbidden");
        return ret;
    }
    if (ret < 0) {
        send_error(request, 404, "Not Found", "404 Not Found.");
        return ret;
    }

    inode = d_inode(path.dentry);

    if (S_ISDIR(inode->i_mode)) {
        ret = handle_directory(request, &path);
    } else if (S_ISREG(inode->i_mode)) {
        ret = handle_file(request, &path);
    } else {
        send_error(request, 403, "Forbidden", "Forbidden");
        ret = -EPERM;
    }

    path_put(&path);
    return ret;
}

static int http_parser_callback_message_begin(http_parser *parser)
{
    struct http_request *request = parser->data;
    /*
     * Reset only the per-request fields. node and khttpd_work are still
     * used by daemon_list and the workqueue, so don't memset the whole struct.
     */
    request->method = 0;
    request->request_url[0] = '\0';
    request->request_url_len = 0;
    request->complete = 0;
    request->keep_alive = false;
    request->chunked = false;
    return 0;
}

static int http_parser_callback_request_url(http_parser *parser,
                                            const char *p,
                                            size_t len)
{
    struct http_request *request = parser->data;
    size_t room = sizeof(request->request_url) - 1 - request->request_url_len;

    /*
     * Called once per piece when the URL spans several recv() calls.
     * Reject a URL that does not fit; truncating could name another file.
     */
    if (len > room)
        return -1;

    memcpy(request->request_url + request->request_url_len, p, len);
    request->request_url_len += len;
    request->request_url[request->request_url_len] = '\0';
    return 0;
}

static int http_parser_callback_header_field(http_parser *parser,
                                             const char *p,
                                             size_t len)
{
    return 0;
}

static int http_parser_callback_header_value(http_parser *parser,
                                             const char *p,
                                             size_t len)
{
    return 0;
}

static int http_parser_callback_headers_complete(http_parser *parser)
{
    struct http_request *request = parser->data;
    request->method = parser->method;
    return 0;
}

static int http_parser_callback_body(http_parser *parser,
                                     const char *p,
                                     size_t len)
{
    return 0;
}

static int http_parser_callback_message_complete(http_parser *parser)
{
    struct http_request *request = parser->data;

    /* HTTP/1.0 has no chunked encoding, so an unknown length ends at close. */
    request->chunked = parser->http_major > 1 ||
                       (parser->http_major == 1 && parser->http_minor >= 1);
    request->keep_alive = request->chunked && http_should_keep_alive(parser);
    http_server_response(request);
    request->complete = 1;
    /*
     * The response said "Connection: Close": stop here, so a request
     * pipelined behind this one in the same buffer is not answered.
     */
    return request->keep_alive ? 0 : -1;
}

static void http_server_worker(struct work_struct *work)
{
    char *buf;
    struct http_parser parser;
    struct http_parser_settings setting = {
        .on_message_begin = http_parser_callback_message_begin,
        .on_url = http_parser_callback_request_url,
        .on_header_field = http_parser_callback_header_field,
        .on_header_value = http_parser_callback_header_value,
        .on_headers_complete = http_parser_callback_headers_complete,
        .on_body = http_parser_callback_body,
        .on_message_complete = http_parser_callback_message_complete,
    };
    struct http_request *worker =
        container_of(work, struct http_request, khttpd_work);

    buf = kzalloc(RECV_BUFFER_SIZE, GFP_KERNEL);
    if (!buf) {
        pr_err("can't allocate memory!\n");
        goto out;
    }

    http_parser_init(&parser, HTTP_REQUEST);
    parser.data = worker;
    while (!READ_ONCE(daemon_list.is_stopped)) {
        size_t nparsed;
        int ret = http_server_recv(worker->socket, buf, RECV_BUFFER_SIZE - 1);
        if (ret <= 0) {
            if (ret)
                pr_err("recv error: %d\n", ret);
            break;
        }
        nparsed = http_parser_execute(&parser, &setting, buf, ret);
        if (worker->complete && !worker->keep_alive)
            break;
        /*
         * Stop after a parse error or a completed upgrade request. Check
         * errno even when all input was consumed, and wait for the message
         * to complete: the upgrade flag may be set before the body arrives.
         */
        if (HTTP_PARSER_ERRNO(&parser) != HPE_OK || nparsed != (size_t) ret ||
            (parser.upgrade && worker->complete))
            break;
        memset(buf, 0, RECV_BUFFER_SIZE);
    }
    kfree(buf);
out:
    /* Leave daemon_list first, so free_work() can no longer reach us. */
    mutex_lock(&daemon_list_lock);
    list_del(&worker->node);
    mutex_unlock(&daemon_list_lock);

    kernel_sock_shutdown(worker->socket, SHUT_RDWR);
    sock_release(worker->socket);
    kfree(worker);  // freeing its own work item here is allowed
}

static struct work_struct *create_work(struct socket *sk)
{
    struct http_request *work =
        kzalloc(sizeof(*work), GFP_KERNEL);  // GFP_KERNEL is used to allocate
                                             // memory that can be freed later
    if (!work) {
        pr_err("can't allocate memory for work!\n");
        return NULL;
    }
    work->socket = sk;
    INIT_WORK(&work->khttpd_work, http_server_worker);
    mutex_lock(&daemon_list_lock);
    list_add(&work->node, &daemon_list.head);
    mutex_unlock(&daemon_list_lock);
    return &work->khttpd_work;
}

/*
 * Shut down every socket to wake up workers blocked in recv().
 * Each worker then releases its own request; destroy_workqueue() waits for it.
 */
static void free_work(void)
{
    struct http_request *tar;

    mutex_lock(&daemon_list_lock);
    list_for_each_entry (tar, &daemon_list.head, node) {
        kernel_sock_shutdown(tar->socket, SHUT_RDWR);
    }
    mutex_unlock(&daemon_list_lock);
}

int http_server_daemon(void *arg)
{
    struct socket *socket;
    struct http_server_param *param = (struct http_server_param *) arg;
    struct work_struct *work;

    allow_signal(SIGKILL);
    allow_signal(SIGTERM);

    INIT_LIST_HEAD(&daemon_list.head);

    while (!kthread_should_stop()) {
        int err = kernel_accept(param->listen_socket, &socket, 0);
        if (err < 0) {
            if (signal_pending(current))
                break;
            pr_err("kernel_accept() error: %d\n", err);
            continue;
        }
        work = create_work(socket);
        if (!work) {
            pr_err("can't create work for socket\n");
            kernel_sock_shutdown(socket, SHUT_RDWR);
            sock_release(socket);
            continue;
        }
        queue_work(khttpd_wq, work);
    }
    WRITE_ONCE(daemon_list.is_stopped, true);
    free_work();

    return 0;
}
