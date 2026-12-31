/*
 * Copyright (c) ALRIGROUP and its affiliates.
 *
 * This code is licensed under the ARGLR - ALRI GROUP LICENSE RESERVED
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses/tree/main
 */

#ifndef SERVER_H
#define SERVER_H

#include <stddef.h>
#include <stdint.h>
#include "aros_hal.h"
#include "arws_body_limit.h"

typedef struct cJSON cJSON;

#define MODE_INSECURE 0
#define MODE_SECURE   1

#define ARWS_MAX_WORKERS          64
#define ARWS_CONNS_PER_WORKER     2048
#define ARWS_HDR_BUF_SIZE         16384
#define ARWS_KEEPALIVE_MAX_REQS   1000
#define ARWS_KEEPALIVE_IDLE_MS    15000
#define ARWS_HEADER_TIMEOUT_MS    5000

typedef enum {
    ARWS_CONN_FREE = 0,
    ARWS_CONN_TLS_HANDSHAKE,
    ARWS_CONN_READ_HEADERS,
    ARWS_CONN_READ_BODY,
    ARWS_CONN_UPSTREAM_WAIT,
    ARWS_CONN_WRITE_IOV,
    ARWS_CONN_WRITE_SENDFILE,
    ARWS_CONN_CLOSING
} ArwsConnState;

typedef struct {
    const char *name;
    const char *value;
} HttpHeader;

typedef struct {
    const char *key;
    const char *value;
} PathParam;

typedef struct {
    const char *key;
    const char *value;
} QueryParam;

typedef struct {
    char *method;
    char *path;
    char *query_params;
    char *cookies;
    char *body;
    HttpHeader headers[100];
    int header_count;
    PathParam path_params[20];
    int path_param_count;
    QueryParam parsed_query[50];
    int query_count;
    char query_parse_buf[2048];
    cJSON *json_doc;
    int body_length_in_buffer;
    char host[256];
    int admin_role;
    char admin_user[64];
} HttpRequest;

typedef struct ClientConnection ClientConnection;
typedef void (*RequestHandler)(ClientConnection *conn, HttpRequest *req);
typedef void (*LoggerCallback)(const char *ip, const char *path, int status, const char *trace_id);

const char* get_header(HttpRequest *req, const char *header_name);
const char* get_query_param(HttpRequest *req, const char *key);
const char* get_path_param(HttpRequest *req, const char *key);
int server_start(int port, int mode, RequestHandler handler);
void server_set_logger(LoggerCallback callback);
void server_set_bind_address(const char *addr);
void server_stop(void);
void server_send_response(ClientConnection *conn, int status, const char *content_type, const char *body);
void server_add_header(ClientConnection *conn, const char *header_line);
void server_redirect(ClientConnection *conn, const char *url);
const char* server_get_client_ip(ClientConnection *conn);
int  server_serve_file(ClientConnection *conn, const char *filepath, const char *content_type);
void server_send_404(ClientConnection *conn);
cJSON* parse_json_body(HttpRequest *req);
void server_send_json(ClientConnection *conn, int status, cJSON *json_obj);
int  server_conn_read(ClientConnection *conn, void *buf, int num);
int  server_conn_write(ClientConnection *conn, const void *buf, int num);
int  server_conn_writev(ClientConnection *conn, const ar_iovec_t *iov, int iovcnt);
int  server_conn_proto_write(ClientConnection *conn, const void *buf, size_t len);
int  server_conn_proto_version(const ClientConnection *conn);
int  server_conn_sendfile_slice(ClientConnection *conn, int memfd, uint64_t offset, size_t size,
                                const char *preformatted_hdr, size_t hdr_len);
void server_conn_set_keepalive(ClientConnection *conn, int enable);
/* True when the connection may serve another request after this response:
 * keep-alive enabled and the per-connection request budget is not exhausted. */
int  server_conn_should_keepalive(const ClientConnection *conn);
const char *server_conn_get_trace_id(const ClientConnection *conn);
int  server_conn_get_fd(ClientConnection *conn);
void server_conn_close(ClientConnection *conn);
int  server_path_safe(const char *path);

#endif
