/*
 * Copyright (c) ALRIGROUP and its affiliates.
 *
 * This code is licensed under the ARGLR - ALRI GROUP LICENSE RESERVED
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses/tree/main
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "arws_gateway.h"
#include "arws_utils.h"
#include "arws_config.h"
#include "arws_ratelimit.h"
#include "arws_session.h"
#include "arws_cache.h"
#include "arws_proxy.h"
#include "arws_upstream.h"
#include "arws_health.h"
#include "ipc/ipc.h"
#include "ar_ipc.h"
#include "alrios/fd_pass.h"
#include "log.h"
#include "aros_hal.h"
#include <string.h>
#ifndef _WIN32
#include <strings.h>
#include <unistd.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <errno.h>
#include <limits.h>
#include <stdatomic.h>

/* Safe append helper eliminating overflowing-snprintf vulnerabilities (CWE-131, CWE-120) */
static void append_resp(char *buf, size_t buf_size, int *cur_len, const char *fmt, ...) {
    if (!buf || *cur_len < 0 || (size_t)*cur_len >= buf_size - 1) return;
    va_list args;
    va_start(args, fmt);
    size_t rem = buf_size - (size_t)*cur_len;
    int written = vsnprintf(buf + *cur_len, rem, fmt, args);
    va_end(args);
    if (written > 0) {
        if ((size_t)written < rem) {
            *cur_len += written;
        } else {
            *cur_len = (int)buf_size - 1;
            buf[*cur_len] = '\0';
        }
    }
}

#ifdef _WIN32
#include <winsock2.h>
#endif

#define ARWS_ADMIN_PORT 9500
#define GW_QUERY_FD_MAX 65536

/* Per-connection context shared by the TCP 9500 and authenticated AF_UNIX
 * control channels. Privileged IPC opcodes require is_unix_auth == 1. */
typedef struct {
    int      fd;
    int      is_unix_auth;
    uint32_t peer_uid;
    uint32_t peer_pid;
} ClientCtx;

extern void arws_route_init(void);
extern void arws_registry_init(void);

static void handler_func(ClientConnection *conn, HttpRequest *req) {
    /* client_ip is already resolved in handle_client: headers like
       X-Forwarded-For / CF-Connecting-IP are only honored when the real
       peer is in ARWS_TRUSTED_PROXY. */
    const char *client_ip = server_get_client_ip(conn);

    const char *effective_mode = arws_config_get_effective_mode(req->host, req->path, client_ip);

    if (strcmp(effective_mode, MODE_MAINTENANCE) == 0) {
        arws_send_maintenance(conn);
        return;
    }

    arws_dispatch(conn, req, effective_mode);
}

static _Atomic int gateway_running = 0;
static int admin_server_fd = -1;
static int unix_server_fd = -1;
static int admin_client_fds[AR_IPC_MAX_CLIENTS];
static int admin_client_count = 0;
static void *admin_mutex = NULL;
static void *accept_thread = NULL;
static void *unix_accept_thread = NULL;
static ar_ipc_acl_registry_t g_unix_acl;
static _Atomic int active_client_threads = 0;

/* Large scratch buffers are thread-local instead of stack-resident to keep
 * per-connection stack usage far below 64 KiB. */
static _Thread_local unsigned char gw_raw_resp[AR_IPC_BUF_SIZE];
static _Thread_local unsigned char gw_resp_buf[AR_IPC_BUF_SIZE];
static _Thread_local ar_ipc_memfd_manifest_t gw_mf_copy;

/* Internal name -> fd table so IPC_QUERY can target apps that register as
   proxy/stream routes (which are not backend-registered). */
static char named_client_names[AR_IPC_MAX_CLIENTS][64];
static int  named_client_fds[AR_IPC_MAX_CLIENTS];
static int  named_client_count = 0;

/* Per-fd query lock: prevents race when forwarding IPC_QUERY.
   Socket handles are arbitrary OS fds (large on Windows), so the
   lock array is grown to fit the fd instead of assuming small fds. */
typedef struct {
    int has_response;
    int resp_type;
    uint32_t resp_len;
    char resp_buf[AR_IPC_BUF_SIZE];
} QueryRespSlot;

static QueryRespSlot *query_resp_slots = NULL;
static int query_resp_slots_max = 0;
static int *query_locks = NULL;
static int query_locks_max = 0;
static void *query_mutex = NULL;
static void *query_cond = NULL;

/* Per-backend dispatch lock: prevents interleaved HTTP req/resp on shared FD */
static int dispatch_locks[ARWS_MAX_BACKENDS];
static void *dispatch_mutex = NULL;
static void *dispatch_cond = NULL;

/* Grow the per-fd lock/response arrays. Caller MUST hold query_mutex. The
 * maxima are committed only after every allocation succeeds, and only after
 * the caller-supplied fd is proven to be a sane, bounded descriptor. */
static int query_locks_ensure_locked(int fd) {
    if (fd < 0 || fd >= GW_QUERY_FD_MAX) return -1;
    if (fd < query_locks_max && fd < query_resp_slots_max) return 0;

    int want = fd + 256;
    if (want <= fd) return -1;
    if (want > GW_QUERY_FD_MAX) want = GW_QUERY_FD_MAX;
    if (want <= fd) return -1;

    size_t lbytes = (size_t)want * sizeof(int);
    size_t sbytes = (size_t)want * sizeof(QueryRespSlot);
    if (lbytes / sizeof(int) != (size_t)want ||
        sbytes / sizeof(QueryRespSlot) != (size_t)want) {
        return -1;
    }

    int *nl = NULL;
    QueryRespSlot *ns = NULL;

    if (want > query_locks_max) {
        nl = (int *)ar_mem_alloc(lbytes);
        if (!nl) return -1;
        if (query_locks && query_locks_max > 0) {
            memcpy(nl, query_locks, (size_t)query_locks_max * sizeof(int));
        }
        memset(nl + query_locks_max, 0,
               (size_t)(want - query_locks_max) * sizeof(int));
    }
    if (want > query_resp_slots_max) {
        ns = (QueryRespSlot *)ar_mem_alloc(sbytes);
        if (!ns) {
            if (nl) ar_mem_free(nl);
            return -1;
        }
        if (query_resp_slots && query_resp_slots_max > 0) {
            memcpy(ns, query_resp_slots,
                   (size_t)query_resp_slots_max * sizeof(QueryRespSlot));
        }
        memset(ns + query_resp_slots_max, 0,
               (size_t)(want - query_resp_slots_max) * sizeof(QueryRespSlot));
    }

    if (nl) {
        ar_mem_free(query_locks);
        query_locks = nl;
        query_locks_max = want;
    }
    if (ns) {
        ar_mem_free(query_resp_slots);
        query_resp_slots = ns;
        query_resp_slots_max = want;
    }
    return (fd < query_locks_max && fd < query_resp_slots_max) ? 0 : -1;
}

static int query_lock_fd(int fd) {
    if (fd < 0 || fd >= GW_QUERY_FD_MAX) return -1;
    if (!query_mutex) query_mutex = ar_mutex_create();
    if (!query_cond) query_cond = ar_cond_create();
    if (!query_mutex || !query_cond) return -1;

    ar_mutex_lock(query_mutex);
    while (atomic_load_explicit(&gateway_running, memory_order_acquire)) {
        if (query_locks_ensure_locked(fd) != 0) {
            ar_mutex_unlock(query_mutex);
            return -1;
        }
        if (query_locks[fd] == 0) {
            query_locks[fd] = 1;
            query_resp_slots[fd].has_response = 0;
            query_resp_slots[fd].resp_type = 0;
            query_resp_slots[fd].resp_len = 0;
            ar_mutex_unlock(query_mutex);
            return 0;
        }
        ar_cond_wait(query_cond, query_mutex);
    }
    ar_mutex_unlock(query_mutex);
    return -1;
}

static void query_unlock_fd(int fd) {
    if (fd < 0 || fd >= GW_QUERY_FD_MAX) return;
    if (!query_mutex) return;
    ar_mutex_lock(query_mutex);
    if (query_locks_ensure_locked(fd) == 0) {
        query_locks[fd] = 0;
        query_resp_slots[fd].has_response = 0;
        query_resp_slots[fd].resp_type = 0;
        query_resp_slots[fd].resp_len = 0;
    }
    if (query_cond) ar_cond_signal(query_cond);
    ar_mutex_unlock(query_mutex);
}

void arws_dispatch_lock(int backend_id) {
    if (backend_id < 0 || backend_id >= ARWS_MAX_BACKENDS) return;
    if (!dispatch_mutex) dispatch_mutex = ar_mutex_create();
    if (!dispatch_cond) dispatch_cond = ar_cond_create();

    ar_mutex_lock(dispatch_mutex);
    while (gateway_running) {
        if (dispatch_locks[backend_id] == 0) {
            dispatch_locks[backend_id] = 1;
            ar_mutex_unlock(dispatch_mutex);
            return;
        }
        ar_cond_wait(dispatch_cond, dispatch_mutex);
    }
    ar_mutex_unlock(dispatch_mutex);
}

void arws_dispatch_unlock(int backend_id) {
    if (backend_id < 0 || backend_id >= ARWS_MAX_BACKENDS) return;
    if (!dispatch_mutex) return;
    ar_mutex_lock(dispatch_mutex);
    dispatch_locks[backend_id] = 0;
    if (dispatch_cond) ar_cond_signal(dispatch_cond);
    ar_mutex_unlock(dispatch_mutex);
}

static int add_client_fd(int fd) {
    ar_mutex_lock(admin_mutex);
    if (admin_client_count < AR_IPC_MAX_CLIENTS) {
        admin_client_fds[admin_client_count++] = fd;
        ar_mutex_unlock(admin_mutex);
        return 1;
    }
    ar_mutex_unlock(admin_mutex);
    return 0;
}

static void remove_client_fd(int fd) {
    ar_mutex_lock(admin_mutex);
    for (int i = 0; i < admin_client_count; i++) {
        if (admin_client_fds[i] == fd) {
            admin_client_fds[i] = admin_client_fds[--admin_client_count];
            break;
        }
    }
    ar_mutex_unlock(admin_mutex);
}

static int match_app_alias(const char *registered, const char *target) {
    if (strcmp(registered, target) == 0) return 1;
    if ((strcmp(registered, "ardb") == 0 || strcmp(registered, "db") == 0) &&
        (strcmp(target, "ardb") == 0 || strcmp(target, "db") == 0)) return 1;
    if ((strcmp(registered, "arauth") == 0 || strcmp(registered, "auth") == 0) &&
        (strcmp(target, "arauth") == 0 || strcmp(target, "auth") == 0)) return 1;
    if ((strcmp(registered, "arcdn") == 0 || strcmp(registered, "cdn") == 0) &&
        (strcmp(target, "arcdn") == 0 || strcmp(target, "cdn") == 0)) return 1;
    if ((strcmp(registered, "home.web") == 0 || strcmp(registered, "home-web") == 0 || strcmp(registered, "alrigroup.web") == 0 || strcmp(registered, "alrigroup-web") == 0) &&
        (strcmp(target, "home.web") == 0 || strcmp(target, "home-web") == 0 || strcmp(target, "alrigroup.web") == 0 || strcmp(target, "alrigroup-web") == 0)) return 1;
    if ((strcmp(registered, "detroit.web") == 0 || strcmp(registered, "detroit-web") == 0) &&
        (strcmp(target, "detroit.web") == 0 || strcmp(target, "detroit-web") == 0)) return 1;
    return 0;
}

static void named_add(int fd, const char *name) {
    ar_mutex_lock(admin_mutex);
    for (int i = 0; i < named_client_count; i++) {
        if (named_client_fds[i] == fd || match_app_alias(named_client_names[i], name)) {
            named_client_fds[i] = fd;
            snprintf(named_client_names[i], sizeof(named_client_names[0]), "%s", name);
            ar_mutex_unlock(admin_mutex);
            return;
        }
    }
    if (named_client_count < AR_IPC_MAX_CLIENTS) {
        named_client_fds[named_client_count] = fd;
        snprintf(named_client_names[named_client_count], sizeof(named_client_names[0]), "%s", name);
        named_client_count++;
    }
    ar_mutex_unlock(admin_mutex);
}

static int named_find(const char *name) {
    ar_mutex_lock(admin_mutex);
    for (int i = 0; i < named_client_count; i++) {
        if (match_app_alias(named_client_names[i], name)) {
            int fd = named_client_fds[i];
            ar_mutex_unlock(admin_mutex);
            return fd;
        }
    }
    ar_mutex_unlock(admin_mutex);
    return -1;
}

static void named_remove(int fd) {
    ar_mutex_lock(admin_mutex);
    for (int i = 0; i < named_client_count; i++) {
        if (named_client_fds[i] == fd) {
            int last = --named_client_count;
            if (i != last) {
                named_client_fds[i] = named_client_fds[last];
                memmove(named_client_names[i], named_client_names[last],
                        sizeof(named_client_names[0]));
                named_client_names[i][sizeof(named_client_names[0]) - 1] = '\0';
            }
            break;
        }
    }
    ar_mutex_unlock(admin_mutex);
}

static int gw_hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Percent-decode once into out. Returns 0 on success, -1 on malformed escape
 * or output overflow. A decoded NUL is rejected (cannot be represented). */
static int gw_decode_once(const char *in, char *out, size_t out_sz) {
    size_t o = 0;
    for (size_t i = 0; in[i] != '\0'; i++) {
        if (in[i] == '%') {
            int hi = gw_hexval((unsigned char)in[i + 1]);
            int lo = (hi >= 0) ? gw_hexval((unsigned char)in[i + 2]) : -1;
            if (hi < 0 || lo < 0) return -1;
            unsigned char v = (unsigned char)((hi << 4) | lo);
            if (v == 0x00) return -1;
            if (o + 1 >= out_sz) return -1;
            out[o++] = (char)v;
            i += 2;
        } else {
            if (o + 1 >= out_sz) return -1;
            out[o++] = in[i];
        }
    }
    out[o] = '\0';
    return 0;
}

static int gw_decoded_safe(const char *s) {
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7F || c == '\\') return 0;
        if (s[i] == '.' && s[i + 1] == '.') return 0;
    }
    return 1;
}

/* Multi-pass decode defeats single/double percent-encoded traversal and
 * control-byte injection (%0d, %0a, %09, %7f, %00, %2e, %2f, %5c). */
static int gw_path_safe(const char *p) {
    if (!p || p[0] != '/') return 0;
    if (!gw_decoded_safe(p)) return 0;

    char cur[1024];
    char next[1024];
    if (strlen(p) >= sizeof(cur)) return 0;
    snprintf(cur, sizeof(cur), "%s", p);

    for (int pass = 0; pass < 3; pass++) {
        if (strchr(cur, '%') == NULL) break;
        if (gw_decode_once(cur, next, sizeof(next)) != 0) return 0;
        if (!gw_decoded_safe(next)) return 0;
        snprintf(cur, sizeof(cur), "%s", next);
    }
    /* A remaining escape after all passes is left to the origin, but the
     * decoded form must already be traversal/control free. */
    return gw_decoded_safe(cur);
}

static int gw_prefix_safe(const char *p) {
    if (!p) return 0;
    if (strcmp(p, "*") == 0) return 1;
    if (strcmp(p, "/*") == 0) return 1;
    return gw_path_safe(p);
}

static int gw_no_ctrl(const char *s) {
    if (!s) return 1;
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7F) return 0;
    }
    return 1;
}

/* Tokenize one whitespace-delimited field. Returns 1 on token, 0 at end,
 * -1 when the field does not fit. */
static int gw_next_token(const char **p, char *out, size_t out_sz) {
    const char *s = *p;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '\0') { *p = s; return 0; }
    size_t n = 0;
    while (*s != '\0' && *s != ' ' && *s != '\t') {
        if (n + 1 >= out_sz) return -1;
        out[n++] = *s++;
    }
    out[n] = '\0';
    *p = s;
    return 1;
}

static int gw_parse_long(const char *s, long min_v, long max_v, long *out) {
    if (!s || s[0] == '\0' || !out) return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno == ERANGE || end == s || *end != '\0' || v < min_v || v > max_v) {
        return -1;
    }
    *out = v;
    return 0;
}

static void handle_arws_query(int fd, const char *q, int len) {
    char cmd[64] = {0};
    int i = 0;
    while (i < len && i < 63 && q[i] != ' ' && q[i] != '\t' && q[i] != '\n') {
        cmd[i] = q[i];
        i++;
    }

    char *resp = (char *)ar_mem_alloc(AR_IPC_BUF_SIZE);
    if (!resp) return;
    int rlen = 0;

    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0 || cmd[0] == '\0') {
        rlen = snprintf(resp, AR_IPC_BUF_SIZE,
            "ARWS Gateway & Layer 7 Load Balancer v3.0.0 (Self-Registered)\n\n"
            "Supported Commands:\n"
            "  status                                      - View runtime status, active mode and bind port\n"
            "  cfg reload                                  - Reload arws.cfg live from disk without downtime\n"
            "  routes                                      - List all active dynamic and static routes\n"
            "  <production|test|maintenance>               - Switch global gateway operational mode\n"
            "  <production|test|maintenance> <host> [path] - Set domain/route specific operational override\n"
            "  upstream list                               - List all backend upstream pools and node health\n"
            "  upstream add <pool> <host> <port> [w] [b]   - Register backend node to load balancer pool\n"
            "  upstream drain <pool> <host> <port> [1|0]   - Enable/disable graceful connection draining\n"
            "  ping                                        - Check gateway control channel connectivity\n");
    } else if (strcmp(cmd, "cfg") == 0) {
        char sub[32] = {0};
        const char *cp = q + i;
        if (gw_next_token(&cp, sub, sizeof(sub)) == 1 && strcmp(sub, "reload") == 0) {
            arws_config_reload_from_disk();
            rlen = snprintf(resp, AR_IPC_BUF_SIZE, "arws config reloaded (path=%s)",
                            arws_config_get_path());
        } else {
            rlen = snprintf(resp, AR_IPC_BUF_SIZE, "usage: cfg reload");
        }
    } else if (strcmp(cmd, "maintenance") == 0 ||
               strcmp(cmd, "production") == 0 ||
               strcmp(cmd, "test") == 0) {
        char host[128] = {0};
        char path[256] = {0};
        const char *mp = q + i;
        int n = gw_next_token(&mp, host, sizeof(host));
        if (n == 1 && gw_next_token(&mp, path, sizeof(path)) != 1) {
            path[0] = '\0';
        }
        if (n == 1 && host[0]) {
            if (!path[0]) {
                path[0] = '*';
                path[1] = '\0';
            }
            if (arws_config_add_override(host, path, cmd) == 0) {
                rlen = snprintf(resp, AR_IPC_BUF_SIZE, "override %s %s -> %s", host, path, cmd);
            } else {
                rlen = snprintf(resp, AR_IPC_BUF_SIZE, "failed to add override");
            }
        } else {
            if (arws_config_set_global(cmd) == 0) {
                rlen = snprintf(resp, AR_IPC_BUF_SIZE, "global mode -> %s", cmd);
            } else {
                rlen = snprintf(resp, AR_IPC_BUF_SIZE, "failed to set global mode");
            }
        }
    } else if (strcmp(cmd, "status") == 0) {
        rlen = snprintf(resp, AR_IPC_BUF_SIZE,
            "arws RUNNING mode=%s port=%d bind=%s global_mode=%s",
            arws_config_get_mode_name(), arws_config_get_port(),
            arws_config_get_bind_address(), arws_config_get_global_mode());
    } else if (strcmp(cmd, "routes") == 0) {
        rlen = arws_config_dump_routes(resp, AR_IPC_BUF_SIZE);
        if (rlen <= 0) rlen = snprintf(resp, AR_IPC_BUF_SIZE, "no routes");
    } else if (strcmp(cmd, "upstream") == 0) {
        char subcmd[32] = {0};
        const char *up = q + i;
        if (gw_next_token(&up, subcmd, sizeof(subcmd)) != 1) {
            subcmd[0] = '\0';
        }
        const char *args = up;

        if (strcmp(subcmd, "list") == 0) {
            ArwsUpstreamPool *pools =
                (ArwsUpstreamPool *)ar_mem_alloc(sizeof(*pools) * ARWS_MAX_POOLS);
            if (!pools) {
                rlen = snprintf(resp, AR_IPC_BUF_SIZE, "out of memory");
            } else {
                int pcount = arws_upstream_get_all_pools(pools, ARWS_MAX_POOLS);
                if (pcount == 0) {
                    rlen = snprintf(resp, AR_IPC_BUF_SIZE, "No upstream pools registered.\n");
                } else {
                    rlen = snprintf(resp, AR_IPC_BUF_SIZE, "UPSTREAM POOLS (%d):\n", pcount);
                    if (rlen < 0 || rlen >= AR_IPC_BUF_SIZE) rlen = AR_IPC_BUF_SIZE - 1;
                    for (int p = 0; p < pcount; p++) {
                        ArwsUpstreamPool *up = &pools[p];
                        const char *algo_str = (up->algo == ARWS_LB_ROUND_ROBIN) ? "round_robin" :
                                               (up->algo == ARWS_LB_LEAST_CONN) ? "least_conn" :
                                               (up->algo == ARWS_LB_IP_HASH) ? "ip_hash" : "weighted_round_robin";
                        append_resp(resp, AR_IPC_BUF_SIZE, &rlen,
                                    "  Pool '@%s' [algo=%s, nodes=%d]:\n",
                                    up->name, algo_str, up->node_count);
                        for (int n = 0; n < up->node_count; n++) {
                            ArwsBackendNode *bn = &up->nodes[n];
                            append_resp(resp, AR_IPC_BUF_SIZE, &rlen,
                                        "    - %s:%d weight=%d conns=%d alive=%s backup=%s drain=%s reqs=%llu errs=%llu\n",
                                        bn->host, bn->port, bn->weight, bn->active_conns,
                                        bn->is_alive ? "UP" : "DOWN",
                                        bn->is_backup ? "YES" : "NO",
                                        bn->is_draining ? "YES" : "NO",
                                        (unsigned long long)bn->total_requests,
                                        (unsigned long long)bn->total_errors);
                        }
                    }
                }
                ar_mem_free(pools);
            }
        } else if (strcmp(subcmd, "add") == 0) {
            char tok[5][128];
            int nt = 0;
            const char *ap = args;
            while (nt < 5) {
                int r = gw_next_token(&ap, tok[nt], sizeof(tok[0]));
                if (r != 1) break;
                nt++;
            }
            long port = 0, weight = 1, backup = 0;
            int ok = (nt >= 3) &&
                     gw_parse_long(tok[2], 1, 65535, &port) == 0 &&
                     (nt < 4 || gw_parse_long(tok[3], 0, 1000000, &weight) == 0) &&
                     (nt < 5 || gw_parse_long(tok[4], 0, 1, &backup) == 0);
            if (ok && arws_upstream_add_node(tok[0], tok[1], (int)port,
                                             (int)weight, (int)backup) == 0) {
                rlen = snprintf(resp, AR_IPC_BUF_SIZE,
                                "Node %s:%ld added to pool '@%s' (weight=%ld, backup=%ld)",
                                tok[1], port, tok[0], weight, backup);
            } else if (ok) {
                rlen = snprintf(resp, AR_IPC_BUF_SIZE, "Failed to add node to pool '@%s'", tok[0]);
            } else {
                rlen = snprintf(resp, AR_IPC_BUF_SIZE, "usage: upstream add <pool> <host> <port> [weight=1] [backup=0]");
            }
        } else if (strcmp(subcmd, "drain") == 0) {
            char tok[4][128];
            int nt = 0;
            const char *ap = args;
            while (nt < 4) {
                int r = gw_next_token(&ap, tok[nt], sizeof(tok[0]));
                if (r != 1) break;
                nt++;
            }
            long port = 0, drain = 1;
            int ok = (nt >= 3) &&
                     gw_parse_long(tok[2], 1, 65535, &port) == 0 &&
                     (nt < 4 || gw_parse_long(tok[3], 0, 1, &drain) == 0);
            if (ok && arws_upstream_set_node_drain(tok[0], tok[1], (int)port,
                                                   (int)drain) == 0) {
                rlen = snprintf(resp, AR_IPC_BUF_SIZE,
                                "Node %s:%ld drain=%ld in pool '@%s'",
                                tok[1], port, drain, tok[0]);
            } else if (ok) {
                rlen = snprintf(resp, AR_IPC_BUF_SIZE,
                                "Failed to set drain for %s:%ld in pool '@%s'",
                                tok[1], port, tok[0]);
            } else {
                rlen = snprintf(resp, AR_IPC_BUF_SIZE, "usage: upstream drain <pool> <host> <port> [drain=1|0]");
            }
        } else {
            rlen = snprintf(resp, AR_IPC_BUF_SIZE, "usage: upstream list | add | drain");
        }
    } else if (strcmp(cmd, "ping") == 0) {
        rlen = snprintf(resp, AR_IPC_BUF_SIZE, "pong");
    } else {
        rlen = snprintf(resp, AR_IPC_BUF_SIZE, "unknown arws command: %s", cmd);
    }
    if (rlen < 0) rlen = 0;
    if (rlen >= AR_IPC_BUF_SIZE) rlen = AR_IPC_BUF_SIZE - 1;
    resp[rlen] = '\0';

    ar_ipc_send_frame(fd, IPC_QUERY_RESP, resp, (uint32_t)rlen);
    ar_mem_free(resp);
}

static void *client_handler_loop(void *arg) {
    ClientCtx *ctx = (ClientCtx *)arg;
    if (!ctx) return NULL;
    int client_fd = ctx->fd;
    int is_unix_auth = ctx->is_unix_auth;

    unsigned char *buf = (unsigned char *)ar_mem_alloc(AR_IPC_BUF_SIZE);
    if (!buf) {
        ar_socket_close(client_fd);
        remove_client_fd(client_fd);
        ar_mem_free(ctx);
        atomic_fetch_sub_explicit(&active_client_threads, 1, memory_order_acq_rel);
        return NULL;
    }

    /* Bound every blocking read on this control channel. */
    ar_socket_set_timeouts(client_fd, 60);

    alri_print(CYN "[ARWS]" RST " client_handler_loop started for fd=%d (unix_auth=%d)\n",
               client_fd, is_unix_auth);

    /* Persistent poll set: one wait per frame instead of a peek/spin loop. */
    ArPoll *poll = ar_poll_create();
    if (poll && ar_poll_add(poll, client_fd, AR_EVENT_READ, NULL) != 0) {
        ar_poll_destroy(poll);
        poll = NULL;
    }

    int idle_ms = 0;

    while (atomic_load_explicit(&gateway_running, memory_order_acquire)) {
        if (poll) {
            ArPollEvent ev;
            int pr = ar_poll_wait(poll, &ev, 1, 1000);
            if (pr < 0) break;
            if (pr == 0) {
                idle_ms += 1000;
                /* Idle control channel that never registered a backend: close
                 * gracefully after 60s. Registered backends are long-lived. */
                int bid = arws_find_backend_id_by_fd(client_fd);
                if (bid <= 0 && idle_ms >= 60000) {
                    alri_print(CYN "[ARWS]" RST " client_handler_loop idle timeout for fd=%d\n", client_fd);
                    break;
                }
                continue;
            }
            if (ev.events & AR_EVENT_ERROR) break;
        }

        int type;
        uint32_t len = AR_IPC_BUF_SIZE;
        if (ar_ipc_recv_frame(client_fd, &type, buf, &len) < 0) {
            break;
        }
        idle_ms = 0;
        if (len < AR_IPC_BUF_SIZE) buf[len] = '\0';
        else buf[AR_IPC_BUF_SIZE - 1] = '\0';

        switch (type) {
            case IPC_QUERY_RESP:
            case IPC_RESPONSE: {
                if (client_fd >= 0 && client_fd < GW_QUERY_FD_MAX && query_mutex) {
                    ar_mutex_lock(query_mutex);
                    if (query_locks_ensure_locked(client_fd) == 0) {
                        query_resp_slots[client_fd].has_response = 1;
                        query_resp_slots[client_fd].resp_type = type;
                        query_resp_slots[client_fd].resp_len = (len < AR_IPC_BUF_SIZE) ? len : AR_IPC_BUF_SIZE - 1;
                        memcpy(query_resp_slots[client_fd].resp_buf, buf, query_resp_slots[client_fd].resp_len);
                        query_resp_slots[client_fd].resp_buf[query_resp_slots[client_fd].resp_len] = '\0';
                    }
                    ar_mutex_unlock(query_mutex);
                }
                break;
            }
#ifdef IPC_REGISTER_MEMFD
            case IPC_REGISTER_MEMFD: {
                if (!is_unix_auth) {
                    ar_ipc_send_frame(client_fd, IPC_ERROR,
                                      "privileged opcode requires authenticated unix peer", 51);
                    break;
                }
                if (len < sizeof(ar_ipc_memfd_manifest_t)) {
                    ar_ipc_send_frame(client_fd, IPC_ERROR, "invalid memfd manifest", 22);
                    break;
                }
                ar_ipc_memfd_manifest_t *mf = &gw_mf_copy;
                memcpy(mf, buf, sizeof(*mf));
                mf->app_name[sizeof(mf->app_name) - 1] = '\0';
                mf->route_host[sizeof(mf->route_host) - 1] = '\0';
                mf->route_mode[sizeof(mf->route_mode) - 1] = '\0';

                int mfd = alrios_recv_live_fd(client_fd);
                if (mfd < 0 || mf->struct_version != AR_IPC_MEMFD_ABI_VERSION ||
                    mf->struct_size != sizeof(ar_ipc_memfd_manifest_t) ||
                    mf->slice_count == 0 ||
                    mf->slice_count > AR_IPC_MEMFD_MAX_SLICES ||
                    !gw_no_ctrl(mf->route_host) ||
                    !gw_no_ctrl(mf->route_mode)) {
                    if (mfd >= 0) ar_socket_close(mfd);
                    ar_ipc_send_frame(client_fd, IPC_ERROR, "memfd abi/slice error", 21);
                    break;
                }
                uint64_t actual_sz = 0;
                if (ar_memfd_verify_immutable(mfd, &actual_sz) != 0 ||
                    actual_sz != mf->total_memfd_size) {
                    ar_socket_close(mfd);
                    ar_ipc_send_frame(client_fd, IPC_ERROR, "memfd verify failed", 19);
                    break;
                }
                int valid_all = 1;
                for (uint32_t s = 0; s < mf->slice_count; s++) {
                    mf->slices[s].route_path[sizeof(mf->slices[s].route_path) - 1] = '\0';
                    mf->slices[s].content_type[sizeof(mf->slices[s].content_type) - 1] = '\0';
                    const ar_ipc_memfd_slice_t *sl = &mf->slices[s];
                    if (sl->size == 0 ||
                        sl->offset > actual_sz || sl->size > actual_sz - sl->offset ||
                        !gw_path_safe(sl->route_path) ||
                        !gw_no_ctrl(sl->content_type)) {
                        valid_all = 0;
                        break;
                    }
                }
                if (!valid_all) {
                    ar_socket_close(mfd);
                    ar_ipc_send_frame(client_fd, IPC_ERROR, "memfd bounds/path error", 23);
                    break;
                }
                /* Single refcounted owner for the whole manifest. Each installed
                 * route slice acquires its own reference; the registration
                 * reference is released after the loop so rollback closes the fd
                 * exactly once (when the last route reference is dropped). */
                ArwsMemfdRef *ref = arws_memfd_ref_create(mfd);
                if (!ref) {
                    ar_socket_close(mfd);
                    ar_ipc_send_frame(client_fd, IPC_ERROR, "memfd oom", 9);
                    break;
                }
                uint32_t added = 0;
                int add_ok = 1;
                static const char *const k_methods[2] = { "GET", "HEAD" };
                for (uint32_t s = 0; s < mf->slice_count && add_ok; s++) {
                    const ar_ipc_memfd_slice_t *sl = &mf->slices[s];
                    for (int mi = 0; mi < 2; mi++) {
                        if (arws_add_memfd_route_ref(ref, sl->route_path, k_methods[mi],
                                                     mf->route_host, mf->route_mode,
                                                     sl->offset, sl->size, sl->crc32,
                                                     sl->cache_policy,
                                                     sl->is_notfound_fallback,
                                                     sl->content_type) != 0) {
                            add_ok = 0;
                            break;
                        }
                        added++;
                    }
                }
                if (!add_ok) {
                    /* Atomic rollback: undo every route this registration added
                     * (two method entries per slice, in insertion order). */
                    for (uint32_t a = 0; a < added; a++) {
                        uint32_t s = a / 2;
                        const char *m = (a % 2) ? "HEAD" : "GET";
                        arws_remove_route(mf->slices[s].route_path, m,
                                          mf->route_host);
                    }
                }
                arws_memfd_ref_release(ref);
                if (!add_ok) {
                    ar_ipc_send_frame(client_fd, IPC_ERROR, "memfd route add failed", 22);
                    break;
                }
                ar_ipc_send_frame(client_fd, IPC_ACK, "OK", 2);
                break;
            }
            case IPC_REGISTER_UNIX: {
                if (!is_unix_auth) {
                    ar_ipc_send_frame(client_fd, IPC_ERROR,
                                      "privileged opcode requires authenticated unix peer", 51);
                    break;
                }
                if (len < sizeof(ar_ipc_unix_upstream_reg_t)) {
                    ar_ipc_send_frame(client_fd, IPC_ERROR, "invalid unix reg", 16);
                    break;
                }
                ar_ipc_unix_upstream_reg_t ur_copy;
                memcpy(&ur_copy, buf, sizeof(ur_copy));
                ur_copy.app_name[sizeof(ur_copy.app_name) - 1] = '\0';
                ur_copy.route_prefix[sizeof(ur_copy.route_prefix) - 1] = '\0';
                ur_copy.route_host[sizeof(ur_copy.route_host) - 1] = '\0';
                ur_copy.route_mode[sizeof(ur_copy.route_mode) - 1] = '\0';
                ur_copy.methods[sizeof(ur_copy.methods) - 1] = '\0';
                ur_copy.unix_sock_path[sizeof(ur_copy.unix_sock_path) - 1] = '\0';

                if (ur_copy.struct_version != 1U ||
                    ur_copy.struct_size != sizeof(ar_ipc_unix_upstream_reg_t) ||
                    !gw_prefix_safe(ur_copy.route_prefix) ||
                    !gw_no_ctrl(ur_copy.route_host) ||
                    !gw_no_ctrl(ur_copy.route_mode) ||
                    strncmp(ur_copy.unix_sock_path, "/run/alrios/", 12) != 0 ||
                    strlen(ur_copy.unix_sock_path) >= sizeof(ur_copy.unix_sock_path) - 1 ||
                    strstr(ur_copy.unix_sock_path, "..") != NULL ||
                    strchr(ur_copy.unix_sock_path, '\\') != NULL ||
                    !gw_no_ctrl(ur_copy.unix_sock_path)) {
                    ar_ipc_send_frame(client_fd, IPC_ERROR, "unix reg abi/path error", 23);
                    break;
                }
                char target[256];
                snprintf(target, sizeof(target), "unix://%s", ur_copy.unix_sock_path);
                if (ur_copy.methods[0] == '\0' || strcmp(ur_copy.methods, "*") == 0) {
                    arws_add_stream_route(ur_copy.route_prefix, "*",
                                          ur_copy.route_host, ur_copy.route_mode, target);
                } else {
                    char *sp = NULL;
                    char *tok = strtok_r(ur_copy.methods, ",", &sp);
                    while (tok) {
                        while (*tok == ' ') tok++;
                        if (*tok != '\0') {
                            arws_add_stream_route(ur_copy.route_prefix, tok,
                                                  ur_copy.route_host, ur_copy.route_mode, target);
                        }
                        tok = strtok_r(NULL, ",", &sp);
                    }
                }
                ar_ipc_send_frame(client_fd, IPC_ACK, "OK", 2);
                break;
            }
#endif
            case IPC_REGISTER: {
                char name[64] = {0};
                char prefix[256] = {0};
                char method[16] = {0};
                char host[256] = {0};
                char mode[16] = {0};
                char proxy_url[256] = {0};

                alri_print(CYN "[ARWS]" RST " IPC_REGISTER raw='%s' len=%u\n",
                           (const char*)buf, len);

                int parsed = sscanf((const char *)buf,
                    "%63s %255s %15s %255s %15s proxy=%255s",
                    name, prefix, method, host, mode, proxy_url);

                if (parsed < 5) {
                    sscanf((const char *)buf, "%63s %255s %15s %255s %15s",
                           name, prefix, method, host, mode);
                }

                alri_print(CYN "[ARWS]" RST " IPC_REGISTER parsed: name='%s' prefix='%s' method='%s' host='%s' mode='%s' proxy='%s'\n",
                           name, prefix, method, host, mode, proxy_url);

                if (!gw_prefix_safe(prefix) || !gw_no_ctrl(name) ||
                    !gw_no_ctrl(method) || !gw_no_ctrl(host) ||
                    !gw_no_ctrl(mode) || !gw_no_ctrl(proxy_url)) {
                    ar_ipc_send_frame(client_fd, IPC_ERROR, "register invalid field", 23);
                    break;
                }

                named_add(client_fd, name);

                /* Do NOT reload static config from disk on every dynamic app IPC_REGISTER,
                   as the dynamic route is already registered directly without disk thrashing. */
                arws_config_refresh_mtime();

                /* type= (proxy|stream|redirect|backend) separated from mode
                   (operational). redirect=<url> registers a 302 route. */
                char type_str[16] = {0};
                char redirect_url[256] = {0};
                const char *p_type = strstr((const char *)buf, "type=");
                if (p_type) sscanf(p_type + 5, "%15s", type_str);
                const char *p_redir = strstr((const char *)buf, "redirect=");
                if (p_redir) sscanf(p_redir + 9, "%255s", redirect_url);

                if (redirect_url[0] || strcmp(type_str, "redirect") == 0) {
                    if (!redirect_url[0]) {
                        snprintf(redirect_url, sizeof(redirect_url), "%s", mode[0] ? mode : "/");
                    }
                    arws_add_redirect_route(prefix, method, host, "*", redirect_url);
                    char ack[64];
                    int ack_len = snprintf(ack, sizeof(ack), "ACK REDIRECT");
                    ar_ipc_send_frame(client_fd, IPC_ACK, ack, ack_len + 1);
                    alri_print(CYN "[ARWS]" RST " Redirect: %s %s host='%s' -> %s\n",
                                   method, prefix, host[0] ? host : "*", redirect_url);
                    break;
                }

                /* Rate limit opcional definido pela app: "rl=<max>,<window>".
                   rl=0 ou ausente -> nenhuma regra (default alto do arws). */
                const char *p_rl = strstr((const char *)buf, "rl=");
                if (p_rl) {
                    long rl_max = 0, rl_win = 0;
                    const char *rv = p_rl + 3;
                    char *rend = NULL;
                    errno = 0;
                    rl_max = strtol(rv, &rend, 10);
                    if (rend != rv && errno != ERANGE) {
                        if (*rend == ',') {
                            const char *wv = rend + 1;
                            char *wend = NULL;
                            errno = 0;
                            long tmp = strtol(wv, &wend, 10);
                            if (wend != wv && errno != ERANGE) rl_win = tmp;
                        }
                    } else {
                        rl_max = 0;
                    }
                    if (rl_max > 0 && rl_max <= INT_MAX) {
                        if (rl_win <= 0 || rl_win > INT_MAX) rl_win = 60;
                        int rl_max_i = (int)rl_max;
                        int rl_win_i = (int)rl_win;
                        char rl_path[256];
                        if (prefix[0] && prefix[0] == '/' && strcmp(prefix, "/") != 0) {
                            snprintf(rl_path, sizeof(rl_path), "%s", prefix);
                        } else {
                            snprintf(rl_path, sizeof(rl_path), "/");
                        }
                        arws_ratelimit_set_rule(host[0] ? host : "*", rl_path, rl_max_i, rl_win_i);
                        alri_print(CYN "[ARWS]" RST " RateLimit via route: host='%s' path='%s' max=%d window=%ds\n",
                                   host[0] ? host : "*", rl_path, rl_max_i, rl_win_i);
                    }
                }

                if (proxy_url[0] != '\0') {
                    int is_stream = (strncmp(mode, "stream", 6) == 0) ||
                                    (strcmp(type_str, "stream") == 0);

                    char hosts_buf[256];
                    snprintf(hosts_buf, sizeof(hosts_buf), "%s", host[0] ? host : "*");
                    char *saveptr = NULL;
                    char *h_tok = strtok_r(hosts_buf, ",", &saveptr);

                    while (h_tok) {
                        while (*h_tok == ' ' || *h_tok == '\t') h_tok++;
                        char *end = h_tok + strlen(h_tok) - 1;
                        while (end > h_tok && (*end == ' ' || *end == '\t')) *end-- = '\0';

                        if (h_tok[0]) {
                            int is_local = 0;
                            size_t hlen = strlen(h_tok);
                            if (strcasecmp(h_tok, "localhost") == 0 || strcmp(h_tok, "127.0.0.1") == 0 ||
                                (hlen > 10 && strcasecmp(h_tok + hlen - 10, ".localhost") == 0)) {
                                is_local = 1;
                            }
                            const char *route_mode = "*";
                            if (is_local) {
                                route_mode = MODE_TEST;
                            } else if (!is_stream && mode[0] && strcmp(mode, "stream") != 0) {
                                route_mode = mode;
                            }

                            char methods_buf[64];
                            snprintf(methods_buf, sizeof(methods_buf), "%s", method[0] ? method : "*");
                            char *m_saveptr = NULL;
                            char *m_tok = strtok_r(methods_buf, ",", &m_saveptr);
                            while (m_tok) {
                                while (*m_tok == ' ' || *m_tok == '\t') m_tok++;
                                char *m_end = m_tok + strlen(m_tok);
                                while (m_end > m_tok && (m_end[-1] == ' ' || m_end[-1] == '\t')) *--m_end = '\0';
                                if (m_tok[0]) {
                                    if (is_stream) {
                                        arws_add_stream_route(prefix, m_tok, h_tok, route_mode, proxy_url);
                                    } else {
                                        arws_add_proxy_route(prefix, m_tok, h_tok, route_mode, proxy_url);
                                    }
                                }
                                m_tok = strtok_r(NULL, ",", &m_saveptr);
                            }

                            if (prefix[0]) {
                                char cfg_path[256];
                                const char *p = prefix;
                                while (*p == '/') p++;
                                if (strcmp(p, "*") == 0 || strcmp(prefix, "/*") == 0 || strcmp(prefix, "*") == 0) {
                                    snprintf(cfg_path, sizeof(cfg_path), "*");
                                } else if (!p[0] || strcmp(prefix, "/") == 0) {
                                    cfg_path[0] = '\0';
                                } else {
                                    snprintf(cfg_path, sizeof(cfg_path), "%s", p);
                                }
                                if (cfg_path[0] != '\0') {
                                    if (is_stream) {
                                        arws_config_add_stream_route(h_tok, cfg_path, proxy_url);
                                    } else {
                                        arws_config_add_proxy_route(h_tok, cfg_path, proxy_url);
                                    }
                                    if (!arws_config_has_override(h_tok, cfg_path)) {
                                        const char *save_mode = (route_mode[0] && strcmp(route_mode, "*") != 0) ? route_mode : arws_config_get_global_mode();
                                        arws_config_add_override(h_tok, cfg_path, save_mode);
                                    }
                                }
                            }
                        }
                        h_tok = strtok_r(NULL, ",", &saveptr);
                    }
                    char ack[64] = "ACK PROXY";
                    ar_ipc_send_frame(client_fd, IPC_ACK, ack, (uint32_t)strlen(ack) + 1);
                } else {
                    int backend_id = arws_register_backend(name, client_fd);
                    if (backend_id > 0) {
                        char hosts_buf[256];
                        snprintf(hosts_buf, sizeof(hosts_buf), "%s", host[0] ? host : "*");
                        char *saveptr = NULL;
                        char *h_tok = strtok_r(hosts_buf, ",", &saveptr);
                        while (h_tok) {
                            while (*h_tok == ' ' || *h_tok == '\t') h_tok++;
                            char *end = h_tok + strlen(h_tok) - 1;
                            while (end > h_tok && (*end == ' ' || *end == '\t')) *end-- = '\0';
                            if (h_tok[0]) {
                                arws_add_route(prefix, method, h_tok, mode, backend_id);
                            }
                            h_tok = strtok_r(NULL, ",", &saveptr);
                        }

                        char ack[64];
                        int ack_len = snprintf(ack, sizeof(ack), "ACK %d", backend_id);
                        ar_ipc_send_frame(client_fd, IPC_ACK, ack, ack_len + 1);

                        alri_print(CYN "[ARWS]" RST " Route: %s %s host='%s' mode=%s -> backend %d\n",
                                   method, prefix,
                                   host[0] ? host : "*",
                                   mode[0] ? mode : MODE_PRODUCTION,
                                   backend_id);

                        if (host[0] && prefix[0]) {
                            const char *save_mode = (mode[0] && strcmp(mode, "*") != 0) ? mode : arws_config_get_global_mode();
                            if (!arws_config_has_override(host, prefix))
                                arws_config_add_override(host, prefix, save_mode);
                        }
                    }
                }
                break;
            }
            case IPC_UNREGISTER: {
                char t0[256] = {0};
                char t1[16] = {0};
                char t2[256] = {0};

                alri_print(CYN "[ARWS]" RST " IPC_UNREGISTER raw='%s' len=%u\n",
                           (const char*)buf, len);

                const char *up = (const char *)buf;
                int got = gw_next_token(&up, t0, sizeof(t0));
                long backend_id = 0;
                if (got == 1 && gw_parse_long(t0, 1, INT_MAX, &backend_id) == 0) {
                    arws_remove_routes_by_backend((int)backend_id);
                    arws_unregister_backend((int)backend_id);
                    alri_print(CYN "[ARWS]" RST " Unregistered backend id=%ld and associated routes\n", backend_id);
                } else if (got == 1 && gw_prefix_safe(t0)) {
                    if (gw_next_token(&up, t1, sizeof(t1)) != 1) t1[0] = '\0';
                    if (gw_next_token(&up, t2, sizeof(t2)) != 1) t2[0] = '\0';
                    if (gw_no_ctrl(t1) && gw_no_ctrl(t2)) {
                        arws_remove_route(t0, t1[0] ? t1 : "*", t2[0] ? t2 : "*");
                        alri_print(CYN "[ARWS]" RST " Unregistered route: %s %s host='%s'\n",
                                   t1, t0, t2);
                    }
                }

                char ack[64] = "ACK UNREGISTER";
                ar_ipc_send_frame(client_fd, IPC_ACK, ack, (uint32_t)strlen(ack) + 1);
                break;
            }
            case IPC_RELOAD: {
                if (!is_unix_auth) {
                    ar_ipc_send_frame(client_fd, IPC_ERROR,
                                      "privileged opcode requires authenticated unix peer", 51);
                    break;
                }
                alri_print(CYN "[ARWS]" RST " IPC_RELOAD requested\n");
                const char *path = arws_config_get_path();
                if (path && path[0]) {
                    arws_config_load(path);
                } else {
                    arws_config_load("storage/arws/arws.cfg");
                }

                int new_ttl = arws_config_get_cache_ttl();
                arws_cache_set_ttl(new_ttl);
                alri_print(CYN "[ARWS]" RST " cache_ttl updated to %d\n", new_ttl);

                char ack[64] = "ACK RELOAD";
                ar_ipc_send_frame(client_fd, IPC_ACK, ack, (uint32_t)strlen(ack) + 1);
                break;
            }
            case IPC_CACHE_CLEAR: {
                if (!is_unix_auth) {
                    ar_ipc_send_frame(client_fd, IPC_ERROR,
                                      "privileged opcode requires authenticated unix peer", 51);
                    break;
                }
                alri_print(CYN "[ARWS]" RST " IPC_CACHE_CLEAR requested\n");
                arws_cache_clear();
                char ack[64] = "ACK CACHE CLEAR";
                ar_ipc_send_frame(client_fd, IPC_ACK, ack, (uint32_t)strlen(ack) + 1);
                break;
            }
            case IPC_QUERY: {
                char target[64] = {0};
                const char *payload = (const char *)buf;
                int payload_len = len;

                /* First line = target app name */
                int ti = 0;
                while (ti < payload_len && ti < (int)sizeof(target) - 1 &&
                       payload[ti] != '\n' && payload[ti] != '\0') {
                    target[ti] = payload[ti];
                    ti++;
                }
                target[ti] = '\0';

                /* Target 'arws' is handled internally by the gateway */
                if (strcmp(target, "arws") == 0) {
                    const char *qdata = payload + ti;
                    int qlen = payload_len - ti;
                    if (qlen > 0 && *qdata == '\n') { qdata++; qlen--; }
                    if (qlen < 0) qlen = 0;
                    handle_arws_query(client_fd, qdata, qlen);
                    break;
                }

                /* If target is ourselves (this backend's name), serve locally */
                const char *my_name = NULL;
                for (int bi = 0; bi < AR_IPC_MAX_CLIENTS; bi++) {
                    ArwsBackend *bk = arws_get_backend(bi);
                    if (bk && bk->fd == client_fd) { my_name = bk->name; break; }
                }

                if (my_name && strcmp(target, my_name) == 0) {
                    /* Query is for THIS app — forward payload as raw data */
                    const char *qdata = payload + ti;
                    int qlen = payload_len - ti;
                    if (qlen > 0 && *qdata == '\n') { qdata++; qlen--; }
                    if (qlen < 0) qlen = 0;

                    if (qlen > 0) {
                        ar_ipc_send_raw(client_fd, (const unsigned char *)qdata, qlen);
                    }

                    unsigned char *raw_resp = gw_raw_resp;
                    int rlen = ar_ipc_recv_raw(client_fd, raw_resp, AR_IPC_BUF_SIZE);
                    if (rlen > 0) {
                        ar_ipc_send_frame(client_fd, IPC_QUERY_RESP, raw_resp, rlen);
                    } else {
                        ar_ipc_send_frame(client_fd, IPC_ERROR, "no resp from app", 17);
                    }
                    break;
                }

                /* Cross-backend query — forward to target, lock to avoid race */
                int target_fd = arws_find_backend_by_name(target);
                if (target_fd < 0) target_fd = named_find(target);
                if (target_fd < 0) {
                    ar_ipc_send_frame(client_fd, IPC_ERROR, "target not found", 17);
                    break;
                }

                const char *query_data = payload + ti;
                int query_len = payload_len - ti;
                if (query_len > 0 && *query_data == '\n') { query_data++; query_len--; }
                if (query_len < 0) query_len = 0;

                if (query_lock_fd(target_fd) != 0) {
                    ar_ipc_send_frame(client_fd, IPC_ERROR, "target lock failed", 19);
                    break;
                }
                int sent_ok = (ar_ipc_send_frame(target_fd, IPC_QUERY, query_data, query_len) >= 0);

                unsigned char *resp_buf = gw_resp_buf;
                uint32_t resp_len = 0;
                int resp_type = 0;

                if (sent_ok) {
                    ar_mutex_lock(query_mutex);
                    uint64_t deadline = ar_time_ms() + 3000;
                    while (gateway_running && ar_time_ms() < deadline && !query_resp_slots[target_fd].has_response) {
                        ar_mutex_unlock(query_mutex);
                        ar_sleep_ms(5);
                        ar_mutex_lock(query_mutex);
                    }
                    if (query_resp_slots[target_fd].has_response) {
                        resp_type = query_resp_slots[target_fd].resp_type;
                        resp_len = query_resp_slots[target_fd].resp_len;
                        memcpy(resp_buf, query_resp_slots[target_fd].resp_buf, resp_len);
                    }
                    ar_mutex_unlock(query_mutex);
                }
                query_unlock_fd(target_fd);

                if (resp_type == IPC_QUERY_RESP || resp_type == IPC_RESPONSE) {
                    ar_ipc_send_frame(client_fd, IPC_QUERY_RESP, resp_buf, resp_len);
                } else {
                    ar_ipc_send_frame(client_fd, IPC_ERROR, "target error", 13);
                }
                break;
            }
        }
    }

    /* Clean up backend registration and routes for this fd */
    int bid = arws_find_backend_id_by_fd(client_fd);
    if (bid > 0) {
        arws_remove_routes_by_backend(bid);
        arws_unregister_backend(bid);
        alri_print(CYN "[ARWS]" RST " Cleaned up backend id=%d (fd=%d)\n", bid, client_fd);
    }
    ar_socket_close(client_fd);

    named_remove(client_fd);

    ar_mutex_lock(admin_mutex);
    for (int i = 0; i < admin_client_count; i++) {
        if (admin_client_fds[i] == client_fd) {
            admin_client_fds[i] = admin_client_fds[--admin_client_count];
            break;
        }
    }
    ar_mutex_unlock(admin_mutex);

    if (poll) ar_poll_destroy(poll);
    ar_mem_free(buf);
    ar_mem_free(ctx);
    atomic_fetch_sub_explicit(&active_client_threads, 1, memory_order_acq_rel);
    return NULL;
}

/* Allocate the per-connection context and hand it to a detached worker. The
 * worker owns both the context and the fd once this returns 0. */
static int spawn_client_thread(int client_fd, int is_unix_auth,
                               uint32_t peer_uid, uint32_t peer_pid) {
    ClientCtx *ctx = (ClientCtx *)ar_mem_alloc(sizeof(*ctx));
    if (!ctx) return -1;
    ctx->fd = client_fd;
    ctx->is_unix_auth = is_unix_auth;
    ctx->peer_uid = peer_uid;
    ctx->peer_pid = peer_pid;

    if (ar_socket_set_timeouts(client_fd, 60) != 0) {
        /* Timeouts are defence-in-depth; keep going if the HAL declines. */
    }

    atomic_fetch_add_explicit(&active_client_threads, 1, memory_order_acq_rel);
    void *th = ar_thread_create(client_handler_loop, ctx);
    if (!th) {
        atomic_fetch_sub_explicit(&active_client_threads, 1, memory_order_acq_rel);
        ar_mem_free(ctx);
        return -1;
    }
    ar_thread_detach(th);
    return 0;
}

static void *accept_loop(void *arg) {
    (void)arg;
    while (gateway_running) {
        int client_fd = ar_socket_accept(admin_server_fd);
        if (client_fd < 0) {
            if (gateway_running) {
                ar_sleep_ms(10);
                continue;
            }
            break;
        }

        if (!add_client_fd(client_fd)) {
            alri_print(RED "[ARWS]" RST " Max clients reached\n");
            ar_socket_close(client_fd);
            continue;
        }

        if (spawn_client_thread(client_fd, 0, 0, 0) != 0) {
            remove_client_fd(client_fd);
            ar_socket_close(client_fd);
        }
    }
    return NULL;
}

int arws_init(void) {
    alri_print_force(CYN "[ARWS]" RST " Initializing Gateway...\n");
    arws_upstream_init();
    arws_route_init();
    arws_registry_init();
    arws_ratelimit_init();
    arws_session_init();
    arws_cache_init();
    arws_proxy_init();
    arws_health_start();
    int cache_ttl = arws_config_get_cache_ttl();
    arws_cache_set_ttl(cache_ttl);
    query_mutex = ar_mutex_create();
    dispatch_mutex = ar_mutex_create();
    memset(dispatch_locks, 0, sizeof(dispatch_locks));
    return 0;
}

static void *unix_accept_loop(void *arg) {
    (void)arg;
    while (gateway_running && unix_server_fd >= 0) {
        uint32_t uid = 0;
        uint32_t pid = 0;
        int cfd = ar_ipc_unix_accept_authenticated(unix_server_fd, "arws", &g_unix_acl, &uid, &pid);
        if (cfd < 0) {
            if (!gateway_running) break;
            ar_sleep_ms(10);
            continue;
        }
        if (!add_client_fd(cfd)) {
            ar_socket_close(cfd);
            continue;
        }
        if (spawn_client_thread(cfd, 1, uid, pid) != 0) {
            remove_client_fd(cfd);
            ar_socket_close(cfd);
        }
    }
    return NULL;
}

int arws_start(int port, int mode) {
    if (gateway_running) return 0;
    gateway_running = 1;

    if (!admin_mutex) admin_mutex = ar_mutex_create();
    ar_mutex_lock(admin_mutex);
    memset(admin_client_fds, 0, sizeof(admin_client_fds));
    admin_client_count = 0;
    ar_mutex_unlock(admin_mutex);

    admin_server_fd = ar_ipc_server_start(ARWS_ADMIN_PORT);
    if (admin_server_fd < 0) {
        alri_print_force(RED "[ARWS]" RST " Failed to start admin server on port %d\n",
                         ARWS_ADMIN_PORT);
        gateway_running = 0;
        return -1;
    }

    alri_print_force(CYN "[ARWS]" RST " Admin server at 127.0.0.1:%d\n",
                     ARWS_ADMIN_PORT);

    ar_ipc_acl_init(&g_unix_acl);
    static const char *const k_arws_svcs[1] = { "arws" };
    ar_ipc_acl_register_app(&g_unix_acl, 0U, "root", k_arws_svcs, 1);

    unix_server_fd = ar_ipc_unix_server_start("/run/alrios/arws-control.sock");
    if (unix_server_fd >= 0) {
        unix_accept_thread = ar_thread_create(unix_accept_loop, NULL);
    }

    accept_thread = ar_thread_create(accept_loop, NULL);

    /* Wait up to 5s for at least one backend to register before accepting HTTP */
    int waited = 0;
    while (waited < 50) {
        if (arws_backend_count() > 0) break;
        ar_sleep_ms(100);
        waited++;
    }
    if (waited >= 50)
        alri_print(CYN "[ARWS]" RST " No backends registered after 5s, starting anyway\n");

    alri_print_force(CYN "[ARWS]" RST " Starting HTTP server on port %d...\n", port);

    if (server_start(port, mode, handler_func) != 0) {
        alri_print_force(RED "[ARWS]" RST " Failed to start HTTP server\n");
        gateway_running = 0;
        return -1;
    }

    return 0;
}

void arws_stop(void) {
    gateway_running = 0;
    arws_health_stop();
    arws_upstream_cleanup();
    server_stop();
    arws_config_watchdog_stop();

    if (unix_server_fd >= 0) {
        int ufd = unix_server_fd;
        unix_server_fd = -1;
        ar_socket_close(ufd);
    }
    if (unix_accept_thread) {
        ar_thread_join(unix_accept_thread);
        unix_accept_thread = NULL;
    }

    if (admin_server_fd >= 0) {
        int sfd = admin_server_fd;
        admin_server_fd = -1;
        ar_ipc_server_stop(sfd);
    }

    if (accept_thread) {
        ar_thread_join(accept_thread);
        accept_thread = NULL;
    }

    if (admin_mutex) {
        ar_mutex_lock(admin_mutex);
        for (int i = 0; i < admin_client_count; i++) {
            if (admin_client_fds[i] >= 0)
                ar_socket_close(admin_client_fds[i]);
        }
        admin_client_count = 0;
        ar_mutex_unlock(admin_mutex);
    }

    arws_close_all_backends();

    /* Drain detached client workers before releasing shared state. They poll
     * gateway_running once per second, so a healthy shutdown converges fast. */
    int drained = 0;
    for (int spins = 0; spins < 500; spins++) {
        if (atomic_load_explicit(&active_client_threads, memory_order_acquire) == 0) {
            drained = 1;
            break;
        }
        ar_sleep_ms(10);
    }
    if (!drained) {
        /* Never free memory a live worker may still touch: leak-on-shutdown is
         * the safe failure mode here. */
        alri_print_force(RED "[ARWS]" RST " client threads still active; skipping teardown free\n");
        return;
    }

    arws_route_cleanup();

    if (query_locks) {
        ar_mem_free(query_locks);
        query_locks = NULL;
        query_locks_max = 0;
    }
    if (query_resp_slots) {
        ar_mem_free(query_resp_slots);
        query_resp_slots = NULL;
        query_resp_slots_max = 0;
    }

    alri_print(CYN "[ARWS]" RST " Gateway stopped\n");
}
