/*
 * Copyright (c) ALRIGROUP and its affiliates.
 *
 * This code is licensed under the ARGLR - ALRI GROUP LICENSE RESERVED
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses/tree/main
 */

#include "arws_gateway.h"
#include "modes.h"
#include "log.h"
#include "aros_hal.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#ifndef _WIN32
#include <strings.h>
#endif
#include <stdio.h>

#define ROUTE_HASH_SIZE 256
#define RCU_MAX_READERS 256

/* Refcounted memfd owner shared by every route slice that points at the same
 * sealed memfd. The fd is closed only when the last route/dispatch reference
 * is dropped (after the RCU grace period of the route-table swap). */
struct ArwsMemfdRef {
    _Atomic uint32_t refcount;
    int fd;
};

ArwsMemfdRef *arws_memfd_ref_create(int fd) {
    if (fd < 0) return NULL;
    ArwsMemfdRef *ref = (ArwsMemfdRef *)ar_mem_alloc(sizeof(*ref));
    if (!ref) return NULL;
    atomic_store_explicit(&ref->refcount, 1U, memory_order_relaxed);
    ref->fd = fd;
    return ref;
}

ArwsMemfdRef *arws_memfd_ref_acquire(ArwsMemfdRef *ref) {
    if (!ref) return NULL;
    uint32_t prev = atomic_fetch_add_explicit(&ref->refcount, 1U, memory_order_acq_rel);
    if (prev == UINT32_MAX) {
        atomic_fetch_sub_explicit(&ref->refcount, 1U, memory_order_acq_rel);
        return NULL;
    }
    return ref;
}

void arws_memfd_ref_release(ArwsMemfdRef *ref) {
    if (!ref) return;
    uint32_t prev = atomic_fetch_sub_explicit(&ref->refcount, 1U, memory_order_acq_rel);
    if (prev == 0U) {
        atomic_fetch_add_explicit(&ref->refcount, 1U, memory_order_acq_rel);
        return;
    }
    if (prev == 1U) {
        if (ref->fd >= 0) ar_socket_close(ref->fd);
        ref->fd = -1;
        ar_mem_free(ref);
    }
}

int arws_memfd_ref_fd(const ArwsMemfdRef *ref) {
    return ref ? ref->fd : -1;
}

/* Reject CR/LF/NUL/control bytes (HTTP response-splitting / header injection). */
static int route_field_ok(const char *s, size_t max_len) {
    if (!s) return 0;
    size_t n = strlen(s);
    if (n >= max_len) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7F || c == '\\') return 0;
        if (s[i] == '.' && s[i + 1] == '.') return 0;
    }
    return 1;
}

static int route_prefix_ok(const char *prefix) {
    if (!prefix) return 0;
    if (strcmp(prefix, "*") == 0) return 1;
    if (prefix[0] != '/') return 0;
    return route_field_ok(prefix, sizeof(((ArwsRoute *)0)->prefix));
}

typedef struct RouteNode {
    ArwsRoute route;
    struct RouteNode *next;
} RouteNode;

typedef struct ArwsRouteTable {
    RouteNode *buckets[ROUTE_HASH_SIZE];
    RouteNode *wildcard_list; /* routes with host="*" or method="*" */
} ArwsRouteTable;

static _Atomic(ArwsRouteTable *) g_active_routes = NULL;
static void *route_write_mutex = NULL;
static pthread_once_t g_route_once = PTHREAD_ONCE_INIT;
static _Atomic uint32_t g_rr_counter = 0;

static void route_locks_init(void) {
    route_write_mutex = ar_mutex_create();
}

/* RCU-lite per-thread epoch table with unique slot per live thread */
static _Atomic uint64_t g_rcu_epochs[RCU_MAX_READERS];
static _Atomic uint8_t  g_rcu_slot_used[RCU_MAX_READERS];
static _Thread_local int tl_rcu_slot = -1;
static pthread_key_t    g_rcu_key;
static pthread_once_t   g_rcu_once = PTHREAD_ONCE_INIT;

static void rcu_slot_destructor(void *arg) {
    int slot = (int)(intptr_t)arg - 1;
    if (slot >= 0 && slot < RCU_MAX_READERS) {
        uint64_t cur = atomic_load_explicit(&g_rcu_epochs[slot], memory_order_relaxed);
        if (cur & 1ULL) {
            atomic_store_explicit(&g_rcu_epochs[slot], cur + 1ULL, memory_order_release);
        }
        atomic_store_explicit(&g_rcu_slot_used[slot], 0U, memory_order_release);
    }
}

static void rcu_key_init(void) {
    pthread_key_create(&g_rcu_key, rcu_slot_destructor);
}

static int get_rcu_slot(void) {
    if (__builtin_expect(tl_rcu_slot >= 0, 1)) {
        return tl_rcu_slot;
    }
    pthread_once(&g_rcu_once, rcu_key_init);
    for (int i = 0; i < RCU_MAX_READERS; i++) {
        uint8_t expected = 0U;
        if (atomic_compare_exchange_strong_explicit(
                &g_rcu_slot_used[i], &expected, 1U,
                memory_order_acq_rel, memory_order_relaxed)) {
            tl_rcu_slot = i;
            pthread_setspecific(g_rcu_key, (void *)(intptr_t)(i + 1));
            return i;
        }
    }
    return -1;
}

static inline uint64_t rcu_read_lock(void) {
    int slot = get_rcu_slot();
    if (slot < 0) return 0ULL;
    uint64_t prev = atomic_load_explicit(&g_rcu_epochs[slot], memory_order_relaxed);
    uint64_t next = (prev & ~1ULL) + 1ULL;
    atomic_exchange_explicit(&g_rcu_epochs[slot], next, memory_order_seq_cst);
    return next;
}

static inline void rcu_read_unlock(uint64_t entered_epoch) {
    int slot = tl_rcu_slot;
    if (slot < 0 || entered_epoch == 0ULL) return;
    atomic_store_explicit(&g_rcu_epochs[slot], entered_epoch + 1ULL, memory_order_release);
}

static void rcu_synchronize(void) {
    atomic_thread_fence(memory_order_seq_cst);
    uint64_t snap[RCU_MAX_READERS];
    for (int i = 0; i < RCU_MAX_READERS; i++) {
        if (atomic_load_explicit(&g_rcu_slot_used[i], memory_order_acquire)) {
            snap[i] = atomic_load_explicit(&g_rcu_epochs[i], memory_order_acquire);
        } else {
            snap[i] = 0ULL;
        }
    }

    for (int i = 0; i < RCU_MAX_READERS; i++) {
        if ((snap[i] & 1ULL) == 0ULL) continue;
        while (atomic_load_explicit(&g_rcu_slot_used[i], memory_order_acquire) &&
               atomic_load_explicit(&g_rcu_epochs[i], memory_order_acquire) == snap[i]) {
            ar_sleep_ms(0);
        }
    }
}

/* Strip :port from Host header (handles IPv4/hostname and [IPv6]:port) */
static void normalize_host(const char *host, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    if (!host || host[0] == '\0') {
        out[0] = '\0';
        return;
    }

    size_t len = strlen(host);
    if (host[0] == '[') {
        const char *rb = strchr(host, ']');
        if (rb) {
            len = (size_t)(rb - host + 1);
        }
    } else {
        const char *colon = strchr(host, ':');
        if (colon) {
            len = (size_t)(colon - host);
        }
    }

    if (len >= out_sz) len = out_sz - 1;
    for (size_t i = 0; i < len; i++) {
        out[i] = (char)tolower((unsigned char)host[i]);
    }
    out[len] = '\0';
}

static unsigned int hash_host_method(const char *norm_host, const char *method) {
    unsigned int hash = 5381U;
    if (norm_host) {
        for (const char *p = norm_host; *p; p++) {
            hash = ((hash << 5) + hash) + (unsigned char)tolower((unsigned char)*p);
        }
    }
    hash = ((hash << 5) + hash) + '|';
    if (method) {
        for (const char *p = method; *p; p++) {
            hash = ((hash << 5) + hash) + (unsigned char)toupper((unsigned char)*p);
        }
    }
    return hash % ROUTE_HASH_SIZE;
}

static int is_wildcard_route(const ArwsRoute *r) {
    if (!r) return 1;
    if (r->host[0] == '\0' || strcmp(r->host, "*") == 0) return 1;
    if (r->method[0] == '\0' || strcmp(r->method, "*") == 0) return 1;
    return 0;
}

static ArwsRouteTable *route_table_create(void) {
    ArwsRouteTable *t = (ArwsRouteTable *)ar_mem_alloc(sizeof(ArwsRouteTable));
    if (t) {
        memset(t, 0, sizeof(*t));
    }
    return t;
}

static void route_table_free(ArwsRouteTable *t) {
    if (!t) return;
    for (int i = 0; i < ROUTE_HASH_SIZE; i++) {
        RouteNode *curr = t->buckets[i];
        while (curr) {
            RouteNode *next = curr->next;
            if (curr->route.memfd_ref) arws_memfd_ref_release(curr->route.memfd_ref);
            ar_mem_free(curr);
            curr = next;
        }
    }
    RouteNode *wc = t->wildcard_list;
    while (wc) {
        RouteNode *next = wc->next;
        if (wc->route.memfd_ref) arws_memfd_ref_release(wc->route.memfd_ref);
        ar_mem_free(wc);
        wc = next;
    }
    ar_mem_free(t);
}

static ArwsRouteTable *route_table_clone(const ArwsRouteTable *src) {
    ArwsRouteTable *dst = route_table_create();
    if (!dst) return NULL;
    if (!src) return dst;

    for (int i = 0; i < ROUTE_HASH_SIZE; i++) {
        RouteNode **tail = &dst->buckets[i];
        RouteNode *curr = src->buckets[i];
        while (curr) {
            RouteNode *copy = (RouteNode *)ar_mem_alloc(sizeof(RouteNode));
            if (!copy) {
                route_table_free(dst);
                return NULL;
            }
            *copy = *curr;
            copy->next = NULL;
            if (copy->route.memfd_ref) arws_memfd_ref_acquire(copy->route.memfd_ref);
            *tail = copy;
            tail = &copy->next;
            curr = curr->next;
        }
    }

    RouteNode **wc_tail = &dst->wildcard_list;
    RouteNode *wc = src->wildcard_list;
    while (wc) {
        RouteNode *copy = (RouteNode *)ar_mem_alloc(sizeof(RouteNode));
        if (!copy) {
            route_table_free(dst);
            return NULL;
        }
        *copy = *wc;
        copy->next = NULL;
        if (copy->route.memfd_ref) arws_memfd_ref_acquire(copy->route.memfd_ref);
        *wc_tail = copy;
        wc_tail = &copy->next;
        wc = wc->next;
    }

    return dst;
}

void arws_route_init(void) {
    pthread_once(&g_route_once, route_locks_init);
    if (!route_write_mutex) return;
    ar_mutex_lock(route_write_mutex);
    ArwsRouteTable *old = atomic_load_explicit(&g_active_routes, memory_order_relaxed);
    if (!old) {
        ArwsRouteTable *fresh = route_table_create();
        atomic_store_explicit(&g_active_routes, fresh, memory_order_release);
    }
    ar_mutex_unlock(route_write_mutex);
}

static void normalize_prefix(const char *prefix, char *buf, size_t buf_sz) {
    if (strcmp(prefix, "*") == 0) {
        snprintf(buf, buf_sz, "/*");
    } else if (prefix[0] != '/' && prefix[0] != '*') {
        snprintf(buf, buf_sz, "/%s", prefix);
    } else {
        snprintf(buf, buf_sz, "%s", prefix);
    }
}

static RouteNode *find_existing_in_list(RouteNode *head, const char *prefix,
                                        const char *method, const char *norm_host,
                                        const char *mode) {
    const char *m = mode ? mode : "";
    while (head) {
        char existing_host[256];
        normalize_host(head->route.host, existing_host, sizeof(existing_host));
        if (strcmp(head->route.prefix, prefix) == 0 &&
            strcasecmp(head->route.method, method) == 0 &&
            strcmp(existing_host, norm_host) == 0 &&
            strcmp(head->route.mode, m) == 0) {
            return head;
        }
        head = head->next;
    }
    return NULL;
}

static int upsert_route(const ArwsRoute *new_route) {
    if (!route_write_mutex) arws_route_init();
    ar_mutex_lock(route_write_mutex);

    ArwsRouteTable *old = atomic_load_explicit(&g_active_routes, memory_order_relaxed);
    ArwsRouteTable *next = route_table_clone(old);
    if (!next) {
        if (new_route->memfd_ref) arws_memfd_ref_release(new_route->memfd_ref);
        ar_mutex_unlock(route_write_mutex);
        return -1;
    }

    char norm_host[256];
    normalize_host(new_route->host, norm_host, sizeof(norm_host));
    int wc = is_wildcard_route(new_route);
    unsigned int idx = hash_host_method(norm_host, new_route->method);

    RouteNode *existing = wc
        ? find_existing_in_list(next->wildcard_list, new_route->prefix, new_route->method, norm_host, new_route->mode)
        : find_existing_in_list(next->buckets[idx], new_route->prefix, new_route->method, norm_host, new_route->mode);

    if (existing) {
        RouteNode *saved_next = existing->next;
        if (existing->route.memfd_ref) arws_memfd_ref_release(existing->route.memfd_ref);
        existing->route = *new_route;
        existing->next = saved_next;
    } else {
        RouteNode *node = (RouteNode *)ar_mem_alloc(sizeof(RouteNode));
        if (!node) {
            if (new_route->memfd_ref) arws_memfd_ref_release(new_route->memfd_ref);
            route_table_free(next);
            ar_mutex_unlock(route_write_mutex);
            return -1;
        }
        node->route = *new_route;
        if (wc) {
            node->next = next->wildcard_list;
            next->wildcard_list = node;
        } else {
            node->next = next->buckets[idx];
            next->buckets[idx] = node;
        }
    }

    ArwsRouteTable *prev = atomic_exchange_explicit(&g_active_routes, next, memory_order_acq_rel);
    ar_mutex_unlock(route_write_mutex);

    if (prev) {
        rcu_synchronize();
        route_table_free(prev);
    }
    return 0;
}

static int route_args_ok(const char *prefix, const char *method,
                         const char *host, const char *mode,
                         const char *extra, size_t extra_max) {
    if (!route_prefix_ok(prefix)) return 0;
    if (!route_field_ok(method, sizeof(((ArwsRoute *)0)->method))) return 0;
    if (host && !route_field_ok(host, sizeof(((ArwsRoute *)0)->host))) return 0;
    if (mode && !route_field_ok(mode, sizeof(((ArwsRoute *)0)->mode))) return 0;
    if (extra && !route_field_ok(extra, extra_max)) return 0;
    return 1;
}

static void init_base_route(ArwsRoute *r, const char *prefix, const char *method,
                            const char *host, const char *mode) {
    memset(r, 0, sizeof(*r));
    normalize_prefix(prefix, r->prefix, sizeof(r->prefix));
    snprintf(r->method, sizeof(r->method), "%s", method);
    if (host && host[0] != '\0') {
        normalize_host(host, r->host, sizeof(r->host));
    }
    if (mode && mode[0] != '\0') {
        snprintf(r->mode, sizeof(r->mode), "%s", mode);
    }
    r->memfd = -1;
}

int arws_add_redirect_route(const char *prefix, const char *method,
                            const char *host, const char *mode,
                            const char *target_url) {
    if (!target_url ||
        !route_args_ok(prefix, method, host, mode, target_url,
                       sizeof(((ArwsRoute *)0)->redirect_target))) {
        return -1;
    }
    ArwsRoute r;
    init_base_route(&r, prefix, method, host, mode);
    snprintf(r.redirect_target, sizeof(r.redirect_target), "%s", target_url);
    r.use_redirect = 1;
    r.target_kind = ARWS_TARGET_REDIRECT;
    return upsert_route(&r);
}

int arws_add_route(const char *prefix, const char *method,
                   const char *host, const char *mode,
                   int backend_id) {
    if (!route_args_ok(prefix, method, host, mode, NULL, 0)) return -1;
    ArwsRoute r;
    init_base_route(&r, prefix, method, host, mode);
    r.backend_id = backend_id;
    r.target_kind = ARWS_TARGET_LEGACY_IPC;
    return upsert_route(&r);
}

int arws_add_proxy_route(const char *prefix, const char *method,
                         const char *host, const char *mode,
                         const char *target_url) {
    if (!target_url ||
        !route_args_ok(prefix, method, host, mode, target_url,
                       sizeof(((ArwsRoute *)0)->proxy_target))) {
        return -1;
    }
    ArwsRoute r;
    init_base_route(&r, prefix, method, host, mode);
    snprintf(r.proxy_target, sizeof(r.proxy_target), "%s", target_url);
    r.target_kind = (strncmp(target_url, "unix://", 7) == 0)
                        ? ARWS_TARGET_UNIX_PROXY
                        : ARWS_TARGET_HTTP_PROXY;
    return upsert_route(&r);
}

int arws_add_stream_route(const char *prefix, const char *method,
                          const char *host, const char *mode,
                          const char *target_url) {
    if (!target_url ||
        !route_args_ok(prefix, method, host, mode, target_url,
                       sizeof(((ArwsRoute *)0)->proxy_target))) {
        return -1;
    }
    ArwsRoute r;
    init_base_route(&r, prefix, method, host, mode);
    snprintf(r.proxy_target, sizeof(r.proxy_target), "%s", target_url);
    r.use_stream = 1;
    r.target_kind = (strncmp(target_url, "unix://", 7) == 0)
                        ? ARWS_TARGET_UNIX_PROXY
                        : ARWS_TARGET_HTTP_PROXY;
    return upsert_route(&r);
}

int arws_add_handler(const char *prefix, const char *method,
                     const char *host, const char *mode,
                     RequestHandler handler) {
    if (!handler || !route_args_ok(prefix, method, host, mode, NULL, 0)) return -1;
    ArwsRoute r;
    init_base_route(&r, prefix, method, host, mode);
    r.handler = handler;
    r.use_handler = 1;
    r.target_kind = ARWS_TARGET_HANDLER;
    return upsert_route(&r);
}

int arws_add_memfd_route_ref(ArwsMemfdRef *ref, const char *prefix,
                             const char *method, const char *host, const char *mode,
                             uint64_t offset, uint64_t size,
                             uint32_t crc32, uint8_t cache_policy,
                             uint8_t is_notfound, const char *content_type) {
    if (!ref || arws_memfd_ref_fd(ref) < 0) return -1;
    if (!route_args_ok(prefix, method, host, mode, content_type,
                       sizeof(((ArwsRoute *)0)->memfd_content_type))) {
        return -1;
    }
    ArwsRoute r;
    init_base_route(&r, prefix, method, host, mode);
    r.target_kind = ARWS_TARGET_MEMFD_ZERO;
    r.memfd = arws_memfd_ref_fd(ref);
    r.memfd_ref = arws_memfd_ref_acquire(ref);
    if (!r.memfd_ref) return -1;
    r.memfd_offset = offset;
    r.memfd_size = size;
    r.memfd_crc32 = crc32;
    r.memfd_cache_policy = cache_policy;
    r.memfd_is_notfound = is_notfound;
    if (content_type) {
        snprintf(r.memfd_content_type, sizeof(r.memfd_content_type), "%s", content_type);
    }
    /* upsert_route() takes ownership of r.memfd_ref: it either stores it in a
     * node, transfers it over an existing node, or releases it on failure. */
    return upsert_route(&r);
}

int arws_add_memfd_route(const char *prefix, const char *method,
                         const char *host, const char *mode,
                         int memfd, uint64_t offset, uint64_t size,
                         uint32_t crc32, uint8_t cache_policy,
                         uint8_t is_notfound, const char *content_type) {
    if (memfd < 0) return -1;
    ArwsMemfdRef *ref = arws_memfd_ref_create(memfd);
    if (!ref) return -1;
    int rc = arws_add_memfd_route_ref(ref, prefix, method, host, mode,
                                      offset, size, crc32, cache_policy,
                                      is_notfound, content_type);
    /* Drop the registration-owner reference; the route node (if any) keeps its
     * own reference. If the add failed, this closes the fd. */
    arws_memfd_ref_release(ref);
    return rc;
}

static int remove_from_list(RouteNode **head, const char *prefix,
                            const char *method, const char *norm_host) {
    RouteNode *curr = *head;
    RouteNode *prev = NULL;
    int removed = 0;
    while (curr) {
        char existing_host[256];
        normalize_host(curr->route.host, existing_host, sizeof(existing_host));
        int host_ok = (!norm_host || norm_host[0] == '\0' || strcmp(existing_host, norm_host) == 0);
        int meth_ok = (!method || method[0] == '\0' || strcasecmp(curr->route.method, method) == 0);
        if (strcmp(curr->route.prefix, prefix) == 0 && meth_ok && host_ok) {
            RouteNode *to_free = curr;
            if (prev) prev->next = curr->next;
            else *head = curr->next;
            curr = curr->next;
            if (to_free->route.memfd_ref) arws_memfd_ref_release(to_free->route.memfd_ref);
            ar_mem_free(to_free);
            removed++;
            continue;
        }
        prev = curr;
        curr = curr->next;
    }
    return removed;
}

int arws_remove_route(const char *prefix, const char *method,
                      const char *host) {
    if (!prefix || !route_write_mutex) return -1;
    char norm_pref[256];
    normalize_prefix(prefix, norm_pref, sizeof(norm_pref));

    char norm_host[256];
    normalize_host(host ? host : "", norm_host, sizeof(norm_host));

    ar_mutex_lock(route_write_mutex);
    ArwsRouteTable *old = atomic_load_explicit(&g_active_routes, memory_order_relaxed);
    ArwsRouteTable *next = route_table_clone(old);
    if (!next) {
        ar_mutex_unlock(route_write_mutex);
        return -1;
    }

    int removed = remove_from_list(&next->wildcard_list, norm_pref, method, norm_host);
    for (int i = 0; i < ROUTE_HASH_SIZE; i++) {
        removed += remove_from_list(&next->buckets[i], norm_pref, method, norm_host);
    }

    ArwsRouteTable *prev = atomic_exchange_explicit(&g_active_routes, next, memory_order_acq_rel);
    ar_mutex_unlock(route_write_mutex);

    if (prev) {
        rcu_synchronize();
        route_table_free(prev);
    }
    return removed > 0 ? 0 : -1;
}

int arws_remove_routes_by_backend(int backend_id) {
    if (!route_write_mutex) return 0;
    ar_mutex_lock(route_write_mutex);
    ArwsRouteTable *old = atomic_load_explicit(&g_active_routes, memory_order_relaxed);
    ArwsRouteTable *next = route_table_clone(old);
    if (!next) {
        ar_mutex_unlock(route_write_mutex);
        return 0;
    }

    int removed = 0;
    for (int i = 0; i < ROUTE_HASH_SIZE; i++) {
        RouteNode *curr = next->buckets[i];
        RouteNode *prev = NULL;
        while (curr) {
            if (curr->route.backend_id == backend_id &&
                curr->route.target_kind == ARWS_TARGET_LEGACY_IPC) {
                RouteNode *to_free = curr;
                if (prev) prev->next = curr->next;
                else next->buckets[i] = curr->next;
                curr = curr->next;
                if (to_free->route.memfd_ref) arws_memfd_ref_release(to_free->route.memfd_ref);
                ar_mem_free(to_free);
                removed++;
                continue;
            }
            prev = curr;
            curr = curr->next;
        }
    }

    RouteNode *wc = next->wildcard_list;
    RouteNode *wc_prev = NULL;
    while (wc) {
        if (wc->route.backend_id == backend_id &&
            wc->route.target_kind == ARWS_TARGET_LEGACY_IPC) {
            RouteNode *to_free = wc;
            if (wc_prev) wc_prev->next = wc->next;
            else next->wildcard_list = wc->next;
            wc = wc->next;
            if (to_free->route.memfd_ref) arws_memfd_ref_release(to_free->route.memfd_ref);
            ar_mem_free(to_free);
            removed++;
            continue;
        }
        wc_prev = wc;
        wc = wc->next;
    }

    ArwsRouteTable *prev_tab = atomic_exchange_explicit(&g_active_routes, next, memory_order_acq_rel);
    ar_mutex_unlock(route_write_mutex);

    if (prev_tab) {
        rcu_synchronize();
        route_table_free(prev_tab);
    }
    return removed;
}

static int host_matches(const char *route_host, const char *norm_req_host) {
    if (route_host[0] == '\0' || strcmp(route_host, "*") == 0) return 1;
    if (!norm_req_host || norm_req_host[0] == '\0') return 0;
    return strcmp(route_host, norm_req_host) == 0;
}

static int path_matches(const char *route_prefix, const char *req_path) {
    if (!route_prefix || !req_path) return 0;
    if (strcmp(route_prefix, "/*") == 0 || strcmp(route_prefix, "*") == 0) return 1;

    size_t plen = strlen(route_prefix);
    if (plen > 0 && route_prefix[plen - 1] == '*') {
        size_t base_len = plen - 1;
        if (base_len > 1 && route_prefix[base_len - 1] == '/') {
            if (strncmp(route_prefix, req_path, base_len - 1) == 0 &&
                (req_path[base_len - 1] == '/' || req_path[base_len - 1] == '\0' || req_path[base_len - 1] == '?')) {
                return 1;
            }
        }
        return strncmp(route_prefix, req_path, base_len) == 0;
    }

    if (strcmp(route_prefix, req_path) == 0) return 1;
    if (plen > 1 && strncmp(route_prefix, req_path, plen) == 0) {
        if (req_path[plen] == '/' || req_path[plen] == '?' || req_path[plen] == '\0' || route_prefix[plen - 1] == '/') {
            return 1;
        }
    }
    return 0;
}

static int route_priority(const ArwsRoute *route, const char *path) {
    int plen = (int)strlen(route->prefix);
    int is_wildcard = (plen > 0 && route->prefix[plen - 1] == '*');
    int effective = is_wildcard ? plen - 1 : plen;
    int path_len = (int)strlen(path);
    int is_exact = (effective == path_len && strncmp(route->prefix, path, (size_t)effective) == 0);

    int prio = (effective * 1000);
    if (is_exact) prio += 50000;
    if (route->host[0] != '\0' && strcmp(route->host, "*") != 0) {
        prio += 100;
    }
    return prio;
}

static void eval_route_list(RouteNode *head, const HttpRequest *req,
                            const char *norm_req_host, const char *eff_mode,
                            RouteNode **candidates, int *candidate_count,
                            int *best_priority) {
    for (RouteNode *curr = head; curr != NULL; curr = curr->next) {
        if (strcasecmp(curr->route.method, req->method) != 0 &&
            strcmp(curr->route.method, "*") != 0) {
            continue;
        }
        if (!host_matches(curr->route.host, norm_req_host)) continue;
        if (!path_matches(curr->route.prefix, req->path)) continue;

        int mode_match = 0;
        if (curr->route.mode[0] == '\0' ||
            curr->route.use_stream ||
            curr->route.proxy_target[0] != '\0' ||
            curr->route.target_kind == ARWS_TARGET_MEMFD_ZERO ||
            strcmp(curr->route.mode, eff_mode) == 0 ||
            strcmp(curr->route.mode, "*") == 0) {
            mode_match = 1;
        }
        if (!mode_match) continue;

        int prio = route_priority(&curr->route, req->path);
        if (prio > *best_priority) {
            *best_priority = prio;
            *candidate_count = 0;
            candidates[(*candidate_count)++] = curr;
        } else if (prio == *best_priority && *candidate_count < ARWS_MAX_BACKENDS) {
            candidates[(*candidate_count)++] = curr;
        }
    }
}

int arws_route_match(ClientConnection *conn, HttpRequest *req,
                     const char *effective_mode, ArwsRoute *out_route) {
    (void)conn;
    if (!req || !req->method || !req->path) return 0;

    char norm_host[256];
    normalize_host(req->host, norm_host, sizeof(norm_host));
    const char *eff = (effective_mode && effective_mode[0] != '\0') ? effective_mode : "production";

    uint64_t epoch = rcu_read_lock();
    if (epoch == 0ULL) {
        return 0;
    }
    ArwsRouteTable *tbl = atomic_load_explicit(&g_active_routes, memory_order_acquire);
    if (!tbl) {
        rcu_read_unlock(epoch);
        return 0;
    }

    RouteNode *candidates[ARWS_MAX_BACKENDS];
    int candidate_count = 0;
    int best_priority = -1;

    /* O(1) bucket lookup for exact (host, method) + wildcard list */
    unsigned int idx = hash_host_method(norm_host, req->method);
    eval_route_list(tbl->buckets[idx], req, norm_host, eff,
                    candidates, &candidate_count, &best_priority);
    eval_route_list(tbl->wildcard_list, req, norm_host, eff,
                    candidates, &candidate_count, &best_priority);

    int ret = 0;
    if (candidate_count > 0) {
        uint32_t rr = atomic_fetch_add_explicit(&g_rr_counter, 1, memory_order_relaxed);
        RouteNode *chosen = candidates[rr % (uint32_t)candidate_count];
        if (out_route) {
            *out_route = chosen->route;
            if (out_route->target_kind == ARWS_TARGET_MEMFD_ZERO &&
                out_route->memfd_ref) {
                /* Keep the memfd alive while the caller uses it outside RCU. */
                (void)arws_memfd_ref_acquire(out_route->memfd_ref);
            }
        }
        ret = chosen->route.use_handler ? 2 : 1;
    }

    rcu_read_unlock(epoch);
    return ret;
}

/* Tear down every route and release the memfds they own. Must be called only
 * after all client/dispatch threads have been joined. */
void arws_route_cleanup(void) {
    if (!route_write_mutex) return;
    ar_mutex_lock(route_write_mutex);
    ArwsRouteTable *old = atomic_exchange_explicit(&g_active_routes, NULL,
                                                   memory_order_acq_rel);
    ar_mutex_unlock(route_write_mutex);
    if (old) {
        rcu_synchronize();
        route_table_free(old);
    }
}
