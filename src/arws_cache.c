/*
 * Copyright (c) ALRIGROUP and its affiliates.
 *
 * This code is licensed under the ARGLR - ALRI GROUP LICENSE RESERVED
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses/tree/main
 */

#include "arws_cache.h"
#include "aros_hal.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#ifndef _WIN32
#include <strings.h>
#endif

typedef struct {
    char            key[512];
    unsigned char  *data;
    size_t          len;
    uint64_t        expires_at;
    uint64_t        last_used;
    _Atomic uint32_t refcnt;
    uint8_t         valid;
} CacheSlot;

typedef struct {
    _Alignas(64) void *lock;
    uint64_t  lru_clock;
    CacheSlot slots[ARWS_CACHE_SLOTS_PER_SHARD];
} ArwsCacheShard;

static ArwsCacheShard g_cache_shards[ARWS_CACHE_SHARDS];
static _Atomic int    g_cache_ttl = ARWS_CACHE_DEFAULT_TTL;

static uint32_t hash_cache_key(const char *key) {
    uint32_t h = 2166136261U;
    if (key) {
        for (const unsigned char *p = (const unsigned char *)key; *p; p++) {
            h ^= *p;
            h *= 16777619U;
        }
    }
    return h & (ARWS_CACHE_SHARDS - 1);
}

static int response_has_set_cookie(const unsigned char *data, int len) {
    if (!data || len <= 0) return 0;
    const char *s = (const char *)data;
    int limit = len;
    const char *hdr_end = NULL;
    for (int i = 0; i + 3 < len; i++) {
        if (s[i] == '\r' && s[i + 1] == '\n' && s[i + 2] == '\r' && s[i + 3] == '\n') {
            hdr_end = s + i;
            break;
        }
    }
    if (hdr_end) limit = (int)(hdr_end - s);

    for (int i = 0; i + 11 <= limit; i++) {
        if ((i == 0 || s[i - 1] == '\n') && strncasecmp(s + i, "Set-Cookie:", 11) == 0) {
            return 1;
        }
    }
    return 0;
}

static pthread_once_t g_cache_init_once = PTHREAD_ONCE_INIT;

static void cache_locks_init(void) {
    for (int i = 0; i < ARWS_CACHE_SHARDS; i++) {
        g_cache_shards[i].lock = ar_mutex_create();
    }
}

void arws_cache_init(void) {
    pthread_once(&g_cache_init_once, cache_locks_init);
    for (int i = 0; i < ARWS_CACHE_SHARDS; i++) {
        ar_mutex_lock(g_cache_shards[i].lock);
        g_cache_shards[i].lru_clock = 0;
        for (int j = 0; j < ARWS_CACHE_SLOTS_PER_SHARD; j++) {
            CacheSlot *slot = &g_cache_shards[i].slots[j];
            if (slot->data && atomic_load_explicit(&slot->refcnt, memory_order_acquire) == 0) {
                ar_mem_free(slot->data);
                slot->data = NULL;
            }
            slot->len = 0;
            slot->valid = 0;
            slot->key[0] = '\0';
        }
        ar_mutex_unlock(g_cache_shards[i].lock);
    }
}

void arws_cache_set_ttl(int seconds) {
    if (seconds > 0) {
        atomic_store_explicit(&g_cache_ttl, seconds, memory_order_relaxed);
    }
}

int arws_cache_get_ttl(void) {
    return atomic_load_explicit(&g_cache_ttl, memory_order_relaxed);
}

int arws_cache_acquire(const char *key, ArwsCacheLease *out_lease) {
    if (!key || key[0] == '\0' || !out_lease) return 0;
    out_lease->data = NULL;
    out_lease->len = 0;
    out_lease->_internal_entry = NULL;

    pthread_once(&g_cache_init_once, cache_locks_init);

    uint32_t sidx = hash_cache_key(key);
    ArwsCacheShard *shard = &g_cache_shards[sidx];
    uint64_t now = (uint64_t)(ar_time_ms() / 1000ULL);
    int hit = 0;

    ar_mutex_lock(shard->lock);
    for (int i = 0; i < ARWS_CACHE_SLOTS_PER_SHARD; i++) {
        CacheSlot *slot = &shard->slots[i];
        if (slot->valid && strcmp(slot->key, key) == 0) {
            if (slot->expires_at > now && slot->data != NULL) {
                atomic_fetch_add_explicit(&slot->refcnt, 1U, memory_order_acq_rel);
                slot->last_used = ++shard->lru_clock;
                out_lease->data = slot->data;
                out_lease->len = slot->len;
                out_lease->_internal_entry = slot;
                hit = 1;
            } else {
                slot->valid = 0;
                if (atomic_load_explicit(&slot->refcnt, memory_order_acquire) == 0 && slot->data) {
                    ar_mem_free(slot->data);
                    slot->data = NULL;
                    slot->len = 0;
                }
            }
            break;
        }
    }
    ar_mutex_unlock(shard->lock);
    return hit;
}

void arws_cache_release(ArwsCacheLease *lease) {
    if (!lease || !lease->_internal_entry) return;
    CacheSlot *slot = (CacheSlot *)lease->_internal_entry;
    atomic_fetch_sub_explicit(&slot->refcnt, 1U, memory_order_acq_rel);
    lease->data = NULL;
    lease->len = 0;
    lease->_internal_entry = NULL;
}

int arws_cache_get(const char *key, unsigned char **out_data, int *out_len) {
    if (!key || !out_data || !out_len) return 0;
    ArwsCacheLease lease;
    if (!arws_cache_acquire(key, &lease)) return 0;

    unsigned char *copy = (unsigned char *)ar_mem_alloc(lease.len);
    if (!copy) {
        arws_cache_release(&lease);
        return 0;
    }
    memcpy(copy, lease.data, lease.len);
    *out_data = copy;
    *out_len = (int)lease.len;
    arws_cache_release(&lease);
    return 1;
}

int arws_cache_set(const char *key, const unsigned char *data, int len) {
    if (!key || key[0] == '\0' || !data || len <= 0 || strlen(key) >= 512) return -1;
    if (response_has_set_cookie(data, len)) return -1;
    pthread_once(&g_cache_init_once, cache_locks_init);

    uint32_t sidx = hash_cache_key(key);
    ArwsCacheShard *shard = &g_cache_shards[sidx];
    uint64_t now = (uint64_t)(ar_time_ms() / 1000ULL);
    int ttl = atomic_load_explicit(&g_cache_ttl, memory_order_relaxed);

    unsigned char *buf = (unsigned char *)ar_mem_alloc((size_t)len);
    if (!buf) return -1;
    memcpy(buf, data, (size_t)len);

    ar_mutex_lock(shard->lock);
    int target = -1;
    int lru_zero_ref = -1;
    uint64_t min_used = UINT64_MAX;

    for (int i = 0; i < ARWS_CACHE_SLOTS_PER_SHARD; i++) {
        CacheSlot *slot = &shard->slots[i];
        uint32_t rc = atomic_load_explicit(&slot->refcnt, memory_order_acquire);
        if (slot->valid && strcmp(slot->key, key) == 0) {
            if (rc == 0) {
                target = i;
                break;
            }
            slot->valid = 0;
        }
        if (!slot->valid && rc == 0 && target < 0) {
            target = i;
        } else if (rc == 0 && slot->last_used < min_used) {
            min_used = slot->last_used;
            lru_zero_ref = i;
        }
    }

    if (target < 0) target = lru_zero_ref;
    if (target < 0) {
        ar_mutex_unlock(shard->lock);
        ar_mem_free(buf);
        return -1;
    }

    CacheSlot *slot = &shard->slots[target];
    if (slot->data) {
        ar_mem_free(slot->data);
    }
    snprintf(slot->key, sizeof(slot->key), "%s", key);
    slot->data = buf;
    slot->len = (size_t)len;
    slot->expires_at = now + (uint64_t)ttl;
    slot->last_used = ++shard->lru_clock;
    slot->valid = 1;
    ar_mutex_unlock(shard->lock);
    return 0;
}

void arws_cache_clear(void) {
    arws_cache_init();
}

void arws_cache_cleanup(void) {
    pthread_once(&g_cache_init_once, cache_locks_init);
    uint64_t now = (uint64_t)(ar_time_ms() / 1000ULL);

    for (int i = 0; i < ARWS_CACHE_SHARDS; i++) {
        ArwsCacheShard *shard = &g_cache_shards[i];
        ar_mutex_lock(shard->lock);
        for (int j = 0; j < ARWS_CACHE_SLOTS_PER_SHARD; j++) {
            CacheSlot *slot = &shard->slots[j];
            if (slot->valid && slot->expires_at <= now) {
                slot->valid = 0;
            }
            if (!slot->valid && slot->data != NULL &&
                atomic_load_explicit(&slot->refcnt, memory_order_acquire) == 0) {
                ar_mem_free(slot->data);
                slot->data = NULL;
                slot->len = 0;
            }
        }
        ar_mutex_unlock(shard->lock);
    }
}

int arws_cache_make_key(char *out, int out_size, const char *method,
                        const char *host, const char *path, const char *query) {
    if (!out || out_size <= 0) return -1;
    out[0] = '\0';
    int n = snprintf(out, (size_t)out_size, "%s:%s:%s%s%s",
                     method ? method : "GET",
                     host ? host : "",
                     path ? path : "/",
                     (query && query[0]) ? "?" : "",
                     (query && query[0]) ? query : "");
    if (n < 0 || n >= out_size) {
        /* Fail closed: a truncated key could alias another request/tenant. */
        out[0] = '\0';
        return -1;
    }
    return n;
}
