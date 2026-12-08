/*
 * Copyright (c) ALRIGROUP and its affiliates.
 *
 * This code is licensed under the ARGLR - ALRI GROUP LICENSE RESERVED
 * found in the LICENSE file in the root directory of this source tree
 * and at: https://github.com/alrigroup/licenses/tree/main
 */

#include "arws_ratelimit.h"
#include "aros_hal.h"
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <pthread.h>
#ifndef _WIN32
#include <arpa/inet.h>
#include <strings.h>
#else
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

#define RL_SHARDS           64
#define RL_SHARD_CAPACITY   64
#define RL_MAX_RULES        64
#define RL_DEFAULT_MAX_REQ  1000
#define RL_DEFAULT_WINDOW   60

typedef struct {
    char host[128];
    char path_pattern[128];
    int  max_req;
    int  window_sec;
    int  active;
} RlRule;

typedef struct {
    uint8_t  ip_bin[16];
    uint32_t rule_id;
    uint32_t count;
    uint64_t window_start;
    uint64_t blocked_until;
    uint64_t last_used;
    uint8_t  in_use;
} RlBucket;

typedef struct {
    _Alignas(64) void *lock;
    uint64_t  lru_clock;
    RlBucket  entries[RL_SHARD_CAPACITY];
} ArwsRlShard;

#include <stdatomic.h>

typedef struct {
    RlRule rules[RL_MAX_RULES];
    int    count;
} RlRuleTable;

static _Atomic(RlRuleTable *) g_active_rules = NULL;
static void       *g_rules_lock = NULL;
static ArwsRlShard g_shards[RL_SHARDS];

#define RL_RCU_MAX_READERS 256
static _Atomic uint64_t g_rl_rcu_epochs[RL_RCU_MAX_READERS];
static _Atomic uint8_t  g_rl_rcu_slot_used[RL_RCU_MAX_READERS];
static _Thread_local int tl_rl_rcu_slot = -1;
static pthread_key_t    g_rl_rcu_key;
static pthread_once_t   g_rl_rcu_once = PTHREAD_ONCE_INIT;

static void rl_rcu_slot_destructor(void *arg) {
    int slot = (int)(intptr_t)arg - 1;
    if (slot >= 0 && slot < RL_RCU_MAX_READERS) {
        uint64_t cur = atomic_load_explicit(&g_rl_rcu_epochs[slot], memory_order_relaxed);
        if (cur & 1ULL) {
            atomic_store_explicit(&g_rl_rcu_epochs[slot], cur + 1ULL, memory_order_release);
        }
        atomic_store_explicit(&g_rl_rcu_slot_used[slot], 0U, memory_order_release);
    }
}

static void rl_rcu_key_init(void) {
    pthread_key_create(&g_rl_rcu_key, rl_rcu_slot_destructor);
}

static int rl_get_rcu_slot(void) {
    if (__builtin_expect(tl_rl_rcu_slot >= 0, 1)) {
        return tl_rl_rcu_slot;
    }
    pthread_once(&g_rl_rcu_once, rl_rcu_key_init);
    for (int i = 0; i < RL_RCU_MAX_READERS; i++) {
        uint8_t expected = 0U;
        if (atomic_compare_exchange_strong_explicit(
                &g_rl_rcu_slot_used[i], &expected, 1U,
                memory_order_acq_rel, memory_order_relaxed)) {
            tl_rl_rcu_slot = i;
            pthread_setspecific(g_rl_rcu_key, (void *)(intptr_t)(i + 1));
            return i;
        }
    }
    return -1;
}

static inline uint64_t rl_rcu_read_lock(void) {
    int slot = rl_get_rcu_slot();
    if (slot < 0) return 0ULL;
    uint64_t prev = atomic_load_explicit(&g_rl_rcu_epochs[slot], memory_order_relaxed);
    uint64_t next = (prev & ~1ULL) + 1ULL;
    atomic_exchange_explicit(&g_rl_rcu_epochs[slot], next, memory_order_seq_cst);
    return next;
}

static inline void rl_rcu_read_unlock(uint64_t entered_epoch) {
    int slot = tl_rl_rcu_slot;
    if (slot < 0 || entered_epoch == 0ULL) return;
    atomic_store_explicit(&g_rl_rcu_epochs[slot], entered_epoch + 1ULL, memory_order_release);
}

static void rl_rcu_synchronize(void) {
    atomic_thread_fence(memory_order_seq_cst);
    uint64_t snap[RL_RCU_MAX_READERS];
    for (int i = 0; i < RL_RCU_MAX_READERS; i++) {
        if (atomic_load_explicit(&g_rl_rcu_slot_used[i], memory_order_acquire)) {
            snap[i] = atomic_load_explicit(&g_rl_rcu_epochs[i], memory_order_acquire);
        } else {
            snap[i] = 0ULL;
        }
    }
    for (int i = 0; i < RL_RCU_MAX_READERS; i++) {
        if ((snap[i] & 1ULL) == 0ULL) continue;
        while (atomic_load_explicit(&g_rl_rcu_slot_used[i], memory_order_acquire) &&
               atomic_load_explicit(&g_rl_rcu_epochs[i], memory_order_acquire) == snap[i]) {
            ar_sleep_ms(0);
        }
    }
}

static pthread_once_t g_rl_init_once = PTHREAD_ONCE_INIT;

static void rl_locks_init(void) {
    g_rules_lock = ar_mutex_create();
    for (int i = 0; i < RL_SHARDS; i++) {
        g_shards[i].lock = ar_mutex_create();
    }
}

void arws_ratelimit_init(void) {
    pthread_once(&g_rl_init_once, rl_locks_init);
    ar_mutex_lock(g_rules_lock);
    RlRuleTable *fresh = (RlRuleTable *)ar_mem_alloc(sizeof(RlRuleTable));
    if (fresh) {
        memset(fresh, 0, sizeof(*fresh));
    }
    RlRuleTable *old = atomic_exchange_explicit(&g_active_rules, fresh, memory_order_acq_rel);
    ar_mutex_unlock(g_rules_lock);
    if (old) {
        rl_rcu_synchronize();
        ar_mem_free(old);
    }

    for (int i = 0; i < RL_SHARDS; i++) {
        if (!g_shards[i].lock) {
            g_shards[i].lock = ar_mutex_create();
        }
        ar_mutex_lock(g_shards[i].lock);
        g_shards[i].lru_clock = 0;
        memset(g_shards[i].entries, 0, sizeof(g_shards[i].entries));
        ar_mutex_unlock(g_shards[i].lock);
    }
}

#if defined(__SIZEOF_INT128__)
__extension__ typedef unsigned __int128 ar_u128;

/* FNV-1a 128-bit over an arbitrary string; deterministic and collision
   resistant enough to map non-standard client identifiers to a 16-byte key. */
static void fnv128_string(const char *s, uint8_t out[16]) {
    ar_u128 h = ((ar_u128)0x6c62272e07bb0142ULL << 64) |
                (ar_u128)0x62b821756295c58dULL;
    const ar_u128 prime = ((ar_u128)0x0000000001000000ULL << 64) |
                          (ar_u128)0x000000000000013BULL;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= (ar_u128)(*p);
        h *= prime;
    }
    for (int i = 0; i < 16; i++) {
        out[15 - i] = (uint8_t)(h >> (8 * i));
    }
}
#else
/* Portable fallback: two independent 64-bit FNV-1a streams. */
static void fnv128_string(const char *s, uint8_t out[16]) {
    uint64_t a = 0xcbf29ce484222325ULL;
    uint64_t b = 0x84222325cbf29ce4ULL;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        a ^= (uint64_t)(*p);
        a *= 0x100000001b3ULL;
        b ^= (uint64_t)(*p) + 0x9e3779b97f4a7c15ULL;
        b *= 0x100000001b3ULL;
    }
    for (int i = 0; i < 8; i++) {
        out[i] = (uint8_t)(a >> (8 * (7 - i)));
        out[8 + i] = (uint8_t)(b >> (8 * (7 - i)));
    }
}
#endif

static void ip_to_bin(const char *ip, uint8_t out[16]) {
    memset(out, 0, 16);
    if (!ip || ip[0] == '\0') return;

    struct in_addr v4;
    if (inet_pton(AF_INET, ip, &v4) == 1) {
        out[10] = 0xFF;
        out[11] = 0xFF;
        memcpy(out + 12, &v4, 4);
        return;
    }
    struct in6_addr v6;
    if (inet_pton(AF_INET6, ip, &v6) == 1) {
        memcpy(out, &v6, 16);
        return;
    }
    /* Fallback deterministic 128-bit hash for non-standard identifiers. */
    fnv128_string(ip, out);
}

static uint32_t hash_key(const uint8_t ip_bin[16], uint32_t rule_id) {
    uint32_t h = 2166136261U;
    for (int i = 0; i < 16; i++) {
        h ^= ip_bin[i];
        h *= 16777619U;
    }
    h ^= rule_id;
    h *= 16777619U;
    return h & (RL_SHARDS - 1);
}

/* Prefix match; trailing wildcard '*' behaves as prefix wildcard */
static int path_pattern_match(const char *pattern, const char *path) {
    if (!pattern || pattern[0] == '\0' || strcmp(pattern, "*") == 0) return 1;
    if (!path) return 0;

    size_t plen = strlen(pattern);
    if (plen > 0 && pattern[plen - 1] == '*') {
        size_t base = plen - 1;
        if (base == 0) return 1;
        if (base > 1 && pattern[base - 1] == '/') {
            if (strncmp(pattern, path, base - 1) == 0 &&
                (path[base - 1] == '/' || path[base - 1] == '\0' || path[base - 1] == '?')) {
                return 1;
            }
        }
        return strncmp(pattern, path, base) == 0;
    }
    return strcmp(pattern, path) == 0;
}

static uint32_t find_matching_rule(const char *host, const char *path,
                                   int *out_max_req, int *out_window) {
    *out_max_req = RL_DEFAULT_MAX_REQ;
    *out_window = RL_DEFAULT_WINDOW;
    uint32_t matched_id = 0;

    char norm_host[128];
    norm_host[0] = '\0';
    if (host && host[0] != '\0') {
        size_t len = strlen(host);
        if (host[0] == '[') {
            const char *rb = strchr(host, ']');
            if (rb) len = (size_t)(rb - host + 1);
        } else {
            const char *col = strchr(host, ':');
            if (col) len = (size_t)(col - host);
        }
        if (len >= sizeof(norm_host)) len = sizeof(norm_host) - 1;
        memcpy(norm_host, host, len);
        norm_host[len] = '\0';
    }

    uint64_t epoch = rl_rcu_read_lock();
    if (epoch == 0ULL) {
        *out_max_req = 0;
        return 0;
    }
    RlRuleTable *tbl = atomic_load_explicit(&g_active_rules, memory_order_acquire);
    if (!tbl) {
        rl_rcu_read_unlock(epoch);
        return 0;
    }

    for (int i = 0; i < tbl->count; i++) {
        if (!tbl->rules[i].active) continue;
        int host_ok = (tbl->rules[i].host[0] == '\0' ||
                       strcmp(tbl->rules[i].host, "*") == 0 ||
                       (norm_host[0] != '\0' && strcasecmp(tbl->rules[i].host, norm_host) == 0));
        if (!host_ok) continue;
        if (path_pattern_match(tbl->rules[i].path_pattern, path)) {
            *out_max_req = tbl->rules[i].max_req;
            *out_window = tbl->rules[i].window_sec;
            matched_id = (uint32_t)(i + 1);
            break;
        }
    }
    rl_rcu_read_unlock(epoch);
    return matched_id;
}

void arws_ratelimit_set_rule(const char *host, const char *path_pattern,
                             int max_req, int window_sec) {
    pthread_once(&g_rl_init_once, rl_locks_init);
    if (max_req <= 0) max_req = RL_DEFAULT_MAX_REQ;
    if (window_sec <= 0) window_sec = RL_DEFAULT_WINDOW;

    char norm_h[128];
    if (!host || host[0] == '\0') {
        snprintf(norm_h, sizeof(norm_h), "*");
    } else {
        size_t len = strlen(host);
        if (host[0] == '[') {
            const char *rb = strchr(host, ']');
            if (rb) len = (size_t)(rb - host + 1);
        } else {
            const char *col = strchr(host, ':');
            if (col) len = (size_t)(col - host);
        }
        if (len >= sizeof(norm_h)) len = sizeof(norm_h) - 1;
        for (size_t i = 0; i < len; i++) {
            char c = host[i];
            norm_h[i] = (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
        }
        norm_h[len] = '\0';
    }

    ar_mutex_lock(g_rules_lock);
    const char *h = norm_h;
    const char *p = path_pattern ? path_pattern : "*";

    RlRuleTable *old = atomic_load_explicit(&g_active_rules, memory_order_relaxed);
    RlRuleTable *next = (RlRuleTable *)ar_mem_alloc(sizeof(RlRuleTable));
    if (!next) {
        ar_mutex_unlock(g_rules_lock);
        return;
    }
    if (old) {
        *next = *old;
    } else {
        memset(next, 0, sizeof(*next));
    }

    int updated = 0;
    for (int i = 0; i < next->count; i++) {
        if (next->rules[i].active &&
            strcasecmp(next->rules[i].host, h) == 0 &&
            strcmp(next->rules[i].path_pattern, p) == 0) {
            next->rules[i].max_req = max_req;
            next->rules[i].window_sec = window_sec;
            updated = 1;
            break;
        }
    }

    if (!updated && next->count < RL_MAX_RULES) {
        RlRule *r = &next->rules[next->count++];
        snprintf(r->host, sizeof(r->host), "%s", h);
        snprintf(r->path_pattern, sizeof(r->path_pattern), "%s", p);
        r->max_req = max_req;
        r->window_sec = window_sec;
        r->active = 1;
    }

    RlRuleTable *prev = atomic_exchange_explicit(&g_active_rules, next, memory_order_acq_rel);
    ar_mutex_unlock(g_rules_lock);
    if (prev) {
        rl_rcu_synchronize();
        ar_mem_free(prev);
    }
}

static RlBucket *shard_find_or_evict(ArwsRlShard *shard, const uint8_t ip_bin[16],
                                     uint32_t rule_id, uint64_t now) {
    int empty_idx = -1;
    int lru_idx = -1;
    uint64_t min_used = UINT64_MAX;

    for (int i = 0; i < RL_SHARD_CAPACITY; i++) {
        RlBucket *b = &shard->entries[i];
        if (b->in_use) {
            if (b->rule_id == rule_id && memcmp(b->ip_bin, ip_bin, 16) == 0) {
                b->last_used = ++shard->lru_clock;
                return b;
            }
            if (b->blocked_until <= now && b->last_used < min_used) {
                min_used = b->last_used;
                lru_idx = i;
            }
        } else if (empty_idx < 0) {
            empty_idx = i;
        }
    }

    int target = (empty_idx >= 0) ? empty_idx : lru_idx;
    if (target < 0) {
        return NULL;
    }
    RlBucket *slot = &shard->entries[target];
    memset(slot, 0, sizeof(*slot));
    memcpy(slot->ip_bin, ip_bin, 16);
    slot->rule_id = rule_id;
    slot->window_start = now;
    slot->last_used = ++shard->lru_clock;
    slot->in_use = 1;
    return slot;
}

int arws_ratelimit_check(const char *ip, const char *host, const char *path) {
    /* Fail closed: an unknown/empty client identity must not bypass limits. */
    if (!ip || ip[0] == '\0') return 0;
    pthread_once(&g_rl_init_once, rl_locks_init);

    if (arws_ratelimit_is_blocked(ip)) {
        return 0;
    }

    int max_req = RL_DEFAULT_MAX_REQ;
    int window_sec = RL_DEFAULT_WINDOW;
    uint32_t rule_id = find_matching_rule(host, path, &max_req, &window_sec);
    if (max_req <= 0) {
        return 0;
    }

    uint8_t ip_bin[16];
    ip_to_bin(ip, ip_bin);
    uint32_t shard_idx = hash_key(ip_bin, rule_id);
    ArwsRlShard *shard = &g_shards[shard_idx];

    uint64_t now = (uint64_t)(ar_time_ms() / 1000ULL);
    int allowed = 1;

    ar_mutex_lock(shard->lock);
    RlBucket *b = shard_find_or_evict(shard, ip_bin, rule_id, now);

    if (!b) {
        allowed = 0;
    } else if (b->blocked_until > now) {
        allowed = 0;
    } else {
        if (now - b->window_start >= (uint64_t)window_sec) {
            b->window_start = now;
            b->count = 1;
        } else {
            if (b->count < UINT32_MAX) {
                b->count++;
            }
            if (b->count > (uint32_t)max_req) {
                allowed = 0;
            }
        }
    }
    ar_mutex_unlock(shard->lock);

    return allowed;
}

int arws_ratelimit_check_ip(const char *ip) {
    return arws_ratelimit_check(ip, "*", "*");
}

void arws_ratelimit_block_ip(const char *ip, int seconds) {
    if (!ip || ip[0] == '\0' || seconds <= 0) return;
    pthread_once(&g_rl_init_once, rl_locks_init);
    if (!g_shards[0].lock) return;

    uint8_t ip_bin[16];
    ip_to_bin(ip, ip_bin);
    uint32_t shard_idx = hash_key(ip_bin, 0U);
    ArwsRlShard *shard = &g_shards[shard_idx];

    uint64_t now = (uint64_t)(ar_time_ms() / 1000ULL);
    ar_mutex_lock(shard->lock);
    RlBucket *b = shard_find_or_evict(shard, ip_bin, 0U, now);
    if (b) {
        b->blocked_until = now + (uint64_t)seconds;
    }
    ar_mutex_unlock(shard->lock);
}

int arws_ratelimit_is_blocked(const char *ip) {
    /* Fail closed: no identity means "treat as blocked" rather than trusted. */
    if (!ip || ip[0] == '\0') return 1;
    pthread_once(&g_rl_init_once, rl_locks_init);
    if (!g_shards[0].lock) return 1;

    uint8_t ip_bin[16];
    ip_to_bin(ip, ip_bin);
    uint32_t shard_idx = hash_key(ip_bin, 0U);
    ArwsRlShard *shard = &g_shards[shard_idx];

    uint64_t now = (uint64_t)(ar_time_ms() / 1000ULL);
    int blocked = 0;

    ar_mutex_lock(shard->lock);
    for (int i = 0; i < RL_SHARD_CAPACITY; i++) {
        RlBucket *b = &shard->entries[i];
        if (b->in_use && b->rule_id == 0U && memcmp(b->ip_bin, ip_bin, 16) == 0) {
            if (b->blocked_until > now) {
                blocked = 1;
            }
            break;
        }
    }
    ar_mutex_unlock(shard->lock);

    return blocked;
}
