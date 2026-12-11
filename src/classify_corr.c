/* classify_corr.c
 * Implementation of the warm-path Sigma correlation engine, a dep-free
 * implementation.  See classify_corr.h for the contract.
 *
 * Design notes (design notes):
 *   - Per correlation: a bounded LRU map of group-key tuple -> group state.
 *     The LRU is an intrusive doubly-linked list threaded through the hash
 *     buckets (O(1) touch / evict), matching an
 *     popitem(last=False).
 *   - event_count: a per-group ring of monotonic timestamps; prune < window_start
 *     on every touch; fire when |events| satisfies the condition.
 *   - value_count: a per-group LRU map of distinct value -> latest ts; expire
 *     entries < window_start; cap the set at max_distinct (evict oldest); fire
 *     when |distinct| satisfies the condition.
 *   - temporal: per-base-rid latest in-window ts; fire when ALL base rids are
 *     present (any order).
 *   - temporal_ordered: for each step k, the in-window run that completed
 *     steps 0..k-1 with the latest anchor; a step-k hit advances that run, and
 *     a step-0 hit starts a new one; fire (and clear every run) at the end.
 *   - re-fire suppression: stay "lit" for one full window after a fire.
 *
 * Copyright 2026 Advens.
 * Author: Jeremie Jourdin <jeremie.jourdin@advens.fr>
 *
 * This file is part of libsigma.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *       -or-
 *       see LICENSE in the source distribution
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "classify_corr.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <math.h> /* isfinite for value_sum/avg numeric parse */
#if defined(__linux__)
    #include <sys/random.h>
#endif

/* Concurrency: the engine is safe for concurrent corr_on_event from
 * multiple caller threads.  Each correlation's group map is guarded by its own
 * corr_state_t.lock (workers on different correlations run in parallel); the
 * periodic sweep runs single-flight under sweep_lock.  The shared boundary
 * counters are not covered by any single per-state lock, so every tally is a
 * relaxed atomic add and every snapshot a relaxed atomic load.  corr_stats_t
 * stays a plain struct: the atomicity is in the access, not the type, so its
 * ABI is unchanged. */
#define CS_INC(sp, field) __atomic_fetch_add(&(sp)->field, 1u, __ATOMIC_RELAXED)

/* _REFIRE_SUPPRESS_FRACTION = 1.0 (one full window after a fire). */
#define CORR_REFIRE_FRACTION 1.0

#define CORR_DEFAULT_MAX_GROUPS 50000u
#define CORR_DEFAULT_MAX_DISTINCT 10000u
#define CORR_DEFAULT_MAX_EVENTS_PER_GROUP 4096u
#define CORR_DEFAULT_SWEEP_INTERVAL_S 30.0
/* beaconing bucketed-mode ceiling: bounds the per-group histogram (nb * 8 bytes)
 * and the per-event window scan (nb iterations). 1024 covers 7 days at ~10-min
 * buckets; the warm detector uses 168 (7 days hourly). */
#define CORR_BEACON_MAX_BUCKETS 1024
#define CORR_WM_CAP 32 /* temporal_ordered pending events under watermark slack */
#define CORR_RING_MIN 8u /* first ring allocation; doubles up to max_events_per_group */
#define CORR_TIERS 8u /* eviction tiers: floor(log2(recent hits)), the last one open */

/* ============================================================================
 * tier_for_correlation + tier helpers
 * ========================================================================== */
const char* corr_tier_name(corr_tier_t t) {
    return (t == CORR_TIER_STRONG) ? "strong" : "weak";
}

double corr_tier_weight(corr_tier_t t) {
    /* activation weights. */
    return (t == CORR_TIER_STRONG) ? 0.6 : 0.3;
}

static int str_ieq(const char* a, const char* b) {
    /* ASCII case-insensitive equality (level strings are ASCII tokens). */
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a, cb = (unsigned char)*b;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb) return 0;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

corr_tier_t corr_tier_for(corr_type_t type, const char* level) {
    if (type == CORR_TEMPORAL || type == CORR_TEMPORAL_ORDERED || type == CORR_BEACONING)
        return CORR_TIER_STRONG; /* a periodic pattern is a strong temporal signal */
    /* event_count / value_count: STRONG iff level high|critical, else WEAK. */
    const char* lvl = (level && *level) ? level : "medium";
    if (str_ieq(lvl, "high") || str_ieq(lvl, "critical")) return CORR_TIER_STRONG;
    return CORR_TIER_WEAK;
}

corr_caps_t corr_caps_default(void) {
    corr_caps_t c;
    c.max_groups = CORR_DEFAULT_MAX_GROUPS;
    c.max_distinct = CORR_DEFAULT_MAX_DISTINCT;
    c.max_events_per_group = CORR_DEFAULT_MAX_EVENTS_PER_GROUP;
    c.sweep_interval_s = CORR_DEFAULT_SWEEP_INTERVAL_S;
    c.event_time_ordering = 0;
    c.watermark_s = 0.0;
    return c;
}

/* ============================================================================
 * Keyed hash for group keys and distinct values: SipHash-1-3 under a random
 * per-process key. Both tables bucket on the low bits of the hash; with an
 * unkeyed hash a sender can build keys offline that share those bits and turn
 * every lookup into a chain walk under the correlation lock. The owner hash
 * (corr_owner_index) is a different use and stays unkeyed: peers must agree.
 * ========================================================================== */
#ifndef CORR_SIP_C_ROUNDS
    #define CORR_SIP_C_ROUNDS 1
#endif
#ifndef CORR_SIP_D_ROUNDS
    #define CORR_SIP_D_ROUNDS 3
#endif

static uint64_t g_hkey[2];
static pthread_once_t g_hkey_once = PTHREAD_ONCE_INIT;

static void hkey_init(void) {
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(g_hkey, sizeof(g_hkey));
    return;
#else
    #if defined(__linux__)
    if (getrandom(g_hkey, sizeof(g_hkey), 0) == (ssize_t)sizeof(g_hkey)) return;
    #endif
    /* No entropy source, or WASI, where the module takes no random_get import
     * so its host interface stays the same: the clock still varies the key
     * across hosts and restarts. */
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    g_hkey[0] = (uint64_t)ts.tv_nsec * 0x9E3779B97F4A7C15ull ^ (uint64_t)(uintptr_t)&g_hkey;
    g_hkey[1] = (uint64_t)ts.tv_sec * 0xC2B2AE3D27D4EB4Full ^ (uint64_t)(uintptr_t)&ts;
#endif
}

typedef struct {
    uint64_t v0, v1, v2, v3;
    uint64_t tail; /* pending bytes, little-endian */
    uint64_t len; /* bytes absorbed */
} sip_t;

/* The observed field is an int64: an aggregate outside its range saturates,
 * and NaN reads 0. A plain cast of an out-of-range double is undefined. */
static int64_t observed_i64(double v) {
    if (v != v) return 0;
    if (v >= 9223372036854775808.0) return INT64_MAX;
    if (v < -9223372036854775808.0) return INT64_MIN;
    return (int64_t)v;
}

#define SIP_ROTL(x, b) (uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))
#define SIP_ROUND(s)                     \
    do {                                 \
        (s)->v0 += (s)->v1;              \
        (s)->v1 = SIP_ROTL((s)->v1, 13); \
        (s)->v1 ^= (s)->v0;              \
        (s)->v0 = SIP_ROTL((s)->v0, 32); \
        (s)->v2 += (s)->v3;              \
        (s)->v3 = SIP_ROTL((s)->v3, 16); \
        (s)->v3 ^= (s)->v2;              \
        (s)->v0 += (s)->v3;              \
        (s)->v3 = SIP_ROTL((s)->v3, 21); \
        (s)->v3 ^= (s)->v0;              \
        (s)->v2 += (s)->v1;              \
        (s)->v1 = SIP_ROTL((s)->v1, 17); \
        (s)->v1 ^= (s)->v2;              \
        (s)->v2 = SIP_ROTL((s)->v2, 32); \
    } while (0)

static inline void sip_init(sip_t* s) {
    pthread_once(&g_hkey_once, hkey_init);
    s->v0 = 0x736f6d6570736575ull ^ g_hkey[0];
    s->v1 = 0x646f72616e646f6dull ^ g_hkey[1];
    s->v2 = 0x6c7967656e657261ull ^ g_hkey[0];
    s->v3 = 0x7465646279746573ull ^ g_hkey[1];
    s->tail = 0;
    s->len = 0;
}

static inline void sip_block(sip_t* s, uint64_t m) {
    s->v3 ^= m;
    for (int i = 0; i < CORR_SIP_C_ROUNDS; i++) SIP_ROUND(s);
    s->v0 ^= m;
}

static inline uint64_t sip_le64(const unsigned char* p) {
    uint64_t m;
    memcpy(&m, p, 8);
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    m = __builtin_bswap64(m);
#endif
    return m;
}

static void sip_update(sip_t* s, const void* data, size_t n) {
    const unsigned char* p = (const unsigned char*)data;
    unsigned fill = (unsigned)(s->len & 7u);
    s->len += n;
    if (fill) {
        while (n > 0 && fill < 8) {
            s->tail |= (uint64_t)*p++ << (8u * fill++);
            n--;
        }
        if (fill < 8) return;
        sip_block(s, s->tail);
        s->tail = 0;
    }
    for (; n >= 8; p += 8, n -= 8) sip_block(s, sip_le64(p));
    for (size_t i = 0; i < n; i++) s->tail |= (uint64_t)p[i] << (8u * i);
}

static uint64_t sip_final(sip_t* s) {
    sip_block(s, s->tail | (s->len << 56));
    s->v2 ^= 0xff;
    for (int i = 0; i < CORR_SIP_D_ROUNDS; i++) SIP_ROUND(s);
    return s->v0 ^ s->v1 ^ s->v2 ^ s->v3;
}

static uint64_t corr_hash(const void* data, size_t len) {
    sip_t s;
    sip_init(&s);
    sip_update(&s, data, len);
    return sip_final(&s);
}

/* Hash a group-key tuple: each value's bytes + a NUL separator so that
 * ("ab","c") and ("a","bc") differ. NULL components are impossible here (a
 * missing group-by field makes the whole event skip the correlation). */
static uint64_t hash_group_key(const char* const* vals, size_t n) {
    static const unsigned char sep = 0;
    sip_t s;
    sip_init(&s);
    for (size_t i = 0; i < n; i++) {
        sip_update(&s, vals[i], strlen(vals[i]));
        sip_update(&s, &sep, 1);
    }
    return sip_final(&s);
}

/* A group-key or distinct value as the engine stores it. Event fields are
 * sender-controlled, so a stored copy keeps at most CORR_VALUE_KEEP bytes. A
 * longer value keeps its first CORR_VALUE_KEEP bytes, its length, and the keyed
 * hash of all its bytes, and two values are equal when all three match. The
 * hash key is random per process, so a sender cannot pick a long value that
 * collides with another one. */
#define CORR_VALUE_KEEP 256

typedef struct {
    char* p; /* min(len, CORR_VALUE_KEEP) bytes, NUL-terminated */
    size_t len; /* length of the original value */
    uint64_t h; /* corr_hash of the original value when len > CORR_VALUE_KEEP */
} sval_t;

static int sval_set(sval_t* s, const char* v, size_t len, uint64_t h) {
    const size_t keep = len < CORR_VALUE_KEEP ? len : CORR_VALUE_KEEP;
    s->p = malloc(keep + 1);
    if (!s->p) return -1;
    memcpy(s->p, v, keep);
    s->p[keep] = '\0';
    s->len = len;
    s->h = len > CORR_VALUE_KEEP ? h : 0;
    return 0;
}

/* h is corr_hash(v, len), or 0 when len <= CORR_VALUE_KEEP. */
static int sval_eq(const sval_t* s, const char* v, size_t len, uint64_t h) {
    if (s->len != len) return 0;
    if (len > CORR_VALUE_KEEP && s->h != h) return 0;
    return memcmp(s->p, v, len < CORR_VALUE_KEEP ? len : CORR_VALUE_KEEP) == 0;
}

/* Bytes allocated for the stored copy. */
static size_t sval_bytes(const sval_t* s) {
    return (s->len < CORR_VALUE_KEEP ? s->len : CORR_VALUE_KEEP) + 1;
}

static uint64_t sval_hash(const char* v, size_t len) {
    return len > CORR_VALUE_KEEP ? corr_hash(v, len) : 0;
}

static int group_key_eq(const sval_t* a, const char* const* b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        const size_t len = strlen(b[i]);
        if (!sval_eq(&a[i], b[i], len, sval_hash(b[i], len))) return 0;
    }
    return 1;
}

/* ============================================================================
 * Distinct-value LRU set (value_count).  Open-chained hash + intrusive LRU.
 * ========================================================================== */
typedef struct dval {
    sval_t val; /* bounded copy */
    double ts; /* latest monotonic ts seen */
    uint64_t h;
    struct dval* hnext; /* hash chain */
    struct dval *lru_prev, *lru_next; /* LRU list (head = oldest, tail = newest) */
} dval_t;

typedef struct {
    dval_t** buckets;
    uint32_t n_buckets;
    uint32_t count;
    size_t bytes; /* entries and their stored values */
    dval_t *lru_head, *lru_tail; /* last-seen order: head = oldest ts, tail = newest */
} dset_t;

/* ============================================================================
 * Per-group sliding-window state (one group-key tuple of one correlation).
 * ========================================================================== */
#define CORR_MAX_SEEN_RULES 64 /* temporal: distinct base rids tracked / group */

typedef struct group group_t;

/* beaconing bucketed mode: one activity bucket. slot = bucket_index % n_buckets;
 * the slot holds `epoch` (that bucket index) and how many events landed in it.
 * A window of n_buckets consecutive epochs maps 1:1 onto the slots, so the most
 * recent n_buckets buckets never alias — a stale slot (epoch != the queried one)
 * simply reads as inactive. */
typedef struct {
    uint32_t epoch; /* bucket index = floor(ts / bucket_secs); 0 == never written */
    uint32_t count; /* events in this bucket (>= 1 once written) */
} beacon_bucket_t;

struct group {
    sval_t* key; /* bounded copies of the group-by VALUES (n_group_by) */
    size_t n_key;

    /* event_count / value / beaconing raw: ring of event times. Allocated on
     * the first push, doubled up to ev_max, then the oldest is overwritten. */
    double* ev_ts;
    uint32_t ev_cap; /* allocated slots, 0 until the first push */
    uint32_t ev_max; /* max_events_per_group */
    uint32_t ev_head; /* index of oldest */
    uint32_t ev_len;

    /* beaconing (bucketed / long-horizon mode, rule.beacon_n_buckets > 0): a
     * compact activity histogram over the window, lazily allocated on the first
     * bucketed-beacon event so only those groups pay. */
    beacon_bucket_t* bbuckets;
    uint32_t bb_cap; /* == rule.beacon_n_buckets when allocated */

    /* value_sum / value_avg: numeric value_field per event, PARALLEL to ev_ts
     * (same head/len/cap indexing, so ev_prune / overwrite move it in lockstep).
     * Lazily allocated on the first sum/avg push, so only those groups pay. */
    double* ev_val;
    /* Running sum of ev_val, compensated (Neumaier): ev_sum + ev_sum_c. Pushes,
     * overwrites and prunes update it; past a few ring lengths of updates the
     * next read recounts it exactly, so rounding does not drift. */
    double ev_sum, ev_sum_c;
    uint32_t ev_sum_ops;

    /* value_count distinct set. */
    dset_t distinct;

    /* temporal: per base rid latest in-window ts, allocated on the first
     * recorded rid (only temporal and conditioned temporal_ordered use it). */
    struct seen_tab {
        uint32_t rid[CORR_MAX_SEEN_RULES];
        double ts[CORR_MAX_SEEN_RULES];
    }* seen;
    uint32_t n_seen;

    /* temporal_ordered: run[k] completed steps 0..k (n-1 entries, lazily
     * allocated). anchor is the step-0 time, last the time of step k. */
    struct ord_run {
        double anchor, last;
    }* ord;
    /* temporal_ordered under a watermark: a scratch copy of ord the buffered
     * hits are replayed on, so a complete sequence fires without waiting for a
     * later event of the group. Allocated with the watermark buffer. */
    struct ord_run* ord_tmp;

    double last_update;
    double fired_until; /* re-fire suppression deadline */

    /* A remote COUNT/SUM/SEEN/DISTINCT merged. Partials go into the same ring,
     * seen set and distinct set as local events, so they age with the window. */
    uint8_t merge_remote;

    /* temporal_ordered watermark buffer (event-time slack), CORR_WM_CAP
     * entries allocated on the first buffered hit. */
    struct wm_ent {
        double ts;
        uint32_t rid;
    }* wm;
    uint32_t wm_n;
    double wm_max_ts;

    /* Progress for eviction: hits credited since hits_since, halved for each
     * whole window that passes, and the tier they give (see group_credit). */
    uint32_t hits;
    uint8_t tier;
    double hits_since;

    size_t bytes; /* charged to the engine, see cstate_settle */
    size_t fixed_bytes; /* the struct, key array and stored keys */

    uint64_t h;
    group_t* hnext; /* hash chain */
    group_t *lru_prev, *lru_next; /* LRU list of its tier (head = LRU oldest) */
};

/* ============================================================================
 * Per-correlation bounded group map.
 * ========================================================================== */
typedef struct {
    const corr_rule_t* rule;
    group_t** buckets;
    uint32_t n_buckets;
    uint32_t count;
    /* One LRU list per progress tier (head = least recently used). A full map
     * evicts from the lowest non-empty tier. */
    group_t* lru_head[CORR_TIERS];
    group_t* lru_tail[CORR_TIERS];
    uint32_t tier_mask; /* bit t set while tier t is non-empty */
    size_t bytes; /* its groups and bucket table, under lock */
    pthread_mutex_t lock; /* guards this correlation's group map and scratch */
    /* value_percentile / median only: sort copy of a group's ring. */
    double* scratch;
    uint32_t scratch_cap;
} corr_state_t;

/* Index entry: base rid -> list of correlation indices that watch it. */
typedef struct rid_watch {
    uint32_t rid;
    uint32_t* corr_idx; /* indices into engine->states */
    uint32_t n;
    uint32_t cap;
    struct rid_watch* next; /* hash chain */
} rid_watch_t;

struct corr_engine {
    corr_state_t* states;
    size_t n_states;

    corr_caps_t caps;
    double last_sweep;
    int sweep_seen; /* last_sweep initialised on first event */
    pthread_mutex_t sweep_lock; /* single-flight periodic sweep; guards last_sweep/sweep_seen */

    /* rid -> watching correlations index (hash table).  Read-only after
     * corr_engine_new, so it needs no lock on the hot path. */
    rid_watch_t** rid_buckets;
    uint32_t n_rid_buckets;

    /* Observable boundary counters (relaxed-atomic; see CS_INC). */
    corr_stats_t stats;

    /* Receive clock (corr_engine_set_clock), set before the engine is shared. */
    corr_clock_fn clock_fn;
    void* clock_ctx;
    double max_ahead_s, max_behind_s;
    uint64_t ts_nonfinite, ts_ahead, ts_behind; /* relaxed-atomic */
    uint64_t groups_evicted_progress; /* relaxed-atomic */

    /* Memory budget (corr_engine_set_memory), set before the engine is shared.
     * bytes is the sum of every state's bytes. */
    size_t max_bytes, reserve_bytes;
    size_t bytes; /* relaxed-atomic */
    uint64_t groups_evicted_memory; /* relaxed-atomic */
};

/* ---- small helpers ----------------------------------------------------- */

static uint32_t next_pow2(uint32_t v) {
    if (v < 8) return 8;
    v--;
    v |= v >> 1;
    v |= v >> 2;
    v |= v >> 4;
    v |= v >> 8;
    v |= v >> 16;
    v++;
    return v;
}

/* ============================================================================
 * dset (distinct value LRU) operations.
 * ========================================================================== */
static int dset_init(dset_t* d) {
    d->n_buckets = 16;
    d->count = 0;
    d->lru_head = d->lru_tail = NULL;
    d->buckets = calloc(d->n_buckets, sizeof(*d->buckets));
    return d->buckets ? 0 : -1;
}

static void dset_unlink_lru(dset_t* d, dval_t* e) {
    if (e->lru_prev)
        e->lru_prev->lru_next = e->lru_next;
    else
        d->lru_head = e->lru_next;
    if (e->lru_next)
        e->lru_next->lru_prev = e->lru_prev;
    else
        d->lru_tail = e->lru_prev;
    e->lru_prev = e->lru_next = NULL;
}

/* Insert e in last-seen order: the list runs from the oldest ts (head) to the
 * newest (tail). Event times arrive almost in order, so the walk from the
 * tail is short. */
static void dset_insert_by_ts(dset_t* d, dval_t* e) {
    dval_t* at = d->lru_tail;
    while (at != NULL && at->ts > e->ts) at = at->lru_prev;
    e->lru_prev = at;
    e->lru_next = at ? at->lru_next : d->lru_head;
    if (e->lru_next)
        e->lru_next->lru_prev = e;
    else
        d->lru_tail = e;
    if (at)
        at->lru_next = e;
    else
        d->lru_head = e;
}

static void dset_remove(dset_t* d, dval_t* e) {
    uint32_t b = (uint32_t)(e->h & (d->n_buckets - 1));
    dval_t** pp = &d->buckets[b];
    while (*pp && *pp != e) pp = &(*pp)->hnext;
    if (*pp) *pp = e->hnext;
    dset_unlink_lru(d, e);
    d->count--;
    d->bytes -= sizeof(*e) + sval_bytes(&e->val);
    free(e->val.p);
    free(e);
}

static dval_t* dset_find(dset_t* d, const char* val, size_t len, uint64_t h) {
    uint32_t b = (uint32_t)(h & (d->n_buckets - 1));
    for (dval_t* e = d->buckets[b]; e; e = e->hnext)
        if (e->h == h && sval_eq(&e->val, val, len, h)) return e;
    return NULL;
}

static int dset_grow(dset_t* d) {
    uint32_t nn = d->n_buckets << 1;
    dval_t** nb = calloc(nn, sizeof(*nb));
    if (!nb) return -1;
    for (uint32_t i = 0; i < d->n_buckets; i++) {
        dval_t* e = d->buckets[i];
        while (e) {
            dval_t* nx = e->hnext;
            uint32_t b = (uint32_t)(e->h & (nn - 1));
            e->hnext = nb[b];
            nb[b] = e;
            e = nx;
        }
    }
    free(d->buckets);
    d->buckets = nb;
    d->n_buckets = nn;
    return 0;
}

/* Expire distinct values older than window_start, observe `val`, enforce the
 * max_distinct cap (evict the oldest), return the resulting distinct count.
 * The list is kept in last-seen order, so expiry stops at the first value
 * still in the window instead of walking every value per event. */
static uint32_t dset_observe(
    dset_t* d, const char* val, double ts, double window_start, uint32_t max_distinct, corr_stats_t* stats) {
    while (d->lru_head != NULL && d->lru_head->ts < window_start) dset_remove(d, d->lru_head);

    if (d->buckets == NULL && dset_init(d) != 0) {
        if (stats) CS_INC(stats, oom_dropped);
        return d->count;
    }
    size_t len = strlen(val);
    uint64_t h = corr_hash(val, len);
    dval_t* hit = dset_find(d, val, len, h);
    if (hit) {
        /* last seen: an event older than the value's last sighting does not
         * make it expire sooner */
        if (ts > hit->ts) {
            hit->ts = ts;
            dset_unlink_lru(d, hit);
            dset_insert_by_ts(d, hit);
        }
        return d->count;
    }
    if (d->count >= max_distinct) {
        /* Cap hit: evict the value seen longest ago, admit the new one. */
        if (d->lru_head) {
            dset_remove(d, d->lru_head);
            if (stats) CS_INC(stats, distinct_evicted);
        }
    }
    if (d->count + 1 > (d->n_buckets * 3) / 4) (void)dset_grow(d); /* soft-fail: stays correct, just more collisions */

    dval_t* ne = calloc(1, sizeof(*ne));
    if (!ne) {
        if (stats) CS_INC(stats, oom_dropped);
        return d->count; /* OOM: count stays, threshold may have fired */
    }
    if (sval_set(&ne->val, val, len, h) != 0) {
        free(ne);
        if (stats) CS_INC(stats, oom_dropped);
        return d->count;
    }
    ne->ts = ts;
    ne->h = h;
    uint32_t b = (uint32_t)(h & (d->n_buckets - 1));
    ne->hnext = d->buckets[b];
    d->buckets[b] = ne;
    dset_insert_by_ts(d, ne);
    d->count++;
    d->bytes += sizeof(*ne) + sval_bytes(&ne->val);
    return d->count;
}

static void dset_free(dset_t* d) {
    if (d->buckets) {
        for (uint32_t i = 0; i < d->n_buckets; i++) {
            dval_t* e = d->buckets[i];
            while (e) {
                dval_t* nx = e->hnext;
                free(e->val.p);
                free(e);
                e = nx;
            }
        }
        free(d->buckets);
    }
    d->buckets = NULL;
    d->n_buckets = d->count = 0;
    d->bytes = 0;
    d->lru_head = d->lru_tail = NULL;
}

/* ============================================================================
 * group lifecycle.
 * ========================================================================== */
static void group_free(group_t* g) {
    if (!g) return;
    if (g->key) {
        for (size_t i = 0; i < g->n_key; i++) free(g->key[i].p);
        free(g->key);
    }
    free(g->ev_ts);
    free(g->ev_val); /* NULL unless this was a value_sum/avg group */
    free(g->bbuckets); /* NULL unless this was a bucketed-beaconing group */
    free(g->ord); /* NULL unless this was a temporal_ordered group */
    free(g->ord_tmp);
    free(g->seen);
    free(g->wm);
    dset_free(&g->distinct);
    free(g);
}

static group_t* group_new(const char* const* vals, size_t n, uint64_t h, uint32_t ev_cap) {
    group_t* g = calloc(1, sizeof(*g));
    if (!g) return NULL;
    g->h = h;
    g->n_key = n;
    if (n > 0) {
        g->key = calloc(n, sizeof(*g->key));
        if (!g->key) {
            group_free(g);
            return NULL;
        }
        for (size_t i = 0; i < n; i++) {
            const size_t len = strlen(vals[i]);
            if (sval_set(&g->key[i], vals[i], len, sval_hash(vals[i], len)) != 0) {
                group_free(g);
                return NULL;
            }
        }
    }
    g->fixed_bytes = sizeof(*g) + n * sizeof(*g->key);
    for (size_t i = 0; i < n; i++) g->fixed_bytes += sval_bytes(&g->key[i]);
    /* The ring and the distinct set are allocated by the types that use them,
     * on first use. */
    g->ev_max = ev_cap ? ev_cap : 1;
    return g;
}

/* temporal_ordered: the steps of the sequence. */
static size_t ord_steps(const corr_rule_t* r) {
    return (r->ordered_rule_ids && r->n_ordered_rule_ids) ? r->n_ordered_rule_ids : r->n_base_rule_ids;
}

/* Bytes the group holds: what corr_engine_set_memory counts. */
static size_t group_bytes(const corr_rule_t* r, const group_t* g) {
    size_t b = g->fixed_bytes + (size_t)g->ev_cap * sizeof(double) * (g->ev_val ? 2u : 1u);
    b += (size_t)g->bb_cap * sizeof(beacon_bucket_t);
    if (g->seen) b += sizeof(*g->seen);
    if (g->ord) b += sizeof(*g->ord) * (ord_steps(r) - 1);
    if (g->ord_tmp) b += sizeof(*g->ord_tmp) * (ord_steps(r) - 1);
    if (g->wm) b += sizeof(*g->wm) * CORR_WM_CAP;
    if (g->distinct.buckets) b += g->distinct.n_buckets * sizeof(*g->distinct.buckets) + g->distinct.bytes;
    return b;
}

static void mem_charge(corr_engine_t* e, corr_state_t* st, size_t n) {
    st->bytes += n;
    __atomic_fetch_add(&e->bytes, n, __ATOMIC_RELAXED);
}

static void mem_release(corr_engine_t* e, corr_state_t* st, size_t n) {
    st->bytes -= n;
    __atomic_fetch_sub(&e->bytes, n, __ATOMIC_RELAXED);
}

/* ============================================================================
 * corr_state (per-correlation bounded LRU group map).
 * ========================================================================== */
static void cstate_unlink_lru(corr_state_t* st, group_t* g) {
    const unsigned t = g->tier;
    if (g->lru_prev)
        g->lru_prev->lru_next = g->lru_next;
    else
        st->lru_head[t] = g->lru_next;
    if (g->lru_next)
        g->lru_next->lru_prev = g->lru_prev;
    else
        st->lru_tail[t] = g->lru_prev;
    if (!st->lru_head[t]) st->tier_mask &= ~(1u << t);
    g->lru_prev = g->lru_next = NULL;
}

static void cstate_push_mru(corr_state_t* st, group_t* g) {
    const unsigned t = g->tier;
    g->lru_prev = st->lru_tail[t];
    g->lru_next = NULL;
    if (st->lru_tail[t])
        st->lru_tail[t]->lru_next = g;
    else
        st->lru_head[t] = g;
    st->lru_tail[t] = g;
    st->tier_mask |= 1u << t;
}

static void cstate_reset_lru(corr_state_t* st) {
    for (unsigned t = 0; t < CORR_TIERS; t++) st->lru_head[t] = st->lru_tail[t] = NULL;
    st->tier_mask = 0;
}

/* Credit n hits at ts and set the group's tier to floor(log2(hits)), capped.
 * Hits halve for each whole window since hits_since, so the tier follows the
 * recent rate and not the lifetime total. The group must be unlinked. */
static void group_credit(group_t* g, uint32_t n, double ts, double window) {
    if (g->hits == 0) {
        g->hits_since = ts;
    } else if (ts - g->hits_since >= window) {
        const double k = floor((ts - g->hits_since) / window);
        g->hits = k >= 32.0 ? 0u : g->hits >> (unsigned)k;
        g->hits_since = ts;
    }
    g->hits = g->hits > UINT32_MAX - n ? UINT32_MAX : g->hits + n;
    const unsigned t = 31u - (unsigned)__builtin_clz(g->hits | 1u);
    g->tier = (uint8_t)(t < CORR_TIERS ? t : CORR_TIERS - 1u);
}

static void cstate_remove(corr_engine_t* e, corr_state_t* st, group_t* g) {
    uint32_t b = (uint32_t)(g->h & (st->n_buckets - 1));
    group_t** pp = &st->buckets[b];
    while (*pp && *pp != g) pp = &(*pp)->hnext;
    if (*pp) *pp = g->hnext;
    cstate_unlink_lru(st, g);
    st->count--;
    mem_release(e, st, g->bytes);
    group_free(g);
}

/* The least recently used group of the lowest tier, other than keep. */
static group_t* cstate_victim(const corr_state_t* st, const group_t* keep) {
    for (uint32_t m = st->tier_mask; m; m &= m - 1) {
        group_t* g = st->lru_head[__builtin_ctz(m)];
        if (g == keep) g = g->lru_next;
        if (g) return g;
    }
    return NULL;
}

/* Over budget, a correlation above its reserve evicts its own groups, lowest
 * tier first, until the engine is back under budget or it is at its reserve.
 * Only the correlation's own lock is held, and one below its reserve is never
 * trimmed, so a flood on one correlation cannot evict another's groups. */
static void cstate_trim(corr_engine_t* e, corr_state_t* st, const group_t* keep) {
    if (e->max_bytes == 0) return;
    while (st->bytes > e->reserve_bytes && __atomic_load_n(&e->bytes, __ATOMIC_RELAXED) > e->max_bytes) {
        group_t* v = cstate_victim(st, keep);
        if (!v) return;
        cstate_remove(e, st, v);
        CS_INC(e, groups_evicted_memory);
    }
}

/* Charge g's change in size since the last call, then trim. Every path that
 * created or changed g calls this before it drops st->lock. */
static void cstate_settle(corr_engine_t* e, corr_state_t* st, group_t* g) {
    const size_t b = group_bytes(st->rule, g);
    if (b > g->bytes)
        mem_charge(e, st, b - g->bytes);
    else if (b < g->bytes)
        mem_release(e, st, g->bytes - b);
    g->bytes = b;
    cstate_trim(e, st, g);
}

static void cstate_unlock(corr_engine_t* e, corr_state_t* st, group_t* g) {
    cstate_settle(e, st, g);
    pthread_mutex_unlock(&st->lock);
}

static int cstate_grow(corr_engine_t* e, corr_state_t* st) {
    uint32_t nn = st->n_buckets << 1;
    group_t** nb = calloc(nn, sizeof(*nb));
    if (!nb) return -1;
    for (uint32_t i = 0; i < st->n_buckets; i++) {
        group_t* g = st->buckets[i];
        while (g) {
            group_t* nx = g->hnext;
            uint32_t b = (uint32_t)(g->h & (nn - 1));
            g->hnext = nb[b];
            nb[b] = g;
            g = nx;
        }
    }
    free(st->buckets);
    mem_charge(e, st, (size_t)(nn - st->n_buckets) * sizeof(*nb));
    st->buckets = nb;
    st->n_buckets = nn;
    return 0;
}

/* Get-or-create the group for `vals`, credit it `hits` at ts and mark it most
 * recently used in its tier. At capacity a new group evicts the least recently
 * used group of the lowest tier, so creating groups pushes out other groups
 * with as little progress, never one closer to firing while those remain. */
static group_t* cstate_get_or_create(
    corr_engine_t* e, corr_state_t* st, const char* const* vals, size_t n, uint32_t hits, double ts) {
    const double window = (double)st->rule->timespan_s;
    uint64_t h = hash_group_key(vals, n);
    uint32_t b = (uint32_t)(h & (st->n_buckets - 1));
    for (group_t* g = st->buckets[b]; g; g = g->hnext) {
        if (g->h == h && g->n_key == n && group_key_eq(g->key, vals, n)) {
            cstate_unlink_lru(st, g);
            group_credit(g, hits, ts, window);
            cstate_push_mru(st, g);
            return g;
        }
    }
    if (st->count >= e->caps.max_groups && st->tier_mask) {
        const unsigned t = (unsigned)__builtin_ctz(st->tier_mask);
        cstate_remove(e, st, st->lru_head[t]);
        CS_INC(&e->stats, groups_evicted);
        if (t > 0) CS_INC(e, groups_evicted_progress);
    }

    if (st->count + 1 > (st->n_buckets * 3) / 4) {
        (void)cstate_grow(e, st);
        b = (uint32_t)(h & (st->n_buckets - 1));
    }
    group_t* g = group_new(vals, n, h, e->caps.max_events_per_group);
    if (!g) return NULL;
    group_credit(g, hits, ts, window);
    g->hnext = st->buckets[b];
    st->buckets[b] = g;
    cstate_push_mru(st, g);
    st->count++;
    return g;
}

/* Drop groups whose last_update < horizon (the periodic sweep). */
static void cstate_drop_expired(corr_engine_t* e, corr_state_t* st, double horizon) {
    /* Walk every tier; a group's last_update is its newest event time (a
     * late event does not lower it), not recency, so
     * scan all (bounded by max_groups). Snapshot-free deletion is safe because
     * cstate_remove only touches the node + its neighbours in its own tier. */
    for (unsigned t = 0; t < CORR_TIERS; t++) {
        group_t* g = st->lru_head[t];
        while (g) {
            group_t* nx = g->lru_next;
            if (g->last_update < horizon) cstate_remove(e, st, g);
            g = nx;
        }
    }
}

static void cstate_free(corr_state_t* st) {
    if (st->buckets) {
        for (uint32_t i = 0; i < st->n_buckets; i++) {
            group_t* g = st->buckets[i];
            while (g) {
                group_t* nx = g->hnext;
                group_free(g);
                g = nx;
            }
        }
        free(st->buckets);
    }
    free(st->scratch);
    st->scratch = NULL;
    st->scratch_cap = 0;
    st->buckets = NULL;
    st->n_buckets = st->count = 0;
    cstate_reset_lru(st);
    pthread_mutex_destroy(&st->lock);
}

/* ============================================================================
 * rid index.
 * ========================================================================== */
static void rid_index_add(corr_engine_t* e, uint32_t rid, uint32_t corr_idx) {
    uint32_t b = (uint32_t)(rid & (e->n_rid_buckets - 1));
    rid_watch_t* w = e->rid_buckets[b];
    while (w && w->rid != rid) w = w->next;
    if (!w) {
        w = calloc(1, sizeof(*w));
        if (!w) {
            CS_INC(&e->stats, oom_dropped);
            return; /* soft-fail: this correlation just won't be indexed */
        }
        w->rid = rid;
        w->cap = 4;
        w->corr_idx = malloc(sizeof(uint32_t) * w->cap);
        if (!w->corr_idx) {
            free(w);
            CS_INC(&e->stats, oom_dropped);
            return;
        }
        w->next = e->rid_buckets[b];
        e->rid_buckets[b] = w;
    }
    /* dedup: a correlation listing the same rid twice indexes once. */
    for (uint32_t i = 0; i < w->n; i++)
        if (w->corr_idx[i] == corr_idx) return;
    if (w->n == w->cap) {
        uint32_t nc = w->cap * 2;
        uint32_t* np = realloc(w->corr_idx, sizeof(uint32_t) * nc);
        if (!np) {
            CS_INC(&e->stats, oom_dropped);
            return;
        }
        w->corr_idx = np;
        w->cap = nc;
    }
    w->corr_idx[w->n++] = corr_idx;
}

static const rid_watch_t* rid_index_find(const corr_engine_t* e, uint32_t rid) {
    uint32_t b = (uint32_t)(rid & (e->n_rid_buckets - 1));
    for (const rid_watch_t* w = e->rid_buckets[b]; w; w = w->next)
        if (w->rid == rid) return w;
    return NULL;
}

/* Sigma correlation aliases: the same group-by slot can be a different
 * field on events matched by different base rules. */
static const char* const* corr_group_fields(const corr_rule_t* r, uint32_t rid) {
    if (r->alias_group_by != NULL && r->n_alias_group_by == r->n_base_rule_ids && r->base_rule_ids != NULL) {
        for (size_t i = 0; i < r->n_base_rule_ids; i++) {
            if (r->base_rule_ids[i] == rid && r->alias_group_by[i] != NULL) return r->alias_group_by[i];
        }
    }
    return r->group_by;
}

/* ============================================================================
 * rule validation (skip rules match the corr_format loader).
 * ========================================================================== */
static int rule_valid(const corr_rule_t* r) {
    if (r->id == NULL || r->id[0] == '\0') return 0;
    if (r->type < 0 || r->type >= CORR_TYPE__MAX) return 0;
    if (r->base_rule_ids == NULL || r->n_base_rule_ids == 0) return 0;
    if (r->timespan_s <= 0) return 0;
    if (r->n_group_by > CORR_MAX_GROUP_FIELDS) return 0;
    if (r->n_alias_group_by != 0 && r->n_alias_group_by != r->n_base_rule_ids) return 0;
    /* value_count / value_sum / value_avg / percentile / median need a field. */
    if ((r->type == CORR_VALUE_COUNT || r->type == CORR_VALUE_SUM || r->type == CORR_VALUE_AVG ||
         r->type == CORR_VALUE_PERCENTILE || r->type == CORR_VALUE_MEDIAN) &&
        (r->value_field == NULL || r->value_field[0] == '\0'))
        return 0;
    if (r->type == CORR_VALUE_PERCENTILE && (r->value_percentile < 0 || r->value_percentile > 100)) return 0;
    /* beaconing needs a positive CV tolerance and >= 3 events (>= 2 gaps) to have
     * a coefficient of variation at all. */
    if (r->type == CORR_BEACONING) {
        if (r->beacon_cv_permille <= 0 || r->cond_count < 3) return 0;
        /* bucketed mode: a sane bucket count and bucket_secs >= 1s (timespan
         * must cover at least one second per bucket, else buckets collapse). */
        if (r->beacon_n_buckets < 0) return 0;
        if (r->beacon_n_buckets > 0 && (r->beacon_n_buckets < 2 || r->beacon_n_buckets > CORR_BEACON_MAX_BUCKETS ||
                                        r->timespan_s < r->beacon_n_buckets))
            return 0;
    }
    return 1;
}

/* ============================================================================
 * engine lifecycle.
 * ========================================================================== */
corr_engine_t* corr_engine_new(const corr_rule_t* rules, size_t n, corr_caps_t caps) {
    corr_engine_t* e = calloc(1, sizeof(*e));
    if (!e) return NULL;
    if (caps.max_groups == 0) caps.max_groups = CORR_DEFAULT_MAX_GROUPS;
    if (caps.max_distinct == 0) caps.max_distinct = CORR_DEFAULT_MAX_DISTINCT;
    if (caps.max_events_per_group == 0) caps.max_events_per_group = CORR_DEFAULT_MAX_EVENTS_PER_GROUP;
    if (caps.sweep_interval_s <= 0.0) caps.sweep_interval_s = CORR_DEFAULT_SWEEP_INTERVAL_S;
    e->caps = caps;

    e->states = (n > 0) ? calloc(n, sizeof(corr_state_t)) : NULL;
    if (n > 0 && !e->states) {
        free(e);
        return NULL;
    }

    size_t admitted = 0;
    for (size_t i = 0; i < n; i++) {
        /* SEP #198: a condition's SEL indexes base_rule_ids, and seen_mask is 64
         * bits; a condition rule with >64 bases can reference an unreachable
         * base, so reject it (observably) rather than silently mis-evaluate. */
        if (rules[i].n_cond > 0 && rules[i].n_base_rule_ids > CORR_MAX_SEEN_RULES) {
            CS_INC(&e->stats, cond_over_arity);
            CS_INC(&e->stats, rules_rejected);
            continue;
        }
        if (!rule_valid(&rules[i])) {
            CS_INC(&e->stats, rules_rejected);
            continue;
        }
        corr_state_t* st = &e->states[admitted];
        st->rule = &rules[i];
        st->n_buckets = 16;
        st->count = 0;
        cstate_reset_lru(st);
        st->buckets = calloc(st->n_buckets, sizeof(group_t*));
        if (st->buckets && (st->rule->type == CORR_VALUE_PERCENTILE || st->rule->type == CORR_VALUE_MEDIAN)) {
            st->scratch_cap = caps.max_events_per_group;
            st->scratch = malloc(sizeof(double) * st->scratch_cap);
        }
        if (!st->buckets || (st->scratch_cap && !st->scratch)) {
            /* roll back: free what we built */
            free(st->buckets);
            for (size_t k = 0; k < admitted; k++) cstate_free(&e->states[k]);
            free(e->states);
            free(e);
            return NULL;
        }
        pthread_mutex_init(&st->lock, NULL);
        mem_charge(e, st, st->n_buckets * sizeof(*st->buckets));
        admitted++;
    }
    e->n_states = admitted;

    /* rid -> correlation index. */
    e->n_rid_buckets = next_pow2((uint32_t)(admitted * 4 + 8));
    e->rid_buckets = calloc(e->n_rid_buckets, sizeof(rid_watch_t*));
    if (!e->rid_buckets) {
        for (size_t k = 0; k < admitted; k++) cstate_free(&e->states[k]);
        free(e->states);
        free(e);
        return NULL;
    }
    for (size_t i = 0; i < admitted; i++) {
        const corr_rule_t* r = e->states[i].rule;
        for (size_t j = 0; j < r->n_base_rule_ids; j++) rid_index_add(e, r->base_rule_ids[j], (uint32_t)i);
    }

    pthread_mutex_init(&e->sweep_lock, NULL);
    e->sweep_seen = 0;
    return e;
}

void corr_engine_free(corr_engine_t* e) {
    if (!e) return;
    for (size_t i = 0; i < e->n_states; i++) cstate_free(&e->states[i]);
    free(e->states);
    if (e->rid_buckets) {
        for (uint32_t i = 0; i < e->n_rid_buckets; i++) {
            rid_watch_t* w = e->rid_buckets[i];
            while (w) {
                rid_watch_t* nx = w->next;
                free(w->corr_idx);
                free(w);
                w = nx;
            }
        }
        free(e->rid_buckets);
    }
    pthread_mutex_destroy(&e->sweep_lock);
    free(e);
}

size_t corr_engine_rule_count(const corr_engine_t* e) {
    return e ? e->n_states : 0;
}

size_t corr_engine_total_groups(const corr_engine_t* e) {
    size_t tot = 0;
    if (e)
        for (size_t i = 0; i < e->n_states; i++) tot += e->states[i].count;
    return tot;
}

size_t corr_engine_groups_for(const corr_engine_t* e, const char* id) {
    if (!e || !id) return 0;
    for (size_t i = 0; i < e->n_states; i++)
        if (e->states[i].rule->id && strcmp(e->states[i].rule->id, id) == 0) return e->states[i].count;
    return 0;
}

void corr_engine_stats(const corr_engine_t* e, corr_stats_t* out) {
    if (!out) return;
    if (!e) {
        memset(out, 0, sizeof(*out));
        return;
    }
    /* Relaxed atomic loads: the counters are written by concurrent workers via
     * CS_INC, so a plain struct copy would be a data race. */
#define CS_LD(field) out->field = __atomic_load_n(&e->stats.field, __ATOMIC_RELAXED)
    CS_LD(groups_evicted);
    CS_LD(distinct_evicted);
    CS_LD(events_overwritten);
    CS_LD(fires_suppressed);
    CS_LD(fires_truncated);
    CS_LD(rules_rejected);
    CS_LD(event_skipped_missing_field);
    CS_LD(seen_truncated);
    CS_LD(hits_truncated);
    CS_LD(group_evidence_dropped);
    CS_LD(oom_dropped);
    CS_LD(values_nonnumeric);
    CS_LD(cond_over_arity);
    CS_LD(watermark_late);
    CS_LD(hotkey_fallback);
#undef CS_LD
}

/* ============================================================================
 * per-type window logic.
 * ========================================================================== */
static int cmp_threshold(int64_t observed, corr_op_t op, int64_t n) {
    switch (op) {
        case CORR_OP_GTE:
            return observed >= n;
        case CORR_OP_GT:
            return observed > n;
        case CORR_OP_LTE:
            return observed <= n;
        case CORR_OP_LT:
            return observed < n;
        case CORR_OP_EQ:
            return observed == n;
        default:
            break;
    }
    return observed >= n;
}

static inline double dabs(double x) {
    return x < 0.0 ? -x : x;
}

static void ev_sum_add(group_t* g, double v) {
    const double t = g->ev_sum + v;
    if (dabs(g->ev_sum) >= dabs(v))
        g->ev_sum_c += (g->ev_sum - t) + v;
    else
        g->ev_sum_c += (v - t) + g->ev_sum;
    g->ev_sum = t;
    g->ev_sum_ops++;
}

static void ev_prune(group_t* g, double window_start) {
    while (g->ev_len > 0 && g->ev_ts[g->ev_head] < window_start) {
        if (g->ev_val != NULL) ev_sum_add(g, -g->ev_val[g->ev_head]);
        g->ev_head = (g->ev_head + 1) % g->ev_cap;
        g->ev_len--;
    }
    if (g->ev_len == 0) g->ev_sum = g->ev_sum_c = 0.0, g->ev_sum_ops = 0;
}

/* Move the ring to nc slots, oldest entry first. The value ring comes along
 * when it exists or with_val asks for it. */
static int ev_resize(group_t* g, uint32_t nc, int with_val) {
    const int vals = with_val || g->ev_val != NULL;
    double* ts = malloc(sizeof(double) * nc);
    double* val = vals ? calloc(nc, sizeof(double)) : NULL;
    if (ts == NULL || (vals && val == NULL)) {
        free(ts);
        free(val);
        return -1;
    }
    for (uint32_t i = 0; i < g->ev_len; i++) {
        uint32_t k = (g->ev_head + i) % g->ev_cap;
        ts[i] = g->ev_ts[k];
        if (g->ev_val != NULL) val[i] = g->ev_val[k];
    }
    free(g->ev_ts);
    free(g->ev_val);
    g->ev_ts = ts;
    g->ev_val = val;
    g->ev_head = 0;
    g->ev_cap = nc;
    return 0;
}

/* Make room for one more entry: grow a full ring (8, then doubling) until it
 * reaches ev_max, after which the push overwrites the oldest entry. Returns 0
 * when there is no usable ring (allocation failed, counted). */
static int ev_make_room(group_t* g, int with_val, corr_stats_t* stats) {
    const int grow = g->ev_len == g->ev_cap && g->ev_cap < g->ev_max;
    const int need_val = with_val && g->ev_val == NULL;
    if (!grow && !need_val) return 1;
    uint32_t nc = g->ev_cap;
    if (grow) {
        nc = g->ev_cap ? g->ev_cap * 2u : CORR_RING_MIN;
        if (nc > g->ev_max || nc <= g->ev_cap) nc = g->ev_max;
    }
    if (ev_resize(g, nc, with_val) == 0) return 1;
    if (stats) CS_INC(stats, oom_dropped);
    return g->ev_cap > 0 && !need_val; /* full ring: overwrite the oldest */
}

/* Append now to the ts ring, overwriting the oldest entry when full. */
static void ev_push_ts(group_t* g, double now, double window_start, corr_stats_t* stats) {
    if (!ev_make_room(g, 0, stats)) return;
    if (g->ev_len == g->ev_cap) {
        double oldest = g->ev_ts[g->ev_head];
        g->ev_ts[g->ev_head] = now; /* overwrite oldest */
        g->ev_head = (g->ev_head + 1) % g->ev_cap;
        if (stats) {
            CS_INC(stats, events_overwritten);
            /* Ring filled in less than half the window: this group-key is hot. */
            if (oldest > window_start + (now - window_start) * 0.5) CS_INC(stats, hotkey_fallback);
        }
    } else {
        uint32_t tail = (g->ev_head + g->ev_len) % g->ev_cap;
        g->ev_ts[tail] = now;
        g->ev_len++;
    }
}

static int eval_event_count(const corr_rule_t* r, group_t* g, double now, double window_start, corr_stats_t* stats) {
    ev_push_ts(g, now, window_start, stats);
    ev_prune(g, window_start);
    return cmp_threshold((int64_t)g->ev_len, r->cond_op, r->cond_count);
}

static int eval_value_count(const corr_rule_t* r,
                            group_t* g,
                            const char* value_val,
                            uint32_t max_distinct,
                            double now,
                            double window_start,
                            corr_stats_t* stats) {
    if (value_val == NULL) return 0;
    uint32_t cnt = dset_observe(&g->distinct, value_val, now, window_start, max_distinct, stats);
    return cmp_threshold((int64_t)cnt, r->cond_op, r->cond_count);
}

/* Tolerant numeric parse for value_sum/avg: a leading (optionally signed)
 * decimal with optional fraction/exponent; trailing junk is ignored
 * ("1500/tcp" -> 1500.0). Returns 0 on no leading number or a non-finite
 * result (the event's value is then skipped, NEVER coerced to zero). value_val
 * is NUL-terminated (the corr field_fn contract), so strtod stays in bounds. */
static int sg_to_f64(const char* s, size_t len, double* out) {
    (void)len;
    if (s == NULL || s[0] == '\0') return 0;
    char* end = NULL;
    double v = strtod(s, &end);
    if (end == s || !isfinite(v)) return 0;
    *out = v;
    return 1;
}

static int cond_satisfied_f(corr_op_t op, double val, double thr) {
    switch (op) {
        case CORR_OP_GTE:
            return val >= thr;
        case CORR_OP_GT:
            return val > thr;
        case CORR_OP_LTE:
            return val <= thr;
        case CORR_OP_LT:
            return val < thr;
        case CORR_OP_EQ:
            return val == thr;
        default:
            break;
    }
    return val >= thr;
}

/* Push (now, val) into the parallel ts/value rings (the value ring exists only
 * for the value types and grows with the ts ring), bounded by
 * max_events_per_group, then prune out-of-window. The two arrays index in
 * lockstep. Returns 0 when no ring could be allocated. */
static int ev_push_val(group_t* g, double now, double val, double window_start, corr_stats_t* stats) {
    if (!ev_make_room(g, 1, stats)) return 0;
    if (g->ev_len == g->ev_cap) {
        double oldest = g->ev_ts[g->ev_head];
        ev_sum_add(g, -g->ev_val[g->ev_head]);
        ev_sum_add(g, val);
        g->ev_ts[g->ev_head] = now; /* overwrite oldest */
        g->ev_val[g->ev_head] = val;
        g->ev_head = (g->ev_head + 1) % g->ev_cap;
        if (stats) {
            CS_INC(stats, events_overwritten);
            if (oldest > window_start + (now - window_start) * 0.5) CS_INC(stats, hotkey_fallback);
        }
    } else {
        uint32_t tail = (g->ev_head + g->ev_len) % g->ev_cap;
        g->ev_ts[tail] = now;
        g->ev_val[tail] = val;
        g->ev_len++;
        ev_sum_add(g, val);
    }
    ev_prune(g, window_start);
    return 1;
}

/* Sum or average of the live ring; value_avg never fires on an empty window.
 * The running sum is read in O(1); it is recounted from the ring after
 * 4 ring lengths of updates, or when it is not finite. */
static int sum_avg_fires(const corr_rule_t* r, group_t* g, int is_avg, double* out_agg) {
    uint32_t n = g->ev_val != NULL ? g->ev_len : 0;
    double sum = g->ev_sum + g->ev_sum_c;
    if (n > 0 && (g->ev_sum_ops > 4u * g->ev_cap + 64u || !isfinite(sum))) {
        double c = 0.0;
        sum = 0.0;
        for (uint32_t i = 0; i < n; i++) {
            const double v = g->ev_val[(g->ev_head + i) % g->ev_cap], t = sum + v;
            if (dabs(sum) >= dabs(v))
                c += (sum - t) + v;
            else
                c += (v - t) + sum;
            sum = t;
        }
        g->ev_sum = sum;
        g->ev_sum_c = c;
        g->ev_sum_ops = 0;
        sum += c;
    }
    if (n == 0) sum = 0.0;
    if (is_avg) {
        if (n == 0) {
            *out_agg = 0.0;
            return 0;
        }
        *out_agg = sum / (double)n;
    } else {
        *out_agg = sum;
    }
    return cond_satisfied_f(r->cond_op, *out_agg, (double)r->cond_count);
}

/* value_sum (is_avg=0) / value_avg (is_avg=1): aggregate the numeric value_field
 * over the live window. A non-numeric value is counted (values_nonnumeric) and
 * skipped from the aggregate, never coerced to 0. Recomputes over the live ring
 * per event (ring bounded by max_events_per_group; correlation is off the
 * line-rate path, so no incremental-subtract float drift). *out_agg gets the
 * aggregate for the fire record; value_avg never fires on an empty window. */
static int eval_value_sum_avg(const corr_rule_t* r,
                              group_t* g,
                              const char* value_val,
                              int is_avg,
                              double now,
                              double window_start,
                              corr_stats_t* stats,
                              double* out_agg) {
    double v;
    if (value_val != NULL && sg_to_f64(value_val, strlen(value_val), &v)) {
        ev_push_val(g, now, v, window_start, stats);
    } else {
        if (stats) CS_INC(stats, values_nonnumeric);
        ev_prune(g, window_start); /* age the window even when this value is skipped */
    }
    return sum_avg_fires(r, g, is_avg, out_agg);
}

static int cmp_dbl_asc(const void* a, const void* b) {
    double da = *(const double*)a, db = *(const double*)b;
    return (da > db) - (da < db);
}

/* Put the k-th smallest of a[0..n) at a[k] (introselect): quickselect with a
 * median-of-three pivot, O(n) on average. Values are sender-controlled, so
 * past 2*log2(n) partitions the rest of the range is sorted, which bounds
 * the worst case at O(n log n). The values are finite (sg_to_f64). */
static void dbl_select(double* a, uint32_t n, uint32_t k) {
    if (n < 2 || k >= n) return;
    size_t lo = 0, hi = (size_t)n - 1;
    unsigned depth = 2;
    for (uint32_t m = n; m > 1; m >>= 1) depth += 2;
    while (hi > lo) {
        if (depth-- == 0) {
            qsort(a + lo, hi - lo + 1, sizeof(double), cmp_dbl_asc);
            return;
        }
        const size_t mid = lo + (hi - lo) / 2;
        double t;
        if (a[mid] < a[lo]) t = a[mid], a[mid] = a[lo], a[lo] = t;
        if (a[hi] < a[lo]) t = a[hi], a[hi] = a[lo], a[lo] = t;
        if (a[hi] < a[mid]) t = a[hi], a[hi] = a[mid], a[mid] = t;
        const double pivot = a[mid];
        size_t i = lo, j = hi;
        for (;;) {
            while (a[i] < pivot) i++;
            while (a[j] > pivot) j--;
            if (i >= j) break;
            t = a[i], a[i] = a[j], a[j] = t;
            i++;
            j--;
        }
        /* [lo..j] <= pivot <= [j+1..hi] */
        if (k <= j)
            hi = j;
        else
            lo = j + 1;
    }
}

/* Exact P_k from the live ring (nearest-rank). Remote partials do not apply: a
 * remote percentile merge needs a t-digest, which is a later transport path.
 * Empty window never fires. */
static int eval_value_percentile(const corr_rule_t* r,
                                 group_t* g,
                                 const char* value_val,
                                 double now,
                                 double window_start,
                                 corr_stats_t* stats,
                                 double* scratch,
                                 uint32_t scratch_cap,
                                 double* out_agg) {
    double v;
    if (value_val != NULL && sg_to_f64(value_val, strlen(value_val), &v)) {
        ev_push_val(g, now, v, window_start, stats);
    } else {
        if (stats) CS_INC(stats, values_nonnumeric);
        ev_prune(g, window_start);
    }
    if (g->ev_len == 0 || g->ev_val == NULL || scratch == NULL || scratch_cap < g->ev_len) {
        *out_agg = 0.0;
        return 0;
    }
    int p = (r->type == CORR_VALUE_MEDIAN) ? 50 : (int)r->value_percentile;
    if (p <= 0) p = 95;
    if (p > 100) p = 100;
    uint32_t n = g->ev_len;
    for (uint32_t i = 0; i < n; i++) scratch[i] = g->ev_val[(g->ev_head + i) % g->ev_cap];
    /* nearest-rank: idx = ceil(p/100 * n) - 1 */
    uint32_t idx = (uint32_t)(((uint64_t)p * n + 99u) / 100u);
    if (idx == 0) idx = 1;
    idx -= 1;
    if (idx >= n) idx = n - 1;
    dbl_select(scratch, n, idx);
    *out_agg = scratch[idx];
    return cond_satisfied_f(r->cond_op, *out_agg, (double)r->cond_count);
}

/* warm-path presence gate (0.7): a bucketed beacon must be active in >= 70% of
 * the buckets spanning its first-to-last activity. */
#define BEACON_PRESENCE_MIN_PERMILLE 700

/* beaconing RAW mode (beacon_n_buckets == 0): is the base rule's activity on this
 * group PERIODIC?  Push the event timestamp into the ev_ts ring (event_count
 * discipline), then measure the regularity of the inter-arrival gaps over the
 * live window as their coefficient of variation, cv = stddev(gaps) / mean(gaps).
 * A low CV = evenly spaced = beacon.  Compared sqrt-free (cv <= tol  <=>  var <=
 * (tol*mean)^2, all terms >= 0), so the engine stays libm-free.  Fires iff the
 * window holds >= cond_count events AND cv <= tolerance.  Precise sub-window
 * cadence, but bounded to the events that fit the ring. */
static int eval_beaconing_raw(const corr_rule_t* r, group_t* g, double now, double window_start, corr_stats_t* stats) {
    /* append now; bound the ring (drop oldest); prune out-of-window */
    if (!ev_make_room(g, 0, stats)) {
        ev_prune(g, window_start);
        return 0;
    }
    if (g->ev_len == g->ev_cap) {
        g->ev_ts[g->ev_head] = now; /* overwrite oldest */
        g->ev_head = (g->ev_head + 1) % g->ev_cap;
        if (stats) CS_INC(stats, events_overwritten);
    } else {
        uint32_t tail = (g->ev_head + g->ev_len) % g->ev_cap;
        g->ev_ts[tail] = now;
        g->ev_len++;
    }
    ev_prune(g, window_start);

    /* need cond_count events in-window, and >= 3 (>= 2 gaps) for a CV at all */
    if ((int64_t)g->ev_len < r->cond_count || g->ev_len < 3) return 0;

    /* mean of consecutive inter-arrival gaps, ring walked in arrival order */
    double prev = g->ev_ts[g->ev_head];
    double sum = 0.0;
    uint32_t ng = 0;
    for (uint32_t i = 1; i < g->ev_len; i++) {
        double t = g->ev_ts[(g->ev_head + i) % g->ev_cap];
        sum += t - prev;
        prev = t;
        ng++;
    }
    if (ng == 0) return 0;
    double mean = sum / (double)ng;
    if (mean <= 0.0) return 0; /* coincident timestamps -> no cadence */

    /* population variance of the gaps (divisor N, matching the warm detector) */
    prev = g->ev_ts[g->ev_head];
    double var = 0.0;
    for (uint32_t i = 1; i < g->ev_len; i++) {
        double t = g->ev_ts[(g->ev_head + i) % g->ev_cap];
        double d = (t - prev) - mean;
        var += d * d;
        prev = t;
    }
    var /= (double)ng;

    /* cv <= tol  <=>  var <= (tol*mean)^2  (sqrt-free, libm-free) */
    double tol = (double)r->beacon_cv_permille / 1000.0;
    double bound = tol * mean;
    bound *= bound;
    return var <= bound;
}

/* beaconing BUCKETED mode (beacon_n_buckets > 0): a long-horizon activity
 * histogram of beacon_n_buckets time buckets over timespan_s (bucket_secs =
 * timespan_s / n_buckets).  Each event bumps its bucket; the ring self-expires
 * (a window of n_buckets consecutive epochs maps 1:1 onto the slots, so a stale
 * slot reads as inactive).  Over the window it computes, on the ACTIVE buckets:
 *   presence = active / (last_active - first_active + 1)   (warm f_presence)
 *   gap-CV   = CV of gaps between consecutive active bucket epochs  (warm f_gap)
 * Fires iff active >= cond_count AND presence >= 0.7 AND gap-CV <= tolerance.
 * This catches low-and-slow multi-day beacons (e.g. one callback/hour for days)
 * without holding raw events; destination-consistency is implicit in the key. */
static int eval_beaconing_bucketed(const corr_rule_t* r, group_t* g, double now, corr_stats_t* stats) {
    uint32_t nb = (uint32_t)r->beacon_n_buckets;
    if (g->bbuckets == NULL) {
        g->bbuckets = calloc(nb, sizeof(beacon_bucket_t)); /* zeroed => all empty */
        if (g->bbuckets == NULL) {
            if (stats) CS_INC(stats, oom_dropped);
            return 0;
        }
        g->bb_cap = nb;
    }
    double bucket_secs = (double)r->timespan_s / (double)nb;
    if (bucket_secs <= 0.0 || now < 0.0) return 0; /* rule_valid guards; defensive */
    /* A bucket index past uint32 (an event time some 136 years past the epoch
     * per second of bucket) has no slot: the event is not counted. */
    const double now_q = now / bucket_secs;
    if (!(now_q < 4294967295.0)) return 0;
    uint32_t now_e = (uint32_t)now_q;

    /* bump this event's bucket (reclaim the slot if it held an older epoch) */
    uint32_t slot = now_e % nb;
    if (g->bbuckets[slot].epoch != now_e) {
        g->bbuckets[slot].epoch = now_e;
        g->bbuckets[slot].count = 0;
    }
    if (g->bbuckets[slot].count < UINT32_MAX) g->bbuckets[slot].count++;

    uint32_t win_start = (now_e >= nb - 1) ? (now_e - (nb - 1)) : 0;

    /* pass 1: active count, presence span, gap mean (over active-bucket epochs) */
    uint32_t active = 0, first_e = 0, last_e = 0, prev_e = 0, ngap = 0;
    int have_prev = 0;
    double gap_sum = 0.0;
    for (uint32_t e = win_start;; e++) {
        const beacon_bucket_t* b = &g->bbuckets[e % nb];
        if (b->epoch == e && b->count > 0) {
            if (active == 0) first_e = e;
            last_e = e;
            active++;
            if (have_prev) {
                gap_sum += (double)(e - prev_e);
                ngap++;
            }
            prev_e = e;
            have_prev = 1;
        }
        if (e == now_e) break;
    }
    if ((int64_t)active < r->cond_count || active < 3) return 0;

    /* presence >= 0.7  <=>  active*1000 >= 700 * span   (integer, no float) */
    uint32_t span = last_e - first_e + 1;
    if ((uint64_t)active * 1000ull < (uint64_t)BEACON_PRESENCE_MIN_PERMILLE * (uint64_t)span) return 0;

    if (ngap == 0) return 0;
    double gap_mean = gap_sum / (double)ngap;
    if (gap_mean <= 0.0) return 0;

    /* pass 2: population variance of the active-bucket gaps */
    have_prev = 0;
    double var = 0.0;
    for (uint32_t e = win_start;; e++) {
        const beacon_bucket_t* b = &g->bbuckets[e % nb];
        if (b->epoch == e && b->count > 0) {
            if (have_prev) {
                double d = (double)(e - prev_e) - gap_mean;
                var += d * d;
            }
            prev_e = e;
            have_prev = 1;
        }
        if (e == now_e) break;
    }
    var /= (double)ngap;

    double tol = (double)r->beacon_cv_permille / 1000.0;
    double bound = tol * gap_mean;
    bound *= bound;
    return var <= bound;
}

/* beaconing dispatcher: RAW (ring, sub-window cadence) vs BUCKETED (histogram,
 * long-horizon low-and-slow), selected by beacon_n_buckets. */
static int eval_beaconing(const corr_rule_t* r, group_t* g, double now, double window_start, corr_stats_t* stats) {
    if (r->beacon_n_buckets > 0) return eval_beaconing_bucketed(r, g, now, stats);
    return eval_beaconing_raw(r, g, now, window_start, stats);
}

/* Record the base rids that fired on THIS event into the group's per-rid
 * latest-ts table, then expire out-of-window entries (compact in place).
 * Shared by temporal and temporal_ordered-with-condition. */
static void temporal_record_seen(
    group_t* g, const uint32_t* hit_rids, size_t n_hit, double now, double window_start, corr_stats_t* stats) {
    for (size_t i = 0; i < n_hit; i++) {
        uint32_t rid = hit_rids[i];
        uint32_t k;
        for (k = 0; k < g->n_seen; k++)
            if (g->seen->rid[k] == rid) {
                g->seen->ts[k] = now;
                break;
            }
        if (k == g->n_seen) {
            if (g->seen == NULL && (g->seen = malloc(sizeof(*g->seen))) == NULL) {
                if (stats) CS_INC(stats, oom_dropped);
                break;
            }
            if (g->n_seen < CORR_MAX_SEEN_RULES) {
                g->seen->rid[g->n_seen] = rid;
                g->seen->ts[g->n_seen] = now;
                g->n_seen++;
            } else if (stats) {
                /* Table full: a new base rid can't be recorded, so this
                 * correlation may never reach "all base rids present". */
                CS_INC(stats, seen_truncated);
            }
        }
    }
    /* Expire stale observations (compact in place). */
    uint32_t w = 0;
    for (uint32_t k = 0; k < g->n_seen; k++) {
        if (g->seen->ts[k] >= window_start) {
            g->seen->rid[w] = g->seen->rid[k];
            g->seen->ts[w] = g->seen->ts[k];
            w++;
        }
    }
    g->n_seen = w;
}

/* SEP #198 boolean evaluator: a stack machine over the RPN, mirroring the
 * single-event matcher's eval. SEL(i) = bit i of seen_mask (base_rule_ids[i]
 * fired in-window). Malformed RPN (loader-validated, but defensive) yields 0. */
#define CORR_COND_STACK_MAX 64
static int corr_cond_eval(const corr_ctok_t* c, size_t n, uint64_t seen_mask) {
    int stack[CORR_COND_STACK_MAX];
    int sp = 0;
    for (size_t i = 0; i < n; i++) {
        switch (c[i].kind) {
            case CORR_C_SEL:
                if (sp >= CORR_COND_STACK_MAX || c[i].rid_idx >= 64) return 0;
                stack[sp++] = (int)((seen_mask >> c[i].rid_idx) & 1u);
                break;
            case CORR_C_NOT:
                if (sp < 1) return 0;
                stack[sp - 1] = !stack[sp - 1];
                break;
            case CORR_C_AND:
                if (sp < 2) return 0;
                stack[sp - 2] = stack[sp - 2] && stack[sp - 1];
                sp--;
                break;
            case CORR_C_OR:
                if (sp < 2) return 0;
                stack[sp - 2] = stack[sp - 2] || stack[sp - 1];
                sp--;
                break;
            default:
                return 0;
        }
    }
    return (sp == 1) ? stack[0] : 0;
}

/* bit i set iff base_rule_ids[i] is currently in the group's (expired) seen set.
 * O(n_base * n_seen), both bounded by CORR_MAX_SEEN_RULES (64). */
static uint64_t corr_seen_mask(const corr_rule_t* r, const group_t* g) {
    uint64_t mask = 0;
    size_t nb = r->n_base_rule_ids < 64 ? r->n_base_rule_ids : 64;
    for (size_t i = 0; i < nb; i++) {
        uint32_t want = r->base_rule_ids[i];
        for (uint32_t k = 0; k < g->n_seen; k++)
            if (g->seen->rid[k] == want) {
                mask |= (1ull << i);
                break;
            }
    }
    return mask;
}

/* temporal: record + expire; then fire per the SEP #198 boolean condition when
 * present (SEL(i)=base_rule_ids[i] seen in-window; the non-monotonic `not` is
 * re-evaluated every event, and the caller's fired_until suppresses re-fires),
 * else the legacy "ALL base rids present" semantics. */
static int eval_temporal(const corr_rule_t* r,
                         group_t* g,
                         const uint32_t* hit_rids,
                         size_t n_hit,
                         double now,
                         double window_start,
                         corr_stats_t* stats) {
    temporal_record_seen(g, hit_rids, n_hit, now, window_start, stats);
    if (r->n_cond > 0) return corr_cond_eval(r->cond, r->n_cond, corr_seen_mask(r, g));
    /* legacy: ALL base rids present. */
    uint64_t mask = corr_seen_mask(r, g);
    size_t nb = r->n_base_rule_ids < 64 ? r->n_base_rule_ids : 64;
    for (size_t i = 0; i < nb; i++) {
        if ((mask & (1ull << i)) == 0) return 0;
    }
    return 1;
}

/* temporal_ordered as a small NFA. A run that completed steps 0..k waits for
 * step k+1; an event can advance a run and start another, so an early step-0
 * hit no longer hides a later, complete sequence. Of the runs at one step only
 * the latest anchor is kept: it stays in the window longest, and under arrival
 * order every later step comes after it. Under event_time, a step must not
 * predate the step before it, so a run with an older anchor but an earlier last
 * step can be lost; the watermark path orders events before they get here.
 * Steps are tried in order, so one event carrying several steps advances
 * through all of them. Returns 1 on a complete sequence and clears every run. */
#define ORD_EMPTY (-HUGE_VAL)
/* One step of the NFA on the n-1 runs in ord. */
static int ord_advance(const corr_rule_t* r,
                       struct ord_run* ord,
                       size_t n,
                       const uint32_t* hit_rids,
                       size_t n_hit,
                       double now,
                       double window_start,
                       int event_time) {
    const uint32_t* order = (r->ordered_rule_ids && r->n_ordered_rule_ids) ? r->ordered_rule_ids : r->base_rule_ids;
    for (size_t k = 0; k + 1 < n; k++)
        if (ord[k].anchor < window_start) ord[k].anchor = ORD_EMPTY;
    for (size_t k = 0; k < n; k++) {
        int in_hit = 0;
        for (size_t i = 0; i < n_hit; i++)
            if (hit_rids[i] == order[k]) {
                in_hit = 1;
                break;
            }
        if (!in_hit) continue;
        double anchor;
        if (k == 0) {
            anchor = now;
        } else {
            const struct ord_run* prev = &ord[k - 1];
            if (prev->anchor == ORD_EMPTY || (event_time && now < prev->last)) continue;
            anchor = prev->anchor;
        }
        if (k + 1 == n) {
            for (size_t m = 0; m + 1 < n; m++) ord[m].anchor = ORD_EMPTY;
            return 1;
        }
        struct ord_run* cur = &ord[k];
        if (cur->anchor == ORD_EMPTY || anchor > cur->anchor || (anchor == cur->anchor && now < cur->last)) {
            cur->anchor = anchor;
            cur->last = now;
        }
    }
    return 0;
}

static int ord_alloc(group_t* g, size_t n, corr_stats_t* stats) {
    if (n > 1 && g->ord == NULL) {
        g->ord = malloc(sizeof(*g->ord) * (n - 1));
        if (g->ord == NULL) {
            if (stats) CS_INC(stats, oom_dropped);
            return 0;
        }
        for (size_t k = 0; k + 1 < n; k++) g->ord[k].anchor = ORD_EMPTY;
    }
    return 1;
}

static int eval_temporal_ordered(const corr_rule_t* r,
                                 group_t* g,
                                 const uint32_t* hit_rids,
                                 size_t n_hit,
                                 double now,
                                 double window_start,
                                 int event_time,
                                 corr_stats_t* stats) {
    size_t n = ord_steps(r);
    if (n == 0) return 0;
    if (!ord_alloc(g, n, stats)) return 0;
    return ord_advance(r, g->ord, n, hit_rids, n_hit, now, window_start, event_time);
}

static void wm_insert(group_t* g, double ts, uint32_t rid, corr_stats_t* stats) {
    if (g->wm == NULL && (g->wm = malloc(sizeof(*g->wm) * CORR_WM_CAP)) == NULL) {
        if (stats) CS_INC(stats, oom_dropped);
        return;
    }
    if (g->wm_n >= CORR_WM_CAP) {
        /* drop the oldest pending item to admit the new one */
        uint32_t min_i = 0;
        for (uint32_t i = 1; i < g->wm_n; i++)
            if (g->wm[i].ts < g->wm[min_i].ts) min_i = i;
        g->wm[min_i] = g->wm[g->wm_n - 1];
        g->wm_n--;
        if (stats) CS_INC(stats, watermark_late);
    }
    uint32_t i = g->wm_n;
    while (i > 0 && g->wm[i - 1].ts > ts) {
        g->wm[i] = g->wm[i - 1];
        i--;
    }
    g->wm[i].ts = ts;
    g->wm[i].rid = rid;
    g->wm_n++;
    if (ts > g->wm_max_ts) g->wm_max_ts = ts;
}

/* Buffer temporal_ordered hits for watermark_s of event-time slack so a hit
 * that arrives late is still ordered before the ones it precedes. The runs in
 * g->ord hold the hits older than the high-water mark minus the slack; the
 * buffer holds the newer ones. Each hit replays the buffer, in event-time
 * order, on a copy of the runs: a sequence complete in event time fires at
 * once instead of waiting for a later hit of the same group to push the
 * buffer out, which never comes for a group that goes quiet. A fire clears
 * the runs and the buffer, as eval_temporal_ordered does. */
static int eval_temporal_ordered_wm(const corr_rule_t* r,
                                    group_t* g,
                                    const uint32_t* hit_rids,
                                    size_t n_hit,
                                    double now,
                                    double window_start,
                                    double watermark_s,
                                    corr_stats_t* stats) {
    if (g->wm_max_ts > 0.0 && now + watermark_s < g->wm_max_ts) {
        /* this event is older than the slack behind the high water mark */
        if (stats) CS_INC(stats, watermark_late);
        return eval_temporal_ordered(r, g, hit_rids, n_hit, now, window_start, 1, stats);
    }
    size_t n = ord_steps(r);
    if (n == 0) return 0;
    if (n == 1) return eval_temporal_ordered(r, g, hit_rids, n_hit, now, window_start, 1, stats);
    if (!ord_alloc(g, n, stats)) return 0;
    if (g->ord_tmp == NULL && (g->ord_tmp = malloc(sizeof(*g->ord_tmp) * (n - 1))) == NULL) {
        if (stats) CS_INC(stats, oom_dropped);
        return 0;
    }
    for (size_t i = 0; i < n_hit; i++) wm_insert(g, now, hit_rids[i], stats);
    if (now > g->wm_max_ts) g->wm_max_ts = now;
    double cutoff = g->wm_max_ts - watermark_s;
    int fired = 0;
    uint32_t w = 0;
    for (uint32_t i = 0; i < g->wm_n; i++) {
        if (g->wm[i].ts <= cutoff) {
            uint32_t one = g->wm[i].rid;
            if (ord_advance(r, g->ord, n, &one, 1, g->wm[i].ts, window_start, 1)) fired = 1;
        } else {
            g->wm[w++] = g->wm[i];
        }
    }
    g->wm_n = w;
    if (fired) {
        g->wm_n = 0;
        return 1;
    }
    memcpy(g->ord_tmp, g->ord, sizeof(*g->ord) * (n - 1));
    for (uint32_t i = 0; i < g->wm_n; i++) {
        uint32_t one = g->wm[i].rid;
        if (ord_advance(r, g->ord_tmp, n, &one, 1, g->wm[i].ts, window_start, 1)) {
            for (size_t m = 0; m + 1 < n; m++) g->ord[m].anchor = ORD_EMPTY;
            g->wm_n = 0;
            return 1;
        }
    }
    return 0;
}

/* ============================================================================
 * the hot evaluation.
 * ========================================================================== */
int corr_engine_set_clock(corr_engine_t* e, corr_clock_fn now_fn, void* ctx, double max_ahead_s, double max_behind_s) {
    if (!e || !isfinite(max_ahead_s) || !isfinite(max_behind_s) || max_ahead_s < 0.0 || max_behind_s < 0.0) return -1;
    e->clock_fn = now_fn;
    e->clock_ctx = ctx;
    e->max_ahead_s = max_ahead_s;
    e->max_behind_s = max_behind_s;
    return 0;
}

uint64_t corr_engine_groups_evicted_progress(const corr_engine_t* e) {
    return e ? __atomic_load_n(&e->groups_evicted_progress, __ATOMIC_RELAXED) : 0;
}

int corr_engine_set_memory(corr_engine_t* e, size_t max_bytes) {
    if (!e) return -1;
    e->max_bytes = max_bytes;
    e->reserve_bytes = e->n_states ? max_bytes / 2 / e->n_states : 0;
    return 0;
}

static int str_eq(const char* a, const char* b) {
    return a == b || (a != NULL && b != NULL && strcmp(a, b) == 0);
}

static int rids_eq(const uint32_t* a, size_t na, const uint32_t* b, size_t nb) {
    return na == nb && (na == 0 || memcmp(a, b, na * sizeof(*a)) == 0);
}

static int names_eq(const char* const* a, const char* const* b, size_t n) {
    if (a == NULL || b == NULL) return a == b;
    for (size_t i = 0; i < n; i++)
        if (!str_eq(a[i], b[i])) return 0;
    return 1;
}

/* Local index of rid among r's base rules, or -1. */
static long base_index(const corr_rule_t* r, uint32_t rid) {
    for (size_t i = 0; i < r->n_base_rule_ids; i++)
        if (r->base_rule_ids[i] == rid) return (long)i;
    return -1;
}

/* The base rules of a and b, and their required order. Named on both sides
 * (an, bn parallel to base_rule_ids), they match by name, so a renumbered
 * rule set still matches; otherwise by rule id. */
static int bases_same(const corr_rule_t* a, const char* const* an, const corr_rule_t* b, const char* const* bn) {
    if (an == NULL || bn == NULL)
        return rids_eq(a->base_rule_ids, a->n_base_rule_ids, b->base_rule_ids, b->n_base_rule_ids) &&
               rids_eq(a->ordered_rule_ids, a->n_ordered_rule_ids, b->ordered_rule_ids, b->n_ordered_rule_ids);
    if (a->n_base_rule_ids != b->n_base_rule_ids || !names_eq(an, bn, a->n_base_rule_ids)) return 0;
    if (a->n_ordered_rule_ids != b->n_ordered_rule_ids) return 0;
    for (size_t i = 0; i < a->n_ordered_rule_ids; i++) {
        const long ia = base_index(a, a->ordered_rule_ids[i]);
        if (ia < 0 || ia != base_index(b, b->ordered_rule_ids[i])) return 0;
    }
    return 1;
}

/* The parts of a rule that its stored groups depend on. */
static int rule_same_state(const corr_rule_t* a, const char* const* an, const corr_rule_t* b, const char* const* bn) {
    if (!str_eq(a->id, b->id) || a->type != b->type || a->timespan_s != b->timespan_s ||
        a->beacon_n_buckets != b->beacon_n_buckets || !str_eq(a->value_field, b->value_field))
        return 0;
    if (!bases_same(a, an, b, bn)) return 0;
    if (a->n_group_by != b->n_group_by || !names_eq(a->group_by, b->group_by, a->n_group_by) ||
        a->group_by_fold != b->group_by_fold)
        return 0;
    if (a->n_alias_group_by != b->n_alias_group_by) return 0;
    for (size_t i = 0; i < a->n_alias_group_by; i++)
        if (!names_eq(a->alias_group_by[i], b->alias_group_by[i], a->n_group_by)) return 0;
    if (a->n_cond != b->n_cond) return 0;
    for (size_t i = 0; i < a->n_cond; i++)
        if (a->cond[i].kind != b->cond[i].kind || a->cond[i].rid_idx != b->cond[i].rid_idx) return 0;
    return 1;
}

static int caps_eq(const corr_caps_t* a, const corr_caps_t* b) {
    return a->max_groups == b->max_groups && a->max_distinct == b->max_distinct &&
           a->max_events_per_group == b->max_events_per_group && a->sweep_interval_s == b->sweep_interval_s &&
           a->event_time_ordering == b->event_time_ordering && a->watermark_s == b->watermark_s;
}

/* Exchange the group maps of d (in de) and s (in se), bytes included. */
static void cstate_swap_groups(corr_engine_t* de, corr_state_t* d, corr_engine_t* se, corr_state_t* s) {
    corr_state_t t = *d;
    d->buckets = s->buckets;
    d->n_buckets = s->n_buckets;
    d->count = s->count;
    d->tier_mask = s->tier_mask;
    s->buckets = t.buckets;
    s->n_buckets = t.n_buckets;
    s->count = t.count;
    s->tier_mask = t.tier_mask;
    for (unsigned k = 0; k < CORR_TIERS; k++) {
        d->lru_head[k] = s->lru_head[k];
        d->lru_tail[k] = s->lru_tail[k];
        s->lru_head[k] = t.lru_head[k];
        s->lru_tail[k] = t.lru_tail[k];
    }
    const size_t db = t.bytes, sb = s->bytes;
    mem_release(de, d, db);
    mem_release(se, s, sb);
    mem_charge(de, d, sb);
    mem_charge(se, s, db);
}

/* st's groups came from a state whose rule was old, with the same base rules
 * at the same positions. Rewrite the rule ids they hold to st's numbering. */
static void cstate_renumber(corr_state_t* st, const corr_rule_t* old) {
    const corr_rule_t* r = st->rule;
    if (rids_eq(r->base_rule_ids, r->n_base_rule_ids, old->base_rule_ids, old->n_base_rule_ids)) return;
    for (uint32_t b = 0; b < st->n_buckets; b++) {
        for (group_t* g = st->buckets[b]; g != NULL; g = g->hnext) {
            for (uint32_t k = 0; g->seen != NULL && k < g->n_seen; k++) {
                const long i = base_index(old, g->seen->rid[k]);
                if (i >= 0) g->seen->rid[k] = r->base_rule_ids[i];
            }
            for (uint32_t k = 0; g->wm != NULL && k < g->wm_n; k++) {
                const long i = base_index(old, g->wm[k].rid);
                if (i >= 0) g->wm[k].rid = r->base_rule_ids[i];
            }
        }
    }
}

size_t corr_engine_adopt_named(corr_engine_t* dst,
                               corr_base_names_fn dst_names,
                               void* dst_ctx,
                               corr_engine_t* src,
                               corr_base_names_fn src_names,
                               void* src_ctx) {
    if (dst == NULL || src == NULL || dst == src || !caps_eq(&dst->caps, &src->caps)) return 0;
    if (dst->n_states == 0 || src->n_states == 0) return 0;
    uint8_t* taken = calloc(src->n_states, 1);
    if (taken == NULL) return 0;
    size_t moved = 0;
    for (size_t i = 0; i < dst->n_states; i++) {
        corr_state_t* d = &dst->states[i];
        const char* const* dn = dst_names ? dst_names(dst_ctx, d->rule) : NULL;
        for (size_t j = 0; j < src->n_states; j++) {
            corr_state_t* s = &src->states[j];
            if (taken[j]) continue;
            const char* const* sn = (dn != NULL && src_names) ? src_names(src_ctx, s->rule) : NULL;
            if (!rule_same_state(d->rule, dn, s->rule, sn)) continue;
            cstate_swap_groups(dst, d, src, s);
            cstate_renumber(d, s->rule);
            taken[j] = 1;
            moved++;
            break;
        }
    }
    free(taken);
    if (moved > 0 && src->sweep_seen) {
        dst->last_sweep = src->last_sweep;
        dst->sweep_seen = 1;
    }
    return moved;
}

size_t corr_engine_adopt(corr_engine_t* dst, corr_engine_t* src) {
    return corr_engine_adopt_named(dst, NULL, NULL, src, NULL, NULL);
}

void corr_engine_memory_stats(const corr_engine_t* e, uint64_t* bytes, uint64_t* evicted) {
    if (bytes) *bytes = e ? (uint64_t)__atomic_load_n(&e->bytes, __ATOMIC_RELAXED) : 0;
    if (evicted) *evicted = e ? __atomic_load_n(&e->groups_evicted_memory, __ATOMIC_RELAXED) : 0;
}

void corr_engine_clock_stats(const corr_engine_t* e, uint64_t* nonfinite, uint64_t* ahead, uint64_t* behind) {
    if (nonfinite) *nonfinite = e ? __atomic_load_n(&e->ts_nonfinite, __ATOMIC_RELAXED) : 0;
    if (ahead) *ahead = e ? __atomic_load_n(&e->ts_ahead, __ATOMIC_RELAXED) : 0;
    if (behind) *behind = e ? __atomic_load_n(&e->ts_behind, __ATOMIC_RELAXED) : 0;
}

/* Bound *ts by the receive clock and set *sweep_now to the time the sweep runs
 * on. Without a clock, event time is trusted and only a non-finite one is
 * refused. With one, the sweep horizon is the clock minus max_behind_s, the
 * oldest event time the engine still accepts. Returns 0 to refuse the event. */
static int bound_event_time(corr_engine_t* e, double* ts, double* sweep_now) {
    if (e->clock_fn) {
        const double now = e->clock_fn(e->clock_ctx);
        if (isfinite(now)) {
            if (!isfinite(*ts)) {
                CS_INC(e, ts_nonfinite);
                *ts = now;
            } else if (*ts > now + e->max_ahead_s) {
                CS_INC(e, ts_ahead);
                *ts = now + e->max_ahead_s;
            } else if (*ts < now - e->max_behind_s) {
                CS_INC(e, ts_behind);
                *ts = now - e->max_behind_s;
            }
            *sweep_now = now - e->max_behind_s;
            return 1;
        }
    }
    if (!isfinite(*ts)) {
        CS_INC(e, ts_nonfinite);
        return 0;
    }
    *sweep_now = *ts;
    return 1;
}

static void sweep_if_due(corr_engine_t* e, double now) {
    /* Single-flight: only one worker sweeps at a time; the rest skip via trylock
     * (they called with no state lock held, so no deadlock).  last_sweep and
     * sweep_seen are read/written only under sweep_lock.  Each state is locked
     * while its expired groups are dropped, so a concurrent corr_on_event on a
     * different state runs unimpeded. */
    if (pthread_mutex_trylock(&e->sweep_lock) != 0) return;
    if (!e->sweep_seen) {
        e->last_sweep = now;
        e->sweep_seen = 1;
        pthread_mutex_unlock(&e->sweep_lock);
        return;
    }
    if (now - e->last_sweep < e->caps.sweep_interval_s) {
        pthread_mutex_unlock(&e->sweep_lock);
        return;
    }
    e->last_sweep = now;
    for (size_t i = 0; i < e->n_states; i++) {
        int32_t ts = e->states[i].rule->timespan_s;
        if (ts > 0) {
            pthread_mutex_lock(&e->states[i].lock);
            cstate_drop_expired(e, &e->states[i], now - (double)ts);
            cstate_trim(e, &e->states[i], NULL);
            pthread_mutex_unlock(&e->states[i].lock);
        }
    }
    pthread_mutex_unlock(&e->sweep_lock);
}

int corr_on_event(corr_engine_t* e,
                  const uint32_t* matched_rids,
                  size_t n_rids,
                  corr_field_fn field_fn,
                  void* field_ctx,
                  double ts,
                  corr_fire_t* out,
                  size_t max_out,
                  const char** grp_scratch,
                  size_t grp_scratch_cap) {
    return corr_on_event_apply(e, matched_rids, n_rids, field_fn, field_ctx, ts, out, max_out, grp_scratch,
                               grp_scratch_cap, NULL, NULL);
}

/* Folded group values that fit here stay on the stack; longer ones take
 * one heap block per event. */
#define CORR_FOLD_STACK 512

/* The values r keys its groups on when it folds a field: kv filled from stk,
 * or from a heap block left in *heap for the caller to free. NULL on OOM. */
static const char* const* corr_fold_vals(
    const corr_rule_t* r, const char* const* vals, const char** kv, char* stk, size_t stk_cap, char** heap) {
    const size_t need = corr_rule_group_key(r, vals, kv, stk, stk_cap);
    if (need <= stk_cap) return kv;
    *heap = malloc(need);
    if (*heap == NULL) return NULL;
    (void)corr_rule_group_key(r, vals, kv, *heap, need);
    return kv;
}

int corr_on_event_apply(corr_engine_t* e,
                        const uint32_t* matched_rids,
                        size_t n_rids,
                        corr_field_fn field_fn,
                        void* field_ctx,
                        double ts,
                        corr_fire_t* out,
                        size_t max_out,
                        const char** grp_scratch,
                        size_t grp_scratch_cap,
                        corr_apply_fn apply,
                        void* apply_ctx) {
    if (!e || e->n_states == 0 || n_rids == 0) return 0;

    double sweep_now;
    if (!bound_event_time(e, &ts, &sweep_now)) return 0;
    sweep_if_due(e, sweep_now);

    /* Which correlations care about any rid on this event? Mark them via a
     * per-call interested flag stored on the state (cleared after use). We use
     * a small dynamic visited set to avoid O(n_states) scans. */
    int fired_count = 0;
    size_t scratch_used = 0;

    /* Collect interested correlation indices (dedup via the rid index entries;
     * a correlation may be hit by several rids, guard against double-eval). */
    /* Use a transient bitmap on the stack-free path: walk rid watches, and for
     * each candidate correlation evaluate once. We dedup with the state's
     * local visited array sized to n_states. */
    /* Small n_states in practice; allocate a visited byte array. */
    unsigned char* visited = calloc(e->n_states, 1);
    if (!visited) {
        CS_INC(&e->stats, oom_dropped);
        return 0; /* OOM: skip this event rather than risk double-fire */
    }

    for (size_t ri = 0; ri < n_rids; ri++) {
        const rid_watch_t* w = rid_index_find(e, matched_rids[ri]);
        if (!w) continue;
        for (uint32_t wi = 0; wi < w->n; wi++) {
            uint32_t ci = w->corr_idx[wi];
            if (visited[ci]) continue;
            visited[ci] = 1;

            corr_state_t* st = &e->states[ci];
            const corr_rule_t* r = st->rule;
            double timespan = (double)r->timespan_s;
            double window_start = ts - timespan;

            /* Resolve group-by values; a missing field skips THIS correlation.
             * Aliases pick the field names for the rid that selected this
             * correlation on this event. */
            const char* const* gfields = corr_group_fields(r, matched_rids[ri]);
            const char* gvals[CORR_MAX_GROUP_FIELDS];
            int missing = 0;
            for (size_t g = 0; g < r->n_group_by; g++) {
                const char* fname = (gfields != NULL) ? gfields[g] : NULL;
                const char* v = (field_fn && fname) ? field_fn(field_ctx, fname) : NULL;
                if (v == NULL) {
                    missing = 1;
                    break;
                }
                gvals[g] = v;
            }
            if (missing) {
                CS_INC(&e->stats, event_skipped_missing_field);
                continue;
            }
            /* The key folds the fields the rule asks for; gvals keeps the event's
             * own spelling for the fire evidence. */
            const char* const* kvals = gvals;
            const char* kbuf[CORR_MAX_GROUP_FIELDS];
            char fold_stk[CORR_FOLD_STACK];
            char* fold_heap = NULL;
            if (r->group_by_fold != 0) {
                kvals = corr_fold_vals(r, gvals, kbuf, fold_stk, sizeof(fold_stk), &fold_heap);
                if (kvals == NULL) {
                    CS_INC(&e->stats, oom_dropped);
                    continue;
                }
            }
            if (apply != NULL && !apply(apply_ctx, r, kvals, r->n_group_by)) {
                if (fold_heap != NULL) free(fold_heap);
                continue;
            }

            /* Everything that reads or mutates THIS correlation's group map runs
             * under its per-state lock: cstate_get_or_create, the per-type
             * evaluation, the re-fire deadline, and the observed-count read.  A
             * concurrent worker on a DIFFERENT correlation holds a different lock
             * and runs in parallel; two workers on the same correlation serialise
             * here (correctly) but never on the line-rate match path. */
            pthread_mutex_lock(&st->lock);
            group_t* gs = cstate_get_or_create(e, st, kvals, r->n_group_by, 1u, ts);
            if (fold_heap != NULL) free(fold_heap); /* the group holds its own copy of the key */
            if (!gs) {
                pthread_mutex_unlock(&st->lock);
                CS_INC(&e->stats, oom_dropped);
                continue; /* OOM admitting the group */
            }
            if (ts > gs->last_update) gs->last_update = ts; /* a late event never ages the group */

            /* Base rids of THIS correlation that fired on THIS event. */
            uint32_t hit_buf[CORR_MAX_SEEN_RULES];
            size_t n_hit = 0;
            for (size_t bi = 0; bi < r->n_base_rule_ids; bi++) {
                uint32_t want = r->base_rule_ids[bi];
                for (size_t k = 0; k < n_rids; k++)
                    if (matched_rids[k] == want) {
                        if (n_hit < CORR_MAX_SEEN_RULES)
                            hit_buf[n_hit++] = want;
                        else
                            CS_INC(&e->stats, hits_truncated);
                        break;
                    }
            }
            if (n_hit == 0) {
                cstate_unlock(e, st, gs);
                continue; /* none of this correlation's bases on this event */
            }

            int fired_now = 0;
            double vagg = 0.0; /* value_sum/avg aggregate, for the fire record */
            switch (r->type) {
                case CORR_EVENT_COUNT:
                    fired_now = eval_event_count(r, gs, ts, window_start, &e->stats);
                    break;
                case CORR_VALUE_COUNT: {
                    const char* vv = field_fn ? field_fn(field_ctx, r->value_field) : NULL;
                    fired_now = eval_value_count(r, gs, vv, e->caps.max_distinct, ts, window_start, &e->stats);
                    break;
                }
                case CORR_VALUE_SUM:
                case CORR_VALUE_AVG: {
                    const char* vv = field_fn ? field_fn(field_ctx, r->value_field) : NULL;
                    fired_now =
                        eval_value_sum_avg(r, gs, vv, r->type == CORR_VALUE_AVG, ts, window_start, &e->stats, &vagg);
                    break;
                }
                case CORR_VALUE_PERCENTILE:
                case CORR_VALUE_MEDIAN: {
                    const char* vv = field_fn ? field_fn(field_ctx, r->value_field) : NULL;
                    fired_now = eval_value_percentile(r, gs, vv, ts, window_start, &e->stats, st->scratch,
                                                      st->scratch_cap, &vagg);
                    break;
                }
                case CORR_TEMPORAL:
                    fired_now = eval_temporal(r, gs, hit_buf, n_hit, ts, window_start, &e->stats);
                    break;
                case CORR_TEMPORAL_ORDERED:
                    /* With a SEP #198 condition, also track the seen set so the
                     * boolean (incl. `not` absence terms, which are NOT part of
                     * the order) can gate the ordered-sequence fire. */
                    if (r->n_cond > 0) temporal_record_seen(gs, hit_buf, n_hit, ts, window_start, &e->stats);
                    if (e->caps.watermark_s > 0.0 && e->caps.event_time_ordering) {
                        fired_now = eval_temporal_ordered_wm(r, gs, hit_buf, n_hit, ts, window_start,
                                                             e->caps.watermark_s, &e->stats);
                    } else {
                        fired_now = eval_temporal_ordered(r, gs, hit_buf, n_hit, ts, window_start,
                                                          e->caps.event_time_ordering, &e->stats);
                    }
                    if (fired_now && r->n_cond > 0)
                        fired_now = corr_cond_eval(r->cond, r->n_cond, corr_seen_mask(r, gs));
                    break;
                case CORR_BEACONING:
                    fired_now = eval_beaconing(r, gs, ts, window_start, &e->stats);
                    break;
                case CORR_TYPE__MAX:
                default:
                    break;
            }

            if (!fired_now) {
                cstate_unlock(e, st, gs);
                continue;
            }

            /* Re-fire suppression: stay lit for one window after firing. */
            if (ts < gs->fired_until) {
                cstate_unlock(e, st, gs);
                CS_INC(&e->stats, fires_suppressed);
                continue;
            }
            gs->fired_until = ts + timespan * CORR_REFIRE_FRACTION;

            /* Read the observed count while still holding the lock: once released,
             * another worker may evict this group. */
            int64_t observed_val;
            const char* observed_vfield = NULL;
            int fire_remote = gs->merge_remote ? 1 : 0;
            if (r->type == CORR_VALUE_COUNT) {
                observed_val = (int64_t)gs->distinct.count;
                observed_vfield = r->value_field;
            } else if (r->type == CORR_VALUE_SUM || r->type == CORR_VALUE_AVG || r->type == CORR_VALUE_PERCENTILE ||
                       r->type == CORR_VALUE_MEDIAN) {
                observed_val = observed_i64(vagg); /* aggregate, truncated for the int64 observed field */
                observed_vfield = r->value_field;
            } else if (r->type == CORR_EVENT_COUNT) {
                observed_val = (int64_t)gs->ev_len;
            } else if (r->type == CORR_BEACONING) {
                observed_val = (int64_t)gs->ev_len; /* beaconing: events in the periodic window */
            } else {
                observed_val = (int64_t)r->n_base_rule_ids;
            }
            cstate_unlock(e, st, gs);

            /* Build the activation.  out[] and grp_scratch are caller-owned,
             * per-worker storage, so no engine lock is held here. */
            if ((size_t)fired_count < max_out) {
                corr_fire_t* f = &out[fired_count];
                corr_tier_t tier = corr_tier_for(r->type, r->level);
                f->rule_id = r->id;
                f->title = r->title;
                f->type = r->type;
                f->technique = r->mitre;
                f->level = r->level ? r->level : "medium";
                f->tier = tier;
                f->fidelity_weight = corr_tier_weight(tier);
                f->group_by = r->group_by;
                f->n_group = r->n_group_by;
                f->threshold = r->cond_count;
                f->base_rule_ids = r->base_rule_ids;
                f->n_base_rule_ids = r->n_base_rule_ids;
                /* Snapshot the group VALUE pointers into the caller's per-worker
                 * scratch; the strings themselves are caller field values valid
                 * for the whole doAction (the field_fn contract). */
                if (r->n_group_by > 0 && grp_scratch != NULL && scratch_used + r->n_group_by <= grp_scratch_cap) {
                    const char** slot = &grp_scratch[scratch_used];
                    for (size_t g = 0; g < r->n_group_by; g++) slot[g] = gvals[g];
                    f->group = slot;
                    scratch_used += r->n_group_by;
                } else {
                    if (r->n_group_by > 0) CS_INC(&e->stats, group_evidence_dropped);
                    f->group = NULL;
                }
                f->observed = observed_val;
                f->value_field = observed_vfield;
                f->remote = fire_remote;
            } else {
                /* Fired, but the caller's out[] is full: the count still
                 * reflects it, the activation payload is dropped. */
                CS_INC(&e->stats, fires_truncated);
            }
            fired_count++;
        }
    }

    free(visited);
    return fired_count;
}

static corr_state_t* corr_state_by_id(corr_engine_t* e, const char* id) {
    if (!e || !id) return NULL;
    for (size_t i = 0; i < e->n_states; i++)
        if (e->states[i].rule->id && strcmp(e->states[i].rule->id, id) == 0) return &e->states[i];
    return NULL;
}

int corr_on_contribution(corr_engine_t* e,
                         const corr_contrib_t* c,
                         corr_field_fn field_fn,
                         void* field_ctx,
                         corr_fire_t* out,
                         size_t max_out,
                         const char** grp_scratch,
                         size_t grp_scratch_cap) {
    if (!e || !c) return 0;
    if (c->kind == CORR_CONTRIB_EVENT)
        return corr_on_event(e, c->rids, c->n_rids, field_fn, field_ctx, c->ts, out, max_out, grp_scratch,
                             grp_scratch_cap);
    if (c->corr_id == NULL || c->corr_id[0] == '\0') return 0;

    double ts = c->ts, sweep_now;
    if (!bound_event_time(e, &ts, &sweep_now)) return 0;
    sweep_if_due(e, sweep_now);
    corr_state_t* st = corr_state_by_id(e, c->corr_id);
    if (!st) return 0;
    const corr_rule_t* r = st->rule;
    /* A partial only means something to the type that emits it, and the ring
     * layout differs per type (ev_val only exists for value_sum/avg). */
    if ((int)c->kind != corr_contrib_kind_for(r->type)) return 0;
    if (c->n_group != r->n_group_by) {
        CS_INC(&e->stats, event_skipped_missing_field);
        return 0;
    }
    const char* gvals[CORR_MAX_GROUP_FIELDS];
    for (size_t g = 0; g < r->n_group_by; g++) {
        if (c->group_vals == NULL || c->group_vals[g] == NULL) {
            CS_INC(&e->stats, event_skipped_missing_field);
            return 0;
        }
        gvals[g] = c->group_vals[g];
    }

    double timespan = (double)r->timespan_s;
    double window_start = ts - timespan;
    /* A peer folds before it routes, but the owner folds again: folding is
     * idempotent, and a partial from a peer that does not fold still lands
     * in the right group here. */
    const char* const* kvals = gvals;
    const char* kbuf[CORR_MAX_GROUP_FIELDS];
    char fold_stk[CORR_FOLD_STACK];
    char* fold_heap = NULL;
    if (r->group_by_fold != 0) {
        kvals = corr_fold_vals(r, gvals, kbuf, fold_stk, sizeof(fold_stk), &fold_heap);
        if (kvals == NULL) {
            CS_INC(&e->stats, oom_dropped);
            return 0;
        }
    }
    pthread_mutex_lock(&st->lock);
    group_t* gs = cstate_get_or_create(e, st, kvals, r->n_group_by, c->count ? c->count : 1u, ts);
    if (fold_heap != NULL) free(fold_heap); /* the group holds its own copy of the key */
    if (!gs) {
        pthread_mutex_unlock(&st->lock);
        CS_INC(&e->stats, oom_dropped);
        return 0;
    }
    if (ts > gs->last_update) gs->last_update = ts; /* a late event never ages the group */
    gs->merge_remote = 1;

    /* A partial of n events lands in the ring as n entries at ts. More than
     * the ring holds would overwrite itself, so n is capped at ev_max. */
    uint32_t n = c->count ? c->count : 1u;
    if (n > gs->ev_max) n = gs->ev_max;
    int fired_now = 0;
    double vagg = 0.0;
    switch (c->kind) {
        case CORR_CONTRIB_COUNT:
            for (uint32_t i = 0; i < n; i++) ev_push_ts(gs, ts, window_start, &e->stats);
            ev_prune(gs, window_start);
            fired_now = cmp_threshold((int64_t)gs->ev_len, r->cond_op, r->cond_count);
            break;
        case CORR_CONTRIB_SUM: {
            /* Spread the sum over the n entries: the window sum stays exact,
             * and the average counts the n remote events. */
            const double each = c->numeric / (double)n;
            for (uint32_t i = 0; i < n; i++)
                if (!ev_push_val(gs, ts, each, window_start, &e->stats)) break;
            ev_prune(gs, window_start);
            fired_now = sum_avg_fires(r, gs, r->type == CORR_VALUE_AVG, &vagg);
            break;
        }
        case CORR_CONTRIB_DISTINCT:
            if (c->value != NULL)
                fired_now = eval_value_count(r, gs, c->value, e->caps.max_distinct, ts, window_start, &e->stats);
            break;
        case CORR_CONTRIB_SEEN: {
            uint32_t rids[CORR_MAX_SEEN_RULES];
            size_t n_rids = 0;
            size_t nb = r->n_base_rule_ids < CORR_MAX_SEEN_RULES ? r->n_base_rule_ids : CORR_MAX_SEEN_RULES;
            for (size_t i = 0; i < nb; i++)
                if (c->seen_mask & (1ull << i)) rids[n_rids++] = r->base_rule_ids[i];
            fired_now = eval_temporal(r, gs, rids, n_rids, ts, window_start, &e->stats);
            break;
        }
        case CORR_CONTRIB_EVENT:
        default:
            break;
    }

    if (!fired_now) {
        cstate_unlock(e, st, gs);
        return 0;
    }
    if (ts < gs->fired_until) {
        cstate_unlock(e, st, gs);
        CS_INC(&e->stats, fires_suppressed);
        return 0;
    }
    gs->fired_until = ts + timespan * CORR_REFIRE_FRACTION;
    int64_t observed_val;
    const char* observed_vfield = NULL;
    if (r->type == CORR_VALUE_COUNT) {
        observed_val = (int64_t)gs->distinct.count;
        observed_vfield = r->value_field;
    } else if (r->type == CORR_VALUE_SUM || r->type == CORR_VALUE_AVG) {
        observed_val = observed_i64(vagg);
        observed_vfield = r->value_field;
    } else if (r->type == CORR_EVENT_COUNT) {
        observed_val = (int64_t)gs->ev_len;
    } else {
        observed_val = (int64_t)r->n_base_rule_ids;
    }
    cstate_unlock(e, st, gs);

    if (max_out == 0 || out == NULL) {
        CS_INC(&e->stats, fires_truncated);
        return 1;
    }
    corr_fire_t* f = &out[0];
    corr_tier_t tier = corr_tier_for(r->type, r->level);
    f->rule_id = r->id;
    f->title = r->title;
    f->type = r->type;
    f->technique = r->mitre;
    f->level = r->level ? r->level : "medium";
    f->tier = tier;
    f->fidelity_weight = corr_tier_weight(tier);
    f->group_by = r->group_by;
    f->n_group = r->n_group_by;
    f->threshold = r->cond_count;
    f->base_rule_ids = r->base_rule_ids;
    f->n_base_rule_ids = r->n_base_rule_ids;
    f->observed = observed_val;
    f->value_field = observed_vfield;
    f->remote = 1;
    if (r->n_group_by > 0 && grp_scratch != NULL && r->n_group_by <= grp_scratch_cap) {
        for (size_t g = 0; g < r->n_group_by; g++) grp_scratch[g] = gvals[g];
        f->group = grp_scratch;
    } else {
        if (r->n_group_by > 0) CS_INC(&e->stats, group_evidence_dropped);
        f->group = NULL;
    }
    return 1;
}

int corr_contrib_kind_for(corr_type_t t) {
    switch (t) {
        case CORR_EVENT_COUNT:
            return (int)CORR_CONTRIB_COUNT;
        case CORR_VALUE_SUM:
        case CORR_VALUE_AVG:
            return (int)CORR_CONTRIB_SUM;
        case CORR_VALUE_COUNT:
            return (int)CORR_CONTRIB_DISTINCT;
        case CORR_TEMPORAL:
            return (int)CORR_CONTRIB_SEEN;
        case CORR_TEMPORAL_ORDERED:
        case CORR_BEACONING:
        case CORR_VALUE_PERCENTILE:
        case CORR_VALUE_MEDIAN:
        case CORR_TYPE__MAX:
        default:
            return -1;
    }
}

const corr_rule_t* corr_engine_rule_at(const corr_engine_t* e, size_t i) {
    if (!e || i >= e->n_states) return NULL;
    return e->states[i].rule;
}

/* Lowercase the ASCII A-Z bytes of a word, eight at a time. Each byte's low
 * seven bits plus a bias sets bit 7 when the byte is >= 'A' and again when it
 * is > 'Z'; no sum carries into the next byte. A byte with bit 7 set (UTF-8
 * lead or continuation) is never touched. */
static inline uint64_t corr_fold_word(uint64_t x) {
    const uint64_t ones = 0x0101010101010101ull;
    const uint64_t high = ones * 0x80u;
    const uint64_t low7 = x & ~high;
    const uint64_t ge_a = low7 + ones * (uint64_t)(0x80 - 'A');
    const uint64_t gt_z = low7 + ones * (uint64_t)(0x80 - 'Z' - 1);
    return x | (((ge_a & ~gt_z & ~x) & high) >> 2);
}

/* Copy n bytes lowercasing ASCII A-Z; every other byte, UTF-8 included, is
 * kept. Whole words, then one last word that overlaps the previous one
 * (folding twice gives the same bytes). */
static void corr_fold_copy(char* restrict dst, const char* restrict src, size_t n) {
    uint64_t w;
    if (n < 8) {
        for (size_t i = 0; i < n; i++) {
            const unsigned char c = (unsigned char)src[i];
            dst[i] = (char)(c + ((unsigned char)(c - 'A') < 26u ? 32u : 0u));
        }
        return;
    }
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        memcpy(&w, src + i, 8);
        w = corr_fold_word(w);
        memcpy(dst + i, &w, 8);
    }
    if (i < n) {
        memcpy(&w, src + n - 8, 8);
        w = corr_fold_word(w);
        memcpy(dst + n - 8, &w, 8);
    }
}

size_t corr_rule_group_key(
    const corr_rule_t* r, const char* const* group_vals, const char** out, char* buf, size_t cap) {
    if (!r || !group_vals || !out) return 0;
    if (r->n_group_by > CORR_MAX_GROUP_FIELDS) return SIZE_MAX;
    size_t need = 0;
    for (size_t g = 0; g < r->n_group_by; g++) {
        const char* v = group_vals[g];
        if (!((r->group_by_fold >> g) & 1u) || v == NULL) {
            out[g] = v;
            continue;
        }
        const size_t n = strlen(v);
        if (buf != NULL && need <= cap && cap - need > n) {
            char* d = buf + need;
            corr_fold_copy(d, v, n);
            d[n] = '\0';
            out[g] = d;
        }
        need += n + 1;
    }
    return need;
}

const char* const* corr_rule_group_fields(const corr_rule_t* r, const uint32_t* rids, size_t n_rids) {
    if (!r) return NULL;
    if (rids)
        for (size_t k = 0; k < n_rids; k++)
            for (size_t b = 0; b < r->n_base_rule_ids; b++)
                if (r->base_rule_ids[b] == rids[k]) return corr_group_fields(r, rids[k]);
    return r->group_by;
}

int corr_value_number(const char* s, double* out) {
    double v;
    if (!out || !sg_to_f64(s, s ? strlen(s) : 0, &v)) return 0;
    *out = v;
    return 1;
}

int corr_rule_hits(const corr_rule_t* r, const uint32_t* rids, size_t n_rids) {
    if (!r || !rids || n_rids == 0) return 0;
    for (size_t b = 0; b < r->n_base_rule_ids; b++) {
        for (size_t k = 0; k < n_rids; k++)
            if (rids[k] == r->base_rule_ids[b]) return 1;
    }
    return 0;
}

/* djb2 step over a NUL-terminated string, continuing from h. */
static unsigned corr_djb2_feed(unsigned h, const char* s) {
    if (s != NULL) {
        while (*s) h = ((h << 5) + h) + (unsigned char)*s++;
    }
    return h;
}

/* murmur3 fmix32. djb2's multiplier 33 is 1 modulo every power of two up to
 * 2^5, so djb2 % n for n in {2, 4, 8, 16, 32} is a byte sum of the key:
 * anagrams collide and one changed byte picks the owner. The finalizer mixes
 * every input bit into the low bits, with no seed, so every peer still agrees. */
static unsigned corr_fmix32(unsigned h) {
    h ^= h >> 16;
    h *= 0x85ebca6bu;
    h ^= h >> 13;
    h *= 0xc2b2ae35u;
    h ^= h >> 16;
    return h;
}

size_t corr_owner_key(char* buf, size_t cap, const char* corr_id, const char* const* group_vals, size_t n_group) {
    if (!buf || cap == 0) return 0;
    size_t n = 0;
    const char* id = corr_id ? corr_id : "";
    size_t idl = strlen(id);
    if (idl + 1 > cap) return 0;
    memcpy(buf, id, idl);
    n = idl;
    for (size_t i = 0; i < n_group; i++) {
        const char* v = (group_vals && group_vals[i]) ? group_vals[i] : "";
        size_t vl = strlen(v);
        if (n + 1 + vl + 1 > cap) return 0;
        buf[n++] = '\t';
        memcpy(buf + n, v, vl);
        n += vl;
    }
    buf[n] = '\0';
    return n;
}

/* Hashes the corr_owner_key bytes as they stream, so a key of any length has
 * an owner. The value equals rsyslog omfwd pool.policy="hash" over the same
 * key, which is how the transport delivers a contribution to its owner. */
size_t corr_owner_index(const char* corr_id, const char* const* group_vals, size_t n_group, size_t n_peers) {
    unsigned h = 5381;
    if (n_peers == 0) return 0;
    h = corr_djb2_feed(h, corr_id ? corr_id : "");
    for (size_t i = 0; i < n_group; i++) {
        h = ((h << 5) + h) + (unsigned char)'\t';
        h = corr_djb2_feed(h, (group_vals && group_vals[i]) ? group_vals[i] : "");
    }
    return (size_t)(corr_fmix32(h) % (unsigned)n_peers);
}
