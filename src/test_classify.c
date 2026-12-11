/* test_classify.c
 * Standalone unit tests for the libsigma correlation engine (classify_corr.c).
 * No third-party dependency, pure libc, runs anywhere.  This is THE acceptance
 * gate; `make test` runs it as a CI gate.
 *
 * Cases: event_count at-threshold, value_count distinct-only, temporal any
 * order, temporal_ordered in/out-of-order, window expiry, re-fire suppression,
 * the bounded-eviction / anti-exhaustion caps.
 *
 * Expiry is driven by an explicit monotonic `ts` passed into corr_on_event (the
 * same clock the caller supplies), so expiry is deterministic: no sleeps, no
 * flakiness.
 *
 * Build: cc -std=c11 -O2 -Wall -Wextra -I. -o /tmp/tcorr \
 *           test_classify.c classify_corr.c && /tmp/tcorr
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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <assert.h>
#include <stdbool.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, msg)                 \
    do {                                 \
        if (cond) {                      \
            g_pass++;                    \
        } else {                         \
            g_fail++;                    \
            printf("  FAIL: %s\n", msg); \
        }                                \
    } while (0)

/* ---------------------------------------------------------------------------
 * A tiny event model: a flat (key,value) list + the matched rule-ids.  The
 * field resolver answers group-by / value_count field lookups from it.
 * ------------------------------------------------------------------------- */
typedef struct {
    const char *k, *v;
} kv_t;
typedef struct {
    const kv_t* kv;
    size_t n;
} event_t;

static const char* ev_field(void* ctx, const char* name) {
    const event_t* e = (const event_t*)ctx;
    for (size_t i = 0; i < e->n; i++)
        if (strcmp(e->kv[i].k, name) == 0) return e->kv[i].v;
    return NULL;
}

/* Feed an event built from inline arrays. Returns the fire count; copies the
 * first fire (if any) into *out_first. */
static int feed(corr_engine_t* e,
                const char* ip,
                const char* user,
                const uint32_t* rids,
                size_t n_rids,
                double ts,
                corr_fire_t* out_first) {
    kv_t kv[2];
    size_t n = 0;
    if (ip) {
        kv[n].k = "source.ip";
        kv[n].v = ip;
        n++;
    }
    if (user) {
        kv[n].k = "user.name";
        kv[n].v = user;
        n++;
    }
    event_t ev = {kv, n};
    corr_fire_t fires[8];
    /* Per-worker group scratch; function-static so a returned fire's group
     * pointers stay valid until the next feed() (single-threaded test). */
    static const char* scratch[8 * CORR_MAX_GROUP_FIELDS];
    int nf = corr_on_event(e, rids, n_rids, ev_field, &ev, ts, fires, 8, scratch, sizeof(scratch) / sizeof(scratch[0]));
    if (nf > 0 && out_first) *out_first = fires[0];
    return nf;
}

/* ---------------------------------------------------------------------------
 * Shared fixtures (mirror the Python EVENT_COUNT / VALUE_COUNT / TEMPORAL /
 * TEMPORAL_ORDERED dicts).  The caller owns the backing arrays for the engine's
 * lifetime, so these live as file-scope statics.
 * ------------------------------------------------------------------------- */
static const uint32_t BASE_1[] = {1};
static const uint32_t BASE_123[] = {1, 2, 3};
static const uint32_t BASE_12[] = {1, 2};
static const char* GB_IP_USER[] = {"source.ip", "user.name"};
static const char* GB_IP[] = {"source.ip"};

static corr_rule_t mk_event_count(void) {
    corr_rule_t r;
    memset(&r, 0, sizeof(r));
    r.id = "brute";
    r.title = "Brute force";
    r.type = CORR_EVENT_COUNT;
    r.base_rule_ids = BASE_1;
    r.n_base_rule_ids = 1;
    r.group_by = GB_IP_USER;
    r.n_group_by = 2;
    r.cond_op = CORR_OP_GTE;
    r.cond_count = 10;
    r.timespan_s = 300;
    r.level = "high";
    r.mitre = "T1110.001";
    return r;
}

static corr_rule_t mk_value_count(void) {
    corr_rule_t r;
    memset(&r, 0, sizeof(r));
    r.id = "spray";
    r.title = "Spray";
    r.type = CORR_VALUE_COUNT;
    r.base_rule_ids = BASE_1;
    r.n_base_rule_ids = 1;
    r.group_by = GB_IP;
    r.n_group_by = 1;
    r.value_field = "user.name";
    r.cond_op = CORR_OP_GTE;
    r.cond_count = 5;
    r.timespan_s = 600;
    r.level = "high";
    r.mitre = "T1110.003";
    return r;
}

static corr_rule_t mk_temporal(void) {
    corr_rule_t r;
    memset(&r, 0, sizeof(r));
    r.id = "cluster";
    r.title = "Cluster";
    r.type = CORR_TEMPORAL;
    r.base_rule_ids = BASE_123;
    r.n_base_rule_ids = 3;
    r.group_by = GB_IP;
    r.n_group_by = 1;
    r.cond_op = CORR_OP_GTE;
    r.cond_count = 3;
    r.timespan_s = 600;
    r.level = "high";
    r.mitre = "T1078";
    return r;
}

static corr_rule_t mk_temporal_ordered(void) {
    corr_rule_t r;
    memset(&r, 0, sizeof(r));
    r.id = "chain";
    r.title = "Chain";
    r.type = CORR_TEMPORAL_ORDERED;
    r.base_rule_ids = BASE_12;
    r.n_base_rule_ids = 2;
    r.ordered_rule_ids = BASE_12;
    r.n_ordered_rule_ids = 2;
    r.group_by = GB_IP;
    r.n_group_by = 1;
    r.cond_op = CORR_OP_GTE;
    r.cond_count = 2;
    r.timespan_s = 600;
    r.level = "critical";
    r.mitre = "T1078";
    return r;
}

/* ===========================================================================
 * event_count
 * ========================================================================= */
static void test_event_count(void) {
    corr_rule_t r = mk_event_count();
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    assert(e);

    /* test_fires_at_threshold: first 9 don't fire, the 10th does. */
    corr_fire_t f;
    memset(&f, 0, sizeof(f));
    for (int i = 0; i < 9; i++)
        CHECK(feed(e, "203.0.113.9", "root", BASE_1, 1, 100.0, NULL) == 0,
              "event_count: should not fire before threshold");
    int nf = feed(e, "203.0.113.9", "root", BASE_1, 1, 100.0, &f);
    CHECK(nf == 1, "event_count: fires AT threshold (10th)");
    CHECK(f.rule_id && strcmp(f.rule_id, "brute") == 0, "event_count: rule_id=brute");
    CHECK(f.observed == 10, "event_count: observed==10");
    CHECK(f.technique && strcmp(f.technique, "T1110.001") == 0, "event_count: technique");
    CHECK(f.tier == CORR_TIER_STRONG, "event_count high-level: STRONG");
    CHECK(f.n_group == 2 && f.group && strcmp(f.group[0], "203.0.113.9") == 0 && strcmp(f.group[1], "root") == 0,
          "event_count: group evidence");
    corr_engine_free(e);

    /* test_distinct_groups_counted_separately: 9 root + 9 admin, neither hits 10. */
    e = corr_engine_new(&r, 1, corr_caps_default());
    for (int i = 0; i < 9; i++)
        CHECK(feed(e, "203.0.113.9", "root", BASE_1, 1, 100.0, NULL) == 0, "event_count: root group under threshold");
    for (int i = 0; i < 9; i++)
        CHECK(feed(e, "203.0.113.9", "admin", BASE_1, 1, 100.0, NULL) == 0,
              "event_count: admin group counted separately, under threshold");
    corr_engine_free(e);

    /* test_missing_group_field_ignored: no user.name -> never attributed. */
    e = corr_engine_new(&r, 1, corr_caps_default());
    for (int i = 0; i < 20; i++)
        CHECK(feed(e, "203.0.113.9", NULL, BASE_1, 1, 100.0, NULL) == 0, "event_count: missing group field => ignored");
    corr_engine_free(e);
}

/* ===========================================================================
 * value_count (DISTINCT only)
 * ========================================================================= */
/* A late event does not make its group look idle: the sweep drops a group
 * on its newest activity, not on the time of the last event it was given. */
static void test_late_event_keeps_group(void) {
    corr_rule_t r = mk_event_count();
    r.cond_count = 9;
    r.timespan_s = 600;
    corr_caps_t caps = corr_caps_default();
    caps.sweep_interval_s = 60.0;
    corr_engine_t* e = corr_engine_new(&r, 1, caps);
    int fired = 0;
    for (int i = 0; i < 5; i++) fired += feed(e, "203.0.113.9", "root", BASE_1, 1, 10000.0 + i, NULL);
    /* in the window of 10004, but older than the next sweep horizon */
    fired += feed(e, "203.0.113.9", "root", BASE_1, 1, 9420.0, NULL);
    /* 10070 sweeps with horizon 9470; the late event has left the window */
    for (int i = 0; i < 4; i++) fired += feed(e, "203.0.113.9", "root", BASE_1, 1, 10070.0 + i, NULL);
    CHECK(fired == 1, "late event: the group survives the sweep, 5 + 4 events fire at 9");
    corr_engine_free(e);
}

static void test_value_count(void) {
    corr_rule_t r = mk_value_count();
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    assert(e);

    /* test_fires_on_n_distinct: a,b,c,d,e -> fires at the 5th DISTINCT. */
    const char* users[] = {"a", "b", "c", "d", "e"};
    corr_fire_t f;
    memset(&f, 0, sizeof(f));
    int total = 0;
    for (int i = 0; i < 5; i++) {
        int nf = feed(e, "203.0.113.9", users[i], BASE_1, 1, 100.0, &f);
        total += nf;
    }
    CHECK(total == 1, "value_count: fires once at 5 distinct");
    CHECK(f.rule_id && strcmp(f.rule_id, "spray") == 0, "value_count: rule_id=spray");
    CHECK(f.observed == 5, "value_count: observed==5 distinct");
    CHECK(f.value_field && strcmp(f.value_field, "user.name") == 0, "value_count: value_field");
    corr_engine_free(e);

    /* test_repeated_value_does_not_advance: same user x20 -> 1 distinct, never 5. */
    e = corr_engine_new(&r, 1, corr_caps_default());
    int fired = 0;
    for (int i = 0; i < 20; i++) fired += feed(e, "203.0.113.9", "same", BASE_1, 1, 100.0, NULL);
    CHECK(fired == 0, "value_count: repeated value counts DISTINCT only");
    corr_engine_free(e);
}

/* ===========================================================================
 * temporal (any order)
 * ========================================================================= */
static void test_temporal(void) {
    corr_rule_t r = mk_temporal();
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    assert(e);

    /* test_fires_when_all_present_any_order: 3, then 1, then 2 -> fire. */
    const uint32_t r3[] = {3}, r1[] = {1}, r2[] = {2};
    corr_fire_t f;
    memset(&f, 0, sizeof(f));
    CHECK(feed(e, "203.0.113.9", "root", r3, 1, 100.0, NULL) == 0, "temporal: 3 alone no fire");
    CHECK(feed(e, "203.0.113.9", "root", r1, 1, 100.0, NULL) == 0, "temporal: +1 no fire");
    int nf = feed(e, "203.0.113.9", "root", r2, 1, 100.0, &f);
    CHECK(nf == 1, "temporal: fires when all 3 seen (any order)");
    CHECK(f.rule_id && strcmp(f.rule_id, "cluster") == 0, "temporal: rule_id=cluster");
    corr_engine_free(e);

    /* test_does_not_fire_with_subset: 1 then 2, rule 3 missing -> no fire. */
    e = corr_engine_new(&r, 1, corr_caps_default());
    CHECK(feed(e, "203.0.113.9", "root", r1, 1, 100.0, NULL) == 0, "temporal subset: 1");
    CHECK(feed(e, "203.0.113.9", "root", r2, 1, 100.0, NULL) == 0, "temporal: subset (missing rule 3) does NOT fire");
    corr_engine_free(e);
}

/* ===========================================================================
 * temporal_ordered
 * ========================================================================= */
static void test_temporal_ordered(void) {
    corr_rule_t r = mk_temporal_ordered();
    const uint32_t r1[] = {1}, r2[] = {2}, r12[] = {1, 2};

    /* test_fires_in_order: 1 then 2 -> fire. */
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    corr_fire_t f;
    memset(&f, 0, sizeof(f));
    CHECK(feed(e, "203.0.113.9", "root", r1, 1, 100.0, NULL) == 0, "ordered: step 1 no fire");
    int nf = feed(e, "203.0.113.9", "root", r2, 1, 100.0, &f);
    CHECK(nf == 1, "ordered: fires in order (1 then 2)");
    CHECK(f.technique && strcmp(f.technique, "T1078") == 0, "ordered: technique T1078");
    corr_engine_free(e);

    /* test_wrong_order_does_not_fire: 2 first, twice -> never advances. */
    e = corr_engine_new(&r, 1, corr_caps_default());
    CHECK(feed(e, "203.0.113.9", "root", r2, 1, 100.0, NULL) == 0, "ordered: 2-first no fire");
    CHECK(feed(e, "203.0.113.9", "root", r2, 1, 100.0, NULL) == 0, "ordered: out-of-order does NOT fire");
    corr_engine_free(e);

    /* test_single_event_carrying_both_steps_completes: {1,2} on one event. */
    e = corr_engine_new(&r, 1, corr_caps_default());
    nf = feed(e, "203.0.113.9", "root", r12, 2, 100.0, &f);
    CHECK(nf == 1 && strcmp(f.rule_id, "chain") == 0, "ordered: single event carrying both steps completes");
    corr_engine_free(e);
}

/* An early step-0 hit must not hide a later complete sequence. */
static void test_temporal_ordered_rearm(void) {
    const uint32_t a[] = {1}, b[] = {2}, c[] = {3};
    corr_rule_t r = mk_temporal_ordered();
    r.timespan_s = 60;

    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    feed(e, "203.0.113.9", NULL, a, 1, 1000.0, NULL);
    feed(e, "203.0.113.9", NULL, a, 1, 1050.0, NULL);
    CHECK(feed(e, "203.0.113.9", NULL, b, 1, 1070.0, NULL) == 1, "ordered rearm: A, A 50 s later, B 20 s after it");
    CHECK(feed(e, "203.0.113.9", NULL, b, 1, 1080.0, NULL) == 0, "ordered rearm: a fire clears every run");
    corr_engine_free(e);

    e = corr_engine_new(&r, 1, corr_caps_default());
    feed(e, "203.0.113.9", NULL, a, 1, 0.0, NULL);
    CHECK(feed(e, "203.0.113.9", NULL, b, 1, 70.0, NULL) == 0, "ordered rearm: A and B a window apart");
    corr_engine_free(e);

    /* Three steps: the run anchored at the second A completes. */
    static const uint32_t ABC[] = {1, 2, 3};
    r.base_rule_ids = ABC;
    r.n_base_rule_ids = 3;
    r.ordered_rule_ids = ABC;
    r.n_ordered_rule_ids = 3;
    e = corr_engine_new(&r, 1, corr_caps_default());
    feed(e, "203.0.113.9", NULL, a, 1, 0.0, NULL);
    feed(e, "203.0.113.9", NULL, b, 1, 10.0, NULL);
    feed(e, "203.0.113.9", NULL, a, 1, 50.0, NULL);
    feed(e, "203.0.113.9", NULL, b, 1, 70.0, NULL);
    CHECK(feed(e, "203.0.113.9", NULL, c, 1, 100.0, NULL) == 1, "ordered rearm: A B A B C, last A B C in window");
    corr_engine_free(e);

    e = corr_engine_new(&r, 1, corr_caps_default());
    feed(e, "203.0.113.9", NULL, a, 1, 0.0, NULL);
    feed(e, "203.0.113.9", NULL, c, 1, 10.0, NULL);
    CHECK(feed(e, "203.0.113.9", NULL, b, 1, 20.0, NULL) == 0, "ordered rearm: A C B is not in order");
    CHECK(feed(e, "203.0.113.9", NULL, c, 1, 30.0, NULL) == 1, "ordered rearm: then C completes A B C");
    corr_engine_free(e);
}

/* event-time correlation clock (caps.event_time_ordering): temporal_ordered
 * requires each step's EVENT time to be non-decreasing, so a later-processed but
 * earlier-timestamped event cannot fabricate an ordered chain across concurrent
 * sources. Monotonic mode (default) keeps advancing on arrival order. */
static void test_temporal_ordered_event_time(void) {
    corr_rule_t r = mk_temporal_ordered();
    const uint32_t r1[] = {1}, r2[] = {2};
    corr_caps_t evt = corr_caps_default();
    evt.event_time_ordering = 1;

    /* in-order event time (t1 < t2) -> fires. */
    corr_engine_t* e = corr_engine_new(&r, 1, evt);
    assert(e);
    CHECK(feed(e, "198.51.100.1", NULL, r1, 1, 100.0, NULL) == 0, "ordered evt-time: step 1 no fire");
    CHECK(feed(e, "198.51.100.1", NULL, r2, 1, 200.0, NULL) == 1, "ordered evt-time: in-order (t1<t2) fires");
    corr_engine_free(e);

    /* step 2's event time PRECEDES step 1's -> rejected, no fire. */
    e = corr_engine_new(&r, 1, evt);
    CHECK(feed(e, "198.51.100.2", NULL, r1, 1, 200.0, NULL) == 0, "ordered evt-time: step 1 @200 no fire");
    CHECK(feed(e, "198.51.100.2", NULL, r2, 1, 100.0, NULL) == 0,
          "ordered evt-time: step 2 predates step 1 => rejected");
    corr_engine_free(e);

    /* monotonic mode (default): arrival-order advance ignores the ts backslide. */
    e = corr_engine_new(&r, 1, corr_caps_default());
    CHECK(feed(e, "198.51.100.3", NULL, r1, 1, 200.0, NULL) == 0, "ordered mono: step 1 no fire");
    CHECK(feed(e, "198.51.100.3", NULL, r2, 1, 100.0, NULL) == 1,
          "ordered mono: arrival-order advance regardless of ts");
    corr_engine_free(e);
}

/* ===========================================================================
 * window expiry (lazy time eviction), driven by explicit ts advancement.
 * ========================================================================= */
static void test_window_expiry(void) {
    /* event_count, timespan 1s: 9 events at t=100, then 9 at t=101.05, the old
     * 9 fell out of the 1s window, so the count is 9 not 18; the 10th crosses. */
    corr_rule_t r = mk_event_count();
    r.timespan_s = 1;
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    for (int i = 0; i < 9; i++) feed(e, "203.0.113.9", "root", BASE_1, 1, 100.0, NULL);
    double t2 = 101.05; /* > 1s later: the first 9 expire */
    int fired = 0;
    for (int i = 0; i < 9; i++) fired += feed(e, "203.0.113.9", "root", BASE_1, 1, t2, NULL);
    CHECK(fired == 0, "expiry: old events fell out, 9 fresh under threshold");
    int nf = feed(e, "203.0.113.9", "root", BASE_1, 1, t2, NULL);
    CHECK(nf == 1, "expiry: the 10th fresh crosses");
    corr_engine_free(e);

    /* temporal_ordered, timespan 1s: step 1 anchored at t=100; step 2 at
     * t=101.05, the anchor aged out, the chain restarted, no fire. */
    corr_rule_t ro = mk_temporal_ordered();
    ro.timespan_s = 1;
    e = corr_engine_new(&ro, 1, corr_caps_default());
    const uint32_t r1[] = {1}, r2[] = {2};
    CHECK(feed(e, "203.0.113.9", "root", r1, 1, 100.0, NULL) == 0, "ordered-expiry: step1");
    CHECK(feed(e, "203.0.113.9", "root", r2, 1, 101.05, NULL) == 0, "ordered-expiry: anchor aged out => no fire");
    corr_engine_free(e);

    /* value_count, timespan 1s: 4 distinct at t=100; 4 NEW distinct at t=101.05
     *, old 4 expired, new 4 still under 5, no fire. */
    corr_rule_t rv = mk_value_count();
    rv.timespan_s = 1;
    e = corr_engine_new(&rv, 1, corr_caps_default());
    const char* u1[] = {"a", "b", "c", "d"};
    for (int i = 0; i < 4; i++) feed(e, "203.0.113.9", u1[i], BASE_1, 1, 100.0, NULL);
    const char* u2[] = {"e", "f", "g", "h"};
    fired = 0;
    for (int i = 0; i < 4; i++) fired += feed(e, "203.0.113.9", u2[i], BASE_1, 1, 101.05, NULL);
    CHECK(fired == 0, "value_count-expiry: old distinct expired, 4 new under 5");
    corr_engine_free(e);
}

/* ===========================================================================
 * re-fire suppression (one activation per window)
 * ========================================================================= */
static void test_refire_suppression(void) {
    corr_rule_t r = mk_event_count();
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    /* fire at the 10th. */
    int total = 0;
    for (int i = 0; i < 10; i++) total += feed(e, "203.0.113.9", "root", BASE_1, 1, 100.0, NULL);
    CHECK(total == 1, "refire: fires once at threshold");
    /* 5 more within the same window: stays lit, no re-fire. */
    int extra = 0;
    for (int i = 0; i < 5; i++) extra += feed(e, "203.0.113.9", "root", BASE_1, 1, 100.0, NULL);
    CHECK(extra == 0, "refire: suppressed within the window (one per window)");
    corr_engine_free(e);
}

/* ===========================================================================
 * bounded eviction / anti-exhaustion (security)
 * ========================================================================= */
static void test_bounded_eviction(void) {
    /* test_group_cap_lru_evicts: max_groups=3, spray 100 distinct keys -> <=3. */
    corr_rule_t r = mk_event_count();
    corr_caps_t caps = corr_caps_default();
    caps.max_groups = 3;
    corr_engine_t* e = corr_engine_new(&r, 1, caps);
    for (int i = 0; i < 100; i++) {
        char ip[32], user[16];
        snprintf(ip, sizeof(ip), "10.0.0.%d", i);
        snprintf(user, sizeof(user), "u%d", i);
        feed(e, ip, user, BASE_1, 1, 100.0, NULL);
    }
    CHECK(corr_engine_groups_for(e, "brute") <= 3, "LRU group cap: <=3 groups after spraying 100 keys");
    corr_engine_free(e);

    /* test_distinct_set_capped: value_count max_distinct=8, 1000 distinct users
     * -> the set never exceeds 8 (and the spray still fired well before). */
    corr_rule_t rv = mk_value_count();
    caps = corr_caps_default();
    caps.max_distinct = 8;
    e = corr_engine_new(&rv, 1, caps);
    int fired = 0;
    for (int i = 0; i < 1000; i++) {
        char user[16];
        snprintf(user, sizeof(user), "user%d", i);
        corr_fire_t f;
        memset(&f, 0, sizeof(f));
        int nf = feed(e, "203.0.113.9", user, BASE_1, 1, 100.0, &f);
        if (nf) {
            fired += nf;
            CHECK(f.observed <= 8, "distinct cap: observed<=8");
        }
    }
    CHECK(fired > 0, "distinct cap: spray still fires (>=5 distinct seen)");
    corr_engine_free(e);

    /* test_events_per_group_ring_capped: huge threshold, ring=16, 1000 events
     * -> the ring never exceeds 16 (so it never fires). */
    corr_rule_t re = mk_event_count();
    re.cond_count = 1000000;
    caps = corr_caps_default();
    caps.max_events_per_group = 16;
    e = corr_engine_new(&re, 1, caps);
    int any = 0;
    for (int i = 0; i < 1000; i++) any += feed(e, "203.0.113.9", "root", BASE_1, 1, 100.0, NULL);
    CHECK(any == 0, "event ring cap: bounded ring never reaches the 1e6 threshold");
    corr_engine_free(e);

    /* test_total_groups_bounded_across_correlations: two correlations,
     * max_groups=5 each, 50 distinct keys -> total <= 5*2. */
    corr_rule_t rules2[2];
    rules2[0] = mk_event_count();
    rules2[1] = mk_value_count();
    caps = corr_caps_default();
    caps.max_groups = 5;
    e = corr_engine_new(rules2, 2, caps);
    for (int i = 0; i < 50; i++) {
        char ip[32], user[16];
        snprintf(ip, sizeof(ip), "10.1.0.%d", i);
        snprintf(user, sizeof(user), "u%d", i);
        feed(e, ip, user, BASE_1, 1, 100.0, NULL);
    }
    CHECK(corr_engine_total_groups(e) <= 5 * 2, "total groups bounded across correlations (<=10)");
    corr_engine_free(e);
}

/* ===========================================================================
 * Observable boundary counters must actually INCREMENT (every silent cap is
 * observable).  Each cap from test_bounded_eviction is re-driven here and the
 * matching corr_stats_t field is asserted non-zero, so a counter that is wired
 * but never fired (or wired to the wrong branch) is caught.
 * ========================================================================= */
static void test_boundary_counters(void) {
    corr_stats_t st;

    /* groups.evicted: max_groups=3, spray 100 distinct keys. */
    corr_rule_t r = mk_event_count();
    corr_caps_t caps = corr_caps_default();
    caps.max_groups = 3;
    corr_engine_t* e = corr_engine_new(&r, 1, caps);
    for (int i = 0; i < 100; i++) {
        char ip[32], user[16];
        snprintf(ip, sizeof(ip), "10.0.0.%d", i);
        snprintf(user, sizeof(user), "u%d", i);
        feed(e, ip, user, BASE_1, 1, 100.0, NULL);
    }
    corr_engine_stats(e, &st);
    CHECK(st.groups_evicted > 0, "counter: groups.evicted increments under LRU group cap");
    corr_engine_free(e);

    /* distinct.evicted: value_count max_distinct=8, 1000 distinct users. */
    corr_rule_t rv = mk_value_count();
    caps = corr_caps_default();
    caps.max_distinct = 8;
    e = corr_engine_new(&rv, 1, caps);
    for (int i = 0; i < 1000; i++) {
        char user[16];
        snprintf(user, sizeof(user), "user%d", i);
        feed(e, "203.0.113.9", user, BASE_1, 1, 100.0, NULL);
    }
    corr_engine_stats(e, &st);
    CHECK(st.distinct_evicted > 0, "counter: distinct.evicted increments under distinct-set cap");
    corr_engine_free(e);

    /* events.overwritten: huge threshold, ring=16, 1000 events into one group. */
    corr_rule_t re = mk_event_count();
    re.cond_count = 1000000;
    caps = corr_caps_default();
    caps.max_events_per_group = 16;
    e = corr_engine_new(&re, 1, caps);
    for (int i = 0; i < 1000; i++) feed(e, "203.0.113.9", "root", BASE_1, 1, 100.0, NULL);
    corr_engine_stats(e, &st);
    CHECK(st.events_overwritten > 0, "counter: events.overwritten increments when the ring is full");
    corr_engine_free(e);

    /* fires.suppressed: cross the threshold, then keep feeding within the window.
     * mk_event_count fires at 10 (timespan 300); events 11+ at ts inside the lit
     * window are suppressed. */
    corr_rule_t rs = mk_event_count();
    e = corr_engine_new(&rs, 1, corr_caps_default());
    int fires_seen = 0;
    for (int i = 0; i < 20; i++) fires_seen += feed(e, "198.51.100.7", "victim", BASE_1, 1, 100.0 + i, NULL);
    corr_engine_stats(e, &st);
    CHECK(fires_seen == 1, "counter setup: exactly one fire before suppression");
    CHECK(st.fires_suppressed > 0, "counter: fires.suppressed increments inside the lit window");
    corr_engine_free(e);

    /* rules.rejected: three malformed rules at admit time. */
    corr_rule_t bad[4];
    bad[0] = mk_event_count();
    bad[1] = mk_event_count();
    bad[1].id = NULL;
    bad[2] = mk_event_count();
    bad[2].timespan_s = 0;
    bad[3] = mk_value_count();
    bad[3].value_field = NULL;
    e = corr_engine_new(bad, 4, corr_caps_default());
    corr_engine_stats(e, &st);
    CHECK(st.rules_rejected == 3, "counter: rules.rejected == 3 malformed at admit");
    corr_engine_free(e);

    /* event.skipped_missing_field: group_by needs user.name; feed without it. */
    corr_rule_t rm = mk_event_count(); /* group_by = source.ip + user.name */
    e = corr_engine_new(&rm, 1, corr_caps_default());
    for (int i = 0; i < 5; i++) feed(e, "192.0.2.1", NULL, BASE_1, 1, 100.0, NULL);
    corr_engine_stats(e, &st);
    CHECK(st.event_skipped_missing_field > 0,
          "counter: event.skipped_missing_field increments when a group-by field is absent");
    corr_engine_free(e);
}

/* ===========================================================================
 * tier_for_correlation (mirror TestTierForCorrelation)
 * ========================================================================= */
static void test_tier(void) {
    CHECK(corr_tier_for(CORR_TEMPORAL, "low") == CORR_TIER_STRONG, "tier: temporal is STRONG regardless of level");
    CHECK(corr_tier_for(CORR_TEMPORAL_ORDERED, "informational") == CORR_TIER_STRONG,
          "tier: temporal_ordered is STRONG");
    CHECK(corr_tier_for(CORR_EVENT_COUNT, "high") == CORR_TIER_STRONG, "tier: event_count high => STRONG");
    CHECK(corr_tier_for(CORR_EVENT_COUNT, "critical") == CORR_TIER_STRONG, "tier: event_count critical => STRONG");
    CHECK(corr_tier_for(CORR_EVENT_COUNT, "low") == CORR_TIER_WEAK, "tier: event_count low => WEAK");
    CHECK(corr_tier_for(CORR_VALUE_COUNT, "medium") == CORR_TIER_WEAK, "tier: value_count medium => WEAK");
    CHECK(corr_tier_for(CORR_EVENT_COUNT, NULL) == CORR_TIER_WEAK, "tier: NULL level defaults to medium => WEAK");
    /* NEVER CONTEXT: the only two outcomes are WEAK/STRONG; weights match. */
    CHECK(corr_tier_weight(CORR_TIER_STRONG) == 0.6, "tier weight STRONG=0.6");
    CHECK(corr_tier_weight(CORR_TIER_WEAK) == 0.3, "tier weight WEAK=0.3");
}

/* ===========================================================================
 * loader-skip parity: malformed rules are skipped, never fatal.
 * ========================================================================= */
static void test_load_skips_malformed(void) {
    corr_rule_t rules[4];
    rules[0] = mk_event_count(); /* valid */
    rules[1] = mk_event_count();
    rules[1].id = NULL; /* invalid: no id */
    rules[2] = mk_event_count();
    rules[2].timespan_s = 0; /* invalid: non-positive window */
    rules[3] = mk_value_count();
    rules[3].value_field = NULL; /* invalid: value_count w/o field */
    corr_engine_t* e = corr_engine_new(rules, 4, corr_caps_default());
    assert(e);
    CHECK(corr_engine_rule_count(e) == 1, "loader: 3 malformed skipped, 1 admitted");
    corr_engine_free(e);

    /* empty engine: feed is a no-op. */
    e = corr_engine_new(NULL, 0, corr_caps_default());
    assert(e);
    CHECK(feed(e, "203.0.113.9", "root", BASE_1, 1, 100.0, NULL) == 0, "empty engine: feed is a no-op");
    corr_engine_free(e);
}

/* ===========================================================================
 * no-group (global) correlation: group key () collapses to one group.
 * ========================================================================= */
static void test_no_group(void) {
    corr_rule_t r = mk_event_count();
    r.group_by = NULL;
    r.n_group_by = 0;
    r.cond_count = 3;
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    CHECK(feed(e, "a", "x", BASE_1, 1, 100.0, NULL) == 0, "no-group: 1");
    CHECK(feed(e, "b", "y", BASE_1, 1, 100.0, NULL) == 0, "no-group: 2 (same global group)");
    int nf = feed(e, "c", "z", BASE_1, 1, 100.0, NULL);
    CHECK(nf == 1, "no-group: all events share group () => fires at 3");
    CHECK(corr_engine_total_groups(e) == 1, "no-group: exactly one global group");
    corr_engine_free(e);
}

/* ---- F3: value_sum / value_avg -------------------------------------------- */
static int feed_num(
    corr_engine_t* e, const char* ip, const char* field, const char* numstr, double ts, corr_fire_t* out_first) {
    kv_t kv[2];
    size_t n = 0;
    kv[n].k = "source.ip";
    kv[n].v = ip;
    n++;
    kv[n].k = field;
    kv[n].v = numstr;
    n++;
    event_t ev = {kv, n};
    corr_fire_t fires[8];
    static const char* scratch[8 * CORR_MAX_GROUP_FIELDS];
    int nf = corr_on_event(e, BASE_1, 1, ev_field, &ev, ts, fires, 8, scratch, sizeof(scratch) / sizeof(scratch[0]));
    if (nf > 0 && out_first) *out_first = fires[0];
    return nf;
}

static corr_rule_t mk_value_sum(void) {
    corr_rule_t r;
    memset(&r, 0, sizeof(r));
    r.id = "exfil";
    r.title = "Bulk egress";
    r.type = CORR_VALUE_SUM;
    r.base_rule_ids = BASE_1;
    r.n_base_rule_ids = 1;
    r.group_by = GB_IP;
    r.n_group_by = 1;
    r.value_field = "destination.bytes";
    r.cond_op = CORR_OP_GTE;
    r.cond_count = 1000;
    r.timespan_s = 600;
    r.level = "high";
    r.mitre = "T1048";
    return r;
}

static corr_rule_t mk_value_avg(void) {
    corr_rule_t r;
    memset(&r, 0, sizeof(r));
    r.id = "bigreq";
    r.title = "Large avg request";
    r.type = CORR_VALUE_AVG;
    r.base_rule_ids = BASE_1;
    r.n_base_rule_ids = 1;
    r.group_by = GB_IP;
    r.n_group_by = 1;
    r.value_field = "http.request.bytes";
    r.cond_op = CORR_OP_GTE;
    r.cond_count = 500;
    r.timespan_s = 600;
    r.level = "medium";
    r.mitre = NULL;
    return r;
}

static void test_value_sum(void) {
    corr_rule_t r = mk_value_sum();
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    CHECK(e != NULL, "value_sum: engine");
    corr_fire_t f;
    memset(&f, 0, sizeof(f));
    /* 3 x 300 = 900 (< 1000): no fire. */
    CHECK(feed_num(e, "10.0.0.1", "destination.bytes", "300", 100.0, NULL) == 0, "value_sum: 300 no fire");
    CHECK(feed_num(e, "10.0.0.1", "destination.bytes", "300", 101.0, NULL) == 0, "value_sum: 600 no fire");
    CHECK(feed_num(e, "10.0.0.1", "destination.bytes", "300", 102.0, NULL) == 0, "value_sum: 900 no fire");
    /* non-numeric: skipped (not zero), sum stays 900, still no fire. */
    CHECK(feed_num(e, "10.0.0.1", "destination.bytes", "N/A", 103.0, NULL) == 0, "value_sum: non-numeric skipped");
    /* +300 -> 1200 >= 1000: FIRE.  Trailing junk tolerated ("300/tcp" -> 300). */
    int nf = feed_num(e, "10.0.0.1", "destination.bytes", "300/tcp", 104.0, &f);
    CHECK(nf == 1, "value_sum: fires when sum crosses threshold");
    CHECK(f.observed == 1200, "value_sum: observed==1200 (sum)");
    CHECK(f.rule_id && strcmp(f.rule_id, "exfil") == 0, "value_sum: rule_id=exfil");
    /* a different source.ip is a different group: its own sum starts at 0. */
    CHECK(feed_num(e, "10.0.0.2", "destination.bytes", "300", 105.0, NULL) == 0, "value_sum: per-group isolation");
    corr_stats_t st;
    corr_engine_stats(e, &st);
    CHECK(st.values_nonnumeric == 1, "value_sum: values_nonnumeric counted");
    corr_engine_free(e);
}

static corr_rule_t mk_beaconing_bucketed(void);

/* An aggregate past the int64 range saturates the observed field; a bucket
 * index past uint32 is not counted. Both were undefined casts (UBSan). */
static void test_conversions_saturate(void) {
    corr_rule_t r = mk_value_sum();
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    corr_fire_t f;
    memset(&f, 0, sizeof(f));
    int nf = feed_num(e, "10.0.0.1", "destination.bytes", "1e300", 100.0, &f);
    CHECK(nf == 1, "conversions: a huge sum fires");
    CHECK(f.observed == INT64_MAX, "conversions: observed saturates at INT64_MAX");
    corr_engine_free(e);

    r = mk_value_sum();
    r.cond_op = CORR_OP_LTE;
    r.cond_count = 0;
    e = corr_engine_new(&r, 1, corr_caps_default());
    memset(&f, 0, sizeof(f));
    nf = feed_num(e, "10.0.0.1", "destination.bytes", "-1e300", 100.0, &f);
    CHECK(nf == 1, "conversions: a huge negative sum fires");
    CHECK(f.observed == INT64_MIN, "conversions: observed saturates at INT64_MIN");
    corr_engine_free(e);

    r = mk_beaconing_bucketed();
    e = corr_engine_new(&r, 1, corr_caps_default());
    int fired = 0;
    for (int i = 0; i < 8; i++) fired += feed(e, "10.0.0.9", NULL, BASE_1, 1, 1e14 + 3600.0 * i, NULL);
    CHECK(fired == 0, "conversions: a bucket index past uint32 is not counted");
    corr_engine_free(e);
}

static void test_value_avg(void) {
    corr_rule_t r = mk_value_avg();
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    CHECK(e != NULL, "value_avg: engine");
    corr_fire_t f;
    memset(&f, 0, sizeof(f));
    /* avg of {400} = 400 (< 500): no fire (empty window also never fires). */
    CHECK(feed_num(e, "10.0.0.9", "http.request.bytes", "400", 200.0, NULL) == 0, "value_avg: 400 no fire");
    /* avg of {400,600} = 500 (>= 500): FIRE. */
    int nf = feed_num(e, "10.0.0.9", "http.request.bytes", "600", 201.0, &f);
    CHECK(nf == 1, "value_avg: fires when avg crosses threshold");
    CHECK(f.observed == 500, "value_avg: observed==500 (avg)");
    corr_engine_free(e);
}

/* ---- F2: SEP #198 boolean temporal conditions ----------------------------- */
static const uint32_t BASE_ABC[] = {10, 20, 30};
static const uint32_t R10[] = {10}, R20[] = {20}, R30[] = {30};
/* (A AND B) AND (NOT C) in postfix: SEL0 SEL1 AND SEL2 NOT AND. */
static const corr_ctok_t COND_A_B_NOTC[] = {
    {.kind = CORR_C_SEL, .rid_idx = 0},
    {.kind = CORR_C_SEL, .rid_idx = 1},
    {.kind = CORR_C_AND},
    {.kind = CORR_C_SEL, .rid_idx = 2},
    {.kind = CORR_C_NOT},
    {.kind = CORR_C_AND},
};

static corr_rule_t mk_temporal_cond(void) {
    corr_rule_t r;
    memset(&r, 0, sizeof(r));
    r.id = "multi";
    r.title = "A and B and not C";
    r.type = CORR_TEMPORAL;
    r.base_rule_ids = BASE_ABC;
    r.n_base_rule_ids = 3;
    r.group_by = GB_IP;
    r.n_group_by = 1;
    r.cond_count = 3;
    r.timespan_s = 600;
    r.level = "high";
    r.mitre = "T1000";
    r.cond = COND_A_B_NOTC;
    r.n_cond = sizeof(COND_A_B_NOTC) / sizeof(COND_A_B_NOTC[0]);
    return r;
}

static void test_temporal_condition(void) {
    corr_rule_t r = mk_temporal_cond();
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    CHECK(e != NULL, "temporal_cond: engine");
    corr_fire_t f;
    memset(&f, 0, sizeof(f));
    /* group X: A then B, C absent -> (A and B and not C) FIRES. */
    CHECK(feed(e, "X", NULL, R10, 1, 100.0, NULL) == 0, "temporal_cond: A alone no fire");
    int nf = feed(e, "X", NULL, R20, 1, 101.0, &f);
    CHECK(nf == 1, "temporal_cond: A and B (no C) fires");
    CHECK(f.rule_id && strcmp(f.rule_id, "multi") == 0, "temporal_cond: rule_id");
    /* group Y: C first, then A, then B -> `not C` is false, must NOT fire. */
    CHECK(feed(e, "Y", NULL, R30, 1, 200.0, NULL) == 0, "temporal_cond: C alone no fire");
    CHECK(feed(e, "Y", NULL, R10, 1, 201.0, NULL) == 0, "temporal_cond: C then A no fire");
    CHECK(feed(e, "Y", NULL, R20, 1, 202.0, NULL) == 0, "temporal_cond: A and B but C present -> no fire");
    corr_engine_free(e);
}

/* ----------------------------------------------------------------------------
 * beaconing: periodic arrivals of a base rule on a group fire when the
 * inter-arrival coefficient of variation is within tolerance.
 * ------------------------------------------------------------------------- */
static corr_rule_t mk_beaconing(void) {
    corr_rule_t r;
    memset(&r, 0, sizeof(r));
    r.id = "beacon";
    r.title = "Periodic C2 beacon";
    r.type = CORR_BEACONING;
    r.base_rule_ids = BASE_1;
    r.n_base_rule_ids = 1;
    r.group_by = GB_IP;
    r.n_group_by = 1;
    r.cond_op = CORR_OP_GTE;
    r.cond_count = 6; /* >= 6 events in-window */
    r.beacon_cv_permille = 200; /* CV <= 0.20 */
    r.timespan_s = 3600;
    r.level = "high";
    r.mitre = "T1071.001";
    return r;
}

static void test_beaconing(void) {
    /* perfect 60s cadence: builds up, fires exactly when the 6th event lands. */
    {
        corr_rule_t r = mk_beaconing();
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        int fired = 0;
        double ts[] = {100, 160, 220, 280, 340, 400};
        for (int i = 0; i < 6; i++) fired += feed(e, "10.0.0.9", NULL, BASE_1, 1, ts[i], NULL);
        CHECK(fired == 1, "beaconing: perfect cadence fires once at the 6th event");
        corr_engine_free(e);
    }
    /* real beacon with mild jitter (~60s +/- a few): still within tolerance. */
    {
        corr_rule_t r = mk_beaconing();
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        int fired = 0;
        double ts[] = {100, 158, 222, 279, 341, 402};
        for (int i = 0; i < 6; i++) fired += feed(e, "10.0.0.9", NULL, BASE_1, 1, ts[i], NULL);
        CHECK(fired >= 1, "beaconing: jittered-but-regular beacon still fires");
        corr_engine_free(e);
    }
    /* wildly irregular arrivals: high gap-CV, must NEVER fire. */
    {
        corr_rule_t r = mk_beaconing();
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        int fired = 0;
        double ts[] = {100, 130, 400, 410, 900, 1500};
        for (int i = 0; i < 6; i++) fired += feed(e, "10.0.0.9", NULL, BASE_1, 1, ts[i], NULL);
        CHECK(fired == 0, "beaconing: irregular timing does not fire");
        corr_engine_free(e);
    }
    /* regular cadence but below the min-event count: no fire. */
    {
        corr_rule_t r = mk_beaconing();
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        int fired = 0;
        double ts[] = {100, 160, 220, 280, 340};
        for (int i = 0; i < 5; i++) fired += feed(e, "10.0.0.9", NULL, BASE_1, 1, ts[i], NULL);
        CHECK(fired == 0, "beaconing: below min event count does not fire");
        corr_engine_free(e);
    }
    /* a rule with cv_permille=0 or count<3 must be rejected by the loader/engine. */
    {
        corr_rule_t r = mk_beaconing();
        r.beacon_cv_permille = 0;
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        /* invalid rule is skipped -> no group ever fires. */
        int fired = 0;
        double ts[] = {100, 160, 220, 280, 340, 400};
        for (int i = 0; i < 6; i++) fired += feed(e, "10.0.0.9", NULL, BASE_1, 1, ts[i], NULL);
        CHECK(fired == 0, "beaconing: cv_permille=0 rule is rejected");
        corr_engine_free(e);
    }
}

/* bucketed (long-horizon) beaconing: activity-histogram mode with a presence gate. */
static corr_rule_t mk_beaconing_bucketed(void) {
    corr_rule_t r;
    memset(&r, 0, sizeof(r));
    r.id = "beacon-slow";
    r.title = "Low-and-slow beacon";
    r.type = CORR_BEACONING;
    r.base_rule_ids = BASE_1;
    r.n_base_rule_ids = 1;
    r.group_by = GB_IP;
    r.n_group_by = 1;
    r.cond_op = CORR_OP_GTE;
    r.cond_count = 6; /* >= 6 active buckets */
    r.beacon_cv_permille = 200; /* gap-CV <= 0.20 */
    r.beacon_n_buckets = 24; /* 1-day window, hourly buckets (bucket_secs=3600) */
    r.timespan_s = 86400;
    r.level = "high";
    r.mitre = "T1071.001";
    return r;
}

static void test_beaconing_bucketed(void) {
    const double H = 3600.0, base = 1000000.0;
    /* regular hourly beacon: fires when the 6th hourly bucket goes active. */
    {
        corr_rule_t r = mk_beaconing_bucketed();
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        int fired = 0;
        for (int k = 0; k < 6; k++) fired += feed(e, "10.0.0.9", NULL, BASE_1, 1, base + k * H + 5.0, NULL);
        CHECK(fired == 1, "beaconing/bucketed: regular hourly beacon fires");
        corr_engine_free(e);
    }
    /* two events in the SAME hour collapse to one active bucket: still 6 buckets. */
    {
        corr_rule_t r = mk_beaconing_bucketed();
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        int fired = 0;
        for (int k = 0; k < 6; k++) {
            fired += feed(e, "10.0.0.9", NULL, BASE_1, 1, base + k * H + 100.0, NULL);
            fired += feed(e, "10.0.0.9", NULL, BASE_1, 1, base + k * H + 200.0, NULL);
        }
        CHECK(fired == 1, "beaconing/bucketed: two events/bucket = one active bucket");
        corr_engine_free(e);
    }
    /* irregular bucket cadence: high gap-CV / low presence -> no fire. */
    {
        corr_rule_t r = mk_beaconing_bucketed();
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        int fired = 0;
        double hrs[] = {0, 1, 8, 9, 20, 21};
        for (int k = 0; k < 6; k++) fired += feed(e, "10.0.0.9", NULL, BASE_1, 1, base + hrs[k] * H + 5.0, NULL);
        CHECK(fired == 0, "beaconing/bucketed: irregular cadence does not fire");
        corr_engine_free(e);
    }
    /* regular but SPARSE (every 3rd hour): presence 6/16 < 0.7 -> no fire. */
    {
        corr_rule_t r = mk_beaconing_bucketed();
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        int fired = 0;
        for (int k = 0; k < 6; k++) fired += feed(e, "10.0.0.9", NULL, BASE_1, 1, base + (k * 3) * H + 5.0, NULL);
        CHECK(fired == 0, "beaconing/bucketed: regular-but-sparse fails the presence gate");
        corr_engine_free(e);
    }
    /* invalid: bucket_secs < 1 (timespan < n_buckets) -> rule rejected, never fires. */
    {
        corr_rule_t r = mk_beaconing_bucketed();
        r.beacon_n_buckets = 100000; /* > CORR_BEACON_MAX_BUCKETS and > timespan */
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        int fired = 0;
        for (int k = 0; k < 6; k++) fired += feed(e, "10.0.0.9", NULL, BASE_1, 1, base + k * H + 5.0, NULL);
        CHECK(fired == 0, "beaconing/bucketed: out-of-range n_buckets rejected");
        corr_engine_free(e);
    }
}

static corr_rule_t mk_value_percentile(void) {
    corr_rule_t r;
    memset(&r, 0, sizeof(r));
    r.id = "p95";
    r.title = "P95 bytes";
    r.type = CORR_VALUE_PERCENTILE;
    r.base_rule_ids = BASE_1;
    r.n_base_rule_ids = 1;
    r.group_by = GB_IP;
    r.n_group_by = 1;
    r.value_field = "destination.bytes";
    r.cond_op = CORR_OP_GTE;
    r.cond_count = 80;
    r.value_percentile = 80;
    r.timespan_s = 60;
    r.level = "high";
    return r;
}

static void test_value_percentile(void) {
    corr_rule_t r = mk_value_percentile();
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    CHECK(e != NULL, "percentile: engine");
    /* 10,20,30: P80 of 3 = rank ceil(2.4)=3 -> 30, under 80. Then 100: P80 of 4 =
     * rank ceil(3.2)=4 -> 100, fires. */
    CHECK(feed_num(e, "10.0.0.1", "destination.bytes", "10", 10.0, NULL) == 0, "percentile: 10");
    CHECK(feed_num(e, "10.0.0.1", "destination.bytes", "20", 11.0, NULL) == 0, "percentile: 20");
    CHECK(feed_num(e, "10.0.0.1", "destination.bytes", "30", 12.0, NULL) == 0, "percentile: 30");
    corr_fire_t f;
    memset(&f, 0, sizeof(f));
    int nf = feed_num(e, "10.0.0.1", "destination.bytes", "100", 13.0, &f);
    CHECK(nf == 1, "percentile: P80 crosses 80 when 100 is in");
    CHECK(f.observed == 100, "percentile: observed is P80 value 100");
    corr_engine_free(e);
}

/* The aggregations keep their answers with an O(1) running sum, a selection
 * instead of a sort, and distinct values kept in last-seen order. */
static void test_aggregation_state(void) {
    char num[32];
    corr_fire_t f;
    /* P80 of a shuffled 1..200 is 160: nearest rank ceil(0.8 * 200) = 160. */
    {
        corr_rule_t r = mk_value_percentile();
        r.cond_count = 160;
        r.timespan_s = 3600;
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        int fired = 0;
        memset(&f, 0, sizeof(f));
        for (int i = 0; i < 200; i++) {
            snprintf(num, sizeof(num), "%d", 1 + (i * 37) % 200);
            corr_fire_t g;
            if (feed_num(e, "10.0.0.1", "destination.bytes", num, 100.0 + i, &g) > 0 && !fired) {
                fired = i + 1;
                f = g;
            }
        }
        CHECK(fired > 0 && f.observed >= 160, "aggregation: P80 fires at 160 on a shuffled set");
        corr_engine_free(e);
    }
    /* A sum across ring overwrites: with an 8-slot ring the sum is the last 8. */
    {
        corr_rule_t r = mk_value_sum();
        r.cond_count = 8 * 1000 + 28; /* 1000+..+1007 */
        r.timespan_s = 3600;
        corr_caps_t caps = corr_caps_default();
        caps.max_events_per_group = 8;
        corr_engine_t* e = corr_engine_new(&r, 1, caps);
        int nf = 0;
        memset(&f, 0, sizeof(f));
        for (int i = 0; i < 1008; i++) {
            snprintf(num, sizeof(num), "%d", i);
            nf = feed_num(e, "10.0.0.1", "destination.bytes", num, 100.0 + i * 0.5, &f);
            if (nf > 0) break;
        }
        CHECK(nf == 1 && f.observed == 8028, "aggregation: sum over an overwritten ring is the last 8 values");
        corr_engine_free(e);
    }
    /* Window slide: values leave the running sum as they leave the window. */
    {
        corr_rule_t r = mk_value_sum();
        r.cond_count = 31;
        r.timespan_s = 10;
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        CHECK(feed_num(e, "10.0.0.1", "destination.bytes", "30", 100.0, NULL) == 0, "aggregation: 30");
        CHECK(feed_num(e, "10.0.0.1", "destination.bytes", "0.5", 120.0, NULL) == 0,
              "aggregation: 30 left the window, the sum is 0.5");
        memset(&f, 0, sizeof(f));
        CHECK(feed_num(e, "10.0.0.1", "destination.bytes", "30.5", 121.0, &f) == 1 && f.observed == 31,
              "aggregation: 0.5 + 30.5 fires at 31");
        corr_engine_free(e);
    }
    /* Distinct values: a late sighting does not shorten a value's life, and
     * expiry drops exactly the values seen before the window. */
    {
        corr_rule_t r = mk_value_count();
        r.cond_count = 3;
        r.timespan_s = 100;
        corr_caps_t caps = corr_caps_default();
        caps.sweep_interval_s = 1e9; /* the group sweep is not under test here */
        corr_engine_t* e = corr_engine_new(&r, 1, caps);
        CHECK(feed(e, "10.0.0.1", "alice", BASE_1, 1, 1000.0, NULL) == 0, "distinct: alice at 1000");
        CHECK(feed(e, "10.0.0.1", "bob", BASE_1, 1, 1050.0, NULL) == 0, "distinct: bob at 1050");
        CHECK(feed(e, "10.0.0.1", "alice", BASE_1, 1, 1080.0, NULL) == 0, "distinct: alice again at 1080");
        CHECK(feed(e, "10.0.0.1", "alice", BASE_1, 1, 1020.0, NULL) == 0, "distinct: a late alice at 1020");
        /* At 1170 the window starts at 1070: bob (1050) left, alice (1080) stays. */
        CHECK(feed(e, "10.0.0.1", "carol", BASE_1, 1, 1170.0, NULL) == 0, "distinct: alice and carol, 2 < 3");
        memset(&f, 0, sizeof(f));
        CHECK(feed(e, "10.0.0.1", "dave", BASE_1, 1, 1175.0, &f) == 1 && f.observed == 3,
              "distinct: alice, carol, dave fire at 3");
        corr_engine_free(e);
    }
}

static corr_rule_t mk_value_median(void) {
    corr_rule_t r = mk_value_percentile();
    r.id = "median";
    r.title = "median bytes";
    r.type = CORR_VALUE_MEDIAN;
    r.cond_count = 20;
    r.value_percentile = 0; /* ignored: CORR_VALUE_MEDIAN forces P_50 */
    return r;
}

static void test_value_median(void) {
    corr_rule_t r = mk_value_median();
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    CHECK(e != NULL, "median: engine");
    /* nearest-rank P50 of n=2 (10,20): idx=0 -> 10, under 20.
     * n=3 (10,20,30): idx=1 -> 20, GTE 20 fires. */
    CHECK(feed_num(e, "10.0.0.1", "destination.bytes", "10", 10.0, NULL) == 0, "median: 10");
    CHECK(feed_num(e, "10.0.0.1", "destination.bytes", "20", 11.0, NULL) == 0, "median: 20");
    corr_fire_t f;
    memset(&f, 0, sizeof(f));
    int nf = feed_num(e, "10.0.0.1", "destination.bytes", "30", 12.0, &f);
    CHECK(nf == 1, "median: P50 crosses 20 when 30 is in");
    CHECK(f.observed == 20, "median: observed is P50 value 20");
    corr_engine_free(e);
}

static void test_contrib_merge_count(void) {
    corr_rule_t r = mk_event_count();
    r.cond_count = 5;
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    CHECK(e != NULL, "contrib: engine");
    const char* gvals[] = {"203.0.113.9", "root"};
    corr_contrib_t c;
    memset(&c, 0, sizeof(c));
    c.kind = CORR_CONTRIB_COUNT;
    c.corr_id = "brute";
    c.group_vals = gvals;
    c.n_group = 2;
    c.ts = 100.0;
    c.count = 5;
    corr_fire_t fires[4];
    static const char* scratch[8 * CORR_MAX_GROUP_FIELDS];
    int nf = corr_on_contribution(e, &c, ev_field, NULL, fires, 4, scratch, 32);
    CHECK(nf == 1, "contrib COUNT: merge of 5 fires event_count threshold 5");
    CHECK(fires[0].observed == 5, "contrib COUNT: observed==5");
    CHECK(fires[0].remote == 1, "contrib COUNT: remote flag set");
    corr_engine_free(e);
}

static int apply_never(void* ctx, const corr_rule_t* r, const char* const* g, size_t n) {
    (void)ctx;
    (void)r;
    (void)g;
    (void)n;
    return 0;
}

static void test_apply_skip_and_owner(void) {
    corr_rule_t r = mk_event_count();
    r.cond_count = 1;
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    CHECK(e != NULL, "apply: engine");
    kv_t kv[2] = {{"source.ip", "203.0.113.9"}, {"user.name", "root"}};
    event_t ev = {kv, 2};
    static const char* scratch[8 * CORR_MAX_GROUP_FIELDS];
    corr_fire_t fires[4];
    int nf = corr_on_event_apply(e, BASE_1, 1, ev_field, &ev, 100.0, fires, 4, scratch, 32, apply_never, NULL);
    CHECK(nf == 0, "apply: skip means no local fire");
    nf = corr_on_event(e, BASE_1, 1, ev_field, &ev, 100.0, fires, 4, scratch, 32);
    CHECK(nf == 1, "apply: unfiltered still fires");
    CHECK(fires[0].remote == 0, "apply: local fire is not remote");
    corr_engine_free(e);

    const char* g1[] = {"10.0.0.1", "root"};
    CHECK(corr_owner_index("brute", g1, 2, 0) == 0, "owner: n_peers 0 -> 0");
    CHECK(corr_owner_index("brute", g1, 2, 1) == 0, "owner: n_peers 1 -> 0");
    size_t a = corr_owner_index("brute", g1, 2, 7);
    size_t b = corr_owner_index("brute", g1, 2, 7);
    CHECK(a == b && a < 7, "owner: stable and in range");
    const char* g2[] = {"10.0.0.2", "root"};
    /* different group may or may not collide; just check in range */
    CHECK(corr_owner_index("brute", g2, 2, 7) < 7, "owner: other group in range");
    /* Owner equals rsyslog omfwd pool.policy="hash" over the corr_owner_key
     * bytes. Expected values come from omfwd_hash_key in tools/omfwd.c,
     * compiled as is: the transport delivers to the peer that accepts. */
    {
        const char* gr[] = {"141.94.65.213"};
        const char* gw[] = {"62.60.130.224"};
        const char* ge[] = {"", ""};
        CHECK(corr_owner_index("brute", g1, 2, 4) == 1, "owner: omfwd vector 4 peers");
        CHECK(corr_owner_index("brute", g1, 2, 7) == 6, "owner: omfwd vector 7 peers");
        CHECK(corr_owner_index("brute", g1, 2, 8) == 5, "owner: omfwd vector 8 peers");
        CHECK(corr_owner_index("brute", g2, 2, 7) == 4, "owner: omfwd vector other group");
        CHECK(corr_owner_index("brute", NULL, 0, 7) == 2, "owner: omfwd vector no group");
        CHECK(corr_owner_index("corr_firewall_port_scan", gr, 1, 4) == 3, "owner: omfwd vector scan");
        CHECK(corr_owner_index("corr_web_login_bruteforce", gw, 1, 4) == 2, "owner: omfwd vector login");
        CHECK(corr_owner_index("x", ge, 2, 8) == 0, "owner: omfwd vector empty groups");
    }
    /* A key past any fixed buffer still has its own owner, the omfwd one. */
    {
        static char longv[601];
        const char* gl[] = {longv};
        memset(longv, 'a', 600);
        longv[600] = '\0';
        CHECK(corr_owner_index("brute", gl, 1, 4) == 1, "owner: 606-byte key, omfwd vector");
        CHECK(corr_owner_index("brute", gl, 1, 7) == 6, "owner: 606-byte key, 7 peers");
    }
    /* Anagram groups must not share an owner by construction: plain djb2 mod
     * a power of two is a byte sum and maps every permutation together. */
    {
        size_t spread[4] = {0, 0, 0, 0};
        size_t used = 0;
        char v[5] = {0};
        const char* gp[] = {v};
        const char* perms[] = {"abcd", "abdc", "acbd", "acdb", "adbc", "adcb", "bacd", "badc",
                               "bcad", "bcda", "bdac", "bdca", "cabd", "cadb", "cbad", "cbda"};
        for (size_t p = 0; p < sizeof perms / sizeof *perms; p++) {
            memcpy(v, perms[p], 4);
            spread[corr_owner_index("brute", (const char* const*)gp, 1, 4)]++;
        }
        for (size_t p = 0; p < 4; p++) used += spread[p] > 0;
        CHECK(used > 1, "owner: anagram groups spread over peers");
    }
    /* Ingest contract (one owner per group): a group has exactly one owner
     * in a static ring. Non-owners drop the contrib. */
    {
        size_t n_own = 0;
        size_t pi;
        for (pi = 0; pi < 4; pi++) {
            if (corr_owner_index("brute", g1, 2, 4) == pi) n_own++;
        }
        CHECK(n_own == 1, "ingest-owner: exactly one peer owns a group");
    }
    CHECK(corr_contrib_kind_for(CORR_EVENT_COUNT) == (int)CORR_CONTRIB_COUNT, "kind: count");
    CHECK(corr_contrib_kind_for(CORR_TEMPORAL_ORDERED) == -1, "kind: ordered local-only");
    CHECK(corr_rule_hits(&r, BASE_1, 1) == 1, "hits: base rid");
}

static void test_watermark_reorder(void) {
    corr_rule_t r = mk_temporal_ordered();
    corr_caps_t caps = corr_caps_default();
    caps.event_time_ordering = 1;
    caps.watermark_s = 2.0;
    corr_engine_t* e = corr_engine_new(&r, 1, caps);
    CHECK(e != NULL, "watermark: engine");
    /* B (rid 2) at event-time 101 arrives first; A (rid 1) at 100 arrives
     * 1s late, inside the 2s slack. Without the watermark, greedy event-time
     * mode would reject A as fabrication. With it, A is ordered before B and
     * the sequence fires as A arrives. */
    CHECK(feed(e, "10.0.0.1", NULL, BASE_12 + 1, 1, 101.0, NULL) == 0, "watermark: B first, buffered, no fire");
    corr_fire_t f;
    memset(&f, 0, sizeof(f));
    CHECK(feed(e, "10.0.0.1", NULL, BASE_12, 1, 100.0, &f) == 1, "watermark: late A completes A then B, fires");
    CHECK(feed(e, "10.0.0.1", NULL, BASE_12, 1, 104.0, NULL) == 0, "watermark: a later A alone does not fire again");
    corr_engine_free(e);
}

/* A group that goes quiet after its last step must still fire: the last
 * step is not held until a later event of the same group pushes it out. */
static void test_watermark_sparse_group(void) {
    corr_rule_t r = mk_temporal_ordered();
    corr_caps_t caps = corr_caps_default();
    caps.event_time_ordering = 1;
    caps.watermark_s = 2.0;
    corr_engine_t* e = corr_engine_new(&r, 1, caps);
    CHECK(e != NULL, "watermark sparse: engine");
    CHECK(feed(e, "10.0.0.2", NULL, BASE_12, 1, 100.0, NULL) == 0, "watermark sparse: A alone, no fire");
    CHECK(feed(e, "10.0.0.3", NULL, BASE_12 + 1, 1, 150.0, NULL) == 0, "watermark sparse: B of another group");
    corr_fire_t f;
    memset(&f, 0, sizeof(f));
    CHECK(feed(e, "10.0.0.2", NULL, BASE_12 + 1, 1, 160.0, &f) == 1, "watermark sparse: B after A fires at once");
    CHECK(feed(e, "10.0.0.4", NULL, BASE_12 + 1, 1, 170.0, NULL) == 0, "watermark sparse: B with no A, no fire");
    CHECK(feed(e, "10.0.0.4", NULL, BASE_12, 1, 171.0, NULL) == 0, "watermark sparse: A after B, no fire");
    corr_engine_free(e);
}

/* The apply callback sees the group values the engine resolved. */
typedef struct {
    const char* g0;
} apply_seen_t;

static int apply_record(void* ctx, const corr_rule_t* r, const char* const* g, size_t n) {
    (void)r;
    ((apply_seen_t*)ctx)->g0 = n > 0 ? g[0] : NULL;
    return 0;
}

/* A peer reads its partial's group values through corr_rule_group_fields, so
 * those fields must give the values the engine itself resolves (what the apply
 * callback sees) for every order of matched rids. */
static void test_rule_group_fields(void) {
    static const uint32_t BASE[] = {1, 2, 3};
    static const char* GB[] = {"user.name"};
    static const char* ALIAS2[] = {"user.target.name"};
    static const char* const* ALIASES[] = {NULL, ALIAS2, NULL};
    corr_rule_t r;
    memset(&r, 0, sizeof(r));
    r.id = "fields";
    r.type = CORR_EVENT_COUNT;
    r.base_rule_ids = BASE;
    r.n_base_rule_ids = 3;
    r.group_by = GB;
    r.n_group_by = 1;
    r.alias_group_by = ALIASES;
    r.n_alias_group_by = 3;
    r.cond_op = CORR_OP_GTE;
    r.cond_count = 100;
    r.timespan_s = 300;
    r.level = "low";

    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    const corr_rule_t* er = corr_engine_rule_at(e, 0);
    kv_t kv[] = {{"user.name", "base"}, {"user.target.name", "alias"}};
    event_t ev = {kv, 2};
    static const char* scratch[8];
    static const uint32_t ORDERS[][3] = {{2, 0, 0}, {1, 2, 0}, {2, 1, 0}, {9, 2, 3}, {9, 3, 2}, {9, 0, 0}};
    static const size_t LENS[] = {1, 2, 2, 3, 3, 1};
    int same = 1;
    for (size_t i = 0; i < sizeof(LENS) / sizeof(LENS[0]); i++) {
        apply_seen_t seen = {NULL};
        corr_on_event_apply(e, ORDERS[i], LENS[i], ev_field, &ev, 100.0, NULL, 0, scratch, 8, apply_record, &seen);
        const char* const* f = corr_rule_group_fields(er, ORDERS[i], LENS[i]);
        const char* mine = (f && f[0]) ? ev_field(&ev, f[0]) : NULL;
        int matched = LENS[i] > 1 || ORDERS[i][0] != 9;
        if (matched ? (seen.g0 == NULL || mine == NULL || strcmp(seen.g0, mine) != 0) : (f != GB)) same = 0;
    }
    CHECK(same, "fields: a partial reads the group values the engine applies");
    CHECK(corr_rule_group_fields(er, ORDERS[0], 1) == ALIAS2, "fields: alias of the matched base");
    CHECK(corr_rule_group_fields(er, ORDERS[1], 2) == GB, "fields: the first matched base decides");
    CHECK(corr_rule_group_fields(er, NULL, 0) == GB, "fields: no rids gives group_by");
    CHECK(corr_rule_group_fields(NULL, ORDERS[0], 1) == NULL, "fields: NULL rule");
    corr_engine_free(e);

    double v = 7.0;
    CHECK(corr_value_number("1500/tcp", &v) == 1 && v == 1500.0, "number: trailing text ignored");
    CHECK(corr_value_number("-2.5e3", &v) == 1 && v == -2500.0, "number: sign and exponent");
    v = 7.0;
    CHECK(corr_value_number("abc", &v) == 0 && v == 7.0, "number: not a number");
    CHECK(corr_value_number("1e999", &v) == 0 && corr_value_number("nan", &v) == 0, "number: not finite");
    CHECK(corr_value_number("", &v) == 0 && corr_value_number(NULL, &v) == 0, "number: empty or missing");
    CHECK(corr_value_number("1", NULL) == 0, "number: NULL out");
}

static void test_group_by_aliases(void) {
    /* Two base rules, same group slot, different field names. Events that
     * only carry the aliased field must still land in one group. */
    static const uint32_t BASE[] = {1, 2};
    static const char* GB[] = {"user.name"};
    static const char* ALIAS1[] = {"user.target.name"};
    static const char* ALIAS2[] = {"user.name"};
    static const char* const* ALIASES[] = {ALIAS1, ALIAS2};

    corr_rule_t r;
    memset(&r, 0, sizeof(r));
    r.id = "alias";
    r.type = CORR_EVENT_COUNT;
    r.base_rule_ids = BASE;
    r.n_base_rule_ids = 2;
    r.group_by = GB;
    r.n_group_by = 1;
    r.alias_group_by = ALIASES;
    r.n_alias_group_by = 2;
    r.cond_op = CORR_OP_GTE;
    r.cond_count = 2;
    r.timespan_s = 300;
    r.level = "high";

    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    kv_t kv1[] = {{"user.target.name", "alice"}};
    event_t ev1 = {kv1, 1};
    uint32_t rid1[] = {1};
    static const char* scratch[8];
    CHECK(corr_on_event(e, rid1, 1, ev_field, &ev1, 100.0, NULL, 0, scratch, 8) == 0,
          "alias: first base-rule event does not fire");

    kv_t kv2[] = {{"user.name", "alice"}};
    event_t ev2 = {kv2, 1};
    uint32_t rid2[] = {2};
    corr_fire_t f;
    memset(&f, 0, sizeof(f));
    int nf = corr_on_event(e, rid2, 1, ev_field, &ev2, 101.0, &f, 1, scratch, 8);
    CHECK(nf == 1, "alias: second base-rule event joins the same group and fires");
    corr_engine_free(e);

    /* Without aliases the first event has no user.name and is skipped. */
    corr_rule_t r2;
    memset(&r2, 0, sizeof(r2));
    r2.id = "noalias";
    r2.type = CORR_EVENT_COUNT;
    r2.base_rule_ids = BASE;
    r2.n_base_rule_ids = 2;
    r2.group_by = GB;
    r2.n_group_by = 1;
    r2.cond_op = CORR_OP_GTE;
    r2.cond_count = 2;
    r2.timespan_s = 300;
    e = corr_engine_new(&r2, 1, corr_caps_default());
    CHECK(corr_on_event(e, rid1, 1, ev_field, &ev1, 100.0, NULL, 0, scratch, 8) == 0,
          "no-alias: missing canonical field skips");
    corr_stats_t st;
    corr_engine_stats(e, &st);
    CHECK(st.event_skipped_missing_field > 0, "no-alias: skipped_missing_field increments");
    corr_engine_free(e);
}


/* Receive clock: event time from the sender cannot wipe or mute state. */
static double g_clock;
static double test_now(void* ctx) {
    (void)ctx;
    return g_clock;
}

static void test_receive_clock(void) {
    corr_rule_t r = mk_event_count();
    r.cond_count = 5;
    r.timespan_s = 60;
    uint64_t nf = 0, ahead = 0, behind = 0;

    /* No clock: a non-finite event time is refused and state is kept. */
    {
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        for (int i = 0; i < 4; i++) feed(e, "203.0.113.9", "root", BASE_1, 1, 1000.0 + i, NULL);
        CHECK(feed(e, "203.0.113.9", "root", BASE_1, 1, NAN, NULL) == 0, "clock: no clock, NaN ts refused");
        CHECK(feed(e, "203.0.113.9", "root", BASE_1, 1, INFINITY, NULL) == 0, "clock: no clock, inf ts refused");
        corr_engine_clock_stats(e, &nf, &ahead, &behind);
        CHECK(nf == 2 && ahead == 0 && behind == 0, "clock: no clock, two non-finite counted");
        CHECK(feed(e, "203.0.113.9", "root", BASE_1, 1, 1004.0, NULL) == 1, "clock: no clock, 5th event still fires");
        corr_engine_free(e);
    }

    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    CHECK(corr_engine_set_clock(NULL, test_now, NULL, 300, 10) == -1, "clock: NULL engine refused");
    CHECK(corr_engine_set_clock(e, test_now, NULL, -1, 10) == -1, "clock: negative bound refused");
    CHECK(corr_engine_set_clock(e, test_now, NULL, NAN, 10) == -1, "clock: NaN bound refused");
    CHECK(corr_engine_set_clock(e, test_now, NULL, 300, 60) == 0, "clock: set");
    g_clock = 1000.0;
    for (int i = 0; i < 4; i++) feed(e, "203.0.113.9", "root", BASE_1, 1, 1000.0 + i, NULL);
    /* An event dated 2100 on another group, then a contribution at 1e18. */
    feed(e, "198.51.100.1", "x", BASE_1, 1, 4102444800.0, NULL);
    {
        const char* gvals[] = {"198.51.100.2", "y"};
        corr_contrib_t c;
        memset(&c, 0, sizeof(c));
        c.kind = CORR_CONTRIB_COUNT;
        c.corr_id = "brute";
        c.group_vals = gvals;
        c.n_group = 2;
        c.ts = 1e18;
        c.count = 1;
        corr_fire_t fires[4];
        static const char* scratch[8 * CORR_MAX_GROUP_FIELDS];
        corr_on_contribution(e, &c, NULL, NULL, fires, 4, scratch, 32);
    }
    g_clock = 1040.0; /* past the sweep interval */
    CHECK(corr_engine_groups_for(e, "brute") == 3, "clock: future-dated input kept the other groups");
    CHECK(feed(e, "203.0.113.9", "root", BASE_1, 1, 1004.0, NULL) == 1, "clock: 5th event fires after a 2100 event");
    CHECK(feed(e, "203.0.113.10", "root", BASE_1, 1, NAN, NULL) == 0, "clock: NaN ts replaced by the clock");
    CHECK(feed(e, "203.0.113.11", "root", BASE_1, 1, 0.0, NULL) == 0, "clock: ts 0 accepted, clamped");
    corr_engine_clock_stats(e, &nf, &ahead, &behind);
    CHECK(ahead == 2, "clock: two event times clamped ahead");
    CHECK(nf == 1, "clock: one non-finite replaced");
    CHECK(behind == 1, "clock: one event time clamped behind");

    /* The sweep runs on the clock: past ahead + behind + timespan, every group
     * expires. */
    g_clock = 1500.0;
    feed(e, "192.0.2.77", "z", BASE_1, 1, g_clock, NULL);
    CHECK(corr_engine_groups_for(e, "brute") == 1, "clock: sweep on the clock dropped expired groups");
    corr_engine_free(e);
}

/* Remote partials age with the window like local events. */
static int contrib(corr_engine_t* e,
                   corr_contrib_kind_t kind,
                   const char* id,
                   const char* const* gv,
                   size_t ng,
                   double ts,
                   uint32_t count,
                   double numeric,
                   uint64_t seen) {
    corr_contrib_t c;
    memset(&c, 0, sizeof(c));
    c.kind = kind;
    c.corr_id = id;
    c.group_vals = gv;
    c.n_group = ng;
    c.ts = ts;
    c.count = count;
    c.numeric = numeric;
    c.seen_mask = seen;
    corr_fire_t fires[4];
    static const char* scratch[8 * CORR_MAX_GROUP_FIELDS];
    return corr_on_contribution(e, &c, NULL, NULL, fires, 4, scratch, 32);
}

static void test_contrib_ages(void) {
    /* COUNT: one partial of 3 at t=0, then a local event every 30 s from
     * t=45 (two per window at most). No window ever holds five. */
    {
        corr_rule_t r = mk_event_count();
        r.cond_count = 5;
        r.timespan_s = 60;
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        const char* gv[] = {"203.0.113.9", "root"};
        contrib(e, CORR_CONTRIB_COUNT, "brute", gv, 2, 0.0, 3, 0, 0);
        int fired = 0;
        for (int i = 0; i < 360; i++) fired += feed(e, "203.0.113.9", "root", BASE_1, 1, 45.0 + 30.0 * i, NULL);
        CHECK(fired == 0, "contrib ages: COUNT partial leaves the window");
        corr_engine_free(e);
    }
    /* SUM: a partial of 1000 bytes fires, then expires. The local event at
     * t=30 keeps the group alive through the sweep. */
    {
        corr_rule_t r = mk_value_sum();
        r.timespan_s = 60;
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        const char* gv[] = {"203.0.113.9"};
        CHECK(contrib(e, CORR_CONTRIB_SUM, "exfil", gv, 1, 0.0, 0, 1000.0, 0) == 1, "contrib ages: SUM partial fires");
        feed_num(e, "203.0.113.9", "destination.bytes", "0", 30.0, NULL);
        CHECK(feed_num(e, "203.0.113.9", "destination.bytes", "1", 61.0, NULL) == 0,
              "contrib ages: SUM partial leaves the window");
        corr_engine_free(e);
    }
    /* SEEN: rid 1 from a peer at t=0, rid 2 at t=30, rid 3 at t=61. */
    {
        corr_rule_t r = mk_temporal();
        r.timespan_s = 60;
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        const char* gv[] = {"203.0.113.9"};
        contrib(e, CORR_CONTRIB_SEEN, "cluster", gv, 1, 0.0, 0, 0, 1u);
        static const uint32_t R2[] = {2}, R3[] = {3};
        feed(e, "203.0.113.9", NULL, R2, 1, 30.0, NULL);
        CHECK(feed(e, "203.0.113.9", NULL, R3, 1, 61.0, NULL) == 0, "contrib ages: SEEN partial leaves the window");
        CHECK(contrib(e, CORR_CONTRIB_SEEN, "cluster", gv, 1, 70.0, 0, 0, 1u) == 1,
              "contrib ages: SEEN partial in the window completes the set");
        corr_engine_free(e);
    }
    /* A partial for another type is refused and creates no group. */
    {
        corr_rule_t r = mk_value_sum();
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        const char* gv[] = {"203.0.113.9"};
        CHECK(contrib(e, CORR_CONTRIB_COUNT, "exfil", gv, 1, 0.0, 5000, 0, 0) == 0,
              "contrib: COUNT to value_sum refused");
        CHECK(corr_engine_groups_for(e, "exfil") == 0, "contrib: refused partial created no group");
        corr_engine_free(e);
    }
}

/* A full group map evicts by progress. A group with recent hits outlives a
 * flood of one-hit groups and still fires; when every group has progress the
 * least recently used of the lowest tier goes and is counted; hits decay by
 * half per window so an old burst does not pin a group's tier. */
static void test_evict_by_progress(void) {
    corr_rule_t r = mk_event_count(); /* >= 10 in 300 s */
    corr_caps_t caps = corr_caps_default();
    caps.max_groups = 4;
    corr_engine_t* e = corr_engine_new(&r, 1, caps);
    corr_stats_t st;
    int fired = 0;
    for (int i = 0; i < 8; i++) fired += feed(e, "203.0.113.9", "root", BASE_1, 1, 100.0 + i, NULL);
    for (int i = 0; i < 5000; i++) {
        char ip[32];
        snprintf(ip, sizeof(ip), "10.%d.%d.1", i >> 8, i & 255);
        feed(e, ip, "flood", BASE_1, 1, 110.0, NULL);
    }
    CHECK(corr_engine_groups_for(e, "brute") == 4, "evict: map stays at max_groups under a flood");
    for (int i = 0; i < 2; i++) fired += feed(e, "203.0.113.9", "root", BASE_1, 1, 120.0 + i, NULL);
    CHECK(fired == 1, "evict: the group with progress survives 5000 new groups and fires");
    corr_engine_stats(e, &st);
    CHECK(st.groups_evicted >= 4990, "evict: the flood evicts its own groups");
    CHECK(corr_engine_groups_evicted_progress(e) == 0, "evict: no group with progress was evicted");
    corr_engine_free(e);

    /* Every group at two hits: the next new group evicts one, and it counts. */
    e = corr_engine_new(&r, 1, caps);
    for (int k = 0; k < 4; k++) {
        char ip[32];
        snprintf(ip, sizeof(ip), "10.9.0.%d", k);
        feed(e, ip, "u", BASE_1, 1, 100.0, NULL);
        feed(e, ip, "u", BASE_1, 1, 101.0, NULL);
    }
    feed(e, "10.9.1.1", "u", BASE_1, 1, 102.0, NULL);
    CHECK(corr_engine_groups_for(e, "brute") == 4, "evict: all with progress, still capped");
    CHECK(corr_engine_groups_evicted_progress(e) == 1, "evict: evicting a group with progress is counted");
    corr_engine_free(e);

    /* Decay: a burst of 64 hits, then one hit every 250 s (it stays alive) for
     * 3000 s, halves to 3 recent hits (tier 1). Three groups at 4 hits (tier 2)
     * then outrank it, so the next new group evicts it: 8 more hits after that
     * build a new group of 8 and do not fire. Without decay it would stay at
     * tier 6, keep its 2 in-window hits and fire at the 8th. */
    e = corr_engine_new(&r, 1, caps);
    for (int i = 0; i < 64; i++) feed(e, "10.8.0.1", "old", BASE_1, 1, 100.0, NULL);
    for (double t = 350.0; t <= 3100.0; t += 250.0) feed(e, "10.8.0.1", "old", BASE_1, 1, t, NULL);
    for (int k = 0; k < 3; k++) {
        char ip[32];
        snprintf(ip, sizeof(ip), "10.8.1.%d", k);
        for (int i = 0; i < 4; i++) feed(e, ip, "new", BASE_1, 1, 3101.0, NULL);
    }
    feed(e, "10.8.2.1", "next", BASE_1, 1, 3102.0, NULL);
    CHECK(corr_engine_groups_evicted_progress(e) == 1, "evict: the decayed group is evicted at its tier");
    fired = 0;
    for (int i = 0; i < 8; i++) fired += feed(e, "10.8.0.1", "old", BASE_1, 1, 3103.0, NULL);
    CHECK(fired == 0, "evict: an old burst does not pin a group's tier");
    corr_engine_free(e);
}

/* A stored key or distinct value keeps its first 256 bytes, its length and a
 * hash of the rest. Values that share those 256 bytes must still be told
 * apart, by their tail or by their length, and the fire must report the
 * caller's whole value. */
static void test_long_values(void) {
    enum { LONG = 64 * 1024 };
    char* a = malloc(LONG + 1);
    char* b = malloc(LONG + 1);
    char* c = malloc(LONG + 2);
    if (!a || !b || !c) {
        CHECK(0, "long: allocation");
        free(a);
        free(b);
        free(c);
        return;
    }
    memset(a, 'x', LONG);
    a[LONG] = '\0';
    memcpy(b, a, LONG + 1);
    b[LONG - 1] = 'y'; /* same first 256 bytes and length, other tail */
    memcpy(c, a, LONG);
    c[LONG] = 'x';
    c[LONG + 1] = '\0'; /* a's bytes and one more */

    corr_rule_t r = mk_event_count(); /* >= 10 in 300 s, by ip + user */
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    int fired = 0;
    corr_fire_t f;
    memset(&f, 0, sizeof(f));
    for (int i = 0; i < 4; i++) {
        fired += feed(e, "10.0.0.1", a, BASE_1, 1, 100.0 + i, &f);
        fired += feed(e, "10.0.0.1", b, BASE_1, 1, 100.0 + i, &f);
        fired += feed(e, "10.0.0.1", c, BASE_1, 1, 100.0 + i, &f);
    }
    CHECK(corr_engine_groups_for(e, "brute") == 3, "long: a shared 256-byte head does not merge groups");
    CHECK(fired == 0, "long: 12 events over 3 groups do not fire");
    for (int i = 0; i < 6; i++) fired += feed(e, "10.0.0.1", b, BASE_1, 1, 110.0 + i, &f);
    CHECK(fired == 1, "long: the 10th event of one long-keyed group fires");
    CHECK(fired == 1 && f.n_group == 2 && f.group != NULL && strlen(f.group[1]) == LONG &&
              memcmp(f.group[1], b, LONG) == 0,
          "long: the fire reports the whole value");
    corr_engine_free(e);

    corr_rule_t v = mk_value_count(); /* >= 5 distinct user.name by ip */
    e = corr_engine_new(&v, 1, corr_caps_default());
    fired = 0;
    for (int i = 0; i < 3; i++) {
        fired += feed(e, "10.0.0.2", a, BASE_1, 1, 100.0 + i, NULL);
        fired += feed(e, "10.0.0.2", b, BASE_1, 1, 100.0 + i, NULL);
        fired += feed(e, "10.0.0.2", c, BASE_1, 1, 100.0 + i, NULL);
    }
    CHECK(fired == 0, "long: three long values repeated are three distinct values");
    fired += feed(e, "10.0.0.2", "u4", BASE_1, 1, 104.0, NULL);
    fired += feed(e, "10.0.0.2", "u5", BASE_1, 1, 105.0, NULL);
    CHECK(fired == 1, "long: the fifth distinct value fires");
    corr_engine_free(e);
    free(a);
    free(b);
    free(c);
}

/* The byte count must return to its start when every group expires, and with
 * a budget a flood of new keys on one rule must stay near the budget, keep a
 * group with progress, and leave another rule able to fire. */
static const uint32_t BASE_2[] = {2};

static void test_engine_adopt(void) {
    uint64_t ba, b0, bb, bz;
    corr_rule_t r = mk_event_count(); /* >= 10 in 300 s, by ip + user */
    corr_engine_t* a = corr_engine_new(&r, 1, corr_caps_default());
    int fired = 0;
    for (int i = 0; i < 9; i++) fired += feed(a, "10.0.0.1", "u", BASE_1, 1, 100.0, NULL);
    corr_engine_memory_stats(a, &ba, NULL);

    /* A reload that only retitles and lowers the threshold keeps the window. */
    corr_rule_t r2 = mk_event_count();
    r2.title = "Brute force, retuned";
    r2.cond_count = 10;
    corr_engine_t* b = corr_engine_new(&r2, 1, corr_caps_default());
    corr_engine_memory_stats(b, &b0, NULL);
    CHECK(corr_engine_adopt(b, a) == 1, "adopt: an unchanged correlation moves");
    corr_engine_memory_stats(b, &bb, NULL);
    corr_engine_memory_stats(a, &bz, NULL);
    CHECK(bb == ba && bz == b0, "adopt: the bytes move with the groups");
    CHECK(corr_engine_groups_for(a, "brute") == 0 && corr_engine_groups_for(b, "brute") == 1,
          "adopt: the group leaves the old engine");
    corr_engine_free(a);
    fired += feed(b, "10.0.0.1", "u", BASE_1, 1, 101.0, NULL);
    CHECK(fired == 1, "adopt: the window continues in the new engine");
    fired = feed(b, "10.0.0.1", "u", BASE_1, 1, 102.0, NULL);
    CHECK(fired == 0, "adopt: no second fire inside the window");

    /* Fire suppression moves too: a reload does not fire the group again. */
    corr_engine_t* c = corr_engine_new(&r, 1, corr_caps_default());
    CHECK(corr_engine_adopt(c, b) == 1, "adopt: moves again");
    CHECK(feed(c, "10.0.0.1", "u", BASE_1, 1, 103.0, NULL) == 0, "adopt: a fired group stays suppressed");

    /* A changed window starts empty. */
    corr_rule_t r3 = mk_event_count();
    r3.timespan_s = 600;
    corr_engine_t* d = corr_engine_new(&r3, 1, corr_caps_default());
    CHECK(corr_engine_adopt(d, c) == 0, "adopt: a changed window does not move");
    CHECK(corr_engine_groups_for(d, "brute") == 0 && corr_engine_groups_for(c, "brute") == 1,
          "adopt: the old engine keeps what did not move");

    /* Different caps move nothing. */
    corr_caps_t caps = corr_caps_default();
    caps.max_groups = 7;
    corr_engine_t* f = corr_engine_new(&r, 1, caps);
    CHECK(corr_engine_adopt(f, c) == 0, "adopt: different caps move nothing");
    CHECK(corr_engine_adopt(NULL, c) == 0 && corr_engine_adopt(c, NULL) == 0 && corr_engine_adopt(c, c) == 0,
          "adopt: NULL and self are refused");

    /* Two correlations: only the unchanged one moves, the other stays. */
    corr_rule_t two[2] = {mk_event_count(), mk_event_count()};
    two[1].id = "brute2";
    two[1].base_rule_ids = BASE_2;
    corr_engine_t* g = corr_engine_new(two, 2, corr_caps_default());
    feed(g, "10.0.0.2", "v", BASE_1, 1, 100.0, NULL);
    feed(g, "10.0.0.3", "w", BASE_2, 1, 100.0, NULL);
    corr_rule_t two2[2] = {mk_event_count(), mk_event_count()};
    two2[1].id = "brute2";
    two2[1].base_rule_ids = BASE_1; /* watches another rule now */
    corr_engine_t* h = corr_engine_new(two2, 2, corr_caps_default());
    CHECK(corr_engine_adopt(h, g) == 1, "adopt: one of two moves");
    CHECK(corr_engine_groups_for(h, "brute") == 1 && corr_engine_groups_for(h, "brute2") == 0 &&
              corr_engine_groups_for(g, "brute2") == 1,
          "adopt: a correlation with other base rules starts empty");
    corr_engine_free(b);
    corr_engine_free(c);
    corr_engine_free(d);
    corr_engine_free(f);
    corr_engine_free(g);
    corr_engine_free(h);
}

/* A base rule list named for corr_engine_adopt_named: ctx is the list. */
static const char* const* names_ctx(void* ctx, const corr_rule_t* r) {
    (void)r;
    return (const char* const*)ctx;
}

static void test_engine_adopt_named(void) {
    static const char* NAMES_ABC[] = {"rule_a", "rule_b", "rule_c"};
    static const char* NAMES_ABD[] = {"rule_a", "rule_b", "rule_d"};
    static const uint32_t RENUM[] = {11, 12, 13};
    const uint32_t r1[] = {1}, r3[] = {3}, r12[] = {12};

    /* A temporal group has seen rules 1 and 3, then a reload renumbers the
     * rule set: the same rules are now 11, 12, 13. */
    corr_rule_t r = mk_temporal();
    corr_engine_t* a = corr_engine_new(&r, 1, corr_caps_default());
    feed(a, "203.0.113.9", NULL, r1, 1, 100.0, NULL);
    feed(a, "203.0.113.9", NULL, r3, 1, 101.0, NULL);
    corr_rule_t rn = mk_temporal();
    rn.base_rule_ids = RENUM;
    corr_engine_t* b = corr_engine_new(&rn, 1, corr_caps_default());
    CHECK(corr_engine_adopt(b, a) == 0, "adopt by id: a renumbered correlation does not move");
    CHECK(corr_engine_adopt_named(b, names_ctx, (void*)NAMES_ABC, a, NULL, NULL) == 0,
          "adopt named: one side without names compares ids");
    CHECK(corr_engine_adopt_named(b, names_ctx, (void*)NAMES_ABC, a, names_ctx, (void*)NAMES_ABD) == 0,
          "adopt named: a renamed base rule does not move");
    CHECK(corr_engine_adopt_named(b, names_ctx, (void*)NAMES_ABC, a, names_ctx, (void*)NAMES_ABC) == 1,
          "adopt named: same names in the same order move");
    CHECK(feed(b, "203.0.113.9", NULL, r12, 1, 102.0, NULL) == 1,
          "adopt named: the seen rules follow the new numbering and the group fires");
    corr_engine_free(a);
    corr_engine_free(b);

    /* temporal_ordered: step 1 done before the reload, step 2 after it. */
    static const char* NAMES_XY[] = {"step_x", "step_y"};
    static const uint32_t RENUM2[] = {21, 22};
    const uint32_t r22[] = {22};
    corr_rule_t o = mk_temporal_ordered();
    corr_engine_t* c = corr_engine_new(&o, 1, corr_caps_default());
    feed(c, "203.0.113.9", NULL, r1, 1, 100.0, NULL);
    corr_rule_t on = mk_temporal_ordered();
    on.base_rule_ids = RENUM2;
    on.ordered_rule_ids = RENUM2;
    corr_engine_t* d = corr_engine_new(&on, 1, corr_caps_default());
    CHECK(corr_engine_adopt_named(d, names_ctx, (void*)NAMES_XY, c, names_ctx, (void*)NAMES_XY) == 1,
          "adopt named: a renumbered ordered chain moves");
    CHECK(feed(d, "203.0.113.9", NULL, r22, 1, 101.0, NULL) == 1, "adopt named: the chain completes after the reload");
    corr_engine_free(c);
    corr_engine_free(d);

    /* A reversed order is another chain, even with the same names. */
    static const uint32_t REV[] = {22, 21};
    corr_rule_t orv = mk_temporal_ordered();
    orv.base_rule_ids = RENUM2;
    orv.ordered_rule_ids = REV;
    corr_engine_t* e = corr_engine_new(&o, 1, corr_caps_default());
    corr_engine_t* f = corr_engine_new(&orv, 1, corr_caps_default());
    feed(e, "203.0.113.9", NULL, r1, 1, 100.0, NULL);
    CHECK(corr_engine_adopt_named(f, names_ctx, (void*)NAMES_XY, e, names_ctx, (void*)NAMES_XY) == 0,
          "adopt named: a changed step order does not move");
    corr_engine_free(e);
    corr_engine_free(f);
}

static void test_memory_budget(void) {
    uint64_t b0, b, ev;
    corr_rule_t r = mk_event_count(); /* >= 10 in 300 s, by ip + user */
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    corr_engine_memory_stats(e, &b0, NULL);
    CHECK(b0 > 0, "mem: the bucket table is counted");
    feed(e, "10.0.0.1", "a", BASE_1, 1, 100.0, NULL);
    feed(e, "10.0.0.2", "b", BASE_1, 1, 100.0, NULL);
    feed(e, "10.0.0.3", "c", BASE_1, 1, 100.0, NULL);
    corr_engine_memory_stats(e, &b, NULL);
    CHECK(b > b0, "mem: groups are counted");
    feed(e, "10.0.0.9", "z", BASE_2, 1, 100.0 + 300.0 + 60.0, NULL); /* sweep only */
    corr_engine_memory_stats(e, &b, NULL);
    CHECK(corr_engine_total_groups(e) == 0 && b == b0, "mem: expired groups give their bytes back");
    corr_engine_free(e);

    enum { BUDGET = 512 * 1024, FLOOD = 200000 };
    corr_rule_t rules[2] = {mk_event_count(), mk_event_count()};
    rules[1].id = "brute2";
    rules[1].base_rule_ids = BASE_2;
    e = corr_engine_new(rules, 2, corr_caps_default());
    CHECK(corr_engine_set_memory(e, BUDGET) == 0, "mem: set the budget");
    CHECK(corr_engine_set_memory(NULL, BUDGET) == -1, "mem: NULL engine refused");
    int fired = 0;
    for (int i = 0; i < 9; i++) fired += feed(e, "10.1.0.1", "hot", BASE_1, 1, 100.0, NULL);
    uint64_t peak = 0;
    char ip[32];
    for (int i = 0; i < FLOOD; i++) {
        snprintf(ip, sizeof(ip), "10.%d.%d.%d", 2 + (i >> 16), (i >> 8) & 255, i & 255);
        feed(e, ip, "flood", BASE_1, 1, 101.0, NULL);
        corr_engine_memory_stats(e, &b, NULL);
        if (b > peak) peak = b;
    }
    corr_engine_memory_stats(e, &b, &ev);
    CHECK(peak <= BUDGET + 4096, "mem: a flood of new keys stays at the budget");
    CHECK(ev > 0 && corr_engine_groups_for(e, "brute") < FLOOD / 10, "mem: the flood evicts its own groups");
    fired += feed(e, "10.1.0.1", "hot", BASE_1, 1, 102.0, NULL);
    CHECK(fired == 1, "mem: a group with progress survives the flood and fires");
    fired = 0;
    for (int i = 0; i < 10; i++) fired += feed(e, "10.9.0.1", "other", BASE_2, 1, 103.0, NULL);
    CHECK(fired == 1, "mem: another rule still fires after the flood");
    CHECK(corr_engine_groups_for(e, "brute2") == 1, "mem: the other rule keeps its group");
    corr_engine_free(e);

    /* A budget below one group still keeps the group the event updated. */
    e = corr_engine_new(&r, 1, corr_caps_default());
    corr_engine_set_memory(e, 1);
    fired = 0;
    for (int i = 0; i < 10; i++) fired += feed(e, "10.0.0.5", "x", BASE_1, 1, 100.0, NULL);
    CHECK(fired == 1 && corr_engine_groups_for(e, "brute") == 1, "mem: the updated group is never the one evicted");
    corr_engine_free(e);
}

/* The ring starts small and doubles. Growth must keep every live entry in
 * order, also when the head has wrapped, for the time ring and the value ring
 * that moves with it. At the cap the oldest entry is overwritten. */
static void test_ring_growth(void) {
    corr_fire_t f;
    /* event_count: 50 events 1 s apart (wraps a 16-slot ring), then a burst. */
    {
        corr_rule_t r = mk_event_count();
        r.cond_count = 100;
        r.timespan_s = 10;
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        int early = 0, at = -1;
        for (int i = 0; i < 50; i++) early += feed(e, "203.0.113.9", "root", BASE_1, 1, (double)i, NULL);
        for (int k = 0; k < 120 && at < 0; k++) {
            memset(&f, 0, sizeof(f));
            if (feed(e, "203.0.113.9", "root", BASE_1, 1, 50.0, &f) == 1) at = k;
        }
        /* window [40, 50]: ten earlier events, so the 90th of the burst fires */
        CHECK(early == 0 && at == 89, "ring: count crosses growth with a wrapped head");
        CHECK(f.observed == 100, "ring: observed count after growth is exact");
        corr_engine_free(e);
    }
    /* value_sum: the value ring grows in lockstep. */
    {
        corr_rule_t r = mk_value_sum();
        r.cond_count = 150;
        r.timespan_s = 10;
        corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
        int early = 0, at = -1;
        for (int i = 0; i < 50; i++) early += feed_num(e, "203.0.113.9", "destination.bytes", "1", (double)i, NULL);
        for (int k = 0; k < 200 && at < 0; k++)
            if (feed_num(e, "203.0.113.9", "destination.bytes", "1", 50.0, NULL) == 1) at = k;
        CHECK(early == 0 && at == 139, "ring: value sum crosses growth with a wrapped head");
        corr_engine_free(e);
    }
    /* at the cap the oldest entry is overwritten and counted */
    {
        corr_rule_t r = mk_event_count();
        r.cond_count = 1000;
        corr_caps_t caps = corr_caps_default();
        caps.max_events_per_group = 16;
        corr_engine_t* e = corr_engine_new(&r, 1, caps);
        for (int i = 0; i < 40; i++) feed(e, "203.0.113.9", "root", BASE_1, 1, 100.0, NULL);
        corr_stats_t st;
        corr_engine_stats(e, &st);
        CHECK(st.events_overwritten == 24, "ring: 40 events into a 16-slot cap overwrite 24");
        corr_engine_free(e);
    }
}

/* Case-insensitive group-by: a folded field joins the spellings of one key,
 * an exact field keeps them apart, and every path that keys a group (event,
 * apply callback, contribution, reload) sees the same folded value. */
static void test_group_by_fold(void) {
    corr_fire_t f;
    static const char* scratch[8 * CORR_MAX_GROUP_FIELDS];

    /* user.name folds, source.ip stays exact. */
    corr_rule_t r = mk_event_count();
    r.cond_count = 3;
    r.group_by_fold = 1u << 1;
    corr_engine_t* e = corr_engine_new(&r, 1, corr_caps_default());
    CHECK(feed(e, "10.0.0.1", "CORP\\JDOE", BASE_1, 1, 100.0, NULL) == 0, "fold: first spelling");
    CHECK(feed(e, "10.0.0.1", "corp\\jdoe", BASE_1, 1, 101.0, NULL) == 0, "fold: second spelling");
    memset(&f, 0, sizeof(f));
    CHECK(feed(e, "10.0.0.1", "Corp\\JDoe", BASE_1, 1, 102.0, &f) == 1, "fold: three spellings fire one group");
    CHECK(corr_engine_groups_for(e, "brute") == 1, "fold: one group for every spelling");
    CHECK(f.group != NULL && strcmp(f.group[1], "Corp\\JDoe") == 0, "fold: evidence keeps the event's spelling");
    CHECK(feed(e, "10.0.0.1", "JDOE\xc3\x89", BASE_1, 1, 103.0, NULL) == 0 &&
              feed(e, "10.0.0.1", "jdoe\xc3\xa9", BASE_1, 1, 103.0, NULL) == 0 &&
              corr_engine_groups_for(e, "brute") == 3,
          "fold: only ASCII letters fold, UTF-8 bytes stay exact");
    feed(e, "10.0.0.2", "JDOE", BASE_1, 1, 104.0, NULL);
    CHECK(corr_engine_groups_for(e, "brute") == 4, "fold: an exact field still splits groups");

    /* A value past the stack buffer and past the stored prefix still folds,
     * and a change after the prefix still splits. */
    char big1[2048], big2[2048], big3[2048];
    memset(big1, 'Q', sizeof(big1) - 1);
    big1[sizeof(big1) - 1] = '\0';
    memcpy(big2, big1, sizeof(big1));
    for (size_t i = 0; i + 1 < sizeof(big2); i += 2) big2[i] = 'q';
    memcpy(big3, big2, sizeof(big2));
    big3[sizeof(big3) - 2] = 'X';
    size_t g0 = corr_engine_groups_for(e, "brute");
    feed(e, "10.0.0.3", big1, BASE_1, 1, 105.0, NULL);
    feed(e, "10.0.0.3", big2, BASE_1, 1, 105.0, NULL);
    CHECK(corr_engine_groups_for(e, "brute") == g0 + 1, "fold: a long value folds on the heap path");
    feed(e, "10.0.0.3", big3, BASE_1, 1, 105.0, NULL);
    CHECK(corr_engine_groups_for(e, "brute") == g0 + 2, "fold: a difference past the stored prefix splits");
    corr_engine_free(e);

    /* Without the bit, the same events stay apart. */
    corr_rule_t x = mk_event_count();
    x.cond_count = 2;
    e = corr_engine_new(&x, 1, corr_caps_default());
    CHECK(feed(e, "10.0.0.1", "JDOE", BASE_1, 1, 100.0, NULL) == 0 &&
              feed(e, "10.0.0.1", "jdoe", BASE_1, 1, 101.0, NULL) == 0 && corr_engine_groups_for(e, "brute") == 2,
          "exact: spellings are separate groups");
    corr_engine_free(e);

    /* The apply callback and the routing helper see the folded key. */
    e = corr_engine_new(&r, 1, corr_caps_default());
    const corr_rule_t* er = corr_engine_rule_at(e, 0);
    kv_t kv[] = {{"source.ip", "10.0.0.1"}, {"user.name", "JDoe"}};
    event_t ev = {kv, 2};
    apply_seen_t seen = {NULL};
    corr_on_event_apply(e, BASE_1, 1, ev_field, &ev, 100.0, NULL, 0, scratch, 8, apply_record, &seen);
    CHECK(seen.g0 != NULL && strcmp(seen.g0, "10.0.0.1") == 0, "fold: apply sees the exact field");
    const char* in[] = {"10.0.0.1", "JDoe"};
    const char* out[2] = {NULL, NULL};
    char kb[16];
    CHECK(corr_rule_group_key(er, in, out, kb, sizeof(kb)) == 5 && out[0] == in[0] && strcmp(out[1], "jdoe") == 0,
          "key: folds the marked field into buf");
    CHECK(corr_rule_group_key(er, in, out, kb, 4) == 5, "key: reports the size when buf is short");
    CHECK(corr_rule_group_key(&x, in, out, NULL, 0) == 0 && out[1] == in[1], "key: no fold needs no buffer");
    const char* in_null[] = {"10.0.0.1", NULL};
    CHECK(corr_rule_group_key(er, in_null, out, kb, sizeof(kb)) == 0 && out[1] == NULL, "key: NULL stays NULL");
    CHECK(corr_owner_index("brute", out, 2, 7) == corr_owner_index("brute", (const char*[]){"10.0.0.1", "jdoe"}, 2, 7),
          "key: folded values route to one owner");

    /* A partial from a peer that did not fold lands in the folded group. */
    corr_contrib_t c;
    memset(&c, 0, sizeof(c));
    c.kind = CORR_CONTRIB_COUNT;
    c.corr_id = "brute";
    const char* cg[] = {"10.0.0.1", "JDOE"};
    c.group_vals = cg;
    c.n_group = 2;
    c.ts = 101.0;
    c.count = 1;
    corr_fire_t fires[4];
    corr_on_contribution(e, &c, NULL, NULL, fires, 4, scratch, 32);
    CHECK(corr_engine_groups_for(e, "brute") == 1, "fold: a contribution joins the event's group");
    corr_engine_free(e);

    /* A reload that changes the folding starts the correlation empty. */
    corr_engine_t* a = corr_engine_new(&r, 1, corr_caps_default());
    feed(a, "10.0.0.1", "jdoe", BASE_1, 1, 100.0, NULL);
    corr_engine_t* b = corr_engine_new(&x, 1, corr_caps_default());
    CHECK(corr_engine_adopt(b, a) == 0, "adopt: a change of folding does not move");
    corr_engine_t* d = corr_engine_new(&r, 1, corr_caps_default());
    CHECK(corr_engine_adopt(d, a) == 1, "adopt: the same folding moves");
    corr_engine_free(a);
    corr_engine_free(b);
    corr_engine_free(d);
}

int main(void) {
    test_event_count();
    test_late_event_keeps_group();
    test_value_count();
    test_value_sum();
    test_conversions_saturate();
    test_value_avg();
    test_value_percentile();
    test_aggregation_state();
    test_value_median();
    test_contrib_merge_count();
    test_contrib_ages();
    test_apply_skip_and_owner();
    test_watermark_reorder();
    test_watermark_sparse_group();
    test_temporal_condition();
    test_temporal();
    test_temporal_ordered();
    test_temporal_ordered_event_time();
    test_temporal_ordered_rearm();
    test_window_expiry();
    test_refire_suppression();
    test_bounded_eviction();
    test_boundary_counters();
    test_tier();
    test_load_skips_malformed();
    test_no_group();
    test_beaconing();
    test_beaconing_bucketed();
    test_group_by_aliases();
    test_group_by_fold();
    test_ring_growth();
    test_long_values();
    test_memory_budget();
    test_engine_adopt();
    test_engine_adopt_named();
    test_rule_group_fields();
    test_evict_by_progress();
    test_receive_clock();

    printf("\nlibsigma correlation engine: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("PASSED %d/%d\n", g_pass, g_pass);
    return g_fail ? 1 : 0;
}
