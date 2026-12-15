/* bench_corr.c
 * Throughput harness for the correlation engine's per-event path: group-key
 * resolution, the group map lookup, and the per-type update. Eight
 * correlations (event_count, value_count, temporal, temporal_ordered) group on
 * user.name, or on user.name and host.name, and watch two base rules. Each
 * account appears under two spellings (upper and lower case), so the run
 * holds twice as many groups when the key is exact as when it is folded.
 *
 *   bench_corr exact [mixed|hot]   no group-by field folds
 *   bench_corr fold [mixed|hot]    every group-by field folds (ASCII case)
 *
 * Two workloads run in each mode. "mixed" is the eight correlations above
 * over 8192 spellings and 64 hosts: group churn and allocation dominate.
 * "hot" is one event_count over 64 spellings that never fires, so the
 * per-event key build and group lookup dominate.
 *
 * Prints the best and median ns/event over the runs. Each run builds a new
 * engine, so the group map starts empty every time.
 *
 * Build: make bench-corr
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

#define _POSIX_C_SOURCE 200809L /* clock_gettime */

#include "classify_corr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>

#define N_USERS 4096
#define N_HOSTS 64
#define N_EVENTS 2000000
#define N_RUNS 7

typedef struct {
    const char* user;
    const char* host;
    const char* ip;
} ev_t;

static char users[2 * N_USERS][24];
static char hosts[N_HOSTS][24];
static char ips[256][16];

static const char* ev_field(void* ctx, const char* name) {
    const ev_t* e = (const ev_t*)ctx;
    if (strcmp(name, "user.name") == 0) return e->user;
    if (strcmp(name, "host.name") == 0) return e->host;
    if (strcmp(name, "source.ip") == 0) return e->ip;
    return NULL;
}

static uint64_t xorshift(uint64_t* s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static double now_s(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static int cmp_dbl(const void* a, const void* b) {
    const double x = *(const double*)a, y = *(const double*)b;
    return (x > y) - (x < y);
}

static const char* const GB_USER[] = {"user.name"};
static const char* const GB_USER_HOST[] = {"user.name", "host.name"};
static const uint32_t BASE_AB[] = {1, 2};
static const uint32_t BASE_A[] = {1};

static void run(const char* mode, const char* name, const corr_rule_t* rules, size_t n_rules, int n_spellings) {
    double ns[N_RUNS];
    long long fires_total = 0;
    size_t groups = 0;
    for (int run_i = 0; run_i < N_RUNS; run_i++) {
        corr_engine_t* eng = corr_engine_new(rules, n_rules, corr_caps_default());
        if (!eng) {
            fprintf(stderr, "corr_engine_new failed\n");
            exit(1);
        }
        uint64_t seed = 0x9e3779b97f4a7c15ull;
        corr_fire_t fires[16];
        const char* scratch[16 * CORR_MAX_GROUP_FIELDS];
        long long nf = 0;
        const double t0 = now_s();
        for (int k = 0; k < N_EVENTS; k++) {
            const uint64_t x = xorshift(&seed);
            ev_t ev = {users[x % (uint64_t)n_spellings], hosts[(x >> 20) % N_HOSTS], ips[(x >> 32) & 255]};
            uint32_t rids[2];
            size_t nr = 0;
            switch ((x >> 40) % 3) {
                case 0:
                    rids[nr++] = 1;
                    break;
                case 1:
                    rids[nr++] = 2;
                    break;
                default:
                    rids[nr++] = 1;
                    rids[nr++] = 2;
                    break;
            }
            nf += corr_on_event(eng, rids, nr, ev_field, &ev, 1000.0 + (double)k * 0.0002, fires, 16, scratch,
                                sizeof(scratch) / sizeof(scratch[0]));
        }
        const double t1 = now_s();
        ns[run_i] = (t1 - t0) * 1e9 / (double)N_EVENTS;
        fires_total = nf;
        groups = corr_engine_total_groups(eng);
        corr_engine_free(eng);
    }
    qsort(ns, N_RUNS, sizeof(ns[0]), cmp_dbl);
    printf("bench_corr %s %s: best %.1f ns/event, median %.1f ns/event, %d events, %zu groups, %lld fires\n", mode,
           name, ns[0], ns[N_RUNS / 2], N_EVENTS, groups, fires_total);
}

int main(int argc, char** argv) {
    const char* mode = argc > 1 ? argv[1] : "exact";
    const char* only = argc > 2 ? argv[2] : NULL;
    const int fold = strcmp(mode, "fold") == 0;
    if ((!fold && strcmp(mode, "exact") != 0) ||
        (only != NULL && strcmp(only, "mixed") != 0 && strcmp(only, "hot") != 0)) {
        fprintf(stderr, "usage: %s [exact|fold] [mixed|hot]\n", argv[0]);
        return 2;
    }

    for (int i = 0; i < N_USERS; i++) {
        snprintf(users[2 * i], sizeof(users[0]), "CORP\\JDOE%04d", i);
        snprintf(users[2 * i + 1], sizeof(users[0]), "corp\\jdoe%04d", i);
    }
    for (int i = 0; i < N_HOSTS; i++) snprintf(hosts[i], sizeof(hosts[0]), "WKS-%03d.corp.example", i);
    for (int i = 0; i < 256; i++) snprintf(ips[i], sizeof(ips[0]), "10.0.%d.%d", i / 16, i % 256);

    corr_rule_t rules[8];
    memset(rules, 0, sizeof(rules));
    for (int i = 0; i < 8; i++) {
        corr_rule_t* r = &rules[i];
        static char ids[8][16];
        snprintf(ids[i], sizeof(ids[0]), "c%d", i);
        r->id = ids[i];
        r->level = "high";
        r->timespan_s = 600;
        r->base_rule_ids = (i & 1) ? BASE_AB : BASE_A;
        r->n_base_rule_ids = (i & 1) ? 2 : 1;
        r->group_by = (i & 2) ? GB_USER_HOST : GB_USER;
        r->n_group_by = (i & 2) ? 2 : 1;
        r->group_by_fold = fold ? ((i & 2) ? 0x3u : 0x1u) : 0u;
        switch (i >> 1) {
            case 0:
                r->type = CORR_EVENT_COUNT;
                r->cond_count = 1000000;
                break;
            case 1:
                r->type = CORR_VALUE_COUNT;
                r->value_field = "source.ip";
                r->cond_count = 1000000;
                break;
            case 2:
                r->type = (i & 1) ? CORR_TEMPORAL : CORR_EVENT_COUNT;
                r->cond_count = (i & 1) ? 2 : 1000000;
                break;
            default:
                r->type = (i & 1) ? CORR_TEMPORAL_ORDERED : CORR_EVENT_COUNT;
                r->cond_count = (i & 1) ? 2 : 1000000;
                break;
        }
    }

    if (only == NULL || strcmp(only, "mixed") == 0) run(mode, "mixed", rules, 8, 2 * N_USERS);

    corr_rule_t hot = rules[0];
    hot.id = "hot";
    if (only == NULL || strcmp(only, "hot") == 0) run(mode, "hot", &hot, 1, 64);
    return 0;
}
