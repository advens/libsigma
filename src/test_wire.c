/* test_wire.c
 * Contrib JSON "v" and rules.corr.json "version" are mandatory. Wrong or
 * missing version is a reject, never a partial load.
 *
 * Copyright 2026 Advens.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "contrib_wire.h"
#include "corr_format.h"

#include <json.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass, g_fail;

static corr_artifact_t* parse_str(const char* json, struct corr_artifact_view* view) {
    return corr_artifact_parse(json, strlen(json), view);
}

static const char* field_ip(void* ctx, const char* name) {
    return strcmp(name, "source.ip") == 0 ? (const char*)ctx : NULL;
}

static void check(int cond, const char* msg) {
    if (cond) {
        g_pass++;
        printf("  PASS  %s\n", msg);
    } else {
        g_fail++;
        printf("  FAIL  %s\n", msg);
    }
}

int main(void) {
    corr_contrib_t c;
    const char* slots[CORR_MAX_GROUP_FIELDS];
    json_object* j;

    j = json_tokener_parse(
        "{\"v\":1,\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":1,\"group\":[\"10.0.0.1\"],\"count\":5}");
    check(j != NULL && corr_contrib_from_json(j, &c, slots, CORR_MAX_GROUP_FIELDS) == 0, "contrib v=1 accepted");
    if (j) json_object_put(j);

    j = json_tokener_parse("{\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":1,\"group\":[\"10.0.0.1\"],\"count\":5}");
    check(j != NULL && corr_contrib_from_json(j, &c, slots, CORR_MAX_GROUP_FIELDS) != 0, "contrib missing v rejected");
    if (j) json_object_put(j);

    j = json_tokener_parse(
        "{\"v\":2,\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":1,\"group\":[\"10.0.0.1\"],\"count\":5}");
    check(j != NULL && corr_contrib_from_json(j, &c, slots, CORR_MAX_GROUP_FIELDS) != 0, "contrib v=2 rejected");
    if (j) json_object_put(j);

    /* Value ranges: each field is typed and bounded on decode. */
    {
        static const struct {
            const char* json;
            int ok;
            const char* what;
        } cases[] = {
            {"{\"v\":1,\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":1,\"group\":[\"a\"],\"count\":4096}", 1,
             "count 4096"},
            {"{\"v\":1,\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":1,\"group\":[\"a\"]}", 1, "count absent"},
            {"{\"v\":1,\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":1,\"group\":[\"a\"],\"count\":-1}", 0, "count -1"},
            {"{\"v\":1,\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":1,\"group\":[\"a\"],\"count\":0}", 0, "count 0"},
            {"{\"v\":1,\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":1,\"group\":[\"a\"],\"count\":4097}", 0,
             "count 4097"},
            {"{\"v\":1,\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":1,\"group\":[\"a\"],\"count\":\"5\"}", 0,
             "count string"},
            {"{\"v\":1,\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":1,\"group\":[\"a\"],\"count\":2.5}", 0,
             "count double"},
            {"{\"v\":1,\"kind\":\"count\",\"corr_id\":\"ec\",\"group\":[\"a\"]}", 0, "ts absent"},
            {"{\"v\":1,\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":\"1\",\"group\":[\"a\"]}", 0, "ts string"},
            {"{\"v\":1,\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":Infinity,\"group\":[\"a\"]}", 0, "ts Infinity"},
            {"{\"v\":1,\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":NaN,\"group\":[\"a\"]}", 0, "ts NaN"},
            {"{\"v\":1,\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":1}", 0, "group absent"},
            {"{\"v\":1,\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":1,\"group\":[1]}", 0, "group number element"},
            {"{\"v\":1,\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":1,\"group\":[null]}", 0, "group null element"},
            {"{\"v\":1,\"kind\":\"count\",\"corr_id\":\"ec\",\"ts\":1,"
             "\"group\":[\"1\",\"2\",\"3\",\"4\",\"5\",\"6\",\"7\",\"8\",\"9\"]}",
             0, "group past the cap"},
            {"{\"v\":1,\"kind\":\"sum\",\"corr_id\":\"vs\",\"ts\":1,\"group\":[\"a\"],\"numeric\":-12.5}", 1,
             "sum numeric"},
            {"{\"v\":1,\"kind\":\"sum\",\"corr_id\":\"vs\",\"ts\":1,\"group\":[\"a\"],\"numeric\":7}", 1,
             "sum integer"},
            {"{\"v\":1,\"kind\":\"sum\",\"corr_id\":\"vs\",\"ts\":1,\"group\":[\"a\"]}", 0, "sum numeric absent"},
            {"{\"v\":1,\"kind\":\"sum\",\"corr_id\":\"vs\",\"ts\":1,\"group\":[\"a\"],\"numeric\":Infinity}", 0,
             "sum numeric Infinity"},
            {"{\"v\":1,\"kind\":\"sum\",\"corr_id\":\"vs\",\"ts\":1,\"group\":[\"a\"],\"numeric\":\"1e999\"}", 0,
             "sum numeric string"},
            {"{\"v\":1,\"kind\":\"seen\",\"corr_id\":\"tp\",\"ts\":1,\"group\":[\"a\"],\"seen_mask\":-1}", 1,
             "seen all 64 bits"},
            {"{\"v\":1,\"kind\":\"seen\",\"corr_id\":\"tp\",\"ts\":1,\"group\":[\"a\"],\"seen_mask\":0}", 0, "seen 0"},
            {"{\"v\":1,\"kind\":\"seen\",\"corr_id\":\"tp\",\"ts\":1,\"group\":[\"a\"]}", 0, "seen absent"},
            {"{\"v\":1,\"kind\":\"distinct\",\"corr_id\":\"vc\",\"ts\":1,\"group\":[\"a\"],\"value\":\"u\"}", 1,
             "distinct value"},
            {"{\"v\":1,\"kind\":\"distinct\",\"corr_id\":\"vc\",\"ts\":1,\"group\":[\"a\"]}", 0, "distinct absent"},
            {"{\"v\":1,\"kind\":\"distinct\",\"corr_id\":\"vc\",\"ts\":1,\"group\":[\"a\"],\"value\":3}", 0,
             "distinct number"},
        };
        for (size_t k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
            char msg[96];
            j = json_tokener_parse(cases[k].json);
            int rc = j ? corr_contrib_from_json(j, &c, slots, CORR_MAX_GROUP_FIELDS) : -2;
            snprintf(msg, sizeof(msg), "contrib %s %s", cases[k].what, cases[k].ok ? "accepted" : "rejected");
            check(j != NULL && (rc == 0) == cases[k].ok, msg);
            if (j) json_object_put(j);
        }
    }

    /* "key" is the corr_owner_key a hash transport routes on: the exact bytes
     * corr_owner_index hashes, whole at any length, and ignored on parse. */
    {
        const char* g[] = {"10.0.0.1", "root"};
        corr_contrib_t out;
        json_object* k;
        memset(&out, 0, sizeof out);
        out.kind = CORR_CONTRIB_COUNT;
        out.corr_id = "brute";
        out.group_vals = g;
        out.n_group = 2;
        out.count = 1;
        j = corr_contrib_to_json(&out, "bee");
        check(j != NULL && json_object_object_get_ex(j, "key", &k) &&
                  !strcmp(json_object_get_string(k), "brute\t10.0.0.1\troot"),
              "contrib key is corr_id TAB group values");
        check(j != NULL && corr_contrib_from_json(j, &c, slots, CORR_MAX_GROUP_FIELDS) == 0 &&
                  corr_owner_index(c.corr_id, c.group_vals, c.n_group, 4) == 1,
              "contrib with key parses, owner unchanged");
        if (j) json_object_put(j);
    }
    {
        static char longv[601];
        const char* g[] = {longv};
        corr_contrib_t out;
        json_object* k;
        memset(longv, 'a', 600);
        longv[600] = '\0';
        memset(&out, 0, sizeof out);
        out.kind = CORR_CONTRIB_COUNT;
        out.corr_id = "brute";
        out.group_vals = g;
        out.n_group = 1;
        out.count = 1;
        j = corr_contrib_to_json(&out, NULL);
        check(j != NULL && json_object_object_get_ex(j, "key", &k) && json_object_get_string_len(k) == 606 &&
                  !strncmp(json_object_get_string(k), "brute\taaaa", 10),
              "contrib key is whole past 512 bytes");
        if (j) json_object_put(j);
    }

    {
        struct corr_artifact_view view;
        corr_artifact_t* a = parse_str("{\"version\":1,\"correlations\":[]}", &view);
        check(a != NULL && view.n == 0, "corr json version=1 empty accepted");
        corr_artifact_free(a);
    }
    {
        struct corr_artifact_view view;
        corr_artifact_t* a = parse_str("[]", &view);
        check(a == NULL, "corr json bare array rejected");
        corr_artifact_free(a);
    }
    {
        struct corr_artifact_view view;
        corr_artifact_t* a = parse_str("{\"correlations\":[]}", &view);
        check(a == NULL, "corr json missing version rejected");
        corr_artifact_free(a);
    }
    {
        struct corr_artifact_view view;
        corr_artifact_t* a = parse_str("{\"version\":2,\"correlations\":[]}", &view);
        check(a == NULL, "corr json version=2 rejected");
        corr_artifact_free(a);
    }

    /* corr_artifact_parse reads exactly len bytes and needs no NUL. */
    {
        static const char doc[] =
            "{\"version\":1,\"correlations\":[{\"id\":\"c1\",\"type\":\"event_count\","
            "\"base_rule_ids\":[10],\"group_by\":[\"host.name\"],\"timespan_s\":60,\"threshold\":2}]}";
        size_t n = sizeof(doc) - 1;
        char* buf = malloc(n); /* no room for a NUL: ASan flags any read past n */
        check(buf != NULL, "corr exact-length buffer allocated");
        if (buf != NULL) {
            struct corr_artifact_view view;
            memcpy(buf, doc, n);
            corr_artifact_t* a = corr_artifact_parse(buf, n, &view);
            check(a != NULL && view.n == 1, "corr json parsed from an unterminated buffer");
            corr_artifact_free(a);
            a = corr_artifact_parse(buf, n - 1, &view);
            check(a == NULL, "corr json cut one byte short rejected");
            corr_artifact_free(a);
            free(buf);
        }
    }
    {
        struct corr_artifact_view view;
        const char* ws = "{\"version\":1,\"correlations\":[]}\r\n\t \n";
        corr_artifact_t* a = corr_artifact_parse(ws, strlen(ws), &view);
        check(a != NULL && view.n == 0, "corr json trailing whitespace accepted");
        corr_artifact_free(a);
        const char* junk = "{\"version\":1,\"correlations\":[]}x";
        a = corr_artifact_parse(junk, strlen(junk), &view);
        check(a == NULL, "corr json trailing data rejected");
        corr_artifact_free(a);
        const char nul[] = "{\"version\":1,\"correlations\":[]}\0{}";
        a = corr_artifact_parse(nul, sizeof(nul) - 1, &view);
        check(a == NULL, "corr json embedded NUL then data rejected");
        corr_artifact_free(a);
        const char* body = "{\"version\":1,\"correlations\":[]}";
        a = corr_artifact_parse(body, strlen(body) - 5, &view);
        check(a == NULL, "corr json prefix of a document rejected");
        corr_artifact_free(a);
        check(corr_artifact_parse(body, 0, &view) == NULL && view.n == 0, "corr json len 0 rejected");
        check(corr_artifact_parse(NULL, 10, &view) == NULL, "corr json NULL rejected");
        check(corr_artifact_parse(body, (size_t)INT_MAX + 1, &view) == NULL, "corr json len > INT_MAX rejected");
    }

    /* A reload that renumbers the rule set keeps the state of a correlation
     * whose base rules keep their names. */
    {
        struct corr_artifact_view v1, v2, v3;
        const char* j1 =
            "{\"version\":1,\"correlations\":[{\"id\":\"ec\",\"type\":\"event_count\",\"base_rule_ids\":[3],"
            "\"base_rule_names\":[\"login_failed\"],\"group_by\":[\"source.ip\"],\"timespan_s\":300,"
            "\"condition\":{\"op\":\"gte\",\"count\":2}}]}";
        const char* j2 =
            "{\"version\":1,\"correlations\":[{\"id\":\"ec\",\"type\":\"event_count\",\"base_rule_ids\":[7],"
            "\"base_rule_names\":[\"login_failed\"],\"group_by\":[\"source.ip\"],\"timespan_s\":300,"
            "\"condition\":{\"op\":\"gte\",\"count\":2}}]}";
        const char* j3 =
            "{\"version\":1,\"correlations\":[{\"id\":\"ec\",\"type\":\"event_count\",\"base_rule_ids\":[7],"
            "\"base_rule_names\":[\"login_failed\",\"extra\"],\"group_by\":[\"source.ip\"],\"timespan_s\":300,"
            "\"condition\":{\"op\":\"gte\",\"count\":2}}]}";
        corr_artifact_t* a1 = parse_str(j1, &v1);
        corr_artifact_t* a2 = parse_str(j2, &v2);
        corr_artifact_t* a3 = parse_str(j3, &v3);
        check(a1 && a2 && a3 && v1.n == 1 && v2.n == 1 && v3.n == 1, "corr json with base_rule_names loads");
        if (a1 && a2 && a3) {
            corr_engine_t* e1 = corr_engine_new(v1.rules, v1.n, corr_caps_default());
            corr_engine_t* e2 = corr_engine_new(v2.rules, v2.n, corr_caps_default());
            corr_engine_t* e3 = corr_engine_new(v3.rules, v3.n, corr_caps_default());
            const char* ip = "10.0.0.1";
            const char* scratch[8 * CORR_MAX_GROUP_FIELDS];
            corr_fire_t fires[4];
            const uint32_t old_rid[] = {3}, new_rid[] = {7};
            check(corr_on_event(e1, old_rid, 1, field_ip, (void*)ip, 100.0, fires, 4, scratch,
                                8 * CORR_MAX_GROUP_FIELDS) == 0,
                  "renumbered reload: first event under threshold");
            check(corr_artifact_adopt(e3, a3, e1, a1) == 0,
                  "renumbered reload: a name list of the wrong length compares ids");
            check(corr_engine_adopt(e2, e1) == 0, "renumbered reload: adopt by id moves nothing");
            check(corr_artifact_adopt(e2, a2, e1, a1) == 1, "renumbered reload: adopt by name moves the window");
            check(corr_on_event(e2, new_rid, 1, field_ip, (void*)ip, 101.0, fires, 4, scratch,
                                8 * CORR_MAX_GROUP_FIELDS) == 1,
                  "renumbered reload: the second event fires");
            corr_engine_free(e1);
            corr_engine_free(e2);
            corr_engine_free(e3);
        }
        corr_artifact_free(a1);
        corr_artifact_free(a2);
        corr_artifact_free(a3);
    }

    /* group_by_fold: parallel to group_by, "exact" or "ascii". */
    {
        static const char* const docs[] = {
            "\"group_by_fold\":[\"exact\",\"ascii\"]", "",
            "\"group_by_fold\":[\"ascii\"]",           "\"group_by_fold\":[\"exact\",\"unicode\"]",
            "\"group_by_fold\":[\"exact\",1]",         "\"group_by_fold\":\"ascii\"",
        };
        static const uint32_t want_mask[] = {2u, 0u};
        static const char* const msgs[] = {
            "corr json group_by_fold sets the folded fields",
            "corr json without group_by_fold keys exactly",
            "corr json group_by_fold of the wrong length rejects the rule",
            "corr json group_by_fold with an unknown kind rejects the rule",
            "corr json group_by_fold with a non-string kind rejects the rule",
            "corr json group_by_fold that is not an array rejects the rule",
        };
        for (size_t i = 0; i < sizeof(docs) / sizeof(docs[0]); i++) {
            char doc[512];
            snprintf(doc, sizeof(doc),
                     "{\"version\":1,\"correlations\":[{\"id\":\"c1\",\"type\":\"event_count\","
                     "\"base_rule_ids\":[10],\"group_by\":[\"source.ip\",\"user.name\"],%s%s"
                     "\"timespan_s\":60,\"condition\":{\"op\":\"gte\",\"count\":2}}]}",
                     docs[i], docs[i][0] ? "," : "");
            struct corr_artifact_view view;
            corr_artifact_t* a = parse_str(doc, &view);
            if (i < 2)
                check(a != NULL && view.n == 1 && view.rules[0].group_by_fold == want_mask[i], msgs[i]);
            else
                check(a != NULL && view.n == 0 && view.load.rules_rejected == 1, msgs[i]);
            corr_artifact_free(a);
        }
    }

    printf("\nwire/version: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
