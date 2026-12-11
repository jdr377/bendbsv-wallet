/* Lane 10 fake-operator-child protocol test.
 *
 * Spawns bw_fake_wallet over real pipes (BW_FAKE_WALLET env, set by CMake,
 * or a sibling-of-executable fallback), writes one batch of NDJSON frames,
 * closes stdin, and reads stdout to EOF (the final shutdown frame makes
 * the fake exit). Responses are parsed with json-glib and asserted in
 * request order, per OPERATOR.md framing and retry rules: ids are matched
 * positionally because the fake answers in order, one frame per request.
 *
 * Deterministic fixture facts used below (bw_fake_wallet.c): first
 * send_draft ticket is 32 x 'b' + "0001"; first approved operator txid is
 * 60 x 'c' + "0001"; history holds 1000 builtin entries (+1 after the
 * approved send).
 */
#include <gio/gio.h>
#include <glib.h>
#include <json-glib/json-glib.h>

#include <stdlib.h>
#include <string.h>

static void fail_at(int line_no, const gchar *message) G_GNUC_NORETURN;
static void fail_at(int line_no, const gchar *message) {
    g_printerr("FAIL test_fake_wallet.c:%d: %s\n", line_no, message);
    exit(1);
}

#define CHECK(cond, message)                                                                       \
    do {                                                                                           \
        if (!(cond))                                                                               \
            fail_at(__LINE__, (message));                                                          \
    } while (0)

#define CHECK_STR_EQ(actual, expected, what)                                                       \
    do {                                                                                           \
        const gchar *actual_ = (actual);                                                           \
        if (g_strcmp0(actual_, (expected)) != 0) {                                                 \
            g_printerr("FAIL %s:%d: %s: got '%s' want '%s'\n", __FILE__, __LINE__, (what),         \
                       actual_ != NULL ? actual_ : "(null)", (expected));                          \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)

/* ---- response helpers ---- */

static JsonObject *result_object(JsonObject *response) {
    CHECK(json_object_get_boolean_member(response, "ok"), "response ok:true expected");
    JsonNode *node = json_object_get_member(response, "result");
    CHECK(node != NULL && JSON_NODE_HOLDS_OBJECT(node), "result must be an object");
    return json_node_get_object(node);
}

static const gchar *error_code(JsonObject *response) {
    CHECK(!json_object_get_boolean_member(response, "ok"), "response ok:false expected");
    JsonNode *node = json_object_get_member(response, "error");
    CHECK(node != NULL && JSON_NODE_HOLDS_OBJECT(node), "error must be an object");
    JsonObject *error = json_node_get_object(node);
    const gchar *code = json_object_get_string_member(error, "code");
    CHECK(code != NULL, "error.code must be a string");
    return code;
}

static const gchar *member_string(JsonObject *object, const gchar *key) {
    CHECK(json_object_has_member(object, key), "member missing");
    const gchar *value = json_object_get_string_member(object, key);
    CHECK(value != NULL, "member must be a string");
    return value;
}

static JsonArray *member_array(JsonObject *object, const gchar *key) {
    JsonNode *node = json_object_get_member(object, key);
    CHECK(node != NULL && JSON_NODE_HOLDS_ARRAY(node), "member must be an array");
    return json_node_get_array(node);
}

static gboolean string_array_contains(JsonArray *array, const gchar *needle) {
    for (guint i = 0; i < json_array_get_length(array); i++) {
        JsonNode *element = json_array_get_element(array, i);
        if (JSON_NODE_HOLDS_VALUE(element) && g_strcmp0(json_node_get_string(element), needle) == 0)
            return TRUE;
    }
    return FALSE;
}

static gboolean origin_array_contains(JsonArray *array, const gchar *needle) {
    for (guint i = 0; i < json_array_get_length(array); i++) {
        JsonObject *entry = json_array_get_object_element(array, i);
        if (g_strcmp0(json_object_get_string_member(entry, "origin"), needle) == 0)
            return TRUE;
    }
    return FALSE;
}

/* ---- spawn + batch exchange ---- */

typedef struct {
    GMainLoop *loop;
    gchar *stdout_text;
    GError *error;
} batch_result;

static gboolean watchdog(gpointer user_data) {
    (void)user_data;
    g_printerr("FAIL: watchdog timeout waiting for bw_fake_wallet batch\n");
    exit(2);
    return G_SOURCE_REMOVE;
}

static void communicate_done(GObject *source, GAsyncResult *result, gpointer user_data) {
    GSubprocess *subprocess = G_SUBPROCESS(source);
    batch_result *batch = user_data;
    GBytes *bytes = NULL;
    GBytes *stderr_bytes = NULL;
    GError *error = NULL;
    gboolean ok =
        g_subprocess_communicate_finish(subprocess, result, &bytes, &stderr_bytes, &error);
    if (stderr_bytes != NULL)
        g_bytes_unref(stderr_bytes);
    if (!ok) {
        batch->error = error;
    } else {
        gsize length = 0;
        const gchar *data = g_bytes_get_data(bytes, &length);
        batch->stdout_text = g_strndup(data, length);
        g_bytes_unref(bytes);
    }
    g_main_loop_quit(batch->loop);
}

static gchar *fake_wallet_path(const gchar *argv0) {
    const gchar *env = g_getenv("BW_FAKE_WALLET");
    if (env != NULL && env[0] != '\0')
        return g_strdup(env);

    gchar *program = NULL;
    if (argv0 != NULL && (strchr(argv0, '/') != NULL || strchr(argv0, '\\') != NULL)) {
        gchar *resolved = g_path_get_dirname(argv0);
        gchar *cwd = g_get_current_dir();
        if (!g_path_is_absolute(resolved)) {
            program = g_build_filename(cwd, resolved, NULL);
            g_free(resolved);
        } else {
            program = resolved;
        }
        g_free(cwd);
        gchar *sibling = g_build_filename(program, "bw_fake_wallet", NULL);
        g_free(program);
#ifdef _WIN32
        gchar *with_exe = g_strconcat(sibling, ".exe", NULL);
        g_free(sibling);
        sibling = with_exe;
#endif
        if (g_file_test(sibling, G_FILE_TEST_EXISTS))
            return sibling;
        g_free(sibling);
    }
    return g_strdup("bw_fake_wallet");
}

static guint append_line(GString *batch, const gchar *line) {
    static guint count = 0;
    g_string_append(batch, line);
    g_string_append_c(batch, '\n');
    return count++;
}

/* ---- main ---- */

int main(int argc, char **argv) {
    (void)argc;
    const gchar *zero_script = "76a914"
                               "0000000000"
                               "0000000000"
                               "0000000000"
                               "0000000000"
                               "88ac";
    GString *batch = g_string_new("");

    guint idx_hello = append_line(batch, "{\"id\":\"hello1\",\"protocol\":1,\"op\":\"hello\"}");
    guint idx_snapshot =
        append_line(batch, "{\"id\":\"snap1\",\"protocol\":1,\"op\":\"snapshot\"}");
    guint idx_hist_default = append_line(
        batch, "{\"id\":\"hist-default\",\"protocol\":1,\"op\":\"history\",\"params\":{}}");
    guint idx_hist_clamp = append_line(
        batch,
        "{\"id\":\"hist-clamp\",\"protocol\":1,\"op\":\"history\",\"params\":{\"limit\":500}}");
    guint idx_hist_tail =
        append_line(batch, "{\"id\":\"hist-tail\",\"protocol\":1,\"op\":\"history\","
                           "\"params\":{\"offset\":990,\"limit\":50}}");
    guint idx_hist_held =
        append_line(batch, "{\"id\":\"hist-held\",\"protocol\":1,\"op\":\"history\","
                           "\"params\":{\"status\":\"held\",\"limit\":200}}");
    guint idx_hist_txid =
        append_line(batch, "{\"id\":\"hist-txid\",\"protocol\":1,\"op\":\"history\","
                           "\"params\":{\"txid\":\"2A\",\"limit\":200}}");
    guint idx_grant = append_line(batch, "{\"id\":\"grant1\",\"protocol\":1,\"op\":\"grant\","
                                         "\"params\":{\"origin\":\"https://new.example\"}}");
    guint idx_snap_grant =
        append_line(batch, "{\"id\":\"snap-grant\",\"protocol\":1,\"op\":\"snapshot\"}");
    guint idx_revoke = append_line(batch, "{\"id\":\"revoke1\",\"protocol\":1,\"op\":\"revoke\","
                                          "\"params\":{\"origin\":\"https://new.example\"}}");
    guint idx_snap_revoke =
        append_line(batch, "{\"id\":\"snap-revoke\",\"protocol\":1,\"op\":\"snapshot\"}");
    guint idx_deny = append_line(batch, "{\"id\":\"deny1\",\"protocol\":1,\"op\":\"deny_origin\","
                                        "\"params\":{\"origin\":\"https://app.example:8443\"}}");
    guint idx_deny_again =
        append_line(batch, "{\"id\":\"deny2\",\"protocol\":1,\"op\":\"deny_origin\","
                           "\"params\":{\"origin\":\"https://app.example:8443\"}}");
    guint idx_approve_builtin =
        append_line(batch, "{\"id\":\"approve-builtin\",\"protocol\":1,\"op\":\"approve_review\","
                           "\"params\":{\"ticket\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}");
    guint idx_approve_stale =
        append_line(batch, "{\"id\":\"approve-stale\",\"protocol\":1,\"op\":\"approve_review\","
                           "\"params\":{\"ticket\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}");
    gchar *send_line = g_strdup_printf(
        "{\"id\":\"send1\",\"protocol\":1,\"op\":\"send_draft\",\"params\":{\"script_hex\":\"%s\","
        "\"amount_sats\":\"1000\"}}",
        zero_script);
    guint idx_send = append_line(batch, send_line);
    g_free(send_line);

    gchar expected_ticket[40];
    memset(expected_ticket, 'b', 32);
    memcpy(expected_ticket + 32, "0001", 5);
    gchar ticket_line[512];
    g_snprintf(ticket_line, sizeof ticket_line,
               "{\"id\":\"approve-send\",\"protocol\":1,\"op\":\"approve_review\","
               "\"params\":{\"ticket\":\"%s\"}}",
               expected_ticket);
    guint idx_approve_send = append_line(batch, ticket_line);
    g_snprintf(ticket_line, sizeof ticket_line,
               "{\"id\":\"approve-send-again\",\"protocol\":1,\"op\":\"approve_review\","
               "\"params\":{\"ticket\":\"%s\"}}",
               expected_ticket);
    guint idx_approve_send_again = append_line(batch, ticket_line);

    guint scan_indices[6];
    for (guint page = 0; page < 6; page++) {
        gchar *scan_line = g_strdup_printf("{\"id\":\"scan-%u\",\"protocol\":1,\"op\":\"history\","
                                           "\"params\":{\"offset\":%u,\"limit\":200}}",
                                           page, page * 200);
        scan_indices[page] = append_line(batch, scan_line);
        g_free(scan_line);
    }

    guint idx_malformed = append_line(batch, "{oops");
    guint idx_unknown =
        append_line(batch, "{\"id\":\"unknown1\",\"protocol\":1,\"op\":\"frobnicate\"}");
    guint idx_protocol = append_line(batch, "{\"id\":\"proto2\",\"protocol\":2,\"op\":\"hello\"}");

    GString *oversized = g_string_new("");
    for (int i = 0; i < 70000; i++)
        g_string_append_c(oversized, 'x');
    guint idx_oversized = append_line(batch, oversized->str);
    g_string_free(oversized, TRUE);

    guint idx_hello_after =
        append_line(batch, "{\"id\":\"hello-after\",\"protocol\":1,\"op\":\"hello\"}");
    guint idx_shutdown =
        append_line(batch, "{\"id\":\"shutdown1\",\"protocol\":1,\"op\":\"shutdown\"}");
    guint request_count = idx_shutdown + 1;

    gchar *fake = fake_wallet_path(argc > 0 ? argv[0] : NULL);
    GError *error = NULL;
    GSubprocess *subprocess =
        g_subprocess_new(G_SUBPROCESS_FLAGS_STDIN_PIPE | G_SUBPROCESS_FLAGS_STDOUT_PIPE |
                             G_SUBPROCESS_FLAGS_STDERR_PIPE,
                         &error, fake, NULL);
    if (subprocess == NULL) {
        g_printerr("FAIL: could not spawn bw_fake_wallet at '%s': %s\n", fake,
                   error != NULL ? error->message : "unknown error");
        return 1;
    }
    g_clear_error(&error);

    batch_result batch_state;
    memset(&batch_state, 0, sizeof batch_state);
    batch_state.loop = g_main_loop_new(NULL, FALSE);
    g_timeout_add_seconds(20, watchdog, NULL);
    GBytes *input = g_bytes_new(batch->str, batch->len);
    g_subprocess_communicate_async(subprocess, input, NULL, communicate_done, &batch_state);
    g_main_loop_run(batch_state.loop);
    g_bytes_unref(input);
    g_string_free(batch, TRUE);

    if (batch_state.error != NULL) {
        g_printerr("FAIL: fake wallet exchange failed: %s\n", batch_state.error->message);
        return 1;
    }
    CHECK(batch_state.stdout_text != NULL, "fake wallet produced no stdout");
    GError *wait_error = NULL;
    gboolean waited = g_subprocess_wait(subprocess, NULL, &wait_error);
    CHECK(waited, "fake wallet did not exit after shutdown frame");
    CHECK(g_subprocess_get_successful(subprocess), "fake wallet exit status must be success");
    g_object_unref(subprocess);

    gchar **lines = g_strsplit(batch_state.stdout_text, "\n", -1);
    guint line_count = 0;
    while (lines[line_count] != NULL && lines[line_count][0] != '\0')
        line_count++;
    if (line_count != request_count) {
        g_printerr("FAIL: expected %u response lines, got %u\n", request_count, line_count);
        return 1;
    }

    JsonObject **responses = g_new0(JsonObject *, request_count);
    JsonParser **parsers = g_new0(JsonParser *, request_count);
    for (guint i = 0; i < request_count; i++) {
        JsonParser *parser = json_parser_new();
        parsers[i] = parser;
        GError *parse_error = NULL;
        if (!json_parser_load_from_data(parser, lines[i], -1, &parse_error)) {
            g_printerr("FAIL: response %u is not valid JSON: %s\n", i,
                       parse_error != NULL ? parse_error->message : "parse error");
            return 1;
        }
        JsonNode *root = json_parser_get_root(parser);
        CHECK(root != NULL && JSON_NODE_HOLDS_OBJECT(root), "response root must be an object");
        responses[i] = json_node_get_object(root);
    }

    /* Case 1: hello */
    {
        JsonObject *result = result_object(responses[idx_hello]);
        CHECK(json_object_get_int_member(result, "protocol_version") == 1,
              "hello protocol_version");
        CHECK_STR_EQ(member_string(result, "instance_id"), "fixture-instance-1",
                     "hello instance_id");
        CHECK_STR_EQ(member_string(result, "network"), "mainnet", "hello network");
        JsonArray *caps = member_array(result, "capabilities");
        CHECK(string_array_contains(caps, "send_draft"), "hello capabilities include send_draft");
        CHECK(string_array_contains(caps, "shutdown"), "hello capabilities include shutdown");
    }
    g_print("PASS 1 hello fields\n");

    /* Case 2: snapshot exact balances */
    {
        JsonObject *result = result_object(responses[idx_snapshot]);
        CHECK_STR_EQ(member_string(result, "instance_id"), "fixture-instance-1",
                     "snapshot instance");
        JsonObject *balances = json_object_get_object_member(result, "balances");
        CHECK(balances != NULL, "snapshot balances object");
        CHECK(json_object_get_boolean_member(balances, "available"), "balances available");
        CHECK_STR_EQ(member_string(balances, "confirmed_sats"), "123456", "confirmed_sats");
        CHECK_STR_EQ(member_string(balances, "pending_sats"), "5000", "pending_sats");
        CHECK_STR_EQ(member_string(balances, "spendable_sats"), "128456", "spendable_sats");
        CHECK_STR_EQ(member_string(balances, "held_sats"), "7000", "held_sats");
        CHECK_STR_EQ(member_string(balances, "reserved_sats"), "900", "reserved_sats");
        CHECK(json_object_get_int_member(balances, "output_count") == 3, "output_count 3");
        JsonObject *health = json_object_get_object_member(result, "health");
        CHECK(health != NULL, "health object");
        CHECK_STR_EQ(member_string(health, "tip_height"), "900123", "tip_height");
        CHECK(strlen(member_string(health, "tip_id")) == 64, "tip_id is 64 hex chars");
        CHECK_STR_EQ(member_string(health, "sync_state"), "synced", "sync_state");
        JsonNode *refresh_node = json_object_get_member(health, "last_refresh_ms");
        CHECK(refresh_node != NULL && JSON_NODE_TYPE(refresh_node) == JSON_NODE_NULL,
              "last_refresh_ms starts null");
        CHECK(json_object_get_boolean_member(health, "discovery_configured"), "discovery true");
        CHECK(json_object_get_boolean_member(health, "delivery_configured"), "delivery true");
        JsonArray *pending = member_array(result, "pending_origins");
        CHECK(origin_array_contains(pending, "https://app.example:8443"),
              "pending similar origin A");
        CHECK(origin_array_contains(pending, "http://app.example"), "pending similar origin B");
        JsonArray *grants = member_array(result, "grants");
        CHECK(string_array_contains(grants, "https://app.example"), "builtin grant A");
        CHECK(string_array_contains(grants, "http://localhost:3301"), "builtin grant B");
        JsonArray *reviews = member_array(result, "reviews");
        CHECK(json_array_get_length(reviews) == 1, "one builtin review");
        JsonObject *review = json_array_get_object_element(reviews, 0);
        CHECK_STR_EQ(member_string(review, "ticket"), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                     "builtin ticket");
        CHECK_STR_EQ(member_string(review, "kind"), "signing", "builtin review kind");
        CHECK_STR_EQ(member_string(review, "source"), "dapp", "builtin review source");
        CHECK_STR_EQ(member_string(review, "fee_sats"), "500", "builtin review fee");
        CHECK(json_array_get_length(member_array(review, "outputs")) == 2,
              "builtin review outputs");
    }
    g_print("PASS 2 snapshot balances exact strings\n");

    /* Case 3: history pagination, clamping, filters */
    {
        JsonObject *def = result_object(responses[idx_hist_default]);
        CHECK(json_object_get_int_member(def, "total") == 1000, "history default total 1000");
        CHECK(json_object_get_int_member(def, "limit") == 50, "history default limit 50");
        CHECK(!json_object_get_boolean_member(def, "truncated"), "history default not truncated");
        JsonArray *entries = member_array(def, "entries");
        CHECK(json_array_get_length(entries) == 50, "history default returns 50 entries");
        JsonObject *first = json_array_get_object_element(entries, 0);
        CHECK_STR_EQ(member_string(first, "kind"), "outbox", "first entry kind");
        CHECK_STR_EQ(member_string(first, "status"), "held", "first entry status");
        JsonObject *draft = json_array_get_object_element(entries, 10);
        CHECK_STR_EQ(member_string(draft, "kind"), "draft", "entry 10 kind");
        CHECK_STR_EQ(member_string(draft, "origin"), "operator:local", "draft origin");
        CHECK_STR_EQ(member_string(draft, "fee_sats"), "250", "draft fee");

        JsonObject *clamp = result_object(responses[idx_hist_clamp]);
        CHECK(json_object_get_int_member(clamp, "limit") == 200, "limit 500 clamps to 200");
        CHECK(json_array_get_length(member_array(clamp, "entries")) == 200, "clamped page has 200");

        JsonObject *tail = result_object(responses[idx_hist_tail]);
        CHECK(json_array_get_length(member_array(tail, "entries")) == 10, "offset 990 yields 10");

        JsonObject *held_page = result_object(responses[idx_hist_held]);
        CHECK(json_object_get_int_member(held_page, "total") == 201, "held filter total 201");
        JsonArray *held_entries = member_array(held_page, "entries");
        for (guint i = 0; i < json_array_get_length(held_entries); i++) {
            JsonObject *entry = json_array_get_object_element(held_entries, i);
            CHECK_STR_EQ(member_string(entry, "status"), "held", "held filter returns only held");
        }

        JsonObject *txid_page = result_object(responses[idx_hist_txid]);
        CHECK(json_object_get_int_member(txid_page, "total") >= 1, "txid filter matches rows");
        JsonArray *txid_entries = member_array(txid_page, "entries");
        gboolean found_42 = FALSE;
        for (guint i = 0; i < json_array_get_length(txid_entries); i++) {
            JsonObject *entry = json_array_get_object_element(txid_entries, i);
            gchar *lower = g_ascii_strdown(member_string(entry, "txid"), -1);
            CHECK(strstr(lower, "2a") != NULL, "txid filter is case-insensitive substring");
            g_free(lower);
            const gchar *id_text = member_string(entry, "id");
            if (strstr(id_text,
                       ":000000000000000000000000000000000000000000000000000000000000002a:") !=
                NULL)
                found_42 = TRUE;
        }
        CHECK(found_42, "txid filter finds deterministic entry 42");
    }
    g_print("PASS 3 history totals, clamp, offset, status and txid filters\n");

    /* Case 4: grant / revoke / deny transitions */
    {
        JsonObject *grant = result_object(responses[idx_grant]);
        CHECK(json_object_get_boolean_member(grant, "granted"), "grant result granted:true");
        JsonObject *after = result_object(responses[idx_snap_grant]);
        CHECK(string_array_contains(member_array(after, "grants"), "https://new.example"),
              "snapshot after grant contains new origin");

        JsonObject *revoke = result_object(responses[idx_revoke]);
        CHECK(json_object_get_boolean_member(revoke, "revoked"), "revoke result revoked:true");
        JsonObject *after_revoke = result_object(responses[idx_snap_revoke]);
        CHECK(!string_array_contains(member_array(after_revoke, "grants"), "https://new.example"),
              "snapshot after revoke drops origin");

        JsonObject *deny = result_object(responses[idx_deny]);
        CHECK(json_object_get_boolean_member(deny, "denied"), "deny result denied:true");
        CHECK_STR_EQ(error_code(responses[idx_deny_again]), "not_pending",
                     "second deny not_pending");
    }
    g_print("PASS 4 grant, revoke, deny_origin and not_pending\n");

    /* Case 5: builtin dApp review approve is one-shot */
    {
        JsonObject *approved = result_object(responses[idx_approve_builtin]);
        CHECK_STR_EQ(member_string(approved, "target"), "dapp", "builtin approve target dapp");
        CHECK(json_object_get_boolean_member(approved, "decision_recorded"), "decision_recorded");
        JsonNode *txid_node = json_object_get_member(approved, "txid");
        CHECK(txid_node != NULL && JSON_NODE_TYPE(txid_node) == JSON_NODE_NULL,
              "dapp approve txid null");
        CHECK_STR_EQ(error_code(responses[idx_approve_stale]), "stale_review",
                     "second builtin approve is stale_review");
    }
    g_print("PASS 5 builtin review approve one-shot, second approve stale_review\n");

    /* Case 6: operator send draft -> approve -> outbox history */
    {
        JsonObject *draft = result_object(responses[idx_send]);
        CHECK_STR_EQ(member_string(draft, "ticket"), expected_ticket,
                     "send_draft ticket bbbb..0001");
        CHECK_STR_EQ(member_string(draft, "kind"), "send", "send_draft kind");
        CHECK_STR_EQ(member_string(draft, "source"), "operator", "send_draft source");
        CHECK_STR_EQ(member_string(draft, "origin"), "operator:local", "send_draft origin");
        CHECK_STR_EQ(member_string(draft, "fee_sats"), "250", "send_draft fee");
        JsonArray *outputs = member_array(draft, "outputs");
        CHECK(json_array_get_length(outputs) == 2, "send_draft two outputs");
        JsonObject *pay = json_array_get_object_element(outputs, 0);
        CHECK_STR_EQ(member_string(pay, "satoshis"), "1000", "send output amount");
        CHECK_STR_EQ(member_string(pay, "script_hex"), zero_script, "send output script");
        JsonObject *change = json_array_get_object_element(outputs, 1);
        CHECK_STR_EQ(member_string(change, "satoshis"), "99750", "change amount");
        CHECK_STR_EQ(member_string(change, "script_hex"), zero_script, "change script");

        JsonObject *approved = result_object(responses[idx_approve_send]);
        CHECK_STR_EQ(member_string(approved, "target"), "operator", "operator approve target");
        gchar expected_txid[80];
        memset(expected_txid, 'c', 60);
        memcpy(expected_txid + 60, "0001", 5);
        const gchar *txid = member_string(approved, "txid");
        CHECK(strlen(txid) == 64, "operator txid is 64 chars");
        CHECK_STR_EQ(txid, expected_txid, "operator txid deterministic cccc..0001");
        CHECK_STR_EQ(error_code(responses[idx_approve_send_again]), "stale_review",
                     "second operator approve stale");

        gboolean found = FALSE;
        for (guint page = 0; page < 6 && !found; page++) {
            JsonObject *page_result = result_object(responses[scan_indices[page]]);
            CHECK(json_object_get_int_member(page_result, "total") == 1001,
                  "history total grows to 1001 after approved send");
            JsonArray *entries = member_array(page_result, "entries");
            for (guint i = 0; i < json_array_get_length(entries); i++) {
                JsonObject *entry = json_array_get_object_element(entries, i);
                if (!json_object_has_member(entry, "txid"))
                    continue;
                const gchar *entry_txid = json_object_get_string_member(entry, "txid");
                if (entry_txid != NULL && g_strcmp0(entry_txid, expected_txid) == 0) {
                    CHECK_STR_EQ(member_string(entry, "kind"), "outbox", "approved entry kind");
                    CHECK_STR_EQ(member_string(entry, "status"), "queued", "approved entry status");
                    CHECK_STR_EQ(member_string(entry, "satoshis"), "1000", "approved entry amount");
                    found = TRUE;
                    break;
                }
            }
        }
        CHECK(found, "approved send txid appears in history pages");
    }
    g_print("PASS 6 send_draft, operator approve, outbox history scan\n");

    /* Case 7: malformed, unknown op, unsupported version */
    {
        CHECK_STR_EQ(error_code(responses[idx_malformed]), "malformed", "malformed line code");
        CHECK_STR_EQ(error_code(responses[idx_unknown]), "unknown_op", "unknown op code");
        CHECK_STR_EQ(error_code(responses[idx_protocol]), "unsupported_version", "protocol 2 code");
        CHECK_STR_EQ(member_string(responses[idx_unknown], "id"), "unknown1",
                     "unknown op echoes id");
    }
    g_print("PASS 7 malformed, unknown_op, unsupported_version in order\n");

    /* Case 8: oversized frame stays in sync */
    {
        CHECK_STR_EQ(error_code(responses[idx_oversized]), "frame_too_large", "oversized code");
        JsonNode *id_node = json_object_get_member(responses[idx_oversized], "id");
        CHECK(id_node != NULL && JSON_NODE_TYPE(id_node) == JSON_NODE_NULL, "oversized id null");
        JsonObject *after = result_object(responses[idx_hello_after]);
        CHECK_STR_EQ(member_string(after, "instance_id"), "fixture-instance-1",
                     "hello after oversized still answered");
        JsonObject *shutdown = result_object(responses[idx_shutdown]);
        CHECK(json_object_get_boolean_member(shutdown, "shutdown"), "shutdown result true");
    }
    g_print("PASS 8 frame_too_large and subsequent hello in same batch\n");

    g_print("test_fake_wallet: all 8 cases passed (%u request/response lines)\n", request_count);

    for (guint i = 0; i < request_count; i++)
        g_object_unref(parsers[i]);
    g_free(parsers);
    g_free(responses);
    g_strfreev(lines);
    g_free(batch_state.stdout_text);
    g_clear_error(&batch_state.error);
    g_main_loop_unref(batch_state.loop);
    g_free(fake);
    g_clear_error(&wait_error);
    return 0;
}
