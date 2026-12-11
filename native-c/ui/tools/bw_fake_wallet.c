/* BendBSV desktop wallet UI — scripted fake operator child.
 * LANE 10 STUB (bsv-c8yt.4.3.10): lane 10 replaces this with the full
 * stateful fixture double (BW_FIXTURE_FILE, 1000-entry history, one-shot
 * tickets). This stub already speaks the real framing and op/error shapes
 * for hello/snapshot/refresh/history/grants/shutdown so lane 3 can prove
 * the transport today. It must never be mistaken for a wallet: stderr and
 * the instance id say so. */
#include <glib.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Extracts the raw string value of "key":"value" (simple tokens only;
 * the real client generates ids "bw-<n>" and op names without escapes). */
static gchar *extract_string(const gchar *line, const gchar *key)
{
    gchar *pattern = g_strdup_printf("\"%s\"", key);
    const gchar *p = strstr(line, pattern);
    g_free(pattern);
    if (p == NULL)
        return NULL;
    p = strchr(p, ':');
    if (p == NULL)
        return NULL;
    p++;
    while (*p == ' ' || *p == '\t')
        p++;
    if (*p != '"')
        return NULL;
    p++;
    const gchar *end = strchr(p, '"');
    if (end == NULL)
        return NULL;
    return g_strndup(p, (gsize)(end - p));
}

static const char snapshot_result[] =
    "{"
    "\"protocol_version\":1,"
    "\"instance_id\":\"fixture-instance-1\","
    "\"generated_at_ms\":1700000000000,"
    "\"profile_name\":\"fixture-profile\","
    "\"network\":\"mainnet\","
    "\"wallet_version\":\"fixture\","
    "\"bridge_version\":\"operator/1\","
    "\"balances\":{\"available\":true,\"confirmed_sats\":\"123456\","
    "\"pending_sats\":\"0\",\"spendable_sats\":\"123456\",\"held_sats\":\"0\","
    "\"reserved_sats\":\"0\",\"output_count\":1},"
    "\"health\":{\"tip_height\":\"900000\",\"tip_id\":null,"
    "\"sync_state\":\"unknown\",\"last_refresh_ms\":null,"
    "\"discovery_configured\":false,\"delivery_configured\":false},"
    "\"pending_origins\":[],\"grants\":[],\"reviews\":[]"
    "}";

static void reply_ok(const gchar *id, const gchar *result)
{
    printf("{\"id\":\"%s\",\"ok\":true,\"result\":%s}\n", id != NULL ? id : "null", result);
    fflush(stdout);
}

static void reply_error(const gchar *id, const gchar *code, const gchar *message)
{
    printf("{\"id\":\"%s\",\"ok\":false,\"error\":{\"code\":\"%s\",\"message\":\"%s\"}}\n",
           id != NULL ? id : "null", code, message);
    fflush(stdout);
}

/* Portable line reader (no getline: strict C11 hides it on some libcs).
 * Returns NULL at clean EOF; an over-limit line is consumed and reported
 * through *too_large so framing stays in sync. */
static gchar *read_line_ex(FILE *input, gboolean *too_large)
{
    GString *buffer = g_string_new("");
    char chunk[4096];
    *too_large = FALSE;
    gboolean any = FALSE;
    gboolean over = FALSE;
    while (fgets(chunk, sizeof chunk, input) != NULL) {
        any = TRUE;
        gsize chunk_len = strlen(chunk);
        if (!over) {
            if (buffer->len + chunk_len > 262144)
                over = TRUE;
            else
                g_string_append_len(buffer, chunk, chunk_len);
        }
        if (chunk_len > 0 && chunk[chunk_len - 1] == '\n')
            break;
    }
    if (!any) {
        g_string_free(buffer, TRUE);
        return NULL;
    }
    *too_large = over;
    return g_string_free(buffer, FALSE);
}

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    fprintf(stderr, "bw_fake_wallet (fixture double, not a wallet)\n");
    fflush(stderr);

    int status = 0;
    gchar *line = NULL;
    gboolean too_large = FALSE;
    while ((line = read_line_ex(stdin, &too_large)) != NULL) {
        if (too_large || strlen(line) > 65536) {
            reply_error(NULL, "frame_too_large", "request frame too large");
            g_free(line);
            continue;
        }
        gchar *id = extract_string(line, "id");
        gchar *op = extract_string(line, "op");
        if (id == NULL || op == NULL) {
            reply_error(id, "malformed", "request needs id and op");
            g_free(id);
            g_free(op);
            g_free(line);
            continue;
        }
        if (g_strcmp0(op, "hello") == 0) {
            reply_ok(id,
                     "{\"protocol_version\":1,\"instance_id\":\"fixture-instance-1\","
                     "\"wallet_version\":\"fixture\",\"bridge_version\":\"operator/1\","
                     "\"network\":\"mainnet\",\"capabilities\":[\"hello\",\"snapshot\","
                     "\"refresh\",\"history\",\"grants\",\"grant\",\"revoke\","
                     "\"deny_origin\",\"approve_review\",\"reject_review\",\"send_draft\","
                     "\"shutdown\"]}");
        } else if (g_strcmp0(op, "snapshot") == 0 || g_strcmp0(op, "refresh") == 0) {
            reply_ok(id, snapshot_result);
        } else if (g_strcmp0(op, "history") == 0) {
            reply_ok(id, "{\"total\":0,\"offset\":0,\"limit\":50,\"truncated\":false,\"entries\":[]}");
        } else if (g_strcmp0(op, "shutdown") == 0) {
            reply_ok(id, "{\"shutdown\":true}");
            g_free(id);
            g_free(op);
            g_free(line);
            line = NULL;
            goto done;
        } else {
            reply_error(id, "unknown_op", "fixture stub does not implement this op yet");
        }
        g_free(id);
        g_free(op);
        g_free(line);
    }
done:
    g_free(line);
    return status;
}
