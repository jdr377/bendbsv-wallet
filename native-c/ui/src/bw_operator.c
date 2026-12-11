/* BendBSV desktop wallet UI — shared operator helpers (lane 1).
 * Pure glib code: no GTK, no IO. Linked into every UI target and test. */
#include "bw_operator.h"

#include <string.h>

gboolean bw_sats_parse(const gchar *text, guint64 *out_sats) {
    if (text == NULL || out_sats == NULL || text[0] == '\0')
        return FALSE;
    guint64 value = 0;
    for (const gchar *p = text; *p != '\0'; p++) {
        if (*p < '0' || *p > '9')
            return FALSE;
        guint digit = (guint)(*p - '0');
        if (value > (BW_MAX_MONEY_SATS - digit) / 10)
            return FALSE;
        value = value * 10 + digit;
    }
    *out_sats = value;
    return TRUE;
}

gchar *bw_sats_format(guint64 sats) {
    return g_strdup_printf("%" G_GUINT64_FORMAT, sats);
}

void bw_launch_config_init(bw_launch_config *config) {
    memset(config, 0, sizeof *config);
    config->platform = BW_PLATFORM_LINUX;
    config->port = 0;
}

static gchar *dup_or_null(const gchar *s) {
    return s != NULL ? g_strdup(s) : NULL;
}

void bw_launch_config_clear(bw_launch_config *config) {
    if (config == NULL)
        return;
    g_free(config->wallet_exe);
    g_free(config->wsl_distro);
    g_free(config->profile_dir);
    g_free(config->worker);
    g_free(config->archive_tool);
    g_free(config->archive_dir);
    g_free(config->broadcaster);
    g_free(config->spend_source);
    bw_launch_config_init(config);
}

void bw_launch_config_copy(bw_launch_config *dst, const bw_launch_config *src) {
    bw_launch_config_init(dst);
    if (src == NULL)
        return;
    dst->platform = src->platform;
    dst->wallet_exe = dup_or_null(src->wallet_exe);
    dst->wsl_distro = dup_or_null(src->wsl_distro);
    dst->profile_dir = dup_or_null(src->profile_dir);
    dst->worker = dup_or_null(src->worker);
    dst->archive_tool = dup_or_null(src->archive_tool);
    dst->archive_dir = dup_or_null(src->archive_dir);
    dst->port = src->port;
    dst->broadcaster = dup_or_null(src->broadcaster);
    dst->spend_source = dup_or_null(src->spend_source);
}

static gboolean fail_with(gchar **error, const gchar *message) {
    if (error != NULL)
        *error = g_strdup(message);
    return FALSE;
}

static gboolean require_absolute(const gchar *path, const gchar *what, gchar **error) {
    if (path == NULL || path[0] == '\0')
        return fail_with(error, what);
    if (path[0] != '/')
        return fail_with(error, what);
    return TRUE;
}

gboolean bw_launch_config_validate(const bw_launch_config *config, gchar **error) {
    if (config == NULL)
        return fail_with(error, "Missing launch configuration.");
    if (config->platform == BW_PLATFORM_WINDOWS_WSL) {
        if (config->wsl_distro == NULL || config->wsl_distro[0] == '\0')
            return fail_with(error, "Configure the WSL2 distribution name; it is never guessed.");
    } else if (config->platform != BW_PLATFORM_LINUX) {
        return fail_with(error, "Unknown launch platform.");
    }
    if (!require_absolute(config->wallet_exe,
                          "Configure the absolute wallet executable path; it is never guessed.",
                          error))
        return FALSE;
    if (!require_absolute(config->profile_dir, "Configure the absolute wallet profile directory.",
                          error))
        return FALSE;
    if (!require_absolute(config->worker, "Configure the absolute Bend worker path.", error))
        return FALSE;
    if (!require_absolute(config->archive_tool, "Configure the absolute header-archive tool path.",
                          error))
        return FALSE;
    if (!require_absolute(config->archive_dir, "Configure the absolute header archive directory.",
                          error))
        return FALSE;
    if (config->port > 65535)
        return fail_with(error, "Port out of range.");
    if (config->broadcaster != NULL && config->broadcaster[0] != '\0' &&
        config->broadcaster[0] != '/')
        return fail_with(error, "Configure the broadcaster as an absolute path.");
    if (config->spend_source != NULL && config->spend_source[0] != '\0' &&
        config->spend_source[0] != '/')
        return fail_with(error, "Configure the spend source as an absolute path.");
    return TRUE;
}

static void ptr_array_free_full(GPtrArray *array, GDestroyNotify free_fn) {
    if (array == NULL)
        return;
    /* Callers pass plain arrays (no element destructor); the manual loop
     * is the single release path. Never pass arrays created with
     * g_ptr_array_new_with_free_func here (double-free). */
    if (free_fn != NULL) {
        for (guint i = 0; i < array->len; i++)
            free_fn(g_ptr_array_index(array, i));
    }
    g_ptr_array_free(array, TRUE);
}

void bw_hello_free(bw_hello *hello) {
    if (hello == NULL)
        return;
    g_free(hello->instance_id);
    g_free(hello->wallet_version);
    g_free(hello->bridge_version);
    g_free(hello->network);
    if (hello->capabilities != NULL)
        ptr_array_free_full(hello->capabilities, g_free);
    g_free(hello);
}

void bw_pending_origin_free(bw_pending_origin *pending) {
    if (pending == NULL)
        return;
    g_free(pending->origin);
    g_free(pending);
}

void bw_review_output_free(bw_review_output *output) {
    if (output == NULL)
        return;
    g_free(output->script_hex);
    g_free(output);
}

void bw_review_free(bw_review *review) {
    if (review == NULL)
        return;
    g_free(review->ticket);
    g_free(review->kind);
    g_free(review->origin);
    g_free(review->source);
    g_free(review->import_txid);
    if (review->outputs != NULL)
        ptr_array_free_full(review->outputs, (GDestroyNotify)bw_review_output_free);
    if (review->publications != NULL)
        ptr_array_free_full(review->publications, g_free);
    g_free(review);
}

void bw_snapshot_free(bw_snapshot *snapshot) {
    if (snapshot == NULL)
        return;
    g_free(snapshot->instance_id);
    g_free(snapshot->profile_name);
    g_free(snapshot->network);
    g_free(snapshot->wallet_version);
    g_free(snapshot->bridge_version);
    g_free(snapshot->tip_id);
    g_free(snapshot->sync_state);
    if (snapshot->pending_origins != NULL)
        ptr_array_free_full(snapshot->pending_origins, (GDestroyNotify)bw_pending_origin_free);
    if (snapshot->grants != NULL)
        ptr_array_free_full(snapshot->grants, g_free);
    if (snapshot->reviews != NULL)
        ptr_array_free_full(snapshot->reviews, (GDestroyNotify)bw_review_free);
    g_free(snapshot);
}

void bw_history_entry_free(bw_history_entry *entry) {
    if (entry == NULL)
        return;
    g_free(entry->id);
    g_free(entry->kind);
    g_free(entry->txid);
    g_free(entry->status);
    g_free(entry->script_hex);
    g_free(entry->basket);
    g_free(entry->origin);
    g_free(entry);
}

void bw_history_page_free(bw_history_page *page) {
    if (page == NULL)
        return;
    if (page->entries != NULL)
        ptr_array_free_full(page->entries, (GDestroyNotify)bw_history_entry_free);
    g_free(page);
}

void bw_grants_page_free(bw_grants_page *page) {
    if (page == NULL)
        return;
    if (page->grants != NULL)
        ptr_array_free_full(page->grants, g_free);
    g_free(page);
}

void bw_op_result_free(bw_op_result *result) {
    if (result == NULL)
        return;
    g_free(result->origin);
    g_free(result->ticket);
    g_free(result->target);
    g_free(result->txid);
    g_free(result);
}
