/* Lane 6 headless model test: pure bw_history_model_* helpers only.
 * No GTK widgets are created and gtk_init is never called; linking the GTK
 * libraries via bw_ui is fine. Helpers are declared extern here (bw_history.c
 * is part of bw_ui, so including it would duplicate symbols). */
#include "bw_operator.h"

#include <string.h>

guint bw_history_model_page_count(guint total, guint limit);
guint bw_history_model_clamp_offset(guint total, guint limit, guint offset);
gchar *bw_history_model_format_amount(const bw_history_entry *entry);
const gchar *bw_history_model_status_label(const bw_history_entry *entry);
gchar *bw_history_model_txid_display(const bw_history_entry *entry);
gboolean bw_history_model_can_copy_txid(const bw_history_entry *entry);

static int failures = 0;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            g_printerr("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                             \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

static gchar *fake_txid(guint i) {
    gchar buffer[65];
    g_snprintf(buffer, sizeof buffer, "%064x", i);
    return g_strdup(buffer);
}

int main(void) {
    static const gchar *const statuses[] = {"confirmed", "pending",   "held",
                                            "reserved",  "spent",     "queued",
                                            "retrying",  "submitted", "draft"};

    /* Page-count math: empty history is exactly one page, limit 0 is safe. */
    CHECK(bw_history_model_page_count(0, 50) == 1);
    CHECK(bw_history_model_page_count(1, 50) == 1);
    CHECK(bw_history_model_page_count(50, 50) == 1);
    CHECK(bw_history_model_page_count(51, 50) == 2);
    CHECK(bw_history_model_page_count(1000, 50) == 20);
    CHECK(bw_history_model_page_count(1000, 200) == 5);
    CHECK(bw_history_model_page_count(0, 0) == 1);
    CHECK(bw_history_model_page_count(10, 0) == 1);

    /* Clamp math: align down to a page start, never past the last page. */
    CHECK(bw_history_model_clamp_offset(1000, 50, 0) == 0);
    CHECK(bw_history_model_clamp_offset(1000, 50, 49) == 0);
    CHECK(bw_history_model_clamp_offset(1000, 50, 50) == 50);
    CHECK(bw_history_model_clamp_offset(1000, 50, 75) == 50);
    CHECK(bw_history_model_clamp_offset(1000, 50, 999) == 950);
    CHECK(bw_history_model_clamp_offset(1000, 50, 100000) == 950);
    CHECK(bw_history_model_clamp_offset(51, 50, 100) == 50);
    CHECK(bw_history_model_clamp_offset(0, 50, 100) == 0);
    CHECK(bw_history_model_clamp_offset(1000, 0, 100) == 0);

    /* Status labels pass through unchanged for every known status. */
    bw_history_entry entry;
    memset(&entry, 0, sizeof entry);
    CHECK(g_strcmp0(bw_history_model_status_label(NULL), "Unknown") == 0);
    CHECK(g_strcmp0(bw_history_model_status_label(&entry), "Unknown") == 0);
    entry.status = (gchar *)"";
    CHECK(g_strcmp0(bw_history_model_status_label(&entry), "Unknown") == 0);
    for (gsize i = 0; i < G_N_ELEMENTS(statuses); i++) {
        entry.status = (gchar *)statuses[i];
        const gchar *label = bw_history_model_status_label(&entry);
        CHECK(label == statuses[i]);
        CHECK(g_strcmp0(label, statuses[i]) == 0);
    }

    /* Amount formatting: Unknown when unavailable, grouped decimal otherwise. */
    entry.status = (gchar *)"confirmed";
    entry.satoshis_available = FALSE;
    entry.satoshis = 1000000;
    gchar *amount = bw_history_model_format_amount(&entry);
    CHECK(amount != NULL && g_strcmp0(amount, "Unknown") == 0);
    g_free(amount);
    amount = bw_history_model_format_amount(NULL);
    CHECK(amount != NULL && g_strcmp0(amount, "Unknown") == 0);
    g_free(amount);
    entry.satoshis_available = TRUE;
    entry.satoshis = 0;
    amount = bw_history_model_format_amount(&entry);
    CHECK(amount != NULL && g_strcmp0(amount, "0") == 0);
    g_free(amount);
    entry.satoshis = 999;
    amount = bw_history_model_format_amount(&entry);
    CHECK(amount != NULL && g_strcmp0(amount, "999") == 0);
    g_free(amount);
    entry.satoshis = 1000;
    amount = bw_history_model_format_amount(&entry);
    CHECK(amount != NULL && g_strcmp0(amount, "1,000") == 0);
    g_free(amount);
    entry.satoshis = 1000000;
    amount = bw_history_model_format_amount(&entry);
    CHECK(amount != NULL && g_strcmp0(amount, "1,000,000") == 0);
    g_free(amount);
    entry.satoshis = 1234567;
    amount = bw_history_model_format_amount(&entry);
    CHECK(amount != NULL && g_strcmp0(amount, "1,234,567") == 0);
    g_free(amount);

    /* TXID display / copyability. */
    entry.txid = NULL;
    gchar *txid = bw_history_model_txid_display(&entry);
    CHECK(txid != NULL && g_strcmp0(txid, "Unknown") == 0);
    g_free(txid);
    CHECK(!bw_history_model_can_copy_txid(&entry));
    CHECK(!bw_history_model_can_copy_txid(NULL));
    txid = bw_history_model_txid_display(NULL);
    CHECK(txid != NULL && g_strcmp0(txid, "Unknown") == 0);
    g_free(txid);
    entry.txid = (gchar *)"";
    txid = bw_history_model_txid_display(&entry);
    CHECK(txid != NULL && g_strcmp0(txid, "Unknown") == 0);
    g_free(txid);
    CHECK(!bw_history_model_can_copy_txid(&entry));
    entry.txid = (gchar *)"abc123";
    txid = bw_history_model_txid_display(&entry);
    CHECK(txid != NULL && g_strcmp0(txid, "abc123") == 0);
    CHECK(txid != entry.txid); /* a copy, not the entry's storage */
    g_free(txid);
    CHECK(bw_history_model_can_copy_txid(&entry));

    /* Synthetic 1000-entry page: rotating statuses, some null fields. */
    bw_history_page *page = g_new0(bw_history_page, 1);
    page->total = 1000;
    page->offset = 0;
    page->limit = 50;
    page->truncated = FALSE;
    page->entries = g_ptr_array_new();
    static const gchar *const kinds[] = {"outbox", "draft", "output"};
    guint null_txids = 0;
    guint null_scripts = 0;
    guint null_amounts = 0;
    guint null_times = 0;
    for (guint i = 0; i < 1000; i++) {
        bw_history_entry *e = g_new0(bw_history_entry, 1);
        e->id = g_strdup_printf("entry-%u", i);
        e->kind = g_strdup(kinds[i % G_N_ELEMENTS(kinds)]);
        e->txid = (i % 4 == 3) ? NULL : fake_txid(i + 1);
        e->vout = (i % 5 == 0) ? -1 : (gint64)(i % 3);
        e->status = g_strdup(statuses[i % G_N_ELEMENTS(statuses)]);
        e->satoshis_available = (i % 3 != 2);
        e->satoshis = (guint64)i * 1000;
        e->script_hex =
            (i % 4 == 1) ? NULL : g_strdup("76a914000000000000000000000000000000000000000088ac");
        e->basket = (i % 2 == 0) ? g_strdup("basket-a") : NULL;
        e->available = (i % 2 == 0);
        e->held = (i % 3 == 0);
        e->attempts = i % 5;
        e->retry_available = (i % 4 == 0);
        e->retry_at_unix = 1700000000 + (gint64)i;
        e->time_available = (i % 5 != 4);
        e->time_unix = 1700000000 + (gint64)i * 60;
        e->origin = (i % 3 == 0) ? g_strdup("https://example.com")
                                 : ((i % 3 == 1) ? NULL : g_strdup("operator:local"));
        e->fee_available = (i % 2 == 0);
        e->fee = (guint64)i * 10;
        g_ptr_array_add(page->entries, e);

        const gchar *label = bw_history_model_status_label(e);
        CHECK(label == e->status && g_strcmp0(label, e->status) == 0);
        gchar *amount_text = bw_history_model_format_amount(e);
        if (!e->satoshis_available) {
            null_amounts++;
            CHECK(amount_text != NULL && g_strcmp0(amount_text, "Unknown") == 0);
        } else {
            CHECK(amount_text != NULL && g_strcmp0(amount_text, "Unknown") != 0);
        }
        g_free(amount_text);
        gchar *shown = bw_history_model_txid_display(e);
        if (e->txid == NULL) {
            null_txids++;
            CHECK(shown != NULL && g_strcmp0(shown, "Unknown") == 0);
            CHECK(!bw_history_model_can_copy_txid(e));
        } else {
            CHECK(shown != NULL && g_strcmp0(shown, e->txid) == 0);
            CHECK(bw_history_model_can_copy_txid(e));
        }
        g_free(shown);
        if (e->script_hex == NULL)
            null_scripts++;
        if (!e->time_available)
            null_times++;
    }
    CHECK(page->entries->len == 1000);
    CHECK(null_txids > 0 && null_scripts > 0 && null_amounts > 0 && null_times > 0);
    CHECK(bw_history_model_page_count(page->total, page->limit) == 20);
    CHECK(bw_history_model_clamp_offset(page->total, page->limit, 100000) == 950);
    bw_history_page_free(page);

    if (failures != 0) {
        g_printerr("%d history model check(s) failed\n", failures);
        return 1;
    }
    g_print("history model ok\n");
    return 0;
}
