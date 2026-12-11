/* Lead smoke test: strict satoshi conversion and launch validation.
 * Lane 10 expands the suite in its own test files. */
#include "bw_operator.h"

#include <string.h>

static int failures = 0;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            g_printerr("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                             \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

int main(void) {
    guint64 value = 0;
    CHECK(bw_sats_parse("0", &value) && value == 0);
    CHECK(bw_sats_parse("123456", &value) && value == 123456);
    CHECK(bw_sats_parse("2100000000000000", &value) && value == BW_MAX_MONEY_SATS);
    CHECK(!bw_sats_parse("", &value));
    CHECK(!bw_sats_parse(NULL, &value));
    CHECK(!bw_sats_parse("-5", &value));
    CHECK(!bw_sats_parse("+5", &value));
    CHECK(!bw_sats_parse("1.5", &value));
    CHECK(!bw_sats_parse(" 12", &value));
    CHECK(!bw_sats_parse("12 ", &value));
    CHECK(!bw_sats_parse("2100000000000001", &value));
    CHECK(!bw_sats_parse("99999999999999999999999", &value));
    CHECK(!bw_sats_parse("12", NULL));

    gchar *text = bw_sats_format(9876543210ULL);
    CHECK(text != NULL && g_strcmp0(text, "9876543210") == 0);
    g_free(text);
    text = bw_sats_format(0);
    CHECK(text != NULL && g_strcmp0(text, "0") == 0);
    g_free(text);

    bw_launch_config config;
    bw_launch_config_init(&config);
    gchar *error = NULL;
    CHECK(!bw_launch_config_validate(&config, &error));
    CHECK(error != NULL);
    g_free(error);
    error = NULL;

    config.wallet_exe = g_strdup("/opt/bendbsv/wallet_endpoint");
    config.profile_dir = g_strdup("/tmp/profile");
    config.worker = g_strdup("/opt/bendbsv/bendbsv-worker");
    config.archive_tool = g_strdup("/opt/bendbsv/header_archive");
    config.archive_dir = g_strdup("/tmp/archive");
    CHECK(bw_launch_config_validate(&config, &error));
    g_free(error);
    error = NULL;

    config.platform = BW_PLATFORM_WINDOWS_WSL;
    g_free(config.wallet_exe);
    config.wallet_exe = g_strdup("relative.exe");
    CHECK(!bw_launch_config_validate(&config, &error));
    g_free(error);
    error = NULL;
    g_free(config.wallet_exe);
    config.wallet_exe = g_strdup("/mnt/e/bendbsv/wallet_endpoint");
    CHECK(!bw_launch_config_validate(&config, &error)); /* distro missing */
    g_free(error);
    error = NULL;
    config.wsl_distro = g_strdup("Ubuntu-E");
    CHECK(bw_launch_config_validate(&config, &error));
    g_free(error);

    bw_launch_config_clear(&config);
    CHECK(config.wallet_exe == NULL && config.profile_dir == NULL);

    bw_snapshot *snapshot = g_new0(bw_snapshot, 1);
    bw_snapshot_free(snapshot); /* all-NULL fields must be safe */
    bw_hello_free(NULL);
    bw_history_page_free(NULL);
    bw_op_result_free(NULL);

    if (failures != 0) {
        g_printerr("%d smoke check(s) failed\n", failures);
        return 1;
    }
    g_print("smoke ok\n");
    return 0;
}
