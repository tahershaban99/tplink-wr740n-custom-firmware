#define _POSIX_C_SOURCE 200809L
#include "../src/rmeter.h"
#include "../src/json_util.h"
#include "../src/meter.h"
#include "../src/firewall.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Stub firewall & telegram functions for unit testing meter logic in memory */
bool telegram_send_message(const char *chat_id, const char *text, const char *kb) {
    (void)chat_id; (void)text; (void)kb;
    return true;
}
void fw_detect_wan_if(char *out_if, size_t sz) { snprintf(out_if, sz, "eth1"); }
void fw_init(void) {}
void fw_ensure_device_rules(rmeter_device_t *devs, int count) { (void)devs; (void)count; }
void fw_read_counters(rmeter_device_t *devs, int count, const char *lan_if, const char *wan_if) { (void)devs; (void)count; (void)lan_if; (void)wan_if; }
void fw_sync_blocks_and_vip(rmeter_device_t *devs, int count) { (void)devs; (void)count; }
void fw_apply_tc(rmeter_device_t *devs, int count, const char *lan_if, const char *wan_if,
                 uint32_t wan_dl_kbps, uint32_t wan_ul_kbps) {
    (void)devs; (void)count; (void)lan_if; (void)wan_if;
    (void)wan_dl_kbps; (void)wan_ul_kbps;
}
bool fw_check_hooks(void) { return false; }

static void test_json_util(void) {
    const char *j = "{\"action\":\"device_save\",\"mac\":\"AA:BB:CC:DD:EE:FF\","
                    "\"name\":\"Phone \\\"Ali\\\"\",\"quota_bytes\":2147483648,"
                    "\"tz\":-3,\"blocked\":true,\"gaming_mode\":false}";
    char buf[64] = {0};
    assert(json_get_str(j, "action", buf, sizeof(buf)));
    assert(strcmp(buf, "device_save") == 0);
    assert(json_get_str(j, "mac", buf, sizeof(buf)));
    assert(strcmp(buf, "AA:BB:CC:DD:EE:FF") == 0);
    assert(json_get_str(j, "name", buf, sizeof(buf)));
    assert(strcmp(buf, "Phone \"Ali\"") == 0);

    uint64_t u = 0;
    assert(json_get_u64(j, "quota_bytes", &u));
    assert(u == 2147483648ULL);

    int64_t tz = 0;
    assert(json_get_i64(j, "tz", &tz));
    assert(tz == -3);

    bool b = false, g = true;
    assert(json_get_bool(j, "blocked", &b) && b == true);
    assert(json_get_bool(j, "gaming_mode", &g) && g == false);

    char esc[64];
    json_escape("a\"b\\c\nd", esc, sizeof(esc));
    assert(strcmp(esc, "a\\\"b\\\\c\\nd") == 0);

    /* Telegram getUpdates JSON escaped Arabic + UTF-16 surrogate pair emoji */
    const char *tg_j = "{\"text\":\"\\ud83d\\udcca \\u0627\\u0633\\u062a\\u0647\\u0644\\u0627\\u0643 \\u0627\\u0644\\u0628\\u0627\\u0642\\u0629\"}";
    char tg_out[128] = {0};
    assert(json_get_str(tg_j, "text", tg_out, sizeof(tg_out)));
    assert(strcmp(tg_out, "📊 استهلاك الباقة") == 0);
    printf("[PASS] test_json_util\n");
}

static void test_meter_scaling_and_quota(void) {
    memset(&g_config, 0, sizeof(g_config));
    g_config.gb_standard = 1024;
    g_config.scale_pct = 100;
    g_config.scale_mode = 0;
    g_device_count = 1;
    memset(g_devices, 0, sizeof(g_devices));

    snprintf(g_devices[0].mac, sizeof(g_devices[0].mac), "11:22:33:44:55:66");
    snprintf(g_devices[0].ip, sizeof(g_devices[0].ip), "192.168.1.50");
    g_devices[0].down_bytes = 900ULL * 1024ULL * 1024ULL;
    g_devices[0].up_bytes = 124ULL * 1024ULL * 1024ULL;
    g_devices[0].quota_bytes = 1024ULL * 1024ULL * 1024ULL;

    assert(meter_scaled_bytes(1000) == 1000);
    meter_set_scale_bp(12000, 0, 1024);
    assert(g_config.scale_bp == 12000 && g_config.scale_pct == 120);
    /* Non-retroactive: already-stored device bytes are not retroactively inflated */
    assert(meter_total_used_bytes() == 1024ULL * 1024ULL * 1024ULL);
    meter_set_scale_bp(10000, 0, 1024);

    assert(meter_find_by_mac_or_ip("11:22:33:44:55:66") == 0);
    assert(meter_find_by_mac_or_ip("192.168.1.50") == 0);
    assert(meter_total_used_bytes() == 1024ULL * 1024ULL * 1024ULL);

    /* Simulate 100% auto-block then add_quota auto-unblock */
    assert(meter_set_device_blocked("11:22:33:44:55:66", true, true));
    assert(g_devices[0].blocked && g_devices[0].auto_blocked);
    assert(meter_add_device_quota("11:22:33:44:55:66", (int64_t)(512ULL * 1024ULL * 1024ULL)));
    assert(g_devices[0].quota_bytes == 1536ULL * 1024ULL * 1024ULL);
    assert(!g_devices[0].blocked && !g_devices[0].auto_blocked);

    assert(meter_set_device_gaming("11:22:33:44:55:66", true));
    assert(g_devices[0].gaming_mode && g_fw_dirty && g_tc_dirty);
    g_fw_dirty = false; g_tc_dirty = false;
    assert(meter_set_device_speed_cap("11:22:33:44:55:66", 2000, 5000));
    assert(g_devices[0].cap_up_kbps == 2000 && g_devices[0].cap_down_kbps == 5000);
    assert(g_tc_dirty);

    /* Unlock full speed without altering saved cap values */
    g_tc_dirty = false;
    assert(meter_set_device_speed_unlocked("11:22:33:44:55:66", true));
    assert(g_devices[0].speed_unlocked);
    assert(g_devices[0].cap_up_kbps == 2000 && g_devices[0].cap_down_kbps == 5000);
    assert(g_tc_dirty);
    /* Saving unrelated fields (same caps) preserves speed_unlocked */
    assert(meter_set_device_speed_cap("11:22:33:44:55:66", 2000, 5000));
    assert(g_devices[0].speed_unlocked);
    /* Saving new cap values re-engages cap enforcement */
    assert(meter_set_device_speed_cap("11:22:33:44:55:66", 3000, 6000));
    assert(!g_devices[0].speed_unlocked);
    assert(g_devices[0].cap_up_kbps == 3000 && g_devices[0].cap_down_kbps == 6000);

    /* Verify binding, telegram, reset & delete */
    assert(meter_set_device_binding("11:22:33:44:55:66", "192.168.1.55"));
    assert(strcmp(g_devices[0].bound_ip, "192.168.1.55") == 0);
    assert(meter_set_tg_user_quota("123456789", "User1", 0));
    assert(meter_set_device_telegram("11:22:33:44:55:66", "123456789"));
    assert(strcmp(g_devices[0].tg_chat_id, "123456789") == 0);
    assert(meter_reset_device_usage("11:22:33:44:55:66"));
    assert(g_devices[0].up_bytes == 0 && g_devices[0].down_bytes == 0);
    assert(meter_delete_device("11:22:33:44:55:66"));
    assert(g_device_count == 0);
    printf("[PASS] test_meter_scaling_and_quota\n");
}

static void test_alert_templates_and_flags(void) {
    memset(&g_config, 0, sizeof(g_config));
    g_config.gb_standard = 1024;
    g_config.observer_mode_enabled = true;
    g_config.ota_auto_check_enabled = false;
    meter_set_tg_alert_msg(0, "تنبيه {name} ({ip}): وصلت {pct}\nالمستخدم: {used} من {quota}\nالمتبقي: {rem}");
    meter_set_tg_alert_msg(4, "انتهت باقة {name} تماماً ({pct})!");
    assert(strcmp(g_config.tg_alert_msgs[4], "انتهت باقة {name} تماماً ({pct})!") == 0);

    char out[512] = {0};
    meter_format_alert_template(g_config.tg_alert_msgs[0], "Laptop", "192.168.1.10", 50,
                                "5.00 GB", "10.00 GB", "5.00 GB", out, sizeof(out));
    assert(strstr(out, "Laptop (192.168.1.10): وصلت 50%") != NULL);
    assert(strstr(out, "المستخدم: 5.00 GB من 10.00 GB") != NULL);
    assert(strstr(out, "المتبقي: 5.00 GB") != NULL);

    /* Empty template cleanly returns empty output */
    meter_format_alert_template("", "Laptop", "192.168.1.10", 50,
                                "5.00 GB", "10.00 GB", "5.00 GB", out, sizeof(out));
    assert(out[0] == '\0');

    char bfmt[32] = {0};
    meter_fmt_bytes_short(512ULL * 1024ULL * 1024ULL, bfmt, sizeof(bfmt));
    assert(strstr(bfmt, "512.0 MB") != NULL);
    printf("[PASS] test_alert_templates_and_flags\n");
}

#include <pthread.h>

static volatile int s_concurrent_run = 1;
static void *concurrent_lock_mutator(void *arg) {
    (void)arg;
    for (int i = 0; i < 400 && s_concurrent_run; i++) {
        pthread_mutex_lock(&g_lock);
        g_devices[0].down_bytes += 1024ULL;
        g_flash_dirty = true;
        pthread_mutex_unlock(&g_lock);
    }
    return NULL;
}

static void test_meter_save_all_snapshot_concurrent(void) {
    pthread_mutex_lock(&g_lock);
    g_device_count = 1;
    memset(&g_devices[0], 0, sizeof(g_devices[0]));
    snprintf(g_devices[0].mac, sizeof(g_devices[0].mac), "AA:BB:CC:11:22:33");
    g_devices[0].down_bytes = 0;
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);

    s_concurrent_run = 1;
    pthread_t th;
    assert(pthread_create(&th, NULL, concurrent_lock_mutator, NULL) == 0);
    for (int i = 0; i < 40; i++) {
        meter_save_all();
    }
    s_concurrent_run = 0;
    pthread_join(th, NULL);

    pthread_mutex_lock(&g_lock);
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
    meter_save_all();

    pthread_mutex_lock(&g_lock);
    assert(g_flash_dirty == false);
    assert(strcmp(g_devices[0].mac, "AA:BB:CC:11:22:33") == 0);
    pthread_mutex_unlock(&g_lock);
    printf("[PASS] test_meter_save_all_snapshot_concurrent\n");
}

static void *concurrent_saver_worker(void *arg) {
    (void)arg;
    for (int i = 0; i < 20; i++) {
        meter_save_all();
    }
    return NULL;
}

static void test_regression_fixes(void) {
    /* 1. json_get_str_array for tg_alerts_save */
    const char *req = "{\"action\":\"tg_alerts_save\",\"tg_alert_msgs\":[\"Alert 50%\",\"Line1\\nLine2\",\"\\u062a\\u0646\\u0628\\u064a\\u0647\"]}";
    char msgs[8][256];
    memset(msgs, 0, sizeof(msgs));
    int n = json_get_str_array(req, "tg_alert_msgs", (char *)msgs, sizeof(msgs[0]), 8);
    assert(n == 3);
    assert(strcmp(msgs[0], "Alert 50%") == 0);
    assert(strcmp(msgs[1], "Line1\nLine2") == 0);
    assert(strcmp(msgs[2], "تنبيه") == 0);

    /* 2. Pipe sanitization in device names */
    pthread_mutex_lock(&g_lock);
    g_device_count = 1;
    memset(&g_devices[0], 0, sizeof(g_devices[0]));
    snprintf(g_devices[0].mac, sizeof(g_devices[0].mac), "AA:BB:CC:11:22:33");
    pthread_mutex_unlock(&g_lock);
    assert(meter_set_device_name("AA:BB:CC:11:22:33", "Phone|Test\n1"));
    assert(strchr(g_devices[0].name, '|') == NULL);
    assert(strchr(g_devices[0].name, '\n') == NULL);

    /* 3. Two threads calling meter_save_all concurrently */
    pthread_t t1, t2;
    assert(pthread_create(&t1, NULL, concurrent_saver_worker, NULL) == 0);
    assert(pthread_create(&t2, NULL, concurrent_saver_worker, NULL) == 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    /* 4. Archived usage preserved on delete and cleared on reset_all */
    g_config.scale_mode = 1;
    g_config.archived_used_bytes = 0;
    g_devices[0].up_bytes = 1000;
    g_devices[0].down_bytes = 2000;
    assert(meter_total_used_bytes() == 3000);
    assert(meter_delete_device("AA:BB:CC:11:22:33"));
    assert(g_device_count == 0);
    assert(meter_total_used_bytes() == 3000);
    meter_reset_all_usage();
    assert(meter_total_used_bytes() == 0);

    printf("[PASS] test_regression_fixes\n");
}

static void test_tg_user_quotas_and_unassigned_policy(void) {
    system("rm -rf /tmp/rmeter_test_flash");
    meter_init();

    const uint64_t GB = 1073741824ULL;
    snprintf(g_config.tg_thresholds, sizeof(g_config.tg_thresholds), "50,75,90,95,100");
    assert(meter_set_tg_user_quota("111222", "Ahmed", 100 * GB));
    g_tg_quotas[0].alert_flags = 0x03; /* 50% and 75% sent */
    g_config.unassigned_policy_enabled = true;
    g_config.unassigned_quota_bytes = 5 * GB;
    g_config.unassigned_down_kbps = 2000;
    g_config.unassigned_up_kbps = 1000;
    assert(meter_save_all());

    meter_load_all();
    assert(g_tg_quota_count == 1);
    assert(strcmp(g_tg_quotas[0].chat_id, "111222") == 0);
    assert(strcmp(g_tg_quotas[0].label, "Ahmed") == 0);
    assert(g_tg_quotas[0].total_quota_bytes == 100 * GB);
    assert(g_tg_quotas[0].alert_flags == 0x03);
    assert(g_config.unassigned_policy_enabled == true);
    assert(g_config.unassigned_quota_bytes == 5 * GB);
    assert(g_config.unassigned_down_kbps == 2000);
    assert(g_config.unassigned_up_kbps == 1000);

    /* Three devices for Ahmed (2 normal, 1 manually blocked) + one unassigned device */
    g_device_count = 4;
    memset(g_devices, 0, sizeof(g_devices));
    snprintf(g_devices[0].mac, 18, "AA:BB:CC:00:00:01");
    snprintf(g_devices[0].tg_chat_id, 32, "111222");
    g_devices[0].quota_bytes = 10 * GB; /* legacy per-device quota must be ignored for linked devices! */
    g_devices[0].down_bytes = 60 * GB;

    snprintf(g_devices[1].mac, 18, "AA:BB:CC:00:00:02");
    snprintf(g_devices[1].tg_chat_id, 32, "111222");
    g_devices[1].down_bytes = 30 * GB;

    snprintf(g_devices[2].mac, 18, "AA:BB:CC:00:00:04");
    snprintf(g_devices[2].tg_chat_id, 32, "111222");
    g_devices[2].blocked = true;
    g_devices[2].auto_blocked = false; /* manually blocked by admin */

    snprintf(g_devices[3].mac, 18, "AA:BB:CC:00:00:03"); /* unassigned */

    /* 60 + 30 = 90 GB < 100 GB -> linked devices 0 & 1 stay unblocked despite device 0 > legacy 10GB */
    meter_tick(1.0);
    assert(!g_devices[0].blocked && !g_devices[1].blocked);
    assert(g_devices[2].blocked && !g_devices[2].auto_blocked);

    /* Device 1 consumes another 12 GB -> total 102 GB >= 100 GB -> auto-blocks all non-blocked devices of Ahmed */
    g_devices[1].down_bytes = 42 * GB;
    meter_tick(1.0);
    assert(g_devices[0].blocked && g_devices[0].auto_blocked);
    assert(g_devices[1].blocked && g_devices[1].auto_blocked);
    assert(g_devices[2].blocked && !g_devices[2].auto_blocked); /* manual block preserved */

    /* Admin approves +50 GB extra -> new total 150 GB (102/150 = 68%):
     * auto_blocked devices unblock immediately, manual block stays, 50% bit stays, >=75% bits clear */
    g_tg_quotas[0].alert_flags = 0x1F;
    uint64_t new_tot = 0;
    assert(meter_add_tg_user_quota("111222", 50 * GB, &new_tot));
    assert(new_tot == 150 * GB);
    assert(!g_devices[0].blocked && !g_devices[0].auto_blocked);
    assert(!g_devices[1].blocked && !g_devices[1].auto_blocked);
    assert(g_devices[2].blocked && !g_devices[2].auto_blocked);
    assert(g_tg_quotas[0].alert_flags == 0x01); /* 50% kept, 75/90/95/100 cleared */

    /* Apply unassigned policy to existing unassigned device & verify per-device enforcement still works */
    assert(meter_apply_unassigned_policy_to_existing() == 1);
    assert(g_devices[3].quota_bytes == 5 * GB);
    assert(g_devices[3].cap_down_kbps == 2000 && g_devices[3].cap_up_kbps == 1000);
    g_devices[3].down_bytes = 6 * GB;
    meter_tick(1.0);
    assert(g_devices[3].blocked && g_devices[3].auto_blocked);
    assert(meter_add_device_quota("AA:BB:CC:00:00:03", 5 * GB));
    assert(!g_devices[3].blocked && !g_devices[3].auto_blocked);

    /* Temporary VIP activation and expiry */
    assert(meter_user_set_device_vip("111222", "AA:BB:CC:00:00:01", 15));
    assert(g_devices[0].gaming_mode && g_devices[0].vip_until > time(NULL));
    assert(!meter_user_set_device_vip("999999", "AA:BB:CC:00:00:01", 15));
    g_devices[0].vip_until = time(NULL) - 1;
    meter_tick(1.0);
    assert(!g_devices[0].gaming_mode && g_devices[0].vip_until == 0);

    /* Reject linking to unregistered Telegram ID */
    assert(!meter_set_device_telegram("AA:BB:CC:00:00:01", "999999"));
    assert(strcmp(g_devices[0].tg_chat_id, "111222") == 0);

    /* Deleting user must unlink all its devices and apply unassigned policy immediately */
    assert(meter_delete_tg_user_quota("111222"));
    assert(g_tg_quota_count == 0);
    assert(g_devices[0].tg_chat_id[0] == '\0' && g_devices[1].tg_chat_id[0] == '\0');
    assert(g_devices[0].quota_bytes == 5 * GB && g_devices[0].cap_down_kbps == 2000 && g_devices[0].cap_up_kbps == 1000);
    assert(g_devices[0].blocked && g_devices[0].auto_blocked); /* 60 GB used >= 5 GB unassigned quota */

    /* Orphan tg_chat_id in devices.db must be cleaned up on meter_load_all() */
    snprintf(g_devices[3].tg_chat_id, 32, "22");
    g_devices[3].quota_bytes = 0;
    g_devices[3].cap_down_kbps = 0;
    assert(meter_save_all());
    meter_load_all();
    assert(g_devices[3].tg_chat_id[0] == '\0');
    assert(g_devices[3].quota_bytes == 5 * GB && g_devices[3].cap_down_kbps == 2000);

    printf("[PASS] test_tg_user_quotas_and_unassigned_policy\n");
}

static void test_legacy_migration_and_two_point_isp_sync(void) {
    system("rm -rf /tmp/rmeter_test_flash && mkdir -p /tmp/rmeter_test_flash");
    FILE *fc = fopen("/tmp/rmeter_test_flash/config.conf", "w");
    assert(fc != NULL);
    fprintf(fc, "main_quota_bytes=438200000000\narchived_used_bytes=1000000\ngb_standard=1000\nscale_pct=114\nscale_mode=0\n");
    fclose(fc);
    FILE *fd = fopen("/tmp/rmeter_test_flash/devices.db", "w");
    assert(fd != NULL);
    fprintf(fd, "AA:BB:CC:DD:EE:01||Phone|100000000|200000000|0|0|0|0|0|1|0||0\n");
    fclose(fd);

    meter_init();
    assert(g_config.scale_migrated == 1);
    assert(g_config.scale_bp == 10000 && g_config.scale_pct == 100 && g_config.scale_mode == 0);
    assert(g_config.archived_used_bytes == 1140000ULL);
    assert(g_devices[0].up_bytes == 114000000ULL && g_devices[0].down_bytes == 228000000ULL);
    assert(meter_total_used_bytes() == 343140000ULL);

    /* Two-point ISP sync: checkpoint 1 via Remaining GB */
    char msg[256] = {0};
    uint16_t out_bp = 0;
    bool auto_app = false;
    /* Main quota = 438.2 GB, remaining = 104.95 GB -> isp_used = 333.25 GB */
    assert(meter_sync_isp_usage(104950000000ULL, true, true, &out_bp, &auto_app, msg, sizeof(msg)));
    assert(!auto_app && g_config.cal_has_base == 1);
    assert(meter_total_used_bytes() == 333250000000ULL);

    /* Simulate +200 MB raw WAN traffic, then ISP says Used = 333.4547 GB (+204.7 MB -> 102.35%) */
    pthread_mutex_lock(&g_lock);
    g_config.wan_raw_bytes += 200000000ULL;
    pthread_mutex_unlock(&g_lock);
    assert(meter_sync_isp_usage(333454700000ULL, false, true, &out_bp, &auto_app, msg, sizeof(msg)));
    assert(auto_app == true);
    assert(out_bp == 10235 && g_config.scale_bp == 10235 && g_config.scale_pct == 102);
    assert(meter_total_used_bytes() == 333454700000ULL);

    /* Bug A repro: syncing at +60 MB (<100 MB) must NOT corrupt paired checkpoint (cal_base_raw, cal_base_isp) */
    pthread_mutex_lock(&g_lock);
    g_config.wan_raw_bytes += 60000000ULL;
    pthread_mutex_unlock(&g_lock);
    assert(meter_sync_isp_usage(333515300000ULL, false, true, &out_bp, &auto_app, msg, sizeof(msg)));
    assert(auto_app == false);
    /* Another +50 MB -> +110 MB total since 200 MB baseline; ISP +111.1 MB total -> 101.00% (10100 bp) */
    pthread_mutex_lock(&g_lock);
    g_config.wan_raw_bytes += 50000000ULL;
    pthread_mutex_unlock(&g_lock);
    assert(meter_sync_isp_usage(333565800000ULL, false, true, &out_bp, &auto_app, msg, sizeof(msg)));
    assert(auto_app == true && out_bp == 10100 && g_config.scale_bp == 10100);

    /* Bug B repro: syncing at >=100 MB (+150 MB) while ISP app number hasn't refreshed yet must NOT wipe cal_base_raw */
    pthread_mutex_lock(&g_lock);
    g_config.wan_raw_bytes += 150000000ULL;
    pthread_mutex_unlock(&g_lock);
    assert(meter_sync_isp_usage(333565800000ULL, false, true, &out_bp, &auto_app, msg, sizeof(msg)));
    assert(auto_app == false);
    /* 10 MB later (+160 MB total since baseline), ISP refreshes (+163.2 MB -> 102.00% = 10200 bp) */
    pthread_mutex_lock(&g_lock);
    g_config.wan_raw_bytes += 10000000ULL;
    pthread_mutex_unlock(&g_lock);
    assert(meter_sync_isp_usage(333729000000ULL, false, true, &out_bp, &auto_app, msg, sizeof(msg)));
    assert(auto_app == true && out_bp == 10200 && g_config.scale_bp == 10200);

    printf("[PASS] test_legacy_migration_and_two_point_isp_sync\n");
}

static void test_daily_usage_rollover_and_persistence(void) {
    system("rm -rf /tmp/rmeter_test_daily && mkdir -p /tmp/rmeter_test_daily");
    setenv("RMETER_FLASH_DIR", "/tmp/rmeter_test_daily", 1);

    memset(&g_config, 0, sizeof(g_config));
    g_config.gb_standard = 1024;
    g_config.auto_reboot_tz = 2;
    g_device_count = 1;
    memset(g_devices, 0, sizeof(g_devices));
    snprintf(g_devices[0].mac, sizeof(g_devices[0].mac), "AA:BB:CC:DD:EE:01");
    snprintf(g_devices[0].name, sizeof(g_devices[0].name), "DailyTest");
    g_devices[0].up_bytes = 5000000ULL;
    g_devices[0].down_bytes = 20000000ULL;
    g_devices[0].today_bytes = 15000000ULL;
    g_devices[0].yday_bytes = 3000000ULL;

    /* 2026-12-18 21:59:00 UTC -> 2026-12-18 23:59:00 UTC+2 */
    time_t t_day1 = 1797631140;
    meter_check_daily_rollover(t_day1);
    assert(g_config.daily_ymd == 20261218U);
    assert(g_devices[0].today_bytes == 15000000ULL);
    assert(g_devices[0].yday_bytes == 3000000ULL);

    /* 2 minutes later -> 2026-12-19 00:01:00 UTC+2 (consecutive midnight rollover) */
    meter_check_daily_rollover(t_day1 + 120);
    assert(g_config.daily_ymd == 20261219U);
    assert(g_devices[0].yday_bytes == 15000000ULL);
    assert(g_devices[0].today_bytes == 0ULL);

    /* Add new traffic on Dec 19, save to flash, reload, and verify persistence */
    g_devices[0].today_bytes = 4200000ULL;
    assert(meter_save_all());
    memset(&g_config, 0, sizeof(g_config));
    memset(g_devices, 0, sizeof(g_devices));
    g_device_count = 0;
    meter_load_all();
    assert(g_device_count == 1);
    assert(g_config.daily_ymd == 20261219U);
    assert(g_devices[0].today_bytes == 4200000ULL);
    assert(g_devices[0].yday_bytes == 15000000ULL);

    /* Cycle reset must preserve today_bytes and yday_bytes */
    assert(meter_reset_device_usage("AA:BB:CC:DD:EE:01"));
    assert(g_devices[0].up_bytes == 0 && g_devices[0].down_bytes == 0);
    assert(g_devices[0].today_bytes == 4200000ULL && g_devices[0].yday_bytes == 15000000ULL);
    meter_reset_all_usage();
    assert(g_devices[0].today_bytes == 4200000ULL && g_devices[0].yday_bytes == 15000000ULL);

    /* 2-day gap (Dec 19 -> Dec 21) clears both today and yday */
    meter_check_daily_rollover(t_day1 + 120 + 2 * 86400);
    assert(g_config.daily_ymd == 20261221U);
    assert(g_devices[0].today_bytes == 0ULL && g_devices[0].yday_bytes == 0ULL);

    setenv("RMETER_FLASH_DIR", "/tmp/rmeter_test_flash", 1);
    printf("[PASS] test_daily_usage_rollover_and_persistence\n");
}

int main(void) {
    setenv("RMETER_FLASH_DIR", "/tmp/rmeter_test_flash", 1);
    test_json_util();
    test_meter_scaling_and_quota();
    test_alert_templates_and_flags();
    test_meter_save_all_snapshot_concurrent();
    test_regression_fixes();
    test_tg_user_quotas_and_unassigned_policy();
    test_legacy_migration_and_two_point_isp_sync();
    test_daily_usage_rollover_and_persistence();
    printf("ALL UNIT TESTS PASSED\n");
    return 0;
}
