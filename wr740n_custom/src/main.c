#include "rmeter.h"
#include "meter.h"
#include "firewall.h"
#include "telegram.h"
#include "json_util.h"
#include "fazakkir.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define CTRL_SOCK_PATH "/tmp/rmeter/ctrl.sock"

static volatile sig_atomic_t g_running = 1;

static void sig_handler(int sig) {
    (void)sig;
    g_running = 0;
}

static unsigned long get_uptime_s(void) {
    FILE *fp = fopen("/proc/uptime", "r");
    if (!fp) return 0;
    double up = 0;
    if (fscanf(fp, "%lf", &up) != 1) up = 0;
    fclose(fp);
    return (unsigned long)up;
}

static bool is_valid_lan_ip(const char *ip) {
    if (!ip || !ip[0]) return false;
    unsigned int a = 0, b = 0, c = 0, d = 0;
    char extra = 0;
    if (sscanf(ip, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) return false;
    if (a < 1 || a >= 224 || a == 127 || b > 255 || c > 255 || d < 1 || d > 254) return false;
    if (a == 169 && b == 254) return false;
    return true;
}

static void sync_static_lease_uci(const char *mac, const char *ip, const char *name) {
    (void)name;
    if (!mac || !mac[0]) return;
    char cmd[384];
    /* Remove any old rmeter host entry for this MAC (UCI + dnsmasq.conf id:*) */
    char clean_id[32];
    int j = 0;
    for (int i = 0; mac[i] && j < 20; i++) {
        if (mac[i] != ':') clean_id[j++] = mac[i];
    }
    clean_id[j] = '\0';

    snprintf(cmd, sizeof(cmd),
             "uci -q delete dhcp.rm_%s 2>/dev/null || true; "
             "sed -i '/# rm_%s$/d' /etc/dnsmasq.conf 2>/dev/null || true",
             clean_id, clean_id);
    system(cmd);
    if (ip && ip[0]) {
        /* id:* ignores differing DHCP Client-IDs across dual-boot OSes on the same MAC */
        snprintf(cmd, sizeof(cmd),
                 "echo 'dhcp-host=%s,id:*,%s # rm_%s' >> /etc/dnsmasq.conf && "
                 "uci commit dhcp 2>/dev/null; /etc/init.d/dnsmasq reload 2>/dev/null",
                 mac, ip, clean_id);
        system(cmd);
    } else {
        system("uci commit dhcp 2>/dev/null; /etc/init.d/dnsmasq reload 2>/dev/null");
    }
}

static void reply_save_result(char *resp, size_t resp_sz, bool saved) {
    if (saved) snprintf(resp, resp_sz, "{\"ok\":true}");
    else snprintf(resp, resp_sz, "{\"ok\":false,\"msg\":\"فشل الحفظ على الفلاش (تحقق من المساحة المتاحة)\"}");
}

static void process_ctrl_json(const char *req, char *resp, size_t resp_sz) {
    char action[48] = {0};
    if (!json_get_str(req, "action", action, sizeof(action))) {
        snprintf(resp, resp_sz, "{\"ok\":false,\"error\":\"missing action\"}");
        return;
    }

    if (strcmp(action, "ping") == 0) {
        snprintf(resp, resp_sz, "{\"ok\":true}");
    } else if (strcmp(action, "device_save") == 0) {
        char mac[32] = {0}, name[64] = {0}, bound_ip[16] = {0}, chat[32] = {0};
        json_get_str(req, "mac", mac, sizeof(mac));
        if (!mac[0]) { snprintf(resp, resp_sz, "{\"ok\":false,\"error\":\"missing mac\"}"); return; }

        bool has_chat = json_get_str(req, "tg_chat_id", chat, sizeof(chat));
        if (has_chat && chat[0]) {
            pthread_mutex_lock(&g_lock);
            int q_ok = meter_find_tg_user_quota(chat);
            pthread_mutex_unlock(&g_lock);
            if (q_ok < 0) {
                snprintf(resp, resp_sz,
                         "{\"ok\":false,\"msg\":\"معرف التليجرام غير مسجل في قائمة المستخدمين — أضفه أولاً من باقات المستخدمين\"}");
                return;
            }
        }

        if (json_get_str(req, "name", name, sizeof(name))) meter_set_device_name(mac, name);
        uint64_t q = 0;
        if (json_get_u64(req, "quota_bytes", &q)) meter_set_device_quota(mac, q);
        uint64_t cu = 0, cd = 0;
        bool has_cu = json_get_u64(req, "cap_up_kbps", &cu);
        bool has_cd = json_get_u64(req, "cap_down_kbps", &cd);
        if (has_cu || has_cd) {
            pthread_mutex_lock(&g_lock);
            int idx = meter_find_by_mac_or_ip(mac);
            uint32_t u = has_cu ? (uint32_t)cu : (idx >= 0 ? g_devices[idx].cap_up_kbps : 0);
            uint32_t d = has_cd ? (uint32_t)cd : (idx >= 0 ? g_devices[idx].cap_down_kbps : 0);
            pthread_mutex_unlock(&g_lock);
            meter_set_device_speed_cap(mac, u, d);
        }
        bool b = false;
        if (json_get_bool(req, "blocked", &b)) meter_set_device_blocked(mac, b, false);
        bool g = false;
        if (json_get_bool(req, "gaming_mode", &g)) meter_set_device_gaming(mac, g);
        bool su = false;
        if (json_get_bool(req, "speed_unlocked", &su)) meter_set_device_speed_unlocked(mac, su);
        if (has_chat) meter_set_device_telegram(mac, chat);
        if (json_get_str(req, "bound_ip", bound_ip, sizeof(bound_ip))) {
            if (bound_ip[0] && !is_valid_lan_ip(bound_ip)) {
                snprintf(resp, resp_sz, "{\"ok\":false,\"msg\":\"عنوان IP غير صالح (مثال: 5.5.5.x)\"}");
                return;
            }
            char cur_name[48] = {0};
            if (name[0]) {
                snprintf(cur_name, sizeof(cur_name), "%s", name);
            } else {
                pthread_mutex_lock(&g_lock);
                int idx = meter_find_by_mac_or_ip(mac);
                if (idx >= 0) snprintf(cur_name, sizeof(cur_name), "%s", g_devices[idx].name);
                pthread_mutex_unlock(&g_lock);
            }
            meter_set_device_binding(mac, bound_ip);
            sync_static_lease_uci(mac, bound_ip, cur_name);
        }
        bool saved = meter_save_all();
        meter_write_ram_json();
        reply_save_result(resp, resp_sz, saved);
    } else if (strcmp(action, "device_block") == 0) {
        char mac[32] = {0};
        bool blk = false;
        json_get_str(req, "mac", mac, sizeof(mac));
        json_get_bool(req, "blocked", &blk);
        bool ok = meter_set_device_blocked(mac, blk, false);
        bool saved = true;
        if (ok) { saved = meter_save_all(); meter_write_ram_json(); }
        if (!ok) snprintf(resp, resp_sz, "{\"ok\":false}");
        else reply_save_result(resp, resp_sz, saved);
    } else if (strcmp(action, "device_gaming") == 0) {
        char mac[32] = {0};
        bool vip = false;
        json_get_str(req, "mac", mac, sizeof(mac));
        json_get_bool(req, "gaming_mode", &vip);
        bool ok = meter_set_device_gaming(mac, vip);
        bool saved = true;
        if (ok) { saved = meter_save_all(); meter_write_ram_json(); }
        if (!ok) snprintf(resp, resp_sz, "{\"ok\":false}");
        else reply_save_result(resp, resp_sz, saved);
    } else if (strcmp(action, "device_speed_unlock") == 0) {
        char mac[32] = {0};
        bool unl = false;
        json_get_str(req, "mac", mac, sizeof(mac));
        json_get_bool(req, "speed_unlocked", &unl);
        bool ok = meter_set_device_speed_unlocked(mac, unl);
        bool saved = true;
        if (ok) { saved = meter_save_all(); meter_write_ram_json(); }
        if (!ok) snprintf(resp, resp_sz, "{\"ok\":false}");
        else reply_save_result(resp, resp_sz, saved);
    } else if (strcmp(action, "device_add_quota") == 0) {
        char mac[32] = {0};
        int64_t add_b = 0;
        json_get_str(req, "mac", mac, sizeof(mac));
        json_get_i64(req, "add_bytes", &add_b);
        bool ok = meter_add_device_quota(mac, add_b);
        bool saved = true;
        if (ok) { saved = meter_save_all(); meter_write_ram_json(); }
        if (!ok) snprintf(resp, resp_sz, "{\"ok\":false}");
        else reply_save_result(resp, resp_sz, saved);
    } else if (strcmp(action, "device_reset") == 0) {
        char mac[32] = {0};
        json_get_str(req, "mac", mac, sizeof(mac));
        bool ok = meter_reset_device_usage(mac);
        bool saved = true;
        if (ok) { saved = meter_save_all(); meter_write_ram_json(); }
        if (!ok) snprintf(resp, resp_sz, "{\"ok\":false}");
        else reply_save_result(resp, resp_sz, saved);
    } else if (strcmp(action, "device_delete") == 0) {
        char mac[32] = {0};
        json_get_str(req, "mac", mac, sizeof(mac));
        bool ok = meter_delete_device(mac);
        bool saved = true;
        if (ok) { saved = meter_save_all(); meter_write_ram_json(); }
        if (!ok) snprintf(resp, resp_sz, "{\"ok\":false}");
        else reply_save_result(resp, resp_sz, saved);
    } else if (strcmp(action, "main_quota") == 0) {
        uint64_t mq = 0, pd = 30, wdl = 0, wul = 0;
        char sd[16] = {0}, ed[16] = {0};
        pthread_mutex_lock(&g_lock);
        if (json_get_u64(req, "main_quota_bytes", &mq)) {
            if (mq != g_config.main_quota_bytes) g_config.cal_has_base = 0;
            g_config.main_quota_bytes = mq;
            g_config.main_alert_flags = 0;
        }
        if (json_get_str(req, "start_date", sd, sizeof(sd))) snprintf(g_config.start_date, sizeof(g_config.start_date), "%s", sd);
        if (json_get_str(req, "end_date", ed, sizeof(ed))) snprintf(g_config.end_date, sizeof(g_config.end_date), "%s", ed);
        if (json_get_u64(req, "period_days", &pd)) g_config.period_days = (uint16_t)pd;
        if (json_get_u64(req, "wan_down_kbps", &wdl)) {
            g_config.wan_down_kbps = (uint32_t)wdl;
            g_tc_dirty = true;
        }
        if (json_get_u64(req, "wan_up_kbps", &wul)) {
            g_config.wan_up_kbps = (uint32_t)wul;
            g_tc_dirty = true;
        }
        pthread_mutex_unlock(&g_lock);
        bool saved = meter_save_all();
        meter_write_ram_json();
        reply_save_result(resp, resp_sz, saved);
    } else if (strcmp(action, "meter_scale") == 0) {
        uint64_t gbs = g_config.gb_standard, pct = 100, bp = 0, mode = 0;
        bool has_bp = json_get_u64(req, "scale_bp", &bp);
        bool has_pct = json_get_u64(req, "scale_pct", &pct);
        json_get_u64(req, "gb_standard", &gbs);
        json_get_u64(req, "scale_mode", &mode);
        uint16_t final_bp = 0;
        if (has_bp && bp >= 5000 && bp <= 20000) final_bp = (uint16_t)bp;
        else if (has_pct && pct >= 50 && pct <= 200) final_bp = (uint16_t)(pct * 100ULL);
        meter_set_scale_bp(final_bp, (uint8_t)mode, (uint16_t)gbs);
        bool saved = meter_save_all();
        meter_write_ram_json();
        reply_save_result(resp, resp_sz, saved);
    } else if (strcmp(action, "meter_isp_sync") == 0) {
        uint64_t val_b = 0;
        bool is_rem = false, auto_cal = true;
        json_get_u64(req, "val_bytes", &val_b);
        json_get_bool(req, "is_remaining", &is_rem);
        json_get_bool(req, "auto_calibrate", &auto_cal);
        uint16_t new_bp = 10000;
        bool auto_app = false;
        char msg[256] = {0}, esc_msg[512] = {0};
        if (!meter_sync_isp_usage(val_b, is_rem, auto_cal, &new_bp, &auto_app, msg, sizeof(msg))) {
            json_escape(msg, esc_msg, sizeof(esc_msg));
            snprintf(resp, resp_sz, "{\"ok\":false,\"msg\":\"%s\"}", esc_msg);
        } else {
            bool saved = meter_save_all();
            meter_write_ram_json();
            if (!saved) {
                reply_save_result(resp, resp_sz, false);
            } else {
                json_escape(msg, esc_msg, sizeof(esc_msg));
                snprintf(resp, resp_sz, "{\"ok\":true,\"scale_bp\":%u,\"auto_applied\":%s,\"msg\":\"%s\"}",
                         (unsigned)new_bp, auto_app ? "true" : "false", esc_msg);
            }
        }
    } else if (strcmp(action, "meter_reset_all") == 0) {
        meter_reset_all_usage();
        bool saved = meter_save_all();
        meter_write_ram_json();
        reply_save_result(resp, resp_sz, saved);
    } else if (strcmp(action, "auto_reboot") == 0) {
        bool en = false;
        uint64_t hr = 4, mn = 0;
        int64_t tz = 2;
        pthread_mutex_lock(&g_lock);
        if (json_get_bool(req, "enabled", &en)) g_config.auto_reboot_enabled = en;
        if (json_get_u64(req, "hour", &hr) && hr < 24) g_config.auto_reboot_hour = (uint8_t)hr;
        if (json_get_u64(req, "min", &mn) && mn < 60) g_config.auto_reboot_min = (uint8_t)mn;
        if (json_get_i64(req, "tz", &tz) && tz >= -12 && tz <= 14) g_config.auto_reboot_tz = (int8_t)tz;
        pthread_mutex_unlock(&g_lock);
        bool saved = meter_save_all();
        meter_write_ram_json();
        reply_save_result(resp, resp_sz, saved);
    } else if (strcmp(action, "reboot_now") == 0) {
        int64_t cd = 3;
        json_get_i64(req, "countdown_s", &cd);
        if (cd < -1) cd = -1;
        if (cd > 86400) cd = 86400;
        meter_save_all();
        g_reboot_countdown = (int32_t)cd;
        meter_write_ram_json();
        snprintf(resp, resp_sz, "{\"ok\":true,\"countdown_s\":%d}", (int)g_reboot_countdown);
    } else if (strcmp(action, "telegram_save") == 0) {
        bool en = false, inter = true, test = false;
        char tok[96] = {0}, ids[160] = {0}, thr[48] = {0};
        pthread_mutex_lock(&g_lock);
        if (json_get_bool(req, "enabled", &en)) g_config.tg_enabled = en;
        if (json_get_bool(req, "interactive", &inter)) g_config.tg_interactive = inter;
        if (json_get_str(req, "token", tok, sizeof(tok)) && tok[0]) snprintf(g_config.tg_token, sizeof(g_config.tg_token), "%s", tok);
        if (json_get_str(req, "admin_ids", ids, sizeof(ids))) snprintf(g_config.tg_admin_ids, sizeof(g_config.tg_admin_ids), "%s", ids);
        if (json_get_str(req, "thresholds", thr, sizeof(thr)) && thr[0]) {
            snprintf(g_config.tg_thresholds, sizeof(g_config.tg_thresholds), "%s", thr);
            g_config.main_alert_flags = 0;
            for (int q = 0; q < g_tg_quota_count; q++) g_tg_quotas[q].alert_flags = 0;
        }
        pthread_mutex_unlock(&g_lock);
        bool saved = meter_save_all();
        meter_write_ram_json();
        json_get_bool(req, "test", &test);
        if (!saved) {
            reply_save_result(resp, resp_sz, false);
        } else if (test) {
            char err[128] = {0};
            bool ok = telegram_send_test(err, sizeof(err));
            snprintf(resp, resp_sz, "{\"ok\":%s,\"msg\":\"%s\"}",
                     ok ? "true" : "false", ok ? "Test message sent!" : err);
        } else {
            snprintf(resp, resp_sz, "{\"ok\":true}");
        }
    } else if (strcmp(action, "ota_save") == 0) {
        char url[192] = {0};
        bool auto_chk = true;
        bool has_auto = json_get_bool(req, "ota_auto_check", &auto_chk);
        bool has_url = json_get_str(req, "ota_version_url", url, sizeof(url));
        bool saved = true;
        if (has_url || has_auto) {
            pthread_mutex_lock(&g_lock);
            if (has_url) snprintf(g_config.ota_version_url, sizeof(g_config.ota_version_url), "%s", url);
            if (has_auto) g_config.ota_auto_check_enabled = auto_chk;
            pthread_mutex_unlock(&g_lock);
            saved = meter_save_all();
            meter_write_ram_json();
        }
        reply_save_result(resp, resp_sz, saved);
    } else if (strcmp(action, "sys_opts_save") == 0) {
        bool obs = false, ota_auto = true;
        pthread_mutex_lock(&g_lock);
        if (json_get_bool(req, "observer_mode", &obs)) g_config.observer_mode_enabled = obs;
        if (json_get_bool(req, "ota_auto_check", &ota_auto)) g_config.ota_auto_check_enabled = ota_auto;
        pthread_mutex_unlock(&g_lock);
        bool saved = meter_save_all();
        meter_write_ram_json();
        reply_save_result(resp, resp_sz, saved);
    } else if (strcmp(action, "tg_alerts_save") == 0) {
        char arr[RMETER_MAX_THRESHOLDS][256];
        memset(arr, 0, sizeof(arr));
        int cnt = json_get_str_array(req, "tg_alert_msgs", (char *)arr, sizeof(arr[0]), RMETER_MAX_THRESHOLDS);
        if (cnt > 0) {
            for (int i = 0; i < cnt && i < RMETER_MAX_THRESHOLDS; i++) {
                meter_set_tg_alert_msg(i, arr[i]);
            }
        } else {
            for (int i = 0; i < RMETER_MAX_THRESHOLDS; i++) {
                char key[8];
                char val[256] = {0};
                snprintf(key, sizeof(key), "m%d", i);
                if (json_get_str(req, key, val, sizeof(val))) {
                    meter_set_tg_alert_msg(i, val);
                }
            }
        }
        bool saved = meter_save_all();
        meter_write_ram_json();
        reply_save_result(resp, resp_sz, saved);
    } else if (strcmp(action, "tg_user_quota_save") == 0) {
        char chat_id[RMETER_MAX_CHAT_ID] = {0}, label[48] = {0};
        uint64_t total_b = 0;
        json_get_str(req, "chat_id", chat_id, sizeof(chat_id));
        json_get_str(req, "label", label, sizeof(label));
        json_get_u64(req, "total_quota_bytes", &total_b);
        bool ok = meter_set_tg_user_quota(chat_id, label, total_b);
        if (!ok) {
            snprintf(resp, resp_sz, "{\"ok\":false,\"error\":\"معرف غير صالح أو تم بلوغ الحد الأقصى للمستخدمين\"}");
        } else {
            bool saved = meter_save_all();
            meter_write_ram_json();
            reply_save_result(resp, resp_sz, saved);
        }
    } else if (strcmp(action, "tg_user_quota_delete") == 0) {
        char chat_id[RMETER_MAX_CHAT_ID] = {0};
        json_get_str(req, "chat_id", chat_id, sizeof(chat_id));
        bool ok = meter_delete_tg_user_quota(chat_id);
        if (!ok) {
            snprintf(resp, resp_sz, "{\"ok\":false,\"error\":\"المستخدم غير موجود\"}");
        } else {
            bool saved = meter_save_all();
            meter_write_ram_json();
            reply_save_result(resp, resp_sz, saved);
        }
    } else if (strcmp(action, "unassigned_policy_save") == 0) {
        bool en = false, apply_ex = false;
        uint64_t qb = 0, dk = 0, uk = 0;
        pthread_mutex_lock(&g_lock);
        if (json_get_bool(req, "enabled", &en)) g_config.unassigned_policy_enabled = en;
        if (json_get_u64(req, "quota_bytes", &qb)) g_config.unassigned_quota_bytes = qb;
        if (json_get_u64(req, "down_kbps", &dk)) g_config.unassigned_down_kbps = (uint32_t)dk;
        if (json_get_u64(req, "up_kbps", &uk)) g_config.unassigned_up_kbps = (uint32_t)uk;
        pthread_mutex_unlock(&g_lock);
        if (json_get_bool(req, "apply_existing", &apply_ex) && apply_ex) {
            meter_apply_unassigned_policy_to_existing();
        }
        bool saved = meter_save_all();
        meter_write_ram_json();
        reply_save_result(resp, resp_sz, saved);
    } else if (strcmp(action, "flush_save") == 0) {
        bool saved = meter_save_all();
        meter_write_ram_json();
        reply_save_result(resp, resp_sz, saved);
    } else if (strcmp(action, "fazakkir_reload") == 0) {
        fazakkir_reload();
        snprintf(resp, resp_sz, "{\"ok\":true}");
    } else if (strcmp(action, "fazakkir_refresh") == 0) {
        char err[128] = {0};
        bool ok = fazakkir_refresh_prayers(err, sizeof(err));
        char es[256];
        json_escape(err, es, sizeof(es));
        snprintf(resp, resp_sz, "{\"ok\":%s,\"msg\":\"%s\"}",
                 ok ? "true" : "false", ok ? "تم تحديث مواقيت الصلاة من الإنترنت ✓" : es);
    } else if (strcmp(action, "fazakkir_autolocate") == 0) {
        char city[48] = {0}, country[48] = {0}, err[128] = {0};
        double lat = 0.0, lon = 0.0;
        bool ok = fazakkir_autolocate(city, sizeof(city), country, sizeof(country), &lat, &lon, err, sizeof(err));
        if (ok) {
            char dummy[128];
            fazakkir_refresh_prayers(dummy, sizeof(dummy));
        }
        char ec[96], eco[96], eerr[256];
        json_escape(city, ec, sizeof(ec));
        json_escape(country, eco, sizeof(eco));
        json_escape(err, eerr, sizeof(eerr));
        snprintf(resp, resp_sz, "{\"ok\":%s,\"city\":\"%s\",\"country\":\"%s\",\"lat\":%.6f,\"lon\":%.6f,\"msg\":\"%s\"}",
                 ok ? "true" : "false", ec, eco, lat, lon, ok ? "تم تحديد الموقع من الـ IP وتحديث المواقيت" : eerr);
    } else if (strcmp(action, "fazakkir_fetch_zikr") == 0) {
        char txt[384] = {0}, err[128] = {0};
        bool ok = fazakkir_fetch_zikr(true, txt, sizeof(txt), err, sizeof(err));
        char et[768], eerr[256];
        json_escape(txt, et, sizeof(et));
        json_escape(err, eerr, sizeof(eerr));
        snprintf(resp, resp_sz, "{\"ok\":%s,\"text\":\"%s\",\"msg\":\"%s\"}",
                 ok ? "true" : "false", et, ok ? "تم جلب الذكر وإضافته للبطاقات" : eerr);
    } else if (strcmp(action, "live_boost") == 0) {
        uint64_t en = 0;
        json_get_u64(req, "enable", &en);
        g_live_boost_until = en ? (time(NULL) + 180) : 0;
        meter_fast_tick();
        snprintf(resp, resp_sz, "{\"ok\":true,\"live\":%s}", en ? "true" : "false");
    } else if (strcmp(action, "fazakkir_test") == 0) {
        uint64_t kind = 0;
        json_get_u64(req, "kind", &kind);
        char err[128] = {0};
        bool ok = fazakkir_send_test((int)kind, err, sizeof(err));
        char eerr[256];
        json_escape(err, eerr, sizeof(eerr));
        snprintf(resp, resp_sz, "{\"ok\":%s,\"msg\":\"%s\"}",
                 ok ? "true" : "false", ok ? "تم إرسال الإشعار التجريبي على تيليجرام" : eerr);
    } else {
        snprintf(resp, resp_sz, "{\"ok\":false,\"error\":\"unknown action\"}");
    }
}

static void *ctrl_ipc_thread(void *arg) {
    (void)arg;
    unlink(CTRL_SOCK_PATH);
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) return NULL;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", CTRL_SOCK_PATH);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(srv);
        return NULL;
    }
    chmod(CTRL_SOCK_PATH, 0666);
    listen(srv, 8);

    while (g_running) {
        int cli = accept(srv, NULL, NULL);
        if (cli < 0) {
            if (errno == EINTR) continue;
            break;
        }
        char req[6144] = {0};
        ssize_t n = read(cli, req, sizeof(req) - 1);
        if (n > 0) {
            req[n] = '\0';
            char resp[2048] = {0};
            process_ctrl_json(req, resp, sizeof(resp));
            write(cli, resp, strlen(resp));
        }
        close(cli);
    }
    close(srv);
    unlink(CTRL_SOCK_PATH);
    return NULL;
}

static void *fazakkir_bg_thread(void *arg) {
    (void)arg;
    while (g_running) {
        fazakkir_tick(time(NULL));
        sleep(1);
    }
    return NULL;
}

int main(void) {
    signal(SIGTERM, sig_handler);
    signal(SIGINT, sig_handler);
    signal(SIGPIPE, SIG_IGN);

    meter_init();
    if (symlink(RMETER_FAST_RAM, "/www/fast.json") != 0) {}
    meter_write_ram_json();
    meter_fast_tick();
    telegram_init();
    fazakkir_init();

    pthread_t ipc_tid;
    if (pthread_create(&ipc_tid, NULL, ctrl_ipc_thread, NULL) == 0) {
        pthread_detach(ipc_tid);
    }

    pthread_t fz_tid;
    pthread_attr_t fz_attr;
    pthread_attr_init(&fz_attr);
    pthread_attr_setstacksize(&fz_attr, 65536);
    if (pthread_create(&fz_tid, &fz_attr, fazakkir_bg_thread, NULL) == 0) {
        pthread_detach(fz_tid);
    }
    pthread_attr_destroy(&fz_attr);

    time_t last_tick = time(NULL);
    time_t last_fast = last_tick;
    time_t last_save = last_tick;
    int last_reboot_day = -1;
    bool reboot_triggered = false;

    while (g_running) {
        struct timespec t_start, t_end;
        clock_gettime(CLOCK_MONOTONIC, &t_start);

        time_t now = time(NULL);
        double tick_iv = (g_live_boost_until > now) ? 2.0 : 5.0;
        double dt = difftime(now, last_tick);
        if (dt >= tick_iv || dt < 0.0) {
            if (dt < 0.5) dt = tick_iv;
            last_tick = now;
            meter_tick(dt);
            meter_write_ram_json();
        }
        if (now != last_fast) {
            last_fast = now;
            meter_fast_tick();
        }

        if (g_flash_dirty && (now - last_save >= 180)) {
            meter_save_all();
            last_save = now;
        }

        /* Manual countdown reboot */
        if (g_reboot_countdown > 0) {
            g_reboot_countdown--;
            if (g_reboot_countdown == 0) {
                meter_save_all();
                sync();
                reboot_triggered = true;
                system("reboot");
                break;
            }
        }

        /* Scheduled daily auto-reboot (requires NTP valid year >= 2024 & uptime > 120s) */
        if (g_config.auto_reboot_enabled && get_uptime_s() > 120) {
            time_t local_t = now + (time_t)g_config.auto_reboot_tz * 3600;
            struct tm tm_val;
            if (gmtime_r(&local_t, &tm_val) && tm_val.tm_year + 1900 >= 2024) {
                if (tm_val.tm_hour == g_config.auto_reboot_hour &&
                    tm_val.tm_min == g_config.auto_reboot_min &&
                    last_reboot_day != tm_val.tm_yday) {
                    last_reboot_day = tm_val.tm_yday;
                    FILE *rf = fopen(RMETER_SCHED_RB_FLAG, "w");
                    if (rf) { fputs("1\n", rf); fclose(rf); }
                    meter_save_all();
                    sync();
                    reboot_triggered = true;
                    system("reboot");
                    break;
                }
            }
        }

        clock_gettime(CLOCK_MONOTONIC, &t_end);
        long elapsed_us = (long)((t_end.tv_sec - t_start.tv_sec) * 1000000L +
                                 (t_end.tv_nsec - t_start.tv_nsec) / 1000L);
        if (elapsed_us < 0) elapsed_us = 0;
        long rem_us = 1000000L - elapsed_us;
        if (rem_us < 100000L) rem_us = 100000L;
        usleep((useconds_t)rem_us);
    }

    if (!reboot_triggered) {
        meter_save_all();
        sync();
    }
    return 0;
}

