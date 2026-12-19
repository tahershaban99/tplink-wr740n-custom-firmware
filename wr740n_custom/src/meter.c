#include "meter.h"
#include "firewall.h"
#include "json_util.h"
#include "fazakkir.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

rmeter_device_t g_devices[RMETER_MAX_DEVICES];
int g_device_count = 0;
rmeter_tg_user_quota_t g_tg_quotas[RMETER_MAX_TG_QUOTAS];
int g_tg_quota_count = 0;
rmeter_config_t g_config;
pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

uint32_t g_total_up_bps = 0;
uint32_t g_total_down_bps = 0;
char g_wan_if[32] = "eth1";
char g_lan_if[32] = "br-lan";
int32_t g_reboot_countdown = -1;
bool g_fw_dirty = true;
bool g_tc_dirty = true;
bool g_flash_dirty = false;
volatile time_t g_live_boost_until = 0;

static bool s_fast_init = false;
static char s_fast_if[32] = "";
static uint64_t s_fast_rx = 0, s_fast_tx = 0, s_fast_ns = 0;
static uint32_t s_fast_dn_bps = 0, s_fast_up_bps = 0;
static time_t s_last_full_disc = 0;

static uint64_t s_prev_wan_rx = 0;
static uint64_t s_prev_wan_tx = 0;
static uint64_t s_prev_wan_ns = 0;
static uint64_t s_prev_ipt_ns = 0;
static uint64_t s_last_saved_raw_bytes = 0;
static bool s_wan_init = false;
static char s_wan_cnt_if[32] = "";
static bool s_wan_cnt_init = false;
static uint64_t s_prev_wan_cnt_rx = 0;
static uint64_t s_prev_wan_cnt_tx = 0;
static uint32_t s_up_rem[RMETER_MAX_DEVICES];
static uint32_t s_dn_rem[RMETER_MAX_DEVICES];
static uint32_t s_wan_rem = 0;

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint32_t calc_clamped_bps(uint64_t delta_bytes, double dt_sec) {
    if (delta_bytes == 0 || dt_sec < 0.05) return 0;
    double bps = ((double)delta_bytes * 8.0) / dt_sec;
    if (bps >= 1000000000.0) return 1000000000U;
    return (uint32_t)bps;
}

static uint32_t smooth_bps(uint32_t prev, uint32_t inst) {
    if (inst == 0) return prev / 2U;
    uint64_t v = ((uint64_t)prev + (uint64_t)inst * 3ULL) / 4ULL;
    return (v > 1000000000ULL) ? 1000000000U : (uint32_t)v;
}
static char s_wifi_ssid[64] = "RouterMeter";
static char s_wifi_chan[16] = "auto";
static bool s_wifi_disabled = false;
static int s_wifi_txpower_dbm = 0;
static int s_wifi_signal_dbm = 0;
static time_t s_last_wifi_meta = 0;
static char s_wan_ip[24] = "";
static char s_wan_gw[24] = "";
static char s_wan_proto[16] = "dhcp";
static char s_lan_ip[24] = "192.168.1.1";
static bool s_pppoe_up = false;
static char s_wan_conn_ip[24] = "";
static char s_wan_conn_if[32] = "";
static struct timespec s_wan_conn_since = {0, 0};
static bool s_wan_conn_active = false;

static void update_wan_conn_tracker(void) {
    if (s_wan_ip[0] == '\0') {
        s_wan_conn_active = false;
        s_wan_conn_ip[0] = '\0';
        s_wan_conn_if[0] = '\0';
        return;
    }
    if (!s_wan_conn_active || strcmp(s_wan_conn_ip, s_wan_ip) != 0 ||
        strcmp(s_wan_conn_if, g_wan_if) != 0) {
        clock_gettime(CLOCK_MONOTONIC, &s_wan_conn_since);
        snprintf(s_wan_conn_ip, sizeof(s_wan_conn_ip), "%s", s_wan_ip);
        snprintf(s_wan_conn_if, sizeof(s_wan_conn_if), "%s", g_wan_if);
        s_wan_conn_active = true;
    }
}

static unsigned long get_wan_uptime_s(void) {
    if (!s_wan_conn_active || s_wan_ip[0] == '\0') return 0;
    struct timespec now_ts;
    if (clock_gettime(CLOCK_MONOTONIC, &now_ts) != 0) return 0;
    return (now_ts.tv_sec >= s_wan_conn_since.tv_sec)
               ? (unsigned long)(now_ts.tv_sec - s_wan_conn_since.tv_sec)
               : 0;
}

static void norm_mac(const char *in, char *out, size_t sz) {
    if (!in || !out || sz < 18) return;
    size_t i = 0;
    for (; i < 17 && in[i]; i++) {
        out[i] = (char)toupper((unsigned char)in[i]);
    }
    out[i] = '\0';
}

static uint32_t eff_scale_bp(void) {
    if (g_config.scale_mode != 0) return 10000U;
    uint32_t bp = g_config.scale_bp ? g_config.scale_bp
                  : ((uint32_t)(g_config.scale_pct ? g_config.scale_pct : 100U) * 100U);
    if (bp < 5000U) bp = 5000U;
    if (bp > 20000U) bp = 20000U;
    return bp;
}

static uint64_t scale_delta_bp(uint64_t raw_delta, uint32_t *rem) {
    if (raw_delta == 0) return 0;
    uint32_t bp = eff_scale_bp();
    if (bp == 10000U) return raw_delta;
    uint64_t q = raw_delta / 10000ULL;
    uint64_t r = raw_delta % 10000ULL;
    uint64_t acc = r * (uint64_t)bp + (uint64_t)(rem ? *rem : 0U);
    if (rem) *rem = (uint32_t)(acc % 10000ULL);
    return q * (uint64_t)bp + (acc / 10000ULL);
}

uint64_t meter_scaled_bytes(uint64_t raw) {
    return raw;
}

uint64_t meter_total_used_bytes(void) {
    if (g_config.wan_used_bytes > 0 || g_config.cal_has_base) {
        return g_config.wan_used_bytes;
    }
    uint64_t sum = g_config.archived_used_bytes;
    for (int i = 0; i < g_device_count; i++) {
        sum += g_devices[i].up_bytes + g_devices[i].down_bytes;
    }
    return sum;
}

int meter_find_by_mac(const char *mac) {
    char m[18];
    norm_mac(mac, m, sizeof(m));
    for (int i = 0; i < g_device_count; i++) {
        if (strcasecmp(g_devices[i].mac, m) == 0) return i;
    }
    return -1;
}

int meter_find_by_ip(const char *ip) {
    if (!ip || !ip[0]) return -1;
    for (int i = 0; i < g_device_count; i++) {
        if (strcmp(g_devices[i].ip, ip) == 0) return i;
    }
    return -1;
}

int meter_find_by_mac_or_ip(const char *id) {
    int idx = meter_find_by_mac(id);
    if (idx >= 0) return idx;
    return meter_find_by_ip(id);
}

static bool is_ipv4_str(const char *ip) {
    if (!ip || !ip[0]) return false;
    unsigned int a = 0, b = 0, c = 0, d = 0;
    char extra = 0;
    if (sscanf(ip, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) return false;
    if (a < 1 || a >= 224 || a == 127 || b > 255 || c > 255 || d < 1 || d > 254) return false;
    if (a == 169 && b == 254) return false; /* Reject APIPA / link-local (169.254.0.0/16) */
    return true;
}

static pthread_mutex_t s_save_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t s_fw_lock = PTHREAD_MUTEX_INITIALIZER;

static void sanitize_device_name(char *s) {
    if (!s) return;
    for (; *s; s++) {
        if (*s == '|') *s = '/';
        else if (*s == '\r' || *s == '\n') *s = ' ';
    }
}

static int find_evictable_device(void) {
    int best = -1;
    time_t best_seen = 0;
    for (int i = 0; i < g_device_count; i++) {
        rmeter_device_t *d = &g_devices[i];
        if (d->online || d->quota_bytes > 0 || d->blocked || d->gaming_mode ||
            d->bound_ip[0] || d->tg_chat_id[0] || d->cap_up_kbps > 0 || d->cap_down_kbps > 0) {
            continue;
        }
        if (best < 0 || d->last_seen < best_seen) {
            best = i;
            best_seen = d->last_seen;
        }
    }
    return best;
}

static int ensure_device(const char *mac, const char *ip, const char *hostname, bool authoritative_ip) {
    char m[18];
    norm_mac(mac, m, sizeof(m));
    if (strlen(m) != 17 || strcmp(m, "00:00:00:00:00:00") == 0) return -1;
    /* Reject multicast/broadcast MACs (LSB of first octet == 1) */
    unsigned int b0 = 0;
    if (sscanf(m, "%2x", &b0) == 1 && (b0 & 1U)) return -1;

    int idx = meter_find_by_mac(m);
    if (idx < 0) {
        if (g_device_count >= RMETER_MAX_DEVICES) {
            int ev = find_evictable_device();
            if (ev < 0) return -1;
            g_config.archived_used_bytes += g_devices[ev].up_bytes + g_devices[ev].down_bytes;
            for (int i = ev; i + 1 < g_device_count; i++) {
                g_devices[i] = g_devices[i + 1];
                s_up_rem[i] = s_up_rem[i + 1];
                s_dn_rem[i] = s_dn_rem[i + 1];
            }
            g_device_count--;
            s_up_rem[g_device_count] = 0;
            s_dn_rem[g_device_count] = 0;
        }
        idx = g_device_count++;
        memset(&g_devices[idx], 0, sizeof(rmeter_device_t));
        s_up_rem[idx] = 0;
        s_dn_rem[idx] = 0;
        snprintf(g_devices[idx].mac, sizeof(g_devices[idx].mac), "%s", m);
        if (g_config.unassigned_policy_enabled) {
            g_devices[idx].quota_bytes = g_config.unassigned_quota_bytes;
            g_devices[idx].cap_down_kbps = g_config.unassigned_down_kbps;
            g_devices[idx].cap_up_kbps = g_config.unassigned_up_kbps;
            g_tc_dirty = true;
        }
        g_flash_dirty = true;
    }

    if (g_devices[idx].ip[0] && !is_ipv4_str(g_devices[idx].ip)) {
        g_devices[idx].ip[0] = '\0';
        g_fw_dirty = true;
        g_tc_dirty = true;
    }
    if (is_ipv4_str(ip) && strcmp(g_devices[idx].ip, ip) != 0) {
        bool other_holds_ip = false;
        for (int i = 0; i < g_device_count; i++) {
            if (i != idx && strcmp(g_devices[i].ip, ip) == 0) {
                if (authoritative_ip) {
                    g_devices[i].ip[0] = '\0';
                    g_devices[i].online = false;
                    g_devices[i].connected_at = 0;
                } else {
                    other_holds_ip = true;
                }
            }
        }
        if (!other_holds_ip) {
            snprintf(g_devices[idx].ip, sizeof(g_devices[idx].ip), "%s", ip);
            g_fw_dirty = true;
            g_tc_dirty = true;
        }
    }
    if (hostname && hostname[0] && strcmp(hostname, "*") != 0 && g_devices[idx].name[0] == '\0') {
        snprintf(g_devices[idx].name, sizeof(g_devices[idx].name), "%s", hostname);
        sanitize_device_name(g_devices[idx].name);
    }
    return idx;
}

static void init_default_config(void) {
    memset(&g_config, 0, sizeof(g_config));
    g_config.main_quota_bytes = 0;
    snprintf(g_config.start_date, sizeof(g_config.start_date), "2026-01-01");
    snprintf(g_config.end_date, sizeof(g_config.end_date), "2026-01-31");
    g_config.period_days = 30;
    g_config.gb_standard = 1024;
    g_config.scale_pct = 100;
    g_config.scale_bp = 10000;
    g_config.scale_mode = 0;
    g_config.scale_migrated = 1;
    g_config.auto_reboot_enabled = false;
    g_config.auto_reboot_hour = 4;
    g_config.auto_reboot_min = 0;
    g_config.auto_reboot_tz = 2; /* Egypt UTC+2 */
    g_config.tg_enabled = false;
    g_config.tg_interactive = true;
    snprintf(g_config.tg_thresholds, sizeof(g_config.tg_thresholds), "50,75,90,95,100");
    snprintf(g_config.fw_version, sizeof(g_config.fw_version), "1.1.3-wr740nv4");
    g_config.observer_mode_enabled = false;
    g_config.ota_auto_check_enabled = true;
}

static const char *flash_dir(void) {
    const char *env = getenv("RMETER_FLASH_DIR");
    return (env && env[0]) ? env : "/etc/rmeter";
}

static void flash_path(char *out, size_t sz, const char *name) {
    snprintf(out, sz, "%s/%s", flash_dir(), name);
}

void meter_load_all(void) {
    init_default_config();
    char p_cfg[160], p_alerts[160], p_db[160];
    flash_path(p_cfg, sizeof(p_cfg), "config.conf");
    flash_path(p_alerts, sizeof(p_alerts), "tg_alerts.conf");
    flash_path(p_db, sizeof(p_db), "devices.db");
    bool saw_cfg = false, saw_migrated = false, saw_scale_bp = false;
    FILE *fp = fopen(p_cfg, "r");
    if (fp) {
        saw_cfg = true;
        char line[384];
        while (fgets(line, sizeof(line), fp)) {
            char *nl = strpbrk(line, "\r\n");
            if (nl) *nl = '\0';
            char *eq = strchr(line, '=');
            if (!eq) continue;
            *eq = '\0';
            const char *k = line;
            const char *v = eq + 1;
            if (strcmp(k, "main_quota_bytes") == 0) g_config.main_quota_bytes = strtoull(v, NULL, 10);
            else if (strcmp(k, "archived_used_bytes") == 0) g_config.archived_used_bytes = strtoull(v, NULL, 10);
            else if (strcmp(k, "wan_used_bytes") == 0) g_config.wan_used_bytes = strtoull(v, NULL, 10);
            else if (strcmp(k, "wan_raw_bytes") == 0) g_config.wan_raw_bytes = strtoull(v, NULL, 10);
            else if (strcmp(k, "cal_base_raw") == 0) g_config.cal_base_raw = strtoull(v, NULL, 10);
            else if (strcmp(k, "cal_base_isp") == 0) g_config.cal_base_isp = strtoull(v, NULL, 10);
            else if (strcmp(k, "wan_down_kbps") == 0) g_config.wan_down_kbps = (uint32_t)strtoul(v, NULL, 10);
            else if (strcmp(k, "wan_up_kbps") == 0) g_config.wan_up_kbps = (uint32_t)strtoul(v, NULL, 10);
            else if (strcmp(k, "start_date") == 0) snprintf(g_config.start_date, sizeof(g_config.start_date), "%s", v);
            else if (strcmp(k, "end_date") == 0) snprintf(g_config.end_date, sizeof(g_config.end_date), "%s", v);
            else if (strcmp(k, "period_days") == 0) g_config.period_days = (uint16_t)atoi(v);
            else if (strcmp(k, "gb_standard") == 0) g_config.gb_standard = (uint16_t)atoi(v);
            else if (strcmp(k, "scale_pct") == 0) g_config.scale_pct = (uint16_t)atoi(v);
            else if (strcmp(k, "scale_bp") == 0) { g_config.scale_bp = (uint16_t)atoi(v); saw_scale_bp = true; }
            else if (strcmp(k, "scale_mode") == 0) g_config.scale_mode = (uint8_t)atoi(v);
            else if (strcmp(k, "scale_migrated") == 0) { g_config.scale_migrated = (uint8_t)atoi(v); saw_migrated = true; }
            else if (strcmp(k, "cal_has_base") == 0) g_config.cal_has_base = (uint8_t)atoi(v);
            else if (strcmp(k, "auto_reboot_enabled") == 0) g_config.auto_reboot_enabled = (atoi(v) != 0);
            else if (strcmp(k, "auto_reboot_hour") == 0) g_config.auto_reboot_hour = (uint8_t)atoi(v);
            else if (strcmp(k, "auto_reboot_min") == 0) g_config.auto_reboot_min = (uint8_t)atoi(v);
            else if (strcmp(k, "auto_reboot_tz") == 0) g_config.auto_reboot_tz = (int8_t)atoi(v);
            else if (strcmp(k, "tg_enabled") == 0) g_config.tg_enabled = (atoi(v) != 0);
            else if (strcmp(k, "tg_interactive") == 0) g_config.tg_interactive = (atoi(v) != 0);
            else if (strcmp(k, "tg_token") == 0) snprintf(g_config.tg_token, sizeof(g_config.tg_token), "%s", v);
            else if (strcmp(k, "tg_admin_ids") == 0) snprintf(g_config.tg_admin_ids, sizeof(g_config.tg_admin_ids), "%s", v);
            else if (strcmp(k, "tg_thresholds") == 0) snprintf(g_config.tg_thresholds, sizeof(g_config.tg_thresholds), "%s", v);
            else if (strcmp(k, "main_alert_flags") == 0) g_config.main_alert_flags = (uint16_t)atoi(v);
            else if (strcmp(k, "tg_last_update_id") == 0) g_config.tg_last_update_id = strtoll(v, NULL, 10);
            else if (strcmp(k, "ota_version_url") == 0) snprintf(g_config.ota_version_url, sizeof(g_config.ota_version_url), "%s", v);
            else if (strcmp(k, "observer_mode_enabled") == 0) g_config.observer_mode_enabled = (atoi(v) != 0);
            else if (strcmp(k, "ota_auto_check_enabled") == 0) g_config.ota_auto_check_enabled = (atoi(v) != 0);
            else if (strcmp(k, "unassigned_policy_enabled") == 0) g_config.unassigned_policy_enabled = (atoi(v) != 0);
            else if (strcmp(k, "unassigned_quota_bytes") == 0) g_config.unassigned_quota_bytes = strtoull(v, NULL, 10);
            else if (strcmp(k, "unassigned_down_kbps") == 0) g_config.unassigned_down_kbps = (uint32_t)strtoul(v, NULL, 10);
            else if (strcmp(k, "unassigned_up_kbps") == 0) g_config.unassigned_up_kbps = (uint32_t)strtoul(v, NULL, 10);
            else if (strcmp(k, "daily_ymd") == 0) g_config.daily_ymd = (uint32_t)strtoul(v, NULL, 10);
        }
        fclose(fp);
    }

    fp = fopen(p_alerts, "r");
    if (fp) {
        char line[768];
        while (fgets(line, sizeof(line), fp)) {
            char *nl = strpbrk(line, "\r\n");
            if (nl) *nl = '\0';
            char *eq = strchr(line, '=');
            if (!eq) continue;
            *eq = '\0';
            int idx = atoi(line);
            if (idx < 0 || idx >= RMETER_MAX_THRESHOLDS) continue;
            const char *src = eq + 1;
            char *dst = g_config.tg_alert_msgs[idx];
            size_t j = 0;
            for (size_t i = 0; src[i] && j + 1 < sizeof(g_config.tg_alert_msgs[idx]); i++) {
                if (src[i] == '\\' && src[i + 1] == 'n') {
                    dst[j++] = '\n';
                    i++;
                } else if (src[i] == '\\' && src[i + 1] == '\\') {
                    dst[j++] = '\\';
                    i++;
                } else {
                    dst[j++] = src[i];
                }
            }
            dst[j] = '\0';
        }
        fclose(fp);
    }

    g_device_count = 0;
    fp = fopen(p_db, "r");
    if (fp) {
        char line[512];
        while (fgets(line, sizeof(line), fp) && g_device_count < RMETER_MAX_DEVICES) {
            char *nl = strpbrk(line, "\r\n");
            if (nl) *nl = '\0';
            if (!line[0] || line[0] == '#') continue;

            rmeter_device_t d;
            memset(&d, 0, sizeof(d));
            char *p = line;
            char *fields[16] = {0};
            int nf = 0;
            while (nf < 16) {
                fields[nf++] = p;
                char *sep = strchr(p, '|');
                if (!sep) break;
                *sep = '\0';
                p = sep + 1;
            }
            if (nf < 8) continue;
            norm_mac(fields[0], d.mac, sizeof(d.mac));
            snprintf(d.bound_ip, sizeof(d.bound_ip), "%s", fields[1]);
            if (d.bound_ip[0] && is_ipv4_str(d.bound_ip)) snprintf(d.ip, sizeof(d.ip), "%s", d.bound_ip);
            snprintf(d.name, sizeof(d.name), "%s", fields[2]);
            d.up_bytes = strtoull(fields[3], NULL, 10);
            d.down_bytes = strtoull(fields[4], NULL, 10);
            d.quota_bytes = strtoull(fields[5], NULL, 10);
            d.cap_up_kbps = (uint32_t)strtoul(fields[6], NULL, 10);
            d.cap_down_kbps = (uint32_t)strtoul(fields[7], NULL, 10);
            if (nf > 8) d.blocked = (atoi(fields[8]) != 0);
            if (nf > 9) d.auto_blocked = (atoi(fields[9]) != 0);
            if (nf > 10) d.gaming_mode = (atoi(fields[10]) != 0);
            if (nf > 11) d.alert_flags = (uint16_t)atoi(fields[11]);
            if (nf > 12) snprintf(d.tg_chat_id, sizeof(d.tg_chat_id), "%s", fields[12]);
            if (nf > 13) d.speed_unlocked = (atoi(fields[13]) != 0);
            if (nf > 14) d.today_bytes = strtoull(fields[14], NULL, 10);
            if (nf > 15) d.yday_bytes = strtoull(fields[15], NULL, 10);
            g_devices[g_device_count++] = d;
        }
        fclose(fp);
    }
    if (!saw_scale_bp) {
        g_config.scale_bp = (uint16_t)((g_config.scale_pct ? g_config.scale_pct : 100U) * 100U);
    }
    if (saw_cfg && !saw_migrated) {
        uint64_t old_pct = (g_config.scale_mode == 0 && g_config.scale_pct > 0) ? (uint64_t)g_config.scale_pct : 100ULL;
        if (old_pct != 100ULL) {
            g_config.archived_used_bytes = (g_config.archived_used_bytes * old_pct) / 100ULL;
            for (int i = 0; i < g_device_count; i++) {
                g_devices[i].up_bytes = (g_devices[i].up_bytes * old_pct) / 100ULL;
                g_devices[i].down_bytes = (g_devices[i].down_bytes * old_pct) / 100ULL;
            }
        }
        uint64_t mig_sum = g_config.archived_used_bytes;
        for (int i = 0; i < g_device_count; i++) {
            mig_sum += g_devices[i].up_bytes + g_devices[i].down_bytes;
        }
        if (g_config.wan_used_bytes == 0 && mig_sum > 0) {
            g_config.wan_used_bytes = mig_sum;
        }
        g_config.scale_bp = 10000;
        g_config.scale_pct = 100;
        g_config.scale_mode = 0;
        g_config.scale_migrated = 1;
        g_flash_dirty = true;
    }

    s_last_saved_raw_bytes = g_config.wan_used_bytes;
    for (int i = 0; i < g_device_count; i++) {
        s_last_saved_raw_bytes += g_devices[i].up_bytes + g_devices[i].down_bytes;
    }

    g_tg_quota_count = 0;
    char p_quotas[160];
    flash_path(p_quotas, sizeof(p_quotas), "tg_quotas.conf");
    fp = fopen(p_quotas, "r");
    if (fp) {
        char line[192];
        while (fgets(line, sizeof(line), fp) && g_tg_quota_count < RMETER_MAX_TG_QUOTAS) {
            char *nl = strpbrk(line, "\r\n");
            if (nl) *nl = '\0';
            if (!line[0] || line[0] == '#') continue;
            char *sep1 = strchr(line, '|');
            if (!sep1) continue;
            *sep1 = '\0';
            char *sep2 = strchr(sep1 + 1, '|');
            if (!sep2) continue;
            *sep2 = '\0';
            char *sep3 = strchr(sep2 + 1, '|');
            if (sep3) *sep3 = '\0';
            rmeter_tg_user_quota_t q;
            memset(&q, 0, sizeof(q));
            snprintf(q.chat_id, sizeof(q.chat_id), "%s", line);
            snprintf(q.label, sizeof(q.label), "%s", sep1 + 1);
            q.total_quota_bytes = strtoull(sep2 + 1, NULL, 10);
            if (sep3) q.alert_flags = (uint16_t)strtoul(sep3 + 1, NULL, 10);
            if (q.chat_id[0]) g_tg_quotas[g_tg_quota_count++] = q;
        }
        fclose(fp);
    }

    /* Clean up orphan tg_chat_id references not present in tg_quotas.conf */
    for (int i = 0; i < g_device_count; i++) {
        if (g_devices[i].tg_chat_id[0] != '\0' &&
            meter_find_tg_user_quota(g_devices[i].tg_chat_id) < 0) {
            g_devices[i].tg_chat_id[0] = '\0';
            if (g_config.unassigned_policy_enabled) {
                g_devices[i].quota_bytes = g_config.unassigned_quota_bytes;
                g_devices[i].cap_down_kbps = g_config.unassigned_down_kbps;
                g_devices[i].cap_up_kbps = g_config.unassigned_up_kbps;
                g_devices[i].speed_unlocked = false;
                g_devices[i].alert_flags = 0;
            }
            uint64_t du = meter_scaled_bytes(g_devices[i].up_bytes + g_devices[i].down_bytes);
            if (g_devices[i].quota_bytes > 0 && du >= g_devices[i].quota_bytes) {
                g_devices[i].blocked = true;
                g_devices[i].auto_blocked = true;
            } else if (g_devices[i].auto_blocked) {
                g_devices[i].blocked = false;
                g_devices[i].auto_blocked = false;
            }
            g_flash_dirty = true;
        }
    }
}

static bool commit_tmp_file(FILE *fp, const char *tmp_path, const char *dst_path) {
    if (!fp) return false;
    bool ok = (fflush(fp) == 0 && !ferror(fp));
    if (ok) fsync(fileno(fp));
    if (fclose(fp) != 0) ok = false;
    if (ok && rename(tmp_path, dst_path) != 0) ok = false;
    if (!ok) remove(tmp_path);
    return ok;
}

bool meter_save_all(void) {
    const char *fdir = flash_dir();
    mkdir(fdir, 0755);

    rmeter_config_t *snap_cfg = malloc(sizeof(rmeter_config_t));
    rmeter_device_t *snap_devs = malloc(sizeof(rmeter_device_t) * RMETER_MAX_DEVICES);
    rmeter_tg_user_quota_t *snap_quotas = malloc(sizeof(rmeter_tg_user_quota_t) * RMETER_MAX_TG_QUOTAS);
    if (!snap_cfg || !snap_devs || !snap_quotas) {
        free(snap_cfg);
        free(snap_devs);
        free(snap_quotas);
        return false;
    }

    pthread_mutex_lock(&s_save_lock);
    pthread_mutex_lock(&g_lock);
    *snap_cfg = g_config;
    int snap_cnt = g_device_count;
    if (snap_cnt < 0) snap_cnt = 0;
    if (snap_cnt > RMETER_MAX_DEVICES) snap_cnt = RMETER_MAX_DEVICES;
    uint64_t snap_raw = snap_cfg->wan_used_bytes;
    if (snap_cnt > 0) {
        memcpy(snap_devs, g_devices, sizeof(rmeter_device_t) * (size_t)snap_cnt);
        for (int i = 0; i < snap_cnt; i++) {
            snap_raw += snap_devs[i].up_bytes + snap_devs[i].down_bytes;
        }
    }
    int snap_qcnt = g_tg_quota_count;
    if (snap_qcnt < 0) snap_qcnt = 0;
    if (snap_qcnt > RMETER_MAX_TG_QUOTAS) snap_qcnt = RMETER_MAX_TG_QUOTAS;
    if (snap_qcnt > 0) {
        memcpy(snap_quotas, g_tg_quotas, sizeof(rmeter_tg_user_quota_t) * (size_t)snap_qcnt);
    }
    s_last_saved_raw_bytes = snap_raw;
    g_flash_dirty = false;
    pthread_mutex_unlock(&g_lock);

    static rmeter_config_t s_last_cfg;
    static bool s_has_last_cfg = false;
    static rmeter_tg_user_quota_t s_last_quotas[RMETER_MAX_TG_QUOTAS];
    static int s_last_qcnt = -1;
    bool cfg_changed = !s_has_last_cfg ||
                       memcmp(snap_cfg, &s_last_cfg, offsetof(rmeter_config_t, tg_alert_msgs)) != 0;
    bool alerts_changed = !s_has_last_cfg ||
                          memcmp(snap_cfg->tg_alert_msgs, s_last_cfg.tg_alert_msgs, sizeof(snap_cfg->tg_alert_msgs)) != 0;
    bool quotas_changed = (s_last_qcnt != snap_qcnt) ||
                          (snap_qcnt > 0 && memcmp(snap_quotas, s_last_quotas, sizeof(rmeter_tg_user_quota_t) * (size_t)snap_qcnt) != 0);
    bool any_alert = false;
    for (int i = 0; i < RMETER_MAX_THRESHOLDS; i++) {
        if (snap_cfg->tg_alert_msgs[i][0]) { any_alert = true; break; }
    }

    bool write_err = false;
    FILE *fp = NULL;
    if (cfg_changed) {
        char p_cfg[160], tmp_cfg[176];
        flash_path(p_cfg, sizeof(p_cfg), "config.conf");
        snprintf(tmp_cfg, sizeof(tmp_cfg), "%s.tmp", p_cfg);
        fp = fopen(tmp_cfg, "w");
        if (fp) {
            fprintf(fp, "main_quota_bytes=%llu\n", (unsigned long long)snap_cfg->main_quota_bytes);
            fprintf(fp, "archived_used_bytes=%llu\n", (unsigned long long)snap_cfg->archived_used_bytes);
            fprintf(fp, "wan_used_bytes=%llu\n", (unsigned long long)snap_cfg->wan_used_bytes);
            fprintf(fp, "wan_raw_bytes=%llu\n", (unsigned long long)snap_cfg->wan_raw_bytes);
            fprintf(fp, "cal_base_raw=%llu\n", (unsigned long long)snap_cfg->cal_base_raw);
            fprintf(fp, "cal_base_isp=%llu\n", (unsigned long long)snap_cfg->cal_base_isp);
            fprintf(fp, "wan_down_kbps=%u\n", (unsigned)snap_cfg->wan_down_kbps);
            fprintf(fp, "wan_up_kbps=%u\n", (unsigned)snap_cfg->wan_up_kbps);
            fprintf(fp, "start_date=%s\n", snap_cfg->start_date);
            fprintf(fp, "end_date=%s\n", snap_cfg->end_date);
            fprintf(fp, "period_days=%u\n", (unsigned)snap_cfg->period_days);
            fprintf(fp, "gb_standard=%u\n", (unsigned)snap_cfg->gb_standard);
            fprintf(fp, "scale_pct=%u\n", (unsigned)snap_cfg->scale_pct);
            fprintf(fp, "scale_bp=%u\n", (unsigned)snap_cfg->scale_bp);
            fprintf(fp, "scale_mode=%u\n", (unsigned)snap_cfg->scale_mode);
            fprintf(fp, "scale_migrated=%u\n", (unsigned)snap_cfg->scale_migrated);
            fprintf(fp, "cal_has_base=%u\n", (unsigned)snap_cfg->cal_has_base);
            fprintf(fp, "auto_reboot_enabled=%d\n", snap_cfg->auto_reboot_enabled ? 1 : 0);
            fprintf(fp, "auto_reboot_hour=%u\n", (unsigned)snap_cfg->auto_reboot_hour);
            fprintf(fp, "auto_reboot_min=%u\n", (unsigned)snap_cfg->auto_reboot_min);
            fprintf(fp, "auto_reboot_tz=%d\n", (int)snap_cfg->auto_reboot_tz);
            fprintf(fp, "tg_enabled=%d\n", snap_cfg->tg_enabled ? 1 : 0);
            fprintf(fp, "tg_interactive=%d\n", snap_cfg->tg_interactive ? 1 : 0);
            fprintf(fp, "tg_token=%s\n", snap_cfg->tg_token);
            fprintf(fp, "tg_admin_ids=%s\n", snap_cfg->tg_admin_ids);
            fprintf(fp, "tg_thresholds=%s\n", snap_cfg->tg_thresholds);
            fprintf(fp, "main_alert_flags=%u\n", (unsigned)snap_cfg->main_alert_flags);
            fprintf(fp, "tg_last_update_id=%lld\n", (long long)snap_cfg->tg_last_update_id);
            fprintf(fp, "ota_version_url=%s\n", snap_cfg->ota_version_url);
            fprintf(fp, "observer_mode_enabled=%d\n", snap_cfg->observer_mode_enabled ? 1 : 0);
            fprintf(fp, "ota_auto_check_enabled=%d\n", snap_cfg->ota_auto_check_enabled ? 1 : 0);
            fprintf(fp, "unassigned_policy_enabled=%d\n", snap_cfg->unassigned_policy_enabled ? 1 : 0);
            fprintf(fp, "unassigned_quota_bytes=%llu\n", (unsigned long long)snap_cfg->unassigned_quota_bytes);
            fprintf(fp, "unassigned_down_kbps=%u\n", (unsigned)snap_cfg->unassigned_down_kbps);
            fprintf(fp, "unassigned_up_kbps=%u\n", (unsigned)snap_cfg->unassigned_up_kbps);
            fprintf(fp, "daily_ymd=%u\n", (unsigned)snap_cfg->daily_ymd);
            if (!commit_tmp_file(fp, tmp_cfg, p_cfg)) write_err = true;
        } else {
            write_err = true;
        }
    }

    if (alerts_changed) {
        char p_alerts[160], tmp_alerts[176];
        flash_path(p_alerts, sizeof(p_alerts), "tg_alerts.conf");
        if (!any_alert) {
            remove(p_alerts);
        } else {
            snprintf(tmp_alerts, sizeof(tmp_alerts), "%s.tmp", p_alerts);
            fp = fopen(tmp_alerts, "w");
            if (fp) {
                for (int i = 0; i < RMETER_MAX_THRESHOLDS; i++) {
                    if (!snap_cfg->tg_alert_msgs[i][0]) continue;
                    fprintf(fp, "%d=", i);
                    for (size_t k = 0; snap_cfg->tg_alert_msgs[i][k]; k++) {
                        char c = snap_cfg->tg_alert_msgs[i][k];
                        if (c == '\n') fputs("\\n", fp);
                        else if (c == '\r') continue;
                        else if (c == '\\') fputs("\\\\", fp);
                        else fputc(c, fp);
                    }
                    fputc('\n', fp);
                }
                if (!commit_tmp_file(fp, tmp_alerts, p_alerts)) write_err = true;
            } else {
                write_err = true;
            }
        }
    }

    if (quotas_changed) {
        char p_quotas[160], tmp_quotas[176];
        flash_path(p_quotas, sizeof(p_quotas), "tg_quotas.conf");
        if (snap_qcnt == 0) {
            remove(p_quotas);
        } else {
            snprintf(tmp_quotas, sizeof(tmp_quotas), "%s.tmp", p_quotas);
            fp = fopen(tmp_quotas, "w");
            if (fp) {
                for (int i = 0; i < snap_qcnt; i++) {
                    fprintf(fp, "%s|%s|%llu|%u\n",
                            snap_quotas[i].chat_id,
                            snap_quotas[i].label,
                            (unsigned long long)snap_quotas[i].total_quota_bytes,
                            (unsigned)snap_quotas[i].alert_flags);
                }
                if (!commit_tmp_file(fp, tmp_quotas, p_quotas)) write_err = true;
            } else {
                write_err = true;
            }
        }
    }

    if (!write_err) {
        s_last_cfg = *snap_cfg;
        s_has_last_cfg = true;
        s_last_qcnt = snap_qcnt;
        if (snap_qcnt > 0) memcpy(s_last_quotas, snap_quotas, sizeof(rmeter_tg_user_quota_t) * (size_t)snap_qcnt);
    }

    char p_db[160], tmp_db[176];
    flash_path(p_db, sizeof(p_db), "devices.db");
    snprintf(tmp_db, sizeof(tmp_db), "%s.tmp", p_db);
    fp = fopen(tmp_db, "w");
    if (fp) {
        for (int i = 0; i < snap_cnt; i++) {
            rmeter_device_t *d = &snap_devs[i];
            fprintf(fp, "%s|%s|%s|%llu|%llu|%llu|%u|%u|%d|%d|%d|%u|%s|%d|%llu|%llu\n",
                    d->mac, d->bound_ip, d->name,
                    (unsigned long long)d->up_bytes,
                    (unsigned long long)d->down_bytes,
                    (unsigned long long)d->quota_bytes,
                    (unsigned)d->cap_up_kbps,
                    (unsigned)d->cap_down_kbps,
                    d->blocked ? 1 : 0,
                    d->auto_blocked ? 1 : 0,
                    d->gaming_mode ? 1 : 0,
                    (unsigned)d->alert_flags,
                    d->tg_chat_id,
                    d->speed_unlocked ? 1 : 0,
                    (unsigned long long)d->today_bytes,
                    (unsigned long long)d->yday_bytes);
        }
        if (!commit_tmp_file(fp, tmp_db, p_db)) write_err = true;
    } else {
        write_err = true;
    }

    if (write_err) {
        pthread_mutex_lock(&g_lock);
        g_flash_dirty = true;
        pthread_mutex_unlock(&g_lock);
    }
    pthread_mutex_unlock(&s_save_lock);

    free(snap_cfg);
    free(snap_devs);
    free(snap_quotas);
    return !write_err;
}

static bool read_sys_u64(const char *path, uint64_t *out);
static uint64_t s_wan_ifindex = 0;
static uint64_t s_lan_ifindex = 0;

static void read_if_ipv4(const char *ifname, char *ip_out, size_t ip_sz, char *peer_out, size_t peer_sz) {
    if (ip_out && ip_sz) ip_out[0] = '\0';
    if (peer_out && peer_sz) peer_out[0] = '\0';
    if (!ifname || !ifname[0]) return;
    char cmd[96];
    snprintf(cmd, sizeof(cmd), "ip -4 addr show dev %s 2>/dev/null", ifname);
    FILE *fp = popen(cmd, "r");
    if (!fp) return;
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        char *p = strstr(line, "inet ");
        if (!p) continue;
        p += 5;
        while (*p == ' ') p++;
        char ipbuf[32] = {0};
        if (sscanf(p, "%31[^/ \t\r\n]", ipbuf) == 1 && ip_out && ip_sz) {
            snprintf(ip_out, ip_sz, "%s", ipbuf);
        }
        char *pp = strstr(line, "peer ");
        if (pp && peer_out && peer_sz) {
            pp += 5;
            while (*pp == ' ') pp++;
            char gwbuf[32] = {0};
            if (sscanf(pp, "%31[^/ \t\r\n]", gwbuf) == 1) {
                snprintf(peer_out, peer_sz, "%s", gwbuf);
            }
        }
        break;
    }
    pclose(fp);
}

static void refresh_net_meta(void) {
    FILE *fp = popen("uci -q get network.wan.proto 2>/dev/null", "r");
    if (fp) {
        char pbuf[24] = {0};
        if (fgets(pbuf, sizeof(pbuf), fp)) {
            pbuf[strcspn(pbuf, "\r\n \t")] = '\0';
            if (pbuf[0]) snprintf(s_wan_proto, sizeof(s_wan_proto), "%s", pbuf);
        }
        pclose(fp);
    }

    char peer_gw[24] = {0};
    read_if_ipv4(g_wan_if, s_wan_ip, sizeof(s_wan_ip), peer_gw, sizeof(peer_gw));

    char lan_tmp[24] = {0};
    read_if_ipv4(g_lan_if, lan_tmp, sizeof(lan_tmp), NULL, 0);
    if (lan_tmp[0]) snprintf(s_lan_ip, sizeof(s_lan_ip), "%s", lan_tmp);

    s_wan_gw[0] = '\0';
    fp = popen("ip route show default 2>/dev/null", "r");
    if (fp) {
        char line[256];
        if (fgets(line, sizeof(line), fp)) {
            char *via = strstr(line, " via ");
            if (via) {
                via += 5;
                while (*via == ' ') via++;
                char gw[24] = {0};
                if (sscanf(via, "%23s", gw) == 1) snprintf(s_wan_gw, sizeof(s_wan_gw), "%s", gw);
            }
        }
        pclose(fp);
    }
    if (!s_wan_gw[0] && peer_gw[0]) snprintf(s_wan_gw, sizeof(s_wan_gw), "%s", peer_gw);

    s_pppoe_up = (strncmp(g_wan_if, "pppoe", 5) == 0 && s_wan_ip[0] != '\0');
    update_wan_conn_tracker();
}

void meter_init(void) {
    mkdir("/tmp/rmeter", 0755);
    mkdir("/etc/rmeter", 0755);
    s_wan_init = false;
    s_fast_init = false;
    s_fast_if[0] = '\0';
    s_fast_dn_bps = 0;
    s_fast_up_bps = 0;
    s_last_full_disc = 0;
    g_live_boost_until = 0;
    s_wan_cnt_init = false;
    s_wan_cnt_if[0] = '\0';
    s_wan_rem = 0;
    memset(s_up_rem, 0, sizeof(s_up_rem));
    memset(s_dn_rem, 0, sizeof(s_dn_rem));
    meter_load_all();
    if (g_flash_dirty) {
        meter_save_all();
    }
    fw_detect_wan_if(g_wan_if, sizeof(g_wan_if));
    refresh_net_meta();
    if (s_wan_conn_active) {
        FILE *ufp = popen("ubus -S call network.interface.wan status 2>/dev/null", "r");
        if (ufp) {
            char ubuf[1024] = {0};
            size_t un = fread(ubuf, 1, sizeof(ubuf) - 1, ufp);
            ubuf[un] = '\0';
            pclose(ufp);
            uint64_t up_val = 0;
            if (json_get_u64(ubuf, "uptime", &up_val) && up_val > 0 &&
                s_wan_conn_since.tv_sec > (time_t)up_val) {
                s_wan_conn_since.tv_sec -= (time_t)up_val;
            }
        }
    }
    char p_idx[96];
    snprintf(p_idx, sizeof(p_idx), "/sys/class/net/%s/ifindex", g_wan_if);
    read_sys_u64(p_idx, &s_wan_ifindex);
    snprintf(p_idx, sizeof(p_idx), "/sys/class/net/%s/ifindex", g_lan_if);
    read_sys_u64(p_idx, &s_lan_ifindex);
    fw_init();
    fw_ensure_device_rules(g_devices, g_device_count);
    fw_sync_blocks_and_vip(g_devices, g_device_count);
    fw_apply_tc(g_devices, g_device_count, g_lan_if, g_wan_if, g_config.wan_down_kbps, g_config.wan_up_kbps);
}

static bool read_sys_u64(const char *path, uint64_t *out) {
    FILE *fp = fopen(path, "r");
    if (!fp) return false;
    unsigned long long val = 0;
    bool ok = (fscanf(fp, "%llu", &val) == 1);
    fclose(fp);
    if (ok && out) *out = val;
    return ok;
}

static bool s_iw_ok = false;
static bool s_wifi_seen[RMETER_MAX_DEVICES];
static bool s_lan_neigh_seen[RMETER_MAX_DEVICES];
static time_t s_last_arp_probe[RMETER_MAX_DEVICES];
static time_t s_wifi_left_at[RMETER_MAX_DEVICES];

static void discover_clients(time_t now) {
    bool was_fw = g_fw_dirty, was_tc = g_tc_dirty;
    int prev_cnt = g_device_count;
    char prev_macs[RMETER_MAX_DEVICES][18];
    char prev_ips[RMETER_MAX_DEVICES][16];
    for (int i = 0; i < prev_cnt && i < RMETER_MAX_DEVICES; i++) {
        snprintf(prev_macs[i], sizeof(prev_macs[i]), "%s", g_devices[i].mac);
        snprintf(prev_ips[i], sizeof(prev_ips[i]), "%s", g_devices[i].ip);
    }

    s_iw_ok = false;
    memset(s_wifi_seen, 0, sizeof(s_wifi_seen));
    memset(s_lan_neigh_seen, 0, sizeof(s_lan_neigh_seen));

    /* 1. /tmp/dhcp.leases: expiry mac ip name clientid (metadata/IP only, not live presence) */
    FILE *fp = fopen("/tmp/dhcp.leases", "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            long long exp = 0;
            char mac[32] = {0}, ip[32] = {0}, name[64] = {0};
            if (sscanf(line, "%lld %31s %31s %63s", &exp, mac, ip, name) >= 3) {
                ensure_device(mac, ip, name, false);
            }
        }
        fclose(fp);
    }

    /* 2. ip -4 neigh show dev <lan>: IPv4 only, REACHABLE/PERMANENT count as live */
    bool saw_neigh = false;
    char ncmd[96];
    snprintf(ncmd, sizeof(ncmd), "ip -4 neigh show dev %s 2>/dev/null", g_lan_if);
    FILE *nfp = popen(ncmd, "r");
    if (nfp) {
        char line[256];
        while (fgets(line, sizeof(line), nfp)) {
            char ip[32] = {0}, mac[32] = {0}, state[32] = {0};
            if (sscanf(line, "%31s", ip) != 1 || !is_ipv4_str(ip)) continue;
            char *ll = strstr(line, "lladdr ");
            if (!ll || sscanf(ll + 7, "%31s", mac) != 1 || strlen(mac) != 17 || mac[2] != ':') continue;
            saw_neigh = true;
            char *tok = strrchr(line, ' ');
            while (tok && (tok[1] == '\0' || tok[1] == '\n' || tok[1] == '\r')) {
                *tok = '\0';
                tok = strrchr(line, ' ');
            }
            if (tok) sscanf(tok + 1, "%31s", state);
            bool is_live = (strcmp(state, "REACHABLE") == 0 || strcmp(state, "PERMANENT") == 0);
            int idx = ensure_device(mac, ip, NULL, is_live);
            if (idx >= 0 && is_live) {
                s_lan_neigh_seen[idx] = true;
                if (!g_devices[idx].is_wifi) {
                    if (!g_devices[idx].online || g_devices[idx].connected_at == 0) g_devices[idx].connected_at = now;
                    g_devices[idx].last_seen = now;
                }
            }
        }
        pclose(nfp);
    }

    /* Fallback to /proc/net/arp only if ip neigh produced no entries */
    if (!saw_neigh) {
        fp = fopen("/proc/net/arp", "r");
        if (fp) {
            char line[256];
            if (!fgets(line, sizeof(line), fp)) { fclose(fp); fp = NULL; } /* skip header */
            while (fp && fgets(line, sizeof(line), fp)) {
                char ip[32] = {0}, hw[16] = {0}, flags[16] = {0}, mac[32] = {0}, mask[16] = {0}, dev[32] = {0};
                if (sscanf(line, "%31s %15s %15s %31s %15s %31s", ip, hw, flags, mac, mask, dev) == 6) {
                    if (strcmp(dev, g_lan_if) == 0 && strcmp(flags, "0x0") != 0 && is_ipv4_str(ip)) {
                        int idx = ensure_device(mac, ip, NULL, true);
                        if (idx >= 0) {
                            s_lan_neigh_seen[idx] = true;
                            if (!g_devices[idx].is_wifi) {
                                if (!g_devices[idx].online || g_devices[idx].connected_at == 0) g_devices[idx].connected_at = now;
                                g_devices[idx].last_seen = now;
                            }
                        }
                    }
                }
            }
            if (fp) fclose(fp);
        }
    }

    /* 3. iwinfo assoclist for active Wi-Fi clients */
    FILE *iw = popen("iwinfo wlan0 assoclist 2>/dev/null", "r");
    if (iw) {
        s_iw_ok = true;
        char line[256];
        while (fgets(line, sizeof(line), iw)) {
            char mac[32] = {0};
            if (sscanf(line, "%17s", mac) == 1 && strlen(mac) == 17 && mac[2] == ':') {
                int idx = ensure_device(mac, NULL, NULL, false);
                if (idx >= 0) {
                    g_devices[idx].is_wifi = true;
                    s_wifi_seen[idx] = true;
                    s_wifi_left_at[idx] = 0;
                    if (!g_devices[idx].online || g_devices[idx].connected_at == 0) g_devices[idx].connected_at = now;
                    g_devices[idx].last_seen = now;
                }
            }
        }
        pclose(iw);
    }

    /* Suppress transient intra-tick dirty flags if final MAC/IP table did not actually change */
    if (!was_fw || !was_tc) {
        bool changed = (g_device_count != prev_cnt);
        for (int i = 0; !changed && i < g_device_count && i < RMETER_MAX_DEVICES; i++) {
            if (strcmp(g_devices[i].mac, prev_macs[i]) != 0 ||
                strcmp(g_devices[i].ip, prev_ips[i]) != 0) {
                changed = true;
            }
        }
        if (!changed) {
            g_fw_dirty = was_fw;
            g_tc_dirty = was_tc;
        }
    }

    if (now - s_last_wifi_meta >= 15) {
        s_last_wifi_meta = now;
        FILE *iwi = popen("iwinfo wlan0 info 2>/dev/null", "r");
        if (iwi) {
            char line[256];
            bool saw_any = false;
            while (fgets(line, sizeof(line), iwi)) {
                saw_any = true;
                char *q = strstr(line, "ESSID: \"");
                if (q) {
                    q += 8;
                    char *eq = strchr(q, '"');
                    if (eq) {
                        size_t len = (size_t)(eq - q);
                        if (len >= sizeof(s_wifi_ssid)) len = sizeof(s_wifi_ssid) - 1;
                        memcpy(s_wifi_ssid, q, len);
                        s_wifi_ssid[len] = '\0';
                    }
                }
                char *ch = strstr(line, "Channel: ");
                if (ch) {
                    int cnum = 0;
                    if (sscanf(ch + 9, "%d", &cnum) == 1 && cnum > 0) {
                        snprintf(s_wifi_chan, sizeof(s_wifi_chan), "%d", cnum);
                    }
                }
                char *tp = strstr(line, "Tx-Power:");
                if (tp) {
                    int txp = 0;
                    if (sscanf(tp + 9, "%d", &txp) == 1) s_wifi_txpower_dbm = txp;
                }
                char *sg = strstr(line, "Signal:");
                if (sg) {
                    int sig = 0;
                    if (sscanf(sg + 7, "%d", &sig) == 1) s_wifi_signal_dbm = sig;
                }
            }
            s_wifi_disabled = !saw_any;
            pclose(iwi);
        }
    }
}

static void check_daily_rollover_locked(time_t now) {
    time_t local_t = now + (time_t)g_config.auto_reboot_tz * 3600;
    struct tm tm_val;
    if (!gmtime_r(&local_t, &tm_val) || tm_val.tm_year + 1900 < 2024) return;
    uint32_t cur_ymd = (uint32_t)((tm_val.tm_year + 1900) * 10000 +
                                  (tm_val.tm_mon + 1) * 100 + tm_val.tm_mday);
    if (g_config.daily_ymd == 0) {
        g_config.daily_ymd = cur_ymd;
        g_flash_dirty = true;
        return;
    }
    if (cur_ymd > g_config.daily_ymd) {
        time_t prev_t = local_t - 86400;
        struct tm tm_yday;
        uint32_t yday_ymd = 0;
        if (gmtime_r(&prev_t, &tm_yday)) {
            yday_ymd = (uint32_t)((tm_yday.tm_year + 1900) * 10000 +
                                  (tm_yday.tm_mon + 1) * 100 + tm_yday.tm_mday);
        }
        bool is_consecutive = (yday_ymd != 0 && g_config.daily_ymd == yday_ymd);
        for (int i = 0; i < g_device_count; i++) {
            g_devices[i].yday_bytes = is_consecutive ? g_devices[i].today_bytes : 0;
            g_devices[i].today_bytes = 0;
        }
        g_config.daily_ymd = cur_ymd;
        g_flash_dirty = true;
    }
}

void meter_check_daily_rollover(time_t now) {
    pthread_mutex_lock(&g_lock);
    check_daily_rollover_locked(now);
    pthread_mutex_unlock(&g_lock);
}

void meter_tick(double dt_sec) {
    if (dt_sec <= 0.05) dt_sec = 1.0;
    time_t now = time(NULL);

    pthread_mutex_lock(&g_lock);
    check_daily_rollover_locked(now);

    /* During 2s Live Boost ticks, throttle heavy ip-neigh/iwinfo scans to once every 5s */
    if (g_live_boost_until <= now || s_last_full_disc == 0 || (now - s_last_full_disc) >= 5) {
        s_last_full_disc = now;
        discover_clients(now);
    }
    fw_ensure_device_rules(g_devices, g_device_count);

    /* Snapshot previous per-device bytes */
    uint64_t prev_up[RMETER_MAX_DEVICES];
    uint64_t prev_down[RMETER_MAX_DEVICES];
    for (int i = 0; i < g_device_count; i++) {
        prev_up[i] = g_devices[i].up_bytes;
        prev_down[i] = g_devices[i].down_bytes;
    }

    uint64_t ipt_now_ns = monotonic_ns();
    fw_read_counters(g_devices, g_device_count, g_lan_if, g_wan_if);
    double ipt_dt = (s_prev_ipt_ns > 0 && ipt_now_ns > s_prev_ipt_ns)
                        ? ((double)(ipt_now_ns - s_prev_ipt_ns) / 1e9)
                        : dt_sec;
    if (ipt_dt < 0.05) ipt_dt = 0.05;
    s_prev_ipt_ns = ipt_now_ns;

    uint64_t total_raw_bytes = 0;
    uint64_t prev_dev_sum = 0;
    for (int i = 0; i < g_device_count; i++) {
        uint64_t raw_du = (g_devices[i].up_bytes >= prev_up[i]) ? (g_devices[i].up_bytes - prev_up[i]) : 0;
        uint64_t raw_dd = (g_devices[i].down_bytes >= prev_down[i]) ? (g_devices[i].down_bytes - prev_down[i]) : 0;
        prev_dev_sum += prev_up[i] + prev_down[i];

        uint64_t scaled_du = scale_delta_bp(raw_du, &s_up_rem[i]);
        uint64_t scaled_dd = scale_delta_bp(raw_dd, &s_dn_rem[i]);
        g_devices[i].up_bytes = prev_up[i] + scaled_du;
        g_devices[i].down_bytes = prev_down[i] + scaled_dd;
        g_devices[i].today_bytes += scaled_du + scaled_dd;
        total_raw_bytes += g_devices[i].up_bytes + g_devices[i].down_bytes;

        uint64_t spd_du = g_devices[i].has_tc_up ? g_devices[i].tc_delta_up : raw_du;
        uint64_t spd_dd = g_devices[i].has_tc_down ? g_devices[i].tc_delta_down : raw_dd;
        uint32_t inst_up = calc_clamped_bps(spd_du, ipt_dt);
        uint32_t inst_dn = calc_clamped_bps(spd_dd, ipt_dt);

        g_devices[i].cur_up_bps = smooth_bps(g_devices[i].cur_up_bps, inst_up);
        g_devices[i].cur_down_bps = smooth_bps(g_devices[i].cur_down_bps, inst_dn);
        if (g_devices[i].gaming_mode && g_devices[i].vip_until > 0 && now >= g_devices[i].vip_until) {
            g_devices[i].gaming_mode = false;
            g_devices[i].vip_until = 0;
            g_fw_dirty = true;
            g_tc_dirty = true;
            g_flash_dirty = true;
        }

        if (g_devices[i].is_wifi && s_iw_ok && !s_wifi_seen[i]) {
            /* Device left wlan0: keep instant-offline on disconnect, but allow transition
             * to LAN/downstream-AP if traffic or REACHABLE neigh appears afterward. */
            if (s_wifi_left_at[i] == 0) s_wifi_left_at[i] = now;
            bool roamed_traffic = (raw_du > 0 || raw_dd > 0) && (now > s_wifi_left_at[i]);
            bool roamed_neigh = s_lan_neigh_seen[i] && ((now - s_wifi_left_at[i]) >= 5);
            if (roamed_traffic || roamed_neigh) {
                g_devices[i].is_wifi = false;
                s_wifi_left_at[i] = 0;
                if (!g_devices[i].online || g_devices[i].connected_at == 0) g_devices[i].connected_at = now;
                g_devices[i].last_seen = now;
            }
        } else if ((raw_du > 0 || raw_dd > 0)) {
            if (!g_devices[i].online || g_devices[i].connected_at == 0) g_devices[i].connected_at = now;
            g_devices[i].last_seen = now;
        }
        if (g_devices[i].is_wifi && s_iw_ok) {
            g_devices[i].online = s_wifi_seen[i];
        } else {
            if (g_devices[i].online && g_devices[i].ip[0] &&
                (now - g_devices[i].last_seen) >= 8 && (now - s_last_arp_probe[i]) >= 20) {
                s_last_arp_probe[i] = now;
                char pcmd[96];
                snprintf(pcmd, sizeof(pcmd), "ping -c 1 -W 1 %s >/dev/null 2>&1 &", g_devices[i].ip);
                if (system(pcmd) != 0) {}
            }
            g_devices[i].online = (g_devices[i].last_seen > 0 && (now - g_devices[i].last_seen) <= 10);
        }
        if (!g_devices[i].online) {
            g_devices[i].connected_at = 0;
            g_devices[i].cur_up_bps = 0;
            g_devices[i].cur_down_bps = 0;
        }

        /* Enforce per-device quota auto-block ONLY for unlinked devices */
        if (g_devices[i].tg_chat_id[0] == '\0') {
            if (g_devices[i].quota_bytes > 0) {
                uint64_t used = meter_scaled_bytes(g_devices[i].up_bytes + g_devices[i].down_bytes);
                if (used >= g_devices[i].quota_bytes && !g_devices[i].blocked) {
                    g_devices[i].blocked = true;
                    g_devices[i].auto_blocked = true;
                    g_fw_dirty = true;
                    g_tc_dirty = true;
                    g_flash_dirty = true;
                } else if (used < g_devices[i].quota_bytes && g_devices[i].auto_blocked) {
                    g_devices[i].blocked = false;
                    g_devices[i].auto_blocked = false;
                    g_fw_dirty = true;
                    g_tc_dirty = true;
                    g_flash_dirty = true;
                }
            } else if (g_devices[i].auto_blocked) {
                g_devices[i].blocked = false;
                g_devices[i].auto_blocked = false;
                g_fw_dirty = true;
                g_tc_dirty = true;
                g_flash_dirty = true;
            }
        }
    }

    /* Enforce shared per-user quota auto-block across all linked devices */
    {
        uint64_t user_used[RMETER_MAX_TG_QUOTAS];
        int dev_qidx[RMETER_MAX_DEVICES];
        memset(user_used, 0, sizeof(user_used));
        for (int i = 0; i < g_device_count; i++) {
            if (g_devices[i].tg_chat_id[0] != '\0') {
                int qi = meter_find_tg_user_quota(g_devices[i].tg_chat_id);
                dev_qidx[i] = qi;
                if (qi >= 0) {
                    user_used[qi] += meter_scaled_bytes(g_devices[i].up_bytes + g_devices[i].down_bytes);
                }
            } else {
                dev_qidx[i] = -1;
            }
        }
        for (int i = 0; i < g_device_count; i++) {
            if (g_devices[i].tg_chat_id[0] == '\0') continue;
            int qi = dev_qidx[i];
            uint64_t lim = (qi >= 0) ? g_tg_quotas[qi].total_quota_bytes : 0;
            uint64_t u_used = (qi >= 0) ? user_used[qi] : 0;
            if (lim > 0 && u_used >= lim) {
                if (!g_devices[i].blocked) {
                    g_devices[i].blocked = true;
                    g_devices[i].auto_blocked = true;
                    g_fw_dirty = true;
                    g_tc_dirty = true;
                    g_flash_dirty = true;
                }
            } else if (g_devices[i].auto_blocked) {
                g_devices[i].blocked = false;
                g_devices[i].auto_blocked = false;
                g_fw_dirty = true;
                g_tc_dirty = true;
                g_flash_dirty = true;
            }
        }
    }

    /* Total WAN speed & true WAN byte accumulation measured directly from WAN sysfs */
    char p_rx[96], p_tx[96];
    snprintf(p_rx, sizeof(p_rx), "/sys/class/net/%s/statistics/rx_bytes", g_wan_if);
    snprintf(p_tx, sizeof(p_tx), "/sys/class/net/%s/statistics/tx_bytes", g_wan_if);
    uint64_t rx = 0, tx = 0;
    if (read_sys_u64(p_rx, &rx) && read_sys_u64(p_tx, &tx)) {
        uint64_t wan_now_ns = monotonic_ns();
        if (s_wan_init && rx >= s_prev_wan_rx && tx >= s_prev_wan_tx && s_prev_wan_ns > 0 && wan_now_ns > s_prev_wan_ns) {
            double wan_dt = (double)(wan_now_ns - s_prev_wan_ns) / 1e9;
            if (wan_dt < 0.05) wan_dt = 0.05;
            uint32_t inst_dn = calc_clamped_bps(rx - s_prev_wan_rx, wan_dt);
            uint32_t inst_up = calc_clamped_bps(tx - s_prev_wan_tx, wan_dt);
            g_total_down_bps = smooth_bps(g_total_down_bps, inst_dn);
            g_total_up_bps   = smooth_bps(g_total_up_bps, inst_up);
        }
        s_prev_wan_rx = rx;
        s_prev_wan_tx = tx;
        s_prev_wan_ns = wan_now_ns;
        s_wan_init = true;

        if (!s_wan_cnt_init || strcmp(g_wan_if, s_wan_cnt_if) != 0) {
            snprintf(s_wan_cnt_if, sizeof(s_wan_cnt_if), "%s", g_wan_if);
            s_prev_wan_cnt_rx = rx;
            s_prev_wan_cnt_tx = tx;
            s_wan_cnt_init = true;
            if (g_config.wan_used_bytes == 0 && !g_config.cal_has_base) {
                uint64_t seed = g_config.archived_used_bytes + prev_dev_sum;
                if (seed > 0) g_config.wan_used_bytes = seed;
            }
        } else {
            uint64_t d_rx = (rx >= s_prev_wan_cnt_rx) ? (rx - s_prev_wan_cnt_rx) : rx;
            uint64_t d_tx = (tx >= s_prev_wan_cnt_tx) ? (tx - s_prev_wan_cnt_tx) : tx;
            s_prev_wan_cnt_rx = rx;
            s_prev_wan_cnt_tx = tx;
            if (d_rx + d_tx > 0) {
                if (g_config.wan_used_bytes == 0 && !g_config.cal_has_base) {
                    uint64_t seed = g_config.archived_used_bytes + prev_dev_sum;
                    if (seed > 0) g_config.wan_used_bytes = seed;
                }
                uint64_t d_wan = d_rx + d_tx;
                g_config.wan_raw_bytes += d_wan;
                g_config.wan_used_bytes += scale_delta_bp(d_wan, &s_wan_rem);
            }
        }
    }

    /* Mark flash dirty periodically as traffic accumulates so sudden power loss loses <= 10 min */
    total_raw_bytes += g_config.wan_used_bytes;
    if (total_raw_bytes < s_last_saved_raw_bytes) {
        s_last_saved_raw_bytes = total_raw_bytes;
    } else if (total_raw_bytes - s_last_saved_raw_bytes >= 1048576ULL) {
        s_last_saved_raw_bytes = total_raw_bytes;
        g_flash_dirty = true;
    }

    static time_t s_last_hook_check = 0;
    if (now - s_last_hook_check >= 15) {
        s_last_hook_check = now;
        if (fw_check_hooks()) {
            g_fw_dirty = true;
            g_tc_dirty = true;
        }
        /* Re-detect WAN interface & ifindex (handles PPPoE dial-up / reconnect) */
        char cur_wan[32] = {0};
        fw_detect_wan_if(cur_wan, sizeof(cur_wan));
        char p_idx[96];
        snprintf(p_idx, sizeof(p_idx), "/sys/class/net/%s/ifindex", cur_wan);
        uint64_t cur_idx = 0;
        if (cur_wan[0] && read_sys_u64(p_idx, &cur_idx)) {
            if (strcmp(cur_wan, g_wan_if) != 0) {
                snprintf(g_wan_if, sizeof(g_wan_if), "%s", cur_wan);
                s_wan_init = false;
                s_wan_ifindex = cur_idx;
                g_tc_dirty = true;
            } else if (cur_idx != s_wan_ifindex) {
                s_wan_ifindex = cur_idx;
                g_tc_dirty = true;
            }
        }
        /* Re-detect LAN bridge ifindex */
        snprintf(p_idx, sizeof(p_idx), "/sys/class/net/%s/ifindex", g_lan_if);
        uint64_t cur_lan_idx = 0;
        if (g_lan_if[0] && read_sys_u64(p_idx, &cur_lan_idx) && cur_lan_idx != s_lan_ifindex) {
            s_lan_ifindex = cur_lan_idx;
            g_tc_dirty = true;
        }
        refresh_net_meta();
    }

    /* Instant self-healing (with 15s cooldown) if kernel TC HTB class disappeared (zero shell forks) */
    static time_t s_last_tc_heal = 0;
    if (!g_tc_dirty && (now - s_last_tc_heal >= 15)) {
        for (int i = 0; i < g_device_count; i++) {
            if (g_devices[i].blocked || !is_ipv4_str(g_devices[i].ip)) continue;
            bool need_dl = (!g_devices[i].speed_unlocked && g_devices[i].cap_down_kbps > 0) || g_devices[i].gaming_mode;
            bool need_ul = (!g_devices[i].speed_unlocked && g_devices[i].cap_up_kbps > 0) || g_devices[i].gaming_mode;
            if ((need_dl && !g_devices[i].has_tc_down) || (need_ul && !g_devices[i].has_tc_up)) {
                s_last_tc_heal = now;
                g_tc_dirty = true;
                break;
            }
        }
    }

    bool do_fw = g_fw_dirty;
    bool do_tc = g_tc_dirty;
    g_fw_dirty = false;
    g_tc_dirty = false;

    rmeter_device_t fw_snap[RMETER_MAX_DEVICES];
    int fw_cnt = 0;
    char lan_if_snap[32] = {0}, wan_if_snap[32] = {0};
    uint32_t wan_dl_snap = 0, wan_ul_snap = 0;
    if (do_fw || do_tc) {
        fw_cnt = g_device_count;
        if (fw_cnt > 0) memcpy(fw_snap, g_devices, sizeof(rmeter_device_t) * (size_t)fw_cnt);
        snprintf(lan_if_snap, sizeof(lan_if_snap), "%s", g_lan_if);
        snprintf(wan_if_snap, sizeof(wan_if_snap), "%s", g_wan_if);
        wan_dl_snap = g_config.wan_down_kbps;
        wan_ul_snap = g_config.wan_up_kbps;
    }

    pthread_mutex_unlock(&g_lock);

    if (do_fw || do_tc) {
        pthread_mutex_lock(&s_fw_lock);
        if (do_fw) fw_sync_blocks_and_vip(fw_snap, fw_cnt);
        if (do_tc) fw_apply_tc(fw_snap, fw_cnt, lan_if_snap, wan_if_snap, wan_dl_snap, wan_ul_snap);
        pthread_mutex_unlock(&s_fw_lock);
    }
}

static void read_sys_stats(unsigned long *uptime_s, unsigned long *ram_total_kb, unsigned long *ram_free_kb,
                           double *cpu_load, int *cpu_pct, unsigned long *flash_total_kb, unsigned long *flash_free_kb) {
    static unsigned long long s_prev_tot = 0, s_prev_idl = 0;
    static int s_last_pct = 0;
    *uptime_s = 0;
    *ram_total_kb = 0;
    *ram_free_kb = 0;
    *cpu_load = 0.0;
    *cpu_pct = s_last_pct;
    *flash_total_kb = 0;
    *flash_free_kb = 0;

    FILE *fp = fopen("/proc/stat", "r");
    if (fp) {
        char sline[160];
        if (fgets(sline, sizeof(sline), fp)) {
            unsigned long long u = 0, n = 0, s = 0, id = 0, io = 0, ir = 0, si = 0, st = 0;
            if (sscanf(sline, "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
                       &u, &n, &s, &id, &io, &ir, &si, &st) >= 4) {
                unsigned long long idl = id + io;
                unsigned long long tot = u + n + s + id + io + ir + si + st;
                if (s_prev_tot == 0 || tot < s_prev_tot) {
                    s_prev_tot = tot;
                    s_prev_idl = idl;
                } else {
                    unsigned long long dt = tot - s_prev_tot;
                    if (dt >= 25) {
                        unsigned long long di = (idl >= s_prev_idl) ? (idl - s_prev_idl) : 0;
                        unsigned long long busy = (dt > di) ? (dt - di) : 0;
                        int pct = (int)((busy * 100ULL + dt / 2ULL) / dt);
                        if (pct < 0) pct = 0;
                        if (pct > 100) pct = 100;
                        s_last_pct = pct;
                        *cpu_pct = pct;
                        s_prev_tot = tot;
                        s_prev_idl = idl;
                    }
                }
            }
        }
        fclose(fp);
    }

    fp = fopen("/proc/uptime", "r");
    if (fp) {
        double up = 0;
        if (fscanf(fp, "%lf", &up) == 1) *uptime_s = (unsigned long)up;
        fclose(fp);
    }
    fp = fopen("/proc/loadavg", "r");
    if (fp) {
        double l1 = 0.0;
        if (fscanf(fp, "%lf", &l1) == 1 && l1 >= 0.0) *cpu_load = l1;
        fclose(fp);
    }
    fp = fopen("/proc/meminfo", "r");
    if (fp) {
        char line[128];
        unsigned long mfree = 0, mbuf = 0, mcache = 0;
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "MemTotal:", 9) == 0) sscanf(line + 9, "%lu", ram_total_kb);
            else if (strncmp(line, "MemFree:", 8) == 0) sscanf(line + 8, "%lu", &mfree);
            else if (strncmp(line, "Buffers:", 8) == 0) sscanf(line + 8, "%lu", &mbuf);
            else if (strncmp(line, "Cached:", 7) == 0) sscanf(line + 7, "%lu", &mcache);
        }
        *ram_free_kb = mfree + mbuf + mcache;
        fclose(fp);
        /* Gentle pagecache reclaim before kswapd0 thrashes on 32MB devices */
        static time_t s_last_drop_cache = 0;
        time_t now_dc = time(NULL);
        if (mfree > 0 && mfree < 2048 && (now_dc - s_last_drop_cache) >= 60) {
            s_last_drop_cache = now_dc;
            sync();
            FILE *dc = fopen("/proc/sys/vm/drop_caches", "w");
            if (dc) {
                fputs("1\n", dc);
                fclose(dc);
            }
        }
    }
    struct statvfs vfs;
    if (statvfs("/overlay", &vfs) == 0 || statvfs("/", &vfs) == 0) {
        *flash_total_kb = (unsigned long)(((uint64_t)vfs.f_blocks * vfs.f_frsize) / 1024ULL);
        *flash_free_kb = (unsigned long)(((uint64_t)vfs.f_bavail * vfs.f_frsize) / 1024ULL);
    }
}

void meter_fast_tick(void) {
    char wan_if[32];
    int tz_h = 2;
    uint32_t fb_dn = 0, fb_up = 0;
    pthread_mutex_lock(&g_lock);
    snprintf(wan_if, sizeof(wan_if), "%s", g_wan_if);
    tz_h = g_config.auto_reboot_tz;
    fb_dn = g_total_down_bps;
    fb_up = g_total_up_bps;
    pthread_mutex_unlock(&g_lock);

    char p_rx[96], p_tx[96];
    snprintf(p_rx, sizeof(p_rx), "/sys/class/net/%s/statistics/rx_bytes", wan_if);
    snprintf(p_tx, sizeof(p_tx), "/sys/class/net/%s/statistics/tx_bytes", wan_if);
    uint64_t rx = 0, tx = 0;
    if (wan_if[0] && read_sys_u64(p_rx, &rx) && read_sys_u64(p_tx, &tx)) {
        uint64_t now_ns = monotonic_ns();
        if (!s_fast_init || strcmp(wan_if, s_fast_if) != 0 || rx < s_fast_rx || tx < s_fast_tx) {
            snprintf(s_fast_if, sizeof(s_fast_if), "%s", wan_if);
            s_fast_rx = rx;
            s_fast_tx = tx;
            s_fast_ns = now_ns;
            s_fast_dn_bps = fb_dn;
            s_fast_up_bps = fb_up;
            s_fast_init = true;
        } else if (now_ns > s_fast_ns) {
            double dt = (double)(now_ns - s_fast_ns) / 1e9;
            if (dt >= 0.25) {
                uint32_t idn = calc_clamped_bps(rx - s_fast_rx, dt);
                uint32_t iup = calc_clamped_bps(tx - s_fast_tx, dt);
                s_fast_dn_bps = (idn == 0 && s_fast_dn_bps < 8000)
                                    ? 0
                                    : (uint32_t)(((uint64_t)s_fast_dn_bps * 3ULL + (uint64_t)idn * 7ULL) / 10ULL);
                s_fast_up_bps = (iup == 0 && s_fast_up_bps < 8000)
                                    ? 0
                                    : (uint32_t)(((uint64_t)s_fast_up_bps * 3ULL + (uint64_t)iup * 7ULL) / 10ULL);
                s_fast_rx = rx;
                s_fast_tx = tx;
                s_fast_ns = now_ns;
            }
        }
    } else {
        s_fast_dn_bps = fb_dn;
        s_fast_up_bps = fb_up;
    }

    unsigned long up_s = 0, ram_tot = 0, ram_free = 0, fl_tot = 0, fl_free = 0;
    double cpu_load = 0.0;
    int cpu_pct = 0;
    read_sys_stats(&up_s, &ram_tot, &ram_free, &cpu_load, &cpu_pct, &fl_tot, &fl_free);
    time_t now = time(NULL);
    bool time_ok = false;
    char rtime_str[32] = "";
    time_t local_t = now + (time_t)tz_h * 3600;
    struct tm tm_val;
    if (gmtime_r(&local_t, &tm_val) && tm_val.tm_year + 1900 >= 2024) {
        time_ok = true;
        snprintf(rtime_str, sizeof(rtime_str), "%04d-%02d-%02d %02d:%02d:%02d",
                 tm_val.tm_year + 1900, tm_val.tm_mon + 1, tm_val.tm_mday,
                 tm_val.tm_hour, tm_val.tm_min, tm_val.tm_sec);
    }

    char tmp[128];
    snprintf(tmp, sizeof(tmp), "%s.tmp", RMETER_FAST_RAM);
    FILE *fp = fopen(tmp, "w");
    if (fp) {
        fprintf(fp,
                "{\"ok\":true,\"up\":%lu,\"wan_up\":%lu,\"dn_bps\":%u,\"up_bps\":%u,"
                "\"cpu_pct\":%d,\"cpu_load\":%.2f,\"ram_tot\":%lu,\"ram_free\":%lu,"
                "\"fl_tot\":%lu,\"fl_free\":%lu,\"live\":%s,\"time_ok\":%s,\"rtime\":\"%s\"}\n",
                up_s, get_wan_uptime_s(), (unsigned)s_fast_dn_bps, (unsigned)s_fast_up_bps,
                cpu_pct, cpu_load, ram_tot, ram_free, fl_tot, fl_free,
                (g_live_boost_until > now) ? "true" : "false",
                time_ok ? "true" : "false", rtime_str);
        fclose(fp);
        rename(tmp, RMETER_FAST_RAM);
    }
}

void meter_write_ram_json(void) {
    unsigned long uptime_s = 0, ram_tot = 0, ram_free = 0, flash_tot = 0, flash_free = 0;
    double cpu_load = 0.0;
    int cpu_pct = 0;
    read_sys_stats(&uptime_s, &ram_tot, &ram_free, &cpu_load, &cpu_pct, &flash_tot, &flash_free);
    time_t now = time(NULL);

    char tmp[128];
    snprintf(tmp, sizeof(tmp), "%s.tmp", RMETER_STATE_RAM);

    pthread_mutex_lock(&g_lock);
    FILE *fp = fopen(tmp, "w");
    if (fp) {
        uint64_t total_used = meter_total_used_bytes();
        char esc_tok[192], esc_ids[320], esc_thr[96], esc_ota[384], esc_ssid[128];
        json_escape(g_config.tg_token, esc_tok, sizeof(esc_tok));
        json_escape(g_config.tg_admin_ids, esc_ids, sizeof(esc_ids));
        json_escape(g_config.tg_thresholds, esc_thr, sizeof(esc_thr));
        json_escape(g_config.ota_version_url, esc_ota, sizeof(esc_ota));
        json_escape(s_wifi_ssid, esc_ssid, sizeof(esc_ssid));

        int wifi_clients = 0;
        for (int i = 0; i < g_device_count; i++) {
            if (g_devices[i].online && g_devices[i].is_wifi) wifi_clients++;
        }

        char rtime_str[72] = "غير متزامن";
        bool time_synced = false;
        time_t local_t = now + (time_t)g_config.auto_reboot_tz * 3600;
        struct tm tm_val;
        if (gmtime_r(&local_t, &tm_val) && tm_val.tm_year + 1900 >= 2024) {
            time_synced = true;
            snprintf(rtime_str, sizeof(rtime_str), "%04d-%02d-%02d %02d:%02d:%02d",
                     tm_val.tm_year + 1900, tm_val.tm_mon + 1, tm_val.tm_mday,
                     tm_val.tm_hour, tm_val.tm_min, tm_val.tm_sec);
        }

        char np_name[32] = "", np_time[16] = "";
        int np_rem = -1;
        fazakkir_get_next_prayer(now, np_name, sizeof(np_name), np_time, sizeof(np_time), &np_rem);

        fprintf(fp, "{\n");
        fprintf(fp, "  \"fw_version\": \"%s\",\n", g_config.fw_version);
        fprintf(fp, "  \"next_prayer_name\": \"%s\",\n", np_name);
        fprintf(fp, "  \"next_prayer_time\": \"%s\",\n", np_time);
        fprintf(fp, "  \"next_prayer_rem_min\": %d,\n", np_rem);
        fprintf(fp, "  \"wan_if\": \"%s\",\n", g_wan_if);
        fprintf(fp, "  \"wan_proto\": \"%s\",\n", s_wan_proto);
        fprintf(fp, "  \"wan_ip\": \"%s\",\n", s_wan_ip);
        fprintf(fp, "  \"wan_gw\": \"%s\",\n", s_wan_gw);
        fprintf(fp, "  \"lan_ip\": \"%s\",\n", s_lan_ip);
        fprintf(fp, "  \"pppoe_up\": %s,\n", s_pppoe_up ? "true" : "false");
        fprintf(fp, "  \"uptime_s\": %lu,\n", uptime_s);
        fprintf(fp, "  \"wan_uptime_s\": %lu,\n", get_wan_uptime_s());
        fprintf(fp, "  \"ram_total_kb\": %lu,\n", ram_tot);
        fprintf(fp, "  \"ram_free_kb\": %lu,\n", ram_free);
        fprintf(fp, "  \"cpu_load\": %.2f,\n", cpu_load);
        fprintf(fp, "  \"cpu_pct\": %d,\n", cpu_pct);
        fprintf(fp, "  \"live_boost\": %s,\n", (g_live_boost_until > now) ? "true" : "false");
        fprintf(fp, "  \"flash_total_kb\": %lu,\n", flash_tot);
        fprintf(fp, "  \"flash_free_kb\": %lu,\n", flash_free);
        fprintf(fp, "  \"observer_mode\": %s,\n", g_config.observer_mode_enabled ? "true" : "false");
        fprintf(fp, "  \"ota_auto_check\": %s,\n", g_config.ota_auto_check_enabled ? "true" : "false");
        fprintf(fp, "  \"unassigned_policy_enabled\": %s,\n", g_config.unassigned_policy_enabled ? "true" : "false");
        fprintf(fp, "  \"unassigned_quota_bytes\": %llu,\n", (unsigned long long)g_config.unassigned_quota_bytes);
        fprintf(fp, "  \"unassigned_down_kbps\": %u,\n", (unsigned)g_config.unassigned_down_kbps);
        fprintf(fp, "  \"unassigned_up_kbps\": %u,\n", (unsigned)g_config.unassigned_up_kbps);
        fprintf(fp, "  \"time_synced\": %s,\n", time_synced ? "true" : "false");
        fprintf(fp, "  \"router_time\": \"%s\",\n", rtime_str);
        fprintf(fp, "  \"wifi_ssid\": \"%s\",\n", esc_ssid);
        fprintf(fp, "  \"wifi_channel\": \"%s\",\n", s_wifi_chan);
        fprintf(fp, "  \"wifi_disabled\": %s,\n", s_wifi_disabled ? "true" : "false");
        fprintf(fp, "  \"wifi_txpower_dbm\": %d,\n", s_wifi_txpower_dbm);
        fprintf(fp, "  \"wifi_signal_dbm\": %d,\n", s_wifi_signal_dbm);
        fprintf(fp, "  \"wifi_clients\": %d,\n", wifi_clients);
        fprintf(fp, "  \"total_up_bps\": %u,\n", (unsigned)g_total_up_bps);
        fprintf(fp, "  \"total_down_bps\": %u,\n", (unsigned)g_total_down_bps);
        fprintf(fp, "  \"total_used_bytes\": %llu,\n", (unsigned long long)total_used);
        fprintf(fp, "  \"main_quota_bytes\": %llu,\n", (unsigned long long)g_config.main_quota_bytes);
        fprintf(fp, "  \"start_date\": \"%s\",\n", g_config.start_date);
        fprintf(fp, "  \"end_date\": \"%s\",\n", g_config.end_date);
        fprintf(fp, "  \"period_days\": %u,\n", (unsigned)g_config.period_days);
        fprintf(fp, "  \"gb_standard\": %u,\n", (unsigned)g_config.gb_standard);
        fprintf(fp, "  \"scale_pct\": %u,\n", (unsigned)g_config.scale_pct);
        fprintf(fp, "  \"scale_bp\": %u,\n", (unsigned)eff_scale_bp());
        fprintf(fp, "  \"scale_mode\": %u,\n", (unsigned)g_config.scale_mode);
        fprintf(fp, "  \"wan_raw_bytes\": %llu,\n", (unsigned long long)g_config.wan_raw_bytes);
        fprintf(fp, "  \"cal_base_raw\": %llu,\n", (unsigned long long)g_config.cal_base_raw);
        fprintf(fp, "  \"cal_has_base\": %s,\n", g_config.cal_has_base ? "true" : "false");
        fprintf(fp, "  \"wan_down_kbps\": %u,\n", (unsigned)g_config.wan_down_kbps);
        fprintf(fp, "  \"wan_up_kbps\": %u,\n", (unsigned)g_config.wan_up_kbps);
        fprintf(fp, "  \"auto_reboot_enabled\": %s,\n", g_config.auto_reboot_enabled ? "true" : "false");
        fprintf(fp, "  \"auto_reboot_hour\": %u,\n", (unsigned)g_config.auto_reboot_hour);
        fprintf(fp, "  \"auto_reboot_min\": %u,\n", (unsigned)g_config.auto_reboot_min);
        fprintf(fp, "  \"auto_reboot_tz\": %d,\n", (int)g_config.auto_reboot_tz);
        fprintf(fp, "  \"reboot_countdown_s\": %d,\n", (int)g_reboot_countdown);
        fprintf(fp, "  \"tg_enabled\": %s,\n", g_config.tg_enabled ? "true" : "false");
        fprintf(fp, "  \"tg_interactive\": %s,\n", g_config.tg_interactive ? "true" : "false");
        fprintf(fp, "  \"tg_has_token\": %s,\n", g_config.tg_token[0] ? "true" : "false");
        fprintf(fp, "  \"tg_token\": \"%s\",\n", esc_tok);
        fprintf(fp, "  \"tg_admin_ids\": \"%s\",\n", esc_ids);
        fprintf(fp, "  \"tg_thresholds\": \"%s\",\n", esc_thr);
        fprintf(fp, "  \"ota_version_url\": \"%s\",\n", esc_ota);
        fprintf(fp, "  \"tg_alert_msgs\": [");
        for (int a = 0; a < RMETER_MAX_THRESHOLDS; a++) {
            char esc_msg[512];
            json_escape(g_config.tg_alert_msgs[a], esc_msg, sizeof(esc_msg));
            fprintf(fp, "\"%s\"%s", esc_msg, (a + 1 < RMETER_MAX_THRESHOLDS) ? "," : "");
        }
        fprintf(fp, "],\n");
        fprintf(fp, "  \"tg_user_quotas\": [");
        for (int q = 0; q < g_tg_quota_count; q++) {
            char ec[64], el[96];
            json_escape(g_tg_quotas[q].chat_id, ec, sizeof(ec));
            json_escape(g_tg_quotas[q].label, el, sizeof(el));
            fprintf(fp, "{\"chat_id\":\"%s\",\"label\":\"%s\",\"total_quota_bytes\":%llu}%s",
                    ec, el, (unsigned long long)g_tg_quotas[q].total_quota_bytes,
                    (q + 1 < g_tg_quota_count) ? "," : "");
        }
        fprintf(fp, "],\n");
        fprintf(fp, "  \"devices\": [\n");

        for (int i = 0; i < g_device_count; i++) {
            rmeter_device_t *d = &g_devices[i];
            char esc_name[128], esc_chat[64];
            json_escape(d->name, esc_name, sizeof(esc_name));
            json_escape(d->tg_chat_id, esc_chat, sizeof(esc_chat));
            uint64_t su = meter_scaled_bytes(d->up_bytes);
            uint64_t sd = meter_scaled_bytes(d->down_bytes);
            long long conn_s = (d->online && d->connected_at > 0 && now >= d->connected_at) ? (long long)(now - d->connected_at) : 0;

            fprintf(fp,
                    "    {\"mac\":\"%s\",\"ip\":\"%s\",\"bound_ip\":\"%s\",\"name\":\"%s\","
                    "\"up_bytes\":%llu,\"down_bytes\":%llu,\"today_bytes\":%llu,\"yday_bytes\":%llu,\"quota_bytes\":%llu,"
                    "\"cap_up_kbps\":%u,\"cap_down_kbps\":%u,"
                    "\"cur_up_bps\":%u,\"cur_down_bps\":%u,"
                    "\"online\":%s,\"blocked\":%s,\"auto_blocked\":%s,\"gaming_mode\":%s,\"speed_unlocked\":%s,\"is_wifi\":%s,"
                    "\"connected_s\":%lld,\"tg_chat_id\":\"%s\",\"last_seen\":%lld}%s\n",
                    d->mac, d->ip, d->bound_ip, esc_name,
                    (unsigned long long)su, (unsigned long long)sd,
                    (unsigned long long)d->today_bytes, (unsigned long long)d->yday_bytes,
                    (unsigned long long)d->quota_bytes,
                    (unsigned)d->cap_up_kbps, (unsigned)d->cap_down_kbps,
                    (unsigned)d->cur_up_bps, (unsigned)d->cur_down_bps,
                    d->online ? "true" : "false",
                    d->blocked ? "true" : "false",
                    d->auto_blocked ? "true" : "false",
                    d->gaming_mode ? "true" : "false",
                    d->speed_unlocked ? "true" : "false",
                    d->is_wifi ? "true" : "false",
                    conn_s, esc_chat, (long long)d->last_seen,
                    (i + 1 < g_device_count) ? "," : "");
        }
        fprintf(fp, "  ]\n}\n");
        fclose(fp);
        rename(tmp, RMETER_STATE_RAM);
    }
    pthread_mutex_unlock(&g_lock);
}

bool meter_set_device_blocked(const char *mac, bool blocked, bool is_auto) {
    pthread_mutex_lock(&g_lock);
    int idx = meter_find_by_mac_or_ip(mac);
    if (idx < 0) { pthread_mutex_unlock(&g_lock); return false; }
    g_devices[idx].blocked = blocked;
    g_devices[idx].auto_blocked = blocked ? is_auto : false;
    g_fw_dirty = true;
    g_tc_dirty = true;
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
    return true;
}

bool meter_set_device_gaming(const char *mac, bool gaming) {
    pthread_mutex_lock(&g_lock);
    int idx = meter_find_by_mac_or_ip(mac);
    if (idx < 0) { pthread_mutex_unlock(&g_lock); return false; }
    g_devices[idx].gaming_mode = gaming;
    g_devices[idx].vip_until = 0;
    g_fw_dirty = true;
    g_tc_dirty = true;
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
    return true;
}

bool meter_set_device_quota(const char *mac, uint64_t quota_bytes) {
    pthread_mutex_lock(&g_lock);
    int idx = meter_find_by_mac_or_ip(mac);
    if (idx < 0) { pthread_mutex_unlock(&g_lock); return false; }
    g_devices[idx].quota_bytes = quota_bytes;
    g_devices[idx].alert_flags = 0;
    if (g_devices[idx].tg_chat_id[0] == '\0') {
        if (quota_bytes == 0 || meter_scaled_bytes(g_devices[idx].up_bytes + g_devices[idx].down_bytes) < quota_bytes) {
            if (g_devices[idx].auto_blocked) {
                g_devices[idx].blocked = false;
                g_devices[idx].auto_blocked = false;
                g_fw_dirty = true;
                g_tc_dirty = true;
            }
        }
    }
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
    return true;
}

bool meter_add_device_quota(const char *mac, int64_t add_bytes) {
    pthread_mutex_lock(&g_lock);
    int idx = meter_find_by_mac_or_ip(mac);
    if (idx < 0) { pthread_mutex_unlock(&g_lock); return false; }
    int64_t q = (int64_t)g_devices[idx].quota_bytes + add_bytes;
    if (q < 0) q = 0;
    g_devices[idx].quota_bytes = (uint64_t)q;
    g_devices[idx].alert_flags = 0;
    if (g_devices[idx].tg_chat_id[0] == '\0') {
        uint64_t used = meter_scaled_bytes(g_devices[idx].up_bytes + g_devices[idx].down_bytes);
        if (g_devices[idx].quota_bytes == 0 || used < g_devices[idx].quota_bytes) {
            if (g_devices[idx].auto_blocked || add_bytes > 0) {
                g_devices[idx].blocked = false;
                g_devices[idx].auto_blocked = false;
                g_fw_dirty = true;
                g_tc_dirty = true;
            }
        }
    }
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
    return true;
}

bool meter_set_device_speed_cap(const char *mac, uint32_t up_kbps, uint32_t down_kbps) {
    pthread_mutex_lock(&g_lock);
    int idx = meter_find_by_mac_or_ip(mac);
    if (idx < 0) { pthread_mutex_unlock(&g_lock); return false; }
    if (g_devices[idx].cap_up_kbps != up_kbps || g_devices[idx].cap_down_kbps != down_kbps) {
        g_devices[idx].cap_up_kbps = up_kbps;
        g_devices[idx].cap_down_kbps = down_kbps;
        g_devices[idx].speed_unlocked = false;
        g_tc_dirty = true;
        g_flash_dirty = true;
    }
    pthread_mutex_unlock(&g_lock);
    return true;
}

bool meter_set_device_speed_unlocked(const char *mac, bool unlocked) {
    pthread_mutex_lock(&g_lock);
    int idx = meter_find_by_mac_or_ip(mac);
    if (idx < 0) { pthread_mutex_unlock(&g_lock); return false; }
    g_devices[idx].speed_unlocked = unlocked;
    g_tc_dirty = true;
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
    return true;
}

bool meter_set_device_name(const char *mac, const char *name) {
    pthread_mutex_lock(&g_lock);
    int idx = meter_find_by_mac_or_ip(mac);
    if (idx < 0) { pthread_mutex_unlock(&g_lock); return false; }
    snprintf(g_devices[idx].name, sizeof(g_devices[idx].name), "%s", name ? name : "");
    sanitize_device_name(g_devices[idx].name);
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
    return true;
}

bool meter_set_device_binding(const char *mac, const char *bound_ip) {
    pthread_mutex_lock(&g_lock);
    int idx = meter_find_by_mac_or_ip(mac);
    if (idx < 0) { pthread_mutex_unlock(&g_lock); return false; }
    snprintf(g_devices[idx].bound_ip, sizeof(g_devices[idx].bound_ip), "%s", bound_ip ? bound_ip : "");
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
    return true;
}

static void sync_alert_flags_for_quota(uint16_t *flags, uint64_t used, uint64_t limit) {
    if (!flags) return;
    if (limit == 0) {
        *flags = 0;
        return;
    }
    uint32_t pct = (uint32_t)((used * 100ULL) / limit);
    char buf[64];
    snprintf(buf, sizeof(buf), "%s", g_config.tg_thresholds);
    char *save = NULL;
    char *tok = strtok_r(buf, ",; ", &save);
    int t = 0;
    while (tok && t < RMETER_MAX_THRESHOLDS) {
        int v = atoi(tok);
        if (v > 0 && v <= 100) {
            if (pct < (uint32_t)v) {
                *flags &= (uint16_t)~(1U << t);
            }
            t++;
        }
        tok = strtok_r(NULL, ",; ", &save);
    }
}

uint64_t meter_get_tg_user_used_bytes_locked(const char *chat_id) {
    if (!chat_id || !chat_id[0]) return 0;
    uint64_t sum = 0;
    for (int i = 0; i < g_device_count; i++) {
        if (strcmp(g_devices[i].tg_chat_id, chat_id) == 0) {
            sum += meter_scaled_bytes(g_devices[i].up_bytes + g_devices[i].down_bytes);
        }
    }
    return sum;
}

static void sync_tg_user_enforcement_locked(const char *chat_id) {
    if (!chat_id || !chat_id[0]) return;
    int qi = meter_find_tg_user_quota(chat_id);
    uint64_t lim = (qi >= 0) ? g_tg_quotas[qi].total_quota_bytes : 0;
    uint64_t used = meter_get_tg_user_used_bytes_locked(chat_id);
    if (qi >= 0) {
        sync_alert_flags_for_quota(&g_tg_quotas[qi].alert_flags, used, lim);
    }
    for (int i = 0; i < g_device_count; i++) {
        if (strcmp(g_devices[i].tg_chat_id, chat_id) != 0) continue;
        if (lim > 0 && used >= lim) {
            if (!g_devices[i].blocked) {
                g_devices[i].blocked = true;
                g_devices[i].auto_blocked = true;
                g_fw_dirty = true;
                g_tc_dirty = true;
            }
        } else if (g_devices[i].auto_blocked) {
            g_devices[i].blocked = false;
            g_devices[i].auto_blocked = false;
            g_fw_dirty = true;
            g_tc_dirty = true;
        }
    }
}

static void apply_unassigned_policy_to_device_locked(rmeter_device_t *d) {
    if (!d) return;
    if (g_config.unassigned_policy_enabled) {
        d->quota_bytes = g_config.unassigned_quota_bytes;
        d->cap_down_kbps = g_config.unassigned_down_kbps;
        d->cap_up_kbps = g_config.unassigned_up_kbps;
        d->speed_unlocked = false;
        d->alert_flags = 0;
        g_tc_dirty = true;
    }
    uint64_t du = meter_scaled_bytes(d->up_bytes + d->down_bytes);
    if (d->quota_bytes > 0 && du >= d->quota_bytes) {
        if (!d->blocked) {
            d->blocked = true;
            d->auto_blocked = true;
            g_fw_dirty = true;
            g_tc_dirty = true;
        }
    } else if (d->auto_blocked) {
        d->blocked = false;
        d->auto_blocked = false;
        g_fw_dirty = true;
        g_tc_dirty = true;
    }
}

bool meter_set_device_telegram(const char *mac, const char *chat_id) {
    pthread_mutex_lock(&g_lock);
    int idx = meter_find_by_mac_or_ip(mac);
    if (idx < 0) { pthread_mutex_unlock(&g_lock); return false; }
    const char *cid = chat_id ? chat_id : "";
    if (cid[0] && meter_find_tg_user_quota(cid) < 0) {
        pthread_mutex_unlock(&g_lock);
        return false;
    }
    char old_cid[RMETER_MAX_CHAT_ID];
    snprintf(old_cid, sizeof(old_cid), "%s", g_devices[idx].tg_chat_id);
    snprintf(g_devices[idx].tg_chat_id, sizeof(g_devices[idx].tg_chat_id), "%s", cid);
    if (old_cid[0] && strcmp(old_cid, cid) != 0) {
        sync_tg_user_enforcement_locked(old_cid);
    }
    if (g_devices[idx].tg_chat_id[0]) {
        sync_tg_user_enforcement_locked(g_devices[idx].tg_chat_id);
    } else if (old_cid[0]) {
        apply_unassigned_policy_to_device_locked(&g_devices[idx]);
    }
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
    return true;
}

int meter_find_tg_user_quota(const char *chat_id) {
    if (!chat_id || !chat_id[0]) return -1;
    for (int i = 0; i < g_tg_quota_count; i++) {
        if (strcmp(g_tg_quotas[i].chat_id, chat_id) == 0) return i;
    }
    return -1;
}

bool meter_set_tg_user_quota(const char *chat_id, const char *label, uint64_t total_bytes) {
    if (!chat_id || !chat_id[0]) return false;
    pthread_mutex_lock(&g_lock);
    int idx = meter_find_tg_user_quota(chat_id);
    if (idx < 0) {
        if (g_tg_quota_count >= RMETER_MAX_TG_QUOTAS) {
            pthread_mutex_unlock(&g_lock);
            return false;
        }
        idx = g_tg_quota_count++;
        memset(&g_tg_quotas[idx], 0, sizeof(g_tg_quotas[idx]));
        snprintf(g_tg_quotas[idx].chat_id, sizeof(g_tg_quotas[idx].chat_id), "%s", chat_id);
        sanitize_device_name(g_tg_quotas[idx].chat_id);
    }
    if (label) {
        snprintf(g_tg_quotas[idx].label, sizeof(g_tg_quotas[idx].label), "%s", label);
        sanitize_device_name(g_tg_quotas[idx].label);
    }
    g_tg_quotas[idx].total_quota_bytes = total_bytes;
    sync_tg_user_enforcement_locked(g_tg_quotas[idx].chat_id);
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
    return true;
}

bool meter_add_tg_user_quota(const char *chat_id, uint64_t add_bytes, uint64_t *new_total_out) {
    if (new_total_out) *new_total_out = 0;
    if (!chat_id || !chat_id[0] || add_bytes == 0) return false;
    pthread_mutex_lock(&g_lock);
    int idx = meter_find_tg_user_quota(chat_id);
    if (idx < 0) {
        if (g_tg_quota_count >= RMETER_MAX_TG_QUOTAS) {
            pthread_mutex_unlock(&g_lock);
            return false;
        }
        idx = g_tg_quota_count++;
        memset(&g_tg_quotas[idx], 0, sizeof(g_tg_quotas[idx]));
        snprintf(g_tg_quotas[idx].chat_id, sizeof(g_tg_quotas[idx].chat_id), "%s", chat_id);
        sanitize_device_name(g_tg_quotas[idx].chat_id);
    }
    if (UINT64_MAX - g_tg_quotas[idx].total_quota_bytes < add_bytes) {
        g_tg_quotas[idx].total_quota_bytes = UINT64_MAX;
    } else {
        g_tg_quotas[idx].total_quota_bytes += add_bytes;
    }
    if (new_total_out) *new_total_out = g_tg_quotas[idx].total_quota_bytes;
    sync_tg_user_enforcement_locked(g_tg_quotas[idx].chat_id);
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
    return true;
}

bool meter_delete_tg_user_quota(const char *chat_id) {
    if (!chat_id || !chat_id[0]) return false;
    pthread_mutex_lock(&g_lock);
    int idx = meter_find_tg_user_quota(chat_id);
    if (idx < 0) {
        pthread_mutex_unlock(&g_lock);
        return false;
    }
    char cid_copy[RMETER_MAX_CHAT_ID];
    snprintf(cid_copy, sizeof(cid_copy), "%s", g_tg_quotas[idx].chat_id);
    for (int i = idx; i + 1 < g_tg_quota_count; i++) {
        g_tg_quotas[i] = g_tg_quotas[i + 1];
    }
    g_tg_quota_count--;
    for (int i = 0; i < g_device_count; i++) {
        if (strcmp(g_devices[i].tg_chat_id, cid_copy) == 0) {
            g_devices[i].tg_chat_id[0] = '\0';
            apply_unassigned_policy_to_device_locked(&g_devices[i]);
        }
    }
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
    return true;
}

bool meter_user_set_device_vip(const char *chat_id, const char *mac, uint32_t minutes) {
    if (!chat_id || !chat_id[0] || !mac || !mac[0]) return false;
    pthread_mutex_lock(&g_lock);
    int idx = meter_find_by_mac_or_ip(mac);
    if (idx < 0 || strcmp(g_devices[idx].tg_chat_id, chat_id) != 0) {
        pthread_mutex_unlock(&g_lock);
        return false;
    }
    if (minutes == 0) {
        g_devices[idx].gaming_mode = false;
        g_devices[idx].vip_until = 0;
    } else {
        g_devices[idx].gaming_mode = true;
        g_devices[idx].vip_until = time(NULL) + (time_t)minutes * 60;
    }
    g_fw_dirty = true;
    g_tc_dirty = true;
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
    return true;
}

int meter_apply_unassigned_policy_to_existing(void) {
    int cnt = 0;
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < g_device_count; i++) {
        rmeter_device_t *d = &g_devices[i];
        if (d->tg_chat_id[0] == '\0' && d->quota_bytes == 0 && d->cap_down_kbps == 0 && d->cap_up_kbps == 0) {
            d->quota_bytes = g_config.unassigned_quota_bytes;
            d->cap_down_kbps = g_config.unassigned_down_kbps;
            d->cap_up_kbps = g_config.unassigned_up_kbps;
            cnt++;
        }
    }
    if (cnt > 0) {
        g_tc_dirty = true;
        g_flash_dirty = true;
    }
    pthread_mutex_unlock(&g_lock);
    return cnt;
}

bool meter_reset_device_usage(const char *mac) {
    pthread_mutex_lock(&g_lock);
    int idx = meter_find_by_mac_or_ip(mac);
    if (idx < 0) { pthread_mutex_unlock(&g_lock); return false; }
    g_devices[idx].up_bytes = 0;
    g_devices[idx].down_bytes = 0;
    s_up_rem[idx] = 0;
    s_dn_rem[idx] = 0;
    g_devices[idx].alert_flags = 0;
    if (g_devices[idx].tg_chat_id[0]) {
        sync_tg_user_enforcement_locked(g_devices[idx].tg_chat_id);
    } else if (g_devices[idx].auto_blocked) {
        g_devices[idx].blocked = false;
        g_devices[idx].auto_blocked = false;
        g_fw_dirty = true;
        g_tc_dirty = true;
    }
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
    return true;
}

bool meter_delete_device(const char *mac) {
    pthread_mutex_lock(&g_lock);
    int idx = meter_find_by_mac_or_ip(mac);
    if (idx < 0) { pthread_mutex_unlock(&g_lock); return false; }
    char old_cid[RMETER_MAX_CHAT_ID];
    snprintf(old_cid, sizeof(old_cid), "%s", g_devices[idx].tg_chat_id);
    g_config.archived_used_bytes += g_devices[idx].up_bytes + g_devices[idx].down_bytes;
    for (int i = idx; i + 1 < g_device_count; i++) {
        g_devices[i] = g_devices[i + 1];
        s_up_rem[i] = s_up_rem[i + 1];
        s_dn_rem[i] = s_dn_rem[i + 1];
    }
    g_device_count--;
    s_up_rem[g_device_count] = 0;
    s_dn_rem[g_device_count] = 0;
    if (old_cid[0]) sync_tg_user_enforcement_locked(old_cid);
    g_fw_dirty = true;
    g_tc_dirty = true;
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
    return true;
}

void meter_reset_all_usage(void) {
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < g_device_count; i++) {
        g_devices[i].up_bytes = 0;
        g_devices[i].down_bytes = 0;
        g_devices[i].alert_flags = 0;
        if (g_devices[i].auto_blocked) {
            g_devices[i].blocked = false;
            g_devices[i].auto_blocked = false;
            g_fw_dirty = true;
            g_tc_dirty = true;
        }
    }
    for (int q = 0; q < g_tg_quota_count; q++) {
        g_tg_quotas[q].alert_flags = 0;
    }
    memset(s_up_rem, 0, sizeof(s_up_rem));
    memset(s_dn_rem, 0, sizeof(s_dn_rem));
    s_wan_rem = 0;
    g_config.archived_used_bytes = 0;
    g_config.wan_used_bytes = 0;
    g_config.wan_raw_bytes = 0;
    g_config.cal_base_raw = 0;
    g_config.cal_base_isp = 0;
    g_config.cal_has_base = 0;
    g_config.main_alert_flags = 0;
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
}

void meter_set_scale_bp(uint16_t bp, uint8_t mode, uint16_t gb_std) {
    pthread_mutex_lock(&g_lock);
    if ((gb_std == 1000 || gb_std == 1024) && gb_std != g_config.gb_standard) {
        g_config.gb_standard = gb_std;
        g_config.cal_has_base = 0;
    }
    if (bp >= 5000 && bp <= 20000) {
        g_config.scale_bp = bp;
        g_config.scale_pct = (uint16_t)((bp + 50U) / 100U);
    }
    g_config.scale_mode = mode ? 1 : 0;
    g_config.scale_migrated = 1;
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
}

bool meter_sync_isp_usage(uint64_t val_bytes, bool is_remaining, bool auto_cal,
                          uint16_t *out_new_bp, bool *out_auto_applied,
                          char *msg_out, size_t msg_sz) {
    if (out_new_bp) *out_new_bp = 10000;
    if (out_auto_applied) *out_auto_applied = false;
    if (msg_out && msg_sz) msg_out[0] = '\0';

    pthread_mutex_lock(&g_lock);
    uint64_t isp_used = val_bytes;
    if (is_remaining) {
        if (g_config.main_quota_bytes == 0) {
            pthread_mutex_unlock(&g_lock);
            if (msg_out && msg_sz) snprintf(msg_out, msg_sz, "حدد إجمالي الباقة الرئيسية أولاً للمطابقة بالمتبقي");
            return false;
        }
        if (val_bytes > g_config.main_quota_bytes) {
            pthread_mutex_unlock(&g_lock);
            if (msg_out && msg_sz) snprintf(msg_out, msg_sz, "قيمة المتبقي أكبر من إجمالي الباقة الرئيسية");
            return false;
        }
        isp_used = g_config.main_quota_bytes - val_bytes;
    }

    const uint64_t MIN_CAL_RAW = 100ULL * 1000ULL * 1000ULL; /* 100 MB minimum span */
    const uint64_t TYPO_RAW    = 5ULL * 1000ULL * 1000ULL;   /* 5 MB immediate typo-fix window */
    bool applied = false;
    int skip_reason = 0; /* 0=first_ref, 1=need_100mb, 2=isp_unchanged, 3=new_cycle, 4=out_of_range, 5=auto_off */
    uint64_t d_raw = 0;
    uint64_t cbp = 0;

    if (!g_config.cal_has_base || g_config.wan_raw_bytes < g_config.cal_base_raw) {
        skip_reason = 0;
        g_config.cal_base_raw = g_config.wan_raw_bytes;
        g_config.cal_base_isp = isp_used;
        g_config.cal_has_base = 1;
    } else if (isp_used < g_config.cal_base_isp) {
        d_raw = g_config.wan_raw_bytes - g_config.cal_base_raw;
        skip_reason = (d_raw < TYPO_RAW) ? 0 : 3;
        g_config.cal_base_raw = g_config.wan_raw_bytes;
        g_config.cal_base_isp = isp_used;
    } else {
        d_raw = g_config.wan_raw_bytes - g_config.cal_base_raw;
        if (d_raw < MIN_CAL_RAW) {
            if (d_raw < TYPO_RAW) {
                g_config.cal_base_raw = g_config.wan_raw_bytes;
                g_config.cal_base_isp = isp_used;
            }
            /* Keep paired (cal_base_raw, cal_base_isp) intact until >= 100 MB accumulates */
            skip_reason = 1;
        } else if (isp_used == g_config.cal_base_isp) {
            /* Router pulled >= 100 MB, but ISP app counter has not refreshed yet -> keep baseline intact */
            skip_reason = 2;
        } else {
            uint64_t d_isp = isp_used - g_config.cal_base_isp;
            cbp = (d_isp * 10000ULL + d_raw / 2ULL) / d_raw;
            if (!auto_cal) {
                skip_reason = 5;
                g_config.cal_base_raw = g_config.wan_raw_bytes;
                g_config.cal_base_isp = isp_used;
            } else if (cbp >= 5000ULL && cbp <= 20000ULL) {
                g_config.scale_bp = (uint16_t)cbp;
                g_config.scale_pct = (uint16_t)((cbp + 50ULL) / 100ULL);
                g_config.scale_mode = 0;
                applied = true;
                g_config.cal_base_raw = g_config.wan_raw_bytes;
                g_config.cal_base_isp = isp_used;
            } else {
                skip_reason = 4;
                if (cbp > 20000ULL || d_raw >= 2000ULL * 1000ULL * 1000ULL) {
                    g_config.cal_base_raw = g_config.wan_raw_bytes;
                    g_config.cal_base_isp = isp_used;
                }
            }
        }
    }

    if (isp_used < g_config.wan_used_bytes) {
        g_config.main_alert_flags = 0;
    }
    g_config.wan_used_bytes = isp_used;
    s_wan_rem = 0;
    g_config.scale_migrated = 1;
    g_flash_dirty = true;

    uint16_t cur_bp = eff_scale_bp();
    if (out_new_bp) *out_new_bp = cur_bp;
    if (out_auto_applied) *out_auto_applied = applied;
    if (msg_out && msg_sz) {
        if (applied) {
            snprintf(msg_out, msg_sz, "تمت المطابقة وتحديث نسبة المعايرة تلقائياً: %.2f%%", (double)cur_bp / 100.0);
        } else if (skip_reason == 1) {
            snprintf(msg_out, msg_sz, "تمت مطابقة الجيجات (سُحب %.1f MB منذ آخر مرجع — يلزم 100MB لتحديث النسبة تلقائياً)", (double)d_raw / 1e6);
        } else if (skip_reason == 2) {
            snprintf(msg_out, msg_sz, "تمت مطابقة الجيجات (لم تتغير النسبة لأن قراءة تطبيق الشركة لم تتحرك بعد — المرجع محفوظ)");
        } else if (skip_reason == 3) {
            snprintf(msg_out, msg_sz, "تمت مطابقة الجيجات وتحديث نقطة المرجع للدورة الجديدة (بعد 100MB+ ستُحسب النسبة)");
        } else if (skip_reason == 4) {
            snprintf(msg_out, msg_sz, "تمت مطابقة الجيجات (لم تتغير النسبة لأن فرق الشركة %.0f%% خارج النطاق المسموح 50%%-200%%)", (double)cbp / 100.0);
        } else if (skip_reason == 5) {
            snprintf(msg_out, msg_sz, "تمت مطابقة الاستهلاك بنجاح (تحديث النسبة التلقائي غير مفعل)");
        } else {
            snprintf(msg_out, msg_sz, "تمت مطابقة الاستهلاك وحفظ نقطة المرجع — بعد سحب 100MB+ ستُحسب النسبة تلقائياً");
        }
    }
    pthread_mutex_unlock(&g_lock);
    return true;
}

void meter_set_tg_alert_msg(int slot, const char *msg) {
    if (slot < 0 || slot >= RMETER_MAX_THRESHOLDS) return;
    pthread_mutex_lock(&g_lock);
    snprintf(g_config.tg_alert_msgs[slot], sizeof(g_config.tg_alert_msgs[slot]), "%s", msg ? msg : "");
    g_flash_dirty = true;
    pthread_mutex_unlock(&g_lock);
}

void meter_fmt_bytes_short(uint64_t b, char *out, size_t sz) {
    double std = (g_config.gb_standard == 1000) ? 1000.0 : 1024.0;
    double mb = (double)b / (std * std);
    double gb = mb / std;
    if (gb >= 1.0) snprintf(out, sz, "%.2f GB", gb);
    else snprintf(out, sz, "%.1f MB", mb);
}

void meter_format_alert_template(const char *tmpl, const char *name, const char *ip,
                                 unsigned pct, const char *used_str,
                                 const char *quota_str, const char *rem_str,
                                 char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    if (!tmpl || !tmpl[0]) {
        out[0] = '\0';
        return;
    }
    char pct_buf[16];
    snprintf(pct_buf, sizeof(pct_buf), "%u%%", pct);

    size_t pos = 0;
    const char *p = tmpl;
    while (*p && pos + 1 < out_sz) {
        const char *rep = NULL;
        size_t adv = 0;
        if (strncmp(p, "{name}", 6) == 0) { rep = name ? name : ""; adv = 6; }
        else if (strncmp(p, "{ip}", 4) == 0) { rep = ip ? ip : ""; adv = 4; }
        else if (strncmp(p, "{pct}", 5) == 0) { rep = pct_buf; adv = 5; }
        else if (strncmp(p, "{used}", 6) == 0) { rep = used_str ? used_str : "0"; adv = 6; }
        else if (strncmp(p, "{quota}", 7) == 0) { rep = quota_str ? quota_str : "0"; adv = 7; }
        else if (strncmp(p, "{rem}", 5) == 0) { rep = rem_str ? rem_str : "0"; adv = 5; }

        if (rep) {
            size_t rlen = strlen(rep);
            size_t avail = out_sz - 1 - pos;
            if (rlen > avail) rlen = avail;
            memcpy(out + pos, rep, rlen);
            pos += rlen;
            p += adv;
        } else {
            out[pos++] = *p++;
        }
    }
    out[pos] = '\0';
}
