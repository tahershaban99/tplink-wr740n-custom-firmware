#define _POSIX_C_SOURCE 200809L
#include "fazakkir.h"
#include "rmeter.h"
#include "meter.h"
#include "json_util.h"
#include "telegram.h"

#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

fazakkir_cfg_t g_fazakkir;

static const char *PRAYER_KEYS[FAZAKKIR_PRAYER_COUNT] = {
    "Fajr", "Sunrise", "Dhuhr", "Asr", "Maghrib", "Isha"
};
static const char *PRAYER_AR[FAZAKKIR_PRAYER_COUNT] = {
    "الفجر", "الشروق", "الظهر", "العصر", "المغرب", "العشاء"
};

static const char *DEFAULT_AZKAR[] = {
    "﴿ أَلَا بِذِكْرِ اللَّهِ تَطْمَئِنُّ الْقُلُوبُ ﴾ [الرعد: 28]",
    "سُبْحَانَ اللَّهِ وَبِحَمْدِهِ، سُبْحَانَ اللَّهِ الْعَظِيمِ",
    "لَا إِلَهَ إِلَّا أَنْتَ سُبْحَانَكَ إِنِّي كُنْتُ مِنَ الظَّالِمِينَ",
    "اللَّهُمَّ صَلِّ وَسَلِّمْ عَلَى نَبِيِّنَا مُحَمَّدٍ",
    "أَسْتَغْفِرُ اللَّهَ الْعَظِيمَ الَّذِي لَا إِلَهَ إِلَّا هُوَ الْحَيُّ الْقَيُّومُ وَأَتُوبُ إِلَيْهِ",
    "حَسْبُنَا اللَّهُ وَنِعْمَ الْوَكِيلُ"
};

typedef struct {
    char mac[18];
    bool valid;
    bool was_blocked;
    bool was_auto_blocked;
    bool was_unlocked;
    uint32_t was_up;
    uint32_t was_down;
} saved_dev_state_t;

static saved_dev_state_t s_saved[FAZAKKIR_MAX_MACS];
static int s_saved_cnt = 0;

static char s_sent_date[FAZAKKIR_PRAYER_COUNT][16];
static time_t s_repeat_at[FAZAKKIR_PRAYER_COUNT];
static int s_last_reset_yday = -1;
static time_t s_next_azkar_at = 0;
static time_t s_last_prayer_fetch = 0;
static bool s_need_online_retry = false;
static pthread_mutex_t s_fetch_lock = PTHREAD_MUTEX_INITIALIZER;

static double fz_abs(double x) { return (x < 0.0) ? -x : x; }

static bool ci_contains(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    for (size_t i = 0; hay[i]; i++) {
        size_t j = 0;
        while (j < nlen && hay[i + j] &&
               tolower((unsigned char)hay[i + j]) == tolower((unsigned char)needle[j])) {
            j++;
        }
        if (j == nlen) return true;
    }
    return false;
}

static void fmt_ymd(const struct tm *tm_val, char *out, size_t sz) {
    int y = (tm_val->tm_year + 1900) % 10000;
    if (y < 0) y = 0;
    int m = (tm_val->tm_mon + 1) % 100;
    if (m < 0) m = 0;
    int d = tm_val->tm_mday % 100;
    if (d < 0) d = 0;
    snprintf(out, sz, "%04d-%02d-%02d", y, m, d);
}

static void fmt_min_12h(int total_min, char *out, size_t sz) {
    if (!out || sz == 0) return;
    if (total_min < 0) {
        snprintf(out, sz, "--:--");
        return;
    }
    while (total_min < 0) total_min += 1440;
    total_min %= 1440;
    int h24 = total_min / 60;
    int mm  = total_min % 60;
    const char *ap = (h24 >= 12) ? "PM" : "AM";
    int h12 = h24 % 12;
    if (h12 == 0) h12 = 12;
    snprintf(out, sz, "%d:%02d %s", h12, mm, ap);
}

static void url_encode_simple(const char *src, char *dst, size_t dsz) {
    static const char hex[] = "0123456789ABCDEF";
    size_t j = 0;
    for (size_t i = 0; src[i] && j + 4 < dsz; i++) {
        unsigned char c = (unsigned char)src[i];
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            dst[j++] = (char)c;
        } else if (c == ' ') {
            dst[j++] = '%'; dst[j++] = '2'; dst[j++] = '0';
        } else {
            dst[j++] = '%'; dst[j++] = hex[c >> 4]; dst[j++] = hex[c & 15];
        }
    }
    dst[j] = '\0';
}

static bool safe_url_str(const char *s) {
    if (!s || !s[0]) return false;
    if (strncmp(s, "http://", 7) != 0 && strncmp(s, "https://", 8) != 0) return false;
    for (size_t i = 0; s[i]; i++) {
        char c = s[i];
        if (c == '\'' || c == '"' || c == '`' || c == '$' || c == ';' ||
            c == '|' || c == '\n' || c == '\r' || c == ' ')
            return false;
    }
    return true;
}

static bool fetch_http_body(const char *url, char *buf, size_t bsz) {
    if (!safe_url_str(url) || !buf || bsz < 64) return false;
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
             "uclient-fetch -q -T 8 --no-check-certificate -O - '%s' 2>/dev/null", url);
    FILE *fp = popen(cmd, "r");
    if (!fp) return false;
    size_t tot = 0;
    while (tot + 1 < bsz) {
        size_t n = fread(buf + tot, 1, bsz - 1 - tot, fp);
        if (n == 0) break;
        tot += n;
    }
    buf[tot] = '\0';
    pclose(fp);
    return tot > 0;
}

static void set_defaults(void) {
    memset(&g_fazakkir, 0, sizeof(g_fazakkir));
    g_fazakkir.prayer_enabled = true;
    snprintf(g_fazakkir.city, sizeof(g_fazakkir.city), "Cairo");
    snprintf(g_fazakkir.country, sizeof(g_fazakkir.country), "Egypt");
    g_fazakkir.gov[0] = '\0';
    g_fazakkir.area[0] = '\0';
    g_fazakkir.use_coords = false;
    g_fazakkir.lat = 30.0444;
    g_fazakkir.lon = 31.2357;
    g_fazakkir.method = 5;
    for (int i = 0; i < FAZAKKIR_PRAYER_COUNT; i++) {
        g_fazakkir.prayer_on[i] = true;
        g_fazakkir.prayer_offset[i] = 0;
        snprintf(g_fazakkir.prayer_times[i], sizeof(g_fazakkir.prayer_times[i]), "--:--");
    }
    g_fazakkir.prayer_recipient_mode = 0;
    g_fazakkir.prayer_repeat_min = 10;
    g_fazakkir.prayer_action = 0;
    g_fazakkir.prayer_kbps = 5;
    g_fazakkir.prayer_dur_min = 15;

    g_fazakkir.azkar_enabled = false;
    g_fazakkir.azkar_interval_min = 60;
    g_fazakkir.azkar_recipient_mode = 0;
    g_fazakkir.azkar_auto_fetch = false;
    snprintf(g_fazakkir.azkar_source_mode, sizeof(g_fazakkir.azkar_source_mode), "quran");
    snprintf(g_fazakkir.azkar_url, sizeof(g_fazakkir.azkar_url),
             "https://api.alquran.cloud/v1/ayah/random/quran-uthmani");

    int n = (int)(sizeof(DEFAULT_AZKAR) / sizeof(DEFAULT_AZKAR[0]));
    for (int i = 0; i < n && i < FAZAKKIR_MAX_CARDS; i++) {
        snprintf(g_fazakkir.cards[i].text, sizeof(g_fazakkir.cards[i].text), "%s", DEFAULT_AZKAR[i]);
        g_fazakkir.cards[i].enabled = true;
        g_fazakkir.cards[i].max_daily = 2;
        g_fazakkir.cards[i].sent_today = 0;
    }
    g_fazakkir.card_count = n;
    g_fazakkir.azkar_cursor = -1;
    g_fazakkir.prayer_active_idx = -1;
    g_fazakkir.prayer_synced_online = false;
}

static int parse_bool_arr(const char *arr, bool *out, int max_count) {
    if (!arr) return 0;
    const char *p = arr;
    int idx = 0;
    while (*p && *p != ']' && idx < max_count) {
        if (strncmp(p, "true", 4) == 0) { out[idx++] = true; p += 4; }
        else if (strncmp(p, "false", 5) == 0) { out[idx++] = false; p += 5; }
        else p++;
    }
    return idx;
}

static int parse_int_arr(const char *arr, int *out, int max_count) {
    if (!arr) return 0;
    const char *p = arr;
    int idx = 0;
    while (*p && *p != ']' && idx < max_count) {
        while (*p && *p != ']' && *p != '-' && !isdigit((unsigned char)*p)) p++;
        if (!*p || *p == ']') break;
        out[idx++] = (int)strtol(p, (char **)&p, 10);
    }
    return idx;
}

static void load_cfg_file(void) {
    FILE *fp = fopen(FAZAKKIR_CFG_PATH, "r");
    if (!fp) return;
    fseek(fp, 0, SEEK_END);
    long fsz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (fsz <= 0) { fclose(fp); return; }
    if (fsz > 65535) fsz = 65535;
    char *buf = malloc((size_t)fsz + 1);
    if (!buf) { fclose(fp); return; }
    size_t n = fread(buf, 1, (size_t)fsz, fp);
    buf[n] = '\0';
    fclose(fp);

    json_get_bool(buf, "prayer_enabled", &g_fazakkir.prayer_enabled);
    json_get_str(buf, "city", g_fazakkir.city, sizeof(g_fazakkir.city));
    json_get_str(buf, "country", g_fazakkir.country, sizeof(g_fazakkir.country));
    json_get_str(buf, "gov", g_fazakkir.gov, sizeof(g_fazakkir.gov));
    json_get_str(buf, "area", g_fazakkir.area, sizeof(g_fazakkir.area));

    double dlat = 0.0, dlon = 0.0;
    bool has_lat = json_get_double(buf, "lat", &dlat);
    bool has_lon = json_get_double(buf, "lon", &dlon);
    if (has_lat && dlat >= -90.0 && dlat <= 90.0) g_fazakkir.lat = dlat;
    if (has_lon && dlon >= -180.0 && dlon <= 180.0) g_fazakkir.lon = dlon;
    bool has_uc = json_get_bool(buf, "use_coords", &g_fazakkir.use_coords);
    if (!has_uc && has_lat && has_lon && (dlat != 0.0 || dlon != 0.0)) {
        g_fazakkir.use_coords = true;
    }

    uint64_t uval = 0;
    if (json_get_u64(buf, "method", &uval)) g_fazakkir.method = (int)uval;
    if (json_get_u64(buf, "prayer_recipient_mode", &uval)) g_fazakkir.prayer_recipient_mode = (int)uval;
    if (json_get_u64(buf, "prayer_repeat_min", &uval)) g_fazakkir.prayer_repeat_min = (int)uval;
    if (json_get_u64(buf, "prayer_action", &uval)) g_fazakkir.prayer_action = (int)uval;
    if (json_get_u64(buf, "prayer_kbps", &uval)) g_fazakkir.prayer_kbps = (uint32_t)(uval > 0 ? uval : 5);
    if (json_get_u64(buf, "prayer_dur_min", &uval)) g_fazakkir.prayer_dur_min = (int)uval;

    const char *pon = strstr(buf, "\"prayer_on\"");
    if (pon) {
        const char *b = strchr(pon, '[');
        if (b) {
            bool tmp_on[FAZAKKIR_PRAYER_COUNT] = {true, true, true, true, true, true};
            int cnt = parse_bool_arr(b, tmp_on, FAZAKKIR_PRAYER_COUNT);
            if (cnt == FAZAKKIR_PRAYER_COUNT) {
                memcpy(g_fazakkir.prayer_on, tmp_on, sizeof(tmp_on));
            } else if (cnt == 5) {
                /* Migrate legacy 5-prayer config [Fajr, Dhuhr, Asr, Maghrib, Isha] */
                g_fazakkir.prayer_on[0] = tmp_on[0];
                g_fazakkir.prayer_on[1] = true; /* Sunrise */
                for (int k = 1; k < 5; k++) g_fazakkir.prayer_on[k + 1] = tmp_on[k];
            }
        }
    }
    const char *pof = strstr(buf, "\"prayer_offset\"");
    if (pof) {
        const char *b = strchr(pof, '[');
        if (b) {
            int tmp_off[FAZAKKIR_PRAYER_COUNT] = {0};
            int cnt = parse_int_arr(b, tmp_off, FAZAKKIR_PRAYER_COUNT);
            if (cnt == FAZAKKIR_PRAYER_COUNT) {
                memcpy(g_fazakkir.prayer_offset, tmp_off, sizeof(tmp_off));
            } else if (cnt == 5) {
                /* Migrate legacy 5-prayer offsets without shifting Dhuhr onto Sunrise */
                g_fazakkir.prayer_offset[0] = tmp_off[0];
                g_fazakkir.prayer_offset[1] = 0; /* Sunrise */
                for (int k = 1; k < 5; k++) g_fazakkir.prayer_offset[k + 1] = tmp_off[k];
            }
        }
    }

    const char *pm = strstr(buf, "\"prayer_macs\"");
    if (pm) {
        const char *b = strchr(pm, '[');
        const char *e = b ? strchr(b, ']') : NULL;
        if (b && e) {
            g_fazakkir.prayer_mac_count = 0;
            const char *p = b + 1;
            while (p < e && g_fazakkir.prayer_mac_count < FAZAKKIR_MAX_MACS) {
                const char *q1 = strchr(p, '"');
                if (!q1 || q1 >= e) break;
                const char *q2 = strchr(q1 + 1, '"');
                if (!q2 || q2 >= e) break;
                size_t len = (size_t)(q2 - (q1 + 1));
                if (len == 17) {
                    memcpy(g_fazakkir.prayer_macs[g_fazakkir.prayer_mac_count], q1 + 1, 17);
                    g_fazakkir.prayer_macs[g_fazakkir.prayer_mac_count][17] = '\0';
                    g_fazakkir.prayer_mac_count++;
                }
                p = q2 + 1;
            }
        }
    }

    json_get_bool(buf, "azkar_enabled", &g_fazakkir.azkar_enabled);
    if (json_get_u64(buf, "azkar_interval_min", &uval))
        g_fazakkir.azkar_interval_min = (uval >= 1) ? (int)uval : 60;
    if (json_get_u64(buf, "azkar_recipient_mode", &uval)) g_fazakkir.azkar_recipient_mode = (int)uval;
    json_get_bool(buf, "azkar_auto_fetch", &g_fazakkir.azkar_auto_fetch);
    json_get_str(buf, "azkar_source_mode", g_fazakkir.azkar_source_mode, sizeof(g_fazakkir.azkar_source_mode));
    json_get_str(buf, "azkar_url", g_fazakkir.azkar_url, sizeof(g_fazakkir.azkar_url));

    const char *cards = strstr(buf, "\"cards\"");
    if (cards) {
        const char *arr = strchr(cards, '[');
        if (arr) {
            g_fazakkir.card_count = 0;
            const char *p = arr + 1;
            while (*p && *p != ']' && g_fazakkir.card_count < FAZAKKIR_MAX_CARDS) {
                while (*p && isspace((unsigned char)*p)) p++;
                if (*p == ']') break;
                const char *ob = strchr(p, '{');
                if (!ob) break;
                const char *cb = strchr(ob, '}');
                if (!cb) break;
                size_t olen = (size_t)(cb - ob + 1);
                char *obj = malloc(olen + 1);
                if (obj) {
                    memcpy(obj, ob, olen);
                    obj[olen] = '\0';
                    fazakkir_card_t *c = &g_fazakkir.cards[g_fazakkir.card_count];
                    memset(c, 0, sizeof(*c));
                    c->enabled = true;
                    c->max_daily = 2;
                    json_get_str(obj, "text", c->text, sizeof(c->text));
                    json_get_bool(obj, "enabled", &c->enabled);
                    if (json_get_u64(obj, "max_daily", &uval)) c->max_daily = (int)uval;
                    if (c->text[0]) g_fazakkir.card_count++;
                    free(obj);
                }
                p = cb + 1;
            }
        }
    }

    free(buf);
}

static void apply_prayer_restriction(int p_idx, time_t now, int elapsed_min);
static void restore_prayer_restriction(void);
static int calc_prayer_target_min(int idx);
static void calc_prayers_offline(const struct tm *tm_val, int tz_hrs);

void fazakkir_init(void) {
    set_defaults();
    load_cfg_file();
    memset(s_sent_date, 0, sizeof(s_sent_date));
    memset(s_repeat_at, 0, sizeof(s_repeat_at));
    s_saved_cnt = 0;
    s_next_azkar_at = 0;
    s_last_prayer_fetch = 0;
    s_need_online_retry = false;
    fazakkir_write_status_json();
}

static int find_active_prayer_window(time_t now, int *elapsed_out) {
    if (!g_fazakkir.prayer_enabled || g_fazakkir.prayer_dur_min <= 0) return -1;
    time_t local_t = now + (time_t)g_config.auto_reboot_tz * 3600;
    struct tm tm_val;
    if (!gmtime_r(&local_t, &tm_val) || tm_val.tm_year + 1900 < 2024) return -1;
    int now_min = tm_val.tm_hour * 60 + tm_val.tm_min;
    for (int i = 0; i < FAZAKKIR_PRAYER_COUNT; i++) {
        if (i == FAZAKKIR_IDX_SUNRISE) continue; /* Sunrise is notification-only, never restricts internet */
        if (!g_fazakkir.prayer_on[i]) continue;
        int target_min = calc_prayer_target_min(i);
        if (target_min < 0) continue;
        int diff_min = (now_min - target_min + 1440) % 1440;
        if (diff_min >= 0 && diff_min < g_fazakkir.prayer_dur_min) {
            if (elapsed_out) *elapsed_out = diff_min;
            return i;
        }
    }
    return -1;
}

void fazakkir_reload(void) {
    if (g_fazakkir.prayer_window_end > 0) {
        restore_prayer_restriction();
    }
    char old_city[48], old_country[48];
    snprintf(old_city, sizeof(old_city), "%s", g_fazakkir.city);
    snprintf(old_country, sizeof(old_country), "%s", g_fazakkir.country);
    int old_method = g_fazakkir.method;
    bool old_use_coords = g_fazakkir.use_coords;
    double old_lat = g_fazakkir.lat;
    double old_lon = g_fazakkir.lon;
    bool old_online = g_fazakkir.prayer_synced_online;

    char saved_times[FAZAKKIR_PRAYER_COUNT][8];
    char saved_date[16];
    int saved_sent[FAZAKKIR_MAX_CARDS];
    int old_cnt = g_fazakkir.card_count;
    memcpy(saved_times, g_fazakkir.prayer_times, sizeof(saved_times));
    memcpy(saved_date, g_fazakkir.prayer_date, sizeof(saved_date));
    for (int i = 0; i < old_cnt && i < FAZAKKIR_MAX_CARDS; i++) saved_sent[i] = g_fazakkir.cards[i].sent_today;
    int old_active = g_fazakkir.prayer_active_idx;
    time_t old_end = g_fazakkir.prayer_window_end;
    int old_cursor = g_fazakkir.azkar_cursor;

    set_defaults();
    load_cfg_file();

    bool loc_changed = (strcmp(old_city, g_fazakkir.city) != 0 ||
                        strcmp(old_country, g_fazakkir.country) != 0 ||
                        old_method != g_fazakkir.method ||
                        old_use_coords != g_fazakkir.use_coords ||
                        (g_fazakkir.use_coords &&
                         (fz_abs(old_lat - g_fazakkir.lat) > 0.0001 ||
                          fz_abs(old_lon - g_fazakkir.lon) > 0.0001)));

    time_t now = time(NULL);
    if (loc_changed) {
        /* Immediately compute local timings for the new location and queue immediate online fetch */
        time_t local_t = now + (time_t)g_config.auto_reboot_tz * 3600;
        struct tm tm_val;
        if (gmtime_r(&local_t, &tm_val) && tm_val.tm_year + 1900 >= 2024) {
            calc_prayers_offline(&tm_val, g_config.auto_reboot_tz);
        }
        g_fazakkir.prayer_date[0] = '\0';
        g_fazakkir.prayer_synced_online = false;
        s_need_online_retry = true;
        s_last_prayer_fetch = 0;
    } else {
        memcpy(g_fazakkir.prayer_times, saved_times, sizeof(saved_times));
        memcpy(g_fazakkir.prayer_date, saved_date, sizeof(saved_date));
        g_fazakkir.prayer_synced_online = old_online;
    }

    for (int i = 0; i < g_fazakkir.card_count && i < old_cnt; i++) g_fazakkir.cards[i].sent_today = saved_sent[i];
    g_fazakkir.prayer_active_idx = old_active;
    g_fazakkir.prayer_window_end = old_end;
    g_fazakkir.azkar_cursor = old_cursor;
    s_next_azkar_at = 0;

    int elapsed = 0;
    int active_p = find_active_prayer_window(now, &elapsed);
    if (active_p >= 0) {
        apply_prayer_restriction(active_p, now, elapsed);
    }
    fazakkir_write_status_json();
}

void fazakkir_write_status_json(void) {
    mkdir("/tmp/rmeter", 0755);
    char tmp_path[128];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", FAZAKKIR_STATUS_PATH);
    FILE *fp = fopen(tmp_path, "w");
    if (!fp) return;

    char ec_city[128], ec_country[128], ec_gov[128], ec_area[160], ec_src[64], ec_url[512];
    json_escape(g_fazakkir.city, ec_city, sizeof(ec_city));
    json_escape(g_fazakkir.country, ec_country, sizeof(ec_country));
    json_escape(g_fazakkir.gov, ec_gov, sizeof(ec_gov));
    json_escape(g_fazakkir.area, ec_area, sizeof(ec_area));
    json_escape(g_fazakkir.azkar_source_mode, ec_src, sizeof(ec_src));
    json_escape(g_fazakkir.azkar_url, ec_url, sizeof(ec_url));

    fprintf(fp, "{\n"
                "  \"ok\": true,\n"
                "  \"prayer_enabled\": %s,\n"
                "  \"city\": \"%s\",\n"
                "  \"country\": \"%s\",\n"
                "  \"gov\": \"%s\",\n"
                "  \"area\": \"%s\",\n"
                "  \"use_coords\": %s,\n"
                "  \"lat\": %.6f,\n"
                "  \"lon\": %.6f,\n"
                "  \"method\": %d,\n"
                "  \"prayer_date\": \"%s\",\n"
                "  \"prayer_online\": %s,\n"
                "  \"prayer_times\": [\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"%s\"],\n"
                "  \"prayer_on\": [%s,%s,%s,%s,%s,%s],\n"
                "  \"prayer_offset\": [%d,%d,%d,%d,%d,%d],\n"
                "  \"prayer_recipient_mode\": %d,\n"
                "  \"prayer_repeat_min\": %d,\n"
                "  \"prayer_action\": %d,\n"
                "  \"prayer_kbps\": %u,\n"
                "  \"prayer_dur_min\": %d,\n"
                "  \"prayer_active_idx\": %d,\n"
                "  \"prayer_macs\": [",
            g_fazakkir.prayer_enabled ? "true" : "false",
            ec_city, ec_country, ec_gov, ec_area,
            g_fazakkir.use_coords ? "true" : "false",
            g_fazakkir.lat, g_fazakkir.lon,
            g_fazakkir.method, g_fazakkir.prayer_date,
            g_fazakkir.prayer_synced_online ? "true" : "false",
            g_fazakkir.prayer_times[0], g_fazakkir.prayer_times[1], g_fazakkir.prayer_times[2],
            g_fazakkir.prayer_times[3], g_fazakkir.prayer_times[4], g_fazakkir.prayer_times[5],
            g_fazakkir.prayer_on[0] ? "true" : "false", g_fazakkir.prayer_on[1] ? "true" : "false",
            g_fazakkir.prayer_on[2] ? "true" : "false", g_fazakkir.prayer_on[3] ? "true" : "false",
            g_fazakkir.prayer_on[4] ? "true" : "false", g_fazakkir.prayer_on[5] ? "true" : "false",
            g_fazakkir.prayer_offset[0], g_fazakkir.prayer_offset[1], g_fazakkir.prayer_offset[2],
            g_fazakkir.prayer_offset[3], g_fazakkir.prayer_offset[4], g_fazakkir.prayer_offset[5],
            g_fazakkir.prayer_recipient_mode, g_fazakkir.prayer_repeat_min,
            g_fazakkir.prayer_action, (unsigned)g_fazakkir.prayer_kbps,
            g_fazakkir.prayer_dur_min, g_fazakkir.prayer_active_idx);

    for (int i = 0; i < g_fazakkir.prayer_mac_count; i++) {
        fprintf(fp, "\"%s\"%s", g_fazakkir.prayer_macs[i],
                (i + 1 < g_fazakkir.prayer_mac_count) ? "," : "");
    }

    fprintf(fp, "],\n"
                "  \"azkar_enabled\": %s,\n"
                "  \"azkar_interval_min\": %d,\n"
                "  \"azkar_recipient_mode\": %d,\n"
                "  \"azkar_auto_fetch\": %s,\n"
                "  \"azkar_source_mode\": \"%s\",\n"
                "  \"azkar_url\": \"%s\",\n"
                "  \"cards\": [\n",
            g_fazakkir.azkar_enabled ? "true" : "false",
            g_fazakkir.azkar_interval_min, g_fazakkir.azkar_recipient_mode,
            g_fazakkir.azkar_auto_fetch ? "true" : "false", ec_src, ec_url);

    for (int i = 0; i < g_fazakkir.card_count; i++) {
        char et[768];
        json_escape(g_fazakkir.cards[i].text, et, sizeof(et));
        fprintf(fp, "    {\"text\":\"%s\",\"enabled\":%s,\"max_daily\":%d,\"sent_today\":%d}%s\n",
                et, g_fazakkir.cards[i].enabled ? "true" : "false",
                g_fazakkir.cards[i].max_daily, g_fazakkir.cards[i].sent_today,
                (i + 1 < g_fazakkir.card_count) ? "," : "");
    }
    fprintf(fp, "  ]\n}\n");
    fclose(fp);
    rename(tmp_path, FAZAKKIR_STATUS_PATH);
}

static double fz_fmod(double x, double m) {
    double r = x - (long long)(x / m) * m;
    return (r < 0.0) ? (r + m) : r;
}

static double fz_sin_r(double x) {
    const double PI = 3.14159265358979323846;
    x = fz_fmod(x + PI, 2.0 * PI) - PI;
    if (x > PI * 0.5) x = PI - x;
    else if (x < -PI * 0.5) x = -PI - x;
    double x2 = x * x;
    return x * (1.0 - x2 / 6.0 * (1.0 - x2 / 20.0 * (1.0 - x2 / 42.0)));
}

static double fz_cos_r(double x) { return fz_sin_r(x + 1.5707963267948966); }
static double fz_sin_d(double d) { return fz_sin_r(d * 0.017453292519943295); }
static double fz_cos_d(double d) { return fz_cos_r(d * 0.017453292519943295); }
static double fz_tan_d(double d) { double c = fz_cos_d(d); return (c == 0.0) ? 0.0 : (fz_sin_d(d) / c); }

static double fz_atan_r(double x) {
    const double PI = 3.14159265358979323846;
    bool inv = false, neg = (x < 0.0);
    if (neg) x = -x;
    if (x > 1.0) { x = 1.0 / x; inv = true; }
    double a = x;
    if (x > 0.26794919) {
        double y = (x * 1.73205080757 - 1.0) / (1.73205080757 + x);
        double y2 = y * y;
        a = 0.523598775598 + y * (1.0 - y2 * (1.0 / 3.0 - y2 * (1.0 / 5.0 - y2 / 7.0)));
    } else {
        double x2 = x * x;
        a = x * (1.0 - x2 * (1.0 / 3.0 - x2 * (1.0 / 5.0 - x2 / 7.0)));
    }
    if (inv) a = PI * 0.5 - a;
    return neg ? -a : a;
}

static double fz_atan2_d(double y, double x) {
    const double R2D = 57.29577951308232;
    if (x > 0.0) return fz_atan_r(y / x) * R2D;
    if (x < 0.0) return (fz_atan_r(y / x) + (y >= 0.0 ? 3.14159265358979323846 : -3.14159265358979323846)) * R2D;
    return (y > 0.0) ? 90.0 : ((y < 0.0) ? -90.0 : 0.0);
}

static double fz_acos_d(double x) {
    if (x >= 1.0) return 0.0;
    if (x <= -1.0) return 180.0;
    double v = 1.0 - x * x;
    double s = v > 0.0 ? 0.5 : 0.0;
    for (int k = 0; k < 8 && s > 0.0; k++) s = 0.5 * (s + v / s);
    return fz_atan2_d(s, x);
}

static double fz_asin_d(double x) { return 90.0 - fz_acos_d(x); }

static void lookup_city_coords(const char *city, double *lat, double *lon) {
    static const struct { const char *name; double lat; double lon; } cities[] = {
        /* All 27 Egyptian governorates + key cities (case-insensitive match) */
        {"Alexandria", 31.2001, 29.9187}, {"Port Said", 31.2653, 32.3019},
        {"Damietta", 31.4175, 31.8144},   {"Kafr", 31.1107, 30.9388},
        {"Dakahlia", 31.0409, 31.3785},   {"Mansoura", 31.0409, 31.3785},
        {"Mit Ghamr", 30.7142, 31.2589},  {"Damanhur", 31.0341, 30.4682},
        {"Beheira", 31.0341, 30.4682},    {"Matrouh", 31.3543, 27.2373},
        {"Matruh", 31.3543, 27.2373},     {"Gharbia", 30.7865, 31.0004},
        {"Tanta", 30.7865, 31.0004},      {"Mahalla", 30.9706, 31.1669},
        {"Menoufia", 30.5526, 31.0101},   {"Monufia", 30.5526, 31.0101},
        {"Shebin", 30.5526, 31.0101},     {"Sadat", 30.3662, 30.5144},
        {"Sharqia", 30.5877, 31.5020},    {"Sharkia", 30.5877, 31.5020},
        {"Zagazig", 30.5877, 31.5020},    {"Ramadan", 30.2994, 31.7422},
        {"Qalyubia", 30.4660, 31.1848},   {"Banha", 30.4660, 31.1848},
        {"Ismailia", 30.5965, 32.2715},   {"Suez", 29.9668, 32.5498},
        {"Arish", 31.1316, 33.7984},      {"North Sinai", 31.1316, 33.7984},
        {"Sharm", 27.9158, 34.3300},      {"South Sinai", 28.2417, 33.6222},
        {"El Tor", 28.2417, 33.6222},     {"Giza", 30.0131, 31.2089},
        {"October", 29.9737, 30.9461},    {"Faiyum", 29.3084, 30.8428},
        {"Fayoum", 29.3084, 30.8428},     {"Beni Suef", 29.0661, 31.0994},
        {"Minya", 28.1099, 30.7503},      {"Asyut", 27.1809, 31.1837},
        {"Assiut", 27.1809, 31.1837},     {"Sohag", 26.5569, 31.6948},
        {"Qena", 26.1551, 32.7160},       {"Luxor", 25.6872, 32.6396},
        {"Aswan", 24.0889, 32.8998},      {"Hurghada", 27.2579, 33.8116},
        {"Red Sea", 27.2579, 33.8116},    {"Kharga", 25.4390, 30.5586},
        {"New Valley", 25.4390, 30.5586}, {"Cairo", 30.0444, 31.2357},
        /* Major Arab cities */
        {"Riyadh", 24.7136, 46.6753},     {"Jeddah", 21.4858, 39.1925},
        {"Makkah", 21.3891, 39.8579},     {"Madinah", 24.4672, 39.6024},
        {"Dubai", 25.2048, 55.2708},      {"Amman", 31.9539, 35.9106},
        {"Kuwait", 29.3759, 47.9774},     {"Doha", 25.2854, 51.5310}
    };
    *lat = 30.0444; *lon = 31.2357;
    if (!city) return;
    for (size_t i = 0; i < sizeof(cities) / sizeof(cities[0]); i++) {
        if (ci_contains(city, cities[i].name)) {
            *lat = cities[i].lat;
            *lon = cities[i].lon;
            return;
        }
    }
}

static void calc_prayers_offline(const struct tm *tm_val, int tz_hrs) {
    double lat = 30.0444, lon = 31.2357;
    if (g_fazakkir.use_coords &&
        g_fazakkir.lat >= -90.0 && g_fazakkir.lat <= 90.0 &&
        g_fazakkir.lon >= -180.0 && g_fazakkir.lon <= 180.0 &&
        (g_fazakkir.lat != 0.0 || g_fazakkir.lon != 0.0)) {
        lat = g_fazakkir.lat;
        lon = g_fazakkir.lon;
    } else {
        lookup_city_coords(g_fazakkir.city, &lat, &lon);
    }

    int y = tm_val->tm_year + 1900, m = tm_val->tm_mon + 1, d = tm_val->tm_mday;
    if (m <= 2) { y -= 1; m += 12; }
    int A = y / 100, B = 2 - A + A / 4;
    double jd = (long)(365.25 * (y + 4716)) + (long)(30.6001 * (m + 1)) + d + B - 1524.5;
    double D = jd - 2451545.0;
    double g = fz_fmod(357.529 + 0.98560028 * D, 360.0);
    double q = fz_fmod(280.459 + 0.98564736 * D, 360.0);
    double L = fz_fmod(q + 1.915 * fz_sin_d(g) + 0.020 * fz_sin_d(2.0 * g), 360.0);
    double e = 23.439 - 0.00000036 * D;
    double decl = fz_asin_d(fz_sin_d(e) * fz_sin_d(L));
    double ra = fz_fmod(fz_atan2_d(fz_cos_d(e) * fz_sin_d(L), fz_cos_d(L)) / 15.0, 24.0);
    double eqt = q / 15.0 - ra;
    if (eqt > 12.0) eqt -= 24.0;
    if (eqt < -12.0) eqt += 24.0;
    double dhuhr = 12.0 + (double)tz_hrs - lon / 15.0 - eqt;

    double fajr_deg = 19.5, isha_deg = 17.5;
    int isha_fixed_min = 0;
    switch (g_fazakkir.method) {
        case 1: fajr_deg = 18.0; isha_deg = 18.0; break; /* Karachi */
        case 2: fajr_deg = 15.0; isha_deg = 15.0; break; /* ISNA */
        case 3: fajr_deg = 18.0; isha_deg = 17.0; break; /* MWL */
        case 4: fajr_deg = 18.5; isha_fixed_min = 90; break; /* Umm Al-Qura */
        case 8: fajr_deg = 19.5; isha_fixed_min = 90; break; /* Gulf */
        default: fajr_deg = 19.5; isha_deg = 17.5; break; /* Egypt (5) */
    }

    double ha_fajr = fz_acos_d((-fz_sin_d(fajr_deg) - fz_sin_d(lat) * fz_sin_d(decl)) / (fz_cos_d(lat) * fz_cos_d(decl))) / 15.0;
    double ha_magh = fz_acos_d((-fz_sin_d(0.833) - fz_sin_d(lat) * fz_sin_d(decl)) / (fz_cos_d(lat) * fz_cos_d(decl))) / 15.0;
    double ha_isha = fz_acos_d((-fz_sin_d(isha_deg) - fz_sin_d(lat) * fz_sin_d(decl)) / (fz_cos_d(lat) * fz_cos_d(decl))) / 15.0;
    double diff = fz_abs(lat - decl);
    double asr_alt = fz_atan_r(1.0 / (1.0 + fz_tan_d(diff))) * 57.29577951308232;
    double ha_asr = fz_acos_d((fz_sin_d(asr_alt) - fz_sin_d(lat) * fz_sin_d(decl)) / (fz_cos_d(lat) * fz_cos_d(decl))) / 15.0;

    double isha_hr = (isha_fixed_min > 0) ? (dhuhr + ha_magh + (double)isha_fixed_min / 60.0) : (dhuhr + ha_isha);
    double hrs[FAZAKKIR_PRAYER_COUNT] = {
        dhuhr - ha_fajr, /* Fajr */
        dhuhr - ha_magh, /* Sunrise */
        dhuhr,           /* Dhuhr */
        dhuhr + ha_asr,  /* Asr */
        dhuhr + ha_magh, /* Maghrib */
        isha_hr          /* Isha */
    };
    for (int i = 0; i < FAZAKKIR_PRAYER_COUNT; i++) {
        double h = fz_fmod(hrs[i] + 24.0, 24.0);
        int mins = (int)(h * 60.0 + 0.5);
        if (mins < 0) mins = 0;
        mins %= 1440;
        snprintf(g_fazakkir.prayer_times[i], sizeof(g_fazakkir.prayer_times[i]),
                 "%02d:%02d", (mins / 60) % 24, mins % 60);
    }
}

static bool fazakkir_refresh_prayers_at(time_t ref_now, char *err, size_t err_sz) {
    pthread_mutex_lock(&s_fetch_lock);
    s_last_prayer_fetch = ref_now;
    if (err && err_sz) err[0] = '\0';

    time_t local_t = ref_now + (time_t)g_config.auto_reboot_tz * 3600;
    struct tm tm_val;
    bool has_tm = (gmtime_r(&local_t, &tm_val) != NULL);
    bool valid_clock = (has_tm && tm_val.tm_year + 1900 >= 2024);

    char date_seg[20] = "";
    char today_ymd[16] = "";
    if (has_tm) {
        fmt_ymd(&tm_val, today_ymd, sizeof(today_ymd));
        if (valid_clock) {
            snprintf(date_seg, sizeof(date_seg), "/%02d-%02d-%04d",
                     tm_val.tm_mday % 100, (tm_val.tm_mon + 1) % 100,
                     (tm_val.tm_year + 1900) % 10000);
        }
    }

    int method = g_fazakkir.method > 0 ? g_fazakkir.method : 5;
    char url[384];
    if (g_fazakkir.use_coords &&
        g_fazakkir.lat >= -90.0 && g_fazakkir.lat <= 90.0 &&
        g_fazakkir.lon >= -180.0 && g_fazakkir.lon <= 180.0 &&
        (g_fazakkir.lat != 0.0 || g_fazakkir.lon != 0.0)) {
        snprintf(url, sizeof(url),
                 "https://api.aladhan.com/v1/timings%s?latitude=%.6f&longitude=%.6f&method=%d",
                 date_seg, g_fazakkir.lat, g_fazakkir.lon, method);
    } else {
        char c_enc[128], co_enc[128];
        url_encode_simple(g_fazakkir.city[0] ? g_fazakkir.city : "Cairo", c_enc, sizeof(c_enc));
        url_encode_simple(g_fazakkir.country[0] ? g_fazakkir.country : "Egypt", co_enc, sizeof(co_enc));
        snprintf(url, sizeof(url),
                 "https://api.aladhan.com/v1/timingsByCity%s?city=%s&country=%s&method=%d",
                 date_seg, c_enc, co_enc, method);
    }

    char *buf = malloc(8192);
    if (!buf) {
        if (err) snprintf(err, err_sz, "نفاد الذاكرة");
        pthread_mutex_unlock(&s_fetch_lock);
        return false;
    }

    bool http_ok = (fetch_http_body(url, buf, 8192) && strstr(buf, "\"timings\"") != NULL);
    int parsed = 0;
    char new_times[FAZAKKIR_PRAYER_COUNT][8];
    memset(new_times, 0, sizeof(new_times));

    if (http_ok) {
        const char *tim = strstr(buf, "\"timings\"");
        for (int i = 0; i < FAZAKKIR_PRAYER_COUNT; i++) {
            char val[24] = {0};
            if (json_get_str(tim, PRAYER_KEYS[i], val, sizeof(val)) && strlen(val) >= 5 &&
                isdigit((unsigned char)val[0]) && isdigit((unsigned char)val[1]) &&
                val[2] == ':' &&
                isdigit((unsigned char)val[3]) && isdigit((unsigned char)val[4])) {
                memcpy(new_times[i], val, 5);
                new_times[i][5] = '\0';
                parsed++;
            }
        }
    }
    free(buf);

    if (http_ok && parsed == FAZAKKIR_PRAYER_COUNT) {
        memcpy(g_fazakkir.prayer_times, new_times, sizeof(new_times));
        if (has_tm) snprintf(g_fazakkir.prayer_date, sizeof(g_fazakkir.prayer_date), "%s", today_ymd);
        g_fazakkir.prayer_synced_online = true;
        s_need_online_retry = false;
        fazakkir_write_status_json();
        pthread_mutex_unlock(&s_fetch_lock);
        return true;
    }

    /* Offline fallback: use user's exact coordinates/governorate without locking out online retries */
    if (has_tm) {
        if (!g_fazakkir.prayer_synced_online || strcmp(g_fazakkir.prayer_date, today_ymd) != 0) {
            calc_prayers_offline(&tm_val, g_config.auto_reboot_tz);
            snprintf(g_fazakkir.prayer_date, sizeof(g_fazakkir.prayer_date), "%s", today_ymd);
            g_fazakkir.prayer_synced_online = false;
            s_need_online_retry = true;
            fazakkir_write_status_json();
        }
        if (err) snprintf(err, err_sz, "تعذر الاتصال بالإنترنت — تم الحساب فلكياً لموقعك مؤقتاً");
        pthread_mutex_unlock(&s_fetch_lock);
        return false;
    }

    if (err) snprintf(err, err_sz, "تعذر الاتصال بخادم مواقيت الصلاة");
    pthread_mutex_unlock(&s_fetch_lock);
    return false;
}

bool fazakkir_refresh_prayers(char *err, size_t err_sz) {
    return fazakkir_refresh_prayers_at(time(NULL), err, err_sz);
}

bool fazakkir_autolocate(char *city_out, size_t csz, char *country_out, size_t rsz,
                         double *lat_out, double *lon_out,
                         char *err, size_t err_sz) {
    char buf[2048] = {0};
    if ((!fetch_http_body("http://ip-api.com/json/?fields=city,country,lat,lon", buf, sizeof(buf)) ||
         !strstr(buf, "\"city\"")) &&
        !fetch_http_body("https://ipwho.is/", buf, sizeof(buf))) {
        if (err) snprintf(err, err_sz, "تعذر تحديد الموقع تلقائياً");
        return false;
    }
    char c[48] = {0}, co[48] = {0};
    if (!json_get_str(buf, "city", c, sizeof(c)) || !json_get_str(buf, "country", co, sizeof(co)) ||
        !c[0] || !co[0]) {
        if (err) snprintf(err, err_sz, "استجابة موقع غير مكتملة");
        return false;
    }
    double dlat = 0.0, dlon = 0.0;
    bool has_coords = (json_get_double(buf, "lat", &dlat) && json_get_double(buf, "lon", &dlon)) ||
                      (json_get_double(buf, "latitude", &dlat) && json_get_double(buf, "longitude", &dlon));

    snprintf(g_fazakkir.city, sizeof(g_fazakkir.city), "%s", c);
    snprintf(g_fazakkir.country, sizeof(g_fazakkir.country), "%s", co);
    g_fazakkir.gov[0] = '\0';
    g_fazakkir.area[0] = '\0';
    if (has_coords && (dlat != 0.0 || dlon != 0.0)) {
        g_fazakkir.lat = dlat;
        g_fazakkir.lon = dlon;
        g_fazakkir.use_coords = true;
    } else {
        g_fazakkir.use_coords = false;
    }
    fazakkir_write_status_json();
    if (city_out) snprintf(city_out, csz, "%s", c);
    if (country_out) snprintf(country_out, rsz, "%s", co);
    if (lat_out) *lat_out = g_fazakkir.lat;
    if (lon_out) *lon_out = g_fazakkir.lon;
    return true;
}

bool fazakkir_fetch_zikr(bool add_card, char *out_text, size_t out_sz, char *err, size_t err_sz) {
    const char *url = g_fazakkir.azkar_url[0]
                          ? g_fazakkir.azkar_url
                          : "https://api.alquran.cloud/v1/ayah/random/quran-uthmani";
    char *buf = malloc(8192);
    if (!buf) {
        if (err) snprintf(err, err_sz, "نفاد الذاكرة");
        return false;
    }
    if (!fetch_http_body(url, buf, 8192)) {
        free(buf);
        if (err) snprintf(err, err_sz, "تعذر جلب الذكر من الرابط المحدد");
        return false;
    }

    char txt[384] = {0};
    char raw_txt[320] = {0}, surah[64] = {0};
    uint64_t ayah_num = 0;

    if (json_get_str(buf, "text", raw_txt, sizeof(raw_txt)) && raw_txt[0]) {
        const char *sp = strstr(buf, "\"surah\"");
        if (sp && json_get_str(sp, "name", surah, sizeof(surah)) &&
            json_get_u64(buf, "numberInSurah", &ayah_num)) {
            snprintf(txt, sizeof(txt), "﴿ %s ﴾ [%s: %llu]",
                     raw_txt, surah, (unsigned long long)ayah_num);
        } else {
            snprintf(txt, sizeof(txt), "%s", raw_txt);
        }
    } else if (json_get_str(buf, "zekr", raw_txt, sizeof(raw_txt)) && raw_txt[0]) {
        snprintf(txt, sizeof(txt), "%s", raw_txt);
    } else if (json_get_str(buf, "content", raw_txt, sizeof(raw_txt)) && raw_txt[0]) {
        snprintf(txt, sizeof(txt), "%s", raw_txt);
    } else {
        char *line = buf;
        while (*line == '\r' || *line == '\n' || *line == ' ') line++;
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';
        if (line[0] && line[0] != '<' && line[0] != '{') {
            snprintf(txt, sizeof(txt), "%s", line);
        }
    }
    free(buf);

    if (!txt[0]) {
        if (err) snprintf(err, err_sz, "لم يتم العثور على نص ذكر صالح في الاستجابة");
        return false;
    }
    if (out_text) snprintf(out_text, out_sz, "%s", txt);

    if (add_card) {
        if (g_fazakkir.card_count < FAZAKKIR_MAX_CARDS) {
            fazakkir_card_t *c = &g_fazakkir.cards[g_fazakkir.card_count++];
            snprintf(c->text, sizeof(c->text), "%s", txt);
            c->enabled = true;
            c->max_daily = 2;
            c->sent_today = 0;
        } else {
            int rep = (g_fazakkir.azkar_cursor + 1) % FAZAKKIR_MAX_CARDS;
            snprintf(g_fazakkir.cards[rep].text, sizeof(g_fazakkir.cards[rep].text), "%s", txt);
            g_fazakkir.cards[rep].enabled = true;
            g_fazakkir.cards[rep].sent_today = 0;
        }
        fazakkir_write_status_json();
    }
    return true;
}

static int collect_recipients(int mode, char ids[][32], int max_ids) {
    int cnt = 0;
    char adm_copy[160];
    snprintf(adm_copy, sizeof(adm_copy), "%s", g_config.tg_admin_ids);
    char *tok = adm_copy;
    while (*tok && cnt < max_ids) {
        while (*tok && (*tok == ',' || *tok == ' ' || *tok == '\t')) tok++;
        if (!*tok) break;
        char *end = tok;
        while (*end && *end != ',' && *end != ' ' && *end != '\t') end++;
        if (*end) *end++ = '\0';
        if (*tok) {
            bool dup = false;
            for (int k = 0; k < cnt; k++) if (strcmp(ids[k], tok) == 0) { dup = true; break; }
            if (!dup) snprintf(ids[cnt++], 32, "%.31s", tok);
        }
        tok = end;
    }

    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < g_device_count && cnt < max_ids; i++) {
        if (!g_devices[i].tg_chat_id[0]) continue;
        if (mode == 0 && !g_devices[i].online) continue;
        bool dup = false;
        for (int k = 0; k < cnt; k++) {
            if (strcmp(ids[k], g_devices[i].tg_chat_id) == 0) { dup = true; break; }
        }
        if (!dup) snprintf(ids[cnt++], 32, "%.31s", g_devices[i].tg_chat_id);
    }
    pthread_mutex_unlock(&g_lock);
    return cnt;
}

static void broadcast_tg(int recipient_mode, const char *msg) {
    if (!g_config.tg_enabled || !g_config.tg_token[0] || !msg || !msg[0]) return;
    char ids[48][32];
    int cnt = collect_recipients(recipient_mode, ids, 48);
    for (int i = 0; i < cnt; i++) {
        telegram_send_message(ids[i], msg, NULL);
    }
}

static void apply_prayer_restriction(int p_idx, time_t now, int elapsed_min) {
    if (p_idx == FAZAKKIR_IDX_SUNRISE) return;
    int rem_min = g_fazakkir.prayer_dur_min - elapsed_min;
    if (g_fazakkir.prayer_action <= 0 || g_fazakkir.prayer_mac_count <= 0 ||
        rem_min <= 0) return;

    pthread_mutex_lock(&g_lock);
    if (s_saved_cnt == 0) {
        for (int m = 0; m < g_fazakkir.prayer_mac_count && s_saved_cnt < FAZAKKIR_MAX_MACS; m++) {
            int idx = meter_find_by_mac(g_fazakkir.prayer_macs[m]);
            if (idx < 0) continue;
            saved_dev_state_t *sv = &s_saved[s_saved_cnt++];
            snprintf(sv->mac, sizeof(sv->mac), "%s", g_devices[idx].mac);
            sv->valid = true;
            sv->was_blocked = g_devices[idx].blocked;
            sv->was_auto_blocked = g_devices[idx].auto_blocked;
            sv->was_unlocked = g_devices[idx].speed_unlocked;
            sv->was_up = g_devices[idx].cap_up_kbps;
            sv->was_down = g_devices[idx].cap_down_kbps;
        }
    }
    for (int k = 0; k < s_saved_cnt; k++) {
        int idx = meter_find_by_mac(s_saved[k].mac);
        if (idx < 0) continue;
        if (g_fazakkir.prayer_action == 1) {
            g_devices[idx].blocked = true;
            g_devices[idx].auto_blocked = false;
        } else if (g_fazakkir.prayer_action == 2) {
            uint32_t lim = g_fazakkir.prayer_kbps > 0 ? g_fazakkir.prayer_kbps : 5;
            g_devices[idx].speed_unlocked = false;
            g_devices[idx].cap_down_kbps = lim;
            g_devices[idx].cap_up_kbps = lim;
        }
        g_fw_dirty = true;
        g_tc_dirty = true;
    }
    pthread_mutex_unlock(&g_lock);

    g_fazakkir.prayer_active_idx = p_idx;
    g_fazakkir.prayer_window_end = now + (time_t)rem_min * 60;
    fazakkir_write_status_json();
}

static void restore_prayer_restriction(void) {
    if (s_saved_cnt <= 0) {
        g_fazakkir.prayer_active_idx = -1;
        g_fazakkir.prayer_window_end = 0;
        return;
    }
    pthread_mutex_lock(&g_lock);
    for (int k = 0; k < s_saved_cnt; k++) {
        if (!s_saved[k].valid) continue;
        int idx = meter_find_by_mac(s_saved[k].mac);
        if (idx < 0) continue;
        g_devices[idx].blocked = s_saved[k].was_blocked;
        g_devices[idx].auto_blocked = s_saved[k].was_auto_blocked;
        g_devices[idx].speed_unlocked = s_saved[k].was_unlocked;
        g_devices[idx].cap_up_kbps = s_saved[k].was_up;
        g_devices[idx].cap_down_kbps = s_saved[k].was_down;
        g_fw_dirty = true;
        g_tc_dirty = true;
        g_flash_dirty = true;
    }
    pthread_mutex_unlock(&g_lock);
    s_saved_cnt = 0;
    g_fazakkir.prayer_active_idx = -1;
    g_fazakkir.prayer_window_end = 0;
    fazakkir_write_status_json();
    meter_write_ram_json();
}

static int pick_next_zikr_index(void) {
    if (g_fazakkir.card_count <= 0) return -1;
    for (int step = 1; step <= g_fazakkir.card_count; step++) {
        int idx = (g_fazakkir.azkar_cursor + step) % g_fazakkir.card_count;
        fazakkir_card_t *c = &g_fazakkir.cards[idx];
        if (!c->enabled || !c->text[0]) continue;
        if (c->max_daily > 0 && c->sent_today >= c->max_daily) continue;
        return idx;
    }
    return -1;
}

bool fazakkir_send_test(int kind, char *err, size_t err_sz) {
    if (!g_config.tg_enabled || !g_config.tg_token[0]) {
        if (err) snprintf(err, err_sz, "تأكد من تفعيل بوت تيليجرام وإدخال التوكن أولاً");
        return false;
    }
    char msg[512];
    if (kind == 1) {
        int t = calc_prayer_target_min(FAZAKKIR_IDX_DHUHR);
        char t12[16];
        if (t >= 0) fmt_min_12h(t, t12, sizeof(t12));
        else snprintf(t12, sizeof(t12), "12:00 PM");
        snprintf(msg, sizeof(msg),
                 "🕌 <b>تذكير بموعد الصلاة (تجريبي)</b>\n"
                 "حان الآن موعد صلاة <b>الظهر</b> (%s)\n"
                 "﴿ إِنَّ الصَّلَاةَ كَانَتْ عَلَى الْمُؤْمِنِينَ كِتَابًا مَوْقُوتًا ﴾",
                 t12);
        broadcast_tg(g_fazakkir.prayer_recipient_mode, msg);
    } else {
        int idx = pick_next_zikr_index();
        if (idx < 0 && g_fazakkir.card_count > 0) idx = 0;
        if (idx < 0) {
            if (err) snprintf(err, err_sz, "لا توجد بطاقات أذكار مضافة");
            return false;
        }
        snprintf(msg, sizeof(msg), "📿 <b>فَذَكِّرْ</b>\n%s", g_fazakkir.cards[idx].text);
        broadcast_tg(g_fazakkir.azkar_recipient_mode, msg);
    }
    return true;
}

void fazakkir_tick(time_t now) {
    /* 1. Restore prayer restriction when duration ends */
    if (g_fazakkir.prayer_window_end > 0 && now >= g_fazakkir.prayer_window_end) {
        restore_prayer_restriction();
    }

    time_t local_t = now + (time_t)g_config.auto_reboot_tz * 3600;
    struct tm tm_val;
    if (!gmtime_r(&local_t, &tm_val)) return;

    /* Reset daily counters at midnight */
    if (s_last_reset_yday != tm_val.tm_yday) {
        s_last_reset_yday = tm_val.tm_yday;
        for (int i = 0; i < g_fazakkir.card_count; i++) {
            g_fazakkir.cards[i].sent_today = 0;
        }
        fazakkir_write_status_json();
    }

    bool valid_clock = (tm_val.tm_year + 1900 >= 2024);
    char today_ymd[16];
    fmt_ymd(&tm_val, today_ymd, sizeof(today_ymd));

    /* 2. Daily refresh of prayer times (and automatic retry every 5m if offline fallback was used) */
    if (g_fazakkir.prayer_enabled && valid_clock &&
        (strcmp(g_fazakkir.prayer_date, today_ymd) != 0 || s_need_online_retry) &&
        (s_last_prayer_fetch == 0 || (now - s_last_prayer_fetch) >= 300 || now < s_last_prayer_fetch)) {
        char err[96];
        fazakkir_refresh_prayers_at(now, err, sizeof(err));
    }

    /* 3. Prayer & Sunrise reminders & restrictions */
    if (g_fazakkir.prayer_enabled && valid_clock) {
        int now_min = tm_val.tm_hour * 60 + tm_val.tm_min;
        for (int i = 0; i < FAZAKKIR_PRAYER_COUNT; i++) {
            if (!g_fazakkir.prayer_on[i]) continue;
            int target_min = calc_prayer_target_min(i);
            if (target_min < 0) continue;
            int diff_min = (now_min - target_min + 1440) % 1440;
            bool is_sunrise = (i == FAZAKKIR_IDX_SUNRISE);
            bool in_window = (!is_sunrise && g_fazakkir.prayer_dur_min > 0 &&
                              diff_min >= 0 && diff_min < g_fazakkir.prayer_dur_min);
            bool fire_now = is_sunrise ? (diff_min >= 0 && diff_min <= 2) : (diff_min == 0 || in_window);

            char t12[16];
            fmt_min_12h(target_min, t12, sizeof(t12));

            if (fire_now && strcmp(s_sent_date[i], today_ymd) != 0) {
                snprintf(s_sent_date[i], sizeof(s_sent_date[i]), "%s", today_ymd);
                char msg[512];
                if (is_sunrise) {
                    snprintf(msg, sizeof(msg),
                             "🌅 <b>حان الآن وقت الشروق</b> (%s)\n"
                             "﴿ وَسَبِّحْ بِحَمْدِ رَبِّكَ قَبْلَ طُلُوعِ الشَّمْسِ وَقَبْلَ غُرُوبِهَا ﴾",
                             t12);
                } else {
                    snprintf(msg, sizeof(msg),
                             "🕌 <b>حان الآن موعد صلاة %s</b> (%s)\n"
                             "﴿ حَافِظُوا عَلَى الصَّلَوَاتِ وَالصَّلَاةِ الْوُسْطَىٰ ﴾",
                             PRAYER_AR[i], t12);
                }
                broadcast_tg(g_fazakkir.prayer_recipient_mode, msg);
                if (g_fazakkir.prayer_repeat_min > 0 && diff_min < g_fazakkir.prayer_repeat_min) {
                    s_repeat_at[i] = now + (time_t)(g_fazakkir.prayer_repeat_min - diff_min) * 60;
                }
                if (in_window) {
                    apply_prayer_restriction(i, now, diff_min);
                }
            }

            if (s_repeat_at[i] > 0 && now >= s_repeat_at[i]) {
                s_repeat_at[i] = 0;
                char msg[384];
                if (is_sunrise) {
                    snprintf(msg, sizeof(msg),
                             "☀️ <b>تذكير بعد الشروق</b> (%s)\n"
                             "ارتفعت الشمس وحلّ وقت صلاة الضحى بارك الله في يومك.",
                             t12);
                } else {
                    snprintf(msg, sizeof(msg),
                             "🔔 <b>تذكير بصلاة %s</b> (%s)\n"
                             "لا تنسَ أداء الصلاة في وقتها بارك الله فيك.",
                             PRAYER_AR[i], t12);
                }
                broadcast_tg(g_fazakkir.prayer_recipient_mode, msg);
            }
        }
    }

    /* 4. Periodic sequential & randomized Azkar */
    if (g_fazakkir.azkar_enabled && g_fazakkir.card_count > 0) {
        int base_sec = (g_fazakkir.azkar_interval_min >= 1 ? g_fazakkir.azkar_interval_min : 60) * 60;
        if (s_next_azkar_at == 0) {
            int jitter = 70 + (rand() % 61); /* 70% - 130% */
            time_t dly = (time_t)((long long)base_sec * jitter / 100);
            if (dly < 60) dly = 60;
            s_next_azkar_at = now + dly;
        } else if (now >= s_next_azkar_at) {
            if (g_fazakkir.azkar_auto_fetch) {
                char out_t[384], err[64];
                fazakkir_fetch_zikr(true, out_t, sizeof(out_t), err, sizeof(err));
            }
            int idx = pick_next_zikr_index();
            if (idx >= 0) {
                char msg[512];
                snprintf(msg, sizeof(msg), "📿 <b>فَذَكِّرْ</b>\n%s", g_fazakkir.cards[idx].text);
                broadcast_tg(g_fazakkir.azkar_recipient_mode, msg);
                g_fazakkir.cards[idx].sent_today++;
                g_fazakkir.azkar_cursor = idx;
                fazakkir_write_status_json();
            }
            int jitter = 70 + (rand() % 61);
            time_t dly = (time_t)((long long)base_sec * jitter / 100);
            if (dly < 60) dly = 60;
            s_next_azkar_at = now + dly;
        }
    }
}

static int calc_prayer_target_min(int idx) {
    if (idx < 0 || idx >= FAZAKKIR_PRAYER_COUNT) return -1;
    int hh = -1, mm = -1;
    if (sscanf(g_fazakkir.prayer_times[idx], "%d:%d", &hh, &mm) != 2) return -1;
    if (hh < 0 || hh > 23 || mm < 0 || mm > 59) return -1;
    int t = hh * 60 + mm + g_fazakkir.prayer_offset[idx];
    while (t < 0) t += 1440;
    while (t >= 1440) t -= 1440;
    return t;
}

bool fazakkir_get_next_prayer(time_t now, char *name_out, size_t nsz,
                              char *time_out, size_t tsz, int *rem_min_out) {
    if (name_out && nsz) name_out[0] = '\0';
    if (time_out && tsz) time_out[0] = '\0';
    if (rem_min_out) *rem_min_out = -1;

    time_t local_t = now + (time_t)g_config.auto_reboot_tz * 3600;
    struct tm tm_val;
    if (!gmtime_r(&local_t, &tm_val) || tm_val.tm_year + 1900 < 2024) return false;
    int now_min = tm_val.tm_hour * 60 + tm_val.tm_min;

    int first_idx = -1, first_min = -1;
    int next_idx = -1, next_min = -1;

    for (int i = 0; i < FAZAKKIR_PRAYER_COUNT; i++) {
        if (!g_fazakkir.prayer_on[i]) continue;
        int t = calc_prayer_target_min(i);
        if (t < 0) continue;
        if (first_idx < 0 || t < first_min) {
            first_idx = i;
            first_min = t;
        }
        if (t >= now_min && (next_idx < 0 || t < next_min)) {
            next_idx = i;
            next_min = t;
        }
    }

    int chosen_idx = -1, chosen_min = -1, rem = -1;
    if (next_idx >= 0) {
        chosen_idx = next_idx;
        chosen_min = next_min;
        rem = next_min - now_min;
    } else if (first_idx >= 0) {
        chosen_idx = first_idx;
        chosen_min = first_min;
        rem = (1440 - now_min) + first_min;
    } else {
        return false;
    }

    if (name_out && nsz) snprintf(name_out, nsz, "%s", PRAYER_AR[chosen_idx]);
    if (time_out && tsz) fmt_min_12h(chosen_min, time_out, tsz);
    if (rem_min_out) *rem_min_out = rem;
    return true;
}

void fazakkir_format_today_prayers(char *out, size_t sz) {
    if (!out || sz == 0) return;
    size_t pos = 0;
    const char *loc_lbl = g_fazakkir.area[0] ? g_fazakkir.area
                                             : (g_fazakkir.city[0] ? g_fazakkir.city : "Cairo");
    pos += (size_t)snprintf(out + pos, sz - pos,
                            "📅 <b>مواقيت الصلاة اليوم</b> (%s، %s)\n\n",
                            loc_lbl,
                            g_fazakkir.prayer_date[0] ? g_fazakkir.prayer_date : "-");
    for (int i = 0; i < FAZAKKIR_PRAYER_COUNT && pos + 80 < sz; i++) {
        int t = calc_prayer_target_min(i);
        if (t >= 0) {
            char t12[16];
            fmt_min_12h(t, t12, sizeof(t12));
            pos += (size_t)snprintf(out + pos, sz - pos,
                                    "• <b>%s:</b> <code>%s</code>%s\n",
                                    PRAYER_AR[i], t12,
                                    g_fazakkir.prayer_on[i] ? "" : " (معطّل)");
        } else {
            pos += (size_t)snprintf(out + pos, sz - pos,
                                    "• <b>%s:</b> <code>--:--</code>\n", PRAYER_AR[i]);
        }
    }
}
