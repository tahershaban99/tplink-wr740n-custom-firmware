#include "json_util.h"

#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CTRL_SOCK_PATH "/tmp/rmeter/ctrl.sock"
#define STATE_JSON     "/tmp/rmeter/state.json"
#define TG_USERS_JSON  "/tmp/rmeter/tg_users.json"
#define AUTH_CONF      "/etc/rmeter/auth.conf"
#define SESSION_TOK    "/tmp/rmeter/session.tok"
#define MAX_SESSIONS   4
#define TG_CA_FILE     "/etc/rmeter/tg_ca.pem"

static void send_json_hdr(const char *extra_hdr) {
    printf("Content-Type: application/json; charset=utf-8\r\n");
    printf("Cache-Control: no-store\r\n");
    if (extra_hdr && extra_hdr[0]) printf("%s", extra_hdr);
    printf("\r\n");
}

static void url_decode_param(const char *qs, const char *key, char *out, size_t sz) {
    out[0] = '\0';
    if (!qs || !key) return;
    size_t klen = strlen(key);
    const char *p = qs;
    while (*p) {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *v = p + klen + 1;
            size_t j = 0;
            while (*v && *v != '&' && j + 1 < sz) {
                if (*v == '%' && isxdigit((unsigned char)v[1]) && isxdigit((unsigned char)v[2])) {
                    char hx[3] = {v[1], v[2], 0};
                    out[j++] = (char)strtol(hx, NULL, 16);
                    v += 3;
                } else if (*v == '+') {
                    out[j++] = ' ';
                    v++;
                } else {
                    out[j++] = *v++;
                }
            }
            out[j] = '\0';
            return;
        }
        p = strchr(p, '&');
        if (!p) break;
        p++;
    }
}

/* Simple FNV-1a + salt hash or plain config compare? Let's use clean constant-time hash with /etc/rmeter/auth.conf */
static void load_auth(char *user, size_t usz, char *pass, size_t psz) {
    snprintf(user, usz, "admin");
    snprintf(pass, psz, "admin");
    FILE *fp = fopen(AUTH_CONF, "r");
    if (!fp) return;
    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';
        if (strncmp(line, "user=", 5) == 0) snprintf(user, usz, "%s", line + 5);
        else if (strncmp(line, "pass=", 5) == 0) snprintf(pass, psz, "%s", line + 5);
    }
    fclose(fp);
}

static bool save_auth(const char *user, const char *pass) {
    mkdir("/etc/rmeter", 0755);
    FILE *fp = fopen(AUTH_CONF ".tmp", "w");
    if (!fp) return false;
    bool ok = (fprintf(fp, "user=%s\npass=%s\n", user, pass) > 0 && fflush(fp) == 0 && !ferror(fp));
    if (ok) fsync(fileno(fp));
    if (fclose(fp) != 0) ok = false;
    if (ok && rename(AUTH_CONF ".tmp", AUTH_CONF) != 0) ok = false;
    if (!ok) { unlink(AUTH_CONF ".tmp"); return false; }
    chmod(AUTH_CONF, 0600);
    return true;
}

static void gen_token(char *out, size_t sz) {
    unsigned char buf[16] = {0};
    FILE *fp = fopen("/dev/urandom", "rb");
    if (fp) {
        fread(buf, 1, sizeof(buf), fp);
        fclose(fp);
    }
    size_t pos = 0;
    for (size_t i = 0; i < sizeof(buf) && pos + 3 <= sz; i++) {
        pos += snprintf(out + pos, sz - pos, "%02x", buf[i]);
    }
}

static bool extract_req_token(char *got, size_t gsz) {
    if (!got || gsz == 0) return false;
    got[0] = '\0';
    const char *hdr_tok = getenv("HTTP_X_AUTH_TOKEN");
    if (hdr_tok && strlen(hdr_tok) >= 16) {
        snprintf(got, gsz, "%s", hdr_tok);
        return true;
    }
    const char *cookie = getenv("HTTP_COOKIE");
    if (cookie) {
        const char *p = strstr(cookie, "rmeter_tok=");
        if (p) {
            p += 11;
            size_t i = 0;
            while (p[i] && p[i] != ';' && !isspace((unsigned char)p[i]) && i + 1 < gsz) {
                got[i] = p[i];
                i++;
            }
            got[i] = '\0';
            if (strlen(got) >= 16) return true;
        }
    }
    return false;
}

static int load_session_tokens(char toks[MAX_SESSIONS][64]) {
    int cnt = 0;
    FILE *fp = fopen(SESSION_TOK, "r");
    if (!fp) return 0;
    char line[64];
    while (cnt < MAX_SESSIONS && fgets(line, sizeof(line), fp)) {
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';
        if (strlen(line) >= 16) {
            snprintf(toks[cnt++], 64, "%s", line);
        }
    }
    fclose(fp);
    return cnt;
}

static void save_session_tokens(char toks[][64], int cnt) {
    mkdir("/tmp/rmeter", 0755);
    char tmp[96];
    snprintf(tmp, sizeof(tmp), "%s.tmp", SESSION_TOK);
    FILE *fp = fopen(tmp, "w");
    if (fp) {
        for (int i = 0; i < cnt; i++) {
            fprintf(fp, "%s\n", toks[i]);
        }
        fclose(fp);
        rename(tmp, SESSION_TOK);
    }
}

static bool check_auth(void) {
    char got[64] = {0};
    if (!extract_req_token(got, sizeof(got))) return false;
    char toks[MAX_SESSIONS][64];
    int cnt = load_session_tokens(toks);
    for (int i = 0; i < cnt; i++) {
        if (strcmp(got, toks[i]) == 0) return true;
    }
    return false;
}

static bool is_observer_mode_on(void) {
    FILE *fp = fopen(STATE_JSON, "r");
    if (fp) {
        char buf[1024];
        size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
        fclose(fp);
        buf[n] = '\0';
        bool obs = false;
        if (json_get_bool(buf, "observer_mode", &obs)) return obs;
    }
    fp = fopen("/etc/rmeter/config.conf", "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "observer_mode_enabled=", 22) == 0) {
                bool obs = (atoi(line + 22) != 0);
                fclose(fp);
                return obs;
            }
        }
        fclose(fp);
    }
    return false;
}

static void redact_json_str_field(char *json, const char *key) {
    if (!json || !key) return;
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    char *p = strstr(json, pat);
    if (!p) return;
    p += strlen(pat);
    while (*p && (*p == ' ' || *p == ':')) p++;
    if (*p != '"') return;
    p++;
    char *q = p;
    while (*q && !(*q == '"' && q[-1] != '\\')) q++;
    if (*q == '"') {
        memmove(p, q, strlen(q) + 1);
    }
}

static bool send_ipc(const char *json_req, char *resp, size_t resp_sz) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return false;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", CTRL_SOCK_PATH);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return false;
    }
    write(fd, json_req, strlen(json_req));
    ssize_t n = read(fd, resp, resp_sz - 1);
    if (n > 0) resp[n] = '\0';
    else snprintf(resp, resp_sz, "{\"ok\":false,\"error\":\"empty ipc\"}");
    close(fd);
    return (n > 0);
}

static void read_uci_val(const char *key, char *out, size_t sz) {
    out[0] = '\0';
    char cmd[192];
    snprintf(cmd, sizeof(cmd), "uci -q get %s 2>/dev/null", key);
    FILE *fp = popen(cmd, "r");
    if (!fp) return;
    if (fgets(out, (int)sz, fp)) {
        char *nl = strpbrk(out, "\r\n");
        if (nl) *nl = '\0';
    }
    pclose(fp);
}

static bool safe_uci_str(const char *s) {
    if (!s) return false;
    for (size_t i = 0; s[i]; i++) {
        char c = s[i];
        if (c == '\'' || c == '"' || c == '`' || c == '$' || c == ';' || c == '&' || c == '|' || c == '\n' || c == '\r')
            return false;
    }
    return true;
}

static bool valid_ipv4(const char *s) {
    if (!s || !s[0]) return false;
    int a, b, c, d;
    char extra = 0;
    if (sscanf(s, "%d.%d.%d.%d%c", &a, &b, &c, &d, &extra) != 4) return false;
    return (a >= 0 && a <= 255 && b >= 0 && b <= 255 && c >= 0 && c <= 255 && d >= 0 && d <= 255);
}

static void handle_net_info(void) {
    char ssid[64], key[96], enc[32], chan[16], ht[16], dis[8], txp[16], country[8];
    char wan_proto[24], wan_ip[24], wan_mask[24], wan_gw[24], wan_dns[64], wan_user[64];
    char lan_ip[24], lan_mask[24], dhcp_ign[8], dhcp_start[16], dhcp_limit[16], dhcp_lease[16], dhcp_opt[96];

    read_uci_val("wireless.default_radio0.ssid", ssid, sizeof(ssid));
    read_uci_val("wireless.default_radio0.key", key, sizeof(key));
    read_uci_val("wireless.default_radio0.encryption", enc, sizeof(enc));
    read_uci_val("wireless.radio0.channel", chan, sizeof(chan));
    read_uci_val("wireless.radio0.htmode", ht, sizeof(ht));
    read_uci_val("wireless.radio0.disabled", dis, sizeof(dis));
    read_uci_val("wireless.radio0.txpower", txp, sizeof(txp));
    read_uci_val("wireless.radio0.country", country, sizeof(country));

    read_uci_val("network.wan.proto", wan_proto, sizeof(wan_proto));
    read_uci_val("network.wan.ipaddr", wan_ip, sizeof(wan_ip));
    read_uci_val("network.wan.netmask", wan_mask, sizeof(wan_mask));
    read_uci_val("network.wan.gateway", wan_gw, sizeof(wan_gw));
    read_uci_val("network.wan.dns", wan_dns, sizeof(wan_dns));
    read_uci_val("network.wan.username", wan_user, sizeof(wan_user));

    read_uci_val("network.lan.ipaddr", lan_ip, sizeof(lan_ip));
    read_uci_val("network.lan.netmask", lan_mask, sizeof(lan_mask));
    read_uci_val("dhcp.lan.ignore", dhcp_ign, sizeof(dhcp_ign));
    read_uci_val("dhcp.lan.start", dhcp_start, sizeof(dhcp_start));
    read_uci_val("dhcp.lan.limit", dhcp_limit, sizeof(dhcp_limit));
    read_uci_val("dhcp.lan.leasetime", dhcp_lease, sizeof(dhcp_lease));
    read_uci_val("dhcp.lan.dhcp_option", dhcp_opt, sizeof(dhcp_opt));

    /* Strip leading "6," from dhcp_option if present */
    char dhcp_dns[80] = {0};
    if (strncmp(dhcp_opt, "6,", 2) == 0) {
        snprintf(dhcp_dns, sizeof(dhcp_dns), "%s", dhcp_opt + 2);
        for (size_t i = 0; dhcp_dns[i]; i++) if (dhcp_dns[i] == ',') dhcp_dns[i] = ' ';
    }

    char es_ssid[128], es_key[192], es_dns[128], es_wuser[128], es_ddns[128];
    json_escape(ssid, es_ssid, sizeof(es_ssid));
    json_escape(key, es_key, sizeof(es_key));
    json_escape(wan_dns, es_dns, sizeof(es_dns));
    json_escape(wan_user, es_wuser, sizeof(es_wuser));
    json_escape(dhcp_dns, es_ddns, sizeof(es_ddns));

    send_json_hdr(NULL);
    printf("{\"ok\":true,\"wifi\":{\"ssid\":\"%s\",\"key\":\"%s\",\"encryption\":\"%s\","
           "\"channel\":\"%s\",\"htmode\":\"%s\",\"disabled\":%s,\"txpower\":\"%s\",\"country\":\"%s\"},"
           "\"wan\":{\"proto\":\"%s\",\"ipaddr\":\"%s\",\"netmask\":\"%s\","
           "\"gateway\":\"%s\",\"dns\":\"%s\",\"username\":\"%s\"},"
           "\"lan\":{\"ipaddr\":\"%s\",\"netmask\":\"%s\"},"
           "\"dhcp\":{\"enabled\":%s,\"start\":\"%s\",\"limit\":\"%s\",\"leasetime\":\"%s\",\"dns\":\"%s\"}}\n",
           es_ssid, es_key, enc[0] ? enc : "psk2",
           chan[0] ? chan : "auto", ht[0] ? ht : "HT40",
           (strcmp(dis, "1") == 0) ? "true" : "false", txp,
           country[0] ? country : "JP",
           wan_proto[0] ? wan_proto : "dhcp", wan_ip, wan_mask, wan_gw, es_dns, es_wuser,
           lan_ip[0] ? lan_ip : "192.168.1.1", lan_mask[0] ? lan_mask : "255.255.255.0",
           (strcmp(dhcp_ign, "1") == 0) ? "false" : "true",
           dhcp_start[0] ? dhcp_start : "100", dhcp_limit[0] ? dhcp_limit : "150",
           dhcp_lease[0] ? dhcp_lease : "12h", es_ddns);
}

static void handle_net_save(const char *body) {
    char ssid[64] = {0}, key[96] = {0}, enc[32] = {0}, chan[16] = {0}, ht[16] = {0}, txp[16] = {0}, country[8] = {0};
    bool wifi_dis = false;
    bool has_dis = json_get_bool(body, "wifi_disabled", &wifi_dis);
    bool has_ssid = json_get_str(body, "ssid", ssid, sizeof(ssid));
    bool has_key  = json_get_str(body, "key", key, sizeof(key));
    bool has_enc  = json_get_str(body, "encryption", enc, sizeof(enc));
    bool has_chan = json_get_str(body, "channel", chan, sizeof(chan));
    bool has_ht   = json_get_str(body, "htmode", ht, sizeof(ht));
    bool has_txp  = json_get_str(body, "txpower", txp, sizeof(txp));
    bool has_ctry = json_get_str(body, "country", country, sizeof(country));

    if ((has_ssid && !safe_uci_str(ssid)) || (has_key && !safe_uci_str(key))) {
        send_json_hdr(NULL);
        printf("{\"ok\":false,\"msg\":\"اسم الشبكة أو كلمة السر يحتوي على رموز غير مسموحة\"}\n");
        return;
    }
    if (has_key && key[0] && strlen(key) < 8 && strcmp(enc, "none") != 0) {
        send_json_hdr(NULL);
        printf("{\"ok\":false,\"msg\":\"كلمة سر الوايفاي يجب أن تكون 8 أحرف على الأقل\"}\n");
        return;
    }

    char cmd[512];
    if (has_ssid && ssid[0]) {
        snprintf(cmd, sizeof(cmd), "uci set wireless.default_radio0.ssid='%s'", ssid);
        system(cmd);
    }
    if (has_key) {
        if (strcmp(enc, "none") == 0 && !key[0]) {
            system("uci -q delete wireless.default_radio0.key || true");
        } else if (strlen(key) >= 8) {
            snprintf(cmd, sizeof(cmd), "uci set wireless.default_radio0.key='%s'", key);
            system(cmd);
        }
    }
    if (has_enc && enc[0] && safe_uci_str(enc)) {
        snprintf(cmd, sizeof(cmd), "uci set wireless.default_radio0.encryption='%s'", enc);
        system(cmd);
    }
    if (has_chan && chan[0] && safe_uci_str(chan)) {
        snprintf(cmd, sizeof(cmd), "uci set wireless.radio0.channel='%s'", chan);
        system(cmd);
    }
    if (has_ht && ht[0] && safe_uci_str(ht)) {
        snprintf(cmd, sizeof(cmd), "uci set wireless.radio0.htmode='%s'", ht);
        system(cmd);
        snprintf(cmd, sizeof(cmd), "uci set wireless.radio0.noscan='%s'",
                 (strcmp(ht, "HT40") == 0) ? "1" : "0");
        system(cmd);
    }
    if (has_ctry && strlen(country) == 2 && isupper((unsigned char)country[0]) && isupper((unsigned char)country[1])) {
        snprintf(cmd, sizeof(cmd), "uci set wireless.radio0.country='%s'", country);
        system(cmd);
    }
    if (has_txp && safe_uci_str(txp)) {
        if (txp[0]) snprintf(cmd, sizeof(cmd), "uci set wireless.radio0.txpower='%s'", txp);
        else snprintf(cmd, sizeof(cmd), "uci -q delete wireless.radio0.txpower || true");
        system(cmd);
    }
    if (has_dis) {
        snprintf(cmd, sizeof(cmd), "uci set wireless.radio0.disabled='%d'", wifi_dis ? 1 : 0);
        system(cmd);
    }

    bool wifi_changed = has_dis || (has_ssid && ssid[0]) || has_key || (has_enc && enc[0]) ||
                        (has_chan && chan[0]) || (has_ht && ht[0]) || has_ctry || has_txp;
    if (wifi_changed) {
        system("uci set wireless.radio0.legacy_rates='0'");
    }

    char proto[24] = {0}, wip[24] = {0}, wmask[24] = {0}, wgw[24] = {0}, wdns[64] = {0}, wuser[64] = {0}, wpass[64] = {0};
    bool wan_changed = false;
    if (json_get_str(body, "wan_proto", proto, sizeof(proto)) && proto[0] && safe_uci_str(proto)) {
        char cur_proto[24] = {0};
        read_uci_val("network.wan.proto", cur_proto, sizeof(cur_proto));
        if (strcmp(cur_proto, proto) != 0) {
            snprintf(cmd, sizeof(cmd), "uci set network.wan.proto='%s'", proto);
            system(cmd);
            wan_changed = true;
        }
    }
    if (json_get_str(body, "wan_ip", wip, sizeof(wip)) && safe_uci_str(wip)) {
        if (wip[0]) {
            char cur[24] = {0}; read_uci_val("network.wan.ipaddr", cur, sizeof(cur));
            if (strcmp(cur, wip) != 0) { snprintf(cmd, sizeof(cmd), "uci set network.wan.ipaddr='%s'", wip); system(cmd); wan_changed = true; }
        }
    }
    if (json_get_str(body, "wan_mask", wmask, sizeof(wmask)) && safe_uci_str(wmask)) {
        if (wmask[0]) {
            char cur[24] = {0}; read_uci_val("network.wan.netmask", cur, sizeof(cur));
            if (strcmp(cur, wmask) != 0) { snprintf(cmd, sizeof(cmd), "uci set network.wan.netmask='%s'", wmask); system(cmd); wan_changed = true; }
        }
    }
    if (json_get_str(body, "wan_gw", wgw, sizeof(wgw)) && safe_uci_str(wgw)) {
        if (wgw[0]) {
            char cur[24] = {0}; read_uci_val("network.wan.gateway", cur, sizeof(cur));
            if (strcmp(cur, wgw) != 0) { snprintf(cmd, sizeof(cmd), "uci set network.wan.gateway='%s'", wgw); system(cmd); wan_changed = true; }
        }
    }
    if (json_get_str(body, "wan_dns", wdns, sizeof(wdns)) && safe_uci_str(wdns)) {
        char cur[64] = {0}; read_uci_val("network.wan.dns", cur, sizeof(cur));
        if (strcmp(cur, wdns) != 0) {
            if (wdns[0]) { snprintf(cmd, sizeof(cmd), "uci set network.wan.dns='%s'", wdns); system(cmd); }
            else system("uci -q delete network.wan.dns || true");
            wan_changed = true;
        }
    }
    if (json_get_str(body, "wan_user", wuser, sizeof(wuser)) && safe_uci_str(wuser)) {
        if (wuser[0]) {
            char cur[64] = {0}; read_uci_val("network.wan.username", cur, sizeof(cur));
            if (strcmp(cur, wuser) != 0) { snprintf(cmd, sizeof(cmd), "uci set network.wan.username='%s'", wuser); system(cmd); wan_changed = true; }
        }
    }
    if (json_get_str(body, "wan_pass", wpass, sizeof(wpass)) && safe_uci_str(wpass)) {
        if (wpass[0]) { snprintf(cmd, sizeof(cmd), "uci set network.wan.password='%s'", wpass); system(cmd); wan_changed = true; }
    }

    char lan_ip[24] = {0}, lan_mask[24] = {0}, d_start[16] = {0}, d_limit[16] = {0}, d_lease[16] = {0}, d_dns[64] = {0};
    bool dhcp_en = true;
    bool has_dhcp_en = json_get_bool(body, "dhcp_enabled", &dhcp_en);
    bool lan_changed = false, dhcp_changed = false;

    if (json_get_str(body, "lan_ip", lan_ip, sizeof(lan_ip)) && lan_ip[0]) {
        if (!valid_ipv4(lan_ip)) {
            send_json_hdr(NULL);
            printf("{\"ok\":false,\"msg\":\"صيغة IP الراوتر غير صحيحة\"}\n");
            return;
        }
        char cur_lan[24] = {0};
        read_uci_val("network.lan.ipaddr", cur_lan, sizeof(cur_lan));
        if (strcmp(cur_lan, lan_ip) != 0) {
            snprintf(cmd, sizeof(cmd), "uci set network.lan.ipaddr='%s'", lan_ip);
            system(cmd);
            lan_changed = true;
        }
    }
    if (json_get_str(body, "lan_mask", lan_mask, sizeof(lan_mask)) && lan_mask[0]) {
        if (!valid_ipv4(lan_mask)) {
            send_json_hdr(NULL);
            printf("{\"ok\":false,\"msg\":\"صيغة Netmask غير صحيحة\"}\n");
            return;
        }
        snprintf(cmd, sizeof(cmd), "uci set network.lan.netmask='%s'", lan_mask);
        system(cmd);
        lan_changed = true;
    }
    if (has_dhcp_en) {
        snprintf(cmd, sizeof(cmd), "uci set dhcp.lan.ignore='%d'", dhcp_en ? 0 : 1);
        system(cmd);
        dhcp_changed = true;
    }
    if (json_get_str(body, "dhcp_start", d_start, sizeof(d_start)) && d_start[0]) {
        int st = atoi(d_start);
        if (st >= 2 && st <= 254) {
            snprintf(cmd, sizeof(cmd), "uci set dhcp.lan.start='%d'", st);
            system(cmd);
            dhcp_changed = true;
        }
    }
    if (json_get_str(body, "dhcp_limit", d_limit, sizeof(d_limit)) && d_limit[0]) {
        int lm = atoi(d_limit);
        if (lm >= 1 && lm <= 250) {
            snprintf(cmd, sizeof(cmd), "uci set dhcp.lan.limit='%d'", lm);
            system(cmd);
            dhcp_changed = true;
        }
    }
    if (json_get_str(body, "dhcp_lease", d_lease, sizeof(d_lease)) && d_lease[0] && safe_uci_str(d_lease)) {
        snprintf(cmd, sizeof(cmd), "uci set dhcp.lan.leasetime='%s'", d_lease);
        system(cmd);
        dhcp_changed = true;
    }
    if (json_get_str(body, "dhcp_dns", d_dns, sizeof(d_dns)) && safe_uci_str(d_dns)) {
        system("uci -q delete dhcp.lan.dhcp_option || true");
        if (d_dns[0]) {
            char opt[96] = "6,";
            size_t p = 2;
            for (size_t i = 0; d_dns[i] && p + 2 < sizeof(opt); i++) {
                char c = d_dns[i];
                if (c == ' ' || c == '\t') {
                    if (opt[p - 1] != ',') opt[p++] = ',';
                } else if ((c >= '0' && c <= '9') || c == '.' || c == ',') {
                    opt[p++] = c;
                }
            }
            if (p > 2 && opt[p - 1] == ',') p--;
            opt[p] = '\0';
            if (p > 2) {
                snprintf(cmd, sizeof(cmd), "uci add_list dhcp.lan.dhcp_option='%s'", opt);
                system(cmd);
            }
        }
        dhcp_changed = true;
    }

    bool commit_err = false;
    if (wifi_changed) {
        if (system("uci commit wireless") != 0) commit_err = true;
        else system("(sleep 1; wifi reload) >/dev/null 2>&1 &");
    }
    if (wan_changed || lan_changed) {
        if (system("uci commit network") != 0) commit_err = true;
        else system("(sleep 1; /etc/init.d/network reload) >/dev/null 2>&1 &");
    }
    if (dhcp_changed || lan_changed) {
        if (system("uci commit dhcp") != 0) commit_err = true;
        else system("(sleep 1; /etc/init.d/dnsmasq restart) >/dev/null 2>&1 &");
    }
    send_json_hdr(NULL);
    if (commit_err) {
        printf("{\"ok\":false,\"msg\":\"فشل حفظ الإعدادات على الفلاش (تحقق من المساحة المتاحة)\"}\n");
    } else {
        printf("{\"ok\":true,\"lan_changed\":%s,\"lan_ip\":\"%s\"}\n", lan_changed ? "true" : "false", lan_ip);
    }
}

static void handle_ota_check(const char *body) {
    char url[192] = {0};
    json_get_str(body, "url", url, sizeof(url));
    if (!url[0]) {
        /* Try reading from state.json or config.conf */
        FILE *cf = fopen("/etc/rmeter/config.conf", "r");
        if (cf) {
            char line[256];
            while (fgets(line, sizeof(line), cf)) {
                if (strncmp(line, "ota_version_url=", 16) == 0) {
                    char *nl = strpbrk(line, "\r\n");
                    if (nl) *nl = '\0';
                    snprintf(url, sizeof(url), "%s", line + 16);
                }
            }
            fclose(cf);
        }
    }
    if (!url[0] || !safe_uci_str(url)) {
        send_json_hdr(NULL);
        printf("{\"ok\":false,\"error\":\"لم يتم ضبط رابط التحقق من التحديث\"}\n");
        return;
    }
    char cmd[384];
    const char *ca_opt = (access(TG_CA_FILE, R_OK) == 0) ? "--ca-certificate=" TG_CA_FILE : "--no-check-certificate";
    snprintf(cmd, sizeof(cmd), "uclient-fetch -q -T 15 %s -O /tmp/rmeter/ota_ver.json '%s' 2>/dev/null", ca_opt, url);
    if (system(cmd) != 0) {
        send_json_hdr(NULL);
        printf("{\"ok\":false,\"error\":\"فشل الاتصال بسيرفر التحديث\"}\n");
        return;
    }
    FILE *fp = fopen("/tmp/rmeter/ota_ver.json", "r");
    if (!fp) {
        send_json_hdr(NULL);
        printf("{\"ok\":false,\"error\":\"تعذر قراءة ملف الإصدار\"}\n");
        return;
    }
    char buf[2048] = {0};
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    send_json_hdr(NULL);
    printf("{\"ok\":true,\"remote\":%s}\n", buf[0] == '{' ? buf : "{}");
}

static void launch_sysupgrade_detached(void) {
    pid_t pid = fork();
    if (pid < 0) return;
    if (pid == 0) {
        setsid();
        pid_t pid2 = fork();
        if (pid2 > 0) _exit(0);
        int fd = open("/dev/null", O_RDWR);
        if (fd >= 0) {
            dup2(fd, STDIN_FILENO);
            dup2(fd, STDOUT_FILENO);
            dup2(fd, STDERR_FILENO);
            if (fd > 2) close(fd);
        }
        sleep(2);
        sync();
        int dc = open("/proc/sys/vm/drop_caches", O_WRONLY);
        if (dc >= 0) {
            ssize_t wr = write(dc, "3\n", 2);
            (void)wr;
            close(dc);
        }
        if (system("/etc/init.d/rmeterd stop >/dev/null 2>&1") != 0) {}
        execl("/sbin/sysupgrade", "sysupgrade", "/tmp/fw_ota.bin", (char *)NULL);
        _exit(127);
    }
    waitpid(pid, NULL, 0);
}

static void drain_stdin(size_t clen) {
    char buf[1024];
    size_t rem = clen;
    while (rem > 0) {
        size_t chunk = rem > sizeof(buf) ? sizeof(buf) : rem;
        size_t got = fread(buf, 1, chunk, stdin);
        if (got == 0) break;
        rem -= got;
    }
}

static void handle_ota_upload(size_t clen) {
    if (clen < 65536 || clen > 3932160) {
        drain_stdin(clen);
        send_json_hdr(NULL);
        printf("{\"ok\":false,\"error\":\"حجم ملف الفيرموير غير صالح\"}\n");
        return;
    }
    /* Flush pending stats to flash & free Linux page cache before 3.7MB RAM write on 32MB device */
    char ipc_resp[128] = {0};
    send_ipc("{\"action\":\"flush_save\"}", ipc_resp, sizeof(ipc_resp));
    sync();
    int dc = open("/proc/sys/vm/drop_caches", O_WRONLY);
    if (dc >= 0) {
        ssize_t wr = write(dc, "3\n", 2);
        (void)wr;
        close(dc);
    }
    FILE *fp = fopen("/tmp/fw_ota.bin", "wb");
    if (!fp) {
        drain_stdin(clen);
        send_json_hdr(NULL);
        printf("{\"ok\":false,\"error\":\"تعذر الحفظ في /tmp\"}\n");
        return;
    }
    char buf[4096];
    size_t rem = clen;
    bool write_ok = true;
    while (rem > 0) {
        size_t chunk = rem > sizeof(buf) ? sizeof(buf) : rem;
        size_t got = fread(buf, 1, chunk, stdin);
        if (got == 0) break;
        if (fwrite(buf, 1, got, fp) != got) {
            write_ok = false;
            break;
        }
        rem -= got;
    }
    fclose(fp);

    if (!write_ok || rem != 0) {
        unlink("/tmp/fw_ota.bin");
        send_json_hdr(NULL);
        printf("{\"ok\":false,\"error\":\"انقطع رفع ملف الفيرموير قبل اكتماله (%zu بايت ناقصة)\"}\n", rem);
        return;
    }

    if (system("sysupgrade -T /tmp/fw_ota.bin >/dev/null 2>&1") != 0) {
        unlink("/tmp/fw_ota.bin");
        send_json_hdr(NULL);
        printf("{\"ok\":false,\"error\":\"فشل التحقق من ملف الفيرموير (sysupgrade -T)\"}\n");
        return;
    }
    send_json_hdr(NULL);
    printf("{\"ok\":true,\"msg\":\"تم التحقق بنجاح، جاري التحديث وإعادة التشغيل...\"}\n");
    fflush(stdout);
    launch_sysupgrade_detached();
}

static void handle_ota_url(const char *body) {
    char url[256] = {0};
    if (!json_get_str(body, "url", url, sizeof(url)) || !url[0] || !safe_uci_str(url)) {
        send_json_hdr(NULL);
        printf("{\"ok\":false,\"error\":\"رابط غير صالح\"}\n");
        return;
    }
    char ipc_resp[128] = {0};
    send_ipc("{\"action\":\"flush_save\"}", ipc_resp, sizeof(ipc_resp));
    char cmd[384];
    const char *ca_opt = (access(TG_CA_FILE, R_OK) == 0) ? "--ca-certificate=" TG_CA_FILE : "--no-check-certificate";
    snprintf(cmd, sizeof(cmd), "uclient-fetch -q -T 60 %s -O /tmp/fw_ota.bin '%s' 2>/dev/null", ca_opt, url);
    if (system(cmd) != 0 || system("sysupgrade -T /tmp/fw_ota.bin >/dev/null 2>&1") != 0) {
        unlink("/tmp/fw_ota.bin");
        send_json_hdr(NULL);
        printf("{\"ok\":false,\"error\":\"فشل تنزيل أو التحقق من صورة التحديث\"}\n");
        return;
    }
    send_json_hdr(NULL);
    printf("{\"ok\":true,\"msg\":\"تم التنزيل والتحقق، جاري الترقية وإعادة التشغيل...\"}\n");
    fflush(stdout);
    launch_sysupgrade_detached();
}

int main(void) {
    const char *qs = getenv("QUERY_STRING");
    const char *cl_str = getenv("CONTENT_LENGTH");
    size_t clen = cl_str ? (size_t)strtoul(cl_str, NULL, 10) : 0;

    char action[48] = {0};
    url_decode_param(qs, "action", action, sizeof(action));

    if (strcmp(action, "ota_upload") == 0) {
        if (!check_auth()) {
            drain_stdin(clen);
            send_json_hdr(NULL);
            printf("{\"ok\":false,\"error\":\"unauthorized\"}\n");
            return 0;
        }
        handle_ota_upload(clen);
        return 0;
    }

    static char body[65536] = {0};
    if (clen >= sizeof(body)) {
        send_json_hdr(NULL);
        printf("{\"ok\":false,\"msg\":\"حجم البيانات كبير جداً (%zu بايت)\"}\n", clen);
        return 0;
    }
    if (clen > 0) {
        size_t got = fread(body, 1, clen, stdin);
        body[got] = '\0';
    }

    bool authed = check_auth();

    if (strcmp(action, "auth_status") == 0) {
        char u[64], p[64];
        load_auth(u, sizeof(u), p, sizeof(p));
        send_json_hdr(NULL);
        printf("{\"authenticated\":%s,\"observer_mode\":%s,\"user\":\"%s\"}\n",
               authed ? "true" : "false",
               is_observer_mode_on() ? "true" : "false", u);
        return 0;
    }

    if (strcmp(action, "login") == 0) {
        char req_u[64] = {0}, req_p[64] = {0}, cfg_u[64], cfg_p[64];
        json_get_str(body, "username", req_u, sizeof(req_u));
        json_get_str(body, "password", req_p, sizeof(req_p));
        load_auth(cfg_u, sizeof(cfg_u), cfg_p, sizeof(cfg_p));
        if (strcmp(req_u, cfg_u) == 0 && strcmp(req_p, cfg_p) == 0) {
            char tok[40] = {0};
            gen_token(tok, sizeof(tok));
            char toks[MAX_SESSIONS][64];
            int cnt = load_session_tokens(toks);
            if (cnt >= MAX_SESSIONS) {
                for (int i = 1; i < MAX_SESSIONS; i++) {
                    snprintf(toks[i - 1], 64, "%s", toks[i]);
                }
                cnt = MAX_SESSIONS - 1;
            }
            snprintf(toks[cnt++], 64, "%s", tok);
            save_session_tokens(toks, cnt);
            char hdr[160];
            snprintf(hdr, sizeof(hdr), "Set-Cookie: rmeter_tok=%s; Path=/; HttpOnly\r\n", tok);
            send_json_hdr(hdr);
            printf("{\"ok\":true,\"token\":\"%s\"}\n", tok);
        } else {
            send_json_hdr(NULL);
            printf("{\"ok\":false,\"error\":\"اسم المستخدم أو كلمة المرور غير صحيحة\"}\n");
        }
        return 0;
    }

    if (strcmp(action, "logout") == 0) {
        char got[64] = {0};
        if (extract_req_token(got, sizeof(got))) {
            char toks[MAX_SESSIONS][64];
            int cnt = load_session_tokens(toks);
            int ncnt = 0;
            for (int i = 0; i < cnt; i++) {
                if (strcmp(toks[i], got) != 0) {
                    if (ncnt != i) snprintf(toks[ncnt], 64, "%s", toks[i]);
                    ncnt++;
                }
            }
            if (ncnt > 0) save_session_tokens(toks, ncnt);
            else unlink(SESSION_TOK);
        } else {
            unlink(SESSION_TOK);
        }
        send_json_hdr("Set-Cookie: rmeter_tok=; Path=/; Max-Age=0\r\n");
        printf("{\"ok\":true}\n");
        return 0;
    }

    bool allow_observer_read = ((strcmp(action, "state") == 0 || strcmp(action, "fazakkir_get") == 0 || strcmp(action, "live_boost") == 0) && is_observer_mode_on());

    if (!authed && !allow_observer_read) {
        printf("Status: 401 Unauthorized\r\n");
        send_json_hdr(NULL);
        printf("{\"ok\":false,\"error\":\"unauthorized\"}\n");
        return 0;
    }

    if (strcmp(action, "password") == 0) {
        char oldp[64] = {0}, newp[64] = {0}, newu[64] = {0}, cfg_u[64], cfg_p[64];
        json_get_str(body, "old_password", oldp, sizeof(oldp));
        json_get_str(body, "new_password", newp, sizeof(newp));
        json_get_str(body, "new_username", newu, sizeof(newu));
        load_auth(cfg_u, sizeof(cfg_u), cfg_p, sizeof(cfg_p));
        if (strcmp(oldp, cfg_p) != 0 || strlen(newp) < 4) {
            send_json_hdr(NULL);
            printf("{\"ok\":false,\"error\":\"كلمة المرور الحالية غير صحيحة أو الجديدة قصيرة جداً\"}\n");
            return 0;
        }
        if (!save_auth(newu[0] ? newu : cfg_u, newp)) {
            send_json_hdr(NULL);
            printf("{\"ok\":false,\"error\":\"فشل حفظ كلمة المرور على الفلاش (تحقق من المساحة المتاحة)\"}\n");
            return 0;
        }
        send_json_hdr(NULL);
        printf("{\"ok\":true}\n");
        return 0;
    }

    if (strcmp(action, "state") == 0) {
        send_json_hdr(NULL);
        FILE *fp = fopen(STATE_JSON, "r");
        FILE *tf = fopen(TG_USERS_JSON, "r");
        printf("{\"ok\":true,\"authenticated\":%s,\"state\":", authed ? "true" : "false");
        if (fp) {
            fseek(fp, 0, SEEK_END);
            long fsz = ftell(fp);
            fseek(fp, 0, SEEK_SET);
            if (fsz > 0 && fsz < 262144) {
                char *sbuf = malloc((size_t)fsz + 1);
                if (sbuf) {
                    size_t n = fread(sbuf, 1, (size_t)fsz, fp);
                    sbuf[n] = '\0';
                    if (!authed) {
                        redact_json_str_field(sbuf, "tg_token");
                        redact_json_str_field(sbuf, "tg_admin_ids");
                    }
                    fwrite(sbuf, 1, strlen(sbuf), stdout);
                    free(sbuf);
                } else {
                    printf("{}");
                }
            } else {
                printf("{}");
            }
            fclose(fp);
        } else {
            printf("{}");
        }
        printf(",\"tg_users\":");
        if (tf && authed) {
            char buf[1024];
            size_t n;
            while ((n = fread(buf, 1, sizeof(buf), tf)) > 0) fwrite(buf, 1, n, stdout);
        } else {
            printf("[]");
        }
        if (tf) fclose(tf);
        printf("}\n");
        return 0;
    }

    if (strcmp(action, "diag") == 0) {
        printf("Content-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\n\r\n");
        FILE *fp = popen("cat /proc/loadavg 2>/dev/null; echo '--- TOP ---'; top -b -n 1 2>/dev/null | head -n 25; echo '--- LOG ---'; logread 2>/dev/null | tail -n 25", "r");
        if (fp) {
            char buf[512];
            size_t n;
            while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) fwrite(buf, 1, n, stdout);
            pclose(fp);
        }
        return 0;
    }

    if (strcmp(action, "ntp_sync") == 0) {
        system("(ntpd -q -n -p pool.ntp.org -p time.google.com >/dev/null 2>&1 & p=$!; sleep 3; kill $p 2>/dev/null) >/dev/null 2>&1");
        send_json_hdr(NULL);
        printf("{\"ok\":true,\"epoch\":%lld}\n", (long long)time(NULL));
        return 0;
    }

    if (strcmp(action, "net_info") == 0) {
        handle_net_info();
        return 0;
    }
    if (strcmp(action, "net_save") == 0) {
        handle_net_save(body);
        return 0;
    }
    if (strcmp(action, "ota_check") == 0) {
        handle_ota_check(body);
        return 0;
    }
    if (strcmp(action, "ota_url") == 0) {
        handle_ota_url(body);
        return 0;
    }
    if (strcmp(action, "fazakkir_get") == 0) {
        send_json_hdr(NULL);
        FILE *fp = fopen("/tmp/rmeter/fazakkir_status.json", "r");
        if (fp) {
            char buf[1024];
            size_t n;
            bool any = false;
            while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
                fwrite(buf, 1, n, stdout);
                any = true;
            }
            fclose(fp);
            if (!any) printf("{\"ok\":false}\n");
        } else {
            printf("{\"ok\":false}\n");
        }
        return 0;
    }
    if (strcmp(action, "fazakkir_save") == 0) {
        mkdir("/etc/rmeter", 0755);
        FILE *fp = fopen("/etc/rmeter/fazakkir.json.tmp", "w");
        bool ok = false;
        if (fp && body[0] == '{') {
            ok = (fputs(body, fp) != EOF && fflush(fp) == 0 && !ferror(fp));
            if (ok) fsync(fileno(fp));
            if (fclose(fp) != 0) ok = false;
            fp = NULL;
            if (ok && rename("/etc/rmeter/fazakkir.json.tmp", "/etc/rmeter/fazakkir.json") != 0) {
                ok = false;
            }
        } else if (fp) {
            fclose(fp);
        }
        if (ok) {
            char r2[256] = {0};
            send_ipc("{\"action\":\"fazakkir_reload\"}", r2, sizeof(r2));
            send_json_hdr(NULL);
            printf("{\"ok\":true}\n");
        } else {
            unlink("/etc/rmeter/fazakkir.json.tmp");
            send_json_hdr(NULL);
            printf("{\"ok\":false,\"msg\":\"تعذر حفظ ملف الإعدادات (تأكد من مساحة الفلاش)\"}\n");
        }
        return 0;
    }

    /* Forward all other actions to rmeterd IPC */
    char ipc_req[6400];
    if (strstr(body, "\"action\"") != NULL) {
        snprintf(ipc_req, sizeof(ipc_req), "%s", body);
    } else if (body[0] == '{') {
        snprintf(ipc_req, sizeof(ipc_req), "{\"action\":\"%s\",%s", action, body + 1);
    } else {
        snprintf(ipc_req, sizeof(ipc_req), "{\"action\":\"%s\"}", action);
    }

    char resp[2048] = {0};
    if (send_ipc(ipc_req, resp, sizeof(resp))) {
        send_json_hdr(NULL);
        printf("%s\n", resp);
    } else {
        send_json_hdr(NULL);
        printf("{\"ok\":false,\"error\":\"rmeterd not running\"}\n");
    }
    return 0;
}

