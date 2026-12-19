#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../src/rmeter.h"
#include "../src/meter.h"
#include "../src/firewall.h"
#include "../src/fazakkir.h"

static char s_last_tg_msg[1024] = {0};
static int s_tg_send_cnt = 0;

bool telegram_send_message(const char *chat_id, const char *text, const char *kb) {
    (void)chat_id; (void)kb;
    if (text) snprintf(s_last_tg_msg, sizeof(s_last_tg_msg), "%s", text);
    s_tg_send_cnt++;
    return true;
}

extern int __real_system(const char *cmd);
extern FILE *__real_popen(const char *cmd, const char *type);

static char s_cmds[64][512];
static int s_cmd_cnt = 0;
static int s_ipt_c_cnt = 0;

static char s_dl_ips[16][32];
static uint64_t s_dl_bytes[16];
static int s_dl_cnt = 0;

static char s_ul_ips[16][32];
static uint64_t s_ul_bytes[16];
static int s_ul_cnt = 0;
static const char *s_mock_neigh = NULL;
static const char *s_mock_leases = NULL;

static bool list_has_ip(char ips[][32], int cnt, const char *ip) {
    for (int i = 0; i < cnt; i++) {
        if (strcmp(ips[i], ip) == 0) return true;
    }
    return false;
}

static void list_add_ip(char ips[][32], uint64_t *bytes, int *cnt, const char *ip) {
    if (*cnt >= 16) return;
    snprintf(ips[*cnt], 32, "%s", ip);
    bytes[*cnt] = 0;
    (*cnt)++;
}

static bool list_del_ip(char ips[][32], uint64_t *bytes, int *cnt, const char *ip) {
    for (int i = 0; i < *cnt; i++) {
        if (strcmp(ips[i], ip) == 0) {
            for (int j = i; j + 1 < *cnt; j++) {
                memcpy(ips[j], ips[j + 1], 32);
                bytes[j] = bytes[j + 1];
            }
            (*cnt)--;
            return true;
        }
    }
    return false;
}

int __wrap_system(const char *cmd) {
    if (!cmd) return 0;
    if (s_cmd_cnt < 64) {
        snprintf(s_cmds[s_cmd_cnt++], sizeof(s_cmds[0]), "%s", cmd);
    }
    char ip[32] = {0};
    if (strstr(cmd, "iptables -C ")) {
        s_ipt_c_cnt++;
        const char *p = strstr(cmd, "-d ");
        if (p && sscanf(p + 3, "%31s", ip) == 1 && strstr(cmd, "RMETER_DL")) {
            return list_has_ip(s_dl_ips, s_dl_cnt, ip) ? 0 : 1;
        }
        p = strstr(cmd, "-s ");
        if (p && sscanf(p + 3, "%31s", ip) == 1 && strstr(cmd, "RMETER_UL")) {
            return list_has_ip(s_ul_ips, s_ul_cnt, ip) ? 0 : 1;
        }
        return 0;
    }
    if (strstr(cmd, "iptables -A RMETER_DL") && strstr(cmd, "-d ")) {
        const char *p = strstr(cmd, "-d ");
        if (p && sscanf(p + 3, "%31s", ip) == 1) list_add_ip(s_dl_ips, s_dl_bytes, &s_dl_cnt, ip);
    } else if (strstr(cmd, "iptables -A RMETER_UL") && strstr(cmd, "-s ")) {
        const char *p = strstr(cmd, "-s ");
        if (p && sscanf(p + 3, "%31s", ip) == 1) list_add_ip(s_ul_ips, s_ul_bytes, &s_ul_cnt, ip);
    } else if (strstr(cmd, "iptables -D RMETER_DL") && strstr(cmd, "-d ")) {
        const char *p = strstr(cmd, "-d ");
        if (p && sscanf(p + 3, "%31s", ip) == 1) {
            return list_del_ip(s_dl_ips, s_dl_bytes, &s_dl_cnt, ip) ? 0 : 1;
        }
        return 1;
    } else if (strstr(cmd, "iptables -D RMETER_UL") && strstr(cmd, "-s ")) {
        const char *p = strstr(cmd, "-s ");
        if (p && sscanf(p + 3, "%31s", ip) == 1) {
            return list_del_ip(s_ul_ips, s_ul_bytes, &s_ul_cnt, ip) ? 0 : 1;
        }
        return 1;
    } else if (strstr(cmd, "iptables -F RMETER_DL")) {
        s_dl_cnt = 0;
    } else if (strstr(cmd, "iptables -F RMETER_UL")) {
        s_ul_cnt = 0;
    }
    return 0;
}

static uint64_t s_mock_rx = 0, s_mock_tx = 0;
static int s_mock_delay_ms = 0;
static const char *s_mock_arp = NULL;
static const char *s_mock_iw_assoc = NULL;
static const char *s_mock_fazakkir_cfg = NULL;
static const char *s_mock_uclient_resp = NULL;
static int s_uclient_calls = 0;
static char s_last_uclient_cmd[512] = {0};

FILE *__wrap_popen(const char *cmd, const char *type) {
    (void)type;
    if (cmd && strstr(cmd, "uclient-fetch")) {
        s_uclient_calls++;
        snprintf(s_last_uclient_cmd, sizeof(s_last_uclient_cmd), "%s", cmd);
        FILE *f = tmpfile();
        if (s_mock_uclient_resp) fputs(s_mock_uclient_resp, f);
        rewind(f);
        return f;
    }
    if (cmd && strstr(cmd, "iptables -L RMETER_DL")) {
        if (s_mock_delay_ms > 0) {
            struct timespec ts = {s_mock_delay_ms / 1000, (s_mock_delay_ms % 1000) * 1000000L};
            nanosleep(&ts, NULL);
        }
        FILE *f = tmpfile();
        fprintf(f, "Chain RMETER_DL (1 references)\n pkts bytes target prot opt in out source destination\n");
        for (int i = 0; i < s_dl_cnt; i++) {
            fprintf(f, " 100 %llu RETURN all -- !br-lan br-lan 0.0.0.0/0 %s\n",
                    (unsigned long long)s_dl_bytes[i], s_dl_ips[i]);
        }
        if (strstr(cmd, "iptables -L RMETER_UL")) {
            fprintf(f, "Chain RMETER_UL (1 references)\n pkts bytes target prot opt in out source destination\n");
            for (int i = 0; i < s_ul_cnt; i++) {
                fprintf(f, " 100 %llu RETURN all -- br-lan !br-lan %s 0.0.0.0/0\n",
                        (unsigned long long)s_ul_bytes[i], s_ul_ips[i]);
            }
        }
        rewind(f);
        return f;
    }
    if (cmd && strstr(cmd, "iptables -L RMETER_UL")) {
        FILE *f = tmpfile();
        fprintf(f, "Chain RMETER_UL (1 references)\n pkts bytes target prot opt in out source destination\n");
        for (int i = 0; i < s_ul_cnt; i++) {
            fprintf(f, " 100 %llu RETURN all -- br-lan !br-lan %s 0.0.0.0/0\n",
                    (unsigned long long)s_ul_bytes[i], s_ul_ips[i]);
        }
        rewind(f);
        return f;
    }
    if (cmd && strstr(cmd, "__RMETER_TC_DL__")) {
        FILE *f = tmpfile();
        fprintf(f, "Chain RMETER_DL (1 references)\n pkts bytes target prot opt in out source destination\n");
        for (int i = 0; i < s_dl_cnt; i++) {
            fprintf(f, " 100 %llu RETURN all -- !br-lan br-lan 0.0.0.0/0 %s\n",
                    (unsigned long long)s_dl_bytes[i], s_dl_ips[i]);
        }
        fprintf(f, "Chain RMETER_UL (1 references)\n pkts bytes target prot opt in out source destination\n");
        for (int i = 0; i < s_ul_cnt; i++) {
            fprintf(f, " 100 %llu RETURN all -- br-lan !br-lan %s 0.0.0.0/0\n",
                    (unsigned long long)s_ul_bytes[i], s_ul_ips[i]);
        }
        rewind(f);
        return f;
    }
    if (cmd && (strstr(cmd, "iwinfo") || strstr(cmd, "ip route") || strstr(cmd, "neigh show"))) {
        FILE *f = tmpfile();
        if (strstr(cmd, "ip route")) fprintf(f, "default via 2.2.2.2 dev eth1\n");
        else if (strstr(cmd, "neigh show") && s_mock_neigh) fprintf(f, "%s", s_mock_neigh);
        else if (strstr(cmd, "assoclist") && s_mock_iw_assoc) fprintf(f, "%s", s_mock_iw_assoc);
        rewind(f);
        return f;
    }
    return __real_popen(cmd, type);
}

int __wrap_pclose(FILE *stream) {
    return fclose(stream);
}

extern FILE *__real_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode) {
    if (path && strcmp(path, "/sys/class/net/eth1/statistics/rx_bytes") == 0) {
        FILE *f = tmpfile();
        fprintf(f, "%llu\n", (unsigned long long)s_mock_rx);
        rewind(f);
        return f;
    }
    if (path && strcmp(path, "/sys/class/net/eth1/statistics/tx_bytes") == 0) {
        FILE *f = tmpfile();
        fprintf(f, "%llu\n", (unsigned long long)s_mock_tx);
        rewind(f);
        return f;
    }
    if (path && strcmp(path, "/etc/rmeter/fazakkir.json") == 0 && s_mock_fazakkir_cfg) {
        FILE *f = tmpfile();
        fputs(s_mock_fazakkir_cfg, f);
        rewind(f);
        return f;
    }
    if (path && strcmp(path, "/proc/net/arp") == 0 && s_mock_arp) {
        FILE *f = tmpfile();
        fprintf(f, "IP address       HW type     Flags       HW address            Mask     Device\n%s", s_mock_arp);
        rewind(f);
        return f;
    }
    if (path && strcmp(path, "/tmp/dhcp.leases") == 0 && s_mock_leases) {
        FILE *f = tmpfile();
        fputs(s_mock_leases, f);
        rewind(f);
        return f;
    }
    return __real_fopen(path, mode);
}

static void test_htb_global_and_headroom(void) {
    s_cmd_cnt = 0;
    rmeter_device_t devs[1];
    memset(devs, 0, sizeof(devs));
    snprintf(devs[0].mac, sizeof(devs[0].mac), "AA:BB:CC:DD:EE:01");
    snprintf(devs[0].ip, sizeof(devs[0].ip), "192.168.1.10");

    /* Global WAN cap alone (no per-device cap or VIP) must still create HTB root */
    fw_apply_tc(devs, 1, "br-lan", "eth1", 30000, 10000);
    bool has_dl_root = false, has_ul_root = false;
    for (int i = 0; i < s_cmd_cnt; i++) {
        if (strstr(s_cmds[i], "tc qdisc add dev br-lan root handle 1: htb") &&
            strstr(s_cmds[i], "rate 31800kbit ceil 31800kbit")) {
            has_dl_root = true;
        }
        if (strstr(s_cmds[i], "tc qdisc add dev eth1 root handle 2: htb") &&
            strstr(s_cmds[i], "rate 10200kbit ceil 10200kbit")) {
            has_ul_root = true;
        }
    }
    assert(has_dl_root && has_ul_root);

    /* Per-device 30 Mbps DL (+6%) and 10 Mbps UL (+2%) cap must include burst, cburst, quantum */
    s_cmd_cnt = 0;
    devs[0].cap_down_kbps = 30000;
    devs[0].cap_up_kbps = 10000;
    fw_apply_tc(devs, 1, "br-lan", "eth1", 0, 0);
    bool has_dev_dl = false, has_dev_ul = false;
    for (int i = 0; i < s_cmd_cnt; i++) {
        if (strstr(s_cmds[i], "tc class add dev br-lan parent 1:1 classid 1:10 htb") &&
            strstr(s_cmds[i], "rate 31800kbit ceil 31800kbit burst 65536 cburst 65536 quantum 39750")) {
            has_dev_dl = true;
        }
        if (strstr(s_cmds[i], "tc class add dev eth1 parent 2:1 classid 2:10 htb") &&
            strstr(s_cmds[i], "rate 10200kbit ceil 10200kbit burst 25500 cburst 25500 quantum 12750")) {
            has_dev_ul = true;
        }
    }
    assert(has_dev_dl && has_dev_ul);
    printf("[PASS] test_htb_global_and_headroom\n");
}

static void test_ipt_ip_reuse_and_no_fork_storm(void) {
    s_dl_cnt = s_ul_cnt = 0;
    list_add_ip(s_dl_ips, s_dl_bytes, &s_dl_cnt, "192.168.1.50");
    s_dl_bytes[0] = 500000000ULL;
    list_add_ip(s_ul_ips, s_ul_bytes, &s_ul_cnt, "192.168.1.50");
    s_ul_bytes[0] = 50000000ULL;

    rmeter_device_t devs[1];
    memset(devs, 0, sizeof(devs));
    snprintf(devs[0].mac, sizeof(devs[0].mac), "AA:BB:CC:DD:EE:02");
    snprintf(devs[0].ip, sizeof(devs[0].ip), "192.168.1.50");

    fw_ensure_device_rules(devs, 1);
    fw_read_counters(devs, 1, "br-lan", "eth1");
    assert(devs[0].down_bytes == 0 && devs[0].up_bytes == 0);

    /* Steady-state second tick must not fork any iptables -C probes */
    s_ipt_c_cnt = 0;
    fw_ensure_device_rules(devs, 1);
    assert(s_ipt_c_cnt == 0);

    /* Traffic delta counts cleanly and orphan pruning cleans deleted devices */
    s_dl_bytes[0] = 1500000ULL;
    fw_read_counters(devs, 1, "br-lan", "eth1");
    assert(devs[0].down_bytes == 1500000ULL);
    fw_sync_blocks_and_vip(devs, 0);
    assert(s_dl_cnt == 0 && s_ul_cnt == 0);
    printf("[PASS] test_ipt_ip_reuse_and_no_fork_storm\n");
}

static void test_monotonic_speed_and_dirty_flash(void) {
    memset(&g_config, 0, sizeof(g_config));
    g_config.gb_standard = 1024;
    g_config.scale_pct = 100;
    g_device_count = 1;
    memset(g_devices, 0, sizeof(g_devices));
    snprintf(g_devices[0].mac, sizeof(g_devices[0].mac), "AA:BB:CC:DD:EE:02");
    snprintf(g_devices[0].ip, sizeof(g_devices[0].ip), "192.168.1.50");
    g_flash_dirty = false;

    s_dl_cnt = s_ul_cnt = 0;
    s_mock_delay_ms = 0;
    s_mock_rx = 1000000ULL;
    meter_tick(1.0);

    /* Simulate 1.2s real elapsed (with internal 1000ms popen stall) while caller passes stale dt=1.0 */
    s_mock_delay_ms = 1000;
    s_mock_rx = 6000000ULL; /* +5 MB over >=1.2s -> <= 33.3 Mbps inst, <= 26 Mbps smoothed */
    s_dl_bytes[0] += 5000000ULL;
    struct timespec s1 = {0, 200000000L};
    nanosleep(&s1, NULL);
    meter_tick(1.0);

    assert(g_total_down_bps > 15000000U && g_total_down_bps < 34000000U);
    assert(g_flash_dirty == true);
    printf("[PASS] test_monotonic_speed_and_dirty_flash\n");
}

static void test_wifi_immediate_disconnect_and_wired_timeout(void) {
    meter_init();
    snprintf(g_wan_if, sizeof(g_wan_if), "eth1");
    snprintf(g_lan_if, sizeof(g_lan_if), "br-lan");

    s_mock_arp = "192.168.1.50     0x1         0x2         aa:bb:cc:dd:ee:11     *        br-lan\n";
    s_mock_iw_assoc = "AA:BB:CC:DD:EE:11  -45 dBm / -95 dBm (SNR 50)  100 ms ago\n";
    meter_tick(2.0);
    assert(g_device_count == 1);
    assert(g_devices[0].is_wifi == true);
    assert(g_devices[0].online == true);

    /* Wi-Fi disconnects: gone from assoclist, still stale in /proc/net/arp + residual WAN packet (dd > 0) */
    s_mock_iw_assoc = "";
    for (int k = 0; k < s_dl_cnt; k++) {
        if (strcmp(s_dl_ips[k], "192.168.1.50") == 0) s_dl_bytes[k] += 128;
    }
    meter_tick(2.0);
    assert(g_devices[0].is_wifi == true);
    assert(g_devices[0].online == false);

    /* Wired device: offline after 10s without traffic/ARP, online within 10s */
    s_mock_arp = NULL;
    g_device_count = 1;
    memset(&g_devices[0], 0, sizeof(g_devices[0]));
    snprintf(g_devices[0].mac, sizeof(g_devices[0].mac), "AA:BB:CC:DD:EE:22");
    snprintf(g_devices[0].ip, sizeof(g_devices[0].ip), "192.168.1.60");
    g_devices[0].is_wifi = false;
    g_devices[0].online = true;
    g_devices[0].last_seen = time(NULL) - 8;
    meter_tick(2.0);
    assert(g_devices[0].online == true);

    g_devices[0].last_seen = time(NULL) - 11;
    meter_tick(2.0);
    assert(g_devices[0].online == false);

    /* AP/wired device: REACHABLE keeps online, STALE does not refresh last_seen */
    s_mock_neigh = "192.168.1.60 lladdr aa:bb:cc:dd:ee:22 REACHABLE\n";
    meter_tick(2.0);
    assert(g_devices[0].online == true);

    s_mock_neigh = "192.168.1.60 lladdr aa:bb:cc:dd:ee:22 STALE\n";
    g_devices[0].last_seen = time(NULL) - 11;
    meter_tick(2.0);
    assert(g_devices[0].online == false);
    s_mock_neigh = NULL;

    printf("[PASS] test_wifi_immediate_disconnect_and_wired_timeout\n");
}

static void test_ipv6_neigh_does_not_overwrite_ipv4(void) {
    meter_init();
    snprintf(g_wan_if, sizeof(g_wan_if), "eth1");
    snprintf(g_lan_if, sizeof(g_lan_if), "br-lan");

    /* Repro: ip neigh outputs IPv4 followed by IPv6 link-local (fe80::...) for the same MAC */
    s_mock_neigh =
        "5.5.5.10 lladdr e0:24:2f:83:87:00 REACHABLE\n"
        "fe80::183c:7658 lladdr e0:24:2f:83:87:00 REACHABLE\n";
    meter_tick(2.0);
    assert(g_device_count == 1);
    assert(strcmp(g_devices[0].ip, "5.5.5.10") == 0);
    s_mock_neigh = NULL;

    printf("[PASS] test_ipv6_neigh_does_not_overwrite_ipv4\n");
}

static void test_apipa_neigh_does_not_overwrite_ipv4(void) {
    system("rm -rf /tmp/rmeter_test_fw_flash");
    setenv("RMETER_FLASH_DIR", "/tmp/rmeter_test_fw_flash", 1);
    meter_init();
    snprintf(g_wan_if, sizeof(g_wan_if), "eth1");
    snprintf(g_lan_if, sizeof(g_lan_if), "br-lan");

    /* Repro: Windows LAN emits APIPA 169.254.220.114 alongside or after real 5.5.5.10 */
    s_mock_neigh =
        "5.5.5.10 lladdr f8:ca:c3:62:00:28 REACHABLE\n"
        "169.254.220.114 lladdr f8:ca:c3:62:00:28 REACHABLE\n";
    meter_tick(2.0);
    assert(g_device_count == 1);
    assert(strcmp(g_devices[0].ip, "5.5.5.10") == 0);

    /* Even if APIPA arrives later by itself, it must never replace the real IP */
    s_mock_neigh = "169.254.220.114 lladdr f8:ca:c3:62:00:28 REACHABLE\n";
    meter_tick(2.0);
    assert(g_device_count == 1);
    assert(strcmp(g_devices[0].ip, "5.5.5.10") == 0);

    /* A brand-new device seen only with loopback/multicast/APIPA must not store it */
    s_mock_neigh =
        "169.254.1.2 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n"
        "127.0.0.1 lladdr aa:bb:cc:dd:ee:02 REACHABLE\n"
        "224.0.0.251 lladdr aa:bb:cc:dd:ee:03 REACHABLE\n";
    meter_tick(2.0);
    assert(g_device_count == 1);
    s_mock_neigh = NULL;

    printf("[PASS] test_apipa_neigh_does_not_overwrite_ipv4\n");
}

static void test_vip_counting_wan_total_and_fractional_scale(void) {
    system("rm -rf /tmp/rmeter_test_fw_flash");
    setenv("RMETER_FLASH_DIR", "/tmp/rmeter_test_fw_flash", 1);
    meter_init();
    snprintf(g_wan_if, sizeof(g_wan_if), "eth1");
    snprintf(g_lan_if, sizeof(g_lan_if), "br-lan");
    meter_set_scale_bp(10235, 0, 1000); /* 102.35% */

    s_dl_cnt = s_ul_cnt = 0;
    s_cmd_cnt = 0;
    s_mock_delay_ms = 0;
    s_mock_neigh = "192.168.1.77 lladdr aa:bb:cc:dd:ee:77 REACHABLE\n";
    s_mock_rx = 1000000ULL;
    s_mock_tx = 500000ULL;
    meter_tick(2.0);
    assert(g_device_count == 1);
    g_devices[0].gaming_mode = true;
    g_devices[0].cap_down_kbps = 5000;
    assert(strcmp(g_devices[0].ip, "192.168.1.77") == 0);

    /* Ensure no tc -s class show is invoked by fw_read_counters */
    for (int i = 0; i < s_cmd_cnt; i++) {
        assert(strstr(s_cmds[i], "tc -s class show") == NULL);
    }

    /* Simulate 100 small 1000-byte DL packets (tests remainder preservation at 102.35% -> 1023.5/pkt)
       plus extra 50,000 bytes of router-own WAN traffic (e.g. DNS/Telegram) */
    for (int step = 0; step < 10; step++) {
        for (int k = 0; k < s_dl_cnt; k++) {
            if (strcmp(s_dl_ips[k], "192.168.1.77") == 0) s_dl_bytes[k] += 10000ULL;
        }
        s_mock_rx += 15000ULL; /* 10,000 device + 5,000 router-own */
        meter_tick(2.0);
    }

    /* 100,000 raw * 102.35% = 102,350 exact (no truncation loss) */
    assert(g_devices[0].down_bytes == 102350ULL);
    /* 150,000 raw WAN * 102.35% = 153,525 exact */
    assert(meter_total_used_bytes() == 153525ULL);
    s_mock_neigh = NULL;

    printf("[PASS] test_vip_counting_wan_total_and_fractional_scale\n");
}

static void test_fazakkir_empty_arrays_do_not_bleed(void) {
    s_mock_fazakkir_cfg =
        "{\n"
        "  \"prayer_enabled\": true,\n"
        "  \"prayer_on\": [],\n"
        "  \"prayer_offset\": [],\n"
        "  \"prayer_recipient_mode\": 0,\n"
        "  \"prayer_repeat_min\": 10,\n"
        "  \"prayer_action\": 0,\n"
        "  \"prayer_kbps\": 5,\n"
        "  \"prayer_dur_min\": 15,\n"
        "  \"azkar_enabled\": false,\n"
        "  \"azkar_auto_fetch\": false,\n"
        "  \"cards\": []\n"
        "}\n";
    fazakkir_init();
    s_mock_fazakkir_cfg = NULL;

    /* Empty prayer_on[] must keep default true, not bleed into azkar_enabled/azkar_auto_fetch false */
    for (int i = 0; i < FAZAKKIR_PRAYER_COUNT; i++) {
        assert(g_fazakkir.prayer_on[i] == true);
        /* Empty prayer_offset[] must stay 0, not bleed into 0, 10, 0, 5, 15 */
        assert(g_fazakkir.prayer_offset[i] == 0);
    }
    assert(g_fazakkir.card_count == 0);
    printf("[PASS] test_fazakkir_empty_arrays_do_not_bleed\n");
}

static void test_fazakkir_prayer_speed_and_window_reload(void) {
    memset(&g_config, 0, sizeof(g_config));
    g_config.auto_reboot_tz = 2;
    g_config.wan_down_kbps = 35000;
    g_config.wan_up_kbps = 10000;

    memset(g_devices, 0, sizeof(g_devices));
    g_device_count = 2;
    snprintf(g_devices[0].mac, sizeof(g_devices[0].mac), "98:9C:57:C7:3D:DA");
    snprintf(g_devices[0].ip, sizeof(g_devices[0].ip), "5.5.5.51");
    g_devices[0].online = true;
    g_devices[0].cap_down_kbps = 5000;
    g_devices[0].cap_up_kbps = 1500;

    snprintf(g_devices[1].mac, sizeof(g_devices[1].mac), "46:76:1D:63:04:72");
    snprintf(g_devices[1].ip, sizeof(g_devices[1].ip), "5.5.5.26");
    g_devices[1].online = true;
    g_devices[1].gaming_mode = true;
    g_devices[1].speed_unlocked = true;
    g_devices[1].cap_down_kbps = 2500;
    g_devices[1].cap_up_kbps = 1200;

    s_mock_fazakkir_cfg =
        "{\n"
        "  \"prayer_enabled\": true,\n"
        "  \"prayer_on\": [true, true, true, true, true],\n"
        "  \"prayer_offset\": [0, 1, 0, 0, 0],\n"
        "  \"prayer_recipient_mode\": 0,\n"
        "  \"prayer_repeat_min\": 0,\n"
        "  \"prayer_action\": 2,\n"
        "  \"prayer_kbps\": 5,\n"
        "  \"prayer_dur_min\": 15,\n"
        "  \"prayer_macs\": [\"98:9C:57:C7:3D:DA\", \"46:76:1D:63:04:72\"],\n"
        "  \"azkar_enabled\": false,\n"
        "  \"cards\": []\n"
        "}\n";
    fazakkir_init();

    /* Legacy 5-element prayer_offset [0,1,0,0,0] migrates Dhuhr (+1) to FAZAKKIR_IDX_DHUHR (2) */
    assert(g_fazakkir.prayer_offset[FAZAKKIR_IDX_SUNRISE] == 0);
    assert(g_fazakkir.prayer_offset[FAZAKKIR_IDX_DHUHR] == 1);

    /* Pick current UTC+2 wall time - 2 minutes so fazakkir_reload() (which uses time(NULL)) is inside the 15m window */
    time_t now = time(NULL);
    time_t local_start = now + (time_t)g_config.auto_reboot_tz * 3600 - 120;
    struct tm tm_s;
    gmtime_r(&local_start, &tm_s);
    snprintf(g_fazakkir.prayer_date, sizeof(g_fazakkir.prayer_date), "%04d-%02d-%02d",
             (tm_s.tm_year + 1900) % 10000, (tm_s.tm_mon + 1) % 100, tm_s.tm_mday % 100);
    /* Subtract 1 min because prayer_offset[FAZAKKIR_IDX_DHUHR] = 1 */
    int target_m = tm_s.tm_hour * 60 + tm_s.tm_min - 1;
    if (target_m < 0) target_m += 1440;
    snprintf(g_fazakkir.prayer_times[FAZAKKIR_IDX_DHUHR],
             sizeof(g_fazakkir.prayer_times[FAZAKKIR_IDX_DHUHR]), "%02d:%02d",
             (target_m / 60) % 24, target_m % 60);

    /* 1. Must catch prayer even if tick runs 2 minutes into the 15-minute window */
    g_tc_dirty = false;
    fazakkir_tick(now);
    assert(g_fazakkir.prayer_active_idx == FAZAKKIR_IDX_DHUHR);
    assert(g_devices[0].cap_down_kbps == 5);
    assert(g_devices[1].cap_down_kbps == 5);
    assert(g_devices[1].speed_unlocked == false);
    assert(g_tc_dirty == true);

    /* 2. fw_apply_tc must emit 5kbit (not 64kbit) for 5 Kbps cap */
    s_cmd_cnt = 0;
    fw_apply_tc(g_devices, g_device_count, "br-lan", "pppoe-wan",
                g_config.wan_down_kbps, g_config.wan_up_kbps);
    bool found_5kbit = false, found_64kbit = false;
    for (int i = 0; i < s_cmd_cnt; i++) {
        if (strstr(s_cmds[i], "rate 5kbit ceil 5kbit")) found_5kbit = true;
        if (strstr(s_cmds[i], "rate 64kbit")) found_64kbit = true;
    }
    assert(found_5kbit == true);
    assert(found_64kbit == false);

    /* Capped VIP device uses ECN-enabled fq_codel (target 15ms interval 150ms ecn),
       while uncapped VIP device keeps low-latency target 5ms interval 50ms noecn */
    bool found_vip_ecn = false;
    for (int i = 0; i < s_cmd_cnt; i++) {
        if (strstr(s_cmds[i], "5.5.5.26") && strstr(s_cmds[i], "target 15ms interval 150ms ecn")) {
            found_vip_ecn = true;
        }
    }
    assert(found_vip_ecn == true);

    g_devices[1].speed_unlocked = true;
    s_cmd_cnt = 0;
    fw_apply_tc(g_devices, g_device_count, "br-lan", "pppoe-wan",
                g_config.wan_down_kbps, g_config.wan_up_kbps);
    bool found_vip_noecn = false;
    for (int i = 0; i < s_cmd_cnt; i++) {
        if (strstr(s_cmds[i], "5.5.5.26") && strstr(s_cmds[i], "target 5ms interval 50ms noecn")) {
            found_vip_noecn = true;
        }
    }
    assert(found_vip_noecn == true);
    g_devices[1].speed_unlocked = false;

    /* 3. Reloading config during active window must keep restriction active */
    fazakkir_reload();
    assert(g_fazakkir.prayer_active_idx == FAZAKKIR_IDX_DHUHR);
    assert(g_devices[0].cap_down_kbps == 5);
    assert(g_devices[1].cap_down_kbps == 5);
    s_mock_fazakkir_cfg = NULL;

    /* 4. After window ends (11:50 + 15m = 12:05 -> +13m from 11:52), speeds restore */
    fazakkir_tick(now + 13 * 60);
    assert(g_fazakkir.prayer_active_idx == -1);
    assert(g_devices[0].cap_down_kbps == 5000);
    assert(g_devices[1].cap_down_kbps == 2500);
    assert(g_devices[1].speed_unlocked == true);

    printf("[PASS] test_fazakkir_prayer_speed_and_window_reload\n");
}

static void test_post_htb_tc_speed_and_fq_codel(void) {
    memset(&g_config, 0, sizeof(g_config));
    memset(g_devices, 0, sizeof(g_devices));
    g_device_count = 1;
    snprintf(g_devices[0].mac, sizeof(g_devices[0].mac), "AA:BB:CC:DD:EE:11");
    snprintf(g_devices[0].ip, sizeof(g_devices[0].ip), "192.168.1.77");
    g_devices[0].online = true;
    g_devices[0].cap_down_kbps = 3000;
    g_devices[0].cap_up_kbps = 1500;

    /* 1. Normal (non-VIP) capped device must use fq_codel (not tail-drop sfq only) */
    s_cmd_cnt = 0;
    fw_apply_tc(g_devices, g_device_count, "br-lan", "eth1", 0, 0);
    bool found_fq_codel = false;
    for (int i = 0; i < s_cmd_cnt; i++) {
        if (strstr(s_cmds[i], "192.168.1.77") && strstr(s_cmds[i], "fq_codel")) {
            found_fq_codel = true;
        }
    }
    assert(found_fq_codel == true);

    /* 2. Post-HTB tc class Sent bytes must drive cur_up_bps/cur_down_bps while iptables keeps quota bytes */
    const char *stream_data =
        "Chain RMETER_DL (1 references)\n"
        " pkts bytes target prot opt in out source destination\n"
        " 100 3000000 RETURN all -- !br-lan br-lan 0.0.0.0/0 192.168.1.77\n"
        "Chain RMETER_UL (1 references)\n"
        " pkts bytes target prot opt in out source destination\n"
        " 100 1875000 RETURN all -- br-lan !br-lan 192.168.1.77 0.0.0.0/0\n"
        "__RMETER_TC_DL__\n"
        "class htb 1:10 parent 1:1 leaf 10: prio 3 rate 3180Kbit ceil 3180Kbit burst 7950b cburst 7950b\n"
        " Sent 1125000 bytes 900 pkt (dropped 1200, overlimits 500 requeues 0)\n"
        "__RMETER_TC_UL__\n"
        "class htb 2:10 parent 2:1 leaf 10: prio 3 rate 1530Kbit ceil 1530Kbit burst 4096b cburst 4096b\n"
        " Sent 562500 bytes 450 pkt (dropped 800, overlimits 300 requeues 0)\n";
    FILE *fp = tmpfile();
    fputs(stream_data, fp);
    rewind(fp);
    fw_read_counters_stream(g_devices, g_device_count, fp);
    fclose(fp);

    /* Quota counters still reflect iptables pre-drop bytes */
    assert(g_devices[0].down_bytes == 3000000ULL);
    assert(g_devices[0].up_bytes == 1875000ULL);
    /* Post-HTB tc deltas reflect actual shaped Sent bytes (1125000 DL, 562500 UL) */
    assert(g_devices[0].has_tc_down == true);
    assert(g_devices[0].has_tc_up == true);
    assert(g_devices[0].tc_delta_down == 1125000ULL);
    assert(g_devices[0].tc_delta_up == 562500ULL);

    printf("[PASS] test_post_htb_tc_speed_and_fq_codel\n");
}

static void test_hierarchical_vip_htb_and_udp_length(void) {
    memset(&g_config, 0, sizeof(g_config));
    memset(g_devices, 0, sizeof(g_devices));
    g_device_count = 1;
    snprintf(g_devices[0].mac, sizeof(g_devices[0].mac), "AA:BB:CC:DD:EE:22");
    snprintf(g_devices[0].ip, sizeof(g_devices[0].ip), "5.5.5.100");
    g_devices[0].online = true;
    g_devices[0].gaming_mode = true;
    g_devices[0].cap_down_kbps = 5000;
    g_devices[0].cap_up_kbps = 1500;

    /* 1. VIP DSCP marking must restrict UDP to small gaming/VoIP packets (0:512), not bulk QUIC */
    s_cmd_cnt = 0;
    fw_sync_blocks_and_vip(g_devices, g_device_count);
    bool found_udp_len = false, found_bare_udp = false;
    for (int i = 0; i < s_cmd_cnt; i++) {
        if (strstr(s_cmds[i], "RMETER_VIP") && strstr(s_cmds[i], "-p udp -m length --length 0:512")) {
            found_udp_len = true;
        } else if (strstr(s_cmds[i], "RMETER_VIP") && strstr(s_cmds[i], "-p udp ")) {
            found_bare_udp = true;
        }
    }
    assert(found_udp_len == true);
    assert(found_bare_udp == false);

    /* 2. VIP HTB must use per-device parent 1:10/2:10 with children 100/200 (no global 1:2 bypass) */
    s_cmd_cnt = 0;
    fw_apply_tc(g_devices, g_device_count, "br-lan", "pppoe-wan", 29000, 10000);
    bool has_global_1_2 = false, has_dl_parent = false, has_dl_fast = false, has_dl_bulk = false;
    bool has_ul_fast_mark = false, has_ul_bulk_mark = false;
    for (int i = 0; i < s_cmd_cnt; i++) {
        if (strstr(s_cmds[i], "classid 1:2 ")) has_global_1_2 = true;
        if (strstr(s_cmds[i], "parent 1:1 classid 1:10 htb") && strstr(s_cmds[i], "ceil 5300kbit")) has_dl_parent = true;
        if (strstr(s_cmds[i], "parent 1:10 classid 1:100 htb") && strstr(s_cmds[i], "prio 0")) has_dl_fast = true;
        if (strstr(s_cmds[i], "parent 1:10 classid 1:200 htb") && strstr(s_cmds[i], "prio 3")) has_dl_bulk = true;
        if (strstr(s_cmds[i], "RMETER_MARK -s 5.5.5.100 -m dscp --dscp 46 -j MARK --set-mark 0x100")) has_ul_fast_mark = true;
        if (strstr(s_cmds[i], "RMETER_MARK -s 5.5.5.100 -j MARK --set-mark 0x200")) has_ul_bulk_mark = true;
    }
    assert(has_global_1_2 == false);
    assert(has_dl_parent && has_dl_fast && has_dl_bulk);
    assert(has_ul_fast_mark && has_ul_bulk_mark);

    /* 3. fw_read_counters_stream must sum fast (100) + bulk (200) leaf Sent bytes */
    const char *stream_data =
        "Chain RMETER_DL (1 references)\n"
        " pkts bytes target prot opt in out source destination\n"
        " 100 2000000 RETURN all -- !br-lan br-lan 0.0.0.0/0 5.5.5.100\n"
        "Chain RMETER_UL (1 references)\n"
        " pkts bytes target prot opt in out source destination\n"
        " 50 500000 RETURN all -- br-lan !br-lan 5.5.5.100 0.0.0.0/0\n"
        "__RMETER_TC_DL__\n"
        "class htb 1:10 parent 1:1 prio 1 rate 5300Kbit ceil 5300Kbit\n"
        " Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)\n"
        "class htb 1:100 parent 1:10 leaf 100: prio 0 rate 1590Kbit ceil 5300Kbit\n"
        " Sent 100000 bytes 200 pkt (dropped 0, overlimits 0 requeues 0)\n"
        "class htb 1:200 parent 1:10 leaf 200: prio 3 rate 3710Kbit ceil 5300Kbit\n"
        " Sent 1500000 bytes 1000 pkt (dropped 50, overlimits 100 requeues 0)\n"
        "__RMETER_TC_UL__\n"
        "class htb 2:100 parent 2:10 leaf 100: prio 0\n"
        " Sent 40000 bytes 80 pkt\n"
        "class htb 2:200 parent 2:10 leaf 200: prio 3\n"
        " Sent 360000 bytes 300 pkt\n";
    FILE *fp = tmpfile();
    fputs(stream_data, fp);
    rewind(fp);
    fw_read_counters_stream(g_devices, g_device_count, fp);
    fclose(fp);
    assert(g_devices[0].has_tc_down == true);
    assert(g_devices[0].has_tc_up == true);
    assert(g_devices[0].tc_delta_down == 1600000ULL);
    assert(g_devices[0].tc_delta_up == 400000ULL);

    /* 4. Second tick when idle: parent 1:10 (Sent 0) must NOT reset prev_tc_down[0] */
    fp = tmpfile();
    fputs(stream_data, fp);
    rewind(fp);
    fw_read_counters_stream(g_devices, g_device_count, fp);
    fclose(fp);
    assert(g_devices[0].tc_delta_down == 0ULL);
    assert(g_devices[0].tc_delta_up == 0ULL);

    printf("[PASS] test_hierarchical_vip_htb_and_udp_length\n");
}

static void test_tc_rebuild_on_quota_unblock_and_ip_reassignment(void) {
    system("rm -rf /tmp/rmeter_test_fw_unblock");
    setenv("RMETER_FLASH_DIR", "/tmp/rmeter_test_fw_unblock", 1);
    meter_init();
    snprintf(g_wan_if, sizeof(g_wan_if), "pppoe-wan");
    snprintf(g_lan_if, sizeof(g_lan_if), "br-lan");
    g_config.wan_down_kbps = 29000;
    g_config.wan_up_kbps = 4700;

    const uint64_t GB = 1073741824ULL;
    assert(meter_set_tg_user_quota("8341817784", "Mahmoud", 10 * GB));

    g_device_count = 1;
    memset(g_devices, 0, sizeof(g_devices));
    snprintf(g_devices[0].mac, sizeof(g_devices[0].mac), "0C:54:15:44:9E:D1");
    snprintf(g_devices[0].ip, sizeof(g_devices[0].ip), "5.5.5.36");
    snprintf(g_devices[0].tg_chat_id, sizeof(g_devices[0].tg_chat_id), "8341817784");
    g_devices[0].cap_down_kbps = 3500;
    g_devices[0].cap_up_kbps = 1500;
    g_devices[0].online = true;
    g_devices[0].last_seen = time(NULL);

    /* 1. Quota exhausted -> auto_blocked, and TC rebuilt while blocked (skipping 5.5.5.36) */
    g_devices[0].down_bytes = 11 * GB;
    g_tc_dirty = true;
    meter_tick(3.0);
    assert(g_devices[0].blocked && g_devices[0].auto_blocked);

    /* 2. Admin adds +20 GB to user quota -> auto-unblocks device AND MUST set g_tc_dirty */
    g_tc_dirty = false;
    s_cmd_cnt = 0;
    uint64_t new_tot = 0;
    assert(meter_add_tg_user_quota("8341817784", 20 * GB, &new_tot));
    assert(!g_devices[0].blocked && !g_devices[0].auto_blocked);
    assert(g_tc_dirty == true);

    meter_tick(3.0);
    bool rebuilt_dl_cap = false, rebuilt_ul_cap = false;
    for (int i = 0; i < s_cmd_cnt; i++) {
        if (strstr(s_cmds[i], "classid 1:10 htb rate 3710kbit ceil 3710kbit") &&
            strstr(s_cmds[i], "match ip dst 5.5.5.36/32 flowid 1:10")) {
            rebuilt_dl_cap = true;
        }
        if (strstr(s_cmds[i], "classid 2:10 htb rate 1530kbit ceil 1530kbit")) {
            rebuilt_ul_cap = true;
        }
    }
    assert(rebuilt_dl_cap && rebuilt_ul_cap);

    /* 3. Unlinked device auto-unblock on meter_add_device_quota must also set g_tc_dirty */
    assert(meter_set_device_telegram("0C:54:15:44:9E:D1", ""));
    assert(meter_set_device_quota("0C:54:15:44:9E:D1", 5 * GB));
    meter_tick(3.0);
    assert(g_devices[0].blocked && g_devices[0].auto_blocked);
    g_tc_dirty = false;
    assert(meter_add_device_quota("0C:54:15:44:9E:D1", 10 * GB));
    assert(!g_devices[0].blocked);
    assert(g_tc_dirty == true);

    /* 4. Duplicate IP reassignment while old wired MAC is still within 10s online window */
    g_devices[0].online = true;
    g_devices[0].last_seen = time(NULL); /* still online! */
    g_devices[0].cap_down_kbps = 9000;
    s_mock_neigh = "5.5.5.36 lladdr aa:bb:cc:dd:ee:99 REACHABLE\n";
    meter_tick(3.0);
    s_mock_neigh = NULL;
    assert(g_device_count == 2);
    assert(g_devices[0].ip[0] == '\0'); /* stale IP cleared immediately even within 10s window */
    assert(strcmp(g_devices[1].ip, "5.5.5.36") == 0);

    printf("[PASS] test_tc_rebuild_on_quota_unblock_and_ip_reassignment\n");
}

static void test_fazakkir_ampm_offset_sunrise_and_sync_recovery(void) {
    memset(&g_config, 0, sizeof(g_config));
    g_config.auto_reboot_tz = 2;
    g_config.tg_enabled = true;
    snprintf(g_config.tg_token, sizeof(g_config.tg_token), "123:TEST_REDACTED");
    snprintf(g_config.tg_admin_ids, sizeof(g_config.tg_admin_ids), "999");

    memset(g_devices, 0, sizeof(g_devices));
    g_device_count = 1;
    snprintf(g_devices[0].mac, sizeof(g_devices[0].mac), "AA:BB:CC:DD:EE:01");
    snprintf(g_devices[0].ip, sizeof(g_devices[0].ip), "192.168.1.50");
    g_devices[0].online = true;
    g_devices[0].cap_down_kbps = 8000;

    /* 1. Legacy 5-prayer config migrates Maghrib (+1) to FAZAKKIR_IDX_MAGHRIB (4) and sends "(4:52 PM)" */
    s_mock_fazakkir_cfg =
        "{\n"
        "  \"prayer_enabled\": true,\n"
        "  \"city\": \"Aswan\",\n"
        "  \"country\": \"Egypt\",\n"
        "  \"method\": 5,\n"
        "  \"prayer_action\": 1,\n"
        "  \"prayer_dur_min\": 15,\n"
        "  \"prayer_macs\": [\"AA:BB:CC:DD:EE:01\"],\n"
        "  \"prayer_on\": [true, true, true, true, true],\n"
        "  \"prayer_offset\": [0, 0, 0, 1, 0]\n"
        "}\n";
    fazakkir_init();
    s_mock_fazakkir_cfg = NULL;
    assert(g_fazakkir.prayer_offset[FAZAKKIR_IDX_MAGHRIB] == 1);
    assert(g_fazakkir.prayer_on[FAZAKKIR_IDX_SUNRISE] == true);

    /* 2026-12-13 14:52:00 UTC -> 16:52:00 UTC+2 */
    time_t t_maghrib = 1797173520;
    snprintf(g_fazakkir.prayer_date, sizeof(g_fazakkir.prayer_date), "2026-12-13");
    snprintf(g_fazakkir.prayer_times[FAZAKKIR_IDX_MAGHRIB],
             sizeof(g_fazakkir.prayer_times[FAZAKKIR_IDX_MAGHRIB]), "16:51");

    s_tg_send_cnt = 0;
    s_last_tg_msg[0] = '\0';
    fazakkir_tick(t_maghrib);
    assert(s_tg_send_cnt == 1);
    assert(strstr(s_last_tg_msg, "(4:52 PM)") != NULL);
    assert(strstr(s_last_tg_msg, "(16:51)") == NULL);
    assert(g_fazakkir.prayer_active_idx == FAZAKKIR_IDX_MAGHRIB);
    assert(g_devices[0].blocked == true);

    /* End Maghrib restriction */
    fazakkir_tick(t_maghrib + 16 * 60);
    assert(g_fazakkir.prayer_active_idx == -1);
    assert(g_devices[0].blocked == false);

    /* 2. Sunrise (الشروق) notification with -2 offset on 06:44 fires at 6:42 AM and NEVER blocks internet */
    s_mock_fazakkir_cfg =
        "{\n"
        "  \"prayer_enabled\": true,\n"
        "  \"city\": \"Mit Ghamr\",\n"
        "  \"country\": \"Egypt\",\n"
        "  \"gov\": \"Dakahlia\",\n"
        "  \"area\": \"ميت غمر — الدقهلية\",\n"
        "  \"use_coords\": true,\n"
        "  \"lat\": 30.7142,\n"
        "  \"lon\": 31.2589,\n"
        "  \"method\": 5,\n"
        "  \"prayer_action\": 1,\n"
        "  \"prayer_dur_min\": 15,\n"
        "  \"prayer_macs\": [\"AA:BB:CC:DD:EE:01\"],\n"
        "  \"prayer_on\": [true, true, true, true, true, true],\n"
        "  \"prayer_offset\": [0, -2, 0, 0, 0, 0]\n"
        "}\n";
    fazakkir_init();
    s_mock_fazakkir_cfg = NULL;

    /* 2026-12-13 04:42:00 UTC -> 06:42:00 UTC+2 */
    time_t t_sunrise = 1797136920;
    snprintf(g_fazakkir.prayer_date, sizeof(g_fazakkir.prayer_date), "2026-12-13");
    snprintf(g_fazakkir.prayer_times[FAZAKKIR_IDX_FAJR], 8, "05:09");
    snprintf(g_fazakkir.prayer_times[FAZAKKIR_IDX_SUNRISE], 8, "06:44");
    snprintf(g_fazakkir.prayer_times[FAZAKKIR_IDX_DHUHR], 8, "11:49");
    snprintf(g_fazakkir.prayer_times[FAZAKKIR_IDX_ASR], 8, "14:38");
    snprintf(g_fazakkir.prayer_times[FAZAKKIR_IDX_MAGHRIB], 8, "16:56");
    snprintf(g_fazakkir.prayer_times[FAZAKKIR_IDX_ISHA], 8, "18:19");

    s_tg_send_cnt = 0;
    s_last_tg_msg[0] = '\0';
    fazakkir_tick(t_sunrise);
    assert(s_tg_send_cnt == 1);
    assert(strstr(s_last_tg_msg, "وقت الشروق") != NULL);
    assert(strstr(s_last_tg_msg, "(6:42 AM)") != NULL);
    assert(g_fazakkir.prayer_active_idx == -1);
    assert(g_devices[0].blocked == false);

    /* Verify format_today_prayers and get_next_prayer output 12h AM/PM with offsets and Sunrise */
    char fmt_buf[1024] = {0};
    fazakkir_format_today_prayers(fmt_buf, sizeof(fmt_buf));
    assert(strstr(fmt_buf, "ميت غمر — الدقهلية") != NULL);
    assert(strstr(fmt_buf, "<b>الشروق:</b> <code>6:42 AM</code>") != NULL);
    assert(strstr(fmt_buf, "<b>المغرب:</b> <code>4:56 PM</code>") != NULL);

    char np_name[32] = {0}, np_time[16] = {0};
    int np_rem = -1;
    assert(fazakkir_get_next_prayer(t_sunrise - 600, np_name, sizeof(np_name), np_time, sizeof(np_time), &np_rem));
    assert(strcmp(np_name, "الشروق") == 0);
    assert(strcmp(np_time, "6:42 AM") == 0);
    assert(np_rem == 10);

    /* 3. Coordinates endpoint + offline fallback recovery (H1 fix) + reload invalidation (H3 fix) */
    s_mock_fazakkir_cfg =
        "{\n"
        "  \"prayer_enabled\": true,\n"
        "  \"city\": \"Aswan\",\n"
        "  \"country\": \"Egypt\",\n"
        "  \"use_coords\": true,\n"
        "  \"lat\": 24.0889,\n"
        "  \"lon\": 32.8998,\n"
        "  \"method\": 5\n"
        "}\n";
    fazakkir_init();
    s_mock_fazakkir_cfg = NULL;

    /* Day 2 transient WAN outage -> computes Aswan offline (NOT Cairo 16:56!) and retries 5m later */
    time_t day2_t = 1797210000; /* 2026-12-14 01:00:00 UTC -> 03:00 UTC+2 */
    s_mock_uclient_resp = NULL;
    s_uclient_calls = 0;
    fazakkir_tick(day2_t);
    assert(s_uclient_calls == 1);
    assert(strstr(s_last_uclient_cmd, "latitude=24.088900&longitude=32.899800") != NULL);
    assert(g_fazakkir.prayer_synced_online == false);
    /* Aswan offline Maghrib in mid-Dec is ~17:10-17:13 (never Cairo's 16:56) */
    assert(strncmp(g_fazakkir.prayer_times[FAZAKKIR_IDX_MAGHRIB], "17:", 3) == 0);

    /* 5+ minutes later WAN comes back -> automatically retries and locks online timings */
    s_mock_uclient_resp =
        "{\"code\":200,\"data\":{\"timings\":{"
        "\"Fajr\":\"04:58\",\"Sunrise\":\"06:26\",\"Dhuhr\":\"11:46\","
        "\"Asr\":\"14:53\",\"Maghrib\":\"17:12\",\"Isha\":\"18:28\"}}}";
    s_uclient_calls = 0;
    fazakkir_tick(day2_t + 305);
    assert(s_uclient_calls == 1);
    assert(g_fazakkir.prayer_synced_online == true);
    assert(strcmp(g_fazakkir.prayer_times[FAZAKKIR_IDX_SUNRISE], "06:26") == 0);
    assert(strcmp(g_fazakkir.prayer_times[FAZAKKIR_IDX_MAGHRIB], "17:12") == 0);

    /* Once synced online, subsequent ticks same day make 0 network calls */
    s_uclient_calls = 0;
    fazakkir_tick(day2_t + 900);
    assert(s_uclient_calls == 0);

    /* H3 fix: Changing coordinates/city and calling fazakkir_reload() invalidates cache & fetches immediately */
    s_mock_fazakkir_cfg =
        "{\n"
        "  \"prayer_enabled\": true,\n"
        "  \"city\": \"Alexandria\",\n"
        "  \"country\": \"Egypt\",\n"
        "  \"use_coords\": true,\n"
        "  \"lat\": 31.2001,\n"
        "  \"lon\": 29.9187,\n"
        "  \"method\": 5\n"
        "}\n";
    s_mock_uclient_resp =
        "{\"code\":200,\"data\":{\"timings\":{"
        "\"Fajr\":\"05:16\",\"Sunrise\":\"06:50\",\"Dhuhr\":\"11:54\","
        "\"Asr\":\"14:41\",\"Maghrib\":\"16:59\",\"Isha\":\"18:23\"}}}";
    fazakkir_reload();
    s_mock_fazakkir_cfg = NULL;
    assert(g_fazakkir.prayer_synced_online == false);

    s_uclient_calls = 0;
    fazakkir_tick(day2_t + 905);
    assert(s_uclient_calls == 1);
    assert(strstr(s_last_uclient_cmd, "latitude=31.200100&longitude=29.918700") != NULL);
    assert(g_fazakkir.prayer_synced_online == true);
    assert(strcmp(g_fazakkir.prayer_times[FAZAKKIR_IDX_MAGHRIB], "16:59") == 0);

    s_mock_uclient_resp = NULL;
    printf("[PASS] test_fazakkir_ampm_offset_sunrise_and_sync_recovery\n");
}

static void test_dhcp_lease_and_neigh_conflict_no_rebuild_storm(void) {
    system("rm -rf /tmp/rmeter_test_fw_flash && mkdir -p /tmp/rmeter_test_fw_flash");
    meter_init();
    snprintf(g_wan_if, sizeof(g_wan_if), "eth1");
    snprintf(g_lan_if, sizeof(g_lan_if), "br-lan");

    /* Old randomized MAC holds unexpired DHCP lease for 5.5.5.43, while new MAC is live REACHABLE on 5.5.5.43 */
    s_mock_leases = "1799999999 d2:ce:9e:25:eb:3e 5.5.5.43 Tab-A7 *\n";
    s_mock_neigh  = "5.5.5.43 lladdr ca:3a:bb:fb:3f:ec REACHABLE\n"
                    "5.5.5.43 lladdr 12:34:56:78:9a:bc STALE\n";

    g_fw_dirty = true;
    g_tc_dirty = true;
    meter_tick(5.0);

    int live_idx = meter_find_by_mac("CA:3A:BB:FB:3F:EC");
    int old_idx  = meter_find_by_mac("D2:CE:9E:25:EB:3E");
    assert(live_idx >= 0 && old_idx >= 0);
    assert(strcmp(g_devices[live_idx].ip, "5.5.5.43") == 0);
    assert(g_devices[old_idx].ip[0] == '\0');
    assert(g_devices[live_idx].online == true);
    time_t orig_conn = g_devices[live_idx].connected_at;
    assert(orig_conn > 0);

    /* Root HTB class 1:1 must carry explicit quantum to silence kernel HTB quantum warnings */
    g_devices[live_idx].cap_down_kbps = 3000;
    g_tc_dirty = true;
    s_cmd_cnt = 0;
    meter_tick(5.0);
    bool root_has_quantum = false;
    for (int i = 0; i < s_cmd_cnt; i++) {
        if (strstr(s_cmds[i], "classid 1:1 htb") && strstr(s_cmds[i], "quantum ")) {
            root_has_quantum = true;
        }
    }
    assert(root_has_quantum);

    /* Subsequent 5s ticks with the same lease/neigh conflict MUST NOT trigger fw or tc rebuilds */
    g_devices[live_idx].cap_down_kbps = 0;
    g_tc_dirty = false;
    g_fw_dirty = false;
    s_cmd_cnt = 0;
    meter_tick(5.0);
    meter_tick(5.0);
    for (int i = 0; i < s_cmd_cnt; i++) {
        assert(strstr(s_cmds[i], "tc qdisc") == NULL);
        assert(strstr(s_cmds[i], "iptables -F RMETER_BLK") == NULL);
        assert(strstr(s_cmds[i], "iptables -t mangle -F RMETER_VIP") == NULL);
    }
    assert(strcmp(g_devices[live_idx].ip, "5.5.5.43") == 0);
    assert(g_devices[live_idx].connected_at == orig_conn);

    s_mock_leases = NULL;
    s_mock_neigh = NULL;
    printf("[PASS] test_dhcp_lease_and_neigh_conflict_no_rebuild_storm\n");
}

static void test_fast_tick_and_live_boost_no_byte_interference(void) {
    system("rm -rf /tmp/rmeter_test_fw_flash && mkdir -p /tmp/rmeter_test_fw_flash /tmp/rmeter");
    meter_init();
    snprintf(g_wan_if, sizeof(g_wan_if), "eth1");
    snprintf(g_lan_if, sizeof(g_lan_if), "br-lan");

    s_mock_rx = 100000ULL;
    s_mock_tx = 50000ULL;
    meter_tick(5.0);
    assert(meter_total_used_bytes() == 0ULL);

    /* Interleaved 1s meter_fast_tick() calls MUST NOT steal or double-count WAN quota bytes */
    g_live_boost_until = time(NULL) + 120;
    s_cmd_cnt = 0;
    s_mock_rx = 350000ULL;
    s_mock_tx = 150000ULL;
    meter_fast_tick();
    assert(s_cmd_cnt == 0); /* zero system() forks inside meter_fast_tick */

    FILE *fp = __real_fopen(RMETER_FAST_RAM, "r");
    assert(fp != NULL);
    char fbuf[512] = {0};
    size_t n = fread(fbuf, 1, sizeof(fbuf) - 1, fp);
    fclose(fp);
    assert(n > 0);
    assert(strstr(fbuf, "\"ok\":true") != NULL);
    assert(strstr(fbuf, "\"live\":true") != NULL);
    assert(strstr(fbuf, "\"cpu_pct\":") != NULL);

    /* Next meter_tick still accounts full delta (350k-100k + 150k-50k = 350,000 bytes) */
    meter_tick(2.0);
    assert(meter_total_used_bytes() == 350000ULL);
    g_live_boost_until = 0;
    printf("[PASS] test_fast_tick_and_live_boost_no_byte_interference\n");
}

int main(void) {
    test_htb_global_and_headroom();
    test_ipt_ip_reuse_and_no_fork_storm();
    test_monotonic_speed_and_dirty_flash();
    test_wifi_immediate_disconnect_and_wired_timeout();
    test_ipv6_neigh_does_not_overwrite_ipv4();
    test_apipa_neigh_does_not_overwrite_ipv4();
    test_vip_counting_wan_total_and_fractional_scale();
    test_fazakkir_empty_arrays_do_not_bleed();
    test_fazakkir_prayer_speed_and_window_reload();
    test_fazakkir_ampm_offset_sunrise_and_sync_recovery();
    test_post_htb_tc_speed_and_fq_codel();
    test_hierarchical_vip_htb_and_udp_length();
    test_tc_rebuild_on_quota_unblock_and_ip_reassignment();
    test_dhcp_lease_and_neigh_conflict_no_rebuild_storm();
    test_fast_tick_and_live_boost_no_byte_interference();
    printf("ALL test_meter_fw PASSED!\n");
    return 0;
}

