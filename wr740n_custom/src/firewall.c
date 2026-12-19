#include "firewall.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int run_cmd(const char *cmd) {
    return system(cmd);
}

static bool ip_valid(const char *ip) {
    if (!ip || !ip[0]) return false;
    unsigned int a = 0, b = 0, c = 0, d = 0;
    char extra = 0;
    if (sscanf(ip, "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) return false;
    if (a < 1 || a >= 224 || a == 127 || b > 255 || c > 255 || d < 1 || d > 254) return false;
    if (a == 169 && b == 254) return false; /* Reject APIPA / link-local (169.254.0.0/16) */
    return true;
}

static bool mac_valid(const char *mac) {
    if (!mac || strlen(mac) != 17) return false;
    for (int i = 0; i < 17; i++) {
        if ((i % 3) == 2) {
            if (mac[i] != ':') return false;
        } else {
            char c = mac[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
                return false;
        }
    }
    return true;
}

void fw_detect_wan_if(char *out_if, size_t sz) {
    if (!out_if || sz == 0) return;
    snprintf(out_if, sz, "eth1");
    FILE *fp = popen("ip route show default 2>/dev/null", "r");
    if (!fp) return;
    char line[256];
    if (fgets(line, sizeof(line), fp)) {
        char *dev = strstr(line, " dev ");
        if (dev) {
            dev += 5;
            while (*dev == ' ') dev++;
            char ifn[32] = {0};
            if (sscanf(dev, "%31s", ifn) == 1 && ifn[0]) {
                snprintf(out_if, sz, "%s", ifn);
            }
        }
    }
    pclose(fp);
}

void fw_init(void) {
    /* Create filter chains if not present and hook at top of FORWARD */
    run_cmd("iptables -N RMETER_BLK 2>/dev/null || iptables -F RMETER_BLK");
    run_cmd("iptables -N RMETER_DL  2>/dev/null || true");
    run_cmd("iptables -N RMETER_UL  2>/dev/null || true");

    run_cmd("iptables -C FORWARD -j RMETER_BLK 2>/dev/null || iptables -I FORWARD 1 -j RMETER_BLK");
    run_cmd("iptables -C FORWARD -j RMETER_DL  2>/dev/null || iptables -I FORWARD 2 -j RMETER_DL");
    run_cmd("iptables -C FORWARD -j RMETER_UL  2>/dev/null || iptables -I FORWARD 3 -j RMETER_UL");

    /* Optional mangle VIP DSCP & Upload MARK chains */
    run_cmd("iptables -t mangle -N RMETER_VIP 2>/dev/null || iptables -t mangle -F RMETER_VIP 2>/dev/null");
    run_cmd("iptables -t mangle -C FORWARD -j RMETER_VIP 2>/dev/null || iptables -t mangle -I FORWARD 1 -j RMETER_VIP 2>/dev/null");
    run_cmd("iptables -t mangle -N RMETER_MARK 2>/dev/null || true");
    run_cmd("iptables -t mangle -C FORWARD -j RMETER_MARK 2>/dev/null || iptables -t mangle -A FORWARD -j RMETER_MARK 2>/dev/null");
}

bool fw_check_hooks(void) {
    if (run_cmd("iptables -C FORWARD -j RMETER_BLK 2>/dev/null") != 0 ||
        run_cmd("iptables -t mangle -C FORWARD -j RMETER_VIP 2>/dev/null") != 0 ||
        run_cmd("iptables -t mangle -C FORWARD -j RMETER_MARK 2>/dev/null") != 0) {
        fw_init();
        return true;
    }
    return false;
}

static void del_ip_rules(const char *chain, const char *ip, bool is_src) {
    char cmd[224];
    const char *dir = is_src ? "-s" : "-d";
    const char *ifc = is_src ? "-i br-lan ! -o br-lan" : "! -i br-lan -o br-lan";
    snprintf(cmd, sizeof(cmd), "iptables -D %s %s %s %s -j RETURN 2>/dev/null", chain, ifc, dir, ip);
    for (int k = 0; k < 4 && run_cmd(cmd) == 0; k++) {}
    snprintf(cmd, sizeof(cmd), "iptables -D %s %s %s -j RETURN 2>/dev/null", chain, dir, ip);
    for (int k = 0; k < 4 && run_cmd(cmd) == 0; k++) {}
}

static bool any_other_device_uses_ip(const rmeter_device_t *devs, int count, int skip_idx, const char *ip) {
    for (int j = 0; j < count; j++) {
        if (j != skip_idx && devs[j].ip[0] && strcmp(devs[j].ip, ip) == 0) return true;
    }
    return false;
}

static bool any_other_device_ensured_ip(const rmeter_device_t *devs, int count, int skip_idx, const char *ip) {
    for (int j = 0; j < count; j++) {
        if (j != skip_idx && devs[j].ipt_ip[0] && strcmp(devs[j].ipt_ip, ip) == 0) return true;
    }
    return false;
}

static void prune_orphan_chain_rules(const char *chain, bool is_src, const rmeter_device_t *devs, int count) {
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "iptables -L %s -v -n -x 2>/dev/null", chain);
    FILE *fp = popen(cmd, "r");
    if (!fp) return;

    char orphans[32][32];
    int o_cnt = 0;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "Chain ", 6) == 0 || strstr(line, "pkts")) continue;
        unsigned long long pkts = 0, bytes = 0;
        char target[32], prot[16], opt[16], in_if[32], out_if[32], src[32], dst[32];
        if (sscanf(line, " %llu %llu %31s %15s %15s %31s %31s %31s %31s",
                   &pkts, &bytes, target, prot, opt, in_if, out_if, src, dst) < 9) continue;
        const char *tip = is_src ? src : dst;
        if (!ip_valid(tip)) continue;
        bool active = false;
        for (int i = 0; i < count; i++) {
            if (devs[i].ip[0] && strcmp(devs[i].ip, tip) == 0) { active = true; break; }
        }
        if (!active && o_cnt < 32) {
            snprintf(orphans[o_cnt++], 32, "%s", tip);
        }
    }
    pclose(fp);
    for (int i = 0; i < o_cnt; i++) {
        del_ip_rules(chain, orphans[i], is_src);
    }
}

void fw_ensure_device_rules(rmeter_device_t *devs, int count) {
    char cmd[224];
    for (int i = 0; i < count; i++) {
        bool valid = ip_valid(devs[i].ip);
        if (devs[i].ipt_ip[0] && (!valid || strcmp(devs[i].ipt_ip, devs[i].ip) != 0)) {
            if (!any_other_device_uses_ip(devs, count, i, devs[i].ipt_ip)) {
                del_ip_rules("RMETER_DL", devs[i].ipt_ip, false);
                del_ip_rules("RMETER_UL", devs[i].ipt_ip, true);
            }
            devs[i].ipt_ip[0] = '\0';
            devs[i].prev_ipt_down = 0;
            devs[i].prev_ipt_up = 0;
        }
        if (!valid) continue;
        if (strcmp(devs[i].ipt_ip, devs[i].ip) == 0) continue;

        /* Remove any stale prior counters for this IP unless another active entry owns it */
        if (!any_other_device_ensured_ip(devs, count, i, devs[i].ip)) {
            del_ip_rules("RMETER_DL", devs[i].ip, false);
            del_ip_rules("RMETER_UL", devs[i].ip, true);
            snprintf(cmd, sizeof(cmd), "iptables -A RMETER_DL ! -i br-lan -o br-lan -d %s -j RETURN", devs[i].ip);
            run_cmd(cmd);
            snprintf(cmd, sizeof(cmd), "iptables -A RMETER_UL -i br-lan ! -o br-lan -s %s -j RETURN", devs[i].ip);
            run_cmd(cmd);
        }
        snprintf(devs[i].ipt_ip, sizeof(devs[i].ipt_ip), "%s", devs[i].ip);
        devs[i].prev_ipt_down = 0;
        devs[i].prev_ipt_up = 0;
    }
}

void fw_read_counters_stream(rmeter_device_t *devs, int count, FILE *fp) {
    bool dl_ok = false, ul_ok = false;
    int n_devs = (count > RMETER_MAX_DEVICES) ? RMETER_MAX_DEVICES : count;
    int tc_idx = -1;
    int tc_slot = 0;

    for (int i = 0; i < n_devs; i++) {
        devs[i].tc_delta_up = 0;
        devs[i].tc_delta_down = 0;
        devs[i].has_tc_up = false;
        devs[i].has_tc_down = false;
    }

    enum { MODE_NONE = 0, MODE_IPT_DL, MODE_IPT_UL, MODE_TC_DL, MODE_TC_UL } mode = MODE_NONE;

    if (fp && n_devs > 0) {
        char line[512];
        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "Chain RMETER_DL", 15) == 0) { mode = MODE_IPT_DL; tc_idx = -1; continue; }
            if (strncmp(line, "Chain RMETER_UL", 15) == 0) { mode = MODE_IPT_UL; tc_idx = -1; continue; }
            if (strncmp(line, "__RMETER_TC_DL__", 16) == 0) { mode = MODE_TC_DL; tc_idx = -1; continue; }
            if (strncmp(line, "__RMETER_TC_UL__", 16) == 0) { mode = MODE_TC_UL; tc_idx = -1; continue; }
            if (strncmp(line, "__RMETER_TC_", 12) == 0) { mode = MODE_NONE; tc_idx = -1; continue; }

            if (mode == MODE_TC_DL || mode == MODE_TC_UL) {
                unsigned int maj = 0, cid = 0;
                if (sscanf(line, " class htb %u:%x ", &maj, &cid) == 2) {
                    if (cid >= 0x200U && (int)(cid - 0x200U) < n_devs) {
                        tc_idx = (int)(cid - 0x200U);
                        tc_slot = 0;
                    } else if (cid >= 0x100U && (int)(cid - 0x100U) < n_devs) {
                        tc_idx = (int)(cid - 0x100U);
                        tc_slot = 1;
                    } else if (cid >= 0x10U && (int)(cid - 0x10U) < n_devs &&
                               !devs[(int)(cid - 0x10U)].gaming_mode) {
                        tc_idx = (int)(cid - 0x10U);
                        tc_slot = 0;
                    } else {
                        tc_idx = -1;
                    }
                    continue;
                }
                unsigned long long sent_bytes = 0;
                if (tc_idx >= 0 && sscanf(line, " Sent %llu bytes", &sent_bytes) == 1) {
                    if (mode == MODE_TC_DL) {
                        uint64_t d = (sent_bytes >= devs[tc_idx].prev_tc_down[tc_slot])
                                         ? (sent_bytes - devs[tc_idx].prev_tc_down[tc_slot])
                                         : (uint64_t)sent_bytes;
                        devs[tc_idx].tc_delta_down += d;
                        devs[tc_idx].prev_tc_down[tc_slot] = sent_bytes;
                        devs[tc_idx].has_tc_down = true;
                    } else {
                        uint64_t d = (sent_bytes >= devs[tc_idx].prev_tc_up[tc_slot])
                                         ? (sent_bytes - devs[tc_idx].prev_tc_up[tc_slot])
                                         : (uint64_t)sent_bytes;
                        devs[tc_idx].tc_delta_up += d;
                        devs[tc_idx].prev_tc_up[tc_slot] = sent_bytes;
                        devs[tc_idx].has_tc_up = true;
                    }
                    tc_idx = -1;
                }
                continue;
            }

            if (mode == MODE_IPT_DL || mode == MODE_IPT_UL) {
                if (strncmp(line, "Chain ", 6) == 0 || strstr(line, "pkts")) continue;
                unsigned long long pkts = 0, bytes = 0;
                char target[32], prot[16], opt[16], in_if[32], out_if[32], src[32], dst[32];
                int n = sscanf(line, " %llu %llu %31s %15s %15s %31s %31s %31s %31s",
                               &pkts, &bytes, target, prot, opt, in_if, out_if, src, dst);
                if (n < 9) continue;
                bool is_src = (mode == MODE_IPT_UL);
                if (is_src) ul_ok = true;
                else dl_ok = true;

                const char *target_ip = is_src ? src : dst;
                int match = -1;
                for (int i = 0; i < n_devs; i++) {
                    if (devs[i].ip[0] && strcmp(devs[i].ip, target_ip) == 0) {
                        if (devs[i].online) { match = i; break; }
                        if (match < 0) match = i;
                    }
                }
                if (match >= 0) {
                    if (is_src) {
                        uint64_t du = (bytes >= devs[match].prev_ipt_up) ? (bytes - devs[match].prev_ipt_up) : bytes;
                        devs[match].up_bytes += du;
                        devs[match].prev_ipt_up = bytes;
                    } else {
                        uint64_t dd = (bytes >= devs[match].prev_ipt_down) ? (bytes - devs[match].prev_ipt_down) : bytes;
                        devs[match].down_bytes += dd;
                        devs[match].prev_ipt_down = bytes;
                    }
                }
            }
        }
    }

    if (!dl_ok || !ul_ok) {
        for (int i = 0; i < n_devs; i++) {
            if (!dl_ok) devs[i].prev_ipt_down = 0;
            if (!ul_ok) devs[i].prev_ipt_up = 0;
            devs[i].ipt_ip[0] = '\0';
        }
    }
}

void fw_read_counters(rmeter_device_t *devs, int count, const char *lan_if, const char *wan_if) {
    char cmd[320];
    snprintf(cmd, sizeof(cmd),
             "iptables -L RMETER_DL -v -n -x 2>/dev/null; "
             "iptables -L RMETER_UL -v -n -x 2>/dev/null; "
             "echo __RMETER_TC_DL__; %s%s%s"
             "echo __RMETER_TC_UL__; %s%s%s",
             (lan_if && lan_if[0]) ? "tc -s class show dev " : "",
             (lan_if && lan_if[0]) ? lan_if : "",
             (lan_if && lan_if[0]) ? " 2>/dev/null; " : "",
             (wan_if && wan_if[0]) ? "tc -s class show dev " : "",
             (wan_if && wan_if[0]) ? wan_if : "",
             (wan_if && wan_if[0]) ? " 2>/dev/null" : "");
    FILE *fp = popen(cmd, "r");
    fw_read_counters_stream(devs, count, fp);
    if (fp) pclose(fp);
}

static void add_vip_dscp_pair(const char *ip) {
    static const char *const specs[] = {
        "-p udp -m length --length 0:512",
        "-p icmp",
        "-p tcp -m length --length 0:300"
    };
    static const char *const dirs[] = {"-s", "-d"};
    char cmd[256];
    for (int s = 0; s < 3; s++) {
        for (int d = 0; d < 2; d++) {
            snprintf(cmd, sizeof(cmd),
                     "iptables -t mangle -A RMETER_VIP %s %s %s -j DSCP --set-dscp 46 2>/dev/null",
                     dirs[d], ip, specs[s]);
            run_cmd(cmd);
        }
    }
}

void fw_sync_blocks_and_vip(rmeter_device_t *devs, int count) {
    char cmd[256];
    run_cmd("iptables -F RMETER_BLK 2>/dev/null");
    run_cmd("iptables -t mangle -F RMETER_VIP 2>/dev/null");

    for (int i = 0; i < count; i++) {
        if (devs[i].blocked) {
            if (mac_valid(devs[i].mac)) {
                snprintf(cmd, sizeof(cmd),
                         "iptables -A RMETER_BLK -m mac --mac-source %s -j DROP 2>/dev/null",
                         devs[i].mac);
                run_cmd(cmd);
            }
            if (ip_valid(devs[i].ip)) {
                snprintf(cmd, sizeof(cmd), "iptables -A RMETER_BLK -s %s -j DROP", devs[i].ip);
                run_cmd(cmd);
                snprintf(cmd, sizeof(cmd), "iptables -A RMETER_BLK -d %s -j DROP", devs[i].ip);
                run_cmd(cmd);
            }
        }
        if (devs[i].gaming_mode && !devs[i].blocked && ip_valid(devs[i].ip)) {
            add_vip_dscp_pair(devs[i].ip);
        }
    }
    prune_orphan_chain_rules("RMETER_DL", false, devs, count);
    prune_orphan_chain_rules("RMETER_UL", true, devs, count);
}

/* Compensate L2/IP/TCP framing + ACK pacing overhead (~6% DL, ~2% UL so upload cap stays tight) */
static uint32_t compensate_goodput_kbps(uint32_t target_kbps, bool is_dl) {
    if (target_kbps == 0) return 0;
    uint64_t pct = is_dl ? 106ULL : 102ULL;
    uint64_t comp = ((uint64_t)target_kbps * pct + 50ULL) / 100ULL;
    if (comp < 5ULL) comp = 5ULL;
    if (comp > 1000000ULL) comp = 1000000ULL;
    return (uint32_t)comp;
}

/* ~20 ms token bucket burst clamped to [4k, 64k] to prevent tick-interval starvation on HZ=100 MIPS without low-rate spikes */
static uint32_t calc_htb_burst(uint32_t wire_kbps) {
    uint64_t b = ((uint64_t)wire_kbps * 1000ULL / 8ULL) / 50ULL;
    if (b < 4096ULL) b = 4096ULL;
    if (b > 65536ULL) b = 65536ULL;
    return (uint32_t)b;
}

/* Explicit DRR quantum >= Ethernet MTU so low-rate classes never suffer sub-MTU quantum warnings */
static uint32_t calc_htb_quantum(uint32_t wire_kbps) {
    uint64_t q = ((uint64_t)wire_kbps * 1000ULL / 8ULL) / 100ULL;
    if (q < 1514ULL) q = 1514ULL;
    if (q > 60000ULL) q = 60000ULL;
    return (uint32_t)q;
}

/* Configure HTB root/default/per-device QoS for one direction (DL=true on lan_if, DL=false on wan_if) */
static void apply_dir_htb(rmeter_device_t *devs, int count, const char *ifname,
                          uint32_t root_kbps, bool is_dl, bool wan_capped) {
    int major = is_dl ? 1 : 2;
    uint32_t vip_cnt = 0;
    for (int i = 0; i < count; i++) {
        if (!devs[i].blocked && ip_valid(devs[i].ip) && devs[i].gaming_mode) vip_cnt++;
    }
    uint32_t root_wire = compensate_goodput_kbps(root_kbps, is_dl);
    if (root_wire < 256) root_wire = 256;

    uint32_t def_rate = vip_cnt ? ((root_wire * 10U) / 100U) : ((root_wire * 50U) / 100U);
    if (def_rate < 256) def_rate = 256;
    if (def_rate > root_wire) def_rate = root_wire;

    uint32_t vip_share = vip_cnt ? ((root_wire * 80U) / 100U) / vip_cnt : ((root_wire * 80U) / 100U);
    if (vip_share < 256) vip_share = 256;
    if (vip_share > root_wire) vip_share = root_wire;

    uint32_t root_burst = calc_htb_burst(root_wire);
    uint32_t def_burst = calc_htb_burst(root_wire);
    uint32_t root_q = calc_htb_quantum(root_wire);
    uint32_t def_q = calc_htb_quantum(def_rate);
    char cmd[768];

    if (!is_dl) {
        run_cmd("iptables -t mangle -N RMETER_MARK 2>/dev/null || iptables -t mangle -F RMETER_MARK 2>/dev/null");
        run_cmd("iptables -t mangle -C FORWARD -j RMETER_MARK 2>/dev/null || iptables -t mangle -A FORWARD -j RMETER_MARK 2>/dev/null");
    }

    snprintf(cmd, sizeof(cmd),
             "tc qdisc add dev %s root handle %d: htb default 999 r2q 10 2>/dev/null && "
             "tc class add dev %s parent %d: classid %d:1 htb rate %ukbit ceil %ukbit burst %u cburst %u quantum %u && "
             "tc class add dev %s parent %d:1 classid %d:999 htb rate %ukbit ceil %ukbit burst %u cburst %u quantum %u prio 5",
             ifname, major,
             ifname, major, major, root_wire, root_wire, root_burst, root_burst, root_q,
             ifname, major, major, def_rate, root_wire, def_burst, root_burst, def_q);
    if (run_cmd(cmd) != 0) return;

    snprintf(cmd, sizeof(cmd),
             "tc qdisc add dev %s parent %d:999 handle 999: fq_codel limit 300 quantum 1514 target 15ms interval 150ms ecn 2>/dev/null || "
             "tc qdisc add dev %s parent %d:999 handle 999: sfq perturb 10 2>/dev/null || true",
             ifname, major, ifname, major);
    run_cmd(cmd);

    for (int i = 0; i < count; i++) {
        if (devs[i].blocked || !ip_valid(devs[i].ip)) continue;
        uint32_t cap = devs[i].speed_unlocked ? 0 : (is_dl ? devs[i].cap_down_kbps : devs[i].cap_up_kbps);
        if (cap == 0 && !devs[i].gaming_mode) continue;

        unsigned int cid = 0x10U + (unsigned int)i;
        uint32_t cap_wire = compensate_goodput_kbps(cap, is_dl);
        uint32_t ceil_k = (cap_wire > 0) ? ((wan_capped && cap_wire > root_wire) ? root_wire : cap_wire) : root_wire;
        if (ceil_k < 5) ceil_k = 5;
        uint32_t rate_k = (cap_wire > 0) ? ceil_k : (devs[i].gaming_mode ? vip_share : def_rate);
        if (rate_k < 5) rate_k = 5;
        if (rate_k > ceil_k) rate_k = ceil_k;
        uint32_t dev_burst = calc_htb_burst(ceil_k);
        uint32_t dev_q = calc_htb_quantum(rate_k);

        if (devs[i].gaming_mode) {
            /* Hierarchical per-device VIP: parent caps total speed at ceil_k, fast child gets prio 0 for games/ICMP */
            unsigned int fast_cid = 0x100U + (unsigned int)i;
            unsigned int bulk_cid = 0x200U + (unsigned int)i;
            uint32_t fast_r = (rate_k * 30U) / 100U;
            if (fast_r < 5) fast_r = 5;
            if (fast_r > ceil_k) fast_r = ceil_k;
            uint32_t bulk_r = (rate_k > fast_r) ? (rate_k - fast_r) : 5;
            if (bulk_r < 5) bulk_r = 5;
            const char *bulk_qdisc = (cap > 0)
                ? "fq_codel limit 300 quantum 1514 target 15ms interval 150ms ecn"
                : "fq_codel limit 300 quantum 1514 target 5ms interval 50ms noecn";

            snprintf(cmd, sizeof(cmd),
                     "tc class add dev %s parent %d:1 classid %d:%x htb rate %ukbit ceil %ukbit burst %u cburst %u quantum %u prio 1 && "
                     "tc class add dev %s parent %d:%x classid %d:%x htb rate %ukbit ceil %ukbit burst %u cburst %u quantum 1514 prio 0 && "
                     "tc class add dev %s parent %d:%x classid %d:%x htb rate %ukbit ceil %ukbit burst %u cburst %u quantum %u prio 3",
                     ifname, major, major, cid, rate_k, ceil_k, dev_burst, dev_burst, dev_q,
                     ifname, major, cid, major, fast_cid, fast_r, ceil_k, dev_burst, dev_burst,
                     ifname, major, cid, major, bulk_cid, bulk_r, ceil_k, dev_burst, dev_burst, dev_q);
            run_cmd(cmd);

            if (is_dl) {
                snprintf(cmd, sizeof(cmd),
                         "tc filter add dev %s protocol ip parent %d:0 prio 1 u32 match ip dst %s/32 match ip tos 0xb8 0xfc flowid %d:%x && "
                         "tc filter add dev %s protocol ip parent %d:0 prio 2 u32 match ip dst %s/32 flowid %d:%x && "
                         "(tc qdisc add dev %s parent %d:%x handle %x: fq_codel limit 300 quantum 1514 target 5ms interval 50ms noecn 2>/dev/null || true) && "
                         "(tc qdisc add dev %s parent %d:%x handle %x: %s 2>/dev/null || true)",
                         ifname, major, devs[i].ip, major, fast_cid,
                         ifname, major, devs[i].ip, major, bulk_cid,
                         ifname, major, fast_cid, fast_cid,
                         ifname, major, bulk_cid, bulk_cid, bulk_qdisc);
            } else {
                snprintf(cmd, sizeof(cmd),
                         "iptables -t mangle -A RMETER_MARK -s %s -j MARK --set-mark 0x%x 2>/dev/null; "
                         "iptables -t mangle -A RMETER_MARK -s %s -m dscp --dscp 46 -j MARK --set-mark 0x%x 2>/dev/null",
                         devs[i].ip, bulk_cid, devs[i].ip, fast_cid);
                run_cmd(cmd);
                snprintf(cmd, sizeof(cmd),
                         "tc filter add dev %s protocol ip parent %d:0 prio 2 handle 0x%x fw flowid %d:%x && "
                         "tc filter add dev %s protocol ip parent %d:0 prio 2 handle 0x%x fw flowid %d:%x && "
                         "(tc qdisc add dev %s parent %d:%x handle %x: fq_codel limit 300 quantum 1514 target 5ms interval 50ms noecn 2>/dev/null || true) && "
                         "(tc qdisc add dev %s parent %d:%x handle %x: %s 2>/dev/null || true)",
                         ifname, major, fast_cid, major, fast_cid,
                         ifname, major, bulk_cid, major, bulk_cid,
                         ifname, major, fast_cid, fast_cid,
                         ifname, major, bulk_cid, bulk_cid, bulk_qdisc);
            }
            run_cmd(cmd);
            continue;
        }

        const char *qdisc_spec = "fq_codel limit 300 quantum 1514 target 15ms interval 150ms ecn";

        if (is_dl) {
            /* Build combined class + filter + qdisc in a single shell invocation to halve fork overhead */
            snprintf(cmd, sizeof(cmd),
                     "tc class add dev %s parent %d:1 classid %d:%x htb rate %ukbit ceil %ukbit burst %u cburst %u quantum %u prio 3 && "
                     "tc filter add dev %s protocol ip parent %d:0 prio 2 u32 match ip dst %s/32 flowid %d:%x && "
                     "(tc qdisc add dev %s parent %d:%x handle %x: %s 2>/dev/null || true)",
                     ifname, major, major, cid, rate_k, ceil_k, dev_burst, dev_burst, dev_q,
                     ifname, major, devs[i].ip, major, cid,
                     ifname, major, cid, cid, qdisc_spec);
        } else {
            snprintf(cmd, sizeof(cmd),
                     "iptables -t mangle -A RMETER_MARK -s %s -j MARK --set-mark 0x%x 2>/dev/null",
                     devs[i].ip, cid);
            run_cmd(cmd);
            snprintf(cmd, sizeof(cmd),
                     "tc class add dev %s parent %d:1 classid %d:%x htb rate %ukbit ceil %ukbit burst %u cburst %u quantum %u prio 3 && "
                     "tc filter add dev %s protocol ip parent %d:0 prio 2 handle 0x%x fw flowid %d:%x && "
                     "(tc qdisc add dev %s parent %d:%x handle %x: %s 2>/dev/null || true)",
                     ifname, major, major, cid, rate_k, ceil_k, dev_burst, dev_burst, dev_q,
                     ifname, major, cid, major, cid,
                     ifname, major, cid, cid, qdisc_spec);
        }
        run_cmd(cmd);
    }
}

void fw_apply_tc(rmeter_device_t *devs, int count, const char *lan_if, const char *wan_if,
                 uint32_t wan_dl_kbps, uint32_t wan_ul_kbps) {
    bool any_dl_qos = (wan_dl_kbps > 0);
    bool any_ul_qos = (wan_ul_kbps > 0);
    for (int i = 0; i < count; i++) {
        if (!devs[i].blocked && ip_valid(devs[i].ip)) {
            if ((!devs[i].speed_unlocked && devs[i].cap_down_kbps > 0) || devs[i].gaming_mode) any_dl_qos = true;
            if ((!devs[i].speed_unlocked && devs[i].cap_up_kbps > 0) || devs[i].gaming_mode) any_ul_qos = true;
        }
    }

    char cmd[256];
    /* Always clear old qdiscs & upload marks first */
    for (int i = 0; i < count; i++) {
        devs[i].prev_tc_up[0] = 0;
        devs[i].prev_tc_up[1] = 0;
        devs[i].prev_tc_down[0] = 0;
        devs[i].prev_tc_down[1] = 0;
        devs[i].tc_delta_up = 0;
        devs[i].tc_delta_down = 0;
        devs[i].has_tc_up = false;
        devs[i].has_tc_down = false;
    }
    snprintf(cmd, sizeof(cmd), "tc qdisc del dev %s root 2>/dev/null", lan_if);
    run_cmd(cmd);
    snprintf(cmd, sizeof(cmd), "tc qdisc del dev %s root 2>/dev/null", wan_if);
    run_cmd(cmd);
    run_cmd("iptables -t mangle -F RMETER_MARK 2>/dev/null");

    /* If no WAN cap, no device caps, and no VIP devices active, keep native wire speed */
    if (any_dl_qos) {
        uint32_t root_dl = (wan_dl_kbps > 0) ? wan_dl_kbps : 100000U;
        apply_dir_htb(devs, count, lan_if, root_dl, true, wan_dl_kbps > 0);
    }
    if (any_ul_qos) {
        uint32_t root_ul = (wan_ul_kbps > 0) ? wan_ul_kbps : 100000U;
        apply_dir_htb(devs, count, wan_if, root_ul, false, wan_ul_kbps > 0);
    }
}
