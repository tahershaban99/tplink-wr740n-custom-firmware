#ifndef RMETER_H
#define RMETER_H

#include <stdint.h>
#include <stdbool.h>
#include <time.h>

#define RMETER_MAX_DEVICES     64
#define RMETER_MAX_NAME        64
#define RMETER_MAX_CHAT_ID     32
#define RMETER_MAX_THRESHOLDS  8
#define RMETER_MAX_TG_QUOTAS   24

#define RMETER_STATE_RAM       "/tmp/rmeter/state.json"
#define RMETER_FAST_RAM        "/tmp/rmeter/fast.json"
#define RMETER_STATE_FLASH     "/etc/rmeter/devices.db"
#define RMETER_CFG_FLASH       "/etc/rmeter/config.conf"
#define RMETER_TG_ALERTS_FLASH "/etc/rmeter/tg_alerts.conf"
#define RMETER_TG_QUOTAS_FLASH "/etc/rmeter/tg_quotas.conf"
#define RMETER_SCHED_RB_FLAG   "/etc/rmeter/sched_reboot.flag"
#define RMETER_TG_USERS_RAM    "/tmp/rmeter/tg_users.json"
#define RMETER_OTA_VER_RAM     "/tmp/rmeter/ota_ver.json"
#define RMETER_CA_PEM          "/etc/rmeter/tg_ca.pem"

typedef struct {
    char mac[18];              /* AA:BB:CC:DD:EE:FF */
    char ip[16];               /* current or static IPv4 */
    char bound_ip[16];         /* static DHCP bound IP, or empty */
    char name[RMETER_MAX_NAME];
    char tg_chat_id[RMETER_MAX_CHAT_ID];

    uint64_t up_bytes;         /* cumulative upload bytes (client -> WAN) */
    uint64_t down_bytes;       /* cumulative download bytes (WAN -> client) */
    uint64_t today_bytes;      /* cumulative calibrated bytes since local 00:00 */
    uint64_t yday_bytes;       /* cumulative calibrated bytes for yesterday */
    uint64_t quota_bytes;      /* 0 = unlimited */

    uint32_t cap_up_kbps;      /* 0 = unlimited (full wire speed) */
    uint32_t cap_down_kbps;    /* 0 = unlimited (full wire speed) */

    uint32_t cur_up_bps;       /* live smoothed upload bits/sec */
    uint32_t cur_down_bps;     /* live smoothed download bits/sec */

    uint64_t prev_ipt_up;      /* last raw iptables byte counter */
    uint64_t prev_ipt_down;    /* last raw iptables byte counter */
    uint64_t prev_tc_up[2];    /* last tc class Sent byte counter [0]=bulk, [1]=fast */
    uint64_t prev_tc_down[2];  /* last tc class Sent byte counter [0]=bulk, [1]=fast */
    uint64_t tc_delta_up;      /* post-HTB upload bytes this tick */
    uint64_t tc_delta_down;    /* post-HTB download bytes this tick */
    bool     has_tc_up;        /* true if 2:cid class observed in tc -s */
    bool     has_tc_down;      /* true if 1:cid class observed in tc -s */
    char ipt_ip[16];           /* IP currently ensured in RMETER_DL/UL */

    bool online;
    bool is_wifi;
    bool blocked;              /* manual block or quota-100% auto-block */
    bool auto_blocked;         /* blocked specifically due to 100% quota */
    bool gaming_mode;          /* VIP DSCP EF + HTB prio 1 */
    bool speed_unlocked;       /* bypass cap_up/cap_down while preserving saved values */

    uint16_t alert_flags;      /* bitmask of sent threshold alerts */
    time_t last_seen;
    time_t connected_at;
    time_t vip_until;          /* 0 = permanent/none, >0 = temporary VIP expiry epoch */
} rmeter_device_t;

typedef struct {
    uint64_t main_quota_bytes; /* 0 = unlimited */
    uint64_t archived_used_bytes; /* cumulative raw bytes from deleted/evicted devices */
    uint32_t wan_down_kbps;    /* 0 = auto 100mbit default */
    uint32_t wan_up_kbps;      /* 0 = auto 100mbit default */
    char start_date[12];       /* YYYY-MM-DD */
    char end_date[12];         /* YYYY-MM-DD */
    uint16_t period_days;

    uint16_t gb_standard;      /* 1000 or 1024 */
    uint16_t scale_pct;        /* 50..200, default 100 */
    uint8_t  scale_mode;       /* 0 = apply scale_pct, 1 = raw 100% */

    bool auto_reboot_enabled;
    uint8_t auto_reboot_hour;
    uint8_t auto_reboot_min;
    int8_t auto_reboot_tz;

    bool tg_enabled;
    bool tg_interactive;
    char tg_token[96];
    char tg_admin_ids[160];    /* comma-separated chat IDs */
    char tg_thresholds[48];    /* e.g. "50,75,90,95,100" */
    uint16_t main_alert_flags;
    int64_t tg_last_update_id;

    char ota_version_url[192];
    char fw_version[24];
    bool observer_mode_enabled;
    bool ota_auto_check_enabled;
    bool unassigned_policy_enabled;
    uint64_t unassigned_quota_bytes;
    uint32_t unassigned_down_kbps;
    uint32_t unassigned_up_kbps;
    uint64_t wan_used_bytes;   /* cumulative calibrated WAN rx+tx bytes */
    uint64_t wan_raw_bytes;    /* cumulative unscaled WAN rx+tx bytes since reset */
    uint64_t cal_base_raw;     /* wan_raw_bytes at last ISP sync checkpoint */
    uint64_t cal_base_isp;     /* ISP used bytes at last ISP sync checkpoint */
    uint16_t scale_bp;         /* 5000..20000 basis points (10000 = 100.00%) */
    uint8_t  scale_migrated;   /* 1 once legacy retroactive db migrated */
    uint8_t  cal_has_base;     /* 1 if cal_base_raw/isp checkpoint is valid */
    uint32_t daily_ymd;        /* local YYYYMMDD of current today_bytes bucket */
    char tg_alert_msgs[RMETER_MAX_THRESHOLDS][256];
} rmeter_config_t;

typedef struct {
    char chat_id[RMETER_MAX_CHAT_ID];
    char label[48];
    uint64_t total_quota_bytes; /* 0 = unlimited */
    uint16_t alert_flags;       /* bitmask of sent threshold alerts */
} rmeter_tg_user_quota_t;

#endif /* RMETER_H */

