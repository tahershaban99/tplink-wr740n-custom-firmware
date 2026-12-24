# RouterMeter (TL-WR740N v4) — Full Architecture & Porting Blueprint

This document is the complete technical reference for **RouterMeter**, designed so any engineer or AI assistant can understand the entire system and accurately port any feature to another project on the first try.

> **Why this file is separate from `AGENTS.md`:** `AGENTS.md` stays short because it is auto-loaded on every turn with workflow rules. Read this file whenever you need full design details, data structures, API contracts, or a feature porting guide.

---

## 1. Target Hardware & Constraints

| Constraint | Value / Strategy |
| --- | --- |
| Device | TP-Link **TL-WR740N v4** (`ar71xx/tiny`, MIPS 24kc, musl) |
| Base OS | OpenWrt **18.06.9** |
| Flash Budget | 4 MB total; max image `3,932,160` bytes; build fails if free JFFS2 overlay < `196,608` bytes (192 KB) |
| RAM Budget | 32 MB total (`vm.min_free_kbytes=1024`, `nf_conntrack_max=2048`) |
| Compiler Flags | `-Os -flto -std=gnu99 -ffunction-sections -fdata-sections -fno-unwind-tables -fno-asynchronous-unwind-tables -fmerge-all-constants -Wl,--gc-sections` + `strip --strip-all` |
| Web Server | `uhttpd` on port `80` with CGI (`/cgi-bin/api`) and **zero** LuCI / opkg / dropbear / IPv6 |
| Removed Packages | `-ip6tables -kmod-ip6tables -kmod-nf-conntrack6 -odhcp6c -odhcpd-ipv6only -luci -opkg -uboot-envtools -dropbear` |
| Added Packages | `uhttpd iwinfo libustream-mbedtls libmbedtls tc kmod-sched-core iptables-mod-ipopt kmod-ipt-ipopt` |

Current release artifacts (`output/`):
- `routermeter-wr740n-v4-sysupgrade.bin` (`~3.60 MB`, ~`320 KB` free JFFS2)
- `routermeter-wr740n-v4-factory.bin` (`3.93 MB`)
- `sha256sums.txt` & `routermeter-wr740n-v4.manifest`

---

## 2. High-Level Architecture

```mermaid
flowchart LR
    UI["Browser UI (index.html)\nPure HTML/CSS/JS, 0 router CPU"] -->|GET /fast.json| UHTTPD["uhttpd (:80)"]
    UI -->|GET/POST /cgi-bin/api?action=...| UHTTPD
    UHTTPD -->|symlink| FAST["/tmp/rmeter/fast.json (RAM)"]
    UHTTPD --> CGI["rmeter_cgi (/www/cgi-bin/api)\nAuth, UCI net_save, OTA, Observer"]
    CGI -->|UNIX Socket IPC| DAEMON["rmeterd (/usr/sbin/rmeterd)\nSingle C daemon"]
    DAEMON --> METER["meter.c\nAccounting, Quotas, ISP Sync"]
    DAEMON --> FW["firewall.c\niptables + tc HTB QoS"]
    DAEMON --> TG["telegram.c\nBot Polling, Menus, Alerts"]
    DAEMON --> FZ["fazakkir.c\nPrayer Times & Azkar"]
    DAEMON -->|write periodically / SIGTERM| FLASH["/etc/rmeter/ (JFFS2 Flash)"]
    DAEMON -->|write every tick| RAM["/tmp/rmeter/ (tmpfs RAM)"]
    TG -->|HTTPS + tg_ca.pem| TGAPI["Telegram Bot API"]
    FZ -->|HTTPS| ALADHAN["AlAdhan / Azkar Source"]
```

### Core Design Principles
1. **Single-file Web UI:** `wr740n_custom/files/www/index.html` is served directly; all themes, glass effects, charts, and layout math run in the browser (0% router CPU/RAM).
2. **Minified at build time only:** `wr740n_custom/build_final.sh` safely minifies CSS/JS/HTML into `/tmp/rmeter_rootfs/www/index.html` and verifies syntax with `node` (`new vm.Script(js)`) before packing SquashFS.
3. **RAM vs Flash separation:** Live state and fast polling live in `/tmp/rmeter/` (tmpfs). Flash writes to `/etc/rmeter/` are dirty-flagged (`g_flash_dirty`) and flushed on shutdown (`SIGTERM`) or explicit save to prevent JFFS2 wear.
4. **Zero heavy dependencies:** Pure C99 + `libpthread` + `libdl` + `libmbedtls` (via `uclient-fetch`/mbedtls). No Python, Node, or SQLite on the router.

---

## 3. Repository & File Map

| Path | Role |
| --- | --- |
| `wr740n_custom/build_final.sh` | Full pipeline: host unit tests → JS check → MIPS cross-compile & strip → minify UI → OpenWrt ImageBuilder → export & SHA256 verify |
| `wr740n_custom/src/Makefile` | Builds `rmeterd` and `rmeter_cgi` with size optimization |
| `wr740n_custom/src/rmeter.h` | Core structs (`rmeter_device_t`, `rmeter_config_t`, `rmeter_tg_user_quota_t`) and all RAM/Flash file paths |
| `wr740n_custom/src/main.c` | Daemon entry, signal handling (`SIGTERM` flush), tick loop, live-boost handling, UNIX socket IPC dispatcher |
| `wr740n_custom/src/meter.c` / `.h` | Device discovery, traffic accounting, ISP two-point calibration, daily rollover, quotas, TG user quotas, unassigned policy, JSON state writers |
| `wr740n_custom/src/firewall.c` / `.h` | `iptables` counter chains (`RMETER_DL`/`RMETER_UL`), block/unblock, VIP DSCP `EF`, `tc` HTB shaping & counter reading |
| `wr740n_custom/src/telegram.c` / `.h` | Long-polling Telegram bot, interactive inline menus, admin & user commands, custom threshold alerts, OTA trigger |
| `wr740n_custom/src/fazakkir.c` / `.h` | Prayer times (AlAdhan API + auto-locate), daily azkar cards, test notifications, optional prayer-time block/throttle |
| `wr740n_custom/src/rmeter_cgi.c` | CGI handler: session auth, observer mode, `state`, `net_info`/`net_save` (UCI), `ntp_sync`, `diag`, `ota_check`/`ota_url`/`ota_upload`, `fazakkir_*`, IPC forwarding |
| `wr740n_custom/src/json_util.c` / `.h` | Minimal zero-dependency JSON escaping & parsing helpers |
| `wr740n_custom/files/www/index.html` | Full Arabic RTL dashboard (all tabs, charts, device controls, themes, settings, OTA UI) |
| `wr740n_custom/files/etc/init.d/rmeterd` | procd init script (`START=95`, respawn, conntrack/VM sysctls, `/www/fast.json` symlink) |
| `wr740n_custom/files/etc/uci-defaults/99-rmeter-setup` | First-boot UCI setup (`uhttpd`, `sysupgrade.conf`, strip IPv6, Wi-Fi JP channels 12–13 / `noscan=1`) |
| `wr740n_custom/files/etc/config/uhttpd` | HTTP server config (`max_requests=10`, `script_timeout=180` for OTA upload) |
| `wr740n_custom/files/etc/rmeter/tg_ca.pem` | Minimal CA bundle for Telegram HTTPS verification |
| `wr740n_custom/tests/test_unit.c` | Unit tests: TG user quotas, unassigned policy, legacy migration, two-point ISP sync, daily rollover |
| `wr740n_custom/tests/test_telegram.c` | Unit tests for Telegram parsing, command handling & alerts |
| `wr740n_custom/tests/test_meter_fw.c` | Integration tests using linker `-Wl,--wrap=system/popen/pclose/fopen` to verify `firewall.c` + `meter.c` without root |

---

## 4. Storage Layout (RAM vs Flash)

### RAM (`/tmp/rmeter/` — tmpfs)
- `state.json` — full snapshot served by `GET /cgi-bin/api?action=state`
- `fast.json` — tiny live telemetry (uptime, WAN uptime, dn/up bps, CPU, RAM, flash, router time, `live` flag) symlinked to `/www/fast.json` so polling bypasses CGI completely
- `tg_users.json` — Telegram user quota summary
- `ota_ver.json` — cached remote version metadata
- `fazakkir_status.json` — cached prayer schedule & next prayer

### Flash (`/etc/rmeter/` — preserved across `sysupgrade` via `/etc/sysupgrade.conf`)
- `config.conf` — key=value text format (see Section 4.1)
- `devices.db` — pipe-delimited text format, up to `RMETER_MAX_DEVICES = 64` (see Section 4.2)
- `tg_alerts.conf` — custom Arabic alert templates, `slot=message` (`0..7`, max 256 bytes each)
- `tg_quotas.conf` — Telegram per-user shared quotas, pipe-delimited, up to `RMETER_MAX_TG_QUOTAS = 24` (see Section 4.3)
- `fazakkir.json` — prayer/azkar settings & cards (up to `FAZAKKIR_MAX_CARDS = 24`)
- `auth.conf` — admin credentials
- `sched_reboot.flag` — scheduled reboot marker
- `tg_ca.pem` — TLS root CA bundle (read-only in SquashFS)

> **Atomic write invariant:** All RAM and Flash files are written to `<path>.tmp`, closed/committed, and atomically replaced with `rename()`. Never write directly over a live state file.

#### 4.1 `config.conf` Exact Keys (`key=value`)
```ini
main_quota_bytes=<u64>
archived_used_bytes=<u64>
wan_used_bytes=<u64>
wan_raw_bytes=<u64>
cal_base_raw=<u64>
cal_base_isp=<u64>
wan_down_kbps=<u32>
wan_up_kbps=<u32>
start_date=<YYYY-MM-DD>
end_date=<YYYY-MM-DD>
period_days=<u16>
gb_standard=<1000|1024>
scale_pct=<50..200>
scale_bp=<5000..20000>
scale_mode=<0|1>
scale_migrated=<0|1>
cal_has_base=<0|1>
auto_reboot_enabled=<0|1>
auto_reboot_hour=<0..23>
auto_reboot_min=<0..59>
auto_reboot_tz=<int8>
tg_enabled=<0|1>
tg_interactive=<0|1>
tg_token=<string>
tg_admin_ids=<csv chat ids>
tg_thresholds=<e.g. 50,75,90,95,100>
main_alert_flags=<u16 bitmask>
tg_last_update_id=<i64>
ota_version_url=<url>
observer_mode_enabled=<0|1>
ota_auto_check_enabled=<0|1>
unassigned_policy_enabled=<0|1>
unassigned_quota_bytes=<u64>
unassigned_down_kbps=<u32>
unassigned_up_kbps=<u32>
daily_ymd=<YYYYMMDD>
```

#### 4.2 `devices.db` Exact Record Format (16 pipe-delimited columns)
```text
mac|bound_ip|name|up_bytes|down_bytes|quota_bytes|cap_up_kbps|cap_down_kbps|blocked|auto_blocked|gaming_mode|alert_flags|tg_chat_id|speed_unlocked|today_bytes|yday_bytes
```
Example:
```text
AA:BB:CC:11:22:01|192.168.1.105|Laptop|1234567|98765432|85899345920|0|0|0|0|1|0|1001001|1|5000000|4200000
```

#### 4.3 `tg_quotas.conf` Exact Record Format (4 pipe-delimited columns)
```text
chat_id|label|total_quota_bytes|alert_flags
```

#### 4.4 `fast.json` Exact Schema (`/tmp/rmeter/fast.json`)
```json
{"ok":true,"up":12345,"wan_up":12000,"dn_bps":12500000,"up_bps":2800000,"cpu_pct":18,"cpu_load":0.24,"ram_tot":29184,"ram_free":14820,"fl_tot":320,"fl_free":196,"live":false,"time_ok":true,"rtime":"2026-12-24 14:30:00"}
```

#### 4.5 `state.json` Core Top-Level Keys (`/tmp/rmeter/state.json`)
Returned wrapped by `rmeter_cgi` as `{"ok":true,"authenticated":<bool>,"state":{...},"tg_users":[...]}`:
- Metadata & health: `fw_version`, `wan_if`, `wan_proto`, `wan_ip`, `wan_gw`, `lan_ip`, `pppoe_up`, `uptime_s`, `wan_uptime_s`, `ram_total_kb`, `ram_free_kb`, `cpu_load`, `cpu_pct`, `live_boost`, `flash_total_kb`, `flash_free_kb`, `time_synced`, `router_time`, `wifi_ssid`
- Prayer preview: `next_prayer_name`, `next_prayer_time`, `next_prayer_rem_min`
- Policy & flags: `observer_mode`, `ota_auto_check`, `unassigned_policy_enabled`, `unassigned_quota_bytes`, `unassigned_down_kbps`, `unassigned_up_kbps`
- Plus device array (`devices[]`), quota/calibration fields, and Telegram config/alert fields.

---

## 5. Key Data Structures & Core Algorithms

### `rmeter_device_t` (max 64 devices)
- Identity: `mac`, `ip`, `bound_ip` (static DHCP), `name`, `tg_chat_id`
- Usage: `up_bytes`, `down_bytes`, `today_bytes`, `yday_bytes`, `quota_bytes` (`0` = unlimited)
- Speed: `cap_up_kbps`, `cap_down_kbps`, smoothed `cur_up_bps`, `cur_down_bps`
- Dual counter tracking:
  - `prev_ipt_up`, `prev_ipt_down` (raw `iptables` counters)
  - `prev_tc_up[2]`, `prev_tc_down[2]` (post-HTB `tc -s` counters for `[0]=bulk`, `[1]=fast`)
- Flags: `online`, `is_wifi`, `blocked`, `auto_blocked` (100% quota), `gaming_mode` (VIP DSCP EF + HTB prio 1), `speed_unlocked` (bypass cap while preserving saved values), `vip_until` (temporary VIP epoch), `alert_flags` (bitmask)

### ISP Calibration & Two-Point Sync (`meter.c`)
- Uses **basis points** `scale_bp` (`5000..20000`, where `10000 = 100.00%`) instead of floats.
- Tracks both calibrated (`wan_used_bytes`) and unscaled (`wan_raw_bytes`) WAN totals plus checkpoint (`cal_base_raw`, `cal_base_isp`, `cal_has_base`).
- `meter_sync_isp_usage()` computes actual consumption vs ISP dashboard (either "used" or "remaining") and optionally auto-calibrates `scale_bp`.
- Supports both decimal (`1000`) and binary (`1024`) GB standards (`gb_standard`).
- Tracks `archived_used_bytes` so deleting/evicting old devices never drops the main package total.

### Daily Rollover
- Compares local `YYYYMMDD` against `g_config.daily_ymd`.
- On rollover: `yday_bytes = today_bytes; today_bytes = 0;`.

### QoS & Traffic Shaping (`firewall.c`)
- **Chains created & hooked by `fw_init()`:**
  - `filter` table:
    - `FORWARD` #1 → `RMETER_BLK` (flushed & rebuilt on sync; `-m mac --mac-source <mac> -j DROP` plus IP `-s`/`-d` `DROP` rules)
    - `FORWARD` #2 → `RMETER_DL` (`! -i br-lan -o br-lan -d <ip> -j RETURN` for download accounting)
    - `FORWARD` #3 → `RMETER_UL` (`-i br-lan ! -o br-lan -s <ip> -j RETURN` for upload accounting)
  - `mangle` table:
    - `FORWARD` #1 → `RMETER_VIP` (sets `-j DSCP --set-dscp 46` / EF for `gaming_mode` devices)
    - `FORWARD` append → `RMETER_MARK` (upload packet marking for `tc`)
- **Counter reading (`fw_read_counters()`):** Runs a single `popen()` stream outputting:
  1. `iptables -L RMETER_DL -v -n -x`
  2. `iptables -L RMETER_UL -v -n -x`
  3. `echo __RMETER_TC_DL__;` + `tc -s` download output
  4. `echo __RMETER_TC_UL__;` + `tc -s` upload output
  Parsed by `fw_read_counters_stream()` (also directly unit-testable with fake `FILE*` streams).
- **Orphan cleanup:** `prune_orphan_chain_rules()` removes stale IP rules not belonging to any tracked device.
- **Traffic shaping (`fw_apply_tc()`):** Builds HTB classes on LAN/WAN with separate bulk/fast queues (`1:cid`, `2:cid`) and enforces `cap_up_kbps` / `cap_down_kbps` (bypassed when `speed_unlocked` is true).

### Unassigned Device Policy
- Devices without a linked Telegram user (`tg_chat_id` empty) can automatically inherit default `unassigned_quota_bytes`, `unassigned_down_kbps`, and `unassigned_up_kbps`.

### Live Boost Mode
- Clicking Live Boost in the UI calls `POST /cgi-bin/api?action=live_boost` with `{"enable":1}`.
- Sets `g_live_boost_until` so `rmeterd` updates `/tmp/rmeter/fast.json` faster (auto-expires if the browser stops renewing every 90s).

---

## 6. HTTP & IPC API Contract

### Direct Static/RAM Endpoint
- `GET /fast.json` → symlink to `/tmp/rmeter/fast.json` (lightweight telemetry, no CGI fork).

### CGI Actions (`rmeter_cgi.c` — `/cgi-bin/api?action=<name>`)
- **Auth & Status:** `auth_status`, `login`, `logout`, `password`
- **Read:** `state` (allowed in Observer mode), `diag`, `fazakkir_get` (allowed in Observer mode)
- **Network / UCI:** `net_info`, `net_save` (Wi-Fi, WAN PPPoE/DHCP/Static, LAN IP, DHCP server/DNS), `ntp_sync`
- **Fazakkir:** `fazakkir_save`
- **OTA:** `ota_check`, `ota_url`, `ota_upload` (multipart/raw binary upload with 180s timeout)

### Forwarded IPC Actions (`main.c` — `/tmp/rmeter/ctrl.sock`)
- **Transport:** `AF_UNIX` `SOCK_STREAM` socket at `/tmp/rmeter/ctrl.sock` (`chmod 0666`), unlinked & recreated on daemon startup.
- **Device CRUD & Controls:** `ping`, `device_save`, `device_block`, `device_gaming`, `device_speed_unlock`, `device_add_quota`, `device_reset`, `device_delete`
- **Quota & Calibration:** `main_quota`, `meter_scale`, `meter_isp_sync`, `meter_reset_all`
- **Telegram & Alerts:** `telegram_save`, `tg_alerts_save`, `tg_user_quota_save`, `tg_user_quota_delete`, `unassigned_policy_save`
- **System & OTA:** `auto_reboot`, `reboot_now`, `ota_save`, `sys_opts_save`, `flush_save`, `live_boost` (allowed in Observer mode)
- **Fazakkir:** `fazakkir_reload`, `fazakkir_refresh`, `fazakkir_autolocate`, `fazakkir_fetch_zikr`, `fazakkir_test`

---

## 7. Telegram Bot (`telegram.c`)

- HTTPS long-polling with `tg_ca.pem`, bounded response temp files in `/tmp/rmeter/tg_resp_<seq>.json`.
- Supports multi-admin IDs (`tg_admin_ids`) and per-user shared quotas (`tg_quotas.conf`).
- **Commands:** `/start`, `/menu`, `/help`, `/id`, `/quota`, `/devices`, `/speed`, `/status`, `/top`, `/wifi`, `/reboot`, `/reboot_time`, `/ota`, `/update`, `/prayer`, `/block`, `/unblock`, `/add_quota`, `/add`, `/limit`, `/vip`, `/request` (plus Arabic text/button shortcuts).
- **Custom Alert Templates:** 8 configurable slots (`tg_alert_msgs[8][256]`) supporting `{name}`, `{ip}`, `{pct}`, `{used}`, `{quota}`, `{rem}`.

---

## 8. Fazakkir Module (`fazakkir.c`)

- Tracks 6 daily times: Fajr, Sunrise, Dhuhr, Asr, Maghrib, Isha.
- Supports city/country lookup, coordinates (`lat`/`lon`), calculation `method`, per-prayer `prayer_offset`, and auto-location.
- Optional **prayer-time network action** (`prayer_action`: `0=none`, `1=block`, `2=throttle` to `prayer_kbps` for `prayer_dur_min`) targeting `prayer_macs[]`.
- Daily **azkar** cards (`max_daily`, `sent_today`, auto-fetch from `quran` or custom URL).

---

## 9. Web UI & Theme System (`files/www/index.html`)

### Layout & UX
- Full **Arabic RTL** (`<html lang="ar" dir="rtl">`), responsive desktop floating sidebar + mobile top tabs.
- Client-side controls persisted in `localStorage`: theme (`rm_theme`), mode (`rm_mode`), gradient (`rm_grad`), font (`rm_font`), font size (`rm_font_sz`), zoom (`rm_zoom`), corner radius (`rm_radius`), custom macOS color (`rm_mac_color`), custom photo wallpaper (`rm_mac_photo_img`, `rm_mac_photo_pal`, `rm_mac_photo_clarity`, `rm_mac_photo_op`), Black Smoke opacity (`rm_smoke_alpha`) & blur (`rm_smoke_blur`).

### Available Themes (`VALID_THEMES`)
1. `forest` — شبكات زمردي
2. `swiss` — سويسري نحاسي
3. `petrol` — تيليكوم بترولي
4. `olive` — معماري زيتوني
5. `ink` — حبر أحادي
6. `espresso` — إسبريسو دافئ
7. `macos-liquid` — ماك زجاجي سائل (Liquid)
8. `macos-obsidian` — 🖤 ماك زجاجي مدخّن (Obsidian)
9. `macos-photo` — 🖼️ ماك زجاجي بصورة خلفية (auto palette extraction via `<canvas>`)
10. `macos-blacksmoke` — **🖤 سوداوي فائق (Black Smoke)** *(current default via `rm_default_migrated_blacksmoke`)*

> **Note:** `macos-frosted` was intentionally removed in commit `f77b676`.

### `macos-blacksmoke` Design & Gotcha
- Deep charcoal-black background (`#010102`) with subtle monochrome glass ribbons, zero blue tint, `20px` bento radius, and a cohesive light-mode silver/pearl glass variant.
- Dedicated header pill `#macSmkWrap` (visible only when `macos-blacksmoke` is active) with two sliders:
  - Opacity (`#smkAlphaRng`, `25%–85%`, default `52%`) → sets `--smk-alpha`
  - Blur (`#smkBlurRng`, `6px–40px`, default `28px`) → sets `--smk-blur`
- **Important CSS gotcha (fixed in `cb0c405`):** Do **NOT** route `macos-blacksmoke` opacity through `--obs-alpha`. `applyPhotoOpacity()` writes `--obs-alpha` as an **inline style** on `<html>`, which overrides any stylesheet variable rule. `macos-blacksmoke` must reference `var(--smk-alpha, .52)` directly on `--surf`, `--bg-sub`, and `.hdr`.

---

## 10. Build, Test & Release Pipeline

Run in WSL:
```bash
bash wr740n_custom/build_final.sh
```
Pipeline steps:
1. Compile & run host unit/integration tests: `/tmp/test_unit`, `/tmp/test_telegram`, `/tmp/test_meter_fw`.
2. Verify `index.html` structure & JS syntax (`node` `vm.Script`).
3. Cross-compile `rmeterd` and `rmeter_cgi` with `mips-openwrt-linux-musl-gcc` and strip symbols.
4. Stage `/tmp/rmeter_rootfs`, create `/www/fast.json -> /tmp/rmeter/fast.json`, safely minify `index.html` (CSS/JS/HTML), re-check minified JS with `node`, normalize CRLF → LF, and set permissions.
5. Run OpenWrt 18.06.9 ImageBuilder for `tl-wr740n-v4`.
6. Export images + manifest + `sha256sums.txt` into `output/` and fail if free JFFS2 overlay < `192 KB`.

---

## 11. Modular Feature Porting Recipes

Each recipe lists the exact files to copy, key invariants, and gotchas so you can drop a single feature into another project cleanly.

### 11.1 `macos-blacksmoke` Glass Theme + Live Opacity/Blur Sliders
- **Copy from:** `wr740n_custom/files/www/index.html`
  - CSS block: `/* 11. MACOS BLACK SMOKE ... */` through `.mac-smk-val`
  - HTML header pill: `#macSmkWrap` (`#smkAlphaRng` `25–85%`, `#smkBlurRng` `6–40px`)
  - JS helpers: `applySmokeAlpha()`, `applySmokeBlur()`, and `localStorage` keys `rm_smoke_alpha` / `rm_smoke_blur`
- **Gotcha:** Keep `--smk-alpha` / `--smk-blur` **independent** of any other theme's inline root CSS variable (e.g. never alias through `--obs-alpha` if another function sets `--obs-alpha` inline on `<html>`).

### 11.2 CGI ↔ Daemon UNIX Socket IPC + Zero-CGI Fast Polling
- **Copy from:** `src/json_util.c/.h`, socket server in `src/main.c` (`/tmp/rmeter/ctrl.sock`), client helper in `src/rmeter_cgi.c`, `fast.json` writer in `src/meter.c`.
- **Invariants:**
  - Always use `*.tmp` + `rename()` when updating `/tmp/rmeter/fast.json` and `/tmp/rmeter/state.json`.
  - Symlink `/www/fast.json -> /tmp/rmeter/fast.json` in `init.d` so high-frequency polling avoids forking CGI.
  - Keep session token at `/tmp/rmeter/session.tok` (RAM only) so reboots invalidate sessions cleanly.

### 11.3 Traffic Accounting, ISP Two-Point Calibration & Daily Rollover
- **Copy from:** `src/rmeter.h` (`rmeter_device_t`, `rmeter_config_t`), `src/meter.c` (`meter_scaled_bytes()`, `meter_sync_isp_usage()`, `meter_check_daily_rollover()`), `tests/test_unit.c`.
- **Invariants:**
  - Store calibration as integer basis points `scale_bp` (`5000..20000`, `10000 = 100.00%`) instead of floating-point multipliers.
  - Track `archived_used_bytes` so deleting devices never reduces total package consumption.
  - Prefer post-HTB `tc -s` deltas when `has_tc_up`/`has_tc_down` are observed; fall back to `iptables` raw counters otherwise.

### 11.4 `iptables` + `tc` HTB QoS & Block/VIP Engine
- **Copy from:** `src/firewall.c/.h` and `tests/test_meter_fw.c`.
- **Invariants:**
  - Keep `RMETER_BLK`, `RMETER_DL`, `RMETER_UL` in `filter` and `RMETER_VIP` (DSCP 46/EF) + `RMETER_MARK` in `mangle`.
  - Compile `tests/test_meter_fw.c` with `-Wl,--wrap=system -Wl,--wrap=popen -Wl,--wrap=pclose -Wl,--wrap=fopen` to verify every generated shell command on a normal Linux host with zero root/router access.

### 11.5 Telegram Bot + Multi-User Shared Quotas + Custom Alerts
- **Copy from:** `src/telegram.c/.h`, `files/etc/rmeter/tg_ca.pem`, `tests/test_telegram.c`.
- **Invariants:**
  - Verify HTTPS with a minimal CA bundle (`tg_ca.pem`).
  - Write API responses to bounded temp files (`/tmp/rmeter/tg_resp_<seq>.json`) and unlink after parsing.
  - Persist `tg_last_update_id` to prevent replaying old commands after reboot.

### 11.6 Fazakkir (Prayer Times + Azkar + Optional Prayer Blocking)
- **Copy from:** `src/fazakkir.c/.h` and its `fazakkir_*` handlers in `main.c` / `rmeter_cgi.c`.
- **Invariants:**
  - Cache daily prayer schedule in `fazakkir.json` (`prayer_date`, `prayer_times[6]`, `prayer_synced_online`) so offline reboots keep working.
  - Target specific MACs (`prayer_macs[]`) when `prayer_action` is `1` (block) or `2` (throttle).
