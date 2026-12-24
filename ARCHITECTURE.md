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
- `config.conf` — `rmeter_config_t`
- `devices.db` — `rmeter_device_t[]` (up to `RMETER_MAX_DEVICES = 64`)
- `tg_alerts.conf` — custom Arabic alert templates (up to 8 slots, 256 bytes each)
- `tg_quotas.conf` — Telegram per-user shared quotas (up to `RMETER_MAX_TG_QUOTAS = 24`)
- `fazakkir.json` — prayer/azkar settings & cards (up to `FAZAKKIR_MAX_CARDS = 24`)
- `auth.conf` — admin credentials
- `sched_reboot.flag` — scheduled reboot marker
- `tg_ca.pem` — TLS root CA bundle (read-only in SquashFS)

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
- `fw_ensure_device_rules()` maintains per-IP rules in `RMETER_DL` / `RMETER_UL`.
- `fw_sync_blocks_and_vip()` applies manual/auto blocks and DSCP `EF` marking for `gaming_mode`.
- `fw_apply_tc()` builds HTB classes on LAN/WAN with separate bulk/fast queues (`1:cid`, `2:cid`) and enforces `cap_up_kbps` / `cap_down_kbps` (bypassed when `speed_unlocked` is true).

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

### Forwarded IPC Actions (`main.c` — `rmeterd` UNIX socket)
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

## 11. Porting / Reuse Guide

Use this checklist when copying any feature into a new project:

- **Porting the `macos-blacksmoke` theme:**
  1. Copy the `/* 11. MACOS BLACK SMOKE ... */` CSS block from `wr740n_custom/files/www/index.html`.
  2. Copy `#macSmkWrap` HTML (`#smkAlphaRng`, `#smkBlurRng`) into your header.
  3. Copy `applySmokeAlpha()` / `applySmokeBlur()` and wire `oninput` + `localStorage`.
  4. Keep `--smk-alpha` / `--smk-blur` **independent** of any other theme's inline root CSS variable.
- **Porting the CGI ↔ Daemon IPC pattern:**
  1. Copy `json_util.c/.h`, the UNIX socket server in `main.c`, and client helper in `rmeter_cgi.c`.
  2. Keep high-frequency read telemetry on a separate `/tmp/.../fast.json` symlinked into the web root.
- **Porting ISP calibration / accounting:**
  1. Copy `meter_scaled_bytes()`, `meter_sync_isp_usage()`, and `scale_bp` basis-point fields from `rmeter.h` / `meter.c`.
  2. Keep `test_unit.c` cases for legacy migration, rollover, and two-point sync.
- **Porting `iptables` + `tc` HTB shaping:**
  1. Copy `firewall.c/.h` together with `test_meter_fw.c` (`-Wl,--wrap=...` lets you verify every emitted shell command on a dev machine without root or OpenWrt).
- **Porting Telegram bot or Fazakkir:**
  1. Copy `telegram.c/.h` (requires `tg_ca.pem` or system CA bundle) and/or `fazakkir.c/.h`.
  2. Guard HTTPS calls with bounded response files in `/tmp` and clean up on exit.
