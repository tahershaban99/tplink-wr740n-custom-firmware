<div align="center">

<img src="docs/mora-logo.jpg" alt="MoraOS Logo" width="120" style="border-radius:24px" />

# MoRa OS — RouterMeter

### Embedded Network Control, Traffic Shaping & Quota Management OS

**A full-stack, IPv6-free OpenWrt 18.06.9 operating stack engineered to turn ultra-constrained hardware (`4 MB Flash / 32 MB RAM`) into a modern network control platform — featuring per-device bandwidth/quota enforcement, ISP two-point calibration, HTB QoS, Telegram Bot automation, Fazakkir prayer/azkar scheduling, OTA upgrades, and an Arabic RTL glassmorphism Web OS.**

![Platform](https://img.shields.io/badge/Hardware-TL--WR740N%20v4%20(AR9331)-09090b?style=flat-square)
![OpenWrt](https://img.shields.io/badge/OpenWrt-18.06.9%20(ar71xx%2Ftiny)-00b5e2?style=flat-square)
![Core](https://img.shields.io/badge/Engine-C99%20%2B%20CGI%20%2B%20UNIX%20IPC-52525b?style=flat-square)
![Budget](https://img.shields.io/badge/Footprint-4MB%20Flash%20%7C%2032MB%20RAM-10b981?style=flat-square)
![UI](https://img.shields.io/badge/Web%20OS-Arabic%20RTL%20%E2%80%A2%20Black%20Smoke-18181b?style=flat-square)
[![Latest Release](https://img.shields.io/badge/Release-Download%20Latest-f59e0b?style=flat-square)](https://github.com/tahershaban99/tplink-wr740n-custom-firmware/releases/tag/latest)

**نظام تشغيل وتحكم متكامل في الشبكة** مصمم خصيصاً لراوترات الموارد المحدودة (`4MB Flash / 32MB RAM`) — يجمع بين مراقبة الاستهلاك والكوتة لكل جهاز، معايرة الباقة مع شركة الإنترنت، تحديد السرعات وجودة الخدمة (QoS)، بوت تليجرام تفاعلي، موديول «فذكّر» لمواقيت الصلاة والأذكار، التحديث الهوائي `OTA`، وواجهة ويب عربية RTL عصرية.

</div>

---

## System Architecture (4-Layer Platform)

```mermaid
flowchart TB
    subgraph L4["Layer 4 — Presentation (Browser Web OS, 0% Router CPU)"]
        UI["Single-File Arabic RTL Dashboard (index.html)<br/>10 Themes (Default: Black Smoke) • Live Opacity/Blur • Observer • Live Boost"]
    end
    subgraph L3["Layer 3 — API, Automation & Remote Control"]
        UHTTPD["uhttpd (:80)"]
        CGI["rmeter_cgi (/cgi-bin/api)<br/>Auth • UCI net_save • OTA • Observer"]
        TG["Telegram Bot (telegram.c)<br/>HTTPS Menus • Shared Quotas • Alerts"]
        FZ["Fazakkir (fazakkir.c)<br/>Prayer Times • Azkar • Prayer Throttle"]
    end
    subgraph L2["Layer 2 — Core Engine & Storage"]
        DAEMON["rmeterd (/usr/sbin/rmeterd)<br/>UNIX Socket IPC (/tmp/rmeter/ctrl.sock)"]
        RAM["tmpfs RAM (/tmp/rmeter/)<br/>fast.json • state.json • session.tok"]
        FLASH["JFFS2 Flash (/etc/rmeter/)<br/>config.conf • devices.db • tg_quotas.conf"]
    end
    subgraph L1["Layer 1 — Linux Kernel, Firewall & QoS"]
        IPT["iptables (RMETER_BLK / DL / UL / VIP DSCP EF / MARK)"]
        TC["tc HTB Traffic Shaping & Dual-Queue Counters"]
    end

    UI -->|GET /fast.json| UHTTPD
    UI -->|GET/POST /cgi-bin/api| UHTTPD
    UHTTPD --> RAM
    UHTTPD --> CGI
    CGI -->|AF_UNIX| DAEMON
    DAEMON --> TG
    DAEMON --> FZ
    DAEMON --> RAM
    DAEMON -->|Dirty-flagged flush| FLASH
    DAEMON --> IPT
    DAEMON --> TC
```

---

## Capabilities & Module Matrix

Every subsystem maps cleanly to a dedicated source module for fast maintenance and feature porting:

| Subsystem | Key Capabilities | Primary Source |
| --- | --- | --- |
| **Traffic Accounting & Calibration** | Per-device TX/RX tracking (max 64 devices), daily rollover (`today_bytes` / `yday_bytes`), decimal (`1000`) & binary (`1024`) GB modes, **Two-Point ISP Sync** via integer basis points (`scale_bp`: `5000..20000`), `archived_used_bytes` retention on device deletion | `wr740n_custom/src/meter.c`, `meter.h`, `rmeter.h` |
| **Firewall, Blocking & QoS** | Manual & quota-100% auto-blocking (`RMETER_BLK`), per-device upload/download caps (`tc` HTB), temporary speed unlock, **VIP Gaming priority** (`DSCP 46 / EF` + HTB prio 1), orphan rule pruning, post-HTB `tc -s` counter reading | `wr740n_custom/src/firewall.c`, `firewall.h` |
| **Core Daemon & IPC** | Single low-footprint C99 daemon (`rmeterd`), `AF_UNIX` control socket (`/tmp/rmeter/ctrl.sock`), dirty-flagged Flash wear-leveling, `SIGTERM` graceful flush, `Live Boost` telemetry acceleration, scheduled & countdown auto-reboot | `wr740n_custom/src/main.c` |
| **CGI Gateway, UCI & OTA** | Session auth + read-only `Observer` mode, zero-fork `/fast.json` symlink, full Wi-Fi/WAN/LAN/DHCP UCI editor, NTP sync, remote version check & direct `ota_upload` firmware flashing (`180s` timeout) | `wr740n_custom/src/rmeter_cgi.c`, `json_util.c` |
| **Telegram Bot Automation** | HTTPS long-polling (`libustream-mbedtls` + `/etc/rmeter/tg_ca.pem`), interactive menus, multi-admin commands (`/quota`, `/devices`, `/speed`, `/block`, `/vip`, `/ota`, `/reboot`, etc.), **shared per-user quotas**, unassigned device policy, 8 customizable alert templates | `wr740n_custom/src/telegram.c`, `telegram.h` |
| **Fazakkir (Prayer & Azkar)** | AlAdhan prayer schedule + auto-locate, per-prayer offsets, daily azkar cards (`quran` or custom URL), optional prayer-time block/throttle targeting selected MACs | `wr740n_custom/src/fazakkir.c`, `fazakkir.h` |
| **Arabic RTL Web OS** | Single-file zero-router-CPU dashboard with 10 themes — default **`🖤 سوداوي فائق (Black Smoke)`** with live **Opacity (`25%–85%`) & Blur (`6px–40px`)** header sliders, Custom Photo Glass (canvas palette extraction), live charts, zoom/font/radius controls | `wr740n_custom/files/www/index.html` |
| **Wireless & Flash Optimization** | Strips IPv6, LuCI, opkg & dropbear to keep `~327 KB` free JFFS2 overlay; `ath9k` configured with `country='JP'` (Channels 12–13 at `18 dBm`), `HT40`, `noscan='1'`, `legacy_rates='0'` | `wr740n_custom/files/etc/uci-defaults/99-rmeter-setup` |

---

## Pre-Built Firmware Downloads

Download the latest verified release from **[GitHub Releases (`latest`)](https://github.com/tahershaban99/tplink-wr740n-custom-firmware/releases/tag/latest)**:

| Image | Use Case | Size | SHA-256 (`cb0c405`) |
| --- | --- | ---: | --- |
| `routermeter-wr740n-v4-sysupgrade.bin` | Upgrading an existing OpenWrt / MoraOS router (preserves `/etc/rmeter/`) | `3,604,484` bytes (`~327 KB` free JFFS2) | `12ee900b941ed884eb12dea5c0b2814df85b459dae53ea5a503456c02c004fea` |
| `routermeter-wr740n-v4-factory.bin` | First-time flash from stock TP-Link firmware | `3,932,160` bytes | `066508308ebe4bf08f48b6ba6c00322d4f80913becde62ef26d5ed2ac6c148e6` |

> **Verification:** Always verify the downloaded file against `output/sha256sums.txt` before flashing.

---

## Documentation & Engineering Guides

- **[ARCHITECTURE.md](ARCHITECTURE.md)** — Complete technical blueprint: RAM/Flash layouts, exact `config.conf` / `devices.db` / `tg_quotas.conf` formats, `fast.json` / `state.json` schemas, `iptables`/`tc` chains, API & IPC contracts, theme invariants, and **6 modular feature porting recipes**.
- **[AGENTS.md](AGENTS.md)** — Concise repository workflow rules (build, commit, push guardrails for AI coding agents).

---

## Repository Structure

```text
.
├── .github/workflows/release.yml   # Automated GitHub Release publishing
├── docs/mora-logo.jpg              # Project logo
├── output/                         # Latest verified firmware images, manifest & sha256sums.txt
├── ARCHITECTURE.md                 # Full technical blueprint & feature porting recipes
├── AGENTS.md                       # AI agent build/commit/push workflow rules
└── wr740n_custom/
    ├── build_final.sh              # End-to-end test, cross-compile, minify & ImageBuilder pipeline
    ├── files/
    │   ├── etc/config/uhttpd       # Web server configuration
    │   ├── etc/init.d/rmeterd      # procd service, sysctls & /www/fast.json symlink
    │   ├── etc/rmeter/tg_ca.pem    # Minimal TLS CA bundle for Telegram HTTPS
    │   ├── etc/uci-defaults/       # First-boot UCI & Wi-Fi optimizations
    │   └── www/index.html          # Single-file Arabic RTL Web OS
    ├── src/                        # C99 engine (rmeterd) & CGI API (rmeter_cgi)
    └── tests/
        ├── test_unit.c             # Quotas, ISP sync, migration & daily rollover tests
        ├── test_telegram.c         # Telegram parser, commands & alert template tests
        └── test_meter_fw.c         # Linker --wrap firewall/tc integration tests
```

---

## Building & Testing (Ubuntu / WSL)

Requires the OpenWrt 18.06.9 `ar71xx-tiny` SDK and ImageBuilder configured in `wr740n_custom/build_final.sh`:

```bash
bash wr740n_custom/build_final.sh
```

The pipeline automatically runs:
1. All 3 host test suites (`test_unit`, `test_telegram`, `test_meter_fw`).
2. `index.html` structural & Node JS syntax validation (before & after build-time minification).
3. MIPS cross-compilation (`-Os -flto -Wl,--gc-sections`) & binary stripping for `rmeterd` and `rmeter_cgi`.
4. OpenWrt ImageBuilder packaging, JFFS2 free-space verification (`>= 192 KB`), and SHA-256 export to `output/`.
