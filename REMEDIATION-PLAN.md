# Vulnerability Remediation Plan — Ghatpath Coach Lines

**Plan Date:** 1 December 2026 · **Prepared by:** Mustofa Habibi Bafadhal  
**Scope:** 6 applications, 315 unique components, 105 total findings (**103 actionable**, 2 `NOT_AFFECTED` via VEX, 4 tickets to close).

## 1. Immediate Priority: P1 Findings (7-Day SLA — Due 2026-12-08)

All 7 P1 findings are **actively exploited in the wild** and affect internet-facing, partner-facing, or mission-critical systems. Two are already **overdue** from last quarter.

| App | Owner Team | Component | Installed | Target | Advisory | Ticket Action | Due Date | Overdue |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `payments-adapter` | Payments team | `nargzip` | `2.4.2` | `2.5.0` | `OPA-2026-0574` | `EXISTING` | `2026-08-28` | **YES** |
| `booking-web` | Web team | `kav-parse` | `2.4.0-rc.2` | `2.4.0` | `OPA-2026-0102` | `EXISTING` | `2026-11-09` | **YES** |
| `booking-web` | Web team | `bha-crypt` | `0.3.6` | `1.0.0` *(major)* | `OPA-2026-0546` | `NEW` | `2026-12-08` | no |
| `booking-web` | Web team | `pex-auth` | `4.1.0` | `4.1.2` | `OPA-2026-0116` | `NEW` | `2026-12-08` | no |
| `kiosk-firmware` | Depot systems team | `libpolsql` | `1.2.13-2+deb12u1` | `1.2.13-2+deb12u2` | `OPA-2026-0303` | `NEW` | `2026-12-08` | no |
| `payments-adapter` | Payments team | `fen-pay` | `2.3.0` | `2.3.5` | `OPA-2026-0208` | `NEW` | `2026-12-08` | no |
| `payments-adapter` | Payments team | `rav-mime` | `1.7.3` | **`none`** *(mitigate)* | `OPA-2026-0623` | `NEW` | `2026-12-08` | no |

### Overdue Tickets from Last Quarter (7 Findings)
* **P1:** `VUL-1013` (`payments-adapter` / `nargzip@2.4.2` / `OPA-2026-0574`, due `2026-08-28`), `VUL-1001` (`booking-web` / `kav-parse@2.4.0-rc.2` / `OPA-2026-0102`, due `2026-11-09`)
* **P2:** `VUL-1014` (`booking-web` / `gol-queue@2.4.0` / `OPA-2026-0498`, due `2026-09-01`), `VUL-1011` (`booking-web` / `nar-auth@0.6.0` / `OPA-2026-0418`, due `2026-09-24`), `VUL-1016` (`payments-adapter` / `tal-retry@2.9` / `OPA-2026-0572`, due `2026-11-02`), `VUL-1002` (`booking-api` / `kav-pdf@3.1rc1` / `OPA-2026-0203`, due `2026-11-11`)
* **P3:** `VUL-1017` (`payments-adapter` / `dap-md@0.6.0` / `OPA-2026-0594`, due `2026-11-18`)

---

## 2. Upgrade Plan by Owner Team

*(Each row represents one package upgrade that closes all actionable advisories listed in `Fixes`. `Earliest Due` shows `-` when covered by an active risk-acceptance exception.)*

### Web team — `booking-web` (25 upgrades)

| Priority | App | Component (`eco`) | Installed | Target | Fixes | Major | Earliest Due |
| --- | --- | --- | --- | --- | ---: | --- | --- |
| **P1** | `booking-web` | `kav-parse` (`jsreg`) | `2.4.0-rc.2` | `2.4.0` | 1 | no | `2026-11-09` *(overdue)* |
| **P1** | `booking-web` | `bha-crypt` (`jsreg`) | `0.3.6` | `1.0.0` | 1 | yes | `2026-12-08` |
| **P1** | `booking-web` | `pex-auth` (`jsreg`) | `4.1.0` | `4.1.2` | 1 | no | `2026-12-08` |
| P2 | `booking-web` | `pol-upload` (`jsreg`) | `2.2.0` | `2.5.0` | 1 | no | `-` *(exception)* |
| P2 | `booking-web` | `gol-queue` (`jsreg`) | `2.4.0` | `2.4.1` | 1 | no | `2026-09-01` *(overdue)* |
| P2 | `booking-web` | `nar-auth` (`jsreg`) | `0.6.0` | `1.2.2` | 1 | yes | `2026-09-24` *(overdue)* |
| P2 | `booking-web` | `bha-hub` (`jsreg`) | `6.1.0` | `6.1.2` | 1 | no | `2026-12-31` |
| P2 | `booking-web` | `bha-pdf` (`jsreg`) | `4.0.1` | `4.1.0` | 2 | no | `2026-12-31` |
| P2 | `booking-web` | `bha-time` (`jsreg`) | `0.6.3` | `0.7.0` | 2 | no | `2026-12-31` |
| P2 | `booking-web` | `cor-md` (`jsreg`) | `3.1.0` | `3.2.0` | 1 | no | `2026-12-31` |
| P2 | `booking-web` | `fen-xml` (`jsreg`) | `0.9.1` | `0.9.3` | 1 | no | `2026-12-31` |
| P2 | `booking-web` | `ira-crypt` (`jsreg`) | `3.2.6` | `4.0.0` | 1 | yes | `2026-12-31` |
| P2 | `booking-web` | `mun-form` (`jsreg`) | `4.1.0` | `4.1.1` | 1 | no | `2026-12-31` |
| P2 | `booking-web` | `osh-cors` (`jsreg`) | `2.0.7` | `none` | 0 | - | `2026-12-31` |
| P2 | `booking-web` | `tal-fmt` (`jsreg`) | `3.1.0` | `none` | 0 | - | `2026-12-31` |
| P2 | `booking-web` | `tup-jwt` (`jsreg`) | `1.8.2` | `1.8.3` | 1 | no | `2026-12-31` |
| P2 | `booking-web` | `tup-jwt` (`jsreg`) | `2.2.0` | `2.2.1` | 1 | no | `2026-12-31` |
| P2 | `booking-web` | `yam-form` (`jsreg`) | `2.0.0` | `2.1.1` | 1 | no | `2026-12-31` |
| P3 | `booking-web` | `cor-tmpl` (`jsreg`) | `2.0.1` | `2.0.2` | 1 | no | `2027-03-01` |
| P3 | `booking-web` | `dap-json` (`jsreg`) | `3.5.3` | `none` | 0 | - | `2027-03-01` |
| P3 | `booking-web` | `jum-cors` (`jsreg`) | `1.2.1` | `1.2.3` | 1 | no | `2027-03-01` |
| P3 | `booking-web` | `kel-log` (`jsreg`) | `3.3.0` | `3.3.2` | 1 | no | `2027-03-01` |
| P3 | `booking-web` | `lum-sanitize` (`jsreg`) | `1.4.2` | `1.5.0` | 1 | no | `2027-03-01` |
| P3 | `booking-web` | `mel-fmt` (`jsreg`) | `v1.9.4` | `1.10.0` | 1 | no | `2027-03-01` |
| P3 | `booking-web` | `sab-socket` (`jsreg`) | `6.2.0` | `6.2.3` | 1 | no | `2027-03-01` |

### Payments team — `payments-adapter` (13 upgrades)

| Priority | App | Component (`eco`) | Installed | Target | Fixes | Major | Earliest Due |
| --- | --- | --- | --- | --- | ---: | --- | --- |
| **P1** | `payments-adapter` | `nargzip` (`pyreg`) | `2.4.2` | `2.5.0` | 1 | no | `2026-08-28` *(overdue)* |
| **P1** | `payments-adapter` | `fen-pay` (`pyreg`) | `2.3.0` | `2.3.5` | 1 | no | `2026-12-08` |
| **P1** | `payments-adapter` | `rav-mime` (`pyreg`) | `1.7.3` | `none` | 0 | - | `2026-12-08` |
| P2 | `payments-adapter` | `tal-retry` (`pyreg`) | `2.9` | `2.10.1` | 1 | no | `2026-11-02` *(overdue)* |
| P2 | `payments-adapter` | `dapparse` (`pyreg`) | `0.2.4` | `0.2.6` | 2 | no | `2026-12-31` |
| P2 | `payments-adapter` | `mel-xml` (`pyreg`) | `0.12.0` | `0.12.3` | 1 | no | `2026-12-31` |
| P2 | `payments-adapter` | `rin-socket-utils` (`pyreg`) | `1.4.post1` | `1.4.post2` | 1 | no | `2026-12-31` |
| P3 | `payments-adapter` | `daplog` (`pyreg`) | `0.12.3` | `0.12.4` | 1 | no | `-` *(exception)* |
| P3 | `payments-adapter` | `dap-md` (`pyreg`) | `0.6.0` | `0.7.0` | 1 | no | `2026-11-18` *(overdue)* |
| P3 | `payments-adapter` | `abo-md` (`pyreg`) | `3.2.5` | `3.2.6` | 1 | no | `2027-01-19` |
| P3 | `payments-adapter` | `bha-http` (`pyreg`) | `3.3.2` | `3.4` | 1 | no | `2027-03-01` |
| P3 | `payments-adapter` | `halparse` (`pyreg`) | `4.9.1` | `none` | 0 | - | `2027-03-01` |
| P4 | `payments-adapter` | `abo-mime` (`pyreg`) | `0.12.0` | `0.13.0` | 1 | no | `2027-05-30` |

### Depot systems team — `kiosk-firmware`, `depot-sync` (33 upgrades)

| Priority | App | Component (`eco`) | Installed | Target | Fixes | Major | Earliest Due |
| --- | --- | --- | --- | --- | ---: | --- | --- |
| **P1** | `kiosk-firmware` | `libpolsql` (`osdeb`) | `1.2.13-2+deb12u1` | `1.2.13-2+deb12u2` | 1 | no | `2026-12-08` |
| P2 | `depot-sync` | `rav-mime` (`pyreg`) | `1.7.3` | `none` | 0 | - | `2026-12-31` |
| P3 | `kiosk-firmware` | `pal-uuid` (`osdeb`) | `5.26.0-1` | `5.27.0-1` | 1 | no | `-` *(exception)* |
| P3 | `kiosk-firmware` | `jum-json` (`osdeb`) | `8.2.1-1` | `8.2.2-1` | 1 | no | `2027-01-02` |
| P3 | `depot-sync` | `bha-http` (`pyreg`) | `3.1.1` | `3.4` | 1 | no | `2027-03-01` |
| P3 | `depot-sync` | `cha-mail` (`osdeb`) | `7.23.1-3` | `7.23.2-1` | 1 | no | `2027-03-01` |
| P3 | `depot-sync` | `dap-md` (`pyreg`) | `0.4.0.post1` | `0.7.0` | 2 | no | `2027-03-01` |
| P3 | `depot-sync` | `eko-queue` (`osdeb`) | `6.17.0-1+deb12u1` | `6.18.0-1` | 1 | no | `2027-03-01` |
| P3 | `depot-sync` | `firdiff` (`pyreg`) | `2.2.1` | `2.4.2` | 2 | no | `2027-03-01` |
| P3 | `depot-sync` | `kor-event` (`osdeb`) | `0.0.7-2` | `0.0.8-1` | 1 | no | `2027-03-01` |
| P3 | `depot-sync` | `libbhamime` (`osdeb`) | `0.28.2-2` | `0.30.0-1` | 1 | no | `2027-03-01` |
| P3 | `depot-sync` | `libhali18n` (`osdeb`) | `1.21.2-2` | `1.21.2-3` | 1 | no | `2027-03-01` |
| P3 | `depot-sync` | `libsimevent` (`osdeb`) | `8.5.1-1` | `8.5.1-1+deb12u1` | 1 | no | `2027-03-01` |
| P3 | `depot-sync` | `lumssh-client` (`osdeb`) | `1:8.4p1-5` | `1:8.4p1-6` | 1 | no | `2027-03-01` |
| P3 | `depot-sync` | `tal-sms` (`pyreg`) | `4.13` | `none` | 0 | - | `2027-03-01` |
| P3 | `depot-sync` | `vash-crypt` (`pyreg`) | `1.9.8` | `2.0.0` | 1 | yes | `2027-03-01` |
| P3 | `kiosk-firmware` | `bel-auth` (`osdeb`) | `8.22.1-4` | `8.22.3-1` | 1 | no | `2027-03-01` |
| P3 | `kiosk-firmware` | `bel-json` (`osdeb`) | `2.8.6-1` | `none` | 0 | - | `2027-03-01` |
| P3 | `kiosk-firmware` | `fenlib-c` (`osdeb`) | `2.31-13+deb11u5` | `2.31-13+deb11u7` | 1 | no | `2027-03-01` |
| P3 | `kiosk-firmware` | `hal-event` (`osdeb`) | `7.17.12-2` | `none` | 0 | - | `2027-03-01` |
| P3 | `kiosk-firmware` | `libbhamime` (`osdeb`) | `0.29.0-1` | `0.30.0-1` | 1 | no | `2027-03-01` |
| P3 | `kiosk-firmware` | `libchasocket` (`osdeb`) | `5.25.0-3+deb12u1` | `5.25.4-1` | 2 | no | `2027-03-01` |
| P3 | `kiosk-firmware` | `libhali18n` (`osdeb`) | `1.21.2-2` | `1.21.2-3` | 1 | no | `2027-03-01` |
| P3 | `kiosk-firmware` | `libmelz` (`osdeb`) | `2.6.0~rc1-1` | `2.6.0-1` | 1 | no | `2027-03-01` |
| P3 | `kiosk-firmware` | `mun-http` (`osdeb`) | `3.9.2-2` | `3.9.2-3+deb12u1` | 1 | no | `2027-03-01` |
| P3 | `kiosk-firmware` | `zen-gzip` (`osdeb`) | `3.4.1-4+deb12u1` | `3.4.2-1` | 1 | no | `2027-03-01` |
| P4 | `depot-sync` | `libchasocket` (`osdeb`) | `5.25.3-1` | `5.25.4-1` | 1 | no | `2027-05-30` |
| P4 | `depot-sync` | `libnarsms` (`osdeb`) | `5.17.4-1` | `5.17.4-2` | 1 | no | `2027-05-30` |
| P4 | `kiosk-firmware` | `dho-sms` (`osdeb`) | `0.7.1-2` | `0.7.4-1` | 1 | no | `2027-05-30` |
| P4 | `kiosk-firmware` | `hal-mime` (`osdeb`) | `5.1.8-3` | `5.2.0-2` | 1 | no | `2027-05-30` |
| P4 | `kiosk-firmware` | `ira-tmpl` (`osdeb`) | `4.10.12-2` | `4.10.13-1` | 1 | no | `2027-05-30` |
| P4 | `kiosk-firmware` | `libnarsms` (`osdeb`) | `5.17.0-1` | `5.17.4-2` | 1 | no | `2027-05-30` |
| P4 | `kiosk-firmware` | `libvelretry` (`osdeb`) | `1.23.0-1` | `1.23.0-2` | 1 | no | `2027-05-30` |

### Platform team — `booking-api`, `ops-dashboard` (22 upgrades)

| Priority | App | Component (`eco`) | Installed | Target | Fixes | Major | Earliest Due |
| --- | --- | --- | --- | --- | ---: | --- | --- |
| P2 | `booking-api` | `kav-pdf` (`pyreg`) | `3.1rc1` | `3.1` | 1 | no | `2026-11-11` *(overdue)* |
| P2 | `booking-api` | `bha-http` (`pyreg`) | `3.3.2` | `3.4` | 1 | no | `2026-12-31` |
| P2 | `booking-api` | `daplog` (`pyreg`) | `0.10` | `0.12.4` | 2 | no | `2026-12-31` |
| P2 | `booking-api` | `dapparse` (`pyreg`) | `0.2.5` | `0.2.6` | 1 | no | `2026-12-31` |
| P2 | `booking-api` | `dhohttp` (`pyreg`) | `1.5.1` | `1.5.4` | 1 | no | `2026-12-31` |
| P2 | `booking-api` | `halparse` (`pyreg`) | `4.6.1` | `none` | 0 | - | `2026-12-31` |
| P2 | `booking-api` | `nar-mail` (`pyreg`) | `1.6.1` | `1.6.2` | 1 | no | `2026-12-31` |
| P2 | `booking-api` | `simdiff` (`pyreg`) | `0.13.3` | `0.14` | 1 | no | `2026-12-31` |
| P2 | `booking-api` | `tal-sms` (`pyreg`) | `4.12.4` | `none` | 0 | - | `2026-12-31` |
| P3 | `booking-api` | `dap-md` (`pyreg`) | `0.2.1` | `0.7.0` | 1 | no | `2027-03-01` |
| P3 | `booking-api` | `dhoretry` (`pyreg`) | `0.12.post1` | `0.12.1` | 1 | no | `2027-03-01` |
| P3 | `booking-api` | `firdiff` (`pyreg`) | `2.3.0` | `2.4.2` | 1 | no | `2027-03-01` |
| P3 | `ops-dashboard` | `bha-pdf` (`jsreg`) | `4.0.1` | `4.1.0` | 2 | no | `2027-03-01` |
| P3 | `ops-dashboard` | `bha-time` (`jsreg`) | `0.6.4` | `0.7.0` | 1 | no | `2027-03-01` |
| P3 | `ops-dashboard` | `jum-gzip` (`jsreg`) | `2.6.1` | `2.7.2` | 1 | no | `2027-03-01` |
| P3 | `ops-dashboard` | `quil-orm` (`jsreg`) | `0.8.0` | `0.8.2` | 1 | no | `2027-03-01` |
| P3 | `ops-dashboard` | `zor-zip` (`jsreg`) | `1.0.4` | `1.0.5` | 1 | no | `2027-03-01` |
| P4 | `ops-dashboard` | `gar-http` (`jsreg`) | `3.2.0` | `3.2.4` | 1 | no | `2027-05-19` |
| P4 | `ops-dashboard` | `dap-json` (`jsreg`) | `3.5.4` | `none` | 0 | - | `2027-05-30` |
| P4 | `ops-dashboard` | `dex-template` (`jsreg`) | `4.0.2` | `4.0.3` | 1 | no | `2027-05-30` |
| P4 | `ops-dashboard` | `hob-mail` (`jsreg`) | `1.1.0` | `1.1.2` | 1 | no | `2027-05-30` |
| P4 | `ops-dashboard` | `tup-cache` (`jsreg`) | `2.1.0+build.77` | `2.1.1` | 1 | no | `2027-05-30` |

---

## 3. Tickets to Close (4 Tickets)

| Ticket ID | App | Component | Advisory ID | Reason |
| --- | --- | --- | --- | --- |
| `VUL-1007` | `booking-web` | `jin-queue` | `OPA-2026-0112` | `advisory_withdrawn` |
| `VUL-1008` | `booking-web` | `nim-img` | `OPA-2026-0114` | `vex_not_affected` |
| `VUL-1009` | `booking-api` | `sab-json` | `OPA-2026-0209` | `no_longer_present` |
| `VUL-1010` | `ops-dashboard` | `pex-chart` | `OPA-2026-0120` | `no_longer_present` |

---

## 4. Data Hygiene Follow-Ups
* **Unversioned components (2):** `booking-web:pol-cache` and `ops-dashboard:mor-uuid` could not be scanned because their SBOM entries lacked versions. Request corrected SBOMs from the development partner.
* **Invalid VEX statement (1):** One `not_affected` VEX claim lacked a valid justification and was ignored per policy.
