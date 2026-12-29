# Executive Summary: Monthly Software Vulnerability Triage

**To:** Managing Director, Ghatpath Coach Lines  
**From:** Mustofa Habibi Bafadhal, Security Team  
**Date:** 1 December 2026  

## Situation
We ran our first automated monthly vulnerability review across all six core applications (315 software components). The review identified **103 actionable security vulnerabilities** across 93 package upgrades, while ruling out 2 non-applicable findings through partner reviews and closing 4 obsolete tickets from last quarter.

## Immediate Risk
**Seven critical (P1) vulnerabilities** require action within 7 days (by 8 December 2026) because attackers are actively exploiting them in the wild. Five affect customer-facing and payment systems: three on the public booking website (`booking-web`), three on the payment system (`payments-adapter`), and one on depot ticket kiosks (`kiosk-firmware`).

**Seven vulnerabilities are already overdue** from last quarter, including two P1 items: one on `payments-adapter` (due 28 August 2026) and one on `booking-web` (due 9 November 2026). Additionally, one actively exploited package (`rav-mime`) has no safe vendor update available yet and requires immediate compensating controls or replacement.

## Decisions & Actions Requested
1. **Approve emergency patching this week** for all 7 P1 vulnerabilities and the 7 overdue items across the Web, Payments, Platform, and Depot Systems teams.
2. **Authorise compensating controls** (such as strict input filtering or library replacement) for `rav-mime` on `payments-adapter` and `depot-sync`, where no safe upgrade exists.
3. **Require the development partner** to supply missing version numbers for two unversioned components (`booking-web:pol-cache` and `ops-dashboard:mor-uuid`) and proper justifications for partner exemption claims.

Completing the 7 P1 upgrades this week closes our highest-risk exposure to online booking and payment disruption.
