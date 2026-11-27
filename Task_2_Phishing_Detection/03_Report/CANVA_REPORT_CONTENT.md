# CANVA REPORT CONTENT — TASK 2 (11 PAGES)
# Phishing Email Detection & Awareness Report
# Copy each page into your Canva template

---

## PAGE 1 — COVER PAGE

**Title:** PHISHING EMAIL DETECTION & AWARENESS REPORT

**Subtitle:** Analysis of Real-World Phishing Patterns & Employee Awareness Guide

**Prepared for:** Future Interns — Cyber Security Internship

**Prepared by:** Neel Gupta
**CIN ID:** FIT/NOV26/CS10777

**Date:** 14 November 2026

**Classification:** Public — Security Awareness

---

## PAGE 2 — EXECUTIVE SUMMARY

### Overview

Phishing remains one of the most common and costly cyber attacks facing businesses. This report analyzes **six email samples** — five phishing/spam examples reconstructed from common real-world techniques, plus one legitimate email used as a control — to demonstrate how security analysts identify, classify, and explain phishing attempts.

### Key Results

- **4 samples classified as PHISHING** 🔴
- **1 sample classified as SUSPICIOUS** 🟡
- **1 sample classified as SAFE** 🟢

### Most Common Attack Techniques Observed

1. **Brand impersonation** — PayPal, Microsoft, HDFC Bank, India Post
2. **Urgency and fear** — "24 hours", "password expires today", "account suspension"
3. **Domain deception** — lookalike domains and mismatched Reply-To addresses
4. **Data harvesting** — requests for passwords, OTPs, CVV, Aadhaar/PAN
5. **Authentication failures** — SPF fail, SPF none, DMARC failure

### Bottom Line

Every phishing email in this sample could have been detected **without clicking any link**, simply by checking the sender domain, the Reply-To address, and the authentication (SPF/DKIM/DMARC) results. Awareness of these three checks alone would prevent most of these attacks.

---

## PAGE 3 — SCOPE & METHODOLOGY

### Objective

Analyze phishing email samples, identify indicators, classify risk, and produce a practical awareness guide that businesses can use in employee training.

### Samples Analyzed

| Sample | Theme | Language |
|--------|-------|----------|
| 1 | PayPal account limited | English |
| 2 | Microsoft password expiry | English |
| 3 | HDFC Bank KYC suspension | English |
| 4 | India Post customs fee | English |
| 5 | SEO marketing offer | English |
| 6 | GitHub sign-in (safe control) | English |

*Educational reconstructions of common real-world phishing patterns. Reserved example domains only — no live malicious infrastructure.*

### Tools & Resources

| Tool | Purpose |
|------|---------|
| Raw email headers | Sender, Reply-To, Return-Path, SPF analysis |
| Google Admin Toolbox — Messageheader | Automated header analysis |
| MXToolbox Email Headers | Header analysis cross-check |
| Browser (inspection only) | Domain/link review **without visiting** URLs |

### 7-Step Analysis Approach

1. Collect phishing email samples
2. Inspect headers (From, Reply-To, Return-Path, SPF)
3. Examine sender domains for lookalikes
4. Extract and inspect links (defanged, never clicked)
5. Identify phishing indicators
6. Classify: Safe / Suspicious / Phishing
7. Document findings and prevention guidance

### Safety & Ethics

✅ No links clicked · ✅ No attachments opened · ✅ URLs defanged (`example[.]com`) · ✅ Reserved example domains · ✅ No attacker interaction

---

## PAGE 4 — CLASSIFICATION RESULTS

| # | Sample | Impersonated | Key Red Flag | Classification |
|---|--------|--------------|--------------|----------------|
| 1 | Account limited | PayPal | Lookalike domain; SPF fail; DMARC fail | 🔴 PHISHING |
| 2 | Password expiry | Microsoft | Lookalike domain; SPF none; Reply-To mismatch | 🔴 PHISHING |
| 3 | KYC suspension | HDFC Bank | Fake domain; SPF softfail; asks for CVV/OTP | 🔴 PHISHING |
| 4 | Customs fee | India Post | Lookalike domain; SPF fail; card harvesting | 🔴 PHISHING |
| 5 | SEO ranking offer | None (spam) | Three mismatched domains; tracking link | 🟡 SUSPICIOUS |
| 6 | Sign-in notification | GitHub (control) | SPF/DKIM/DMARC pass; official links | 🟢 SAFE |

**Risk summary:** 4 Phishing · 1 Suspicious · 1 Safe

### Risk Classification Scale

| Level | Meaning | Action |
|-------|---------|--------|
| 🔴 **Phishing** | Active attack attempting credential/data theft | Delete + report immediately |
| 🟡 **Suspicious** | Untrustworthy sender; no confirmed attack | Do not engage; mark spam |
| 🟢 **Safe** | Authenticated, expected communication | Normal handling |

---

## PAGE 5 — DETAILED ANALYSIS: SAMPLES 1 & 2

### 🔴 SAMPLE 1 — Fake PayPal "Account Limited"
**Header evidence:**
- From: `service@paypal-secure[.]example[.]com` — **not** `paypal.com`
- Reply-To: `helpdesk@paypal-support[.]example[.]net` — different domain
- SPF: **fail** · DMARC: **fail**
- Link points to a lookalike domain, not PayPal

**Body red flags:** "Dear Customer" · verify within 24 hours · account permanently locked · payments cancelled

**How it works:** Fear + deadline push the victim to a fake login page that steals PayPal credentials.

**Verdict:** Multiple independent failures (lookalike domain, SPF/DMARC fail, mismatched Reply-To). **Phishing.**

---

### 🔴 SAMPLE 2 — Fake Microsoft "Password Expiry"
**Header evidence:**
- From: `no-reply@microsoft-account-verify[.]example[.]net` — **not** `microsoft.com`
- Reply-To: `account-helpdesk3021@example-mail[.]com` — unrelated mailbox
- SPF: **none** · DKIM/DMARC: **none**
- Link: lookalike verification domain

**Body red flags:** "Dear User" · password "expires today" · signed out of all devices in 12 hours · asks to "confirm" current password

**How it works:** Classic credential harvesting; the stolen password is often reused on other services.

**Verdict:** No authentication, lookalike domain, generic greeting. **Phishing.**

---

## PAGE 6 — DETAILED ANALYSIS: SAMPLES 3 & 4

### 🔴 SAMPLE 3 — Fake HDFC Bank "KYC Suspension"
**Header evidence:**
- From: `alerts@hdfcbank-kyc[.]example[.]com` — **not** `hdfcbank.com`
- Reply-To: same fake domain
- SPF: **softfail**
- Link: non-official domain

**Body red flags:** "Dear Valued Customer" · suspension in 24 hours · requests **Aadhaar, PAN, debit card number, CVV, and OTP** · threat of permanent closure

**How it works:** Banking fear + authority. Stolen KYC data enables identity theft and unauthorized transactions.

**Verdict:** No bank asks for CVV/OTP by email. **Phishing.**

---

### 🔴 SAMPLE 4 — Fake India Post "Customs Fee"
**Header evidence:**
- From: `tracking@indiapost-delivery[.]example[.]com` — **not** `indiapost.gov.in`
- SPF: **fail** · DMARC: **fail**
- Link: lookalike payment page

**Body red flags:** "Dear Customer" · only **Rs. 25** fee · 48-hour deadline · requests card number, expiry, CVV

**How it works:** The small-fee trick lowers suspicion; full card details are then used for larger fraud.

**Verdict:** Low-value payment lure with card harvesting. **Phishing.**

---

## PAGE 7 — DETAILED ANALYSIS: SAMPLES 5 & 6

### 🟡 SAMPLE 5 — Unsolicited SEO Marketing Offer
**Header evidence:**
- From: `sophie@digitalgrowth[.]example[.]com`
- Reply-To: `info@rankboost[.]example[.]net` — **different domain**
- Return-Path: `bounce@mailblast[.]example[.]org` — **third domain**
- SPF: **none** · tracking redirect link

**Body red flags:** "1st page on Google guaranteed" · $99/month package · "limited slots" urgency

**How it works:** Likely affiliate spam or fake SEO service; links profile the recipient and redirect to scam pages.

**Verdict:** No credential theft observed, but deceptive and untrustworthy. **Suspicious.**

---

### 🟢 SAMPLE 6 — GitHub Sign-in Notification (SAFE Control)
**Header evidence:**
- From: `noreply@github.com` — official domain
- Reply-To / Return-Path: both `github.com`
- SPF/DKIM/DMARC: **all pass**
- Links: only official `github.com` URLs

**Body indicators:** Personalized facts (device, location, time) · no urgency · no credential request · no attachment

**How it works:** This is what a legitimate notification looks like — full authentication, brand-matched domain, official links.

**Verdict:** All checks pass. **Safe.**

---

## PAGE 8 — HOW TO SPOT PHISHING

### The 5-Second Check

1. **Sender domain** — Does the domain after `@` match the official brand exactly?
2. **Reply-To** — Does replying go somewhere unexpected (e.g., a Gmail address)?
3. **Links** — Hover over links. Does the real URL match the visible brand?
4. **Urgency** — Is the email rushing you ("today", "24 hours", "locked")?
5. **Requests** — Is it asking for passwords, OTPs, CVV, or ID documents?

**If any answer is wrong → stop and verify through official channels.**

### Common Phishing Themes

| Theme | Example |
|-------|---------|
| Account security | "Unusual sign-in", "account limited" |
| Financial reward | "Refund", "expiring points", "prize" |
| Payment problem | "Card declined", "customs fee", "unpaid invoice" |
| Delivery issues | "Parcel on hold", "customs fee required" |
| Authority pressure | "KYC suspension", "legal action" |
| Too-good offers | "1st page on Google guaranteed" |

### Header Cheat-Sheet

| Check | Safe Sign | Red Flag |
|-------|-----------|----------|
| From domain | `@paypal.com` | `@paypal-secure.com` |
| Reply-To | matches From | free webmail / unrelated domain |
| SPF | pass | fail / softfail / none |
| DKIM / DMARC | pass | none / fail |
| Links | official brand domain | lookalike / redirect domain |

---

## PAGE 9 — DO'S AND DON'TS FOR EMPLOYEES

### ✅ DO

- Verify the sender's **full email address**, not just the display name
- Hover over links before clicking; compare the real URL with the brand
- Open company websites **manually** instead of using email links
- Report suspicious emails to IT/security immediately
- Enable **multi-factor authentication (MFA)** everywhere
- Keep browsers and email clients updated
- Verify unusual requests by phone using a known number

### ❌ DON'T

- Don't click links or open attachments in unexpected emails
- Don't reply to suspicious messages or use "unsubscribe" links
- Don't share passwords, OTPs, CVV, or card numbers via email
- Don't trust display names — they are trivially spoofed
- Don't let urgency override verification
- Don't forward suspicious emails to colleagues — report instead

### Golden Rules

1. **Pause** — phishing depends on speed and panic
2. **Verify** — use a second channel you already trust
3. **Report** — one report protects the whole organization

---

## PAGE 10 — IF YOU ALREADY CLICKED + PREVENTION PROGRAM

### Incident Response — If You Clicked or Entered Data

1. **Disconnect** from the network if malware is suspected
2. **Change passwords** immediately from a clean device
3. **Enable/rotate MFA** on the affected account
4. **Report** to IT/security within minutes — not hours
5. **Monitor** bank statements and account activity for unusual behavior
6. **Block/report** the sender and preserve the email as evidence

### Organizational Prevention Program

| Control | Description | Effort |
|---------|-------------|--------|
| Awareness training | Quarterly phishing-awareness sessions | Low |
| Simulated phishing tests | Safe internal campaigns with reporting metrics | Medium |
| MFA everywhere | Blocks most credential-theft attacks | Low |
| Email authentication | Enforce SPF, DKIM, DMARC on company domains | Medium |
| Easy reporting | One-click "Report Phishing" button in email client | Low |
| Incident playbook | Clear steps for users and IT when a phish is clicked | Low |

**Key insight:** Fast reporting turns a single mistake into a contained incident. Employees should be rewarded for reporting — not blamed.

---

## PAGE 11 — CONCLUSION & EVIDENCE

### Conclusion

This analysis of six email samples demonstrates that **most phishing attempts can be identified from the headers alone** — before any link is clicked. The four phishing samples each exhibited decisive technical indicators: impersonated sender domains, mismatched Reply-To addresses, failed or missing SPF authentication, and links to lookalike domains.

Combining technical header checks with employee awareness — the five-second check and a strong report-to-IT culture — dramatically reduces organizational risk. Phishing defense is not only a technology problem; it is a **people problem**, and awareness is the most cost-effective control.

### Evidence Included

- `01_Sample_Emails/` — six English email samples (5 phishing/spam + 1 safe control)
- `02_Analysis/Email_Analysis_Worksheet.md` — full per-email analysis
- `04_Evidence/` — header-inspection screenshots

### References

- Google Admin Toolbox Messageheader — `toolbox.googleapps.com/apps/messageheader/`
- MXToolbox Email Headers — `mxtoolbox.com/EmailHeaders.aspx`
- Phishing pattern references — `github.com/rf-peixoto/phishing_pot` (study only)

### Prepared By

**Neel Gupta**
Cyber Security Intern — Future Interns
CIN ID: FIT/NOV26/CS10777
Date: 14 November 2026

---

## ✅ FINAL PAGE COUNT: 11 PAGES
