# PHISHING EMAIL ANALYSIS WORKSHEET
## Task 2 — Email-by-Email Analysis

**Analyst:** Neel Gupta
**CIN ID:** FIT/NOV26/CS10777
**Date:** 14 November 2026
**Samples:** 6 English email samples (5 phishing/spam patterns + 1 safe control), reconstructed from common real-world phishing techniques for training purposes. All domains use reserved example ranges and all URLs are defanged.

> ⚠️ **Safety note:** URLs are written in defanged form (e.g., `example[.]com`) so they cannot be clicked accidentally. Analysis was performed on headers and body text only — no links were visited, no attachments opened.

---

## SAMPLE 1 — Fake PayPal "Account Limited" Email

**Subject:** `Urgent: Your PayPal account has been limited`

**Header Evidence:**

| Field | Value | Observation |
|-------|-------|-------------|
| From (display) | PayPal Service | Impersonates PayPal brand |
| From (address) | service@paypal-secure[.]example[.]com | Not the official `paypal.com` domain |
| Reply-To | helpdesk@paypal-support[.]example[.]net | A different domain again |
| Return-Path | bounce@paypal-secure[.]example[.]com | Matches the fake sender domain |
| SPF | **fail** | Sending server is not authorized |
| DMARC | **fail** | Domain authentication failed |

**Body red flags:**
1. Generic greeting: "Dear Customer"
2. Urgency: identity must be confirmed **within 24 hours**
3. Threat: account will be **permanently locked**, payments cancelled
4. Link points to `paypal-secure[.]example[.]com` — not `paypal.com`

**Classification:** 🔴 **PHISHING**

**How the attack works:** The attacker impersonates PayPal to create panic about account closure. The victim clicks the "verify" link, lands on a fake login page, and enters their email password — which the attacker then uses.

**Recommended action:** Delete. Report as phishing. Never log in through email links — open `paypal.com` manually in a new tab.

---

## SAMPLE 2 — Fake Microsoft "Password Expiry" Email

**Subject:** `Your password expires today`

**Header Evidence:**

| Field | Value | Observation |
|-------|-------|-------------|
| From (display) | Microsoft account team | Impersonates Microsoft |
| From (address) | no-reply@microsoft-account-verify[.]example[.]net | Lookalike domain, not `microsoft.com` |
| Reply-To | account-helpdesk3021@example-mail[.]com | Replies go to an unrelated mailbox |
| Return-Path | bounce@microsoft-account-verify[.]example[.]net | Fake domain |
| SPF | **none** | Domain does not authorize the sending server |
| DKIM / DMARC | none | No authentication at all |

**Body red flags:**
1. Generic greeting: "Dear User"
2. False deadline: password "expires today"
3. Consequence threat: signed out of all devices within 12 hours
4. Link to `microsoft-account-verify[.]example[.]net` — not `microsoft.com`
5. Asks the user to "confirm" their current password

**Classification:** 🔴 **PHISHING**

**How the attack works:** Classic credential harvesting. The fake login page captures the victim's Microsoft password, which is often reused across other services.

**Recommended action:** Delete. Report. Check account activity only by typing `account.microsoft.com` directly into the browser.

---

## SAMPLE 3 — Fake HDFC Bank "KYC Suspension" Email

**Subject:** `Immediate Action Required: Complete your KYC to avoid account suspension`

**Header Evidence:**

| Field | Value | Observation |
|-------|-------|-------------|
| From (display) | HDFC Bank Alerts | Impersonates HDFC Bank |
| From (address) | alerts@hdfcbank-kyc[.]example[.]com | Not the official `hdfcbank.com` domain |
| Reply-To | kyc.department@hdfcbank-kyc[.]example[.]com | Same fake domain |
| Return-Path | alerts@hdfcbank-kyc[.]example[.]com | Fake domain |
| SPF | **softfail** | Sender not properly authorized |

**Body red flags:**
1. Generic greeting: "Dear Valued Customer"
2. Extreme urgency: account suspension **within 24 hours**
3. Requests highly sensitive data: Aadhaar number, PAN, **debit card number + CVV, and OTP**
4. Threat of "permanent account closure and loss of access to funds"
5. Link to a non-official domain

**Classification:** 🔴 **PHISHING**

**How the attack works:** Banking KYC phishing. No legitimate bank ever asks for a CVV or OTP by email. The stolen data is used for unauthorized transactions and identity theft.

**Recommended action:** Delete immediately. Report to the bank's official fraud line. Never share OTP, CVV, or Aadhaar/PAN details via email links.

---

## SAMPLE 4 — Fake India Post "Customs Fee" Email

**Subject:** `Parcel on hold - Rs. 25 customs fee required for delivery`

**Header Evidence:**

| Field | Value | Observation |
|-------|-------|-------------|
| From (display) | India Post | Impersonates India Post |
| From (address) | tracking@indiapost-delivery[.]example[.]com | Lookalike domain, not `indiapost.gov.in` |
| Reply-To | support@indiapost-delivery[.]example[.]com | Same fake domain |
| Return-Path | tracking@indiapost-delivery[.]example[.]com | Fake domain |
| SPF | **fail** | Sender is not authorized |
| DMARC | **fail** | Domain authentication failed |

**Body red flags:**
1. Generic greeting: "Dear Customer"
2. Small payment lure: only **Rs. 25** — deliberately low to avoid suspicion
3. Artificial deadline: parcel returned within 48 hours
4. Requests **card number, expiry date, and CVV**
5. Fake tracking ID to appear legitimate

**Classification:** 🔴 **PHISHING**

**How the attack works:** The "small fee" trick. Victims think a Rs. 25 payment is harmless and enter full card details, which are then used for larger fraudulent transactions.

**Recommended action:** Delete. Track parcels only via the official India Post website or app. Never enter card details for an unexpected delivery fee.

---

## SAMPLE 5 — Unsolicited SEO Marketing Email

**Subject:** `Boost your website ranking - 1st page on Google guaranteed`

**Header Evidence:**

| Field | Value | Observation |
|-------|-------|-------------|
| From | sophie@digitalgrowth[.]example[.]com | Generic agency name |
| Reply-To | info@rankboost[.]example[.]net | **Different domain** from sender |
| Return-Path | bounce@mailblast[.]example[.]org | **Third domain** — bulk-mail service |
| SPF | **none** | Sender not authorized |
| Link | `rankboost[.]example[.]net/offer?ref=88421` | Tracking redirect, unrelated domain |

**Body red flags:**
1. Unsolicited commercial offer
2. Unrealistic guarantee: "1st page on Google guaranteed"
3. Urgency: "limited slots available this month"
4. Sender, Reply-To, and Return-Path are **three different domains**
5. Tracking link to an unrelated site

**Classification:** 🟡 **SUSPICIOUS** (unsolicited marketing / potential scam; no credential request observed)

**How the attack works:** Likely affiliate spam or a fake SEO service. The tracking link profiles the recipient; victims who respond are upsold worthless services or redirected to scam pages.

**Recommended action:** Do not reply or click. Mark as spam. Legitimate agencies do not guarantee Google rankings.

---

## SAMPLE 6 — Legitimate GitHub Sign-in Notification (SAFE CONTROL)

**Subject:** `[GitHub] A new sign-in to your account`

**Header Evidence:**

| Field | Value | Observation |
|-------|-------|-------------|
| From | GitHub <noreply@github.com> | Official domain matches the brand |
| Reply-To | noreply@github.com | Matches From |
| Return-Path | noreply@github.com | Matches From |
| SPF / DKIM / DMARC | **pass / pass / pass** | Fully authenticated |
| Link | `https://github.com/settings/sessions` | Official domain only |

**Indicators of legitimacy:**
1. Sender domain exactly matches the official brand domain
2. Reply-To and Return-Path match
3. All authentication checks pass (SPF, DKIM, DMARC)
4. Links point only to the official website
5. Personalized, factual content — no urgency or credential request
6. No attachment

**Classification:** 🟢 **SAFE**

**Recommended action:** Normal handling. If you did not perform the sign-in, open `github.com` directly and review active sessions.

---

## SUMMARY TABLE

| # | Sample | Brand Impersonated | Key Technical Indicator | Classification |
|---|--------|--------------------|--------------------------|----------------|
| 1 | PayPal account limited | PayPal | Lookalike domain; SPF fail; DMARC fail | 🔴 PHISHING |
| 2 | Microsoft password expiry | Microsoft | Lookalike domain; SPF none; Reply-To mismatch | 🔴 PHISHING |
| 3 | HDFC KYC suspension | HDFC Bank | Fake domain; SPF softfail; asks for CVV/OTP | 🔴 PHISHING |
| 4 | India Post customs fee | India Post | Lookalike domain; SPF fail; card-detail harvesting | 🔴 PHISHING |
| 5 | SEO ranking offer | None (spam) | Three mismatched domains; tracking link | 🟡 SUSPICIOUS |
| 6 | GitHub sign-in alert (control) | GitHub | SPF/DKIM/DMARC pass; official links | 🟢 SAFE |

**Risk summary:** 4 Phishing · 1 Suspicious · 1 Safe

---

## COMMON PHISHING INDICATORS (Reference)

### Sender / Header Red Flags
- Display name claims a brand but the address domain doesn't match
- Reply-To points to a different (often free) email provider
- Return-Path unrelated to the sender domain
- SPF = fail / softfail / none
- DKIM/DMARC missing or failing
- Received chain shows unknown or unexpected servers

### Content Red Flags
- Urgency and threats ("within 24 hours", "account will be locked")
- Generic greetings ("Dear Customer", "Dear User")
- Requests for passwords, OTPs, CVV, card numbers, or ID documents
- Unexpected attachments (.zip, .html, .exe, macros)
- Grammar/spelling errors and inconsistent branding
- Too-good-to-be-true offers (prizes, refunds, guaranteed rankings)

### Link Red Flags
- Link text shows one domain but href points to another
- URL shorteners or tracking redirects
- Lookalike domains (`paypal-secure.com`, `microsoft-verify.net`)
- IP-address URLs
- HTTP instead of HTTPS (HTTPS alone is not proof of legitimacy)

### The 5-Second Check
1. **Sender domain** — match the official brand exactly?
2. **Reply-To** — does a reply go somewhere unexpected?
3. **Links** — does the real URL match the visible brand?
4. **Urgency** — is the email rushing you?
5. **Requests** — is it asking for secrets (password/OTP/CVV)?

If any answer is wrong → **stop and verify through official channels.**

---

**Analyst:** Neel Gupta | **CIN ID:** FIT/NOV26/CS10777 | **Date:** 14 November 2026
