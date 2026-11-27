# Methodology — Task 2 (Phishing Email Detection & Awareness)

**Intern:** Neel Gupta
**CIN ID:** FIT/NOV26/CS10777
**Date:** 14 November 2026

---

## Objective

Analyze phishing email samples, identify indicators, classify risk (Safe / Suspicious / Phishing), and produce an employee awareness guide.

---

## Sample Set

Six English email samples reconstructed from common real-world phishing patterns:

| # | File | Theme | Classification |
|---|------|-------|----------------|
| 1 | `sample-1-paypal-phishing.txt` | PayPal account limited | Phishing |
| 2 | `sample-2-microsoft-phishing.txt` | Microsoft password expiry | Phishing |
| 3 | `sample-3-bank-kyc-phishing.txt` | HDFC Bank KYC suspension | Phishing |
| 4 | `sample-4-delivery-fee-phishing.txt` | India Post customs fee | Phishing |
| 5 | `sample-5-seo-suspicious.txt` | SEO ranking offer | Suspicious |
| 6 | `sample-6-github-safe-control.txt` | GitHub sign-in (control) | Safe |

All samples use reserved example domains (`example.com`, `example.net`, `example.org`) — no live malicious infrastructure is involved.

---

## Tools Used

| Tool | Purpose |
|------|---------|
| Raw email headers (`.txt`) | From, Reply-To, Return-Path, SPF/DKIM/DMARC inspection |
| Google Admin Toolbox — Messageheader | Header authentication analysis reference |
| MXToolbox Email Headers | Header analysis cross-check reference |
| Notepad | Reviewing sample files |

---

## Analysis Method (7 Steps)

1. Collect phishing email samples
2. Inspect email headers (From, Reply-To, Return-Path, SPF/DKIM/DMARC)
3. Examine sender domains for lookalikes and mismatches
4. Extract and inspect links (defanged, never clicked)
5. Identify phishing indicators in content
6. Classify each email: Safe / Suspicious / Phishing
7. Document findings and prevention guidance

---

## Safety & Ethics

- ✅ No links clicked
- ✅ No attachments opened
- ✅ All URLs defanged in documentation (e.g., `example[.]com`)
- ✅ Reserved example domains only
- ✅ No interaction with live attackers or malicious infrastructure

---

## Deliverables

- `01_Sample_Emails/` — six sample email files
- `02_Analysis/Email_Analysis_Worksheet.md` — full per-email analysis
- `03_Report/Task2_Phishing_Awareness_Report.pdf` — Canva report (11 pages)
- `04_Evidence/` — header screenshots

---

**Intern:** Neel Gupta | **CIN ID:** FIT/NOV26/CS10777
