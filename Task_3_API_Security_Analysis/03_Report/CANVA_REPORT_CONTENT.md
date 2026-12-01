# CANVA REPORT CONTENT — TASK 3 (11 PAGES)
# API Security Risk Analysis Report
# Copy each page into your Canva template

---

## PAGE 1 — COVER PAGE

**Title:** API SECURITY RISK ANALYSIS REPORT

**Subtitle:** Authentication, Authorization, Data Exposure & Rate-Limiting Assessment

**Prepared for:** Future Interns — Cyber Security Internship

**Prepared by:** Neel Gupta
**CIN ID:** FIT/NOV26/CS10777

**Date:** 14 November 2026

**Classification:** Public — Security Assessment

---

## PAGE 2 — EXECUTIVE SUMMARY

### Overview

This assessment analyzed two public demo APIs — **JSONPlaceholder** (`jsonplaceholder.typicode.com`) and **ReqRes** (`reqres.in`) — for common API security risks: insecure endpoints, authentication/authorization weaknesses, data exposure, and rate-limiting gaps. Testing was read-only and bounded.

### Key Results

- **9 findings identified:** 1 High · 3 Medium · 3 Low · 2 Informational
- **JSONPlaceholder** showed the most significant weaknesses, including a **CORS misconfiguration** that reflects any origin while allowing credentials
- **ReqRes** demonstrated several good security controls: HSTS, anti-clickjacking headers, and working rate limits

### Headline Findings

1. **CORS reflects arbitrary origins with credentials allowed** (JSONPlaceholder) — High
2. **No effective rate limiting** — 3.6M requests/hour advertised, no throttling observed — Medium
3. **Plain HTTP served without HTTPS redirect** — Medium
4. **Excessive PII fields exposed** in user objects — Medium
5. **Framework disclosure** (`X-Powered-By: Express`) and permissive methods — Low

### Bottom Line

The comparison shows what separates a hardening-focused API (ReqRes) from a minimal demo API (JSONPlaceholder). The CORS pattern found here is exactly the kind that causes real-world data exposure when copied into production.

---

## PAGE 3 — SCOPE & METHODOLOGY

### Targets

| API | Purpose | URL |
|-----|---------|-----|
| JSONPlaceholder | Fake REST API for testing | `jsonplaceholder.typicode.com` |
| ReqRes | Public demo API | `reqres.in` |

### In Scope

- Insecure/insecure-by-default endpoints (open access, method exposure)
- Authentication requirements
- Authorization patterns (object-level access, enumeration)
- Data exposure in responses (PII fields, verbose headers)
- Rate-limiting controls
- Transport security (HTTPS/HSTS)

### Out of Scope

- Exploitation, injection, or auth-bypass attempts
- Brute force or credential attacks
- Denial-of-Service testing
- Any non-public or third-party production API

### Method (Read-Only)

1. Enumerate representative endpoints (`/posts`, `/users`, `/api/users`)
2. Capture response headers and status codes
3. Inspect response bodies for over-exposure of data
4. Check authentication requirements (keyless vs. keyed)
5. Verify CORS behavior with an arbitrary `Origin` header
6. Bounded rate-limit probe — 10 sequential requests
7. Check HTTP→HTTPS behavior and HSTS

### Tools

| Tool | Purpose |
|------|---------|
| PowerShell `Invoke-WebRequest` | Requests, headers, status codes |
| Browser DevTools (Network tab) | Visual header verification |
| Manual response review | Data classification |

### Ethics

✅ Public demo APIs only · ✅ Read-only requests (GET/OPTIONS) · ✅ One bounded 10-request probe · ✅ No exploitation or DoS · ✅ Results documented responsibly

---

## PAGE 4 — FINDINGS SUMMARY

| # | Finding | Endpoint | Risk |
|---|---------|----------|------|
| 1 | CORS reflects any Origin with credentials allowed | JSONPlaceholder | 🔴 **High** |
| 2 | No effective rate limiting (3.6M req/hr) | JSONPlaceholder | 🟠 **Medium** |
| 3 | Plain HTTP served without HTTPS redirect | JSONPlaceholder | 🟠 **Medium** |
| 4 | Excessive PII fields exposed in user objects | JSONPlaceholder `/users` | 🟠 **Medium** |
| 5 | Framework disclosure (`X-Powered-By: Express`) | JSONPlaceholder | 🟡 Low |
| 6 | Permissive HTTP methods (PUT/PATCH/DELETE open) | JSONPlaceholder | 🟡 Low |
| 7 | Missing HSTS header | JSONPlaceholder | 🟡 Low |
| 8 | Wildcard CORS (`Access-Control-Allow-Origin: *`) | ReqRes | 🟡 Low (info) |
| 9 | No authentication on demo endpoints | ReqRes (keyless) | ℹ️ Info (by design) |

### Risk Scale

| Level | Meaning | Action |
|-------|---------|--------|
| 🔴 High | Could enable data breach in production context | Fix immediately |
| 🟠 Medium | Meaningful weakness; abuse or interception possible | Fix within 30 days |
| 🟡 Low | Hygiene/best-practice gap | Fix within 90 days |
| ℹ️ Info | Observation; expected behavior | Review as needed |

---

## PAGES 5–7 — DETAILED FINDINGS (3 per page)

### 🔴 FINDING 1 — CORS Reflects Any Origin with Credentials
**Endpoint:** `GET https://jsonplaceholder.typicode.com/posts/1` (with `Origin: https://evil.example`)

**Evidence:**
```
Access-Control-Allow-Origin: https://evil.example
Access-Control-Allow-Credentials: true
```

**Impact:** The API accepts **any** origin and allows credentials. In a production app with sessions, any malicious site could read authenticated responses. Actual risk is limited here because the API has no real user data — but the pattern is the classic precursor to a breach.

**Fix:** Strict origin allow-list; never combine dynamic origin reflection with credentials.

---

### 🟠 FINDING 2 — No Effective Rate Limiting
**Endpoint:** `GET /posts/{1..10}` — 10 requests in 3.7 s

**Evidence:**
```
All 10 responses: 200 OK
x-ratelimit-limit: 3600000
```
No 429 responses, no throttling, no per-client accounting.

**Impact:** Enables scraping, enumeration, and resource exhaustion.

**Fix:** Per-client limits (e.g., 60–300 req/min) with `429` + `Retry-After`.

---

### 🟠 FINDING 3 — Plain HTTP Without Redirect
**Endpoint:** `http://jsonplaceholder.typicode.com/posts/1`

**Evidence:**
```
Status: 200 OK (no Location header, no HTTPS redirect)
```

**Impact:** Content can be intercepted or modified on-path.

**Fix:** 301/308 redirect to HTTPS at the edge + HSTS.

---

### 🟠 FINDING 4 — Excessive PII Fields Exposed
**Endpoint:** `GET /users/1`

**Evidence:** Returns name, username, email, phone, full address, **precise geolocation (lat/lng)**, website, and company details.

**Impact:** Demonstrates over-exposure; in production, every extra field fuels harvesting and social engineering.

**Fix:** Least-data responses; separate public vs. private representations.

---

### 🟡 FINDING 5 — Framework Disclosure
**Evidence:** `X-Powered-By: Express`, `Server: cloudflare`, detailed `Server-Timing`.

**Impact:** Helps attackers fingerprint the stack and target known CVEs.

**Fix:** Disable `X-Powered-By`; minimize server/timing headers.

---

### 🟡 FINDING 6 — Permissive HTTP Methods
**Evidence (OPTIONS response):**
```
Access-Control-Allow-Methods: GET,HEAD,PUT,PATCH,POST,DELETE
```

**Impact:** Write methods advertised to all origins — dangerous default.

**Fix:** Allow only required methods; restrict writes to trusted origins + authentication.

---

### 🟡 FINDING 7 — Missing HSTS
**Evidence:** No `Strict-Transport-Security` header on JSONPlaceholder responses (ReqRes sends `max-age=31536000; includeSubDomains`).

**Impact:** Enables downgrade attacks via HTTP.

**Fix:** Add HSTS on all HTTPS responses.

---

### 🟡 FINDING 8 — Wildcard CORS (ReqRes)
**Evidence:** `Access-Control-Allow-Origin: *` (no credentials allowed).

**Impact:** Acceptable for a public unauthenticated API; would be serious on an authenticated API.

**Fix (if private data added):** Replace `*` with an allow-list.

---

### ℹ️ FINDING 9 — No Authentication in Keyless Demo (ReqRes)
**Evidence:** `200 OK` without a key; response confirms quota-limited demo mode.

**Impact:** Expected by design here; in production, missing auth on data endpoints is critical.

**Fix:** API key / OAuth + object-level authorization for real deployments.

---

## PAGE 8 — AUTHENTICATION & AUTHORIZATION ANALYSIS

### Comparison

| Question | JSONPlaceholder | ReqRes |
|----------|-----------------|--------|
| Authentication required? | ❌ None | ⚠️ None in keyless demo; API key available |
| Authorization checks | ❌ N/A | ⚠️ Demo data only |
| Object-level access control | ❌ IDs enumerable (`/posts/1..100`) | ⚠️ Demo IDs enumerable |
| IDOR exposure | Pattern present | Pattern present (fake data) |
| Transport security | ⚠️ HTTP also served | ✅ HTTPS + HSTS |

### The IDOR Lesson

Requesting `/posts/1` through `/posts/100` returns data for **every** ID with no ownership check. In a real application this becomes **Broken Object Level Authorization (OWASP API Security #1)** — one of the most exploited API flaws. The demo makes the concept visible without any real victim data.

### Authorization Checklist (for any production API)

1. Verify the caller is authenticated
2. Verify the caller **owns or may access** the requested object — every request, not just the UI
3. Use unguessable IDs (UUIDs) where possible
4. Deny by default; log authorization failures

---

## PAGE 9 — RATE LIMITING & DATA EXPOSURE

### Rate-Limiting Comparison

| API | Advertised Limit | Observed Behavior | Verdict |
|-----|------------------|-------------------|---------|
| JSONPlaceholder | 3,600,000/hour | No throttling across 10 requests | ❌ Effectively unlimited |
| ReqRes | 20 req/min (free tier) | Counters decrement correctly | ✅ Working controls |

### Data Exposure Comparison

| Data Field | JSONPlaceholder `/users` | ReqRes `/api/users` |
|------------|--------------------------|---------------------|
| Name | ✅ Exposed | ✅ Exposed (demo) |
| Email | ✅ Exposed | ✅ Exposed (demo) |
| Phone | ✅ Exposed | ❌ Not exposed |
| Full address | ✅ Exposed | ❌ Not exposed |
| GPS coordinates | ✅ Exposed (lat/lng) | ❌ Not exposed |

### Takeaway

ReqRes exposes fewer fields per user — a practical example of **least-data design**. JSONPlaceholder's richer objects illustrate how quickly "convenient" responses turn into a data-harvesting surface.

---

## PAGE 10 — RECOMMENDATIONS (PRIORITIZED)

| Priority | Recommendation | Applies To | Effort |
|----------|----------------|------------|--------|
| 1 | Strict CORS origin allow-list; never reflect arbitrary origins with credentials | JSONPlaceholder | Low |
| 2 | Enforce HTTPS-only with redirect + HSTS | JSONPlaceholder | Low |
| 3 | Implement real rate limits with `429` + `Retry-After` | JSONPlaceholder | Medium |
| 4 | Minimize exposed fields; separate public/private data models | JSONPlaceholder `/users` | Medium |
| 5 | Require authentication + object-level authorization | Production APIs | High |
| 6 | Remove `X-Powered-By` / minimize server headers | JSONPlaceholder | Low |
| 7 | Restrict HTTP methods per endpoint | JSONPlaceholder | Low |

### Quick Wins (1–2 days)

- Disable `X-Powered-By`
- Redirect HTTP → HTTPS
- Add HSTS
- Replace reflected CORS with an allow-list

### Strategic Improvements (1–4 weeks)

- Rate limiting with observability
- Least-data response design
- Automated authorization tests in CI (IDOR regression suite)

---

## PAGE 11 — CONCLUSION & EVIDENCE

### Conclusion

This assessment identified **nine API security findings** across two public demo services. The most significant — a CORS configuration that reflects arbitrary origins while allowing credentials — demonstrates how a single misconfigured header can undermine an entire API's trust boundary. Weak rate limiting, missing HTTPS enforcement, and over-exposed response fields complete a pattern of "convenience over security" that is common in early-stage APIs.

ReqRes shows the contrast: HSTS, anti-clickjacking headers, working rate limits, and leaner responses. The gap between the two is exactly the gap a security review is meant to expose — and exactly what this task set out to practice.

### Evidence Included

- `01_Endpoints/` — raw header and response captures for every test
- `02_Analysis/API_Security_Analysis_Worksheet.md` — full findings worksheet
- `04_Evidence/` — screenshots of requests, headers, and responses

### Method Notes

All testing was read-only and bounded: GET/OPTIONS requests, one CORS header check, one 10-request rate probe. No exploitation, injection, authentication bypass, or denial-of-service activity was performed. Only public demo APIs intended for testing were used.

### Prepared By

**Neel Gupta**
Cyber Security Intern — Future Interns
CIN ID: FIT/NOV26/CS10777
Date: 14 November 2026

---

## ✅ FINAL PAGE COUNT: 11 PAGES
