# API SECURITY RISK ANALYSIS — WORKSHEET
## Task 3 — Detailed Findings

**Analyst:** Neel Gupta
**CIN ID:** FIT/NOV26/CS10777
**Date:** 14 November 2026

**Targets (public demo APIs, authorized for testing):**
- `https://jsonplaceholder.typicode.com` — free fake REST API for testing
- `https://reqres.in` — public demo API for testing

**Scope:** Read-only HTTP requests (GET / OPTIONS), header inspection, bounded rate-limit probe (10 sequential requests), one CORS check with an arbitrary `Origin` header. No exploitation, no brute force, no DoS.

---

## FINDINGS SUMMARY

| # | Finding | Endpoint | Risk |
|---|---------|----------|------|
| 1 | CORS reflects any Origin with credentials allowed | JSONPlaceholder | **High** |
| 2 | No effective rate limiting (3,600,000 req/hour) | JSONPlaceholder | **Medium** |
| 3 | Plain HTTP served without HTTPS redirect | JSONPlaceholder | **Medium** |
| 4 | Excessive PII fields exposed in user objects | JSONPlaceholder `/users` | **Medium** |
| 5 | Framework/version disclosure (`X-Powered-By: Express`) | JSONPlaceholder | Low |
| 6 | Permissive HTTP methods (PUT/PATCH/DELETE open) | JSONPlaceholder | Low |
| 7 | Missing HSTS header | JSONPlaceholder | Low |
| 8 | Wildcard CORS (`Access-Control-Allow-Origin: *`) | ReqRes | Low (info) |
| 9 | No authentication on demo endpoints | ReqRes (keyless) | Info (by design) |

---

## FINDING 1 — CORS Reflects Arbitrary Origin with Credentials

**Risk:** High (configuration pattern)
**Endpoint:** `https://jsonplaceholder.typicode.com/posts/1`

**Evidence (single request with `Origin: https://evil.example`):**

```
Access-Control-Allow-Origin: https://evil.example
Access-Control-Allow-Credentials: true
Vary: Origin, Accept-Encoding
```

**What this means:** The API echoes **any** origin supplied by the requester and simultaneously allows credentials. In a production application with authenticated sessions, this would let any malicious website make credentialed cross-origin requests and read the responses — a classic CORS misconfiguration.

**Why it matters here:** JSONPlaceholder has no real user data or authentication, so actual impact is limited. The **pattern**, however, is the same one that causes real-world data breaches when copied into production.

**Remediation:** Never reflect arbitrary origins. Use a strict allow-list of trusted origins. Do not combine `Access-Control-Allow-Credentials: true` with dynamic origin reflection.

---

## FINDING 2 — No Effective Rate Limiting

**Risk:** Medium
**Endpoint:** `https://jsonplaceholder.typicode.com/posts/{1..10}`

**Evidence:** 10 sequential requests in 3.7 seconds — all returned `200 OK` with no throttling:

```
Req 1..10 -> 200 (x-ratelimit-limit: 3600000)
```

The advertised limit of 3,600,000 requests/hour is effectively unlimited for any practical abuse scenario.

**Why it matters:** Without meaningful rate limits, APIs are exposed to scraping, resource exhaustion, and automated abuse. Attackers can enumerate records or hammer endpoints at will.

**Remediation:** Implement per-client rate limits (e.g., 60–300 req/min), return `429 Too Many Requests` with `Retry-After`, and monitor for anomalous request patterns.

---

## FINDING 3 — Plain HTTP Served Without HTTPS Redirect

**Risk:** Medium
**Endpoint:** `http://jsonplaceholder.typicode.com/posts/1`

**Evidence:**

```
Request: http://jsonplaceholder.typicode.com/posts/1
Status: 200
Location: (none — no redirect to HTTPS)
```

**Why it matters:** Content served over plain HTTP can be intercepted or modified on-path (public Wi-Fi, malicious proxies). API responses may contain data the client believes is private.

**Remediation:** Redirect all HTTP traffic to HTTPS (301/308), enable HSTS with a long `max-age`, and disable plain HTTP at the edge.

---

## FINDING 4 — Excessive PII Fields Exposed

**Risk:** Medium
**Endpoint:** `https://jsonplaceholder.typicode.com/users/1`

**Evidence (response fields):**

```json
{
  "id": 1,
  "name": "Leanne Graham",
  "username": "Bret",
  "email": "Sincere@april.biz",
  "address": { "street": "...", "suite": "...", "city": "...", "zipcode": "...", "geo": { "lat": "...", "lng": "..." } },
  "phone": "1-770-736-8031 x56442",
  "website": "hildegard.org",
  "company": { "name": "...", "catchPhrase": "...", "bs": "..." }
}
```

**Why it matters:** The API returns 10+ personal-data fields per user, including email, phone, full address, and precise geolocation. Even in a demo, this demonstrates **over-exposure**: clients rarely need every field. In production this pattern directly feeds data-harvesting attacks.

**Remediation:** Apply the principle of least data — return only fields the client needs, separate public/private representations, and never expose precise geolocation or contact details by default.

---

## FINDING 5 — Framework Disclosure via Response Headers

**Risk:** Low
**Endpoint:** All JSONPlaceholder responses

**Evidence:**

```
X-Powered-By: Express
Server: cloudflare
Server-Timing: cfCacheStatus;desc="HIT",cfEdge;dur=4,cfOrigin;dur=0
```

**Why it matters:** Revealing the backend framework (Express) and edge details helps attackers target known vulnerabilities for that stack.

**Remediation:** Remove `X-Powered-By` (Express: `app.disable('x-powered-by')`), minimize `Server` and timing headers at the edge.

---

## FINDING 6 — Permissive HTTP Methods Exposed

**Risk:** Low
**Endpoint:** `OPTIONS https://jsonplaceholder.typicode.com/posts/1` → `204`

**Evidence:**

```
Access-Control-Allow-Methods: GET,HEAD,PUT,PATCH,POST,DELETE
```

**Why it matters:** All write methods are advertised to any origin. On a demo API writes are fake, but the configuration teaches a dangerous default: an API that accepts cross-origin writes from anywhere.

**Remediation:** Allow only the methods each endpoint requires; restrict write methods to trusted origins; require authentication for state-changing operations.

---

## FINDING 7 — Missing HSTS Header

**Risk:** Low
**Endpoint:** All JSONPlaceholder responses

**Evidence:** No `Strict-Transport-Security` header observed (contrast: ReqRes sends `Strict-Transport-Security: max-age=31536000; includeSubDomains`).

**Why it matters:** Without HSTS, browsers may silently fall back to HTTP, enabling downgrade and interception attacks.

**Remediation:** Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all HTTPS responses.

---

## FINDING 8 — Wildcard CORS (ReqRes)

**Risk:** Low / Informational
**Endpoint:** `https://reqres.in/api/users/1`

**Evidence:**

```
Access-Control-Allow-Origin: *
Access-Control-Expose-Headers: Retry-After, X-Request-ID, Link, ...
```

**Why it matters:** Wildcard CORS lets any site read responses. For a public, unauthenticated demo API this is acceptable; for any authenticated API it would be a serious flaw. Note that ReqRes does **not** allow credentials with the wildcard — the correct combination for public APIs.

**Remediation (if producing private data):** Replace `*` with an explicit allow-list of trusted origins.

---

## FINDING 9 — No Authentication on Demo Endpoints (ReqRes, keyless mode)

**Risk:** Informational (by design)
**Endpoint:** `https://reqres.in/api/users/1`, `/api/users?page=1`

**Evidence:** Both return `200 OK` without any API key or token. Response metadata confirms keyless demo mode with a low daily quota:

```json
"message": "You are on the shared demo (no personal key), which has a low daily limit..."
```

**Why it matters:** Open endpoints are expected here, but the exercise demonstrates how to verify whether an API enforces authentication. In production, missing auth on data endpoints is a **critical** finding.

**Positive controls observed on ReqRes:**
- `Strict-Transport-Security: max-age=31536000; includeSubDomains`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Ratelimit-Limit: 20;w=60` with `RateLimit-Remaining` counters
- No `X-Powered-By` disclosure

---

## AUTHENTICATION & AUTHORIZATION ANALYSIS

| Question | JSONPlaceholder | ReqRes |
|----------|-----------------|--------|
| Auth required? | None — all endpoints open | None in keyless demo (quota-limited); API key available for registered users |
| Token type | N/A | API key (`x-api-key`) in registered mode |
| Authorization checks | N/A | Demo data only; no per-user resources |
| IDOR risk | Conceptually yes — `/users/{id}` enumerable without checks | Demo IDs enumerable, fake data only |
| Transport security | HTTPS available, **HTTP also served** | HTTPS enforced (HSTS) |

**Authorization exercise:** Requesting `/posts/1` through `/posts/100` returns data for every ID with no ownership check — the pattern that becomes **IDOR (Insecure Direct Object Reference)** in real applications (OWASP API #1: Broken Object Level Authorization).

---

## RATE-LIMITING COMPARISON

| API | Advertised limit | Observed behavior | Assessment |
|-----|------------------|-------------------|------------|
| JSONPlaceholder | `x-ratelimit-limit: 3,600,000/hr` | 10/10 requests OK in 3.7s, no throttling | Effectively unlimited — **Medium risk** |
| ReqRes | `Ratelimit-Limit: 20;w=60` + `X-Ratelimit-Limit: 40` | Counters decrement per request | Good practice — **pass** |

---

## RECOMMENDATIONS (PRIORITIZED)

| Priority | Recommendation | Applies to | Effort |
|----------|----------------|------------|--------|
| 1 | Replace reflected CORS with a strict origin allow-list; never combine dynamic reflection with credentials | JSONPlaceholder | Low |
| 2 | Enforce HTTPS-only with redirect + HSTS | JSONPlaceholder | Low |
| 3 | Implement real rate limits with `429` + `Retry-After` | JSONPlaceholder | Medium |
| 4 | Minimize exposed fields; separate public vs. private representations | JSONPlaceholder `/users` | Medium |
| 5 | Require authentication + object-level authorization for data endpoints | Production APIs generally | High |
| 6 | Remove `X-Powered-By` and minimize server/timing headers | JSONPlaceholder | Low |
| 7 | Restrict allowed HTTP methods per endpoint | JSONPlaceholder | Low |

---

## TOOLS & METHOD

| Tool | Purpose |
|------|---------|
| PowerShell `Invoke-WebRequest` | Requests, header capture, status codes |
| Browser DevTools (Network tab) | Visual verification of headers |
| Manual review | Response-body data classification |

**Ethics:** Only public demo APIs intended for testing were used. All requests were read-only (GET/OPTIONS), with one bounded 10-request rate probe and one CORS header check. No exploitation, injection, auth bypass, or DoS attempts were made.

---

**Analyst:** Neel Gupta | **CIN ID:** FIT/NOV26/CS10777 | **Date:** 14 November 2026
