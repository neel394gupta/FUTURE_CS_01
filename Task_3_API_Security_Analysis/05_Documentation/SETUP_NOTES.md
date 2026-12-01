# Setup Notes & Methodology — Task 3 (API Security Risk Analysis)

**Intern:** Neel Gupta
**CIN ID:** FIT/NOV26/CS10777
**Date:** 14 November 2026
**Targets:** `https://jsonplaceholder.typicode.com` and `https://reqres.in`

---

## Objective

Assess two public demo APIs for common API security risks:
- Insecure or open endpoints
- Authentication and authorization weaknesses
- Data exposure (PII fields, verbose headers)
- Rate-limiting gaps
- Transport security (HTTPS/HSTS)

---

## Tools Used

| Tool | Version | Purpose |
|------|---------|---------|
| PowerShell `Invoke-WebRequest` | Windows 11 built-in | Send requests, capture headers and status codes |
| Google Chrome DevTools | Latest | Visual header inspection (Network tab) |
| Notepad | Windows 11 built-in | Review and document raw captures |

---

## Method (Read-Only)

### 1. Endpoint Enumeration
Tested representative endpoints:
- JSONPlaceholder: `/posts/1`, `/users/1`, `/posts/999999` (error case)
- ReqRes: `/api/users/1`, `/api/users?page=1`

### 2. Header Analysis
Captured all response headers and checked for:
- `Access-Control-Allow-Origin` / `Access-Control-Allow-Credentials` (CORS)
- `Strict-Transport-Security` (HSTS)
- `X-Content-Type-Options`, `X-Frame-Options`
- `X-Powered-By` / `Server` (fingerprinting)
- `RateLimit-*` / `X-RateLimit-*` (throttling)

### 3. CORS Test
Sent a single GET request with an arbitrary `Origin: https://evil.example` header to check whether the API reflects untrusted origins and whether credentials are allowed.

### 4. Authentication Check
Requested data endpoints without any API key or token to determine whether authentication is enforced. Noted ReqRes keyless demo mode with daily quota.

### 5. Rate-Limit Probe (Bounded)
Sent **10 sequential GET requests** to `/posts/{1..10}` and measured:
- Status codes (expecting 429 if throttled)
- Duration (3.7 seconds total)
- Rate-limit headers

No further requests were sent — this was a minimal, non-abusive probe.

### 6. Transport Security Check
Requested `http://jsonplaceholder.typicode.com/posts/1` with redirects disabled to see whether plain HTTP is redirected to HTTPS.

### 7. Data Exposure Review
Inspected response bodies for over-exposed fields (email, phone, address, geolocation).

---

## Ethical Scope

| Allowed (used) | Not Allowed (not used) |
|----------------|------------------------|
| Public demo APIs | Real/private APIs |
| GET / OPTIONS requests | Exploitation / injection |
| Header inspection | Auth bypass attempts |
| 10-request rate probe | Brute force / DoS |
| Read-only analysis | Data modification |

---

## Evidence

Raw captures are stored in `01_Endpoints/`:
- `jsonplaceholder_posts_1.txt`
- `jsonplaceholder_users_1.txt`
- `jsonplaceholder_options.txt`
- `jsonplaceholder_rate_limit_probe.txt`
- `jsonplaceholder_error_handling.txt`
- `jsonplaceholder_cors_test.txt`
- `http_redirect_check.txt`
- `reqres_users_1.txt`
- `reqres_users_page1.txt`
- `reqres_cors_test.txt`

Screenshots are stored in `04_Evidence/`.

---

**Intern:** Neel Gupta | **CIN ID:** FIT/NOV26/CS10777
