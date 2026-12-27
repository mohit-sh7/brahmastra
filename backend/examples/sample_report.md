# Brahmastra Security Report — `http://127.0.0.1:18089`

- **Completed:** 2026-12-25T12:35:19.384469+00:00
- **Modules run:** Crawler, Module 1, Module 4, Module 5, Module 6, Module 7, Module 8, Module 9
- **Total findings:** 15
- **Total CVSS risk score:** 87.6

## Severity Breakdown

| Severity | Count |
|----------|-------|
| CRITICAL | 0 |
| HIGH | 6 |
| MEDIUM | 6 |
| LOW | 2 |
| INFO | 1 |

## Top 5 — Fix First (by CVSS)

1. **[HIGH / CVSS 8.8]** Low-privilege session accessed admin endpoint: http://127.0.0.1:18089/api/admin/users (`CWE-269`, A01:2021 - Broken Access Control) — `http://127.0.0.1:18089/api/admin/users`
2. **[HIGH / CVSS 8.8]** Active CRUD Write-IDOR: Account B modified Account A's synthetic resource (http://127.0.0.1:18089/api/notes/11) (`CWE-639`, A01:2021 - Broken Access Control) — `http://127.0.0.1:18089/api/notes/11`
3. **[HIGH / CVSS 8.2]** Confirmed IDOR / BOLA on http://127.0.0.1:18089/api/orders/101 (`CWE-639`, A01:2021 - Broken Access Control) — `http://127.0.0.1:18089/api/orders/101`
4. **[HIGH / CVSS 8.2]** Active CRUD IDOR: Account B read Account A's synthetic resource (http://127.0.0.1:18089/api/notes/11) (`CWE-639`, A01:2021 - Broken Access Control) — `http://127.0.0.1:18089/api/notes/11`
5. **[HIGH / CVSS 8.1]** Potential mass assignment (unexpected `role` field accepted) (`CWE-915`, A04:2021 - Insecure Design) — `http://127.0.0.1:18089/api/profile`

## Findings

### [HIGH | POTENTIAL] Target does not enforce HTTPS (`M1-HTTPS-001`)
- **Module:** Module 1 | **Target:** `http://127.0.0.1:18089`
- **OWASP:** A02:2021 - Cryptographic Failures | **CWE:** `CWE-319` | **CVSS 3.1:** 7.4 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`)
- **Description:** The target URL uses plain HTTP rather than HTTPS.
- **Evidence:** `Scheme observed: http`
- **Remediation:** Redirect all HTTP traffic to HTTPS and enable HSTS.

### [MEDIUM | POTENTIAL] Missing Content-Security-Policy (CSP) header (`M1-HDR-CSP`)
- **Module:** Module 1 | **Target:** `http://127.0.0.1:18089`
- **OWASP:** A05:2021 - Security Misconfiguration | **CWE:** `CWE-693` | **CVSS 3.1:** 4.3 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N`)
- **Description:** No CSP header is set to mitigate XSS and data injection.
- **Remediation:** Define a restrictive Content-Security-Policy header.

### [MEDIUM | POTENTIAL] Page may be framable (missing clickjacking protection) (`M1-CLICKJACK-001`)
- **Module:** Module 1 | **Target:** `http://127.0.0.1:18089`
- **OWASP:** A05:2021 - Security Misconfiguration | **CWE:** `CWE-1021` | **CVSS 3.1:** 4.3 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N`)
- **Description:** Neither X-Frame-Options nor CSP frame-ancestors is present.
- **Remediation:** Set `X-Frame-Options: DENY` or CSP `frame-ancestors 'none'`.

### [LOW | POTENTIAL] Missing X-Content-Type-Options: nosniff (`M1-HDR-XCTO`)
- **Module:** Module 1 | **Target:** `http://127.0.0.1:18089`
- **OWASP:** A05:2021 - Security Misconfiguration | **CWE:** `CWE-693` | **CVSS 3.1:** 3.1 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N`)
- **Description:** Browser MIME-sniffing protection is not enabled.
- **Evidence:** `Observed header: <missing>`
- **Remediation:** Add `X-Content-Type-Options: nosniff`.

### [LOW | POTENTIAL] Missing Referrer-Policy header (`M1-HDR-REF`)
- **Module:** Module 1 | **Target:** `http://127.0.0.1:18089`
- **OWASP:** A05:2021 - Security Misconfiguration | **CWE:** `CWE-200` | **CVSS 3.1:** 3.1 (`CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N`)
- **Description:** No Referrer-Policy header is configured.
- **Remediation:** Add `Referrer-Policy: strict-origin-when-cross-origin`.

### [MEDIUM | POTENTIAL] Cookie 'sid' missing security flags (`M1-COOKIE-sid`)
- **Module:** Module 1 | **Target:** `http://127.0.0.1:18089`
- **OWASP:** A05:2021 - Security Misconfiguration | **CWE:** `CWE-614` | **CVSS 3.1:** 5.4 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N`)
- **Description:** Set-Cookie header is missing: HttpOnly, SameSite.
- **Evidence:** `sid=demo`
- **Remediation:** Set Secure, HttpOnly, and SameSite=Lax/Strict on session cookies.

### [MEDIUM | POTENTIAL] POST form missing anti-CSRF token (`M1-CSRF-001`)
- **Module:** Module 1 | **Target:** `http://127.0.0.1:18089/submit`
- **OWASP:** A01:2021 - Broken Access Control | **CWE:** `CWE-352` | **CVSS 3.1:** 6.5 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N`)
- **Description:** An HTML POST form was found without a recognizable anti-CSRF token field.
- **Evidence:** `Fields: item`
- **Remediation:** Include a cryptographically random per-session CSRF token in state-changing forms.

### [MEDIUM | POTENTIAL] Risky HTTP methods advertised: PUT, TRACE (`M1-METH-001`)
- **Module:** Module 1 | **Target:** `http://127.0.0.1:18089/`
- **OWASP:** A05:2021 - Security Misconfiguration | **CWE:** `CWE-749` | **CVSS 3.1:** 5.3 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N`)
- **Description:** OPTIONS Allow header advertises potentially unsafe HTTP methods.
- **Evidence:** `Allow: GET, POST, PUT, TRACE, OPTIONS`
- **Remediation:** Disable unused HTTP methods (TRACE, CONNECT, PUT, DELETE) at the web server.

### [MEDIUM | POTENTIAL] Unescaped HTML reflection (potential reflected XSS) (`M1-XSS-001`)
- **Module:** Module 1 | **Target:** `http://127.0.0.1:18089/search?q=...`
- **OWASP:** A03:2021 - Injection | **CWE:** `CWE-79` | **CVSS 3.1:** 6.1 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`)
- **Description:** Benign angle-bracket marker was reflected unescaped in an HTML response.
- **Evidence:** `Reflected raw marker `<brahmastra-probe>` in HTML body.`
- **Remediation:** Contextually HTML-encode untrusted input and enforce a strict CSP.

### [HIGH | CONFIRMED] Confirmed IDOR / BOLA on http://127.0.0.1:18089/api/orders/101 (`M4-IDOR-001`)
- **Module:** Module 4 | **Target:** `http://127.0.0.1:18089/api/orders/101`
- **OWASP:** A01:2021 - Broken Access Control | **CWE:** `CWE-639` | **CVSS 3.1:** 8.2 (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`)
- **Description:** Account B received Account A's object data when replaying the same object URL (verified via structural JSON / owner-field comparison).
- **Evidence:** `Account A: 200, Account B: 200 (confidence=confirmed)`
- **Request Proof:**
```http
GET http://127.0.0.1:18089/api/orders/101
Cookie: <redacted>
```
- **Response Proof:**
```http
HTTP 200 (application/json)
{"id": 101, "owner": "alice", "email": "alice@example.local", "total": 49.99, "timestamp": 1798202118.4510682}
```
- **Remediation:** Enforce server-side object ownership checks against the authenticated principal.

### [HIGH | POTENTIAL] Low-privilege session accessed admin endpoint: http://127.0.0.1:18089/api/admin/users (`M4-PRIVESC-001`)
- **Module:** Module 4 | **Target:** `http://127.0.0.1:18089/api/admin/users`
- **OWASP:** A01:2021 - Broken Access Control | **CWE:** `CWE-269` | **CVSS 3.1:** 8.8 (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`)
- **Description:** An admin-only endpoint returned HTTP 200 to a lower-privileged test session.
- **Evidence:** `HTTP 200, body length 27`
- **Request Proof:**
```http
GET http://127.0.0.1:18089/api/admin/users
Cookie: <redacted>
```
- **Response Proof:**
```http
HTTP 200 (application/json)
{"users": ["alice", "bob"]}
```
- **Remediation:** Enforce role-based access control (RBAC) server-side on all privileged routes.

### [HIGH | CONFIRMED] Active CRUD IDOR: Account B read Account A's synthetic resource (http://127.0.0.1:18089/api/notes/11) (`M4-IDOR-CRUD-READ`)
- **Module:** Module 4 | **Target:** `http://127.0.0.1:18089/api/notes/11`
- **OWASP:** A01:2021 - Broken Access Control | **CWE:** `CWE-639` | **CVSS 3.1:** 8.2 (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`)
- **Description:** Synthetic resource created by Account A was readable by Account B.
- **Request Proof:**
```http
GET http://127.0.0.1:18089/api/notes/11
Cookie: <redacted>
```
- **Response Proof:**
```http
HTTP 200 (application/json)
{"id": "11", "owner": "alice", "note": "synthetic_idor_check"}
```
- **Remediation:** Verify resource ownership on every GET/PUT/PATCH/DELETE endpoint.

### [HIGH | CONFIRMED] Active CRUD Write-IDOR: Account B modified Account A's synthetic resource (http://127.0.0.1:18089/api/notes/11) (`M4-IDOR-CRUD-WRITE`)
- **Module:** Module 4 | **Target:** `http://127.0.0.1:18089/api/notes/11`
- **OWASP:** A01:2021 - Broken Access Control | **CWE:** `CWE-639` | **CVSS 3.1:** 8.8 (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`)
- **Description:** Account B modified a synthetic resource owned by Account A via PATCH.
- **Request Proof:**
```http
PATCH http://127.0.0.1:18089/api/notes/11
Cookie: <redacted>
```
- **Response Proof:**
```http
HTTP 200 (application/json)
{"updated": true, "id": "11"}
```
- **Remediation:** Enforce ownership authorization on all state-changing endpoints.

### [HIGH | POTENTIAL] Potential mass assignment (unexpected `role` field accepted) (`M5-MASS-001`)
- **Module:** Module 5 | **Target:** `http://127.0.0.1:18089/api/profile`
- **OWASP:** A04:2021 - Insecure Design | **CWE:** `CWE-915` | **CVSS 3.1:** 8.1 (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`)
- **Description:** Endpoint returned JSON with `role == "admin"` after accepting an unexpected privileged property.
- **Evidence:** `{"display_name": "brahmastra_test", "role": "admin"}`
- **Remediation:** Use strict DTO/schema allowlists and reject or ignore non-user-editable fields.

### [INFO | INFORMATIONAL] Generated 5 manual business-logic verification checks (`M9-LOGIC-001`)
- **Module:** Module 9 | **Target:** `http://127.0.0.1:18089`
- **OWASP:** A04:2021 - Insecure Design | **CWE:** `CWE-840` | **CVSS 3.1:** 0.0 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N`)
- **Description:** Review the `business_logic_checklist` section for guided manual verification tied to discovered endpoints.
- **Evidence:** `5 checklist items generated.`
- **Remediation:** Complete each manual verification check against a staging environment with test accounts.

## Business-Logic Verification Checklist (Module 9)

- [ ] **Tenant & Role Boundaries** (`http://127.0.0.1:18089/admin`): Verify role changes, invitations, and tenant switches enforce server-side authorization on every state transition.
- [ ] **Tenant & Role Boundaries** (`http://127.0.0.1:18089/api/admin/users`): Verify role changes, invitations, and tenant switches enforce server-side authorization on every state transition.
- [ ] **Monetary & Quantity Integrity** (`http://127.0.0.1:18089/api/orders/101`): Verify quantity/price/total cannot be negative, zeroed, or client-tampered; check rounding and currency mismatch.
- [ ] **Monetary & Quantity Integrity** (`http://127.0.0.1:18089/checkout`): Verify quantity/price/total cannot be negative, zeroed, or client-tampered; check rounding and currency mismatch.
- [ ] **Workflow Step Enforcement** (`http://127.0.0.1:18089/checkout`): Verify multi-step workflows cannot skip mandatory steps (e.g., jumping straight to `/confirm` before payment/verification).
