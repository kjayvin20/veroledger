# VeroLedger Security Assessment & Remediation Report

**Application:** VeroLedger (Client Billing & Support Portal, .NET 10 / SQLite / Docker)  
**Lab Environment:** Isolated Virtual Network (`192.168.24.0/24`), Ubuntu Server (`192.168.24.129:8080`) & Kali Linux (`192.168.24.128`)  
**Author:** Jaywin | **Date:** December 24, 2026  

---

## Summary

I performed an end-to-end security review and code remediation for **VeroLedger**, a client billing and support web portal built with ASP.NET Core 10.0, SQLite, and Docker. Testing against the baseline deployment uncovered **six security flaws** (three Critical, two High, and one Medium) that would allow an attacker to read other customers' invoices, forge administrator logins, dump user passwords from the database, run malicious scripts in other users' browsers, and execute system commands on the server.

After confirming each issue on the vulnerable container (`veroledger-vuln`), I wrote and applied source-level fixes (`patches/remediation.diff`), restricted container permissions to a non-root account, and redeployed the hardened build (`veroledger-patched`). Re-running every test confirmed all six flaws are resolved.

| ID | Security Issue | Severity | Before Fix | After Fix |
| :--- | :--- | :--- | :--- | :--- |
| **VL-01** | Cross-Account Invoice Access (Broken Access Control) | **High (7.5 / 10)** | Allowed (`HTTP 200`) | **Blocked** (`HTTP 403`) |
| **VL-02** | Forged Admin Login Tokens & Plaintext Passwords | **Critical (9.8 / 10)** | Allowed (`HTTP 200`) | **Blocked** (`HTTP 401`) |
| **VL-03** | Database Query Injection in Product Search | **Critical (8.8 / 10)** | Dumped User Table | **Blocked** (`[]` / Escaped) |
| **VL-04** | Stored Browser Script Injection in Support Tickets | **High (8.0 / 10)** | Executed JavaScript | **Blocked** (Encoded + Policy) |
| **VL-05** | Server Command Injection in Admin Ping Tool | **Critical (9.1 / 10)** | Ran Root Commands | **Blocked** (`HTTP 400`) |
| **VL-06** | Detailed Error Leaks, Server Banners & `root` Runtime | **Medium (5.3 / 10)** | Exposed | **Hardened** |

---

## Attack Surface & Testing Setup

Using Burp Suite as a web traffic proxy, I mapped all backend routes powering the portal: user login (`/api/auth/login`), invoice listing and lookup (`/api/invoices`, `/api/invoices/{id}`), catalog search (`/api/products/search`), support tickets (`/api/tickets`), and administrative diagnostics (`/api/admin/ping`, `/api/admin/users`). Three test accounts were used to verify boundaries between regular clients and administrators: `alice` (Acme Corp), `bob` (Globex Ltd), and `admin` (Internal Ops).

![Burp Suite Sitemap Discovery](../screenshots/01-burp-sitemap.png)

---

## Findings & How Each Was Fixed

### VL-01: Cross-Account Invoice Access (High, `7.5 / 10`)

The invoice detail route (`GET /api/invoices/{id}`) checked whether a user was signed in, then fetched the requested invoice from the database without checking if it actually belonged to that user. While logged in as `alice`, changing the invoice ID in the request to `1003` returned `bob`'s private invoice along with confidential bank routing details in `internalNotes`.

![Finding 1 Cross-Account Invoice Proof of Concept](../screenshots/03-finding1-idor.png)

**Fix:** Added an ownership check ensuring the signed-in user matches the invoice's `OwnerUserId` (returning `HTTP 403 Forbidden` otherwise) and masked internal finance notes (`[Restricted to internal finance]`) for non-admin accounts.

---

### VL-02: Forged Admin Login Tokens & Plaintext Passwords (Critical, `9.8 / 10`)

The authentication helper skipped signature checks whenever a session token header specified `"alg": "none"`, signed valid tokens with a weak hardcoded secret (`"secret123"`), and stored passwords in plain text inside SQLite. Crafting an unsigned token claiming `role: "admin"` granted full access to `/api/admin/users`, exposing every user's password without needing valid credentials.

![Finding 2 Forged Admin Token Privilege Escalation](../screenshots/04-finding2-jwt-none.png)

**Fix:** Replaced the hardcoded secret with a cryptographically random 256-bit key generated at startup, required valid `HS256` signatures verified in constant time, enforced 1-hour token expiration, encrypted stored passwords using salted hashing (`PBKDF2-SHA256`, 100,000 iterations), and removed password fields from the admin user directory endpoint.

---

### VL-03: Database Query Injection in Product Search (Critical, `8.8 / 10`)

The catalog search endpoint (`GET /api/products/search?q=`) pasted user search text directly into a raw SQLite query string. Submitting `' UNION SELECT 1,username,password,4 FROM Users--` broke out of the search filter and returned the entire `Users` table inside the product catalog response.

![Finding 3 Database Query Injection](../screenshots/05-finding3-sqli-union.png)

**Fix:** Replaced string concatenation with parameterized database queries (`LIKE @q ESCAPE '\'`) and escaped wildcard characters (`\`, `%`, `_`) so user input is handled strictly as plain search text.

---

### VL-04: Stored Browser Script Injection in Support Tickets (High, `8.0 / 10`)

Support tickets saved raw user text straight to the database and rendered it as live HTML on the dashboard while storing login tokens in browser `localStorage`. Posting `<img src=x onerror="alert(localStorage.getItem('vl_token'))">` inside a ticket caused arbitrary JavaScript to run automatically in any user's or administrator's browser when they opened the portal.

![Finding 4 Stored Browser Script Injection](../screenshots/06-finding4-stored-xss.png)

**Fix:** Added length limits and server-side HTML encoding on ticket submissions, moved frontend scripts into an external `wwwroot/app.js` file that renders text safely without parsing HTML, kept login tokens in memory instead of `localStorage`, and added browser Content Security Policy headers blocking inline scripts.

---

### VL-05: Server Command Injection in Admin Ping Tool (Critical, `9.1 / 10`)

The admin network check (`POST /api/admin/ping`) inserted the user-supplied host address directly into a Linux shell command (`/bin/sh -c "ping -c 1 ..."`) inside a container running with full `root` privileges. Appending `; id; cat /etc/passwd` after `127.0.0.1` executed arbitrary system commands on the server.

![Finding 5 Server Command Injection](../screenshots/07-finding5-cmd-injection.png)

**Fix:** Validated the target host strictly as a real IP address or standard hostname (rejecting special shell characters with `HTTP 400 Bad Request`) and executed `ping` directly with isolated arguments instead of invoking a system shell.

---

### VL-06: Detailed Error Leaks, Server Banners & `root` Runtime (Medium, `5.3 / 10`)

Global middleware exposed internal framework details (`X-Powered-By`), returned full code stack traces in `HTTP 500` error responses, omitted protective browser headers, and ran the Docker container process as `root`.

![Finding 6 Error Trace and Header Disclosure](../screenshots/02-finding6-stacktrace-misconfig.png)

**Fix:** Suppressed server version headers, replaced detailed crash traces with a generic `HTTP 500` message, added standard browser security headers (`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Content-Security-Policy`), and configured the Dockerfile to run under a restricted `app` user.

---

## Verification & Retest Results

After deploying `veroledger-patched` on `192.168.24.129:8080`, automated endpoint checks, container runtime inspection, and browser testing confirmed every fix works as intended:

| Finding | Retest Check | Observed Result | Status |
| :--- | :--- | :--- | :--- |
| **VL-01** | Request another customer's invoice (`1003`) as `alice` | Blocked with `HTTP 403 Forbidden`; internal notes masked | **PASS** |
| **VL-02** | Access `/api/admin/users` with an unsigned admin token | Rejected with `HTTP 401 Unauthorized` | **PASS** |
| **VL-03** | Search catalog with `' UNION SELECT ... FROM Users--` | Returned empty list `[]` (treated strictly as literal text) | **PASS** |
| **VL-04** | Submit `<script>alert(1)</script>` in a support ticket | Encoded on server and displayed as harmless plain text in browser | **PASS** |
| **VL-05** | Send `127.0.0.1; id` to `/api/admin/ping` | Rejected with `HTTP 400 Bad Request` before running `ping` | **PASS** |
| **VL-06** | Inspect HTTP response headers & container user (`whoami`) | Banners stripped, security headers active, process runs as `app` | **PASS** |

### Automated Endpoint Retest
![Consolidated Retest Verification Output](../screenshots/08-retest-all-findings.png)

### Non-Root Container Verification (`USER app`)
![Non-Root Container Runtime Verification](../screenshots/09-retest-nonroot-container.png)

### Browser Script Neutralization & Field Masking
![Browser Stored XSS Neutralized](../screenshots/10-retest-xss-browser.png)
