# VeroLedger: Web Application Security Assessment & Remediation

An end-to-end white-box and grey-box security review, exploitation lab, and source-level code remediation for **VeroLedger**, a client billing and support portal built with **ASP.NET Core 10.0**, **SQLite**, and **Docker**.

The project compares two versions of the same application side by side inside an isolated virtual lab:
* **`app-vulnerable/`**: Baseline build containing six realistic web and container security flaws.
* **`app-patched/`**: Hardened build fixing every issue at the source and container configuration levels, verified through automated API tests, browser checks, and container inspection.

---

## Summary of Findings & Verification

| ID | Security Issue | Severity | Before Fix (`veroledger-vuln`) | After Fix (`veroledger-patched`) | Proof |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **VL-01** | Cross-Account Invoice Access (Broken Access Control) | **High (7.5)** | `alice` read `bob`'s invoice (`HTTP 200`) | Blocked with `HTTP 403`; internal notes masked | [Report](reports/VAPT_Remediation_Report.md#vl-01-cross-account-invoice-access-high-75--10) |
| **VL-02** | Forged Admin Tokens (`alg: "none"`) & Plaintext Passwords | **Critical (9.8)** | Unsigned admin token dumped all passwords | Rejected with `HTTP 401`; PBKDF2 password hashing | [Report](reports/VAPT_Remediation_Report.md#vl-02-forged-admin-login-tokens--plaintext-passwords-critical-98--10) |
| **VL-03** | Database Query Injection in Product Search | **Critical (8.8)** | `UNION SELECT` dumped the `Users` table | Parameterized query returns `[]` | [Report](reports/VAPT_Remediation_Report.md#vl-03-database-query-injection-in-product-search-critical-88--10) |
| **VL-04** | Stored Browser Script Injection in Support Tickets | **High (8.0)** | `<img onerror=...>` executed JavaScript | HTML-encoded on server; rendered as plain text + CSP | [Report](reports/VAPT_Remediation_Report.md#vl-04-stored-browser-script-injection-in-support-tickets-high-80--10) |
| **VL-05** | Server Command Injection in Admin Ping Tool | **Critical (9.1)** | `; id; cat /etc/passwd` ran as `root` | Strict IP/hostname allowlist (`HTTP 400`); no `/bin/sh` | [Report](reports/VAPT_Remediation_Report.md#vl-05-server-command-injection-in-admin-ping-tool-critical-91--10) |
| **VL-06** | Stack Trace Leaks, Server Banners & `root` Container | **Medium (5.3)** | Exposed banners, traces, and `uid=0(root)` | Headers hardened, generic errors, runs as `USER app` | [Report](reports/VAPT_Remediation_Report.md#vl-06-detailed-error-leaks-server-banners--root-runtime-medium-53--10) |

---

## Lab Environment & Tooling

* **Target Host:** Ubuntu Server (`192.168.24.129:8080`) running Docker Engine
* **Testing Host:** Kali Linux (`192.168.24.128`) on a VMware Host-Only network (`192.168.24.0/24`)
* **Tools Used:** Burp Suite (endpoint mapping and request inspection), Firefox, `curl`, Python verification scripts, and Visual Studio Code (`git diff` patch generation)

---

## Repository Structure

* **`app-vulnerable/`**: Baseline .NET 10 portal with intentional vulnerabilities
* **`app-patched/`**: Hardened .NET 10 portal with security fixes applied
* **`architecture/threat-model.md`**: Lab network diagram, trust boundaries, and threat matrix
* **`patches/remediation.diff`**: Unified diff showing exact code changes between builds
* **`reports/VAPT_Remediation_Report.md`**: Full assessment writeup with before-and-after evidence
* **`screenshots/`**: 10 visual captures covering discovery, exploits, and retests

---

## Running Either Build in Docker

Both `app-vulnerable` and `app-patched` include standalone `Dockerfile` definitions and can be built and run locally on port `8080`:

```bash
# Build and run the patched version
docker build -t veroledger-patched ./app-patched
docker run -d --name veroledger-patched -p 8080:8080 veroledger-patched
```

Default seeded lab accounts:
* **Client 1:** `alice` / `Alice123!` (Acme Corp)
* **Client 2:** `bob` / `Bob123!` (Globex Ltd)
* **Administrator:** `admin` / `Admin123!` (VeroLedger Internal Ops)
