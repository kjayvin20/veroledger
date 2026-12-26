# VeroLedger Lab Architecture & Threat Model

**System:** VeroLedger Client Billing & Support Portal (.NET 10 / SQLite / Docker)  
**Lab Network:** Isolated VMware Host-Only Subnet (`192.168.24.0/24`)  

---

## Lab Topology & Data Flow

All testing and verification ran inside an isolated Host-Only virtual network (`192.168.24.0/24`) with no external internet routing. Kali Linux (`192.168.24.128`) acted as the client and testing host, sending HTTP requests to the containerized ASP.NET Core 10.0 portal hosted on Ubuntu Server (`192.168.24.129:8080`).

```mermaid
flowchart LR
    subgraph Kali["Kali Linux (192.168.24.128)"]
        Browser["Firefox & Burp Suite"]
        Scripts["curl & Python Test Scripts"]
    end

    subgraph Ubuntu["Ubuntu Server (192.168.24.129)"]
        subgraph Docker["Docker Container (:8080)"]
            UI["Frontend (index.html + app.js)"]
            API["ASP.NET Core 10 API (Program.cs)"]
            DB[("SQLite (portal.db)")]
            Ping["/bin/ping Process"]
        end
    end

    Browser -->|"HTTP :8080 (Host-Only)"| UI
    Scripts -->|"HTTP :8080 (Host-Only)"| API
    UI --> API
    API --> DB
    API --> Ping
```

| Host / Component | Address / Port | Role in Lab |
| :--- | :--- | :--- |
| **Kali Linux** | `192.168.24.128` | Testing host running Firefox, Burp Suite proxy, and automated API retest scripts |
| **Ubuntu Server** | `192.168.24.129` | Docker host running `veroledger-vuln` (baseline) and `veroledger-patched` (hardened) |
| **VeroLedger Web UI** | `TCP 8080` (`wwwroot/`) | Static HTML and JavaScript dashboard communicating with the backend REST API |
| **VeroLedger API & DB** | `Program.cs` / `portal.db` | ASP.NET Core 10.0 backend, SQLite database, and `/bin/ping` diagnostic execution |

---

## Assets & Trust Boundaries

1. **Network Isolation Boundary (`192.168.24.0/24`):** Separates the vulnerable baseline container (`veroledger-vuln`) from the Windows host machine and external networks while allowing direct HTTP proxying between Kali and Ubuntu.
2. **Authentication & Session Boundary (`/api/auth/login` to Protected Routes):** Separates unauthenticated visitors from signed-in client accounts (`alice`, `bob`) and administrators (`admin`). In the patched build, session tokens require valid `HS256` signatures verified with a 256-bit runtime key and expire after 1 hour.
3. **Customer Data Boundary (`Invoices` & `Users` Tables in `portal.db`):** Separates billing records belonging to Acme Corp (`alice`, ID `1`) from Globex Ltd (`bob`, ID `2`), and isolates internal finance notes and account credentials from regular users.
4. **Container Runtime Boundary (Docker Process & Host OS):** Isolates the web application from the underlying Ubuntu host. In `veroledger-patched`, the container runs under the restricted `app` user rather than `root` and executes `ping` directly without invoking `/bin/sh`.

---

## Threat Matrix (Tested & Remediated)

| ID | Threat Scenario | Trust Boundary Crossed | Implemented Control (`app-patched`) |
| :--- | :--- | :--- | :--- |
| **VL-01** | Client reads another customer's invoice by changing the invoice ID in the URL | Customer Data Boundary | Enforced ownership check (`OwnerUserId == user.Sub`) and masked `internalNotes` for non-admin users |
| **VL-02** | Attacker forges an admin session token using `"alg": "none"` or cracks a weak signing secret | Authentication Boundary | Generated a random 256-bit signing key at startup, locked algorithm to `HS256`, and hashed stored passwords with PBKDF2-SHA256 |
| **VL-03** | User injects SQL commands into product search to dump the `Users` table | Customer Data Boundary | Replaced string concatenation with parameterized SQLite queries and escaped wildcard characters |
| **VL-04** | User stores malicious JavaScript inside a support ticket that runs in other browsers | Client Browser Session | Added server-side HTML encoding, safe DOM text rendering (`textContent`), in-memory token storage, and Content Security Policy headers |
| **VL-05** | Admin endpoint executes chained shell commands passed inside the `host` field | Container Runtime Boundary | Validated input strictly as an IP address or hostname and passed arguments directly to `ping` without `/bin/sh` |
| **VL-06** | Detailed error stack traces, server headers, and `root` container privileges aid post-exploitation | Container Runtime Boundary | Stripped server banners, replaced stack traces with generic `HTTP 500` responses, added security headers, and set `USER app` in `Dockerfile` |
