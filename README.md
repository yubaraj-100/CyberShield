# CyberShield

A **local** security auditing and protection platform for small software projects, including AI-generated code.

CyberShield has two parts:

| Part | Question it answers | Works on |
| --- | --- | --- |
| **Audit** | Where is this software weak? | Source code, dependencies and configuration, before deployment |
| **Guard** | Is someone attacking it right now? | Live web traffic in front of a client's web application |

Everything runs on one computer. No source code or secret leaves the machine, no
paid service is needed, and the dashboard listens on `127.0.0.1` only.

It does **not** contain AI-specific checks yet; the honest limits below say what
it does and does not cover.

---

## Current status

- SQLite database with WAL mode, foreign keys and non-destructive schema creation
- Bandit code scanning with honest statuses (`succeeded` / `skipped` / `failed`)
- detect-secrets scanning with **no network calls** and **no raw secrets stored**
- Optional pip-audit dependency scanning (explicit opt-in, verified `--disable-pip --no-deps`)
- File count / size / depth limits; symlinks and virtual environments are skipped
- Finding fingerprints, status history, remediation notes and rescan comparison
- Offline Flask dashboard with Jinja templates, local CSS and CSRF-protected forms
- Read-only health page (database, disk, login, CSRF and debug checks); `/health?format=json` for scripts
- Login for the dashboard and REST API: Windows verifies local accounts through `LogonUserW`; Microsoft-account machines use a one-time local password stored only as a salted PBKDF2-SHA256 hash
- Guard reverse proxy (aiohttp) with detection rules, per-IP rate limiting, security headers, and unchanged forwarding of encoded URLs
- Two-level Shield Breaker with automatic half-open recovery, manual trip/reset and allowlist
- 114 passing tests + 2 environment skips (symlink creation is not allowed on some Windows accounts)
- End-to-end verified with real processes: 36 Guard checks and 13 Audit checks passed
- Scanners receive an explicit safe file list: symlinks, junctions and paths resolving outside the project are never read
- Dashboard state changes are synchronized with a running Guard; `Retry-After` shows the remaining cooldown

---

## Setup

```bat
cd C:\Projects\cybershield
py -3.14 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python db.py
python -m pytest -q
```

Python 3.14.0 is the development version. All packages are free and open source.
`python-docx` is only used to generate the Word report and runbook; the app and tests do not import it.

The complete, printer-friendly run guide is **`D:\CyberShield - Run Instructions.docx`**
(setup, sign-in, scanning, Guard demo, tests, API and troubleshooting).

---

## 1. Signing in

```bat
python app.py
```

Open **http://127.0.0.1:5000**. CyberShield asks for an account before it shows
any project, scan, finding or Guard page.

### Local and domain Windows accounts

- **Username** is the Windows account, for example `DESKTOP-ABC\student`,
  `DOMAIN\student`, or `student@example.com`.
- **Password** is the real Windows password. Windows checks it with the local
  `LogonUserW` API. The password is not written to the database, logs or the
  session; only the account name is kept in a signed, HttpOnly session cookie.
- The session lasts up to 8 hours. Use **Sign out** in the header to end it.
- After 5 failed attempts from one client in 5 minutes, further attempts wait
  for the window to expire. The counter is in memory and resets on restart.

### Microsoft-account machines (first-time local password)

`LogonUserW` only checks the local Windows password database. On a machine that
signs in with a Microsoft account, Windows checks the password online through
WAM, so `LogonUserW` rejects the correct password with "invalid credentials".

For those machines CyberShield offers a **one-time local password**:

1. The login page shows **First-time setup: create a CyberShield local password**.
2. Use the Windows account name shown (for example `DESKTOP-ABC\student`), and
   choose a local password of at least 12 characters.
3. Sign in with that local password from then on.

Only a salted **PBKDF2-SHA256** hash is stored (600,000 iterations, 16-byte
random salt). The plain password is never stored. The `/setup` page accepts only
loopback requests and returns 404 after the first credential exists. It never
replaces Windows passwords.

Manage or recover the local credential from a terminal:

```bat
python manage_auth.py show
python manage_auth.py set-password
python manage_auth.py clear
```

Passwords are typed at a hidden prompt, never passed on the command line.

> **Windows Hello PIN and fingerprint are not the account password.** `LogonUserW`
> needs the actual password, and it cannot validate Microsoft-account online
> sign-ins at all. That is exactly why the hashed local fallback exists.
>
> For a stable cookie signing key across restarts, set
> `CYBERSHIELD_SECRET_KEY` before starting the app. Without it a fresh random
> key is generated each run, which simply signs everyone out after a restart.

The REST API uses the same login session. For local scripts, either sign in in a
browser first, or start the app with the explicit escape hatch below. Leave it
unset for the demo; it is for single-user local automation only.

```bat
set CYBERSHIELD_AUTH_DISABLED=1
python app.py
```

## 2. Health checks

Open **http://127.0.0.1:5000/health** while the dashboard is running. The page
shows read-only checks for the SQLite database, free disk space, login gate,
CSRF protection, Guard request logging and debug mode, plus uptime, database
size and recent Guard activity.

Scripts and monitors can request JSON instead:

```bat
curl http://127.0.0.1:5000/health?format=json
```

A database fault returns HTTP 503; a configuration warning leaves the page
running and marks the overall status `degraded`.

## 3. Using the Audit dashboard

1. Go to **Projects → Add a project**.
2. Enter a name and the **full path** of a folder you own.
3. Open the project and click **Start security scan**.
4. Open a scan to see scanner states and findings.
5. Open a finding to set its status and write a remediation note.
6. Use **Compare recent scans** to see new, fixed and persisting findings.
7. Download a Markdown report from the scan page.

With authentication disabled, the REST API can be called directly:

```bat
curl -X POST http://127.0.0.1:5000/api/projects -H "Content-Type: application/json" ^
  -d "{\"name\":\"My app\",\"root_path\":\"C:\\Projects\\my_app\"}"

curl -X POST http://127.0.0.1:5000/api/projects/1/scans
curl http://127.0.0.1:5000/api/scans/1/findings
```

Add `"network_checks_allowed": true` to a scan request only if you explicitly
allow the dependency scanner to use the internet. Browser users can tick the
"Allow opt-in network checks" checkbox instead.

---

## 4. Running Guard and the Shield Breaker

Guard protects **one registered project per process**.

### Terminal 1 — the intentionally vulnerable demo app (lab target)

```bat
python demo\vulnerable_app.py
```

It listens on `http://127.0.0.1:5001` and is deliberately insecure. Never expose
it outside localhost.

### Terminal 2 — the CyberShield dashboard

```bat
python app.py
```

Register a project for the demo app, note its **project ID**, then open
**http://127.0.0.1:5000/guard** to control the breaker.

### Terminal 3 — Guard

```bat
python guard_proxy.py --project-id 1 --backend http://127.0.0.1:5001 --port 8080
```

Guard now listens on `http://127.0.0.1:8080`. All traffic passes through it:

```
visitor -> Guard (:8080) -> protected app (:5001)
```

### Terminal 4 — localhost attack simulation

```bat
python demo\attack_sim.py --url http://127.0.0.1:8080
```

Then look at the **Guard** page and **Threat feed** page in the dashboard.

### Modes

- **detect** (default): suspicious requests and health problems are logged, but
  visitors are not blocked. Use this first.
- **block**: an abusive IP gets `429` and a temporary block; an unhealthy site
  gets `503` from the Shield Breaker.

Change the mode on the **Guard** page and save settings. The master switch can
turn the breaker completely off. The allowlist accepts one IP or CIDR per line
so the owner can always reach the dashboard.

### What the Shield Breaker does

| Level | Trigger | Action | Reset |
| --- | --- | --- | --- |
| 1 — per visitor | One IP sends too many requests | `429` + temporary block | Block expires after its own cool-down |
| 2 — whole site | High request rate, too many connections, many blocked IPs or slow backend responses persist for a few seconds | New requests get a clear `503` page | After the cool-down, a few half-open test requests are allowed. Healthy → close; unhealthy → open again with a longer cool-down |

Guard closes only the door. It never stops the protected app or its database,
requests already in progress are allowed to finish, and rejected requests are
**not queued** — visitors simply try again.

---

## Honest limits

- Guard cannot stop a network-level flood (DDoS) that fills the internet link
  before traffic reaches the proxy. That needs an ISP or CDN.
- Pattern-based detection can be bypassed and can block real users by mistake,
  which is why detect-only mode is the default.
- A tripped breaker takes the site offline, which an attacker may also want.
  The benefit is that the backend and data stay safe.
- Static scanning cannot find every vulnerability, runtime attack or
  business-logic flaw. Findings are evidence that needs interpretation, not proof.
- Scan only projects you own or have permission to scan.
- The login gate proves a credential to this machine; it is not a multi-user
  permission system. Every signed-in user sees the same local data. It cannot
  protect a machine where the attacker already has your Windows session or can
  set environment variables, because that is full local control.
- Windows Hello PINs are not accepted by `LogonUserW`. Microsoft-account
  passwords cannot be verified offline by `LogonUserW`; use the hashed local
  fallback.
- The local password hash protects against casual database disclosure, but it
  cannot stop an attacker who can write to the machine or replace the app. The
  PBKDF2 work factor slows guessing; it is not a hardware security boundary.
- The failed-login counter is in memory, so a restart clears it. This is
  acceptable for a single-user local dashboard, not for an internet service.
- Guard only protects traffic that reaches it. Bind the protected app to
  `127.0.0.1` or firewall it; otherwise the backend port is a direct bypass.
- Guard has no TLS termination. A real deployment needs an HTTPS terminator and
  a correct `--trusted-proxy` setting. `X-Forwarded-For` is ignored from
  untrusted peers, but a wrong trust list makes source-IP controls unreliable.
- Per-IP limits are imperfect: rotating proxies stay under the threshold, while
  many users behind one NAT address can be blocked together and a legitimate
  spike can look like an attack.
- Detection is six regex rules plus scanner-user-agent and long-query checks,
  reading the first 4 KB of the body. JSON/multipart encoding, split payloads,
  WebSocket traffic and large bodies can evade it; rules can also be wrong.
- Rate windows, connection counts and latency samples are in memory in one
  process. A restart clears them; only settings, breaker state and blocked IPs
  are persisted. The proxy is not Nginx-class and shares the app's machine.
- Guard logs rule matches, rate-limit decisions and breaker changes, not every
  request, but a sustained attack can still make SQLite the write bottleneck.
- Audit code analysis is Python-only. Bandit ignores JavaScript and TypeScript,
  though detect-secrets scans all text files. Semgrep is not implemented.
- Default offline dependency scanning is effectively skipped: pip-audit is
  opt-in, needs network advisory data and `--no-deps` does not resolve
  transitive dependencies.
- Secret scanning covers the working tree, not Git history. There are no
  AI-specific checks for hallucinated or typosquatted package names.
- Projects above 2,000 files, 50 MB, 2 MB per file or 12 levels deep are
  refused, not partly scanned; findings are capped at 5,000 per tool with a note.
- Authentication is Windows-first, and testing is on Windows with Python 3.14.0
  only. The PBKDF2 fallback is portable, but other platforms are unverified.
- Validation is self-referential: 114 tests and the simulator target a demo app
  written here, on localhost. They show intended behaviour, not real-attack
  coverage; there are no caught/missed, latency or throughput benchmarks.

---

## Project layout

```text
app.py             REST API, Flask app, request logging
auth.py            login/setup/logout routes, session guard, failure rate limit
auth_windows.py    LogonUserW wrapper (Windows verifies local account passwords)
auth_local.py      salted PBKDF2-SHA256 fallback for Microsoft-account machines
manage_auth.py     CLI to show, set or clear the local credential
health.py          read-only database, disk and security checks
dashboard.py       browser routes
services.py        shared project/scan actions
db.py schema.sql   SQLite connection and tables
engine.py          scan orchestration and honest final statuses
scanner.py         safe Bandit + verified opt-in pip-audit wrappers
secrets_scanner.py local detect-secrets wrapper, redacted evidence
file_discovery.py  read-only file limits, skipped folders, no symlink following
pathsafe.py        safe project path validation
guard_rules.py     suspicious request patterns and trusted-header handling
breaker.py         Shield Breaker state machine
guard_proxy.py     aiohttp reverse proxy
reports.py         rescan comparison and Markdown reports
forms.py           Flask-WTF forms
templates/ static/ offline dashboard UI
demo/              intentionally vulnerable app + localhost attack simulator
tests/             pytest suite (isolated temporary database per test)
```

## Suggested demo order (10 minutes)

1. Show that the dashboard is closed before login, then sign in (Windows account or the hashed local password created on first run).
2. Show the dashboard and a completed scan with a secret and a Bandit finding.
3. Show a finding's status history and the Markdown report.
4. Start the demo app and Guard.
5. Run the attack simulator in **detect** mode; show the Threat feed page.
6. Switch to **block** mode in the Guard page; rerun the burst test.
7. Show the `429` blocks and `503` breaker page, then use **Manual reset**.

## Future scope

- Nginx or Caddy in front of Guard for TLS, HTTP/2 and network-level filtering
- Independent validation with DVWA or OWASP Juice Shop, sqlmap, nikto and `hey`,
  reporting caught/missed rules, p50/p95 latency and throughput
- Shared rate-limit and breaker state (Redis or SQLite) for restarts and workers
- Batched or sampled Guard event writes
- Semgrep or another multi-language engine, Git-history secret scanning and an
  AI-package-name check
- Log monitor, file-integrity monitor and more configuration checks
- Role-based permissions if the dashboard is ever shared
