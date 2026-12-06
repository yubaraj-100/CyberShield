# CyberShield

A **local** security auditing and protection platform for AI-generated and independently developed software.

CyberShield has two parts:

| Part | Question it answers | Works on |
| --- | --- | --- |
| **Audit** | Where is this software weak? | Source code, dependencies and configuration, before deployment |
| **Guard** | Is someone attacking it right now? | Live web traffic in front of a client's web application |

Everything runs on one computer. No source code or secret leaves the machine, no
paid service is needed, and the dashboard listens on `127.0.0.1` only.

---

## Current status

- SQLite database with WAL mode, foreign keys and non-destructive schema creation
- Bandit code scanning with honest statuses (`succeeded` / `skipped` / `failed`)
- detect-secrets scanning with **no network calls** and **no raw secrets stored**
- Optional pip-audit dependency scanning (explicit opt-in, verified `--disable-pip --no-deps`)
- File count / size / depth limits; symlinks and virtual environments are skipped
- Finding fingerprints, status history, remediation notes and rescan comparison
- Offline Flask dashboard with Jinja templates, local CSS and CSRF-protected forms
- Windows-account login for the dashboard and REST API: Windows verifies the password through `LogonUserW`; **no password or password hash is stored by CyberShield**
- Guard reverse proxy (aiohttp) with detection rules, per-IP rate limiting, security headers, and unchanged forwarding of encoded URLs
- Two-level Shield Breaker with automatic half-open recovery, manual trip/reset and allowlist
- 105 passing tests + 2 environment skips (symlink creation is not allowed on some Windows accounts)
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
`python-docx` is only used to generate the Word report; the app and tests do not import it.

---

## 1. Signing in with your Windows account

```bat
python app.py
```

Open **http://127.0.0.1:5000**. CyberShield asks for a Windows account before it
shows any project, scan, finding or Guard page.

- **Username** is your local Windows account, for example `DESKTOP-ABC\student`,
  `DOMAIN\student`, or `student@example.com`.
- **Password** is the real Windows password. Windows checks it with the local
  `LogonUserW` API. The password is not written to the database, logs or the
  session; only the account name is kept in a signed, HttpOnly session cookie.
- The session lasts up to 8 hours. Use **Sign out** in the header to end it.
- After 5 failed attempts from one client in 5 minutes, further attempts wait
  for the window to expire. The counter is in memory and resets on restart.

No password hash is stored because no password is stored at all: Windows remains
the only place the credential is checked. This is stronger than keeping a local
hash, and it means CyberShield cannot leak a password database. The Windows API
path is smoke-tested with a deliberately nonexistent account; the tests never
ask for or use a real account password.

> **Windows Hello PIN and fingerprint are not the account password.** `LogonUserW`
> needs the actual password. Some managed or Microsoft-account-only sign-ins may
> not accept it; use a local or domain account that can log on interactively.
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

## 2. Using the Audit dashboard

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

## 3. Running Guard and the Shield Breaker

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

Then look at the **Guard** page and **Events** page in the dashboard.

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
- The login gate proves the Windows password to this machine; it is not a
  multi-user permission system. Every signed-in user sees the same local data.
  It also cannot protect a machine where the attacker already has your Windows
  session or can set environment variables, because that is full local control.
- Windows Hello PINs are not accepted by `LogonUserW`. Use the account password.
- The failed-login counter is in memory, so a restart clears it. This is
  acceptable for a single-user local dashboard, not for an internet service.

---

## Project layout

```text
app.py             REST API, Flask app, request logging
auth.py            login/logout routes, session guard, failure rate limit
auth_windows.py    LogonUserW wrapper (Windows verifies the password)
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

1. Sign in with the Windows account and show that the dashboard is closed before login.
2. Show the dashboard and a completed scan with a secret and a Bandit finding.
3. Show a finding's status history and the Markdown report.
4. Start the demo app and Guard.
5. Run the attack simulator in **detect** mode; show the Events page.
6. Switch to **block** mode in the Guard page; rerun the burst test.
7. Show the `429` blocks and `503` breaker page, then use **Manual reset**.

## Future scope

- Nginx in front of Guard for network-level filtering
- Log monitor and file-integrity monitor (first items to cut if time is short)
- More configuration checks and a richer reporting format
