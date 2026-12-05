# BlueWatch — SOC Monitoring System

BlueWatch is a local Security Operations Center (SOC) monitoring platform built with **Node.js**, **Express 5**, **SQLite (`better-sqlite3`)**, **vanilla HTML/CSS/ES Modules**, and a **Python** sliding-window threat analyzer. It provides a dark-theme analyst workstation inspired by enterprise SIEM/SOC consoles without requiring external databases or cloud services.

**Safe telemetry scope:** BlueWatch analyzes authentication events stored in its own local SQLite database (`sample_data` and `demo_simulator`). The simulator never collects passwords, and sample IP addresses come from RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). External geolocation and IP reputation feeds are intentionally not connected and are transparently reported as unavailable.

## Key Features

- **Overview Dashboard**: 10 real-time KPI cards and 6 interactive Canvas 2D charts (Security Events Timeline, Threat Severity Distribution, Attack Type Analytics, Login Activity Monitoring, Top Attacking IP Addresses, and Security Incident Trends), plus a safe login-event simulator.
- **Security Events Explorer**: Searchable, filterable (outcome, severity, source), sortable, and paginated event log with a forensic Event Investigation drawer, correlated alerts, and one-click incident creation or local IP blocking.
- **Threat Detection & Analysis**: Integrated Python sliding-window burst detector (`analyzer.py` via `POST /api/threats/scan`), configurable analysis windows (`24h`, `7d`, `30d`), and clear separation between persisted analyzer alerts and SQL preview patterns (brute-force candidates, multi-account same-IP attacks, failure-then-success anomalies, and IP threat scores).
- **Security Incident Management**: Full incident workflow (`new`, `investigating`, `escalated`, `resolved`, `closed`), severity classification (`critical`, `high`, `medium`, `low`), analyst assignment, mandatory resolution notes on close/resolve, evidence linking (`event_id` / `alert_id`), and chronological investigation notes.
- **Network Monitoring & IP Intelligence**: Authentication flow visualization (`1h`, `24h`, `7d`), source-to-destination flow view (`127.0.0.1` local service scope), observed IP inventory, RFC/scope classification, and local console IP block/unblock management.
- **Alerts & Notifications**: Alert triage center with severity-band/status/text filtering, acknowledgement (`reviewing`), resolution notes, alert-to-incident escalation, and a topbar notification center.
- **Reports & Analytics**: Daily (1d), Weekly (7d), Monthly (30d), and Quarterly (90d) summaries with downloadable **PDF** and spreadsheet-injection-safe **CSV** exports (`/export.pdf` and `/export.csv`).
- **System Health & Audit Trail**: Live SQLite diagnostics (`quick_check`, WAL journal mode, foreign-key status, DB size), runtime uptime, data-source breakdown, and security `audit_log`.
- **Role-Based Access Control (RBAC) & Security**:
  - Salted `scrypt` password hashing, timing-safe comparisons, session regeneration on login, HttpOnly + SameSite=Lax cookies, CSRF token verification, sign-in rate limiting, parameterized SQLite statements, and strict Content Security Policy headers.
  - Three operator roles: `admin`, `analyst`, and `viewer` (read-only), plus self-service password rotation (`POST /api/auth/password`).

## Requirements

- **Node.js 22+** and `npm`
- **Python 3.10+** (uses only Python's standard library: `sqlite3`, `argparse`, `hashlib`)
- A modern browser

## Setup & Running (Windows / PowerShell)

1. Create your local environment file:

   ```powershell
   Copy-Item .env.example .env
   ```

2. Install Node dependencies:

   ```powershell
   npm install
   ```

3. Initialize the SQLite database and optional fictional sample login events:

   ```powershell
   npm run seed
   ```

4. Create your first administrator account (12–200 character masked password; also generates a random `SESSION_SECRET` in `.env`):

   ```powershell
   npm run setup-admin
   ```

5. Start the BlueWatch SOC server:

   ```powershell
   npm start
   ```

6. Open `http://127.0.0.1:3000/login.html` and sign in.

To reset an operator password from the CLI:

```powershell
node reset_admin_password.js [username]
```

## Project Layout

```text
BlueWatch-Mini-SOC/
├── server/
│   ├── index.js                 Express app, CSP/security headers, sessions, static serving
│   ├── config.js                Environment configuration
│   ├── db.js                    SQLite connection (WAL mode) and schema migrations
│   ├── seed.js                  Optional sample login events
│   ├── setup_admin.js           Secure first-admin CLI setup
│   ├── middleware/auth.js       Session auth, RBAC guards, CSRF, login rate limiter
│   ├── routes/                  Auth, dashboard, events, threats, incidents, network,
│   │                            intel, alerts, reports, export, search, system, users, settings, misc
│   └── utils/                   Security (scrypt), metrics, classification, PDF, audit, text helpers
├── public/
│   ├── index.html               Enterprise SOC workstation shell (11 modules)
│   ├── login.html               Operator authentication view
│   ├── css/styles.css           Dark SOC theme and responsive layout
│   └── js/                      API client, store, router, UI helpers, Canvas 2D charts, 11 views
├── database/schema.sql          SQLite schema and default analyzer settings
├── data/                        Local SQLite database directory (ignored by Git)
├── tests/                       Node integration/security tests and Python analyzer unit tests
├── analyzer.py                  Python sliding-window burst detector
├── reset_admin_password.js      CLI operator password reset utility
├── .env.example                 Environment template
└── package.json                 Scripts and dependencies
```

## Verification & Testing

Run syntax checks, Node integration/security tests, and Python analyzer unit tests:

```powershell
npm run check
npm test
py -m unittest discover -s tests -v
```

You can also run the Python analyzer directly from the CLI:

```powershell
py analyzer.py
py analyzer.py --threshold 5 --window-minutes 10
```

## Limitations

BlueWatch is a local SOC monitoring and learning platform rather than a production network-wide SIEM. Sessions use Express's default in-memory store (ended on server restart), TLS should be terminated by a reverse proxy with `COOKIE_SECURE=true` if deployed beyond loopback, and IP blocking updates only the local BlueWatch console database rather than an OS firewall.
