# BlueWatch — Mini SOC Monitoring System

BlueWatch is a beginner-friendly local demo for learning how a small security operations dashboard can collect and review website login events. It runs with Node.js, Express, SQLite, and a small Python analyzer. It does not need XAMPP, Apache, PHP, MySQL, or a separate database server.

**Safe demo scope:** the app analyzes only events created in its own local SQLite database. The simulator has no password field and stores no website credentials. Usernames and IP addresses are fictional demo values; sample addresses come from documentation-only IP ranges.

## Features

- Responsive admin dashboard, weekly activity chart, event counts, and recent alerts.
- Admin login with salted `scrypt` password hashes, regenerated session ID, HTTP-only and same-site cookie, CSRF tokens, and a basic sign-in throttle.
- Local login-event simulator that records only demo username, source IP, outcome, timestamp, and source.
- Searchable, filterable event history with pagination.
- Python analyzer detects repeated failures grouped by username and source IP within a configurable sliding time window.
- Low, medium, and high alert severity, with new → reviewing → resolved workflow and resolution notes.
- Basic date-range reports and CSV export with spreadsheet formula-injection protection.
- Input validation, prepared SQLite statements, security headers, and loopback-only server binding.

## Requirements

- Node.js 22 or newer and npm.
- Python 3.10 or newer. The analyzer uses Python's built-in `sqlite3`; no Python packages or `pip install` are needed.
- A modern browser.

The server uses Express 5 and `better-sqlite3`. Express 5 supports Node 18+, while this project uses Node 22+ for its current SQLite driver ([Express 5 API](https://expressjs.com/en/api/), [better-sqlite3 package requirements](https://www.npmjs.com/package/better-sqlite3)). The database is a single file at `data/bluewatch.sqlite` by default.

## Windows setup

1. Extract the ZIP somewhere easy to find, for example `C:\projects\BlueWatch-Mini-SOC`.
2. Open PowerShell in that folder. Check `node --version` and `py --version`.
3. Create your local environment file:

   ```powershell
   Copy-Item .env.example .env
   ```

4. Install the Node packages:

   ```powershell
   npm install
   ```

5. Create the SQLite database and fictional sample login events:

   ```powershell
   npm run seed
   ```

6. Create your admin account. Choose a username and a password with at least 12 characters. Password input is masked. This command also replaces the example session secret with a random private secret in `.env`:

   ```powershell
   npm run setup-admin
   ```

7. Start the local website:

   ```powershell
   npm start
   ```

8. Open `http://127.0.0.1:3000/login.html` and sign in with the admin credentials you created.

The app binds to `127.0.0.1` by default, so it is available only on your computer. Keep the terminal window open while using the site. Press `Ctrl+C` to stop it.

## Try the demo

1. On the dashboard, create five failed events for the same demo username and IP address. The form never asks for a password.
2. In a second PowerShell window, run the analyzer from the project folder:

   ```powershell
   py analyzer.py
   ```

   It checks the last 24 hours of local events using the saved rule. Sample `alice` events should produce a low alert; the larger `bob` burst should be high severity at the default threshold.

3. Return to BlueWatch and open **Alerts**. Move an alert to **Reviewing**, then resolve it with a short note.
4. Open **Login events** and search for `alice` or a sample IP. Use the result filter and page controls to explore history.
5. Open **Reports**, select a time range, and download the event CSV.
6. Open **Analyzer settings** to change the attempt threshold (3–100) or window (1–120 minutes). Run `py analyzer.py` again to apply the new rule.

To create a quick test burst, choose a distinct demo username, keep the IP at `192.0.2.25`, and add repeated failed attempts. Re-running the analyzer updates the matching incident instead of creating a duplicate for the same burst.

## Project layout

```text
BlueWatch-Mini-SOC/
├── server/
│   ├── index.js                 Express app, static hosting, headers, sessions
│   ├── config.js                Environment configuration
│   ├── db.js                    SQLite connection and schema initialization
│   ├── seed.js                  Fictional sample event data
│   ├── setup_admin.js           Secure first-admin setup
│   ├── middleware/auth.js       Admin session, CSRF, sign-in throttle
│   ├── utils/security.js        Salted scrypt helpers
│   └── routes/                  Auth, events, alerts, reports, settings, dashboard
├── public/
│   ├── index.html
│   ├── login.html
│   ├── css/styles.css
│   └── js/                      App shell, API, store, router, UI, admin view
├── database/schema.sql          SQLite tables and default analyzer settings
├── data/                        Local database is created here
├── analyzer.py                  Python sliding-window alert analyzer
└── README.md
```

## How it works

1. The browser sends the simulator form to the Express API. Express validates the demo username, IP address, and outcome, then stores the event using a prepared SQLite statement.
2. `analyzer.py` reads only recent `failure` rows from that same database. It groups events by username and source IP and finds sliding windows that meet the configured failure count. Both window endpoints are inclusive, so failures exactly `window_minutes` apart can be in the same window.
3. Each burst of overlapping qualifying windows becomes one alert. Severity is based on the largest failure count in any single window in that burst: low at the configured threshold, medium at twice the threshold, and high at three times the threshold or more. Failures across chained windows do not accumulate for severity.
4. The dashboard reads statistics and alerts from SQLite. Admin review actions update the alert status and resolution note.

## Useful commands

```powershell
npm run check
npm test
py -m unittest discover -s tests -v
py analyzer.py --threshold 5 --window-minutes 10
```

## Limitations

BlueWatch is a local teaching demo, not a production SIEM or a real website authentication logger. It has one local admin, a simple in-memory session store, no TLS, no external log ingestion, and no alert delivery integration. Do not expose it to a public network or use it to collect real credentials or production logs. For a deployed service, use a production session store, HTTPS, stronger operational controls, and a privacy review.
