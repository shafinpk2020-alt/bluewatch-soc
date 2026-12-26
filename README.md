# BlueWatch SOC

BlueWatch collects security logs, detects suspicious behaviour, and gives analysts one place to triage, investigate and respond. It runs on Node.js, Express 5 and SQLite, with a plain JavaScript interface and a Python sign-in analyzer.

It is a demonstration and learning platform. Detections are heuristic and need an analyst to confirm them. It never blocks traffic, disables accounts or isolates hosts in other systems, because none are connected.

See the [implementation report](docs/IMPLEMENTATION_REPORT.md) for what is complete, partial or simulated, and the [gap analysis](docs/GAP_ANALYSIS.md) for what changed from version 2.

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

## Upgrading from version 2

Stop the server and copy the `data` folder somewhere safe, then start version 3. New tables and columns are added on first start, and existing records stay. Existing accounts keep their roles.

## Load the demo

Choose System Administration, Settings, Load dataset, or run `npm run demo`. Every demo record is marked Simulated. Remove them with the same page or `npm run demo:clear`. The selector in the top bar shows collected data, simulated data or both.

`samples/` has one file per log type to try the upload with.

## Send real logs

| Way | How |
|---|---|
| Upload | System Administration, Log sources |
| API | `POST /api/ingest/<type>` with an `X-API-Key` header |
| Agent | `agent/bluewatch-agent.js`, which only reads |

Types: `windows_security`, `linux_auth`, `web_access`, `firewall`, `application`, `authentication`, `network`. Create a key on the Log sources page, then:

```powershell
$env:BLUEWATCH_URL='http://127.0.0.1:3000'; $env:BLUEWATCH_KEY='your key'; node agent/bluewatch-agent.js --windows-security
```

`--windows-security` needs an elevated prompt. To follow a file, use `--tail linux_auth=/var/log/auth.log`. Following starts at the end of the file, so upload older logs separately.

## Configuration

Set these in `.env` and restart.

| Setting | Purpose |
|---|---|
| `HOST`, `PORT` | Listening address, 127.0.0.1:3000 by default |
| `SESSION_SECRET` | Created by `npm run setup-admin` |
| `COOKIE_SECURE` | `true` when served over HTTPS |
| `TRUST_PROXY` | `true` only behind a reverse proxy |
| `ABUSEIPDB_API_KEY`, `OTX_API_KEY` | Optional reputation lookups |
| `GEOIP_CSV` | Optional country file: `start_ip,end_ip,country_code` |
| `RATE_LIMIT_PER_MINUTE` | API requests allowed per client |

## Roles

| Role | Can |
|---|---|
| Viewer | Read |
| L1 Analyst | Triage alerts, open incidents, add notes |
| L2 Analyst | Also manage incidents and indicators, run playbooks |
| L3 Analyst | Also approve disruptive steps, tune rules, assign work, add logs, read the audit log |
| Administrator | Also manage users, keys, settings and demo data |

The earlier `analyst` role has the same access as L2.


## Project layout

```text
agent/            Read-only endpoint agent
database/         Table definitions
docs/             Gap analysis and implementation report
public/           Interface: pages in js/views, charts, theme
samples/          Example logs for each type
server/routes/    HTTP API
server/soc/       Parsers, detection, playbooks, intelligence, hunting, reports
server/data/      ATT&CK data
tests/            Node and Python tests
analyzer.py       Original sign-in analyzer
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

One server process, one SQLite file, no TLS and no single sign-on. The [implementation report](docs/IMPLEMENTATION_REPORT.md) has the full list.
