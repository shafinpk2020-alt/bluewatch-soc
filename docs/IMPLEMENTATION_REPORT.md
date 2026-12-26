# Implementation report, version 3.0.0

Labels: **Full** works on real stored data. **Partial** works with the limits stated. **Simulated** is demonstration data. **External** needs a service or key that is not connected.

## Status by module

| # | Module | Status | Notes |
|---|---|---|---|
| 1 | SOC Command Center | Full | Live through Server-Sent Events |
| 1 | Geographic view | Partial, External | Collected addresses need a country file or an AbuseIPDB lookup. Countries on demo addresses are invented |
| 2 | Log ingestion: Windows Security, Linux auth, web, firewall, application, authentication, network | Full | Upload, API key or agent. Windows XML was tested with sample records, not a live Security log |
| 2 | Retention | Full | Off until an administrator sets it. Events linked to alerts are kept |
| 3 | Detection engine | Full | 16 rules plus the original Python analyzer. All are heuristic |
| 3 | Suspicious location rule | Partial | Needs country data, as above |
| 4 | Indicators, matching, history | Full | |
| 4 | AbuseIPDB and OTX lookups | External | Need keys. Tested with stubbed answers only, never against the live services |
| 4 | Public feeds (Feodo Tracker, Emerging Threats) | External | Downloaded only when someone starts a sync. Parser tested, live download not tested |
| 5 | Incident management | Full | New, Triage, Investigation, Containment, Remediation, Resolved, Closed |
| 6 | Threat hunting | Full | |
| 7 | MITRE ATT&CK | Full | 22 of 227 techniques covered. "Covered" means one rule looks for one behaviour |
| 8 | Playbooks: enrich, open incident, notify, raise risk, escalate | Full | Notifications appear in the console only. There is no email or chat |
| 8 | Block address | Partial, External | After approval, updates the BlueWatch list. No firewall is connected |
| 8 | Disable account, isolate host | External | Approval is recorded and the step is marked "not executed" |
| 9 | Endpoint status | Full | Only from agent heartbeats. Other hosts show "No agent" |
| 9 | Endpoint processes and services | Partial | Seen only when logs report them. The agent does not list processes |
| 10 | L1, L2, L3 workspaces and roles | Full | Enforced by the server |
| 11 | Reports: daily, weekly, incident, critical, detection, workload | Full | Screen, CSV and PDF. The PDF is plain text without charts |
| 12 | Interface | Full | Dark and light, desktop and phone |
| – | Demo dataset and live simulation | Simulated | Marked on every record and removable |

## Tests

- Node tests (`npm test`) and Python analyzer tests (`py -m unittest discover -s tests`).
- Every page opened in a browser at desktop size, and most at phone size, without errors or sideways scrolling.
- Alert acknowledgement and assignment, playbook approval and incident triage clicked through in the browser.
- Agent run against a test server: heartbeat accepted, eight log lines became one alert, a wrong key was refused.
- Upgrade run on a copy of the existing database: every row count unchanged, integrity check passed.

## Not tested

- Load. Suitable volume is unknown.
- The agent on Linux, and `--windows-security` against a real Security log, which needs an elevated prompt.
- Live calls to AbuseIPDB, OTX and the public feeds.

## Limits

- One server process and one SQLite file. There is no clustering.
- There is no TLS. Use a reverse proxy with `COOKIE_SECURE=true` before serving beyond this computer.
- There is no single sign-on or multi-factor sign-in.
- Country files support IPv4 only.
