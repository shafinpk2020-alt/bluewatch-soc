# Gap analysis

What version 2 did, what an SOC platform needs, and what version 3 does about it.

| Area | Version 2 | Gap | Version 3 |
|---|---|---|---|
| Events | Simulated sign-ins only | No real log ingestion | Seven parsers, upload, API and agent |
| Detection | One Python failed-sign-in rule | No other behaviour covered | 16 more rules with configurable thresholds |
| Alerts | Analyzer alerts | No risk score, evidence or tier | Scored alerts with evidence, ATT&CK mapping and queue |
| Incidents | Five statuses, notes, links | No containment stages, priority or evidence copy | Seven stages, priority, evidence and timeline |
| Threat intelligence | Address classification, local block list | No indicators or providers | Indicators, feeds, AbuseIPDB and OTX |
| Hunting | Event filters | No query language or correlation | Queries, pivots, leads, saved queries |
| MITRE ATT&CK | None | No mapping | Matrix with coverage and gaps |
| Response | Manual | No playbooks | Five playbooks with approval gates |
| Endpoints | None | No telemetry | Agent heartbeat and host inventory |
| Roles | Admin, analyst, viewer | No analyst tiers | L1, L2 and L3 added; old roles still work |
| Sessions | In memory | Lost on restart | Stored in SQLite, hashed |
| Updates | Page refresh | Not live | Server-Sent Events |

Express, SQLite and plain browser modules were kept. They meet the need at this scale, and no npm dependency was added.
