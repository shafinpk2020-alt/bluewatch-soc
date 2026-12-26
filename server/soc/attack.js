'use strict';

const db = require('../db');
const catalogue = require('../data/attack.json');
const { listRules } = require('./engine');

// Short descriptions written for BlueWatch, covering the techniques its rules map to. Everything else links to attack.mitre.org.
const DESCRIPTIONS = {
  T1110: 'Guessing or testing credentials until one works.', 'T1110.001': 'Trying many passwords against the same account.', 'T1110.003': 'Trying a few common passwords across many accounts to avoid lockouts.',
  T1078: 'Using real credentials that were stolen, guessed or left active.', T1098: 'Changing an account, its keys or its groups to keep or extend access.', 'T1098.004': 'Adding an SSH key so the attacker can sign in again.',
  'T1548.003': 'Abusing sudo rights or cached sudo credentials to run commands as root.', T1046: 'Probing hosts to learn which services are listening.', T1595: 'Scanning a target from outside before an attack.', 'T1595.003': 'Requesting many guessed paths to find hidden content.',
  T1059: 'Running commands through a shell or script interpreter.', 'T1059.001': 'Running commands or payloads through PowerShell.', T1218: 'Running code through trusted, signed system programs.', T1105: 'Copying tools from an outside system into the network.',
  'T1204.002': 'Relying on a user to open a malicious file.', 'T1003.001': 'Reading credentials from the memory of the LSASS process.', T1048: 'Sending data out over a channel other than the main command channel.', T1571: 'Using a port that does not match the usual protocol.',
  T1071: 'Hiding command traffic inside common application protocols.', T1486: 'Encrypting files to disrupt the victim or demand payment.', T1490: 'Deleting backups and recovery options.', 'T1565.001': 'Altering stored data or configuration.',
  T1190: 'Exploiting a weakness in an internet-facing application.', T1685: 'Turning off or changing security tools.', 'T1685.005': 'Clearing Windows event logs to remove evidence.', T1136: 'Creating an account to keep access.', 'T1543.003': 'Installing or changing a Windows service so code runs again.', 'T1053.005': 'Using a Windows scheduled task to run code.'
};
const byId = new Map(catalogue.techniques.map((t) => [t.id, t]));
const url = (id) => `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;

function coverage(days = 30) {
  const rules = listRules();
  const alerts = db.prepare(`SELECT t.value technique, COUNT(*) total, SUM(d.status<>'closed') open FROM detection_alerts d, json_each(d.techniques) t WHERE d.detected_at>=datetime('now', ?) GROUP BY t.value`).all(`-${days} days`);
  const counts = new Map(alerts.map((a) => [a.technique, a]));
  const mapped = new Map();
  for (const rule of rules) for (const id of rule.techniques) { if (!mapped.has(id)) mapped.set(id, []); mapped.get(id).push({ rule_id: rule.rule_id, name: rule.name, enabled: rule.enabled }); }
  const describe = (t) => {
    const own = mapped.get(t.id) || [];
    return { id: t.id, name: t.name, tactics: t.tactics, url: url(t.id), description: DESCRIPTIONS[t.id] || null, rules: own, status: own.some((r) => r.enabled) ? 'covered' : own.length ? 'disabled' : 'gap', alerts: counts.get(t.id)?.total || 0, open_alerts: counts.get(t.id)?.open || 0 };
  };
  const parents = catalogue.techniques.filter((t) => !t.id.includes('.')).map((t) => {
    const subs = catalogue.techniques.filter((s) => s.id.startsWith(`${t.id}.`)).map(describe);
    const self = describe(t);
    const status = self.status === 'covered' || subs.some((s) => s.status === 'covered') ? 'covered' : self.status === 'disabled' || subs.some((s) => s.status === 'disabled') ? 'disabled' : 'gap';
    return { ...self, status, partial: status === 'covered' && self.status !== 'covered', sub_total: subs.length, subs: subs.filter((s) => s.status !== 'gap'), alerts: self.alerts + subs.reduce((n, s) => n + s.alerts, 0) };
  });
  const tactics = catalogue.tactics.map((t) => { const list = parents.filter((p) => p.tactics.includes(t.key)); return { ...t, total: list.length, covered: list.filter((p) => p.status === 'covered').length }; });
  return { version: catalogue.version, source: catalogue.source, notice: catalogue.notice, days, tactics, techniques: parents,
    totals: { techniques: parents.length, covered: parents.filter((p) => p.status === 'covered').length, disabled: parents.filter((p) => p.status === 'disabled').length },
    note: 'Covered means at least one enabled rule looks for one behaviour of the technique. It does not mean every variant would be detected.' };
}
const nameOf = (id) => ({ id, name: byId.get(id)?.name || id, tactics: byId.get(id)?.tactics || [], url: url(id), description: DESCRIPTIONS[id] || null });
module.exports = { coverage, nameOf, catalogue };
