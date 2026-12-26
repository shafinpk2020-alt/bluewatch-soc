'use strict';

// Each tier inherits the one below it. "analyst" is the v2 role and keeps L2-equivalent access.
const L1 = ['alert.triage', 'event.simulate', 'incident.create', 'incident.note'];
const L2 = [...L1, 'incident.manage', 'ioc.manage', 'intel.lookup', 'playbook.run', 'response.block', 'hunt.save'];
const L3 = [...L2, 'incident.assign', 'rule.manage', 'playbook.approve', 'playbook.manage', 'log.ingest', 'feed.sync', 'endpoint.manage', 'audit.read'];
const ADMIN = [...L3, 'user.manage', 'key.manage', 'settings.manage', 'demo.manage'];

const ROLE_PERMISSIONS = { viewer: [], l1_analyst: L1, l2_analyst: L2, analyst: L2, l3_analyst: L3, admin: ADMIN };
const ROLE_LABELS = {
  viewer: 'Viewer', l1_analyst: 'L1 Analyst', l2_analyst: 'L2 Analyst', analyst: 'Analyst (L2 equivalent)', l3_analyst: 'L3 Analyst', admin: 'Administrator'
};
const can = (role, permission) => Boolean(ROLE_PERMISSIONS[role]?.includes(permission));

module.exports = { ROLE_PERMISSIONS, ROLE_LABELS, can };
