'use strict';

const express = require('express');
const { requireAdmin } = require('../middleware/auth');
const { boundedDays } = require('../utils/classify');
const { collectReport } = require('../utils/metrics');
const router = express.Router();
router.use(requireAdmin);

router.get('/', (req, res) => {
  const days = boundedDays(req.query.days);
  const report = collectReport(days);
  const openIncidents = report.incidents.filter((row) => !['resolved', 'closed'].includes(row.status)).length;
  res.json({
    days,
    events: report.events,
    alerts: report.alerts,
    display_bands: report.display_bands,
    incidents: { total: report.incidents.length, open: openIncidents, by_status: report.incident_summary },
    top_sources: report.top_sources,
    top_usernames: report.top_usernames,
    daily_breakdown: report.daily_breakdown,
    recent_alerts: report.alert_rows.slice(0, 20),
    recent_incidents: report.incidents.slice(0, 20),
    generated_at: report.generated_at,
    data_origin: 'local_sqlite'
  });
});

module.exports = router;
