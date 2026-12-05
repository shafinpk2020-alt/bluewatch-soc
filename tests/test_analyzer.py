import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from analyzer import detect_incidents, run


def sample_events(minutes, username="learner", source_ip="192.0.2.25", first_id=1):
    start = datetime(2026, 1, 1, 12, 0, 0)
    return [{"event_id": first_id + index, "username": username, "source_ip": source_ip,
             "event_time": start + timedelta(minutes=minute)} for index, minute in enumerate(minutes)]


class AnalyzerTests(unittest.TestCase):
    def test_threshold_inside_window_creates_low_alert(self):
        results = detect_incidents(sample_events([0, 1, 2, 3, 4]), 5, 10)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["severity"], "low")

    def test_separate_bursts_create_separate_incidents(self):
        results = detect_incidents(sample_events([0, 1, 2, 3, 4, 30, 31, 32, 33, 34]), 5, 10)
        self.assertEqual(len(results), 2)
        self.assertNotEqual(results[0]["incident_key"], results[1]["incident_key"])

    def test_three_times_threshold_is_high(self):
        results = detect_incidents(sample_events([0] * 15), 5, 10)
        self.assertEqual(results[0]["severity"], "high")

    def test_chained_overlapping_windows_do_not_accumulate_for_severity(self):
        results = detect_incidents(sample_events([
            0, 1, 2, 3, 4,
            10, 11, 12, 13, 14,
            20, 21, 22, 23, 24,
        ]), 5, 10)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["failure_count"], 15)
        self.assertEqual(results[0]["severity"], "low")

    def test_single_window_crossing_high_threshold_is_high(self):
        results = detect_incidents(sample_events([0] * 15), 5, 10)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["severity"], "high")

    def test_overlapping_qualifying_windows_remain_one_incident(self):
        results = detect_incidents(sample_events([0, 1, 2, 3, 4, 5]), 5, 10)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["first_event_id"], 1)
        self.assertEqual(results[0]["last_event_id"], 6)
        self.assertEqual(results[0]["failure_count"], 6)

    def test_exact_window_start_and_end_are_included(self):
        results = detect_incidents(sample_events([0, 10, 10]), 3, 10)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["first_seen_utc"], datetime(2026, 1, 1, 12, 0))
        self.assertEqual(results[0]["last_seen_utc"], datetime(2026, 1, 1, 12, 10))

    def test_event_just_outside_window_is_excluded(self):
        results = detect_incidents(sample_events([0, 10.000001, 10.000002]), 3, 10)
        self.assertEqual(results, [])

    def test_events_for_different_users_do_not_combine(self):
        rows = sample_events([0, 1, 2], username="one") + sample_events([0, 1, 2], username="two", first_id=10)
        self.assertEqual(detect_incidents(rows, 5, 10), [])

    def test_extended_burst_uses_same_deduplication_key(self):
        first = detect_incidents(sample_events([0, 1, 2, 3, 4]), 5, 10)[0]
        later = detect_incidents(sample_events([0, 1, 2, 3, 4, 5]), 5, 10)[0]
        self.assertEqual(first["incident_key"], later["incident_key"])

    def test_sqlite_run_creates_or_updates_alerts_and_last_run_setting(self):
        with tempfile.TemporaryDirectory() as temp:
            database = Path(temp) / "demo.sqlite"
            connection = sqlite3.connect(database)
            connection.executescript("""
                CREATE TABLE system_settings(setting_key TEXT PRIMARY KEY, setting_value TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT (datetime('now')));
                CREATE TABLE login_events(event_id INTEGER PRIMARY KEY, username TEXT, source_ip TEXT, outcome TEXT, event_time TEXT);
                CREATE TABLE alerts(alert_id INTEGER PRIMARY KEY, incident_key TEXT UNIQUE, username TEXT, source_ip TEXT, first_event_id INTEGER,
                    last_event_id INTEGER, first_seen_utc TEXT, last_seen_utc TEXT, failure_count INTEGER, severity TEXT, status TEXT,
                    created_at TEXT, updated_at TEXT, resolved_at TEXT, resolved_by INTEGER, resolution_note TEXT);
                INSERT INTO system_settings VALUES('failure_threshold','3',datetime('now'));
                INSERT INTO system_settings VALUES('window_minutes','10',datetime('now'));
            """)
            now = datetime.now(timezone.utc).replace(tzinfo=None)
            connection.executemany("INSERT INTO login_events VALUES(?,?,?,?,?)", [
                (i, "learner", "192.0.2.25", "failure", (now + timedelta(minutes=i)).strftime("%Y-%m-%d %H:%M:%S"))
                for i in range(1, 4)
            ])
            connection.commit()
            connection.close()
            result = run(database)
            self.assertEqual(result, (1, 3, 10))
            connection = sqlite3.connect(database)
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 1)
            self.assertTrue(connection.execute("SELECT setting_value FROM system_settings WHERE setting_key='last_analyzer_run_utc'").fetchone()[0])
            connection.close()


if __name__ == "__main__":
    unittest.main()
