"""Analyze only login events stored in this local BlueWatch SQLite demo."""

import argparse
import hashlib
import os
import sqlite3
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _as_datetime(value):
    if isinstance(value, datetime):
        return value.replace(tzinfo=None) if value.tzinfo else value
    return datetime.fromisoformat(str(value).replace("Z", "+00:00")).replace(tzinfo=None)


def detect_incidents(events, threshold, window_minutes):
    """Group overlapping sliding-window bursts by demo username and source IP."""
    grouped = defaultdict(list)
    for event in events:
        normalized = dict(event)
        normalized["event_time"] = _as_datetime(event["event_time"])
        grouped[(str(event["username"]), str(event["source_ip"]))].append(normalized)

    found = []
    window = timedelta(minutes=int(window_minutes))
    for (username, source_ip), rows in grouped.items():
        rows.sort(key=lambda row: (row["event_time"], int(row["event_id"])))
        left = 0
        bursts = []
        for right, row in enumerate(rows):
            while left < right and row["event_time"] - rows[left]["event_time"] > window:
                left += 1
            window_count = right - left + 1
            if window_count < int(threshold):
                continue
            if bursts and left <= bursts[-1]["end"]:
                bursts[-1]["end"] = right
                bursts[-1]["max_window_count"] = max(bursts[-1]["max_window_count"], window_count)
            else:
                bursts.append({"start": left, "end": right, "max_window_count": window_count})

        for burst in bursts:
            first, last = rows[burst["start"]], rows[burst["end"]]
            count = burst["end"] - burst["start"] + 1
            peak_count = burst["max_window_count"]
            severity = "high" if peak_count >= threshold * 3 else "medium" if peak_count >= threshold * 2 else "low"
            identity = "|".join((username, source_ip, str(first["event_id"])))
            found.append({
                "incident_key": hashlib.sha256(identity.encode("utf-8")).hexdigest(),
                "username": username,
                "source_ip": source_ip,
                "first_event_id": int(first["event_id"]),
                "last_event_id": int(last["event_id"]),
                "first_seen_utc": first["event_time"],
                "last_seen_utc": last["event_time"],
                "failure_count": count,
                "severity": severity,
            })
    found.sort(key=lambda item: (item["first_seen_utc"], item["username"], item["source_ip"]))
    return found


def bounded_setting(value, fallback, minimum, maximum):
    try:
        number = int(value)
    except (TypeError, ValueError):
        return fallback
    return number if minimum <= number <= maximum else fallback


def database_path(override=None):
    if override:
        candidate = Path(override)
    else:
        raw = os.environ.get("DB_FILE", "")
        env_path = ROOT / ".env"
        if not raw and env_path.exists():
            for line in env_path.read_text(encoding="utf-8").splitlines():
                if line.strip().startswith("DB_FILE="):
                    raw = line.split("=", 1)[1].strip().strip('"\'')
                    break
        candidate = Path(raw) if raw else Path("data/bluewatch.sqlite")
    return candidate if candidate.is_absolute() else ROOT / candidate


def _sql_time(value):
    return _as_datetime(value).strftime("%Y-%m-%d %H:%M:%S")


def run(db_file, threshold_override=None, window_override=None):
    db_file = Path(db_file)
    if not db_file.exists():
        raise RuntimeError("BlueWatch database is missing. Run 'npm run seed' first.")
    connection = sqlite3.connect(db_file, timeout=5)
    connection.row_factory = sqlite3.Row
    try:
        saved_rows = connection.execute(
            "SELECT setting_key,setting_value FROM system_settings WHERE setting_key IN ('failure_threshold','window_minutes')"
        ).fetchall()
        saved = {row["setting_key"]: row["setting_value"] for row in saved_rows}
        threshold = threshold_override if threshold_override is not None else bounded_setting(saved.get("failure_threshold"), 5, 3, 100)
        minutes = window_override if window_override is not None else bounded_setting(saved.get("window_minutes"), 10, 1, 120)
        rows = connection.execute(
            "SELECT event_id,username,source_ip,event_time FROM login_events "
            "WHERE outcome='failure' AND event_time >= datetime('now','-1 day') ORDER BY event_time,event_id"
        ).fetchall()
        incidents = detect_incidents(rows, threshold, minutes)
        with connection:
            for incident in incidents:
                connection.execute(
                    """INSERT INTO alerts (incident_key,username,source_ip,first_event_id,last_event_id,first_seen_utc,
                       last_seen_utc,failure_count,severity,status,created_at,updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,'new',datetime('now'),datetime('now'))
                       ON CONFLICT(incident_key) DO UPDATE SET last_event_id=excluded.last_event_id,
                       last_seen_utc=excluded.last_seen_utc,failure_count=excluded.failure_count,
                       severity=excluded.severity,updated_at=datetime('now')""",
                    (incident["incident_key"], incident["username"], incident["source_ip"],
                     incident["first_event_id"], incident["last_event_id"], _sql_time(incident["first_seen_utc"]),
                     _sql_time(incident["last_seen_utc"]), incident["failure_count"], incident["severity"]),
                )
            connection.execute(
                "INSERT INTO system_settings (setting_key,setting_value,updated_at) VALUES ('last_analyzer_run_utc',?,datetime('now')) "
                "ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_at=datetime('now')",
                (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),),
            )
        return len(incidents), threshold, minutes
    finally:
        connection.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Analyze BlueWatch's local demo login events.")
    parser.add_argument("--db", help="SQLite database file (defaults to DB_FILE in .env)")
    parser.add_argument("--threshold", type=int, help="Override the saved threshold (3-100)")
    parser.add_argument("--window-minutes", type=int, help="Override the saved window (1-120)")
    args = parser.parse_args(argv)
    if args.threshold is not None and not 3 <= args.threshold <= 100:
        parser.error("--threshold must be between 3 and 100")
    if args.window_minutes is not None and not 1 <= args.window_minutes <= 120:
        parser.error("--window-minutes must be between 1 and 120")
    try:
        count, threshold, minutes = run(database_path(args.db), args.threshold, args.window_minutes)
        print(f"Analysis complete: {count} incident(s), {threshold} failures within {minutes} minutes.")
        print("Open the BlueWatch dashboard to review alerts.")
        return 0
    except Exception as error:
        print(f"Analysis could not complete: {error}", file=sys.stderr)
        print("Check the SQLite database file and run 'npm run seed' if this is a new setup.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
