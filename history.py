"""Scan history in SQLite (Python standard library, no server needed).

Settings (environment variables):
    HISTORY_ENABLED=1                 set 0 to stop saving scans
    PHISHING_APP_DB=data/scans.db     database file
    HISTORY_RETENTION_DAYS=90         older scans are deleted automatically (0 = keep forever)

Privacy: uploaded logo images are never stored, page snapshots are trimmed, and stored message
text is capped at 2,000 characters.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent
KINDS = {
    "link": "Link check",
    "email": "Email check",
    "full": "Combined scan",
    "url": "URL check",
    "live": "Live website analysis",
    "text": "Message check",
    "logo": "Logo check",
}
_MAX_MESSAGE_CHARS = 2000
_MAX_PAGE_TEXT_CHARS = 1500
_init_lock = threading.Lock()
_initialized: set = set()


def enabled() -> bool:
    return os.environ.get("HISTORY_ENABLED", "1").strip().lower() not in ("0", "false", "no", "off")


def db_path() -> Path:
    configured = os.environ.get("PHISHING_APP_DB", "").strip()
    path = Path(configured) if configured else PROJECT_ROOT / "data" / "scans.db"
    return path if path.is_absolute() else PROJECT_ROOT / path


def _retention_days() -> int:
    try:
        return max(0, int(os.environ.get("HISTORY_RETENTION_DAYS", "90")))
    except ValueError:
        return 90


@contextmanager
def _connect() -> Iterator[sqlite3.Connection]:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(path), timeout=10)
    connection.row_factory = sqlite3.Row
    try:
        key = str(path)
        if key not in _initialized:
            with _init_lock:
                if key not in _initialized:
                    connection.execute("PRAGMA journal_mode=WAL")
                    connection.execute(
                        """CREATE TABLE IF NOT EXISTS scans (
                            id TEXT PRIMARY KEY,
                            created_at TEXT NOT NULL,
                            kind TEXT NOT NULL,
                            source TEXT NOT NULL,
                            target TEXT NOT NULL,
                            level TEXT,
                            label TEXT NOT NULL,
                            inputs TEXT NOT NULL,
                            summary TEXT NOT NULL,
                            details TEXT NOT NULL
                        )"""
                    )
                    connection.execute("CREATE INDEX IF NOT EXISTS scans_created ON scans (created_at)")
                    connection.execute(
                        """CREATE TABLE IF NOT EXISTS feedback (
                            scan_id TEXT PRIMARY KEY,
                            verdict TEXT NOT NULL,
                            created_at TEXT NOT NULL
                        )"""
                    )
                    connection.commit()
                    _initialized.add(key)
        yield connection
        connection.commit()
    finally:
        connection.close()


def _sanitize(value):
    """Drop embedded images and trim page text before storing."""
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if key == "image_data_uri":
                continue
            if key == "page_text" and isinstance(item, str):
                item = item[:_MAX_PAGE_TEXT_CHARS]
            cleaned[key] = _sanitize(item)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_sanitize(item) for item in value]
    if isinstance(value, str) and value.startswith("data:image/"):
        return None  # logos are shown on the result page but never stored
    return value


def _target(inputs: Dict) -> str:
    if inputs.get("url"):
        return str(inputs["url"])[:300]
    if inputs.get("message"):
        text = " ".join(str(inputs["message"]).split())
        return (text[:117] + "...") if len(text) > 120 else text
    if inputs.get("image_name"):
        return "Image: " + str(inputs["image_name"])[:200]
    return "(no input)"


def record(kind: str, source: str, inputs: Dict, summary: Dict, details: Optional[Dict] = None) -> Optional[str]:
    """Save a scan; returns its id, or None when history is disabled or saving failed."""
    if not enabled():
        return None
    stored_inputs = dict(inputs)
    if stored_inputs.get("message"):
        stored_inputs["message"] = str(stored_inputs["message"])[:_MAX_MESSAGE_CHARS]
    scan_id = uuid.uuid4().hex
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    summary_to_store = {key: value for key, value in summary.items() if key != "details"}
    try:
        with _connect() as connection:
            connection.execute(
                "INSERT INTO scans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    scan_id, created_at, kind, source[:100], _target(stored_inputs),
                    summary.get("overall_level"), summary.get("overall_label", ""),
                    json.dumps(stored_inputs, default=str),
                    json.dumps(_sanitize(summary_to_store), default=str),
                    json.dumps(_sanitize(details or {}), default=str),
                ),
            )
            days = _retention_days()
            if days:
                cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
                connection.execute("DELETE FROM feedback WHERE scan_id IN (SELECT id FROM scans WHERE created_at < ?)", (cutoff,))
                connection.execute("DELETE FROM scans WHERE created_at < ?", (cutoff,))
    except (sqlite3.Error, OSError) as error:
        logger.warning("Could not save the scan to history: %s", error)
        return None
    return scan_id


_SELECT = "SELECT scans.*, feedback.verdict AS feedback FROM scans LEFT JOIN feedback ON feedback.scan_id = scans.id"
FEEDBACK_VALUES = ("correct", "wrong")


def set_feedback(scan_id: str, verdict: str) -> bool:
    """Record whether the user thinks the result was right. Returns False for an unknown scan."""
    if verdict not in FEEDBACK_VALUES:
        return False
    try:
        with _connect() as connection:
            if connection.execute("SELECT 1 FROM scans WHERE id = ?", (scan_id,)).fetchone() is None:
                return False
            connection.execute("INSERT OR REPLACE INTO feedback VALUES (?, ?, ?)",
                               (scan_id, verdict, datetime.now(timezone.utc).isoformat(timespec="seconds")))
    except (sqlite3.Error, OSError):
        return False
    return True


def feedback_counts() -> Dict[str, int]:
    try:
        with _connect() as connection:
            rows = connection.execute("SELECT verdict, COUNT(*) FROM feedback GROUP BY verdict").fetchall()
    except (sqlite3.Error, OSError):
        return {"correct": 0, "wrong": 0}
    counts = {"correct": 0, "wrong": 0}
    counts.update({verdict: count for verdict, count in rows if verdict in counts})
    return counts


def _row_to_dict(row: sqlite3.Row, full: bool) -> Dict:
    item = {
        "id": row["id"],
        "created_at": row["created_at"],
        "kind": row["kind"],
        "kind_label": KINDS.get(row["kind"], row["kind"]),
        "source": row["source"],
        "target": row["target"],
        "level": row["level"],
        "label": row["label"],
        "feedback": row["feedback"] if "feedback" in row.keys() else None,
    }
    try:
        item["score"] = json.loads(row["summary"]).get("score")
    except (ValueError, TypeError, AttributeError):
        item["score"] = None
    if full:
        item["inputs"] = json.loads(row["inputs"])
        item["summary"] = json.loads(row["summary"])
        item["details"] = json.loads(row["details"])
    return item


def get(scan_id: str) -> Optional[Dict]:
    if not scan_id or len(scan_id) != 32 or any(char not in "0123456789abcdef" for char in scan_id):
        return None
    try:
        with _connect() as connection:
            row = connection.execute(_SELECT + " WHERE id = ?", (scan_id,)).fetchone()
    except (sqlite3.Error, OSError):
        return None
    return _row_to_dict(row, full=True) if row else None


def search(kind: str = "", level: str = "", query: str = "", limit: int = 50, offset: int = 0) -> Tuple[List[Dict], int]:
    clauses, params = [], []
    if kind in KINDS:
        clauses.append("kind = ?")
        params.append(kind)
    if level in ("high", "elevated", "low"):
        clauses.append("level = ?")
        params.append(level)
    if query:
        clauses.append("target LIKE ? ESCAPE '\\'")
        escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        params.append("%" + escaped[:200] + "%")
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    limit = max(1, min(int(limit), 200))
    offset = max(0, int(offset))
    try:
        with _connect() as connection:
            total = connection.execute("SELECT COUNT(*) FROM scans " + where, params).fetchone()[0]
            rows = connection.execute(
                _SELECT + " " + where + " ORDER BY created_at DESC, scans.rowid DESC LIMIT ? OFFSET ?",
                params + [limit, offset],
            ).fetchall()
    except (sqlite3.Error, OSError):
        return [], 0
    return [_row_to_dict(row, full=False) for row in rows], total


def stats() -> Dict[str, int]:
    try:
        with _connect() as connection:
            rows = connection.execute("SELECT level, COUNT(*) FROM scans GROUP BY level").fetchall()
    except (sqlite3.Error, OSError):
        return {"total": 0, "high": 0, "elevated": 0, "low": 0}
    counts = {"high": 0, "elevated": 0, "low": 0}
    for level, count in rows:
        if level in counts:
            counts[level] = count
    counts["total"] = sum(count for _, count in rows)
    return counts


def dashboard(days: int = 7) -> Dict[str, object]:
    """Counts for the home dashboard: totals per level over the last `days` days, and per day."""
    today = datetime.now(timezone.utc).date()
    first_day = today - timedelta(days=days - 1)
    since = datetime(first_day.year, first_day.month, first_day.day, tzinfo=timezone.utc).isoformat(timespec="seconds")
    empty = {"days": days, "total": 0, "high": 0, "elevated": 0, "low": 0, "daily": [], "all_time": 0}
    try:
        with _connect() as connection:
            rows = connection.execute(
                "SELECT substr(created_at, 1, 10) AS day, level, COUNT(*) FROM scans WHERE created_at >= ? "
                "GROUP BY day, level", (since,)
            ).fetchall()
            all_time = connection.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    except (sqlite3.Error, OSError):
        return empty
    per_day = {(first_day + timedelta(days=offset)).isoformat(): {"high": 0, "elevated": 0, "low": 0, "total": 0}
               for offset in range(days)}
    result = dict(empty, all_time=all_time)
    for day, level, count in rows:
        bucket = per_day.get(day)
        if bucket is None:
            continue
        bucket["total"] += count
        if level in ("high", "elevated", "low"):
            bucket[level] += count
            result[level] += count
        result["total"] += count
    peak = max([bucket["total"] for bucket in per_day.values()] + [1])
    result["daily"] = [dict(bucket, day=day, height=round(100 * bucket["total"] / peak)) for day, bucket in per_day.items()]
    return result


def export_rows(limit: int = 5000) -> List[Dict]:
    """Saved scans for a CSV download, newest first."""
    try:
        with _connect() as connection:
            rows = connection.execute(
                _SELECT + " ORDER BY created_at DESC, scans.rowid DESC LIMIT ?", (max(1, min(limit, 20000)),)
            ).fetchall()
    except (sqlite3.Error, OSError):
        return []
    return [_row_to_dict(row, full=False) for row in rows]


def delete(scan_id: str) -> bool:
    try:
        with _connect() as connection:
            connection.execute("DELETE FROM feedback WHERE scan_id = ?", (scan_id,))
            return connection.execute("DELETE FROM scans WHERE id = ?", (scan_id,)).rowcount > 0
    except (sqlite3.Error, OSError):
        return False


def clear() -> int:
    try:
        with _connect() as connection:
            connection.execute("DELETE FROM feedback")
            return connection.execute("DELETE FROM scans").rowcount
    except (sqlite3.Error, OSError):
        return 0
