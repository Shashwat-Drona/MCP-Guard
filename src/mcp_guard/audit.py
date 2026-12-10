"""SQLite admission ledger shared with the operator CLI."""

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    stopped_at TEXT,
    closed_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS calls (
    id INTEGER PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id),
    sequence INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    tool TEXT NOT NULL,
    arguments TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('allow', 'flag', 'block')),
    rule TEXT NOT NULL,
    reason TEXT NOT NULL,
    detector TEXT,
    score REAL,
    matches INTEGER,
    gateway_ms REAL NOT NULL,
    upstream_ms REAL,
    outcome TEXT NOT NULL,
    UNIQUE(session_id, sequence)
);
"""


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Audit:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL").fetchone()
            db.executescript(SCHEMA)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            with db:
                yield db
        finally:
            db.close()

    def start(self):
        session = uuid4().hex
        with self.connect() as db:
            db.execute("INSERT INTO sessions(id, started_at) VALUES (?, ?)", (session, utc_now()))
        return session

    def close(self, session):
        with self.connect() as db:
            db.execute("UPDATE sessions SET closed_at = ? WHERE id = ?", (utc_now(), session))

    def stop(self, session):
        with self.connect() as db:
            changed = db.execute(
                """UPDATE sessions SET stopped_at = COALESCE(stopped_at, ?)
                WHERE id = ? AND closed_at IS NULL""",
                (utc_now(), session),
            )
            return changed.rowcount == 1

    def session_restriction(self, db, session, budget):
        row = db.execute("SELECT * FROM sessions WHERE id = ?", (session,)).fetchone()
        if row["stopped_at"] or row["closed_at"]:
            return row["attempts"], ("session.stopped", "Session has been stopped")
        if row["attempts"] >= budget:
            return row["attempts"], ("session.budget", "Session call budget exhausted")
        return row["attempts"], None

    def restriction(self, session, budget):
        with self.connect() as db:
            _, restriction = self.session_restriction(db, session, budget)
            return restriction

    def admit(self, session, budget, timestamp, tool, arguments, decision, rule, reason, signal, ms):
        """Recheck operator state and persist the effective decision atomically."""
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            attempts, restriction = self.session_restriction(db, session, budget)
            if restriction:
                decision, (rule, reason), signal = "block", restriction, None
            sequence = attempts + 1
            db.execute("UPDATE sessions SET attempts = ? WHERE id = ?", (sequence, session))
            row = db.execute(
                """INSERT INTO calls(
                    session_id, sequence, timestamp, tool, arguments, decision, rule,
                    reason, detector, score, matches, gateway_ms, outcome
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    session, sequence, timestamp, tool, json.dumps(arguments), decision, rule, reason,
                    signal.detector if signal else None, signal.score if signal else None,
                    signal.matches if signal else None, ms, "blocked" if decision == "block" else "pending",
                ),
            )
            return row.lastrowid, decision, rule, reason

    def finish(self, call_id, gateway_ms, upstream_ms, outcome):
        with self.connect() as db:
            db.execute(
                "UPDATE calls SET gateway_ms = ?, upstream_ms = ?, outcome = ? WHERE id = ?",
                (gateway_ms, upstream_ms, outcome, call_id),
            )

    def sessions(self):
        with self.connect() as db:
            return [dict(row) for row in db.execute("SELECT * FROM sessions ORDER BY rowid DESC")]

    def calls(self, session, decision=None):
        with self.connect() as db:
            rows = db.execute(
                """SELECT * FROM calls WHERE session_id = ?
                AND (? IS NULL OR decision = ?) ORDER BY sequence""",
                (session, decision, decision),
            )
            return [dict(row) for row in rows]
