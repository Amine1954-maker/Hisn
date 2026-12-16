"""Tiny SQLite persistence (stdlib only)."""
import json
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager

_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS domains(
  id TEXT PRIMARY KEY, domain TEXT UNIQUE NOT NULL, token TEXT NOT NULL,
  verified_at REAL, method TEXT, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS scans(
  id TEXT PRIMARY KEY, domain TEXT NOT NULL, status TEXT NOT NULL,
  score INTEGER, result TEXT, error TEXT, created_at REAL NOT NULL, finished_at REAL);
"""


class DB:
    def __init__(self, path: str):
        self.path = path
        with self._conn() as c:
            c.executescript(SCHEMA)

    @contextmanager
    def _conn(self):
        with _lock:
            c = sqlite3.connect(self.path, timeout=10)
            c.row_factory = sqlite3.Row
            try:
                yield c
                c.commit()
            finally:
                c.close()

    # ── domains ──
    def get_or_create_domain(self, domain: str) -> dict:
        with self._conn() as c:
            row = c.execute("SELECT * FROM domains WHERE domain=?", (domain,)).fetchone()
            if row is None:
                did = uuid.uuid4().hex
                token = "hisn-" + uuid.uuid4().hex
                c.execute("INSERT INTO domains(id,domain,token,created_at) VALUES(?,?,?,?)", (did, domain, token, time.time()))
                row = c.execute("SELECT * FROM domains WHERE id=?", (did,)).fetchone()
            return dict(row)

    def get_domain(self, did: str) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM domains WHERE id=?", (did,)).fetchone()
            return dict(row) if row else None

    def mark_verified(self, did: str, method: str):
        with self._conn() as c:
            c.execute("UPDATE domains SET verified_at=?, method=? WHERE id=?", (time.time(), method, did))

    # ── scans ──
    def create_scan(self, domain: str) -> str:
        sid = uuid.uuid4().hex
        with self._conn() as c:
            c.execute("INSERT INTO scans(id,domain,status,created_at) VALUES(?,?,?,?)", (sid, domain, "running", time.time()))
        return sid

    def running_scan(self, domain: str) -> str | None:
        with self._conn() as c:
            row = c.execute("SELECT id FROM scans WHERE domain=? AND status='running' AND created_at>?",
                            (domain, time.time() - 300)).fetchone()
            return row["id"] if row else None

    def finish_scan(self, sid: str, result: dict | None, error: str | None = None):
        with self._conn() as c:
            c.execute("UPDATE scans SET status=?, score=?, result=?, error=?, finished_at=? WHERE id=?",
                      ("error" if error else "done", None if not result else result.get("score"),
                       json.dumps(result) if result else None, error, time.time(), sid))

    def get_scan(self, sid: str) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["result"] = json.loads(d["result"]) if d["result"] else None
        return d
