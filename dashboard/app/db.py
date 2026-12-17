"""SQLite storage. One file, easy to back up. Holds metadata only: no source code, no diffs."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS prs (
  repo TEXT NOT NULL, number INTEGER NOT NULL, title TEXT, author TEXT, state TEXT, draft INTEGER DEFAULT 0,
  head_sha TEXT, url TEXT, updated_at TEXT, PRIMARY KEY (repo, number));
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY, repo TEXT NOT NULL, pr_number INTEGER, name TEXT, head_sha TEXT, event TEXT,
  status TEXT, conclusion TEXT, url TEXT, started_at TEXT, completed_at TEXT, updated_at TEXT);
CREATE INDEX IF NOT EXISTS runs_pr ON runs (repo, pr_number);
CREATE INDEX IF NOT EXISTS runs_status ON runs (status);
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL, name TEXT, status TEXT, conclusion TEXT,
  started_at TEXT, completed_at TEXT, runner_name TEXT, steps_json TEXT);
CREATE INDEX IF NOT EXISTS jobs_run ON jobs (run_id);
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT, repo TEXT NOT NULL, pr_number INTEGER NOT NULL, head_sha TEXT,
  run_id INTEGER, mode TEXT, passed INTEGER, provider TEXT, tokens_in INTEGER DEFAULT 0,
  tokens_out INTEGER DEFAULT 0, dropped INTEGER DEFAULT 0, reasons_json TEXT, created_at TEXT);
CREATE INDEX IF NOT EXISTS reports_pr ON reports (repo, pr_number, id);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT, report_id INTEGER NOT NULL, repo TEXT, pr_number INTEGER,
  fingerprint TEXT, severity TEXT, category TEXT, title TEXT, file TEXT, line INTEGER,
  agents_json TEXT, waived INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS findings_report ON findings (report_id);
CREATE TABLE IF NOT EXISTS progress (
  id INTEGER PRIMARY KEY AUTOINCREMENT, repo TEXT NOT NULL, pr_number INTEGER NOT NULL, head_sha TEXT,
  stage TEXT, detail TEXT, ts TEXT);
CREATE INDEX IF NOT EXISTS progress_pr ON progress (repo, pr_number, id);
CREATE TABLE IF NOT EXISTS deliveries (delivery_id TEXT PRIMARY KEY, ts TEXT);
"""

RANK = {"queued": 0, "waiting": 0, "requested": 0, "pending": 0, "in_progress": 1, "completed": 2}
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class DB:
    def __init__(self, path: str):
        self.path = path
        with self.conn() as c:
            c.executescript(SCHEMA)

    @contextmanager
    def conn(self):
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA busy_timeout=10000")
        try:
            yield c
            c.commit()
        except Exception:
            c.rollback()
            raise
        finally:
            c.close()

    # ------------------------------------------------------------ writes
    def seen_delivery(self, c, delivery_id: str) -> bool:
        if not delivery_id:
            return False
        cur = c.execute("INSERT OR IGNORE INTO deliveries (delivery_id, ts) VALUES (?, ?)", (delivery_id, now()))
        return cur.rowcount == 0

    def upsert_pr(self, c, p: dict) -> None:
        c.execute(
            """INSERT INTO prs (repo, number, title, author, state, draft, head_sha, url, updated_at)
               VALUES (:repo, :number, :title, :author, :state, :draft, :head_sha, :url, :updated_at)
               ON CONFLICT(repo, number) DO UPDATE SET title=:title, author=:author, state=:state, draft=:draft,
               head_sha=:head_sha, url=:url, updated_at=:updated_at""", p)

    def ensure_pr(self, c, repo: str, number: int, sha: str, title: str = "") -> None:
        """If the engine reports before (or without) the GitHub webhook, show a placeholder row. Never overwrites.
        A negative number is a direct push (no pull request): it is stored with state 'push'."""
        push = number < 0
        c.execute(
            """INSERT OR IGNORE INTO prs (repo, number, title, author, state, draft, head_sha, url, updated_at)
               VALUES (?, ?, ?, '', ?, 0, ?, ?, ?)""",
            (repo, number, title or ("(push)" if push else f"(pull request #{number})"), "push" if push else "open", sha,
             f"https://github.com/{repo}/commit/{sha}" if push else f"https://github.com/{repo}/pull/{number}",
             datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")))

    def upsert_run(self, c, r: dict) -> bool:
        """Webhooks can arrive out of order. A run never moves backwards (completed -> in_progress)."""
        row = c.execute("SELECT status FROM runs WHERE id=?", (r["id"],)).fetchone()
        if row and RANK.get(row["status"], 0) > RANK.get(r["status"], 0):
            return False
        c.execute(
            """INSERT INTO runs (id, repo, pr_number, name, head_sha, event, status, conclusion, url, started_at,
               completed_at, updated_at) VALUES (:id, :repo, :pr_number, :name, :head_sha, :event, :status,
               :conclusion, :url, :started_at, :completed_at, :updated_at)
               ON CONFLICT(id) DO UPDATE SET pr_number=COALESCE(:pr_number, pr_number), name=:name, head_sha=:head_sha,
               event=:event, status=:status, conclusion=:conclusion, url=:url, started_at=:started_at,
               completed_at=:completed_at, updated_at=:updated_at""", r)
        return True

    def upsert_job(self, c, j: dict) -> bool:
        row = c.execute("SELECT status FROM jobs WHERE id=?", (j["id"],)).fetchone()
        if row and RANK.get(row["status"], 0) > RANK.get(j["status"], 0):
            return False
        c.execute(
            """INSERT INTO jobs (id, run_id, name, status, conclusion, started_at, completed_at, runner_name, steps_json)
               VALUES (:id, :run_id, :name, :status, :conclusion, :started_at, :completed_at, :runner_name, :steps_json)
               ON CONFLICT(id) DO UPDATE SET name=:name, status=:status, conclusion=:conclusion, started_at=:started_at,
               completed_at=:completed_at, runner_name=:runner_name, steps_json=:steps_json""", j)
        return True

    def pr_for_sha(self, c, repo: str, sha: str):
        row = c.execute("SELECT number FROM prs WHERE repo=? AND head_sha=? ORDER BY updated_at DESC LIMIT 1",
                        (repo, sha)).fetchone()
        return row["number"] if row else None

    def add_progress(self, c, repo, pr, sha, stage, detail) -> None:
        c.execute("INSERT INTO progress (repo, pr_number, head_sha, stage, detail, ts) VALUES (?,?,?,?,?,?)",
                  (repo, pr, sha, stage, detail, now()))

    def add_report(self, c, rep: dict) -> int:
        cur = c.execute(
            """INSERT INTO reports (repo, pr_number, head_sha, run_id, mode, passed, provider, tokens_in, tokens_out,
               dropped, reasons_json, created_at) VALUES (:repo, :pr_number, :head_sha, :run_id, :mode, :passed,
               :provider, :tokens_in, :tokens_out, :dropped, :reasons_json, :created_at)""", rep)
        rid = cur.lastrowid
        for f in rep["findings"]:
            c.execute(
                """INSERT INTO findings (report_id, repo, pr_number, fingerprint, severity, category, title, file, line,
                   agents_json, waived) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (rid, rep["repo"], rep["pr_number"], f["fingerprint"], f["severity"], f["category"], f["title"],
                 f["file"], f["line"], json.dumps(f["agents"]), 1 if f["waived"] else 0))
        return rid

    def purge(self, days: int) -> None:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.conn() as c:
            c.execute("DELETE FROM findings WHERE report_id IN (SELECT id FROM reports WHERE created_at < ?)", (cutoff,))
            c.execute("DELETE FROM reports WHERE created_at < ?", (cutoff,))
            c.execute("DELETE FROM progress WHERE ts < ?", (cutoff,))
            c.execute("DELETE FROM jobs WHERE run_id IN (SELECT id FROM runs WHERE updated_at < ?)", (cutoff,))
            c.execute("DELETE FROM runs WHERE updated_at < ?", (cutoff,))
            c.execute("DELETE FROM prs WHERE state != 'open' AND updated_at < ?", (cutoff,))
            c.execute("DELETE FROM deliveries WHERE ts < ?", (cutoff,))

    # ------------------------------------------------------------ reads
    def latest_report(self, c, repo, pr, sha=None):
        if sha:
            return c.execute("SELECT * FROM reports WHERE repo=? AND pr_number=? AND head_sha=? ORDER BY id DESC LIMIT 1",
                             (repo, pr, sha)).fetchone()
        return c.execute("SELECT * FROM reports WHERE repo=? AND pr_number=? ORDER BY id DESC LIMIT 1",
                         (repo, pr)).fetchone()

    def findings_for(self, c, report_id):
        rows = c.execute("SELECT * FROM findings WHERE report_id=?", (report_id,)).fetchall()
        out = []
        for r in rows:
            out.append({"fingerprint": r["fingerprint"], "severity": r["severity"], "category": r["category"],
                        "title": r["title"], "file": r["file"], "line": r["line"],
                        "agents": json.loads(r["agents_json"] or "[]"), "waived": bool(r["waived"])})
        out.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["file"], f["line"]))
        return out
