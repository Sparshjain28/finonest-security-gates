"""Finonest Security Gate dashboard: a read-only live view of what the gate is doing.

Two feeds fill it:
  1. GitHub webhooks (signed by GitHub): pull requests, workflow runs, jobs and their steps.
     These are the trusted facts about what ran and what passed.
  2. The gate engine (bearer token): progress while the AI reviewers run, and the finding list.
     These are reports. Merge blocking stays in GitHub (required checks); this page never decides.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, StreamingResponse
from pydantic import BaseModel, Field, field_validator

from . import auth
from .config import Settings
from .db import DB, SEV_ORDER
from .events import Broadcaster

STATIC = Path(__file__).parent / "static"
STATIC_FILES = {"app.js": "text/javascript", "app.css": "text/css", "logo.svg": "image/svg+xml"}
MAX_WEBHOOK_BYTES = 2_000_000
ACTIVE = ("queued", "in_progress", "waiting", "requested", "pending")
STALE_AFTER = timedelta(hours=7)  # a run with no update for this long is treated as lost, not live
REPO_RE = r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$"
SHA_RE = r"^[0-9a-fA-F]{7,64}$"


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _cutoff(delta: timedelta) -> str:
    return _iso(datetime.now(timezone.utc) - delta)


# ------------------------------------------------------------------ ingest models (strict, size-capped)
def _pr_number_ok(v: int) -> int:
    if v == 0:
        raise ValueError("pr must be a pull request number, or a negative push key")
    return v


class ProgressIn(BaseModel):
    repo: str = Field(pattern=REPO_RE)
    pr: int = Field(ge=-2_147_483_647, le=2_147_483_647)  # negative = a direct push, no pull request
    head_sha: str = Field(pattern=SHA_RE)
    title: str = Field(default="", max_length=200)
    _pr_ok = field_validator("pr")(_pr_number_ok)
    stage: str = Field(max_length=80)
    detail: str = Field(default="", max_length=300)


class FindingIn(BaseModel):
    fingerprint: str = Field(max_length=64)
    severity: Literal["Critical", "High", "Medium", "Low"]
    category: str = Field(max_length=80)
    title: str = Field(max_length=300)
    file: str = Field(max_length=300)
    line: int = Field(ge=0)
    agents: list[str] = Field(default_factory=list, max_length=10)
    waived: bool = False


class ReportIn(BaseModel):
    repo: str = Field(pattern=REPO_RE)
    pr: int = Field(ge=-2_147_483_647, le=2_147_483_647)
    head_sha: str = Field(pattern=SHA_RE)
    title: str = Field(default="", max_length=200)
    _pr_ok = field_validator("pr")(_pr_number_ok)
    run_id: int | None = None
    mode: Literal["shadow", "enforce"]
    passed: bool
    reasons: list[str] = Field(default_factory=list, max_length=20)
    provider: str = Field(default="", max_length=20)
    tokens_in: int = Field(default=0, ge=0)
    tokens_out: int = Field(default=0, ge=0)
    dropped: int = Field(default=0, ge=0)
    findings: list[FindingIn] = Field(default_factory=list, max_length=200)


# ------------------------------------------------------------------ webhook handling
def _pr_state(pr: dict) -> str:
    if pr.get("merged"):
        return "merged"
    return "closed" if pr.get("state") == "closed" else "open"


def handle_event(db: DB, event: str, delivery: str, p: dict):
    """Returns (result, change) where change is None or a small dict for the live stream."""
    repo = (p.get("repository") or {}).get("full_name")
    with db.conn() as c:
        if db.seen_delivery(c, delivery):
            return "duplicate", None
        if event == "ping":
            return "pong", None
        if not repo:
            return "ignored", None

        if event == "pull_request" and p.get("pull_request"):
            pr = p["pull_request"]
            db.upsert_pr(c, {
                "repo": repo, "number": pr["number"], "title": (pr.get("title") or "")[:300],
                "author": (pr.get("user") or {}).get("login", ""), "state": _pr_state(pr),
                "draft": 1 if pr.get("draft") else 0, "head_sha": (pr.get("head") or {}).get("sha", ""),
                "url": pr.get("html_url", ""), "updated_at": pr.get("updated_at") or ""})
            return "stored", {"type": "pr", "repo": repo, "pr": pr["number"]}

        if event == "workflow_run" and p.get("workflow_run"):
            wr = p["workflow_run"]
            pulls = wr.get("pull_requests") or []
            pr_number = pulls[0]["number"] if pulls else db.pr_for_sha(c, repo, wr.get("head_sha", ""))
            ok = db.upsert_run(c, {
                "id": wr["id"], "repo": repo, "pr_number": pr_number, "name": (wr.get("name") or "")[:200],
                "head_sha": wr.get("head_sha", ""), "event": wr.get("event", ""), "status": wr.get("status", ""),
                "conclusion": wr.get("conclusion"), "url": wr.get("html_url", ""),
                "started_at": wr.get("run_started_at"),
                "completed_at": wr.get("updated_at") if wr.get("status") == "completed" else None,
                "updated_at": wr.get("updated_at") or ""})
            return ("stored" if ok else "stale"), ({"type": "run", "repo": repo, "pr": pr_number} if ok else None)

        if event == "workflow_job" and p.get("workflow_job"):
            j = p["workflow_job"]
            steps = [{"name": (s.get("name") or "")[:120], "status": s.get("status"),
                      "conclusion": s.get("conclusion"), "number": s.get("number")} for s in (j.get("steps") or [])]
            ok = db.upsert_job(c, {
                "id": j["id"], "run_id": j["run_id"], "name": (j.get("name") or "")[:200],
                "status": j.get("status", ""), "conclusion": j.get("conclusion"),
                "started_at": j.get("started_at"), "completed_at": j.get("completed_at"),
                "runner_name": (j.get("runner_name") or "")[:100], "steps_json": json.dumps(steps)})
            return ("stored" if ok else "stale"), ({"type": "job", "repo": repo} if ok else None)
    return "ignored", None


# ------------------------------------------------------------------ read models
def _gate_for(db: DB, c, pr) -> dict:
    sha = pr["head_sha"]
    active = c.execute(
        f"SELECT 1 FROM runs WHERE repo=? AND head_sha=? AND status IN ({','.join('?' * len(ACTIVE))}) "
        "AND updated_at > ? LIMIT 1", (pr["repo"], sha, *ACTIVE, _cutoff(STALE_AFTER))).fetchone()
    rep = db.latest_report(c, pr["repo"], pr["number"], sha)
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    mode = None
    if rep:
        mode = rep["mode"]
        for f in db.findings_for(c, rep["id"]):
            if not f["waived"]:
                counts[f["severity"]] += 1
    if active:
        status = "running"
    elif not rep:
        status = "waiting"
    elif not rep["passed"]:
        status = "blocked"
    elif mode == "shadow" and counts["Critical"] + counts["High"] > 0:
        status = "would-block"
    elif sum(counts.values()) > 0:
        status = "findings"
    else:
        status = "passed"
    return {"status": status, "mode": mode, "counts": counts, "report_id": rep["id"] if rep else None}


def _run_with_jobs(c, run) -> dict:
    jobs = []
    for j in c.execute("SELECT * FROM jobs WHERE run_id=? ORDER BY id", (run["id"],)).fetchall():
        jobs.append({"id": j["id"], "name": j["name"], "status": j["status"], "conclusion": j["conclusion"],
                     "started_at": j["started_at"], "completed_at": j["completed_at"],
                     "runner": j["runner_name"], "steps": json.loads(j["steps_json"] or "[]")})
    return {"id": run["id"], "repo": run["repo"], "pr": run["pr_number"], "name": run["name"],
            "status": run["status"], "conclusion": run["conclusion"], "url": run["url"],
            "started_at": run["started_at"], "head_sha": run["head_sha"], "jobs": jobs}


def _progress(c, repo, pr, limit=40) -> list:
    rows = c.execute("SELECT stage, detail, ts, head_sha FROM progress WHERE repo=? AND pr_number=? "
                     "ORDER BY id DESC LIMIT ?", (repo, pr, limit)).fetchall()
    return [dict(r) for r in reversed(rows)]


AGENT_LABELS = {"senior_reviewer": "Senior Reviewer", "security_tester": "Security Tester",
                "dpdp_privacy": "Privacy Officer", "fintech_domain": "Fintech Expert"}
TEAM_WINDOW = timedelta(hours=6)


def build_team(db: DB, limit: int = 2) -> list:
    """The AI reviewers as a small team: what each one is doing in the newest review sessions.
    A session is one commit of one pull request (or push). Built from the engine's progress feed only."""
    out = []
    with db.conn() as c:
        sessions = c.execute(
            "SELECT repo, pr_number, head_sha, MIN(ts) started, MAX(ts) updated, MAX(id) last_id FROM progress "
            "WHERE ts > ? GROUP BY repo, pr_number, head_sha ORDER BY last_id DESC LIMIT ?",
            (_cutoff(TEAM_WINDOW), limit)).fetchall()
        for sx in sessions:
            rows = c.execute("SELECT stage, detail FROM progress WHERE repo=? AND pr_number=? AND head_sha=? "
                             "ORDER BY id", (sx["repo"], sx["pr_number"], sx["head_sha"])).fetchall()
            last = {}
            for r in rows:
                last[r["stage"]] = r["detail"] or ""
            last.pop("started", None)
            rep = c.execute("SELECT passed, created_at FROM reports WHERE repo=? AND pr_number=? AND head_sha=? "
                            "ORDER BY id DESC LIMIT 1", (sx["repo"], sx["pr_number"], sx["head_sha"])).fetchone()
            finished = rep is not None
            names = list(AGENT_LABELS) + [k for k in last if k not in AGENT_LABELS]
            agents = []
            for k in names:
                d = last.get(k)
                if d is None:
                    state = "skipped" if finished else "waiting"
                elif d.startswith("FAILED"):
                    state = "failed"
                elif d.startswith("done"):
                    state = "done"
                else:
                    state = "working"
                agents.append({"key": k, "label": AGENT_LABELS.get(k, k.replace("_", " ").title()),
                               "state": state, "detail": (d or "")[:120]})
            title = c.execute("SELECT title, state FROM prs WHERE repo=? AND number=?",
                              (sx["repo"], sx["pr_number"])).fetchone()
            out.append({"repo": sx["repo"], "pr": sx["pr_number"], "head_sha": sx["head_sha"],
                        "title": title["title"] if title else "", "push": sx["pr_number"] < 0,
                        "started_at": sx["started"], "updated_at": sx["updated"], "finished": finished,
                        "passed": bool(rep["passed"]) if rep else None, "agents": agents})
    return out


def build_overview(db: DB) -> dict:
    with db.conn() as c:
        live = []
        rows = c.execute(
            f"SELECT * FROM runs WHERE status IN ({','.join('?' * len(ACTIVE))}) AND updated_at > ? "
            "ORDER BY started_at DESC LIMIT 30", (*ACTIVE, _cutoff(STALE_AFTER))).fetchall()
        for r in rows:
            item = _run_with_jobs(c, r)
            item["progress"] = _progress(c, r["repo"], r["pr_number"], 8) if r["pr_number"] else []
            title = c.execute("SELECT title FROM prs WHERE repo=? AND number=?", (r["repo"], r["pr_number"])).fetchone()
            item["pr_title"] = title["title"] if title else ""
            live.append(item)

        prs = []
        pr_rows = c.execute(
            "SELECT * FROM prs WHERE state='open' OR updated_at > ? ORDER BY (state='open') DESC, updated_at DESC LIMIT 120",
            (_cutoff(timedelta(days=7)),)).fetchall()
        open_sev = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        would_block = 0
        for p in pr_rows:
            gate = _gate_for(db, c, p)
            if p["state"] == "open":
                for k, v in gate["counts"].items():
                    open_sev[k] += v
                if gate["status"] in ("would-block", "blocked"):
                    would_block += 1
            prs.append({"repo": p["repo"], "number": p["number"], "title": p["title"], "author": p["author"],
                        "state": p["state"], "draft": bool(p["draft"]), "url": p["url"],
                        "updated_at": p["updated_at"], "gate": gate})

        month = _cutoff(timedelta(days=30))
        agg = c.execute("SELECT COALESCE(SUM(tokens_in),0) ti, COALESCE(SUM(tokens_out),0) tout, COUNT(*) n, "
                        "COALESCE(SUM(CASE WHEN passed=0 THEN 1 ELSE 0 END),0) blocked "
                        "FROM reports WHERE created_at > ?", (month,)).fetchone()
        stats = {"open_prs": sum(1 for p in prs if p["state"] == "open"), "running": len(live),
                 "needs_attention": would_block, "open_findings": open_sev,
                 "reviews_30d": agg["n"], "blocked_30d": agg["blocked"],
                 "tokens_in_30d": agg["ti"], "tokens_out_30d": agg["tout"]}
    return {"live": live, "prs": prs, "stats": stats, "team": build_team(db)}


def build_pr(db: DB, repo: str, number: int) -> dict | None:
    with db.conn() as c:
        pr = c.execute("SELECT * FROM prs WHERE repo=? AND number=?", (repo, number)).fetchone()
        if not pr:
            return None
        gate = _gate_for(db, c, pr)
        runs = [_run_with_jobs(c, r) for r in c.execute(
            "SELECT * FROM runs WHERE repo=? AND (pr_number=? OR head_sha=?) ORDER BY id DESC LIMIT 8",
            (repo, number, pr["head_sha"])).fetchall()]
        rep = db.latest_report(c, repo, number)
        report = None
        if rep:
            report = {"id": rep["id"], "head_sha": rep["head_sha"], "mode": rep["mode"], "passed": bool(rep["passed"]),
                      "reasons": json.loads(rep["reasons_json"] or "[]"), "provider": rep["provider"],
                      "tokens_in": rep["tokens_in"], "tokens_out": rep["tokens_out"], "dropped": rep["dropped"],
                      "created_at": rep["created_at"], "current": rep["head_sha"] == pr["head_sha"],
                      "findings": db.findings_for(c, rep["id"])}
        history = []
        for r in c.execute("SELECT id, head_sha, created_at, passed, mode FROM reports WHERE repo=? AND pr_number=? "
                           "ORDER BY id DESC LIMIT 10", (repo, number)).fetchall():
            history.append({"id": r["id"], "head_sha": r["head_sha"], "created_at": r["created_at"],
                            "passed": bool(r["passed"]), "mode": r["mode"],
                            "findings": len(db.findings_for(c, r["id"]))})
        return {"pr": {"repo": repo, "number": number, "title": pr["title"], "author": pr["author"],
                       "state": pr["state"], "url": pr["url"], "head_sha": pr["head_sha"]},
                "gate": gate, "runs": runs, "report": report, "history": history,
                "progress": _progress(c, repo, number)}


def build_findings(db: DB, severity: str | None, include_waived: bool) -> list:
    out = []
    with db.conn() as c:
        for pr in c.execute("SELECT * FROM prs WHERE state='open' OR (state='push' AND updated_at > ?) "
                              "ORDER BY updated_at DESC LIMIT 200", (_cutoff(timedelta(days=2)),)).fetchall():
            rep = db.latest_report(c, pr["repo"], pr["number"], pr["head_sha"])
            if not rep:
                continue
            for f in db.findings_for(c, rep["id"]):
                if f["waived"] and not include_waived:
                    continue
                if severity and f["severity"] != severity:
                    continue
                out.append({**f, "repo": pr["repo"], "pr": pr["number"], "pr_title": pr["title"],
                            "pr_url": pr["url"], "mode": rep["mode"]})
    out.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["repo"], f["pr"]))
    return out


# ------------------------------------------------------------------ app
def create_app(settings: Settings, http_factory=None) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = settings
    app.state.db = DB(settings.db_path)
    app.state.bus = Broadcaster()
    app.state.serializer = auth.make_serializer(settings.session_secret)
    app.state.http_factory = http_factory or (lambda: httpx.AsyncClient(timeout=10.0))
    app.state.db.purge(settings.retention_days)  # data minimisation: old rows do not live forever
    app.include_router(auth.router)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("Content-Security-Policy",
                                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                                "img-src 'self' https://avatars.githubusercontent.com data:; "
                                "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    # ---- pages
    @app.get("/")
    def index(request: Request):
        if not auth.current_user(request):
            return RedirectResponse("/auth/login", status_code=302)
        return FileResponse(STATIC / "index.html", media_type="text/html")

    @app.get("/static/{name}")
    def static_file(name: str, request: Request):
        if not auth.current_user(request):
            raise HTTPException(401, "login required")
        if name not in STATIC_FILES:
            raise HTTPException(404)
        return FileResponse(STATIC / name, media_type=STATIC_FILES[name])

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    # ---- GitHub webhooks (trusted: HMAC-signed by GitHub)
    @app.post("/webhook/github")
    async def webhook(request: Request):
        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > MAX_WEBHOOK_BYTES:
            raise HTTPException(413, "payload too large")
        body = await request.body()
        if len(body) > MAX_WEBHOOK_BYTES:
            raise HTTPException(413, "payload too large")
        expected = "sha256=" + hmac.new(settings.webhook_secret.encode(), body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(request.headers.get("x-hub-signature-256", ""), expected):
            raise HTTPException(401, "bad signature")
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            raise HTTPException(400, "bad json")
        event = request.headers.get("x-github-event", "")
        delivery = request.headers.get("x-github-delivery", "")
        result, change = await run_in_threadpool(handle_event, app.state.db, event, delivery, payload)
        if change:
            app.state.bus.publish(change)
        return {"ok": True, "result": result}

    # ---- gate engine feed (bearer token)
    def require_ingest(request: Request):
        sent = request.headers.get("authorization", "")
        want = f"Bearer {settings.ingest_token}"
        if not hmac.compare_digest(sent.encode(), want.encode()):
            raise HTTPException(401, "bad token")

    @app.post("/ingest/progress", dependencies=[Depends(require_ingest)])
    def ingest_progress(body: ProgressIn):
        db = app.state.db
        with db.conn() as c:
            db.ensure_pr(c, body.repo, body.pr, body.head_sha, body.title)
            db.add_progress(c, body.repo, body.pr, body.head_sha, body.stage, body.detail)
        app.state.bus.publish({"type": "progress", "repo": body.repo, "pr": body.pr})
        return {"ok": True}

    @app.post("/ingest/report", dependencies=[Depends(require_ingest)])
    def ingest_report(body: ReportIn):
        db = app.state.db
        rep = {"repo": body.repo, "pr_number": body.pr, "head_sha": body.head_sha, "run_id": body.run_id,
               "mode": body.mode, "passed": 1 if body.passed else 0, "provider": body.provider,
               "tokens_in": body.tokens_in, "tokens_out": body.tokens_out, "dropped": body.dropped,
               "reasons_json": json.dumps(body.reasons), "created_at": _iso(datetime.now(timezone.utc)),
               "findings": [f.model_dump() for f in body.findings]}
        with db.conn() as c:
            db.ensure_pr(c, body.repo, body.pr, body.head_sha, body.title)
            rid = db.add_report(c, rep)
        app.state.bus.publish({"type": "report", "repo": body.repo, "pr": body.pr})
        return {"ok": True, "report_id": rid}

    # ---- read APIs (login required)
    @app.get("/api/me")
    def me(user=Depends(auth.require_user)):
        return user

    @app.get("/api/overview")
    def overview(user=Depends(auth.require_user)):
        return build_overview(app.state.db)

    @app.get("/api/pr")
    def pr_detail(repo: str = Query(pattern=REPO_RE), number: int = Query(ge=-2_147_483_647, le=2_147_483_647), user=Depends(auth.require_user)):
        data = build_pr(app.state.db, repo, number)
        if data is None:
            raise HTTPException(404, "unknown pull request")
        return data

    @app.get("/api/findings")
    def findings(severity: Literal["Critical", "High", "Medium", "Low"] | None = None,
                 include_waived: bool = False, user=Depends(auth.require_user)):
        return build_findings(app.state.db, severity, include_waived)

    @app.get("/api/stream")
    async def stream(request: Request, user=Depends(auth.require_user)):
        q = app.state.bus.subscribe()

        async def gen():
            try:
                yield "retry: 3000\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        ev = await asyncio.wait_for(q.get(), timeout=15)
                    except asyncio.TimeoutError:
                        yield ": ping\n\n"
                        continue
                    yield f"data: {json.dumps(ev)}\n\n"
            finally:
                app.state.bus.unsubscribe(q)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code)

    return app


def app_from_env() -> FastAPI:  # uvicorn app.main:app_from_env --factory
    from .config import from_env
    return create_app(from_env())
