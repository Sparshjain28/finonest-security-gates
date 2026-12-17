"""Dashboard tests: webhook trust, login, ingest, gate status logic, live stream, retention."""
import hashlib
import hmac
import json
import threading
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import ConfigError, Settings, validate
from app.main import create_app
from conftest import INGEST_TOKEN, WEBHOOK_SECRET, make_settings

REPO = "finonest/loan-api"
SHA1, SHA2 = "a" * 40, "b" * 40


def sign(body: bytes, secret=WEBHOOK_SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def send(client, event, payload, delivery="d-1", secret=WEBHOOK_SECRET):
    body = json.dumps(payload).encode()
    return client.post("/webhook/github", content=body, headers={
        "X-GitHub-Event": event, "X-GitHub-Delivery": delivery, "X-Hub-Signature-256": sign(body, secret),
        "Content-Type": "application/json"})


def pr_payload(number=7, sha=SHA1, title="Add loan search", state="open", merged=False):
    return {"action": "synchronize", "repository": {"full_name": REPO},
            "pull_request": {"number": number, "title": title, "user": {"login": "dev1"}, "state": state,
                             "merged": merged, "draft": False, "head": {"sha": sha},
                             "html_url": f"https://github.com/{REPO}/pull/{number}",
                             "updated_at": "2026-12-16T10:00:00Z"}}


def run_payload(run_id=100, status="in_progress", conclusion=None, sha=SHA1, pulls=True):
    return {"repository": {"full_name": REPO},
            "workflow_run": {"id": run_id, "name": "Security gate", "head_sha": sha, "event": "pull_request",
                             "status": status, "conclusion": conclusion, "run_started_at": "2026-12-16T10:00:00Z",
                             "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                             "html_url": f"https://github.com/{REPO}/actions/runs/{run_id}",
                             "pull_requests": [{"number": 7}] if pulls else []}}


def job_payload(job_id=1, run_id=100, status="in_progress", conclusion=None, steps=None):
    return {"repository": {"full_name": REPO},
            "workflow_job": {"id": job_id, "run_id": run_id, "name": "AI review", "status": status,
                             "conclusion": conclusion, "started_at": "2026-12-16T10:00:05Z", "completed_at": None,
                             "runner_name": "gate-runner-1",
                             "steps": steps or [{"name": "Checkout", "status": "completed", "conclusion": "success", "number": 1},
                                                {"name": "Run AI review", "status": "in_progress", "conclusion": None, "number": 2}]}}


def finding(sev="High", waived=False, fp="f1"):
    return {"fingerprint": fp, "severity": sev, "category": "CWE-89", "title": "SQL injection",
            "file": "app/api.py", "line": 11, "agents": ["security_tester"], "waived": waived}


def report(sha=SHA1, mode="shadow", passed=True, findings=None):
    return {"repo": REPO, "pr": 7, "head_sha": sha, "run_id": 100, "mode": mode, "passed": passed,
            "reasons": [] if passed else ["1 open Critical/High finding(s)"], "provider": "openai",
            "tokens_in": 1200, "tokens_out": 300, "dropped": 1, "findings": findings or []}


AUTH = {"Authorization": f"Bearer {INGEST_TOKEN}"}


@pytest.fixture
def app(tmp_path):
    return create_app(make_settings(tmp_path))


@pytest.fixture
def client(app):
    c = TestClient(app, base_url="https://gates.example.com")
    c.cookies.set("gate_session", app.state.serializer.dumps({"login": "sanam", "avatar": ""}))
    return c


def overview(client):
    r = client.get("/api/overview")
    assert r.status_code == 200
    return r.json()


def gate_of(client):
    return next(p for p in overview(client)["prs"] if p["number"] == 7)["gate"]


# ------------------------------------------------------------------ webhook trust
def test_webhook_rejects_missing_or_wrong_signature(client):
    body = json.dumps(pr_payload()).encode()
    assert client.post("/webhook/github", content=body, headers={"X-GitHub-Event": "pull_request"}).status_code == 401
    assert send(client, "pull_request", pr_payload(), secret="x" * 24).status_code == 401
    assert overview(client)["prs"] == []  # nothing was stored


def test_webhook_ping_and_duplicate_delivery(client):
    assert send(client, "ping", {"zen": "hi"}, delivery="p1").json()["result"] == "pong"
    assert send(client, "pull_request", pr_payload(), delivery="d9").json()["result"] == "stored"
    assert send(client, "pull_request", pr_payload(title="changed"), delivery="d9").json()["result"] == "duplicate"
    assert overview(client)["prs"][0]["title"] == "Add loan search"


def test_webhook_too_large_is_refused(client):
    big = b"x" * 2_100_000
    r = client.post("/webhook/github", content=big, headers={"X-Hub-Signature-256": sign(big)})
    assert r.status_code == 413


def test_out_of_order_events_never_move_a_run_backwards(client):
    send(client, "pull_request", pr_payload(), delivery="a")
    send(client, "workflow_run", run_payload(status="completed", conclusion="success"), delivery="b")
    late = send(client, "workflow_run", run_payload(status="in_progress"), delivery="c")  # arrives late
    assert late.json()["result"] == "stale"
    send(client, "workflow_job", job_payload(status="completed", conclusion="success"), delivery="d")
    assert send(client, "workflow_job", job_payload(status="in_progress"), delivery="e").json()["result"] == "stale"
    assert overview(client)["live"] == []  # nothing is "running" any more


def test_run_without_pr_list_is_matched_by_commit(client):
    send(client, "pull_request", pr_payload(), delivery="a")
    send(client, "workflow_run", run_payload(pulls=False), delivery="b")  # GitHub often omits pull_requests
    live = overview(client)["live"]
    assert live and live[0]["pr"] == 7


# ------------------------------------------------------------------ ingest from the engine
def test_ingest_needs_the_token_and_valid_data(client):
    assert client.post("/ingest/report", json=report()).status_code == 401
    assert client.post("/ingest/report", json=report(), headers={"Authorization": "Bearer nope"}).status_code == 401
    bad = report(findings=[dict(finding(), severity="Catastrophic")])
    assert client.post("/ingest/report", json=bad, headers=AUTH).status_code == 422
    assert client.post("/ingest/progress", headers=AUTH, json={"repo": "no-slash", "pr": 7, "head_sha": SHA1,
                                                               "stage": "x"}).status_code == 422
    assert client.post("/ingest/progress", headers=AUTH, json={"repo": REPO, "pr": 7, "head_sha": "zzz",
                                                               "stage": "x"}).status_code == 422
    assert client.post("/ingest/report", json=report(), headers=AUTH).status_code == 200


# ------------------------------------------------------------------ gate status logic
def test_gate_status_follows_the_life_of_a_pull_request(client):
    send(client, "pull_request", pr_payload(), delivery="1")
    assert gate_of(client)["status"] == "waiting"

    send(client, "workflow_run", run_payload(), delivery="2")
    assert gate_of(client)["status"] == "running"

    send(client, "workflow_run", run_payload(status="completed", conclusion="success"), delivery="3")
    client.post("/ingest/report", json=report(mode="shadow", findings=[finding("High")]), headers=AUTH)
    g = gate_of(client)
    assert g["status"] == "would-block" and g["counts"]["High"] == 1

    client.post("/ingest/report", json=report(mode="enforce", passed=False, findings=[finding("High")]), headers=AUTH)
    assert gate_of(client)["status"] == "blocked"

    client.post("/ingest/report", json=report(findings=[finding("High", waived=True)]), headers=AUTH)
    assert gate_of(client)["status"] == "passed"  # a waived finding does not count

    client.post("/ingest/report", json=report(findings=[finding("Low")]), headers=AUTH)
    assert gate_of(client)["status"] == "findings"


def test_a_new_push_makes_the_old_report_stale(client):
    send(client, "pull_request", pr_payload(sha=SHA1), delivery="1")
    client.post("/ingest/report", json=report(sha=SHA1, passed=True), headers=AUTH)
    assert gate_of(client)["status"] == "passed"
    send(client, "pull_request", pr_payload(sha=SHA2), delivery="2")  # new commit pushed
    assert gate_of(client)["status"] == "waiting"  # the green result belonged to the old commit
    detail = client.get("/api/pr", params={"repo": REPO, "number": 7}).json()
    assert detail["report"]["current"] is False


def test_a_lost_completed_event_does_not_show_running_forever(client, app):
    send(client, "pull_request", pr_payload(), delivery="1")
    send(client, "workflow_run", run_payload(), delivery="2")
    old = (datetime.now(timezone.utc) - timedelta(hours=9)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with app.state.db.conn() as c:
        c.execute("UPDATE runs SET updated_at=?", (old,))
    assert overview(client)["live"] == []
    assert gate_of(client)["status"] == "waiting"


def test_overview_counts_and_findings_list(client):
    send(client, "pull_request", pr_payload(), delivery="1")
    client.post("/ingest/report", json=report(findings=[finding("Critical", fp="a"), finding("Low", fp="b"),
                                                        finding("High", waived=True, fp="c")]), headers=AUTH)
    stats = overview(client)["stats"]
    assert stats["open_findings"] == {"Critical": 1, "High": 0, "Medium": 0, "Low": 1}
    assert stats["tokens_in_30d"] == 1200 and stats["reviews_30d"] == 1
    items = client.get("/api/findings").json()
    assert [f["severity"] for f in items] == ["Critical", "Low"]
    assert client.get("/api/findings", params={"severity": "Low"}).json()[0]["title"] == "SQL injection"
    assert len(client.get("/api/findings", params={"include_waived": "true"}).json()) == 3
    assert client.get("/api/findings", params={"severity": "Bogus"}).status_code == 422


def test_pr_detail_has_runs_steps_progress_and_history(client):
    send(client, "pull_request", pr_payload(), delivery="1")
    send(client, "workflow_run", run_payload(), delivery="2")
    send(client, "workflow_job", job_payload(), delivery="3")
    client.post("/ingest/progress", headers=AUTH, json={"repo": REPO, "pr": 7, "head_sha": SHA1,
                                                        "stage": "security_tester", "detail": "reviewing"})
    d = client.get("/api/pr", params={"repo": REPO, "number": 7}).json()
    assert d["runs"][0]["jobs"][0]["steps"][1]["name"] == "Run AI review"
    assert d["progress"][0]["stage"] == "security_tester"
    assert client.get("/api/pr", params={"repo": REPO, "number": 999}).status_code == 404
    assert client.get("/api/pr", params={"repo": "../etc/passwd", "number": 1}).status_code == 422


# ------------------------------------------------------------------ login
def github_mock(member="active", login="sanam"):
    def handler(request: httpx.Request):
        url = str(request.url)
        if url.startswith("https://github.com/login/oauth/access_token"):
            return httpx.Response(200, json={"access_token": "gho_test"})
        if url == "https://api.github.com/user":
            return httpx.Response(200, json={"login": login, "avatar_url": "https://avatars.githubusercontent.com/u/1"})
        if "/user/memberships/orgs/finonest" in url:
            return httpx.Response(404) if member is None else httpx.Response(200, json={"state": member})
        return httpx.Response(500)
    return lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler))


def login_flow(tmp_path, **mock):
    settings = make_settings(tmp_path, **mock.pop("settings", {}))
    app = create_app(settings, http_factory=github_mock(**mock))
    c = TestClient(app, base_url="https://gates.example.com", follow_redirects=False)
    start = c.get("/auth/login")
    assert start.status_code == 302 and start.headers["location"].startswith("https://github.com/login/oauth/authorize")
    state = httpx.URL(start.headers["location"]).params["state"]
    if settings.github_org:
        assert "read%3Aorg" in start.headers["location"] or "read:org" in start.headers["location"]
    else:
        assert "read" not in httpx.URL(start.headers["location"]).params["scope"]  # no org access asked for
    return c, state


def test_everything_needs_login(app):
    c = TestClient(app, base_url="https://gates.example.com", follow_redirects=False)
    for path in ("/api/overview", "/api/me", "/api/findings", "/api/pr?repo=a/b&number=1", "/api/stream",
                 "/static/app.js"):
        assert c.get(path).status_code == 401, path
    assert c.get("/").headers["location"] == "/auth/login"
    assert c.get("/healthz").status_code == 200  # only the health check is open


def test_org_member_can_log_in_and_cookie_is_locked_down(tmp_path):
    c, state = login_flow(tmp_path, member="active")
    done = c.get("/auth/callback", params={"code": "abc", "state": state})
    assert done.status_code == 302 and done.headers["location"] == "/"
    cookie = [v for k, v in done.headers.multi_items() if k == "set-cookie" and v.startswith("gate_session")][0]
    assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=lax" in cookie
    assert c.get("/api/me").json()["login"] == "sanam"
    assert "gho_test" not in cookie  # GitHub's token is not kept anywhere
    html = c.get("/")
    assert html.status_code == 200 and "Security Gate" in html.text
    assert "default-src 'none'" in html.headers["content-security-policy"] and "frame-ancestors 'none'" in html.headers["content-security-policy"]


@pytest.mark.parametrize("member", [None, "pending"])
def test_non_members_are_refused(tmp_path, member):
    c, state = login_flow(tmp_path, member=member)
    assert c.get("/auth/callback", params={"code": "abc", "state": state}).status_code == 403
    assert c.get("/api/me").status_code == 401


def test_allow_list_can_narrow_the_org(tmp_path):
    c, state = login_flow(tmp_path, member="active", settings={"allowed_logins": ("someone-else",)})
    assert c.get("/auth/callback", params={"code": "abc", "state": state}).status_code == 403


def test_login_state_must_match_and_a_forged_cookie_is_rejected(tmp_path):
    c, state = login_flow(tmp_path)
    assert c.get("/auth/callback", params={"code": "abc", "state": "wrong"}).status_code == 400
    assert c.get("/auth/callback", params={"code": "abc"}).status_code == 400
    c.cookies.set("gate_session", "forged.value.here")
    assert c.get("/api/me").status_code == 401


def test_logout_clears_the_session(client):
    assert client.get("/api/me").status_code == 200
    client.post("/auth/logout")
    client.cookies.clear()
    assert client.get("/api/me").status_code == 401


def test_static_files_are_a_fixed_list(client):
    assert client.get("/static/app.js").status_code == 200
    assert "javascript" in client.get("/static/app.js").headers["content-type"]
    for bad in ("..%2Fmain.py", "main.py", "index.html"):
        assert client.get(f"/static/{bad}").status_code == 404


# ------------------------------------------------------------------ configuration
def test_config_refuses_weak_or_missing_secrets_and_unsafe_dev_mode(tmp_path):
    ok = make_settings(tmp_path)
    validate(ok)
    for bad in (dict(webhook_secret="short"), dict(ingest_token="x" * 10), dict(session_secret="y" * 10),
                dict(github_org=""), dict(base_url="http://gates.example.com")):  # org empty and no allow-list
        with pytest.raises(ConfigError):
            validate(make_settings(tmp_path, **bad))
    with pytest.raises(ConfigError, match="localhost"):
        validate(make_settings(tmp_path, dev_no_login=True, base_url="https://gates.finonest.com"))
    validate(make_settings(tmp_path, dev_no_login=True, base_url="http://localhost:8000"))


def test_personal_account_mode_uses_only_the_allow_list(tmp_path):
    validate(make_settings(tmp_path, github_org="", allowed_logins=("sanam",)))
    c, state = login_flow(tmp_path, settings={"github_org": "", "allowed_logins": ("sanam",)}, login="Sanam")
    assert c.get("/auth/callback", params={"code": "abc", "state": state}).status_code == 302
    c2, state2 = login_flow(tmp_path, settings={"github_org": "", "allowed_logins": ("sanam",)}, login="stranger")
    assert c2.get("/auth/callback", params={"code": "abc", "state": state2}).status_code == 403


def test_old_data_is_purged(tmp_path):
    s = make_settings(tmp_path, retention_days=30)
    app = create_app(s)
    c = TestClient(app, base_url="https://gates.example.com")
    c.cookies.set("gate_session", app.state.serializer.dumps({"login": "x", "avatar": ""}))
    c.post("/ingest/report", json=report(findings=[finding()]), headers=AUTH)
    old = (datetime.now(timezone.utc) - timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with app.state.db.conn() as conn:
        conn.execute("UPDATE reports SET created_at=?", (old,))
    app.state.db.purge(30)
    with app.state.db.conn() as conn:
        assert conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0


# ------------------------------------------------------------------ live stream (real server)
def test_live_stream_pushes_an_event_when_github_sends_one(live_dashboard):
    base = live_dashboard["url"]

    def fire():
        time.sleep(0.7)
        body = json.dumps(pr_payload()).encode()
        httpx.post(base + "/webhook/github", content=body, headers={
            "X-GitHub-Event": "pull_request", "X-GitHub-Delivery": "live-1", "X-Hub-Signature-256": sign(body)})

    t = threading.Thread(target=fire)
    t.start()
    got = None
    with httpx.stream("GET", base + "/api/stream", timeout=10) as r:
        assert r.status_code == 200 and "text/event-stream" in r.headers["content-type"]
        for line in r.iter_lines():
            if line.startswith("data:"):
                got = json.loads(line[5:])
                break
    t.join()
    assert got == {"type": "pr", "repo": REPO, "pr": 7}
