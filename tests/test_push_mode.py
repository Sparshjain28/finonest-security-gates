"""Push mode: the gate also reviews a direct push to a branch (for example staging) that has no PR."""
import json
import subprocess

import pytest

import run_review as rr
import report
from test_review import FakeClient, repo  # noqa: F401  (shared fixtures)

ZERO = "0" * 40


def test_resolve_base_keeps_a_good_base(repo):
    base, head = repo
    assert rr.resolve_base(base, head) == base


def test_resolve_base_new_branch_uses_parent_of_head(repo):
    base, head = repo
    assert rr.resolve_base(ZERO, head) == base


def test_resolve_base_force_push_with_missing_commit(repo):
    base, head = repo
    assert rr.resolve_base("1" * 40, head) == base


def test_resolve_base_first_commit_reviews_nothing(repo):
    base, head = repo
    assert rr.resolve_base(ZERO, base) == base  # no parent: empty range, nothing to review


def test_push_run_reviews_diff_and_skips_comment(repo, tmp_path, capsys):
    base, head = repo
    out = tmp_path / "out"
    code = rr.main(["--base", ZERO, "--head", head, "--pr", "0", "--repo", "o/r", "--out", str(out),
                    "--mode", "shadow"], client=FakeClient())
    assert code == 0
    data = json.loads((out / "findings.json").read_text())
    assert data["pr"] == 0 and data["base"] == base
    assert data["findings"], "the pushed change should still be reviewed"
    assert "no pull request to comment on" in capsys.readouterr().out


def test_push_mode_posts_no_comment_even_with_a_token(repo, tmp_path, monkeypatch):
    base, head = repo
    monkeypatch.setenv("GITHUB_TOKEN", "x")
    called = []
    monkeypatch.setattr(rr, "post_comment", lambda *a, **k: called.append(a))
    rr.main(["--base", base, "--head", head, "--repo", "o/r", "--out", str(tmp_path / "o")], client=FakeClient())
    assert called == []
    rr.main(["--base", base, "--head", head, "--pr", "5", "--repo", "o/r", "--out", str(tmp_path / "o2")],
            client=FakeClient())
    assert len(called) == 1  # a real PR still gets its comment


def test_push_enforce_still_fails_on_open_high_finding(repo, tmp_path):
    base, head = repo
    code = rr.main(["--base", base, "--head", head, "--pr", "0", "--repo", "o/r", "--out", str(tmp_path / "o"),
                    "--mode", "enforce"], client=FakeClient())
    assert code == 1


def test_dashboard_feed_for_pushes_uses_a_negative_key_and_a_title(monkeypatch):
    sent = []
    monkeypatch.setattr(report, "_post", lambda path, payload: sent.append((path, payload)))
    monkeypatch.setenv("GITHUB_REF_NAME", "staging")
    monkeypatch.setenv("PR_TITLE", "fix loan search\n\nlong body")
    r = report.Reporter("o/r", 0, "abcdef1234567")
    r.progress("started")
    r.report(mode="shadow", passed=True, reasons=[], provider="openai", usage={}, dropped=0, findings=[])
    assert [p for p, _ in sent] == ["/ingest/progress", "/ingest/report"]
    for _, payload in sent:
        assert payload["pr"] == -int("abcdef1", 16) < 0
        assert payload["title"] == "Push to staging: fix loan search"
    sent.clear()
    report.Reporter("o/r", 3, "abc1234").progress("started")
    assert sent[0][1]["pr"] == 3 and sent[0][1]["title"] == ""  # a real PR is unchanged


def test_prompt_says_push_when_no_pr():
    p0 = rr.build_user_prompt("o/r", 0, "msg", ["a.py"], "chunk", "")
    p5 = rr.build_user_prompt("o/r", 5, "msg", ["a.py"], "chunk", "")
    assert "no pull request" in p0 and "Pull request: #5" in p5


def test_workflow_files_describe_push_mode():
    import yaml
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    caller = yaml.safe_load((root / "templates/caller-security-gate.yml").read_text())
    trig = caller.get(True) or caller.get("on")  # PyYAML reads `on:` as True
    assert "push" in trig and "pull_request" in trig
    wf = yaml.safe_load((root / ".github/workflows/security-gate.yml").read_text())
    jobs = wf["jobs"]
    assert "range" in jobs
    for name in ("scanners", "ai-review", "acknowledgements"):
        assert jobs[name]["needs"] == "range"
    assert "pull_request" in jobs["acknowledgements"]["if"]  # tick-boxes only exist on PRs


# ------------------------------------------------------------------ the dashboard side of push mode
from fastapi.testclient import TestClient  # noqa: E402
from app.main import create_app  # noqa: E402
from conftest import INGEST_TOKEN, make_settings  # noqa: E402

AUTH = {"Authorization": f"Bearer {INGEST_TOKEN}"}
REPO = "finonest/loan-api"
SHA = "f" * 7 + "0" * 33
KEY = -int(SHA[:7], 16)


@pytest.fixture
def dash(tmp_path):
    app = create_app(make_settings(tmp_path))
    c = TestClient(app, base_url="https://gates.example.com")
    c.cookies.set("gate_session", app.state.serializer.dumps({"login": "sanam", "avatar": ""}))
    return c


def prog(c, stage, detail, pr=KEY, sha=SHA, title="Push to staging: fix paging"):
    r = c.post("/ingest/progress", headers=AUTH, json={"repo": REPO, "pr": pr, "head_sha": sha, "title": title,
                                                       "stage": stage, "detail": detail})
    assert r.status_code == 200, r.text


def test_dashboard_accepts_a_push_and_refuses_pr_zero(dash):
    prog(dash, "started", "go")
    bad = dash.post("/ingest/progress", headers=AUTH, json={"repo": REPO, "pr": 0, "head_sha": SHA, "stage": "x"})
    assert bad.status_code == 422
    row = next(p for p in dash.get("/api/overview").json()["prs"] if p["number"] == KEY)
    assert row["state"] == "push" and row["title"] == "Push to staging: fix paging"
    assert row["url"].endswith(f"/commit/{SHA}")
    d = dash.get("/api/pr", params={"repo": REPO, "number": KEY})
    assert d.status_code == 200 and d.json()["pr"]["state"] == "push"


def test_push_report_and_findings_show_up(dash):
    rep = {"repo": REPO, "pr": KEY, "head_sha": SHA, "title": "Push to staging: x", "mode": "shadow", "passed": True,
           "reasons": [], "provider": "openai", "tokens_in": 10, "tokens_out": 2, "dropped": 0,
           "findings": [{"fingerprint": "fp1", "severity": "High", "category": "c", "title": "bad thing",
                         "file": "a.py", "line": 3, "agents": ["security_tester"], "waived": False}]}
    assert dash.post("/ingest/report", headers=AUTH, json=rep).status_code == 200
    assert [f["title"] for f in dash.get("/api/findings").json()] == ["bad thing"]
    gate = next(p for p in dash.get("/api/overview").json()["prs"] if p["number"] == KEY)["gate"]
    assert gate["status"] == "would-block"


def test_team_shows_what_each_reviewer_is_doing(dash):
    prog(dash, "started", "3 file(s)")
    prog(dash, "senior_reviewer", "reviewing")
    prog(dash, "senior_reviewer", "done, 2 finding(s) kept")
    prog(dash, "security_tester", "reviewing")
    prog(dash, "dpdp_privacy", "FAILED (TimeoutError)")
    team = dash.get("/api/overview").json()["team"]
    assert len(team) == 1 and team[0]["push"] is True and team[0]["finished"] is False
    state = {a["key"]: a["state"] for a in team[0]["agents"]}
    assert state == {"senior_reviewer": "done", "security_tester": "working", "dpdp_privacy": "failed",
                     "fintech_domain": "waiting"}


def test_team_marks_a_finished_session_and_keeps_newest_first(dash):
    prog(dash, "started", "x", pr=5, sha="a" * 40, title="old pr")
    prog(dash, "senior_reviewer", "done, 0 finding(s) kept", pr=5, sha="a" * 40, title="old pr")
    rep = {"repo": REPO, "pr": 5, "head_sha": "a" * 40, "mode": "shadow", "passed": True, "reasons": [],
           "provider": "openai", "tokens_in": 1, "tokens_out": 1, "dropped": 0, "findings": []}
    dash.post("/ingest/report", headers=AUTH, json=rep)
    prog(dash, "started", "y")  # a newer push
    team = dash.get("/api/overview").json()["team"]
    assert [t["pr"] for t in team] == [KEY, 5]
    assert team[1]["finished"] is True and team[1]["passed"] is True
    assert {a["state"] for a in team[1]["agents"] if a["key"] != "senior_reviewer"} == {"skipped"}


def test_hostile_push_title_is_only_data(dash):
    prog(dash, "started", "x", title="<script>alert(1)</script>")
    r = dash.get("/api/overview").json()
    assert r["team"][0]["title"] == "<script>alert(1)</script>"  # stored as text; the page never parses it as HTML
