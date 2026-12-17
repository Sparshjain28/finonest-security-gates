"""Engine -> dashboard feed: sends metadata only, never breaks the gate."""
import json

import httpx
import report as dash
from conftest import INGEST_TOKEN


def test_feed_is_off_without_settings(monkeypatch, capsys):
    monkeypatch.delenv("DASHBOARD_URL", raising=False)
    monkeypatch.delenv("DASHBOARD_TOKEN", raising=False)
    dash.Reporter("o/r", 1, "a" * 40).progress("started")  # must do nothing, no error
    assert capsys.readouterr().out == ""


def test_feed_refuses_plain_http_to_a_remote_host(monkeypatch, capsys):
    monkeypatch.setenv("DASHBOARD_URL", "http://gates.example.com")
    monkeypatch.setenv("DASHBOARD_TOKEN", "t" * 32)
    dash.Reporter("o/r", 1, "a" * 40).progress("started")
    assert "must be https" in capsys.readouterr().out


def test_dead_dashboard_never_raises(monkeypatch, capsys):
    monkeypatch.setenv("DASHBOARD_URL", "http://127.0.0.1:9")  # nothing listens here
    monkeypatch.setenv("DASHBOARD_TOKEN", "t" * 32)
    r = dash.Reporter("o/r", 1, "a" * 40)
    r.progress("started")
    r.report(mode="shadow", passed=True, reasons=[], provider="openai", usage={"in": 1, "out": 1}, dropped=0, findings=[])
    assert "dashboard not updated" in capsys.readouterr().out


def test_report_reaches_the_real_dashboard_without_code_or_evidence(monkeypatch, live_dashboard):
    monkeypatch.setenv("DASHBOARD_URL", live_dashboard["url"])
    monkeypatch.setenv("DASHBOARD_TOKEN", INGEST_TOKEN)
    monkeypatch.setenv("GITHUB_RUN_ID", "555")
    sha = "c" * 40
    r = dash.Reporter("finonest/loan-api", 9, sha)
    r.progress("security_tester", "reviewing")
    secret_code = "password = 'hunter2-SECRET'"
    r.report(mode="enforce", passed=False, reasons=["1 open Critical/High finding(s)"], provider="openai",
             usage={"in": 100, "out": 20}, dropped=1,
             findings=[{"fingerprint": "fp1", "severity": "High", "category": "CWE-798", "title": "Hardcoded password",
                        "file": "app/cfg.py", "line": 3, "agents": ["security_tester"], "waived": False,
                        "evidence": secret_code, "explanation": "long text with code", "fix": "use env"}])
    base = live_dashboard["url"]
    pr_list = httpx.get(base + "/api/overview").json()["prs"]
    assert pr_list[0]["gate"]["counts"]["High"] == 1
    everything = json.dumps(httpx.get(base + "/api/pr", params={"repo": "finonest/loan-api", "number": 9}).json())
    assert "hunter2" not in everything and "long text with code" not in everything
    assert "Hardcoded password" in everything
