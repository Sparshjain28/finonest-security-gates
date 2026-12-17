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


def test_dashboard_feed_is_off_for_pushes(monkeypatch):
    sent = []
    monkeypatch.setattr(report, "_post", lambda path, payload: sent.append(path))
    r = report.Reporter("o/r", 0, "abc")
    r.progress("started")
    r.report(mode="shadow", passed=True, reasons=[], provider="openai", usage={}, dropped=0, findings=[])
    assert sent == []
    report.Reporter("o/r", 3, "abc").progress("started")
    assert sent == ["/ingest/progress"]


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
