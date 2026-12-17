"""Offline tests for the AI review engine. The Claude client is faked."""
import json
import subprocess
from datetime import date
from pathlib import Path
from types import SimpleNamespace

import pytest

import run_review as rr

DIFF = """diff --git a/app/api.py b/app/api.py
index 111..222 100644
--- a/app/api.py
+++ b/app/api.py
@@ -10,3 +10,5 @@ def handler(req):
     user = get_user(req)
-    old = 1
+    query = "SELECT * FROM loans WHERE id = " + req.args["id"]
+    cursor.execute(query)
+    logger.info("pan %s", pan)
     return ok()
diff --git a/package-lock.json b/package-lock.json
--- a/package-lock.json
+++ b/package-lock.json
@@ -1,2 +1,2 @@
-a
+b
diff --git a/config/.env b/config/.env
--- /dev/null
+++ b/config/.env
@@ -0,0 +1,1 @@
+KEY=abc
"""


def files():
    return rr.parse_diff(DIFF)


def test_parse_diff_line_numbers_and_added():
    f = next(x for x in files() if x.path == "app/api.py")
    assert f.added == {11, 12, 13}
    assert f.lines[10].strip() == "user = get_user(req)"
    assert "SELECT * FROM loans" in f.lines[11]
    assert f.hunks and "11 +" in f.hunks[0]


def test_parse_diff_does_not_confuse_content_that_looks_like_headers():
    raw = ("diff --git a/x.sql b/x.sql\n--- a/x.sql\n+++ b/x.sql\n@@ -1,2 +1,2 @@\n"
           "--- a comment line\n+++ b new comment\n ctx\n")
    f = rr.parse_diff(raw)
    assert [x.path for x in f] == ["x.sql"]
    assert len(f[0].added) == 1


def test_classify():
    assert rr.classify("package-lock.json") == "skip"
    assert rr.classify("web/dist/app.js") == "skip"
    assert rr.classify("config/.env") == "withhold"
    assert rr.classify("certs/server.pem") == "withhold"
    assert rr.classify("data/leads.csv") == "withhold"
    assert rr.classify("src/secret_manager.py") == "review"
    assert rr.classify("src/app.py") == "review"


def test_redaction_masks_identifiers_and_secrets():
    s = rr.redact('pan="ABCDE1234F" aadhaar 2345 6789 0123 mobile 9876543210 api_key = "sk_live_abcdefgh12345"')
    assert "ABCDE1234F" not in s and "[REDACTED_PAN]" in s
    assert "2345 6789 0123" not in s and "[REDACTED_AADHAAR]" in s
    assert "9876543210" not in s and "[REDACTED_MOBILE]" in s
    assert "sk_live_abcdefgh12345" not in s


def good_raw():
    return [{"severity": "High", "category": "CWE-89", "title": "SQL injection",
             "file": "app/api.py", "line": 11,
             "evidence": 'query = "SELECT * FROM loans WHERE id = " + req.args["id"]',
             "explanation": "User input concatenated into SQL.", "fix": "Use parameters."}]


def test_validate_keeps_supported_finding():
    kept, dropped = rr.validate_findings(good_raw(), files(), "security_tester")
    assert dropped == 0 and len(kept) == 1
    assert kept[0]["fingerprint"] and kept[0]["agent"] == "security_tester"


@pytest.mark.parametrize("change", [
    {"evidence": "this text is not in the diff"},       # hallucinated evidence
    {"file": "app/other.py"},                           # file not in diff
    {"line": 400},                                      # line not visible
    {"severity": "Severe"},                             # invalid severity
    {"title": ""},                                      # missing title
])
def test_validate_drops_unsupported(change):
    raw = good_raw()
    raw[0].update(change)
    kept, dropped = rr.validate_findings(raw, files(), "x")
    assert kept == [] and dropped == 1


def test_validate_tolerates_whitespace_and_nearby_line():
    raw = good_raw()
    raw[0]["evidence"] = 'query  =  "SELECT * FROM loans WHERE id = " +   req.args["id"]'
    raw[0]["line"] = 12  # model is off by one: evidence still within +-2 lines
    kept, dropped = rr.validate_findings(raw, files(), "x")
    assert len(kept) == 1


def test_dedupe_merges_same_spot_keeps_worst_severity():
    a, _ = rr.validate_findings(good_raw(), files(), "security_tester")
    r2 = good_raw()
    r2[0]["severity"] = "Medium"
    b, _ = rr.validate_findings(r2, files(), "senior_reviewer")
    out = rr.dedupe(a + b)
    assert len(out) == 1 and out[0]["severity"] == "High"
    assert set(out[0]["agents"]) == {"security_tester", "senior_reviewer"}


def test_waivers_rules():
    text = """
waivers:
  - {fingerprint: aaa111, reason: ok, approved_by: CTO, granted: 2026-12-01, expires: 2026-12-20}
  - {fingerprint: bbb222, reason: ok, approved_by: CTO, granted: 2026-12-01, expires: 2027-03-01}
  - {fingerprint: ccc333, reason: ok, approved_by: CTO, granted: 2026-10-01, expires: 2026-10-10}
  - {fingerprint: ddd444, reason: ok, granted: 2026-12-01, expires: 2026-12-10}
"""
    active, problems = rr.load_waivers(text, date(2026, 12, 15), 30)
    assert set(active) == {"aaa111"}
    assert len(problems) == 3  # too long, expired, missing approver


def test_waivers_bad_yaml_is_reported_not_crashing():
    active, problems = rr.load_waivers("waivers: [unclosed", date(2026, 12, 15), 30)
    assert active == {} and problems


def mk(sev, waived=False):
    return {"severity": sev, "waived": waived}


CFG = {"fail_on_agent_error": True, "fail_on_partial_review": True}


def test_decide_enforce_blocks_on_high_not_medium_or_waived():
    assert rr.decide([mk("High")], "enforce", False, [], CFG)[0] is False
    assert rr.decide([mk("Medium")], "enforce", False, [], CFG)[0] is True
    assert rr.decide([mk("Critical", waived=True)], "enforce", False, [], CFG)[0] is True


def test_decide_fails_closed_on_agent_error_and_partial_review():
    assert rr.decide([], "enforce", False, ["security_tester (Timeout)"], CFG)[0] is False
    assert rr.decide([], "enforce", True, [], CFG)[0] is False


def test_decide_shadow_never_blocks_but_reports_reasons():
    passed, reasons = rr.decide([mk("Critical")], "shadow", False, [], CFG)
    assert passed is True and reasons


def test_chunking_splits_and_keeps_file_headers():
    f = files()[0]
    chunks = rr.build_chunks([f, f, f], max_chars=len(f.hunks[0]) + 40)
    assert len(chunks) == 3
    assert all("=== FILE: app/api.py ===" in c for c in chunks)


def test_comment_renders_blocking_details():
    kept, _ = rr.validate_findings(good_raw(), files(), "security_tester")
    body = rr.render_comment(repo="o/r", head="a" * 40, mode="enforce", passed=False,
                             reasons=["1 open Critical/High finding(s)"], findings=rr.dedupe(kept),
                             dropped=2, withheld=["config/.env"], skipped_agents_note="",
                             waiver_problems=[], usage={"in": 10, "out": 5}, partial_files=[])
    assert rr.MARKER in body and "Blocked" in body
    assert "app/api.py:11" in body and "2 AI claim(s) dropped" in body and "config/.env" in body


# ---------------------------------------------------------------- end to end
class FakeClient:
    """Returns one good finding per call, plus one with invented evidence."""
    def __init__(self):
        self.calls = []
        self.messages = self

    def create(self, **kw):
        self.calls.append(kw)
        text = kw["messages"][0]["content"]
        assert "untrusted data" in text
        real = dict(good_raw()[0], line=3)  # in the temp repo the SQL line is line 3
        findings = [real, dict(real, evidence="invented code", title="Fake")]
        block = SimpleNamespace(type="tool_use", name="report_findings", input={"findings": findings})
        return SimpleNamespace(content=[block], usage=SimpleNamespace(input_tokens=100, output_tokens=20))


@pytest.fixture
def repo(tmp_path, monkeypatch):
    def sh(*a):
        subprocess.run(a, cwd=tmp_path, check=True, capture_output=True)
    sh("git", "init", "-q", "-b", "main")
    sh("git", "config", "user.email", "t@t")
    sh("git", "config", "user.name", "t")
    (tmp_path / "app").mkdir()
    (tmp_path / "app/api.py").write_text("def handler(req):\n    user = get_user(req)\n    old = 1\n    return ok()\n")
    sh("git", "add", "-A")
    sh("git", "commit", "-qm", "base")
    base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=tmp_path, capture_output=True, text=True).stdout.strip()
    (tmp_path / "app/api.py").write_text(
        "def handler(req):\n    user = get_user(req)\n"
        '    query = "SELECT * FROM loans WHERE id = " + req.args["id"]\n    cursor.execute(query)\n'
        '    logger.info("pan %s", pan)\n    return ok()\n')
    sh("git", "add", "-A")
    sh("git", "commit", "-qm", "change")
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=tmp_path, capture_output=True, text=True).stdout.strip()
    monkeypatch.chdir(tmp_path)
    return base, head


def test_end_to_end_shadow_and_enforce(repo, tmp_path):
    base, head = repo
    client = FakeClient()
    out = tmp_path / "out"
    code = rr.main(["--base", base, "--head", head, "--pr", "7", "--repo", "o/r",
                    "--out", str(out), "--mode", "shadow", "--no-comment"], client=client)
    assert code == 0  # shadow never blocks
    data = json.loads((out / "findings.json").read_text())
    assert len(client.calls) == 4  # four agents, one chunk
    assert data["dropped_unsupported"] == 4  # one invented claim per agent
    assert len(data["findings"]) == 1  # same spot from 4 agents merges into one
    assert data["findings"][0]["severity"] == "High"
    assert len(data["findings"][0]["agents"]) == 4

    code = rr.main(["--base", base, "--head", head, "--pr", "7", "--repo", "o/r",
                    "--out", str(out), "--mode", "enforce", "--no-comment"], client=FakeClient())
    assert code == 1  # open High finding blocks in enforce mode


def test_agent_crash_fails_closed_in_enforce(repo, tmp_path):
    base, head = repo

    class Boom(FakeClient):
        def create(self, **kw):
            raise TimeoutError("api down")

    code = rr.main(["--base", base, "--head", head, "--pr", "7", "--repo", "o/r",
                    "--out", str(tmp_path / "o2"), "--mode", "enforce", "--no-comment"], client=Boom())
    assert code == 1
    data = json.loads((tmp_path / "o2" / "findings.json").read_text())
    assert data["agent_errors"]


def test_project_cannot_weaken_policy_from_its_own_pr(repo, tmp_path):
    """Config and waivers come from BASE: a change added in the PR must not take effect."""
    base, head = repo
    (Path.cwd() / ".security-gates").mkdir()
    (Path.cwd() / ".security-gates/config.yml").write_text("mode: shadow\nfail_on_agent_error: false\n")
    subprocess.run(["git", "add", "-A"], check=True)
    subprocess.run(["git", "commit", "-qm", "weaken"], check=True, capture_output=True)
    new_head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()

    class Boom(FakeClient):
        def create(self, **kw):
            raise TimeoutError("api down")

    code = rr.main(["--base", base, "--head", new_head, "--pr", "7", "--repo", "o/r",
                    "--out", str(tmp_path / "o3"), "--mode", "enforce", "--no-comment"], client=Boom())
    assert code == 1  # fail_on_agent_error stays true; PR config ignored


def test_docs_only_change_skips_ai(repo, tmp_path):
    base, _ = repo
    Path("README.md").write_text("hello\n")
    subprocess.run(["git", "add", "-A"], check=True)
    subprocess.run(["git", "commit", "-qm", "docs"], check=True, capture_output=True)
    prev = subprocess.run(["git", "rev-parse", "HEAD~1"], capture_output=True, text=True).stdout.strip()
    head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    client = FakeClient()
    code = rr.main(["--base", prev, "--head", head, "--pr", "8", "--repo", "o/r",
                    "--out", str(tmp_path / "o4"), "--mode", "enforce", "--no-comment"], client=client)
    assert code == 0 and client.calls == []


# ---------------------------------------------------------------- provider plumbing
class FakeProvider:
    """A provider object (not an Anthropic-style client): records which model each agent got."""
    name = "fake"

    def __init__(self):
        self.models = []

    def run(self, model, system, user, tool, max_tokens):
        self.models.append(model)
        assert tool["name"] == "report_findings" and max_tokens == 16000
        return [dict(good_raw()[0], line=3)], {"in": 5, "out": 2}


def test_agents_get_the_model_ids_of_the_configured_provider(repo, tmp_path):
    base, head = repo
    p = FakeProvider()
    code = rr.main(["--base", base, "--head", head, "--pr", "7", "--repo", "o/r", "--out", str(tmp_path / "o"),
                    "--mode", "shadow", "--no-comment"], client=p)
    assert code == 0 and len(p.models) == 4 and set(p.models) == {"gpt-6.2-astra"}  # default provider is openai


def test_wrong_config_stops_the_run_in_every_mode(repo, tmp_path, monkeypatch, capsys):
    base, head = repo
    cfg = rr.yaml.safe_load((rr.HERE.parent.parent / "config" / "default.yml").read_text())
    cfg["provider"] = "gemini"  # its model ids are blank in the default config
    monkeypatch.setattr(rr, "load_config", lambda b: cfg)
    code = rr.main(["--base", base, "--head", head, "--pr", "7", "--repo", "o/r", "--out", str(tmp_path / "o"),
                    "--mode", "shadow", "--no-comment"])
    assert code == 2 and "models.gemini.deep is empty" in capsys.readouterr().out
