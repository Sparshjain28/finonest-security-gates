import json
from pathlib import Path

import yaml

import build_pack as bp
import check_pr_acks as acks

RULES = yaml.safe_load((Path(__file__).resolve().parent.parent / "config/default.yml").read_text())["acks"]

BODY_OK = """
- [x] <!-- ack:code_reviewed --> reviewed
- [x] <!-- ack:findings_handled --> handled
- [ ] <!-- ack:privacy_mapped --> mapped
- [ ] <!-- ack:security_accepted --> accepted
"""


def test_glob_match():
    assert acks.glob_match("src/consent/api.py", "**/consent/**")
    assert acks.glob_match("consent/api.py", "**/consent/**")
    assert acks.glob_match("a/b/Dockerfile", "**/Dockerfile")
    assert acks.glob_match("Dockerfile", "**/Dockerfile")
    assert not acks.glob_match("src/consentual.py", "**/consent/**")
    assert acks.glob_match(".github/workflows/x.yml", ".github/**")


def test_plain_change_needs_only_always_acks():
    assert acks.evaluate(BODY_OK, ["src/utils.py"], RULES) == []


def test_personal_data_change_needs_privacy_ack():
    missing = acks.evaluate(BODY_OK, ["src/models/applicant.py"], RULES)
    assert len(missing) == 1 and "privacy_mapped" in missing[0] and "not ticked" in missing[0]


def test_pipeline_change_needs_security_ack():
    missing = acks.evaluate(BODY_OK, [".github/workflows/security-gate.yml"], RULES)
    assert any("security_accepted" in m for m in missing)


def test_missing_checkbox_block_reported():
    missing = acks.evaluate("no template here", ["src/a.py"], RULES)
    assert len(missing) == 2 and all("missing from the PR description" in m for m in missing)


def test_all_ticked_passes():
    body = BODY_OK.replace("[ ]", "[x]")
    assert acks.evaluate(body, ["src/models/a.py", ".github/x.yml"], RULES) == []


def test_latest_review_wins_and_self_approval_flagged(tmp_path):
    pr = {"number": 5, "title": "t", "user": {"login": "dev"}, "head": {"sha": "h" * 40},
          "base": {"ref": "main"}, "labels": [{"name": "x"}], "merged_at": "2026-12-15T10:00:00Z"}
    reviews = [
        {"user": {"login": "lead"}, "state": "CHANGES_REQUESTED", "submitted_at": "2026-12-15T08:00:00Z"},
        {"user": {"login": "lead"}, "state": "APPROVED", "submitted_at": "2026-12-15T09:00:00Z", "commit_id": "c1"},
        {"user": {"login": "dev"}, "state": "APPROVED", "submitted_at": "2026-12-15T09:30:00Z"},
        {"user": {"login": "bot"}, "state": "COMMENTED", "submitted_at": "2026-12-15T09:40:00Z"},
    ]
    checks = [{"name": "gate / AI review", "status": "completed", "conclusion": "success"},
              {"name": "gate / Scanners", "status": "completed", "conclusion": "failure"}]
    pack = bp.build_pack(repo="o/r", merge_sha="m" * 40, pr=pr, reviews=reviews, check_runs=checks,
                         gate_comment="summary", now="2026-12-15T10:00:00+00:00")
    states = {a["reviewer"]: a["state"] for a in pack["approvals"]}
    assert states == {"lead": "APPROVED", "dev": "APPROVED"}
    assert pack["self_approval_present"] is True
    assert pack["failed_checks"] == ["gate / Scanners"]
    path = bp.write_pack(pack, tmp_path)
    digest = path.with_suffix(".sha256").read_text().split()[0]
    import hashlib
    assert digest == hashlib.sha256(path.read_text().encode()).hexdigest()
    assert json.loads(path.read_text())["repo"] == "o/r"
