"""Skills: well-formed, wired to the reviewers, safe to load, and the pipeline files stay lint-clean."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

import run_review as rr
from test_review import good_raw, repo  # noqa: F401  (repo is a fixture)

ROOT = Path(__file__).resolve().parent.parent
SKILLS = sorted(p.parent.name for p in (ROOT / "skills").glob("*/SKILL.md"))
CENTRAL = yaml.safe_load((ROOT / "config/default.yml").read_text())


def test_there_are_eight_skills():
    assert SKILLS == ["ci-pipeline-hardening", "dpdp-privacy-review", "fintech-lending-security", "incident-response",
                      "llm-feature-security", "secure-code-review", "threat-modeling", "vapt-playbook"]


@pytest.mark.parametrize("name", SKILLS)
def test_skill_file_is_well_formed(name):
    text = (ROOT / "skills" / name / "SKILL.md").read_text()
    m = re.match(r"^---\nname: ([a-z0-9-]+)\ndescription: (.+)\n---\n", text)
    assert m, "front matter needs name and description"
    assert m.group(1).startswith("finonest-") and "<" not in m.group(2) and len(m.group(2)) <= 300
    assert len(text) <= rr.MAX_SKILL_CHARS
    assert "sk-" not in text and "AKIA" not in text  # no key-like strings


def test_every_skill_named_in_the_default_config_exists_and_loads():
    for ag in CENTRAL["agents"]:
        assert rr.NAME_RE.match(ag["name"]) and (ROOT / "actions/ai-review/agents" / f"{ag['name']}.md").is_file()
        assert rr.load_skills(ag.get("skills")) or not ag.get("skills")


def test_loader_rejects_traversal_and_unknown_names():
    for bad in ("../config", "..", "a/b", "NOPE", "", "x" * 80, 5):
        with pytest.raises(ValueError):
            rr.load_skills([bad])
    with pytest.raises(ValueError, match="not found"):
        rr.load_skills(["no-such-skill"])


def test_loader_strips_front_matter_and_labels_each_skill():
    text = rr.load_skills(["secure-code-review", "dpdp-privacy-review"])
    assert "### Skill: secure-code-review" in text and "### Skill: dpdp-privacy-review" in text
    assert "description:" not in text and text.count("---\nname:") == 0


def test_project_cannot_remove_central_skills_but_can_add(monkeypatch):
    project = ("agents:\n  - name: security_tester\n    model: fast\n    skills: [threat-modeling]\n"
               "  - name: dpdp_privacy\n    model: deep\n")
    monkeypatch.setattr(rr, "git_show_base", lambda base, path: project if path.endswith("config.yml") else "")
    cfg = rr.load_config("base")
    by = {a["name"]: a for a in cfg["agents"]}
    assert by["security_tester"]["skills"] == ["secure-code-review", "ci-pipeline-hardening", "llm-feature-security",
                                               "threat-modeling"]
    assert by["dpdp_privacy"]["skills"] == ["dpdp-privacy-review"]  # dropped from the project list, still applied


class Recorder:
    name = "rec"

    def __init__(self):
        self.systems = []

    def run(self, model, system, user, tool, max_tokens):
        self.systems.append(system)
        return [], {"in": 1, "out": 1}


def test_reviewers_receive_their_checklists_in_the_prompt(repo, tmp_path):  # noqa: F811
    base, head = repo
    r = Recorder()
    code = rr.main(["--base", base, "--head", head, "--pr", "7", "--repo", "o/r", "--out", str(tmp_path / "o"),
                    "--mode", "shadow", "--no-comment"], client=r)
    assert code == 0 and len(r.systems) == 4
    sec = next(s for s in r.systems if "application security tester" in s)
    assert "Skill: secure-code-review" in sec and "Skill: ci-pipeline-hardening" in sec and "Skill: llm-feature-security" in sec
    assert "Skill: dpdp-privacy-review" in next(s for s in r.systems if "Skill: dpdp-privacy-review" in s)
    assert any("Skill: fintech-lending-security" in s for s in r.systems)
    assert all("untrusted" in s.lower() for s in r.systems)  # common rules still present after the checklists


def test_missing_skill_stops_the_run_in_every_mode(repo, tmp_path, monkeypatch, capsys):  # noqa: F811
    base, head = repo
    cfg = yaml.safe_load((ROOT / "config/default.yml").read_text())
    cfg["agents"][1]["skills"] = ["secure-code-review", "ghost-skill"]
    monkeypatch.setattr(rr, "load_config", lambda b: cfg)
    code = rr.main(["--base", base, "--head", head, "--pr", "7", "--repo", "o/r", "--out", str(tmp_path / "o"),
                    "--mode", "shadow", "--no-comment"], client=Recorder())
    assert code == 2 and "ghost-skill" in capsys.readouterr().out


@pytest.mark.skipif(shutil.which("zizmor") is None, reason="zizmor not installed")
def test_our_pipeline_files_have_no_findings_except_unpinned_actions():
    """Pinning needs real commit hashes from GitHub (scripts/pin-actions.sh). Everything else must stay clean."""
    out = subprocess.run(["zizmor", "--offline", "--no-progress", "--format", "plain", str(ROOT)],
                         capture_output=True, text=True).stdout
    kinds = set(re.findall(r"^(?:error|warning)\[([a-z-]+)\]", out, flags=re.M))
    assert kinds <= {"unpinned-uses"}, kinds
