"""Runs the DPDP Semgrep rules on the fixtures next to them and checks exact matches."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

SG = Path(__file__).resolve().parent.parent / "semgrep"

EXPECTED = {
    ("dpdp-rules.js", 3, "dpdp-js-personal-data-in-log"),
    ("dpdp-rules.js", 5, "dpdp-js-personal-data-in-log"),
    ("dpdp-rules.js", 7, "dpdp-js-tls-verification-disabled"),
    ("dpdp-rules.py", 9, "dpdp-python-personal-data-in-log"),
    ("dpdp-rules.py", 11, "dpdp-python-personal-data-in-log"),
    ("dpdp-rules.py", 13, "dpdp-python-personal-data-in-log"),
    ("dpdp-rules.py", 15, "dpdp-python-tls-verification-disabled"),
    ("dpdp-rules.txt", 2, "dpdp-personal-data-in-url"),
    ("dpdp-rules.txt", 4, "dpdp-plain-http-external-call"),
}


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")
def test_rules_match_exactly_the_bad_lines():
    r = subprocess.run(
        ["semgrep", "scan", "--metrics=off", "--quiet", "--json", "--config", "dpdp-rules.yml",
         "dpdp-rules.py", "dpdp-rules.js", "dpdp-rules.txt"],
        cwd=SG, capture_output=True, text=True, check=False)
    data = json.loads(r.stdout)
    got = {(Path(x["path"]).name, x["start"]["line"], x["check_id"].split(".")[-1]) for x in data["results"]}
    assert got == EXPECTED
    assert data["errors"] == []
