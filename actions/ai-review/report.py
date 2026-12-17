"""Optional live feed to the dashboard. If DASHBOARD_URL and DASHBOARD_TOKEN are not set, nothing happens.

Rules: it can never fail or slow down the gate (short timeout, every error is swallowed), and it sends
metadata only: severity, title, file, line, counts. No diff, no code, no evidence text, no explanation.
"""
from __future__ import annotations

import json
import os
import urllib.request
from urllib.parse import urlparse


def _target():
    base = os.environ.get("DASHBOARD_URL", "").strip().rstrip("/")
    token = os.environ.get("DASHBOARD_TOKEN", "").strip()
    if not base or not token:
        return None
    host = urlparse(base).hostname
    if not (base.startswith("https://") or host in ("localhost", "127.0.0.1")):
        print("::warning::DASHBOARD_URL must be https:// (the token would travel in clear text); dashboard skipped")
        return None
    return base, token


def _post(path: str, payload: dict) -> None:
    target = _target()
    if not target:
        return
    base, token = target
    try:
        req = urllib.request.Request(
            base + path, data=json.dumps(payload).encode(), method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
        urllib.request.urlopen(req, timeout=5).read()
    except Exception as e:  # never break the gate because the dashboard is down
        print(f"::warning::dashboard not updated ({type(e).__name__})")


class Reporter:
    def __init__(self, repo: str, pr: int, head: str):
        self.repo, self.pr, self.head = repo, int(pr), head

    def progress(self, stage: str, detail: str = "") -> None:
        if self.pr <= 0:
            return  # push mode (no pull request): the dashboard tracks pull requests only
        _post("/ingest/progress", {"repo": self.repo, "pr": self.pr, "head_sha": self.head,
                                   "stage": stage[:80], "detail": detail[:300]})

    def report(self, *, mode: str, passed: bool, reasons, provider: str, usage: dict, dropped: int, findings) -> None:
        if self.pr <= 0:
            return
        run_id = os.environ.get("GITHUB_RUN_ID", "")
        items = []
        for f in findings[:200]:
            items.append({"fingerprint": str(f.get("fingerprint", ""))[:64], "severity": f["severity"],
                          "category": str(f.get("category", ""))[:80], "title": str(f.get("title", ""))[:300],
                          "file": str(f.get("file", ""))[:300], "line": int(f.get("line") or 0),
                          "agents": [str(a)[:40] for a in (f.get("agents") or [])][:10],
                          "waived": bool(f.get("waived"))})
        _post("/ingest/report", {
            "repo": self.repo, "pr": self.pr, "head_sha": self.head,
            "run_id": int(run_id) if run_id.isdigit() else None, "mode": mode, "passed": bool(passed),
            "reasons": [str(r)[:300] for r in reasons][:20], "provider": provider[:20],
            "tokens_in": int(usage.get("in", 0)), "tokens_out": int(usage.get("out", 0)),
            "dropped": int(dropped), "findings": items})
