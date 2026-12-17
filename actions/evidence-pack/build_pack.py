#!/usr/bin/env python3
"""Build one audit evidence pack for a commit that landed on the default branch.

It records who approved, which checks ran and what the security gate reported
for the pull request behind the commit, then hashes the pack so later edits are
detectable. Store the result somewhere read-only (see README: audit-evidence repo).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

MARKER = "<!-- finonest-security-gate -->"


def api_get(url: str, token: str):
    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
        "User-Agent": "finonest-evidence-pack"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


def latest_reviews(reviews: list) -> list:
    """Final review state per reviewer (the latest non-comment review wins)."""
    final = {}
    for r in sorted(reviews, key=lambda x: x.get("submitted_at") or ""):
        if r.get("state") in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            final[(r.get("user") or {}).get("login", "?")] = {
                "reviewer": (r.get("user") or {}).get("login", "?"),
                "state": r["state"], "submitted_at": r.get("submitted_at"),
                "commit": r.get("commit_id")}
    return list(final.values())


def build_pack(*, repo: str, merge_sha: str, pr: dict, reviews: list, check_runs: list,
               gate_comment: str, now: str | None = None) -> dict:
    checks = [{"name": c.get("name"), "status": c.get("status"), "conclusion": c.get("conclusion"),
               "url": c.get("html_url")} for c in check_runs]
    approvals = latest_reviews(reviews)
    author = (pr.get("user") or {}).get("login")
    pack = {
        "repo": repo,
        "merge_commit": merge_sha,
        "pull_request": {
            "number": pr.get("number"), "title": pr.get("title"), "author": author,
            "head_sha": (pr.get("head") or {}).get("sha"), "base_ref": (pr.get("base") or {}).get("ref"),
            "labels": [lbl.get("name") for lbl in pr.get("labels", [])],
            "merged_at": pr.get("merged_at"), "url": pr.get("html_url"),
        },
        "approvals": approvals,
        "self_approval_present": any(a["reviewer"] == author and a["state"] == "APPROVED" for a in approvals),
        "check_runs": checks,
        "failed_checks": [c["name"] for c in checks if c["conclusion"] not in (None, "success", "neutral", "skipped")],
        "security_gate_summary": gate_comment,
        "generated_at": now or datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    return pack


def write_pack(pack: dict, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    pr = pack["pull_request"].get("number") or "unknown"
    path = out_dir / f"pr-{pr}-{pack['merge_commit'][:10]}.json"
    data = json.dumps(pack, indent=2, sort_keys=True)
    path.write_text(data)
    digest = hashlib.sha256(data.encode()).hexdigest()
    path.with_suffix(".sha256").write_text(f"{digest}  {path.name}\n")
    return path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--sha", required=True)
    ap.add_argument("--out", default="evidence")
    args = ap.parse_args(argv)
    token = os.environ["GITHUB_TOKEN"]
    base = f"https://api.github.com/repos/{args.repo}"
    prs = api_get(f"{base}/commits/{args.sha}/pulls", token)
    if not prs:
        print("No pull request found for this commit (direct push?). Recording that fact.")
        pack = {"repo": args.repo, "merge_commit": args.sha, "pull_request": {"number": None},
                "warning": "commit reached the default branch without a pull request",
                "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        write_pack(pack, Path(args.out))
        return 0
    n = prs[0]["number"]
    pr = api_get(f"{base}/pulls/{n}", token)
    reviews = api_get(f"{base}/pulls/{n}/reviews?per_page=100", token)
    checks = api_get(f"{base}/commits/{pr['head']['sha']}/check-runs?per_page=100", token).get("check_runs", [])
    comments = api_get(f"{base}/issues/{n}/comments?per_page=100", token)
    gate = next((c["body"] for c in comments if MARKER in (c.get("body") or "")), "")
    path = write_pack(build_pack(repo=args.repo, merge_sha=args.sha, pr=pr, reviews=reviews,
                                 check_runs=checks, gate_comment=gate), Path(args.out))
    print(f"Wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
