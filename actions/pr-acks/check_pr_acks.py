#!/usr/bin/env python3
"""Check that the pull request description has the right acknowledgements ticked.

The PR template holds lines such as
    - [ ] <!-- ack:code_reviewed --> Code reviewed by someone who did not write it
Which acknowledgements are required depends on the files the PR touches
(config/default.yml -> acks). Ticking a box is a declaration by the author;
WHO may approve is enforced by GitHub branch protection and CODEOWNERS.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ACK_RE = re.compile(r"^\s*[-*]\s*\[( |x|X)\]\s*<!--\s*ack:([a-z_]+)\s*-->", re.M)


def glob_match(path: str, pattern: str) -> bool:
    """Glob with `**` support: `**/` matches any folders (or none), `*` stays within a folder."""
    rx, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            rx += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            rx += ".*"
            i += 2
        elif pattern[i] == "*":
            rx += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            rx += "[^/]"
            i += 1
        else:
            rx += re.escape(pattern[i])
            i += 1
    return re.fullmatch(rx, path) is not None


def parse_acks(body: str) -> dict:
    return {m.group(2): m.group(1).lower() == "x" for m in ACK_RE.finditer(body or "")}


def required_acks(paths: list, rules: dict) -> dict:
    """Return {ack_id: reason}."""
    need = {a: "always required" for a in rules.get("always", [])}
    for ack, patterns in (rules.get("by_path") or {}).items():
        for p in paths:
            if any(glob_match(p, pat) for pat in patterns):
                need.setdefault(ack, f"PR touches {p}")
                break
    return need


def evaluate(body: str, paths: list, rules: dict):
    have = parse_acks(body)
    need = required_acks(paths, rules)
    missing = []
    for ack, why in need.items():
        if ack not in have:
            missing.append(f"`{ack}` is missing from the PR description ({why})")
        elif not have[ack]:
            missing.append(f"`{ack}` is not ticked ({why})")
    return missing


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--mode", default="shadow")
    args = ap.parse_args(argv)
    cfg = yaml.safe_load((HERE.parent.parent / "config" / "default.yml").read_text())
    names = subprocess.run(
        ["git", "-c", "core.quotepath=false", "diff", "--name-only", f"{args.base}...{args.head}"],
        capture_output=True, text=True, check=True).stdout.split("\n")
    paths = [n for n in names if n]
    missing = evaluate(os.environ.get("PR_BODY", ""), paths, cfg.get("acks", {}))
    if not missing:
        print("All required acknowledgements are ticked.")
        return 0
    for m in missing:
        print(f"::warning::{m}" if args.mode != "enforce" else f"::error::{m}")
    return 1 if args.mode == "enforce" else 0


if __name__ == "__main__":
    sys.exit(main())
