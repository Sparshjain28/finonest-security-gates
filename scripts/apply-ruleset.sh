#!/usr/bin/env bash
# Apply the "main - protected" ruleset to every repo you name. Needs GitHub Team (private repos) and `gh` logged in
# as an org admin.   Usage: scripts/apply-ruleset.sh YOUR-ORG repo1 repo2 ...
# What it enforces: pull request needed, 1 approval, code owners must approve, the person who pushed last cannot
# approve (so nobody merges their own work), stale approvals dropped on new pushes, conversations resolved,
# the three gate checks must pass on the latest commit, no force-push, no branch delete, linear history.
# Check names are "<caller job id> / <job name>". After the first PR run, confirm them in the PR checks list.
set -euo pipefail
org="${1:?org}"; shift
here="$(cd "$(dirname "$0")/.." && pwd)"
for repo in "$@"; do
  echo "== $org/$repo"
  gh api -X POST "repos/$org/$repo/rulesets" --input "$here/templates/ruleset-main.json" --silent \
    && echo "ruleset created" || echo "FAILED (already exists, or plan does not allow it)"
done
