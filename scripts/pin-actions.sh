#!/usr/bin/env bash
# Replace action tags (actions/checkout@v4) with full commit hashes, keeping the tag as a comment.
# A tag can be moved by whoever takes over that action; a commit hash cannot.
# Needs internet and a GitHub token (read access to public repos is enough).
#   export GITHUB_TOKEN=...      # or: gh auth login
#   scripts/pin-actions.sh <folder-with-workflows>
# Re-run after Dependabot bumps. Dependabot (templates/dependabot.yml) keeps pinned hashes up to date.
set -euo pipefail
dir="${1:-.}"
if command -v pinact >/dev/null 2>&1; then
  pinact run -u "$dir"/.github/workflows/*.yml "$dir"/actions/*/action.yml 2>/dev/null || pinact run "$dir"/.github/workflows/*.yml
else
  pip install --quiet --break-system-packages zizmor
  zizmor --fix=all --no-progress "$dir" || true
fi
echo "Review the diff (git diff), run the tests, commit."
