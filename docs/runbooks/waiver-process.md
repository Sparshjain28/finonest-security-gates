# Runbook: waiving a finding

Use only when a fix cannot ship now and the risk is understood.

1. Developer writes the entry in `.security-gates/waivers.yml` with: `fingerprint` (bottom of the finding in the PR comment), `reason` (include the compensating control), `approved_by`, `granted`, `expires` (at most 30 days after `granted`). The waiver goes in a **separate PR** approved first, because the gate reads waivers from the base branch.
2. Security owner reviews in the PR (CODEOWNERS enforces this). They check: is the control real, is the exposure limited, is there a dated plan?
3. Merge. The gate ignores that finding until the expiry date, then it blocks again.
4. The dashboard marks waived findings. The weekly review reads `waivers.yml` and renews or fixes those expiring within 7 days.
5. Never waive: a live secret (rotate it), a bureau pull without consent, plaintext identity documents in open storage.
