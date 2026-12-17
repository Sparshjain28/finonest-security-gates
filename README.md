# finonest-security-gates

One private repo that gives every Finonest project the same automatic pipeline:

```
push / PR  ->  scanners  ->  AI reviewers  ->  fix and push again  ->  acknowledgements
           ->  (release candidate) staging VAPT  ->  merge  ->  evidence pack
```

Only the pushed change is reviewed (the PR diff), never the whole repo. It runs on GitHub-hosted runners, or on a runner you host yourself. The dashboard (next to this kit) is hosted by you.

## What is in this repo

| Path | What it is |
|---|---|
| `actions/ai-review/` | `run_review.py` + four reviewer prompts (`agents/*.md`). Sends the redacted diff to the AI you choose (OpenAI, Claude or Gemini, see `providers.py`), keeps only findings with evidence, comments on the PR, blocks merge in `enforce` mode. `selftest.py` proves your key and model ids work |
| `actions/scanners/` | gitleaks (secrets), Semgrep (new findings only, plus our DPDP rules), Trivy (dependencies, containers, IaC) |
| `actions/pr-acks/` | Checks the PR description has the right acknowledgement boxes ticked for the files touched |
| `actions/evidence-pack/` | Builds a hashed audit pack (approvals, checks, gate summary) when code lands on `main` |
| `.github/workflows/security-gate.yml` | Reusable workflow every project calls on each PR |
| `.github/workflows/staging-vapt.yml` | Reusable ZAP + Nuclei run against STAGING |
| `.github/workflows/release-evidence.yml` | Reusable: evidence pack + SBOM, pushed to the evidence repo |
| `config/default.yml` | Central policy: models, agents, fail-closed rules, waiver limit, SLAs, acknowledgement rules |
| `semgrep/dpdp-rules.yml` | Custom DPDP rules (personal data in logs or URLs, TLS checks off, plain http) with fixtures |
| `templates/` | Files to copy into each project repo (caller workflows, PR template, CODEOWNERS, waivers, data register, pre-commit) |
| `tests/` | Run `python -m pytest -q` |

## Set it up, in this order

### 0. Decide first
- Counsel confirms that code diffs may go to an external AI API (the diff is redacted for secrets, PAN, Aadhaar and mobile numbers first, but it is still your code).
- Name a security owner and a privacy owner. They become the GitHub teams `security` and `privacy`.

### 1. Create this repo and replace the placeholder
1. Create a **private** repo `finonest-security-gates` in your organisation and push this folder.
2. Replace the placeholder organisation name everywhere:
   `grep -rl YOUR-ORG . | xargs sed -i 's/YOUR-ORG/your-github-org/g'`
3. Repo Settings > Actions > General > **Access**: choose "Accessible from repositories in the organization".
4. Tag it: `git tag v2 && git push origin v2`. Projects pin `@v2`. Move the tag only after review, because a change here changes the gate for every repo.
5. Pin versions: Docker images in `actions/scanners/action.yml` and the workflows use `:latest`. After your first green run, replace them with exact tags or digests (supply-chain hygiene). Same for the SDKs in `actions/ai-review/requirements.txt`.

### 2. AI provider, key and spend limit
The AI is chosen in one place, `config/default.yml`: `provider: openai` (or `anthropic`, `gemini`) and the model
ids under `models:`. A project cannot change the provider or the endpoint, because that decides where code goes.

1. Create a key used only by this gate, in the provider's console, and put a **monthly spend limit** on it.
   Use the provider's paid API. Check its data-retention and training terms for your tier before sending code.
   (OpenAI calls are sent with `store: false`.)
2. Give the key to the gate in ONE of two ways. Never put it in a repo, a chat, or a config file.
   - GitHub-hosted: org secret `OPENAI_API_KEY` (Settings > Secrets and variables > Actions).
   - Your own runner machine: in the runner's environment file (`.env` of the runner service, `chmod 600`).
     Then no GitHub secret is needed and the key never leaves your server.
3. Prove it works, once, on the machine that runs the gate:
   `pip install -r actions/ai-review/requirements.txt && OPENAI_API_KEY=... python actions/ai-review/selftest.py`
   It prints `OK` per model tier or the exact reason it failed. Copy model ids from your own account
   (OpenAI: `GET /v1/models`) into `config/default.yml` if the defaults differ.

**Switching AI later:** change `provider:` (and fill `models:` for it), set that provider's key, run `selftest.py --provider <name>`,
tag a new release. Nothing else changes. Prompts were written model-neutral but findings differ between models, so
re-run shadow mode for a week after a switch and compare before you enforce.

### 3. Pilot on one repo (shadow mode)
Copy into the project repo:

| From `templates/` | To |
|---|---|
| `caller-security-gate.yml` | `.github/workflows/security-gate.yml` |
| `PULL_REQUEST_TEMPLATE.md` | `.github/PULL_REQUEST_TEMPLATE.md` |
| `CODEOWNERS` | `.github/CODEOWNERS` |
| `.security-gates/` (whole folder) | `.security-gates/` |
| `pre-commit-config.yaml` | `.pre-commit-config.yaml` |

Fill `.security-gates/data-register.yml` with the personal data this repo really handles.
Set `test-command` in the caller if you want tests in the gate. Merge to `main`. From now on every PR
gets the scanners, the AI review comment and the acknowledgement check, in **shadow mode** (nothing blocks).

### 4. Branch protection (Settings > Branches or Rulesets) on `main`
- Require a pull request, at least 1 approval, dismiss stale approvals on new commits.
- Require review from Code Owners.
- Require status checks: pick the gate's checks from the list after the first run (Scanners, AI review,
  Acknowledgements, and Tests if used).
- Block force pushes and deletions. Do not allow bypass, not even for admins.
- `.github/` and `.security-gates/` are owned by the security team in CODEOWNERS, so nobody can weaken the gate in a normal PR.

### 5. Two weeks of shadow mode
Tech leads mark findings useful or noise. Tune `actions/ai-review/agents/*.md` and `semgrep/dpdp-rules.yml`
here, retag, and the change reaches every repo. Add old known issues to `.trivyignore` (security-owned) so only new ones block.

### 6. Switch on blocking
Change `mode: shadow` to `mode: enforce` in the project's caller workflow (security-owned file).
Critical and High findings, an agent that crashed, or a PR too large to review now fail the check, and the
acknowledgement check fails if boxes are missing. Roll out repo by repo, riskiest first.

### 7. Staging VAPT (needs a staging server)
Stand up a staging copy of the app, separate from production, with test data only and a firewall that
allows your team and GitHub runners. Copy `templates/caller-staging-vapt.yml`, set `target-url`. The workflow
refuses URLs that do not look like staging. Start with the passive ZAP baseline; use `full-scan: true` (active attack)
only on staging you own, with the team told in advance. This does not replace the quarterly external VAPT.

### 8. Evidence repo
Create a private repo `audit-evidence`, restricted to the CTO and compliance. Create a fine-grained token with
contents write on that repo only, store it as secret `EVIDENCE_REPO_TOKEN`. Copy
`templates/caller-release-evidence.yml`. Each merge to `main` adds a hashed pack and an SBOM. Ask counsel how long to keep them.

## How a waiver works
The gate prints an id (`abc123def456`) under each finding. To accept a finding, open a separate PR that adds it to
`.security-gates/waivers.yml` with `approved_by`, `reason`, `granted`, `expires` (max 30 days). The security team
approves it via CODEOWNERS. The file is read from the base branch, so a PR cannot waive its own findings.

## Design rules (why it is built this way)
- **Evidence or it is dropped.** A finding must name a real file, a real changed line and quote code that is in the diff. Invented claims are discarded and counted in the PR comment.
- **Fail closed.** In enforce mode a crashed agent or an unreviewed part of a large PR fails the check. Silence is never a pass.
- **The PR cannot change its own rules.** Config and waivers come from the base branch; the gate workflows are pinned to a tag in this repo.
- **Untrusted input.** The diff and PR title are wrapped as untrusted data in every prompt. Agents only produce findings through one tool and cannot run commands or merge.
- **Privacy by default.** Secrets, PAN, Aadhaar and mobile numbers are redacted before sending. Key files, `.env` files and data files (`.csv`, `.xlsx`, `.dump`, `.sqlite`) never leave the runner; they are listed in the PR comment for human review.
- **Only your own branches.** The caller skips fork PRs because forks get no secrets and are untrusted.

## Costs and limits
- Cost is mostly AI API calls: up to 4 agents x diff chunks per PR push. Use `max_total_chars` and per-agent `model: fast` in `.security-gates/config.yml` to control it, and the Console spend limit as a hard cap.
- A diff-only review cannot see bugs that depend on untouched code. Keep the full baseline audit, dependency scans and the quarterly external VAPT.
- The AI review is an assistant, not a certified audit. DPDP, RBI and lender requirements still need your counsel and a certified tester.

## What has and has not been tested
- Tested offline (46 tests besides the Semgrep ones): diff parsing, redaction, evidence validation, dedupe, waivers, fail-closed decisions, config tamper-resistance, acknowledgement rules, evidence pack, DPDP Semgrep rules on fixtures, the whole review run with a faked provider against a real temporary git repo, and the real OpenAI, Anthropic and Gemini SDKs against a fake HTTP server (request shape, reply parsing, missing tool call = error).
- **Not tested here:** the GitHub Actions YAML on a live runner, real AI API calls (run `selftest.py` for this; Gemini is the least proven path), Docker image behaviour (gitleaks, Trivy, ZAP, Nuclei) and posting the PR comment. Expect to fix small things in your first pilot run. Do the pilot in shadow mode for that reason.

## Dashboard (live view)

`dashboard/` is a small self-hosted web app (FastAPI + SQLite, no build step) that shows every PR going through the gate, live: running reviewers, findings, would-block or blocked. Login is GitHub, org members only. It receives GitHub webhooks plus an optional feed from the review engine (`actions/ai-review/report.py`, metadata only, never code). Setup: `dashboard/README.md`. It is a window, not the lock: merge blocking stays in GitHub's required check.

## Skills, process and runbooks

- `skills/` has 8 checklists (`SKILL.md`). Five are loaded into the AI reviewers automatically (`config/default.yml`, `agents[].skills`); a project can add skills but cannot remove the central ones. Three are for people and for Claude: threat modeling, VAPT playbook, incident response. They can also be copied to `.claude/skills/` for local use.
- `docs/SETUP-PILOT.md` is the step-by-step setup for one pilot repo in shadow mode (kit repo, OpenAI key, dashboard, secrets, first test PR, rollout).
- `docs/PERSONAL-ACCOUNT.md` lists what differs if you have no GitHub organisation yet.
- `docs/PROCESS.md` is the whole process on one page: roles, the daily flow, waivers, release, rollout plan, cadence.
- `docs/runbooks/` has step lists for a leaked secret, a breach, a VAPT cycle, onboarding a repo and waivers.
- `templates/` also has a GitHub ruleset (`ruleset-main.json`, apply with `scripts/apply-ruleset.sh`), Dependabot with a 7-day cooldown, `SECURITY.md` and a workflow-lint job.
- `scripts/pin-actions.sh` pins GitHub Actions to commit hashes. This needs the internet and a GitHub token, so it was **not** run here: the workflows still use version tags (`@v4`). Run it once before production use.
