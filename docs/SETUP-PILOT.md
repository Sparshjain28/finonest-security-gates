# Pilot setup: one repo, shadow mode (about 2 hours)

Shadow mode = the gate reads every PR and comments, but blocks nothing. Run it for 2 weeks on **one** repo first.

## What runs where (pilot)
| Part | Where | Why |
|---|---|---|
| Gate jobs (scanners, AI review, acks) | **GitHub-hosted runners** | fresh machine per job, nothing of yours to protect or patch. Free org: 2,000 minutes a month. |
| Dashboard | **your own VPS** (Docker) | live view, your data stays with you |
| AI | OpenAI API, key kept as a GitHub secret | never in code, never in chat |
| Self-hosted runner | **later, optional** | saves minutes; needs its own isolated VPS (see step 11) |

> **No GitHub organisation?** It works with a personal account too. Read `docs/PERSONAL-ACCOUNT.md` for the few steps that differ.

## Before you start
- [ ] A GitHub **organization** (not a personal account) and you are an owner.
- [ ] An OpenAI **project** key with a **monthly spend limit** (start low, for example $20). Create the key in the OpenAI dashboard; keep it in your password manager. **Never paste it in chat.**
- [ ] A VPS for the dashboard (not the one running production apps if you can avoid it), a domain name, DNS access.
- [ ] A pilot repo: active, a few developers, not the most critical one.

## Steps

### 1. Put the kit in its own private repo
1. In the org create a **private** repo named `finonest-security-gates`.
2. Unzip the kit and replace the placeholder org name in every file:
   `grep -rl "YOUR-ORG" . | xargs sed -i 's/YOUR-ORG/<your-real-org>/g'` (on Mac: `sed -i ''`).
3. Push it to `main`, then tag it: `git tag v2 && git push origin v2`. Projects call `@v2`.
4. Repo Settings > Actions > General > **Access**: choose "Accessible from repositories in the organization". Without this, other repos cannot use it.
5. Pin the actions to hashes once: `export GITHUB_TOKEN=...; scripts/pin-actions.sh .`, review `git diff`, commit, move the tag (`git tag v3 && git push origin v3 (a new tag each time; then change @v2 to @v3 in the callers)`).

### 2. Prove the AI key works (on your own machine, not in chat)
```bash
cd actions/ai-review && pip install -r requirements.txt
export OPENAI_API_KEY=...            # type it in your terminal only
curl -s https://api.openai.com/v1/models -H "Authorization: Bearer $OPENAI_API_KEY" | grep -o '"id": *"gpt[^"]*"'
python3 selftest.py --provider openai
```
- The curl lists the model ids your account really has. If `gpt-6.2-astra` or `gpt-6.2-sol` is missing, put the right ids in `config/default.yml` (`models.openai.deep` and `.fast`).
- `selftest.py` must print `OK` for both. If it says FAIL, fix this before going on. Commit config changes, move the tag.

### 3. Deploy the dashboard
Follow `dashboard/README.md` steps 1 to 6. In short: DNS `gates.<yourdomain>`, `.env` with three generated secrets, GitHub OAuth App, `docker compose up -d --build`, HTTPS (Caddy or nginx), org webhook with events Pull requests, Workflow runs, Workflow jobs.
Check: open the page, log in with GitHub (org members only), see an empty overview and a green "Live" dot. In GitHub the webhook's "Recent deliveries" should show a green ping.

### 4. Add the secrets
Org Settings > Secrets and variables > Actions, give access to the pilot repo:
- `OPENAI_API_KEY` = your key
- `DASHBOARD_TOKEN` = the `INGEST_TOKEN` from the dashboard `.env`

If your plan does not offer org secrets for private repos, add the same two in the pilot repo: Settings > Secrets and variables > Actions.

### 5. Add the files to the pilot repo (in one PR)
Copy from `templates/`:
| From | To in the pilot repo |
|---|---|
| `caller-security-gate.yml` | `.github/workflows/security-gate.yml` (set `mode: shadow`, `dashboard-url: https://gates.<domain>`, uncomment the `DASHBOARD_TOKEN` line) |
| `caller-workflow-lint.yml` | `.github/workflows/workflow-lint.yml` |
| `PULL_REQUEST_TEMPLATE.md`, `CODEOWNERS` (real team names), `dependabot.yml` | `.github/` |
| `.security-gates/` (config, waivers, data register) | same folder in repo root |
| `pre-commit-config.yaml` | `.pre-commit-config.yaml` |
| `SECURITY.md` | repo root |

Fill `data-register.yml` honestly: every personal-data field, purpose, retention, who receives it. Create teams `security`, `privacy`, `tech-leads` in the org first.
Merge this PR. (It is the first PR the gate sees, so expect it to run.)

### 6. Each developer installs the secret hook
`pip install pre-commit && pre-commit install` inside the repo.

### 7. First test PR
1. Branch, add a file with a deliberate flaw, for example SQL built by string concatenation and a logger line that prints a PAN number. Use obviously fake values.
2. Open a PR. Within about 10 minutes: one comment from the gate with findings, and the PR appears on the dashboard with reviewers moving.
3. Not working? Look in this order: Actions tab (red step), the webhook's recent deliveries, the dashboard container logs (`docker compose logs dashboard`).
4. Close the PR without merging.

### 8. Shadow period (2 weeks)
- Developers work normally. Nobody is blocked.
- Twice a week the security owner reads the dashboard: what is real, what is a false alarm.
- Keep a list of false alarms and misses. Change rules in the **kit repo** (skills, Semgrep rules), move the tag, re-test.
- Fix real Criticals and Highs the usual way.
- Watch the OpenAI spend page weekly. Raise or lower the project limit.
- Exit test, all true: false alarms are rare enough that developers still read comments; no gate outage; dashboard stable; spend is predictable.

### 9. Switch the pilot to enforce
Change `mode: shadow` to `mode: enforce` in the caller workflow (PR approved by the security owner). Critical and High now fail the check.
On the Free plan GitHub cannot make the check mandatory, so the rule is "nobody merges with a red gate". On Team, apply the ruleset: `scripts/apply-ruleset.sh <org> <repo>`, then check the three check names match the PR's checks list.

### 10. Roll out
One repo at a time using `docs/runbooks/repo-onboarding.md`. Keep the new repo in shadow for a week before enforce.

### 11. Optional: self-hosted runner (only after the pilot is stable)
- A **separate** VPS that holds no customer data and no production credentials. It runs code from pull requests.
- Prefer ephemeral runners (a fresh container per job).
- Org Settings > Actions > Runners > New self-hosted runner, add a label, change `runs-on` in the kit's workflows to that label.
- GitHub announced a small per-minute platform fee for self-hosted runners from March 2026. Check the current pricing page before deciding it saves money.
- Never use self-hosted runners on a public repo.

## What is not covered yet
- **Baseline audit of the existing code.** The engine reviews diffs. The existing code needs a one-time audit (ask for it next; it will be a separate tool).
- **Cost numbers for OpenAI.** Estimates so far used another vendor's prices. Use the shadow period's real spend page as the truth.
- Live runs were not tested end to end by me (no GitHub or OpenAI access from here). Step 7 is that test.

## Key rules to keep
Keys only in secret stores. No real customer data in test PRs. The gate files (`.github/`, `.security-gates/`) always need the security team's approval. If the AI cannot answer, the result is "not reviewed", never "no findings".
