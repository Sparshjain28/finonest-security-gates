# The security process, start to finish

One page for the whole team. The tools check the code; this page says who does what.

## 1. The picture

```
 Developer                GitHub                     Security gate (our server + OpenAI)            Merge
 ---------                ------                     ----------------------------------            -----
 pre-commit hook   --->   branch + pull request --->  1 Scanners      secrets, code, dependencies   --+
 (secrets stop             (template with ticks)      2 AI review      4 reviewers read the diff       |  all must be green
  before commit)                                      3 Acknowledgements  ticks match what changed     |  + code owner approves
                                                      4 Project tests                                  |  + not your own PR
                                                      Dashboard shows it live                        --+--> merge to main
                                                                                                           |
                                                      Release candidate on staging: ZAP + Nuclei  <-------+
                                                      Evidence pack (SBOM, reports, hashes)  --->  production, with approval
```

Only the **changed lines** of a pull request are reviewed. The existing code gets a separate one-time baseline audit.

## 2. Roles
| Role | Who | Does |
|---|---|---|
| Security owner | CTO, or a named delegate | owns the gate, approves waivers, runs incidents, owns the policy files |
| Tech lead | one per product | approves PRs, makes sure Critical and High are fixed |
| Developer | everyone who pushes | fixes findings, ticks the acknowledgements honestly |
| Privacy owner | named person | keeps the data register and consent flows right, handles data requests |
| Incident lead | security owner, backup named | runs `docs/runbooks/` playbooks |

Nobody merges their own PR. The person who pushed last cannot be the approver.

## 3. A normal change
1. **Branch and code.** The pre-commit hook blocks keys and private keys before they enter Git history.
2. **Open the PR.** Fill the template: what and why, and the acknowledgement ticks.
3. **The gate runs (about 5 to 10 minutes)** and posts one comment. The dashboard shows which reviewer is running.
4. **Read the comment.** Each finding has severity, file and line, the attack in plain words and a fix idea.
   - **Critical or High**: fix, push again. The gate re-runs on every push, and the old result never counts for the new commit.
   - **Medium or Low**: fix now or open a ticket within the SLA.
   - **You think it is wrong**: reply on the PR, do not tick "findings handled" yet. A human (tech lead or security owner) decides. AI findings are checked against the diff, but they can still be mistaken.
5. **Ticks.** The checker compares your ticks with the files you touched. Touching consent, models, migrations, KYC or bureau code needs "privacy mapped" and an updated data register. Touching auth, payments, lenders, infrastructure or `.github/` needs the security owner's review.
6. **Review and merge.** A code owner approves, all checks are green, merge. In **shadow** mode the gate only reports; in **enforce** mode Critical and High findings block.

## 4. What each check catches
| Check | Catches | Blocks in enforce mode |
|---|---|---|
| gitleaks | keys, tokens, passwords in the PR's commits | any hit |
| Semgrep + DPDP rules | new insecure patterns; personal data in logs or URLs; TLS verification turned off; plain-http calls to outside services | new findings |
| Trivy | known-vulnerable dependencies, bad Dockerfiles, IaC mistakes | High and Critical with a fix available |
| AI review (4 reviewers) | access control, injection, DPDP, lending-domain mistakes, pipeline changes, AI-feature risks | non-waived Critical and High |
| Acknowledgements | missing privacy or security sign-off | missing ticks |
| Project tests | broken behaviour | failing tests |
| Staging scan (ZAP, Nuclei) | live misconfigurations, known CVEs on the running app | ZAP failures and Nuclei High or Critical (this workflow fails; it is a release check, not a PR check) |

Each AI reviewer carries checklists (skills): `secure-code-review`, `ci-pipeline-hardening`, `llm-feature-security`, `dpdp-privacy-review`, `fintech-lending-security`. Humans use `threat-modeling`, `vapt-playbook` and `incident-response`.

## 5. Waivers (when a fix cannot happen now)
1. Add an entry to `.security-gates/waivers.yml`: `fingerprint` (from the bottom of the finding in the PR comment), `reason`, `approved_by`, `granted`, `expires` (30 days after `granted` at most).
2. The change to that file needs the security owner (CODEOWNERS). Waivers are read from the **base branch**, so a PR cannot waive itself.
3. At expiry the finding blocks again. Renew only with a written reason and a plan. Waived findings are marked on the dashboard; the weekly review reads `waivers.yml` for entries about to expire.

## 6. Design time and release time
- **New feature that touches customer data, lenders, money, auth, uploads or AI**: 30 to 60 minutes of threat modeling before coding (`skills/threat-modeling`). Save it with the PR.
- **Release candidate**: deploy to staging, the staging scan runs, the tech lead reads the result, the evidence pack is created, the security owner approves the production deploy.
- **Hotfix**: same gate. No bypass. If the gate is down, the security owner approves in writing and the PR is re-checked afterwards.

## 7. Rollout plan
| Week | Step |
|---|---|
| 0 | Install on one pilot repo in **shadow** mode. Run `selftest.py` on the server. Set up dashboard, webhook, secrets. One-time baseline audit of that repo. |
| 1 to 2 | Developers see comments but nothing blocks. Collect false alarms; tune skills and rules. Fix real Criticals and Highs. |
| 3 | Switch the pilot to **enforce**. Add the other repos in shadow mode. |
| 4 to 8 | Move repos to enforce one by one. Add the GitHub ruleset (needs the Team plan for private repos). |
| Ongoing | Cadence below. |

On the GitHub **Free** plan, private repos cannot require checks, so the gate warns but cannot stop a merge. Team plan (about $4 per user per month) is what turns "report" into "block". Until then the rule is a team rule: nobody merges with a red gate.

## 8. Cadence
| When | What | Who |
|---|---|---|
| Every PR | the gate | developers |
| Daily | open Critical and High on the dashboard | security owner |
| Weekly | Dependabot PRs, waivers about to expire, false-alarm review | tech leads |
| Monthly | metrics review, rotate shared secrets that are due, check the access list of GitHub org and servers | security owner |
| Quarterly | tabletop incident drill, review skills and Semgrep rules against what slipped through, restore test from backup | security owner + privacy owner |
| Yearly | external VAPT (CERT-In empanelled auditor if a lender asks), policy review, DPDP gap check | CTO |
| On each change in law | update `dpdp-privacy-review` and `incident-response` skills, ask counsel | privacy owner |

## 9. Numbers to watch
Open Critical and High, time to fix against SLA (2, 7, 30, 90 days), share of PRs with a finding, share of findings that were wrong (false-alarm rate), waivers open and expiring, repeat findings of the same type (means a missing guardrail), AI spend per month.

## 10. What this does not do
- It does not prove the code is safe. AI and scanners miss things; the yearly human test exists for that.
- It reviews diffs, not whole-system design. Threat modeling covers design.
- It cannot stop an admin who bypasses rules. Keep few admins, no bypass actors, and review the audit log.
- Third-party systems (lenders, bureau, SMS) are only as safe as their contracts and your checks on what they send.
- The AI sees redacted code. It never gets `.env`, key files, spreadsheets or database dumps.

## 11. Secrets and the AI key
Keys live only in the secret store of GitHub or the runner's `.env` (`chmod 600`). Never in chat, code, tickets or screenshots. Set a monthly spend limit on the OpenAI project. Rotate the key when anyone with access leaves. If a key leaks: `docs/runbooks/secret-leak.md`.
