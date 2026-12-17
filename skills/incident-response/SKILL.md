---
name: finonest-incident-response
description: Runbook logic for a security incident at Finonest - leaked secret, suspected breach, account takeover, malicious dependency - including CERT-In, DPDP Board, lender and customer notification clocks. Use when an incident is suspected or being handled.
---

# Incident response (Finonest)

Not legal advice. The clocks below come from CERT-In's 2022 directions, the DPDP Rules 2025 and lender contracts. Counsel confirms what counts as reportable.

## Clocks (start when Finonest **notices** or is told)
| Who | When | Notes |
|---|---|---|
| CERT-In | within **6 hours** | Applies to specified cyber incidents including data breach and data leak. Give what is known, add more later. Logs of ICT systems are kept for a rolling **180 days**, in India. |
| Data Protection Board | **without delay**, then a detailed report within **72 hours** | From the date DPDP duties start (13 May 2027). Plan and practise now. |
| Affected people | **without delay**, plain language | What happened, what data, what to do, who to contact. |
| Lenders (banks, NBFCs) | per each contract, often 24 hours or sooner | Keep a contact table per lender. Some contracts require a notice for any incident touching their applicants. |
| Insurer, board, auditors | per policy | |

## Roles
- **Incident lead**: CTO or delegate. Owns decisions and the timeline.
- **Technical lead**: contains, investigates, fixes.
- **Scribe**: keeps the log with UTC times of every action and decision.
- **Legal and compliance**: judges reportability and drafts notices.
- **Communications**: one voice for customers and lenders.

## Phases
1. **Detect and triage (first 30 minutes)**: confirm it is real, set severity (S1 customer data exposed or service takeover, S2 contained but serious, S3 minor), open an incident channel, start the log, **write down the time you noticed**.
2. **Contain**: cut the access, not the evidence. Revoke or rotate the credential, block the account or IP, disable the endpoint, isolate the host. **Do not wipe or reboot** before taking disk and log snapshots.
3. **Preserve evidence**: export logs, take snapshots, keep hashes. Restrict who can touch them.
4. **Investigate**: what was accessed, since when, by whom, which data and how many people. Check lateral movement and other places the same secret was used.
5. **Eradicate and recover**: remove the cause, patch, rotate everything the attacker could have seen, restore from known good, watch closely.
6. **Notify** by the clocks above. Draft with counsel. Never speculate in writing.
7. **Learn (within 5 working days)**: blameless review, timeline, root cause, what detected it, what slowed us, actions with owners and dates. Add a guardrail so it cannot repeat (rule, test, alert).

## Playbook: leaked secret (API key, DB password, lender credential, token)
1. **Rotate or revoke first.** Assume it is already in use. Removing it from the repo is **not** a fix; Git history, forks, clones and CI logs keep it.
2. Find use of the old key in provider logs from the time of the commit onwards.
3. If any personal data could have been read with it, treat as a possible breach and start the clocks.
4. Clean history only after rotation (`git filter-repo`), force-push by the owner, ask everyone to re-clone, and ask GitHub support to purge cached views for public leaks.
5. Add the pattern to gitleaks and pre-commit; fix how the secret got there.

## Playbook: suspected account takeover or insider misuse
Lock the account, revoke sessions and tokens, review that user's access and exports for 90 days, check for bulk downloads, reset related credentials, interview the owner, involve HR and legal if staff.

## Playbook: malicious or compromised dependency or action
Pin to the last good version, rebuild from clean runners, rotate every secret the pipeline could read, review release artifacts built during the exposure, check for persistence (new workflows, deploy keys, tokens).

## Playbook: ransomware or destructive attack
Isolate hosts, keep them powered for forensics, switch to backups held offline, do not pay or negotiate without counsel and the board.

## Evidence for later
Timeline, decisions, logs, notices sent, regulator and lender acknowledgements, root cause report. Keep with the release evidence packs.

## Practice
Run a tabletop exercise twice a year: a leaked lender key, a stolen laptop, a mass export by an agent. Time how long each clock step takes.
