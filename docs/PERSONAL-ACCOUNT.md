# Using the kit with a personal GitHub account (no organisation)

It works for a pilot. Developers are added as **collaborators with Write access** on the private repo, and they push branches inside the same repo.

## What changes
| Step in SETUP-PILOT | With a personal account |
|---|---|
| Replace `YOUR-ORG` | put **your GitHub username** |
| Kit repo access (step 1.4) | Settings > Actions > General > Access: choose the option that allows **your own repositories** |
| Secrets (step 4) | add `OPENAI_API_KEY` and `DASHBOARD_TOKEN` in **each repo**: Settings > Secrets and variables > Actions |
| Webhook (dashboard step 6) | add it in **each repo**: Settings > Webhooks. Same URL, secret and events (Pull requests, Workflow runs, Workflow jobs) |
| OAuth App | your profile > Settings > Developer settings > OAuth Apps |
| Dashboard `.env` | leave `GITHUB_ORG` empty, set `ALLOWED_LOGINS=you,dev1,dev2` (GitHub usernames) |
| `CODEOWNERS` | usernames, not teams: `/.github/  @your-username` (teams exist only in organisations) |

## What you give up
- No teams or roles. A collaborator with Write can do everything a developer can; "only security edits the gate files" is enforced only through CODEOWNERS plus review, and you must not give Admin to anyone else.
- Secrets and webhooks are set per repo (more places to update when a key is rotated).
- Merge blocking by required checks needs a paid plan on private repos, as with a free organisation.
- Fork pull requests are skipped by the gate on purpose; collaborators must push branches in the repo itself.
- The code belongs to one personal account. If that account is lost or locked, the company loses access. Add a second person's access only as collaborator (never Admin), keep 2-factor on, and move to an organisation later: repo Settings > Danger Zone > Transfer ownership (history is kept; then switch `.env` to `GITHUB_ORG`).

## Security notes
- Turn on two-factor authentication on the owner account (hardware key or authenticator app).
- Use a fine-grained or limited token for `pin-actions.sh`, and delete it afterwards.
- Never share your account password with developers; invite them as collaborators.
