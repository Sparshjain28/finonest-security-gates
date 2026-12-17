# Security Gate Dashboard

Live view of every pull request going through the security gate: who is being reviewed right now, which AI reviewer is running, findings by severity, would-block / blocked / passed.

**Read this first: the dashboard is a window, not the lock.** Merging is stopped only by GitHub's required status check (needs GitHub Team on private repos). If the dashboard is down, nothing gets weaker; you just cannot see.

## What it stores (and what it never gets)

Metadata only: repo, PR number and title, author, commit, severity, title, file and line of each finding, token counts. **No code, no diffs, no evidence text, no API keys.** Data older than `RETENTION_DAYS` (default 180) is deleted automatically.

## How data arrives

| Source | What | Trust |
|---|---|---|
| GitHub org webhook | PR opened or pushed, workflow run and job start and end, step list | HMAC-signed by GitHub (`GITHUB_WEBHOOK_SECRET`) |
| The review engine (`report.py`) | reviewer progress and final findings list | bearer `INGEST_TOKEN` |

The engine sends only when `dashboard-url` and `DASHBOARD_TOKEN` are set. If the dashboard is down, the gate still runs normally (5 second timeout, errors swallowed).

## Setup (about 30 minutes)

1. **DNS**: point `gates.finonest.com` (or your choice) at the server.
2. **Secrets**: `cp .env.example .env && chmod 600 .env`, then fill in. Make each secret with
   `python3 -c "import secrets;print(secrets.token_urlsafe(48))"`.
3. **GitHub OAuth App** (org Settings > Developer settings > OAuth Apps > New): Homepage `https://<domain>`, callback `https://<domain>/auth/callback`. Put client id and secret in `.env`. Only **active members of `GITHUB_ORG`** can log in; add `ALLOWED_LOGINS` to narrow further. **No organisation (personal GitHub account)?** Leave `GITHUB_ORG` empty and put the allowed GitHub usernames in `ALLOWED_LOGINS`; only those people can log in. In that mode the webhook is added per repository instead of per organisation.
4. **Run**: `docker compose up -d --build`. The app listens on `127.0.0.1:8000` only.
5. **HTTPS** (pick one):
   - nothing else uses ports 80 and 443: `docker compose --profile caddy up -d` (automatic certificate)
   - nginx already runs there (likely on the Hostinger VPS): use `nginx-gates.conf`, then `certbot --nginx -d <domain>`
6. **Webhook** (org Settings > Webhooks > Add): payload `https://<domain>/webhook/github`, content type `application/json`, secret = `GITHUB_WEBHOOK_SECRET`, events: **Pull requests, Workflow runs, Workflow jobs**.
7. **Engine**: in the caller workflow set `dashboard-url: https://<domain>` and add org secret `DASHBOARD_TOKEN` = `INGEST_TOKEN`.
8. Check: open the dashboard, push a test PR, watch "Live now".

## Status meanings

| Badge | Meaning |
|---|---|
| Running | a gate workflow is in progress right now |
| Waiting for report | no AI report for the latest commit yet (also shown after a new push) |
| Blocked | enforce mode and a non-waived Critical or High finding |
| Would block | shadow mode, same finding: it would have been blocked in enforce mode |
| Findings | only Medium or Low open |
| Passed | report for the latest commit, nothing open that matters |

A report for an older commit is never shown as the result of a newer commit.

## Operations

- **Backup**: `docker compose exec dashboard python -c "import sqlite3;s=sqlite3.connect('/data/gates.db');d=sqlite3.connect('/data/backup.db');s.backup(d)"` then copy `backup.db` off the server.
- **Update**: `git pull && docker compose up -d --build`.
- **One worker only**: the live stream keeps its subscribers in memory. Do not raise uvicorn workers.
- **Health**: `GET /healthz`.

## Security notes

- Everything except `/healthz`, `/webhook/github` and `/ingest/*` needs login. Webhook and ingest have their own secrets.
- Cookie is HttpOnly, Secure, SameSite=Lax, 12 hours; GitHub's token is discarded right after the org check.
- Strict CSP, no inline script, no `innerHTML` for data (tested with a hostile PR title).
- **Ingest token caveat**: the engine runs inside the CI job. If you use a self-hosted runner, a malicious PR could try to read that token and post fake reports. That is why reports are informational: they can never unblock a merge.
- **Runner isolation**: a self-hosted runner executes code from pull requests. Keep it on a **separate VPS** from this dashboard and from anything holding customer data, ideally ephemeral (fresh per job). Do not run it on the Hostinger server that hosts production apps.
- Never put `DEV_NO_LOGIN` in a real `.env`; the app refuses to start with it unless `BASE_URL` is localhost.

## Try it locally with fake data

```bash
pip install -r requirements.txt
export DASHBOARD_DB=/tmp/demo.db GITHUB_WEBHOOK_SECRET=$(python3 -c "print('w'*24)") \
  INGEST_TOKEN=$(python3 -c "print('t'*32)") SESSION_SECRET=$(python3 -c "print('s'*40)") \
  GITHUB_ORG=demo GITHUB_OAUTH_CLIENT_ID=x GITHUB_OAUTH_CLIENT_SECRET=y BASE_URL=http://localhost:8765 DEV_NO_LOGIN=1
uvicorn app.main:app_from_env --factory --port 8765 &
python3 scripts/demo_events.py http://localhost:8765 $GITHUB_WEBHOOK_SECRET $INGEST_TOKEN
```


## The AI team screen and pushes

- The top of the Overview shows the four AI reviewers as small characters. They bob and show dots while they
  read code, get a green tick when done, a red mark if they got stuck, and sleep when nothing is running.
  It is drawn from the engine's progress feed (`/ingest/progress`), so it needs `DASHBOARD_URL` and
  `DASHBOARD_TOKEN` in the project's caller workflow.
- A direct push (for example to `staging`, no pull request) shows up too. The engine sends a negative number made
  from the commit (a push can never clash with a real PR number) and a title such as
  `Push to staging: fix loan search`. These rows have state `push`, appear under the **Pushes** filter, and their
  findings appear on the Findings tab for 2 days.
- Push rows come only from the engine feed. GitHub webhooks for push runs carry no PR, so the Workflow runs list
  stays empty for them.

## Try it on your own computer (sample data, no login)

    bash dashboard/run-demo.sh      # then open http://localhost:8000, Ctrl+C to stop

Needs Python 3.10 or newer. It installs into a temporary folder and removes it when you stop. Demo settings only.
