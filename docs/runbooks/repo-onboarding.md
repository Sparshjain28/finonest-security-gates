# Runbook: put a repository under the gate

Checklist for one repo. About 30 minutes.

- [ ] Repo is in the GitHub org (not a personal account).
- [ ] Copy `templates/caller-security-gate.yml` to `.github/workflows/security-gate.yml`. Replace `YOUR-ORG`. Start with `mode: shadow`. Set `dashboard-url`.
- [ ] Org secrets available to the repo: `OPENAI_API_KEY`, `DASHBOARD_TOKEN`.
- [ ] Copy `templates/.security-gates/` (config, waivers, data register). Fill the data register: every personal-data field, purpose, retention, who receives it.
- [ ] Copy `templates/CODEOWNERS` to `.github/CODEOWNERS`, with real team names.
- [ ] Copy `templates/PULL_REQUEST_TEMPLATE.md` to `.github/`.
- [ ] Copy `templates/dependabot.yml`, `templates/caller-workflow-lint.yml`, `templates/SECURITY.md`.
- [ ] Each developer installs the hook: `pip install pre-commit && pre-commit install` (config in `templates/pre-commit-config.yaml`).
- [ ] Run the one-time **baseline audit** of the existing code. Triage results into tickets by severity.
- [ ] Open a test PR with a harmless fake finding. Confirm: comment appears, dashboard shows it, check names match the ruleset.
- [ ] After the shadow period: switch to `enforce`, apply `templates/ruleset-main.json` (`scripts/apply-ruleset.sh`).
- [ ] Add the staging URL to `caller-staging-vapt.yml` if the repo is a web app or API.
