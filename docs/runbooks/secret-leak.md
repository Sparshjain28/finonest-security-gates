# Runbook: a secret was committed or shared

Applies to API keys, database passwords, lender credentials, tokens, private keys, the OpenAI key.

**Within 15 minutes**
1. Tell the security owner. Open an incident note with the time you noticed.
2. **Rotate or revoke the secret now.** Do this before cleaning Git. Removing it from the repo does not help: history, forks and CI logs keep it.
3. Create the new secret in the secret store. Update the apps. Confirm they work.

**Within the same day**
4. Check provider logs from the time of the commit until rotation: was the old key used from unknown IPs or at odd hours?
5. If it could read personal data (lender key, DB password, cloud key): treat as a possible breach and start the clocks in `incident-response`.
6. Remove it from history only after rotation: `git filter-repo --replace-text`, force-push by the repo owner, everyone re-clones. For public repos, also ask GitHub support to purge cached views.
7. Search the other repos and CI logs for the same secret.

**Within 5 working days**
8. Add the pattern to gitleaks or Semgrep if it was missed. Check the pre-commit hook is installed on the machine that leaked it.
9. Short blameless note: how it got there, what stops it next time.
