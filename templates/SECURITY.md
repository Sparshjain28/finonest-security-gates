# Security policy

## Reporting a vulnerability
Email **security@YOUR-DOMAIN** (PGP key on request). Please do not open a public issue.
Include what you found, where, steps to reproduce and the impact. Do not access, change or keep other people's data.

We acknowledge within **2 working days**, give a first assessment within **7 days**, and tell you when it is fixed.
Good-faith research that follows this policy will not be pursued legally.

## Scope
Our own web apps, APIs and mobile apps. Out of scope: lender, bank and bureau systems, social engineering of staff,
denial-of-service testing.

## For the team
- Every change goes through the security gate (secrets scan, code scan, dependency scan, AI review, DPDP checks).
- Fix times: Critical 2 days, High 7, Medium 30, Low 90.
- Found a secret in the repo? Rotate it first, then tell the security owner. See `docs/runbooks/secret-leak.md`.
