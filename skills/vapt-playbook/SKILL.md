---
name: finonest-vapt-playbook
description: How to plan, run, report and retest a vulnerability assessment and penetration test (VAPT) for Finonest web apps, APIs and mobile apps, including the automated staging scans. Use when preparing a VAPT, triaging its report or deciding what to test next.
---

# VAPT playbook (Finonest)

## Rules of engagement (always)
- **Staging only** for active testing. Production gets passive checks (headers, TLS, exposed files) and nothing that writes, floods or brute-forces.
- Written scope: hostnames, IPs, apps, APIs, test accounts per role (customer, agent, partner, manager, admin), time window, a named contact, a stop word.
- Test data only. No real customer data in staging. Never share a tester's findings in public chat.
- Third-party systems (lender APIs, bureau, SMS providers) are **out of scope** unless that party agrees in writing.

## Three layers
1. **Every PR (automatic)**: secrets scan, SAST, dependency and image scan, AI review. Catches known bad patterns.
2. **Every release candidate on staging (automatic)**: OWASP ZAP baseline plus Nuclei templates against the staging URL. Catches misconfigurations and known CVEs.
3. **Scheduled manual VAPT**: a human tester, at least **once a year** and after major changes (new lender, new auth, new mobile app). Use a CERT-In empanelled auditor when a lender, regulator or customer asks for one. Automation does not replace this.

## Manual test plan (web and API)
- **Authentication**: OTP brute force and rate limits, OTP reuse and expiry, account enumeration, session fixation, logout and token revocation, password reset, MFA bypass, JWT tampering.
- **Authorisation**: horizontal (other customer's loan or document id), vertical (agent to admin), partner-to-partner, missing function-level checks, mass assignment.
- **Input handling**: SQLi, XSS (stored in lead names and remarks shown to staff), SSRF, XXE, path traversal, file upload bypass, CSV or formula injection in exports, open redirect.
- **Business logic**: change amount or tenure in the request, skip steps in the application flow, replay a consent or OTP, repeat a payout, race two requests, coupon or commission abuse.
- **Data exposure**: verbose errors, API fields not shown in the UI, predictable document URLs, directory listing, `.git`, backups, source maps, debug endpoints, secrets in JS bundles.
- **Transport and headers**: TLS config, HSTS, CSP, cookie flags, CORS.
- **Infrastructure**: open ports, default credentials, outdated components, admin panels on the internet, exposed databases and dashboards.
- **Mobile (Android, iOS)**: certificate pinning, root or jailbreak handling, secrets in the APK or IPA, insecure local storage, exported components, deep links, screenshots of sensitive screens, logging.
- **Telecalling and CRM**: call recording access, number exports, agent isolation.

## Reporting
Each finding: title, affected asset, severity (CVSS v3.1 or v4 score plus business impact), steps to reproduce, proof (redacted), fix advice, owner, due date from the SLA table.

| Severity | Fix within |
|---|---|
| Critical | 2 days |
| High | 7 days |
| Medium | 30 days |
| Low | 90 days |

Critical or High means a hotfix path outside the normal release train, and a note to the CTO the same day.

## Retest and closure
- The tester retests every Critical and High before closure. Others are verified by the security owner.
- Closure needs: fix PR link, test that would have caught it, retest result. Accepted risks need a written waiver with an owner and an expiry (max 30 days in the gate, longer only by CTO signature with a review date).
- Keep the report, retest and evidence pack for audits (lenders, RBI inspections). Report files contain exploit details: restricted access.

## Metrics worth tracking
Open findings by severity, mean time to fix against SLA, repeat findings (same class twice means a missing guardrail, so add a Semgrep rule or a test), scan coverage of apps and APIs.

## Output
When asked to plan a VAPT, produce scope, schedule, test accounts needed, risks and a checklist from the sections above. When triaging a report, de-duplicate, set severity with business impact, assign owners with dates, and name the guardrail that prevents recurrence.
