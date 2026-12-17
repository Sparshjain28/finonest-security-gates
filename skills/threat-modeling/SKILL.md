---
name: finonest-threat-modeling
description: Lightweight STRIDE threat model for a new Finonest feature, integration or data flow before code is written. Use when designing a feature that handles customer data, money, lenders, auth or AI.
---

# Threat modeling (Finonest)

Do this at design time, in 30 to 60 minutes, for anything new that touches customer data, lenders, money, authentication, file uploads or an AI model. Output goes in the PR description or `docs/threat-models/<feature>.md`.

## Steps
1. **One-paragraph description**: what the feature does, who uses it (customer, agent, partner, lender, admin, system).
2. **Draw the flow**: boxes for actors, services and stores; arrows for data; dotted lines for **trust boundaries** (internet to app, app to lender, app to AI provider, staff to admin tool). Write on every arrow what data crosses it.
3. **List assets**: PAN, Aadhaar reference, mobile, bank statements, bureau reports, lender credentials, session tokens, commissions, decisions.
4. **Walk each arrow and box with STRIDE**:
   - **S**poofing: can someone pretend to be a customer, agent, lender or service? (auth, webhook signatures)
   - **T**ampering: can data be changed in transit, at rest or by the client? (amounts, status, documents)
   - **R**epudiation: can someone deny an action? (audit logs, consent records)
   - **I**nformation disclosure: what leaks through errors, logs, exports, caches, third parties, prompts?
   - **D**enial of service: floods, huge uploads, expensive queries, lender timeouts, runaway AI spend.
   - **E**levation of privilege: horizontal and vertical access control, admin functions, impersonation.
5. **For each threat** write: attacker, attack in one line, likelihood (L/M/H), impact (L/M/H), mitigation, owner, test that proves it.
6. **Decide**: mitigate, accept (with owner and expiry), transfer (lender or provider contract) or avoid (drop the feature or data).
7. **Add guardrails to the repo**: tests, Semgrep rule, data-register entry, alert, runbook line.

## Questions that find most problems
- What is the worst thing a logged-in customer can do with this API? What can an agent do to a customer they do not own?
- What happens when the lender or bureau is down, slow, or sends garbage?
- What data do we keep after the purpose ends, and who can see it?
- Which secret does this add, where does it live, how is it rotated?
- If this feature is abused at 100 times the normal rate, what breaks first and what does it cost?
- If an AI model reads this input, what is the worst thing a hostile document can make it say?

## Template
```
Feature:
Actors:
Assets:
Data flows and trust boundaries: (diagram or list)
| # | STRIDE | Threat | Likelihood | Impact | Mitigation | Owner | Test |
Residual risks and waivers:
Data register changes:
Reviewed by (security owner) / date:
```
