# Runbook: a VAPT cycle

Method and test list: `skills/vapt-playbook/SKILL.md`.

1. **Plan (4 weeks before).** Scope, staging URL, test accounts per role, window, contact, stop word. Pick the tester. Freeze risky releases in the window.
2. **Prepare staging.** Same build as production, test data only, lender and bureau sandboxes. Turn off real SMS and payment.
3. **Test (1 to 2 weeks).** The tester reports Critical and High at once, not at the end.
4. **Triage (within 3 days of the report).** De-duplicate, confirm severity with business impact, assign owner and due date from the SLA table (2, 7, 30, 90 days).
5. **Fix.** Every fix has a PR through the gate and a test that would have caught it.
6. **Retest.** Tester retests Critical and High. Others verified by the security owner.
7. **Close.** Final report, retest result, accepted risks with owner and expiry. Store with the evidence pack, restricted access.
8. **Guardrail.** For every repeated class of bug add a Semgrep rule, a lint, a test or a skill line.
9. Share the executive summary (not exploit details) with lenders who ask.
