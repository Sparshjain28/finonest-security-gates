# Runbook: suspected personal-data breach

Full phases are in `skills/incident-response/SKILL.md`. This is the checklist.

| Step | Owner | Done when |
|---|---|---|
| 1. Write down the time we noticed. Start the incident log (UTC). | scribe | log open |
| 2. Contain: revoke access, isolate hosts, disable endpoint. Keep evidence: snapshot disks and logs before any reboot or wipe. | technical lead | access cut, snapshots hashed |
| 3. Scope: which systems, which data, how many people, since when. | technical lead | first estimate written |
| 4. **CERT-In report within 6 hours** of noticing (specified incidents include data breach or leak). Send what is known, add later. | incident lead | acknowledgement saved |
| 5. Tell affected lenders per contract (contact table below). | incident lead | each lender acknowledged |
| 6. Counsel decides on Data Protection Board intimation (without delay) and the detailed report within 72 hours. Applies once DPDP duties start on 13 May 2027; practise now. | legal | draft ready |
| 7. Tell affected people without delay: what happened, what data, what they should do, contact. | communications | sent |
| 8. Eradicate, recover, rotate everything the attacker could have seen. | technical lead | clean |
| 9. Review within 5 working days. Add a guardrail. | incident lead | actions with owners and dates |

Keep this table filled in and current:
```
Lender | 24x7 security contact | Contract notice period | Portal or email
CERT-In | incident@cert-in.org.in (check cert-in.org.in for the current form and contacts)
Counsel | name, phone
Insurer | policy no., hotline
```
