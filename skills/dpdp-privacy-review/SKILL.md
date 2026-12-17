---
name: finonest-dpdp-privacy-review
description: Review code and data flows against India's DPDP Act 2023 and DPDP Rules 2025 for a loan-lead DSA platform. Use for any change touching personal data, consent, retention, logging, third-party sharing or breach handling.
---

# DPDP privacy review (Finonest)

Not legal advice. When a finding depends on how a law is read, say "confirm with counsel" in the explanation. Finonest is the **Data Fiduciary** for its own customers and leads; banks and NBFCs it shares data with are separate fiduciaries or processors, depending on the contract.

## Dates to keep in mind
- DPDP Rules 2025 were notified in November 2025. The Board provisions are in force. The core duties (notice, consent, security safeguards, breach reporting, retention and erasure) start **13 May 2027**. Build to them now: retrofitting a data model costs far more than getting it right in new code.
- Highest penalty under the Act is up to ₹250 crore, for failing to keep reasonable security safeguards.

## What to look for in a diff
**1. Lawful basis and consent**
- New collection of personal data with no consent capture or no link to an existing consent record. Consent must be free, specific, informed, unconditional, unambiguous, with a clear affirmative action. Pre-ticked boxes and bundled consent are findings.
- Consent record must hold: who, what purposes, notice version shown, language, timestamp, channel (and IP or device id), and a way to withdraw that is as easy as giving.
- A **credit bureau pull** (CIBIL, Experian, CRIF, Equifax) with no stored, purpose-specific consent for that pull: High.
- Using data for a purpose other than the one consented (e.g. lead data reused for marketing or sold to another lender): High.

**2. Notice**
- A new data field or purpose that is not in the privacy notice. Notice must list the data, the purpose and how to withdraw or complain.

**3. Data minimisation and purpose limitation**
- Fields collected "just in case". Full Aadhaar number, full PAN in places a masked value is enough, date of birth where age band is enough.
- Personal data copied into analytics, support tools, debug dumps, test databases, spreadsheets, AI prompts. Production data in non-production: High.

**4. Security safeguards (Rule 6)**
- Personal data at rest unencrypted (PAN, Aadhaar reference, bank account, income, address, mobile, KYC images). In transit without TLS.
- Access control and logging of who accessed personal data. Logs must exist, be protected and be kept for the period the Rules require (confirm the exact period with counsel).
- **Logs containing personal data** (mobile, PAN, email, full request bodies) are a finding even when the database is safe.
- Backups and exports without encryption or without access control.

**5. Retention and erasure (Rule 8)**
- New table or file store with personal data and no retention rule or deletion job. Soft-delete only, with no hard delete path.
- Erasure request must reach every copy: primary DB, search index, cache, backups policy, processors, analytics.
- Notice to the person at least 48 hours before an erasure that the fiduciary triggers.

**6. Rights**
- Code paths needed to serve access, correction, erasure and grievance requests. A new store of personal data the existing "export my data" or "delete my data" job does not know about.

**7. Processors and sharing**
- Data sent to a new third party (SMS, KYC, OCR, analytics, AI provider, lender API). Needs a contract with security duties, an entry in the data register and a purpose. Sending personal data to an AI API: only the minimum, redacted where possible, provider with no-training terms.
- Cross-border transfer: note it. RBI's Digital Lending Directions expect lending data to be stored in India, so a foreign region for lending data is a finding.

**8. Children**
- Any flow that could take data of someone under 18 needs verifiable parental consent. Loans should block minors at age gate.

**9. Breach readiness**
- A change that removes audit logs, alerting or the contact for grievances. Breach process: tell the Board "without delay" and give a detailed report within 72 hours, and tell each affected person without delay. CERT-In also needs a report within 6 hours of noticing a reportable incident. See the incident-response skill.

## The data register
The PR may include `.security-gates/data-register.yml` (shown to you). Use it: a field already registered with purpose, basis and retention is **approved** and is not a finding. A new personal-data field that is **not** in the register is a Medium at least ("add to register with purpose, retention, processors"); High if sensitive (PAN, Aadhaar, bank, income, KYC image) and unprotected.

## Severity
- **Critical**: bulk personal data exposed publicly, or plaintext identity documents in open storage.
- **High**: no consent for a bureau pull or sharing, personal data in logs or non-prod, unencrypted sensitive data, no deletion path.
- **Medium**: missing register entry, notice or retention rule for a protected field.
- **Low**: wording and hygiene.

## Category ids
`DPDP-consent`, `DPDP-notice`, `DPDP-minimisation`, `DPDP-security`, `DPDP-logging`, `DPDP-retention`, `DPDP-rights`, `DPDP-processor`, `DPDP-transfer`, `DPDP-children`, `DPDP-breach`.
