---
name: finonest-fintech-lending-security
description: Domain checks for auto-loan DSA code in India - KYC identifiers, bureau pulls, lender and bank API integrations, money handling, RBI Digital Lending Directions 2025. Use for changes touching leads, applications, KYC, lenders, payouts or bank statements.
---

# Fintech and lending security (Finonest)

Finonest is a DSA: it sources and routes loan applications to banks and NBFCs (the **Regulated Entities**, REs). Under the RBI Digital Lending Directions 2025, a DSA acting for an RE is in the **Lending Service Provider** role, so the RE is accountable for what Finonest does with borrower data and will audit it. Treat each lender contract as a security requirement.

## Identity and KYC data
- **PAN**: store encrypted, show masked (`ABCDE****F`), never in logs, URLs, analytics or support chats. Validate format server-side. Never accept PAN from the client as proof of identity.
- **Aadhaar**: do not store the full number or Aadhaar images unless a lender contract and a legal basis say so and the design was approved. Keep at most a masked form (last four digits) or a vault reference. Never log. Treat e-KYC as something the RE or an authorised agency does, not something to build around.
- Mobile, email, address, bank account, income, employer: personal data, same handling as PAN where sensitive.
- Uploaded KYC and bank documents: private storage, random object names, short-lived signed URLs, size and type limits, malware scan if available, no public bucket.

## Credit bureau (CIBIL and others)
- No pull without a stored, purpose-specific consent for that pull (see DPDP skill). Store the consent id with the pull record.
- Bureau responses are personal data: encrypt, restrict, retain only as long as needed, never in logs.
- Rate-limit and audit every pull: who, which customer, which purpose, when. Bulk or repeated pulls on one customer are an abuse signal.

## Lender, bank and partner integrations
- Credentials per lender in a secret store, rotated, never in code or in the repo's config. One leaked key must affect one lender only.
- Inbound webhooks and callbacks: verify signature or mTLS, check timestamp (replay window), make handling **idempotent** by event id.
- Outbound: TLS verified, timeouts, bounded retries with backoff, no retry of non-idempotent calls without an idempotency key.
- Validate and size-limit every lender response before use. A lender field must never be trusted as HTML, a URL to fetch or a command.
- Lender-specific data must not leak to other lenders. Check queries filter by `lender_id` and `partner_id`.
- Share with a lender only the fields that lender needs for that application.

## Money and decisions
- Amounts, rates and EMIs as integer paise or `Decimal`, never float. Rounding rule written once.
- The server recomputes amount, tenure, rate, processing fee and EMI. Never trust values sent by the client.
- Application status changes follow a state machine on the server. A client cannot move `rejected` to `approved`.
- Payout and commission logic: double-pay and double-claim are races. Look for check-then-update without a lock or unique constraint.
- Per RBI directions, disbursal and repayment flow directly between the borrower and the RE. Code that routes money through a Finonest account, or collects fees from the borrower on the RE's behalf without the permitted route, needs a High finding and a note for counsel.
- Key facts shown to the borrower (APR, fees, lender name) must come from the RE's data, not be hard-coded or editable by agents.

## Agents, partners and staff access
- Row-level access: an agent sees only their own leads, a manager their team, finance only payout views. Check each new query and export.
- Bulk export of customer data needs a role, a reason and an audit log. Phone numbers must not leave through unthrottled search or autocomplete.
- Tele-calling and CRM: call recordings and numbers are personal data; no number lists in shared spreadsheets or chat.
- Impersonation or "login as user" features need an audit trail and a time limit.

## Bank statement and document analysis
- Customer-uploaded PDFs are **untrusted input**, including to any AI step (see LLM skill). Parse in a sandbox, limit pages and size.
- Parsed statements hold full transaction history: encrypt, retain briefly, never send raw to analytics.
- Fraud signals matter: edited PDFs, mismatched fonts or metadata, salary credits that repeat from the account holder's own accounts. A change that removes a tamper check is a finding.

## Operational limits
- Logs of ICT systems kept for a rolling 180 days, stored in India, per CERT-In directions; a change that shortens log retention or moves logs abroad without an Indian copy is a finding.
- Timestamps in UTC internally and clock synced, so logs line up in an incident.

## Severity hints
- **Critical**: cross-customer or cross-partner data access, bulk export without auth, lender credentials in code.
- **High**: bureau pull without consent record, full Aadhaar or PAN in plaintext or logs, client-trusted amounts, unsigned lender webhooks, double-payout race.
- **Medium**: missing audit log on a sensitive action, over-sharing fields with a lender, no idempotency key.

## Category ids
`fintech-access`, `fintech-kyc`, `fintech-bureau`, `fintech-lender-api`, `fintech-money`, `fintech-audit`, `fintech-rbi`.
