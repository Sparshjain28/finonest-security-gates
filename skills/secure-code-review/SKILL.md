---
name: finonest-secure-code-review
description: Checklist for reviewing a diff for exploitable security flaws in Finonest services (Node/TypeScript, Python, React/React Native, SQL). Use when reviewing a pull request or writing security-sensitive code.
---

# Secure code review (Finonest)

Review the **changed lines**, use surrounding code only as context. Report a finding only when you can name the attacker, the input they control and the line where it goes wrong. If you cannot, say nothing.

## Order of work
1. Where does untrusted data enter (request body, query, headers, files, webhooks, lender or bureau responses, uploaded PDFs, queue messages)?
2. Where does it end up (SQL, shell, file path, URL fetch, template, log, HTML, another service)?
3. Who is allowed to do this action, and where is that checked **on the server**?

## Checks, strongest first
**Access control (OWASP A01, ASVS V4)**
- Every route that reads or writes a loan, lead, customer, document or partner record checks the caller owns it or has the role. Look for IDs taken from the URL or body and used directly (IDOR, CWE-639).
- Partner or DSA-agent A must never see partner B's leads. A missing `partner_id` filter in a query is High.
- Role checks only in the UI, or a new admin route without the admin middleware: High or Critical.
- Mass assignment: request body spread into a model (`{...req.body}`, `**data`) can set `role`, `status`, `amount`, `approved`.

**Injection (A03, V5)**
- SQL built with string concatenation or template literals, ORM `raw()` with interpolation: Critical when input reaches it. Parameterised queries are the fix.
- Shell: `exec`, `os.system`, `subprocess(..., shell=True)`, backticks with user data. Path joins with user input without normalising and checking the prefix (CWE-22).
- SSRF (CWE-918): server fetches a URL a user or lender response controls. Needs allow-list of hosts, no redirects, block private ranges and cloud metadata addresses.
- XSS: `dangerouslySetInnerHTML`, `innerHTML`, unescaped template output. Open redirect on `next` or `returnUrl`.
- Unsafe deserialisation: `pickle`, `yaml.load` without SafeLoader, `eval`, `new Function`.

**Authentication and sessions (A07, V2, V3)**
- OTP: rate limit per number and per IP, expiry of minutes, single use, no OTP in the response or logs, constant-time compare.
- JWT: signature always verified, algorithm pinned, `exp` set and short, no `alg: none`, secret not hard-coded.
- Tokens or session ids in URLs, local storage for long-lived tokens, cookies without `HttpOnly`, `Secure`, `SameSite`.
- Password reset links reusable or without expiry. Login errors that reveal whether an account exists.

**Cryptography and secrets (A02, V6)**
- Keys, tokens, passwords, connection strings in code, tests or config committed to the repo: High, Critical if it looks live.
- MD5 or SHA-1 for passwords or signatures, ECB mode, static or zero IV, `Math.random` or `random` for tokens (use `crypto.randomBytes`, `secrets`).
- TLS verification disabled (`verify=False`, `rejectUnauthorized: false`).
- Webhook from a lender or payment partner accepted without checking the signature, or compared with `==`.

**Data handling (links to the DPDP and fintech skills)**
- Personal data or secrets in logs, error messages, analytics events, URLs.
- KYC or bank documents stored in a public bucket, predictable file names, no size or type limit on upload, served inline from the same origin.

**Configuration (A05)**
- Debug mode on, stack traces to users, `CORS: *` with credentials, missing rate limiting on login, OTP, search or export endpoints.
- Container as root, `privileged`, wide IAM, open security groups, secrets in Dockerfile or compose.

**Dependencies (A06, A08)**
- New package: is the name exact (typosquats), is it maintained, does it run install scripts. Floating `latest` tags. Scripts loaded from a CDN without integrity hash.

**Concurrency and money logic**
- Check-then-act on balances, limits or status without a transaction or lock (double submit, race).
- Amounts in floating point. Use integer paise or Decimal.
- Server trusts amount, tenure, rate or lender id sent by the client.

## What not to report
- Style, naming, missing comments, generic "add validation" with no reachable attack.
- Issues in unchanged code that the diff does not touch or make reachable.
- Test fixtures with obviously fake values (`test@example.com`, `1234567890`).

## Severity
- **Critical**: unauthenticated remote exploit, or mass exposure of customer data or credentials.
- **High**: authenticated exploit across accounts, live secret in code, personal data exposed to unauthorised parties.
- **Medium**: needs unusual conditions, limited impact, missing defence in depth on a sensitive path.
- **Low**: hardening only.

## Category ids
Use `CWE-<n>` when one fits (`CWE-89`, `CWE-639`, `CWE-918`, `CWE-798`), else `OWASP-A01` to `OWASP-A10`, `secrets`, `crypto`, `race-condition`.
