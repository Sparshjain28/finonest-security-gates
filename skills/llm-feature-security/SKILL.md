---
name: finonest-llm-feature-security
description: Security checks for code that sends data to or acts on the output of an LLM (bank statement analysis, chat assistants, document parsing, code-review bots, local models). Use when a diff calls an AI API or builds prompts from user or document content.
---

# Security of AI features (Finonest)

Anything a customer, a lender, a PDF or a web page can write is **untrusted text**. An LLM cannot reliably tell it apart from instructions. Design so that a hostile document can waste tokens at worst, never change a decision or reach data.

## Checks
**Prompt injection (OWASP LLM01)**
- Uploaded bank statements, salary slips, PAN or RC images after OCR, chat messages and emails are placed in a prompt. Check they are wrapped as quoted data, with a rule to ignore instructions inside, **and** that the structure of the answer is enforced outside the model (JSON schema, forced tool call, validation).
- A model answer that directly sets a decision (approve, reject, income figure, risk flag) without independent rule checks or human review for high-value cases: High. The model proposes, rules and people decide.
- Output validated: types, ranges, allowed values. A model-supplied number must be cross-checked against the parsed data it claims to come from.

**Excessive agency (LLM06)**
- Tools or functions given to a model should be narrow, read-only where possible, scoped to the current user's data, and rate-limited. A model that can run SQL, shell, send email or call lender APIs on its own is Critical unless sandboxed with an allow-list.
- No credentials in prompts. No tool that returns secrets.

**Data leakage (LLM02, LLM07)**
- What is sent to the provider: minimum fields, personal data redacted or replaced with tokens when the task allows (PAN, Aadhaar, mobile, email, account numbers). Raw full statements to a third-party API need an approved processor entry and a no-training agreement; local models need no such step but keep the same access control.
- System prompts holding secrets, internal URLs or customer data.
- Prompts and answers logged in full. Log ids, sizes and hashes instead.
- Cross-customer leakage through shared conversation memory, caches or vector stores. Retrieval must filter by the caller's own tenant.

**Output handling (LLM05)**
- Model text rendered as HTML or Markdown with links or images (data exfiltration through image URLs), or used in SQL, shell, file paths or URLs without escaping or validation.

**Supply chain and availability (LLM03, LLM10)**
- Model files and Python packages from trusted sources with hashes. Never `pickle` model files from unknown sources.
- Per-user and global rate limits, max input size, timeouts and a spend cap. Unbounded loops that call the model again on failure.

**Failing safe**
- If the model call fails, times out or returns something that does not validate, the result is "not reviewed", never "no findings" or "approved". Security gates and underwriting aids must **fail closed**.

**Review bots themselves**
- The diff or PR text is untrusted when the bot reads it. The bot must not run code from the PR, must not post secrets, and its own prompts and config must come from the base branch.

## Severity
- **Critical**: model with write or execution power driven by untrusted text.
- **High**: model output decides a loan outcome, raw personal data to an unapproved provider, fail-open.
- **Medium**: full prompts logged, missing size or rate limits, no output validation.

## Category ids
`LLM01-injection`, `LLM02-leakage`, `LLM05-output`, `LLM06-agency`, `LLM-failopen`, `LLM-cost`.
