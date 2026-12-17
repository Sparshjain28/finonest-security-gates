---
name: finonest-ci-pipeline-hardening
description: Review GitHub Actions workflows, Dockerfiles, compose files, Terraform and deployment config for supply-chain and pipeline risks. Use when a change touches .github/, Dockerfile, docker-compose, *.tf, nginx or deploy scripts.
---

# CI/CD and infrastructure hardening (Finonest)

The pipeline is part of the product: whoever can change it can ship anything or steal every secret. Be strict here.

## GitHub Actions
- **`pull_request_target`** or **`workflow_run`** that checks out or runs code from the PR head: Critical. These run with secrets and write tokens on untrusted code. The gate uses plain `pull_request` on purpose.
- **Script injection**: `${{ github.event.pull_request.title }}`, `.body`, `.head.ref`, `.head_ref`, commit messages or any user-controlled context placed **inside a `run:` script**. Pass it through `env:` and use `"$VAR"` instead. High.
- **Permissions**: top-level `permissions: contents: read`, then grant more per job. `write-all`, a missing `permissions:` block, or `id-token: write` without need is a finding.
- **Third-party actions pinned by tag or branch** (`@v4`, `@main`): pin by full commit SHA with a version comment. Tags can be moved by an attacker who takes over the action. Medium (High for unknown publishers).
- Checkout without `persist-credentials: false` when later steps run untrusted code.
- Secrets: never echo, never write to artifacts or caches, never pass to steps that run PR code. Secrets in `env:` of the whole job instead of the one step that needs them.
- Cache poisoning: caches shared between PR builds and release builds.
- Self-hosted runners on **public** repos or for fork PRs: Critical. For private repos use ephemeral, isolated runners on a host that holds no customer data or production credentials.
- Workflow changes must be reviewed by the security owners (CODEOWNERS on `/.github/`).
- `continue-on-error: true` on a security step, `|| true` after a scanner, or a scanner removed: High. The gate must not be weakened by a PR.

## Dependencies and build
- Lock files committed and used (`npm ci`, `pip install --require-hashes` or a lock). No `curl | sh`. No installs from raw git URLs or unknown registries.
- Install scripts, new maintainers or very new packages: check before adding. Names one letter away from a popular package are typosquats.
- Build images from pinned bases (digest or exact version), minimal (`slim`, distroless), non-root `USER`, no secrets in build args or layers, `.dockerignore` excluding `.env` and `.git`.
- SBOM and vulnerability scan on every release; fix or waive High and Critical with an expiry.

## Containers and infrastructure
- `privileged: true`, `network_mode: host`, mounting the Docker socket, `cap_add: ALL`: High.
- Ports published to `0.0.0.0` for databases, Redis, admin panels, dashboards. Bind to localhost or a private network.
- Terraform or cloud config: public buckets, `0.0.0.0/0` on SSH or database ports, wildcard IAM (`*:*`), no encryption at rest, no access logging, no versioning on evidence buckets.
- Nginx or proxy: TLS 1.2+ only, HSTS, no directory listing, request size limits, `server_tokens off`, security headers (CSP, `X-Content-Type-Options`, `Referrer-Policy`, frame protection).
- Secrets only from a secret manager or environment at runtime. `.env` files `chmod 600`, never in images or repos.
- Backups encrypted, tested by restore, stored apart from the primary host.

## Deploy
- Deploy credentials scoped to one environment, short-lived where possible (OIDC instead of stored cloud keys).
- Production deploys only from the protected branch after the gate and a human approval. No "deploy from laptop" path.

## Severity
- **Critical**: untrusted code with secrets, public runner on a public repo, secrets committed.
- **High**: script injection, scanner disabled, privileged container, public database port.
- **Medium**: unpinned actions, broad permissions, root containers.
- **Low**: hygiene.

## Category ids
`ci-injection`, `ci-permissions`, `ci-unpinned`, `ci-secrets`, `ci-runner`, `supply-chain`, `container`, `iac`, `proxy`.
