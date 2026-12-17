#!/usr/bin/env python3
"""Fill a running dashboard with sample PRs so you can see how it looks. Test servers only.

  DEV_NO_LOGIN=1 BASE_URL=http://localhost:8000 ... uvicorn app.main:app_from_env --factory
  python3 scripts/demo_events.py http://localhost:8000 <WEBHOOK_SECRET> <INGEST_TOKEN>
"""
import hashlib
import hmac
import json
import sys
import time
import urllib.request
import uuid
from datetime import datetime, timezone

base, wh_secret, token = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3]
now = lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def post(path, payload, headers):
    body = json.dumps(payload).encode()
    req = urllib.request.Request(base + path, data=body, method="POST",
                                 headers={"Content-Type": "application/json", **headers(body)})
    urllib.request.urlopen(req, timeout=5).read()


def hook(event, payload):
    post("/webhook/github", payload, lambda b: {
        "X-GitHub-Event": event, "X-GitHub-Delivery": str(uuid.uuid4()),
        "X-Hub-Signature-256": "sha256=" + hmac.new(wh_secret.encode(), b, hashlib.sha256).hexdigest()})


def ingest(path, payload):
    post(path, payload, lambda b: {"Authorization": f"Bearer {token}"})


def pr(repo, n, title, user, sha):
    hook("pull_request", {"action": "synchronize", "repository": {"full_name": repo}, "pull_request": {
        "number": n, "title": title, "user": {"login": user}, "state": "open", "merged": False, "draft": False,
        "head": {"sha": sha}, "html_url": f"https://github.com/{repo}/pull/{n}", "updated_at": now()}})


def run(repo, rid, sha, status, concl=None, n=None):
    hook("workflow_run", {"repository": {"full_name": repo}, "workflow_run": {
        "id": rid, "name": "Security gate", "head_sha": sha, "event": "pull_request", "status": status,
        "conclusion": concl, "run_started_at": now(), "updated_at": now(),
        "html_url": f"https://github.com/{repo}/actions/runs/{rid}", "pull_requests": [{"number": n}]}})


def job(repo, jid, rid, status, steps, concl=None):
    hook("workflow_job", {"repository": {"full_name": repo}, "workflow_job": {
        "id": jid, "run_id": rid, "name": "AI review", "status": status, "conclusion": concl,
        "started_at": now(), "completed_at": None, "runner_name": "gate-runner-1", "steps": steps}})


def f(sev, title, file, line, cat, agent, fp, waived=False):
    return {"fingerprint": fp, "severity": sev, "category": cat, "title": title, "file": file, "line": line,
            "agents": [agent], "waived": waived}


def report(repo, n, sha, rid, mode, passed, findings, reasons=()):
    ingest("/ingest/report", {"repo": repo, "pr": n, "head_sha": sha, "run_id": rid, "mode": mode, "passed": passed,
                              "reasons": list(reasons), "provider": "openai", "tokens_in": 48210, "tokens_out": 3120,
                              "dropped": 2, "findings": findings})


A, B, C, D = ("a" * 39 + x for x in "1234")
R1, R2 = "finonest/loan-api", "finonest/partner-app"

# 1) a clean PR
pr(R1, 41, "Add EMI calculator endpoint", "riya", A); run(R1, 9001, A, "completed", "success", 41)
report(R1, 41, A, 9001, "enforce", True, [])
# 2) blocked PR with real findings
pr(R1, 42, "Loan search by mobile number", "amit", B); run(R1, 9002, B, "completed", "success", 42)
report(R1, 42, B, 9002, "enforce", False, [
    f("Critical", "SQL built by string concatenation", "src/loans/search.py", 57, "CWE-89", "security_tester", "f-sql"),
    f("High", "Mobile numbers written to application log", "src/loans/search.py", 81, "DPDP-logging", "dpdp_privacy", "f-pii"),
    f("Medium", "No rate limit on search endpoint", "src/loans/routes.py", 12, "CWE-770", "senior_reviewer", "f-rate"),
    f("Low", "Unused import", "src/loans/search.py", 3, "quality", "senior_reviewer", "f-imp")],
    ["1 open Critical/High finding(s)"])
# 3) shadow mode: would block
pr(R2, 17, "Store PAN for quick re-apply", "neha", C); run(R2, 9003, C, "completed", "success", 17)
report(R2, 17, C, 9003, "shadow", True, [
    f("High", "PAN stored unencrypted in the database", "app/models/customer.py", 22, "DPDP-storage", "dpdp_privacy", "f-pan"),
    f("High", "Consent not recorded before CIBIL pull", "app/services/cibil.py", 40, "DPDP-consent", "fintech_domain", "f-cons", True)])
# 4) live run: still reviewing
pr(R2, 18, "Upgrade dependencies", "dev2", D); run(R2, 9004, D, "in_progress", None, 18)
job(R2, 7001, 9004, "in_progress", [
    {"name": "Set up job", "status": "completed", "conclusion": "success", "number": 1},
    {"name": "Checkout", "status": "completed", "conclusion": "success", "number": 2},
    {"name": "Secret scan", "status": "completed", "conclusion": "success", "number": 3},
    {"name": "Run AI review", "status": "in_progress", "conclusion": None, "number": 4},
    {"name": "Post comment", "status": "queued", "conclusion": None, "number": 5}])
for stage, detail in [("started", "6 file(s) to review, 1 withheld, mode shadow, provider openai"),
                      ("senior_reviewer", "done, 0 finding(s) kept"), ("security_tester", "reviewing")]:
    ingest("/ingest/progress", {"repo": R2, "pr": 18, "head_sha": D, "stage": stage, "detail": detail}); time.sleep(0.2)
# 5) a direct push to staging (no pull request): negative key, shown with a title the engine sends
P = "f" * 7 + "0" * 33
PK = -int(P[:7], 16)
for stage, detail in [("started", "3 file(s) to review, 0 withheld, mode shadow, provider openai"),
                      ("senior_reviewer", "done, 2 finding(s) kept"), ("security_tester", "reviewing")]:
    ingest("/ingest/progress", {"repo": R1, "pr": PK, "head_sha": P, "title": "Push to staging: fix loan search paging",
                                "stage": stage, "detail": detail}); time.sleep(0.2)
# a hostile title: must show as plain text
pr(R1, 43, '<img src=x onerror=alert(1)> "quote" <script>alert(2)</script>', "x", "e" * 40)
print("demo data posted")
