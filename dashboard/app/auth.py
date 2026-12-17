"""Login with GitHub. Only ACTIVE members of the configured org get in (optionally narrowed by ALLOWED_LOGINS).
Personal-account mode (no org): only the usernames in ALLOWED_LOGINS get in.

The GitHub access token is used for two read calls and then thrown away; it is never stored.
The dashboard is read-only, so a session cannot change anything in GitHub or in the gate.
"""
from __future__ import annotations

import hmac
import secrets
from urllib.parse import quote, urlencode

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import PlainTextResponse, RedirectResponse
from itsdangerous import BadSignature, URLSafeTimedSerializer

SESSION_COOKIE = "gate_session"
STATE_COOKIE = "gate_oauth_state"
SESSION_MAX_AGE = 12 * 3600
GITHUB_API = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}

router = APIRouter()


def make_serializer(secret: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(secret, salt="finonest-security-gate")


def current_user(request: Request):
    s = request.app.state.settings
    if s.dev_no_login:
        return {"login": "dev", "avatar": ""}
    raw = request.cookies.get(SESSION_COOKIE)
    if not raw:
        return None
    try:
        data = request.app.state.serializer.loads(raw, max_age=SESSION_MAX_AGE)
    except BadSignature:
        return None
    return data if isinstance(data, dict) and data.get("login") else None


def require_user(request: Request):
    user = current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="login required")
    return user


def _cookie_args(request: Request, max_age: int) -> dict:
    return {"max_age": max_age, "httponly": True, "samesite": "lax",
            "secure": request.app.state.settings.cookie_secure, "path": "/"}


@router.get("/auth/login")
def login(request: Request):
    s = request.app.state.settings
    if s.dev_no_login:
        return RedirectResponse("/", status_code=302)
    state = secrets.token_urlsafe(24)
    url = "https://github.com/login/oauth/authorize?" + urlencode({
        "client_id": s.oauth_client_id, "redirect_uri": f"{s.base_url}/auth/callback",
        "scope": "read:org" if s.github_org else "", "state": state, "allow_signup": "false"})
    resp = RedirectResponse(url, status_code=302)
    resp.set_cookie(STATE_COOKIE, request.app.state.serializer.dumps(state), **_cookie_args(request, 600))
    return resp


@router.get("/auth/callback")
async def callback(request: Request):
    s = request.app.state.settings
    code, state = request.query_params.get("code"), request.query_params.get("state")
    try:
        expected = request.app.state.serializer.loads(request.cookies.get(STATE_COOKIE, ""), max_age=600)
    except BadSignature:
        expected = None
    if not (code and state and expected and hmac.compare_digest(state, expected)):
        return PlainTextResponse("Login expired or invalid. Open the dashboard again.", status_code=400)

    async with request.app.state.http_factory() as client:
        tok = await client.post("https://github.com/login/oauth/access_token",
                                data={"client_id": s.oauth_client_id, "client_secret": s.oauth_client_secret,
                                      "code": code, "redirect_uri": f"{s.base_url}/auth/callback"},
                                headers={"Accept": "application/json"})
        token = (tok.json() or {}).get("access_token") if tok.status_code == 200 else None
        if not token:
            return PlainTextResponse("GitHub did not accept the login.", status_code=401)
        headers = {**GITHUB_API, "Authorization": f"Bearer {token}"}
        me = await client.get("https://api.github.com/user", headers=headers)
        if me.status_code != 200:
            return PlainTextResponse("Could not read your GitHub profile.", status_code=401)
        profile = me.json()
        member = None
        if s.github_org:
            member = await client.get(f"https://api.github.com/user/memberships/orgs/{quote(s.github_org, safe='')}",
                                     headers=headers)
    login_name = profile.get("login", "")
    if s.github_org:  # organisation mode: active members only, optionally narrowed by ALLOWED_LOGINS
        active = member.status_code == 200 and (member.json() or {}).get("state") == "active"
    else:  # personal-account mode: only the usernames listed in ALLOWED_LOGINS
        active = True
    if not active or (s.allowed_logins and login_name.lower() not in s.allowed_logins):
        return PlainTextResponse("Access denied: you are not on the allowed list.", status_code=403)

    resp = RedirectResponse("/", status_code=302)
    resp.set_cookie(SESSION_COOKIE, request.app.state.serializer.dumps(
        {"login": login_name, "avatar": profile.get("avatar_url", "")}), **_cookie_args(request, SESSION_MAX_AGE))
    resp.delete_cookie(STATE_COOKIE, path="/")
    return resp


@router.post("/auth/logout")
def logout(request: Request):
    resp = PlainTextResponse("Signed out.")
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp
