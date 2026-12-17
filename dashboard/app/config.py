"""Settings come only from environment variables (see .env.example). Nothing secret is stored in code."""
from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlparse


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Settings:
    db_path: str = "/data/gates.db"
    webhook_secret: str = ""        # GitHub signs every webhook with this (HMAC-SHA256)
    ingest_token: str = ""          # the gate engine sends this as a bearer token
    session_secret: str = ""        # signs login cookies
    github_org: str = ""            # only active members of this org may log in
    oauth_client_id: str = ""
    oauth_client_secret: str = ""
    base_url: str = ""              # public address, e.g. https://gates.finonest.com
    allowed_logins: tuple = ()      # optional extra allow-list inside the org
    retention_days: int = 180
    dev_no_login: bool = False      # local development only; refused for a non-localhost address

    @property
    def cookie_secure(self) -> bool:
        return self.base_url.startswith("https://")


def _need(name: str, value: str, min_len: int = 1) -> None:
    if len(value.strip()) < min_len:
        raise ConfigError(f"{name} is missing or too short (need at least {min_len} characters)")


def from_env(env=None) -> Settings:
    env = os.environ if env is None else env
    s = Settings(
        db_path=env.get("DASHBOARD_DB", "/data/gates.db"),
        webhook_secret=env.get("GITHUB_WEBHOOK_SECRET", ""),
        ingest_token=env.get("INGEST_TOKEN", ""),
        session_secret=env.get("SESSION_SECRET", ""),
        github_org=env.get("GITHUB_ORG", ""),
        oauth_client_id=env.get("GITHUB_OAUTH_CLIENT_ID", ""),
        oauth_client_secret=env.get("GITHUB_OAUTH_CLIENT_SECRET", ""),
        base_url=env.get("BASE_URL", "").rstrip("/"),
        allowed_logins=tuple(x.strip().lower() for x in env.get("ALLOWED_LOGINS", "").split(",") if x.strip()),
        retention_days=int(env.get("RETENTION_DAYS", "180")),
        dev_no_login=env.get("DEV_NO_LOGIN", "") == "1",
    )
    validate(s)
    return s


def validate(s: Settings) -> None:
    _need("GITHUB_WEBHOOK_SECRET", s.webhook_secret, 16)
    _need("INGEST_TOKEN", s.ingest_token, 24)
    _need("SESSION_SECRET", s.session_secret, 32)
    if s.dev_no_login:
        host = urlparse(s.base_url or "http://localhost").hostname
        if host not in ("localhost", "127.0.0.1"):
            raise ConfigError("DEV_NO_LOGIN=1 is allowed only when BASE_URL is localhost")
        return
    if not s.github_org and not s.allowed_logins:
        raise ConfigError("set GITHUB_ORG, or (personal account, no organisation) list the GitHub usernames "
                          "that may log in in ALLOWED_LOGINS")
    _need("GITHUB_OAUTH_CLIENT_ID", s.oauth_client_id)
    _need("GITHUB_OAUTH_CLIENT_SECRET", s.oauth_client_secret)
    _need("BASE_URL", s.base_url)
    if not s.base_url.startswith("https://"):
        raise ConfigError("BASE_URL must start with https:// (login cookies are Secure)")
