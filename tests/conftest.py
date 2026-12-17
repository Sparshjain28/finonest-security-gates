import socket
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
for sub in ("actions/ai-review", "actions/pr-acks", "actions/evidence-pack", "dashboard"):
    sys.path.insert(0, str(ROOT / sub))

WEBHOOK_SECRET = "w" * 24
INGEST_TOKEN = "t" * 32
SESSION_SECRET = "s" * 40


def make_settings(tmp_path, **kw):
    from app.config import Settings
    base = dict(db_path=str(tmp_path / "gates.db"), webhook_secret=WEBHOOK_SECRET, ingest_token=INGEST_TOKEN,
                session_secret=SESSION_SECRET, github_org="finonest", oauth_client_id="cid",
                oauth_client_secret="csecret", base_url="https://gates.example.com")
    base.update(kw)
    return Settings(**base)


@pytest.fixture
def live_dashboard(tmp_path):
    """The real dashboard served by uvicorn on a free local port (login switched off, localhost only)."""
    import uvicorn
    from app.main import create_app
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    settings = make_settings(tmp_path, dev_no_login=True, base_url=f"http://127.0.0.1:{port}")
    app = create_app(settings)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    assert server.started, "dashboard did not start"
    yield {"url": f"http://127.0.0.1:{port}", "app": app, "settings": settings}
    server.should_exit = True
    thread.join(timeout=5)
