"""Fix C — config / secret-leak extraction (``core.secretleak``) + the envelope capture hook.

A leaked ``.env`` / config body carries reusable backend creds + hosts; the login-POST-only asset
extractor never captured them, so the credential-pivot chain (a DB/Redis login behind the app) had
no seeds. These assert the pure parser (credentials / standalone secrets / backend endpoints) and
that ``wrap()``'s hook persists them into ``known_assets``. Pure + fail-soft, so nothing blocks.
"""
import json

import pytest

import core.session as scan_session
from core import secretleak

# A realistic VulnBank-style env/config dump served by an unauth /.env route.
ENV_BODY = """
SECRET_KEY=sk_live_8fh2nf03nf02
JWT_SECRET=supersecretjwtvalue123
DB_HOST=postgres.default.svc.cluster.local
DB_PORT=5432
DB_USER=vulnbank
DB_PASSWORD=S3cr3tDbP@ss
REDIS_URL=redis://:redispass99@10.151.0.9:6379/0
DEEPSEEK_API_KEY=ds-abc123def456
APP_PASSWORD=your-password-here
DB_NAME=vulnbank
FLASK_DEBUG=true
PUBLIC_KEY=notsecretjustapubkey
"""


# ── pure extractor ───────────────────────────────────────────────────────────

def test_extract_credentials_conn_string_and_env_pair():
    pairs = {(c["username"], c["password"]) for c in secretleak.extract_credentials(ENV_BODY)}
    assert ("vulnbank", "S3cr3tDbP@ss") in pairs          # DB_USER + DB_PASSWORD prefix pair
    assert ("redis", "redispass99") in pairs              # redis://:pass@ (empty user → scheme)


def test_extract_secrets_excludes_pairs_and_placeholders():
    joined = " ".join(secretleak.extract_secrets(ENV_BODY))
    assert "SECRET_KEY=" in joined and "JWT_SECRET=" in joined and "DEEPSEEK_API_KEY=" in joined
    assert "DB_PASSWORD" not in joined     # part of a login pair → a credential, not a bare secret
    assert "APP_PASSWORD" not in joined    # placeholder value ("your-password-here") rejected
    assert "PUBLIC_KEY" not in joined      # a public key is not a secret


def test_extract_backend_endpoints():
    eps = {(e["host"], e["port"]) for e in secretleak.extract_backend_endpoints(ENV_BODY)}
    assert ("postgres.default.svc.cluster.local", 5432) in eps   # DB_HOST + same-prefix DB_PORT
    assert ("10.151.0.9", 6379) in eps                           # parsed out of REDIS_URL


def test_extractors_quiet_on_non_config_bodies():
    noise = "hello world id=5 name=bob count=10 <html>ok</html> total=42"
    assert secretleak.extract_credentials(noise) == []
    assert secretleak.extract_secrets(noise) == []
    assert secretleak.extract_backend_endpoints(noise) == []
    for fn in (secretleak.extract_credentials, secretleak.extract_secrets,
               secretleak.extract_backend_endpoints):
        assert fn("") == []
        assert fn(None) == []            # fail-soft on None


# ── envelope capture hook ──────────────────────────────────────────────────────

@pytest.fixture
def running_session(tmp_path, monkeypatch):
    monkeypatch.setattr(scan_session, "_SESSION_FILE", tmp_path / "session.json")
    scan_session._current = None
    scan_session.start("http://app.test:8080")
    yield
    scan_session._current = None


def test_config_leak_hook_persists_from_http_json_body(running_session):
    """The http_request artifact is JSON ({status, headers, body}); the hook decodes the body field
    (whose .env newlines are JSON-escaped) and persists creds / secrets / backend services."""
    from mcp_server.scan_engine.envelope import _config_leak_assets
    artifact = json.dumps({"status": 200, "headers": {}, "body": ENV_BODY})
    _config_leak_assets("http_request", artifact, None)
    ka = scan_session.get()["known_assets"]
    assert "vulnbank" in {c["username"] for c in ka.get("credentials", [])}
    assert any("SECRET_KEY" in s for s in ka.get("secrets", []))
    assert any("5432" in b or "6379" in b for b in ka.get("backend_services", []))


def test_config_leak_hook_ignored_for_unrelated_tool(running_session):
    from mcp_server.scan_engine.envelope import _config_leak_assets
    _config_leak_assets("nmap", ENV_BODY, None)
    ka = scan_session.get()["known_assets"]
    assert not ka.get("credentials") and not ka.get("secrets") and not ka.get("backend_services")
