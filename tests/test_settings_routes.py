"""Tests for the Settings routes (/api/settings/notifications[/test]).

These moved alert-channel config out of the installer and into the dashboard,
so the contract that matters: operator-only, secrets are masked on the way out,
values are validated, and the .env on disk is edited in place.
"""
import os

import pytest
from fastapi.testclient import TestClient

from core import dashboard_auth, env_file
from core.api_server import app

_NOTIFIER_KEYS = (
    "TELEGRAM_BOT_TOKEN",
    "TELEGRAM_CHAT_ID",
    "SLACK_WEBHOOK_URL",
    "DISCORD_WEBHOOK_URL",
    "STATUS_UPDATE_INTERVAL_MINUTES",
)


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Point the settings routes at a temp .env, enable auth + a DB (for
    operator/run tokens), and restore the notifier env keys afterwards."""
    monkeypatch.setenv("SMITH_DASHBOARD_AUTH", "1")
    monkeypatch.setenv("SMITH_DATABASE_URL", f"sqlite:///{tmp_path / 'runs.db'}")
    env_path = tmp_path / ".env"
    monkeypatch.setattr(env_file, "ENV_PATH", env_path)
    snapshot = {k: os.environ.get(k) for k in _NOTIFIER_KEYS}
    try:
        yield env_path
    finally:
        for k, v in snapshot.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        from core import notifiers
        notifiers.reset_notifiers()


def _client_and_operator(env):
    client = TestClient(app)
    return client, dashboard_auth.mint_operator_token()


# ── auth ─────────────────────────────────────────────────────────────────────

def test_get_requires_operator(env):
    client = TestClient(app)
    run_token = dashboard_auth.mint_run_token("run-xyz")
    r = client.get("/api/settings/notifications", headers=_headers(run_token))
    assert r.status_code == 403


def test_post_requires_operator(env):
    client = TestClient(app)
    run_token = dashboard_auth.mint_run_token("run-xyz")
    r = client.post("/api/settings/notifications", json={}, headers=_headers(run_token))
    assert r.status_code == 403


# ── GET (masked view) ────────────────────────────────────────────────────────

def test_get_masks_secrets_and_shows_nonsecrets(env):
    env.write_text(
        "TELEGRAM_BOT_TOKEN=123456:SECRETTOKENvalue\n"
        "TELEGRAM_CHAT_ID=98765\n"
        "STATUS_UPDATE_INTERVAL_MINUTES=15\n",
        encoding="utf-8",
    )
    client, op = _client_and_operator(env)
    r = client.get("/api/settings/notifications", headers=_headers(op))
    assert r.status_code == 200
    body = r.json()
    # The full secret never leaves the server.
    assert "SECRETTOKENvalue" not in r.text
    assert body["telegram"]["bot_token"]["set"] is True
    assert body["telegram"]["bot_token"]["preview"].endswith("alue")
    assert body["telegram"]["enabled"] is True
    assert body["telegram"]["chat_id"] == "98765"        # non-secret: shown plainly
    assert body["slack"]["webhook_url"]["set"] is False
    assert body["status_update_interval_minutes"] == "15"


# ── POST (save) ──────────────────────────────────────────────────────────────

def test_post_writes_telegram_to_env(env):
    client, op = _client_and_operator(env)
    r = client.post(
        "/api/settings/notifications",
        json={"telegram": {"enabled": True, "bot_token": "111:AAA", "chat_id": "42"}},
        headers=_headers(op),
    )
    assert r.status_code == 200, r.text
    on_disk = env_file.read_env(env)
    assert on_disk["TELEGRAM_BOT_TOKEN"] == "111:AAA"
    assert on_disk["TELEGRAM_CHAT_ID"] == "42"
    # Reflected into the live process too.
    assert os.environ["TELEGRAM_BOT_TOKEN"] == "111:AAA"


def test_post_rejects_non_integer_chat_id(env):
    client, op = _client_and_operator(env)
    r = client.post(
        "/api/settings/notifications",
        json={"telegram": {"enabled": True, "bot_token": "111:AAA", "chat_id": "notanint"}},
        headers=_headers(op),
    )
    assert r.status_code == 400
    assert r.json()["field"] == "telegram.chat_id"
    assert "TELEGRAM_BOT_TOKEN" not in env_file.read_env(env)  # nothing written on failure


def test_post_rejects_bad_slack_url(env):
    client, op = _client_and_operator(env)
    r = client.post(
        "/api/settings/notifications",
        json={"slack": {"enabled": True, "webhook_url": "https://evil.example/hook"}},
        headers=_headers(op),
    )
    assert r.status_code == 400
    assert r.json()["field"] == "slack.webhook_url"


def test_post_rejects_bad_discord_url(env):
    client, op = _client_and_operator(env)
    r = client.post(
        "/api/settings/notifications",
        json={"discord": {"enabled": True, "webhook_url": "https://hooks.slack.com/x"}},
        headers=_headers(op),
    )
    assert r.status_code == 400
    assert r.json()["field"] == "discord.webhook_url"


def test_post_rejects_negative_interval(env):
    client, op = _client_and_operator(env)
    r = client.post(
        "/api/settings/notifications",
        json={"status_update_interval_minutes": "-5"},
        headers=_headers(op),
    )
    assert r.status_code == 400
    assert r.json()["field"] == "status_update_interval_minutes"


def test_post_enable_without_token_is_rejected(env):
    client, op = _client_and_operator(env)
    r = client.post(
        "/api/settings/notifications",
        json={"telegram": {"enabled": True, "chat_id": "42"}},  # no token, none stored
        headers=_headers(op),
    )
    assert r.status_code == 400
    assert r.json()["field"] == "telegram.bot_token"


def test_post_blank_secret_keeps_existing(env):
    env.write_text("SLACK_WEBHOOK_URL=https://hooks.slack.com/services/keepme\n", encoding="utf-8")
    client, op = _client_and_operator(env)
    r = client.post(
        "/api/settings/notifications",
        json={"slack": {"enabled": True, "webhook_url": ""}},  # blank = keep
        headers=_headers(op),
    )
    assert r.status_code == 200, r.text
    assert env_file.read_env(env)["SLACK_WEBHOOK_URL"].endswith("keepme")


def test_post_disable_channel_clears_keys(env):
    env.write_text(
        "TELEGRAM_BOT_TOKEN=111:AAA\nTELEGRAM_CHAT_ID=42\nSLACK_WEBHOOK_URL=https://hooks.slack.com/x\n",
        encoding="utf-8",
    )
    client, op = _client_and_operator(env)
    r = client.post(
        "/api/settings/notifications",
        json={"telegram": {"enabled": False}},
        headers=_headers(op),
    )
    assert r.status_code == 200, r.text
    on_disk = env_file.read_env(env)
    assert "TELEGRAM_BOT_TOKEN" not in on_disk
    assert "TELEGRAM_CHAT_ID" not in on_disk
    assert on_disk["SLACK_WEBHOOK_URL"].endswith("/x")  # other channel untouched
    assert "TELEGRAM_BOT_TOKEN" not in os.environ


# ── POST (test send) ─────────────────────────────────────────────────────────

def test_test_send_not_configured(env):
    client, op = _client_and_operator(env)
    r = client.post(
        "/api/settings/notifications/test",
        json={"channel": "telegram"},
        headers=_headers(op),
    )
    assert r.status_code == 400
    assert "not configured" in r.json()["error"]


def test_test_send_delivers_to_configured_channel(env, monkeypatch):
    client, op = _client_and_operator(env)

    class TelegramNotifier:  # name drives _CHANNEL_BY_TYPE → "telegram"
        async def notify(self, title, body, **kw):
            return True

    from core import notifiers
    monkeypatch.setattr(notifiers, "reset_notifiers", lambda: None)
    monkeypatch.setattr(notifiers, "get_notifiers", lambda: [TelegramNotifier()])

    r = client.post(
        "/api/settings/notifications/test",
        json={"channel": "telegram"},
        headers=_headers(op),
    )
    assert r.status_code == 200, r.text
    assert r.json()["results"]["telegram"]["ok"] is True
