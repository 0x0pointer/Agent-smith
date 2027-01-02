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
    "OOB_MODE",
    "OOB_SERVER_URL",
    "OOB_SERVER_TOKEN",
    "OOB_POLL_URL",
    "OPENAI_API_KEY",
    "AITEST_ANTHROPIC_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "SMITH_USE_API_KEY",
    "SMITH_SPAWN_USE_API_KEY",
    "TWILIO_ACCOUNT_SID",
    "TWILIO_AUTH_TOKEN",
    "TWILIO_NUMBER",
    "VOICE_ATTACKER_BACKEND",
    "VOICE_ATTACKER_MODEL",
    "VOICE_OBJECTIVE",
    "VOICE_MAX_TURNS",
    "VOICE_TTS_VOICE",
    "VOICE_PUBLIC_BASE_URL",
    "CLAUDE_CODE_OAUTH_TOKEN",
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


# ── unified /api/settings: OOB + scoring + agent ─────────────────────────────

def test_get_settings_returns_all_groups_masked(env):
    env.write_text(
        "OOB_MODE=http\nOOB_SERVER_URL=https://logger.example/in\nOOB_SERVER_TOKEN=supersecrettoken\n"
        "OPENAI_API_KEY=sk-openaiSECRET\nSMITH_USE_API_KEY=yes\nANTHROPIC_API_KEY=sk-ant-AGENTSECRET\n",
        encoding="utf-8",
    )
    client, op = _client_and_operator(env)
    r = client.get("/api/settings", headers=_headers(op))
    assert r.status_code == 200, r.text
    # No full secret leaks.
    for leak in ("supersecrettoken", "sk-openaiSECRET", "sk-ant-AGENTSECRET"):
        assert leak not in r.text
    body = r.json()
    assert body["oob"]["mode"] == "http"
    assert body["oob"]["server_url"] == "https://logger.example/in"
    assert body["oob"]["server_token"]["set"] is True
    assert body["scoring"]["openai_api_key"]["set"] is True
    assert body["scoring"]["azure_openai_api_key"]["set"] is False
    assert body["agent"]["use_api_key"] is True
    assert body["agent"]["anthropic_api_key"]["set"] is True
    # Notification fields are still present at the top level.
    assert "telegram" in body and "status_update_interval_minutes" in body


def test_post_settings_writes_oob(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={
        "oob": {"mode": "http", "server_url": "https://logger.example/in", "server_token": "tok123", "poll_url": "https://logger.example/log/{id}"}
    })
    assert r.status_code == 200, r.text
    on_disk = env_file.read_env(env)
    assert on_disk["OOB_MODE"] == "http"
    assert on_disk["OOB_SERVER_URL"] == "https://logger.example/in"
    assert on_disk["OOB_SERVER_TOKEN"] == "tok123"
    assert on_disk["OOB_POLL_URL"] == "https://logger.example/log/{id}"


def test_post_settings_oob_http_without_url_is_rejected(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={"oob": {"mode": "http", "server_url": ""}})
    assert r.status_code == 400
    assert r.json()["field"] == "oob.server_url"


def test_post_settings_oob_bad_url_rejected(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={"oob": {"server_url": "ftp://nope"}})
    assert r.status_code == 400
    assert r.json()["field"] == "oob.server_url"


def test_post_settings_scoring_keys_and_clear(env):
    env.write_text("AZURE_OPENAI_API_KEY=existingazure\n", encoding="utf-8")
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={
        "scoring": {"openai_api_key": "sk-new", "anthropic_api_key": "", "azure_openai_api_key": "", "clear": ["azure_openai_api_key"]}
    })
    assert r.status_code == 200, r.text
    on_disk = env_file.read_env(env)
    assert on_disk["OPENAI_API_KEY"] == "sk-new"          # set
    assert on_disk.get("AITEST_ANTHROPIC_API_KEY") is None  # blank + none = untouched
    assert "AZURE_OPENAI_API_KEY" not in on_disk            # explicitly cleared


def test_post_settings_agent_api_mode_requires_key(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={"agent": {"use_api_key": True, "anthropic_api_key": ""}})
    assert r.status_code == 400
    assert r.json()["field"] == "agent.anthropic_api_key"


def test_post_settings_agent_api_mode_sets_keys(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={"agent": {"use_api_key": True, "anthropic_api_key": "sk-ant-xyz"}})
    assert r.status_code == 200, r.text
    on_disk = env_file.read_env(env)
    assert on_disk["SMITH_USE_API_KEY"] == "yes"
    assert on_disk["SMITH_SPAWN_USE_API_KEY"] == "1"
    assert on_disk["ANTHROPIC_API_KEY"] == "sk-ant-xyz"


def test_post_settings_agent_subscription_clears_billable_key(env):
    env.write_text("SMITH_USE_API_KEY=yes\nSMITH_SPAWN_USE_API_KEY=1\nANTHROPIC_API_KEY=sk-ant-old\n", encoding="utf-8")
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={"agent": {"use_api_key": False}})
    assert r.status_code == 200, r.text
    on_disk = env_file.read_env(env)
    assert on_disk["SMITH_USE_API_KEY"] == "no"
    assert "ANTHROPIC_API_KEY" not in on_disk
    assert "SMITH_SPAWN_USE_API_KEY" not in on_disk


def test_routine_subscription_save_keeps_a_stray_api_key(env):
    # Already subscription + a stray ANTHROPIC_API_KEY. A save that only touches
    # Telegram must NOT delete the key (the frontend always sends the agent block).
    env.write_text("SMITH_USE_API_KEY=no\nANTHROPIC_API_KEY=sk-ant-keepme\n", encoding="utf-8")
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={
        "telegram": {"enabled": False},
        "agent": {"use_api_key": False},  # subscription, same as stored
    })
    assert r.status_code == 200, r.text
    assert env_file.read_env(env)["ANTHROPIC_API_KEY"] == "sk-ant-keepme"


def test_newline_in_value_is_rejected(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={
        "slack": {"enabled": True, "webhook_url": "https://hooks.slack.com/x\nSMITH_DASHBOARD_AUTH=0"}
    })
    assert r.status_code == 400
    assert "line break" in r.json()["error"].lower()
    # The injected key must NOT have reached .env.
    assert "SMITH_DASHBOARD_AUTH" not in env_file.read_env(env)


def test_non_dict_group_is_rejected_not_500(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={"oob": "not-an-object"})
    assert r.status_code == 400
    assert r.json()["field"] == "oob"


def test_oob_interactsh_does_not_materialize_the_default(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={"oob": {"mode": "interactsh"}})
    assert r.status_code == 200, r.text
    assert "OOB_MODE" not in env_file.read_env(env)  # default stays unset, not written


def test_blank_interval_clears_rather_than_writing_default(env):
    env.write_text("STATUS_UPDATE_INTERVAL_MINUTES=45\n", encoding="utf-8")
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={"status_update_interval_minutes": ""})
    assert r.status_code == 200, r.text
    assert "STATUS_UPDATE_INTERVAL_MINUTES" not in env_file.read_env(env)


def test_settings_requires_operator(env):
    client = TestClient(app)
    run_token = dashboard_auth.mint_run_token("run-xyz")
    assert client.get("/api/settings", headers=_headers(run_token)).status_code == 403
    assert client.post("/api/settings", headers=_headers(run_token), json={}).status_code == 403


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


# ── platform group: max parallel scans ────────────────────────────────────────

def test_get_settings_reports_default_max_parallel_scans(env):
    client, op = _client_and_operator(env)
    r = client.get("/api/settings", headers=_headers(op))
    assert r.status_code == 200
    assert r.json()["platform"]["max_parallel_scans"] == 3


def test_get_settings_reflects_configured_max_parallel_scans(env, monkeypatch):
    env.write_text("SMITH_MAX_PARALLEL_SCANS=7\n", encoding="utf-8")
    client, op = _client_and_operator(env)
    r = client.get("/api/settings", headers=_headers(op))
    assert r.status_code == 200
    assert r.json()["platform"]["max_parallel_scans"] == 7


def test_get_settings_falls_back_to_default_on_garbled_value(env):
    env.write_text("SMITH_MAX_PARALLEL_SCANS=not-a-number\n", encoding="utf-8")
    client, op = _client_and_operator(env)
    r = client.get("/api/settings", headers=_headers(op))
    assert r.json()["platform"]["max_parallel_scans"] == 3


def test_post_settings_persists_max_parallel_scans(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", json={"platform": {"max_parallel_scans": 5}},
                    headers=_headers(op))
    assert r.status_code == 200, r.text
    assert r.json()["platform"]["max_parallel_scans"] == 5
    assert "SMITH_MAX_PARALLEL_SCANS=5" in env.read_text(encoding="utf-8")


def test_post_settings_empty_max_parallel_scans_clears_to_default(env):
    env.write_text("SMITH_MAX_PARALLEL_SCANS=9\n", encoding="utf-8")
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", json={"platform": {"max_parallel_scans": ""}},
                    headers=_headers(op))
    assert r.status_code == 200, r.text
    assert r.json()["platform"]["max_parallel_scans"] == 3
    assert "SMITH_MAX_PARALLEL_SCANS" not in env.read_text(encoding="utf-8")


def test_post_settings_rejects_non_integer_max_parallel_scans(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", json={"platform": {"max_parallel_scans": "lots"}},
                    headers=_headers(op))
    assert r.status_code == 400
    assert r.json()["field"] == "platform.max_parallel_scans"


def test_post_settings_rejects_below_minimum_max_parallel_scans(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", json={"platform": {"max_parallel_scans": 0}},
                    headers=_headers(op))
    assert r.status_code == 400
    assert r.json()["field"] == "platform.max_parallel_scans"


def test_post_settings_rejects_above_maximum_max_parallel_scans(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", json={"platform": {"max_parallel_scans": 99}},
                    headers=_headers(op))
    assert r.status_code == 400
    assert r.json()["field"] == "platform.max_parallel_scans"


# ── voice group: Twilio connection + LLM attacker backend ─────────────────────

def test_get_settings_includes_voice_defaults(env):
    client, op = _client_and_operator(env)
    r = client.get("/api/settings", headers=_headers(op))
    assert r.status_code == 200
    voice = r.json()["voice"]
    assert voice["backend"] == "api"                   # blank default
    assert voice["number"] == ""
    assert voice["account_sid"]["set"] is False
    assert voice["auth_token"]["set"] is False


def test_post_settings_writes_voice_and_masks_secrets(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={"voice": {
        "backend": "claude-code",
        "number": "+31201234567",
        "account_sid": "ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "auth_token": "SUPERSECRETtwiliotoken",
        "oauth_token": "oauthSECRETvalue",
        "max_turns": 20,
        "tts_voice": "Polly.Matthew-Neural",
        "public_base_url": "https://abcd.ngrok.app",
    }})
    assert r.status_code == 200, r.text
    # Secrets never echoed back in full.
    for leak in ("SUPERSECRETtwiliotoken", "oauthSECRETvalue"):
        assert leak not in r.text
    on_disk = env_file.read_env(env)
    assert on_disk["VOICE_ATTACKER_BACKEND"] == "claude-code"
    assert on_disk["TWILIO_NUMBER"] == "+31201234567"
    assert on_disk["TWILIO_ACCOUNT_SID"] == "ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    assert on_disk["TWILIO_AUTH_TOKEN"] == "SUPERSECRETtwiliotoken"
    assert on_disk["CLAUDE_CODE_OAUTH_TOKEN"] == "oauthSECRETvalue"
    assert on_disk["VOICE_MAX_TURNS"] == "20"
    assert on_disk["VOICE_PUBLIC_BASE_URL"] == "https://abcd.ngrok.app"
    # Reflected into the GET view, masked.
    view = client.get("/api/settings", headers=_headers(op)).json()["voice"]
    assert view["auth_token"]["set"] is True
    assert view["auth_token"]["preview"].endswith("oken")


def test_post_settings_voice_api_backend_not_materialized(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={"voice": {"backend": "api"}})
    assert r.status_code == 200, r.text
    assert "VOICE_ATTACKER_BACKEND" not in env_file.read_env(env)  # api is the blank default


def test_post_settings_voice_codex_backend_persisted(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op),
                    json={"voice": {"backend": "codex", "model": "gpt-6-sol"}})
    assert r.status_code == 200, r.text
    on_disk = env_file.read_env(env)
    assert on_disk["VOICE_ATTACKER_BACKEND"] == "codex"
    assert on_disk["VOICE_ATTACKER_MODEL"] == "gpt-6-sol"
    assert client.get("/api/settings", headers=_headers(op)).json()["voice"]["backend"] == "codex"


def test_post_settings_voice_rejects_bad_backend(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={"voice": {"backend": "gemini"}})
    assert r.status_code == 400
    assert r.json()["field"] == "voice.backend"
    assert "VOICE_ATTACKER_BACKEND" not in env_file.read_env(env)


def test_post_settings_voice_rejects_bad_number(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={"voice": {"number": "0201234567"}})
    assert r.status_code == 400
    assert r.json()["field"] == "voice.number"
    assert "TWILIO_NUMBER" not in env_file.read_env(env)


def test_post_settings_voice_rejects_bad_sid(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={"voice": {"account_sid": "XY123"}})
    assert r.status_code == 400
    assert r.json()["field"] == "voice.account_sid"


def test_post_settings_voice_rejects_bad_max_turns(env):
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op), json={"voice": {"max_turns": 0}})
    assert r.status_code == 400
    assert r.json()["field"] == "voice.max_turns"


def test_post_settings_voice_blank_secret_keeps_existing(env):
    env.write_text("TWILIO_AUTH_TOKEN=keepmetoken\n", encoding="utf-8")
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op),
                    json={"voice": {"auth_token": "", "clear": []}})
    assert r.status_code == 200, r.text
    assert env_file.read_env(env)["TWILIO_AUTH_TOKEN"] == "keepmetoken"


def test_post_settings_voice_clear_removes_secret(env):
    env.write_text("TWILIO_AUTH_TOKEN=removeme\n", encoding="utf-8")
    client, op = _client_and_operator(env)
    r = client.post("/api/settings", headers=_headers(op),
                    json={"voice": {"auth_token": "", "clear": ["auth_token"]}})
    assert r.status_code == 200, r.text
    assert "TWILIO_AUTH_TOKEN" not in env_file.read_env(env)


def test_voice_bridge_status_requires_operator(env):
    client, _ = _client_and_operator(env)
    run_token = dashboard_auth.mint_run_token("run-xyz")
    assert client.get("/api/settings/voice/bridge", headers=_headers(run_token)).status_code == 403


def test_voice_bridge_status_shape(env):
    # Read-only status — never spawns a process. Shape must hold whatever the state.
    client, op = _client_and_operator(env)
    r = client.get("/api/settings/voice/bridge", headers=_headers(op))
    assert r.status_code == 200, r.text
    body = r.json()
    assert isinstance(body["running"], bool)
    assert "port" in body
    assert "bridge_available" in body


# ── voice group validation (settings_routes._resolve_voice_* helpers) ─────────

def _save_voice(client, op, voice: dict):
    return client.post("/api/settings", headers=_headers(op), json={"voice": voice})


def test_voice_backend_rejects_unknown(env):
    client, op = _client_and_operator(env)
    r = _save_voice(client, op, {"backend": "gpt"})
    assert r.status_code == 400
    assert r.json()["field"] == "voice.backend"


def test_voice_backend_codex_saved(env):
    client, op = _client_and_operator(env)
    assert _save_voice(client, op, {"backend": "codex"}).status_code == 200
    assert env_file.read_env(env)["VOICE_ATTACKER_BACKEND"] == "codex"


def test_voice_backend_api_is_default_cleared(env):
    env.write_text("VOICE_ATTACKER_BACKEND=codex\n", encoding="utf-8")
    client, op = _client_and_operator(env)
    assert _save_voice(client, op, {"backend": "api"}).status_code == 200
    assert "VOICE_ATTACKER_BACKEND" not in env_file.read_env(env)


def test_voice_number_rejects_non_e164(env):
    client, op = _client_and_operator(env)
    r = _save_voice(client, op, {"number": "0201234567"})
    assert r.status_code == 400
    assert r.json()["field"] == "voice.number"


def test_voice_number_saved_and_cleared(env):
    client, op = _client_and_operator(env)
    assert _save_voice(client, op, {"number": "+31201234567"}).status_code == 200
    assert env_file.read_env(env)["TWILIO_NUMBER"] == "+31201234567"
    assert _save_voice(client, op, {"number": ""}).status_code == 200
    assert "TWILIO_NUMBER" not in env_file.read_env(env)


def test_voice_account_sid_must_start_ac(env):
    client, op = _client_and_operator(env)
    r = _save_voice(client, op, {"account_sid": "XX123"})
    assert r.status_code == 400
    assert r.json()["field"] == "voice.account_sid"


def test_voice_max_turns_bounds(env):
    client, op = _client_and_operator(env)
    assert _save_voice(client, op, {"max_turns": "abc"}).status_code == 400
    assert _save_voice(client, op, {"max_turns": "0"}).status_code == 400
    assert _save_voice(client, op, {"max_turns": "1001"}).status_code == 400
    # Same cap as the Voice Calls tab (which owns max_turns in the UI) — a value
    # saved there must not make a later Settings save fail.
    assert _save_voice(client, op, {"max_turns": "1000"}).status_code == 200
    assert _save_voice(client, op, {"max_turns": "10"}).status_code == 200
    assert env_file.read_env(env)["VOICE_MAX_TURNS"] == "10"


def test_voice_public_base_url_scheme(env):
    client, op = _client_and_operator(env)
    assert _save_voice(client, op, {"public_base_url": "ftp://x"}).status_code == 400
    assert _save_voice(client, op, {"public_base_url": "https://x.ngrok.app"}).status_code == 200
    assert env_file.read_env(env)["VOICE_PUBLIC_BASE_URL"] == "https://x.ngrok.app"


def test_voice_strings_set_and_clear(env):
    client, op = _client_and_operator(env)
    assert _save_voice(client, op, {"objective": "map the IVR", "tts_voice": "Polly.Joanna"}).status_code == 200
    saved = env_file.read_env(env)
    assert saved["VOICE_OBJECTIVE"] == "map the IVR"
    assert saved["VOICE_TTS_VOICE"] == "Polly.Joanna"
    assert _save_voice(client, op, {"tts_voice": ""}).status_code == 200
    assert "VOICE_TTS_VOICE" not in env_file.read_env(env)
    assert _save_voice(client, op, {"objective": ""}).status_code == 400


def test_saving_says_what_needs_a_bridge_restart(env):
    client, op = _client_and_operator(env)
    r = _save_voice(client, op, {"backend": "codex", "auth_token": "t", "model": "m", "number": "+31201234567"})
    assert r.json()["restart_bridge_for"] == ["backend", "auth_token"]
    assert _save_voice(client, op, {"backend": "codex", "auth_token": ""}).json()["restart_bridge_for"] == []


def test_voice_account_sid_clear_removes(env):
    env.write_text("TWILIO_ACCOUNT_SID=AC123\n", encoding="utf-8")
    client, op = _client_and_operator(env)
    assert _save_voice(client, op, {"account_sid": "", "clear": ["account_sid"]}).status_code == 200
    assert "TWILIO_ACCOUNT_SID" not in env_file.read_env(env)


def test_voice_bridge_start_stop_require_operator(env):
    client, _ = _client_and_operator(env)
    run_token = dashboard_auth.mint_run_token("run-xyz")
    assert client.post("/api/settings/voice/bridge/start", headers=_headers(run_token)).status_code == 403
    assert client.post("/api/settings/voice/bridge/stop", headers=_headers(run_token)).status_code == 403


def test_voice_bridge_start_and_stop(env, monkeypatch):
    # Never actually spawn — stub the lifecycle calls the endpoints delegate to.
    from core.api_server.routes import settings_routes
    monkeypatch.setattr(settings_routes.bridge_svc, "start",
                        lambda: {"running": True, "message": "started", "port": 8080})
    monkeypatch.setattr(settings_routes.bridge_svc, "stop",
                        lambda: {"running": False, "message": "stopped", "port": 8080})
    client, op = _client_and_operator(env)
    r1 = client.post("/api/settings/voice/bridge/start", headers=_headers(op))
    assert r1.status_code == 200, r1.text
    assert r1.json()["running"] is True
    r2 = client.post("/api/settings/voice/bridge/stop", headers=_headers(op))
    assert r2.status_code == 200, r2.text
    assert r2.json()["message"] == "stopped"
