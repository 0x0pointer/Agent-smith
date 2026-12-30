"""Operator Settings routes — notification channels + status-update interval.

These settings (Telegram / Slack / Discord alert sinks and how often a periodic
status ping fires) used to be prompted for by the installer. The Settings tab
moves them to the dashboard so the operator can add, change, remove and *test*
alert sinks without re-running install.sh.

All endpoints are operator-only. Secrets (bot token, webhook URLs) are never
echoed back in full — the GET view returns only a ``set`` flag and a short
masked preview, so a shoulder-surfer or a logged response can't recover them.
Changes are written to the project ``.env`` via :mod:`core.env_file` and
reflected into the live process (``os.environ`` + notifier cache reset) so the
dashboard's own alerts pick them up immediately; freshly spawned scan workers
read the updated ``.env`` at startup.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from datetime import datetime, timezone

from fastapi import Request
from fastapi.responses import JSONResponse

from core import env_file
from core import voice_bridge as bridge_svc

from ._common import router

_LOG = logging.getLogger(__name__)

# Default used by core.api_server._status_update_loop when the key is unset.
_STATUS_DEFAULT_MINUTES = 30

# Env keys this tab owns, per channel.
_K_TG_TOKEN = "TELEGRAM_BOT_TOKEN"
_K_TG_CHAT = "TELEGRAM_CHAT_ID"
_K_SLACK = "SLACK_WEBHOOK_URL"
_K_DISCORD = "DISCORD_WEBHOOK_URL"
_K_INTERVAL = "STATUS_UPDATE_INTERVAL_MINUTES"

# Notifier class name → channel key, for the test-send endpoint.
_CHANNEL_BY_TYPE = {
    "TelegramNotifier": "telegram",
    "SlackNotifier": "slack",
    "DiscordNotifier": "discord",
}


def _is_operator(request: Request) -> bool:
    return getattr(request.state, "role", "") == "operator"


class _FieldError(ValueError):
    """A validation failure tied to a specific form field."""

    def __init__(self, field: str, message: str):
        super().__init__(message)
        self.field = field


def _block(value: object, name: str) -> dict:
    """A settings group must be a JSON object; reject anything else cleanly
    (a non-dict would otherwise crash dict(...) with an unhandled 500)."""
    if not isinstance(value, dict):
        raise _FieldError(name, f"'{name}' must be an object.")
    return value


def _reject_newlines(set_map: dict) -> None:
    """No value may carry a line break — it would inject extra .env lines."""
    for v in set_map.values():
        if "\n" in str(v) or "\r" in str(v):
            raise _FieldError("", "A value can’t contain line breaks.")


def _mask(value: str) -> str:
    """A non-reversible preview of a secret: the last 4 chars only."""
    v = str(value or "")
    if not v:
        return ""
    return "…" + v[-4:] if len(v) > 4 else "…"


def _secret_view(env: dict, key: str) -> dict:
    val = env.get(key, "")
    return {"set": bool(val), "preview": _mask(val)}


def _channels_view(env: dict) -> dict:
    """The GET payload: enablement + masked secrets + non-secret values."""
    interval = env.get(_K_INTERVAL, "")
    return {
        "telegram": {
            "enabled": bool(env.get(_K_TG_TOKEN) and env.get(_K_TG_CHAT)),
            "bot_token": _secret_view(env, _K_TG_TOKEN),
            "chat_id": env.get(_K_TG_CHAT, ""),
        },
        "slack": {
            "enabled": bool(env.get(_K_SLACK)),
            "webhook_url": _secret_view(env, _K_SLACK),
        },
        "discord": {
            "enabled": bool(env.get(_K_DISCORD)),
            "webhook_url": _secret_view(env, _K_DISCORD),
        },
        "status_update_interval_minutes": interval,
        "status_update_default": _STATUS_DEFAULT_MINUTES,
        # Changing the interval only takes effect on the next dashboard restart
        # (the loop reads it once at startup); the UI surfaces this note.
        "interval_needs_restart": True,
    }


# ── GET ────────────────────────────────────────────────────────────────────

@router.get("/api/settings/notifications")
async def api_get_notification_settings(request: Request) -> JSONResponse:
    """Current notification config (operator only). Secrets masked."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        env = env_file.read_env()
    except OSError as exc:
        _LOG.warning("settings: could not read .env: %s", exc)
        return JSONResponse({"error": "could not read settings"}, status_code=500)
    return JSONResponse(_channels_view(env))


# ── POST (save) ──────────────────────────────────────────────────────────────

def _resolve_telegram(block: dict, env: dict, set_map: dict, clear: list) -> None:
    enabled = bool(block.get("enabled"))
    if not enabled:
        clear.extend([_K_TG_TOKEN, _K_TG_CHAT])
        return
    chat_id = str(block.get("chat_id", "") or "").strip()
    if not chat_id:
        raise _FieldError("telegram.chat_id", "Telegram chat ID is required to enable Telegram.")
    try:
        int(chat_id)
    except ValueError:
        raise _FieldError(
            "telegram.chat_id",
            "Telegram chat ID must be an integer (from /getUpdates — positive for a DM, negative for a group).",
        )
    set_map[_K_TG_CHAT] = chat_id

    token = str(block.get("bot_token", "") or "").strip()
    if token:
        if ":" not in token:
            raise _FieldError("telegram.bot_token", "Bot token looks wrong — expected the 123456:ABC-… form from @BotFather.")
        set_map[_K_TG_TOKEN] = token
    elif not env.get(_K_TG_TOKEN):
        raise _FieldError("telegram.bot_token", "Bot token is required to enable Telegram.")
    # else: blank but already stored — keep the existing token.


def _resolve_webhook(
    block: dict, env: dict, set_map: dict, clear: list,
    *, key: str, field: str, prefixes: tuple, label: str,
) -> None:
    enabled = bool(block.get("enabled"))
    if not enabled:
        clear.append(key)
        return
    url = str(block.get("webhook_url", "") or "").strip()
    if url:
        if not url.startswith(prefixes):
            raise _FieldError(field, f"{label} webhook URL must start with {prefixes[0]}")
        set_map[key] = url
    elif not env.get(key):
        raise _FieldError(field, f"A webhook URL is required to enable {label}.")
    # else: blank but already stored — keep the existing URL.


def _resolve_interval(body: dict, set_map: dict, clear: list) -> None:
    if "status_update_interval_minutes" not in body:
        return
    raw = str(body.get("status_update_interval_minutes", "") or "").strip()
    if raw == "":
        clear.append(_K_INTERVAL)  # unset → inherit the default, don't materialize 30
        return
    try:
        minutes = int(raw)
    except ValueError:
        raise _FieldError("status_update_interval_minutes", "Status interval must be a whole number of minutes (0 disables).")
    if minutes < 0:
        raise _FieldError("status_update_interval_minutes", "Status interval cannot be negative (0 disables).")
    set_map[_K_INTERVAL] = str(minutes)


def _resolve_changes(body: dict, env: dict) -> tuple[dict, list]:
    """Turn a POST body into (set_map, clear_keys), validating each field.

    A channel absent from the body is left untouched; only a channel block that
    is present is applied (``enabled:false`` clears it, ``enabled:true`` writes
    it). The dashboard form always submits all three, so a full save still
    applies every channel — but a partial POST never silently wipes one.
    """
    set_map: dict[str, str] = {}
    clear: list[str] = []
    if "telegram" in body:
        _resolve_telegram(_block(body["telegram"], "telegram"), env, set_map, clear)
    if "slack" in body:
        _resolve_webhook(
            _block(body["slack"], "slack"), env, set_map, clear,
            key=_K_SLACK, field="slack.webhook_url",
            prefixes=("https://hooks.slack.com/",), label="Slack",
        )
    if "discord" in body:
        _resolve_webhook(
            _block(body["discord"], "discord"), env, set_map, clear,
            key=_K_DISCORD, field="discord.webhook_url",
            prefixes=("https://discord.com/api/webhooks/", "https://discordapp.com/api/webhooks/"),
            label="Discord",
        )
    _resolve_interval(body, set_map, clear)
    return set_map, clear


@router.post("/api/settings/notifications")
async def api_save_notification_settings(request: Request) -> JSONResponse:
    """Validate + persist notification config to .env (operator only)."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        body = await request.json()
    except json.JSONDecodeError:
        return JSONResponse({"error": "malformed json"}, status_code=400)
    if not isinstance(body, dict):
        return JSONResponse({"error": "expected a settings object"}, status_code=400)

    try:
        env = env_file.read_env()
        set_map, clear = _resolve_changes(body, env)
        _reject_newlines(set_map)
    except _FieldError as exc:
        return JSONResponse({"error": str(exc), "field": exc.field}, status_code=400)

    if not _persist(set_map, clear):
        return JSONResponse({"error": "could not save settings"}, status_code=500)
    return JSONResponse(_channels_view(env_file.read_env()))


def _persist(set_map: dict, clear: list) -> bool:
    """Write the delta to .env and reflect it into the live process.

    Returns False only when the .env write fails. The os.environ update lets
    the dashboard's own code (notify(), OOB, Garak forwarding) use the new
    values at once; freshly spawned scan workers re-read .env on startup.
    """
    try:
        env_file.update_env(set_map, clear)
    except OSError as exc:
        _LOG.warning("settings: could not write .env: %s", exc)
        return False
    for k, v in set_map.items():
        os.environ[k] = str(v)
    for k in clear:
        os.environ.pop(k, None)
    try:
        from core import notifiers
        notifiers.reset_notifiers()
    except Exception:
        _LOG.debug("settings: notifier cache reset failed", exc_info=True)
    return True


# ── POST (test send) ─────────────────────────────────────────────────────────

@router.post("/api/settings/notifications/test")
async def api_test_notification(request: Request) -> JSONResponse:
    """Send a test alert to one or all configured channels (operator only).

    Body: ``{"channel": "telegram"|"slack"|"discord"|"all"}`` (default all).
    Returns a per-channel delivery result so the operator can confirm a token
    or webhook before relying on it.
    """
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        body = await request.json()
    except json.JSONDecodeError:
        body = {}
    if not isinstance(body, dict):
        body = {}
    channel = str(body.get("channel", "all") or "all").strip().lower()

    from core import notifiers
    notifiers.reset_notifiers()  # honour any just-saved change
    sinks = notifiers.get_notifiers()

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    results: dict[str, dict] = {}
    for nfr in sinks:
        cname = _CHANNEL_BY_TYPE.get(type(nfr).__name__)
        if not cname:
            continue
        if channel != "all" and cname != channel:
            continue
        try:
            ok = await nfr.notify(
                "Agent-Smith test alert",
                f"Notification settings test — your {cname} alerts are working. ({stamp})",
                code=f"settings_test_{cname}_{stamp}",
            )
        except Exception as exc:  # notify() promises never to raise, but be safe
            _LOG.debug("settings test send to %s failed: %s", cname, exc)
            ok = False
        results[cname] = {"ok": bool(ok)}

    if channel != "all" and channel not in results:
        return JSONResponse({"error": f"{channel} is not configured"}, status_code=400)
    if not results:
        return JSONResponse({"error": "no notification channels are configured"}, status_code=400)
    return JSONResponse({"results": results})


# ── Scanning / tooling groups: OOB, AI-scoring keys, agent billing ────────────

def _apply_secret(block: dict, field: str, env_key: str, set_map: dict, clear: list) -> None:
    """Set/keep/clear a secret env var from a form block.

    * ``field`` listed in ``block['clear']`` → remove the key.
    * non-empty ``block[field]``             → set it.
    * empty / absent                          → leave the stored value untouched.
    """
    if field in set(block.get("clear") or []):
        clear.append(env_key)
        return
    val = str(block.get(field, "") or "").strip()
    if val:
        set_map[env_key] = val


def _require_url_or_blank(field_name: str, value: str) -> None:
    if value and not value.startswith(("http://", "https://")):
        raise _FieldError(field_name, "Must start with http:// or https:// (or be left blank).")


def _oob_view(env: dict) -> dict:
    return {
        "mode": env.get("OOB_MODE", ""),
        "server_url": env.get("OOB_SERVER_URL", ""),
        "server_token": _secret_view(env, "OOB_SERVER_TOKEN"),
        "poll_url": env.get("OOB_POLL_URL", ""),
    }


def _scoring_view(env: dict) -> dict:
    return {
        "openai_api_key": _secret_view(env, "OPENAI_API_KEY"),
        "anthropic_api_key": _secret_view(env, "AITEST_ANTHROPIC_API_KEY"),
        "azure_openai_api_key": _secret_view(env, "AZURE_OPENAI_API_KEY"),
    }


def _agent_view(env: dict) -> dict:
    return {
        "use_api_key": str(env.get("SMITH_USE_API_KEY", "")).strip().lower() == "yes",
        "anthropic_api_key": _secret_view(env, "ANTHROPIC_API_KEY"),
    }


def _platform_view(env: dict) -> dict:
    raw = str(env.get("SMITH_MAX_PARALLEL_SCANS") or env.get("SMITH_SCHEDULER_MAX_CONCURRENT") or "").strip()
    try:
        n = max(1, int(raw)) if raw else 3
    except ValueError:
        n = 3
    return {"max_parallel_scans": n}


# Voice red-team (Twilio) — how the voice_bridge connects to Twilio + which LLM
# attacker drives the call. The api backend reuses the AI red-team Anthropic key
# (AITEST_ANTHROPIC_API_KEY); claude-code uses a subscription OAuth token.
_VOICE_BACKENDS = ("api", "claude-code", "codex")
_E164 = re.compile(r"\+[1-9]\d{6,14}$")
_F_VOICE_MAX_TURNS = "voice.max_turns"


def _voice_view(env: dict) -> dict:
    return {
        "backend": env.get("VOICE_ATTACKER_BACKEND") or "api",
        "number": env.get("TWILIO_NUMBER", ""),
        "account_sid": _secret_view(env, "TWILIO_ACCOUNT_SID"),
        "auth_token": _secret_view(env, "TWILIO_AUTH_TOKEN"),
        "oauth_token": _secret_view(env, "CLAUDE_CODE_OAUTH_TOKEN"),
        "model": env.get("VOICE_ATTACKER_MODEL", ""),
        "objective": env.get("VOICE_OBJECTIVE", ""),
        "max_turns": env.get("VOICE_MAX_TURNS", ""),
        "tts_voice": env.get("VOICE_TTS_VOICE", ""),
        "public_base_url": env.get("VOICE_PUBLIC_BASE_URL", ""),
    }


def _resolve_oob(block: dict, env: dict, set_map: dict, clear: list) -> None:
    if "mode" in block:
        mode = str(block.get("mode") or "").strip().lower()
        if mode and mode not in ("interactsh", "http"):
            raise _FieldError("oob.mode", "OOB mode must be 'interactsh' or 'http'.")
        if mode == "http":
            set_map["OOB_MODE"] = "http"
        else:
            clear.append("OOB_MODE")  # interactsh is the blank default — don't materialize it
    if "server_url" in block:
        url = str(block.get("server_url") or "").strip()
        _require_url_or_blank("oob.server_url", url)
        if url:
            set_map["OOB_SERVER_URL"] = url
        else:
            clear.append("OOB_SERVER_URL")
    _apply_secret(block, "server_token", "OOB_SERVER_TOKEN", set_map, clear)
    if "poll_url" in block:
        poll = str(block.get("poll_url") or "").strip()
        _require_url_or_blank("oob.poll_url", poll)
        if poll:
            set_map["OOB_POLL_URL"] = poll
        else:
            clear.append("OOB_POLL_URL")
    # http mode is useless without a logger URL (mirrors oob_actions.py).
    final_mode = "" if "OOB_MODE" in clear else set_map.get("OOB_MODE", env.get("OOB_MODE", "")).strip().lower()
    final_url = "" if "OOB_SERVER_URL" in clear else set_map.get("OOB_SERVER_URL", env.get("OOB_SERVER_URL", ""))
    if final_mode == "http" and not final_url:
        raise _FieldError("oob.server_url", "HTTP mode needs a logger base URL in Server URL.")


def _resolve_scoring(block: dict, env: dict, set_map: dict, clear: list) -> None:
    _apply_secret(block, "openai_api_key", "OPENAI_API_KEY", set_map, clear)
    _apply_secret(block, "anthropic_api_key", "AITEST_ANTHROPIC_API_KEY", set_map, clear)
    _apply_secret(block, "azure_openai_api_key", "AZURE_OPENAI_API_KEY", set_map, clear)


def _resolve_agent(block: dict, env: dict, set_map: dict, clear: list) -> None:
    was_api = str(env.get("SMITH_USE_API_KEY", "")).strip().lower() == "yes"
    if bool(block.get("use_api_key")):
        set_map["SMITH_USE_API_KEY"] = "yes"
        set_map["SMITH_SPAWN_USE_API_KEY"] = "1"
        if "anthropic_api_key" in set(block.get("clear") or []):
            raise _FieldError(
                "agent.anthropic_api_key",
                "An API key is required while billing the agent to an API key — switch to Subscription to remove it.",
            )
        key = str(block.get("anthropic_api_key", "") or "").strip()
        if key:
            set_map["ANTHROPIC_API_KEY"] = key
        elif not env.get("ANTHROPIC_API_KEY"):
            raise _FieldError("agent.anthropic_api_key", "An API key (sk-ant-…) is required to bill the agent to an API key.")
    else:
        set_map["SMITH_USE_API_KEY"] = "no"
        # Only remove the billable key when actually switching AWAY from API mode,
        # so a routine save in (already) Subscription mode never deletes a key the
        # operator set up out of band. Matches the UI's "switching to Subscription
        # removes the key".
        if was_api:
            clear.extend(["SMITH_SPAWN_USE_API_KEY", "ANTHROPIC_API_KEY"])


def _resolve_platform(block: dict, env: dict, set_map: dict, clear: list) -> None:
    if "max_parallel_scans" not in block:
        return
    # Distinguish "unset" (None / empty string → inherit the default) from a real
    # value. Using `or ""` here would swallow a literal 0 (falsy) as empty and
    # silently reset instead of rejecting it below as < 1.
    value = block.get("max_parallel_scans")
    raw = ("" if value is None else str(value)).strip()
    if raw == "":
        clear.append("SMITH_MAX_PARALLEL_SCANS")   # unset → inherit the default (3)
        return
    try:
        n = int(raw)
    except ValueError:
        raise _FieldError("platform.max_parallel_scans", "Max parallel scans must be a whole number (1 or more).")
    if n < 1:
        raise _FieldError("platform.max_parallel_scans", "Max parallel scans must be at least 1.")
    if n > 50:
        raise _FieldError("platform.max_parallel_scans", "Max parallel scans is capped at 50.")
    set_map["SMITH_MAX_PARALLEL_SCANS"] = str(n)


def _resolve_voice_backend(block: dict, set_map: dict, clear: list) -> None:
    if "backend" not in block:
        return
    backend = str(block.get("backend") or "").strip().lower()
    if backend and backend not in _VOICE_BACKENDS:
        raise _FieldError("voice.backend", "Attacker backend must be 'api', 'claude-code' or 'codex'.")
    if backend in ("claude-code", "codex"):
        set_map["VOICE_ATTACKER_BACKEND"] = backend
    else:
        clear.append("VOICE_ATTACKER_BACKEND")  # api is the blank default


def _resolve_voice_number(block: dict, set_map: dict, clear: list) -> None:
    if "number" not in block:
        return
    num = str(block.get("number") or "").strip()
    if not num:
        clear.append("TWILIO_NUMBER")
        return
    if not _E164.match(num):
        raise _FieldError("voice.number", "Phone number must be E.164, e.g. +31201234567.")
    set_map["TWILIO_NUMBER"] = num


def _resolve_voice_account_sid(block: dict, set_map: dict, clear: list) -> None:
    # Account SID — secret-masked, but light-validated (Twilio SIDs start "AC").
    if "account_sid" in set(block.get("clear") or []):
        clear.append("TWILIO_ACCOUNT_SID")
        return
    sid = str(block.get("account_sid", "") or "").strip()
    if not sid:
        return
    if not sid.startswith("AC"):
        raise _FieldError("voice.account_sid", "Twilio Account SID starts with 'AC'.")
    set_map["TWILIO_ACCOUNT_SID"] = sid


def _resolve_voice_strings(block: dict, set_map: dict, clear: list) -> None:
    for field, key in (("model", "VOICE_ATTACKER_MODEL"),
                       ("objective", "VOICE_OBJECTIVE"),
                       ("tts_voice", "VOICE_TTS_VOICE")):
        if field in block:
            val = str(block.get(field) or "").strip()
            if val:
                set_map[key] = val
            else:
                clear.append(key)


def _resolve_voice_base_url(block: dict, set_map: dict, clear: list) -> None:
    if "public_base_url" not in block:
        return
    url = str(block.get("public_base_url") or "").strip()
    _require_url_or_blank("voice.public_base_url", url)
    if url:
        set_map["VOICE_PUBLIC_BASE_URL"] = url
    else:
        clear.append("VOICE_PUBLIC_BASE_URL")


def _resolve_voice_max_turns(block: dict, set_map: dict, clear: list) -> None:
    if "max_turns" not in block:
        return
    value = block.get("max_turns")
    raw = ("" if value is None else str(value)).strip()
    if raw == "":
        clear.append("VOICE_MAX_TURNS")
        return
    try:
        n = int(raw)
    except ValueError:
        raise _FieldError(_F_VOICE_MAX_TURNS, "Max turns must be a whole number.")
    if n < 1:
        raise _FieldError(_F_VOICE_MAX_TURNS, "Max turns must be at least 1.")
    if n > bridge_svc.MAX_TURNS_CAP:
        raise _FieldError(_F_VOICE_MAX_TURNS, f"Max turns is capped at {bridge_svc.MAX_TURNS_CAP}.")
    set_map["VOICE_MAX_TURNS"] = str(n)


def _resolve_voice(block: dict, set_map: dict, clear: list) -> None:
    """Validate + persist the Voice red-team (Twilio) group.

    Secrets (Account SID, Auth Token, Claude Code OAuth token) follow the
    set/keep/clear convention; the number is E.164-validated; max_turns is a
    bounded int; the api backend is the blank default (not materialized).
    """
    _resolve_voice_backend(block, set_map, clear)
    _resolve_voice_number(block, set_map, clear)
    _resolve_voice_account_sid(block, set_map, clear)
    _apply_secret(block, "auth_token", "TWILIO_AUTH_TOKEN", set_map, clear)
    _apply_secret(block, "oauth_token", "CLAUDE_CODE_OAUTH_TOKEN", set_map, clear)
    _resolve_voice_strings(block, set_map, clear)
    _resolve_voice_base_url(block, set_map, clear)
    _resolve_voice_max_turns(block, set_map, clear)


# ── voice bridge lifecycle (Start/Stop the uvicorn subprocess) ────────────────
@router.get("/api/settings/voice/bridge")
async def api_voice_bridge_status(request: Request) -> JSONResponse:
    """Current voice-bridge process state (operator only)."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    return JSONResponse(bridge_svc.status())


@router.post("/api/settings/voice/bridge/start")
async def api_voice_bridge_start(request: Request) -> JSONResponse:
    """Spawn the voice bridge (uvicorn) with the SAVED settings (operator only)."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    # start() blocks briefly to settle/health-check — keep the event loop free.
    result = await asyncio.to_thread(bridge_svc.start)
    code = 200 if result.get("running") or result.get("message") else 502
    return JSONResponse(result, status_code=code)


@router.post("/api/settings/voice/bridge/stop")
async def api_voice_bridge_stop(request: Request) -> JSONResponse:
    """Stop the voice bridge if running (operator only)."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    return JSONResponse(await asyncio.to_thread(bridge_svc.stop))


def _full_view(env: dict) -> dict:
    """The whole Settings page: notification fields (top level) + the groups."""
    view = dict(_channels_view(env))
    view["oob"] = _oob_view(env)
    view["scoring"] = _scoring_view(env)
    view["agent"] = _agent_view(env)
    view["platform"] = _platform_view(env)
    view["voice"] = _voice_view(env)
    return view


def _resolve_full(body: dict, env: dict) -> tuple[dict, list]:
    """Resolve every group present in the body into one (set_map, clear) delta."""
    set_map, clear = _resolve_changes(body, env)  # notification fields, top level
    if "oob" in body:
        _resolve_oob(_block(body["oob"], "oob"), env, set_map, clear)
    if "scoring" in body:
        _resolve_scoring(_block(body["scoring"], "scoring"), env, set_map, clear)
    if "agent" in body:
        _resolve_agent(_block(body["agent"], "agent"), env, set_map, clear)
    if "platform" in body:
        _resolve_platform(_block(body["platform"], "platform"), env, set_map, clear)
    if "voice" in body:
        _resolve_voice(_block(body["voice"], "voice"), set_map, clear)
    return set_map, clear


@router.get("/api/settings")
async def api_get_settings(request: Request) -> JSONResponse:
    """The whole Settings page (operator only). Secrets masked."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        env = env_file.read_env()
    except OSError as exc:
        _LOG.warning("settings: could not read .env: %s", exc)
        return JSONResponse({"error": "could not read settings"}, status_code=500)
    return JSONResponse(_full_view(env))


@router.post("/api/settings")
async def api_save_settings(request: Request) -> JSONResponse:
    """Validate + persist any subset of the Settings groups (operator only)."""
    if not _is_operator(request):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    try:
        body = await request.json()
    except json.JSONDecodeError:
        return JSONResponse({"error": "malformed json"}, status_code=400)
    if not isinstance(body, dict):
        return JSONResponse({"error": "expected a settings object"}, status_code=400)
    try:
        env = env_file.read_env()
        set_map, clear = _resolve_full(body, env)
        _reject_newlines(set_map)
    except _FieldError as exc:
        return JSONResponse({"error": str(exc), "field": exc.field}, status_code=400)
    if not _persist(set_map, clear):
        return JSONResponse({"error": "could not save settings"}, status_code=500)
    return JSONResponse(_full_view(env_file.read_env()))
