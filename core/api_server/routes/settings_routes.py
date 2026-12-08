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

import json
import logging
import os
from datetime import datetime, timezone

from fastapi import Request
from fastapi.responses import JSONResponse

from core import env_file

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


def _resolve_interval(body: dict, set_map: dict) -> None:
    if "status_update_interval_minutes" not in body:
        return
    raw = str(body.get("status_update_interval_minutes", "") or "").strip()
    if raw == "":
        raw = str(_STATUS_DEFAULT_MINUTES)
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
        _resolve_telegram(dict(body.get("telegram") or {}), env, set_map, clear)
    if "slack" in body:
        _resolve_webhook(
            dict(body.get("slack") or {}), env, set_map, clear,
            key=_K_SLACK, field="slack.webhook_url",
            prefixes=("https://hooks.slack.com/",), label="Slack",
        )
    if "discord" in body:
        _resolve_webhook(
            dict(body.get("discord") or {}), env, set_map, clear,
            key=_K_DISCORD, field="discord.webhook_url",
            prefixes=("https://discord.com/api/webhooks/", "https://discordapp.com/api/webhooks/"),
            label="Discord",
        )
    _resolve_interval(body, set_map)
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
    except _FieldError as exc:
        return JSONResponse({"error": str(exc), "field": exc.field}, status_code=400)

    try:
        env_file.update_env(set_map, clear)
    except OSError as exc:
        _LOG.warning("settings: could not write .env: %s", exc)
        return JSONResponse({"error": "could not save settings"}, status_code=500)

    # Reflect into the live process so the dashboard's own notify() picks it up
    # at once; newly spawned scan workers re-read .env on startup.
    for k, v in set_map.items():
        os.environ[k] = str(v)
    for k in clear:
        os.environ.pop(k, None)
    try:
        from core import notifiers
        notifiers.reset_notifiers()
    except Exception:
        _LOG.debug("settings: notifier cache reset failed", exc_info=True)

    return JSONResponse(_channels_view(env_file.read_env()))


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
    channel = str((body or {}).get("channel", "all") or "all").strip().lower()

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
