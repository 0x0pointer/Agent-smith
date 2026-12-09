"""Enumerate the agent CLIs a run can be driven by, with their selectable models.

The dashboard "New scan" wizard calls ``list_agents()`` to fill the Platform and
Model pickers. opencode models are discovered from the operator's own opencode
config (so a Spark/Tiiny endpoint and a cloud API are told apart as local/remote);
claude and codex expose a short curated list (the operator picks from it, and the
exact model is still validated per client at spawn time).

Read-only and best-effort: an unreadable config degrades to an empty model list,
never an error — a client with no discovered models can still be chosen by typing
an id the run request carries.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

# The agent CLIs a run can be driven by, in UI order. Kept in sync with
# orchestrator._KNOWN_AGENT_CLIENTS (a drifting pair is caught by the tests).
CLIENTS = ("opencode", "claude", "codex")
_CLIENT_LABELS = {"opencode": "opencode", "claude": "Claude", "codex": "Codex"}

# Substrings that mark a model endpoint as running on the local network (a Spark,
# this laptop, the Tiiny device) rather than a remote cloud API.
_LOCAL_HINTS = ("127.0.0.1", "localhost", "0.0.0.0", "::1", "192.168.",
                "10.", "100.", ".tiiny", ".local")

# Curated models for clients whose list is not discoverable from a local config.
# FALLBACK model lists for claude and codex. At runtime the picker prefers each
# CLI's own model-catalog cache (``_claude_catalog_models`` / ``_codex_catalog_models``)
# so it self-updates; these curated lists are used only when that cache is missing or
# unreadable. Each entry is an ``(id, label)`` pair — ``id`` the exact value the CLI
# accepts (``--model`` for claude, ``-m`` for codex), ``label`` its display name. The
# run request may still carry any id the client accepts.
_CLAUDE_MODELS = (
    ("claude-opus-5-5", "Opus 5.5"),
    ("claude-fable-5-2", "Fable 5.2"),
    ("claude-sonnet-5-5", "Sonnet 5.5"),
    ("claude-haiku-5-5", "Haiku 5.5"),
    ("claude-opus-4-8", "Opus 4.8"),
    ("claude-fable-5-1", "Fable 5.1"),
    ("claude-haiku-4-5-20251001", "Haiku 4.5"),
    ("claude-sonnet-5", "Sonnet 5"),
    ("claude-opus-5", "Opus 5"),
    ("claude-fable-5", "Fable 5"),
    ("claude-opus-4-7", "Opus 4.7"),
    ("claude-opus-4-6", "Opus 4.6"),
    ("claude-sonnet-4-6", "Sonnet 4.6"),
    ("claude-mythos-5-2", "Mythos 5.2"),
    ("claude-mythos-5-1", "Mythos 5.1"),
)
_CODEX_MODELS = (
    ("gpt-6.2-sol", "GPT-6.2 Sol"),
    ("gpt-6.1-terra", "GPT-6.1 Terra"),
    ("gpt-6.1-sol", "GPT-6.1 Sol"),
    ("gpt-6-astra", "GPT-6 Astra"),
    ("gpt-6-sol", "GPT-6 Sol"),
    ("gpt-6-luna", "GPT-6 Luna"),
)

# Each CLI's own model-catalog cache — the live source the picker prefers over the
# curated fallbacks above. Both are cloud-only clients, so every discovered model is
# ``remote`` (no local/remote dimension — that applies only to opencode). Module-level
# so tests can point them at fixtures.
_CLAUDE_CATALOG_DIR = Path(os.path.expanduser("~/.claude/cache/model-catalog"))
_CODEX_MODELS_CACHE = Path(os.path.expanduser("~/.codex/models_cache.json"))


def _claude_catalog_models() -> list[dict]:
    """Claude models from Claude Code's own model-catalog cache, so the picker
    self-updates with the CLI instead of a hand-kept list. Claude is cloud-only, so
    each is a ``remote`` entry. Fail-soft: a missing/unreadable cache (or one the CLI
    has not populated) falls back to the curated ``_CLAUDE_MODELS``.

    The cache is an internal Claude Code file with an opaque UUID name, so we scan the
    dir for whichever JSON holds ``catalog.config.models`` (newest first) and read ids
    + display names from it.
    """
    try:
        files = sorted(_CLAUDE_CATALOG_DIR.glob("*.json"),
                       key=lambda p: p.stat().st_mtime, reverse=True)
    except OSError:
        files = []
    for path in files:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        models = [m for m in ((((doc.get("catalog") or {}).get("config") or {}).get("models")) or [])
                  if isinstance(m, dict) and m.get("id")]
        # A sibling file (e.g. ``*.badges.json``) repeats the ids WITHOUT display names;
        # skip it and use the catalog that actually carries names, so labels stay human.
        if models and any(m.get("name") for m in models):
            return [{"id": m["id"], "label": m.get("name") or m["id"], "group": "remote"}
                    for m in models]
    return _static_models(_CLAUDE_MODELS, "remote")


def _codex_catalog_models() -> list[dict]:
    """Codex models from the codex CLI's models cache (``slug`` + ``display_name``),
    hidden entries (``visibility == 'hide'``) excluded. Codex is cloud-only, so each is
    a ``remote`` entry. Fail-soft: a missing/unreadable cache falls back to the curated
    ``_CODEX_MODELS``.
    """
    try:
        doc = json.loads(_CODEX_MODELS_CACHE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return _static_models(_CODEX_MODELS, "remote")
    entries = [{"id": m["slug"], "label": m.get("display_name") or m["slug"], "group": "remote"}
               for m in (doc.get("models") or [])
               if isinstance(m, dict) and m.get("slug") and m.get("visibility") != "hide"]
    return entries or _static_models(_CODEX_MODELS, "remote")


def _opencode_config_path() -> Path:
    override = os.environ.get("OPENCODE_CONFIG", "").strip()
    if override:
        return Path(override)
    return Path(os.path.expanduser("~/.config/opencode/opencode.json"))


def _is_local_url(url: str) -> bool:
    u = (url or "").lower()
    return any(hint in u for hint in _LOCAL_HINTS)


def _opencode_models() -> list[dict]:
    """``provider/model`` ids from the operator's opencode config, grouped local/remote.

    The ids match exactly what ``opencode run -m provider/model`` expects. A missing
    or unreadable config yields an empty list.
    """
    try:
        cfg = json.loads(_opencode_config_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    models: list[dict] = []
    for prov_id, prov in (cfg.get("provider") or {}).items():
        base = str(((prov or {}).get("options") or {}).get("baseURL") or "")
        group = "local" if _is_local_url(base) else "remote"
        for mid, meta in ((prov or {}).get("models") or {}).items():
            models.append({
                "id": f"{prov_id}/{mid}",
                "label": str((meta or {}).get("name") or mid),
                "group": group,
            })
    models.sort(key=lambda m: (m["group"] != "local", m["id"]))  # local models first
    return models


def _static_models(entries: tuple, group: str) -> list[dict]:
    """Curated models → picker dicts. Each entry is either a bare ``id`` string
    (label = id) or an ``(id, label)`` pair, so a client with human-friendly model
    names (claude) shows them while a bare-id client (codex) still works."""
    out: list[dict] = []
    for entry in entries:
        mid, label = entry if isinstance(entry, (tuple, list)) else (entry, entry)
        out.append({"id": mid, "label": label, "group": group})
    return out


# `opencode models` output is stable for the process lifetime; cache it briefly so
# repeated /api/agents calls don't re-spawn the CLI (a new provider still appears
# within the TTL of a dashboard restart or this window).
_CATALOG_TTL = 300.0
_catalog_cache: dict = {"ts": 0.0, "ids": []}


def _opencode_catalog_ids() -> list[str]:
    """Every ``provider/model`` id ``opencode models`` knows (the models.dev catalog
    plus the operator's configured providers). Cached; fail-soft ``[]`` when opencode
    is not installed, errors, or times out — the config-derived models still stand.
    """
    now = time.monotonic()
    if now - _catalog_cache["ts"] < _CATALOG_TTL and _catalog_cache["ids"]:
        return list(_catalog_cache["ids"])
    binary = shutil.which("opencode")
    if not binary:
        return []
    try:
        proc = subprocess.run([binary, "models"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    ids: list[str] = []
    for line in proc.stdout.splitlines():
        s = line.strip()
        # ids are exactly `provider/model`: one slash, no spaces, no decoration.
        if s and " " not in s and s.count("/") == 1 and not s.startswith("/") and not s.endswith("/"):
            ids.append(s)
    _catalog_cache.update(ts=now, ids=ids)
    return ids


def _opencode_all_models() -> list[dict]:
    """Config-derived opencode models (accurate local/remote by baseURL) PLUS every
    other model ``opencode models`` knows. A catalog id already configured keeps its
    config group; a catalog-only id is ``local`` when its provider is a configured
    local one, else ``remote`` (the models.dev cloud catalog). Local models first.
    """
    config = _opencode_models()
    have = {m["id"] for m in config}
    local_providers = {m["id"].split("/", 1)[0] for m in config if m["group"] == "local"}
    extra: list[dict] = []
    for mid in _opencode_catalog_ids():
        if mid in have:
            continue
        provider = mid.split("/", 1)[0]
        group = "local" if provider in local_providers else "remote"
        extra.append({"id": mid, "label": mid, "group": group})
    extra.sort(key=lambda m: (m["group"] != "local", m["id"]))
    return config + extra


def default_client() -> str:
    """The client a scan uses when the request names none (``SMITH_WORKER_CLIENT``)."""
    chosen = os.environ.get("SMITH_WORKER_CLIENT", "").strip().lower()
    return chosen if chosen in CLIENTS else "claude"


def _list_runs() -> list[dict]:
    """Prior runs from the control-plane DB, or ``[]`` if it is unavailable.

    Best-effort and isolated here so model enumeration never fails on a DB hiccup
    (and so tests can stub it)."""
    try:
        from core import db as _db
        return list(_db.list_runs() or [])
    except Exception:
        return []


def _recent_models_by_client(limit: int = 6) -> dict[str, list[str]]:
    """Distinct models the operator picked in prior scans, per client, newest first.

    Sourced from the control-plane run history (each run records its ``client`` +
    ``model`` in its payload), so the wizard can re-offer a model used before even
    when it is not in the local opencode config. Best-effort: no DB, unreadable
    rows, or a run with no model → simply contributes nothing.
    """
    rows = sorted(
        _list_runs(),
        key=lambda r: str((r or {}).get("updated_at") or (r or {}).get("created_at") or ""),
        reverse=True,
    )
    recent: dict[str, list[str]] = {c: [] for c in CLIENTS}
    seen: dict[str, set] = {c: set() for c in CLIENTS}
    for r in rows:
        payload = r.get("payload_json") if isinstance(r, dict) else None
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except ValueError:
                continue
        if not isinstance(payload, dict):
            continue
        client = str(payload.get("client") or "").strip().lower()
        model = str(payload.get("model") or "").strip()
        if client in recent and model and model not in seen[client] and len(recent[client]) < limit:
            recent[client].append(model)
            seen[client].add(model)
    return recent


def _merge_recent(models: list[dict], recent_ids: list[str]) -> list[dict]:
    """Prepend a ``recent`` group (newest-picked first) and show each recent model
    once: a recent id that is also a configured/curated model is pulled up into the
    Recent group and dropped from its Local/Remote group, so the picker has no dupes.
    A recent id not otherwise known is labelled by its id (we have no nicer name)."""
    if not recent_ids:
        return models
    by_id = {m["id"]: m for m in models}
    recent = [{"id": mid, "label": (by_id.get(mid) or {}).get("label", mid), "group": "recent"}
              for mid in recent_ids]
    rest = [m for m in models if m["id"] not in set(recent_ids)]
    return recent + rest


def list_agents() -> dict:
    """Agent CLIs available to drive a run, each with its selectable models.

    ``installed`` is whether the client binary is on PATH; an uninstalled client
    can still be chosen (the UI greys it out) but the scan fails to launch until it
    is set up. Model ``group`` is ``local`` or ``remote``.
    """
    models_by_client = {
        "opencode": _opencode_all_models(),
        "claude": _claude_catalog_models(),
        "codex": _codex_catalog_models(),
    }
    recent = _recent_models_by_client()
    clients = [
        {
            "id": cid,
            "label": _CLIENT_LABELS.get(cid, cid),
            "installed": shutil.which(cid) is not None,
            "models": _merge_recent(models_by_client.get(cid, []), recent.get(cid, [])),
        }
        for cid in CLIENTS
    ]
    return {"default_client": default_client(), "clients": clients}
