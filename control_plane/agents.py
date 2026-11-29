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
from pathlib import Path

# The agent CLIs a run can be driven by, in UI order. Kept in sync with
# orchestrator._KNOWN_AGENT_CLIENTS (a drifting pair is caught by the tests).
CLIENTS = ("opencode", "claude", "codex")
_CLIENT_LABELS = {"opencode": "opencode", "claude": "Claude", "codex": "Codex"}

# Substrings that mark a model endpoint as running on the local network (a Spark,
# this laptop, the Tiiny device) rather than a remote cloud API.
_LOCAL_HINTS = ("127.0.0.1", "localhost", "0.0.0.0", "::1", "192.168.",
                "10.", "100.", ".tiiny", ".local")

# Curated model ids for clients whose models are not discoverable from a local
# config. Short on purpose; the run request may still carry any id the client
# accepts. claude ids follow the Claude 5 family; codex are best-effort (untested).
_CLAUDE_MODELS = ("claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5")
_CODEX_MODELS = ("gpt-5.5-codex", "gpt-5.5", "gpt-5.5-mini")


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


def _static_models(ids: tuple[str, ...], group: str) -> list[dict]:
    return [{"id": mid, "label": mid, "group": group} for mid in ids]


def default_client() -> str:
    """The client a scan uses when the request names none (``SMITH_WORKER_CLIENT``)."""
    chosen = os.environ.get("SMITH_WORKER_CLIENT", "").strip().lower()
    return chosen if chosen in CLIENTS else "claude"


def list_agents() -> dict:
    """Agent CLIs available to drive a run, each with its selectable models.

    ``installed`` is whether the client binary is on PATH; an uninstalled client
    can still be chosen (the UI greys it out) but the scan fails to launch until it
    is set up. Model ``group`` is ``local`` or ``remote``.
    """
    models_by_client = {
        "opencode": _opencode_models(),
        "claude": _static_models(_CLAUDE_MODELS, "remote"),
        "codex": _static_models(_CODEX_MODELS, "remote"),
    }
    clients = [
        {
            "id": cid,
            "label": _CLIENT_LABELS.get(cid, cid),
            "installed": shutil.which(cid) is not None,
            "models": models_by_client.get(cid, []),
        }
        for cid in CLIENTS
    ]
    return {"default_client": default_client(), "clients": clients}
