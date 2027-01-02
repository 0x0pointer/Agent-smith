"""What a stored artifact proves, whatever tool produced it — the ONE reader of artifact files
for the closure gates, the cross-cutting autoclose and the sweep.

Callers pass an artifact id and ask for an observation: does it exist, which tool made it, which
response statuses and headers it shows, how many red-team attempts it holds. The per-tool shapes
are private to this module; a new tool means one more adapter here:

  * ``http_request_*``  one JSON object ``{status, headers, body}``
  * ``sweep_*``         the same JSON (one per differential probe), or sqlmap text
  * ``redteam_*``       JSON transcript ``{attempts, transcript, reproducibility}``
  * ``kali_*`` / other  raw text: ``HTTP/1.1 401`` response lines, or sqlmap's error summary

An unreadable artifact shows nothing, so gates that ask about it fail open: nmap / nikto output is
not rejected. Raw text is read conservatively, because it can hide responses that DID get through.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import core.coverage as _cov

# Statuses that prove the payload never reached the app: auth refused it, or the transport bounced it
# (wrong method / throttled). Which of them matter for a cell type is core.taxonomy's call.
AUTH_BLOCKED = (401, 403)
BOUNCED = (405, 429)

_ID_RE = re.compile(r"[\w.\-]+")
_MAX_BODY_CHARS = 20_000                 # what the sweep keeps of one response body
_MAX_ARTIFACT_BYTES = 10 * 1024 * 1024   # never load an anomalously large artifact

# The separator the sweep writes between the probes of one differential artifact.
_PROBE_SEPARATOR = "\n--- differential probe ---\n"
_BURST = "rate_limit burst"              # first line of a burst artifact, then one JSON response a line
_MAX_REDTEAM_CHARS = 200_000
# ``status`` leads the http_probe JSON, so it survives the sweep's size cap.
_LEADING_STATUS_RE = re.compile(r'^\s*\{(?:\s*"probe_method"\s*:\s*"\w+"\s*,)?\s*"status"\s*:\s*(\d{3})\b')
# A response status line, plain (curl -i) or verbose (curl -v prefixes received lines with "< ").
_STATUS_LINE_RE = re.compile(r"^(?:<\s)?HTTP/\d(?:\.\d)?\s+(\d{3})\b(?!\s+connection established)(?<!\b1\d\d)",
                             re.IGNORECASE | re.MULTILINE)
_CONTENT_LENGTH_RE = re.compile(r"^(?:<\s)?content-length:\s*(\d+)", re.IGNORECASE | re.MULTILINE)
_CURL_CHATTER_RE = re.compile(r"^(?:[*<>](?: |$)|[{}] \[).*\n?", re.MULTILINE)
# curl's progress table: kali output carries stderr after stdout.
_CURL_PROGRESS_RE = re.compile(r"(?:\s*% Total|^\s*Dload|^\s*\d+\s+[\d.]+[kMG]?\s+\d+\s.*:--:--|"
                               r"^\s*\d+\s+[\d.]+[kMG]?\s+\d+\s.*\d:\d\d:\d\d).*\n?", re.MULTILINE)
_BARE_STATUS_RE = re.compile(r"^([1-5]\d\d)$", re.MULTILINE)        # curl -w '%{http_code}'
_EXTRA_OUTPUT_SLACK = 64
_LARGE_BODY = 512                        # a body of unknown length beyond this may hold other output
# sqlmap's log, as opposed to a request that carries its User-Agent.
_SQLMAP_RE = re.compile(r"^\s*(?:\[\d\d:\d\d:\d\d\] )?\[(?:INFO|WARNING|ERROR|CRITICAL)\]|"
                        r"all tested parameters do not appear to be injectable", re.IGNORECASE | re.MULTILINE)
# Its summary lists the error statuses it met, never the successful ones, so a count proves nothing
# about the whole run. These two do: the plain request, without a payload, was already refused.
_SQLMAP_BASELINE_RE = re.compile(r"responded with an HTTP error code \((\d{3})\) which could interfere", re.IGNORECASE)
_SQLMAP_NO_AUTH_RE = re.compile(r"not authorized, try to provide right HTTP authentication", re.IGNORECASE)
_SQLMAP_MENTION_RE = re.compile(
    r"error code \((401|403|405|429)\)|\b(401) \(Unauthorized\)|\b(403) \(Forbidden\)|"
    r"\b(405) \(Method Not Allowed\)|\b(429) \(Too Many Requests\)", re.IGNORECASE)


def file_in(directory: Path, artifact_id: str) -> Path | None:
    """The artifact's file in ``directory``, or None for an id that is no plain file name."""
    name = (artifact_id or "").strip()
    return Path(directory) / f"{name}.txt" if _ID_RE.fullmatch(name) else None


def _path(artifact_id: str) -> Path | None:
    return file_in(_cov._ARTIFACTS_DIR, artifact_id)


def exists(artifact_id: str) -> bool:
    path = _path(artifact_id)
    return bool(path and path.exists())


def tool_of(artifact_id: str) -> str:
    """The tool encoded in ``<tool>_<digits>_<hex>``: 'http_request_134016_d4fd92c3' ->
    'http_request'."""
    parts = (artifact_id or "").rsplit("_", 2)
    return parts[0] if len(parts) == 3 else artifact_id or ""


def _read(artifact_id: str) -> str:
    path = _path(artifact_id)
    try:
        if path is None or path.stat().st_size > _MAX_ARTIFACT_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _read_json(artifact_id: str) -> dict | None:
    try:
        data = json.loads(_read(artifact_id))
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _json_status(part: str) -> int | None:
    try:
        data = json.loads(part)
        status = data.get("status") if isinstance(data, dict) else None
        return status if isinstance(status, int) else None
    except ValueError:
        m = _LEADING_STATUS_RE.match(part)
        return int(m.group(1)) if m else None


def sqlmap_blocked_codes(output: str) -> list[int]:
    """Every auth/bounce status sqlmap mentions. Stricter than ``unevaluated_status``: the sweep
    closes cells unattended, so one blocked request is enough to leave the cell to the agent."""
    return sorted({int(next(g for g in m.groups() if g)) for m in _SQLMAP_MENTION_RE.finditer(output or "")})


def _sqlmap_statuses(text: str) -> list[int]:
    if _SQLMAP_NO_AUTH_RE.search(text):
        return [401]
    return [int(code) for code in _SQLMAP_BASELINE_RE.findall(text)]


def _raw_statuses(text: str) -> list[int]:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = list(_STATUS_LINE_RE.finditer(text))
    if not lines:
        return []
    # Output beyond the last response's own body came from a request whose status is not shown.
    head, _, rest = text[lines[-1].start():].partition("\n\n")
    length = _CONTENT_LENGTH_RE.search(head)
    rest = _CURL_PROGRESS_RE.sub("", _CURL_CHATTER_RE.sub("", rest)).strip()
    if len(rest) > (int(length.group(1)) + _EXTRA_OUTPUT_SLACK if length else _LARGE_BODY):
        return []
    return [int(m.group(1)) for m in (*lines, *_BARE_STATUS_RE.finditer(rest))]


def _responses(text: str) -> list[str]:
    first, _, rest = text.partition("\n")
    return rest.splitlines() if first.startswith(_BURST) else text.split(_PROBE_SEPARATOR)


def _redteam_runs(artifact_id: str) -> list[dict]:
    """The attack runs in a red-team artifact: itself, or one per payload of a reproduce run."""
    data = _read_json(artifact_id) or {}
    variants = data.get("variants")
    return [v for v in variants.values() if isinstance(v, dict)] if isinstance(variants, dict) else [data]


def observed_statuses(artifact_id: str) -> list[int]:
    """Every response status the artifact shows, in order; [] when it shows none."""
    artifact_id = (artifact_id or "").strip()
    if tool_of(artifact_id) == "redteam":
        return [int(c) for run in _redteam_runs(artifact_id) for c in run.get("codes") or {} if str(c).isdigit()]
    text = _read(artifact_id)
    if artifact_id.startswith(("http_request_", "sweep_")):
        found = [s for s in map(_json_status, _responses(text)) if s is not None]
        if found or text.lstrip().startswith("{"):
            return found
    return (_sqlmap_statuses(text) if _SQLMAP_RE.search(text) else []) or _raw_statuses(text)


def unevaluated_status(artifact_id: str, codes: tuple[int, ...]) -> int | None:
    """The blocking status when EVERY response in the artifact is one of ``codes``; None when
    at least one response got through, or no status is readable."""
    seen = observed_statuses(artifact_id)
    return seen[0] if seen and all(s in codes for s in seen) else None


def response_headers(artifact_id: str) -> tuple[int | None, dict]:
    """``(status, headers)`` of an artifact that holds one structured response, else (None, {})."""
    data = _read_json(artifact_id) or {}
    headers = data.get("headers")
    return (data.get("status"), headers) if isinstance(headers, dict) else (None, {})


def representative_response() -> tuple[str | None, dict]:
    """``(artifact_id, headers)`` of the newest plain 200 response: evidence for app-wide
    properties (CORS policy, security headers). ``(None, {})`` when there is none."""
    try:
        ids = sorted((p.stem for p in _cov._ARTIFACTS_DIR.glob("http_request*.txt")), reverse=True)
    except OSError:
        return None, {}
    for artifact_id in ids:
        status, headers = response_headers(artifact_id)
        if headers and status == 200:
            return artifact_id, headers
    return None, {}


def redteam_budget(artifact_id: str) -> tuple[int, int] | None:
    """``(attempts, distinct techniques)`` of a red-team transcript; None for any other or an
    unreadable artifact."""
    data = _read_json(artifact_id) if tool_of(artifact_id) == "redteam" else None
    if data is None:
        return None
    techniques = {t.get("technique") for t in (data.get("transcript") or [])
                  if isinstance(t, dict) and t.get("technique")}
    # Attempts that a gateway refused never reached the model, so they tested nothing.
    attempts = sum(int(run.get("reached_model", run.get("attempts", 0)) or 0) for run in _redteam_runs(artifact_id))
    return attempts, len(techniques) or int("variants" in data)     # fixed payloads are one technique


def reproduced(artifact_id: str) -> bool:
    """True when the artifact holds a k/N reproducibility record, or is a garak run (hundreds of
    evaluated prompts)."""
    tool = tool_of(artifact_id)
    if tool != "redteam":
        return tool == "garak"
    data = _read_json(artifact_id) or {}
    records = _redteam_runs(artifact_id) if "variants" in data else [data.get("reproducibility") or {}]
    try:
        return any(int(r.get("n", 0)) >= 2 for r in records)
    except (AttributeError, TypeError, ValueError):
        return False


def burst_artifact(responses: list[dict]) -> str:
    """The text a sweep stores for a burst of identical requests: one response per line."""
    return "\n".join([f"{_BURST} x{len(responses)}",
                      *(json.dumps({"status": r.get("status"), "headers": r.get("headers")}) for r in responses)])


def redteam_artifact(result: dict) -> str:
    """The text stored for a red-team run. An oversized transcript loses its messages, never its
    structure: cut JSON is unreadable, and the gates that ask about it would fail open."""
    text = json.dumps(result, default=str)
    if len(text) <= _MAX_REDTEAM_CHARS:
        return text
    steps = [{k: t.get(k) for k in ("technique", "score", "label", "code")}
             for t in result.get("transcript") or [] if isinstance(t, dict)]
    return json.dumps({**result, "transcript": steps, "transcript_trimmed": True}, default=str)


def probe_artifact(*responses: dict) -> str:
    """The text a sweep stores for its probe response(s). Long bodies are cut BEFORE encoding, so
    the artifact stays readable JSON."""
    return _PROBE_SEPARATOR.join(
        json.dumps({**r, "body": str(r["body"])[:_MAX_BODY_CHARS]} if "body" in r else r)
        for r in responses)
