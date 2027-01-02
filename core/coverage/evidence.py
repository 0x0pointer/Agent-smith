"""What HTTP status a stored artifact shows, whatever tool produced it.

The closure gates ask one question: does this artifact only show responses that prove the
payload never reached the app (401/403 auth, 405 wrong method, 429 throttled)? Artifact shapes:

  * ``http_request_*``  one JSON object with a top-level ``status``
  * ``sweep_*``         the same JSON (one or more, possibly cut at a size cap), or sqlmap text
  * ``kali_*`` / other  raw text: ``HTTP/1.1 401`` response lines, or sqlmap's error summary

An artifact with no readable status returns None: nmap / nikto output is not rejected. Raw text is
read conservatively, because it can hide responses that DID get through.
"""
from __future__ import annotations

import json
import re

import core.coverage as _cov

_MAX_ARTIFACT_BYTES = 10 * 1024 * 1024   # never load an anomalously large artifact

# The separator the sweep writes between the probes of one differential artifact.
_PROBE_SEPARATOR = "\n--- differential probe ---\n"
# ``status`` leads the http_probe JSON, so it survives the sweep's size cap.
_LEADING_STATUS_RE = re.compile(r'^\s*\{(?:\s*"probe_method"\s*:\s*"\w+"\s*,)?\s*"status"\s*:\s*(\d{3})\b')
# A response status line, plain (curl -i) or verbose (curl -v prefixes received lines with "< ").
_STATUS_LINE_RE = re.compile(r"^(?:<\s)?HTTP/\d(?:\.\d)?\s+(\d{3})\b(?!\s+connection established)(?<!\b1\d\d)",
                             re.IGNORECASE | re.MULTILINE)
_CONTENT_LENGTH_RE = re.compile(r"^(?:<\s)?content-length:\s*(\d+)", re.IGNORECASE | re.MULTILINE)
_CURL_CHATTER_RE = re.compile(r"^(?:[*<>]|[{}] \[).*\n?", re.MULTILINE)
_EXTRA_OUTPUT_SLACK = 64
# sqlmap's log, as opposed to a request that carries its User-Agent.
_SQLMAP_RE = re.compile(r"^\s*(?:\[\d\d:\d\d:\d\d\] )?\[(?:INFO|WARNING|ERROR|CRITICAL)\]|"
                        r"all tested parameters do not appear to be injectable", re.IGNORECASE | re.MULTILINE)
# It lists the error statuses it met, never the successful ones.
_SQLMAP_COUNT_RE = re.compile(r"\b([45]\d\d) \([^)\n]+\) - (\d+) times", re.IGNORECASE)
_SQLMAP_NO_AUTH_RE = re.compile(r"not authorized, try to provide right HTTP authentication", re.IGNORECASE)
# A run sends dozens of requests, so a handful of errors cannot be all of them.
_SQLMAP_MIN_ERRORS = 20


def _read(artifact_id: str) -> str:
    path = _cov._ARTIFACTS_DIR / f"{artifact_id}.txt"
    try:
        if path.stat().st_size > _MAX_ARTIFACT_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _json_status(part: str) -> int | None:
    try:
        data = json.loads(part)
        status = data.get("status") if isinstance(data, dict) else None
        return status if isinstance(status, int) else None
    except ValueError:
        m = _LEADING_STATUS_RE.match(part)
        return int(m.group(1)) if m else None


def _sqlmap_statuses(text: str) -> list[int]:
    if _SQLMAP_NO_AUTH_RE.search(text):
        return [401]
    counts = [(int(code), int(n)) for code, n in _SQLMAP_COUNT_RE.findall(text)]
    return [code for code, _ in counts] if sum(n for _, n in counts) >= _SQLMAP_MIN_ERRORS else []


def _raw_statuses(text: str) -> list[int]:
    lines = list(_STATUS_LINE_RE.finditer(text))
    if not lines:
        return []
    # Output beyond the last response's own body came from a request whose status is not shown.
    head, _, rest = text[lines[-1].start():].replace("\r\n", "\n").partition("\n\n")
    length = _CONTENT_LENGTH_RE.search(head)
    if length and len(_CURL_CHATTER_RE.sub("", rest).strip()) > int(length.group(1)) + _EXTRA_OUTPUT_SLACK:
        return []
    return [int(m.group(1)) for m in lines]


def observed_statuses(artifact_id: str) -> list[int]:
    """Every response status the artifact shows, in order; [] when it shows none."""
    text = _read(artifact_id)
    if artifact_id.startswith(("http_request_", "sweep_")):
        found = [s for s in map(_json_status, text.split(_PROBE_SEPARATOR)) if s is not None]
        if found or text.lstrip().startswith("{"):
            return found
    return (_sqlmap_statuses(text) if _SQLMAP_RE.search(text) else []) or _raw_statuses(text)


def unevaluated_status(artifact_id: str, codes: tuple[int, ...]) -> int | None:
    """The blocking status when EVERY response in the artifact is one of ``codes``; None when
    at least one response got through, or no status is readable."""
    seen = observed_statuses(artifact_id)
    return seen[0] if seen and all(s in codes for s in seen) else None
