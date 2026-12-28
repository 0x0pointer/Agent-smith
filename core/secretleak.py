"""Config / secret-dump extraction from a leaked response body.

When a target serves a config or environment file (``/.env``, ``/config.json``,
a leaked ``application.yml``, a stack-trace that prints a connection string),
the body carries reusable BACKEND credentials (DB / Redis / SMTP / API keys) and
the backend host:port they point at. Those are exactly the seeds the
credential-pivot chain needs — a leaked ``DB_USER`` / ``DB_PASSWORD`` + ``DB_HOST``
lets the agent attempt the database login behind the app — but the existing asset
extractors only capture creds from a SUCCESSFUL login POST, so an env-file leak
produced nothing the pivot could use.

This module is a pure, fail-soft parser. It is deliberately CONSERVATIVE — only
well-known backend URL schemes and strongly secret-named keys qualify — so it does
not turn every ``id=…`` / ``name=…`` field into a phantom credential. Structured
login identities (a ``user``+``password`` pair, or ``user:pass@`` in a connection
string) go to ``known_assets.credentials`` (reusable logins); everything else
secret-looking (API keys, lone passwords, ``SECRET_KEY``) goes to a ``secrets``
inventory bucket, so a standalone key never spuriously trips the multi-identity
BOLA gate that keys on distinct credential usernames.

No session state, no side effects — the caller decides what to persist.
"""
from __future__ import annotations

import re

# Backend URL schemes whose connection strings carry a real host (+ often creds). http/https are
# NOT here — a web URL is not a backend pivot target — but basic-auth creds embedded in ANY scheme
# (user:pass@) are still captured below.
_BACKEND_SCHEMES = frozenset({
    "postgres", "postgresql", "mysql", "mysqlx", "mariadb", "mongodb", "mongodb+srv",
    "redis", "rediss", "amqp", "amqps", "mssql", "sqlserver", "jdbc", "ldap", "ldaps",
    "ftp", "ftps", "sftp", "memcached", "cassandra", "clickhouse", "kafka", "nats",
})

# scheme://[user[:pass]@]host[:port][/...]  — tolerant; host is a name or a bracketed IPv6.
_CONN_RE = re.compile(
    r"\b([a-z][a-z0-9+.\-]*)://"
    r"(?:([^:@/\s'\"]*)(?::([^@/\s'\"]+))?@)?"   # optional [user][:pass]@ (user may be empty: redis://:pass@)
    r"([A-Za-z0-9._\-]+|\[[0-9a-fA-F:]+\])"
    r"(?::(\d{1,5}))?",
    re.IGNORECASE)

# A KEY=VALUE / "KEY": "VALUE" / KEY: VALUE pair (env / JSON / YAML). Key is captured, then the
# value as double-quoted | single-quoted | bare (stops at whitespace, comma, brace, comment).
_KV_RE = re.compile(
    r"""(?:^|[\s,{])
    ['"]?([A-Za-z][A-Za-z0-9_.\-]{1,63})['"]?
    [ \t]*[:=][ \t]*
    (?:"([^"]*)"|'([^']*)'|([^\s,}#]+))
    """,
    re.MULTILINE | re.VERBOSE)

# Placeholder / masked values to reject. Prefixes catch multi-token docs values ("your-password-here",
# "example_key"); the exact set catches bare non-secrets; the regex catches masked/template forms.
_PLACEHOLDER_PREFIXES = ("your", "example", "replace", "changeme", "change_me", "change-me")
_PLACEHOLDER_EXACT = frozenset({
    "changeme", "placeholder", "secret", "password", "redacted", "none", "null", "nil", "true",
    "false", "enabled", "disabled", "localhost", "todo", "tbd", "na", "n/a",
})
_MASKED_VALUE_RE = re.compile(r"(?i)^(?:x{3,}|\*{2,}|\.{3,}|<[^>]*>|\$\{[^}]*\}|%\w+%)$")

_SECRET_WORDS = ("password", "passwd", "passphrase", "secret", "apikey", "api_key", "api-key",
                 "accesskey", "access_key", "access-key", "privatekey", "private_key",
                 "private-key", "token", "client_secret", "auth_token", "db_pass", "redis_pass",
                 "aws_secret")
_HOST_SUFFIXES = ("_host", "_hostname", "_server", "_addr", "_address", "host", "hostname")
_URLKEY_SUFFIXES = ("_url", "_uri", "_dsn", "url", "uri", "dsn")
_USER_SUFFIXES = ("_user", "_username", "_userid", "_login", "user", "username")
_PASS_SUFFIXES = ("_password", "_passwd", "_pass", "password", "passwd", "pass")
_PORT_SUFFIXES = ("_port", "port")


def _val(m: re.Match) -> str:
    """The populated value group of a _KV_RE match (dq | sq | bare)."""
    for g in (m.group(2), m.group(3), m.group(4)):
        if g is not None:
            return g.strip()
    return ""


def _kv_pairs(text: str):
    """Yield ``(key, key_lower, value)`` for each KEY=VALUE / KEY: VALUE pair in `text`."""
    for m in _KV_RE.finditer(text or ""):
        k = m.group(1)
        yield k, k.lower(), _val(m)


def _is_placeholder(v: str) -> bool:
    """A value too short/long, a bare non-secret, a masked/template form, or an obvious docs stand-in."""
    if (not v) or len(v) < 4 or len(v) > 512:
        return True
    low = v.lower()
    return (low in _PLACEHOLDER_EXACT
            or low.startswith(_PLACEHOLDER_PREFIXES)
            or bool(_MASKED_VALUE_RE.match(v)))


def _endswith_any(kl: str, suffixes) -> bool:
    return any(kl == s or kl.endswith(s) for s in suffixes)


def _prefix(kl: str, suffixes) -> str:
    """The key's prefix once a matching suffix is stripped ('db_password' → 'db'); '' if bare."""
    for s in suffixes:
        if kl == s:
            return ""
        if kl.endswith(s):
            return kl[: -len(s)].rstrip("_.-")
    return kl


def _is_secret_key(kl: str) -> bool:
    if "public" in kl:                      # PUBLIC_KEY / public_cert are not secrets
        return False
    if any(w in kl for w in _SECRET_WORDS):
        return True
    return kl.endswith("_key") or (kl.endswith("key") and ("api" in kl or "secret" in kl))


def _conn_matches(text: str):
    """Yield (scheme, user, pass, host, port) tuples for every connection-string-like token."""
    for m in _CONN_RE.finditer(text or ""):
        yield (m.group(1).lower(), m.group(2) or "", m.group(3) or "",
               (m.group(4) or "").strip("[]"), m.group(5) or "")


def _collect_user_pass(text: str) -> tuple[dict, dict]:
    """``({prefix: username}, {prefix: password})`` from env ``*_USER`` / ``*_PASSWORD`` keys."""
    users: dict[str, str] = {}
    passwords: dict[str, str] = {}
    for _k, kl, v in _kv_pairs(text):
        if _endswith_any(kl, _PASS_SUFFIXES):
            passwords[_prefix(kl, _PASS_SUFFIXES)] = v
        elif _endswith_any(kl, _USER_SUFFIXES):
            users[_prefix(kl, _USER_SUFFIXES)] = v
    return users, passwords


def _push_cred(out: list, seen: set, user: str, pw: str, src: str) -> None:
    """De-dup + append a {username, password, source} credential; drop placeholder/empty passwords."""
    user, pw = (user or "").strip(), (pw or "").strip()
    if not pw or _is_placeholder(pw):
        return
    if not user:
        user = src.split(":", 1)[0] or "unknown"      # e.g. the scheme for redis://:pass@
    key = (user, pw)
    if key not in seen:
        seen.add(key)
        out.append({"username": user, "password": pw, "source": src})


def extract_credentials(text: str) -> list[dict]:
    """Reusable LOGIN identities leaked in `text`: a connection string's ``user:pass@``, and env
    ``*_USER``/``*_PASSWORD`` pairs sharing a prefix. Returns ``[{username, password, source}]``,
    de-duped by (username, password). Pure, fail-soft, conservative."""
    out: list[dict] = []
    seen: set = set()
    try:
        # 1) connection strings with embedded creds (any scheme — basic-auth-in-URL is a leak).
        for scheme, user, pw, host, _port in _conn_matches(text):
            if pw:
                _push_cred(out, seen, user or scheme, pw,
                           f"{scheme}:// connection string" + (f" @{host}" if host else ""))
        # 2) env/json prefix-paired user + password.
        users, passwords = _collect_user_pass(text)
        for pfx, pw in passwords.items():
            if users.get(pfx) and not _is_placeholder(pw):
                _push_cred(out, seen, users[pfx], pw, f"env {pfx or 'app'} user/password leak")
    except Exception:
        pass
    return out


def extract_secrets(text: str) -> list[str]:
    """Standalone secret-looking values (API keys, lone passwords, ``SECRET_KEY``, tokens) that are
    NOT part of a login pair — returned as ``['KEY=value', ...]`` inventory strings. Kept OUT of the
    credentials bucket so a bare key never trips the distinct-username BOLA gate. Fail-soft."""
    out: list[str] = []
    seen: set = set()
    try:
        paired_prefixes = set()
        candidates: list[tuple[str, str, str]] = []
        for k, kl, v in _kv_pairs(text):
            if _endswith_any(kl, _USER_SUFFIXES):
                paired_prefixes.add(_prefix(kl, _USER_SUFFIXES))
            if _is_secret_key(kl) and not _is_placeholder(v):
                candidates.append((k, kl, v))
        for k, kl, v in candidates:
            # a *_password whose prefix also has a *_user is a login pair (filed as a credential)
            if _endswith_any(kl, _PASS_SUFFIXES) and _prefix(kl, _PASS_SUFFIXES) in paired_prefixes:
                continue
            entry = f"{k}={v}"
            if entry not in seen:
                seen.add(entry)
                out.append(entry)
    except Exception:
        pass
    return out


def _add_backend_conns(text: str, add) -> None:
    """Feed each known-backend connection string's host/port in `text` to ``add(host, port, scheme)``."""
    for scheme, _u, _p, host, port in _conn_matches(text):
        if scheme in _BACKEND_SCHEMES and host:
            add(host, port, scheme)


def _collect_host_port(text: str, add) -> None:
    """Feed env ``*_HOST``(+same-prefix ``*_PORT``) and ``*_URL`` backend endpoints to ``add``."""
    hosts: dict[str, str] = {}
    ports: dict[str, str] = {}
    for _k, kl, v in _kv_pairs(text):
        if _endswith_any(kl, _URLKEY_SUFFIXES) and "://" in v:
            _add_backend_conns(v, add)
        elif _endswith_any(kl, _HOST_SUFFIXES):
            hosts[_prefix(kl, _HOST_SUFFIXES)] = v
        elif _endswith_any(kl, _PORT_SUFFIXES):
            ports[_prefix(kl, _PORT_SUFFIXES)] = v
    for pfx, host in hosts.items():
        if host and not _is_placeholder_host(host):
            add(host, ports.get(pfx, ""), "")


def _push_endpoint(out: list, seen: set, host: str, port, scheme: str = "") -> None:
    """De-dup + append a {host, port, scheme} backend endpoint; drop malformed host/port."""
    host = (host or "").strip().strip("[]")
    if not host or " " in host or "/" in host:
        return
    try:
        port_i = int(port) if port else 0
    except Exception:
        port_i = 0
    if not 0 <= port_i <= 65535:
        port_i = 0
    key = (host.lower(), port_i)
    if key not in seen:
        seen.add(key)
        out.append({"host": host, "port": port_i, "scheme": scheme})


def extract_backend_endpoints(text: str) -> list[dict]:
    """Backend host:port pairs leaked in `text`: from a known-backend connection string's host/port,
    and from env ``*_HOST`` (+ optional same-prefix ``*_PORT``) / ``*_URL`` pairs. Returns
    ``[{host, port, scheme}]`` de-duped by (host, port). Pure, fail-soft."""
    out: list[dict] = []
    seen: set = set()

    def _add(host: str, port, scheme: str = "") -> None:
        _push_endpoint(out, seen, host, port, scheme)

    try:
        _add_backend_conns(text, _add)
        _collect_host_port(text, _add)
    except Exception:
        pass
    return out


def _is_placeholder_host(v: str) -> bool:
    """Reject obvious non-host placeholders for a *_HOST value (a bare 'localhost' IS a valid host)."""
    if (not v) or len(v) > 255:
        return True
    low = v.lower()
    return low.startswith(("your", "example", "changeme", "placeholder")) or bool(_MASKED_VALUE_RE.match(v))
