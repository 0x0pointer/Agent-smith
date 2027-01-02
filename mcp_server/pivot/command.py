"""What a tool call CONTACTED, and which part of its output can prove contact with a host.

The deep-pivot hook must not mistake a host that is merely mentioned (a leaked ``.env``, an
error page, an SSRF parameter) for a host that was reached. For http_request and for a shell
command that only fetches over HTTP, the output is a response body and proves nothing about the
hosts inside it; for every other shell command and port scanner it is probe output.
"""
from __future__ import annotations

import json
import re
import shlex
from typing import NamedTuple
from urllib.parse import unquote_plus, urlsplit


class Contact(NamedTuple):
    named: str          # text holding the hosts the call was pointed at
    probe_output: str   # the output lines that can prove contact with any host they name
    proxied: bool       # a proxy answers for the host: "refused" / "closed" prove nothing
    sole_host: str = ""                         # a fetch of ONE host: all it reports is about that host
    statuses: tuple[tuple[str, int], ...] = ()  # (output line, HTTP status) as the fetch client reports it


_URL_RE = re.compile(r"\b[A-Za-z][\w+.-]{0,15}://[^\s'\"|;]*")
_QUOTED_RE = re.compile(r"'[^']*'|\"(?:\\.|[^\"\\])*\"")
_SEPARATOR_RE = re.compile(r"\|\||&&|[;|&\n`()]")
_ASSIGNMENT_RE = re.compile(r"\w+=\S*$")
_KEYWORDS = frozenset({"do", "then", "else", "while", "until", "if", "elif", "!", "{", "sudo", "time"})
_FETCHERS = frozenset({"curl", "wget"})
# Programs that never contact a host themselves: they filter, print or control the shell.
_INERT = _FETCHERS | {
    "", "}", "done", "fi", "for", "true", "false", "sleep", "cd", "mkdir", "rm", "export", "set", "wait",
    "echo", "printf", "cat", "grep", "egrep", "head", "tail", "jq", "sed", "awk", "tr", "cut", "sort",
    "uniq", "wc", "tee", "ls", "date", "touch", "test", "[", "[[", "pwd", "cp", "mv", "chmod", "stat",
    "file", "diff", "read", "rev", "nl", "base64", "xxd", "strings", "column", "proxychains", "proxychains4", "-q"}
_INLINE_PYTHON_RE = re.compile(r"\|\s*python3?\s+-(?:c\b|m\s+json\.tool\b)")
# The command reports a verdict itself: curl ... && echo "$h open" || echo "$h timeout".
_OWN_MARKER_RE = re.compile(
    r"\b(?:echo|printf)\b[^;|&\n]*\b(?:open|closed|up|down|alive|dead|reachable|timeout|refused|ok|fail\w*)\b",
    re.IGNORECASE)
# Parts of a script that are not commands: line continuations, comments, here-documents.
_CONTINUATION_RE = re.compile(r"\\\n\s*")
_COMMENT_RE = re.compile(r"^\s*#.*$", re.MULTILINE)
_HEREDOC_RE = re.compile(r"<<-?\s*(['\"]?)(\w+)\1([^\n]*)\n.*?^\s*\2\s*$", re.DOTALL | re.MULTILINE)
# The fetch client's OWN error, also behind an echoed prefix or the progress meter.
_CLIENT_LINE_RE = re.compile(r"curl: \(\d+\)|^\s*(?:\*\s|wget:|Connecting to )", re.IGNORECASE)
# A probe run on a foothold: the command travels inside the request that is sent to it.
_SENT_PROBE_RE = re.compile(
    r"(?:^|[\s;|&(=:'\"`]|/bin/)(?:nc|ncat|netcat|nmap|naabu|masscan|telnet|ping|fping|sh|bash)\s+[-\w./$]"
    r"|\b(?:python3?|perl|php|ruby)\s+(?:-\w|\S+\.\w)|/dev/tcp/", re.IGNORECASE)
_SENT_FETCH_RE = re.compile(r"\b(?:curl|wget)\s+\S", re.IGNORECASE)
_PROXY_RE = re.compile(r"(?:^|[\s;|&(])(?:\S*/)?proxychains|--socks[45]|--proxy\b|\ball_proxy="
                       r"|\bcurl\b[^;|&\n]*\s(?-i:-[sSkLiIvfgG46]*x)", re.IGNORECASE)
_CHISEL_RE = re.compile(r"\bchisel\b[^;&|\n]*")       # its --socks5 offers a proxy, it uses none
_LOOP_RE = re.compile(r"\bfor\s+(\w+)\s+in\s+([^;\n]*)")

_CURL_VALUE_SHORT = frozenset("AbcCdDeEFhHKmoPQrtTuUwxXyYzZ")
_WGET_VALUE_SHORT = frozenset("aABDeiIloOPQRtTUwX")
_CURL_VALUE_LONG = re.compile(
    r"--(?:data.*|json|form.*|header|user|user-agent|referer|cookie|cookie-jar|output|output-dir|request|"
    r"write-out|max-time|connect-timeout|retry|retry-delay|retry-max-time|proxy|preproxy|proxy-user|"
    r"socks.*|noproxy|cert|key|cacert|capath|ciphers|interface|range|config|upload-file|limit-rate|"
    r"max-redirs|url-query|oauth2-bearer|aws-sigv4)$")
_ADDRESS_OPTIONS = ("--resolve", "--connect-to")


def _programs(command: str) -> set[str]:
    """Names in command position, ignoring whatever sits inside quotes and URLs."""
    bare = _INLINE_PYTHON_RE.sub("| cat", command)
    bare = _QUOTED_RE.sub(" Q ", _URL_RE.sub(" U ", bare))
    bare = re.sub(r"\d?>&\d?", " ", bare)             # "2>&1" is not a separator
    names = set()
    for part in _SEPARATOR_RE.split(bare):
        words = part.split()
        while words and (words[0] in _KEYWORDS or _ASSIGNMENT_RE.match(words[0])):
            words.pop(0)
        if words[:1] == ["timeout"]:
            words = words[2:]
        while words and words[0].startswith("proxychains"):
            words = [w for w in words[1:] if w != "-q"]
        names.add(words[0].rsplit("/", 1)[-1].rstrip("$") if words else "")
    return names


def fetch_only(command: str) -> bool:
    """True when the command only fetches over HTTP, so its output is a response body."""
    programs = _programs(command)
    return bool(programs & _FETCHERS) and programs <= _INERT and not _OWN_MARKER_RE.search(command)


def _fetched(command: str) -> list[str]:
    """The hosts a curl/wget command connects to: its URL arguments and address overrides. Hosts
    in sent data, headers, a query string or a URL path are not contacted by it."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError:            # unbalanced quotes: nothing can be attributed
        return []
    found, tool, pending = [], "", ""
    for previous, token in zip(["", *tokens], tokens):
        name = token.rsplit("/", 1)[-1]
        if token and not token.strip(";|&()"):
            tool = pending = ""
        elif pending:
            if pending in _ADDRESS_OPTIONS:
                found.append(token)
            elif pending == "--url":
                found.append(_host(token))
            pending = ""
        elif not tool:
            tool = name if name in _FETCHERS else ""
        elif not token.strip("<>&"):             # a redirection: "2>&1", "> out.txt"
            if previous.isdigit() and found[-1:] == [previous]:
                found.pop()
            pending = "-"
        elif token.startswith("--"):
            option, _, value = token.partition("=")
            takes_value = option in (*_ADDRESS_OPTIONS, "--url") or (
                tool == "curl" and _CURL_VALUE_LONG.match(option))
            if takes_value and not value:
                pending = option
        elif token.startswith("-") and len(token) > 1:
            short = _CURL_VALUE_SHORT if tool == "curl" else _WGET_VALUE_SHORT
            at = next((i for i, c in enumerate(token) if i and c in short), None)
            pending = "-" if at == len(token) - 1 else ""
        else:
            found.append(_host(token))
    # A loop variable in the HOST part stands for the loop's words; in a query string it does not.
    for name, words in _LOOP_RE.findall(command):
        if re.search(rf"\$(?:{name}\b|\{{{name}\}})", " ".join(found)):
            found.append(words)
    return found


def _host(url: str) -> str:
    try:
        netloc = urlsplit(url if "://" in url else f"//{url}").netloc
    except ValueError:
        return ""
    return netloc.rpartition("@")[2]


# The status line of "curl -i / -I / -v" (verbose prefixes it with "< ").
_HTTP_STATUS_RE = re.compile(r"^\s*(?:<\s*)?HTTP/\d(?:\.\d)?\s+(\d{3})\b(?!\s+connection established)", re.IGNORECASE)
_WRITE_OUT_RE = re.compile(r"(?:(?<=\s)-[A-Za-z]*w|--write-out)(?:\s*=?\s*)('[^']*'|\"[^\"]*\"|\S+)")
_WRITE_OUT_CODE_RE = re.compile(r"%\{(?:http_code|response_code)\}")


def _write_out_patterns(command: str) -> list[re.Pattern]:
    """What each ``-w`` format that prints the status looks like at the end of an output line."""
    patterns = []
    for quoted in _WRITE_OUT_RE.findall(command):
        for line in re.split(r"\\n|\n", quoted.strip("'\"")):
            code = _WRITE_OUT_CODE_RE.search(line)
            if code:
                before, after = (_literal(part) for part in (line[:code.start()], line[code.end():]))
                patterns.append(re.compile(rf"{before}(\d{{3}}){after}\s*$"))
    return patterns


def _literal(text: str) -> str:
    """A piece of a ``-w`` format as a regex: curl and shell variables stand for any text."""
    parts = re.split(r"%\{[^}]*\}|\$\{?\w+\}?", text.replace("\\t", "\t").replace("\\r", ""))
    return r"\S*".join(re.escape(p) for p in parts)


def _reported_statuses(command: str, output: str) -> tuple[tuple[str, int], ...]:
    patterns = _write_out_patterns(command)
    found = []
    for line in output.splitlines():
        hit = _HTTP_STATUS_RE.match(line) or next((m for m in (p.search(line) for p in patterns) if m), None)
        if hit:
            found.append((line, int(hit.group(1))))
    return tuple(found)


def _client_lines(output: str) -> str:
    return "\n".join(ln for ln in output.splitlines() if _CLIENT_LINE_RE.search(ln))


def _response_body(output: str) -> str:
    """The decoded body of an http_request result, so its lines can be judged one by one."""
    try:
        data = json.loads(output)
    except ValueError:
        return output
    return str(data.get("body") or "") if isinstance(data, dict) else output


def describe(tool: str, ctx: dict, output: str) -> Contact:
    command = _CONTINUATION_RE.sub(" ", str(ctx.get("command") or ""))
    command = _COMMENT_RE.sub("", _HEREDOC_RE.sub(r"\3", command))
    proxied = bool(ctx.get("proxy")) or bool(_PROXY_RE.search(_CHISEL_RE.sub(" ", command)))
    if tool == "http_request":
        url = str(ctx.get("url") or ctx.get("target") or "")
        sent = unquote_plus(f"{urlsplit(url).query if '?' in url else ''} {ctx.get('body') or ''}")
        if _SENT_PROBE_RE.search(sent):
            return Contact(_host(url), _response_body(output), proxied)
        return Contact(_host(url), _client_lines(_response_body(output)) if _SENT_FETCH_RE.search(sent) else "",
                       proxied)
    pointed_at = " ".join(str(ctx.get(k) or "") for k in ("url", "target", "host"))
    if tool in ("nmap", "naabu"):
        return Contact(f"{pointed_at} {command}", output, proxied)
    if not tool.startswith("kali"):
        return Contact(f"{pointed_at} {command}", "", proxied)
    if not fetch_only(command):
        return Contact(f"{pointed_at} {command}", output, proxied)
    statuses = _reported_statuses(command, output)
    if not _SENT_PROBE_RE.search(unquote_plus(" ".join(_payloads(command)))):
        output = _client_lines(output)
    fetched = _fetched(command)
    return Contact(f"{pointed_at} {' '.join(fetched)}", output, proxied,
                   sole_host=fetched[0] if len(set(fetched)) == 1 and len(fetched[0].split()) == 1 else "",
                   statuses=statuses)


def _payloads(command: str) -> list[str]:
    """Quoted arguments and query strings: where a fetch carries a command to a foothold."""
    quoted = [q[1:-1] for q in _QUOTED_RE.findall(command)]
    return [q.partition("?")[2] if _URL_RE.match(q) else q for q in quoted] + [
        u.partition("?")[2] for u in _URL_RE.findall(_QUOTED_RE.sub(" ", command))]
