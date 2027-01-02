"""What a finding IS: the one owner of the finding vocabulary and its precedence rules.

The questions are related but different, so each has its own function:

* ``foothold_class``           which known springboard is it (sqli, file_read, cmdi, ...)?
* ``claims_code_exec``         does it say code runs on the host?
* ``mentions_code_exec``       is execution at least written up (hints only)?
* ``is_terminal``              is it an end goal itself, with nothing left to escalate to?
* ``confirms_rce``             does it impose the post-exploitation skills?
* ``is_code_exec_primitive``   could it be escalated to code execution or file read?
* ``is_ssrf``, ``is_credential_primitive``, ``is_speculative``, ``is_benign``

Shared rules: the abbreviation RCE counts only as a word ("source" is not RCE), and a goal (code
execution, a takeover) counts only where the text states it as a fact: "no RCE", "RCE not achieved",
"could lead to remote code execution" and "RCE-equivalent" name it without claiming it. What a finding gives to another one
in the attack graph is ``core.graph.primitives``. This is a leaf module.
"""
from __future__ import annotations

import re

_RCE_WORD = re.compile(r"\brce\b")

# Code ran on the host, wherever it is said.
_EXEC_PHRASES = ("remote code exec", "code execution", "reverse shell", "os command exec")
# The same, but descriptions use these for what COULD happen, so they prove it only in a title.
_EXEC_TITLE_PHRASES = ("command execution", "web shell", "webshell", "shell on")
# Wording around a goal that names it without claiming it. Before it, in the same clause:
_CLAUSE = re.compile(r"[;,.()\[\]\u2013\u2014]|\s-\s")
_UNPROVEN_BEFORE = re.compile(
    r"\b(?:(?:no|without|never)\s+(?:\S+\s+){0,3}"
    r"|(?:not|cannot|n't)\s+(?:(?!\S*ed\b)\S+\s+){0,2}?(?:achiev|lead|led|result|yield|giv|gain|get|obtain|provid|allow|reach|escalat|becom|"
    r"prov|confirm|demonstrat|attempt|actual|true|real|possible)\w*\s+(?:\S+\s+){0,3}"
    r"|(?:towards?|step to|blocked|needs?|requires?|untested|unproven|attempt\w*|fail\w*|could|may|might|"
    r"potential\w*|possibl\w*|suspected|unconfirmed|appears?|seems?|if|would)\b.*)$")
# After it, possibly behind a bracket or comma: "RCE (not achieved)", "RCE via upload was blocked".
_UNPROVEN_AFTER = re.compile(
    r"^[^;.]*?\b(?:(?:not|never|n't|cannot be)\s+(?:yet\s+|been\s+|be\s+)*(?:achiev|possible|confirm|prov|test|obtain|"
    r"reach|verif|demonstrat|attempt|exploitab|feasib|successful)\w*"
    r"|(?:is|was|were|be|been|remains?)\s+(?:blocked|untested|unproven|unconfirmed|suspected|possible|prevented)"
    r"|failed|untested|unproven|unconfirmed)\b"
    r"|^\s*[(,:\[]?\s*(?:(?:needs?|requires?)\b(?!\s+no\b)|(?:blocked|suspected|possible|attempt\w*)\b"
    # "SQL injection (possible RCE)": the doubt is about the next goal, not this one
    r"(?!\s+(?:no|rce|remote|code|command|os|shell|escalation|takeover|file|lateral)\b))")
# Preconditions an attack does NOT have: these negate the login, not the goal.
_NO_PRECONDITION = re.compile(
    r"\b(?:no|without(?: any)?|not requir\w+(?: any)?)\s+(?:(?:prior|valid|user|admin|special)\s+)*"
    r"(?:auth\w*|login|log-in|credentials?|interaction|privileges?|password|account|shell)\b")
# Preconditions an attack DOES have: "RCE (needs admin login)" is still an RCE.
_PRECONDITION = re.compile(
    r"\b(?:needs?|requires?|requiring|needing)\s+(?:[\w-]+\s+){0,3}?"
    r"(?:auth\w*|login|log-in|credentials?|interaction|privileges?|password|account|session|user|admin|access)\b"
    # ... unless the attacker does not meet it
    r"(?![^.;]*\b(?:(?:do|does|did)(?: not|n't) have|not (?:available|obtained)|lacks?|lacked|denied|unavailable|missing)\b)")
# End goals other than code execution.
_TAKEOVER_PHRASES = ("full account takeover", "container escape", "cluster-admin", "domain admin")

# RCE-class findings (besides a stated RCE): these impose the post-exploitation skills.
RCE_KEYWORDS = (
    "command injection",
    "ssti", "server-side template injection", "deserialization",
    "os command", "shell injection", "eval injection",
)

# "RCE-equivalent" / app-takeover framing — NOT confirmed host code execution. A finding
# that frames itself as *equivalent to* a shell/RCE, or argues a shell is *redundant*, is
# application-layer takeover, not actual command execution on the host. These must NOT open
# the post-exploit / reverse-shell / container-escape gate (which exists to escalate a REAL
# host exec primitive into a shell) — otherwise the gate fires on app-layer takeover and then
# gets "satisfied" by the very "a shell would add nothing" rationalization that framed it,
# exactly as observed on the VulnBank run (post_exploit_rce opened on an app-takeover finding
# with no confirmed host RCE, then a reverse-shell skip closed it). Confirmed host RCE won't
# carry this framing — it reports real command output, uid=, or a written file.
RCE_EQUIVALENT_MARKERS = (
    "rce-equivalent", "rce equivalent", "equivalent to rce", "equivalent to a shell",
    "shell-equivalent", "shell equivalent", "without a shell", "without shell",
    "shell is redundant", "shell would be redundant", "shell would add nothing",
    "shell adds nothing", "reverse shell' step is redundant", "would not expand blast",
    "not a true rce", "not actual code execution", "not host code execution",
    "no actual code execution",
)

# Negative markers — a finding that is mitigated / not exploitable / working as
# intended must NOT trigger a mandatory skill gate. The keyword gates were firing
# on benign findings ("login CSRF protection works", "mysql not reachable",
# "SSTI marked not_applicable", "deserialization uses a safe parser").
GATE_BENIGN_MARKERS = (
    "not reachable", "not exploitable", "not vulnerable", "working correctly",
    "properly configured", "correctly configured", "is enforced", "protection works",
    "mitigated", "false positive", "not applicable", "no impact", "safe parser",
    "no user input", "out of scope", "out-of-scope",
)

# Speculation markers — an UNCONFIRMED finding ("the username appears to support
# SSTI; ${7*7} was reflected") must not impose the mandatory post-exploit gate.
# RCE/post-exploit is expensive and only makes sense once code execution is
# actually confirmed, so a speculative RCE/SSTI keyword fires nothing.
SPECULATION_MARKERS = (
    "appears to", "appear to", "may be", "might be", "possibly", "suspected",
    "potential", "unconfirmed", "not confirmed", "could be", "seems to",
    "may allow", "might allow", "may indicate", "if exploitable",
)

# Foothold classes. Keyed on the vuln class (generic tradecraft), never on a target.
_FOOTHOLD_MARKERS: dict[str, tuple[str, ...]] = {
    "sqli": ("sql injection", "sqli", "sql error", "injectable", "union-based", "union select",
             "boolean-based blind", "time-based blind", "error-based sql", "stacked quer"),
    "file_read": ("local file inclusion", " lfi", "path traversal", "directory traversal",
                  "arbitrary file read", "arbitrary-file-read", "file disclosure",
                  "read arbitrary file", "xml external entit", "xxe", "pg_read_server_file",
                  "load_file("),
    "cmdi": ("command injection", "os command exec", "command execution via", "shell injection",
             "cmd injection"),
    "ssti": ("template injection", "ssti", "server-side template"),
    "deser": ("insecure deserialization", "deserialization", "unmarshal", "objectinputstream",
              "yaml.load", "pickle.loads"),
    "upload": ("unrestricted file upload", "arbitrary file upload", "file upload bypass",
               "upload a web shell", "webshell upload"),
}

# Vuln classes that are NOT server-side footholds but routinely appear in a finding's PROSE —
# an XSS write-up that notes it also stored "command injection payloads (;id)", an SSRF finding
# that describes testing for "os command exec" on the reached host, etc. When the TITLE names one
# of these, the finding IS that class and foothold_class must NOT scan the description for a
# foothold marker (an incidental payload mention would otherwise wedge the Phase-A foothold gate
# on a phantom, un-weaponizable class — the run-9170f613 Stored-XSS→"cmdi" deadlock).
_NONFOOTHOLD_TITLE_MARKERS: tuple[str, ...] = (
    "xss", "cross-site scripting", "cross site scripting",
    "csrf", "cross-site request", "cross site request",
    "open redirect", "clickjack", "cors", "ssrf", "server-side request", "server side request",
    "idor", "bola", "broken object level", "broken function level", "bfla",
    "information disclosure", "sensitive data exposure", "security header", "security misconfig",
    "rate limit", "rate-limit", "business logic", "mass assignment",
)

# Server-side primitives that CONTRADICT a "no code execution" dismissal — each is escalatable to
# RCE or an arbitrary-file-read oracle.
_CODE_EXEC_MARKERS = (
    "sql injection", "sqli", "command injection", "os command", "cmdi",
    "server-side template", "ssti", "template injection",
    "deserializ",                       # deserialization / deserialisation
    "arbitrary file upload", "unrestricted file upload", "webshell",
    "remote code", "code execution", "xxe", "xml external entity",
)
_SSRF_MARKERS = ("server-side request forgery", "ssrf")

# Synthesized credential/secret/token primitives (IMPROVEMENT-PLAN 1.5 — feedback-into-coverage):
# disclosing reusable secret material should FEED BACK into exploitation, not dead-end as a note.
# A reused secret is the most common bridge PAST the perimeter — a stolen K8s/cloud service-account
# token or kubeconfig authenticates to the internal/cluster/cloud API, and a cracked password /
# SSH key / API key reaches lateral movement or RCE on another host. So a secret disclosed AFTER a
# premature "no internal network" / "no code execution" dismissal CONTRADICTS it, exactly as a
# direct SSRF/injection does, and re-opens the relevant gate with a concrete reuse directive.
_CRED_PRIMITIVE_MARKERS = (
    "service account token", "service-account token", "serviceaccount token",
    "/var/run/secrets", "kubeconfig", "kube config",
    "jwt secret", "signing key", "signing secret", "private key", "ssh key", "ssh private",
    "aws credential", "aws secret", "aws access key", "cloud credential", "api key", "api token",
    "access token", "bearer token", "session token", "hardcoded credential", "hardcoded password",
    "leaked credential", "exposed secret", "exposed credential", "stolen token",
    "stolen credential", "database credential", "db credential", "secret key",
)


def _states(text: str, goals: re.Pattern) -> bool:
    """Does the text state one of the goals as a fact? Judged per mention: in "RCE as root; potential
    lateral movement" only the movement is unproven."""
    text = text.lower()
    for marker in RCE_EQUIVALENT_MARKERS:
        text = text.replace(marker, " ; ")
    text = _PRECONDITION.sub(" ", _NO_PRECONDITION.sub(" ", text))
    for hit in goals.finditer(text):
        before = _CLAUSE.split(text[:hit.start()])[-1]
        if not _UNPROVEN_BEFORE.search(before) and not _UNPROVEN_AFTER.search(text[hit.end():]):
            return True
    return False


def _any_of(*phrases: str) -> re.Pattern:
    return re.compile("|".join(map(re.escape, phrases)))


_SENTENCE = re.compile(r"[.;]+(?=\s|$)|\n+")      # a payload such as ";id" ends no sentence
_ASSERTS = re.compile(r"\b(?:confirmed|allows?|exploited|vulnerable to|leads? to|led to|results? in)\b", re.I)
_UID = re.compile(r"\buid=\d", re.I)           # command output: proof, whatever else the sentence says
_LISTS_PAYLOADS = re.compile(r"\b(?:payloads?|tested|tried|attempt\w*|clean|strings?|such as|stored|saved|reflected|verbatim)\b", re.I)
_EXEC = _any_of(*_EXEC_PHRASES)
_EXEC_NAMED = re.compile(rf"{_RCE_WORD.pattern}|{_any_of(*_EXEC_PHRASES, *_EXEC_TITLE_PHRASES).pattern}")
# The bare abbreviation in a description is often a plan ("escalate to RCE"): it needs a result.
_RESULT = re.compile(r"\b(?:confirmed|achieved|obtained|gained|got|gave|gives|yields?|yielded|led to|leads to|"
                     r"result(?:s|ed) in|as root)\b|\buid=\d", re.I)
_RCE_NAMED = re.compile(rf"{_RCE_WORD.pattern}|code execution")
_TAKEOVER = _any_of(*_TAKEOVER_PHRASES)
_RCE_CLASS = _any_of(*RCE_KEYWORDS)
_CODE_EXEC_PRIMITIVE = re.compile(rf"{_RCE_WORD.pattern}|{_any_of(*_CODE_EXEC_MARKERS).pattern}")


def _named_exec(title: str) -> bool:
    """A title (or a chain's stated impact) that names code execution as a fact. An RCE-equivalent
    framing anywhere in the title means it is not host execution."""
    return _states(title, _EXEC_NAMED) and not any(m in title.lower() for m in RCE_EQUIVALENT_MARKERS)


def _rce_in_description(description: str) -> bool:
    return any(_RESULT.search(s) and _states(s, _RCE_WORD) for s in _SENTENCE.split(description))


def claims_code_exec(title: str, description: str = "") -> bool:
    return (_states(title, _EXEC) or _states(description, _EXEC) or _rce_in_description(description)
            or (_named_exec(title) and not is_benign(description)))


def mentions_code_exec(title: str, description: str = "") -> bool:
    """Looser: execution is at least written up. Only decides whether to still show a hint."""
    return claims_code_exec(title, description) or any(
        p in f"{title} {description}".lower() for p in _EXEC_TITLE_PHRASES)


def is_terminal(f: dict) -> bool:
    title, description = str(f.get("title") or ""), str(f.get("description") or "")
    return claims_code_exec(title, description) or _states(title, _TAKEOVER) or _states(description, _TAKEOVER)


def is_benign(text: str) -> bool:
    """Mitigated, not exploitable or working as intended: imposes no skills."""
    return any(m in text.lower() for m in GATE_BENIGN_MARKERS)


def is_speculative(text: str) -> bool:
    return any(m in text.lower() for m in SPECULATION_MARKERS)


def _own_text(title: str, description: str) -> str:
    """Where a finding's own class may be read. The description counts only when the title doesn't
    already name another class: an XSS write-up lists the command injection payloads it stored.
    Under such a title only a sentence that asserts a second vulnerability counts."""
    if any(mk in title.lower() for mk in _NONFOOTHOLD_TITLE_MARKERS):
        asserted = [s for s in _SENTENCE.split(description)
                    if _UID.search(s) or (_ASSERTS.search(s) and not _LISTS_PAYLOADS.search(s))]
        return " . ".join([title, *asserted])
    return f"{title} . {description}"


def confirms_rce(title: str, description: str = "") -> bool:
    """An RCE-class finding that is neither speculative nor merely RCE-equivalent. Doubt is judged
    per mention for a stated RCE ("RCE as root; potential lateral movement" is one), and over the
    whole finding for the weaker class names."""
    text = f"{title} {description}".lower()
    if any(m in text for m in (*RCE_EQUIVALENT_MARKERS, "unconfirmed", "not confirmed")):
        return False
    return (_named_exec(title) or _states(f"{title} . {description}", _RCE_NAMED)
            or (_states(_own_text(title, description), _RCE_CLASS) and not is_speculative(text)))


def foothold_class(f: dict) -> str | None:
    """The foothold CLASS of a finding (sqli / file_read / cmdi / ssti / deser / upload), or
    None. Generic vuln-class tradecraft, not a per-target rule. Resolution order:

      1. explicit ``injection_type`` (authoritative);
      2. a foothold marker in the TITLE (wins over any non-foothold mention — "SSTI leading to
         XSS" is ssti);
      3. a NON-foothold vuln named in the TITLE (XSS/CSRF/SSRF/CORS/IDOR/…) → the finding IS that
         class, so return None WITHOUT scanning the description — a finding's prose routinely
         enumerates example payloads of OTHER classes (a Stored-XSS write-up noting it also stored
         "command injection payloads (;id)"), which a description scan misreads as a cmdi foothold
         and wedges the Phase-A foothold gate on a phantom, un-weaponizable class (run-9170f613);
      4. otherwise fall back to the DESCRIPTION — catches a real foothold whose title omits the
         class ("Remote Code Execution via COPY FROM PROGRAM" / "os command exec")."""
    it = str(f.get("injection_type") or "").lower()
    if it in _FOOTHOLD_MARKERS:
        return it
    if it in ("traversal", "xxe", "lfi"):
        return "file_read"
    title = str(f.get("title", "")).lower()
    for cls, markers in _FOOTHOLD_MARKERS.items():
        if any(mk in title for mk in markers):
            return cls
    if any(mk in title for mk in _NONFOOTHOLD_TITLE_MARKERS):
        return None
    desc = str(f.get("description", "")).lower()
    for cls, markers in _FOOTHOLD_MARKERS.items():
        if any(mk in desc for mk in markers):
            return cls
    return None


def is_code_exec_primitive(title: str, description: str = "") -> bool:
    """True when a finding describes a server-side primitive escalatable to RCE / file-read."""
    return _states(_own_text(title, description), _CODE_EXEC_PRIMITIVE) or claims_code_exec(title, description)


def is_ssrf(title: str, description: str = "") -> bool:
    blob = f" {title} {description} ".lower()
    return any(m in blob for m in _SSRF_MARKERS)


def is_credential_primitive(title: str, description: str = "") -> bool:
    """True when a finding discloses reusable credential/secret/token material — a primitive to
    spray across services + principals and to authenticate against the internal/cluster/cloud API."""
    blob = f" {title} {description} ".lower()
    return any(m in blob for m in _CRED_PRIMITIVE_MARKERS)
