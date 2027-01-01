"""Three-phase scan model — the generic root fix for the depth regression.

  A. exploit   — deep, MATRIX-FREE hunt: drive high-value findings to their terminal
                 (RCE / pivot / takeover), exactly like the lean early builds that
                 actually went deep. No cell accounting, no breadth pressure.
  B. coverage  — the systematic coverage-matrix pass we have now (breadth / completeness).
  C. synthesis — compose ALL findings + primitives into proven kill-chains and reach the
                 maximal terminals (the compositional machinery, used where it helps).

Transitions are SATURATION-based, NEVER time/budget-based: a phase advances only when its
OWN goal is genuinely done. Every saturation criterion is DISCHARGEABLE (a documented
dead-end counts), so a phase always terminates — no runaway, and no budget cap needed. The
operator can always end the scan. The point of the ordering: DEPTH (A) runs to completion
BEFORE breadth (B) starts, so the coverage machinery can no longer starve the deep
exploitation the way it does today. Pure predicates + I/O-free helpers; the session module
persists the transition.
"""
from __future__ import annotations

EXPLOIT = "exploit"
COVERAGE = "coverage"
SYNTHESIS = "synthesis"
PHASES = (EXPLOIT, COVERAGE, SYNTHESIS)
_LABEL = {
    EXPLOIT:  "A · deep exploitation (matrix-free hunt → drive findings to terminal)",
    COVERAGE: "B · systematic coverage (build + drain the matrix)",
    SYNTHESIS: "C · synthesis (compose everything into proven chains + maximal terminals)",
}


def current_phase(sess: dict | None) -> str:
    """The active phase; defaults to EXPLOIT for sessions predating this field."""
    p = (sess or {}).get("scan_phase")
    return p if p in PHASES else EXPLOIT


def phase_label(phase: str) -> str:
    return _LABEL.get(phase, phase)


def phase_index(phase: str | None) -> int:
    """Position of ``phase`` in A→B→C; an unknown phase sorts after every real one."""
    try:
        return PHASES.index(phase)
    except ValueError:
        return len(PHASES)


# ── Saturation predicates (each dischargeable via documented dead-ends) ──────────

def _tools_run(sess: dict) -> set:
    """All tool names run this scan. Reads BOTH session lists because they use different
    vocabularies: `tools_called` holds the resolved SCANNER names (httpx/nmap/spider/naabu/... —
    the vocabulary _RECON_TOOLS is written in), while `tool_invocations[].tool` holds the raw
    dispatcher names (http_request/kali/...). Reading only tool_invocations (the original bug) left
    _recon_done permanently False on real scans — the scanner names live in tools_called — so
    depth_saturated was always False and the phase could never advance. Union both so recon is
    detected regardless of which list a tool lands in."""
    out: set = set()
    s = sess or {}
    for t in s.get("tools_called", []) or []:
        if isinstance(t, str) and t:
            out.add(t)
    for e in s.get("tool_invocations", []) or []:
        if isinstance(e, dict) and e.get("tool"):
            out.add(e["tool"])
    return out


# Any assessment skill whose attributable WORK means the deep hunt genuinely ran — web AND
# non-web (network / AD / cloud / mobile / TLS / AI / code), so no target class gets pinned in
# Phase A just because it never runs a web skill.
_HUNT_SKILLS = frozenset({
    "web-exploit", "api-security", "business-logic", "credential-audit", "param-fuzz",
    "post-exploit", "reverse-shell", "ai-redteam", "network-assess", "lateral-movement",
    "ad-assessment", "cloud-security", "container-k8s-security", "ssl-tls-audit",
    "metasploit", "android-security", "ios-security", "osint", "codebase",
})

# Recon-class tools across ALL target types — any one means the surface is mapped enough to
# judge depth (httpx=web, naabu/nmap=network, subfinder=host, mobsf=mobile, testssl=TLS,
# garak/transform=AI, semgrep/trufflehog=code). Target-agnostic so non-web scans aren't stuck.
_RECON_TOOLS = frozenset({
    "httpx", "spider", "ffuf", "naabu", "nmap", "subfinder", "nuclei", "mobsf", "mobsfscan",
    "testssl", "garak", "transform", "semgrep", "trufflehog",
})

# Cell types with no auto-closer — expected to linger pending; must not pin Phase B. THE single
# copy: mcp_server.session_tools.coverage_gates._NO_AUTOCLOSER_TYPES and recovery import this same
# object (core stays free of an mcp_server import). _NO_AUTOCLOSER_TYPES is kept as the alias.
NO_AUTOCLOSER_TYPES = frozenset({"rate_limit", "method_tampering", "jwt", "race", "bfla"})
_NO_AUTOCLOSER_TYPES = NO_AUTOCLOSER_TYPES


def _recon_done(sess: dict) -> bool:
    """Surface mapped enough to judge depth — ANY recon-class tool has run (not web-specific,
    so non-web target classes aren't pinned in Phase A)."""
    return bool(_tools_run(sess) & _RECON_TOOLS)


def _hunt_attempted(sess: dict) -> bool:
    """The deep hunt genuinely ran — an assessment skill did attributable WORK (the `worked`
    flag set by gates._mark_active_skill_worked), not merely a set_skill rubber-stamp."""
    return any(isinstance(s, dict) and s.get("skill") in _HUNT_SKILLS and s.get("worked")
               for s in (sess or {}).get("skill_history", []) or [])


def _enforce_deep_skills() -> bool:
    """Whether A→B requires the WHOLE applicable-skill sweep (full/enforcing profile) or just
    the single-skill bar (weak local profiles). Forcing the full sweep on a small model
    reproduces the coverage-gate 'game-then-stall', so those profiles keep the lighter bar.
    Fail-safe → True (the deep bar)."""
    try:
        from mcp_server.scan_engine.budget import get_profile
        return bool(get_profile().get("enforce_coverage", True))
    except Exception:
        return True


def chain_finding_ids(findings_data: dict) -> frozenset:
    """THE canonical set of finding ids that appear in any filed chain step. Malformed entries
    (a non-dict chain or step) are skipped — they are not chains — and ``None`` ends are dropped
    (a missing step end never matches a real finding id). Re-exported as
    ``core.session.readiness.chain_finding_ids``."""
    out: set = set()
    for ch in (findings_data or {}).get("chains", []) or []:
        if not isinstance(ch, dict):
            continue
        for s in ch.get("steps", []) or []:
            if isinstance(s, dict):
                for k in ("from_finding_id", "to_finding_id"):
                    v = s.get(k)
                    if v is not None:
                        out.add(v)
    return frozenset(out)


def _chain_fids(findings_data: dict) -> set:
    """Mutable copy of ``chain_finding_ids`` (the lenient 'part of a filed chain' bar)."""
    return set(chain_finding_ids(findings_data))


def _lead_dicts(f: dict) -> list:
    """escalation_leads as a list of dicts, coercing the free-text STRING form models
    actually emit (see core.findings.normalize_escalation_leads) so an honestly-documented
    dead-end registers even when it was stored as a bare string — the shape mismatch that
    otherwise turns the foothold gate into a stall trap. Fail-soft."""
    raw = f.get("escalation_leads")
    if not raw:
        return []
    try:
        from core.findings import normalize_escalation_leads
        return normalize_escalation_leads(raw)
    except Exception:
        return [l for l in raw if isinstance(l, dict)] if isinstance(raw, list) else []


# Public name for cross-module callers (completion gate); _lead_dicts kept as the alias.
lead_dicts = _lead_dicts


def _pursued(f: dict, chain_fids: set) -> bool:
    """A high-value finding is 'pursued' when it has been driven onward: it's part of a
    proven chain, carries a done/dismissed escalation_lead (a documented dead-end), or is
    itself already a terminal (its text reads as RCE / shell / full takeover)."""
    if f.get("id") in chain_fids:
        return True
    if any(l.get("status") in ("done", "dismissed") for l in _lead_dicts(f)):
        return True
    text = f"{f.get('title', '')} {f.get('description', '')}".lower()
    return any(k in text for k in (
        "remote code exec", "code execution", "reverse shell", "os command exec",
        "full account takeover", "container escape", "cluster-admin", "domain admin"))


# ── Foothold-weaponization obligation (the generic depth-primacy gate) ────────────
# A foothold-CLASS finding is a confirmed vuln that is a KNOWN springboard to a higher
# terminal — SQLi→(role enum)→superuser file-read + COPY..FROM PROGRAM→RCE, LFI/traversal/
# XXE→config/source→RCE, cmdi/SSTI/deserialization→RCE, upload→webshell. Confirming it is
# NOT the finish line; driving it to its terminal is. This predicate keeps Phase A open
# while any foothold CLASS has been neither weaponized (a PROVEN chain whose terminal is
# code_exec) nor dismissed (a done/dismissed escalation_lead = documented dead-end).
# Deduped by CLASS, so weaponizing or dismissing ONE SQLi discharges the whole SQLi class —
# no per-finding burden. Keyed on the vuln CLASS (generic tradecraft), never a target-
# specific endpoint or CWE. NETWORK_REACH footholds (SSRF/proxy) are deliberately absent:
# open_bridges already owns the internal-reach / lateral-pivot obligation, so this
# complements it (the provider side that has no discovered consumer finding) without double-
# counting. This is the structural teeth behind the skills' "weaponize a confirmed foothold
# FIRST, or close it with a dismissed escalation_lead — never by silence" mandate, so a model
# that games to the completion gates can no longer stand down on an un-weaponized primitive.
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
# of these, the finding IS that class and _foothold_class must NOT scan the description for a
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


# NOTE ON TWO DISCHARGE BARS (Fix 1): the SYNTHESIS bridge discharge (open_bridges) stays LENIENT —
# a free-text done/dismissed lead counts, via _pursued/_lead_dicts — so synthesis always drains and
# never wedges. The DEPTH foothold gate (unweaponized_foothold_classes) uses the STRICTER
# _resolved_lead_proven below, which requires a weaponization-attempt artifact on disk, so a model
# cannot stand a confirmed foothold down with a sentence.


def _artifact_on_disk(artifact_id: str, artifact_exists=None) -> bool:
    """True if ``artifacts/<artifact_id>.txt`` exists — the same disk-existence convention as
    mcp_server.scan_engine.artifacts.artifact_exists, replicated here via core.paths so this core
    predicate never imports mcp_server. ``artifact_exists`` (optional) replaces the disk check —
    the injection seam a pure snapshot uses. Fail-soft → False (a raising checker counts as
    'not on disk', so the STRICT bar never loosens on an error)."""
    if artifact_exists is not None:
        try:
            return bool(artifact_exists(artifact_id))
        except Exception:
            return False
    try:
        from core import paths as _paths
        aid = (artifact_id or "").strip()
        return bool(aid) and (_paths.ARTIFACTS_DIR / f"{aid}.txt").exists()
    except Exception:
        return False


_ARTIFACT_ID_RE = None  # lazily compiled


def _check_artifact(check, artifact_id: str) -> bool:
    """Apply an artifact-existence checker fail-soft (an error → not on disk, keeping STRICT)."""
    try:
        return bool(check(artifact_id))
    except Exception:
        return False


def _lead_has_proof(lead: dict, artifact_exists=None) -> bool:
    """A resolution is PROVEN when it carries a weaponization-attempt artifact that EXISTS on
    disk — evidence the model actually tried (a failed exec_sandbox, an OOB poll with no
    callback, an http attempt the target refused), not a free-text 'RCE path blocked'. This is
    the teeth behind Fix 1: a critical foothold can only be written off as a dead-end once a real
    attempt is on record, so a model can no longer stand a primitive down with a sentence.
    Sources: an explicit artifact_id field on the lead, or an artifact-id token embedded in the
    lead / result / evidence prose (the forgiving path for the bare-dict form models emit).
    ``artifact_exists`` (optional) replaces the disk check; ``None`` resolves the module's
    ``_artifact_on_disk`` AT CALL TIME (so a monkeypatched one-arg stub is honoured)."""
    if not isinstance(lead, dict):
        return False
    global _ARTIFACT_ID_RE
    if _ARTIFACT_ID_RE is None:
        import re
        # artifact ids look like  http_request_153012_a1b2c3d4 / exec_sandbox_..._deadbeef
        _ARTIFACT_ID_RE = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*_\d{6}_[0-9a-f]{8}")
    cands: list[str] = []
    for k in ("artifact_id", "proof_artifact_id", "attempt_artifact_id", "transition_artifact_id"):
        v = lead.get(k)
        if isinstance(v, str) and v.strip():
            cands.append(v.strip())
    blob = " ".join(str(lead.get(k, "") or "") for k in ("lead", "result", "evidence", "note"))
    cands.extend(_ARTIFACT_ID_RE.findall(blob))
    check = artifact_exists if artifact_exists is not None else _artifact_on_disk
    return any(_check_artifact(check, a) for a in cands)


def _resolved_lead_proven(f: dict, artifact_exists=None) -> bool:
    """STRICT foothold discharge (Fix 1): a done/dismissed escalation_lead counts ONLY when it is
    backed by a weaponization-attempt artifact on disk (_lead_has_proof). Genuine weaponization
    files a code-exec CHAIN (the other discharge path in unweaponized_foothold_classes), so this
    predicate is the honest-dead-end lane: you may write a foothold off, but only after a proven
    attempt. Deliberately NOT used for the synthesis bridge discharge, which stays lenient."""
    return any(l.get("status") in ("done", "dismissed") and _lead_has_proof(l, artifact_exists)
               for l in _lead_dicts(f))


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


_foothold_class = foothold_class   # legacy private alias (phases' own unit tests)


def _code_exec_chain_fids(findings_data: dict) -> set:
    """Finding ids in a FILED chain whose terminal is real code-exec — the terminal finding
    PROVIDES code_exec, or the chain's terminal_impact reads as RCE/shell. App-layer takeover
    chains (SQLi→admin→IDOR, terminal 'full account takeover') do NOT classify as code_exec,
    so they correctly do NOT discharge a foothold: composing app findings is not weaponizing
    to RCE. Chains require on-disk transition artifacts to be filed, so this signal is hard to
    fake."""
    from core.graph import primitives as prim
    findings = {f.get("id"): f for f in findings_data.get("findings", []) or []
                if isinstance(f, dict)}
    out: set = set()
    for ch in findings_data.get("chains", []) or []:
        if not isinstance(ch, dict):
            continue   # malformed entry — not a chain (never hides the real ones)
        steps = ch.get("steps", []) or []
        if not steps:
            continue
        last = steps[-1] if isinstance(steps[-1], dict) else {}
        term = findings.get(last.get("to_finding_id"), {}) or {}
        term_caps = (set(prim.coerce_primitive_list(term.get("provides")))
                     | prim.classify_provides(term.get("title", ""), term.get("description", ""),
                                              term.get("cve", "") or ""))
        ti = str(ch.get("terminal_impact") or "").lower()
        if prim.CODE_EXEC in term_caps or any(
                k in ti for k in ("remote code exec", "code execution", " rce", "reverse shell",
                                  "web shell", "command execution")):
            for s in steps:
                if isinstance(s, dict):
                    out.add(s.get("from_finding_id"))
                    out.add(s.get("to_finding_id"))
    return out


def unweaponized_foothold_classes(findings_data: dict, artifact_exists=None) -> set:
    """Foothold CLASSES among confirmed high/critical findings that are neither weaponized (a
    proven code-exec chain covers a finding of the class) nor dismissed (a done/dismissed
    escalation_lead on any finding of the class). Deduped by class. ``artifact_exists`` is the
    optional disk-check seam (see _lead_has_proof). Fail-soft → empty set (never wedges a
    transition on a read error)."""
    try:
        weaponized = _code_exec_chain_fids(findings_data)
        by_class: dict[str, list] = {}
        for f in findings_data.get("findings", []) or []:
            if not isinstance(f, dict) or f.get("severity") not in ("high", "critical"):
                continue
            if f.get("status", "confirmed") == "false_positive":
                continue
            cls = foothold_class(f)
            if cls:
                by_class.setdefault(cls, []).append(f)
        owed = set()
        for cls, fs in by_class.items():
            if any(f.get("id") in weaponized for f in fs):
                continue  # class weaponized via a proven code-exec chain (on-disk transitions)
            if any(_resolved_lead_proven(f, artifact_exists) for f in fs):
                continue  # class written off as a dead-end — but PROVEN by a weaponization-attempt
                          # artifact on disk (Fix 1), never a free-text 'blocked'
            owed.add(cls)
        return owed
    except Exception:
        return set()


def bridge_items(findings_data: dict, bridges=None) -> list[dict]:
    """The UNATTEMPTED compositional bridges, as the surviving candidate dicts: a same-host
    primitive_unblock (finding B provides the primitive A needs) OR a lateral_pivot (a finding
    REACHES an internal host via a pivot mechanism — SSRF/RCE/LFI — that hasn't been driven in).
    Reuses the composition obligation's own discharge logic, so 'no open bridge' means exactly
    what that gate means — and both kinds discharge through the SAME agent-controllable signals
    (filed chain, or the terminal finding PURSUED, which includes a dismissed escalation-lead =
    documented dead-end), so neither can wedge.

    ``bridges`` is the candidate list to filter; ``None`` resolves it from the global graph AT
    CALL TIME (``core.graph.candidate_chains(core.graph.build_graph())`` — exactly one positional
    argument, so the suite's ``lambda g:`` stubs keep working). NOT fail-soft: a graph error
    raises, so callers can tell 'no bridges' from 'bridges could not be evaluated' (open_bridges
    keeps the fail-soft count)."""
    if bridges is None:
        import core.graph as _g
        bridges = _g.candidate_chains(_g.build_graph())
    chain_fids = _chain_fids(findings_data)
    findings = {f.get("id"): f for f in findings_data.get("findings", [])}

    def _real(fid: str) -> bool:
        """A candidate endpoint is a genuine bridge only when it resolves to a REAL confirmed
        finding — not a false positive, and not a phantom id the graph synthesised. Phantom
        candidates are what kept this count above zero forever (the Phase-A wedge): the graph
        regenerates speculative bridges whose endpoints are not real findings, so they can
        never be 'covered' or 'dismissed' and depth never saturates."""
        f = findings.get(fid)
        return bool(f) and f.get("status", "confirmed") != "false_positive"

    out: list[dict] = []
    for b in bridges or []:
        if not isinstance(b, dict):
            continue
        kind = b.get("kind")
        if kind == "primitive_unblock":
            pid, bid = b.get("provider_id", ""), b.get("blocked_id", "")
            if not _real(pid) or not _real(bid):
                continue  # phantom candidate — not a real unblock obligation, never counts
            # Discharged when a filed chain covers both ends OR the blocked finding is already
            # PURSUED (driven to a terminal, or a documented dead-end). Using _pursued (not
            # merely 'dismissed') makes predicate (iv) a subset of (iii): once every
            # high/critical finding is pursued, every real bridge's blocked end is too, so
            # open_bridges reaches 0 exactly when depth is genuinely mined out — the cure for
            # the never-saturating wedge.
            covered = pid in chain_fids and bid in chain_fids
            if covered or _pursued(findings.get(bid, {}) or {}, chain_fids):
                continue
            out.append(b)
        elif kind == "lateral_pivot":
            # A finding REACHES an internal host via a pivot mechanism (the only cross-host
            # rule). finding_ids = [source] or [source, finding-on-reached-host]; the LAST is
            # the terminal. Phantom-guarded like above (all ends must be real confirmed
            # findings). Discharged when a filed chain covers every end OR the terminal is
            # PURSUED — identical discharge surface to primitive_unblock, so the internal-pivot
            # obligation is real but always drainable (prove it, or dismiss the lead as a
            # documented dead-end).
            fids = [x for x in (b.get("finding_ids") or []) if x]
            if not fids or not all(_real(x) for x in fids):
                continue
            covered = all(x in chain_fids for x in fids)
            # Discharged when a filed chain covers every end, OR the terminal is PURSUED, OR the
            # pivot SOURCE (fids[0]) is pursued (Fix 6b). Dismissing the pivot MECHANISM itself —
            # "SSRF reaches 169.254.169.254 but the metadata creds are unreachable / the pod is
            # isolated" — documents the whole lateral pivot as a dead-end, so it must zero the
            # bridge even when the graph lists an un-pursued terminal finding on the reached
            # host. Without this, a provable-impossible internal pivot wedged synthesis forever
            # (the efb9 stall: coverage drained, phase=synthesis, but open_bridges never hit 0).
            if (covered
                    or _pursued(findings.get(fids[-1], {}) or {}, chain_fids)
                    or _pursued(findings.get(fids[0], {}) or {}, chain_fids)):
                continue
            out.append(b)
        elif kind == "cred_reuse":
            # A finding that LEAKS credential material + another confirmed finding on the SAME
            # host (_chains_from_cred_leaks): "leak the creds, authenticate, then reach the
            # second bug" — the cred chain main proves and a breadth-first model skips. Obligate
            # it only when the TARGET is a significant surface (high/critical) so it never grinds
            # on trivia. Discharged when a FILED chain covers BOTH ends (the leak->auth->target
            # chain is proven), OR the reuse is written off with a documented dead-end lead on
            # either end — NOT merely by the target being pursued via some other route: the teeth
            # are "prove THIS cred chain, or say why it's a dead-end", never by silence.
            lid, tid = b.get("leaker_id", ""), b.get("target_id", "")
            tgt = findings.get(tid, {}) or {}
            if not _real(lid) or not _real(tid):
                continue
            if tgt.get("severity") not in ("high", "critical"):
                continue
            covered = lid in chain_fids and tid in chain_fids
            dismissed = any(l.get("status") in ("done", "dismissed")
                            for f in (findings.get(lid, {}) or {}, tgt)
                            for l in _lead_dicts(f))
            if covered or dismissed:
                continue
            out.append(b)
    return out


def open_bridges(findings_data: dict) -> int:
    """Count of UNATTEMPTED compositional bridges (see bridge_items). Fail-soft → 0 (never blocks
    a transition on a graph error)."""
    try:
        return len(bridge_items(findings_data))
    except Exception:
        return 0


def enforce_deep_safe() -> bool:
    """``_enforce_deep_skills()`` looked up at CALL TIME (so a monkeypatched profile is honoured),
    fail-safe → True (the deep bar). The ONE copy — readiness and every caller use it."""
    try:
        return bool(_enforce_deep_skills())
    except Exception:
        return True


def _readiness(sess: dict, findings_data: dict, matrix: dict | None, *, bridges=None):
    """``readiness.assess`` over an explicit snapshot. Imported lazily: readiness imports this
    module at load time, so a top-level import would be circular. ``matrix=None`` means "not
    supplied" (the skill bar's deep-requirement cell check reads the on-disk matrix, as
    ``gates.skill_worked`` does)."""
    from core.session import readiness as _rd
    return _rd.assess(_rd.Snapshot(sess=sess or {}, findings_data=findings_data or {},
                                   matrix=matrix, enforce_deep=enforce_deep_safe(),
                                   bridges=bridges))


def depth_saturated(sess: dict, findings_data: dict) -> bool:
    """A → B: the deep hunt has exhausted its high-value leads. Phase A runs UNBUDGETED (like the
    lean early runs that went deep for hours) and advances only when ALL of these hold — each
    dischargeable, so it always terminates, but only once depth is genuinely mined out:
      1. recon has run AND at least one hunt skill did real work (the hunt started);
      2. every APPLICABLE hunt skill has run — all mandatory skill-chain gates worked, i.e. the
         FULL skill sweep, not just one skill (deep profile only), judged by the SAME per-skill
         bar the GATE completion blocker uses (``gates.skill_worked_in``: the ai-redteam deep
         requirement and the >=3-call / 2-entry mined bar for hunt skills — F4);
      2b. every confirmed foothold CLASS (SQLi / LFI·traversal·XXE / cmdi / SSTI / deser / upload)
         is WEAPONIZED to its terminal (a proven code-exec chain) or DISMISSED (a documented
         dead-end lead backed by an on-disk artifact) — enforced only on the deep profile;
      3. every high/critical finding is PURSUED — driven to a terminal, or a documented
         dead-end (dismissed escalation_lead);
      4. no provable exploit BRIDGE is left unattempted.
    It deliberately does NOT advance on the model's own 'I want to sweep' signal: that breadth
    pull is the regression being fixed, so only objective depth-exhaustion moves the phase — the
    Phase-A DRAIN refusal instead redirects a premature sweep back into the deep work still owed.

    Thin wrapper: the rules live in ``core.session.readiness`` (one obligation per unmet rule);
    this is True exactly when nothing blocking is owed for Phase A's exit."""
    return not _readiness(sess, findings_data, None).owed(EXPLOIT)


def coverage_saturated(matrix: dict) -> bool:
    """B → C: no CLOSEABLE cell is still open. A cell blocks the transition only if it's
    testable-and-untested — pending OR in_progress (in_progress = started, not concluded) —
    AND of a type that can be closed; no-autocloser types (rate_limit/jwt/race/…) are expected
    to linger and are ignored, else Phase B could never saturate. Candidate (unconfirmed
    wordlist) cells are excluded too (issue #180) — this MUST stay in sync with
    coverage_gates._floor_view's candidate exclusion. An empty matrix never saturates.

    Thin wrapper over ``core.session.readiness`` (no findings and no bridges are consulted —
    Phase B's exit depends on the matrix alone, so the graph is never built here)."""
    return not _readiness({}, {}, matrix, bridges=()).owed(COVERAGE)


def synthesis_saturated(findings_data: dict) -> bool:
    """C → complete-eligible: every provable cross-finding bridge — same-host primitive_unblock
    AND cross-host lateral_pivot (an internal host reached via SSRF/RCE/LFI) — is proven or
    dismissed. So synthesis no longer claims saturation while an SSRF/RCE-reached internal surface
    sits un-pivoted. Thin wrapper over ``core.session.readiness`` (fail-soft: a graph error is
    'no open bridge', exactly like the legacy open_bridges count)."""
    return not _readiness({}, findings_data, {}).owed(SYNTHESIS)


def next_phase(current: str, sess: dict, findings_data: dict, matrix: dict) -> str | None:
    """The phase ``current`` advances to when its own exit is saturated, else None. Only ever one
    step forward A→B→C. Consumed by the single automatic writer (``readiness.advance``) and the
    dashboard 'ready to advance?' hint; the operator advances via gates.advance_phase.

    Delegates to the module-level ``depth_saturated`` / ``coverage_saturated`` (looked up at call
    time, both thin wrappers over ``readiness.assess``) so ``current`` — not the session's own
    ``scan_phase`` — decides which exit is judged."""
    if current == EXPLOIT and depth_saturated(sess, findings_data):
        return COVERAGE
    if current == COVERAGE and coverage_saturated(matrix):
        return SYNTHESIS
    return None


def forced_next(current: str) -> str | None:
    """Operator-forced next phase (IGNORES saturation) — one step forward, exploit→coverage→
    synthesis; None past synthesis. Used by the human-gated advance (gates.advance_phase)."""
    try:
        i = PHASES.index(current)
    except ValueError:
        i = 0
    return PHASES[i + 1] if i + 1 < len(PHASES) else None
