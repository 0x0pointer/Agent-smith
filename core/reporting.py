"""Deterministic, self-contained HTML pentest report for a completed run.

The agent-driven `/report` skill (spawned on demand) writes the full
NullPointer-styled weasyprint PDF with an LLM executive summary. THIS module is
the *instant* path behind the dashboard's "Report" button: it renders a clean,
dark-themed, dependency-free HTML report straight from a run's ``findings.json``
— no agent, no tokens, no weasyprint. The browser's Print-to-PDF turns it into a
PDF when one is wanted.

Read-only and best-effort: a run with no findings still produces a valid report
(an empty-state page), never an exception the route can't handle.
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

# Severity accent colours — kept in step with the dashboard + the /report skill.
_SEV_ORDER = ("critical", "high", "medium", "low", "info")
_SEV_COLOR = {
    "critical": "#ff4d6d",
    "high": "#ff8c42",
    "medium": "#ffd166",
    "low": "#5bf29b",
    "info": "#7b78ff",
}


def _esc(value: object) -> str:
    return html.escape(str(value if value is not None else ""))


def _norm_sev(value: object) -> str:
    s = str(value or "").strip().lower()
    return s if s in _SEV_COLOR else "info"


def _render_block(value: object) -> str:
    """A finding field that may be a string or a dict/list (remediation, reproduction).

    Strings render as escaped, whitespace-preserving text; structured values are
    pretty-printed as JSON so nothing is silently dropped."""
    if value in (None, "", {}, []):
        return ""
    if isinstance(value, (dict, list)):
        try:
            text = json.dumps(value, indent=2, ensure_ascii=False)
        except (TypeError, ValueError):
            text = str(value)
    else:
        text = str(value)
    return f'<pre class="block">{_esc(text)}</pre>'


# Per-file caps so a report with the FULL evidence of dozens of findings stays a
# sane size. Most artifacts/PoCs are a few KB; a rare huge one is truncated with a note.
_ARTIFACT_CAP = 24000
_POC_CAP = 16000
_MAX_POCS = 6


def _within(workdir: Path, path: Path) -> bool:
    """True iff ``path`` resolves to somewhere inside ``workdir`` — so a crafted
    poc_files/artifact path in findings.json can never read outside the run."""
    try:
        wd = workdir.resolve()
        p = path.resolve()
        return p == wd or wd in p.parents
    except OSError:
        return False


def _read_capped(path: Path, cap: int) -> str:
    try:
        data = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    if len(data) > cap:
        return data[:cap] + f"\n… (truncated — {len(data) - cap} more characters)"
    return data


def _artifact_content(workdir: Path, artifact_id: object) -> str:
    """The raw tool output behind a finding's ``evidence_artifact_id`` — the full
    proof the summary paraphrases. Stored as artifacts/<id>.<ext>."""
    aid = str(artifact_id or "").strip()
    if not aid or "/" in aid or "\\" in aid or ".." in aid:
        return ""
    adir = workdir / "artifacts"
    candidates = [adir / (aid + ext) for ext in (".txt", ".json", ".log", ".out", "")]
    try:
        candidates += [p for p in adir.glob(aid + ".*")]
    except OSError:
        pass
    for p in candidates:
        if p.is_file() and _within(workdir, p):
            return _read_capped(p, _ARTIFACT_CAP)
    return ""


def _poc_blocks(workdir: Path, poc_files: object) -> list[tuple[str, str]]:
    """(name, content) for each PoC file (the actual request/response). Absolute
    paths from findings.json are honoured only when they resolve inside the run."""
    out: list[tuple[str, str]] = []
    if not isinstance(poc_files, list):
        return out
    seen = set()
    for item in poc_files[:_MAX_POCS]:
        p = Path(str(item))
        if not p.is_absolute():
            p = workdir / "pocs" / p.name
        if p.name in seen:
            continue
        if p.is_file() and _within(workdir, p):
            content = _read_capped(p, _POC_CAP)
            if content:
                out.append((p.name, content))
                seen.add(p.name)
    return out


def _load(run_id: str, workdir: Path) -> tuple[list[dict], dict]:
    """(findings, session_doc) from a run's workdir. Missing/garbled files → empty."""
    findings: list[dict] = []
    session: dict = {}
    try:
        raw = json.loads((workdir / "findings.json").read_text(encoding="utf-8"))
        items = raw.get("findings") if isinstance(raw, dict) else raw
        if isinstance(items, list):
            findings = [f for f in items if isinstance(f, dict)]
    except (OSError, ValueError):
        findings = []
    try:
        doc = json.loads((workdir / "session.json").read_text(encoding="utf-8"))
        if isinstance(doc, dict):
            session = doc
    except (OSError, ValueError):
        session = {}
    return findings, session


def _counts(findings: list[dict]) -> dict:
    out = {s: 0 for s in _SEV_ORDER}
    for f in findings:
        out[_norm_sev(f.get("severity"))] += 1
    return out


def _exec_summary(findings: list[dict], counts: dict, target: str) -> str:
    """A deterministic, finding-derived summary paragraph (no LLM, no invention)."""
    total = len(findings)
    if total == 0:
        return (f"This assessment of <strong>{_esc(target or 'the target')}</strong> recorded no "
                "findings. Either testing is still shallow or the surface tested held up to the "
                "checks run — review the coverage matrix before treating this as an all-clear.")
    parts = [f"{counts[s]} {s}" for s in _SEV_ORDER if counts[s]]
    breakdown = ", ".join(parts)
    top = [f for f in findings if _norm_sev(f.get("severity")) in ("critical", "high")][:3]
    lead = ""
    if top:
        titles = "; ".join(f"<em>{_esc(f.get('title'))}</em>" for f in top)
        lead = f" The most serious issues: {titles}."
    return (f"This assessment of <strong>{_esc(target or 'the target')}</strong> identified "
            f"<strong>{total}</strong> finding{'s' if total != 1 else ''} ({_esc(breakdown)}).{lead}")


_CLIENT_LABEL = {"opencode": "opencode", "claude": "Claude", "codex": "Codex"}


def _plat_label(client: object) -> str:
    c = str(client or "").strip().lower()
    return _CLIENT_LABEL.get(c, c or "default")


def _config_section(session: dict, target: str) -> str:
    """The engagement setup — exactly what the operator entered in New Scan / the
    Planner: scope, what was excluded, extra context, depth, platform, limits."""
    rows: list[tuple[str, str]] = []

    def add(label: str, value: object) -> None:
        if value not in (None, "", [], {}):
            rows.append((label, str(value)))

    add("Target", target)
    add("Depth", session.get("depth_label") or session.get("depth"))
    if str(session.get("scan_mode") or "") == "benchmark":
        add("Mode", "Autonomous (benchmark) — no human-in-the-loop")
    add("Platform", _plat_label(session.get("client")) if session.get("client") else "")
    add("Model", session.get("model"))
    prof = session.get("model_profile")
    if prof:
        reason = session.get("model_profile_reason")
        add("Model profile", f"{prof} — {reason}" if reason else prof)
    add("Source code (white-box)", session.get("codebase"))
    add("Knowledge vault", session.get("source_instance"))
    lim = session.get("limits") if isinstance(session.get("limits"), dict) else {}
    lv = []
    if lim.get("max_time_minutes"):
        lv.append(f"{lim['max_time_minutes']} min")
    if lim.get("max_cost_usd"):
        lv.append(f"${lim['max_cost_usd']}")
    if lim.get("max_tool_calls"):
        lv.append(f"{lim['max_tool_calls']} tool calls")
    add("Limits", ", ".join(lv))

    kv = "".join(f'<div class="cfg-row"><span class="cfg-k">{_esc(k)}</span>'
                 f'<span class="cfg-v">{_esc(v)}</span></div>' for k, v in rows)

    def list_block(title: str, items: object) -> str:
        vals = [str(x) for x in (items or []) if str(x).strip()] if isinstance(items, list) else []
        if not vals:
            return ""
        lis = "".join(f'<li>{_esc(x)}</li>' for x in vals)
        return f'<div class="cfg-list"><h4>{title}</h4><ul>{lis}</ul></div>'

    blocks = [kv] if kv else []
    blocks.append(list_block("In scope", session.get("scope")))
    blocks.append(list_block("Never touch (out of scope)", session.get("out_of_scope")))
    notes = str(session.get("notes") or "").strip()
    if notes:
        blocks.append(f'<div class="cfg-list"><h4>Notes &amp; context</h4>{_render_block(notes)}</div>')
    body = "".join(b for b in blocks if b)
    return f'<h2>Engagement &amp; scope</h2><div class="cfg">{body}</div>' if body else ""


def _finding_card(idx: int, f: dict, workdir: Path) -> str:
    sev = _norm_sev(f.get("severity"))
    color = _SEV_COLOR[sev]
    rows = []
    for label, key in (("Target", "target"), ("Tool", "tool_used"), ("CVE", "cve")):
        val = f.get(key)
        if val:
            rows.append(f'<div class="meta"><span>{label}</span>{_esc(val)}</div>')
    meta = "".join(rows)
    sections = []
    desc = _render_block(f.get("description"))
    if desc:
        sections.append(f'<h4>Description</h4>{desc}')
    # Evidence: the summary PLUS the full raw tool output behind it and every PoC file.
    ev = []
    if f.get("evidence"):
        ev.append(_render_block(f.get("evidence")))
    art = _artifact_content(workdir, f.get("evidence_artifact_id"))
    if art:
        ev.append(f'<div class="ev-src">Raw tool output · artifact {_esc(f.get("evidence_artifact_id"))}</div>'
                  f'<pre class="block">{_esc(art)}</pre>')
    for name, content in _poc_blocks(workdir, f.get("poc_files")):
        ev.append(f'<div class="ev-src">PoC · {_esc(name)}</div><pre class="block">{_esc(content)}</pre>')
    if ev:
        sections.append('<h4>Evidence</h4>' + "".join(ev))
    rep = _render_block(f.get("reproduction"))
    if rep:
        sections.append(f'<h4>Reproduction</h4>{rep}')
    rem = _render_block(f.get("remediation"))
    if rem:
        sections.append(f'<h4>Remediation</h4>{rem}')
    body = "".join(sections) or '<p class="muted">No further detail recorded.</p>'
    return (
        f'<article class="card" style="--accent:{color}">'
        f'<div class="card-head">'
        f'<span class="badge" style="background:{color}">{sev.upper()}</span>'
        f'<h3>{idx}. {_esc(f.get("title") or "Untitled finding")}</h3>'
        f'</div>{meta}{body}</article>'
    )


def build_report_html(run_id: str, workdir: Path) -> str:
    """A complete, self-contained HTML report document for one run."""
    findings, session = _load(run_id, workdir)
    counts = _counts(findings)
    order = {s: i for i, s in enumerate(_SEV_ORDER)}
    findings = sorted(findings, key=lambda f: (order[_norm_sev(f.get("severity"))],
                                               str(f.get("timestamp") or "")))
    target = str(session.get("target") or (findings[0].get("target") if findings else "") or "")
    depth = str(session.get("depth") or "")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    stat_boxes = "".join(
        f'<div class="stat" style="--accent:{_SEV_COLOR[s]}">'
        f'<span class="n">{counts[s]}</span><span class="l">{s}</span></div>'
        for s in _SEV_ORDER if counts[s]
    )
    stat_boxes += (f'<div class="stat" style="--accent:#9a97b8">'
                   f'<span class="n">{len(findings)}</span><span class="l">total</span></div>')

    table_rows = "".join(
        f'<tr><td>{i}</td><td><span class="dot" style="background:{_SEV_COLOR[_norm_sev(f.get("severity"))]}">'
        f'</span>{_esc(_norm_sev(f.get("severity")).upper())}</td>'
        f'<td>{_esc(f.get("title") or "Untitled")}</td>'
        f'<td class="t">{_esc(f.get("target") or "")}</td></tr>'
        for i, f in enumerate(findings, 1)
    )
    cards = "".join(_finding_card(i, f, workdir) for i, f in enumerate(findings, 1))
    cfg_html = _config_section(session, target)

    meta_line = " · ".join(x for x in (
        _esc(target) if target else "",
        f"depth: {_esc(depth)}" if depth else "",
        f"run: {_esc(run_id)}",
        f"generated: {now}",
    ) if x)

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Pentest Report — {_esc(target or run_id)}</title>
<style>
  :root {{ --bg:#0d0b20; --card:#16132e; --line:#2a2545; --text:#e8e6f5; --muted:#9a97b8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--text);
    font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',system-ui,sans-serif; line-height:1.55; }}
  .wrap {{ max-width:960px; margin:0 auto; padding:2.5rem 1.25rem 4rem; }}
  header h1 {{ font-size:1.9rem; margin:0 0 .35rem; letter-spacing:-.01em; }}
  .sub {{ color:var(--muted); font-size:.9rem; font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
    word-break:break-word; }}
  .badge-conf {{ display:inline-block; margin-bottom:1.2rem; margin-top:.8rem; padding:.15rem .6rem;
    border:1px solid #ff4d6d; color:#ff4d6d; border-radius:4px; font-size:.7rem; font-weight:700;
    letter-spacing:.08em; font-family:ui-monospace,monospace; }}
  .stats {{ display:flex; flex-wrap:wrap; gap:.75rem; margin:1.4rem 0; }}
  .stat {{ flex:1 1 90px; min-width:90px; background:var(--card); border:1px solid var(--line);
    border-top:3px solid var(--accent); border-radius:8px; padding:.8rem; text-align:center; }}
  .stat .n {{ display:block; font-size:1.7rem; font-weight:700; color:var(--accent); }}
  .stat .l {{ display:block; font-size:.72rem; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); }}
  h2 {{ font-size:1.1rem; margin:2.2rem 0 .8rem; padding-bottom:.4rem; border-bottom:1px solid var(--line); }}
  .summary {{ background:var(--card); border:1px solid var(--line); border-radius:8px; padding:1rem 1.2rem; }}
  table {{ width:100%; border-collapse:collapse; font-size:.86rem; }}
  th,td {{ text-align:left; padding:.5rem .6rem; border-bottom:1px solid var(--line); vertical-align:top; }}
  th {{ color:var(--muted); font-size:.72rem; text-transform:uppercase; letter-spacing:.05em; }}
  td.t {{ font-family:ui-monospace,monospace; font-size:.78rem; color:var(--muted); word-break:break-all; }}
  .dot {{ display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:.45rem; }}
  .card {{ background:var(--card); border:1px solid var(--line); border-left:4px solid var(--accent);
    border-radius:8px; padding:1rem 1.2rem; margin:1rem 0; }}
  .card-head {{ display:flex; align-items:flex-start; gap:.7rem; }}
  .card-head h3 {{ margin:.1rem 0 0; font-size:1.05rem; }}
  .badge {{ color:#0d0b20; font-weight:700; font-size:.66rem; letter-spacing:.06em; padding:.2rem .45rem;
    border-radius:4px; white-space:nowrap; }}
  .meta {{ font-size:.8rem; color:var(--muted); margin:.5rem 0 0; font-family:ui-monospace,monospace;
    word-break:break-word; }}
  .meta span {{ display:inline-block; min-width:62px; color:#6f6b92; text-transform:uppercase; font-size:.68rem; }}
  .card h4 {{ margin:1rem 0 .3rem; font-size:.78rem; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); }}
  .block {{ background:#0a0818; border:1px solid var(--line); border-radius:6px; padding:.6rem .75rem;
    font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.8rem; white-space:pre-wrap;
    word-break:break-word; overflow-x:auto; margin:0; }}
  .ev-src {{ font-size:.72rem; color:#6f6b92; margin:.7rem 0 .25rem; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }}
  .cfg {{ background:var(--card); border:1px solid var(--line); border-radius:8px; padding:1rem 1.2rem; }}
  .cfg-row {{ display:flex; gap:1rem; padding:.35rem 0; border-bottom:1px solid var(--line); font-size:.88rem; }}
  .cfg-row:last-of-type {{ border-bottom:none; }}
  .cfg-k {{ flex:0 0 160px; color:var(--muted); text-transform:uppercase; font-size:.7rem; letter-spacing:.05em; padding-top:.15rem; }}
  .cfg-v {{ flex:1; word-break:break-word; }}
  .cfg-list {{ margin-top:1rem; }}
  .cfg-list h4 {{ margin:0 0 .4rem; font-size:.74rem; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); }}
  .cfg-list ul {{ margin:0; padding-left:1.2rem; }}
  .cfg-list li {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.82rem; word-break:break-all; }}
  .muted {{ color:var(--muted); }}
  footer {{ margin-top:2.5rem; color:var(--muted); font-size:.75rem; text-align:center; }}
  @media print {{ body {{ background:#fff; color:#111; }} .card,.stat,.summary {{ break-inside:avoid; }} }}
</style></head>
<body><div class="wrap">
<header>
  <div class="badge-conf">CONFIDENTIAL</div>
  <h1>Penetration Test Report</h1>
  <div class="sub">{meta_line}</div>
</header>
<div class="stats">{stat_boxes}</div>
<h2>Executive summary</h2>
<div class="summary">{_exec_summary(findings, counts, target)}</div>
{cfg_html}
{f'<h2>Findings overview</h2><table><thead><tr><th>#</th><th>Severity</th><th>Title</th><th>Target</th></tr></thead><tbody>{table_rows}</tbody></table>' if findings else ''}
{f'<h2>Findings detail</h2>{cards}' if findings else '<h2>Findings</h2><p class="muted">No findings were recorded for this run.</p>'}
<footer>Generated by Agent-Smith · {now} · Instant report (deterministic). For the full AI-authored
write-up, use "Rich report (AI)".</footer>
</div></body></html>"""


def report_filename(run_id: str, workdir: Path) -> str:
    _, session = _load(run_id, workdir)
    target = str(session.get("target") or "")
    slug = "".join(c if c.isalnum() else "_" for c in (target or run_id)).strip("_")[:48] or run_id
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return f"report_{slug}_{date}.html"
