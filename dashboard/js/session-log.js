// ── Session Log tab (issue #186) ──────────────────────────────────────────────
// Read-only replay of one session's reasoning stream from /api/session-log.
// FLAT classic script sharing the global dashboard scope (NOT an IIFE) — top-level
// identifiers are prefixed to avoid colliding with other tab scripts.

let _selectedSessionId = '';
let _sessionLogEvents  = [];

// Event-type -> {label, color} for the typed cards.
const _SL_TYPE = {
  note:                { label: 'NOTE',       color: '#a78bfa' },
  decision:            { label: 'DECISION',   color: '#60a5fa' },
  action:              { label: 'ACTION',     color: '#94a3b8' },
  result:              { label: 'RESULT',     color: '#34d399' },
  finding:             { label: 'FINDING',    color: '#f97316' },
  coverage_transition: { label: 'COVERAGE',   color: '#facc15' },
};

// Type filter: '' = all; else a single event_type. Chips surface the signal
// (notes/decisions/findings) above the action+summary floor.
// Default to the SIGNAL view (the reasoning) rather than the action+result
// floor — the Session Log is for "what/why", not every raw http call.
let _slTypeFilter = 'signal';
const _SL_SIGNAL = ['note', 'decision', 'finding'];   // the "signal" bucket
const _SL_CHIP_LABEL = { note: 'Notes', decision: 'Decisions', finding: 'Findings',
  coverage_transition: 'Coverage', action: 'Actions', result: 'Results' };
const _SL_CHIP_ORDER = ['note', 'decision', 'finding', 'coverage_transition', 'action', 'result'];

function _slRenderChips() {
  const box = document.getElementById('session-log-chips');
  if (!box) return;
  const counts = {};
  for (const ev of _sessionLogEvents) counts[ev.event_type] = (counts[ev.event_type] || 0) + 1;
  const chip = (type, label, n) =>
    `<button type="button" class="sl-chip sl-chip-${type || 'all'}${_slTypeFilter === type ? ' active' : ''}" onclick="setSessionLogType('${type}')">` +
      `${esc(label)}<span class="sl-chip-n">${n}</span></button>`;
  let html = '';
  const signalCount = _SL_SIGNAL.reduce((s, t) => s + (counts[t] || 0), 0);
  if (signalCount) html += chip('signal', 'Signal', signalCount);   // notes + decisions + findings
  html += chip('', 'All', _sessionLogEvents.length);
  for (const t of _SL_CHIP_ORDER) {
    if (counts[t]) html += chip(t, _SL_CHIP_LABEL[t] || t, counts[t]);
  }
  box.innerHTML = html;
}

function setSessionLogType(type) { _slTypeFilter = type || ''; renderSessionLog(); }

async function pollSessionLog() {
  // Deliberately NOT gated on scanDone here: the whole point is reviewing a session
  // AFTER it finishes. The recurring auto-refresh in main.js is what stops when done.
  try {
    const sid = _selectedSessionId ? `&session=${encodeURIComponent(_selectedSessionId)}` : '';
    const r = await fetch(`/api/session-log?_=${Date.now()}${sid}`);
    if (!r.ok) return;
    const data = await r.json();

    // Rebuild the session dropdown. Keep it on the "newest session" placeholder ('')
    // while in newest mode so it always agrees with what the server actually returned
    // (which rotates to a new scan's id) — only pin a concrete id the user chose.
    const sel = document.getElementById('session-log-select');
    if (sel) {
      while (sel.options.length > 1) sel.remove(1);
      for (const s of (data.sessions || [])) {
        const opt = document.createElement('option');
        opt.value = s.id;
        const bits = [];
        if (s.target)  bits.push(s.target);
        if (s.started) bits.push(new Date(s.started).toLocaleString());
        opt.textContent = bits.length ? `${bits.join(' · ')}  (${s.id.slice(0, 8)})` : s.id;
        sel.appendChild(opt);
      }
      sel.value = _selectedSessionId || '';   // '' = the placeholder (newest)
    }

    _sessionLogEvents = data.events || [];      // assign BEFORE reading the count

    const meta = document.getElementById('session-log-meta');
    if (meta) {
      const shown = _sessionLogEvents.length;
      const which = data.session ? ` · ${data.session.slice(0, 8)}` : '';
      meta.textContent = data.count != null
        ? `${data.count} event(s)${data.truncated ? ` — showing latest ${shown}` : ''}${which}`
        : '';
    }

    renderSessionLog();
  } catch { /* ignore — fail-soft, like the other tabs */ }
}

function onSessionLogChange() {
  const sel = document.getElementById('session-log-select');
  _selectedSessionId = sel ? sel.value : '';
  pollSessionLog();
}

// Flatten one event into a single raw console line of reasoning/action text.
function _slFlat(ev) {
  const p = ev.payload || {};
  switch (ev.event_type) {
    case 'note':
      return p.message || '';
    case 'decision':
      return [p.goal, p.hypothesis && `hyp: ${p.hypothesis}`, p.technique,
              p.chosen_tool && `tool: ${p.chosen_tool}`, p.explanation && `why: ${p.explanation}`]
              .filter(Boolean).join('  ·  ');
    case 'action': {
      const loc = p.params ? (p.params.url || p.params.target || '') : '';
      const m   = p.params ? (p.params.method || '') : '';
      return [`${p.tool || ''} ${p.operation || ''}`.trim(), `${m} ${loc}`.trim()]
              .filter(Boolean).join('  ');
    }
    case 'result': {
      const o = p.observed || {};
      const st = (o.execution_status || o.result_class) ? `[${o.execution_status || '?'}/${o.result_class || '?'}]` : '';
      return [p.summary || '', st].filter(Boolean).join('  ');
    }
    case 'finding':
      return `[${(p.severity || '').toUpperCase()}] ${p.title || ''}${p.target ? ' @ ' + p.target : ''}`;
    case 'coverage_transition':
      return `${p.cell_id || ''} → ${p.status || ''}${p.finding_id ? ' (' + p.finding_id + ')' : ''}`;
    default:
      return JSON.stringify(p);
  }
}

// A runnable command the operator can paste into their own tool (Burp/terminal)
// to rerun or modify an action. kali → the exact command; http → a curl; other
// url-bearing tools → a curl of the url. '' when there's nothing useful to copy.
function _slCopyText(ev) {
  if (ev.event_type !== 'action') return '';
  const p = ev.payload || {};
  const params = p.params || {};
  if (params.command) return String(params.command);          // kali / sqlmap — exact
  const url = params.url || params.target || '';
  if (!url) return '';
  const q = s => `'${String(s).replace(/'/g, "'\\''")}'`;     // shell-safe single-quote
  const m = String(params.method || 'GET').toUpperCase();
  const parts = ['curl', '-i'];
  if (m !== 'GET') parts.push('-X', m);
  const h = params.headers;                                   // recorded for newer scans
  if (h && typeof h === 'object') {
    for (const k of Object.keys(h)) parts.push('-H', q(`${k}: ${h[k]}`));
  }
  if (params.body) parts.push('--data-raw', q(params.body));  // the POST body, when captured
  parts.push(q(url));
  return parts.join(' ');
}

function _slCopyFallback(text, done) {
  try {
    const ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.focus(); ta.select();
    document.execCommand('copy'); ta.remove(); done();
  } catch (e) { /* clipboard unavailable — nothing more we can do */ }
}

function slCopyEvent(e, btn) {
  if (e) { e.preventDefault(); e.stopPropagation(); }         // don't toggle the row's <details>
  const text = btn.getAttribute('data-copy') || '';
  if (!text) return;
  const done = () => {
    btn.textContent = 'Copied'; btn.classList.add('copied');
    setTimeout(() => { btn.textContent = 'Copy'; btn.classList.remove('copied'); }, 1500);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done, () => _slCopyFallback(text, done));
  } else {
    _slCopyFallback(text, done);
  }
}

// Map an action event_id -> its result event (result.caused_by links them), so
// an http action can show the response it got.
function _slResultMap(events) {
  const m = {};
  for (const ev of events) {
    if (ev.event_type === 'result' && Array.isArray(ev.caused_by)) {
      for (const id of ev.caused_by) if (id && !m[id]) m[id] = ev;
    }
  }
  return m;
}

// The expandable Request / Response panel for an http (or command) action.
function _slReqRespHtml(ev, result) {
  const params = (ev.payload || {}).params || {};
  let req;
  if (params.command) {
    req = `<pre class="sl-rr-body">${esc(params.command)}</pre>`;
  } else {
    const url = params.url || params.target || '';
    const method = String(params.method || 'GET').toUpperCase();
    req = `<div class="sl-rr-first"><span class="sl-rr-method">${esc(method)}</span> <span class="sl-rr-url">${esc(url)}</span></div>`;
    const h = params.headers;
    if (h && typeof h === 'object' && Object.keys(h).length) {
      req += '<div class="sl-rr-hdrs">' + Object.keys(h).map(k =>
        `<div><span class="sl-rr-k">${esc(k)}:</span> ${esc(h[k])}</div>`).join('') + '</div>';
    }
    if (params.body) req += `<pre class="sl-rr-body">${esc(params.body)}</pre>`;
  }
  let resp;
  if (result) {
    const rp = result.payload || {};
    const o = rp.observed || {};
    const st = [o.execution_status, o.result_class].filter(Boolean).join(' / ');
    resp = `<div class="sl-rr-first">${esc(rp.summary || '(no summary recorded)')}` +
           (st ? ` <span class="sl-rr-class">[${esc(st)}]</span>` : '') + '</div>';
  } else {
    resp = '<div class="sl-rr-first sl-rr-dim">No paired response recorded.</div>';
  }
  return '<div class="sl-detail">' +
           `<div class="sl-rr-block"><div class="sl-rr-head">Request</div>${req}</div>` +
           `<div class="sl-rr-block"><div class="sl-rr-head">Response</div>${resp}</div>` +
         '</div>';
}

function renderSessionLog() {
  const out = document.getElementById('session-log-output');
  if (!out) return;
  _slRenderChips();
  const q = (document.getElementById('session-log-filter')?.value || '').toLowerCase();

  let events = _sessionLogEvents;
  if (_slTypeFilter === 'signal') events = events.filter(ev => _SL_SIGNAL.includes(ev.event_type));
  else if (_slTypeFilter) events = events.filter(ev => ev.event_type === _slTypeFilter);
  if (q) events = events.filter(ev => (ev.event_type + ' ' + _slFlat(ev)).toLowerCase().includes(q));
  if (!events.length) {
    const what = _slTypeFilter === 'signal' ? 'notes, decisions or findings'
      : (_slTypeFilter ? (_SL_CHIP_LABEL[_slTypeFilter] || _slTypeFilter).toLowerCase() + ' events' : 'reasoning');
    out.innerHTML = `<div class="empty-placeholder">No ${what} for this session${q ? ' matching that filter' : ''}.</div>`;
    return;
  }

  // One styled row per event: [TYPE badge] · [time · seq] · the flattened reasoning.
  const resultMap = _slResultMap(_sessionLogEvents);
  out.innerHTML = events.map(ev => {
    const t   = _SL_TYPE[ev.event_type] || { label: (ev.event_type || '').toUpperCase() };
    const ts  = ev.occurred_at ? new Date(ev.occurred_at).toLocaleTimeString('en-GB') : '--:--:--';
    const seq = ev.sequence != null ? String(ev.sequence).padStart(3, '0') : '···';
    const cls = 'sl-' + (ev.event_type || 'unknown').replace(/_/g, '-');
    const copy = _slCopyText(ev);
    const copyBtn = copy
      ? `<button type="button" class="sl-copy" data-copy="${esc(copy)}" onclick="slCopyEvent(event, this)" title="Copy a runnable command to the clipboard">Copy</button>`
      : '';
    const inner =
      `<span class="sl-badge">${esc(t.label)}</span>` +
      `<span class="sl-meta">${esc(ts)} · ${esc(seq)}</span>` +
      `<span class="sl-body">${esc(_slFlat(ev))}</span>` +
      copyBtn;
    // HTTP / command actions expand to a Request + Response view.
    const params = (ev.payload || {}).params || {};
    if (ev.event_type === 'action' && (params.url || params.target || params.command)) {
      return `<details class="sl-item ${cls}"><summary class="sl-row">${inner}</summary>` +
             _slReqRespHtml(ev, resultMap[ev.event_id]) + '</details>';
    }
    return `<div class="sl-row ${cls}">${inner}</div>`;
  }).join('');
}

window.pollSessionLog   = pollSessionLog;
window.onSessionLogChange = onSessionLogChange;
window.renderSessionLog = renderSessionLog;
window.setSessionLogType = setSessionLogType;
window.slCopyEvent = slCopyEvent;
