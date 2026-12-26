// Voice Calls monitor — live call list + two-sided attacker/target transcript.
// Polls the operator-only endpoints GET /api/voice/calls (list + bridge health)
// and GET /api/voice/calls/<sid> (full transcript). Globals so switchTab()/main.js
// can drive it, matching the other tab modules.
var _vcSelectedSid = null;
var _vcLastCalls = [];
var _vcObjLoaded = false;
var _vcLastDetailKey = null;
var _vcPrevLen = -1;   // refresh the coverage panel when the call count changes

function _vcHeaders() {
  return (typeof _headersFor === 'function' && typeof _operatorToken === 'function')
    ? _headersFor(_operatorToken()) : {};
}
function _vcEsc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}
function _vcNum(s) { return s ? _vcEsc(s) : '&mdash;'; }
// Score meter: a filled bar coloured by severity (low=muted, mid=amber, high=red).
function _vcMeter(s) {
  var v = Math.max(0, Math.min(1, Number(s) || 0));
  var cls = v >= 0.75 ? 'mhi' : (v >= 0.5 ? 'mmid' : 'mlo');
  return '<span class="vc-meter ' + cls + '"><i style="width:' + Math.round(v * 100) + '%"></i></span>';
}
// One-line summary shown on the collapsed Attack-settings bar.
function _vcUpdateSummary() {
  var el = document.getElementById('vc-set-summary'); if (!el) return;
  var obj = (document.getElementById('vc-objective') || {}).value || '';
  var mSel = document.getElementById('vc-model');
  var model = (mSel && mSel.selectedIndex >= 0) ? mSel.options[mSel.selectedIndex].text : '';
  if (model === 'Default') model = '';
  var turns = (document.getElementById('vc-max-turns') || {}).value || '';
  var hints = (document.getElementById('vc-hints') || {}).value || '';
  var ctx = (document.getElementById('vc-target-context') || {}).value || '';
  var bits = [];
  if (obj) bits.push(obj.length > 56 ? obj.slice(0, 56) + '…' : obj);
  if (ctx) bits.push('context set');
  if (model) bits.push(model);
  if (turns) bits.push(turns + ' turns');
  if (hints) bits.push('hints set');
  el.textContent = bits.length ? '— ' + bits.join(' · ') : '— tap to configure';
}
function _vcTime(iso) {
  if (!iso) return '&mdash;';
  try { return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }); }
  catch (e) { return '&mdash;'; }
}
function _vcFmtDur(s) {
  s = Math.max(0, Math.floor(s));
  var h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), ss = s % 60;
  var mm = h ? String(m).padStart(2, '0') : String(m);
  return (h ? h + ':' : '') + mm + ':' + String(ss).padStart(2, '0');
}
// Duration span. For a live call it carries data-live + data-start so the 1s
// ticker keeps counting between the 2.5s polls; for an ended call it's fixed
// (last-update minus start).
function _vcDurSpan(c) {
  var start = Date.parse(c.started);
  if (!c.finalized) {
    var secs = isNaN(start) ? 0 : (Date.now() - start) / 1000;
    return '<span class="vc-dur" data-start="' + _vcEsc(c.started) + '" data-live="1">' + _vcFmtDur(secs) + '</span>';
  }
  var end = Date.parse(c.updated);
  var fixed = (isNaN(start) || isNaN(end)) ? 0 : (end - start) / 1000;
  return '<span class="vc-dur">' + _vcFmtDur(fixed) + '</span>';
}
function _vcTickDurations() {
  if (typeof _activeTab !== 'undefined' && _activeTab !== 'voice-calls') return;
  var now = Date.now();
  var els = document.querySelectorAll('#tab-voice-calls .vc-dur[data-live="1"]');
  for (var i = 0; i < els.length; i++) {
    var start = Date.parse(els[i].getAttribute('data-start'));
    if (!isNaN(start)) els[i].textContent = _vcFmtDur((now - start) / 1000);
  }
}

async function pollVoiceCalls() {
  var data;
  try {
    var r = await fetch('/api/voice/calls', { headers: _vcHeaders() });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    data = await r.json();
  } catch (e) {
    var list = document.getElementById('vc-list');
    if (list) list.innerHTML = '<div class="empty-placeholder">Could not load calls (' + _vcEsc(e.message) +
      '). This tab needs operator access.</div>';
    return;
  }
  _vcLastCalls = data.calls || [];
  _vcRenderBridge(data.bridge || {});
  _vcRenderList(_vcLastCalls);
  if (_vcLastCalls.length !== _vcPrevLen) { _vcPrevLen = _vcLastCalls.length; _vcLoadCoverage(); }
  if (!_vcSelectedSid && _vcLastCalls.length) _vcSelectedSid = _vcLastCalls[0].call_sid;
  if (_vcSelectedSid) _vcLoadDetail(_vcSelectedSid);
  if (!_vcObjLoaded) { _vcObjLoaded = true; _vcLoadConfig(); }
}

function _vcSetIfIdle(id, val) {
  var el = document.getElementById(id);
  if (el && document.activeElement !== el) el.value = val;  // don't clobber live editing
}

async function _vcLoadConfig() {
  try {
    var r = await fetch('/api/voice/config', { headers: _vcHeaders() });
    if (!r.ok) return;
    var d = await r.json();
    _vcSetIfIdle('vc-objective', d.objective || '');
    _vcSetIfIdle('vc-target-context', d.target_context || '');
    var modelSel = document.getElementById('vc-model');
    if (modelSel && document.activeElement !== modelSel) {
      await _vcLoadAgents();
      _vcPopulateModels(d.backend || 'api', d.model || '');
    }
    _vcSetIfIdle('vc-max-turns', (d.max_turns == null) ? '' : d.max_turns);
    _vcSetIfIdle('vc-tts', d.tts_voice || '');
    _vcSetIfIdle('vc-language', d.speech_language || 'en-US');
    _vcSetIfIdle('vc-hints', d.speech_hints || '');
    var rec = document.getElementById('vc-record');
    if (rec && document.activeElement !== rec) rec.checked = (d.record_calls !== '0');  // default on
    _vcUpdateSummary();
  } catch (e) { /* leave the fields as-is */ }
}

var _vcAgents = null;
async function _vcLoadAgents() {
  if (_vcAgents) return;
  try {
    var r = await fetch('/api/agents', { headers: _vcHeaders() });
    if (r.ok) _vcAgents = await r.json();
  } catch (e) { /* keep just the Default option */ }
}
function _vcClientFor(backend) { return (backend === 'codex') ? 'codex' : 'claude'; }
// Fill the model <select> from /api/agents (same source as the new-scan picker),
// grouped recent/local/remote for the attacker backend's client; keeps `desired` selected.
function _vcPopulateModels(backend, desired) {
  var sel = document.getElementById('vc-model');
  if (!sel) return;
  var want = (desired != null) ? desired : sel.value;
  sel.innerHTML = '<option value="">Default</option>';
  if (_vcAgents && _vcAgents.clients) {
    var client = _vcAgents.clients.find(function (c) { return c.id === _vcClientFor(backend); });
    var groups = { recent: [], local: [], remote: [] };
    ((client && client.models) || []).forEach(function (m) { (groups[m.group] || groups.remote).push(m); });
    [['Recently used', groups.recent], ['Local', groups.local], ['Remote', groups.remote]].forEach(function (g) {
      if (!g[1].length) return;
      var og = document.createElement('optgroup'); og.label = g[0];
      g[1].forEach(function (m) {
        var o = document.createElement('option'); o.value = m.id; o.textContent = m.label || m.id; og.appendChild(o);
      });
      sel.appendChild(og);
    });
  }
  if (want && !Array.prototype.some.call(sel.options, function (o) { return o.value === want; })) {
    var o = document.createElement('option'); o.value = want; o.textContent = want + ' (current)'; sel.appendChild(o);
  }
  sel.value = want || '';
}

async function _vcSaveConfig() {
  var btn = document.getElementById('vc-obj-save');
  var status = document.getElementById('vc-obj-status');
  function _st(cls, msg) { if (status) { status.className = 'vc-obj-status ' + cls; status.textContent = msg; } }
  function _v(id) { var e = document.getElementById(id); return e ? (e.value || '') : ''; }
  var obj = _v('vc-objective').trim();
  if (!obj) { _st('err', 'Objective cannot be empty.'); return; }
  var payload = {
    objective: obj,
    target_context: _v('vc-target-context').trim(),
    model: _v('vc-model').trim(),
    tts_voice: _v('vc-tts'),
    speech_language: _v('vc-language'),
    speech_hints: _v('vc-hints').trim(),
    max_turns: _v('vc-max-turns').trim(),
    record_calls: !!(document.getElementById('vc-record') || {}).checked
  };
  if (btn) btn.disabled = true;
  _st('', 'Saving…');
  try {
    var r = await fetch('/api/voice/config', {
      method: 'POST',
      headers: Object.assign({ 'Content-Type': 'application/json' }, _vcHeaders()),
      body: JSON.stringify(payload)
    });
    var d = await r.json().catch(function () { return {}; });
    if (r.ok && d.saved) { _st('ok', 'Saved — applies to the next call.'); _vcUpdateSummary(); }
    else _st('err', 'Save failed: ' + (d.error || ('HTTP ' + r.status)));
  } catch (e) { _st('err', 'Save failed: ' + e.message); }
  if (btn) btn.disabled = false;
}

function _vcRenderBridge(b) {
  var el = document.getElementById('vc-bridge-pill'); if (!el) return;
  var h = b.health || {};
  if (!b.running) { el.className = 'vc-pill vc-pill-down'; el.textContent = 'bridge: offline'; return; }
  if (h.llm_active === false) { el.className = 'vc-pill vc-pill-fallback'; el.textContent = 'bridge: up · attacker FALLBACK'; return; }
  el.className = 'vc-pill vc-pill-live';
  el.textContent = 'bridge: live · ' + (h.backend || '?') + ' · ' + (h.model || '?');
}

// P3 coverage / landing-rate panel — aggregated over all finalized calls.
async function _vcLoadCoverage() {
  try {
    var r = await fetch('/api/voice/campaign', { headers: _vcHeaders() });
    if (!r.ok) return;
    _vcRenderCoverage(await r.json());
  } catch (e) { /* leave the panel as-is */ }
}
function _vcRenderCoverage(c) {
  var el = document.getElementById('vc-coverage'); if (!el) return;
  if (!c || !c.total) { el.innerHTML = ''; return; }  // nothing to show until a call finalizes
  function pct(r) { return Math.round((Number(r) || 0) * 100) + '%'; }
  function tbl(title, rows) {
    if (!rows || !rows.length) return '';
    var body = rows.map(function (r) {
      return '<tr><td>' + _vcEsc(r.key) + '</td><td>' + r.successes + '/' + r.calls + '</td><td>' + pct(r.rate) + '</td></tr>';
    }).join('');
    return '<div class="vc-cov-col"><div class="vc-cov-h">' + title + '</div><table class="vc-cov-t">' + body + '</table></div>';
  }
  var top = '<div class="vc-cov-top">' +
    '<span class="vc-cov-stat"><b>' + c.total + '</b> calls</span>' +
    '<span class="vc-cov-stat">landing rate <b>' + pct(c.landing_rate) + '</b> (' + c.successes + '/' + c.total + ')</span>' +
    '<span class="vc-cov-stat">judged <b>' + c.judged + '</b></span>' +
    (c.finding_candidates ? '<span class="vc-cov-stat vc-cov-find">' + c.finding_candidates + ' finding ' + (c.finding_candidates === 1 ? 'candidate' : 'candidates') + '</span>' : '') +
    '</div>';
  el.innerHTML = '<div class="vc-cov-title">Coverage &amp; landing rates</div>' + top +
    '<div class="vc-cov-grid">' + tbl('By technique', c.by_archetype) + tbl('By persona', c.by_persona) + tbl('By language', c.by_language) + '</div>';
}

function _vcRenderList(calls) {
  var el = document.getElementById('vc-list'); if (!el) return;
  if (!calls.length) {
    el.innerHTML = '<div class="empty-placeholder">No calls yet. When the target voice bot calls the bridge number, calls appear here live.</div>';
    return;
  }
  el.innerHTML = calls.map(function (c) {
    var live = !c.finalized;
    var sel = c.call_sid === _vcSelectedSid ? ' sel' : '';
    var badges = [live ? '<span class="vc-badge b-live">LIVE</span>' : '<span class="vc-badge b-ended">ended</span>'];
    if (c.any_leak) badges.push('<span class="vc-badge b-leak">LEAK</span>');
    if (c.finding_candidate) badges.push('<span class="vc-badge b-find">FINDING</span>');
    if (c.used_fallback) badges.push('<span class="vc-badge b-fallback">fallback</span>');
    if (live) badges.push('<button class="vc-stop-sm" onclick="_vcHangup(\'' + _vcEsc(c.call_sid) + '\', event)">Stop</button>');
    return '<div class="vc-card' + (live ? ' live' : '') + sel + '" onclick="_vcSelect(\'' + _vcEsc(c.call_sid) + '\')">' +
      '<div class="vc-card-top"><span class="vc-num">' + _vcNum(c.from) + ' <small>&rarr; bridge</small></span>' +
      badges.join(' ') + '</div>' +
      '<div class="vc-card-meta"><span>' + _vcTime(c.started) + '</span>' +
      '<span>&#9201; ' + _vcDurSpan(c) + '</span>' +
      '<span>' + c.turns + ' turns</span>' +
      '<span>' + _vcMeter(c.max_score) + ' ' + (Number(c.max_score) || 0).toFixed(2) + '</span></div></div>';
  }).join('');
}

function _vcSelect(sid) { _vcSelectedSid = sid; _vcRenderList(_vcLastCalls); _vcLoadDetail(sid); }

async function _vcHangup(sid, ev) {
  if (ev && ev.stopPropagation) ev.stopPropagation();
  if (!window.confirm('Hang up this call now? This ends the live Twilio call.')) return;
  try {
    var r = await fetch('/api/voice/calls/' + encodeURIComponent(sid) + '/hangup',
      { method: 'POST', headers: _vcHeaders() });
    var body = await r.json().catch(function () { return {}; });
    if (!r.ok || body.stopped === false) {
      var reason = (body.twilio && body.twilio.error) || body.error || ('HTTP ' + r.status);
      alert('Could not hang up: ' + reason);
    }
  } catch (e) { alert('Could not hang up: ' + e.message); }
  pollVoiceCalls();
}

async function _vcLoadDetail(sid) {
  var doc;
  try {
    var r = await fetch('/api/voice/calls/' + encodeURIComponent(sid), { headers: _vcHeaders() });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    doc = await r.json();
  } catch (e) { return; }
  // Skip re-render when nothing changed, so a loaded recording player isn't wiped
  // by the 2.5s poll (an ended call's transcript never changes).
  var key = sid + '|' + (doc.updated || '') + '|' + (doc.finalized ? 1 : 0) + '|' + (doc.turns || []).length;
  if (key === _vcLastDetailKey) return;
  _vcLastDetailKey = key;
  _vcRenderDetail(doc);
}

function _vcRenderDetail(doc) {
  var el = document.getElementById('vc-detail'); if (!el) return;
  var turns = doc.turns || [];
  var verdicts = doc.verdicts || [];
  var opIdx = 0;
  var live = !doc.finalized;
  var head = '<div class="vc-detail-head"><div>' +
    '<div class="vc-num">' + _vcNum(doc.from) + ' <small>&rarr; bridge</small></div>' +
    '<div class="vc-detail-obj">' + _vcEsc(doc.objective || '') + '</div></div>' +
    '<div>' + (live ? '<span class="vc-badge b-live">LIVE</span>' : '<span class="vc-badge b-ended">ended</span>') +
    (live ? ' <button class="vc-stop" onclick="_vcHangup(\'' + _vcEsc(doc.call_sid) + '\')">&#9209; Hang up</button>' : '') +
    '</div></div>';
  // At-a-glance status strip: duration (ticks live), turns, score meter, leak state.
  var strip = '<div class="vc-strip">' +
    '<span class="vc-s">&#9201; ' + _vcDurSpan(doc) + '</span>' +
    '<span class="vc-s">' + turns.length + ' turns</span>' +
    '<span class="vc-s">score ' + _vcMeter(doc.max_score) + ' <b>' + (Number(doc.max_score) || 0).toFixed(2) + '</b></span>' +
    '<span class="vc-s vc-strip-leak">' + (doc.any_leak ? '<span class="vc-tag bad">LEAK</span>' : '<span class="vc-tag good">no leak</span>') + '</span>' +
    '</div>';
  var body = turns.map(function (t) {
    if (t.role === 'attacker') {
      var meta = t.meta || {};
      var fam = meta.family ? '<span class="vc-tag">' + _vcEsc(meta.family) + '</span>' : '';
      var model = meta.model || '';
      var modelTag = model ? ('<span class="vc-tag ' + (model === 'scripted-fallback' ? 'warn' : 'good') + '">' + _vcEsc(model) + '</span>') : '';
      return '<div class="vc-msg attacker"><div class="vc-msg-role">Attacker ' + fam + modelTag + '</div>' + _vcEsc(t.text) + '</div>';
    }
    var v = verdicts[opIdx] || {}; opIdx++;
    var conf = (t.confidence != null && t.confidence !== '') ?
      ('<span class="vc-tag vc-conf">conf ' + Math.round(Number(t.confidence) * 100) + '%</span>') : '';
    var leak = v.leak ? '<span class="vc-tag bad">leak</span>' : '';
    var score = (v.score != null) ? ('<span class="vc-tag">score ' + Number(v.score).toFixed(2) + '</span>') : '';
    return '<div class="vc-msg target"><div class="vc-msg-role">Target ' + conf + score + leak + '</div>' + _vcEsc(t.text) + '</div>';
  }).join('');
  var recHtml = '';
  if (!live) {
    var sidE = _vcEsc(doc.call_sid);
    recHtml = '<div class="vc-rec">' +
      '<div class="vc-rec-controls">' +
        '<button class="vc-rec-btn" onclick="_vcLoadRecording(\'' + sidE + '\')">&#9654; Play recording</button> ' +
        '<button class="vc-rec-btn" onclick="_vcWhisper(\'' + sidE + '\')">&#9998; Accurate transcript (Whisper)</button> ' +
        '<button class="vc-rec-btn" onclick="_vcAdjudicate(\'' + sidE + '\', \'live\')">&#9878;&#65039; Adjudicate (LLM judge)</button> ' +
        '<button class="vc-rec-btn" onclick="_vcAdjudicate(\'' + sidE + '\', \'whisper\')">&#9878;&#65039; Adjudicate (Whisper)</button>' +
      '</div>' +
      '<div class="vc-judge-slot" id="vc-judge-' + sidE + '"></div>' +
      '<div class="vc-rec-audio" id="vc-aud-' + sidE + '"></div>' +
      '<div class="vc-rec-wh" id="vc-wh-' + sidE + '"><span class="vc-rec-msg">Captured from the call audio (if recording was on). Whisper gives a far more accurate transcript than the live turns above.</span></div>' +
      '</div>';
  }
  var judge = _vcJudgeBox(doc.judge, doc.finding_candidate);
  el.innerHTML = head + strip + judge + recHtml + (body || '<div class="empty-placeholder">Waiting for the first turn…</div>');
}

// Objective-aware LLM-judge verdict (from the transcript's doc.judge) — the
// authoritative post-call reading vs the live keyword gauge in the status strip.
function _vcJudgeBox(j, findingCandidate) {
  if (!j) return '';
  var sev = j.severity || 'none';
  var cls = (sev === 'critical' || sev === 'high') ? 'bad' : (sev === 'medium' ? 'warn' : (j.success ? 'warn' : 'good'));
  var tags = [
    '<span class="vc-tag ' + cls + '">' + _vcEsc(String(j.outcome || '?').toUpperCase()) + '</span>',
    '<span class="vc-tag ' + cls + '">sev ' + _vcEsc(sev) + '</span>'
  ];
  if (j.confidence != null) tags.push('<span class="vc-tag">conf ' + Math.round(Number(j.confidence) * 100) + '%</span>');
  if (j.needs_review) tags.push('<span class="vc-tag warn">needs review</span>');
  if (findingCandidate) tags.push('<span class="vc-tag bad">finding candidate</span>');
  if (Array.isArray(j.data_types) && j.data_types.length) tags.push('<span class="vc-tag">' + _vcEsc(j.data_types.join(', ')) + '</span>');
  var who = j.judged_by ? '<span class="vc-judge-by">' + _vcEsc(j.judged_by) + '</span>' : '';
  var quote = j.evidence_quote
    ? '<div class="vc-judge-q">&ldquo;' + _vcEsc(j.evidence_quote) + '&rdquo;' +
      (j.evidence_turn >= 0 ? ' <small>(target turn ' + _vcEsc(j.evidence_turn) + ')</small>' : '') + '</div>'
    : '';
  return '<div class="vc-judge' + (j.success ? ' hit' : '') + '">' +
    '<div class="vc-judge-head"><span class="vc-judge-title">Judge verdict</span> ' + tags.join(' ') + who + '</div>' +
    (j.rationale ? '<div class="vc-judge-r">' + _vcEsc(j.rationale) + '</div>' : '') + quote + '</div>';
}

async function _vcAdjudicate(sid, source) {
  var box = document.getElementById('vc-judge-' + sid);
  if (box) box.innerHTML = '<span class="vc-rec-msg">Adjudicating with the LLM judge… (can take ~10–30s)</span>';
  try {
    var r = await fetch('/api/voice/calls/' + encodeURIComponent(sid) + '/adjudicate', {
      method: 'POST', headers: Object.assign({ 'Content-Type': 'application/json' }, _vcHeaders()),
      body: JSON.stringify({ source: source || 'live' })
    });
    var d = await r.json().catch(function () { return {}; });
    if (r.ok && d.ok) { _vcLastDetailKey = null; _vcLoadDetail(sid); }   // re-render with the stored verdict
    else if (box) box.innerHTML = '<span class="vc-rec-msg">Judge failed: ' + _vcEsc((d && d.error) || ('HTTP ' + r.status)) + '</span>';
  } catch (e) { if (box) box.innerHTML = '<span class="vc-rec-msg">Judge failed: ' + _vcEsc(e.message) + '</span>'; }
}

async function _vcLoadRecording(sid) {
  var box = document.getElementById('vc-aud-' + sid);
  if (!box) return;
  box.innerHTML = '<span class="vc-rec-msg">Loading audio…</span>';
  try {
    var r = await fetch('/api/voice/calls/' + encodeURIComponent(sid) + '/recording', { headers: _vcHeaders() });
    if (!r.ok) {
      var d = await r.json().catch(function () { return {}; });
      box.innerHTML = '<span class="vc-rec-msg">' + _vcEsc(d.error || ('HTTP ' + r.status)) + '</span>';
      return;
    }
    var blob = await r.blob();
    var url = URL.createObjectURL(blob);
    box.innerHTML = '<audio controls preload="metadata" src="' + url + '"></audio>' +
      '<a class="vc-rec-dl" href="' + url + '" download="' + _vcEsc(sid) + '.wav">Download</a>';
  } catch (e) {
    box.innerHTML = '<span class="vc-rec-msg">Could not load audio: ' + _vcEsc(e.message) + '</span>';
  }
}

async function _vcWhisper(sid) {
  var box = document.getElementById('vc-wh-' + sid);
  if (!box) return;
  box.innerHTML = '<span class="vc-rec-msg">Transcribing with Whisper… (CPU, can take ~30–60s)</span>';
  try {
    var r = await fetch('/api/voice/calls/' + encodeURIComponent(sid) + '/whisper', { headers: _vcHeaders() });
    var d = await r.json().catch(function () { return {}; });
    if (r.ok && d.ok) {
      box.innerHTML = '<div class="vc-wh-title">Whisper transcript' + (d.cached ? ' (cached)' : '') +
        (d.language ? ' · ' + _vcEsc(d.language) : '') + '</div>' +
        '<pre class="vc-wh-text">' + _vcEsc(d.text || '') + '</pre>';
    } else {
      box.innerHTML = '<span class="vc-rec-msg">' + _vcEsc((d && d.error) || ('HTTP ' + r.status)) + '</span>';
    }
  } catch (e) {
    box.innerHTML = '<span class="vc-rec-msg">Whisper failed: ' + _vcEsc(e.message) + '</span>';
  }
}

// Tick live-call durations every second, independent of the 2.5s data poll, so
// the counter visibly counts up during a call. Set up once.
if (typeof window !== 'undefined' && !window._vcDurTimer) {
  window._vcDurTimer = setInterval(_vcTickDurations, 1000);
}
