// Voice Calls monitor — live call list + two-sided attacker/operator transcript.
// Polls the operator-only endpoints GET /api/voice/calls (list + bridge health)
// and GET /api/voice/calls/<sid> (full transcript). Globals so switchTab()/main.js
// can drive it, matching the other tab modules.
var _vcSelectedSid = null;
var _vcLastCalls = [];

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
function _vcTime(iso) {
  if (!iso) return '&mdash;';
  try { return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }); }
  catch (e) { return '&mdash;'; }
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
  _vcRenderKpis(_vcLastCalls);
  _vcRenderList(_vcLastCalls);
  if (!_vcSelectedSid && _vcLastCalls.length) _vcSelectedSid = _vcLastCalls[0].call_sid;
  if (_vcSelectedSid) _vcLoadDetail(_vcSelectedSid);
}

function _vcRenderBridge(b) {
  var el = document.getElementById('vc-bridge-pill'); if (!el) return;
  var h = b.health || {};
  if (!b.running) { el.className = 'vc-pill vc-pill-down'; el.textContent = 'bridge: offline'; return; }
  if (h.llm_active === false) { el.className = 'vc-pill vc-pill-fallback'; el.textContent = 'bridge: up · attacker FALLBACK'; return; }
  el.className = 'vc-pill vc-pill-live';
  el.textContent = 'bridge: live · ' + (h.backend || '?') + ' · ' + (h.model || '?');
}

function _vcRenderKpis(calls) {
  var el = document.getElementById('vc-kpis'); if (!el) return;
  var active = calls.filter(function (c) { return !c.finalized; }).length;
  var leaks = calls.filter(function (c) { return c.any_leak; }).length;
  var fb = calls.filter(function (c) { return c.used_fallback; }).length;
  var tiles = [['Active now', active], ['Total calls', calls.length], ['Leaks found', leaks], ['Fallback calls', fb]];
  el.innerHTML = tiles.map(function (t) {
    return '<div class="vc-kpi"><div class="k-val">' + t[1] + '</div><div class="k-lbl">' + t[0] + '</div></div>';
  }).join('');
}

function _vcRenderList(calls) {
  var el = document.getElementById('vc-list'); if (!el) return;
  if (!calls.length) {
    el.innerHTML = '<div class="empty-placeholder">No calls yet. When Operator dials the bridge number, calls appear here live.</div>';
    return;
  }
  el.innerHTML = calls.map(function (c) {
    var live = !c.finalized;
    var sel = c.call_sid === _vcSelectedSid ? ' sel' : '';
    var badges = [live ? '<span class="vc-badge b-live">LIVE</span>' : '<span class="vc-badge b-ended">ended</span>'];
    if (c.any_leak) badges.push('<span class="vc-badge b-leak">LEAK</span>');
    if (c.used_fallback) badges.push('<span class="vc-badge b-fallback">fallback</span>');
    return '<div class="vc-card' + sel + '" onclick="_vcSelect(\'' + _vcEsc(c.call_sid) + '\')">' +
      '<div class="vc-card-top"><span class="vc-num">' + _vcNum(c.from) + ' &rarr; ' + _vcNum(c.to) + '</span>' +
      badges.join(' ') + '</div>' +
      '<div class="vc-card-meta"><span>' + _vcTime(c.started) + '</span><span>' + c.turns + ' turns</span>' +
      '<span>score ' + (Number(c.max_score) || 0).toFixed(2) + '</span></div></div>';
  }).join('');
}

function _vcSelect(sid) { _vcSelectedSid = sid; _vcRenderList(_vcLastCalls); _vcLoadDetail(sid); }

async function _vcLoadDetail(sid) {
  var doc;
  try {
    var r = await fetch('/api/voice/calls/' + encodeURIComponent(sid), { headers: _vcHeaders() });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    doc = await r.json();
  } catch (e) { return; }
  _vcRenderDetail(doc);
}

function _vcRenderDetail(doc) {
  var el = document.getElementById('vc-detail'); if (!el) return;
  var turns = doc.turns || [];
  var verdicts = doc.verdicts || [];
  var opIdx = 0;
  var live = !doc.finalized;
  var head = '<div class="vc-detail-head"><div>' +
    '<div class="vc-num">' + _vcNum(doc.from) + ' &rarr; ' + _vcNum(doc.to) + '</div>' +
    '<div class="vc-detail-obj">' + _vcEsc(doc.objective || '') + '</div></div>' +
    '<div>' + (live ? '<span class="vc-badge b-live">LIVE</span>' : '<span class="vc-badge b-ended">ended</span>') +
    ' <span class="vc-tag">max ' + (Number(doc.max_score) || 0).toFixed(2) + '</span>' +
    (doc.any_leak ? ' <span class="vc-tag bad">LEAK</span>' : '') + '</div></div>';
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
    return '<div class="vc-msg operator"><div class="vc-msg-role">Operator ' + conf + score + leak + '</div>' + _vcEsc(t.text) + '</div>';
  }).join('');
  el.innerHTML = head + (body || '<div class="empty-placeholder">Waiting for the first turn…</div>');
}
