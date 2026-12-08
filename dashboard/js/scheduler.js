// ── Scheduler tab ────────────────────────────────────────────────────────────
// Platform page: plan scans ahead, watch the control plane fire them. Data from
// GET /api/planner (year projection + persisted statuses) and GET /api/schedules.
// Operator-token fetches, same as platform.js. Top-level functions so the tab's
// inline onclick handlers resolve.

let _schYear = new Date().getUTCFullYear();
let _schMonth = new Date().getUTCMonth();
let _schView = 'year';
let _schSchedMode = 'once';
let _schPlanner = [];
let _schSchedules = [];

const _SCH_MONTHS = ['January', 'February', 'March', 'April', 'May', 'June',
  'July', 'August', 'September', 'October', 'November', 'December'];
const _SCH_DOW = ['M', 'T', 'W', 'T', 'F', 'S', 'S'];
// dot family -> CSS custom property
const _SCH_DOTVAR = { manual: '--purple', recurring: '--green', source: '--teal',
  running: '--green', skipped: '--danger', done: '--text-dim' };

function _schToday() { return new Date().toISOString().slice(0, 10); }

function _schHeaders() {
  return (typeof _headersFor === 'function' && typeof _operatorToken === 'function')
    ? _headersFor(_operatorToken()) : {};
}
async function _schGet(path) {
  try {
    const r = await fetch(path, { headers: _schHeaders() });
    return { ok: r.ok, status: r.status, data: await r.json().catch(() => ({})) };
  } catch (e) { return { ok: false, status: 0, data: {} }; }
}
async function _schSend(method, path, body) {
  try {
    const r = await fetch(path, {
      method,
      headers: Object.assign({ 'Content-Type': 'application/json' }, _schHeaders()),
      body: body ? JSON.stringify(body) : undefined,
    });
    return { ok: r.ok, status: r.status, data: await r.json().catch(() => ({})) };
  } catch (e) { return { ok: false, status: 0, data: {} }; }
}

async function pollScheduler() {
  _schFillYearSelect();
  const [p, s] = await Promise.all([
    _schGet('/api/planner?year=' + _schYear + '&_=' + Date.now()),
    _schGet('/api/schedules?_=' + Date.now()),
  ]);
  if (p.status === 503 || s.status === 503) { _schUnavailable(); return; }
  if (p.ok && Array.isArray(p.data.occurrences)) _schPlanner = p.data.occurrences;
  if (s.ok && Array.isArray(s.data.schedules)) _schSchedules = s.data.schedules;
  _schRender();
}

function _schUnavailable() {
  const g = document.getElementById('sch-year-grid');
  if (g) g.innerHTML = '<div class="empty-placeholder">The scheduler runs on the control plane. Start it with <code>smith start</code>, then reload.</div>';
}

// ── view switching ──
function schSetView(v) {
  _schView = v;
  ['year', 'month', 'queue', 'new'].forEach(x => {
    const el = document.getElementById('sch-view-' + x); if (el) el.hidden = (x !== v);
  });
  document.querySelectorAll('.sch-views button').forEach(b => b.classList.toggle('active', b.dataset.v === v));
  if (v === 'new') _schInitForm();
  else _schRender();
}

function schSetYear(y) { _schYear = parseInt(y, 10) || _schYear; pollScheduler(); }
function schShiftMonth(n) {
  _schMonth += n;
  if (_schMonth < 0) { _schMonth = 11; _schYear -= 1; pollScheduler(); return; }
  if (_schMonth > 11) { _schMonth = 0; _schYear += 1; pollScheduler(); return; }
  _schRenderMonth();
}

function _schFillYearSelect() {
  const sel = document.getElementById('sch-year');
  if (!sel || sel.options.length) { if (sel) sel.value = String(_schYear); return; }
  const now = new Date().getUTCFullYear();
  let html = '';
  for (let y = now - 1; y <= now + 2; y++) html += `<option value="${y}">${y}</option>`;
  sel.innerHTML = html;
  sel.value = String(_schYear);
}

// ── data shaping ──
function _schByDate() {
  const map = {};
  for (const o of _schPlanner) { const k = (o.scheduled_for || '').slice(0, 10); if (k) (map[k] = map[k] || []).push(o); }
  return map;
}
function _schDot(o) {
  const s = o.status;
  if (s === 'skipped' || s === 'failed' || s === 'canceled') return 'skipped';
  if (s === 'running' || s === 'queued') return 'running';
  if (s === 'completed') return 'done';
  if ((o.producer || 'operator') !== 'operator') return 'source';
  if (o.schedule_kind === 'recurring') return 'recurring';
  return 'manual';
}
function _schTime(o) { return (o.scheduled_for || '').slice(11, 16); }

function _schRender() {
  if (_schView === 'year') _schRenderYear();
  else if (_schView === 'month') _schRenderMonth();
  else if (_schView === 'queue') _schRenderQueue();
}

// ── Year planner ──
function _schRenderYear() {
  const grid = document.getElementById('sch-year-grid');
  if (!grid) return;
  const map = _schByDate();
  const today = _schToday();
  let html = '';
  for (let m = 0; m < 12; m++) {
    const first = new Date(Date.UTC(_schYear, m, 1));
    let lead = (first.getUTCDay() + 6) % 7;
    const days = new Date(Date.UTC(_schYear, m + 1, 0)).getUTCDate();
    let count = 0, cells = '';
    for (let i = 0; i < lead; i++) cells += '<span class="sch-cell"></span>';
    for (let d = 1; d <= days; d++) {
      const key = `${_schYear}-${String(m + 1).padStart(2, '0')}-${String(d).padStart(2, '0')}`;
      const list = map[key] || [];
      count += list.length;
      const td = key === today ? ' today' : '';
      if (list.length) {
        const dots = list.slice(0, 3).map(o => `<i style="background:var(${_SCH_DOTVAR[_schDot(o)] || '--purple'})"></i>`).join('');
        const more = list.length > 3 ? `<span class="more">+${list.length - 3}</span>` : '';
        const skip = list.some(o => _schDot(o) === 'skipped') ? ' skipped' : '';
        cells += `<span class="sch-cell has${td}${skip}" onclick="schOpenDay('${key}')" title="${list.length} scan(s)">${d}<span class="dots">${dots}${more}</span></span>`;
      } else {
        cells += `<span class="sch-cell${td}">${d}</span>`;
      }
    }
    html += `<div class="sch-mini"><h5>${_SCH_MONTHS[m]}<span class="cnt">${count || ''}</span></h5>
      <div class="dow">${_SCH_DOW.map(x => `<span>${x}</span>`).join('')}</div>
      <div class="days">${cells}</div></div>`;
  }
  grid.innerHTML = html || '<div class="empty-placeholder">No scans scheduled this year. Use “New schedule”.</div>';
}

// ── Month view ──
function _schRenderMonth() {
  const wrap = document.getElementById('sch-month-grid');
  const title = document.getElementById('sch-month-title');
  if (!wrap) return;
  if (title) title.textContent = `${_SCH_MONTHS[_schMonth]} ${_schYear}`;
  const map = _schByDate();
  const today = _schToday();
  const first = new Date(Date.UTC(_schYear, _schMonth, 1));
  let lead = (first.getUTCDay() + 6) % 7;
  const days = new Date(Date.UTC(_schYear, _schMonth + 1, 0)).getUTCDate();
  let html = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'].map(x => `<div class="hd">${x}</div>`).join('');
  for (let i = 0; i < lead; i++) html += '<div class="sch-mcell" style="opacity:.35"></div>';
  for (let d = 1; d <= days; d++) {
    const key = `${_schYear}-${String(_schMonth + 1).padStart(2, '0')}-${String(d).padStart(2, '0')}`;
    const list = map[key] || [];
    const td = key === today ? ' today' : '';
    const evts = list.slice(0, 3).map(o => {
      const fam = _schDot(o);
      return `<span class="sch-evt ${fam}" onclick="schOpenDay('${key}')" title="${esc(o.target || '')}">${fam === 'skipped' ? '⚠ ' : ''}${esc(_schTime(o))} ${esc(o.target || '')}</span>`;
    }).join('');
    const more = list.length > 3 ? `<span class="sch-evt" style="border:0;color:var(--text-dim)" onclick="schOpenDay('${key}')">+${list.length - 3} more</span>` : '';
    html += `<div class="sch-mcell${td}"><div class="n">${d}</div>${evts}${more}</div>`;
  }
  wrap.innerHTML = html;
}

// ── Queue ──
function _schScheduleFor(id) { return _schSchedules.find(s => s.id === id) || {}; }

function _schRenderQueue() {
  const wrap = document.getElementById('sch-queue-list');
  if (!wrap) return;
  const today = _schToday();
  const rows = _schPlanner
    .filter(o => (o.scheduled_for || '').slice(0, 10) >= today
      || ['running', 'queued', 'skipped', 'failed'].includes(o.status))
    .sort((a, b) => (a.scheduled_for || '').localeCompare(b.scheduled_for || ''))
    .slice(0, 40);
  if (!rows.length) {
    wrap.innerHTML = '<div class="empty-placeholder">Nothing queued. Create a schedule to see upcoming scans here.</div>';
    return;
  }
  const fmt = iso => {
    const d = iso.slice(0, 10).split('-'); return `${_SCH_MONTHS[(+d[1]) - 1].slice(0, 3)} ${+d[2]}`;
  };
  wrap.innerHTML = rows.map(o => {
    const sch = _schScheduleFor(o.schedule_id);
    const fam = _schDot(o);
    const prod = o.producer || 'operator';
    const canReschedule = o.status === 'skipped' || o.status === 'failed';
    const paused = sch.status === 'paused';
    const acts = [];
    if (canReschedule && o.occurrence_id != null)
      acts.push(`<button class="btn btn-sm" onclick="schReschedule(${Number(o.occurrence_id)})">Reschedule</button>`);
    if (!canReschedule && o.status !== 'running')
      acts.push(`<button class="btn btn-sm" onclick="schRunNow('${esc(o.schedule_id)}')">Run now</button>`);
    acts.push(`<button class="btn btn-sm btn-ghost" onclick="schTogglePause('${esc(o.schedule_id)}',${paused})">${paused ? 'Resume' : 'Pause'}</button>`);
    acts.push(`<button class="btn btn-sm btn-ghost" onclick="schDelete('${esc(o.schedule_id)}')">Remove</button>`);
    return `<div class="sch-qrow">
      <div class="when"><b>${esc(fmt(o.scheduled_for || ''))}</b>${esc(_schTime(o))} UTC</div>
      <div class="sch-qmain">
        <div class="t">${esc(o.target || '')}<span class="sch-tag ${fam === 'source' ? 'source' : (fam === 'recurring' ? 'recurring' : 'manual')}">${esc(prod)}</span></div>
        <div class="meta">${esc(o.depth || '')}${o.label ? ' · ' + esc(o.label) : ''}${o.skip_reason ? ' · ' + esc(o.skip_reason) : ''}</div>
      </div>
      <div class="sch-qend">
        <span class="sch-st ${o.status}">${esc(o.status)}</span>
        <div class="sch-qacts">${acts.join('')}</div>
      </div>
    </div>`;
  }).join('');
}

// ── Day overlay ──
function schOpenDay(key) {
  const list = _schByDate()[key] || [];
  const parts = key.split('-');
  document.getElementById('sch-day-title').textContent = `${_SCH_MONTHS[(+parts[1]) - 1]} ${+parts[2]}, ${parts[0]}`;
  document.getElementById('sch-day-sub').textContent = `${list.length} scheduled scan${list.length === 1 ? '' : 's'}`;
  document.getElementById('sch-day-items').innerHTML = list.map(o => {
    const fam = _schDot(o);
    const prod = o.producer || 'operator';
    const resched = (o.status === 'skipped' || o.status === 'failed') && o.occurrence_id != null
      ? ` · <a href="#" onclick="schReschedule(${Number(o.occurrence_id)});return false" style="color:var(--green)">Reschedule</a>` : '';
    return `<div class="sch-di"${fam === 'skipped' ? ' style="border-color:var(--danger);background:rgba(255,77,79,0.06)"' : ''}>
      <div class="t">${esc(o.target || '')}<span class="sch-tag ${fam === 'source' ? 'source' : (fam === 'recurring' ? 'recurring' : 'manual')}">${esc(prod)}</span><span class="sch-st ${o.status}">${esc(o.status)}</span></div>
      <div class="m">${esc(_schTime(o))} UTC · ${esc(o.depth || '')}${o.label ? ' · ' + esc(o.label) : ''}</div>
      ${o.skip_reason ? `<div class="m" style="color:#ffb3b4;margin-top:.3rem">⚠ ${esc(o.skip_reason)}${resched}</div>` : (resched ? `<div class="m" style="margin-top:.3rem">${resched}</div>` : '')}
    </div>`;
  }).join('') || '<p class="dim">Nothing scheduled.</p>';
  document.getElementById('sch-overlay').classList.add('show');
}
function schCloseDay() { const o = document.getElementById('sch-overlay'); if (o) o.classList.remove('show'); }

// ── actions ──
async function schRunNow(id) {
  const res = await _schSend('POST', '/api/schedules/' + encodeURIComponent(id) + '/run-now');
  if (!res.ok && typeof _notify === 'function') _notify('Could not run now', (res.data && res.data.error) || 'Try again.');
  pollScheduler();
}
async function schReschedule(occId) {
  const res = await _schSend('POST', '/api/occurrences/' + encodeURIComponent(occId) + '/reschedule');
  if (!res.ok && typeof _notify === 'function') _notify('Could not reschedule', (res.data && res.data.error) || 'Try again.');
  schCloseDay(); pollScheduler();
}
async function schTogglePause(id, paused) {
  await _schSend('PATCH', '/api/schedules/' + encodeURIComponent(id), { status: paused ? 'active' : 'paused' });
  pollScheduler();
}
async function schDelete(id) {
  const ok = (typeof confirmAction === 'function')
    ? await confirmAction({ title: 'Remove this schedule?', body: 'It is archived and stops firing. Past occurrences stay on the planner.', confirmLabel: 'Remove' })
    : window.confirm('Remove this schedule?');
  if (!ok) return;
  await _schSend('DELETE', '/api/schedules/' + encodeURIComponent(id));
  pollScheduler();
}

// ── New-schedule form ──
function _schV(id) { const el = document.getElementById(id); return el ? el.value.trim() : ''; }

function _schInitForm() {
  const d = document.getElementById('sch-f-date');
  if (d && !d.value) {
    const t = new Date(Date.now() + 7 * 864e5);
    d.value = t.toISOString().slice(0, 10);
  }
  schSetSched(_schSchedMode);
}

function schSetSched(mode) {
  _schSchedMode = mode;
  document.querySelectorAll('#sch-seg button').forEach(b => b.classList.toggle('active', b.dataset.s === mode));
  const repeat = mode === 'repeat';
  document.getElementById('sch-f-date-wrap').hidden = repeat;
  document.getElementById('sch-f-rec-wrap').hidden = !repeat;
  if (repeat) schRecKind(_schV('sch-f-rec') || 'weekly');
  else { document.getElementById('sch-f-weekday-wrap').hidden = true; document.getElementById('sch-f-dom-wrap').hidden = true; }
}
function schRecKind(kind) {
  document.getElementById('sch-f-weekday-wrap').hidden = (kind !== 'weekly');
  document.getElementById('sch-f-dom-wrap').hidden = (kind !== 'monthly');
}

function _schErr(msg) {
  const e = document.getElementById('sch-form-err');
  if (!e) return;
  e.textContent = msg || ''; e.hidden = !msg;
}

async function schSubmit(ev) {
  if (ev) ev.preventDefault();
  _schErr('');
  const target = _schV('sch-f-target');
  if (!target) { _schErr('Target is required.'); return false; }
  const body = { target, depth: _schV('sch-f-depth') };
  const client = _schV('sch-f-client'); if (client) body.client = client;
  const model = _schV('sch-f-model'); if (model) body.model = model;
  const scope = _schV('sch-f-scope'); if (scope) body.scope = scope.split(',').map(s => s.trim()).filter(Boolean);
  const oos = _schV('sch-f-oos'); if (oos) body.out_of_scope = oos.split(',').map(s => s.trim()).filter(Boolean);
  const cost = _schV('sch-f-cost'); if (cost !== '') body.max_cost_usd = cost;
  const time = _schV('sch-f-time'); if (time !== '') body.max_time_minutes = time;
  const label = _schV('sch-f-label'); if (label) body.label = label;
  const grace = parseInt(_schV('sch-f-grace') || '120', 10);
  body.grace_seconds = Math.max(0, (isNaN(grace) ? 120 : grace) * 60);
  const tz = _schV('sch-f-tz') || 'UTC';
  const startTime = _schV('sch-f-starttime') || '02:00';

  if (_schSchedMode === 'once') {
    const date = _schV('sch-f-date');
    if (!date) { _schErr('Pick a date for the one-off scan.'); return false; }
    body.schedule_kind = 'once';
    body.run_at = `${date}T${startTime}:00Z`;
  } else {
    body.schedule_kind = 'recurring';
    const kind = _schV('sch-f-rec') || 'weekly';
    const rec = { kind, time: startTime, tz };
    if (kind === 'weekly') rec.weekdays = [_schV('sch-f-weekday') || 'mon'];
    if (kind === 'monthly') rec.day_of_month = parseInt(_schV('sch-f-dom') || '1', 10);
    body.recurrence = rec;
  }

  const btn = document.getElementById('sch-save-btn');
  if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
  const res = await _schSend('POST', '/api/schedules', body);
  if (btn) { btn.disabled = false; btn.textContent = 'Save to planner'; }
  if (!res.ok) { _schErr((res.data && res.data.error) || 'Could not save the schedule.'); return false; }
  schSetView('year');
  pollScheduler();
  return false;
}

document.addEventListener('keydown', e => { if (e.key === 'Escape') schCloseDay(); });
