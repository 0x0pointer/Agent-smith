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
let _schProposals = [];
let _schAgents = null;        // cached GET /api/agents (platform + model choices)
let _schDurEst = null;        // cached GET /api/scan-duration-estimates (per-depth day span)
let _schCap = null;           // max parallel scans/day — drives the calendar capacity colouring
let _schSources = null;       // cached GET /api/sources (knowledge vaults)
let _schEditId = null;        // when set, the form edits this schedule (PATCH) instead of creating
let _schEditReturn = 'year';  // view to return to after an edit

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
  const [p, s, pr] = await Promise.all([
    _schGet('/api/planner?year=' + _schYear + '&_=' + Date.now()),
    _schGet('/api/schedules?_=' + Date.now()),
    _schGet('/api/proposals?_=' + Date.now()),
  ]);
  if (p.status === 503 || s.status === 503) { _schUnavailable(); return; }
  if (p.ok && Array.isArray(p.data.occurrences)) _schPlanner = p.data.occurrences;
  if (s.ok && Array.isArray(s.data.schedules)) _schSchedules = s.data.schedules;
  if (pr.ok && Array.isArray(pr.data.proposals)) _schProposals = pr.data.proposals;
  // The per-day capacity cap drives the calendar colouring; refresh it each poll so a
  // Settings change to "Max parallel scans" recolours the planner on the next tick.
  const e = await _schGet('/api/scan-duration-estimates?_=' + Date.now());
  if (e.ok && e.data) { _schDurEst = e.data; _schCap = e.data.max_parallel_scans || null; }
  _schUpdateCapLegend();
  _schUpdatePropBadge();
  _schRender();
}

function _schUpdatePropBadge() {
  const b = document.getElementById('sch-prop-badge');
  if (!b) return;
  b.textContent = String(_schProposals.length);
  b.hidden = _schProposals.length === 0;
}

// Name the cap in the capacity legend so "Room"/"Full" is unambiguous.
function _schUpdateCapLegend() {
  const cap = _schCap;
  const y = document.getElementById('sch-cap-ok-lbl');
  if (y) y.textContent = cap ? `Room (max ${cap}/day)` : 'Room';
  const m = document.getElementById('sch-cap-ok-lbl-m');
  if (m) m.textContent = cap ? `Room for another (max ${cap}/day)` : 'Room for another scan';
}

function _schUnavailable() {
  const g = document.getElementById('sch-year-grid');
  if (g) g.innerHTML = '<div class="empty-placeholder">The scheduler runs on the control plane. Start it with <code>smith start</code>, then reload.</div>';
}

// ── view switching ──
function schSetView(v) {
  _schView = v;
  ['year', 'month', 'queue', 'proposals', 'new'].forEach(x => {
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
function _schEstDays(o) { const n = parseInt(o && o.est_days, 10); return n > 0 ? n : 1; }
function _schSpanLabel(o) { const n = _schEstDays(o); return n > 1 ? ` · ~${n}d` : ''; }
// A scan occupies a capacity slot only while it is planned/live — a done/skipped/
// failed occurrence no longer competes for a slot, so it must not paint a day full.
const _SCH_OCCUPY = { scheduled: 1, running: 1, queued: 1 };
function _schOcc(o) { return !!_SCH_OCCUPY[o && o.status]; }
// Continuation days: for a scan spanning N>1 days, the days AFTER its start that it
// still occupies. Keyed by YYYY-MM-DD → count of scans running through that day (that
// did not start there). Only occupying scans count. Drives the "running through"
// marking so a scan's WHOLE span is visible, not just day one.
function _schContByDate() {
  const cont = {};
  for (const o of _schPlanner) {
    if (!_schOcc(o)) continue;
    const n = _schEstDays(o);
    if (n <= 1) continue;
    const start = (o.scheduled_for || '').slice(0, 10);
    if (!start) continue;
    const base = new Date(start + 'T00:00:00Z');
    for (let i = 1; i < n; i++) {
      const d = new Date(base.getTime() + i * 86400000).toISOString().slice(0, 10);
      cont[d] = (cont[d] || 0) + 1;
    }
  }
  return cont;
}
// Total scans occupying each day (starts + continuations), for capacity colouring.
function _schDayLoad() {
  const load = {};
  const starts = _schByDate();
  for (const k in starts) load[k] = starts[k].filter(_schOcc).length;
  const cont = _schContByDate();
  for (const k in cont) load[k] = (load[k] || 0) + cont[k];
  return load;
}
// Capacity class for a day, by how full it is against Max parallel scans:
//   ''         empty — trivially free, no tint
//   cap-ok     one scan, room to spare → green
//   cap-warn   more than one but under the cap, filling up → amber
//   cap-full   at the cap → red
// Falls back to 'cap-ok' when the cap isn't known yet so an occupied day shows.
function _schCapClass(load) {
  if (!load) return '';
  const cap = _schCap;
  if (!cap || cap <= 0) return 'cap-ok';
  if (load >= cap) return 'cap-full';
  if (load > 1) return 'cap-warn';
  return 'cap-ok';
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
  else if (_schView === 'proposals') _schRenderProposals();
}

// ── Year planner ──
function _schRenderYear() {
  const grid = document.getElementById('sch-year-grid');
  if (!grid) return;
  const map = _schByDate();
  const cont = _schContByDate();
  const load = _schDayLoad();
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
      const contN = cont[key] || 0;
      const occ = load[key] || 0;
      const cap = _schCapClass(occ);
      const capTip = (occ && _schCap) ? ` — ${occ}/${_schCap} slots used${occ >= _schCap ? ' (full)' : ''}` : '';
      if (list.length) {
        const dots = list.slice(0, 3).map(o => `<i style="background:var(${_SCH_DOTVAR[_schDot(o)] || '--purple'})"></i>`).join('');
        const more = list.length > 3 ? `<span class="more">+${list.length - 3}</span>` : '';
        const skip = list.some(o => _schDot(o) === 'skipped') ? ' skipped' : '';
        const tip = (contN ? `${list.length} start(s), ${contN} running through` : `${list.length} scan(s)`) + capTip;
        cells += `<span class="sch-cell has ${cap}${td}${skip}" onclick="schOpenDay('${key}')" title="${tip}">${d}<span class="dots">${dots}${more}</span></span>`;
      } else if (contN) {
        // No scan starts here, but a multi-day scan is still running through it.
        cells += `<span class="sch-cell cont ${cap}${td}" onclick="schOpenDay('${key}')" title="${contN} scan(s) running through (started earlier)${capTip}">${d}<span class="runbar"></span></span>`;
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
  const cont = _schContByDate();
  const load = _schDayLoad();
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
      const sl = _schSpanLabel(o);
      return `<span class="sch-evt ${fam}" onclick="schOpenDay('${key}')" title="${esc(o.target || '')}${_schEstDays(o) > 1 ? ' · ~' + _schEstDays(o) + ' days' : ''}">${fam === 'skipped' ? '⚠ ' : ''}${esc(_schTime(o))} ${esc(o.target || '')}${sl}</span>`;
    }).join('');
    const more = list.length > 3 ? `<span class="sch-evt" style="border:0;color:var(--text-dim)" onclick="schOpenDay('${key}')">+${list.length - 3} more</span>` : '';
    const contN = cont[key] || 0;
    const contChip = (contN && !list.length)
      ? `<span class="sch-evt cont" onclick="schOpenDay('${key}')" title="${contN} scan(s) running through (started earlier)">⋯ ${contN} running</span>`
      : '';
    const occ = load[key] || 0;
    const cap = _schCapClass(occ);
    const capTag = (occ && _schCap)
      ? `<span class="sch-evt" style="border:0;color:var(--text-dim);font-size:var(--fs-2xs)">${occ}/${_schCap}${occ >= _schCap ? ' full' : ' used'}</span>`
      : '';
    html += `<div class="sch-mcell ${cap}${td}"><div class="n">${d}</div>${evts}${more}${contChip}${capTag}</div>`;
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
      acts.push(`<button class="btn btn-sm btn-secondary" onclick="schReschedule(${Number(o.occurrence_id)})">Reschedule</button>`);
    if (!canReschedule && o.status !== 'running')
      acts.push(`<button class="btn btn-sm btn-secondary" onclick="schRunNow('${esc(o.schedule_id)}')">Run now</button>`);
    acts.push(`<button class="btn btn-sm btn-secondary" onclick="schTogglePause('${esc(o.schedule_id)}',${paused})">${paused ? 'Resume' : 'Pause'}</button>`);
    acts.push(`<button class="btn btn-sm btn-secondary" onclick="schEditSchedule('${esc(o.schedule_id)}')">Edit</button>`);
    acts.push(`<button class="btn btn-sm btn-danger" onclick="schDelete('${esc(o.schedule_id)}')">Remove</button>`);
    return `<div class="sch-qrow">
      <div class="when"><b>${esc(fmt(o.scheduled_for || ''))}</b>${esc(_schTime(o))} UTC</div>
      <div class="sch-qmain">
        <div class="t">${esc(o.target || '')}<span class="sch-tag ${fam === 'source' ? 'source' : (fam === 'recurring' ? 'recurring' : 'manual')}">${esc(prod)}</span></div>
        <div class="meta">${esc(o.depth || '')}${_schSpanLabel(o)}${o.label ? ' · ' + esc(o.label) : ''}${o.skip_reason ? ' · ' + esc(o.skip_reason) : ''}</div>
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
    const acts = [];
    if ((o.status === 'skipped' || o.status === 'failed') && o.occurrence_id != null)
      acts.push(`<button class="btn btn-sm btn-secondary" onclick="schReschedule(${Number(o.occurrence_id)})">Reschedule</button>`);
    acts.push(`<button class="btn btn-sm btn-secondary" onclick="schEditSchedule('${esc(o.schedule_id)}')">Edit / move</button>`);
    acts.push(`<button class="btn btn-sm btn-danger" onclick="schDelete('${esc(o.schedule_id)}')">Remove</button>`);
    return `<div class="sch-di"${fam === 'skipped' ? ' style="border-color:var(--danger);background:rgba(255,77,79,0.06)"' : ''}>
      <div class="t">${esc(o.target || '')}<span class="sch-tag ${fam === 'source' ? 'source' : (fam === 'recurring' ? 'recurring' : 'manual')}">${esc(prod)}</span><span class="sch-st ${o.status}">${esc(o.status)}</span></div>
      <div class="m">${esc(_schTime(o))} UTC · ${esc(o.depth || '')}${_schSpanLabel(o)}${o.label ? ' · ' + esc(o.label) : ''}</div>
      ${o.skip_reason ? `<div class="m" style="color:#ffb3b4;margin-top:.3rem">⚠ ${esc(o.skip_reason)}</div>` : ''}
      <div class="sch-qacts" style="margin-top:.5rem">${acts.join('')}</div>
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
  schCloseDay();
  pollScheduler();
}

// ── Proposals (Source / automated producers) ──
function _schWhen(o) {
  if ((o.schedule_kind || 'once') === 'recurring') {
    const r = o.recurrence || {};
    const k = r.kind || 'weekly';
    const t = r.time ? ' ' + r.time : '';
    if (k === 'weekly') return `Weekly · ${(r.weekdays && r.weekdays[0]) || 'mon'}${t}`;
    if (k === 'monthly') return `Monthly · day ${r.day_of_month || 1}${t}`;
    if (k === 'daily') return `Daily${t}`;
    return `${k}${t}`;
  }
  const ra = o.run_at || '';
  if (ra.length >= 16) {
    const d = ra.slice(0, 10).split('-');
    return `${_SCH_MONTHS[(+d[1]) - 1].slice(0, 3)} ${+d[2]} · ${ra.slice(11, 16)} UTC`;
  }
  return 'one-off';
}

function _schRenderProposals() {
  const wrap = document.getElementById('sch-prop-list');
  if (!wrap) return;
  if (!_schProposals.length) {
    wrap.innerHTML = '<div class="empty-placeholder">No proposals waiting. Source &amp; CI producers can propose scans here for your review.</div>';
    return;
  }
  wrap.innerHTML = _schProposals.map(o => {
    const id = esc(o.id);
    return `<div class="sch-qrow">
      <div class="when"><b>${esc(_schWhen(o))}</b></div>
      <div class="sch-qmain">
        <div class="t">${esc(o.target || '')}<span class="sch-tag source">${esc(o.producer || 'producer')}</span></div>
        <div class="meta">${esc(o.depth || '')}${o.model ? ' · ' + esc(o.model) : ''}${o.label ? ' · ' + esc(o.label) : ''}${o.reason ? ' · “' + esc(o.reason) + '”' : ''}</div>
      </div>
      <div class="sch-qend">
        <span class="sch-st proposed">proposed</span>
        <div class="sch-qacts">
          <button class="btn btn-sm btn-primary" onclick="schAcceptProposal('${id}')">Accept</button>
          <button class="btn btn-sm btn-secondary" onclick="schEditProposal('${id}')">Edit</button>
          <button class="btn btn-sm btn-danger" onclick="schDelete('${id}')">Remove</button>
        </div>
      </div>
    </div>`;
  }).join('');
}

async function schAcceptProposal(id) {
  const res = await _schSend('POST', '/api/schedules/' + encodeURIComponent(id) + '/accept');
  if (!res.ok && typeof _notify === 'function')
    _notify('Could not accept proposal', (res.data && res.data.error) || 'Try again.');
  pollScheduler();
}

// ── New-schedule form ──
function _schV(id) { const el = document.getElementById(id); return el ? el.value.trim() : ''; }

// "+ New schedule" / tab button — always a fresh, non-edit form.
function schNewSchedule() {
  _schEditId = null;
  _schEditReturn = 'year';
  _schResetForm();
  schSetView('new');
}

function _schResetForm() {
  const set = (id, v) => { const el = document.getElementById(id); if (el) el.value = v; };
  set('sch-f-target', ''); set('sch-f-codebase', ''); set('sch-f-depth', 'standard');
  const browser = document.getElementById('sch-browser'); if (browser) browser.hidden = true;
  set('sch-f-client', ''); set('sch-f-model', '');
  set('sch-f-scope', ''); set('sch-f-oos', '');
  set('sch-f-cost', ''); set('sch-f-time', ''); set('sch-f-label', '');
  set('sch-f-notes', ''); set('sch-f-source', '');   // source default-selected in _schFillSources
  set('sch-f-grace', '120'); set('sch-f-tz', 'UTC'); set('sch-f-starttime', '02:00');
  const d = document.getElementById('sch-f-date');
  if (d) d.value = new Date(Date.now() + 7 * 864e5).toISOString().slice(0, 10);
  _schSchedMode = 'once';
  _schErr('');
}

function _schInitForm() {
  const d = document.getElementById('sch-f-date');
  if (d && !d.value) {
    const t = new Date(Date.now() + 7 * 864e5);
    d.value = t.toISOString().slice(0, 10);
  }
  _schFillAgents();
  _schFillEstimate();
  _schFillSources();
  const btn = document.getElementById('sch-save-btn');
  if (btn) btn.textContent = _schEditId ? 'Save changes' : 'Save to planner';
  schSetSched(_schSchedMode);
}

// The planner reserves a capacity slot on every day a scan is expected to span. Show
// the operator that estimate for the chosen depth — learned from past completed scans
// where we have enough history, a static default otherwise. Keeps "Max parallel scans"
// honest: a 3-day thorough scan books 3 days.
async function _schFillEstimate() {
  if (!_schDurEst) {
    const r = await _schGet('/api/scan-duration-estimates?_=' + Date.now());
    if (r.ok && r.data && r.data.estimates) _schDurEst = r.data;
  }
  _schUpdateEstimateHint();
}
function _schUpdateEstimateHint() {
  const hint = document.getElementById('sch-depth-est');
  if (!hint) return;
  const depth = (document.getElementById('sch-f-depth') || {}).value || 'standard';
  const est = _schDurEst && _schDurEst.estimates && _schDurEst.estimates[depth];
  if (!est) { hint.textContent = ''; return; }
  const cap = (_schDurEst && _schDurEst.max_parallel_scans) || '';
  const d = est.days || 1;
  const n = est.samples || 0;
  const scans = `${n} past scan${n === 1 ? '' : 's'}`;
  let src;
  if (est.source === 'observed') src = `learned from ${scans} · longest ${est.longest_hours}h`;
  else if (est.source === 'floor') src = `${depth} floor · ${scans} so far, longest ${est.longest_hours}h`;
  else src = 'default — no history yet';
  hint.textContent = `reserves ~${d} day${d === 1 ? '' : 's'} on the planner (${src})`
    + (cap ? ` · max ${cap} in parallel/day` : '');
}

// Knowledge-vault picker (same source list as New Scan). When one or more vaults
// exist, the newest-ready one is selected by DEFAULT so a scan uses accumulated
// knowledge without the operator having to opt in; "None" opts out. On an edit the
// stored choice wins (set later in _schPrefill), so the default never overrides it.
async function _schFillSources() {
  const sel = document.getElementById('sch-f-source');
  const hint = document.getElementById('sch-f-source-hint');
  if (!sel) return;
  if (!_schSources) {
    const r = await _schGet('/api/sources?_=' + Date.now());
    _schSources = (r.ok && Array.isArray(r.data.sources)) ? r.data.sources : [];
  }
  const keep = sel.value;
  sel.innerHTML = '<option value="">None</option>' + _schSources.map(s =>
    `<option value="${esc(s.name)}">${esc(s.name)}${s.ready ? '' : ' (not ready)'}</option>`).join('');
  if (_schSources.some(s => s.name === keep)) {
    sel.value = keep;
  } else if (!_schEditId && _schSources.length) {
    const pick = _schSources.find(s => s.ready) || _schSources[0];
    sel.value = pick.name;
  }
  if (hint) {
    hint.textContent = _schSources.length
      ? (sel.value ? '' : 'Pick a vault to reuse past findings, or leave as None to start fresh.')
      : 'No knowledge vaults registered. Add one on the Knowledge page to use this.';
  }
}

// Load a schedule (or proposal) into the form for editing. 'Move to another day'
// is just editing the date here. GET returns the full payload so scan params fill.
async function schEditSchedule(id, ret) {
  schCloseDay();
  const r = await _schGet('/api/schedules/' + encodeURIComponent(id));
  if (!r.ok || !r.data || !r.data.schedule) {
    if (typeof _notify === 'function') _notify('Could not load schedule', (r.data && r.data.error) || 'Try again.');
    return;
  }
  _schEditId = id;
  _schEditReturn = ret || 'year';
  schSetView('new');          // shows + inits the form (fills agents, sets the button label)
  await _schFillAgents();      // ensure the selects are populated before we set values
  await _schFillSources();     // vault options present before _schPrefill sets the stored one
  _schPrefill(r.data.schedule);
}
function schEditProposal(id) { return schEditSchedule(id, 'proposals'); }

function _schPrefill(sched) {
  const p = (sched && sched.payload) || {};
  const set = (id, v) => { const el = document.getElementById(id); if (el && v != null) el.value = v; };
  set('sch-f-target', p.target || '');
  set('sch-f-codebase', p.codebase || '');
  set('sch-f-depth', p.depth || 'standard');
  set('sch-f-scope', Array.isArray(p.scope) ? p.scope.join(', ') : (p.scope || ''));
  set('sch-f-oos', Array.isArray(p.out_of_scope) ? p.out_of_scope.join(', ') : (p.out_of_scope || ''));
  set('sch-f-cost', p.max_cost_usd != null ? p.max_cost_usd : '');
  set('sch-f-time', p.max_time_minutes != null ? p.max_time_minutes : '');
  set('sch-f-label', sched.label || '');
  set('sch-f-notes', p.notes || '');
  const srcSel = document.getElementById('sch-f-source');
  if (srcSel) {
    if (p.source && !Array.from(srcSel.options).some(o => o.value === p.source))
      srcSel.insertAdjacentHTML('beforeend', `<option value="${esc(p.source)}">${esc(p.source)}</option>`);
    srcSel.value = p.source || '';          // stored choice wins (even None) over the default
  }
  set('sch-f-grace', String(Math.round((Number(sched.grace_seconds) || 7200) / 60)));
  const clientSel = document.getElementById('sch-f-client');
  if (clientSel) { clientSel.value = p.client || ''; _schFillModels(clientSel.value); }
  const modelSel = document.getElementById('sch-f-model');
  if (modelSel && p.model) {
    if (!Array.from(modelSel.options).some(o => o.value === p.model))
      modelSel.insertAdjacentHTML('beforeend', `<option value="${esc(p.model)}">${esc(p.model)}</option>`);
    modelSel.value = p.model;
  }
  if ((sched.schedule_kind || 'once') === 'recurring') {
    const rec = sched.recurrence || {};
    schSetSched('repeat');
    set('sch-f-rec', rec.kind || 'weekly');
    schRecKind(rec.kind || 'weekly');
    if (rec.time) set('sch-f-starttime', rec.time);
    if (rec.tz) set('sch-f-tz', rec.tz);
    if (Array.isArray(rec.weekdays) && rec.weekdays[0]) set('sch-f-weekday', rec.weekdays[0]);
    if (rec.day_of_month) set('sch-f-dom', rec.day_of_month);
  } else {
    schSetSched('once');
    const ra = sched.run_at || '';
    if (ra.length >= 16) { set('sch-f-date', ra.slice(0, 10)); set('sch-f-starttime', ra.slice(11, 16)); }
  }
  const btn = document.getElementById('sch-save-btn');
  if (btn) btn.textContent = 'Save changes';
}

// Platform + Model dropdowns, filled from GET /api/agents (same source as New Scan).
async function _schFillAgents() {
  const clientSel = document.getElementById('sch-f-client');
  const modelSel = document.getElementById('sch-f-model');
  if (!clientSel || !modelSel) return;
  if (!_schAgents) {
    const r = await _schGet('/api/agents');
    if (r.ok && r.data && Array.isArray(r.data.clients)) _schAgents = r.data;
  }
  if (!_schAgents || !Array.isArray(_schAgents.clients)) return;   // leave the static fallback options
  const keep = clientSel.value;
  clientSel.innerHTML = '<option value="">Server default</option>' + _schAgents.clients.map(c =>
    `<option value="${esc(c.id)}">${esc(c.label)}${c.installed ? '' : ' (not installed)'}</option>`).join('');
  const wanted = keep || _schAgents.default_client || '';
  if (_schAgents.clients.some(c => c.id === wanted)) clientSel.value = wanted;
  _schFillModels(clientSel.value);
}

function _schFillModels(clientId) {
  const modelSel = document.getElementById('sch-f-model');
  if (!modelSel || !_schAgents || !Array.isArray(_schAgents.clients)) return;
  const keep = modelSel.value;
  const client = _schAgents.clients.find(c => c.id === clientId);
  const groups = { recent: [], local: [], remote: [] };
  ((client && client.models) || []).forEach(m => { (groups[m.group] || groups.remote).push(m); });
  const og = (label, list) => list.length
    ? `<optgroup label="${label}">` + list.map(m => `<option value="${esc(m.id)}">${esc(m.label)}</option>`).join('') + '</optgroup>'
    : '';
  modelSel.innerHTML = '<option value="">Platform default</option>' +
    og('Recently used', groups.recent) + og('Local', groups.local) + og('Remote', groups.remote);
  if (Array.from(modelSel.options).some(o => o.value === keep)) modelSel.value = keep;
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
  const codebase = _schV('sch-f-codebase');
  if (!target && !codebase) { _schErr('Enter a target URL, or a codebase folder for a code-only review.'); return false; }
  const body = { depth: _schV('sch-f-depth') };
  if (target) body.target = target;
  if (codebase || _schEditId) body.codebase = codebase;      // '' on an edit clears the folder
  const client = _schV('sch-f-client'); if (client) body.client = client;
  const model = _schV('sch-f-model'); if (model) body.model = model;
  const scope = _schV('sch-f-scope'); if (scope) body.scope = scope.split(',').map(s => s.trim()).filter(Boolean);
  const oos = _schV('sch-f-oos'); if (oos) body.out_of_scope = oos.split(',').map(s => s.trim()).filter(Boolean);
  const cost = _schV('sch-f-cost'); if (cost !== '') body.max_cost_usd = cost;
  const time = _schV('sch-f-time'); if (time !== '') body.max_time_minutes = time;
  const label = _schV('sch-f-label'); if (label) body.label = label;
  const notes = _schV('sch-f-notes'); if (notes) body.notes = notes;
  // Always send source (incl. '' = None) so an edit can clear a previously-set vault.
  body.source = _schV('sch-f-source');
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

  const editing = _schEditId;
  const ret = _schEditReturn || 'year';
  const btn = document.getElementById('sch-save-btn');
  if (btn) { btn.disabled = true; btn.textContent = 'Saving…'; }
  const res = editing
    ? await _schSend('PATCH', '/api/schedules/' + encodeURIComponent(editing), body)
    : await _schSend('POST', '/api/schedules', body);
  if (btn) { btn.disabled = false; btn.textContent = editing ? 'Save changes' : 'Save to planner'; }
  if (!res.ok) { _schErr((res.data && res.data.error) || 'Could not save the schedule.'); return false; }
  _schEditId = null;
  schSetView(editing ? ret : 'year');
  pollScheduler();
  return false;
}

// ── Codebase folder browser ───────────────────────────────────────────────────
// The same server-walked picker New Scan uses: a web page can't read a folder's
// path from the native file picker, so Browse walks folders via GET /api/fs/folders
// (platform.js uses the identical endpoint for the New Scan wizard).
let _schBrowsePath = '';

function schToggleBrowser() {
  const panel = document.getElementById('sch-browser');
  if (!panel) return;
  if (!panel.hidden) { panel.hidden = true; return; }
  _schBrowse(_schV('sch-f-codebase'));
}

function _schFolderSummary(d) {
  const n = (c, w) => `${c} ${w}${c === 1 ? '' : 's'}`;
  const parts = [n((d.folders || []).length, 'folder'), n(d.files || 0, 'file')];
  return parts.join(', ') + ((d.markers || []).length ? ' · ' + d.markers.join(' · ') : '');
}

async function _schBrowse(path) {
  const panel = document.getElementById('sch-browser');
  const list = document.getElementById('sch-browser-list');
  if (!panel || !list) return;
  panel.hidden = false;
  list.innerHTML = '<div class="empty-placeholder">Loading…</div>';
  let res = await _schGet('/api/fs/folders' + (path ? '?path=' + encodeURIComponent(path) : ''));
  if (!res.ok && path) res = await _schGet('/api/fs/folders');       // gone or unreadable: start over
  const d = res.data || {};
  _schBrowsePath = d.path || '';
  const roots = document.getElementById('sch-browser-roots');
  if (roots) roots.innerHTML = (d.roots || []).map(r =>
    `<button type="button" class="cmd-chip" data-sch-dir="${esc(r.path)}">${esc(r.name)}</button>`).join('');
  const here = document.getElementById('sch-browser-path');
  if (here) here.textContent = _schBrowsePath || 'Choose where to start';
  const up = document.getElementById('sch-browser-up');
  if (up) { up.hidden = !d.parent; up.setAttribute('data-sch-dir', d.parent || ''); }
  const use = document.getElementById('sch-browser-use');
  if (use) use.hidden = !_schBrowsePath || !!d.is_root;
  const info = document.getElementById('sch-browser-info');
  if (info) info.textContent = !res.ok ? 'Folders could not be listed.' : (_schBrowsePath ? _schFolderSummary(d) : '');
  const folders = _schBrowsePath ? (d.folders || []) : (d.roots || []);
  list.innerHTML = folders.length
    ? folders.map(f => `<button type="button" class="wiz-dir" role="option" data-sch-dir="${esc(f.path)}">${esc(f.name)}</button>`).join('')
    : '<div class="wiz-browser-empty">No folders in here.</div>';
  list.scrollTop = 0;
}

function schBrowserUse() {
  if (!_schBrowsePath) return;
  const code = document.getElementById('sch-f-codebase');
  if (code) code.value = _schBrowsePath;
  schBrowserClose();
}

function schBrowserClose() {
  const panel = document.getElementById('sch-browser');
  if (panel) panel.hidden = true;
}

// Delegated: roots, folder rows and Up are rendered dynamically. Scoped to the
// scheduler's own data attribute so it never collides with New Scan's browser.
document.addEventListener('click', ev => {
  const dir = ev.target.closest && ev.target.closest('[data-sch-dir]');
  if (dir) { ev.preventDefault(); _schBrowse(dir.getAttribute('data-sch-dir')); }
});

document.addEventListener('keydown', e => { if (e.key === 'Escape') schCloseDay(); });
