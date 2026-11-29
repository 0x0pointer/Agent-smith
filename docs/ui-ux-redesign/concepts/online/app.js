/* app.js — shared prototype engine. Renders the shell + pages from FIX (data) and
   CONCEPT (per-concept config). Same data + workflows across concepts = fair comparison.
   Concept differences come from CONCEPT.nav / density / findingsView / hasInspector + CSS. */
(function () {
  'use strict';
  var C = window.CONCEPT || { id: 'a', name: 'Evolution', nav: 'sidebar', density: 'comfortable', findingsView: 'cards', hasInspector: false, themes: ['dark'] };
  var F = window.FIX;
  var app = document.getElementById('app');
  var SIM = ' <span class="sim" title="Simulated in this prototype">demo</span>';

  // ---- helpers -------------------------------------------------------------
  function h(html) { return html; }
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"]/g, function (m) { return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[m]; }); }
  function sevChip(sev) { return '<span class="chip chip-sev sev-' + sev + '">' + sev + '</span>'; }
  function qs(sel, el) { return (el || document).querySelector(sel); }
  function qsa(sel, el) { return Array.prototype.slice.call((el || document).querySelectorAll(sel)); }
  function route() { var hash = (location.hash || '#/overview').replace(/^#/, ''); var parts = hash.split('/').filter(Boolean); return { page: parts[0] || 'overview', arg: parts[1] || '' }; }

  var NAV_PLATFORM = [['overview', 'Overview', 'home'], ['scans', 'Scans', 'scans'], ['findings', 'All findings', 'inbox'], ['apps', 'Apps', 'apps']];
  var NAV_SCAN = [['findings', 'Findings', 'shield'], ['coverage', 'Coverage', 'grid'], ['world', 'World Model', 'graph']];

  // ---- theme ---------------------------------------------------------------
  function initTheme() {
    var saved; try { saved = localStorage.getItem('proto-theme-' + C.id); } catch (e) {}
    if (saved) document.documentElement.dataset.theme = saved;
    else if (!document.documentElement.dataset.theme) document.documentElement.dataset.theme = (C.themes && C.themes[0]) || 'dark';
  }
  function toggleTheme() {
    var cur = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = cur;
    try { localStorage.setItem('proto-theme-' + C.id, cur); } catch (e) {}
    render();
  }

  // ---- shell ---------------------------------------------------------------
  function navList(items, activePage) {
    return items.map(function (it) {
      var active = it[0] === activePage ? ' active' : '';
      return '<a class="nav-item' + active + '" href="#/' + it[0] + '" data-ico="' + it[2] + '"><span class="nav-ico i-' + it[2] + '"></span><span class="nav-label">' + it[1] + '</span></a>';
    }).join('');
  }

  function shell(bodyHtml, r) {
    var themeBtn = (C.themes && C.themes.length > 1)
      ? '<button class="icon-btn theme-toggle" title="Toggle light / dark" aria-label="Toggle theme"><span class="i-theme"></span></button>' : '';
    var brand = C.logo
      ? '<div class="brand has-logo"><img class="brand-logo" src="' + C.logo + '" alt="NullPointer"><span class="brand-sub">' + esc(C.name) + '</span></div>'
      : '<div class="brand"><span class="brand-mark">◆</span><span class="brand-name">Agent-Smith</span><span class="brand-sub">' + esc(C.name) + '</span></div>';
    var newScan = '<button class="btn btn-primary new-scan-btn">+ New scan</button>';

    var scanCtx = ''; // the open-scan context bar (shown on scan-scope pages)
    var isScanScope = ['findings', 'finding', 'coverage', 'world'].indexOf(r.page) >= 0;
    if (isScanScope) scanCtx = scanContextBar();

    if (C.nav === 'topbar') {
      return '' +
        '<header class="topbar">' +
          '<button class="icon-btn hamburger" aria-label="Menu"><span class="i-menu"></span></button>' +
          brand +
          '<nav class="topnav">' + navList(NAV_PLATFORM, r.page) + '</nav>' +
          '<div class="topbar-right"><button class="cmdk" title="Command menu">⌘K</button>' + themeBtn + newScan + '</div>' +
        '</header>' +
        '<div class="drawer" id="drawer"><nav>' + navList(NAV_PLATFORM, r.page) + '<div class="nav-sep">Open scan</div>' + navList(NAV_SCAN, r.page) + '</nav></div>' +
        '<div class="scrim" id="scrim"></div>' +
        (isScanScope ? scanCtx : '') +
        '<main class="content content-centered">' + bodyHtml + '</main>' +
        dialogs();
    }

    // sidebar (A) and command (C) both use a left rail; command adds an inspector + status strip
    var railFooter = '<div class="rail-foot"><div class="ai-note">⚠ AI-generated content — validate with a person.</div></div>';
    var rail =
      '<aside class="rail" id="rail">' + brand +
        '<div class="rail-group"><div class="rail-head">Platform</div>' + navList(NAV_PLATFORM, r.page) + '</div>' +
        '<div class="rail-group"><div class="rail-head">Open scan</div>' + navList(NAV_SCAN, r.page) + '</div>' +
        railFooter +
      '</aside>';
    var topStrip =
      '<header class="appbar">' +
        '<button class="icon-btn hamburger" aria-label="Menu"><span class="i-menu"></span></button>' +
        '<div class="appbar-scan">' + (C.nav === 'command' ? statusStrip(r) : scanSwitcher()) + '</div>' +
        '<div class="appbar-right">' + themeBtn + newScan + '</div>' +
      '</header>';
    var inspector = (C.hasInspector && isScanScope) ? '<aside class="inspector" id="inspector">' + inspectorDefault() + '</aside>' : '';
    return '' +
      rail +
      '<div class="scrim" id="scrim"></div>' +
      '<div class="main-wrap">' + topStrip +
        '<main class="content' + (inspector ? ' has-inspector' : '') + '">' + (isScanScope && C.nav !== 'command' ? scanCtx : '') + bodyHtml + '</main>' +
        inspector +
      '</div>' +
      dialogs();
  }

  function scanSwitcher() {
    return '<label class="scan-switch"><span class="switch-k">Scan</span><select class="scan-select">' +
      F.scans.map(function (s) { return '<option>' + esc(s.id) + ' — ' + esc(s.target) + '</option>'; }).join('') +
      '</select></label>';
  }

  function statusStrip(r) {
    var k = F.kpis;
    return '<div class="status-strip">' +
      '<span class="live-dot is-live"></span><span class="ss-live">Live · 5s</span>' +
      '<span class="ss-item"><b>' + esc(F.scans[0].id) + '</b></span>' +
      '<span class="ss-item">Coverage <b>' + k.coverageDone + '/' + k.coverageTotal + '</b></span>' +
      '<span class="ss-item">Cost <b>$' + k.costUsd.toFixed(2) + '</b></span>' +
      '<span class="ss-item ss-stopped">stopped</span>' +
      '</div>';
  }

  function scanContextBar() {
    var k = F.kpis;
    var steps = F.phases.map(function (p) { return '<span class="phase' + (p.done ? ' done' : '') + '"><span class="phase-tick">' + (p.done ? '✓' : '') + '</span>' + esc(p.label) + '</span>'; }).join('<span class="phase-sep"></span>');
    return '<section class="scanbar">' +
      '<div class="scanbar-top">' +
        '<div class="scanbar-target"><span class="sb-k">Target</span> <span class="mono wrap-any">' + esc(F.TARGET) + '</span></div>' +
        '<div class="scanbar-stats">' +
          '<span><span class="sb-k">Coverage</span> <b>' + k.coverageDone + '/' + k.coverageTotal + '</b></span>' +
          '<span><span class="sb-k">Cost</span> <b>$' + k.costUsd.toFixed(2) + '</b></span>' +
          '<span><span class="sb-k">Scan</span> <b>stopped</b></span>' +
        '</div>' +
        '<div class="scanbar-actions"><button class="btn btn-ghost">Instruct Smith' + SIM + '</button><button class="btn btn-primary">✓ Complete</button><button class="btn btn-danger">Force stop</button></div>' +
      '</div>' +
      '<div class="stepper">' + steps + '</div>' +
    '</section>';
  }

  // ---- pages ---------------------------------------------------------------
  function pageOverview() {
    var k = F.kpis;
    var tiles = [
      ['Active scans', k.activeScans, k.activeTotal + ' in total', ''],
      ['Needs you', k.needsYou, k.needsYou ? 'Action required' : 'Nothing waiting', k.needsYou ? 'attn' : ''],
      ['Open findings', k.openFindings, k.critical + ' critical · ' + k.high + ' high', 'crit'],
      ['Apps tested', k.appsTested, 'Grouped by host', ''],
    ].map(function (t) {
      return '<a class="kpi ' + (t[3] === 'crit' ? 'kpi-crit' : t[3] === 'attn' ? 'kpi-attn' : '') + '" href="#/' + (t[0] === 'Open findings' ? 'findings' : t[0] === 'Apps tested' ? 'apps' : 'scans') + '">' +
        '<div class="kpi-n">' + t[1] + '</div><div class="kpi-l">' + t[0] + '</div><div class="kpi-s muted">' + t[2] + '</div></a>';
    }).join('');

    var hero =
      '<section class="hero">' +
        '<h1 class="hero-h">What do you want to test?</h1>' +
        '<p class="hero-p muted">Enter a website, API or host. Smith plans the test, runs it, and reports what it finds.</p>' +
        '<form class="hero-form" onsubmit="return false"><input class="hero-input" placeholder="https://example.com" aria-label="Target"><button class="btn btn-primary">Start a scan</button></form>' +
        '<p class="hero-note dim">Only test systems you are authorized to test.</p>' +
      '</section>';

    var needs = F.needsYou.map(function (n) {
      return '<li class="needs-row"><span class="chip">' + (n.kind === 'approval' ? 'Approval' : 'Setup') + '</span><span class="needs-title">' + esc(n.title) + '</span><span class="needs-age dim">' + n.age + '</span><button class="btn btn-ghost sm">Review' + SIM + '</button></li>';
    }).join('');

    var top = F.findings.filter(function (f) { return f.sev === 'critical'; }).slice(0, 6).map(function (f) {
      return '<a class="serious-row sev-' + f.sev + '" href="#/finding/' + f.id + '">' + sevChip(f.sev) + '<span class="serious-title truncate">' + esc(f.title) + '</span><span class="serious-path mono dim truncate">' + esc(F.HOST + f.path) + '</span><span class="serious-time dim">' + f.time + '</span></a>';
    }).join('');

    return hero +
      '<div class="kpi-row">' + tiles + '</div>' +
      '<div class="ov-grid">' +
        '<section class="panel"><div class="panel-h"><h2>Running now</h2><a href="#/scans" class="panel-link">All scans</a></div><p class="muted">No scan is running. Enter a target above to start one.</p></section>' +
        '<section class="panel"><div class="panel-h"><h2>Needs you <span class="count-badge">' + F.needsYou.length + '</span></h2></div><ul class="needs-list">' + needs + '</ul></section>' +
      '</div>' +
      '<section class="panel"><div class="panel-h"><h2>Most serious findings</h2><a href="#/findings" class="panel-link">All findings</a></div><div class="serious-list">' + top + '</div></section>';
  }

  function pageScans() {
    var rows = F.scans.map(function (s) {
      var chips = [['c', s.c, 'critical'], ['h', s.h, 'high'], ['m', s.m, 'medium'], ['l', s.l, 'low'], ['i', s.i, 'info']]
        .filter(function (x) { return x[1] > 0; })
        .map(function (x) { return '<span class="chip chip-sev sev-' + x[2] + '">' + x[1] + ' ' + x[2] + '</span>'; }).join(' ') || '<span class="dim">No findings</span>';
      return '<tr data-target="' + esc(s.target) + '" data-id="' + esc(s.id) + '">' +
        '<td><div class="cell-target wrap-any">' + esc(s.target) + '</div></td>' +
        '<td><span class="status-pill s-' + s.status + '">' + s.status + '</span></td>' +
        '<td class="cell-findings">' + chips + '</td>' +
        '<td class="dim">' + esc(s.platform) + '</td>' +
        '<td class="dim mono sm">' + esc(s.model) + '</td>' +
        '<td><span class="chip">' + esc(s.type) + '</span></td>' +
        '<td class="dim">' + esc(s.started) + '</td>' +
        '<td class="mono dim sm">' + esc(s.id) + '</td>' +
        '<td><a class="btn btn-ghost sm" href="#/findings">Open</a></td>' +
      '</tr>';
    }).join('');
    return '<header class="page-head"><h1>Scans</h1><p class="muted">Every scan started from this platform. Open one to see its findings, coverage and logs.</p></header>' +
      '<div class="toolbar"><input class="search" id="scan-search" placeholder="Filter by target or scan ID…" aria-label="Filter scans">' +
        '<label class="sel"><span>Depth</span><select><option>Any</option><option>Thorough</option><option>Danger</option></select></label>' +
        '<label class="sel"><span>Sort</span><select><option>Newest first</option><option>Most findings</option></select></label></div>' +
      '<div class="panel table-scroll"><table class="data-table scans-table"><thead><tr>' +
        '<th>Target</th><th>Status</th><th>Findings</th><th>Platform</th><th>Model</th><th>Type</th><th>Started</th><th>Scan ID</th><th></th>' +
      '</tr></thead><tbody id="scan-rows">' + rows + '</tbody></table></div>';
  }

  function findingCard(f) {
    return '<a class="finding-card sev-' + f.sev + '" href="#/finding/' + f.id + '" data-sev="' + f.sev + '">' +
      '<div class="fc-top">' + sevChip(f.sev) + '<span class="chip ver">' + f.verified + '</span>' + (f.isNew ? '<span class="chip chip-new">NEW</span>' : '') + '</div>' +
      '<h3 class="fc-title">' + esc(f.title) + '</h3>' +
      '<p class="fc-sum muted">' + esc(f.summary) + '</p>' +
      '<div class="fc-meta"><span class="mono dim truncate">' + esc(F.HOST + f.path) + '</span><span class="chip">' + esc(f.tool) + '</span><span class="dim fc-time">' + f.time + '</span></div>' +
    '</a>';
  }
  function findingRow(f) {
    return '<a class="finding-li sev-' + f.sev + '" href="#/finding/' + f.id + '" data-sev="' + f.sev + '">' +
      '<span class="li-sev"><span class="dot sev-' + f.sev + '"></span></span>' +
      '<span class="li-main"><span class="li-title">' + esc(f.title) + '</span><span class="li-sum muted truncate">' + esc(f.summary) + '</span></span>' +
      '<span class="li-path mono dim truncate">' + esc(f.path) + '</span>' +
      '<span class="li-tool chip">' + esc(f.tool) + '</span>' +
      '<span class="li-time dim">' + f.time + '</span>' +
    '</a>';
  }
  function findingTr(f) {
    return '<tr class="finding-tr sev-' + f.sev + '" data-sev="' + f.sev + '" onclick="location.hash=\'#/finding/' + f.id + '\'">' +
      '<td><span class="chip chip-sev sev-' + f.sev + '">' + f.sev + '</span></td>' +
      '<td class="ftr-title">' + esc(f.title) + '</td>' +
      '<td class="mono dim sm truncate">' + esc(f.path) + '</td>' +
      '<td><span class="chip">' + esc(f.tool) + '</span></td>' +
      '<td class="dim">' + f.verified + '</td>' +
      '<td class="dim mono sm">' + esc(f.cwe) + '</td>' +
      '<td class="dim">' + f.time + '</td>' +
    '</tr>';
  }

  function pageFindings() {
    var k = F.kpis;
    var statRow = [['FINDINGS', k.openFindings, ''], ['CRITICAL', k.critical, 'critical'], ['HIGH', k.high, 'high'], ['MEDIUM', k.medium, 'medium'], ['LOW', k.low, 'low'], ['INFO', k.info, 'info']]
      .map(function (s) { return '<div class="fstat ' + (s[2] ? 'sev-' + s[2] : '') + '"><div class="fstat-n">' + s[1] + '</div><div class="fstat-l">' + s[0] + '</div></div>'; }).join('');
    var bar = F.SEV.map(function (s) { var n = k[s === 'critical' ? 'critical' : s === 'high' ? 'high' : s === 'medium' ? 'medium' : s === 'low' ? 'low' : 'info']; return n ? '<span class="sevbar-seg sev-' + s + '" style="flex:' + n + '"></span>' : ''; }).join('');

    var toolbar = '<div class="toolbar findings-toolbar">' +
      '<div class="filter-chips" id="sev-filter">' +
        '<button class="chip-btn active" data-f="all">All ' + k.openFindings + '</button>' +
        F.SEV.filter(function (s) { return k[s] > 0 || s === 'critical'; }).map(function (s) { return '<button class="chip-btn sev-' + s + '" data-f="' + s + '">' + (k[s] || 0) + ' ' + s + '</button>'; }).join('') +
      '</div>' +
      '<div class="toolbar-right"><label class="sel"><span>Group</span><select id="grp"><option value="severity">By severity</option><option value="none">Flat</option></select></label>' +
      '<label class="sel"><span>Sort</span><select><option>Confirmed first</option><option>Newest</option></select></label>' +
      '<button class="btn btn-ghost sm">Export' + SIM + '</button></div>' +
    '</div>';

    var body = renderFindingsBody('severity', 'all');
    return '<div class="fstat-row">' + statRow + '</div><div class="sevbar">' + bar + '</div>' + toolbar + '<div id="findings-body">' + body + '</div>';
  }

  function renderFindingsBody(group, filter) {
    var items = F.findings.filter(function (f) { return filter === 'all' || f.sev === filter; });
    var renderOne = C.findingsView === 'table' ? findingTr : C.findingsView === 'list' ? findingRow : findingCard;
    function wrapGroup(list) {
      if (C.findingsView === 'table') return '<div class="panel table-scroll"><table class="data-table findings-table"><thead><tr><th>Sev</th><th>Title</th><th>Endpoint</th><th>Tool</th><th>Verification</th><th>CWE</th><th>Time</th></tr></thead><tbody>' + list.map(renderOne).join('') + '</tbody></table></div>';
      if (C.findingsView === 'list') return '<div class="finding-list">' + list.map(renderOne).join('') + '</div>';
      return '<div class="finding-grid">' + list.map(renderOne).join('') + '</div>';
    }
    if (group === 'none') return wrapGroup(items);
    return F.SEV.map(function (sev) {
      var g = items.filter(function (f) { return f.sev === sev; });
      if (!g.length) return '';
      return '<section class="sev-group"><div class="sev-group-h sev-' + sev + '"><span class="dot sev-' + sev + '"></span>' + sev.toUpperCase() + ' <span class="count-badge">' + g.length + '</span></div>' + wrapGroup(g) + '</section>';
    }).join('');
  }

  function pageFinding(id) {
    var f = F.findings.filter(function (x) { return x.id === id; })[0] || F.findings[2];
    var chain = '<div class="chain">' + f.chain.map(function (step, i) {
      var last = i === f.chain.length - 1;
      return '<div class="chain-step' + (last ? ' terminal' : '') + '"><span class="chain-dot"></span><span class="chain-label">' + esc(step) + '</span></div>' + (last ? '' : '<span class="chain-arrow">→</span>');
    }).join('') + '</div>';
    var senior = f.senior ? '<section class="panel review"><h3 class="panel-sub">Senior review</h3>' +
      '<div class="kv"><span>Reproducible</span><b>' + (f.senior.reproducible ? '✓ yes' : 'no') + '</b></div>' +
      '<div class="kv"><span>Severity</span><b><s class="dim">' + f.senior.from + '</s> → <span class="sev-' + f.sev + '" style="color:var(--sev)">' + f.senior.to + '</span></b></div>' +
      '<div class="kv"><span>Rationale</span><span class="kv-long">' + esc(f.senior.rationale) + '</span></div></section>' : '';
    var poc = f.poc ? '<section class="panel"><h3 class="panel-sub">PoC files</h3>' + f.poc.map(function (p) { return '<div class="mono sm wrap-any poc-path">' + esc(p) + '</div>'; }).join('') + '</section>' : '';

    var main = '<a class="back-link" href="#/findings">← All findings</a>' +
      '<header class="dossier-head sev-' + f.sev + '">' +
        '<div class="dh-chips">' + sevChip(f.sev) + '<span class="chip ver">' + f.verified + '</span>' + (f.senior && f.verified !== 'triaged' ? '<span class="chip chip-triaged">triaged</span>' : '') + '</div>' +
        '<h1 class="dh-title">' + esc(f.title) + '</h1>' +
        '<div class="dh-meta mono dim wrap-any">' + esc(F.HOST + f.path) + ' · ' + esc(f.cwe) + ' · first seen ' + f.time + '</div>' +
      '</header>' +
      '<section class="impact"><span class="impact-k">Business impact</span><p>' + esc(f.impact) + '</p></section>' +
      '<section class="sec"><h2 class="sec-h">Description</h2><p>' + esc(f.summary) + '</p></section>' +
      '<section class="sec"><div class="sec-head"><h2 class="sec-h">Evidence</h2><button class="btn btn-ghost sm">Copy' + SIM + '</button></div><pre class="evidence mono">' + esc(f.evidence) + '</pre></section>' +
      '<section class="sec"><h2 class="sec-h">Exploit chain</h2>' + chain + '</section>';

    var rail = '<div class="dossier-rail">' +
      '<section class="panel"><div class="kv"><span>Severity</span><b class="sev-' + f.sev + '" style="color:var(--sev)">' + f.sev + '</b></div>' +
      '<div class="kv"><span>Verification</span><b>' + f.verified + '</b></div>' +
      '<div class="kv"><span>Target</span><span class="mono sm wrap-any">' + esc(F.HOST + f.path) + '</span></div>' +
      '<div class="kv"><span>Tool</span><b>' + esc(f.tool) + '</b></div>' +
      '<div class="kv"><span>CWE</span><span class="mono sm">' + esc(f.cwe) + '</span></div>' +
      '<div class="kv"><span>Finding ID</span><span class="mono sm">' + esc(f.id) + '</span></div></section>' +
      senior + poc + '</div>';

    return '<div class="dossier">' + '<div class="dossier-main">' + main + '</div>' + rail + '</div>';
  }

  function pageCoverage() {
    var cv = F.coverage;
    var stats = [['TESTED', cv.tested, 'tested'], ['VULNERABLE', cv.vulnerable, 'vuln'], ['N/A', cv.na, 'na'], ['PENDING', cv.pending, 'pending']]
      .map(function (s) { return '<span class="cov-chip c-' + s[2] + '">' + s[0] + ' ' + s[1] + '</span>'; }).join('');
    var cellTypes = ['sqli', 'xss', 'authz', 'idor', 'mass_assignment', 'ssrf', 'prompt_injection', 'rce', 'info_leak', 'rate_limit'];
    var head = '<th>Endpoint</th>' + cellTypes.map(function (t) { return '<th class="cov-th">' + t.replace(/_/g, ' ') + '</th>'; }).join('');
    var rows = cv.rows.map(function (r) {
      var cells = cellTypes.map(function (t) {
        var st = r.cells[t];
        if (!st) return '<td class="cov-cell c-empty"></td>';
        var cls = st === 'vulnerable' ? 'c-vuln' : st === 'tested_clean' ? 'c-tested' : 'c-pending';
        var mark = st === 'vulnerable' ? '●' : st === 'tested_clean' ? '✓' : '·';
        return '<td class="cov-cell ' + cls + '" title="' + t + ': ' + st + '">' + mark + '</td>';
      }).join('');
      return '<tr><td class="cov-ep mono sm">' + esc(r.ep) + '<span class="cov-params dim"> · ' + r.params.length + ' params</span></td>' + cells + '</tr>';
    }).join('');
    return '<header class="page-head"><h1>Coverage</h1><p class="muted">Endpoint × parameter × injection-type test matrix. ' + cv.endpoints + ' endpoints · ' + cv.confirmedCells + ' confirmed cells.</p></header>' +
      '<div class="cov-legend">' + stats + '</div>' +
      '<div class="panel table-scroll"><table class="data-table cov-table"><thead><tr>' + head + '</tr></thead><tbody>' + rows + '</tbody></table></div>';
  }

  function pageWorld() {
    var w = F.world;
    var legend = w.types.map(function (t) { return '<span class="wl-item"><span class="wl-dot n-' + t.c + '"></span>' + t.k + ' <b>' + t.n + '</b></span>'; }).join('');
    var graph = graphSvg();
    var chains = w.killChains.map(function (c) {
      return '<div class="killchain sev-' + c.sev + '"><div class="kc-head">' + sevChip(c.sev) + '<span class="kc-terminal">terminal: ' + esc(c.terminal) + '</span></div>' +
        '<div class="kc-steps">' + c.steps.map(function (s, i) { return '<span class="kc-step mono">' + esc(s) + '</span>' + (i < c.steps.length - 1 ? '<span class="kc-arrow">→</span>' : ''); }).join('') + '</div></div>';
    }).join('');
    var untested = w.untested.map(function (u) { return '<div class="ut-row"><span class="ut-score">' + u.score + '</span><span class="mono sm">' + esc(u.ep) + '</span></div>'; }).join('');
    var deepen = w.deepen.map(function (d) { return '<div class="dp-row"><span class="chip chip-sev sev-critical">critical</span><span class="truncate">' + esc(d) + '</span></div>'; }).join('');
    return '<header class="page-head world-head"><h1>World Model</h1><p class="muted">' + w.nodes + ' nodes · ' + w.edges + ' edges — labeled property graph. Click a node to inspect.</p></header>' +
      '<div class="world-legend">' + legend + '</div>' +
      '<div class="world-grid">' +
        '<section class="panel graph-panel"><div class="graph-tools"><button class="chip-btn active">Force</button><button class="chip-btn">Radial</button><button class="chip-btn">Tree</button><button class="chip-btn">Fit</button></div>' + graph + '</section>' +
      '</div>' +
      '<section class="panel"><div class="panel-h"><h2>Proposed kill-chains</h2><span class="dim sm">graph-derived</span></div><div class="killchains">' + chains + '</div></section>' +
      '<div class="world-grid two">' +
        '<section class="panel"><h3 class="panel-sub">Deepen next</h3>' + deepen + '</section>' +
        '<section class="panel"><h3 class="panel-sub">High-value untested</h3>' + untested + '</section>' +
      '</div>';
  }

  function graphSvg() {
    // deterministic pseudo-graph so all concepts show the same shape
    var nodes = [], edges = [], cx = 300, cy = 185;
    var colors = ['finding', 'endpoint', 'param', 'host', 'cred', 'token', 'tech', 'primitive'];
    var seed = 7; function rnd() { seed = (seed * 9301 + 49297) % 233280; return seed / 233280; }
    for (var i = 0; i < 64; i++) {
      var ang = rnd() * Math.PI * 2, rad = 30 + rnd() * 150;
      nodes.push({ x: cx + Math.cos(ang) * rad, y: cy + Math.sin(ang) * rad * 0.9, r: 3 + rnd() * 4, c: colors[Math.floor(rnd() * colors.length)] });
    }
    for (var j = 0; j < 90; j++) { var a = Math.floor(rnd() * nodes.length), b = Math.floor(rnd() * nodes.length); edges.push([a, b]); }
    var e = edges.map(function (p) { return '<line x1="' + nodes[p[0]].x.toFixed(0) + '" y1="' + nodes[p[0]].y.toFixed(0) + '" x2="' + nodes[p[1]].x.toFixed(0) + '" y2="' + nodes[p[1]].y.toFixed(0) + '" class="g-edge"/>'; }).join('');
    var n = nodes.map(function (nd) { return '<circle cx="' + nd.x.toFixed(0) + '" cy="' + nd.y.toFixed(0) + '" r="' + nd.r.toFixed(0) + '" class="g-node n-' + nd.c + '"/>'; }).join('');
    return '<div class="graph-wrap"><svg viewBox="0 0 600 370" class="graph-svg" role="img" aria-label="World model graph">' + e + n + '</svg></div>';
  }

  function pageApps() {
    var rows = F.apps.map(function (a) {
      var chips = [['c', a.c, 'critical'], ['h', a.h, 'high'], ['m', a.m, 'medium'], ['l', a.l, 'low']].filter(function (x) { return x[1]; }).map(function (x) { return '<span class="chip chip-sev sev-' + x[2] + '">' + x[1] + ' ' + x[2] + '</span>'; }).join(' ');
      return '<div class="app-card"><div class="app-host mono wrap-any">' + esc(a.host) + '</div><div class="app-meta muted">' + a.scans + ' scans</div><div class="app-sev">' + chips + '</div><a class="btn btn-ghost sm" href="#/findings">Scan history</a></div>';
    }).join('');
    return '<header class="page-head"><h1>Apps</h1><p class="muted">Targets grouped by host.</p></header><div class="apps-grid">' + rows + '</div>';
  }

  // ---- inspector (concept C) ----------------------------------------------
  function inspectorDefault() {
    return '<div class="insp-empty"><h3 class="panel-sub">Inspector</h3><p class="muted sm">Select a finding, endpoint or node to inspect its properties, evidence and relationships here.</p>' +
      '<div class="insp-stat"><div class="kv"><span>Open findings</span><b>' + F.kpis.openFindings + '</b></div><div class="kv"><span>Critical</span><b class="sev-critical" style="color:var(--sev)">' + F.kpis.critical + '</b></div><div class="kv"><span>Coverage</span><b>' + F.kpis.coverageDone + '/' + F.kpis.coverageTotal + '</b></div></div></div>';
  }

  // ---- dialogs -------------------------------------------------------------
  function dialogs() {
    return '<div class="modal-root" id="modal-root" hidden>' +
      '<div class="modal-scrim"></div>' +
      '<div class="modal" role="dialog" aria-modal="true" aria-label="New scan">' +
        '<div class="modal-h"><h2>New scan</h2><button class="icon-btn modal-close" aria-label="Close">✕</button></div>' +
        '<div class="modal-body">' +
          '<label class="field"><span>Target</span><input placeholder="https://example.com"></label>' +
          '<label class="field"><span>Platform</span><select><option>opencode</option><option>claude</option><option>codex</option></select></label>' +
          '<label class="field"><span>Model</span><select><option>agent-smith (Qwen3.6-27B)</option><option>qwen3.6-35b-a3b</option><option>opus-4.8</option></select></label>' +
          '<div class="field-row"><label class="field"><span>Depth</span><select><option>Standard</option><option>Thorough</option><option>Danger / benchmark</option></select></label>' +
          '<label class="field"><span>Time limit</span><select><option>8h</option><option>24h</option><option>Unlimited</option></select></label></div>' +
          '<label class="field check"><input type="checkbox"><span>Autonomous (no human-in-the-loop)</span></label>' +
        '</div>' +
        '<div class="modal-foot"><span class="dim sm">Only test systems you are authorized to test.</span><div><button class="btn modal-close">Cancel</button><button class="btn btn-primary">Start scan' + SIM + '</button></div></div>' +
      '</div></div>';
  }

  // ---- render + wire -------------------------------------------------------
  function render() {
    var r = route();
    var body;
    switch (r.page) {
      case 'scans': body = pageScans(); break;
      case 'findings': body = pageFindings(); break;
      case 'finding': body = pageFinding(r.arg); break;
      case 'coverage': body = pageCoverage(); break;
      case 'world': body = pageWorld(); break;
      case 'apps': body = pageApps(); break;
      default: body = pageOverview();
    }
    app.innerHTML = shell(body, r);
    document.documentElement.dataset.density = C.density;
    document.documentElement.dataset.nav = C.nav;
    wire();
  }

  function wire() {
    var tt = qs('.theme-toggle'); if (tt) tt.addEventListener('click', toggleTheme);
    var ham = qs('.hamburger'); var scrim = qs('#scrim');
    function openNav(o) { var d = qs('#drawer') || qs('#rail'); if (d) d.classList.toggle('open', o); if (scrim) scrim.classList.toggle('open', o); }
    if (ham) ham.addEventListener('click', function () { openNav(true); });
    if (scrim) scrim.addEventListener('click', function () { openNav(false); });
    qsa('.nav-item').forEach(function (a) { a.addEventListener('click', function () { openNav(false); }); });

    // new-scan dialog
    var mr = qs('#modal-root');
    qsa('.new-scan-btn').forEach(function (b) { b.addEventListener('click', function () { if (mr) mr.hidden = false; }); });
    qsa('.modal-close, .modal-scrim').forEach(function (x) { x.addEventListener('click', function () { if (mr) mr.hidden = true; }); });

    // findings filter + group
    var curFilter = 'all', curGroup = 'severity';
    qsa('#sev-filter .chip-btn').forEach(function (b) {
      b.addEventListener('click', function () {
        qsa('#sev-filter .chip-btn').forEach(function (x) { x.classList.remove('active'); });
        b.classList.add('active'); curFilter = b.dataset.f;
        var body = qs('#findings-body'); if (body) body.innerHTML = renderFindingsBody(curGroup, curFilter);
      });
    });
    var grp = qs('#grp'); if (grp) grp.addEventListener('change', function () { curGroup = grp.value; var body = qs('#findings-body'); if (body) body.innerHTML = renderFindingsBody(curGroup, curFilter); });

    // scans search
    var ss = qs('#scan-search'); if (ss) ss.addEventListener('input', function () {
      var q = ss.value.toLowerCase();
      qsa('#scan-rows tr').forEach(function (tr) { var hit = (tr.dataset.target + ' ' + tr.dataset.id).toLowerCase().indexOf(q) >= 0; tr.style.display = hit ? '' : 'none'; });
    });
  }

  window.addEventListener('hashchange', render);
  // the hosted review tool drives theme across iframes via postMessage (same-origin)
  window.addEventListener('message', function (e) {
    if (e.data && e.data.protoTheme && (C.themes || []).indexOf(e.data.protoTheme) >= 0) {
      document.documentElement.dataset.theme = e.data.protoTheme;
      try { localStorage.setItem('proto-theme-' + C.id, e.data.protoTheme); } catch (x) {}
      render();
    }
  });
  initTheme();
  render();
})();
