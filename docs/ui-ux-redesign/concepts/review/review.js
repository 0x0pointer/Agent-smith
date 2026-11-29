(function () {
  'use strict';
  var PAGES = { overview: '#/overview', scans: '#/scans', findings: '#/findings', finding: '#/finding/f-03', coverage: '#/coverage', world: '#/world' };
  var VP_H = { '1440': 900, '768': 1024, '390': 844, '320': 568 };
  var THEMED = { asis: false, a: true, b: true, c: false, d: true, e: true };   // which support light/dark
  var NAMES = { asis: 'AS-IS (current)', a: 'A · Evolution', b: 'B · Modern', c: 'C · Command', d: 'D · Command (theme)', e: 'E · NullPointer' };
  var RAT = {
    a: { name: 'Concept A — Evolution', tag: 'Sidebar · cards · refined indigo · light + dark',
      philosophy: 'Preserve the strongest parts of today’s product and fix every Phase-1 defect in place: AA-contrast text tokens, Low severity gets its own colour (freeing the accent green for CTAs), flat border-led elevation, a real collapsing mobile drawer, zero horizontal overflow, 44px touch targets, clamped headings.',
      bestFor: 'Shipping real improvement fast, with the lowest regression risk and least retraining.',
      tradeoff: 'Keeps the current visual language — raises the floor more than the ceiling.' },
    b: { name: 'Concept B — Modern', tag: 'Top bar + ⌘K · issue list · near-black · light + dark',
      philosophy: 'Re-imagine the surface language à la Linear / Vercel / Raycast: near-black restrained surfaces, hairline borders, soft neutral elevation, precise typography, generous whitespace, one refined accent. Nav moves to a slim top bar; findings become a scannable issue list; content is centered at a comfortable width.',
      bestFor: 'A premium, distinctive identity with excellent interaction quality.',
      tradeoff: 'A bigger departure to build and learn; the airy centered layout trades some raw desktop density.' },
    c: { name: 'Concept C — Command', tag: 'Rail + status strip + inspector · dense table · slate-navy · dark only',
      philosophy: 'Treat the dashboard as a live ops console (Grafana / Datadog): persistent icon rail, a top status strip carrying scan/coverage/cost at all times, and a persistent right inspector for drill-down without losing context. Findings become a dense sortable table; coverage a heatmap; the graph reads as real-time monitoring.',
      bestFor: 'Power operators who want the most data on screen and persistent situational awareness.',
      tradeoff: 'Densest and most specialised — highest learning curve, dark-only, inspector costs horizontal space.' },
    d: { name: 'Concept D — Command (current theme)', tag: 'C’s ops layout · indigo/green identity · light + dark',
      philosophy: 'Concept C’s command-center structure — rail, status strip, right inspector, dense table and coverage heatmap — kept wholesale, but dressed in Agent-Smith’s existing indigo surfaces and green accent, and with the light mode C never had.',
      bestFor: 'C-level density and situational awareness while staying on the current brand colours, plus a light theme.',
      tradeoff: 'Still the steepest learning curve of the set; inherits C’s specialisation, just not C’s new palette.' },
    e: { name: 'Concept E — NullPointer Command', tag: 'C’s ops layout · real nullpointer.studio brand · dark',
      philosophy: 'Concept C’s command console in the actual NullPointer Studio identity pulled from the live site: exact palette (#13112e / #5bf29b / #7b78ff), brand fonts (Chakra Petch display, Outfit body, IBM Plex Mono data), the NullPointer logo in the rail, and a subtle starfield. Dark only, because the brand is.',
      bestFor: 'Shipping the power-operator console already on-brand — instantly a NullPointer product.',
      tradeoff: 'Inherits C’s density/learning curve; dark-only; depends on the three web fonts loading.' }
  };

  var state = { mode: 'single', concept: 'a', page: 'findings', vp: '1440', theme: 'dark' };
  var stage = document.getElementById('stage');

  function segWire(id, key, after) {
    document.querySelectorAll('#' + id + ' button').forEach(function (b) {
      b.addEventListener('click', function () {
        if (b.disabled) return;
        document.querySelectorAll('#' + id + ' button').forEach(function (x) { x.classList.remove('active'); });
        b.classList.add('active'); state[key] = b.dataset.v; if (after) after(); render();
      });
    });
  }
  function selWire(id, key) { document.getElementById(id).addEventListener('change', function (e) { state[key] = e.target.value; syncThemeAvail(); render(); }); }

  function syncThemeAvail() {
    var themed = state.mode === 'single' ? THEMED[state.concept] : true; // compare always allows (per-concept applied)
    document.querySelectorAll('#theme-seg button').forEach(function (b) { b.disabled = !themed; });
    document.getElementById('concept-wrap').style.display = state.mode === 'compare' ? 'none' : '';
  }

  function url(concept, theme) {
    var th = THEMED[concept] ? theme : 'dark';
    return '../prototype/?concept=' + concept + '&theme=' + th + PAGES[state.page];
  }
  function scaleFor(w, avail) { return Math.min(1, avail / w); }

  function deviceEl(concept, availW) {
    var w = parseInt(state.vp, 10), hh = VP_H[state.vp];
    var scale = scaleFor(w, availW);
    var wrap = document.createElement('div'); wrap.className = 'device';
    var cap = document.createElement('div'); cap.className = 'device-cap';
    cap.innerHTML = '<span><b>' + NAMES[concept] + '</b></span><span class="vp-tag">' + w + '×' + hh + ' · ' + Math.round(scale * 100) + '%</span>';
    wrap.appendChild(cap);
    var frame = document.createElement('div'); frame.className = 'frame';
    frame.style.width = (w * scale) + 'px'; frame.style.height = (hh * scale) + 'px';

    if (concept === 'asis') {
      var variant = w <= 430 ? 'mobile' : 'desktop';
      var img = document.createElement('img');
      img.src = '../screenshots/asis/' + state.page + '-' + variant + '.png';
      img.style.width = w + 'px'; img.style.transform = 'scale(' + scale + ')'; img.style.transformOrigin = 'top left';
      img.alt = 'AS-IS ' + state.page; img.onerror = function () { frame.innerHTML = '<div style="padding:20px;color:#a6a6b6">No AS-IS baseline for this page/size. See the live dashboard.</div>'; };
      frame.appendChild(img);
    } else {
      var f = document.createElement('iframe');
      f.src = url(concept, state.theme);
      f.style.width = w + 'px'; f.style.height = hh + 'px';
      f.style.transform = 'scale(' + scale + ')'; f.style.transformOrigin = 'top left';
      frame.appendChild(f);
    }
    wrap.appendChild(frame);
    return wrap;
  }

  function render() {
    stage.innerHTML = '';
    var pad = 44;
    if (state.mode === 'single') {
      var availW = Math.min(window.innerWidth - pad, parseInt(state.vp, 10));
      stage.appendChild(deviceEl(state.concept, availW));
      if (state.concept === 'asis') {
        var note = document.createElement('div'); note.className = 'rv-hint';
        note.innerHTML = 'AS-IS shows the Phase-1 baseline screenshot (the live dashboard needs auth and cannot be safely embedded). Live dashboard: <a href="http://127.0.0.1:7777/" target="_blank" rel="noopener" style="color:var(--rv-accent)">127.0.0.1:7777</a>';
        stage.appendChild(note);
      }
      document.getElementById('open-full').href = state.concept === 'asis' ? 'http://127.0.0.1:7777/' : url(state.concept, state.theme);
    } else {
      var cols = ['asis', 'a', 'b', 'c', 'd', 'e'];
      var availW = Math.max(300, (window.innerWidth - pad - 26 * (cols.length - 1)) / cols.length);
      availW = Math.min(availW, parseInt(state.vp, 10));
      cols.forEach(function (c) { stage.appendChild(deviceEl(c, availW)); });
      document.getElementById('open-full').href = url(state.concept === 'asis' ? 'a' : state.concept, state.theme);
    }
  }

  // rationale drawer
  function openRat() {
    var body = document.getElementById('rat-body'); body.innerHTML = '';
    ['a', 'b', 'c'].forEach(function (k) {
      var r = RAT[k];
      var el = document.createElement('div'); el.className = 'rat-concept';
      el.innerHTML = '<h3>' + r.name + '</h3><div class="tag">' + r.tag + '</div><dl><dt>Philosophy</dt><dd>' + r.philosophy + '</dd><dt>Best for</dt><dd>' + r.bestFor + '</dd><dt>Trade-off</dt><dd>' + r.tradeoff + '</dd></dl>';
      body.appendChild(el);
    });
    document.getElementById('rationale').hidden = false; document.getElementById('rat-scrim').hidden = false;
  }
  function closeRat() { document.getElementById('rationale').hidden = true; document.getElementById('rat-scrim').hidden = true; }

  segWire('mode-seg', 'mode', syncThemeAvail);
  segWire('vp-seg', 'vp');
  segWire('theme-seg', 'theme');
  selWire('concept', 'concept');
  selWire('page', 'page');
  document.getElementById('rationale-btn').addEventListener('click', openRat);
  document.getElementById('rat-close').addEventListener('click', closeRat);
  document.getElementById('rat-scrim').addEventListener('click', closeRat);
  window.addEventListener('resize', function () { clearTimeout(window._rvt); window._rvt = setTimeout(render, 150); });
  syncThemeAvail(); render();
})();
