  async function pollSkills() {
    if (scanDone) return;
    try {
      const r = await fetch(`/api/session?_=${Date.now()}`);
      if (!r.ok) return;
      _skillsSession = await r.json();
      // PR-E: per-skill USAGE metric (invocation count + per-instance covered/discovered/
      // pending) from the Surface-Coverage Ledger. Best-effort — the /api/skill-usage route
      // exists only once the ledger backend is present; if absent the card still shows the
      // invocation count derived from skill_history.
      try {
        const ru = await fetch(`/api/skill-usage?_=${Date.now()}`);
        _skillsSession._skillUsage = ru.ok ? await ru.json() : null;
      } catch { _skillsSession._skillUsage = null; }
      // Per-skill endpoint attribution + the TRUE invocation count, derived read-side
      // from quick_log (skill_history is deduped to 1/skill, so it alone can't count
      // re-invocations). Drives the "ran N×" count and the endpoint-coverage table.
      try {
        const re = await fetch(`/api/skill-endpoints?_=${Date.now()}`);
        _skillsSession._skillEndpoints = re.ok ? await re.json() : null;
      } catch { _skillsSession._skillEndpoints = null; }
      renderSkills();
      // Update tab badge
      const history = _skillsSession.skill_history || [];
      const invokedNames = new Set(history.map(h => h.skill).filter(Boolean));
      const btn = document.getElementById('tab-btn-skills');
      if (btn) btn.textContent = `Skills (${invokedNames.size}/${SKILLS_CATALOG.length})`;
    } catch { /* ignore */ }
  }

  // Generic recall-usage metric (where + how much recall is used this scan).
  // Empty-but-muted when no recall has fired this scan; silent of specifics otherwise.
  function _recallUsageHtml(ru) {
    if (!ru?.total) {
      return '<div style="font-size:var(--fs-xs);color:var(--text-dim);margin-top:.5rem;width:100%">&#128269; Recall: none yet this scan</div>';
    }
    const byTier = Object.entries(ru.by_tier || {}).sort((a, b) => b[1] - a[1])
      .map(([t, n]) => `<span style="color:var(--purple)">${esc(t)}</span>&#183;${n}`).join('  ');
    const bySkill = Object.entries(ru.by_skill || {}).sort((a, b) => b[1] - a[1]).slice(0, 6)
      .map(([k, n]) => `${esc(k)}&#183;${n}`).join('  ');
    const recent = (ru.recent || []).slice(-4).reverse().map(r =>
      `<div style="color:var(--text-muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis">` +
      `&#8220;${esc(r.query)}&#8221; &#8594; ${r.hits} hit${r.hits === 1 ? '' : 's'} ` +
      `<span style="color:var(--text-dim)">[${esc((r.tiers || []).join('+'))}${r.skill ? ' &#183; ' + esc(r.skill) : ''}]</span></div>`
    ).join('');
    return (
      '<div style="width:100%;margin-top:.5rem;padding:.5rem .6rem;background:var(--bg-deep);border:1px solid var(--border-subtle);border-radius:var(--r-md);font-size:var(--fs-sm)">' +
        `<div style="color:#f0f6fc"><strong>&#128269; Recall</strong>: ${ru.total} call${ru.total === 1 ? '' : 's'} &#183; ${ru.total_hits} hit${ru.total_hits === 1 ? '' : 's'}</div>` +
        (byTier ? `<div style="color:var(--text-muted);margin-top:.25rem">by tier: ${byTier}</div>` : '') +
        (bySkill ? `<div style="color:var(--text-muted);margin-top:.15rem">by skill: ${bySkill}</div>` : '') +
        (recent ? `<div style="margin-top:.3rem;border-top:1px solid var(--border-subtle);padding-top:.3rem">${recent}</div>` : '') +
      '</div>'
    );
  }

  function renderSkills() {
    const wrap   = document.getElementById('skills-wrap');
    const sumWrap = document.getElementById('skills-summary');
    const s = _skillsSession;

    if (!s || !s.target) {
      wrap.innerHTML = '<div class="empty-placeholder">No skills used yet. Each testing playbook Smith runs shows up here.</div>';
      sumWrap.innerHTML = '';
      return;
    }

    // Build invoked-skills map: name → first history entry
    // pentester is always shown as invoked since all scans flow through it
    const history = s.skill_history || [];
    const invokedMap = { pentester: { skill: 'pentester', reason: 'default orchestrator' } };
    for (const h of history) {
      if (h.skill && !invokedMap[h.skill]) invokedMap[h.skill] = h;
    }

    // Build required-skills map: name → gate info
    const requiredMap = {};
    for (const gate of ((window._phaseData || {}).gates || [])) {
      for (const skill of gate.required_skills) {
        if (!requiredMap[skill]) requiredMap[skill] = (s.gates || []).find(g => g.id === gate.id) || gate;
      }
    }

    const invokedCount  = Object.keys(invokedMap).length;
    const requiredCount = Object.keys(requiredMap).length;

    sumWrap.innerHTML = [
      `<span class="cov-stat cov-tested">${invokedCount} / ${SKILLS_CATALOG.length} invoked</span>`,
      requiredCount
        ? `<span class="cov-stat cov-vulnerable">${requiredCount} gate-required</span>`
        : '',
      `<span class="skills-active">active skill <strong>${s.skill ? '/' + esc(s.skill) : '—'}</strong></span>`,
    ].join('') + _recallUsageHtml(s.recall_usage);

    // Group skills
    const groups = {};
    for (const sk of SKILLS_CATALOG) {
      if (!groups[sk.group]) groups[sk.group] = [];
      groups[sk.group].push(sk);
    }

    let html = '<div class="skills-grid">';
    for (const [groupName, skills] of Object.entries(groups)) {
      html += `<div class="skills-group-header">${esc(groupName)}</div>`;
      for (const sk of skills) {
        const inv  = invokedMap[sk.name];
        const req  = requiredMap[sk.name];
        const isActive = s.skill === sk.name;
        let cardClass = 'skill-card';
        if (inv)  cardClass += ' invoked';
        if (req && !inv) cardClass += ' required';

        const statusIcon = inv
          ? '<span class="skill-status" style="color:var(--green)">&#10003;</span>'
          : req
            ? '<span class="skill-status" style="color:var(--sev-medium)">&#9888;</span>'
            : '<span class="skill-status" style="color:var(--border)">&#9711;</span>';

        const nameClass = inv ? 'skill-name invoked-name' : 'skill-name';
        const activeDot = isActive ? ' <span style="font-size:var(--fs-2xs);color:var(--purple);background:rgba(88,166,255,.15);padding:.1rem .3rem;border-radius:var(--r-sm);font-style:normal">ACTIVE</span>' : '';

        // TRUE invocation count from quick_log (skill_history is deduped to one entry per
        // skill, so counting it always yielded 1 — the "only ran once" bug). Fall back to
        // the deduped count only if the endpoints route is unavailable.
        const epBySkill = (s._skillEndpoints && s._skillEndpoints.by_skill) || {};
        const runs = (epBySkill[sk.name] && epBySkill[sk.name].invocations)
          || (history.filter(h => h.skill === sk.name).length + (sk.name === 'pentester' ? 1 : 0));

        let meta = '';
        if (inv) {
          const ts = inv.timestamp ? new Date(inv.timestamp).toLocaleTimeString() : '';
          const chainedFrom = inv.chained_from ? `<div class="skill-chained">chained from /${esc(inv.chained_from)}</div>` : '';
          const reason = inv.reason && inv.reason !== 'session start'
            ? `<div class="skill-reason">${esc(inv.reason)}</div>`
            : '';
          const ranLabel = runs > 1 ? ` · ran ${runs}×` : '';
          meta = `<div class="skill-invoked-at">Invoked${ts ? ' at ' + ts : ''}${ranLabel}</div>${reason}${chainedFrom}`;
        } else if (req) {
          meta = `<div><span class="skill-required-badge">GATE REQUIRED</span></div>
                  <div class="skill-gate-reason">${esc(req.trigger)}</div>`;
        }

        // PR-E: WHERE the skill was used — per-instance coverage from the ledger. Each
        // discovered surface instance is a chip: ✓ covered (green) / ✗ uncovered (amber).
        // Surfaces the re-invocation gap visually (e.g. ai-redteam covered 1/2 AI endpoints).
        let usageHtml = '';
        const u = s._skillUsage && s._skillUsage[sk.name];
        if (u && ((u.discovered || []).length || (u.covered || []).length)) {
          const covered = new Set(u.covered || []);
          const discovered = u.discovered || [];
          const unit = esc(u.unit || 'instance');
          const nCov = covered.size, nDisc = discovered.length;
          const nPend = (u.pending || []).length;
          const chips = discovered.map(k => {
            const done = covered.has(k);
            const short = k.length > 30 ? k.slice(0, 29) + '…' : k;
            return `<span title="${esc(k)}" style="font-size:var(--fs-2xs);padding:.08rem .3rem;border-radius:var(--r-sm);`
              + `background:${done ? 'rgba(63,185,80,.14)' : 'rgba(210,153,34,.14)'};`
              + `color:${done ? 'var(--green)' : 'var(--sev-medium)'}">${done ? '✓' : '✗'} ${esc(short)}</span>`;
          }).join('');
          usageHtml = `<div style="margin-top:.4rem">`
            + `<span style="font-size:var(--fs-2xs);color:var(--green)">${nCov}/${nDisc} ${unit} covered</span>`
            + (nPend ? `<span style="font-size:var(--fs-2xs);color:var(--sev-medium);margin-left:.45rem">${nPend} uncovered</span>` : '')
            + `<div style="margin-top:.25rem;display:flex;flex-wrap:wrap;gap:.25rem">${chips}</div></div>`;
        }

        // WHERE this skill ran — the endpoints it actually worked (from quick_log). The
        // inverse endpoint-coverage table below shows where a skill is MISSING, to steer.
        let epHtml = '';
        const eu = epBySkill[sk.name];
        if (eu && (eu.endpoints || []).length) {
          const top = eu.endpoints.slice(0, 6).map(e => {
            const short = e.endpoint.length > 34 ? '…' + e.endpoint.slice(-33) : e.endpoint;
            return `<span title="${esc(e.endpoint)}" style="font-size:var(--fs-2xs);padding:.08rem .3rem;border-radius:var(--r-sm);background:var(--bg-deep);color:var(--text-muted)">${esc(short)} <span style="color:var(--text-dim)">×${e.calls}</span></span>`;
          }).join('');
          const more = eu.endpoint_count > 6
            ? `<span style="font-size:var(--fs-2xs);color:var(--text-dim)">+${eu.endpoint_count - 6} more</span>` : '';
          epHtml = `<div style="margin-top:.35rem"><div style="font-size:var(--fs-2xs);color:var(--text-dim);margin-bottom:.2rem">endpoints worked</div>`
            + `<div style="display:flex;flex-wrap:wrap;gap:.25rem">${top}${more}</div></div>`;
        }

        html += `<div class="${cardClass}">
          ${statusIcon}
          <div class="skill-body">
            <div class="${nameClass}">/${esc(sk.name)}${activeDot}</div>
            <div class="skill-desc">${esc(sk.desc)}</div>
            ${meta}
            ${usageHtml}
            ${epHtml}
          </div>
        </div>`;
      }
    }
    html += '</div>';
    wrap.innerHTML = html;

    renderEndpointCoverage(s._skillEndpoints);
  }

  // ── Endpoint coverage (skill × endpoint) + one-click steer ──────────────────
  // Inverse view of the skill→endpoint map: which skills touched each endpoint, so
  // the operator can spot a gap (an endpoint a skill never ran against) and steer a
  // skill onto it via the existing POST /api/steer. Read-side only; no engine change.
  let _epFilter = '';
  let _epGapsOnly = false;

  function renderEndpointCoverage(data) {
    const wrap = document.getElementById('skill-endpoints-wrap');
    if (!wrap) return;
    const rows = (data && data.by_endpoint) || [];
    if (!rows.length) {
      wrap.innerHTML = '<div class="empty-placeholder" style="margin-top:.5rem">No endpoint activity captured yet this scan.</div>';
      return;
    }
    const catalog = (typeof SKILLS_CATALOG !== 'undefined' ? SKILLS_CATALOG.map(s => s.name) : []);
    const flt = _epFilter.trim().toLowerCase();
    const shown = rows.filter(r =>
      (!flt || r.endpoint.toLowerCase().includes(flt)) &&
      (!_epGapsOnly || (r.skills || []).length <= 1)
    ).slice(0, 200);
    const gapCount = rows.filter(r => (r.skills || []).length <= 1).length;
    const skillOpts = catalog.map(n => `<option value="${esc(n)}">/${esc(n)}</option>`).join('');

    const controls =
      `<div style="display:flex;gap:.6rem;align-items:center;flex-wrap:wrap;margin:.4rem 0 .6rem">
         <input id="ep-filter" placeholder="filter endpoints…" value="${esc(_epFilter)}"
           style="flex:1;min-width:160px;padding:.3rem .5rem;background:var(--bg-deep);border:1px solid var(--border-subtle);border-radius:var(--r-md);color:var(--text)">
         <label style="font-size:var(--fs-sm);color:var(--text-muted);display:flex;align-items:center;gap:.3rem;cursor:pointer">
           <input type="checkbox" id="ep-gaps" ${_epGapsOnly ? 'checked' : ''}> gaps only (≤1 skill, ${gapCount})</label>
         <span style="font-size:var(--fs-xs);color:var(--text-dim)">${rows.length} endpoints · showing ${shown.length}</span>
       </div>`;

    const body = shown.map(r => {
      const gap = (r.skills || []).length <= 1;
      const chips = (r.skills || []).map(sn =>
        `<span style="font-size:var(--fs-2xs);padding:.05rem .3rem;border-radius:var(--r-sm);background:rgba(63,185,80,.14);color:var(--green)">/${esc(sn)}</span>`
      ).join(' ');
      return `<tr style="border-top:1px solid var(--border-subtle);${gap ? 'background:rgba(210,153,34,.07)' : ''}">
        <td style="padding:.3rem .4rem;font-family:var(--mono,monospace);font-size:var(--fs-xs);word-break:break-all">${esc(r.endpoint)}</td>
        <td style="padding:.3rem .4rem;text-align:right;color:var(--text-dim)">${r.calls}</td>
        <td style="padding:.3rem .4rem">${chips || '<span style="color:var(--text-dim)">—</span>'}</td>
        <td style="padding:.3rem .4rem;white-space:nowrap">
          <select class="ep-steer-sel" style="font-size:var(--fs-2xs);background:var(--bg-deep);border:1px solid var(--border-subtle);color:var(--text);border-radius:var(--r-sm)">${skillOpts}</select>
          <button class="ep-steer-btn" data-ep="${esc(r.endpoint)}" title="Tell Smith to run the selected skill against this endpoint"
            style="font-size:var(--fs-2xs);cursor:pointer;background:var(--purple,#58a6ff);color:#fff;border:none;border-radius:var(--r-sm);padding:.15rem .4rem;margin-left:.2rem">⟳ steer</button>
        </td></tr>`;
    }).join('');

    wrap.innerHTML = controls +
      `<div style="overflow:auto;max-height:60vh;border:1px solid var(--border-subtle);border-radius:var(--r-md)">
        <table style="width:100%;border-collapse:collapse;font-size:var(--fs-sm)">
          <thead><tr style="position:sticky;top:0;background:var(--bg-deep);text-align:left;z-index:1">
            <th style="padding:.35rem .4rem">Endpoint</th><th style="padding:.35rem .4rem;text-align:right">calls</th>
            <th style="padding:.35rem .4rem">tested by</th><th style="padding:.35rem .4rem">steer</th></tr></thead>
          <tbody>${body}</tbody></table></div>
       <div id="ep-steer-status" style="font-size:var(--fs-xs);color:var(--text-muted);margin-top:.45rem"></div>`;

    const fi = document.getElementById('ep-filter');
    if (fi) fi.oninput = (e) => {
      _epFilter = e.target.value; renderEndpointCoverage(data);
      const x = document.getElementById('ep-filter');
      if (x) { x.focus(); x.setSelectionRange(x.value.length, x.value.length); }
    };
    const gi = document.getElementById('ep-gaps');
    if (gi) gi.onchange = (e) => { _epGapsOnly = e.target.checked; renderEndpointCoverage(data); };
    wrap.querySelectorAll('.ep-steer-btn').forEach(btn => {
      btn.onclick = () => {
        const sel = btn.parentElement.querySelector('.ep-steer-sel');
        const skill = sel && sel.value;
        if (skill) steerSkillAtEndpoint(skill, btn.getAttribute('data-ep'));
      };
    });
  }

  async function steerSkillAtEndpoint(skill, endpoint) {
    const status = document.getElementById('ep-steer-status');
    const msg = `Run /${skill} against ${endpoint} — operator-directed. This endpoint appears untested (or under-tested) by /${skill}; register it if needed and test it there before completing the assessment.`;
    if (status) status.textContent = `Sending: run /${skill} on ${endpoint}…`;
    try {
      const r = await fetch('/api/steer', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: msg }),
      });
      const j = await r.json().catch(() => ({}));
      if (status) {
        status.textContent = (r.ok && j.ok)
          ? `✓ Steered /${skill} → ${endpoint}${j.resumed ? ' (woke idle scan)' : ''}. Smith picks it up on its next tool call.`
          : `✗ Steer failed: ${esc(j.error || ('HTTP ' + r.status))}`;
      }
    } catch (e) {
      if (status) status.textContent = `✗ Steer failed: ${esc(String(e))}`;
    }
  }

  // ── QA Agent tab ──────────────────────────────────────────────────────────
  let _qaData = null;

  const QL_ICONS = { SKILL: '🎯', TOOL: '🔧', SPIDER: '🕷', FINDING: '🔍', COVERAGE: '📋', QA_REPLY: '💬' };
  const QL_LABELS = { SKILL: 'SKILL', TOOL: 'TOOL', SPIDER: 'SPIDER', FINDING: 'FINDING', COVERAGE: 'COVERAGE', QA_REPLY: 'QA_REPLY' };

  function _qlTime(ts) {
    try { return new Date(ts).toLocaleTimeString([], {hour:'2-digit', minute:'2-digit'}); }
    catch { return ''; }
  }

  function _qlDesc(e) {
    if (e.type === 'SKILL')    return `<span class="ql-type SKILL">${esc(e.name)}</span>${e.reason ? ' — ' + esc(e.reason) : ''}`;
    if (e.type === 'TOOL') {
      // kali entries now carry the actual command + outcome; others keep the target.
      const detail = e.command
        ? ` <code class="ql-cmd" title="${esc(e.command)}">${esc(e.command)}</code>`
        : (e.target ? ' → ' + esc(e.target) : '');
      const to  = e.timed_out ? ' <span class="ql-timeout" title="a request hit its time bound — possible time-based-blind / SSRF / slow endpoint">⏱ timed out</span>' : '';
      const dur = e.duration_s != null ? ' (' + e.duration_s + 's)' : '';
      return `<span class="ql-type TOOL">${esc(e.name)}</span>${detail}${to}${dur}`;
    }
    if (e.type === 'SPIDER')   return `<span class="ql-type SPIDER">SPIDER</span> ${e.endpoints_found ?? '?'} endpoints found${e.target ? ' — ' + esc(e.target) : ''}`;
    if (e.type === 'FINDING')  return `<span class="ql-type FINDING">${esc(e.severity?.toUpperCase() || 'FINDING')}</span> ${esc(e.title || '')}`;
    if (e.type === 'COVERAGE') return `<span class="ql-type COVERAGE">COVERAGE</span> ${e.registered ?? '?'} endpoints · ${e.tested ?? 0} tested · ${e.pending ?? 0} pending`;
    if (e.type === 'QA_REPLY') {
      const msg = (e.message || '').slice(0, 180);
      return `<span class="ql-type COVERAGE">QA_REPLY</span> ${esc(msg)}${(e.message || '').length > 180 ? '…' : ''}`;
    }
    return esc(JSON.stringify(e));
  }
