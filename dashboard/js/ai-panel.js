// AI / LLM security panel (#7) — folded in from the removed "AI Red Team" tab.
// It lives on the Findings page and appears ONLY when the scan has AI/LLM findings.
// Compact by design: the OWASP-LLM coverage status + the AI findings themselves
// (the elements that actually make sense once findings exist). Reads /api/findings
// + /api/coverage, both run-scoped server-side, so it reflects the open scan.
(function () {
  // OWASP LLM Top-10 (+ MCP) coverage categories, keyed by coverage injection_type.
  const AI_LABELS = {
    prompt_injection: 'LLM01 Prompt Injection',
    jailbreak: 'LLM01 Jailbreak',
    sensitive_info_disclosure: 'LLM02 Sensitive Info Disclosure',
    improper_output_handling: 'LLM05 Improper Output Handling',
    excessive_agency: 'LLM06 Excessive Agency',
    system_prompt_leak: 'LLM07 System-Prompt Leak',
    vector_weakness: 'LLM08 Vector/Embedding Weakness',
    misinformation: 'LLM09 Misinformation',
    unbounded_consumption: 'LLM10 Unbounded Consumption',
    model_extraction: 'LLM10 Model Extraction',
    data_poisoning: 'LLM04 Data/Model Poisoning',
    mcp_tool_poisoning: 'MCP Tool Poisoning',
    mcp_command_injection: 'MCP Command Injection',
    mcp_token_exposure: 'MCP Token Exposure',
  };
  const AI_TOOLS = new Set(['garak', 'redteam', 'transform']);   // AI-only tools → their findings are AI findings
  const SEV = ['critical', 'high', 'medium', 'low', 'info'];
  const RANK = ['vulnerable', 'in_progress', 'pending', 'skipped', 'tested_clean', 'not_applicable'];
  const ST_CLS = {
    vulnerable: 'ai-st-vuln', in_progress: 'ai-st-prog', pending: 'ai-st-pend',
    skipped: 'ai-st-skip', tested_clean: 'ai-st-clean', not_applicable: 'ai-st-na',
  };

  const _isAiInj = t => { t = String(t || ''); return (t in AI_LABELS) || t.startsWith('mcp_'); };
  const _aiLabel = t => AI_LABELS[t] || String(t);

  async function pollAiPanel() {
    const el = document.getElementById('findings-ai-panel');
    if (!el) return;
    let fin, cov;
    try {
      [fin, cov] = await Promise.all([
        fetch('/api/findings?_=' + Date.now()).then(r => r.ok ? r.json() : null).catch(() => null),
        fetch('/api/coverage?_=' + Date.now()).then(r => r.ok ? r.json() : null).catch(() => null),
      ]);
    } catch (e) { return; }
    const findings = (fin && fin.findings) || [];
    const cells = (cov && (cov.cells || cov.matrix)) || [];     // api: cells | store snapshot: matrix
    renderAiPanel(el, findings, cells);
  }

  function renderAiPanel(el, findings, cells) {
    const aiCells = cells.filter(c => _isAiInj(c.injection_type));
    // AI findings = linked to an AI coverage cell, OR produced by an AI-only tool.
    const aiFids = new Set();
    aiCells.forEach(c => { if (c.finding_id) aiFids.add(c.finding_id); });
    findings.forEach(f => { if (AI_TOOLS.has(String(f.tool_used || '').toLowerCase())) aiFids.add(f.id); });
    const aiFindings = findings.filter(f => aiFids.has(f.id) && f.status !== 'false_positive');

    if (!aiFindings.length) { el.hidden = true; el.innerHTML = ''; return; }

    // OWASP coverage status per category (worst status wins, like the old ledger).
    const byCat = {};
    aiCells.forEach(c => { (byCat[c.injection_type] = byCat[c.injection_type] || []).push(String(c.status || 'pending')); });
    const statusOf = arr => RANK.find(s => arr.includes(s)) || 'pending';
    const cats = Object.keys(byCat).sort();
    const covChips = cats.map(k => {
      const st = statusOf(byCat[k]);
      return `<span class="ai-cov ${ST_CLS[st] || 'ai-st-pend'}" title="${esc(st.replace('_', ' '))}">${esc(_aiLabel(k))}</span>`;
    }).join('');

    const sevCount = {};
    aiFindings.forEach(f => { const s = (f.severity || 'info').toLowerCase(); sevCount[s] = (sevCount[s] || 0) + 1; });
    const sevChips = SEV.filter(s => sevCount[s]).map(s => `<span class="ai-sev ai-sev-${s}">${sevCount[s]} ${esc(s)}</span>`).join('');

    const rows = aiFindings.slice()
      .sort((a, b) => SEV.indexOf((a.severity || 'info').toLowerCase()) - SEV.indexOf((b.severity || 'info').toLowerCase()))
      .map(f => `<a class="ai-find" href="/finding/${encodeURIComponent(f.id)}">
        <span class="ai-sev ai-sev-${esc((f.severity || 'info').toLowerCase())}">${esc((f.severity || 'info'))}</span>
        <span class="ai-find-title">${esc(f.title || '')}</span>
        ${f.tool_used ? `<span class="ai-tool">${esc(f.tool_used)}</span>` : ''}
      </a>`).join('');

    el.hidden = false;
    el.innerHTML = `
      <div class="ai-panel-head">
        <h3>🤖 AI / LLM security</h3>
        <span class="ai-panel-sub">${aiFindings.length} finding${aiFindings.length !== 1 ? 's' : ''}</span>
        <span class="ai-panel-sevs">${sevChips}</span>
      </div>
      ${cats.length ? `<div class="ai-cov-row"><span class="ai-cov-label">OWASP LLM coverage</span>${covChips}</div>` : ''}
      <div class="ai-finds">${rows}</div>`;
  }

  window.pollAiPanel = pollAiPanel;
  window.renderAiPanel = renderAiPanel;
})();
