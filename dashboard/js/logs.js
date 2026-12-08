  function onLogFileChange() {
    _selectedLogFile = document.getElementById('log-file-select').value;
    pollLogs();
  }

  async function pollLogs() {
    if (scanDone) return;
    try {
      const qs = _selectedLogFile ? `&file=${encodeURIComponent(_selectedLogFile)}` : '';
      const r  = await fetch(`/api/logs?_=${Date.now()}${qs}`);
      if (!r.ok) return;
      const data = await r.json();

      // Populate file selector (preserve current selection)
      const sel   = document.getElementById('log-file-select');
      const files = data.files || [];
      const prev  = sel.value;
      while (sel.options.length > 1) sel.remove(1);
      for (const f of files) {
        const opt = document.createElement('option');
        opt.value = f;
        opt.textContent = f;
        sel.appendChild(opt);
      }
      if (prev) sel.value = prev;

      _logLines = data.lines || [];
      renderLogs();
    } catch { /* ignore */ }
  }

  function classifyLine(line) {
    if (line.includes('TOOL_CALL'))   return 'tool-call';
    if (line.includes('TOOL_RESULT')) return 'tool-result';
    if (line.includes('FINDING'))     return 'finding';
    if (line.includes('NOTE'))        return 'note';
    if (line.includes('DIAGRAM'))     return 'diagram';
    if (line.includes('WARNING'))     return 'warning';
    if (line.includes('ERROR'))       return 'error';
    return '';
  }

  function renderLogs() {
    const q      = document.getElementById('log-filter').value.toLowerCase();
    const out    = document.getElementById('log-output');
    const scroll = document.getElementById('log-autoscroll').checked;
    const lines  = q ? _logLines.filter(l => l.toLowerCase().includes(q)) : _logLines;
    out.innerHTML = lines.map(l => {
      const cls = classifyLine(l);
      return `<div class="log-line ${cls}">${esc(l)}</div>`;
    }).join('');
    if (scroll) out.scrollTop = out.scrollHeight;
  }

  // ── Helpers ───────────────────────────────────────────────────────────────
  function esc(s) {
    return String(s ?? '')
      .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }

  // ── Chain-of-thought telemetry (Logs tab, right pane) ───────────────────────
  // Streams the LLM's reasoning SIGNAL (decision + note + finding events) from the
  // same /api/session-log feed the Session Log tab uses — no new backend. Newest
  // session, reasoning channel only, rendered as a compact live telemetry feed
  // alongside the raw pentest.log. A richer card than the Session Log row: a
  // decision unfolds its goal → hypothesis → technique/tool → expected signals →
  // stop condition → alternatives → why, plus a confidence chip when captured.
  let _cotEvents = [];
  const _COT_TYPES = ['decision', 'note', 'finding'];

  async function pollCot() {
    // Deliberately NOT gated on scanDone: you review the chain of thought after a
    // scan too. switchTab triggers the first load; main.js only auto-refreshes
    // while the scan is live (mirrors pollSessionLog).
    try {
      const r = await fetch(`/api/session-log?_=${Date.now()}`);
      if (!r.ok) return;
      const data = await r.json();
      _cotEvents = (data.events || []).filter(ev => _COT_TYPES.includes(ev.event_type));
      const meta = document.getElementById('cot-meta');
      if (meta) {
        const n = _cotEvents.length;
        const which = data.session ? ` · ${data.session.slice(0, 8)}` : '';
        // The server caps the stream at _MAX_EVENTS; surface that the window is
        // partial, as the Session Log tab does, so a long scan isn't silently clipped.
        const trimmed = data.truncated ? ' · older trimmed' : '';
        meta.textContent = n ? `${n} reasoning event(s)${trimmed}${which}` : '';
      }
      renderCot();
    } catch { /* fail-soft, like the raw-log poll */ }
  }

  // A decision's reasoning fields are captured_field objects ({value, capture_mode}).
  // Return the value, or null when the agent did not record it (not_captured).
  function _cotCaptured(field) {
    if (!field || typeof field !== 'object') return null;
    return field.capture_mode === 'not_captured' ? null : field.value;
  }

  // The visible text a card shows, for the filter. Mirrors session-log's
  // "filter on rendered text": filtering ev.payload's raw JSON would match
  // structural keys (every decision carries provenance "model", "value",
  // "capture_mode") and still couldn't match the type word, since event_type
  // lives on ev, not ev.payload.
  function _cotFlat(ev) {
    const p = ev.payload || {};
    if (ev.event_type === 'note')    return p.message || '';
    if (ev.event_type === 'finding') return `${p.severity || ''} ${p.title || ''} ${p.target || ''}`;
    if (ev.event_type === 'decision') {
      const parts = [p.goal, p.hypothesis, p.technique, p.chosen_tool,
                     (p.operation && p.operation !== 'call') ? p.operation : '', p.explanation];
      for (const f of [p.expected_signals, p.stop_condition, p.alternatives_considered]) {
        const v = _cotCaptured(f);
        if (Array.isArray(v)) parts.push(v.join(' '));
        else if (v != null)   parts.push(String(v));
      }
      return parts.filter(Boolean).join(' ');
    }
    return '';
  }

  function _cotConf(p) {
    const c = _cotCaptured(p.confidence);
    if (c == null) return '';
    const n = Number(c);
    if (isNaN(n)) return `conf ${String(c)}`;
    return `conf ${n <= 1 ? Math.round(n * 100) + '%' : String(c)}`;
  }

  function _cotDecisionBody(p) {
    const bits = [];
    if (p.goal) bits.push(`<div class="cot-goal">${esc(p.goal)}</div>`);
    if (p.hypothesis) bits.push(`<div class="cot-line"><span class="cot-k">hypothesis:</span> ${esc(p.hypothesis)}</div>`);
    const line2 = [p.technique, p.chosen_tool && `tool: ${p.chosen_tool}`,
                   (p.operation && p.operation !== 'call') ? p.operation : '']
                  .filter(Boolean).join('  ·  ');
    if (line2) bits.push(`<div class="cot-line">→ ${esc(line2)}</div>`);
    const sig = _cotCaptured(p.expected_signals);
    if (Array.isArray(sig) && sig.length) bits.push(`<div class="cot-line"><span class="cot-k">expect:</span> ${esc(sig.join(', '))}</div>`);
    const stop = _cotCaptured(p.stop_condition);
    if (stop) bits.push(`<div class="cot-line"><span class="cot-k">stop when:</span> ${esc(stop)}</div>`);
    const alts = _cotCaptured(p.alternatives_considered);
    if (Array.isArray(alts) && alts.length) bits.push(`<div class="cot-line"><span class="cot-k">alternatives:</span> ${esc(alts.join(', '))}</div>`);
    if (p.explanation) bits.push(`<div class="cot-why">${esc(p.explanation)}</div>`);
    return bits.join('');
  }

  function renderCot() {
    const out = document.getElementById('cot-output');
    if (!out) return;
    const scroll = document.getElementById('cot-autoscroll')?.checked;
    const q = (document.getElementById('cot-filter')?.value || '').toLowerCase();
    let events = _cotEvents;
    if (q) events = events.filter(ev => (ev.event_type + ' ' + _cotFlat(ev)).toLowerCase().includes(q));
    if (!events.length) {
      out.innerHTML = `<div class="empty-placeholder">${q
        ? 'No reasoning matches that filter.'
        : "No reasoning captured yet. Smith's decisions, notes and findings stream here as it works."}</div>`;
      return;
    }
    out.innerHTML = events.map(ev => {
      const p   = ev.payload || {};
      const ts  = ev.occurred_at ? new Date(ev.occurred_at).toLocaleTimeString('en-GB') : '--:--:--';
      const seq = ev.sequence != null ? String(ev.sequence).padStart(3, '0') : '···';
      const head = (label, extra = '') =>
        `<div class="cot-head"><span class="cot-badge">${label}</span>` +
        `<span class="cot-time">${esc(ts)} · ${esc(seq)}</span>${extra}</div>`;
      if (ev.event_type === 'decision') {
        const conf = _cotConf(p);
        return `<div class="cot-item cot-decision">` +
          head('DECISION', conf ? `<span class="cot-conf">${esc(conf)}</span>` : '') +
          _cotDecisionBody(p) + `</div>`;
      }
      if (ev.event_type === 'note') {
        return `<div class="cot-item cot-note">` + head('NOTE') +
          `<div class="cot-line">${esc(p.message || '')}</div></div>`;
      }
      // finding — the chain's outcome (accent by its real severity)
      const sev = String(p.severity || 'info').toLowerCase();
      const sevCls = ['critical', 'high', 'medium', 'low', 'info'].includes(sev) ? sev : 'info';
      return `<div class="cot-item cot-finding cot-sev-${sevCls}">` + head('FINDING') +
        `<div class="cot-line">[${esc((p.severity || '').toUpperCase())}] ${esc(p.title || '')}` +
        `${p.target ? ' @ ' + esc(p.target) : ''}</div></div>`;
    }).join('');
    if (scroll) out.scrollTop = out.scrollHeight;
  }

  // ── Skills tab ────────────────────────────────────────────────────────────
  const SKILLS_CATALOG = [
    // Orchestration
    { name: 'pentester',              group: 'Orchestration',  desc: 'Full pentest orchestrator — recon, exploitation, reporting' },
    // Reconnaissance
    { name: 'osint',                  group: 'Recon',          desc: 'OSINT — subdomain enum, email harvest, Shodan, CT logs, Wayback' },
    { name: 'ssl-tls-audit',          group: 'Recon',          desc: 'TLS/SSL audit — protocol versions, ciphers, certificate chain' },
    { name: 'email-security',         group: 'Recon',          desc: 'Email security — SPF/DKIM/DMARC, open relay, spoofing' },
    // Exploitation
    { name: 'web-exploit',            group: 'Exploitation',   desc: 'Web exploitation — SQLi, XSS, SSTI, SSRF, auth bypass, business logic' },
    { name: 'codebase',               group: 'Exploitation',   desc: 'White-box OWASP ASVS 5.0 source code review' },
    { name: 'ai-redteam',             group: 'Exploitation',   desc: 'AI/LLM red-team — OWASP LLM Top 10, prompt injection, jailbreaks' },
    { name: 'credential-audit',       group: 'Exploitation',   desc: 'Credential testing — brute-force, spraying, MFA bypass, JWT attacks' },
    { name: 'analyze-cve',            group: 'Exploitation',   desc: 'CVE exploitability analysis — code path tracing, Burp PoC' },
    { name: 'metasploit',             group: 'Exploitation',   desc: 'Exploit validation and exploitation via Metasploit Framework' },
    { name: 'aikido-triage',          group: 'Exploitation',   desc: 'Triage Aikido security CSV against local codebase' },
    { name: 'param-fuzz',             group: 'Exploitation',   desc: 'Auth stripping, type confusion, boundary values, mass assignment, token entropy analysis' },
    { name: 'business-logic',         group: 'Exploitation',   desc: 'Business logic — value/quantity abuse, workflow bypass, BOLA/BFLA, replay, quota bypass' },
    { name: 'api-security',           group: 'Exploitation',   desc: 'OWASP API Top 10 — BOLA/IDOR, BFLA, mass assignment, GraphQL/gRPC, SSRF' },
    { name: 'oauth-security',         group: 'Exploitation',   desc: 'OAuth 2.0 / OIDC — redirect_uri bypass, PKCE downgrade, state CSRF, token leakage' },
    { name: 'saml-sso',               group: 'Exploitation',   desc: 'SAML SSO — signature wrapping (XSW), assertion forgery, IdP/audience confusion' },
    { name: 'supply-chain',           group: 'Exploitation',   desc: 'Supply chain — dependency confusion, typosquatting, malicious packages, build integrity' },
    { name: 'colang-gen',             group: 'Exploitation',   desc: 'NeMo Guardrails Colang generation — allow-list flows, AI firewall config' },
    // Post-Exploitation
    { name: 'post-exploit',           group: 'Post-Exploit',   desc: 'Privesc (Linux/Windows), persistence, credential harvesting, pivot' },
    { name: 'reverse-shell',          group: 'Post-Exploit',   desc: 'Reverse shell payload generation and listener management' },
    { name: 'lateral-movement',       group: 'Post-Exploit',   desc: 'Pass-the-hash, Kerberoasting, NTLM relay, WMI/WinRM abuse' },
    { name: 'container-k8s-security', group: 'Post-Exploit',   desc: 'Container escape, K8s RBAC, pod security, etcd, secret enumeration' },
    { name: 'cloud-security',         group: 'Post-Exploit',   desc: 'AWS/Azure/GCP — IAM escalation, public storage, serverless, IMDS' },
    { name: 'cloud-identity-federation', group: 'Post-Exploit', desc: 'Cloud identity federation — OIDC CI/CD trust abuse, workload identity, SSRF→IMDS→creds' },
    { name: 'ad-assessment',          group: 'Post-Exploit',   desc: 'Active Directory — GPO, ADCS (ESC1-8), BloodHound paths, trusts' },
    { name: 'network-assess',         group: 'Post-Exploit',   desc: 'VLAN hopping, ARP spoofing, LLMNR/NBT-NS, SNMP, NFS, segmentation' },
    // Mobile
    { name: 'mobile-pentest-plan',    group: 'Mobile',         desc: 'Mobile pentest orchestrator — fingerprint APK/IPA, scope MASVS baseline, dispatch' },
    { name: 'android-security',       group: 'Mobile',         desc: 'Android OWASP MASVS/MASTG — APK static/dynamic, storage, crypto, IPC, WebView' },
    { name: 'ios-security',           group: 'Mobile',         desc: 'iOS OWASP MASVS/MASTG — IPA static/dynamic, Keychain, ATS, URL schemes, pinning' },
    { name: 'masvs-checklist',        group: 'Mobile',         desc: 'OWASP MASVS 2.0 compliance matrix mapped to MASTG test IDs' },
    // Reporting
    { name: 'threat-modeling',        group: 'Reporting',      desc: 'PASTA framework + 4-question threat model with STRIDE analysis' },
    { name: 'compliance',             group: 'Reporting',      desc: 'OWASP ASVS 5.0 compliance matrix — 346 controls, per-control evidence, HTML report' },
    { name: 'remediate',              group: 'Reporting',      desc: 'Fix vulnerabilities in source code with patch generation' },
    { name: 'report',                 group: 'Reporting',      desc: 'Generate a styled PDF penetration-test report from findings.json' },
    { name: 'request-cves',           group: 'Reporting',      desc: 'Generate MITRE CVE request packages and GitHub Security Advisory drafts' },
    { name: 'gh-export',              group: 'Reporting',      desc: 'Format all confirmed findings as GitHub issue markdown blocks' },
  ];

  let _skillsSession = null;
