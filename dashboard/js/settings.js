// ── Settings tab ─────────────────────────────────────────────────────────────
// Operator config written to .env: alert channels (Telegram/Slack/Discord) +
// status pings, the out-of-band callback backend, the Garak AI-scoring provider
// keys, and how the Smith agent bills its model calls. Reads/writes /api/settings;
// test sends hit /api/settings/notifications/test. These endpoints are
// operator-only, so every call sends the OPERATOR token explicitly (via
// _opHeaders) — the shared.js wrapper would otherwise attach the page's ambient
// token, which is a run-scoped token whenever a scan is open, and the server
// rejects that with 403.
//
// Secrets are never returned in full: the GET view gives a `set` flag + a masked
// preview, shown as the input placeholder. A blank secret on save keeps the
// stored value; a channel's Enabled toggle or a secret's "Remove" checkbox clears it.

(function () {
  'use strict';

  // field-path (as the API reports it) → input element id, for error highlighting
  var FIELD_INPUTS = {
    'telegram.bot_token': 'set-tg-token',
    'telegram.chat_id': 'set-tg-chat',
    'slack.webhook_url': 'set-slack-url',
    'discord.webhook_url': 'set-discord-url',
    'status_update_interval_minutes': 'set-status-interval',
    'oob.mode': 'set-oob-mode',
    'oob.server_url': 'set-oob-url',
    'oob.poll_url': 'set-oob-poll',
    'oob.server_token': 'set-oob-token',
    'agent.anthropic_api_key': 'set-agent-key',
    'platform.max_parallel_scans': 'set-max-parallel',
    'voice.backend': 'set-voice-backend',
    'voice.number': 'set-voice-number',
    'voice.account_sid': 'set-voice-sid',
    'voice.auth_token': 'set-voice-token',
    'voice.oauth_token': 'set-voice-oauth',
    'voice.model': 'set-voice-model',
    'voice.max_turns': 'set-voice-turns',
    'voice.public_base_url': 'set-voice-url'
  };

  function $(id) { return document.getElementById(id); }
  function _val(id) { var e = $(id); return e ? (e.value || '').trim() : ''; }

  // Settings is an operator capability. When a scan is open the page's ambient
  // token (smith_dash_token) is that run's run-scoped token, which the
  // operator-only /api/settings endpoints reject (403). Send the OPERATOR token
  // explicitly — same pattern as the other operator actions (e.g. removeRun) —
  // and it overrides the ambient token the shared.js wrapper would attach, since
  // the wrapper only sets Authorization when the request doesn't already carry it.
  function _opHeaders(extra) {
    var h = Object.assign({}, extra || {});
    try {
      var t = (typeof _operatorToken === 'function') ? _operatorToken() : '';
      if (t) h['Authorization'] = 'Bearer ' + t;
    } catch (e) { /* fall back to the wrapper's ambient token */ }
    return h;
  }

  function _saveStatus(msg, kind) {
    var el = $('set-save-status');
    if (!el) return;
    el.textContent = msg || '';
    el.className = 'settings-save-status' + (kind ? ' is-' + kind : '');
  }

  function _clearFieldErrors() {
    document.querySelectorAll('#tab-settings .scan-field.has-error')
      .forEach(function (f) { f.classList.remove('has-error'); });
  }

  // Secret field: when configured, show a masked placeholder + reveal the
  // "Remove" checkbox; blank value on save = keep. Captures the original
  // placeholder once so it can be restored when the secret is cleared.
  function _applySecret(inputId, view) {
    var el = $(inputId);
    if (!el) return;
    if (el.dataset.hintPlaceholder == null) el.dataset.hintPlaceholder = el.getAttribute('placeholder') || '';
    el.value = '';
    var configured = !!(view && view.set);
    el.placeholder = configured
      ? 'configured (' + (view.preview || '••••') + ') — leave blank to keep'
      : el.dataset.hintPlaceholder;
    var clearWrap = $('clear-' + inputId);
    if (clearWrap) {
      clearWrap.hidden = !configured;
      var cb = clearWrap.querySelector('input');
      if (cb) cb.checked = false;
    }
  }

  function _clearChecked(inputId) {
    var cb = document.querySelector('#clear-' + inputId + ' input');
    return !!(cb && cb.checked);
  }

  function _applyView(data) {
    data = data || {};
    var tg = data.telegram || {}, slack = data.slack || {}, discord = data.discord || {};

    // Notifications
    $('set-tg-enabled').checked = !!tg.enabled;
    _applySecret('set-tg-token', tg.bot_token);
    $('set-tg-chat').value = tg.chat_id || '';
    $('set-slack-enabled').checked = !!slack.enabled;
    _applySecret('set-slack-url', slack.webhook_url);
    $('set-discord-enabled').checked = !!discord.enabled;
    _applySecret('set-discord-url', discord.webhook_url);
    var interval = data.status_update_interval_minutes;
    $('set-status-interval').value = (interval === '' || interval == null) ? '' : interval;
    $('set-status-interval').placeholder = String(data.status_update_default || 30);

    // Out-of-band
    var oob = data.oob || {};
    $('set-oob-mode').value = (oob.mode === 'http') ? 'http' : 'interactsh';
    $('set-oob-url').value = oob.server_url || '';
    _applySecret('set-oob-token', oob.server_token);
    $('set-oob-poll').value = oob.poll_url || '';

    // AI red-team scoring keys
    var sc = data.scoring || {};
    _applySecret('set-score-openai', sc.openai_api_key);
    _applySecret('set-score-anthropic', sc.anthropic_api_key);
    _applySecret('set-score-azure', sc.azure_openai_api_key);

    // Agent billing
    var ag = data.agent || {};
    $('set-agent-mode').value = ag.use_api_key ? 'api' : 'subscription';
    _applySecret('set-agent-key', ag.anthropic_api_key);

    // Scanning capacity
    var pf = data.platform || {};
    if ($('set-max-parallel')) $('set-max-parallel').value = (pf.max_parallel_scans == null) ? '' : pf.max_parallel_scans;

    // Voice red-team (Twilio)
    var vo = data.voice || {};
    if ($('set-voice-backend')) $('set-voice-backend').value = (['claude-code', 'codex'].indexOf(vo.backend) >= 0) ? vo.backend : 'api';
    if ($('set-voice-number')) $('set-voice-number').value = vo.number || '';
    _applySecret('set-voice-sid', vo.account_sid);
    _applySecret('set-voice-token', vo.auth_token);
    _applySecret('set-voice-oauth', vo.oauth_token);
    // Repopulate the model list for this backend's provider, then select vo.model.
    settingsSyncVoiceModel(vo.model || '');
    if ($('set-voice-turns')) $('set-voice-turns').value = (vo.max_turns == null) ? '' : vo.max_turns;
    if ($('set-voice-tts')) $('set-voice-tts').value = vo.tts_voice || '';
    if ($('set-voice-url')) $('set-voice-url').value = vo.public_base_url || '';

    ['telegram', 'slack', 'discord'].forEach(settingsSyncChannel);
    settingsSyncAgent();
    settingsSyncVoice();
    voiceBridgeStatus();
  }

  function loadSettings() {
    _saveStatus('Loading…', '');
    _clearFieldErrors();
    fetch('/api/settings?_=' + Date.now(), { headers: _opHeaders() })
      .then(function (r) {
        if (r.status === 403) { _saveStatus('Operator access required to view settings.', 'err'); return null; }
        if (!r.ok) { _saveStatus('Could not load settings.', 'err'); return null; }
        return r.json();
      })
      .then(function (data) { if (data) { _applyView(data); _saveStatus('', ''); } })
      .catch(function () { _saveStatus('Could not load settings.', 'err'); });
  }

  // Enable/disable a channel's inputs to mirror its toggle.
  function settingsSyncChannel(channel) {
    var on = $('set-' + ({ telegram: 'tg', slack: 'slack', discord: 'discord' }[channel]) + '-enabled');
    if (!on) return;
    var wrap = document.querySelector('[data-channel-fields="' + channel + '"]');
    if (!wrap) return;
    wrap.classList.toggle('is-disabled', !on.checked);
    wrap.querySelectorAll('input').forEach(function (i) { i.disabled = !on.checked; });
  }

  // Grey out the agent API-key field unless "API key" billing is selected.
  function settingsSyncAgent() {
    var api = $('set-agent-mode').value === 'api';
    var wrap = document.querySelector('[data-agent-key-wrap]');
    if (!wrap) return;
    wrap.classList.toggle('is-disabled', !api);
    var i = $('set-agent-key');
    if (i) i.disabled = !api;
  }

  // The attacker-model list reuses the SAME source as the new-scan picker
  // (GET /api/agents: each installed client's models, grouped recent/local/remote),
  // so it always matches the scan dialog and auto-updates as clients/models change.
  // The voice BACKEND selects which client's models apply — api/claude-code map to
  // the Claude client, codex maps to the Codex client — mirroring how the scan
  // wizard's AI-platform drives its model list. Cached after the first load.
  var _voiceAgents = null;      // cached /api/agents payload
  var _voiceWantModel = '';     // model to re-select once the list is populated
  var _VOICE_BACKEND_CLIENT = { api: 'claude', 'claude-code': 'claude', codex: 'codex' };

  function _voiceClientId() {
    var b = $('set-voice-backend');
    return _VOICE_BACKEND_CLIENT[(b && b.value) || 'api'] || 'claude';
  }

  // Ensure /api/agents is loaded (once), then (re)populate the model list.
  function _loadVoiceAgents() {
    if (_voiceAgents) { settingsSyncVoiceModel(); return; }
    fetch('/api/agents', { headers: _opHeaders() })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) {
        if (d && Array.isArray(d.clients)) { _voiceAgents = d; settingsSyncVoiceModel(); }
      })
      .catch(function () { /* keep the Default option; retried on the next sync */ });
  }

  // Repopulate the attacker-model dropdown for the selected backend's client,
  // keeping `desired` (or the current value, or the last desired) selected when
  // it is still valid for that client — else falling back to Default.
  function settingsSyncVoiceModel(desired) {
    var sel = $('set-voice-model');
    if (!sel) return;
    if (desired != null) _voiceWantModel = desired;
    var want = (desired != null) ? desired : (sel.value || _voiceWantModel);
    sel.innerHTML = '';
    var def = document.createElement('option');
    def.value = ''; def.textContent = 'Default';
    sel.appendChild(def);
    if (_voiceAgents) {
      var client = (_voiceAgents.clients || []).find(function (c) { return c.id === _voiceClientId(); });
      var groups = { recent: [], local: [], remote: [] };
      ((client && client.models) || []).forEach(function (m) { (groups[m.group] || groups.remote).push(m); });
      [['Recently used', groups.recent], ['Local', groups.local], ['Remote', groups.remote]].forEach(function (g) {
        if (!g[1].length) return;
        var og = document.createElement('optgroup');
        og.label = g[0];
        g[1].forEach(function (m) {
          var o = document.createElement('option');
          o.value = m.id; o.textContent = m.label || m.id;
          og.appendChild(o);
        });
        sel.appendChild(og);
      });
    }
    sel.value = Array.prototype.some.call(sel.options, function (o) { return o.value === want; }) ? want : '';
  }

  // The Claude Code OAuth token only applies to the claude-code backend; the model
  // list switches client with the backend (codex -> the Codex client's models).
  function settingsSyncVoice() {
    var sel = $('set-voice-backend');
    if (!sel) return;
    var sub = sel.value === 'claude-code';
    var wrap = document.querySelector('[data-voice-oauth-wrap]');
    if (wrap) {
      wrap.classList.toggle('is-disabled', !sub);
      var i = $('set-voice-oauth');
      if (i) i.disabled = !sub;
    }
    _loadVoiceAgents();
  }

  // ── Voice bridge process control (Start/Stop the uvicorn subprocess) ───────
  function _voiceBridgeRender(st) {
    var el = $('voice-bridge-status');
    var startBtn = $('voice-bridge-start');
    var stopBtn = $('voice-bridge-stop');
    if (!el) return;
    var cls = 'settings-save-status', txt;
    if (st && st.error) {
      txt = 'Error: ' + st.error; cls += ' is-err';
    } else if (st && st.running) {
      var h = st.health || {};
      var tail = h.backend ? (' · ' + h.backend + (h.model ? ' ' + h.model : '') + (h.llm_active ? ' · attacker active' : ' · scripted fallback')) : '';
      txt = 'Running on :' + st.port + (st.pid ? ' (pid ' + st.pid + ')' : '') + tail; cls += ' is-ok';
    } else if (st && st.bridge_available === false) {
      txt = 'Bridge venv not set up';
    } else {
      txt = 'Stopped';
    }
    el.textContent = txt;
    el.className = cls;
    var running = !!(st && st.running);
    if (startBtn) startBtn.disabled = running;
    if (stopBtn) stopBtn.disabled = !running;
  }

  function voiceBridgeStatus() {
    fetch('/api/settings/voice/bridge', { headers: _opHeaders() })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (st) { if (st) _voiceBridgeRender(st); })
      .catch(function () { /* leave the last-known status */ });
  }

  function voiceBridgeStart() {
    var el = $('voice-bridge-status');
    if (el) { el.textContent = 'Starting…'; el.className = 'settings-save-status'; }
    fetch('/api/settings/voice/bridge/start', { method: 'POST', headers: _opHeaders() })
      .then(function (r) { return r.json(); })
      .then(_voiceBridgeRender)
      .catch(function () { if (el) { el.textContent = 'Could not start the bridge.'; el.className = 'settings-save-status is-err'; } });
  }

  function voiceBridgeStop() {
    var el = $('voice-bridge-status');
    if (el) { el.textContent = 'Stopping…'; el.className = 'settings-save-status'; }
    fetch('/api/settings/voice/bridge/stop', { method: 'POST', headers: _opHeaders() })
      .then(function (r) { return r.json(); })
      .then(_voiceBridgeRender)
      .catch(function () { if (el) { el.textContent = 'Could not stop the bridge.'; el.className = 'settings-save-status is-err'; } });
  }

  // Voice settings the bridge only reads when it starts (voice_settings.py: restart=True).
  var VOICE_RESTART_LABELS = {
    backend: 'attacker backend', account_sid: 'Twilio Account SID',
    auth_token: 'Twilio auth token', public_base_url: 'public webhook base', anthropic_api_key: 'Anthropic API key'
  };

  function _channelBlock(enabledId, fields) {
    var block = { enabled: !!$(enabledId).checked };
    Object.keys(fields).forEach(function (k) { block[k] = _val(fields[k]); });
    return block;
  }

  function settingsCollect() {
    // Secret "Remove" checkboxes → per-group clear lists.
    var oobClear = _clearChecked('set-oob-token') ? ['server_token'] : [];
    var scoringClear = [];
    [['set-score-openai', 'openai_api_key'],
     ['set-score-anthropic', 'anthropic_api_key'],
     ['set-score-azure', 'azure_openai_api_key']].forEach(function (p) {
      if (_clearChecked(p[0])) scoringClear.push(p[1]);
    });
    var voiceClear = [];
    [['set-voice-sid', 'account_sid'],
     ['set-voice-token', 'auth_token'],
     ['set-voice-oauth', 'oauth_token']].forEach(function (p) {
      if (_clearChecked(p[0])) voiceClear.push(p[1]);
    });

    return {
      telegram: _channelBlock('set-tg-enabled', { bot_token: 'set-tg-token', chat_id: 'set-tg-chat' }),
      slack: _channelBlock('set-slack-enabled', { webhook_url: 'set-slack-url' }),
      discord: _channelBlock('set-discord-enabled', { webhook_url: 'set-discord-url' }),
      status_update_interval_minutes: _val('set-status-interval'),
      oob: {
        mode: $('set-oob-mode').value,
        server_url: _val('set-oob-url'),
        server_token: _val('set-oob-token'),
        poll_url: _val('set-oob-poll'),
        clear: oobClear
      },
      scoring: {
        openai_api_key: _val('set-score-openai'),
        anthropic_api_key: _val('set-score-anthropic'),
        azure_openai_api_key: _val('set-score-azure'),
        clear: scoringClear
      },
      agent: {
        use_api_key: $('set-agent-mode').value === 'api',
        anthropic_api_key: _val('set-agent-key')
      },
      platform: {
        max_parallel_scans: _val('set-max-parallel')
      },
      voice: {
        backend: $('set-voice-backend').value,
        number: _val('set-voice-number'),
        account_sid: _val('set-voice-sid'),
        auth_token: _val('set-voice-token'),
        oauth_token: _val('set-voice-oauth'),
        public_base_url: _val('set-voice-url'),
        clear: voiceClear
      }
    };
  }

  function settingsSave() {
    _clearFieldErrors();
    var btn = $('set-save-btn');
    if (btn) btn.disabled = true;
    _saveStatus('Saving…', '');
    fetch('/api/settings', {
      method: 'POST',
      headers: _opHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(settingsCollect())
    })
      .then(function (r) { return r.json().then(function (body) { return { ok: r.ok, body: body }; }); })
      .then(function (res) {
        if (res.ok) {
          _applyView(res.body);
          var stale = (res.body.restart_bridge_for || []).map(function (f) { return VOICE_RESTART_LABELS[f] || f; });
          _saveStatus((stale.length ? 'Saved. If the voice bridge is running, stop and start it to apply the new ' + stale.join(', ') + '. ' : 'Saved. ') + 'Alert and tool settings apply to new scans immediately (the dashboard’s own alerts update now); the status-ping interval applies after the next dashboard restart.', 'ok');
          return;
        }
        var msg = (res.body && res.body.error) || 'Could not save settings.';
        if (res.body && res.body.field && FIELD_INPUTS[res.body.field]) {
          var el = $(FIELD_INPUTS[res.body.field]);
          var field = el && el.closest('.scan-field');
          if (field) field.classList.add('has-error');
          if (el) el.focus();
        }
        _saveStatus(msg, 'err');
      })
      .catch(function () { _saveStatus('Could not save settings — is the dashboard still running?', 'err'); })
      .finally(function () { if (btn) btn.disabled = false; });
  }

  function settingsTest(channel) {
    var el = $('set-' + ({ telegram: 'tg', slack: 'slack', discord: 'discord' }[channel]) + '-test');
    if (el) { el.textContent = 'Sending…'; el.className = 'settings-test-result'; }
    fetch('/api/settings/notifications/test', {
      method: 'POST',
      headers: _opHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ channel: channel })
    })
      .then(function (r) { return r.json().then(function (body) { return { ok: r.ok, body: body }; }); })
      .then(function (res) {
        if (!el) return;
        if (!res.ok) {
          el.textContent = (res.body && res.body.error) || 'Test failed.';
          el.className = 'settings-test-result is-err';
          return;
        }
        var result = (res.body.results || {})[channel];
        if (result && result.ok) {
          el.textContent = 'Delivered — check your ' + channel + ' channel.';
          el.className = 'settings-test-result is-ok';
        } else {
          el.textContent = 'Sent, but delivery was rejected — check the token/URL.';
          el.className = 'settings-test-result is-err';
        }
      })
      .catch(function () {
        if (el) { el.textContent = 'Test request failed.'; el.className = 'settings-test-result is-err'; }
      });
  }

  window.loadSettings = loadSettings;
  window.settingsSave = settingsSave;
  window.settingsTest = settingsTest;
  window.settingsSyncChannel = settingsSyncChannel;
  window.settingsSyncAgent = settingsSyncAgent;
  window.settingsSyncVoice = settingsSyncVoice;
  window.voiceBridgeStart = voiceBridgeStart;
  window.voiceBridgeStop = voiceBridgeStop;
})();
