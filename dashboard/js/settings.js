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
    'platform.max_parallel_scans': 'set-max-parallel'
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

    ['telegram', 'slack', 'discord'].forEach(settingsSyncChannel);
    settingsSyncAgent();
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
          _saveStatus('Saved. Alert and tool settings apply to new scans immediately (the dashboard’s own alerts update now); the status-ping interval applies after the next dashboard restart.', 'ok');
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
})();
