// ── Settings tab ─────────────────────────────────────────────────────────────
// Operator config for alert channels (Telegram / Slack / Discord) and the
// periodic status-update interval. Reads/writes /api/settings/*; the global
// fetch wrapper (shared.js) attaches the operator bearer token.
//
// Secrets are never returned in full: the GET view gives a `set` flag + a
// masked preview, which we surface as the input's placeholder. A blank secret
// field on save means "keep the stored value"; unchecking a channel clears it.

(function () {
  'use strict';

  // field-path (as the API reports it) → input element id
  var FIELD_INPUTS = {
    'telegram.bot_token': 'set-tg-token',
    'telegram.chat_id': 'set-tg-chat',
    'slack.webhook_url': 'set-slack-url',
    'discord.webhook_url': 'set-discord-url',
    'status_update_interval_minutes': 'set-status-interval'
  };

  function $(id) { return document.getElementById(id); }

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

  // Apply a secret field: when already configured, show the masked preview as a
  // placeholder and leave the value empty (blank = keep on save).
  function _applySecret(inputId, view) {
    var el = $(inputId);
    if (!el) return;
    // Capture the original HTML placeholder once, before we ever overwrite it,
    // so we can restore it when the secret is later cleared.
    if (el.dataset.hintPlaceholder == null) el.dataset.hintPlaceholder = el.getAttribute('placeholder') || '';
    el.value = '';
    if (view && view.set) {
      el.placeholder = 'configured (' + (view.preview || '••••') + ') — leave blank to keep';
      el.dataset.configured = '1';
    } else {
      el.dataset.configured = '';
      el.placeholder = el.dataset.hintPlaceholder;
    }
  }

  function _applyView(data) {
    data = data || {};
    var tg = data.telegram || {};
    var slack = data.slack || {};
    var discord = data.discord || {};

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

    ['telegram', 'slack', 'discord'].forEach(settingsSyncChannel);
  }

  function loadSettings() {
    _saveStatus('Loading…', '');
    _clearFieldErrors();
    fetch('/api/settings/notifications?_=' + Date.now())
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
    var enabled = on.checked;
    wrap.classList.toggle('is-disabled', !enabled);
    wrap.querySelectorAll('input').forEach(function (i) { i.disabled = !enabled; });
  }

  function _channelBlock(enabledId, fields) {
    var block = { enabled: !!$(enabledId).checked };
    Object.keys(fields).forEach(function (k) { block[k] = ($(fields[k]).value || '').trim(); });
    return block;
  }

  function settingsCollect() {
    return {
      telegram: _channelBlock('set-tg-enabled', { bot_token: 'set-tg-token', chat_id: 'set-tg-chat' }),
      slack: _channelBlock('set-slack-enabled', { webhook_url: 'set-slack-url' }),
      discord: _channelBlock('set-discord-enabled', { webhook_url: 'set-discord-url' }),
      status_update_interval_minutes: ($('set-status-interval').value || '').trim()
    };
  }

  function settingsSave() {
    _clearFieldErrors();
    var btn = $('set-save-btn');
    if (btn) btn.disabled = true;
    _saveStatus('Saving…', '');
    fetch('/api/settings/notifications', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(settingsCollect())
    })
      .then(function (r) { return r.json().then(function (body) { return { ok: r.ok, status: r.status, body: body }; }); })
      .then(function (res) {
        if (res.ok) {
          _applyView(res.body);
          _saveStatus('Saved. New alerts use these settings immediately; the status-ping interval applies after the next dashboard restart.', 'ok');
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
      headers: { 'Content-Type': 'application/json' },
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

  // Save with unsaved secrets intact only — a test should run against what is
  // stored, so remind the operator to Save first if they typed a new secret.
  window.loadSettings = loadSettings;
  window.settingsSave = settingsSave;
  window.settingsTest = settingsTest;
  window.settingsSyncChannel = settingsSyncChannel;
})();
