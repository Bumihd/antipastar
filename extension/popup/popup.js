// Antipastar – popup.js
// Shows status, mode (standalone / paired / managed) and local statistics.
// The server connection comes from policy or the dashboard build.

document.addEventListener('DOMContentLoaded', async () => {
  document.getElementById('version').textContent = 'v' + chrome.runtime.getManifest().version;
  document.getElementById('product-link').textContent = PRODUCT_NAME;
  await initI18n();

  const toggle = document.getElementById('enable-toggle');
  const statusDot = document.getElementById('status-dot');
  const statusText = document.getElementById('status-text');
  const toggleManaged = document.getElementById('toggle-managed');
  const statToday = document.getElementById('stat-today');
  const statTotal = document.getElementById('stat-total');
  const serverDot = document.getElementById('server-dot');
  const serverLbl = document.getElementById('server-url-label');
  const queueLbl = document.getElementById('queue-status');
  const lblToday = document.getElementById('lbl-today');
  const lblTotal = document.getElementById('lbl-total');
  const lblServer = document.getElementById('lbl-server');

  // ── i18n ──────────────────────────────────────────────────────
  if (lblToday) lblToday.textContent = t('stat_today');
  if (lblTotal) lblTotal.textContent = t('stat_total');
  if (lblServer) lblServer.textContent = t('section_server');

  // ── Load data ─────────────────────────────────────────────────
  const [sync, local] = await Promise.all([
    chrome.storage.sync.get({
      enabled: true,
      totalBlocked: 0,
      todayBlocked: 0,
      lastDate: '',
    }),
    chrome.storage.local.get(withLegacyKeys(['server_url', 'api_key', AP_POLICY_KEY, 'custom_rules', 'domain_rules'])),
  ]);
  // Old policy key until background.js has moved it (prefs.js, storedValue)
  local[AP_POLICY_KEY] = storedValue(local, AP_POLICY_KEY) || null;
  let policy;
  let locked;
  let orgRules;
  // Values written by background.js; they can change while the popup is open
  // (it asks for a config sync below, right after install ap_policy may be missing)
  function readOrgState() {
    policy = local[AP_POLICY_KEY] || { mode: 'standalone', enforce: false };
    // enforce or allow_bypass=false: the user cannot switch protection off
    locked = prefsLocked(policy);
    // Switched off, only the built-in rules pause (content.js, builtinRulesActive)
    orgRules = orgRulesPresent({ customRules: local.custom_rules, domainRules: local.domain_rules });
  }
  readOrgState();

  // config.js always takes priority – apply directly
  const build = buildConfig();
  if (build && build.server_url) {
    local.server_url = build.server_url;
    local.api_key = build.api_key;
    // Write to storage so background.js has it too
    chrome.storage.local.set({
      server_url: build.server_url,
      api_key: build.api_key,
    });
  }

  // Daily reset
  const today = new Date().toDateString();
  if (sync.lastDate !== today) {
    sync.todayBlocked = 0;
    chrome.storage.sync.set({ todayBlocked: 0, lastDate: today });
  }

  // ── Render ────────────────────────────────────────────────────
  let queueStatus;
  let queueLoaded = false;

  function renderAll() {
    document.documentElement.lang = getI18nLang();

    // Status – locked by the organisation, the user cannot switch it off
    toggle.checked = sync.enabled || locked;
    toggle.disabled = locked;
    toggleManaged.textContent = t('mode_managed');
    toggleManaged.hidden = !locked;
    // Until the organisation's values are known the built-in rules stay active
    const status = popupStatus({ enabled: sync.enabled, policy: local[AP_POLICY_KEY], orgRules });
    statusDot.className = 'status-dot' + (status === 'active' ? '' : ' off');
    const statusKey = { active: 'status_active', paused: 'status_paused', paused_org: 'status_paused_org' };
    statusText.textContent = t(statusKey[status]);

    // Stats
    statToday.textContent = sync.todayBlocked;
    statTotal.textContent = sync.totalBlocked;

    // Mode / server
    const url = local.server_url || '';
    if (url) {
      serverDot.className = 'server-dot connected';
      serverLbl.textContent = url.replace(/^https?:\/\//, '');
    } else {
      serverDot.className = 'server-dot disconnected';
      serverLbl.textContent = policy.mode === 'managed' ? t('mode_managed') : t('mode_standalone');
    }
    if (policy.mode === 'managed' && url) serverLbl.title = t('mode_managed');

    // Labels i18n
    if (lblToday) lblToday.textContent = t('stat_today');
    if (lblTotal) lblTotal.textContent = t('stat_total');
    if (lblServer) lblServer.textContent = t('section_server');

    // Queue
    if (queueLbl) queueLbl.hidden = !url;
    if (queueLbl && queueLoaded && url) {
      if (queueStatus === undefined) {
        queueLbl.textContent = '';
      } else if (!queueStatus || queueStatus.queued === 0) {
        queueLbl.textContent = t('queue_none');
        queueLbl.style.color = '';
      } else {
        const key = queueStatus.queued === 1 ? 'queue_pending' : 'queue_pending_plural';
        queueLbl.textContent = t(key, { n: queueStatus.queued });
        queueLbl.style.color = '#f59e0b';
      }
    }
  }

  renderAll();

  // ── Recent warnings (local history, last 3) ──────────────────
  const recentList = document.getElementById('recent-list');
  const recentEmpty = document.getElementById('recent-empty');
  const openSettings = document.getElementById('open-settings');
  let history = storedValue(await chrome.storage.local.get(withLegacyKeys([AP_HISTORY_KEY])), AP_HISTORY_KEY) || [];

  function renderRecent() {
    document.getElementById('recent-h').textContent = t('popup_recent');
    openSettings.textContent = t('popup_settings');
    recentEmpty.textContent = t('opt_hist_empty');
    recentList.textContent = '';
    const rows = Array.isArray(history) ? history.slice(0, 3) : [];
    recentEmpty.hidden = rows.length > 0;
    for (const entry of rows) {
      const li = document.createElement('li');
      const head = document.createElement('div');
      head.className = 'r-head';
      const host = document.createElement('span');
      host.className = 'r-host';
      host.textContent = entry.host || '–';
      const time = document.createElement('span');
      time.className = 'r-time';
      time.textContent = formatTime(entry.ts);
      head.append(host, time);
      const rules = document.createElement('div');
      rules.className = 'r-rules';
      rules.textContent = (entry.rules || []).map(historyRuleName).join(', ');
      const action = document.createElement('div');
      action.className = 'r-action' + (entry.action === 'allowed' ? ' allowed' : '');
      action.textContent = actionLabel(entry.action);
      li.append(head, rules, action);
      recentList.appendChild(li);
    }
  }
  renderRecent();
  openSettings.addEventListener('click', () => {
    chrome.runtime.openOptionsPage();
    window.close();
  });

  // Language change from the options page or new org language from the server
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local') return;
    if (changes[AP_LANG_KEY]) setI18nLang(changes[AP_LANG_KEY].newValue);
    if (changes[AP_HISTORY_KEY]) history = changes[AP_HISTORY_KEY].newValue || [];
    const orgKeys = [AP_POLICY_KEY, 'custom_rules', 'domain_rules'].filter(k => changes[k]);
    for (const k of orgKeys) local[k] = changes[k].newValue;
    if (orgKeys.length) {
      readOrgState();
      renderAll();
      renderIdentity();
    }
    if (changes[AP_ORG_LANG_KEY] || changes[AP_LANG_KEY]) {
      renderAll();
      renderIdentity();
    }
    if (changes[AP_ORG_LANG_KEY] || changes[AP_LANG_KEY] || changes[AP_HISTORY_KEY]) renderRecent();
  });

  // ── Identity permission ───────────────────────────────────────
  // The organisation wants the profile e-mail (report_identity), but the optional
  // identity permission is missing: only the user can grant it, from a click here.
  const identityRow = document.getElementById('identity-row');
  const identityText = document.getElementById('identity-text');
  const identityAllow = document.getElementById('identity-allow');
  const IDENTITY_PERMISSIONS = { permissions: ['identity', 'identity.email'] };

  async function renderIdentity() {
    if (!identityRow) return;
    let needed = policy.report_identity === true && policy.reporting === true;
    if (needed) {
      try {
        needed = !(await chrome.permissions.contains(IDENTITY_PERMISSIONS));
      } catch {
        needed = false;
      }
    }
    identityText.textContent = t('identity_permission_needed');
    identityAllow.textContent = t('identity_permission_allow');
    identityRow.hidden = !needed;
  }
  identityAllow?.addEventListener('click', async () => {
    try {
      await chrome.permissions.request(IDENTITY_PERMISSIONS);
    } catch {
      /* dismissed */
    }
    renderIdentity();
  });
  renderIdentity();

  // ── Toggle ────────────────────────────────────────────────────
  toggle.addEventListener('change', () => {
    if (locked) {
      toggle.checked = true;
      return;
    }
    sync.enabled = toggle.checked;
    chrome.storage.sync.set({ enabled: toggle.checked });
    renderAll();
  });

  // ── Queue-Status ──────────────────────────────────────────────
  try {
    chrome.runtime.sendMessage({ type: 'SYNC_CONFIG' }).catch(() => {});
    queueStatus = await chrome.runtime.sendMessage({ type: 'GET_QUEUE_STATUS' });
  } catch {
    queueStatus = undefined;
  }
  queueLoaded = true;
  renderAll();
});
