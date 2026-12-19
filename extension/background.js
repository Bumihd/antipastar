// Antipastar – background.js

// Load config from config.js (only present if the extension was built by the dashboard).
// It defines ANTIPASTAR_CONFIG, older builds PASTEGATE_CONFIG; read it with buildConfig() (prefs.js).
try {
  importScripts('config.js');
} catch {
  /* Fallback: no config.js (not a dashboard build) */
}

// Translations + resolveLang. Register new languages here, in manifest.json and in popup.html.
const LOCALE_FILES = ['locales/en.js', 'locales/de.js', 'locales/fr.js', 'locales/es.js'];
importScripts(...LOCALE_FILES, 'i18n.js', 'custom-rules.js', 'prefs.js');

// Queue system designed for organizations with mixed VPN coverage:
// IT staff on the VPN -> events go through immediately
// Sales/HR/management without VPN -> events are cached locally and
// delivered automatically on the next connection

const QUEUE_KEY = 'report_queue';
const BACKOFF_KEY = 'flush_backoff';
const CONFIG_KEY = 'domain_rules';
const SERVER_LANG_KEY = 'org_lang_server'; // default_lang from the last /config response
const CUSTOM_RULES_KEY = 'custom_rules'; // effective organization rules (compiled by content.js)
const SERVER_DOMAIN_KEY = 'server_domain_rules'; // last /config response
const SERVER_CUSTOM_KEY = 'server_custom_rules';
// Server URL of the last successful /config response. Absent: the server's rules
// were never fetched (the cached lists above are then empty, not known to be empty).
const SERVER_RULES_FROM_KEY = 'server_rules_from';
const POLICY_KEY = AP_POLICY_KEY; // effective mode/policy, read by content.js and popup
const FLUSH_ALARM = 'antipastar_flush';
const CONFIG_ALARM = 'antipastar_config';
const CONFIG_INTERVAL_MINUTES = 5; // domain and detection rules, org language

// Queue limit: 5,000 events ~ 2.5MB – several months of buffer for non-VPN users
// The oldest events are dropped when the limit is reached (FIFO drop)
const QUEUE_MAX = 5000;

// Flush interval: 30 seconds – low latency once a connection is available
const FLUSH_INTERVAL_MINUTES = 0.5;

// Exponential backoff on connection errors (in seconds)
// Keeps the extension from hammering an unreachable server
const BACKOFF_STEPS = [30, 60, 300, 900, 1800]; // 30s, 1min, 5min, 15min, 30min
const BACKOFF_MAX = 1800; // max. 30 minutes between attempts

// ── Update from 0.2 and older (product name Pastegate) ────────────
// Moves the old storage keys (prefs.js, migrateLegacyStorage) and clears the old
// alarms. Runs once per service worker start; everything that reads or writes
// the moved keys here waits for it. After a failure the next call tries again.
const LEGACY_ALARMS = ['pastegate_flush', 'pastegate_config'];
let _legacyMigration = null;

function migrateLegacy() {
  if (!_legacyMigration) {
    _legacyMigration = (async () => {
      await migrateLegacyStorage({ sync: chrome.storage.sync, local: chrome.storage.local });
      await Promise.all(LEGACY_ALARMS.map(name => chrome.alarms.clear(name)));
    })().catch(() => {
      _legacyMigration = null;
    });
  }
  return _legacyMigration;
}
migrateLegacy();

// ── Installation / Startup ────────────────────────────────────────

chrome.runtime.onInstalled.addListener(details => handleInstalled(details));

async function handleInstalled(details) {
  await migrateLegacy();
  if (details.reason === 'install') {
    await chrome.storage.sync.set({
      enabled: true,
      totalBlocked: 0,
      todayBlocked: 0,
      lastDate: '',
    });
    await chrome.storage.local.set({
      server_url: '',
      api_key: '',
      device_id: '',
      [QUEUE_KEY]: [],
      [BACKOFF_KEY]: { failures: 0, next_attempt: 0 },
    });
  }

  // On EVERY install/update: ensure device ID, config and domain rules
  // Prevents config from never arriving after a reload (e.g. "Load unpacked")
  await ensureDeviceId();

  // Initialize backoff state if missing
  const local = await chrome.storage.local.get(BACKOFF_KEY);
  if (!local[BACKOFF_KEY]) {
    await chrome.storage.local.set({
      [BACKOFF_KEY]: { failures: 0, next_attempt: 0 },
    });
  }

  await applyMdmConfig();
  await applyPolicy();
  if (details.reason === 'update') await migrateLegacyLang();
  await applyLang();
  await syncConfig();

  chrome.alarms.create(FLUSH_ALARM, { periodInMinutes: FLUSH_INTERVAL_MINUTES });
  chrome.alarms.create(CONFIG_ALARM, { periodInMinutes: CONFIG_INTERVAL_MINUTES });

  if (details.reason === 'install') await openOnboarding();
}

// Onboarding page on the first install only – not on updates, and not when the
// organisation installs the extension by policy (it then explains it itself).
async function openOnboarding() {
  try {
    const self = chrome.management && (await chrome.management.getSelf());
    if (self && self.installType === 'admin') return;
  } catch {
    /* management API not available: show it */
  }
  try {
    await chrome.tabs.create({ url: chrome.runtime.getURL('onboarding/onboarding.html') });
  } catch {
    /* no window (e.g. headless start) */
  }
}

chrome.runtime.onStartup.addListener(async () => {
  await migrateLegacy();
  await ensureDeviceId();
  // Re-apply config after a browser restart — important if config.js was only
  // deployed after the last browser start
  await applyMdmConfig();
  await applyPolicy();
  await applyLang();
  // Fetch rules right away instead of waiting for the next alarm
  syncConfig().catch(() => {});
  // Send pending events immediately — the user may have been offline at last shutdown
  flushQueue().catch(() => {});
  // Recreate alarms
  chrome.alarms.create(FLUSH_ALARM, { periodInMinutes: FLUSH_INTERVAL_MINUTES });
  chrome.alarms.create(CONFIG_ALARM, { periodInMinutes: CONFIG_INTERVAL_MINUTES });
});

// ── Device-ID ─────────────────────────────────────────────────────
// UUID generated once and persisted locally.
// The server turns it into an anonymous hash via HMAC-SHA256 + salt –
// the extension itself only knows the raw UUID.

async function ensureDeviceId() {
  const local = await chrome.storage.local.get('device_id');
  if (local.device_id) return local.device_id;
  const id = crypto.randomUUID();
  await chrome.storage.local.set({ device_id: id });
  return id;
}

// Device identity – privacy default: nothing.
// Sent only if the organisation turns it on:
//   user_identity   (policy) → this exact value (e.g. UPN)
//   report_identity (policy, or config.js from the dashboard build)
//                   → browser profile e-mail (needs the identity permissions)
// A policy value wins over config.js, also report_identity: false.
// The server stores it encrypted; only itsec/infosec see the plaintext (audited).
const IDENTITY_PERMISSIONS = { permissions: ['identity', 'identity.email'] };

async function getIdentitySetting() {
  const managed = await getManaged(['user_identity', 'report_identity']);
  const fixed = String(managed.user_identity || '').trim();
  if (fixed) return { mode: 'fixed', value: fixed.slice(0, 254) };
  const report =
    typeof managed.report_identity === 'boolean' ? managed.report_identity : buildConfig()?.report_identity === true;
  return { mode: report ? 'profile' : 'off' };
}

async function getIdentity() {
  const setting = await getIdentitySetting();
  if (setting.mode === 'fixed') return setting.value;
  if (setting.mode !== 'profile') return '';
  try {
    if (!(await chrome.permissions.contains(IDENTITY_PERMISSIONS))) return '';
    const info = await chrome.identity.getProfileUserInfo({ accountStatus: 'ANY' });
    return (info?.email || '').slice(0, 254);
  } catch {
    return '';
  }
}

async function getManaged(keys) {
  try {
    if (!chrome.storage.managed) return {};
    return (await chrome.storage.managed.get(keys)) || {};
  } catch {
    return {};
  } // no policy
}

// ── Badge & Icon ──────────────────────────────────────────────────

// The icon shows "off" only while the user has paused protection and the
// organisation does not lock the switch (enforce, allow_bypass=false: the popup
// then shows it on and disabled, see prefsLocked).
async function updateIcon() {
  const [sync, local] = await Promise.all([
    chrome.storage.sync.get({ enabled: true }),
    chrome.storage.local.get(POLICY_KEY),
  ]);
  const on = sync.enabled !== false || prefsLocked(local[POLICY_KEY]);
  await chrome.action.setIcon({
    path: {
      '16': on ? 'icons/icon16.png' : 'icons/icon16_off.png',
      '48': on ? 'icons/icon48.png' : 'icons/icon48_off.png',
      '128': on ? 'icons/icon128.png' : 'icons/icon128_off.png',
    },
  });
}
updateIcon().catch(() => {});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes[POLICY_KEY]) updateIcon().catch(() => {});
  if (area !== 'sync') return;

  if (changes.todayBlocked !== undefined) {
    const count = changes.todayBlocked.newValue;
    chrome.action.setBadgeText({ text: count > 0 ? String(count) : '' });
    chrome.action.setBadgeBackgroundColor({ color: '#ef4444' });
  }

  if (changes.enabled !== undefined) updateIcon().catch(() => {});
});

// ── Message Handler ───────────────────────────────────────────────

// A page of this extension (options, popup), not a content script in a web page:
// content scripts report the page's URL and origin.
function isExtensionPage(sender) {
  const base = chrome.runtime.getURL('');
  return (
    !!sender &&
    sender.id === chrome.runtime.id &&
    typeof sender.url === 'string' &&
    sender.url.startsWith(base) &&
    (sender.origin === undefined || sender.origin + '/' === base)
  );
}

function handleMessage(msg, sender, sendResponse) {
  if (msg.type === 'PASTE_EVENT') {
    enqueue(msg.payload).then(() => sendResponse({ ok: true }));
    return true;
  }
  if (msg.type === 'SYNC_CONFIG') {
    // Popup opened → refresh rules immediately
    syncConfig().then(
      () => sendResponse({ ok: true }),
      () => sendResponse({ ok: false }),
    );
    return true;
  }
  if (msg.type === 'FLUSH_NOW') {
    flushQueue().catch(() => {});
    return;
  }
  if (msg.type === 'GET_QUEUE_STATUS') {
    getQueueStatus().then(sendResponse);
    return true;
  }
  if (msg.type === 'HISTORY_ADD') {
    addHistory(msg.entry).then(() => sendResponse({ ok: true }));
    return true;
  }
  if (msg.type === 'HISTORY_CLEAR') {
    // A web page must not be able to wipe the user's history through a content script
    if (!isExtensionPage(sender)) {
      sendResponse({ ok: false });
      return;
    }
    clearHistory().then(ok => sendResponse({ ok }));
    return true;
  }
}
chrome.runtime.onMessage.addListener(handleMessage);

// ── Local history ─────────────────────────────────────────────────
// Last AP_HISTORY_MAX hits for the options page and the popup, stored in
// storage.local only. All writes (add and clear) are chained: tabs may report
// at the same time, and a clear must not be undone by an add in flight.
// The popup counters (today/total) count the same decisions: each stored entry
// adds one, so counters and history always agree.
let _historyWrite = Promise.resolve();

function addHistory(entry) {
  _historyWrite = _historyWrite
    .then(async () => {
      const clean = sanitizeHistoryEntry(entry);
      if (!clean) return;
      await migrateLegacy();
      // Old key as fallback: the migration may have failed and is retried later
      const local = await chrome.storage.local.get(withLegacyKeys([AP_HISTORY_KEY]));
      await chrome.storage.local.set({
        [AP_HISTORY_KEY]: addToHistory(storedValue(local, AP_HISTORY_KEY), clean),
      });
      await countDecision();
    })
    .catch(() => {});
  return _historyWrite;
}

async function countDecision() {
  const data = await chrome.storage.sync.get({ totalBlocked: 0, todayBlocked: 0, lastDate: '' });
  const today = new Date().toDateString();
  await chrome.storage.sync.set({
    totalBlocked: (data.totalBlocked || 0) + 1,
    todayBlocked: data.lastDate === today ? (data.todayBlocked || 0) + 1 : 1,
    lastDate: today,
  });
}

// Resolves to false when storage refuses the write; the chain goes on either way.
function clearHistory() {
  const done = _historyWrite
    .then(migrateLegacy)
    .then(() => chrome.storage.local.set({ [AP_HISTORY_KEY]: [] }))
    .then(
      () => true,
      () => false,
    );
  _historyWrite = done;
  return done;
}

// ── Event-Queue ───────────────────────────────────────────────────

// Debounce timer for the immediate flush — keeps many rapid enqueues from
// triggering a swarm of parallel flushQueue calls
let _flushDebounceTimer = null;

async function enqueue(payload) {
  // Standalone: nothing leaves the device, so nothing is queued either
  const cfg = await chrome.storage.local.get(['server_url', 'api_key']);
  if (!(cfg.server_url || '').trim() || !(cfg.api_key || '').trim()) return;

  const local = await chrome.storage.local.get(QUEUE_KEY);
  const queue = local[QUEUE_KEY] || [];

  queue.push(payload);

  // FIFO drop: when the queue limit is reached, discard the oldest events
  if (queue.length > QUEUE_MAX) {
    queue.splice(0, queue.length - QUEUE_MAX);
  }

  await chrome.storage.local.set({ [QUEUE_KEY]: queue });

  // Immediate flush for realtime display — debounced (only one scheduled flush at a time).
  // 250ms lets several rapid pastes accumulate and go out in one batch.
  if (_flushDebounceTimer) clearTimeout(_flushDebounceTimer);
  _flushDebounceTimer = setTimeout(() => {
    _flushDebounceTimer = null;
    flushQueue().catch(() => {});
  }, 250);
}

async function getQueueStatus() {
  const local = await chrome.storage.local.get([QUEUE_KEY, BACKOFF_KEY]);
  const queue = local[QUEUE_KEY] || [];
  const backoff = local[BACKOFF_KEY] || { failures: 0, next_attempt: 0 };
  return {
    queued: queue.length,
    failures: backoff.failures,
    next_attempt: backoff.next_attempt,
  };
}

// ── Alarm: flush queue ───────────────────────────────────────────

chrome.alarms.onAlarm.addListener(async alarm => {
  if (alarm.name === FLUSH_ALARM) await flushQueue();
  if (alarm.name === CONFIG_ALARM) await syncConfig();
});

// Mutex against parallel flushQueue calls.
// Service workers can wake up after idle and flush from alarm + enqueue at the same time.
let _flushInProgress = false;

async function flushQueue() {
  if (_flushInProgress) return;
  _flushInProgress = true;
  try {
    return await _flushQueueInner();
  } finally {
    _flushInProgress = false;
  }
}

async function _flushQueueInner() {
  // Step 1: quick check whether there is any work at all
  const local = await chrome.storage.local.get([QUEUE_KEY, BACKOFF_KEY, 'server_url', 'api_key', 'device_id']);

  const queue = local[QUEUE_KEY] || [];
  const backoff = local[BACKOFF_KEY] || { failures: 0, next_attempt: 0 };
  const server_url = (local.server_url || '').trim();
  const api_key = (local.api_key || '').trim();
  const device_id = local.device_id || '';

  // Don't send if: queue empty, not configured. The popup switch does not stop
  // reporting: paused, only the built-in rules are skipped, and hits of the
  // organisation rules must still reach the server.
  if (queue.length === 0) return;
  if (!server_url || !api_key) return;

  // Step 2: check backoff – don't retry more often than allowed
  const now = Date.now();
  if (backoff.next_attempt > now) return;

  // Step 3: navigator.onLine as a quick check
  // Avoids pointless TCP connection attempts when the browser already knows it is offline
  if (!self.navigator?.onLine) return;

  // Step 4: send batch to the server
  // At most 100 events per request – server limit (BatchIn.events); more returns 422
  // and would clear the queue. 5,000 events → 50 requests over several flush cycles.
  const BATCH_SIZE = 100;
  const batch = queue.slice(0, BATCH_SIZE);

  const endpoint = `${server_url.replace(/\/$/, '')}/api/v1/events/batch`;

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000); // 10s timeout

    const res = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': api_key,
      },
      body: JSON.stringify({ device_id, identity: (await getIdentity()) || undefined, events: batch }),
      signal: controller.signal,
    });

    clearTimeout(timer);

    if (res.ok || res.status === 202) {
      // Success: remove sent events from the queue, reset backoff
      const current = (await chrome.storage.local.get(QUEUE_KEY))[QUEUE_KEY] || [];
      await chrome.storage.local.set({
        [QUEUE_KEY]: dropSent(current, batch),
        [BACKOFF_KEY]: { failures: 0, next_attempt: 0 },
      });
      return;
    }

    if (res.status === 400 || res.status === 413 || res.status === 422) {
      // This batch is malformed – drop only this batch, keep the rest
      const current = (await chrome.storage.local.get(QUEUE_KEY))[QUEUE_KEY] || [];
      await chrome.storage.local.set({ [QUEUE_KEY]: dropSent(current, batch) });
      return;
    }

    if (res.status === 429) {
      // Rate limited: keep everything, wait as long as the server asks
      const retry = parseInt(res.headers.get('Retry-After') || '', 10);
      await applyBackoff(backoff, now, Number.isFinite(retry) ? retry : undefined);
      return;
    }

    if (res.status === 401 || res.status === 403) {
      // Key revoked or wrong: keep the queue (capped), retry rarely
      await applyBackoff({ failures: BACKOFF_STEPS.length }, now);
      return;
    }

    // 5xx or unexpected status: increase backoff, keep queue
    await applyBackoff(backoff, now);
  } catch {
    // Network error (server unreachable, DNS error, timeout):
    // keep queue, increase backoff
    // This is the normal case for non-VPN users
    await applyBackoff(backoff, now);
  }
}

// Removes the sent batch from the queue by event_id. New events may have been
// enqueued while the request was running, so the queue is re-read first.
function dropSent(queue, batch) {
  const sent = new Set(batch.map(e => e && e.event_id).filter(Boolean));
  if (sent.size === batch.length) return queue.filter(e => !sent.has(e && e.event_id));
  return queue.slice(batch.length); // legacy events without event_id
}

async function applyBackoff(current, now, retryAfterSeconds) {
  const failures = (current.failures || 0) + 1;
  const stepIndex = Math.min(failures - 1, BACKOFF_STEPS.length - 1);
  let waitSeconds = BACKOFF_STEPS[stepIndex] || BACKOFF_MAX;
  if (retryAfterSeconds !== undefined) waitSeconds = Math.min(Math.max(retryAfterSeconds, 1), BACKOFF_MAX);
  const next_attempt = now + waitSeconds * 1000;

  await chrome.storage.local.set({
    [BACKOFF_KEY]: { failures, next_attempt },
  });
}

// ── Config-Sync ───────────────────────────────────────────────────
// Fetches the domain rules from the server and stores them locally.
// content.js reads domain_rules and custom_rules from chrome.storage.local.
// domain_rules: [{ pattern: "*.chatgpt.com", mode: "hard_block" }, ...]
// custom_rules: [{ rule_id, name, description, severity, pattern, flags }, ...]

async function syncConfig() {
  const local = await chrome.storage.local.get(['server_url', 'api_key']);
  const server_url = (local.server_url || '').trim();
  const api_key = (local.api_key || '').trim();

  if (!server_url || !api_key) return;

  const endpoint = `${server_url.replace(/\/$/, '')}/api/v1/config`;

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);

    const res = await fetch(endpoint, {
      headers: { 'X-API-Key': api_key },
      signal: controller.signal,
    });

    clearTimeout(timer);

    if (!res.ok) return;

    const data = await res.json();
    const rules = Array.isArray(data.domain_rules) ? data.domain_rules : [];

    // If custom_rules is missing (older server), there are no organization rules
    const customRules = Array.isArray(data.custom_rules)
      ? data.custom_rules.slice(0, PSCustomRules.MAX_CUSTOM_RULES)
      : [];

    await chrome.storage.local.set({
      [SERVER_DOMAIN_KEY]: rules,
      [SERVER_CUSTOM_KEY]: customRules,
      [SERVER_RULES_FROM_KEY]: server_url,
    });
    await applyPolicy();

    // Org language from the dashboard. If missing (older server), MDM/config.js apply.
    if (isSupportedLang(data.default_lang)) {
      await chrome.storage.local.set({ [SERVER_LANG_KEY]: normLang(data.default_lang) });
    } else {
      await chrome.storage.local.remove(SERVER_LANG_KEY);
    }
    await applyLang();
  } catch {
    // Network error – keep existing config
  }
}

// Upgrade http:// to https:// for production URLs (everything except localhost/127.x/192.168.x).
// Background: reverse proxies (Cloudflare, nginx) terminate TLS and .env often has http://,
// but MV3 service workers cannot reliably follow the 301 redirect.
function upgradeHttpToHttps(url) {
  if (!url || typeof url !== 'string') return url;
  if (!url.startsWith('http://')) return url;
  // Local URLs stay http://
  const host = url.slice(7).split('/')[0].split(':')[0];
  if (
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host.startsWith('192.168.') ||
    host.startsWith('10.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
    host.endsWith('.local')
  ) {
    return url;
  }
  return 'https://' + url.slice(7);
}

// ── MDM-Config ────────────────────────────────────────────────────
// Reads configuration from chrome.storage.managed (set by MDM).
// Fields: server_url, api_key, lang
// Policy values overwrite a manual connection.

async function applyMdmConfig() {
  try {
    const local = await chrome.storage.local.get(['server_url', 'api_key']);
    const updates_local = {};

    // Priority 1: embedded config.js (dashboard build / MDM package)
    const build = buildConfig();
    if (build) {
      // config.js always takes priority – overwrites storage
      if (build.server_url) updates_local.server_url = upgradeHttpToHttps(build.server_url);
      if (build.api_key) updates_local.api_key = build.api_key;
    }

    // Also upgrade an existing server_url in storage if http:// and not localhost
    if (!updates_local.server_url && local.server_url) {
      const upgraded = upgradeHttpToHttps(local.server_url);
      if (upgraded !== local.server_url) {
        updates_local.server_url = upgraded;
      }
    }

    // Priority 2: MDM managed storage (Intune/Jamf policy)
    try {
      if (chrome.storage.managed) {
        const managed = await chrome.storage.managed.get(['server_url', 'api_key']);
        // The organisation's policy wins over a manual connection by the user
        if (managed.server_url && !updates_local.server_url)
          updates_local.server_url = upgradeHttpToHttps(managed.server_url);
        if (managed.api_key && !updates_local.api_key) updates_local.api_key = managed.api_key;
      }
    } catch {
      /* no MDM */
    }

    if (Object.keys(updates_local).length > 0) await chrome.storage.local.set(updates_local);
  } catch {
    /* ignore */
  }
}

// ── Mode & policy ─────────────────────────────────────────────────
// One extension, three modes:
//   standalone – default after a store install. Nothing leaves the device.
//   paired     – connected to a server by the user.
//   managed    – configured by the organisation (policy or dashboard build).
//                Works with or without a server: rules can come from the policy alone.
// Policy keys (policy/managed_schema.json): enforce, allow_bypass,
// domain_rules, custom_rules, server_url, api_key, user_identity, report_identity, lang.
// config.js (dashboard build) may set server_url, api_key, lang and report_identity.
// Rules from the policy come first and win over rules from the server.

function asArray(v) {
  return Array.isArray(v) ? v : [];
}

async function applyPolicy() {
  try {
    // The policy is written below: the old key must be moved first, not after
    await migrateLegacy();
    const managed = await getManaged([
      'server_url',
      'api_key',
      'enforce',
      'allow_bypass',
      'domain_rules',
      'custom_rules',
    ]);
    const local = await chrome.storage.local.get([
      'server_url',
      'api_key',
      SERVER_DOMAIN_KEY,
      SERVER_CUSTOM_KEY,
      SERVER_RULES_FROM_KEY,
      CONFIG_KEY,
      CUSTOM_RULES_KEY,
    ]);
    const connected = !!((local.server_url || '').trim() && (local.api_key || '').trim());
    const hasBuild = !!buildConfig()?.server_url;
    const hasManaged = Object.values(managed).some(v => v !== undefined && v !== '');

    const policy = {
      mode: hasManaged || hasBuild ? 'managed' : connected ? 'paired' : 'standalone',
      enforce: managed.enforce === true,
      allow_bypass: managed.allow_bypass !== false,
      reporting: connected,
      // The popup asks for the identity permission if the profile e-mail is wanted
      report_identity: (await getIdentitySetting()).mode === 'profile',
    };

    // Update from <= 0.1.x: server rules were stored directly in the effective keys,
    // and only by a successful /config fetch from the server configured then
    const legacy = local[SERVER_DOMAIN_KEY] === undefined && local[CONFIG_KEY] !== undefined;
    const serverDomain = legacy ? local[CONFIG_KEY] : local[SERVER_DOMAIN_KEY];
    const serverCustom = local[SERVER_CUSTOM_KEY] !== undefined ? local[SERVER_CUSTOM_KEY] : local[CUSTOM_RULES_KEY];
    const rulesFrom = legacy ? (local.server_url || '').trim() : local[SERVER_RULES_FROM_KEY];
    // Connected but the server's rules not fetched yet: content.js and the options
    // page do not apply local settings (one could beat a server rule not known yet)
    policy.org_rules_known = orgRulesKnown({ serverUrl: local.server_url, apiKey: local.api_key, rulesFrom });

    await chrome.storage.local.set({
      [POLICY_KEY]: policy,
      [CONFIG_KEY]: [...asArray(managed.domain_rules), ...asArray(serverDomain)],
      [CUSTOM_RULES_KEY]: [...asArray(managed.custom_rules), ...asArray(serverCustom)].slice(
        0,
        PSCustomRules.MAX_CUSTOM_RULES,
      ),
      [SERVER_DOMAIN_KEY]: asArray(serverDomain),
      [SERVER_CUSTOM_KEY]: asArray(serverCustom),
      ...(legacy && rulesFrom ? { [SERVER_RULES_FROM_KEY]: rulesFrom } : {}),
    });
  } catch {
    /* ignore */
  }
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'managed') {
    applyMdmConfig()
      .then(applyPolicy)
      .then(syncConfig)
      .catch(() => {});
  }
});

// ── Language ──────────────────────────────────────────────────────
// Org language: /config default_lang > MDM lang > config.js lang; without one the
// browser language (else en). With an org language users choose between it and en,
// without one any language (storage.sync lang_override, see resolveLang).
// The result goes to storage.local (org_lang, ui_lang, org_lang_managed) – i18n.js reads ui_lang.

async function getManagedLang() {
  try {
    if (!chrome.storage.managed) return undefined;
    const managed = await chrome.storage.managed.get(['lang']);
    return managed.lang;
  } catch {
    return undefined; // no MDM
  }
}

function getConfigLang() {
  return buildConfig()?.lang;
}

async function applyLang() {
  try {
    const [local, sync, managedLang] = await Promise.all([
      chrome.storage.local.get([SERVER_LANG_KEY, AP_ORG_LANG_KEY, AP_LANG_KEY, AP_ORG_MANAGED_KEY]),
      chrome.storage.sync.get([AP_OVERRIDE_KEY]),
      getManagedLang(),
    ]);
    const { org, effective, managed } = resolveLang({
      serverLang: local[SERVER_LANG_KEY],
      managedLang,
      configLang: getConfigLang(),
      uiLang: chrome.i18n && chrome.i18n.getUILanguage ? chrome.i18n.getUILanguage() : undefined,
      override: sync[AP_OVERRIDE_KEY],
    });
    if (local[AP_ORG_LANG_KEY] !== org || local[AP_LANG_KEY] !== effective || local[AP_ORG_MANAGED_KEY] !== managed) {
      await chrome.storage.local.set({
        [AP_ORG_LANG_KEY]: org,
        [AP_LANG_KEY]: effective,
        [AP_ORG_MANAGED_KEY]: managed,
      });
    }
  } catch {
    /* ignore */
  }
}

// Up to v1.5.3 the language lived in storage.sync.lang – set by DE/EN buttons,
// but also automatically from config.js/MDM. Only an 'en' differing from config/MDM
// was definitely a user choice and is migrated as the override.
async function migrateLegacyLang() {
  try {
    const sync = await chrome.storage.sync.get(['lang', AP_OVERRIDE_KEY]);
    if (sync.lang === undefined) return;
    const managedLang = await getManagedLang();
    const orgHint = normLang(managedLang) || normLang(getConfigLang());
    if (sync.lang === 'en' && orgHint !== 'en' && !sync[AP_OVERRIDE_KEY]) {
      await chrome.storage.sync.set({ [AP_OVERRIDE_KEY]: 'en' });
    }
    await chrome.storage.sync.remove('lang');
  } catch {
    /* ignore */
  }
}

chrome.storage.onChanged.addListener((changes, area) => {
  if ((area === 'sync' && changes[AP_OVERRIDE_KEY]) || (area === 'managed' && changes.lang)) {
    applyLang();
  }
});

// ────────────────────────────────────────────────────────────────────
// Diagnostic helper for the DevTools console
// Call from the service worker DevTools:
//   await apDiagnose()
// Returns a summarized status report.
// ────────────────────────────────────────────────────────────────────

self.apDiagnose = async function () {
  const local = await chrome.storage.local.get([
    'server_url',
    'api_key',
    'device_id',
    'report_queue',
    'flush_backoff',
    'domain_rules',
    CUSTOM_RULES_KEY,
  ]);
  const sync = await chrome.storage.sync.get(['enabled', AP_OVERRIDE_KEY]);
  const lang = await chrome.storage.local.get([SERVER_LANG_KEY, AP_ORG_LANG_KEY, AP_LANG_KEY]);

  const result = {
    config: {
      server_url: local.server_url || '(MISSING!)',
      server_url_ok: !!local.server_url && local.server_url.startsWith('https://'),
      api_key_set: !!local.api_key,
      api_key_prefix: local.api_key ? local.api_key.slice(0, 6) + '...' : null,
      device_id: local.device_id || '(MISSING!)',
      lang: lang[AP_LANG_KEY] || '(not resolved)',
      org_lang: lang[AP_ORG_LANG_KEY] || null,
      org_lang_server: lang[SERVER_LANG_KEY] || null,
      lang_override: sync[AP_OVERRIDE_KEY] || null,
      config_lang: getConfigLang() || null,
      enabled: sync.enabled !== false,
    },
    queue: {
      pending: (local.report_queue || []).length,
      backoff: local.flush_backoff || { failures: 0, next_attempt: 0 },
    },
    policy: (await chrome.storage.local.get(POLICY_KEY))[POLICY_KEY] || null,
    domain_rules: (local.domain_rules || []).length,
    custom_rules: {
      received: (local[CUSTOM_RULES_KEY] || []).length,
      active: compileCustomRules(local[CUSTOM_RULES_KEY]).length, // excluding invalid patterns
    },
  };

  // Live test: can the extension reach the server?
  if (local.server_url && local.api_key) {
    try {
      const url = local.server_url.replace(/\/$/, '') + '/api/v1/health';
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 5000);
      const res = await fetch(url, {
        headers: { 'X-API-Key': local.api_key },
        signal: ctrl.signal,
      });
      clearTimeout(timer);
      result.connection = {
        ok: res.ok,
        status: res.status,
        url,
      };
    } catch (e) {
      result.connection = {
        ok: false,
        error: e.name + ': ' + e.message,
      };
    }
  } else {
    result.connection = { ok: false, error: 'config missing' };
  }

  console.log(`═══ ${PRODUCT_NAME} Diagnostics ═══`);
  console.log(JSON.stringify(result, null, 2));
  return result;
};
