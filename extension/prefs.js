// Antipastar – prefs.js
// The user's own settings (options page) and how they combine with the policy.
// Loaded by the content scripts, the options page, the popup and the onboarding
// page; no chrome.* access, so it is testable in Node (tests/detect.test.js).
//
// Storage (nothing leaves the device):
//   storage.sync  ap_prefs   { sites: { <host or *.domain>: <until ms | 0 = always> },
//                              off_categories: [<category>], min_severity: 'low'|'medium'|'high'|'critical' }
//   storage.local ap_history [{ ts, host, action, rules: [{ id, severity, name? }] }]  newest first
//
// Precedence – the organisation always wins:
//   - enforce or allow_bypass=false: no local setting may weaken protection
//     (site exceptions, categories and the severity threshold are ignored and locked)
//   - a domain rule of the organisation (policy or server) decides for its sites:
//     a local exception never applies there, nor do local categories or the threshold
//   - organisation detection rules (custom rules) are always active, also while the
//     user has paused protection in the popup (that pauses only the built-in rules)
//
// Up to 0.2 (product name Pastegate) the keys were pg_prefs, pg_history and
// pg_policy; see migrateLegacyStorage below.

const AP_PREFS_KEY = 'ap_prefs';
const AP_HISTORY_KEY = 'ap_history';
// Effective mode and policy, written by background.js (storage.local)
const AP_POLICY_KEY = 'ap_policy';
const AP_HISTORY_MAX = 50;
// Upper bound for local site exceptions (storage.sync has a per-item quota)
const AP_SITES_MAX = 200;
const AP_HOUR_MS = 60 * 60 * 1000;
const AP_SEVERITIES = ['critical', 'high', 'medium', 'low'];
const AP_HISTORY_ACTIONS = ['blocked', 'blocked_hard', 'allowed'];
// Clock skew allowed between synced devices for an "off for 1 hour" end time
const AP_SKEW_MS = 5 * 60 * 1000;

// Categories of the built-in rules (IDs as in content.js RULES). Every built-in
// rule belongs to exactly one category (checked by tests/detect.test.js).
const AP_CATEGORIES = {
  cloud: [
    'aws_access_key',
    'aws_secret_key',
    'aws_mfa',
    'aws_arn',
    'google_api_key',
    'google_oauth',
    'google_service_account',
    'google_oauth_client_secret',
    'firebase_config',
    'azure_storage_key',
    'azure_connection_string',
    'azure_sas_token',
    'azure_client_secret',
    'digitalocean_token',
    'heroku_key',
    'terraform_token',
    'vault_token',
    'databricks_token',
    'supabase_service_key',
    'vercel_token',
  ],
  services: [
    'openai_key',
    'anthropic_key',
    'huggingface_token',
    'cohere_key',
    'stripe_live_key',
    'stripe_test_key',
    'stripe_webhook',
    'paypal_secret',
    'shopify_token',
    'square_token',
    'twilio_key',
    'twilio_account',
    'sendgrid_key',
    'mailgun_key',
    'resend_key',
    'slack_token',
    'slack_webhook',
    'slack_app_token',
    'discord_token',
    'discord_webhook',
    'telegram_bot',
    'teams_webhook',
    'atlassian_api_token',
    'linear_api_key',
    'notion_token',
    'apple_apns',
  ],
  developer: [
    'github_token',
    'gitlab_token',
    'gitlab_runner',
    'bitbucket_token',
    'npm_token',
    'pypi_token',
    'dockerhub_pat',
    'circleci_token',
    'travis_token',
    'github_actions_secret',
    'jenkins_token',
    'datadog_key',
    'sentry_dsn',
    'newrelic_key',
  ],
  credentials: [
    'private_key',
    'pgp_private',
    'putty_private_key',
    'encrypted_private_key',
    'private_key_material',
    'db_connection',
    'vpn_config',
    'ovpn_config',
    'kubeconfig',
    'docker_config',
    'ansible_vault',
    'ssh_config_password',
    'jwt_token',
    'bearer_token',
    'basic_auth_header',
    'password_in_url',
    'env_file',
    'password_in_text',
    'secret_in_text',
    'env_secret_assignment',
    'high_entropy_hex',
    'high_entropy_b64',
  ],
  payment: ['credit_card', 'iban', 'sepa_mandate'],
  personal: [
    'de_personalausweis',
    'de_reisepass',
    'de_sozialversicherung',
    'at_svnr',
    'ch_ahv',
    'de_steuerid',
    'de_umsatzsteuer',
    'eu_vat_id',
    'de_kvnr',
    'de_phone',
    'us_ssn',
    'uk_nino',
    'fr_nir',
    'es_dni_nie',
    'passport_generic',
  ],
};

const _apCategoryOf = {};
for (const [cat, ids] of Object.entries(AP_CATEGORIES)) for (const id of ids) _apCategoryOf[id] = cat;

// Category of a built-in rule; null for organisation rules and unknown IDs.
function categoryOf(ruleId) {
  return _apCategoryOf[ruleId] || null;
}

function defaultPrefs() {
  return { sites: {}, off_categories: [], min_severity: 'low' };
}

// Cleans stored prefs: unknown categories and severities are dropped, and at
// most AP_SITES_MAX site exceptions are kept (the first ones in sorted order,
// so every device keeps the same ones).
function normalizePrefs(raw) {
  const p = defaultPrefs();
  if (!raw || typeof raw !== 'object') return p;
  if (raw.sites && typeof raw.sites === 'object') {
    const sites = {};
    for (const [host, until] of Object.entries(raw.sites)) {
      const h = normalizeSite(host);
      if (h && Number.isFinite(until) && until >= 0) sites[h] = until;
    }
    const kept = Object.keys(sites)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
      .slice(0, AP_SITES_MAX);
    for (const h of kept) p.sites[h] = sites[h];
  }
  if (Array.isArray(raw.off_categories)) {
    p.off_categories = raw.off_categories.filter(c => Object.hasOwn(AP_CATEGORIES, c));
  }
  if (AP_SEVERITIES.includes(raw.min_severity)) p.min_severity = raw.min_severity;
  return p;
}

// 'https://Example.com/path' -> 'example.com'; '*.Example.com' -> '*.example.com';
// anything that is not a hostname -> ''.
function normalizeSite(input) {
  let s = String(input || '')
    .trim()
    .toLowerCase();
  const wildcard = s.startsWith('*.');
  if (wildcard) s = s.slice(2);
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split(/[/?#]/)[0];
  s = s
    .replace(/^[^@]*@/, '')
    .replace(/:\d+$/, '')
    .replace(/\.$/, '');
  if (!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$/.test(s) || s.length > 253) return '';
  return wildcard ? '*.' + s : s;
}

function siteMatches(pattern, host) {
  if (!host) return false;
  if (pattern.startsWith('*.')) {
    const base = pattern.slice(2);
    return host === base || host.endsWith('.' + base);
  }
  return host === pattern;
}

// Whether the organisation's domain and detection rules are known. Connected to
// a server, its rules count only once they have been fetched from that server
// (rulesFrom: server URL of the last successful /config response); an empty
// rule list from the server is known, a never fetched one is not.
function orgRulesKnown({ serverUrl, apiKey, rulesFrom }) {
  const url = String(serverUrl || '').trim();
  const connected = !!(url && String(apiKey || '').trim());
  return !connected || rulesFrom === url;
}

// Local settings are locked when the organisation forbids weakening protection.
function prefsLocked(policy) {
  return !!policy && (policy.enforce === true || policy.allow_bypass === false);
}

// Whether a stored exception end time is in effect: 0 = always; otherwise in the
// future, but at most one hour (plus clock skew) ahead. A later end time cannot
// come from the options page and is treated as expired.
function siteExceptionActive(until, now = Date.now()) {
  return until === 0 || (until > now && until <= now + AP_HOUR_MS + AP_SKEW_MS);
}

// Active local exception for a host: { pattern, until } (until 0 = always) or null.
function siteException(prefs, host, now = Date.now()) {
  for (const [pattern, until] of Object.entries((prefs && prefs.sites) || {})) {
    if (siteMatches(pattern, host) && siteExceptionActive(until, now)) return { pattern, until };
  }
  return null;
}

// What happens on a paste on this site, after the organisation's domain rule
// (orgMode: 'warn' | 'hard_block' | 'allow' | null, already resolved for the frame).
// orgKnown=false: the policy and domain rules have not loaded yet, so local
// settings must not apply (they could otherwise beat an organisation rule).
//   { scan: false }                       not scanned (organisation allow rule)
//   { scan: true, hard, applyPrefs }      scanned; applyPrefs: local categories/threshold count
//   { scan: true, builtin: false, ... }   local exception: only the built-in rules are off,
//                                         organisation custom rules are still scanned
function siteDecision({ orgMode, policy, prefs, host, now = Date.now(), orgKnown = true }) {
  if (orgMode === 'allow') return { scan: false, reason: 'org_allow' };
  const hard = orgMode === 'hard_block' || (!!policy && policy.allow_bypass === false);
  if (orgMode || prefsLocked(policy) || !orgKnown) return { scan: true, hard, applyPrefs: false };
  if (siteException(prefs, host, now)) {
    return { scan: true, builtin: false, hard, applyPrefs: true, reason: 'user_exception' };
  }
  return { scan: true, hard, applyPrefs: true };
}

// Whether the built-in rules apply to a paste. The popup switch (enabled=false)
// pauses only them; organisation rules (custom rules) are always scanned.
// The pause has no effect when
//   - the organisation locks local settings (enforce, allow_bypass=false),
//   - the site has an organisation warn or hard_block rule (policy or server):
//     everything stays as it is there (warn still lets the user paste anyway),
//   - the organisation's values are not known yet (as for the other local settings,
//     a domain rule or a lock not loaded yet must not be beaten).
// Only an organisation allow rule (not scanned at all) or no domain rule lets the
// pause apply.
function builtinRulesActive({ paused, orgMode, policy, orgKnown = true }) {
  if (!paused) return true;
  return prefsLocked(policy) || orgMode === 'warn' || orgMode === 'hard_block' || !orgKnown;
}

// Whether the organisation has rules that stay active while paused: a custom rule
// or a warn or hard_block domain rule (policy or server). Used for the popup status.
// Custom rules count as content.js compiles them (custom-rules.js must be loaded):
// an entry with an invalid pattern is skipped there and does not count here.
function orgRulesPresent({ customRules, domainRules }) {
  const custom = compileCustomRules(customRules).length > 0;
  const domain =
    Array.isArray(domainRules) &&
    domainRules.some(r => r && r.pattern && (r.mode === 'warn' || r.mode === 'hard_block'));
  return custom || domain;
}

// Popup status: 'active' | 'paused' | 'paused_org'. policy is storage.local
// ap_policy (absent: not written by background.js yet). Paused shows only once the
// organisation's values are known; until then content.js keeps the built-in rules
// active (see builtinRulesActive), and so does the status.
function popupStatus({ enabled, policy, orgRules }) {
  if (enabled || prefsLocked(policy)) return 'active';
  if (!policy || typeof policy !== 'object' || policy.org_rules_known === false) return 'active';
  return orgRules ? 'paused_org' : 'paused';
}

// Findings left after the user's categories and threshold. Organisation rules
// (custom: true, whatever their rule ID) and unknown IDs are never filtered.
function filterFindings(findings, prefs) {
  const off = new Set((prefs && prefs.off_categories) || []);
  const min = AP_SEVERITIES.indexOf((prefs && prefs.min_severity) || 'low');
  return findings.filter(f => {
    if (f.custom) return true;
    const cat = categoryOf(f.id);
    if (!cat) return true;
    if (off.has(cat)) return false;
    const sev = AP_SEVERITIES.indexOf(f.severity);
    return sev === -1 || sev <= min;
  });
}

// One history entry – never the pasted text or a match.
function historyEntry({ ts, host, action, findings }) {
  return {
    ts,
    host: host || '',
    action,
    rules: findings.slice(0, 10).map(f => {
      const r = { id: String(f.id), severity: f.severity };
      if (f.custom && f.name) r.name = String(f.name).slice(0, 80); // organisation rules: their name
      return r;
    }),
  };
}

// Validates a history entry from a content script before it is stored:
// known action, sane host, time not in the future, rules with a string ID and a
// known severity. Returns null when nothing valid is left.
function sanitizeHistoryEntry(raw, now = Date.now()) {
  if (!raw || typeof raw !== 'object' || !AP_HISTORY_ACTIONS.includes(raw.action)) return null;
  const rules = (Array.isArray(raw.rules) ? raw.rules : []).filter(
    r => r && typeof r.id === 'string' && r.id.length > 0 && r.id.length <= 64 && AP_SEVERITIES.includes(r.severity),
  );
  if (rules.length === 0) return null;
  const ts = Number(raw.ts);
  return historyEntry({
    ts: Number.isFinite(ts) ? Math.min(Math.max(ts, 0), now) : now,
    host: typeof raw.host === 'string' && raw.host.length <= 253 ? raw.host : '',
    action: raw.action,
    findings: rules.map(r => ({
      id: r.id,
      severity: r.severity,
      name: r.name,
      custom: typeof r.name === 'string',
    })),
  });
}

function addToHistory(history, entry) {
  return [entry, ...(Array.isArray(history) ? history : [])].slice(0, AP_HISTORY_MAX);
}

// ── Compatibility with 0.2 and older (product name Pastegate) ─────
// Storage keys before the rename. The extension ID stays the same, so an update
// in place finds the old keys. background.js moves them once (migrateLegacyStorage);
// until that has run, readers fall back to the old key (storedValue).
// The old sync key stays: other devices of the same browser profile may still run
// an old version and read it. Remove pg_prefs and this fallback in 0.4.
const AP_LEGACY_STORAGE = [
  { area: 'sync', from: 'pg_prefs', to: AP_PREFS_KEY, keep: true },
  { area: 'local', from: 'pg_history', to: AP_HISTORY_KEY },
  { area: 'local', from: 'pg_policy', to: AP_POLICY_KEY },
];

// The keys to read for the given keys: each new key plus its old name.
function withLegacyKeys(keys) {
  const old = AP_LEGACY_STORAGE.filter(m => keys.includes(m.to)).map(m => m.from);
  return [...keys, ...old];
}

// Value of a new key from a storage read made with withLegacyKeys; the old key
// counts only while the new one is not stored (null or absent).
function storedValue(data, key) {
  const value = data ? data[key] : undefined;
  if (value !== undefined && value !== null) return value;
  const legacy = AP_LEGACY_STORAGE.find(m => m.to === key);
  return legacy && data && data[legacy.from] !== undefined ? data[legacy.from] : value;
}

// Copies each old key to its new name when the new one is missing, then removes
// the old local keys. Idempotent. storage = { sync, local } with the promise API of
// chrome.storage; an error (e.g. quota) propagates before anything is removed.
async function migrateLegacyStorage(storage) {
  for (const area of ['sync', 'local']) {
    const moves = AP_LEGACY_STORAGE.filter(m => m.area === area);
    const data = (await storage[area].get(moves.flatMap(m => [m.from, m.to]))) || {};
    const copy = {};
    for (const m of moves) {
      if (data[m.from] !== undefined && data[m.to] === undefined) copy[m.to] = data[m.from];
    }
    if (Object.keys(copy).length > 0) await storage[area].set(copy);
    const drop = moves.filter(m => !m.keep && data[m.from] !== undefined).map(m => m.from);
    if (drop.length > 0) await storage[area].remove(drop);
  }
}

// Build configuration embedded by the dashboard (config.js). Builds from before the
// rename define PASTEGATE_CONFIG; an admin may have copied only the new code into
// the folder of an old build. The new name wins.
function buildConfig() {
  if (typeof ANTIPASTAR_CONFIG !== 'undefined' && ANTIPASTAR_CONFIG) return ANTIPASTAR_CONFIG;
  if (typeof PASTEGATE_CONFIG !== 'undefined' && PASTEGATE_CONFIG) return PASTEGATE_CONFIG;
  return null;
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    AP_PREFS_KEY,
    AP_HISTORY_KEY,
    AP_POLICY_KEY,
    AP_LEGACY_STORAGE,
    withLegacyKeys,
    storedValue,
    migrateLegacyStorage,
    buildConfig,
    AP_HISTORY_MAX,
    AP_SITES_MAX,
    AP_HOUR_MS,
    AP_SEVERITIES,
    AP_CATEGORIES,
    categoryOf,
    defaultPrefs,
    normalizePrefs,
    normalizeSite,
    siteMatches,
    orgRulesKnown,
    prefsLocked,
    siteExceptionActive,
    siteException,
    siteDecision,
    builtinRulesActive,
    orgRulesPresent,
    popupStatus,
    filterFindings,
    historyEntry,
    sanitizeHistoryEntry,
    addToHistory,
  };
}
