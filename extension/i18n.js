// Antipastar – i18n.js
// Lookup for the translations in locales/<code>.js. Each locale file registers
// itself on globalThis.AP_LOCALES and must be loaded BEFORE i18n.js.
// Loaded in every context (content scripts, service worker, extension pages).
//
// Adding a new language:
//   1. copy locales/en.js to locales/<code>.js and translate it (same keys, lang_name = native name)
//   2. register it in manifest.json (content_scripts, before i18n.js), popup/popup.html
//      and LOCALE_FILES in background.js
//   3. node extension/tests/i18n.test.js
//
// Language: background.js computes it (resolveLang) and stores it as ui_lang in
// chrome.storage.local. Content scripts and the popup only read ui_lang.

// Product name, the one place for visible titles. Translations use the placeholder
// {product}, which t() fills in; manifest.json "name" and the <title> of the
// extension pages repeat it (checked by tests/i18n.test.js).
const PRODUCT_NAME = 'Antipastar';
const AUTHOR_NAME = 'Bumihd';
const AUTHOR_URL = 'https://github.com/Bumihd';
const REPO_URL = 'https://github.com/Bumihd/antipastar';

const AP_FALLBACK_LANG = 'en';
const AP_LANG_KEY = 'ui_lang'; // storage.local, effective language
const AP_ORG_LANG_KEY = 'org_lang'; // storage.local, organization language
const AP_OVERRIDE_KEY = 'lang_override'; // storage.sync, user's choice
const AP_ORG_MANAGED_KEY = 'org_lang_managed'; // storage.local, true if the organisation set the language

function psLocales() {
  return globalThis.AP_LOCALES || {};
}

function supportedLangs() {
  return Object.keys(psLocales());
}

// 'de-DE', ' FR ' -> 'de', 'fr'; anything else -> null
function normLang(lang) {
  if (typeof lang !== 'string') return null;
  const code = lang.trim().toLowerCase().split(/[-_]/)[0];
  return code || null;
}

function isSupportedLang(lang, supported = supportedLangs()) {
  const code = normLang(lang);
  return !!code && supported.includes(code);
}

// No chrome.* access, so it is testable in node (tests/i18n.test.js).
// Org language: /config default_lang > MDM lang > config.js lang. Without one
// (standalone) the browser language counts, else en.
// The user's override: with an org language only that language or en; without
// one any supported language.
function resolveLang({ serverLang, managedLang, configLang, uiLang, override, supported = supportedLangs() } = {}) {
  const pick = l => (isSupportedLang(l, supported) ? normLang(l) : null);
  const orgSet = pick(serverLang) || pick(managedLang) || pick(configLang);
  const org = orgSet || pick(uiLang) || AP_FALLBACK_LANG;
  const ov = pick(override);
  const effective = ov && (!orgSet || ov === org || ov === AP_FALLBACK_LANG) ? ov : org;
  return { org, effective, managed: !!orgSet };
}

// Languages the user may choose: all, or the org language and en.
function selectableLangs({ org, managed }, supported = supportedLangs()) {
  if (!managed) return supported.slice();
  return [...new Set([org, AP_FALLBACK_LANG])].filter(l => supported.includes(l));
}

let _lang = AP_FALLBACK_LANG;
let _i18nReady = null;

function initI18n() {
  if (_i18nReady) return _i18nReady;
  _i18nReady = new Promise(resolve => {
    try {
      chrome.storage.local.get([AP_LANG_KEY, AP_ORG_LANG_KEY], data => {
        setI18nLang((data && (data[AP_LANG_KEY] || data[AP_ORG_LANG_KEY])) || AP_FALLBACK_LANG);
        resolve();
      });
      // A language change (popup or new org language from the server) applies on the next render
      chrome.storage.onChanged.addListener((changes, area) => {
        if (area === 'local' && changes[AP_LANG_KEY]) setI18nLang(changes[AP_LANG_KEY].newValue);
      });
    } catch {
      resolve();
    }
  });
  return _i18nReady;
}

function setI18nLang(lang) {
  if (isSupportedLang(lang)) _lang = normLang(lang);
}

function getI18nLang() {
  return _lang;
}

function t(key, vars = {}) {
  const locales = psLocales();
  const dict = locales[_lang] || {};
  const ref = locales[AP_FALLBACK_LANG] || {};
  let str = typeof dict[key] === 'string' && dict[key] ? dict[key] : ref[key];
  // Objects (e.g. rules) or missing keys -> return the key (rules go through tRule)
  if (typeof str !== 'string' || !str) return key;
  for (const [k, v] of Object.entries({ product: PRODUCT_NAME, ...vars })) {
    str = str.split(`{${k}}`).join(String(v));
  }
  return str;
}

// Translates a detection rule. Fallback: en, then name/desc from the RULES object.
function tRule(ruleId, fallbackName, fallbackDesc) {
  const locales = psLocales();
  const own = locales[_lang] && locales[_lang].rules && locales[_lang].rules[ruleId];
  const ref = locales[AP_FALLBACK_LANG] && locales[AP_FALLBACK_LANG].rules && locales[AP_FALLBACK_LANG].rules[ruleId];
  return {
    name: (own && own.name) || (ref && ref.name) || fallbackName || ruleId,
    desc: (own && own.desc) || (ref && ref.desc) || fallbackDesc || '',
  };
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    PRODUCT_NAME,
    AUTHOR_NAME,
    AUTHOR_URL,
    REPO_URL,
    AP_FALLBACK_LANG,
    AP_LANG_KEY,
    AP_ORG_LANG_KEY,
    AP_OVERRIDE_KEY,
    AP_ORG_MANAGED_KEY,
    supportedLangs,
    normLang,
    isSupportedLang,
    resolveLang,
    selectableLangs,
    initI18n,
    setI18nLang,
    getI18nLang,
    t,
    tRule,
  };
}
