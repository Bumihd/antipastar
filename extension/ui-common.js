// Antipastar – ui-common.js
// Helpers shared by the extension pages (popup, options, onboarding).
// Needs i18n.js (t, tRule, getI18nLang) loaded before.

// Fills every element with data-i18n="<key>" (text) and data-i18n-placeholder.
function applyI18n(root = document) {
  document.documentElement.lang = getI18nLang();
  for (const el of root.querySelectorAll('[data-i18n]')) el.textContent = t(el.dataset.i18n);
  for (const el of root.querySelectorAll('[data-i18n-placeholder]')) el.placeholder = t(el.dataset.i18nPlaceholder);
  // Author and repository links: names and URLs come from i18n.js only
  for (const el of root.querySelectorAll('[data-author-link]')) {
    el.textContent = AUTHOR_NAME;
    el.href = AUTHOR_URL;
  }
  for (const el of root.querySelectorAll('[data-repo-link]')) el.href = REPO_URL;
}

function formatTime(ts, opts = { dateStyle: 'short', timeStyle: 'short' }) {
  try {
    return new Intl.DateTimeFormat(getI18nLang(), opts).format(new Date(ts));
  } catch {
    return new Date(ts).toLocaleString();
  }
}

// Display name of a rule in the history: built-in rules translated, organisation
// rules with the name stored for them.
function historyRuleName(rule) {
  if (rule && rule.name) return rule.name;
  return tRule(rule && rule.id, rule && rule.id).name;
}

function actionLabel(action) {
  return t('action_' + (['blocked', 'blocked_hard', 'allowed'].includes(action) ? action : 'blocked'));
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { applyI18n, formatTime, historyRuleName, actionLabel };
}
