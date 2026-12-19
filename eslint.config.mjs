// Lint for the dashboard (TypeScript/React) and the extension (plain MV3 scripts).
// typescript-eslint parses with its own TypeScript (root package.json); the
// dashboard itself is type-checked with its own compiler (npx tsc --noEmit).
import js from '@eslint/js'
import reactHooks from 'eslint-plugin-react-hooks'
import globals from 'globals'
import tseslint from 'typescript-eslint'

const readonly = names => Object.fromEntries(names.map(n => [n, 'readonly']))

// The extension scripts share one global scope per context: the files listed
// in the manifest (content scripts), importScripts (service worker) and the
// <script> tags of the popup. Each file declares what it uses from the others.
// `module` and `Buffer` only exist in the Node tests and are guarded by typeof.
const NODE_EXPORT = ['module']
const I18N = [
  'initI18n',
  't',
  'tRule',
  'getI18nLang',
  'setI18nLang',
  'psLocales',
  'isSupportedLang',
  'normLang',
  'resolveLang',
  'selectableLangs',
  'AP_LANG_KEY',
  'AP_ORG_LANG_KEY',
  'AP_OVERRIDE_KEY',
  'AP_ORG_MANAGED_KEY',
  'AP_FALLBACK_LANG',
  'PRODUCT_NAME',
  'AUTHOR_NAME',
  'AUTHOR_URL',
  'REPO_URL',
]
const PREFS = [
  'AP_PREFS_KEY',
  'AP_POLICY_KEY',
  'withLegacyKeys',
  'storedValue',
  'migrateLegacyStorage',
  'buildConfig',
  'popupStatus',
  'AP_HISTORY_KEY',
  'AP_HISTORY_MAX',
  'AP_SITES_MAX',
  'AP_HOUR_MS',
  'AP_SEVERITIES',
  'AP_CATEGORIES',
  'categoryOf',
  'defaultPrefs',
  'normalizePrefs',
  'normalizeSite',
  'siteMatches',
  'orgRulesKnown',
  'prefsLocked',
  'siteExceptionActive',
  'siteException',
  'siteDecision',
  'builtinRulesActive',
  'orgRulesPresent',
  'filterFindings',
  'historyEntry',
  'sanitizeHistoryEntry',
  'addToHistory',
]
const UI = ['applyI18n', 'formatTime', 'historyRuleName', 'actionLabel']
const SHARED = {
  'extension/background.js': ['PSCustomRules', 'compileCustomRules', ...I18N, ...PREFS],
  'extension/content.js': ['compileCustomRules', 'findRuleMatch', 'Buffer', ...I18N, ...PREFS, ...NODE_EXPORT],
  'extension/prefs.js': ['compileCustomRules', 'ANTIPASTAR_CONFIG', 'PASTEGATE_CONFIG', ...NODE_EXPORT],
  'extension/ui-common.js': [...I18N, ...NODE_EXPORT],
  'extension/options/options.js': [...I18N, ...PREFS, ...UI],
  'extension/onboarding/onboarding.js': [...I18N, ...UI],
  'extension/custom-rules.js': NODE_EXPORT,
  'extension/editor-detect.js': NODE_EXPORT,
  'extension/i18n.js': NODE_EXPORT,
  'extension/popup/popup.js': [...I18N, ...PREFS, ...UI],
  // Functions of the service worker, called in sw.evaluate()
  'extension/tests/e2e/bypass.test.mjs': [
    'getIdentitySetting',
    'handleInstalled',
    'openOnboarding',
    'addHistory',
    'handleMessage',
    'applyPolicy',
    'syncConfig',
    'migrateLegacyStorage',
  ],
}

export default tseslint.config(
  {
    ignores: ['**/node_modules/**', 'backend/**', 'dashboard/dist/**', 'extension/config.js'],
  },
  {
    files: ['dashboard/src/**/*.{ts,tsx}'],
    extends: [js.configs.recommended, ...tseslint.configs.recommended],
    plugins: { 'react-hooks': reactHooks },
    languageOptions: { globals: globals.browser },
    rules: {
      // The other rules of the plugin's recommended set target the React Compiler (not used)
      'react-hooks/rules-of-hooks': 'error',
      'react-hooks/exhaustive-deps': 'warn',
      // API responses are still typed loosely; typing them is a change of its own
      '@typescript-eslint/no-explicit-any': 'off',
    },
  },
  {
    files: ['extension/**/*.js'],
    extends: [js.configs.recommended],
    languageOptions: {
      sourceType: 'script',
      globals: { ...globals.browser, ...globals.webextensions, ...globals.serviceworker },
    },
    rules: {
      // The detection rules escape '-' and '.' in character classes on purpose:
      // they stay literal when a class is extended later.
      'no-useless-escape': ['error', { allowRegexCharacters: ['-', '.'] }],
    },
  },
  {
    files: ['extension/tests/*.js'],
    languageOptions: { sourceType: 'commonjs', globals: globals.node },
  },
  {
    files: ['**/*.mjs', 'extension/tests/e2e/*.js'],
    extends: [js.configs.recommended],
    languageOptions: {
      sourceType: 'module',
      // Node scripts; callbacks passed to page.evaluate() run in the browser
      globals: { ...globals.node, ...globals.browser, ...globals.webextensions },
    },
  },
  ...Object.entries(SHARED).map(([file, names]) => ({ files: [file], languageOptions: { globals: readonly(names) } })),
)
