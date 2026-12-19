#!/usr/bin/env node
// Antipastar — Node tests for editor detection (editor-detect.js),
// detection rules (content.js) and organization rules (custom-rules.js).
// Runs without a browser: minimal element mocks instead of jsdom.
// Usage: node extension/tests/detect.test.js   (exit code 1 on failures)

const { detectEditorType, SUPPORTED_EDITORS } = require('../editor-detect.js');
const CR = require('../custom-rules.js'); // sets findRuleMatch/compileCustomRules globally for content.js
const { RULES, scanText, setCustomRules, MAX_SCAN_LEN } = require('../content.js');
const P = require('../prefs.js');

let pass = 0,
  fail = 0;
function check(name, actual, expected) {
  const ok = JSON.stringify(actual) === JSON.stringify(expected);
  console.log(
    `${ok ? '  ok  ' : ' FAIL '} ${name}` +
      (ok ? '' : `  (expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)})`),
  );
  ok ? pass++ : fail++;
}

// Minimal element mock (hasAttribute / classList.contains / parentElement)
function el({ attrs = {}, classes = [], parent = null } = {}) {
  return {
    hasAttribute: a => Object.prototype.hasOwnProperty.call(attrs, a),
    classList: { contains: c => classes.includes(c) },
    parentElement: parent,
  };
}

// ── Framework editors: detected correctly? ────────────────────────
check('lexical (data-lexical-editor)', detectEditorType(el({ attrs: { 'data-lexical-editor': '' } })), 'lexical');
check('slate (data-slate-editor)', detectEditorType(el({ attrs: { 'data-slate-editor': '' } })), 'slate');
check('prosemirror (.ProseMirror)', detectEditorType(el({ classes: ['ProseMirror'] })), 'prosemirror');
check('prosemirror (.tiptap)', detectEditorType(el({ classes: ['tiptap'] })), 'prosemirror');
check('codemirror v6 (.cm-editor)', detectEditorType(el({ classes: ['cm-editor'] })), 'codemirror');
check('codemirror v5 (.CodeMirror)', detectEditorType(el({ classes: ['CodeMirror'] })), 'codemirror');
check('monaco (.monaco-editor)', detectEditorType(el({ classes: ['monaco-editor'] })), 'monaco');
check('quill (.ql-editor)', detectEditorType(el({ classes: ['ql-editor'] })), 'quill');
check('draftjs (data-contents)', detectEditorType(el({ attrs: { 'data-contents': '' } })), 'draftjs');

// ── Native targets / generic contenteditable → null (separate path) ──
check('plain element -> null', detectEditorType(el({ classes: ['some-input'] })), null);
check('null element -> null', detectEditorType(null), null);

// ── Ancestor walk: marker on the wrapper is found ────────────────
const deepTarget = el({ parent: el({ parent: el({ classes: ['ProseMirror'] }) }) });
check('marker 2 levels up -> detected', detectEditorType(deepTarget), 'prosemirror');

// Beyond 8 levels: no longer detected
let chain = el({ classes: ['monaco-editor'] });
for (let i = 0; i < 9; i++) chain = el({ parent: chain });
check('marker >8 levels away -> null', detectEditorType(chain), null);

// ── Priority: first match in order wins ─────────────────────────
check(
  'lexical before draftjs (priority)',
  detectEditorType(el({ attrs: { 'data-lexical-editor': '', 'data-contents': '' } })),
  'lexical',
);

// ── Completeness of the supported list ───────────────────────────
const expectedEditors = ['lexical', 'slate', 'prosemirror', 'codemirror', 'monaco', 'quill', 'draftjs'];
check(
  'SUPPORTED_EDITORS complete',
  JSON.stringify([...SUPPORTED_EDITORS].sort()),
  JSON.stringify([...expectedEditors].sort()),
);

// ── Detection rules ───────────────────────────────────────────────
// Test values are format-valid made-up values. Prefixes are concatenated
// so that secret scanners (e.g. GitHub Push Protection) don't trigger.
const ids = (text, custom) => scanText(text, custom).map(f => f.id);
const hit = (name, id, text) => check(`${id}: ${name}`, ids(text).includes(id), true);
const miss = (name, id, text) => check(`${id}: ${name} (no match)`, ids(text).includes(id), false);
const rep = (s, n) => s.repeat(Math.ceil(n / s.length)).slice(0, n);

check('RULES ids unique', new Set(RULES.map(r => r.id)).size, RULES.length);

// Slack App-Level Token
hit('xapp', 'slack_app_token', 'xa' + 'pp-1-A0123456789-1234567890123-' + rep('ab', 64));
miss('hex part too short', 'slack_app_token', 'xa' + 'pp-1-A0123456789-1234567890123-' + rep('ab', 63));

// Google OAuth Client Secret
hit('GOCSPX', 'google_oauth_client_secret', 'client_secret: GOC' + 'SPX-' + rep('A1b2C3d4_-', 28));
miss('27 chars', 'google_oauth_client_secret', 'GOC' + 'SPX-' + rep('A1b2C3d4', 27));

// Azure SAS
const sig = 'sig=' + rep('AbCdEfGh12', 43) + '%3D';
hit(
  'sv before sig',
  'azure_sas_token',
  'https://acct.blob.core.windows.net/c/f.txt?sv=2022-11-02&ss=b&srt=o&sp=r&se=2030-01-01T00:00:00Z&' + sig,
);
hit(
  'sig before sv',
  'azure_sas_token',
  'https://acct.blob.core.windows.net/c/f.txt?' + sig + '&se=2030-01-01&sv=2022-11-02',
);
miss('sv without sig', 'azure_sas_token', 'https://acct.blob.core.windows.net/c/f.txt?sv=2022-11-02&ss=b&sp=r');
miss('sig too short', 'azure_sas_token', '?sv=2022-11-02&sp=r&sig=abc123');

// PyPI
hit('pypi-AgEI', 'pypi_token', 'pyp' + 'i-AgEIcHlwaS5vcmc' + rep('CJx9_-', 70));
miss('prefix only', 'pypi_token', 'pyp' + 'i-AgEIcHlwaS5vcmcabc');

// Docker Hub
hit('dckr_pat', 'dockerhub_pat', 'dck' + 'r_pat_' + rep('aB3dE6gH9jK2mN5pQ8sT1vW4yZ7', 27));
hit('dckr_oat', 'dockerhub_pat', 'dck' + 'r_oat_' + rep('Zy8Xw7Vu6Ts5', 27));
miss('too short', 'dockerhub_pat', 'dck' + 'r_pat_short');

// Databricks
hit('dapi', 'databricks_token', 'token = dap' + 'i' + rep('0123456789abcdef', 32));
miss('31 hex chars', 'databricks_token', 'dap' + 'i' + rep('0123456789abcdef', 31));

// Supabase
const b64u = o => Buffer.from(JSON.stringify(o)).toString('base64url');
const sbJwt = role =>
  b64u({ alg: 'HS256', typ: 'JWT' }) +
  '.' +
  b64u({ iss: 'supabase', ref: 'abcdefghijklmnop', role, iat: 1700000000, exp: 2000000000 }) +
  '.' +
  rep('x', 43);
hit('sb_secret_', 'supabase_service_key', 'sb_' + 'secret_' + rep('Qw3Er5Ty7Ui9Op1As', 32));
hit('service_role JWT', 'supabase_service_key', 'SUPABASE_SERVICE_ROLE_KEY=' + sbJwt('service_role'));
miss('anon JWT', 'supabase_service_key', 'SUPABASE_ANON_KEY=' + sbJwt('anon'));
check('jwt_token: anon JWT still detected', ids(sbJwt('anon')).includes('jwt_token'), true);

// Atlassian
hit('ATATT3', 'atlassian_api_token', 'ATA' + 'TT3xFfGF0' + rep('Ab1_Cd2-Ef3', 180) + '=0A1B2C3D');
miss('too short', 'atlassian_api_token', 'ATA' + 'TT3' + rep('Ab1', 40));

// Linear
hit('lin_api_', 'linear_api_key', 'lin' + '_api_' + rep('aB1cD2eF3g', 40));
miss('39 chars', 'linear_api_key', 'lin' + '_api_' + rep('aB1cD2eF3g', 39));

// Notion
hit('secret_ (old)', 'notion_token', 'NOTION_KEY=sec' + 'ret_' + rep('Nt0aB1cD2eF3', 43));
hit('ntn_ (new)', 'notion_token', 'nt' + 'n_' + rep('1234567890aBcDeF', 46));
miss('secret_ short', 'notion_token', 'the secret_sauce_recipe is here');

// Vercel
hit('VERCEL_TOKEN=', 'vercel_token', 'VERCEL_TOKEN=' + rep('Vc1Xy2Zw3', 24));
hit('vercelToken:', 'vercel_token', 'vercelToken: "' + rep('Vc1Xy2Zw3', 24) + '"');
miss('without assignment', 'vercel_token', 'Deploy läuft auf vercel, Projekt ' + rep('Vc1Xy2Zw3', 24));

// PuTTY / encrypted key
hit(
  'PPK v3',
  'putty_private_key',
  'PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: test\nPublic-Lines: 2\n',
);
miss('mention only', 'putty_private_key', 'Öffne die PuTTY-User-Key-File mit PuTTYgen');
hit(
  'ENCRYPTED PRIVATE KEY',
  'encrypted_private_key',
  '-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkqhkiG9w0BBQwwHAQI\n',
);
miss(
  'PUBLIC KEY',
  'encrypted_private_key',
  '-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n',
);

// Secret variables (.env)
hit('TOKEN=', 'env_secret_assignment', 'SLACK_BOT_TOKEN=q8Zr2LmX9vKp4Tn7');
hit('export ... PASSWORD', 'env_secret_assignment', 'export DB_PASSWORD="h7Gk2pQz9Lm4xW"');
hit('placeholder before real value', 'env_secret_assignment', 'API_TOKEN=${API_TOKEN}\nCLIENT_SECRET=r4Nd0mV4lu3Xy9Qz');
miss('variable reference', 'env_secret_assignment', 'API_TOKEN=${API_TOKEN}\nNODE_ENV=production');
miss('placeholder', 'env_secret_assignment', 'SECRET_KEY=changeme-please-now');
miss('no entropy', 'env_secret_assignment', 'SESSION_TOKEN=aaaaaaaaaaaaaaaa');
miss('lowercase key', 'env_secret_assignment', 'my_token=q8Zr2LmX9vKp4Tn7');

// EU VAT ID (check digits)
for (const v of [
  'ATU13585627',
  'BE0428759497',
  'FR40303265045',
  'IT00743110157',
  'NL004495445B01',
  'NL123456782B01',
  'PL8567346215',
]) {
  hit(v, 'eu_vat_id', 'USt-ID: ' + v);
}
for (const v of ['ATU13585628', 'BE0428759498', 'FR41303265045', 'IT00743110158', 'NL004495446B01', 'PL8567346216']) {
  miss(v + ' wrong check digit', 'eu_vat_id', 'USt-ID: ' + v);
}

// NIR (FR)
hit('compact', 'fr_nir', 'NIR 295109912611193');
hit('with spaces', 'fr_nir', 'n° sécu : 1 85 05 78 006 084 91');
hit(
  'Corsica 2A',
  'fr_nir',
  'NIR ' +
    (() => {
      const b = '1850520006084';
      const n = '18505' + '19' + b.slice(7);
      return b.slice(0, 5) + '2A' + b.slice(7) + String(97 - (Number(n) % 97)).padStart(2, '0');
    })(),
);
miss('wrong key', 'fr_nir', 'NIR 295109912611194');

// DNI/NIE (ES)
hit('DNI', 'es_dni_nie', 'DNI 12345678Z');
hit('DNI reference', 'es_dni_nie', 'DNI 54362315K');
hit('NIE with hyphens', 'es_dni_nie', 'NIE X-1234567-L');
miss('wrong letter', 'es_dni_nie', 'DNI 12345678A');
miss('NIE wrong letter', 'es_dni_nie', 'NIE X1234567T');

// Existing rules, now with check digit
hit('Steuer-IdNr valid', 'de_steuerid', 'Steuer-ID: 86095742719');
miss('Steuer-IdNr wrong check digit', 'de_steuerid', 'Steuer-ID: 86095742718');
miss('Steuer-IdNr without repeated digit', 'de_steuerid', 'Steuer-ID: 12345678903');
hit('USt-IdNr DE valid', 'de_umsatzsteuer', 'USt-IdNr. DE136695976');
miss('USt-IdNr DE wrong check digit', 'de_umsatzsteuer', 'USt-IdNr. DE136695977');
hit('RVNR compact', 'de_sozialversicherung', 'RV-Nr. 15070649C103');
hit('RVNR with spaces', 'de_sozialversicherung', 'RV-Nr. 15 070649 C 103');
miss('RVNR wrong check digit', 'de_sozialversicherung', 'RV-Nr. 15070649C104');
miss('RVNR month 13', 'de_sozialversicherung', 'RV-Nr. 15071349C103');
hit('Personalausweis valid', 'de_personalausweis', 'Personalausweis T220001293');
miss('Personalausweis wrong check digit', 'de_personalausweis', 'Personalausweis T220001294');
hit('Reisepass valid', 'de_reisepass', 'Reisepass C01X00T478');
miss('Reisepass wrong check digit', 'de_reisepass', 'Reisepass C01X00T479');
hit('mongodb+srv', 'db_connection', 'mongodb+srv://app:Pa55w0rdXy@cluster0.example.net/db');
hit('rediss', 'db_connection', 'rediss://default:Pa55w0rdXy@cache.example.net:6380');
miss('without password', 'db_connection', 'mongodb+srv://cluster0.example.net/db');

// Validator rules now check further matches, not just the first
check(
  'credit_card: invalid before valid number',
  ids('4111111111111112 and 4111111111111111').includes('credit_card'),
  true,
);

// ── Organization rules (custom-rules.js) ──────────────────────────
const srv = o =>
  Object.assign(
    {
      rule_id: 'custom_1a2b3c4d',
      name: 'Customer number',
      description: 'Internal customer number',
      severity: 'high',
      pattern: 'KD-\\d{6}',
      flags: 'g',
    },
    o,
  );

let cr = CR.compileCustomRules([srv()]);
check('custom: valid rule compiled', cr.length, 1);
check('custom: g flag present', cr[0].pattern.flags, 'g');
check(
  'custom: fields carried over',
  [cr[0].id, cr[0].name, cr[0].description, cr[0].severity, cr[0].custom],
  ['custom_1a2b3c4d', 'Customer number', 'Internal customer number', 'high', true],
);
check('custom: g enforced for flags ""', CR.compileCustomRules([srv({ flags: '' })])[0].pattern.flags, 'g');
check('custom: flags gi', CR.compileCustomRules([srv({ flags: 'gi' })])[0].pattern.flags, 'gi');
check('custom: y/unknown flags dropped', CR.compileCustomRules([srv({ flags: 'gyx' })])[0].pattern.flags, 'g');
check(
  'custom: invalid regex skipped, rest kept',
  CR.compileCustomRules([srv({ rule_id: 'custom_bad', pattern: '(' }), srv({ rule_id: 'custom_ok' })]).map(r => r.id),
  ['custom_ok'],
);
check(
  'custom: missing rule_id / pattern skipped',
  CR.compileCustomRules([
    srv({ rule_id: '' }),
    srv({ rule_id: 'custom_x', pattern: 42 }),
    srv({ rule_id: 'custom_y', pattern: '' }),
    null,
    'x',
  ]).length,
  0,
);
check(
  'custom: rule_id > 64 chars skipped',
  CR.compileCustomRules([
    srv({ rule_id: 'c'.repeat(CR.MAX_RULE_ID_LEN + 1) }),
    srv({ rule_id: 'c'.repeat(CR.MAX_RULE_ID_LEN) }),
  ]).map(r => r.id.length),
  [CR.MAX_RULE_ID_LEN],
);
check('custom: duplicate rule_id only once', CR.compileCustomRules([srv(), srv({ pattern: 'foo' })]).length, 1);
check(
  'custom: overly long pattern skipped',
  CR.compileCustomRules([srv({ pattern: 'a'.repeat(CR.MAX_PATTERN_LEN + 1) })]).length,
  0,
);
check(
  'custom: rule count capped',
  CR.compileCustomRules(Array.from({ length: CR.MAX_CUSTOM_RULES + 5 }, (_, i) => srv({ rule_id: 'custom_' + i })))
    .length,
  CR.MAX_CUSTOM_RULES,
);
check('custom: unknown severity -> medium', CR.compileCustomRules([srv({ severity: 'urgent' })])[0].severity, 'medium');
check(
  'custom: missing name -> rule_id, description null -> ""',
  (([r]) => [r.name, r.description])(CR.compileCustomRules([srv({ name: null, description: null })])),
  ['custom_1a2b3c4d', ''],
);
check('custom: not an array -> []', CR.compileCustomRules(undefined), []);

const text = 'Please create customer KD-123456, ticket to follow.';
let f = scanText(text, cr).find(x => x.id === 'custom_1a2b3c4d');
check('custom: finding with rule_id', !!f, true);
check('custom: finding fields', f && [f.name, f.description, f.severity, f.custom, f.match], [
  'Customer number',
  'Internal customer number',
  'high',
  true,
  'KD-1****3456',
]);
check(
  'custom: repeated scan (lastIndex reset)',
  scanText(text, cr).some(x => x.id === 'custom_1a2b3c4d'),
  true,
);
check(
  'custom: no match',
  ids('Please create customer KD-12, ticket to follow.', cr).includes('custom_1a2b3c4d'),
  false,
);
check(
  'custom: gi case-insensitive',
  ids('please create customer kd-123456', CR.compileCustomRules([srv({ flags: 'gi' })])).includes('custom_1a2b3c4d'),
  true,
);
check(
  'custom: without i case-sensitive',
  ids('please create customer kd-123456', cr).includes('custom_1a2b3c4d'),
  false,
);

// Empty matches must not hang and don't count as findings
const zero = CR.compileCustomRules([
  srv({ rule_id: 'custom_zero', pattern: 'x*' }),
  srv({ rule_id: 'custom_empty', pattern: '(?:)' }),
  srv({ rule_id: 'custom_look', pattern: '(?=a)' }),
]);
check(
  'custom: only empty matches -> no finding',
  ids('abcabcabcabc nothing here', zero).filter(i => i.startsWith('custom_')),
  [],
);
check(
  'custom: empty matches skipped, later real match counts',
  ids('abcdefgh xxx', zero).includes('custom_zero'),
  true,
);

// Match limit per rule (validator is called at most MAX_MATCHES_PER_RULE times)
let calls = 0;
const capped = {
  pattern: /a/g,
  validator: () => {
    calls++;
    return false;
  },
};
CR.findRuleMatch(capped, 'a'.repeat(1000));
check('findRuleMatch: match limit', calls, CR.MAX_MATCHES_PER_RULE);

// scanText's size limit also applies to organization rules
check(
  'custom: match beyond MAX_SCAN_LEN ignored',
  ids('y'.repeat(MAX_SCAN_LEN) + ' KD-123456', cr).includes('custom_1a2b3c4d'),
  false,
);
check(
  'custom: match before MAX_SCAN_LEN detected',
  ids('KD-123456 ' + 'y'.repeat(MAX_SCAN_LEN), cr).includes('custom_1a2b3c4d'),
  true,
);

// setCustomRules() -> default for scanText()
setCustomRules([srv(), srv({ rule_id: 'custom_invalid', pattern: '[' })]);
check(
  'setCustomRules: active in default scan',
  scanText(text)
    .filter(x => x.custom)
    .map(x => x.id),
  ['custom_1a2b3c4d'],
);
setCustomRules(undefined);
check('setCustomRules(undefined): no organization rules', scanText(text).filter(x => x.custom).length, 0);

// ── User settings and policy (prefs.js) ───────────────────────────
// Every built-in rule has exactly one category; categories only name real rules
const catCounts = {};
for (const ids of Object.values(P.AP_CATEGORIES)) for (const id of ids) catCounts[id] = (catCounts[id] || 0) + 1;
check(
  'categories: every built-in rule in exactly one category',
  RULES.filter(r => catCounts[r.id] !== 1).map(r => r.id),
  [],
);
check(
  'categories: no unknown rule IDs',
  Object.keys(catCounts).filter(id => !RULES.some(r => r.id === id)),
  [],
);
check('categoryOf: organisation rule has none', P.categoryOf('custom_1a2b3c4d'), null);

check('normalizeSite: URL', P.normalizeSite(' https://User@Chat.Example.com:8443/x?y '), 'chat.example.com');
check('normalizeSite: wildcard', P.normalizeSite('*.Example.com'), '*.example.com');
check(
  'normalizeSite: garbage',
  [P.normalizeSite('not a host'), P.normalizeSite(''), P.normalizeSite('a..b')],
  ['', '', ''],
);
check(
  'normalizePrefs: unknown values dropped',
  P.normalizePrefs({
    sites: { 'Example.com': 0, 'x y': 0, 'b.com': -1 },
    off_categories: ['cloud', 'nope'],
    min_severity: 'x',
  }),
  { sites: { 'example.com': 0 }, off_categories: ['cloud'], min_severity: 'low' },
);
{
  // More site exceptions than allowed: the first AP_SITES_MAX in sorted order stay,
  // whatever order they were stored in
  const names = Array.from({ length: P.AP_SITES_MAX + 5 }, (_, i) => `s${String(i).padStart(3, '0')}.example`);
  const kept = P.normalizePrefs({ sites: Object.fromEntries([...names].reverse().map(n => [n, 0])) }).sites;
  check(
    'normalizePrefs: at most AP_SITES_MAX site exceptions, the first ones sorted',
    [P.AP_SITES_MAX, Object.keys(kept).length, Object.keys(kept).sort()[0], kept[names[P.AP_SITES_MAX]]],
    [200, 200, names[0], undefined],
  );
}

// Organisation rules known? Connected, only after a /config fetch from this server
check(
  'orgRulesKnown: standalone (no server) is known',
  P.orgRulesKnown({ serverUrl: '', apiKey: '', rulesFrom: undefined }),
  true,
);
check(
  'orgRulesKnown: connected, server rules never fetched -> unknown',
  P.orgRulesKnown({ serverUrl: 'https://pg.example', apiKey: 'pgk_x', rulesFrom: undefined }),
  false,
);
check(
  'orgRulesKnown: connected, fetched from this server (also an empty list) -> known',
  P.orgRulesKnown({ serverUrl: ' https://pg.example ', apiKey: 'pgk_x', rulesFrom: 'https://pg.example' }),
  true,
);
check(
  'orgRulesKnown: connected to another server than the rules came from -> unknown',
  P.orgRulesKnown({ serverUrl: 'https://new.example', apiKey: 'pgk_x', rulesFrom: 'https://pg.example' }),
  false,
);

const NOW = 1_800_000_000_000;
const free = { mode: 'standalone', enforce: false, allow_bypass: true };
const alwaysOff = { sites: { 'chat.example.com': 0 }, off_categories: [], min_severity: 'low' };
const hourOff = { sites: { '*.example.com': NOW + P.AP_HOUR_MS }, off_categories: [], min_severity: 'low' };
const decide = (o = {}) =>
  P.siteDecision({ orgMode: null, policy: free, prefs: P.defaultPrefs(), host: 'chat.example.com', now: NOW, ...o });

check('no settings: scan with warning', decide(), { scan: true, hard: false, applyPrefs: true });
const builtinOn = d => d.scan && d.builtin !== false;
check('always off: built-in rules off, organisation rules still scanned', decide({ prefs: alwaysOff }), {
  scan: true,
  builtin: false,
  hard: false,
  applyPrefs: true,
  reason: 'user_exception',
});
check('off for 1 h (wildcard): built-in rules off', builtinOn(decide({ prefs: hourOff })), false);
check(
  'off for 1 h, expired: built-in rules on',
  builtinOn(decide({ prefs: hourOff, now: NOW + P.AP_HOUR_MS + 1 })),
  true,
);
check(
  'exception for another site: built-in rules on',
  builtinOn(decide({ prefs: alwaysOff, host: 'other.example.org' })),
  true,
);
check('no host (opaque frame): exception not applied', builtinOn(decide({ prefs: alwaysOff, host: '' })), true);
// The organisation always wins
check(
  'always off never overrides a hard_block rule (policy or server)',
  decide({ prefs: alwaysOff, orgMode: 'hard_block' }),
  {
    scan: true,
    hard: true,
    applyPrefs: false,
  },
);
check('always off never overrides a warn rule of the organisation', decide({ prefs: alwaysOff, orgMode: 'warn' }), {
  scan: true,
  hard: false,
  applyPrefs: false,
});
check('enforce: exception ignored', decide({ prefs: alwaysOff, policy: { ...free, enforce: true } }), {
  scan: true,
  hard: false,
  applyPrefs: false,
});
check(
  'allow_bypass=false: exception ignored, hard',
  decide({ prefs: hourOff, policy: { ...free, allow_bypass: false } }),
  {
    scan: true,
    hard: true,
    applyPrefs: false,
  },
);
check('org allow rule: not scanned', decide({ orgMode: 'allow' }).scan, false);
// Before the policy and domain rules have loaded, local settings must not apply
check('org rules not loaded yet: exception not applied', decide({ prefs: alwaysOff, orgKnown: false }), {
  scan: true,
  hard: false,
  applyPrefs: false,
});
// "Off for 1 hour" cannot end more than an hour (plus 5 min clock skew) from now
const SKEW = 5 * 60 * 1000;
const hourAt = until => ({ sites: { 'chat.example.com': until }, off_categories: [], min_severity: 'low' });
check(
  'off for 1 h: end time within an hour plus skew is active',
  [
    P.siteException(hourAt(NOW + P.AP_HOUR_MS), 'chat.example.com', NOW) !== null,
    P.siteException(hourAt(NOW + P.AP_HOUR_MS + SKEW), 'chat.example.com', NOW) !== null,
  ],
  [true, true],
);
check(
  'off for 1 h: end time further ahead counts as expired',
  [
    P.siteException(hourAt(NOW + P.AP_HOUR_MS + SKEW + 1), 'chat.example.com', NOW),
    P.siteException(hourAt(NOW + 365 * 24 * P.AP_HOUR_MS), 'chat.example.com', NOW),
    decide({ prefs: hourAt(NOW + 10 * P.AP_HOUR_MS) }).scan,
  ],
  [null, null, true],
);
check(
  'siteExceptionActive',
  [
    P.siteExceptionActive(0, NOW),
    P.siteExceptionActive(NOW - 1, NOW),
    P.siteExceptionActive(NOW + 1, NOW),
    P.siteExceptionActive(NOW + 2 * P.AP_HOUR_MS, NOW),
  ],
  [true, false, true, false],
);
check(
  'prefsLocked',
  [P.prefsLocked(free), P.prefsLocked({ enforce: true }), P.prefsLocked({ allow_bypass: false })],
  [false, true, true],
);

// Popup switch off (paused): only the built-in rules pause, organisation rules stay
const builtin = (o = {}) => P.builtinRulesActive({ paused: true, orgMode: null, policy: free, orgKnown: true, ...o });
check(
  'not paused: built-in rules active with any domain rule',
  [null, 'warn', 'hard_block'].map(orgMode => builtin({ paused: false, orgMode })),
  [true, true, true],
);
check('paused, no domain rule: built-in rules off', builtin(), false);
check('paused, org warn domain: built-in rules active', builtin({ orgMode: 'warn' }), true);
check('paused, org hard_block domain: built-in rules active', builtin({ orgMode: 'hard_block' }), true);
check(
  'paused, but locked by enforce or allow_bypass=false: built-in rules active',
  [builtin({ policy: { ...free, enforce: true } }), builtin({ policy: { ...free, allow_bypass: false } })],
  [true, true],
);
check('paused, organisation values not known yet: built-in rules active', builtin({ orgKnown: false }), true);
// What a paste finds while paused: organisation rules only, unless the site has a hard_block rule
setCustomRules([{ rule_id: 'org_project', name: 'Project code', pattern: 'PRJ-\\d{6}', severity: 'high' }]);
const pausedScan = o => {
  const d = decide(o);
  const ids = scanText('AKIAIOSFODNN7EXAMPLE PRJ-123456', undefined, { builtin: builtin(o) }).map(f => f.id);
  return { hard: d.hard, ids };
};
check('paused scan without a domain rule: org rule found, built-in rule not', pausedScan({}), {
  hard: false,
  ids: ['org_project'],
});
check('paused scan on a warn domain: all rules, no hard block', pausedScan({ orgMode: 'warn' }), {
  hard: false,
  ids: ['aws_access_key', 'org_project'],
});
check('paused scan on a hard_block domain: all rules, hard block', pausedScan({ orgMode: 'hard_block' }), {
  hard: true,
  ids: ['aws_access_key', 'org_project'],
});
check(
  'paused scan, allow_bypass=false: all rules, hard block',
  pausedScan({ policy: { ...free, allow_bypass: false } }),
  {
    hard: true,
    ids: ['aws_access_key', 'org_project'],
  },
);
setCustomRules([]);
check(
  'orgRulesPresent: org custom rule or warn/hard_block domain rule',
  [
    P.orgRulesPresent({ customRules: [], domainRules: [] }),
    P.orgRulesPresent({ customRules: undefined, domainRules: [{ pattern: 'a.example', mode: 'warn' }] }),
    P.orgRulesPresent({ customRules: [{ rule_id: 'x', pattern: 'x\\d' }], domainRules: [] }),
    P.orgRulesPresent({ customRules: [], domainRules: [{ pattern: '*.a.example', mode: 'hard_block' }] }),
    P.orgRulesPresent({ customRules: [{ rule_id: '', pattern: 'x' }, null], domainRules: [{ mode: 'hard_block' }] }),
    P.orgRulesPresent({ customRules: [], domainRules: [{ pattern: 'a.example', mode: 'allow' }] }),
  ],
  [false, true, true, true, false, false],
);
check(
  'orgRulesPresent: custom rules count as compiled (invalid pattern, too long ID, duplicate)',
  [
    P.orgRulesPresent({ customRules: [{ rule_id: 'x', pattern: '(' }], domainRules: [] }),
    P.orgRulesPresent({ customRules: [{ rule_id: 'x'.repeat(65), pattern: 'x' }], domainRules: [] }),
    P.orgRulesPresent({
      customRules: [
        { rule_id: 'x', pattern: '(' },
        { rule_id: 'y', pattern: 'y' },
      ],
      domainRules: [],
    }),
  ],
  [false, false, true],
);
check(
  'popupStatus: paused only once the organisation values are known',
  [
    P.popupStatus({ enabled: true, policy: null, orgRules: false }),
    P.popupStatus({ enabled: false, policy: null, orgRules: false }),
    P.popupStatus({ enabled: false, policy: { mode: 'paired', org_rules_known: false }, orgRules: true }),
    P.popupStatus({ enabled: false, policy: { mode: 'standalone', org_rules_known: true }, orgRules: false }),
    P.popupStatus({ enabled: false, policy: { mode: 'paired', org_rules_known: true }, orgRules: true }),
    P.popupStatus({ enabled: false, policy: { mode: 'managed', allow_bypass: false }, orgRules: false }),
    P.popupStatus({
      enabled: false,
      policy: { mode: 'managed', enforce: true, org_rules_known: false },
      orgRules: true,
    }),
  ],
  ['active', 'active', 'active', 'paused', 'paused_org', 'active', 'active'],
);

const F = [
  { id: 'aws_access_key', severity: 'critical' },
  { id: 'github_token', severity: 'critical' },
  { id: 'iban', severity: 'high' },
  { id: 'de_phone', severity: 'medium' },
  { id: 'custom_1a2b3c4d', severity: 'low', custom: true, name: 'Customer number' },
];
const fids = prefs => P.filterFindings(F, { ...P.defaultPrefs(), ...prefs }).map(f => f.id);
check(
  'filter: defaults keep all',
  fids({}),
  F.map(f => f.id),
);
check('filter: cloud off', fids({ off_categories: ['cloud'] }), [
  'github_token',
  'iban',
  'de_phone',
  'custom_1a2b3c4d',
]);
check('filter: from high', fids({ min_severity: 'high' }), [
  'aws_access_key',
  'github_token',
  'iban',
  'custom_1a2b3c4d',
]);
check('filter: critical only, organisation rule stays', fids({ min_severity: 'critical' }), [
  'aws_access_key',
  'github_token',
  'custom_1a2b3c4d',
]);

// Organisation rules may reuse any rule ID: never filtered by local settings
check(
  'filter: organisation rule with a built-in ID stays',
  P.filterFindings([{ id: 'iban', severity: 'low', custom: true }], {
    ...P.defaultPrefs(),
    off_categories: ['payment'],
    min_severity: 'critical',
  }).map(f => f.id),
  ['iban'],
);

// History: rule IDs, severity, host, action, time – never text or match
const entry = P.historyEntry({
  ts: NOW,
  host: 'chat.example.com',
  action: 'blocked',
  findings: [
    { id: 'aws_access_key', severity: 'critical', match: 'AKIA****MPLE', description: 'x' },
    { id: 'custom_1a2b3c4d', severity: 'low', custom: true, name: 'Customer number', match: 'KD-1****3456' },
  ],
});
check('history entry: no content', entry, {
  ts: NOW,
  host: 'chat.example.com',
  action: 'blocked',
  rules: [
    { id: 'aws_access_key', severity: 'critical' },
    { id: 'custom_1a2b3c4d', severity: 'low', name: 'Customer number' },
  ],
});
// Entries from content scripts are validated before they are stored
const san = (o, now = NOW) =>
  P.sanitizeHistoryEntry(
    { ts: NOW - 1000, host: 'chat.example.com', action: 'blocked', rules: [{ id: 'iban', severity: 'high' }], ...o },
    now,
  );
check('sanitize: valid entry kept', san({}), {
  ts: NOW - 1000,
  host: 'chat.example.com',
  action: 'blocked',
  rules: [{ id: 'iban', severity: 'high' }],
});
check(
  'sanitize: unknown action rejected',
  [san({ action: 'deleted' }), san({ action: undefined }), P.sanitizeHistoryEntry(null, NOW)],
  [null, null, null],
);
check(
  'sanitize: rules without a string ID or a known severity dropped',
  san({
    rules: [
      { id: 'iban', severity: 'extreme' },
      { id: 42, severity: 'high' },
      { severity: 'high' },
      null,
      { id: 'x'.repeat(65), severity: 'low' },
      { id: 'custom_1', severity: 'low', name: 'Customer number' },
    ],
  }).rules,
  [{ id: 'custom_1', severity: 'low', name: 'Customer number' }],
);
check('sanitize: no valid rule left -> rejected', san({ rules: [{ id: 'iban', severity: 'x' }] }), null);
check(
  'sanitize: time clamped to [0, now]',
  [san({ ts: NOW + 1e9 }).ts, san({ ts: -5 }).ts, san({ ts: 'soon' }).ts],
  [NOW, 0, NOW],
);
check(
  'sanitize: host must be a short string',
  [san({ host: { a: 1 } }).host, san({ host: 'a'.repeat(254) }).host, san({ host: 'a.example' }).host],
  ['', '', 'a.example'],
);

let hist = [];
for (let i = 0; i < 60; i++) hist = P.addToHistory(hist, { ts: i });
check('history keeps the last 50, newest first', [hist.length, hist[0].ts, hist[49].ts], [50, 59, 10]);

// ── Compatibility with 0.2 (product name Pastegate) ───────────────
// Fake chrome.storage area with the promise API; ops records every set/remove.
function fakeArea(initial = {}, ops = []) {
  const data = structuredClone(initial);
  return {
    data,
    ops,
    async get(keys) {
      const out = {};
      for (const k of keys) if (k in data) out[k] = structuredClone(data[k]);
      return out;
    },
    async set(items) {
      ops.push(['set', Object.keys(items)]);
      Object.assign(data, structuredClone(items));
    },
    async remove(keys) {
      ops.push(['remove', keys]);
      for (const k of keys) delete data[k];
    },
  };
}

const oldPrefs = { sites: { 'chat.example.com': 0 }, off_categories: ['payment'], min_severity: 'high' };
const oldHistory = [{ ts: 1, host: 'a.example', action: 'blocked', rules: [{ id: 'iban', severity: 'high' }] }];
const oldPolicy = { mode: 'managed', enforce: true, allow_bypass: false, org_rules_known: true };

check(
  'new storage key names',
  [P.AP_PREFS_KEY, P.AP_HISTORY_KEY, P.AP_POLICY_KEY],
  ['ap_prefs', 'ap_history', 'ap_policy'],
);
check('withLegacyKeys adds the old names', P.withLegacyKeys(['enabled', 'ap_prefs', 'ap_policy']), [
  'enabled',
  'ap_prefs',
  'ap_policy',
  'pg_prefs',
  'pg_policy',
]);
check(
  'storedValue: new key wins, old key only while the new one is missing',
  [
    P.storedValue({ ap_prefs: 'new', pg_prefs: 'old' }, 'ap_prefs'),
    P.storedValue({ pg_prefs: 'old' }, 'ap_prefs'),
    P.storedValue({ ap_prefs: null, pg_prefs: 'old' }, 'ap_prefs'),
    P.storedValue({ ap_history: [], pg_history: ['old'] }, 'ap_history'),
    P.storedValue({}, 'ap_policy'),
    P.storedValue({ other: 1 }, 'other'),
  ],
  ['new', 'old', 'old', [], undefined, 1],
);

// config.js: ANTIPASTAR_CONFIG, else PASTEGATE_CONFIG (builds from before the rename)
check('buildConfig: none', P.buildConfig(), null);
globalThis.PASTEGATE_CONFIG = { server_url: 'https://old.example', lang: 'de' };
check('buildConfig: old PASTEGATE_CONFIG is read', P.buildConfig(), { server_url: 'https://old.example', lang: 'de' });
globalThis.ANTIPASTAR_CONFIG = { server_url: 'https://new.example' };
check('buildConfig: ANTIPASTAR_CONFIG wins', P.buildConfig(), { server_url: 'https://new.example' });
delete globalThis.PASTEGATE_CONFIG;
check('buildConfig: ANTIPASTAR_CONFIG alone', P.buildConfig(), { server_url: 'https://new.example' });
delete globalThis.ANTIPASTAR_CONFIG;

// Managed policy keys are rolled out by GPO/Intune: they must never change.
const schema = JSON.parse(
  require('fs').readFileSync(require('path').join(__dirname, '../policy/managed_schema.json'), 'utf8'),
);
check('managed policy keys unchanged', Object.keys(schema.properties), [
  'server_url',
  'api_key',
  'lang',
  'user_identity',
  'enforce',
  'allow_bypass',
  'report_identity',
  'domain_rules',
  'custom_rules',
]);

async function compatTests() {
  // Update in place from 0.2: everything is moved, nothing lost
  const ops = [];
  const sync = fakeArea({ pg_prefs: oldPrefs, enabled: false }, ops);
  const local = fakeArea({ pg_history: oldHistory, pg_policy: oldPolicy, device_id: 'd1' }, ops);
  await P.migrateLegacyStorage({ sync, local });
  check('migration: prefs copied, old sync key kept', [sync.data.ap_prefs, sync.data.pg_prefs], [oldPrefs, oldPrefs]);
  check(
    'migration: history and policy moved, old local keys removed',
    [local.data.ap_history, local.data.ap_policy, 'pg_history' in local.data, 'pg_policy' in local.data],
    [oldHistory, oldPolicy, false, false],
  );
  check('migration: other keys untouched', [sync.data.enabled, local.data.device_id], [false, 'd1']);
  check(
    'migration: old local keys removed only after the copy',
    ops.filter(o => o[1].some(k => k.endsWith('_history') || k.endsWith('_policy'))),
    [
      ['set', ['ap_history', 'ap_policy']],
      ['remove', ['pg_history', 'pg_policy']],
    ],
  );

  // Second run (next service worker start): no change, no write
  const before = JSON.stringify([sync.data, local.data]);
  ops.length = 0;
  await P.migrateLegacyStorage({ sync, local });
  check('migration: second run changes nothing', [JSON.stringify([sync.data, local.data]) === before, ops], [true, []]);

  // A new value is never overwritten by the old one
  const sync2 = fakeArea({ pg_prefs: oldPrefs, ap_prefs: { sites: {} } });
  const local2 = fakeArea({ pg_history: oldHistory, ap_history: [] });
  await P.migrateLegacyStorage({ sync: sync2, local: local2 });
  check(
    'migration: existing new keys win, old local key still removed',
    [sync2.data.ap_prefs, local2.data.ap_history, 'pg_history' in local2.data, sync2.data.pg_prefs],
    [{ sites: {} }, [], false, oldPrefs],
  );

  // Fresh install: nothing to do
  const sync3 = fakeArea();
  const local3 = fakeArea();
  await P.migrateLegacyStorage({ sync: sync3, local: local3 });
  check('migration: fresh install writes nothing', [sync3.ops, local3.ops, sync3.data, local3.data], [[], [], {}, {}]);

  // A failing write (e.g. quota) keeps the old keys for the next attempt
  const local4 = fakeArea({ pg_history: oldHistory });
  local4.set = async () => {
    throw new Error('QUOTA_BYTES quota exceeded');
  };
  let failed = false;
  try {
    await P.migrateLegacyStorage({ sync: fakeArea(), local: local4 });
  } catch {
    failed = true;
  }
  check('migration: failed copy keeps the old key', [failed, local4.data.pg_history], [true, oldHistory]);
}

// ── Result ────────────────────────────────────────────────────────
compatTests().then(
  () => {
    console.log(`\n${pass} passed, ${fail} failed`);
    process.exit(fail === 0 ? 0 : 1);
  },
  e => {
    console.error(e);
    process.exit(1);
  },
);
