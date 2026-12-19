// End-to-end test in real Chromium with the extension loaded:
// the overlay appears, "Paste anyway" pastes, "Block" does not,
// and the next paste is detected again afterwards.
//
//   cd extension/tests/e2e && npm ci && npx playwright install chromium && npm test

import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { build } from 'esbuild';
import { chromium } from 'playwright';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const EXT_SRC = path.resolve(HERE, '../..');
const TESTS_DIR = path.resolve(HERE, '..');
const SECRET = 'AKIAIOSFODNN7EXAMPLE';
// The shipped translations (locales/*.js register themselves on globalThis.AP_LOCALES)
{
  const require = createRequire(import.meta.url);
  for (const f of fs.readdirSync(path.join(EXT_SRC, 'locales'))) require(path.join(EXT_SRC, 'locales', f));
}
const LOCALES = globalThis.AP_LOCALES;
const FIELDS = [
  'ed-input',
  'ed-textarea',
  'ed-ce',
  'ed-pm',
  'ed-lex',
  'ed-slate',
  'ed-cm',
  'ed-monaco',
  'ed-quill',
  'ed-draft',
];

let passed = 0,
  failed = 0;
function check(name, ok, detail = '') {
  if (ok) {
    passed++;
    console.log(`  ok   ${name}`);
  } else {
    failed++;
    console.log(`  FAIL ${name} ${detail}`);
  }
}

// Copy the extension without tests/ into a temp directory (like the builder)
const extDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-ext-'));
fs.cpSync(EXT_SRC, extDir, { recursive: true, filter: src => !src.startsWith(TESTS_DIR) });
// Shorter window for the clipboard fallback in the test copy only, so its expiry
// can be tested without a long wait. The shipped extension keeps its value.
const RELEASE_MS = 5000;
{
  const file = path.join(extDir, 'content.js');
  const src = fs.readFileSync(file, 'utf8');
  const patched = src.replace(/const RELEASE_MS = \d+;/, `const RELEASE_MS = ${RELEASE_MS};`);
  if (patched === src) throw new Error('content.js: RELEASE_MS not found');
  fs.writeFileSync(file, patched);
}

const pmBundle = (
  await build({
    entryPoints: [path.join(HERE, 'prosemirror-entry.js')],
    bundle: true,
    write: false,
    logLevel: 'silent',
  })
).outputFiles[0].text;

// Mock of the Antipastar server (/config and event ingest) for the reporting tests
let serverConfig = { domain_rules: [], custom_rules: [] };
const receivedEvents = [];

const server = http.createServer((req, res) => {
  if (req.url === '/api/v1/config') {
    res.setHeader('Content-Type', 'application/json');
    return res.end(JSON.stringify(serverConfig));
  }
  if (req.url === '/api/v1/events/batch' && req.method === 'POST') {
    let body = '';
    req.on('data', c => (body += c));
    req.on('end', () => {
      try {
        receivedEvents.push(...(JSON.parse(body).events || []));
      } catch {
        /* malformed: not counted */
      }
      res.statusCode = 202;
      res.end('{}');
    });
    return;
  }
  if (req.url === '/harness.html') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    return res.end(fs.readFileSync(path.join(TESTS_DIR, 'editor-harness.html')));
  }
  if (req.url === '/iframe.html') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    return res.end(
      `<!doctype html><iframe id="fr" srcdoc="<textarea id='inner'></textarea>" style="width:400px;height:120px"></iframe>`,
    );
  }
  if (req.url === '/sandbox.html') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    return res.end(
      `<!doctype html><iframe id="sb" sandbox="allow-scripts" srcdoc="<textarea id='inner'></textarea>" style="width:400px;height:120px"></iframe>`,
    );
  }
  if (req.url === '/shadow.html') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    return res.end(`<!doctype html><x-field id="wc"></x-field><script>
      customElements.define('x-field', class extends HTMLElement {
        constructor() { super(); this.attachShadow({ mode: 'open' }).innerHTML = '<input id="in" style="width:300px">'; }
      });</script>`);
  }
  if (req.url === '/shadow-editor.html') {
    // Editors in a shadow root that ignore execCommand('insertText') (input is
    // reverted to their own model) and take text only from a paste event:
    // se-inner listens inside the shadow root, se-host on its host element,
    // se-none ignores pastes too (forces the clipboard fallback).
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    return res.end(`<!doctype html>
      <x-ed id="se-inner"></x-ed><x-ed id="se-host" data-listen="host"></x-ed><x-ed id="se-none" data-listen="none"></x-ed>
      <script>
      customElements.define('x-ed', class extends HTMLElement {
        constructor() {
          super();
          const ed = document.createElement('div');
          ed.id = 'ed';
          ed.contentEditable = 'true';
          ed.style.cssText = 'width:300px;min-height:24px;border:1px solid #888';
          this.attachShadow({ mode: 'open' }).appendChild(ed);
          let model = '';
          const render = () => (ed.textContent = model);
          ed.addEventListener('beforeinput', e => e.preventDefault());
          ed.addEventListener('input', render);
          const mode = this.dataset.listen;
          (mode === 'host' ? this : ed).addEventListener('paste', e => {
            e.preventDefault();
            if (mode === 'none') return;
            model += e.clipboardData.getData('text/plain');
            render();
          });
        }
      });</script>`);
  }
  if (req.url === '/prosemirror.html') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    return res.end(`<!doctype html><div id="pm" style="min-height:60px"></div><script>${pmBundle}</script>`);
  }
  res.statusCode = 404;
  res.end();
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}`;

const ctx = await chromium.launchPersistentContext('', {
  headless: false,
  // Optional: use a locally installed Chromium instead of the Playwright download
  executablePath: process.env.CHROMIUM_PATH || undefined,
  // The back/forward cache stays on: the clipboard fallback must end when a page is left
  ignoreDefaultArgs: ['--disable-back-forward-cache'],
  args: [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`, '--headless=new', '--lang=en-US'],
  // Without an org language the extension follows the browser language: keep it English
  env: { ...process.env, LANGUAGE: 'en_US', LANG: 'en_US.UTF-8' },
  permissions: ['clipboard-read', 'clipboard-write'],
});

try {
  // The first install opens the onboarding tab; wait for it before any test opens a page
  const isOnboarding = p => p.url().endsWith('/onboarding/onboarding.html');
  for (let i = 0; i < 50 && !ctx.pages().some(isOnboarding); i++) await new Promise(r => setTimeout(r, 100));
  await new Promise(r => setTimeout(r, 500));
  const onboardingAtInstall = ctx.pages().filter(isOnboarding);
  const page = await ctx.newPage();
  await page.bringToFront();

  // The overlay lives in a closed shadow root: page scripts and selectors cannot
  // reach its buttons. Tests drive it by keyboard like a user would:
  // focus starts on "Block", Tab moves to "Paste anyway", Enter activates.
  const OVERLAY = 'antipastar-overlay';
  const overlayShown = async () => {
    try {
      await page.waitForSelector(OVERLAY, { timeout: 3000, state: 'attached' });
      return true;
    } catch {
      return false;
    }
  };
  const paste = async (selector, text, { click = true } = {}) => {
    if (click) await page.click(selector);
    await page.evaluate(t => navigator.clipboard.writeText(t), text);
    await page.keyboard.press('Control+V');
    return overlayShown();
  };
  const pasteAnyway = async () => {
    await page.keyboard.press('Tab');
    await page.keyboard.press('Enter');
    await page.waitForTimeout(600);
  };
  const block = async () => {
    await page.keyboard.press('Enter');
    await page.waitForTimeout(300);
  };
  const valueOf = sel => page.locator(sel).evaluate(e => ('value' in e ? e.value : e.innerText) || '');

  console.log('Editor-Harness');
  await page.goto(`${base}/harness.html`);
  await page.waitForTimeout(800);
  for (const id of FIELDS) {
    const sel = '#' + id;
    const shown = await paste(sel, `a ${SECRET} b`);
    if (shown) await pasteAnyway();
    const value = await valueOf(sel);
    check(`${id}: overlay + paste anyway`, shown && value.includes(SECRET), `(value="${value}")`);
  }

  console.log('Block / re-detection');
  await page.reload();
  await page.waitForTimeout(800);
  await paste('#ed-textarea', SECRET);
  await block();
  check('Block pastes nothing', (await valueOf('#ed-textarea')) === '');
  await paste('#ed-textarea', SECRET);
  await pasteAnyway();
  const again = await paste('#ed-textarea', 'ghp_' + 'a'.repeat(36));
  if (again) await block();
  check('Next paste after bypass is detected again', again);
  await page.waitForTimeout(300);
  check('Harmless text without overlay', !(await paste('#ed-textarea', ' hallo')));

  console.log('Overlay isolation');
  await paste('#ed-textarea', SECRET);
  const reachable = await page.evaluate(() => {
    const h = document.querySelector('antipastar-overlay');
    return !!(h && (h.shadowRoot || document.querySelector('button')));
  });
  check('Page cannot reach the overlay buttons', !reachable);
  await block();
  check('Overlay closed after Block', (await page.$('antipastar-overlay')) === null);

  console.log('Iframe');
  await page.goto(`${base}/iframe.html`);
  await page.waitForTimeout(800);
  const frame = page.frameLocator('#fr');
  await frame.locator('#inner').click();
  await page.evaluate(t => navigator.clipboard.writeText(t), SECRET);
  await page.keyboard.press('Control+V');
  let frameShown = false;
  for (const f of page.frames()) {
    try {
      await f.waitForSelector('antipastar-overlay', { timeout: 1500, state: 'attached' });
      frameShown = true;
      break;
    } catch {
      /* next */
    }
  }
  check('Paste inside an iframe is detected', frameShown);
  if (frameShown) await block();
  check('Iframe field stays empty after Block', (await frame.locator('#inner').inputValue()) === '');

  // A hard_block rule for the page also applies in its srcdoc iframe (no own hostname)
  let [sw0] = ctx.serviceWorkers();
  if (!sw0) sw0 = await ctx.waitForEvent('serviceworker');
  await sw0.evaluate(async () =>
    chrome.storage.local.set({
      domain_rules: [{ pattern: '127.0.0.1', mode: 'hard_block' }],
      server_url: 'http://127.0.0.1:9',
      api_key: 'pgk_test',
      report_queue: [],
    }),
  );
  await page.reload();
  await page.waitForTimeout(800);
  await frame.locator('#inner').click();
  await page.evaluate(t => navigator.clipboard.writeText(t), SECRET);
  await page.keyboard.press('Control+V');
  await page.waitForTimeout(800);
  await pasteAnyway(); // without a bypass button this can only block
  await page.waitForTimeout(400);
  const hq = await sw0.evaluate(async () => (await chrome.storage.local.get('report_queue')).report_queue || []);
  check(
    'Hard-block rule of the page applies in its iframe',
    (await frame.locator('#inner').inputValue()) === '' &&
      hq.length === 1 &&
      hq[0].action === 'blocked_hard' &&
      hq[0].host === '127.0.0.1',
    `(queue=${JSON.stringify(hq.map(e => [e.action, e.host]))})`,
  );

  // An allow rule of the page is not inherited by an opaque (sandboxed) frame
  await sw0.evaluate(async () =>
    chrome.storage.local.set({
      domain_rules: [{ pattern: '127.0.0.1', mode: 'allow' }],
      report_queue: [],
    }),
  );
  await page.goto(`${base}/sandbox.html`);
  await page.waitForTimeout(800);
  const sb = page.frameLocator('#sb');
  await sb.locator('#inner').click();
  await page.evaluate(t => navigator.clipboard.writeText(t), SECRET);
  await page.keyboard.press('Control+V');
  let sbShown = false;
  for (const f of page.frames()) {
    try {
      await f.waitForSelector('antipastar-overlay', { timeout: 1500, state: 'attached' });
      sbShown = true;
      break;
    } catch {
      /* next */
    }
  }
  if (sbShown) await block();
  check(
    'Allow rule is not inherited by a sandboxed frame',
    sbShown && (await sb.locator('#inner').inputValue()) === '',
  );
  await sw0.evaluate(async () =>
    chrome.storage.local.set({ domain_rules: [], server_url: '', api_key: '', report_queue: [] }),
  );

  // A local "always off" exception of the page is not inherited by an opaque frame either
  await sw0.evaluate(async () =>
    chrome.storage.sync.set({ ap_prefs: { sites: { '127.0.0.1': 0 }, off_categories: [], min_severity: 'low' } }),
  );
  await page.reload();
  await page.waitForTimeout(800);
  await sb.locator('#inner').click();
  await page.evaluate(t => navigator.clipboard.writeText(t), SECRET);
  await page.keyboard.press('Control+V');
  let sbExcShown = false;
  for (const f of page.frames()) {
    try {
      await f.waitForSelector('antipastar-overlay', { timeout: 1500, state: 'attached' });
      sbExcShown = true;
      break;
    } catch {
      /* next */
    }
  }
  if (sbExcShown) await block();
  check('Local exception is not inherited by a sandboxed frame', sbExcShown);
  await sw0.evaluate(async () =>
    chrome.storage.sync.set({ ap_prefs: { sites: {}, off_categories: [], min_severity: 'low' } }),
  );

  console.log('Shadow DOM input');
  await page.goto(`${base}/shadow.html`);
  await page.waitForTimeout(800);
  const shadowShown = await paste('#wc >> #in', `x ${SECRET}`);
  if (shadowShown) await pasteAnyway();
  check(
    'Paste anyway lands in the input inside the shadow root',
    shadowShown && (await page.locator('#wc >> #in').inputValue()).includes(SECRET),
  );

  console.log('Shadow DOM editor that only takes pastes');
  await page.goto(`${base}/shadow-editor.html`);
  await page.waitForTimeout(800);
  for (const id of ['se-inner', 'se-host']) {
    const sel = `#${id} >> #ed`;
    const shown = await paste(sel, `x ${SECRET}`);
    if (shown) await pasteAnyway();
    const text = await page.locator(sel).innerText();
    check(`${id}: Paste anyway inserts through a synthetic paste`, shown && text.includes(SECRET), `(text="${text}")`);
    const again = await paste(sel, 'ghp_' + 'a'.repeat(36));
    if (again) await block();
    check(`${id}: the next real paste is warned again`, again);
  }
  // Clipboard fallback: only the released text passes once without a warning
  const none = '#se-none >> #ed';
  const released = `y ${SECRET}`;
  const noneShown = await paste(none, released);
  if (noneShown) await pasteAnyway();
  // Other pastes in the window are handled as usual and leave the release in place
  const otherKey = await paste(none, 'ghp_' + 'b'.repeat(36));
  if (otherKey) await block();
  check('Clipboard fallback: another key in the window is still warned', noneShown && otherKey);
  await page.evaluate(t => navigator.clipboard.writeText(t), 'just some harmless words');
  await page.keyboard.press('Control+V');
  await page.waitForTimeout(300);
  check('Clipboard fallback: a harmless paste in between shows nothing', (await page.$(OVERLAY)) === null);
  check('Clipboard fallback: the released text pastes without a warning', !(await paste(none, released)));
  check('Clipboard fallback: it passes only once', await paste(none, released));
  await block();
  // Released with \n, pasted back with \r\n (as from a Windows clipboard): passes once
  const multi = `first line\n${SECRET}\nlast line`;
  const multiShown = await paste(none, multi);
  if (multiShown) await pasteAnyway();
  await page.evaluate(t => navigator.clipboard.writeText(t), multi.replace(/\n/g, '\r\n'));
  const crlf = await page.evaluate(() => navigator.clipboard.readText());
  check('Clipboard fallback: test clipboard holds \\r\\n line endings', crlf.includes('\r\n'));
  await page.keyboard.press('Control+V');
  check('Clipboard fallback: multi-line text with \\r\\n passes', multiShown && !(await overlayShown()));
  check('Clipboard fallback: multi-line text passes only once', await paste(none, multi.replace(/\n/g, '\r\n')));
  await block();
  // After the window the released text is warned again
  const late = `z ${SECRET}`;
  if (await paste(none, late)) await pasteAnyway();
  await page.waitForTimeout(RELEASE_MS + 500);
  check('Clipboard fallback: after the window the released text is warned', await paste(none, late));
  await block();
  // Leaving the page ends the window, also when it comes back from the back/forward cache
  // Pending storage writes reach a cached page and evict it, so the page settles
  // first; the cache can still drop a page, which is retried.
  const left = `w ${SECRET}`;
  let restored = false;
  for (let attempt = 0; attempt < 3 && !restored; attempt++) {
    if (await paste(none, left)) await pasteAnyway();
    await page.waitForTimeout(1000);
    await page.evaluate(() => {
      window.__restored = false;
      window.addEventListener('pageshow', e => (window.__restored = e.persisted));
    });
    await page.goto(`${base}/iframe.html`);
    await page.goBack({ waitUntil: 'commit' }); // a restore from the cache fires no load event
    await page.waitForTimeout(300);
    restored = await page.evaluate(() => window.__restored === true);
    if (!restored) await page.waitForTimeout(800); // loaded afresh: let the content script start
  }
  check('Back/forward cache: the page was restored from it', restored);
  check('Clipboard fallback: after leaving the page the released text is warned', await paste(none, left));
  await block();

  console.log('Reporting');
  let [sw] = ctx.serviceWorkers();
  if (!sw) sw = await ctx.waitForEvent('serviceworker');
  const queue = () => sw.evaluate(async () => (await chrome.storage.local.get('report_queue')).report_queue || []);
  await page.goto(`${base}/harness.html`);
  await page.waitForTimeout(800);
  await paste('#ed-textarea', SECRET);
  await block();
  check('Standalone: nothing is queued', (await queue()).length === 0);

  // Connected to an unreachable server: events stay queued, one per incident
  await sw.evaluate(async () =>
    chrome.storage.local.set({
      server_url: 'http://127.0.0.1:9',
      api_key: 'pgk_test',
      report_queue: [],
    }),
  );
  await paste('#ed-textarea', SECRET);
  await pasteAnyway();
  await page.waitForTimeout(400);
  const q = await queue();
  check('Connected: exactly one event per incident', q.length === 1, `(queue=${JSON.stringify(q.map(e => e.action))})`);
  check(
    'Event says "allowed" and has an event_id',
    q[0]?.action === 'allowed' && /^[0-9a-f-]{36}$/.test(q[0]?.event_id || ''),
  );
  await sw.evaluate(async () => chrome.storage.local.set({ server_url: '', api_key: '', report_queue: [] }));

  console.log('Identity');
  const identityMode = () => sw.evaluate(async () => (await getIdentitySetting()).mode);
  check('No identity by default', (await identityMode()) === 'off');
  await sw.evaluate(() => {
    globalThis.ANTIPASTAR_CONFIG = { report_identity: true };
  });
  check('Dashboard build with report_identity asks for the profile e-mail', (await identityMode()) === 'profile');
  // config.js of a build from before the rename (PASTEGATE_CONFIG); the new name wins
  await sw.evaluate(() => {
    delete globalThis.ANTIPASTAR_CONFIG;
    globalThis.PASTEGATE_CONFIG = { report_identity: true };
  });
  check('Old dashboard build (PASTEGATE_CONFIG) is still read', (await identityMode()) === 'profile');
  await sw.evaluate(() => {
    globalThis.ANTIPASTAR_CONFIG = { report_identity: false };
  });
  check('ANTIPASTAR_CONFIG wins over PASTEGATE_CONFIG', (await identityMode()) === 'off');
  await sw.evaluate(() => {
    delete globalThis.ANTIPASTAR_CONFIG;
    delete globalThis.PASTEGATE_CONFIG;
  });

  console.log('Storage keys from before the rename');
  {
    const saved = await sw.evaluate(async () => ({
      local: await chrome.storage.local.get(['ap_policy', 'ap_history']),
      sync: await chrome.storage.sync.get('ap_prefs'),
    }));
    const oldPrefs = { sites: { 'old.example': 0 }, off_categories: ['personal'], min_severity: 'high' };
    const oldPolicy = saved.local.ap_policy || { mode: 'standalone', enforce: false, allow_bypass: true };
    const oldHistory = [
      { ts: 1, host: 'old.example', action: 'blocked', rules: [{ id: 'jwt_token', severity: 'high' }] },
    ];
    const migrated = await sw.evaluate(
      async ({ oldPrefs, oldHistory, oldPolicy }) => {
        await chrome.storage.local.remove(['ap_policy', 'ap_history']);
        await chrome.storage.sync.remove('ap_prefs');
        await chrome.storage.local.set({ pg_policy: oldPolicy, pg_history: oldHistory });
        await chrome.storage.sync.set({ pg_prefs: oldPrefs });
        await migrateLegacyStorage({ sync: chrome.storage.sync, local: chrome.storage.local });
        return {
          local: await chrome.storage.local.get(['ap_policy', 'ap_history', 'pg_policy', 'pg_history']),
          sync: await chrome.storage.sync.get(['ap_prefs', 'pg_prefs']),
        };
      },
      { oldPrefs, oldHistory, oldPolicy },
    );
    // chrome.storage returns object keys sorted: compare independent of key order
    const canon = v =>
      JSON.stringify(v, (k, x) =>
        x && typeof x === 'object' && !Array.isArray(x)
          ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1)))
          : x,
      );
    const same = (a, b) => a !== undefined && canon(a) === canon(b);
    check(
      'Old storage keys are moved, the old sync key stays',
      same(migrated.sync.ap_prefs, oldPrefs) &&
        same(migrated.sync.pg_prefs, oldPrefs) &&
        same(migrated.local.ap_history, oldHistory) &&
        same(migrated.local.ap_policy, oldPolicy) &&
        !('pg_policy' in migrated.local) &&
        !('pg_history' in migrated.local),
      JSON.stringify(migrated),
    );
    await sw.evaluate(async saved => {
      await chrome.storage.sync.remove(['pg_prefs', 'ap_prefs']);
      if (saved.sync.ap_prefs) await chrome.storage.sync.set({ ap_prefs: saved.sync.ap_prefs });
      if (saved.local.ap_policy) await chrome.storage.local.set({ ap_policy: saved.local.ap_policy });
      else await chrome.storage.local.remove('ap_policy');
      await chrome.storage.local.set({ ap_history: saved.local.ap_history || [] });
    }, saved);
  }
  const extId = new URL(sw.url()).host;
  const popup = await ctx.newPage();
  const policyBefore = await sw.evaluate(async () => (await chrome.storage.local.get('ap_policy')).ap_policy);
  await sw.evaluate(async () =>
    chrome.storage.local.set({
      ap_policy: { mode: 'managed', enforce: false, allow_bypass: true, reporting: true, report_identity: true },
    }),
  );
  await popup.goto(`chrome-extension://${extId}/popup/popup.html`);
  await popup.waitForTimeout(500);
  check(
    'Popup offers to allow the identity permission',
    (await popup.locator('#identity-row').isVisible()) &&
      (await popup.locator('#identity-allow').innerText()).length > 0,
  );
  await sw.evaluate(async () =>
    chrome.storage.local.set({
      ap_policy: { mode: 'standalone', enforce: false, allow_bypass: true, reporting: false, report_identity: true },
    }),
  );
  await popup.reload();
  await popup.waitForTimeout(500);
  check('No identity prompt without reporting', !(await popup.locator('#identity-row').isVisible()));
  await sw.evaluate(async p => chrome.storage.local.set({ ap_policy: p }), policyBefore);
  await popup.close();

  console.log('Onboarding');
  check('First install opens the onboarding page once', onboardingAtInstall.length === 1);
  const onb = onboardingAtInstall[0];
  if (onb) {
    // Connected to an unreachable server: an event would stay in the queue
    await sw.evaluate(async () =>
      chrome.storage.local.set({
        ap_history: [],
        server_url: 'http://127.0.0.1:9',
        api_key: 'pgk_test',
        report_queue: [],
      }),
    );
    const counters = () =>
      sw.evaluate(async () => {
        const d = await chrome.storage.sync.get(['totalBlocked', 'todayBlocked']);
        return [d.totalBlocked, d.todayBlocked];
      });
    const countersBefore = await counters();
    await onb.bringToFront();
    await onb.waitForTimeout(400);
    check('Onboarding shows the example key', (await onb.locator('#example-key').innerText()) === SECRET);
    await onb.click('#try-field');
    await onb.evaluate(t => navigator.clipboard.writeText(t), SECRET);
    await onb.keyboard.press('Control+V');
    let onbShown = false;
    try {
      await onb.waitForSelector(OVERLAY, { timeout: 3000, state: 'attached' });
      onbShown = true;
    } catch {
      /* not shown */
    }
    if (onbShown) {
      await onb.keyboard.press('Enter');
      await onb.waitForTimeout(300);
    }
    check('Onboarding test field shows the warning', onbShown);
    const onbHist = await sw.evaluate(async () => (await chrome.storage.local.get('ap_history')).ap_history || []);
    check('Onboarding test is not recorded in the history', onbHist.length === 0);
    await onb.waitForTimeout(300);
    const countersAfter = await counters();
    check(
      'Onboarding test does not change the counters',
      JSON.stringify(countersAfter) === JSON.stringify(countersBefore),
      JSON.stringify([countersBefore, countersAfter]),
    );
    check('Onboarding test queues no event', (await queue()).length === 0);
    await sw.evaluate(async () => chrome.storage.local.set({ server_url: '', api_key: '', report_queue: [] }));
    await onb.close();
  }
  const pagesBefore = ctx.pages().length;
  await sw.evaluate(async () => handleInstalled({ reason: 'update', previousVersion: '0.1.1' }));
  await page.waitForTimeout(800);
  check('An update opens no onboarding page', ctx.pages().length === pagesBefore);
  await sw.evaluate(async () => {
    globalThis.__getSelf = chrome.management.getSelf;
    chrome.management.getSelf = async () => ({ installType: 'admin' });
    try {
      await openOnboarding();
    } finally {
      chrome.management.getSelf = globalThis.__getSelf;
      delete globalThis.__getSelf;
    }
  });
  await page.waitForTimeout(800);
  check('An install by policy (admin) opens no onboarding page', ctx.pages().length === pagesBefore);

  console.log('Options: site exceptions');
  const IBAN = 'DE89370400440532013000';
  const GHP = 'ghp_' + 'a'.repeat(36);
  const setPrefs = prefs => sw.evaluate(async v => chrome.storage.sync.set({ ap_prefs: v }), prefs);
  const getPrefs = () => sw.evaluate(async () => (await chrome.storage.sync.get('ap_prefs')).ap_prefs);
  const history = () => sw.evaluate(async () => (await chrome.storage.local.get('ap_history')).ap_history || []);
  const harness = async () => {
    await page.goto(`${base}/harness.html`);
    await page.waitForTimeout(600);
  };
  // Pastes into the textarea; closes a warning with Block. Returns whether it warned.
  const warns = async text => {
    await page.fill('#ed-textarea', '');
    const shown = await paste('#ed-textarea', text);
    if (shown) await block();
    return shown;
  };
  await sw.evaluate(async () => chrome.storage.local.set({ ap_history: [] }));
  const opts = await ctx.newPage();
  await opts.goto(`chrome-extension://${extId}/options/options.html`);
  await opts.waitForTimeout(500);

  // Always off, entered as a URL, by keyboard
  await opts.fill('#site-input', `${base}/some/path`);
  await opts.selectOption('#site-mode', 'always');
  await opts.focus('#site-input');
  await opts.keyboard.press('Enter');
  await opts.waitForTimeout(300);
  check('Always off is stored as the host', JSON.stringify((await getPrefs())?.sites) === '{"127.0.0.1":0}');
  check('Exception is listed', (await opts.locator('#site-list li').count()) === 1);
  await harness();
  check('Always off: no warning on that site', !(await warns(SECRET)));
  check('Always off: nothing in the history', (await history()).length === 0);

  // Off for 1 hour, then expired
  await opts.bringToFront();
  await opts.selectOption('#site-list li select', 'hour');
  await opts.waitForTimeout(300);
  const until = (await getPrefs())?.sites?.['127.0.0.1'];
  check('Off for 1 hour stores an end time', until > Date.now() + 59 * 60_000 && until <= Date.now() + 3_600_000);
  await harness();
  check('Off for 1 hour: no warning', !(await warns(SECRET)));
  await setPrefs({ ...(await getPrefs()), sites: { '127.0.0.1': Date.now() - 1000 } });
  await page.waitForTimeout(300);
  check('After the hour: warns again', await warns(SECRET));

  // Removing the exception from the list
  await setPrefs({ ...(await getPrefs()), sites: { '127.0.0.1': 0 } });
  await opts.bringToFront();
  await opts.reload();
  await opts.waitForTimeout(500);
  await opts.click('#site-list li button');
  await opts.waitForTimeout(300);
  check('Remove deletes the exception', JSON.stringify((await getPrefs())?.sites) === '{}');
  await harness();
  check('Removed: warns again', await warns(SECRET));
  check(
    'Invalid input is rejected',
    await (async () => {
      await opts.bringToFront();
      await opts.fill('#site-input', 'not a host');
      await opts.click('#site-add');
      await opts.waitForTimeout(200);
      return (
        (await opts.locator('#site-error').innerText()).length > 0 &&
        (await opts.getAttribute('#site-input', 'aria-invalid')) === 'true' &&
        JSON.stringify((await getPrefs())?.sites) === '{}'
      );
    })(),
  );

  // storage.sync refuses the write (quota): nothing changes, the page says so
  await opts.evaluate(() => {
    window.__syncSet = chrome.storage.sync.set;
    chrome.storage.sync.set = () => Promise.reject(new Error('QUOTA_BYTES quota exceeded'));
  });
  await opts.fill('#site-input', 'quota.example.com');
  await opts.click('#site-add');
  await opts.click('#cat-cloud');
  await opts.waitForTimeout(300);
  const failState = {
    status: await opts.locator('#status').innerText(),
    sites: await opts.locator('#site-list li').count(),
    cloud: await opts.locator('#cat-cloud').isChecked(),
  };
  await opts.evaluate(() => {
    chrome.storage.sync.set = window.__syncSet;
  });
  check(
    'Failed save: page shows the stored settings and an error',
    failState.status === 'Could not save the settings. Try again in a moment.' &&
      failState.sites === 0 &&
      failState.cloud &&
      JSON.stringify((await getPrefs())?.sites) === '{}',
    JSON.stringify(failState),
  );
  await opts.fill('#site-input', '');

  // Two overlapping saves, the first fails: its change must not reach storage
  // through the second, and the page must show what is stored
  await opts.evaluate(() => {
    window.__syncSet = chrome.storage.sync.set;
    chrome.storage.sync.set = () => {
      chrome.storage.sync.set = window.__syncSet;
      return new Promise((_, reject) => setTimeout(() => reject(new Error('QUOTA_BYTES quota exceeded')), 300));
    };
  });
  await opts.fill('#site-input', 'slow.example.com');
  await opts.click('#site-add');
  await opts.click('#cat-cloud');
  await opts.waitForTimeout(800);
  await opts.evaluate(() => {
    chrome.storage.sync.set = window.__syncSet;
  });
  const overlap = {
    status: await opts.locator('#status').innerText(),
    sites: await opts.locator('#site-list li').count(),
    cloud: await opts.locator('#cat-cloud').isChecked(),
    stored: await getPrefs(),
  };
  check(
    'Overlapping saves: the failed change is not stored, page matches storage',
    overlap.status === 'Could not save the settings. Try again in a moment.' &&
      JSON.stringify(overlap.stored?.sites) === '{}' &&
      overlap.sites === 0 &&
      overlap.cloud === !(overlap.stored?.off_categories || []).includes('cloud'),
    JSON.stringify(overlap),
  );
  await opts.fill('#site-input', '');

  // The first save fails while a website is added: the website is lost with the
  // rollback, so it must not be cleared from the input as if it had been saved
  await opts.evaluate(() => {
    window.__syncSet = chrome.storage.sync.set;
    chrome.storage.sync.set = () => {
      chrome.storage.sync.set = window.__syncSet;
      return new Promise((_, reject) => setTimeout(() => reject(new Error('QUOTA_BYTES quota exceeded')), 300));
    };
  });
  await opts.click('#cat-cloud');
  await opts.fill('#site-input', 'kept.example.com');
  await opts.click('#site-add');
  await opts.waitForTimeout(800);
  await opts.evaluate(() => {
    chrome.storage.sync.set = window.__syncSet;
  });
  const dropped = {
    input: await opts.inputValue('#site-input'),
    sites: await opts.locator('#site-list li').count(),
    stored: (await getPrefs())?.sites,
  };
  check(
    'Website added during a failed save: not stored, kept in the input',
    dropped.input === 'kept.example.com' && dropped.sites === 0 && JSON.stringify(dropped.stored) === '{}',
    JSON.stringify(dropped),
  );
  await opts.fill('#site-input', '');
  await setPrefs({ sites: {}, off_categories: [], min_severity: 'low' });

  // A history entry arrives while a save is being written: the page reloads the
  // history but keeps the change, and storage gets it
  await sw.evaluate(async () => chrome.storage.local.set({ ap_history: [] }));
  await opts.reload();
  await opts.waitForTimeout(500);
  await opts.evaluate(() => {
    window.__syncSet = chrome.storage.sync.set;
    chrome.storage.sync.set = (...args) => {
      chrome.storage.sync.set = window.__syncSet;
      return new Promise(r => setTimeout(r, 400)).then(() => window.__syncSet.apply(chrome.storage.sync, args));
    };
  });
  await opts.click('#cat-personal');
  await opts.waitForTimeout(100);
  await sw.evaluate(() =>
    addHistory({ ts: Date.now(), host: 'busy.example', action: 'blocked', rules: [{ id: 'iban', severity: 'high' }] }),
  );
  await opts.waitForTimeout(800);
  const busy = {
    personal: await opts.locator('#cat-personal').isChecked(),
    stored: (await getPrefs())?.off_categories,
    rows: await opts.locator('#hist-body tr').count(),
  };
  check(
    'History entry during a save: page shows the history and keeps the change',
    busy.personal === false && JSON.stringify(busy.stored) === '["personal"]' && busy.rows === 1,
    JSON.stringify(busy),
  );
  await sw.evaluate(async () => chrome.storage.local.set({ ap_history: [] }));
  await setPrefs({ sites: {}, off_categories: [], min_severity: 'low' });

  // At most 200 website exceptions
  const many = Object.fromEntries(Array.from({ length: 200 }, (_, i) => [`s${i}.example`, 0]));
  await setPrefs({ sites: many, off_categories: [], min_severity: 'low' });
  await opts.reload();
  await opts.waitForTimeout(500);
  await opts.fill('#site-input', 'one-more.example');
  await opts.click('#site-add');
  await opts.waitForTimeout(300);
  check(
    'Site limit: no more than 200 exceptions, the page says so',
    (await opts.locator('#site-error').innerText()) === 'You can add up to 200 website exceptions. Remove one first.' &&
      Object.keys((await getPrefs())?.sites || {}).length === 200 &&
      (await opts.inputValue('#site-input')) === 'one-more.example',
  );
  await opts.fill('#site-input', '');
  await setPrefs({ sites: {}, off_categories: [], min_severity: 'low' });

  console.log('Options: categories and severity');
  await opts.reload();
  await opts.waitForTimeout(500);
  await opts.uncheck('#cat-cloud');
  await opts.waitForTimeout(300);
  check('Category off is stored', JSON.stringify((await getPrefs())?.off_categories) === '["cloud"]');
  await harness();
  check('Cloud keys off: AWS key not warned', !(await warns(SECRET)));
  check('Cloud keys off: GitHub token still warned', await warns(GHP));
  await opts.bringToFront();
  await opts.check('#cat-cloud');
  await opts.check('#sev-critical');
  await opts.waitForTimeout(300);
  check('Threshold is stored', (await getPrefs())?.min_severity === 'critical');
  await harness();
  check('Critical only: IBAN (high) not warned', !(await warns(IBAN)));
  check('Critical only: AWS key still warned', await warns(SECRET));
  await setPrefs({ sites: {}, off_categories: [], min_severity: 'low' });
  await page.waitForTimeout(300);
  check('Default threshold: IBAN warned', await warns(IBAN));

  console.log('Policy wins over local settings');
  const policyStandalone = await sw.evaluate(async () => (await chrome.storage.local.get('ap_policy')).ap_policy);
  const lockedState = async () => {
    await opts.bringToFront();
    await opts.reload();
    await opts.waitForTimeout(500);
    return {
      badge: await opts.locator('[data-managed]').first().isVisible(),
      badgeText: await opts.locator('[data-managed]').first().innerText(),
      site: await opts.locator('#site-input').isDisabled(),
      cat: await opts.locator('#cat-cloud').isDisabled(),
      sev: await opts.locator('#sev-high').isDisabled(),
    };
  };
  const weakened = { sites: { '127.0.0.1': 0 }, off_categories: ['cloud'], min_severity: 'critical' };
  // Each local weakening on its own must stop working under the policy
  const singles = [
    ['website exception', { sites: { '127.0.0.1': 0 }, off_categories: [], min_severity: 'low' }, SECRET],
    ['category off', { sites: {}, off_categories: ['cloud'], min_severity: 'low' }, SECRET],
    ['raised threshold', { sites: {}, off_categories: [], min_severity: 'critical' }, IBAN],
  ];
  for (const [name, policy] of [
    ['enforce', { mode: 'managed', enforce: true, allow_bypass: true, reporting: false }],
    ['allow_bypass=false', { mode: 'managed', enforce: false, allow_bypass: false, reporting: false }],
  ]) {
    await setPrefs(weakened);
    await sw.evaluate(async p => chrome.storage.local.set({ ap_policy: p }), policy);
    const st = await lockedState();
    check(
      `${name}: settings locked and marked "Managed by your organisation"`,
      st.badge && st.badgeText === 'Managed by your organisation' && st.site && st.cat && st.sev,
      JSON.stringify(st),
    );
    const notInEffect = await opts.locator('.warn').allInnerTexts();
    check(
      `${name}: exception, category and threshold shown as not in effect`,
      notInEffect.length === 3 && notInEffect.every(x => x === 'Not in effect – managed by your organisation'),
      JSON.stringify(notInEffect),
    );
    await harness();
    check(`${name}: all three set, warning still appears`, (await warns(SECRET)) && (await warns(IBAN)));
    for (const [what, prefs, text] of singles) {
      await setPrefs(prefs);
      await page.waitForTimeout(200);
      check(`${name}: ${what} not in effect`, await warns(text));
    }
  }
  // The stored values stay and work again without the policy
  await setPrefs(weakened);
  await sw.evaluate(async p => chrome.storage.local.set({ ap_policy: p }), policyStandalone);
  const freeState = await lockedState();
  check('Without policy: settings unlocked', !freeState.badge && !freeState.site && !freeState.cat);
  check(
    'Without policy: no "not in effect" note, stored values kept',
    (await opts.locator('.warn').count()) === 0 &&
      JSON.stringify({ ...weakened, ...(await getPrefs()) }) === JSON.stringify(weakened),
    JSON.stringify([await opts.locator('.warn').allInnerTexts(), await getPrefs()]),
  );
  await harness();
  check('Without policy: local settings work again', !(await warns(SECRET)) && !(await warns(IBAN)));
  await setPrefs({ sites: {}, off_categories: [], min_severity: 'low' });

  // Right after install ap_policy may not be stored yet: until it is, the
  // organisation's rules are unknown and local settings do not apply
  console.log('Organisation values not loaded yet');
  await setPrefs({ sites: { '127.0.0.1': 0 }, off_categories: [], min_severity: 'low' });
  await sw.evaluate(async () => chrome.storage.local.remove('ap_policy'));
  await harness();
  check('Without ap_policy a local exception does not apply', await warns(SECRET));
  await sw.evaluate(async p => chrome.storage.local.set({ ap_policy: p }), policyStandalone);
  await page.waitForTimeout(300);
  check('Once ap_policy arrives the local exception applies', !(await warns(SECRET)));
  await setPrefs({ sites: {}, off_categories: [], min_severity: 'low' });

  // Connected to a server whose rules were never fetched (unreachable since the
  // install): the server may have a rule for this site, so local settings wait
  console.log('Server rules not fetched yet');
  await setPrefs({ sites: { '127.0.0.1': 0 }, off_categories: [], min_severity: 'low' });
  const orgPolicy = async () => {
    await sw.evaluate(() => applyPolicy());
    return sw.evaluate(async () => (await chrome.storage.local.get('ap_policy')).ap_policy);
  };
  await sw.evaluate(async () => {
    // As after the install: rule caches written (empty), no fetch yet
    await chrome.storage.local.remove('server_rules_from');
    await chrome.storage.local.set({
      server_domain_rules: [],
      server_custom_rules: [],
      server_url: 'http://127.0.0.1:9',
      api_key: 'pgk_test',
      report_queue: [],
    });
  });
  check('Connected, never fetched: rules marked as unknown', (await orgPolicy())?.org_rules_known === false);
  await harness();
  check('Connected, never fetched: a local exception does not apply', await warns(SECRET));
  await opts.bringToFront();
  await opts.reload();
  await opts.waitForTimeout(500);
  check(
    'Connected, never fetched: options show the exception as not in effect',
    (await opts.locator('#site-list li .warn').allInnerTexts()).join() ===
      'Not in effect – managed by your organisation',
  );
  // The server answers /config with no rules at all: now they are known
  await sw.evaluate(async () => {
    const realFetch = globalThis.fetch;
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ domain_rules: [], custom_rules: [] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    try {
      await syncConfig();
    } finally {
      globalThis.fetch = realFetch;
    }
  });
  check(
    'After a fetch with no rules: rules known, also after a restart',
    (await orgPolicy())?.org_rules_known === true,
  );
  await opts.waitForTimeout(300);
  check(
    'After the fetch: options show the exception in effect',
    (await opts.locator('#site-list li .warn').count()) === 0,
  );
  await harness();
  check('After the fetch: the local exception applies', !(await warns(SECRET)));
  // Connected to another server: its rules are unknown again
  await sw.evaluate(async () => chrome.storage.local.set({ server_url: 'http://127.0.0.2:9' }));
  check('Another server: rules unknown again', (await orgPolicy())?.org_rules_known === false);
  // Update from 0.1.x: rules fetched by the old version are only in domain_rules
  await sw.evaluate(async () => {
    await chrome.storage.local.remove(['server_domain_rules', 'server_custom_rules', 'server_rules_from']);
    await chrome.storage.local.set({ domain_rules: [] });
  });
  check('Update from 0.1.x: rules fetched by the old version are known', (await orgPolicy())?.org_rules_known === true);
  await sw.evaluate(async () => {
    await chrome.storage.local.set({ server_url: '', api_key: '', report_queue: [] });
    await chrome.storage.local.remove('server_rules_from');
    await applyPolicy();
  });
  await setPrefs({ sites: {}, off_categories: [], min_severity: 'low' });

  console.log('Options: subtitle per mode');
  await opts.bringToFront();
  await opts.reload();
  await opts.waitForTimeout(400);
  const introStandalone = await opts.locator('#intro').innerText();
  await sw.evaluate(
    async p => chrome.storage.local.set({ ap_policy: { ...p, mode: 'paired', reporting: true } }),
    policyStandalone,
  );
  await opts.waitForTimeout(400);
  const introServer = await opts.locator('#intro').innerText();
  await sw.evaluate(async p => chrome.storage.local.set({ ap_policy: p }), policyStandalone);
  check(
    'Subtitle says nothing is sent in standalone, reporting with a server',
    introStandalone === 'These settings stay in your browser. Nothing is sent anywhere.' &&
      introServer ===
        'These settings stay in your browser. Warnings are reported to your organisation as described in its policy.',
    JSON.stringify([introStandalone, introServer]),
  );
  await setPrefs({ sites: { '127.0.0.1': 0 }, off_categories: [], min_severity: 'low' });

  // Always off must never beat a hard_block rule of the organisation (policy or server)
  await sw.evaluate(async () =>
    chrome.storage.local.set({ domain_rules: [{ pattern: '127.0.0.1', mode: 'hard_block' }], ap_history: [] }),
  );
  await harness();
  await page.fill('#ed-textarea', '');
  const hbShown = await paste('#ed-textarea', SECRET);
  await pasteAnyway(); // no bypass button: this can only block
  const hbHist = await history();
  check(
    'Always off does not override a hard_block rule',
    hbShown && (await valueOf('#ed-textarea')) === '' && hbHist[0]?.action === 'blocked_hard',
    `(history=${JSON.stringify(hbHist.map(h => h.action))})`,
  );
  await opts.bringToFront();
  await opts.reload();
  await opts.waitForTimeout(500);
  check(
    'Options mark the exception as not applied',
    (await opts.locator('#site-list li .warn').innerText()).length > 0,
  );
  await opts.fill('#site-input', '127.0.0.1');
  await opts.click('#site-add');
  await opts.waitForTimeout(200);
  check('No new exception for a site with an org rule', (await opts.locator('#site-error').innerText()).length > 0);
  await sw.evaluate(async () => chrome.storage.local.set({ domain_rules: [] }));
  await setPrefs({ sites: {}, off_categories: [], min_severity: 'low' });

  console.log('History');
  await sw.evaluate(async () => chrome.storage.local.set({ ap_history: [] }));
  await harness();
  await warns(SECRET);
  await warns(IBAN);
  await page.fill('#ed-textarea', '');
  await paste('#ed-textarea', GHP);
  await pasteAnyway();
  await warns(`x ${SECRET} ${IBAN}`);
  await page.waitForTimeout(300);
  const hist = await history();
  const histJson = JSON.stringify(hist);
  check('History has one entry per warning, newest first', hist.length === 4 && hist[1].action === 'allowed');
  check(
    'History holds no content and no match',
    ![SECRET, 'AKIA', 'IOSFODNN', IBAN, '3704', 'aaaaaaaa', 'match', 'text'].some(x => histJson.includes(x)),
    histJson,
  );
  check(
    'History entry: time, host, rule IDs, action',
    hist[0].host === '127.0.0.1' &&
      typeof hist[0].ts === 'number' &&
      JSON.stringify(hist[0].rules.map(r => r.id).sort()) === '["aws_access_key","iban"]',
    JSON.stringify(hist[0]),
  );
  const pop = await ctx.newPage();
  await pop.goto(`chrome-extension://${extId}/popup/popup.html`);
  await pop.waitForTimeout(500);
  check('Popup shows the last 3 warnings', (await pop.locator('#recent-list li').count()) === 3);
  check('Popup has a link to the settings', (await pop.locator('#open-settings').innerText()).length > 0);
  await pop.close();
  await opts.bringToFront();
  await opts.reload();
  await opts.waitForTimeout(500);
  check('Options list the history', (await opts.locator('#hist-body tr').count()) === 4);
  // A content script (sender = web page) cannot clear the history
  const fromPage = await sw.evaluate(
    () =>
      new Promise(resolve => {
        const sender = {
          id: chrome.runtime.id,
          url: 'http://127.0.0.1/harness.html',
          origin: 'http://127.0.0.1',
          tab: { id: 1 },
          frameId: 0,
        };
        handleMessage({ type: 'HISTORY_CLEAR' }, sender, resolve);
      }),
  );
  await page.waitForTimeout(300);
  // A content script gets no configuration (API key) from the service worker
  await sw.evaluate(async () => chrome.storage.local.set({ api_key: 'pgk_secret_test' }));
  const cfgFromPage = await sw.evaluate(
    () =>
      new Promise(resolve => {
        const sender = {
          id: chrome.runtime.id,
          url: 'http://127.0.0.1/harness.html',
          origin: 'http://127.0.0.1',
          tab: { id: 1 },
          frameId: 0,
        };
        if (handleMessage({ type: 'GET_CONFIG' }, sender, resolve) !== true) resolve(null);
      }),
  );
  await sw.evaluate(async () => chrome.storage.local.set({ api_key: '' }));
  check(
    'A content script gets no API key',
    !JSON.stringify(cfgFromPage ?? null).includes('pgk_'),
    JSON.stringify(cfgFromPage),
  );
  check(
    'A content script cannot clear the history',
    fromPage?.ok === false && (await history()).length === 4,
    JSON.stringify(fromPage),
  );
  // An entry is being written (its read of the history is held back) when the user clears it
  await sw.evaluate(() => {
    const get = chrome.storage.local.get;
    chrome.storage.local.get = async (...args) => {
      const keys = Array.isArray(args[0]) ? args[0] : [args[0]];
      if (!keys.includes('ap_history')) return get.apply(chrome.storage.local, args);
      chrome.storage.local.get = get;
      await new Promise(r => (globalThis.__releaseHistory = r));
      return get.apply(chrome.storage.local, args);
    };
    addHistory({ ts: Date.now(), host: 'late.example', action: 'blocked', rules: [{ id: 'iban', severity: 'high' }] });
  });
  await opts.click('#hist-clear');
  await opts.waitForTimeout(300);
  await sw.evaluate(() => globalThis.__releaseHistory());
  await opts.waitForTimeout(300);
  check(
    'Clear history empties it, also an entry being written',
    (await history()).length === 0 && (await opts.locator('#hist-body tr').count()) === 0,
  );
  // storage refuses the clear: the page says so and keeps the list
  await sw.evaluate(async () => {
    await chrome.storage.local.set({
      ap_history: [
        { ts: Date.now(), host: 'keep.example', action: 'blocked', rules: [{ id: 'iban', severity: 'high' }] },
      ],
    });
    const set = chrome.storage.local.set;
    chrome.storage.local.set = async (...args) => {
      if (!args[0] || !('ap_history' in args[0])) return set.apply(chrome.storage.local, args);
      chrome.storage.local.set = set;
      throw new Error('write failed');
    };
  });
  await opts.reload();
  await opts.waitForTimeout(500);
  await opts.click('#hist-clear');
  await opts.waitForTimeout(300);
  const clearFail = {
    status: await opts.locator('#hist-status').innerText(),
    rows: await opts.locator('#hist-body tr').count(),
    stored: (await history()).length,
  };
  check(
    'Failed clear: error shown, history kept',
    clearFail.status === 'Could not clear the history. Try again in a moment.' &&
      clearFail.rows === 1 &&
      clearFail.stored === 1,
    JSON.stringify(clearFail),
  );
  await sw.evaluate(async () => chrome.storage.local.set({ ap_history: [] }));
  await opts.close();

  console.log('Untrusted events');
  await sw.evaluate(async () => chrome.storage.local.set({ ap_history: [] }));
  const syncCounters = () => sw.evaluate(async () => (await chrome.storage.sync.get('totalBlocked')).totalBlocked);
  const totalBefore = await syncCounters();
  await harness();
  await page.evaluate(secret => {
    const target = document.querySelector('#ed-textarea');
    const dt = () => {
      const d = new DataTransfer();
      d.setData('text/plain', secret);
      return d;
    };
    target.dispatchEvent(new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: dt() }));
    target.dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: dt() }));
  }, SECRET);
  await page.waitForTimeout(500);
  check(
    'Paste and drop events dispatched by the page: no warning, no history, no count',
    (await page.$(OVERLAY)) === null && (await history()).length === 0 && (await syncCounters()) === totalBefore,
  );
  check('Real paste after them still warns', await warns(SECRET));

  console.log('Pause (popup switch off)');
  // Off pauses only the built-in rules: organisation rules and warn/hard_block sites stay
  const policyBeforePause = await sw.evaluate(async () => (await chrome.storage.local.get('ap_policy')).ap_policy);
  const setOrgRules = (custom, domain) =>
    sw.evaluate(
      async ([c, d]) => {
        await chrome.storage.local.set({ server_custom_rules: c, server_domain_rules: d });
        await applyPolicy();
      },
      [custom, domain],
    );
  const setEnabled = on => sw.evaluate(async v => chrome.storage.sync.set({ enabled: v }), on);
  const popupState = async () => {
    const p = await ctx.newPage();
    await p.goto(`chrome-extension://${extId}/popup/popup.html`);
    await p.waitForFunction(() => document.getElementById('status-text')?.textContent.trim() !== '');
    const st = {
      status: await p.locator('#status-text').innerText(),
      checked: await p.locator('#enable-toggle').isChecked(),
      disabled: await p.locator('#enable-toggle').isDisabled(),
      badge: await p.locator('#toggle-managed').isVisible(),
      badgeText: await p.locator('#toggle-managed').innerText(),
    };
    await p.close();
    await page.bringToFront();
    return st;
  };
  const ORG_RULE = { rule_id: 'org_project', name: 'Project code', pattern: 'PRJ-\\d{6}', severity: 'high' };
  const ORG_TEXT = 'ticket PRJ-123456';

  await setOrgRules([], []);
  await setEnabled(false);
  const pausedPlain = await popupState();
  check(
    'Paused without organisation rules: popup says "Paused", switch off and free',
    pausedPlain.status === 'Paused' && !pausedPlain.checked && !pausedPlain.disabled && !pausedPlain.badge,
    JSON.stringify(pausedPlain),
  );
  await harness();
  check('Paused: a built-in key is not warned', !(await warns(SECRET)));

  await setOrgRules([ORG_RULE], []);
  const pausedOrg = await popupState();
  check(
    'Paused with an organisation rule: popup says the organisation rules stay active',
    pausedOrg.status === 'Paused – rules of your organisation stay active',
    JSON.stringify(pausedOrg),
  );
  await harness();
  check('Paused: an organisation rule is still warned', await warns(ORG_TEXT));
  check('Paused with an organisation rule: the built-in key is still not warned', !(await warns(SECRET)));

  // A local "always off" exception turns off only the built-in rules as well
  await setEnabled(true);
  const prefsBeforeExc = await sw.evaluate(async () => (await chrome.storage.sync.get('ap_prefs')).ap_prefs);
  await setPrefs({ sites: { '127.0.0.1': 0 }, off_categories: [], min_severity: 'low' });
  await harness();
  check('Local exception: an organisation rule is still warned', await warns(ORG_TEXT));
  check('Local exception: the built-in key is not warned', !(await warns(SECRET)));
  await sw.evaluate(
    async v => (v ? chrome.storage.sync.set({ ap_prefs: v }) : chrome.storage.sync.remove('ap_prefs')),
    prefsBeforeExc ?? null,
  );
  await setEnabled(false);

  await setOrgRules([], [{ pattern: '127.0.0.1', mode: 'warn' }]);
  const pausedWarn = await popupState();
  check(
    'Paused with only a warn domain rule: popup says the organisation rules stay active',
    pausedWarn.status === 'Paused – rules of your organisation stay active',
    JSON.stringify(pausedWarn),
  );
  await sw.evaluate(async () => chrome.storage.local.set({ ap_history: [] }));
  await harness();
  await page.fill('#ed-textarea', '');
  const pausedWarnShown = await paste('#ed-textarea', SECRET);
  await pasteAnyway();
  const pausedWarnHist = await history();
  check(
    'Paused: the built-in key is warned on a warn site, "paste anyway" still works',
    pausedWarnShown && (await valueOf('#ed-textarea')).includes(SECRET) && pausedWarnHist[0]?.action === 'allowed',
    `(history=${JSON.stringify(pausedWarnHist.map(h => h.action))})`,
  );

  await setOrgRules([], [{ pattern: '127.0.0.1', mode: 'hard_block' }]);
  const pausedHard = await popupState();
  check(
    'Paused with a hard_block domain rule: popup says the organisation rules stay active',
    pausedHard.status === 'Paused – rules of your organisation stay active',
    JSON.stringify(pausedHard),
  );
  await sw.evaluate(async () => chrome.storage.local.set({ ap_history: [] }));
  await harness();
  await page.fill('#ed-textarea', '');
  const pausedHbShown = await paste('#ed-textarea', SECRET);
  await pasteAnyway(); // no bypass button: this can only block
  const pausedHbHist = await history();
  check(
    'Paused: the built-in key is hard-blocked on a hard_block site',
    pausedHbShown && (await valueOf('#ed-textarea')) === '' && pausedHbHist[0]?.action === 'blocked_hard',
    `(history=${JSON.stringify(pausedHbHist.map(h => h.action))})`,
  );
  await setOrgRules([], []);

  for (const [name, locked] of [
    ['allow_bypass=false', { mode: 'managed', enforce: false, allow_bypass: false, reporting: false }],
    ['enforce', { mode: 'managed', enforce: true, allow_bypass: true, reporting: false }],
  ]) {
    await sw.evaluate(async p => chrome.storage.local.set({ ap_policy: p }), locked);
    const st = await popupState();
    check(
      `${name}: popup switch on, disabled and marked "Managed by your organisation"`,
      st.checked &&
        st.disabled &&
        st.badge &&
        st.badgeText === 'Managed by your organisation' &&
        st.status === 'Active',
      JSON.stringify(st),
    );
    await harness();
    check(`${name}: switched off by the user, the built-in key is still warned`, await warns(SECRET));
  }

  // Status while the organisation's values are not known yet (ap_policy missing,
  // e.g. right after install): content.js keeps the built-in rules active, the
  // popup says so too, and switches to "Paused" once they arrive
  await setEnabled(false);
  await sw.evaluate(async () => chrome.storage.local.remove('ap_policy'));
  const unknownPopup = await ctx.newPage();
  await unknownPopup.goto(`chrome-extension://${extId}/popup/popup.html`);
  await unknownPopup.waitForFunction(() => document.getElementById('status-text')?.textContent.trim() !== '');
  const unknownStatus = await unknownPopup.locator('#status-text').innerText();
  await sw.evaluate(async () => applyPolicy());
  let knownStatus = '';
  try {
    await unknownPopup.waitForFunction(() => document.getElementById('status-text').textContent === 'Paused', null, {
      timeout: 3000,
    });
    knownStatus = 'Paused';
  } catch {
    knownStatus = await unknownPopup.locator('#status-text').innerText();
  }
  await unknownPopup.close();
  await page.bringToFront();
  check(
    'Paused, organisation values not known yet: popup says "Active", then "Paused" once they are',
    unknownStatus === 'Active' && knownStatus === 'Paused',
    `(before="${unknownStatus}", after="${knownStatus}")`,
  );

  console.log('Pause: reporting');
  // The pause skips built-in rules only; it never stops reporting
  const waitForEvent = async pred => {
    for (let i = 0; i < 40 && !receivedEvents.some(pred); i++) await page.waitForTimeout(100);
    return receivedEvents.some(pred);
  };
  const hasRule = id => e => (e.findings || []).some(f => f.rule_id === id);
  const queuedNow = async () =>
    sw.evaluate(async () => ((await chrome.storage.local.get('report_queue')).report_queue || []).length);
  // Records the toolbar icon set by the service worker
  await sw.evaluate(() => {
    self.__iconLog = [];
    const setIcon = chrome.action.setIcon.bind(chrome.action);
    chrome.action.setIcon = d => {
      self.__iconLog.push(d.path['16']);
      return setIcon(d);
    };
  });
  const lastIcon = async () => {
    for (let i = 0; i < 20; i++) {
      const log = await sw.evaluate(() => self.__iconLog);
      if (log.length) return log[log.length - 1];
      await page.waitForTimeout(100);
    }
    return null;
  };
  serverConfig = { domain_rules: [], custom_rules: [ORG_RULE] };
  await sw.evaluate(async url => {
    await chrome.storage.local.set({
      server_url: url,
      api_key: 'pgk_test',
      report_queue: [],
      flush_backoff: { failures: 0, next_attempt: 0 },
    });
    await syncConfig();
  }, base);
  receivedEvents.length = 0;
  await setEnabled(true);
  await page.waitForTimeout(200);
  await sw.evaluate(() => (self.__iconLog = []));
  await setEnabled(false);
  check('Paused: the toolbar icon shows "off"', (await lastIcon()) === 'icons/icon16_off.png');
  await harness();
  const pausedOrgShown = await warns(ORG_TEXT);
  const pausedOrgSent = await waitForEvent(hasRule('org_project'));
  check(
    'Paused: an organisation rule hit is delivered to the server',
    pausedOrgShown && pausedOrgSent && (await queuedNow()) === 0,
    `(received=${JSON.stringify(receivedEvents.map(e => e.findings))})`,
  );

  // Paused: a built-in key next to an organisation rule hit is not reported,
  // and a built-in key alone sends nothing at all
  receivedEvents.length = 0;
  const mixedShown = await warns(`${SECRET} PRJ-123456`);
  const mixedSent = await waitForEvent(hasRule('org_project'));
  const mixedIds = receivedEvents.map(e => (e.findings || []).map(f => f.rule_id));
  check(
    'Paused: an event with a built-in key and an organisation rule hit reports only the organisation rule',
    mixedShown && mixedSent && mixedIds.length === 1 && JSON.stringify(mixedIds[0]) === '["org_project"]',
    `(received=${JSON.stringify(mixedIds)})`,
  );
  receivedEvents.length = 0;
  const secretAloneShown = await warns(SECRET);
  await page.waitForTimeout(500);
  await sw.evaluate(() => self.flushQueue());
  await page.waitForTimeout(300);
  check(
    'Paused: a built-in key alone sends no event and queues nothing',
    !secretAloneShown && receivedEvents.length === 0 && (await queuedNow()) === 0,
    `(received=${JSON.stringify(receivedEvents.map(e => e.findings))}, queued=${await queuedNow()})`,
  );

  // Locked by the organisation while the stored switch is still off
  receivedEvents.length = 0;
  await sw.evaluate(() => (self.__iconLog = []));
  await sw.evaluate(async () => {
    const { ap_policy: p } = await chrome.storage.local.get('ap_policy');
    await chrome.storage.local.set({ ap_policy: { ...p, mode: 'managed', allow_bypass: false } });
  });
  check(
    'allow_bypass=false with the switch stored off: the toolbar icon shows "on"',
    (await lastIcon()) === 'icons/icon16.png',
  );
  await harness();
  const lockedShown = await warns(SECRET);
  const lockedSent = await waitForEvent(hasRule('aws_access_key'));
  check(
    'allow_bypass=false with the switch stored off: the event is delivered to the server',
    lockedShown && lockedSent && (await queuedNow()) === 0,
    `(received=${JSON.stringify(receivedEvents.map(e => [e.action, e.findings]))})`,
  );
  serverConfig = { domain_rules: [], custom_rules: [] };
  await sw.evaluate(async () =>
    chrome.storage.local.set({
      server_url: '',
      api_key: '',
      report_queue: [],
      server_custom_rules: [],
      server_domain_rules: [],
    }),
  );

  await sw.evaluate(async p => chrome.storage.local.set({ ap_policy: p, ap_history: [] }), policyBeforePause);
  await setEnabled(true);
  await setOrgRules([], []);
  const resumed = await popupState();
  check(
    'Switched on again: popup active, built-in key warned',
    resumed.status === 'Active' && resumed.checked && !resumed.disabled && !resumed.badge,
    JSON.stringify(resumed),
  );
  await harness();
  check('Switched on again: the built-in key is warned', await warns(SECRET));
  await sw.evaluate(async () => chrome.storage.local.set({ ap_history: [] }));

  console.log('Overlay language');
  // The overlay is in a closed shadow root: read its text through the DevTools
  // protocol, which also lists closed shadow roots.
  const overlayTexts = async cls => {
    const cdp = await ctx.newCDPSession(page);
    try {
      const { root } = await cdp.send('DOM.getDocument', { depth: -1, pierce: true });
      const out = [];
      const text = n => (n.nodeType === 3 ? n.nodeValue : '') + (n.children || []).map(text).join('');
      const walk = (n, inOverlay) => {
        const attrs = n.attributes || [];
        const classes = (attrs[attrs.indexOf('class') + 1] || '').split(' ');
        if (inOverlay && attrs.includes('class') && classes.includes(cls)) out.push(text(n));
        const inside = inOverlay || n.nodeName === 'ANTIPASTAR-OVERLAY';
        for (const c of [...(n.shadowRoots || []), ...(n.children || [])]) walk(c, inside);
      };
      walk(root, false);
      return out;
    } finally {
      await cdp.detach();
    }
  };
  const setOverride = async lang => {
    await sw.evaluate(async l => chrome.storage.sync.set({ lang_override: l }), lang);
    for (let i = 0; i < 30; i++) {
      if ((await sw.evaluate(async () => (await chrome.storage.local.get('ui_lang')).ui_lang)) === lang) return true;
      await page.waitForTimeout(100);
    }
    return false;
  };
  // One finding per severity: the built-in AWS key (critical) and organisation rules
  await setOrgRules(
    [
      { rule_id: 'org_high', name: 'Org high', pattern: 'HHH-\\d{6}', severity: 'high' },
      { rule_id: 'org_medium', name: 'Org medium', pattern: 'MMM-\\d{6}', severity: 'medium' },
      { rule_id: 'org_low', name: 'Org low', pattern: 'LLL-\\d{6}', severity: 'low' },
    ],
    [],
  );
  for (const lang of ['en', 'de', 'es', 'fr']) {
    const L = LOCALES[lang];
    const switched = await setOverride(lang);
    await harness();
    await page.fill('#ed-textarea', '');
    const shown = await paste('#ed-textarea', `${SECRET} HHH-123456 MMM-123456 LLL-123456`);
    const badges = shown ? await overlayTexts('sev') : [];
    const descs = shown ? await overlayTexts('fdesc') : [];
    if (shown) await block();
    const want = ['critical', 'high', 'medium', 'low'].map(s => L[`sev_${s}`]);
    check(
      `${lang}: severity badges in the UI language`,
      switched && JSON.stringify(badges) === JSON.stringify(want),
      `(badges=${JSON.stringify(badges)}, expected=${JSON.stringify(want)})`,
    );
    check(
      `${lang}: rule description in the UI language`,
      descs[0] === L.rules.aws_access_key.desc,
      `(desc=${JSON.stringify(descs[0])})`,
    );
  }
  check(
    'Badges and descriptions differ from English in de/es/fr',
    ['de', 'es', 'fr'].every(
      l =>
        ['critical', 'high', 'medium', 'low'].every(s => LOCALES[l][`sev_${s}`] !== LOCALES.en[`sev_${s}`]) &&
        LOCALES[l].rules.aws_access_key.desc !== LOCALES.en.rules.aws_access_key.desc,
    ),
  );

  console.log('Popup language');
  // Chosen on the options page only: the popup has no switcher and follows ui_lang
  await setOverride('fr');
  const langPopup = await ctx.newPage();
  await langPopup.goto(`chrome-extension://${extId}/popup/popup.html`);
  await langPopup.waitForFunction(() => document.getElementById('status-text')?.textContent.trim() !== '');
  const langPopupState = {
    switchers: await langPopup.locator('#lang-switch, .lang-btn').count(),
    status: await langPopup.locator('#status-text').innerText(),
    lang: await langPopup.evaluate(() => document.documentElement.lang),
  };
  await langPopup.close();
  check(
    'Popup has no language switcher and shows the language chosen on the options page',
    langPopupState.switchers === 0 &&
      langPopupState.status === LOCALES.fr.status_active &&
      langPopupState.lang === 'fr',
    JSON.stringify(langPopupState),
  );
  await setOverride('en');
  await setOrgRules([], []);
  await page.bringToFront();

  console.log('Popup counters and history');
  // Counted at the decision, not when the warning is shown: counters and history agree
  await sw.evaluate(async () => {
    await chrome.storage.local.set({ ap_history: [] });
    await chrome.storage.sync.set({ totalBlocked: 0, todayBlocked: 0, lastDate: new Date().toDateString() });
  });
  const popupCounts = async () => {
    const p = await ctx.newPage();
    await p.goto(`chrome-extension://${extId}/popup/popup.html`);
    await p.waitForFunction(() => document.getElementById('status-text')?.textContent.trim() !== '');
    await p.waitForTimeout(200);
    const st = {
      today: await p.locator('#stat-today').innerText(),
      total: await p.locator('#stat-total').innerText(),
      recent: await p.locator('#recent-list li').count(),
      empty: await p.locator('#recent-empty').isVisible(),
    };
    await p.close();
    return st;
  };
  const storedCounts = () =>
    sw.evaluate(async () => {
      const s = await chrome.storage.sync.get(['totalBlocked', 'todayBlocked']);
      const h = (await chrome.storage.local.get('ap_history')).ap_history || [];
      return { total: s.totalBlocked, today: s.todayBlocked, history: h.map(e => e.action) };
    });
  await harness();
  await page.fill('#ed-textarea', '');
  const openShown = await paste('#ed-textarea', SECRET);
  const whileOpen = await popupCounts();
  check(
    'Warning open: popup counters 0 and no history',
    openShown &&
      whileOpen.today === '0' &&
      whileOpen.total === '0' &&
      whileOpen.recent === 0 &&
      whileOpen.empty &&
      (await history()).length === 0,
    JSON.stringify(whileOpen),
  );
  await page.bringToFront();
  await block();
  await page.waitForTimeout(300);
  const afterDecision = await popupCounts();
  check(
    'After the decision: counters 1 and one history entry',
    afterDecision.today === '1' && afterDecision.total === '1' && afterDecision.recent === 1 && !afterDecision.empty,
    JSON.stringify(afterDecision),
  );
  await page.bringToFront();

  // Leaving the page with the warning open counts as blocked, once
  await page.fill('#ed-textarea', '');
  const leaveShown = await paste('#ed-textarea', SECRET);
  const beforeLeave = await storedCounts();
  await harness();
  await page.waitForTimeout(300);
  const afterLeave = await storedCounts();
  check(
    'Leaving the page with the warning open: counted and recorded once as blocked',
    leaveShown &&
      beforeLeave.total === 1 &&
      beforeLeave.history.length === 1 &&
      afterLeave.total === 2 &&
      afterLeave.today === 2 &&
      JSON.stringify(afterLeave.history) === '["blocked","blocked"]',
    JSON.stringify([beforeLeave, afterLeave]),
  );

  // Closing the tab with the warning open counts as blocked, once
  const closing = await ctx.newPage();
  await closing.goto(`${base}/harness.html`);
  await closing.waitForTimeout(600);
  await closing.click('#ed-textarea');
  await closing.evaluate(t => navigator.clipboard.writeText(t), SECRET);
  await closing.keyboard.press('Control+V');
  let closeShown = false;
  try {
    await closing.waitForSelector(OVERLAY, { timeout: 3000, state: 'attached' });
    closeShown = true;
  } catch {
    /* not shown */
  }
  await closing.close({ runBeforeUnload: false });
  await page.waitForTimeout(500);
  const afterClose = await storedCounts();
  check(
    'Closing the tab with the warning open: counted and recorded once as blocked',
    closeShown && afterClose.total === 3 && afterClose.today === 3 && afterClose.history.length === 3,
    JSON.stringify(afterClose),
  );
  await page.bringToFront();
  await sw.evaluate(async () => chrome.storage.local.set({ ap_history: [] }));

  console.log('Real ProseMirror');
  await page.goto(`${base}/prosemirror.html`);
  await page.waitForTimeout(800);
  await page.click('.ProseMirror');
  await page.keyboard.type('Start ');
  // No second click: since prosemirror-view 1.44, a click behind a trailing space
  // puts the cursor before it in Chrome (also when typing, without the extension).
  await paste('.ProseMirror', `key ${SECRET} end`, { click: false });
  await pasteAnyway();
  await page.keyboard.type(' weiter');
  const doc = await page.evaluate(() => window.view.state.doc.textContent);
  check('Text in document model, cursor after it', doc === `Start key ${SECRET} end weiter`, `(doc="${doc}")`);
} finally {
  await ctx.close();
  server.close();
  fs.rmSync(extDir, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
