// Antipastar – options.js
// The user's own settings: site exceptions, rule categories, severity threshold,
// language, and the local history. Everything stays in chrome.storage (prefs.js).
// The organisation's policy always wins: settings that could weaken protection
// are locked when enforce or allow_bypass=false is set, and a site with a domain
// rule of the organisation cannot get a local exception.

document.addEventListener('DOMContentLoaded', async () => {
  await initI18n();

  const $ = id => document.getElementById(id);
  $('about-version').textContent =
    `${PRODUCT_NAME} ${chrome.runtime.getManifest().version_name || chrome.runtime.getManifest().version}`;
  const POLICY_DEFAULT = { mode: 'standalone', enforce: false, allow_bypass: true };
  const state = {
    prefs: defaultPrefs(),
    policy: { ...POLICY_DEFAULT },
    policyLoaded: false,
    domainRules: [],
    history: [],
    org: AP_FALLBACK_LANG,
    orgManaged: false,
  };
  // Last prefs known to be stored: restored when a save fails
  let savedPrefs = structuredClone(state.prefs);
  // Saves run one after another, so savedPrefs is always what storage holds
  let saving = Promise.resolve(true);
  let writing = null; // prefs of the write in progress
  // Counts rollbacks after failed saves: a change made before a rollback is lost
  let rollbacks = 0;

  // The prefs (storage.sync) are only read on the save chain, so a reload never
  // overwrites a change that is still being written or queued.
  async function loadPrefs() {
    // Old key until background.js has moved it (prefs.js, storedValue)
    const sync = await chrome.storage.sync.get(withLegacyKeys([AP_PREFS_KEY]));
    state.prefs = normalizePrefs(storedValue(sync, AP_PREFS_KEY));
    savedPrefs = structuredClone(state.prefs);
  }

  async function loadLocal() {
    const local = await chrome.storage.local.get(
      withLegacyKeys([AP_POLICY_KEY, 'domain_rules', AP_HISTORY_KEY, AP_ORG_LANG_KEY, AP_ORG_MANAGED_KEY]),
    );
    const policy = storedValue(local, AP_POLICY_KEY);
    const history = storedValue(local, AP_HISTORY_KEY);
    state.policyLoaded = !!policy && typeof policy === 'object';
    state.policy = state.policyLoaded ? { ...POLICY_DEFAULT, ...policy } : { ...POLICY_DEFAULT };
    state.domainRules = Array.isArray(local.domain_rules) ? local.domain_rules : [];
    state.history = Array.isArray(history) ? history : [];
    state.org = local[AP_ORG_LANG_KEY] || AP_FALLBACK_LANG;
    state.orgManaged = local[AP_ORG_MANAGED_KEY] === true;
  }

  // Expired 1-hour exceptions are removed when the page opens.
  async function pruneExpired() {
    const now = Date.now();
    const sites = Object.fromEntries(
      Object.entries(state.prefs.sites).filter(([, until]) => siteExceptionActive(until, now)),
    );
    if (Object.keys(sites).length !== Object.keys(state.prefs.sites).length) {
      state.prefs.sites = sites;
      await savePrefs(false);
    }
  }

  // Returns false when storage.sync refuses the write (e.g. quota): the page
  // then shows the stored settings again and an error. Also false when an earlier
  // save failed after this change was made: the rollback has dropped it.
  // Each save writes the prefs as they are when its turn comes. A failed save
  // rolls the page back to savedPrefs, which (saves being sequential) is what
  // storage holds; a save queued behind it then finds nothing left to write,
  // so the failed change cannot reach storage through it.
  function savePrefs(announce = true) {
    const rollbacksBefore = rollbacks;
    saving = saving.then(async () => {
      if (rollbacks !== rollbacksBefore) return false;
      const snapshot = structuredClone(state.prefs);
      if (JSON.stringify(snapshot) === JSON.stringify(savedPrefs)) return true;
      writing = snapshot;
      try {
        await chrome.storage.sync.set({ [AP_PREFS_KEY]: snapshot });
      } catch {
        writing = null;
        rollbacks++;
        const focused = document.activeElement && document.activeElement.id;
        state.prefs = structuredClone(savedPrefs);
        renderSites();
        renderCategories();
        renderSeverity();
        if (focused && $(focused)) $(focused).focus();
        say(t('opt_save_failed'));
        return false;
      }
      writing = null;
      savedPrefs = snapshot;
      if (announce) say(t('opt_saved'));
      return true;
    });
    return saving;
  }

  function say(text) {
    const s = $('status');
    s.textContent = '';
    // Re-set so screen readers announce the same message again
    setTimeout(() => (s.textContent = text), 30);
  }

  // Domain rule of the organisation that covers this site (exception or wildcard).
  function orgRuleFor(site) {
    const host = site.startsWith('*.') ? site.slice(2) : site;
    return state.domainRules.find(r => {
      if (!r || !r.pattern || !r.mode) return false;
      const pattern = String(r.pattern).toLowerCase().trim();
      const ruleHost = pattern.startsWith('*.') ? pattern.slice(2) : pattern;
      return siteMatches(pattern, host) || siteMatches(site, ruleHost);
    });
  }

  // With enforce or allow_bypass=false the content script ignores every local
  // setting (siteDecision); the page shows them as not in effect.
  const locked = () => prefsLocked(state.policy);
  // Like content.js: until the organisation's rules are known (ap_policy stored and,
  // connected to a server, its rules fetched once) no local setting applies.
  const orgKnown = () => state.policyLoaded && state.policy.org_rules_known !== false;
  const notApplied = () => locked() || !orgKnown();
  const notInEffect = () => {
    const warn = document.createElement('span');
    warn.className = 'warn';
    warn.textContent = t('opt_not_in_effect');
    return warn;
  };

  // ── Locks ───────────────────────────────────────────────────────
  function renderLocks() {
    const on = locked();
    for (const badge of document.querySelectorAll('[data-managed]')) {
      badge.textContent = t('mode_managed');
      badge.hidden = !on;
    }
    const hint = $('managed-hint');
    hint.textContent = t('opt_managed_hint');
    hint.hidden = !on;
    for (const el of document.querySelectorAll('#site-form input, #site-form select, #site-form button')) {
      el.disabled = on;
    }
  }

  // ── Sites ───────────────────────────────────────────────────────
  function siteState(until) {
    if (until === 0) return t('opt_site_mode_always');
    if (!siteExceptionActive(until)) return t('opt_site_expired');
    return t('opt_site_until', { time: formatTime(until, { timeStyle: 'short' }) });
  }

  function renderSites() {
    const list = $('site-list');
    list.textContent = '';
    const entries = Object.entries(state.prefs.sites).sort(([a], [b]) => a.localeCompare(b));
    $('sites-empty').hidden = entries.length > 0;
    for (const [site, until] of entries) {
      const li = document.createElement('li');
      const name = document.createElement('span');
      name.className = 'site-name';
      name.textContent = site;
      const st = document.createElement('span');
      st.className = 'site-state';
      st.textContent = siteState(until);
      if (notApplied()) st.appendChild(notInEffect());
      else if (orgRuleFor(site)) {
        const warn = document.createElement('span');
        warn.className = 'warn';
        warn.textContent = t('opt_site_not_applied');
        st.appendChild(warn);
      }
      const mode = document.createElement('select');
      mode.setAttribute('aria-label', `${t('opt_site_mode_label')}: ${site}`);
      for (const [value, key] of [
        ['normal', 'opt_site_mode_normal'],
        ['hour', 'opt_site_mode_hour'],
        ['always', 'opt_site_mode_always'],
      ]) {
        const o = document.createElement('option');
        o.value = value;
        o.textContent = t(key);
        mode.appendChild(o);
      }
      mode.value = until === 0 ? 'always' : 'hour';
      mode.disabled = locked();
      mode.addEventListener('change', async () => {
        if (mode.value === 'normal') delete state.prefs.sites[site];
        else state.prefs.sites[site] = mode.value === 'always' ? 0 : Date.now() + AP_HOUR_MS;
        await savePrefs();
        renderSites();
      });
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.textContent = t('opt_site_remove');
      remove.setAttribute('aria-label', t('opt_site_remove_label', { site }));
      remove.disabled = locked();
      remove.addEventListener('click', async () => {
        delete state.prefs.sites[site];
        await savePrefs();
        renderSites();
        $('site-input').focus();
      });
      li.append(name, st, mode, remove);
      list.appendChild(li);
    }
  }

  $('site-form').addEventListener('submit', async e => {
    e.preventDefault();
    if (locked()) return;
    const input = $('site-input');
    const error = $('site-error');
    const site = normalizeSite(input.value);
    error.textContent = '';
    input.removeAttribute('aria-invalid');
    if (!site) {
      error.textContent = t('opt_site_invalid');
      input.setAttribute('aria-invalid', 'true');
      input.focus();
      return;
    }
    if (orgRuleFor(site)) {
      error.textContent = t('opt_site_org_rule');
      input.setAttribute('aria-invalid', 'true');
      input.focus();
      return;
    }
    if (!Object.hasOwn(state.prefs.sites, site) && Object.keys(state.prefs.sites).length >= AP_SITES_MAX) {
      error.textContent = t('opt_site_limit', { n: AP_SITES_MAX });
      input.setAttribute('aria-invalid', 'true');
      input.focus();
      return;
    }
    state.prefs.sites[site] = $('site-mode').value === 'always' ? 0 : Date.now() + AP_HOUR_MS;
    if (!(await savePrefs())) return;
    input.value = '';
    renderSites();
  });

  // ── Categories ──────────────────────────────────────────────────
  function renderCategories() {
    const list = $('cat-list');
    list.textContent = '';
    for (const [cat, ids] of Object.entries(AP_CATEGORIES)) {
      const li = document.createElement('li');
      const box = document.createElement('input');
      box.type = 'checkbox';
      box.id = 'cat-' + cat;
      box.checked = !state.prefs.off_categories.includes(cat);
      box.disabled = locked();
      box.addEventListener('change', async () => {
        const off = new Set(state.prefs.off_categories);
        if (box.checked) off.delete(cat);
        else off.add(cat);
        state.prefs.off_categories = Object.keys(AP_CATEGORIES).filter(c => off.has(c));
        await savePrefs();
      });
      const label = document.createElement('label');
      label.htmlFor = box.id;
      const name = document.createElement('span');
      name.className = 'name';
      name.textContent = t('opt_cat_' + cat);
      const sub = document.createElement('span');
      sub.className = 'sub';
      sub.textContent = `${t('opt_cat_' + cat + '_desc')} · ${t('opt_cat_rules', { n: ids.length })}`;
      label.append(name, sub);
      if (notApplied() && !box.checked) label.appendChild(notInEffect());
      li.append(box, label);
      list.appendChild(li);
    }
  }

  // ── Severity threshold ──────────────────────────────────────────
  function renderSeverity() {
    const list = $('sev-list');
    list.textContent = '';
    for (const sev of ['low', 'medium', 'high', 'critical']) {
      const li = document.createElement('li');
      const radio = document.createElement('input');
      radio.type = 'radio';
      radio.name = 'min-severity';
      radio.id = 'sev-' + sev;
      radio.value = sev;
      radio.checked = state.prefs.min_severity === sev;
      radio.disabled = locked();
      radio.addEventListener('change', async () => {
        if (!radio.checked) return;
        state.prefs.min_severity = sev;
        await savePrefs();
      });
      const label = document.createElement('label');
      label.htmlFor = radio.id;
      const name = document.createElement('span');
      name.className = 'name';
      name.textContent = t('opt_sev_' + sev);
      label.appendChild(name);
      if (notApplied() && radio.checked && sev !== 'low') label.appendChild(notInEffect());
      li.append(radio, label);
      list.appendChild(li);
    }
  }

  // ── Language ────────────────────────────────────────────────────
  function renderLang() {
    const select = $('lang-select');
    select.textContent = '';
    for (const code of selectableLangs({ org: state.org, managed: state.orgManaged })) {
      const o = document.createElement('option');
      o.value = code;
      o.lang = code;
      o.textContent = psLocales()[code].lang_name;
      select.appendChild(o);
    }
    select.value = getI18nLang();
    const note = $('lang-note');
    note.textContent = state.orgManaged ? t('opt_lang_org', { lang: psLocales()[state.org].lang_name }) : '';
    note.hidden = !state.orgManaged;
  }

  $('lang-select').addEventListener('change', async e => {
    // background.js resolves the choice to ui_lang; the page follows via storage.onChanged
    await chrome.storage.sync.set({ [AP_OVERRIDE_KEY]: e.target.value });
  });

  // ── History ─────────────────────────────────────────────────────
  function renderHistory() {
    const body = $('hist-body');
    body.textContent = '';
    const rows = state.history;
    $('hist-empty').hidden = rows.length > 0;
    $('hist-table').hidden = rows.length === 0;
    $('hist-clear').disabled = rows.length === 0;
    for (const entry of rows) {
      const tr = document.createElement('tr');
      const time = document.createElement('td');
      time.className = 'time';
      time.textContent = formatTime(entry.ts);
      const site = document.createElement('td');
      site.className = 'site';
      site.textContent = entry.host || '–';
      const rules = document.createElement('td');
      for (const rule of entry.rules || []) {
        const div = document.createElement('div');
        const dot = document.createElement('span');
        dot.className = 'sev ' + (AP_SEVERITIES.includes(rule.severity) ? rule.severity : 'low');
        dot.setAttribute('aria-hidden', 'true');
        div.append(dot, historyRuleName(rule));
        rules.appendChild(div);
      }
      const action = document.createElement('td');
      action.className = 'action-' + entry.action;
      action.textContent = actionLabel(entry.action);
      tr.append(time, site, rules, action);
      body.appendChild(tr);
    }
  }

  // Cleared by background.js on the same chain as new entries, so an entry
  // being written cannot bring the old list back.
  $('hist-clear').addEventListener('click', async () => {
    let res = null;
    try {
      res = await chrome.runtime.sendMessage({ type: 'HISTORY_CLEAR' });
    } catch {
      /* answered below */
    }
    if (!res || res.ok !== true) {
      $('hist-status').textContent = t('opt_hist_clear_failed');
      return;
    }
    state.history = [];
    renderHistory();
    $('hist-status').textContent = t('opt_hist_cleared');
  });

  function renderAll() {
    applyI18n();
    document.title = t('opt_title');
    // Standalone sends nothing; with reporting the organisation's policy describes what is sent
    $('intro').textContent = t(state.policy.reporting === true ? 'opt_intro_server' : 'opt_intro');
    renderLocks();
    renderSites();
    renderCategories();
    renderSeverity();
    renderLang();
    renderHistory();
  }

  await Promise.all([loadPrefs(), loadLocal()]);
  await pruneExpired();
  renderAll();

  function rerender() {
    const focused = document.activeElement && document.activeElement.id;
    renderAll();
    if (focused && $(focused)) $(focused).focus();
  }

  chrome.storage.onChanged.addListener(async (changes, area) => {
    if (area === 'local' && changes[AP_LANG_KEY]) setI18nLang(changes[AP_LANG_KEY].newValue);
    if (area === 'sync' && changes[AP_PREFS_KEY]) {
      // Our own save: the page already shows it, or a newer change is queued behind it
      const stored = JSON.stringify(normalizePrefs(changes[AP_PREFS_KEY].newValue));
      if ([state.prefs, savedPrefs, writing].some(p => p && JSON.stringify(p) === stored)) return;
      // Changed elsewhere (another tab or device): read it after the saves in flight
      saving = saving.then(async () => {
        await loadPrefs();
        rerender();
        return true;
      });
      return;
    }
    const localChanged =
      area === 'local' &&
      (changes[AP_POLICY_KEY] ||
        changes.domain_rules ||
        changes[AP_HISTORY_KEY] ||
        changes[AP_LANG_KEY] ||
        changes[AP_ORG_LANG_KEY] ||
        changes[AP_ORG_MANAGED_KEY]);
    if (!localChanged) return;
    // Local keys only: the prefs on the page stay as they are
    await loadLocal();
    rerender();
  });
});
