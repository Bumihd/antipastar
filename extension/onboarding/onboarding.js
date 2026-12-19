// Antipastar – onboarding.js
// First-install page: what Antipastar does, the privacy promise and a test field.
// content.js runs on this page too and shows the real warning; on extension
// pages it does not count, record or report anything (demo mode).

// AWS's documented example access key ID – not a working key.
const EXAMPLE_KEY = 'AKIA' + 'IOSFODNN7EXAMPLE';

document.addEventListener('DOMContentLoaded', async () => {
  await initI18n();
  const render = () => {
    applyI18n();
    document.title = t('onb_title');
  };
  render();
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'local' && changes[AP_LANG_KEY]) {
      setI18nLang(changes[AP_LANG_KEY].newValue);
      render();
    }
  });

  document.getElementById('example-key').textContent = EXAMPLE_KEY;

  const status = document.getElementById('copy-status');
  document.getElementById('copy').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(EXAMPLE_KEY);
      status.textContent = t('onb_copied');
    } catch {
      // No clipboard access: select the key so Ctrl+C works
      const range = document.createRange();
      range.selectNodeContents(document.getElementById('example-key'));
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
    }
    document.getElementById('try-field').focus();
  });

  document.getElementById('open-settings').addEventListener('click', () => chrome.runtime.openOptionsPage());
});
