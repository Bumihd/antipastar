// Dashboard smoke test against a real backend: every role opens the pages it
// may see. A page fails on a console error, an uncaught exception, a redirect
// or an empty page. A second check renders the charts with large values: no
// y-axis label may stick out of its chart.
//
// Usage: node smoke.test.mjs <base-url>   (users and events from seed.py)
import { chromium } from 'playwright'

const BASE = process.argv[2] || 'http://127.0.0.1:8000'
const PASSWORD = 'smoke-test-password-1'
const COMMON = ['/2fa', '/change-password', '/api-access', '/docs', '/api-docs']
const PAGES = {
  admin: [
    '/dashboard',
    '/events',
    '/devices',
    '/domain-rules',
    '/detection-rules',
    '/siem',
    '/api-keys',
    '/users',
    '/users/new',
    '/build',
    '/settings',
    '/risk',
    '/privacy',
    '/viewer-assignments',
    '/mdm-guide',
    ...COMMON,
  ],
  itsec: ['/dashboard', '/events', '/devices', '/siem', '/risk', '/privacy', '/viewer-assignments', ...COMMON],
  management: ['/dashboard', '/risk', ...COMMON],
  dataprivacy: ['/dashboard', '/privacy', '/siem', ...COMMON],
  viewer: ['/my-events', ...COMMON],
}

let passed = 0,
  failed = 0
function check(name, ok, details = []) {
  if (ok) {
    passed++
    console.log(`  ok   ${name}`)
    return
  }
  failed++
  console.log(`  FAIL ${name}`)
  for (const d of details) console.log(`       ${String(d).slice(0, 300)}`)
}

async function token(role) {
  const r = await fetch(`${BASE}/api/v1/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: `smoke-${role}`, password: PASSWORD }),
  })
  if (!r.ok) throw new Error(`login smoke-${role}: ${r.status}`)
  return (await r.json()).access_token
}

async function pageAs(browser, role) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await ctx.addInitScript(t => localStorage.setItem('pg_token', t), await token(role))
  return [ctx, await ctx.newPage()]
}

// One SIEM integration, so /siem renders a row for every role (kind "file"
// needs no secret and therefore no INTEGRATIONS_KEY)
const SIEM_NAME = 'smoke-file'
{
  const r = await fetch(`${BASE}/api/v1/admin/siem/integrations`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${await token('itsec')}` },
    body: JSON.stringify({ name: SIEM_NAME, kind: 'file' }),
  })
  if (r.status !== 201) throw new Error(`create SIEM integration: ${r.status}`)
}

const browser = await chromium.launch()
try {
  console.log('Pages per role')
  for (const [role, paths] of Object.entries(PAGES)) {
    const [ctx, page] = await pageAs(browser, role)
    for (const p of paths) {
      const errors = []
      const onConsole = m => {
        if (m.type() === 'error') errors.push(m.text())
      }
      const onError = e => errors.push(`pageerror: ${e.message}`)
      page.on('console', onConsole)
      page.on('pageerror', onError)
      await page.goto(BASE + p, { waitUntil: 'networkidle' })
      await page.waitForTimeout(400)
      const at = new URL(page.url()).pathname
      const text = (await page.locator('#root').innerText()).trim()
      page.off('console', onConsole)
      page.off('pageerror', onError)
      if (at !== p) errors.push(`redirected to ${at}`)
      if (text.length < 20) errors.push('empty page')
      check(`${role} ${p}`, errors.length === 0, errors)
    }
    await ctx.close()
  }

  console.log('Settings')
  {
    const [ctx, page] = await pageAs(browser, 'admin')
    await page.goto(BASE + '/settings', { waitUntil: 'networkidle' })
    const text = await page.locator('#root').innerText()
    check('/settings shows the Apache-2.0 license', text.includes('Apache-2.0') && !text.includes('MIT'))
    await ctx.close()
  }

  console.log('SIEM integrations')
  // Buttons are cosmetic (the server enforces roles); only itsec/infosec get them
  for (const [role, canWrite] of [
    ['itsec', true],
    ['admin', false],
    ['dataprivacy', false],
  ]) {
    const [ctx, page] = await pageAs(browser, role)
    await ctx.addInitScript(() => localStorage.setItem('dashboard_lang', 'en'))
    await page.goto(BASE + '/siem', { waitUntil: 'networkidle' })
    const row = await page.getByRole('cell', { name: SIEM_NAME, exact: true }).count()
    const create = await page.getByRole('button', { name: 'New integration', exact: true }).count()
    const del = await page.getByRole('button', { name: `Delete: ${SIEM_NAME}`, exact: true }).count()
    const test = await page.getByRole('button', { name: `Send test event: ${SIEM_NAME}`, exact: true }).count()
    check(
      `${role} /siem: row shown, ${canWrite ? 'create, test and delete buttons' : 'no create, test or delete button'}`,
      row === 1 && create > 0 === canWrite && del > 0 === canWrite && test > 0 === canWrite,
      [`row ${row}, create ${create}, delete ${del}, test ${test}`],
    )
    await ctx.close()
  }

  console.log('Chart axes with large values')
  const trend = Array.from({ length: 30 }, (_, i) => ({
    date: `2026-11-${String(i + 1).padStart(2, '0')}`,
    count: i * 410,
  }))
  const stats = {
    total_events: 98765,
    blocked_today: 1234,
    devices: 321,
    week_total: 12345,
    trend,
    top_rules: [{ rule_id: 'aws_access_key', count: 12345 }],
    by_severity: [
      { severity: 'critical', count: 12345 },
      { severity: 'high', count: 8000 },
      { severity: 'medium', count: 950 },
      { severity: 'low', count: 12 },
    ],
  }
  const [ctx, page] = await pageAs(browser, 'admin')
  await page.route('**/api/v1/admin/stats', r => r.fulfill({ json: stats }))
  for (const p of ['/dashboard', '/risk']) {
    await page.goto(BASE + p, { waitUntil: 'networkidle' })
    await page.waitForTimeout(1200) // chart animation
    const outside = await page.evaluate(() =>
      [...document.querySelectorAll('svg.recharts-surface')].flatMap(svg => {
        const box = svg.getBoundingClientRect()
        return [...svg.querySelectorAll('.recharts-yAxis-tick-labels .recharts-cartesian-axis-tick-value')]
          .filter(t => {
            const b = t.getBoundingClientRect()
            return b.left < box.left - 0.5 || b.top < box.top - 0.5
          })
          .map(t => t.textContent)
      }),
    )
    const ticks = await page.locator('.recharts-yAxis-tick-labels .recharts-cartesian-axis-tick-value').count()
    check(
      `${p}: y-axis labels inside the chart`,
      ticks > 0 && outside.length === 0,
      ticks ? outside.map(t => `cut off: ${t}`) : ['no y-axis labels found'],
    )
  }
  await ctx.close()
} finally {
  await browser.close()
}

console.log(`\n${passed} passed, ${failed} failed`)
process.exit(failed ? 1 : 0)
