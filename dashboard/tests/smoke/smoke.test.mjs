// Dashboard smoke test against a real backend: every role opens the pages it
// may see. A page fails on a console error, an uncaught exception, a redirect
// or an empty page. A second check renders the charts with large values: no
// y-axis label may stick out of its chart.
//
// Organisations: requests carry the session's organisation, a token from
// before 0.3 or for another organisation ends on the login page, and the
// organisation switch exists only with MULTI_TENANT (second backend, MT_BASE_URL).
//
// Usage: node smoke.test.mjs <base-url>   (users and events from seed.py)
// Env: SECRET_KEY (signs the old-format token), MT_BASE_URL (optional).
import { createHmac, randomUUID } from 'node:crypto'
import { chromium } from 'playwright'

const BASE = process.argv[2] || 'http://127.0.0.1:8000'
const MT_BASE = process.env.MT_BASE_URL || ''
const SECOND_ORG = 'Smoke second org'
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
  'viewer-dev': ['/my-events'],
  multi: ['/dashboard', '/risk'],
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

// One login per user and backend: logins are rate limited per IP (10 a minute)
const sessions = new Map()
async function session(role, base = BASE) {
  const key = `${base} ${role}`
  if (!sessions.has(key)) sessions.set(key, await login(role, base))
  return sessions.get(key)
}

async function login(role, base) {
  const r = await fetch(`${base}/api/v1/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: `smoke-${role}`, password: PASSWORD }),
  })
  if (!r.ok) throw new Error(`login smoke-${role}: ${r.status}`)
  const body = await r.json()
  if (!body.access_token) throw new Error(`login smoke-${role}: no token (org_required ${body.org_required})`)
  return { token: body.access_token, org: body.org_id }
}

async function token(role) {
  return (await session(role)).token
}

// Stores the session once per tab (not again after a redirect to /login)
async function contextWith(browser, s) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } })
  await ctx.addInitScript(s => {
    localStorage.setItem('dashboard_lang', 'en')
    if (sessionStorage.getItem('smoke_seeded')) return
    sessionStorage.setItem('smoke_seeded', '1')
    localStorage.setItem('ap_token', s.token)
    if (s.org) localStorage.setItem('ap_org', s.org)
    else localStorage.removeItem('ap_org')
  }, s)
  return ctx
}

async function pageAs(browser, role, base = BASE) {
  const ctx = await contextWith(browser, await session(role, base))
  return [ctx, await ctx.newPage()]
}

// A dashboard token as issued before 0.3: signed correctly, but without an organisation
function oldToken(username) {
  const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url')
  const head = b64({ alg: 'HS256', typ: 'JWT' })
  const body = b64({ sub: username, exp: Math.floor(Date.now() / 1000) + 3600, jti: randomUUID().replace(/-/g, '') })
  const sig = createHmac('sha256', process.env.SECRET_KEY || '')
    .update(`${head}.${body}`)
    .digest('base64url')
  return `${head}.${body}.${sig}`
}

const rootText = async page => (await page.locator('#root').innerText()).trim()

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

  console.log('Viewer scope')
  {
    const [ctx, page] = await pageAs(browser, 'viewer')
    await page.goto(BASE + '/my-events', { waitUntil: 'networkidle' })
    const text = await rootText(page)
    check('viewer without devices sees the empty state', text.includes('No devices are assigned to you yet'), [
      text.slice(0, 200),
    ])
    await ctx.close()
  }
  {
    const [ctx, page] = await pageAs(browser, 'viewer-dev')
    await page.goto(BASE + '/my-events', { waitUntil: 'networkidle' })
    const text = await rootText(page)
    check(
      'viewer with a device sees its events, no empty state',
      !text.includes('No devices are assigned to you yet') && text.includes('Recent events'),
      [text.slice(0, 200)],
    )
    await ctx.close()
  }

  console.log('Admins')
  {
    const [ctx, page] = await pageAs(browser, 'admin')
    await page.goto(BASE + '/users', { waitUntil: 'networkidle' })
    const notice = await page.getByText('This organisation has only one admin.', { exact: false }).count()
    const role = await page.getByText('management', { exact: true }).count()
    check('single admin sees the only-one-admin notice on /users', notice === 1, [`notice ${notice}`])
    check('/users still shows the role of each user', role > 0, [`management badges ${role}`])
    await ctx.close()
  }

  console.log('Organisation of the session')
  {
    const s = await session('admin')
    const ctx = await contextWith(browser, s)
    const page = await ctx.newPage()
    const sent = []
    page.on('request', r => {
      if (r.url().includes('/api/v1/') && r.headers().authorization) sent.push(r.headers()['x-antipastar-org'])
    })
    await page.goto(BASE + '/dashboard', { waitUntil: 'networkidle' })
    check('every API request names the organisation of the session', sent.length > 0 && sent.every(o => o === s.org), [
      `org ${s.org}`,
      `sent ${[...new Set(sent)].join(', ')}`,
    ])
    await ctx.close()
  }
  {
    // Session stored under the keys of the former product name: moved once to the new keys
    const s = await session('admin')
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } })
    await ctx.addInitScript(s => {
      localStorage.setItem('dashboard_lang', 'en')
      if (sessionStorage.getItem('smoke_seeded')) return
      sessionStorage.setItem('smoke_seeded', '1')
      localStorage.setItem('pg_token', s.token)
      localStorage.setItem('pg_org', s.org)
    }, s)
    const page = await ctx.newPage()
    await page.goto(BASE + '/dashboard', { waitUntil: 'networkidle' })
    const at = new URL(page.url()).pathname
    const stored = await page.evaluate(() =>
      ['ap_token', 'ap_org', 'pg_token', 'pg_org'].map(k => localStorage.getItem(k)),
    )
    check(
      'a session under the old storage keys is moved to the new keys',
      at === '/dashboard' && stored[0] === s.token && stored[1] === s.org && stored[2] === null && stored[3] === null,
      [`at ${at}, new ${!!stored[0]} / ${stored[1]}, old ${!!stored[2]} / ${stored[3]}`],
    )
    await ctx.close()
  }
  for (const [name, s] of [
    ['a token from before 0.3 (no organisation)', { token: oldToken('smoke-admin'), org: null }],
    ['a token for another organisation (auth.org_mismatch)', { ...(await session('admin')), org: randomUUID() }],
  ]) {
    const ctx = await contextWith(browser, s)
    const page = await ctx.newPage()
    await page.goto(BASE + '/dashboard', { waitUntil: 'networkidle' })
    await page.waitForURL('**/login', { timeout: 10000 }).catch(() => {})
    const at = new URL(page.url()).pathname
    const left = await page.evaluate(() => [localStorage.getItem('ap_token'), localStorage.getItem('ap_org')])
    const form = await page.locator('#login-user').count()
    check(`${name} ends on the login page`, at === '/login' && form === 1 && !left[0] && !left[1], [
      `at ${at}, form ${form}, stored ${left.join(' / ')}`,
    ])
    await ctx.close()
  }

  console.log('Organisation switch')
  // Single-tenant install: never shown, also for a member of two organisations
  for (const role of ['admin', 'multi']) {
    const [ctx, page] = await pageAs(browser, role)
    await page.goto(BASE + '/dashboard', { waitUntil: 'networkidle' })
    const switcher = await page.getByLabel('Organisation', { exact: true }).count()
    check(`single-tenant: no organisation switch for ${role}`, switcher === 0, [`switch ${switcher}`])
    await ctx.close()
  }
  if (!MT_BASE) {
    check('MULTI_TENANT backend available (MT_BASE_URL)', false, ['MT_BASE_URL is not set'])
  } else {
    {
      const [ctx, page] = await pageAs(browser, 'admin', MT_BASE)
      await page.goto(MT_BASE + '/dashboard', { waitUntil: 'networkidle' })
      const switcher = await page.getByLabel('Organisation', { exact: true }).count()
      check('multi-tenant: no organisation switch with only one organisation', switcher === 0, [`switch ${switcher}`])
      await ctx.close()
    }
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } })
    await ctx.addInitScript(() => localStorage.setItem('dashboard_lang', 'en'))
    const page = await ctx.newPage()
    await page.goto(MT_BASE + '/login', { waitUntil: 'networkidle' })
    await page.locator('#login-user').fill('smoke-multi')
    await page.locator('#login-pass').fill(PASSWORD)
    await page.locator('#login-pass').press('Enter')
    const group = page.getByRole('group', { name: 'Choose an organisation' })
    await group.waitFor({ timeout: 10000 }).catch(() => {})
    const radios = await group.getByRole('radio').count()
    const second = page.getByRole('radio', { name: new RegExp(SECOND_ORG) })
    const secondId = (await second.count()) ? await second.getAttribute('value') : null
    check('multi-tenant login: member of two organisations chooses one', radios === 2 && !!secondId, [
      `radios ${radios}`,
    ])
    if (secondId) {
      await second.check()
      await page.getByRole('button', { name: 'Continue', exact: true }).click()
      await page.waitForURL('**/dashboard', { timeout: 10000 }).catch(() => {})
      // Client-side navigation: wait for the top bar, not for a page load
      const switcher = page.getByLabel('Organisation', { exact: true })
      await switcher.waitFor({ timeout: 10000 }).catch(() => {})
      const options = (await switcher.count()) ? await switcher.locator('option').count() : 0
      const current = options ? await switcher.inputValue() : null
      const stored = await page.evaluate(() => localStorage.getItem('ap_org'))
      check(
        'multi-tenant: signed in to the chosen organisation, switch lists both',
        new URL(page.url()).pathname === '/dashboard' && options === 2 && current === secondId && stored === secondId,
        [`at ${new URL(page.url()).pathname}, options ${options}, current ${current}, stored ${stored}`],
      )
      if (options === 2) {
        const otherId = await switcher
          .locator('option')
          .evaluateAll((os, id) => os.find(o => o.value !== id)?.value, secondId)
        await Promise.all([page.waitForEvent('load'), switcher.selectOption(otherId)])
        await page.waitForLoadState('networkidle')
        await page
          .getByLabel('Organisation', { exact: true })
          .waitFor({ timeout: 10000 })
          .catch(() => {})
        const now = await page.evaluate(() => localStorage.getItem('ap_org'))
        const shown = (await page.getByLabel('Organisation', { exact: true }).count())
          ? await page.getByLabel('Organisation', { exact: true }).inputValue()
          : null
        const me = await page.evaluate(async () => {
          const r = await fetch('/api/v1/auth/me', {
            headers: {
              Authorization: `Bearer ${localStorage.getItem('ap_token')}`,
              'X-Antipastar-Org': localStorage.getItem('ap_org'),
            },
          })
          return r.ok ? (await r.json()).org.id : `status ${r.status}`
        })
        check(
          'multi-tenant: switching replaces the token and reloads',
          now === otherId && shown === otherId && me === otherId,
          [`stored ${now}, shown ${shown}, me ${me}, expected ${otherId}`],
        )
      }
    }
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
