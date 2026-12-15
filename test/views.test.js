import { test } from 'node:test'
import assert from 'node:assert/strict'
import { accountView, riskGroups, scoreTrend, domainRows } from '../public/views.js'

const f = (id, severity, status = 'fail', resource = { type: 'firewall', id: 1, name: 'fw' }, extra = {}) => ({ id, severity, status, control: id.startsWith('WAF') ? 'WAF' : 'TLS', title: id, resource, key: `${id}|${resource.type}:${resource.id}`, ...extra })
const scan = (at, score, findings) => ({ at, summary: { score, counts: {} }, findings, links: {} })

const saved = {
  targets: {
    1: {
      id: 1,
      name: 'shop',
      domains: ['shop.example.com', '*.example.com'],
      scans: [
        scan('2026-12-10T10:00:00Z', 40, [f('WAF-MODE', 'critical'), f('TLS-MIN', 'medium')]),
        scan('2026-12-15T10:00:00Z', 60, [
          f('WAF-MODE', 'critical'),
          f('TLS-CERT-EXP', 'high', 'fail', { type: 'certificate', id: 7, name: 'c' }, { data: { days: 5 } }),
          f('HDR-GRADE', 'medium', 'fail', { type: 'domain', id: 'shop.example.com', name: 'shop.example.com' }, { data: { grade: 'C', missing: [] } }),
          f('DNS-AZION', 'high', 'pass', { type: 'domain', id: 'shop.example.com', name: 'shop.example.com' }),
        ]),
      ],
    },
    2: {
      id: 2,
      name: 'blog',
      domains: ['blog.example.com'],
      scans: [scan('2026-12-15T11:00:00Z', 90, [f('WAF-MODE', 'critical'), f('TLS-MIN', 'medium', 'pass')])],
    },
    3: { id: 3, name: 'never', scans: [] },
  },
}

test('accountView averages the latest scores and counts open risks', () => {
  const v = accountView(saved)
  assert.equal(v.entries.length, 2)
  assert.equal(v.score, 75)
  assert.deepEqual(v.counts, { critical: 2, high: 1, medium: 1, low: 0 })
  assert.equal(v.resolved, 1, 'TLS-MIN on shop was resolved')
})

test('riskGroups ranks by severity weight times workloads', () => {
  const groups = riskGroups(accountView(saved).open)
  assert.equal(groups[0].id, 'WAF-MODE')
  assert.equal(groups[0].workloads.size, 2)
  assert.equal(groups[0].title, 'Switch the WAF to Blocking')
  assert.deepEqual(groups.map((g) => g.id), ['WAF-MODE', 'TLS-CERT-EXP', 'HDR-GRADE'])
})

test('scoreTrend uses each workload latest scan up to the day', () => {
  assert.deepEqual(scoreTrend(Object.values(saved.targets).filter((e) => e.scans.length)), [
    { label: '10/12', value: 40 },
    { label: '15/12', value: 75 },
  ])
})

test('domainRows joins the workload certificate and domain checks, worst first, without wildcards', () => {
  const rows = domainRows(saved)
  assert.deepEqual(rows.map((r) => r.host), ['shop.example.com', 'blog.example.com'])
  assert.equal(rows[0].cert.data.days, 5)
  assert.equal(rows[0].headers.data.grade, 'C')
  assert.equal(rows[0].checked, true)
  assert.equal(rows[1].checked, false, 'blog was scanned before domain checks')
})

test('a group mixing static and dynamic workloads shows the standard recommendation', () => {
  const open = [
    { ...f('FW-MISSING', 'critical'), recommendation: 'static only text', workload: { id: 1, name: 'a' } },
    { ...f('FW-MISSING', 'critical'), recommendation: 'standard text', workload: { id: 2, name: 'b' } },
  ]
  assert.match(riskGroups(open)[0].recommendation, /Attach a Firewall to the workload deployment with WAF in Blocking/)
  assert.equal(riskGroups([open[0]])[0].recommendation, 'static only text')
})

test('shortDetail drops what the row already shows', async () => {
  const { shortDetail } = await import('../public/views.js')
  const f = { detail: 'Rule "Trinity WAF learning abertura-dev.ctbz.com.br" applies WAF #50890 in logging mode.', resource: { name: 'Trinity WAF learning abertura-dev.ctbz.com.br' } }
  assert.equal(shortDetail(f), 'WAF #50890 in Logging')
  assert.equal(shortDetail({ detail: 'Valid until 2021-10-24 (-1878 days).', resource: { name: 'cert' } }), 'Valid until 2021-10-24 (-1878 days)')
  assert.equal(shortDetail({ detail: '', resource: { name: 'x' } }), '')
})
