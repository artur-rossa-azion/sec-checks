import { test } from 'node:test'
import assert from 'node:assert/strict'
import { yearMonths, consolidateAccounting, projectMonth, coverageRows, accountingCsv, accountingQuery, coverageSplit } from '../public/consumption.js'
import { compact } from '../public/consumption-view.js'

const NOW = new Date(2026, 11, 15, 12) // 15 Dec 2026, local time
const months = yearMonths(NOW)

test('yearMonths covers January to today, the current month partial', () => {
  assert.equal(months.length, 12)
  assert.deepEqual([months[0].start, months[0].end], ['2026-01-01', '2026-01-31'])
  assert.deepEqual([months[11].start, months[11].end, months[11].isCurrent, months[11].days, months[11].monthDays], ['2026-12-01', '2026-12-15', true, 15, 31])
  assert.match(accountingQuery(months), /m12: accountingDetail\(limit: 10000, filter: \{ periodFromGte: "2026-12-01", periodToLte: "2026-12-15"/)
})

test('stock metrics show the last month, flow metrics are summed', () => {
  const { rows } = consolidateAccounting(
    {
      m10: [{ productSlug: 'firewall', metricSlug: 'firewall_rules', sum: 100 }, { productSlug: 'firewall', metricSlug: 'firewall_requests', sum: 10 }],
      m11: [{ productSlug: 'firewall', metricSlug: 'firewall_rules', sum: 120 }, { productSlug: 'firewall', metricSlug: 'firewall_requests', sum: 5 }],
    },
    months,
  )
  const rules = rows.find((r) => r.metric === 'firewall_rules')
  const reqs = rows.find((r) => r.metric === 'firewall_requests')
  assert.equal(rules.total, 120)
  assert.equal(rules.aggregation, 'last')
  assert.equal(reqs.total, 15)
  assert.equal(reqs.unit, 'units')
})

test('cdn_requests joins application_requests when months do not overlap, and stays apart when they do', () => {
  const merged = consolidateAccounting({ m01: [{ productSlug: 'application', metricSlug: 'cdn_requests', sum: 7 }], m02: [{ productSlug: 'application', metricSlug: 'application_requests', sum: 3 }] }, months)
  assert.deepEqual(merged.rows.map((r) => [r.metric, r.total, r.mergedFrom]), [['application_requests', 10, 'cdn_requests']])
  const apart = consolidateAccounting({ m01: [{ productSlug: 'application', metricSlug: 'cdn_requests', sum: 7 }, { productSlug: 'application', metricSlug: 'application_requests', sum: 3 }] }, months)
  assert.equal(apart.rows.length, 2)
  assert.equal(apart.notes.length, 1)
})

test('the current month projects at the daily average; closed months and stock metrics do not', () => {
  const row = { months: { 12: 150 }, aggregation: 'sum' }
  assert.equal(projectMonth(row, months[11]), 310)
  assert.equal(projectMonth(row, months[10]), null)
  assert.equal(projectMonth({ ...row, aggregation: 'last' }, months[11]), null)
})

test('coverageRows computes shares only above 1,000 requests, biggest first', () => {
  const rows = coverageRows({
    all: [
      { workloadId: 1, metricName: 'requests', total: 5851179 },
      { workloadId: 1, metricName: 'waf_requests', total: 1827270 },
      { workloadId: 2, metricName: 'requests', total: 500 },
    ],
    firewall: [{ workloadId: 1, total: 5850978 }],
  })
  assert.deepEqual(rows.map((r) => r.workloadId), ['1', '2'])
  assert.equal(Math.round(rows[0].wafShare * 100), 31)
  assert.ok(rows[0].firewallShare > 0.99)
  assert.equal(rows[1].wafShare, null)
})

test('CSV has a BOM, a header with every month and one line per metric', () => {
  const acc = consolidateAccounting({ m12: [{ productSlug: 'functions', metricSlug: 'invocations', sum: 42 }] }, months)
  const csv = accountingCsv({ ...acc, months })
  assert.ok(csv.startsWith('﻿"Product";"Metric"'))
  assert.match(csv, /"functions";"invocations";"units";"sum";"42"/)
  assert.equal(csv.split('\r\n').length, 2)
})

test('compact numbers: counts with k, M, B; GB steps up to TB and PB', () => {
  assert.equal(compact(770000000), '770M')
  assert.equal(compact(1820000), '1.82M')
  assert.equal(compact(10322.5, 'GB'), '10.3 TB')
  assert.equal(compact(512, 'GB'), '512 GB')
  assert.equal(compact(2500000, 'GB'), '2.50 PB')
  assert.equal(compact(9999000), '10.0M')
  assert.equal(compact(99960000), '100M')
  assert.equal(compact(null), '—')
})

test('coverageSplit: three parts that add up, rounding gaps under 0.5% are not traffic without Firewall', () => {
  const s = coverageSplit({ requests: 401000000, firewall: 400990000, waf: 133000000 })
  assert.equal(s.noFirewall, 0, '10k of 401M is rounding')
  assert.equal(s.exactNoFirewall, 10000)
  assert.equal(s.waf + s.firewallOnly + s.noFirewall, s.total)
  const gap = coverageSplit({ requests: 1000000, firewall: 800000, waf: 900000 })
  assert.equal(gap.noFirewall, 200000)
  assert.equal(gap.waf, 800000, 'WAF never exceeds the traffic that ran through the Firewall')
  assert.equal(gap.firewallOnly, 0)
})

test('a GraphQL answer with errors fails even with partial data, so a null alias never reads as zero traffic', async () => {
  const { loadCoverage } = await import('../public/consumption.js')
  const realFetch = globalThis.fetch
  try {
    // Only the firewall alias failed: before, firewallShare read 0 and raised a false critical FW-TRAFFIC.
    globalThis.fetch = async () => Response.json({ data: { all: [{ workloadId: '10', metricName: 'requests', total: 5000 }], firewall: null }, errors: [{ message: 'timeout on firewall' }] })
    await assert.rejects(loadCoverage(NOW), /timeout on firewall/)
    // Both aliases null: before, coverage came back empty and GOV-IDLE called every active workload idle.
    globalThis.fetch = async () => Response.json({ data: { all: null, firewall: null }, errors: [{ message: 'internal error' }] })
    await assert.rejects(loadCoverage(NOW), /internal error/)
    globalThis.fetch = async () => Response.json({ data: { all: [{ workloadId: '10', metricName: 'requests', total: 5000 }], firewall: [{ workloadId: '10', total: 5000 }] } })
    assert.equal((await loadCoverage(NOW)).rows.length, 1)
  } finally {
    globalThis.fetch = realFetch
  }
})
