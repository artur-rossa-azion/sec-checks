import { graphql } from './api.js'

// Same rules as the SA flow "Consumo Executivo v5": stock metrics are positions, not sums; renamed slugs merge.
const STATE_METRIC = /(_rules|_zones)$|^(support|plan)_enterprise$/
const SLUG_ALIASES = { cdn_requests: 'application_requests' }
const UNITS = {
  data_transferred: 'GB',
  application_accelerator_data_transfer: 'GB',
  data_stream_data_transfer: 'GB',
  load_balancer_data_transferred: 'GB',
  tiered_cache_data_transferred: 'GB',
  compute_time: 'ms',
  realtime_events_storage: 'GB-month',
  realtime_events_data_scan: 'GB',
  object_storage_storage: 'GB-month',
  support_enterprise: 'days',
  plan_enterprise: 'days',
  application_rules: 'rules',
  firewall_rules: 'rules',
  waf_exceptions_rules: 'rules',
  edge_dns_zones: 'zones',
}
const APPLICATIONS = 1441740010
export const MIN_REQUESTS = 1000
export const COVERAGE_DAYS = 30

/** Headline metrics for the tiles and the chart, in display order, when the account has them. */
export const KEY_METRICS = [
  { metric: 'application_requests', label: 'Requests' },
  { metric: 'data_transferred', label: 'Data transferred' },
  { metric: 'firewall_requests', label: 'Firewall requests' },
  { metric: 'waf_requests', label: 'WAF requests' },
  { metric: 'invocations', label: 'Function invocations' },
  { metric: 'edge_dns_queries', label: 'Edge DNS queries' },
]

export function unitFor(metric) {
  return UNITS[metric] || (/requests|invocations|images|operations|transactions|queries|purges/.test(metric) ? 'units' : '')
}

const pad = (n) => String(n).padStart(2, '0')
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']

/** Months from January to the current month, the current one up to today, with how many days each covers. */
export function yearMonths(now = new Date()) {
  const year = now.getFullYear()
  const current = now.getMonth() + 1
  const out = []
  for (let m = 1; m <= current; m++) {
    const last = new Date(year, m, 0).getDate()
    const isCurrent = m === current
    const endDay = isCurrent ? now.getDate() : last
    out.push({ key: pad(m), label: `${MONTHS[m - 1]} ${year}`, short: MONTHS[m - 1], start: `${year}-${pad(m)}-01`, end: `${year}-${pad(m)}-${pad(endDay)}`, isCurrent, days: endDay, monthDays: last })
  }
  return out
}

export function accountingQuery(months) {
  const block = (m) => `m${m.key}: accountingDetail(limit: 10000, filter: { periodFromGte: "${m.start}", periodToLte: "${m.end}", accountedNe: 0 }, groupBy: [productSlug, metricSlug], aggregate: { sum: accounted }, orderBy: [productSlug_ASC, metricSlug_ASC]) { sum productSlug metricSlug }`
  return `query monthlyProductConsumption {\n${months.map(block).join('\n')}\n}`
}

/**
 * Product x metric rows with one value per month. Stock metrics (rules, zones, plan days) show the last month with data
 * instead of a sum; a renamed slug joins its new name when their months do not overlap.
 */
export function consolidateAccounting(data, months) {
  const raw = new Map()
  for (const [alias, rows] of Object.entries(data || {})) {
    const m = /^m(\d{2})$/.exec(alias)
    if (!m || !Array.isArray(rows)) continue
    for (const r of rows) {
      if (!r?.productSlug || !r?.metricSlug) continue
      const key = `${r.productSlug}|${r.metricSlug}`
      const row = raw.get(key) || { product: r.productSlug, metric: r.metricSlug, months: {} }
      row.months[m[1]] = (row.months[m[1]] || 0) + Number(r.sum ?? 0)
      raw.set(key, row)
    }
  }
  const notes = []
  for (const [from, to] of Object.entries(SLUG_ALIASES)) {
    const a = [...raw.values()].find((x) => x.metric === from)
    if (!a) continue
    const b = raw.get(`${a.product}|${to}`)
    if (!b) {
      raw.delete(`${a.product}|${from}`)
      raw.set(`${a.product}|${to}`, { ...a, metric: to, mergedFrom: from })
      continue
    }
    if (Object.keys(a.months).some((k) => b.months[k] !== undefined)) {
      notes.push(`${from} and ${to} overlap and are shown apart`)
      continue
    }
    Object.assign(b.months, a.months)
    b.mergedFrom = from
    raw.delete(`${a.product}|${from}`)
  }
  const rows = [...raw.values()].map((r) => {
    const keys = months.map((m) => m.key).filter((k) => r.months[k] !== undefined)
    const stock = STATE_METRIC.test(r.metric)
    const total = stock ? (keys.length ? r.months[keys[keys.length - 1]] : 0) : keys.reduce((n, k) => n + r.months[k], 0)
    return { ...r, unit: unitFor(r.metric), aggregation: stock ? 'last' : 'sum', total }
  })
  rows.sort((a, b) => a.product.localeCompare(b.product) || a.metric.localeCompare(b.metric))
  return { rows, notes }
}

/** Month-end projection of a partial month, by daily average. null for stock metrics or a closed month. */
export function projectMonth(row, month) {
  if (!month?.isCurrent || row.aggregation === 'last') return null
  const value = row.months[month.key]
  if (value == null || !month.days) return null
  return (value / month.days) * month.monthDays
}

export function coverageQuery(now = new Date(), days = COVERAGE_DAYS) {
  const end = now.toISOString().slice(0, 19)
  const begin = new Date(now.getTime() - days * 864e5).toISOString().slice(0, 19)
  const range = `tsRange: { begin: "${begin}" end: "${end}" }`
  return `query protectionCoverage {
all: workloadConsumptionMetrics(filter: { ${range} productId: ${APPLICATIONS} metricNameIn: ["requests", "waf_requests"] } aggregate: { sum: accounted } limit: 10000 groupBy: [workloadId, metricName]) { workloadId metricName total: sum }
firewall: workloadConsumptionMetrics(filter: { ${range} productId: ${APPLICATIONS} isEdgeFirewallActive: true metricName: "requests" } aggregate: { sum: accounted } limit: 10000 groupBy: [workloadId]) { workloadId total: sum }
}`
}

/**
 * Per workload, over the last days: requests, requests that ran with an active Firewall and requests the WAF inspected.
 * Shares are null below MIN_REQUESTS, where a few requests would make the percentage meaningless.
 */
export function coverageRows(data) {
  const map = new Map()
  const row = (id) => {
    const key = String(id)
    if (!map.has(key)) map.set(key, { workloadId: key, requests: 0, waf: 0, firewall: 0 })
    return map.get(key)
  }
  for (const r of data?.all || []) {
    if (r?.workloadId == null) continue
    if (r.metricName === 'requests') row(r.workloadId).requests += Number(r.total || 0)
    if (r.metricName === 'waf_requests') row(r.workloadId).waf += Number(r.total || 0)
  }
  for (const r of data?.firewall || []) if (r?.workloadId != null) row(r.workloadId).firewall += Number(r.total || 0)
  return [...map.values()]
    .map((r) => {
      const enough = r.requests >= MIN_REQUESTS
      return { ...r, firewallShare: enough ? Math.min(1, r.firewall / r.requests) : null, wafShare: enough ? Math.min(1, r.waf / r.requests) : null }
    })
    .sort((a, b) => b.requests - a.requests)
}

/** Loads year-to-date accounting. Throws with status 403 when the user cannot read billing data. */
export async function loadAccounting(now = new Date()) {
  const months = yearMonths(now)
  const data = await graphql('/v4/accounting/graphql', accountingQuery(months))
  return { months, ...consolidateAccounting(data, months), loadedAt: now.toISOString() }
}

/** Loads protection coverage for the last COVERAGE_DAYS days, keyed by workload id. */
export async function loadCoverage(now = new Date()) {
  const rows = coverageRows(await graphql('/v4/consumption/graphql', coverageQuery(now)))
  return { rows, byWorkload: new Map(rows.map((r) => [r.workloadId, r])), days: COVERAGE_DAYS, loadedAt: now.toISOString() }
}

/** CSV with a BOM so spreadsheet apps read the accents, semicolon separated as the SA flow does. */
export function accountingCsv({ rows, months }) {
  const cell = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`
  const lines = [['Product', 'Metric', 'Unit', 'Aggregation', 'Total', ...months.map((m) => m.label)].map(cell).join(';')]
  for (const r of rows) lines.push([r.product, r.metric, r.unit, r.aggregation, r.total, ...months.map((m) => r.months[m.key] ?? '')].map(cell).join(';'))
  return '﻿' + lines.join('\r\n')
}

// Below this share, a gap between total and Firewall requests is metric rounding, not traffic outside the Firewall.
export const COVERAGE_NOISE = 0.005

/**
 * Splits a workload traffic into three parts that add up to its requests: inspected by the WAF, through the Firewall
 * without WAF inspection, and without the Firewall. A gap under COVERAGE_NOISE is shown as none (the exact value is kept).
 */
export function coverageSplit(row) {
  const total = Math.max(0, row.requests || 0)
  if (!total) return { total: 0, waf: 0, firewallOnly: 0, noFirewall: 0, exactNoFirewall: 0 }
  const firewall = Math.min(total, Math.max(0, row.firewall || 0))
  const exactNoFirewall = total - firewall
  const noFirewall = exactNoFirewall / total < COVERAGE_NOISE ? 0 : exactNoFirewall
  const waf = Math.min(total - noFirewall, Math.max(0, row.waf || 0))
  return { total, waf, firewallOnly: total - noFirewall - waf, noFirewall, exactNoFirewall }
}
