import { graphql } from './api.js'

export const ACTIVITY_DAYS = 7
const SCAN_STATUSES = [400, 401, 403, 404, 405, 429]
// Signatures per query: big queries over 7 days of events time out.
const SIG_CHUNK = 3
// Edge cache statuses served without asking the origin.
const FROM_CACHE = new Set(['HIT', 'STALE', 'UPDATING', 'REVALIDATED'])

/**
 * Reconnaissance signatures from the SA flows "Monitor de varredura" and "ARTEX Threat Readiness": sensitive files,
 * admin panels, API documentation, path traversal and scanner user agents. Each is counted, never blocked.
 */
export const SIGNATURES = [
  { id: 'env', label: 'Environment files (.env)', group: 'Sensitive files', field: 'requestUri', pattern: '%.env%' },
  { id: 'git', label: 'Git repository (.git/)', group: 'Sensitive files', field: 'requestUri', pattern: '%/.git/%' },
  { id: 'wpconfig', label: 'WordPress config (wp-config)', group: 'Sensitive files', field: 'requestUri', pattern: '%wp-config%' },
  { id: 'dump', label: 'Database dumps (.sql)', group: 'Sensitive files', field: 'requestUri', pattern: '%.sql%' },
  { id: 'backup', label: 'Backups (.bak, backup)', group: 'Sensitive files', field: 'requestUri', pattern: '%backup%' },
  { id: 'aws', label: 'Cloud keys (.aws)', group: 'Sensitive files', field: 'requestUri', pattern: '%/.aws%' },
  { id: 'wpadmin', label: 'WordPress admin', group: 'Admin panels', field: 'requestUri', pattern: '%wp-admin%' },
  { id: 'pma', label: 'phpMyAdmin', group: 'Admin panels', field: 'requestUri', pattern: '%phpmyadmin%' },
  { id: 'actuator', label: 'Spring actuator', group: 'Admin panels', field: 'requestUri', pattern: '%/actuator%' },
  { id: 'swagger', label: 'API docs (swagger, openapi)', group: 'API discovery', field: 'requestUri', pattern: '%swagger%' },
  { id: 'schema', label: 'GraphQL introspection', group: 'API discovery', field: 'requestUri', pattern: '%__schema%' },
  { id: 'traversal', label: 'Path traversal (../)', group: 'Exploitation', field: 'requestUri', pattern: '%../%' },
  { id: 'sqlmap', label: 'sqlmap', group: 'Scanner tools', field: 'httpUserAgent', pattern: '%sqlmap%' },
  { id: 'nuclei', label: 'Nuclei', group: 'Scanner tools', field: 'httpUserAgent', pattern: '%nuclei%' },
  { id: 'nikto', label: 'Nikto', group: 'Scanner tools', field: 'httpUserAgent', pattern: '%nikto%' },
  { id: 'buster', label: 'gobuster, dirbuster', group: 'Scanner tools', field: 'httpUserAgent', pattern: '%buster%' },
  { id: 'ffuf', label: 'ffuf', group: 'Scanner tools', field: 'httpUserAgent', pattern: '%ffuf%' },
  { id: 'wpscan', label: 'WPScan', group: 'Scanner tools', field: 'httpUserAgent', pattern: '%wpscan%' },
  { id: 'zgrab', label: 'zgrab, masscan', group: 'Scanner tools', field: 'httpUserAgent', pattern: '%zgrab%' },
]

const iso = (d) => d.toISOString().slice(0, 19)

/** The last `days` whole UTC days up to now, oldest first, each { key, label, begin, end }. */
export function dayWindows(now = new Date(), days = ACTIVITY_DAYS) {
  const out = []
  for (let i = days - 1; i >= 0; i--) {
    const end = new Date(now.getTime() - i * 864e5)
    const begin = new Date(end.getTime() - 864e5)
    out.push({ key: `d${days - 1 - i}`, label: `${String(end.getUTCDate()).padStart(2, '0')}/${String(end.getUTCMonth() + 1).padStart(2, '0')}`, begin: iso(begin), end: iso(end) })
  }
  return out
}

/** Classifies an aggregated WAF event row: blocked, passed because the WAF is learning, or detected under the threshold. */
export function wafOutcome(row) {
  const family = String(row?.wafAttackFamily ?? '-')
  const block = String(row?.wafBlock ?? '0') === '1'
  const learning = String(row?.wafLearning ?? '0') === '1'
  if (block && !learning) return 'blocked'
  if (block && learning) return 'learning'
  if (family && family !== '-') return 'detected'
  return null
}

/** Splits "$SQL,$RFI" into SQL and RFI. */
export function families(value) {
  return String(value || '').split(',').map((f) => f.replace(/^\$/, '').trim()).filter((f) => f && f !== '-')
}

/** Sums rows of { wafBlock, wafLearning, wafAttackFamily, count } into the three outcomes and per attack family. */
export function summarizeWaf(rows = []) {
  const totals = { blocked: 0, learning: 0, detected: 0 }
  const byFamily = new Map()
  for (const r of rows) {
    const outcome = wafOutcome(r)
    if (!outcome) continue
    const n = Number(r.count || 0)
    totals[outcome] += n
    for (const f of families(r.wafAttackFamily)) {
      const e = byFamily.get(f) || { family: f, blocked: 0, learning: 0, detected: 0 }
      e[outcome] += n
      byFamily.set(f, e)
    }
  }
  return { totals, families: [...byFamily.values()].sort((a, b) => b.blocked + b.learning + b.detected - (a.blocked + a.learning + a.detected)) }
}

/** Per host: requests, share served from the edge cache, 4xx and 5xx counts. */
export function summarizeTraffic({ hosts = [], cache = [], errors4 = [], errors5 = [] }) {
  const map = new Map()
  const row = (h) => {
    if (!map.has(h)) map.set(h, { host: h, requests: 0, cached: 0, cacheable: 0, e4: 0, e5: 0 })
    return map.get(h)
  }
  for (const r of hosts) if (r?.host) row(r.host).requests += Number(r.sum || 0)
  for (const r of cache) {
    if (!r?.host || !map.has(r.host)) continue
    const n = Number(r.sum || 0)
    if (FROM_CACHE.has(String(r.upstreamCacheStatus))) map.get(r.host).cached += n
  }
  for (const r of errors4) if (r?.host && map.has(r.host)) map.get(r.host).e4 += Number(r.sum || 0)
  for (const r of errors5) if (r?.host && map.has(r.host)) map.get(r.host).e5 += Number(r.sum || 0)
  return [...map.values()].sort((a, b) => b.requests - a.requests)
}

// Accounts on the older schema name the datasets httpEvents and httpMetrics.
const datasetCache = new Map()
async function withDataset(path, names, build) {
  const known = datasetCache.get(path)
  for (const name of known ? [known] : names) {
    try {
      const data = await graphql(path, build(name))
      datasetCache.set(path, name)
      return data
    } catch (error) {
      if (!/cannot query field|unknown field|not.*exist/i.test(error.message) || name === names[names.length - 1]) throw error
    }
  }
  return {}
}

/** Threat activity over the last days, from Real-Time Events. */
export async function loadActivity(now = new Date()) {
  const days = dayWindows(now)
  const range = (b, e) => `tsRange: { begin: "${b}", end: "${e}" }`
  const all = range(days[0].begin, days[days.length - 1].end)
  const last24 = range(days[days.length - 1].begin, days[days.length - 1].end)
  // Three smaller queries in parallel answer faster than one big one. The first one also settles the dataset name.
  const wafQuery = (D) => {
    const waf = (alias, r) => `${alias}: ${D}(limit: 500, filter: { ${r} }, aggregate: { count: requestId }, groupBy: [wafBlock, wafLearning, wafAttackFamily], orderBy: [count_DESC]) { wafBlock wafLearning wafAttackFamily count }`
    return `query wafActivity {\n${days.map((d) => waf(d.key, range(d.begin, d.end))).join('\n')}\nlearningHosts: ${D}(limit: 10, filter: { ${all}, wafBlockEq: "1", wafLearningEq: "1" }, aggregate: { count: requestId }, groupBy: [host], orderBy: [count_DESC]) { host count }\n}`
  }
  const scanQuery = (D) => `query scanners { scanners: ${D}(limit: 15, filter: { ${last24}, statusIn: [${SCAN_STATUSES.join(', ')}] }, aggregate: { count: requestId }, groupBy: [remoteAddress, geolocCountryName], orderBy: [count_DESC]) { remoteAddress geolocCountryName count } }`
  // Each signature is counted twice: every probe, and probes answered with success, which may mean exposure.
  const sigQuery = (D, list) => `query signatures {\n${list.map((s) => `sig_${s.id}: ${D}(limit: 1, filter: { ${all}, ${s.field}Ilike: "${s.pattern}" }, aggregate: { count: requestId }) { count }\nok_${s.id}: ${D}(limit: 1, filter: { ${all}, ${s.field}Ilike: "${s.pattern}", statusLt: 400 }, aggregate: { count: requestId }) { count }`).join('\n')}\n}`
  const first = await withDataset('/v4/events/graphql', ['workloadEvents', 'httpEvents'], wafQuery)
  const D = datasetCache.get('/v4/events/graphql')
  const chunks = []
  for (let i = 0; i < SIGNATURES.length; i += SIG_CHUNK) chunks.push(SIGNATURES.slice(i, i + SIG_CHUNK))
  const failed = []
  const parts = await Promise.all([
    graphql('/v4/events/graphql', scanQuery(D)).catch((e) => (failed.push(`scanners: ${e.message}`), {})),
    ...chunks.map((list) => graphql('/v4/events/graphql', sigQuery(D, list)).catch((e) => (failed.push(`signatures: ${e.message}`), {}))),
  ])
  const data = Object.assign({}, first, ...parts)
  const perDay = days.map((d) => ({ label: d.label, ...summarizeWaf(data[d.key]).totals }))
  const week = summarizeWaf(days.flatMap((d) => data[d.key] || []))
  let bots = null
  try {
    const b = await graphql('/v4/metrics/graphql', `query bots { b: botManagerMetrics(limit: 50, filter: { ${all} }, aggregate: { sum: requests }, groupBy: [botCategory, action], orderBy: [sum_DESC]) { botCategory action sum } }`)
    bots = (b.b || []).filter((r) => Number(r.sum) > 0)
  } catch {
    bots = null
  }
  return {
    days: ACTIVITY_DAYS,
    perDay,
    totals: week.totals,
    families: week.families,
    learningHosts: (data.learningHosts || []).map((r) => ({ host: r.host, count: Number(r.count || 0) })),
    scanners: (data.scanners || []).map((r) => ({ ip: r.remoteAddress, country: r.geolocCountryName, count: Number(r.count || 0) })),
    signatures: SIGNATURES.map((s) => ({ ...s, count: Number(data[`sig_${s.id}`]?.[0]?.count || 0), served: Number(data[`ok_${s.id}`]?.[0]?.count || 0) })),
    bots,
    failed,
    loadedAt: now.toISOString(),
  }
}

/** Traffic health over the last days, from Real-Time Metrics. */
export async function loadTraffic(now = new Date()) {
  const days = dayWindows(now)
  const range = (b, e) => `tsRange: { begin: "${b}", end: "${e}" }`
  const all = range(days[0].begin, days[days.length - 1].end)
  const data = await withDataset('/v4/metrics/graphql', ['workloadMetrics', 'httpMetrics'], (D) => {
    const total = (alias, filter) => `${alias}: ${D}(limit: 1, filter: { ${filter} }, aggregate: { sum: requests }) { sum }`
    const byHost = (alias, filter, limit, groupBy = 'host') => `${alias}: ${D}(limit: ${limit}, filter: { ${filter} }, aggregate: { sum: requests }, groupBy: [${groupBy}], orderBy: [sum_DESC]) { ${groupBy.replace(', ', ' ')} sum }`
    const lines = []
    for (const d of days) {
      const r = range(d.begin, d.end)
      lines.push(total(`${d.key}_all`, r), total(`${d.key}_4xx`, `${r}, statusGte: 400, statusLt: 500`), total(`${d.key}_5xx`, `${r}, statusGte: 500`))
    }
    lines.push(
      byHost('hosts', all, 30),
      byHost('cache', all, 2000, 'host, upstreamCacheStatus'),
      byHost('errors4', `${all}, statusGte: 400, statusLt: 500`, 2000),
      byHost('errors5', `${all}, statusGte: 500`, 2000),
    )
    return `query trafficHealth {\n${lines.join('\n')}\n}`
  })
  const v = (rows) => Number(rows?.[0]?.sum || 0)
  const perDay = days.map((d) => {
    const total = v(data[`${d.key}_all`])
    const e4 = v(data[`${d.key}_4xx`])
    const e5 = v(data[`${d.key}_5xx`])
    return { label: d.label, ok: Math.max(0, total - e4 - e5), e4, e5, total }
  })
  const hosts = summarizeTraffic({ hosts: data.hosts, cache: data.cache, errors4: data.errors4, errors5: data.errors5 })
  const cachedAll = (data.cache || []).reduce((n, r) => n + (FROM_CACHE.has(String(r.upstreamCacheStatus)) ? Number(r.sum || 0) : 0), 0)
  const total = perDay.reduce((n, d) => n + d.total, 0)
  return {
    days: ACTIVITY_DAYS,
    perDay,
    hosts,
    totals: { requests: total, cached: cachedAll, e4: perDay.reduce((n, d) => n + d.e4, 0), e5: perDay.reduce((n, d) => n + d.e5, 0) },
    loadedAt: now.toISOString(),
  }
}
