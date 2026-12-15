import { SEVERITIES, contractNotice } from './checks.js'
import { diffScans } from './store.js'
import { el, severityTag, scoreTag, formatDate, contractNote } from './ui.js'
import { scoreGauge, severityBar, stackedRows, trendChart, radarChart, badge, scoreBand, SCORE_NOTE } from './charts.js'
import { accountView, riskGroups, scoreTrend, fixFirstList, controlRows, controlTiles, domainRows, domainTable, pillarScores } from './views.js'

const NOT_AUTOMATED = [
  ['Access Control', 'Admin services restricted to authorized networks and identities, MFA and least-privilege tokens.'],
  ['API Security', 'OpenAPI contract validation and authorization on every operation.'],
  ['Observability', 'Security events from Real-Time Events streamed to a SIEM and monitored continuously.'],
]

const latest = (entry) => entry.scans[entry.scans.length - 1]
const previous = (entry) => entry.scans[entry.scans.length - 2]

function table(head, rows) {
  return el('div', { class: 'azc-table-wrap' }, [
    el('table', { class: 'azc-table' }, [
      el('thead', {}, el('tr', {}, head.map((h) => el('th', { text: h })))),
      el('tbody', {}, rows.map((cells) => el('tr', {}, cells.map((c) => el('td', {}, c))))),
    ]),
  ])
}

function signed(n) {
  return n == null ? '—' : n > 0 ? `+${n}` : String(n)
}

function findingBlock(f) {
  return el('div', { class: 'report-finding' }, [
    el('div', { class: 'azc-row' }, [severityTag(f.severity), el('span', { class: 'azc-tag', text: f.control }), el('strong', { text: f.title })]),
    el('p', { class: 'azc-meta', text: `${f.resource.type} · ${f.resource.name}` }),
    f.detail ? el('p', { text: f.detail }) : null,
    f.evidence?.length ? el('ul', { class: 'finding__evidence' }, f.evidence.map((e) => el('li', { text: e }))) : null,
    el('p', {}, [el('strong', { text: 'Recommendation: ' }), f.recommendation]),
    f.status === 'fail' ? contractNote(contractNotice(f.id)) : null,
  ])
}

function targetSection(entry) {
  const scan = latest(entry)
  const prev = previous(entry)
  const diff = diffScans(prev, scan)
  const open = scan.findings.filter((f) => f.status === 'fail').sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity))
  const inconclusive = scan.findings.filter((f) => f.status === 'inconclusive')
  const passed = scan.findings.filter((f) => f.status === 'pass')
  const notApplicable = scan.findings.filter((f) => f.status === 'not_applicable')
  const c = scan.summary.counts

  return el('section', { class: 'azc-card report-target' }, [
    el('h2', { text: entry.name }),
    el('p', { class: 'azc-meta', text: `Workload #${entry.id}${entry.domains?.length ? ` · ${entry.domains.join(', ')}` : ''}${scan.static ? ' · static content only' : ''}` }),
    el('p', {}, [
      'Score ',
      scoreTag(scan.summary.score),
      ` on ${formatDate(scan.at)}`,
      prev ? ` (${signed(scan.summary.score - prev.summary.score)} since ${formatDate(prev.at, false)})` : ' (first scan)',
      `. Open risks: ${c.critical} critical, ${c.high} high, ${c.medium} medium, ${c.low} low. ${c.pass} controls passed.`,
    ]),
    controlTiles(scan.findings),
    entry.scans.length > 1 ? trendChart(entry.scans.slice(-12).map((s) => ({ label: s.at.slice(5, 10).split('-').reverse().join('/'), value: s.summary.score })), { height: 150 }) : null,
    el('h3', { text: 'Evolution' }),
    table(
      ['Scan', 'Score', 'Critical', 'High', 'Medium', 'Low', 'Passed'],
      entry.scans
        .slice(-10)
        .reverse()
        .map((s) => [formatDate(s.at), String(s.summary.score), ...['critical', 'high', 'medium', 'low', 'pass'].map((k) => String(s.summary.counts[k]))]),
    ),
    prev ? el('h3', { text: 'Changes since the previous scan' }) : null,
    prev
      ? table(
          ['Change', 'Severity', 'Risk', 'Resource'],
          [
            ...diff.resolved.map((f) => ['Resolved', f.severity, f.title, f.resource.name]),
            ...diff.added.map((f) => ['New', f.severity, f.title, f.resource.name]),
          ].concat(diff.resolved.length || diff.added.length ? [] : [['No change', '—', '—', '—']]),
        )
      : null,
    el('h3', { text: `Open risks (${open.length})` }),
    open.length ? el('div', {}, open.map(findingBlock)) : el('p', { text: 'No open risks.' }),
    inconclusive.length ? el('h3', { text: `Inconclusive (${inconclusive.length})` }) : null,
    inconclusive.length ? el('div', {}, inconclusive.map(findingBlock)) : null,
    el('h3', { text: `Controls passed (${passed.length})` }),
    table(['Control', 'Check', 'Resource'], passed.map((f) => [f.control, f.title, f.resource.name])),
    notApplicable.length ? el('h3', { text: `Not applicable to static content (${notApplicable.length})` }) : null,
    notApplicable.length ? table(['Control', 'Check', 'Resource'], notApplicable.map((f) => [f.control, f.title.replace(/ \(not applicable to static content\)$/, ''), f.resource.name])) : null,
  ])
}

/** Builds the report for the given saved targets. */
export function buildReport({ entries, account = null }) {
  const scanned = entries.filter((e) => e.scans?.length)
  const scores = scanned.map((e) => latest(e).summary.score)
  const avg = scores.length ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : null
  const totals = { critical: 0, high: 0, medium: 0, low: 0 }
  let resolved = 0
  let added = 0
  for (const e of scanned) {
    for (const k of SEVERITIES) totals[k] += latest(e).summary.counts[k]
    const d = diffScans(previous(e), latest(e))
    if (previous(e)) {
      resolved += d.resolved.length
      added += d.added.length
    }
  }
  const targets = Object.fromEntries(scanned.map((e) => [e.id, e]))
  const view = accountView({ targets, account })
  const pillars = pillarScores({ targets, account })
  const accountScan = account?.scans?.[account.scans.length - 1] || null
  const groups = riskGroups(view.open)
  const trend = scoreTrend(scanned)
  const domains = domainRows({ targets })
  const totalOpen = SEVERITIES.reduce((n, k) => n + totals[k], 0)

  return el('div', { class: 'report' }, [
    el('section', { class: 'azc-card' }, [
    el('h2', { text: 'Executive summary' }),
    el('div', { class: 'report-hero' }, [
      scoreGauge(avg, { size: 200, caption: 'Average hardening score' }),
      el('div', { class: 'hero__body' }, [
        el('p', { class: 'hero__headline' }, [el('strong', { text: `${totalOpen} open risk${totalOpen === 1 ? '' : 's'}` }), ` across ${scanned.length} workload${scanned.length === 1 ? '' : 's'}`, totals.critical ? el('span', { class: 'hero__alert', text: ` · ${totals.critical} critical` }) : null]),
        severityBar(totals, { height: 14 }),
        el('p', { class: 'score-note', text: SCORE_NOTE }),
        el('p', { class: 'azc-meta', text: `Since the previous scan of each workload: ${resolved} resolved, ${added} new. Checks: Origin Shield, Firewall rules and order, WAF in Blocking, Bot Manager mode, rate limiting, network lists, TLS and certificates, security headers and DNS.` }),
      ]),
    ]),
    el('div', { class: 'report-grid' }, [
      el('div', {}, [el('h3', { text: 'Fix first' }), groups.length ? fixFirstList(groups) : el('p', { text: 'No open risks.' })]),
      el('div', {}, [el('h3', { text: 'Risks by control' }), groups.length ? stackedRows(controlRows(view.open)) : el('p', { text: 'Nothing open.' })]),
    ]),
    el('h3', { text: 'Hardening by pillar' }),
    el('div', { class: 'pillars' }, [
      radarChart(pillars.map((p) => ({ label: p.label, value: p.value }))),
      el('ul', { class: 'pillars__list' }, pillars.map((p) => el('li', {}, [el('span', { class: 'pillars__name', text: p.label }), p.value == null ? badge('n/a', 'none') : badge(String(p.value), scoreBand(p.value).tone), el('span', { class: 'azc-meta', text: p.value == null ? 'not evaluated' : `${p.open} open` })]))),
    ]),
    accountScan ? el('h3', { text: 'Account-wide controls' }) : null,
    accountScan ? controlTiles(accountScan.findings) : null,
    trend.length > 1 ? el('h3', { text: 'Average hardening score over time' }) : null,
    trend.length > 1 ? trendChart(trend) : null,
    domains.length ? el('h3', { text: `Domains (${domains.length})` }) : null,
    domains.length ? domainTable(domains) : null,
    el('h3', { text: 'Workloads' }),
    table(
      ['Workload', 'First scan', 'Previous', 'Latest', 'Change', 'Critical', 'High'],
      scanned.map((e) => {
        const first = e.scans[0].summary.score
        const last = latest(e).summary.score
        const prev = previous(e)?.summary.score
        return [e.name, String(first), prev == null ? '—' : String(prev), String(last), signed(e.scans.length > 1 ? last - first : null), String(latest(e).summary.counts.critical), String(latest(e).summary.counts.high)]
      }),
    ),
    el('h3', { text: 'Method' }),
    el('p', {
      text: 'Configuration checks read the account through the Azion API. The origin test opens a connection to every HTTP origin twice: from Azion infrastructure, which must succeed, and from public check-host.net nodes outside Azion, which must be refused. Enabling the Origin Shield module alone does not pass this test. The origin firewall must deny every source outside the Azion Origin Shield prefixes. Each workload domain is requested from Azion infrastructure to check the certificate it presents and grade six security headers (A to D), and resolved through dns.google to check that it points to Azion.',
    }),
    el('p', { text: 'Hardening score: it measures which protections are applied and how they are configured, not how effectively they block attacks. It is the share of evaluated checks that passed, weighted 25 for critical, 10 for high, 5 for medium and 2 for low. Inconclusive checks, and the WAF, rate limit and Bot Manager checks of workloads marked as static content only, are left out.' }),
    el('h3', { text: 'Not verified automatically' }),
    table(['Control', 'Review'], NOT_AUTOMATED),
    ]),
    ...scanned.map(targetSection),
  ])
}
