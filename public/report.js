import { SEVERITIES } from './checks.js'
import { diffScans } from './store.js'
import { el, severityTag, scoreTag, formatDate, scoreChart } from './ui.js'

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

/** Average of each workload's latest score as of the end of each day with at least one scan. */
function accountTimeline(entries) {
  const days = [...new Set(entries.flatMap((e) => e.scans.map((s) => s.at.slice(0, 10))))].sort()
  return days.map((day) => {
    const end = `${day}T23:59:59.999Z`
    const scores = entries
      .map((e) => [...e.scans].reverse().find((s) => s.at <= end))
      .filter(Boolean)
      .map((s) => s.summary.score)
    return { label: day.slice(5), value: Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) }
  })
}

function findingBlock(f) {
  return el('div', { class: 'report-finding' }, [
    el('div', { class: 'azc-row' }, [severityTag(f.severity), el('span', { class: 'azc-tag', text: f.control }), el('strong', { text: f.title })]),
    el('p', { class: 'azc-meta', text: `${f.resource.type} · ${f.resource.name}` }),
    f.detail ? el('p', { text: f.detail }) : null,
    f.evidence?.length ? el('ul', { class: 'finding__evidence' }, f.evidence.map((e) => el('li', { text: e }))) : null,
    el('p', {}, [el('strong', { text: 'Recommendation: ' }), f.recommendation]),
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
    entry.scans.length > 1 ? scoreChart(entry.scans.map((s) => ({ label: s.at.slice(5, 10), value: s.summary.score }))) : null,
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
export function buildReport({ entries }) {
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
  const timeline = accountTimeline(scanned)

  return el('div', { class: 'report' }, [
    el('section', { class: 'azc-card' }, [
    el('h2', { text: 'Executive summary' }),
    el('p', { text: 'Hardening checks against AI-driven automated attacks: Origin Shield, WAF in Blocking, Bot Manager, rate limiting, network lists and TLS.' }),
    el('p', {}, ['Average score ', scoreTag(avg), ` across ${scanned.length} workload${scanned.length === 1 ? '' : 's'}.`]),
    el('p', {
      text: `Open risks: ${totals.critical} critical, ${totals.high} high, ${totals.medium} medium, ${totals.low} low. Since the previous scan of each workload: ${resolved} resolved, ${added} new.`,
    }),
    timeline.length > 1 ? el('h3', { text: 'Account score evolution' }) : null,
    timeline.length > 1 ? scoreChart(timeline) : null,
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
    el('h3', { text: 'Top risks' }),
    table(
      ['Severity', 'Risk', 'Workloads'],
      Object.values(
        scanned
          .flatMap((e) => latest(e).findings.filter((f) => f.status === 'fail').map((f) => ({ ...f, workload: e.name })))
          .reduce((acc, f) => {
            const k = `${f.severity}|${f.id}`
            acc[k] ??= { severity: f.severity, title: f.title, workloads: new Set() }
            acc[k].workloads.add(f.workload)
            return acc
          }, {}),
      )
        .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || b.workloads.size - a.workloads.size)
        .slice(0, 12)
        .map((r) => [severityTag(r.severity), r.title, String(r.workloads.size)])
        .concat(totals.critical + totals.high + totals.medium + totals.low ? [] : [['—', 'No open risks', '—']]),
    ),
    el('h3', { text: 'Method' }),
    el('p', {
      text: 'Configuration checks read the account through the Azion API. The origin test opens a connection to every HTTP origin twice: from Azion infrastructure, which must succeed, and from public check-host.net nodes outside Azion, which must be refused. Enabling the Origin Shield module alone does not pass this test. The origin firewall must deny every source outside the Azion Origin Shield prefixes. Each workload domain is requested from Azion infrastructure to check the certificate it presents and grade six security headers (A to D), and resolved through dns.google to check that it points to Azion.',
    }),
    el('p', { text: 'Score: share of evaluated checks that passed, weighted 25 for critical, 10 for high, 5 for medium and 2 for low. Inconclusive checks, and the WAF, rate limit and Bot Manager checks of workloads marked as static content only, are left out.' }),
    el('h3', { text: 'Not verified automatically' }),
    table(['Control', 'Review'], NOT_AUTOMATED),
    ]),
    ...scanned.map(targetSection),
  ])
}
