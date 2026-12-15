import { CHECKS, ACTIONS, WEIGHTS, SEVERITIES, contractNotice, summarize } from './checks.js'
import { diffScans } from './store.js'
import { el, severityTag, formatDate, contractNote } from './ui.js'
import { scoreGauge, scoreBand, severityBar, stackedRows, trendChart, badge, radarChart, donut, SEVERITY_ORDER, SCORE_NOTE } from './charts.js'

const latest = (entry) => entry?.scans?.[entry.scans.length - 1] ?? null
const previous = (entry) => entry?.scans?.[entry.scans.length - 2] ?? null
const emptyCounts = () => ({ critical: 0, high: 0, medium: 0, low: 0 })
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`

/** Scanned workloads and their open risks, with the workload attached to each finding. */
export function accountView(saved) {
  const entries = Object.values(saved.targets).filter((e) => latest(e))
  const account = latest(saved.account)
  const open = entries.flatMap((e) => latest(e).findings.filter((f) => f.status === 'fail').map((f) => ({ ...f, workload: { id: e.id, name: e.name } })))
  // Account-wide findings (Data Stream, DNSSEC, unused resources) join the list without a workload.
  if (account) open.push(...account.findings.filter((f) => f.status === 'fail').map((f) => ({ ...f, workload: { id: 'account', name: 'Account-wide' } })))
  const scores = entries.map((e) => latest(e).summary.score)
  const score = scores.length ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : null
  const counts = emptyCounts()
  for (const f of open) counts[f.severity]++
  let resolved = 0
  for (const e of entries) if (previous(e)) resolved += diffScans(previous(e), latest(e)).resolved.length
  return { entries, open, score, counts, resolved, account }
}

/**
 * Pillars of the SA "Security Assessment": each groups controls and gets the same weighted score as a workload,
 * computed over every scanned workload and the account-wide checks. value null when nothing in it was evaluated.
 */
export const PILLARS = [
  { id: 'protection', label: 'App protection', controls: ['WAF', 'Firewall', 'Bot Manager'] },
  { id: 'encryption', label: 'Encryption', controls: ['TLS'] },
  { id: 'web', label: 'Web exposure', controls: ['Security headers'] },
  { id: 'origin', label: 'Origin', controls: ['Origin Shield'] },
  { id: 'monitoring', label: 'Monitoring', controls: ['Monitoring'] },
  { id: 'surface', label: 'DNS and surface', controls: ['DNS', 'Attack surface'] },
  { id: 'governance', label: 'Governance', controls: ['Governance'] },
]

export function pillarScores(saved) {
  const findings = [...Object.values(saved.targets).flatMap((e) => latest(e)?.findings || []), ...(latest(saved.account)?.findings || [])]
  return PILLARS.map((p) => {
    const subset = findings.filter((f) => p.controls.includes(f.control))
    const evaluated = subset.some((f) => f.status === 'pass' || f.status === 'fail')
    const s = summarize(subset)
    return { ...p, value: evaluated ? s.score : null, open: subset.filter((f) => f.status === 'fail').length }
  })
}

/** Open risks grouped by check, ranked by severity weight times affected workloads: what fixes most, first. */
export function riskGroups(open) {
  const groups = new Map()
  for (const f of open) {
    const g = groups.get(f.id) || { id: f.id, severity: f.severity, control: f.control, items: [], workloads: new Set() }
    if (SEVERITIES.indexOf(f.severity) < SEVERITIES.indexOf(g.severity)) g.severity = f.severity
    g.items.push(f)
    if (f.workload.id === 'account') g.accountWide = true
    else g.workloads.add(f.workload.id)
    groups.set(f.id, g)
  }
  return [...groups.values()]
    .map((g) => ({ ...g, title: ACTIONS[g.id] || CHECKS[g.id]?.title || g.id, recommendation: sharedRecommendation(g), notice: contractNotice(g.id), impact: (WEIGHTS[g.severity] || 0) * Math.max(1, g.workloads.size) }))
    .sort((a, b) => b.impact - a.impact || SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || b.items.length - a.items.length)
}

// A static-only workload gets its own recommendation for some checks. The group shows it only when every affected
// finding has it; a mix of static and dynamic workloads gets the standard recommendation.
function sharedRecommendation(g) {
  const texts = new Set(g.items.map((f) => f.recommendation).filter(Boolean))
  return texts.size === 1 ? [...texts][0] : CHECKS[g.id]?.recommendation || [...texts][0] || ''
}

/** Average score per day, using each workload's latest scan up to that day. */
export function scoreTrend(entries, maxPoints = 12) {
  const days = [...new Set(entries.flatMap((e) => e.scans.map((s) => s.at.slice(0, 10))))].sort().slice(-maxPoints)
  return days.map((day) => {
    const end = `${day}T23:59:59.999Z`
    const values = entries.map((e) => [...e.scans].reverse().find((s) => s.at <= end)?.summary.score).filter((v) => v != null)
    return { label: day.slice(5).split('-').reverse().join('/'), value: Math.round(values.reduce((a, b) => a + b, 0) / values.length) }
  })
}

function card(title, children, extra = {}) {
  return el('section', { class: `azc-card panel ${extra.class || ''}` }, [
    el('div', { class: 'panel__head' }, [el('h2', { class: 'panel__title', text: title }), extra.action || null]),
    ...[].concat(children),
  ])
}

function linkButton(text, onClick, label) {
  return el('button', { type: 'button', class: 'link-btn', text, onClick, 'aria-label': label })
}

function firstSentence(text) {
  const m = String(text).match(/^.*?[.](\s|$)/)
  return m ? m[0].trim() : text
}

// ---------- Overview ----------

export function renderOverview(saved, { total, onScanAll, onOpenWorkload, onRisks, busy, externalOff = false, onExternal = null, onCheckAccount = null, accountRunning = false }) {
  const view = accountView(saved)
  if (!view.entries.length) {
    return el('div', { class: 'overview' }, [
      el('section', { class: 'azc-card hero hero--empty' }, [
        scoreGauge(null),
        el('div', { class: 'azc-stack' }, [
          el('h2', { class: 'panel__title', text: 'No workload scanned yet' }),
          el('p', { class: 'azc-description', text: 'A scan reads the configuration of each workload through the Azion API, tests its origins and domains, and lists what to fix first. Nothing is changed in the account.' }),
          el('div', {}, el('button', { class: 'azc-btn azc-btn--primary azc-btn--small', type: 'button', text: total ? `Scan all ${total} workloads` : 'Scan all workloads', onClick: onScanAll, disabled: busy })),
        ]),
      ]),
    ])
  }

  const groups = riskGroups(view.open)
  const totalOpen = SEVERITY_ORDER.reduce((n, k) => n + view.counts[k], 0)
  const lastScan = view.entries.map((e) => latest(e).at).sort().pop()
  const band = scoreBand(view.score)

  const hero = el('section', { class: 'azc-card hero' }, [
    el('div', { class: 'hero__gauge' }, scoreGauge(view.score)),
    el('div', { class: 'hero__body' }, [
      el('p', { class: 'hero__headline' }, [
        el('strong', { text: plural(totalOpen, 'open risk') }),
        ` across ${plural(view.entries.length, 'workload')}`,
        view.counts.critical ? el('span', { class: 'hero__alert', text: ` · ${view.counts.critical} critical to fix now` }) : null,
      ]),
      severityBar(view.counts, { height: 14, onSelect: (sev) => onRisks({ severity: sev }) }),
      el('p', { class: 'score-note', text: SCORE_NOTE }),
      el('div', { class: 'kpis' }, [
        kpi('Workloads scanned', `${view.entries.length}${total != null ? ` / ${total}` : ''}`),
        kpi('Resolved since previous scan', String(view.resolved), view.resolved ? 'good' : null),
        kpi('Last scan', formatDate(lastScan)),
      ]),
    ]),
  ])
  hero.dataset.band = band.tone

  // Origins tested only from Azion cannot be shown closed to the Internet; say why and how to confirm.
  const untested = view.entries.reduce((n, e) => n + latest(e).findings.filter((f) => f.id === 'ORG-REACH' && f.status === 'inconclusive' && latest(e).external === false).length, 0)
  const notice = untested
    ? el('div', { class: 'notice' }, [
        el('span', { text: `${plural(untested, 'origin')} not tested from outside Azion, so exposure to direct access is not confirmed.${externalOff ? ' Turn on External checks and scan again.' : ' Scan again to test them.'}` }),
        externalOff && onExternal ? el('button', { type: 'button', class: 'azc-btn azc-btn--outlined azc-btn--small', text: 'Turn on External checks', onClick: onExternal }) : null,
      ])
    : null

  const fixFirst = card(
    'Fix first',
    groups.length ? fixFirstList(groups, { onSee: (g) => onRisks({ check: g.id }) }) : el('p', { class: 'azc-description', text: 'No open risks in the scanned workloads.' }),
    { action: groups.length > 5 ? linkButton(`All ${groups.length} risk types`, () => onRisks({})) : null },
  )

  const rowsByControl = controlRows(view.open, (label) => onRisks({ control: label }))
  const controls = card('Risks by control', rowsByControl.length ? stackedRows(rowsByControl) : el('p', { class: 'azc-description', text: 'Nothing open.' }))

  const trend = scoreTrend(view.entries)
  const evolution = card(
    'Hardening score over time',
    trend.length > 1
      ? trendChart(trend)
      : el('div', { class: 'trend-empty' }, [
          el('span', { class: 'trend-empty__value', text: String(view.score) }),
          el('span', { class: 'azc-description', text: `First scans on ${trend[0]?.label || 'today'}. Scan again on another day to see how the score evolves.` }),
        ]),
  )

  const worst = [...view.entries].sort((a, b) => latest(a).summary.score - latest(b).summary.score).slice(0, 6)
  const atRisk = card(
    'Workloads with the lowest hardening score',
    el(
      'ul',
      { class: 'worst' },
      worst.map((e) => {
        const s = latest(e).summary
        return el('li', { class: 'worst__row' }, [
          el('button', { type: 'button', class: 'worst__name', text: e.name, onClick: () => onOpenWorkload(e.id) }),
          badge(String(s.score), scoreBand(s.score).tone),
          severityBar(s.counts, { legend: false, height: 8 }),
        ])
      }),
    ),
  )

  const pillars = pillarScores(saved)
  const pillarPanel = card('Hardening by pillar', [
    el('div', { class: 'pillars' }, [
      radarChart(pillars.map((p) => ({ label: p.label, value: p.value }))),
      el('ul', { class: 'pillars__list' }, [...pillars].sort((a, b) => (a.value ?? 101) - (b.value ?? 101)).map((p) => el('li', {}, [
        el('span', { class: 'pillars__name', text: p.label }),
        p.value == null ? badge('n/a', 'none', 'Nothing in this pillar was evaluated yet') : badge(String(p.value), scoreBand(p.value).tone),
        el('span', { class: 'azc-meta', text: p.value == null ? 'not evaluated' : p.open ? plural(p.open, 'open risk') : 'no open risk' }),
      ]))),
    ]),
    el('p', { class: 'score-note', text: 'Same weighted score as the workloads, per group of controls, over every scanned workload and the account-wide checks. Controls applied, not how well they block.' }),
  ])

  const acc = view.account
  const accountPanel = card(
    'Account-wide controls',
    acc
      ? [controlTiles(acc.findings), el('p', { class: 'azc-meta', text: `Data Stream, DNSSEC and unused resources · checked ${formatDate(acc.at)}` })]
      : el('p', { class: 'azc-description', text: 'Data Stream to a SIEM, DNSSEC on the Edge DNS zones, and resources no workload uses: checked once for the whole account.' }),
    { action: onCheckAccount ? el('button', { class: 'azc-btn azc-btn--outlined azc-btn--small', type: 'button', text: accountRunning ? 'Checking…' : acc ? 'Check again' : 'Check the account', onClick: onCheckAccount, disabled: accountRunning }) : null },
  )

  return el('div', { class: 'overview' }, [hero, notice, el('div', { class: 'panels' }, [pillarPanel, accountPanel]), el('div', { class: 'panels' }, [fixFirst, controls, evolution, atRisk])])
}

function kpi(label, value, tone) {
  return el('div', { class: 'kpi' }, [el('span', { class: 'kpi__label', text: label }), el('span', { class: `kpi__value${tone ? ` kpi__value--${tone}` : ''}`, text: value })])
}

// ---------- Risks ----------

export function renderRisks(saved, filter, { onFilter, onOpenWorkload }) {
  const view = accountView(saved)
  if (!view.entries.length) return emptyState('Scan workloads to list their risks.')
  const controls = [...new Set(view.open.map((f) => f.control))].sort()
  const visible = view.open.filter((f) => (!filter.severity || f.severity === filter.severity) && (!filter.control || f.control === filter.control) && (!filter.check || f.id === filter.check))
  const groups = riskGroups(visible)

  const sevButtons = [null, ...SEVERITY_ORDER].map((sev) => {
    const n = sev ? view.counts[sev] : view.open.length
    const active = (filter.severity || null) === sev
    return el('button', { type: 'button', class: `chip${active ? ' chip--active' : ''}${sev ? ` chip--${sev}` : ''}`, 'aria-pressed': String(active), onClick: () => onFilter({ ...filter, severity: sev, check: null }) }, [
      sev ? el('span', { class: `dot sev-bg--${sev}` }) : null,
      el('span', { text: sev ? sev[0].toUpperCase() + sev.slice(1) : 'All' }),
      el('span', { class: 'chip__count', text: String(n) }),
    ])
  })
  const controlSelect = el(
    'select',
    { class: 'azc-input azc-select risk-control', 'aria-label': 'Filter by control', onChange: (e) => onFilter({ ...filter, control: e.target.value || null, check: null }) },
    [el('option', { value: '', text: 'All controls' }), ...controls.map((c) => el('option', { value: c, text: c, selected: filter.control === c }))],
  )
  const bar = el('div', { class: 'filters' }, [
    el('div', { class: 'chips', role: 'group', 'aria-label': 'Filter by severity' }, sevButtons),
    controlSelect,
    filter.check ? el('button', { type: 'button', class: 'chip chip--active', onClick: () => onFilter({ ...filter, check: null }) }, [el('span', { text: ACTIONS[filter.check] || filter.check }), el('span', { class: 'chip__x', text: '×', 'aria-hidden': 'true' })]) : null,
  ])

  const list = groups.length
    ? groups.map((g) => {
        return el('section', { class: `azc-card risk sev-edge--${g.severity}` }, [
          el('div', { class: 'risk__head' }, [
            severityTag(g.severity),
            el('span', { class: 'azc-tag', text: g.control }),
            el('h3', { class: 'risk__title', text: g.title }),
            el('span', { class: 'risk__count', text: `${g.workloads.size ? plural(g.workloads.size, 'workload') : 'Account-wide'} · ${plural(g.items.length, 'finding')}` }),
          ]),
          el('p', { class: 'risk__text', text: g.recommendation }),
          contractNote(g.notice),
          whereList(g, { onOpenWorkload, open: groups.length === 1 }),
        ])
      })
    : [el('div', { class: 'azc-card azc-empty' }, el('span', { text: 'No open risk matches these filters.' }))]

  return el('div', { class: 'risks' }, [bar, el('p', { class: 'azc-meta', text: `${plural(groups.length, 'risk type')} · ${plural(visible.length, 'finding')} in ${plural(view.entries.length, 'scanned workload')}` }), ...list])
}

// ---------- Where a risk is ----------

const TYPE_LABEL = {
  firewall_rule: 'Firewall rule',
  firewall: 'Firewall',
  waf: 'WAF',
  workload: 'Workload',
  connector: 'Connector',
  origin: 'Origin',
  certificate: 'Certificate',
  domain: 'Domain',
  function_instance: 'Function instance',
  application: 'Application',
  dns_zone: 'DNS zone',
  account: 'Account',
  step: 'Scan step',
}

/**
 * The finding detail without what the row already shows: the quoted resource name, a leading "Rule", the trailing
 * period, and "in logging mode" style wording made short. "Rule "X" applies WAF #1 in logging mode." -> "WAF #1 in Logging".
 */
export function shortDetail(f) {
  let t = String(f.detail || '').trim()
  const name = f.resource?.name
  if (name) t = t.split(`"${name}"`).join('').split(name).join('')
  t = t
    .replace(/^\s*(Rule|Exception|Instance)\s+/i, '')
    .replace(/^\s*applies\s+/i, '')
    .replace(/\bin (logging|learning|counting) mode\b/i, (_, m) => `in ${m[0].toUpperCase()}${m.slice(1)}`)
    .replace(/\s+/g, ' ')
    .replace(/^[\s:·,-]+|[\s.]+$/g, '')
  return t ? t[0].toUpperCase() + t.slice(1) : ''
}

/**
 * Each affected resource once, with the workloads it affects as chips. Workloads that share a Firewall share its rules,
 * so grouping by workload repeated every rule; this lists the rule once and names both workloads.
 */
function whereList(g, { onOpenWorkload, open }) {
  const byResource = new Map()
  for (const f of g.items) {
    const key = `${f.resource.type}:${f.resource.id}`
    const e = byResource.get(key) || { f, workloads: new Map() }
    e.workloads.set(f.workload.id, f.workload.name)
    byResource.set(key, e)
  }
  const rows = [...byResource.values()]
  const types = [...new Set(rows.map((r) => TYPE_LABEL[r.f.resource.type] || r.f.resource.type))]
  const scope = g.workloads.size ? `${plural(g.workloads.size, 'workload')}${g.accountWide ? ' and the account' : ''}` : 'the account'
  const label = `Where: ${plural(rows.length, types.length === 1 ? types[0].toLowerCase() : 'resource')} in ${scope}`
  const SHOW = 8
  const chip = (id, name) => (id === 'account' ? el('span', { class: 'chip chip--static', text: 'Account-wide' }) : el('button', { type: 'button', class: 'chip chip--small', text: name, onClick: () => onOpenWorkload(id) }))
  // When every resource affects the same workloads, they are named once above the table instead of on every row.
  const sets = rows.map((r) => [...r.workloads.keys()].sort().join('|'))
  const shared = rows.length > 1 && sets.every((k) => k === sets[0])
  const chips = (workloads) => el('div', { class: 'where__chips' }, [...workloads.entries()].slice(0, 3).map(([id, name]) => chip(id, name)).concat(workloads.size > 3 ? [el('span', { class: 'azc-meta', text: `+${workloads.size - 3}` })] : []))
  const row = ({ f, workloads }) =>
    el('tr', {}, [
      el('td', { class: 'where__resource' }, [el('span', { class: 'where__type', text: TYPE_LABEL[f.resource.type] || f.resource.type }), el('span', { class: 'where__name', text: f.resource.name })]),
      el('td', { class: 'where__what', text: shortDetail(f) || '—' }),
      shared ? null : el('td', {}, chips(workloads)),
    ])
  const heads = shared ? ['Resource', 'What'] : ['Resource', 'What', 'Workloads']
  const table = (list) => el('div', { class: 'azc-table-wrap' }, el('table', { class: 'azc-table where' }, [el('thead', {}, el('tr', {}, heads.map((h) => el('th', { text: h })))), el('tbody', {}, list.map(row))]))
  return el('details', { class: 'risk__where', open: open || null }, [
    el('summary', { text: label }),
    shared ? el('div', { class: 'where__shared' }, [el('span', { class: 'azc-meta', text: 'Affects' }), chips(rows[0].workloads)]) : null,
    table(rows.slice(0, SHOW)),
    rows.length > SHOW ? el('details', { class: 'where__more' }, [el('summary', { text: `Show all ${rows.length}` }), table(rows.slice(SHOW))]) : null,
  ])
}

// ---------- Shared pieces: controls, header strip ----------

const CONTROL_ORDER = ['WAF', 'Bot Manager', 'Firewall', 'Origin Shield', 'TLS', 'Security headers', 'Attack surface']
const HEADER_NAMES = ['Strict-Transport-Security', 'Content-Security-Policy', 'X-Frame-Options or frame-ancestors', 'X-Content-Type-Options', 'Referrer-Policy', 'Permissions-Policy']
const HEADER_SHORT = { 'Strict-Transport-Security': 'HSTS', 'Content-Security-Policy': 'CSP', 'X-Frame-Options or frame-ancestors': 'Frame', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'Referrer', 'Permissions-Policy': 'Permissions' }
const SCOPED = { api: ['Strict-Transport-Security', 'X-Content-Type-Options'], redirect: ['Strict-Transport-Security'] }

/**
 * One tile per control with its state: risks (worst severity), passed, or not applicable. The worst open finding is
 * named on the tile, so a reader sees what is wrong without opening the list.
 */
export function controlTiles(findings) {
  const byControl = new Map()
  for (const f of findings) {
    if (f.id === 'SCAN-ERROR') continue
    const c = byControl.get(f.control) || { fail: [], pass: 0, inconclusive: 0, na: 0 }
    if (f.status === 'fail') c.fail.push(f)
    else if (f.status === 'pass') c.pass++
    else if (f.status === 'inconclusive') c.inconclusive++
    else c.na++
    byControl.set(f.control, c)
  }
  const order = [...CONTROL_ORDER.filter((c) => byControl.has(c)), ...[...byControl.keys()].filter((c) => !CONTROL_ORDER.includes(c))]
  return el(
    'div',
    { class: 'controls' },
    order.map((name) => {
      const c = byControl.get(name)
      const worst = c.fail.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity))[0]
      const tone = worst ? (['critical', 'high'].includes(worst.severity) ? 'poor' : 'fair') : c.pass ? 'good' : 'none'
      const status = worst ? plural(c.fail.length, 'risk') : c.pass ? 'OK' : c.na ? 'Not applicable' : 'Not confirmed'
      return el('div', { class: `control control--${tone}` }, [
        el('div', { class: 'control__head' }, [el('span', { class: 'control__name', text: name }), badge(status, tone)]),
        el('span', { class: 'control__note', text: worst ? worst.title : c.pass ? `${plural(c.pass, 'check')} passed` : c.na ? 'Static content only' : `${plural(c.inconclusive, 'check')} inconclusive` }),
      ])
    }),
  )
}

/** Six squares, one per graded header: green present, red missing or weak, gray not graded for APIs and redirects. */
export function headerStrip(f) {
  if (!f?.data || f.status === 'inconclusive') return null
  const scope = SCOPED[f.data.scope] || HEADER_NAMES
  const missing = new Set(f.data.missing || [])
  return el(
    'div',
    { class: 'hstrip', role: 'img', 'aria-label': HEADER_NAMES.map((h) => `${h}: ${!scope.includes(h) ? 'not graded' : missing.has(h) ? 'missing' : 'present'}`).join(', ') },
    HEADER_NAMES.map((h) => {
      const state = !scope.includes(h) ? 'skip' : missing.has(h) ? 'miss' : 'ok'
      return el('span', { class: `hstrip__cell hstrip__cell--${state}`, title: `${h}: ${state === 'skip' ? 'not graded' : state === 'miss' ? 'missing or weak' : 'present'}`, text: HEADER_SHORT[h] })
    }),
  )
}

/** Domain rows of one or more workloads as a table of badges. */
export function domainTable(rows, { onOpenWorkload, showWorkload = true } = {}) {
  return el('div', { class: 'azc-table-wrap' }, el('table', { class: 'azc-table domains' }, [
    el('thead', {}, el('tr', {}, [...['Domain'], ...(showWorkload ? ['Workload'] : []), 'Certificate', 'HTTPS', 'Headers', 'DNS'].map((h) => el('th', { text: h })))),
    el('tbody', {}, rows.map((r) => el('tr', {}, [
      el('td', { class: 'domains__host' }, [el('span', { class: 'azc-mono', text: breakable(r.host) }), r.leak?.status === 'fail' ? el('span', { class: 'azc-meta', text: r.leak.detail }) : null]),
      showWorkload ? el('td', {}, onOpenWorkload ? el('button', { type: 'button', class: 'link-btn', text: r.workload.name, onClick: () => onOpenWorkload(r.workload.id) }) : r.workload.name) : null,
      el('td', {}, certBadge(r.cert)),
      el('td', {}, r.checked ? httpsBadge(r.https) : badge('Scan again', 'none', 'Scanned before domain checks existed')),
      el('td', {}, r.checked ? el('div', { class: 'domains__headers' }, [headersBadge(r.headers), headerStrip(r.headers)]) : '—'),
      el('td', {}, r.checked ? dnsBadge(r.dns) : '—'),
    ]))),
  ]))
}

/** Domain rows as stacked cards for narrow places such as the drawer. */
export function domainCards(rows) {
  return el(
    'ul',
    { class: 'dcards' },
    rows.map((r) =>
      el('li', { class: 'dcard' }, [
        el('span', { class: 'azc-mono dcard__host', text: breakable(r.host) }),
        el('div', { class: 'dcard__badges' }, [
          labelled('Certificate', certBadge(r.cert)),
          labelled('HTTPS', r.checked ? httpsBadge(r.https) : badge('Scan again', 'none')),
          labelled('Headers', r.checked ? headersBadge(r.headers) : badge('—', 'none')),
          labelled('DNS', r.checked ? dnsBadge(r.dns) : badge('—', 'none')),
        ]),
        r.checked ? headerStrip(r.headers) : null,
        r.leak?.status === 'fail' ? el('span', { class: 'azc-meta', text: r.leak.detail }) : null,
      ]),
    ),
  )
}

// Long host names wrap after a dot instead of in the middle of a label.
function breakable(host) {
  return String(host).replace(/\./g, '.\u200b')
}

function labelled(label, node) {
  return el('span', { class: 'dcard__item' }, [el('span', { class: 'dcard__label', text: label }), node])
}

/** Ranked "fix first" list. onSee(group) adds a link to the affected workloads. */
export function fixFirstList(groups, { limit = 5, onSee = null } = {}) {
  return el(
    'ol',
    { class: 'actions-list' },
    groups.slice(0, limit).map((g) =>
      el('li', { class: 'action' }, [
        el('div', { class: 'action__head' }, [severityTag(g.severity), el('span', { class: 'action__title', text: g.title })]),
        el('p', { class: 'action__text', text: firstSentence(g.recommendation) }),
        g.notice ? el('p', { class: 'action__contract', text: 'Check your contract and reservation first: adds consumption.', title: g.notice }) : null,
        el('div', { class: 'action__meta' }, [
          el('span', { class: 'azc-meta', text: `${g.workloads.size ? plural(g.workloads.size, 'workload') : 'Account-wide'} · ${g.control}` }),
          onSee ? linkButton('See where', () => onSee(g), `See where to ${g.title.toLowerCase()}`) : null,
        ]),
      ]),
    ),
  )
}

/** Risk counts per control, for the stacked rows chart, heaviest first. */
export function controlRows(open, onClick = null) {
  const byControl = new Map()
  for (const f of open) {
    const c = byControl.get(f.control) || emptyCounts()
    c[f.severity]++
    byControl.set(f.control, c)
  }
  const weight = (c) => SEVERITY_ORDER.reduce((n, k) => n + c[k] * WEIGHTS[k], 0)
  return [...byControl.entries()].sort((a, b) => weight(b[1]) - weight(a[1])).map(([label, counts]) => ({ label, counts, onClick: onClick ? () => onClick(label) : null }))
}

// ---------- Domains ----------

export function certBadge(f) {
  if (!f) return badge('Azion managed', 'good', 'Default Azion certificate, renewed by Azion')
  if (f.status === 'inconclusive') return badge('Unknown', 'none', f.detail)
  const d = f.data || {}
  if (d.days != null && d.days < 0) return badge('Expired', 'poor', f.detail)
  if (d.managed) return badge(d.days != null ? `${d.days} d · auto` : 'Auto-renewed', 'good', f.detail)
  if (d.days == null) return badge(f.status === 'pass' ? 'Valid' : f.title, f.status === 'pass' ? 'good' : 'fair', f.detail)
  return badge(`${d.days} days`, d.days <= 15 ? 'poor' : d.days <= 60 ? 'fair' : 'good', f.detail)
}

export function httpsBadge(f) {
  if (!f) return badge('—', 'none')
  if (f.status === 'pass') return badge('Valid', 'good')
  if (f.status === 'inconclusive') return badge(/resolve/.test(f.title) ? 'No DNS' : 'No answer', 'none', f.detail)
  const reason = /expired/.test(f.detail) ? 'Expired' : /cover/.test(f.detail) ? 'Wrong name' : /chain/.test(f.detail) ? 'Bad chain' : 'Invalid'
  return badge(reason, 'poor', f.detail)
}

export function headersBadge(f) {
  if (!f) return badge('—', 'none')
  if (f.status === 'inconclusive') return badge('Not graded', 'none', f.detail)
  const grade = f.data?.grade || (f.status === 'pass' ? 'A' : (f.title.match(/grade ([A-D])/) || [])[1] || '?')
  const tone = grade === 'A' ? 'good' : grade === 'B' ? 'fair' : 'poor'
  const scope = f.data?.scope === 'api' ? ' API' : f.data?.scope === 'redirect' ? ' redirect' : ''
  return badge(`${grade}${scope}`, tone, f.detail)
}

export function dnsBadge(f) {
  if (!f) return badge('Not checked', 'none', 'Turn on External checks to resolve the domain through dns.google.')
  const state = f.data?.state
  if (f.status === 'pass') return badge('Azion', 'good', f.detail)
  if (f.status === 'inconclusive') return badge(state === 'a' ? 'A record' : 'Unknown', 'none', f.detail)
  if (state === 'nx' || state === 'none') return badge('No record', 'fair', f.detail)
  return badge('Elsewhere', 'poor', f.detail)
}

export function domainRows(saved) {
  const rows = []
  for (const e of Object.values(saved.targets)) {
    const scan = latest(e)
    if (!scan) continue
    const cert = scan.findings.find((f) => f.id === 'TLS-CERT-EXP')
    const byDomain = new Map()
    for (const f of scan.findings) if (f.resource.type === 'domain') byDomain.set(f.resource.id, { ...(byDomain.get(f.resource.id) || {}), [f.id]: f })
    for (const host of e.domains || scan.links?.domains || []) {
      if (String(host).startsWith('*.')) continue
      const f = byDomain.get(host) || {}
      rows.push({ host, workload: e, cert, https: f['TLS-CERT-HOST'], headers: f['HDR-GRADE'], leak: f['HDR-LEAK'], dns: f['DNS-AZION'], checked: byDomain.has(host) })
    }
  }
  return rows.sort((a, b) => rank(b) - rank(a) || a.host.localeCompare(b.host))
}

// Worst first: expired or invalid certificates, then domains off Azion, then weak headers.
function rank(r) {
  let n = 0
  if (r.cert?.data?.days != null && r.cert.data.days < 0) n += 100
  else if (r.cert?.status === 'fail') n += 40
  if (r.https?.status === 'fail') n += 80
  if (r.dns?.status === 'fail') n += 60
  if (r.headers?.status === 'fail') n += r.headers.severity === 'medium' ? 20 : 10
  return n
}

export function renderDomains(saved, { onOpenWorkload, surface = null, onSurface = null, externalOff = false }) {
  const rows = domainRows(saved)
  const surfacePanel = onSurface ? renderSurface(surface || {}, { onSurface, externalOff }) : null
  if (!rows.length) return el('div', { class: 'domains-view' }, [emptyState('Scan workloads to check the certificate, headers and DNS of their domains.'), surfacePanel])
  const expiring = rows.filter((r) => r.cert?.status === 'fail').map((r) => r.cert.resource.id)
  const grades = { A: 0, B: 0, C: 0, D: 0 }
  for (const r of rows) {
    const g = r.headers?.data?.grade || (r.headers?.status === 'pass' ? 'A' : (r.headers?.title.match(/grade ([A-D])/) || [])[1])
    if (g && grades[g] != null) grades[g]++
  }
  const graded = Object.values(grades).reduce((a, b) => a + b, 0)
  const summary = el('div', { class: 'tiles' }, [
    tile('Domains', String(rows.length), `${rows.filter((r) => !r.checked).length ? `${rows.filter((r) => !r.checked).length} need a new scan` : 'all checked'}`),
    tile('Certificates to renew', String(new Set(expiring).size), 'expired or expiring in 60 days', new Set(expiring).size ? 'poor' : 'good'),
    tile('Invalid HTTPS', String(rows.filter((r) => r.https?.status === 'fail').length), 'browsers refuse the connection', rows.some((r) => r.https?.status === 'fail') ? 'poor' : 'good'),
    tile('Off Azion', String(rows.filter((r) => r.dns?.status === 'fail').length), 'skip the Firewall and WAF', rows.some((r) => r.dns?.status === 'fail' && r.dns.severity === 'high') ? 'poor' : 'good'),
    el('div', { class: 'azc-card tile' }, [
      el('span', { class: 'kpi__label', text: 'Security headers' }),
      el('div', { class: 'grades' }, Object.entries(grades).map(([g, n]) => el('div', { class: 'grades__col' }, [el('div', { class: `grades__bar grade-bg--${g}`, style: `height:${graded ? Math.max(4, (n / graded) * 48) : 4}px` }), el('span', { class: 'grades__label', text: `${g} ${n}` })]))),
    ]),
  ])

  const table = domainTable(rows, { onOpenWorkload })

  return el('div', { class: 'domains-view' }, [summary, table, el('p', { class: 'azc-meta', text: 'Hover a badge for details. Headers: A to D on six headers; APIs are graded on HSTS and nosniff, redirects on HSTS.' }), surfacePanel])
}

const SURFACE_STATES = [
  { key: 'other', label: 'Answer outside Azion', cls: 'out--learning', tone: 'poor' },
  { key: 'a', label: 'A record, not confirmed', cls: 'out--detected', tone: 'fair' },
  { key: 'azion', label: 'Point to Azion', cls: 'out--blocked', tone: 'good' },
  { key: 'gone', label: 'No DNS record', cls: 'cat--4', tone: 'none' },
]
const surfaceState = (dns) => (dns?.state === 'other' || dns?.state === 'private' ? 'other' : dns?.state === 'a' ? 'a' : dns?.state === 'azion' ? 'azion' : 'gone')

/**
 * Subdomains of the account domains found in public Certificate Transparency logs that no workload serves. Those that
 * answer outside Azion are what automated reconnaissance finds first, and they skip the Firewall and the WAF.
 */
function renderSurface(state, { onSurface, externalOff }) {
  const head = el('div', { class: 'panel__head' }, [
    el('h2', { class: 'panel__title', text: 'Subdomains in public certificates' }),
    externalOff ? null : el('button', { class: 'azc-btn azc-btn--outlined azc-btn--small', type: 'button', text: state.loading ? 'Searching…' : state.data ? 'Search again' : 'Search', onClick: onSurface, disabled: state.loading }),
  ])
  const intro = el('p', { class: 'score-note', text: 'Every TLS certificate is published in Certificate Transparency logs, and reconnaissance tools read them first. Names there that no workload serves and that answer outside Azion skip the Firewall and the WAF. Sends the registrable domains to crt.sh and the names to dns.google.' })
  if (externalOff) return el('section', { class: 'azc-card panel' }, [head, intro, el('p', { class: 'azc-description', text: 'Turn on External checks in Security Checks to search.' })])
  if (state.error) return el('section', { class: 'azc-card panel' }, [head, intro, el('p', { class: 'azc-description', text: `Search failed: ${state.error.message}` })])
  if (!state.data) return el('section', { class: 'azc-card panel' }, [head, intro, state.loading ? el('div', { class: 'azc-row' }, [el('span', { class: 'azc-spinner', 'aria-hidden': 'true' }), el('span', { class: 'azc-meta', text: 'Reading crt.sh and resolving names… up to a minute.' })]) : null])

  const d = state.data
  const list = d.discovered.map((x) => ({ ...x, state: surfaceState(x.dns) }))
  const count = (k) => list.filter((x) => x.state === k).length
  const parts = SURFACE_STATES.map((s) => ({ label: s.label, value: count(s.key), cls: s.cls }))
  const ordered = [...list].sort((a, b) => SURFACE_STATES.findIndex((s) => s.key === a.state) - SURFACE_STATES.findIndex((s) => s.key === b.state) || a.host.localeCompare(b.host))
  const failed = d.apexes.filter((a) => a.error)
  const summary = el('p', { class: 'headline' }, [
    `${d.apexes.map((a) => a.apex).join(', ')}: `,
    el('strong', { class: count('other') ? 'headline--risk-text' : '', text: `${count('other')} of ${list.length} names outside the workloads answer outside Azion` }),
    d.skipped ? ` (first ${list.length} of ${list.length + d.skipped} checked)` : '',
    '.',
  ])
  return el('section', { class: 'azc-card panel' }, [
    head,
    intro,
    summary,
    el('div', { class: 'donut-row' }, [donut(parts, { center: String(list.length), caption: 'names' }), el('div', { class: 'legend legend--column' }, SURFACE_STATES.map((s) => el('span', { class: 'legend__item' }, [el('span', { class: `dot ${s.cls}` }), el('span', { class: 'legend__count', text: String(count(s.key)) }), el('span', { class: 'legend__label', text: s.label })])))]),
    list.length
      ? el('div', { class: 'azc-table-wrap' }, el('table', { class: 'azc-table' }, [
          el('thead', {}, el('tr', {}, ['Subdomain', 'DNS', 'Answers from'].map((h) => el('th', { text: h })))),
          el('tbody', {}, ordered.slice(0, 40).map((x) => {
            const st = SURFACE_STATES.find((s) => s.key === x.state)
            return el('tr', {}, [el('td', { class: 'azc-mono', text: x.host }), el('td', {}, badge(st.label, st.tone)), el('td', { class: 'azc-meta', text: x.dns?.target || '—' })])
          })),
        ]))
      : el('p', { class: 'azc-description', text: 'Every name in the certificates is served by a workload.' }),
    failed.length ? el('p', { class: 'azc-meta', text: `Not searched: ${failed.map((a) => `${a.apex} (${a.error})`).join(', ')}.` }) : null,
  ])
}

function tile(label, value, note, tone) {
  return el('div', { class: 'azc-card tile' }, [el('span', { class: 'kpi__label', text: label }), el('span', { class: `tile__value${tone ? ` tile__value--${tone}` : ''}`, text: value }), el('span', { class: 'azc-meta', text: note })])
}

function emptyState(text) {
  return el('div', { class: 'azc-card azc-empty' }, el('span', { text }))
}
