import { el, formatDate } from './ui.js'
import { stackedDays, donut, badge, valueRows } from './charts.js'
import { compact } from './consumption-view.js'
import { percent } from './format.js'

const OUTCOMES = [
  { key: 'blocked', label: 'Blocked by the WAF', cls: 'out--blocked' },
  { key: 'detected', label: 'Detected under the threshold', cls: 'out--detected' },
  { key: 'learning', label: 'Passed: WAF in Learning', cls: 'out--learning' },
]
const ACTIVITY_NOTE =
  'Observed in the last 7 days in Real-Time Events: what reached the edge and what the WAF did with it. It is activity, not a measure of how well the configuration protects.'

function panel(title, children, meta) {
  return el('section', { class: 'azc-card panel' }, [el('div', { class: 'panel__head' }, [el('h2', { class: 'panel__title', text: title }), meta ? el('span', { class: 'azc-meta', text: meta }) : null]), ...[].concat(children)])
}

function stat(label, value, note, tone) {
  return el('div', { class: `azc-card tile${tone ? ` tile--${tone}` : ''}` }, [el('span', { class: 'kpi__label', text: label }), el('span', { class: `tile__value${tone ? ` tile__value--${tone}` : ''}`, text: value }), note ? el('span', { class: 'azc-meta', text: note }) : null])
}

function legend(parts) {
  return el('div', { class: 'legend' }, parts.map((p) => el('span', { class: 'legend__item' }, [el('span', { class: `dot ${p.cls}` }), el('span', { class: 'legend__label', text: p.label })])))
}

function threePart(row, parts) {
  return el('div', { class: 'cov__bar' }, parts.filter((p) => row[p.key]).map((p) => el('span', { class: p.cls, style: `flex:${row[p.key]}`, title: `${p.label}: ${compact(row[p.key])}` })))
}

function loading(text, note) {
  return [el('div', { class: 'notice' }, el('span', { text: note })), el('div', { class: 'azc-card azc-empty' }, [el('span', { class: 'azc-spinner', 'aria-hidden': 'true' }), el('span', { text })])]
}

function failure(error, onLoad, note) {
  const denied = error.status === 401 || error.status === 403
  return [
    el('div', { class: 'notice' }, el('span', { text: note })),
    el('div', { class: 'azc-card azc-empty' }, [
      el('span', { text: denied ? 'This user cannot read Real-Time Events or Real-Time Metrics for the account.' : `Could not read the data: ${error.message}` }),
      denied ? null : el('button', { class: 'azc-btn azc-btn--outlined azc-btn--small', type: 'button', text: 'Try again', onClick: onLoad }),
    ]),
  ]
}

/** Insights > Activity: WAF outcomes per day, attack families, where attacks passed, reconnaissance and scanners. */
export function renderActivity(state, { onLoad, onRisks }) {
  if (state.loading) return el('div', { class: 'activity' }, loading('Reading 7 days of events… this takes up to a minute on large accounts.', ACTIVITY_NOTE))
  if (state.error) return el('div', { class: 'activity' }, failure(state.error, onLoad, ACTIVITY_NOTE))
  const a = state.data
  if (!a) return el('div', { class: 'activity' }, [el('div', { class: 'notice' }, el('span', { text: ACTIVITY_NOTE })), el('div', { class: 'azc-card azc-empty' }, [el('span', { text: 'Attacks the WAF blocked or let through, reconnaissance and the most active scanners in the last 7 days.' }), el('button', { class: 'azc-btn azc-btn--primary azc-btn--small', type: 'button', text: 'Load activity', onClick: onLoad })])])

  const t = a.totals
  const attacks = t.blocked + t.learning + t.detected
  const ratio = t.blocked ? t.learning / t.blocked : null
  const headline = t.learning
    ? el('p', { class: 'headline headline--risk' }, [
        el('strong', { text: `${compact(t.learning)} attacks reached the applications because the WAF is in Learning mode` }),
        ratio && ratio >= 1.5 ? `, ${ratio >= 10 ? Math.round(ratio) : ratio.toFixed(1)}× more than it blocked.` : '.',
        onRisks ? el('button', { type: 'button', class: 'link-btn headline__link', text: ' See the WAF rules in Learning', onClick: () => onRisks({ check: 'WAF-MODE' }) }) : null,
      ])
    : el('p', { class: 'headline' }, el('strong', { text: attacks ? 'Every attack the WAF flagged in 7 days was blocked or scored under the threshold.' : 'The WAF flagged no attack in 7 days.' }))

  const tiles = el('div', { class: 'tiles' }, [
    stat('Blocked by the WAF', compact(t.blocked), `${percent(attacks ? t.blocked / attacks : null)} of flagged requests`, 'good'),
    stat('Passed: WAF in Learning', compact(t.learning), 'would have been blocked in Blocking mode', t.learning ? 'poor' : null),
    stat('Detected under the threshold', compact(t.detected), 'scored, not enough to block', null),
    stat('Scanning addresses, 24 h', String(a.scanners.filter((s) => s.count >= 100).length), 'with 100+ errors (400 to 429)', null),
  ])

  const perDay = panel('Attacks per day', [legend(OUTCOMES), stackedDays(a.perDay, OUTCOMES, { format: compact })], `last ${a.days} days, UTC`)

  const fams = a.families.slice(0, 8)
  const families = panel(
    'Attack families',
    fams.length
      ? el('div', { class: 'cov' }, fams.map((f) => el('div', { class: 'cov__row cov__row--compact' }, [el('span', { class: 'cov__name', text: f.family }), el('span', { class: 'cov__total azc-num', text: compact(f.blocked + f.learning + f.detected) }), threePart(f, OUTCOMES), el('span', { class: f.learning ? 'cov__note cov__note--risk' : 'cov__note', text: f.learning ? `${compact(f.learning)} passed` : 'none passed' })])))
      : el('p', { class: 'azc-description', text: 'No attack family flagged.' }),
  )

  const where = panel(
    'Where attacks passed',
    a.learningHosts.length
      ? valueRows(a.learningHosts.map((h) => ({ label: h.host, value: h.count, cls: 'out--learning' })), { format: compact })
      : el('p', { class: 'azc-description', text: 'No host let attacks through because of Learning mode.' }),
    'hosts with the WAF in Learning, 7 days',
  )

  const groups = new Map()
  for (const s of a.signatures) groups.set(s.group, [...(groups.get(s.group) || []), s])
  const recon = panel('Reconnaissance seen', [
    el('p', { class: 'score-note', text: 'Requests that match the probes of automated reconnaissance (ARTEX rules). Some are legitimate, such as health checks on /actuator or GraphQL clients. "Answered" counts probes that got a 2xx or 3xx: it can be a real exposure, or a site that answers 200 for any path. Check those first.' }),
    el('div', { class: 'recon' }, [...groups.entries()].map(([group, list]) => el('div', { class: 'recon__group' }, [
      el('h3', { class: 'recon__title', text: group }),
      ...list.filter((s) => s.count).map((s) => el('div', { class: 'recon__row' }, [el('span', { text: s.label }), el('span', { class: 'azc-num', text: compact(s.count) }), s.served ? badge(`${compact(s.served)} answered`, s.group === 'Sensitive files' ? 'poor' : 'fair', 'Answered with 2xx or 3xx') : badge('none answered', 'good')])),
      list.every((s) => !s.count) ? el('span', { class: 'azc-meta', text: 'Not seen' }) : null,
    ]))),
  ], 'requests, 7 days')

  const scanners = panel(
    'Most active scanning addresses',
    a.scanners.length
      ? el('div', { class: 'azc-table-wrap' }, el('table', { class: 'azc-table' }, [
          el('thead', {}, el('tr', {}, ['Address', 'Country', 'Errors 400 to 429'].map((h) => el('th', { text: h })))),
          el('tbody', {}, a.scanners.slice(0, 10).map((s) => el('tr', {}, [el('td', { class: 'azc-mono', text: s.ip }), el('td', { text: s.country || '—' }), el('td', { class: 'azc-num', text: compact(s.count) })]))),
        ]))
      : el('p', { class: 'azc-description', text: 'No address with error bursts.' }),
    'last 24 h',
  )

  const bots = a.bots?.length
    ? (() => {
        const byCat = new Map()
        for (const b of a.bots) byCat.set(b.botCategory || 'unknown', (byCat.get(b.botCategory || 'unknown') || 0) + Number(b.sum || 0))
        const parts = [...byCat.entries()].sort((x, y) => y[1] - x[1]).slice(0, 5).map(([label, value], i) => ({ label, value, cls: `cat--${i}` }))
        const total = parts.reduce((n, p) => n + p.value, 0)
        return panel('Bot Manager', el('div', { class: 'donut-row' }, [donut(parts, { center: compact(total), caption: 'requests' }), legend(parts.map((p) => ({ ...p, label: `${p.label} · ${compact(p.value)}` })))]), 'by bot category, 7 days')
      })()
    : null

  return el('div', { class: 'activity' }, [
    el('div', { class: 'notice' }, el('span', { text: ACTIVITY_NOTE })),
    el('div', { class: 'consumption__meta' }, [el('span', { class: 'azc-meta', text: `Read ${formatDate(a.loadedAt)}${a.failed?.length ? ` · partly unavailable: ${a.failed.length} query(ies) failed` : ''}` }), el('button', { class: 'link-btn', type: 'button', text: 'Reload', onClick: onLoad })]),
    headline,
    tiles,
    perDay,
    el('div', { class: 'panels' }, [families, where]),
    recon,
    el('div', { class: 'panels' }, [scanners, bots].filter(Boolean)),
  ])
}

const TRAFFIC_PARTS = [
  { key: 'ok', label: 'Success and redirects', cls: 'tr--ok' },
  { key: 'e4', label: 'Client errors (4xx)', cls: 'tr--e4' },
  { key: 'e5', label: 'Server errors (5xx)', cls: 'tr--e5' },
]
const TRAFFIC_NOTE = 'Requests of the last 7 days from Real-Time Metrics. Cache share counts requests the edge served without asking the origin.'

/** Insights > Traffic: requests per day by status class, cache share and errors per host. */
export function renderTraffic(state, { onLoad }) {
  if (state.loading) return el('div', { class: 'activity' }, loading('Reading 7 days of metrics…', TRAFFIC_NOTE))
  if (state.error) return el('div', { class: 'activity' }, failure(state.error, onLoad, TRAFFIC_NOTE))
  const t = state.data
  if (!t) return el('div', { class: 'activity' }, [el('div', { class: 'notice' }, el('span', { text: TRAFFIC_NOTE })), el('div', { class: 'azc-card azc-empty' }, [el('span', { text: 'Requests per day, cache share and errors per host in the last 7 days.' }), el('button', { class: 'azc-btn azc-btn--primary azc-btn--small', type: 'button', text: 'Load traffic', onClick: onLoad })])])

  const T = t.totals
  const share = (v) => (T.requests ? v / T.requests : null)
  const e5tone = share(T.e5) == null ? null : share(T.e5) >= 0.01 ? 'poor' : share(T.e5) >= 0.002 ? 'fair' : 'good'
  const tiles = el('div', { class: 'tiles' }, [
    stat('Requests', compact(T.requests), `last ${t.days} days`),
    stat('Served from cache', percent(share(T.cached)), `${compact(T.cached)} requests`, share(T.cached) >= 0.6 ? 'good' : null),
    stat('Client errors (4xx)', percent(share(T.e4)), `${compact(T.e4)} requests`),
    stat('Server errors (5xx)', percent(share(T.e5)), `${compact(T.e5)} requests`, e5tone),
  ])
  const days = panel('Requests per day', [legend(TRAFFIC_PARTS), stackedDays(t.perDay, TRAFFIC_PARTS, { format: compact })], `last ${t.days} days, UTC`)
  const hosts = panel(
    'Hosts with the most requests',
    el('div', { class: 'azc-table-wrap' }, el('table', { class: 'azc-table traffic' }, [
      el('thead', {}, el('tr', {}, ['Host', 'Requests', 'Served from cache', '4xx', '5xx'].map((h) => el('th', { text: h })))),
      el('tbody', {}, t.hosts.slice(0, 20).map((h) => {
        const c = h.requests ? h.cached / h.requests : 0
        const r5 = h.requests ? h.e5 / h.requests : 0
        return el('tr', {}, [
          el('td', { class: 'azc-mono', text: h.host }),
          el('td', { class: 'azc-num', text: compact(h.requests) }),
          el('td', {}, el('div', { class: 'share' }, [el('div', { class: 'share__track' }, el('div', { class: 'share__fill share__fill--good', style: `width:${Math.round(c * 100)}%` })), el('span', { class: 'azc-meta', text: percent(c) })])),
          el('td', { class: 'azc-num', text: percent(h.requests ? h.e4 / h.requests : null) }),
          el('td', {}, badge(percent(r5), r5 >= 0.01 ? 'poor' : r5 >= 0.002 ? 'fair' : 'good')),
        ])
      })),
    ])),
    'last 7 days',
  )
  return el('div', { class: 'activity' }, [
    el('div', { class: 'notice' }, el('span', { text: TRAFFIC_NOTE })),
    el('div', { class: 'consumption__meta' }, [el('span', { class: 'azc-meta', text: `Read ${formatDate(t.loadedAt)}` }), el('button', { class: 'link-btn', type: 'button', text: 'Reload', onClick: onLoad })]),
    tiles,
    days,
    hosts,
  ])
}
