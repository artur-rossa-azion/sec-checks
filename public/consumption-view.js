import { el, formatDate } from './ui.js'
import { badge } from './charts.js'
import { KEY_METRICS, MIN_REQUESTS, projectMonth, accountingCsv } from './consumption.js'
import { percent, change as signedChange } from './format.js'

const SVG = 'http://www.w3.org/2000/svg'
const CONTRACT =
  'Usage read from the Azion accounting API for this account. The current month is partial and figures may differ from the invoice. Prices, reservation and overage are not shown: check your contract and the contracted reservation.'

function svg(tag, attrs = {}, text) {
  const node = document.createElementNS(SVG, tag)
  for (const [k, v] of Object.entries(attrs)) if (v != null) node.setAttribute(k, v)
  if (text != null) node.textContent = text
  return node
}

/** 1234567 -> 1.23M, with the unit when it is not a plain count. */
export function compact(value, unit = '') {
  if (value == null || Number.isNaN(value)) return '—'
  // Data volumes step up to TB and PB instead of "k GB".
  if (unit === 'GB' && Math.abs(value) >= 1000) return Math.abs(value) >= 1e6 ? `${(value / 1e6).toFixed(2)} PB` : `${(value / 1000).toFixed(value >= 1e5 ? 0 : 1)} TB`
  const abs = Math.abs(value)
  const [div, suffix] = abs >= 1e12 ? [1e12, 'T'] : abs >= 1e9 ? [1e9, 'B'] : abs >= 1e6 ? [1e6, 'M'] : abs >= 1e3 ? [1e3, 'k'] : [1, '']
  const n = value / div
  const text = `${n >= 100 || div === 1 ? Math.round(n) : n.toFixed(n >= 10 ? 1 : 2)}${suffix}`
  return unit && unit !== 'units' ? `${text} ${unit}` : text
}

const pct = percent

/** Vertical bars per month; the current month is drawn lighter, with its month-end projection as a dashed outline. */
export function monthlyBars(row, months, { width = 720, height = 220 } = {}) {
  const pad = { top: 24, right: 12, bottom: 28, left: 56 }
  const innerW = width - pad.left - pad.right
  const innerH = height - pad.top - pad.bottom
  const current = months.find((m) => m.isCurrent)
  const projection = projectMonth(row, current)
  const values = months.map((m) => row.months[m.key] ?? 0)
  const max = Math.max(1, ...values, projection || 0)
  const root = svg('svg', { class: 'bars', viewBox: `0 0 ${width} ${height}`, width: '100%', role: 'img', 'aria-label': `${row.metric} per month: ${months.map((m, i) => `${m.short} ${compact(values[i], row.unit)}`).join(', ')}` })
  const y = (v) => pad.top + innerH - (v / max) * innerH
  for (const f of [0, 0.5, 1]) {
    root.append(svg('line', { x1: pad.left, x2: width - pad.right, y1: y(max * f), y2: y(max * f), class: 'bars__grid' }))
    root.append(svg('text', { x: pad.left - 8, y: y(max * f) + 4, 'text-anchor': 'end', class: 'bars__axis' }, compact(max * f)))
  }
  const slot = innerW / months.length
  const bw = Math.min(48, slot * 0.6)
  months.forEach((m, i) => {
    const x = pad.left + slot * i + (slot - bw) / 2
    const v = values[i]
    if (m.isCurrent && projection) root.append(svg('rect', { x, y: y(projection), width: bw, height: Math.max(1, y(0) - y(projection)), class: 'bars__projection', rx: 3 }))
    root.append(svg('rect', { x, y: y(v), width: bw, height: Math.max(v ? 2 : 0, y(0) - y(v)), class: m.isCurrent ? 'bars__bar bars__bar--current' : 'bars__bar', rx: 3 }))
    if (v) root.append(svg('text', { x: x + bw / 2, y: y(Math.max(v, m.isCurrent && projection ? projection : 0)) - 6, 'text-anchor': 'middle', class: 'bars__value' }, compact(v)))
    root.append(svg('text', { x: x + bw / 2, y: height - 8, 'text-anchor': 'middle', class: 'bars__axis' }, m.short))
  })
  return root
}

function metricRow(accounting, metric) {
  return accounting.rows.find((r) => r.metric === metric) || null
}

function tile(label, row, months) {
  const current = months.find((m) => m.isCurrent)
  const prev = months[months.length - 2]
  const value = row?.months[current?.key]
  const projection = row ? projectMonth(row, current) : null
  const last = prev ? row?.months[prev.key] : null
  const change = projection != null && last ? projection / last - 1 : null
  return el('div', { class: 'azc-card tile' }, [
    el('span', { class: 'kpi__label', text: label }),
    el('span', { class: 'tile__value', text: compact(value, row?.unit) }),
    el('span', { class: 'azc-meta', text: projection != null ? `${compact(projection, row.unit)} projected for ${current.short}` : `${current?.short || ''} so far` }),
    el('span', { class: 'azc-meta' }, [
      `${prev ? prev.short : 'Previous'}: ${compact(last, row?.unit)}`,
      change != null ? el('span', { class: 'delta-neutral', text: ` · projection ${signedChange(change)}`, title: `${current.short} projected at the daily average so far, compared with ${prev.short}` }) : null,
    ]),
  ])
}

function download(name, text) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/csv;charset=utf-8' }))
  const a = el('a', { href: url, download: name })
  document.body.append(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

/**
 * The Consumption tab. state: { accounting, coverage, error, loading, metric }. Static workloads show the Firewall share
 * only: the WAF does not apply to them.
 */
export function renderConsumption(state, { onLoad, onMetric, onOpenWorkload, workloadName, isStatic, accountName }) {
  const notice = el('div', { class: 'notice notice--warning' }, el('span', { text: CONTRACT }))
  if (state.loading) return el('div', { class: 'consumption' }, [notice, el('div', { class: 'azc-card azc-empty' }, [el('span', { class: 'azc-spinner', 'aria-hidden': 'true' }), el('span', { text: 'Reading consumption…' })])])
  if (state.error) {
    const denied = state.error.status === 403 || state.error.status === 401
    return el('div', { class: 'consumption' }, [
      notice,
      el('div', { class: 'azc-card azc-empty' }, [
        el('span', { text: denied ? 'This user cannot read consumption data. Ask an account administrator for billing read access.' : `Could not read consumption: ${state.error.message}` }),
        denied ? null : el('button', { class: 'azc-btn azc-btn--outlined azc-btn--small', type: 'button', text: 'Try again', onClick: onLoad }),
      ]),
    ])
  }
  if (!state.accounting) {
    return el('div', { class: 'consumption' }, [
      notice,
      el('div', { class: 'azc-card azc-empty' }, [
        el('span', { text: 'Year-to-date consumption by product and month, and how much of each workload traffic ran through the Firewall and the WAF.' }),
        el('button', { class: 'azc-btn azc-btn--primary azc-btn--small', type: 'button', text: 'Load consumption', onClick: onLoad }),
      ]),
    ])
  }

  const { accounting, coverage } = state
  const months = accounting.months
  const available = KEY_METRICS.filter((k) => metricRow(accounting, k.metric))
  const selected = metricRow(accounting, state.metric) ? state.metric : available[0]?.metric
  const selectedRow = metricRow(accounting, selected)

  const tiles = el('div', { class: 'tiles' }, available.slice(0, 5).map((k) => tile(k.label, metricRow(accounting, k.metric), months)))

  const chart = el('section', { class: 'azc-card panel' }, [
    el('div', { class: 'panel__head' }, [el('h2', { class: 'panel__title', text: 'Month by month' }), el('span', { class: 'azc-meta', text: selectedRow ? `${selectedRow.product} · ${selectedRow.metric}${selectedRow.unit ? ` · ${selectedRow.unit}` : ''}` : '' })]),
    el('div', { class: 'chips', role: 'group', 'aria-label': 'Metric' }, available.map((k) => el('button', { type: 'button', class: `chip${k.metric === selected ? ' chip--active' : ''}`, 'aria-pressed': String(k.metric === selected), text: k.label, onClick: () => onMetric(k.metric) }))),
    selectedRow ? monthlyBars(selectedRow, months) : el('p', { class: 'azc-description', text: 'No usage recorded this year.' }),
    el('p', { class: 'azc-meta', text: 'The current month is lighter; the dashed outline is its month-end projection at the daily average so far.' }),
  ])

  const coverageSection = coverage
    ? (() => {
        const rows = coverage.rows.filter((r) => r.requests >= MIN_REQUESTS).slice(0, 20)
        return el('section', { class: 'azc-card panel' }, [
          el('div', { class: 'panel__head' }, [el('h2', { class: 'panel__title', text: `Protection coverage, last ${coverage.days} days` }), el('span', { class: 'azc-meta', text: `${rows.length} workloads with ${MIN_REQUESTS.toLocaleString('en-US')}+ requests` })]),
          el('p', { class: 'score-note', text: 'Share of each workload requests that ran with an active Firewall and that the WAF inspected. It shows where the controls reach, not how well they block. Static files left out of the WAF on purpose count as not inspected.' }),
          el('div', { class: 'azc-table-wrap' }, el('table', { class: 'azc-table coverage' }, [
            el('thead', {}, el('tr', {}, ['Workload', 'Requests', 'With Firewall', 'Inspected by WAF'].map((h) => el('th', { text: h })))),
            el('tbody', {}, rows.map((r) => {
              const name = workloadName(r.workloadId)
              const staticOnly = isStatic(r.workloadId)
              return el('tr', {}, [
                el('td', {}, [name ? el('button', { type: 'button', class: 'link-btn', text: name, onClick: () => onOpenWorkload(r.workloadId) }) : el('span', { class: 'azc-meta', text: `Workload #${r.workloadId}`, title: 'Not in the API v4 workload list of this account (removed, or a legacy domain)' }), staticOnly ? el('span', { class: 'azc-tag', text: 'static' }) : null]),
                el('td', { class: 'azc-num', text: compact(r.requests) }),
                el('td', {}, shareBar(r.firewallShare, 0.95)),
                el('td', {}, staticOnly ? el('span', { class: 'azc-meta', text: 'Not applicable' }) : shareBar(r.wafShare, 0.5)),
              ])
            })),
          ])),
        ])
      })()
    : el('section', { class: 'azc-card panel' }, el('p', { class: 'azc-description', text: 'Protection coverage is not available for this user.' }))

  const table = el('section', { class: 'azc-card panel' }, [
    el('div', { class: 'panel__head' }, [
      el('h2', { class: 'panel__title', text: 'All products' }),
      el('button', { class: 'azc-btn azc-btn--outlined azc-btn--small', type: 'button', text: 'Download CSV', onClick: () => download(`consumption-${(accountName || 'account').replace(/[^\w.-]+/g, '_')}-${accounting.loadedAt.slice(0, 10)}.csv`, accountingCsv(accounting)) }),
    ]),
    el('div', { class: 'azc-table-wrap' }, el('table', { class: 'azc-table' }, [
      el('thead', {}, el('tr', {}, ['Product', 'Metric', 'Unit', ...months.map((m) => m.short), 'Year'].map((h) => el('th', { text: h })))),
      el('tbody', {}, accounting.rows.map((r) => el('tr', {}, [
        el('td', { text: r.product }),
        el('td', { text: r.metric, title: r.mergedFrom ? `Includes ${r.mergedFrom}, its former name` : null }),
        el('td', { class: 'azc-meta', text: r.unit }),
        ...months.map((m) => el('td', { class: 'azc-num', text: r.months[m.key] != null ? compact(r.months[m.key]) : '—' })),
        el('td', { class: 'azc-num', text: compact(r.total), title: r.aggregation === 'last' ? 'Position in the last month with data, not a sum' : null }),
      ]))),
    ])),
    accounting.notes.length ? el('p', { class: 'azc-meta', text: accounting.notes.join('. ') }) : null,
  ])

  return el('div', { class: 'consumption' }, [
    notice,
    el('div', { class: 'consumption__meta' }, [el('span', { class: 'azc-meta', text: `${months[0].label} to ${months[months.length - 1].short} ${months[months.length - 1].end.slice(8)} · read ${formatDate(accounting.loadedAt)}` }), el('button', { class: 'link-btn', type: 'button', text: 'Reload', onClick: onLoad })]),
    tiles,
    chart,
    coverageSection,
    table,
  ])
}

function shareBar(share, good) {
  if (share == null) return el('span', { class: 'azc-meta', text: '—' })
  const tone = share >= good ? 'good' : share >= good / 2 ? 'fair' : 'poor'
  return el('div', { class: 'share' }, [el('div', { class: 'share__track' }, el('div', { class: `share__fill share__fill--${tone}`, style: `width:${Math.round(share * 100)}%` })), badge(pct(share), tone)])
}
