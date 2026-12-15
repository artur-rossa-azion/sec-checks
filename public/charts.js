import { el } from './ui.js'

const SVG = 'http://www.w3.org/2000/svg'
export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low']

/** What the score is and is not, shown wherever the score is. */
export const SCORE_NOTE =
  'The hardening score measures which protections are applied and how they are configured. It does not measure how effectively they block attacks, which needs traffic and security event analysis.'
const LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' }

function svg(tag, attrs = {}, text) {
  const node = document.createElementNS(SVG, tag)
  for (const [key, value] of Object.entries(attrs)) if (value != null) node.setAttribute(key, value)
  if (text != null) node.textContent = text
  return node
}

/** Score band shared by the gauge, tags and charts. */
export function scoreBand(score) {
  if (score == null) return { tone: 'none', label: 'Not scanned' }
  if (score >= 85) return { tone: 'good', label: 'Good' }
  if (score >= 60) return { tone: 'fair', label: 'Needs attention' }
  return { tone: 'poor', label: 'At risk' }
}

/** Half-circle gauge for a 0 to 100 score, with the band label under the number. */
export function scoreGauge(score, { size = 200, caption = 'Hardening score' } = {}) {
  const band = scoreBand(score)
  const r = size / 2 - 14
  const cx = size / 2
  const cy = size / 2 + 4
  const length = Math.PI * r
  const value = score == null ? 0 : Math.max(0, Math.min(100, score))
  const arc = `M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`
  const root = svg('svg', { class: `gauge gauge--${band.tone}`, viewBox: `0 0 ${size} ${size / 2 + 34}`, width: size, role: 'img', 'aria-label': `${caption}: ${score ?? 'not scanned'} of 100, ${band.label}` })
  root.append(svg('path', { d: arc, class: 'gauge__track' }))
  root.append(svg('path', { d: arc, class: 'gauge__value', 'stroke-dasharray': `${(value / 100) * length} ${length}` }))
  root.append(svg('text', { x: cx, y: cy - 8, class: 'gauge__number', 'text-anchor': 'middle' }, score == null ? '—' : String(score)))
  root.append(svg('text', { x: cx, y: cy + 22, class: 'gauge__label', 'text-anchor': 'middle' }, band.label))
  return el('figure', { class: 'gauge-wrap' }, [root, el('figcaption', { class: 'gauge__caption', text: caption, title: SCORE_NOTE })])
}

/**
 * One horizontal bar split by severity, with a legend that doubles as the count. Each segment is at least visible
 * when its count is above zero, so a single critical risk among many low ones still shows.
 */
export function severityBar(counts, { legend = true, height = 12, onSelect = null } = {}) {
  const total = SEVERITY_ORDER.reduce((n, k) => n + (counts[k] || 0), 0)
  const bar = el('div', { class: 'sevbar', style: `height:${height}px`, role: 'img', 'aria-label': SEVERITY_ORDER.map((k) => `${counts[k] || 0} ${k}`).join(', ') })
  if (!total) bar.append(el('span', { class: 'sevbar__seg sevbar__seg--empty', style: 'flex:1' }))
  for (const k of SEVERITY_ORDER) {
    const n = counts[k] || 0
    if (n) bar.append(el('span', { class: `sevbar__seg sev-bg--${k}`, style: `flex:${Math.max(n, total * 0.03)}`, title: `${n} ${k}` }))
  }
  if (!legend) return bar
  const items = SEVERITY_ORDER.map((k) => {
    const content = [el('span', { class: `dot sev-bg--${k}` }), el('span', { class: 'legend__count', text: String(counts[k] || 0) }), el('span', { class: 'legend__label', text: LABEL[k] })]
    return onSelect
      ? el('button', { type: 'button', class: 'legend__item legend__item--link', onClick: () => onSelect(k), 'aria-label': `Show ${counts[k] || 0} ${k} risks` }, content)
      : el('span', { class: 'legend__item' }, content)
  })
  return el('div', { class: 'sevbar-wrap' }, [bar, el('div', { class: 'legend' }, items)])
}

/** Rows of label + stacked severity bar + total, scaled to the largest row. Rows: [{ label, counts, onClick? }]. */
export function stackedRows(rows) {
  const max = Math.max(1, ...rows.map((r) => SEVERITY_ORDER.reduce((n, k) => n + (r.counts[k] || 0), 0)))
  return el(
    'div',
    { class: 'hbars' },
    rows.map((r) => {
      const total = SEVERITY_ORDER.reduce((n, k) => n + (r.counts[k] || 0), 0)
      const track = el('div', { class: 'hbars__track' }, [
        el('div', { class: 'hbars__fill', style: `width:${(total / max) * 100}%` }, SEVERITY_ORDER.filter((k) => r.counts[k]).map((k) => el('span', { class: `sev-bg--${k}`, style: `flex:${r.counts[k]}`, title: `${r.counts[k]} ${k}` }))),
      ])
      const label = r.onClick ? el('button', { type: 'button', class: 'hbars__label hbars__label--link', text: r.label, onClick: r.onClick }) : el('span', { class: 'hbars__label', text: r.label })
      return el('div', { class: 'hbars__row' }, [label, track, el('span', { class: 'hbars__value', text: String(total) })])
    }),
  )
}

/** Area line of a 0 to 100 score over time. Points: [{ label, value }]. */
export function trendChart(points, { width = 640, height = 180 } = {}) {
  const pad = { top: 16, right: 16, bottom: 28, left: 36 }
  const innerW = width - pad.left - pad.right
  const innerH = height - pad.top - pad.bottom
  const root = svg('svg', { class: 'trend', viewBox: `0 0 ${width} ${height}`, width: '100%', role: 'img', 'aria-label': `Average score over time: ${points.map((p) => `${p.label} ${p.value}`).join(', ')}` })
  const y = (v) => pad.top + innerH - (v / 100) * innerH
  const x = (i) => pad.left + (points.length === 1 ? innerW / 2 : (i / (points.length - 1)) * innerW)
  // Bands behind the line show where good and at-risk start.
  root.append(svg('rect', { x: pad.left, y: y(100), width: innerW, height: y(85) - y(100), class: 'trend__band trend__band--good' }))
  root.append(svg('rect', { x: pad.left, y: y(60), width: innerW, height: y(0) - y(60), class: 'trend__band trend__band--poor' }))
  for (const v of [0, 60, 85, 100]) {
    root.append(svg('line', { x1: pad.left, x2: width - pad.right, y1: y(v), y2: y(v), class: 'trend__grid' }))
    root.append(svg('text', { x: pad.left - 8, y: y(v) + 4, 'text-anchor': 'end', class: 'trend__axis' }, String(v)))
  }
  if (!points.length) return root
  const line = points.map((p, i) => `${x(i)},${y(p.value)}`).join(' ')
  if (points.length > 1) root.append(svg('polygon', { points: `${x(0)},${y(0)} ${line} ${x(points.length - 1)},${y(0)}`, class: 'trend__area' }))
  root.append(svg('polyline', { points: line, class: 'trend__line' }))
  const every = Math.max(1, Math.ceil(points.length / 6))
  points.forEach((p, i) => {
    const last = i === points.length - 1
    root.append(svg('circle', { cx: x(i), cy: y(p.value), r: last ? 5 : 3, class: last ? 'trend__dot trend__dot--last' : 'trend__dot' }))
    if (last || points.length <= 8) root.append(svg('text', { x: x(i), y: y(p.value) - 10, 'text-anchor': 'middle', class: 'trend__value' }, String(p.value)))
    if (i % every === 0 || last) root.append(svg('text', { x: x(i), y: height - 8, 'text-anchor': 'middle', class: 'trend__axis' }, p.label))
  })
  return root
}

/** Small colored badge: tone is good, fair, poor or none. */
export function badge(text, tone = 'none', title) {
  return el('span', { class: `badge badge--${tone}`, text, title })
}
