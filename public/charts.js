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

/**
 * Radar of 0 to 100 scores, one axis per pillar, with the 60 and 85 bands drawn as rings so a glance says where the
 * account is weak. Axes: [{ label, value }] with value null for a pillar that was not evaluated.
 */
export function radarChart(axes, { size = 360, values = false } = {}) {
  const cx = size / 2
  const cy = size / 2
  const r = size / 2 - 78
  const n = axes.length
  const point = (i, v) => {
    const a = -Math.PI / 2 + (2 * Math.PI * i) / n
    return [cx + Math.cos(a) * r * (v / 100), cy + Math.sin(a) * r * (v / 100)]
  }
  const root = svg('svg', { class: 'radar', viewBox: `0 0 ${size} ${size}`, width: '100%', role: 'img', 'aria-label': axes.map((a) => `${a.label} ${a.value ?? 'not evaluated'}`).join(', ') })
  for (const [v, cls] of [[100, 'radar__ring'], [85, 'radar__ring radar__ring--good'], [60, 'radar__ring radar__ring--poor']]) {
    root.append(svg('polygon', { points: axes.map((_, i) => point(i, v).join(',')).join(' '), class: cls }))
  }
  axes.forEach((a, i) => {
    const [x, y] = point(i, 100)
    root.append(svg('line', { x1: cx, y1: cy, x2: x, y2: y, class: 'radar__axis' }))
    const [lx, ly] = point(i, 122)
    const anchor = Math.abs(lx - cx) < 8 ? 'middle' : lx > cx ? 'start' : 'end'
    root.append(svg('text', { x: lx, y: ly, 'text-anchor': anchor, class: 'radar__label' }, a.label))
    // Values are left to the list beside the chart unless asked for, so each score shows once.
    if (values) root.append(svg('text', { x: lx, y: ly + 15, 'text-anchor': anchor, class: `radar__value radar__value--${scoreBand(a.value).tone}` }, a.value == null ? 'n/a' : String(a.value)))
  })
  const shown = axes.map((a, i) => point(i, a.value ?? 0))
  root.append(svg('polygon', { points: shown.map((p) => p.join(',')).join(' '), class: 'radar__area' }))
  shown.forEach(([x, y], i) => axes[i].value != null && root.append(svg('circle', { cx: x, cy: y, r: 4, class: `radar__dot radar__dot--${scoreBand(axes[i].value).tone}` })))
  return root
}

/**
 * Vertical stacked bars per day. parts: [{ key, label, cls }] drawn bottom up; points: [{ label, [key]: number }].
 * format turns an axis or tooltip value into text.
 */
export function stackedDays(points, parts, { width = 720, height = 220, format = String } = {}) {
  const pad = { top: 16, right: 12, bottom: 28, left: 56 }
  const innerW = width - pad.left - pad.right
  const innerH = height - pad.top - pad.bottom
  const totals = points.map((p) => parts.reduce((n, k) => n + (p[k.key] || 0), 0))
  const max = Math.max(1, ...totals)
  const y = (v) => pad.top + innerH - (v / max) * innerH
  const root = svg('svg', { class: 'days', viewBox: `0 0 ${width} ${height}`, width: '100%', role: 'img', 'aria-label': points.map((p, i) => `${p.label}: ${parts.map((k) => `${format(p[k.key] || 0)} ${k.label}`).join(', ')}`).join('; ') })
  for (const f of [0, 0.5, 1]) {
    root.append(svg('line', { x1: pad.left, x2: width - pad.right, y1: y(max * f), y2: y(max * f), class: 'days__grid' }))
    root.append(svg('text', { x: pad.left - 8, y: y(max * f) + 4, 'text-anchor': 'end', class: 'days__axis' }, format(max * f)))
  }
  const slot = innerW / Math.max(1, points.length)
  const bw = Math.min(44, slot * 0.62)
  points.forEach((p, i) => {
    const x = pad.left + slot * i + (slot - bw) / 2
    let base = 0
    const g = svg('g', {})
    for (const k of parts) {
      const v = p[k.key] || 0
      if (!v) continue
      const top = y(base + v)
      const rect = svg('rect', { x, y: top, width: bw, height: Math.max(1, y(base) - top), class: k.cls })
      rect.append(svg('title', {}, `${p.label} · ${k.label}: ${format(v)}`))
      g.append(rect)
      base += v
    }
    root.append(g)
    root.append(svg('text', { x: x + bw / 2, y: height - 8, 'text-anchor': 'middle', class: 'days__axis' }, p.label))
  })
  return root
}

/** Donut of parts [{ label, value, cls }] with a big centre value and caption. */
export function donut(parts, { size = 160, center = '', caption = '' } = {}) {
  const total = parts.reduce((n, p) => n + (p.value || 0), 0)
  const r = size / 2 - 14
  const c = 2 * Math.PI * r
  const root = svg('svg', { class: 'donut', viewBox: `0 0 ${size} ${size}`, width: size, role: 'img', 'aria-label': parts.map((p) => `${p.label} ${p.value}`).join(', ') })
  root.append(svg('circle', { cx: size / 2, cy: size / 2, r, class: 'donut__track' }))
  let offset = 0
  for (const p of parts) {
    if (!p.value || !total) continue
    const len = (p.value / total) * c
    const arc = svg('circle', { cx: size / 2, cy: size / 2, r, class: `donut__part ${p.cls}`, 'stroke-dasharray': `${Math.max(0, len - 2)} ${c}`, 'stroke-dashoffset': -offset, transform: `rotate(-90 ${size / 2} ${size / 2})` })
    arc.append(svg('title', {}, `${p.label}: ${p.value}`))
    root.append(arc)
    offset += len
  }
  root.append(svg('text', { x: size / 2, y: size / 2 + 4, 'text-anchor': 'middle', class: 'donut__center' }, center))
  if (caption) root.append(svg('text', { x: size / 2, y: size / 2 + 24, 'text-anchor': 'middle', class: 'donut__caption' }, caption))
  return root
}

/** Horizontal bars of plain values. rows: [{ label, value, cls?, note? }], scaled to the largest. */
export function valueRows(rows, { format = String } = {}) {
  const max = Math.max(1, ...rows.map((r) => r.value || 0))
  return el(
    'div',
    { class: 'hbars' },
    rows.map((r) =>
      el('div', { class: 'hbars__row hbars__row--wide' }, [
        el('span', { class: 'hbars__label', text: r.label, title: r.label }),
        el('div', { class: 'hbars__track' }, el('div', { class: `hbars__plain ${r.cls || ''}`, style: `width:${((r.value || 0) / max) * 100}%` })),
        el('span', { class: 'hbars__value', text: r.note || format(r.value || 0) }),
      ]),
    ),
  )
}
