const SVG = 'http://www.w3.org/2000/svg'

/** Builds an element. Strings and numbers become text nodes, so API values are never parsed as HTML. */
export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag)
  for (const [key, value] of Object.entries(attrs)) {
    if (value == null || value === false) continue
    if (key === 'text') node.textContent = value
    else if (key.startsWith('on')) node.addEventListener(key.slice(2).toLowerCase(), value)
    else node.setAttribute(key, value === true ? '' : value)
  }
  for (const child of [].concat(children)) {
    if (child == null || child === false) continue
    node.append(child instanceof Node ? child : String(child))
  }
  return node
}

const SEVERITY_TAG = { critical: 'danger', high: 'warning', medium: 'info', low: '' }

/** Notice next to recommendations that add consumption of a contracted product. */
export function contractNote(text) {
  return text ? el('p', { class: 'contract-note' }, [el('strong', { text: 'Contract: ' }), text]) : null
}

export function severityTag(severity) {
  const mod = SEVERITY_TAG[severity]
  return el('span', { class: `azc-tag${mod ? ` azc-tag--${mod}` : ''}`, text: severity })
}

export function statusTag(status) {
  if (status === 'pass') return el('span', { class: 'azc-tag azc-tag--success', text: 'pass' })
  if (status === 'inconclusive') return el('span', { class: 'azc-tag', text: 'inconclusive' })
  return el('span', { class: 'azc-tag azc-tag--danger', text: 'risk' })
}

export function scoreTag(score) {
  if (score == null) return el('span', { class: 'azc-tag', text: 'not scanned' })
  const mod = score >= 85 ? 'success' : score >= 60 ? 'warning' : 'danger'
  return el('span', { class: `azc-tag azc-tag--${mod}`, text: `${score}/100` })
}

export function delta(current, previous) {
  if (current == null || previous == null) return el('span', { class: 'azc-meta', text: '—' })
  const d = current - previous
  if (d === 0) return el('span', { class: 'azc-meta', text: '±0' })
  return el('span', { class: `azc-meta ${d > 0 ? 'delta-up' : 'delta-down'}`, text: `${d > 0 ? '+' : ''}${d}` })
}

export function formatDate(iso, withTime = true) {
  const date = new Date(iso)
  return withTime ? date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : date.toLocaleDateString(undefined, { dateStyle: 'medium' })
}

function svg(tag, attrs = {}) {
  const node = document.createElementNS(SVG, tag)
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value)
  return node
}

const ICON_PATHS = {
  done: ['M20 6 9 17l-5-5'],
  error: ['M18 6 6 18', 'm6 6 12 12'],
  queued: ['M12 6v6l4 2'],
}

/** Spinner while running, otherwise a status glyph colored by the state-* classes. */
export function stateIcon(status) {
  if (status === 'running') return el('span', { class: 'azc-spinner', 'aria-label': 'running' })
  const root = svg('svg', { class: `state-icon state-${status}`, viewBox: '0 0 24 24', width: 16, height: 16, 'aria-label': status, role: 'img' })
  if (status === 'queued') root.append(svg('circle', { cx: 12, cy: 12, r: 9 }))
  for (const d of ICON_PATHS[status] || []) root.append(svg('path', { d }))
  return root
}

export function sparkline(scores, width = 96, height = 24) {
  const root = svg('svg', { class: 'spark', width, height, viewBox: `0 0 ${width} ${height}`, role: 'img', 'aria-label': `Score history: ${scores.join(', ')}` })
  if (scores.length < 2) return root
  const step = (width - 4) / (scores.length - 1)
  const points = scores.map((s, i) => [2 + i * step, height - 2 - (s / 100) * (height - 4)])
  root.append(svg('polyline', { points: points.map((p) => p.join(',')).join(' ') }))
  const [x, y] = points[points.length - 1]
  root.append(svg('circle', { cx: x, cy: y, r: 2 }))
  return root
}

/** Line chart of scores (0 to 100) over labelled points. */
export function scoreChart(series, width = 640, height = 160) {
  const pad = { top: 12, right: 16, bottom: 24, left: 32 }
  const root = svg('svg', { class: 'chart', width: '100%', viewBox: `0 0 ${width} ${height}`, role: 'img', 'aria-label': 'Score evolution' })
  const innerW = width - pad.left - pad.right
  const innerH = height - pad.top - pad.bottom
  const y = (v) => pad.top + innerH - (v / 100) * innerH
  for (const v of [0, 50, 100]) {
    root.append(svg('line', { x1: pad.left, x2: width - pad.right, y1: y(v), y2: y(v) }))
    const label = svg('text', { x: pad.left - 6, y: y(v) + 3, 'text-anchor': 'end' })
    label.textContent = v
    root.append(label)
  }
  if (!series.length) return root
  const x = (i) => pad.left + (series.length === 1 ? innerW / 2 : (i / (series.length - 1)) * innerW)
  root.append(svg('polyline', { points: series.map((p, i) => `${x(i)},${y(p.value)}`).join(' ') }))
  const labelEvery = Math.max(1, Math.ceil(series.length / 6))
  series.forEach((p, i) => {
    root.append(svg('circle', { cx: x(i), cy: y(p.value), r: 3 }))
    const value = svg('text', { x: x(i), y: y(p.value) - 6, 'text-anchor': 'middle' })
    value.textContent = p.value
    root.append(value)
    if (i % labelEvery === 0 || i === series.length - 1) {
      const label = svg('text', { x: x(i), y: height - 6, 'text-anchor': 'middle' })
      label.textContent = p.label
      root.append(label)
    }
  })
  return root
}
