/**
 * A share (0 to 1) as a percentage that never overstates: 100% only when complete, one decimal between 99% and 100%,
 * "<1%" for a small non-zero share, so 99.997% is not shown as 100% and 0.3% is not shown as 0%.
 */
export function percent(share) {
  if (share == null || Number.isNaN(share)) return '—'
  if (share <= 0) return '0%'
  if (share >= 1) return '100%'
  if (share < 0.01) return '<1%'
  if (share >= 0.99) return `${Math.floor(share * 1000) / 10}%`
  return `${Math.round(share * 100)}%`
}

/** A signed relative change, such as +12% or -3%, with "<1%" for tiny moves. */
export function change(ratio) {
  if (ratio == null || !Number.isFinite(ratio)) return '—'
  const sign = ratio > 0 ? '+' : ratio < 0 ? '-' : '±'
  return `${sign}${percent(Math.abs(ratio)).replace('100%', `${Math.round(Math.abs(ratio) * 100)}%`)}`
}
