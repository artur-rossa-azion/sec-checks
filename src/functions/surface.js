import { workloadHosts, resolve } from './site-check.js'

const AZION_V4 = 'https://api.azion.com/v4'
const CRT = 'https://crt.sh/'
// crt.sh is often overloaded (502, 503); CertSpotter, the source the SA Agent flow also uses, answers the same question.
const CERTSPOTTER = 'https://api.certspotter.com/v1/issuances'
const MAX_APEX = 5
const MAX_NAMES = 60
const CRT_TIMEOUT_MS = 20000
// Second-level suffixes where the registrable domain has three labels (example.com.br).
const SECOND_LEVEL = new Set(['com.br', 'net.br', 'org.br', 'gov.br', 'edu.br', 'art.br', 'ind.br', 'co.uk', 'org.uk', 'com.au', 'com.mx', 'com.ar', 'com.co', 'co.jp', 'com.pe', 'com.cl'])
const AZION_DOMAIN = /(^|\.)(azion\.app|azionedge\.net|azioncdn\.net|azion\.net|azion\.com)$/i

function json(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } })
}

/** example.com for www.shop.example.com, example.com.br for www.example.com.br. */
export function registrable(host) {
  const labels = String(host).toLowerCase().split('.').filter(Boolean)
  if (labels.length < 2) return null
  const two = labels.slice(-2).join('.')
  return SECOND_LEVEL.has(two) && labels.length >= 3 ? labels.slice(-3).join('.') : two
}

/** Host names under apex from crt.sh JSON rows, without wildcards, lower case, unique. */
export function namesFromCrt(rows, apex) {
  const out = new Set()
  for (const r of Array.isArray(rows) ? rows : []) {
    for (const raw of String(r?.name_value || '').split(/\s+/)) {
      const name = raw.trim().toLowerCase().replace(/\.$/, '')
      if (!name || name.startsWith('*.') || name.includes('@')) continue
      if (name === apex || name.endsWith(`.${apex}`)) out.add(name)
    }
  }
  return [...out]
}

/** Host names under apex from CertSpotter issuances ({ dns_names: [] }). */
export function namesFromCertspotter(rows, apex) {
  return namesFromCrt((Array.isArray(rows) ? rows : []).map((r) => ({ name_value: (r?.dns_names || []).join('\n') })), apex)
}

async function getJson(url, label) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), CRT_TIMEOUT_MS)
  try {
    const res = await fetch(url, { headers: { accept: 'application/json', 'user-agent': 'sec-checks-surface/1' }, signal: controller.signal })
    if (!res.ok) return { error: `${label} returned ${res.status}` }
    return { body: await res.json() }
  } catch (error) {
    return { error: error.name === 'AbortError' ? `${label} did not answer in time` : `${label} unreachable: ${String(error.message || error).slice(0, 80)}` }
  } finally {
    clearTimeout(timer)
  }
}

/** Names seen in Certificate Transparency for apex: crt.sh, once more on a server error, then CertSpotter. */
async function crt(apex) {
  const crtUrl = `${CRT}?q=${encodeURIComponent(`%.${apex}`)}&output=json&exclude=expired`
  let r = await getJson(crtUrl, 'crt.sh')
  if (r.error && / 5\d\d$/.test(r.error)) r = await getJson(crtUrl, 'crt.sh')
  if (!r.error) return { names: namesFromCrt(r.body, apex), source: 'crt.sh' }
  const cs = await getJson(`${CERTSPOTTER}?domain=${encodeURIComponent(apex)}&include_subdomains=true&expand=dns_names`, 'CertSpotter')
  if (!cs.error) return { names: namesFromCertspotter(cs.body, apex), source: 'CertSpotter' }
  return { error: `${r.error}; ${cs.error}` }
}

/**
 * Handles POST /api/surface for a signed-in caller, or returns null for other paths. The Function reads the workloads
 * of the account with the caller's credentials, takes their registrable domains, looks them up in public Certificate
 * Transparency logs (crt.sh) and resolves the names that no workload serves. The browser sends no domain.
 */
export function createSurface(auth, { prefix = '/api/surface' } = {}) {
  return async function handle(request) {
    const url = new URL(request.url)
    if (url.pathname !== prefix && !url.pathname.startsWith(prefix + '/')) return null
    if (request.method !== 'POST' || url.pathname !== prefix) return json({ error: 'not_found' }, 404)
    let headers
    try {
      headers = await auth.credentials(request)
    } catch {
      return json({ error: 'upstream_error' }, 502)
    }
    if (!headers) return json({ error: 'unauthenticated' }, 401)

    const known = new Set()
    try {
      for (let page = 1; page <= 10; page++) {
        const res = await fetch(`${AZION_V4}/workspace/workloads?page=${page}&page_size=100`, { headers: { ...headers, accept: 'application/json', 'user-agent': 'sec-checks/1' } })
        if (res.status === 401) return json({ error: 'unauthenticated' }, 401)
        if (!res.ok) return json({ error: `Azion API returned ${res.status}` }, 502)
        const body = await res.json()
        const rows = body?.results || body?.data || []
        for (const w of rows) for (const h of workloadHosts(w)) known.add(h)
        if (rows.length < 100) break
      }
    } catch {
      return json({ error: 'upstream_error' }, 502)
    }

    const counts = new Map()
    for (const h of known) {
      const apex = registrable(h)
      if (apex && !AZION_DOMAIN.test(apex)) counts.set(apex, (counts.get(apex) || 0) + 1)
    }
    const apexes = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, MAX_APEX).map(([apex]) => apex)
    // Two lookups at a time: crt.sh and CertSpotter rate-limit (429) bursts from one address.
    const lookups = new Array(apexes.length)
    let next = 0
    await Promise.all(Array.from({ length: Math.min(2, apexes.length) }, async () => {
      while (next < apexes.length) {
        const i = next++
        lookups[i] = { apex: apexes[i], ...(await crt(apexes[i])) }
      }
    }))
    const candidates = []
    for (const l of lookups) for (const name of l.names || []) if (!known.has(name) && !candidates.some((c) => c.host === name)) candidates.push({ host: name, apex: l.apex })
    const checked = candidates.slice(0, MAX_NAMES)
    const resolved = await Promise.all(checked.map(async (c) => ({ ...c, dns: await resolve(c.host) })))
    return json({
      apexes: lookups.map((l) => ({ apex: l.apex, names: l.names?.length ?? 0, source: l.source || null, error: l.error || null })),
      known: known.size,
      discovered: resolved,
      skipped: candidates.length - checked.length,
    })
  }
}
