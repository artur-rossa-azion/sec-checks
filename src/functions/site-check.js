const AZION_V4 = 'https://api.azion.com/v4'
const DOH = 'https://dns.google/resolve'
const HTTP_TIMEOUT_MS = 8000
const DNS_TIMEOUT_MS = 6000
const MAX_DOMAINS = 10
// Only these response headers reach the browser: the security headers the checks grade and the ones that expose the stack.
const HEADERS = [
  'strict-transport-security',
  'content-security-policy',
  'content-security-policy-report-only',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
  'server',
  'x-powered-by',
  'content-type',
  'location',
]
const AZION_TARGET = /(^|\.)azion(edge|cdn)?\.(net|com|app)$|\.azion\./i
const PRIVATE_IP = /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|0\.)/
const HOSTNAME = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  })
}

function withTimeout(ms) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), ms)
  return { signal: controller.signal, done: () => clearTimeout(timer) }
}

/** Public host names of a workload, without wildcards. */
export function workloadHosts(workload) {
  const list = [].concat(workload?.domains || [], workload?.alternate_domains || [])
  const names = list.map((d) => (typeof d === 'string' ? d : d?.domain || d?.name || '')).map((d) => String(d).trim().toLowerCase().replace(/\.$/, ''))
  return [...new Set(names.filter((d) => HOSTNAME.test(d)))]
}

/**
 * Where the name points, from a DNS-over-HTTPS answer.
 * azion: the CNAME chain reaches an Azion name · other: CNAME to another destination · private: private address ·
 * a: only A records, which an Azion ANAME/ALIAS also returns, so it cannot be confirmed · nx/none: does not resolve.
 */
export function dnsState(body) {
  const answers = Array.isArray(body?.Answer) ? body.Answer : []
  const cnames = answers.filter((a) => Number(a.type) === 5).map((a) => String(a.data || '').replace(/\.$/, '').toLowerCase())
  const ips = answers.filter((a) => Number(a.type) === 1).map((a) => String(a.data || ''))
  const target = cnames[cnames.length - 1] || ips.slice(0, 2).join(', ')
  if (Number(body?.Status) === 3) return { state: 'nx', target: '' }
  if (!answers.length) return { state: 'none', target: '' }
  if (cnames.some((c) => AZION_TARGET.test(c))) return { state: 'azion', target }
  if (ips.some((ip) => PRIVATE_IP.test(ip))) return { state: 'private', target }
  if (cnames.length) return { state: 'other', target }
  return { state: 'a', target }
}

export async function resolve(host) {
  const t = withTimeout(DNS_TIMEOUT_MS)
  try {
    const res = await fetch(`${DOH}?name=${encodeURIComponent(host)}&type=A`, { headers: { accept: 'application/dns-json' }, signal: t.signal })
    if (!res.ok) return { state: 'error', target: '', error: `dns.google returned ${res.status}` }
    return dnsState(await res.json())
  } catch (error) {
    return { state: 'error', target: '', error: error.name === 'AbortError' ? 'timeout' : String(error.message || error).slice(0, 120) }
  } finally {
    t.done()
  }
}

/** Classifies a failed HTTPS request. tls: mismatch | expired | untrusted | handshake when the certificate is the cause. */
export function classifyFailure(error) {
  const text = `${error?.name || ''} ${error?.message || ''} ${error?.cause?.code || ''} ${error?.cause?.message || ''}`
  if (/abort|timeout/i.test(text)) return { tls: '', reason: 'timeout' }
  if (/altname|does not match|hostname.*mismatch|ERR_TLS_CERT_ALTNAME/i.test(text)) return { tls: 'mismatch', reason: 'the certificate does not cover this domain' }
  if (/expired|CERT_HAS_EXPIRED/i.test(text)) return { tls: 'expired', reason: 'the certificate has expired' }
  if (/self.signed|unable to (verify|get)|UNABLE_TO_|untrusted|issuer/i.test(text)) return { tls: 'untrusted', reason: 'incomplete or untrusted certificate chain' }
  if (/cert|ssl|tls|handshake/i.test(text)) return { tls: 'handshake', reason: 'TLS handshake failed' }
  if (/ENOTFOUND|EAI_AGAIN|getaddrinfo|dns/i.test(text)) return { tls: '', reason: 'the name does not resolve' }
  if (/reset|hang up|ECONNRESET|closed/i.test(text)) return { tls: '', reason: 'connection closed without an answer' }
  return { tls: '', reason: text.trim().slice(0, 120) || 'no answer' }
}

async function fetchHome(host) {
  const t = withTimeout(HTTP_TIMEOUT_MS)
  try {
    const res = await fetch(`https://${host}/`, {
      method: 'GET',
      redirect: 'manual',
      signal: t.signal,
      headers: { 'user-agent': 'sec-checks-site/1', accept: 'text/html,application/xhtml+xml,*/*;q=0.8' },
    })
    res.body?.cancel?.().catch(() => {})
    const headers = {}
    for (const name of HEADERS) {
      const value = res.headers.get(name)
      // A redirect target may carry a token in its query string; only scheme, host and path reach the browser.
      if (value) headers[name] = (name === 'location' ? value.split(/[?#]/)[0] : value).slice(0, 300)
    }
    return { status: res.status, headers }
  } catch (error) {
    return { status: 0, ...classifyFailure(error) }
  } finally {
    t.done()
  }
}

/**
 * Handles POST /api/site-check for a signed-in caller, or returns null for other paths.
 * Body { workloadId, dns }: the Function reads the workload with the caller's credentials and checks only its own domains,
 * so the browser never chooses what is fetched. dns: false skips dns.google.
 */
export function createSiteCheck(auth, { prefix = '/api/site-check' } = {}) {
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

    const input = await request.json().catch(() => ({}))
    const id = String(input?.workloadId ?? '')
    if (!/^\d{1,20}$/.test(id)) return json({ error: 'invalid_workload' }, 400)

    let workload
    try {
      const res = await fetch(`${AZION_V4}/workspace/workloads/${id}`, { headers: { ...headers, accept: 'application/json', 'user-agent': 'sec-checks/1' } })
      if (res.status === 401) return json({ error: 'unauthenticated' }, 401)
      if (!res.ok) return json({ error: `Azion API returned ${res.status}` }, res.status === 404 || res.status === 403 ? res.status : 502)
      const body = await res.json()
      workload = body?.data ?? body?.results ?? body
    } catch {
      return json({ error: 'upstream_error' }, 502)
    }

    const all = workloadHosts(workload)
    const hosts = all.slice(0, MAX_DOMAINS)
    const domains = await Promise.all(
      hosts.map(async (host) => {
        const [dns, http] = await Promise.all([input.dns === false ? null : resolve(host), fetchHome(host)])
        return { host, dns, http }
      }),
    )
    return json({ domains, skipped: all.length - hosts.length })
  }
}
