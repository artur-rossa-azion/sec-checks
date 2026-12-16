const ROUTES = [
  { prefix: '/v4/', base: '/api/azion/', accept: 'application/json' },
  { prefix: '/v3/', base: '/api/azion-v3/', accept: 'application/json; version=3' },
]
const MAX_PAGES = 20

export class ApiError extends Error {
  constructor(message, status, sessionExpired = false) {
    super(message)
    this.status = status
    this.sessionExpired = sessionExpired
  }
}

const UNAVAILABLE = [400, 401, 403, 404, 405]

async function request(url, init = {}) {
  const response = await fetch(url, init)
  const body = await response.json().catch(() => null)
  // Only the Function answers { error: 'unauthenticated' }. A 401 from the Azion API itself (for example the v3 API on a v4 account) means the resource is not available.
  if (response.status === 401 && body?.error === 'unauthenticated') {
    AzionCommunity.refreshSession()
    throw new ApiError('Session expired. Sign in again.', 401, true)
  }
  if (!response.ok) throw new ApiError(body?.detail || body?.message || `${url} returned ${response.status}`, response.status)
  return body
}

/** Calls the Azion API through the app Function. Paths start with /v4/ or /v3/. */
export function api(path) {
  const route = ROUTES.find((r) => path.startsWith(r.prefix))
  if (!route) throw new Error(`Unsupported API path: ${path}`)
  return request(route.base + path.slice(route.prefix.length), { headers: { Accept: route.accept } })
}

export async function getOne(path) {
  const body = await api(path)
  return body?.data ?? body?.results ?? body
}

/** Returns null instead of throwing when the resource does not exist or the account cannot read it. */
export async function getOptional(path) {
  try {
    return await getOne(path)
  } catch (error) {
    if (!error.sessionExpired && UNAVAILABLE.includes(error.status)) return null
    throw error
  }
}

function rows(body) {
  if (Array.isArray(body?.results)) return body.results
  if (Array.isArray(body?.data?.results)) return body.data.results
  if (Array.isArray(body?.data)) return body.data
  if (Array.isArray(body)) return body
  return []
}

/** Fetches one page and returns { results, count }. count is null when the API does not report it. */
export async function getPage(path, page, pageSize) {
  const sep = path.includes('?') ? '&' : '?'
  const body = await api(`${path}${sep}page=${page}&page_size=${pageSize}`)
  return { results: rows(body), count: body?.count ?? body?.total_count ?? body?.data?.count ?? null }
}

export async function getAll(path, pageSize = 100) {
  const all = []
  for (let page = 1; page <= MAX_PAGES; page++) {
    const sep = path.includes('?') ? '&' : '?'
    const body = await api(`${path}${sep}page=${page}&page_size=${pageSize}`)
    const batch = rows(body)
    all.push(...batch)
    const total = body?.count ?? body?.total_count ?? body?.data?.count
    if (batch.length < pageSize || (total != null && all.length >= total)) break
  }
  return all
}

export async function getAllOptional(path, pageSize) {
  try {
    return await getAll(path, pageSize)
  } catch (error) {
    if (!error.sessionExpired && UNAVAILABLE.includes(error.status)) return null
    throw error
  }
}

export function startProbe(body) {
  return request('/api/probe', {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}

export function probeResult(id) {
  return request(`/api/probe/external?id=${encodeURIComponent(id)}`, { headers: { Accept: 'application/json' } })
}

/** Runs DNS, TLS and security header checks on the domains of one workload. The Function reads the domains itself. */
export function siteCheck(body) {
  return request('/api/site-check', {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}

/** POSTs a GraphQL query to an Azion API v4 path (accounting, consumption, metrics) as the signed-in user. */
export async function graphql(path, query, variables) {
  const route = ROUTES.find((r) => path.startsWith(r.prefix))
  if (!route) throw new Error(`Unsupported API path: ${path}`)
  const body = await request(route.base + path.slice(route.prefix.length), {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify(variables ? { query, variables } : { query }),
  })
  // Any error fails the whole query, even with partial data: an alias that failed comes back null, and a null read as
  // zero traffic would raise false risks (no Firewall traffic, idle workloads).
  if (Array.isArray(body?.errors) && body.errors.length) {
    const message = body.errors.map((e) => e?.message).filter(Boolean).join('; ') || 'GraphQL query failed'
    throw new ApiError(message, /permission|forbidden|not allowed/i.test(message) ? 403 : 400)
  }
  return body?.data ?? {}
}

/** Subdomains of the account domains seen in public certificates that no workload serves. The Function picks the domains. */
export function surface() {
  return request('/api/surface', { method: 'POST', headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, body: '{}' })
}
