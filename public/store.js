const PREFIX = 'sec-checks.v1'
const MAX_SCANS = 30
const SETTINGS_KEY = `${PREFIX}.settings`

let accountKey = `${PREFIX}.anonymous`

function read(key, fallback) {
  try {
    const raw = localStorage.getItem(key)
    return raw ? JSON.parse(raw) : fallback
  } catch {
    return fallback
  }
}

function write(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value))
    return true
  } catch {
    return false
  }
}

/**
 * Scopes saved results to the account the session is in, so switching accounts never mixes reports.
 * account is the current account ({ id, clientId }) from API v4 /iam/account. Brand, reseller and group accounts have
 * no client_id, so the account id is the key. Results saved under the old client_id key move to the new key once.
 * Without an account (API unavailable) it falls back to the old key: client_id, then email.
 */
export function useAccount(user, account = null) {
  const legacy = `${PREFIX}.${user?.clientId || user?.email || 'anonymous'}`
  if (!account?.id) {
    accountKey = legacy
    return accountKey
  }
  accountKey = `${PREFIX}.account.${account.id}`
  const old = account.clientId ? `${PREFIX}.${account.clientId}` : null
  try {
    if (old && !localStorage.getItem(accountKey) && localStorage.getItem(old)) {
      localStorage.setItem(accountKey, localStorage.getItem(old))
      localStorage.removeItem(old)
    }
  } catch {}
  return accountKey
}

export function loadAll() {
  return read(accountKey, { targets: {} })
}

export function targetHistory(id) {
  return loadAll().targets[id] || null
}

export function saveScan(workload, scan) {
  const data = loadAll()
  const entry = data.targets[workload.id] || { id: workload.id, scans: [] }
  entry.name = workload.name
  entry.domains = scan.links?.domains || entry.domains || []
  entry.scans = [...entry.scans, scan].slice(-MAX_SCANS)
  data.targets[workload.id] = entry
  if (!write(accountKey, data)) {
    entry.scans = entry.scans.slice(-5)
    write(accountKey, data)
  }
  return entry
}

/** The user's choice for a workload: true (static only), false (dynamic) or null (not set, use the name guess). */
export function staticChoice(id) {
  const value = loadAll().static?.[id]
  return typeof value === 'boolean' ? value : null
}

export function setStaticChoice(id, value) {
  const data = loadAll()
  data.static = { ...(data.static || {}) }
  if (typeof value === 'boolean') data.static[id] = value
  else delete data.static[id]
  write(accountKey, data)
}

/** Account-wide scans (Data Stream, DNSSEC, unused resources), kept apart from the workload targets. */
export function accountHistory() {
  return loadAll().account || null
}

export function saveAccountScan(scan) {
  const data = loadAll()
  const entry = data.account || { id: 'account', name: 'Account', scans: [] }
  entry.scans = [...entry.scans, scan].slice(-MAX_SCANS)
  data.account = entry
  write(accountKey, data)
  return entry
}

export function clearAll() {
  try {
    localStorage.removeItem(accountKey)
  } catch {}
}

export function loadSettings() {
  return { external: true, ...read(SETTINGS_KEY, {}) }
}

export function saveSettings(settings) {
  write(SETTINGS_KEY, settings)
}

/** Compares the open risks of two scans by finding key. */
export function diffScans(previous, current) {
  const open = (scan) => new Map((scan?.findings || []).filter((f) => f.status === 'fail').map((f) => [f.key, f]))
  const before = open(previous)
  const after = open(current)
  return {
    added: [...after.values()].filter((f) => !before.has(f.key)),
    resolved: [...before.values()].filter((f) => !after.has(f.key)),
    persisting: [...after.values()].filter((f) => before.has(f.key)),
  }
}
