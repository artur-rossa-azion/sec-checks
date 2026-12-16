import { getAllOptional, getOptional } from './api.js'
import { CHECKS, ACTIONS, BILLABLE, summarize } from './checks.js'

// Account-wide checks run once per account, not per workload. Same finding shape as checks.js, resource of the account.
Object.assign(CHECKS, {
  'OBS-STREAM': {
    control: 'Monitoring',
    severity: 'medium',
    title: 'No active Data Stream for workload logs',
    pass: 'Workload logs streamed to an external destination',
    recommendation:
      'Create a Data Stream with the Workloads source to the SIEM or storage of the company. Without it, access logs exist only in Real-Time Events, for a limited time, and cannot be correlated with other sources.',
  },
  'OBS-WAF-EVENTS': {
    control: 'Monitoring',
    severity: 'low',
    title: 'WAF events are not exported',
    pass: 'WAF events exported by a Data Stream',
    recommendation: 'Add the WAF Events source to an active Data Stream, so blocked and detected attacks reach the SIEM and can be correlated and kept.',
  },
  'DNS-DNSSEC': {
    control: 'DNS',
    severity: 'low',
    title: 'DNS zone without DNSSEC',
    pass: 'DNS zone signed with DNSSEC',
    recommendation: 'Enable DNSSEC on the Edge DNS zone and publish the DS record at the registrar, so answers for the domain cannot be forged.',
  },
  'GOV-CERT-UNUSED': {
    control: 'Governance',
    severity: 'low',
    title: 'Certificates not used by any workload',
    pass: 'Every certificate is used by a workload',
    recommendation: 'Remove certificates that no workload uses, or attach them where they belong. Forgotten certificates expire unnoticed and their keys stay stored.',
  },
  'GOV-FN-UNUSED': {
    control: 'Governance',
    severity: 'low',
    title: 'Functions without any instance',
    pass: 'Every Function has an instance',
    recommendation: 'Remove Functions that no Application or Firewall runs, or confirm they are kept on purpose.',
  },
  'GOV-NETLIST-UNUSED': {
    control: 'Governance',
    severity: 'low',
    title: 'Network Lists not used by any Firewall rule',
    pass: 'Every Network List is used by a Firewall rule',
    recommendation: 'Use the Network Lists in Deny or Drop rules, or remove them. A list of bad sources that no rule reads blocks nothing.',
  },
  'GOV-WAF-UNUSED': {
    control: 'Governance',
    severity: 'low',
    title: 'WAF rule sets not applied by any Firewall',
    pass: 'Every WAF rule set is applied by a Firewall rule',
    recommendation: 'Apply the WAF to the Firewall rules that protect the applications, or remove the rule set. A WAF that no rule applies inspects nothing.',
  },
  'GOV-ORPHAN': {
    control: 'Governance',
    severity: 'low',
    title: 'Firewalls and Applications not used by any workload',
    pass: 'Every Firewall and Application is used by a workload',
    recommendation: 'Remove Firewalls and Applications that no workload deployment uses, or attach them. Unused configuration drifts from the one in production.',
  },
  'GOV-IDLE': {
    control: 'Governance',
    severity: 'low',
    title: 'Active workloads without traffic',
    pass: 'Every active workload has traffic',
    recommendation: 'Deactivate or remove workloads that received no requests in the last 30 days. Each one is a domain that answers on the Internet and must be kept protected.',
  },
})

Object.assign(ACTIONS, {
  'OBS-STREAM': 'Stream workload logs to the SIEM',
  'OBS-WAF-EVENTS': 'Export WAF events',
  'DNS-DNSSEC': 'Sign the DNS zones with DNSSEC',
  'GOV-CERT-UNUSED': 'Remove unused certificates',
  'GOV-FN-UNUSED': 'Remove unused Functions',
  'GOV-NETLIST-UNUSED': 'Use or remove idle Network Lists',
  'GOV-WAF-UNUSED': 'Apply or remove idle WAF rule sets',
  'GOV-ORPHAN': 'Remove Firewalls and Applications no workload uses',
  'GOV-IDLE': 'Retire workloads without traffic',
})
// Streaming adds Data Stream consumption.
Object.assign(BILLABLE, { 'OBS-STREAM': 'Data Stream', 'OBS-WAF-EVENTS': 'Data Stream' })

export const ACCOUNT = { type: 'account', id: 'account', name: 'Account' }
const MAX_CRAWL = 250
const list = (path) => getAllOptional(path).catch(() => null)
const idOf = (v) => (v && typeof v === 'object' ? (v.id ?? null) : v)

function finding(id, resource, extra = {}) {
  const c = CHECKS[id]
  const status = extra.status || 'fail'
  return {
    key: `${id}|${resource.type}:${resource.id}${extra.suffix ? `:${extra.suffix}` : ''}`,
    id,
    control: c.control,
    severity: extra.severity || c.severity,
    status,
    title: extra.title || (status === 'pass' ? c.pass : c.title),
    detail: extra.detail || '',
    evidence: extra.evidence || [],
    recommendation: c.recommendation,
    resource,
    ...(extra.data ? { data: extra.data } : {}),
  }
}

const names = (items, n = 8) => `${items.slice(0, n).map((x) => `"${x.name || `#${x.id}`}"`).join(', ')}${items.length > n ? ` and ${items.length - n} more` : ''}`

/** Inconclusive result when a read the check depends on failed: a failed read must never turn into "unused". */
function notRead(id, what) {
  return finding(id, ACCOUNT, { status: 'inconclusive', title: `${CHECKS[id].title}: not checked`, detail: `Could not read ${what}, so nothing is reported as unused.` })
}

async function pool(items, size, task) {
  const out = new Array(items.length)
  let i = 0
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, async () => { while (i < items.length) { const k = i++; out[k] = await task(items[k]).catch(() => null) } }))
  return out
}

/**
 * Runs the account-wide checks and returns { findings, summary }. coverage() gives the last 30 days of requests per
 * workload (consumption API) or null. emit reports progress like the workload scanner. Data Stream outputs are never
 * read: they hold destination credentials.
 */
export async function scanAccount({ coverage = null, emit = () => {} } = {}) {
  const findings = []
  const log = (text) => emit({ type: 'log', text })

  // Monitoring: Data Stream inputs only.
  const streams = await list('/v4/data_stream/streams')
  if (streams == null) findings.push(finding('OBS-STREAM', ACCOUNT, { status: 'inconclusive', title: 'Data Stream not checked', detail: 'The signed-in user cannot read Data Stream.' }))
  else {
    const active = streams.filter((s) => s.active !== false)
    const sources = new Set(active.flatMap((s) => (s.inputs || []).map((i) => i?.attributes?.data_source).filter(Boolean)))
    log(`Data Stream: ${active.length} active streams · sources ${[...sources].join(', ') || 'none'}`)
    findings.push(sources.has('workloads') ? finding('OBS-STREAM', ACCOUNT, { status: 'pass', detail: `${active.length} active stream(s).` }) : finding('OBS-STREAM', ACCOUNT, { detail: active.length ? 'Active streams exist, but none reads the Workloads source.' : 'No active Data Stream.' }))
    findings.push(sources.has('waf') ? finding('OBS-WAF-EVENTS', ACCOUNT, { status: 'pass' }) : finding('OBS-WAF-EVENTS', ACCOUNT))
  }

  // DNS: DNSSEC per active zone.
  const zones = await list('/v4/workspace/dns/zones')
  if (zones?.length) {
    const active = zones.filter((z) => z.active !== false)
    const states = await pool(active, 6, (z) => getOptional(`/v4/workspace/dns/zones/${z.id}/dnssec`))
    active.forEach((z, i) => {
      const res = { type: 'dns_zone', id: z.id, name: z.domain || z.name }
      const st = states[i]
      if (!st) findings.push(finding('DNS-DNSSEC', res, { status: 'inconclusive', title: 'DNSSEC not checked' }))
      else findings.push(st.enabled ? finding('DNS-DNSSEC', res, { status: 'pass', detail: st.status ? `Status: ${st.status}.` : '' }) : finding('DNS-DNSSEC', res))
    })
    log(`Edge DNS: ${active.length} active zones · ${states.filter((s) => s?.enabled).length} with DNSSEC`)
  }

  // Governance: what exists and what is used.
  const [workloads, firewalls, applications, wafs, netlists, functions, certs] = await Promise.all(
    ['/v4/workspace/workloads', '/v4/workspace/firewalls', '/v4/workspace/applications', '/v4/workspace/wafs', '/v4/workspace/network_lists', '/v4/workspace/functions', '/v4/workspace/tls/certificates'].map(list),
  )

  if (functions) {
    const unused = functions.filter((f) => f.active !== false && Number(f.reference_count) === 0)
    findings.push(unused.length ? finding('GOV-FN-UNUSED', ACCOUNT, { title: `${unused.length} Function(s) without any instance`, detail: names(unused) + '.' }) : finding('GOV-FN-UNUSED', ACCOUNT, { status: 'pass' }))
  }

  if (workloads && (firewalls || applications) && workloads.length + (firewalls?.length || 0) <= MAX_CRAWL) {
    const deployments = await pool(workloads, 6, (w) => getAllOptional(`/v4/workspace/workloads/${w.id}/deployments`))
    // A read that failed is not an empty list: without it nothing can be called unused.
    const deploymentsFailed = deployments.filter((d) => d == null).length
    const usedFw = new Set()
    const usedApp = new Set()
    for (const list of deployments) for (const d of list || []) {
      const a = d?.strategy?.attributes || {}
      if (idOf(a.firewall) != null) usedFw.add(String(idOf(a.firewall)))
      if (idOf(a.application) != null) usedApp.add(String(idOf(a.application)))
    }
    const orphans = [...(firewalls || []).filter((f) => !usedFw.has(String(f.id))).map((f) => ({ ...f, kind: 'Firewall' })), ...(applications || []).filter((a) => !usedApp.has(String(a.id))).map((a) => ({ ...a, kind: 'Application' }))]
    if (deploymentsFailed) findings.push(notRead('GOV-ORPHAN', `${deploymentsFailed} workload deployment(s)`))
    else findings.push(orphans.length ? finding('GOV-ORPHAN', ACCOUNT, { title: `${orphans.length} Firewall(s) and Application(s) not used by any workload`, detail: names(orphans) + '.' }) : finding('GOV-ORPHAN', ACCOUNT, { status: 'pass' }))

    // Network Lists and WAFs referenced by the rules of the Firewalls in use.
    const ruleLists = await pool([...usedFw], 6, (id) => getAllOptional(`/v4/workspace/firewalls/${id}/request_rules`))
    const rulesFailed = ruleLists.filter((l) => l == null).length
    const rules = ruleLists.flat().filter(Boolean).filter((r) => r.active !== false)
    const usageUnknown = deploymentsFailed ? `${deploymentsFailed} workload deployment(s)` : rulesFailed ? `the rules of ${rulesFailed} Firewall(s)` : ''
    const usedWaf = new Set()
    for (const r of rules) for (const b of r.behaviors || []) if (/waf/.test(b?.type || '') && b.attributes?.waf_id != null) usedWaf.add(String(b.attributes.waf_id))
    if (netlists && usageUnknown) findings.push(notRead('GOV-NETLIST-UNUSED', usageUnknown))
    else if (netlists) {
      const usedList = new Set()
      for (const r of rules) for (const g of [].concat(r.criteria || [])) for (const c of [].concat(g || [])) if (/network/.test(c?.variable || '')) usedList.add(String(c.argument))
      const unused = netlists.filter((n) => n.active !== false && !usedList.has(String(n.id)))
      findings.push(unused.length ? finding('GOV-NETLIST-UNUSED', ACCOUNT, { title: `${unused.length} Network List(s) not used by any Firewall rule`, detail: names(unused) + '.' }) : finding('GOV-NETLIST-UNUSED', ACCOUNT, { status: 'pass' }))
    }
    if (wafs && usageUnknown) findings.push(notRead('GOV-WAF-UNUSED', usageUnknown))
    else if (wafs) {
      const unused = wafs.filter((w) => w.active !== false && !usedWaf.has(String(w.id)))
      findings.push(unused.length ? finding('GOV-WAF-UNUSED', ACCOUNT, { title: `${unused.length} WAF rule set(s) not applied by any Firewall`, detail: names(unused) + '.' }) : finding('GOV-WAF-UNUSED', ACCOUNT, { status: 'pass' }))
    }
    log(`Inventory: ${workloads.length} workloads · ${firewalls?.length ?? '?'} Firewalls (${usedFw.size} in use) · ${applications?.length ?? '?'} Applications (${usedApp.size} in use) · ${rules.length} active Firewall rules read`)
  } else if (workloads) {
    findings.push(finding('GOV-ORPHAN', ACCOUNT, { status: 'inconclusive', title: 'Unused configuration not checked', detail: `More than ${MAX_CRAWL} workloads and Firewalls: left out to keep the scan short.` }))
  }

  if (certs && workloads) {
    const details = await pool(workloads, 6, (w) => (w.tls ? Promise.resolve(w) : getOptional(`/v4/workspace/workloads/${w.id}`)))
    const detailsFailed = details.filter((d) => d == null).length
    const used = new Set(details.filter(Boolean).map((w) => String(idOf(w.tls?.certificate))).filter((v) => v && v !== 'null' && v !== 'undefined'))
    const unused = certs.filter((c) => !used.has(String(c.id)))
    if (detailsFailed) findings.push(notRead('GOV-CERT-UNUSED', `${detailsFailed} workload(s)`))
    else findings.push(unused.length ? finding('GOV-CERT-UNUSED', ACCOUNT, { title: `${unused.length} certificate(s) not used by any workload`, detail: names(unused) + '.' }) : finding('GOV-CERT-UNUSED', ACCOUNT, { status: 'pass' }))
  }

  const cov = typeof coverage === 'function' ? await coverage().catch(() => null) : null
  if (cov && workloads) {
    const idle = workloads.filter((w) => w.active !== false && !(cov.byWorkload.get(String(w.id))?.requests > 0))
    findings.push(idle.length ? finding('GOV-IDLE', ACCOUNT, { title: `${idle.length} active workload(s) without traffic in ${cov.days} days`, detail: names(idle) + '.' }) : finding('GOV-IDLE', ACCOUNT, { status: 'pass' }))
  }

  return { findings, summary: summarize(findings) }
}
