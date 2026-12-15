import { getOne, getOptional, getAll, getAllOptional, startProbe, probeResult, siteCheck } from './api.js'
import { percent } from './format.js'

export const SEVERITIES = ['critical', 'high', 'medium', 'low']
export const WEIGHTS = { critical: 25, high: 10, medium: 5, low: 2 }

const EXCEPTIONS_MEDIUM = 10
const EXCEPTIONS_HIGH = 25
const PROBE_POLLS = 8
const PROBE_INTERVAL_MS = 2500
// Traffic coverage: below MIN_TRAFFIC requests a share means little; FW_TRAFFIC_MIN leaves room for metric rounding.
const MIN_TRAFFIC = 1000
const FW_TRAFFIC_MIN = 0.95
const WAF_COVERAGE_MIN = 0.5
const CERT_WARN_DAYS = 30
const CERT_HIGH_DAYS = 15
const CERT_PLAN_DAYS = 60

/**
 * Checks whose fix enables or widens a contracted product, so it adds consumption. The product name goes into the
 * contract notice shown next to the recommendation.
 */
export const BILLABLE = {
  'WAF-MODULE': 'WAF',
  'WAF-NONE': 'WAF',
  'WAF-MODE': 'WAF',
  'WAF-SCOPE': 'WAF',
  'WAF-OFF': 'WAF',
  'WAF-COVERAGE': 'WAF',
  'FW-TRAFFIC': 'Firewall',
  'FW-DDOS': 'Firewall',
  'BOT-NONE': 'Bot Manager',
  'BOT-MODE': 'Bot Manager',
  'FW-MISSING': 'Firewall',
  'FW-INACTIVE': 'Firewall',
  'ORG-SHIELD': 'Origin Shield',
  'ORG-ACL': 'Origin Shield',
}

/** Contract notice for a check that adds consumption, or null. Bot Manager also runs as a Function. */
export function contractNotice(id) {
  const product = BILLABLE[id]
  if (!product) return null
  const products = product === 'Bot Manager' ? 'Bot Manager and Functions' : product
  return `Uses a contracted product (${products}). Check your contract to confirm it includes ${products}, and the contracted reservation if there is one, before enabling it: this increases consumption.`
}

/** Imperative one-liners for the "what to fix first" list, keyed by check id. */
export const ACTIONS = {
  'ORG-REACH': 'Close the origin to everything but Azion',
  'ORG-SHIELD': 'Enable Origin Shield on the connector',
  'ORG-ACL': 'Enable the Origin IP ACL',
  'ORG-HTTP': 'Use HTTPS only to the origin',
  'FW-MISSING': 'Attach a Firewall to the workload',
  'FW-INACTIVE': 'Activate the Firewall',
  'FW-RATE': 'Add rate limiting to sensitive endpoints',
  'FW-NETPROT': 'Enable Network Protection',
  'FW-NETLIST': 'Block known bad sources with Network Lists',
  'FW-ORDER-ALL': 'Fix the rule that blocks every request',
  'FW-ORDER-DEAD': 'Reorder the rules that never run',
  'FW-COND': 'Fix rule conditions that are never true',
  'WAF-MODULE': 'Enable the WAF module',
  'WAF-NONE': 'Apply a WAF',
  'WAF-MODE': 'Switch the WAF to Blocking',
  'WAF-SCOPE': 'Extend the WAF to every path',
  'WAF-OFF': 'Activate the inactive WAF rules',
  'WAF-COVERAGE': 'Inspect the traffic the WAF does not reach',
  'FW-NORULES': 'Add active rules to the empty Firewall',
  'FW-DDOS': 'Enable DDoS Protection',
  'GOV-DEBUG': 'Turn off debug mode',
  'FW-TRAFFIC': 'Run every request through the Firewall',
  'WAF-EXC-COUNT': 'Review the WAF exceptions',
  'WAF-EXC-BROAD': 'Narrow the broad WAF exceptions',
  'WAF-SENS': 'Raise the lowest WAF sensitivities',
  'BOT-NONE': 'Run Bot Manager on critical endpoints',
  'BOT-MODE': 'Make Bot Manager block bad bots',
  'TLS-MIN': 'Require TLS 1.2 or higher',
  'TLS-REDIRECT': 'Redirect HTTP to HTTPS',
  'TLS-CERT-EXP': 'Renew certificates close to expiry',
  'TLS-CERT-HOST': 'Fix the certificate presented on the domain',
  'HDR-GRADE': 'Add the missing security headers',
  'HDR-LEAK': 'Hide technology versions in headers',
  'DNS-AZION': 'Point every domain to Azion',
  'WL-DOMAIN': 'Disable the default workload domain',
  'SCAN-ERROR': 'Scan again',
}

/** Every risk the scanner reports, keyed by check id. Severity may be overridden per finding. */
export const CHECKS = {
  'ORG-REACH': {
    control: 'Origin Shield',
    severity: 'critical',
    title: 'Origin reachable directly from the Internet',
    pass: 'Origin refuses connections from outside Azion',
    recommendation:
      'Allow on the origin firewall only the IPv4 and IPv6 prefixes of the Azion Origin Shield network list and deny every other source. Apply the same rule to security groups, network ACLs and load balancers, and remove old rules that allow public access.',
  },
  'ORG-SHIELD': {
    control: 'Origin Shield',
    severity: 'high',
    title: 'Origin Shield disabled on the connector',
    pass: 'Origin Shield enabled on the connector',
    recommendation:
      'Enable the Origin Shield module on the connector, then restrict the origin firewall to its prefixes. Enabling the module alone does not block direct access to the origin.',
  },
  'ORG-ACL': {
    control: 'Origin Shield',
    severity: 'medium',
    title: 'Origin IP ACL disabled in Origin Shield',
    pass: 'Origin IP ACL enabled in Origin Shield',
    recommendation:
      'Enable the Origin IP ACL and automate the allowlist sync with the Azion Origin Shield network list through the API or CLI, including IPv6 prefixes. Do not rely on manual updates after an email notice.',
  },
  'ORG-HTTP': {
    control: 'Origin Shield',
    severity: 'medium',
    title: 'Traffic to the origin may use plain HTTP',
    pass: 'Traffic to the origin uses HTTPS only',
    recommendation: 'Set the transport policy to force HTTPS (connectors) or the origin protocol policy to HTTPS (origins) and close the plain HTTP port on the origin.',
  },
  'FW-MISSING': {
    control: 'Firewall',
    severity: 'critical',
    title: 'No firewall attached to the workload',
    pass: 'Firewall attached to the workload',
    recommendation: 'Attach a Firewall to the workload deployment with WAF in Blocking, rate limiting and Bot Manager rules.',
  },
  'FW-INACTIVE': {
    control: 'Firewall',
    severity: 'critical',
    title: 'Firewall is inactive',
    pass: 'Firewall is active',
    recommendation: 'Activate the Firewall so its rules run for every request.',
  },
  'FW-RATE': {
    control: 'Firewall',
    severity: 'high',
    title: 'No rate limiting rule',
    pass: 'Rate limiting applied',
    recommendation: 'Add Firewall rules with Set Rate Limit on sensitive endpoints such as login, sign-up, password recovery, search, checkout and public APIs.',
  },
  'FW-NETPROT': {
    control: 'Firewall',
    severity: 'medium',
    title: 'Network Protection module disabled',
    pass: 'Network Protection module enabled',
    recommendation: 'Enable the Network Protection module to evaluate network lists, geolocation and known sources before the request reaches the application.',
  },
  'FW-NETLIST': {
    control: 'Firewall',
    severity: 'low',
    title: 'No network list blocks traffic',
    pass: 'Network lists used to block traffic',
    recommendation: 'Centralize threat intelligence indicators in Network Lists and use them in Deny or Drop rules.',
  },
  'WAF-MODULE': {
    control: 'WAF',
    severity: 'critical',
    title: 'WAF module disabled on the firewall',
    pass: 'WAF module enabled on the firewall',
    recommendation: 'Enable the WAF module on the Firewall. Without it, Set WAF behaviors do not inspect requests.',
  },
  'WAF-NONE': {
    control: 'WAF',
    severity: 'critical',
    title: 'No active rule applies a WAF',
    pass: 'WAF applied by an active rule',
    recommendation: 'Associate a WAF rule set with the Firewall rules that protect the application paths. Start in Logging, calibrate and move to Blocking.',
  },
  'WAF-MODE': {
    control: 'WAF',
    severity: 'critical',
    title: 'WAF not in Blocking mode',
    pass: 'WAF in Blocking mode',
    recommendation:
      'Logging only records threats and lets requests reach the application. After at least three days without false positives on legitimate traffic, switch the Set WAF behavior to Blocking.',
  },
  'WAF-SCOPE': {
    control: 'WAF',
    severity: 'medium',
    title: 'WAF does not cover every path',
    pass: 'WAF covers every path',
    recommendation:
      'Apply the WAF to every path that receives user-controlled data. Excluding traditional static files (images, fonts, CSS, JS) is fine, but extensions served by handlers or services, such as .ashx, .asmx and .svc in ASP.NET, must stay under inspection. Do not leave admin endpoints or APIs out of inspection without a technical reason.',
  },
  'WAF-EXC-COUNT': {
    control: 'WAF',
    severity: 'medium',
    title: 'High number of WAF exceptions',
    pass: 'WAF exceptions within the expected volume',
    recommendation: 'Review every exception. Keep only specific, documented exceptions and remove the ones created during calibration that are no longer needed.',
  },
  'WAF-EXC-BROAD': {
    control: 'WAF',
    severity: 'high',
    title: 'Broad WAF exception',
    pass: 'No broad WAF exceptions',
    recommendation: 'Replace exceptions that cover every rule or every path with exceptions scoped to one rule, one path and the specific field that caused the false positive.',
  },
  'WAF-SENS': {
    control: 'WAF',
    severity: 'medium',
    title: 'Lowest WAF sensitivity on threat families',
    pass: 'WAF sensitivity above the lowest level',
    recommendation: 'Raise the sensitivity of the threat families set to the lowest level, using the profile of the application and the false positives seen in Logging.',
  },
  'BOT-NONE': {
    control: 'Bot Manager',
    severity: 'high',
    title: 'Bot Manager not detected',
    pass: 'Bot Manager running on the firewall',
    recommendation:
      'Install Bot Manager and run it from Firewall rules on critical endpoints (login, sign-up, password recovery, search, checkout, public APIs) with block actions for malicious bots.',
  },
  'BOT-MODE': {
    control: 'Bot Manager',
    severity: 'high',
    title: 'Bot Manager only observes',
    pass: 'Bot Manager mitigates malicious bots',
    recommendation:
      'Set the action in the JSON Args of the Bot Manager function instance to deny, drop, redirect (with redirect_to), custom_html (with custom_html), random_delay or hold_connection, with a threshold. With allow, or without an action, the function only scores and logs requests.',
  },
  'FW-ORDER-ALL': {
    control: 'Firewall',
    severity: 'critical',
    title: 'A rule blocks every request',
    pass: 'No rule blocks every request',
    recommendation:
      'Add a restrictive criterion (path, network list, method, country) to the Deny, Drop or custom response rule, or deactivate it. Rules run in order and a terminal behavior ends the request.',
  },
  'FW-ORDER-DEAD': {
    control: 'Firewall',
    severity: 'high',
    title: 'Active rules never run',
    pass: 'Every active rule can run',
    recommendation: 'Move the rules that must run above the rule that blocks every request, or fix that rule. Rules after it never run, so their WAF, rate limit or Bot Manager do not protect anything.',
  },
  'FW-COND': {
    control: 'Firewall',
    severity: 'medium',
    title: 'Rule condition that is probably never true',
    pass: 'Rule conditions match the expected variables',
    recommendation: 'Compare host names with the Host variable (${host}), not with the URI. As written, the rule is not applied.',
  },
  'WAF-OFF': {
    control: 'WAF',
    severity: 'high',
    title: 'WAF rule exists but is inactive',
    pass: 'Every WAF rule is active',
    recommendation: 'Activate the Firewall rule that applies the WAF, or delete it if it was replaced. An inactive rule inspects nothing.',
  },
  'TLS-CERT-EXP': {
    control: 'TLS',
    severity: 'medium',
    title: 'Certificate close to expiry',
    pass: 'Certificate valid for more than 60 days or renewed automatically',
    recommendation:
      'Renew the certificate before it expires and update it on the workload, or move the domain to a certificate that Azion renews automatically (Let\'s Encrypt). An expired certificate makes browsers block the site.',
  },
  'TLS-CERT-HOST': {
    control: 'TLS',
    severity: 'high',
    title: 'Invalid certificate presented on the domain',
    pass: 'Valid certificate presented on the domain',
    recommendation: 'Attach to the workload a certificate whose names cover this domain, with the full chain, and check that it has not expired. Browsers and API clients refuse the connection.',
  },
  'HDR-GRADE': {
    control: 'Security headers',
    severity: 'medium',
    title: 'Security headers missing',
    pass: 'Security headers in place',
    recommendation:
      'Add the missing headers with an Application rule (Add Response Header) or in the origin: Strict-Transport-Security with max-age, Content-Security-Policy without unsafe-inline or unsafe-eval, X-Frame-Options or frame-ancestors, X-Content-Type-Options: nosniff, Referrer-Policy and Permissions-Policy.',
  },
  'HDR-LEAK': {
    control: 'Security headers',
    severity: 'low',
    title: 'Response headers reveal the technology stack',
    pass: 'Response headers do not reveal versions',
    recommendation: 'Remove X-Powered-By and versioned Server headers with an Application rule (Filter Response Header) or in the origin. Automated reconnaissance uses them to pick exploits.',
  },
  'DNS-AZION': {
    control: 'Attack surface',
    severity: 'high',
    title: 'Domain does not point to Azion',
    pass: 'Domain points to Azion',
    recommendation:
      'Point the domain to the workload domain with a CNAME, or to Azion with an ANAME/ALIAS in Edge DNS. When the domain points straight to the origin, requests skip the Firewall, WAF and Bot Manager. Remove domains that are no longer used from the workload.',
  },
  'WAF-COVERAGE': {
    control: 'WAF',
    severity: 'high',
    title: 'Most traffic is not inspected by the WAF',
    pass: 'Most traffic is inspected by the WAF',
    recommendation:
      'Compare the WAF rule criteria with the hosts and paths that receive traffic, and extend the rule to the dynamic ones (pages, APIs, login, search). Static files left out of the WAF on purpose also count as not inspected, so a share below 100% can be expected.',
  },
  'FW-NORULES': {
    control: 'Firewall',
    severity: 'high',
    title: 'Firewall has no active rule',
    pass: 'Firewall has active rules',
    recommendation: 'Add rules to the Firewall (WAF, rate limiting, Bot Manager, blocks by Network List) or activate the existing ones. An active Firewall without active rules inspects and blocks nothing.',
  },
  'FW-DDOS': {
    control: 'Firewall',
    severity: 'medium',
    title: 'DDoS Protection module disabled',
    pass: 'DDoS Protection module enabled',
    recommendation: 'Enable the DDoS Protection module on the Firewall, so volumetric and protocol attacks are absorbed at the edge before they reach the application.',
  },
  'GOV-DEBUG': {
    control: 'Governance',
    severity: 'low',
    title: 'Debug mode enabled',
    pass: 'Debug mode disabled',
    recommendation: 'Disable debug on the Application and the Firewall in production. Debug adds response headers that describe the configuration and help reconnaissance.',
  },
  'FW-TRAFFIC': {
    control: 'Firewall',
    severity: 'critical',
    title: 'Traffic ran without the Firewall',
    pass: 'All traffic ran through the Firewall',
    recommendation: 'Check that every domain of the workload is in a deployment with an active Firewall. Traffic that reaches the workload outside it skips the WAF, rate limiting and Bot Manager.',
  },
  'TLS-MIN': {
    control: 'TLS',
    severity: 'medium',
    title: 'Minimum TLS version below 1.2',
    pass: 'Minimum TLS version is 1.2 or higher',
    recommendation: 'Set the workload minimum TLS version to TLS 1.2 or TLS 1.3.',
  },
  'TLS-REDIRECT': {
    control: 'TLS',
    severity: 'medium',
    title: 'HTTP accepted without redirect to HTTPS',
    pass: 'HTTP redirected to HTTPS',
    recommendation: 'Add an Application rule with Redirect HTTP to HTTPS, or remove the HTTP ports from the workload.',
  },
  'WL-DOMAIN': {
    control: 'Attack surface',
    severity: 'low',
    title: 'Default workload domain also serves the application',
    pass: 'Default workload domain access disabled',
    recommendation: 'Disable access through the default workload domain when custom domains are configured, to reduce the surface discovered by reconnaissance.',
  },
  'SCAN-ERROR': {
    control: 'Scan',
    severity: 'low',
    title: 'Check could not run',
    pass: 'Check ran',
    recommendation: 'Scan again. If the error persists, check that the signed-in user can read this resource.',
  },
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

function memo(cache, key, fn) {
  if (!cache.has(key)) cache.set(key, fn().catch((error) => (cache.delete(key), Promise.reject(error))))
  return cache.get(key)
}

function idOf(value) {
  if (value == null) return null
  if (typeof value === 'object') return value.id ?? null
  return value
}

export function workloadDomains(w) {
  const list = [].concat(w.domains || [], w.alternate_domains || [])
  return list.map((d) => (typeof d === 'string' ? d : d?.domain || d?.name)).filter(Boolean)
}

function activeRules(rules) {
  return (rules || []).filter((r) => r.active !== false).sort((a, b) => (a.order ?? 0) - (b.order ?? 0))
}

function behaviorsOf(rules, ...types) {
  const out = []
  for (const rule of rules) for (const b of rule.behaviors || []) if (types.includes(b?.type)) out.push({ rule, behavior: b })
  return out
}

function conditions(rule) {
  const groups = Array.isArray(rule.criteria) ? rule.criteria : []
  return groups.map((g) => (Array.isArray(g) ? g : [g]))
}

const URI_VARIABLES = /\$\{?(uri|request_uri|request)\}?/
const EXTENSION_GROUP = /\\\.\((?:\?:)?([\w|]+)\)/
const STATIC_EXTENSIONS = new Set(['css', 'js', 'mjs', 'map', 'png', 'jpg', 'jpeg', 'gif', 'ico', 'svg', 'webp', 'avif', 'bmp', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'swf', 'mp4', 'webm', 'mp3'])

function isBroadCondition(c) {
  if (!c) return true
  if (c.operator === 'exists') return true
  if (!URI_VARIABLES.test(c.variable || '')) return false
  const arg = String(c.argument ?? '').trim()
  if (c.operator === 'starts_with') return arg === '/' || arg === ''
  if (c.operator === 'matches') return ['', '.*', '^/', '/', '^/.*', '^.*$', '.+', '^/.*$'].includes(arg)
  return false
}

/** Extensions a URI condition keeps out of the rule, from a does_not_match pattern like \.(png|css|js)$. */
function excludedExtensions(c) {
  if (c?.operator !== 'does_not_match' || !URI_VARIABLES.test(c.variable || '')) return []
  const match = String(c.argument ?? '').match(EXTENSION_GROUP)
  return match ? match[1].toLowerCase().split('|').filter(Boolean) : []
}

function isStaticExclusion(c) {
  const extensions = excludedExtensions(c)
  return extensions.length > 0 && extensions.every((e) => STATIC_EXTENSIONS.has(e))
}

function isCatchAll(rule) {
  const groups = conditions(rule)
  return groups.length === 0 || groups.some((group) => group.every((c) => isBroadCondition(c) || isStaticExclusion(c)))
}

function nonStaticExclusions(rules) {
  const extensions = rules.flatMap((rule) => conditions(rule).flat().flatMap(excludedExtensions))
  return [...new Set(extensions.filter((e) => !STATIC_EXTENSIONS.has(e)))]
}

function describeCriteria(rule) {
  return conditions(rule)
    .map((group) => group.map((c) => `${c.variable} ${c.operator}${c.argument != null ? ` ${c.argument}` : ''}`).join(' and '))
    .join(' or ')
}

function usesNetworkList(rule) {
  return conditions(rule).some((group) => group.some((c) => /network/.test(c.variable || '') && /in_list/.test(c.operator || '')))
}

function isBroadException(e) {
  if (e.active === false) return false
  const ruleId = e.rule_id ?? e.ruleId
  const path = String(e.path ?? e.uri ?? '').trim()
  const conds = e.conditions ?? e.matches_on ?? []
  if (Number(ruleId) === 0) return true
  if ((!path || ['/', '.*', '^/', '^/.*', '/*'].includes(path)) && (!Array.isArray(conds) || conds.length === 0)) return true
  return false
}

// Name or domain label that marks a workload serving only static content (assets, images, fonts, files).
const STATIC_NAME = /(^|[.\-_\s])(statics?|estaticos?|assets?|cdn|imgs?|images?|imagens?|media|midia|files?|arquivos|fonts?|downloads?)\d*([.\-_\s]|$)/i
// Checks that do not apply to a static-only workload: there is no user input to inspect or abuse.
const STATIC_NOT_APPLICABLE = new Set(['WAF-MODULE', 'WAF-NONE', 'WAF-MODE', 'WAF-SCOPE', 'WAF-OFF', 'WAF-COVERAGE', 'WAF-SENS', 'WAF-EXC-COUNT', 'WAF-EXC-BROAD', 'FW-RATE', 'BOT-NONE', 'BOT-MODE'])
// A static-only workload still needs a Firewall, but only to block at the edge: never WAF, rate limit or Bot Manager.
const STATIC_RECOMMENDATION = {
  'FW-MISSING': 'Attach a Firewall to the workload deployment with Deny or Drop rules that match Network Lists of known bad sources. A static-only workload does not need WAF, rate limiting or Bot Manager.',
}

// Default domains Azion gives every workload; they say nothing about what the workload serves.
const AZION_DEFAULT_DOMAIN = /\.(azion\.app|azionedge\.net|azioncdn\.net|azion\.net)$/i

/**
 * Guess whether a workload serves only static content. Users can override it. Every own domain has to look static: one
 * dynamic domain is enough to keep the WAF, rate limit and Bot Manager checks. The name decides only when the workload
 * has no domain of its own.
 */
export function looksStatic(name, domains = []) {
  const own = domains.map((d) => String(d || '').trim()).filter((d) => d && !AZION_DEFAULT_DOMAIN.test(d))
  if (own.length) return own.every((d) => STATIC_NAME.test(d))
  return STATIC_NAME.test(String(name || ''))
}

const BOT_MITIGATE = new Set(['deny', 'drop', 'redirect', 'custom_html', 'random_delay', 'hold_connection'])

function parseArgs(value) {
  if (value && typeof value === 'object' && !Array.isArray(value)) return value
  if (typeof value === 'string' && value.trim()) {
    try {
      const parsed = JSON.parse(value)
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {}
    } catch {
      return {}
    }
  }
  return {}
}

/**
 * Classifies a firewall function instance. vendor is azion (Azion Bot Manager, recognized by name or by the
 * action and threshold args), radware (Radware or ShieldSquare) or ''. effective is mitigate, allow or unknown for Azion;
 * the mode of Radware is not exposed by the Azion API.
 */
export function classifyBotInstance(instance, fnDetail) {
  const own = parseArgs(instance?.args ?? instance?.json_args)
  const args = { ...parseArgs(fnDetail?.default_args ?? fnDetail?.json_args), ...own }
  const names = `${instance?.name || ''} ${fnDetail?.name || ''}`
  let argsText = ''
  try {
    argsText = JSON.stringify(own)
  } catch {}
  const has = (k) => Object.prototype.hasOwnProperty.call(args, k)
  const radware = /radware|shield\s*-?\s*square/i.test(names) || /radware|shieldsquare/i.test(argsText)
  // A name with "Bot Manager" counts only with Bot Manager args (or none): companion functions such as a captcha share the name.
  const botArgs = has('action') || has('threshold') || Object.keys(args).length === 0
  const azion = !radware && ((/bot[\s_-]*manager/i.test(names) && botArgs) || (has('action') && has('threshold')))
  const out = { vendor: radware ? 'radware' : azion ? 'azion' : /bot/i.test(names) ? 'other' : '', action: '', effective: '', note: '' }
  if (out.vendor !== 'azion') return out
  const action = String(args.action ?? '').trim().toLowerCase()
  const threshold = args.threshold ?? args.threshold_score
  if (!action || action === 'allow') Object.assign(out, { action: 'allow', effective: 'allow', note: action ? 'action allow' : 'no action in the args, so the function uses allow' })
  else if (action === 'redirect' && typeof args.redirect_to !== 'string') Object.assign(out, { action, effective: 'allow', note: 'redirect without redirect_to, so the function uses allow' })
  else if (action === 'custom_html' && typeof args.custom_html !== 'string') Object.assign(out, { action, effective: 'allow', note: 'custom_html without the HTML, so the function uses allow' })
  else if (BOT_MITIGATE.has(action)) Object.assign(out, { action, effective: 'mitigate', note: `action ${action}` })
  else Object.assign(out, { action, effective: 'unknown', note: `action "${action}" not recognized` })
  if (out.effective === 'mitigate') {
    if (threshold === undefined || threshold === null || threshold === '' || !Number.isFinite(Number(threshold))) Object.assign(out, { effective: 'unknown', note: `${out.note}, no threshold in the args` })
    else out.note += `, threshold ${threshold}`
  }
  return out
}

const TERMINAL = /^(deny|drop)$|custom_response/

function isTerminal(rule) {
  return (rule.behaviors || []).some((b) => TERMINAL.test(b?.type || ''))
}

// Stricter than the WAF scope test: "exists" on a header or cookie narrows the rule, so it is not a block-all.
function matchesEverything(rule) {
  const groups = conditions(rule)
  const broad = (c) => (c?.operator === 'exists' ? URI_VARIABLES.test(c.variable || '') : isBroadCondition(c))
  return groups.length === 0 || groups.some((group) => group.every((c) => broad(c) || isStaticExclusion(c)))
}

/** Finds the first active rule that ends every request, and the active rules after it, which never run. */
export function ruleOrder(sorted) {
  const index = sorted.findIndex((r) => isTerminal(r) && matchesEverything(r))
  if (index < 0) return { blockAll: null, dead: [] }
  return { blockAll: sorted[index], dead: sorted.slice(index + 1) }
}

const URI_ONLY = /\$\{?(uri|request_uri|request|args|query_string)\}?/
const HOST_LIKE = /^[a-z0-9-]+(\.[a-z0-9-]+)*\.(com|net|org|io|app|dev|br|com\.br|net\.br|org\.br|gov\.br)$/i

/** Conditions that compare the URI or query with a host name, which never matches. */
export function oddConditions(rule, domains = []) {
  const own = new Set(domains.map((d) => String(d).toLowerCase()))
  return conditions(rule)
    .flat()
    .filter((c) => {
      if (!URI_ONLY.test(c?.variable || '') || !['is_equal', 'starts_with', 'is_not_equal'].includes(c?.operator)) return false
      const arg = String(c.argument ?? '').trim().toLowerCase().replace(/^https?:\/\//, '')
      return own.has(arg) || HOST_LIKE.test(arg)
    })
}

/** Severity of a certificate attached to a workload, following the Firewall Assessment rule. null means pass. */
export function certificateRisk(cert, now = Date.now()) {
  const validity = cert?.validity || cert?.valid_until || cert?.not_after || null
  const at = validity ? new Date(validity).getTime() : NaN
  const days = Number.isFinite(at) ? Math.floor((at - now) / 864e5) : null
  const status = String(cert?.status || '').toLowerCase()
  const managed = !!cert?.managed || /let'?s.?encrypt/i.test(`${cert?.issuer || ''} ${cert?.certificate_type || ''} ${cert?.authority || ''}`)
  if ((days !== null && days < 0) || /expired/.test(status)) return { severity: 'high', days, managed, title: 'Certificate expired' }
  if (days !== null && days <= CERT_WARN_DAYS) {
    const title = `Certificate expires in ${days} day${days === 1 ? '' : 's'}`
    if (managed) return { severity: 'low', days, managed, title: `${title} (automatic renewal)` }
    return { severity: days <= CERT_HIGH_DAYS ? 'high' : 'medium', days, managed, title }
  }
  if (/pending|challenge|fail/.test(status)) return { severity: 'medium', days, managed, title: `Certificate ${status}` }
  if (days !== null && days <= CERT_PLAN_DAYS && !managed) return { severity: 'low', days, managed, title: `Certificate expires in ${days} days` }
  return { severity: null, days, managed, title: '' }
}

/**
 * Grades the security headers of one response, A to D, by how many of the six graded headers are missing or weak.
 * A JSON answer is an API: browsers do not render it, so only HSTS and nosniff are graded (A, B or C).
 * A redirect has no content to render either, so only HSTS is graded (A or B).
 */
export function gradeHeaders(headers = {}, status = 200) {
  const h = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v ?? '')]))
  const csp = h['content-security-policy'] || ''
  const frameAncestors = /frame-ancestors/i.test(csp)
  const redirect = status >= 300 && status < 400
  const api = !redirect && /json/i.test(h['content-type'] || '')
  const all = [
    { header: 'Strict-Transport-Security', ok: /max-age=\d+/i.test(h['strict-transport-security'] || '') },
    { header: 'Content-Security-Policy', ok: !!csp && !/'unsafe-inline'|'unsafe-eval'|(^|[\s;])\*([\s;]|$)/i.test(csp) },
    { header: 'X-Frame-Options or frame-ancestors', ok: !!h['x-frame-options'] || frameAncestors },
    { header: 'X-Content-Type-Options', ok: /nosniff/i.test(h['x-content-type-options'] || '') },
    { header: 'Referrer-Policy', ok: !!h['referrer-policy'] },
    { header: 'Permissions-Policy', ok: !!h['permissions-policy'] },
  ]
  const scope = redirect ? ['Strict-Transport-Security'] : api ? ['Strict-Transport-Security', 'X-Content-Type-Options'] : null
  const checks = scope ? all.filter((c) => scope.includes(c.header)) : all
  const missing = checks.filter((c) => !c.ok).map((c) => c.header)
  const grade = scope ? ['A', 'B', 'C'][missing.length] : missing.length === 0 ? 'A' : missing.length <= 2 ? 'B' : missing.length <= 4 ? 'C' : 'D'
  const leaks = [h['x-powered-by'] && `X-Powered-By: ${h['x-powered-by']}`, h.server && /\d/.test(h.server) && !/^azion/i.test(h.server) && `Server: ${h.server}`].filter(Boolean)
  return { grade, missing, leaks, api, redirect }
}

function finding(id, resource, extra = {}) {
  const check = CHECKS[id]
  const status = extra.status || 'fail'
  return {
    key: `${id}|${resource.type}:${resource.id}${extra.suffix ? `:${extra.suffix}` : ''}`,
    id,
    control: check.control,
    severity: extra.severity || check.severity,
    status,
    title: extra.title || (status === 'pass' ? check.pass : check.title),
    detail: extra.detail || '',
    evidence: extra.evidence || [],
    recommendation: extra.recommendation || check.recommendation,
    resource,
    ...(extra.data ? { data: extra.data } : {}),
  }
}

const pass = (id, resource, extra = {}) => finding(id, resource, { ...extra, status: 'pass' })
const check = (failed, id, resource, extra = {}) => (failed ? finding(id, resource, extra) : pass(id, resource, extra.passExtra || {}))

/** Score is the severity-weighted share of evaluated checks that passed, so each fix moves it. */
export function summarize(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, pass: 0, inconclusive: 0, not_applicable: 0 }
  let passed = 0
  let evaluated = 0
  for (const f of findings) {
    if (f.status === 'inconclusive' || f.status === 'not_applicable') {
      counts[f.status]++
      continue
    }
    const weight = WEIGHTS[f.severity] || 0
    evaluated += weight
    if (f.status === 'pass') {
      counts.pass++
      passed += weight
    } else counts[f.severity]++
  }
  return { counts, score: evaluated ? Math.round((passed / evaluated) * 100) : 100 }
}

function brief(f) {
  return { status: f.status, severity: f.severity, title: f.title, resource: f.resource.name }
}

function directText(direct) {
  if (!direct) return 'not tested'
  if (direct.reachable) return direct.status ? `reachable (HTTP ${direct.status})` : `reachable (${direct.reason})`
  return `not reachable (${direct.reason || 'error'})`
}

function externalText(ext, enabled) {
  if (!enabled) return 'external probe disabled'
  if (!ext) return 'not tested'
  if (ext.error) return `failed: ${ext.error}`
  const nodes = ext.nodes || []
  const open = nodes.filter((n) => n.state === 'open').length
  const closed = nodes.filter((n) => n.state === 'closed').length
  if (open) return `reachable from ${open}/${nodes.length} nodes`
  if (nodes.length && closed === nodes.length) return `blocked on ${nodes.length}/${nodes.length} nodes`
  return 'did not finish'
}

/**
 * Creates a scanner that shares API lookups and origin probes across the workloads of one scan run.
 * scanWorkload(workload, emit) reports progress as { type: 'step', id, label, status, results?, error? } and { type: 'log', id, key, text }.
 */
export function createScanner({ external = true, isStatic = null, coverage = null } = {}) {
  const cache = new Map()
  const probes = new Map()

  const waf = (id) => memo(cache, `waf:${id}`, () => getOne(`/v4/workspace/wafs/${id}`))
  const wafExceptions = (id) => memo(cache, `wafexc:${id}`, () => getAllOptional(`/v4/workspace/wafs/${id}/exceptions`))
  const connector = (id) => memo(cache, `conn:${id}`, () => getOptional(`/v4/workspace/connectors/${id}`))
  const fn = (id) => memo(cache, `fn:${id}`, () => getOptional(`/v4/workspace/functions/${id}`))
  // API v4 has served certificates under both paths; the first that answers wins.
  const certificate = (id) =>
    memo(cache, `cert:${id}`, async () => (await getOptional(`/v4/workspace/tls/certificates/${id}`)) || (await getOptional(`/v4/digital_certificates/certificates/${id}`)))
  const v3Origins = (appId) => memo(cache, `v3org:${appId}`, () => getAllOptional(`/v3/edge_applications/${appId}/origins`))

  // Traffic coverage is read once per scan run for every workload; null when the user cannot read consumption data.
  const coverageOnce = () => memo(cache, 'coverage', async () => (typeof coverage === 'function' ? coverage().catch(() => null) : null))

  function probe(key, input, log) {
    if (probes.has(key)) log('Reusing the probe already run in this scan for another workload', 'reuse')
    else probes.set(key, runProbe(input, log).catch((error) => (probes.delete(key), Promise.reject(error))))
    return probes.get(key)
  }

  async function runProbe(input, log) {
    log(external ? 'Connecting from Azion and starting check-host.net TCP checks' : 'Connecting from Azion (external probe disabled)', 'start')
    const started = await startProbe({ ...input, external })
    const targets = started.targets || []
    if (started.skipped) log(`${started.skipped} Azion-hosted address skipped`, 'skipped')
    if (!targets.length) log('No probeable HTTP address', 'none')
    for (const t of targets) log(`${t.url} from Azion: ${directText(t.direct)}`, `direct:${t.url}`)
    for (const target of targets) {
      const key = `ext:${target.url}`
      if (!target.external?.requestId) {
        log(`${target.url} from check-host.net: ${externalText(target.external, external)}`, key)
        continue
      }
      const total = Object.keys(target.external.nodes || {}).length
      let result = null
      for (let i = 0; i < PROBE_POLLS; i++) {
        await sleep(PROBE_INTERVAL_MS)
        result = await probeResult(target.external.requestId).catch((error) => ({ error: error.message }))
        if (result.error || result.done) break
        const answered = (result.nodes || []).filter((n) => n.state !== 'pending').length
        log(`${target.url} from check-host.net: ${answered}/${total} nodes answered`, key)
      }
      target.external = { ...target.external, ...result }
      log(`${target.url} from check-host.net: ${externalText(target.external, external)}`, key)
    }
    return { ...started, targets }
  }

  function probeVerdict(resource, result) {
    const evidence = []
    let reachable = 0
    let blocked = 0
    for (const t of result.targets) {
      const nodes = t.external?.nodes || []
      const open = nodes.filter((n) => n.state === 'open').length
      const closed = nodes.filter((n) => n.state === 'closed').length
      evidence.push(`${t.url}: from Azion ${directText(t.direct)}, from check-host.net ${externalText(t.external, external)}`)
      if (open) reachable++
      else if (nodes.length && closed === nodes.length && t.direct?.reachable) blocked++
    }
    if (!result.targets.length) {
      return finding('ORG-REACH', resource, { status: 'inconclusive', title: 'Origin not probed', detail: 'No probeable HTTP address (Azion-hosted or storage origin).', evidence })
    }
    if (reachable) return finding('ORG-REACH', resource, { detail: `${reachable} of ${result.targets.length} origin endpoints accept connections from outside Azion.`, evidence })
    if (blocked === result.targets.length) return pass('ORG-REACH', resource, { detail: 'Reachable from Azion and blocked from public Internet nodes.', evidence })
    return finding('ORG-REACH', resource, {
      status: 'inconclusive',
      title: 'Origin probe inconclusive',
      detail: 'The origin did not answer from outside Azion, but the Azion-side test did not confirm it is up either. Check that the origin is online.',
      evidence,
    })
  }

  async function currentDeployment(workload) {
    const list = (await getAllOptional(`/v4/workspace/workloads/${workload.id}/deployments`)) || workload.deployments || []
    return list.find((d) => d.current && d.active !== false) || list.find((d) => d.active !== false) || list[0] || null
  }

  /** Runs every check on one workload and returns { findings, summary, links }. */
  async function scanWorkload(workload, emit = () => {}) {
    const findings = []
    const wlRes = { type: 'workload', id: workload.id, name: workload.name }
    let seq = 0

    async function step(label, run) {
      const id = ++seq
      const before = findings.length
      emit({ type: 'step', id, label, status: 'running' })
      const log = (text, key) => emit({ type: 'log', id, key: key || `${Date.now()}:${Math.random()}`, text })
      try {
        const out = await run(log)
        emit({ type: 'step', id, label, status: 'done', results: findings.slice(before).map(brief) })
        return out
      } catch (error) {
        emit({ type: 'step', id, label, status: 'error', error: error.message })
        if (error.sessionExpired) throw error
        findings.push(finding('SCAN-ERROR', { type: 'step', id: label, name: label }, { status: 'inconclusive', title: `${label} could not run`, detail: error.message }))
        return undefined
      }
    }

    const detail =
      (await step('Workload settings', async (log) => {
        const d = (await getOptional(`/v4/workspace/workloads/${workload.id}`)) || workload
        const minimum = d.tls?.minimum_version
        log(`Minimum TLS: ${minimum || 'not reported'} · HTTP ports: ${(d.protocols?.http?.http_ports || []).join(', ') || 'none'}`)
        if (minimum) findings.push(check(['tls_1_0', 'tls_1_1'].includes(minimum), 'TLS-MIN', wlRes, { detail: `Minimum version: ${minimum}.` }))
        if (workloadDomains(d).length && typeof d.workload_domain_allow_access === 'boolean') {
          findings.push(check(d.workload_domain_allow_access, 'WL-DOMAIN', wlRes, { detail: d.workload_domain ? `Default domain: ${d.workload_domain}.` : '' }))
        }
        return d
      })) || workload
    const domains = workloadDomains(detail)
    const staticOnly = typeof isStatic === 'function' ? !!isStatic(workload, domains) : false

    await step('Certificate', async (log) => {
      const raw = detail.tls?.certificate
      const certId = idOf(raw)
      if (certId == null || certId === '' || certId === 0) return log('Azion default certificate, renewed by Azion')
      if (!/^\d+$/.test(String(certId))) return log(`Certificate: ${certId}, managed by Azion`)
      const cert = await certificate(certId)
      const certRes = { type: 'certificate', id: certId, name: cert?.name || `Certificate #${certId}` }
      if (!cert) {
        log(`Certificate #${certId} could not be read`)
        return findings.push(finding('TLS-CERT-EXP', certRes, { status: 'inconclusive', title: 'Certificate validity not checked', detail: 'The signed-in user cannot read this certificate.' }))
      }
      const risk = certificateRisk(cert)
      const validity = cert.validity || cert.valid_until || cert.not_after
      log(`${certRes.name}: valid until ${validity ? String(validity).slice(0, 10) : 'not reported'}${risk.managed ? ' · renewed automatically' : ''}`)
      if (risk.days === null && !risk.severity) {
        return findings.push(finding('TLS-CERT-EXP', certRes, { status: 'inconclusive', title: 'Certificate validity not reported', detail: 'The API did not return the expiry date.' }))
      }
      const detailText = `Valid until ${String(validity || '-').slice(0, 10)}${risk.days !== null ? ` (${risk.days} days)` : ''}. Used by this workload${domains.length ? ` (${domains.slice(0, 3).join(', ')}${domains.length > 3 ? '…' : ''})` : ''}.`
      const data = { days: risk.days, managed: risk.managed, validity: validity || null, domains }
      findings.push(risk.severity ? finding('TLS-CERT-EXP', certRes, { severity: risk.severity, title: risk.title, detail: detailText, data }) : pass('TLS-CERT-EXP', certRes, { detail: detailText, data }))
    })

    const { appId = null, fwId = null } =
      (await step('Deployment', async (log) => {
        const deployment = await currentDeployment(detail)
        const attrs = deployment?.strategy?.attributes || {}
        const links = { appId: idOf(attrs.application), fwId: idOf(attrs.firewall) }
        log(`Application: ${links.appId ?? 'none'} · Firewall: ${links.fwId ?? 'none'}`)
        if (links.fwId == null) {
          findings.push(finding('FW-MISSING', wlRes))
          for (const id of ['WAF-NONE', 'BOT-NONE', 'FW-RATE']) findings.push(finding(id, wlRes, { detail: 'The workload has no firewall.' }))
        } else findings.push(pass('FW-MISSING', wlRes))
        return links
      })) || {}

    // Debug is reported once per workload, naming every resource that has it on.
    const debugOn = []
    let fwActive
    if (fwId != null) {
      const fwRes = { type: 'firewall', id: fwId, name: `Firewall #${fwId}` }

      await step('Firewall modules', async (log) => {
        const fw = await getOne(`/v4/workspace/firewalls/${fwId}`)
        fwActive = fw?.active
        fwRes.name = fw?.name || fwRes.name
        const modules = fw?.modules || {}
        const onOff = (v) => (v === false ? 'off' : 'on')
        log(`${fwRes.name}: firewall ${onOff(fw?.active)} · WAF module ${onOff(modules.waf?.enabled)} · Network Protection ${onOff(modules.network_protection?.enabled)}`)
        findings.push(check(fw?.active === false, 'FW-INACTIVE', fwRes))
        findings.push(check(modules.network_protection?.enabled === false, 'FW-NETPROT', fwRes))
        if (typeof modules.ddos_protection?.enabled === 'boolean') findings.push(check(!modules.ddos_protection.enabled, 'FW-DDOS', fwRes))
        if (fw?.debug === true) debugOn.push(`Firewall "${fwRes.name}"`)
        findings.push(check(modules.waf?.enabled === false, 'WAF-MODULE', fwRes))
      })

      const rules =
        (await step('Firewall rules', async (log) => {
          const all = await getAll(`/v4/workspace/firewalls/${fwId}/request_rules`)
          const list = activeRules(all)
          const wafRules = behaviorsOf(list, 'set_waf', 'set_waf_ruleset')
          const inactiveWaf = behaviorsOf(all.filter((r) => r.active === false), 'set_waf', 'set_waf_ruleset')
          log(`${list.length} active rules · ${wafRules.length} apply a WAF · ${behaviorsOf(list, 'set_rate_limit').length} rate limit`)
          if (fwActive !== false) findings.push(check(list.length === 0, 'FW-NORULES', fwRes, { detail: all.length ? `${all.length} rules, all inactive.` : 'No rules.' }))
          findings.push(check(wafRules.length === 0, 'WAF-NONE', fwRes))
          for (const { rule, behavior } of wafRules) {
            const mode = behavior.attributes?.mode || 'unknown'
            const ruleRes = { type: 'firewall_rule', id: `${fwId}/${rule.id}`, name: rule.name || `Rule #${rule.id}` }
            findings.push(check(mode !== 'blocking', 'WAF-MODE', ruleRes, { title: `WAF in ${mode} mode`, detail: `Rule "${ruleRes.name}" applies WAF #${behavior.attributes?.waf_id} in ${mode} mode.` }))
          }
          if (wafRules.length) {
            const scope = wafRules.map(({ rule }) => describeCriteria(rule) || 'always').join(' | ')
            const unreviewed = nonStaticExclusions(wafRules.map(({ rule }) => rule))
            const review = unreviewed.length ? ` Excluded extensions that are not static files: ${unreviewed.map((e) => `.${e}`).join(', ')}.` : ''
            findings.push(
              check(!wafRules.some(({ rule }) => isCatchAll(rule)), 'WAF-SCOPE', fwRes, {
                detail: `WAF runs only when: ${scope}.${review}`,
                passExtra: { detail: `WAF runs when: ${scope}.` },
              }),
            )
          }
          if (inactiveWaf.length || wafRules.length) {
            const names = inactiveWaf.map(({ rule }) => `"${rule.name || `Rule #${rule.id}`}"`)
            findings.push(check(inactiveWaf.length > 0, 'WAF-OFF', fwRes, { detail: `Inactive rule${names.length === 1 ? '' : 's'} applying a WAF: ${names.join(', ')}.` }))
          }
          findings.push(check(behaviorsOf(list, 'set_rate_limit').length === 0, 'FW-RATE', fwRes))
          // A static-only workload relies on blocking at the edge, so blocking by network list weighs more there.
          findings.push(
            check(!list.some((r) => usesNetworkList(r) && (r.behaviors || []).some((b) => ['deny', 'drop'].includes(b?.type))), 'FW-NETLIST', fwRes, staticOnly ? { severity: 'medium' } : {}),
          )

          const { blockAll, dead } = ruleOrder(list)
          if (list.length) {
            findings.push(
              check(!!blockAll, 'FW-ORDER-ALL', fwRes, {
                detail: blockAll ? `Rule "${blockAll.name || `Rule #${blockAll.id}`}" (${(blockAll.behaviors || []).map((b) => b.type).join(', ')}) ${describeCriteria(blockAll) ? `runs when ${describeCriteria(blockAll)}` : 'has no criteria'}.` : '',
              }),
            )
          }
          if (dead.length) {
            const names = dead.slice(0, 5).map((r) => `"${r.name || `Rule #${r.id}`}"`).join(', ')
            findings.push(finding('FW-ORDER-DEAD', fwRes, { title: `${dead.length} active rule${dead.length === 1 ? '' : 's'} never run`, detail: `After "${blockAll.name || `Rule #${blockAll.id}`}": ${names}${dead.length > 5 ? '…' : ''}.` }))
          }
          const odd = list.map((rule) => ({ rule, conds: oddConditions(rule, domains) })).filter((x) => x.conds.length)
          for (const { rule, conds } of odd) {
            const ruleRes = { type: 'firewall_rule', id: `${fwId}/${rule.id}`, name: rule.name || `Rule #${rule.id}` }
            findings.push(finding('FW-COND', ruleRes, { detail: `Rule "${ruleRes.name}" compares ${conds.map((c) => `${c.variable} ${c.operator} "${c.argument}"`).join(' and ')}. A URI never equals a host name.` }))
          }
          if (list.length && !odd.length) findings.push(pass('FW-COND', fwRes))
          if (blockAll || dead.length) log(`Rule order: "${blockAll.name || blockAll.id}" blocks every request${dead.length ? `, ${dead.length} rules after it never run` : ''}`)
          return list
        })) || []

      const wafIds = [...new Set(behaviorsOf(rules, 'set_waf', 'set_waf_ruleset').map(({ behavior }) => behavior.attributes?.waf_id).filter((id) => id != null))]
      for (const wid of wafIds) {
        await step(`WAF #${wid} thresholds and exceptions`, async (log) => {
          const detail = await waf(wid)
          const wafRes = { type: 'waf', id: wid, name: detail?.name || `WAF #${wid}` }
          const thresholds = detail?.engine_settings?.attributes?.thresholds || []
          const lowest = thresholds.filter((t) => t.sensitivity === 'lowest').map((t) => t.threat)
          log(`${wafRes.name}: ${thresholds.length} threat families configured, ${lowest.length} at lowest sensitivity`)
          findings.push(check(lowest.length > 0, 'WAF-SENS', wafRes, { detail: `Lowest sensitivity: ${lowest.join(', ')}.` }))
          const exceptions = await wafExceptions(wid)
          if (exceptions == null) return log('Exceptions not available for this WAF')
          const active = exceptions.filter((e) => e.active !== false)
          const broad = active.filter(isBroadException)
          log(`${active.length} active exceptions, ${broad.length} broad`)
          findings.push(
            check(active.length >= EXCEPTIONS_MEDIUM, 'WAF-EXC-COUNT', wafRes, {
              severity: active.length >= EXCEPTIONS_HIGH ? 'high' : 'medium',
              title: `${active.length} active WAF exceptions`,
              detail: `Thresholds: ${EXCEPTIONS_MEDIUM} or more is medium, ${EXCEPTIONS_HIGH} or more is high.`,
              passExtra: { detail: `${active.length} active exceptions.` },
            }),
          )
          for (const e of broad) {
            findings.push(
              finding('WAF-EXC-BROAD', wafRes, {
                suffix: e.id,
                detail: `Exception "${e.name || e.id}" covers ${Number(e.rule_id) === 0 ? 'every WAF rule' : `rule ${e.rule_id}`} ${e.path ? `on ${e.path}` : 'on every path'} without field conditions.`,
              }),
            )
          }
          if (!broad.length) findings.push(pass('WAF-EXC-BROAD', wafRes))
        })
      }

      await step('Bot Manager', async (log) => {
        const instances = (await getAllOptional(`/v4/workspace/firewalls/${fwId}/functions`)) || []
        const executed = new Set(behaviorsOf(rules, 'run_function').map(({ behavior }) => String(behavior.attributes?.value)))
        const botInstances = []
        for (const inst of instances) {
          const fnId = idOf(inst.function)
          const fnDetail = fnId != null ? await fn(fnId).catch(() => null) : null
          const kind = classifyBotInstance(inst, fnDetail)
          if (kind.vendor) botInstances.push({ ...inst, kind })
        }
        const running = botInstances.filter((inst) => inst.active !== false && executed.has(String(inst.id)))
        log(`${instances.length} function instances on the firewall · ${botInstances.length} related to Bot Manager · ${running.length} run by an active rule`)
        let botDetail = 'No function instance related to Bot Manager on the firewall.'
        if (botInstances.length && !running.length) botDetail = `Bot Manager instance "${botInstances[0].name}" exists but no active rule runs it.`
        findings.push(check(running.length === 0, 'BOT-NONE', fwRes, { detail: botDetail, passExtra: { detail: `Running instance: ${running[0]?.name}.` } }))
        if (!running.length) return

        const best = running.find((i) => i.kind.effective === 'mitigate') || running.find((i) => i.kind.vendor === 'azion') || running[0]
        const instRes = { type: 'function_instance', id: `${fwId}/${best.id}`, name: best.name || `Instance #${best.id}` }
        for (const inst of running) log(`"${inst.name}": ${inst.kind.vendor === 'radware' ? 'Radware Bot Manager, mode not exposed by the Azion API' : inst.kind.note || 'mode not identified'}`)
        if (best.kind.vendor === 'azion' && best.kind.effective === 'mitigate') findings.push(pass('BOT-MODE', instRes, { detail: `"${instRes.name}": ${best.kind.note}.` }))
        else if (best.kind.vendor === 'azion' && best.kind.effective === 'allow') findings.push(finding('BOT-MODE', instRes, { detail: `"${instRes.name}": ${best.kind.note}. Bots are scored and logged, not blocked.` }))
        else if (best.kind.vendor === 'radware') {
          findings.push(finding('BOT-MODE', instRes, { status: 'inconclusive', title: 'Radware Bot Manager mode not confirmed', detail: 'The Azion API shows that the rule runs the Radware function, not whether it is in blocking or monitor mode. Confirm blocking in the Radware portal.' }))
        } else {
          findings.push(finding('BOT-MODE', instRes, { status: 'inconclusive', title: 'Bot Manager mode not confirmed', detail: `"${instRes.name}": ${best.kind.note || 'the instance args do not show the action'}. Check the JSON Args of the instance.` }))
        }
      })
    }

    if (typeof coverage === 'function') {
      await step('Traffic coverage', async (log) => {
        const cov = await coverageOnce()
        if (!cov) return log('Consumption data not available for this user, so traffic coverage was not checked')
        const row = cov.byWorkload.get(String(workload.id))
        const days = cov.days || 30
        if (!row || row.requests < MIN_TRAFFIC) return log(`${row ? row.requests.toLocaleString('en-US') : 'No'} requests in the last ${days} days, below ${MIN_TRAFFIC.toLocaleString('en-US')}: not evaluated`)
        const pct = percent
        const total = row.requests.toLocaleString('en-US')
        log(`Last ${days} days: ${total} requests · ${pct(row.firewallShare)} with the Firewall · ${pct(row.wafShare)} inspected by the WAF`)
        const data = { requests: row.requests, firewall: row.firewall, waf: row.waf, days }
        const missing = findings.find((f) => f.id === 'FW-MISSING' && f.status === 'fail')
        if (missing) missing.detail = `${missing.detail ? `${missing.detail} ` : ''}${total} requests in the last ${days} days ran without a Firewall.`
        else {
          const without = row.requests - row.firewall
          findings.push(
            row.firewallShare < FW_TRAFFIC_MIN
              ? finding('FW-TRAFFIC', wlRes, { title: `${pct(1 - row.firewallShare)} of the traffic ran without the Firewall`, detail: `${without.toLocaleString('en-US')} of ${total} requests in the last ${days} days.`, data })
              : pass('FW-TRAFFIC', wlRes, { detail: `${pct(row.firewallShare)} of ${total} requests in the last ${days} days.`, data }),
          )
        }
        const noWaf = findings.some((f) => f.id === 'WAF-NONE' && f.status === 'fail')
        if (!noWaf) {
          const share = row.wafShare
          const detail = `The WAF inspected ${row.waf.toLocaleString('en-US')} of ${total} requests (${pct(share)}) in the last ${days} days.`
          if (share === 0) findings.push(finding('WAF-COVERAGE', wlRes, { title: 'The WAF inspected no traffic', detail: `${detail} A WAF rule exists but no request reached it.`, data }))
          else if (share < WAF_COVERAGE_MIN) findings.push(finding('WAF-COVERAGE', wlRes, { severity: 'medium', title: `The WAF inspected only ${pct(share)} of the traffic`, detail, data }))
          else findings.push(pass('WAF-COVERAGE', wlRes, { detail, data }))
        }
      })
    }

    if (appId != null) {
      const appRules =
        (await step('Application rules', async (log) => {
          const app = await getOptional(`/v4/workspace/applications/${appId}`)
          const appRes = { type: 'application', id: appId, name: app?.name || `Application #${appId}` }
          if (app?.debug === true) debugOn.push(`Application "${appRes.name}"`)
          const list = activeRules((await getAllOptional(`/v4/workspace/applications/${appId}/request_rules`)) || [])
          const redirects = behaviorsOf(list, 'redirect_http_to_https').length > 0
          log(`${appRes.name}: ${list.length} active request rules · redirect to HTTPS ${redirects ? 'present' : 'absent'}`)
          const httpPorts = detail.protocols?.http?.http_ports
          if (httpPorts?.length) findings.push(check(!redirects, 'TLS-REDIRECT', wlRes, { detail: `HTTP ports: ${httpPorts.join(', ')}.` }))
          else if (Array.isArray(httpPorts)) findings.push(pass('TLS-REDIRECT', wlRes, { title: 'Only HTTPS ports enabled' }))
          return list
        })) || []

      const connectorIds = [...new Set(behaviorsOf(appRules, 'set_connector').map(({ behavior }) => idOf(behavior.attributes?.value)).filter((v) => v != null))]
      for (const cid of connectorIds) {
        const c = await step(`Connector #${cid} settings`, async (log) => {
          const data = await connector(cid)
          if (!data) return log('Connector not found'), null
          const attrs = data.attributes || {}
          const res = { type: 'connector', id: cid, name: data.name || `Connector #${cid}` }
          if (data.type === 'storage') return log(`${res.name}: storage connector, served by Azion`), null
          const shield = attrs.modules?.origin_shield
          const policy = attrs.connection_options?.transport_policy
          log(`${res.name} (${data.type}): ${(attrs.addresses || []).map((a) => a.address).join(', ') || 'no address'} · Origin Shield ${shield?.enabled ? 'on' : 'off'} · transport ${policy || 'not set'}`)
          findings.push(check(!shield?.enabled, 'ORG-SHIELD', res))
          if (shield?.enabled) findings.push(check(!shield.config?.origin_ip_acl?.enabled, 'ORG-ACL', res))
          findings.push(check(policy !== 'force_https', 'ORG-HTTP', res, { detail: `Transport policy: ${policy || 'not set'}.` }))
          return res
        })
        if (c) await step(`Origin probe: ${c.name}`, async (log) => findings.push(probeVerdict(c, await probe(`c:${cid}`, { kind: 'connector', id: cid }, log))))
      }

      const legacyOrigins = !connectorIds.length || behaviorsOf(appRules, 'set_origin').length > 0
      const origins = !legacyOrigins
        ? []
        : (await step('Origins (API v3)', async (log) => {
          const list = await v3Origins(appId)
          if (list == null) return log('Origins API v3 not available for this account'), []
          const probeable = list.filter((o) => ['single_origin', 'load_balancer'].includes(o.origin_type || 'single_origin'))
          log(list.length ? `${list.length} origins · ${probeable.length} HTTP origins to probe` : 'No v3 origins for this application')
          return probeable
        })) || []
      for (const origin of origins) {
        const res = { type: 'origin', id: `${appId}/${origin.origin_key || origin.origin_id}`, name: origin.name || `Origin #${origin.origin_id}` }
        await step(`Origin probe: ${res.name}`, async (log) => {
          log(`${(origin.addresses || []).map((a) => a.address).join(', ')} · protocol policy ${origin.origin_protocol_policy || 'preserve'}`)
          findings.push(check(origin.origin_protocol_policy !== 'https', 'ORG-HTTP', res, { detail: `Origin protocol policy: ${origin.origin_protocol_policy || 'preserve'}.` }))
          findings.push(probeVerdict(res, await probe(`o:${appId}:${origin.origin_key}`, { kind: 'origin', applicationId: appId, originKey: origin.origin_key }, log)))
        })
      }
    }

    findings.push(check(debugOn.length > 0, 'GOV-DEBUG', wlRes, { detail: debugOn.length ? `Debug on: ${debugOn.join(', ')}.` : '' }))

    if (domains.length) {
      await step('Domains: DNS, certificate and headers', async (log) => {
        log(external ? 'Requesting each domain from Azion and resolving it through dns.google' : 'Requesting each domain from Azion (DNS check off with the external probe)')
        const result = await siteCheck({ workloadId: workload.id, dns: external })
        if (result.skipped) log(`${result.skipped} more domains not checked (limit 10 per workload)`)
        for (const d of result.domains || []) {
          const res = { type: 'domain', id: d.host, name: d.host }
          const http = d.http || {}
          const dns = d.dns
          log(`${d.host}: ${http.status ? `HTTP ${http.status}` : http.reason || 'no answer'}${dns ? ` · DNS ${dns.state}${dns.target ? ` (${dns.target})` : ''}` : ''}`)

          if (dns) {
            if (dns.state === 'azion') findings.push(pass('DNS-AZION', res, { detail: `Resolves through ${dns.target}.`, data: dns }))
            else if (dns.state === 'other' || dns.state === 'private') findings.push(finding('DNS-AZION', res, { detail: `Resolves to ${dns.target}${dns.state === 'private' ? ', a private address' : ''}, not to Azion.`, data: dns }))
            else if (dns.state === 'nx' || dns.state === 'none') findings.push(finding('DNS-AZION', res, { severity: 'low', title: 'Domain does not resolve', detail: 'The domain is on the workload but has no DNS record. Remove it or point it to Azion.', data: dns }))
            else findings.push(finding('DNS-AZION', res, { status: 'inconclusive', title: 'DNS pointing not confirmed', detail: dns.state === 'a' ? `Only A records (${dns.target}). An Azion ANAME or ALIAS also answers this way, so it cannot be confirmed.` : `DNS query failed: ${dns.error || 'no answer'}.`, data: dns }))
          }

          if (http.tls) findings.push(finding('TLS-CERT-HOST', res, { detail: `HTTPS request from Azion failed: ${http.reason}.` }))
          else if (http.status) findings.push(pass('TLS-CERT-HOST', res))
          else {
            const unresolved = /does not resolve/.test(http.reason || '')
            const why = unresolved ? 'The domain has no DNS record, so there is no certificate to check.' : 'A Firewall rule that drops Azion addresses gives the same result.'
            findings.push(finding('TLS-CERT-HOST', res, { status: 'inconclusive', title: unresolved ? 'Domain does not resolve' : 'Domain did not answer', detail: `HTTPS request from Azion: ${http.reason || 'no answer'}. ${why}` }))
          }

          if (http.status >= 200 && http.status < 400) {
            const g = gradeHeaders(http.headers, http.status)
            const to = http.headers?.location ? ` to ${http.headers.location}` : ''
            const scale = g.redirect ? ` (redirect${to}: only HSTS graded)` : g.api ? ' (JSON API: only HSTS and nosniff graded)' : ''
            const gradeDetail = g.missing.length ? `Grade ${g.grade}${scale}. Missing or weak: ${g.missing.join(', ')}.` : `Grade A${scale}.`
            const data = { grade: g.grade, missing: g.missing, scope: g.redirect ? 'redirect' : g.api ? 'api' : 'page' }
            findings.push(g.grade === 'A' ? pass('HDR-GRADE', res, { detail: gradeDetail, data }) : finding('HDR-GRADE', res, { severity: g.grade === 'B' ? 'low' : 'medium', title: `Security headers grade ${g.grade}`, detail: gradeDetail, data }))
            findings.push(check(g.leaks.length > 0, 'HDR-LEAK', res, { detail: g.leaks.join(' · ') }))
          } else if (http.status) {
            findings.push(finding('HDR-GRADE', res, { status: 'inconclusive', title: 'Security headers not graded', detail: `The home page answered HTTP ${http.status}, so the headers may come from an error or block page.` }))
          }
        }
      })
    }

    if (staticOnly) {
      for (const f of findings) {
        if (STATIC_RECOMMENDATION[f.id]) f.recommendation = STATIC_RECOMMENDATION[f.id]
        if (!STATIC_NOT_APPLICABLE.has(f.id)) continue
        f.status = 'not_applicable'
        f.severity = CHECKS[f.id].severity
        f.title = `${CHECKS[f.id].title} (not applicable to static content)`
        f.detail = 'Marked as a static-only workload: there is no user input for a WAF, rate limit or Bot Manager to protect, so they are not recommended. Blocking by network list counts more instead.'
      }
    }

    return { findings, summary: summarize(findings), links: { applicationId: appId, firewallId: fwId, domains }, static: staticOnly }
  }

  return { scanWorkload }
}
