import { test, describe, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { createScanner, classifyBotInstance, ruleOrder, oddConditions, certificateRisk, gradeHeaders, looksStatic, summarize, contractNotice } from '../public/checks.js'

const DAY = 864e5
const NOW = Date.parse('2026-12-15T12:00:00Z')

describe('certificateRisk follows the Firewall Assessment rule', () => {
  const cert = (days, extra = {}) => ({ validity: new Date(NOW + days * DAY).toISOString(), ...extra })
  test('expired is high', () => assert.equal(certificateRisk(cert(-1), NOW).severity, 'high'))
  test('15 days or less is high', () => assert.equal(certificateRisk(cert(10), NOW).severity, 'high'))
  test('16 to 30 days is medium', () => assert.equal(certificateRisk(cert(20), NOW).severity, 'medium'))
  test('renewed automatically within 30 days is low', () => assert.equal(certificateRisk(cert(10, { managed: true }), NOW).severity, 'low'))
  test("Let's Encrypt issuer counts as automatic renewal", () => assert.equal(certificateRisk(cert(10, { issuer: "Let's Encrypt R3" }), NOW).severity, 'low'))
  test('31 to 60 days is low, unless renewed automatically', () => {
    assert.equal(certificateRisk(cert(45), NOW).severity, 'low')
    assert.equal(certificateRisk(cert(45, { managed: true }), NOW).severity, null)
  })
  test('pending issuance is medium', () => assert.equal(certificateRisk(cert(200, { status: 'pending' }), NOW).severity, 'medium'))
  test('more than 60 days passes', () => assert.equal(certificateRisk(cert(90), NOW).severity, null))
})

describe('classifyBotInstance reads the mode from the JSON args', () => {
  const bm = { name: 'Azion Bot Manager', default_args: { threshold: 5 } }
  test('allow only observes', () => assert.equal(classifyBotInstance({ name: 'x', args: { action: 'allow' } }, bm).effective, 'allow'))
  test('no action falls back to allow', () => assert.equal(classifyBotInstance({ name: 'x', args: {} }, bm).effective, 'allow'))
  test('deny with a threshold mitigates, default args included', () => assert.equal(classifyBotInstance({ name: 'x', args: { action: 'deny' } }, bm).effective, 'mitigate'))
  test('redirect without redirect_to behaves as allow', () => assert.equal(classifyBotInstance({ name: 'x', args: { action: 'redirect' } }, bm).effective, 'allow'))
  test('mitigation without a threshold is not confirmed', () => assert.equal(classifyBotInstance({ name: 'x', args: { action: 'drop' } }, { name: 'Bot Manager' }).effective, 'unknown'))
  test('renamed instance is still found by action and threshold', () => {
    const kind = classifyBotInstance({ name: 'edge-protect', args: JSON.stringify({ action: 'deny', threshold: 7 }) }, { name: 'my-function' })
    assert.equal(kind.vendor, 'azion')
    assert.equal(kind.effective, 'mitigate')
  })
  test('Radware is recognized and its mode left open', () => {
    const kind = classifyBotInstance({ name: 'ShieldSquare connector', args: {} }, { name: 'Bot' })
    assert.equal(kind.vendor, 'radware')
    assert.equal(kind.effective, '')
  })
  test('a captcha companion named after Bot Manager is not Bot Manager', () => {
    const kind = classifyBotInstance({ name: '[INI-1222] Bot Manager Advanced Test - Altcha Instance', args: { cookie_max_age: 300, cookie_secret: 'x' } }, { name: 'ALTCHA' })
    assert.notEqual(kind.vendor, 'azion')
  })
  test('Bot Manager with empty args uses the default allow', () => assert.equal(classifyBotInstance({ name: 'Bot Manager', args: {} }, { name: 'Bot Manager' }).effective, 'allow'))
  test('unrelated functions are ignored', () => assert.equal(classifyBotInstance({ name: 'geo', args: { country: 'BR' } }, { name: 'geo-redirect' }).vendor, ''))
})

describe('rule order and conditions', () => {
  const rule = (id, behaviors, criteria = []) => ({ id, name: `r${id}`, active: true, behaviors: behaviors.map((type) => ({ type })), criteria })
  test('a deny without criteria blocks everything and hides the rules after it', () => {
    const { blockAll, dead } = ruleOrder([rule(1, ['set_rate_limit']), rule(2, ['deny']), rule(3, ['set_waf'])])
    assert.equal(blockAll.id, 2)
    assert.deepEqual(dead.map((r) => r.id), [3])
  })
  test('a deny limited to a network list is not a block-all', () => {
    const scoped = rule(1, ['deny'], [[{ variable: '${network}', operator: 'is_in_list', argument: '12' }]])
    assert.equal(ruleOrder([scoped]).blockAll, null)
  })
  test('a deny on every path except static files still blocks the application', () => {
    const r = rule(1, ['drop'], [[{ variable: '${uri}', operator: 'does_not_match', argument: '\\.(png|css|js)$' }]])
    assert.equal(ruleOrder([r]).blockAll.id, 1)
  })
  test('a deny when a cookie exists is not a block-all', () => {
    const r = rule(1, ['deny'], [[{ variable: '${cookie_debug}', operator: 'exists' }]])
    assert.equal(ruleOrder([r]).blockAll, null)
  })
  test('URI compared with a host name is flagged', () => {
    const r = rule(1, ['deny'], [[{ variable: '${uri}', operator: 'is_equal', argument: 'shop.example.com' }]])
    assert.equal(oddConditions(r, ['shop.example.com']).length, 1)
  })
  test('URI compared with a file name is not flagged', () => {
    const r = rule(1, ['deny'], [[{ variable: '${uri}', operator: 'is_equal', argument: '/wp-login.php' }]])
    assert.equal(oddConditions(r, []).length, 0)
  })
})

describe('gradeHeaders uses the six-header scale', () => {
  const all = {
    'strict-transport-security': 'max-age=31536000',
    'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin',
    'permissions-policy': 'camera=()',
  }
  test('all present is A', () => assert.equal(gradeHeaders(all).grade, 'A'))
  test('unsafe-inline weakens the CSP, frame-ancestors still counts', () => {
    const g = gradeHeaders({ ...all, 'content-security-policy': "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'" })
    assert.deepEqual(g.missing, ['Content-Security-Policy'])
    assert.equal(g.grade, 'B')
  })
  test('nothing is D', () => assert.equal(gradeHeaders({}).grade, 'D'))
  test('a redirect is graded only on HSTS', () => {
    assert.equal(gradeHeaders({ 'content-type': 'text/html' }, 301).grade, 'B')
    assert.equal(gradeHeaders({ 'strict-transport-security': 'max-age=31536000' }, 302).grade, 'A')
  })
  test('a JSON API is graded only on HSTS and nosniff', () => {
    assert.equal(gradeHeaders({ 'content-type': 'application/json', 'strict-transport-security': 'max-age=1', 'x-content-type-options': 'nosniff' }).grade, 'A')
    assert.equal(gradeHeaders({ 'content-type': 'application/json; charset=utf-8' }).grade, 'C')
  })
  test('versioned Server and X-Powered-By leak, Azion Server does not', () => {
    assert.equal(gradeHeaders({ server: 'Apache/2.4.49', 'x-powered-by': 'PHP/8.1' }).leaks.length, 2)
    assert.equal(gradeHeaders({ server: 'Azion IMS' }).leaks.length, 0)
    assert.equal(gradeHeaders({ server: 'nginx' }).leaks.length, 0)
  })
})

test('looksStatic recognizes asset workloads by name or domain', () => {
  assert.equal(looksStatic('static-site'), true)
  assert.equal(looksStatic('shop', ['img.example.com']), true)
  assert.equal(looksStatic('loja', ['www.example.com']), false)
  assert.equal(looksStatic('statistics'), false)
})

test('looksStatic needs every own domain to look static; the name decides only without own domains', () => {
  assert.equal(looksStatic('loja-prod', ['www.loja.com.br', 'api.loja.com.br', 'cdn.loja.com.br']), false)
  assert.equal(looksStatic('api-files', ['api.loja.com.br']), false)
  assert.equal(looksStatic('site', ['cdn.loja.com.br', 'img.loja.com.br']), true)
  assert.equal(looksStatic('static-site', ['abc123.map.azionedge.net']), true)
  assert.equal(looksStatic('loja', ['cdn.loja.com.br', 'xyz.azion.app']), true)
  assert.equal(looksStatic('assets', []), true)
})

test('checks that add consumption carry a contract notice, others do not', () => {
  assert.match(contractNotice('WAF-MODE'), /contract.*WAF.*reservation/)
  assert.match(contractNotice('BOT-NONE'), /Bot Manager and Functions/)
  assert.match(contractNotice('ORG-SHIELD'), /Origin Shield/)
  assert.equal(contractNotice('TLS-MIN'), null)
  assert.equal(contractNotice('HDR-GRADE'), null)
  assert.match(contractNotice('WAF-COVERAGE'), /WAF/)
  assert.match(contractNotice('FW-TRAFFIC'), /Firewall/)
})

test('not applicable checks are left out of the score', () => {
  const f = (status, severity) => ({ status, severity })
  const { score, counts } = summarize([f('pass', 'high'), f('not_applicable', 'critical'), f('fail', 'low')])
  assert.equal(counts.not_applicable, 1)
  assert.equal(score, Math.round((10 / 12) * 100))
})

// ---------- Full scan against fake upstreams ----------

const WORKLOAD = { id: 10, name: 'shop', domains: ['shop.example.com', 'www.example.com'], tls: { certificate: 77, minimum_version: 'tls_1_2' }, protocols: { http: { http_ports: [] } } }

function fakeApi({ siteCheck } = {}) {
  const rules = [
    { id: 1, name: 'Bot Manager', order: 1, active: true, criteria: [], behaviors: [{ type: 'run_function', attributes: { value: 501 } }] },
    { id: 2, name: 'WAF', order: 2, active: true, criteria: [], behaviors: [{ type: 'set_waf', attributes: { waf_id: 9, mode: 'blocking' } }] },
    { id: 3, name: 'Block host', order: 3, active: true, criteria: [[{ variable: '${uri}', operator: 'is_equal', argument: 'shop.example.com' }]], behaviors: [{ type: 'deny' }] },
    { id: 4, name: 'Maintenance', order: 4, active: true, criteria: [], behaviors: [{ type: 'set_custom_response' }] },
    { id: 5, name: 'Rate limit login', order: 5, active: true, criteria: [[{ variable: '${uri}', operator: 'starts_with', argument: '/login' }]], behaviors: [{ type: 'set_rate_limit' }] },
    { id: 6, name: 'Old WAF', order: 6, active: false, criteria: [], behaviors: [{ type: 'set_waf', attributes: { waf_id: 8, mode: 'learning' } }] },
  ]
  const routes = {
    '/api/azion/workspace/workloads/10': { data: WORKLOAD },
    '/api/azion/workspace/workloads/10/deployments': { results: [{ current: true, strategy: { attributes: { application: 6, firewall: 5 } } }] },
    '/api/azion/workspace/tls/certificates/77': { data: { id: 77, name: 'shop-cert', validity: new Date(Date.now() + 10 * DAY).toISOString(), managed: false } },
    '/api/azion/workspace/firewalls/5': { data: { id: 5, name: 'fw', active: true, modules: { waf: { enabled: true }, network_protection: { enabled: true } } } },
    '/api/azion/workspace/firewalls/5/request_rules': { count: rules.length, results: rules },
    '/api/azion/workspace/firewalls/5/functions': { results: [{ id: 501, name: 'bm-instance', active: true, function: 900, args: { action: 'allow', threshold: 5 } }] },
    '/api/azion/workspace/functions/900': { data: { id: 900, name: 'Azion Bot Manager' } },
    '/api/azion/workspace/wafs/9': { data: { id: 9, name: 'waf', engine_settings: { attributes: { thresholds: [] } } } },
    '/api/azion/workspace/wafs/9/exceptions': { results: [] },
    '/api/azion/workspace/applications/6': { data: { id: 6, name: 'app' } },
    '/api/azion/workspace/applications/6/request_rules': { results: [] },
  }
  const calls = []
  const fetch = async (input, init = {}) => {
    const url = String(input)
    const path = url.split('?')[0]
    calls.push({ url, init })
    if (path === '/api/site-check') return Response.json(siteCheck(JSON.parse(init.body)))
    if (routes[path]) return Response.json(routes[path])
    return Response.json({ detail: 'not found' }, { status: 404 })
  }
  return { fetch, calls }
}

const SITE = () => ({
  skipped: 0,
  domains: [
    { host: 'shop.example.com', dns: { state: 'other', target: 'origin.example.net' }, http: { status: 0, tls: 'mismatch', reason: 'the certificate does not cover this domain' } },
    { host: 'www.example.com', dns: { state: 'azion', target: 'abc.map.azionedge.net' }, http: { status: 200, headers: { 'x-powered-by': 'PHP/8.1', 'strict-transport-security': 'max-age=1' } } },
  ],
})

describe('scanWorkload', () => {
  const realFetch = globalThis.fetch
  let api
  afterEach(() => (globalThis.fetch = realFetch))
  beforeEach(() => {
    api = fakeApi({ siteCheck: SITE })
    globalThis.fetch = api.fetch
  })

  const byId = (findings, id) => findings.filter((f) => f.id === id)

  test('reports the new checks with the right status and severity', async () => {
    const { findings } = await createScanner({ external: true }).scanWorkload(WORKLOAD)
    const one = (id) => {
      const list = byId(findings, id)
      assert.equal(list.length, 1, `${id}: ${JSON.stringify(list.map((f) => f.status))}`)
      return list[0]
    }
    assert.equal(one('TLS-CERT-EXP').severity, 'high')
    assert.equal(one('FW-ORDER-ALL').status, 'fail')
    assert.match(one('FW-ORDER-ALL').detail, /Maintenance/)
    assert.match(one('FW-ORDER-DEAD').detail, /Rate limit login/)
    assert.equal(one('FW-COND').resource.type, 'firewall_rule')
    assert.match(one('WAF-OFF').detail, /Old WAF/)
    assert.equal(one('BOT-NONE').status, 'pass')
    assert.equal(one('BOT-MODE').status, 'fail')

    const dns = byId(findings, 'DNS-AZION')
    assert.deepEqual(dns.map((f) => [f.resource.id, f.status]), [['shop.example.com', 'fail'], ['www.example.com', 'pass']])
    const tls = byId(findings, 'TLS-CERT-HOST')
    assert.deepEqual(tls.map((f) => [f.resource.id, f.status]), [['shop.example.com', 'fail'], ['www.example.com', 'pass']])
    assert.equal(one('HDR-GRADE').severity, 'medium')
    assert.equal(one('HDR-LEAK').status, 'fail')
  })

  test('the browser sends only the workload id to the site check', async () => {
    await createScanner({ external: false }).scanWorkload(WORKLOAD)
    const call = api.calls.find((c) => c.url === '/api/site-check')
    assert.deepEqual(JSON.parse(call.init.body), { workloadId: 10, dns: false })
  })

  test('static workloads: WAF, rate limit and bot checks do not apply, network list weighs more', async () => {
    const result = await createScanner({ isStatic: () => true }).scanWorkload(WORKLOAD)
    for (const id of ['WAF-MODE', 'FW-RATE', 'BOT-NONE', 'BOT-MODE']) for (const f of byId(result.findings, id)) assert.equal(f.status, 'not_applicable', id)
    assert.equal(byId(result.findings, 'FW-NETLIST')[0].severity, 'medium')
    assert.equal(result.static, true)
    assert.ok(result.summary.counts.not_applicable >= 4)
  })

  test('static workloads never get WAF or Bot Manager recommendations, even without a firewall', async () => {
    const wl = { ...WORKLOAD, id: 13, name: 'static-assets', tls: {} }
    const result = await createScanner({ isStatic: () => true }).scanWorkload(wl)
    const missing = byId(result.findings, 'FW-MISSING')[0]
    assert.equal(missing.status, 'fail')
    assert.doesNotMatch(missing.recommendation, /WAF in Blocking|with WAF/)
    assert.match(missing.recommendation, /Network Lists/)
    for (const f of result.findings.filter((f) => f.status === 'fail')) assert.doesNotMatch(f.id, /^(WAF|BOT)-|FW-RATE/, `${f.id} is recommended on a static workload`)
  })

  test('traffic coverage: part of the traffic without the Firewall, little of it inspected by the WAF', async () => {
    const cov = { days: 30, byWorkload: new Map([['10', { requests: 100000, firewall: 80000, waf: 20000, firewallShare: 0.8, wafShare: 0.2 }]]) }
    const { findings } = await createScanner({ coverage: async () => cov }).scanWorkload(WORKLOAD)
    const fw = byId(findings, 'FW-TRAFFIC')[0]
    assert.equal(fw.status, 'fail')
    assert.match(fw.title, /20% of the traffic ran without the Firewall/)
    const waf = byId(findings, 'WAF-COVERAGE')[0]
    assert.equal(waf.severity, 'medium')
    assert.match(waf.title, /only 20%/)
  })

  test('traffic coverage: no finding below 1,000 requests or without consumption access', async () => {
    const few = { days: 30, byWorkload: new Map([['10', { requests: 999, firewall: 0, waf: 0 }]]) }
    for (const coverage of [async () => few, async () => null, async () => { throw new Error('403') }]) {
      const { findings } = await createScanner({ coverage }).scanWorkload(WORKLOAD)
      assert.equal(byId(findings, 'FW-TRAFFIC').length + byId(findings, 'WAF-COVERAGE').length, 0)
    }
  })

  test('traffic coverage: a workload without a Firewall is reported once, with its traffic in FW-MISSING', async () => {
    const cov = { days: 30, byWorkload: new Map([['13', { requests: 5000, firewall: 0, waf: 0, firewallShare: 0, wafShare: 0 }]]) }
    const { findings } = await createScanner({ coverage: async () => cov }).scanWorkload({ ...WORKLOAD, id: 13, tls: {} })
    assert.equal(byId(findings, 'FW-TRAFFIC').length, 0)
    assert.equal(byId(findings, 'WAF-COVERAGE').length, 0)
    assert.match(byId(findings, 'FW-MISSING')[0].detail, /5,000 requests in the last 30 days ran without a Firewall/)
  })

  test('traffic coverage: not applicable to the WAF on static workloads', async () => {
    const cov = { days: 30, byWorkload: new Map([['10', { requests: 100000, firewall: 100000, waf: 0, firewallShare: 1, wafShare: 0 }]]) }
    const { findings } = await createScanner({ coverage: async () => cov, isStatic: () => true }).scanWorkload(WORKLOAD)
    assert.equal(byId(findings, 'WAF-COVERAGE')[0].status, 'not_applicable')
    assert.equal(byId(findings, 'FW-TRAFFIC')[0].status, 'pass')
  })

  test('a certificate the user cannot read is inconclusive, not a risk', async () => {
    const wl = { ...WORKLOAD, id: 12, tls: { certificate: 78 } }
    const { findings } = await createScanner().scanWorkload(wl)
    assert.equal(byId(findings, 'TLS-CERT-EXP')[0].status, 'inconclusive')
  })
})
