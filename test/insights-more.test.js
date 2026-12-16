import { test, describe, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { wafOutcome, summarizeWaf, summarizeTraffic, dayWindows, families } from '../public/activity.js'
import { registrable, namesFromCrt, namesFromCertspotter, createSurface } from '../src/functions/surface.js'
import { createCommunityAuth } from '../src/functions/community-auth.js'
import { scanAccount } from '../public/account-checks.js'
import { pillarScores } from '../public/views.js'

describe('WAF outcomes from events', () => {
  test('block without learning is blocked; block in learning passed; a family without block is detected', () => {
    assert.equal(wafOutcome({ wafBlock: '1', wafLearning: '0', wafAttackFamily: '$SQL' }), 'blocked')
    assert.equal(wafOutcome({ wafBlock: '1', wafLearning: '1', wafAttackFamily: '$XSS' }), 'learning')
    assert.equal(wafOutcome({ wafBlock: '0', wafLearning: '1', wafAttackFamily: '$SQL' }), 'detected')
    assert.equal(wafOutcome({ wafBlock: '-', wafLearning: '-', wafAttackFamily: '-' }), null)
    assert.equal(wafOutcome({ wafBlock: '0', wafLearning: '1', wafAttackFamily: '-' }), null, 'learning mode without an attack is plain traffic')
  })
  test('summarizeWaf totals and splits combined families', () => {
    const s = summarizeWaf([
      { wafBlock: '1', wafLearning: '1', wafAttackFamily: '$SQL,$RFI', count: 10 },
      { wafBlock: '1', wafLearning: '0', wafAttackFamily: '$SQL', count: 3 },
      { wafBlock: '-', wafLearning: '-', wafAttackFamily: '-', count: 999 },
    ])
    assert.deepEqual(s.totals, { blocked: 3, learning: 10, detected: 0 })
    assert.deepEqual(s.families.map((f) => [f.family, f.learning, f.blocked]), [['SQL', 10, 3], ['RFI', 10, 0]])
    assert.deepEqual(families('$TRAVERSAL,$XSS'), ['TRAVERSAL', 'XSS'])
  })
})

test('traffic per host joins cache and errors to the top hosts', () => {
  const hosts = summarizeTraffic({
    hosts: [{ host: 'a', sum: 100 }, { host: 'b', sum: 50 }],
    cache: [{ host: 'a', upstreamCacheStatus: 'HIT', sum: 60 }, { host: 'a', upstreamCacheStatus: 'MISS', sum: 40 }, { host: 'a', upstreamCacheStatus: 'STALE', sum: 5 }, { host: 'z', upstreamCacheStatus: 'HIT', sum: 9 }],
    errors5: [{ host: 'b', sum: 2 }],
  })
  assert.deepEqual(hosts.map((h) => [h.host, h.requests, h.cached, h.e5]), [['a', 100, 65, 0], ['b', 50, 0, 2]])
})

test('dayWindows gives the last 7 whole days, oldest first', () => {
  const d = dayWindows(new Date('2026-12-15T12:00:00Z'))
  assert.equal(d.length, 7)
  assert.deepEqual([d[0].begin, d[6].end, d[6].label], ['2026-12-08T12:00:00', '2026-12-15T12:00:00', '15/12'])
})

describe('attack surface from Certificate Transparency', () => {
  test('registrable domain handles second-level suffixes', () => {
    assert.equal(registrable('www.shop.example.com'), 'example.com')
    assert.equal(registrable('app.contabilizei.com.br'), 'contabilizei.com.br')
    assert.equal(registrable('localhost'), null)
  })
  test('names from crt.sh drop wildcards, e-mails and other domains', () => {
    const rows = [{ name_value: 'www.example.com\n*.example.com\nold.example.com' }, { name_value: 'ADMIN.Example.com.' }, { name_value: 'evil.com\nsome@example.com' }]
    assert.deepEqual(namesFromCrt(rows, 'example.com').sort(), ['admin.example.com', 'old.example.com', 'www.example.com'])
  })

  const realFetch = globalThis.fetch
  afterEach(() => (globalThis.fetch = realFetch))
  test('POST /api/surface reads the account workloads, searches crt.sh and resolves only unknown names', async () => {
    const calls = []
    globalThis.fetch = async (input) => {
      const url = String(input)
      calls.push(url)
      if (url.startsWith('https://api.azion.com/v4/workspace/workloads')) return Response.json({ results: [{ domains: ['www.example.com'] }, { domains: ['x.azionedge.net'] }] })
      if (url.startsWith('https://crt.sh/')) return Response.json([{ name_value: 'www.example.com\nlegacy.example.com' }])
      if (url.startsWith('https://dns.google/resolve?name=legacy.example.com')) return Response.json({ Status: 0, Answer: [{ type: 5, data: 'origin.hosting.net.' }] })
      throw new Error(`unexpected ${url}`)
    }
    const handle = createSurface(createCommunityAuth({ userAgent: 'test/1' }))
    const res = await handle(new Request('http://localhost/api/surface', { method: 'POST', headers: { cookie: 'azc_pt=GOOD' }, body: '{}' }))
    const body = await res.json()
    assert.deepEqual(body.apexes.map((a) => a.apex), ['example.com'], 'Azion domains are not searched')
    assert.deepEqual(body.discovered.map((d) => [d.host, d.dns.state]), [['legacy.example.com', 'other']])
    assert.ok(!calls.some((u) => u.includes('www.example.com') && u.includes('dns.google')), 'known workload names are not resolved')
  })
  test('falls back to CertSpotter when crt.sh keeps failing', async () => {
    globalThis.fetch = async (input) => {
      const url = String(input)
      if (url.startsWith('https://api.azion.com/v4/workspace/workloads')) return Response.json({ results: [{ domains: ['www.example.com'] }] })
      if (url.startsWith('https://crt.sh/')) return new Response('', { status: 502 })
      if (url.startsWith('https://api.certspotter.com/')) return Response.json([{ dns_names: ['www.example.com', '*.example.com', 'vpn.example.com'] }])
      if (url.startsWith('https://dns.google/')) return Response.json({ Status: 3 })
      throw new Error(`unexpected ${url}`)
    }
    const handle = createSurface(createCommunityAuth({ userAgent: 'test/1' }))
    const body = await (await handle(new Request('http://localhost/api/surface', { method: 'POST', headers: { cookie: 'azc_pt=GOOD' }, body: '{}' }))).json()
    assert.equal(body.apexes[0].source, 'CertSpotter')
    assert.deepEqual(body.discovered.map((d) => [d.host, d.dns.state]), [['vpn.example.com', 'nx']])
    assert.deepEqual(namesFromCertspotter([{ dns_names: ['a.example.com', 'b.other.com'] }], 'example.com'), ['a.example.com'])
  })
  test('401 without a session, GET is not served', async () => {
    const handle = createSurface(createCommunityAuth({ userAgent: 'test/1' }))
    assert.equal((await handle(new Request('http://localhost/api/surface', { method: 'POST', body: '{}' }))).status, 401)
    assert.equal((await handle(new Request('http://localhost/api/surface'))).status, 404)
    assert.equal(await handle(new Request('http://localhost/api/other')), null)
  })
})

describe('account-wide checks', () => {
  const realFetch = globalThis.fetch
  afterEach(() => (globalThis.fetch = realFetch))
  const routes = {
    '/api/azion/data_stream/streams': { results: [{ id: 1, active: true, inputs: [{ attributes: { data_source: 'workloads' } }], outputs: [{ attributes: { service_account_key: 'SECRET' } }] }] },
    '/api/azion/workspace/dns/zones': { results: [{ id: 7, domain: 'example.com', active: true }] },
    '/api/azion/workspace/dns/zones/7/dnssec': { data: { enabled: false, status: 'waiting' } },
    '/api/azion/workspace/workloads': { results: [{ id: 10, name: 'shop', active: true, tls: { certificate: 77 } }, { id: 11, name: 'old', active: true, tls: {} }] },
    '/api/azion/workspace/workloads/10/deployments': { results: [{ strategy: { attributes: { firewall: 5, application: 6 } } }] },
    '/api/azion/workspace/workloads/11/deployments': { results: [] },
    '/api/azion/workspace/firewalls': { results: [{ id: 5, name: 'fw' }, { id: 9, name: 'spare-fw' }] },
    '/api/azion/workspace/firewalls/5/request_rules': { results: [{ active: true, criteria: [[{ variable: '${network}', operator: 'is_in_list', argument: '3' }]], behaviors: [{ type: 'set_waf', attributes: { waf_id: 2 } }] }] },
    '/api/azion/workspace/applications': { results: [{ id: 6, name: 'app' }] },
    '/api/azion/workspace/wafs': { results: [{ id: 2, name: 'used' }, { id: 4, name: 'idle-waf' }] },
    '/api/azion/workspace/network_lists': { results: [{ id: 3, name: 'bad-ips' }, { id: 8, name: 'idle-list' }] },
    '/api/azion/workspace/functions': { results: [{ id: 1, name: 'used-fn', reference_count: 2 }, { id: 2, name: 'idle-fn', reference_count: 0 }] },
    '/api/azion/workspace/tls/certificates': { results: [{ id: 77, name: 'in-use' }, { id: 78, name: 'forgotten' }] },
  }
  test('finds the gaps and never reads stream outputs into a finding', async () => {
    globalThis.fetch = async (input) => {
      const path = String(input).split('?')[0]
      return routes[path] ? Response.json(routes[path]) : Response.json({}, { status: 404 })
    }
    const cov = { days: 30, byWorkload: new Map([['10', { requests: 500 }]]) }
    const { findings } = await scanAccount({ coverage: async () => cov })
    const by = (id) => findings.find((f) => f.id === id)
    assert.equal(by('OBS-STREAM').status, 'pass')
    assert.equal(by('OBS-WAF-EVENTS').status, 'fail')
    assert.equal(by('DNS-DNSSEC').status, 'fail')
    assert.match(by('GOV-FN-UNUSED').detail, /idle-fn/)
    assert.match(by('GOV-ORPHAN').detail, /spare-fw/)
    assert.match(by('GOV-WAF-UNUSED').detail, /idle-waf/)
    assert.match(by('GOV-NETLIST-UNUSED').detail, /idle-list/)
    assert.match(by('GOV-CERT-UNUSED').detail, /forgotten/)
    assert.match(by('GOV-IDLE').detail, /"old"/)
    assert.ok(!JSON.stringify(findings).includes('SECRET'))
  })

  // Everything in use; one read answers 403. A failed read must never say a resource in use is unused.
  const inUse = {
    ...routes,
    '/api/azion/workspace/workloads': { results: [{ id: 10, name: 'shop', active: true }] },
    '/api/azion/workspace/workloads/10': { data: { id: 10, tls: { certificate: 77 } } },
    '/api/azion/workspace/firewalls': { results: [{ id: 5, name: 'fw' }] },
    '/api/azion/workspace/wafs': { results: [{ id: 2, name: 'used' }] },
    '/api/azion/workspace/network_lists': { results: [{ id: 3, name: 'bad-ips' }] },
    '/api/azion/workspace/tls/certificates': { results: [{ id: 77, name: 'in-use' }] },
  }
  const scanWith403 = async (failing) => {
    globalThis.fetch = async (input) => {
      const path = String(input).split('?')[0]
      if (path === failing) return Response.json({ detail: 'forbidden' }, { status: 403 })
      return inUse[path] ? Response.json(inUse[path]) : Response.json({}, { status: 404 })
    }
    const { findings } = await scanAccount({})
    return Object.fromEntries(findings.filter((f) => f.id.startsWith('GOV-') && f.id !== 'GOV-FN-UNUSED').map((f) => [f.id, f.status]))
  }
  test('with every read answering, resources in use pass', async () => {
    assert.deepEqual(await scanWith403(''), { 'GOV-ORPHAN': 'pass', 'GOV-NETLIST-UNUSED': 'pass', 'GOV-WAF-UNUSED': 'pass', 'GOV-CERT-UNUSED': 'pass' })
  })
  test('failed deployments read: orphan, Network List and WAF checks are inconclusive', async () => {
    const s = await scanWith403('/api/azion/workspace/workloads/10/deployments')
    assert.deepEqual([s['GOV-ORPHAN'], s['GOV-NETLIST-UNUSED'], s['GOV-WAF-UNUSED']], ['inconclusive', 'inconclusive', 'inconclusive'])
  })
  test('failed Firewall rules read: Network List and WAF checks are inconclusive', async () => {
    const s = await scanWith403('/api/azion/workspace/firewalls/5/request_rules')
    assert.deepEqual([s['GOV-ORPHAN'], s['GOV-NETLIST-UNUSED'], s['GOV-WAF-UNUSED']], ['pass', 'inconclusive', 'inconclusive'])
  })
  test('failed workload detail read: certificate check is inconclusive', async () => {
    const s = await scanWith403('/api/azion/workspace/workloads/10')
    assert.equal(s['GOV-CERT-UNUSED'], 'inconclusive')
  })
})

test('pillar scores group controls and leave unevaluated pillars out', () => {
  const f = (control, status, severity = 'high') => ({ control, status, severity })
  const saved = { targets: { 1: { scans: [{ findings: [f('WAF', 'fail', 'critical'), f('Firewall', 'pass'), f('TLS', 'pass')] }] } }, account: { scans: [{ findings: [f('Monitoring', 'fail', 'medium')] }] } }
  const p = Object.fromEntries(pillarScores(saved).map((x) => [x.id, x.value]))
  assert.equal(p.protection, Math.round((10 / 35) * 100))
  assert.equal(p.encryption, 100)
  assert.equal(p.monitoring, 0)
  assert.equal(p.origin, null)
})
