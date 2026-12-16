import { test, describe, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import { createCommunityAuth } from '../src/functions/community-auth.js'
import { createSiteCheck, dnsState, classifyFailure, workloadHosts } from '../src/functions/site-check.js'

const APP = 'http://localhost:8787'

function fakeUpstreams() {
  const fake = { calls: [] }
  fake.fetch = async (input, init = {}) => {
    const url = String(input)
    fake.calls.push({ url, init })
    if (url === 'https://api.azion.com/v4/workspace/workloads/10') {
      if (init.headers?.authorization !== 'Token GOOD') return new Response('', { status: 401 })
      return Response.json({ data: { id: 10, domains: ['shop.example.com', '*.example.com', 'bad host', 'expired.example.com', 'moved.example.com'] } })
    }
    if (url === 'https://api.azion.com/v4/workspace/workloads/11') return new Response('', { status: 404 })
    if (url.startsWith('https://dns.google/resolve?name=shop.example.com')) return Response.json({ Status: 0, Answer: [{ type: 5, data: 'abc.map.azionedge.net.' }, { type: 1, data: '200.1.1.1' }] })
    if (url.startsWith('https://dns.google/resolve?')) return Response.json({ Status: 3 })
    if (url === 'https://shop.example.com/') {
      return new Response('<html>', { status: 200, headers: { 'strict-transport-security': 'max-age=1', 'set-cookie': 'session=secret', 'x-powered-by': 'PHP/8.1' } })
    }
    if (url === 'https://moved.example.com/') return new Response('', { status: 301, headers: { location: 'https://www.example.com/login?token=secret#x' } })
    if (url === 'https://expired.example.com/') throw new TypeError('fetch failed', { cause: { code: 'CERT_HAS_EXPIRED', message: 'certificate has expired' } })
    throw new Error(`unexpected upstream call: ${url}`)
  }
  return fake
}

function post(body, cookie = 'azc_pt=GOOD') {
  return new Request(`${APP}/api/site-check`, { method: 'POST', headers: { 'content-type': 'application/json', cookie }, body: JSON.stringify(body) })
}

let fake
let handle
const realFetch = globalThis.fetch

beforeEach(() => {
  fake = fakeUpstreams()
  globalThis.fetch = fake.fetch
  handle = createSiteCheck(createCommunityAuth({ userAgent: 'test/1' }))
})
afterEach(() => (globalThis.fetch = realFetch))

describe('POST /api/site-check', () => {
  test('checks only the domains of the workload, read with the caller credentials', async () => {
    const res = await handle(post({ workloadId: 10 }))
    assert.equal(res.status, 200)
    const body = await res.json()
    assert.deepEqual(body.domains.map((d) => d.host), ['shop.example.com', 'expired.example.com', 'moved.example.com'])
    const fetched = fake.calls.map((c) => c.url).filter((u) => u.startsWith('https://') && !u.includes('api.azion.com') && !u.includes('dns.google'))
    assert.deepEqual(fetched.sort(), ['https://expired.example.com/', 'https://moved.example.com/', 'https://shop.example.com/'])
  })

  test('returns only whitelisted headers, never cookies', async () => {
    const body = await (await handle(post({ workloadId: 10 }))).json()
    const shop = body.domains.find((d) => d.host === 'shop.example.com')
    assert.equal(shop.http.status, 200)
    assert.deepEqual(Object.keys(shop.http.headers).sort(), ['content-type', 'strict-transport-security', 'x-powered-by'])
    assert.equal(shop.dns.state, 'azion')
  })

  test('redirect targets lose their query string and fragment', async () => {
    const body = await (await handle(post({ workloadId: 10 }))).json()
    assert.equal(body.domains.find((d) => d.host === 'moved.example.com').http.headers.location, 'https://www.example.com/login')
  })

  test('certificate errors are reported as TLS problems', async () => {
    const body = await (await handle(post({ workloadId: 10 }))).json()
    const expired = body.domains.find((d) => d.host === 'expired.example.com')
    assert.equal(expired.http.tls, 'expired')
    assert.equal(expired.dns.state, 'nx')
  })

  test('dns: false never calls dns.google', async () => {
    const body = await (await handle(post({ workloadId: 10, dns: false }))).json()
    assert.ok(body.domains.every((d) => d.dns === null))
    assert.ok(!fake.calls.some((c) => c.url.includes('dns.google')))
  })

  test('401 without a session, before any upstream call', async () => {
    const res = await handle(post({ workloadId: 10 }, ''))
    assert.equal(res.status, 401)
    assert.equal(fake.calls.length, 0)
  })

  for (const [name, id] of [['a URL', 'https://evil.example/'], ['a path', '10/../../x'], ['an empty id', '']]) {
    test(`400 for ${name}, nothing fetched`, async () => {
      const res = await handle(post({ workloadId: id }))
      assert.equal(res.status, 400)
      assert.equal(fake.calls.length, 0)
    })
  }

  test('workload the user cannot read answers 404', async () => {
    assert.equal((await handle(post({ workloadId: 11 }))).status, 404)
  })

  test('GET is not served and other paths go to the next handler', async () => {
    assert.equal((await handle(new Request(`${APP}/api/site-check`))).status, 404)
    assert.equal(await handle(new Request(`${APP}/api/other`)), null)
  })
})

describe('helpers', () => {
  test('dnsState', () => {
    assert.equal(dnsState({ Status: 0, Answer: [{ type: 5, data: 'x.azioncdn.net.' }] }).state, 'azion')
    assert.equal(dnsState({ Status: 0, Answer: [{ type: 5, data: 'd111.cloudfront.net.' }] }).state, 'other')
    assert.equal(dnsState({ Status: 0, Answer: [{ type: 1, data: '10.0.0.5' }] }).state, 'private')
    assert.equal(dnsState({ Status: 0, Answer: [{ type: 1, data: '200.1.1.1' }] }).state, 'a')
    assert.equal(dnsState({ Status: 3 }).state, 'nx')
    assert.equal(dnsState({ Status: 0 }).state, 'none')
  })
  test('classifyFailure', () => {
    assert.equal(classifyFailure({ message: "Hostname/IP does not match certificate's altnames" }).tls, 'mismatch')
    assert.equal(classifyFailure({ cause: { code: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' } }).tls, 'untrusted')
    assert.equal(classifyFailure({ name: 'AbortError' }).reason, 'timeout')
    assert.equal(classifyFailure({ cause: { code: 'ECONNRESET' } }).tls, '')
  })
  test('workloadHosts drops wildcards and invalid names', () => {
    assert.deepEqual(workloadHosts({ domains: ['A.Example.com.', '*.example.com', { domain: 'b.example.com' }, 'x'] }), ['a.example.com', 'b.example.com'])
  })
})
