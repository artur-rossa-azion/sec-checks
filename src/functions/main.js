import { createCommunityAuth, createAzionProxy } from './community-auth.js'
import { createProbe } from './probe.js'
import { createSiteCheck } from './site-check.js'
import { createSurface } from './surface.js'
import { createSwitchAccount } from './switch-account.js'

const auth = createCommunityAuth({ userAgent: 'sec-checks/1' })
const azion = createAzionProxy(auth)
// Accounts created before API v4 keep origins on the v3 host, which has no version segment.
const azionV3 = createAzionProxy(auth, { prefix: '/api/azion-v3', base: 'https://api.azionapi.net' })
const probe = createProbe(auth)
const siteCheck = createSiteCheck(auth)
const surface = createSurface(auth)
const switchAccount = createSwitchAccount(auth, { userAgent: 'sec-checks/1' })
// Sign-in and session answers also report whether the user can switch accounts.
const authHandle = switchAccount.decorateAuth(auth.handle)

export async function handle(request) {
  return (
    (await authHandle(request)) ??
    (await switchAccount.handle(request)) ??
    (await azion(request)) ??
    (await azionV3(request)) ??
    (await probe(request)) ??
    (await siteCheck(request)) ??
    (await surface(request)) ??
    new Response(JSON.stringify({ error: 'not_found' }), {
      status: 404,
      headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
    })
  )
}

// Azion Functions register a fetch listener, while scripts/dev.mjs imports handle directly.
globalThis.addEventListener?.('fetch', (event) => event.respondWith(handle(event.request)))
