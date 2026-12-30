// Regression tests for 1.5.0 and 1.5.1.
//
//   - The Fastify plugins honour their `prefix` option.
//   - Envelope v2 binds the event, the delivery id and a context ("webhook" or
//     "response") into what both signatures cover, behind X-KXCO-Envelope: v2.
//     v1 is unchanged and still the default for signers.
//   - A pinned kid must be the fingerprint of the key it is pinned to.

import { test } from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { mlDsa, mlDsa87, fingerprint } from 'kxco-post-quantum'

import { createSigner, createVerifier } from '../src/builders.js'
import { signResponse } from '../src/response-core.js'
import { verifiedFetch } from '../src/verified-fetch.js'

let Fastify
try { Fastify = (await import('fastify')).default } catch { Fastify = null }

const K65 = mlDsa.keypairFromMaster(new Uint8Array(32).fill(7), 'kxco-webhook-hardening-v1')
const K87 = mlDsa87.keypairFromMaster(new Uint8Array(32).fill(7))
const OTHER = mlDsa87.keypairFromMaster(new Uint8Array(32).fill(9))
const KID65 = fingerprint(K65.publicKey)
const KID87 = fingerprint(K87.publicKey)
const HMAC = crypto.randomBytes(32)
const BODY = JSON.stringify({ amount: 100, to: 'alice' })

const lower = (h) => Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v]))

// ── Fastify prefix ───────────────────────────────────────────────────────────

test('fastify verifier: prefix limits verification to routes under it', { skip: !Fastify }, async () => {
  const { default: pqWebhook } = await import('../src/fastify.js')
  const verifier = createVerifier({ hmacSecret: HMAC, pqPublicKey: K87.publicKey, pinnedKid: KID87, required: 'both' })
  const app = Fastify()
  await app.register(pqWebhook, { verifier, prefix: '/webhooks/kxco' })
  app.post('/webhooks/kxco', async (req) => ({ ok: req.kxcoWebhook.ok }))
  app.post('/webhooks/kxco/:id', async (req) => ({ ok: req.kxcoWebhook.ok }))
  app.post('/webhooks/kxcoother', async () => ({ ok: 'outside' }))
  app.post('/api/echo', async () => ({ ok: 'outside' }))
  app.get('/health', async () => ({ ok: true }))

  const unsigned = async (method, url) => (await app.inject({ method, url, payload: method === 'POST' ? '{}' : undefined, headers: { 'content-type': 'application/octet-stream' } })).statusCode
  assert.equal(await unsigned('POST', '/api/echo'), 200)
  assert.equal(await unsigned('GET', '/health'), 200)
  assert.equal(await unsigned('POST', '/webhooks/kxcoother'), 200)
  assert.equal(await unsigned('POST', '/webhooks/kxco'), 401)
  assert.equal(await unsigned('POST', '/webhooks/kxco/abc'), 401)
  assert.equal(await unsigned('POST', '/webhooks/kxco?x=1'), 401)

  const signer = createSigner({ hmacSecret: HMAC, pqSecretKey: K87.secretKey, pqKid: KID87 })
  const res = await app.inject({ method: 'POST', url: '/webhooks/kxco', headers: { ...signer.sign(BODY), 'content-type': 'application/octet-stream' }, payload: BODY })
  assert.equal(res.statusCode, 200, res.body)
  await app.close()
})

test('fastify verifier: a request that reaches a prefixed route by another spelling is still verified', { skip: !Fastify }, async () => {
  const { default: pqWebhook } = await import('../src/fastify.js')
  const verifier = createVerifier({ hmacSecret: HMAC, required: 'hmac' })
  const app = Fastify({ routerOptions: { caseSensitive: false, ignoreTrailingSlash: true, ignoreDuplicateSlashes: true } })
  await app.register(pqWebhook, { verifier, prefix: '/webhooks/kxco' })
  app.post('/webhooks/kxco', async () => ({ ok: true }))
  for (const url of ['/WEBHOOKS/kxco', '/webhooks/kxco/', '//webhooks//kxco', '/webhooks/%6Bxco']) {
    const r = await app.inject({ method: 'POST', url, payload: '{}', headers: { 'content-type': 'application/octet-stream' } })
    assert.equal(r.statusCode, 401, url)
  }
  await app.close()
})

test('fastify response signer: prefix limits signing to routes under it', { skip: !Fastify }, async () => {
  const { pqResponseSignerPlugin } = await import('../src/fastify.js')
  const signer = createSigner({ hmacSecret: HMAC, pqSecretKey: K87.secretKey, pqKid: KID87 })
  const app = Fastify()
  await app.register(pqResponseSignerPlugin, { signer, prefix: '/api' })
  app.get('/api/data', async () => ({ a: 1 }))
  app.get('/public/reflect', async (req) => ({ q: req.query.q }))
  app.get('/apiother', async () => ({ ok: true }))
  app.get('/health', async () => ({ ok: true }))
  const signed = async (url) => !!(await app.inject({ method: 'GET', url })).headers['x-kxco-pq-signature']
  assert.equal(await signed('/api/data'), true)
  assert.equal(await signed('/public/reflect?q=x'), false)
  assert.equal(await signed('/apiother'), false)
  assert.equal(await signed('/health'), false)
  assert.equal(await signed('/nope'), false)
  await app.close()
})

test('fastify plugins: a prefix that is not a path is refused', { skip: !Fastify }, async () => {
  const { default: pqWebhook, pqResponseSignerPlugin } = await import('../src/fastify.js')
  const verifier = createVerifier({ hmacSecret: HMAC, required: 'hmac' })
  const signer = createSigner({ hmacSecret: HMAC })
  for (const [plugin, opts] of [[pqWebhook, { verifier, prefix: 'webhooks' }], [pqResponseSignerPlugin, { signer, prefix: 42 }]]) {
    const app = Fastify()
    app.register(plugin, opts)
    await assert.rejects(app.ready(), /prefix/)
    await app.close()
  }
})

// ── Envelope v2 ──────────────────────────────────────────────────────────────

for (const [name, kp, kid] of [['ML-DSA-87', K87, KID87], ['ML-DSA-65', K65, KID65]]) {
  test(`envelope v2 (${name}): the event and delivery id are covered by both signatures`, () => {
    const signer = createSigner({ hmacSecret: HMAC, pqSecretKey: kp.secretKey, pqKid: kid, envelope: 'v2' })
    const h = lower(signer.sign(BODY, { event: 'invoice.paid', deliveryId: 'dlv_1' }))
    assert.equal(h['x-kxco-envelope'], 'v2')
    for (const required of ['hmac', 'pq', 'both']) {
      const v = createVerifier({ hmacSecret: HMAC, pqPublicKey: kp.publicKey, pinnedKid: kid, required })
      const ok = v.verify(h, BODY)
      assert.equal(ok.ok, true, `${required} ${JSON.stringify(ok)}`)
      assert.equal(ok.envelope, 'v2')
      for (const tamper of [
        { 'x-kxco-event': 'invoice.refunded' },
        { 'x-kxco-delivery': 'dlv_999' },
        { 'x-kxco-event': undefined },
        { 'x-kxco-envelope': undefined },
      ]) {
        const t = { ...h, ...tamper }
        for (const k of Object.keys(t)) if (t[k] === undefined) delete t[k]
        assert.equal(v.verify(t, BODY).ok, false, `${required} ${JSON.stringify(tamper)}`)
      }
    }
  })
}

test('envelope v2: a signed response does not verify as a webhook delivery, and does through verifiedFetch', async () => {
  const signer = createSigner({ hmacSecret: HMAC, pqSecretKey: K87.secretKey, pqKid: KID87, envelope: 'v2' })
  const verifier = createVerifier({ hmacSecret: HMAC, pqPublicKey: K87.publicKey, pinnedKid: KID87, required: 'both' })
  const body = JSON.stringify({ q: 'attacker-chosen' })
  const h = lower(signResponse(signer, body))
  const asWebhook = verifier.verify({ ...h, 'x-kxco-event': 'invoice.paid' }, body)
  assert.equal(asWebhook.ok, false)
  assert.equal(verifier.verify(h, body).ok, false)
  assert.equal(verifier.verify(h, body, { context: 'response' }).ok, true)
  const { kxcoResponse } = await verifiedFetch('https://api.example/x', {}, {
    verifier, fetchImpl: async () => new Response(body, { status: 200, headers: h }),
  })
  assert.equal(kxcoResponse.ok, true)
  // ...and a webhook signature is no good as a response.
  const wh = lower(signer.sign(body))
  assert.equal(verifier.verify(wh, body, { context: 'response' }).ok, false)
})

test('envelope v2: a verifier set to envelope "v2" refuses a v1 delivery; the default still takes v1', () => {
  const v1 = createSigner({ hmacSecret: HMAC, pqSecretKey: K87.secretKey, pqKid: KID87 })
  const h = v1.sign(BODY, { event: 'invoice.paid', deliveryId: 'dlv_1' })
  assert.equal(lower(h)['x-kxco-envelope'], undefined)
  const strict = createVerifier({ hmacSecret: HMAC, pqPublicKey: K87.publicKey, pinnedKid: KID87, envelope: 'v2' })
  const r = strict.verify(h, BODY)
  assert.equal(r.ok, false)
  assert.equal(r.reason, 'envelope_v1_refused')
  const loose = createVerifier({ hmacSecret: HMAC, pqPublicKey: K87.publicKey, pinnedKid: KID87 })
  const ok = loose.verify(h, BODY)
  assert.equal(ok.ok, true)
  assert.equal(ok.envelope, 'v1')
})

test('envelope v2: a v1 signature relabelled v2, or an unknown envelope, is refused', () => {
  const v1 = createSigner({ hmacSecret: HMAC, pqSecretKey: K87.secretKey, pqKid: KID87 })
  const verifier = createVerifier({ hmacSecret: HMAC, pqPublicKey: K87.publicKey, pinnedKid: KID87 })
  const h = lower(v1.sign(BODY))
  assert.equal(verifier.verify({ ...h, 'x-kxco-envelope': 'v2' }, BODY).ok, false)
  const r = verifier.verify({ ...h, 'x-kxco-envelope': 'v3' }, BODY)
  assert.equal(r.ok, false)
  assert.equal(r.reason, 'envelope_unsupported')
})

test('envelope v2: the signer refuses an event or delivery id that a header cannot carry exactly', () => {
  const signer = createSigner({ hmacSecret: HMAC, envelope: 'v2' })
  for (const bad of [{ event: 'a\nb' }, { deliveryId: 'x\r' }, { event: 'café' }, { event: 42 }]) {
    assert.throws(() => signer.sign(BODY, bad), TypeError, JSON.stringify(bad))
  }
  assert.throws(() => signer.sign(BODY, { context: 'other' }), TypeError)
  assert.throws(() => createSigner({ hmacSecret: HMAC, envelope: 'v9' }), TypeError)
  assert.throws(() => createVerifier({ hmacSecret: HMAC, required: 'hmac', envelope: 'v1' }), TypeError)
})

test('envelope v2: the signed bytes match the contract', () => {
  const signer = createSigner({ hmacSecret: HMAC, envelope: 'v2' })
  const h = lower(signer.sign(BODY, { event: 'invoice.paid', deliveryId: 'dlv_1' }))
  const msg = `kxco-v2\nwebhook\n${h['x-kxco-timestamp']}\ninvoice.paid\ndlv_1\n${BODY}`
  assert.equal(h['x-kxco-signature'], 'sha256=' + crypto.createHmac('sha256', HMAC).update(msg).digest('hex'))
})

// ── kid bound to key ─────────────────────────────────────────────────────────

test('kid pin: a pinnedKid that is not the fingerprint of pqPublicKey is refused', () => {
  assert.throws(
    () => createVerifier({ hmacSecret: HMAC, pqPublicKey: OTHER.publicKey, pinnedKid: KID87, required: 'both' }),
    /pinnedKid .* is not the fingerprint/,
  )
  assert.throws(
    () => createVerifier({ pinnedKids: [{ kid: KID87, publicKey: OTHER.publicKey }], required: 'pq' }),
    /pinnedKids\[.*\]\.kid .* is not the fingerprint/,
  )
})

test('kid pin: a signer given its public key checks pqKid and the key pair', () => {
  assert.doesNotThrow(() => createSigner({ pqSecretKey: K87.secretKey, pqPublicKey: K87.publicKey, pqKid: KID87 }))
  assert.doesNotThrow(() => createSigner({ pqSecretKey: K65.secretKey, pqPublicKey: K65.publicKey, pqKid: KID65 }))
  assert.throws(() => createSigner({ pqSecretKey: OTHER.secretKey, pqPublicKey: OTHER.publicKey, pqKid: KID87 }), /pqKid/)
  assert.throws(() => createSigner({ pqSecretKey: OTHER.secretKey, pqPublicKey: K87.publicKey, pqKid: KID87 }), /does not match pqSecretKey/)
})

// Reported in the re-test of KXCO-SEC-2026-001: without pqPublicKey the signer
// took any pqKid. It now recomputes the public key from the secret key.
test('kid pin: a signer without its public key still refuses a pqKid that is not its fingerprint', () => {
  assert.doesNotThrow(() => createSigner({ pqSecretKey: K87.secretKey, pqKid: KID87 }))
  assert.doesNotThrow(() => createSigner({ pqSecretKey: K65.secretKey, pqKid: KID65, hmacSecret: HMAC }))
  assert.throws(() => createSigner({ pqSecretKey: OTHER.secretKey, pqKid: KID87 }), /pqKid [0-9a-f]{16} is not the fingerprint/)
  assert.throws(() => createSigner({ pqSecretKey: K65.secretKey, pqKid: KID87 }), /is not the fingerprint/)
  assert.throws(() => createSigner({ pqSecretKey: K87.secretKey, pqKid: 'ffffffffffffffff' }), /is not the fingerprint/)
  assert.throws(() => createSigner({ pqSecretKey: K87.secretKey, pqKid: 'ffffffffffffffff', envelope: 'v2' }), /is not the fingerprint/)
  // A correct signer's header names its own key, and that key verifies it.
  const h = createSigner({ pqSecretKey: K87.secretKey, pqKid: KID87 }).sign(BODY)
  assert.equal(h['X-KXCO-PQ-Kid'], KID87)
  assert.equal(createVerifier({ pqPublicKey: K87.publicKey, pinnedKid: KID87, required: 'pq' }).verify(h, BODY).ok, true)
})

// Shared with kxco-post-quantum and kxco-pq-verifiers (vectors.json section
// webhook_envelope_v2), so this package and every other verifier agree on v2.
test('envelope v2 vectors: every case gives the pinned result', async () => {
  const { readFileSync } = await import('node:fs')
  const v = JSON.parse(readFileSync(new URL('./fixtures/envelope-v2-vectors.json', import.meta.url), 'utf8'))
  for (const c of v.cases) {
    const s = v.signed.find((x) => x.name === c.signed)
    const publicKey = Buffer.from(v.public_keys[s.public_key], 'hex')
    const kid = fingerprint(publicKey)
    const headers = {
      'x-kxco-envelope': 'v2', 'x-kxco-timestamp': s.timestamp, 'x-kxco-pq-kid': kid,
      'x-kxco-signature': c.header_from === 'v1' ? s.v1_hmac_header : s.hmac_header,
      'x-kxco-pq-signature': c.header_from === 'v1' ? s.v1_pq_header : s.pq_header,
    }
    if (c.event) headers['x-kxco-event'] = c.event
    if (c.delivery_id) headers['x-kxco-delivery'] = c.delivery_id
    const v2 = createVerifier({
      hmacSecret: v.hmac_secret_utf8, pqPublicKey: publicKey, pinnedKid: kid,
      required: 'either', windowSeconds: Number.MAX_SAFE_INTEGER,
    })
    const r = v2.verify(headers, c.body_utf8, { context: c.context })
    assert.equal(r.hmacOk, c.expect_hmac_ok, `${c.name} [hmac]`)
    assert.equal(r.pqOk, c.expect_pq_ok, `${c.name} [pq]`)
  }
})

test('an empty hmacSecret is refused, not used as a key', () => {
  for (const empty of [Buffer.alloc(0), new Uint8Array(0)]) {
    assert.throws(() => createVerifier({ hmacSecret: empty, required: 'hmac' }), /hmacSecret is empty/)
    assert.throws(() => createSigner({ hmacSecret: empty }), /hmacSecret is empty/)
  }
})

test('an empty hmacSecret is refused under every required policy, with a key pinned', () => {
  for (const empty of [Buffer.alloc(0), new Uint8Array(0)]) {
    for (const required of ['hmac', 'pq', 'both', 'either', undefined]) {
      assert.throws(
        () => createVerifier({ hmacSecret: empty, pqPublicKey: K87.publicKey, pinnedKid: KID87, required }),
        /hmacSecret is empty/, `required: ${required}`)
    }
  }
})
