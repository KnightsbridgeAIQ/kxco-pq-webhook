// Opinionated builders for webhook senders and receivers.
//
// Wraps the low-level helpers from `kxco-post-quantum/webhook` (`signDelivery`
// + `verifyDelivery`) so callers get a small object they can hold a reference
// to instead of threading config through every call. Adds two things the
// low-level API does NOT have:
//
//   1. A `required` policy on the verifier — the caller declares whether
//      they want HMAC, PQ, both, or either. The result includes a boolean
//      `ok` computed against that policy so middleware doesn't have to
//      re-implement the decision logic.
//
//   2. Up-front argument validation. Missing kid, wrong-length pubkey,
//      empty secret — all caught at builder time, not on the hot path.
//
// Both builders are pure JS, no I/O, no globals — suitable for use inside
// Workers / serverless / edge runtimes.

import { webhook, mlDsa, mlDsa87, fingerprint } from 'kxco-post-quantum'
import { createHash, createHmac, timingSafeEqual } from 'node:crypto'

const { signDelivery, verifyDelivery, hmacHex, pqSign, envelope } = webhook

// ── Envelope v2 ──────────────────────────────────────────────────────────────
//
// v1, the contract's original envelope, signs `${timestamp}.${rawBody}`. The
// event name and delivery id travel in headers that neither signature covers,
// and a webhook delivery and a signed API response sign the same bytes.
//
// v2 signs, as UTF-8 bytes joined by "\n" (0x0A):
//
//   "kxco-v2" \n context \n timestamp \n event \n deliveryId \n rawBody
//
// `context` is "webhook" for a delivery and "response" for a signed API
// response, so neither can be presented as the other. `event` and
// `deliveryId` are the X-KXCO-Event and X-KXCO-Delivery values, or "" when
// absent. Both are printable ASCII (0x20 to 0x7E), so no value can contain the
// separator. A v2 message carries `X-KXCO-Envelope: v2`; a message without it
// is v1. Each envelope verifies only as itself: a v1 signature relabelled v2,
// or a v2 signature with the header removed, fails.
//
// Signers default to v1, so existing receivers keep verifying. Verifiers take
// either by default and can be set to refuse v1 (`envelope: 'v2'`).

export const ENVELOPE_HEADER = 'X-KXCO-Envelope'
const V2_TAG = 'kxco-v2'
const CONTEXTS = new Set(['webhook', 'response'])
const FIELD_RE = /^[\x20-\x7e]*$/

function checkContext_(context, where) {
  if (!CONTEXTS.has(context)) {
    throw new TypeError(`${where}: context must be 'webhook' or 'response' (got ${JSON.stringify(context)})`)
  }
}

function envelopeV2_(context, timestamp, event, deliveryId, rawBody) {
  const head = Buffer.from(`${V2_TAG}\n${context}\n${timestamp}\n${event}\n${deliveryId}\n`, 'utf8')
  const body = typeof rawBody === 'string' ? Buffer.from(rawBody, 'utf8') : (Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody))
  return Buffer.concat([head, body])
}

// An empty Buffer is truthy, so it would pass for a configured secret while
// anyone can compute an HMAC under it. Buffer.from(process.env.X ?? '') gives one
// when the variable is not set.
function refuseEmptySecret_(secret, who) {
  if (secret instanceof Uint8Array && secret.length === 0) throw new TypeError(`${who}: hmacSecret is empty`)
}

function hmacHexBytes_(secret, message) {
  return createHmac('sha256', typeof secret === 'string' ? Buffer.from(secret, 'utf8') : secret).update(message).digest('hex')
}

function constantTimeStringEquals_(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false
  const x = Buffer.from(a, 'utf8')
  const y = Buffer.from(b, 'utf8')
  return x.length === y.length && timingSafeEqual(x, y)
}

const PQ_SIGNERS = {
  'ml-dsa-65': { prefix: 'ml-dsa-65=', sign: (sk, m) => mlDsa.sign(sk, m), verify: (pk, m, s) => mlDsa.verify(pk, m, s) },
  'ml-dsa-87': { prefix: 'ml-dsa-87=', sign: (sk, m) => mlDsa87.sign(sk, m), verify: (pk, m, s) => mlDsa87.verify(pk, m, s) },
}

function headerString_(value) {
  return typeof value === 'string' ? value : undefined
}

// The two ML-DSA parameter sets a PQ key can be, named as the contract's
// `algorithm` field names them. The KEY decides: its length says which set it
// is, and the set decides the header form. An ML-DSA-65 key signs and verifies
// `ml-dsa-65=<hex>` through kxco-post-quantum's webhook helpers exactly as
// before. An ML-DSA-87 key signs and verifies `ml-dsa-87=<hex>` over the same
// `timestamp.body` envelope, and only that form: a header whose prefix names
// the other set, or bare hex, fails. That is the rule kxco-post-quantum's own
// webhook module applies from the release that adds ML-DSA-87.
const PQ_SETS = Object.freeze({
  'ml-dsa-65': Object.freeze({ publicKeyBytes: 1952, secretKeyBytes: 4032 }),
  'ml-dsa-87': Object.freeze({ publicKeyBytes: 2592, secretKeyBytes: 4896 }),
})
const ML_DSA_87_PREFIX = 'ml-dsa-87='

function pqSetOf(key, field) {
  for (const [name, set] of Object.entries(PQ_SETS)) if (key?.length === set[field]) return name
  return null
}

function pqSign87(secretKey, timestamp, rawBody) {
  return ML_DSA_87_PREFIX + mlDsa87.sign(secretKey, envelope(timestamp, rawBody))
}

function verifyPq87(publicKey, timestamp, rawBody, sigHeader) {
  if (typeof sigHeader !== 'string' || !sigHeader.startsWith(ML_DSA_87_PREFIX)) return false
  return mlDsa87.verify(publicKey, envelope(timestamp, rawBody), sigHeader.slice(ML_DSA_87_PREFIX.length))
}

/**
 * @typedef {Object} SignerOpts
 * @property {string|Buffer}     [hmacSecret]   — shared HMAC-SHA-256 secret
 * @property {Buffer|Uint8Array} [pqSecretKey]  raw ML-DSA-65 (4032-byte) or ML-DSA-87 (4896-byte) secret key; its length decides the header form
 * @property {string}            [pqKid]        — fingerprint of the matching pubkey; required iff pqSecretKey, refused if it is not that fingerprint
 *
 * @typedef {Object} Signer
 * @property {(rawBody: string|Buffer, opts?: { event?: string, deliveryId?: string }) => Record<string,string>} sign
 * @property {string|undefined} pqKid
 * @property {'ml-dsa-65'|'ml-dsa-87'|undefined} pqAlgorithm  the PQ key's parameter set
 */

/**
 * Build a webhook signer. At least one of hmacSecret / pqSecretKey is required.
 *
 * @param {SignerOpts} opts
 * @returns {Signer}
 */
export function createSigner(opts) {
  if (!opts || typeof opts !== 'object') {
    throw new TypeError('createSigner: opts must be an object')
  }
  const { hmacSecret, pqSecretKey, pqKid, pqPublicKey, envelope: envelopeVersion = 'v1' } = opts
  refuseEmptySecret_(hmacSecret, 'createSigner')
  if (!hmacSecret && !pqSecretKey) {
    throw new TypeError('createSigner: at least one of { hmacSecret, pqSecretKey } is required')
  }
  if (pqSecretKey && !pqKid) {
    throw new TypeError('createSigner: pqKid is required when pqSecretKey is provided')
  }
  if (pqKid && typeof pqKid !== 'string') {
    throw new TypeError('createSigner: pqKid must be a string')
  }
  if (envelopeVersion !== 'v1' && envelopeVersion !== 'v2') {
    throw new TypeError(`createSigner: envelope must be 'v1' or 'v2' (got ${JSON.stringify(envelopeVersion)})`)
  }
  const pqAlgorithm = pqSecretKey ? pqSetOf(pqSecretKey, 'secretKeyBytes') : undefined
  if (pqSecretKey && pqAlgorithm === null) {
    throw new TypeError(
      `createSigner: pqSecretKey must be an ML-DSA-65 (4032-byte) or ML-DSA-87 (4896-byte) secret key (got ${pqSecretKey.length})`,
    )
  }
  if (pqPublicKey !== undefined) {
    if (!pqSecretKey) throw new TypeError('createSigner: pqPublicKey describes pqSecretKey, which was not provided')
    checkSignerKeyPair_(pqSecretKey, pqAlgorithm, normalisePubKey_(pqPublicKey, 'pqPublicKey', 'createSigner'), pqKid)
  }
  // The kid is always checked, not only when pqPublicKey is given: the public
  // key is recomputed from the secret key, and pqKid must be its fingerprint,
  // the same rule createVerifier applies to a pinned kid.
  if (pqSecretKey) checkSignerKid_(pqSecretKey, pqAlgorithm, pqKid)
  return {
    pqKid,
    pqAlgorithm,
    envelope: envelopeVersion,
    sign(rawBody, { event, deliveryId, context = 'webhook' } = {}) {
      if (rawBody === undefined || rawBody === null) {
        throw new TypeError('signer.sign: rawBody is required')
      }
      checkContext_(context, 'signer.sign')
      if (envelopeVersion === 'v2') return signV2_(rawBody, event, deliveryId, context)
      // Upstream `signDelivery` always calls pqSign(), so it crashes when no
      // pqSecretKey is configured. Use it only in the dual-sig case; otherwise
      // build the headers here from the lower-level helpers. Its pqSign is
      // ML-DSA-65 only, so an ML-DSA-87 key always takes the second path.
      if (hmacSecret && pqSecretKey && pqAlgorithm === 'ml-dsa-65') {
        return signDelivery({ rawBody, hmacSecret, pqSecretKey, pqKid, event, deliveryId })
      }
      const ts = Math.floor(Date.now() / 1000).toString()
      const headers = {
        'Content-Type':     'application/json',
        'X-KXCO-Timestamp': ts,
      }
      if (hmacSecret)  headers['X-KXCO-Signature']    = 'sha256=' + hmacHex(hmacSecret, ts, rawBody)
      if (pqSecretKey) {
        headers['X-KXCO-PQ-Signature'] = pqAlgorithm === 'ml-dsa-87'
          ? pqSign87(pqSecretKey, ts, rawBody)
          : pqSign(pqSecretKey, ts, rawBody)
        headers['X-KXCO-PQ-Kid']       = pqKid
      }
      if (event)      headers['X-KXCO-Event']    = event
      if (deliveryId) headers['X-KXCO-Delivery'] = deliveryId
      return headers
    },
  }

  function signV2_(rawBody, event, deliveryId, context) {
    for (const [name, value] of [['event', event], ['deliveryId', deliveryId]]) {
      if (value === undefined || value === null || value === '') continue
      if (typeof value !== 'string' || !FIELD_RE.test(value)) {
        throw new TypeError(`signer.sign: ${name} must be a string of printable ASCII characters (0x20 to 0x7E)`)
      }
    }
    const ts = Math.floor(Date.now() / 1000).toString()
    const message = envelopeV2_(context, ts, event || '', deliveryId || '', rawBody)
    const headers = {
      'Content-Type':     'application/json',
      'X-KXCO-Timestamp': ts,
      [ENVELOPE_HEADER]:  'v2',
    }
    if (hmacSecret) headers['X-KXCO-Signature'] = 'sha256=' + hmacHexBytes_(hmacSecret, message)
    if (pqSecretKey) {
      const set = PQ_SIGNERS[pqAlgorithm]
      headers['X-KXCO-PQ-Signature'] = set.prefix + set.sign(pqSecretKey, message)
      headers['X-KXCO-PQ-Kid']       = pqKid
    }
    if (event)      headers['X-KXCO-Event']    = event
    if (deliveryId) headers['X-KXCO-Delivery'] = deliveryId
    return headers
  }
}

// Every signer with a PQ key checks that pqKid is the fingerprint of the
// public key, recomputed from the secret key (FIPS 204: t = A*s1 + s2, and the
// public key is rho and t1), so a wrong kid never reaches X-KXCO-PQ-Kid.
function checkSignerKid_(secretKey, algorithm, kid) {
  const scheme = algorithm === 'ml-dsa-87' ? mlDsa87.ml_dsa87 : mlDsa.ml_dsa65
  let publicKey
  try {
    publicKey = scheme.getPublicKey(secretKey instanceof Uint8Array ? secretKey : new Uint8Array(secretKey))
  } catch {
    throw new TypeError(`createSigner: pqSecretKey is not a valid ${algorithm} secret key`)
  }
  const fp = fingerprint(publicKey)
  if (fp !== kid) {
    throw new TypeError(`createSigner: pqKid ${kid} is not the fingerprint of pqSecretKey's public key (${fp})`)
  }
}

// A signer that is given its public key checks that the key and pqKid agree,
// and that the public key belongs to the secret key: an ML-DSA secret key
// carries tr = SHAKE256(publicKey, 64 bytes) at bytes 64..128 (FIPS 204,
// skEncode), so the pair is checked without signing anything.
function checkSignerKeyPair_(secretKey, algorithm, publicKey, kid) {
  const keySet = pqSetOf(publicKey, 'publicKeyBytes')
  if (keySet !== algorithm) {
    throw new TypeError(`createSigner: pqPublicKey is an ${keySet} key but pqSecretKey is ${algorithm}`)
  }
  const tr = createHash('shake256', { outputLength: 64 }).update(publicKey).digest()
  if (!timingSafeEqual(tr, Buffer.from(secretKey.subarray(64, 128)))) {
    throw new TypeError('createSigner: pqPublicKey does not match pqSecretKey')
  }
  const fp = fingerprint(publicKey)
  if (fp !== kid) {
    throw new TypeError(`createSigner: pqKid ${kid} is not the fingerprint of pqPublicKey (${fp})`)
  }
}

/**
 * @typedef {'hmac'|'pq'|'both'|'either'} RequiredPolicy
 *
 * @typedef {Object} PinnedKidEntry
 * @property {string}                   kid       — 16 hex chars
 * @property {Buffer|Uint8Array|string} publicKey — raw ML-DSA-65 (1952-byte) or ML-DSA-87 (2592-byte) pubkey, or hex
 * @property {'ml-dsa-65'|'ml-dsa-87'}  [algorithm] — the contract's `algorithm` for this key, if the publisher states one; refused if it disagrees with the key
 *
 * @typedef {Object} VerifierOpts
 * @property {string|Buffer}     [hmacSecret]   — shared HMAC-SHA-256 secret
 * @property {Buffer|Uint8Array|string} [pqPublicKey] — raw ML-DSA-65 (1952-byte) or ML-DSA-87 (2592-byte) public key, or hex
 * @property {'ml-dsa-65'|'ml-dsa-87'} [pqAlgorithm] — the contract's `algorithm` for pqPublicKey, if known; refused if it disagrees with the key
 * @property {string}            [pinnedKid]    — required iff pqPublicKey; rejects deliveries with a different kid header
 * @property {PinnedKidEntry[]}  [pinnedKids]   — accept any kid in this set; mutually exclusive with pinnedKid/pqPublicKey
 * @property {number}            [windowSeconds=300] — max acceptable clock skew on X-KXCO-Timestamp
 * @property {RequiredPolicy}    [required='both']   — what counts as "verified": hmac only / pq only / both / either
 *
 * @typedef {Object} VerifyResult
 * @property {boolean} ok            — overall verdict, computed against `required` policy
 * @property {boolean} hmacOk        — HMAC signature matched
 * @property {boolean} pqOk          — ML-DSA signature matched, in the set the key belongs to
 * @property {boolean} timestampOk   — X-KXCO-Timestamp within windowSeconds of now
 * @property {boolean} kidOk         — X-KXCO-PQ-Kid header matched pinnedKid (true when no pubkey is configured)
 * @property {string=} reason        — when !ok, a short reason code: missing_pq | missing_hmac | timestamp_skew | kid_mismatch | hmac_invalid | pq_invalid
 * @property {string=} resolvedKid   — when pinnedKids[] is used and matched: the kid that was selected for verification
 *
 * @typedef {Object} Verifier
 * @property {(headers: Record<string,string|undefined>, rawBody: string|Buffer) => VerifyResult} verify
 * @property {RequiredPolicy} required
 */

/**
 * Build a webhook verifier.
 *
 * @param {VerifierOpts} opts
 * @returns {Verifier}
 */
export function createVerifier(opts) {
  if (!opts || typeof opts !== 'object') {
    throw new TypeError('createVerifier: opts must be an object')
  }
  const {
    hmacSecret,
    pqPublicKey,
    pinnedKid,
    pinnedKids,
    pqAlgorithm,
    windowSeconds = 300,
    required = 'both',
    envelope: envelopePolicy = 'any',
  } = opts

  if (envelopePolicy !== 'any' && envelopePolicy !== 'v2') {
    throw new TypeError(`createVerifier: envelope must be 'any' or 'v2' (got ${JSON.stringify(envelopePolicy)})`)
  }

  if (!['hmac', 'pq', 'both', 'either'].includes(required)) {
    throw new TypeError(`createVerifier: required must be one of 'hmac' | 'pq' | 'both' | 'either' (got ${JSON.stringify(required)})`)
  }
  if (pinnedKids && (pinnedKid || pqPublicKey)) {
    throw new TypeError('createVerifier: pinnedKids is mutually exclusive with pinnedKid/pqPublicKey — pick one shape')
  }
  const hasPqConfig = !!(pqPublicKey || pinnedKids)
  refuseEmptySecret_(hmacSecret, 'createVerifier')
  if (!hmacSecret && !hasPqConfig) {
    throw new TypeError('createVerifier: at least one of { hmacSecret, pqPublicKey, pinnedKids } is required')
  }
  if (pqPublicKey && !pinnedKid) {
    throw new TypeError('createVerifier: pinnedKid is required when pqPublicKey is provided')
  }
  if (required === 'hmac' && !hmacSecret) {
    throw new TypeError('createVerifier: required="hmac" but no hmacSecret provided')
  }
  if (required === 'pq' && !hasPqConfig) {
    throw new TypeError('createVerifier: required="pq" but no pqPublicKey/pinnedKids provided')
  }
  if (required === 'both' && (!hmacSecret || !hasPqConfig)) {
    throw new TypeError('createVerifier: required="both" needs hmacSecret AND a PQ key configuration')
  }
  if (typeof windowSeconds !== 'number' || windowSeconds < 0) {
    throw new TypeError('createVerifier: windowSeconds must be a non-negative number')
  }

  if (pqAlgorithm !== undefined && !pqPublicKey) {
    throw new TypeError('createVerifier: pqAlgorithm describes pqPublicKey, which was not provided')
  }

  // Normalise the single-key form.
  const pqPublicKeyBytes = pqPublicKey ? normalisePubKey_(pqPublicKey, 'pqPublicKey') : undefined
  const pqPublicKeySet = pqPublicKeyBytes
    ? checkAlgorithm_(pqAlgorithm, pqPublicKeyBytes, 'pqAlgorithm', 'pqPublicKey')
    : undefined
  if (pqPublicKeyBytes) checkKidIsFingerprint_(pinnedKid, pqPublicKeyBytes, 'pinnedKid', 'pqPublicKey')

  // Build the multi-key keystore if pinnedKids[] was provided. Map<kid, bytes>.
  let pqKeystore
  let firstKidEntry
  if (pinnedKids) {
    if (!Array.isArray(pinnedKids) || pinnedKids.length === 0) {
      throw new TypeError('createVerifier: pinnedKids must be a non-empty array')
    }
    pqKeystore = new Map()
    for (const entry of pinnedKids) {
      if (!entry || typeof entry !== 'object' || typeof entry.kid !== 'string' || !entry.publicKey) {
        throw new TypeError('createVerifier: each pinnedKids entry must be { kid: string, publicKey: hex|Buffer|Uint8Array }')
      }
      if (pqKeystore.has(entry.kid)) {
        throw new TypeError(`createVerifier: pinnedKids contains duplicate kid ${entry.kid}`)
      }
      const bytes = normalisePubKey_(entry.publicKey, `pinnedKids[${entry.kid}].publicKey`)
      const set = checkAlgorithm_(entry.algorithm, bytes, `pinnedKids[${entry.kid}].algorithm`, `pinnedKids[${entry.kid}].publicKey`)
      checkKidIsFingerprint_(entry.kid, bytes, `pinnedKids[${entry.kid}].kid`, `pinnedKids[${entry.kid}].publicKey`)
      pqKeystore.set(entry.kid, { bytes, set })
    }
    firstKidEntry = { kid: pinnedKids[0].kid, ...pqKeystore.get(pinnedKids[0].kid) }
  }

  return {
    required,
    envelope: envelopePolicy,
    verify(headers, rawBody, { context = 'webhook' } = {}) {
      checkContext_(context, 'verifier.verify')
      const lower = normaliseHeaders_(headers)

      // Which envelope the message claims. No header is v1; "v2" is v2;
      // anything else is refused before any signature is checked.
      const envelopeHeader = headerString_(lower['x-kxco-envelope'])
      const refused = (reason, envelope) =>
        ({ hmacOk: false, pqOk: false, timestampOk: false, kidOk: false, ok: false, reason, envelope })
      if (envelopeHeader !== undefined && envelopeHeader !== 'v2') return refused('envelope_unsupported')
      if (envelopeHeader === undefined && envelopePolicy === 'v2') return refused('envelope_v1_refused', 'v1')

      // Resolve which PQ key (if any) to verify against this delivery.
      let effPubKey   = pqPublicKeyBytes
      let effSet      = pqPublicKeySet
      let effPinned   = pinnedKid
      let resolvedKid
      if (pqKeystore) {
        const headerKid = lower['x-kxco-pq-kid']
        const match     = headerKid && pqKeystore.get(headerKid)
        if (match) {
          effPubKey   = match.bytes
          effSet      = match.set
          effPinned   = headerKid
          resolvedKid = headerKid
        } else {
          // No match — verifyDelivery still runs but with a pinnedKid that
          // won't match the header, so kidOk=false and policy returns
          // kid_mismatch. Use the first entry just to give verifyDelivery
          // a valid pubkey to call into (it won't be the one that matches).
          effPubKey = firstKidEntry.bytes
          effSet    = firstKidEntry.set
          effPinned = firstKidEntry.kid
        }
      }

      // The upstream verifier checks the HMAC, the timestamp and the kid, and
      // the ML-DSA-65 signature. An ML-DSA-87 key is kept away from its
      // ML-DSA-65 check and verified here, under the same conditions.
      if (envelopeHeader === 'v2') {
        const r = verifyV2_(lower, rawBody, context, effPubKey, effSet, effPinned)
        const out = { ...r, ...applyPolicy_(r, required, lower), envelope: 'v2' }
        if (resolvedKid) out.resolvedKid = resolvedKid
        return out
      }

      const is87 = effSet === 'ml-dsa-87'
      const r = verifyDelivery({
        headers:      lower,
        rawBody,
        hmacSecret,
        pqPublicKey:  is87 ? undefined : effPubKey,
        pinnedKid:    effPinned,
        windowSeconds,
      })
      if (is87) {
        const sigPq = lower['x-kxco-pq-signature']
        r.pqOk = Boolean(sigPq && r.timestampOk && r.kidOk) &&
          verifyPq87(effPubKey, lower['x-kxco-timestamp'], rawBody, sigPq)
      }
      const verdict = applyPolicy_(r, required, lower)
      const out = { ...r, ...verdict, envelope: 'v1' }
      if (resolvedKid) out.resolvedKid = resolvedKid
      return out
    },
  }

  // Envelope v2: the same four checks as v1, over the v2 message. The HMAC
  // must carry its `sha256=` prefix and the PQ signature the prefix of the
  // key's set; neither has a bare form in v2.
  function verifyV2_(lower, rawBody, context, pubKey, set, expectedKid) {
    const ts      = headerString_(lower['x-kxco-timestamp'])
    const sigHmac = headerString_(lower['x-kxco-signature'])
    const sigPq   = headerString_(lower['x-kxco-pq-signature'])
    const kid     = headerString_(lower['x-kxco-pq-kid'])
    const event   = lower['x-kxco-event'] === undefined ? '' : headerString_(lower['x-kxco-event'])
    const dlv     = lower['x-kxco-delivery'] === undefined ? '' : headerString_(lower['x-kxco-delivery'])

    const tsNum = typeof ts === 'string' && /^[0-9]+$/.test(ts) ? parseInt(ts, 10) : NaN
    const timestampOk = Number.isFinite(tsNum) && Math.abs(Date.now() / 1000 - tsNum) <= windowSeconds
    const kidOk = expectedKid ? kid === expectedKid : true
    const fieldsOk = typeof event === 'string' && typeof dlv === 'string' && FIELD_RE.test(event) && FIELD_RE.test(dlv)
    if (!timestampOk || !fieldsOk) return { hmacOk: false, pqOk: false, timestampOk, kidOk }

    const message = envelopeV2_(context, ts, event, dlv, rawBody)
    const hmacOk = Boolean(hmacSecret && sigHmac) &&
      constantTimeStringEquals_('sha256=' + hmacHexBytes_(hmacSecret, message), sigHmac)
    let pqOk = false
    if (pubKey && sigPq && kidOk) {
      const pq = PQ_SIGNERS[set]
      pqOk = sigPq.startsWith(pq.prefix) && pq.verify(pubKey, message, sigPq.slice(pq.prefix.length))
    }
    return { hmacOk, pqOk, timestampOk, kidOk }
  }
}

// The kid is defined as the first 8 bytes of SHA-256(publicKey). A pin that
// disagrees with the key it is pinned to would report a kid the key does not
// have, so it is refused when the verifier is built.
function checkKidIsFingerprint_(kid, keyBytes, kidField, keyField) {
  const fp = fingerprint(keyBytes)
  if (kid !== fp) {
    throw new TypeError(`createVerifier: ${kidField} ${kid} is not the fingerprint of ${keyField} (${fp})`)
  }
}

function normalisePubKey_(pubKey, fieldName, who = 'createVerifier') {
  const sizes = (unit, scale) =>
    `${PQ_SETS['ml-dsa-65'].publicKeyBytes * scale} ${unit} (ML-DSA-65) or ${PQ_SETS['ml-dsa-87'].publicKeyBytes * scale} ${unit} (ML-DSA-87)`
  if (typeof pubKey === 'string') {
    if (!/^[0-9a-f]+$/i.test(pubKey) || pqSetOf({ length: pubKey.length / 2 }, 'publicKeyBytes') === null) {
      throw new TypeError(`${who}: ${fieldName} hex must be ${sizes('chars', 2)} (got ${pubKey.length})`)
    }
    return Buffer.from(pubKey, 'hex')
  }
  if (pubKey instanceof Uint8Array || Buffer.isBuffer(pubKey)) {
    if (pqSetOf(pubKey, 'publicKeyBytes') === null) {
      throw new TypeError(`${who}: ${fieldName} must be ${sizes('bytes', 1)} (got ${pubKey.length})`)
    }
    return pubKey
  }
  throw new TypeError(`${who}: ${fieldName} must be a hex string, Buffer, or Uint8Array`)
}

// The key decides its set. A stated `algorithm`, the contract's field, is
// checked against it and refused if it names the other set or neither.
function checkAlgorithm_(stated, keyBytes, algField, keyField) {
  const set = pqSetOf(keyBytes, 'publicKeyBytes')
  if (stated === undefined) return set
  if (!Object.hasOwn(PQ_SETS, stated)) {
    throw new TypeError(`createVerifier: ${algField} must be 'ml-dsa-65' or 'ml-dsa-87' (got ${JSON.stringify(stated)})`)
  }
  if (stated !== set) {
    throw new TypeError(`createVerifier: ${algField} is ${stated} but ${keyField} is an ${set} key`)
  }
  return set
}

function applyPolicy_(r, required, headers) {
  const hasHmac = !!headers['x-kxco-signature']
  const hasPq   = !!headers['x-kxco-pq-signature']

  // Timestamp is checked before everything else — without a fresh timestamp
  // both signatures are over a different envelope than the one we computed,
  // so subsequent checks would mislead.
  if (!r.timestampOk) return { ok: false, reason: 'timestamp_skew' }

  switch (required) {
    case 'hmac':
      if (!hasHmac)      return { ok: false, reason: 'missing_hmac' }
      if (!r.hmacOk)     return { ok: false, reason: 'hmac_invalid' }
      return { ok: true }

    case 'pq':
      if (!hasPq)        return { ok: false, reason: 'missing_pq' }
      if (!r.kidOk)      return { ok: false, reason: 'kid_mismatch' }
      if (!r.pqOk)       return { ok: false, reason: 'pq_invalid' }
      return { ok: true }

    case 'both':
      if (!hasHmac)      return { ok: false, reason: 'missing_hmac' }
      if (!r.hmacOk)     return { ok: false, reason: 'hmac_invalid' }
      if (!hasPq)        return { ok: false, reason: 'missing_pq' }
      if (!r.kidOk)      return { ok: false, reason: 'kid_mismatch' }
      if (!r.pqOk)       return { ok: false, reason: 'pq_invalid' }
      return { ok: true }

    case 'either':
      // Defense in depth — either signature passing is enough.
      if (r.hmacOk)                            return { ok: true }
      if (hasPq && r.kidOk && r.pqOk)          return { ok: true }
      if (!hasHmac && !hasPq)                  return { ok: false, reason: 'missing_pq' }
      // Tried whichever signatures were present, none passed.
      return { ok: false, reason: hasHmac ? 'hmac_invalid' : 'pq_invalid' }
  }
}

/**
 * Header normalisation. Accepts a plain object, a Headers instance, or
 * Node's IncomingHttpHeaders. Returns a flat lowercase-key object.
 */
function normaliseHeaders_(headers) {
  if (!headers) return {}
  if (typeof headers.get === 'function') {
    // Fetch-style Headers
    const out = {}
    for (const [k, v] of headers.entries()) out[k.toLowerCase()] = v
    return out
  }
  const out = {}
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue
    out[k.toLowerCase()] = Array.isArray(v) ? v[0] : v
  }
  return out
}
