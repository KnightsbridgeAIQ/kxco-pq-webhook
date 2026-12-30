# Changelog

## 1.5.4 (2027-01-04)

Security update, recommended for everyone who verifies webhooks. Advisory: GHSA-rh8c-r228-rpvr.

- **`createVerifier` and `createSigner` require a non-empty HMAC secret.** Both now throw on an empty one, so a missing setting is reported as soon as the service starts. Earlier versions accepted an empty `Buffer` or `Uint8Array`, so a verifier set to `required: 'hmac'` or `required: 'either'` and running without its secret could accept a delivery from anyone, including with an ML-DSA key pinned. The default, `required: 'both'`, also required a valid ML-DSA signature throughout. If your secret is set, everything works exactly as before.
- **Update `kxco-post-quantum` to 1.16.3 as well.** It has the same update for code that calls its `webhook` functions directly.
- **Tests.** `test/hardening.test.js` adds tests for the check, under every `required` policy.

## 1.5.3 (2026-12-23)

Code quality and examples. No change to the API or its behaviour.

- **The examples require both signatures.** Five examples (AWS Lambda, Cloudflare Workers, Express, Next.js, Vercel Edge) call `verifyDelivery` directly and accepted a delivery when either the HMAC or the ML-DSA signature verified, so HMAC alone was enough. They now require both, which is what `createVerifier` does by default (`required: 'both'`). Code copied from an example now holds the same line as the library. The Express and Next.js examples also log events as single-line JSON, so a newline inside a payload cannot forge a log entry.
- **ESLint in CI.** `npm run lint` was `node -c` over ten files, which checks syntax only. It is now ESLint 10 with its recommended rules across `src`, `test` and `examples`. Two rules are relaxed on purpose: names starting with `_` mark values kept unused deliberately, and an empty `catch` marks a failure that is expected and changes nothing.
- **Dead code removed.** `src/express.js` bound `res.json` to a variable it never used, and `src/hono.js` and `src/workers.js` imported `isStreamingBody` without calling it.

## 1.5.2 (2026-12-23)

Dependencies. No change to the API or its behaviour.

- **`kxco-post-quantum` peer dependency floor moves from `^1.13.0` to `^1.16.1`.** 1.16.1 is the release whose `signDelivery` refuses a `pqKid` that is not its key's fingerprint, and the dual-signed ML-DSA-65 path here calls it. With the floor raised, an install of this package cannot pair it with a `kxco-post-quantum` that lacks the check. Development dependency floor `^1.15.0` to `^1.16.1`.
- **`fast-check` 4.11.1 to 5.0.1 (development only).** In 5.0, `fc.assert` returns a promise and the default export is gone. `test/property.test.js` now imports the namespace and awaits every assertion; without that, a property that failed would have passed unnoticed. The harness self-test, which requires a false property to fail, now awaits the rejection. 138 tests pass.

## 1.5.1 (2026-12-23)

Security hardening. Thanks to iblitzc0de, who found this while re-testing the 1.5.0 fixes.

- **A signer refuses a pqKid that is not its key's fingerprint.** `createSigner` checked `pqKid` only when the optional `pqPublicKey` was given, so a signer built with a secret key and the wrong kid signed anyway and sent that kid in `X-KXCO-PQ-Kid`. It now recomputes the public key from `pqSecretKey` and throws when `pqKid` is not its fingerprint, the same rule `createVerifier` applies to a pinned kid since 1.5.0. A signer that was already configured correctly is unaffected; one with a wrong kid now fails when it is built instead of sending deliveries that name a key that did not sign them.
- **Tests.** `test/hardening.test.js` adds a test for the check. Two existing tests that built a signer with another key's kid now change the kid header after signing.


## 1.5.0 (2026-12-22)

Security hardening. Behaviour changes and an opt-in wire-format addition, so this is a minor release. Thanks to iblitzc0de for reporting these issues responsibly.

- **The Fastify plugins honour `prefix`.** `pqWebhookPlugin` verifies only requests under `prefix`, and `pqResponseSignerPlugin` signs only responses on routes under it. Both plugins set `skip-override`, so Fastify's own `prefix` handling never applied and the option was ignored: the hooks ran on every route in the scope. The verifier checks a request when either its matched route pattern or its requested path is under the prefix, so a prefixed route reached by another spelling (case, trailing or duplicate slashes, percent-encoding) is still verified. The signer signs only when both are. A `prefix` that is not a string starting with `/` is refused when the plugin is registered.
- **Envelope v2 (opt-in).** `createSigner({ envelope: 'v2' })` signs `"kxco-v2\n" + context + "\n" + timestamp + "\n" + event + "\n" + deliveryId + "\n" + body` and sends `X-KXCO-Envelope: v2`, so `X-KXCO-Event` and `X-KXCO-Delivery` are covered by both signatures, and `context` (`webhook` or `response`) keeps a signed API response from verifying as a webhook delivery. Under v2, event and delivery id must be printable ASCII. `signResponse` and every response-signing adapter sign under `response`; `verifiedFetch` verifies under `response`; `verifier.verify(headers, body, { context })` takes the context, `webhook` by default. `createVerifier({ envelope: 'v2' })` refuses v1 messages (`reason: 'envelope_v1_refused'`); an unknown `X-KXCO-Envelope` value is `envelope_unsupported`. The result carries `envelope`. `ENVELOPE_HEADER` is exported. Signers still default to v1 and verifiers to accepting both, so nothing changes until a sender opts in; see `docs/webhook-contract.md` for the format and the migration order. The format is shared with kxco-post-quantum 1.16.0 and kxco-pq-verifiers 1.3.0, with common vectors in `test/fixtures/envelope-v2-vectors.json`.
- **A pinned kid must be its key's fingerprint.** `createVerifier` throws when `pinnedKid` is not the fingerprint of `pqPublicKey`, or a `pinnedKids` entry's `kid` is not the fingerprint of its `publicKey`. Before, such a pin was accepted and reported as `kidOk` / `resolvedKid`. `createSigner` takes an optional `pqPublicKey`; when given, it checks that the key belongs to `pqSecretKey` and that `pqKid` is its fingerprint.
- **Tests.** `test/hardening.test.js` adds 14 tests, including the shared v2 vectors. Two existing tests that relied on a pin which was not its key's fingerprint now name the other kid in the delivery instead.


## 1.4.1 (2026-10-29)

Dependencies. No source file changed and the API is the same.

- `kxco-post-quantum` peer dependency floor moves from `^1.6.0` to `^1.13.0`, the current release.
- `kxco-post-quantum` development dependency floor moves from `^1.7.8` to `^1.13.0`.
- Development lockfile: fast-uri 4.2.2 to 4.2.3, and the copy under ajv 3.1.8 to 3.1.9 (GHSA-333x-w4r6-6crp, GHSA-wjr9-j795-jxcr, GHSA-xhq7-xmqj-769h and GHSA-w74x-v6f9-j3xg). Both are reached only through fastify in the tests and are not shipped.

## 1.4.0 (2026-10-09)

Runtime support. No change to the API or its behaviour.

**Node.js 22.12 or later is required.** `engines.node` moves from `>=20.19`
to `>=22.12`. Node 20 reached end of life on 30 April 2026. 22.12 is the
first Node 22 release that loads ES modules through `require()` without a
flag, the same property the 20.19 floor provided.

**CI tests every change on Node 22, 24 and 26.** It tested Node 20 and 22 before.

**Releases are built on Node 26**, where they were built on Node 22.
Node 26 ships npm 11.20, which already carries Trusted Publishing, so the
release job no longer downloads npm 11 separately.

## 1.3.2 (2026-10-07)

Documentation and comments. No behaviour change.

The quick start and `examples/sender.js` generate an ML-DSA-87 key, with
`mlDsa87.keypairFromMaster` under its own label, so a sender who follows them
signs `ml-dsa-87=`. The README, ASSESSMENT.md and the comments in
`src/client.js` and `src/index.js` lead with ML-DSA-87 and no longer describe
the PQ signature as ML-DSA-65 only.

The signer already treated both sets the same: an ML-DSA-87 key with an HMAC
secret sends the same headers an ML-DSA-65 key does, HMAC included. A test now pins that, so
neither set can drop the HMAC co-signature unnoticed.

To keep the old behaviour, keep signing with your ML-DSA-65 key. The key
decides the header form, and an ML-DSA-65 key still signs `ml-dsa-65=` exactly
as before.

## 1.3.1

Documentation. No source change.

The package description, the opening of the README and the keywords now say
what 1.3.0 already does: a delivery is signed and verified with ML-DSA-87 as
well as ML-DSA-65, beside the HMAC, and the compact JWS carries either. The
description now fits the 255 characters the npm registry keeps, so it no
longer ends mid-sentence. `ml-dsa-87` joins the keywords.

## 1.3.0
**ML-DSA-87 signing and verification.** A signer given an ML-DSA-87 secret key
sends `X-KXCO-PQ-Signature: ml-dsa-87=<hex>` over the same `timestamp.body`
envelope, alone or beside the HMAC, and `signer.pqAlgorithm` names the set. A
verifier given an ML-DSA-87 public key, singly or in `pinnedKids`, verifies that
form and only that form: a header whose prefix names the other set, or bare hex,
is `pq_invalid`, as is a header prefixed `ml-dsa-87=` shown to an ML-DSA-65 key. The key
decides throughout, and the size checks accept both sets. ML-DSA-65 deliveries
are produced and verified exactly as before, and a test verifies one signed by
1.2.6.

**The contract's `algorithm` field is read.** `createVerifier` takes the
publisher's stated `algorithm` as `pqAlgorithm` beside `pqPublicKey`, or as
`algorithm` on each `pinnedKids` entry, and refuses one that disagrees with the
key. The contract now defines the `ml-dsa-87=` header and what `algorithm`
means on the well-known document.

**JWS follows the key.** `signBodyJws` signs `ML-DSA-87` with an ML-DSA-87 key,
and `verifyBodyJws` requires the `alg` of the key it is given, so a token of the
other set is refused. Results carry `alg`.

The `kxco-post-quantum` development floor is now ^1.6.0, matching the peer.

## 1.2.6

Documentation. No source change.

A NOTICE file names the copyright owner, Knightsbridge Financial Ltd, trading
as KXCO, and ships in the package, so anyone who redistributes it carries the
attribution, as section 4(d) of the Apache License requires.

## 1.2.5

Documentation. No source change.

**The npm page leads with what the package proves.** The first screen now leads
with the two signatures over the same bytes, proof of origin that holds even if
the HMAC secret leaks, migration and key rotation with no flag day, the five
framework adapters, and the migration dates set by NIST, Executive Order 14412,
OMB M-26-15 and the UK NCSC.

A family table maps every KXCO package to the job it does, and a new For
institutions section sets out the operated services and how to reach us. The
evidence documents are unchanged and linked from the page.

The Fastify example now removes Fastify's built-in JSON and text parsers before
registering the plugin, so the verifier checks the exact bytes received and the
handler reads the body as a Buffer.

1.2.5 carries the 1.2.3 and 1.2.4 changes to npm: the rewritten ASSESSMENT.md,
published by the release build that now reports npm's own error as a workflow
annotation.

## 1.2.4

No source change. This exists because 1.2.3 never reached npm.

Its release build failed at the publish step, as 1.2.2's did twice before it.
The run log that would say why needs admin rights on the repository to
download, so the cause was visible as a red build and unreadable as a reason.
That is how 1.2.2 came to be published by hand from a workstation, which is
why the version on npm carries no provenance attestation while the README
claimed every release had one.

The publish step now emits npm's own error as a workflow annotation, which
anyone who can see the run can read.

## 1.2.3

Documentation. No source change.

**ASSESSMENT.md rewritten.** The previous version led with what the package
does not do and worked back from there, which described the product as a set of
gaps and buried what it actually proves. It now states the capabilities, the
evidence behind them, and where each concern is owned across the stack.

Nothing has been softened away. Facts a buyer needs are still here, stated as
scope rather than deficiency: which package owns what, what a deployment has to
supply, and what a claim is measured against. The change is which way round they
are told.

## 1.2.2

Documentation and a dependency refresh. No source change.

**ASSESSMENT.md.** Where this package's boundary falls, what cryptographic
agility it has beyond what the primitives provide, and what constrains its
lifecycle. It references the `kxco-post-quantum` evidence rather than restating
it, because a second copy of a conformance claim invites the reader to count it
twice.

**An evidence bundle.** `npm run evidence` records identity, this package's own
tests, its SBOM, registry signature verification, and the `kxco-post-quantum`
version actually installed rather than the range declared.

**`kxco-post-quantum` refreshed to 1.7.2**, from 1.6.0 in the previous
lockfile. Within the existing range, so no declared dependency changed. Tests
pass unchanged.

## 1.2.0

Additive. The `X-KXCO-*` header scheme is byte-for-byte unchanged, and the test
suite asserts that no new header appears unless a caller asks for one.

### An optional compact-JWS delivery path

`signBodyJws()`, `verifyBodyJws()` and `JWS_HEADER`, also importable from
`kxco-post-quantum-webhook/jws`. A second, independent proof of the same
delivery, using the RFC 9964 `alg` name `ML-DSA-65`.

This exists for receivers whose stack already speaks JWS — a gateway, an IdP, a
partner's verifier. For them, adding a JWS header is a config change; parsing
three bespoke headers is a project.

**The payload is detached.** The claims carry `body_sha256`, not the body.
Duplicating a webhook body into a header would double the bytes on the wire and
give a lazy verifier two copies to disagree about. The digest binds the
signature to one body and nothing else.

`iat` is checked against a 300 second window, matching `X-KXCO-Timestamp`.
`aud` and `pinnedKid` are checked when supplied. Verification fails closed on
every malformed input rather than throwing, matching `verifyDelivery`.

Requires `kxco-post-quantum` ^1.6.0, which is where the compact JWS lives.

### Corrected

The README described the package as a drop-in for HMAC "but quantum-safe".
Replaced with what is actually true: it is signed with a NIST-standardised
post-quantum algorithm. `.socket.yml` no longer says `@noble/post-quantum` was
audited by Cure53 — it was not, by Cure53 or anyone else. (The other Noble
packages were audited separately: hashes by Cure53 in Jan 2022, curves and
ciphers by Cure53 in Sep 2024.) The README's Security section already said this
correctly.

## 1.1.1

Released to carry an npm provenance attestation. **No functional change**: no
source file is touched and the dependency set is identical to the previous
version.

Earlier releases of this package have no attestation, and provenance attaches to
a version rather than to a package, so it cannot be applied retroactively. The
publish workflow now declares `id-token: write`, publishes with `--provenance`
instead of `--no-provenance`, and authenticates through an npm Trusted Publisher
binding. Verify with `npm view kxco-post-quantum-webhook dist.attestations`.

## 1.0.6 — 2026-05-28

Documentation and package description update. No API changes.

## 1.0.0 — 2026-05-24

Stable release.



## 0.3.4 — 2026-05-24

Maintenance release. No breaking changes.



## 0.3.3 — 2026-05-24

Maintenance release. No breaking changes.



## 0.3.2 — 2026-05-24

Maintenance release. No breaking changes.



## 0.3.1 â€” 2026-05-23

Maintenance release. No breaking changes.


All notable changes to this project will be documented in this file. The
format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project follows [Semantic Versioning](https://semver.org/).

## [0.3.0] â€” 2026-05-22

Phase 5 of the kxco-post-quantum evolution brief. Adds operational
support for **key rotation** under the existing wire contract. Additive:
zero behaviour change for 0.2.0 callers who don't use the new API.

### Added
- **`createVerifier({ pinnedKids: [...] })`** â€” accept an array of
  `{ kid, publicKey }` entries instead of a single `pinnedKid`. The
  verifier resolves the incoming `X-KXCO-PQ-Kid` against the keystore
  and selects the matching pubkey. `kid_mismatch` is returned (same
  reason code as the singular case) when the header kid is in neither
  entry. `pinnedKid` (singular) continues to work unchanged and is
  mutually exclusive with `pinnedKids`.
- **`resolvedKid`** field on `VerifyResult` when `pinnedKids[]` matched
  successfully â€” tells the caller which key was used for this delivery.
  Useful for logging/metrics during rotation windows.
- **`docs/webhook-contract.md`** Â§"Key rotation and history" â€” defines
  the multi-kid `.well-known/kxco-pq-pubkey` schema, the rotation
  manifest format (RFC 8785 JCS canonical, signed by outgoing key),
  and verifier semantics for `pinnedKids[]`. Language-neutral; receivers
  in Rust/Go/Python can implement against this spec.
- **`docs/key-rotation-playbook.md`** â€” operational playbook for
  routine + compromise rotation. Covers prereqs, the cutover sequence,
  drain windows, and the (interim) out-of-band approach for compromise
  scenarios pending revocation-manifest spec work.

### Tests + coverage
- 89 tests total (was 78 in 0.2.0). 11 new `pinnedKids[]` cases covering
  argument validation, single-kid signing â†’ multi-kid acceptance for
  both old + new keys, kid not in pin set, tampered body with valid kid,
  hex-string pubkey entries, `required: 'both'` with multi-kid PQ, and
  backward compatibility of the singular `pinnedKid` form.

### Companion package: `kxco-pq-cli@0.1.0`
- New separate npm package exposing `kxco-pq` binary for ops/CI use.
- Commands: `keygen`, `fingerprint`, `rotate`. The `rotate` command
  produces a signed manifest + multi-kid well-known doc ready to publish.
- Includes a subset of RFC 8785 JCS canonicalization sufficient for
  the rotation-manifest schema (strings/arrays/objects/integers; throws
  on floats so a future schema change is caught early rather than
  silently producing language-incompatible signatures).

### Wire format
- The base envelope (`${ts}.${rawBody}`), HMAC + ML-DSA-65 signature
  prefixes, and `X-KXCO-PQ-Kid` semantics are unchanged. Receivers on
  0.2.0 continue to verify deliveries from 0.3.0 senders that haven't
  rotated â€” the multi-kid path is opt-in for both sides.

### Out of scope (documented)
- **Verifier auto-refresh** of the well-known endpoint. Deferred to
  0.4.0 â€” the manual `pinnedKids[]` path is exercised in production
  first, then auto-refresh adds the trust-path mitigations on top.
- **Revocation manifests** for compromise rotation. The current spec
  bridges trust from old kid to new kid via the old key's signature,
  which assumes the old key is still trustworthy. A compromise event
  needs a different trust path; see playbook Â§3.

### Compatibility notes
- 0.3.0 is a minor bump because no existing API changed. Singular
  `pinnedKid` + `pqPublicKey` callers see zero behaviour change.
- The new `kxco-pq-cli` is a separate package (`npm install -g kxco-pq-cli`)
  and is not required to use the multi-kid verifier path.

## [0.2.0] â€” 2026-05-22

Phase 3 of the kxco-post-quantum evolution brief, scoped to Option A
(webhook 0.2.0 only; JWT package deferred indefinitely; DKIM deferred
indefinitely). No behaviour change for existing 0.1.0 users â€” every new
surface is opt-in via explicit import.

### Added
- **`pqResponseSigner`** middleware for Express, Hono, Cloudflare Workers,
  and Vercel Node Functions (subpath imports). Captures the response body
  on its way out and attaches `X-KXCO-Timestamp` / `X-KXCO-PQ-Signature` /
  `X-KXCO-PQ-Kid` (plus `X-KXCO-Signature` if HMAC is configured) over the
  canonical `${ts}.${body}` envelope. Per-route, opt-in, never global â€”
  patches the response object for THIS request only.
- **`pqResponseSignerPlugin`** Fastify plugin equivalent using Fastify's
  `onSend` hook.
- **`signResponse(signer, body, opts—)`** + **`isStreamingBody(body)`**
  helpers in the new `kxco-post-quantum-webhook/response-core` subpath for
  callers building their own framework adapter.
- **`verifiedFetch(url, init, { verifier, permissive—, fetchImpl— })`** in
  the new `kxco-post-quantum-webhook/verified-fetch` subpath. Wraps `fetch`,
  runs the verifier against the response body BEFORE handing it to the
  caller. Throws `KxcoResponseError` on bad signature (strict default) so
  unverified bytes can't leak into application logic. Returns
  `{ response, kxcoResponse }` on success; the returned `response` is
  re-wrapped so it can still be `.json()`-ed / `.text()`-ed normally.
- **`KxcoResponseError`** class with `.code`, `.kxcoResponse`, `.response`
  fields for programmatic handling of verification failures.

### Tests + coverage
- 78 tests total (was 53 in 0.1.0)
- 94.72% line coverage, 93.18% function coverage across the public surface
- New test files: `test/response-signing.test.js`, `test/verified-fetch.test.js`

### Non-goals (documented)
- README now carries an explicit "non-goals" section. JWT, JWKS, DKIM,
  hosted signing service, and any generic HTTP-security framework
  expansion are explicitly out of scope. See README for the rationale.

### Wire format
- The response-signing wire format is **identical** to the webhook wire
  format â€” same envelope (`${ts}.${body}`), same headers, same kid, same
  `required` policy. A receiver verifying webhooks from a platform can
  verify the same platform's API responses with no code change.
- The canonical spec at [docs/webhook-contract.md](./docs/webhook-contract.md)
  applies to both. The contract is forward-compatible: a signature
  produced by 0.1.0 verifies under 0.2.0 unchanged.

### Compatibility notes
- 0.2.0 is a minor bump because no existing API changed. Users on 0.1.0
  who don't import the new middleware see zero behaviour change.
- Streaming response bodies (SSE, chunked transfer) cannot be signed â€”
  the middleware buffers the body to compute the envelope. Don't mount
  the response-signing middleware on streaming routes. With `strict: true`
  the middleware throws on streaming bodies; with the default `strict: false`
  it buffers (which defeats streaming).
- Same upstream caveat from 0.1.0 still applies: `kxco-post-quantum/src/webhook.js`'s
  `signDelivery()` calls `pqSign()` unconditionally. Worked around in our
  `createSigner`; upstream bug still tracked.

## [0.1.0] â€” 2026-05-22

Initial release. Phase 2 of the [`kxco-post-quantum`](https://www.npmjs.com/package/kxco-post-quantum) evolution brief (Option B â€” webhook package).

### Added
- `createSigner({ hmacSecret, pqSecretKey, pqKid })` â€” opinionated builder for outbound webhook signers
- `createVerifier({ hmacSecret, pqPublicKey, pinnedKid, windowSeconds, required })` â€” opinionated builder for inbound verifiers, with a `required` policy (`'hmac' | 'pq' | 'both' | 'either'`) and structured failure reasons (`timestamp_skew`, `kid_mismatch`, `missing_hmac`, `missing_pq`, `hmac_invalid`, `pq_invalid`)
- `signedFetch(url, opts)` â€” one-line client SDK that signs + POSTs
- `signedEnvelope(signer, body, opts)` â€” lower-level helper returning `{ rawBody, headers }` for callers using axios/undici/their own HTTP client
- **Express adapter** (`/express`): `pqWebhook(verifier)` middleware
- **Fastify adapter** (`/fastify`): plugin with raw-body content-type parser + preHandler hook
- **Hono adapter** (`/hono`): `pqWebhook(verifier)` middleware (works on any Fetch-API runtime via `c.req.raw`)
- **Cloudflare Workers adapter** (`/workers`): `withPqWebhook(verifier, handler)` wrapper + lower-level `verifyRequest(verifier, request)`. Works in any Fetch-API environment (Workers, Deno, Bun, Vercel Edge)
- **Vercel Functions adapter** (`/vercel`): `nodePqWebhook(verifier, handler)` for the Node runtime. Edge runtime uses the Workers adapter
- Six runnable examples under `examples/` â€” one per framework + one sender
- Canonical wire-format spec under `docs/webhook-contract.md` â€” language-neutral; receivers in any language can re-implement against it without depending on this package

### Test coverage
- 53 tests covering builder validation, sign/verify roundtrips across all four `required` policies, tampering, kid mismatch, timestamp skew, header normalisation, all four framework adapters
- 95.72% line coverage, 100% function coverage on the public surface

### Known issues + caveats
- Upstream `kxco-post-quantum/src/webhook.js`'s `signDelivery()` always calls `pqSign()` even when only HMAC is configured; this would crash for HMAC-only senders. **Worked around** in `createSigner` by bypassing `signDelivery` when only one of the two secrets is present. To be filed as an upstream bug.
- Fastify is a soft dependency; the plugin only loads when `fastify` is installed. The Fastify test file skips if `fastify` isn't present.
- No browser-side examples yet â€” outbound webhook signing typically happens server-to-server, but `signedFetch` works in any Fetch-API runtime including browsers.

### License
Apache 2.0. Upstream `kxco-post-quantum` remains MIT. The split is deliberate â€” receivers of this package can audit the verification path in isolation.

[0.1.0]: https://github.com/JackKXCO/kxco-post-quantum-webhook/releases/tag/v0.1.0