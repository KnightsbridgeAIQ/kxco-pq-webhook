/** The ML-DSA parameter sets, as the contract's `algorithm` field names them. */
export type PqAlgorithm = 'ml-dsa-65' | 'ml-dsa-87'

/**
 * The signed envelope. "v1" signs `${timestamp}.${rawBody}`. "v2" signs
 * "kxco-v2\n" + context + "\n" + timestamp + "\n" + event + "\n" + deliveryId
 * + "\n" + rawBody and sends `X-KXCO-Envelope: v2`. See docs/webhook-contract.md.
 */
export type EnvelopeVersion = 'v1' | 'v2'

/** What a v2 message was signed as: a webhook delivery or an API response. */
export type SigningContext = 'webhook' | 'response'

/** The header that marks an envelope v2 message: `X-KXCO-Envelope`. */
export const ENVELOPE_HEADER: 'X-KXCO-Envelope'

export interface SignerOpts {
  hmacSecret?: string | Buffer
  /** ML-DSA-65 (4032 bytes) or ML-DSA-87 (4896 bytes). Its length decides the header form. */
  pqSecretKey?: Buffer | Uint8Array
  /** Fingerprint of pqSecretKey's public key. Required with pqSecretKey; any other value is refused. */
  pqKid?: string
  /**
   * The matching public key, raw or hex. Optional. When given, the signer
   * checks that it belongs to pqSecretKey and that pqKid is its fingerprint.
   */
  pqPublicKey?: Buffer | Uint8Array | string
  /** Default "v1", which every receiver verifies. "v2" also signs the event, delivery id and context. */
  envelope?: EnvelopeVersion
}

export interface SignOpts {
  /** Printable ASCII under envelope v2. */
  event?: string
  /** Printable ASCII under envelope v2. */
  deliveryId?: string
  /** Default "webhook". signResponse passes "response". Signed under envelope v2 only. */
  context?: SigningContext
}

export interface Signer {
  pqKid?: string
  /** The PQ key's parameter set, when one is configured. */
  pqAlgorithm?: PqAlgorithm
  envelope: EnvelopeVersion
  sign(rawBody: string | Buffer, opts?: SignOpts): Record<string, string>
}

export function createSigner(opts: SignerOpts): Signer

export type RequiredPolicy = 'hmac' | 'pq' | 'both' | 'either'

export interface PinnedKidEntry {
  /** Must be the fingerprint of publicKey, or createVerifier throws. */
  kid: string
  /** ML-DSA-65 (1952 bytes) or ML-DSA-87 (2592 bytes), raw or hex. */
  publicKey: Buffer | Uint8Array | string
  /** The publisher's stated `algorithm` for this key. Refused if it disagrees with the key. */
  algorithm?: PqAlgorithm
}

export interface VerifierOpts {
  hmacSecret?: string | Buffer
  pqPublicKey?: Buffer | Uint8Array | string
  /** The publisher's stated `algorithm` for pqPublicKey. Refused if it disagrees with the key. */
  pqAlgorithm?: PqAlgorithm
  /** Must be the fingerprint of pqPublicKey, or createVerifier throws. */
  pinnedKid?: string
  pinnedKids?: PinnedKidEntry[]
  windowSeconds?: number
  required?: RequiredPolicy
  /** "any" (default) takes v1 and v2 messages; "v2" refuses a message without X-KXCO-Envelope: v2. */
  envelope?: 'any' | 'v2'
}

export interface VerifyResult {
  ok: boolean
  hmacOk: boolean
  pqOk: boolean
  timestampOk: boolean
  kidOk: boolean
  reason?: 'missing_pq' | 'missing_hmac' | 'timestamp_skew' | 'kid_mismatch' | 'hmac_invalid' | 'pq_invalid'
    | 'envelope_v1_refused' | 'envelope_unsupported'
  resolvedKid?: string
  /** The envelope the message used, when known. */
  envelope?: EnvelopeVersion
}

export interface VerifyOpts {
  /** The context a v2 message must have been signed under. Default "webhook"; verifiedFetch passes "response". */
  context?: SigningContext
}

export interface Verifier {
  required: RequiredPolicy
  envelope: 'any' | 'v2'
  verify(
    headers: Record<string, string | string[] | undefined> | Headers,
    rawBody: string | Buffer,
    opts?: VerifyOpts,
  ): VerifyResult
}

export function createVerifier(opts: VerifierOpts): Verifier
