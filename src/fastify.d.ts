import type { Verifier, VerifyResult } from './builders.js'

export interface FastifyPluginOpts {
  verifier: Verifier
  /** Verify only requests under this path prefix. Default: every route in scope. */
  prefix?: string
  /** When true, do not 401; let your handler decide. */
  throwOnFail?: boolean
}

declare module 'fastify' {
  interface FastifyRequest {
    kxcoWebhook?: VerifyResult
  }
}

declare const pqWebhookPlugin: (fastify: any, opts: FastifyPluginOpts) => Promise<void>
export default pqWebhookPlugin

import type { Signer } from './builders.js'

export interface FastifyResponseSignerOpts {
  signer: Signer
  event?: string
  /** Sign only responses on routes under this path prefix. Default: every route in scope. */
  prefix?: string
  /** When true, throw on streaming bodies. Default false: send unsigned. */
  strict?: boolean
}

export function pqResponseSignerPlugin(
  fastify: any,
  opts: FastifyResponseSignerOpts,
): Promise<void>
