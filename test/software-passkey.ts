import { sha256 } from '@noble/hashes/sha2.js'
import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import type { MldsaSet, PasskeyAssertion, ProgramParams } from '../src/program.ts'

const SIGNERS = { MLDSA44: ml_dsa44, MLDSA65: ml_dsa65 }
const CLIENT_DATA_PREFIX_LENGTH = '{"type":"webauthn.get","challenge":"'.length
const CHALLENGE_LENGTH = 43

export const utf8 = (text: string) => new TextEncoder().encode(text)
export const concat = (...parts: Uint8Array[]) => new Uint8Array(Buffer.concat(parts))

export type AssertionOverrides = {
  /** Relying party named in the authenticator data. */
  rpId?: string
  flags?: number
  type?: string
  /** JSON appended after the origin, starting with a comma. */
  extraClientData?: string
}

export type SoftwarePasskey = ProgramParams & {
  assert(challenge: Uint8Array, overrides?: AssertionOverrides): PasskeyAssertion
}

/** A stand-in for an authenticator, for tests only: it signs without asking anyone. */
export function createSoftwarePasskey(set: MldsaSet, rpId: string): SoftwarePasskey {
  const signer = SIGNERS[set]
  const { publicKey, secretKey } = signer.keygen(crypto.getRandomValues(new Uint8Array(32)))
  return {
    set,
    rpId,
    publicKey,
    assert(challenge, overrides = {}) {
      const authenticatorData = concat(
        sha256(utf8(overrides.rpId ?? rpId)),
        Uint8Array.of(overrides.flags ?? 0x05, 0, 0, 0, 1),
      )
      const clientDataJSON = utf8(
        `{"type":"${overrides.type ?? 'webauthn.get'}","challenge":"${Buffer.from(challenge).toString('base64url')}"` +
          `,"origin":"https://${rpId}","crossOrigin":false${overrides.extraClientData ?? ''}}`,
      )
      const signature = signer.sign(concat(authenticatorData, sha256(clientDataJSON)), secretKey)
      return { authenticatorData, clientDataJSON, signature }
    },
  }
}

/** Splits an assertion without any of the SDK's checks, so tests can show the program refusing it. */
export function rawArgs(assertion: PasskeyAssertion): Uint8Array[] {
  const { authenticatorData, clientDataJSON, signature } = assertion
  const challengeEnd = CLIENT_DATA_PREFIX_LENGTH + CHALLENGE_LENGTH
  return [
    authenticatorData,
    clientDataJSON.slice(CLIENT_DATA_PREFIX_LENGTH, challengeEnd),
    clientDataJSON.slice(challengeEnd),
    signature,
  ]
}
