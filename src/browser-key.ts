import { sha256 } from '@noble/hashes/sha2.js'
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js'
import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { bytesToBase64 } from 'algosdk'
import type { MldsaSet, PasskeyAssertion, ProgramParams } from './program.ts'

/** An account whose ML-DSA key the page itself holds, for anyone without an ML-DSA passkey. */
export type BrowserKeyAccount = ProgramParams & { seed: Uint8Array }

export const SEED_LENGTH = 32

const ML_DSA = { MLDSA44: ml_dsa44, MLDSA65: ml_dsa65 }

export function createBrowserKey(set: MldsaSet, rpId: string): BrowserKeyAccount {
  const seed = crypto.getRandomValues(new Uint8Array(SEED_LENGTH))
  return { set, rpId, publicKey: ML_DSA[set].keygen(seed).publicKey, seed }
}

/**
 * Signs `challenge` in the form a passkey would. Unlike a passkey it asks nobody: it only claims the
 * user presence and verification that the program checks for. Whoever can read `seed` can spend.
 */
export function signWithBrowserKey({ set, rpId, seed }: BrowserKeyAccount, challenge: Uint8Array): PasskeyAssertion {
  const presentAndVerified = 0x05
  const authenticatorData = concatBytes(sha256(utf8ToBytes(rpId)), Uint8Array.of(presentAndVerified, 0, 0, 0, 0))
  const base64url = bytesToBase64(challenge).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '')
  const clientDataJSON = utf8ToBytes(
    `{"type":"webauthn.get","challenge":"${base64url}","origin":"https://${rpId}","crossOrigin":false}`,
  )
  const { secretKey } = ML_DSA[set].keygen(seed)
  const signature = ML_DSA[set].sign(concatBytes(authenticatorData, sha256(clientDataJSON)), secretKey)
  return { authenticatorData, clientDataJSON, signature }
}
