import { base64ToBytes, bytesToBase64 } from 'algosdk'
import { MLDSA, type MldsaSet } from './program.ts'
import type { PasskeyAccount } from './webauthn.ts'

/**
 * An account file. It holds nothing secret, but the account is lost without it: neither the passkey
 * nor its signatures reveal the public key that the address is made from.
 */
export function serializeAccount({ set, rpId, credentialId, publicKey }: PasskeyAccount): string {
  return JSON.stringify({ set, rpId, credentialId: bytesToBase64(credentialId), publicKey: bytesToBase64(publicKey) }, null, 2)
}

export function parseAccount(json: string): PasskeyAccount {
  try {
    const { set, rpId, credentialId, publicKey } = JSON.parse(json) as Record<string, unknown>
    if (typeof set !== 'string' || !Object.hasOwn(MLDSA, set)) throw new Error('Unknown parameter set')
    if (typeof rpId !== 'string' || typeof credentialId !== 'string' || typeof publicKey !== 'string') {
      throw new Error('Missing fields')
    }
    const account = { set: set as MldsaSet, rpId, credentialId: base64ToBytes(credentialId), publicKey: base64ToBytes(publicKey) }
    if (account.publicKey.length !== MLDSA[account.set].publicKeyLength) throw new Error('Wrong public key length')
    return account
  } catch (cause) {
    throw new Error('This is not an account file from this page', { cause })
  }
}
