import { base64ToBytes, bytesToBase64 } from 'algosdk'
import { type BrowserKeyAccount, SEED_LENGTH } from './browser-key.ts'
import { MLDSA, type MldsaSet } from './program.ts'
import type { PasskeyAccount } from './webauthn.ts'

/**
 * `program` is the assembled LogicSig, whose hash is the address. Assembling it again later could give
 * another address, if the source or the assembler has changed. It is missing until FNet first answers.
 */
export type SavedAccount = (PasskeyAccount | BrowserKeyAccount) & { program?: Uint8Array }

/**
 * An account file. A passkey account is lost without it, because neither the passkey nor its signatures
 * reveal the public key that the address is made from. It is only secret for a browser key account,
 * where it holds the key itself.
 */
export function serializeAccount(account: SavedAccount): string {
  const { set, rpId, publicKey, program } = account
  const file = {
    set,
    rpId,
    ...('seed' in account
      ? { seed: bytesToBase64(account.seed) }
      : { credentialId: bytesToBase64(account.credentialId) }),
    publicKey: bytesToBase64(publicKey),
    program: program && bytesToBase64(program),
  }
  return JSON.stringify(file, null, 2)
}

export function parseAccount(json: string): SavedAccount {
  try {
    const { set, rpId, credentialId, seed, publicKey, program } = JSON.parse(json) as Record<string, unknown>
    if (typeof set !== 'string' || !Object.hasOwn(MLDSA, set)) throw new Error('Unknown parameter set')
    if (typeof rpId !== 'string' || typeof publicKey !== 'string') throw new Error('Missing fields')
    const params = { set: set as MldsaSet, rpId, publicKey: base64ToBytes(publicKey) }
    let account: SavedAccount
    if (typeof seed === 'string') account = { ...params, seed: base64ToBytes(seed) }
    else if (typeof credentialId === 'string') account = { ...params, credentialId: base64ToBytes(credentialId) }
    else throw new Error('No key to sign with')
    if ('seed' in account && account.seed.length !== SEED_LENGTH) throw new Error('Wrong seed length')
    if (typeof program === 'string') account.program = base64ToBytes(program)
    if (account.publicKey.length !== MLDSA[account.set].publicKeyLength) throw new Error('Wrong public key length')
    return account
  } catch (cause) {
    throw new Error('This is not an account file from this page', { cause })
  }
}
