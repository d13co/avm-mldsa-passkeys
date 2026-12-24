/**
 * The ML-DSA passkey LogicSig: an Algorand account controlled by one WebAuthn passkey.
 *
 * Derived from Akita's Secp256r1Passkey LogicSig (Copyright © 2025, Akita), modified to verify
 * ML-DSA-44 and ML-DSA-65. The Akita Business Source License in LICENSE applies.
 */
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js'
import { type Algodv2, base64ToBytes, LogicSig } from 'algosdk'

export type MldsaSet = 'MLDSA44' | 'MLDSA65'

/** COSE algorithm identifiers (RFC 9964) and FIPS 204 sizes in bytes. */
export const MLDSA: Record<MldsaSet, { cose: number; publicKeyLength: number; signatureLength: number }> = {
  MLDSA44: { cose: -48, publicKeyLength: 1312, signatureLength: 2420 },
  MLDSA65: { cose: -49, publicKeyLength: 1952, signatureLength: 3309 },
}

export type ProgramParams = {
  set: MldsaSet
  /** WebAuthn relying party ID: the site the passkey belongs to. Part of the account's address. */
  rpId: string
  publicKey: Uint8Array
}

/** The parts of a WebAuthn assertion the program needs, as the browser returned them. */
export type PasskeyAssertion = {
  authenticatorData: Uint8Array
  clientDataJSON: Uint8Array
  signature: Uint8Array
}

/** Browsers must start an assertion's client data with exactly this, followed by the challenge. */
const CLIENT_DATA_PREFIX = '{"type":"webauthn.get","challenge":"'
/** What must follow the challenge. */
const CLIENT_DATA_ORIGIN = '","origin":"'
/** A 32-byte challenge in unpadded base64url. */
export const CHALLENGE_LENGTH = 43
/** rpIdHash (32), flags (1), signature counter (4). */
export const AUTHENTICATOR_DATA_LENGTH = 37

const FLAGS_OFFSET = 32
/** User present (0x01) and user verified (0x04). */
const REQUIRED_FLAGS = 0x05

/**
 * Arguments: 0 authenticator data, 1 challenge, 2 the rest of the client data, 3 signature.
 *
 * Raw TEAL because Puya has no `mldsa_verify` yet. Leave the assembler's automatic salt on: it keeps
 * the address from being an Ed25519 public key, which a quantum attacker could find a key for.
 */
const TEAL = `#pragma version 14
// The assertion was made for this relying party
arg_0
extract 0 32
pushbytes TMPL_RPID_HASH
==
assert

// The user was present and verified
arg_0
pushint ${FLAGS_OFFSET}
getbyte
pushint ${REQUIRED_FLAGS}
&
pushint ${REQUIRED_FLAGS}
==
assert

// The challenge is the group ID, or the transaction ID when there is no group
arg_1
base64_decode URLEncoding
txn TxID
global GroupID
global GroupSize
pushint 1
>
select
==
assert

// The challenge ends where argument 1 ends
arg_2
extract 0 ${CLIENT_DATA_ORIGIN.length}
pushbytes ${JSON.stringify(CLIENT_DATA_ORIGIN)}
==
assert

// The passkey signed authenticatorData || sha256(clientDataJSON)
arg_0
pushbytes ${JSON.stringify(CLIENT_DATA_PREFIX)}
arg_1
concat
arg_2
concat
sha256
concat
arg_3
pushbytes TMPL_PUBLIC_KEY
pushbytes 0x // empty ML-DSA context
mldsa_verify TMPL_SET
`

export function getPasskeyTeal({ set, rpId, publicKey }: ProgramParams): string {
  const { publicKeyLength } = MLDSA[set]
  if (publicKey.length !== publicKeyLength) {
    throw new Error(`${set} public key must be ${publicKeyLength} bytes, got ${publicKey.length}`)
  }
  return TEAL.replace('TMPL_RPID_HASH', `0x${bytesToHex(sha256(utf8ToBytes(rpId)))}`)
    .replace('TMPL_PUBLIC_KEY', `0x${bytesToHex(publicKey)}`)
    .replace('TMPL_SET', set)
}

/** Assembles the program on `algod`, which is trusted to return the program it was given. */
export async function compilePasskeyLogicSig(algod: Algodv2, params: ProgramParams): Promise<LogicSig> {
  const { result } = await algod.compile(getPasskeyTeal(params)).do()
  return new LogicSig(base64ToBytes(result))
}

export function createLogicSigArgs(set: MldsaSet, assertion: PasskeyAssertion): Uint8Array[] {
  const { authenticatorData, clientDataJSON, signature } = assertion
  const { signatureLength } = MLDSA[set]
  if (signature.length !== signatureLength) {
    throw new Error(`${set} signature must be ${signatureLength} bytes, got ${signature.length}`)
  }
  if (((authenticatorData[FLAGS_OFFSET] ?? 0) & REQUIRED_FLAGS) !== REQUIRED_FLAGS) {
    throw new Error('The passkey signed without user verification')
  }
  const prefix = new TextDecoder().decode(clientDataJSON.subarray(0, CLIENT_DATA_PREFIX.length))
  if (prefix !== CLIENT_DATA_PREFIX) {
    throw new Error('Client data does not start with a webauthn.get challenge')
  }
  const challengeEnd = CLIENT_DATA_PREFIX.length + CHALLENGE_LENGTH
  return [
    authenticatorData,
    clientDataJSON.slice(CLIENT_DATA_PREFIX.length, challengeEnd),
    clientDataJSON.slice(challengeEnd),
    signature,
  ]
}
