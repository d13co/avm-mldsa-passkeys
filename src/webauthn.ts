import { MLDSA, type MldsaSet, type PasskeyAssertion, type ProgramParams } from './program.ts'

export type PasskeyAccount = ProgramParams & { credentialId: Uint8Array }

/** rpIdHash (32), flags (1), counter (4), AAGUID (16). */
const CREDENTIAL_ID_LENGTH_OFFSET = 53

/**
 * How the credential's COSE key starts: a CBOR map with kty AKP, the algorithm, and the byte string
 * header of the public key. WebAuthn requires canonical CBOR, so these bytes never vary.
 */
const COSE_KEY_HEAD: Record<MldsaSet, readonly number[]> = {
  MLDSA44: [0xa3, 0x01, 0x07, 0x03, 0x38, 0x2f, 0x20, 0x59, 0x05, 0x20],
  MLDSA65: [0xa3, 0x01, 0x07, 0x03, 0x38, 0x30, 0x20, 0x59, 0x07, 0xa0],
}

export const displayName = (set: MldsaSet) => set.replace('MLDSA', 'ML-DSA-')

/** Reads the raw public key out of a registration's authenticator data. */
export function extractPublicKey(set: MldsaSet, authenticatorData: Uint8Array): Uint8Array {
  const idLengthEnd = CREDENTIAL_ID_LENGTH_OFFSET + 2
  const [high = 0, low = 0] = authenticatorData.subarray(CREDENTIAL_ID_LENGTH_OFFSET, idLengthEnd)
  const coseKey = authenticatorData.subarray(idLengthEnd + (high << 8) + low)
  const head = COSE_KEY_HEAD[set]
  const publicKey = coseKey.slice(head.length, head.length + MLDSA[set].publicKeyLength)
  if (!head.every((byte, index) => coseKey[index] === byte) || publicKey.length !== MLDSA[set].publicKeyLength) {
    throw new Error(`The authenticator did not return an ${displayName(set)} public key`)
  }
  return publicKey
}

/** Creates a passkey for this site. Must run on a page whose hostname matches `rpId`. */
export async function createPasskey(set: MldsaSet, rpId: string, userName: string): Promise<PasskeyAccount> {
  if (!navigator.credentials) throw new Error('This browser does not support passkeys')
  const refused = `No passkey was created. The request was cancelled, or this device can't make ${displayName(set)} passkeys.`
  const credential = await explainErrors(set, refused, () =>
    navigator.credentials.create({
      publicKey: {
        rp: { id: rpId, name: rpId },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: userName, displayName: userName },
        // Nothing checks the registration itself: the account is whatever key comes back.
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [{ type: 'public-key', alg: MLDSA[set].cose }],
        authenticatorSelection: { userVerification: 'required', residentKey: 'required' },
      },
    }),
  )
  const response = credential.response as AuthenticatorAttestationResponse
  const publicKey = extractPublicKey(set, new Uint8Array(response.getAuthenticatorData()))
  return { set, rpId, credentialId: new Uint8Array(credential.rawId), publicKey }
}

/** Asks the account's passkey to sign `challenge`. */
export async function getAssertion(account: PasskeyAccount, challenge: Uint8Array): Promise<PasskeyAssertion> {
  const credential = await explainErrors(account.set, 'Passkey request was cancelled or timed out', () =>
    navigator.credentials.get({
      publicKey: {
        challenge: challenge as BufferSource,
        rpId: account.rpId,
        userVerification: 'required',
        allowCredentials: [{ type: 'public-key', id: account.credentialId as BufferSource }],
      },
    }),
  )
  const response = credential.response as AuthenticatorAssertionResponse
  return {
    authenticatorData: new Uint8Array(response.authenticatorData),
    clientDataJSON: new Uint8Array(response.clientDataJSON),
    signature: new Uint8Array(response.signature),
  }
}

/** `refused` explains NotAllowedError, which browsers use for several causes without saying which. */
async function explainErrors(
  set: MldsaSet,
  refused: string,
  request: () => Promise<Credential | null>,
): Promise<PublicKeyCredential> {
  let credential: Credential | null
  try {
    credential = await request()
  } catch (error) {
    const name = error instanceof DOMException ? error.name : ''
    if (name === 'NotSupportedError') {
      throw new Error(`This authenticator does not support ${displayName(set)} passkeys`, { cause: error })
    }
    if (name === 'NotAllowedError') {
      throw new Error(refused, { cause: error })
    }
    throw error
  }
  // 1Password answers null when the user cancels, where browsers throw NotAllowedError.
  if (!credential) throw new Error(refused)
  return credential as PublicKeyCredential
}
