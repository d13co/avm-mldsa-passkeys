import { afterEach, describe, expect, test, vi } from 'vitest'
import type { MldsaSet } from '../src/program.ts'
import { createPasskey, extractPublicKey, getAssertion } from '../src/webauthn.ts'
import { concat, createSoftwarePasskey, utf8 } from './software-passkey.ts'

const RP_ID = 'localhost'
const COSE_HEAD: Record<MldsaSet, string> = { MLDSA44: 'a3010703382f20590520', MLDSA65: 'a30107033830205907a0' }
const NAME: Record<MldsaSet, string> = { MLDSA44: 'ML-DSA-44', MLDSA65: 'ML-DSA-65' }

/** Registration data as an authenticator lays it out. */
function registration(set: MldsaSet, options: { credentialId?: Uint8Array; extensions?: Uint8Array } = {}) {
  const credentialId = options.credentialId ?? new Uint8Array(32).fill(9)
  const { publicKey } = createSoftwarePasskey(set, RP_ID)
  const authenticatorData = concat(
    new Uint8Array(32), // rpIdHash
    Uint8Array.of(0x45, 0, 0, 0, 0), // flags, counter
    new Uint8Array(16), // AAGUID
    Uint8Array.of(credentialId.length >> 8, credentialId.length & 0xff),
    credentialId,
    Buffer.from(COSE_HEAD[set], 'hex'),
    publicKey,
    options.extensions ?? new Uint8Array(),
  )
  return { credentialId, publicKey, authenticatorData }
}

function stubCredentials(credentials: Partial<Record<'create' | 'get', (options: any) => Promise<unknown>>>) {
  vi.stubGlobal('navigator', { credentials })
}

const failWith = (name: string) => async () => {
  throw new DOMException('from the browser', name)
}

afterEach(() => vi.unstubAllGlobals())

describe.each<{ set: MldsaSet; other: MldsaSet; cose: number }>([
  { set: 'MLDSA44', other: 'MLDSA65', cose: -48 },
  { set: 'MLDSA65', other: 'MLDSA44', cose: -49 },
])('$set', ({ set, other, cose }) => {
  test('reads the key after the credential ID, ignoring trailing extension data', () => {
    // 300 bytes: the credential ID length needs both of its bytes.
    const { authenticatorData, publicKey } = registration(set, {
      credentialId: new Uint8Array(300).fill(9),
      extensions: utf8('extension data'),
    })
    expect(extractPublicKey(set, authenticatorData)).toEqual(publicKey)
  })

  test('rejects a COSE key of the other set', () => {
    expect(() => extractPublicKey(set, registration(other).authenticatorData)).toThrow(NAME[set])
  })

  test('rejects a truncated key', () => {
    const { authenticatorData } = registration(set)
    expect(() => extractPublicKey(set, authenticatorData.slice(0, -1))).toThrow(NAME[set])
  })

  test('createPasskey asks for this algorithm only and returns the account', async () => {
    const { credentialId, publicKey, authenticatorData } = registration(set)
    const create = vi.fn(async (_options: any) => ({
      rawId: credentialId.buffer,
      response: { getAuthenticatorData: () => authenticatorData.buffer },
    }))
    stubCredentials({ create })
    expect(await createPasskey(set, RP_ID, 'Test account')).toEqual({ set, rpId: RP_ID, credentialId, publicKey })
    const request = create.mock.calls[0]![0].publicKey
    expect(request.pubKeyCredParams).toEqual([{ type: 'public-key', alg: cose }])
    expect(request.rp.id).toBe(RP_ID)
    expect(request.user.name).toBe('Test account')
    expect(request.authenticatorSelection).toEqual({ userVerification: 'required', residentKey: 'required' })
  })

  test('getAssertion asks for this credential and returns the signed parts', async () => {
    const passkey = createSoftwarePasskey(set, RP_ID)
    const account = { set, rpId: RP_ID, publicKey: passkey.publicKey, credentialId: new Uint8Array(32).fill(9) }
    const challenge = new Uint8Array(32).fill(7)
    const assertion = passkey.assert(challenge)
    const get = vi.fn(async (_options: any) => ({
      response: {
        authenticatorData: assertion.authenticatorData.buffer,
        clientDataJSON: assertion.clientDataJSON.buffer,
        signature: assertion.signature.buffer,
      },
    }))
    stubCredentials({ get })
    expect(await getAssertion(account, challenge)).toEqual(assertion)
    const request = get.mock.calls[0]![0].publicKey
    expect(request).toMatchObject({ challenge, rpId: RP_ID, userVerification: 'required' })
    expect(request.allowCredentials).toEqual([{ type: 'public-key', id: account.credentialId }])
  })

  test('NotSupportedError explains itself', async () => {
    stubCredentials({ create: failWith('NotSupportedError') })
    await expect(createPasskey(set, RP_ID, 'x')).rejects.toThrow(`This authenticator does not support ${NAME[set]} passkeys`)
  })

  test('a browser without passkeys explains itself', async () => {
    vi.stubGlobal('navigator', {})
    await expect(createPasskey(set, RP_ID, 'x')).rejects.toThrow('This browser does not support passkeys')
  })

  test('a null credential means cancelled, as 1Password reports it', async () => {
    stubCredentials({ create: async () => null, get: async () => null })
    const account = { set, rpId: RP_ID, publicKey: new Uint8Array(), credentialId: new Uint8Array() }
    await expect(createPasskey(set, RP_ID, 'x')).rejects.toThrow('No passkey was created. The request was cancelled')
    await expect(getAssertion(account, new Uint8Array(32))).rejects.toThrow('Passkey request was cancelled')
  })

  test('NotAllowedError means cancelled, or perhaps unsupported when creating', async () => {
    stubCredentials({ create: failWith('NotAllowedError'), get: failWith('NotAllowedError') })
    const account = { set, rpId: RP_ID, publicKey: new Uint8Array(), credentialId: new Uint8Array() }
    await expect(createPasskey(set, RP_ID, 'x')).rejects.toThrow(
      `No passkey was created. The request was cancelled, or this device can't make ${NAME[set]} passkeys.`,
    )
    await expect(getAssertion(account, new Uint8Array(32))).rejects.toThrow('Passkey request was cancelled')
  })
})
