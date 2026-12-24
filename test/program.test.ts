import { ed25519 } from '@noble/curves/ed25519.js'
import algosdk from 'algosdk'
import { describe, expect, test } from 'vitest'
import { compilePasskeyLogicSig, createLogicSigArgs, getPasskeyTeal, type MldsaSet } from '../src/program.ts'
import { type AssertionOverrides, createSoftwarePasskey, rawArgs } from './software-passkey.ts'
import { algod, FUNDED, payment, simulate } from './simulate.ts'

const RP_ID = 'localhost'

type Tamper = AssertionOverrides & {
  challenge?: Uint8Array
  /** Client data type the passkey really signed, while the arguments claim webauthn.get. */
  signedType?: string
  editArgs?: (args: Uint8Array[]) => Uint8Array[]
}

/** Simulates [payment from a funded account, zero payment approved by a new passkey]. */
async function approve(set: MldsaSet, { challenge, signedType, editArgs = (args) => args, ...overrides }: Tamper = {}) {
  const passkey = createSoftwarePasskey(set, RP_ID)
  const { logic } = await compilePasskeyLogicSig(algod, passkey)
  const address = new algosdk.LogicSig(logic).address().toString()
  const txns = [await payment(FUNDED, address, 1_000_000, 5_000), await payment(address, address, 0, 0)]
  algosdk.assignGroupID(txns)
  const signedChallenge = challenge ?? txns[1]!.group!
  const assertion = passkey.assert(signedChallenge, overrides)
  if (signedType) assertion.signature = passkey.assert(signedChallenge, { type: signedType }).signature
  const signed = algosdk.signLogicSigTransactionObject(txns[1]!, new algosdk.LogicSig(logic, editArgs(rawArgs(assertion))))
  return simulate(txns, new Map([[1, signed.blob]]))
}

describe.concurrent.each<{ set: MldsaSet; maxBudget: number }>([
  { set: 'MLDSA44', maxBudget: 4_000 },
  { set: 'MLDSA65', maxBudget: 6_200 },
])('$set program on FNet', ({ set, maxBudget }) => {
  test('accepts an assertion over the group ID', async () => {
    const result = await approve(set)
    expect(result.failure).toBeUndefined()
    expect(result.budget).toBeGreaterThan(3_000)
    expect(result.budget).toBeLessThan(maxBudget)
  })

  test('rejects another relying party', async () => {
    expect((await approve(set, { rpId: 'evil.example' })).failure).toMatch(/assert failed/)
  })

  test('rejects presence without verification', async () => {
    expect((await approve(set, { flags: 0x01 })).failure).toMatch(/assert failed/)
  })

  test('rejects another challenge', async () => {
    expect((await approve(set, { challenge: new Uint8Array(32).fill(7) })).failure).toMatch(/assert failed/)
  })

  test('rejects a registration (webauthn.create)', async () => {
    expect((await approve(set, { signedType: 'webauthn.create' })).failure).toMatch(/rejected by logic$/)
  })

  test('rejects a flipped signature bit', async () => {
    const editArgs = (args: Uint8Array[]) => {
      const signature = args[3]!.slice()
      signature[100]! ^= 1
      return [...args.slice(0, 3), signature]
    }
    expect((await approve(set, { editArgs })).failure).toMatch(/rejected by logic$/)
  })

  test('rejects a fifth argument', async () => {
    const editArgs = (args: Uint8Array[]) => [...args, Uint8Array.of(1)]
    expect((await approve(set, { editArgs })).failure).toMatch(/was not accessed/)
  })

  test('address is never an Ed25519 point', async () => {
    const addresses = await Promise.all(
      Array.from({ length: 8 }, async () => (await compilePasskeyLogicSig(algod, createSoftwarePasskey(set, RP_ID))).address()),
    )
    for (const address of addresses) {
      expect(() => ed25519.Point.fromBytes(address.publicKey, true)).toThrow()
    }
  })

  test('getPasskeyTeal rejects a wrong key length', () => {
    const { publicKey } = createSoftwarePasskey(set, RP_ID)
    expect(() => getPasskeyTeal({ set, rpId: RP_ID, publicKey: publicKey.slice(1) })).toThrow(/1312|1952/)
  })

  test('createLogicSigArgs splits an assertion into the four arguments', () => {
    const assertion = createSoftwarePasskey(set, RP_ID).assert(new Uint8Array(32).fill(7))
    expect(createLogicSigArgs(set, assertion)).toEqual(rawArgs(assertion))
  })

  test('createLogicSigArgs rejects unverified users', () => {
    const assertion = createSoftwarePasskey(set, RP_ID).assert(new Uint8Array(32), { flags: 0x01 })
    expect(() => createLogicSigArgs(set, assertion)).toThrow(/user verification/)
  })

  test('createLogicSigArgs rejects a registration', () => {
    const assertion = createSoftwarePasskey(set, RP_ID).assert(new Uint8Array(32), { type: 'webauthn.create' })
    expect(() => createLogicSigArgs(set, assertion)).toThrow(/webauthn.get/)
  })
})
