import algosdk from 'algosdk'
import { describe, expect, test, vi } from 'vitest'
import { compilePasskeyLogicSig, type MldsaSet } from '../src/program.ts'
import { CLIENT_DATA_ALLOWANCE, getTransactionChallenge, requiredFee, signWithPasskey } from '../src/signing.ts'
import { createSoftwarePasskey } from './software-passkey.ts'
import { algod, FUNDED, payment, simulate } from './simulate.ts'

const RP_ID = 'localhost'
const minFee = 1_000n
const programLength = { MLDSA44: 1452, MLDSA65: 2095 }

async function account(set: MldsaSet) {
  const passkey = createSoftwarePasskey(set, RP_ID)
  const logicSig = await compilePasskeyLogicSig(algod, passkey)
  return { set, passkey, logicSig, address: logicSig.address().toString() }
}

/** Client data that is exactly `length` bytes after the challenge. */
function padding(length: number): string {
  const bare = `","origin":"https://${RP_ID}","crossOrigin":false}`.length
  const field = ',"pad":""'
  return field.slice(0, -1) + 'x'.repeat(length - bare - field.length) + '"'
}

describe.concurrent.each<{ set: MldsaSet; alone: bigint; groupOf2: bigint; groupOf3: bigint }>([
  { set: 'MLDSA44', alone: 1_247n, groupOf2: 2_102n, groupOf3: 3_303n },
  { set: 'MLDSA65', alone: 1_400n, groupOf2: 2_200n, groupOf3: 3_600n },
])('$set', ({ set, alone, groupOf2, groupOf3 }) => {
  const signer = { set, programLength: programLength[set] }

  test('fee, alone', () => {
    expect(requiredFee({ groupSize: 1, signers: [signer], minFee })).toBe(alone)
  })

  test('fee, group of 2', () => {
    expect(requiredFee({ groupSize: 2, signers: [signer], minFee })).toBe(groupOf2)
  })

  test('fee, group of 3', () => {
    expect(requiredFee({ groupSize: 3, signers: [signer, signer], minFee })).toBe(groupOf3)
  })

  test('covers 512 bytes of client data', async () => {
    const { passkey, logicSig, address } = await account(set)
    const fee = requiredFee({ groupSize: 2, signers: [{ set, programLength: logicSig.logic.length }], minFee })
    const txns = [await payment(FUNDED, address, 1_000_000, fee), await payment(address, address, 0, 0)]
    algosdk.assignGroupID(txns)
    const signed = await signWithPasskey({
      set, logicSig, txns, indexes: [1], minFee,
      getAssertion: async (challenge) => passkey.assert(challenge, { extraClientData: padding(CLIENT_DATA_ALLOWANCE) }),
    })
    const args = algosdk.decodeSignedTransaction(signed.get(1)!).lsig!.args!
    expect(args[2]).toHaveLength(512)
    expect((await simulate(txns, signed)).failure).toBeUndefined()
  })

  test('one assertion signs two transactions', async () => {
    const { passkey, logicSig, address } = await account(set)
    const signers = Array(2).fill({ set, programLength: logicSig.logic.length })
    const fee = requiredFee({ groupSize: 3, signers, minFee })
    const txns = [
      await payment(FUNDED, address, 1_000_000, fee),
      await payment(address, address, 0, 0),
      await payment(address, address, 1, 0),
    ]
    algosdk.assignGroupID(txns)
    const getAssertion = vi.fn(async (challenge: Uint8Array) => passkey.assert(challenge))
    const signed = await signWithPasskey({ set, logicSig, txns, indexes: [1, 2], minFee, getAssertion })
    expect(getAssertion).toHaveBeenCalledTimes(1)
    expect([...signed.keys()]).toEqual([1, 2])
    expect((await simulate(txns, signed)).failure).toBeUndefined()
  })

  test('refuses a low fee before prompting', async () => {
    const { passkey, logicSig, address } = await account(set)
    const fee = requiredFee({ groupSize: 1, signers: [{ set, programLength: logicSig.logic.length }], minFee })
    const getAssertion = vi.fn(async (challenge: Uint8Array) => passkey.assert(challenge))
    const txns = [await payment(address, address, 0, fee - 1n)]
    await expect(signWithPasskey({ set, logicSig, txns, indexes: [0], minFee, getAssertion })).rejects.toThrow(/fee/i)
    expect(getAssertion).not.toHaveBeenCalled()
  })

  test.each<{ name: string; pick: (txns: algosdk.Transaction[]) => algosdk.Transaction[] }>([
    { name: 'part of a group', pick: ([first, second]) => [first!, second!] },
    { name: 'one member of a group', pick: ([, second]) => [second!] },
    { name: 'a reordered group', pick: ([first, second, third]) => [second!, first!, third!] },
  ])('refuses $name before prompting', async ({ pick }) => {
    const { passkey, logicSig, address } = await account(set)
    // The hidden third payment is what signing only the first two would also approve.
    const txns = [
      await payment(address, address, 0, 9_000),
      await payment(address, address, 1, 9_000),
      await payment(address, FUNDED, 500_000, 9_000),
    ]
    algosdk.assignGroupID(txns)
    const getAssertion = vi.fn(async (challenge: Uint8Array) => passkey.assert(challenge))
    const signing = signWithPasskey({ set, logicSig, txns: pick(txns), indexes: [0], minFee, getAssertion })
    await expect(signing).rejects.toThrow(/complete group/)
    expect(getAssertion).not.toHaveBeenCalled()
  })

  test.each([[[]], [[1]], [[-1]]])('refuses indexes %j before prompting', async (indexes) => {
    const { passkey, logicSig, address } = await account(set)
    const getAssertion = vi.fn(async (challenge: Uint8Array) => passkey.assert(challenge))
    const txns = [await payment(address, address, 0, 9_000)]
    await expect(signWithPasskey({ set, logicSig, txns, indexes, minFee, getAssertion })).rejects.toThrow(/indexes/)
    expect(getAssertion).not.toHaveBeenCalled()
  })

  test('refuses client data over the allowance', async () => {
    const { passkey, logicSig, address } = await account(set)
    const txns = [await payment(address, address, 0, 5_000)]
    const getAssertion = async (challenge: Uint8Array) =>
      passkey.assert(challenge, { extraClientData: padding(CLIENT_DATA_ALLOWANCE + 1) })
    await expect(signWithPasskey({ set, logicSig, txns, indexes: [0], minFee, getAssertion })).rejects.toThrow(/512/)
  })
})

test('a lone transaction uses its own ID', async () => {
  const txn = await payment(FUNDED, FUNDED, 0, 1_000)
  expect(getTransactionChallenge([txn])).toEqual(txn.rawTxID())
})

test('several transactions use their group ID', async () => {
  const txns = [await payment(FUNDED, FUNDED, 0, 1_000), await payment(FUNDED, FUNDED, 1, 1_000)]
  expect(() => getTransactionChallenge(txns)).toThrow(/group/)
  algosdk.assignGroupID(txns)
  expect(getTransactionChallenge(txns)).toEqual(txns[0]!.group)
})

test('requiredFee follows a raised minimum fee', () => {
  const signers = [{ set: 'MLDSA44' as const, programLength: 1452 }]
  expect(requiredFee({ groupSize: 1, signers, minFee: 2_000n })).toBe(2_493n)
})
