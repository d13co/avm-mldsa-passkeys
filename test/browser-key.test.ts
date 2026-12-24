import algosdk from 'algosdk'
import { describe, expect, test } from 'vitest'
import { createBrowserKey, signWithBrowserKey } from '../src/browser-key.ts'
import { compilePasskeyLogicSig, MLDSA, type MldsaSet } from '../src/program.ts'
import { requiredFee, signWithPasskey } from '../src/signing.ts'
import { algod, FUNDED, payment, simulate } from './simulate.ts'

const minFee = 1_000n

describe.concurrent.each<{ set: MldsaSet }>([{ set: 'MLDSA44' }, { set: 'MLDSA65' }])('$set', ({ set }) => {
  test('FNet accepts what a browser key signs', async () => {
    const account = createBrowserKey(set, 'localhost')
    expect(account).toMatchObject({ set, rpId: 'localhost' })
    expect(account.publicKey).toHaveLength(MLDSA[set].publicKeyLength)
    const logicSig = await compilePasskeyLogicSig(algod, account)
    const address = logicSig.address().toString()
    const fee = requiredFee({ groupSize: 2, signers: [{ set, programLength: logicSig.logic.length }], minFee })
    const txns = [await payment(FUNDED, address, 1_000_000, fee), await payment(address, address, 0, 0)]
    algosdk.assignGroupID(txns)
    const signed = await signWithPasskey({
      set, logicSig, txns, indexes: [1], minFee,
      getAssertion: async (challenge) => signWithBrowserKey(account, challenge),
    })
    expect((await simulate(txns, signed)).failure).toBeUndefined()
  })

  test('every browser key is new', () => {
    expect(createBrowserKey(set, 'localhost').publicKey).not.toEqual(createBrowserKey(set, 'localhost').publicKey)
  })
})
