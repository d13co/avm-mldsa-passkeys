/** Sends real FNet transactions from throwaway ML-DSA-44 and ML-DSA-65 passkey accounts. */
import algosdk from 'algosdk'
import { compilePasskeyLogicSig, type MldsaSet } from '../src/program.ts'
import { requiredFee, signWithPasskey } from '../src/signing.ts'
import { fund, getFnetParams, getFunder, send } from '../test/fnet.ts'
import { algod } from '../test/simulate.ts'
import { createSoftwarePasskey } from '../test/software-passkey.ts'

async function smoke(funder: algosdk.Account, set: MldsaSet) {
  const report = (step: string, txid: string) =>
    console.log(`${set} ${step}: https://lora.algokit.io/fnet/transaction/${txid}`)
  const passkey = createSoftwarePasskey(set, 'localhost')
  const logicSig = await compilePasskeyLogicSig(algod, passkey)
  const address = logicSig.address().toString()
  const signer = { set, programLength: logicSig.logic.length }
  const getAssertion = async (challenge: Uint8Array) => passkey.assert(challenge)

  report('funded', await fund(funder, address, 300_000))

  const params = { ...(await getFnetParams()), flatFee: true }
  const minFee = params.minFee
  const group = algosdk.assignGroupID([
    algosdk.makePaymentTxnWithSuggestedParamsFromObject({
      sender: funder.addr,
      receiver: funder.addr,
      amount: 0,
      suggestedParams: { ...params, fee: requiredFee({ groupSize: 2, signers: [signer], minFee }) },
    }),
    algosdk.makePaymentTxnWithSuggestedParamsFromObject({
      sender: address,
      receiver: funder.addr,
      amount: 1_000,
      suggestedParams: { ...params, fee: 0 },
    }),
  ])
  const grouped = await signWithPasskey({ set, logicSig, txns: group, indexes: [1], minFee, getAssertion })
  report('group, fee paid by the funder', await send([group[0]!.signTxn(funder.sk), grouped.get(1)!]))

  const close = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
    sender: address,
    receiver: funder.addr,
    amount: 0,
    closeRemainderTo: funder.addr,
    suggestedParams: { ...params, fee: requiredFee({ groupSize: 1, signers: [signer], minFee }) },
  })
  const alone = await signWithPasskey({ set, logicSig, txns: [close], indexes: [0], minFee, getAssertion })
  report('alone, closing the account', await send([alone.get(0)!]))

  const { amount } = await algod.accountInformation(address).do()
  if (amount !== 0n) throw new Error(`${set}: ${address} still holds ${amount} microALGO`)
}

const funder = getFunder()
if (!funder) throw new Error('Set FNET_MNEMONIC to a funded FNet account, for example in .env')
await getFnetParams()
await Promise.all([smoke(funder, 'MLDSA44'), smoke(funder, 'MLDSA65')])
console.log('All transactions confirmed and both accounts are empty.')
