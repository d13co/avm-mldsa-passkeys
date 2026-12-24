import algosdk from 'algosdk'
import { algod } from './simulate.ts'

export const GENESIS_ID = 'fnet-v1'

/** The account that pays for tests that send real transactions, or undefined when it is not set. */
export function getFunder(): algosdk.Account | undefined {
  const mnemonic = process.env.FNET_MNEMONIC
  return mnemonic ? algosdk.mnemonicToSecretKey(mnemonic) : undefined
}

/** Suggested parameters, after checking that the node really is on FNet. */
export async function getFnetParams() {
  const params = await algod.getTransactionParams().do()
  if (params.genesisID !== GENESIS_ID) throw new Error(`Expected ${GENESIS_ID}, but the node is on ${params.genesisID}`)
  return params
}

/** Sends signed transactions and returns the first one's ID once it is confirmed. */
export async function send(signed: Uint8Array[]): Promise<string> {
  const { txid } = await algod.sendRawTransaction(signed).do()
  await algosdk.waitForConfirmation(algod, txid, 8)
  return txid
}

export async function fund(funder: algosdk.Account, receiver: string, amount: number): Promise<string> {
  const suggestedParams = await getFnetParams()
  const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({ sender: funder.addr, receiver, amount, suggestedParams })
  return send([txn.signTxn(funder.sk)])
}
