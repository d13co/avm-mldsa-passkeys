import algosdk from 'algosdk'

export const algod = new algosdk.Algodv2(process.env.ALGOD_TOKEN ?? '', process.env.ALGOD_SERVER ?? 'https://fnet-api.d13.co', '')

/** A funded FNet genesis account. Simulate lets it pay without a signature; nothing is sent. */
export const FUNDED = 'BANK3D4263ARNGLX2SXSTPWX3P4DR55VZIXUJN3YVZTJIFNETZLBSIJUDY'

export type SimulateResult = { failure?: string; budget: number }

/** Simulates a group on FNet. Transactions without an entry in `signedByIndex` go in unsigned. */
export async function simulate(txns: algosdk.Transaction[], signedByIndex: Map<number, Uint8Array>): Promise<SimulateResult> {
  const group = txns.map((txn, index) => {
    const signed = signedByIndex.get(index)
    return signed ? algosdk.decodeSignedTransaction(signed) : new algosdk.SignedTransaction({ txn })
  })
  const request = new algosdk.modelsv2.SimulateRequest({
    allowEmptySignatures: true,
    txnGroups: [new algosdk.modelsv2.SimulateRequestTransactionGroup({ txns: group })],
  })
  const response = await algod.simulateTransactions(request).do()
  const result = response.txnGroups[0]!
  return {
    failure: result.failureMessage,
    budget: Math.max(...result.txnResults.map((txn) => Number(txn.logicSigBudgetConsumed ?? 0))),
  }
}

/** A payment with an exact fee. */
export async function payment(from: string, to: string, amount: number, fee: number | bigint): Promise<algosdk.Transaction> {
  const suggestedParams = await algod.getTransactionParams().do()
  return algosdk.makePaymentTxnWithSuggestedParamsFromObject({
    sender: from,
    receiver: to,
    amount,
    suggestedParams: { ...suggestedParams, flatFee: true, fee: BigInt(fee) },
  })
}
