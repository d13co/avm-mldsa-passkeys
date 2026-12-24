import {
  computeGroupID,
  decodeUnsignedTransaction,
  encodeUnsignedTransaction,
  LogicSig,
  signLogicSigTransactionObject,
  type Transaction,
} from 'algosdk'
import { AUTHENTICATOR_DATA_LENGTH, CHALLENGE_LENGTH, createLogicSigArgs, MLDSA, type MldsaSet, type PasskeyAssertion } from './program.ts'

/**
 * Bytes the fee allows for the client data after the challenge. Its length is only known once the
 * passkey has signed, and the fee is part of what it signs. Browsers may add fields: Chrome has been
 * seen using 165 bytes.
 */
export const CLIENT_DATA_ALLOWANCE = 512

/** Program bytes, and separately argument bytes, that each transaction adds to the group for free. */
const FREE_BYTES_PER_TXN = 1_000
/** Every byte beyond the free ones costs this fraction of the minimum fee. */
const BYTES_PER_MIN_FEE = 10_000n

const reservedArgBytes = (set: MldsaSet) =>
  AUTHENTICATOR_DATA_LENGTH + CHALLENGE_LENGTH + CLIENT_DATA_ALLOWANCE + MLDSA[set].signatureLength

/**
 * The least the whole group must pay, in microALGO. `signers` has one entry for each transaction a
 * passkey signs, even when it is the same passkey.
 */
export function requiredFee(p: {
  groupSize: number
  signers: { set: MldsaSet; programLength: number }[]
  minFee: bigint
}): bigint {
  const free = p.groupSize * FREE_BYTES_PER_TXN
  const programBytes = p.signers.reduce((sum, signer) => sum + signer.programLength, 0)
  const argBytes = p.signers.reduce((sum, signer) => sum + reservedArgBytes(signer.set), 0)
  const pricedBytes = Math.max(0, programBytes - free) + Math.max(0, argBytes - free)
  const units = BigInt(p.groupSize) * BYTES_PER_MIN_FEE + BigInt(pricedBytes)
  return (p.minFee * units + BYTES_PER_MIN_FEE - 1n) / BYTES_PER_MIN_FEE
}

/**
 * The 32 bytes a passkey must sign to approve these transactions. Signing a group ID approves every
 * transaction in the group, so this throws unless `txns` is the complete group in its order.
 */
export function getTransactionChallenge(txns: Transaction[]): Uint8Array {
  const [first] = txns
  if (!first) throw new Error('No transactions to sign')
  if (txns.length === 1 && !first.group) return first.rawTxID()
  if (!first.group) throw new Error('Assign a group ID before signing several transactions')

  const groupId = computeGroupID(txns.map(withoutGroup))
  if (!txns.every((txn) => txn.group && isEqual(txn.group, groupId))) {
    throw new Error('These transactions are not the complete group, in order, that their group ID stands for')
  }
  return txns.length === 1 ? first.rawTxID() : groupId
}

function withoutGroup(txn: Transaction): Transaction {
  const copy = decodeUnsignedTransaction(encodeUnsignedTransaction(txn))
  copy.group = undefined
  return copy
}

const isEqual = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((byte, index) => byte === b[index])

/**
 * Signs the transactions at `indexes` with a single passkey prompt. `txns` must be the complete
 * group. Returns the encoded signed transactions by index.
 */
export async function signWithPasskey(p: {
  set: MldsaSet
  logicSig: LogicSig
  txns: Transaction[]
  indexes: number[]
  minFee: bigint
  getAssertion: (challenge: Uint8Array) => Promise<PasskeyAssertion>
}): Promise<Map<number, Uint8Array>> {
  const { set, logicSig, txns, indexes, minFee } = p
  if (!indexes.length || !indexes.every((index) => txns[index])) {
    throw new Error('indexes must point to the transactions in txns that the passkey signs')
  }
  const challenge = getTransactionChallenge(txns)
  const signers = indexes.map(() => ({ set, programLength: logicSig.logic.length }))
  const required = requiredFee({ groupSize: txns.length, signers, minFee })
  const paid = txns.reduce((sum, txn) => sum + txn.fee, 0n)
  if (paid < required) throw new Error(`Fee too low: the group pays ${paid} microALGO and needs ${required}`)

  const args = createLogicSigArgs(set, await p.getAssertion(challenge))
  const extraBytes = args.reduce((sum, arg) => sum + arg.length, 0) - reservedArgBytes(set)
  if (extraBytes > 0) {
    throw new Error(`The browser's client data is ${extraBytes} bytes over the ${CLIENT_DATA_ALLOWANCE} the fee allows for`)
  }

  const signed = new LogicSig(logicSig.logic, args)
  return new Map(indexes.map((index) => [index, signLogicSigTransactionObject(txns[index]!, signed).blob]))
}
