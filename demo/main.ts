import algosdk from 'algosdk'
import { parseAccount, type SavedAccount, serializeAccount } from '../src/account.ts'
import { createBrowserKey, signWithBrowserKey } from '../src/browser-key.ts'
import { compilePasskeyLogicSig, MLDSA, type MldsaSet } from '../src/program.ts'
import { requiredFee, signWithPasskey } from '../src/signing.ts'
import { createPasskey, displayName, getAssertion } from '../src/webauthn.ts'

// Browsers only offer passkeys on secure pages.
if (!isSecureContext) location.protocol = 'https:'

const algod = new algosdk.Algodv2('', 'https://fnet-api.d13.co', '')
const STORAGE_KEY = 'mldsa-passkey-account'
/** An Ed25519 public key, and so an ordinary Algorand address, is one column of this many bytes. */
const COLUMN = 32
/** Columns of the largest key. Both sizes are drawn to the same scale. */
const MAX_COLUMNS = MLDSA.MLDSA65.publicKeyLength / COLUMN

const find = <T extends HTMLElement>(selector: string) => document.querySelector<T>(selector)!
const message = find('#message')
const help = find<HTMLDetailsElement>('#help')
const canvas = find<HTMLCanvasElement>('#key')
const sent = find<HTMLDialogElement>('#sent')

let current: { account: SavedAccount; logicSig: algosdk.LogicSig; address: string } | undefined

const inAlgo = (microalgos: bigint) => `${algosdk.microalgosToAlgos(Number(microalgos))} ALGO`
const chosenSet = () => find<HTMLInputElement>('input[name=set]:checked').value as MldsaSet

function show(content: string, isError = false) {
  message.textContent = content
  message.classList.toggle('error', isError)
  message.hidden = false
}

/** Runs what a button does, with the button or its fieldset disabled meanwhile and any error shown. */
async function run(button: HTMLButtonElement | HTMLFieldSetElement | undefined, action: () => Promise<void>): Promise<boolean> {
  if (button) button.disabled = true
  try {
    await action()
    return true
  } catch (error) {
    show(error instanceof Error ? error.message : String(error), true)
    return false
  } finally {
    if (button) button.disabled = false
  }
}

/** Draws the public key, or the space one would fill, with 32 bytes to a column. */
function drawKey(set: MldsaSet, publicKey?: Uint8Array) {
  const length = MLDSA[set].publicKeyLength
  const columns = length / COLUMN
  const style = getComputedStyle(document.documentElement)
  canvas.width = columns
  canvas.height = COLUMN
  canvas.style.width = `${(100 * columns) / MAX_COLUMNS}%`
  const context = canvas.getContext('2d')!
  context.fillStyle = style.getPropertyValue('--empty')
  context.fillRect(0, 0, columns, COLUMN)
  context.fillStyle = style.getPropertyValue('--key')
  for (let index = 0; index < length; index++) {
    const column = Math.floor(index / COLUMN)
    const row = index % COLUMN
    const empty = column === 0 ? 1 : ((column + row) % 2) * 0.12
    context.globalAlpha = publicKey ? publicKey[index]! / 255 : empty
    context.fillRect(column, row, 1, 1)
  }
  const size = `${length.toLocaleString('en')} bytes`
  canvas.classList.toggle('made', publicKey !== undefined)
  canvas.setAttribute('aria-label', publicKey ? `Your public key, ${size}` : `Space for a public key of ${size}`)
  find('#key-caption').textContent = publicKey
    ? `Your ${displayName(set)} public key, one square per byte. An ordinary Algorand key would fill one column of the ${columns}.`
    : `An ${displayName(set)} public key has ${size}, one per square. The dark column is all an ordinary Algorand key needs.`
}

async function refreshBalance() {
  const { amount } = await algod.accountInformation(current!.address).do()
  find('#balance').textContent = inAlgo(amount)
}

async function open(account: SavedAccount) {
  if (account.rpId !== location.hostname) {
    throw new Error(`This account belongs to ${account.rpId}. It can only be used there.`)
  }
  // Saved first: the public key can't be recovered if the node doesn't answer.
  localStorage.setItem(STORAGE_KEY, serializeAccount(account))
  find('#start').hidden = true
  const logicSig = account.program ? new algosdk.LogicSig(account.program) : await assemble(account)
  current = { account: { ...account, program: logicSig.logic }, logicSig, address: logicSig.address().toString() }
  localStorage.setItem(STORAGE_KEY, serializeAccount(current.account))
  drawKey(account.set, account.publicKey)
  find('#address').textContent = current.address
  find<HTMLAnchorElement>('#dispenser').search = `?account=${current.address}`
  const hasBrowserKey = 'seed' in account
  find('#passkey-note').hidden = hasBrowserKey
  find('#browser-key-note').hidden = !hasBrowserKey
  find('#send button').textContent = hasBrowserKey ? 'Send with browser key' : 'Send with passkey'
  find('#account').hidden = false
  await refreshBalance()
}

const assemble = (account: SavedAccount) =>
  compilePasskeyLogicSig(algod, account).catch((cause) => {
    throw new Error('Could not reach FNet. Your account is saved in this browser. Reload the page to try again.', { cause })
  })

function download(account: SavedAccount, address = 'new') {
  const link = document.createElement('a')
  link.href = URL.createObjectURL(new Blob([serializeAccount(account)], { type: 'application/json' }))
  link.download = `mldsa-account-${address.slice(0, 8)}.json`
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 10_000)
}

/** Sends `requested`, or with 'everything' closes the account out to `receiver` once the user agrees. */
async function sendPayment(receiver: string, requested: bigint | 'everything') {
  const { account, logicSig, address } = current!
  if (!algosdk.isValidAddress(receiver)) throw new Error('Enter a valid Algorand address to send to')
  const [params, balance] = await Promise.all([algod.getTransactionParams().do(), algod.accountInformation(address).do()])
  const { minFee } = params
  const fee = requiredFee({ groupSize: 1, signers: [{ set: account.set, programLength: logicSig.logic.length }], minFee })
  const closesOut = requested === 'everything'
  const amount = closesOut ? balance.amount - fee : requested
  if (closesOut && amount < 0n) {
    throw new Error(`The account holds ${inAlgo(balance.amount)}, which doesn't cover the fee of ${inAlgo(fee)}.`)
  }
  if (!closesOut && balance.amount < amount + fee + balance.minBalance) {
    throw new Error(
      `The account holds ${inAlgo(balance.amount)}. It needs the amount, a fee of ${inAlgo(fee)}, and ${inAlgo(balance.minBalance)} that must stay in it.`,
    )
  }
  if (closesOut && !confirm(`Send the whole balance, ${inAlgo(amount)} after the fee, to ${receiver}?`)) return
  const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
    sender: address,
    receiver,
    amount: closesOut ? 0 : amount,
    closeRemainderTo: closesOut ? receiver : undefined,
    suggestedParams: { ...params, flatFee: true, fee },
  })
  if (!('seed' in account)) show('Approve the payment with your passkey.')
  const signed = await signWithPasskey({
    set: account.set, logicSig, txns: [txn], indexes: [0], minFee,
    getAssertion: async (challenge) =>
      'seed' in account ? signWithBrowserKey(account, challenge) : getAssertion(account, challenge),
  })
  show('Sending the payment.')
  const { txid } = await algod.sendRawTransaction(signed.get(0)!).do()
  message.hidden = true
  const payment = `${inAlgo(amount)} to ${receiver.slice(0, 8)}…${receiver.slice(-4)}`
  const status = find('#sent-status')
  status.textContent = `Waiting for FNet to confirm ${payment}.`
  find<HTMLAnchorElement>('#sent-link').href = `https://fnet.algo.surf/transaction/${txid}`
  sent.showModal()
  try {
    await algosdk.waitForConfirmation(algod, txid, 10)
  } catch {
    status.textContent = `FNet hasn't confirmed ${payment} yet. Check the transaction before you send again.`
    if (!sent.open) sent.showModal()
    return
  }
  status.textContent = `FNet confirmed ${payment}.`
  await refreshBalance()
}

for (const radio of document.querySelectorAll('input[name=set]')) {
  radio.addEventListener('change', () => drawKey(chosenSet()))
}

const create = find<HTMLButtonElement>('#create')
create.addEventListener('click', async () => {
  message.hidden = true
  let account: SavedAccount | undefined
  const created = await run(create, async () => {
    account = await createPasskey(chosenSet(), location.hostname, `FNet test account, ${displayName(chosenSet())}`)
  })
  if (!created) help.open = true
  else await run(create, () => open(account!).finally(() => download(current?.account ?? account!, current?.address)))
})

const createKey = find<HTMLButtonElement>('#create-browser-key')
createKey.addEventListener('click', () => {
  message.hidden = true
  void run(createKey, () => open(createBrowserKey(chosenSet(), location.hostname)))
})

const load = find<HTMLInputElement>('#load')
load.addEventListener('change', () => run(undefined, async () => {
  const file = load.files?.[0]
  load.value = ''
  if (!file) return
  message.hidden = true
  await open(parseAccount(await file.text()))
}))

const refresh = find<HTMLButtonElement>('#refresh')
refresh.addEventListener('click', () => {
  refresh.parentElement!.after(message)
  void run(refresh, refreshBalance)
})

find('#save').addEventListener('click', () => download(current!.account, current!.address))

find('#forget').addEventListener('click', () => {
  if (!confirm('Remove this account from the browser? You need its account file to use it again.')) return
  localStorage.removeItem(STORAGE_KEY)
  location.reload()
})

const form = find<HTMLFormElement>('#send')
function send(requested: bigint | 'everything') {
  // Next to the buttons, which are far from where the message starts out.
  form.append(message)
  message.hidden = true
  void run(form.querySelector('fieldset')!, () => sendPayment(find<HTMLInputElement>('#receiver').value.trim(), requested))
}
form.addEventListener('submit', (event) => {
  event.preventDefault()
  send(BigInt(algosdk.algosToMicroalgos(find<HTMLInputElement>('#amount').valueAsNumber)))
})
find('#close-out').addEventListener('click', () => send('everything'))

sent.querySelector('button')!.addEventListener('click', () => sent.close())

drawKey(chosenSet())
const saved = localStorage.getItem(STORAGE_KEY)
if (saved) void run(undefined, () => open(parseAccount(saved)))
