import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import algosdk from 'algosdk'
import type { Browser, ElementHandle, Page } from 'puppeteer-core'
import { createServer, type ViteDevServer } from 'vite'
import { afterAll, beforeAll, describe, expect, test, vi } from 'vitest'
import { parseAccount, serializeAccount } from '../src/account.ts'
import { signWithBrowserKey } from '../src/browser-key.ts'
import { compilePasskeyLogicSig, type MldsaSet } from '../src/program.ts'
import { requiredFee, signWithPasskey } from '../src/signing.ts'
import { addAuthenticator, launchBrowser } from './browser.ts'
import { fund, getFnetParams, getFunder, send } from './fnet.ts'
import { algod } from './simulate.ts'
import { createSoftwarePasskey } from './software-passkey.ts'

/** Set DEMO_URL to test a page that is already being served, such as the deployed one. */
let url = process.env.DEMO_URL
let server: ViteDevServer | undefined
const browsers: Browser[] = []
const folders: string[] = []
const funder = getFunder()

beforeAll(async () => {
  if (url) return
  server = await createServer({ configFile: 'vite.config.ts', logLevel: 'error', server: { port: 0, hmr: false } })
  await server.listen()
  url = server.resolvedUrls!.local[0]!
}, 60_000)

afterAll(async () => {
  await Promise.all([...browsers.map((browser) => browser.close()), server?.close()])
  await Promise.all(folders.map((folder) => rm(folder, { recursive: true })))
})

/** Where payments go unless the visitor changes it: the FNet dispenser. */
const DISPENSER = 'DISPENSED3JTSOTAA25ZRU4RHXNS2DRZXDOC5XLMQHLKKI4RISRW324GUE'

const waitOptions = { timeout: 8_000, interval: 100 }

/** The page in its own browser, because Chrome refuses passkeys on a page without focus. */
async function openPage() {
  const [browser, folder] = await Promise.all([launchBrowser(), mkdtemp(join(tmpdir(), 'mldsa-demo-'))])
  browsers.push(browser)
  folders.push(folder)
  const session = await browser.target().createCDPSession()
  await session.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: folder })
  const page = await browser.newPage()
  const errors: string[] = []
  page.on('pageerror', (error) => errors.push(String(error)))
  page.on('console', (message) => message.type() === 'error' && errors.push(message.text()))
  await addAuthenticator(page)
  await page.goto(url!)
  // The script draws the caption last, so an empty one means the page never started.
  expect(await text(page, '#key-caption'), errors.join('\n')).not.toBe('')
  return { page, folder, errors }
}

const text = (page: Page, selector: string) => page.$eval(selector, (element) => element.textContent!.trim())
const isVisible = (page: Page, selector: string) => page.$eval(selector, (element) => (element as HTMLElement).checkVisibility())

async function shownAddress(page: Page): Promise<string> {
  return vi.waitFor(async () => {
    const address = await text(page, '#address')
    expect(algosdk.isValidAddress(address)).toBe(true)
    return address
  }, waitOptions)
}

async function createAccount(page: Page, folder: string, set: MldsaSet) {
  await page.click(`input[name=set][value=${set}]`)
  await page.click('#create')
  const address = await shownAddress(page)
  const file = await downloadedFile(folder)
  return { address, file, account: parseAccount(await readFile(file, 'utf8')) }
}

async function downloadedFile(folder: string): Promise<string> {
  return vi.waitFor(async () => {
    const name = (await readdir(folder)).find((entry) => entry.endsWith('.json'))
    expect(name).toBeDefined()
    return join(folder, name!)
  }, waitOptions)
}

/** The transaction ID linked from the open dialog, which must be on screen and close again. */
async function sentTransaction(page: Page): Promise<string> {
  const link = (await page.waitForSelector('#sent[open] a', { visible: true, timeout: 15_000 }))!
  expect(await link.isIntersectingViewport()).toBe(true)
  const [, txid] = (await link.evaluate((element) => element.href)).match(/^https:\/\/fnet\.algo\.surf\/transaction\/([A-Z2-7]{52})$/)!
  await page.click('#sent button')
  expect(await isVisible(page, '#sent')).toBe(false)
  return txid!
}

/** Funds the account, sends 0.001 ALGO from the page and checks the transaction on FNet. */
async function expectPayment(page: Page, address: string) {
  await fund(funder!, address, 110_000)
  await page.click('#refresh')
  await vi.waitFor(async () => expect(await text(page, '#balance')).toBe('0.11 ALGO'), waitOptions)
  await page.type('#amount', '0.001')
  await page.click('#send button')
  const confirmed = async () => expect(await text(page, '#sent-status')).toContain('FNet confirmed 0.001 ALGO to DISPENSE')
  await vi.waitFor(confirmed, { ...waitOptions, timeout: 30_000 })
  const txid = await sentTransaction(page)
  const sent = await algod.pendingTransactionInformation(txid).do()
  expect(sent.confirmedRound).toBeGreaterThan(0n)
  expect(sent.txn.txn.sender.toString()).toBe(address)
  expect(sent.txn.txn.payment!.receiver.toString()).toBe(DISPENSER)
  expect(sent.txn.txn.payment!.amount).toBe(1_000n)
  await returnFunds(page)
}

/** Closes the page's account back to the funder, so that a test run costs little more than its fees. */
async function returnFunds(page: Page) {
  const account = parseAccount(await page.evaluate(() => localStorage.getItem('mldsa-passkey-account')!))
  const { set } = account
  const logicSig = new algosdk.LogicSig(account.program!)
  const params = await getFnetParams()
  const { minFee } = params
  const fee = requiredFee({ groupSize: 1, signers: [{ set, programLength: logicSig.logic.length }], minFee })
  const close = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
    sender: logicSig.address(),
    receiver: funder!.addr,
    amount: 0,
    closeRemainderTo: funder!.addr,
    suggestedParams: { ...params, flatFee: true, fee },
  })
  const signed = await signWithPasskey({
    set, logicSig, txns: [close], indexes: [0], minFee,
    getAssertion: async (challenge) =>
      'seed' in account ? signWithBrowserKey(account, challenge) : assertInPage(page, account.credentialId, challenge),
  })
  await send([signed.get(0)!])
}

async function assertInPage(page: Page, credentialId: Uint8Array, challenge: Uint8Array) {
  const [authenticatorData, clientDataJSON, signature] = await page.evaluate(async (id, bytes) => {
    const publicKey: PublicKeyCredentialRequestOptions = {
      challenge: Uint8Array.from(bytes),
      allowCredentials: [{ type: 'public-key', id: Uint8Array.from(id) }],
      userVerification: 'required',
    }
    const { response } = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential
    const assertion = response as AuthenticatorAssertionResponse
    return [assertion.authenticatorData, assertion.clientDataJSON, assertion.signature].map((part) => [...new Uint8Array(part)])
  }, [...credentialId], [...challenge])
  return {
    authenticatorData: Uint8Array.from(authenticatorData!),
    clientDataJSON: Uint8Array.from(clientDataJSON!),
    signature: Uint8Array.from(signature!),
  }
}

async function loadFile(page: Page, file: string) {
  const input = (await page.$('#load')) as ElementHandle<HTMLInputElement>
  await input.uploadFile(file)
}

describe.concurrent.each<{ set: MldsaSet }>([{ set: 'MLDSA44' }, { set: 'MLDSA65' }])('$set page', ({ set }) => {
  test('the page shows the address the SDK derives', { timeout: 40_000 }, async () => {
    const { page, folder, errors } = await openPage()
    const { address, account } = await createAccount(page, folder, set)
    expect(account.set).toBe(set)
    expect(account.rpId).toBe(new URL(url!).hostname)
    expect((await compilePasskeyLogicSig(algod, account)).address().toString()).toBe(address)
    const dispenser = await page.$eval('#dispenser', (element) => (element as HTMLAnchorElement).href)
    expect(dispenser).toBe(`https://fnet-dispenser.algorand.tech/?account=${address}`)
    await vi.waitFor(async () => expect(await text(page, '#balance')).toBe('0 ALGO'), waitOptions)
    expect(errors).toEqual([])
  })

  test('clearing storage, then loading the file, restores the address', { timeout: 40_000 }, async () => {
    const { page, folder } = await openPage()
    const { address, file } = await createAccount(page, folder, set)
    await page.evaluate(() => localStorage.clear())
    await page.reload()
    expect(await isVisible(page, '#account')).toBe(false)
    await loadFile(page, file)
    expect(await shownAddress(page)).toBe(address)
    await page.reload()
    expect(await shownAddress(page)).toBe(address)
  })

  test('a payment the account cannot cover is refused before the passkey prompt', { timeout: 40_000 }, async () => {
    const { page, folder } = await openPage()
    await createAccount(page, folder, set)
    await page.evaluate(() => {
      navigator.credentials.get = () => Promise.reject(new Error('prompted'))
    })
    expect(await page.$eval('#receiver', (element) => (element as HTMLInputElement).value)).toBe(DISPENSER)
    await page.type('#amount', '0.1')
    await page.click('#send button')
    await vi.waitFor(async () => expect(await text(page, '#send #message')).toMatch(/holds 0 ALGO/), waitOptions)
  })

  test('a saved account opens without assembling its program again', { timeout: 40_000 }, async () => {
    const { page, folder } = await openPage()
    const { address, file } = await createAccount(page, folder, set)
    // A different assembler or template could give the same key another address.
    await page.setRequestInterception(true)
    page.on('request', (request) => (request.url().includes('/teal/compile') ? request.abort() : request.continue()))
    await page.reload()
    expect(await shownAddress(page)).toBe(address)
    await page.evaluate(() => localStorage.clear())
    await page.reload()
    await loadFile(page, file)
    expect(await shownAddress(page)).toBe(address)
  })

  test('an FNet outage does not lose a new account', { timeout: 40_000 }, async () => {
    const { page, folder } = await openPage()
    let outage = true
    await page.setRequestInterception(true)
    page.on('request', (request) => (outage && request.url().startsWith('https://fnet-api') ? request.abort() : request.continue()))
    const seesOutage = () => vi.waitFor(async () => expect(await text(page, '#message')).toContain('Could not reach FNet'), waitOptions)
    await page.click(`input[name=set][value=${set}]`)
    await page.click('#create')
    await seesOutage()
    await vi.waitFor(async () => expect((await readdir(folder)).filter((name) => name.endsWith('.json'))).toHaveLength(1), waitOptions)
    await page.reload()
    await seesOutage()
    // Creating another account here would replace the saved one.
    expect(await isVisible(page, '#start')).toBe(false)
    outage = false
    await page.reload()
    const address = await shownAddress(page)
    const account = parseAccount(await readFile(join(folder, (await readdir(folder))[0]!), 'utf8'))
    expect((await compilePasskeyLogicSig(algod, account)).address().toString()).toBe(address)
  })

  test('a browser key needs no authenticator and stays in this browser', { timeout: 40_000 }, async () => {
    const { page, folder } = await openPage()
    await page.evaluateOnNewDocument(() => {
      const refuse = () => Promise.reject(new Error('prompted'))
      navigator.credentials.create = refuse
      navigator.credentials.get = refuse
    })
    await page.reload()
    await page.click(`input[name=set][value=${set}]`)
    await page.click('#create-browser-key')
    const address = await shownAddress(page)
    expect(await isVisible(page, '#browser-key-note')).toBe(true)
    expect(await isVisible(page, '#passkey-note')).toBe(false)
    expect(await text(page, '#send button')).toBe('Send with browser key')
    // Its file holds the key itself, so it is only written when asked for.
    expect(await readdir(folder)).toEqual([])
    await page.reload()
    expect(await shownAddress(page)).toBe(address)
    await page.click('#save')
    const file = await downloadedFile(folder)
    await page.evaluate(() => localStorage.clear())
    await page.reload()
    await loadFile(page, file)
    expect(await shownAddress(page)).toBe(address)
  })

  test.skipIf(!funder)('sends a payment with a browser key', { timeout: 60_000 }, async () => {
    const { page } = await openPage()
    await page.click(`input[name=set][value=${set}]`)
    await page.click('#create-browser-key')
    await expectPayment(page, await shownAddress(page))
  })

  test.skipIf(!funder)('sends a payment', { timeout: 60_000 }, async () => {
    const { page, folder } = await openPage()
    const { address } = await createAccount(page, folder, set)
    expect(await isVisible(page, '#browser-key-note')).toBe(false)
    expect(await text(page, '#send button')).toBe('Send with passkey')
    await expectPayment(page, address)
  })
})

test.concurrent('an unconfirmed payment brings its link back after the dialog is closed', { timeout: 40_000 }, async () => {
  const { page } = await openPage()
  await page.click('#create-browser-key')
  await shownAddress(page)
  const txid = 'A'.repeat(52)
  const headers = { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*' }
  let isSent = false
  let fail = () => {}
  const outage = new Promise<void>((resolve) => (fail = resolve))
  await page.setRequestInterception(true)
  // Pretends the account has funds and accepts the payment, then leaves the page waiting until fail().
  page.on('request', async (request) => {
    const { pathname } = new URL(request.url())
    if (request.method() === 'OPTIONS') return request.respond({ headers })
    if (isSent) return outage.then(() => request.abort())
    if (pathname === '/v2/transactions') {
      isSent = true
      return request.respond({ headers, contentType: 'application/json', body: JSON.stringify({ txId: txid }) })
    }
    if (!pathname.startsWith('/v2/accounts/')) return request.continue()
    const account = await (await fetch(request.url())).json() as object
    await request.respond({ headers, contentType: 'application/json', body: JSON.stringify({ ...account, amount: 1_000_000 }) })
  })
  await page.type('#amount', '0.1')
  await page.click('#send button')
  expect(await sentTransaction(page)).toBe(txid)
  expect(await text(page, '#sent-status')).toContain('Waiting for FNet to confirm 0.1 ALGO')
  fail()
  await vi.waitFor(async () => expect(await text(page, '#sent-status')).toContain('Check the transaction before you send again'), waitOptions)
  expect(await sentTransaction(page)).toBe(txid)
})

test.concurrent('plain HTTP moves to HTTPS', { timeout: 40_000 }, async () => {
  const browser = await launchBrowser()
  browsers.push(browser)
  const page = await browser.newPage()
  await page.setRequestInterception(true)
  // Stands in for the deployed site: HTTP serves the page, HTTPS only records the visit.
  page.on('request', async (request) => {
    const { protocol, pathname, search } = new URL(request.url())
    if (protocol === 'https:') return request.respond({ body: 'secure' })
    const response = await fetch(new URL(pathname + search, url))
    const headers = { 'content-type': response.headers.get('content-type') ?? '' }
    await request.respond({ status: response.status, headers, body: Buffer.from(await response.arrayBuffer()) })
  })
  await page.goto('http://passkeys.example/')
  await vi.waitFor(() => expect(page.url()).toBe('https://passkeys.example/'), waitOptions)
})

test.concurrent('refuses an account file from another site', { timeout: 40_000 }, async () => {
  const { page, folder } = await openPage()
  const { publicKey } = createSoftwarePasskey('MLDSA44', 'example.com')
  const file = join(folder, 'other-site.json')
  await writeFile(file, serializeAccount({ set: 'MLDSA44', rpId: 'example.com', credentialId: new Uint8Array(16), publicKey }))
  await loadFile(page, file)
  await vi.waitFor(async () => expect(await text(page, '#message')).toContain('This account belongs to example.com'), waitOptions)
  expect(await isVisible(page, '#account')).toBe(false)
})

test.concurrent.each([
  ['NotSupportedError', 'does not support ML-DSA-44 passkeys'],
  ['NotAllowedError', 'cancelled'],
])('a failed or cancelled creation shows the help (%s)', { timeout: 40_000 }, async (name, message) => {
  const { page } = await openPage()
  expect(await page.$eval('#help', (element) => (element as HTMLDetailsElement).open)).toBe(false)
  await page.evaluate((errorName) => {
    navigator.credentials.create = () => Promise.reject(new DOMException('', errorName))
  }, name)
  await page.click('#create')
  await vi.waitFor(async () => expect(await text(page, '#message')).toContain(message), waitOptions)
  expect(await page.$eval('#help', (element) => (element as HTMLDetailsElement).open)).toBe(true)
  expect(await page.$eval('#create', (element) => (element as HTMLButtonElement).disabled)).toBe(false)
})
