import { fileURLToPath } from 'node:url'
import algosdk from 'algosdk'
import type { Browser } from 'puppeteer-core'
import { createServer, type ViteDevServer } from 'vite'
import { afterAll, beforeAll, describe, expect, test } from 'vitest'
import { compilePasskeyLogicSig, type MldsaSet, type PasskeyAssertion } from '../src/program.ts'
import { requiredFee, signWithPasskey } from '../src/signing.ts'
import type { PasskeyAccount } from '../src/webauthn.ts'
import { addAuthenticator, launchBrowser } from './browser.ts'
import { algod, FUNDED, payment, simulate } from './simulate.ts'

const root = fileURLToPath(new URL('..', import.meta.url))
let server: ViteDevServer
const browsers: Browser[] = []

beforeAll(async () => {
  server = await createServer({
    root,
    configFile: false,
    logLevel: 'error',
    server: { host: 'localhost', port: 0, hmr: false },
    optimizeDeps: { include: ['algosdk', '@noble/hashes/sha2.js', '@noble/hashes/utils.js'], entries: [] },
    cacheDir: 'node_modules/.vite-chrome-test',
  })
  await server.listen()
}, 60_000)

afterAll(async () => {
  await Promise.all([...browsers.map((browser) => browser.close()), server?.close()])
})

/**
 * Returns a function that runs an export of src/webauthn.ts inside a page. Bytes cross over as hex.
 * Each page gets its own browser: Chrome refuses passkeys on a page without focus.
 */
async function openPage() {
  const browser = await launchBrowser()
  browsers.push(browser)
  const page = await browser.newPage()
  await page.goto(new URL('/test/blank.html', server.resolvedUrls!.local[0]).href)
  await addAuthenticator(page)
  const toHex = (value: unknown): unknown =>
    value instanceof Uint8Array
      ? { hex: Buffer.from(value).toString('hex') }
      : value && typeof value === 'object'
        ? Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, toHex(entry)]))
        : value
  const fromHex = (value: any): any =>
    typeof value?.hex === 'string'
      ? new Uint8Array(Buffer.from(value.hex, 'hex'))
      : value && typeof value === 'object'
        ? Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, fromHex(entry)]))
        : value
  return async <T>(name: string, ...args: unknown[]): Promise<T> => {
    // A string, because vitest rewrites import() inside functions.
    const result = await page.evaluate(`(async () => {
      const revive = (v) => typeof v?.hex === 'string'
        ? Uint8Array.from(v.hex.match(/../g) ?? [], (byte) => parseInt(byte, 16))
        : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, e]) => [k, revive(e)])) : v
      const plain = (v) => v instanceof Uint8Array
        ? { hex: Array.from(v, (byte) => byte.toString(16).padStart(2, '0')).join('') }
        : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, e]) => [k, plain(e)])) : v
      const module = await import('/src/webauthn.ts')
      return plain(await module[${JSON.stringify(name)}](...${JSON.stringify(args.map(toHex))}.map(revive)))
    })()`)
    return fromHex(result) as T
  }
}

describe.concurrent.each<{ set: MldsaSet }>([{ set: 'MLDSA44' }, { set: 'MLDSA65' }])('$set', ({ set }) => {
  test('a Chrome passkey is accepted on FNet', { timeout: 30_000 }, async () => {
    const inPage = await openPage()
    const account = await inPage<PasskeyAccount>('createPasskey', set, 'localhost', 'Test account')
    const logicSig = await compilePasskeyLogicSig(algod, account)
    const address = logicSig.address().toString()
    const minFee = 1_000n
    const fee = requiredFee({ groupSize: 2, signers: [{ set, programLength: logicSig.logic.length }], minFee })
    const txns = [await payment(FUNDED, address, 1_000_000, fee), await payment(address, address, 0, 0)]
    algosdk.assignGroupID(txns)
    const signed = await signWithPasskey({
      set, logicSig, txns, indexes: [1], minFee,
      getAssertion: (challenge) => inPage<PasskeyAssertion>('getAssertion', account, challenge),
    })
    expect((await simulate(txns, signed)).failure).toBeUndefined()
  })
})
