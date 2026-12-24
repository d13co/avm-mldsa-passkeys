import { describe, expect, test } from 'vitest'
import { parseAccount, serializeAccount } from '../src/account.ts'
import { createBrowserKey } from '../src/browser-key.ts'
import type { MldsaSet } from '../src/program.ts'
import type { PasskeyAccount } from '../src/webauthn.ts'
import { createSoftwarePasskey } from './software-passkey.ts'

function account(set: MldsaSet): PasskeyAccount {
  const { publicKey } = createSoftwarePasskey(set, 'localhost')
  return { set, rpId: 'localhost', credentialId: crypto.getRandomValues(new Uint8Array(32)), publicKey }
}

describe.each<{ set: MldsaSet }>([{ set: 'MLDSA44' }, { set: 'MLDSA65' }])('$set', ({ set }) => {
  test('an account file round-trips', () => {
    const original = account(set)
    expect(parseAccount(serializeAccount(original))).toEqual(original)
  })

  test('an account file keeps the program', () => {
    const original = { ...account(set), program: Uint8Array.of(14, 1, 2, 3) }
    expect(parseAccount(serializeAccount(original))).toEqual(original)
  })

  test('a browser key account round-trips with its key', () => {
    const original = createBrowserKey(set, 'localhost')
    expect(parseAccount(serializeAccount(original))).toEqual(original)
  })

  test('parseAccount rejects a wrong seed length', () => {
    const broken = { ...createBrowserKey(set, 'localhost'), seed: new Uint8Array(31) }
    expect(() => parseAccount(serializeAccount(broken))).toThrow(/not an account file/)
  })

  test('parseAccount rejects a wrong key length', () => {
    const broken = { ...account(set), publicKey: new Uint8Array(100) }
    expect(() => parseAccount(serializeAccount(broken))).toThrow(/not an account file/)
  })
})

test.each([
  ['text that is not JSON', 'hello'],
  ['another JSON file', '{"name":"mldsa-passkeys"}'],
  ['null', 'null'],
  ['an unknown parameter set', serializeAccount(account('MLDSA44')).replace('MLDSA44', 'MLDSA87')],
  ['a name every object has', serializeAccount(account('MLDSA44')).replace('MLDSA44', 'toString')],
])('parseAccount rejects %s', (_name, text) => {
  expect(() => parseAccount(text)).toThrow(/not an account file/)
})
