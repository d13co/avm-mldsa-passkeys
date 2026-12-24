import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { build } from 'vite'
import { afterAll, beforeAll, expect, test } from 'vitest'

let folder: string
const read = (name: string) => readFile(join(folder, name), 'utf8')

beforeAll(async () => {
  folder = await mkdtemp(join(tmpdir(), 'mldsa-build-'))
  await build({ configFile: 'vite.config.ts', logLevel: 'error', build: { outDir: folder } })
}, 30_000)

afterAll(() => rm(folder, { recursive: true }))

test("the built page carries Akita's notice and license", async () => {
  const page = await read('index.html')
  expect(page).toContain('© 2025 Akita')
  expect(page).toContain('href="/license.txt"')
  expect(await read('license.txt')).toBe(await readFile('LICENSE', 'utf8'))
})

test('the built page carries the notices of the packages in it', async () => {
  expect(await read('index.html')).toContain('href="/third-party-licenses.txt"')
  const notices = await read('third-party-licenses.txt')
  for (const name of ['algosdk', '@noble/hashes']) expect(notices).toContain(name)
  expect(notices).toContain('Permission is hereby granted')
})
