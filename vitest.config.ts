import { loadEnv } from 'vite'
import { defineConfig } from 'vitest/config'

// Separate from vite.config.ts, whose root is the page rather than the tests.
export default defineConfig({
  test: { env: loadEnv('', import.meta.dirname, 'FNET_') },
})
