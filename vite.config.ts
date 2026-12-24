import { defineConfig } from 'vite'

export default defineConfig({
  root: 'demo',
  server: { host: 'localhost' },
  build: { outDir: '../dist', emptyOutDir: true, license: { fileName: 'third-party-licenses.txt' } },
})
