import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'

// The built files are embedded into the koru binary (crates/koru-admin/build.rs).
// `pnpm dev` proxies the API to a koru started with [admin] listen = "127.0.0.1:9090".
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    // No data: URIs or inline code: the page's CSP allows only 'self'.
    assetsInlineLimit: 0,
    sourcemap: false,
  },
  server: {
    proxy: { '/api': process.env.KORU_ADMIN ?? 'http://127.0.0.1:9090' },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['src/test-setup.ts'],
  },
})
