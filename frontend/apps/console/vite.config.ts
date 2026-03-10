import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
  },
  // server.* does NOT apply to `vite preview` — without this, preview started on :4173,
  // where the registered redirect_uri and CORS allow-list no longer match.
  preview: {
    port: 5173,
  },
})
