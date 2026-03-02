import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
  },
  // server.* NIE dotyczy `vite preview` — bez tego podgląd startował na :4173, gdzie
  // zarejestrowany redirect_uri i allow-lista CORS już nie pasują.
  preview: {
    port: 5173,
  },
})
