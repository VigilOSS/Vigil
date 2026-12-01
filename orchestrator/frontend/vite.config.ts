/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const BACKEND = "127.0.0.1:18000";
const HTTP_PROXY = { target: `http://${BACKEND}`, changeOrigin: false };

export default defineConfig({
  base: "./",
  plugins: [react()],
  test: {
    // Safety net for loaded machines (src/testSetup.ts raises the
    // testing-library wait to match); tests do not rely on it.
    testTimeout: 15_000,
    setupFiles: ["./src/testSetup.ts"],
  },
  server: {
    proxy: {
      // Preserve the UI Host and Origin for the backend's same-origin check.
      "/dashboard": HTTP_PROXY,
      "/engagements": HTTP_PROXY,
      "/artifacts": HTTP_PROXY,
      "/ws": { target: `ws://${BACKEND}`, ws: true },
    },
  },
});
