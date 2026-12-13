import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Dev UI on 61878; API calls are proxied to the arena backend on 33572.
export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 61878,
    strictPort: true,
    proxy: { "/api": "http://127.0.0.1:33572" },
  },
  build: { outDir: "dist", emptyOutDir: true },
});
