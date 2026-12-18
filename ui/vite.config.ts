import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { version } from "./package.json";

// Configurazione per Tauri: porta fissa, nessuna apertura del browser.
export default defineConfig({
  plugins: [react()],
  // La versione mostrata da "Informazioni" (design della beta, §2.8). Il flusso di rilascio
  // controlla che sia la stessa di Cargo e di Tauri.
  define: {
    __VERSIONE__: JSON.stringify(version),
  },
  clearScreen: false,
  server: {
    port: 5173,
    strictPort: true,
    host: "localhost",
    watch: { ignored: ["**/src-tauri/**"] },
  },
  envPrefix: ["VITE_", "TAURI_ENV_*"],
  build: {
    target: "es2022",
    sourcemap: false,
  },
});
