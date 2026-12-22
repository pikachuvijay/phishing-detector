import { resolve } from "node:path";
import { defineConfig } from "vite";

export default defineConfig({
  publicDir: false,
  build: {
    outDir: "dist",
    emptyOutDir: false,
    target: "es2022",
    lib: {
      entry: resolve(__dirname, "src/content/cosmetic.ts"),
      name: "PhishGuardCosmetic",
      formats: ["iife"],
      fileName: () => "content/cosmetic.js",
    },
    rollupOptions: {
      output: {
        extend: true,
      },
    },
  },
});
