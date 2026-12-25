import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [svelte()],
  // The changelogs live at the top of the repository.
  server: { fs: { allow: ["../.."] } },
  build: { target: ["chrome105", "safari16"], assetsInlineLimit: 0 },
});
