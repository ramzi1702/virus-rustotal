import { defineConfig } from "vitest/config";

// Unit tests of the plain TypeScript helpers (src/lib). They stub fetch and localStorage
// themselves, so the Node environment is enough: no DOM library needed.
export default defineConfig({
  test: {
    environment: "node",
    // Runs under Bun (no Node installed, oven/bun in CI): its child processes lack
    // channel.unref(), which the default "forks" pool needs. Worker threads work.
    pool: "threads",
    include: ["src/**/*.test.ts"],
  },
});
