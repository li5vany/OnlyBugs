import { defineConfig } from "vitest/config";

// `npm run bench:cpu` -- fetches real feeds once and measures the CPU-bound part
// (parse + normalize + classify) per source, to size BATCH_SIZE for the 10 ms free-plan budget.
export default defineConfig({
  test: {
    include: ["scripts/**/*.cpu.ts"],
    environment: "node",
    testTimeout: 300_000,
  },
});
