// Micro-profile: parse vs classify split for one feed (`npx vitest run --config vitest.bench.config.ts scripts/profile.cpu.ts`).
import { it } from "vitest";
import { classify } from "../src/shared/classify";
import { SOURCE_BY_ID } from "../src/shared/sources";
import { entriesToRaw } from "../src/worker/adapters/rss";
import { parseFeed } from "../src/worker/feed";

it("profiles parse vs classify", async () => {
  for (const id of (process.env.PROFILE_SOURCES ?? "cisco-psirt,drupal,gke-bulletins,status-github").split(",")) {
    const src = SOURCE_BY_ID.get(id)!;
    const res = await fetch(src.url, { headers: { "user-agent": "OnlyBugs/0.1 feed-reader" } });
    const text = (await res.text()).slice(0, src.maxBytes ?? 400_000);
    let parseMs = Infinity;
    let classMs = Infinity;
    let n = 0;
    for (let i = 0; i < 7; i++) {
      const t0 = performance.now();
      const feed = parseFeed(text, src.maxItems ?? 40);
      const t1 = performance.now();
      const raws = entriesToRaw(id, feed.entries, null, 150);
      raws.forEach((r) => classify(r, src));
      const t2 = performance.now();
      parseMs = Math.min(parseMs, t1 - t0);
      classMs = Math.min(classMs, t2 - t1);
      n = raws.length;
    }
    console.log(`${id}: ${text.length} chars, ${n} items, parse ${parseMs.toFixed(2)} ms, classify ${classMs.toFixed(2)} ms (${(classMs / n).toFixed(3)} ms/item)`);
  }
});
