// OnlyBugs ingestion Worker: cron-triggered, writes to D1 (binding DB).
// Two cron triggers (worker/wrangler.toml): "*/10 * * * *" runs ingestion, DIGEST_CRON runs only the
// daily email digest.
import { DIGEST_CRON, runDigest } from "./digest";
import type { Env } from "./env";
import { runIngestion } from "./pipeline";

export default {
  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    if (controller.cron === DIGEST_CRON) {
      ctx.waitUntil(
        runDigest(env, controller.scheduledTime).then(
          (r) => console.log(JSON.stringify({ event: "digest.done", ...r })),
          (e: Error) => console.error(JSON.stringify({ event: "digest.fatal", error: e.message })),
        ),
      );
      return;
    }
    ctx.waitUntil(
      runIngestion(env).catch((e: Error) => {
        console.error(JSON.stringify({ event: "ingest.fatal", error: e.message, stack: e.stack }));
      }),
    );
  },

  // No public trigger endpoint: ingestion and the digest only run from cron
  // (locally: /__scheduled?cron=... with wrangler dev --test-scheduled).
  async fetch(): Promise<Response> {
    return new Response(JSON.stringify({ name: "onlybugs-ingest", ok: true, hint: "cron-only worker; data is served by the Pages site" }), {
      headers: { "content-type": "application/json" },
    });
  },
} satisfies ExportedHandler<Env>;
