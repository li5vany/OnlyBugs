// OnlyBugs ingestion Worker: cron-triggered, writes to D1 (binding DB).
// One cron trigger (worker/wrangler.toml): "*/10 * * * *" runs ingestion.
import type { Env } from "./env";
import { runIngestion } from "./pipeline";

export default {
  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(
      runIngestion(env).catch((e: Error) => {
        console.error(JSON.stringify({ event: "ingest.fatal", error: e.message, stack: e.stack }));
      }),
    );
  },

  // No public trigger endpoint: ingestion only runs from cron
  // (locally: /__scheduled?cron=... with wrangler dev --test-scheduled).
  async fetch(): Promise<Response> {
    return new Response(JSON.stringify({ name: "onlybugs-ingest", ok: true, hint: "cron-only worker; data is served by the Pages site" }), {
      headers: { "content-type": "application/json" },
    });
  },
} satisfies ExportedHandler<Env>;
