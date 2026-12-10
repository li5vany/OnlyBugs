// GET /digest.xml -- RSS 2.0 of the critical items of the most recent completed daily window
// [16:00Z yesterday, 16:00Z today). Read once a day by a Power Automate flow (see README).
// Optional ?date=YYYY-MM-DD selects the window ending at 16:00Z that day.
import type { ApiContext } from "../src/shared/api";
import { DIGEST_MAX_ITEMS, latestCompletedWindow, loadDigestItems, renderDigestRss, windowForDate } from "../src/shared/digest";

const HEADERS = { "x-content-type-options": "nosniff" };

export const onRequestGet = async (ctx: ApiContext): Promise<Response> => {
  const url = new URL(ctx.request.url);
  const dateParam = url.searchParams.get("date");
  let w;
  if (dateParam === null) w = latestCompletedWindow();
  else {
    w = windowForDate(dateParam);
    if (!w) return new Response("Invalid date: expected YYYY-MM-DD\n", { status: 400, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", ...HEADERS } });
  }
  const { items } = await loadDigestItems(ctx.env.DB, w, DIGEST_MAX_ITEMS);
  return new Response(renderDigestRss(items, w, url.origin, url.toString()), {
    headers: { "content-type": "application/rss+xml; charset=utf-8", "cache-control": "public, max-age=300", ...HEADERS },
  });
};
