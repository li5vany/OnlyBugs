import { afterEach, describe, expect, it, vi } from "vitest";
import type { ClassifiedItem } from "../src/shared/classify";
import type { Env } from "../src/worker/env";
import { notify } from "../src/worker/notify";

const HOOK = "https://hooks.slack.com/services/T000/B000/SECRETSECRET";

function item(o: Partial<ClassifiedItem> = {}): ClassifiedItem {
  return {
    uid: "CVE-2026-0001",
    title: "Remote code execution in Foo",
    url: "https://example.com/a",
    tier: "critical",
    exploited: false,
    ransomware: false,
    cvssScore: 9.8,
    epss: 0.4567,
    vendor: "Acme",
    products: ["Foo"],
    cveIds: ["CVE-2026-0001"],
    primarySource: "nvd",
    ...o,
  } as ClassifiedItem;
}

const env = (o: Partial<Env> = {}) => ({ SLACK_WEBHOOK_URL: HOOK, ...o }) as Env;

function mockFetch(ok = true, status = 200) {
  const f = vi.fn(async (_u: string, _i?: RequestInit) => ({ ok, status }) as Response);
  vi.stubGlobal("fetch", f);
  return f;
}
const body = (f: ReturnType<typeof mockFetch>) => JSON.parse(f.mock.calls[0][1]!.body as string);

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("slack notify", () => {
  it("does nothing without a webhook", async () => {
    const f = mockFetch();
    await notify(env({ SLACK_WEBHOOK_URL: undefined }), { created: [item()], escalated: [] });
    await notify(env({ SLACK_WEBHOOK_URL: "  " }), { created: [item()], escalated: [] });
    expect(f).not.toHaveBeenCalled();
  });

  it("sends only critical items, and nothing if there are none", async () => {
    const f = mockFetch();
    await notify(env(), { created: [item({ uid: "x", tier: "high", exploited: true })], escalated: [] });
    expect(f).not.toHaveBeenCalled();
    await notify(env(), { created: [item({ uid: "a" }), item({ uid: "b", tier: "high", title: "HIGHONE" })], escalated: [] });
    expect(f).toHaveBeenCalledTimes(1);
    const b = body(f);
    expect(b.blocks).toHaveLength(2);
    expect(JSON.stringify(b)).not.toContain("HIGHONE");
    expect(b.blocks[0].text.text).toContain("1 new critical");
  });

  it("dedupes across created and escalated", async () => {
    const f = mockFetch();
    await notify(env(), { created: [item({ uid: "a" })], escalated: [item({ uid: "a" }), item({ uid: "b" })] });
    expect(body(f).blocks[0].text.text).toContain("2 new critical");
    expect(body(f).blocks).toHaveLength(3);
  });

  it("caps items and adds a 'more' line linking to the site", async () => {
    const f = mockFetch();
    const many = Array.from({ length: 5 }, (_, i) => item({ uid: `u${i}`, title: `T${i}` }));
    await notify(env({ SLACK_MAX_ITEMS: "2", SITE_URL: "https://site.example/" }), { created: many, escalated: [] });
    const b = body(f);
    expect(b.blocks).toHaveLength(4); // header + 2 sections + context
    expect(b.blocks[3].elements[0].text).toContain("and 3 more");
    expect(b.blocks[3].elements[0].text).toContain("<https://site.example/?tier=critical|");
    expect(b.text).toBeTruthy();
  });

  it("escapes feed text and only links http(s)", async () => {
    const f = mockFetch();
    await notify(env(), {
      created: [item({ title: "<!channel> <@U123> A & B", url: "javascript:alert(1)", vendor: "<!here>" })],
      escalated: [],
    });
    const s = JSON.stringify(body(f));
    expect(s).toContain("&lt;!channel&gt;");
    expect(s).toContain("&lt;@U123&gt;");
    expect(s).toContain("A &amp; B");
    expect(s).not.toContain("<!channel>");
    expect(s).not.toContain("<!here>");
    expect(s).not.toContain("javascript:");
  });

  it("throws a descriptive error without the URL on non-ok", async () => {
    mockFetch(false, 500);
    const err = await notify(env(), { created: [item()], escalated: [] }).catch((e: Error) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).toContain("500");
    expect((err as Error).message).not.toContain("SECRETSECRET");
  });

  it("makes a single POST per call", async () => {
    const f = mockFetch();
    const many = Array.from({ length: 30 }, (_, i) => item({ uid: `u${i}` }));
    await notify(env(), { created: many, escalated: many });
    expect(f).toHaveBeenCalledTimes(1);
    expect(f.mock.calls[0][0]).toBe(HOOK);
    expect(f.mock.calls[0][1]!.method).toBe("POST");
  });
});
