// OnlyBugs frontend. Vanilla JS, no build step.
// SECURITY: feed content is untrusted. Never use innerHTML with data; everything is
// rendered through el()/textContent, and links are restricted to http(s).

const TIERS = ["critical", "high", "medium", "low", "info"];
const LIST_KEYS = ["tier", "category", "tech", "family", "vendor", "ecosystem", "source", "weak", "cve"];
const FLAG_KEYS = ["exploited", "ransomware", "has_exploit", "patch"];
const SCALAR_KEYS = ["q", "since", "until", "sort", "min_epss", "min_cvss"];
const FACET_ORDER = [
  ["category", "Category"],
  ["family", "Technology family"],
  ["tech", "Technology"],
  ["vendor", "Vendor"],
  ["weak", "Weakness"],
  ["ecosystem", "Ecosystem"],
  ["source", "Source"],
];
const CATEGORY_LABELS = {
  vulnerability: "Vulnerability",
  advisory: "Advisory",
  exploit: "Exploit",
  threat: "Threat / malware",
  breach: "Breach / incident",
  outage: "Outage",
  bug: "Bug / release",
  news: "News",
};

const $ = (sel) => document.querySelector(sel);

/** Safe element builder: strings become text nodes, never HTML. */
function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === "class") node.className = v;
      else if (k === "dataset") Object.assign(node.dataset, v);
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
      else if (k === "href") {
        const s = String(v);
        if (/^https?:\/\//i.test(s) || s.startsWith("/") || s.startsWith("?")) node.setAttribute("href", s);
      } else node.setAttribute(k, v === true ? "" : String(v));
    }
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

// ------------------------------------------------------------------ state <-> URL

function readState() {
  const sp = new URLSearchParams(location.search);
  const st = { lists: {}, flags: {}, scalars: {}, page: 1 };
  for (const k of LIST_KEYS) st.lists[k] = (sp.get(k) || "").split(",").map((s) => s.trim()).filter(Boolean);
  for (const k of FLAG_KEYS) if (sp.get(k)) st.flags[k] = sp.get(k);
  for (const k of SCALAR_KEYS) if (sp.get(k)) st.scalars[k] = sp.get(k);
  st.detail = sp.get("id");
  st.view = sp.get("view");
  return st;
}

function stateToParams(st, { includeSort = true } = {}) {
  const sp = new URLSearchParams();
  for (const k of LIST_KEYS) if (st.lists[k]?.length) sp.set(k, st.lists[k].join(","));
  for (const k of FLAG_KEYS) if (st.flags[k]) sp.set(k, st.flags[k]);
  for (const k of SCALAR_KEYS) {
    if (!st.scalars[k]) continue;
    if (k === "sort" && (!includeSort || st.scalars.sort === "newest")) continue;
    sp.set(k, st.scalars[k]);
  }
  return sp;
}

let state = readState();
let meta = null;
let labels = { tech: {}, family: {}, weak: {}, ecosystem: {}, source: {} };

function syncUrl(push = false) {
  const sp = stateToParams(state);
  if (state.detail) sp.set("id", state.detail);
  if (state.view) sp.set("view", state.view);
  const qs = sp.toString();
  const url = qs ? `?${qs}` : location.pathname;
  if (push) history.pushState(null, "", url);
  else history.replaceState(null, "", url);
  const feedQs = stateToParams(state, { includeSort: false }).toString();
  $("#rss-link").setAttribute("href", `/feed.xml${feedQs ? "?" + feedQs : ""}`);
}

// ------------------------------------------------------------------ helpers

async function api(path) {
  const res = await fetch(path, { headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`${res.status} ${path}`);
  return res.json();
}

function timeAgo(iso) {
  if (!iso) return "";
  const s = (Date.now() - Date.parse(iso)) / 1000;
  if (!Number.isFinite(s)) return "";
  if (s < 0) return "just now";
  if (s < 60) return `${Math.floor(s)}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)}d ago`;
  return new Date(iso).toISOString().slice(0, 10);
}

const fmtDate = (iso) => (iso ? new Date(iso).toISOString().replace("T", " ").slice(0, 16) + " UTC" : "");
const label = (dim, v) => (dim === "category" ? CATEGORY_LABELS[v] : labels[dim]?.[v]) || v;
const pct = (x) => (x == null ? "" : `${(x * 100).toFixed(x < 0.01 ? 2 : 1)}%`);

function toggleList(dim, value) {
  const arr = state.lists[dim] || [];
  state.lists[dim] = arr.includes(value) ? arr.filter((x) => x !== value) : [...arr, value];
  refresh();
}

function setOnly(dim, value) {
  state.lists[dim] = [value];
  refresh();
}

// ------------------------------------------------------------------ rendering: toolbar

function renderToolbar() {
  const chips = $("#tier-chips");
  chips.replaceChildren(
    ...TIERS.map((t) =>
      el(
        "button",
        { class: `chip t-${t}`, type: "button", "aria-pressed": state.lists.tier.includes(t) ? "true" : "false", onclick: () => toggleList("tier", t) },
        el("span", { class: "dot", style: `background: var(--t-${t})` }),
        t,
      ),
    ),
  );
  $("#q").value = state.scalars.q || "";
  $("#sort").value = state.scalars.sort || "newest";
  $("#since").value = state.scalars.since || "";
  for (const k of ["exploited", "ransomware", "has_exploit"]) $(`#f-${k}`).checked = state.flags[k] === "1";
}

function renderActiveFilters() {
  const pills = [];
  for (const k of LIST_KEYS)
    for (const v of state.lists[k] || [])
      pills.push(el("button", { class: "pill", type: "button", title: "Remove filter", onclick: () => toggleList(k, v) }, `${k}: ${label(k, v)}`));
  for (const k of FLAG_KEYS)
    if (state.flags[k])
      pills.push(el("button", { class: "pill", type: "button", onclick: () => { delete state.flags[k]; refresh(); } }, `${k.replace("_", " ")}`));
  for (const k of ["q", "since", "min_epss", "min_cvss"])
    if (state.scalars[k])
      pills.push(el("button", { class: "pill", type: "button", onclick: () => { delete state.scalars[k]; refresh(); } }, `${k}: ${state.scalars[k]}`));
  if (pills.length)
    pills.push(
      el("button", { class: "pill clear", type: "button", onclick: () => { const sort = state.scalars.sort; state = { lists: {}, flags: {}, scalars: sort ? { sort } : {}, page: 1 }; for (const k of LIST_KEYS) state.lists[k] = []; refresh(); } }, "Clear all"),
    );
  $("#active-filters").replaceChildren(...pills);
}

// ------------------------------------------------------------------ rendering: facets

const expanded = new Set();

function renderFacets(data) {
  const wrap = $("#facets");
  const sections = [];
  for (const [dim, title] of FACET_ORDER) {
    const rows = data.facets[dim] || [];
    const selected = state.lists[dim] || [];
    // Keep selected values visible even when their count dropped to 0.
    for (const v of selected) if (!rows.some((r) => r.v === v)) rows.push({ v, c: 0 });
    if (!rows.length) continue;
    const limit = expanded.has(dim) ? rows.length : 8;
    const list = el(
      "ul",
      null,
      rows.slice(0, limit).map((r) =>
        el(
          "li",
          null,
          el(
            "button",
            { type: "button", "aria-pressed": selected.includes(r.v) ? "true" : "false", onclick: () => toggleList(dim, r.v), title: label(dim, r.v) },
            el("span", { class: "lbl" }, label(dim, r.v)),
            el("span", { class: "count" }, r.c.toLocaleString()),
          ),
        ),
      ),
    );
    const more =
      rows.length > 8
        ? el(
            "button",
            { class: "more-btn", type: "button", onclick: () => { expanded.has(dim) ? expanded.delete(dim) : expanded.add(dim); renderFacets(data); } },
            expanded.has(dim) ? "Show less" : `Show all ${rows.length}`,
          )
        : null;
    sections.push(el("section", { class: "facet" }, el("h3", null, title), list, more));
  }
  wrap.replaceChildren(...sections);
}

// ------------------------------------------------------------------ rendering: items

function badges(it) {
  const out = [el("span", { class: `badge tier-${it.tier}` }, it.tier)];
  out.push(el("span", { class: "badge cat" }, CATEGORY_LABELS[it.category] || it.category));
  if (it.exploited) out.push(el("span", { class: "badge exploited", title: "Exploited in the wild" }, "Exploited"));
  if (it.kevDateAdded) out.push(el("span", { class: "badge kev", title: `CISA KEV since ${it.kevDateAdded}` }, "KEV"));
  if (it.ransomware) out.push(el("span", { class: "badge ransom" }, "Ransomware"));
  if (it.hasExploit) out.push(el("span", { class: "badge poc", title: "Public exploit / PoC" }, "PoC"));
  if (it.patchAvailable === true) out.push(el("span", { class: "badge patch" }, "Patch"));
  return out;
}

function scores(it) {
  const out = [];
  if (it.cvssScore != null)
    out.push(el("span", { class: "score", title: it.cvssVector || "" }, el("small", null, `CVSS${it.cvssVersion ? " " + it.cvssVersion : ""} `), it.cvssScore.toFixed(1)));
  if (it.epss != null)
    out.push(el("span", { class: "score", title: `EPSS percentile ${pct(it.epssPercentile)}` }, el("small", null, "EPSS "), pct(it.epss)));
  return out;
}

function sourceNames(it) {
  return it.sources.map((s) => labels.source[s] || s).join(", ");
}

function card(it) {
  const tags = [
    ...it.technologies.slice(0, 6).map((t) => el("button", { class: "tag", type: "button", onclick: () => toggleList("tech", t), title: "Filter by technology" }, label("tech", t))),
    ...it.weaknesses.slice(0, 3).map((w) => el("button", { class: "tag weak", type: "button", onclick: () => toggleList("weak", w), title: "Filter by weakness" }, label("weak", w))),
  ];
  const cves = it.cveIds.slice(0, 3).map((c) => el("button", { class: "tag cve", type: "button", onclick: () => setOnly("cve", c), title: "Show everything about this CVE" }, c));
  if (it.cveIds.length > 3) cves.push(el("span", { class: "cve" }, `+${it.cveIds.length - 3}`));
  return el(
    "li",
    { class: "card", dataset: { tier: it.tier } },
    el("div", { class: "card-top" }, badges(it), scores(it)),
    el("h2", null, el("button", { type: "button", onclick: () => openDetail(it.id) }, it.title)),
    it.summary ? el("p", { class: "summary" }, it.summary) : null,
    el(
      "div",
      { class: "meta" },
      it.vendor ? el("button", { class: "tag", type: "button", onclick: () => toggleList("vendor", it.vendor) }, it.vendor) : null,
      cves.length ? el("span", { class: "cves" }, cves) : null,
      el("span", null, sourceNames(it)),
      el("time", { datetime: it.publishedAt, title: fmtDate(it.publishedAt) }, timeAgo(it.publishedAt)),
      it.url ? el("a", { class: "ext", href: it.url, target: "_blank", rel: "noopener noreferrer nofollow" }, "Source ↗") : null,
    ),
    tags.length ? el("div", { class: "tags" }, tags) : null,
  );
}

// ------------------------------------------------------------------ loading

let loadSeq = 0;
let currentPage = 1;

async function loadItems(append = false) {
  const seq = ++loadSeq;
  const list = $("#items");
  const sp = stateToParams(state);
  sp.set("page", String(currentPage));
  sp.set("limit", "30");
  if (!append) list.replaceChildren(...Array.from({ length: 4 }, () => el("li", { class: "skeleton", "aria-hidden": "true" })));
  try {
    const data = await api(`/api/items?${sp}`);
    if (seq !== loadSeq) return;
    if (!append) list.replaceChildren();
    list.append(...data.items.map(card));
    $("#empty").hidden = list.children.length > 0;
    $("#load-more").hidden = !data.hasMore;
    if (data.total != null) $("#result-count").textContent = `${data.totalCapped ? data.total.toLocaleString() + "+" : data.total.toLocaleString()} items`;
  } catch (e) {
    if (seq !== loadSeq) return;
    list.replaceChildren(el("li", { class: "empty" }, `Could not load items (${e.message}).`));
  }
}

async function loadFacets() {
  try {
    const sp = stateToParams(state, { includeSort: false });
    const data = await api(`/api/facets?${sp}`);
    renderFacets(data);
  } catch (e) {
    $("#facets").replaceChildren(el("p", { class: "err" }, `Facets unavailable (${e.message})`));
  }
}

async function loadStats() {
  try {
    const s = await api("/api/stats");
    const stat = (cls, n, text, onclick) =>
      el("button", { class: `stat ${cls}`, type: "button", onclick, disabled: onclick ? null : true }, el("b", null, (n ?? 0).toLocaleString()), text);
    $("#stats").replaceChildren(
      stat("", s.last24h, "new 24h", () => quick({ since: "24h" })),
      stat("crit", s.critical24h, "critical 24h", () => quick({ since: "24h", tier: ["critical"] })),
      stat("expl", s.exploited7d, "exploited 7d", () => quick({ since: "7d", exploited: true })),
      stat("", s.kev, "KEV", () => quick({ source: ["cisa-kev"] })),
      stat("", s.outages24h, "outages 24h", () => quick({ since: "24h", category: ["outage"] })),
      stat("plain", null, s.lastRunAt ? `updated ${timeAgo(s.lastRunAt)}` : "no runs yet"),
    );
    $("#stats").lastChild.querySelector("b").remove();
  } catch {
    $("#stats").replaceChildren();
  }
}

function quick({ since, tier, exploited, source, category }) {
  for (const k of LIST_KEYS) state.lists[k] = [];
  state.flags = {};
  const sort = state.scalars.sort;
  state.scalars = sort ? { sort } : {};
  if (since) state.scalars.since = since;
  if (tier) state.lists.tier = tier;
  if (source) state.lists.source = source;
  if (category) state.lists.category = category;
  if (exploited) state.flags.exploited = "1";
  refresh();
}

function refresh() {
  currentPage = 1;
  state.detail = null;
  syncUrl(true);
  renderToolbar();
  renderActiveFilters();
  loadItems();
  loadFacets();
}

// ------------------------------------------------------------------ detail dialog

function dlRow(term, ...value) {
  const vals = value.flat().filter((v) => v != null && v !== "" && !(Array.isArray(v) && !v.length));
  if (!vals.length) return [];
  return [el("dt", null, term), el("dd", null, ...vals)];
}

async function openDetail(id) {
  const dlg = $("#detail");
  const body = $("#detail-body");
  body.replaceChildren(el("p", null, "Loading…"));
  if (!dlg.open) dlg.showModal();
  if (state.detail !== String(id)) {
    state.detail = String(id);
    syncUrl(true);
  }
  try {
    const { item: it, related } = await api(`/api/item/${encodeURIComponent(id)}`);
    const linkList = el(
      "ul",
      { class: "links" },
      it.links.map((l) => el("li", null, el("a", { href: l.url, target: "_blank", rel: "noopener noreferrer nofollow" }, labels.source[l.source] || l.source), " ", el("span", { class: "mono" }, l.title || ""))),
    );
    body.replaceChildren(
      el("div", { class: "card-top" }, badges(it), scores(it)),
      el("h2", { id: "detail-title" }, it.title),
      el(
        "dl",
        { class: "dl" },
        dlRow("Tier", it.tier),
        dlRow("Category", CATEGORY_LABELS[it.category] || it.category),
        dlRow("CVE", it.cveIds.join(", ")),
        dlRow("CVSS", it.cvssScore != null ? `${it.cvssScore.toFixed(1)} ${it.cvssVersion ? "(v" + it.cvssVersion + ")" : ""}` : "", it.cvssVector ? el("div", { class: "mono" }, it.cvssVector) : null),
        dlRow("EPSS", it.epss != null ? `${pct(it.epss)} probability, percentile ${pct(it.epssPercentile)}` : ""),
        dlRow("Exploited", it.exploited ? "Yes" + (it.kevDateAdded ? ` (CISA KEV since ${it.kevDateAdded}, due ${it.kevDueDate || "n/a"})` : "") : "No known exploitation"),
        dlRow("Ransomware", it.ransomware ? "Known / mentioned" : ""),
        dlRow("Public exploit", it.hasExploit ? "Yes" : ""),
        dlRow("Patch", it.patchAvailable === true ? "Available" : it.patchAvailable === false ? "Not available" : "Unknown"),
        dlRow("Vendor", it.vendor || ""),
        dlRow("Products", it.products.join(", ")),
        dlRow("Ecosystem", it.ecosystem ? label("ecosystem", it.ecosystem) : "", it.packages.length ? ` · ${it.packages.join(", ")}` : ""),
        dlRow("Technologies", it.technologies.map((t) => label("tech", t)).join(", ")),
        dlRow("Weakness", it.weaknesses.map((w) => label("weak", w)).join(", "), it.cwes.length ? ` (${it.cwes.join(", ")})` : ""),
        dlRow("Sources", sourceNames(it)),
        dlRow("Published", fmtDate(it.publishedAt)),
        dlRow("Updated", fmtDate(it.updatedAt)),
      ),
      it.summary ? el("p", { class: "detail-summary" }, it.summary) : null,
      it.url ? el("p", null, el("a", { class: "btn", href: it.url, target: "_blank", rel: "noopener noreferrer nofollow" }, "Open original ↗")) : null,
      it.links.length > 1 ? el("div", null, el("h3", null, "All sources"), linkList) : null,
      related.length
        ? el(
            "div",
            { class: "related" },
            el("h3", null, "Related items"),
            el("ul", { class: "links" }, related.map((r) => el("li", null, el("span", { class: `badge tier-${r.tier}` }, r.tier), " ", el("a", { href: `?id=${r.id}`, onclick: (e) => { e.preventDefault(); openDetail(r.id); } }, r.title)))),
          )
        : null,
    );
  } catch (e) {
    body.replaceChildren(el("p", { class: "err" }, `Could not load item (${e.message}).`));
  }
}

// ------------------------------------------------------------------ sources dialog

async function openSources() {
  const dlg = $("#sources");
  const body = $("#sources-body");
  body.replaceChildren(el("p", null, "Loading…"));
  if (!dlg.open) dlg.showModal();
  if (state.view !== "sources") {
    state.view = "sources";
    syncUrl(true);
  }
  try {
    const { summary, sources } = await api("/api/sources");
    body.replaceChildren(
      el(
        "div",
        { class: "src-summary" },
        el("span", null, el("b", null, summary.total), " sources"),
        el("span", null, el("b", null, summary.ok), " ok"),
        el("span", null, el("b", null, summary.failing), " failing"),
        el("span", null, el("b", null, summary.stale), " stale"),
        el("span", null, el("b", null, summary.pending), " pending"),
      ),
      el(
        "div",
        { class: "table-wrap" },
        el(
          "table",
          { class: "src" },
          el("thead", null, el("tr", null, ["Source", "Group", "Health", "Last success", "Last run items", "Stored", "Next run", "Notes / last error"].map((h) => el("th", null, h)))),
          el(
            "tbody",
            null,
            sources.map((s) =>
              el(
                "tr",
                null,
                el("td", null, el("a", { href: s.url, target: "_blank", rel: "noopener noreferrer nofollow" }, s.name)),
                el("td", null, s.group),
                el("td", null, el("span", { class: `health ${s.health}` }, s.health)),
                el("td", { title: fmtDate(s.lastSuccessAt) }, timeAgo(s.lastSuccessAt) || "never"),
                el("td", { class: "num" }, s.lastItemCount),
                el("td", { class: "num" }, el("button", { class: "tag", type: "button", onclick: () => { $("#sources").close(); quick({ source: [s.id] }); } }, s.storedItems.toLocaleString())),
                el("td", { title: fmtDate(s.nextRunAt) }, s.nextRunAt ? (Date.parse(s.nextRunAt) > Date.now() ? "in " + timeAgo(new Date(2 * Date.now() - Date.parse(s.nextRunAt)).toISOString()).replace(" ago", "") : "due") : "due"),
                el("td", null, s.consecutiveFailures > 0 && s.lastError ? el("span", { class: "err" }, `${s.consecutiveFailures}× ${s.lastError}`) : s.lastNote || ""),
              ),
            ),
          ),
        ),
      ),
    );
  } catch (e) {
    body.replaceChildren(el("p", { class: "err" }, `Could not load sources (${e.message}).`));
  }
}

// ------------------------------------------------------------------ wiring

function closeDrawer() {
  $("#sidebar").classList.remove("open");
  $("#scrim").hidden = true;
}

function wire() {
  let qTimer;
  $("#search-form").addEventListener("submit", (e) => {
    e.preventDefault();
    clearTimeout(qTimer);
    const v = $("#q").value.trim();
    if (v) state.scalars.q = v;
    else delete state.scalars.q;
    refresh();
  });
  $("#q").addEventListener("input", () => {
    clearTimeout(qTimer);
    qTimer = setTimeout(() => $("#search-form").requestSubmit(), 450);
  });
  $("#sort").addEventListener("change", (e) => {
    state.scalars.sort = e.target.value;
    refresh();
  });
  $("#since").addEventListener("change", (e) => {
    if (e.target.value) state.scalars.since = e.target.value;
    else delete state.scalars.since;
    refresh();
  });
  for (const k of ["exploited", "ransomware", "has_exploit"])
    $(`#f-${k}`).addEventListener("change", (e) => {
      if (e.target.checked) state.flags[k] = "1";
      else delete state.flags[k];
      refresh();
    });
  $("#load-more").addEventListener("click", () => {
    currentPage++;
    loadItems(true);
  });
  $("#show-sources").addEventListener("click", openSources);
  $("#open-filters").addEventListener("click", () => {
    $("#sidebar").classList.add("open");
    $("#scrim").hidden = false;
  });
  $("#close-filters").addEventListener("click", closeDrawer);
  $("#scrim").addEventListener("click", closeDrawer);
  $("#theme-toggle").addEventListener("click", () => {
    const cur = document.documentElement.dataset.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem("ob-theme", next);
    } catch {}
  });
  for (const dlg of document.querySelectorAll("dialog")) {
    dlg.addEventListener("click", (e) => {
      if (e.target === dlg || e.target.closest("[data-close]")) dlg.close();
    });
    dlg.addEventListener("close", () => {
      if (dlg.id === "detail") state.detail = null;
      if (dlg.id === "sources") state.view = null;
      syncUrl(false);
    });
  }
  window.addEventListener("popstate", () => {
    state = readState();
    for (const d of document.querySelectorAll("dialog[open]")) d.close();
    renderToolbar();
    renderActiveFilters();
    currentPage = 1;
    loadItems();
    loadFacets();
    if (state.detail) openDetail(state.detail);
    if (state.view === "sources") openSources();
  });
}

async function init() {
  wire();
  renderToolbar();
  renderActiveFilters();
  syncUrl(false);
  try {
    meta = await api("/api/meta");
    for (const t of meta.techs) labels.tech[t.id] = t.label;
    for (const f of meta.families) labels.family[f.id] = f.label;
    labels.weak = meta.weaknesses;
    labels.ecosystem = meta.ecosystems;
    for (const s of meta.sources) labels.source[s.id] = s.name;
  } catch {
    /* labels are cosmetic */
  }
  loadStats();
  loadItems();
  loadFacets();
  if (state.detail) openDetail(state.detail);
  if (state.view === "sources") openSources();
}

init();
