/* The operators' interface. Values of visitors (paths, User-Agents) are shown
   here, so nothing is ever parsed as HTML: `h` sets text only. */
"use strict";

let token = sessionStorage.getItem("cg-token") || "";
let state = null; // what the server says
let since = 0; // when it said so, by this computer's clock
let draft = null; // the settings as edited here
let reason = "";
let tab = "overview";
let found = []; // events
const filter = { q: "", kind: "" };
const app = document.getElementById("app");

// ---- helpers ---------------------------------------------------------------

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [name, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith("on")) el.addEventListener(name.slice(2), value);
    else if (name === "class") el.className = value;
    else if (name === "value") el.value = value;
    else if (name === "checked") el.checked = value;
    else el.setAttribute(name, value === true ? "" : value);
  }
  el.append(...children.flat(9).filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}

const button = (text, onclick, cls, extra) =>
  h("button", { type: "button", class: cls, onclick, ...extra }, text);
const copy = (value) => JSON.parse(JSON.stringify(value));
/** The server sorts the keys of an object, the editor does not. */
const plain = (value) => JSON.stringify(value, (_, v) => (v && typeof v === "object" && !Array.isArray(v)
  ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1))) : v));
const same = (a, b) => plain(a) === plain(b);
const admin = () => state.role === "admin";
const number = (n) => (n >= 10000
  ? new Intl.NumberFormat("en", { notation: "compact", maximumFractionDigits: 1 }).format(n)
  : n.toLocaleString("en"));
const time = (at) => new Date(at * 1000).toLocaleString([], { dateStyle: "short", timeStyle: "medium" });
const regions = new Intl.DisplayNames(["en"], { type: "region" });
const country = (code) => (code === "ZZ" ? "Unknown country" : /^[A-Z]{2}$/.test(code) ? regions.of(code) : code);
/** By the server's clock, also after a while without its answers. */
const now = () => state.now + Math.floor((Date.now() - since) / 1000);

function ago(at) {
  if (!at) return "never";
  const s = Math.max(0, now() - at);
  if (s < 90) return "just now";
  if (s < 5400) return Math.round(s / 60) + " min ago";
  if (s < 129600) return Math.round(s / 3600) + " h ago";
  return Math.round(s / 86400) + " days ago";
}

let toastTimer;
function toast(text) {
  const el = document.getElementById("toast");
  el.textContent = text;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 6000);
}

async function api(path, method, body) {
  const asked = token;
  const response = await fetch(path, {
    signal: AbortSignal.timeout(30000),
    method: method || "GET",
    headers: { Authorization: "Bearer " + token, ...(body && { "Content-Type": "application/json" }) },
    body: body && JSON.stringify(body),
  });
  const text = await response.text();
  if (asked !== token) throw Object.assign(new Error("signed out meanwhile"), { status: 0 });
  let answer;
  try { answer = JSON.parse(text); } catch (_) { answer = { error: text }; }
  if (response.ok) return answer;
  const error = new Error(answer.error || "the server answered " + response.status);
  error.status = response.status;
  throw error;
}

// ---- signing in ------------------------------------------------------------

function login(error) {
  if (state && !dirty()) draft = null; // unsaved changes wait for the new token
  state = null;
  const input = h("input", { type: "password", autocomplete: "off", id: "token" });
  app.replaceChildren(h("form", {
    class: "card login stack",
    onsubmit: async (event) => {
      event.preventDefault();
      token = input.value.trim();
      sessionStorage.setItem("cg-token", token);
      start();
    },
  },
  h("h1", {}, "ConnGuard"),
  error && h("p", { class: "notice bad", role: "alert" }, error),
  h("label", { class: "field" }, h("span", {}, "Access token"), input),
  h("p", { class: "help" }, "A token is made on the server: ", h("code", {}, "axum-static-https --admin-user NAME")),
  h("button", { class: "primary" }, "Sign in")));
  input.focus();
}

const drop = () => !dirty() || confirm("Discard your unsaved changes?");

function signOut() {
  if (!drop()) return;
  token = "";
  draft = null;
  reason = "";
  sessionStorage.removeItem("cg-token");
  login();
}

let taken = 0;
let user = "";
function take(fresh) {
  taken += 1;
  state = fresh;
  since = Date.now();
}

async function load() {
  const asked = taken += 1;
  const fresh = await api("/api/state");
  if (asked !== taken) return; // there is a newer answer, or question
  // Changes left over from an expired token are for the same operator only.
  const mine = draft && (state ? dirty() : fresh.user === user);
  take(fresh);
  user = state.user;
  if (mine) return;
  draft = copy(state.settings);
}

/** For what must not mix with edits: nothing can be changed until it is through. */
async function alone(work) {
  app.inert = true;
  try { await work(); } finally { app.inert = false; }
  if (!state) document.getElementById("token").focus();
}

async function start() {
  try {
    await load();
  } catch (error) {
    if (error.status === 0) return;
    login(error.status === 401 ? (token && "This token is not valid.") : error.message);
    return;
  }
  render();
}

// ---- frame -----------------------------------------------------------------

let base = ""; // the version the draft started from
const dirty = () => Boolean(state && draft && !same(draft, state.settings));

const TABS = { overview: "Overview", events: "Events", rules: "Rules", settings: "Settings", history: "History" };

/** Draws `box` anew and gives the focus back to the control that had it. */
function redraw(box, draw) {
  const old = document.activeElement;
  const name = (el) => el.tagName + (el.dataset.key || el.getAttribute("aria-label") || el.textContent);
  const like = (wanted) => [...box.querySelectorAll("button, input, select, textarea, [tabindex]")].filter((el) => name(el) === wanted);
  const had = box.contains(old) && name(old), place = had ? like(had).indexOf(old) : 0;
  draw();
  if (!had) return;
  const found = like(had)[place] || like(had)[0];
  const free = found && found.disabled ? found.parentElement.querySelector("button:not(:disabled)") : found;
  if (free) free.focus({ preventScroll: true });
}

function render() {
  redraw(app, page);
}

function page() {
  const pages = { overview, events: eventsPage, rules: rulesPage, settings: settingsPage, history: historyPage };
  if (!dirty()) {
    base = state.version;
    reason = "";
  }
  app.replaceChildren(
    h("header", { class: "top" }, h("div", { class: "row" },
      h("strong", {}, "ConnGuard"),
      h("nav", { "aria-label": "Sections" }, Object.entries(TABS).map(([name, label]) =>
        button(label, () => open(name), "", { "aria-current": tab === name && "page" }))),
      h("span", { class: "grow" }),
      h("span", { class: "soft small" }, state.user + (admin() ? "" : " (viewer)")),
      button("Sign out", signOut, "plain"))),
    h("main", { class: "stack" },
      state.error && h("p", { class: "notice bad", role: "alert" },
        h("strong", {}, "guard.json was refused; the previous settings apply. "), state.error, admin() && ". Saving here replaces that file."),
      state.unrecorded && h("p", { class: "notice warn", role: "alert" },
        h("strong", {}, "The settings in force are not in the history. "), state.unrecorded),
      base !== state.version && h("div", { class: "notice warn row", role: "alert" },
        h("span", { class: "grow" }, "The settings were changed by somebody else while you were editing."),
        button("Discard mine and load them", discard)),
      pages[tab]()),
    h("div", { id: "bar" }, saveBar()));
}

async function open(name) {
  tab = name;
  render();
  window.scrollTo(0, 0);
  try {
    await load();
    if (name === "events") found = await events();
    if (name === "history") versions = await api("/api/history");
  } catch (error) {
    return failed(error);
  }
  if (tab === name) render();
}

function failed(error) {
  if (error.status === 0) return;
  if (error.status === 401) login("Your token is no longer valid.");
  else toast(error.message);
}

function discard() {
  draft = copy(state.settings);
  render();
}

function saveBar() {
  if (!dirty()) return "";
  const note = h("input", { placeholder: "Reason or ticket", "aria-label": "Reason or ticket", value: reason, oninput: () => { reason = note.value; } });
  const save = button("Save and apply", () => alone(async () => {
    try {
      take(await api("/api/settings", "PUT", { version: base, note: reason, settings: draft }));
      draft = copy(state.settings);
      render();
      toast("Saved. The settings apply now.");
    } catch (error) {
      // Without an answer it may have been saved all the same.
      if (error.status === 409 || error.status === undefined) await load().then(render, failed);
      failed(error);
    }
  }), "primary");
  return h("div", { class: "savebar" }, h("div", { class: "row" },
    h("strong", {}, "Unsaved changes"), h("span", { class: "grow" }), note, button("Discard", discard), save));
}

/** After an edit in a form that stays as it is: a new one would lose the focus. */
function noted() {
  document.getElementById("bar").replaceChildren(saveBar());
}

// ---- overview --------------------------------------------------------------

const KINDS = {
  blocked: ["Blocked by a rule", "bad"],
  refused: ["Refused by the check", "bad"],
  limited: ["Over a limit", "warn"],
  redirected: ["Redirected", "info"],
  challenged: ["Second step", "info"],
  "dry-run": ["Dry run", ""],
};
const STOPPED = [["blocked", "Blocked by a rule"], ["refused", "Refused by the check"], ["limited", "Over a limit or flood"]];
const stopped = (counts) => ({
  blocked: counts.blocked,
  refused: counts.refused,
  limited: counts.limited + counts.flood,
});

/** How many requests, and when the last one. A rule may be named `constructor`. */
const hits = (rule) => (Object.hasOwn(state.hits, rule.name) ? state.hits[rule.name] : [0, 0]);

function overview() {
  const day = (name) => state.hours.reduce((sum, hour) => sum + hour.counts[name], 0);
  const tiles = [
    ["To the site", day("forwarded") + day("allowed")],
    ["Checks shown", day("check-shown")],
    ["Checks passed", day("passed")],
    ["Refused by the check", day("refused")],
    ["Blocked by rules", day("blocked")],
    ["Redirected", day("redirected")],
    ["Over a limit or flood", day("limited") + day("flood")],
  ];
  const rules = state.settings.rules.filter((rule) => hits(rule)[0]).sort((a, b) => hits(b)[0] - hits(a)[0]).slice(0, 8);
  return h("div", { class: "stack" },
    h("div", { class: "row" }, h("h1", { class: "grow" }, "Last 24 hours"), h("span", { class: "soft small" }, "Since the service started")),
    h("div", { class: "tiles" }, tiles.map(([label, value]) =>
      h("div", { class: "tile" }, h("div", { class: "label" }, label), h("div", { class: "value" }, number(value))))),
    chart(),
    h("div", { class: "columns" },
      h("section", { class: "card" }, h("header", {}, h("h2", { class: "grow" }, "Rules that applied most")),
        rules.length ? table(["Rule", "Requests", "Last"], rules.map((rule) => [
          rule.name, { number: number(hits(rule)[0]) }, ago(hits(rule)[1])]))
          : h("p", { class: "soft" }, "No rule has applied yet.")),
      h("section", { class: "card" }, h("header", {}, h("h2", {}, "Data sources")),
        table(["Source", "Built", ""], state.sources.map(sourceRow)))));
}

function sourceRow(source) {
  const old = source.at && state.now - source.at > (source.name === "Tor exits" ? 2 : 35) * 86400;
  const tag = !source.needed ? ["not used", ""] : !source.at ? ["missing", "bad"] : old ? ["old", "warn"] : ["in use", "good"];
  return [source.name, source.at ? ago(source.at) : "–", h("span", { class: "tag " + tag[1] }, tag[0])];
}

function table(heads, rows) {
  const cell = (tag, value) => (value && value.number !== undefined
    ? h(tag, { class: "number" }, value.number) : h(tag, {}, value));
  return h("div", { class: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, heads.map((head, n) => cell("th", rows[0] && rows[0][n] && rows[0][n].number !== undefined ? { number: head } : head)))),
    h("tbody", {}, rows.map((row) => h("tr", {}, row.map((value) => cell("td", value)))))));
}

let asTable = false;
function chart() {
  const last = Math.floor(state.now / 3600) * 3600;
  const by = Object.fromEntries(state.hours.map((hour) => [hour.at, stopped(hour.counts)]));
  const hours = Array.from({ length: 24 }, (_, n) => last - (23 - n) * 3600)
    .map((at) => ({ at, ...(by[at] || { blocked: 0, refused: 0, limited: 0 }) }));
  const sum = (hour) => hour.blocked + hour.refused + hour.limited;
  const clock = (at) => new Date(at * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  const top = Math.max(...hours.map(sum));
  const card = (content) => h("section", { class: "card" },
    h("header", {}, h("h2", { class: "grow" }, "Stopped requests per hour"),
      top > 0 && h("div", { class: "legend" }, STOPPED.map(([, label], n) => h("span", {}, h("i", { class: "s" + (n + 1) }), label))),
      top > 0 && button(asTable ? "Show chart" : "Show table", () => { asTable = !asTable; render(); }, "plain", { "data-key": "chart" })),
    content);
  if (!top) return card(h("p", { class: "soft" }, "Nothing was stopped."));
  if (asTable) {
    return card(table(["Hour", ...STOPPED.map((s) => s[1])], hours.filter(sum).map((hour) =>
      [clock(hour.at), ...STOPPED.map(([name]) => ({ number: number(hour[name]) }))])));
  }
  const W = Math.min(1160, window.innerWidth - 74), H = 220, left = 48, bottom = 24, plot = H - bottom - 10;
  const step = [1, 2, 5].flatMap((n) => Array.from({ length: 9 }, (_, e) => n * 10 ** e))
    .sort((a, b) => a - b).find((n) => n * 4 >= top);
  const max = step * Math.ceil(top / step), y = (value) => 10 + plot - (value / max) * plot;
  const s = (tag, props, ...children) => {
    const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [name, value] of Object.entries(props)) el.setAttribute(name, value);
    el.append(...children);
    return el;
  };
  const tip = h("div", { class: "tip", hidden: true });
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "group", "aria-label": "Stopped requests per hour" });
  for (let value = 0; value <= max; value += step) {
    svg.append(s("line", { class: "grid", x1: left, x2: W, y1: y(value), y2: y(value) }),
      s("text", { x: left - 8, y: y(value) + 4, "text-anchor": "end" }, number(value)));
  }
  const slot = (W - left) / 24, width = Math.min(24, slot - 4);
  hours.forEach((hour, n) => {
    const x = left + n * slot + (slot - width) / 2;
    const parts = STOPPED.map(([name], i) => [hour[name], i]).filter(([value]) => value);
    let from = 0;
    parts.forEach(([value, i], place) => {
      const last = place === parts.length - 1;
      const high = y(from + value), low = y(from) - (place ? 2 : 0), r = last ? Math.min(4, Math.max(0, low - high)) : 0;
      if (low > high) {
        svg.append(s("path", {
          class: "s" + (i + 1),
          d: `M${x} ${low}V${high + r}q0 ${-r} ${r} ${-r}H${x + width - r}q${r} 0 ${r} ${r}V${low}Z`,
        }));
      }
      from += value;
    });
    if (n % (W < 700 ? 6 : 3) === 2) svg.append(s("text", { x: x + width / 2, y: H - 6, "text-anchor": "middle" }, clock(hour.at)));
    const words = STOPPED.map(([name, label]) => `${label}: ${number(hour[name])}`);
    const hit = s("rect", {
      class: "hit", x: left + n * slot, y: 10, width: slot, height: plot,
      tabindex: 0, role: "img", "aria-label": `${clock(hour.at)}. ${words.join(", ")}`, "data-key": hour.at,
    });
    const show = () => {
      tip.replaceChildren(h("strong", {}, clock(hour.at) + "–" + clock(hour.at + 3600)),
        ...STOPPED.map(([name, label], i) => h("div", {}, h("i", { class: "s" + (i + 1) }), `${label}: ${number(hour[name])}`)));
      tip.hidden = false;
      const share = (left + (n + 0.5) * slot) / W;
      tip.style.top = "0";
      tip.style.left = share < 0.5 ? `calc(${share * 100}% + 24px)` : "";
      tip.style.right = share < 0.5 ? "" : `calc(${(1 - share) * 100}% + 24px)`;
    };
    for (const name of ["pointerenter", "focus"]) hit.addEventListener(name, show);
    for (const name of ["pointerleave", "blur"]) hit.addEventListener(name, () => { tip.hidden = true; });
    svg.append(hit);
  });
  return card(h("div", { class: "chart" }, svg, tip));
}

// ---- events ----------------------------------------------------------------

const events = () => api("/api/events?" + new URLSearchParams(filter));
let opened = "";

function eventsPage() {
  const search = h("input", {
    type: "search", placeholder: "Reference, address, path, rule, AS number…", value: filter.q, "aria-label": "Search events",
    onchange: (event) => { filter.q = event.target.value.trim(); open("events"); },
  });
  const kind = h("select", { "aria-label": "Kind", onchange: (event) => { filter.kind = event.target.value; open("events"); } },
    h("option", { value: "" }, "All events"), Object.entries(KINDS).map(([name, [label]]) => h("option", { value: name }, label)));
  kind.value = filter.kind;
  const rows = found.flatMap((event) => {
    const [label, tone] = KINDS[event.kind] || [event.kind, ""];
    const row = h("tr", { class: opened === event.id && "open" },
      h("td", { class: "time" }, time(event.last)),
      h("td", {}, h("span", { class: "tag " + tone }, label), event.count > 1 && h("span", { class: "soft small" }, " ×" + number(event.count))),
      h("td", { class: "wide" }, event.rule || h("span", { class: "soft" }, "–")),
      h("td", {}, h("span", { class: "mono" }, event.ip), h("div", { class: "soft small" }, country(event.country) + (event.asn ? ", AS" + event.asn : ""))),
      h("td", { class: "wide mono" }, event.method + " " + event.host + event.path),
      h("td", {}, button(opened === event.id ? "Close" : "Details", () => { opened = opened === event.id ? "" : event.id; render(); }, "plain", { "aria-expanded": opened === event.id ? "true" : "false", "data-key": event.id })));
    return opened === event.id ? [row, h("tr", {}, h("td", { colspan: 6 }, details(event)))] : [row];
  });
  return h("div", { class: "stack" },
    h("div", { class: "row" }, h("h1", { class: "grow" }, "Events"),
      button("Export", exportEvents), button("Refresh", () => open("events"))),
    h("section", { class: "card stack" },
      h("div", { class: "row" }, h("div", { class: "grow" }, search), h("div", {}, kind)),
      rows.length ? h("div", { class: "scroll" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Time", "What", "Rule", "Visitor", "Request", ""].map((head) => h("th", {}, head)))),
        h("tbody", {}, rows)))
        : h("p", { class: "soft" }, "No events. Requests that a rule or the check stops are listed here for 24 hours."),
      found.length === 500 && h("p", { class: "soft small" }, "The newest 500. Search, or export all of them.")));
}

function details(event) {
  const row = (name, value) => value !== "" && value !== undefined && [h("dt", {}, name), h("dd", {}, value)];
  const block = (what, when) => {
    const until = new Date((now() + 3600) * 1000).toISOString().replace(/\.\d+Z/, "Z");
    const note = "From event ";
    draft.rules = draft.rules.filter((rule) => !(over(rule) && (rule.note || "").startsWith(note)));
    const rule = { name: free(`Block ${what}`), note: note + event.id, when, until, action: "block" };
    draft.rules.splice(place(rule), 0, rule);
    tab = "rules";
    render();
    toast("Added to the rules. Save to apply it.");
  };
  return h("div", { class: "tight" },
    h("dl", { class: "details" },
      row("Reference", h("code", {}, event.id)),
      row("First request", time(event.at)),
      row("Why", event.detail),
      row("Network", event.network),
      row("User-Agent", event.user_agent)),
    admin() && h("div", { class: "row" },
      // Events of a /64 are one, like its limits.
      event.ip.includes(":")
        ? button("Block this /64 for 1 hour", () => block(event.ip + "/64", { ip: [event.ip + "/64"] }))
        : button("Block this address for 1 hour", () => block(event.ip, { ip: [event.ip] })),
      event.asn > 0 && button(`Block AS${event.asn} for 1 hour`, () => block("AS" + event.asn, { asn: [event.asn] }))));
}

async function exportEvents() {
  try {
    const response = await fetch("/api/events?" + new URLSearchParams({ ...filter, format: "jsonl" }), { headers: { Authorization: "Bearer " + token } });
    if (!response.ok) throw new Error("the server answered " + response.status);
    const link = h("a", { href: URL.createObjectURL(await response.blob()), download: "connguard-events.jsonl" });
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 10000);
  } catch (error) {
    failed(error);
  }
}

// ---- rules -----------------------------------------------------------------

const set = (label, options) => ({ label, options });
const FIELDS = {
  country: { label: "Country" },
  network: set("Network type", { vpn: "VPN", proxy: "Proxy", tor: "Tor", relay: "Relay or accelerator", hosting: "Hosting", unknown: "Not measured in full" }),
  os: set("Operating system", { windows: "Windows", macos: "macOS", ios: "iOS", android: "Android", linux: "Linux", chromeos: "ChromeOS", other: "Other" }),
  client: set("Client", { browser: "Browser", "search-engine": "Search engine, confirmed", "fake-search-engine": "Fake search engine", "ai-crawler": "AI crawler", crawler: "Other crawler", tool: "Tool or library" }),
  ip: { label: "Address or prefix", hint: "192.0.2.7\n2001:db8::/32" },
  asn: { label: "Network number (ASN)", hint: "64496" },
  host: { label: "Host name", hint: "shop.example\n*.shop.example" },
  path: { label: "Path", hint: "/login\n/admin/ (everything below it)" },
  method: set("Method", Object.fromEntries(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].map((m) => [m, m]))),
  user_agent: { label: "User-Agent contains", hint: "SemrushBot" },
};
const ACTIONS = {
  allow: ["Allow", "good", "No check, straight to the site."],
  block: ["Block", "bad", "403 with a reference the visitor can give you."],
  redirect: ["Redirect", "info", "Page views go to another address. Requests of scripts are left to the next rules."],
  challenge: ["Second step", "info", "Proof of work or Turnstile, also for visitors the check finds nothing against. Only a page can ask for it: name the page with the form, not just the address its script calls."],
  limit: ["Limit", "warn", "429 above so many requests per minute and address. The next rules decide about the rest."],
};
const EU = "AT BE BG CY CZ DE DK EE ES FI FR GR HR HU IE IT LT LU LV MT NL PL PT RO SE SI SK".split(" ");

const soon = (hours) => new Date((Math.ceil(now() / 3600) + hours) * 3600000).toISOString().replace(".000Z", "Z");
const TEMPLATES = [
  ["Block countries", () => ({ when: { country: [] }, action: "block", message: "This service is not available in your region." })],
  ["Block VPN and proxies", () => ({ when: { network: ["vpn", "proxy"] }, action: "block", message: "Please turn off your VPN or proxy and reload the page." })],
  ["Block Tor", () => ({ when: { network: ["tor"] }, action: "block" })],
  ["Block operating systems", () => ({ when: { os: [] }, action: "block" })],
  ["Block AI crawlers", () => ({ when: { client: ["ai-crawler"] }, action: "block" })],
  ["Block crawlers and tools", () => ({ when: { client: ["fake-search-engine", "ai-crawler", "crawler", "tool"] }, action: "block" })],
  ["Let search engines in", () => ({ when: { client: ["search-engine"] }, action: "allow" })],
  ["Redirect by system and country", () => ({ when: { os: ["android"], country: [] }, action: "redirect", to: "https://" })],
  ["Maintenance", () => ({ unless: { ip: [] }, from: soon(0), until: soon(2), action: "redirect", to: "/maintenance" })],
  ["Second step for the login", () => ({ when: { path: ["/login"] }, action: "challenge" })],
  ["Limit the login", () => ({ when: { path: ["/login"], method: ["POST"] }, action: "limit", per_minute: 10 })],
  ["Let an address in", () => ({ when: { ip: [] }, action: "allow" })],
  ["Empty rule", () => ({ action: "block" })],
];

function free(name) {
  const taken = new Set(draft.rules.map((rule) => rule.name));
  let n = 1, tried = name;
  while (taken.has(tried)) tried = `${name} ${++n}`;
  return tried;
}

const word = (field, value) => (field === "country" ? country(value)
  : field === "asn" ? "AS" + value : (FIELDS[field].options || {})[value] || value);

function describe(conditions, between) {
  return Object.entries(conditions || {}).map(([field, values]) => {
    const words = values.slice(0, 6).map((value) => word(field, value));
    if (values.length > 6) words.push(`${values.length - 6} more`);
    return `${FIELDS[field].label.toLowerCase().replace(/ contains$/, "")} ${field === "user_agent" ? "contains" : "is"} ${words.join(" or ")}`;
  }).join(between);
}

function sentence(rule) {
  const when = describe(rule.when, " and ") || "every request";
  const unless = describe(rule.unless, " or ");
  const span = [rule.from && "from " + time(Date.parse(rule.from) / 1000), rule.until && "until " + time(Date.parse(rule.until) / 1000)].filter(Boolean).join(" ");
  const target = rule.action === "redirect" ? "To " + rule.to + ". " : rule.action === "limit" ? `Above ${rule.per_minute} per minute. ` : "";
  return `${target}If ${when}${unless ? ", unless " + unless : ""}${span ? ", " + span : ""}.`;
}

const later = (rule) => rule.from && Date.parse(rule.from) / 1000 > now();
const over = (rule) => rule.until && Date.parse(rule.until) / 1000 <= now();

/** Where a new rule goes: on top, but below those that let search engines in.
    Google shows its tools' view of a page to anybody, so no path is hidden there. */
function place({ when = {} }) {
  if (when.path || when.host || when.ip) return 0;
  const engines = { client: ["search-engine"] };
  return draft.rules.findLastIndex((rule) => rule.action === "allow" && same(rule.when, engines)
    && rule.enabled !== false && !rule.dry_run && !over(rule)) + 1;
}

function rulesPage() {
  const move = (n, to) => { draft.rules.splice(to, 0, draft.rules.splice(n, 1)[0]); render(); };
  const list = draft.rules.map((rule, n) => {
    const [label, tone] = ACTIONS[rule.action];
    const [count, last] = hits(rule);
    return h("article", { class: "rule" + (rule.enabled === false || over(rule) ? " off" : ""), "aria-label": rule.name },
      h("span", { class: "place" }, n + 1),
      h("div", { class: "body tight" },
        h("div", { class: "row" }, h("span", { class: "tag " + tone }, label), h("strong", {}, rule.name),
          rule.enabled === false && h("span", { class: "tag" }, "off"),
          rule.dry_run && h("span", { class: "tag" }, "dry run"),
          over(rule) && h("span", { class: "tag" }, "over"), later(rule) && h("span", { class: "tag" }, "not yet")),
        h("p", {}, sentence(rule)),
        h("p", { class: "soft small" }, [rule.note, count ? `${number(count)} requests, last ${ago(last)}` : "no request yet"].filter(Boolean).join(" · "))),
      admin() ? h("div", { class: "tools row" },
        button("↑", () => move(n, n - 1), "plain", { disabled: n === 0, "aria-label": `Move ${rule.name} up` }),
        button("↓", () => move(n, n + 1), "plain", { disabled: n === draft.rules.length - 1, "aria-label": `Move ${rule.name} down` }),
        button(rule.enabled === false ? "Turn on" : "Turn off", () => { if (rule.enabled === false) delete rule.enabled; else rule.enabled = false; render(); }, "plain", { "data-key": "turn " + rule.name }),
        button("Edit", () => edit(rule), "", { "aria-label": `Edit ${rule.name}` })) : "");
  });
  const add = h("select", { "aria-label": "Add a rule", onchange: (event) => {
    const [name, make] = TEMPLATES[Number(event.target.value)];
    edit({ name: free(name === "Empty rule" ? "New rule" : name), ...make() }, true);
    event.target.value = "";
  } }, h("option", { value: "" }, "Add a rule…"), TEMPLATES.map(([name], n) => h("option", { value: n }, name)));
  add.value = "";
  return h("div", { class: "stack" },
    h("div", { class: "row" }, h("h1", { class: "grow" }, "Rules"), admin() && h("div", {}, add)),
    h("p", { class: "soft" }, "The first rule that applies decides. Without one, the visitor takes the check. Addresses in “always let in” of the settings come before all rules."),
    h("section", { class: "card" }, list.length ? list : h("p", { class: "soft" }, "No rules: every visitor takes the check.")),
    tryPanel());
}

const AGENTS = {
  "Chrome on Windows": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
  "Safari on iPhone": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1",
  "Chrome on Android": "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Mobile Safari/537.36",
  "Firefox on Linux": "Mozilla/5.0 (X11; Linux x86_64; rv:158.0) Gecko/20100101 Firefox/158.0",
  "Safari on macOS": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15",
  Googlebot: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
  GPTBot: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
  curl: "curl/8.17.0",
};
const attempt = { ip: "", country: "", agent: "Chrome on Windows", url: "https://" + "shop.example/", method: "GET", measured: "" };
let answer = null; // and what it was asked for
const question = () => JSON.stringify([draft, attempt, draft.rules.map((rule) => [later(rule), over(rule)])]);

function tryPanel() {
  if (answer && answer.asked !== question()) answer = null;
  const outdated = () => { answer = null; const old = document.getElementById("verdict"); if (old) old.remove(); };
  const field = (label, input) => h("label", { class: "field" }, h("span", {}, label), input);
  const bind = (name, props) => h("input", { ...props, value: attempt[name], oninput: (event) => { attempt[name] = event.target.value.trim(); outdated(); } });
  const pick = (name, options) => {
    const el = h("select", { onchange: (event) => { attempt[name] = event.target.value; outdated(); } },
      options.map(([value, label]) => h("option", { value }, label)));
    el.value = attempt[name];
    return el;
  };
  return h("form", {
    class: "card stack",
    onsubmit: async (event) => {
      event.preventDefault();
      const asked = question();
      let got;
      try {
        got = await api("/api/try", "POST", {
          settings: draft, ip: attempt.ip, url: attempt.url, method: attempt.method, navigation: attempt.method === "GET" && attempt.agent !== "curl",
          user_agent: AGENTS[attempt.agent], country: attempt.country.toUpperCase() || null,
          measured: attempt.measured === "" ? null : attempt.measured === "none" ? [] : [attempt.measured],
        });
      } catch (error) {
        got = { error: error.message };
      }
      if (asked !== question()) return;
      answer = { ...got, asked };
      render();
    },
  },
  h("div", { class: "tight" }, h("h2", {}, "Try the rules"),
    h("p", { class: "soft" }, "Shows what would happen to a request, unsaved changes included. Nothing is counted.")),
  h("div", { class: "two" },
    field("Address of the visitor", bind("ip", { placeholder: "203.0.113.7", required: true })),
    field("Country, if not the address's own", bind("country", { placeholder: "DE", maxlength: 2 })),
    field("Client", pick("agent", Object.keys(AGENTS).map((name) => [name, name]))),
    field("Requested address", bind("url", { required: true })),
    field("Method", pick("method", ["GET", "POST"].map((m) => [m, m]))),
    field("What the check measured", pick("measured", [["", "Not checked yet"], ["none", "Nothing special"], ["vpn", "VPN"], ["proxy", "Proxy"], ["relay", "Relay or accelerator"], ["unknown", "Not measured in full"]]))),
  h("div", { class: "row" }, h("button", { class: "primary" }, "Try"), answer && verdict()));
}

function verdict() {
  if (answer.error) return h("p", { class: "notice bad grow", role: "alert", id: "verdict" }, answer.error);
  const { rule, action, to, open: waiting, facts } = answer;
  const about = [country(facts.country), facts.asn ? "AS" + facts.asn : "no network number", answer.networks, FIELDS.os.options[facts.os], FIELDS.client.options[facts.client]].filter(Boolean).join(", ");
  const text = answer.trusted ? "Goes to the site: its address is always let in."
    : action === "redirect" ? `Redirected to ${to} by “${rule}”.`
      : action === "allow" ? `Goes to the site without a check, by “${rule}”.`
        : action === "block" ? `Blocked by “${rule}”.`
          : answer.open_path ? "Goes to the site: its path needs no check."
            : action === "challenge" ? `Has to take the second step, by “${rule}”.`
              : waiting && !facts.client ? "Gets a 503 until DNS answers whether it is a search engine."
                : waiting ? "Takes the check first; a rule then decides by what it measures."
                  : attempt.measured === "" ? "Takes the check. No rule applies." : "Goes to the site after the check. No rule applies.";
  return h("div", { class: "notice grow tight", role: "status", id: "verdict" }, h("strong", {}, text),
    answer.passed.length > 0 && h("span", {}, "Also applies: " + answer.passed.join(", ") + " (dry run, or a limit once they reach the site)."),
    h("span", { class: "small" }, about));
}

// ---- the rule editor -------------------------------------------------------

function edit(original, added) {
  const rule = copy(original);
  const dialog = h("dialog", { "aria-label": added ? "New rule" : "Edit rule", onclose: () => dialog.remove() });
  const field = (label, input, help) => h("label", { class: "field" }, h("span", {}, label), input, help && h("span", { class: "help" }, help));
  const local = (iso) => {
    if (!iso) return "";
    const date = new Date(iso);
    return new Date(date - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  };
  const when = Object.entries(rule.when || {}), unless = Object.entries(rule.unless || {});
  const name = h("input", { required: true, maxlength: 100, value: rule.name });
  const note = h("input", { value: rule.note || "" });
  const enabled = h("input", { type: "checkbox", checked: rule.enabled !== false });
  const dry = h("input", { type: "checkbox", checked: Boolean(rule.dry_run) });
  const from = h("input", { type: "datetime-local", value: local(rule.from) });
  const until = h("input", { type: "datetime-local", value: local(rule.until) });
  const to = h("input", { value: rule.to || "", placeholder: "https://m.shop.example{path}" });
  const limit = h("input", { type: "number", min: 1, value: rule.per_minute || 60 });
  const message = h("textarea", { maxlength: 1000, value: rule.message || "" });
  const action = h("select", { onchange: () => fields() }, Object.entries(ACTIONS).map(([value, [label]]) => h("option", { value }, label)));
  action.value = rule.action;
  const extra = h("div", { class: "stack" });
  const fields = () => extra.replaceChildren(
    h("p", { class: "help" }, ACTIONS[action.value][2]),
    ...[
      action.value === "redirect" && field("Send them to", to, "https://… or a path like /sorry. {path} stands for the requested path with its query."),
      action.value === "limit" && field("Requests per minute and address", limit),
      action.value === "block" && field("Message on the page (optional)", message),
    ].filter(Boolean));
  fields();
  const error = h("p", { class: "notice bad", role: "alert", hidden: true });

  const read = () => {
    if ([from, until].some((input) => input.validity.badInput)) throw new Error("A date is not complete. Fill it in or clear it.");
    const out = { name: name.value.trim() };
    if (!enabled.checked) out.enabled = false;
    if (dry.checked) out.dry_run = true;
    if (note.value.trim()) out.note = note.value.trim();
    const both = [["when", when], ["unless", unless]];
    for (const [key, list] of both) {
      const used = list.filter(([, values]) => values.length);
      if (used.length) out[key] = Object.fromEntries(used);
    }
    // The field has no seconds, and an hour of the year means two times.
    for (const [key, input] of [["from", from], ["until", until]]) {
      if (input.value === local(rule[key])) out[key] = rule[key];
      else if (input.value) out[key] = new Date(input.value).toISOString().replace(".000Z", "Z");
      if (input.value && local(out[key]) !== input.value) {
        throw new Error("There is no such time in your time zone: the clocks are put forward then.");
      }
    }
    out.action = action.value;
    if (out.action === "redirect") out.to = to.value.trim();
    if (out.action === "limit") out.per_minute = Number(limit.value);
    if (out.action === "block" && message.value.trim()) out.message = message.value.trim();
    return out;
  };
  // The list may have changed since: somebody else saved.
  const mine = () => {
    const at = draft.rules.findIndex((other) => same(other, rule));
    if (at < 0) throw new Error("Somebody else changed or removed this rule meanwhile. Cancel, then open it again.");
    return at;
  };
  const tell = (e) => {
    error.textContent = e.message;
    error.hidden = false;
    error.scrollIntoView({ block: "nearest" });
  };
  const done = async (event) => {
    event.preventDefault();
    const all = [...when, ...unless], empty = all.find(([, values]) => !values.length);
    const wrong = all.flatMap(([field, values]) => (field === "asn" ? values.filter((value) => typeof value !== "number") : []))[0];
    let made;
    const changed = () => {
      const next = copy(draft.rules);
      if (added) next.splice(place(made), 0, made); else next[mine()] = made;
      return next;
    };
    try {
      if (empty) throw new Error(`“${FIELDS[empty[0]].label}” needs a value. Fill it in or remove it.`);
      made = read();
      if (wrong) throw new Error(`“${wrong}” is no network number like 64496.`);
      // The server checks it as it will when saving.
      await api("/api/try", "POST", { settings: { ...draft, rules: changed() }, ip: "192.0.2.1", url: "https://a.example/", method: "GET", navigation: true, user_agent: "", measured: null, country: null });
      if (!dialog.open) return; // cancelled meanwhile
      draft.rules = changed();
    } catch (e) {
      tell(e);
      return;
    }
    dialog.close();
    render();
  };
  const duplicate = () => {
    let made;
    try { made = read(); } catch (e) { tell(e); return; }
    dialog.close();
    edit({ ...made, name: free(made.name) }, true);
  };
  const remove = () => {
    try { draft.rules.splice(mine(), 1); } catch (e) { tell(e); return; }
    dialog.close();
    render();
  };
  dialog.append(h("form", { onsubmit: done, novalidate: true },
    h("h1", {}, added ? "New rule" : "Edit rule"),
    field("Name", name),
    h("div", { class: "tight" }, field("Then", action), extra),
    conditions("If all of these hold", "Without a condition the rule applies to every request.", when),
    conditions("Unless one of these holds", "", unless),
    h("div", { class: "two" }, field("From (optional, your time zone)", from), field("Until (optional)", until)),
    field("Note (who asked for it, and why)", note),
    h("div", { class: "row" }, h("label", { class: "check" }, enabled, "On"),
      h("label", { class: "check" }, dry, "Dry run: only list what it would do")),
    error,
    h("footer", {}, !added && button("Delete", remove, "plain danger"),
      !added && button("Duplicate", duplicate, "plain"),
      h("span", { class: "grow" }), button("Cancel", () => dialog.close()), h("button", { class: "primary" }, added ? "Add" : "Done"))));
  document.body.append(dialog);
  dialog.showModal();
}

/** Edits a list of [field, values] in place. */
function conditions(title, help, list) {
  const box = h("div", {});
  const draw = () => {
    const used = new Set(list.map(([field]) => field));
    const add = h("select", { "aria-label": "Add a condition: " + title, onchange: (event) => {
      list.push([event.target.value, []]);
      draw();
      box.children[list.length - 1].querySelector("input, textarea").focus();
    } },
      h("option", { value: "" }, "Add a condition…"),
      Object.entries(FIELDS).filter(([field]) => !used.has(field)).map(([field, { label }]) => h("option", { value: field }, label)));
    add.value = "";
    box.replaceChildren(
      ...list.map((entry, n) => h("div", { class: "condition" },
        h("span", { class: "caption" }, FIELDS[entry[0]].label),
        h("div", { class: "value" }, values(entry)),
        button("Remove", () => { list.splice(n, 1); draw(); box.querySelector("select").focus(); }, "plain", { "aria-label": "Remove " + FIELDS[entry[0]].label }))),
      h("div", { class: "row" }, h("div", {}, add)));
  };
  draw();
  return h("fieldset", { class: "plain tight" }, h("legend", { class: "caption" }, title), help && h("p", { class: "help" }, help), box);
}

function values(entry) {
  const [field] = entry, { label, options, hint } = FIELDS[field];
  if (options) {
    // The file may name others, like the method PROPFIND.
    const all = [...new Set([...Object.keys(options), ...entry[1]])];
    return h("div", { class: "chips" }, all.map((value) => h("label", { class: "chip" },
      h("input", {
        type: "checkbox", checked: entry[1].includes(value),
        onchange: (event) => { entry[1] = all.filter((v) => (v === value ? event.target.checked : entry[1].includes(v))); },
      }), options[value] || value)));
  }
  if (field === "country") return countries(entry);
  return h("textarea", {
    "aria-label": label, placeholder: hint, value: entry[1].join("\n"),
    oninput: (event) => {
      const lines = event.target.value.split(field === "user_agent" ? "\n" : /[\s,]+/).map((line) => line.trim()).filter(Boolean);
      entry[1] = field === "asn" ? lines.map((line) => (/^(AS)?\d+$/i.test(line) ? Number(line.replace(/^AS/i, "")) : line)) : lines;
    },
  });
}

function countries(entry) {
  const box = h("div", { class: "tight" });
  const draw = (focus) => {
    const add = (code) => { if (!entry[1].includes(code)) entry[1] = [...entry[1], code]; };
    const input = h("input", {
      list: "countries", placeholder: "Name or code", "aria-label": "Add a country",
      onchange: (event) => {
        const text = event.target.value.trim().toLowerCase();
        const code = state.countries.find((c) => c.toLowerCase() === text || country(c).toLowerCase() === text);
        if (code) { add(code); draw(true); }
      },
      onkeydown: (event) => { if (event.key === "Enter") { event.preventDefault(); event.target.dispatchEvent(new Event("change")); } },
    });
    box.replaceChildren(
      h("div", { class: "chips" }, entry[1].map((code) => h("span", { class: "chip" }, country(code),
        button("✕", () => { entry[1] = entry[1].filter((c) => c !== code); draw(true); }, "", { "aria-label": "Remove " + country(code) })))),
      h("div", { class: "row" }, h("div", { class: "grow" }, input), button("Add the EU", () => { EU.forEach(add); draw(true); }, "plain")),
      h("datalist", { id: "countries" }, state.countries.map((code) => h("option", { value: country(code) }, code))));
    if (focus) input.focus();
  };
  draw();
  return box;
}

// ---- settings --------------------------------------------------------------

const SETTINGS = [
  ["Check", [
    ["pow", "Second step", { "step-up": "For suspicious or incomplete visits", always: "For everybody", off: "Never: suspicious visits are refused" }],
    ["clearance_secs", "A passed check lasts (seconds)", "60 to 2592000"],
    ["privacy_url", "Privacy notice", "https://… or a path; linked on the check page", "text"],
  ]],
  ["Without a check", [
    ["allow_nets", "Always let in: addresses and prefixes", "One per line. They come before all rules and are never blocked.", "list"],
    ["allow_paths", "Paths that need no check", "One per line, exact or everything below one ending in /. Rules that block still apply.", "list"],
  ]],
  ["Floods", [
    ["drop_after_per_minute", "Block an address above so many unchecked requests per minute", "0 turns it off"],
    ["drop_secs", "For how long (seconds)", "1 to 86400"],
    ["clearance_per_minute", "Requests to the site per minute with one passed check", "Above it they get a 429. 0 turns it off"],
  ]],
  ["Proof of work", [
    ["min_difficulty", "Difficulty for a spotless visit", "Expected hashes"],
    ["max_difficulty", "Difficulty at most", "Up to 1000000"],
    ["memory_kib", "Memory per hash (KiB)", "8 to 65536"],
    ["iterations", "Argon2id passes", "1 to 10"],
    ["busy_per_minute", "Harder above so many solutions per minute", "In all"],
    ["network_per_minute", "Harder above so many tasks per minute and network", "Per /24 or /48"],
  ]],
];

function settingsPage() {
  const input = ([key, label, help, kind]) => {
    const value = draft[key], off = !admin();
    let el;
    if (typeof help === "object") {
      el = h("select", { disabled: off, onchange: (e) => { draft[key] = e.target.value; noted(); } }, Object.entries(help).map(([v, text]) => h("option", { value: v }, text)));
      el.value = value;
    } else if (kind === "list") {
      el = h("textarea", { disabled: off, value: value.join("\n"), onchange: (e) => { draft[key] = e.target.value.split(/[\s,]+/).filter(Boolean); noted(); } });
    } else {
      el = h("input", {
        disabled: off, value, type: kind || "number",
        onchange: (e) => {
          if (!kind && e.target.value === "") e.target.value = draft[key]; // 0 may turn something off
          draft[key] = kind ? e.target.value.trim() : Number(e.target.value);
          noted();
        },
      });
    }
    const standard = state.defaults[key];
    const hint = [typeof help === "string" && help, typeof help === "string" && !kind && !same(standard, value) && `Default ${standard}`].filter(Boolean).join(". ");
    return h("label", { class: "field" }, h("span", {}, label), el, hint && h("span", { class: "help" }, hint));
  };
  return h("div", { class: "stack" },
    h("h1", {}, "Settings"),
    SETTINGS.map(([title, fields]) => h("section", { class: "card" }, h("header", {}, h("h2", {}, title)), h("div", { class: "two" }, fields.map(input)))),
    admin() && h("section", { class: "card row" },
      h("div", { class: "grow tight" }, h("h2", {}, "Revoke every clearance"), h("p", { class: "soft" }, "All visitors take the check again.")),
      button(draft.epoch > state.settings.epoch ? "Will be revoked when you save" : "Revoke", () => { draft.epoch = state.settings.epoch + 1; render(); }, "danger", { disabled: draft.epoch > state.settings.epoch })));
}

// ---- history ---------------------------------------------------------------

let versions = [];

function historyPage() {
  const restore = (version) => drop() && alone(async () => {
    try {
      draft = await api("/api/history/" + version.name);
      base = state.version;
      reason = "";
      draft.epoch = Math.max(draft.epoch, state.settings.epoch);
      tab = "rules";
      render();
      toast(dirty() ? "Loaded. Look it over and save to apply it." : "These are the settings in force.");
    } catch (error) {
      failed(error);
    }
  });
  return h("div", { class: "stack" },
    h("h1", {}, "History"),
    h("section", { class: "card scroll" }, versions.length ? h("table", {},
      h("thead", {}, h("tr", {}, ["When", "Who", "Changes", "Reason", ""].map((head) => h("th", {}, head)))),
      h("tbody", {}, versions.map((version) => h("tr", {},
        h("td", { class: "time" }, time(version.at)),
        h("td", {}, version.by),
        h("td", { class: "wide" }, version.changes ? version.changes.map((change) => h("div", {}, change)) : "First known settings"),
        h("td", { class: "wide" }, version.note),
        h("td", {}, version.in_force ? h("span", { class: "tag good" }, "in force") : admin() && button("Load", () => restore(version)))))))
      : h("p", { class: "soft" }, "No settings were saved yet.")));
}

// ---- running ---------------------------------------------------------------

// Fresh numbers, but never under the hands of somebody who is typing.
setInterval(async () => {
  if (!state || document.hidden || !["overview", "events"].includes(tab) || document.querySelector("dialog")) return;
  try {
    await load();
    if (tab === "events") found = await events();
  } catch (error) {
    if (error.status === 401) failed(error);
    return;
  }
  const typing = ["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement.tagName);
  if (!typing) render();
}, 10000);

window.addEventListener("beforeunload", (event) => { if (state ? dirty() : draft) event.preventDefault(); });

if (token) start(); else login();
