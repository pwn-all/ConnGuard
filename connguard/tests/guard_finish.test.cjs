// Run: node --test tests/guard_finish.test.cjs (from connguard/).
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const source = fs.readFileSync(path.join(__dirname, "../static-web/guard/finish.js"), "utf8");

// `replies` are what the server answers, in turn; the last one repeats.
function browser(replies, { base = "", cookieEnabled = true, session = new Map(), solve, widget, again = false } = {}) {
  replies = [].concat(replies);
  const events = new Map(), requests = [], navigations = [], workers = [];
  const status = { textContent: "" }, bar = { hidden: true, value: 0 };
  const attributes = { "data-base": base, "data-guard-token": "page-token", "data-guard-nonce": "nonce" };
  const context = {
    document: {
      getElementById: id => id === "guard-progress" ? bar : status,
      body: { getAttribute: name => attributes[name], hasAttribute: name => again && name === "data-again" },
      addEventListener: (name, callback) => events.set(name, callback),
      createElement: () => ({}),
      head: { appendChild: script => queueMicrotask(widget ? script.onload : script.onerror) }
    },
    turnstile: { render: (selector, options) => widget(selector, options) },
    fetch: async (url, options) => {
      requests.push({ url, body: JSON.parse(options.body) });
      const reply = replies.length > 1 ? replies.shift() : replies[0];
      return { ok: !reply.error, json: async () => reply };
    },
    location: { replace: url => navigations.push(url), reload: () => navigations.push("reload") },
    navigator: { cookieEnabled, hardwareConcurrency: 8 },
    sessionStorage: {
      getItem: key => session.has(key) ? session.get(key) : null,
      setItem: (key, value) => session.set(key, value)
    },
    Worker: class {
      constructor(url) { this.url = url; workers.push(this); }
      postMessage(job) { this.job = job; queueMicrotask(() => solve(this, job)); }
      terminate() { this.ended = true; }
    },
    URL,
    AbortSignal,
    // Only the pause between two tries runs; the page's own deadline does not.
    setTimeout: (callback, ms) => { if (ms === 1000) queueMicrotask(callback); return 1; },
    clearTimeout: () => {}
  };
  context.window = context;
  vm.runInNewContext(source, context);
  const verdict = detail => events.get("cg:verdict")({ detail });
  return { events, requests, navigations, status, bar, workers, session, verdict };
}

test("an allow-looking DOM event cannot override a server refusal", async () => {
  const b = browser({ error: "step_up_required" });
  await b.verdict({ action: "allow", score: 0 });
  assert.equal(b.navigations.length, 0);
  assert.match(b.status.textContent, /cannot be let in/);
  assert.deepEqual(b.requests, [{ url: "/guard/complete", body: { hp_token: "page-token", nonce: "nonce" } }]);
});

test("the server callback is used once and ignores browser-supplied scores", async () => {
  const callback = "https://site.example/__connguard/callback?code=abc&state=def";
  const b = browser({ redirect_url: callback });
  await b.verdict({ action: "block", score: 100 });
  await b.verdict({ action: "allow", score: 0 });
  assert.deepEqual(b.navigations, [callback]);
  assert.equal(b.requests.length, 1);
});

test("invalid and non-HTTPS callbacks cannot navigate", async () => {
  for (const callback of ["javascript:alert(1)", "http://site.example/", "https://user:pass@site.example/"]) {
    const b = browser({ redirect_url: callback });
    await b.verdict({});
    assert.equal(b.navigations.length, 0);
    assert.match(b.status.textContent, /has not been granted/);
  }
});

test("live updates do not trigger a second authorization flow", async () => {
  const b = browser({ redirect_url: "https://site.example/" });
  await b.verdict({ live: true });
  assert.equal(b.requests.length, 0);
});

const task = { salt: "00".repeat(16), memory_kib: 8, iterations: 1, difficulty: 4 };

test("a proof of work is solved by several workers and sent once", async () => {
  const b = browser([{ pow: task, expires_in: 300 }, { error: "busy" }, { reload: true }], {
    base: "/__connguard",
    solve: (worker, job) => {
      worker.onmessage({ data: { tried: 1 } });
      if (job.start === 2) worker.onmessage({ data: { nonce: 42 } });
    }
  });
  await b.verdict({});
  assert.deepEqual(b.workers.map(w => [w.url, w.job.start, w.job.step, w.ended]),
    [0, 1, 2, 3].map(n => ["/__connguard/guard/pow-worker.js?v=1", n, 4, true]));
  assert.equal(b.workers[0].job.wasm, "/__connguard/guard/pow.wasm?v=1");
  assert.deepEqual(b.requests.map(r => r.body.pow), [undefined, 42, 42]);
  assert.deepEqual(b.navigations, ["reload"]);
  assert.ok(b.bar.hidden);
});

test("a browser that cannot run the proof of work is told so", async () => {
  const b = browser({ pow: task, expires_in: 300 }, { solve: worker => worker.onmessage({ data: { error: "no wasm" } }) });
  await b.verdict({});
  assert.equal(b.requests.length, 1);
  assert.match(b.status.textContent, /WebAssembly/);
  assert.ok(b.workers.every(w => w.ended));
});

test("a proof of work ends with the page's lifetime", async () => {
  const b = browser({ pow: task, expires_in: 1 }, { solve: () => {} });
  await b.verdict({});
  assert.equal(b.requests.length, 1);
  assert.match(b.status.textContent, /too long/);
  assert.ok(b.workers.length && b.workers.every(w => w.ended));
});

test("a Turnstile token goes to the server, which decides", async () => {
  const widgets = [];
  const b = browser([{ turnstile: "site-key", expires_in: 120 }, { error: "turnstile_failed" }], {
    widget: (selector, options) => { widgets.push([selector, options]); options.callback("token"); }
  });
  await b.verdict({});
  const [[selector, options]] = widgets;
  assert.deepEqual([selector, options.sitekey, options.action, options.cData],
    ["#guard-turnstile", "site-key", "connguard", "nonce"]);
  assert.deepEqual(b.requests.map(r => r.body.turnstile), [undefined, "token"]);
  assert.equal(b.navigations.length, 0);
  assert.equal(b.workers.length, 0);

  const blocked = browser({ turnstile: "site-key", expires_in: 120 });
  await blocked.verdict({});
  assert.equal(blocked.requests.length, 1);
  assert.match(blocked.status.textContent, /could not be loaded/);
});

test("a browser that drops the cookie does not reload for ever", async () => {
  const first = browser({ reload: true }, { base: "/__connguard" });
  await first.verdict({});
  assert.deepEqual(first.navigations, ["reload"]);
  for (const options of [{ session: first.session }, { cookieEnabled: false }]) {
    const again = browser({ reload: true }, { base: "/__connguard", ...options });
    await again.verdict({});
    assert.equal(again.requests.length + again.navigations.length, 0);
    assert.match(again.status.textContent, /cookie/);
  }
});

test("a visitor asked again by a rule is no browser without cookies, but not for ever", async () => {
  const session = new Map(), base = "/__connguard";
  await browser({ reload: true }, { base, session }).verdict({});
  for (let n = 1; n <= 5; n++) {
    const b = browser({ reload: true }, { base, session, again: true });
    await b.verdict({});
    assert.deepEqual(b.navigations, n <= 4 ? ["reload"] : []);
    if (n === 5) assert.match(b.status.textContent, /keeps changing its network/);
  }
  // The visitor reloads the page once the connection is stable.
  const later = browser({ reload: true }, { base, session, again: true });
  await later.verdict({});
  assert.deepEqual(later.navigations, ["reload"]);
});
