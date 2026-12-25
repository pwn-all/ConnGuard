/* botguard-probe.js — client-side signal collection for ConnGuard's demo.
 *
 * Runs on `/` and `/products/botguard.html`. Collects four families of browser
 * signals, POSTs the raw measurements to /me, and renders the server's fused
 * 0-100 verdict back into the page. No third-party calls; everything is
 * same-origin so it satisfies the page CSP (script-src 'self'; connect-src
 * 'self'). The server is the only scorer; no score is computed here.
 *
 *   1. WebRTC IP leak        — real local/public IPs vs. the TCP connection IP.
 *   2. JS / headless leaks   — navigator.webdriver, automation driver props,
 *                              plugin/permission/platform inconsistencies.
 *   3. Locale consistency    — Intl timezone + languages (server cross-checks
 *                              against geo-IP).
 *   4. FROST OPFS/SSD timing — Origin Private File System capability and
 *                              random-read latency distribution (shown, not
 *                              scored: the clamped timer cannot tell RAM from
 *                              SSD).
 *
 * Each probe is defensive: any failure yields a partial result, never throws
 * out of the orchestrator.
 */
(function () {
  "use strict";

  // Where ConnGuard's endpoints live: under a prefix when it fronts a site.
  var BASE = (document.body && document.body.getAttribute("data-base")) || "";
  var SAMPLES = 64; // FROST random-read samples
  var BLOCK = 4096; // 4 kB reads, matching the FROST methodology
  var FILE_BYTES = 8 * 1024 * 1024; // 8 MB OPFS file to span for random reads

  // ---- helpers ----
  function pctl(sorted, p) {
    if (!sorted.length) return 0;
    var i = Math.min(sorted.length - 1, Math.max(0, Math.floor((p / 100) * sorted.length)));
    return sorted[i];
  }
  function stats(samples) {
    var s = samples.slice().sort(function (a, b) { return a - b; });
    var n = s.length;
    var sum = 0; for (var i = 0; i < n; i++) sum += s[i];
    var mean = n ? sum / n : 0;
    var varSum = 0; for (var j = 0; j < n; j++) varSum += (s[j] - mean) * (s[j] - mean);
    return {
      samples: n,
      read_median_ms: pctl(s, 50),
      read_p10_ms: pctl(s, 10),
      read_p90_ms: pctl(s, 90),
      read_min_ms: n ? s[0] : 0,
      read_stdev_ms: n ? Math.sqrt(varSum / n) : 0,
    };
  }

  // ---- 1. WebRTC IP leak ----
  // Host/mDNS candidates, plus one exchange with the server's own TURN endpoint
  // when the page carries this page's single-use credentials (data-turn-* on
  // #cg-assets). The endpoint records the address the browser's UDP traffic
  // leaves from and the server compares it with the HTTP connection; it answers
  // only this site's pages and relays nothing (see src/turn.rs). It is asked by
  // host name (IPv4) and, with data-turn-v6, at its IPv6 address too, so a VPN
  // that carries only IPv4 shows where IPv6 leaves from.
  function probeWebRtc() {
    return new Promise(function (resolve) {
      var out = {
        supported: false, gathered: false,
        host_candidates: [], srflx_candidates: [],
        local_ips: [], public_ips: [], mdns_only: false,
      };
      var RTC = window.RTCPeerConnection || window.webkitRTCPeerConnection;
      if (!RTC) return resolve(out);
      out.supported = true;
      var pc, iceServers = [], assets = document.getElementById("cg-assets");
      var turnPort = assets && assets.getAttribute("data-turn-port");
      if (turnPort) {
        var turnUser = assets.getAttribute("data-turn-user") || "";
        var turnPass = assets.getAttribute("data-turn-pass") || "";
        iceServers.push({
          urls: "turn:" + location.hostname + ":" + turnPort + "?transport=udp",
          username: turnUser,
          credential: turnPass,
        });
        var turnV6 = assets.getAttribute("data-turn-v6") || "";
        if (/^[0-9a-f:]+$/i.test(turnV6)) {
          iceServers.push({
            urls: "turn:[" + turnV6 + "]:" + turnPort + "?transport=udp",
            username: turnUser,
            credential: turnPass,
          });
        }
      }
      // A browser that rejects the IPv6 literal still asks over IPv4.
      var tries = [iceServers, iceServers.slice(0, 1), []];
      for (var t = 0; t < tries.length && !pc; t++) {
        try { pc = new RTC({ iceServers: tries[t] }); iceServers = tries[t]; } catch (e) {}
      }
      if (!pc) return resolve(out);

      var ipRe = /([0-9]{1,3}(?:\.[0-9]{1,3}){3})|([a-f0-9]{1,4}(?::[a-f0-9]{0,4}){2,7})/i;
      var sawMdns = false, sawPlain = false;

      // 100.64.0.0/10 (carrier-grade NAT) and 192.0.0.0/24 (a 464XLAT CLAT's or
      // DS-Lite B4's interface) number a phone's mobile interface: never an egress.
      function isPrivate(ip) {
        return /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|192\.0\.0\.|::1|fe80:|fc|fd)/i.test(ip);
      }
      function handle(cand) {
        if (!cand) return;
        out.gathered = true;
        if (/\.local/i.test(cand)) { sawMdns = true; }
        var m = cand.match(ipRe);
        if (!m) return;
        var ip = m[0];
        var typ = (cand.match(/typ (\w+)/) || [])[1];
        if (typ === "host") out.host_candidates.push(ip);
        if (typ === "srflx" || typ === "prflx") out.srflx_candidates.push(ip);
        sawPlain = true;
        if (isPrivate(ip)) {
          if (out.local_ips.indexOf(ip) < 0) out.local_ips.push(ip);
        } else if (out.public_ips.indexOf(ip) < 0) {
          out.public_ips.push(ip);
        }
      }

      pc.onicecandidate = function (e) {
        if (e.candidate && e.candidate.candidate) handle(e.candidate.candidate);
        else { finish(); }
      };
      try {
        pc.createDataChannel("cg");
        pc.createOffer().then(function (o) { return pc.setLocalDescription(o); }).catch(finish);
      } catch (e) { finish(); }

      var done = false;
      function finish() {
        if (done) return; done = true;
        out.mdns_only = sawMdns && !sawPlain ? true : (sawMdns && out.public_ips.length === 0 && out.local_ips.length === 0);
        try { pc.close(); } catch (e) {}
        resolve(out);
      }
      // Hard cap; the TURN exchange takes two round trips.
      setTimeout(finish, iceServers.length ? 2000 : 1200);
    });
  }

  // ---- 2. JS / headless / automation leaks ----
  function probeJs() {
    var nav = navigator;
    var out = {
      reported: true,
      webdriver: !!nav.webdriver,
      headless_hints: [],
      languages: (nav.languages && Array.prototype.slice.call(nav.languages)) || [],
      language: nav.language || null,
      plugins: (nav.plugins && nav.plugins.length) || 0,
      mime_types: (nav.mimeTypes && nav.mimeTypes.length) || 0,
      hardware_concurrency: typeof nav.hardwareConcurrency === "number" ? nav.hardwareConcurrency : -1,
      device_memory: typeof nav.deviceMemory === "number" ? nav.deviceMemory : 0,
      platform: nav.platform || null,
      ua_data_platform: (nav.userAgentData && nav.userAgentData.platform) || null,
      max_touch_points: typeof nav.maxTouchPoints === "number" ? nav.maxTouchPoints : -1,
      automation_props: [],
      devtools_client: devtoolsClient(),
      permission_anomaly: false,
      pdf_viewer_enabled: typeof nav.pdfViewerEnabled === "boolean" ? nav.pdfViewerEnabled : null,
    };

    // Known automation/driver leak property names (Selenium, ChromeDriver, etc.)
    var winProps = ["_phantom", "__nightmare", "callPhantom", "domAutomation",
      "domAutomationController", "__webdriver_evaluate", "__selenium_unwrapped",
      "__driver_evaluate", "_Selenium_IDE_Recorder", "__webdriver_script_fn",
      // Playwright's exposeFunction/exposeBinding, in all three engines (1.66).
      "__playwright__binding__", "__pwInitScripts"];
    for (var i = 0; i < winProps.length; i++) {
      try { if (window[winProps[i]] !== undefined || document[winProps[i]] !== undefined) out.automation_props.push(winProps[i]); } catch (e) {}
    }
    // ChromeDriver injects document properties starting with cdc_ / $cdc_.
    try {
      for (var k in document) { if (/\$?cdc_|\$cdc_asdjflasutopfhvcZLmcfl/.test(k)) { out.automation_props.push("cdc_doc_prop"); break; } }
    } catch (e) {}
    // ChromeDriver 155 sets its cdc_<22-char key>_* globals on window instead.
    // The shape, not a bare cdc_ prefix, so a page or extension global named
    // cdc_… does not count; the two known keys also count under a binary-patched
    // prefix. Own names only: element ids and frame names are not own
    // properties of window.
    try {
      var own = Object.getOwnPropertyNames(window);
      for (var j = 0; j < own.length; j++) {
        if (/^\$?cdc_[A-Za-z0-9]{22}_|adoQpoasnfa76pfcZLmcfl|asdjflasutopfhvcZLmcfl/.test(own[j])) { out.automation_props.push("cdc_win_prop"); break; }
      }
      // Under any prefix: ChromeDriver keeps its own copies of these seven
      // (after bot-signal's check, MIT).
      var copied = own.some(function (name) {
        return /.Array$/.test(name) && ["Array", "Object", "Promise", "Proxy", "Symbol", "JSON", "Window"].every(function (builtin) {
          var d = Object.getOwnPropertyDescriptor(window, name.slice(0, -5) + builtin);
          return !!d && d.value === window[builtin];
        });
      });
      if (copied && out.automation_props.indexOf("cdc_win_prop") < 0) out.automation_props.push("cdc_renamed");
    } catch (e) {}
    if (cdpBinding()) out.automation_props.push("cdp_binding");
    if (historyUnthrottled()) out.automation_props.push("history_unthrottled");

    // Headless heuristics (each weak; the server scales with count).
    var ua = nav.userAgent || "";
    if (/headless/i.test(ua)) out.headless_hints.push("headless_ua");
    if (out.plugins === 0 && /chrome|chromium/i.test(ua) && !/mobile|android/i.test(ua))
      out.headless_hints.push("no_plugins");
    if (!window.chrome && /chrome|chromium/i.test(ua) && !/edg\//i.test(ua))
      out.headless_hints.push("missing_chrome_obj");
    if (out.languages.length === 0) out.headless_hints.push("empty_languages");
    if (nav.webdriver) out.headless_hints.push("webdriver_flag");

    return out;
  }

  // Chromium outside Android's WebView, whose host app may do any of the below.
  function chromiumBrowser() {
    return /Chrome\//.test(navigator.userAgent) && !/; wv\)/.test(navigator.userAgent);
  }
  function nativeCode(fn) {
    return /\{\s*\[native code\]\s*\}\s*$/.test(Function.prototype.toString.call(fn));
  }
  // A DevTools client with Runtime enabled (a driver, or an open DevTools
  // window) is sent every console call, and V8 formats a logged error's stack
  // for it: that calls Error.prepareStackTrace. The idea is fpscanner's (MIT).
  // A console wrapped by a logging script may read the stack itself: not asked,
  // and a Proxy or a bound function has no name in its text.
  function devtoolsClient() {
    var seen = false, probe = null, debug = console.debug, native = /^function debug\(\) \{ \[native code\] \}$/;
    try {
      var old = Object.getOwnPropertyDescriptor(Error, "prepareStackTrace");
      if (!chromiumBrowser() || !native.test(Function.prototype.toString.call(debug)) || (old && !old.configurable)) return false;
      Object.defineProperty(Error, "prepareStackTrace", { configurable: true, writable: true, value: function (error) {
        if (error === probe) seen = true;
        return "";
      } });
      try {
        probe = new Error("");
        debug.call(console, probe);
      } finally {
        if (old) Object.defineProperty(Error, "prepareStackTrace", old);
        else delete Error.prepareStackTrace;
      }
    } catch (e) {}
    return seen;
  }
  // DevTools' Runtime.addBinding (Puppeteer's and Playwright's exposeFunction)
  // leaves a native function without a name on window. An extension's Proxy of
  // an unnamed function reads the same, but its prototype names the function
  // underneath.
  function cdpBinding() {
    try {
      return chromiumBrowser() && Object.getOwnPropertyNames(window).some(function (name) {
        var d = Object.getOwnPropertyDescriptor(window, name);
        return !!d && typeof d.value === "function" && d.value.name === "" && nativeCode(d.value) &&
          !!d.value.prototype && d.value.prototype.constructor === d.value;
      });
    } catch (e) { return false; }
  }
  // Chromium drops a frame's history updates past 200 in 10 s. Puppeteer and
  // Playwright start it with --disable-ipc-flooding-protection, which lifts
  // that. In a frame of its own: the page's own updates and navigations count
  // against the same limit. Both checks are rebrowser-bot-detector's ideas.
  // shortcut: 200 holds in Chrome 113 to 160 (older ones are not asked);
  // measure again when tests/browser moves to a new Chrome.
  function historyUnthrottled() {
    var frame = null, updates = 210, applied = 0;
    try {
      if (!chromiumBrowser() || !(/Chrome\/(\d+)/.exec(navigator.userAgent)[1] >= 113) || !document.body) return false;
      frame = document.createElement("iframe");
      frame.hidden = true;
      document.body.appendChild(frame);
      var history = frame.contentWindow.history, started = performance.now();
      // A machine this slow is let go rather than held up.
      for (var i = 1; i <= updates && performance.now() - started < 200; i++) history.replaceState(i, "");
      applied = history.state;
    } catch (e) {}
    if (frame) frame.remove();
    return applied === updates;
  }

  // Permission/Notification inconsistency: headless Chrome reports
  // Notification.permission === 'denied' while permissions.query says 'prompt'.
  // The answer is asynchronous; the caller awaits it before sending.
  function probePermission() {
    try {
      var nav = navigator;
      if (window.Notification && nav.permissions && nav.permissions.query) {
        return nav.permissions.query({ name: "notifications" }).then(function (st) {
          return Notification.permission === "denied" && st.state === "prompt";
        }).catch(function () { return false; });
      }
    } catch (e) {}
    return Promise.resolve(false);
  }

  // ---- 3. Locale ----
  function probeLocale() {
    var out = { timezone: null, tz_offset_min: 0, languages: [], locale: null };
    try {
      var ro = Intl.DateTimeFormat().resolvedOptions();
      out.timezone = ro.timeZone || null;
      out.locale = ro.locale || null;
    } catch (e) {}
    try { out.tz_offset_min = -new Date().getTimezoneOffset(); } catch (e) {}
    out.languages = (navigator.languages && Array.prototype.slice.call(navigator.languages)) || [];
    return out;
  }

  // ---- 4. FROST: OPFS/SSD random-read timing fingerprint ----
  async function probeFrost(control) {
    var out = {
      opfs: false, sync_access: false,
      cross_origin_isolated: !!self.crossOriginIsolated,
      timer_resolution_ms: timerResolution(),
      samples: 0, read_median_ms: 0, read_p10_ms: 0, read_p90_ms: 0,
      read_min_ms: 0, read_stdev_ms: 0, write_ms: 0, quota_mb: 0,
      storage_class: "unknown", error: null,
    };
    try {
      if (navigator.storage && navigator.storage.estimate) {
        var est = await navigator.storage.estimate();
        out.quota_mb = est && est.quota ? Math.round(est.quota / (1024 * 1024)) : 0;
      }
    } catch (e) {}

    if (!navigator.storage || !navigator.storage.getDirectory) {
      out.error = "no_opfs"; return out;
    }
    var root, fh, handle;
    try {
      root = await navigator.storage.getDirectory();
      out.opfs = true;
      fh = await root.getFileHandle("cg_frost.bin", { create: true });
    } catch (e) { out.error = "opfs_open_failed"; return out; }

    // Prefer the low-overhead synchronous access handle (the FROST fast path).
    // It only exists inside a Worker in some engines; fall back to async I/O.
    try {
      if (fh.createSyncAccessHandle) {
        handle = await fh.createSyncAccessHandle();
        out.sync_access = true;
        await frostSync(handle, out, control);
        handle.close();
      } else {
        await frostAsync(fh, out, control);
      }
    } catch (e) {
      out.error = "io_failed:" + (e && e.name ? e.name : "x");
      try { if (handle) handle.close(); } catch (e2) {}
    }
    try { await root.removeEntry("cg_frost.bin"); } catch (e) {}

    out.storage_class = classify(out);
    return out;
  }

  function timerResolution() {
    // Estimate performance.now() granularity by sampling smallest non-zero delta.
    var min = Infinity, prev = performance.now();
    for (var i = 0; i < 5000; i++) {
      var t = performance.now();
      var d = t - prev;
      if (d > 0 && d < min) min = d;
      prev = t;
    }
    return isFinite(min) ? min : 0;
  }

  function makeBlock() {
    var buf = new Uint8Array(BLOCK);
    for (var i = 0; i < BLOCK; i++) buf[i] = (Math.random() * 256) | 0;
    return buf;
  }

  async function frostSync(handle, out, control) {
    // Fill a file larger than the typical page-cache slice with random data so
    // random reads exercise the device, then time random 4 kB reads.
    var block = makeBlock();
    var t0 = performance.now();
    for (var off = 0; off < FILE_BYTES; off += BLOCK) {
      if (control && control.cancelled) throw new Error("cancelled");
      handle.write(block, { at: off });
    }
    handle.flush();
    out.write_ms = performance.now() - t0;

    var rbuf = new Uint8Array(BLOCK);
    var maxOff = FILE_BYTES - BLOCK;
    var times = [];
    for (var s = 0; s < SAMPLES; s++) {
      if (control && control.cancelled) throw new Error("cancelled");
      var at = (Math.floor(Math.random() * (maxOff / BLOCK)) * BLOCK);
      var a = performance.now();
      handle.read(rbuf, { at: at });
      times.push(performance.now() - a);
    }
    Object.assign(out, stats(times));
  }

  async function frostAsync(fh, out, control) {
    // Async OPFS path: write once via a writable stream, then time getFile/slice
    // reads. Coarser than sync handles but still device-sensitive.
    var block = makeBlock();
    var w = await fh.createWritable();
    var t0 = performance.now();
    for (var off = 0; off < FILE_BYTES; off += BLOCK) {
      if (control && control.cancelled) { try { await w.abort(); } catch (e) {} throw new Error("cancelled"); }
      await w.write(block);
    }
    await w.close();
    out.write_ms = performance.now() - t0;

    var file = await fh.getFile();
    var maxOff = FILE_BYTES - BLOCK;
    var times = [];
    for (var s = 0; s < SAMPLES; s++) {
      if (control && control.cancelled) throw new Error("cancelled");
      var at = Math.floor(Math.random() * (maxOff / BLOCK)) * BLOCK;
      var a = performance.now();
      await file.slice(at, at + BLOCK).arrayBuffer();
      times.push(performance.now() - a);
    }
    Object.assign(out, stats(times));
  }

  function classify(o) {
    if (!o.opfs || o.samples < 8) return "unknown";
    // No "memory" class: performance.now() is clamped to 0.1 ms or coarser
    // here (no cross-origin isolation), so a RAM disk reads like an SSD.
    if (o.read_median_ms > 2.0) return "slow"; // HDD / network / contended
    return "ssd";
  }

  // ---- orchestration ----
  function setText(id, v) { var el = document.getElementById(id); if (el) el.textContent = v; }

  // ---- radial dot ring -------------------------------------------------
  // Each check owns an arc of dots that fills green (ok) / amber (warn) /
  // red (flag) as it resolves. The dots are intentionally unlabeled — only
  // the aggregate result is shown.
  var RING_CHECKS = ["tcp", "rtt", "mtu", "proto", "webrtc", "js", "locale", "storage", "assets"];
  var DOTS_PER = 6;
  var ringGroups = {};   // key -> [dot els]
  var ringState = {};    // key -> "ok"|"warn"|"flag"|"run"

  function buildRing() {
    var wrap = document.getElementById("cg-ring");
    if (!wrap || wrap.getAttribute("data-built")) return;
    wrap.setAttribute("data-built", "1");
    var size = wrap.clientWidth || 340;
    var cx = size / 2, cy = size / 2;
    var rOuter = size * 0.43, rInner = size * 0.31;
    var total = RING_CHECKS.length * DOTS_PER;

    for (var i = 0; i < total; i++) {
      var ang = (i / total) * Math.PI * 2 - Math.PI / 2;
      var d = document.createElement("div");
      d.className = "cg-dot";
      d.style.left = (cx + rOuter * Math.cos(ang)) + "px";
      d.style.top = (cy + rOuter * Math.sin(ang)) + "px";
      wrap.appendChild(d);
      var key = RING_CHECKS[Math.floor(i / DOTS_PER)];
      (ringGroups[key] = ringGroups[key] || []).push(d);
    }
    // Inner decorative ring (no meaning — ambience only).
    var dec = [];
    for (var j = 0; j < 30; j++) {
      var a2 = (j / 30) * Math.PI * 2;
      var e = document.createElement("div");
      e.className = "cg-dot dec";
      e.style.left = (cx + rInner * Math.cos(a2)) + "px";
      e.style.top = (cy + rInner * Math.sin(a2)) + "px";
      wrap.appendChild(e);
      dec.push(e);
    }
    setInterval(function () {
      for (var k = 0; k < 4; k++) {
        var el = dec[(Math.random() * dec.length) | 0];
        el.className = "cg-dot dec" + (Math.random() < 0.5 ? " on" : "");
      }
    }, 320);
  }

  function setRing(key, state) {
    var g = ringGroups[key];
    if (!g || ringState[key] === state) return;
    ringState[key] = state;
    g.forEach(function (d, i) {
      setTimeout(function () { d.className = "cg-dot " + state; }, i * 70);
    });
    // Stop the sweep once every check has a final state.
    var done = RING_CHECKS.every(function (k) {
      var s = ringState[k];
      return s && s !== "run";
    });
    if (done) {
      var wrap = document.getElementById("cg-ring");
      if (wrap) wrap.classList.add("done");
    }
    updateCategories();
  }

  var lastServer = null; // most recent server signals from /me (for the FP)
  var lastRisk = null;   // the page's final fused verdict (see offerVerdict)
  var lastPayload = null, lastSrv = null; // cached inputs for heartbeat re-scoring

  // Apply the final verdict to the product page's verdict card. Every field the
  // server's first paint filled is replaced, so a stale dot colour, meter or
  // primary reason can never sit next to the final score.
  function applyScore(risk) {
    var col = actionColor(risk.final_action);
    var score = risk.bot_score != null ? risk.bot_score : 0;
    var signals = risk.signals || [];
    var scEl = document.getElementById("cg-score");
    var vEl = document.getElementById("cg-verdict");
    var dot = document.getElementById("cg-badge-dot");
    var fill = document.getElementById("cg-meter-fill");
    if (scEl) { scEl.textContent = String(score); scEl.style.color = col; }
    if (vEl) { vEl.textContent = "VERDICT: " + actionLabel(risk.final_action); vEl.style.color = col; }
    if (dot) dot.style.backgroundColor = col;
    if (fill) {
      fill.style.width = score + "%";
      var meter = fill.parentNode;
      if (meter && meter.setAttribute) {
        meter.setAttribute("aria-valuenow", String(score));
        meter.setAttribute("aria-valuetext", score + " out of 100");
      }
    }
    setText("cg-reason", signals.length ? signals[0].message : "No risk signals detected");
    setText("cg-proto", transportLabel(lastServer || {}, signals));
    var list = document.getElementById("cg-reasons");
    if (list) {
      list.textContent = "";
      signals.forEach(function (signal) {
        var li = document.createElement("li");
        li.className = signalIsTell(signal) ? "flag" : "warn";
        li.textContent = signal.message;
        list.appendChild(li);
      });
    }
  }

  function render(v) {
    if (!v) return;
    if (v.reasons) seeReasons = v.reasons; // findings behind the lamps
    if (v.signals) seeSignals = v.signals;
    if (v.server) lastServer = v.server;
    var s = v.server || {};
    renderHomeRtts(withQuicRtt(s));
    // A meaningful TCP score needs a FRESH passive TCP fingerprint. Over HTTP/3
    // (QUIC/UDP) there is NO TCP handshake to fingerprint, so tcp_sig never
    // arrives — in that case the v21 risk decision is used rather than scanning
    // forever.
    var complete = !!s.tcp_sig;

    if (lastRisk) {
      // The fused verdict is final. Later TCP enrichment may update network
      // detail, but it must not overwrite the displayed policy/action.
      applyScore(lastRisk);
    } else {
      // Interim GET /me answers carry no browser signals; showing their score
      // would only flash a number the final verdict then replaces.
      var sc0 = document.getElementById("cg-score");
      var vd0 = document.getElementById("cg-verdict");
      if (sc0) { sc0.textContent = "·"; sc0.style.color = "var(--acc)"; }
      if (vd0) { vd0.textContent = "SCANNING…"; vd0.style.color = "var(--acc)"; }
    }

    if (v.server) {
      // ── NETWORK FP table (server-observed) ──
      setText("nf-ip", String(s.ip || "").replace(/^::ffff:/, "") || "—");
      // Over HTTP/3 there is no TCP handshake, so these TCP-only signals are
      // legitimately absent — say so rather than implying an endless scan.
      var quic = !s.tcp_sig && s.h3_seen;
      var tol = (typeof s.rtt_ms === "number") ? (s.rtt_ms > 100 ? 20 : 10) : 0;
      setText("nf-rtt", (typeof s.rtt_ms === "number") ? (Math.round(s.rtt_ms) + "ms ±" + tol) : (quic ? "n/a (QUIC)" : "—"));
      setText("nf-mss", s.mss ? (s.mss + (s.mtu ? " / mtu " + s.mtu : "")) : (quic ? "n/a (QUIC)" : "—"));
      setText("nf-sig", s.tcp_sig || (quic ? "n/a · HTTP/3 has no TCP handshake" : (complete ? "—" : "scanning…")));
      setText("nf-http", s.http_fp || "—");
      setText("nf-h3", s.h3_seen ? "✓ produced" : (s.expected_h3 ? "✗ none" : "n/a"));

      // Server-side checks → ring. While the fingerprint is pending, hold the
      // network checks at "scanning" (amber) rather than asserting a verdict.
      var lbl = s.p0f_label || "";
      setRing("tcp", complete ? (/_OK$/.test(lbl) ? "ok" : "flag") : "warn");
      // h3 fingerprint: ok if the client produced a real QUIC/h3 handshake; amber
      // for a browser UA that hasn't (yet); fine for non-browsers (h3 not expected).
      setRing("proto", s.h3_seen ? "ok" : (s.expected_h3 ? "warn" : "ok"));
      if (complete) {
        setRing("mtu", s.mtu_reduced ? "flag" : "ok");
        var reasons = (v.reasons || []).join(" ").toLowerCase();
        setRing("rtt", /rtt|geo/.test(reasons) ? "flag" : (s.rtt_ms != null ? "ok" : "warn"));
        if (/timezone|locale/.test(reasons)) setRing("locale", "flag");
      }
    }
  }

  // Two status lamps aggregate the checks without revealing any detail.
  var CATS = {
    "cat-conn": ["tcp", "rtt", "mtu", "proto", "webrtc"], // connection / network
    "cat-dev": ["js", "storage", "locale", "assets"],     // device / browser
  };
  function worst(keys) {
    var rank = { ok: 1, warn: 2, flag: 3 }, best = 0, state = null;
    keys.forEach(function (k) {
      var s = ringState[k];
      if (s && rank[s] && rank[s] > best) { best = rank[s]; state = s; }
    });
    return state;
  }
  // ---- "What BotGuard sees": reveal the findings behind a yellow/red lamp ----
  var seeReasons = [];      // latest human-readable findings from the /me verdict
  var seeSignals = [];      // stable code/category/message objects when available
  var activeCat = null;     // which lamp's detail is currently shown
  var seeWired = false;

  // Route a finding to the connection lamp or the device/browser lamp.
  function routeReason(r) {
    r = r.toLowerCase();
    if (/webdriver|automation|headless|plugin|pdf|hardware|screen|devicepixel|webgl|gpu|renderer|opfs|storage|canvas|language|locale|timezone|honeypot|image|decoy|input device|overridden in js|without touching|istrusted|devtools|user activation|worker's|getters replaced|client hints|accept-language|permission|platform|frost|ssd/.test(r)) return "cat-dev";
    return "cat-conn"; // network/TLS/geo/proxy/etc.
  }
  function routeSignal(signal) {
    var category = (signal && signal.category) || "";
    var code = (signal && signal.code) || "";
    if (category === "browser" || category === "automation") return "cat-dev";
    if (code === "behavior.asset_honeypot" || code === "behavior.decoy_trap" || code === "behavior.touchless_scroll" || code === "consistency.locale" || code === "consistency.platform") return "cat-dev";
    return "cat-conn";
  }
  function lampState(id) {
    var el = document.getElementById(id);
    if (!el) return null;
    return el.classList.contains("flag") ? "flag" : el.classList.contains("warn") ? "warn" : "ok";
  }
  function renderSee() {
    var box = document.getElementById("cg-see"),
      list = document.getElementById("cg-see-list"),
      title = document.getElementById("cg-see-title");
    if (!box || !list) return;
    var st = activeCat ? lampState(activeCat) : null;
    if (!activeCat || st === "ok" || !st) { box.hidden = true; activeCat = null; return; }
    var label = activeCat === "cat-conn" ? "Connection / network" : "Device / browser";
    var rs;
    if (seeSignals && seeSignals.length) {
      rs = seeSignals.filter(function (signal) {
        return signal && signal.code !== "none" && routeSignal(signal) === activeCat;
      }).map(function (signal) { return signal.message; });
    } else {
      rs = (seeReasons || []).filter(function (r) {
        return r && !/no risk signals/i.test(r) && routeReason(r) === activeCat;
      });
    }
    // If nothing routed to this category yet, show all current findings.
    if (!rs.length) rs = (seeReasons || []).filter(function (r) { return r && !/no risk signals/i.test(r); });
    title.textContent = "What BotGuard sees · " + label;
    list.innerHTML = "";
    if (!rs.length) {
      var li0 = document.createElement("li");
      li0.className = "clean";
      li0.textContent = "Flagged by a passive check — details settle once the scan completes.";
      list.appendChild(li0);
    } else {
      rs.forEach(function (r) {
        var li = document.createElement("li");
        li.className = st;
        var d = document.createElement("span");
        d.className = "dot";
        li.appendChild(d);
        li.appendChild(document.createTextNode(r));
        list.appendChild(li);
      });
    }
    box.hidden = false;
  }
  function wireSee() {
    if (seeWired) return;
    seeWired = true;
    ["cat-conn", "cat-dev"].forEach(function (id) {
      var el = document.getElementById(id);
      if (!el) return;
      el.addEventListener("click", function () {
        if (lampState(id) === "ok") return; // green lamps reveal nothing
        activeCat = activeCat === id ? null : id;
        renderSee();
      });
    });
  }

  function updateCategories() {
    Object.keys(CATS).forEach(function (id) {
      var st = worst(CATS[id]);
      var el = document.getElementById(id);
      if (el && st) el.className = "lamp " + st;
    });
    wireSee();
    // Auto-reveal a red (flag) lamp's findings; yellow reveals on click.
    if (!activeCat) {
      if (lampState("cat-conn") === "flag") activeCat = "cat-conn";
      else if (lampState("cat-dev") === "flag") activeCat = "cat-dev";
    }
    renderSee();
  }

  // ---- theme (auto = follow OS; manual toggle persists in localStorage) ----
  function currentTheme() {
    var a = document.documentElement.getAttribute("data-theme");
    if (a) return a;
    return (window.matchMedia && matchMedia("(prefers-color-scheme: light)").matches) ? "light" : "dark";
  }
  function wireTheme() {
    var b = document.getElementById("cg-theme");
    if (!b) return;
    var paint = function () { b.textContent = currentTheme() === "light" ? "☀" : "☾"; };
    paint();
    b.addEventListener("click", function () {
      var next = currentTheme() === "light" ? "dark" : "light";
      document.documentElement.setAttribute("data-theme", next);
      try { localStorage.setItem("cg-theme", next); } catch (e) {}
      paint();
    });
  }

  // WebGL GPU vendor/renderer — the highest-confidence, high-entropy stable
  // device trait (à la FingerprintJS / pixelscan). Names the actual GPU.
  function probeWebgl() {
    try {
      var c = document.createElement("canvas");
      var gl = c.getContext("webgl") || c.getContext("experimental-webgl");
      if (!gl) return { reported: true, vendor: "", renderer: "", params: "" };
      // UNMASKED_RENDERER_WEBGL: null in every engine until the extension is
      // asked for, so an answer here comes from a script.
      var patched = !!gl.getParameter(0x9246);
      var dbg = gl.getExtension("WEBGL_debug_renderer_info");
      var vendor = dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR);
      var renderer = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
      // GL constants — driver/GPU-stable; Brave farbles canvas pixels, not these.
      var vp = gl.getParameter(gl.MAX_VIEWPORT_DIMS);
      var params = [
        gl.getParameter(gl.MAX_TEXTURE_SIZE),
        gl.getParameter(gl.MAX_CUBE_MAP_TEXTURE_SIZE),
        gl.getParameter(gl.MAX_RENDERBUFFER_SIZE),
        vp ? vp[0] + "x" + vp[1] : "",
        gl.getParameter(gl.MAX_VERTEX_ATTRIBS),
        gl.getParameter(gl.MAX_TEXTURE_IMAGE_UNITS),
        String(gl.getParameter(gl.SHADING_LANGUAGE_VERSION) || ""),
      ].join("|");
      return { reported: true, vendor: String(vendor || ""), renderer: String(renderer || ""), params: params,
        shader: shaderLanguage(), patched: patched };
    } catch (e) { return { reported: true, vendor: "", renderer: "", params: "" }; }
  }
  // What ANGLE translates a fixed shader into: the graphics API that really
  // draws, whatever the renderer string says. The shader and the marks are
  // lds-capture's (translatedShader, shaderLanguage in collect/gpu.ts). Only
  // Chromium's is judged.
  function shaderLanguage() {
    if (!/(Chrome|Chromium)\//.test(navigator.userAgent)) return "";
    try {
      var gl = document.createElement("canvas").getContext("webgl2");
      var ext = gl && gl.getExtension("WEBGL_debug_shaders");
      if (!ext) return "";
      var shader = gl.createShader(gl.VERTEX_SHADER);
      gl.shaderSource(shader, "#version 300 es\nin vec4 p; uniform mat4 m; out vec2 v; void main() { v = p.xy * 0.5 + 0.5; gl_Position = m * p; }");
      gl.compileShader(shader);
      var text = gl.getShaderParameter(shader, gl.COMPILE_STATUS) ? String(ext.getTranslatedShaderSource(shader) || "") : "";
      var lose = gl.getExtension("WEBGL_lose_context");
      if (lose) lose.loseContext();
      if (text.indexOf("metal_stdlib") >= 0) return "msl"; // ahead of float4, which MSL has too
      if (/HLSL BEGIN|\bfloat4\b/.test(text)) return "hlsl";
      if (text.indexOf("SPIR-V") >= 0) return "spirv";
      return /^#version \d+/m.test(text) ? "glsl" : "";
    } catch (e) { return ""; }
  }

  // The WebGPU adapter for low-power use (no discrete GPU is woken). Only its
  // lowercased vendor token and the fallback bit leave the page: no
  // architecture, device, description, limits or features. The server checks
  // the vendor against the WebGL GPU across the Apple hardware boundary.
  async function probeWebgpu() {
    var out = { reported: true, present: false, adapter: false, vendor: "", fallback: false };
    try {
      if (!window.isSecureContext || !navigator.gpu || typeof navigator.gpu.requestAdapter !== "function") return out;
      out.present = true;
      var adapter = await navigator.gpu.requestAdapter({ powerPreference: "low-power" });
      if (!adapter) return out;
      out.adapter = true;
      var info = adapter.info || {};
      var vendor = String(info.vendor || "").toLowerCase();
      out.vendor = /^[a-z0-9-]{1,24}$/.test(vendor) ? vendor : "";
      out.fallback = !!(info.isFallbackAdapter || adapter.isFallbackAdapter);
    } catch (e) {}
    return out;
  }

  // UA Client Hints high-entropy values (async). Stable per device/OS/browser
  // version; Brave passes real UA-CH by default (unlike cores/mem/screen).
  // `joined` feeds the fingerprint. The brand lists are for the server's
  // consistency check: only names and majors leave the page.
  async function probeUaCh() {
    var out = { joined: "", brands: [], full: [] }, uad, h;
    try {
      uad = navigator.userAgentData;
      if (uad && uad.getHighEntropyValues) {
        h = await uad.getHighEntropyValues(["architecture", "bitness", "model", "platformVersion", "fullVersionList"]);
      }
    } catch (e) {}
    if (!h) return out;
    try {
      out.joined = [h.architecture || "", h.bitness || "", h.platformVersion || "", h.model || ""].join(":");
    } catch (e) {}
    try { out.brands = brandMajors(uad.brands); } catch (e) {}
    try { out.full = brandMajors(h.fullVersionList); } catch (e) {}
    return out;
  }
  function brandMajors(list) {
    try {
      return Array.prototype.slice.call(list || [], 0, 8).map(function (b) {
        return [String(b.brand).slice(0, 48), String(b.version).split(".")[0].slice(0, 8)];
      });
    } catch (e) { return []; }
  }

  // Locale internals beyond timezone/language — reflect OS locale, not farbled.
  function probeIntl() {
    try {
      var d = Intl.DateTimeFormat().resolvedOptions();
      var n = Intl.NumberFormat().resolvedOptions();
      return [d.calendar || "", d.numberingSystem || "", d.hourCycle || "", n.numberingSystem || ""].join(":");
    } catch (e) { return ""; }
  }

  // AudioContext hardware params. sampleRate (e.g. 48000) + max channels are
  // device-stable; Brave farbles the audio *signal*, not these.
  function probeAudio() {
    try {
      var Ctx = window.AudioContext || window.webkitAudioContext;
      if (!Ctx) return "";
      var ac = new Ctx();
      var r = ac.sampleRate + ":" + (ac.destination ? ac.destination.maxChannelCount : 0);
      try { ac.close(); } catch (e) {}
      return r;
    } catch (e) { return ""; }
  }

  // ---- device fingerprint --------------------------------------------------
  // fp = base64( SHA-256( canonical ) ) over ONLY deterministic, static,
  // device-defining traits.
  //
  // Deliberately EXCLUDED because they drift across sessions or in incognito:
  //   * the P0F result — it is per-CONNECTION and occasionally "UNKNOWN" when the
  //     passive sniffer misses the SYN, so it must not be in a stable identity;
  //   * devicePixelRatio / "physical" resolution — DPR changes with page zoom,
  //     and incognito resets per-site zoom;
  //   * anything read from a live probe's success (opfs/sync/webrtc
  //     "supported") — that depends on whether the probe finished in time; the
  //     capability is feature-detected instead, which is identical in normal
  //     and incognito;
  //   * IP, RTT, MSS/MTU, protocol, window size, raw FROST timings.
  function fpInputs(client) {
    var js = client.js || {}, loc = client.locale || {}, gl = client.webgl || {};

    // Screen resolution is EXCLUDED: privacy browsers (Brave / Firefox RFP)
    // farble screen.width/height per session, which would change the FP.

    // Deterministic capability surface (feature detection, not probe results).
    var opfs = (navigator.storage && navigator.storage.getDirectory) ? 1 : 0;
    var sync = (window.FileSystemFileHandle && FileSystemFileHandle.prototype &&
                typeof FileSystemFileHandle.prototype.createSyncAccessHandle === "function") ? 1 : 0;
    var rtc = (window.RTCPeerConnection || window.webkitRTCPeerConnection) ? 1 : 0;

    // hardwareConcurrency (cores) and deviceMemory (mem) are EXCLUDED:
    // privacy-hardened browsers (Brave, Firefox resistFingerprinting, anti-FP
    // extensions) randomise them per session, which would change the FP on
    // every visit. They are also low entropy.
    return {
      plat: js.platform || js.ua_data_platform || "",
      gpu: gl.renderer || "",                  // WebGL renderer — high-entropy, stable
      glx: gl.params || "",                    // WebGL GL constants (driver-stable)
      uach: client.uach || "",                 // UA-CH arch/bitness/OS-version/model
      intl: client.intl || "",                 // calendar/numbering/hourCycle
      audio: client.audio || "",               // AudioContext sampleRate + channels
      touch: (js.max_touch_points != null ? js.max_touch_points : -1),
      tz: loc.timezone || "",
      lang: (loc.languages && loc.languages[0]) || js.language || "",
      cap: "" + opfs + sync + rtc,             // FROST(OPFS/sync) + WebRTC capability
    };
  }

  function canon(o) {
    return Object.keys(o).sort().map(function (k) { return k + "=" + o[k]; }).join("|");
  }

  async function sha256b64(str) {
    if (window.crypto && crypto.subtle && window.TextEncoder) {
      var buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
      var b = new Uint8Array(buf), bin = "";
      for (var i = 0; i < b.length; i++) bin += String.fromCharCode(b[i]);
      return btoa(bin);
    }
    return null;
  }

  // Connection values (p0f, MSS and RTT) belong only to the network fingerprint.
  function rttBucket(ms) {
    var tol = ms > 100 ? 20 : 10;        // ±20 above 100ms, ±10 below
    var size = tol * 2;
    return Math.round(ms / size) * size; // stable within the tolerance band
  }

  // Compute THREE fingerprints and populate the tables + golden core.
  //   • core    — connection-independent client hardware/runtime traits
  //   • network — the connection layer (IP, RTT, MSS, p0f, HTTP headers)
  //   • browser — the full JS/browser environment
  async function computeFps(client, server) {
    var s = server || {}, gl = client.webgl || {}, js = client.js || {}, loc = client.locale || {};
    var plat = js.platform || js.ua_data_platform || "";
    var gpu = gl.renderer || "", glx = gl.params || "", audio = client.audio || "";
    var touch = (js.max_touch_points != null ? js.max_touch_points : -1);
    var sig = s.tcp_sig || "", ip = String(s.ip || "").replace(/^::ffff:/, "");
    var mss = s.mss || 0, http = s.http_fp || "";

    // DEVICE CORE — connection-independent client traits. p0f is deliberately
    // excluded because it is per connection and may be absent.
    var coreStr = canon({ plat: plat, gpu: gpu, glx: glx, audio: audio, touch: touch });
    // NETWORK — connection-specific (changes with network/VPN, by design).
    var netStr = canon({
      ip: ip, rtt: (typeof s.rtt_ms === "number" ? rttBucket(s.rtt_ms) : ""),
      mss: mss, sig: sig, http: http,
    });
    // BROWSER — the full client environment.
    var browserStr = canon(fpInputs(client));

    var core = await sha256b64(coreStr) || "n/a";
    var network = await sha256b64(netStr) || "n/a";
    var browser = await sha256b64(browserStr) || "n/a";

    setText("cg-core", core.slice(0, 22));
    setText("nf-hash", network.slice(0, 16));
    setText("bf-hash", browser.slice(0, 16));

    // BROWSER FP table rows
    setText("bf-plat", plat || "—");
    setText("bf-gpu", gpu || "—");
    setText("bf-glx", glx || "—");
    setText("bf-uach", client.uach || "—");
    setText("bf-intl", client.intl || "—");
    setText("bf-audio", audio || "—");
    setText("bf-tz", loc.timezone || "—");
    setText("bf-lang", (loc.languages && loc.languages[0]) || js.language || "—");
    setText("bf-cap", fpInputs(client).cap);

    try { window.__cgfp = { core: coreStr, network: netStr, browser: browserStr, hashes: { core: core, network: network, browser: browser } }; } catch (e) {}
    try { console.log("[cg] core:", coreStr, "\n[cg] network:", netStr, "\n[cg] browser:", browserStr); } catch (e) {}
    if (location.search.indexOf("debug") >= 0) setText("cg-scan", "core: " + coreStr);
  }

  // Whether this page was out of sight (background tab, minimized or covered
  // window, prerender) at any point before the verdict. Chrome 133+ requests no
  // lazy image while a page is hidden or prerendered, then the in-view ones
  // once it is shown, never the trap; Chrome 132 and older request every lazy
  // image, the trap too; a Firefox 158 background tab the in-view ones, never
  // the trap. So the server then does not count the in-view decoys as missing
  // and gives the trap no points; the relay and interception checks still need
  // the in-view ones, which is why the verdict waits (seen()), and read the
  // trap whatever this flag says. shownAt: when the page was last shown, 0 if
  // it was visible from the start.
  var pageHidden = false, shownAt = 0;
  function pageVisible() { return document.visibilityState === "visible" && !document.prerendering; }
  try {
    if (!pageVisible()) pageHidden = true;
    var navEntry = performance.getEntriesByType && performance.getEntriesByType("navigation")[0];
    if (navEntry && navEntry.activationStart > 0) pageHidden = true;
    var visEntries = (performance.getEntriesByType && performance.getEntriesByType("visibility-state")) || [];
    for (var vi = 0; vi < visEntries.length; vi++) if (visEntries[vi].name !== "visible") pageHidden = true;
    var onVisibility = function () {
      pageHidden = true;
      if (pageVisible()) shownAt = performance.now();
    };
    document.addEventListener("visibilitychange", onVisibility);
    document.addEventListener("prerenderingchange", onVisibility);
  } catch (e) {}

  // The first verdict waits until the page has been seen. The server reads a
  // TCP or TLS stack mismatch as a relay or as interception only once every
  // in-view decoy was requested, which a hidden page does not do, and a
  // verdict on screen is never lowered: a background tab that asked at once
  // would keep a challenge it never earned. So wait for the page to be shown
  // and give its in-view images SEEN_GRACE_MS to go out, but ask by SEEN_BY
  // regardless: the page token lapses 10 minutes after the page was served
  // unless a verdict request uses it, and a request on a lapsed token is
  // scored as a page that fetched no image. Timers stop while the machine
  // sleeps and in a frozen or suspended tab (Chrome Android, iOS), so both
  // limits count wall-clock time since the navigation and are checked again
  // whenever the page comes back; past TOKEN_LEFT_MS the probe asks for a
  // reload instead of a verdict (tokenLapsed()).
  var SEEN_GRACE_MS = 1200, SEEN_BY = 7.5 * 60 * 1000, TOKEN_LEFT_MS = 9 * 60 * 1000;
  var navigatedAt = Date.now() - performance.now();
  function sinceNavigation() { return Date.now() - navigatedAt; }
  function tokenLapsed() { return sinceNavigation() > TOKEN_LEFT_MS; }
  function seen() {
    return new Promise(function (resolve) {
      var timer = null;
      function listen(add) {
        var method = add ? "addEventListener" : "removeEventListener";
        ["visibilitychange", "prerenderingchange", "resume"].forEach(function (type) { document[method](type, check); });
        window[method]("pageshow", check);
      }
      function check() {
        clearTimeout(timer);
        var t = performance.now(), visible = pageVisible(), waited = sinceNavigation();
        if (waited >= SEEN_BY || (visible && t >= shownAt + SEEN_GRACE_MS)) {
          listen(false);
          return resolve();
        }
        timer = setTimeout(check, visible ? shownAt + SEEN_GRACE_MS - t : SEEN_BY - waited);
      }
      listen(true);
      check();
    });
  }

  // ---- interaction monitor (from page start) ----
  // What moved the page. On a phone a scroll starts under a finger; a scroll
  // with no touch, wheel, key or pointer before it was made by a script, as
  // automation driving an emulated phone does. A wheel or a hovering mouse
  // under a phone User-Agent is a desktop. Script-dispatched input arrives
  // with isTrusted=false; a click sent through DevTools presses the button
  // with pressure 0; automation dismisses the privacy notice sooner than a
  // person can react. Only counts and yes/no answers leave the page; the
  // server scores them, with the first verdict and then live (see sendLive).
  var interaction = (function () {
    var st = {
      reported: true, scroll_touch: 0, scroll_wheel: 0, scroll_key: 0, scroll_pointer: 0,
      scroll_none: 0, scroll_none_px: 0, scroll_other: 0, viewport_height: window.innerHeight | 0,
      touches: 0, wheel_events: 0, mouse_moves: 0, untrusted: 0, untrusted_types: [],
      activation_no_input: false, devtools_presses: 0, pressure_pointer: false, fast_consent: 0,
      driver_marker: false,
    };
    var t0 = performance.now(), anyInput = false, touching = 0, pointerDown = false, pressPending = false;
    var last = { touch: -1e9, wheel: -1e9, key: -1e9, pointer: -1e9, layout: -1e9 };
    var gesture = null, gestureEnd = null, lastY = window.pageYOffset || 0;
    var listeners = [];
    function now() { return performance.now(); }
    function changed(urgent) { listeners.forEach(function (f) { try { f(urgent); } catch (e) {} }); }

    // The privacy notice's button pressed within 150 ms of the notice painting,
    // quicker than any person reacts, by the page's first input: a mouse that
    // jumped onto its centre (one or two moves, the last right before the
    // press). Puppeteer's and Playwright's click right after load press 52-119
    // ms after that frame, at the centre of the button's box, 0.5 ms or less
    // after their one or two moves; a hand makes many moves. Selenium's click
    // in Firefox jumps and presses the same way. A cursor resting where the
    // notice appears makes a 1-3 px move when the press nudges it: where Chrome
    // replayed its position into the loading page that move is no jump, and
    // where the page never saw it (a reload) it is almost never on the centre.
    // The anchor is the clock in the first frame after unhiding: that frame
    // paints the notice, so it is no later than the notice reaching the screen
    // (a later frame can wait on this script's own work while the notice
    // already shows).
    var bannerAt = 0, mouseMoves = 0, lastMoveT = -1e9, moveAt = null, jumped = false, first = null;
    function firstInput(e) {
      if (!first) {
        first = { type: e.type, t: e.timeStamp, kind: e.pointerType || "", target: e.target,
          x: e.clientX, y: e.clientY, moves: mouseMoves, lastMove: lastMoveT, jumped: jumped };
      }
    }
    function bannerShown() {
      if (pageHidden) return;
      requestAnimationFrame(function () { if (!pageHidden) bannerAt = performance.now(); });
    }
    // Tor and resistFingerprinting step the clock by 16-100 ms: too coarse.
    function fineClock() {
      var a = performance.now(), b = a;
      for (var n = 0; n < 1e5 && b === a; n++) b = performance.now();
      return b > a && b - a <= 2;
    }
    function consentClick(button) {
      var f = first;
      if (st.fast_consent || !bannerAt || pageHidden || !f) return;
      if (f.type !== "pointerdown" || f.kind !== "mouse" || !button.contains(f.target)) return;
      var dt = f.t - bannerAt, moveGap = f.t - f.lastMove;
      if (!(dt >= 0 && dt < 150) || f.moves < 1 || f.moves > 2 || !(moveGap >= 0 && moveGap <= 5) || !f.jumped) return;
      var r = button.getBoundingClientRect();
      if (!(Math.abs(f.x - r.left - r.width / 2) <= 2 && Math.abs(f.y - r.top - r.height / 2) <= 2)) return;
      // A press or key before this script listened (a slow load) was the
      // page's real first input. Only Event Timing keeps it: an engine
      // without it (WebKit before Safari 26.2) fails open.
      var types = window.PerformanceObserver && PerformanceObserver.supportedEntryTypes;
      if (!types || types.indexOf("first-input") < 0) return;
      try {
        if (performance.getEntriesByType("first-input").some(function (x) { return x.startTime < t0; })) return;
      } catch (e) { return; }
      if (!fineClock()) return;
      st.fast_consent = 1;
      changed();
    }
    // A script's dispatchEvent() reaches listeners with isTrusted=false.
    // Keyboard-navigation extensions click by dispatching a pointerdown,
    // mousedown and click in one go; a script faking pointer input builds a
    // plain PointerEvent. Vimium and Surfingkeys build the pointerdown as a
    // MouseEvent (no pointerId; from any frame, so no instanceof). Vimium C
    // copies the browser's own mouse: in Gecko the primary pointer id 0 at
    // half pressure (scripts and test tools use id 1 or leave isPrimary
    // false); in Blink a PointerEvent like Cypress's, but its mousedown and
    // click carry a sourceCapabilities object, which no script or test tool
    // sets, so they take back the pointerdown counted just before. These and
    // the mousedown/click right behind them are the extension's, not a
    // script driving the page: not counted (still script input for the
    // activation check below). Gecko is told by a window property it keeps:
    // MouseEvent.mozInputSource is deprecated (Firefox 158).
    var extAt = -1e9, downAt = -1e9, downListed = false, gecko = "mozInnerScreenX" in window;
    function synthetic(e) {
      if (e.isTrusted !== false) return false;
      var t = lastSynthetic = now(), press = e.type === "mousedown" || e.type === "click";
      if (e.type === "pointerdown" && typeof PointerEvent === "function" && (!("pointerId" in e) ||
          (gecko && e.pointerId === 0 && e.isPrimary && e.pressure === 0.5))) {
        extAt = t;
        return true;
      }
      if (press && e.sourceCapabilities) {
        if (t - downAt < 100) {
          st.untrusted--;
          if (downListed) st.untrusted_types.splice(st.untrusted_types.indexOf("pointerdown"), 1);
          downAt = -1e9;
        }
        extAt = t;
        return true;
      }
      if (press && t - extAt < 100) return true;
      st.untrusted++;
      var listed = st.untrusted_types.indexOf(e.type) < 0 && st.untrusted_types.length < 8;
      if (listed) st.untrusted_types.push(e.type);
      if (e.type === "pointerdown") { downAt = t; downListed = listed; }
      changed();
      return true;
    }
    function on(type, fn) { window.addEventListener(type, fn, { capture: true, passive: true }); }
    // Mice and touchpads leave the platform force unknown, which Blink reports
    // as pressure 0.5 while a button is down; DevTools' Input.dispatchMouseEvent
    // defaults it to 0. A pen, a tilt or another fractional pressure is a
    // device that reports force: stop counting for this page.
    function pressureDevice(e) {
      if (e.pointerType === "pen" || e.tiltX || e.tiltY || (e.pressure > 0 && e.pressure < 1 && e.pressure !== 0.5)) {
        st.pressure_pointer = true;
      }
    }
    // The press counts once its mousedown (or, when the page cancelled the
    // pointerdown and so suppressed mousedown, its click) arrives. Blink's
    // accessibility click (screen readers, voice control) sends the same
    // pressure-0 pointerdown, but its mouse events have no
    // sourceCapabilities, unlike every OS or driver click. Blink only, so
    // Firefox and WebKit never count.
    function settle(e) {
      if (!pressPending) return;
      pressPending = false;
      if (e.sourceCapabilities && ++st.devtools_presses === 1) changed();
    }
    function touchState(e) { touching = (e.touches && e.touches.length) || 0; last.touch = now(); }
    on("touchstart", function (e) { if (synthetic(e)) return; firstInput(e); anyInput = true; st.touches++; touchState(e); });
    on("touchmove", function (e) { if (e.isTrusted) last.touch = now(); });
    on("touchend", touchState);
    on("touchcancel", touchState);
    on("wheel", function (e) {
      if (synthetic(e)) return;
      firstInput(e);
      anyInput = true; last.wheel = now();
      if (++st.wheel_events === 1) changed();
    });
    on("keydown", function (e) { if (synthetic(e)) return; firstInput(e); anyInput = true; last.key = now(); });
    on("pointerdown", function (e) {
      if (synthetic(e)) return;
      firstInput(e);
      anyInput = true;
      if (e.pointerType === "touch") last.touch = now(); else { pointerDown = true; last.pointer = now(); }
      pressureDevice(e);
      // macOS takes the button state when the event is handled, so a tap to
      // click, a dwell clicker or a janky page can deliver buttons 0 with
      // pressure 0; DevTools always sets the left-button bit.
      pressPending = !st.pressure_pointer && e.pointerType === "mouse" && e.button === 0 &&
        (e.buttons & 1) === 1 && e.pressure === 0;
    });
    on("pointerup", function () { pointerDown = false; last.pointer = now(); });
    on("mousedown", function (e) { if (synthetic(e)) return; anyInput = true; last.pointer = now(); settle(e); });
    on("click", function (e) {
      if (synthetic(e)) return;
      if (e.pointerType === "mouse") settle(e);
    });
    on("pointermove", function (e) {
      if (!e.isTrusted) return;
      pressureDevice(e);
      if (e.pointerType === "mouse") {
        // A press nudges a resting mouse 1-3 px; a jump onto the button is 10 or more.
        jumped = !moveAt || Math.max(Math.abs(e.clientX - moveAt.x), Math.abs(e.clientY - moveAt.y)) >= 10;
        moveAt = { x: e.clientX, y: e.clientY };
        mouseMoves++; lastMoveT = e.timeStamp;
      }
      if (e.pointerType === "mouse" && (e.movementX || e.movementY) && ++st.mouse_moves === 1) changed();
    });
    // Content growing or shrinking moves the scroll position (scroll anchoring,
    // clamping) without any input; that is the page, not the visitor.
    try { new ResizeObserver(function () { last.layout = now(); }).observe(document.documentElement); } catch (e) {}

    // Blink marks a page as used (user activation) on a key, a click or a
    // tap, and also when a script is evaluated with a user gesture, as
    // Puppeteer's and Playwright's evaluate are; mouse moves and the wheel
    // never do. So: the page went active, but no input reached it. One-shot,
    // Blink only (WebKit's evaluateJavaScript always carries a gesture), and
    // it abstains for good when the page started out active (a same-origin
    // link click carries activation over), was ever hidden (prerender,
    // background tab), or saw any trusted input or focus change: a click in a
    // cross-origin frame activates this page too, but blurs it. A keyboard
    // extension that swallows the keys it handles (Vimium and the like) also
    // activates it unseen, then scrolls, clicks from script, or draws its
    // hints or bar in a <div> it adds straight under <html> (this page never
    // adds one there; Playwright's screenshot mask, highlight and style add
    // an <x-pw-glass> or a <style> there from their own gesture evaluate), so
    // the answer waits 400 ms after the flip and abstains on hiding, or on
    // any scroll, script-dispatched event or such <div> since the page was
    // last seen inactive, unless a trusted press follows the flip:
    // automation's own click (Puppeteer's and Playwright's) scrolls its
    // target into view, then presses it. An evaluate that only reads the
    // page does none of these.
    var activation = null, activationTimer = null, inputSeen = false, uiWatch = null;
    var inactiveAt = now(), flipAt = 0, lastScroll = -1e9, lastSynthetic = -1e9, lastPress = -1e9, lastUi = -1e9;
    function stopActivation() {
      activation = null;
      clearInterval(activationTimer);
      if (uiWatch) uiWatch.disconnect();
    }
    function checkActivation() {
      if (!activation) return;
      var t = now();
      if (pageHidden) return stopActivation();
      if (!flipAt) {
        if (inputSeen || t - t0 > 25 * 60 * 1000) return stopActivation();
        if (!activation.hasBeenActive) { inactiveAt = t; return; }
        // Focus elsewhere (DevTools, an extension popup, a frame): not judged.
        var el = document.activeElement;
        if (!document.hasFocus() || (el && el !== document.body && el !== document.documentElement)) return stopActivation();
        flipAt = t;
      }
      if (t - flipAt < 400) return;
      stopActivation();
      if ((lastScroll > inactiveAt || lastSynthetic > inactiveAt || lastUi > inactiveAt) && lastPress < flipAt) return;
      st.activation_no_input = true;
      changed(true);
    }
    try {
      if (navigator.userActivation && navigator.userAgentData && !navigator.userActivation.hasBeenActive && !pageHidden) {
        activation = navigator.userActivation;
        ["keydown", "keyup", "mousedown", "mouseup", "pointerdown", "pointerup", "touchstart", "touchend", "click",
          "auxclick", "contextmenu", "dblclick", "dragenter", "drop", "focusin", "blur"].forEach(function (type) {
          on(type, function (e) {
            if (!e.isTrusted) return;
            inputSeen = true;
            if (type === "mousedown" || type === "pointerdown" || type === "touchstart") lastPress = now();
          });
        });
        activationTimer = setInterval(checkActivation, 50);
        uiWatch = new MutationObserver(function (records) {
          for (var i = 0; i < records.length; i++)
            for (var j = 0; j < records[i].addedNodes.length; j++)
              if (records[i].addedNodes[j].localName === "div") lastUi = now();
        });
        uiWatch.observe(document.documentElement, { childList: true });
      }
    } catch (e) {}

    // Some drivers mark a click with a red dot: nodriver each one, its fork
    // zendriver a script click and a mouse click whose element stays,
    // SeleniumBase's CDP mode its click_with_offset. The dot is an element put
    // first in <body> whose inline style runs their show-pointer-ani
    // animation, removed 0.25-0.5 s later. Nothing else draws it, and this
    // page never names that animation. Sent at once: a click may leave.
    try {
      var markerWatch = new MutationObserver(function (records) {
        for (var i = 0; i < records.length; i++)
          for (var j = 0; j < records[i].addedNodes.length; j++) {
            var n = records[i].addedNodes[j];
            if (n.style && n.style.animationName === "show-pointer-ani") {
              markerWatch.disconnect();
              st.driver_marker = true;
              changed(true);
              return;
            }
          }
      });
      markerWatch.observe(document.body, { childList: true });
    } catch (e) {}

    function cause(t) {
      if (touching > 0 || t - last.touch < 1000) return "touch";
      if (t - last.wheel < 400) return "wheel";
      if (t - last.key < 1000) return "key";
      if (pointerDown || t - last.pointer < 1000) return "pointer";
      if (t - last.layout < 300) return "other";
      if (!anyInput && t - t0 < 2000) return "other"; // scroll restoration, #anchor
      return "none";
    }
    function endGesture() {
      gestureEnd = null;
      var g = gesture;
      gesture = null;
      if (!g) return;
      // iOS scrolls to the top on a status-bar tap, outside the page.
      if (g.cause === "none" && g.y <= 1 && g.y < g.y0) g.cause = "other";
      st["scroll_" + g.cause]++;
      if (g.cause === "none") { st.scroll_none_px += Math.round(g.px); changed(); }
    }
    window.addEventListener("scroll", function () {
      var t = now(), y = window.pageYOffset || 0;
      lastScroll = t;
      if (!gesture) gesture = { cause: cause(t), y0: lastY, y: y, px: 0 };
      gesture.px += Math.abs(y - lastY);
      gesture.y = y;
      lastY = y;
      if (gestureEnd) clearTimeout(gestureEnd);
      gestureEnd = setTimeout(endGesture, 250);
    }, { passive: true });

    return {
      snapshot: function () { checkActivation(); return JSON.parse(JSON.stringify(st)); },
      onChange: function (f) { listeners.push(f); },
      bannerShown: bannerShown,
      consentClick: consentClick,
    };
  })();

  // Honeypot images. Some are lazy, and by design not every lazy one is ever
  // meant to load, so eager images are waited for and lazy ones get a short
  // grace period after them. The server-side record is authoritative; this
  // is telemetry plus the cue that it is safe to ask for the verdict.
  function probeAssets() {
    return new Promise(function (resolve) {
      var imgs = Array.prototype.slice.call(document.querySelectorAll("#cg-assets img"));
      var total = imgs.length, loaded = 0, failed = 0, times = [], t0 = performance.now();
      var eagerLeft = 0, lazyLeft = 0, graceTimer = null, settled = false;
      function finish() {
        if (settled) return;
        settled = true;
        var avg = times.length ? times.reduce(function (a, b) { return a + b; }, 0) / times.length : 0;
        resolve({ total: total, loaded: loaded, failed: failed, avg_ms: avg, page_hidden: pageHidden });
      }
      function check() {
        if (eagerLeft > 0) return;
        if (lazyLeft === 0) return finish();
        if (!graceTimer) graceTimer = setTimeout(finish, 1200);
      }
      if (!total) return finish();
      function isLazy(img) { return (img.getAttribute("loading") || "").toLowerCase() === "lazy"; }
      imgs.forEach(function (img) { if (isLazy(img)) lazyLeft++; else eagerLeft++; });
      imgs.forEach(function (img) {
        var lazy = isLazy(img);
        var done = false;
        function settle(ok) {
          if (done) return;
          done = true;
          if (ok) { loaded++; times.push(performance.now() - t0); } else failed++;
          if (lazy) lazyLeft--; else eagerLeft--;
          check();
        }
        if (img.complete && img.naturalWidth > 0) settle(true);
        else if (img.complete && !lazy) settle(false);
        else {
          img.addEventListener("load", function () { settle(true); }, { once: true });
          img.addEventListener("error", function () { settle(false); }, { once: true });
        }
      });
      check();
      setTimeout(finish, 4000);
    });
  }

  // navigator as the page sees it and as a dedicated worker sees it, plus any
  // navigator getter that is not native code. Stealth plugins, init scripts,
  // CDP User-Agent overrides and UA-switcher extensions rewrite the page's
  // navigator; the worker keeps the engine's own values. The server compares.
  // NavigatorUAData.prototype is never checked: DuckDuckGo wraps its brands
  // and getHighEntropyValues there.
  var NAV_FIELDS = ["userAgent", "platform", "languages", "hardwareConcurrency", "webdriver",
    "deviceMemory", "maxTouchPoints", "vendor", "plugins", "userAgentData"];
  function navView(n) {
    var tz = "", tsErr = "(no error)";
    try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (e) {}
    // Stealth plugins wrap Function.prototype.toString so replaced functions
    // read as native code; the wrapper answers an invalid receiver with another
    // error than the engine, which the worker (no init scripts) still shows.
    try { Function.prototype.toString.call(null); } catch (e) { tsErr = String((e && e.message) || e).slice(0, 160); }
    return {
      ua: n.userAgent || "",
      platform: n.platform || "",
      languages: Array.prototype.slice.call(n.languages || []),
      hardware_concurrency: n.hardwareConcurrency || 0,
      timezone: tz,
      to_string_error: tsErr,
      codecs: mediaCodecs(),
    };
  }
  // Native getters and objects a script replaced or imitated. Engine getters
  // are WebIDL attributes: they read as [native code] and throw on a foreign
  // receiver. Real PluginArray/MimeTypeArray objects pass their own native
  // length getter; Object.create() imitations throw. Chrome's own
  // chrome.app.getDetails has no prototype; a script function does.
  function nonNativeGetters() {
    var out = [];
    function add(name) { if (out.indexOf(name) < 0) out.push(name); }
    function scriptGetter(get) {
      if (!nativeCode(get)) return true;
      try { get.call({}); } catch (e) { return false; }
      return true;
    }
    NAV_FIELDS.forEach(function (name) {
      try {
        if (Object.prototype.hasOwnProperty.call(navigator, name)) { add(name); return; }
        var d = Object.getOwnPropertyDescriptor(Navigator.prototype, name);
        if (d && d.get && scriptGetter(d.get)) add(name);
      } catch (e) {}
    });
    // What the DevTools-click count reads. Skipped where the engine has no
    // such attribute (old Safari's PointerEvent; sourceCapabilities is
    // Blink-only).
    [["PointerEvent", "pressure"], ["UIEvent", "sourceCapabilities"]].forEach(function (pair) {
      try {
        var proto = window[pair[0]] && window[pair[0]].prototype;
        var d = proto && Object.getOwnPropertyDescriptor(proto, pair[1]);
        if (d && (!d.get || scriptGetter(d.get))) add(pair[0] + "." + pair[1]);
      } catch (e) {}
    });
    [["plugins", "PluginArray"], ["mimeTypes", "MimeTypeArray"]].forEach(function (pair) {
      try {
        var list = navigator[pair[0]], proto = window[pair[1]] && window[pair[1]].prototype;
        if (!list || !proto || !list.length) return;
        var length;
        try { length = Object.getOwnPropertyDescriptor(proto, "length").get.call(list); } catch (e) { length = -1; }
        if (length !== list.length) add(pair[0]);
      } catch (e) {}
    });
    try {
      var details = window.chrome && window.chrome.app && window.chrome.app.getDetails;
      if (typeof details === "function" && Object.prototype.hasOwnProperty.call(details, "prototype")) add("chrome.app");
    } catch (e) {}
    return out;
  }
  function probeContexts() {
    var result = { reported: true, main: navView(navigator), worker: null, shared: null, non_native: nonNativeGetters() };
    var url = BASE + "/products/probe-worker.js?v=5";
    // A User-Agent override set for the page, by a driver or DevTools, reaches
    // its dedicated workers too, but not a shared one: that has the browser's
    // own (Chromium 160).
    // Its GPU comes last, and a busy machine without one draws the first pixel
    // seconds late; the rest is here by then and kept.
    return Promise.all([askWorker(url, 3000), chromiumBrowser() ? askWorker(url, 1500, true) : null]).then(function (views) {
      result.worker = views[0];
      result.shared = views[1];
      return result;
    });
  }
  // One question to a worker. After `ms`, or when it fails, the last answer it
  // marked as not final, or null.
  function askWorker(url, ms, shared) {
    return new Promise(function (resolve) {
      var worker = null, port = null, timer = null, last = null;
      function done(answer) {
        if (timer) clearTimeout(timer);
        if (port) try { if (shared) port.close(); else port.terminate(); } catch (e) {}
        resolve(answer);
      }
      try {
        worker = shared ? new SharedWorker(url) : new Worker(url);
        port = shared ? worker.port : worker;
        port.onmessage = function (e) {
          last = e.data || null;
          if (!last || !last.more) done(last);
        };
        worker.onerror = function () { done(last); };
        timer = setTimeout(function () { done(last); }, ms);
        port.postMessage(1);
      } catch (e) { done(null); }
    });
  }

  // What device_ref.rs holds to reference values of real phones: how deep a
  // recursion goes on the main thread (iPhones have 1 MB of stack) and a quick
  // pass of lds-capture's workloads. Nothing runs under a desktop User-Agent.
  async function probeDevice() {
    var out = { stack_depth: 0, speed: {} };
    // The reference phones run Chromium, or an iPhone's WebKit.
    if (!PHONE_UA || !/iPhone|Chrome\//.test(navigator.userAgent)) return out;
    if (/iPhone/.test(navigator.userAgent)) {
      var depth = 0;
      // 1 + dive(): JavaScriptCore would run a tail call forever.
      var dive = function () { return (depth++, 1 + dive()); };
      try { dive(); } catch (e) { out.stack_depth = depth; }
    }
    // A phone too slow to finish in time is not too fast for a phone.
    out.speed = ((await askWorker(BASE + "/products/speed-worker.js?v=1", 500)) || {}).speed || {};
    return out;
  }

  // CSS media features as the engine evaluates them, next to the touch APIs.
  // matchMedia() shares the CSS evaluator, while screen.* and devicePixelRatio
  // are plain JS properties: a fingerprint injector that redefines them
  // disagrees with the device-width / resolution media queries asked here.
  function probeMedia() {
    if (!window.matchMedia) return { reported: false };
    function mm(q) { try { return window.matchMedia(q).matches; } catch (e) { return false; } }
    function first(feature, values) {
      for (var i = 0; i < values.length; i++) if (mm("(" + feature + ": " + values[i] + ")")) return values[i];
      return "";
    }
    // Largest N with (min-<feature>: Npx) matching; -1 when unsupported.
    function cssPx(feature) {
      if (!mm("(min-" + feature + ": 0px)")) return -1;
      var lo = 0, hi = 16384;
      while (lo < hi) {
        var mid = (lo + hi + 1) >> 1;
        if (mm("(min-" + feature + ": " + mid + "px)")) lo = mid; else hi = mid - 1;
      }
      return lo;
    }
    var dpr = window.devicePixelRatio || 0, dprMatch = null;
    if (dpr > 0) {
      var lo = (dpr - 0.01).toFixed(3), hi = (dpr + 0.01).toFixed(3);
      if (mm("(min-resolution: 0dppx)")) dprMatch = mm("(min-resolution: " + lo + "dppx) and (max-resolution: " + hi + "dppx)");
      else if (mm("(-webkit-min-device-pixel-ratio: 0)")) dprMatch = mm("(-webkit-min-device-pixel-ratio: " + lo + ") and (-webkit-max-device-pixel-ratio: " + hi + ")");
    }
    return {
      reported: true,
      pointer: first("pointer", ["coarse", "fine", "none"]),
      any_pointer: ["coarse", "fine"].filter(function (v) { return mm("(any-pointer: " + v + ")"); }),
      hover: first("hover", ["hover", "none"]),
      any_hover: mm("(any-hover: hover)"),
      touch_events: "ontouchstart" in window,
      orientation: (screen.orientation && screen.orientation.type) || "",
      gamut: first("color-gamut", ["rec2020", "p3", "srgb"]),
      device_width: cssPx("device-width"),
      device_height: cssPx("device-height"),
      dpr_match: dprMatch,
      brave: !!navigator.brave,
    };
  }

  // Whether any font that ships with every install of the OS navigator.userAgent
  // names renders: one bit, from text layout, never a font list. Blink lays
  // text out with the host's fonts, so a Linux browser under a Windows or Mac
  // UA has none of these. Never asked: Arial/Helvetica, Times and Courier
  // (Linux renders them with Liberation/Tinos/Cousine through Skia's metric
  // map and Blink's alternate names), Calibri/Cambria (Carlito/Caladea), and
  // Georgia and the Arial/Times/Courier New set (ttf-mscorefonts installs
  // them). Brave limits visible fonts; a coarse-only pointer is a phone,
  // tablet or touch-only Windows tablet. A marker a FontFace names (the page,
  // an extension, an init script) is not asked. The family is set inline with
  // !important, which beats author rules, OpenDyslexic- and Stylus-style
  // extension CSS included; a USER-origin rule (chrome.scripting.insertCSS)
  // still wins, so a computed family other than the one set measures nothing.
  var OS_FONTS = {
    windows: ["Segoe UI", "Tahoma", "Consolas", "Lucida Console"],
    mac: ["Helvetica Neue", "Menlo", "Geneva", "Monaco", "Avenir"],
  };
  function fontKey(family) { return String(family).replace(/["'\s]/g, "").toLowerCase(); }
  function probeFonts() {
    var empty = { checked: "", present: false };
    var span = null;
    try {
      var ua = navigator.userAgent || "";
      var checked = /Windows NT/.test(ua) ? "windows" : (/Macintosh/.test(ua) ? "mac" : "");
      if (!checked || navigator.brave || !document.body) return empty;
      if (window.matchMedia && matchMedia("(pointer: coarse)").matches && !matchMedia("(any-pointer: fine)").matches) return empty;
      var faces = [];
      if (document.fonts && document.fonts.forEach) document.fonts.forEach(function (f) { faces.push(fontKey(f.family)); });
      var names = OS_FONTS[checked].filter(function (n) { return faces.indexOf(fontKey(n)) < 0; });
      if (!names.length) return empty;
      span = document.createElement("span");
      span.style.cssText = ["position:absolute", "left:-9999px", "top:0", "visibility:hidden", "font-size:72px",
        "font-style:normal", "font-weight:400", "letter-spacing:normal", "white-space:nowrap"].join(" !important;") + " !important";
      span.textContent = "mmmmmmmmmlli1WwQ@#";
      document.body.appendChild(span);
      var forced = false, zero = false;
      var measure = function (family) {
        span.style.setProperty("font-family", family, "important");
        if (fontKey(getComputedStyle(span).fontFamily) !== fontKey(family)) forced = true;
        if (!(span.offsetWidth > 0)) zero = true;
        return span.offsetWidth + "x" + span.offsetHeight;
      };
      var BASES = ["monospace", "serif", "sans-serif"];
      var base = BASES.map(measure);
      var present = !zero && !forced && names.some(function (name) {
        return BASES.some(function (b, i) { return measure('"' + name + '",' + b) !== base[i]; });
      });
      span.parentNode.removeChild(span);
      if (forced || zero) return empty;
      return { checked: checked, present: present };
    } catch (e) {
      try { if (span && span.parentNode) span.parentNode.removeChild(span); } catch (e2) {}
      return empty;
    }
  }

  // Page-load honeypot token, parsed from the honeypot <img> URLs
  // (/h/<token>/N.bmp). Echoed to /me so the server reads THIS page-load's
  // server-verified image-fetch count, correct even under NAT/multi-tab.
  function probeHpToken() {
    try {
      var img = document.querySelector("#cg-assets img");
      var m = img && (img.getAttribute("src") || "").match(/\/h\/([^/]+)\//);
      if (m) return m[1];
    } catch (e) {}
    return null;
  }

  // Server-timed active RTT. Each response hashes an unpredictable nonce, so
  // the result proves that sequential application messages made a real round
  // trip rather than trusting a client clock or a claimed ping value.
  function probeActiveRttConnection(token) {
    return new Promise(function (resolve) {
      if (!token || !("WebSocket" in window) || !window.crypto || !window.crypto.subtle || !window.TextEncoder) return resolve(false);
      var scheme = location.protocol === "https:" ? "wss:" : "ws:";
      var socket, timer, done = false;
      function finish(ok) {
        if (done) return;
        done = true;
        clearTimeout(timer);
        try { if (socket && socket.readyState < 2) socket.close(); } catch (e) {}
        resolve(ok || 0);
      }
      // Browsers open one WebSocket to a host at a time and queue the rest
      // until it is open (RFC 6455 4.1: Firefox 158, and Chrome 155 on a
      // direct path). On a slow path the third opens two handshakes after
      // the first, and its six rounds, two round trips each with the
      // server's pings, must not run against a limit set before it could
      // start: the 24 s count until the connection opens, then again.
      function limit() {
        clearTimeout(timer);
        timer = setTimeout(function () { finish(false); }, 24000);
      }
      try {
        socket = new WebSocket(scheme + "//" + location.host + BASE + "/ws?token=" + encodeURIComponent(token));
      } catch (e) { return finish(false); }
      socket.onopen = function () {
        limit();
        try { socket.send(JSON.stringify({ type: "ready" })); } catch (e) { finish(false); }
      };
      socket.onmessage = async function (event) {
        var frame;
        try { frame = JSON.parse(String(event.data || "")); } catch (e) { return finish(false); }
        if (frame.type === "complete") return finish(frame.samples >= 5 ? frame.connections : 0);
        if (frame.type !== "challenge" || typeof frame.nonce !== "string") return finish(false);
        try {
          var raw = await window.crypto.subtle.digest("SHA-256", new TextEncoder().encode(frame.nonce));
          var digest = Array.prototype.map.call(new Uint8Array(raw), function (b) {
            return b.toString(16).padStart(2, "0");
          }).join("");
          socket.send(JSON.stringify({ type: "response", seq: frame.seq, digest: digest }));
        } catch (e) { finish(false); }
      };
      socket.onerror = function () { finish(false); };
      socket.onclose = function () { finish(false); };
      limit();
    });
  }

  function probeActiveRtt(token) {
    // Simultaneous HTTP/1.1 upgrades occupy three independent TCP connections.
    // The server also checks distinct peers, so multiplexed streams cannot count.
    return Promise.all([
      probeActiveRttConnection(token),
      probeActiveRttConnection(token),
      probeActiveRttConnection(token)
    ]).then(function (counts) { return counts.indexOf(3) !== -1; });
  }

  // The server keeps what its packet capture saw of the /ws connections
  // (SYN, handshake RTT, ClientHello) only as long as the capture does,
  // about 90 s, and an HTTP/3 /me has no TCP handshake of its own. A
  // verdict held longer (a page hidden before it asked, a machine asleep)
  // would lose the TCP stack and latency checks, so the page measures once
  // more before asking; the server takes that batch in place of the first.
  // Wall-clock time, as the verdict's hold counts it.
  var WS_AGAIN_MS = 60 * 1000;

  // Fetch JSON with a hard timeout so a stalled request can never freeze the
  // pipeline. Returns the parsed body or null.
  function fetchJson(url, opts, ms) {
    var ctrl = ("AbortController" in window) ? new AbortController() : null;
    var o = Object.assign({}, opts || {});
    if (ctrl) o.signal = ctrl.signal;
    var t = ctrl ? setTimeout(function () { try { ctrl.abort(); } catch (e) {} }, ms || 8000) : null;
    return fetch(BASE + url, o).then(function (r) { return r.ok ? r.json() : null; })
      .catch(function () { return null; })
      .then(function (body) { if (t) clearTimeout(t); return body; }); // the body counts too
  }

  // ---- v21: server-side HMAC normalization + risk/temporal/protocol ----
  //
  // The page POSTs its traits to /api/fp/observation; the SERVER does all
  // hashing (HMAC-SHA256 with a rotating secret) and scoring and hands back the
  // normalized observation. The server is the single source of truth for the
  // six fingerprint groups.

  // Stable codec-support capability surface (reflects the media stack, not a
  // farbled signal). A short, deterministic string. MediaSource only, never
  // canPlayType, which stealth plugins patch; probe-worker.js asks the same six
  // types in the same order. Bit 4 (audio/ogg;codecs="opus") is 0 in every
  // Chromium, because Ogg is not an MSE byte stream (CfT 155: 110101, Chromium
  // 158: 010001). It is kept only so the v21 runtime bucket does not churn. No
  // rule may read it.
  function mediaCodecs() {
    var types = ['video/mp4;codecs="avc1.42E01E"', 'video/webm;codecs="vp9"',
      'video/mp4;codecs="hev1.1.6.L93.B0"', 'audio/mp4;codecs="mp4a.40.2"',
      'audio/ogg;codecs="opus"', 'video/mp4;codecs="av01.0.05M.08"'];
    var bits = "";
    for (var i = 0; i < types.length; i++) {
      var ok = 0;
      try { ok = (window.MediaSource && MediaSource.isTypeSupported(types[i])) ? 1 : 0; } catch (e) {}
      bits += ok;
    }
    return bits;
  }

  // The seven invasive research techniques v21 intentionally does NOT collect.
  // Mirrors the server-side DISABLED_SIGNAL_CATALOGUE; there is no collection
  // logic for any of these anywhere in the client.
  var DISABLED_SIGNALS = [
    ["DrawnApart GPU execution timing", "side-channel"],
    ["SensorID calibration fingerprinting", "privacy"],
    ["HSTS supercookie", "privacy / consent"],
    ["favicon-cache supercookie", "privacy / consent"],
    ["ETag supercookie", "privacy / consent"],
    ["TCP clock-skew device tracking", "privacy / brittleness"],
    ["TLS session-ticket as identifier", "privacy / consent"],
  ];

  // Both scorers' actions on one ordered scale (/me: clean/observe/challenge/
  // block; v21: allow/allow_log/challenge/review_block). Colour and label come
  // from the action — the scorer's own thresholds and gates — never from a
  // separate score cut-off that can disagree with it. Unknown → challenge.
  var ACTION_RANK = { clean: 0, allow: 0, observe: 1, allow_log: 1, challenge: 2, block: 3, review_block: 3 };
  var ACTION_LABELS = ["ALLOW", "OBSERVE", "CHALLENGE", "BLOCK"];
  function actionRank(a) { return ACTION_RANK.hasOwnProperty(a) ? ACTION_RANK[a] : 2; }
  function actionLabel(a) { return ACTION_LABELS[actionRank(a)]; }
  function actionSeverity(a) {
    var rank = actionRank(a);
    return rank === 0 ? "ok" : (rank === 1 ? "warn" : "bad");
  }
  function actionColor(a) {
    var severity = actionSeverity(a);
    return severity === "ok" ? "#21c07a" : (severity === "warn" ? "#e3b341" : "#e5534b");
  }

  // Spoof / automation tells: the client is lying about what it is. Every other
  // finding is a soft signal that only escalates in combination.
  var TELL_CODES = ["consistency.user_agent", "consistency.platform", "consistency.os_user_agent", "network.scanner",
    "consistency.input_device", "consistency.css_media", "behavior.decoy_trap", "behavior.touchless_scroll",
    "consistency.navigator_override", "consistency.client_hints", "protocol.sni_host", "consistency.media_codecs",
    "consistency.gpu_api", "consistency.os_fonts", "consistency.device_reference", "consistency.client_hints_js",
    "network.stack_anomaly"];
  function signalIsTell(signal) {
    return !!signal && (signal.category === "automation" || TELL_CODES.indexOf(signal.code) >= 0);
  }

  function transportLabel(server, signals) {
    var p = server && server.protocol;
    var label = p === "h3" ? "HTTP/3" : (p === "h2" ? "HTTP/2" : (p === "h1" ? "HTTP/1.1" : "—"));
    var noH3 = (signals || []).some(function (s) { return s.code === "protocol.http3"; });
    return noH3 ? label + " · no HTTP/3" : label;
  }

  // ---- one verdict per page load --------------------------------------------
  // POST /me (bot_score::merge) and /api/fp/observation (fp_v21::score) are two
  // server scorers over different evidence: only /me sees the ASN, the p0f OS
  // stack, the honeypot images and the DNS leak. Painted as they arrive, a
  // later, milder v21 answer would replace a stronger /me verdict and its
  // findings. Wait for both, show the more severe decision, and keep every
  // finding either scorer reported.
  var pendingVerdicts = { me: undefined, v21: undefined };
  var meServer = null;

  function verdictSignals(v) {
    if (v.signals && v.signals.length) {
      // `coverage` entries record what could not be measured (no SYN on QUIC);
      // they carry no score and are not findings.
      return v.signals.filter(function (s) {
        return s && s.message && s.code !== "none" && s.category !== "coverage";
      });
    }
    return (v.reasons || []).filter(function (r) { return r && !/no risk signals/i.test(r); })
      .map(function (r) { return { code: "unclassified", category: "other", message: r }; });
  }

  function moreSevere(a, b) {
    var ra = actionRank(a.final_action), rb = actionRank(b.final_action);
    if (ra !== rb) return ra > rb ? a : b;
    return (b.bot_score || 0) > (a.bot_score || 0) ? b : a;
  }

  function fuseVerdicts(primary, secondary) {
    var signals = verdictSignals(primary);
    if (secondary) {
      var codes = {};
      signals.forEach(function (s) { codes[s.code] = true; });
      verdictSignals(secondary).forEach(function (s) {
        // The same check phrased by the other scorer (both report a missing
        // HTTP/3 upgrade) shows once; unclassified findings dedupe by text.
        var dup = s.code === "unclassified"
          ? signals.some(function (t) { return t.message === s.message; })
          : codes[s.code];
        if (!dup) signals.push(s);
      });
    }
    // Anonymity is reported beside the verdict: the stronger of the two
    // scorers, with every flag either saw.
    var flags = (primary.anonymity_flags || []).slice();
    if (secondary) (secondary.anonymity_flags || []).forEach(function (f) { if (flags.indexOf(f) < 0) flags.push(f); });
    return {
      bot_score: primary.bot_score,
      anonymity: Math.max(primary.anonymity || 0, (secondary && secondary.anonymity) || 0),
      anonymity_flags: flags,
      roaming: primary.roaming || (secondary && secondary.roaming), // only /me judges it
      final_action: primary.final_action,
      site_risk: primary.site_risk,
      // Tier colours use the same cut-offs as the chosen scorer's actions.
      warn_at: primary.warn_at,
      bad_at: primary.bad_at,
      signals: signals,
      reasons: signals.map(function (s) { return s.message; }),
    };
  }

  // POST /me answer → the verdict shape offerVerdict fuses.
  function meRisk(merged) {
    return merged && merged.client_seen ? {
      bot_score: merged.score,
      anonymity: merged.anonymity || 0,
      anonymity_flags: merged.anonymity_flags || [],
      roaming: merged.roaming,
      site_risk: merged.site_risk,
      final_action: merged.action,
      reasons: merged.reasons,
      signals: merged.signals,
      warn_at: 26, bad_at: 51, // bot_score::action_for: observe / challenge
    } : null;
  }

  // ---- live re-scoring of interaction --------------------------------------
  // After the verdict, an interaction change that could matter is sent back to
  // /me with the same measurements (the server re-scores the whole visit), and
  // the page escalates in place: a stronger score or a new finding is shown at
  // once, a milder answer never replaces what is on screen. At most LIVE_MAX
  // extra requests per page, no more than one per LIVE_GAP_MS except an urgent
  // one (activation without input or a driver's click marker, each once per
  // page) and a queued change, which is sent at once when the page is hidden
  // or unloaded.
  var live = { enabled: false, timer: null, count: 0, sentKey: "", urgent: false };
  var LIVE_MAX = 6, LIVE_GAP_MS = 1500;
  // The page token lives 30 minutes at most; stop well before.
  var LIVE_UNTIL = performance.now() + 25 * 60 * 1000;
  var PHONE_UA = /iPhone|iPod|Android.*Mobile/.test(navigator.userAgent || "");

  // The interaction facts the server scores, reduced to what can change its
  // answer on this device. Desktops scroll and use a mouse freely, so a wheel
  // or a script-driven scroll there is not worth a request.
  function liveKey(snap) {
    if (!snap) return "";
    var touchDevice = (navigator.maxTouchPoints || 0) > 0 && (PHONE_UA || !!(window.matchMedia && matchMedia("(pointer: coarse)").matches));
    return [
      touchDevice ? snap.scroll_none : 0,
      touchDevice ? Math.floor(snap.scroll_none_px / 400) : 0,
      PHONE_UA && (snap.wheel_events > 0 || snap.mouse_moves > 0) ? 1 : 0,
      snap.untrusted > 0 ? 1 : 0,
      snap.activation_no_input ? 1 : 0,
      snap.devtools_presses > 0 && !snap.pressure_pointer ? 1 : 0,
      snap.fast_consent > 0 ? 1 : 0,
      snap.driver_marker ? 1 : 0,
    ].join("|");
  }

  // An urgent change (a scraper that read the page may close it right away)
  // goes out at once, replacing a pending send, or as soon as the verdict is in.
  function scheduleLive(urgent) {
    if (urgent) live.urgent = true;
    if (!live.enabled || live.count >= LIVE_MAX || performance.now() > LIVE_UNTIL) return;
    if (live.timer && !live.urgent) return;
    clearTimeout(live.timer);
    live.timer = setTimeout(sendLive, live.urgent ? 0 : LIVE_GAP_MS);
    live.urgent = false;
  }

  function sendLive(flush) {
    live.timer = null;
    var snap = interaction.snapshot(), key = liveKey(snap);
    if (!lastPayload || key === live.sentKey) return;
    live.sentKey = key;
    live.count++;
    var body = Object.assign({}, lastPayload, { interaction: snap, live: true });
    // keepalive lets a change sent while the page goes away still reach /me.
    // Only the flushed request asks for it: in-flight keepalive bodies share
    // one 64 KiB quota per page (/me takes 64 KiB at most as well).
    fetchJson("/me", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      keepalive: !!flush,
    }, 9000).then(function (merged) {
      // No answer (token expired: 410, budget spent: 429, or a network
      // failure): stop, rather than keep asking.
      if (!merged) { live.count = LIVE_MAX; return; }
      if (merged.server) lastServer = merged.server;
      liveVerdict(meRisk(merged), merged.server);
      scheduleLive(); // changes made while this request was out
    });
  }
  interaction.onChange(scheduleLive);

  // A scraper that clicked may leave before the gap is over: send what is
  // queued now. Only a pending timer is flushed, so nothing new is sent.
  // visibilitychange covers mobile tabs killed in the background, which may
  // never see pagehide.
  function flushLive() {
    if (!live.timer) return;
    clearTimeout(live.timer);
    sendLive(true);
  }
  window.addEventListener("pagehide", flushLive);
  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "hidden") flushLive();
  });

  function signalKey(s) { return s.code === "unclassified" ? s.message : s.code; }

  // v21 gates review_block on two modalities too, but sees neither
  // the page's decoys nor its request timing, so it may raise the page's
  // verdict to challenge but never to block: block stays the /me decision.
  function capV21(risk) {
    if (!risk || actionRank(risk.final_action) < 3) return risk;
    return Object.assign({}, risk, { final_action: "challenge" });
  }

  function liveVerdict(me, server) {
    if (!me || !lastRisk) return;
    var v21 = capV21(pendingVerdicts.v21);
    var primary = !v21 ? me : moreSevere(me, v21);
    var fresh = fuseVerdicts(primary, primary === me ? v21 : me);
    var top = moreSevere(fresh, lastRisk);
    var next = fuseVerdicts(top, top === fresh ? lastRisk : fresh);
    var shown = {};
    (lastRisk.signals || []).forEach(function (s) { shown[signalKey(s)] = true; });
    var added = (next.signals || []).filter(function (s) { return !shown[signalKey(s)]; });
    if (!added.length && actionRank(next.final_action) <= actionRank(lastRisk.final_action) &&
        (next.bot_score || 0) <= (lastRisk.bot_score || 0) &&
        (next.anonymity || 0) <= (lastRisk.anonymity || 0)) return;
    lastRisk = next;
    applyScore(lastRisk);
    renderHomeVerdict(lastRisk, withQuicRtt(server) || meServer || lastServer || {}, added);
  }

  function offerVerdict(source, risk, server) {
    if (pendingVerdicts[source] !== undefined) return;
    pendingVerdicts[source] = risk || null;
    if (source === "me" && server) meServer = server;
    var me = pendingVerdicts.me, v21 = capV21(pendingVerdicts.v21);
    if (me === undefined || v21 === undefined) return;
    if (!me && !v21) {
      setText("cg-verdict", "VERDICT: UNAVAILABLE");
      renderHomeUnavailable();
      return;
    }
    var primary = !v21 ? me : (!me ? v21 : moreSevere(me, v21));
    lastRisk = fuseVerdicts(primary, primary === me ? v21 : me);
    applyScore(lastRisk);
    renderHomeVerdict(lastRisk, meServer || lastServer || {});
    // From here on, interaction is re-scored live — including anything that
    // happened while the verdict was on its way.
    live.enabled = true;
    scheduleLive();
  }

  // ---- compact homepage verdict ------------------------------------------
  // `/` intentionally has a much smaller UI than the diagnostic product page.
  // Keep its renderer here so both pages still use the same probes and the same
  // server-side decision. The score is never recomputed in the browser.
  var homeFinalized = false;

  function boundedScore(value) {
    value = Number(value);
    return isFinite(value) ? Math.max(0, Math.min(100, Math.round(value))) : 0;
  }

  function cssColor(name, fallback) {
    try {
      var value = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
      return value || fallback;
    } catch (e) { return fallback; }
  }

  function severityVar(severity) {
    return severity === "bad" ? "--bad" : (severity === "warn" ? "--warn" : "--good");
  }

  // The homepage's flag/device stage and its findings log live in
  // home-stage.js; the probe only hands it the scan progress and the one fused
  // verdict. A page without the stage simply has no listener.
  function emitHome(type, detail) {
    try { document.dispatchEvent(new CustomEvent(type, { detail: detail || {} })); } catch (e) {}
  }

  function setHomeTier(id, score, warnAt, badAt) {
    var el = document.getElementById(id);
    if (!el) return;
    score = boundedScore(score);
    el.textContent = score + "%";
    el.style.color = cssColor(severityVar(score >= badAt ? "bad" : (score >= warnAt ? "warn" : "ok")), "#21c07a");
    el.title = "The detection score is server-derived; site sensitivity changes the action threshold, not the evidence.";
  }

  // GET /me and a live re-POST never read the QUIC RTT (h3_server): keep the
  // first verdict's, which its findings judged, rather than drop to the per-IP
  // rtt_ms, which may be a CGNAT neighbour's.
  function withQuicRtt(server) {
    if (!server || server.protocol !== "h3" || Array.isArray(server.quic_rtt_ms) ||
        !meServer || !Array.isArray(meServer.quic_rtt_ms)) return server;
    return Object.assign({}, server, { quic_rtt_ms: meServer.quic_rtt_ms });
  }

  function renderHomeRtts(server) {
    var el = document.getElementById("cg-rtts");
    if (!el || !server) return;
    var values = [];
    var pair = server.ws_rtt_valid && Array.isArray(server.ws_tcp_pair_ms) ? server.ws_tcp_pair_ms : null;
    if (server.ws_rtt_valid && typeof server.ws_tcp_rtt_ms === "number") {
      values.push("TCP " + Math.round(server.ws_tcp_rtt_ms) + " ms (median of 3 connections)");
    } else if (pair) {
      values.push("TCP " + Math.round(pair[0]) + "–" + Math.round(pair[1]) + " ms (2 of 3 connections)");
    } else if (Array.isArray(server.quic_rtt_ms)) {
      values.push("QUIC " + Math.round(server.quic_rtt_ms[0]) + " ms (this connection)");
    } else if (typeof server.rtt_ms === "number") {
      values.push("TCP " + Math.round(server.rtt_ms) + " ms" + (server.rtt_exact ? "" : " (fallback)"));
    }
    if (server.ws_rtt_valid && typeof server.ws_rtt_ms === "number") {
      values.push("ACTIVE " + Math.round(server.ws_rtt_ms) + " ms / " + server.ws_rtt_samples + " samples / " + server.ws_rtt_connections + " connections");
    }
    if (typeof server.ws_setup_ms === "number") values.push("SETUP " + Math.round(server.ws_setup_ms) + " ms");
    if (server.protocol) values.push(String(server.protocol).toUpperCase());
    if (!values.length) return;
    el.textContent = values.join("  ·  ");
    el.hidden = false;
  }

  // Which summary segment a finding casts doubt on. Unlisted codes still show in
  // the findings list; they just do not underline a segment.
  var SEGMENT_CODES = {
    platform: ["consistency.user_agent", "consistency.platform", "consistency.os_user_agent", "browser.non_browser_ua", "browser.gpu",
      "consistency.input_device", "consistency.css_media", "consistency.navigator_override", "consistency.client_hints",
      "automation.native_patch", "consistency.media_codecs", "consistency.gpu_api", "consistency.os_fonts",
      "consistency.device_reference", "consistency.client_hints_js"],
    region: ["network.datacenter", "network.vpn_proxy", "network.geo_rtt", "network.app_rtt", "network.relay_leg", "network.mtu",
      "network.dns", "network.proxy_header", "network.webrtc_split", "network.hop_count", "network.udp_egress",
      "network.ipv6_leak", "network.interception", "network.rdns", "network.tcp_relay"],
    timezone: ["consistency.locale", "network.geo_rtt_timezone"],
    transport: ["protocol.http3", "protocol.tls_fingerprint", "protocol.h2_fingerprint", "protocol.quic_fingerprint",
      "protocol.quic_initial", "protocol.h3_fingerprint", "protocol.sni_host", "network.stack_anomaly"],
  };

  function segmentSeverity(segment, signals) {
    var codes = SEGMENT_CODES[segment], severity = "ok";
    signals.forEach(function (signal) {
      if (codes.indexOf(signal.code) < 0) return;
      if (signalIsTell(signal)) severity = "bad";
      else if (severity === "ok") severity = "warn";
    });
    return severity;
  }

  // `added` (live updates only): the findings that are new since the last paint.
  function renderHomeVerdict(verdict, server, added) {
    var summary = document.getElementById("cg-summary");
    if (!summary || !verdict) return;
    var score = boundedScore(verdict.bot_score);
    var severity = actionSeverity(verdict.final_action);
    var signals = verdict.signals || [];
    var platform = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || "browser";
    var timezone = "";
    try { timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (e) {}
    var region = server && (server.geo_cc || server.geo_bucket);
    // Each segment is underlined when a finding casts doubt on it, so the line
    // says WHICH part of the visit looks wrong, not just that something does.
    var segments = [[platform, segmentSeverity("platform", signals)]];
    if (region) segments.push(["IP region " + region, segmentSeverity("region", signals)]);
    if (timezone) segments.push([timezone, segmentSeverity("timezone", signals)]);
    if (server && server.protocol) segments.push([transportLabel(server, signals), segmentSeverity("transport", signals)]);
    // Anonymity is not a verdict on the visitor: amber when strong, never red.
    var anonymity = boundedScore(verdict.anonymity || 0), flags = verdict.anonymity_flags || [];
    if (flags.length) segments.push(["anonymity " + anonymity + " · " + flags.join(", "), anonymity >= 45 ? "warn" : "ok"]);
    summary.textContent = "";
    segments.forEach(function (segment) {
      var span = document.createElement("span");
      span.className = "seg " + segment[1];
      span.textContent = segment[0];
      summary.appendChild(span);
      summary.appendChild(document.createTextNode(" · "));
    });
    var act = document.createElement("span");
    act.className = "seg act " + severity;
    act.textContent = actionLabel(verdict.final_action);
    summary.appendChild(act);
    summary.className = "summary";
    summary.style.color = "";
    summary.setAttribute("data-complete", "1");

    // Detection likelihood stays canonical; the server supplies context risk
    // adjusted for the relying party's cost of a false accept.
    var siteRisk = verdict.site_risk || { usual: score, government: score, financial: score };
    var warnAt = verdict.warn_at || 30, badAt = verdict.bad_at || 60;
    setHomeTier("tier-usual", siteRisk.usual, warnAt, badAt);
    setHomeTier("tier-gov", siteRisk.government, warnAt, badAt);
    setHomeTier("tier-fin", siteRisk.financial, warnAt, badAt);
    renderHomeRtts(server);
    emitHome("cg:verdict", {
      score: score,
      anonymity: anonymity,
      anonymityFlags: flags,
      roaming: verdict.roaming,
      severity: severity,
      action: actionLabel(verdict.final_action),
      warnAt: warnAt,
      badAt: badAt,
      signals: signals.map(function (s) { return Object.assign({ tell: signalIsTell(s) }, s); }),
      server: server || {},
      client: lastPayload || {},
      live: !!added,
      added: (added || []).map(signalKey),
    });
    homeFinalized = true;
  }

  // Say what the scan is doing while it runs; FROST alone can take seconds.
  function homeStage(step) {
    var summary = document.getElementById("cg-summary");
    if (summary && !homeFinalized) summary.textContent = "analysing your connection · " + step;
    if (!homeFinalized) emitHome("cg:stage", { step: step });
  }

  function renderHomeUnavailable() {
    var summary = document.getElementById("cg-summary");
    if (!summary || homeFinalized) return;
    summary.textContent = "Connection analysis unavailable — reload to retry";
    summary.className = "summary";
    summary.style.color = cssColor("--warn", "#e3b341");
    emitHome("cg:unavailable");
    homeFinalized = true;
  }

  // On a QUIC-only connection the TCP-dependent ring arcs (tcp/rtt/mtu) never
  // resolve from p0f, so the sweep would spin forever. Resolve them from the v21
  // network risk so the ring settles and the category lamps update.
  function finalizeRing(risk) {
    var net = (risk && risk.network_risk) || 0;
    // QUIC has no TCP fingerprint. Resolve unavailable TCP arcs as neutral
    // instead of preserving stale "scanning" warnings indefinitely.
    setRing("tcp", "ok");
    setRing("rtt", net > 0 ? "warn" : "ok");
    setRing("mtu", net > 0 ? "warn" : "ok");
    setRing("proto", "ok");
    var w = document.getElementById("cg-ring");
    if (w) w.classList.add("done");
  }

  function renderObservation(obs) {
    if (!obs || obs.telemetry_disabled) return;

    // The HMAC group hashes replace any client-side hash (single source of truth).
    if (obs.device_core) setText("cg-core", obs.device_core.hash || "n/a");
    if (obs.network_fp) setText("nf-hash", obs.network_fp.hash || "—");
    if (obs.browser_fp) setText("bf-hash", obs.browser_fp.hash || "—");

    // ── Protocol FP ──
    var pf = (obs.protocol_fp && obs.protocol_fp.components) || {};
    setText("pf-hash", (obs.protocol_fp && obs.protocol_fp.hash) || "—");
    setText("pf-h1", pf.http1_fp || "—");
    setText("pf-h2", pf.h2_fp || "not observed");
    setText("pf-h3", pf.h3_fp || "not observed");
    setText("pf-alpn", (pf.alpn && pf.alpn.length) ? pf.alpn.join(", ") : "—");
    setText("pf-sni", "SNI " + (pf.sni_state || "unknown") + " · ECH " + (pf.ech_state || "unknown"));

    // ── Temporal Risk ──
    var t = obs.temporal || {}, r = obs.risk || {};
    setText("tr-prior", String(t.prior_observations != null ? t.prior_observations : "—"));
    setText("tr-match", (t.closest_prior_match_pct != null ? t.closest_prior_match_pct : 0) + "%");
    setText("tr-drift", t.drift_score || "—");
    setText("tr-contra", String(r.contradiction_score != null ? r.contradiction_score : "—") + "/100");
    setText("tr-auto", String(r.automation_score != null ? r.automation_score : "—") + "/100");
    setText("tr-conf", r.confidence || "—");
    setText("tr-action", (r.final_action || "—") + " · bot " + (r.bot_score != null ? r.bot_score : "—"));
    var dec = document.getElementById("tr-decision");
    if (dec && r.final_action) {
      dec.textContent = r.final_action.toUpperCase();
      dec.style.color = actionColor(r.final_action);
    }

    // Settle the ring (works even on QUIC-only, where there is no TCP fp). The
    // verdict itself is drawn once by offerVerdict, fused with POST /me.
    if (r.final_action) {
      if (r.reasons) seeReasons = r.reasons;
      if (r.signals) seeSignals = r.signals;
      finalizeRing(r);
    }

    // ── Research-only signals: render as disabled (and cross-check the server). ──
    var ul = document.getElementById("cg-disabled");
    if (ul && !ul.getAttribute("data-built")) {
      ul.setAttribute("data-built", "1");
      var flags = obs.disabled_research_signals || {};
      var anyOn = Object.keys(flags).some(function (k) { return !!flags[k]; });
      DISABLED_SIGNALS.forEach(function (row) {
        var li = document.createElement("li");
        var name = document.createElement("b"); name.textContent = row[0];
        var st = document.createElement("span"); st.className = "dis";
        st.textContent = "disabled · " + row[1];
        li.appendChild(name); li.appendChild(st);
        ul.appendChild(li);
      });
      if (anyOn) { try { console.warn("[cg] a disabled research signal is unexpectedly enabled"); } catch (e) {} }
    }
  }

  // Build the bucketed ClientObserved body and POST it; render the server's
  // normalized observation. Defensive: any failure leaves the page on its
  // client-side fallback hashes from computeFps().
  async function runV21(client, server) {
    var js = client.js || {}, gl = client.webgl || {}, loc = client.locale || {}, wg = client.webgpu || {};
    var cap = fpInputs(client).cap;
    var body = {
      consent: {
        notice_version: "2026-06-12.2",
        security_purpose: true,   // anti-abuse is the lawful basis
        analytics_consent: false,
        tracking_consent: false,
      },
      platform: js.platform || js.ua_data_platform || "",
      gpu: gl.renderer || "",
      gl: gl.params || "",
      audio: client.audio || "",
      touch: String(js.max_touch_points != null ? js.max_touch_points : -1),
      ua: client.ua || navigator.userAgent || "",
      uach: client.uach || "",
      uach_platform: js.ua_data_platform || "",
      uach_brands: client.uach_brands || [],
      uach_full: client.uach_full || [],
      intl: client.intl || "",
      timezone: loc.timezone || "",
      languages: (loc.languages || []).join(","),
      capabilities: cap,
      screen: client.screen ? (client.screen.width + "x" + client.screen.height) : "",
      storage_capability: cap,
      webgl: gl.params || "",
      webgpu: (navigator.gpu ? "1" : "0"),
      webgpu_vendor: (wg.adapter && !wg.fallback) ? (wg.vendor || "") : "",
      canvas: "",                                   // canvas pixels are never read
      audio_context: client.audio || "",
      media_codecs: mediaCodecs(),
      media_codecs_worker: (client.contexts && client.contexts.worker && client.contexts.worker.codecs) || "",
      worker_platform: (client.contexts && client.contexts.worker) ? (client.contexts.worker.platform || "") : null,
      shared_ua: (client.contexts && client.contexts.shared && client.contexts.shared.ua) || "",
      gpu_worker: (!navigator.brave && client.contexts && client.contexts.worker && client.contexts.worker.webgl_renderer) || "",
      fonts: client.fonts || { checked: "", present: false },
      wasm: (typeof WebAssembly !== "undefined" ? "1" : "0"),
      // The same WebRTC addresses /me gets, for the same split-tunnel rule.
      webrtc_public_ips: (client.webrtc && client.webrtc.public_ips) || [],
      webrtc_srflx: (client.webrtc && client.webrtc.srflx_candidates) || [],
      webdriver: !!js.webdriver,
      automation: !!(js.automation_props && js.automation_props.length),
      devtools_client: !!js.devtools_client,
      permission_anomaly: !!js.permission_anomaly,
      session_present: false,
      hp_token: probeHpToken(),
    };
    var obs = await fetchJson("/api/fp/observation", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }, 9000);
    try { window.__cgobs = obs; } catch (e) {}
    renderObservation(obs);
    return obs;
  }

  async function run() {
    buildRing();
    // Start the three separate connections immediately and overlap the slower
    // browser probes. The token binds its result to exactly this page load.
    var activeRttAt = Date.now(), activeRtt = probeActiveRtt(probeHpToken());

    // Server verdict runs in the BACKGROUND — the live checks below must never
    // wait on it. Render when it arrives (it fills the server-side ring arcs);
    // retry once if p0f hasn't correlated the SYN yet.
    fetchJson("/me", { headers: { accept: "application/json" } }, 8000).then(function (gv) {
      if (!gv) return;
      render(gv);
      if (gv.server && (gv.server.p0f_label === "UNKNOWN" || gv.server.mss == null || gv.server.tcp_sig == null)) {
        setTimeout(function () {
          fetchJson("/me", { headers: { accept: "application/json" } }, 8000)
            .then(function (g2) { if (g2) render(g2); });
        }, 600);
      }
    });

    var webrtc = {}, js, locale, storage, assets;
    // Hard cap each probe so a hung API (WebRTC, OPFS) can't stall its arc.
    function withTimeout(p, ms, fallback, onTimeout) {
      return new Promise(function (resolve) {
        var settled = false;
        var timer = setTimeout(function () {
          if (settled) return;
          settled = true;
          if (onTimeout) try { onTimeout(); } catch (e) {}
          resolve(fallback);
        }, ms);
        Promise.resolve(p).then(function (value) {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve(value);
        }).catch(function () {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve(fallback);
        });
      });
    }

    homeStage("network checks");
    webrtc = await withTimeout(probeWebRtc(), 2500, {});
    // WebRTC on/off is a weak trait (just feeds the FP) — only a real public-IP
    // leak is treated as a connection risk.
    setRing("webrtc", (webrtc.public_ips && webrtc.public_ips.length) ? "flag" : "ok");

    js = probeJs();
    var permissionP = withTimeout(probePermission(), 1500, false);
    var jsBad = js.webdriver || (js.automation_props && js.automation_props.length) || (js.headless_hints && js.headless_hints.length);
    setRing("js", jsBad ? "flag" : "ok");

    locale = probeLocale();
    setRing("locale", "ok");

    var assetsP = withTimeout(probeAssets(), 6000, { total: 0, loaded: 0, failed: 0, avg_ms: 0, page_hidden: pageHidden });
    await new Promise(function (r) { setTimeout(r, 80); });
    homeStage("storage timing");
    var frostControl = { cancelled: false };
    storage = await withTimeout(
      probeFrost(frostControl),
      9000,
      { error: "frost_timeout" },
      function () { frostControl.cancelled = true; }
    );
    setRing("storage", storage.opfs ? "ok" : "warn");
    // Only now: GPU-process start-up must not disturb the storage timings.
    var webgpuP = withTimeout(probeWebgpu(), 1500, { reported: false });
    // The worker's script fetch overlaps the /ws rounds rather than follow
    // them: two round trips more before /me on a slow path.
    var contextsP = probeContexts();

    assets = await assetsP;
    // Not every decoy is meant to load, so only "none at all" stands out here;
    // the server's record of which ones loaded is what gets scored.
    setRing("assets", assets.total === 0 ? "warn" : (assets.loaded > 0 ? "ok" : "flag"));

    // Ensure the server has stored the active result before the token-bearing
    // observation POSTs read it. This normally resolves while FROST is running.
    await activeRtt;
    // After the round trips, which a busy phone would answer late.
    var deviceP = probeDevice();

    // Surface FROST's storage timing (shown, not scored: only a missing OPFS
    // scores) and how many honeypot images loaded (the server scores those).
    setText("cg-frost",
      "frost · disk " + (storage.opfs ? ((storage.storage_class || "?") + " " + (storage.read_median_ms || 0).toFixed(3) + "ms") : "no-opfs") +
      " · images " + assets.loaded + " of " + assets.total + " decoys loaded");

    var webgl = probeWebgl();
    var uach = await withTimeout(probeUaCh(), 1500, { joined: "", brands: [], full: [] });
    js.permission_anomaly = await permissionP;
    await seen();
    // Capped: a batch takes about 5 s at 172 ms, and on a path that holds
    // WebSocket upgrades it would hold the verdict. The page may sleep or
    // freeze in the middle, so the token is checked after it.
    if (!tokenLapsed() && Date.now() - activeRttAt > WS_AGAIN_MS) {
      await withTimeout(probeActiveRtt(probeHpToken()), 15000, false);
    }
    if (tokenLapsed()) {
      // Asleep or frozen past the page token's life: a reload scans afresh.
      offerVerdict("me", null);
      offerVerdict("v21", null);
      return;
    }
    assets.page_hidden = !!(assets.page_hidden || pageHidden); // hidden since the images settled
    var contexts = await withTimeout(contextsP, 3500, { reported: false });
    var payload = {
      ua: navigator.userAgent || null,
      webrtc: webrtc, js: js, locale: locale, storage: storage, assets: assets, webgl: webgl,
      webgpu: await webgpuP,
      media: probeMedia(),
      fonts: probeFonts(),
      interaction: interaction.snapshot(),
      contexts: contexts,
      device: await deviceP,
      hp_token: probeHpToken(),
      uach: uach.joined, uach_brands: uach.brands, uach_full: uach.full,
      intl: probeIntl(), audio: probeAudio(),
      screen: {
        width: screen.width | 0, height: screen.height | 0,
        avail_width: screen.availWidth | 0, avail_height: screen.availHeight | 0,
        device_pixel_ratio: window.devicePixelRatio || 0,
        color_depth: screen.colorDepth | 0,
        inner_width: window.innerWidth | 0, inner_height: window.innerHeight | 0,
        outer_width: window.outerWidth | 0, outer_height: window.outerHeight | 0,
      },
    };

    homeStage("scoring");
    var merged = await fetchJson("/me", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
    }, 9000);
    if (merged) render(merged);
    live.sentKey = liveKey(payload.interaction);
    offerVerdict("me", meRisk(merged), merged && merged.server);

    // Start the v21 decision immediately; offerVerdict fuses it with /me. It
    // covers HTTP/3 (no TCP fp), so it does not wait for p0f, which can take up
    // to 30 seconds.
    var srv = (merged && merged.server) || lastServer || {};
    try { await computeFps(payload, srv); } catch (e) { setText("cg-core", "n/a"); }
    lastPayload = payload; lastSrv = srv;
    var v21 = runV21(payload, srv).catch(function () { return null; });

    // Ask for one fresh TCP handshake in parallel; it enriches network detail but
    // never blocks or overwrites the canonical v21 decision.
    if (!srv.tcp_sig) {
      beaconOnce();
      setTimeout(function () {
        fetchJson("/me", { headers: { accept: "application/json" } }, 8000)
          .then(function (v) {
            if (!v) return;
            render(v);
            if (v.server) computeFps(payload, v.server).catch(function () {});
          });
      }, 1000);
    }

    // Keep scanning: continuous passive OS fingerprinting.
    startHeartbeat();
    var observation = await v21;
    var risk = observation && !observation.telemetry_disabled && observation.risk;
    if (risk && risk.final_action) {
      risk = Object.assign({}, risk, { warn_at: 30, bad_at: 60 }); // fp_v21: allow_log / challenge
    }
    offerVerdict("v21", risk && risk.final_action ? risk : null, srv);
  }

  // Open a fresh TCP connection to the beacon port (a different port = a new
  // connection pool = a new SYN) so the passive p0f sniffer re-captures the OS.
  function beaconOnce() {
    try {
      fetch(location.protocol + "//" + location.hostname + ":8443/ping?t=" + Date.now(),
        { mode: "no-cors", cache: "no-store" }).catch(function () {});
    } catch (e) {}
  }


  // After the initial scan, do a few BOUNDED confirmation passes (to let a late
  // passive TCP fingerprint land — the :8443 beacon is a real TCP connection),
  // then STOP. The verdict is stable for the session, so there is no value in
  // polling — or re-recording temporal observations — forever.
  var scanCount = 0, scanTimer = null;
  var MAX_SCANS = 3;
  function startHeartbeat() {
    if (startHeartbeat.started) return;
    startHeartbeat.started = true;
    scanTimer = setInterval(function () {
      // Stop once a TCP fingerprint is captured, or after a few attempts.
      if (scanCount >= MAX_SCANS || (lastServer && lastServer.tcp_sig)) {
        if (scanTimer) { clearInterval(scanTimer); scanTimer = null; }
        setText("cg-scan", "scan complete");
        return;
      }
      beaconOnce();
      scanCount++;
      fetchJson("/me", { headers: { accept: "application/json" } }, 8000).then(function (v) {
        if (v) render(v);
      });
      setText("cg-scan", "passive scan · " + scanCount + "/" + MAX_SCANS);
    }, 15000);
  }

  function wireCopy() {
    var btn = document.getElementById("cg-fp-copy");
    if (!btn) return;
    btn.addEventListener("click", function () {
      var full = document.getElementById("cg-fp-full");
      var txt = full ? full.textContent : "";
      if (txt && navigator.clipboard) {
        navigator.clipboard.writeText(txt).then(function () {
          btn.textContent = "copied";
          setTimeout(function () { btn.textContent = "copy"; }, 1200);
        }).catch(function () {});
      }
    });
  }

  // Privacy notice: show until acknowledged. The banner's data-ver is stored on
  // dismiss, so bumping the policy version makes the notice reappear.
  function privacyBanner() {
    var el = document.getElementById("cg-privacy");
    if (!el) return;
    var ver = el.getAttribute("data-ver") || "1";
    var KEY = "cg_privacy_ack";
    try { if (localStorage.getItem(KEY) === ver) return; } catch (e) {}
    el.hidden = false;
    interaction.bannerShown();
    var ok = document.getElementById("cg-privacy-ok");
    if (ok) {
      ok.addEventListener("click", function (e) {
        if (e.isTrusted) interaction.consentClick(ok);
        try { localStorage.setItem(KEY, ver); } catch (e) {}
        el.hidden = true;
      });
    }
  }

  function init() {
    privacyBanner();
    wireCopy();
    wireTheme();
    run().catch(function () { renderHomeUnavailable(); });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else { init(); }
})();
