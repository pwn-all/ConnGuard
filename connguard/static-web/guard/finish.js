/* A UI trigger only: the server independently decides whether to let the visitor in. */
(function () {
  "use strict";
  var base = document.body.getAttribute("data-base") || "";
  var submitted = false;
  var status = document.getElementById("guard-status");
  var bar = document.getElementById("guard-progress");
  function message(text) { if (status) status.textContent = text; }
  function progress(share) {
    if (!bar) return;
    bar.hidden = share === null;
    if (share !== null) bar.value = share;
  }
  var deadline = setTimeout(function () {
    message("The check timed out. Return to the site to start a new check, or contact its operator.");
  }, 95000);
  function stop(text) {
    submitted = true;
    clearTimeout(deadline);
    message(text);
  }

  // In front of the site a passed check reloads this address. A browser that
  // drops the cookie would come back here for ever.
  var CLEARED = "cg-cleared";
  function cleared() {
    try { return Date.now() - Number(sessionStorage.getItem(CLEARED)) < 20000; } catch (_) { return false; }
  }
  // The cookie was kept, but a rule of the site asks again, after a change of
  // the network for example. Two networks taking turns would do so for ever.
  var AGAIN = "cg-again";
  function askedTooOften() {
    try {
      var times = (sessionStorage.getItem(AGAIN) || "").split(",").filter(function (at) {
        return Date.now() - Number(at) < 600000;
      });
      times.push(Date.now());
      var often = times.length > 4;
      // Whoever reloads the page then has as many tries again.
      sessionStorage.setItem(AGAIN, often ? "" : times.join(","));
      return often;
    } catch (_) { return false; }
  }
  if (document.body.hasAttribute("data-again")) {
    if (askedTooOften()) stop("Your connection keeps changing its network. Reload the page once it is stable.");
  } else if (base && (!navigator.cookieEnabled || cleared())) {
    stop("This browser did not keep the site's cookie. Allow cookies for this site, then reload the page.");
  }

  document.addEventListener("cg:unavailable", function () {
    if (submitted) return;
    stop("The connection check is unavailable. Access has not been granted. Return to the site to retry.");
  });

  // After `until` the page has ended and the timeout below throws.
  async function complete(answer, until) {
    var body = Object.assign({
      hp_token: document.body.getAttribute("data-guard-token"),
      nonce: document.body.getAttribute("data-guard-nonce")
    }, answer);
    for (var tries = 0; ; tries++) {
      var response = await fetch(base + "/guard/complete", {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(Math.min(10000, until - Date.now()))
      });
      var result = await response.json();
      if (result.error !== "busy" || tries === 20) return result;
      await new Promise(function (next) { setTimeout(next, 1000); });
    }
  }

  // Each worker tries its own nonces; the first solution ends them all, and so
  // does the end of the page's lifetime.
  function solve(task, until) {
    var count = Math.min(4, Math.max(1, navigator.hardwareConcurrency || 2));
    var workers = [], tried = 0, limit;
    return new Promise(function (found, failed) {
      limit = setTimeout(function () { failed("late"); }, until - Date.now());
      for (var i = 0; i < count; i++) {
        var worker = new Worker(base + "/guard/pow-worker.js?v=1");
        workers.push(worker);
        worker.onerror = failed;
        worker.onmessage = function (event) {
          if (event.data.error) return failed(new Error(event.data.error));
          if (event.data.nonce !== undefined) return found(event.data.nonce);
          tried += event.data.tried;
          progress(1 - Math.exp(-tried / task.difficulty));
        };
        worker.postMessage({ task: task, wasm: base + "/guard/pow.wasm?v=1", start: i, step: count });
      }
    }).finally(function () {
      clearTimeout(limit);
      workers.forEach(function (worker) { worker.terminate(); });
    });
  }

  // The widget only gives a token; the server asks Cloudflare what it is worth.
  function turnstile(siteKey, until) {
    return new Promise(function (found, failed) {
      setTimeout(function () { failed("late"); }, until - Date.now());
      var script = document.createElement("script");
      script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
      script.onerror = failed;
      script.onload = function () {
        window.turnstile.render("#guard-turnstile", {
          sitekey: siteKey,
          action: "connguard",
          cData: document.body.getAttribute("data-guard-nonce"),
          callback: found
        });
      };
      document.head.appendChild(script);
    });
  }

  document.addEventListener("cg:verdict", async function (event) {
    if (submitted || (event.detail && event.detail.live)) return;
    submitted = true;
    clearTimeout(deadline);
    try {
      var result = await complete({}, Infinity);
      if (result.pow || result.turnstile) {
        var until = Date.now() + result.expires_in * 1000;
        var answer = {};
        try {
          if (result.turnstile) {
            message("One more step: please complete the verification below.");
            answer.turnstile = await turnstile(result.turnstile, until);
          } else {
            message("One more step: your browser is solving a short computation. Please keep this tab open.");
            progress(0);
            answer.pow = await solve(result.pow, until);
          }
        } catch (error) {
          progress(null);
          message(error === "late"
            ? "The additional step took too long. Access has not been granted. Return to the site to retry."
            : result.turnstile
              ? "The verification could not be loaded. Access has not been granted. Return to the site to retry."
              : "This browser could not run the computation (WebAssembly is needed). Access has not been granted.");
          return;
        }
        progress(null);
        result = await complete(answer, until);
      }
      if (result.reload === true) {
        try { sessionStorage.setItem(CLEARED, String(Date.now())); } catch (_) {}
        message("Check complete. Opening the site…");
        location.reload();
        return;
      }
      if (typeof result.redirect_url !== "string") {
        message(result.error === "blocked" || result.error === "step_up_required"
          ? "This browser cannot be let in automatically. Contact the site's operator."
          : "The check did not finish in time or did not collect enough evidence. Return to the site to retry.");
        return;
      }
      // No score/action from an event or a browser global can grant access.
      // This URL is generated from a registered server-side callback only.
      var target = new URL(result.redirect_url);
      if (target.protocol !== "https:" || target.username || target.password) throw new Error("invalid callback");
      message("Check complete. Returning to the site…");
      location.replace(target.href);
    } catch (_) {
      progress(null);
      message("The check could not finish. Access has not been granted. Return to the site to retry.");
    }
  });
})();
