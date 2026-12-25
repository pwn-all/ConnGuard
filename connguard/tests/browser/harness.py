"""Shared browser-test plumbing: launch Chrome, record what the homepage shows
over time, and read back the final state."""

import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import cdp  # noqa: E402
import chrome  # noqa: E402

# Installed before any page script runs. Records every state #cg-summary goes
# through, every verdict the probe hands the stage (cg:verdict), and the JSON
# of every fetch() the probe makes — so a test can prove the page never showed
# a verdict it later replaced.
RECORDER = r"""
(() => {
  const t0 = performance.now();
  const rec = { timeline: [], verdicts: [], responses: [] };
  window.__cgTest = rec;
  const snap = () => {
    const s = document.getElementById("cg-summary");
    if (!s) return;
    rec.timeline.push({
      t: Math.round(performance.now() - t0),
      text: s.textContent,
      complete: s.getAttribute("data-complete") === "1",
    });
  };
  document.addEventListener("DOMContentLoaded", () => {
    const s = document.getElementById("cg-summary");
    if (!s) return;
    snap();
    new MutationObserver(snap).observe(s, { childList: true, subtree: true, characterData: true, attributes: true });
  });
  document.addEventListener("cg:verdict", (e) => rec.verdicts.push({
    t: Math.round(performance.now() - t0), score: e.detail.score, severity: e.detail.severity,
    action: e.detail.action, codes: (e.detail.signals || []).map((s) => s.code),
  }));
  const realFetch = window.fetch;
  window.fetch = function (url, opts) {
    return realFetch.apply(this, arguments).then((r) => {
      r.clone().json().then((body) => rec.responses.push({
        url: String(url), method: (opts && opts.method) || "GET", status: r.status, body,
      })).catch(() => {});
      return r;
    });
  };
})();
"""

FINISHED = """(() => {
  const s = document.getElementById("cg-summary");
  return !!s && (s.getAttribute("data-complete") === "1" || /unavailable/.test(s.textContent));
})()"""

SNAPSHOT = """JSON.stringify((() => {
  const s = document.getElementById("cg-summary");
  const box = document.getElementById("cg-findings");
  const shown = (e) => getComputedStyle(e).display !== "none";
  const css = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  const act = s.querySelector(".seg.act");
  return {
    rec: window.__cgTest,
    complete: s.getAttribute("data-complete") === "1",
    summary: s.textContent,
    segs: [...s.querySelectorAll(".seg")].map((e) => ({ cls: e.className, text: e.textContent })),
    actColor: act ? getComputedStyle(act).color : null,
    findingsShown: shown(box),
    rows: [...box.children].map((e) => ({
      tag: e.tagName, cls: e.className, text: (e.querySelector(".lbl") || e).textContent,
      target: (e.querySelector(".tag") || {}).textContent, state: e.getAttribute("data-state"), shown: shown(e),
    })),
    note: document.getElementById("cg-findings-note").textContent,
    tiers: Object.fromEntries(["tier-usual", "tier-gov", "tier-fin"].map((id) => {
      const e = document.getElementById(id);
      return [id, { text: e.textContent, color: getComputedStyle(e).color }];
    })),
    palette: { good: css("--good"), warn: css("--warn"), bad: css("--bad"), acc: css("--acc") },
  };
})())"""


def rgb(hex_colour):
    h = hex_colour.lstrip("#")
    return "rgb({}, {}, {})".format(*(int(h[i:i + 2], 16) for i in (0, 2, 4)))


FULL_CHROME = chrome.FULL_BINARY


def launch(flags=(), full=False, prefs=None):
    """A Browser, or raise SkipTest when no Chrome is available. `full` runs
    the full Chrome for Testing instead of the headless shell; `prefs` seeds its profile (cdp.Browser)."""
    if full:
        if not os.path.exists(FULL_CHROME):
            raise unittest.SkipTest("no full Chrome: run tests/browser/chrome.py --fetch")
        # Its extra shared libraries are the headless shell's.
        env = dict(os.environ, LD_LIBRARY_PATH=":".join(chrome._lib_dirs()))
        return cdp.Browser(FULL_CHROME, flags=flags, env=env, prefs=prefs)
    binary, env = chrome.chrome()
    if binary is None:
        raise unittest.SkipTest(env)
    return cdp.Browser(binary, flags=flags, env=env, prefs=prefs)


def run_homepage(browser, url, settle=1.5, **page_opts):
    """Load the homepage, wait for its final verdict, give any late answer
    `settle` seconds to (wrongly) repaint it, and return the snapshot."""
    page = browser.page(init_script=RECORDER, **page_opts)
    try:
        page.goto(url)
        page.wait_for(FINISHED)
        time.sleep(settle)
        state = json.loads(page.evaluate(SNAPSHOT))
        state["page"] = page
        return state
    except Exception:
        page.close()
        raise


class HomepageAssertions:
    """Assertions over a run_homepage() snapshot, shared by stub and live tests."""

    def verdict(self, state):
        act = [s for s in state["segs"] if " act " in f" {s['cls']} "]
        self.assertEqual(len(act), 1, state["summary"])
        severity = act[0]["cls"].split()[-1]
        return act[0]["text"], severity

    def segment(self, state, starts_with):
        for seg in state["segs"]:
            if seg["text"].startswith(starts_with):
                return seg["text"], seg["cls"].split()[-1]
        self.fail(f"no summary segment starting {starts_with!r}: {state['summary']}")

    def visible_findings(self, state):
        return [r for r in state["rows"] if r["shown"] and "sig" in r["cls"].split()]

    def assert_painted_once(self, state):
        """Before the verdict the summary only says it is analysing; after it,
        nothing changes, and the stage receives exactly one verdict."""
        timeline = state["rec"]["timeline"]
        first = next(i for i, e in enumerate(timeline) if e["complete"])
        for entry in timeline[:first]:
            self.assertTrue(entry["text"].startswith("analysing your connection"), entry)
        finals = {e["text"] for e in timeline[first:]}
        self.assertEqual(len(finals), 1, f"verdict repainted: {finals}")
        verdicts = state["rec"]["verdicts"]
        self.assertEqual(len(verdicts), 1, f"stage got {verdicts}")
        return verdicts[0]["severity"]

    def assert_severity_colour(self, state, severity, expected):
        """The stage's verdict and the summary's action word share one severity
        and its palette colour."""
        self.assertEqual(severity, expected)
        self.assertEqual(state["actColor"], rgb(state["palette"]["good" if expected == "ok" else expected]))
