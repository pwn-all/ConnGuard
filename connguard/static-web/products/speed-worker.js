// Five of lds-capture's workloads (src/core/bench: same name, version and work)
// for device_ref.rs, run under a phone User-Agent only. Two runs each, the
// faster counts: with so little warm-up a run can only read slow, and only
// "faster than any phone" is judged. No workload starts after BUDGET_MS, and
// each result leaves at once: the page ends this worker after half a second.
var BUDGET_MS = 350;
self.onmessage = async function () {
  var t0 = performance.now(), out = {};
  async function time(name, prepare) {
    if (performance.now() - t0 > BUDGET_MS) return;
    var run = prepare(), best = Infinity;
    for (var i = 0; i < 2; i++) {
      var t = performance.now();
      await run();
      best = Math.min(best, performance.now() - t);
    }
    out[name] = Math.round(best * 10) / 10;
    self.postMessage({ speed: out, more: true });
  }
  function xorshift(x) { x ^= x << 13; x ^= x >>> 17; return x ^ (x << 5); }
  try {
    await time("runtime.js_objects@1", function () {
      return function () {
        var f = (function (k) { return function (o) { return o.v * k + o.tag.length; }; })(3), s = 0;
        for (var b = 0; b < 2000000; b += 10000) {
          var head = null;
          for (var i = b; i < b + 10000; i++) head = { id: i, v: i & 255, tag: "k" + (i & 15), next: head };
          for (var o = head; o; o = o.next) s += f(o);
        }
        return s;
      };
    });
    await time("runtime.async@1", function () {
      async function step(i) { return i; }
      return async function () {
        var s = 0;
        for (var i = 0; i < 1000000; i++) s += await step(i);
        return s;
      };
    });
    await time("cpu.sort@1", function () {
      var src = new Uint32Array(200000), work = new Uint32Array(200000), x = 0x2545f491;
      for (var i = 0; i < src.length; i++) src[i] = (x = xorshift(x)) >>> 0;
      return function () { for (var r = 0; r < 6; r++) { work.set(src); work.sort(); } };
    });
    await time("cpu.typed_array@1", function () {
      var n = 1 << 22, src = new Float32Array(n), dst = new Float32Array(n);
      for (var i = 0; i < n; i++) src[i] = i & 255;
      return function () {
        var s = 0;
        for (var p = 0; p < 4; p++) {
          for (var i = 0; i < n; i++) dst[i] = src[i] * 2 + 1;
          for (var j = 0; j < n; j++) s += dst[j];
        }
        return s;
      };
    });
    await time("cpu.memory_random@1", function () {
      var n = 1 << 24, a = new Int32Array(n);
      for (var i = 0; i < n; i++) a[i] = (i * 31) & 1023;
      return function () {
        var x = 0x1234567, s = 0;
        for (var i = 0; i < 3000000; i++) {
          x ^= x << 13; x ^= x >>> 17; x ^= x << 5;
          s += a[x & (n - 1)];
        }
        return s;
      };
    });
  } catch (e) {} // out of memory: what was timed so far counts
  self.postMessage({ speed: out });
};
