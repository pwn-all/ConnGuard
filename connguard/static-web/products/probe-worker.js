// navigator as a worker sees it, dedicated or shared, for probeContexts() in
// botguard-probe.js. Page-level overrides of navigator rarely reach workers.
// The same six MediaSource types as mediaCodecs() there, in the same order. Bit
// 4 (audio/ogg;codecs="opus") is 0 in every Chromium, because Ogg is not an MSE
// byte stream (CfT 155: 110101, Chromium 158: 010001). It is kept only so the
// v21 runtime bucket does not churn. No rule may read it.
var CODEC_TYPES = ['video/mp4;codecs="avc1.42E01E"', 'video/webm;codecs="vp9"',
  'video/mp4;codecs="hev1.1.6.L93.B0"', 'audio/mp4;codecs="mp4a.40.2"',
  'audio/ogg;codecs="opus"', 'video/mp4;codecs="av01.0.05M.08"'];
self.onmessage = function () { answer(self); };
self.onconnect = function (e) {
  var port = e.ports[0];
  port.onmessage = function () { answer(port); };
};
// The GPU as a script in the page cannot rewrite it. Chromium only: Firefox
// logs a deprecation for the extension.
function renderer(ua) {
  if (!/Chrome\//.test(ua)) return "";
  try {
    var gl = new OffscreenCanvas(1, 1).getContext("webgl");
    var ext = gl && gl.getExtension("WEBGL_debug_renderer_info");
    return ext ? String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || "") : "";
  } catch (e) { return ""; }
}
function answer(port) {
  var n = self.navigator || {}, tz = "", tsErr = "(no error)", codecs = "";
  try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ""; } catch (e) {}
  // The engine's own error for an invalid receiver; the page compares its own.
  try { Function.prototype.toString.call(null); } catch (e) { tsErr = String((e && e.message) || e).slice(0, 160); }
  for (var i = 0; i < CODEC_TYPES.length; i++) {
    var ok = 0;
    try { ok = (self.MediaSource && MediaSource.isTypeSupported(CODEC_TYPES[i])) ? 1 : 0; } catch (e) {}
    codecs += ok;
  }
  // Infinity - Infinity as a float32: x86 sets the NaN's sign bit (top byte
  // 255), ARM does not (127).
  var nan = new Float32Array([Infinity]);
  nan[0] = nan[0] - nan[0];
  var view = {
    nan_byte: new Uint8Array(nan.buffer)[3],
    ua: n.userAgent || "",
    platform: n.platform || "",
    languages: Array.prototype.slice.call(n.languages || []),
    hardware_concurrency: n.hardwareConcurrency || 0,
    timezone: tz,
    to_string_error: tsErr,
    codecs: codecs,
  };
  // The GPU last, and never of a shared worker: a slow driver must not cost
  // the page the rest.
  view.more = port === self;
  port.postMessage(view);
  if (!view.more) return;
  delete view.more;
  view.webgl_renderer = renderer(view.ua);
  port.postMessage(view);
}
