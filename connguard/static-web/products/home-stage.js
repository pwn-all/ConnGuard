/* home-stage.js — the homepage stage: the flag of the country the visitor's IP
 * resolves to and the device their browser claims, drawn in ASCII and shot at
 * by every detection the server reports.
 *
 * botguard-probe.js does all collection and scoring and dispatches
 *   cg:stage       { step }                 while it scans
 *   cg:verdict     { score, severity, action, warnAt, badAt, signals[], server, client }
 *   cg:unavailable {}
 * This file only draws; it never computes a score. Past the reveal line
 * (risk > 80%) a dossier opens below the stage, and short matrix-glitch bursts
 * let the real device and the probable home country (timezone, languages, DNS
 * resolver, WebRTC, hardware) show through the intact parts for a second; the
 * damage the shots left stays, burning, through every burst. `?reveal`
 * previews that at any score.
 *
 * A direct connection keeps the flag and the device side by side. When the
 * verdict names a hop between them (a VPN, a proxy, a relay), the scene
 * becomes a chain: flag (the exit), the hop's server, the device, joined by
 * links the traffic runs along, and the evidence about the hop hits the
 * server.
 */
(function () {
  "use strict";

  var $ = function (id) { return document.getElementById(id); };
  var cvs = $("cg-scene");
  if (!cvs || !cvs.getContext) return;
  var ctx = cvs.getContext("2d");
  var RM = !!(window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches);
  var REVEAL_AT = 80, ANON_REVEAL_AT = 70;
  var FORCE_REVEAL = /[?&]reveal\b/.test(location.search) || /reveal/.test(location.hash);
  var FONT = '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';

  /* ---------- helpers ---------- */
  var clamp = function (v, a, b) { return v < a ? a : v > b ? b : v; };
  function safe(f) { try { var v = f(); return (v == null || v === "") ? null : v; } catch (e) { return null; } }
  function mulberry32(a) { return function () { a |= 0; a = a + 0x6D2B79F5 | 0; var t = Math.imul(a ^ a >>> 15, 1 | a); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; }; }
  function hash(i) { var x = Math.imul((i | 0) ^ 0x9e3779b9, 0x85ebca6b); x ^= x >>> 13; x = Math.imul(x, 0xc2b2ae35); x ^= x >>> 16; return (x >>> 0) / 4294967296; }
  function hexRGB(h) { return [parseInt(h.slice(1, 3), 16), parseInt(h.slice(3, 5), 16), parseInt(h.slice(5, 7), 16)]; }

  var C = {};
  function readTokens() {
    var rs = getComputedStyle(document.documentElement);
    var tok = function (n, f) { var v = (rs.getPropertyValue(n) || "").trim(); return /^#[0-9a-f]{6}$/i.test(v) ? v : f; };
    C = {
      stage: tok("--stage", "#141a24"), ink: tok("--ink", "#e1e6ee"), dim: tok("--dim", "#7c869a"),
      line: tok("--line", "#283246"), wind: tok("--wind", "#34405a"), pole: tok("--pole", "#9ea7b8"),
      red: tok("--red", "#ff3d3d"), amber: tok("--amber", "#ffb24a"), phos: tok("--phos", "#8fe6cf"),
      phosDim: tok("--phos-dim", "#3d786b"), ash: tok("--ash", "#4b5466"), flagWhite: tok("--flag-white", "#f1f3f6"),
      good: tok("--good", "#5fd99a"), warn: tok("--warn", "#ffb24a"), bad: tok("--bad", "#ff3d3d")
    };
    var st = hexRGB(C.stage);
    C.light = 0.3 * st[0] + 0.59 * st[1] + 0.11 * st[2] > 128;
  }
  readTokens();

  /* ---------- what the browser says about itself ---------- */
  function detectOS() {
    var ua = navigator.userAgent || "";
    var plat = safe(function () { return navigator.userAgentData && navigator.userAgentData.platform; }) || navigator.platform || "";
    var touch = navigator.maxTouchPoints || 0;
    if (/iPad/.test(ua) || (/Mac/i.test(plat) && touch > 1)) return { name: "iPadOS", kind: "tablet", known: true };
    if (/iPhone|iPod/.test(ua)) return { name: "iOS", kind: "phone", known: true };
    if (/Android/i.test(ua)) return { name: "Android", kind: /Mobile/i.test(ua) ? "phone" : "tablet", known: true };
    if (/CrOS/.test(ua) || /Chrome OS/i.test(plat)) return { name: "ChromeOS", kind: "laptop", known: true };
    if (/Win/i.test(plat) || /Windows/.test(ua)) return { name: "Windows", kind: "laptop", known: true };
    if (/Mac/i.test(plat) || /Mac OS X/.test(ua)) return { name: "macOS", kind: "laptop", known: true };
    if (/Linux|X11|BSD/i.test(plat + " " + ua)) return { name: "Linux", kind: "laptop", known: true };
    return { name: "Unknown OS", kind: "laptop", known: false };
  }
  function detectBrowser() {
    var ua = navigator.userAgent || "";
    var tests = [[/Edg(?:e|A|iOS)?\/(\d+)/, "Edge"], [/OPR\/(\d+)/, "Opera"], [/YaBrowser\/(\d+)/, "Yandex"], [/SamsungBrowser\/(\d+)/, "Samsung Internet"],
      [/Vivaldi\/(\d+)/, "Vivaldi"], [/(?:Firefox|FxiOS)\/(\d+)/, "Firefox"], [/CriOS\/(\d+)/, "Chrome"], [/Chrome\/(\d+)/, "Chrome"], [/Version\/(\d+)[\d.]*.*Safari/, "Safari"]];
    for (var i = 0; i < tests.length; i++) { var m = tests[i][0].exec(ua); if (m) return tests[i][1] + " " + m[1]; }
    return null;
  }
  var OS = detectOS();
  var BROWSER = detectBrowser();
  var TZ = safe(function () { return Intl.DateTimeFormat().resolvedOptions().timeZone; });
  var LANGS = ((navigator.languages && navigator.languages.length) ? Array.prototype.slice.call(navigator.languages) : [navigator.language]).filter(Boolean);
  var SCREEN = safe(function () { return screen.width + "×" + screen.height; });

  // The browser language says where a visitor is from, not where they are, so
  // it is not scored (a Russian speaker in Dubai is a traveller). The device
  // greets them in it instead: the first listed language with a greeting.
  var HELLO = {
    en: "Hello!", ru: "Привет!", uk: "Привіт!", be: "Прывітанне!", kk: "Сәлем!", uz: "Salom!",
    az: "Salam!", hy: "Բարեւ!", ka: "გამარჯობა!", de: "Hallo!", nl: "Hallo!", af: "Hallo!",
    fr: "Bonjour !", es: "¡Hola!", ca: "Hola!", pt: "Olá!", it: "Ciao!", ro: "Salut!",
    pl: "Cześć!", cs: "Ahoj!", sk: "Ahoj!", sl: "Živjo!", hr: "Bok!", bs: "Zdravo!",
    sr: "Здраво!", bg: "Здравей!", mk: "Здраво!", hu: "Szia!", el: "Γεια σου!",
    sv: "Hej!", da: "Hej!", no: "Hei!", nb: "Hei!", nn: "Hei!", fi: "Hei!", is: "Halló!",
    et: "Tere!", lv: "Sveiki!", lt: "Labas!", ga: "Dia duit!", cy: "Helo!",
    tr: "Merhaba!", ar: "مرحبا!", fa: "سلام!", ur: "السلام علیکم!", he: "שלום!", ku: "Silav!",
    hi: "नमस्ते!", mr: "नमस्कार!", ne: "नमस्ते!", bn: "নমস্কার!", ta: "வணக்கம்!", te: "నమస్కారం!",
    kn: "ನಮಸ್ಕಾರ!", ml: "നമസ്കാരം!", gu: "નમસ્તે!", pa: "ਸਤ ਸ੍ਰੀ ਅਕਾਲ!", si: "ආයුබෝවන්!",
    zh: "你好！", ja: "こんにちは！", ko: "안녕하세요!", mn: "Сайн уу!",
    th: "สวัสดี!", vi: "Xin chào!", id: "Halo!", ms: "Helo!", tl: "Kumusta!", fil: "Kumusta!",
    km: "សួស្តី!", lo: "ສະບາຍດີ!", my: "မင်္ဂလာပါ!", sw: "Habari!", am: "ሰላም!", yo: "Bawo!",
    ha: "Sannu!", zu: "Sawubona!", xh: "Molo!"
  };
  function helloFor(tags) {
    for (var i = 0; i < tags.length; i++) {
      var tag = String(tags[i] || ""), sub = tag.split(/[-_]/)[0].toLowerCase();
      if (HELLO.hasOwnProperty(sub)) return { text: HELLO[sub], lang: tag };
    }
    return { text: HELLO.en, lang: "en" };
  }
  var helloEl = $("cg-hello");
  if (helloEl) { var hi = helloFor(LANGS); helloEl.textContent = hi.text; helloEl.lang = hi.lang; }

  var regionNames = safe(function () { return new Intl.DisplayNames(["en"], { type: "region" }); });
  function countryName(cc) {
    if (!cc || cc === "XX") return "unknown";
    return (regionNames && safe(function () { return regionNames.of(cc); })) || cc;
  }
  var IP_CC = (cvs.getAttribute("data-cc") || "").toUpperCase();
  if (!/^[A-Z]{2}$/.test(IP_CC)) IP_CC = "XX";

  /* ---------- where a browser setting points (for the reveal) ---------- */
  var TZ_CC = {};
  ("RU Moscow Kaliningrad Samara Volgograd Saratov Ulyanovsk Astrakhan Kirov Yekaterinburg Omsk Novosibirsk Barnaul Tomsk Novokuznetsk Krasnoyarsk Irkutsk Chita Yakutsk Khandyga Vladivostok Ust-Nera Sakhalin Magadan Srednekolymsk Kamchatka Anadyr" +
   "|UA Kiev Kyiv Uzhgorod Zaporozhye|BY Minsk|KZ Almaty Astana Qostanay Aqtobe Aqtau Atyrau Oral Qyzylorda|UZ Tashkent Samarkand|KG Bishkek|TJ Dushanbe|TM Ashgabat" +
   "|AZ Baku|AM Yerevan|GE Tbilisi|MD Chisinau|DE Berlin Busingen|FR Paris|IT Rome|ES Madrid Ceuta Canary|PT Lisbon Madeira Azores|NL Amsterdam|BE Brussels|LU Luxembourg" +
   "|CH Zurich|AT Vienna|PL Warsaw|CZ Prague|SK Bratislava|HU Budapest|RO Bucharest|BG Sofia|GR Athens|IE Dublin|GB London Belfast|SE Stockholm|NO Oslo|DK Copenhagen" +
   "|FI Helsinki|IS Reykjavik|EE Tallinn|LV Riga|LT Vilnius|RS Belgrade|HR Zagreb|SI Ljubljana|BA Sarajevo|ME Podgorica|MK Skopje|AL Tirane|MT Malta|CY Nicosia Famagusta" +
   "|TR Istanbul|MC Monaco|US New_York Chicago Denver Los_Angeles Phoenix Anchorage Detroit Boise Juneau Sitka Yakutat Nome Adak Metlakatla Menominee Honolulu" +
   "|CA Toronto Vancouver Edmonton Winnipeg Halifax St_Johns Regina Montreal Moncton Whitehorse Yellowknife Iqaluit Glace_Bay Goose_Bay" +
   "|MX Mexico_City Monterrey Tijuana Cancun Merida Chihuahua Hermosillo Mazatlan Matamoros Ojinaga Bahia_Banderas" +
   "|BR Sao_Paulo Manaus Fortaleza Recife Bahia Belem Cuiaba Campo_Grande Porto_Velho Boa_Vista Rio_Branco Maceio Araguaina Santarem Noronha Eirunepe" +
   "|AR Buenos_Aires Cordoba Mendoza Salta Jujuy Tucuman Catamarca La_Rioja San_Juan San_Luis Rio_Gallegos Ushuaia|CL Santiago Punta_Arenas|CO Bogota|PE Lima" +
   "|VE Caracas|EC Guayaquil|BO La_Paz|UY Montevideo|PY Asuncion|CU Havana|DO Santo_Domingo|PA Panama|CR Costa_Rica|GT Guatemala" +
   "|CN Shanghai Urumqi Chongqing Harbin|HK Hong_Kong|TW Taipei|JP Tokyo|KR Seoul|MN Ulaanbaatar|IN Kolkata Calcutta|PK Karachi|BD Dhaka|LK Colombo|NP Kathmandu Katmandu" +
   "|TH Bangkok|VN Ho_Chi_Minh Saigon|ID Jakarta Makassar Jayapura Pontianak|MY Kuala_Lumpur Kuching|SG Singapore|PH Manila|AE Dubai|SA Riyadh|QA Qatar|KW Kuwait" +
   "|BH Bahrain|OM Muscat|IR Tehran|IQ Baghdad|IL Jerusalem Tel_Aviv|JO Amman|LB Beirut|SY Damascus|AF Kabul|EG Cairo|MA Casablanca|DZ Algiers|TN Tunis|NG Lagos" +
   "|KE Nairobi|ZA Johannesburg|GH Accra|ET Addis_Ababa|AU Sydney Melbourne Brisbane Perth Adelaide Hobart Darwin Canberra|NZ Auckland")
    .split("|").forEach(function (row) { var p = row.split(" "); for (var i = 1; i < p.length; i++) TZ_CC[p[i]] = p[0]; });
  function tzCountry(tz) {
    if (!tz) return null;
    if (/^(America\/(Indiana|Kentucky|North_Dakota)\/|US\/)/.test(tz)) return "US";
    return TZ_CC[tz.split("/").pop()] || null;
  }
  // Language without a region subtag → the country most of its speakers sit in.
  // Widely spread languages (en, es, ar…) stay unmapped rather than guess.
  var LANG_CC = { ru: "RU", uk: "UA", be: "BY", kk: "KZ", de: "DE", fr: "FR", it: "IT", pt: "BR", nl: "NL", pl: "PL", cs: "CZ", sk: "SK", hu: "HU",
    ro: "RO", bg: "BG", el: "GR", sv: "SE", nb: "NO", no: "NO", nn: "NO", da: "DK", fi: "FI", et: "EE", lv: "LV", lt: "LT", sr: "RS", hr: "HR", sl: "SI",
    tr: "TR", he: "IL", fa: "IR", hi: "IN", ja: "JP", ko: "KR", zh: "CN", vi: "VN", th: "TH", id: "ID", ms: "MY", ka: "GE", hy: "AM", az: "AZ", uz: "UZ" };
  function langCountry(tag) {
    var m = /^([a-z]{2,3})(?:-(?:[a-z]{4}-)?([a-z]{2}))?/i.exec(tag || "");
    if (!m) return null;
    if (m[2]) return { cc: m[2].toUpperCase(), region: true };
    var d = LANG_CC[m[1].toLowerCase()];
    return d ? { cc: d, region: false } : null;
  }

  /* ---------- flags: a tiny layer language ----------
     Layers paint in order over (u, v) ∈ [0,1]²; sizes marked "iso" are in units
     of the flag height so discs stay round. Colours are one-letter keys.
       h:COLS[:w,w,…]  horizontal bands        v:COLS[:w,…]   vertical bands
       x:C:cu:hu:hv    Nordic cross            c:C:cu:cv:arm:th  plus cross (iso)
       d:C:cu:cv:r     disc (iso)              dl:…           lower half-disc
       t:C:depth       hoist triangle          r:C:u0:v0:u1:v1  box
       s:C:u0:v0:u1:v1 star field (glyph *)    st:C:cu:cv:r[:n]  n-point star (iso)
       dia:C:cu:cv:ru:rv rhombus (iso)         sh:C:cu:cv:hw:hh  heater shield (iso)
       ck:C:C:u0:v0:u1:v1:n checkerboard       us / uk[:u0:v0:u1:v1]  drawn by code */
  var PAL = { W: "flagWhite", R: "#e2382d", B: "#2457c9", N: "#24408e", L: "#6cb4ee", G: "#2a9d55", D: "#1e6b3c", Y: "#ffcc29", K: "#4a4a50",
    O: "#ff8c2a", M: "#a8323e", T: "#00afca", S: "#ff9933", X: "#465270", Z: "#aab4cc" };
  var ASPECT = 1.6;
  var FLAG_SPECS = {
    RU: "h:WBR", UA: "h:BY", BY: "h:RG:2,1;r:W:0:0:.11:1;s:R:0:0:.11:1", KZ: "h:T;d:Y:.5:.45:.2", DE: "h:KRY", FR: "v:BWR", IT: "v:GWR",
    ES: "h:RYR:1,2,1", PT: "v:DR:2,3;d:Y:.4:.5:.2", NL: "h:RWB", BE: "v:KYR", LU: "h:RWL", AT: "h:RWR", CH: "h:R;c:W:.5:.5:.3:.09",
    PL: "h:WR", CZ: "h:WR;t:B:.5", SK: "h:WBR;sh:W:.3:.5:.2:.3;sh:R:.3:.5:.17:.27;c:W:.3:.45:.12:.03;c:W:.3:.4:.08:.025;dl:B:.3:.66:.1",
    HU: "h:RWG", RO: "v:BYR", BG: "h:WGR", GR: "h:BWBWBWBWB;r:B:0:0:.37:.556;r:W:0:.222:.37:.333;r:W:.155:0:.215:.556", IE: "v:GWO",
    GB: "uk", US: "us", SE: "h:B;x:Y:.375:.0625:.1", NO: "h:R;x:W:.36:.09:.125;x:N:.36:.045:.0625", DK: "h:R;x:W:.378:.054:.071",
    FI: "h:W;x:N:.36:.083:.136", IS: "h:B;x:W:.36:.09:.14;x:R:.36:.045:.07", EE: "h:BKW", LV: "h:MWM:2,1,2", LT: "h:YGR", MD: "v:BYR",
    GE: "h:W;c:R:.5:.5:2:.1;c:R:.2:.22:.08:.025;c:R:.8:.22:.08:.025;c:R:.2:.78:.08:.025;c:R:.8:.78:.08:.025", AM: "h:RBO",
    AZ: "h:LRG;d:W:.47:.5:.13;d:R:.5:.5:.11;st:W:.58:.5:.06:8", TR: "h:R;d:W:.38:.5:.25;d:R:.43:.5:.2;st:W:.6:.5:.1",
    IL: "h:W;r:B:0:.1:1:.22;r:B:0:.78:1:.9;st:B:.5:.5:.17:6", CA: "v:RWR:1,2,1;st:R:.5:.5:.24", MX: "v:GWR;d:O:.5:.5:.1",
    BR: "h:G;dia:Y:.5:.5:.65:.4;d:N:.5:.5:.2", AR: "h:LWL;d:Y:.5:.5:.08", CL: "h:WR;r:N:0:0:.33:.5;st:W:.167:.25:.12",
    CO: "h:YBR:2,1,1", PE: "v:RWR", VE: "h:YBR", UY: "h:WLWLWLWLW;r:W:0:0:.35:.556;d:Y:.17:.28:.12", EC: "h:YBR:2,1,1",
    JP: "h:W;d:R:.5:.5:.3", KR: "h:W;d:R:.5:.5:.25;dl:B:.5:.5:.25", CN: "h:R;st:Y:.17:.25:.15;st:Y:.33:.1:.05;st:Y:.4:.2:.05;st:Y:.4:.35:.05;st:Y:.33:.45:.05",
    TW: "h:R;r:N:0:0:.5:.5;d:W:.25:.25:.12", HK: "h:R;st:W:.5:.5:.28", IN: "h:SWG;d:N:.5:.5:.12;d:W:.5:.5:.08", ID: "h:RW", MC: "h:RW",
    SG: "h:RW;d:W:.18:.25:.14;d:R:.22:.25:.12", MY: "h:RWRWRWRWRWRWRW;r:N:0:0:.5:.571;d:Y:.2:.29:.18;d:N:.24:.29:.15;st:Y:.37:.29:.08",
    TH: "h:RWBWR:1,1,2,1,1", VN: "h:R;st:Y:.5:.5:.33", PH: "h:BR;t:W:.43;st:Y:.15:.5:.08",
    AU: "h:N;uk:0:0:.5:.5;st:W:.25:.75:.12:7;st:W:.75:.25:.05:7;st:W:.65:.5:.05:7;st:W:.84:.43:.05:7;st:W:.75:.85:.05:7",
    NZ: "h:N;uk:0:0:.5:.5;st:R:.75:.22:.06;st:R:.66:.48:.06;st:R:.85:.44:.06;st:R:.75:.82:.07",
    ZA: "h:RB;r:W:0:.36:1:.64;r:G:0:.42:1:.58;t:Y:.45;t:K:.38", NG: "v:GWG", EG: "h:RWK;d:Y:.5:.5:.08", MA: "h:R;st:G:.5:.5:.28",
    DZ: "v:GW;d:R:.5:.5:.24;d:W:.55:.5:.2;st:R:.6:.5:.09", TN: "h:R;d:W:.5:.5:.27;d:R:.52:.5:.18;d:W:.56:.5:.15;st:R:.56:.5:.08",
    KE: "h:KRG;r:W:0:.31:1:.36;r:W:0:.64:1:.69", AE: "h:GWK;r:R:0:0:.25:1", SA: "h:D;r:W:.3:.62:.7:.66", IR: "h:GWR;d:R:.5:.5:.08",
    IQ: "h:RWK", PK: "v:WD:1,3;d:W:.63:.5:.25;d:D:.67:.45:.21;st:W:.72:.38:.07", BD: "h:D;d:R:.45:.5:.3", RS: "h:RBW",
    HR: "h:RWB;ck:R:W:.42:.28:.58:.62:5", SI: "h:WBR;sh:B:.27:.32:.1:.13", ME: "h:Y;r:R:.03:.05:.97:.95", MK: "h:R;d:Y:.5:.5:.15",
    AL: "h:R;st:K:.5:.5:.25", CY: "h:W;d:O:.5:.45:.16", MT: "v:WR", UZ: "h:LRWRG:10,1,8,1,10", KG: "h:R;d:Y:.5:.5:.25;d:R:.5:.5:.13",
    TJ: "h:RWG:2,3,2", TM: "h:D;r:M:.15:0:.3:1", MN: "v:RBR;r:Y:.13:.3:.2:.75", AF: "v:KRG", LB: "h:RWR:1,2,1;st:G:.5:.5:.2",
    SY: "h:RWK;st:G:.38:.5:.08;st:G:.62:.5:.08", QA: "v:WM:1,3", KW: "h:GWR;t:K:.25", BH: "v:WR:1,3", OM: "h:WRG;r:R:0:0:.25:1",
    CU: "h:BWBWB;t:R:.45;st:W:.15:.5:.1", JO: "h:KWG;t:R:.45;st:W:.15:.5:.05", GH: "h:RYG;st:K:.5:.5:.12", ET: "h:GYR;d:B:.5:.5:.18;st:Y:.5:.5:.13"
  };
  // 3×5 block glyphs (rows as octal digits) for flags not drawn: the ISO code.
  var GLYPH = { A: "75755", B: "65656", C: "74447", D: "65556", E: "74647", F: "74644", G: "74557", H: "55755", I: "72227", J: "11157",
    K: "55655", L: "44447", M: "57755", N: "65555", O: "75557", P: "75744", Q: "75571", R: "65655", S: "74717", T: "72222", U: "55557",
    V: "55552", W: "55775", X: "55255", Y: "55222", Z: "71247" };

  function inStar(dx, dy, r, n) {
    var a = Math.atan2(dx, -dy), d = Math.hypot(dx, dy);
    if (d > r) return false;
    var inner = n === 6 ? 0.58 : (n >= 7 ? 0.45 : 0.4), seg = Math.PI * 2 / n;
    var k = ((a % seg) + seg) % seg / seg; // 0 at a point, 0.5 between points
    var t = Math.abs(k - 0.5) * 2; // 1 at a point, 0 at the notch
    return d <= r * (inner + (1 - inner) * t * t);
  }
  function ukAt(u, v) {
    var a = u * 1.6, cx = Math.abs(a - 0.8), cy = Math.abs(v - 0.5);
    var d1 = Math.abs(1.6 * v - a) / 1.887, d2 = Math.abs(1.6 * (1 - v) - a) / 1.887;
    if (cx < 0.06 || cy < 0.1) return "R";
    if (cx < 0.11 || cy < 0.17) return "W";
    if (d1 < 0.035 || d2 < 0.035) return "R";
    if (d1 < 0.075 || d2 < 0.075) return "W";
    return "N";
  }
  function layerAt(L, u, v, x, y) {
    var k = L[0], col = L[1], n = function (i) { return parseFloat(L[i]); };
    var dx, dy;
    switch (k) {
      case "h": case "v": {
        var cols = col, w = L[2] ? L[2].split(",").map(Number) : null, tot = 0, i, p = k === "h" ? v : u;
        for (i = 0; i < cols.length; i++) tot += w ? w[i] : 1;
        var acc = 0;
        for (i = 0; i < cols.length; i++) { acc += (w ? w[i] : 1) / tot; if (p <= acc + 1e-9) return cols[i]; }
        return cols[cols.length - 1];
      }
      case "x": return (Math.abs(u - n(2)) <= n(3) || Math.abs(v - 0.5) <= n(4)) ? col : null;
      case "c": dx = Math.abs(u - n(2)) * ASPECT; dy = Math.abs(v - n(3));
        return ((dx <= n(5) && dy <= n(4)) || (dy <= n(5) && dx <= n(4))) ? col : null;
      case "d": case "dl": dx = (u - n(2)) * ASPECT; dy = v - n(3);
        return (dx * dx + dy * dy <= n(4) * n(4) && (k === "d" || dy > 0)) ? col : null;
      case "t": return u <= n(2) * (1 - Math.abs(v - 0.5) * 2) ? col : null;
      case "r": return (u >= n(2) && v >= n(3) && u <= n(4) && v <= n(5)) ? col : null;
      case "s": if (u < n(2) || v < n(3) || u > n(4) || v > n(5)) return null;
        return ((y % 2 === 0) ? x % 4 === 1 : x % 4 === 3) ? { c: col, ch: "*" } : null;
      case "st": return inStar((u - n(2)) * ASPECT, v - n(3), n(4), L[5] ? n(5) : 5) ? col : null;
      case "dia": dx = Math.abs(u - n(2)) * ASPECT; dy = Math.abs(v - n(3));
        return dx / n(4) + dy / n(5) <= 1 ? col : null;
      case "sh": { dx = Math.abs(u - n(2)) * ASPECT; dy = v - n(3); var hw = n(4), hh = n(5), knee = hh - hw;
        if (dx > hw || dy < -hh || dy > hh) return null;
        return (dy <= knee || dx * dx + (dy - knee) * (dy - knee) <= hw * hw) ? col : null; }
      case "ck": if (u < n(3) || v < n(4) || u > n(5) || v > n(6)) return null;
        var cn = n(7), cu = Math.floor((u - n(3)) / (n(5) - n(3)) * cn), cvv = Math.floor((v - n(4)) / (n(6) - n(4)) * cn);
        return (cu + cvv) % 2 === 0 ? col : L[2];
      case "us":
        if (u < 0.42 && v < 7 / 13) return ((y % 2 === 0) ? x % 4 === 1 : x % 4 === 3) ? { c: "W", ch: "*" } : "N";
        return Math.floor(v * 13 - 1e-9) % 2 === 0 ? "R" : "W";
      case "uk": {
        var u0 = L.length > 1 ? n(1) : 0, v0 = L.length > 1 ? n(2) : 0, u1 = L.length > 1 ? n(3) : 1, v1 = L.length > 1 ? n(4) : 1;
        if (u < u0 || v < v0 || u > u1 || v > v1) return null;
        return ukAt((u - u0) / (u1 - u0), (v - v0) / (v1 - v0));
      }
    }
    return null;
  }
  var specCache = {};
  function parseSpec(cc) {
    if (specCache[cc] !== undefined) return specCache[cc];
    var s = FLAG_SPECS[cc];
    return (specCache[cc] = s ? s.split(";").map(function (l) { return l.split(":"); }) : null);
  }
  // Paint one flag into a fw×fh cell grid: palette indices, optional glyphs, palette.
  function flagGrid(cc, fw, fh) {
    var pal = [], idx = {};
    var pi = function (key) {
      var hex = PAL[key] === "flagWhite" ? C.flagWhite : (PAL[key] || PAL.K);
      if (!(hex in idx)) { idx[hex] = pal.length; pal.push(hex); }
      return idx[hex];
    };
    var B = new Uint8Array(fw * fh), G = new Array(fw * fh).fill(null), x, y, i;
    var layers = parseSpec(cc);
    if (!layers) {
      // Unknown flag: the ISO code in block letters on a neutral field.
      var code = /^[A-Z]{2}$/.test(cc) && cc !== "XX" ? cc : "??";
      var ru = Math.max(1, Math.floor(fh * 0.6 / 5)), cu = Math.max(1, Math.round(ru * ch / cw));
      while (cu > 1 && 7 * cu > fw * 0.8) { cu--; }
      var x0 = Math.floor((fw - 7 * cu) / 2), y0 = Math.floor((fh - 5 * ru) / 2);
      for (y = 0; y < fh; y++) for (x = 0; x < fw; x++) {
        i = y * fw + x; B[i] = pi("X");
        var gx = Math.floor((x - x0) / cu), gy = Math.floor((y - y0) / ru);
        if (x < x0 || y < y0 || gy > 4 || gx > 6 || gx === 3) continue;
        var letter = code[gx < 3 ? 0 : 1], bits = GLYPH[letter];
        var col = gx < 3 ? gx : gx - 4;
        if (bits ? (parseInt(bits[gy], 8) >> (2 - col)) & 1 : (gy + col) % 2) { B[i] = pi("Z"); G[i] = "#"; }
      }
      return { B: B, G: G, pal: pal, rgb: pal.map(hexRGB) };
    }
    for (y = 0; y < fh; y++) for (x = 0; x < fw; x++) {
      var u = fw > 1 ? x / (fw - 1) : 0, v = fh > 1 ? y / (fh - 1) : 0, c = "K", g = null;
      for (var l = 0; l < layers.length; l++) {
        var r = layerAt(layers[l], u, v, x, y);
        if (r == null) continue;
        if (typeof r === "string") { c = r; g = null; } else { c = r.c; g = r.ch; }
      }
      i = y * fw + x; B[i] = pi(c); G[i] = g;
    }
    return { B: B, G: G, pal: pal, rgb: pal.map(hexRGB) };
  }

  /* ---------- ASCII devices ---------- */
  function makeArt(W) {
    var rowsA = [];
    return {
      R: function (pad, parts) {
        var c = new Array(W).fill(" "), r = new Array(W).fill(" "), x = pad;
        parts.forEach(function (p) { for (var k = 0; k < p[0].length; k++) { if (x >= 0 && x < W) { c[x] = p[0][k]; r[x] = p[1]; } x++; } });
        rowsA.push([c, r]);
      },
      done: function () { var chs = [], ros = []; rowsA.forEach(function (row) { chs.push.apply(chs, row[0]); ros.push.apply(ros, row[1]); }); return { w: W, h: rowsA.length, ch: chs, ro: ros, cursor: -1 }; }
    };
  }
  function text(art, x, y, s) { for (var k = 0; k < s.length; k++) { if (x + k >= art.w || x + k < 0) continue; var i = y * art.w + x + k; art.ch[i] = s[k]; art.ro[i] = "t"; } }
  function keys(n) { var s = ""; for (var i = 0; i < n; i++) s += (i % 3 === 2) ? " " : ":"; return s; }
  function center(s, n) { s = s.slice(0, n); var l = Math.floor((n - s.length) / 2); return " ".repeat(l) + s + " ".repeat(n - s.length - l); }

  // Screen text: what the browser claims, or (real = true) what it gave away.
  function screenText(real) {
    if (real && dossierNow) return { title: dossierNow.devTitle, lines: dossierNow.devLines, prompt: "> whoami_" };
    return { title: OS.name, lines: [BROWSER, SCREEN, TZ].filter(Boolean), prompt: "> _" };
  }
  function laptopArt(W, Hs, real) {
    var L = W - 8, IW = L - 6, A = makeArt(W), i;
    A.R(4, [["." + "-".repeat(L - 2) + ".", "f"]]);
    A.R(4, [["| .", "f"], ["-".repeat(IW), "f"], [". |", "f"]]);
    for (i = 0; i < Hs; i++) A.R(4, [["| |", "f"], [" ".repeat(IW), "g"], ["| |", "f"]]);
    A.R(4, [["| '", "f"], ["-".repeat(IW), "f"], ["' |", "f"]]);
    A.R(4, [["'" + "-".repeat(L - 2) + "'", "f"]]);
    A.R(3, [["/", "f"], ["=".repeat(L), "k"], ["\\", "f"]]);
    A.R(2, [["/ ", "f"], [keys(L), "k"], [" \\", "f"]]);
    var tp = clamp(Math.round(L / 3), 6, 16), sl = Math.floor((L + 4 - tp) / 2), sr = L + 4 - tp - sl;
    A.R(1, [["/", "f"], [" ".repeat(sl), "k"], ["[" + "_".repeat(tp - 2) + "]", "k"], [" ".repeat(sr), "k"], ["\\", "f"]]);
    A.R(0, [["/" + "_".repeat(L + 6) + "\\", "f"]]);
    var art = A.done(), sx = 8, sy = 2, tw = IW - 2, st = screenText(real);
    var up = st.title.toUpperCase(), spaced = up.split("").join(" ");
    var lines = [spaced.length <= tw ? spaced : up];
    if (Hs - 1 >= st.lines.length + 2) lines.push("");
    st.lines.forEach(function (r) { if (lines.length < Hs - 1) lines.push(r); });
    lines.forEach(function (s, k) { text(art, sx, sy + k, s.slice(0, tw)); });
    text(art, sx, sy + Hs - 1, st.prompt);
    art.cursor = (sy + Hs - 1) * art.w + sx + st.prompt.length - 1;
    return art;
  }
  function phoneArt(W, Hs, real) {
    var IW = W - 6, A = makeArt(W), i;
    A.R(0, [["." + "-".repeat(W - 2) + ".", "f"]]);
    A.R(0, [["|", "f"], [center(OS.kind === "tablet" ? "o" : "o  ===", W - 2), "f"], ["|", "f"]]);
    A.R(0, [["| .", "f"], ["-".repeat(IW), "f"], [". |", "f"]]);
    for (i = 0; i < Hs; i++) A.R(0, [["| |", "f"], [" ".repeat(IW), "g"], ["| |", "f"]]);
    A.R(0, [["| '", "f"], ["-".repeat(IW), "f"], ["' |", "f"]]);
    A.R(0, [["|", "f"], [center(OS.name === "Android" ? "<   O   #" : "( )", W - 2), "f"], ["|", "f"]]);
    A.R(0, [["'" + "-".repeat(W - 2) + "'", "f"]]);
    var art = A.done(), sx = 3, sy = 3, tw = IW, st = screenText(real);
    var d = new Date(), hhmm = String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0");
    text(art, sx + tw - hhmm.length - 1, sy, hhmm);
    var putC = function (y, s) { s = s.slice(0, tw - 2); text(art, sx + Math.floor((tw - s.length) / 2), y, s); };
    var lines = [st.title.toUpperCase()].concat(st.lines).slice(0, Math.max(1, Hs - 3));
    var top = sy + Math.max(1, Math.floor((Hs - lines.length) / 2) - 1);
    lines.forEach(function (s, k) { putC(top + k, s); });
    putC(sy + Hs - 1, "_");
    art.cursor = (sy + Hs - 1) * art.w + sx + Math.floor((tw - 1) / 2);
    return art;
  }
  // The hop: a rack with its kind on the front panel and a blinking LED per
  // unit. 2·units + 3 rows.
  function serverArt(W, units, kind) {
    var IW = W - 2, A = makeArt(W), vents = Math.max(1, IW - 7);
    A.R(0, [["." + "-".repeat(IW) + ".", "f"]]);
    A.R(0, [["|", "f"], [center(kind, IW), "t"], ["|", "f"]]);
    A.R(0, [["|", "f"], ["=".repeat(IW), "f"], ["|", "f"]]);
    for (var i = 0; i < units; i++) {
      if (i) A.R(0, [["|", "f"], ["-".repeat(IW), "k"], ["|", "f"]]);
      A.R(0, [["|", "f"], [" ", "g"], ["[]", "k"], [" ", "g"], [":".repeat(vents), "k"], [" ", "g"], ["o", "l"], [" ", "g"], ["|", "f"]]);
    }
    A.R(0, [["'" + "-".repeat(IW) + "'", "f"]]);
    return A.done();
  }
  // A roaming visit's hop: the visited network's cell tower, its antenna
  // light on top between radio waves, a lattice mast widening to the ground.
  // As tall as the rack, so it stands in the rack's place.
  function towerArt(W, units) {
    var H = 2 * units + 3, c = Math.floor(W / 2), top = Math.min(c, W - 1 - c), x, y;
    var A = { w: W, h: H, ch: new Array(W * H).fill(" "), ro: new Array(W * H).fill(" "), cursor: -1 };
    var set = function (x, y, s, r) { if (x >= 0 && x < W) { A.ch[y * W + x] = s; A.ro[y * W + x] = r; } };
    set(c, 0, "o", "l"); set(c - 2, 0, "(", "w"); set(c - 3, 0, "(", "w"); set(c + 2, 0, ")", "w"); set(c + 3, 0, ")", "w");
    for (y = 1; y < H; y++) {
      var hw = Math.round((y - 1) / Math.max(1, H - 2) * top), base = y === H - 1, brace = base || y % 2 === 0;
      if (!hw) { set(c, y, "|", "f"); continue; }
      for (x = c - hw + 1; x < c + hw; x++) set(x, y, base ? "_" : (brace ? "-" : " "), brace ? "k" : "g");
      set(c - hw, y, "/", "f"); set(c + hw, y, "\\", "f"); set(c, y, brace && !base ? "+" : "|", "f");
    }
    return A;
  }
  // The first and the last column of an art row that are part of the object.
  function leftEdge(art, y) {
    for (var x = 0; x < art.w; x++) if (art.ro[y * art.w + x] !== " ") return x;
    return 0;
  }
  function rightEdge(art, y) {
    for (var x = art.w - 1; x >= 0; x--) if (art.ro[y * art.w + x] !== " ") return x;
    return art.w - 1;
  }

  /* ---------- scene geometry ---------- */
  var W = 0, H = 0, dpr = 1, fs = 12, cw = 7, ch = 14, cols = 0, rows = 0, ox = 0, oy = 0, padTop = 0, padBot = 0;
  var hudTop = $("cg-hud-top"), hudFoot = $("cg-hud-foot");
  var bufCh = [], bufCol = [], bufBold = new Uint8Array(0), S = null;
  var flagCC = IP_CC;            // the flag currently standing
  var flagD, flagK, devD, devK, hopD, hopK;
  var hits = [];
  var dossierNow = null;         // set once the mask is off
  var glitch = null, nextGlitch = 0; // {t0, dur} while the real thing shows through
  var route = null, routeT0 = 0; // the hop the verdict names, and when it appeared
  var packets = [], nextPacket = 0, hopFlashAt = -1e9; // traffic along the chain

  function buildScene() {
    // The scene lives in the rows the header and the captions leave free.
    var avail = Math.max(12, rows - padTop - padBot - 1);
    var portrait = avail * ch > cols * cw * 1.1;
    S = (route && buildRouted(OS.kind, avail, portrait)) || buildDirect(OS.kind, avail, portrait);
    S.flag = flagGrid(flagCC, S.fw, S.fh);
    packets.length = 0;
    buildReal();
    fCache.clear();
  }
  function buildDirect(kind, avail, portrait) {
    var devW, Hs;
    if (kind === "laptop") { devW = clamp(Math.round(cols * 0.5), 26, 62); Hs = clamp(Math.round(avail * 0.18), 4, 10); }
    else if (kind === "tablet") { devW = clamp(Math.round(cols * 0.34), 20, 40); Hs = clamp(Math.round(avail * 0.32), 8, 18); }
    else { devW = clamp(Math.round(cols * 0.3), 17, 26); Hs = clamp(Math.round(avail * 0.36), 9, 18); }
    devW = Math.min(devW, cols - 2);
    // On a portrait phone the flag takes nearly the full width and the device
    // stands further right, so it covers less of it.
    var fw = clamp(Math.round(cols * (portrait ? 0.88 : 0.72)), 16, 104), fh = 5, art, overlap = 0, compH = 0;
    for (var guard = 0; guard < 300; guard++) {
      art = kind === "laptop" ? laptopArt(devW, Hs) : phoneArt(devW, Hs);
      fh = Math.max(5, Math.round(fw * cw / 1.62 / ch));
      overlap = Math.round(Math.min(fh * 0.35, art.h * 0.45));
      compH = 3 + fh + art.h - overlap;
      if (compH <= avail) break;
      if (fw > 20) fw -= 2; else if (Hs > 3) Hs -= 1; else break;
    }
    var top = padTop + Math.max(0, Math.floor((avail - compH) / 2));
    var fy0 = top + 3, dy0 = fy0 + fh - overlap;
    return {
      fw: fw, fh: fh, fy0: fy0, dy0: dy0, dev: art, devW: art.w, devH: art.h, Hs: Hs, gy: dy0 + art.h,
      fx0: clamp(Math.round(cols / 2 - fw / 2 - cols * 0.05), 2, Math.max(2, cols - fw - 1)),
      dx0: clamp(Math.round(cols / 2 - art.w / 2 + cols * (portrait ? 0.16 : 0.07)), 0, Math.max(0, cols - art.w)),
      hop: null, links: null
    };
  }
  // With a hop the scene is a chain, flag ⇄ server ⇄ device: side by side on
  // one row of the stage when it is wide enough, else stacked in a column.
  function buildRouted(kind, avail, portrait) {
    return (!portrait && routedRow(kind, avail)) || routedColumn(kind, avail);
  }
  // A link: the cells from the device's side to the flag's, `from`, its
  // place in the whole chain, and its kind: a plain "line", a "tube" with
  // walls beside each cell (a VPN's tunnel, `cipher`, or a roaming SIM's
  // tunnel home), or "radio" waves to a cell tower.
  function link(cells, type, horizontal, from, cipher) {
    var tube = type === "tube";
    return {
      path: cells, type: type, tube: tube, cipher: !!cipher, horizontal: horizontal, from: from, ch: horizontal ? "-" : "|",
      walls: tube ? cells.map(function (p) { return horizontal ? [[p[0], p[1] - 1], [p[0], p[1] + 1]] : [[p[0] - 1, p[1]], [p[0] + 1, p[1]]]; }) : null,
      wch: horizontal ? "=" : "|"
    };
  }
  function chainLinks(tun, out, horizontal) {
    return [link(tun, route.near, horizontal, 0, route.near === "tube"), link(out, route.far, horizontal, tun.length, false)];
  }
  function hopLabel(max) { return (route.label || "").slice(0, Math.max(0, max)).trim(); }
  function hopArt(W, units) { return route.roaming ? towerArt(W, units) : serverArt(W, units, route.kind); }
  // The visited country's flag, small, on the tower's mast.
  function miniFlag(art, x0, y0) {
    if (!route.roaming) return null;
    var c = Math.floor(art.w / 2), w = clamp(art.w - c - 3, 3, 6);
    return { grid: flagGrid(route.visited, w, 2), x: x0 + c + 2, y: y0 + 1, w: w, h: 2, art: art, ax: c + 2 };
  }
  // Flag on the left, the server standing between, the device on the right;
  // the links run level with the device's screen.
  function routedRow(kind, avail) {
    var devW, Hs, SW = clamp(Math.round(cols * 0.12), 14, 20);
    if (kind === "laptop") { devW = clamp(Math.round(cols * 0.32), 26, 52); Hs = clamp(Math.round(avail * 0.22), 4, 12); }
    else if (kind === "tablet") { devW = clamp(Math.round(cols * 0.22), 20, 34); Hs = clamp(Math.round(avail * 0.3), 8, 18); }
    else { devW = clamp(Math.round(cols * 0.17), 17, 24); Hs = clamp(Math.round(avail * 0.36), 9, 18); }
    var fw = Math.min(60, Math.round(cols * 0.34), cols - devW - SW - 20);
    if (fw < 16) return null;
    var art, fh, mid, units, SH, minY, compH;
    for (var guard = 0; ; guard++) {
      art = kind === "laptop" ? laptopArt(devW, Hs) : phoneArt(devW, Hs);
      fh = Math.max(5, Math.round(fw * cw / 1.62 / ch));
      mid = (kind === "laptop" ? 2 : 3) + Math.floor(Hs / 2); // the screen's middle row
      // The server stands on the ground and reaches three rows above the link.
      units = Math.max(1, Math.ceil((art.h - mid) / 2)); SH = 2 * units + 3;
      // Rows above the device's top: the pole's knob, the label over the server.
      minY = Math.min(mid - Math.floor(fh / 2) - 1, art.h - SH - 1, 0) - 1;
      compH = art.h - minY;
      if (compH <= avail) break;
      if (guard > 300) return null;
      if (fw > 24) fw -= 2; else if (Hs > 3) Hs -= 1; else return null;
    }
    var dy0 = padTop + Math.max(0, Math.floor((avail - compH) / 2)) - minY, gy = dy0 + art.h, yl = dy0 + mid;
    var edge = leftEdge(art, mid), body = 1 + fw + SW + art.w - edge, margin = Math.max(2, Math.round(cols * 0.03));
    var L = clamp(Math.floor((cols - 2 * margin - body) / 2), 6, 26);
    var x0 = Math.max(1, Math.floor((cols - body - 2 * L) / 2));
    var fx0 = x0 + 1, sx0 = fx0 + fw + L, dx0 = sx0 + SW + L - edge, sy0 = gy - SH, x;
    // A tower narrows upwards: the links meet it where it is at their row.
    var hart = hopArt(SW, units), hl = leftEdge(hart, yl - sy0), hr = rightEdge(hart, yl - sy0);
    var tun = [], out = [];
    for (x = dx0 + edge - 1; x > sx0 + hr; x--) tun.push([x, yl]);
    for (x = sx0 + hl - 1; x >= fx0 + fw; x--) out.push([x, yl]);
    var label = hopLabel(SW + 8), note = route.farLabel || "";
    return {
      fw: fw, fh: fh, fy0: yl - Math.floor(fh / 2), dy0: dy0, dev: art, devW: art.w, devH: art.h, Hs: Hs, gy: gy,
      fx0: fx0, dx0: dx0,
      hop: { art: hart, x0: sx0, y0: sy0, label: label, lx: sx0 + Math.floor((SW - label.length) / 2), ly: sy0 - 1, mini: miniFlag(hart, sx0, sy0) },
      links: chainLinks(tun, out, true), linkLen: tun.length + out.length,
      // What the far link is, over its middle.
      note: note && note.length + 2 <= out.length ? { text: note, x: fx0 + fw + Math.floor((out.length - note.length) / 2), y: yl - 2 } : null
    };
  }
  // Flag on top, the server under it, the device at the bottom, joined by
  // vertical links through the middle of the flag.
  function routedColumn(kind, avail) {
    var devW, Hs, SW = clamp(Math.round(cols * 0.3), 14, 20), fw = clamp(Math.round(cols * 0.8), 16, 104), L = 4, units = 2;
    if (kind === "laptop") { devW = clamp(Math.round(cols * 0.6), 26, 62); Hs = clamp(Math.round(avail * 0.14), 4, 10); }
    else if (kind === "tablet") { devW = clamp(Math.round(cols * 0.4), 20, 40); Hs = clamp(Math.round(avail * 0.24), 8, 18); }
    else { devW = clamp(Math.round(cols * 0.36), 17, 26); Hs = clamp(Math.round(avail * 0.26), 9, 18); }
    devW = Math.min(devW, cols - 2); SW = Math.min(SW, cols - 2);
    var art, fh, SH, compH;
    for (var guard = 0; guard < 300; guard++) {
      art = kind === "laptop" ? laptopArt(devW, Hs) : phoneArt(devW, Hs);
      fh = Math.max(5, Math.round(fw * cw / 1.62 / ch));
      SH = 2 * units + 3;
      compH = 1 + fh + L + SH + L + art.h;
      if (compH <= avail) break;
      if (fw > 30) fw -= 2; else if (L > 2) L -= 1; else if (units > 1) units -= 1; else if (Hs > 3) Hs -= 1; else if (fw > 16) fw -= 2; else break;
    }
    var fy0 = padTop + Math.max(0, Math.floor((avail - compH) / 2)) + 1;
    var fx0 = clamp(Math.round(cols / 2 - fw / 2), 2, Math.max(2, cols - fw - 1)), xl = fx0 + Math.floor(fw / 2);
    var sy0 = fy0 + fh + L, dy0 = sy0 + SH + L, sx0 = xl - Math.floor(SW / 2), y;
    var dx0 = clamp(xl - Math.floor(art.w / 2), 0, Math.max(0, cols - art.w));
    var tun = [], out = [];
    for (y = dy0 - 1; y >= sy0 + SH; y--) tun.push([xl, y]);
    for (y = sy0 - 1; y >= fy0 + fh; y--) out.push([xl, y]);
    var hart = hopArt(SW, units), lx = sx0 + SW + 2, label = hopLabel(cols - lx - 1), note = route.farLabel || "", nx = xl + 3;
    return {
      fw: fw, fh: fh, fy0: fy0, dy0: dy0, dev: art, devW: art.w, devH: art.h, Hs: Hs, gy: dy0 + art.h,
      fx0: fx0, dx0: dx0, helloBeside: xl,
      hop: { art: hart, x0: sx0, y0: sy0, label: label.length >= 6 ? label : "", lx: lx, ly: sy0 + 1, mini: miniFlag(hart, sx0, sy0) },
      links: chainLinks(tun, out, false), linkLen: tun.length + out.length,
      note: note && out.length && nx + note.length < cols ? { text: note, x: nx, y: sy0 - 1 - Math.floor(out.length / 2) } : null
    };
  }
  // What the glitch bursts show: the probable home flag and the device as the
  // browser gave it away, on the same grids as the claimed (damaged) pair.
  function buildReal() {
    if (!S || !dossierNow) { if (S) S.flagReal = S.devReal = null; return; }
    S.flagReal = flagGrid(dossierNow.cc, S.fw, S.fh);
    S.devReal = OS.kind === "laptop" ? laptopArt(S.devW, S.Hs, true) : phoneArt(S.devW, S.Hs, true);
  }

  /* ---------- damage ---------- */
  function crackChar(a) {
    var s = (((a % Math.PI) + Math.PI) % Math.PI) / Math.PI;
    if (s < 0.125 || s >= 0.875) return "-";
    if (s < 0.375) return "\\";
    if (s < 0.625) return "|";
    return "/";
  }
  // The grid a shot at `obj` lands on: its size and damage layers.
  function gridOf(obj) {
    if (obj === "flag") return { w: S.fw, h: S.fh, D: flagD, K: flagK };
    if (obj === "srv" && S.hop) return { w: S.hop.art.w, h: S.hop.art.h, D: hopD, K: hopK };
    return { w: S.devW, h: S.devH, D: devD, K: devK };
  }
  function applyHit(h) {
    var g = gridOf(h.obj), w = g.w, hh = g.h, D = g.D, K = g.K, rng = mulberry32(h.seed);
    var ar = ch / cw, cx = h.u * (w - 1), cy = h.v * (hh - 1), R = Math.max(1.6, h.r * w), x, y;
    var y0 = Math.max(0, Math.floor(cy - R / ar - 1)), y1 = Math.min(hh - 1, Math.ceil(cy + R / ar + 1));
    var x0 = Math.max(0, Math.floor(cx - R - 1)), x1 = Math.min(w - 1, Math.ceil(cx + R + 1));
    for (y = y0; y <= y1; y++) for (x = x0; x <= x1; x++) {
      var dx = x - cx, dy = (y - cy) * ar, d = Math.hypot(dx, dy);
      if (d >= R) continue;
      var k = 1 - d / R, i = y * w + x;
      D[i] = Math.min(1, D[i] + h.s * (0.25 + 0.95 * k * k) * (0.75 + 0.5 * rng()));
      K[i] = crackChar(Math.atan2(dy, dx));
    }
    var nr = 3 + Math.floor(rng() * 4);
    for (var r = 0; r < nr; r++) {
      var a = rng() * Math.PI * 2, px = cx, py = cy * ar, len = R * (1.3 + rng() * 1.8);
      for (var t = 0; t < len; t += 0.7) {
        a += (rng() - 0.5) * 0.35; px += Math.cos(a) * 0.7; py += Math.sin(a) * 0.7;
        x = Math.round(px); y = Math.round(py / ar);
        if (x < 0 || y < 0 || x >= w || y >= hh) break;
        var j = y * w + x, val = 0.26 + 0.2 * (1 - t / len);
        if (D[j] < val) D[j] = val;
        if (D[j] < 0.5) K[j] = crackChar(a);
      }
    }
  }
  function rebuildDamage() {
    flagD = new Float32Array(S.fw * S.fh); flagK = new Array(S.fw * S.fh).fill("");
    devD = new Float32Array(S.devW * S.devH); devK = new Array(S.devW * S.devH).fill("");
    var hw = S.hop ? S.hop.art.w * S.hop.art.h : 0;
    hopD = new Float32Array(hw); hopK = new Array(hw).fill("");
    hits.forEach(applyHit);
  }

  /* ---------- motion ---------- */
  function waveDY(fx, t) {
    if (RM) return 0;
    var u = fx / (S.fw - 1);
    return Math.sin(fx * 0.2 - t * 3.0) * (0.35 + 1.45 * u) * u + Math.sin(fx * 0.071 - t * 1.25) * 0.75 * u;
  }
  var wind = [], rain = [];
  function seedWind() {
    wind = [];
    var n = RM ? 0 : Math.round(cols * rows / 160);
    for (var i = 0; i < n; i++) wind.push({ x: Math.random() * cols, y: Math.floor(Math.random() * rows), len: 2 + Math.floor(Math.random() * 5), sp: 5 + Math.random() * 10 });
  }
  function seedRain() {
    rain = [];
    if (RM) return;
    for (var x = 0; x < cols; x++) if (Math.random() < 0.6) rain.push({ x: x, y: -Math.random() * rows * 1.4, sp: 9 + Math.random() * 20, len: 4 + Math.floor(Math.random() * 12) });
  }

  function layout() {
    var r = cvs.getBoundingClientRect();
    if (r.width < 10 || r.height < 10) return;
    W = r.width; H = r.height; dpr = Math.min(2, window.devicePixelRatio || 1);
    cvs.width = Math.round(W * dpr); cvs.height = Math.round(H * dpr);
    // Pixels the overlays cover; the header's fade-out tail may overlap a little.
    var hudT = hudTop ? Math.max(0, hudTop.getBoundingClientRect().bottom - r.top - 14) : 0;
    var hudB = hudFoot ? Math.max(0, r.bottom - hudFoot.getBoundingClientRect().top) : 0;
    fs = clamp(Math.min(Math.floor(W / 94 / 0.6), Math.floor(Math.max(160, H - hudT - hudB) / 34 / 1.2)), 9, 15);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.font = fs + "px " + FONT;
    cw = ctx.measureText("M").width || fs * 0.6;
    ch = Math.round(fs * 1.2);
    cols = Math.floor(W / cw); rows = Math.floor(H / ch);
    ox = (W - cols * cw) / 2; oy = (H - rows * ch) / 2;
    padTop = Math.ceil(Math.max(0, hudT - oy) / ch); padBot = Math.ceil(hudB / ch);
    bufCh = new Array(cols * rows); bufCol = new Array(cols * rows); bufBold = new Uint8Array(cols * rows);
    buildScene(); rebuildDamage(); seedWind();
    if (revealT0) seedRain();
    placeHello();
  }
  // The greeting floats above the device, its tail at the device's centre.
  function placeHello() {
    if (!helloEl || !S) return;
    helloEl.hidden = false;
    var bw = helloEl.offsetWidth, bh = helloEl.offsetHeight;
    var cx = ox + (S.dx0 + S.devW / 2) * cw, top = oy + S.dy0 * ch;
    // Over a routed column's tunnel it would hide the link: beside it then.
    if (S.helloBeside != null) cx = ox + (S.helloBeside + 2) * cw + 23;
    var x = clamp(cx - 21, 8, Math.max(8, W - bw - 8)), y = Math.max(8, top - bh - 10);
    helloEl.style.transform = "translate(" + Math.round(x) + "px," + Math.round(y) + "px)";
  }

  /* ---------- the run: verdict → shots → (reveal) ---------- */
  var meter = $("cg-meter"), meterBar = $("cg-meter-bar"), meterVal = $("cg-meter-val"), meterAct = $("cg-meter-act");
  var statusEl = $("cg-stage-status"), logEl = $("cg-findings"), noteEl = $("cg-findings-note"), replayBtn = $("cg-replay");
  var verdict = null, risk = 0, riskSmooth = 0, scanning = true;
  var queue = [], nextAt = 0, total = 0, done = 0, running = false, finishedAt = 0, revealAt = 0, revealT0 = 0;
  var bullets = [], sparks = [], rings = [], floaters = [], flashAt = [-1e9, -1e9, -1e9, -1e9];
  var SPARK = ["*", "+", ".", "'", "`", ",", "x"];
  var lastCorner = -1, shakeAt = -1e9, shakeAmp = 0;

  function setStatus(s, sev) { if (!statusEl) return; statusEl.textContent = s; if (sev) statusEl.setAttribute("data-sev", sev); else statusEl.removeAttribute("data-sev"); }
  function sevOf(v) { return !verdict ? "ok" : (v >= verdict.badAt ? "bad" : (v >= verdict.warnAt ? "warn" : "ok")); }
  function setMeter(flash) {
    if (!meter) return;
    var n = Math.round(risk), seg = 20, f = Math.round(n / 100 * seg);
    meterVal.textContent = verdict ? n + "%" : "··";
    meterBar.textContent = "█".repeat(f) + "░".repeat(seg - f);
    meter.setAttribute("data-sev", sevOf(n));
    if (flash && !RM) { meter.classList.remove("hit"); void meter.offsetWidth; meter.classList.add("hit"); }
  }

  // Which object a finding shoots at: where-you-are evidence hits the flag,
  // what-you-are evidence (browser, automation, stack) hits the device.
  // With a hop on the stage, the evidence about the hop itself hits its server.
  var DEVICE_NET = ["network.scanner", "network.stack_anomaly", "network.tcp_clock"];
  var HOP_CODES = ["network.vpn_proxy", "network.datacenter", "network.proxy_header", "network.interception",
    "network.tcp_relay", "network.relay_leg", "network.mtu", "network.hop_count", "network.rdns", "network.no_asn"];
  // Roaming, the detour is the visited network's tunnel home.
  var ROAMING_CODES = ["network.geo_rtt", "network.app_rtt", "network.geo_rtt_timezone"];
  function targetOf(sig) {
    var c = sig.code || "";
    if (route && (route.roaming ? ROAMING_CODES : HOP_CODES).indexOf(c) >= 0) return "srv";
    if (DEVICE_NET.indexOf(c) >= 0) return "dev";
    if (c.indexOf("network.") === 0 || c === "consistency.locale") return "flag";
    return "dev";
  }
  // The meter climbs to the server's score; each finding carries its share
  // (a spoof/automation tell weighs three soft signals). Display only.
  function shares(signals, score) {
    // Anonymity findings (VPN, datacenter, detour latency…) carry no share of
    // the automation score: they still fire at the flag, for 0.
    var w = signals.map(function (s) { return s.axis === "anonymity" ? 0 : (s.tell ? 3 : 1); }), tot = w.reduce(function (a, b) { return a + b; }, 0);
    if (!tot) return [];
    var out = w.map(function (x) { return Math.floor(score * x / tot); }), rest = score - out.reduce(function (a, b) { return a + b; }, 0);
    for (var i = 0; rest > 0 && out.length; i = (i + 1) % out.length) { if (w[i]) { out[i]++; rest--; } }
    return out;
  }

  var TAGS = { flag: ["geo", "GEO", "Hits the flag"], dev: ["dev", "DEV", "Hits the device"], srv: ["net", "NET", "Hits the server in between"] };
  function buildLog() {
    logEl.textContent = "";
    verdict.items.forEach(addLogRow);
    updateNote();
  }

  function addLogRow(it) {
    var li = document.createElement("li");
    li.className = "sig" + (it.sig.tell ? " crit" : "");
    li.setAttribute("data-state", "pending");
    li.setAttribute("data-code", it.sig.code || "");
    var tag = document.createElement("span"), tg = TAGS[it.obj] || TAGS.dev;
    tag.className = "tag " + tg[0];
    tag.textContent = tg[1];
    tag.title = tg[2];
    var what = document.createElement("span");
    var l = document.createElement("span"); l.className = "lbl"; l.textContent = it.sig.message;
    var v = document.createElement("span"); v.className = "val";
    v.textContent = (it.sig.code && it.sig.code !== "unclassified" ? it.sig.code + " · " : "") +
      (it.sig.axis === "anonymity" ? "anonymity" : (it.sig.tell ? "spoof / automation tell" : "soft signal")) + (it.live ? " · live" : "");
    what.appendChild(l); what.appendChild(v);
    var d = document.createElement("span"); d.className = "dmg"; d.textContent = String(it.dmg);
    li.appendChild(tag); li.appendChild(what); li.appendChild(d);
    logEl.appendChild(li);
    it.el = li; it.dmgEl = d;
  }

  function updateNote() {
    var sigs = verdict.items.map(function (it) { return it.sig; });
    noteEl.textContent = !sigs.length ? "No detections. Nothing fired at the flag or the device."
      : (verdict.severity === "ok" && !sigs.some(function (s) { return s.tell; }))
        ? "Soft signals only — none is enough to flag this visit on its own."
        : sigs.length + " detection" + (sigs.length === 1 ? "" : "s") + " · red: spoof / automation tells · amber: soft signals that only count in combination.";
  }

  function startRun(now) {
    hits.length = 0; bullets.length = 0; sparks.length = 0; rings.length = 0; floaters.length = 0;
    risk = 0; riskSmooth = 0; revealAt = 0; revealT0 = 0; glitch = null; rain = [];
    if (dossierNow) { dossierNow = null; buildReal(); updateCaption(); }
    if (S) rebuildDamage();
    verdict.items.forEach(function (it) { it.el.setAttribute("data-state", "pending"); it.dmgEl.textContent = String(it.dmg); });
    queue = verdict.items.slice();
    total = queue.length; done = 0; running = true; finishedAt = 0;
    nextAt = now + (RM ? 300 : 900);
    if (replayBtn) replayBtn.disabled = true;
    if (meterAct) { meterAct.textContent = "firing"; meter.removeAttribute("data-final"); }
    setMeter(false);
    setStatus(total ? "firing · 0/" + total : "no detections", total ? null : "ok");
  }

  function cornerPt(k) { var p = 14; return [[p, p], [W - p, p], [p, H - p], [W - p, H - p]][k]; }
  function devCovers(X, Y) {
    var x = X - S.dx0, y = Y - S.dy0;
    if (x < 0 || y < 0 || x >= S.devW || y >= S.devH) return false;
    var i = y * S.devW + x;
    return S.dev.ro[i] !== " " && devD[i] < 0.8;
  }
  function pickFlagTarget() {
    for (var tries = 0; tries < 90; tries++) {
      var x = 1 + Math.floor(Math.random() * (S.fw - 2)), y = Math.floor(Math.random() * S.fh);
      if (flagD[y * S.fw + x] >= 0.45) continue;
      if (tries < 70 && devCovers(S.fx0 + x, S.fy0 + y)) continue;
      return { x: x, y: y };
    }
    return { x: Math.floor(S.fw * 0.6), y: Math.floor(S.fh * 0.3) };
  }
  // Below the front panel: the shots must leave the hop's kind readable.
  function pickHopTarget() {
    var A = S.hop.art;
    for (var tries = 0; tries < 120; tries++) {
      var x = Math.floor(Math.random() * A.w), y = 3 + Math.floor(Math.random() * (A.h - 3)), i = y * A.w + x;
      if (A.ro[i] === " " || hopD[i] >= 0.45) continue;
      return { x: x, y: y };
    }
    return { x: A.w >> 1, y: A.h - 2 };
  }
  function pickDevTarget() {
    var preferGlass = Math.random() < 0.6;
    for (var tries = 0; tries < 160; tries++) {
      var x = Math.floor(Math.random() * S.devW), y = Math.floor(Math.random() * S.devH), i = y * S.devW + x, ro = S.dev.ro[i];
      if (ro === " " || devD[i] >= 0.45) continue;
      if (preferGlass && tries < 100 && ro !== "g" && ro !== "t") continue;
      return { x: x, y: y };
    }
    return { x: Math.floor(S.devW / 2), y: Math.floor(S.devH / 3) };
  }
  function targetPx(b, t) {
    if (b.obj === "flag") {
      var fx = Math.round(b.u * (S.fw - 1)), fy = Math.round(b.v * (S.fh - 1));
      return [ox + (S.fx0 + fx + 0.5) * cw, oy + (S.fy0 + fy + Math.round(waveDY(fx, t)) + 0.5) * ch];
    }
    if (b.obj === "srv" && S.hop) {
      var A = S.hop.art, hx = Math.round(b.u * (A.w - 1)), hy = Math.round(b.v * (A.h - 1));
      return [ox + (S.hop.x0 + hx + 0.5) * cw, oy + (S.hop.y0 + hy + 0.5) * ch];
    }
    var x = Math.round(b.u * (S.devW - 1)), y = Math.round(b.v * (S.devH - 1));
    return [ox + (S.dx0 + x + 0.5) * cw, oy + (S.dy0 + y + 0.5) * ch];
  }
  function fire(it, now) {
    var k; do { k = (Math.random() * 4) | 0; } while (k === lastCorner); lastCorner = k;
    var obj = it.obj === "srv" && !S.hop ? "flag" : it.obj, g = gridOf(obj);
    var tg = obj === "flag" ? pickFlagTarget() : (obj === "srv" ? pickHopTarget() : pickDevTarget());
    var gw = g.w, gh = g.h, c = cornerPt(k), w = Math.max(3, it.dmg);
    var b = { it: it, obj: obj, u: tg.x / (gw - 1), v: tg.y / (gh - 1), sx: c[0], sy: c[1], t0: now, dur: 300, rad: Math.max(2.4, cw * (0.3 + Math.min(w, 40) / 42)), trail: [] };
    var tp = targetPx(b, now / 1000);
    b.dur = RM ? 240 : clamp(Math.hypot(tp[0] - c[0], tp[1] - c[1]) / (Math.max(W, H) * 1.25) * 1000, 360, 820);
    bullets.push(b); flashAt[k] = now;
    it.el.setAttribute("data-state", "incoming"); it.dmgEl.textContent = "→";
    setStatus("firing · " + (done + 1) + "/" + total);
  }
  function impact(b, now) {
    var p = targetPx(b, now / 1000), w = clamp(Math.max(3, b.it.dmg), 3, 40), isFlag = b.obj === "flag";
    var h = { obj: b.obj, u: b.u, v: b.v, r: isFlag ? 0.045 + w * 0.0065 : (b.obj === "srv" ? 0.12 + w * 0.006 : 0.05 + w * 0.0075), s: 0.55 + w / 22, seed: (Math.random() * 4294967296) >>> 0 };
    hits.push(h); applyHit(h);
    cvs.setAttribute("data-hits", String(hits.length));
    risk = Math.min(100, risk + b.it.dmg);
    done++;
    b.it.el.setAttribute("data-state", "hit"); b.it.dmgEl.textContent = "+" + b.it.dmg;
    var n = RM ? 0 : 6 + Math.round(w * 0.9);
    for (var k = 0; k < n; k++) {
      var a = Math.random() * Math.PI * 2, sp = 60 + Math.random() * (140 + w * 10);
      sparks.push({ x: p[0], y: p[1], vx: Math.cos(a) * sp, vy: Math.sin(a) * sp - 60, age: 0, life: 0.45 + Math.random() * 0.45, ch: SPARK[(Math.random() * SPARK.length) | 0] });
    }
    rings.push({ x: p[0], y: p[1], t0: now, r0: b.rad, r1: 10 + w * 1.6 });
    floaters.push({ x: p[0], y: p[1], t0: now, text: "+" + b.it.dmg });
    if (!RM) { shakeAt = now; shakeAmp = 1 + w * 0.22; }
    setMeter(true);
  }
  function finishRun(now) {
    running = false; finishedAt = now;
    risk = verdict.score; setMeter(false);
    if (meterAct) { meterAct.textContent = verdict.action; meter.setAttribute("data-final", verdict.severity); }
    setStatus((total ? total + " detection" + (total === 1 ? "" : "s") : "no detections") + " · risk " + verdict.score + "% · " + verdict.action, verdict.severity);
    if (replayBtn) replayBtn.disabled = false;
    // The dossier is about where the visitor really is, so strong anonymity
    // (a VPN, a relay, a detour) opens it as well as a high bot score.
    if ((verdict.score > REVEAL_AT || verdict.anonymity >= ANON_REVEAL_AT || FORCE_REVEAL) && !dossierNow) revealAt = now + (RM ? 200 : 900);
  }

  /* ---------- the reveal ---------- */
  // Hardened Chromium builds freeze the client hints the way Chrome freezes its
  // User-Agent ("Android 10; K"): model "K" is that placeholder, and the
  // version beside it is frozen too. Neither describes the device.
  function uachParts(cl) {
    var p = String(cl.uach || "").split(":"), frozen = p[3] === "K";
    return { arch: p[0] || "", bitness: p[1] || "", pver: frozen ? "" : p[2] || "", model: frozen ? "" : p[3] || "", frozen: frozen };
  }
  function osVersion(cl) {
    var h = uachParts(cl), major = parseInt(h.pver, 10), plat = (cl.js && cl.js.ua_data_platform) || "", ua = navigator.userAgent || "", m;
    if (/Windows/i.test(plat) && h.pver) return major >= 13 ? "Windows 11" : (major > 0 ? "Windows 10" : "Windows 7/8.1");
    if (/macOS/i.test(plat) && h.pver) return "macOS " + h.pver.split(".").slice(0, 2).join(".");
    if (/Android/i.test(plat) && h.pver) return "Android " + h.pver.split(".")[0];
    if (/Chrome ?OS/i.test(plat) && h.pver) return "ChromeOS " + h.pver.split(".")[0];
    if (/Android 10; K\)/.test(ua) || (h.frozen && /Android/i.test(plat + ua))) return "Android (version withheld)";
    if ((m = /Android (\d+(?:\.\d+)?)/.exec(ua))) return "Android " + m[1];
    if ((m = /(?:iPhone|CPU) OS (\d+)[_.](\d+)/.exec(ua))) return OS.name + " " + m[1] + "." + m[2];
    if ((m = /Mac OS X (\d+)[_.](\d+)/.exec(ua))) return "macOS " + m[1] + "." + m[2];
    if (/Windows NT 10/.test(ua)) return "Windows 10/11";
    return OS.name;
  }
  function deviceModel(cl) {
    var h = uachParts(cl), m = /Android [\d.]+; ([^;)]+)\)/.exec(navigator.userAgent || "");
    if (h.model) return h.model;
    if (m && m[1] !== "K") return m[1].trim();
    if (/iPhone/.test(navigator.userAgent)) return "iPhone";
    if (OS.name === "iPadOS") return "iPad";
    return null;
  }
  function gpuName(r) {
    if (!r) return null;
    var m = /^ANGLE \((.*)\)$/.exec(r), s = r;
    if (m) { var parts = m[1].split(", "); s = parts.length > 1 ? parts[1] : parts[0]; }
    return s.replace(/^ANGLE Metal Renderer:\s*/i, "").replace(/^Vulkan [\d.]+ \((.*)\)$/i, "$1").replace(/\s*\(0x[0-9a-f]+\)/ig, "")
      .replace(/\s+(Direct3D|OpenGL|Vulkan|vs_|ps_).*$/i, "").replace(/\(R\)|\(TM\)/g, "").replace(/\s{2,}/g, " ").trim() || null;
  }
  function ipText(ip) { return String(ip || "").replace(/^::ffff:/, ""); }

  // Weigh every place the visitor gives away; the IP itself counts least.
  function buildDossier(vd) {
    var srv = vd.server || {}, cl = vd.client || {}, js = cl.js || {}, loc = cl.locale || {}, rtc = cl.webrtc || {};
    var ipcc = srv.geo_cc || IP_CC, votes = {}, why = {}, where = [], dev = [];
    // What the round trip leaves past the exit country's floor cannot reach
    // these countries (rtt_budget), so a setting that points there does not
    // name the origin: a VPN user's clock is not where the device is.
    var bud = srv.rtt_budget && Array.isArray(srv.rtt_budget.out_of_reach) ? srv.rtt_budget : null, farV = {}, farSaid = {}, placed = {};
    var far = function (cc) { return !!(bud && cc !== bud.exit_cc && bud.out_of_reach.indexOf(cc) >= 0); };
    var vote = function (cc, w, src, said) {
      if (!cc || cc === "XX") return;
      if (far(cc)) { farV[cc] = (farV[cc] || 0) + w; (farSaid[cc] = farSaid[cc] || []).push(said); return; }
      votes[cc] = (votes[cc] || 0) + w; (why[cc] = why[cc] || []).push(src);
      if (src !== "language") placed[cc] = (placed[cc] || 0) + w;
    };
    var lead = function (tally) {
      var cc = null, v = 0;
      Object.keys(tally).forEach(function (k) { if (tally[k] > v) { cc = k; v = tally[k]; } });
      return [cc, v];
    };
    var OUT = " · out of round-trip reach";
    var asn = srv.asn ? "AS" + srv.asn + (srv.asn_org ? " " + srv.asn_org : "") : (srv.asn_org || "");
    where.push(["IP address", ipText(srv.ip) + " · " + countryName(ipcc) + (asn ? " · " + asn : "") + (srv.datacenter ? " · hosting network" : ""), srv.datacenter]);
    vote(ipcc, srv.datacenter ? 0.5 : 1, "IP");
    if (route) where.push(["Route", route.roaming
      ? "device in " + countryName(route.visited) + " → its network → home-routed to " + countryName(ipcc) + (route.org ? " (" + route.org + ")" : "")
      : "device → " + route.kind + (route.org ? " (" + route.org + ")" : "") + " → exit in " + countryName(ipcc), true]);
    var tz = loc.timezone || TZ, tzcc = tzCountry(tz);
    if (tz) {
      where.push(["Timezone", tz + (tzcc ? " → " + countryName(tzcc) + (far(tzcc) ? OUT : "") : ""), !!(tzcc && tzcc !== ipcc)]);
      vote(tzcc, 3, "timezone", "device timezone set to " + tz);
    }
    var langs = (loc.languages && loc.languages.length ? loc.languages : LANGS).slice(0, 4), first = langCountry(langs[0]);
    langs.forEach(function (l, i) { var lc = langCountry(l); if (lc) vote(lc.cc, i === 0 ? (lc.region ? 2.5 : 1.5) : 0.5, "language", "browser language " + l); });
    if (langs.length) where.push(["Languages", langs.join(", ") + (first ? " → " + countryName(first.cc) + (far(first.cc) ? OUT : "") : ""), !!(first && first.cc !== ipcc)]);
    if (srv.dns_resolver_cc) {
      where.push(["DNS resolver", countryName(srv.dns_resolver_cc) + (srv.dns_resolver_hosting ? " · hosting network" : "") + (srv.dns_leak ? " · leaks past the IP" : "") + (far(srv.dns_resolver_cc) ? OUT : ""), !!(srv.dns_leak || srv.dns_resolver_cc !== ipcc)]);
      vote(srv.dns_resolver_cc, srv.dns_resolver_hosting ? 0.5 : 1.5, "DNS", "DNS resolver in " + countryName(srv.dns_resolver_cc));
    } else where.push(["DNS resolver", "not observed on this load", false]);
    var pub = (rtc.public_ips || []).filter(function (ip) { return ipText(ip) !== ipText(srv.ip); });
    where.push(["WebRTC", pub.length ? pub.join(", ") + " ≠ connection IP" : ((rtc.public_ips || []).length ? "same as the connection IP"
      : (rtc.mdns_only ? "local address masked (mDNS)" : (rtc.supported ? ((rtc.local_ips || []).length ? "local " + rtc.local_ips.join(", ") : "no address exposed") : "disabled"))), pub.length > 0]);
    // The scorers' ladder: this page's /ws handshakes first, then over h3 the
    // QUIC connection's own RTT; the per-IP rtt_ms may be a CGNAT neighbour's,
    // so it is labelled as such.
    var pair = srv.ws_rtt_valid && Array.isArray(srv.ws_tcp_pair_ms) ? srv.ws_tcp_pair_ms : null;
    var wsTcp = srv.ws_rtt_valid && typeof srv.ws_tcp_rtt_ms === "number";
    var rtt = wsTcp ? Math.round(srv.ws_tcp_rtt_ms) + " ms to our server"
      : (pair ? Math.round(pair[0]) + "–" + Math.round(pair[1]) + " ms to our server"
        : (Array.isArray(srv.quic_rtt_ms) ? Math.round(srv.quic_rtt_ms[0]) + " ms to our server (QUIC)"
          : (typeof srv.rtt_ms === "number" ? Math.round(srv.rtt_ms) + " ms to our server" + (srv.rtt_exact ? "" : " (fallback)") : null)));
    // The budget may start from another round trip (the app RTT, the higher
    // of a pair): name it when it is not the one shown.
    var shown = wsTcp ? srv.ws_tcp_rtt_ms : (pair ? pair[1] : (Array.isArray(srv.quic_rtt_ms) ? srv.quic_rtt_ms[0] : srv.rtt_ms));
    var from = bud && Math.round(bud.rtt_ms) !== Math.round(shown)
      ? Math.round(bud.rtt_ms) + " ms " + (bud.rtt_source === "app" ? "app round trip" : (bud.rtt_source === "quic" ? "QUIC" : "handshake")) + ", " : "";
    if (rtt) where.push(["Round trip", rtt + (srv.hops != null ? " · " + srv.hops + " hops" : "")
      + (bud ? " · " + from + Math.round(bud.budget_ms) + " ms beyond " + countryName(bud.exit_cc) + "'s fastest" : ""), false]);

    var top = lead(votes), best = top[0], bestV = top[1];
    var srcs = best ? why[best].filter(function (s, i, a) { return a.indexOf(s) === i; }) : [];
    // A country out of reach that would have outvoted the exit's own: the
    // device is near the exit, whatever it is set to. A browser language says
    // where a person is from, not where they are, so a
    // country that only the language names does not take the card then.
    var held = lead(placed), lost = null, lostV = held[1];
    Object.keys(farV).forEach(function (cc) { if (farV[cc] > lostV) { lost = cc; lostV = farV[cc]; } });
    var near = !!(lost && held[0] === ipcc);
    if (near) best = ipcc;
    var conf = !best ? "nothing pins a country down"
      : near ? "near the exit; " + farSaid[lost].join(", ")
      : (best === ipcc ? (srcs.length > 1 ? srcs.join(", ") + " agree" : "only the IP says so")
        : srcs.join(" + ") + (srcs.length === 1 ? " says so" : " say so") + " · the IP claims " + countryName(ipcc));

    var gl = cl.webgl || {}, h = uachParts(cl), model = deviceModel(cl), osv = osVersion(cl), gpu = gpuName(gl.renderer);
    var sc = cl.screen || {}, st = cl.storage || {};
    dev.push(["OS", osv + (h.arch ? " · " + h.arch + (h.bitness ? " " + h.bitness + "-bit" : "") : "")]);
    if (model) dev.push(["Model", model]);
    if (BROWSER) dev.push(["Browser", BROWSER]);
    if (gpu) dev.push(["GPU", gpu]);
    if (js.hardware_concurrency > 0) dev.push(["CPU", js.hardware_concurrency + " logical cores"]);
    if (js.device_memory > 0) dev.push(["Memory", "≈ " + js.device_memory + " GB" + (js.device_memory >= 8 ? " or more" : "")]);
    if (sc.width) dev.push(["Screen", sc.width + "×" + sc.height + " @" + (Math.round((sc.device_pixel_ratio || 1) * 100) / 100) + "x" + (sc.color_depth ? " · " + sc.color_depth + "-bit colour" : "")]);
    if (js.max_touch_points >= 0) dev.push(["Touch", js.max_touch_points > 0 ? js.max_touch_points + " touch points" : "no touchscreen"]);
    if (st.opfs) {
      var ms = st.read_median_ms || 0;
      dev.push(["Storage", (st.storage_class || "unknown") + " · " + (ms >= 10 ? Math.round(ms) : ms.toFixed(ms >= 1 ? 1 : 2)) + " ms random read"]);
    }
    if (cl.audio) dev.push(["Audio", cl.audio.split(":")[0] + " Hz output"]);
    // Only this connection's own SYN (or the h3 page load's sibling SYN): the
    // per-IP fallback may be a CGNAT neighbour's stack and MTU.
    if (srv.fp_exact && srv.p0f_label && srv.p0f_label !== "UNKNOWN") dev.push(["TCP/IP stack", srv.p0f_label.replace(/_OK$/, "") + (srv.mtu ? " · MTU " + srv.mtu : "")]);
    if (srv.ja4) dev.push(["TLS (JA4)", srv.ja4]);

    var shortGpu = gpu ? gpu.replace(/^(NVIDIA|AMD|Intel|Apple|Qualcomm|ARM)\s+/i, "").slice(0, 24) : null;
    return {
      cc: best || ipcc, ipcc: ipcc, near: near, conf: conf, where: where, dev: dev,
      devBig: [model, osv].filter(Boolean).join(" · ") + (gpu && !model ? " · " + gpu : ""),
      devTitle: model || osv,
      devLines: [model ? osv : null, shortGpu, js.hardware_concurrency > 0 ? js.hardware_concurrency + " cores" + (js.device_memory > 0 ? " · " + js.device_memory + " GB" : "") : null,
        sc.width ? sc.width + "×" + sc.height : null].filter(Boolean)
    };
  }

  var decoders = [];
  // Matrix glyphs stay inside the self-hosted Latin subset: katakana would fall
  // back to whatever the OS has, and some systems have none (tofu boxes).
  var GL = "0123456789ABCDEFHKMNXZ#$%&@*+=<>/\\|:;¥§ÆØÞßµ";
  function decodeInto(el, txt, delay, now) {
    el.textContent = "";
    var sr = document.createElement("span"); sr.className = "sr"; sr.textContent = txt;
    var vis = document.createElement("span"); vis.setAttribute("aria-hidden", "true");
    el.appendChild(sr); el.appendChild(vis);
    if (RM) { vis.textContent = txt; return; }
    var start = now + delay, at = [];
    for (var i = 0; i < txt.length; i++) at.push(start + 160 + i * 14 + Math.random() * 320);
    decoders.push({ vis: vis, txt: txt, at: at, start: start, last: "" });
  }
  function tickDecoders(now) {
    for (var d = decoders.length - 1; d >= 0; d--) {
      var dc = decoders[d], out = "", settled = true;
      for (var i = 0; i < dc.txt.length; i++) {
        if (now >= dc.at[i]) out += dc.txt[i];
        else { settled = false; if (now >= dc.start) out += dc.txt[i] === " " ? " " : GL[(Math.random() * GL.length) | 0]; }
      }
      if (out !== dc.last) { dc.vis.textContent = out; dc.last = out; }
      if (settled) decoders.splice(d, 1);
    }
  }
  function fillList(dl, rowsIn, now, delay) {
    dl.textContent = "";
    rowsIn.forEach(function (r, i) {
      var dt = document.createElement("dt"); dt.textContent = r[0];
      var dd = document.createElement("dd"); if (r[2]) dd.className = "hot";
      dl.appendChild(dt); dl.appendChild(dd);
      decodeInto(dd, r[1], delay + i * 120, now);
    });
  }

  var revealEl = $("cg-reveal"), rainCvs = $("cg-rain"), rainCtx = rainCvs && rainCvs.getContext ? rainCvs.getContext("2d") : null;
  var rainCols = [], rainVisible = false, rainLast = 0, rainW = 0, rainH = 0;
  function sizeRain() {
    if (!rainCtx || !revealEl || revealEl.hidden) return;
    var r = rainCvs.getBoundingClientRect(), d = Math.min(2, window.devicePixelRatio || 1);
    rainW = r.width; rainH = r.height;
    rainCvs.width = Math.round(rainW * d); rainCvs.height = Math.round(rainH * d);
    rainCtx.setTransform(d, 0, 0, d, 0, 0);
    rainCtx.fillStyle = "#05090b"; rainCtx.fillRect(0, 0, rainW, rainH);
    rainCols = [];
    for (var x = 0; x < Math.ceil(rainW / 14); x++) rainCols.push(-Math.random() * rainH / 16);
  }
  function drawRain(now) {
    if (!rainCtx || RM || !rainVisible || now - rainLast < 55) return;
    rainLast = now;
    rainCtx.fillStyle = "rgba(5,9,11,0.14)"; rainCtx.fillRect(0, 0, rainW, rainH);
    rainCtx.font = "14px " + FONT; rainCtx.textBaseline = "top";
    for (var i = 0; i < rainCols.length; i++) {
      var y = rainCols[i] * 16;
      rainCtx.fillStyle = Math.random() < 0.08 ? "#d8ffef" : "#2fd59a";
      rainCtx.fillText(GL[(Math.random() * GL.length) | 0], i * 14, y);
      rainCols[i] += 1;
      if (y > rainH && Math.random() > 0.97) rainCols[i] = -Math.random() * 8;
    }
  }

  function updateCaption() {
    var c = $("cg-cap-country"), by = $("cg-cap-country-by");
    if (!c) return;
    c.textContent = countryName(flagCC);
    by.textContent = (!dossierNow ? "by IP"
      : (dossierNow.cc !== flagCC ? "by IP · probably " + countryName(dossierNow.cc)
        : (dossierNow.near ? "by IP · near the exit" : "by IP, and the rest agrees"))) + (!route ? "" : route.roaming ? " · roaming in " + countryName(route.visited) : " · via " + route.kind);
  }

  function startReveal(now) {
    revealAt = 0; revealT0 = now;
    var dz = buildDossier(verdict.raw);
    dossierNow = dz;
    buildReal(); seedRain(); updateCaption();
    startGlitch(now, 1800);
    setStatus("mask off · " + (dz.near ? "near the exit in " : "probably ") + countryName(dz.cc), "bad");
    if (revealEl) {
      var kicker = $("cg-rv-kicker"), sub = $("cg-rv-sub");
      if (kicker) kicker.textContent = "// mask off · risk " + verdict.score + "%";
      if (sub && verdict.score <= REVEAL_AT) {
        sub.textContent = verdict.anonymity >= ANON_REVEAL_AT
          ? "This visit hides where it comes from (anonymity " + verdict.anonymity + "%). This is where the rest of the evidence points."
          : "Preview: this visit scored " + verdict.score + "%, under the 80% reveal line. Past it, this is what the page lays out.";
      }
      revealEl.hidden = false;
      sizeRain();
      decodeInto($("cg-rv-where"), countryName(dz.cc), 0, now);
      var conf = document.createElement("span"); conf.className = "rv-conf"; conf.textContent = dz.conf;
      $("cg-rv-where").appendChild(conf);
      fillList($("cg-rv-where-list"), dz.where, now, 300);
      decodeInto($("cg-rv-device"), dz.devBig || OS.name, 150, now);
      fillList($("cg-rv-device-list"), dz.dev, now, 450);
    }
  }
  // One burst; the first is the longest. Reduced motion gets that one only.
  function startGlitch(now, dur) {
    glitch = { t0: now, dur: dur };
    nextGlitch = RM ? Infinity : now + dur + 5000 + Math.random() * 4000;
    cvs.setAttribute("data-glitch", "1");
  }
  function endGlitch() { glitch = null; cvs.setAttribute("data-glitch", "0"); }

  /* ---------- the route: direct, through a hop, or roaming ---------- */
  // Anonymity flags (bot_score::anonymity_flag) that name the hop between the
  // device and the exit, the most specific first. HOP_HINTS only say there is
  // one: a hosting exit, an exit a few hops from the server or a VPN's reverse
  // name alone; a leak only beside another leak, as a direct ISP user's
  // resolver may sit abroad. Latency alone draws none: a roaming SIM is routed
  // home the same way, and roamingOf tells that apart. Neither does a locale
  // mismatch or a missing QUIC.
  var HOP_KIND = [["TLS interception", "TLS PROXY"], ["proxy", "PROXY"], ["relay", "RELAY"], ["VPN", "VPN"], ["reduced MTU", "VPN"]];
  var HOP_HINTS = ["datacenter", "nearby exit", "reverse DNS"];
  var LEAK_HINTS = ["DNS leak", "WebRTC address", "UDP leak", "IPv6 leak", "no ASN record"];
  function routeOf(d) {
    var flags = d.anonymityFlags || [], kind = null, i;
    for (i = 0; i < HOP_KIND.length && !kind; i++) if (flags.indexOf(HOP_KIND[i][0]) >= 0) kind = HOP_KIND[i][1];
    var hinted = function (list) { return flags.filter(function (f) { return list.indexOf(f) >= 0; }).length; };
    if (!kind && (hinted(HOP_HINTS) || hinted(LEAK_HINTS) >= 2)) kind = "VPN / PROXY";
    if (!kind) return roamingOf(d);
    var org = orgOf(d.server || {});
    // A VPN's leg to the device is a tunnel; a proxy's is a plain link.
    return { kind: kind, near: kind === "VPN" || kind === "VPN / PROXY" ? "tube" : "line", far: "line", label: org, org: org };
  }
  function orgOf(srv) { return srv.asn ? "AS" + srv.asn + (srv.asn_org ? " " + srv.asn_org : "") : (srv.asn_org || ""); }
  // A home-routed roaming SIM, as the server judged it (/me's `roaming`, the
  // visited country): drawn, never scored.
  function roamingOf(d) {
    if (!d.roaming) return null;
    // Radio to the visited network's tower, then the carrier's tunnel home.
    return { kind: "ROAMING", roaming: true, visited: d.roaming, near: "radio", far: "tube", org: orgOf(d.server || {}),
      label: "roaming in " + countryName(d.roaming), farLabel: "home-routed" };
  }
  var legendNet = $("cg-legend-net");
  // A hop the verdict names re-lays the stage as a chain. It never goes back
  // to direct, nor from a hop to roaming: a live update only adds findings.
  function setRoute(r, now) {
    if (!r || (route && route.kind === r.kind && route.org === r.org) || (route && !route.roaming && r.roaming)) return;
    if (!route) routeT0 = now;
    route = r;
    cvs.setAttribute("data-route", r.kind);
    cvs.setAttribute("aria-label", r.roaming
      ? "ASCII flag of the country your SIM's home network resolves to, the cell tower of the network you are roaming on in " + countryName(r.visited) + ", and your device, under fire from detections"
      : "ASCII flag of the country your IP resolves to, the " + r.kind + " server your connection goes through, and your device, under fire from detections");
    if (legendNet) { legendNet.hidden = false; legendNet.lastChild.textContent = " hits the " + (r.roaming ? "roaming network" : "server in between"); }
    if (S) layout();
    updateCaption();
  }

  /* ---------- events from the probe ---------- */
  document.addEventListener("cg:stage", function (e) {
    if (!verdict) setStatus("scanning · " + ((e.detail && e.detail.step) || "…"));
  });
  document.addEventListener("cg:unavailable", function () {
    scanning = false;
    setStatus("analysis unavailable · reload to retry", "warn");
    if (meterAct) meterAct.textContent = "unavailable";
    if (noteEl) noteEl.textContent = "The verdict could not be fetched. Reload to retry.";
  });
  // Tier bars follow the numbers the probe just wrote.
  function syncTiers() {
    ["tier-usual", "tier-gov", "tier-fin"].forEach(function (id) {
      var b = $(id), bar = b && b.parentNode.querySelector(".tb i");
      if (!bar) return;
      bar.style.width = clamp(parseInt(b.textContent, 10) || 0, 0, 100) + "%";
      bar.style.color = b.style.color;
    });
  }

  // A live update: the visitor's interaction was re-scored after the verdict.
  // The shots already fired stay; the new findings join the log and are fired
  // on top, carrying the score the server added.
  function liveUpdate(d) {
    var known = {};
    verdict.items.forEach(function (it) { known[it.sig.code === "unclassified" ? it.sig.message : it.sig.code] = true; });
    var fresh = (d.signals || []).filter(function (s) { return !known[s.code === "unclassified" ? s.message : s.code]; });
    setRoute(routeOf(d), performance.now());
    var score = clamp(Math.round(Number(d.score) || 0), 0, 100);
    var dm = shares(fresh, Math.max(0, score - verdict.score));
    var items = fresh.map(function (s, i) { return { sig: s, obj: targetOf(s), dmg: dm[i] || 0, live: true }; });
    verdict.raw = d; verdict.score = score; verdict.severity = d.severity || verdict.severity;
    verdict.anonymity = Math.max(verdict.anonymity || 0, clamp(Math.round(Number(d.anonymity) || 0), 0, 100));
    verdict.action = d.action || verdict.action; verdict.warnAt = d.warnAt || verdict.warnAt; verdict.badAt = d.badAt || verdict.badAt;
    items.forEach(function (it) { verdict.items.push(it); addLogRow(it); });
    updateNote();
    syncTiers();
    if (pendingStart || !S) return; // the first run has not started: it fires them all
    if (running) { items.forEach(function (it) { queue.push(it); }); total += items.length; return; }
    var now = performance.now();
    queue = items; total = items.length; done = 0; running = true; finishedAt = 0;
    nextAt = now + (RM ? 150 : 400);
    if (replayBtn) replayBtn.disabled = true;
    if (meterAct) { meterAct.textContent = "firing"; meter.removeAttribute("data-final"); }
    setStatus(total ? "live · firing · 0/" + total : "live · risk " + score + "%");
    if (!total) finishRun(now);
  }

  document.addEventListener("cg:verdict", function (e) {
    var d = e.detail || {};
    if (d.live && verdict) { liveUpdate(d); return; }
    var signals = (d.signals || []).slice();
    // Tells lead, as in the log; the order is also the firing order.
    signals.sort(function (a, b) { return (b.tell ? 1 : 0) - (a.tell ? 1 : 0); });
    var score = clamp(Math.round(Number(d.score) || 0), 0, 100), dm = shares(signals, score);
    if (!route) cvs.setAttribute("data-route", "direct");
    setRoute(routeOf(d), performance.now()); // before the targets: the hop takes its findings
    verdict = {
      raw: d, score: score, anonymity: clamp(Math.round(Number(d.anonymity) || 0), 0, 100),
      severity: d.severity || "ok", action: d.action || "", warnAt: d.warnAt || 30, badAt: d.badAt || 60,
      items: signals.map(function (s, i) { return { sig: s, obj: targetOf(s), dmg: dm[i] || 0 }; })
    };
    scanning = false;
    buildLog();
    syncTiers();
    var rt = $("cg-rtts"), rw = $("cg-rtts-wait");
    if (rt && rt.hidden && rw) rw.textContent = "not measured on this connection";
    pendingStart = true;
  });
  var pendingStart = false;
  if (replayBtn) replayBtn.addEventListener("click", function () { if (verdict && !running) pendingStart = true; });
  updateCaption();
  var capDev = $("cg-cap-device");
  if (capDev) capDev.textContent = [OS.name, BROWSER].filter(Boolean).join(" · ");

  /* ---------- frame ---------- */
  function put(x, y, c, col, bold) { if (x < 0 || y < 0 || x >= cols || y >= rows) return; var i = y * cols + x; bufCh[i] = c; bufCol[i] = col; bufBold[i] = bold ? 1 : 0; }
  // Fold shading. On a dark stage the lit folds brighten; on a light one any
  // brightening washes the colour into the paper, so the folds only darken.
  var FABRIC = ["-", "=", "#", "#", "%"], BRIGHT = [0.58, 0.74, 0.9, 1.0, 1.1], BRIGHT_LIGHT = [0.62, 0.7, 0.78, 0.84, 0.9];
  var DEBRIS = [",", ".", "'", "`"], EMBER = ["%", "*", "&"], GLITCH = "#$%&@!?/\\<>=+";
  var fCache = new Map();
  function fcol(grid, gid, b, lvl, s) {
    var k = gid * 10000 + b * 100 + lvl * 10 + s, v = fCache.get(k);
    if (v) return v;
    var c = grid.rgb[b], L = 0.3 * c[0] + 0.59 * c[1] + 0.11 * c[2], sk = 0.2 + 0.8 * (s / 9), m = (C.light ? BRIGHT_LIGHT : BRIGHT)[lvl];
    var f = function (x) { return clamp(Math.round((L + (x - L) * sk) * m), 0, 255); };
    v = "rgb(" + f(c[0]) + "," + f(c[1]) + "," + f(c[2]) + ")";
    fCache.set(k, v); return v;
  }

  // The chain's links draw in from the device over 0.8 s; packets ride them
  // once they are whole: through a VPN's tunnel as noise (encrypted), on a
  // plain link as arrows, out to the exit and back.
  function routeShown(now) { return RM ? 1 : clamp((now - routeT0) / 800, 0, 1); }
  function tickPackets(now, dt) {
    if (RM || routeShown(now) < 1) return;
    if (now >= nextPacket && packets.length < 8) {
      var back = Math.random() < 0.4;
      packets.push({ seg: back ? 1 : 0, k: back ? S.links[1].path.length - 1 : 0, back: back, sp: 20 + Math.random() * 16 });
      nextPacket = now + 240 + Math.random() * 560;
    }
    for (var i = packets.length - 1; i >= 0; i--) {
      var p = packets[i];
      p.k += (p.back ? -p.sp : p.sp) * dt;
      if (!p.back && p.k >= S.links[p.seg].path.length) {
        if (p.seg === 0) { p.seg = 1; p.k = 0; hopFlashAt = now; } else packets.splice(i, 1);
      } else if (p.back && p.k < 0) {
        if (p.seg === 1) { p.seg = 0; p.k = S.links[0].path.length - 1; hopFlashAt = now; } else packets.splice(i, 1);
      }
    }
  }
  function packetChar(L, k, back, n, tick) {
    if (L.cipher) return GL[(hash(n * 97 + tick * 13 + k) * GL.length) | 0];
    var a = L.path[Math.max(0, k - 1)], b = L.path[Math.min(L.path.length - 1, k + 1)], sg = back ? -1 : 1;
    var dx = (b[0] - a[0]) * sg, dy = (b[1] - a[1]) * sg;
    if (L.type === "radio") return !L.horizontal ? "~" : dx < 0 ? "(" : ")";
    return dx < 0 ? "<" : dx > 0 ? ">" : dy < 0 ? "^" : "v";
  }
  function composeLinks(now) {
    var shown = Math.floor(routeShown(now) * S.linkLen), tick = Math.floor(now / 90);
    var wave = RM ? 0 : Math.floor(now / 140);
    S.links.forEach(function (L) {
      for (var k = 0; k < L.path.length && L.from + k < shown; k++) {
        if (L.walls) { var w = L.walls[k]; put(w[0][0], w[0][1], L.wch, C.phosDim); put(w[1][0], w[1][1], L.wch, C.phosDim); }
        else if (L.type === "radio") { if ((k + wave) % 3 === 0) put(L.path[k][0], L.path[k][1], "~", C.phosDim); }
        else put(L.path[k][0], L.path[k][1], L.ch, C.dim);
      }
    });
    if (S.note && shown >= S.linkLen) for (var x = 0; x < S.note.text.length; x++) put(S.note.x + x, S.note.y, S.note.text[x], C.dim);
    packets.forEach(function (pk, n) {
      var L = S.links[pk.seg], k = clamp(Math.floor(pk.k), 0, L.path.length - 1), p = L.path[k];
      if (p) put(p[0], p[1], packetChar(L, k, pk.back, n, tick), L.type !== "line" || pk.back ? C.phos : C.ink);
    });
  }
  // The hop's server decodes out of matrix glyphs as its links draw, and
  // its LEDs flash as packets pass through. Damage draws as on the device.
  function composeHop(now, t) {
    var H = S.hop, A = H.art, dec = RM ? 1 : clamp((now - routeT0 - 150) / 650, 0, 1), gt = Math.floor(t * 12);
    var flash = now - hopFlashAt < 140, x, y;
    for (y = 0; y < A.h; y++) for (x = 0; x < A.w; x++) {
      var i = y * A.w + x, ro = A.ro[i], X = H.x0 + x, Y = H.y0 + y, col;
      if (ro === " ") continue;
      var dd = hopD[i];
      if (dd >= 0.8) continue;
      if (dd >= 0.5) { put(X, Y, DEBRIS[(hash(i) * 4) | 0], C.ash); continue; }
      if (dd >= 0.22 && ro !== "t") { put(X, Y, hopK[i] || "/", C.amber); continue; }
      if (dec < 1 && hash(i * 29 + 7) > dec) { put(X, Y, GL[(hash(i + gt * 31) * GL.length) | 0], C.phosDim); continue; }
      if (ro === "g") continue;
      col = ro === "k" ? C.dim : (ro === "t" ? C.phos : C.ink);
      if (ro === "l") col = flash ? C.amber : (RM || hash(i * 7 + Math.floor(t * 2.5)) < 0.7 ? C.good : C.phosDim);
      // the tower's waves ripple out from the antenna
      if (ro === "w" && !RM && Math.floor(t * 3) % 3 < Math.abs(x - Math.floor(A.w / 2)) - 1) continue;
      if (ro === "w") col = C.phos;
      put(X, Y, A.ch[i], col);
    }
    var M = H.mini;
    if (M && dec >= 1) for (y = 0; y < M.h; y++) for (x = 0; x < M.w; x++) {
      if (M.art.ro[(y + 1) * A.w + M.ax + x] !== " ") continue;
      var mi = y * M.w + x;
      put(M.x + x, M.y + y, M.grid.G[mi] || "#", M.grid.pal[M.grid.B[mi]], C.light);
    }
    if (H.label && dec >= 1) for (x = 0; x < H.label.length; x++) put(H.lx + x, H.ly, H.label[x], C.dim);
  }

  function compose(now) {
    var t = now / 1000, i, x, y;
    bufCh.fill(""); bufBold.fill(0);
    for (i = 0; i < wind.length; i++) { var p = wind[i]; x = Math.round(p.x); put(x, p.y, "~", C.wind); for (var k = 1; k < p.len; k++) put(x - k, p.y, "-", C.wind); }
    // Glitch envelope: up fast, hold, down; slices of two rows flip to the real
    // picture with a probability that follows it. The damage is never part of
    // that: holes, cracks and embers draw over both pictures exactly as they do
    // between bursts.
    var ge = 0, gtick = RM ? 0 : Math.floor(t * 16);
    if (glitch) { var q = (now - glitch.t0) / glitch.dur; ge = clamp(q < 0.12 ? q / 0.12 : (q > 0.82 ? (1 - q) / 0.18 : 1), 0, 1); }
    var realRow = function (Y) { return ge > 0 && hash(Math.floor(Y / 2) * 131 + gtick * 7919) < ge * 0.85; };
    if (ge > 0) {
      // matrix rain behind the objects, only while a burst lasts
      var tick = Math.floor(t * 9);
      for (i = 0; i < rain.length; i++) {
        var r = rain[i], hy = Math.floor(r.y);
        if (hash(r.x * 7 + 3) > ge) continue;
        for (var j = 0; j < r.len; j++) {
          y = hy - j; if (y < 0 || y >= rows) continue;
          put(r.x, y, GL[(hash(r.x * 131 + y * 7 + tick) * GL.length) | 0], j === 0 ? C.phos : C.phosDim);
        }
      }
    }
    for (x = 0; x < cols; x++) put(x, S.gy - 1, "_", C.line);
    var px = S.fx0 - 1;
    put(px, S.fy0 - 1, "o", C.ink);
    for (y = S.fy0; y < S.gy - 1; y++) put(px, y, "|", C.pole);
    if (S.links) composeLinks(now);

    var sat = clamp(Math.round((100 - riskSmooth) / 100 * 9), 0, 9), RF = S.flagReal;
    for (var fx = 0; fx < S.fw; fx++) {
      var u = fx / (S.fw - 1), dy = Math.round(waveDY(fx, t));
      var sl = RM ? 0 : Math.cos(fx * 0.2 - t * 3.0) * (0.25 + 0.75 * u);
      var lvl = clamp(Math.round((sl + 1) * 2), 0, 4);
      for (var fy = 0; fy < S.fh; fy++) {
        i = fy * S.fw + fx;
        var X = S.fx0 + fx, Y = S.fy0 + fy + dy;
        var d = flagD[i];
        if (d >= 0.8) continue;
        if (d >= 0.5) { put(X, Y, DEBRIS[(hash(i) * 4) | 0], C.ash); continue; }
        if (d >= 0.22) { put(X, Y, flagK[i] && hash(i + 7) < 0.5 ? flagK[i] : EMBER[(hash(i) * 3) | 0], Math.sin(t * 11 + hash(i) * 20) > 0.2 ? C.amber : C.red); continue; }
        if (RF && realRow(Y)) {
          put(X, Y, hash(i * 31 + gtick) < 0.06 ? GL[(hash(i + gtick) * GL.length) | 0] : (RF.G[i] || FABRIC[lvl]), fcol(RF, 2, RF.B[i], lvl, 9), C.light);
          continue;
        }
        put(X, Y, S.flag.G[i] || FABRIC[lvl], fcol(S.flag, 1, S.flag.B[i], lvl, sat), C.light);
      }
    }

    if (S.hop) composeHop(now, t);
    var A = S.dev, RD = S.devReal, blink = RM ? true : (Math.floor(t * 2) % 2 === 0);
    var glitchP = (riskSmooth / 100) * 0.14, gseed = Math.floor(t * 7);
    for (y = 0; y < S.devH; y++) {
      var DY = S.dy0 + y, real = RD && realRow(DY);
      for (x = 0; x < S.devW; x++) {
        i = y * S.devW + x;
        var ro = A.ro[i], DX = S.dx0 + x, c, col;
        if (ro === " ") continue;
        var dd = devD[i];
        if (dd >= 0.8) continue;
        if (dd >= 0.5) { put(DX, DY, DEBRIS[(hash(i) * 4) | 0], C.ash); continue; }
        if (dd >= 0.22) { put(DX, DY, devK[i] || "/", (ro === "g" || ro === "t") ? C.ink : C.amber); continue; }
        if (real) {
          // the device as the browser gave it away, for the burst
          ro = RD.ro[i]; c = RD.ch[i];
          if (ro === "g") continue;
          col = ro === "t" ? C.phos : (ro === "k" ? C.dim : C.ink);
          if (ro === "t" && hash(i * 13 + gtick * 977) < 0.08) c = GLITCH[(hash(i + gtick * 31) * GLITCH.length) | 0];
          put(DX, DY, c, col);
          continue;
        }
        c = A.ch[i]; col = C.ink;
        if (ro === "k") col = C.dim;
        else if (ro === "g") {
          c = " ";
          if (glitchP > 0 && hash(i * 7 + gseed * 131) < glitchP * 0.5) { c = hash(i + gseed) < 0.5 ? "." : ":"; col = C.phosDim; }
        } else if (ro === "t") {
          col = C.phos;
          if (i === A.cursor && !blink) c = " ";
          else if (glitchP > 0 && hash(i * 13 + gseed * 977) < glitchP) c = GLITCH[(hash(i + gseed * 31) * GLITCH.length) | 0];
        }
        put(DX, DY, c, col);
      }
    }

    if (scanning && !RM) {
      // a phosphor sweep while the probes run
      var sr = Math.floor((t * 9) % (rows + 8)) - 4;
      for (x = 0; x < cols; x++) for (var s2 = 0; s2 < 2; s2++) {
        y = sr - s2; if (y < 0 || y >= rows) continue;
        i = y * cols + x;
        if (bufCh[i] && bufCh[i] !== " ") bufCol[i] = s2 ? C.phosDim : C.phos;
        else if (!s2 && x % 2 === 0) { bufCh[i] = "-"; bufCol[i] = C.phosDim; }
      }
    }
  }

  function render(now) {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.globalAlpha = 1;
    ctx.fillStyle = C.stage; ctx.fillRect(0, 0, W, H);
    var se = (now - shakeAt) / 220;
    if (se < 1) { var a = shakeAmp * (1 - se); ctx.translate((Math.random() * 2 - 1) * a, (Math.random() * 2 - 1) * a); }
    ctx.font = fs + "px " + FONT; ctx.textBaseline = "top"; ctx.textAlign = "left";
    var groups = new Map(), i;
    for (i = 0; i < bufCh.length; i++) {
      var c = bufCh[i]; if (!c || c === " ") continue;
      // light theme: the flag's fabric is drawn heavier so its colour carries
      var key = (bufBold[i] ? "b" : "n") + bufCol[i], g = groups.get(key); if (!g) { g = []; groups.set(key, g); } g.push(i);
    }
    var yoff = (ch - fs) / 2;
    groups.forEach(function (g, key) {
      ctx.font = (key[0] === "b" ? "800 " : "") + fs + "px " + FONT;
      ctx.fillStyle = key.slice(1);
      for (var k = 0; k < g.length; k++) { var j = g[k]; ctx.fillText(bufCh[j], ox + (j % cols) * cw, oy + ((j / cols) | 0) * ch + yoff); }
    });
    ctx.font = fs + "px " + FONT;

    rings.forEach(function (r) {
      var q = (now - r.t0) / 380; if (q > 1) return;
      ctx.globalAlpha = 1 - q; ctx.strokeStyle = C.red; ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.arc(r.x, r.y, r.r0 + q * r.r1, 0, Math.PI * 2); ctx.stroke();
    });
    ctx.textAlign = "center"; ctx.textBaseline = "middle";
    sparks.forEach(function (s) { ctx.globalAlpha = clamp(1 - s.age / s.life, 0, 1); ctx.fillStyle = s.age < s.life * 0.35 ? C.amber : C.red; ctx.fillText(s.ch, s.x, s.y); });

    var t = now / 1000;
    bullets.forEach(function (b) {
      var tp = targetPx(b, t), p = clamp((now - b.t0) / b.dur, 0, 1);
      var x = b.sx + (tp[0] - b.sx) * p, y = b.sy + (tp[1] - b.sy) * p;
      b.trail.push([x, y]); if (b.trail.length > 14) b.trail.shift();
      ctx.fillStyle = C.red;
      for (var k = 0; k < b.trail.length - 1; k++) {
        var f = (k + 1) / b.trail.length;
        ctx.globalAlpha = f * 0.45; ctx.beginPath(); ctx.arc(b.trail[k][0], b.trail[k][1], b.rad * (0.25 + 0.6 * f), 0, Math.PI * 2); ctx.fill();
      }
      ctx.globalAlpha = 1; ctx.shadowColor = C.red; ctx.shadowBlur = 14;
      ctx.beginPath(); ctx.arc(x, y, b.rad, 0, Math.PI * 2); ctx.fill();
      ctx.shadowBlur = 0; ctx.fillStyle = C.ink; ctx.globalAlpha = 0.85;
      ctx.beginPath(); ctx.arc(x, y, b.rad * 0.35, 0, Math.PI * 2); ctx.fill();
    });

    ctx.font = "700 " + Math.round(fs * 1.25) + "px " + FONT;
    floaters.forEach(function (f) {
      var q = (now - f.t0) / 950; if (q > 1) return;
      ctx.globalAlpha = 1 - q * q; ctx.fillStyle = C.red; ctx.fillText(f.text, f.x, f.y - 10 - q * 26);
    });

    // a muzzle flash at the corner a shot leaves from
    for (var k = 0; k < 4; k++) {
      var fl = clamp(1 - (now - flashAt[k]) / 350, 0, 1), pt = cornerPt(k);
      if (fl > 0) { ctx.globalAlpha = fl; ctx.fillStyle = C.red; ctx.beginPath(); ctx.arc(pt[0], pt[1], 2 + 6 * fl, 0, Math.PI * 2); ctx.fill(); }
    }
    ctx.globalAlpha = 1; ctx.textAlign = "left"; ctx.textBaseline = "top";
  }

  var last = performance.now(), stageVisible = true;
  function frame(now) {
    var dt = Math.min(0.05, (now - last) / 1000), i;
    last = now;
    tickDecoders(now);
    drawRain(now);
    if (!S) layout();
    if (S) {
      if (pendingStart && verdict) { pendingStart = false; startRun(now); }
      riskSmooth += (risk - riskSmooth) * Math.min(1, dt * 4);
      wind.forEach(function (p) { p.x += p.sp * dt; if (p.x - p.len > cols) { p.x = -Math.random() * 10; p.y = Math.floor(Math.random() * rows); } });
      if (S.links) tickPackets(now, dt);
      if (glitch) rain.forEach(function (r) { r.y += r.sp * dt; if (r.y - r.len > rows) { r.y = -Math.random() * 6; r.sp = 9 + Math.random() * 20; } });
      if (running && queue.length && now >= nextAt) { fire(queue.shift(), now); nextAt = now + (RM ? 450 : 820); }
      for (i = bullets.length - 1; i >= 0; i--) { var b = bullets[i]; if (now - b.t0 >= b.dur) { bullets.splice(i, 1); impact(b, now); } }
      for (i = sparks.length - 1; i >= 0; i--) { var s = sparks[i]; s.age += dt; s.vy += 520 * dt; s.x += s.vx * dt; s.y += s.vy * dt; if (s.age > s.life) sparks.splice(i, 1); }
      for (i = rings.length - 1; i >= 0; i--) if (now - rings[i].t0 > 400) rings.splice(i, 1);
      for (i = floaters.length - 1; i >= 0; i--) if (now - floaters[i].t0 > 1000) floaters.splice(i, 1);
      if (running && !queue.length && !bullets.length) finishRun(now);
      if (revealAt && now >= revealAt) startReveal(now);
      if (glitch && now - glitch.t0 >= glitch.dur) endGlitch();
      else if (!glitch && dossierNow && now >= nextGlitch) startGlitch(now, 900 + Math.random() * 500);
      if (stageVisible) { compose(now); render(now); }
    }
    requestAnimationFrame(frame);
  }

  var pendingLayout = false;
  if (window.ResizeObserver) {
    var ro = new ResizeObserver(function () {
      if (pendingLayout) return; pendingLayout = true;
      requestAnimationFrame(function () { pendingLayout = false; layout(); sizeRain(); });
    });
    [cvs, hudTop, hudFoot].forEach(function (el) { if (el) ro.observe(el); });
  } else {
    window.addEventListener("resize", function () { layout(); sizeRain(); });
  }
  if (window.IntersectionObserver) {
    new IntersectionObserver(function (es) { stageVisible = es[0].isIntersecting; }).observe(cvs);
    if (revealEl) new IntersectionObserver(function (es) { rainVisible = es[0].isIntersecting; }).observe(revealEl);
  } else rainVisible = true;
  if (window.matchMedia) {
    var mq = matchMedia("(prefers-color-scheme: dark)"), onTheme = function () { readTokens(); if (S) { S.flag = flagGrid(flagCC, S.fw, S.fh); fCache.clear(); } };
    if (mq.addEventListener) mq.addEventListener("change", onTheme); else if (mq.addListener) mq.addListener(onTheme);
  }
  layout();
  if (document.fonts && document.fonts.load) document.fonts.load("14px \"JetBrains Mono\"").then(function () { layout(); }).catch(function () {});
  requestAnimationFrame(frame);
})();
