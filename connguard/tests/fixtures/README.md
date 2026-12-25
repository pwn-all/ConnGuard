# Captured fixtures

Test data, not an allow-list. The server never reads these files, and no
per-version Firefox or Chromium JA4 table may be built from them: a curated
hash feed goes stale with every release. `stack_fp::captured` pins what each
hello parses to; the tests say which facts the scorers rely on.

## Format

- `<name>_client_hello.hex`: one line, one TLS record: the 5-byte record header
  and the whole ClientHello, as the client sent it. The listener's tap
  (`hello_tap`) reads through `tls_fp::HelloStream`, which joins a hello sent
  over several records into the same handshake bytes before parsing them. SNI
  `localhost` unless noted (Safari's from testssl.sh: `testssl.sh`;
  `chrome155_ws`: none, an IP literal).
- `<name>_quic_client_hello.hex`: the bare ClientHello from the reassembled
  CRYPTO stream of a QUIC first flight, a host name as SNI. Clients: Chrome for
  Testing 113 and 155 (`chrome113_full`, `chrome155_full`), chrome-headless-shell
  120, 131, 142 and 155 (`chrome<N>_headless_shell`), Firefox 158, curl 8.14.1
  with OpenSSL 3.5 (`curl8.14_openssl3.5`), curl_cffi 0.16.3
  (`curlcffi0163_<target>`), quic-go 0.54, quinn 0.11, and the iOS ones below.
- `<name>_h3_control_stream.hex`, `<name>_h3_headers.hex`: see "HTTP/3 request
  prefaces".
- `chrome155_h2_prefix.hex`: Chrome 155's HTTP/2 connection preface.
- `*.jsonl`: one JSON object per case. `*.json`: one JSON document.

Nothing in them is personal: the PSK identities (`firefox158_resumed`,
`chrome155_full_resumed`, `chrome155_ws`, `chrome155_ws_client_hello_resumed`)
are tickets from throwaway local servers' keys. "Loopback" below means client
and server ran on one Debian 13 x86_64 machine.

## TCP hellos (loopback)

| Fixture | Client | Build | Source | JA4 |
|---|---|---|---|---|
| `firefox158` | Firefox 158.0.1 | BuildID 20261019185856 | archive.mozilla.org release tarball, linux-x86_64 | `t13d1517h2_8daaf6152771_3cbfd9057e0d` |
| `firefox158_resumed` | same, PSK resumption | same | same | `t13d1517h2_8daaf6152771_e6dcd7ae0a9e` |
| `firefox158_rfp` | same, `privacy.resistFingerprinting` | same | same | `t13d1517h2_8daaf6152771_3cbfd9057e0d` |
| `firefox158_tls12` | same, `security.tls.version.max` 3 | same | same | `t12d1211h2_d34a8e72043a_810e2f290f6f` |
| `firefox158_hardened_h1` | same, hardened profile (below) | same | same | `t13d1015h1_d8a25a6f0155_bb4a5289efab` |
| `firefox153esr` | Firefox 153.5.1esr | 20261019143936 | same | `t13d1617h2_86a278354501_3cbfd9057e0d` |
| `firefox140esr` | Firefox 140.17.0esr | 20260922124338 | same | `t13d1717h2_5b57614c22b0_3cbfd9057e0d` |
| `firefox128esr` | Firefox 128.14.0esr | 20250811113756 | same | `t13d1715h2_5b57614c22b0_5c2c66f702b0` |
| `firefox115esr` | Firefox 115.43.1esr | 20261019140107 | same | `t13d1715h2_5b57614c22b0_3d5424432f57` |
| `torbrowser15` | Tor Browser 15.0.26 (Firefox 140.17.0) | 20261020213900 | dist.torproject.org, linux-x86_64 | `t13d1715h2_5b57614c22b0_a54fffd0eb61` |
| `seamonkey25324` | SeaMonkey 2.53.24, `general.useragent.compatMode.strict-firefox` | linux-x86_64 release | seamonkey-project.org | `t13d1614h2_d1b8a65e4a1b_d267a5f792d4` |
| `chrome155` | chrome-headless-shell 155.0.8059.84 | Chrome for Testing | googlechromelabs.github.io/chrome-for-testing | `t13d1516h2_8daaf6152771_806a8c22fdea` |
| `chrome155_full` | Chrome for Testing 155.0.8059.84, `--disable-field-trial-config` | same | same | `t13d1517h2_8daaf6152771_cb7bf5808d99` |
| `chrome155_full_resumed` | Chrome for Testing 155.0.8059.84 (default field trials), PSK resumption | same | same | `t13d1519h2_8daaf6152771_3d1b1b7bef36` |
| `edge156` | Microsoft Edge 156.0.4314.42 | `microsoft-edge-stable` 156.0.4314.42-1 | packages.microsoft.com .deb | `t13d1516h2_8daaf6152771_806a8c22fdea` |
| `brave198` | Brave 1.98.60 (Chromium 156) | linux-amd64 zip | github.com/brave/brave-browser releases | `t13d1516h2_8daaf6152771_806a8c22fdea` |
| `curlcffi0163_chrome150` | curl_cffi 0.16.3, `impersonate="chrome150"` | PyPI wheel | pypi.org | `t13d1516h2_8daaf6152771_806a8c22fdea` |
| `curlcffi0163_chrome131` | curl_cffi 0.16.3, `impersonate="chrome131"` | same | same | `t13d1516h2_8daaf6152771_02713d6af862` |
| `curlcffi0163_firefox147` | curl_cffi 0.16.3, `impersonate="firefox147"` | same | same | `t13d1717h2_5b57614c22b0_3cbfd9057e0d` |
| `curl814` | curl 8.14.1, OpenSSL 3.5.7 | Debian 13 | apt | `t13d3013h2_1d37bd780c83_8537cf56674e` |
| `python313` | Python 3.13.5 `urllib`, OpenSSL 3.5.7 | Debian 13 | apt | `t13d301200_1d37bd780c83_ecd0401ec68b` |
| `node2220` | Node 22.20.0 `https.get`, OpenSSL 3.5.2 | nodejs.org tarball | nodejs.org | `t13d521100_b262b3658495_8e6e362c5eac` |
| `go124` | Go 1.24.4 `net/http` (`ForceAttemptHTTP2`) | Debian 13 | apt | `t13d1311h2_f57a46bbacb6_e7c285222651` |
| `wget125` | GNU Wget 1.25.0, GnuTLS 3.8.9 | Debian 13 | apt | `t13d291300_723694b0fccc_899037bd0b8c` |

The hardened profile turns off HTTP/2, delegated credentials, ML-KEM, the P-256
key share, 0-RTT, session identifiers and six `security.ssl3.*` suites, sets ECH
GREASE to 100 and turns on resistFingerprinting.

### Recipe

1. A localhost certificate and a server:
   `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=localhost -days 1 -keyout key.pem -out cert.pem`,
   then `openssl s_server -accept 127.0.0.1:UPSTREAM -cert cert.pem -key key.pem -www -quiet`
   (`-WWW` with a directory instead, for the Firefox resumption below).
2. The recorder in front of it:
   `python3 tests/browser/capture_hello.py PORT UPSTREAM caps.jsonl --label NAME --fixture tests/fixtures/NAME_client_hello.hex [--resumed]`.
   It writes the first hello that came in one record (`single_record`) and whose
   `has_psk` matches `--resumed`; a hello split over records is flagged and never
   written. `tests/browser/test_capture_hello.py` covers it.
3. Point one client at `https://localhost:PORT/`, one run at a time, each on a
   fresh profile (browsers headless, with `--user-data-dir` / `-profile`).
   Turn app updates off: an ESR install updates itself. The profile's
   `compatibility.ini` names the version that ran.
4. Firefox resumption: accept the certificate through `cert_override.txt` in the
   profile, serve a page from `s_server -WWW` that fetches a second resource
   after a delay of 2.5 s, and take the second connection (`--resumed`).
5. Tor Browser: `extensions.torlauncher.start_tor=false`, `network.proxy.type=0`,
   `network.proxy.socks_remote_dns=false` and
   `network.proxy.allow_hijacking_localhost=false` in `user.js`, so it talks to
   loopback directly.

Never capture from a real network interface: visitors' traffic is not recorded.

## WebSocket connections' hellos

A WebSocket gets its own connection, which offers only `http/1.1` and no ALPS.

- `chrome155_ws`: full Chrome for Testing 155.0.8059.84 (new headless, default
  field trials) opening `wss://127.0.0.1:PORT/ws` from a page it loaded from the
  same server, captured on loopback by a TCP proxy in front of `s_server`. It
  resumes the page's session (PSK). JA4 `t13i1517h1_8daaf6152771_82f8dfb593d8`.
  Pinned by `tls_fp::tests::captured_hellos_carry_their_stacks_extension_marks`.
- `chrome155_ws_client_hello_full` and `chrome155_ws_client_hello_resumed`: the
  same Chrome opening three `wss://HOST:PORT/ws` connections at once, as the
  probe does, from a page loaded over plain HTTP, standing in for an HTTP/3 page
  load (no TLS connection over TCP before the WebSockets). HOST is mapped to
  127.0.0.1 with `--host-resolver-rules` and is the hellos' SNI; the server is a
  Python TLS server offering `http/1.1`. One fresh hello,
  `t13d1517h1_8daaf6152771_2295c334e001`, and one resumed (PSK),
  `t13d1518h1_8daaf6152771_82f8dfb593d8`; both GREASE, brotli certificate
  compression.

The headless shell (`t13d1515h1`/`t13d1516h1`), Edge 156 and Brave send the same
cipher hash, ALPN and marks. None of the three fixtures is in
`stack_fp::captured`, whose hellos are judged as a connection's own (Chromium's
always offers h2 first): `stack_fp::captured::CHROME155_WS` holds the last two,
and an HTTP/3 `/me` judges them by their cipher set only
(`stack_fp::ja4_mismatch`, `own_connection` false).

## Chrome with fewer cipher suites

`chrome155_full_blacklist_client_hello.hex` and
`chrome155_ws_client_hello_blacklist.hex`: Chrome for Testing 155.0.8059.84 (new
headless, default field trials) run with
`--cipher-suite-blacklist=0xc013,0xc014,0x009c,0x009d,0x002f,0x0035`, as an
admin or a hardening guide may, captured with the recipe above. Nine suites are
left (the TLS 1.3 three and the six ECDHE AEAD ones, rustls's nine too, though
its default hello adds the renegotiation SCSV `0x00ff`), all of them Chromium's:
JA4 `t13d0918h2_f91f431d341e_4980c97edce0` for the page's own connection (SNI
`localhost`, h2 first, ALPS, GREASE) and `t13d0917h1_f91f431d341e_2295c334e001`
for a WebSocket opened by a `data:` page (`http/1.1` only, no ALPS). The
headless shell ignores the switch and sends its 15 suites (`8daaf6152771`).
`stack_fp::ja4_mismatch` judges a Chromium UA by its suite set (Chrome 155's 15
and `0x000a`), so these pass and one added suite fires.

## A DPI bypass's decoy hello (third party)

`goodbyedpi_fake_client_hello.hex`: the `fake_https_request` bytes from
GoodbyeDPI's `src/fakepackets.c` (https://github.com/ValdikSS/GoodbyeDPI,
master), the decoy its default mode sends with a broken TCP checksum and again
10,000 bytes before the connection's sequence number. One 517-byte record
(version `0x0301`), SNI `www.w3.org`, no GREASE: JA4
`t13d1714h2_95e1cefdbe28_d267a5f792d4`. The kernel drops both copies, so it
never reaches the listener; `flow_tests::dpi_bypass_decoy_hello_is_not_scored`
replays it to the sniffer, which must not read it.

## A hello split over TLS records

`openssl_frag512.hex`: the ClientHello of `openssl s_client -max_send_frag 512`
(OpenSSL 3.5, Debian 13, no ALPN, a host name as SNI) as sent to a loopback
recorder: four records (version `0x0301`) of 512, 512, 512 and 16 bytes carrying one
1,552-byte ClientHello. JA4 `t13d301200_1d37bd780c83_ecd0401ec68b`, the same as
its hello in one record (Python's `urllib` on the same OpenSSL).
`tls_fp::tests` joins it with `HelloStream`; `tests/browser/test_tcp_hello.py`
sends a fresh one to the listener.

## Safari hellos from testssl.sh (third party)

From testssl.sh 3.3dev `etc/client-simulation.wiresharked.txt` (commit
`56697cee48`, https://github.com/testssl/testssl.sh), Wireshark captures of
Safari. To regenerate, take each entry's `handshakebytes` and zero the client
random, the session ID and every key_share `key_exchange`, so only protocol code
points and lengths remain; the JA4 is unchanged. The `ua` in
`stack_fp::captured` is Safari's own UA shape for that version, not captured
with the hello.

| Fixture | testssl.sh entry | JA4 |
|---|---|---|
| `safari154_macos` | Safari 15.4 (macOS 12.3.1) | `t13d2014h2_a09f3c656075_14788d8d241b` |
| `safari184_ios` | Safari 18.4 (iOS 18.4) | `t13d2014h2_a09f3c656075_e42f34c56612` |
| `safari264_macos` | Safari 26.4 (macOS 26.4) | `t13d2013h2_a09f3c656075_7f0f34a4126d` |
| `safari264_ios` | Safari 26.4 (iOS+iPadOS 26.4) | `t13d2013h2_a09f3c656075_7f0f34a4126d` |

Safari 18.4 on macOS 15.4 has the iOS 18.4 JA4. Of the older entries in the
same file (not pinned), Safari 12.1 on iOS 12.2 and 13.0 on macOS 10.14.6 send
no GREASE and 26 suites (`2802a3db6c62`), and 12.1 on macOS 10.13.6 offers no
TLS 1.3 at all.

## iOS Safari hellos

Handshakes of iPhones opening a test page, captured with their users' consent;
no address was kept. The client random, the legacy session ID and every
key_share `key_exchange` are zeroed and the SNI host name is replaced with a
same-length `example.com` name; the JA4 is unchanged. TCP fixtures are one TLS
record, QUIC ones the bare ClientHello. To regenerate, open a page of a local
server from your own device, record the hello and apply the same edits.

| Fixture | Client | Role | JA4 / JA4q |
|---|---|---|---|
| `safari270_ios` | iOS Safari 27.0 | the page's own connection (h2, http/1.1) | `t13d2013h2_a09f3c656075_7f0f34a4126d` |
| `safari270_ios_ws` | iOS Safari 27.0 | a `/ws` connection (http/1.1 alone) | `t13d2013h1_a09f3c656075_7f0f34a4126d` |
| `safari270_ios_quic` | iOS Safari 27.0 | the page over HTTP/3 | `q13d0311h3_55b375c5d22e_f2a83c8e78ae` |
| `webkit_ios18_ws` | an iOS 18 WebKit app (its UA is not Safari's own shape) | a `/ws` connection | `t13d2014h1_a09f3c656075_e42f34c56612` |
| `webkit_ios18_quic` | the same app | the page over HTTP/3 | `q13d0311h3_55b375c5d22e_f2a83c8e78ae` |

- Safari 27.0's page hello is 26.4's JA4. Its `/ws` hello offers `http/1.1`
  alone and is otherwise the page hello: the same 20 suites (3DES among them),
  extensions and GREASE. Safari sends that same hello for page requests to a
  host whose h2 it has given up on, so `stack_fp::ja4_mismatch` judges WebKit by
  its cipher hash alone.
- iOS 18's `/ws` hello is the 18.4 page JA4 (`safari184_ios`) with `http/1.1`.
- Over QUIC: GREASE in the cipher suites, extensions, groups and versions; one
  fixed extension order
  (`0000,000a,0010,0005,000d,0012,0033,002d,002b,0039,001b`, GREASE first and
  last), neither ascending nor shuffled; transport parameters without a GREASE
  parameter or `version_information` (`g0v0r0`), in an order that changes per
  connection, some with a private `0xff080808`. iOS 18's differ (no
  `max_idle_timeout`, `initial_max_streams_uni` 103 instead of 8). The ML-KEM
  key share makes Safari 27.0's hello span two 1200-byte Initials. The HTTP/3
  preface class is `m,s,a,p|G3`.

`curlcffi0163_safari260ios_quic`: curl_cffi 0.16.3,
`impersonate="safari260_ios"` with `http_version=V3ONLY`, captured on loopback
against a UDP sink (`safari260` and `safari184_ios` send the same structure).
Safari's JA4q and extension order, but no GREASE anywhere and a
`version_information` parameter (`g0v1r0`). `stack_fp::webkit_quic_mismatch`
reads the missing GREASE under an iOS Safari 18-27 UA.

## What the captures show

- GREASE is Chromium's and Safari's: Chrome, Edge and Brave send it in cipher
  suites, extensions, supported_versions, groups, key shares and
  `signature_algorithms` (a new value per connection there, which JA4 drops).
  Firefox 115-158 and Tor Browser 15 send no GREASE anywhere, and no ALPS.
  Chromium sends ALPS under the new codepoint `0x44cd`.
- Chrome's extension count varies: `0x12e0` comes only from
  `fieldtrial_testing_config` (full Chrome for Testing applies it by default,
  the headless shell only when asked to), and full Chrome for Testing sends
  `0xca34` by default (not the headless shell, Edge 156 or Brave 1.98). A PSK
  resumption adds one more. So JA4_a's extension digits and JA4_c move within
  one build.
- Firefox resumption swaps `session_ticket` (`0x0023`) for `pre_shared_key`
  (`0x0029`, last): the count stays 17, JA4_c changes.
- Firefox 158 sends Chromium's exact 15 cipher suites: its JA4_b is Chromium's
  `8daaf6152771`, so the cipher hash cannot tell them apart. ESR 153 has 16
  suites, ESR 140 and older 17: the suite set drifts with the 4-week releases.
- Firefox's cipher list follows prefs and enterprise policy: four
  `security.ssl3.*_sha` CBC prefs set to false give `t13d1117h2_47af8f603342`.
  Groups, PQ and ALPN are settings too.
- Tor Browser 15 drops `session_ticket` and `psk_key_exchange_modes`, so it is
  not its ESR 140 base (one connection captured).
- curl_cffi 0.16.3 reproduces browsers' JA4s (chrome150 = Edge 156 = Brave 1.98
  = headless shell; firefox147 = Firefox 140 ESR) but its chrome target sends no
  GREASE in `signature_algorithms`.
- Every Safari 15.4-27.0 hello here sends GREASE (no ALPS), offers h2 first on a
  page connection (`http/1.1` alone on a WebSocket one) and the same 20 cipher
  suites (`a09f3c656075`), 3DES `0x000a`/`0xc008`/`0xc012` among them, and
  lists signature algorithm `0x0805` twice (Safari 13 did too). 15.4 and 18.4
  pad the hello to 512 bytes (`0x0015`); 26.4 adds the X25519MLKEM768 key
  share, drops the padding and TLS 1.0/1.1.
- Extension markers (`tls_fp::MARK_*`): `record_size_limit` (`0x001c`) in
  every Firefox, Tor and SeaMonkey hello (the TLS 1.2 cap and the hardened
  profile included), in curl_cffi's firefox147 and in GnuTLS's (wget), in no
  Chromium, Safari, OpenSSL, Node or Go one; `delegated_credentials`
  (`0x0022`) in the same ones except SeaMonkey, wget, the TLS 1.2 cap and the
  hardened profile. ALPS in every Chromium and curl_cffi chrome hello that
  offers h2 (not the WebSocket ones), in no other. Under a Firefox UA,
  `stack_fp::ja4_mismatch` judges `record_size_limit` and ALPS.
  compress_certificate: Chromium brotli; Firefox 158, ESR 153 and 140 and Tor
  zlib, brotli and zstd; ESR 128 and 115 none; Safari zlib; OpenSSL 3.5 (curl,
  Python) zlib and zstd; Node and Go none. Over QUIC, Chrome 113, 120 and 131
  send ALPS as `0x4469`, 142 and 155 as `0x44cd`, curl_cffi's chrome150
  `0x44cd`; quinn and quic-go send none of the markers, curl (OpenSSL 3.5) and
  Firefox 158 no ALPS. Under a Chromium UA, `stack_fp::quic_alps_mismatch`
  judges its absence.
- Extension order: every Chromium hello, over TCP (Chrome, Edge 156, Brave
  1.98) and over QUIC (Chrome 113-155), is permuted, none ascending; Firefox
  158's QUIC hello is shuffled by NSS with `0x0039` and `0xfe0d` last. No
  pinned hello lists its extensions in ascending order except curl_cffi's
  chrome150 QUIC one (`tls_fp::ClientHello::extensions_ascending`).

## HTTP/3 request prefaces (loopback)

- `<name>_h3_control_stream.hex`: the client's control stream as received in
  its first seconds (stream type, SETTINGS, then GREASE and PRIORITY_UPDATE
  frames where sent).
- `<name>_h3_headers.hex`: the payload of the HEADERS frame of the client's
  first request on the connection (QPACK field section; Required Insert Count 0,
  as the observer advertises no dynamic table, like h3 0.0.8).

Captured with a quic-go based observer (not in this repository) that sends h3
0.0.8's SETTINGS: Chrome forced onto QUIC with `--origin-to-force-quic-on`, the
others pointed at it directly. `src/h3_tap.rs` and `stack_fp::h3_mismatch` pin
them.

| Fixture | Client | SETTINGS | Pseudo order |
|---|---|---|---|
| `chrome120_headless_shell` | chrome-headless-shell 120.0.6099.109 | `1:65536;6:262144;7:100;51:1;G` | `m,a,s,p` |
| `chrome155_headless_shell` | chrome-headless-shell 155.0.8059.84 | same | `m,a,s,p` |
| `chrome155_full` | Chrome for Testing 155.0.8059.84 (second connection) | same | `m,a,s,p` |
| `curl8.14` | curl 8.14.1 `--http3-only` (OpenSSL 3.5 QUIC, nghttp3) | `6:4611686018427387903;1:0;7:0` | `m,s,a,p` |
| `curlcffi0163_chrome142` | curl_cffi 0.16.3, `impersonate="chrome142"` | as curl | `m,a,s,p` |
| `curlcffi0163_chrome146` | curl_cffi 0.16.3, `impersonate="chrome146"` | as Chrome | `m,a,s,p` |
| `quinn0.11` | quinn 0.11 with h3 0.0.8 (client) | `G;6:4611686018427387903;8:0;…` | `m,s,a,p` |
| `quic-go0.54` | quic-go 0.54 `http3` client (HEADERS only) | not captured | `a,m,p,s` |

`G` is a GREASE setting (`0x1f·N+0x21`); its id and value change per
connection.

## QUIC first flights (UDP payloads, loopback)

- `chrome155_quic_initials.hex`: Chrome 155's two 1250-byte v1 Initials, one
  per line (JA4q `q13d0311h3_55b375c5d22e_653d80c3fe9d`).
- `firefox158_quic_gso_first_flight.hex`: Firefox 158's first flight as UDP GRO
  merges it, one 2504-byte payload of two 1252-byte datagrams, each an Initial
  padded with zero bytes outside the QUIC packet.
- `quinn0.11_quic_initials.hex`: quinn 0.11's two 1200-byte Initials, one per
  line.
- `quic-go0.54_v2_initial_datagram.hex` and `…datagram2.hex`: quic-go 0.54's
  client with `Versions: [Version2]` against a UDP sink, its two 1280-byte v2
  Initials (CRYPTO `(75, 1168) (0, 67)` and `(67, 8) (1243, 242)`; JA4q
  `q13d0312h3_55b375c5d22e_c183556c78e2`). quinn 0.11 does not complete v2, so
  such a client never reaches `/me` on v2.
- `curlcffi0163_chrome150_quic_initials.hex`: curl_cffi 0.16.3's two 1200-byte
  v1 Initials, one per line, packet numbers 0 and 1. Its ClientHello is
  `curlcffi0163_chrome150_quic_client_hello.hex` (1691 bytes, the CRYPTO
  stream's first message, the SNI host name at offset 60).

### curl_cffi over QUIC

The curl_cffi 0.16.3 PyPI wheel,
`requests.get("https://HOST:PORT/", impersonate="chrome150", http_version=CurlHttpVersion.V3ONLY, curl_options={CurlOpt.RESOLVE: ["HOST:PORT:127.0.0.1"]})`,
against a Python UDP socket on `127.0.0.1:PORT` that never answers. The
chrome150 hello is Chrome's in every fact the other rules read: JA4q
`q13d0311h3_55b375c5d22e_653d80c3fe9d` (Chrome 142 and 155 headless shell's),
marks ALPS_NEW and CC_BROTLI, no TLS GREASE, transport parameters `g1v1r1`
with quiche's ids and values (in a new order per connection), DCID 8 and SCID 0
bytes, a CRYPTO stream split and reordered like quiche's chaos protection. It
differs in 1200-byte datagrams (Chrome: 1250), a first packet number of 0
(Chrome: 1) and its extensions, which the chrome146, chrome150 and `chrome`
targets sort by codepoint: `0000 000a 000d 0010 001b 002b 002d 0033 0039 44cd
fe0d`. Its chrome131 and chrome142 targets permute them but send ngtcp2's own
transport parameters (`g0v1r0`) and 20-byte connection IDs.

## TCP SYNs and IP fragments (Ethernet frames)

- `linux612_chrome155_syn_v4.hex` and `…_v6.hex`: Chrome 155's SYNs from a
  Linux 6.12 host, one per line (recipe in
  `p0f_fp::current_linux_chrome_syns_are_unix`), the source address rewritten to
  a documentation one. IPv4: DF set, IP-ID 11845, no ECN.
- `linux612_ecn_syn_retransmit.hex`: a Linux 6.12 SYN and its first
  retransmission, one per line, from a throwaway netns with
  `net.ipv4.tcp_ecn=1` connecting to an address routed into a dummy device
  (10.9.9.1 → 10.9.9.2:443), captured there with tcpdump. The first SYN asks for
  ECN (ECE|CWR); the retransmission (`tcp_ecn_fallback=1`) does not. DF set,
  IP-ID 37275 then 37276.
- `linux612_decoy_syn_cases.jsonl`: one JSON line per case, a Linux 6.12.113
  client in a throwaway netns (10.79.0.2) whose `connect()` to a Python listener
  (10.79.0.1:443, 40 ms netem delay on the server's veth) runs beside
  Windows-layout decoy SYNs (MSS, NOP, WS 8, NOP, NOP, SACK; TTL 128; other
  ISNs) sent from a raw socket on the same port: a decoy after the real SYN, two
  after it, one before it, one with a broken TCP checksum before it, one on the
  established connection. `frames` are what the sniffer's filter keeps (client
  to port 443) from the first SYN through the first data segment, as captured by
  tcpdump on the server's veth, `gap_us` the capture gaps before each; `isn` is
  the ISN the accepted connection's SYN-ACK acknowledged and `rtt_us` the gap
  from that SYN's last copy to its handshake ACK. Pinned by
  `p0f_fp::every_measured_decoy_syn_case_keeps_the_syn_linux_answered`.
- `linux612_fragment_cases.jsonl`: one JSON line per case, a TCP SYN in IP
  fragments (IPv4, or IPv6 when `v6`) sent to a listener on Linux 6.12.113 in a
  throwaway netns. `frames` are the fragments in the order sent, `gap_us` the
  wait before each, `accepted` whether the kernel answered with a SYN-ACK.
  Pinned by `p0f_fp::every_measured_fragment_case_completes_as_linux_does`.
- `linux612_ping6_frag.hex`: a Linux 6.12 `ping6` echo request in two IPv6
  fragments (offsets 0 and 1448), one per line.

## Request headers (Fetch Metadata)

`fetch_metadata_requests.json`: request headers in wire order, pseudo-headers
dropped and names lower-cased, as a header-logging HTTPS server (h2 and
HTTP/1.1; the Firefox runs plain HTTP/1.1 on 127.0.0.1) receives them on
loopback.

- `browsers`: 17 Chromium runs (Chrome for Testing 155.0.8059.84 full and
  headless shell, h2 and HTTP/1.1, puppeteer-extra-plugin-stealth 2.11.2,
  puppeteer/CDP User-Agent overrides, a CDP extra Upgrade-Insecure-Requests
  header, Brave and Edge on Chromium 156) and 4 Firefox 153 runs, each loading a
  page whose script makes the probe's requests (`fetch` GET and POST of `/me`, a
  plain GET, a POST of its report, a `sendBeacon` and a WebSocket); static
  subresources are left out.
- `clients`: curl_cffi 0.16.3 impersonations and python-requests 2.32.3 POSTing
  `/me` with only the `same-origin`/`cors`/`empty` tuple added, and which rule
  each breaks.
- `origin_off`: Firefox 158 (headless, plain HTTP/1.1) with the user pref
  `network.http.sendOriginHeader` = 0: the probe's GET and POSTs keep the tuple
  but carry no `Origin`, so the `Origin` rule skips Firefox UAs.
- `shapes`: HTTP clients with their default headers under a browser UA, and the
  shape each sends instead of the tuple: curl_cffi 0.16.3 `impersonate="chrome"`
  (Chrome 150) and `"chrome131"` POSTing `/me` and GETting `/` (a navigation's
  tuple on every request, libcurl-impersonate's defaults); python-requests
  2.32.3, Go `net/http` and curl 8.14.1 (`--compressed`) POSTing `/me` with a
  Chrome 155 UA (no `Sec-Fetch-*`); Node 22 `fetch` with the same UA (a lone
  `Sec-Fetch-Mode: cors`, another shape).

`web_service::captured_requests_follow_the_fetch_metadata_rules` pins them.

`page_navigation_fetch_metadata.json`: every request for a page (`GET /`) that
Chrome for Testing 155.0.8059.84 (full, `--headless=new`, and the headless
shell, over CDP) and Firefox 158 (headless, over Marionette) make on loopback
against a plain HTTP/1.1 header logger on 127.0.0.1 (a potentially trustworthy
origin, so Fetch Metadata is sent) whose other site is `localhost`, with the
server's own `Referrer-Policy`, CSP `frame-ancestors` and `no-store`. Only the
`Sec-Fetch-*`, `Sec-Purpose`, `Referer`, `Origin` and User-Agent headers, in
wire order.

- `browsers` (81, each with its `scenario`): typed, from a bookmark (Chrome),
  `Page.navigate` with a referrer (Chrome), a same-origin and a cross-site link
  clicked, in a new tab and by middle click, a script's navigation without
  activation, a form, reloads (browser and `location.reload()`, after a typed
  and a linked load), history back and forward, an iframe, an `<img>`,
  `<link rel=prefetch>` from either site, speculation-rules prefetch and
  prerender (Chrome), a page's `fetch()` from either site, and an extension's
  background fetch (an MV3 service worker in Chrome, a temporary MV2 add-on in
  Firefox).
- `clients`: Node 22 `fetch` and Python 3.13 `urllib` with a Chrome 155 UA, and
  curl_cffi 0.16.3 `chrome150`.
- `header_stripping_extension`: full Chrome with an MV3 extension whose
  declarativeNetRequest rule removes `Sec-Fetch-*` from top-level navigations,
  typed.

`web_service::page_fetch_metadata_is_judged_where_every_browser_agrees` pins
them.

## Guard tokens

`guard_protocol.json`: a public test vector of the guard's tokens with a
predictable key, not a capture. `src/guard.rs` and
`integrations/nginx/test_guard_gate.py` both check it.

## Not captured

Firefox 0-RTT (`early_data`), Android GeckoView, distro builds on system NSS
(crypto-policies, FIPS), Nimbus TLS rollouts, Firefox Beta and Nightly, Mullvad
Browser, other forks with `Firefox/` in the UA (Pale Moon, Basilisk, KaiOS,
Servo), stable (non-CfT) Chrome, any HTTP/2 preface but Chrome 155's, and Tor
Browser's stability across connections of one build. For WebKit: Safari 15.4-16
on iOS 15/16 and on macOS Catalina/Big Sur, Safari 27 on macOS, Lockdown Mode,
resumed (PSK) hellos, other iOS browsers (CriOS, FxiOS, EdgiOS) and Safari's
HTTP/2 preface.
