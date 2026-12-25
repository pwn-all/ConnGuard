# Contributing

## Build

Linux, stable Rust 1.98 or later, a C toolchain, clang, CMake and the libpcap headers:

```sh
sudo apt-get install build-essential cmake clang pkg-config libpcap-dev
cargo build --locked --manifest-path connguard/Cargo.toml
```

The repository holds two independent crates: `connguard/` and the small one in
the root. Each has its own manifest and lock file.

## Test

```sh
# both crates
cargo test --locked --all-targets
cargo test --locked --workspace --all-targets --manifest-path connguard/Cargo.toml

# the XDP program in the kernel, attached to nothing; needs root
(cd connguard && sudo -E env "PATH=$PATH" cargo test --locked -- --ignored xdp)

# site gate, and the check page's script
python3 -m unittest discover -s integrations/nginx -p 'test_*.py'
node --test connguard/tests/guard_finish.test.cjs

# the probe in headless Chrome; needs a release build of connguard
cd connguard && cargo build --locked --release
python3 tests/browser/chrome.py --fetch
python3 -m unittest discover -s tests/browser
```

`chrome.py --fetch` puts a pinned Chrome (the headless shell and the full build)
into `target/`; without it the browser tests skip themselves. Set
`CONNGUARD_TEST_CHROME` to use an installed one in place of the headless shell.
Tests that need Firefox (`CONNGUARD_TEST_FIREFOX`) or an HTTP/3 curl skip
themselves without it. The live tests contact a server only when you set
`CONNGUARD_LIVE_URL`.

## Adding a measured location

The built-in tables of round trips (`SERVER_LOCATION=frankfurt` and others) hold for one
city each. For another one, open an issue with the server's city and provider and the
average of each probe as `CC:ms`, for example `DE:12 FR:19 US:104`, or a pull request:

1. In `connguard/src/geo_rtt.rs` give `ServerLocation` the city with its names, country
   and coordinates, and write a function like `frankfurt_profile` with a
   `band(floor, ceiling)` per country, sized as in [Built-in bands](docs/rtt-bands.md).
   Call it in `measured_profile`.
2. Add the city to the test `every_iso_country_has_a_profile`, and a test with the probes the table was sized on, like
   `frankfurt_judges_its_probes_and_its_neighbours_by_its_own_bands`.
3. Add the city and its table to `docs/rtt-bands.md`, and its name to
   `connguard/deploy/install.sh` (the head and `location_ok`).

For your own server alone, a [profile](connguard/deploy/GEO_RTT.md) needs no code.

## Adding or changing a rule

1. **Start from a capture.** State which client sends what, and keep a fixture
   in `connguard/tests/fixtures/` ([format](connguard/tests/fixtures/README.md)).
   No personal data: zero the randoms and keys, use documentation addresses.
2. **Name the people it could hit.** Carriers, corporate proxies, privacy
   extensions and assistive technology produce odd connections too.
3. **Score it in both scorers.** `bot_score.rs` and `fp_v21.rs` share helpers so
   that they agree; `flow_tests.rs` checks this on the real router.
4. **Not sure? Log it first.** Add its name to `SHADOW_RULES` and its check to the
   `shadow` list in `bot_score::merge`: judged and counted, without points.
5. **Keep the documents true.** A new code needs an entry in
   `static-web/openapi.json`, which a test checks, and in `docs/api`; a newly read or
   logged value needs a line in `docs/`.

When the probe changes, a test tells you to raise its `?v=` and pin the hash.

After a change in `connguard/pow/` or `connguard/ebpf/`, run `build.sh` there and
commit the rebuilt `static-web/guard/pow.wasm` or `ebpf/drop.bpf.o`. CI rebuilds both and
compares: use its Rust (`RUSTUP_TOOLCHAIN` in `guard-ci.yml`) with the target
`wasm32-unknown-unknown`, and the clang of its container.

Run `cargo fmt` before you open a pull request.
