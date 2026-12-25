#!/usr/bin/env bash
# The archive of a release: the committed files with the built binary, for install.sh --prebuilt.
# Run by .github/workflows/release.yml in Debian 12, so that the binary runs with its glibc and newer ones:
#   docker run --rm -v "$PWD:/src" -w /src rust:1-slim-bookworm connguard/deploy/release.sh v0.3.0
set -euo pipefail

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' connguard/Cargo.toml)
[ "${1:-}" = "v$version" ] || { echo "tag '${1:-}', but connguard/Cargo.toml says $version" >&2; exit 1; }

apt-get update -q
apt-get install -qy --no-install-recommends git build-essential cmake clang pkg-config libpcap-dev >/dev/null
export CARGO_TARGET_DIR=/tmp/target
tree=/tmp/ConnGuard
mkdir -p "$tree" dist
git -c safe.directory="$PWD" archive HEAD | tar -x -C "$tree"

cargo build --locked --release --manifest-path "$tree/connguard/Cargo.toml"
install -D -m 755 -t "$tree/connguard/target/release" /tmp/target/release/axum-static-https

# The licenses of what is linked into the binary ask for their text beside it.
{
  cat "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html"
  cargo tree --locked -e normal --prefix none -f '{p}|{l}' --manifest-path "$tree/connguard/Cargo.toml" |
    sed 's/ (\*)$//' | sort -u | while IFS='|' read -r package license; do
    read -r name number _ <<<"$package"
    printf '\n==== %s %s: %s\n' "$name" "$number" "$license"
    find "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"$name-${number#v}" -maxdepth 1 -type f \
      \( -iname 'licen[sc]e*' -o -iname 'copying*' -o -iname 'notice*' \) -exec cat {} + 2>/dev/null || true
  done
} >"$tree/licenses/linked-crates.txt"

tar -C /tmp --owner=0 --group=0 -czf dist/connguard-linux-x86_64.tar.gz ConnGuard
