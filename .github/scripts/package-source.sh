#!/usr/bin/env bash
set -euo pipefail

# Run from the checkout root with GNU tar, zstd and cargo-about 0.9.3.
out="${OUTPUT_DIR:-$PWD/dist}"
mkdir -p "$out"
out=$(CDPATH= cd -- "$out" && pwd -P)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
version=$(cargo metadata --locked --no-deps --format-version 1 |
    jq -er '.packages[] | select(.name == "shardage") | .version')
root="shardage-$version"
source_archive="$out/$root-source.tar.zst"
vendor_archive="$out/$root-vendor.tar.zst"
epoch=$(git log -1 --format=%ct HEAD)
git archive --format=tar --prefix="$root/" HEAD | zstd -q -T0 -o "$source_archive"

cd "$work"
tar --zstd -xf "$source_archive"
(
    cd "$root"
    cargo vendor --locked vendor > .cargo/vendor.toml
    notices=LICENSES.txt

    cargo-about generate --locked --fail -c .github/licenses/about.toml \
        .github/licenses/about.hbs > "$notices"

    # A failed clarification can produce a placeholder even with --fail.
    if grep "^Missing license text for " "$notices" >&2; then
        exit 1
    fi
    cp "$notices" "$out/"
)
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    -cf - "$root/vendor" "$root/.cargo/vendor.toml" "$root/LICENSES.txt" | zstd -q -T0 -o "$vendor_archive"

# Test the distributed files together without the runner's registry or build cache.
mkdir verify
cd verify
tar --zstd -xf "$source_archive"
tar --zstd -xf "$vendor_archive"
cd "$root"
cmp LICENSES.txt "$out/LICENSES.txt"
CARGO_HOME="$work/cargo" cargo build --release --frozen --config .cargo/vendor.toml \
    --config "profile.release.trim-paths='object'"
