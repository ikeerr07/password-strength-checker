#!/usr/bin/env bash
# Builds the release binaries for one platform and packs them in dist/.
#
# Usage: scripts/build-release.sh PLATFORM TARGET [TARGET...]
#   PLATFORM  Name used in the archive, such as linux-x86_64.
#   TARGET    Rust target triples. With several targets (macOS), the binaries
#             are joined into one universal binary with lipo.
#
# Produces two archives, .zip on Windows and .tar.gz elsewhere:
#   password-strength-checker-VERSION-PLATFORM     Community edition
#   password-strength-enterprise-VERSION-PLATFORM  Enterprise edition
set -euo pipefail

platform=$1
shift
targets=("$@")
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
exe=""
if [[ "$platform" == windows-* ]]; then
    exe=".exe"
fi
staging=target/release-staging
rm -rf "$staging" dist
mkdir -p "$staging" dist

# Builds the CLIs and both desktop editions for one target. The desktop
# binary has the same name in both editions, so each is copied before the
# next build replaces it.
build_target() {
    local target=$1 out="$staging/$1"
    mkdir -p "$out"
    cargo build --locked --release --target "$target" \
        -p password-strength-checker -p password-strength-enterprise -p password-strength-desktop
    local bin="target/$target/release"
    cp "$bin/password-strength-checker$exe" "$out/password-strength-checker$exe"
    cp "$bin/password-strength-enterprise$exe" "$out/password-strength-enterprise$exe"
    cp "$bin/password-strength-desktop$exe" "$out/password-strength-checker-gui$exe"
    cargo build --locked --release --target "$target" -p password-strength-desktop --features enterprise
    cp "$bin/password-strength-desktop$exe" "$out/password-strength-enterprise-gui$exe"
}

for target in "${targets[@]}"; do
    build_target "$target"
done

binaries=(password-strength-checker password-strength-enterprise
    password-strength-checker-gui password-strength-enterprise-gui)
bin_dir="$staging/${targets[0]}"
if (( ${#targets[@]} > 1 )); then
    bin_dir="$staging/universal"
    mkdir -p "$bin_dir"
    for binary in "${binaries[@]}"; do
        inputs=()
        for target in "${targets[@]}"; do
            inputs+=("$staging/$target/$binary$exe")
        done
        lipo -create -output "$bin_dir/$binary$exe" "${inputs[@]}"
    done
fi

# Copies the given binaries and the shared documents into a folder named
# after the archive, then packs it.
pack() {
    local name=$1 dir licence_extra=$2
    shift 2
    dir="$staging/$name"
    mkdir -p "$dir"
    for binary in "$@"; do
        cp "$bin_dir/$binary$exe" "$dir/"
    done
    cp LICENSE NOTICE THIRD-PARTY-NOTICES PRIVACY.md CHANGELOG.md README.md "$dir/"
    if [[ -n "$licence_extra" ]]; then
        cp "$licence_extra" "$dir/LICENSE-ENTERPRISE"
    fi
    if [[ -n "$exe" ]]; then
        (cd "$staging" && 7z a -tzip -bso0 -bsp0 "$root/dist/$name.zip" "$name")
    else
        tar -C "$staging" -czf "dist/$name.tar.gz" "$name"
    fi
}

pack "password-strength-checker-$version-$platform" "" \
    password-strength-checker password-strength-checker-gui
pack "password-strength-enterprise-$version-$platform" enterprise/LICENSE \
    password-strength-enterprise password-strength-enterprise-gui

ls -l dist
