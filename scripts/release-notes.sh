#!/usr/bin/env bash
# Prints the CHANGELOG.md section of a release, followed by how to verify and
# open the binaries. Fails if the tag, Cargo.toml and CHANGELOG.md disagree.
#
# Usage: scripts/release-notes.sh TAG   (for example v0.2.0)
set -euo pipefail

tag=$1
cd "$(dirname "$0")/.."
version=${tag#v}
crate=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
if [[ "$tag" != "v$crate" ]]; then
    echo "Tag $tag does not match the version in Cargo.toml ($crate)." >&2
    exit 1
fi
for manifest in desktop/Cargo.toml enterprise/Cargo.toml; do
    if ! grep -qx "version = \"$crate\"" "$manifest"; then
        echo "$manifest does not have version $crate." >&2
        exit 1
    fi
done

notes=$(awk -v heading="## [$version]" '
    index($0, heading) == 1 { found = 1; next }
    found && /^## \[/ { exit }
    found { print }
' CHANGELOG.md)
if [[ -z "${notes//[[:space:]]/}" ]]; then
    echo "CHANGELOG.md has no section for $version." >&2
    exit 1
fi

printf '%s\n' "$notes" | sed -e '/^\[.*\]: /d' | sed -e :a -e '/^\n*$/{$d;N;ba' -e '}'
cat <<'EOF'

## Downloads

| Archive | Contents |
|---|---|
| `password-strength-checker-*` | Community edition (Apache-2.0): command-line tool and desktop application |
| `password-strength-enterprise-*` | Enterprise edition (commercial licence, 30-day evaluation): adds security policies, `audit` for CI/CD and report exports |

Each archive includes the licences, `NOTICE`, `THIRD-PARTY-NOTICES` and the privacy policy. Check a download against `SHA256SUMS`, for example with `sha256sum --check --ignore-missing SHA256SUMS`.

The binaries are not signed yet. On macOS, remove the download quarantine with `xattr -d com.apple.quarantine FILE` before opening a binary. On Windows, SmartScreen may ask for confirmation: choose **More info** and then **Run anyway**.
EOF
