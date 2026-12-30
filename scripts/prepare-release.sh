#!/bin/sh
# Sets the version of all crates and dates the changelog. Changes files only;
# commit them on a branch. See CONTRIBUTING.md.
set -eu
version=${1:-}
if ! printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
    echo "usage: scripts/prepare-release.sh 1.2.3" >&2
    exit 2
fi
cd "$(dirname "$0")/.."
if ! grep -q '^## Unreleased$' CHANGELOG.md; then
    echo "CHANGELOG.md has no section 'Unreleased'" >&2
    exit 1
fi
export version
today=$(date -u +%Y-%m-%d)
export today
perl -pi -e 's/^version = "[^"]+"/version = "$ENV{version}"/; s/^(cassia-\S+ = \{ path = "[^"]+", version = )"[^"]+"/$1"$ENV{version}"/' Cargo.toml
perl -pi -e 's/^## Unreleased$/## $ENV{version} - $ENV{today}/' CHANGELOG.md
cargo update --workspace --quiet
echo "Prepared $version. Look at the changes with: git diff"
