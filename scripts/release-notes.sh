#!/bin/sh
# Prints the changelog of one version; fails if there is none.
set -eu
cd "$(dirname "$0")/.."
awk -v version="$1" '
    /^## / { inside = ($2 == version); next }
    inside { print; if (NF) found = 1 }
    END { exit !found }
' CHANGELOG.md
