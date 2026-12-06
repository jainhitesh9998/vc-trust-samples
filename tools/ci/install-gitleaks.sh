#!/bin/sh
# Installs the pinned gitleaks release binary (linux x64) into DIR and checks
# it against the sha256 published in that release's checksums file
# (gitleaks_<version>_checksums.txt).  Used by both workflows, so the pin lives
# in one place.
#
#     sh tools/ci/install-gitleaks.sh "$RUNNER_TEMP"
set -eu

GITLEAKS_VERSION="8.30.1"
GITLEAKS_SHA256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"

dest="$1"
archive="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
url="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${archive}"

curl -fsSLo "$dest/$archive" "$url"
echo "${GITLEAKS_SHA256}  $dest/$archive" | sha256sum -c -
tar -xzf "$dest/$archive" -C "$dest" gitleaks
"$dest/gitleaks" version
