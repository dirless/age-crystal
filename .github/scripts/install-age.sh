#!/usr/bin/env bash
# Installs the pinned upstream age release for a CI job. This is the only place
# the version and hash are set. Provenance and bump procedure (Sigsum proof
# check): AGENTS.md, "Pinned age release provenance".
set -euo pipefail
AGE_VERSION=v1.4.0
AGE_SHA256=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd

asset="age-${AGE_VERSION}-linux-amd64.tar.gz"
curl -fsSL -o "$RUNNER_TEMP/$asset" "https://github.com/FiloSottile/age/releases/download/${AGE_VERSION}/${asset}"
echo "${AGE_SHA256}  $RUNNER_TEMP/$asset" | sha256sum -c -
mkdir "$RUNNER_TEMP/age-bin"
tar -xzf "$RUNNER_TEMP/$asset" -C "$RUNNER_TEMP/age-bin"
echo "$RUNNER_TEMP/age-bin/age" >> "$GITHUB_PATH"
