#!/usr/bin/env sh
# SPDX-License-Identifier: Apache-2.0
#
# Print the digest of every image the app-scanner framework runs, so you can pin each
# one by digest (image: repo:tag@sha256:...). Scanners are high-value supply-chain
# targets: review a version bump like a code change, and pin what you reviewed.
#
#   sh app-scanner/scripts/pin-images.sh        (from this repository's root)
#
# Needs Docker with buildx. Writes nothing; paste the results into each scanner.yaml,
# worker.py (GIT_IMAGE) and the Compose override (the socket proxy).
set -eu
cd "$(dirname "$0")/../.."
images=$(grep -h '^image:' app-scanner-*/scanner.yaml | sed 's/^image: *//; s/"//g; s/@sha256:.*//')
images="$images alpine/git:v2.47.2 tecnativa/docker-socket-proxy:0.3.0"
for image in $images; do
  digest=$(docker buildx imagetools inspect "$image" --format '{{json .Manifest.Digest}}' | tr -d '"')
  echo "$image@$digest"
done
