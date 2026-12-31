#!/usr/bin/env bash
# Attach a Sigstore bundle to the image it is about, as an OCI referrer in
# the image's registry, where `cosign verify-attestation` reads it:
#
#   attach.sh IMAGE BUNDLE
#
# IMAGE is REPOSITORY@sha256:HEX. The artifact is the one actions/attest's
# push-to-registry makes, its type and annotations alike; that push demands a
# registry that asks for a login, and stock oras (on PATH) takes one that
# does and one that does not. The login, if any, is ~/.docker/config.json's.
# The registry speaks TLS, under the CA Buildah reads for it if it has one.
set -euo pipefail
image=$1 bundle=$2
case "$image" in *@sha256:[0-9a-f]*) ;; *) echo "attach.sh: not an image by digest: $image" >&2; exit 1 ;; esac
test -s "$bundle" || { echo "attach.sh: no bundle at $bundle" >&2; exit 1; }
type=application/vnd.dev.sigstore.bundle.v0.3+json
ca="${REGISTRY_CERTS:-/etc/containers/certs.d}/${image%%/*}/ca.crt"
registry=()
if [ -f "$ca" ]; then registry=(--ca-file "$ca"); fi
# oras names a file by the path it is given, and takes no absolute one.
cd "$(dirname "$bundle")"
oras attach ${registry[@]+"${registry[@]}"} --artifact-type "$type" \
  --annotation dev.sigstore.bundle.content=dsse-envelope \
  --annotation dev.sigstore.bundle.predicateType=https://slsa.dev/provenance/v1 \
  "$image" "$(basename "$bundle"):$type"
