#!/usr/bin/env bash
# The Rust pipeline's tools, fetched once per runner into its tool cache and
# checked against pinned digests before they ever run: kubectl, Trivy,
# zizmor, cargo-deny, and rustup (which installs the toolchain a workspace's
# rust-toolchain.toml names). Images are built with the runner image's own
# Buildah. Usage: tools.sh TOOL...
set -euo pipefail
cache="${RUNNER_TOOL_CACHE:-$HOME/.cache}/brokkr-pipeline"
fetch() { # name url sha256
  local file="$cache/download/$1"
  mkdir -p "$cache/download"
  if [ ! -f "$file" ] || ! echo "$3  $file" | sha256sum -c --quiet - 2>/dev/null; then
    curl --retry "${HTTP_RETRIES:-3}" --retry-connrefused --retry-all-errors --proto '=https' --tlsv1.2 \
      -fsSL -o "$file.part" "$2"
    echo "$3  $file.part" | sha256sum -c --quiet -
    mv "$file.part" "$file"
  fi
  echo "$file"
}
mkdir -p "$cache/bin"
for tool in "$@"; do
  case "$tool" in
    kubectl)
      install -m 755 "$(fetch kubectl-v1.32.2 https://dl.k8s.io/release/v1.32.2/bin/linux/amd64/kubectl \
        4f6a959dcc5b702135f8354cc7109b542a2933c46b808b248a214c1f69f817ea)" "$cache/bin/kubectl" ;;
    zizmor)
      tar -xzf "$(fetch zizmor-1.33.1.tgz \
        https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-unknown-linux-gnu.tar.gz \
        3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43)" -C "$cache/bin" zizmor ;;
    cargo-deny)
      tar -xzf "$(fetch cargo-deny-0.22.3.tgz \
        https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz \
        f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c)" -C "$cache/bin" \
        --strip-components=1 cargo-deny-0.22.3-x86_64-unknown-linux-musl/cargo-deny ;;
    rustup)
      # The rustup rustup.pin names; its proxies
      # (cargo, rustc) install the toolchain rust-toolchain.toml names on
      # first use, into this job's own RUSTUP_HOME.
      . "$(dirname "${BASH_SOURCE[0]}")/rustup.pin"
      install -m 755 "$(fetch "rustup-init-$RUSTUP_VERSION" \
        "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/x86_64-unknown-linux-gnu/rustup-init" \
        "$RUSTUP_SHA256_X86_64")" "$cache/bin/rustup"
      for proxy in cargo rustc rustdoc; do ln -sf rustup "$cache/bin/$proxy"; done
      printf '%s\n' "RUSTUP_HOME=$RUNNER_TEMP/rustup" "CARGO_HOME=$RUNNER_TEMP/cargo" >> "$GITHUB_ENV" ;;
    trivy)
      archive=$(fetch trivy-0.77.0.tgz \
        https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz \
        c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6)
      tar -xzf "$archive" -C "$cache/bin" trivy contrib/html.tpl
      echo "TRIVY_HTML_TEMPLATE=@$cache/bin/contrib/html.tpl" >> "$GITHUB_ENV"
      # Its databases, once per job and before any scan, tried again as every
      # download is: a scan never downloads them, so its timeout
      # (TRIVY_TIMEOUT) is the scan's alone.
      for database in --download-db-only --download-java-db-only; do
        for attempt in $(seq 0 "${HTTP_RETRIES:-3}"); do
          if "$cache/bin/trivy" image --quiet "$database"; then break; fi
          if [ "$attempt" -eq "${HTTP_RETRIES:-3}" ]; then exit 1; fi
          sleep $((2 ** attempt))
        done
      done
      printf '%s\n' TRIVY_SKIP_DB_UPDATE=true TRIVY_SKIP_JAVA_DB_UPDATE=true TRIVY_TIMEOUT=15m >> "$GITHUB_ENV" ;;
    *) echo "unknown tool $tool" >&2; exit 1 ;;
  esac
done
echo "$cache/bin" >> "$GITHUB_PATH"
