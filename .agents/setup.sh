#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

REQUIRED_GO="1.26.12"
GOLANGCI_VERSION="2.12.2"
KUBECTL_VERSION="v1.38.0"
HELM_VERSION="v4.3.3"
PYYAML_VERSION="6.0.3"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64) GO_ARCH="amd64" ;;
  aarch64|arm64) GO_ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

# Ensure user-local bin directories exist and persist on PATH for non-interactive shells.
mkdir -p "$HOME/.local/bin"
if [ -f "$HOME/.bashrc" ]; then
  sed -i '/case \$- in/,/esac/d' "$HOME/.bashrc" 2>/dev/null || true
fi
PATH_EXPORT='export PATH="$HOME/.local/go/bin:$HOME/.local/bin:$PATH"'
if ! grep -qxF "$PATH_EXPORT" "$HOME/.bashrc" 2>/dev/null; then
  printf '\n%s\n' "$PATH_EXPORT" >> "$HOME/.bashrc"
fi
export PATH="$HOME/.local/go/bin:$HOME/.local/bin:$PATH"

# Install missing system build tools and libraries only when needed.
missing_pkgs=()
command -v gcc >/dev/null 2>&1 || missing_pkgs+=(gcc)
command -v cmake >/dev/null 2>&1 || missing_pkgs+=(cmake)
command -v pkg-config >/dev/null 2>&1 || missing_pkgs+=(pkg-config)
command -v rg >/dev/null 2>&1 || missing_pkgs+=(ripgrep)
command -v jq >/dev/null 2>&1 || missing_pkgs+=(jq)
command -v curl >/dev/null 2>&1 || missing_pkgs+=(curl)
if command -v pkg-config >/dev/null 2>&1; then
  pkg-config --exists openssl || missing_pkgs+=(libssl-dev)
  pkg-config --exists sqlite3 || missing_pkgs+=(libsqlite3-dev)
else
  missing_pkgs+=(libssl-dev libsqlite3-dev)
fi

if [ "${#missing_pkgs[@]}" -gt 0 ] && command -v apt-get >/dev/null 2>&1; then
  if [ "$(id -u)" -eq 0 ]; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing_pkgs[@]}"
  elif command -v sudo >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive sudo apt-get update -qq
    DEBIAN_FRONTEND=noninteractive sudo apt-get install -y --no-install-recommends "${missing_pkgs[@]}"
  else
    echo "Missing system packages and neither root nor sudo is available: ${missing_pkgs[*]}" >&2
    exit 1
  fi
fi

# Install Go >= REQUIRED_GO into $HOME/.local/go if missing or outdated.
current_go="$(go version 2>/dev/null | awk '{print $3}' | sed 's/^go//' || true)"
if [ -z "$current_go" ] || [ "$(printf '%s\n%s\n' "$REQUIRED_GO" "$current_go" | sort -V | head -n1)" != "$REQUIRED_GO" ]; then
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' EXIT
  curl -sSfL "https://go.dev/dl/go${REQUIRED_GO}.linux-${GO_ARCH}.tar.gz" -o "$tmpdir/go.tar.gz"
  rm -rf "$HOME/.local/go"
  mkdir -p "$HOME/.local"
  tar -C "$HOME/.local" -xzf "$tmpdir/go.tar.gz"
  rm -rf "$tmpdir"
  trap - EXIT
fi

# Install golangci-lint pinned version into $HOME/.local/bin.
if ! golangci-lint version 2>/dev/null | grep -Fq "version ${GOLANGCI_VERSION}"; then
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' EXIT
  curl -sSfL "https://github.com/golangci/golangci-lint/releases/download/v${GOLANGCI_VERSION}/golangci-lint-${GOLANGCI_VERSION}-linux-${GO_ARCH}.tar.gz" \
    -o "$tmpdir/golangci-lint.tar.gz"
  tar -C "$tmpdir" -xzf "$tmpdir/golangci-lint.tar.gz"
  install -m 0755 "$tmpdir/golangci-lint-${GOLANGCI_VERSION}-linux-${GO_ARCH}/golangci-lint" "$HOME/.local/bin/golangci-lint"
  rm -rf "$tmpdir"
  trap - EXIT
fi

# Install kubectl (includes `kubectl kustomize`) into $HOME/.local/bin.
if ! command -v kubectl >/dev/null 2>&1; then
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' EXIT
  curl -sSfL "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/${GO_ARCH}/kubectl" -o "$tmpdir/kubectl"
  install -m 0755 "$tmpdir/kubectl" "$HOME/.local/bin/kubectl"
  rm -rf "$tmpdir"
  trap - EXIT
fi

# Install helm into $HOME/.local/bin.
if ! command -v helm >/dev/null 2>&1; then
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' EXIT
  curl -sSfL "https://get.helm.sh/helm-${HELM_VERSION}-linux-${GO_ARCH}.tar.gz" -o "$tmpdir/helm.tar.gz"
  tar -C "$tmpdir" -xzf "$tmpdir/helm.tar.gz"
  install -m 0755 "$tmpdir/linux-${GO_ARCH}/helm" "$HOME/.local/bin/helm"
  rm -rf "$tmpdir"
  trap - EXIT
fi

# Install PyYAML for Helm template checks and codegen scripts.
if command -v python3 >/dev/null 2>&1 && ! python3 -c 'import yaml' >/dev/null 2>&1; then
  python3 -m pip install --no-input --quiet "PyYAML==${PYYAML_VERSION}" \
    || python3 -m pip install --user --no-input --quiet "PyYAML==${PYYAML_VERSION}"
fi

# Ensure Rust components and non-Linux clippy check targets are installed.
if command -v rustup >/dev/null 2>&1; then
  rustup component add clippy rustfmt
  rustup target add x86_64-unknown-freebsd aarch64-apple-darwin
fi

# Warm Cargo and Go module caches.
if command -v cargo >/dev/null 2>&1; then
  cargo fetch --locked --manifest-path "$REPO_DIR/Cargo.toml"
  cargo fetch --locked --manifest-path "$REPO_DIR/examples/smf-reference/Cargo.toml"
  cargo fetch --locked --manifest-path "$REPO_DIR/vendor/dimpl/Cargo.toml"
fi

if command -v go >/dev/null 2>&1; then
  (cd "$REPO_DIR/operators/operator-sdk-go" && go mod download)
  (cd "$REPO_DIR/operators/sdk-reference-operator" && go mod download)
fi
