#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGIN_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

HOST_ARCH="$(uname -m)"
case "${HOST_ARCH}" in
  x86_64 | amd64)
    DEFAULT_TARGET="x64"
    ;;
  aarch64 | arm64)
    DEFAULT_TARGET="arm64"
    ;;
  *)
    DEFAULT_TARGET="x64"
    ;;
esac
TARGET="${1:-${DEFAULT_TARGET}}"

cd "${SCRIPT_DIR}"

case "${TARGET}" in
  x64)
    GOARCH_VALUE="amd64"
    CC_VALUE="${CC:-x86_64-linux-gnu-gcc}"
    CXX_VALUE="${CXX:-x86_64-linux-gnu-g++}"
    OUTPUT_DIR="${PLUGIN_DIR}/linux"
    ;;
  arm64)
    GOARCH_VALUE="arm64"
    CC_VALUE="${CC:-aarch64-linux-gnu-gcc}"
    CXX_VALUE="${CXX:-aarch64-linux-gnu-g++}"
    OUTPUT_DIR="${PLUGIN_DIR}/linux"
    ;;
  *)
    echo "Unsupported Linux runtime target: ${TARGET}" >&2
    echo "Supported targets: x64, arm64" >&2
    exit 1
    ;;
esac

mkdir -p "${OUTPUT_DIR}"

CGO_ENABLED=1 \
GOOS=linux \
GOARCH="${GOARCH_VALUE}" \
CC="${CC_VALUE}" \
CXX="${CXX_VALUE}" \
go build \
  -buildmode=c-shared \
  -ldflags="-s -w" \
  -trimpath \
  -o "${OUTPUT_DIR}/libproxy.so" \
  .

echo "Built ${OUTPUT_DIR}/libproxy.so for linux/${GOARCH_VALUE}"
