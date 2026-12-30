#!/bin/sh
set -eu

# Checksum-verified installer for badmachines/seal.
#
# Environment overrides:
#   SEAL_VERSION     Release tag to install (default: latest release)
#   SEAL_INSTALL_DIR Target directory for the `seal` binary (default: ~/.local/bin)

REPO="badmachines/seal"
INSTALL_DIR="${SEAL_INSTALL_DIR:-${HOME}/.local/bin}"

die() {
  printf 'seal-install: %s\n' "$*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

detect_target() {
  os=$(uname -s)
  arch=$(uname -m)
  case "${os}:${arch}" in
    Linux:x86_64|Linux:amd64)     printf 'x86_64-unknown-linux-gnu' ;;
    Linux:aarch64|Linux:arm64)    printf 'aarch64-unknown-linux-gnu' ;;
    Darwin:arm64|Darwin:aarch64)  printf 'aarch64-apple-darwin' ;;
    Darwin:x86_64)                printf 'x86_64-apple-darwin' ;;
    *) die "unsupported platform: ${os}/${arch}" ;;
  esac
}

resolve_version() {
  if [ -n "${SEAL_VERSION:-}" ]; then
    case "${SEAL_VERSION}" in
      v*) printf '%s' "${SEAL_VERSION}" ;;
      *)  printf 'v%s' "${SEAL_VERSION}" ;;
    esac
    return
  fi

  tag=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1)
  [ -n "${tag}" ] || die "could not resolve latest release tag from GitHub"
  printf '%s' "${tag}"
}

verify_sha256() {
  expected=$1
  file=$2
  if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "${file}" | awk '{print $1}')
  elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 "${file}" | awk '{print $1}')
  else
    die "neither sha256sum nor shasum is available for checksum verification"
  fi
  [ "${actual}" = "${expected}" ] || \
    die "checksum mismatch for ${file}: expected ${expected}, got ${actual}"
}

main() {
  need curl
  need tar

  target=$(detect_target)
  version=$(resolve_version)
  archive="seal-${version}-${target}.tar.gz"
  base_url="https://github.com/${REPO}/releases/download/${version}"

  tmpdir=$(mktemp -d)
  trap 'rm -rf "${tmpdir}"' EXIT INT TERM

  printf 'Downloading seal %s (%s)...\n' "${version}" "${target}" >&2
  curl -fsSL "${base_url}/${archive}" -o "${tmpdir}/${archive}"
  curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${tmpdir}/SHA256SUMS.txt"

  expected=$(awk -v f="${archive}" '$2 == f {print $1}' "${tmpdir}/SHA256SUMS.txt")
  [ -n "${expected}" ] || die "checksum entry missing for ${archive} in SHA256SUMS.txt"
  verify_sha256 "${expected}" "${tmpdir}/${archive}"

  tar -xzf "${tmpdir}/${archive}" -C "${tmpdir}"
  mkdir -p "${INSTALL_DIR}"
  install -m 0755 "${tmpdir}/seal-${version}-${target}/seal" "${INSTALL_DIR}/seal"

  printf 'Installed seal %s to %s/seal\n' "${version}" "${INSTALL_DIR}" >&2
  case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *) printf 'Note: add %s to your PATH to invoke seal directly.\n' "${INSTALL_DIR}" >&2 ;;
  esac
}

main "$@"
