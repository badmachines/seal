#!/bin/sh
set -eu

# Checksum-verified installer for badmachines/seal.
#
# Environment overrides:
#   SEAL_VERSION     Release tag to install (default: latest release)
#   SEAL_INSTALL_DIR Target directory for the `seal` binary (default: ~/.local/bin)

REPO="badmachines/seal"

die() {
  printf 'seal-install: %s\n' "$*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

resolve_install_dir() {
  if [ -n "${SEAL_INSTALL_DIR:-}" ]; then
    printf '%s' "${SEAL_INSTALL_DIR}"
    return
  fi
  [ -n "${HOME:-}" ] || die "HOME is not set; set SEAL_INSTALL_DIR explicitly"
  printf '%s/.local/bin' "${HOME}"
}

detect_platform() {
  os=$(uname -s)
  arch=$(uname -m)
  case "${os}:${arch}" in
    Linux:x86_64|Linux:amd64)    printf 'linux:x86_64' ;;
    Linux:aarch64|Linux:arm64)   printf 'linux:aarch64' ;;
    Darwin:arm64|Darwin:aarch64) printf 'darwin:aarch64' ;;
    Darwin:x86_64)               printf 'darwin:x86_64' ;;
    *) die "unsupported platform: ${os}/${arch}" ;;
  esac
}

validate_version() {
  case "$1" in
    *[!0-9A-Za-z._+-]*|""|*/*|*..*)
      die "invalid SEAL_VERSION: $1"
      ;;
  esac
  printf '%s' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$' || \
    die "invalid SEAL_VERSION (expected semver tag like v0.1.0): $1"
}

resolve_version() {
  if [ -n "${SEAL_VERSION:-}" ]; then
    case "${SEAL_VERSION}" in
      v*) tag="${SEAL_VERSION}" ;;
      *)  tag="v${SEAL_VERSION}" ;;
    esac
    validate_version "${tag}"
    printf '%s' "${tag}"
    return
  fi

  effective_url=$(curl -fsSLI --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' \
    "https://github.com/${REPO}/releases/latest")
  case "${effective_url}" in
    *"/releases/tag/"*)
      tag="${effective_url##*/releases/tag/}"
      ;;
    *)
      die "could not resolve latest release tag from ${effective_url}"
      ;;
  esac
  validate_version "${tag}"
  printf '%s' "${tag}"
}

lookup_checksum() {
  sums_file=$1
  archive=$2
  awk -v f="${archive}" '
    {
      gsub(/\r$/, "", $0)
      name = $2
      sub(/^\*/, "", name)
      if (name == f) {
        print $1
        exit
      }
    }
  ' "${sums_file}"
}

select_target_from_sums() {
  platform=$1
  version=$2
  sums_file=$3

  case "${platform}" in
    linux:x86_64)
      candidates="x86_64-unknown-linux-musl x86_64-unknown-linux-gnu"
      ;;
    linux:aarch64)
      candidates="aarch64-unknown-linux-musl aarch64-unknown-linux-gnu"
      ;;
    darwin:aarch64)
      candidates="aarch64-apple-darwin"
      ;;
    darwin:x86_64)
      candidates="x86_64-apple-darwin"
      ;;
    *)
      die "unsupported platform: ${platform}"
      ;;
  esac

  for candidate in ${candidates}; do
    archive="seal-${version}-${candidate}.tar.gz"
    if [ -n "$(lookup_checksum "${sums_file}" "${archive}")" ]; then
      printf '%s' "${candidate}"
      return
    fi
  done

  die "no matching release archive found in SHA256SUMS.txt for ${platform} (${version})"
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
  need awk
  need grep

  install_dir=$(resolve_install_dir)
  platform=$(detect_platform)
  version=$(resolve_version)
  base_url="https://github.com/${REPO}/releases/download/${version}"

  tmpdir=$(mktemp -d)
  staged=""
  cleanup() {
    if [ -n "${staged:-}" ] && [ -e "${staged}" ]; then
      rm -f -- "${staged}"
    fi
    if [ -n "${tmpdir:-}" ] && [ -d "${tmpdir}" ]; then
      rm -rf -- "${tmpdir}"
    fi
  }
  trap cleanup EXIT
  trap 'cleanup; trap - INT; kill -INT $$' INT
  trap 'cleanup; trap - TERM; kill -TERM $$' TERM

  curl -fsSL --proto '=https' --tlsv1.2 "${base_url}/SHA256SUMS.txt" -o "${tmpdir}/SHA256SUMS.txt"

  target=$(select_target_from_sums "${platform}" "${version}" "${tmpdir}/SHA256SUMS.txt")
  archive="seal-${version}-${target}.tar.gz"
  expected=$(lookup_checksum "${tmpdir}/SHA256SUMS.txt" "${archive}")
  [ -n "${expected}" ] || die "checksum entry missing for ${archive} in SHA256SUMS.txt"

  printf 'Downloading seal %s (%s)...\n' "${version}" "${target}" >&2
  curl -fsSL --proto '=https' --tlsv1.2 "${base_url}/${archive}" -o "${tmpdir}/${archive}"
  verify_sha256 "${expected}" "${tmpdir}/${archive}"

  tar -xzf "${tmpdir}/${archive}" -C "${tmpdir}"
  mkdir -p "${install_dir}"

  staged=$(mktemp "${install_dir}/.seal.install.XXXXXX")
  cp "${tmpdir}/seal-${version}-${target}/seal" "${staged}"
  chmod 0755 "${staged}"
  mv -f -- "${staged}" "${install_dir}/seal"
  staged=""

  printf 'Installed seal %s to %s/seal\n' "${version}" "${install_dir}" >&2
  case ":${PATH}:" in
    *":${install_dir}:"*) ;;
    *) printf 'Note: add %s to your PATH to invoke seal directly.\n' "${install_dir}" >&2 ;;
  esac
}

main "$@"
