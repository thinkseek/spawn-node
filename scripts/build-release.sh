#!/usr/bin/env bash
# Build static CGO_ENABLED=0 spawn-node release binaries and verified SHA256SUMS
# for multi-architecture rollout (default: linux/amd64 and linux/arm64).
#
# Usage:
#   scripts/build-release.sh [--out-dir <dir>] [--sha <40-hex>] [--tag <tag>] [--targets <os/arch,...>]
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/build-release.sh [--out-dir <dir>] [--sha <40-hex>] [--tag <tag>] [--targets <os/arch,...>]

Options:
  --out-dir <dir>         Output directory for binaries and SHA256SUMS (default: ./dist)
  --sha <40-hex>          Git commit SHA embedded via buildinfo.BuildSHA (default: git rev-parse HEAD)
  --tag <tag>             Release tag stamped into buildinfo.Version (a leading "v" is
                          stripped for the version string). Default: $RELEASE_TAG, else the
                          latest git tag (git describe --tags --abbrev=0); pass --tag "" to
                          keep the fallback "0.1.0".
  --targets <csv>         Comma-separated GOOS/GOARCH targets (default: linux/amd64,linux/arm64)
  -h, --help              Show this help
EOF
}

out_dir="dist"
build_sha=""
release_tag=""
targets="linux/amd64,linux/arm64"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --out-dir)
      [ "$#" -ge 2 ] || { echo "build-release: --out-dir requires a value" >&2; exit 2; }
      out_dir="$2"
      shift 2
      ;;
    --sha)
      [ "$#" -ge 2 ] || { echo "build-release: --sha requires a value" >&2; exit 2; }
      build_sha="$2"
      shift 2
      ;;
    --tag)
      [ "$#" -ge 2 ] || { echo "build-release: --tag requires a value" >&2; exit 2; }
      release_tag="$2"
      shift 2
      ;;
    --targets)
      [ "$#" -ge 2 ] || { echo "build-release: --targets requires a value" >&2; exit 2; }
      targets="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "build-release: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/.." && pwd)"
cd "${repo_root}"

head_sha="$(git rev-parse HEAD 2>/dev/null || true)"
if [ -z "${build_sha}" ]; then
  build_sha="${head_sha}"
fi
if ! [[ "${build_sha}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "build-release: --sha must be 40 lowercase hex characters, got '${build_sha}'" >&2
  exit 2
fi
if [ -n "${head_sha}" ] && [ "${head_sha}" != "${build_sha}" ]; then
  echo "build-release: refused: --sha ${build_sha} != HEAD ${head_sha} (avoid stale-checkout binaries)" >&2
  exit 2
fi

# Resolve the version stamp: explicit --tag, then $RELEASE_TAG, then the
# newest git tag. The wire version is the tag body without one leading "v"
# (so tag v0.1.5 stamps Version=0.1.5); it must stay a printable node
# version and match the release-tag grammar.
if [ -z "${release_tag}" ] && [ -n "${RELEASE_TAG:-}" ]; then
  release_tag="${RELEASE_TAG}"
fi
if [ -z "${release_tag}" ]; then
  release_tag="$(git describe --tags --abbrev=0 2>/dev/null || true)"
fi
version="${release_tag#v}"
if [ -n "${version}" ]; then
  if ! [[ "${version}" =~ ^[A-Za-z0-9._-]{1,64}$ ]]; then
    echo "build-release: tag '${release_tag}' yields invalid version '${version}' (want ^[A-Za-z0-9._-]{1,64}\$)" >&2
    exit 2
  fi
else
  version="0.1.0"
fi
echo "build-release: stamping BuildSHA=${build_sha} Version=${version} (tag=${release_tag:-none})"

if command -v sha256sum >/dev/null 2>&1; then
  hash_cmd=(sha256sum)
  check_cmd=(sha256sum -c)
elif command -v shasum >/dev/null 2>&1; then
  hash_cmd=(shasum -a 256)
  check_cmd=(shasum -a 256 -c)
else
  echo "build-release: neither sha256sum nor shasum is available" >&2
  exit 1
fi

mkdir -p "${out_dir}"
out_dir="$(cd "${out_dir}" && pwd)"

IFS=',' read -r -a target_list <<< "${targets}"
[ "${#target_list[@]}" -gt 0 ] || { echo "build-release: --targets is empty" >&2; exit 2; }

artifacts=()
for target in "${target_list[@]}"; do
  goos="${target%%/*}"
  goarch="${target#*/}"
  if [ -z "${goos}" ] || [ -z "${goarch}" ] || [ "${goos}/${goarch}" != "${target}" ]; then
    echo "build-release: invalid target '${target}' (expected <goos>/<goarch>)" >&2
    exit 2
  fi
  name="spawn-node-${goos}-${goarch}"
  tmp_bin="${out_dir}/.${name}.tmp.$$"
  CGO_ENABLED=0 GOOS="${goos}" GOARCH="${goarch}" go build -trimpath \
    -ldflags "-s -w -X github.com/thinkseek/spawn-node/internal/buildinfo.BuildSHA=${build_sha} -X github.com/thinkseek/spawn-node/internal/buildinfo.Version=${version}" \
    -o "${tmp_bin}" ./cmd/spawn-node
  chmod 0755 "${tmp_bin}"
  mv -f "${tmp_bin}" "${out_dir}/${name}"
  artifacts+=("${name}")
done

# RELEASE.json is the optional release-dir manifest the control plane's
# `spawn node release <tag> --dir <dir>` reads for tag/build SHA resolution
# (after --build-sha); its fields use the same safe charset validated above.
cat > "${out_dir}/RELEASE.json" <<EOF
{
  "tag": "${release_tag}",
  "version": "${version}",
  "build_sha": "${build_sha}",
  "artifacts": [$(printf '"%s",' "${artifacts[@]}" | sed 's/,$//')]
}
EOF

tmp_sums="${out_dir}/.SHA256SUMS.tmp.$$"
(
  cd "${out_dir}"
  LC_ALL=C "${hash_cmd[@]}" "${artifacts[@]}" > "${tmp_sums}"
  mv -f "${tmp_sums}" SHA256SUMS
  "${check_cmd[@]}" SHA256SUMS
)
