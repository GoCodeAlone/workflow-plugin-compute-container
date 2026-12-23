#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
export LANG=C

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/.." && pwd)"
cd "$repo_root"

out_dir=".release/managed-runtime-bundles"
bundle_id="managed-containerd-linux-amd64"
release_tag="v2.4.4"
source_base_url="https://github.com/containerd/nerdctl/releases/download/${release_tag}"
artifact_name="nerdctl-full-2.4.4-linux-amd64.tar.gz"
artifact_digest="736d77feb4f615641dfcc0f4d2a3c6a7aa015012e392a0771f18d1e68cf63772"
checksum_digest="0f55a09af621768c68834e1fd89ff5df663a86216de5472fdbd023fab4b512b4"
signature_digest="a8ed082d7516164265e02f6b5e8f84a3207a655d151696ec05046a32bcf0c41c"
trust_root_name="AkihiroSuda.gpg"
trust_root_url="https://github.com/AkihiroSuda.gpg"
trust_root_digest="74d7c5d29b78a5967b0da91a2e9330b8a805fd1ea2c8a375dfae634ff85a6da0"
manifest="${out_dir}/${bundle_id}.source.json"
policy_digest="fef116e3e150b5dfbc6bcb5563b94c354a7aaa2f7290483caf03d9ecad899f14"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
    return
  fi
  shasum -a 256 "$1" | awk '{print $1}'
}

require_digest() {
  local file="$1"
  local want="$2"
  local got
  got="$(sha256_file "$file")"
  if [ "$got" != "$want" ]; then
    printf 'managed runtime bundle digest mismatch for %s: got %s want %s\n' "$file" "$got" "$want" >&2
    exit 1
  fi
}

rm -rf "$out_dir"
mkdir -p "$out_dir"
curl -fsSL -o "${out_dir}/SHA256SUMS" "${source_base_url}/SHA256SUMS"
curl -fsSL -o "${out_dir}/SHA256SUMS.asc" "${source_base_url}/SHA256SUMS.asc"
curl -fsSL -o "${out_dir}/${trust_root_name}" "${trust_root_url}"
require_digest "${out_dir}/SHA256SUMS" "$checksum_digest"
require_digest "${out_dir}/SHA256SUMS.asc" "$signature_digest"
require_digest "${out_dir}/${trust_root_name}" "$trust_root_digest"
require_digest managed-runtime-cve-policy.json "$policy_digest"
if ! grep -F "${artifact_digest}  ${artifact_name}" "${out_dir}/SHA256SUMS" >/dev/null; then
  printf 'managed runtime artifact %s with digest %s not found in SHA256SUMS\n' "$artifact_name" "$artifact_digest" >&2
  exit 1
fi

cat > "$manifest" <<EOF
{
  "bundle_id": "${bundle_id}",
  "source_url": "${source_base_url}/${artifact_name}",
  "artifact_name": "${artifact_name}",
  "artifact_digest": "sha256:${artifact_digest}",
  "checksum_url": "${source_base_url}/SHA256SUMS",
  "checksum_digest": "sha256:${checksum_digest}",
  "signature_url": "${source_base_url}/SHA256SUMS.asc",
  "signature_digest": "sha256:${signature_digest}",
  "trust_root_url": "${trust_root_url}",
  "trust_root_name": "${trust_root_name}",
  "trust_root_digest": "sha256:${trust_root_digest}"
}
EOF
sha256_file "$manifest" > "${manifest}.sha256"
cp managed-runtime-bundles.json "${out_dir}/managed-runtime-bundles.json"
cp managed-runtime-cve-policy.json "${out_dir}/managed-runtime-cve-policy.json"
