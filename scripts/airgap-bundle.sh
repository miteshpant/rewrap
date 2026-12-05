#!/usr/bin/env bash
# Builds an offline installation bundle for air-gapped environments:
# binaries for linux/amd64 and linux/arm64 (CLI, agent, server, enterprise
# server), the documentation site, licenses, the container image when Docker
# is available, and SHA256SUMS.
#
#   scripts/airgap-bundle.sh [version] [output-dir]
set -euo pipefail

version="${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
out="${2:-dist}"
name="rewrap-airgap-${version}"
stage="${out}/${name}"
ldflags="-s -w -buildid= -X github.com/miteshpant/rewrap.Version=${version}"
if [ -n "${REWRAP_VENDOR_PUBKEY:-}" ]; then
  ldflags="${ldflags} -X github.com/miteshpant/rewrap/ee/license.VendorPublicKey=${REWRAP_VENDOR_PUBKEY}"
fi

mkdir -p "${stage}/bin" "${stage}/licenses"
for arch in amd64 arm64; do
  for cmd in rewrap rewrap-server rewrap-agent; do
    CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false -ldflags "${ldflags}" -o "${stage}/bin/linux-${arch}/${cmd}" "./cmd/${cmd}"
  done
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -tags ee -trimpath -buildvcs=false -ldflags "${ldflags}" -o "${stage}/bin/linux-${arch}/rewrap-server-ee" ./cmd/rewrap-server
done
cp LICENSE LICENSING.md README.md SECURITY.md THIRD_PARTY_NOTICES.md "${stage}/"
cp licenses/* "${stage}/licenses/"
cp ee/LICENSE "${stage}/licenses/Rewrap-Enterprise-License.txt"
cp -r spec "${stage}/spec"

if command -v mkdocs >/dev/null 2>&1; then
  cp spec/RWP-v1.md docs/spec.md
  mkdocs build --strict -q -d "${stage}/docs-site"
else
  cp -r docs "${stage}/docs"
fi

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  docker build -q --build-arg "VERSION=${version}" -t "rewrap:${version}" . >/dev/null
  docker save "rewrap:${version}" | gzip > "${stage}/rewrap-image-${version}.tar.gz"
fi

cat > "${stage}/INSTALL.txt" <<TXT
Rewrap ${version}, offline bundle

1. Verify:   sha256sum -c SHA256SUMS
2. Install:  sudo install -m 0755 bin/linux-\$(dpkg --print-architecture 2>/dev/null || echo amd64)/* /usr/local/bin/
3. Server:   REWRAP_ADMIN_TOKEN=... rewrap-server --db /var/lib/rewrap/rewrap.db
             (enterprise: REWRAP_EE_CONFIG=/etc/rewrap/ee.json rewrap-server-ee ...)
4. Agents:   REWRAP_AGENT_TOKEN=... rewrap-agent --config /etc/rewrap/agent.json
5. Image:    docker load < rewrap-image-${version}.tar.gz   (if included)

Documentation: docs-site/index.html (or docs/).
TXT

(cd "${stage}" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
tar -C "${out}" -czf "${out}/${name}.tar.gz" "${name}"
echo "${out}/${name}.tar.gz"
