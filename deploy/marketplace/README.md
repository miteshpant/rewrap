# Cloud marketplace listings

What a listing needs, and what is ready. A listing is published from the
maintainer's seller account; these steps cannot be done from the repository.

## Ready in the repository

| Needed | Where |
| --- | --- |
| Container image, signed, with SBOM and provenance | `ghcr.io/miteshpant/rewrap:<version>` (docker workflow) |
| Helm chart | `deploy/helm/rewrap` (PostgreSQL, several replicas, agent in the cluster) |
| Usage instructions | [team guide](../../docs/team-guide.md), [high availability](../../docs/high-availability.md) |
| Architecture and data handling | [control plane](../../docs/control-plane.md): agents run next to the data; the server never sees keys or file contents |
| Security contact and policy | [SECURITY.md](../../SECURITY.md) |
| Scale evidence | [scale and performance](../../docs/scale.md) |
| License terms | FSL-1.1-Apache-2.0 ([LICENSING.md](../../LICENSING.md)) |

## Listing text

**Title:** Rewrap: find and fix quantum-vulnerable cryptography

**Short description (under 200 characters):** Inventory the cryptography
in your files, keys, certificates, code and traffic, rank what quantum
computers will break first, and migrate it to post-quantum, with evidence.

**Highlights:**
1. One inventory across storage, Kubernetes, Windows and AD CS, TLS, SSH,
   databases, source code and network logs.
2. Fixes, not just reports: re-encrypts archives and backups, reissues
   certificates, with every file verified before it is replaced.
3. Runs in your account: agents next to the data, keys never leave it;
   load-tested at 10 million objects and 1,000 agents.

## Per marketplace (maintainer's steps)

**AWS Marketplace, container product (Helm):**
1. Register as a seller (AWS Marketplace Management Portal), with tax and
   banking details.
2. Create a container product; AWS provides an ECR repository: push the
   release image and chart there (`helm push`), referencing those images in
   `values.yaml`.
3. Pricing: free (bring your own license) to start; a paid support tier
   later.
4. Submit the version with the usage instructions above; AWS scans the
   image for vulnerabilities before approval.

**Azure Marketplace, Kubernetes application:**
1. Register in Partner Center (commercial marketplace program).
2. Create a Kubernetes application offer: a cluster extension type bundle
   (CNAB) built from the Helm chart, with `createUiDefinition.json` for the
   database URL, audit key and ingress.
3. Free plan first; publish to preview, test the deployment, then go live.

**Google Cloud Marketplace, Kubernetes app:** register as a partner, then
package the chart with Google's deployer image and schema; Google reviews it.

## Before submitting

- [ ] A release with a signed image (v0.7.0 or later)
- [ ] Image vulnerability scan clean (Trivy or the marketplace's scanner)
- [ ] Helm chart installs from the marketplace registry on a fresh cluster
- [ ] Support contact and response times published
