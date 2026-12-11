# Roadmap to v0.4 (done)

This was the roadmap for v0.1 to v0.4. Everything in it is done except CMS migration (phase 1.3, now step B6) and the independent audit (phase 3, now step C1). The current roadmap is [here](roadmap.md).

Rewrap finds the cryptography that will break and upgrades it. This roadmap
turns that into a product security teams can adopt for their most sensitive
data. Each phase lists the problem in plain words, what we build, how we will
know it works, and the risks we are watching.

Every phase ships as reviewed pull requests with tests written first.

| Phase | Theme | Main audience |
| --- | --- | --- |
| 1 | Upgrade the lock, keep the box (standard formats) | Security engineers |
| 2 | From findings to a plan | CISOs, boards, regulators |
| 3 | Prove the tool is trustworthy | Procurement, security review |
| 4 | The cryptography you don't own | Risk and vendor management |
| 5 | Turn it on without breaking things | Network and platform teams |
| 6 | Catch the mistakes AI will find first | Developers |

---

## Phase 1: Upgrade the lock, keep the box

**Problem.** Upgrading should not require adopting a new file format. Teams
use OpenPGP, age and S/MIME today and want to keep their tools.

**Build.**

1. **OpenPGP archives → post-quantum OpenPGP** (first). *Status: done,
   except independent interoperability testing (no stable independent
   implementation reads the IETF post-quantum OpenPGP format yet).*
   - Generate post-quantum OpenPGP keys: v6 keys with an ML-DSA-65 + Ed25519
     primary key and an ML-KEM-768 + X25519 encryption subkey
     (`rewrap pgp keygen`).
   - A policy can name a target format: `format: openpgp`. Migration decrypts
     each legacy message with the old key and re-encrypts it, still as
     OpenPGP, to the post-quantum key.
   - Upgraded files keep their name and format. Each one is verified by
     decrypting it with the new key and comparing a hash of the content
     before the original is replaced. Already post-quantum messages are
     skipped.
   - Clear compatibility guidance: post-quantum OpenPGP needs recent tools on
     every system that must read the archives; `--keep-original` writes the
     upgraded copy next to the original until readers are ready.
2. **age files → age with hybrid post-quantum recipients.** *Status: done
   (age v1.4 library; readers need age v1.3+).*
3. **S/MIME / CMS → CMS with ML-KEM recipients** (KEMRecipientInfo).
   *Status: on hold. No Go library writes post-quantum CMS yet, and shipping
   a hand-written encoder without an independent reader to validate against
   (for example OpenSSL 3.5 or later) would risk unreadable mail archives.
   Resumes when CI can validate output with such a reader.*
4. **Format-aware policies everywhere:** scan compliance, control plane jobs,
   reports and compliance packs understand `format`.
5. **Interoperability evidence:** tests that read our output with an
   independent implementation where one is available, published in the docs.

**Done when.** A directory of RSA-encrypted PGP archives can be upgraded in
place to post-quantum OpenPGP with one command, the result opens with the new
key in an independent OpenPGP implementation, rerunning does nothing, and no
failure path can lose data. The same holds for age, then CMS.

**Risks.** Post-quantum OpenPGP and CMS are new; reader support varies. We
document which tools can read the output and keep "write alongside, keep the
original" as an option.

---

## Phase 2: From findings to a plan

**Problem.** Scans produce thousands of findings. Leaders need to know what
comes first, who owns it, and when it will be done.

*Status: done. See [Migration planning](planning.md). PDF export is the
browser's print of the board report; Jira export is the CSV work list.
Vendor dependencies join the report with phase 4.*

**Build.**

1. **Systems and owners:** group findings into systems (by location patterns,
   tags or agent), each with an owner, data classification and secrecy
   horizon.
2. **Prioritization:** a transparent score combining how long data must stay
   secret, exposure (internet-facing, backups, third parties), cryptographic
   risk and migration effort (header-only rewrap versus manual).
3. **Migration plan:** milestones with target dates per system, progress
   tracked automatically from scans and migrations, with a burn-down chart.
4. **Exceptions:** documented risk acceptances with an approver and an expiry
   date, so nothing is silently ignored.
5. **Board and regulator report:** a one-page summary (HTML and PDF): status,
   trend, top risks, vendor dependencies (from phase 4), next milestones.

**Done when.** From a fresh install, a team can import scans, assign owners,
generate a dated plan and a board report in under an hour, and progress
updates without manual edits.

**Risks.** Over-complex project management. We keep the model small and
export to existing tools (CSV, Jira) rather than replacing them.

---

## Phase 3: Prove the tool is trustworthy

**Problem.** Rewrap touches keys and sensitive data. Buyers need evidence
that it is safe, not promises.

*Status: done for binaries and container images, except the external review
(a maintainer decision; scope and materials are prepared in the
[threat model](threat-model.md)). Signing and provenance apply from the next
release; see [Verify a release](verify.md). **Not done:** SDK packages are not
published to PyPI, npm or Maven Central yet. The publishing workflow (PyPI
attestations, npm provenance, signed Maven artifacts) is ready and waits for
the registry accounts (see [SDKs](sdks.md#publishing)); until then, install
the SDKs from this repository. Fuzzing
covers the format and the file parsers, not every input (see the
[threat model](threat-model.md)).*
Threat modelling found that a compromised server could push a downgrade
migration; agents now refuse non-post-quantum targets by default.*

**Build.**

1. **Signed releases and provenance:** binaries, container images and SDK
   packages signed (Sigstore), with SLSA build provenance and an SBOM for
   Rewrap itself; `rewrap version --verify` explains how to check them.
2. **Continuous fuzzing** of every parser and the format (OSS-Fuzz or a
   scheduled CI job), with a public crash triage policy.
3. **Threat model** for the format, the agent and the server, published in the
   docs.
4. **Reproducible builds** checked in CI.
5. **External review** of the RWP specification and the cryptographic code.
   Preparation (review package, scope, known limitations) is engineering work;
   commissioning the review is a maintainer decision.

**Done when.** Anyone can verify a downloaded binary in one command, fuzzing
runs continuously, and the threat model and review status are public.

**Risks.** An external review costs money and time; until it happens the
"unaudited" notice stays.

---

## Phase 4: The cryptography you don't own

**Problem.** Most cryptography sits inside products a company buys:
libraries, appliances, cloud services. It cannot be changed directly, only
tracked and pushed.

*Status: done for OpenSSL, Go, Java runtimes and Bouncy Castle (`rewrap libs`,
[capability matrix](capabilities.md)), supplier CBOM import, and the vendor
register in the plan and board report ([guide](supply-chain.md)). Not yet:
BoringSSL/AWS-LC, libgcrypt, GnuTLS, NSS and .NET (no reliable version
markers or not yet implemented); pulling images straight from a registry
(use `docker save`).*

**Build.**

1. **Binary and container scanning:** identify cryptographic libraries and
   their versions inside executables and images (OpenSSL, BoringSSL, Go
   crypto, Java, .NET, libgcrypt) and whether those versions support
   post-quantum algorithms.
2. **Capability matrix:** a maintained table of libraries and platforms and
   the versions where hybrid ML-KEM and ML-DSA became available.
3. **Vendor register:** suppliers, their products, their stated post-quantum
   roadmap and evidence, with a standard questionnaire to send them.
4. **CBOM import:** accept vendors' CycloneDX CBOMs and merge them into the
   inventory.

**Done when.** A scan of a container registry shows which images can and
cannot do post-quantum TLS, and the board report shows exposure by vendor.

**Risks.** Version-based detection can be wrong for patched or backported
builds; findings will state their evidence and confidence.

---

## Phase 5: Turn it on without breaking things

**Problem.** Post-quantum handshakes are larger. Old middleboxes and clients
can fail, so teams hesitate to enable them.

*Status: done for the path test (`rewrap pqcheck`), configuration guidance
for nine platforms (`rewrap remediate`), AWS (KMS, Certificate Manager,
load balancers, API Gateway, CloudFront; `rewrap aws`), Azure (Key Vault,
Application Gateway; `rewrap azure`) and Google Cloud (Cloud KMS, load
balancer SSL policies, certificates; `rewrap gcp`). See
[Safe rollout](rollout.md). Not yet: Azure Front Door, Google Certificate
Manager, and a dedicated PKI view beyond the certificate inventory.*

**Build.**

1. **Compatibility test:** check that large post-quantum handshakes survive a
   given network path (proxies, firewalls, load balancers) before switching.
2. **Remediation guidance:** exact configuration for nginx, Apache, HAProxy,
   Envoy, Caddy, Kubernetes ingress, AWS, Azure and Google Cloud load
   balancers, attached to each endpoint finding.
3. **Cloud configuration scanner** (read-only): load balancer and CDN TLS
   policies, KMS key types, certificate inventories, storage encryption
   settings in AWS, Azure and Google Cloud.
4. **PKI planning:** certificate inventory with expiry and algorithm, and a
   view of what moves when post-quantum certificates become available.

**Done when.** For a failing endpoint, Rewrap shows the exact change, can test
that the path tolerates it, and a cloud account scan needs only read-only
credentials.

**Risks.** Cloud APIs change; each provider integration has recorded test
fixtures and a clear "last verified" date.

---

## Phase 6: Catch the mistakes AI will find first

**Problem.** Capable AI will find implementation mistakes (reused nonces,
predictable randomness, weak key derivation) long before it breaks the
mathematics.

*Status: done for Go (`rewrap misuse`): nine rules, function-level data
flow, suppressions, SARIF, autofixes for the two mechanical cases, a labeled
benchmark enforced in CI and a hand-reviewed run on about 22,700 files of real
Go code ([results](misuse.md)). Not yet: Python, Java and TypeScript;
cross-function data flow; opening fix pull requests automatically.*

**Build.**

1. **Misuse detection** beyond API names: nonce or IV reuse, ECB mode, static
   IVs, keys from passwords without a proper KDF, non-cryptographic random
   number generators, disabled certificate verification, hardcoded secrets.
2. **Data-flow awareness** for Go first, then Python, Java and TypeScript, so
   findings point at the real cause, with low false-positive rates measured
   on public code.
3. **Fix suggestions and pull requests:** replace a vulnerable call with the
   policy-based SDK call or a safe standard-library pattern, with tests.
4. **Benchmarks:** published precision and recall on a labeled corpus.

**Done when.** On a labeled benchmark, the detector finds the common misuse
classes with published precision, and suggested fixes compile and pass tests.

**Risks.** Static analysis noise. We publish measured precision and default to
high-confidence findings only.
