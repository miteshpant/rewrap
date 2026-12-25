# The cryptography you don't own

Most cryptography in a company runs inside software it buys or pulls in:
libraries, container base images, appliances, cloud services. You cannot
change that code, but you can know where it is, what it can do, and who has
to fix it.

![rewrap libs output](assets/cli-libs.png)

## Find cryptographic libraries

`rewrap libs` reads executables, shared libraries, Java archives, unpacked
container filesystems and `docker save` images:

```bash
rewrap libs /opt/app                        # a directory or root filesystem
docker save registry.example.com/app:1.4 -o app.tar
rewrap libs app.tar -o app-libs.html        # every layer of an image
rewrap libs app.tar --fail-on high          # CI gate: exit 3 on high risk
rewrap libs --matrix                        # what each version can do
```

It recognizes:

| What | How |
| --- | --- |
| Go programs | Go build information embedded in the binary (exact Go version) |
| OpenSSL | Version string in `libcrypto`, `libssl` or binaries linked against them |
| Java runtimes | The JDK `release` file |
| Bouncy Castle | Maven metadata or manifest in the jar, including shaded copies inside fat jars |

Each finding states the library and version, what that version can do for
post-quantum cryptography (from the [capability matrix](capabilities.md)), the
evidence it was found by, and a confidence level. Version-based detection can
be wrong for patched builds, so the evidence is always shown.

Copies of OpenSSL in a distribution's system directories are treated
differently from copies bundled with an application: distributions often
backport security fixes after upstream support ends, so those are rated high
rather than critical, with advice to check the distribution's support status.

In a `docker save` image, layers are merged in the order the image's
`manifest.json` gives: a file that a later layer deletes or replaces is not
reported, because it is not in the running container. Without a
`manifest.json` the order is not known, so every layer's files are
reported. Layers are read as a stream, whatever their size. Layers
compressed with zstd are not read yet: they are listed as errors (the scan
is then marked partial), so re-export the image with gzip layers to scan
them.

### Send results to the control plane

Imported scans join the inventory, the compliance packs and the plan:

```bash
rewrap libs app.tar --format json -o app-libs.json
curl -H "Authorization: Bearer $REWRAP_TOKEN" -H 'Content-Type: application/json' \
  --data-binary @app-libs.json https://rewrap.example.com/api/v1/scans/import
```

`POST /api/v1/scans/import` needs the operator role. The latest import of each
source replaces the previous one; imports are recorded in the audit log.

## Supplier CBOMs

Suppliers increasingly publish a cryptographic bill of materials (CBOM) in
CycloneDX 1.6. Import one so its findings sit next to your own:

```bash
rewrap import-cbom --vendor acme acme-gateway.cdx.json -o acme.json
```

Each component that depends on cryptographic assets becomes a finding listing
them, at a location like `cbom://acme/Gateway 7.2/openssl 3.0.13`. Algorithms
Rewrap does not recognize are rated from the CBOM's declared NIST quantum
security level. In the control plane, use **Plan → Import a
supplier's CycloneDX CBOM** or `POST /api/v1/ee/plan/cbom?vendor=acme`.

The vendor must be the `id` of a vendor in the planning file, or its
findings belong to no vendor. The control plane refuses an id it does not
know; on the command line, add `--config plan.json` to have it checked.

## Vendor register

List suppliers in the planning file (see [Migration planning](planning.md)):

```json
"vendors": [
  {
    "id": "acme",
    "name": "Acme Networks",
    "contact": "pq-program@acme.example",
    "products": ["Acme Gateway 7"],
    "patterns": ["/opt/acme/", "cbom://acme/"],
    "status": "planned",
    "roadmap": "Hybrid ML-KEM TLS in Gateway 8.0",
    "evidence": "Letter from Acme CISO, 2026-10-14 (SEC-5521)",
    "due_date": "2027-06-30",
    "last_reviewed": "2026-10-14"
  }
]
```

| Status | Meaning |
| --- | --- |
| `unknown` | Not asked yet, or no answer |
| `no-plan` | The supplier has no post-quantum plan |
| `planned` | A committed date (`due_date`) |
| `available` | Available, not yet deployed here |
| `deployed` | Deployed here |

Findings are attributed to a vendor by `patterns` or by `--vendor` on import.
The board report then shows each vendor's exposure and flags:

- **no plan**: status `unknown` or `no-plan` with findings at risk;
- **overdue**: past the committed date with findings still at risk;
- **claims deployed**: status `deployed`, but findings are still
  quantum-vulnerable, so the claim does not match the evidence;
- **not reviewed in the last year**.

Send suppliers the [vendor questionnaire](vendor-questionnaire.md) to fill in
`status`, `roadmap` and `evidence`.
