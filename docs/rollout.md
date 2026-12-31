# Turn it on without breaking things

Hybrid post-quantum key exchange (X25519MLKEM768) adds about 1.2 kB to the
TLS ClientHello. That usually pushes it past one TCP segment, and some older
firewalls, proxies and load balancers mishandle a ClientHello split across
segments: connections hang or reset. That fear, more than missing software,
is why teams hesitate. Rewrap gives you three tools to remove it.

![rewrap pqcheck and remediate output](assets/cli-pqcheck.png)

## 1. Test the path first: `rewrap pqcheck`

```bash
rewrap pqcheck tls://www.example.com tls://10.0.4.12:8443
```

For each endpoint it makes two handshakes from where you run it:

1. a small classical one (X25519 only), as a baseline;
2. a large post-quantum one offering X25519MLKEM768 (retried once).

| Verdict | Meaning |
| --- | --- |
| `ok` | The path carries the large ClientHello. If the server also negotiated X25519MLKEM768, you are done; if not, enabling it on the server is safe *for this path*. |
| `broken` | The classical handshake works and the post-quantum one fails: something on the path, or the server, mishandles large ClientHellos. Fix or bypass it before enabling post-quantum key exchange for clients on this path. Exit code 3. |
| `unreachable` | No handshake works, classical (X25519, P-256, P-384 or P-521, TLS 1.2 RSA key transport included) or post-quantum-only, so nothing can be concluded. A server that accepts only post-quantum key exchange is `ok`. |

The large handshake tests the path even when the server has no post-quantum
support yet (it simply picks X25519), so you can test before changing the
server. Run it from where your clients are: the office network, a branch,
a partner's network, a CI runner. A path that works from one place may not
from another. `--json` gives the measured ClientHello sizes and handshake
times.

**Every endpoint the finder found.** `--sources` tests every TLS endpoint in
a source list: the load balancers, CloudFront distributions, Application
Gateway listeners, web apps and Ingress hosts that discovery found in cloud
inventory, whose TLS policy the cloud scan reads but whose real handshake
it does not try.

```bash
rewrap-finder discover --aws-organization --azure --from-scan k8s.json -o found.json
rewrap pqcheck --sources found.json
```

**Which paths to test?** If you keep Zeek, firewall or proxy access logs,
`rewrap traffic --coverage` lists the client networks whose handshakes fail
while other networks reach the same service post-quantum, each with the
`pqcheck` command to run from there ([Network logs](traffic.md#how-much-traffic-is-post-quantum)).

## 2. Change the configuration: `rewrap remediate`

```bash
rewrap remediate            # list platforms
rewrap remediate nginx      # the configuration, requirements and how to verify
```

| Platform | Change |
| --- | --- |
| nginx | `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` (OpenSSL 3.5+) |
| Apache httpd | `SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:prime256v1` (OpenSSL 3.5+) |
| HAProxy | `ssl-default-bind-curves X25519MLKEM768:X25519:P-256` (OpenSSL 3.5+) |
| Caddy | On by default when built with Go 1.24+; keep `x25519mlkem768` if you set `curves` |
| Envoy | `ecdh_curves: ["X25519MLKEM768", "X25519", "P-256"]` |
| Go programs | On by default from Go 1.24; do not set `CurvePreferences` without it |
| Kubernetes ingress-nginx | ConfigMap `ssl-ecdh-curve: "X25519MLKEM768:X25519:prime256v1"` |
| AWS ALB and NLB | A security policy with `PQ` in its name |
| CDNs | Client-side and origin-side settings, per provider |

Every configuration keeps classical groups after the hybrid one, so clients
without post-quantum support still connect. Where an exact option or version
could not be confirmed from the product's own documentation, the guidance
says what to check instead of guessing. Each TLS finding without post-quantum
key exchange points here.

## 3. Check what is deployed in the cloud: `rewrap aws`

```bash
rewrap aws --region us-east-1 --region eu-west-1 -o aws.html
```

A read-only inventory using the default AWS credential chain:

| Service | What is reported |
| --- | --- |
| KMS | Every key's spec and usage: RSA and elliptic-curve keys are quantum-vulnerable; symmetric, HMAC, ML-KEM and ML-DSA keys are not. Keys pending deletion are skipped. |
| Certificate Manager | Every certificate's key algorithm, domain, expiry and whether it is in use (all key types are requested; by default the API returns only RSA). |
| Elastic Load Balancing v2 | Every HTTPS and TLS listener's security policy, and whether the load balancer is internet-facing. The policy's protocols and suites are checked (TLS 1.0/1.1 and RSA key transport are flagged whatever the name says). Post-quantum key exchange is judged from the policy name (`PQ`), since the API does not list key-exchange groups: confirm with `rewrap scan tls://<dns-name>:<port>`. |
| Classic Load Balancers | Every HTTPS and SSL listener: always quantum-vulnerable (Classic Load Balancers cannot negotiate post-quantum key exchange), plus the SSL 3.0, TLS 1.0/1.1 and RSA key transport ciphers its negotiation policy enables. |
| API Gateway | Every custom domain name of REST APIs and of HTTP and WebSocket APIs, judged by its security policy: `TLS_1_0` allows TLS 1.0 and 1.1; only the `*_PQ_*` policies (REST APIs) offer post-quantum key exchange. |
| CloudFront | Every distribution's minimum viewer protocol version (the default `*.cloudfront.net` certificate allows TLS 1.0). The API does not say which key exchange viewers get, so the finding asks you to confirm with `rewrap scan tls://<domain>`. |

Required permissions (all read-only): `kms:ListKeys`, `kms:DescribeKey`,
`acm:ListCertificates`, `elasticloadbalancing:DescribeLoadBalancers`,
`elasticloadbalancing:DescribeListeners`,
`elasticloadbalancing:DescribeSSLPolicies`,
`elasticloadbalancing:DescribeLoadBalancerPolicies`, `cloudfront:ListDistributions`,
`apigateway:GET` (on `/domainnames` and `/v2/domainnames`). A missing permission is reported as
an error for that part only; the rest of the scan continues.

Results use the same formats as other scans (`-o aws.json`, `--format sarif`,
`--fail-on high`) and can be sent to the control plane with
`POST /api/v1/scans/import`.

The AWS integration is tested against recorded API shapes (fakes of the AWS
SDK clients). Last verified against the AWS SDK for Go v2 on 2026-12-05.

### Azure: `rewrap azure`

```bash
rewrap azure --subscription 00000000-0000-0000-0000-000000000000 -o azure.html
rewrap azure --vault https://contoso-kv.vault.azure.net
```

| Service | What is reported |
| --- | --- |
| Key Vault keys | Every key's type, curve or size and operations: RSA and EC keys are quantum-vulnerable (RSA keys that wrap or encrypt are rated by your secrecy horizon); `oct` (AES) keys are not. |
| Key Vault certificates | Every certificate's key type and expiry. |
| Application Gateway | Every gateway with an HTTPS listener: its TLS policy and minimum version (a gateway without a policy uses `AppGwSslPolicy20150501`, which allows TLS 1.0), RSA key transport suites in custom policies. Application Gateway offers no post-quantum key exchange. |

Tokens: `AZURE_MANAGEMENT_TOKEN` (Resource Manager, for `--subscription`) and
`AZURE_ACCESS_TOKEN` (Key Vault), or a managed identity. For example
`az account get-access-token --resource https://management.azure.com/` and
`--resource https://vault.azure.net`. Access needed (read-only): Reader on
the subscriptions, and list/get on keys and certificates in each vault.
Azure Front Door is not covered yet.

The Key Vault token is sent only to Key Vault hosts over https
(`NAME.vault.azure.net`, `NAME.managedhsm.azure.net` and the government and
China clouds' equivalents). Links a vault or Resource Manager returns (next
pages, key and certificate IDs) are followed only on the same host, and
redirects to another host are not followed: a vault URL that is not a Key
Vault, or a link that leaves it, is reported as an error.

### Google Cloud: `rewrap gcp`

```bash
rewrap gcp --project my-project -o gcp.html
```

| Service | What is reported |
| --- | --- |
| Cloud KMS | Every key's algorithm and purpose, in every location (or `--location`): RSA and EC keys are quantum-vulnerable; symmetric, HMAC, ML-KEM and ML-DSA keys are not. |
| Load balancers | Every target HTTPS proxy and SSL proxy: its SSL policy's minimum TLS version and profile (no policy means Google's default, COMPATIBLE with TLS 1.0; COMPATIBLE and custom policies with `TLS_RSA_*` allow RSA key transport). The API does not expose key exchange, so findings ask you to confirm with `rewrap scan tls://`. |
| SSL certificates | Every Compute Engine SSL certificate's key algorithm and expiry. |

Token: `GOOGLE_OAUTH_ACCESS_TOKEN` (for example `gcloud auth print-access-token`)
or the metadata server. Roles: `roles/cloudkms.viewer` and
`roles/compute.viewer`. Certificate Manager certificates are not covered yet.

The Azure and Google Cloud inventories use the providers' REST APIs and are
tested against recorded response shapes (local fake servers), not against
live accounts.

## Certificates

Certificates found on disk, on endpoints and in ACM carry their key algorithm
and expiry. Certificate signatures matter less for "harvest now, decrypt
later" than key exchange, but long-lived roots and code-signing keys need a
plan: the board report's priorities rank them by secrecy horizon and exposure
like everything else.
