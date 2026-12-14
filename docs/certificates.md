# Reissuing certificates

Rewrap finds weak, long-lived and expiring certificates; `rewrap cert`
replaces them. Each command issues a new certificate with a new key, checks
it, and only then puts it in place.

Public CAs do not issue post-quantum (ML-DSA) certificates yet. What can be
done now is to replace RSA-1024/2048, SHA-1 and long-lived certificates
with short-lived ones on a strong key, renewed automatically. Once
certificates renew on their own, moving to post-quantum ones is a
configuration change rather than a project.

## Files on a server: ACME

```bash
rewrap cert renew --cert /etc/nginx/tls/site.crt --key /etc/nginx/tls/site.key \
  --http-listen :80 --email ops@example.com --key-type ecdsa-p256
```

- The names come from the certificate in use (or `--domain`, repeatable).
- The certificate is ordered over ACME: from Let's Encrypt by default, or
  from a private CA that speaks ACME with `--acme-directory` (step-ca,
  HashiCorp Vault's PKI, EJBCA and others). Use `--acme-ca` to
  trust a private ACME server's own TLS certificate, and `--eab-kid` and
  `--eab-hmac-file` for CAs that require external account binding.
- Domain ownership is proven with HTTP-01. Either Rewrap answers the
  challenge itself (`--http-listen :80`, when nothing else listens there),
  or it writes the challenge file under the web server's root
  (`--webroot /var/www/html`) and removes it afterwards.
- The new key is `ecdsa-p256` (default), `ecdsa-p384`, `rsa-3072` or
  `rsa-4096`.
- The old files are copied to `name.bak-YYYYMMDDHHMMSS`, then the new chain
  and key replace them atomically; the key file is readable by its owner
  only. Reload the server afterwards (`nginx -s reload`,
  `systemctl reload apache2`).
- The ACME account key is kept in the user's configuration folder
  (`--account-key` to choose).

## AWS Certificate Manager

For a certificate imported into ACM, add `--acm-arn` to `cert renew`: the
new certificate is re-imported under the same ARN, so load balancers,
CloudFront distributions and API Gateway domains that use the ARN serve it
without any change.

```bash
rewrap cert renew --domain shop.example.com --webroot /var/www/html \
  --acm-arn arn:aws:acm:us-east-1:123456789012:certificate/0f1e…
```

Certificates ACM issued itself renew automatically and cannot be replaced
this way. To move one to a stronger key, request a new one and point its
users at the new ARN:

```bash
rewrap cert acm-request --domain shop.example.com --domain www.shop.example.com --key-type ecdsa-p384
```

The AWS credentials need `acm:DescribeCertificate` and
`acm:ImportCertificate` (renew) or `acm:RequestCertificate` (request).

## Kubernetes: cert-manager

```bash
rewrap cert k8s-renew --context prod --namespace shop --name shop-tls --algorithm ECDSA --size 384
```

Rewrap sets the Certificate's private key to the algorithm and size given,
with `rotationPolicy: Always` (a new key at every renewal), asks
cert-manager to issue now (as `cmctl renew` does), and waits until the
Secret holds the new certificate. The issuer does the issuing; Rewrap
never sees the private key. The least it needs, in the Certificate's
namespace:

```yaml
rules:
  - apiGroups: [cert-manager.io]
    resources: [certificates]
    verbs: [get, patch]
  - apiGroups: [cert-manager.io]
    resources: [certificates/status]
    verbs: [patch]
  - apiGroups: [""]
    resources: [secrets]
    resourceNames: [shop-tls]
    verbs: [get]
```

## Check the result

Rescan afterwards: the finding for the old certificate is gone, and the
score rises. `rewrap scan /etc/nginx/tls`, `rewrap k8s`, or the scheduled
agent scan.

## How it is tested

- Against Pebble, Let's Encrypt's test CA, in CI: a site's RSA-2048
  certificate is reissued as ECDSA P-384 with real HTTP-01 validation,
  through both the built-in responder and a webroot; the files, backups and
  key permissions are checked, and a renewal against an untrusted ACME
  server changes nothing.
- Against moto's ACM emulator: an imported certificate is replaced under
  the same ARN; replacing an ACM-issued one is refused with advice.
- On a kind cluster with cert-manager: an RSA-2048 Certificate is reissued
  as ECDSA P-384 by a service account with only the permissions above; one
  without them is refused.
