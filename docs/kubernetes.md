# Scanning a Kubernetes cluster

`rewrap k8s` reads a cluster's Secrets, Ingresses, cert-manager Certificates
and Istio mutual TLS policies, and reports the cryptography they use. It only
reads: it never changes the cluster, and it never stores or prints a secret's
value.

```bash
rewrap k8s                          # the current kubectl context
rewrap k8s --context prod-eks -o k8s.html
rewrap k8s --namespace shop --namespace payments --format json > k8s.json
rewrap k8s --fail-on high           # exit 3 in CI if anything is high risk
```

The report has the same formats as `rewrap scan` (HTML, JSON, SARIF, CSV,
CycloneDX) and can be uploaded to the control plane like any other scan.

## What it reports

| Object | What Rewrap looks at | Location |
| --- | --- | --- |
| Secret (`kubernetes.io/tls` and `Opaque`) | Each value is decoded and checked like a file: certificates, private keys, PGP and CMS data, tokens. Service-account tokens, Helm releases, registry credentials and basic-auth secrets are skipped. | `k8s://CLUSTER/NS/secret/NAME/KEY` |
| Ingress with TLS | The algorithm of the certificate it serves, from its TLS secret, and its hosts. A missing secret is reported as low risk. | `k8s://CLUSTER/NS/ingress/NAME` |
| Ingress without TLS | Hosts served in plain HTTP: medium risk. | `k8s://CLUSTER/NS/ingress/NAME` |
| cert-manager Certificate | The key it will be issued with (RSA-2048 when not set), and whether the private key is rotated at renewal (`rotationPolicy: Always`). Changing the algorithm here changes every future certificate. | `k8s://CLUSTER/NS/certificate/NAME` |
| Istio PeerAuthentication | Mutual TLS turned off (`DISABLE`, high) or not enforced (`PERMISSIVE`, medium), for the workload or individual ports. | `k8s://CLUSTER/NS/peerauthentication/NAME` |

Clusters without cert-manager or Istio are scanned without them.

**No secret values leave the cluster.** A value is decoded in memory, checked,
and dropped; findings hold only the algorithm, key size, certificate subject
and expiry, and where the value was. A private key is reported as "private key
stored in a Secret" without its bytes.

## How it signs in

- **kubectl context** (default): Rewrap asks `kubectl config view` for the
  context's address and credentials, so anything kubectl can use works: client
  certificates, tokens, and exec plugins such as `aws eks get-token`,
  `gke-gcloud-auth-plugin` and `kubelogin`. `--context` picks a context.
- **A JSON kubeconfig** (`--kubeconfig file.json`): read directly, no kubectl
  needed. Exec plugins still run.
- **Inside the cluster** (`--in-cluster`): the pod's service account.

The old `auth-provider` field (removed in Kubernetes 1.26) is not supported;
use the provider's exec plugin.

## Permissions

The scan needs `get` and `list` on four resources, nothing else.
[`deploy/kubernetes/scanner-rbac.yaml`](https://github.com/miteshpant/rewrap/blob/main/deploy/kubernetes/scanner-rbac.yaml)
creates a `rewrap-scanner` service account with exactly that:

```yaml
rules:
  - apiGroups: [""]
    resources: [secrets]
    verbs: [get, list]
  - apiGroups: [networking.k8s.io]
    resources: [ingresses]
    verbs: [get, list]
  - apiGroups: [cert-manager.io]
    resources: [certificates]
    verbs: [get, list]
  - apiGroups: [security.istio.io]
    resources: [peerauthentications]
    verbs: [get, list]
```

Reading Secrets is sensitive. To limit the scan to some namespaces, bind the
ClusterRole with a RoleBinding in each namespace instead of a
ClusterRoleBinding, and pass `--namespace` for each. Without permission, the
scan stops with an error naming what it could not read.

## From the agent or the control plane

An enrolled agent can scan its cluster on a schedule: in the setup wizard
choose **Kubernetes cluster**, or add a source `k8s://in-cluster` (agent
running as a pod with the `rewrap-scanner` service account) or `k8s://CONTEXT`
(a kubectl context on the agent's machine). Kubernetes sources are scanned,
never migrated.

## How it is tested

`scripts/test-k8s.sh` runs in CI: it starts a [kind](https://kind.sigs.k8s.io)
cluster, seeds TLS and opaque Secrets, Ingresses, a cert-manager Certificate
and PeerAuthentication policies, then scans as an administrator, as the
read-only `rewrap-scanner` account (with no kubectl on the path), and as an
account with no permissions, which must be refused. The detection benchmark
has a Kubernetes category scored against a labelled cluster.
