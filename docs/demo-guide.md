# Live demo guide

A step-by-step script for showing Rewrap on someone else's machine, in
about 25 minutes. Run the commands in order; each step says what to say
and what you should see. Everything runs in one folder, `~/rewrap-demo`,
which you delete at the end.

The commands are checked in CI against every change (`scripts/test-demo-guide.sh`),
and they read the version you installed, so this page stays right release
after release.


## 1. Install

macOS or Linux with Homebrew:

```bash
brew install miteshpant/tap/rewrap
```

Linux without Homebrew (the script checks the release signature first):

```bash
curl -fsSL https://miteshpant.github.io/rewrap/install.sh | sh
```

Check it:

```bash
rewrap version
```

You should see `rewrap v0.7.0` or later.

## 2. Make the demo folder

```bash
mkdir -p ~/rewrap-demo && cd ~/rewrap-demo
rewrap demo .
```

Then download the example files that match the installed version (network
logs, Active Directory templates, code samples):

```bash
v=$(rewrap version | awk 'NR==1{print $2}'); v=v${v#v}
curl -fsSL "https://github.com/miteshpant/rewrap/archive/refs/tags/$v.tar.gz" | tar xz
mv "rewrap-${v#v}" kit
```

 *"`demo` made 15 files the way real systems make them: PGP archives,
backups, certificates, keys, tokens, an encrypted ZIP."*

## 3. Find what is at risk

```bash
rewrap scan data
```

You should see a score near 19/100 and a table: OpenPGP archives encrypted
to RSA, RSA and ECDSA certificates, private keys, JWE tokens.

*"Each line is a place where data can be recorded today and decrypted
once quantum computers break RSA and elliptic curves. The ranking puts what
must stay secret longest first."*

## 4. The shareable report

```bash
rewrap scan data -o report.html
open report.html            # Linux: xdg-open report.html
```

Show the summary, the ranked findings, and the advice on each.

The same scan as a cryptographic bill of materials (CBOM) for other tools:

```bash
rewrap scan data --format cyclonedx -o cbom.json
rewrap scan data --format cyclonedx-files -o bom-dependency-track.json
```

 *"CycloneDX 1.6, checked against the official schema. The first is the
full CBOM, which CBOMkit reads. The second is for Dependency-Track 4, which
does not accept cryptographic assets yet, so each file is a component with
its risk as properties. Both are tested against the real tools."*

## 5. Fix it: preview, then upgrade

```bash
rewrap plan data --keyring keys/keyring.json --pgp-key keys/pgp-private.asc
rewrap migrate data --keyring keys/keyring.json --pgp-key keys/pgp-private.asc --yes
rewrap scan data
```

You should see 5 objects upgraded, then the score rise.

 *"Every file is decrypted again and compared before the original is
replaced. If anything fails, the original stays. It never overwrites a file
that changed meanwhile, and it refuses to drop anyone who could read a file
before."*

## 6. Source code, read like a programmer would

```bash
rewrap scan kit/pkg/misuse/testdata/corpus
rewrap misuse kit/pkg/misuse/testdata/corpus
```

You should see key sizes in the findings (RSA-1024, DSA-1024, AES-ECB),
then misuse findings in Go, Python and Java: fixed IVs, hardcoded keys,
disabled certificate checks, weak password hashing, predictable random
numbers.

 *"Comments and strings are never mistaken for code, and sizes are read
from the code itself. CI can fail a pull request on these."*

## 7. What real network traffic uses (no scanning)

```bash
rewrap traffic kit/pkg/netscan/testdata/traffic -o traffic.html
open traffic.html
```

The folder holds Zeek `ssl.log`, `ssh.log` and `x509.log`, and a firewall
decryption log exported as CSV with PAN-OS column names.

 *"For each server, the share of connections already on post-quantum
key exchange, and which clients are not. One caveat: on a session the
firewall decrypts, the log shows the firewall's own handshake. Sessions it
does not decrypt show the real client and server. Logging successful
handshakes has to be on."*

## 8. Active Directory certificate templates

```bash
rewrap windows --no-stores --templates kit/pkg/winstore/testdata/templates.ldf
```

You should see six templates with their key algorithm, size and validity.
One is flagged as the ESC1 pattern: anyone allowed to enroll can get a login
certificate in another person's name.

 *"Fix the template and every certificate issued from it changes. On a
domain-joined Windows machine, `rewrap windows --ad` reads them straight
from AD, and `rewrap windows` also reads the machine's certificate stores,
including whether each key is in the TPM and whether it can be exported."*

## 9. Fix a password-protected ZIP

```bash
mkdir -p zipdemo
printf 'salary,name\n120000,alice\n' > payroll.csv
zip -q -P demo-pass zipdemo/payroll-2019.zip payroll.csv
printf 'demo-pass\n' > zip-password.txt
rewrap scan zipdemo
rewrap migrate zipdemo --policy zip-aes256 --zip-password-file zip-password.txt --yes
rewrap scan zipdemo
```

You should see ZipCrypto (critical) become WinZip AES-256 (no risk).

 *"Old ZIP encryption can be broken today, no quantum computer needed.
Same password, everything else kept. The password comes from a file, never
the command line. It opens in 7-Zip and WinZip; the ZIP support built into
Windows and macOS cannot open AES ZIPs."*

## 10. Fix encrypted email (S/MIME) to ML-KEM

```bash
mkdir -p maildemo
openssl req -x509 -newkey rsa:2048 -nodes -keyout old-mail.key -out old-mail.crt -subj /CN=finance -days 30
printf 'Board minutes: acquisition approved.\n' > minutes.txt
openssl smime -encrypt -aes256 -in minutes.txt -out maildemo/minutes.eml old-mail.crt
rewrap scan maildemo
rewrap cms keygen -o pq-mail
rewrap migrate maildemo --policy cms-pq --cms-key old-mail.key --cms-key pq-mail.key --cms-recipient pq-mail.pub --yes
rewrap scan maildemo
```

You should see RSA (critical) become ML-KEM-768 with AES-256-GCM (no
risk).

 *"This is the IETF standard for ML-KEM in CMS, and OpenSSL 3.6 opens
it. Mail clients do not read it yet, so today this is for archives."*

## 11. Websites and their key exchange

```bash
rewrap scan tls://www.google.com tls://www.cloudflare.com
rewrap remediate nginx
```

Add a public site of their choice if they want; this is an ordinary TLS
handshake.

 *"`remediate` gives the configuration that turns on the hybrid
post-quantum key exchange for nginx, Apache, HAProxy, Envoy, cloud load
balancers and more. `rewrap pqcheck` tests that the network path tolerates
the larger handshake first."*

## 12. Post-quantum signatures

```bash
rewrap keygen --scheme Ed25519MLDSA65 --label demo
rewrap sign data/docs/README.txt
rewrap verify --require-pq data/docs/README.txt.rws data/docs/README.txt
```

You should see a line starting `valid:` that names the hybrid scheme (Ed25519 with ML-DSA-65).

## 13. Three binaries: find, scan, fix, kept apart

For a security team, show that the part that reads and the part that changes
things are separate programs. Install the three (the same signed install
script, one binary each):

```bash
for b in rewrap-finder rewrap-scanner rewrap-remediator; do
  curl -fsSL https://miteshpant.github.io/rewrap/install.sh | REWRAP_BINARY=$b sh
done
```

Then, in a fresh copy of the demo data:

```bash
mkdir -p split && (cd split && rewrap demo .)
rewrap-finder discover --path split/data -o sources.json
rewrap-scanner scan --sources sources.json
rewrap-scanner migrate split/data
```

You should see `Found 1 source: path 1`, the same findings as step 3 (score
near 19/100), and then `rewrap-scanner: unknown command "migrate"`.

![The scanner scans from a source list and has no migrate command](assets/cli-scanner.png)

 *"The finder lists what to scan, the scanner reads and rates it, and the
scanner cannot change anything: it has no migrate command and CI checks it
contains no code that re-encrypts, reissues certificates or holds keys.
Approve it on its own; give the remediator to fewer machines."*

Now the fix, with the remediator only:

```bash
rewrap-remediator plan split/data --keyring split/keys/keyring.json --pgp-key split/keys/pgp-private.asc
rewrap-remediator migrate split/data --keyring split/keys/keyring.json --pgp-key split/keys/pgp-private.asc --yes
rewrap-scanner scan --sources sources.json
```

You should see `5 done`, then the score rise.

![The remediator: plan, migrate, and the score after](assets/cli-remediator.png)

Finding what nobody listed, and comparing it with the CMDB:

```bash
printf 'Application,Owner,Host name\nCustomer portal,Ana Ruiz,fw.example.com\nLegacy site,Tom Becker,old.example.com\nHR,Priya Shah,hr.example.com\n' > cmdb.csv
rewrap-finder discover --traffic kit/pkg/netscan/testdata/traffic --cmdb cmdb.csv -o found.json
rewrap-finder reconcile --cmdb cmdb.csv found.json
```

You should see `coverage 67%`: two of the three CMDB hosts were seen in
traffic, `hr.example.com` was not, and eleven servers in the logs are not in
the CMDB at all.

![The finder: discovery, then coverage against the CMDB](assets/cli-finder.png)

 *"No tool finds everything, so it reports coverage. Point it at your
cloud organization (`--aws-organization`, `--azure`, `--gcp`), DNS, public
certificate logs and firewall logs, and the shadow-IT list is the work
nobody knew about. `rewrap-finder assign` then splits the list per agent;
each agent only scans what its own config lists, so the server can never
widen it."*

## 14. The control plane: a team's view (Docker)

```bash
rewrap up --scan ~/rewrap-demo/data
```

It prints the address (`http://127.0.0.1:8080`) and where the admin token
is (`~/.rewrap/stack/.env`, `REWRAP_ADMIN_TOKEN`). Open it and sign in.
Show:

- **Overview:** the score and what is at risk.
- **New scan:** the setup guide, including the Kubernetes, network-log,
  Windows and database sources.
- **Plan:** owners from a CMDB, Jira or ServiceNow tickets (connected from
  this page), shared components, the federal inventory and the M-26-15
  migration plan.
- **Trends**, **Compliance** and the **Audit log**.
- **Agents:** each agent's sources and whether it may migrate. The agent
  `rewrap up` starts is scan-only, so on **New scan** the Migrate choice is
  greyed out for it: only an agent whose own config sets `allow_migrate`
  can change data, whatever the server asks.

![New job: Migrate is greyed out for a scan-only agent](assets/ui-scan-only-agent.png)

Talking points for a large company (configuration, not shown live):

- **Access per application:** identity-provider groups can be limited to
  some applications or business units, and see and fix only those.
- **Accounts from SCIM:** Okta or Entra ID create and remove accounts;
  someone who leaves loses access at once.
- **Scale and backups:** one server held 10 million objects from 1,000
  agents in 149 MB of memory; `rewrap-server backup` takes a signed backup
  with the server running, and several servers can share PostgreSQL.
- **Existing tools:** the audit log goes to Splunk or Microsoft Sentinel,
  with ready-made dashboards and alert rules.

Stop it afterwards:

```bash
docker compose --project-directory ~/.rewrap/stack down -v
```

## Optional steps

**A database without TLS** (Docker):

```bash
docker run -d --name demo-pg -e POSTGRES_PASSWORD=demo -p 5432:5432 postgres:16
sleep 5
rewrap scan tls+postgres://127.0.0.1:5432
docker rm -f demo-pg
```

You should see "No TLS (plaintext postgres)", high risk. No database
password is needed for this check.

**A Kubernetes cluster** (only with a cluster they are happy to show).
Rewrap uses the same kubeconfig as `kubectl` (`~/.kube/config`, or
`$KUBECONFIG`), so first see which clusters this machine knows and which one
is selected:

```bash
kubectl config get-contexts
kubectl config current-context
```

The `NAME` column is the context; the selected one has a `*`. With no
`--context`, Rewrap reads the selected one:

```bash
rewrap k8s
```

To read another, name it, for example `rewrap k8s --context prod-eks`.
`kubectl get secrets -A` should work first: Rewrap needs read access to
Secrets, Ingresses and, if installed, cert-manager and Istio resources.

It reads Secrets, Ingress TLS, cert-manager Certificates and Istio policies,
and never keeps a secret's value. No cluster at hand? `kind create cluster`
makes a local one in a minute (Docker needed), though it will have little
to find.

**Reissuing certificates** needs a real domain and an ACME CA, so explain
rather than run it:

```bash
rewrap cert renew -h
```

 *"It reissues over ACME (Let's Encrypt or a private CA), can put the
new certificate into the same AWS Certificate Manager ARN so load balancers
keep working, and switches cert-manager certificates to a new key. Public
CAs cannot issue post-quantum certificates yet; short-lived, automatically
renewed certificates make that switch a configuration change later."*

## Clean up

```bash
cd ~ && rm -rf ~/rewrap-demo
```

If you also ran step 14, delete `~/.rewrap/stack` after stopping it, and
`~/.rewrap/keyring.json` if you made keys. To uninstall:
`brew uninstall rewrap`, or delete `~/.local/bin/rewrap` (and
`rewrap-finder`, `rewrap-scanner`, `rewrap-remediator` if you installed
them).

## If something goes wrong

- **The install script stops and asks for cosign:** it will not install a
  download it cannot check. Use Homebrew, install cosign, or run with Docker:
  `docker run --rm -v "$PWD:/data" ghcr.io/miteshpant/rewrap scan /data`.
- **`open` is not found:** on Linux use `xdg-open`; or just open the file
  from the file browser.
- **No internet for step 11:** skip it; everything else works offline.
- **`REWRAP_BINARY` is not recognised, or the download is not found:** the
  separate binaries ship from the release after v0.7.7; with an older
  release, use `rewrap` for every step.
- **`rewrap up` fails:** check that Docker is running (`docker info`).
- **`rewrap up` stops after "Registering the agent"** (fixed after v0.7.0):
  an agent token from an earlier installation was kept. Delete it with
  `rm ~/.rewrap/stack/config/agent-token` and run `rewrap up` again, or start
  from scratch: `docker compose --project-directory ~/.rewrap/stack down -v`,
  then `rm -rf ~/.rewrap/stack`.
