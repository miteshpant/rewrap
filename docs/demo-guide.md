# Live demo guide

A step-by-step script for showing Rewrap on someone else's machine, in
about 25 minutes. Rewrap comes as four programs; the demo shows the three
that work on data, in the order a team would use them (the fourth,
`rewrap-agentwatch`, has its own guide: [agentwatch.md](agentwatch.md)):

| Part | Binary | What it does | What it may touch |
| --- | --- | --- | --- |
| 1 | `rewrap-finder` | Lists what should be scanned | Inventories, logs and cloud APIs; connects to nothing it lists |
| 2 | `rewrap-scanner` | Finds and rates cryptography | Reads only; holds no keys; cannot change anything |
| 3 | `rewrap-remediator` | Upgrades what can be upgraded | The keys you give it, and write access to what it fixes |

Run the commands in order; each step says what to say and what you should
see. Everything runs in one folder, `~/rewrap-demo`, which you delete at
the end.

The commands are checked in CI against every change (`scripts/test-demo-guide.sh`),
and they read the version you installed, so this page stays right release
after release.


## 1. Install what you need

Each binary installs on its own, so a team installs only the part it has
approved. With Homebrew (macOS or Linux):

```bash
brew install miteshpant/tap/rewrap-finder
```

```bash
brew install miteshpant/tap/rewrap-scanner
```

```bash
brew install miteshpant/tap/rewrap-remediator
```

`brew install miteshpant/tap/rewrap` installs all three, plus the
all-in-one `rewrap`, the server and the agent. Install either that or the
separate ones: Homebrew refuses both on one machine.

Without Homebrew, the install script checks the release signature first,
then installs the one binary you name:

```bash
curl -fsSL https://miteshpant.github.io/rewrap/install.sh | REWRAP_BINARY=rewrap-finder sh
```

```bash
curl -fsSL https://miteshpant.github.io/rewrap/install.sh | REWRAP_BINARY=rewrap-scanner sh
```

```bash
curl -fsSL https://miteshpant.github.io/rewrap/install.sh | REWRAP_BINARY=rewrap-remediator sh
```

This demo uses all three. Check them:

```bash
for b in rewrap-finder rewrap-scanner rewrap-remediator; do $b version | head -1; done
```

You should see `rewrap v0.8.0` or later, three times.

 *"Three programs from one signed release. The scanner can be approved on
its own, because it cannot change anything; the remediator, which holds
keys, goes to fewer machines."*

## 2. Make the demo folder

```bash
mkdir -p ~/rewrap-demo && cd ~/rewrap-demo
rewrap-remediator demo .
```

The remediator makes the sample data because the sample comes with the
keys that fix it. Then download the example files that match the installed
version (network logs, Active Directory templates, code samples):

```bash
v=$(rewrap-scanner version | awk 'NR==1{print $2}'); v=v${v#v}
curl -fsSL "https://github.com/miteshpant/rewrap/archive/refs/tags/$v.tar.gz" | tar xz
mv "rewrap-${v#v}" kit
```

 *"`demo` made 15 files the way real systems make them: PGP archives,
backups, certificates, keys, tokens, an encrypted ZIP."*

# Part 1: rewrap-finder, what to scan

## 3. List what to scan

```bash
rewrap-finder discover --path data -o sources.json
```

You should see `Found 1 source: path 1`. `sources.json` is a source list:
the one file the finder hands to the scanner.

 *"In a big company nobody has the full list. The finder builds it from
what is already recorded, and the scanner only scans what is on it."*

## 4. Find what nobody listed

Compare what traffic logs show with what the CMDB says exists:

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

# Part 2: rewrap-scanner, what is at risk

## 5. Find what is at risk

```bash
rewrap-scanner scan --sources sources.json
```

You should see a score near 19/100 and a table: OpenPGP archives encrypted
to RSA, RSA and ECDSA certificates, private keys, JWE tokens.

*"Each line is a place where data can be recorded today and decrypted
once quantum computers break RSA and elliptic curves. The ranking puts what
must stay secret longest first."*

## 6. The shareable report

```bash
rewrap-scanner scan data -o report.html
open report.html            # Linux: xdg-open report.html
```

Show the summary, the ranked findings, and the advice on each.

The same scan as a cryptographic bill of materials (CBOM) for other tools:

```bash
rewrap-scanner scan data --format cyclonedx -o cbom.json
rewrap-scanner scan data --format cyclonedx-files -o bom-dependency-track.json
```

 *"CycloneDX 1.6, checked against the official schema. The first is the
full CBOM, which CBOMkit reads. The second is for Dependency-Track 4, which
does not accept cryptographic assets yet, so each file is a component with
its risk as properties. Both are tested against the real tools."*

**What if RSA broke tomorrow?** The same scan, as a crypto-agility drill:
what would have to change, in what order, and how long it would take.

```bash
rewrap-scanner scan data --format json -o scan.json
rewrap-scanner drill scan.json
```

You should see an agility score, a critical path, and the work: reissue
the certificates and keys, re-encrypt the archives and backups. `drill
--list` shows the other scenarios (a CA compromised, a library flaw, the
US 2030/2031 deadlines, lattice cryptography weakened, legacy algorithms
switched off).

 *"Everyone tells you to be crypto-agile; this measures it. It reads the
inventory you already have and changes nothing. With a planning file it
knows the owners and deadlines, and runs each team's work in parallel."*

## 7. Source code, read like a programmer would

```bash
rewrap-scanner scan kit/pkg/misuse/testdata/corpus
rewrap-scanner misuse kit/pkg/misuse/testdata/corpus
```

You should see key sizes in the findings (RSA-1024, DSA-1024, AES-ECB),
then misuse findings in Go, Python and Java: fixed IVs, hardcoded keys,
disabled certificate checks, weak password hashing, predictable random
numbers.

 *"Comments and strings are never mistaken for code, and sizes are read
from the code itself. CI can fail a pull request on these."*

## 8. What real network traffic uses (no scanning)

```bash
rewrap-scanner traffic kit/pkg/netscan/testdata/traffic -o traffic.html
open traffic.html
```

The folder holds Zeek `ssl.log`, `ssh.log` and `x509.log`, and a firewall
decryption log exported as CSV with PAN-OS column names.

 *"For each server, the share of connections already on post-quantum
key exchange, and which clients are not. One caveat: on a session the
firewall decrypts, the log shows the firewall's own handshake. Sessions it
does not decrypt show the real client and server. Logging successful
handshakes has to be on."*

## 9. Active Directory certificate templates

```bash
rewrap-scanner windows --no-stores --templates kit/pkg/winstore/testdata/templates.ldf
```

You should see six templates with their key algorithm, size and validity.
One is flagged as the ESC1 pattern: anyone allowed to enroll can get a login
certificate in another person's name.

 *"Fix the template and every certificate issued from it changes. On a
domain-joined Windows machine, `rewrap-scanner windows --ad` reads them
straight from AD, and `rewrap-scanner windows` also reads the machine's
certificate stores, including whether each key is in the TPM and whether it
can be exported."*

## 10. Websites and their key exchange

```bash
rewrap-scanner scan tls://www.google.com tls://www.cloudflare.com
```

Add a public site of their choice if they want; this is an ordinary TLS
handshake.

## 11. The scanner cannot change anything

```bash
rewrap-scanner migrate data
```

You should see `rewrap-scanner: unknown command "migrate"`.

![The scanner scans from a source list and has no migrate command](assets/cli-scanner.png)

 *"It is not switched off; the code is not there. CI checks that the
scanner contains no code that re-encrypts, reissues certificates, holds
keys or writes tickets."*

# Part 3: rewrap-remediator, the fix

## 12. Fix it: rehearse, preview, then upgrade

First a rehearsal: the drill from step 6, for real, on copies. Stored data
is migrated in a sandbox and verified, the originals are hashed before and
after, and the sandbox is deleted.

```bash
rewrap-remediator rehearsal --staging data/ --keyring keys/keyring.json --pgp-key keys/pgp-private.asc scan.json
```

You should see `5 passed, 0 broke` and `Originals: unchanged`.

 *"Before touching anything, we know the upgrade works on these files, and
how fast. A staging TLS endpoint would get a handshake offering post-quantum
key exchange only: would it still work if classical were switched off?"*

Then the real thing:

```bash
rewrap-remediator plan data --keyring keys/keyring.json --pgp-key keys/pgp-private.asc
rewrap-remediator migrate data --keyring keys/keyring.json --pgp-key keys/pgp-private.asc --yes
rewrap-scanner scan --sources sources.json
```

You should see `5 done`, then the score rise.

![The remediator: plan, migrate, and the score after](assets/cli-remediator.png)

 *"Every file is decrypted again and compared before the original is
replaced. If anything fails, the original stays. It never overwrites a file
that changed meanwhile, and it refuses to drop anyone who could read a file
before. The scanner then confirms the result."*

## 13. Fix a password-protected ZIP

```bash
mkdir -p zipdemo
printf 'salary,name\n120000,alice\n' > payroll.csv
zip -q -P demo-pass zipdemo/payroll-2019.zip payroll.csv
printf 'demo-pass\n' > zip-password.txt
rewrap-scanner scan zipdemo
rewrap-remediator migrate zipdemo --policy zip-aes256 --zip-password-file zip-password.txt --yes
rewrap-scanner scan zipdemo
```

You should see ZipCrypto (critical) become WinZip AES-256 (no risk).

 *"Old ZIP encryption can be broken today, no quantum computer needed.
Same password, everything else kept. The password comes from a file, never
the command line. It opens in 7-Zip and WinZip; the ZIP support built into
Windows and macOS cannot open AES ZIPs."*

## 14. Fix encrypted email (S/MIME) to ML-KEM

```bash
mkdir -p maildemo
openssl req -x509 -newkey rsa:2048 -nodes -keyout old-mail.key -out old-mail.crt -subj /CN=finance -days 30
printf 'Board minutes: acquisition approved.\n' > minutes.txt
openssl smime -encrypt -aes256 -in minutes.txt -out maildemo/minutes.eml old-mail.crt
rewrap-scanner scan maildemo
rewrap-remediator cms keygen -o pq-mail
rewrap-remediator migrate maildemo --policy cms-pq --cms-key old-mail.key --cms-key pq-mail.key --cms-recipient pq-mail.pub --yes
rewrap-scanner scan maildemo
```

You should see RSA (critical) become ML-KEM-768 with AES-256-GCM (no
risk).

 *"This is the IETF standard for ML-KEM in CMS, and OpenSSL 3.6 opens
it. Mail clients do not read it yet, so today this is for archives."*

## 15. Server settings for post-quantum key exchange

`demo` also made `services`: four small services with an nginx and an SSH
server configuration and three dependency files.

```bash
rewrap-scanner scan services
rewrap-remediator fix services
rewrap-remediator fix services --write
rewrap-scanner scan services
```

 *"The score goes from 33 to 100. `fix` changed five files with
deterministic rules: the post-quantum group first in nginx and SSH with
the classical ones kept for older clients, and Go, Node.js and Python's
`cryptography` raised to versions with post-quantum key exchange. Each
change was re-scanned and checked before it was shown, and nothing was
written without `--write`. With `--pr` the changes become pull requests
for each file's owner, and Rewrap never merges them. A real nginx also
needs OpenSSL 3.5 or later underneath, and the output says so when it
cannot check."*

For a server type the demo does not cover:

```bash
rewrap-remediator remediate nginx
```

 *"`remediate` gives the configuration that turns on the hybrid
post-quantum key exchange for nginx, Apache, HAProxy, Envoy, cloud load
balancers and more. `rewrap-remediator pqcheck` tests that the network path
tolerates the larger handshake first."*

## 16. Post-quantum signatures

```bash
rewrap-remediator keygen --scheme Ed25519MLDSA65 --label demo
rewrap-remediator sign data/docs/README.txt
rewrap-scanner verify --require-pq data/docs/README.txt.rws data/docs/README.txt
```

You should see a line starting `valid:` that names the hybrid scheme
(Ed25519 with ML-DSA-65). The remediator signs, with the key it holds; the
scanner checks, with no key at all.

# Part 4 (optional): a team's view

## 17. The control plane (Docker)

This step needs the all-in-one `rewrap`. With Homebrew, swap the three for
it (it includes them):

```bash
brew uninstall rewrap-finder rewrap-scanner rewrap-remediator && brew install miteshpant/tap/rewrap
```

Without Homebrew, run the install script without `REWRAP_BINARY`.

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
rewrap-scanner scan tls+postgres://127.0.0.1:5432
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

The `NAME` column is the context; the selected one has a `*`. The finder
lists every context, and the scanner reads the selected one when given no
`--context`:

```bash
rewrap-finder discover --kubernetes -o clusters.json
rewrap-scanner k8s
```

To read another, name it, for example `rewrap-scanner k8s --context prod-eks`.
`kubectl get secrets -A` should work first: Rewrap needs read access to
Secrets, Ingresses and, if installed, cert-manager and Istio resources.

It reads Secrets, Ingress TLS, cert-manager Certificates and Istio policies,
and never keeps a secret's value. No cluster at hand? `kind create cluster`
makes a local one in a minute (Docker needed), though it will have little
to find.

**Reissuing certificates** needs a real domain and an ACME CA, so explain
rather than run it:

```bash
rewrap-remediator cert renew -h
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

Delete `~/.rewrap/keyring.json`, which step 16 made, and, if you ran
step 17, `~/.rewrap/stack` after stopping it. To uninstall:

```bash
brew uninstall rewrap-finder rewrap-scanner rewrap-remediator
```

or `brew uninstall rewrap` if you swapped to it in step 17. Without Homebrew, delete the binaries
from `~/.local/bin`.

## If something goes wrong

- **The install script stops and asks for cosign:** it will not install a
  download it cannot check. Use Homebrew, install cosign, or run with Docker:
  `docker run --rm -v "$PWD:/data" ghcr.io/miteshpant/rewrap scan /data`.
- **`open` is not found:** on Linux use `xdg-open`; or just open the file
  from the file browser.
- **No internet for step 10:** skip it; everything else works offline.
- **`brew` cannot find `rewrap-scanner`, `REWRAP_BINARY` is not recognised,
  or the download is not found:** the separate binaries ship from v0.8.0;
  run `brew update`, or with an older release use `rewrap` for every step.
- **`demo` is an unknown command:** it is in `rewrap-remediator` from
  v0.8.0, and in `rewrap`.
- **`rewrap up` fails:** check that Docker is running (`docker info`).
- **`rewrap up` stops after "Registering the agent"** (fixed after v0.7.0):
  an agent token from an earlier installation was kept. Delete it with
  `rm ~/.rewrap/stack/config/agent-token` and run `rewrap up` again, or start
  from scratch: `docker compose --project-directory ~/.rewrap/stack down -v`,
  then `rm -rf ~/.rewrap/stack`.
