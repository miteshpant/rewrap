# Live demo guide

A step-by-step script for showing Rewrap on someone else's machine, in
about 25 minutes. Run the commands in order; each step says what to say
and what you should see. Everything runs in one folder, `~/rewrap-demo`,
which you delete at the end.

The commands are checked in CI against every change (`scripts/test-demo-guide.sh`),
and they read the version you installed, so this page stays right release
after release.

## Before the call

- On your own laptop, run the whole guide once.
- Ask whether you may install software on the machine you will use. If not,
  share your screen and run it on yours.
- Steps 1 to 12 need only a terminal and internet. Step 13 needs Docker
  (Docker Desktop on macOS or Windows). The optional steps need Docker or a
  Kubernetes cluster.
- Say up front: **Rewrap only reads, except where a step says it changes a
  file, and then only files this demo creates. Nothing is sent anywhere.**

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

You should see `rewrap v0.6.0` or later.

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

Say: *"`demo` made 15 files the way real systems make them: PGP archives,
backups, certificates, keys, tokens, an encrypted ZIP."*

## 3. Find what is at risk

```bash
rewrap scan data
```

You should see a score near 19/100 and a table: OpenPGP archives encrypted
to RSA, RSA and ECDSA certificates, private keys, JWE tokens.

Say: *"Each line is a place where data can be recorded today and decrypted
once quantum computers break RSA and elliptic curves. The ranking puts what
must stay secret longest first."*

## 4. The shareable report

```bash
rewrap scan data -o report.html
open report.html            # Linux: xdg-open report.html
```

Show the summary, the ranked findings, and the advice on each.

## 5. Fix it: preview, then upgrade

```bash
rewrap plan data --keyring keys/keyring.json --pgp-key keys/pgp-private.asc
rewrap migrate data --keyring keys/keyring.json --pgp-key keys/pgp-private.asc --yes
rewrap scan data
```

You should see 5 objects upgraded, then the score rise.

Say: *"Every file is decrypted again and compared before the original is
replaced. If anything fails, the original stays."*

## 6. Source code, read like a programmer would

```bash
rewrap scan kit/pkg/misuse/testdata/corpus
rewrap misuse kit/pkg/misuse/testdata/corpus
```

You should see key sizes in the findings (RSA-1024, DSA-1024, AES-ECB),
then misuse findings in Go, Python and Java: fixed IVs, hardcoded keys,
disabled certificate checks, weak password hashing, predictable random
numbers.

Say: *"Comments and strings are never mistaken for code, and sizes are read
from the code itself. CI can fail a pull request on these."*

## 7. What real network traffic uses (no scanning)

```bash
rewrap traffic kit/pkg/netscan/testdata/traffic -o traffic.html
open traffic.html
```

The folder holds Zeek `ssl.log`, `ssh.log` and `x509.log`, and a firewall
decryption log exported as CSV with PAN-OS column names.

Say: *"For each server, the share of connections already on post-quantum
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

Say: *"Fix the template and every certificate issued from it changes. On a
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

Say: *"Old ZIP encryption can be broken today, no quantum computer needed.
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

Say: *"This is the IETF standard for ML-KEM in CMS, and OpenSSL 3.6 opens
it. Mail clients do not read it yet, so today this is for archives."*

## 11. Websites and their key exchange

```bash
rewrap scan tls://www.google.com tls://www.cloudflare.com
rewrap remediate nginx
```

Add a public site of their choice if they want; this is an ordinary TLS
handshake.

Say: *"`remediate` gives the configuration that turns on the hybrid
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

## 13. The control plane: a team's view (Docker)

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

**A Kubernetes cluster** (only with a cluster they are happy to show):

```bash
rewrap k8s --context <context>
```

It reads Secrets, Ingress TLS, cert-manager Certificates and Istio policies,
and never keeps a secret's value.

**Reissuing certificates** needs a real domain and an ACME CA, so explain
rather than run it:

```bash
rewrap cert renew -h
```

Say: *"It reissues over ACME (Let's Encrypt or a private CA), can put the
new certificate into the same AWS Certificate Manager ARN so load balancers
keep working, and switches cert-manager certificates to a new key. Public
CAs cannot issue post-quantum certificates yet; short-lived, automatically
renewed certificates make that switch a configuration change later."*

## Clean up

```bash
cd ~ && rm -rf ~/rewrap-demo
```

If you also ran step 13, delete `~/.rewrap/stack` after stopping it, and
`~/.rewrap/keyring.json` if you made keys. To uninstall:
`brew uninstall rewrap`, or delete `~/.local/bin/rewrap`.

## If something goes wrong

- **The install script stops and asks for cosign:** it will not install a
  download it cannot check. Use Homebrew, install cosign, or run with Docker:
  `docker run --rm -v "$PWD:/data" ghcr.io/miteshpant/rewrap scan /data`.
- **`open` is not found:** on Linux use `xdg-open`; or just open the file
  from the file browser.
- **No internet for step 11:** skip it; everything else works offline.
- **`rewrap up` fails:** check that Docker is running (`docker info`).
