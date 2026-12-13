# Windows certificate stores and AD CS templates

`rewrap windows` inventories the certificates Windows machines hold keys
for, and the Active Directory Certificate Services templates that decide
what every new certificate in a domain gets. It only reads.

```powershell
rewrap windows                                   # the personal stores of this machine and user
rewrap windows --store LocalMachine\My --store "LocalMachine\Remote Desktop" -o certs.html
rewrap windows --ad                              # also the forest's AD CS templates (domain-joined)
rewrap windows --no-stores --templates templates.ldf   # templates from an export, on any system
```

## Certificate stores

By default Rewrap reads the stores machines and users keep private keys
in: `LocalMachine\My`, `LocalMachine\WebHosting`,
`LocalMachine\Remote Desktop` and `CurrentUser\My`. Name others with
`--store` (for example `LocalMachine\Root` or `LocalMachine\CA`); root and
intermediate stores hold mostly vendor-managed certificates and are left
out unless asked for.

For each certificate:

| Label | Meaning |
| --- | --- |
| algorithms | key algorithm and size, signature hash (RSA-1024, SHA-1 and expired certificates are flagged as anywhere else) |
| `store`, `thumbprint` | where it is and the thumbprint Windows shows (`certutil`, `certlm.msc`) |
| `private_key` | whether a private key is associated with it |
| `key_provider` | where the key lives: software, the TPM (`Microsoft Platform Crypto Provider`), a smart card or an HSM provider |
| `key_in_hardware` | yes for TPM, smart card and HSM providers |
| `key_exportable` | whether the key's export policy allows copying it off the machine (software keys that can be exported are medium risk) |

Keys held by legacy CryptoAPI providers ("… Cryptographic Provider") are
noted: they cannot move to newer algorithms and need reissuing with a CNG
key storage provider. Reading the export policy opens the key handle
silently, without using the key and without any prompt; when Rewrap is not
allowed to open a machine key (not running as an administrator) the label
is left out rather than guessed.

Locations are `winstore://HOST/LocalMachine/My/THUMBPRINT`, so CMDB owners
match them by host name like other findings.

## AD CS certificate templates

Templates are where to fix certificates at scale: changing a template
changes every certificate issued from it. For each template Rewrap reports
the key algorithm and minimum size, the hash, the validity period, the
schema version and the extended key usages.

- **Version 1 templates** can only use legacy CryptoAPI providers and
  cannot change algorithms; duplicate them as a newer version first.
- **The ESC1 pattern** is flagged: enrollees may choose the subject of an
  authentication certificate (client authentication, smart card logon,
  PKINIT or any purpose) with no manager approval or authorized signature.
  Anyone who can enroll can then ask for a certificate as another user.
  Who can enroll is in the template's permissions, which the export does
  not include, so review them for each flagged template.

Two ways to read them:

- **From Active Directory** (`--ad`, or an agent source `adcs://ad`) on a
  domain-joined Windows machine. Rewrap runs a read-only directory query
  with PowerShell's built-in .NET classes; no RSAT tools are needed.
- **From an export**, on any system:

  ```powershell
  ldifde -f templates.ldf -p onelevel -d "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=example,DC=com"
  ```

Locations are `adcs://FOREST/template/NAME`.

## From an agent

A Windows agent can scan its stores on a schedule: add a source
`winstore://` (the default stores) or `winstore://LocalMachine/My`, and on a
domain-joined agent `adcs://ad` for the templates. In the setup wizard:
**Windows certificate stores** and **AD CS certificate templates**. These
sources are scanned, never changed.

## How it is tested

A Windows CI job seeds certificates into the runner's stores (RSA-1024
with SHA-1 and an exportable key, ECDSA with a non-exportable key, a
legacy CryptoAPI key, an expired certificate, a machine certificate) and
checks each is reported as expected; template parsing is tested against an
ldifde-format export and the directory query's output format. The detection
benchmark has a Windows category. Reading templates from a live Active
Directory is not covered by CI, which has no domain.
