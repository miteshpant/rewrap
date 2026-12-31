# Migrating

```bash
rewrap plan <location> [flags]       # dry run
rewrap migrate <location> [flags]    # asks for confirmation unless --yes
```

`plan` makes the same decisions as `migrate` without writing anything: it
reads each file's header (and opens OpenPGP messages, CMS messages and ZIP
archives with the keys or password given), so a file `migrate` would skip
or refuse, for example a ZIP archive with no encrypted entries or a file
with more recipients than you name, is shown as skipped or failed, not
planned. It does not re-encrypt, so errors found only by decrypting the
whole content (a wrong ZIP password, corrupt data) still show up only in
`migrate`.

| Flag | Meaning |
| --- | --- |
| `--policy P` | Target policy (default `pq-hybrid`). With a policy that is not post-quantum (such as `legacy-x25519`), files that are already post-quantum are skipped, never downgraded |
| `--keyring file` | Keys able to open the old files and the key for the new policy |
| `--pgp-key file` | OpenPGP private key (repeatable): to import `.gpg`/`.pgp` messages, or the old and new keys of an OpenPGP upgrade (passphrase in `$REWRAP_PGP_PASSPHRASE`) |
| `--pgp-recipient file` | Post-quantum OpenPGP public key to upgrade to (repeatable; `openpgp-pq`) |
| `--age-identity file` | age identities (repeatable): the current ones and the new one, to verify (`age-pq`) |
| `--age-recipient R` | Post-quantum age recipient `age1pq1…` or a file of them (repeatable; `age-pq`) |
| `--cms-key file` | PEM private keys (repeatable): the current ones and the new ML-KEM key, to verify (`cms-pq`) |
| `--cms-recipient file` | ML-KEM public key or certificate (repeatable; `cms-pq`) |
| `--zip-password-file file` | The archives' current password (`zip-aes256`; or `$REWRAP_ZIP_PASSWORD`) |
| `--zip-new-password-file file` | A new password for the upgraded archives (default: keep the current one) |
| `--keep-original` | OpenPGP, age, CMS and ZIP upgrades: write the upgraded copy next to the original (`name.pq.gpg`) instead of replacing it. Refused with an RWP policy (RWP files are always replaced after verification) and with `--replace-original` |
| `--allow-fewer-recipients` | Let an upgrade encrypt to fewer recipients than the original had. For RWP files, a recipient whose private key the keyring does not hold (a colleague's or an escrow key) would be dropped, so such files fail without this flag |
| `--journal file` | Record progress; a rerun skips what is done |
| `--replace-original` | Delete imported originals after a verified write |
| `--header-only` | RWP: rewrite only the header instead of re-encrypting (see below) |
| `--workers N` | Objects migrated at once (default 4) |
| `--yes` | Do not ask for confirmation (`migrate`) |
| `--json` | Machine-readable report |

## Choose a path

Rewrap does not ask you to adopt a new file format. Pick the first path that
fits your data:

1. **Keep your standard format.** OpenPGP and age files are upgraded in place
   to post-quantum OpenPGP and post-quantum age: same names, same formats,
   readable by any tool that supports the new standards
   ([OpenPGP](#upgrading-openpgp-archives-in-place), [age](#upgrading-age-files-in-place)).
2. **Keep the keys in your KMS or HSM.** For data you encrypt yourselves, an
   RWP policy can wrap each file's data key with AWS KMS, Google Cloud KMS,
   Azure Key Vault, Vault/OpenBao or a PKCS#11 HSM, so the keys never leave
   the service you already run ([KMS](kms.md)).
3. **Use RWP with hybrid keys** when applications should encrypt by policy and
   stay crypto-agile, with X25519 + ML-KEM-768 keys in a Rewrap keyring.

CMS (S/MIME) messages are upgraded in place to ML-KEM recipients (RFC 9629)
with the `cms-pq` policy ([below](#upgrading-cms-smime-messages-in-place)).
Few programs read the result yet, so keep the originals (`--keep-original`)
until yours do.

RWP is an open format: the specification is CC-BY-4.0, four independent
implementations (Go, Python, TypeScript, Java) read it and are checked
against shared test vectors, and [leaving it](#leaving-rwp) takes one command
per file.

## What happens to each object

| Object | Action |
| --- | --- |
| RWP below the target policy | **Re-encryption** with a fresh data key under the target policy (default), or a header-only rewrap with `--header-only` |
| RWP already compliant | Skipped |
| OpenPGP message, key supplied | Decrypted and re-encrypted as RWP next to the original (`<name>.rwp`) |
| OpenPGP, age, CMS or ZIP file under a policy of its own format (`openpgp-pq`, `age-pq`, `cms-pq`, `zip-aes256`) | Upgraded in the same format: see the sections below |
| Symbolic link, FIFO, socket or device inside a tree | Not followed or read; listed as skipped |
| Staging file left by an interrupted run (`.rewrap-<digits>`) | Listed as skipped: check it and delete it |
| Everything else | Reported with advice (rotate keys, reissue certificates, re-encrypt manually) |

### Kept or replaced: the originals

Two defaults, for two different reasons:

| Migration | Default | Why | To change it |
| --- | --- | --- | --- |
| OpenPGP to RWP (`pq-hybrid` and other RWP policies) | The original `.gpg` is **kept**; the RWP copy is written next to it as `name.gpg.rwp` | The data moves to a new format that only Rewrap reads, so the original is the way back | `--replace-original` deletes each original once its copy is verified |
| OpenPGP, age, CMS or ZIP upgraded in its own format (`openpgp-pq`, `age-pq`, `cms-pq`, `zip-aes256`) | The file is **replaced** in place by the upgraded one | The format stays the same, so the file keeps its name and readers find it where they always did | `--keep-original` writes the upgraded copy next to it (`name.pq.gpg`, `name.pq.age`, ...) |
| RWP to a stronger RWP policy | Replaced in place | Only Rewrap reads RWP, and the copy is verified first | Copy the folder first to keep the originals |

A kept original is still quantum-vulnerable, and the next scan still counts
it: `migrate` says how many it kept. Delete them once every reader can open
the new files, or migrate again with `--replace-original`. A replaced file
needs post-quantum-capable readers, which `migrate` warns about: check that
one opens before migrating the rest.

## Old copies and "harvest now, decrypt later"

Upgrading a file protects the copies made *after* the upgrade. Any copy made
before it (a backup, a previous S3 object version, a replica, or traffic an
attacker recorded) is still protected only by the old key.

That is why migration **re-encrypts with a fresh data key** by default: once
the old classical key is broken, an old copy reveals that copy's content,
but nothing about the upgraded file. (Password-protected ZIP archives are
different: the password is the key, see
[below](#re-encrypting-password-protected-zip-archives).)

`--header-only` is faster (only the header is rewritten; the payload is
copied byte for byte), but the data key and payload stay the same: anyone
holding an older copy can then decrypt the upgraded file too, once the old
key is broken. Use it only when no older copies can exist. Each item it
upgrades is reported with this warning.

In both cases, old copies stay exposed themselves: delete or re-encrypt
backups and previous object versions of data that must stay secret.

## Safety

- Every new object is **decrypted completely with the new header** before it
  replaces anything; for imports the plaintext hash must match too.
- On any error the original is left untouched and the item is reported as
  failed. Corrupted inputs are caught by this verification.
- An object is replaced only if it is unchanged since migration read it
  (size, inode and modification time locally; ETag with a conditional
  `If-Match` PUT on S3). If an application wrote to it in the meantime, the
  item fails with "changed during migration" and the newer content stays.
- Local replacements keep mode, owner, group and extended attributes. Files
  with more than one hard link are reported instead of replaced (replacing
  one name would split them). Running as a different user than the file's
  owner fails rather than handing the file to another user. New files
  written next to an original (`--keep-original` copies and `.rwp`
  imports) get the original's read and write permissions, never more open
  and never executable, and, when running as root, its owner and group.
- Writes are atomic (temporary file + rename locally, made durable with a
  directory sync; on S3 a single PUT, or a multipart upload above 1 GiB, so
  objects over 5 GB work).
- S3 replacements keep the object's content type and other headers, user
  metadata, tags, storage class, server-side encryption settings (including
  the KMS key) and Object Lock retention. Archived objects (Glacier, Deep
  Archive) are reported: restore them first. When bucket versioning is on,
  the report warns that previous versions keep the old copies. With
  S3 versioning enabled, the previous version is kept, and it is still
  protected only by the old key: see "Old copies" above.
- Imports keep the original unless `--replace-original` is given.
- A new file is created only if nothing is at its path yet (an existing
  file is reported, "already exists: not overwritten"), and an original is
  deleted only if it is unchanged. On Linux a replaced file is swapped in
  atomically and swapped back if the original changed at that moment.
  A file reached through a symbolic link is not replaced, and setuid,
  setgid and sticky bits are kept. Inside a tree, links are not followed
  and are listed as skipped; a location that is itself a link to a single
  file is followed, and the file it points to is migrated.
- An OpenPGP, age or CMS file is not upgraded to fewer recipients than it
  had (people would lose access): such files are reported unless you pass
  `--allow-fewer-recipients`. The same key given twice is refused. Every
  file gets all the recipients you give, so migrate files with different
  audiences in separate runs: a file that becomes readable by more keys
  than before says so in the report ("now readable by 2 keys, the original
  by 1"). Rewrap counts recipients; it cannot tell which new key stands for
  which old one.

### Limits

- A crash during a migration can leave a private (mode 0600) staging file
  named `.rewrap-<digits>` next to the original; the original is
  untouched. For a ZIP archive this staging file can be a full copy of the
  original, still weakly encrypted. `scan` reads leftovers like any other
  file and `migrate` and `plan` list each one as skipped, "a staging file
  left by an interrupted Rewrap run"; delete them once no migration is
  running. Only names Rewrap generates count as staging files: your own
  files whose names start with `.rewrap-` are scanned and migrated like
  any other.
- A program holding a file open while it is replaced keeps reading the old
  copy until it reopens it.
- A replaced file gets a new modification time, on purpose: its content
  changed, and backup and sync tools that compare size and time (rsync's
  default, for example) must copy it again. With the old time kept, a
  re-encrypted file of the same size would look unchanged to them, and
  their copy would stay on the old key.
- Extended attributes the migrating user may not set (some `security.*`
  and `trusted.*` attributes, when not running as root) are not copied to
  the new file, and this is not reported. Migrate as a user that may set
  them if you rely on them.
- OpenPGP: the content, inner file name and date are kept; armor header
  lines (such as `Comment:`) and the text/binary flag of the old message
  are not. CMS: the new message is built afresh, so the old message's
  originator information and unprotected attributes are not carried over.
  ZIP: the extra fields that describe the old encryption are replaced.

## Upgrading OpenPGP archives in place

Teams that use OpenPGP can keep using it: Rewrap re-encrypts each message to
a **post-quantum OpenPGP key**, and the result is still an OpenPGP file with
the same name.

![Upgrading OpenPGP archives in place](assets/cli-openpgp-upgrade.png)

```bash
# 1. Create a post-quantum OpenPGP key (v6: ML-DSA-65 + Ed25519 signing key,
#    ML-KEM-768 + X25519 encryption subkey).
rewrap pgp keygen --name "Archive" --email archive@example.com \
  -o archive-pq.asc --public archive-pq.pub.asc

# 2. See what would change.
rewrap plan /data/archive --policy openpgp-pq \
  --pgp-key old-archive-key.asc --pgp-key archive-pq.asc --pgp-recipient archive-pq.pub.asc

# 3. Upgrade.
rewrap migrate /data/archive --policy openpgp-pq \
  --pgp-key old-archive-key.asc --pgp-key archive-pq.asc --pgp-recipient archive-pq.pub.asc
```

- `--pgp-key` (repeatable) gives the **current** private key, to decrypt, and
  the **new** private key, to verify each upgraded file before it replaces the
  original. Without the new private key nothing is replaced.
- `--pgp-recipient` (repeatable) is the post-quantum public key to encrypt to.
  Classical keys are refused.
- Armored files stay armored; the file name stored inside the message is kept.
- Messages that are already post-quantum are skipped, so reruns are safe.
- **Signed messages:** re-encryption cannot keep the original sender's
  signature. Such files are upgraded with a warning in the report; keep the
  originals (below) if the signature matters, or countersign with
  `rewrap sign`.
- Agents use the same settings: `pgp_key`, `pgp_keys`, `pgp_recipients` and
  `keep_original` in `agent.json`.

!!! warning "Check that your readers support post-quantum OpenPGP"
    Post-quantum OpenPGP is new. Rewrap writes v6 keys and messages following
    RFC 9580 and the IETF post-quantum OpenPGP draft
    (draft-ietf-openpgp-pqc: ML-KEM-768 + X25519, algorithm 35), using
    Proton's go-crypto library. Software that reads these archives must
    support the same specification:

    - **Reads them:** Rewrap, and software built on Proton's go-crypto
      v1.5 or later.
    - **Does not:** GnuPG 2.4, which implements post-quantum keys from a
      different specification (LibrePGP): it refuses the v6 key
      (`unknown version 6`) and the message (`unsupported algorithm 35`).
      OpenPGP.js 6.3 (latest stable) does not support these algorithms
      either.

    Rewrap has no interoperability test with GnuPG for this output. Until
    every reader is ready, use `--keep-original`: the post-quantum copy is
    written next to the original (`backup.tar.gpg` gets a
    `backup.tar.pq.gpg`), and the original stays untouched.

- **Encryption mode:** keys made by `rewrap pgp keygen` advertise RFC 9580
  AEAD encryption (SEIPDv2, AES-256-OCB), and messages to them use a v6
  PKESK and SEIPDv2. Keys made by Rewrap before this release do not
  advertise it, so messages to them use a v3 PKESK and SEIPDv1 (AES-256-CFB
  with an SHA-1 modification detection code), which the post-quantum draft
  allows but which is not AEAD. Create a new key to get SEIPDv2.

## Upgrading age files in place

age files can be upgraded to post-quantum hybrid recipients (ML-KEM-768 +
X25519, `age1pq1…`), staying age files with the same name:

```bash
rewrap age keygen -o archive-pq.txt          # prints the age1pq1… recipient
rewrap migrate /data/backups --policy age-pq \
  --age-identity old-identity.txt --age-identity archive-pq.txt \
  --age-recipient age1pq1…
```

The same rules apply as for OpenPGP: each file is verified with the new
identity before it replaces the original, armored files stay armored, reruns
skip finished files, and `--keep-original` writes `name.pq.age` next to the
original. Passphrase-protected (scrypt) files are left as they are and
reported as skipped: they have no public-key cryptography for a quantum
computer to break, and Rewrap does not convert them to recipient keys. Readers need age v1.3 or later, or another
implementation with post-quantum hybrid support. Agents use `age_identities`,
`age_recipients` and `keep_original`.

## Upgrading CMS / S/MIME messages in place

CMS enveloped data (S/MIME `.p7m` files and messages, and anything written
by `openssl cms -encrypt`) can be re-encrypted to ML-KEM recipients
(RFC 9629 `KEMRecipientInfo`) and stay CMS:

```bash
rewrap cms keygen -o archive-pq            # archive-pq.key and archive-pq.pub (ML-KEM-768)
rewrap migrate /data/mail --policy cms-pq \
  --cms-key old-rsa.key --cms-key archive-pq.key \
  --cms-recipient archive-pq.pub
```

- **Reads** EnvelopedData and AuthEnvelopedData encrypted to RSA (PKCS #1
  v1.5 and OAEP) or ECDH (P-256, P-384, P-521) recipients, with AES-CBC,
  AES-GCM or 3DES content, as DER, BER (streamed), PEM or an S/MIME
  message. Keys are PEM (PKCS #1, SEC 1 or PKCS #8); convert a `.p12` with
  `openssl pkcs12 -in key.p12 -nocerts -nodes -out key.pem`.
- **Writes** AuthEnvelopedData with AES-256-GCM, one ML-KEM recipient per
  `--cms-recipient` (HKDF-SHA256, AES-256 key wrap), the same structure
  OpenSSL 3.6 writes. `cms-pq` takes ML-KEM-768 recipients only. For
  ML-KEM-1024 (`rewrap cms keygen --kem ML-KEM-1024`), define your own CMS
  policy in a `--policies` file and migrate to it:

  ```json
  {"policies": [{"name": "cms-pq-1024", "format": "cms", "kem": "ML-KEM-1024", "secrecy_years": 25}]}
  ```

  ```bash
  rewrap migrate /data/mail --policies cms-policies.json --policy cms-pq-1024 \
    --cms-key old-rsa.key --cms-key archive-1024.key --cms-recipient archive-1024.pub
  ```
 A recipient can be a public
  key or a certificate issued for one; the format of the original (DER,
  PEM, S/MIME) is kept, and an S/MIME message's `smime-type` becomes
  `authEnveloped-data`.
- **Verified** like every other migration: the new message is decrypted
  with the new key given in `--cms-key` and compared with the original
  content before it replaces anything. Messages already encrypted only to
  ML-KEM are skipped.
- **Who can read the result:** OpenSSL 3.6 or later
  (`openssl cms -decrypt -in msg.p7m -inkey archive-pq.key`), and Rewrap.
  Mail clients do not read ML-KEM S/MIME yet, so this is for archives and
  files, not mailboxes people read every day.
- A signed-then-encrypted message keeps its inner signature unchanged;
  re-anchoring classical signatures is separate (`rewrap sign --anchor`).
- **The inner content type is not authenticated by default.** RFC 5083
  requires authenticated attributes, holding the content type, when the
  content is not plain data (for example a signed message inside), so that
  the type cannot be changed without the GCM tag failing. OpenSSL 3.6
  cannot parse AuthEnvelopedData with authenticated attributes and refuses
  the whole message, so Rewrap leaves them out unless you pass
  `--cms-auth-attrs` (for readers other than OpenSSL). When reading, Rewrap
  checks the content-type attribute of any message that has one.
- Agents use `cms_keys`, `cms_recipients` and `keep_original`.

## Re-encrypting password-protected ZIP archives

Traditional ZIP encryption ("ZipCrypto") can be broken today with a few
known bytes of content, quantum computer or not. `zip-aes256` re-encrypts
every encrypted entry with WinZip AES-256 (AE-2) under the archive's
password, or a new one:

```bash
rewrap migrate /data/exports --policy zip-aes256 --zip-password-file pw.txt
rewrap migrate /data/exports --policy zip-aes256 --zip-password-file pw.txt \
  --zip-new-password-file new-pw.txt                  # also change the password
```

- The password is read from a file (first line) or `REWRAP_ZIP_PASSWORD`,
  never from the command line, where other users could see it.
- ZipCrypto and AES-128/192 entries are re-encrypted; AES-256 entries and
  unencrypted entries are copied unchanged. Compressed data, names, dates
  and comments are kept: only the encryption changes.
- Every entry is checked while reading (CRC or authentication code), and
  the new archive is decrypted again and compared before it replaces the
  original. A wrong password changes nothing.
- **Who can read the result:** 7-Zip, WinZip, PeaZip, Keka and most
  command-line tools that read AES ZIP. The ZIP support built into Windows
  Explorer and macOS Finder does not read AES: people who open archives
  there need one of those tools.
- Only stored and deflated entries can be verified, so archives using other
  compression methods are refused.
- Agents use `zip_password_file` and `zip_new_password_file` (files readable
  only by the agent's user).
- **Change the password when upgrading from ZipCrypto.** By default the
  archive keeps its password. Anyone who holds an old ZipCrypto copy (a
  backup, an earlier object version) can break it with about 12 known bytes
  of content and can often recover a short password from the result; that
  password then opens the upgraded archive. Pass `--zip-new-password-file`
  and delete or expire old copies. When an archive upgraded from ZipCrypto
  keeps its password, `migrate` says so for that archive and ends with a
  warning. The default is not changed for you, so nobody is locked out of
  an archive by a password they were never given.
- WinZip AES (AE-2) derives its key with PBKDF2-HMAC-SHA1 and only 1,000
  iterations and stores a 2-byte password check, so guessing passwords
  offline is cheap. The scanner rates AES-256 ZIP entries "no risk" because
  the cipher is sound; the archive is only as strong as its password, so use
  a long random one.

## How an RWP upgrade works

```mermaid
flowchart LR
    subgraph RWP file
      H[Header: policy, recipients<br/>DEK wrapped per key] --> M[Header MAC]
      M --> P[Payload: AES-256-GCM chunks<br/>keyed by the DEK]
    end
    P -. migrate: decrypt, re-encrypt .-> N[New file: fresh DEK<br/>wrapped with X25519 + ML-KEM-768]
```

Every file has its own random data key (DEK). The payload is encrypted with
it; the header carries the DEK wrapped for each recipient key. To upgrade,
Rewrap decrypts the file with the old key and re-encrypts it with a fresh
data key wrapped for the post-quantum key, then verifies the result before
replacing the original. The full format is in the [specification](spec.md).

## Leaving RWP

Nothing about RWP locks you in. Any of the four SDKs, or the CLI, decrypts a
file with the keys in your keyring or KMS:

```bash
rewrap decrypt --keyring keys.json -o report.pdf report.pdf.rwp
```

To convert a folder back to plain files, for example before re-encrypting
with another tool:

```bash
find /data -name '*.rwp' -print0 | while IFS= read -r -d '' f; do
  rewrap decrypt --keyring keys.json -o "${f%.rwp}" "$f" && rm "$f"
done
```

Files wrapped with a KMS or HSM key need the same `--kms-config` that wrote
them. The format specification is published under CC-BY-4.0, so another
implementation can always read files Rewrap wrote.
