# Migrating

```bash
rewrap plan <location> [flags]       # dry run
rewrap migrate <location> [flags]    # asks for confirmation unless --yes
```

| Flag | Meaning |
| --- | --- |
| `--policy P` | Target policy (default `pq-hybrid`) |
| `--keyring file` | Keys able to open the old files and the key for the new policy |
| `--pgp-key file` | OpenPGP private key for importing `.gpg`/`.pgp` messages (passphrase in `$REWRAP_PGP_PASSPHRASE`) |
| `--journal file` | Record progress; a rerun skips what is done |
| `--replace-original` | Delete imported originals after a verified write |
| `--header-only` | RWP: rewrite only the header instead of re-encrypting (see below) |
| `--json` | Machine-readable report |

## What happens to each object

| Object | Action |
| --- | --- |
| RWP below the target policy | **Re-encryption** with a fresh data key under the target policy (default), or a header-only rewrap with `--header-only` |
| RWP already compliant | Skipped |
| OpenPGP message, key supplied | Decrypted and re-encrypted as RWP next to the original (`<name>.rwp`) |
| Everything else | Reported with advice (rotate keys, reissue certificates, re-encrypt manually) |

## Old copies and "harvest now, decrypt later"

Upgrading a file protects the copies made *after* the upgrade. Any copy made
before it (a backup, a previous S3 object version, a replica, or traffic an
attacker recorded) is still protected only by the old key.

That is why migration **re-encrypts with a fresh data key** by default: once
the old classical key is broken, an old copy reveals that copy's content,
but nothing about the upgraded file.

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
  owner fails rather than handing the file to another user.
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
    RFC 9580 and the IETF post-quantum OpenPGP draft, using Proton's
    go-crypto library. Software that reads these archives must support the
    same specification. As of this release, OpenPGP.js 6.3 (latest stable)
    does not, and GnuPG implements post-quantum keys from a different
    specification (LibrePGP), so it may not read them either. Until every
    reader is ready, use `--keep-original`: the post-quantum copy is written
    next to the original (`backup.tar.gpg` gets a `backup.tar.pq.gpg`), and
    the original stays untouched.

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
original. Passphrase-protected (scrypt) files need their passphrase identity
and are upgraded the same way. Readers need age v1.3 or later, or another
implementation with post-quantum hybrid support. Agents use `age_identities`,
`age_recipients` and `keep_original`.
