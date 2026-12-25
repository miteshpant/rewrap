# Passive discovery from network logs

Active scanning (`rewrap scan tls://host`) only finds the servers you already
know about, and it shows what the server offers, not what clients actually
use. `rewrap traffic` reads the logs your network sensors and firewalls
already keep, and reports every TLS and SSH endpoint seen in real traffic
and what each connection negotiated. Nothing is contacted.

```bash
rewrap traffic /opt/zeek/logs/2026-12-01/            # a folder of Zeek logs
rewrap traffic ssl.log ssh.log x509.log -o traffic.html
rewrap traffic decryption.csv --format json > traffic.json
```

The question it answers for each endpoint: **how much of its traffic is
already protected by a post-quantum key exchange, and which clients are not?**

## What it reads

| Log | Format | Where it comes from |
| --- | --- | --- |
| Zeek `ssl.log` | Zeek TSV or JSON lines, plain or `.gz` | Any Zeek sensor (also Corelight and Security Onion) |
| Zeek `ssh.log` | the same | the same |
| Zeek `x509.log` (optional) | the same | Adds the server certificate's key type and size, joined on `cert_chain_fps` |
| Firewall TLS / decryption log | CSV with a header row | For example PAN-OS **Monitor → Logs → Decryption**, exported to CSV, or the same fields from your SIEM |

In a folder, files named `ssl*`, `ssh*` or `x509*` (`.log`, `.json`, `.gz`)
and `*.csv` are read; others are ignored. Zeek's rotated archives can be
read directly.

CSV columns are matched by name, so exports from other firewalls or a SIEM
work if they have similar columns. Rewrap needs a destination address or
server name column, and at least one of TLS version, key exchange or
elliptic curve. It understands, for example, `Destination address` or
`dst`, `Destination Port` or `dport`, `Server Name Indication` or `sni`,
`TLS Version` or `tls_version`, `Elliptic Curve` or `ec_curve`, a key
exchange column (`TLS Key Exchange`, `tls_keyxchg`), an encryption column,
and `Error`.

## What it reports

One finding per server endpoint: the name the client asked for (SNI), or
the server address when there is none, and the port. Locations are
`tls://host:port` and `ssh://host:port`, the same as active scans, so CMDB
owners and plans match them the same way.

| Label | Meaning |
| --- | --- |
| `pq_key_exchange` | `yes`: every connection used a post-quantum key exchange (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, mlkem768x25519-sha256, mlkem768nistp256-sha256, mlkem1024nistp384-sha384, sntrup761x25519); `partial`: some did; `no`: none did; `unknown`: the log did not say (rated at least low: missing evidence is not a clean result) |
| `pq_connections` | for example `12 of 40` |
| `classical_clients` | up to five client addresses that connected without it: the clients to update |
| `key_exchange`, `versions`, `ciphers` | what was negotiated, with counts |
| `observed_connections`, `observed_clients`, `first_seen`, `last_seen` | how much traffic this is based on |
| `failed_handshakes` | handshakes that did not complete, with the firewall's error |
| `unknown_groups` | key exchange groups Rewrap does not recognise, with counts. These connections are not counted as post-quantum or classical, and the endpoint is rated at least medium until you check them |

Groups can be written by name (`X25519MLKEM768`, `x25519_mlkem768`), by
IANA code point (`0x11EC`, `4588`, `unknown-4588`) or both
(`X25519MLKEM768 (0x11EC)`).

Old protocol versions (TLS 1.0, 1.1), RSA key transport, weak ciphers and
weak SSH algorithms are reported as they are by active scans. An endpoint
that supports a post-quantum key exchange but has some classical
connections gets advice about its clients, not its configuration.

## Firewall logs: two things to know

- **Log successful handshakes.** Firewalls often log only failed TLS
  handshakes by default. On PAN-OS, enable logging of successful handshakes
  in the decryption rule's log settings, otherwise there is little to see.
- **Decrypted traffic shows the firewall's choice.** When a firewall
  decrypts a session, it negotiates with the server itself, so the log shows
  what the firewall negotiated, not what the client offered. On PAN-OS 11.1
  and later, sessions that are not decrypted (a no-decrypt rule) log the
  post-quantum group the client and server negotiated; read those for the
  real picture. A "Client only supports Post-Quantum algorithms" error is
  reported as a failed handshake.

Older Zeek versions write `unknown-4588` for X25519MLKEM768 (and
`unknown-4587`, `unknown-4589` for the other hybrids); Rewrap recognizes
these.

## On a schedule, from an agent

An agent on the sensor host can read its logs on a schedule. Add a source
`traffic:///opt/zeek/logs/current` (in the setup wizard: **Network logs**).
The logs are read in place, only that folder can be read (symbolic links
out of it are refused), and only scans are allowed.

## How it is tested

Fixture logs in `pkg/netscan/testdata/traffic` (Zeek TSV and JSON,
`x509.log`, a PAN-OS style decryption CSV and a SIEM-style CSV) must produce
exactly the expected findings: endpoints, post-quantum share, groups,
versions and certificates, and nothing else.
