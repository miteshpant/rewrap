# Quantum Readiness Index

A weekly check of which well-known sites can negotiate post-quantum key
exchange for TLS. Published at https://miteshpant.github.io/rewrap/readiness/.

- `sectors.csv`: curated `domain,category` lists (banks, government,
  healthcare, communications, energy, cloud and SaaS, security vendors),
  covering the critical sectors named in the December 2026 ONCD/NSA/CISA
  joint statement. Edit by pull request.
- The top-sites list is the public [Tranco](https://tranco-list.eu) ranking
  (top 1,000), downloaded at scan time.
- `optout.txt`: domains that are never probed. Site owners can ask to be
  added through an issue or pull request.

Each site gets only TLS handshakes, the same as a browser would make (see the
methodology section of the dashboard). The workflow is
`.github/workflows/readiness-index.yml`; results and history are stored on
the `readiness-data` branch.

Run it yourself:

```bash
rewrap index --list index/sectors.csv --optout index/optout.txt --out /tmp/index
```
