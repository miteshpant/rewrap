# Quantum Readiness Index and Container Image Index

Two weekly public checks, published on the documentation site:

- **Quantum Readiness Index**: which well-known websites can negotiate
  post-quantum key exchange for TLS.
  https://miteshpant.github.io/rewrap/readiness/
- **Container Image Index**: which popular container images ship a
  cryptographic library that can.
  https://miteshpant.github.io/rewrap/container-index/

## Quantum Readiness Index (websites)

- `sectors.csv`: curated `domain,category` lists (banks, government,
  healthcare, communications, energy, cloud and SaaS, security vendors),
  covering the critical sectors named in the December 2026 ONCD/NSA/CISA
  joint statement. Edit by pull request.
- The top-sites list is the public [Tranco](https://tranco-list.eu) ranking
  (top 1,000), downloaded at scan time.
- U.S. federal `.gov` domains come from CISA's
  [dotgov-data](https://github.com/cisagov/dotgov-data) list
  (`current-federal.csv`, about 1,300 domains), downloaded at scan time.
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

## Container Image Index

Two sets of images, reported side by side:

- **Latest tags**: `images.txt`, a public list of widely used official
  images, at their `latest` tag. Add one by pull request. (The tool can
  also take Docker Hub's most pulled images, `--hub N`, but Docker Hub
  returns its listing unsorted to anonymous clients, so the weekly run
  uses the list. With a Docker Hub sign-in this could change.)
- **Commonly pinned older tags**: `images-pinned.txt`, older versions that
  are still widely deployed (`ubuntu:24.04`, `node:22`, `postgres:15` and
  so on). Edit by pull request.

Each image is downloaded for `linux/amd64` with
[crane](https://github.com/google/go-containerregistry) (no Docker daemon)
and read as files, never run, by Rewrap's library scanner (`rewrap libs`).
An image is ready when every cryptographic library found offers
post-quantum key exchange; one that does not makes it not ready. Libraries
not yet in the capability matrix, such as GnuTLS, count neither way.
Official images are pulled from Google's Docker Hub mirror
(`mirror.gcr.io`) first, then from Docker Hub.

The workflow is `.github/workflows/image-index.yml`; results and history are
stored on the `image-index-data` branch.

Run it yourself (needs `crane` on the path):

```bash
go run ./internal/imageindex --list index/images.txt --pinned index/images-pinned.txt --out /tmp/images
```

## The data branches

`readiness-data` and `image-index-data` hold each index's results and
history; the documentation site publishes them. Please do not delete them in
a branch clean-up. If one is deleted anyway, the next run rebuilds it from
the earlier runs' workflow artifacts, which GitHub keeps for 90 days
(`scripts/index-previous.sh`).
