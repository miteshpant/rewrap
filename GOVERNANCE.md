# Governance

Rewrap is a small project. These rules are written down now so that they
are clear before more people join, and they will change as it grows.

## Roles

- **Contributors** send issues, pull requests, reviews, docs and benchmark
  samples. Anyone can contribute; pull requests need the [CLA](CLA.md).
- **Maintainers** ([MAINTAINERS.md](MAINTAINERS.md)) review and merge pull
  requests, triage issues and security reports, and cut releases.
- **The lead maintainer** breaks ties and holds the release and
  security-advisory permissions until there are enough maintainers to share
  them.

## Becoming a maintainer

A contributor becomes a maintainer for an area after a sustained record of
good reviews and changes in it (as a guide, several merged pull requests
and reviews over at least two months). Any maintainer can nominate them;
the existing maintainers agree by consensus. New maintainers start with
review and merge rights for their area; release rights follow later.

A maintainer who is inactive for six months becomes an emeritus maintainer
and can return by asking.

## Decisions

- Day-to-day changes: one maintainer's approval, from someone other than
  the author once there are at least two maintainers.
- **Format and cryptography changes** (`spec/`, `pkg/kem`, `pkg/rwp`,
  `pkg/sig`): an issue describing the change first, two maintainer
  approvals once there are two, and a spec change before the code. Wire
  format changes need a new format version.
- **Security fixes** are handled privately under [SECURITY.md](SECURITY.md)
  and released before they are discussed in public.
- Disagreements are settled by discussion on the issue, then by the lead
  maintainer.

## Releases

Releases are built, signed and published by `.github/workflows/release.yml`
from a tag. They are reproducible from source (see
[docs/verify.md](docs/verify.md)). Only maintainers with release rights
publish them.

## Licensing and funding

The licences are described in [LICENSING.md](LICENSING.md). Every feature
is free. Sponsorship and commercial support fund maintenance and an
independent audit ([docs/audit.md](docs/audit.md)). They never buy
features, priority on security fixes, or a say in these rules.
