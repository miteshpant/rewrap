# U.S. government guidance (December 2026)

On December 2, 2026, the Office of the National Cyber Director, the National
Security Agency and the Cybersecurity and Infrastructure Security Agency
released a [Joint Statement on Recent Advances in Cryptographic and
Cybersecurity Capabilities](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities).

!!! note
    Rewrap is an independent project. It is not affiliated with,
    or endorsed by, any government agency. Read the statement itself; the
    quotes below are excerpts.

## What the statement says

- AI capabilities are changing the picture: frontier models "solve some of
  the most complex and previously unsolved problems in the field of
  mathematics", with "real implications" for cryptographic systems, and
  "American SI companies have disclosed discoveries that impact the security
  of some cryptography currently in use."
- The current assessment is measured: recent advances "do not present an
  immediate and widespread threat to that cryptography."
- Action is still expected: "it is incumbent upon industry and the
  government to work together to expeditiously upgrade our digital
  infrastructure and cybersecurity capabilities."
- It builds on **Executive Order 14412** ("Securing the Nation Against
  Advanced Cryptographic Attacks"), signed in June 2026 "to accelerate the
  nation's transition to a post-quantum cryptography readiness posture".
- It singles out critical infrastructure: companies "in technology,
  communications, financial services, energy, healthcare, and other critical
  sectors" are to have "the necessary information and capabilities to upgrade
  and secure their systems."

The statement does not list specific controls or deadlines. For those, read
Executive Order 14412 and the NIST post-quantum standards (FIPS 203 ML-KEM,
FIPS 204 ML-DSA, FIPS 205 SLH-DSA).

## Acting on it with Rewrap

"Upgrading expeditiously" breaks down into steps Rewrap covers today:

| Step | Rewrap |
| --- | --- |
| **Know what you have** | `rewrap scan` over files, S3, databases, source code and TLS/SSH endpoints; Quantum Exposure Report; CycloneDX CBOM (`--format cyclonedx`) |
| **Prioritize** | Risk per finding, raised for long-lived secrets (`--secrecy-years`): the "harvest now, decrypt later" targets come first |
| **Upgrade data at rest** | Hybrid X25519 + ML-KEM-768 by default; `pq-fips` (P-256 + ML-KEM-768) and `cnsa2` (ML-KEM-1024) policies; `rewrap migrate` re-encrypts with a fresh data key, verified before anything is replaced |
| **Upgrade signatures** | Hybrid Ed25519 + ML-DSA-65; `rewrap sign --anchor` countersigns existing classical signatures |
| **Stay upgradable** | Encryption by policy, not by algorithm: the next change is a policy update and a rewrap, not a code change |
| **Keep it from regressing** | GitHub Action with a `fail-on` gate and code scanning results |
| **Show progress** | Control plane trend, compliance evidence (NIST PQC transition, CNSA 2.0, PCI DSS, DORA), audit log |
| **Network traffic** | `rewrap scan tls://…` / `ssh://…` checks for post-quantum key exchange; the [Quantum Readiness Index](readiness/index.html) tracks it across the sectors the statement names |

The annual inventory of quantum-vulnerable cryptography that OMB M-23-02 asks
of federal agencies can be exported directly: see [Federal inventory](federal-inventory.md).
