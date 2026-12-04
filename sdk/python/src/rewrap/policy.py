"""Named policies (mirrors pkg/policy in Go)."""

from __future__ import annotations

from dataclasses import dataclass

from .rwp import Header


@dataclass(frozen=True)
class Policy:
    name: str
    kem: str
    secrecy_years: int = 0
    deprecated: bool = False
    description: str = ""


BUILTIN = {
    "pq-hybrid": Policy("pq-hybrid", "X25519MLKEM768", 10),
    "pq-hybrid-25y": Policy("pq-hybrid-25y", "X25519MLKEM768", 25),
    "legacy-x25519": Policy("legacy-x25519", "X25519", 1, deprecated=True),
}
DEFAULT = "pq-hybrid"


def compliant(header: Header, target: str, policies: dict[str, Policy] | None = None) -> tuple[bool, str]:
    """A file complies when it is labelled with the policy and every recipient uses its KEM."""
    p = (policies or BUILTIN).get(target)
    if p is None:
        return False, f"unknown policy {target!r}"
    if header.policy != p.name:
        return False, f"labelled {header.policy!r}, want {p.name!r}"
    for r in header.recipients:
        if r.type != p.kem:
            return False, f"recipient {r.kid} uses {r.type}, policy requires {p.kem}"
    return True, ""
