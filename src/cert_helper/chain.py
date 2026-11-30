"""Pick the leaf for a private key and order its chain from the given certificates."""

from __future__ import annotations

from collections.abc import Iterable
from typing import NamedTuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, rsa

PublicKey = ec.EllipticCurvePublicKey | rsa.RSAPublicKey


class ChainError(Exception):
    """The certificates don't form a chain for the key."""


class Chain(NamedTuple):
    leaf: x509.Certificate
    intermediates: list[x509.Certificate]  # leaf's issuer first
    roots: list[x509.Certificate]  # self-signed roots that were left out


def describe(cert: x509.Certificate) -> str:
    return cert.subject.rfc4514_string() or f"serial {cert.serial_number:x}"


def issued_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    """Whether ``issuer``'s name and key signed ``cert``."""
    try:
        cert.verify_directly_issued_by(issuer)
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


def build_chain(public_key: PublicKey, certs: Iterable[x509.Certificate]) -> Chain:
    """Find the certificate for ``public_key`` and order the rest from it upwards.

    Duplicates are ignored. A self-signed root at the top is left out. Any
    certificate that is not part of the leaf's chain is an error.
    """
    remaining = list(dict.fromkeys(certs))
    leaf = next((c for c in remaining if c.public_key() == public_key), None)
    if leaf is None:
        raise ChainError("No certificate matches the private key.")
    remaining.remove(leaf)

    intermediates: list[x509.Certificate] = []
    roots: list[x509.Certificate] = []
    current = leaf
    while issuer := next((c for c in remaining if issued_by(current, c)), None):
        remaining.remove(issuer)
        if issued_by(issuer, issuer):
            roots.append(issuer)
            break
        intermediates.append(issuer)
        current = issuer

    if remaining:
        raise ChainError(
            "Not part of the certificate's chain: "
            + "; ".join(describe(c) for c in remaining)
        )
    return Chain(leaf, intermediates, roots)
