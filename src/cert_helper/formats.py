"""Write a private key and certificate in the output formats the user picks."""

from __future__ import annotations

import logging
import os
from collections.abc import Collection, Sequence
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12

PrivateKey = ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey

FORMAT_DESCRIPTIONS = {
    "pem": "certificate, plus chain, as separate PEM files",
    "fullchain": "certificate, then chain, in one PEM file",
    "combined": "key, certificate and chain in one PEM file (owner-only)",
    "p12": "password-protected PKCS#12 with key, certificate and chain",
}
FORMATS = tuple(FORMAT_DESCRIPTIONS)
DEFAULT_FORMATS = ("pem", "fullchain")

logger = logging.getLogger(__name__)


def write_new(path: Path, data: bytes, mode: int = 0o644) -> None:
    """Write a file that must not exist yet, created with ``mode``."""
    # O_BINARY (Windows only) stops LF being written as CRLF.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, mode)
    with os.fdopen(fd, "wb") as file:
        file.write(data)
    logger.info("Saved %s", path)


def key_pem(key: PrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def write_formats(
    directory: Path,
    name: str,
    formats: Collection[str],
    key: PrivateKey,
    cert: x509.Certificate,
    chain: Sequence[x509.Certificate] = (),
    *,
    friendly_name: str = "",
    password: bytes | None = None,
) -> None:
    """Write ``cert`` (and ``chain``, leaf first) to ``directory/<name>.*``.

    - pem: ``.crt.pem``, plus ``.chain.pem`` if there is a chain
    - fullchain: ``.fullchain.pem``, the certificate then the chain
    - combined: ``.combined.pem``, key, certificate and chain; mode 0600
    - p12: ``.p12``, key, certificate and chain, encrypted with ``password``
      (AES) and labelled ``friendly_name``; mode 0600
    """
    if "p12" in formats and not password:
        raise ValueError("p12 needs a non-empty password")
    crt = cert.public_bytes(serialization.Encoding.PEM)
    chain_pem = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in chain)
    if "pem" in formats:
        write_new(directory / f"{name}.crt.pem", crt)
        if chain_pem:
            write_new(directory / f"{name}.chain.pem", chain_pem)
    if "fullchain" in formats:
        write_new(directory / f"{name}.fullchain.pem", crt + chain_pem)
    if "combined" in formats:
        write_new(
            directory / f"{name}.combined.pem",
            key_pem(key) + crt + chain_pem,
            mode=0o600,
        )
    if "p12" in formats and password:
        write_new(
            directory / f"{name}.p12",
            pkcs12.serialize_key_and_certificates(
                friendly_name.encode() or None,
                key,
                cert,
                list(chain) or None,
                serialization.BestAvailableEncryption(password),
            ),
            mode=0o600,
        )
