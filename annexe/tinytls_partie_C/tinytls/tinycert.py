"""TinyCert : name_len (1) || name || clé publique Ed25519 (32) || signature CA (64).

La CA signe name_len || name || clé publique.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


class CertError(Exception):
    pass


@dataclass
class TinyCert:
    name: str
    public_key: bytes
    ca_signature: bytes

    def tbs(self) -> bytes:
        n = self.name.encode("utf-8")
        return bytes([len(n)]) + n + self.public_key

    def encode(self) -> bytes:
        return self.tbs() + self.ca_signature


def raw_public(key: Ed25519PrivateKey | Ed25519PublicKey) -> bytes:
    if isinstance(key, Ed25519PrivateKey):
        key = key.public_key()
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def raw_private(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def issue(ca_key: Ed25519PrivateKey, name: str, server_public: bytes) -> bytes:
    cert = TinyCert(name, server_public, b"")
    cert.ca_signature = ca_key.sign(cert.tbs())
    return cert.encode()


def parse(data: bytes) -> TinyCert:
    if len(data) < 1:
        raise CertError("certificat vide")
    n = data[0]
    if len(data) != 1 + n + 32 + 64:
        raise CertError("taille de certificat invalide")
    name = data[1:1 + n].decode("utf-8")
    return TinyCert(name, data[1 + n:33 + n], data[33 + n:])


def verify(data: bytes, ca_public: bytes, expected_name: str | None) -> TinyCert:
    cert = parse(data)
    try:
        Ed25519PublicKey.from_public_bytes(ca_public).verify(cert.ca_signature, cert.tbs())
    except InvalidSignature as exc:
        raise CertError("signature de la CA invalide") from exc
    if expected_name is not None and cert.name != expected_name:
        raise CertError(f"nom inattendu : {cert.name!r} au lieu de {expected_name!r}")
    return cert


# --- Fichiers de clés (octets bruts) ---------------------------------------

def save_private(path: Path, key: Ed25519PrivateKey) -> None:
    Path(path).write_bytes(raw_private(key))


def load_private(path: Path) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(Path(path).read_bytes())


def load_public(path: Path) -> bytes:
    return Path(path).read_bytes()
