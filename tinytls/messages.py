"""Messages de handshake et échange X25519 (brique 1).

Chaque message de handshake est encadré ainsi (RFC 8446 §4) :

    msg_type (1) | longueur (3) | corps (longueur)

Corps simplifiés utilisés par TinyTLS (voir docs/protocole.md) :

    ClientHello       : random (32) | key_share X25519 (32)
    ServerHello       : random (32) | key_share X25519 (32)
    Certificate       : longueur (3) | certificat X.509 DER
    CertificateVerify : longueur (2) | signature Ed25519 (64)
    Finished          : verify_data (32)

Le haché de transcription porte sur les messages de handshake COMPLETS
(en-tête de 4 octets inclus), jamais sur l'en-tête de record.

Rôle A pour Hello/X25519, rôle C pour Certificate/CertificateVerify.
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from .constants import (ED25519_SIG_LEN, HANDSHAKE_HEADER_LEN, HS_CERTIFICATE,
                        HS_CERTIFICATE_VERIFY, HS_CLIENT_HELLO, HS_FINISHED,
                        HS_SERVER_HELLO, RANDOM_LEN, X25519_KEY_LEN)


class DecodeError(Exception):
    """Message mal formé."""


# ---------------------------------------------------------------------------
# Encadrement des messages de handshake (fourni)
# ---------------------------------------------------------------------------

def encode_handshake(msg_type: int, body: bytes) -> bytes:
    """Ajoute l'en-tête type (1) | longueur (3) devant le corps."""
    return bytes([msg_type]) + len(body).to_bytes(3, "big") + body


def decode_handshake(data: bytes) -> tuple[int, bytes]:
    """Inverse de encode_handshake. Renvoie (msg_type, corps)."""
    if len(data) < HANDSHAKE_HEADER_LEN:
        raise DecodeError("en-tête de handshake tronqué")
    msg_type = data[0]
    length = int.from_bytes(data[1:4], "big")
    body = data[4:]
    if len(body) != length:
        raise DecodeError(f"longueur annoncée {length}, reçue {len(body)}")
    return msg_type, body


def expect(data: bytes, msg_type: int) -> bytes:
    """Décode un message et vérifie son type. Renvoie le corps."""
    got, body = decode_handshake(data)
    if got != msg_type:
        raise DecodeError(f"type de message inattendu : {got} (attendu {msg_type})")
    return body


# ---------------------------------------------------------------------------
# X25519
# ---------------------------------------------------------------------------

def generate_key_share() -> tuple[X25519PrivateKey, bytes]:
    """Génère une paire X25519 éphémère.

    Renvoie (clé privée, clé publique brute de 32 octets).
    """
    private_key = X25519PrivateKey.generate()
    public_bytes = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return private_key, public_bytes


def compute_shared_secret(private_key: X25519PrivateKey, peer_public: bytes) -> bytes:
    """Calcule le secret partagé ECDHE (32 octets) à partir du partage du pair.

    Lève DecodeError si le partage n'a pas la bonne taille ou s'il donne un
    secret nul (point d'ordre faible, refus exigé par la RFC 8446 §7.4.2).
    """
    if len(peer_public) != X25519_KEY_LEN:
        raise DecodeError(f"partage X25519 de {len(peer_public)} octets (attendu {X25519_KEY_LEN})")
    try:
        return private_key.exchange(X25519PublicKey.from_public_bytes(peer_public))
    except ValueError as e:
        raise DecodeError("partage X25519 invalide") from e


# ---------------------------------------------------------------------------
# ClientHello / ServerHello
# ---------------------------------------------------------------------------

@dataclass
class Hello:
    """Corps commun à ClientHello et ServerHello : random | key_share."""

    random: bytes
    key_share: bytes

    def body(self) -> bytes:
        """Corps de 64 octets : random (32) | key_share (32)."""
        if len(self.random) != RANDOM_LEN:
            raise ValueError(f"random de {len(self.random)} octets (attendu {RANDOM_LEN})")
        if len(self.key_share) != X25519_KEY_LEN:
            raise ValueError(f"key_share de {len(self.key_share)} octets (attendu {X25519_KEY_LEN})")
        return self.random + self.key_share

    @classmethod
    def from_body(cls, body: bytes) -> "Hello":
        """Inverse de body(). Lève DecodeError si la taille ne vaut pas 64."""
        if len(body) != RANDOM_LEN + X25519_KEY_LEN:
            raise DecodeError(f"Hello : corps de {len(body)} octets "
                              f"(attendu {RANDOM_LEN + X25519_KEY_LEN})")
        return cls(random=body[:RANDOM_LEN], key_share=body[RANDOM_LEN:])


def build_client_hello(random: bytes, key_share: bytes) -> bytes:
    return encode_handshake(HS_CLIENT_HELLO, Hello(random, key_share).body())


def build_server_hello(random: bytes, key_share: bytes) -> bytes:
    return encode_handshake(HS_SERVER_HELLO, Hello(random, key_share).body())


def parse_client_hello(data: bytes) -> Hello:
    return Hello.from_body(expect(data, HS_CLIENT_HELLO))


def parse_server_hello(data: bytes) -> Hello:
    return Hello.from_body(expect(data, HS_SERVER_HELLO))


# ---------------------------------------------------------------------------
# Certificate / CertificateVerify / Finished (format seulement)
# ---------------------------------------------------------------------------

def build_certificate(cert_der: bytes) -> bytes:
    """Message Certificate complet : en-tête | longueur du DER (3) | DER."""
    if not 0 < len(cert_der) < 2**24:
        raise ValueError(f"certificat DER de taille invalide : {len(cert_der)} octets")
    return encode_handshake(HS_CERTIFICATE, len(cert_der).to_bytes(3, "big") + cert_der)


def parse_certificate(data: bytes) -> bytes:
    """Renvoie le DER, après vérification du type et des deux longueurs."""
    body = expect(data, HS_CERTIFICATE)
    if len(body) < 3:
        raise DecodeError("Certificate : longueur du DER tronquée")
    length = int.from_bytes(body[:3], "big")
    der = body[3:]
    if length == 0:
        raise DecodeError("Certificate : certificat vide")
    if len(der) != length:
        raise DecodeError(f"Certificate : longueur annoncée {length}, reçue {len(der)}")
    return der


def build_certificate_verify(signature: bytes) -> bytes:
    """Message CertificateVerify complet : en-tête | longueur (2) | signature (64)."""
    if len(signature) != ED25519_SIG_LEN:
        raise ValueError(f"signature Ed25519 de {len(signature)} octets (attendu {ED25519_SIG_LEN})")
    return encode_handshake(HS_CERTIFICATE_VERIFY,
                            len(signature).to_bytes(2, "big") + signature)


def parse_certificate_verify(data: bytes) -> bytes:
    """Renvoie la signature, après vérification du type et des longueurs."""
    body = expect(data, HS_CERTIFICATE_VERIFY)
    if len(body) < 2:
        raise DecodeError("CertificateVerify : longueur de signature tronquée")
    length = int.from_bytes(body[:2], "big")
    signature = body[2:]
    if len(signature) != length:
        raise DecodeError(f"CertificateVerify : longueur annoncée {length}, reçue {len(signature)}")
    if length != ED25519_SIG_LEN:
        raise DecodeError(f"CertificateVerify : signature de {length} octets "
                          f"(attendu {ED25519_SIG_LEN})")
    return signature


def build_finished(verify_data: bytes) -> bytes:
    return encode_handshake(HS_FINISHED, verify_data)


def parse_finished(data: bytes) -> bytes:
    return expect(data, HS_FINISHED)


__all__ = [
    "DecodeError", "Hello", "encode_handshake", "decode_handshake", "expect",
    "generate_key_share", "compute_shared_secret",
    "build_client_hello", "build_server_hello", "parse_client_hello", "parse_server_hello",
    "build_certificate", "parse_certificate", "build_certificate_verify",
    "parse_certificate_verify", "build_finished", "parse_finished",
    "RANDOM_LEN", "X25519_KEY_LEN", "HS_CERTIFICATE", "HS_CERTIFICATE_VERIFY",
]
