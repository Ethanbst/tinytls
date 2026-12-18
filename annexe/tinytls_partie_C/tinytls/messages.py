"""Encodage et décodage des messages de handshake.

Chaque message : msg_type (1) || length (3) || corps. Ces octets exacts
alimentent la transcription. Chaque fonction describe_* renvoie aussi la
liste des champs (nom, position, longueur, valeur décodée) pour la trace.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .constants import (
    CIPHER_SUITE,
    GROUP_X25519,
    HANDSHAKE_NAMES,
    HT_CERTIFICATE,
    HT_CERTIFICATE_VERIFY,
    HT_CLIENT_HELLO,
    HT_FINISHED,
    HT_SERVER_HELLO,
    SIG_ED25519,
)

Field = tuple[str, int, int, str]


class DecodeError(Exception):
    pass


def wrap(msg_type: int, body: bytes) -> bytes:
    return bytes([msg_type]) + len(body).to_bytes(3, "big") + body


def unwrap(raw: bytes) -> tuple[int, bytes]:
    if len(raw) < 4:
        raise DecodeError("message de handshake trop court")
    msg_type = raw[0]
    length = int.from_bytes(raw[1:4], "big")
    body = raw[4:]
    if len(body) != length:
        raise DecodeError(f"longueur annoncée {length}, reçue {len(body)}")
    return msg_type, body


def expect(raw: bytes, msg_type: int) -> bytes:
    got, body = unwrap(raw)
    if got != msg_type:
        raise DecodeError(
            f"attendu {HANDSHAKE_NAMES.get(msg_type)}, reçu {HANDSHAKE_NAMES.get(got, got)}"
        )
    return body


# --- ClientHello / ServerHello (même corps) --------------------------------

@dataclass
class Hello:
    random: bytes
    cipher_suite: int
    group: int
    public_key: bytes


def encode_hello(msg_type: int, random: bytes, public_key: bytes) -> bytes:
    body = random + struct.pack("!HHH", CIPHER_SUITE, GROUP_X25519, len(public_key)) + public_key
    return wrap(msg_type, body)


def encode_client_hello(random: bytes, public_key: bytes) -> bytes:
    return encode_hello(HT_CLIENT_HELLO, random, public_key)


def encode_server_hello(random: bytes, public_key: bytes) -> bytes:
    return encode_hello(HT_SERVER_HELLO, random, public_key)


def decode_hello(raw: bytes, msg_type: int) -> Hello:
    body = expect(raw, msg_type)
    if len(body) < 38:
        raise DecodeError("Hello trop court")
    random = body[:32]
    suite, group, key_len = struct.unpack("!HHH", body[32:38])
    key = body[38:]
    if len(key) != key_len:
        raise DecodeError("longueur de clé publique incohérente")
    return Hello(random, suite, group, key)


# --- Certificate ------------------------------------------------------------

def encode_certificate(cert: bytes) -> bytes:
    return wrap(HT_CERTIFICATE, len(cert).to_bytes(3, "big") + cert)


def decode_certificate(raw: bytes) -> bytes:
    body = expect(raw, HT_CERTIFICATE)
    cert_len = int.from_bytes(body[:3], "big")
    cert = body[3:]
    if len(cert) != cert_len:
        raise DecodeError("longueur de certificat incohérente")
    return cert


# --- CertificateVerify ------------------------------------------------------

def encode_certificate_verify(signature: bytes) -> bytes:
    return wrap(HT_CERTIFICATE_VERIFY, struct.pack("!HH", SIG_ED25519, len(signature)) + signature)


def decode_certificate_verify(raw: bytes) -> tuple[int, bytes]:
    body = expect(raw, HT_CERTIFICATE_VERIFY)
    sig_alg, sig_len = struct.unpack("!HH", body[:4])
    sig = body[4:]
    if len(sig) != sig_len:
        raise DecodeError("longueur de signature incohérente")
    return sig_alg, sig


# --- Finished ---------------------------------------------------------------

def encode_finished(verify_data: bytes) -> bytes:
    return wrap(HT_FINISHED, verify_data)


def decode_finished(raw: bytes) -> bytes:
    body = expect(raw, HT_FINISHED)
    if len(body) != 32:
        raise DecodeError("verify_data doit faire 32 octets")
    return body


# --- Description champ par champ, pour la trace ----------------------------

def _hex(b: bytes, limit: int = 16) -> str:
    return b.hex() if len(b) <= limit else b[:limit].hex() + "…"


def describe(raw: bytes) -> tuple[str, list[Field]]:
    """Nom du message et liste de ses champs (positions dans raw)."""
    msg_type = raw[0]
    name = HANDSHAKE_NAMES.get(msg_type, f"inconnu ({msg_type})")
    length = int.from_bytes(raw[1:4], "big")
    fields: list[Field] = [
        ("msg_type", 0, 1, f"{msg_type} ({name})"),
        ("length", 1, 3, f"{length} octets"),
    ]
    b = raw[4:]
    o = 4
    if msg_type in (HT_CLIENT_HELLO, HT_SERVER_HELLO) and len(b) >= 38:
        suite, group, key_len = struct.unpack("!HHH", b[32:38])
        fields += [
            ("random", o, 32, "aléa de 32 octets"),
            ("cipher_suite", o + 32, 2, f"0x{suite:04x}" + (" TLS_AES_128_GCM_SHA256" if suite == CIPHER_SUITE else "")),
            ("group", o + 34, 2, f"0x{group:04x}" + (" x25519" if group == GROUP_X25519 else "")),
            ("key_len", o + 36, 2, f"{key_len} octets"),
            ("public_key", o + 38, key_len, "clé publique X25519 éphémère"),
        ]
    elif msg_type == HT_CERTIFICATE and len(b) >= 3:
        cert_len = int.from_bytes(b[:3], "big")
        fields.append(("cert_len", o, 3, f"{cert_len} octets"))
        cert = b[3:]
        if cert:
            n = cert[0]
            name_ = cert[1:1 + n].decode("utf-8", "replace")
            p = o + 3
            fields += [
                ("tinycert.name_len", p, 1, str(n)),
                ("tinycert.name", p + 1, n, repr(name_)),
                ("tinycert.public_key", p + 1 + n, 32, "clé publique Ed25519 du serveur"),
                ("tinycert.ca_signature", p + 33 + n, 64, "signature Ed25519 de la CA"),
            ]
    elif msg_type == HT_CERTIFICATE_VERIFY and len(b) >= 4:
        sig_alg, sig_len = struct.unpack("!HH", b[:4])
        fields += [
            ("sig_alg", o, 2, f"0x{sig_alg:04x}" + (" ed25519" if sig_alg == SIG_ED25519 else "")),
            ("sig_len", o + 2, 2, f"{sig_len} octets"),
            ("signature", o + 4, sig_len, "Ed25519 sur 0x20*64 || contexte || 0x00 || H(CH..Certificate)"),
        ]
    elif msg_type == HT_FINISHED:
        fields.append(("verify_data", o, len(b), "HMAC-SHA256(finished_key, H(transcription))"))
    return name, fields
