"""Messages de handshake et échange X25519 (brique 1).

Chaque message de handshake est encadré ainsi (RFC 8446 §4) :

    msg_type (1) | longueur (3) | corps (longueur)

Corps simplifiés utilisés par TinyTLS (voir docs/protocole.md) :

    ClientHello       : random (32) | key_share X25519 (32)
    ServerHello       : random (32) | key_share X25519 (32)
    Certificate       : longueur (3) | certificat X.509 DER
    CertificateVerify : longueur (2) | signature Ed25519 (64)
    Finished          : verify_data (32)

Extension « échange hybride » (voir la section en bas de ce fichier) : avec
X25519 + ML-KEM-768, le key_share fait 1216 octets dans le ClientHello et 1120
dans le ServerHello. Le serveur reconnaît le mode à la taille du key_share reçu.

Le haché de transcription porte sur les messages de handshake COMPLETS
(en-tête de 4 octets inclus), jamais sur l'en-tête de record.

Rôle A pour Hello/X25519, rôle C pour Certificate/CertificateVerify.
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from .constants import (ED25519_SIG_LEN, HANDSHAKE_HEADER_LEN, HS_CERTIFICATE,
                        HS_CERTIFICATE_VERIFY, HS_CLIENT_HELLO, HS_FINISHED,
                        HS_SERVER_HELLO, HYBRID_CLIENT_SHARE_LEN, HYBRID_SERVER_SHARE_LEN,
                        MLKEM768_CT_LEN, MLKEM768_PK_LEN, RANDOM_LEN, X25519_KEY_LEN)

# Tailles de key_share acceptées dans chaque Hello : X25519 seul, ou hybride.
CLIENT_SHARE_LENS = (X25519_KEY_LEN, HYBRID_CLIENT_SHARE_LEN)
SERVER_SHARE_LENS = (X25519_KEY_LEN, HYBRID_SERVER_SHARE_LEN)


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

    def body(self, share_lens: tuple[int, ...] = (X25519_KEY_LEN,)) -> bytes:
        """Corps : random (32) | key_share (32 octets, ou une taille de share_lens)."""
        if len(self.random) != RANDOM_LEN:
            raise ValueError(f"random de {len(self.random)} octets (attendu {RANDOM_LEN})")
        if len(self.key_share) not in share_lens:
            raise ValueError(f"key_share de {len(self.key_share)} octets (attendu {share_lens})")
        return self.random + self.key_share

    @classmethod
    def from_body(cls, body: bytes, share_lens: tuple[int, ...] = (X25519_KEY_LEN,)) -> "Hello":
        """Inverse de body(). Lève DecodeError si la taille du key_share n'est pas admise."""
        if len(body) - RANDOM_LEN not in share_lens:
            raise DecodeError(f"Hello : corps de {len(body)} octets "
                              f"(attendu {[RANDOM_LEN + n for n in share_lens]})")
        return cls(random=body[:RANDOM_LEN], key_share=body[RANDOM_LEN:])


def build_client_hello(random: bytes, key_share: bytes) -> bytes:
    return encode_handshake(HS_CLIENT_HELLO, Hello(random, key_share).body(CLIENT_SHARE_LENS))


def build_server_hello(random: bytes, key_share: bytes) -> bytes:
    return encode_handshake(HS_SERVER_HELLO, Hello(random, key_share).body(SERVER_SHARE_LENS))


def parse_client_hello(data: bytes) -> Hello:
    return Hello.from_body(expect(data, HS_CLIENT_HELLO), CLIENT_SHARE_LENS)


def parse_server_hello(data: bytes) -> Hello:
    return Hello.from_body(expect(data, HS_SERVER_HELLO), SERVER_SHARE_LENS)


# ---------------------------------------------------------------------------
# Extension : échange hybride X25519 + ML-KEM-768
# ---------------------------------------------------------------------------
#
# Même construction que le groupe X25519MLKEM768 déployé dans les navigateurs
# (draft-ietf-tls-ecdhe-mlkem) : on concatène les deux échanges, ML-KEM d'abord.
#
#   ClientHello.key_share = clé publique ML-KEM (1184) | partage X25519 (32)
#   ServerHello.key_share = chiffré ML-KEM (1088)      | partage X25519 (32)
#   secret                = secret ML-KEM (32)         | secret X25519 (32)
#
# Le secret de 64 octets remplace le secret ECDHE à l'entrée de HKDF-Extract :
# le calendrier de clés ne change pas. Casser la session demande de casser LES
# DEUX : X25519 (vulnérable à un futur ordinateur quantique) et ML-KEM (dont la
# sécurité est plus récente). ML-KEM est un KEM, pas un Diffie-Hellman : le
# serveur ENCAPSULE vers la clé du client au lieu de publier sa propre clé, d'où
# des fonctions différentes de chaque côté.

@dataclass
class HybridClientKey:
    """Clés privées éphémères gardées par le client entre ClientHello et ServerHello."""

    mlkem: MLKEM768PrivateKey
    x25519: X25519PrivateKey


def hybrid_client_share() -> tuple[HybridClientKey, bytes]:
    """Côté client : génère les deux paires et renvoie (clés privées, key_share de 1216 octets)."""
    mlkem_priv = MLKEM768PrivateKey.generate()
    x_priv, x_pub = generate_key_share()
    return HybridClientKey(mlkem_priv, x_priv), mlkem_priv.public_key().public_bytes_raw() + x_pub


def hybrid_server_respond(client_share: bytes) -> tuple[bytes, bytes]:
    """Côté serveur : encapsule vers la clé ML-KEM du client et fait l'échange X25519.

    Renvoie (key_share de 1120 octets pour le ServerHello, secret de 64 octets).
    """
    if len(client_share) != HYBRID_CLIENT_SHARE_LEN:
        raise DecodeError(f"partage hybride client de {len(client_share)} octets "
                          f"(attendu {HYBRID_CLIENT_SHARE_LEN})")
    try:
        mlkem_pub = MLKEM768PublicKey.from_public_bytes(client_share[:MLKEM768_PK_LEN])
    except ValueError as e:
        raise DecodeError("clé publique ML-KEM-768 invalide") from e
    mlkem_secret, ciphertext = mlkem_pub.encapsulate()
    x_priv, x_pub = generate_key_share()
    x_secret = compute_shared_secret(x_priv, client_share[MLKEM768_PK_LEN:])
    return ciphertext + x_pub, mlkem_secret + x_secret


def hybrid_client_finish(key: HybridClientKey, server_share: bytes) -> bytes:
    """Côté client : décapsule le chiffré ML-KEM et termine l'échange X25519.

    Un chiffré altéré ne lève pas d'erreur : ML-KEM renvoie alors un secret
    pseudo-aléatoire (« rejet implicite »), les clés divergent et le Finished
    du serveur est refusé.
    """
    if len(server_share) != HYBRID_SERVER_SHARE_LEN:
        raise DecodeError(f"partage hybride serveur de {len(server_share)} octets "
                          f"(attendu {HYBRID_SERVER_SHARE_LEN})")
    try:
        mlkem_secret = key.mlkem.decapsulate(server_share[:MLKEM768_CT_LEN])
    except ValueError as e:
        raise DecodeError("chiffré ML-KEM-768 invalide") from e
    return mlkem_secret + compute_shared_secret(key.x25519, server_share[MLKEM768_CT_LEN:])


# Point d'entrée commun utilisé par client.py et server.py : X25519 seul ou hybride.

def client_key_share(hybrid: bool = False) -> tuple[X25519PrivateKey | HybridClientKey, bytes]:
    """(état privé, key_share à mettre dans le ClientHello)."""
    return hybrid_client_share() if hybrid else generate_key_share()


def client_shared_secret(state: X25519PrivateKey | HybridClientKey, server_share: bytes) -> bytes:
    """Secret d'entrée du calendrier de clés, à partir du key_share du ServerHello.

    Le mode est celui choisi par le client : un client hybride refuse une
    réponse X25519 seule (pas de repli silencieux vers le mode classique).
    """
    if isinstance(state, HybridClientKey):
        return hybrid_client_finish(state, server_share)
    return compute_shared_secret(state, server_share)


def server_key_exchange(client_share: bytes) -> tuple[bytes, bytes]:
    """(key_share du ServerHello, secret) ; le mode suit la taille du key_share du client."""
    if len(client_share) == HYBRID_CLIENT_SHARE_LEN:
        return hybrid_server_respond(client_share)
    priv, pub = generate_key_share()
    return pub, compute_shared_secret(priv, client_share)


def is_hybrid_share(key_share: bytes) -> bool:
    return len(key_share) in (HYBRID_CLIENT_SHARE_LEN, HYBRID_SERVER_SHARE_LEN)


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
    "HybridClientKey", "hybrid_client_share", "hybrid_server_respond", "hybrid_client_finish",
    "client_key_share", "client_shared_secret", "server_key_exchange", "is_hybrid_share",
    "RANDOM_LEN", "X25519_KEY_LEN", "HS_CERTIFICATE", "HS_CERTIFICATE_VERIFY",
]
