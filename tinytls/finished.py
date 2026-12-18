"""Message Finished (brique 3, partie HMAC).

RFC 8446 §4.4.4 :

    finished_key = HKDF-Expand-Label(base_key, "finished", "", 32)
    verify_data  = HMAC-SHA256(finished_key, haché de transcription)

base_key est le secret de trafic de handshake de celui qui ENVOIE le Finished
(server_hs_traffic pour le serveur, client_hs_traffic pour le client).

Le haché porte sur la transcription jusqu'au message précédent :
    - Finished serveur : ClientHello .. CertificateVerify
    - Finished client  : ClientHello .. Finished serveur

Rôle B (keyschedule / Finished).
"""

from __future__ import annotations

import hashlib
import hmac

from .constants import HASH_LEN
from .keyschedule import hkdf_expand_label


class FinishedError(Exception):
    """verify_data incorrect : transcription ou clés différentes des deux côtés."""


def finished_key(base_key: bytes) -> bytes:
    """hkdf_expand_label(base_key, "finished", b"", 32)."""
    return hkdf_expand_label(base_key, "finished", b"", HASH_LEN)


def compute_verify_data(base_key: bytes, transcript_hash: bytes) -> bytes:
    """HMAC-SHA256(finished_key(base_key), transcript_hash)."""
    return hmac.new(finished_key(base_key), transcript_hash, hashlib.sha256).digest()


def check_verify_data(base_key: bytes, transcript_hash: bytes, received: bytes) -> None:
    """Lève FinishedError si received ne correspond pas.

    Comparaison en temps constant (hmac.compare_digest) : sa durée ne révèle pas
    combien d'octets de received sont corrects.
    """
    expected = compute_verify_data(base_key, transcript_hash)
    if not hmac.compare_digest(expected, received):
        raise FinishedError("verify_data incorrect")
