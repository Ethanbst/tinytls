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


class FinishedError(Exception):
    """verify_data incorrect : transcription ou clés différentes des deux côtés."""


def finished_key(base_key: bytes) -> bytes:
    """TODO (rôle B) : hkdf_expand_label(base_key, "finished", b"", 32)."""
    raise NotImplementedError("finished_key")


def compute_verify_data(base_key: bytes, transcript_hash: bytes) -> bytes:
    """TODO (rôle B) : HMAC-SHA256(finished_key(base_key), transcript_hash)."""
    raise NotImplementedError("compute_verify_data")


def check_verify_data(base_key: bytes, transcript_hash: bytes, received: bytes) -> None:
    """Lève FinishedError si received ne correspond pas.

    TODO (rôle B) : comparer en temps constant (hmac.compare_digest). Pourquoi ?
    """
    raise NotImplementedError("check_verify_data")
