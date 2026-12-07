"""Protection des records par AES-128-GCM (brique 4).

Pour chaque record chiffré (RFC 8446 §5.3) :

    nonce = iv XOR (numéro de séquence sur 8 octets, aligné à droite sur 12 octets)
    payload = AES-GCM(key).encrypt(nonce, clair, aad = en-tête de record)

Le numéro de séquence part de 0 pour chaque clé et augmente de 1 à chaque
record. Chaque sens (client→serveur, serveur→client) a sa propre clé, son
propre IV et son propre compteur.

Simplification TinyTLS : on garde le vrai type de contenu dans l'en-tête
(pas de « inner content type ») et l'en-tête de 5 octets sert d'AAD.

Rôle A (transport / record / journal).
"""

from __future__ import annotations

from .constants import GCM_IV_LEN, GCM_TAG_LEN
from .transport import encode_record_header


class RecordError(Exception):
    """Tag GCM invalide ou record impossible à déchiffrer."""


def compute_nonce(iv: bytes, seq: int) -> bytes:
    """nonce = iv XOR seq (seq encodé en big-endian sur 12 octets).

    TODO (rôle A).
    """
    raise NotImplementedError("compute_nonce")


class RecordProtection:
    """État de chiffrement d'UN sens de la connexion.

    freeze_seq=True simule le bug exploité par l'attaque « nonce réutilisé » :
    le compteur n'avance plus, donc tous les records utilisent le même nonce.
    Ne jamais l'activer hors démonstration.
    """

    def __init__(self, key: bytes, iv: bytes, freeze_seq: bool = False):
        if len(iv) != GCM_IV_LEN:
            raise ValueError("l'IV doit faire 12 octets")
        self.key = key
        self.iv = iv
        self.seq = 0
        self.freeze_seq = freeze_seq

    def _next_nonce(self) -> bytes:
        nonce = compute_nonce(self.iv, self.seq)
        if not self.freeze_seq:
            self.seq += 1
        return nonce

    def seal(self, content_type: int, plaintext: bytes) -> bytes:
        """Chiffre plaintext et renvoie le payload (chiffré | tag de 16 octets).

        L'AAD est l'en-tête du record qui portera ce payload :
            encode_record_header(content_type, len(plaintext) + GCM_TAG_LEN)

        TODO (rôle A) : AESGCM(self.key).encrypt(self._next_nonce(), plaintext, aad).
        """
        raise NotImplementedError("RecordProtection.seal")

    def open(self, header: bytes, payload: bytes) -> bytes:
        """Déchiffre un payload reçu, header servant d'AAD.

        TODO (rôle A) : lever RecordError si le tag est invalide (InvalidTag).
        """
        raise NotImplementedError("RecordProtection.open")


__all__ = ["RecordError", "RecordProtection", "compute_nonce", "encode_record_header", "GCM_TAG_LEN"]
