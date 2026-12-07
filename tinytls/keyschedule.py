"""Calendrier de clés TLS 1.3 simplifié et haché de transcription (brique 2).

Schéma suivi (RFC 8446 §7.1, sans PSK) :

                 0
                 |
       0 ---> HKDF-Extract = early_secret
                 |
           Derive-Secret(., "derived", "")
                 |
  ECDHE ---> HKDF-Extract = handshake_secret
                 |
                 +--> Derive-Secret(., "c hs traffic", CH..SH) = client_hs_traffic
                 +--> Derive-Secret(., "s hs traffic", CH..SH) = server_hs_traffic
                 |
           Derive-Secret(., "derived", "")
                 |
       0 ---> HKDF-Extract = master_secret
                 |
                 +--> Derive-Secret(., "c ap traffic", CH..server Finished) = client_ap_traffic
                 +--> Derive-Secret(., "s ap traffic", CH..server Finished) = server_ap_traffic

Puis, pour chaque secret de trafic (§7.3) :
    key = HKDF-Expand-Label(secret, "key", "", 16)
    iv  = HKDF-Expand-Label(secret, "iv",  "", 12)

Ici « 0 » désigne 32 octets nuls et tout est en SHA-256.

Rôle B (keyschedule / Finished).
"""

from __future__ import annotations

from dataclasses import dataclass

import hmac

import hashlib

from .constants import AES_KEY_LEN, GCM_IV_LEN, HASH_LEN

ZEROS = bytes(HASH_LEN)


# ---------------------------------------------------------------------------
# Transcription
# ---------------------------------------------------------------------------

class Transcript:
    """Accumule les messages de handshake et donne leur haché SHA-256.

    On ajoute les messages complets (en-tête de 4 octets inclus) dans l'ordre
    où ils passent sur le fil, côté client comme côté serveur. Si les deux
    côtés n'ont pas exactement les mêmes octets, tout le reste diverge : c'est
    voulu, c'est ce qui lie les clés au handshake.
    """

    def __init__(self) -> None:
        self.messages: list[bytes] = []

    def add(self, message: bytes) -> None:
        self.messages.append(message)

    def digest(self) -> bytes:
        """TODO (rôle B) : SHA-256 de la concaténation des messages ajoutés.

        hashlib.sha256 ou cryptography.hazmat.primitives.hashes conviennent.
        """
        message = b"".join(self.messages)
        return hashlib.sha256(message).digest()


# ---------------------------------------------------------------------------
# HKDF (RFC 5869) et fonctions dérivées de la RFC 8446
# ---------------------------------------------------------------------------

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """HKDF-Extract(salt, IKM) = HMAC-SHA256(salt, IKM).

    TODO (rôle B) : l'écrire avec hmac (module standard) ou
    cryptography.hazmat.primitives.hmac. Ne pas utiliser la classe HKDF toute
    faite de cryptography : le but est de comprendre les deux étapes.
    """
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """HKDF-Expand(PRK, info, L) (RFC 5869 §2.3).

    T(0) = vide ; T(i) = HMAC(PRK, T(i-1) | info | i) ; on concatène et on tronque à L.

    TODO (rôle B).
    """
    precedant = b""
    okm = b""

    for i in range(1, (length + HASH_LEN - 1) // HASH_LEN + 1):
        t = hmac.new(prk, precedant + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        precedant = t

    return okm[:length]


def hkdf_label(label: str, context: bytes, length: int) -> bytes:
    """Construit la structure HkdfLabel (RFC 8446 §7.1) :

        uint16 length | opaque label<7..255> = "tls13 " + label | opaque context<0..255>

    Les champs opaques sont préfixés par leur longueur sur 1 octet.

    TODO (rôle B).
    """
    label_bytes = b"tls13 " + label.encode()
    length_field = length.to_bytes(2, "big")
    label_length_field = len(label_bytes).to_bytes(1, "big")
    context_length_field = len(context).to_bytes(1, "big")

    return b"".join((
        length_field,
        label_length_field,
        label_bytes,
        context_length_field,
        context,
    ))


def hkdf_expand_label(secret: bytes, label: str, context: bytes, length: int) -> bytes:
    """HKDF-Expand-Label(Secret, Label, Context, Length)."""
    return hkdf_expand(secret, hkdf_label(label, context, length), length)


def derive_secret(secret: bytes, label: str, transcript_hash: bytes) -> bytes:
    """Derive-Secret(Secret, Label, Messages) avec le haché DÉJÀ calculé.

    Attention : pour « derived » le contexte est le haché du message vide,
    c'est-à-dire SHA-256(b""), pas b"".

    TODO (rôle B) : hkdf_expand_label(secret, label, transcript_hash, 32).
    """
    return hkdf_expand_label(secret, label, transcript_hash, HASH_LEN)


# ---------------------------------------------------------------------------
# Calendrier complet
# ---------------------------------------------------------------------------

@dataclass
class TrafficKeys:
    """Clé AES-128-GCM et IV statique dérivés d'un secret de trafic."""

    key: bytes
    iv: bytes

    @classmethod
    def from_secret(cls, secret: bytes) -> "TrafficKeys":
        """TODO (rôle B) : key = Expand-Label(secret, "key", "", 16), iv = Expand-Label(secret, "iv", "", 12)."""
        key = hkdf_expand_label(secret, "key", b"", AES_KEY_LEN)
        iv = hkdf_expand_label(secret, "iv", b"", GCM_IV_LEN)
        return cls(key=key, iv=iv)


class KeySchedule:
    """Enchaîne les étapes du calendrier, côté client comme côté serveur.

    Usage :
        ks = KeySchedule()
        ks.derive_handshake_secrets(ecdhe, transcript.digest())   # après ServerHello
        ...
        ks.derive_application_secrets(transcript.digest())         # après Finished serveur
    """

    def __init__(self) -> None:
        self.early_secret: bytes | None = None
        self.handshake_secret: bytes | None = None
        self.master_secret: bytes | None = None
        self.client_hs_traffic: bytes | None = None
        self.server_hs_traffic: bytes | None = None
        self.client_ap_traffic: bytes | None = None
        self.server_ap_traffic: bytes | None = None

    def derive_handshake_secrets(self, ecdhe: bytes, hash_ch_sh: bytes) -> None:
        """Calcule early_secret, handshake_secret et les deux secrets « hs traffic ».

        TODO (rôle B) : suivre le schéma en tête de fichier.
        """
        # Étage 1 : salt = 0 (en haut), IKM = 0 (à gauche, pas de PSK)
        self.early_secret = hkdf_extract(ZEROS, ZEROS)

        # Passage à l'étage suivant : contexte = SHA-256(b""), pas b""
        derived = derive_secret(self.early_secret, "derived", hashlib.sha256(b"").digest())

        # Étage 2 : salt = derived (en haut), IKM = secret ECDHE (à gauche)
        self.handshake_secret = hkdf_extract(derived, ecdhe)

        # Les deux branches, liées à la transcription ClientHello..ServerHello
        self.client_hs_traffic = derive_secret(self.handshake_secret, "c hs traffic", hash_ch_sh)
        self.server_hs_traffic = derive_secret(self.handshake_secret, "s hs traffic", hash_ch_sh)

    def derive_application_secrets(self, hash_ch_sf: bytes) -> None:
        """Calcule master_secret et les deux secrets « ap traffic ».

        hash_ch_sf est le haché de la transcription jusqu'au Finished du SERVEUR.

        TODO (rôle B).
        """
        # Passage à l'étage suivant : même piège, contexte = SHA-256(b"")
        derived = derive_secret(self.handshake_secret, "derived", hashlib.sha256(b"").digest())

        # Étage 3 : salt = derived (en haut), IKM = 0 (à gauche, plus d'ECDHE ici)
        self.master_secret = hkdf_extract(derived, ZEROS)

        # Les deux branches, liées à la transcription ClientHello..Finished serveur
        self.client_ap_traffic = derive_secret(self.master_secret, "c ap traffic", hash_ch_sf)
        self.server_ap_traffic = derive_secret(self.master_secret, "s ap traffic", hash_ch_sf)

    def keylog_lines(self, client_random: bytes) -> list[str]:
        """Lignes au format SSLKEYLOGFILE (extension Wireshark, facultatif).

        TODO (extension) : CLIENT_HANDSHAKE_TRAFFIC_SECRET, SERVER_HANDSHAKE_TRAFFIC_SECRET,
        CLIENT_TRAFFIC_SECRET_0, SERVER_TRAFFIC_SECRET_0, suivis du client random et du
        secret en hexadécimal.
        """
        raise NotImplementedError("KeySchedule.keylog_lines")


__all__ = ["Transcript", "hkdf_extract", "hkdf_expand", "hkdf_label", "hkdf_expand_label",
           "derive_secret", "TrafficKeys", "KeySchedule", "ZEROS", "AES_KEY_LEN", "GCM_IV_LEN"]
