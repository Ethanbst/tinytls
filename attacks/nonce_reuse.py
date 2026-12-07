"""Attaque 2 : nonce AES-GCM réutilisé.

AES-GCM chiffre en mode compteur : C = P xor KS(clé, nonce). Si deux records
sont chiffrés avec la même clé ET le même nonce, le flux KS est identique, donc

    C1 xor C2 = P1 xor P2

Un observateur passif obtient le xor des clairs sans connaître la clé ; avec
un clair connu (ex. un en-tête HTTP), il retrouve l'autre. (Bonus : la
réutilisation de nonce permet aussi de retrouver la clé d'authentification H
de GHASH et de forger des tags.)

Dans TinyTLS on provoque le bug avec RecordProtection(freeze_seq=True), ou en
lançant client ET serveur avec --freeze-seq (les deux doivent avoir le bug,
sinon le pair honnête rejette le 2e record : tag invalide).

Lancement (une fois le socle terminé) :
    python -m attacks.nonce_reuse
"""

from __future__ import annotations

from tinytls.constants import GCM_TAG_LEN, RECORD_HEADER_LEN


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """xor octet à octet, tronqué à la plus courte des deux chaînes. TODO (rôle C)."""
    raise NotImplementedError("xor_bytes")


def split_record(raw: bytes) -> tuple[bytes, bytes, bytes]:
    """Découpe un record chiffré brut en (en-tête, chiffré, tag)."""
    header = raw[:RECORD_HEADER_LEN]
    body = raw[RECORD_HEADER_LEN:]
    return header, body[:-GCM_TAG_LEN], body[-GCM_TAG_LEN:]


def recover_plaintext_xor(record1: bytes, record2: bytes) -> bytes:
    """À partir de deux records bruts chiffrés sous le même nonce, renvoie P1 xor P2.

    TODO (rôle C) : découper les records (split_record) puis xor des chiffrés.
    """
    raise NotImplementedError("recover_plaintext_xor")


def recover_with_known_plaintext(record1: bytes, record2: bytes, known_p1: bytes) -> bytes:
    """Si P1 est connu, P2 = (C1 xor C2) xor P1. TODO (rôle C)."""
    raise NotImplementedError("recover_with_known_plaintext")


def demo() -> None:
    """Démonstration de bout en bout pour la soutenance.

    TODO (rôle C) :
      1. lancer un serveur TinyTLS avec freeze_seq=True dans un thread ;
      2. connecter un client (lui aussi freeze_seq=True), envoyer deux messages, récupérer les records bruts
         de la réponse dans le journal du client (entrées « application_data ») ;
      3. afficher C1 xor C2 et P1 xor P2 et montrer qu'ils sont égaux ;
      4. refaire l'expérience sans freeze_seq et montrer que ce n'est plus le cas.
    """
    raise NotImplementedError("demo")


if __name__ == "__main__":
    demo()
