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

import socket
import threading

from tinytls.auth import cert_to_der, generate_ca, generate_server_cert
from tinytls.client import client_handshake
from tinytls.constants import GCM_TAG_LEN, RECORD_HEADER_LEN
from tinytls.journal import Journal
from tinytls.server import server_handshake


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """xor octet à octet, tronqué à la plus courte des deux chaînes."""
    return bytes(x ^ y for x, y in zip(a, b))


def split_record(raw: bytes) -> tuple[bytes, bytes, bytes]:
    """Découpe un record chiffré brut en (en-tête, chiffré, tag)."""
    header = raw[:RECORD_HEADER_LEN]
    body = raw[RECORD_HEADER_LEN:]
    return header, body[:-GCM_TAG_LEN], body[-GCM_TAG_LEN:]


def recover_plaintext_xor(record1: bytes, record2: bytes) -> bytes:
    """À partir de deux records bruts chiffrés sous le même nonce, renvoie P1 xor P2.

    Les tags GCM sont ignorés : seuls les chiffrés (de même longueur que les
    clairs) se combinent. Le résultat est tronqué au plus court des deux.
    """
    for raw in (record1, record2):
        if len(raw) < RECORD_HEADER_LEN + GCM_TAG_LEN:
            raise ValueError(f"record trop court pour être chiffré : {len(raw)} octets")
    _, c1, _ = split_record(record1)
    _, c2, _ = split_record(record2)
    return xor_bytes(c1, c2)


def recover_with_known_plaintext(record1: bytes, record2: bytes, known_p1: bytes) -> bytes:
    """Si P1 est connu, P2 = (C1 xor C2) xor P1."""
    return xor_bytes(recover_plaintext_xor(record1, record2), known_p1)


def _echo_exchange(freeze_seq: bool, messages: list[bytes]) -> list[bytes]:
    """Lance un serveur d'écho dans un thread, envoie les messages et renvoie
    les records bruts des réponses du serveur (sens S->C), vus par le client."""
    ca_key, ca_cert = generate_ca()
    srv_key, srv_cert = generate_server_cert(ca_key, ca_cert, "localhost")
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def serve_one() -> None:
        sock, _ = listener.accept()
        try:
            conn = server_handshake(sock, srv_key, cert_to_der(srv_cert), freeze_seq=freeze_seq)
            for _ in messages:
                conn.send(conn.recv().upper())
        finally:
            sock.close()
            listener.close()

    t = threading.Thread(target=serve_one, daemon=True)
    t.start()
    journal = Journal("client", verbose=False)
    conn = client_handshake(socket.create_connection(("127.0.0.1", port)), ca_cert,
                            journal=journal, freeze_seq=freeze_seq)
    try:
        for m in messages:
            conn.send(m)
            conn.recv()
    finally:
        conn.close()
    t.join(5)
    return [e.raw for e in journal.entries
            if e.label == "application_data" and e.direction == "S->C"]


def demo() -> None:
    """Démonstration de bout en bout pour la soutenance.

    1. serveur et client avec freeze_seq=True (même nonce pour chaque record) ;
    2. deux messages, records bruts des réponses lus dans le journal du client ;
    3. C1 xor C2 == P1 xor P2, puis P2 retrouvé à partir de P1 ;
    4. même expérience sans le bug : le xor ne révèle plus rien.
    """
    p1, p2 = b"mot de passe: hunter2", b"code carte: 1234 5678"
    # Le serveur d'écho renvoie les messages en majuscules : ce sont ses
    # réponses que l'on observe.
    P1, P2 = p1.upper(), p2.upper()
    expected = xor_bytes(P1, P2)

    for freeze in (True, False):
        print(f"\n=== freeze_seq={freeze} "
              f"({'nonce répété : BUG' if freeze else 'nonce = iv xor seq : correct'}) ===")
        r1, r2 = _echo_exchange(freeze, [p1, p2])
        _, c1, _ = split_record(r1)
        _, c2, _ = split_record(r2)
        got = recover_plaintext_xor(r1, r2)
        print(f"C1          = {c1.hex()}")
        print(f"C2          = {c2.hex()}")
        print(f"C1 xor C2   = {got.hex()}")
        print(f"P1 xor P2   = {expected.hex()}")
        print(f"égaux ?       {got == expected}")
        if got == expected:
            p2_found = recover_with_known_plaintext(r1, r2, P1)
            print(f"P1 connu    = {P1!r}")
            print(f"P2 retrouvé = {p2_found!r}   (sans jamais connaître la clé)")
        else:
            print("Le flux de clé change à chaque record : le xor ne révèle rien.")


if __name__ == "__main__":
    demo()
