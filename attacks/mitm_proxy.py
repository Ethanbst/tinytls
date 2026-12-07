"""Attaque 1 : mandataire homme du milieu (MITM).

Scénario :

    client  <--- handshake n°1 --->  MITM  <--- handshake n°2 --->  vrai serveur

1. Le MITM se connecte au vrai serveur comme un client normal
   (client_handshake) et récupère au passage son certificat.
2. Il accepte le client et joue le serveur (server_handshake) en présentant le
   VRAI certificat du serveur, mais en signant le CertificateVerify avec SA
   propre clé (il n'a pas la clé privée du serveur).
3. Il relaie les données applicatives entre les deux connexions, en les lisant
   et en les modifiant au passage (fonction tamper).

Résultat attendu :
    - client naïf (--naif, ne vérifie pas CertificateVerify) : le handshake
      réussit, le MITM lit et modifie tout ;
    - client correct : verify_certificate_verify lève AuthError, le handshake
      échoue.

Question pour les diapos : pourquoi le MITM ne peut-il pas simplement
transmettre le CertificateVerify du vrai serveur ? (indice : que signe-t-il ?)

Lancement (une fois le socle terminé) :
    python -m tinytls.server --port 4433
    python -m attacks.mitm_proxy --listen 4444 --target 4433
    python -m tinytls.client --port 4444 --naif "virement de 10 euros"
    python -m tinytls.client --port 4444          # doit échouer
"""

from __future__ import annotations

import argparse
import socket
import threading
from typing import Callable

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tinytls import auth
from tinytls.client import client_handshake
from tinytls.constants import DEFAULT_HOST
from tinytls.journal import Journal
from tinytls.server import server_handshake

Tamper = Callable[[str, bytes], bytes]


def default_tamper(direction: str, data: bytes) -> bytes:
    """Exemple de modification : remplace « 10 » par « 9999 » dans le sens client→serveur."""
    if direction == "C->S":
        return data.replace(b"10", b"9999")
    return data


def handle_client(client_sock: socket.socket, target: tuple[str, int],
                  ca_cert: x509.Certificate, mitm_key: Ed25519PrivateKey,
                  tamper: Tamper = default_tamper, journal: Journal | None = None) -> None:
    """Traite UNE victime.

      1. ouvrir une socket vers target et appeler client_handshake (avec ca_cert) ;
         récupérer le certificat du vrai serveur (conn.server_cert) ;
      2. appeler server_handshake(client_sock, mitm_key, cert_der_du_vrai_serveur) ;
         si le client est correct, une exception remonte ici : la journaliser ;
      3. relayer en boucle : data = victime.recv() -> journaliser le clair ->
         tamper("C->S", data) -> serveur.send(...), puis la réponse en sens inverse.
    """
    journal = journal or Journal("mitm", verbose=False)

    # 1. Côté serveur : le MITM est un client honnête, il obtient le vrai certificat.
    server = client_handshake(socket.create_connection(target), ca_cert, journal=journal)
    try:
        real_cert_der = auth.cert_to_der(server.server_cert)  # type: ignore[attr-defined]
        journal.note("MITM : handshake avec le vrai serveur réussi, certificat récupéré")

        # 2. Côté victime : le MITM joue le serveur avec le VRAI certificat mais
        #    SA clé. Il ne peut pas réutiliser le CertificateVerify du vrai
        #    serveur : celui-ci signe une autre transcription (autres aléas,
        #    autres partages X25519).
        try:
            victim = server_handshake(client_sock, mitm_key, real_cert_der, journal)
        except NotImplementedError:
            raise
        except Exception as exc:
            journal.note(f"MITM : handshake refusé par la victime "
                         f"({type(exc).__name__}: {exc})")
            return
        journal.note("MITM : victime acceptée, la clé de session est connue du MITM")

        # 3. Relais : le MITM déchiffre, lit, modifie et rechiffre chaque message.
        while True:
            try:
                data = victim.recv()
            except NotImplementedError:
                raise
            except Exception:
                journal.note("MITM : la victime a fermé la connexion")
                return
            journal.note(f"MITM lit C->S : {data!r}")
            forged = tamper("C->S", data)
            if forged != data:
                journal.note(f"MITM modifie C->S : {forged!r}")
            server.send(forged)

            reply = server.recv()
            journal.note(f"MITM lit S->C : {reply!r}")
            victim.send(tamper("S->C", reply))
    finally:
        server.close()


def run_proxy(listen_port: int, target: tuple[str, int], ca_cert: x509.Certificate,
              mitm_key: Ed25519PrivateKey, host: str = DEFAULT_HOST,
              tamper: Tamper = default_tamper, once: bool = False) -> None:
    """Accepte les victimes et lance handle_client pour chacune (fourni)."""
    with socket.create_server((host, listen_port)) as srv:
        print(f"[mitm] en écoute sur {host}:{listen_port}, relaie vers {target[0]}:{target[1]}")
        while True:
            sock, _ = srv.accept()
            t = threading.Thread(target=handle_client,
                                 args=(sock, target, ca_cert, mitm_key, tamper,
                                       Journal("mitm")), daemon=True)
            t.start()
            if once:
                t.join()
                return


def main() -> None:
    p = argparse.ArgumentParser(description="Proxy homme du milieu TinyTLS")
    p.add_argument("--host", default=DEFAULT_HOST)
    p.add_argument("--listen", type=int, default=4444)
    p.add_argument("--target", type=int, default=4433)
    p.add_argument("--ca", default="certs/ca.pem")
    p.add_argument("--key", default="certs/mitm.key")
    args = p.parse_args()
    run_proxy(args.listen, (args.host, args.target), auth.load_cert(args.ca),
              auth.load_key(args.key), args.host)


if __name__ == "__main__":
    main()
