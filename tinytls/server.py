"""Serveur TinyTLS : handshake côté serveur puis serveur d'écho.

Déroulé (une flèche = un record) :

    Client                                         Serveur
    ClientHello (aléa, partage X25519)   ------>
                                         <------   ServerHello (aléa, partage X25519)
                       [clés de handshake dérivées des deux côtés]
                                         <------   {Certificate}
                                         <------   {CertificateVerify}
                                         <------   {Finished}
                       [clés applicatives dérivées des deux côtés]
    {Finished}                           ------>
    [données applicatives]               <----->   [données applicatives]

{...} = chiffré avec les clés de handshake, [...] = clés applicatives.

Lancement :
    python scripts/gen_certs.py
    python -m tinytls.server --port 4433

Le serveur accepte les deux modes sans option : X25519 seul, ou l'échange hybride
X25519 + ML-KEM-768 si le client est lancé avec --hybride (extension).
"""

from __future__ import annotations

import argparse
import os
import socket

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import auth, finished, messages
from .connection import TlsConnection
from .constants import DEFAULT_HOST, DEFAULT_PORT, RANDOM_LEN
from .journal import Journal
from .keyschedule import KeySchedule, TrafficKeys, Transcript
from .record import RecordProtection


def server_handshake(sock: socket.socket, server_key: Ed25519PrivateKey,
                     cert_der: bytes, journal: Journal | None = None,
                     freeze_seq: bool = False) -> TlsConnection:
    """Mène le handshake côté serveur sur une socket déjà acceptée.

    cert_der et server_key sont séparés exprès : l'homme du milieu réutilise
    cette fonction avec le certificat du VRAI serveur et sa PROPRE clé.
    """
    conn = TlsConnection(sock, "server", journal)
    transcript = Transcript()
    ks = KeySchedule()

    # 1. ClientHello
    ch_raw = conn.recv_handshake()
    ch = messages.parse_client_hello(ch_raw)
    transcript.add(ch_raw)

    # 2. ServerHello. Le serveur suit le mode du client, reconnu à la taille de
    #    son key_share : X25519 seul (32 octets) ou hybride X25519 + ML-KEM-768
    #    (1216 octets, extension). En hybride, le key_share du serveur contient
    #    le chiffré ML-KEM : le secret est donc calculé avant l'envoi.
    pub, ecdhe = messages.server_key_exchange(ch.key_share)
    sh_raw = messages.build_server_hello(os.urandom(RANDOM_LEN), pub)
    conn.send_handshake(sh_raw)
    transcript.add(sh_raw)
    if messages.is_hybrid_share(ch.key_share):
        conn.journal.note("échange hybride X25519 + ML-KEM-768 : secret de 64 octets")

    # 3. Clés de handshake
    ks.derive_handshake_secrets(ecdhe, transcript.digest())
    s_hs = TrafficKeys.from_secret(ks.server_hs_traffic)
    c_hs = TrafficKeys.from_secret(ks.client_hs_traffic)
    conn.install_keys(RecordProtection(s_hs.key, s_hs.iv),
                      RecordProtection(c_hs.key, c_hs.iv), "de handshake")

    # 4. Certificate
    cert_raw = messages.build_certificate(cert_der)
    conn.send_handshake(cert_raw)
    transcript.add(cert_raw)

    # 5. CertificateVerify : signature du haché CH..Certificate
    sig = auth.sign_certificate_verify(server_key, transcript.digest())
    cv_raw = messages.build_certificate_verify(sig)
    conn.send_handshake(cv_raw)
    transcript.add(cv_raw)

    # 6. Finished serveur : HMAC sur le haché CH..CertificateVerify
    sf_raw = messages.build_finished(
        finished.compute_verify_data(ks.server_hs_traffic, transcript.digest()))
    conn.send_handshake(sf_raw)
    transcript.add(sf_raw)

    # 7. Secrets applicatifs (haché CH..Finished serveur)
    ks.derive_application_secrets(transcript.digest())

    # 8. Finished client
    cf_raw = conn.recv_handshake()
    finished.check_verify_data(ks.client_hs_traffic, transcript.digest(),
                               messages.parse_finished(cf_raw))
    transcript.add(cf_raw)

    # 9. Bascule sur les clés applicatives
    s_ap = TrafficKeys.from_secret(ks.server_ap_traffic)
    c_ap = TrafficKeys.from_secret(ks.client_ap_traffic)
    # freeze_seq : bug volontaire pour l'attaque « nonce réutilisé ». Il touche
    # les deux sens, comme le ferait un vrai bug d'implémentation ; le pair doit
    # avoir le même bug pour continuer à déchiffrer.
    conn.install_keys(RecordProtection(s_ap.key, s_ap.iv, freeze_seq=freeze_seq),
                      RecordProtection(c_ap.key, c_ap.iv, freeze_seq=freeze_seq),
                      "applicatives")
    conn.key_schedule = ks  # type: ignore[attr-defined]  # utile pour SSLKEYLOGFILE
    return conn


def serve(host: str, port: int, server_key: Ed25519PrivateKey, cert: x509.Certificate,
          verbose: bool = True, once: bool = False, freeze_seq: bool = False) -> None:
    """Boucle d'écho : renvoie chaque message reçu, en majuscules."""
    cert_der = auth.cert_to_der(cert)
    with socket.create_server((host, port)) as srv:
        print(f"[server] en écoute sur {host}:{port}")
        while True:
            sock, addr = srv.accept()
            journal = Journal("server", verbose=verbose)
            journal.note(f"connexion de {addr[0]}:{addr[1]}")
            try:
                conn = server_handshake(sock, server_key, cert_der, journal, freeze_seq)
                while True:
                    data = conn.recv()
                    conn.send(data.upper())
            except Exception as exc:  # démo : on journalise et on passe au client suivant
                journal.note(f"connexion terminée : {type(exc).__name__}: {exc}")
            finally:
                sock.close()
            if once:
                return


def main() -> None:
    p = argparse.ArgumentParser(description="Serveur d'écho TinyTLS")
    p.add_argument("--host", default=DEFAULT_HOST)
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--key", default="certs/server.key")
    p.add_argument("--cert", default="certs/server.pem")
    p.add_argument("--quiet", action="store_true", help="ne pas afficher le journal")
    p.add_argument("--freeze-seq", action="store_true",
                   help="DÉMO D'ATTAQUE : bloque le compteur de séquence (nonce GCM répété)")
    args = p.parse_args()
    serve(args.host, args.port, auth.load_key(args.key), auth.load_cert(args.cert),
          verbose=not args.quiet, freeze_seq=args.freeze_seq)


if __name__ == "__main__":
    main()
