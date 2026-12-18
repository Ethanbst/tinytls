"""Client TinyTLS.

Voir server.py pour le schéma du handshake.

Le paramètre naive=True reproduit un client défaillant qui ne vérifie pas le
CertificateVerify : il accepte n'importe quelle signature. C'est la cible de
l'attaque de l'homme du milieu (attacks/mitm_proxy.py).

Lancement :
    python -m tinytls.client --port 4433            # client correct
    python -m tinytls.client --port 4433 --naif     # client vulnérable
    python -m tinytls.client --port 4433 --hybride  # échange X25519 + ML-KEM-768 (extension)
"""

from __future__ import annotations

import argparse
import os
import socket
import sys

from cryptography import x509

from . import auth, finished, messages
from .connection import ProtocolError, TlsConnection, TransportError
from .constants import DEFAULT_HOST, DEFAULT_PORT, RANDOM_LEN
from .journal import Journal
from .keyschedule import KeySchedule, TrafficKeys, Transcript
from .record import RecordError, RecordProtection

# Le client refuse ce que le serveur a envoyé : il le prévient par une alerte.
REFUSALS = (auth.AuthError, finished.FinishedError, messages.DecodeError, RecordError)


def client_handshake(sock: socket.socket, ca_cert: x509.Certificate,
                     server_name: str = "localhost", naive: bool = False,
                     journal: Journal | None = None, freeze_seq: bool = False,
                     hybrid: bool = False) -> TlsConnection:
    """Mène le handshake côté client sur une socket connectée.

    freeze_seq : voir server.server_handshake (démo de l'attaque sur le nonce).
    hybrid : échange X25519 + ML-KEM-768 au lieu de X25519 seul (extension).
    En cas de refus, envoie une alerte au serveur puis relève l'exception.
    """
    conn = TlsConnection(sock, "client", journal)
    try:
        _run_handshake(conn, ca_cert, server_name, naive, freeze_seq, hybrid)
    except REFUSALS:
        conn.send_alert()
        raise
    return conn


def _run_handshake(conn: TlsConnection, ca_cert: x509.Certificate, server_name: str,
                   naive: bool, freeze_seq: bool, hybrid: bool) -> None:
    """Déroulé du handshake ; installe les clés applicatives dans conn."""
    transcript = Transcript()
    ks = KeySchedule()

    # 1. ClientHello (key_share X25519, ou ML-KEM-768 | X25519 en mode hybride)
    priv, pub = messages.client_key_share(hybrid)
    client_random = os.urandom(RANDOM_LEN)
    ch_raw = messages.build_client_hello(client_random, pub)
    conn.send_handshake(ch_raw)
    transcript.add(ch_raw)

    # 2. ServerHello
    sh_raw = conn.recv_handshake()
    sh = messages.parse_server_hello(sh_raw)
    transcript.add(sh_raw)

    # 3. Secret ECDHE (64 octets en mode hybride) et clés de handshake
    ecdhe = messages.client_shared_secret(priv, sh.key_share)
    if hybrid:
        conn.journal.note("échange hybride X25519 + ML-KEM-768 : secret de 64 octets")
    ks.derive_handshake_secrets(ecdhe, transcript.digest())
    c_hs = TrafficKeys.from_secret(ks.client_hs_traffic)
    s_hs = TrafficKeys.from_secret(ks.server_hs_traffic)
    conn.install_keys(RecordProtection(c_hs.key, c_hs.iv),
                      RecordProtection(s_hs.key, s_hs.iv), "de handshake")

    # 4. Certificate : chaîne vers la CA et nom attendu
    cert_raw = conn.recv_handshake()
    cert = auth.verify_server_certificate(messages.parse_certificate(cert_raw),
                                          ca_cert, server_name)
    transcript.add(cert_raw)

    # 5. CertificateVerify : la signature prouve que le serveur possède la clé
    #    privée du certificat ET qu'il a vu ce handshake-ci.
    cv_raw = conn.recv_handshake()
    signature = messages.parse_certificate_verify(cv_raw)
    if naive:
        conn.journal.note("CLIENT NAÏF : CertificateVerify NON vérifié")
    else:
        auth.verify_certificate_verify(cert, signature, transcript.digest())
    transcript.add(cv_raw)

    # 6. Finished serveur
    sf_raw = conn.recv_handshake()
    finished.check_verify_data(ks.server_hs_traffic, transcript.digest(),
                               messages.parse_finished(sf_raw))
    transcript.add(sf_raw)

    # 7. Secrets applicatifs
    ks.derive_application_secrets(transcript.digest())

    # 8. Finished client (encore sous les clés de handshake)
    cf_raw = messages.build_finished(
        finished.compute_verify_data(ks.client_hs_traffic, transcript.digest()))
    conn.send_handshake(cf_raw)
    transcript.add(cf_raw)

    # 9. Bascule sur les clés applicatives
    c_ap = TrafficKeys.from_secret(ks.client_ap_traffic)
    s_ap = TrafficKeys.from_secret(ks.server_ap_traffic)
    conn.install_keys(RecordProtection(c_ap.key, c_ap.iv, freeze_seq=freeze_seq),
                      RecordProtection(s_ap.key, s_ap.iv, freeze_seq=freeze_seq),
                      "applicatives")
    conn.key_schedule = ks  # type: ignore[attr-defined]
    conn.server_cert = cert  # type: ignore[attr-defined]  # réutilisé par le MITM
    conn.client_random = client_random  # type: ignore[attr-defined]


def connect(host: str, port: int, ca_cert: x509.Certificate, server_name: str = "localhost",
            naive: bool = False, journal: Journal | None = None,
            freeze_seq: bool = False, hybrid: bool = False) -> TlsConnection:
    sock = socket.create_connection((host, port))
    try:
        return client_handshake(sock, ca_cert, server_name, naive, journal, freeze_seq, hybrid)
    except Exception:
        sock.close()
        raise


def main() -> None:
    p = argparse.ArgumentParser(description="Client TinyTLS")
    p.add_argument("--host", default=DEFAULT_HOST)
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--ca", default="certs/ca.pem")
    p.add_argument("--name", default="localhost", help="nom attendu dans le certificat")
    p.add_argument("--naif", action="store_true", help="ne pas vérifier CertificateVerify")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--freeze-seq", action="store_true",
                   help="DÉMO D'ATTAQUE : à utiliser avec un serveur lancé en --freeze-seq")
    p.add_argument("--hybride", action="store_true",
                   help="EXTENSION : échange hybride X25519 + ML-KEM-768 (post-quantique)")
    p.add_argument("messages", nargs="*", default=["bonjour TinyTLS"])
    args = p.parse_args()

    if args.naif:
        print("[client] ATTENTION : client naïf, CertificateVerify non vérifié")
    try:
        conn = connect(args.host, args.port, auth.load_cert(args.ca), args.name, args.naif,
                       Journal("client", verbose=not args.quiet), args.freeze_seq, args.hybride)
    except (*REFUSALS, ProtocolError, TransportError) as exc:
        print(f"[client] ÉCHEC DU HANDSHAKE : {exc}. Connexion fermée, rien n'a été envoyé.")
        sys.exit(1)
    try:
        for m in args.messages:
            conn.send(m.encode())
            print(f"[client] réponse : {conn.recv().decode(errors='replace')}")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
