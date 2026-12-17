"""Client TinyTLS : handshake complet, puis envoie des messages chiffrés.

    python scripts/client.py                          # 3 messages vers 127.0.0.1:4433
    python scripts/client.py -m "virement 10 € vers Bob"
    python scripts/client.py --skip-cert-verify       # client vulnérable (démo MITM)
    python scripts/client.py --trace - --keylog keylog.txt
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tinytls.handshake import (  # noqa: E402
    HandshakeError,
    PeerAlert,
    recv_application_data,
    run_client,
    send_application_data,
)
from tinytls.record import RecordLayer  # noqa: E402
from tinytls.trace import Trace  # noqa: E402
from tinytls.transport import Transport, TransportError  # noqa: E402

DEFAULT_MESSAGES = ["virement 10 € vers Bob", "solde du compte ?", "au revoir"]


def main() -> int:
    p = argparse.ArgumentParser(description="Client TinyTLS")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=4433)
    p.add_argument("--name", default="tinytls.local", help="nom attendu dans le certificat")
    p.add_argument("--ca", default=str(ROOT / "keys" / "ca.pub"), help="clé publique de la CA")
    p.add_argument("-m", "--message", action="append", help="message à envoyer (répétable)")
    p.add_argument("--skip-cert-verify", action="store_true",
                   help="VULNÉRABLE : n'examine pas la signature CertificateVerify")
    p.add_argument("--skip-ca", action="store_true",
                   help="VULNÉRABLE : n'examine pas le certificat (CA et nom)")
    p.add_argument("--trace", help="fichier de trace annotée, ou - pour le terminal")
    p.add_argument("--keylog", help="fichier SSLKEYLOGFILE")
    p.add_argument("--freeze-seq", action="store_true", help="nonce figé (démo de réutilisation)")
    args = p.parse_args()

    trace = None
    if args.trace or args.keylog:
        out = sys.stdout if args.trace == "-" else (args.trace or open(os.devnull, "w", encoding="utf-8"))
        trace = Trace(out, local="client", peer="serveur", keylog_file=args.keylog)

    ca_pub = Path(args.ca).read_bytes()
    transport = Transport.connect(args.host, args.port)
    record = RecordLayer(transport, trace, freeze_seq=args.freeze_seq)
    if args.skip_cert_verify or args.skip_ca:
        print("[client] ATTENTION : vérifications désactivées, client vulnérable")
    try:
        run_client(record, ca_pub, args.name,
                   skip_cert_verify=args.skip_cert_verify, skip_ca=args.skip_ca)
        if args.skip_cert_verify or args.skip_ca:
            print("[client] handshake terminé, mais le serveur n'est PAS authentifié")
        else:
            print("[client] handshake réussi : serveur authentifié, clés applicatives en place")
        for msg in args.message or DEFAULT_MESSAGES:
            send_application_data(record, msg.encode())
            print(f"[client] envoyé : {msg}")
            reply = recv_application_data(record).decode("utf-8", "replace")
            print(f"[client] réponse : {reply}")
        return 0
    except HandshakeError as exc:
        print(f"[client] ÉCHEC : {exc} → alerte {exc.alert_name} envoyée, connexion fermée")
        return 1
    except PeerAlert as exc:
        print(f"[client] le serveur a envoyé l'alerte {exc.alert_name}")
        return 1
    except TransportError as exc:
        print(f"[client] connexion coupée : {exc}")
        return 1
    finally:
        transport.close()
        if trace:
            trace.close()


if __name__ == "__main__":
    sys.exit(main())
