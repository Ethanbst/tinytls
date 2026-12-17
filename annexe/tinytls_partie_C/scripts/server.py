"""Serveur TinyTLS : handshake complet, puis répond « reçu : … » à chaque message.

    python scripts/server.py                      # écoute sur 127.0.0.1:4433
    python scripts/server.py --port 4434          # derrière le proxy MITM
    python scripts/server.py --trace -            # trace annotée dans le terminal
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tinytls import tinycert  # noqa: E402
from tinytls.handshake import (  # noqa: E402
    TLSError,
    recv_application_data,
    run_server,
    send_application_data,
)
from tinytls.record import RecordLayer  # noqa: E402
from tinytls.trace import Trace  # noqa: E402
from tinytls.transport import Transport, TransportError  # noqa: E402


def serve_one(transport: Transport, args, cert: bytes, key) -> None:
    trace = None
    if args.trace or args.keylog:
        out = sys.stdout if args.trace == "-" else (args.trace or open(os.devnull, "w", encoding="utf-8"))
        trace = Trace(out, local="serveur", peer="client", keylog_file=args.keylog)
    record = RecordLayer(transport, trace, freeze_seq=args.freeze_seq)
    try:
        run_server(record, cert, key)
        print("[serveur] handshake terminé, clés applicatives en place")
        while True:
            data = recv_application_data(record)
            text = data.decode("utf-8", "replace")
            print(f"[serveur] reçu : {text}")
            send_application_data(record, f"reçu : {text}".encode())
    except TLSError as exc:
        print(f"[serveur] connexion fermée : {exc} (alerte {exc.alert_name})")
    except TransportError:
        print("[serveur] le client a fermé la connexion")
    finally:
        transport.close()
        if trace:
            trace.close()


def main() -> None:
    p = argparse.ArgumentParser(description="Serveur TinyTLS")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=4433)
    p.add_argument("--keys", default=str(ROOT / "keys"), help="dossier des clés")
    p.add_argument("--trace", help="fichier de trace annotée, ou - pour le terminal")
    p.add_argument("--keylog", help="fichier SSLKEYLOGFILE")
    p.add_argument("--freeze-seq", action="store_true", help="nonce figé (démo de réutilisation)")
    p.add_argument("--once", action="store_true", help="servir une seule connexion")
    args = p.parse_args()

    keys = Path(args.keys)
    cert = (keys / "server.cert").read_bytes()
    key = tinycert.load_private(keys / "server.key")

    srv = Transport.listen(args.host, args.port)
    print(f"[serveur] en écoute sur {args.host}:{args.port}")
    try:
        while True:
            transport = Transport.accept(srv)
            print("[serveur] nouvelle connexion")
            serve_one(transport, args, cert, key)
            if args.once:
                break
    except KeyboardInterrupt:
        print("\n[serveur] arrêt")
    finally:
        srv.close()


if __name__ == "__main__":
    main()
