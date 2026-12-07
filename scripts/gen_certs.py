"""Génère la CA de démo et le certificat serveur dans certs/ (ignoré par git).

    python scripts/gen_certs.py [--out certs] [--name localhost]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tinytls import auth  # noqa: E402


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--out", default="certs")
    p.add_argument("--name", default="localhost")
    args = p.parse_args()

    out = Path(args.out)
    out.mkdir(exist_ok=True)
    ca_key, ca_cert = auth.generate_ca()
    srv_key, srv_cert = auth.generate_server_cert(ca_key, ca_cert, args.name)
    auth.save_key(ca_key, out / "ca.key")
    auth.save_cert(ca_cert, out / "ca.pem")
    auth.save_key(srv_key, out / "server.key")
    auth.save_cert(srv_cert, out / "server.pem")

    # Clé de l'attaquant pour la démo MITM (il n'a PAS la clé du vrai serveur)
    mitm_key, _ = auth.generate_ca("Mallory")
    auth.save_key(mitm_key, out / "mitm.key")
    print(f"certificats écrits dans {out}/ : ca.pem, server.pem, server.key, mitm.key")


if __name__ == "__main__":
    main()
