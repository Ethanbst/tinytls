"""Génère les clés et certificats de la démo dans keys/.

    python scripts/gen_keys.py

Fichiers produits :
    ca.key, ca.pub          mini-CA de confiance (le client connaît ca.pub en dur)
    server.key, server.cert certificat du vrai serveur, signé par la CA
    mitm.key, mitm.cert     certificat du proxy, signé par une fausse CA (scénario 2)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from tinytls import tinycert  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Clés et certificats de la démo TinyTLS")
    parser.add_argument("--out", default=str(ROOT / "keys"), help="dossier de sortie")
    parser.add_argument("--name", default="tinytls.local", help="nom du serveur")
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    ca = Ed25519PrivateKey.generate()
    tinycert.save_private(out / "ca.key", ca)
    (out / "ca.pub").write_bytes(tinycert.raw_public(ca))

    server = Ed25519PrivateKey.generate()
    tinycert.save_private(out / "server.key", server)
    (out / "server.cert").write_bytes(tinycert.issue(ca, args.name, tinycert.raw_public(server)))

    # Le proxy fabrique un certificat au même nom, mais signé par sa propre CA.
    evil_ca = Ed25519PrivateKey.generate()
    mitm = Ed25519PrivateKey.generate()
    tinycert.save_private(out / "mitm.key", mitm)
    (out / "mitm.cert").write_bytes(tinycert.issue(evil_ca, args.name, tinycert.raw_public(mitm)))

    print(f"Clés écrites dans {out}/ pour le nom {args.name!r} :")
    for f in ("ca.key", "ca.pub", "server.key", "server.cert", "mitm.key", "mitm.cert"):
        print(f"  {f}")


if __name__ == "__main__":
    main()
