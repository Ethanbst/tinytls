import socket
import sys
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "attacks"))

from tinytls import tinycert  # noqa: E402
from tinytls.transport import Transport  # noqa: E402

NAME = "tinytls.local"


class Pki:
    def __init__(self):
        self.ca = Ed25519PrivateKey.generate()
        self.ca_pub = tinycert.raw_public(self.ca)
        self.server_key = Ed25519PrivateKey.generate()
        self.server_cert = tinycert.issue(self.ca, NAME, tinycert.raw_public(self.server_key))
        evil_ca = Ed25519PrivateKey.generate()
        self.mitm_key = Ed25519PrivateKey.generate()
        self.mitm_cert = tinycert.issue(evil_ca, NAME, tinycert.raw_public(self.mitm_key))

    def write(self, folder: Path) -> Path:
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "ca.pub").write_bytes(self.ca_pub)
        tinycert.save_private(folder / "server.key", self.server_key)
        (folder / "server.cert").write_bytes(self.server_cert)
        tinycert.save_private(folder / "mitm.key", self.mitm_key)
        (folder / "mitm.cert").write_bytes(self.mitm_cert)
        return folder


@pytest.fixture
def pki():
    return Pki()


@pytest.fixture
def pair():
    a, b = socket.socketpair()
    ta, tb = Transport(a), Transport(b)
    yield ta, tb
    a.close()
    b.close()


def run_in_thread(fn, *args):
    """Lance fn dans un thread ; renvoie (thread, dict avec 'result' ou 'error')."""
    box = {}

    def target():
        try:
            box["result"] = fn(*args)
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    t = threading.Thread(target=target, daemon=True)
    t.start()
    return t, box
