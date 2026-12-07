"""Fixtures communes.

Un test qui tombe sur une fonction encore marquée TODO (NotImplementedError)
est SAUTÉ plutôt qu'échoué : `pytest -rs` donne la liste de ce qui reste à
écrire. Une fois la fonction écrite, le test s'exécute vraiment.
"""

from __future__ import annotations

import socket
import threading

import pytest

from tinytls import auth


# Erreurs levées dans les threads de fond (serveur, MITM) pendant le test courant
BACKGROUND_ERRORS: list[BaseException] = []


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item):
    BACKGROUND_ERRORS.clear()
    try:
        return (yield)
    except NotImplementedError as exc:
        pytest.skip(f"TODO pas encore écrit : {exc}")
    except Exception:
        # Le client a échoué parce que le serveur (ou le MITM) est tombé sur un TODO
        for err in BACKGROUND_ERRORS:
            if isinstance(err, NotImplementedError):
                pytest.skip(f"TODO pas encore écrit (côté serveur) : {err}")
        raise


@pytest.fixture(scope="session")
def pki():
    """CA de test, clé et certificat serveur, clé d'un attaquant."""
    ca_key, ca_cert = auth.generate_ca()
    srv_key, srv_cert = auth.generate_server_cert(ca_key, ca_cert, "localhost")
    mitm_key, _ = auth.generate_ca("Mallory")
    return {"ca_key": ca_key, "ca_cert": ca_cert, "server_key": srv_key,
            "server_cert": srv_cert, "mitm_key": mitm_key}


class ServerThread:
    """Serveur d'écho TinyTLS dans un thread, pour une seule connexion."""

    def __init__(self, handler):
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.error: BaseException | None = None
        self.handler = handler
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        sock, _ = self.listener.accept()
        try:
            self.handler(sock)
        except BaseException as exc:  # remonté au test via .error
            self.error = exc
            BACKGROUND_ERRORS.append(exc)
        finally:
            sock.close()
            self.listener.close()

    def join(self, timeout: float = 5.0):
        self.thread.join(timeout)


@pytest.fixture
def echo_server(pki):
    """Fabrique : echo_server(freeze_seq=False) -> ServerThread prêt à accepter."""
    from tinytls.server import server_handshake

    def make(freeze_seq: bool = False):
        def handler(sock):
            conn = server_handshake(sock, pki["server_key"],
                                    auth.cert_to_der(pki["server_cert"]),
                                    freeze_seq=freeze_seq)
            try:
                while True:
                    conn.send(conn.recv().upper())
            except NotImplementedError:
                raise
            except Exception:
                pass  # fin de connexion
        return ServerThread(handler)

    return make
