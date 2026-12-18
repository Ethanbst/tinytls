"""Les deux attaques demandées par le sujet."""

import socket
import threading

import pytest

from attacks import mitm_proxy, nonce_reuse
from tinytls import auth
from tinytls.client import client_handshake
from tinytls.journal import Journal

from .conftest import BACKGROUND_ERRORS


# --- Nonce GCM réutilisé ---------------------------------------------------

def test_xor_bytes():
    assert nonce_reuse.xor_bytes(b"\x0f\xf0", b"\xff\xff\x00") == b"\xf0\x0f"


def _records_from(journal):
    return [e.raw for e in journal.entries if e.label == "application_data" and e.direction == "S->C"]


def test_nonce_repete_revele_xor_des_clairs(pki, echo_server):
    srv = echo_server(freeze_seq=True)
    journal = Journal("client", verbose=False)
    conn = client_handshake(socket.create_connection(("127.0.0.1", srv.port)),
                            pki["ca_cert"], journal=journal, freeze_seq=True)
    p1, p2 = b"mot de passe: hunter2", b"code carte: 1234 5678"
    conn.send(p1)
    conn.recv()
    conn.send(p2)
    conn.recv()
    conn.close()
    srv.join()
    r1, r2 = _records_from(journal)
    assert nonce_reuse.recover_plaintext_xor(r1, r2) == nonce_reuse.xor_bytes(p1.upper(), p2.upper())
    assert nonce_reuse.recover_with_known_plaintext(r1, r2, p1.upper()) == p2.upper()


def test_sans_bug_le_xor_ne_revele_rien(pki, echo_server):
    srv = echo_server(freeze_seq=False)
    journal = Journal("client", verbose=False)
    conn = client_handshake(socket.create_connection(("127.0.0.1", srv.port)),
                            pki["ca_cert"], journal=journal)
    for p in (b"aaaaaaaa", b"bbbbbbbb"):
        conn.send(p)
        conn.recv()
    conn.close()
    srv.join()
    r1, r2 = _records_from(journal)
    assert nonce_reuse.recover_plaintext_xor(r1, r2) != nonce_reuse.xor_bytes(b"AAAAAAAA", b"BBBBBBBB")


# --- Homme du milieu --------------------------------------------------------

def _start_mitm(pki, target_port, seen):
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def tamper(direction, data):
        seen.append((direction, data))
        return mitm_proxy.default_tamper(direction, data)

    def run():
        sock, _ = listener.accept()
        try:
            mitm_proxy.handle_client(sock, ("127.0.0.1", target_port), pki["ca_cert"],
                                     pki["mitm_key"], tamper, Journal("mitm", verbose=False))
        except Exception as exc:
            BACKGROUND_ERRORS.append(exc)
        finally:
            sock.close()
            listener.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return port, t


def test_mitm_contre_client_naif(pki, echo_server):
    srv = echo_server()
    seen = []
    port, t = _start_mitm(pki, srv.port, seen)
    conn = client_handshake(socket.create_connection(("127.0.0.1", port)),
                            pki["ca_cert"], naive=True)
    conn.send(b"virement de 10 euros")
    assert conn.recv() == b"VIREMENT DE 9999 EUROS"   # modifié au passage
    conn.close()
    t.join(5)
    assert ("C->S", b"virement de 10 euros") in seen   # lu en clair


def test_mitm_contre_client_correct(pki, echo_server):
    srv = echo_server()
    port, t = _start_mitm(pki, srv.port, [])
    sock = socket.create_connection(("127.0.0.1", port))
    with pytest.raises(auth.AuthError):
        client_handshake(sock, pki["ca_cert"], naive=False)
    sock.close()
    t.join(5)


def test_client_correct_affiche_un_refus_propre(pki, echo_server, tmp_path, monkeypatch, capsys):
    from cryptography.hazmat.primitives.serialization import Encoding

    from tinytls import client

    ca = tmp_path / "ca.pem"
    ca.write_bytes(pki["ca_cert"].public_bytes(Encoding.PEM))
    srv = echo_server()
    port, t = _start_mitm(pki, srv.port, [])
    monkeypatch.setattr("sys.argv", ["client", "--port", str(port), "--ca", str(ca), "--quiet"])
    with pytest.raises(SystemExit) as exc:
        client.main()
    t.join(5)
    assert exc.value.code == 1
    assert "ÉCHEC DU HANDSHAKE : CertificateVerify invalide" in capsys.readouterr().out
