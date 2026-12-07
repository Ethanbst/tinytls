"""Tests de bout en bout : client et serveur sur une vraie socket locale."""

import io
import socket

from tinytls.client import client_handshake
from tinytls.journal import Journal


def test_handshake_et_echo(pki, echo_server):
    srv = echo_server()
    out = io.StringIO()
    journal = Journal("client", out=out)
    sock = socket.create_connection(("127.0.0.1", srv.port))
    conn = client_handshake(sock, pki["ca_cert"], journal=journal)
    conn.send(b"bonjour")
    assert conn.recv() == b"BONJOUR"
    conn.send(b"encore")
    assert conn.recv() == b"ENCORE"
    conn.close()
    srv.join()
    labels = [e.label for e in journal.entries]
    assert "ClientHello" in labels and "ServerHello" in labels
    assert "ClientHello" in out.getvalue()


def test_mauvais_nom_de_serveur_refuse(pki, echo_server):
    from tinytls.auth import AuthError
    import pytest

    srv = echo_server()
    sock = socket.create_connection(("127.0.0.1", srv.port))
    with pytest.raises(AuthError):
        client_handshake(sock, pki["ca_cert"], server_name="banque.example")
    sock.close()
    srv.join()
