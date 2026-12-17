"""Les deux scénarios du proxy MITM, sur de vraies connexions TCP locales."""

import argparse

import pytest

from conftest import NAME, run_in_thread
from mitm import Mitm
from tinytls import handshake as hs
from tinytls.constants import ALERT_BAD_CERTIFICATE, ALERT_DECRYPT_ERROR
from tinytls.record import RecordLayer
from tinytls.transport import Transport, TransportError


def _real_server(srv, pki, received):
    t = Transport.accept(srv)
    rec = RecordLayer(t)
    try:
        hs.run_server(rec, pki.server_cert, pki.server_key)
        while True:
            data = hs.recv_application_data(rec)
            received.append(data.decode())
            hs.send_application_data(rec, b"recu : " + data)
    except (hs.TLSError, TransportError):
        pass
    finally:
        t.close()


def _setup(tmp_path, pki, mode):
    keys = pki.write(tmp_path / "keys")
    srv = Transport.listen("127.0.0.1", 0)
    proxy = Transport.listen("127.0.0.1", 0)
    args = argparse.Namespace(
        keys=str(keys), replace="10 €=99 €", trace=None, mode=mode,
        server_host="127.0.0.1", server_port=srv.getsockname()[1], server_name=NAME,
    )
    return srv, proxy, Mitm(args)


@pytest.mark.parametrize("mode", ["real-cert", "own-cert"])
def test_client_correct_detecte_l_attaque(tmp_path, pki, mode):
    srv, proxy, mitm = _setup(tmp_path, pki, mode)
    received = []
    run_in_thread(_real_server, srv, pki, received)
    t, box = run_in_thread(lambda: mitm.handle(Transport.accept(proxy)))
    client = Transport.connect("127.0.0.1", proxy.getsockname()[1])
    with pytest.raises(hs.HandshakeError) as err:
        hs.run_client(RecordLayer(client), pki.ca_pub, NAME)
    client.close()
    t.join(5)
    expected = ALERT_DECRYPT_ERROR if mode == "real-cert" else ALERT_BAD_CERTIFICATE
    assert err.value.alert == expected
    assert box["result"] == "detecte"
    assert received == []


@pytest.mark.parametrize("mode, skip", [("real-cert", {"skip_cert_verify": True}),
                                        ("own-cert", {"skip_ca": True})])
def test_client_vulnerable_se_fait_modifier_ses_messages(tmp_path, pki, mode, skip):
    srv, proxy, mitm = _setup(tmp_path, pki, mode)
    received = []
    run_in_thread(_real_server, srv, pki, received)
    t, box = run_in_thread(lambda: mitm.handle(Transport.accept(proxy)))
    client = Transport.connect("127.0.0.1", proxy.getsockname()[1])
    rec = RecordLayer(client)
    hs.run_client(rec, pki.ca_pub, NAME, **skip)
    hs.send_application_data(rec, "virement 10 € vers Bob".encode())
    reply = hs.recv_application_data(rec).decode()
    client.close()
    t.join(5)
    assert received == ["virement 99 € vers Bob"]
    assert reply == "recu : virement 99 € vers Bob"
    assert box["result"] == "relaye"
