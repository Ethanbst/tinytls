import io
import re

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from conftest import NAME, run_in_thread
from tinytls import handshake as hs
from tinytls.constants import ALERT_BAD_CERTIFICATE, ALERT_DECRYPT_ERROR, HT_FINISHED
from tinytls.record import RecordLayer
from tinytls.trace import Trace


def _server_echo(record, cert, key, n):
    hs.run_server(record, cert, key)
    for _ in range(n):
        data = hs.recv_application_data(record)
        hs.send_application_data(record, b"recu : " + data)
    return True


def test_session_complete_trois_messages_dans_chaque_sens(pair, pki):
    tc, ts = pair
    rs = RecordLayer(ts)
    t, box = run_in_thread(_server_echo, rs, pki.server_cert, pki.server_key, 3)
    rc = RecordLayer(tc)
    hs.run_client(rc, pki.ca_pub, NAME)
    for i in range(3):
        hs.send_application_data(rc, f"message {i}".encode())
        assert hs.recv_application_data(rc) == f"recu : message {i}".encode()
    t.join(5)
    assert box.get("result") is True


def _expect_client_failure(pair, cert, key, **client_kw):
    tc, ts = pair
    rs = RecordLayer(ts)
    t, box = run_in_thread(hs.run_server, rs, cert, key)
    rc = RecordLayer(tc)
    with pytest.raises(hs.HandshakeError) as err:
        hs.run_client(rc, client_kw.pop("ca"), client_kw.pop("name", NAME), **client_kw)
    t.join(5)
    return err.value, box


def test_signature_fausse_decrypt_error(pair, pki):
    # Le serveur présente le bon certificat mais signe avec une autre clé.
    err, box = _expect_client_failure(pair, pki.server_cert, Ed25519PrivateKey.generate(), ca=pki.ca_pub)
    assert err.alert == ALERT_DECRYPT_ERROR
    assert isinstance(box.get("error"), hs.PeerAlert)
    assert box["error"].alert == ALERT_DECRYPT_ERROR


def test_signature_fausse_acceptee_par_le_client_vulnerable(pair, pki):
    tc, ts = pair
    t, box = run_in_thread(hs.run_server, RecordLayer(ts), pki.server_cert, Ed25519PrivateKey.generate())
    hs.run_client(RecordLayer(tc), pki.ca_pub, NAME, skip_cert_verify=True)
    t.join(5)
    assert "result" in box


def test_certificat_d_une_autre_ca(pair, pki):
    err, _ = _expect_client_failure(pair, pki.mitm_cert, pki.mitm_key, ca=pki.ca_pub)
    assert err.alert == ALERT_BAD_CERTIFICATE


def test_nom_inattendu(pair, pki):
    err, _ = _expect_client_failure(pair, pki.server_cert, pki.server_key, ca=pki.ca_pub, name="autre.local")
    assert err.alert == ALERT_BAD_CERTIFICATE


def test_finished_faux(pair, pki):
    tc, ts = pair
    t, box = run_in_thread(hs.run_server, RecordLayer(ts), pki.server_cert, pki.server_key)

    class FlipFinished(RecordLayer):
        """Modifie le Finished du serveur après déchiffrement."""

        def recv(self):
            ctype, data = super().recv()
            if data[:1] == bytes([HT_FINISHED]):
                data = data[:4] + bytes([data[4] ^ 1]) + data[5:]
            return ctype, data

    with pytest.raises(hs.HandshakeError) as err:
        hs.run_client(FlipFinished(tc), pki.ca_pub, NAME)
    t.join(5)
    assert err.value.alert == ALERT_DECRYPT_ERROR


def test_trace_et_keylog(pair, pki):
    tc, ts = pair
    out, keylog = io.StringIO(), io.StringIO()
    t, box = run_in_thread(_server_echo, RecordLayer(ts), pki.server_cert, pki.server_key, 1)
    rc = RecordLayer(tc, Trace(out, keylog_file=keylog))
    hs.run_client(rc, pki.ca_pub, NAME)
    hs.send_application_data(rc, "virement 10 €".encode())
    hs.recv_application_data(rc)
    t.join(5)
    text = out.getvalue()
    for name in ("ClientHello", "ServerHello", "Certificate", "CertificateVerify", "Finished", "ApplicationData"):
        assert f"] {name} ·" in text
    for champ in ("cipher_suite", "public_key", "tinycert.name", "signature", "verify_data", "nonce", "tag GCM"):
        assert champ in text
    lines = keylog.getvalue().splitlines()
    labels = [line.split()[0] for line in lines]
    assert labels == [
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
        "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        "CLIENT_TRAFFIC_SECRET_0",
        "SERVER_TRAFFIC_SECRET_0",
    ]
    assert all(re.fullmatch(r"[A-Z_0-9]+ [0-9a-f]{64} [0-9a-f]{64}", line) for line in lines)
