import os

import pytest

from tinytls import messages as m
from tinytls.constants import CT_APPLICATION_DATA, CT_HANDSHAKE, HT_CLIENT_HELLO, HT_SERVER_HELLO
from tinytls.record import BadRecordMac, RecordLayer


# --- Messages : encoder puis décoder redonne les mêmes octets ---------------

def test_hello_aller_retour():
    rnd, pub = os.urandom(32), os.urandom(32)
    for msg_type, enc in ((HT_CLIENT_HELLO, m.encode_client_hello), (HT_SERVER_HELLO, m.encode_server_hello)):
        raw = enc(rnd, pub)
        hello = m.decode_hello(raw, msg_type)
        assert (hello.random, hello.public_key) == (rnd, pub)
        assert m.encode_hello(msg_type, hello.random, hello.public_key) == raw


def test_certificate_certificateverify_finished_aller_retour():
    cert, sig, vd = os.urandom(110), os.urandom(64), os.urandom(32)
    assert m.encode_certificate(m.decode_certificate(m.encode_certificate(cert))) == m.encode_certificate(cert)
    assert m.decode_certificate_verify(m.encode_certificate_verify(sig))[1] == sig
    assert m.decode_finished(m.encode_finished(vd)) == vd


def test_mauvais_type_refuse():
    with pytest.raises(m.DecodeError):
        m.decode_finished(m.encode_certificate(b"x"))


# --- Couche record -----------------------------------------------------------

class Spy:
    """Trace minimale qui retient les nonces."""

    def __init__(self):
        self.nonces = []

    def record(self, direction, header, body, nonce=None, **kw):
        if direction == "send" and nonce is not None:
            self.nonces.append(nonce)

    def message(self, *a, **kw):
        pass

    def keylog(self, *a, **kw):
        pass


def _keyed(pair, freeze=False):
    t1, t2 = pair
    spy = Spy()
    w, r = RecordLayer(t1, spy, freeze_seq=freeze), RecordLayer(t2)
    key, iv = os.urandom(16), os.urandom(12)
    w.set_write_keys(key, iv)
    r.set_read_keys(key, iv)
    return w, r, spy


def test_chiffrement_aller_retour(pair):
    w, r, _ = _keyed(pair)
    w.send(CT_HANDSHAKE, b"bonjour")
    w.send(CT_APPLICATION_DATA, b"suite")
    assert r.recv() == (CT_HANDSHAKE, b"bonjour")
    assert r.recv() == (CT_APPLICATION_DATA, b"suite")


def test_octet_modifie_fait_echouer_le_tag(pair):
    t1, t2 = pair
    w, r, _ = _keyed(pair)

    class Tamper:
        def send_bytes(self, b):
            b = bytearray(b)
            b[7] ^= 0x01
            t1.send_bytes(bytes(b))

    w.transport = Tamper()
    w.send(CT_APPLICATION_DATA, b"virement 10 euros")
    with pytest.raises(BadRecordMac):
        r.recv()


def test_le_nonce_change_a_chaque_record(pair):
    w, r, spy = _keyed(pair)
    for i in range(3):
        w.send(CT_APPLICATION_DATA, b"x")
    assert len(set(spy.nonces)) == 3


def test_freeze_seq_fige_le_nonce(pair):
    w, r, spy = _keyed(pair, freeze=True)
    for i in range(3):
        w.send(CT_APPLICATION_DATA, b"x")
    assert len(set(spy.nonces)) == 1
