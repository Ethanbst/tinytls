import pytest

from tinytls import messages as m
from tinytls.constants import HS_CLIENT_HELLO


def test_encadrement_handshake():
    raw = m.encode_handshake(HS_CLIENT_HELLO, b"abc")
    assert raw == b"\x01\x00\x00\x03abc"
    assert m.decode_handshake(raw) == (HS_CLIENT_HELLO, b"abc")
    with pytest.raises(m.DecodeError):
        m.decode_handshake(b"\x01\x00\x00\x05abc")


def test_x25519_meme_secret_des_deux_cotes():
    a_priv, a_pub = m.generate_key_share()
    b_priv, b_pub = m.generate_key_share()
    assert len(a_pub) == len(b_pub) == 32
    s1 = m.compute_shared_secret(a_priv, b_pub)
    s2 = m.compute_shared_secret(b_priv, a_pub)
    assert s1 == s2 and len(s1) == 32


def test_x25519_refuse_partage_de_mauvaise_taille():
    priv, _ = m.generate_key_share()
    with pytest.raises(Exception):
        m.compute_shared_secret(priv, b"\x00" * 31)


def test_hello_aller_retour():
    rnd, ks = bytes(range(32)), bytes(range(32, 64))
    raw = m.build_client_hello(rnd, ks)
    assert len(raw) == 4 + 64
    hello = m.parse_client_hello(raw)
    assert hello.random == rnd and hello.key_share == ks
    assert m.parse_server_hello(m.build_server_hello(rnd, ks)).key_share == ks


def test_hello_mauvaise_taille():
    with pytest.raises(m.DecodeError):
        m.Hello.from_body(b"\x00" * 63)


def test_hello_mauvais_type():
    raw = m.build_server_hello(bytes(32), bytes(32))
    with pytest.raises(m.DecodeError):
        m.parse_client_hello(raw)


def test_certificate_et_certificate_verify_aller_retour():
    der = b"\x30\x82" + b"x" * 300
    assert m.parse_certificate(m.build_certificate(der)) == der
    sig = bytes(64)
    assert m.parse_certificate_verify(m.build_certificate_verify(sig)) == sig


@pytest.mark.parametrize("raw", [
    m.encode_handshake(11, b"\x00\x00"),                    # longueur du DER tronquée
    m.encode_handshake(11, b"\x00\x00\x05abc"),             # longueur annoncée 5, reçue 3
    m.encode_handshake(11, b"\x00\x00\x00"),                # certificat vide
    m.encode_handshake(15, b"\x00\x40" + bytes(64)),        # mauvais type (CV au lieu de Certificate)
])
def test_certificate_mal_forme(raw):
    with pytest.raises(m.DecodeError):
        m.parse_certificate(raw)


@pytest.mark.parametrize("raw", [
    m.encode_handshake(15, b"\x00"),                        # longueur tronquée
    m.encode_handshake(15, b"\x00\x40" + bytes(63)),        # longueur annoncée 64, reçue 63
    m.encode_handshake(15, b"\x00\x20" + bytes(32)),        # cohérent mais pas 64 octets
])
def test_certificate_verify_mal_forme(raw):
    with pytest.raises(m.DecodeError):
        m.parse_certificate_verify(raw)
