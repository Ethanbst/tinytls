import hashlib

import pytest

from tinytls import auth

TH = hashlib.sha256(b"transcription CH..Certificate").digest()


def test_certificat_valide(pki):
    der = auth.cert_to_der(pki["server_cert"])
    cert = auth.verify_server_certificate(der, pki["ca_cert"], "localhost")
    assert cert.subject == pki["server_cert"].subject


def test_certificat_autre_ca_refuse(pki):
    other_key, other_ca = auth.generate_ca("Autre CA")
    _, cert = auth.generate_server_cert(other_key, other_ca, "localhost")
    with pytest.raises(auth.AuthError):
        auth.verify_server_certificate(auth.cert_to_der(cert), pki["ca_cert"])


def test_certificat_meme_nom_de_ca_mais_fausse_signature(pki):
    fake_key, fake_ca = auth.generate_ca("TinyTLS CA")  # même nom, autre clé
    _, cert = auth.generate_server_cert(fake_key, fake_ca, "localhost")
    with pytest.raises(auth.AuthError):
        auth.verify_server_certificate(auth.cert_to_der(cert), pki["ca_cert"])


def test_certificat_mauvais_nom(pki):
    der = auth.cert_to_der(pki["server_cert"])
    with pytest.raises(auth.AuthError):
        auth.verify_server_certificate(der, pki["ca_cert"], "banque.example")


def test_contenu_certificate_verify():
    content = auth.certificate_verify_content(TH)
    assert content == b" " * 64 + b"TLS 1.3, server CertificateVerify\x00" + TH


def test_certificate_verify_ok(pki):
    sig = auth.sign_certificate_verify(pki["server_key"], TH)
    assert len(sig) == 64
    auth.verify_certificate_verify(pki["server_cert"], sig, TH)


def test_certificate_verify_mauvaise_cle(pki):
    sig = auth.sign_certificate_verify(pki["mitm_key"], TH)
    with pytest.raises(auth.AuthError):
        auth.verify_certificate_verify(pki["server_cert"], sig, TH)


def test_certificate_verify_autre_transcription(pki):
    sig = auth.sign_certificate_verify(pki["server_key"], TH)
    with pytest.raises(auth.AuthError):
        auth.verify_certificate_verify(pki["server_cert"], sig, bytes(32))


def test_certificat_expire(pki):
    import datetime as dt
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.x509 import CertificateBuilder, random_serial_number

    now = dt.datetime.now(dt.timezone.utc)
    key = Ed25519PrivateKey.generate()
    cert = (CertificateBuilder()
            .subject_name(pki["server_cert"].subject)
            .issuer_name(pki["ca_cert"].subject)
            .public_key(key.public_key())
            .serial_number(random_serial_number())
            .not_valid_before(now - dt.timedelta(days=10))
            .not_valid_after(now - dt.timedelta(days=1))
            .sign(pki["ca_key"], algorithm=None))
    with pytest.raises(auth.AuthError):
        auth.verify_server_certificate(auth.cert_to_der(cert), pki["ca_cert"])


def test_certificat_der_illisible(pki):
    with pytest.raises(auth.AuthError):
        auth.verify_server_certificate(b"\x30\x03abc", pki["ca_cert"])


def test_certificate_verify_signature_tronquee(pki):
    sig = auth.sign_certificate_verify(pki["server_key"], TH)
    with pytest.raises(auth.AuthError):
        auth.verify_certificate_verify(pki["server_cert"], sig[:63], TH)
