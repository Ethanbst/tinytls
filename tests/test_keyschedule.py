"""Vecteurs : RFC 5869 (HKDF, cas 1) et RFC 8448 §3 (handshake 1-RTT simple)."""

import hashlib

from tinytls import keyschedule as k

H = bytes.fromhex


def test_transcript_est_sha256_de_la_concatenation():
    t = k.Transcript()
    t.add(b"hello ")
    t.add(b"world")
    assert t.digest() == hashlib.sha256(b"hello world").digest()


def test_hkdf_rfc5869_cas1():
    ikm = b"\x0b" * 22
    salt = H("000102030405060708090a0b0c")
    info = H("f0f1f2f3f4f5f6f7f8f9")
    prk = k.hkdf_extract(salt, ikm)
    assert prk == H("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    okm = k.hkdf_expand(prk, info, 42)
    assert okm == H("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                    "34007208d5b887185865")


def test_hkdf_label_format():
    assert k.hkdf_label("key", b"", 16) == b"\x00\x10\x09tls13 key\x00"


def test_rfc8448_early_et_derived():
    early = k.hkdf_extract(k.ZEROS, k.ZEROS)
    assert early == H("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
    derived = k.derive_secret(early, "derived", hashlib.sha256(b"").digest())
    assert derived == H("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")


def test_rfc8448_handshake_secret():
    ecdhe = H("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d")
    ks = k.KeySchedule()
    ks.derive_handshake_secrets(ecdhe, bytes(32))
    assert ks.handshake_secret == H(
        "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac")


def test_calendrier_complet_coherent():
    ks = k.KeySchedule()
    ks.derive_handshake_secrets(b"\x01" * 32, hashlib.sha256(b"CH SH").digest())
    assert ks.client_hs_traffic != ks.server_hs_traffic
    ks.derive_application_secrets(hashlib.sha256(b"CH .. SF").digest())
    secrets = {ks.client_hs_traffic, ks.server_hs_traffic,
               ks.client_ap_traffic, ks.server_ap_traffic}
    assert len(secrets) == 4 and all(len(s) == 32 for s in secrets)


def test_transcript_change_les_cles():
    a, b = k.KeySchedule(), k.KeySchedule()
    a.derive_handshake_secrets(b"\x01" * 32, hashlib.sha256(b"A").digest())
    b.derive_handshake_secrets(b"\x01" * 32, hashlib.sha256(b"B").digest())
    assert a.client_hs_traffic != b.client_hs_traffic


def test_traffic_keys_tailles():
    tk = k.TrafficKeys.from_secret(b"\x02" * 32)
    assert len(tk.key) == 16 and len(tk.iv) == 12
