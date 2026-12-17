"""Calendrier de clés comparé aux valeurs de la RFC 8448 (« Simple 1-RTT Handshake »)."""

from tinytls.hkdf import EMPTY_HASH, derive_secret, hkdf_expand, hkdf_extract
from tinytls.key_schedule import KeySchedule, traffic_keys

h = bytes.fromhex

ECDHE = h("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d")
TH_CH_SH = h("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8")


def test_hkdf_rfc5869_cas_1():
    prk = hkdf_extract(h("000102030405060708090a0b0c"), b"\x0b" * 22)
    assert prk == h("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    okm = hkdf_expand(prk, h("f0f1f2f3f4f5f6f7f8f9"), 42)
    assert okm == h(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )


def test_early_secret_et_derived():
    ks = KeySchedule()
    assert ks.early_secret == h("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
    assert derive_secret(ks.early_secret, "derived", EMPTY_HASH) == h(
        "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"
    )


def test_secrets_de_handshake():
    ks = KeySchedule()
    c_hs, s_hs = ks.handshake(ECDHE, TH_CH_SH)
    assert ks.handshake_secret == h("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac")
    assert c_hs == h("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")
    assert s_hs == h("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")


def test_cles_de_trafic_de_handshake():
    ks = KeySchedule()
    c_hs, s_hs = ks.handshake(ECDHE, TH_CH_SH)
    assert traffic_keys(s_hs) == (h("3fce516009c21727d0f2e4e86ee403bc"), h("5d313eb2671276ee13000b30"))
    assert traffic_keys(c_hs) == (h("dbfaa693d1762c5b666af5d950258d01"), h("5bd3c71b836e0b76bb73265f"))


def test_master_secret():
    ks = KeySchedule()
    ks.handshake(ECDHE, TH_CH_SH)
    ks.application(bytes(32))
    assert ks.master_secret == h("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919")
