import pytest

from tinytls.constants import CONTENT_APPLICATION_DATA as APP
from tinytls.record import RecordError, RecordProtection, compute_nonce
from tinytls.transport import encode_record_header

KEY, IV = bytes(range(16)), bytes(range(12))


def header_for(payload: bytes) -> bytes:
    return encode_record_header(APP, len(payload))


def test_nonce_iv_xor_seq():
    assert compute_nonce(IV, 0) == IV
    assert compute_nonce(IV, 1) == IV[:-1] + bytes([IV[-1] ^ 1])
    assert compute_nonce(bytes(12), 0x0102) == bytes(10) + b"\x01\x02"
    assert compute_nonce(b"\xff" * 12, 2**64 - 1) == b"\xff" * 4 + bytes(8)


def test_aller_retour():
    w, r = RecordProtection(KEY, IV), RecordProtection(KEY, IV)
    for msg in [b"un", b"deux", b""]:
        payload = w.seal(APP, msg)
        assert len(payload) == len(msg) + 16
        assert r.open(header_for(payload), payload) == msg
    assert w.seq == r.seq == 3


def test_meme_clair_chiffres_differents():
    w = RecordProtection(KEY, IV)
    assert w.seal(APP, b"abc") != w.seal(APP, b"abc")


def test_alteration_detectee():
    w, r = RecordProtection(KEY, IV), RecordProtection(KEY, IV)
    payload = bytearray(w.seal(APP, b"virement 10"))
    payload[0] ^= 1
    with pytest.raises(RecordError):
        r.open(header_for(bytes(payload)), bytes(payload))


def test_en_tete_authentifie():
    w, r = RecordProtection(KEY, IV), RecordProtection(KEY, IV)
    payload = w.seal(APP, b"x")
    bad_header = encode_record_header(22, len(payload))
    with pytest.raises(RecordError):
        r.open(bad_header, payload)


def test_freeze_seq_repete_le_nonce():
    w = RecordProtection(KEY, IV, freeze_seq=True)
    assert w.seal(APP, b"abc") == w.seal(APP, b"abc")
    assert w.seq == 0
