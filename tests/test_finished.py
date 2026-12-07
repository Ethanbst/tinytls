import hashlib

import pytest

from tinytls import finished

BASE = b"\x07" * 32
TH = hashlib.sha256(b"CH..CV").digest()


def test_verify_data():
    vd = finished.compute_verify_data(BASE, TH)
    assert len(vd) == 32
    assert vd == finished.compute_verify_data(BASE, TH)
    finished.check_verify_data(BASE, TH, vd)


def test_finished_key_differe_du_secret():
    assert finished.finished_key(BASE) != BASE


@pytest.mark.parametrize("change", ["cle", "transcription", "valeur"])
def test_verify_data_refuse(change):
    vd = finished.compute_verify_data(BASE, TH)
    base, th = BASE, TH
    if change == "cle":
        base = b"\x08" * 32
    elif change == "transcription":
        th = bytes(32)
    else:
        vd = bytes(32)
    with pytest.raises(finished.FinishedError):
        finished.check_verify_data(base, th, vd)
