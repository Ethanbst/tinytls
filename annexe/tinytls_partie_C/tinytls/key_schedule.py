"""Calendrier de clés TLS 1.3 sans PSK (RFC 8446 §7.1)."""

from __future__ import annotations

from .constants import IV_LEN, KEY_LEN
from .hkdf import EMPTY_HASH, HASH_LEN, derive_secret, hkdf_expand_label, hkdf_extract


class KeySchedule:
    def __init__(self) -> None:
        self.early_secret = hkdf_extract(bytes(HASH_LEN), bytes(HASH_LEN))
        self.handshake_secret: bytes | None = None
        self.master_secret: bytes | None = None

    def handshake(self, ecdhe: bytes, th_ch_sh: bytes) -> tuple[bytes, bytes]:
        salt = derive_secret(self.early_secret, "derived", EMPTY_HASH)
        self.handshake_secret = hkdf_extract(salt, ecdhe)
        c_hs = derive_secret(self.handshake_secret, "c hs traffic", th_ch_sh)
        s_hs = derive_secret(self.handshake_secret, "s hs traffic", th_ch_sh)
        return c_hs, s_hs

    def application(self, th_until_sfin: bytes) -> tuple[bytes, bytes]:
        if self.handshake_secret is None:
            raise RuntimeError("handshake() doit être appelé avant application()")
        salt = derive_secret(self.handshake_secret, "derived", EMPTY_HASH)
        self.master_secret = hkdf_extract(salt, bytes(HASH_LEN))
        c_ap = derive_secret(self.master_secret, "c ap traffic", th_until_sfin)
        s_ap = derive_secret(self.master_secret, "s ap traffic", th_until_sfin)
        return c_ap, s_ap


def traffic_keys(secret: bytes) -> tuple[bytes, bytes]:
    key = hkdf_expand_label(secret, "key", b"", KEY_LEN)
    iv = hkdf_expand_label(secret, "iv", b"", IV_LEN)
    return key, iv


def finished_key(secret: bytes) -> bytes:
    return hkdf_expand_label(secret, "finished", b"", HASH_LEN)
