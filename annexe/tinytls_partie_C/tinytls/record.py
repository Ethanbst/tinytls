"""Couche record : en-tête de 5 octets, chiffrement AES-128-GCM (RFC 8446 §5)."""

from __future__ import annotations

import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .constants import (
    CT_APPLICATION_DATA,
    LEGACY_VERSION,
    MAX_RECORD_LEN,
    RECORD_HEADER_LEN,
    TAG_LEN,
)


class RecordError(Exception):
    """Record mal formé."""


class BadRecordMac(RecordError):
    """Tag GCM invalide : le record a été modifié ou la clé est fausse."""


def encode_header(content_type: int, length: int) -> bytes:
    return struct.pack("!BHH", content_type, LEGACY_VERSION, length)


def compute_nonce(iv: bytes, seq: int) -> bytes:
    seq_bytes = seq.to_bytes(len(iv), "big")
    return bytes(a ^ b for a, b in zip(iv, seq_bytes))


class _Direction:
    def __init__(self) -> None:
        self.aead: AESGCM | None = None
        self.key: bytes | None = None
        self.iv: bytes | None = None
        self.seq = 0

    def set(self, key: bytes, iv: bytes) -> None:
        self.aead = AESGCM(key)
        self.key, self.iv, self.seq = key, iv, 0


class RecordLayer:
    def __init__(self, transport, trace=None, freeze_seq: bool = False):
        self.transport = transport
        self.trace = trace
        self.freeze_seq = freeze_seq
        self._write = _Direction()
        self._read = _Direction()

    def set_write_keys(self, key: bytes, iv: bytes) -> None:
        self._write.set(key, iv)

    def set_read_keys(self, key: bytes, iv: bytes) -> None:
        self._read.set(key, iv)

    def send(self, content_type: int, data: bytes) -> None:
        w = self._write
        if w.aead is None:
            header = encode_header(content_type, len(data))
            self.transport.send_bytes(header + data)
            if self.trace:
                self.trace.record("send", header, data)
            return
        inner = data + bytes([content_type])
        header = encode_header(CT_APPLICATION_DATA, len(inner) + TAG_LEN)
        seq = w.seq
        nonce = compute_nonce(w.iv, seq)
        ciphertext = w.aead.encrypt(nonce, inner, header)
        self.transport.send_bytes(header + ciphertext)
        if self.trace:
            self.trace.record(
                "send", header, ciphertext, plaintext=data,
                inner_type=content_type, nonce=nonce, seq=seq,
            )
        if not self.freeze_seq:
            w.seq += 1

    def recv(self) -> tuple[int, bytes]:
        header = self.transport.recv_exact(RECORD_HEADER_LEN)
        content_type, _version, length = struct.unpack("!BHH", header)
        if length > MAX_RECORD_LEN:
            raise RecordError(f"record trop long : {length} octets")
        payload = self.transport.recv_exact(length)
        r = self._read
        if r.aead is None or content_type != CT_APPLICATION_DATA:
            if self.trace:
                self.trace.record("recv", header, payload)
            return content_type, payload
        seq = r.seq
        nonce = compute_nonce(r.iv, seq)
        try:
            inner = r.aead.decrypt(nonce, payload, header)
        except InvalidTag as exc:
            if self.trace:
                self.trace.record("recv", header, payload, nonce=nonce, seq=seq,
                                  error="tag GCM invalide")
            raise BadRecordMac("tag GCM invalide") from exc
        inner = inner.rstrip(b"\x00")
        if not inner:
            raise RecordError("record chiffré sans type interne")
        real_type, data = inner[-1], inner[:-1]
        if self.trace:
            self.trace.record(
                "recv", header, payload, plaintext=data,
                inner_type=real_type, nonce=nonce, seq=seq,
            )
        if not self.freeze_seq:
            r.seq += 1
        return real_type, data
