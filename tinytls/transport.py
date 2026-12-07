"""Transport : découpage en records sur une socket TCP.

Format d'un record (RFC 8446 §5.1, simplifié) :

    type (1) | legacy_version = 0x0303 (2) | longueur (2) | payload (longueur)

Ce module ne fait AUCUNE cryptographie : il lit et écrit des records bruts.
Le chiffrement est dans record.py, qui produit le payload chiffré.

Rôle A (transport / record / journal).
"""

from __future__ import annotations

import socket
import struct

from .constants import LEGACY_VERSION, MAX_RECORD_LEN, RECORD_HEADER_LEN


class TransportError(Exception):
    """Connexion fermée ou record mal formé."""


def encode_record_header(content_type: int, length: int) -> bytes:
    """Construit l'en-tête de 5 octets d'un record."""
    if not 0 <= length <= MAX_RECORD_LEN:
        raise ValueError(f"longueur de record invalide : {length}")
    return struct.pack("!B2sH", content_type, LEGACY_VERSION, length)


def decode_record_header(header: bytes) -> tuple[int, int]:
    """Renvoie (type, longueur) à partir des 5 octets d'en-tête."""
    if len(header) != RECORD_HEADER_LEN:
        raise TransportError("en-tête de record tronqué")
    content_type, _version, length = struct.unpack("!B2sH", header)
    if length > MAX_RECORD_LEN:
        raise TransportError(f"record trop long : {length}")
    return content_type, length


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Lit exactement n octets (recv peut en rendre moins)."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise TransportError("connexion fermée par le pair")
        buf += chunk
    return bytes(buf)


def send_record(sock: socket.socket, content_type: int, payload: bytes) -> bytes:
    """Envoie un record et renvoie les octets exacts émis (pour le journal)."""
    raw = encode_record_header(content_type, len(payload)) + payload
    sock.sendall(raw)
    return raw


def recv_record(sock: socket.socket) -> tuple[int, bytes, bytes]:
    """Reçoit un record.

    Renvoie (type, en-tête de 5 octets, payload). L'en-tête est rendu tel quel
    car il sert de données associées (AAD) pour AES-GCM.
    """
    header = recv_exact(sock, RECORD_HEADER_LEN)
    content_type, length = decode_record_header(header)
    payload = recv_exact(sock, length)
    return content_type, header, payload
