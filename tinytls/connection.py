"""Connexion TinyTLS : envoi/réception de messages en clair ou chiffrés.

Simplification : un record transporte exactement UN message de handshake.
Tant que les clés de handshake ne sont pas installées, les records partent en
clair ; ensuite tout est chiffré par RecordProtection.

Ce module est de la « plomberie » fournie : il relie transport.py, record.py
et journal.py. Il ne contient aucune primitive cryptographique.
"""

from __future__ import annotations

import socket

from .constants import (CONTENT_ALERT, CONTENT_APPLICATION_DATA, CONTENT_HANDSHAKE,
                        HS_NAMES)
from .journal import Journal
from .record import RecordProtection
from .transport import TransportError, recv_record, send_record


class ProtocolError(Exception):
    """Message inattendu dans le déroulé du handshake."""


class TlsConnection:
    def __init__(self, sock: socket.socket, role: str, journal: Journal | None = None):
        self.sock = sock
        self.role = role                       # "client" ou "server"
        self.journal = journal or Journal(role, verbose=False)
        self.write: RecordProtection | None = None
        self.read: RecordProtection | None = None
        self.out_dir = "C->S" if role == "client" else "S->C"
        self.in_dir = "S->C" if role == "client" else "C->S"

    # -- clés --------------------------------------------------------------
    def install_keys(self, write: RecordProtection, read: RecordProtection, label: str) -> None:
        self.write, self.read = write, read
        self.journal.note(f"clés {label} installées")

    # -- handshake ---------------------------------------------------------
    def send_handshake(self, message: bytes) -> None:
        name = HS_NAMES.get(message[0], f"handshake type {message[0]}")
        if self.write is None:
            raw = send_record(self.sock, CONTENT_HANDSHAKE, message)
            self.journal.log(self.out_dir, name, raw)
        else:
            payload = self.write.seal(CONTENT_HANDSHAKE, message)
            raw = send_record(self.sock, CONTENT_HANDSHAKE, payload)
            self.journal.log(self.out_dir, f"{name} (chiffré)", raw)
            self.journal.log(self.out_dir, f"{name} (clair)", message)

    def recv_handshake(self) -> bytes:
        ctype, header, payload = recv_record(self.sock)
        if ctype == CONTENT_ALERT:
            raise ProtocolError("alerte reçue du pair")
        if ctype != CONTENT_HANDSHAKE:
            raise ProtocolError(f"record de type {ctype} pendant le handshake")
        if self.read is None:
            message = payload
            self.journal.log(self.in_dir, HS_NAMES.get(message[0], "?"), header + payload)
        else:
            message = self.read.open(header, payload)
            name = HS_NAMES.get(message[0], "?")
            self.journal.log(self.in_dir, f"{name} (chiffré)", header + payload)
            self.journal.log(self.in_dir, f"{name} (clair)", message)
        return message

    # -- données applicatives ---------------------------------------------
    def send(self, data: bytes) -> None:
        if self.write is None:
            raise ProtocolError("handshake non terminé")
        payload = self.write.seal(CONTENT_APPLICATION_DATA, data)
        raw = send_record(self.sock, CONTENT_APPLICATION_DATA, payload)
        self.journal.log(self.out_dir, "application_data", raw, note=repr(data[:40]))

    def recv(self) -> bytes:
        if self.read is None:
            raise ProtocolError("handshake non terminé")
        ctype, header, payload = recv_record(self.sock)
        if ctype != CONTENT_APPLICATION_DATA:
            raise ProtocolError(f"record de type {ctype} inattendu")
        data = self.read.open(header, payload)
        self.journal.log(self.in_dir, "application_data", header + payload, note=repr(data[:40]))
        return data

    def send_alert(self) -> None:
        """Alerte minimale en clair avant fermeture (best effort)."""
        try:
            send_record(self.sock, CONTENT_ALERT, b"\x02\x28")  # fatal, handshake_failure
        except OSError:
            pass

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


__all__ = ["TlsConnection", "ProtocolError", "TransportError"]
