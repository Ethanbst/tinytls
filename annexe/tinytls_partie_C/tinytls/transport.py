"""Transport TCP : envoi et réception d'octets exacts sur une socket.

TCP transporte un flux d'octets, pas des messages : un recv() peut rendre
moins d'octets que demandé. recv_exact() boucle jusqu'à en avoir exactement n,
et lève TransportError si l'autre côté ferme la connexion avant.
"""

from __future__ import annotations

import socket


class TransportError(ConnectionError):
    """Connexion fermée ou coupée en plein message."""


class Transport:
    def __init__(self, sock: socket.socket):
        self.sock = sock

    @classmethod
    def connect(cls, host: str, port: int, timeout: float | None = 10.0) -> "Transport":
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(None)
        return cls(sock)

    @staticmethod
    def listen(host: str, port: int) -> socket.socket:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(5)
        return srv

    @classmethod
    def accept(cls, srv: socket.socket) -> "Transport":
        conn, _ = srv.accept()
        return cls(conn)

    def send_bytes(self, b: bytes) -> None:
        try:
            self.sock.sendall(b)
        except OSError as exc:
            raise TransportError(f"envoi impossible : {exc}") from exc

    def recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            try:
                chunk = self.sock.recv(n - len(buf))
            except OSError as exc:
                raise TransportError(f"réception impossible : {exc}") from exc
            if not chunk:
                raise TransportError(
                    f"connexion fermée après {len(buf)} octets sur {n} attendus"
                )
            buf += chunk
        return bytes(buf)

    def close(self) -> None:
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
