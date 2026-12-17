"""Trace annotée octet par octet, et journal des secrets au format SSLKEYLOGFILE.

Pour chaque message : une ligne d'en-tête (sens, nom, longueur), puis le dump
hexadécimal découpé champ par champ, chaque champ annoté (nom, valeur décodée).
Pour un record chiffré : en-tête, numéro de séquence, nonce, chiffré, tag, clair.

La couche record appelle record() ; le handshake appelle message(). Les deux
appels qui concernent le même message sont regroupés dans un seul bloc.
"""

from __future__ import annotations

import sys
import threading
from typing import IO

from .constants import CONTENT_TYPE_NAMES, TAG_LEN

Field = tuple[str, int, int, str]

BYTES_PER_LINE = 16
_LOCK = threading.Lock()  # partagé : le proxy MITM écrit depuis deux threads


def hex_lines(data: bytes, per_line: int = BYTES_PER_LINE) -> list[str]:
    if not data:
        return ["(vide)"]
    return [
        " ".join(f"{b:02x}" for b in data[i:i + per_line])
        for i in range(0, len(data), per_line)
    ]


def _open(target, mode: str):
    if target is None:
        return None
    if hasattr(target, "write"):
        return target
    return open(target, mode, encoding="utf-8")


class Trace:
    def __init__(
        self,
        out: IO[str] | str | None = None,
        local: str = "client",
        peer: str = "serveur",
        keylog_file: IO[str] | str | None = None,
    ):
        self.out = _open(out, "w") if out is not None else sys.stdout
        self.keylog_out = _open(keylog_file, "a")
        self.local = local
        self.peer = peer
        # Un message en attente de son record (ou l'inverse), par sens.
        self._pending: dict[str, tuple] = {}

    # --- Interface figée ----------------------------------------------------

    def message(self, direction: str, name: str, raw: bytes, fields: list[Field]) -> None:
        msg = (direction, name, raw, fields)
        p = self._pending.pop(direction, None)
        if p and p[0] == "record":
            self._emit(msg, p[1])
        else:
            if p:
                self._emit_pending(p)
            self._pending[direction] = ("message", msg)

    def keylog(self, label: str, client_random: bytes, secret: bytes) -> None:
        line = f"{label} {client_random.hex()} {secret.hex()}"
        if self.keylog_out:
            with _LOCK:
                self.keylog_out.write(line + "\n")
                self.keylog_out.flush()
        self._write([f"   [keylog] {label}", f"            {secret.hex()}", ""])

    # --- Appelé par la couche record ------------------------------------------

    def record(
        self,
        direction: str,
        header: bytes,
        body: bytes,
        plaintext: bytes | None = None,
        inner_type: int | None = None,
        nonce: bytes | None = None,
        seq: int | None = None,
        error: str | None = None,
    ) -> None:
        rec = (direction, header, body, plaintext, inner_type, nonce, seq, error)
        p = self._pending.pop(direction, None)
        if error:
            if p:
                self._emit_pending(p)
            self._emit(None, rec)
            return
        if p and p[0] == "message":
            self._emit(p[1], rec)
        else:
            if p:
                self._emit_pending(p)
            self._pending[direction] = ("record", rec)

    # --- Divers ---------------------------------------------------------------

    def note(self, text: str) -> None:
        self._write([f">>> {text}", ""])

    def flush(self) -> None:
        for direction in list(self._pending):
            p = self._pending.pop(direction, None)
            if p:
                self._emit_pending(p)

    def _emit_pending(self, p: tuple) -> None:
        if p[0] == "message":
            self._emit(p[1], None)
        else:
            self._emit(None, p[1])

    def close(self) -> None:
        self.flush()
        if self.out not in (sys.stdout, sys.stderr):
            self.out.close()
        if self.keylog_out:
            self.keylog_out.close()

    # --- Mise en forme --------------------------------------------------------

    def arrow(self, direction: str) -> str:
        if direction == "send":
            return f"{self.local} → {self.peer}"
        if direction == "recv":
            return f"{self.peer} → {self.local}"
        return direction

    def _emit(self, msg, rec) -> None:
        direction = (msg or rec)[0]
        lines: list[str] = []
        if msg:
            _, name, raw, fields = msg
            lines.append(f"━━ [{self.arrow(direction)}] {name} · {len(raw)} octets")
            lines += self._fields(raw, fields)
        else:
            lines.append(f"━━ [{self.arrow(direction)}] record")
        if rec:
            lines += self._record(rec)
        lines.append("")
        self._write(lines)

    def _fields(self, raw: bytes, fields: list[Field]) -> list[str]:
        out = [f"   {'champ':<24}{'pos':>5}  {'octets':<47}  valeur"]
        for name, offset, length, decoded in fields:
            chunk = raw[offset:offset + length]
            hl = hex_lines(chunk)
            out.append(f"   {name:<24}{offset:>5}  {hl[0]:<47}  {decoded}")
            for extra in hl[1:]:
                out.append(f"   {'':<24}{'':>5}  {extra}")
        return out

    def _record(self, rec) -> list[str]:
        _, header, body, plaintext, inner_type, nonce, seq, error = rec
        ctype = header[0]
        version = int.from_bytes(header[1:3], "big")
        length = int.from_bytes(header[3:5], "big")
        out = [
            f"   record : en-tête {header.hex(' ')} → type {ctype} "
            f"({CONTENT_TYPE_NAMES.get(ctype, '?')}), version 0x{version:04x}, longueur {length}"
        ]
        if nonce is None:
            out.append("   en clair : le payload est le message ci-dessus")
            return out
        ciphertext, tag = body[:-TAG_LEN], body[-TAG_LEN:]
        out.append(f"   numéro de séquence : {seq}")
        out.append(f"   nonce (iv XOR seq) : {nonce.hex(' ')}")
        out.append(f"   chiffré ({len(ciphertext)} octets) :")
        out += [f"      {line}" for line in hex_lines(ciphertext)]
        out.append(f"   tag GCM : {tag.hex(' ')}")
        if error:
            out.append(f"   ÉCHEC DU DÉCHIFFREMENT : {error}")
        elif plaintext is not None:
            out.append(
                f"   clair déchiffré : type interne {inner_type} "
                f"({CONTENT_TYPE_NAMES.get(inner_type, '?')}), {len(plaintext)} octets "
                "+ 1 octet de type"
            )
        return out

    def _write(self, lines: list[str]) -> None:
        with _LOCK:
            self.out.write("\n".join(lines) + "\n")
            self.out.flush()
