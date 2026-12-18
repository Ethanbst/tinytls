"""Journal annoté des octets échangés, message par message (brique 5).

But : pouvoir montrer pendant la démo, pour chaque message, ses octets en
hexadécimal ET ce que signifie chaque champ (aléa, partage X25519, signature,
nonce, tag GCM...). C'est aussi la base de l'extension « comparer sa trace avec
Wireshark ».

Rôle A (transport / record / journal).
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import TextIO

from .constants import (GCM_TAG_LEN, HANDSHAKE_HEADER_LEN, HS_CERTIFICATE,
                        HS_CERTIFICATE_VERIFY, HS_CLIENT_HELLO, HS_FINISHED,
                        HS_SERVER_HELLO, HYBRID_CLIENT_SHARE_LEN, HYBRID_SERVER_SHARE_LEN,
                        MLKEM768_CT_LEN, MLKEM768_PK_LEN, RANDOM_LEN, RECORD_HEADER_LEN)

Fields = list[tuple[str, bytes]]


@dataclass
class Entry:
    """Une ligne du journal : un message, sa direction et ses champs."""

    direction: str               # "C->S" ou "S->C"
    label: str                   # ex. "ClientHello", "record chiffré n°3"
    raw: bytes                   # octets exacts tels que vus sur le fil
    fields: Fields = field(default_factory=list)
    note: str = ""               # commentaire libre (« clé dérivée de ... »)


def hexdump(data: bytes, width: int = 16, indent: str = "    ") -> str:
    """Hexdump classique : décalage, octets en hexa, ASCII imprimable."""
    lines = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{indent}{off:04x}  {hexpart:<{width * 3}} {asc}")
    return "\n".join(lines)


def _split(data: bytes, parts: list[tuple[str, int]], last: str) -> Fields:
    """Découpe data en champs de taille fixe ; last nomme tout ce qui reste.

    Un champ tronqué garde les octets présents et un champ vide est omis : la
    concaténation des champs redonne toujours data, même sur un message malformé.
    """
    fields, pos = [], 0
    for name, size in parts:
        fields.append((name, data[pos:pos + size]))
        pos += size
    fields.append((last, data[pos:]))
    return [(name, value) for name, value in fields if value]


def handshake_fields(message: bytes) -> Fields:
    """Champs d'un message de handshake en clair (formats : docs/protocole.md)."""
    body_formats = {
        HS_CLIENT_HELLO: ([("random", RANDOM_LEN)], "key_share X25519"),
        HS_SERVER_HELLO: ([("random", RANDOM_LEN)], "key_share X25519"),
        HS_CERTIFICATE: ([("longueur du DER", 3)], "certificat X.509"),
        HS_CERTIFICATE_VERIFY: ([("longueur signature", 2)], "signature Ed25519"),
        HS_FINISHED: ([], "verify_data"),
    }
    # Extension hybride : le key_share commence par la partie ML-KEM-768.
    hybrid_formats = {
        (HS_CLIENT_HELLO, HYBRID_CLIENT_SHARE_LEN): ("clé publique ML-KEM-768", MLKEM768_PK_LEN),
        (HS_SERVER_HELLO, HYBRID_SERVER_SHARE_LEN): ("chiffré ML-KEM-768", MLKEM768_CT_LEN),
    }
    header = _split(message[:HANDSHAKE_HEADER_LEN], [("msg_type", 1)], "longueur")
    msg_type = message[0] if message else None
    body = message[HANDSHAKE_HEADER_LEN:]
    parts, last = body_formats.get(msg_type, ([], "corps"))
    hybrid = hybrid_formats.get((msg_type, len(body) - RANDOM_LEN))
    if hybrid:
        parts = parts + [hybrid]
    return header + _split(body, parts, last)


def record_fields(raw: bytes, encrypted: bool) -> Fields:
    """Champs d'un record complet : en-tête, puis message en clair ou chiffré | tag."""
    header = _split(raw[:RECORD_HEADER_LEN], [("type de record", 1), ("version", 2)],
                    "longueur du record")
    payload = raw[RECORD_HEADER_LEN:]
    if not encrypted:
        return header + handshake_fields(payload)
    return header + _split(payload, [("chiffré", max(0, len(payload) - GCM_TAG_LEN))], "tag GCM")


def format_fields(fields: Fields, max_bytes: int = 32, indent: str = "    ") -> str:
    """Une ligne par champ : nom, (taille), hexadécimal abrégé au-delà de max_bytes."""
    width = max(len(name) for name, _ in fields)
    return "\n".join(
        f"{indent}{name:<{width}}  ({len(value)}) {value[:max_bytes].hex()}"
        + ("..." if len(value) > max_bytes else "")
        for name, value in fields)


class Journal:
    """Collecte les entrées et les affiche (console et/ou fichier).

    Usage :
        j = Journal(name="client")
        j.log("C->S", "ClientHello", raw, fields=[("random", rnd), ("key_share", pub)])
    """

    def __init__(self, name: str = "", out: TextIO | None = sys.stdout, verbose: bool = True):
        self.name = name
        self.out = out
        self.verbose = verbose
        self.entries: list[Entry] = []

    def log(self, direction: str, label: str, raw: bytes,
            fields: Fields | None = None, note: str = "") -> Entry:
        entry = Entry(direction, label, raw, fields or [], note)
        self.entries.append(entry)
        if self.verbose and self.out is not None:
            self.out.write(self.render(entry) + "\n")
            self.out.flush()
        return entry

    def note(self, text: str) -> None:
        """Ligne de commentaire sans octets (ex. « secrets de handshake dérivés »)."""
        self.log("--", "note", b"", note=text)

    def render(self, entry: Entry) -> str:
        """Met en forme une entrée : titre, champs annotés, puis hexdump complet.

            [client] C->S ClientHello (73 octets)
                random            (32) 5f3a...
                key_share X25519  (32) 9c1e...

        Les champs doivent redonner exactement les octets du message. Sinon une
        ligne le signale : l'annotation serait trompeuse.
        """
        prefix = f"[{self.name}] " if self.name else ""
        if entry.label == "note":
            return f"{prefix}-- {entry.note}"
        head = f"{prefix}{entry.direction} {entry.label} ({len(entry.raw)} octets)"
        if entry.note:
            head += f"  # {entry.note}"
        lines = [head]
        if entry.fields:
            lines.append(format_fields(entry.fields))
            if b"".join(value for _, value in entry.fields) != entry.raw:
                lines.append("    (!) les champs ne couvrent pas exactement le message")
        if entry.raw:
            lines.append(hexdump(entry.raw))
        return "\n".join(lines)

    def dump(self, path: str) -> None:
        """Écrit tout le journal dans un fichier texte (pour les diapos)."""
        with open(path, "w", encoding="utf-8") as f:
            for e in self.entries:
                f.write(self.render(e) + "\n")
