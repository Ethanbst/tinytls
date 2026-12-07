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


@dataclass
class Entry:
    """Une ligne du journal : un message, sa direction et ses champs."""

    direction: str               # "C->S" ou "S->C"
    label: str                   # ex. "ClientHello", "record chiffré n°3"
    raw: bytes                   # octets exacts tels que vus sur le fil
    fields: list[tuple[str, bytes]] = field(default_factory=list)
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
            fields: list[tuple[str, bytes]] | None = None, note: str = "") -> Entry:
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
        """Met en forme une entrée.

        TODO (rôle A) : afficher les champs annotés (entry.fields) en plus du
        hexdump brut, par exemple :

            [client] C->S ClientHello (69 octets)
                random     (32) 5f3a...
                key_share  (32) 9c1e...

        Idée : vérifier que la concaténation des champs retombe sur raw, ce qui
        prouve que l'annotation couvre bien tous les octets.
        """
        prefix = f"[{self.name}] " if self.name else ""
        if entry.label == "note":
            return f"{prefix}-- {entry.note}"
        head = f"{prefix}{entry.direction} {entry.label} ({len(entry.raw)} octets)"
        if entry.note:
            head += f"  # {entry.note}"
        return head + ("\n" + hexdump(entry.raw) if entry.raw else "")

    def dump(self, path: str) -> None:
        """Écrit tout le journal dans un fichier texte (pour les diapos)."""
        with open(path, "w", encoding="utf-8") as f:
            for e in self.entries:
                f.write(self.render(e) + "\n")
