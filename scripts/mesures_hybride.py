"""Mesures de l'extension : X25519 seul contre hybride X25519 + ML-KEM-768.

    pip install -r requirements-mesures.txt
    python scripts/mesures_hybride.py [--out docs/mesures]

Les deux modes sont mesurés dans le même lancement, sur la même machine : la
comparaison reste juste même si les temps absolus diffèrent de resultats.md.
Écrit hybride.md et hybride_tailles.png. Réutilise les outils de mesures.py.
"""

from __future__ import annotations

import argparse
import platform
import statistics
import time
from datetime import date
from pathlib import Path

# mesures.py (même dossier) ajoute aussi la racine du dépôt au chemin d'import.
from mesures import (BLEU, ENCRE, ENCRE_2, ORANGE, Pki, barres_horizontales, chronometrer,
                     connexion, figure, fr, processeur, resumer, serveur_echo, tableau)

import cryptography  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402

from tinytls import messages  # noqa: E402
from tinytls.client import client_handshake  # noqa: E402
from tinytls.constants import GCM_TAG_LEN  # noqa: E402
from tinytls.journal import Journal  # noqa: E402

MODES = [("X25519 seul", False), ("Hybride X25519 + ML-KEM-768", True)]


def nom_processeur() -> str:
    """Comme mesures.processeur, avec le nom commercial aussi sous Linux et WSL."""
    try:
        for ligne in Path("/proc/cpuinfo").read_text().splitlines():
            if ligne.startswith("model name"):
                return ligne.split(":", 1)[1].strip()
    except OSError:
        pass
    return processeur()


# ---------------------------------------------------------------------------
# Mesures
# ---------------------------------------------------------------------------

def tailles(pki: Pki, hybrid: bool) -> dict[str, int]:
    """Octets sur le réseau de chaque message du handshake, relevés par le journal."""
    srv = serveur_echo(pki)
    journal = Journal("client", verbose=False)
    conn = client_handshake(connexion(srv.port), pki.ca_cert, journal=journal, hybrid=hybrid)
    conn.close()
    srv.join()
    res = {}
    for e in journal.entries:
        sens = "client" if e.direction == "C->S" else "serveur"
        if e.label in ("ClientHello", "ServerHello"):
            res[e.label] = len(e.raw)
        elif e.label.endswith(" (chiffré)"):
            nom = e.label.removesuffix(" (chiffré)")
            res[f"Finished ({sens})" if nom == "Finished" else nom] = len(e.raw)
    if len(res) != 6:
        raise RuntimeError(f"6 messages de handshake attendus, {len(res)} relevés")
    return res


def duree_handshake(pki: Pki, hybrid: bool, n: int) -> float:
    """Durée médiane en ms vue du client, une fois la connexion TCP établie."""
    durees = []
    for i in range(n + 10):
        srv = serveur_echo(pki)
        sock = connexion(srv.port)
        t0 = time.perf_counter_ns()
        conn = client_handshake(sock, pki.ca_cert, hybrid=hybrid)
        t1 = time.perf_counter_ns()
        conn.close()
        srv.join()
        if i >= 10:  # échauffement
            durees.append((t1 - t0) / 1e6)
    return statistics.median(durees)


def operations(n: int) -> dict[str, float]:
    """Durée médiane en µs de chaque opération d'échange de clés."""
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

    x_priv, _ = messages.generate_key_share()
    _, x_pub = messages.generate_key_share()
    k_priv = MLKEM768PrivateKey.generate()
    k_pub = k_priv.public_key()
    _, ct = k_pub.encapsulate()
    h_key, h_share = messages.hybrid_client_share()
    h_reply, _ = messages.hybrid_server_respond(h_share)

    ops = [
        ("X25519 : paire de clés", messages.generate_key_share),
        ("X25519 : secret partagé", lambda: messages.compute_shared_secret(x_priv, x_pub)),
        ("ML-KEM-768 : paire de clés", MLKEM768PrivateKey.generate),
        ("ML-KEM-768 : encapsulation", k_pub.encapsulate),
        ("ML-KEM-768 : décapsulation", lambda: k_priv.decapsulate(ct)),
        ("Hybride, client : ClientHello", messages.hybrid_client_share),
        ("Hybride, serveur : réponse", lambda: messages.hybrid_server_respond(h_share)),
        ("Hybride, client : secret", lambda: messages.hybrid_client_finish(h_key, h_reply)),
    ]
    return {nom: statistics.median(chronometrer(f, n)) for nom, f in ops}


# ---------------------------------------------------------------------------
# Graphique et compte rendu
# ---------------------------------------------------------------------------

def tracer(t_classique: dict[str, int], t_hybride: dict[str, int], chemin: Path) -> None:
    noms = list(t_classique)
    facteur = t_hybride["ClientHello"] / t_classique["ClientHello"]
    fig, ax = figure(f"L'hybride multiplie par {fr(facteur)} la taille du ClientHello",
                     "Octets envoyés sur le réseau, par message", 3.8)
    y = range(len(noms))
    h = 0.38
    ax.barh([i - h / 2 for i in y], [t_classique[n] for n in noms], h, color=BLEU,
            label=MODES[0][0])
    ax.barh([i + h / 2 for i in y], [t_hybride[n] for n in noms], h, color=ORANGE,
            label=MODES[1][0])
    for i, n in enumerate(noms):
        for dy, v in ((-h / 2, t_classique[n]), (h / 2, t_hybride[n])):
            ax.annotate(fr(v), (v, i + dy), xytext=(4, 0), textcoords="offset points",
                        va="center", fontsize=8, color=ENCRE)
    barres_horizontales(ax, noms)
    ax.set_xlabel("octets", color=ENCRE_2)
    ax.legend(frameon=False, loc="lower right", labelcolor=ENCRE_2)
    fig.savefig(chemin, dpi=180)
    plt.close(fig)


def rediger(t_c, t_h, duree_c, duree_h, ops, args) -> str:
    colonnes = ["Médiane", "Passage le plus rapide", "Passage le plus lent"]

    def valeurs(r, d):
        return [fr(r[1], d), fr(r[0], d), fr(r[2], d)]

    total_c, total_h = sum(t_c.values()), sum(t_h.values())
    t_tailles = tableau(
        ["Message (octets sur le réseau)", MODES[0][0], MODES[1][0], "Écart"],
        [[n, fr(t_c[n]), fr(t_h[n]), f"+{fr(t_h[n] - t_c[n])}" if t_h[n] != t_c[n] else "="]
         for n in t_c]
        + [["**Total**", f"**{fr(total_c)}**", f"**{fr(total_h)}**",
            f"**+{fr(total_h - total_c)}** (×{fr(total_h / total_c, 1)})"]])
    t_duree = tableau(["Durée du handshake (ms)", *colonnes],
                      [[MODES[0][0], *valeurs(duree_c, 2)], [MODES[1][0], *valeurs(duree_h, 2)]])
    t_ops = tableau(["Durée (µs)", *colonnes], [[n, *valeurs(r, 1)] for n, r in ops])
    ch_c, ch_h = t_c["ClientHello"], t_h["ClientHello"]
    return f"""# Mesures de l'extension : échange hybride X25519 + ML-KEM-768

Fichier généré par `python scripts/mesures_hybride.py`. Ne pas le modifier à la main.

**Conditions.** {date.today():%d/%m/%Y}, {platform.system()} {platform.release()}, \
{nom_processeur()}, Python {platform.python_version()}, cryptography {cryptography.__version__}. \
Les deux modes sont mesurés dans le même lancement : comparer les lignes entre elles, pas \
avec `resultats.md`, mesuré sur une autre machine. Temps répétés sur {args.passages} passages \
(médiane des passages et extrêmes).

## Taille des messages du handshake

Le key_share passe de 32 octets à 1 216 (clé publique ML-KEM 1 184 + X25519 32) dans le \
ClientHello, et à 1 120 (chiffré ML-KEM 1 088 + X25519 32) dans le ServerHello. Les autres \
messages ne changent pas. En-tête de record (5 octets) et, pour les messages chiffrés, tag \
GCM ({GCM_TAG_LEN} octets) compris.

{t_tailles}

Le ClientHello passe de {fr(ch_c)} à {fr(ch_h)} octets (×{fr(ch_h / ch_c, 1)}). Il tient \
toujours dans un seul record (maximum 16 640 octets) et dans un seul paquet TCP sur un \
réseau Ethernet (1 460 octets utiles).

![Tailles, X25519 seul et hybride](hybride_tailles.png)

## Durée du handshake

De l'envoi du ClientHello à l'installation des clés applicatives, sans la connexion TCP. \
{args.handshakes} handshakes par passage et par mode, après 10 tours d'échauffement.

{t_duree}

## Coût des opérations d'échange de clés

{args.appels} appels par opération et par passage, après échauffement.

{t_ops}
"""


def main() -> None:
    p = argparse.ArgumentParser(description="Mesures de l'extension hybride")
    p.add_argument("--out", default="docs/mesures")
    p.add_argument("--passages", type=int, default=5)
    p.add_argument("--handshakes", type=int, default=300)
    p.add_argument("--appels", type=int, default=3000)
    args = p.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    pki = Pki()
    t_c, t_h = tailles(pki, False), tailles(pki, True)
    durees_c, durees_h, passages_ops = [], [], []
    for _ in range(args.passages):
        passages_ops.append(operations(args.appels))
        durees_c.append(duree_handshake(pki, False, args.handshakes))
        durees_h.append(duree_handshake(pki, True, args.handshakes))
    ops = [(nom, resumer([o[nom] for o in passages_ops])) for nom in passages_ops[0]]

    tracer(t_c, t_h, out / "hybride_tailles.png")
    (out / "hybride.md").write_text(
        rediger(t_c, t_h, resumer(durees_c), resumer(durees_h), ops, args), encoding="utf-8")
    print(f"résultats écrits dans {out}/")


if __name__ == "__main__":
    main()
