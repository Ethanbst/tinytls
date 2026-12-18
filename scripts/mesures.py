"""Mesures du rapport : tailles, temps et taux de réussite des attaques.

    pip install -r requirements-mesures.txt
    python scripts/mesures.py [--out docs/mesures] [--essais 100]

Écrit resultats.md (tableaux et conditions de mesure) et trois graphiques PNG.
Les temps dépendent de la machine : fermer les autres programmes avant de lancer.
"""

from __future__ import annotations

import argparse
import os
import platform
import random
import socket
import statistics
import string
import sys
import threading
import time
from datetime import date
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import cryptography  # noqa: E402
import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from attacks import mitm_proxy, nonce_reuse  # noqa: E402
from tinytls import auth, finished, messages  # noqa: E402
from tinytls.client import client_handshake  # noqa: E402
from tinytls.constants import CONTENT_APPLICATION_DATA, GCM_TAG_LEN, RECORD_HEADER_LEN  # noqa: E402
from tinytls.journal import Journal  # noqa: E402
from tinytls.keyschedule import KeySchedule, TrafficKeys  # noqa: E402
from tinytls.record import RecordProtection  # noqa: E402
from tinytls.server import server_handshake  # noqa: E402

BLEU, ORANGE = "#257de0", "#f47230"
ENCRE, ENCRE_2, GRILLE, AXE = "#191919", "#666666", "#e7e7e7", "#c2c2c2"


# ---------------------------------------------------------------------------
# Serveur d'écho et MITM, chacun dans un thread, pour une seule connexion
# ---------------------------------------------------------------------------

class Pki:
    def __init__(self) -> None:
        self.ca_key, self.ca_cert = auth.generate_ca()
        self.server_key, self.server_cert = auth.generate_server_cert(
            self.ca_key, self.ca_cert, "localhost")
        self.mitm_key, _ = auth.generate_ca("Mallory")
        self.server_der = auth.cert_to_der(self.server_cert)


class UneConnexion:
    """Accepte une connexion et lui applique handler(socket)."""

    def __init__(self, handler: Callable[[socket.socket], None]):
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.handler = handler
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        sock, _ = self.listener.accept()
        try:
            self.handler(sock)
        except Exception:
            pass  # fin de connexion ou refus : c'est le client qui juge du résultat
        finally:
            sock.close()
            self.listener.close()

    def join(self) -> None:
        self.thread.join(10)
        if self.thread.is_alive():
            raise RuntimeError("un thread de mesure ne s'est pas terminé")


def serveur_echo(pki: Pki) -> UneConnexion:
    def handler(sock: socket.socket) -> None:
        conn = server_handshake(sock, pki.server_key, pki.server_der)
        while True:
            conn.send(conn.recv().upper())
    return UneConnexion(handler)


def connexion(port: int) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", port))
    sock.settimeout(10)
    return sock


# ---------------------------------------------------------------------------
# 1. Tailles
# ---------------------------------------------------------------------------

def mesurer_tailles(pki: Pki) -> list[tuple[str, int, int]]:
    """(message, octets du message, octets sur le fil) relevés sur un vrai handshake."""
    srv = serveur_echo(pki)
    journal = Journal("client", verbose=False)
    conn = client_handshake(connexion(srv.port), pki.ca_cert, journal=journal)
    conn.close()
    srv.join()
    lignes = []
    for e in journal.entries:
        sens = "client" if e.direction == "C->S" else "serveur"
        if e.label in ("ClientHello", "ServerHello"):
            lignes.append((e.label, len(e.raw) - RECORD_HEADER_LEN, len(e.raw)))
        elif e.label.endswith(" (chiffré)"):
            nom = e.label.removesuffix(" (chiffré)")
            if nom == "Finished":
                nom = f"Finished ({sens})"
            lignes.append((nom, len(e.raw) - RECORD_HEADER_LEN - GCM_TAG_LEN, len(e.raw)))
    if len(lignes) != 6:
        raise RuntimeError(f"6 messages de handshake attendus, {len(lignes)} relevés")
    return lignes


# ---------------------------------------------------------------------------
# 2. Temps
# ---------------------------------------------------------------------------

def resumer(medianes: list[float]) -> tuple[float, float, float]:
    """(passage le plus rapide, médiane des passages, passage le plus lent)."""
    return min(medianes), statistics.median(medianes), max(medianes)


def mesurer_handshake(pki: Pki, n: int) -> float:
    """Durée médiane en ms vue du client, une fois la connexion TCP établie."""
    durees = []
    for i in range(n + 10):
        srv = serveur_echo(pki)
        sock = connexion(srv.port)
        t0 = time.perf_counter_ns()
        conn = client_handshake(sock, pki.ca_cert)
        t1 = time.perf_counter_ns()
        conn.close()
        srv.join()
        if i >= 10:  # les 10 premiers servent d'échauffement
            durees.append((t1 - t0) / 1e6)
    return statistics.median(durees)


def chronometrer(f: Callable[[], object], n: int, lot: int = 1) -> list[float]:
    """Durée d'un appel en µs, mesurée n fois après un échauffement.

    lot > 1 chronomètre plusieurs appels d'affilée et divise : nécessaire pour
    les opérations très courtes, l'horloge de Windows avançant par pas de 0,1 µs.
    """
    for _ in range(n // 10 * lot):
        f()
    durees = []
    for _ in range(n):
        t0 = time.perf_counter_ns()
        for _ in range(lot):
            f()
        durees.append((time.perf_counter_ns() - t0) / 1e3 / lot)
    return durees


def processeur() -> str:
    """Nom commercial du processeur si on le trouve, sinon celui donné par Python."""
    if sys.platform == "win32":
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as cle:
            return winreg.QueryValueEx(cle, "ProcessorNameString")[0].strip()
    return platform.processor() or platform.machine()


def mesurer_operations(pki: Pki, n: int) -> dict[str, float]:
    """Durée médiane en µs de chaque opération."""
    priv, _ = messages.generate_key_share()
    _, pub_pair = messages.generate_key_share()
    h = bytes(range(32))
    secret = bytes(range(32, 64))
    signature = auth.sign_certificate_verify(pki.server_key, h)
    verify_data = finished.compute_verify_data(secret, h)

    def calendrier() -> None:
        ks = KeySchedule()
        ks.derive_handshake_secrets(secret, h)
        ks.derive_application_secrets(h)
        for s in (ks.client_hs_traffic, ks.server_hs_traffic,
                  ks.client_ap_traffic, ks.server_ap_traffic):
            TrafficKeys.from_secret(s)

    operations = [
        ("Paire de clés X25519", messages.generate_key_share),
        ("Secret partagé X25519", lambda: messages.compute_shared_secret(priv, pub_pair)),
        ("Calendrier de clés complet", calendrier),
        ("Vérification du certificat",
         lambda: auth.verify_server_certificate(pki.server_der, pki.ca_cert)),
        ("Signature CertificateVerify",
         lambda: auth.sign_certificate_verify(pki.server_key, h)),
        ("Vérification CertificateVerify",
         lambda: auth.verify_certificate_verify(pki.server_cert, signature, h)),
        ("Vérification du Finished",
         lambda: finished.check_verify_data(secret, h, verify_data)),
    ]
    return {nom: statistics.median(chronometrer(f, n)) for nom, f in operations}


def mesurer_debit(n: int) -> dict[int, float]:
    """Débit médian de seal en Mo/s, par taille de clair."""
    resultats = {}
    for taille in (16, 64, 256, 1024, 4096, 16384):
        protection = RecordProtection(bytes(16), bytes(12))
        clair = os.urandom(taille)
        resultats[taille] = taille / statistics.median(
            chronometrer(lambda: protection.seal(CONTENT_APPLICATION_DATA, clair),
                         n // 10, lot=50))
    return resultats


def mesurer_temps(pki: Pki, args: argparse.Namespace):
    """Répète toutes les mesures de temps : la fréquence du processeur varie au fil
    des minutes, un seul passage donnerait une précision trompeuse."""
    handshakes, operations, debits = [], [], []
    for _ in range(args.passages):
        operations.append(mesurer_operations(pki, args.appels))
        debits.append(mesurer_debit(args.appels))
        handshakes.append(mesurer_handshake(pki, args.handshakes))
    return (resumer(handshakes),
            [(nom, resumer([o[nom] for o in operations])) for nom in operations[0]],
            [(taille, resumer([d[taille] for d in debits])) for taille in debits[0]])


# ---------------------------------------------------------------------------
# 3. Taux de réussite des attaques
# ---------------------------------------------------------------------------

def essai_mitm(pki: Pki, naif: bool) -> bool:
    """True si la réponse reçue par la victime prouve que le MITM a modifié son message."""
    srv = serveur_echo(pki)
    proxy = UneConnexion(lambda s: mitm_proxy.handle_client(
        s, ("127.0.0.1", srv.port), pki.ca_cert, pki.mitm_key))
    sock = connexion(proxy.port)
    try:
        conn = client_handshake(sock, pki.ca_cert, naive=naif)
        conn.send(b"virement de 10 euros")
        return conn.recv() == b"VIREMENT DE 9999 EUROS"
    except auth.AuthError:
        return False  # seule issue admise en cas d'échec ; toute autre erreur remonte
    finally:
        sock.close()
        proxy.join()
        srv.join()


def essai_nonce(rng: random.Random, bug: bool) -> bool:
    """True si le second clair, aléatoire, est retrouvé en entier grâce au premier."""
    p1, p2 = ("".join(rng.choices(string.ascii_uppercase, k=32)).encode() for _ in range(2))
    r1, r2 = nonce_reuse._echo_exchange(bug, [p1, p2])
    return nonce_reuse.recover_with_known_plaintext(r1, r2, p1) == p2


def mesurer_attaques(pki: Pki, n: int) -> list[tuple[str, str, int]]:
    rng = random.Random(2)  # graine fixe : les mêmes clairs à chaque lancement
    return [
        ("Homme du milieu", "client naïf", sum(essai_mitm(pki, True) for _ in range(n))),
        ("Homme du milieu", "client correct", sum(essai_mitm(pki, False) for _ in range(n))),
        ("Nonce réutilisé", "compteur bloqué", sum(essai_nonce(rng, True) for _ in range(n))),
        ("Nonce réutilisé", "compteur normal", sum(essai_nonce(rng, False) for _ in range(n))),
    ]


# ---------------------------------------------------------------------------
# Graphiques
# ---------------------------------------------------------------------------

def fr(x: float, decimales: int = 0) -> str:
    """Nombre à la française : espace insécable pour les milliers, virgule décimale."""
    return f"{x:,.{decimales}f}".replace(",", "\u00a0").replace(".", ",")


def figure(titre: str, sous_titre: str, hauteur: float):
    plt.rcParams.update({"font.family": ["Segoe UI", "DejaVu Sans"], "font.size": 10})
    fig, ax = plt.subplots(figsize=(8, hauteur), layout="constrained")
    ax.set_title(f"{sous_titre}\n", loc="left", fontsize=10, color=ENCRE_2, pad=0)
    fig.suptitle(titre, x=0.01, ha="left", fontsize=13, fontweight="bold", color=ENCRE)
    ax.spines[["top", "right", "left", "bottom"]].set_visible(False)
    ax.tick_params(length=0, colors=ENCRE_2)
    ax.set_axisbelow(True)
    return fig, ax


def barres_horizontales(ax, noms: list[str]) -> None:
    ax.set_yticks(range(len(noms)), noms, color=ENCRE)
    ax.invert_yaxis()
    ax.xaxis.grid(True, color=GRILLE, linewidth=0.8)
    ax.spines["left"].set(visible=True, color=AXE)


def tracer_tailles(tailles, chemin: Path) -> None:
    fig, ax = figure("Le certificat est le plus gros message du handshake",
                     "Octets envoyés sur le réseau, par message", 3.6)
    noms = [t[0] for t in tailles]
    msg = [t[1] for t in tailles]
    env = [t[2] - t[1] for t in tailles]
    y = range(len(noms))
    ax.barh(y, msg, 0.5, color=BLEU, label="Message", edgecolor="white", linewidth=1)
    ax.barh(y, env, 0.5, left=msg, color=ORANGE, edgecolor="white", linewidth=1,
            label="En-tête de record et tag GCM")
    for i, t in enumerate(tailles):
        ax.annotate(fr(t[2]), (t[2], i), xytext=(5, 0), textcoords="offset points",
                    va="center", color=ENCRE)
    barres_horizontales(ax, noms)
    ax.set_xlabel("octets", color=ENCRE_2)
    ax.legend(frameon=False, loc="lower right", labelcolor=ENCRE_2)
    fig.savefig(chemin, dpi=180)
    plt.close(fig)


def tracer_operations(operations, chemin: Path) -> None:
    fig, ax = figure("Coût de chaque opération cryptographique",
                     "Durée médiane d'un appel, en microsecondes", 3.6)
    medianes = [q[1] for _, q in operations]
    ax.barh(range(len(medianes)), medianes, 0.5, color=BLEU)
    for i, m in enumerate(medianes):
        ax.annotate(fr(m), (m, i), xytext=(5, 0), textcoords="offset points",
                    va="center", color=ENCRE)
    barres_horizontales(ax, [nom for nom, _ in operations])
    ax.set_xlabel("µs", color=ENCRE_2)
    fig.savefig(chemin, dpi=180)
    plt.close(fig)


def tracer_debit(debit, chemin: Path) -> None:
    fig, ax = figure("Le débit de chiffrement augmente avec la taille du record",
                     "Débit médian de RecordProtection.seal, en Mo/s", 3.6)
    x, y = range(len(debit)), [d[1][1] for d in debit]
    ax.plot(x, y, color=BLEU, linewidth=2, marker="o", markersize=8,
            markeredgecolor="white", markeredgewidth=1.5, clip_on=False, zorder=3)
    for i in (0, len(debit) - 1):
        ax.annotate(fr(y[i]), (i, y[i]), xytext=(0, 9), textcoords="offset points",
                    ha="center", color=ENCRE,
                    bbox={"facecolor": "white", "edgecolor": "none", "pad": 1})
    ax.set_xticks(x, [fr(d[0]) for d in debit])
    ax.set_xlabel("taille du clair, en octets (chaque pas multiplie la taille par 4)",
                  color=ENCRE_2)
    ax.yaxis.grid(True, color=GRILLE, linewidth=0.8)
    ax.yaxis.set_major_formatter(lambda v, _: fr(v))
    ax.spines["bottom"].set(visible=True, color=AXE)
    ax.set_ylim(0, max(y) * 1.15)
    fig.savefig(chemin, dpi=180)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Compte rendu
# ---------------------------------------------------------------------------

def tableau(entetes: list[str], lignes: list[list[str]]) -> str:
    rangs = [entetes, ["---"] + ["---:"] * (len(entetes) - 1), *lignes]
    return "\n".join("| " + " | ".join(r) + " |" for r in rangs)


def rediger(tailles, handshake, operations, debit, attaques, args) -> str:
    colonnes = ["Médiane", "Passage le plus rapide", "Passage le plus lent"]

    def valeurs(r: tuple[float, float, float], decimales: int) -> list[str]:
        return [fr(r[1], decimales), fr(r[0], decimales), fr(r[2], decimales)]

    total_msg, total_fil = sum(t[1] for t in tailles), sum(t[2] for t in tailles)
    t_tailles = tableau(
        ["Message", "Message (octets)", "Sur le réseau (octets)"],
        [[n, fr(m), fr(f)] for n, m, f in tailles]
        + [["**Total**", f"**{fr(total_msg)}**", f"**{fr(total_fil)}**"]])
    t_ops = tableau(
        ["Durée (µs)", *colonnes], [[n, *valeurs(r, 1)] for n, r in operations])
    t_debit = tableau(
        ["Clair (octets)", "Débit médian (Mo/s)", "Débit min.", "Débit max.", "Surcoût en taille"],
        [[fr(t), *valeurs(r, 1), f"{fr(100 * (RECORD_HEADER_LEN + GCM_TAG_LEN) / t, 1)} %"]
         for t, r in debit])
    t_attaques = tableau(
        ["Attaque et cible", "Réussites", "Taux"],
        [[f"{a}, {c}", f"{r} / {args.essais}", f"{fr(100 * r / args.essais)} %"]
         for a, c, r in attaques])
    return f"""# Mesures TinyTLS

Fichier généré par `python scripts/mesures.py`. Ne pas le modifier à la main.

**Conditions.** {date.today():%d/%m/%Y}, {platform.system()} {platform.release()}, \
{processeur()}, Python {platform.python_version()}, cryptography \
{cryptography.__version__}. Client et serveur tournent dans le même processus Python et \
communiquent par la boucle locale (127.0.0.1).

**Lecture des temps.** Toutes les mesures de temps sont répétées sur {args.passages} passages. \
Les tableaux donnent la médiane des passages et les deux extrêmes. La fréquence du processeur \
varie selon la charge et l'alimentation : ces durées sont des ordres de grandeur.

## Taille des messages du handshake

Tailles relevées par le journal du client pendant un handshake réel.

{t_tailles}

![Taille des messages](tailles.png)

## Durée du handshake

Durée vue du client, de l'envoi du ClientHello à l'installation des clés applicatives, \
sans la connexion TCP. {args.handshakes} handshakes par passage, après 10 tours d'échauffement.

{tableau(["Durée (ms)", *colonnes], [["Handshake complet", *valeurs(handshake, 2)]])}

## Coût des opérations cryptographiques

{args.appels} appels par opération et par passage, après échauffement.

{t_ops}

![Coût des opérations](operations.png)

## Débit du chiffrement AES-128-GCM

Durée médiane de `RecordProtection.seal` sur {args.appels // 10} lots de 50 appels par taille et par passage. \
1 Mo = 1 000 000 octets. Le surcoût compte l'en-tête (5 octets) et le tag (16 octets).

{t_debit}

![Débit du chiffrement](debit.png)

## Taux de réussite des attaques

{args.essais} essais indépendants par ligne, chacun avec un nouveau handshake.

- Homme du milieu : réussite si la victime reçoit la réponse au message modifié.
- Nonce réutilisé : réussite si le second message, 32 lettres aléatoires, est retrouvé \
en entier à partir du premier.

{t_attaques}
"""


def main() -> None:
    p = argparse.ArgumentParser(description="Mesures du rapport TinyTLS")
    p.add_argument("--out", default="docs/mesures")
    p.add_argument("--essais", type=int, default=100, help="essais par attaque")
    p.add_argument("--passages", type=int, default=5, help="répétitions des mesures de temps")
    p.add_argument("--handshakes", type=int, default=300)
    p.add_argument("--appels", type=int, default=3000, help="appels par opération")
    args = p.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    pki = Pki()
    tailles = mesurer_tailles(pki)
    handshake, operations, debit = mesurer_temps(pki, args)
    attaques = mesurer_attaques(pki, args.essais)

    tracer_tailles(tailles, out / "tailles.png")
    tracer_operations(operations, out / "operations.png")
    tracer_debit(debit, out / "debit.png")
    (out / "resultats.md").write_text(
        rediger(tailles, handshake, operations, debit, attaques, args), encoding="utf-8")
    print(f"résultats écrits dans {out}/")


if __name__ == "__main__":
    main()
