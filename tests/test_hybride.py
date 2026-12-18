"""Extension : échange hybride X25519 + ML-KEM-768."""

import io
import socket

import pytest

from tinytls import auth, messages as m
from tinytls.client import client_handshake
from tinytls.constants import (HYBRID_CLIENT_SHARE_LEN, HYBRID_SERVER_SHARE_LEN,
                               MLKEM768_CT_LEN, MLKEM768_PK_LEN)
from tinytls.journal import Journal
from tinytls.record import RecordError

from .test_attacks import _start_mitm


# --- Échange de clés seul ---------------------------------------------------

def test_meme_secret_de_64_octets_des_deux_cotes():
    key, client_share = m.hybrid_client_share()
    server_share, server_secret = m.hybrid_server_respond(client_share)
    assert len(client_share) == HYBRID_CLIENT_SHARE_LEN == 1216
    assert len(server_share) == HYBRID_SERVER_SHARE_LEN == 1120
    client_secret = m.hybrid_client_finish(key, server_share)
    assert client_secret == server_secret and len(client_secret) == 64


def test_le_secret_contient_les_deux_echanges():
    """Les 32 derniers octets sont le secret X25519 : on le recalcule à part."""
    key, client_share = m.hybrid_client_share()
    server_share, secret = m.hybrid_server_respond(client_share)
    x_secret = m.compute_shared_secret(key.x25519, server_share[MLKEM768_CT_LEN:])
    assert secret[32:] == x_secret
    assert secret[:32] == key.mlkem.decapsulate(server_share[:MLKEM768_CT_LEN])


def test_deux_echanges_donnent_deux_secrets_differents():
    k1, s1 = m.hybrid_client_share()
    k2, s2 = m.hybrid_client_share()
    assert m.hybrid_server_respond(s1)[1] != m.hybrid_server_respond(s2)[1]


@pytest.mark.parametrize("taille", [32, HYBRID_CLIENT_SHARE_LEN - 1, HYBRID_CLIENT_SHARE_LEN + 1])
def test_partage_client_de_mauvaise_taille_refuse(taille):
    with pytest.raises(m.DecodeError):
        m.hybrid_server_respond(bytes(taille))


def test_partage_serveur_de_mauvaise_taille_refuse():
    key, _ = m.hybrid_client_share()
    with pytest.raises(m.DecodeError):
        m.hybrid_client_finish(key, bytes(32))   # réponse X25519 seule : pas de repli


def test_chiffre_mlkem_altere_donne_un_autre_secret():
    """Rejet implicite de ML-KEM : pas d'erreur, mais un secret différent."""
    key, client_share = m.hybrid_client_share()
    server_share, server_secret = m.hybrid_server_respond(client_share)
    altere = bytes([server_share[0] ^ 1]) + server_share[1:]
    assert m.hybrid_client_finish(key, altere) != server_secret


def test_mode_choisi_par_la_taille_du_partage_client():
    _, x_pub = m.client_key_share(hybrid=False)
    _, h_pub = m.client_key_share(hybrid=True)
    assert len(m.server_key_exchange(x_pub)[0]) == 32
    assert len(m.server_key_exchange(h_pub)[0]) == HYBRID_SERVER_SHARE_LEN


# --- Format des Hello ----------------------------------------------------------

def test_hello_hybride_aller_retour():
    rnd = bytes(32)
    ch_share, sh_share = bytes(HYBRID_CLIENT_SHARE_LEN), bytes(HYBRID_SERVER_SHARE_LEN)
    assert m.parse_client_hello(m.build_client_hello(rnd, ch_share)).key_share == ch_share
    assert m.parse_server_hello(m.build_server_hello(rnd, sh_share)).key_share == sh_share


def test_hello_hybride_tailles_croisees_refusees():
    """Un ClientHello ne peut pas porter un partage de ServerHello, et inversement."""
    rnd = bytes(32)
    with pytest.raises(m.DecodeError):
        m.parse_client_hello(m.encode_handshake(1, rnd + bytes(HYBRID_SERVER_SHARE_LEN)))
    with pytest.raises(m.DecodeError):
        m.parse_server_hello(m.encode_handshake(2, rnd + bytes(HYBRID_CLIENT_SHARE_LEN)))


# --- Handshake complet -------------------------------------------------------

def test_handshake_hybride_et_echo(pki, echo_server):
    srv = echo_server()
    out = io.StringIO()
    journal = Journal("client", out=out)
    conn = client_handshake(socket.create_connection(("127.0.0.1", srv.port)),
                            pki["ca_cert"], journal=journal, hybrid=True)
    conn.send(b"bonjour post-quantique")
    assert conn.recv() == b"BONJOUR POST-QUANTIQUE"
    conn.close()
    srv.join()
    hellos = {e.label: e for e in journal.entries if e.label in ("ClientHello", "ServerHello")}
    assert len(hellos["ClientHello"].raw) == 5 + 4 + 32 + HYBRID_CLIENT_SHARE_LEN   # 1257
    assert len(hellos["ServerHello"].raw) == 5 + 4 + 32 + HYBRID_SERVER_SHARE_LEN   # 1161
    for e in journal.entries:
        assert b"".join(v for _, v in e.fields) == e.raw, e.label
    champs = {name: len(v) for e in journal.entries for name, v in e.fields}
    assert champs["clé publique ML-KEM-768"] == MLKEM768_PK_LEN
    assert champs["chiffré ML-KEM-768"] == MLKEM768_CT_LEN
    assert champs["key_share X25519"] == 32
    assert "(!)" not in out.getvalue()


def test_le_meme_serveur_accepte_encore_x25519_seul(pki, echo_server):
    srv = echo_server()
    conn = client_handshake(socket.create_connection(("127.0.0.1", srv.port)),
                            pki["ca_cert"], hybrid=False)
    conn.send(b"classique")
    assert conn.recv() == b"CLASSIQUE"
    conn.close()
    srv.join()


def test_chiffre_altere_en_transit_fait_echouer_le_handshake(pki, echo_server, monkeypatch):
    """Si le chiffré ML-KEM est modifié, les clés divergent : le Finished est refusé."""
    vrai = m.hybrid_client_finish

    def finish_sur_chiffre_altere(key, server_share):
        return vrai(key, bytes([server_share[0] ^ 1]) + server_share[1:])

    monkeypatch.setattr(m, "hybrid_client_finish", finish_sur_chiffre_altere)
    srv = echo_server()
    sock = socket.create_connection(("127.0.0.1", srv.port))
    # Les clés de handshake diffèrent : le tag GCM du premier record chiffré
    # (Certificate) est refusé.
    with pytest.raises(RecordError):
        client_handshake(sock, pki["ca_cert"], hybrid=True)
    sock.close()
    srv.join()


# --- L'hybride ne remplace pas l'authentification ------------------------------

def test_mitm_trompe_toujours_le_client_naif_hybride(pki, echo_server):
    """Le post-quantique protège la confidentialité, pas l'identité du serveur."""
    srv = echo_server()
    seen = []
    port, t = _start_mitm(pki, srv.port, seen)
    conn = client_handshake(socket.create_connection(("127.0.0.1", port)),
                            pki["ca_cert"], naive=True, hybrid=True)
    conn.send(b"virement de 10 euros")
    assert conn.recv() == b"VIREMENT DE 9999 EUROS"
    conn.close()
    t.join(5)
    assert ("C->S", b"virement de 10 euros") in seen


def test_mitm_echoue_toujours_contre_le_client_correct_hybride(pki, echo_server):
    srv = echo_server()
    port, t = _start_mitm(pki, srv.port, [])
    sock = socket.create_connection(("127.0.0.1", port))
    with pytest.raises(auth.AuthError):
        client_handshake(sock, pki["ca_cert"], hybrid=True)
    sock.close()
    t.join(5)
