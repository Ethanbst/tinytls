# TinyTLS

Un TLS 1.3 simplifié, construit de zéro puis attaqué.
Projet de Cryptographie avancée (M. Dehbi), sujet n°2.

Un client et un serveur dialoguent sur une socket TCP locale avec un
handshake inspiré de la RFC 8446 (X25519, Ed25519, HKDF-SHA256, AES-128-GCM),
puis échangent des données chiffrées. On attaque ensuite l'implémentation :
homme du milieu contre un client qui ignore CertificateVerify, et nonce GCM
réutilisé.

Le format exact des messages est dans [docs/protocole.md](docs/protocole.md).

## Installation

```bash
python -m venv .venv
source .venv/bin/activate          # Windows : .venv\Scripts\activate
pip install -r requirements.txt
python scripts/gen_certs.py        # CA, certificat serveur et clé de l'attaquant dans certs/
```

## Tests

```bash
pytest
```

Tous les tests doivent passer, sans aucun test sauté. Les vecteurs de test
viennent des RFC 5869 (HKDF) et 8448 (traces TLS 1.3).

## Démo

```bash
# Terminal 1 : serveur d'écho
python -m tinytls.server

# Terminal 2 : client, avec le journal annoté des octets
python -m tinytls.client "bonjour"

# Attaque 1 : homme du milieu
python -m attacks.mitm_proxy --listen 4444 --target 4433
python -m tinytls.client --port 4444 --naif "virement de 10 euros"   # lu et modifié
python -m tinytls.client --port 4444               # refusé : CertificateVerify invalide

# Attaque 2 : nonce GCM répété
python -m attacks.nonce_reuse
```

## Arborescence

```
tinytls/
  constants.py     types de messages, tailles                    (fourni)
  transport.py     records sur socket TCP                         (fourni)
  connection.py    envoi/réception en clair ou chiffré            (fourni)
  messages.py      Hello, X25519, format des messages             brique 1
  keyschedule.py   HKDF, HKDF-Expand-Label, transcription SHA-256 brique 2
  auth.py          certificats Ed25519, CertificateVerify         brique 3
  finished.py      Finished (HMAC)                                brique 3
  record.py        AES-GCM, nonce = IV xor seq                    brique 4
  journal.py       journal annoté des octets                      brique 5
  client.py        handshake client + CLI                         (déroulé fourni)
  server.py        handshake serveur + serveur d'écho             (déroulé fourni)
attacks/
  mitm_proxy.py    proxy homme du milieu
  nonce_reuse.py   xor de deux chiffrés sous le même nonce
scripts/gen_certs.py
tests/             un fichier par brique + bout en bout + attaques
docs/protocole.md
```

`client.py` et `server.py` déroulent le handshake en appelant les briques dans
l'ordre. Toute la cryptographie se trouve dans les briques.

## Répartition proposée (3 personnes)

Le sujet prévoit 4 personnes ; à 3, chacun prend une brique du socle et une
partie de la démo. À valider ensemble.

| Rôle | Fichiers | Tests à faire passer | Diapos / démo |
|------|----------|----------------------|---------------|
| **A. Transport, record, journal** | `messages.py` (Hello, X25519), `record.py`, `journal.py` | `test_messages.py` (Hello/X25519), `test_record.py` | Format des messages, AES-GCM et nonce, trace annotée |
| **B. Calendrier de clés, Finished** | `keyschedule.py`, `finished.py` | `test_keyschedule.py`, `test_finished.py` | HKDF, schéma du calendrier, rôle de la transcription |
| **C. Authentification, attaques** | `auth.py`, `messages.py` (Certificate/CV), `attacks/` | `test_auth.py`, `test_attacks.py` | Certificats, CertificateVerify, démo MITM et nonce |

`test_handshake.py` passe quand A, B et C ont fini : c'est le jalon commun.

Ordre conseillé : A et B en parallèle (ils ne dépendent de rien), C commence
par `auth.py` puis attaque une fois le handshake complet.

## Extension réalisée : échange hybride X25519 + ML-KEM-768

Le client peut remplacer l'échange X25519 seul par l'échange hybride
X25519 + ML-KEM-768 (même construction que le groupe `X25519MLKEM768` des
navigateurs). Le serveur accepte les deux modes sans option.

```bash
python -m tinytls.client --hybride "bonjour"   # avec le serveur ci-dessus
python scripts/mesures_hybride.py              # tailles et temps, les deux modes
```

Explications et résultats : [docs/rapport_extension_hybride.md](docs/rapport_extension_hybride.md)
et [docs/mesures/hybride.md](docs/mesures/hybride.md). Tests : `tests/test_hybride.py`.

Les deux autres extensions proposées par le sujet n'ont pas été faites :
comparaison avec `openssl s_client`, Wireshark et `SSLKEYLOGFILE`, et reprise
de session par clé pré-partagée (PSK).

## Conventions

- Une branche par fonctionnalité, PR relue par un autre membre avant fusion.
- `pytest` doit passer, sans test sauté.
- Ne jamais committer `certs/` ni de clés : c'est dans `.gitignore`.
