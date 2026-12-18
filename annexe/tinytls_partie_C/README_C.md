# TinyTLS — partie C (réseau, trace, authentification, MITM)

## Installation (une fois)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python scripts/gen_keys.py          # crée keys/ : CA, certificat du serveur, certificat du proxy
python -m pytest -q                 # 26 tests
```

## Démo 1 — session normale (2 terminaux)

```bash
python scripts/server.py
python scripts/client.py --trace - --keylog keylog.txt
```

Le client fait le handshake, envoie 3 messages chiffrés et reçoit 3 réponses.
`--trace -` affiche la trace annotée champ par champ ; `--trace fichier.txt` l'écrit dans un fichier.

## Démo 2 — homme du milieu (3 terminaux)

```bash
python scripts/server.py --port 4434            # le vrai serveur, derrière le proxy
python attacks/mitm.py --mode real-cert         # le proxy écoute sur 4433
python scripts/client.py --skip-cert-verify     # client vulnérable : « 10 € » devient « 99 € »
python scripts/client.py                        # client correct : alerte decrypt_error
```

Scénario 2 : relancer le proxy avec `--mode own-cert`.

| Mode du proxy | Client correct | `--skip-cert-verify` | `--skip-ca` |
| --- | --- | --- | --- |
| `real-cert` (vrai certificat, CertificateVerify faux) | refuse : `decrypt_error` | **piégé** | refuse : `decrypt_error` |
| `own-cert` (certificat d'une fausse CA, signature correcte) | refuse : `bad_certificate` | refuse : `bad_certificate` | **piégé** |

Options utiles : `--replace "10 €=99 €"` (réécriture appliquée client → serveur),
`--trace -` (le proxy affiche les records déchiffrés des deux côtés).

## Livrables déjà générés (dossier docs/)

- `trace_session.txt` : trace annotée d'une session complète, vue du client
- `keylog_session.txt` : les 4 secrets de cette session au format SSLKEYLOGFILE
- `captures_mitm.txt` : les terminaux client, proxy et serveur pour les 4 cas du tableau
- `trace_mitm_scenario1.txt` : trace du proxy pendant l'attaque réussie (déchiffrement, réécriture)

## Fichiers

| Fichier | Contenu |
| --- | --- |
| `tinytls/transport.py` | `Transport` : `send_bytes`, `recv_exact`, `connect`, `listen`, `accept` |
| `tinytls/trace.py` | `Trace` : `message()`, `record()`, `keylog()`, `note()` |
| `tinytls/handshake.py` | `run_client`, `run_server`, `Transcript`, CertificateVerify, Finished, alertes |
| `tinytls/tinycert.py` | mini-CA, émission et vérification des certificats |
| `tinytls/messages.py` | encodage, décodage et description champ par champ des messages |
| `tinytls/record.py`, `key_schedule.py`, `hkdf.py` | couche record AES-GCM et calendrier de clés |
| `scripts/server.py`, `scripts/client.py`, `scripts/gen_keys.py` | CLI |
| `attacks/mitm.py` | proxy MITM, deux scénarios |
| `tests/` | 26 tests pytest, dont le calendrier de clés comparé à la RFC 8448 |

## Choix figés dans ce code

- Un message de handshake par record.
- La CA signe `name_len || name || clé publique`.
- Alertes : `level (1) || description (1)`, niveau 2 (fatal). `decrypt_error` (51) pour une
  signature ou un Finished faux, `bad_record_mac` (20) pour un tag invalide,
  `bad_certificate` (42) pour un certificat refusé.
- `finished_key` dérive de `s_hs` côté serveur et de `c_hs` côté client.
- `run_client` accepte en plus `skip_ca` et `peer_info` (le proxy y récupère le vrai certificat).
