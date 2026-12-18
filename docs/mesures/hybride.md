# Mesures de l'extension : échange hybride X25519 + ML-KEM-768

Fichier généré par `python scripts/mesures_hybride.py`. Ne pas le modifier à la main.

**Conditions.** 18/12/2026, Linux 6.18.58.1-microsoft-standard-WSL2, 13th Gen Intel(R) Core(TM) i7-13700K, Python 3.12.3, cryptography 51.0.1. Les deux modes sont mesurés dans le même lancement : comparer les lignes entre elles, pas avec `resultats.md`, mesuré sur une autre machine. Temps répétés sur 5 passages (médiane des passages et extrêmes).

## Taille des messages du handshake

Le key_share passe de 32 octets à 1 216 (clé publique ML-KEM 1 184 + X25519 32) dans le ClientHello, et à 1 120 (chiffré ML-KEM 1 088 + X25519 32) dans le ServerHello. Les autres messages ne changent pas. En-tête de record (5 octets) et, pour les messages chiffrés, tag GCM (16 octets) compris.

| Message (octets sur le réseau) | X25519 seul | Hybride X25519 + ML-KEM-768 | Écart |
| --- | ---: | ---: | ---: |
| ClientHello | 73 | 1 257 | +1 184 |
| ServerHello | 73 | 1 161 | +1 088 |
| Certificate | 290 | 290 | = |
| CertificateVerify | 91 | 91 | = |
| Finished (serveur) | 57 | 57 | = |
| Finished (client) | 57 | 57 | = |
| **Total** | **641** | **2 913** | **+2 272** (×4,5) |

Le ClientHello passe de 73 à 1 257 octets (×17,2). Il tient toujours dans un seul record (maximum 16 640 octets) et dans un seul paquet TCP sur un réseau Ethernet (1 460 octets utiles).

![Tailles, X25519 seul et hybride](hybride_tailles.png)

## Durée du handshake

De l'envoi du ClientHello à l'installation des clés applicatives, sans la connexion TCP. 300 handshakes par passage et par mode, après 10 tours d'échauffement.

| Durée du handshake (ms) | Médiane | Passage le plus rapide | Passage le plus lent |
| --- | ---: | ---: | ---: |
| X25519 seul | 0,68 | 0,68 | 0,71 |
| Hybride X25519 + ML-KEM-768 | 0,90 | 0,88 | 0,93 |

## Coût des opérations d'échange de clés

3000 appels par opération et par passage, après échauffement.

| Durée (µs) | Médiane | Passage le plus rapide | Passage le plus lent |
| --- | ---: | ---: | ---: |
| X25519 : paire de clés | 20,9 | 20,1 | 21,0 |
| X25519 : secret partagé | 21,3 | 20,4 | 21,4 |
| ML-KEM-768 : paire de clés | 54,3 | 52,3 | 54,3 |
| ML-KEM-768 : encapsulation | 13,0 | 12,4 | 13,0 |
| ML-KEM-768 : décapsulation | 19,7 | 19,0 | 19,8 |
| Hybride, client : ClientHello | 88,3 | 87,2 | 91,1 |
| Hybride, serveur : réponse | 64,7 | 63,9 | 66,8 |
| Hybride, client : secret | 40,3 | 39,8 | 41,5 |
