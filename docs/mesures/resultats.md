# Mesures TinyTLS

Fichier généré par `python scripts/mesures.py`. Ne pas le modifier à la main.

**Conditions.** 18/12/2026, Windows 11, 13th Gen Intel(R) Core(TM) i7-1360P, Python 3.13.14, cryptography 51.0.1. Client et serveur tournent dans le même processus Python et communiquent par la boucle locale (127.0.0.1).

**Lecture des temps.** Toutes les mesures de temps sont répétées sur 5 passages. Les tableaux donnent la médiane des passages et les deux extrêmes. La fréquence du processeur varie selon la charge et l'alimentation : ces durées sont des ordres de grandeur.

## Taille des messages du handshake

Tailles relevées par le journal du client pendant un handshake réel.

| Message | Message (octets) | Sur le réseau (octets) |
| --- | ---: | ---: |
| ClientHello | 68 | 73 |
| ServerHello | 68 | 73 |
| Certificate | 269 | 290 |
| CertificateVerify | 70 | 91 |
| Finished (serveur) | 36 | 57 |
| Finished (client) | 36 | 57 |
| **Total** | **547** | **641** |

![Taille des messages](tailles.png)

## Durée du handshake

Durée vue du client, de l'envoi du ClientHello à l'installation des clés applicatives, sans la connexion TCP. 300 handshakes par passage, après 10 tours d'échauffement.

| Durée (ms) | Médiane | Passage le plus rapide | Passage le plus lent |
| --- | ---: | ---: | ---: |
| Handshake complet | 1,93 | 1,85 | 2,25 |

## Coût des opérations cryptographiques

3000 appels par opération et par passage, après échauffement.

| Durée (µs) | Médiane | Passage le plus rapide | Passage le plus lent |
| --- | ---: | ---: | ---: |
| Paire de clés X25519 | 58,0 | 53,1 | 94,1 |
| Secret partagé X25519 | 47,0 | 42,0 | 75,9 |
| Calendrier de clés complet | 78,0 | 72,9 | 133,7 |
| Vérification du certificat | 166,4 | 151,6 | 234,2 |
| Signature CertificateVerify | 47,9 | 42,7 | 66,1 |
| Vérification CertificateVerify | 136,7 | 125,0 | 196,2 |
| Vérification du Finished | 8,1 | 7,5 | 11,4 |

![Coût des opérations](operations.png)

## Débit du chiffrement AES-128-GCM

Durée médiane de `RecordProtection.seal` sur 300 lots de 50 appels par taille et par passage. 1 Mo = 1 000 000 octets. Le surcoût compte l'en-tête (5 octets) et le tag (16 octets).

| Clair (octets) | Débit médian (Mo/s) | Débit min. | Débit max. | Surcoût en taille |
| --- | ---: | ---: | ---: | ---: |
| 16 | 4,2 | 2,8 | 4,5 | 131,2 % |
| 64 | 16,6 | 11,4 | 17,7 | 32,8 % |
| 256 | 61,9 | 47,0 | 69,2 | 8,2 % |
| 1 024 | 229,7 | 181,0 | 246,8 | 2,1 % |
| 4 096 | 761,3 | 616,3 | 832,5 | 0,5 % |
| 16 384 | 1 855,3 | 1 633,7 | 2 034,3 | 0,1 % |

![Débit du chiffrement](debit.png)

## Taux de réussite des attaques

100 essais indépendants par ligne, chacun avec un nouveau handshake.

- Homme du milieu : réussite si la victime reçoit la réponse au message modifié.
- Nonce réutilisé : réussite si le second message, 32 lettres aléatoires, est retrouvé en entier à partir du premier.

| Attaque et cible | Réussites | Taux |
| --- | ---: | ---: |
| Homme du milieu, client naïf | 100 / 100 | 100 % |
| Homme du milieu, client correct | 0 / 100 | 0 % |
| Nonce réutilisé, compteur bloqué | 100 / 100 | 100 % |
| Nonce réutilisé, compteur normal | 0 / 100 | 0 % |
