# TinyTLS — Extension : échange hybride X25519 + ML-KEM-768

18 décembre 2026 · extension post-quantique

Cette extension remplace, sur demande, l’échange X25519 seul par un échange hybride X25519 + ML-KEM-768, puis mesure ce que cela coûte. Elle correspond à la section « Extension » de `tinytls/messages.py`, à l’option `--hybride` du client, à `tests/test_hybride.py` et à `scripts/mesures_hybride.py`. Les chiffres cités viennent de `docs/mesures/hybride.md`.

## Choix d’implémentation

- Même construction que le groupe `X25519MLKEM768` (draft-ietf-tls-ecdhe-mlkem), activé par défaut dans Chrome, Firefox et chez Cloudflare : les deux échanges sont concaténés, ML-KEM en premier
- ML-KEM-768 (FIPS 203) vient de la bibliothèque `cryptography` ; X25519, le calendrier de clés et le reste du handshake ne changent pas
- Le client choisit le mode avec `--hybride` ; le serveur accepte les deux modes sans option et reconnaît le mode à la taille du key_share reçu
- Pas de repli silencieux : un client hybride refuse un ServerHello qui ne contient qu’un partage X25519

## 1. Pourquoi un échange hybride

Un ordinateur quantique suffisamment grand casserait X25519 avec l’algorithme de Shor : il retrouverait la clé privée éphémère à partir de la clé publique, envoyée en clair dans les Hello. Il n’existe pas encore, mais un attaquant peut **enregistrer aujourd’hui** une session chiffrée et la **déchiffrer plus tard**, le jour où il en disposera. La confidentialité persistante ne protège pas contre cette attaque, puisque c’est l’échange éphémère lui-même qui tombe.

ML-KEM (anciennement Kyber) repose sur un problème de réseaux euclidiens (*Module-LWE*) pour lequel on ne connaît pas d’algorithme quantique efficace. Mais il est récent : ses implémentations ont moins de recul que celles de X25519.

L’échange hybride combine les deux. Pour retrouver le secret de session, il faut casser **X25519 et ML-KEM**. La session reste sûre tant qu’au moins l’un des deux tient.

## 2. Un KEM n’est pas un Diffie-Hellman

Avec X25519, les deux côtés font la même chose : chacun publie une clé publique et combine sa clé privée avec celle de l’autre.

Un KEM (*Key Encapsulation Mechanism*) est asymétrique :

| Étape | Qui | Opération | Résultat |
| --- | --- | --- | --- |
| 1 | Client | `generate()` | clé privée, clé publique (1 184 octets) |
| 2 | Serveur | `encapsulate(clé publique du client)` | secret (32 octets), chiffré (1 088 octets) |
| 3 | Client | `decapsulate(chiffré)` | le même secret (32 octets) |

Le serveur ne publie donc pas sa propre clé ML-KEM : il envoie un chiffré. C’est pourquoi le code a une fonction différente de chaque côté (`hybrid_client_share`, `hybrid_server_respond`, `hybrid_client_finish`), et pourquoi le serveur calcule le secret **avant** d’envoyer son ServerHello.

## 3. Format et combinaison des secrets

```
ClientHello.key_share = clé publique ML-KEM-768 (1 184) | partage X25519 (32)   = 1 216 octets
ServerHello.key_share = chiffré ML-KEM-768 (1 088)      | partage X25519 (32)   = 1 120 octets
secret                = secret ML-KEM (32)              | secret X25519 (32)    =    64 octets
```

Le secret de 64 octets prend la place du secret ECDHE à l’entrée de HKDF-Extract :

```
handshake_secret = HKDF-Extract(sel = derived, entrée = secret ML-KEM | secret X25519)
```

**Le calendrier de clés ne change pas.** HKDF-Extract accepte une entrée de n’importe quelle taille et la concentre en 32 octets uniformes. La transcription contient les deux key_share complets : les clés de handshake, le CertificateVerify et les Finished sont donc liés aux deux échanges.

**Rejet implicite.** Si le chiffré ML-KEM est modifié en transit, `decapsulate` ne lève pas d’erreur : il renvoie un secret pseudo-aléatoire. Les clés des deux côtés divergent et le premier record chiffré (Certificate) est refusé, car son tag GCM ne correspond pas. Ce choix de ML-KEM évite de renseigner l’attaquant par un message d’erreur distinct.

## 4. Ce que coûte l’hybride

Tailles sur le réseau, en-tête de record et tag GCM compris :

| Message | X25519 seul | Hybride | Écart |
| --- | ---: | ---: | ---: |
| ClientHello | 73 | 1 257 | +1 184 |
| ServerHello | 73 | 1 161 | +1 088 |
| Certificate, CertificateVerify, Finished ×2 | 495 | 495 | = |
| **Total du handshake** | **641** | **2 913** | **×4,5** |

Le ClientHello est multiplié par 17, mais il tient encore dans un seul paquet TCP sur Ethernet (1 460 octets utiles). Avec ML-KEM-1024 (clé publique de 1 568 octets), il ferait 1 641 octets et serait découpé en deux paquets.

En temps, le surcoût est faible. Les deux modes ont été mesurés dans le même lancement, sur la même machine (médiane de 5 passages de 300 handshakes) :

| | X25519 seul | Hybride |
| --- | ---: | ---: |
| Durée du handshake, vue du client | 0,68 ms | 0,90 ms |

Soit 0,22 ms de plus (+32 %). Les opérations ML-KEM-768 elles-mêmes sont rapides : 54 µs pour la paire de clés, 13 µs pour l’encapsulation et 20 µs pour la décapsulation. Les deux dernières sont plus rapides qu’un échange X25519 (21 µs). Les opérations ML-KEM ajoutent environ 90 µs au handshake. Le reste du surcoût vient sans doute du traitement de messages plus gros : copie, hachage de la transcription et journal.

**Le vrai coût de l’hybride est la taille, pas le calcul.** Sur un réseau lent ou à fortes pertes, ce sont les 2 272 octets supplémentaires qui comptent, pas les quelques dizaines de microsecondes.

Ces durées ont été mesurées sous Linux (WSL2) et ne sont pas comparables aux temps absolus de `resultats.md`, mesurés sur une autre machine.

## 5. Ce que l’hybride ne change pas

ML-KEM protège la **confidentialité** de l’échange de clés. Il ne dit rien de l’**identité** du serveur, qui repose toujours sur le certificat et la signature Ed25519 du CertificateVerify.

Les tests le vérifient : en mode hybride, l’homme du milieu trompe toujours le client naïf (« 10 euros » devient « 9999 euros ») et échoue toujours contre le client correct (`AuthError`). Pour être entièrement post-quantique, TinyTLS devrait aussi remplacer Ed25519 par une signature post-quantique comme ML-DSA (FIPS 204). C’est moins urgent : une signature n’a besoin d’être sûre qu’au moment du handshake, alors qu’un échange de clés enregistré peut être attaqué des années plus tard.

## 6. Tests

`tests/test_hybride.py` contient 16 tests :

- les deux côtés obtiennent le même secret de 64 octets, composé du secret ML-KEM puis du secret X25519 ;
- un key_share de mauvaise taille est refusé, et un ClientHello ne peut pas porter un partage de ServerHello ;
- un client hybride refuse une réponse X25519 seule ;
- un chiffré altéré donne un autre secret, et le handshake échoue au premier record chiffré ;
- handshake complet et écho en mode hybride, avec le journal qui annote la clé publique et le chiffré ML-KEM ;
- le même serveur accepte toujours les clients X25519 seul ;
- l’homme du milieu se comporte comme sans l’extension (section 5).

## Lancer l’extension

```bash
python -m tinytls.server                       # accepte les deux modes
python -m tinytls.client --hybride "bonjour"   # journal : clé publique ML-KEM-768 (1184), key_share X25519 (32)
python scripts/mesures_hybride.py              # regénère docs/mesures/hybride.md
```
