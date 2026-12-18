# TinyTLS — Rapport : échange de clés, calendrier de clés et protection des records

18 décembre 2026 · cryptographie et couche record

Cette partie décrit comment le client et le serveur passent d’un échange X25519 à des données chiffrées. Elle correspond aux fichiers `tinytls/messages.py` (X25519 et Hello), `tinytls/keyschedule.py`, `tinytls/finished.py` et `tinytls/record.py`. Les tailles citées viennent d’une exécution réelle du client et du serveur du dépôt.

## Choix d’implémentation

- Une seule suite, sans négociation : X25519, Ed25519, HKDF-SHA256, AES-128-GCM
- HKDF est écrit à la main à partir de HMAC-SHA256, sans la classe `HKDF` de la bibliothèque `cryptography`
- X25519 et AES-GCM viennent de la bibliothèque `cryptography`
- Pas de clé pré-partagée (PSK), pas de mise à jour de clé (KeyUpdate)

## 1. L’échange X25519

Chaque côté génère une paire de clés X25519 neuve à chaque connexion, puis envoie sa clé publique dans son message Hello. Les deux côtés calculent alors le même secret de 32 octets, que nous appelons le secret ECDHE.

ClientHello et ServerHello ont le même corps de 64 octets :

```
random (32) | key_share X25519 (32)
```

Les clés privées ne servent qu’une fois et ne sont jamais enregistrées. Voler plus tard la clé Ed25519 du serveur ne permet donc pas de déchiffrer une ancienne session enregistrée : c’est la confidentialité persistante (*forward secrecy*).

`compute_shared_secret` refuse deux cas : une clé publique qui ne fait pas 32 octets, et une clé publique qui conduit à un secret nul. Sans ce second contrôle, un pair malveillant pourrait imposer un secret connu d’avance.

## 2. Pourquoi dériver les clés

Le secret ECDHE n’est pas utilisé directement comme clé de chiffrement, pour trois raisons :

1. C’est une coordonnée de point sur une courbe elliptique, pas une suite d’octets uniformément aléatoire.
2. Il faut plusieurs clés : une par sens, une par phase, et une pour chaque Finished.
3. Les clés doivent dépendre de tout l’échange, et pas seulement de X25519.

HKDF (RFC 5869) répond à ces besoins en deux étapes :

| Étape | Calcul | Rôle |
| --- | --- | --- |
| Extract | `HMAC-SHA256(sel, entrée)` | Concentre l’aléa de l’entrée dans un secret uniforme de 32 octets |
| Expand | `T(i) = HMAC-SHA256(secret, T(i-1) \| info \| i)` | Produit autant d’octets que nécessaire, propres à l’usage décrit par `info` |

TLS 1.3 fixe le format de `info` avec HKDF-Expand-Label. Il contient la longueur demandée, un label préfixé par `tls13 ` et un contexte. Par exemple, pour une clé AES de 16 octets :

```
00 10 | 09 | "tls13 key" | 00
 16     9                  contexte vide
```

Deux labels différents donnent deux clés indépendantes, même à partir du même secret. C’est la séparation des clés : une clé ne sert qu’à un seul usage.

## 3. Le calendrier de clés

Le calendrier enchaîne trois Extract. Les secrets de trafic sont dérivés à partir du deuxième et du troisième.

```
            0
            |
  0 ---> Extract = early_secret
            |
         Derive-Secret("derived", "")
            |
ECDHE --> Extract = handshake_secret
            |
            +--> "c hs traffic", H(CH..SH)  = client_hs_traffic
            +--> "s hs traffic", H(CH..SH)  = server_hs_traffic
            |
         Derive-Secret("derived", "")
            |
  0 ---> Extract = master_secret
            |
            +--> "c ap traffic", H(CH..Finished serveur)  = client_ap_traffic
            +--> "s ap traffic", H(CH..Finished serveur)  = server_ap_traffic
```

La flèche verticale apporte le sel, la flèche horizontale apporte l’entrée. « 0 » désigne 32 octets nuls : sans PSK, le premier étage n’apporte aucun secret, mais nous le gardons pour suivre la RFC 8446.

Chaque secret de trafic donne ensuite une clé AES de 16 octets (label `key`) et un IV de 12 octets (label `iv`).

**Le rôle de la transcription.** `H(...)` est le haché SHA-256 de tous les messages de handshake échangés, en-têtes de 4 octets compris. Si un attaquant modifie un seul octet d’un Hello, le client et le serveur n’obtiennent pas le même haché, donc pas les mêmes clés. Le premier record chiffré est alors rejeté.

**Le contexte de « derived ».** Pour ce label, le contexte est `SHA-256("")`, et non une chaîne vide. La confusion ne provoque aucune erreur visible si les deux côtés la commettent : seule la comparaison avec la RFC la révèle.

## 4. Le calcul du Finished

Le Finished confirme que les deux côtés possèdent les mêmes secrets et ont vu les mêmes messages :

```
finished_key = HKDF-Expand-Label(secret de handshake de l'émetteur, "finished", "", 32)
verify_data  = HMAC-SHA256(finished_key, H(transcription))
```

Le secret de handshake de l’émetteur sert déjà à produire sa clé AES et son IV. Le label `finished` donne au HMAC sa propre clé.

Le récepteur recalcule `verify_data` et le compare avec `hmac.compare_digest`. Un simple `==` peut s’arrêter au premier octet différent : le temps de réponse indiquerait alors combien d’octets sont corrects. `compare_digest` est conçu pour que sa durée ne dépende pas de l’endroit où se trouve la différence.

Le rapport sur l’authentification explique pourquoi Finished ne suffit pas à prouver l’identité du serveur.

## 5. La protection des records

Après le ServerHello, chaque message est chiffré avec AES-128-GCM, qui assure à la fois la confidentialité et l’intégrité :

```
en-tête (5) : type (1) | 0x0303 (2) | longueur (2)
charge utile : AES-GCM(clé, nonce, message, AAD = en-tête) = chiffré | tag (16)
```

### Le nonce

```
nonce = iv XOR seq
```

`seq` vaut 0 après chaque installation de clé et augmente de 1 à chaque record. Avec l’IV de la trace de la RFC 8448, les trois premiers nonces sont :

| seq | nonce |
| --- | --- |
| 0 | `5d313eb2671276ee13000b30` |
| 1 | `5d313eb2671276ee13000b31` |
| 2 | `5d313eb2671276ee13000b32` |

Chaque sens a sa clé, son IV et son compteur. Le client et le serveur n’utilisent donc jamais le même couple (clé, nonce).

Le numéro de séquence n’est pas transmis : chaque côté tient son propre compte. Un record rejoué, supprimé ou déplacé est déchiffré avec un mauvais nonce, et son tag est refusé.

Un nonce répété sous la même clé détruit cette protection. Le rapport sur les attaques le démontre avec l’option `freeze_seq`.

### L’en-tête authentifié

L’en-tête circule en clair, mais il entre dans le calcul du tag en tant que donnée associée (AAD). Un attaquant ne peut donc pas faire passer des données applicatives pour un message de handshake en changeant le type : le record est rejeté. `test_en_tete_authentifie` vérifie ce cas.

### Le coût en octets

| Message | En clair | Sur le réseau |
| --- | --- | --- |
| ClientHello, ServerHello | 68 | 73 (en-tête de record seul) |
| CertificateVerify | 70 | 91 |
| Finished | 36 | 57 |
| « bonjour » | 7 | 28 |

Un record chiffré coûte toujours 21 octets de plus que son contenu : 5 pour l’en-tête et 16 pour le tag.

## 6. Vérification

Deux programmes qui partagent la même erreur se comprennent quand même. Nous avons donc comparé nos résultats à des valeurs publiées :

| Valeur | Référence | Contrôle |
| --- | --- | --- |
| HKDF Extract et Expand | RFC 5869, cas 1 | Test automatique |
| `early_secret`, `derived`, `handshake_secret` | RFC 8448 §3 | Test automatique |
| `master_secret`, clé et IV du serveur | RFC 8448 §3 | Contrôle manuel |
| `finished_key` et `verify_data` du serveur | RFC 8448 §3 | Contrôle manuel |
| Secret partagé X25519 | RFC 7748 §6.1 | Contrôle manuel |

Les tests couvrent aussi les refus : chiffré modifié, en-tête modifié, mauvaise clé ou mauvaise transcription pour le Finished, et Hello de mauvaise taille. Les 53 tests du dépôt passent, dont un handshake complet suivi d’un échange chiffré.

## 7. Écarts avec TLS 1.3

- **Type de contenu visible.** TLS 1.3 chiffre le vrai type du record et annonce toujours « données applicatives ». TinyTLS le laisse dans l’en-tête : un observateur distingue donc les messages de handshake des données.
- **Pas de bourrage.** La taille exacte de chaque message est visible.
- **Pas de renouvellement de clé.** La RFC 8446 (§5.5) limite AES-GCM à environ 2^24,5 records de taille maximale par clé, et prévoit KeyUpdate pour en changer. TinyTLS n’a pas ce mécanisme, ce qui suffit pour des sessions de démonstration mais pas pour un usage réel.
- **Pas d’extensions ni de négociation.** Une trace TinyTLS n’est donc pas lisible par un client TLS 1.3 standard.
