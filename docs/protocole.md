# Protocole TinyTLS

TinyTLS reprend la structure de TLS 1.3 (RFC 8446) avec une seule suite :
X25519, Ed25519, HKDF-SHA256, AES-128-GCM. Pas d'extensions, pas de
négociation, pas de PSK, pas de HelloRetryRequest.

## Record

```
type (1) | 0x0303 (2) | longueur (2) | payload
```

| type | valeur |
|------|--------|
| alert | 21 |
| handshake | 22 |
| application_data | 23 |

Un record porte un seul message de handshake. Après le ServerHello, le
payload est `AES-GCM(clé, nonce, clair, aad = en-tête de 5 octets)` et se
termine par un tag de 16 octets.

Écart volontaire avec TLS 1.3 : le vrai type est laissé dans l'en-tête (TLS 1.3
le cache dans le clair chiffré et met toujours 23 à l'extérieur).

## Messages de handshake

```
msg_type (1) | longueur (3) | corps
```

| Message | type | corps |
|---------|------|-------|
| ClientHello | 1 | random (32) \| key_share X25519 (32) |
| ServerHello | 2 | random (32) \| key_share X25519 (32) |
| Certificate | 11 | longueur (3) \| certificat X.509 DER |
| CertificateVerify | 15 | longueur (2) \| signature Ed25519 (64) |
| Finished | 20 | verify_data (32) |

### Extension : échange hybride X25519 + ML-KEM-768

Si le client est lancé avec `--hybride`, seuls les key_share changent :

| Message | corps |
|---------|-------|
| ClientHello | random (32) \| clé publique ML-KEM-768 (1184) \| key_share X25519 (32) |
| ServerHello | random (32) \| chiffré ML-KEM-768 (1088) \| key_share X25519 (32) |

Le serveur reconnaît le mode à la taille du key_share du ClientHello (32 ou
1216 octets) et répond dans le même mode. Le secret d'entrée de HKDF-Extract
devient `secret ML-KEM (32) | secret X25519 (32)` ; le reste du calendrier est
identique. Détails : `docs/rapport_extension_hybride.md`.

## Déroulé et transcription

```
C -> S  ClientHello                 en clair
S -> C  ServerHello                 en clair
        -- handshake_secret, *_hs_traffic  (haché CH..SH)
S -> C  {Certificate}
S -> C  {CertificateVerify}         signe le haché CH..Certificate
S -> C  {Finished}                  HMAC sur le haché CH..CertificateVerify
        -- master_secret, *_ap_traffic     (haché CH..Finished serveur)
C -> S  {Finished}                  HMAC sur le haché CH..Finished serveur
        -- bascule sur les clés applicatives
<-->    [application_data]
```

La transcription est la concaténation des messages de handshake complets
(en-tête de 4 octets inclus, en clair), sans les en-têtes de record.

## Calendrier de clés

Voir l'en-tête de `tinytls/keyschedule.py`. Les tests vérifient les valeurs
de la RFC 8448 §3 (early secret, derived, handshake secret).

## Nonce

```
nonce = iv XOR seq    (seq sur 64 bits, aligné à droite sur 12 octets)
```

Un compteur par sens, remis à 0 à chaque changement de clé.
