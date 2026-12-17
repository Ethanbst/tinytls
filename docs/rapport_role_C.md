# TinyTLS — Rapport : authentification du serveur et attaque MITM

17 décembre 2026 · rôle C (authentification et attaques)

Partie du rôle C (authentification et attaques), alignée sur le code du dépôt : `tinytls/auth.py`, `attacks/mitm_proxy.py` et `attacks/nonce_reuse.py`. Les sorties citées viennent d’une exécution réelle de la démo.

## Correspondance avec le code

Les détails ci-dessous sont ceux du dépôt. Le texte du rapport s’y conforme.

- Certificats X.509 Ed25519, émis par une mini-CA (`scripts/gen_certs.py`) pour le nom « localhost »
- Client vulnérable : option `--naif`, qui saute la vérification de CertificateVerify
- Ports : 4433 pour le vrai serveur d’écho, 4444 pour le proxy
- Le proxy signe son CertificateVerify avec sa propre clé (`certs/mitm.key`)
- Réécriture par le proxy : « 10 » devient « 9999 » dans le sens client vers serveur
- Un refus lève `AuthError` ; le client envoie une alerte et ferme la connexion

## 1. Pourquoi authentifier le serveur

L’échange X25519 donne au client et au serveur un secret commun, mais il ne dit pas avec qui ce secret est partagé.

Chaque côté envoie sa clé publique éphémère en clair, dans ClientHello et ServerHello. Un attaquant placé sur le chemin peut remplacer la clé du serveur par la sienne. Le client calcule alors un secret avec l’attaquant, sans pouvoir s’en rendre compte : les calculs se passent normalement.

L’échange ECDHE apporte la confidentialité face à un attaquant passif, mais rien face à un attaquant actif. TinyTLS ajoute donc trois messages, envoyés par le serveur et chiffrés avec la clé de handshake :

- **Certificate** annonce l’identité du serveur et sa clé publique Ed25519, garanties par la CA ;
- **CertificateVerify** prouve que le serveur détient la clé privée correspondante, pour cet échange précis ;
- **Finished** prouve que les deux côtés ont vu exactement les mêmes messages.

Le client authentifie le serveur. Le serveur, lui, n’authentifie pas le client : comme dans l’usage courant de TLS sur le web, n’importe quel client peut se connecter.

## 2. Le certificat X.509 et la mini-CA

Le serveur présente un certificat X.509 standard, encodé en DER, qui porte sa clé publique Ed25519. Une mini-CA Ed25519 auto-signée l’a émis pour le nom « localhost ».

| Élément du certificat | Valeur dans TinyTLS | Rôle |
| --- | --- | --- |
| Émetteur | « TinyTLS CA » | Dit quelle autorité se porte garante |
| Nom (SAN, à défaut CN) | localhost | Nom que le client s’attend à joindre |
| Clé publique | Ed25519 du serveur | Clé qui vérifiera CertificateVerify |
| Validité | 30 jours | Période pendant laquelle le certificat est accepté |
| Signature | Ed25519 de la CA | Garantit que tous les champs ci-dessus viennent de la CA |

`scripts/gen_certs.py` génère la CA, le certificat du serveur et la clé de l’attaquant dans `certs/`. Le client connaît le certificat de la CA (`certs/ca.pem`) : c’est l’équivalent du magasin de certificats racines d’un navigateur.

À la réception de Certificate, `auth.verify_server_certificate` fait cinq vérifications et lève `AuthError` à la première anomalie :

1. l’émetteur est bien le sujet de la CA ;
2. la signature de la CA est valide. Le nom de l’émetteur seul ne prouve rien : n’importe qui peut créer une CA nommée « TinyTLS CA » ;
3. la date du jour est dans la période de validité ;
4. le nom attendu figure dans le SubjectAlternativeName, ou dans le CN s’il n’y a pas de SAN ;
5. la clé publique est bien une clé Ed25519.

Ces vérifications ne suffisent pas. Un certificat est une donnée publique : n’importe qui peut le copier et le renvoyer tel quel. Il dit « ce nom va avec cette clé », mais pas « celui qui me parle détient cette clé ». C’est le rôle de CertificateVerify.

## 3. CertificateVerify : ce qui est signé et pourquoi

Le serveur signe avec sa clé privée Ed25519 un résumé de tout l’échange jusqu’au certificat. La signature fait 64 octets et porte sur la concaténation suivante :

```
64 octets 0x20  ||  "TLS 1.3, server CertificateVerify"  ||  0x00  ||  H(ClientHello ... Certificate)
```

Chaque partie a une raison d’être :

- **H(ClientHello … Certificate)** est le haché SHA-256 de la transcription. Il contient le random du client et les deux clés publiques X25519. La signature est donc liée à cette session et à cet échange ECDHE, et à aucun autre.
- **La chaîne de contexte** indique à quoi sert la signature. Une signature produite ici ne peut pas être réutilisée dans un autre usage de la même clé, par exemple un CertificateVerify côté client, qui utilise une autre chaîne.
- **Les 64 octets 0x20** viennent de la RFC 8446 (§4.4.3). Dans TLS 1.2, les données signées commençaient par le random choisi par le client, ce qui permettait d’obtenir la signature d’un message au début choisi. Ce préfixe fixe neutralise ce type d’attaque.

Côté client, `auth.verify_certificate_verify` utilise la clé publique du certificat, déjà validé par la CA. Si la signature est fausse, elle lève `AuthError` : le client envoie une alerte, ferme la connexion et n’envoie aucune donnée.

## 4. Finished : intégrité du handshake

Finished vérifie que le client et le serveur ont vu exactement la même suite de messages. Il ne prouve pas l’identité du serveur.

Chaque côté calcule une clé dédiée à partir de son secret de handshake, puis un HMAC de la transcription :

```
finished_key = HKDF-Expand-Label(secret, "finished", "", 32)
verify_data  = HMAC-SHA256(finished_key, H(transcription))
```

Le serveur part de s\_hs et couvre la transcription jusqu’à CertificateVerify. Le client part de c\_hs et couvre la transcription jusqu’au Finished du serveur.

Si un attaquant modifie un message en clair, par exemple ClientHello, les deux transcriptions divergent et le Finished ne vérifie plus. Mais un homme du milieu qui mène son propre handshake avec le client connaît le secret de handshake de cette session. Il peut donc calculer un Finished parfaitement valide. Finished protège l’intégrité de l’échange, et c’est CertificateVerify qui dit avec qui il a eu lieu.

## 5. L’attaque de l’homme du milieu

Le proxy mitm_proxy.py s’intercale entre le client et le serveur, et mène deux handshakes séparés. Face au client vulnérable, il lit et modifie tout le trafic. Face au client correct, il est détecté dès CertificateVerify.

![Le proxy mène deux handshakes et réécrit les données au passage](mitm_sequence.png)

Le vrai serveur d’écho écoute sur le port 4433, le proxy sur le 4444, et c’est ce dernier que vise le client. Avec le serveur, le proxy fait un handshake normal en jouant le client, et récupère au passage le vrai certificat. Avec le client, il joue le serveur : il envoie sa propre clé X25519 et connaît donc les clés de session de ce côté.

Il relaie le vrai certificat du serveur, qui passe la vérification de la CA. N’ayant pas la clé privée du serveur, il ne peut produire qu’un CertificateVerify faux. Son Finished, en revanche, est valide : il connaît le secret de handshake partagé avec le client.

| Client | Ce qui se passe | Résultat |
| --- | --- | --- |
| `--naif` | Le handshake réussit. Le proxy lit « virement de 10 euros » et le transmet sous la forme « virement de 9999 euros » | Le serveur d’écho répond « VIREMENT DE 9999 EUROS » |
| Correct | `verify_certificate_verify` lève `AuthError` | Alerte, connexion fermée ; le proxy note que la victime a refusé le handshake |

Si le proxy présentait son propre certificat, signé avec sa propre clé, sa signature serait correcte : c’est alors la vérification de la CA qui l’arrêterait. Les tests `test_certificat_autre_ca_refuse` et `test_certificat_meme_nom_de_ca_mais_fausse_signature` le vérifient.

Sortie de la démo, serveur sur 4433 et proxy sur 4444 :

```
$ python -m tinytls.client --port 4444 --naif --quiet "virement de 10 euros"
[client] ATTENTION : client naïf, CertificateVerify non vérifié
[client] réponse : VIREMENT DE 9999 EUROS

$ python -m tinytls.client --port 4444 --quiet "virement de 10 euros"
[client] ÉCHEC DU HANDSHAKE : CertificateVerify invalide. Connexion fermée, rien n'a été envoyé.

Terminal du proxy :
[mitm] -- MITM : handshake avec le vrai serveur réussi, certificat récupéré
[mitm] -- MITM : victime acceptée, la clé de session est connue du MITM
[mitm] -- MITM lit C->S : b'virement de 10 euros'
[mitm] -- MITM modifie C->S : b'virement de 9999 euros'
[mitm] -- MITM lit S->C : b'VIREMENT DE 9999 EUROS'
[mitm] -- MITM : handshake avec le vrai serveur réussi, certificat récupéré
[mitm] -- MITM : handshake refusé par la victime (ProtocolError: alerte reçue du pair)
```

## 6. Pourquoi TLS 1.3 empêche l’attaque

Le certificat seul ne prouve rien. C’est CertificateVerify qui prouve que le serveur détient la clé privée, et qui lie cette preuve à cet échange ECDHE précis.

L’homme du milieu a trois options, et toutes échouent face à un client correct :

1. **Relayer le vrai CertificateVerify du serveur.** Le serveur a signé sa propre transcription, qui contient sa clé X25519. Le client, lui, a reçu la clé X25519 du proxy. Les transcriptions diffèrent, donc la signature ne vérifie pas.
2. **Signer lui-même avec la clé du serveur.** Impossible : il ne possède pas la clé privée Ed25519 du serveur.
3. **Présenter son propre certificat et signer avec sa propre clé.** Sa signature est valide, mais son certificat ne porte pas la signature de la CA, ou pas le bon nom.

La sécurité repose donc sur trois éléments qui ne fonctionnent qu’ensemble : la CA garantit le lien entre un nom et une clé, CertificateVerify prouve la possession de cette clé pour cette session, et Finished garantit que l’échange n’a pas été modifié. Il suffit d’en désactiver un, comme avec l’option du client vulnérable, pour que l’attaque redevienne possible.

## 7. Deuxième attaque : nonce AES-GCM réutilisé

Si deux records sont chiffrés avec la même clé et le même nonce, un simple observateur obtient le xor des deux clairs, sans connaître la clé.

AES-GCM chiffre en mode compteur : le chiffré vaut le clair xor un flux qui ne dépend que de la clé et du nonce. Avec le même flux pour deux records, le flux s’annule :

```math
C_1 \oplus C_2 = P_1 \oplus P_2
```

TinyTLS calcule normalement le nonce comme iv xor numéro de séquence, et ce numéro augmente à chaque record. L’option `freeze_seq` (ou `--freeze-seq` sur le client et le serveur) fige ce numéro, ce qui reproduit le bug. `attacks/nonce_reuse.py` envoie deux messages au serveur d’écho, capture ses deux réponses chiffrées, retire en-têtes et tags, puis fait le xor.

Résultat de la démo, avec deux réponses du serveur :

```
=== freeze_seq=True (nonce répété : BUG) ===
C1 xor C2   = 0e00106564066102151669650b127b616e6173650a
P1 xor P2   = 0e00106564066102151669650b127b616e6173650a
égaux ?       True
P1 connu    = b'MOT DE PASSE: HUNTER2'
P2 retrouvé = b'CODE CARTE: 1234 5678'   (sans jamais connaître la clé)

=== freeze_seq=False (nonce = iv xor seq : correct) ===
égaux ?       False
Le flux de clé change à chaque record : le xor ne révèle rien.
```

Il suffit donc de connaître ou de deviner un clair, par exemple un message au format prévisible, pour lire l’autre. La réutilisation du nonce casse aussi l’authentification : avec deux tags produits sous le même nonce, on peut retrouver la clé H de GHASH et forger des messages valides (attaque « forbidden » de Joux). TLS 1.3 l’empêche en dérivant chaque nonce d’un compteur qui ne se répète jamais pour une même clé, et en changeant de clé avant que ce compteur ne déborde.
