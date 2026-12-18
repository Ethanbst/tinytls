# Démo TinyTLS : script complet à enregistrer

Durée totale visée : **8 à 9 minutes**. Le script couvre les trois temps forts :

| Partie | Contenu | Durée |
|---|---|---|
| 0 | Préparation (hors caméra) | – |
| 1 | Handshake normal et journal annoté des octets | ≈ 3 min 30 |
| 2 | Homme du milieu : client naïf puis client correct | ≈ 3 min |
| 3 | Nonce GCM répété | ≈ 2 min |
| 4 | Conclusion | ≈ 30 s |

Toutes les commandes ont été testées sur `main` (pytest : 53 passed, 0 skipped).
Les sorties citées ci-dessous sont celles qu'on obtient. Les octets aléatoires
(random, key_share, nonces) changent à chaque exécution.

---

## 0. Préparation (hors caméra)

Depuis la racine du dépôt :

```bash
python -m venv .venv
source .venv/bin/activate            # Windows PowerShell : .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python scripts/gen_certs.py          # → certificats écrits dans certs/ : ca.pem, server.pem, server.key, mitm.key
pytest -q                            # → 53 passed
```

> Windows : si les accents s'affichent mal dans le terminal, lancer
> `$env:PYTHONUTF8 = "1"` dans chaque terminal avant de commencer.

Disposition à l'écran : **trois terminaux côte à côte**, police grande (≥ 16 pt),
tous placés à la racine du dépôt avec le venv activé.

| Terminal | Rôle |
|---|---|
| T1 | vrai serveur |
| T2 | proxy de l'homme du milieu |
| T3 | client / attaquant |

Vérifier qu'aucun ancien serveur ne tourne encore (ports 4433, 4444 et 4435 libres).

---

## 1. Handshake normal et journal annoté (≈ 3 min 30)

T1 :
```bash
python -m tinytls.server
```
Attendu : `[server] en écoute sur 127.0.0.1:4433`.

T3 :
```bash
python -m tinytls.client "bonjour"
```
Dernière ligne attendue : `[client] réponse : BONJOUR`.

Remonter ensuite dans la sortie de T3 et commenter le journal dans l'ordre.

### 1a. ClientHello et ServerHello, en clair (≈ 1 min)

**À montrer** :
```
[client] C->S ClientHello (73 octets)
    type de record      (1) 16
    version             (2) 0303
    longueur du record  (2) 0044
    msg_type            (1) 01
    longueur            (3) 000040
    random              (32) …
    key_share X25519    (32) …
```

**À dire** : chaque champ est décodé, avec sa taille en octets puis sa valeur en
hexadécimal, et le dump brut est juste en dessous. Le record commence par le type
`16` (handshake) et la version `0303`. Ensuite viennent l'aléa de 32 octets et la
part publique X25519. Le ServerHello a exactement la même forme. Après ces deux
messages, chacun calcule le secret partagé X25519 : un observateur voit les deux
parts publiques mais ne peut pas en déduire ce secret.

### 1b. Calendrier de clés (≈ 30 s)

**À montrer** : la ligne `[client] -- clés de handshake installées`.

**À dire** : à partir du secret X25519, HKDF-Extract puis HKDF-Expand-Label
dérivent les clés de handshake. Ces clés dépendent du haché SHA-256 de la
transcription, c'est-à-dire de tout ce qui a été échangé jusqu'ici. À partir de
maintenant, tout est chiffré.

### 1c. Certificate, CertificateVerify, Finished, chiffrés (≈ 1 min 30)

**À montrer** : pour chaque message, le journal affiche d'abord le record
**chiffré**, puis le message **en clair** une fois déchiffré :
```
[client] S->C Certificate (chiffré) (290 octets)  # seq=0 nonce=…93e7
[client] S->C Certificate (clair) (269 octets)
[client] S->C CertificateVerify (chiffré) (91 octets)  # seq=1 nonce=…93e6
[client] S->C CertificateVerify (clair) (70 octets)
    signature Ed25519   (64) …
[client] S->C Finished (chiffré) (57 octets)  # seq=2 nonce=…93e5
[client] S->C Finished (clair) (36 octets)
```

**À dire** :
- **Certificate** : il contient le certificat X.509 Ed25519 du serveur, signé par
  notre CA de démo. Il dit *qui* est le serveur.
- **CertificateVerify** : c'est une signature Ed25519 du haché de la transcription. Elle
  prouve que le serveur possède la clé privée du certificat *et* qu'il a vu
  *ce* handshake-ci.
- **Finished** : un HMAC de la transcription avec une clé dérivée. Il confirme que
  les deux côtés ont vu exactement les mêmes messages.
- **Le nonce** : il suffit de regarder la fin des nonces, `…e7`, `…e6`, `…e5`. Seul le
  dernier octet change, parce que `nonce = IV xor seq` avec seq = 0, 1, 2.
  Un nonce n'est donc jamais réutilisé avec la même clé (c'est la partie 3).
- Chaque record chiffré se termine par un **tag GCM** de 16 octets : toute
  modification en transit est détectée.

### 1d. Données applicatives (≈ 30 s)

**À montrer** :
```
[client] -- clés applicatives installées
[client] C->S application_data (28 octets)  # b'bonjour' seq=0 …
    type de record      (1) 17
    chiffré             (7) …
    tag GCM             (16) …
[client] S->C application_data (28 octets)  # b'BONJOUR' seq=0 …
```

**À dire** : de nouvelles clés, dites applicatives, sont dérivées à la fin du
handshake, et le compteur seq repart à 0. Le record est de type `17`
(application_data) : 7 octets chiffrés pour « bonjour », plus le tag. Le serveur
d'écho renvoie le message en majuscules.

Arrêter T1 (Ctrl+C).

---

## 2. Attaque 1 : homme du milieu (≈ 3 min)

T1 (serveur sans journal, pour la lisibilité) :
```bash
python -m tinytls.server --quiet
```

T2 (proxy MITM, filtré sur ses propres commentaires) :
```bash
# Linux / macOS / Git Bash
python -u -m attacks.mitm_proxy --listen 4444 --target 4433 | grep --line-buffered MITM
# Windows PowerShell
python -u -m attacks.mitm_proxy --listen 4444 --target 4433 | Select-String MITM
```
Sans filtre, le proxy affiche aussi le journal complet des deux handshakes, ce qui est
trop long à l'écran. `-u` évite que Python retienne la sortie dans un tampon.
La variante PowerShell n'a pas été testée.

**À dire avant de lancer** : le MITM se place entre le client et le serveur. Il
mène un handshake avec le vrai serveur pour récupérer son certificat, et un autre
avec la victime. Il présente à la victime le *vrai* certificat, mais il ne
possède pas la clé privée correspondante : il signe donc le CertificateVerify
avec *sa propre* clé.

### 2a. Contre un client naïf, qui ne vérifie pas CertificateVerify

T3 :
```bash
python -m tinytls.client --port 4444 --naif --quiet "virement de 10 euros"
```
Attendu dans T3 :
```
[client] ATTENTION : client naïf, CertificateVerify non vérifié
[client] réponse : VIREMENT DE 9999 EUROS
```
Attendu dans T2 :
```
[mitm] -- MITM : handshake avec le vrai serveur réussi, certificat récupéré
[mitm] -- MITM : victime acceptée, la clé de session est connue du MITM
[mitm] -- MITM lit C->S : b'virement de 10 euros'
[mitm] -- MITM modifie C->S : b'virement de 9999 euros'
[mitm] -- MITM lit S->C : b'VIREMENT DE 9999 EUROS'
[mitm] -- MITM : la victime a fermé la connexion
```

**À dire** : le contrôle de la chaîne et du nom passe, puisque c'est le vrai
certificat. Mais le client naïf n'a pas vérifié la signature : il a négocié ses
clés avec le MITM. Celui-ci lit le virement, le modifie et le rechiffre. Le
client reçoit « 9999 euros » sans rien remarquer.

### 2b. Contre un client correct

T3 :
```bash
python -m tinytls.client --port 4444 --quiet "virement de 10 euros"
```
Attendu dans T3 :
```
[client] ÉCHEC DU HANDSHAKE : CertificateVerify invalide. Connexion fermée, rien n'a été envoyé.
```
Attendu dans T2 :
```
[mitm] -- MITM : handshake refusé par la victime (ProtocolError: alerte reçue du pair)
```

**À dire** : le client vérifie la signature avec la clé publique du certificat,
qui est celle du vrai serveur, et elle ne correspond pas. Il envoie une alerte et
ferme la connexion avant d'avoir envoyé la moindre donnée.

**Question probable du jury** : « Pourquoi le MITM ne recopie-t-il pas le
CertificateVerify du vrai serveur ? »
Parce que ce message signe le haché de la transcription, qui contient les aléas et
les parts X25519 de *cette* connexion. Les deux handshakes (victime↔MITM et
MITM↔serveur) ont des aléas et des parts différents. La signature du vrai serveur
ne vaut donc rien pour la transcription que voit la victime.

(Facultatif, 10 s : `python -m tinytls.client --quiet "virement de 10 euros"`
directement sur le serveur donne `réponse : VIREMENT DE 10 EUROS`.)

Arrêter T1 et T2.

---

## 3. Attaque 2 : nonce GCM répété (≈ 2 min)

T3 :
```bash
python -m attacks.nonce_reuse
```
Attendu :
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

**À dire** : GCM est un mode compteur, donc C = P xor flux(clé, nonce). Si deux records
utilisent le même nonce avec la même clé, le flux est identique et s'annule :
C1 xor C2 = P1 xor P2. Un simple observateur *passif* qui connaît un des deux
clairs, par exemple un en-tête de protocole prévisible, retrouve l'autre sans
jamais toucher à la clé. Avec `nonce = IV xor seq`, chaque record a son propre nonce et
l'égalité disparaît. Point bonus : la réutilisation de nonce livre aussi la clé
GHASH H, ce qui permet de forger des tags.

### Variante en direct (facultative, ≈ 45 s)

Client **et** serveur doivent tous les deux avoir le bug.

T1 :
```bash
python -m tinytls.server --port 4435 --freeze-seq
```
T3 :
```bash
python -m tinytls.client --port 4435 --freeze-seq "aaaa" "bbbb"
```
**À montrer** dans T3 : les deux records `application_data` du client ont le
**même** nonce, `seq=0`. On a obtenu par exemple `chiffré (4) eee7d02e` pour
« aaaa » et `ede4d32d` pour « bbbb ». Leur xor vaut `03030303`, soit exactement
`"aaaa" xor "bbbb"` (0x61 xor 0x62 = 0x03).

Arrêter T1.

---

## 4. Conclusion (≈ 30 s)

**À dire** :
- Le socle est complet : X25519, calendrier de clés HKDF, certificat Ed25519,
  CertificateVerify, Finished, AES-128-GCM avec `nonce = IV xor seq`, et un journal octet
  par octet. 53 tests passent, y compris les vecteurs des RFC 5869 et 8448.
- Il suffit d'oublier **une seule vérification** (CertificateVerify) pour que le
  MITM lise et modifie tout.
- Il suffit d'oublier **un seul incrément** (seq) pour que GCM perde sa
  confidentialité face à un attaquant passif.

---

## Check-list avant l'enregistrement

- [ ] `pytest -q` : 53 passed, 0 skipped.
- [ ] `certs/` régénéré (les certificats de démo expirent au bout de 30 jours).
- [ ] Trois terminaux à la racine, venv activé, police lisible.
- [ ] Ports 4433, 4444 et 4435 libres.
- [ ] Une répétition complète chronométrée.
