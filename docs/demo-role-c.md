# Démo du rôle C : authentification et attaques

Durée visée : environ 6 minutes. Tout se lance depuis `~/m2/tinytls`, venv activé
(`source .venv/bin/activate`), certificats générés (`python scripts/gen_certs.py`).

Prérequis : le rôle A doit être terminé (X25519 et Hello dans `messages.py`).
Sans lui, aucune commande ci-dessous ne fonctionne.

Disposition : 3 terminaux côte à côte, police assez grande pour être lue au fond de la salle.

| Terminal | Rôle |
|---|---|
| T1 | vrai serveur |
| T2 | proxy de l'homme du milieu |
| T3 | client |

---

## 0. Le handshake normal (≈ 1 min)

T1 :
```bash
python -m tinytls.server
```
T3 :
```bash
python -m tinytls.client "bonjour"
```

**À montrer** : dans le journal du client, `ClientHello` et `ServerHello` passent en
clair, puis `Certificate`, `CertificateVerify` et `Finished` sont chiffrés, et la réponse est `BONJOUR`.

**À dire** : le certificat dit *qui* est le serveur. Le `CertificateVerify` prouve
qu'il possède la clé privée de ce certificat et qu'il a vu *ce* handshake-ci,
parce qu'il signe le haché de la transcription.

Arrêter T1 (Ctrl+C) et passer à la suite.

---

## 1. Attaque 1 : homme du milieu (≈ 3 min)

T1 :
```bash
python -m tinytls.server --quiet
```
T2 :
```bash
python -m attacks.mitm_proxy --listen 4444 --target 4433
```

### 1a. Contre un client naïf (il ne vérifie pas `CertificateVerify`)

T3 :
```bash
python -m tinytls.client --port 4444 --naif --quiet "virement de 10 euros"
```
Résultat attendu dans T3 : `réponse : VIREMENT DE 9999 EUROS`.

**À montrer dans T2** :
```
MITM : victime acceptée, la clé de session est connue du MITM
MITM lit C->S : b'virement de 10 euros'
MITM modifie C->S : b'virement de 9999 euros'
```

**À dire** : le MITM présente le *vrai* certificat du serveur. Le contrôle de chaîne
et de nom passe donc. Il signe en revanche le `CertificateVerify` avec *sa* clé. Le
client naïf ne vérifie pas cette signature : il a établi des clés avec le MITM,
qui lit et modifie tout.

### 1b. Contre un client correct

T3 :
```bash
python -m tinytls.client --port 4444 --quiet "virement de 10 euros"
```
Résultat attendu dans T3 : `AuthError: CertificateVerify invalide`. Le handshake
échoue et aucune donnée ne part.

**À dire** : la signature est vérifiée avec la clé publique du certificat, c'est-à-dire celle
du vrai serveur. Or le MITM n'a pas la clé privée correspondante.

**Question probable du jury** : « Pourquoi le MITM ne renvoie-t-il pas simplement le
`CertificateVerify` du vrai serveur ? »
Réponse : ce message signe le haché de la transcription, donc les aléas et les partages
X25519 de *cette* connexion. Les deux handshakes (victime↔MITM et MITM↔serveur)
n'ont ni les mêmes aléas ni les mêmes partages : la signature du vrai serveur ne
correspond pas à la transcription vue par la victime.

Arrêter T1 et T2.

---

## 2. Attaque 2 : nonce GCM réutilisé (≈ 2 min)

T3 :
```bash
python -m attacks.nonce_reuse
```

**À montrer** :
- avec `freeze_seq=True` : `C1 xor C2 = P1 xor P2` → `égaux ? True`, puis
  `P2 retrouvé = b'CODE CARTE: 1234 5678'` à partir de P1 seul ;
- avec `freeze_seq=False` : `égaux ? False`, le xor ne révèle rien.

**À dire** : GCM est un mode compteur, C = P xor flux(clé, nonce). Avec le même
nonce, le flux est identique, donc les deux flux s'annulent dans C1 xor C2. Un
observateur *passif* qui connaît un clair (un en-tête de protocole, par exemple)
retrouve l'autre sans la clé. En TLS 1.3, `nonce = iv xor seq` garantit qu'un
nonce ne sert qu'une fois par clé. Bonus : la réutilisation permet aussi de
retrouver la clé H de GHASH et de forger des tags.

Variante en direct, si le temps le permet (client et serveur doivent tous les deux avoir le bug) :
```bash
python -m tinytls.server --port 4435 --freeze-seq          # T1
python -m tinytls.client --port 4435 --freeze-seq "aaaa" "bbbb"   # T3
```

---

## Avant la soutenance

- [ ] `pytest` : 0 test sauté.
- [ ] Répétition complète des trois parties, chronométrée.
- [ ] Le client correct (1b) affiche une trace Python complète avant l'`AuthError`.
      Soit on la laisse (elle montre la ligne exacte qui refuse), soit on attrape
      l'exception dans `client.main()` pour n'afficher qu'une ligne propre.
- [ ] Dans T2, le refus du client correct apparaît comme
      `ConnectionResetError`, parce que le client ferme sans envoyer d'alerte. Le
      préciser à l'oral, ou faire envoyer une alerte par le client
      (`conn.send_alert()`) avant de fermer.
