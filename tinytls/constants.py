"""Constantes partagées par tous les modules (types de messages, tailles).

Les valeurs reprennent celles de la RFC 8446 quand elles existent, pour que la
trace TinyTLS reste comparable à une vraie capture Wireshark.
"""

# --- Couche record (RFC 8446 §5.1) ---------------------------------------
CONTENT_ALERT = 21
CONTENT_HANDSHAKE = 22
CONTENT_APPLICATION_DATA = 23

LEGACY_VERSION = b"\x03\x03"  # « TLS 1.2 » sur le fil, comme en vrai TLS 1.3
RECORD_HEADER_LEN = 5          # type (1) | version (2) | longueur (2)
MAX_RECORD_LEN = 2**14 + 256

# --- Messages de handshake (RFC 8446 §4) ----------------------------------
HS_CLIENT_HELLO = 1
HS_SERVER_HELLO = 2
HS_CERTIFICATE = 11
HS_CERTIFICATE_VERIFY = 15
HS_FINISHED = 20

HANDSHAKE_HEADER_LEN = 4       # type (1) | longueur (3)

HS_NAMES = {
    HS_CLIENT_HELLO: "ClientHello",
    HS_SERVER_HELLO: "ServerHello",
    HS_CERTIFICATE: "Certificate",
    HS_CERTIFICATE_VERIFY: "CertificateVerify",
    HS_FINISHED: "Finished",
}

CONTENT_NAMES = {
    CONTENT_ALERT: "alert",
    CONTENT_HANDSHAKE: "handshake",
    CONTENT_APPLICATION_DATA: "application_data",
}

# --- Tailles cryptographiques ---------------------------------------------
RANDOM_LEN = 32        # aléa du ClientHello / ServerHello
X25519_KEY_LEN = 32    # partage de clé X25519 (clé publique brute)
ED25519_SIG_LEN = 64   # signature Ed25519 (CertificateVerify)
HASH_LEN = 32          # SHA-256
AES_KEY_LEN = 16       # AES-128-GCM
GCM_IV_LEN = 12        # IV « statique » dérivé du secret de trafic
GCM_TAG_LEN = 16

# --- Extension : échange hybride X25519 + ML-KEM-768 (FIPS 203) ------------
MLKEM768_PK_LEN = 1184       # clé publique d'encapsulation ML-KEM-768
MLKEM768_CT_LEN = 1088       # chiffré ML-KEM-768
MLKEM768_SS_LEN = 32         # secret partagé ML-KEM-768
HYBRID_CLIENT_SHARE_LEN = MLKEM768_PK_LEN + X25519_KEY_LEN   # 1216
HYBRID_SERVER_SHARE_LEN = MLKEM768_CT_LEN + X25519_KEY_LEN   # 1120

# --- Défauts réseau -------------------------------------------------------
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 4433
