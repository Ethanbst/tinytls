"""Constantes du protocole TinyTLS (sous-ensemble figé de la RFC 8446)."""

# Couche record
CT_ALERT = 21
CT_HANDSHAKE = 22
CT_APPLICATION_DATA = 23
LEGACY_VERSION = 0x0303
RECORD_HEADER_LEN = 5
MAX_RECORD_LEN = 2**14 + 256
TAG_LEN = 16

CONTENT_TYPE_NAMES = {
    CT_ALERT: "alert",
    CT_HANDSHAKE: "handshake",
    CT_APPLICATION_DATA: "application_data",
}

# Messages de handshake
HT_CLIENT_HELLO = 1
HT_SERVER_HELLO = 2
HT_CERTIFICATE = 11
HT_CERTIFICATE_VERIFY = 15
HT_FINISHED = 20

HANDSHAKE_NAMES = {
    HT_CLIENT_HELLO: "ClientHello",
    HT_SERVER_HELLO: "ServerHello",
    HT_CERTIFICATE: "Certificate",
    HT_CERTIFICATE_VERIFY: "CertificateVerify",
    HT_FINISHED: "Finished",
}

# Suite, groupe et signature imposés
CIPHER_SUITE = 0x1301  # TLS_AES_128_GCM_SHA256
GROUP_X25519 = 0x001D
SIG_ED25519 = 0x0807

KEY_LEN = 16
IV_LEN = 12
HASH_LEN = 32

# Alertes
ALERT_LEVEL_FATAL = 2
ALERT_UNEXPECTED_MESSAGE = 10
ALERT_BAD_RECORD_MAC = 20
ALERT_HANDSHAKE_FAILURE = 40
ALERT_BAD_CERTIFICATE = 42
ALERT_DECODE_ERROR = 50
ALERT_DECRYPT_ERROR = 51

ALERT_NAMES = {
    ALERT_UNEXPECTED_MESSAGE: "unexpected_message",
    ALERT_BAD_RECORD_MAC: "bad_record_mac",
    ALERT_HANDSHAKE_FAILURE: "handshake_failure",
    ALERT_BAD_CERTIFICATE: "bad_certificate",
    ALERT_DECODE_ERROR: "decode_error",
    ALERT_DECRYPT_ERROR: "decrypt_error",
}

# Chaîne signée par CertificateVerify (RFC 8446 §4.4.3)
CV_CONTEXT_SERVER = b"TLS 1.3, server CertificateVerify"
