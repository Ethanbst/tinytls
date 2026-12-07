"""Authentification du serveur : certificats Ed25519 et CertificateVerify (brique 3).

Modèle de confiance de TinyTLS (volontairement minimal) :
    - une petite autorité (CA) Ed25519 auto-signée, que le client connaît ;
    - un certificat serveur Ed25519 signé par cette CA, pour le nom « localhost ».

Les fonctions de GÉNÉRATION sont fournies (c'est de l'outillage). Les
VÉRIFICATIONS et la signature du CertificateVerify sont à écrire.

Rôle C (authentification / attaques).
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey,
                                                               Ed25519PublicKey)
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID

from .constants import ED25519_SIG_LEN, HASH_LEN

# RFC 8446 §4.4.3 : 64 espaces | chaîne de contexte | 0x00 | haché de transcription
CV_PREFIX = b"\x20" * 64
CV_CONTEXT_SERVER = b"TLS 1.3, server CertificateVerify"


class AuthError(Exception):
    """Certificat refusé ou signature invalide : le handshake doit s'arrêter."""


# ---------------------------------------------------------------------------
# Génération (fournie)
# ---------------------------------------------------------------------------

def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def generate_ca(cn: str = "TinyTLS CA", days: int = 365) -> tuple[Ed25519PrivateKey, x509.Certificate]:
    """Crée une CA Ed25519 auto-signée."""
    key = Ed25519PrivateKey.generate()
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, algorithm=None)  # Ed25519 : pas d'algorithme de hachage séparé
    )
    return key, cert


def generate_server_cert(ca_key: Ed25519PrivateKey, ca_cert: x509.Certificate,
                         cn: str = "localhost", days: int = 30
                         ) -> tuple[Ed25519PrivateKey, x509.Certificate]:
    """Crée une clé serveur Ed25519 et son certificat signé par la CA."""
    key = Ed25519PrivateKey.generate()
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(ca_key, algorithm=None)
    )
    return key, cert


def save_key(key: Ed25519PrivateKey, path: str | Path) -> None:
    Path(path).write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))


def save_cert(cert: x509.Certificate, path: str | Path) -> None:
    Path(path).write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def load_key(path: str | Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise AuthError("la clé n'est pas une clé Ed25519")
    return key


def load_cert(path: str | Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(Path(path).read_bytes())


def cert_to_der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def cert_from_der(der: bytes) -> x509.Certificate:
    return x509.load_der_x509_certificate(der)


# ---------------------------------------------------------------------------
# Vérification du certificat (à écrire)
# ---------------------------------------------------------------------------

def verify_server_certificate(cert_der: bytes, ca_cert: x509.Certificate,
                              expected_name: str = "localhost") -> x509.Certificate:
    """Vérifie le certificat reçu et le renvoie s'il est acceptable.

    TODO (rôle C), lever AuthError à la moindre anomalie :
      1. l'émetteur (issuer) est bien le sujet de la CA ;
      2. la signature du certificat est valide sous la clé publique de la CA
         (ca_cert.public_key().verify(cert.signature, cert.tbs_certificate_bytes)) ;
      3. la date courante est dans [not_valid_before_utc, not_valid_after_utc] ;
      4. le nom attendu figure dans le CN ou dans le SubjectAlternativeName ;
      5. la clé publique est bien une clé Ed25519.
    """
    try:
        cert = cert_from_der(cert_der)
    except ValueError as exc:
        raise AuthError(f"certificat illisible : {exc}") from exc

    # 1. Émetteur
    if cert.issuer != ca_cert.subject:
        raise AuthError(f"émetteur inconnu : {cert.issuer.rfc4514_string()}")

    # 2. Signature de la CA (le nom seul ne prouve rien : n'importe qui peut
    #    créer une CA qui s'appelle « TinyTLS CA »)
    if cert.signature_algorithm_oid != SignatureAlgorithmOID.ED25519:
        raise AuthError("le certificat n'est pas signé avec Ed25519")
    ca_public = ca_cert.public_key()
    if not isinstance(ca_public, Ed25519PublicKey):
        raise AuthError("la clé de la CA n'est pas une clé Ed25519")
    try:
        ca_public.verify(cert.signature, cert.tbs_certificate_bytes)
    except InvalidSignature as exc:
        raise AuthError("signature de la CA invalide") from exc

    # 3. Période de validité
    now = dt.datetime.now(dt.timezone.utc)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        raise AuthError("certificat hors de sa période de validité")

    # 4. Nom : si le SAN existe, lui seul fait foi (RFC 6125 §6.4.4) ;
    #    sinon on se rabat sur le CN. Les noms DNS ne sont pas sensibles à la casse.
    expected = expected_name.lower()
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names = san.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        names = [str(attr.value)
                 for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    if expected not in (n.lower() for n in names):
        raise AuthError(f"le certificat n'est pas valable pour « {expected_name} »")

    # 5. Clé publique du serveur
    if not isinstance(cert.public_key(), Ed25519PublicKey):
        raise AuthError("la clé du certificat n'est pas une clé Ed25519")

    return cert


# ---------------------------------------------------------------------------
# CertificateVerify (à écrire)
# ---------------------------------------------------------------------------

def certificate_verify_content(transcript_hash: bytes) -> bytes:
    """Octets réellement signés : CV_PREFIX | CV_CONTEXT_SERVER | 0x00 | haché.

    Le haché est celui de la transcription de ClientHello à Certificate inclus.
    Question pour les diapos : à quoi servent les 64 espaces et la chaîne de contexte ?

    """
    if len(transcript_hash) != HASH_LEN:
        raise ValueError(f"haché de transcription de {len(transcript_hash)} octets "
                         f"(attendu {HASH_LEN})")
    return CV_PREFIX + CV_CONTEXT_SERVER + b"\x00" + transcript_hash


def sign_certificate_verify(server_key: Ed25519PrivateKey, transcript_hash: bytes) -> bytes:
    """Signature Ed25519 (64 octets) du contenu ci-dessus."""
    return server_key.sign(certificate_verify_content(transcript_hash))


def verify_certificate_verify(cert: x509.Certificate, signature: bytes,
                              transcript_hash: bytes) -> None:
    """Vérifie la signature avec la clé publique du certificat.

    Lever AuthError si elle est invalide (attraper InvalidSignature).
    C'est CETTE vérification que le client « naïf » saute, et que l'homme du
    milieu exploite.
    """
    public = cert.public_key()
    if not isinstance(public, Ed25519PublicKey):
        raise AuthError("la clé du certificat n'est pas une clé Ed25519")
    if len(signature) != ED25519_SIG_LEN:
        raise AuthError(f"signature de {len(signature)} octets (attendu {ED25519_SIG_LEN})")
    try:
        public.verify(signature, certificate_verify_content(transcript_hash))
    except InvalidSignature as exc:
        raise AuthError("CertificateVerify invalide") from exc
