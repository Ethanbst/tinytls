"""Handshake TinyTLS : transcription, machines à états client et serveur."""

from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives import serialization

from . import messages as m
from . import tinycert
from .constants import (
    ALERT_BAD_CERTIFICATE,
    ALERT_BAD_RECORD_MAC,
    ALERT_DECODE_ERROR,
    ALERT_DECRYPT_ERROR,
    ALERT_HANDSHAKE_FAILURE,
    ALERT_LEVEL_FATAL,
    ALERT_NAMES,
    ALERT_UNEXPECTED_MESSAGE,
    CIPHER_SUITE,
    CT_ALERT,
    CT_APPLICATION_DATA,
    CT_HANDSHAKE,
    CV_CONTEXT_SERVER,
    GROUP_X25519,
    HT_CLIENT_HELLO,
    HT_SERVER_HELLO,
    SIG_ED25519,
)
from .key_schedule import KeySchedule, finished_key, traffic_keys
from .record import BadRecordMac


class TLSError(Exception):
    """Erreur qui met fin à la connexion. alert = code envoyé ou reçu."""

    def __init__(self, alert: int, message: str):
        super().__init__(message)
        self.alert = alert

    @property
    def alert_name(self) -> str:
        return ALERT_NAMES.get(self.alert, str(self.alert))


class HandshakeError(TLSError):
    """Nous avons détecté un problème et envoyé une alerte."""


class PeerAlert(TLSError):
    """L'autre côté nous a envoyé une alerte."""


class Transcript:
    def __init__(self) -> None:
        self._h = hashlib.sha256()

    def update(self, msg: bytes) -> None:
        self._h.update(msg)

    def digest(self) -> bytes:
        return self._h.copy().digest()


# --- Outils communs ---------------------------------------------------------

def _x25519_public(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def cv_signed_content(transcript_hash: bytes) -> bytes:
    return b"\x20" * 64 + CV_CONTEXT_SERVER + b"\x00" + transcript_hash


def compute_verify_data(base_secret: bytes, transcript_hash: bytes) -> bytes:
    return hmac.new(finished_key(base_secret), transcript_hash, hashlib.sha256).digest()


def send_alert(record, description: int) -> None:
    payload = bytes([ALERT_LEVEL_FATAL, description])
    trace = getattr(record, "trace", None)
    if trace:
        trace.message("send", "Alert", payload, [
            ("level", 0, 1, "2 (fatal)"),
            ("description", 1, 1, f"{description} ({ALERT_NAMES.get(description, '?')})"),
        ])
    try:
        record.send(CT_ALERT, payload)
    except Exception:
        pass


def _fail(record, alert: int, message: str) -> HandshakeError:
    send_alert(record, alert)
    return HandshakeError(alert, message)


def _send_hs(record, raw: bytes) -> None:
    trace = getattr(record, "trace", None)
    if trace:
        name, fields = m.describe(raw)
        trace.message("send", name, raw, fields)
    record.send(CT_HANDSHAKE, raw)


def _recv_typed(record) -> tuple[int, bytes]:
    try:
        content_type, data = record.recv()
    except BadRecordMac as exc:
        raise _fail(record, ALERT_BAD_RECORD_MAC, "tag GCM invalide") from exc
    if content_type == CT_ALERT:
        desc = data[1] if len(data) >= 2 else 0
        trace = getattr(record, "trace", None)
        if trace:
            trace.message("recv", "Alert", data, [
                ("level", 0, 1, str(data[0]) if data else "?"),
                ("description", 1, 1, f"{desc} ({ALERT_NAMES.get(desc, '?')})"),
            ])
        raise PeerAlert(desc, f"alerte reçue : {ALERT_NAMES.get(desc, desc)}")
    return content_type, data


def _recv_hs(record) -> bytes:
    content_type, raw = _recv_typed(record)
    if content_type != CT_HANDSHAKE:
        raise _fail(record, ALERT_UNEXPECTED_MESSAGE, f"type de record inattendu : {content_type}")
    trace = getattr(record, "trace", None)
    if trace:
        name, fields = m.describe(raw)
        trace.message("recv", name, raw, fields)
    return raw


def _keylog(record, label: str, client_random: bytes, secret: bytes) -> None:
    trace = getattr(record, "trace", None)
    if trace:
        trace.keylog(label, client_random, secret)


# --- Client -----------------------------------------------------------------

def run_client(
    record,
    ca_pubkey: bytes,
    server_name: str,
    skip_cert_verify: bool = False,
    skip_ca: bool = False,
    peer_info: dict | None = None,
) -> tuple[bytes, bytes]:
    """Handshake côté client. Renvoie (c_ap, s_ap) et installe les clés applicatives.

    skip_cert_verify : n'examine pas la signature CertificateVerify (client vulnérable).
    skip_ca          : n'examine pas le certificat (signature de la CA et nom).
    peer_info        : si fourni, reçoit le certificat du serveur ("certificate").
    """
    transcript = Transcript()
    ks = KeySchedule()

    # 1. ClientHello
    eph = X25519PrivateKey.generate()
    client_random = os.urandom(32)
    ch = m.encode_client_hello(client_random, _x25519_public(eph))
    _send_hs(record, ch)
    transcript.update(ch)

    # 2. ServerHello
    sh_raw = _recv_hs(record)
    try:
        sh = m.decode_hello(sh_raw, HT_SERVER_HELLO)
    except m.DecodeError as exc:
        raise _fail(record, ALERT_DECODE_ERROR, str(exc)) from exc
    if sh.cipher_suite != CIPHER_SUITE or sh.group != GROUP_X25519:
        raise _fail(record, ALERT_HANDSHAKE_FAILURE, "suite ou groupe non pris en charge")
    transcript.update(sh_raw)
    ecdhe = eph.exchange(X25519PublicKey.from_public_bytes(sh.public_key))
    c_hs, s_hs = ks.handshake(ecdhe, transcript.digest())
    _keylog(record, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", client_random, c_hs)
    _keylog(record, "SERVER_HANDSHAKE_TRAFFIC_SECRET", client_random, s_hs)
    record.set_write_keys(*traffic_keys(c_hs))
    record.set_read_keys(*traffic_keys(s_hs))

    # 3. Certificate
    cert_raw = _recv_hs(record)
    try:
        cert_bytes = m.decode_certificate(cert_raw)
        cert = tinycert.parse(cert_bytes)
    except (m.DecodeError, tinycert.CertError) as exc:
        raise _fail(record, ALERT_DECODE_ERROR, str(exc)) from exc
    if not skip_ca:
        try:
            tinycert.verify(cert_bytes, ca_pubkey, server_name)
        except tinycert.CertError as exc:
            raise _fail(record, ALERT_BAD_CERTIFICATE, str(exc)) from exc
    if peer_info is not None:
        peer_info["certificate"] = cert_bytes
    transcript.update(cert_raw)
    th_cert = transcript.digest()

    # 4. CertificateVerify
    cv_raw = _recv_hs(record)
    try:
        sig_alg, signature = m.decode_certificate_verify(cv_raw)
    except m.DecodeError as exc:
        raise _fail(record, ALERT_DECODE_ERROR, str(exc)) from exc
    if not skip_cert_verify:
        if sig_alg != SIG_ED25519:
            raise _fail(record, ALERT_HANDSHAKE_FAILURE, "algorithme de signature inattendu")
        try:
            Ed25519PublicKey.from_public_bytes(cert.public_key).verify(
                signature, cv_signed_content(th_cert)
            )
        except InvalidSignature as exc:
            raise _fail(record, ALERT_DECRYPT_ERROR, "signature CertificateVerify invalide") from exc
    transcript.update(cv_raw)

    # 5. Finished du serveur
    fin_raw = _recv_hs(record)
    try:
        verify_data = m.decode_finished(fin_raw)
    except m.DecodeError as exc:
        raise _fail(record, ALERT_DECODE_ERROR, str(exc)) from exc
    expected = compute_verify_data(s_hs, transcript.digest())
    if not hmac.compare_digest(verify_data, expected):
        raise _fail(record, ALERT_DECRYPT_ERROR, "Finished du serveur invalide")
    transcript.update(fin_raw)
    th_sfin = transcript.digest()

    # 6. Secrets applicatifs
    c_ap, s_ap = ks.application(th_sfin)
    _keylog(record, "CLIENT_TRAFFIC_SECRET_0", client_random, c_ap)
    _keylog(record, "SERVER_TRAFFIC_SECRET_0", client_random, s_ap)

    # 7. Finished du client (clé de handshake client)
    cfin = m.encode_finished(compute_verify_data(c_hs, th_sfin))
    _send_hs(record, cfin)
    transcript.update(cfin)

    # 8. Bascule sur les clés applicatives
    record.set_write_keys(*traffic_keys(c_ap))
    record.set_read_keys(*traffic_keys(s_ap))
    return c_ap, s_ap


# --- Serveur ----------------------------------------------------------------

def run_server(record, cert: bytes, signing_key: Ed25519PrivateKey) -> tuple[bytes, bytes]:
    """Handshake côté serveur. Renvoie (c_ap, s_ap) et installe les clés applicatives.

    signing_key signe CertificateVerify. Ce doit être la clé privée du certificat ;
    mitm.py y passe sa propre clé pour produire une signature fausse.
    """
    transcript = Transcript()
    ks = KeySchedule()

    # 1. ClientHello
    ch_raw = _recv_hs(record)
    try:
        ch = m.decode_hello(ch_raw, HT_CLIENT_HELLO)
    except m.DecodeError as exc:
        raise _fail(record, ALERT_DECODE_ERROR, str(exc)) from exc
    if ch.cipher_suite != CIPHER_SUITE or ch.group != GROUP_X25519:
        raise _fail(record, ALERT_HANDSHAKE_FAILURE, "suite ou groupe non pris en charge")
    transcript.update(ch_raw)

    # 2. ServerHello
    eph = X25519PrivateKey.generate()
    sh = m.encode_server_hello(os.urandom(32), _x25519_public(eph))
    _send_hs(record, sh)
    transcript.update(sh)
    ecdhe = eph.exchange(X25519PublicKey.from_public_bytes(ch.public_key))
    c_hs, s_hs = ks.handshake(ecdhe, transcript.digest())
    _keylog(record, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", ch.random, c_hs)
    _keylog(record, "SERVER_HANDSHAKE_TRAFFIC_SECRET", ch.random, s_hs)
    record.set_write_keys(*traffic_keys(s_hs))
    record.set_read_keys(*traffic_keys(c_hs))

    # 3. Certificate
    cert_msg = m.encode_certificate(cert)
    _send_hs(record, cert_msg)
    transcript.update(cert_msg)

    # 4. CertificateVerify
    signature = signing_key.sign(cv_signed_content(transcript.digest()))
    cv = m.encode_certificate_verify(signature)
    _send_hs(record, cv)
    transcript.update(cv)

    # 5. Finished du serveur
    sfin = m.encode_finished(compute_verify_data(s_hs, transcript.digest()))
    _send_hs(record, sfin)
    transcript.update(sfin)
    th_sfin = transcript.digest()
    c_ap, s_ap = ks.application(th_sfin)
    _keylog(record, "CLIENT_TRAFFIC_SECRET_0", ch.random, c_ap)
    _keylog(record, "SERVER_TRAFFIC_SECRET_0", ch.random, s_ap)

    # 6. Finished du client
    fin_raw = _recv_hs(record)
    try:
        verify_data = m.decode_finished(fin_raw)
    except m.DecodeError as exc:
        raise _fail(record, ALERT_DECODE_ERROR, str(exc)) from exc
    if not hmac.compare_digest(verify_data, compute_verify_data(c_hs, th_sfin)):
        raise _fail(record, ALERT_DECRYPT_ERROR, "Finished du client invalide")
    transcript.update(fin_raw)

    # 7. Clés applicatives
    record.set_write_keys(*traffic_keys(s_ap))
    record.set_read_keys(*traffic_keys(c_ap))
    return c_ap, s_ap


# --- Données applicatives ---------------------------------------------------

def _describe_app(data: bytes) -> list[m.Field]:
    try:
        text = repr(data.decode("utf-8"))
    except UnicodeDecodeError:
        text = data.hex()
    return [("données", 0, len(data), text)]


def send_application_data(record, data: bytes) -> None:
    trace = getattr(record, "trace", None)
    if trace:
        trace.message("send", "ApplicationData", data, _describe_app(data))
    record.send(CT_APPLICATION_DATA, data)


def recv_application_data(record) -> bytes:
    content_type, data = _recv_typed(record)
    if content_type != CT_APPLICATION_DATA:
        raise _fail(record, ALERT_UNEXPECTED_MESSAGE, f"type inattendu : {content_type}")
    trace = getattr(record, "trace", None)
    if trace:
        trace.message("recv", "ApplicationData", data, _describe_app(data))
    return data
