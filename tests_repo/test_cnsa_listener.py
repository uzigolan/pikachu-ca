import configparser
import logging
import os
import ssl
import subprocess
import sys
from types import SimpleNamespace

import pytest

import cnsa_https
from openssl_utils import cnsa_listener_enabled


def test_invalid_listener_switch_does_not_stop_existing_listeners(caplog):
    config = configparser.ConfigParser()
    config.read_dict({"CNSA_HTTPS": {"enabled": "invalid"}})
    assert not cnsa_listener_enabled(config, logging.getLogger("test-cnsa"))
    assert "listener disabled" in caplog.text


def test_tls_policy_requires_positive_and_negative_handshakes(monkeypatch):
    results = iter([
        ({"version": "TLSv1.3", "cipher": cnsa_https.CIPHER}, SimpleNamespace(returncode=0, stderr=b"")),
        ({"error": SimpleNamespace(reason="NO_SUITABLE_KEY_SHARE")}, SimpleNamespace(returncode=1, stderr=b"")),
        ({"error": SimpleNamespace(reason="NO_SHARED_CIPHER")}, SimpleNamespace(returncode=1, stderr=b"")),
        ({"error": SimpleNamespace(reason="NO_SUITABLE_SIGNATURE_ALGORITHM")}, SimpleNamespace(returncode=1, stderr=b"")),
    ])
    calls = []

    def probe(*args):
        calls.append(args)
        return next(results)

    monkeypatch.setattr(cnsa_https, "_probe", probe)
    cnsa_https.verify_tls_policy(object(), "example.test")
    assert [call[2] for call in calls] == ["MLKEM1024", "X25519", "MLKEM1024", "MLKEM1024"]
    assert calls[2][3] == "TLS_AES_128_GCM_SHA256"
    assert calls[3][4] == "rsa_pss_rsae_sha256"


def test_tls_policy_rejects_successful_classical_handshake(monkeypatch):
    success = ({"version": "TLSv1.3", "cipher": cnsa_https.CIPHER}, SimpleNamespace(returncode=0, stderr=b""))
    monkeypatch.setattr(cnsa_https, "_probe", lambda *args: success)
    with pytest.raises(RuntimeError, match="did not reject classical group"):
        cnsa_https.verify_tls_policy(object(), "example.test")


def test_tls_policy_rejects_unproven_negative_handshake(monkeypatch):
    success = ({"version": "TLSv1.3", "cipher": cnsa_https.CIPHER}, SimpleNamespace(returncode=0, stderr=b""))
    failure = ({"error": ConnectionResetError("connection reset")}, SimpleNamespace(returncode=1, stderr=b""))
    results = iter([success, failure])
    monkeypatch.setattr(cnsa_https, "_probe", lambda *args: next(results))
    with pytest.raises(RuntimeError, match="did not reject classical group"):
        cnsa_https.verify_tls_policy(object(), "example.test")


def test_missing_certificate_is_rejected():
    config = configparser.ConfigParser()
    config.read_dict({"CNSA_HTTPS": {"ssl_cert": ""}})
    with pytest.raises(ValueError, match="ssl_cert"):
        cnsa_https.create_context(config)


def test_context_rejects_extra_tls13_ciphers(tmp_path, monkeypatch):
    config = configparser.ConfigParser()
    fields = {"server_name": "example.test"}
    for field in ("ssl_cert", "ssl_key", "intermediate_cert", "root_cert"):
        path = tmp_path / field
        path.write_text("test", encoding="ascii")
        fields[field] = str(path)
    config.read_dict({"CNSA_HTTPS": fields})
    monkeypatch.setattr(cnsa_https.subprocess, "run", lambda *args, **kwargs: None)

    class Context:
        options = 0

        def load_cert_chain(self, certfile, keyfile):
            pass

        def get_ciphers(self):
            return [
                {"protocol": "TLSv1.3", "name": cnsa_https.CIPHER},
                {"protocol": "TLSv1.3", "name": "TLS_AES_128_GCM_SHA256"},
            ]

    monkeypatch.setattr(cnsa_https.ssl, "SSLContext", lambda _: Context())
    with pytest.raises(RuntimeError, match="cipher policy was not applied"):
        cnsa_https.create_context(config)


@pytest.mark.skipif(sys.platform != "win32", reason="Development host lacks Rocky Linux OpenSSL configuration")
def test_unsupported_host_refuses_to_listen():
    env = os.environ.copy()
    env["OPENSSL_CONF"] = str(cnsa_https.POLICY)
    env["CNSA_PARENT_PID"] = str(os.getpid())
    process = subprocess.run(
        [sys.executable, str(cnsa_https.ROOT / "cnsa_https.py")],
        env=env, capture_output=True, text=True, timeout=15,
    )
    assert process.returncode != 0
    assert "requires the Rocky Linux OpenSSL system configuration" in process.stderr


def test_probe_exercises_real_tls_handshakes(tmp_path):
    cert = tmp_path / "test.crt"
    key = tmp_path / "test.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
        check=True, capture_output=True, timeout=30,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(cert), str(key))
    context.set_ecdh_curve("X25519")
    result, process = cnsa_https._probe(
        context, "localhost", "X25519", cnsa_https.CIPHER, "rsa_pss_rsae_sha256"
    )
    assert process.returncode == 0, (result, process.stderr.decode(errors="replace"))
    assert result["version"] == "TLSv1.3"
    assert result["cipher"] == cnsa_https.CIPHER

    result, process = cnsa_https._probe(
        context, "localhost", "P-256", cnsa_https.CIPHER, "rsa_pss_rsae_sha256"
    )
    assert process.returncode != 0
    assert result["error"].reason in ("NO_SUITABLE_KEY_SHARE", "NO_SHARED_GROUP", "NO_SUITABLE_GROUPS")

    result, process = cnsa_https._probe(
        context, "localhost", "X25519", cnsa_https.CIPHER, "ecdsa_secp256r1_sha256"
    )
    assert process.returncode != 0
    assert result["error"].reason in (
        "NO_SUITABLE_SIGNATURE_ALGORITHM", "NO_SHARED_SIGNATURE_ALGORITHMS",
        "NO_SUITABLE_SIGNATURE_SCHEME",
    )
