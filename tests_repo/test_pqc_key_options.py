from types import SimpleNamespace
import os
import subprocess

import pytest
from asn1crypto import core, pem
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from flask import Flask, get_flashed_messages
from flask_login import LoginManager

import api_v1
import inspect_logic
import openssl_utils
import x509_keys
import x509_requests
from extensions import db
from x509_profiles import Profile


@pytest.fixture
def client(monkeypatch):
    app = Flask(__name__)
    app.config.update(
        TESTING=True,
        SECRET_KEY="test",
        LOGIN_DISABLED=True,
        SQLALCHEMY_DATABASE_URI="sqlite://",
    )
    db.init_app(app)
    LoginManager(app)
    app.register_blueprint(x509_keys.x509_keys_bp)
    app.register_blueprint(x509_requests.x509_requests_bp)
    app.register_blueprint(api_v1.bp)
    user = SimpleNamespace(id=1, is_active=True, is_authenticated=True, is_admin=lambda: True)
    monkeypatch.setattr(x509_keys, "current_user", user)
    monkeypatch.setattr(x509_requests, "current_user", user)
    monkeypatch.setattr(x509_keys, "feature_enabled", lambda _: True)
    monkeypatch.setattr(api_v1, "feature_enabled", lambda _: True)
    monkeypatch.setattr(api_v1, "verify_api_token", lambda _: {"user_id": 1})
    monkeypatch.setattr(api_v1, "get_user_by_id", lambda _: user)
    monkeypatch.setattr(api_v1, "log_event", lambda *args, **kwargs: None)
    with app.app_context():
        db.create_all()
        yield app.test_client()
        db.session.remove()
        db.drop_all()


@pytest.mark.parametrize("algorithm", ["mldsa87", "mlkem1024"])
def test_native_pqc_key_generation_and_kem_csr_rejection(client, algorithm, monkeypatch):
    if algorithm not in dict(x509_keys.available_pqc_choices()):
        pytest.skip(f"OpenSSL does not provide {algorithm}")
    response = client.post("/generate", data={
        "key_name": algorithm, "key_type": "PQC", "pqc_alg": algorithm,
    })
    assert response.status_code == 302
    key = x509_keys.Key.query.filter_by(name=algorithm).one()
    assert key.pqc_alg == algorithm
    assert "BEGIN PRIVATE KEY" in key.private_key
    assert "BEGIN PUBLIC KEY" in key.public_key
    assert x509_keys.check_key_supported(key) == (True, None)

    profile = Profile(
        name="csr", template_name="csr",
        content="[ req ]\ndistinguished_name = dn\nprompt = no\n[ dn ]\nCN = test\n",
    )
    db.session.add(profile)
    db.session.commit()
    data = {"csr_name": "request", "key_id": key.id, "profile_id": profile.id}
    if algorithm == "mlkem1024":
        response = client.post("/requests/generate", data=data)
        assert response.status_code == 302
        assert x509_requests.CSR.query.count() == 0
        response = client.post(
            "/api/v1/csrs/generate",
            json={"name": "bad", "key_id": key.id, "profile_id": profile.id},
            headers={"Authorization": "Bearer test"},
        )
        assert response.status_code == 400
        assert "cannot sign" in response.get_json()["error"]
        monkeypatch.setattr(x509_requests, "render_template", lambda _name, **kwargs: str(len(kwargs["keys"])))
        assert client.get("/requests/generate").get_data(as_text=True) == "0"
    else:
        response = client.post("/requests/generate", data=data)
        assert response.status_code == 302
        assert "BEGIN CERTIFICATE REQUEST" in x509_requests.CSR.query.one().csr_pem


def test_pqc_api_rejects_unavailable_algorithm(client, monkeypatch):
    monkeypatch.setattr(api_v1, "get_available_key_algorithms", lambda: set())
    response = client.post(
        "/api/v1/keys",
        json={"name": "test", "key_type": "PQC", "pqc_alg": "mlkem1024"},
        headers={"Authorization": "Bearer test"},
    )
    assert response.status_code == 400
    assert "unavailable" in response.get_json()["error"]


def test_pqc_api_generates_native_kem(client):
    if "mlkem1024" not in dict(x509_keys.available_pqc_choices()):
        pytest.skip("OpenSSL does not provide mlkem1024")
    response = client.post(
        "/api/v1/keys",
        json={"name": "api-kem", "key_type": "PQC", "pqc_alg": "mlkem1024"},
        headers={"Authorization": "Bearer test"},
    )
    assert response.status_code == 201
    assert "BEGIN PUBLIC KEY" in response.get_json()["public_key"]


@pytest.mark.parametrize("key_type", ["RSA", "EC"])
@pytest.mark.parametrize("channel", ["ui", "api"])
def test_classical_key_and_csr_workflows(client, key_type, channel):
    profile = Profile(
        name="classical", template_name="classical",
        content="[ req ]\ndistinguished_name = dn\nprompt = no\n[ dn ]\nCN = test\n",
    )
    db.session.add(profile)
    db.session.commit()
    if channel == "ui":
        response = client.post("/generate", data={"key_name": "classical", "key_type": key_type})
        assert response.status_code == 302
        key = x509_keys.Key.query.filter_by(name="classical").one()
        response = client.post("/requests/generate", data={
            "csr_name": "classical", "key_id": key.id, "profile_id": profile.id,
        })
        assert response.status_code == 302
    else:
        headers = {"Authorization": "Bearer test"}
        response = client.post("/api/v1/keys", json={"name": "classical", "key_type": key_type}, headers=headers)
        assert response.status_code == 201
        key = x509_keys.Key.query.get(response.get_json()["id"])
        response = client.post("/api/v1/csrs/generate", json={
            "name": "classical", "key_id": key.id, "profile_id": profile.id,
        }, headers=headers)
        assert response.status_code == 201

    csr = x509_requests.CSR.query.filter_by(name="classical").one()
    subprocess.run(["openssl", "req", "-verify", "-noout"], input=csr.csr_pem,
                   text=True, capture_output=True, check=True, timeout=15)
    assert key.key_type == key_type


@pytest.mark.parametrize("algorithm", ["ML-KEM-1024", "id-alg-ml-kem-1024", "2.16.840.1.101.3.4.4.3"])
def test_kem_aliases_cannot_be_used_to_sign(algorithm):
    assert x509_keys.is_kem_key(SimpleNamespace(pqc_alg=algorithm, key_type="PQC"))


@pytest.mark.parametrize("algorithm", list(openssl_utils.HYBRID_KEM_ALGORITHMS))
@pytest.mark.parametrize("channel", ["ui", "api"])
def test_experimental_hybrid_keys_are_isolated_and_cannot_sign(client, monkeypatch, tmp_path, algorithm, channel):
    conf = tmp_path / "hybrid.cnf"
    conf.write_text("# test\n")
    client.application.config["HYBRID_KEM_OPENSSL_CONF"] = str(conf)
    for index, env_name in enumerate(openssl_utils.HYBRID_KEM_ALGORITHMS.values(), 1):
        client.application.config[env_name] = f"2.25.{index}"
    monkeypatch.setattr(x509_keys, "get_available_key_algorithms", lambda: set())
    monkeypatch.setattr(x509_keys, "check_hybrid_kem_export", lambda algorithm, env: None)
    monkeypatch.setattr(api_v1, "check_hybrid_kem_export", lambda algorithm, env: None)
    original_run = subprocess.run
    observed_envs = []

    def fake_run(cmd, **kwargs):
        if cmd[:2] in (["openssl", "genpkey"], ["openssl", "pkey"]) and "-out" in cmd:
            env = kwargs["env"]
            observed_envs.append(env)
            assert env["OPENSSL_CONF"] == str(conf)
            for index, env_name in enumerate(openssl_utils.HYBRID_KEM_ALGORITHMS.values(), 1):
                assert env[env_name] == f"2.25.{index}"
            assert "-provider" in cmd and "oqsprovider" in cmd
            with open(cmd[cmd.index("-out") + 1], "w") as out:
                out.write("-----BEGIN PRIVATE KEY-----\n" if cmd[1] == "genpkey"
                          else "-----BEGIN PUBLIC KEY-----\n")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return original_run(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "run", fake_run)
    original_conf = os.environ.get("OPENSSL_CONF")
    headers = {"Authorization": "Bearer test"}
    if channel == "ui":
        response = client.post("/generate", data={"key_name": algorithm, "key_type": "PQC", "pqc_alg": algorithm})
        assert response.status_code == 302
        key = x509_keys.Key.query.filter_by(name=algorithm).one()
    else:
        response = client.post("/api/v1/keys", json={"name": algorithm, "key_type": "PQC", "pqc_alg": algorithm.upper()}, headers=headers)
        assert response.status_code == 201
        key = x509_keys.Key.query.get(response.get_json()["id"])
    assert key.pqc_alg == algorithm
    assert len(observed_envs) == 2
    assert observed_envs[0] == observed_envs[1]
    assert os.environ.get("OPENSSL_CONF") == original_conf
    response = client.post("/api/v1/csrs/generate", json={"name": "bad", "key_id": key.id, "profile_id": 1}, headers=headers)
    assert response.status_code == 400
    assert "cannot sign" in response.get_json()["error"]
    monkeypatch.setattr(x509_requests, "render_template", lambda _name, **kwargs: str(len(kwargs["keys"])))
    assert client.get("/requests/generate").get_data(as_text=True) == "0"


def test_hybrid_api_rejects_disabled_or_invalid_configuration(client, tmp_path):
    headers = {"Authorization": "Bearer test"}
    data = {"name": "hybrid", "key_type": "PQC", "pqc_alg": "X25519MLKEM768"}
    response = client.post("/api/v1/keys", json=data, headers=headers)
    assert response.status_code == 400
    assert "disabled" in response.get_json()["error"]
    client.application.config["HYBRID_KEM_OPENSSL_CONF"] = str(tmp_path / "missing.cnf")
    response = client.post("/api/v1/keys", json=data, headers=headers)
    assert response.status_code == 503
    assert "not found" in response.get_json()["error"]


def test_invalid_hybrid_config_does_not_hide_existing_pqc_choices(client, monkeypatch, tmp_path):
    client.application.config["HYBRID_KEM_OPENSSL_CONF"] = str(tmp_path / "missing.cnf")
    monkeypatch.setattr(x509_keys, "get_available_key_algorithms", lambda: {"mldsa87"})
    monkeypatch.setattr(x509_keys, "render_template", lambda _name, **kwargs:
                        str(kwargs["pqc_algorithms"]) + str(get_flashed_messages()))
    response = client.get("/generate")
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "mldsa87" in html
    assert "Hybrid KEM configuration error" in html
    assert "X25519MLKEM768 (experimental" not in html


def test_failed_hybrid_export_does_not_create_key(client, monkeypatch, tmp_path):
    conf = tmp_path / "hybrid.cnf"
    conf.write_text("# test\n")
    client.application.config["HYBRID_KEM_OPENSSL_CONF"] = str(conf)
    for env_name in openssl_utils.HYBRID_KEM_ALGORITHMS.values():
        client.application.config[env_name] = "2.25.123"
    def fail_export(algorithm, env):
        raise ValueError("PEM export failed")
    monkeypatch.setattr(api_v1, "check_hybrid_kem_export", fail_export)
    response = client.post(
        "/api/v1/keys", json={"name": "hybrid", "key_type": "PQC", "pqc_alg": "X25519MLKEM768"},
        headers={"Authorization": "Bearer test"},
    )
    assert response.status_code == 503
    assert "PEM export failed" in response.get_json()["error"]
    assert x509_keys.Key.query.count() == 0


def test_hybrid_export_probe_checks_private_and_public_pem(monkeypatch):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        output = b"-----BEGIN PRIVATE KEY-----\n" if cmd[1] == "genpkey" else b"not a PEM"
        return subprocess.CompletedProcess(cmd, 0, stdout=output, stderr=b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    env = {"OPENSSL_CONF": "experimental"}
    with pytest.raises(ValueError, match="PEM export failed"):
        openssl_utils.check_hybrid_kem_export("x25519mlkem768", env)
    assert calls[1][1]["input"] == b"-----BEGIN PRIVATE KEY-----\n"
    assert all(call[1]["env"] is env for call in calls)


class _TestKeyAlgorithm(core.Sequence):
    _fields = [("algorithm", core.ObjectIdentifier)]


class _TestPrivateKey(core.Sequence):
    _fields = [("version", core.Integer), ("algorithm", _TestKeyAlgorithm), ("key", core.OctetString)]


class _TestPublicKey(core.Sequence):
    _fields = [("algorithm", _TestKeyAlgorithm), ("key", core.BitString)]


def _test_key_pem(oid, private):
    if private:
        key = _TestPrivateKey({"version": 0, "algorithm": {"algorithm": oid}, "key": b"test"})
        return pem.armor("PRIVATE KEY", key.dump()).decode("ascii")
    key = _TestPublicKey({"algorithm": {"algorithm": oid}, "key": (0,)})
    return pem.armor("PUBLIC KEY", key.dump()).decode("ascii")


@pytest.mark.parametrize("private", [False, True])
@pytest.mark.parametrize("include_formats", [False, True])
@pytest.mark.parametrize("oid_index", [0, 1, 2])
def test_inspect_hybrid_pem_uses_isolated_provider(monkeypatch, tmp_path, private, include_formats, oid_index):
    conf = tmp_path / "hybrid.cnf"
    conf.write_text("# test\n")
    names = list(openssl_utils.HYBRID_KEM_ALGORITHMS.values())
    config = {"HYBRID_KEM_OPENSSL_CONF": str(conf)}
    config.update({name: f"2.25.{index + 1}" for index, name in enumerate(names)})
    data = _test_key_pem(f"2.25.{oid_index + 1}", private)
    calls = []

    def run(cmd, logger, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, stdout="Hybrid key information", stderr="")

    def unsupported(*args):
        pytest.fail("Classical format conversion must not run for a hybrid key")

    monkeypatch.setattr(inspect_logic, "_run_command", run)
    result, formats = inspect_logic.run_inspect(
        data, [("Private Key", []), ("Public Key", [])],
        unsupported, unsupported, unsupported, unsupported, unsupported, unsupported,
        include_formats=include_formats, hybrid_kem_config=config,
    )
    assert "Hybrid key information" in result
    assert calls[0][1]["env"]["OPENSSL_CONF"] == str(conf)
    assert calls[0][1]["env"][names[oid_index]] == f"2.25.{oid_index + 1}"
    assert "oqsprovider" in calls[0][0]
    if include_formats:
        assert formats["pkcs8"] == data
        assert formats["kind"] == ("private_key" if private else "public_key")
    else:
        assert formats is None


def test_inspect_classical_key_does_not_use_hybrid_provider(monkeypatch, tmp_path):
    config = {"HYBRID_KEM_OPENSSL_CONF": str(tmp_path / "missing.cnf")}
    config.update({name: "2.25.123" for name in openssl_utils.HYBRID_KEM_ALGORITHMS.values()})
    calls = []
    def run(cmd, logger, **kwargs):
        calls.append(kwargs)
        return subprocess.CompletedProcess(cmd, 0, stdout="Classical key", stderr="")
    monkeypatch.setattr(inspect_logic, "_run_command", run)
    result, _ = inspect_logic.run_inspect(
        _test_key_pem("1.2.840.113549.1.1.1", False), [("Public Key", [])],
        None, None, None, None, None, None, hybrid_kem_config=config,
    )
    assert "Classical key" in result
    assert calls[0]["env"] is None


def test_inspect_hybrid_key_reports_invalid_provider_config(tmp_path):
    config = {"HYBRID_KEM_OPENSSL_CONF": str(tmp_path / "missing.cnf")}
    config.update({name: "2.25.123" for name in openssl_utils.HYBRID_KEM_ALGORITHMS.values()})
    result, formats = inspect_logic.run_inspect(
        _test_key_pem("2.25.123", False), [("Public Key", [])],
        None, None, None, None, None, None, hybrid_kem_config=config,
    )
    assert "Hybrid KEM inspection failed" in result
    assert "not found" in result
    assert formats is None


def test_inspect_hybrid_key_surfaces_provider_failure(monkeypatch, tmp_path):
    conf = tmp_path / "hybrid.cnf"
    conf.write_text("# test\n")
    config = {"HYBRID_KEM_OPENSSL_CONF": str(conf)}
    config.update({name: "2.25.123" for name in openssl_utils.HYBRID_KEM_ALGORITHMS.values()})
    monkeypatch.setattr(inspect_logic, "_run_command", lambda cmd, logger, **kwargs:
                        subprocess.CompletedProcess(cmd, 1, stdout="", stderr="provider decode failed"))
    result, formats = inspect_logic.run_inspect(
        _test_key_pem("2.25.123", False), [("Public Key", [])],
        None, None, None, None, None, None, include_formats=True, hybrid_kem_config=config,
    )
    assert "provider decode failed" in result
    assert formats is None


@pytest.mark.parametrize("private", [False, True])
def test_inspect_real_classical_pem_with_invalid_hybrid_config(tmp_path, private):
    key = ec.generate_private_key(ec.SECP256R1())
    if private:
        key_pem = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    else:
        key_pem = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    config = {"HYBRID_KEM_OPENSSL_CONF": str(tmp_path / "missing.cnf")}
    config.update({name: "2.25.123" for name in openssl_utils.HYBRID_KEM_ALGORITHMS.values()})
    result, _ = inspect_logic.run_inspect(
        key_pem.decode("ascii"), [("Private Key", []), ("Public Key", [])],
        None, None, None, None, None, None, hybrid_kem_config=config,
    )
    assert "prime256v1" in result
    assert "inspection failed" not in result
