from types import SimpleNamespace
import os
import subprocess

import pytest
from flask import Flask, get_flashed_messages
from flask_login import LoginManager

import api_v1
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
