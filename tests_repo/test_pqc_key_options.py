from types import SimpleNamespace
import subprocess

import pytest
from flask import Flask
from flask_login import LoginManager

import api_v1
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
