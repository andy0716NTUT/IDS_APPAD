"""Integration tests for the inference Flask server (server_module.server_app)."""
from __future__ import annotations

import json

import pytest
from ckks_homomorphic_encryption.he_encryptor import CKKSEncryptor
from server_module.serialization import deserialize_result, serialize_payload, serialize_result
from server_module.server import TrainedModelServer
from server_module.server_app import app, create_app


@pytest.fixture(scope="module")
def encryptor():
    return CKKSEncryptor()


@pytest.fixture(scope="module")
def client():
    create_app()  # initialises the global _server
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json()["ok"] is True


# ---------------------------------------------------------------------------
# Plaintext inference (no context required)
# ---------------------------------------------------------------------------

def test_infer_plain_only(client):
    payload = {"plain": {"session_duration": 0.5, "failed_attempts": 0.3}, "encrypted": {}}
    resp = client.post("/infer", json=payload)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["type"] == "plain"
    assert isinstance(data["value"], float)


# ---------------------------------------------------------------------------
# Context upload + encrypted inference
# ---------------------------------------------------------------------------

def test_context_upload(client, encryptor):
    pub_bytes = encryptor.public_context_bytes()
    resp = client.post(
        "/context",
        data=pub_bytes,
        content_type="application/octet-stream",
    )
    assert resp.status_code == 200
    assert resp.get_json()["ok"] is True


def test_infer_with_encrypted(client, encryptor):
    # Upload context first
    pub_bytes = encryptor.public_context_bytes()
    client.post("/context", data=pub_bytes, content_type="application/octet-stream")

    enc_val = encryptor.encrypt(0.5)
    payload = {
        "plain": {"session_duration": 0.5},
        "encrypted": {"user_id": enc_val},
    }
    wire = serialize_payload(payload)
    resp = client.post("/infer", json=wire)
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["type"] == "encrypted"


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------

def test_infer_encrypted_without_context(synthetic_integration_model):
    """Encrypted payload without context upload should return 400."""
    # Use a fresh app instance with no context
    isolated = create_app(synthetic_integration_model, isolated=True)
    isolated.config["TESTING"] = True
    with isolated.test_client() as c:
        payload = {"plain": {}, "encrypted": {"x": "some_base64"}}
        resp = c.post("/infer", json=payload)
        assert resp.status_code == 400
        assert "context" in resp.get_json()["error"].lower()


def test_infer_no_json(client):
    resp = client.post("/infer", data="not json", content_type="text/plain")
    assert resp.status_code == 400


def test_context_empty_body(client):
    resp = client.post("/context", data=b"", content_type="application/octet-stream")
    assert resp.status_code == 400


def test_two_clients_are_explicitly_routed_and_apps_isolated(synthetic_integration_model):
    import tenseal as ts
    from ckks_homomorphic_encryption.he_encryptor import CKKSEncryptor
    contexts = []
    for _ in range(2):
        context = ts.context(ts.SCHEME_TYPE.CKKS, poly_modulus_degree=16384,
                             coeff_mod_bit_sizes=[60,40,40,40,40,60], n_threads=1)
        context.global_scale = 2**40
        contexts.append(context)
    server_app = create_app(synthetic_integration_model, isolated=True)
    fresh_app = create_app(synthetic_integration_model, isolated=True)
    client = server_app.test_client()
    ids = []
    for context in contexts:
        # Linear HTTP inference needs neither rotations nor ciphertext squares.
        raw = context.serialize(save_secret_key=False, save_galois_keys=False, save_relin_keys=False)
        response = client.post("/context", data=raw)
        assert response.status_code == 200
        ids.append(response.get_json()["context_id"])
    assert ids[0] != ids[1]
    assert server_app.extensions["appad_state"].server._ckks_model is None
    assert all(not context.has_secret_key() for context in server_app.extensions["appad_state"].contexts.values())
    server = server_app.extensions["appad_state"].server
    for index in [0,1,0]:
        value = .3 + index*.2
        wire = serialize_payload({"plain": {}, "encrypted": {"failed_attempts": ts.ckks_vector(contexts[index],[value])}})
        response = client.post("/infer", json=wire, headers={"X-APPAD-Context": ids[index]})
        assert response.status_code == 200
        result = deserialize_result(response.get_json(), contexts[index]).decrypt()[0]
        assert abs(result-(server.bias+server.weights["failed_attempts"]*value)) < 1e-3
    assert client.post("/infer",json=wire).status_code == 400  # ambiguous legacy selection
    assert client.post("/infer",json=wire,headers={"X-APPAD-Context":"unknown"}).status_code == 400
    assert fresh_app.test_client().post("/infer",json=wire,headers={"X-APPAD-Context":ids[0]}).status_code == 400
    private_bytes = contexts[0].serialize(save_secret_key=True,save_galois_keys=False,save_relin_keys=False)
    assert client.post("/context",data=private_bytes).status_code == 400
    server_app.config["MAX_CKKS_CONTEXTS"] = 2
    assert client.post("/context",data=b"a third context cannot replace a live key").status_code == 429


def test_json_array_rejected(client):
    assert client.post("/infer",json=[]).status_code == 400
