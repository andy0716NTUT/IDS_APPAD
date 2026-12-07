"""Release checks for real protection, exact model export and Web API contracts."""
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest

from adaptive_module import AdaptiveModule
from adaptive_routing.feature_encoder import SimpleRecordEncoder
from experiments.model import plain_score, transform
from experiments.workload import WorkloadConfig, generate
from frontend import backend_api
from scripts.prepare_demo import SOURCE, prepare
from scripts.unpack_evidence import unpack


def test_protection_refuses_fake_ciphertext():
    module = AdaptiveModule()
    assert module.protect({"x": 1}, False, ["x"]) == {"plain": {"x": 1}, "encrypted": {}}
    with pytest.raises(RuntimeError, match="requires an encryptor"):
        module.protect({"x": 1}, True, ["x"])


def test_encoder_preserves_scaled_numeric_features():
    encoded = SimpleRecordEncoder().encode({"user_id": .125, "failed_attempts": .375, "session_duration": .4})
    assert encoded == {"user_id": .125, "failed_attempts": .375, "session_duration": .4}
    assert SimpleRecordEncoder().encode({"user_id": "0.125"})["user_id"] == .125


def test_export_matches_published_scores_and_protects_existing_files(tmp_path):
    receipt = prepare(tmp_path)
    assert receipt["rows"] == {"train": 2798, "validation": 607, "test": 595}
    source = json.loads(SOURCE.read_text(encoding="utf-8"))
    clf = joblib.load(receipt["model_path"])
    records = generate(WorkloadConfig(**source["training_config"]["workload"]))[:12]
    vectors = np.asarray([transform(r, source) for r in records])
    assert np.allclose(clf.predict_proba(vectors)[:, 1], [plain_score(v, source) for v in vectors], rtol=0, atol=1e-14)
    frame = pd.read_csv(tmp_path / "data_preprocessing/output/normalize/test_normalized.csv")
    assert len(frame) == 595 and set(frame["Anomaly"]) == {0, 1}
    with pytest.raises(FileExistsError):
        prepare(tmp_path)


@pytest.mark.parametrize("mode", ["plaintext", "ckks", "mixed"])
def test_web_demo_real_inference(mode, tmp_path, monkeypatch):
    receipt = prepare(tmp_path)
    monkeypatch.setattr(backend_api, "MODEL_PATH", Path(receipt["model_path"]))
    # HIGH sensitivity forces the mixed path. Fields are scaled model features.
    record = {"user_id": .25, "session_duration": .2, "failed_attempts": .5,
              "behavioral_score": .4, "location": "Unknown", "login_status": "Failed"}
    with backend_api.app.test_client() as client:
        assert client.get("/api/health").status_code == 200
        assert client.get("/api/server-info").status_code == 200
        response = client.post("/api/demo", json={"inferenceMode": mode, "record": record})
        assert response.status_code == 200, response.get_data(as_text=True)
        result = response.get_json()
        assert [s["id"] for s in result["steps"]] == [1, 2, 3, 4, 5, 6]
        decision = result["steps"][-1]["data"]
        assert 0 <= decision["probability"] <= 1
        assert decision["decrypted"] is (mode != "plaintext")


def test_web_file_endpoint_cannot_read_source_or_sibling(tmp_path, monkeypatch):
    monkeypatch.setattr(backend_api, "OUTPUT_DIR", tmp_path / "outputs")
    with pytest.raises(ValueError):
        backend_api._safe_output_file(str(tmp_path / "outputs-other/secret"))
    with backend_api.app.test_client() as client:
        assert client.get("/api/files/requirements.txt").status_code == 404


def test_evidence_restore_preserves_different_local_files(tmp_path):
    assert unpack(tmp_path) == 86
    assert unpack(tmp_path) == 86
    original = next((tmp_path / "results/raw").rglob("manifest.json"))
    original.write_text("local user evidence", encoding="utf-8")
    with pytest.raises(FileExistsError, match="Preserve differing"):
        unpack(tmp_path)
    assert original.read_text(encoding="utf-8") == "local user evidence"
