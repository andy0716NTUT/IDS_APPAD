"""Exercise the running Web Demo through its HTTP/Vite proxy, without saving bodies."""
from __future__ import annotations

import argparse
import json
from urllib.parse import quote

import requests


def smoke(url):
    url = url.rstrip("/")
    session = requests.Session()
    session.get(url + "/api/health", timeout=10).raise_for_status()
    session.get(url + "/api/server-info", timeout=10).raise_for_status()
    record = {"user_id": .25, "session_duration": .2, "failed_attempts": .5,
              "behavioral_score": .4, "location": "Unknown", "login_status": "Failed"}
    receipt = {"url": url, "single_record": {}, "batch": {}}
    for mode in ["plaintext", "ckks", "mixed"]:
        response = session.post(url + "/api/demo", json={"inferenceMode": mode, "record": record}, timeout=120)
        response.raise_for_status()
        result = response.json()
        decision = result["steps"][-1]["data"]
        if decision["decrypted"] != (mode != "plaintext"):
            raise ValueError("Unexpected real decryption state")
        receipt["single_record"][mode] = {"probability": decision["probability"], "decrypted": decision["decrypted"]}
        response = session.post(url + "/api/run", json={"inferenceMode": mode, "sampleSize": 4, "seed": 42, "runPrivacySweep": False}, timeout=180)
        response.raise_for_status()
        payload = response.json()
        receipt["batch"][mode] = {"http_status": response.status_code}
        session.get(url + "/api/results", params={"mode": mode}, timeout=10).raise_for_status()
        plain = payload["artifacts"]["sampledPlainDataPath"]
        session.get(url + "/api/files/" + quote(plain, safe="/"), timeout=10).raise_for_status()
        files = payload["artifacts"]["encryptedCiphertextFiles"]
        if mode == "ckks" and not files:
            raise ValueError("CKKS batch produced no ciphertext artifacts")
        if files:
            response = session.get(url + "/api/ciphertext/hex", params={"path": files[0]["path"], "length": 64}, timeout=10)
            response.raise_for_status()
            if not response.json()["hexDump"]:
                raise ValueError("Empty ciphertext hex preview")
            receipt["batch"][mode]["hex_preview"] = True
    plain = receipt["single_record"]["plaintext"]["probability"]
    if any(abs(item["probability"] - plain) > 1e-4 for item in receipt["single_record"].values()):
        raise ValueError("Plaintext/CKKS Demo logit probabilities disagree")
    return receipt


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:5173")
    args = parser.parse_args()
    print(json.dumps(smoke(args.url), indent=2))
