"""Standalone Flask inference server.

Exposes the LRModelServer over HTTP so that Client and Server
can run as independent services.

Usage:
    py -3.12 server_module/server_app.py --port 5001
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import sys
from threading import RLock
from pathlib import Path
from typing import Any

from flask import Flask, current_app, jsonify, request

# Ensure project root is importable when running as __main__
_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from server_module.serialization import (
    deserialize_payload,
    serialize_result,
)
from server_module.server import LRModelServer

app = Flask(__name__)

# -- App-level state --------------------------------------------------------
@dataclass
class _AppState:
    server: LRModelServer | None = None
    contexts: dict[str, Any] = field(default_factory=dict)
    context_uploads: dict[str, str] = field(default_factory=dict)
    lock: Any = field(default_factory=RLock)


app.extensions["appad_state"] = _AppState()
app.config["MAX_CKKS_CONTEXTS"] = 4
app.config["MAX_CONTENT_LENGTH"] = 256 * 1024 * 1024


def _state() -> _AppState:
    return current_app.extensions["appad_state"]


def _get_server() -> LRModelServer:
    server = _state().server
    assert server is not None, "LRModelServer not initialised"
    return server


# -- Endpoints --------------------------------------------------------------

@app.get("/health")
def health() -> Any:
    return jsonify({"ok": True})


@app.post("/context")
def upload_context() -> Any:
    """Receive the public CKKS context from the client (binary body)."""
    raw = request.get_data()
    if not raw:
        return jsonify({"error": "Empty request body"}), 400

    upload_digest = hashlib.sha256(raw).hexdigest()
    state = _state()
    with state.lock:
        if upload_digest in state.context_uploads:
            return jsonify({"ok": True, "context_bytes": len(raw), "context_id": state.context_uploads[upload_digest]})
        if len(state.contexts) >= current_app.config["MAX_CKKS_CONTEXTS"]:
            return jsonify({"error": "Context capacity reached"}), 429
    try:
        import tenseal as ts  # type: ignore
        context = ts.context_from(raw, n_threads=1)
        if context.has_secret_key():
            return jsonify({"error": "Only public CKKS contexts are accepted; secret key rejected"}), 400
        # Copies may reserialize large evaluation keys differently. Identify
        # the public encryption key + parameters, not those auxiliary bytes.
        minimal = context.serialize(save_secret_key=False, save_galois_keys=False, save_relin_keys=False)
        context_id = hashlib.sha256(minimal).hexdigest()
    except Exception as exc:
        return jsonify({"error": f"Failed to load CKKS context: {exc}"}), 400

    with state.lock:
        if context_id not in state.contexts and len(state.contexts) >= current_app.config["MAX_CKKS_CONTEXTS"]:
            return jsonify({"error": "Context capacity reached"}), 429
        if context_id not in state.contexts:
            state.contexts[context_id] = context
        # Bound digest aliases as well as heavy contexts; clients retain their
        # canonical identifier and need not repeatedly upload evaluation keys.
        if len(state.context_uploads) < 32:
            state.context_uploads[upload_digest] = context_id
    return jsonify({"ok": True, "context_bytes": len(raw), "context_id": context_id})


@app.post("/infer")
def infer() -> Any:
    """Run inference on the received payload."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid or missing JSON body"}), 400

    has_encrypted = bool(body.get("encrypted"))

    context = None
    if has_encrypted:
        state = _state()
        context_id = request.headers.get("X-APPAD-Context")
        with state.lock:
            if context_id:
                context = state.contexts.get(context_id)
                if context is None:
                    return jsonify({"error": "Unknown CKKS context identifier"}), 400
            elif len(state.contexts) == 1:
                # Preserve the legacy single-client protocol; never select a
                # context implicitly after multiple client keys are present.
                context = next(iter(state.contexts.values()))
            else:
                return jsonify({"error": "Upload CKKS context and supply X-APPAD-Context"}), 400

    try:
        payload = deserialize_payload(body, context) if has_encrypted else {
            "plain": body.get("plain", {}),
            "encrypted": {},
        }
    except Exception as exc:
        return jsonify({"error": f"Payload deserialization failed: {exc}"}), 400

    try:
        z = _get_server().infer(payload)
    except Exception as exc:
        return jsonify({"error": f"Inference failed: {exc}"}), 500

    return jsonify(serialize_result(z))


# -- Bootstrap ---------------------------------------------------------------

def create_app(model_path: str | Path | None = None, *, isolated: bool = False,
               model_server: LRModelServer | None = None) -> Flask:
    """Create isolated application state; retain exported app compatibility.

    `isolated=True` returns a fresh Flask instance for separate servers/tests.
    Each app has a bounded public-context registry. Context IDs are routing
    identifiers, not authentication or cryptographic proof of key ownership.
    """
    target = Flask(__name__) if isolated else app
    if isolated:
        target.add_url_rule("/health", view_func=health, methods=["GET"])
        target.add_url_rule("/context", view_func=upload_context, methods=["POST"])
        target.add_url_rule("/infer", view_func=infer, methods=["POST"])
    target.config.setdefault("MAX_CKKS_CONTEXTS", 4)
    target.config.setdefault("MAX_CONTENT_LENGTH", 256 * 1024 * 1024)
    # Flask's default MAX_CONTENT_LENGTH is None, rather than absent.
    if target.config["MAX_CONTENT_LENGTH"] is None:
        target.config["MAX_CONTENT_LENGTH"] = 256 * 1024 * 1024
    target.extensions["appad_state"] = _AppState(
        server=model_server if model_server is not None else LRModelServer(model_path=Path(model_path) if model_path else None))
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description="IDS inference server")
    parser.add_argument("--port", type=int, default=5001)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument(
        "--model-path",
        default=str(_PROJECT_ROOT / "logistic_regression_model" / "output_lr" / "lr_model.joblib"),
    )
    args = parser.parse_args()

    create_app(args.model_path)
    print(f"Inference server starting on {args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
