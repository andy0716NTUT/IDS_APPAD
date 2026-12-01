"""Client-side HTTP proxy that implements ModelServerLike.

Drop-in replacement for LRModelServer — sends inference requests
to a remote Flask server instead of running locally.
"""
from __future__ import annotations

from typing import Any, Dict
from time import perf_counter_ns

import requests

from server_module.serialization import (
    deserialize_result,
    serialize_payload,
)


class RemoteInferenceError(RuntimeError):
    """Raised when the remote inference server returns an error."""


class RemoteLRModelServer:
    """ModelServerLike implementation that forwards to a remote server."""

    def __init__(
        self,
        base_url: str,
        ckks_context: Any = None,
        timeout: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.ckks_context = ckks_context
        self.timeout = timeout
        self._context_uploaded = False
        self._context_id: str | None = None
        self.last_request_metrics: dict[str, Any] = {}

    # -- Public context upload ------------------------------------------------

    def _ensure_context_uploaded(self) -> None:
        """Upload the public CKKS context to the server (once)."""
        if self._context_uploaded or self.ckks_context is None:
            return

        ctx_copy = self.ckks_context.copy()
        ctx_copy.make_context_public()
        raw = ctx_copy.serialize()

        resp = requests.post(
            f"{self.base_url}/context",
            data=raw,
            headers={"Content-Type": "application/octet-stream"},
            timeout=self.timeout,
        )
        if resp.status_code != 200:
            raise RemoteInferenceError(
                f"Failed to upload CKKS context: {resp.status_code} {resp.text}"
            )
        response_data = resp.json()
        context_id = response_data.get("context_id") if isinstance(response_data, dict) else None
        if context_id is not None and not isinstance(context_id, str):
            raise RemoteInferenceError("Invalid context identifier from server")
        self._context_id = context_id
        self._context_uploaded = True

    # -- ModelServerLike interface --------------------------------------------

    def infer(self, payload: Dict[str, Dict[str, Any]]) -> Any:
        """Serialize payload, POST to /infer, deserialize result."""
        has_encrypted = bool(payload.get("encrypted"))

        if has_encrypted:
            self._ensure_context_uploaded()

        self.last_request_metrics = {}
        started = perf_counter_ns()
        wire = serialize_payload(payload)
        self.last_request_metrics["serialization_ns"] = perf_counter_ns() - started

        started = perf_counter_ns()
        resp = requests.post(
            f"{self.base_url}/infer",
            json=wire,
            timeout=self.timeout,
            **({"headers": {"X-APPAD-Context": self._context_id}} if has_encrypted and self._context_id else {}),
        )
        self.last_request_metrics["http_roundtrip_ns"] = perf_counter_ns() - started
        body = getattr(getattr(resp, "request", None), "body", None)
        self.last_request_metrics["request_body_bytes"] = len(body.encode("utf-8") if isinstance(body, str) else body) if isinstance(body, (str,bytes)) else None
        content = getattr(resp, "content", None)
        self.last_request_metrics["response_body_bytes"] = len(content) if isinstance(content, bytes) else None

        if resp.status_code != 200:
            raise RemoteInferenceError(
                f"Remote inference failed: {resp.status_code} {resp.text}"
            )

        result_data = resp.json()
        started = perf_counter_ns()
        result = deserialize_result(result_data, self.ckks_context)
        self.last_request_metrics["deserialization_ns"] = perf_counter_ns() - started
        return result
