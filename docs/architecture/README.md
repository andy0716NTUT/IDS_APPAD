# Architecture and interfaces

The application and research paths share CKKS arithmetic but have different activation and measurement contracts.

| Path | Entry | Evaluation and decision |
|---|---|---|
| Web | `main.py` → Vite + `frontend/backend_api.py` | Local or HTTP logit; exact sigmoid and threshold on client |
| Batch | `main.py --pipeline` → `pipeline.appad_pipeline` | Plain, local encrypted-cubic, or HTTP logit depending on mode |
| Adaptive | `IDSSystem.process_event` → `AdaptiveRouter` | Sensitivity/utility routing; logit returned to `ClientDecision` |
| Research | `experiments.run` dispatcher | Fixed JSON model/scaler; paired exact sigmoid vs raw encrypted cubic; no fallback |

## Active modules

`SensitivityClassifier` assigns record-level risk. `FeatureSensitivityClassifier`
and its content analyzers select fields. `SimpleRecordEncoder` turns values into
numeric features without truncating scaled numeric IDs or failed-attempt values.
Encoding arbitrary raw categorical data is a demonstration convention; it is not
a fitted production preprocessing model.

`AdaptiveRouter` combines those interfaces with a latency/privacy utility policy.
HIGH requires HE, LOW selects plaintext, and MEDIUM uses configured utility and
latency estimates. These privacy scores and RTT priors are policy assumptions.
`MixedProtectionPipeline` and `AdaptiveModule` build
`{"plain": {...}, "encrypted": {...}}`. Requesting encryption without an injected
encryptor fails instead of producing simulated ciphertext.

`LRModelServer.infer` computes a linear logit over the payload. Plain requests
and incoming ciphertext requests do not create a server-side secret context.
Local `predict_proba_ckks` is a separate convenience API using a lazily constructed
CKKS model. The retained tuple-returning API has an explicit warning-producing
client-side activation fallback; it is not the strict research measurement API.
`LogisticRegressionCKKS.encrypt_input` and `evaluate_encrypted` are used by that
strict benchmark, which records failures rather than substituting plaintext.

`ClientDecision` decrypts the logit if needed, applies exact sigmoid and compares
with the threshold. `RemoteLRModelServer` uploads a public context and sends an
explicit `X-APPAD-Context` identifier with HTTP inference requests.

## Trust boundary

The remote server has public/evaluation key material only and rejects submitted
contexts containing a secret key. Registries are bounded and scoped to each Flask
application. Multiple clients must send the correct identifier. The identifier
is neither authentication nor proof that a ciphertext belongs to that key.

Client plaintext and the secret context remain in the local client process.
Plain fields, field names, payload sizes and request timing are visible to the
server. The single-process demonstration is an orchestration example, not a
physical isolation boundary. HTTP currently lacks TLS, identity/authorization,
distributed registry persistence and external deployment verification.

No key/context bodies are stored in the published research evidence. Ciphertext
previews and per-run artifacts created by the Web Demo remain local generated
outputs. Only trusted joblib models should be loaded, since that format can
execute code; the published research model is inspectable JSON.

See [system/research workflow](../research/system-workflow.md),
[HTTP context contract](../research/http-context-v2.md) and
[research limitations](../research/research-limitations.md).
