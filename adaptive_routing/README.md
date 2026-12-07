# Adaptive routing

`AdaptiveRouter` classifies sensitivity, encodes numeric features, chooses a
plaintext or mixed-CKKS route and delegates the final decision to the client.
`IDSSystem` provides event-level orchestration and latency accounting.

- HIGH sensitivity requires HE; LOW uses plaintext.
- MEDIUM uses the configured latency/privacy utility policy and measured EMA.
- Network RTT and privacy-gain settings are model assumptions, not measured network latency or a security proof.
- An encryptor must be injected. There is no fake-ciphertext fallback.
- `SimpleRecordEncoder` preserves fractional model features, including scaled IDs and failed-attempt values. String categories use deterministic encodings.

Use the prepared, scaled synthetic model/data for the current demonstration:

```powershell
python -m scripts.prepare_demo
python -m adaptive_routing.run_adaptive_routing_demo --n 4
```

Output is written to ignored `output_results/adaptive-routing-demo.json`.
The historical raw CSV encoding and old Paillier/FakeEncryptor descriptions are
available in Git history. Current encryption is CKKS.

See [architecture](../docs/architecture/README.md) and
[research/application distinctions](../docs/research/system-workflow.md).
