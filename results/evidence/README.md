# Frozen core measurement evidence

`core-20261130.zip` contains 86 original files: synthetic raw evidence from 22 run
directories (the 20 indexed formal/model/replay/matrix/HTTP/init sources plus pilot
and startup-failure transparency records), and the fixed measured-source snapshot
at `measured-source/19ce64c/`. It is selected from the previously preserved local
evidence package. It excludes the historical unknown-provenance CSVs, joblib,
keys, secret/public contexts, ciphertext bodies, environments and Git metadata.

SHA256: `81ac205e03eba5e61561d3e74910392292b91968f50a7827a662fb0ae0a88eca`.

```powershell
python -m scripts.unpack_evidence
python -m experiments.run verify --index results/processed/release-20261201T004821Z-eecc1af8/evidence-index.json
```

The restore command validates the archive hash and all destination paths before
writing. Identical existing files are preserved; differing existing files abort
the operation. Original paths are restored under ignored `results/raw/` and
`measured-source/`. Recorded machine paths and source hashes remain historical
metadata, not portable launch instructions. No original scientific values were
edited or remeasured for this release.

Threshold-study model/score exports remain directly browsable in
[`../threshold-sweep/`](../threshold-sweep/). [Reproduction guide](../../docs/research/reproducibility.md).
