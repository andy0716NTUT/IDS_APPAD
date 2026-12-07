# APPAD Web Demo

The React/Vite interface calls the Flask API in `backend_api.py` through Vite's
`/api` proxy. Use Python 3.12 and Node.js 22 from the repository root.

```powershell
python -m scripts.prepare_demo
cd frontend
npm ci --ignore-scripts
npm run build
npm run api
# Second terminal, in frontend/:
npm run dev -- --host 127.0.0.1
```

The Python command used by `npm run api` must be from the prepared virtual
environment. Alternatively run `.venv/Scripts/python.exe frontend/backend_api.py`
from the root. API: `http://127.0.0.1:8000/api/health`; UI: `http://127.0.0.1:5173`.
`python main.py` starts both processes and opens the browser.

Single-record requests support plaintext, CKKS and mixed field protection.
Batch requests invoke the canonical pipeline and save ignored demonstration
outputs, including ciphertext previews. These are not the frozen research
benchmark or calibrated detection probabilities for arbitrary raw inputs.

`/api/demo`, `/api/run`, `/api/results`, `/api/server-info`,
`/api/files/<path>` and `/api/ciphertext/hex` are local demonstration endpoints.
File downloads are restricted to `output_results/`.
To use a separate inference server, start the backend with
`--server-url http://127.0.0.1:5001`.

The unused template component library has been removed. Retained third-party
Tabs helpers are attributed in [ATTRIBUTIONS.md](ATTRIBUTIONS.md).
See [operation guide](../docs/operations.md) for setup, batch and Docker commands.
