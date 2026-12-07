#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
exec "${APPAD_PYTHON:-python}" -m server_module.server_app "$@"
