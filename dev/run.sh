#!/bin/bash
# Run the add-on and the mock Supervisor on this computer. Panel: http://127.0.0.1:8180/ingress/
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p dev-data/ha
.venv/bin/python dev/mock_supervisor.py &
MOCK=$!
trap 'kill $MOCK' EXIT
sleep 1
SUPERVISOR_URL=http://127.0.0.1:8180 SUPERVISOR_TOKEN=dev LINK_MTLS_DEV=1 \
  LINK_MTLS_DATA=dev-data LINK_MTLS_HA_CONFIG=dev-data/ha PYTHONPATH=link_mtls/app \
  .venv/bin/python -m link_mtls
