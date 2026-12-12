#!/bin/bash
# Wipe the stack (OpenSearch + imported pcaps) and import everything again:
# ./pcap (own captures) and ./render-tests/pcap (test pages, 2026-12-01 00:00 UTC).
# Timestamps stay as they are - browse with "All" (date=-1) in the viewer.
set -e
cd "$(dirname "$0")"
docker compose down -v
echo "starting, importing pcaps ..."
docker compose up -d --wait --wait-timeout 300
echo "ready: http://localhost:${ARKIME_PORT:-8005}/sessions?date=-1  (admin/admin)"
