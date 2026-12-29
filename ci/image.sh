#!/usr/bin/env bash
set -euo pipefail

docker build -t kel284-identity .
python3 ci/image_smoke.py
docker build --target https-check -t kel284-identity-https .
docker run --rm --read-only kel284-identity-https
echo "HTTPS with native roots passed"
