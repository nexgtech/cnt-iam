#!/bin/sh
# Self-signed TLS certificate for https://localhost:3443 (local development only).
# Prefers mkcert (locally trusted CA) when installed; otherwise uses openssl and
# the browser shows a warning you accept once.
set -eu
mkdir -p .certs
chmod 700 .certs
if command -v mkcert >/dev/null 2>&1; then
  mkcert -cert-file .certs/localhost.pem -key-file .certs/localhost-key.pem localhost 127.0.0.1 ::1
else
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -sha256 \
    -keyout .certs/localhost-key.pem -out .certs/localhost.pem \
    -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1" \
    -addext "extendedKeyUsage=serverAuth" 2>/dev/null
fi
chmod 600 .certs/localhost-key.pem
echo "Certificate: .certs/localhost.pem  Key: .certs/localhost-key.pem"
