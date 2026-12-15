#!/usr/bin/env sh
set -eu

CERT_DIR="${1:-/app/certs}"
mkdir -p "$CERT_DIR"

if [ -f "$CERT_DIR/ca.crt" ] && [ -f "$CERT_DIR/server.crt" ] && [ -f "$CERT_DIR/server.key" ] && [ -f "$CERT_DIR/client.crt" ] && [ -f "$CERT_DIR/client.key" ]; then
  echo "[CERTS] Certificados TLS/mTLS já presentes em $CERT_DIR."
  exit 0
fi

echo "[CERTS] Gerando Autoridade Certificadora (CA) hospitalar e certificados mTLS em $CERT_DIR..."

cat > "$CERT_DIR/san.cnf" << 'EOF'
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no

[req_distinguished_name]
C = BR
ST = GO
L = Goiania
O = Hospital E-Health SA3
CN = sa3-server

[v3_req]
subjectAltName = @alt_names

[alt_names]
DNS.1 = sa3-server
DNS.2 = localhost
IP.1 = 127.0.0.1
EOF

# 1. CA raiz do hospital
openssl req -x509 -new -nodes -newkey rsa:2048 -days 365 \
  -keyout "$CERT_DIR/ca.key" \
  -out "$CERT_DIR/ca.crt" \
  -subj "/C=BR/ST=GO/O=Hospital E-Health SA3/CN=Hospital-SA3-Root-CA"

# 2. Certificado e chave privada do Servidor gRPC (convertida para PKCS#8 exigido pelo Netty)
openssl genrsa -out "$CERT_DIR/server-pkcs1.key" 2048
openssl req -new -key "$CERT_DIR/server-pkcs1.key" \
  -out "$CERT_DIR/server.csr" \
  -config "$CERT_DIR/san.cnf"
openssl x509 -req -in "$CERT_DIR/server.csr" \
  -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" -CAcreateserial \
  -out "$CERT_DIR/server.crt" -days 365 \
  -extensions v3_req -extfile "$CERT_DIR/san.cnf"
openssl pkcs8 -topk8 -nocrypt -in "$CERT_DIR/server-pkcs1.key" -out "$CERT_DIR/server.key"

# 3. Certificado e chave privada do Cliente gRPC para mTLS (PKCS#8)
openssl genrsa -out "$CERT_DIR/client-pkcs1.key" 2048
openssl req -new -key "$CERT_DIR/client-pkcs1.key" \
  -out "$CERT_DIR/client.csr" \
  -subj "/C=BR/ST=GO/O=Hospital E-Health SA3/CN=sa3-client-terminal"
openssl x509 -req -in "$CERT_DIR/client.csr" \
  -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" -CAcreateserial \
  -out "$CERT_DIR/client.crt" -days 365
openssl pkcs8 -topk8 -nocrypt -in "$CERT_DIR/client-pkcs1.key" -out "$CERT_DIR/client.key"

rm -f "$CERT_DIR"/*.csr "$CERT_DIR"/*.srl "$CERT_DIR"/*-pkcs1.key "$CERT_DIR/san.cnf"
chmod 644 "$CERT_DIR"/*.crt "$CERT_DIR"/*.key

echo "[CERTS] Certificados gerados com sucesso."
