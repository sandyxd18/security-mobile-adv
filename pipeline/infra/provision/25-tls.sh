#!/usr/bin/env bash
# Lab PKI and TLS front end (spec S-13). Run inside the VM as the lab user,
# after 20-mobsf.sh and before 30-jenkins-git-mail.sh. Safe to rerun.
#
# * A private lab CA in /etc/mobsec-lab/pki (root only) issues:
#     server            nginx (MobSF :8000, Jenkins :8080) and Mailpit
#                       (UI :8025, SMTP STARTTLS :1025)
#     adb-relay-server  TLS relay on the host in front of the emulator's adb
#     adb-relay-client  TLS relay in this VM (client certificate)
#   plus a self-signed "sinkhole" certificate for the egress gateway, kept
#   outside the CA on purpose so nothing that trusts the lab CA accepts it.
# * The CA is added to the system trust store, so curl, git and Python's
#   urllib in the VM verify the lab services.
# * nginx terminates TLS and proxies to services bound to loopback only:
#   :8000 -> MobSF 127.0.0.1:8001, :8080 -> Jenkins 127.0.0.1:8081.
set -euo pipefail

PKI=/etc/mobsec-lab/pki
DAYS_CA=825
DAYS_LEAF=397

sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx openssl >/dev/null
sudo install -d -m 0755 /etc/mobsec-lab
sudo install -d -m 0700 "$PKI"

ossl() { sudo openssl "$@" 2>/dev/null; }

if ! sudo test -f "$PKI/ca.crt"; then
  ossl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -days "$DAYS_CA" -subj "/CN=mobsec-lab CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$PKI/ca.key" -out "$PKI/ca.crt"
fi

issue() {  # issue NAME CN EKU [SAN]
  local name="$1" cn="$2" eku="$3" san="${4:-}"
  sudo test -f "$PKI/$name.crt" && return
  local ext="$PKI/$name.ext"
  {
    echo "basicConstraints=critical,CA:FALSE"
    echo "keyUsage=critical,digitalSignature"
    echo "extendedKeyUsage=$eku"
    # Python 3.13+ verifies with X509_STRICT, which needs both key ids.
    echo "subjectKeyIdentifier=hash"
    echo "authorityKeyIdentifier=keyid,issuer"
    if [ -n "$san" ]; then echo "subjectAltName=$san"; fi
  } | sudo tee "$ext" >/dev/null
  ossl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -subj "/CN=$cn" -keyout "$PKI/$name.key" -out "$PKI/$name.csr"
  ossl x509 -req -in "$PKI/$name.csr" -CA "$PKI/ca.crt" -CAkey "$PKI/ca.key" \
    -set_serial "0x$(openssl rand -hex 16)" -days "$DAYS_LEAF" \
    -extfile "$ext" -out "$PKI/$name.crt"
  sudo rm -f "$PKI/$name.csr" "$PKI/$name.ext"
}

issue server mobsec-lab serverAuth \
  "DNS:localhost,DNS:mobsec-lab,DNS:mobsec-lab.local,IP:127.0.0.1"
issue adb-relay-server adb-relay.mobsec-lab serverAuth "DNS:adb-relay.mobsec-lab"
issue adb-relay-client mobsec-lab-vm clientAuth

if ! sudo test -f "$PKI/sinkhole.crt"; then
  ossl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -days "$DAYS_CA" -subj "/CN=mobsec-lab egress sinkhole" \
    -keyout "$PKI/sinkhole.key" -out "$PKI/sinkhole.crt"
fi
# The directory is root-only, so the glob has to run as root too.
sudo find "$PKI" -name '*.key' -exec chmod 0600 {} +
sudo find "$PKI" -name '*.crt' -exec chmod 0644 {} +

sudo install -m 0644 "$PKI/ca.crt" /usr/local/share/ca-certificates/mobsec-lab-ca.crt
sudo update-ca-certificates >/dev/null

# --- nginx -------------------------------------------------------------------
sudo rm -f /etc/nginx/sites-enabled/default
# Ubuntu's nginx.conf already sets ssl_protocols and ssl_prefer_server_ciphers
# at http level, so TLS settings go into each server block (they override).
sudo tee /etc/nginx/conf.d/mobsec-tls.conf >/dev/null <<EOF
# Managed by pipeline/infra/provision/25-tls.sh
server_tokens off;
ssl_session_cache shared:mobsec:1m;
EOF

site() {  # site NAME PORT BACKEND_PORT
  sudo tee "/etc/nginx/sites-available/$1" >/dev/null <<EOF
# Managed by pipeline/infra/provision/25-tls.sh
server {
    listen $2 ssl;
    listen [::]:$2 ssl;
    server_name _;
    ssl_certificate     $PKI/server.crt;
    ssl_certificate_key $PKI/server.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    client_max_body_size 1024m;   # APK/IPA uploads
    proxy_read_timeout 3600s;     # long scans
    proxy_send_timeout 3600s;
    add_header Strict-Transport-Security "max-age=31536000" always;
    location / {
        proxy_pass http://127.0.0.1:$3;
        proxy_http_version 1.1;
        proxy_set_header Host \$http_host;
        proxy_set_header X-Forwarded-Host \$http_host;
        proxy_set_header X-Forwarded-Port \$server_port;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_request_buffering off;
        proxy_buffering off;
    }
}
EOF
  sudo ln -sf "/etc/nginx/sites-available/$1" "/etc/nginx/sites-enabled/$1"
}
site mobsf 8000 8001
site jenkins 8080 8081

sudo nginx -t -q
sudo systemctl enable -q nginx
sudo systemctl restart nginx
echo "lab CA: $PKI/ca.crt (import it in the host browser to avoid warnings)"
