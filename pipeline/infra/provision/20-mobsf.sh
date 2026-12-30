#!/usr/bin/env bash
# Install MobSF (sandyxd18/security-mobile-adv) as a systemd service.
# Run inside the VM as the lab user after 10-android-sdk.sh. Safe to rerun.
set -euo pipefail

REPO="${MOBSF_REPO:-https://github.com/sandyxd18/security-mobile-adv.git}"
BRANCH="${MOBSF_BRANCH:-master}"
DIR="${MOBSF_DIR:-$HOME/mobsf}"
ENV_FILE=/etc/mobsf/env
. "$HOME/.android-env.sh"

sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  git python3-venv python3-dev build-essential libffi-dev libssl-dev \
  libxml2-dev libxslt1-dev libjpeg-dev zlib1g-dev fontconfig >/dev/null

if [ -d "$DIR/.git" ]; then
  git -C "$DIR" fetch -q origin "$BRANCH"
  git -C "$DIR" checkout -q -B "$BRANCH" "origin/$BRANCH"
else
  git clone -q --filter=blob:none --branch "$BRANCH" "$REPO" "$DIR"
fi

python3 -m venv "$DIR/.venv"
"$DIR/.venv/bin/pip" install -q --upgrade pip
"$DIR/.venv/bin/pip" install -q "$DIR"

# Runtime settings. The emulator runs on the host (see pipeline/infra/host/).
# adb reaches it through the TLS relay (45-isolation.sh): 127.0.0.1:15555 in
# this VM -> TLS -> host relay -> emulator adb. The app's proxy traffic uses
# adb reverse (MOBSF_PROXY_IP=127.0.0.1), so it rides inside the same TLS
# tunnel. MobSF's outbound requests, including what mitmproxy forwards for
# the app, go through the egress gateway on 127.0.0.1:3128 (spec S-14).
# The API key is generated once and kept in a root-owned file; the pipeline
# reads it from there (never from the repository).
if [ ! -f "$ENV_FILE" ]; then
  sudo install -d -m 0750 -o root -g "$USER" /etc/mobsf
  key="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  echo "MOBSF_API_KEY=$key" | sudo tee "$ENV_FILE" >/dev/null
  sudo chown root:"$USER" "$ENV_FILE"
  sudo chmod 0640 "$ENV_FILE"
fi
set_env() {  # set_env KEY VALUE: add or replace one line in the env file
  sudo sed -i "/^$1=/d" "$ENV_FILE"
  echo "$1=$2" | sudo tee -a "$ENV_FILE" >/dev/null
}
set_env MOBSF_ANALYZER_IDENTIFIER 127.0.0.1:15555
set_env MOBSF_PROXY_IP 127.0.0.1
set_env MOBSF_PROXY_PORT 1337
set_env MOBSF_UPSTREAM_PROXY_ENABLED 1
set_env MOBSF_UPSTREAM_PROXY_TYPE http
set_env MOBSF_UPSTREAM_PROXY_IP 127.0.0.1
set_env MOBSF_UPSTREAM_PROXY_PORT 3128
set_env MOBSF_ADB_BINARY "$ANDROID_SDK_ROOT/platform-tools/adb"
set_env JAVA_HOME /usr/lib/jvm/java-17-openjdk-amd64
set_env TIME_ZONE Asia/Jakarta
# Pipeline results shown at /pipeline/ (opened read-only by MobSF).
set_env MOBSF_PIPELINE_DB "$HOME/mobsec-pipeline/pipeline.db"

# Database, admin user (fork default hacker/hacker) and roles.
(
  set -a; . "$ENV_FILE"; set +a
  cd "$DIR"
  .venv/bin/python manage.py makemigrations -v 0
  .venv/bin/python manage.py makemigrations StaticAnalyzer -v 0
  .venv/bin/python manage.py migrate -v 0
  DJANGO_SUPERUSER_USERNAME=hacker DJANGO_SUPERUSER_PASSWORD=hacker \
    .venv/bin/python manage.py createsuperuser --noinput --email "" \
    2>/dev/null || true
  .venv/bin/python manage.py create_roles
)

sudo tee /etc/systemd/system/mobsf.service >/dev/null <<EOF
[Unit]
Description=Mobile Security Framework (security-mobile-adv)
After=network-online.target
Wants=network-online.target

[Service]
User=$USER
WorkingDirectory=$DIR
EnvironmentFile=$ENV_FILE
# Files MobSF writes (uploads, reports, database) are not world-readable.
UMask=0027
Environment=PATH=$DIR/.venv/bin:$ANDROID_SDK_ROOT/platform-tools:/usr/lib/jvm/java-17-openjdk-amd64/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=$DIR/.venv/bin/gunicorn --config scripts/gunicorn_config.py \
  -b 127.0.0.1:8001 mobsf.MobSF.wsgi:application \
  --workers=1 --threads=10 --timeout=3600 --worker-tmp-dir=/dev/shm
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now mobsf.service
sudo systemctl restart mobsf.service
chmod -R o-rwx "$HOME/.MobSF" 2>/dev/null || true

for _ in $(seq 1 60); do
  # Backend on loopback; 25-tls.sh puts HTTPS :8000 in front of it.
  if curl -fs -o /dev/null http://127.0.0.1:8001/login/; then
    echo "MobSF is up on 127.0.0.1:8001"
    exit 0
  fi
  sleep 5
done
echo "MobSF did not come up, check: journalctl -u mobsf" >&2
exit 1
