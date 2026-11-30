#!/usr/bin/env bash
# Install Jenkins LTS (configured as code), local bare Git repositories that
# trigger Jenkins on push, and Mailpit as a local SMTP sink.
# Run inside the VM as the lab user after 25-tls.sh (lab PKI). Safe to rerun.
#
# Specs S-12/S-13: Mailpit's web UI and API need a password and use TLS,
# SMTP requires STARTTLS, and Jenkins listens on loopback behind nginx TLS.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HOME/.android-env.sh"
GIT_ROOT=/srv/git
JENKINS_HOME=/var/lib/jenkins
CASC_DIR=/etc/jenkins/casc
SECRETS=/etc/jenkins/lab-secrets   # admin password, generated once
PKI=/etc/mobsec-lab/pki
# Mailpit UI/API password: its own file, not in Jenkins' environment, so
# build scripts of the apps under test never see it.
MAILPIT_SECRET=/etc/mobsec-lab/mailpit.secret
MAILPIT_HTPASSWD=/etc/mobsec-lab/mailpit-ui.htpasswd

if ! sudo test -f "$PKI/server.crt"; then
  echo "run 25-tls.sh first (lab PKI missing)" >&2
  exit 1
fi

# --- Mailpit (SMTP STARTTLS :1025 loopback, web UI/API HTTPS :8025) ----------
if ! command -v mailpit >/dev/null; then
  curl -fsSL https://raw.githubusercontent.com/axllent/mailpit/develop/install.sh \
    | sudo bash
fi
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq apache2-utils >/dev/null
if ! sudo test -f "$MAILPIT_SECRET"; then
  pw="$(head -c 18 /dev/urandom | base64 | tr -d '/+=')"
  printf 'MAILPIT_USER=mobsec\nMAILPIT_PASSWORD=%s\n' "$pw" \
    | sudo tee "$MAILPIT_SECRET" >/dev/null
  sudo chown root:"$USER" "$MAILPIT_SECRET"
  sudo chmod 0640 "$MAILPIT_SECRET"
fi
mp_pw="$(sudo sed -n 's/^MAILPIT_PASSWORD=//p' "$MAILPIT_SECRET")"
sudo htpasswd -cbB "$MAILPIT_HTPASSWD" mobsec "$mp_pw" 2>/dev/null
sudo chmod 0600 "$MAILPIT_HTPASSWD"
unset mp_pw

sudo tee /etc/systemd/system/mailpit.service >/dev/null <<EOF
[Unit]
Description=Mailpit SMTP sink
After=network.target

[Service]
# Keep messages on disk: without --database Mailpit uses a temporary store
# that is emptied on every restart, which loses the evidence for spec S-08.
# Certificates and the password file are passed as systemd credentials (%d)
# because the service runs as a dynamic user that cannot read /etc/mobsec-lab.
LoadCredential=tls.crt:$PKI/server.crt
LoadCredential=tls.key:$PKI/server.key
LoadCredential=ui-auth:$MAILPIT_HTPASSWD
ExecStart=/usr/local/bin/mailpit --listen 0.0.0.0:8025 --smtp 127.0.0.1:1025 \\
  --database /var/lib/mailpit/mailpit.db \\
  --ui-tls-cert %d/tls.crt --ui-tls-key %d/tls.key --ui-auth-file %d/ui-auth \\
  --smtp-tls-cert %d/tls.crt --smtp-tls-key %d/tls.key --smtp-require-starttls
Restart=on-failure
DynamicUser=yes
StateDirectory=mailpit

[Install]
WantedBy=multi-user.target
EOF

# --- Jenkins LTS ------------------------------------------------------------
if ! dpkg -s jenkins >/dev/null 2>&1; then
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    openjdk-21-jre-headless fontconfig >/dev/null
  sudo install -d -m 0755 /etc/apt/keyrings
  sudo curl -fsSL -o /etc/apt/keyrings/jenkins-keyring.asc \
    https://pkg.jenkins.io/debian-stable/jenkins.io-2026.key
  echo "deb [signed-by=/etc/apt/keyrings/jenkins-keyring.asc] https://pkg.jenkins.io/debian-stable binary/" \
    | sudo tee /etc/apt/sources.list.d/jenkins.list >/dev/null
  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq jenkins >/dev/null
  sudo systemctl stop jenkins
fi

# Admin password generated once, readable by root and the lab user only.
if [ ! -f "$SECRETS" ]; then
  sudo install -d -m 0750 -o root -g "$USER" /etc/jenkins
  pw="$(head -c 18 /dev/urandom | base64 | tr -d '/+=')"
  printf 'JENKINS_ADMIN_PASSWORD=%s\n' "$pw" | sudo tee "$SECRETS" >/dev/null
  sudo chown root:"$USER" "$SECRETS"
  sudo chmod 0640 "$SECRETS"
fi

# Plugins (with dependencies) via the plugin installation manager.
PIM=/opt/jenkins-plugin-manager.jar
if [ ! -f "$PIM" ]; then
  url="$(curl -fsSL https://api.github.com/repos/jenkinsci/plugin-installation-manager-tool/releases/latest \
    | jq -r '.assets[] | select(.name|endswith(".jar")) | .browser_download_url' | head -1)"
  sudo curl -fsSL -o "$PIM" "$url"
fi
# Lab simplification: Jenkins runs as the lab user, so builds share the
# user's Android SDK, AVD and adb server with MobSF (one emulator for all).
sudo chown -R "$USER":"$USER" "$JENKINS_HOME" /var/cache/jenkins /var/log/jenkins
java -jar "$PIM" --war /usr/share/java/jenkins.war \
  --plugin-download-directory "$JENKINS_HOME/plugins" \
  --plugins configuration-as-code job-dsl workflow-aggregator git email-ext \
            credentials-binding timestamper ws-cleanup pipeline-stage-view \
  >/dev/null

# Configuration as Code: admin user, no setup wizard, SMTP to Mailpit,
# MobSF API key as a secret credential, and one pipeline job per app repo.
sudo install -d -m 0750 -o "$USER" -g "$USER" "$CASC_DIR"
cp "$HERE/../jenkins/casc.yaml" "$HERE/../jenkins/jobs.groovy" "$CASC_DIR/"
cp "$HERE/../apps.conf" "$CASC_DIR/apps.conf"

sudo install -d /etc/systemd/system/jenkins.service.d
sudo tee /etc/systemd/system/jenkins.service.d/override.conf >/dev/null <<EOF
[Service]
User=$USER
Group=$USER
Environment="JAVA_OPTS=-Djava.awt.headless=true -Djenkins.install.runSetupWizard=false -Dhudson.plugins.git.GitSCM.ALLOW_LOCAL_CHECKOUT=true -Dhudson.plugins.git.GitStatus.NOTIFY_COMMIT_ACCESS_CONTROL=disabled-for-polling"
Environment="CASC_JENKINS_CONFIG=$CASC_DIR/casc.yaml"
# Jenkins itself needs Java 21+; builds keep JAVA_HOME (JDK 17) from the
# MobSF env file for Gradle.
Environment="JENKINS_JAVA_CMD=/usr/lib/jvm/java-21-openjdk-amd64/bin/java"
Environment="ANDROID_SDK_ROOT=$ANDROID_SDK_ROOT"
Environment="ANDROID_HOME=$ANDROID_SDK_ROOT"
# Loopback only; nginx (25-tls.sh) serves HTTPS on :8080.
Environment="JENKINS_PORT=8081"
Environment="JENKINS_LISTEN_ADDRESS=127.0.0.1"
UMask=0027
EnvironmentFile=$SECRETS
EnvironmentFile=/etc/mobsf/env
EOF

# --- Local Git server -------------------------------------------------------
# Bare repos live in /srv/git. App repos get a post-receive hook that asks
# Jenkins to poll (git plugin notifyCommit, allowed without auth for polling
# only), so a push starts the matching scan job.
sudo install -d -m 0755 -o "$USER" -g "$USER" "$GIT_ROOT"

sudo systemctl daemon-reload
sudo systemctl enable --now mailpit.service
sudo systemctl restart mailpit.service
sudo systemctl enable jenkins
sudo systemctl reset-failed jenkins || true
sudo systemctl restart jenkins

for _ in $(seq 1 60); do
  if curl -fs -o /dev/null http://127.0.0.1:8081/login; then
    sudo chmod -R o-rwx "$JENKINS_HOME"
    echo "Jenkins is up (https://127.0.0.1:8080 via nginx), Mailpit on https://127.0.0.1:8025"
    exit 0
  fi
  sleep 5
done
echo "Jenkins did not come up, check: journalctl -u jenkins" >&2
exit 1
