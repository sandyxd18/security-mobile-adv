#!/usr/bin/env bash
# Channel encryption and DAST isolation services (specs S-13, S-14).
# Run inside the VM as the lab user after 25-tls.sh and 30-jenkins-git-mail.sh.
# Safe to rerun.
#
# * mobsec-adb-relay: TLS client relay, 127.0.0.1:15555 -> host 10.0.2.2:5565
#   (the host side is pipeline/infra/host/start_adb_relay.sh). MobSF and the
#   pipeline use 127.0.0.1:15555 as the emulator serial.
# * mobsec-egress: egress gateway on 127.0.0.1:3128, MobSF's upstream proxy.
#   Deny by default; allowlist in /etc/mobsec-lab/egress-allow.txt; every
#   attempt logged to /var/log/mobsec-egress/egress.jsonl (root-readable).
# * mobsec-firewall: nftables rules. Backend and proxy ports accept loopback
#   only, and the only port this VM may open on the host (10.0.2.2) is the
#   TLS relay, so the plaintext adb port cannot be used by mistake.
# * Pipeline data (SQLite database, reports) is readable by the lab user only.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PKI=/etc/mobsec-lab/pki
OPT=/opt/mobsec-lab
ALLOW=/etc/mobsec-lab/egress-allow.txt

if ! sudo test -f "$PKI/adb-relay-client.crt"; then
  echo "run 25-tls.sh first (lab PKI missing)" >&2
  exit 1
fi

sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables >/dev/null
sudo install -d -m 0755 "$OPT"
sudo install -m 0755 "$HERE/../tls_relay.py" "$HERE/../egress_gateway.py" "$OPT/"
if [ ! -f "$ALLOW" ]; then
  sudo tee "$ALLOW" >/dev/null <<'EOF'
# Destinations the egress gateway may forward to (spec S-14): only systems
# the team controls, one per line: host, host:port or *.domain.
# Empty = nothing leaves the lab during DAST.
EOF
fi

# Shared systemd hardening for the two Python services.
HARDEN='DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
Restart=on-failure
RestartSec=3'

sudo tee /etc/systemd/system/mobsec-adb-relay.service >/dev/null <<EOF
[Unit]
Description=mobsec-lab adb TLS relay (VM side)
After=network-online.target
Wants=network-online.target

[Service]
LoadCredential=ca.crt:$PKI/ca.crt
LoadCredential=client.crt:$PKI/adb-relay-client.crt
LoadCredential=client.key:$PKI/adb-relay-client.key
ExecStart=/usr/bin/python3 $OPT/tls_relay.py client \\
  --listen 127.0.0.1:15555 --target 10.0.2.2:5565 \\
  --server-name adb-relay.mobsec-lab \\
  --cert %d/client.crt --key %d/client.key --ca %d/ca.crt
$HARDEN

[Install]
WantedBy=multi-user.target
EOF

sudo tee /etc/systemd/system/mobsec-egress.service >/dev/null <<EOF
[Unit]
Description=mobsec-lab egress gateway (deny by default, spec S-14)
After=network-online.target
Before=mobsf.service

[Service]
LoadCredential=sink.crt:$PKI/sinkhole.crt
LoadCredential=sink.key:$PKI/sinkhole.key
LogsDirectory=mobsec-egress
LogsDirectoryMode=0750
UMask=0027
ExecStart=/usr/bin/python3 $OPT/egress_gateway.py --listen 127.0.0.1:3128 \\
  --log /var/log/mobsec-egress/egress.jsonl --allow $ALLOW \\
  --sink-cert %d/sink.crt --sink-key %d/sink.key
$HARDEN

[Install]
WantedBy=multi-user.target
EOF

sudo tee /etc/mobsec-lab/firewall.nft >/dev/null <<'EOF'
# Managed by pipeline/infra/provision/45-isolation.sh
table inet mobsec_lab
delete table inet mobsec_lab
table inet mobsec_lab {
    chain input {
        type filter hook input priority 0; policy accept;
        # Backends behind nginx, MobSF's proxy, egress gateway, adb relay
        # and SMTP: loopback only.
        iifname != "lo" tcp dport { 1025, 1337, 3128, 8001, 8081, 15555 } drop
    }
    chain output {
        type filter hook output priority 0; policy accept;
        # Connections to the host (VirtualBox NAT 10.0.2.2 is host loopback)
        # only through the TLS relay. Matching the SYN rather than conntrack
        # state keeps replies to port forwards (SSH, HTTPS) working even for
        # sessions that were open before the rules were loaded. UDP to the
        # host is blocked too, except DHCP (the NAT's DHCP server is 10.0.2.2).
        ip daddr 10.0.2.2 tcp dport != 5565 tcp flags & (syn | ack) == syn counter reject
        ip daddr 10.0.2.2 udp dport != 67 counter reject
    }
}
EOF
sudo tee /etc/systemd/system/mobsec-firewall.service >/dev/null <<'EOF'
[Unit]
Description=mobsec-lab nftables rules
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/mobsec-lab/firewall.nft
ExecStop=/usr/sbin/nft delete table inet mobsec_lab

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable -q mobsec-firewall mobsec-adb-relay mobsec-egress
sudo systemctl restart mobsec-firewall mobsec-adb-relay mobsec-egress

# Pipeline data: lab user only.
install -d -m 0700 "$HOME/mobsec-pipeline"
chmod -R go-rwx "$HOME/mobsec-pipeline"

systemctl is-active mobsec-firewall mobsec-adb-relay mobsec-egress
