#cloud-config
# Base cloud-init for the mobsec-lab VM.
# create_vm.sh replaces __SSH_PUBKEY__ and __USER__ before building the seed.
# Heavier tooling (Android SDK, MobSF, Jenkins) is installed later by the
# provision/*.sh scripts over SSH so each step can be rerun and debugged.
hostname: mobsec-lab
fqdn: mobsec-lab.local
manage_etc_hosts: true
timezone: Asia/Jakarta

users:
  - name: __USER__
    groups: [sudo, kvm]
    shell: /bin/bash
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    lock_passwd: true
    ssh_authorized_keys:
      - __SSH_PUBKEY__

ssh_pwauth: false
disable_root: true

growpart:
  mode: auto
  devices: ["/"]
resize_rootfs: true

package_update: true
packages:
  - cpu-checker
  - curl
  - git
  - unzip
  - jq
  - sqlite3

final_message: "mobsec-lab cloud-init done after $UPTIME seconds"
