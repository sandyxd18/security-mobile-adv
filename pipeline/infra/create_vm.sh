#!/usr/bin/env bash
# Create the mobsec-lab VirtualBox VM from the Ubuntu Noble cloud image.
#
# Usage: pipeline/infra/create_vm.sh [path/to/noble-server-cloudimg-amd64.img]
#
# Idempotent for the disk: an existing VDI is reused. The VM itself must not
# exist yet (delete it with `VBoxManage unregistervm mobsec-lab --delete`).
set -euo pipefail

VM_NAME="${VM_NAME:-mobsec-lab}"
VM_CPUS="${VM_CPUS:-6}"
VM_RAM_MB="${VM_RAM_MB:-14336}"
VM_DISK_MB="${VM_DISK_MB:-102400}"
VM_USER="${VM_USER:-$USER}"
SSH_PUBKEY_FILE="${SSH_PUBKEY_FILE:-$HOME/.ssh/mobsec-lab.pub}"
IMAGE="${1:-$HOME/Documents/PRIVATE_CLOUD/noble-server-cloudimg-amd64.img}"

HERE="$(cd "$(dirname "$0")" && pwd)"
VM_DIR="$(VBoxManage list systemproperties \
  | sed -n 's/^Default machine folder: *//p')/$VM_NAME"
DISK="$VM_DIR/$VM_NAME.vdi"
SEED_DIR="$VM_DIR/seed"

if VBoxManage showvminfo "$VM_NAME" >/dev/null 2>&1; then
  echo "VM $VM_NAME already exists" >&2
  exit 1
fi
[ -r "$SSH_PUBKEY_FILE" ] || { echo "missing $SSH_PUBKEY_FILE" >&2; exit 1; }
mkdir -p "$SEED_DIR"

# 1. Disk: clone the qcow2 cloud image to VDI (VirtualBox reads QCOW itself).
if [ ! -f "$DISK" ]; then
  VBoxManage clonemedium disk "$IMAGE" "$DISK" --format VDI
  VBoxManage modifymedium disk "$DISK" --resize "$VM_DISK_MB"
fi

# 2. cloud-init NoCloud seed as a VISO (ISO built by VirtualBox on the fly).
pubkey="$(cat "$SSH_PUBKEY_FILE")"
sed -e "s|__SSH_PUBKEY__|$pubkey|" -e "s|__USER__|$VM_USER|" \
  "$HERE/cloud-init/user-data.tpl" > "$SEED_DIR/user-data"
printf 'instance-id: %s-%s\nlocal-hostname: %s\n' \
  "$VM_NAME" "$(date +%s)" "$VM_NAME" > "$SEED_DIR/meta-data"
# VISO lines are parsed like a Bourne shell, so quote paths: the default
# machine folder ("VirtualBox VMs") contains a space.
cat > "$SEED_DIR/seed.viso" <<EOF
--iprt-iso-maker-file-marker-bourne-sh $(cat /proc/sys/kernel/random/uuid)
--volume-id=cidata
'/user-data=$SEED_DIR/user-data'
'/meta-data=$SEED_DIR/meta-data'
EOF

# 3. VM definition. Nested VT-x stays on for experiments, but the Android
# emulator runs on the host: nested KVM inside VirtualBox crashed the guest
# kernel. Only SSH and the HTTPS front ends are forwarded, all to host
# loopback; the emulator's proxy traffic travels inside the adb TLS relay.
VBoxManage createvm --name "$VM_NAME" --ostype Ubuntu_64 --register \
  --basefolder "$(dirname "$VM_DIR")"
VBoxManage modifyvm "$VM_NAME" \
  --cpus "$VM_CPUS" --memory "$VM_RAM_MB" \
  --nested-hw-virt on --paravirt-provider kvm \
  --graphicscontroller vmsvga --vram 16 \
  --audio-enabled off --usb-ehci off --usb-xhci off \
  --boot1 disk --boot2 none --boot3 none --boot4 none \
  --nic1 nat \
  --natpf1 "ssh,tcp,127.0.0.1,2222,,22" \
  --natpf1 "jenkins,tcp,127.0.0.1,8080,,8080" \
  --natpf1 "mobsf,tcp,127.0.0.1,8000,,8000" \
  --natpf1 "mailpit,tcp,127.0.0.1,8025,,8025" \
  --uart1 0x3F8 4 --uart-mode1 file "$VM_DIR/serial.log"
VBoxManage storagectl "$VM_NAME" --name SATA --add sata --controller IntelAhci \
  --portcount 2 --hostiocache on
VBoxManage storageattach "$VM_NAME" --storagectl SATA --port 0 --device 0 \
  --type hdd --medium "$DISK" --nonrotational on --discard on
VBoxManage storageattach "$VM_NAME" --storagectl SATA --port 1 --device 0 \
  --type dvddrive --medium "$SEED_DIR/seed.viso"

echo "Created $VM_NAME. Start it with:"
echo "  setsid nohup VBoxManage startvm $VM_NAME --type headless >/dev/null 2>&1 &"
echo "  ssh -i ~/.ssh/mobsec-lab -p 2222 $VM_USER@127.0.0.1"
