#!/usr/bin/env bash
# Plan B: run the MobSF emulator on the host instead of inside the VM.
# Nested KVM inside VirtualBox crashed the guest kernel (kvm_intel
# vmx_vmexit NULL dereference), so the AVD runs on the host's KVM and MobSF
# in the VM reaches it over adb through VirtualBox NAT (10.0.2.2).
#
# Installs, without sudo: a portable JDK 17 and the Android SDK under
# ~/Android, plus an API 30 google_apis AVD. Safe to rerun.
set -euo pipefail

BASE="${ANDROID_BASE:-$HOME/Android}"
SDK="$BASE/Sdk"
JDK="$BASE/jdk-17"
API="${AVD_API:-30}"
IMAGE="system-images;android-${API};google_apis;x86_64"
AVD_NAME="${AVD_NAME:-mobsf-api${API}}"
REPO_XML="https://dl.google.com/android/repository/repository2-1.xml"

mkdir -p "$BASE"
if [ ! -x "$JDK/bin/java" ]; then
  tmp="$(mktemp -d)"
  curl -fsSL -o "$tmp/jdk.tar.gz" \
    "https://api.adoptium.net/v3/binary/latest/17/ga/linux/x64/jdk/hotspot/normal/eclipse"
  mkdir -p "$JDK"
  tar -xzf "$tmp/jdk.tar.gz" -C "$JDK" --strip-components=1
  rm -rf "$tmp"
fi
export JAVA_HOME="$JDK"

if [ ! -x "$SDK/cmdline-tools/latest/bin/sdkmanager" ]; then
  url_file="$(curl -fsSL "$REPO_XML" | python3 -c '
import re, sys
xml = sys.stdin.read()
pkg = re.search(r"<remotePackage path=\"cmdline-tools;latest\">(.*?)</remotePackage>", xml, re.S).group(1)
print(re.search(r"<url>(commandlinetools-linux-[0-9]+_latest\.zip)</url>", pkg).group(1))')"
  tmp="$(mktemp -d)"
  curl -fsSL -o "$tmp/cmdline-tools.zip" \
    "https://dl.google.com/android/repository/$url_file"
  python3 -m zipfile -e "$tmp/cmdline-tools.zip" "$tmp"
  mkdir -p "$SDK/cmdline-tools"
  rm -rf "$SDK/cmdline-tools/latest"
  mv "$tmp/cmdline-tools" "$SDK/cmdline-tools/latest"
  chmod +x "$SDK/cmdline-tools/latest/bin/"*
  rm -rf "$tmp"
fi

export ANDROID_SDK_ROOT="$SDK" ANDROID_HOME="$SDK"
export PATH="$JDK/bin:$SDK/cmdline-tools/latest/bin:$SDK/emulator:$PATH"

yes | sdkmanager --licenses >/dev/null || true
sdkmanager --install "emulator" "platform-tools" "$IMAGE" >/dev/null

if ! avdmanager list avd -c | grep -qx "$AVD_NAME"; then
  echo no | avdmanager create avd -n "$AVD_NAME" -k "$IMAGE" -d pixel_4_xl
fi
cfg="$HOME/.android/avd/${AVD_NAME}.avd/config.ini"
for kv in "hw.ramSize=3072" "hw.cpu.ncore=2" "hw.keyboard=yes" \
          "disk.dataPartition.size=6G" "hw.gpu.enabled=no"; do
  k="${kv%%=*}"
  if grep -q "^$k=" "$cfg"; then
    sed -i "s|^$k=.*|$kv|" "$cfg"
  else
    echo "$kv" >> "$cfg"
  fi
done
echo "Host emulator ready: $AVD_NAME (start with pipeline/infra/host/start_emulator.sh)"
