#!/usr/bin/env bash
# Install JDK 17, the Android SDK and an API 30 AVD that MobSF can use for
# dynamic analysis (MobSF supports API <= 30 with a writable /system).
# Run inside the VM as the lab user. Safe to rerun.
set -euo pipefail

SDK="${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}"
API="${AVD_API:-30}"
IMAGE="system-images;android-${API};google_apis;x86_64"
AVD_NAME="${AVD_NAME:-mobsf-api${API}}"
REPO_XML="https://dl.google.com/android/repository/repository2-1.xml"

sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  openjdk-17-jdk-headless unzip curl python3 \
  libpulse0 libgl1 libnss3 libxcomposite1 libxcursor1 libxdamage1 \
  libxi6 libxtst6 libxkbfile1 libxrandr2 libasound2t64 libdbus-1-3 \
  libbz2-1.0 >/dev/null

# Latest command-line tools, found from Google's repository index.
if [ ! -x "$SDK/cmdline-tools/latest/bin/sdkmanager" ]; then
  url_file="$(curl -fsSL "$REPO_XML" | python3 -c '
import re, sys
xml = sys.stdin.read()
pkg = re.search(r"<remotePackage path=\"cmdline-tools;latest\">(.*?)</remotePackage>", xml, re.S).group(1)
print(re.search(r"<url>(commandlinetools-linux-[0-9]+_latest\.zip)</url>", pkg).group(1))')"
  tmp="$(mktemp -d)"
  curl -fsSL -o "$tmp/cmdline-tools.zip" \
    "https://dl.google.com/android/repository/$url_file"
  unzip -q "$tmp/cmdline-tools.zip" -d "$tmp"
  mkdir -p "$SDK/cmdline-tools"
  rm -rf "$SDK/cmdline-tools/latest"
  mv "$tmp/cmdline-tools" "$SDK/cmdline-tools/latest"
  rm -rf "$tmp"
fi

export ANDROID_SDK_ROOT="$SDK" ANDROID_HOME="$SDK"
export PATH="$SDK/cmdline-tools/latest/bin:$SDK/platform-tools:$SDK/emulator:$PATH"

yes | sdkmanager --licenses >/dev/null || true
sdkmanager --install "platform-tools" "emulator" \
  "platforms;android-${API}" "build-tools;34.0.0" "$IMAGE" >/dev/null

if ! avdmanager list avd -c | grep -qx "$AVD_NAME"; then
  echo no | avdmanager create avd -n "$AVD_NAME" -k "$IMAGE" -d pixel_4_xl
fi
# Headless-friendly AVD settings.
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

# Shell environment for later logins and for Jenkins.
profile="$HOME/.android-env.sh"
cat > "$profile" <<EOF
export ANDROID_SDK_ROOT="$SDK"
export ANDROID_HOME="$SDK"
export PATH="$SDK/cmdline-tools/latest/bin:$SDK/platform-tools:$SDK/emulator:\$PATH"
EOF
grep -q android-env.sh "$HOME/.bashrc" || echo ". $profile" >> "$HOME/.bashrc"

echo "Android SDK ready at $SDK, AVD: $AVD_NAME"
