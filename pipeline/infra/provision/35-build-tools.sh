#!/usr/bin/env bash
# Build toolchains for the test apps: extra Android platforms for Gradle
# projects and the Flutter SDK (stable) for Flutter projects.
# Run inside the VM as the lab user after 10-android-sdk.sh. Safe to rerun.
set -euo pipefail

. "$HOME/.android-env.sh"
FLUTTER_DIR="${FLUTTER_DIR:-$HOME/flutter}"

sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  xz-utils zip unzip libglu1-mesa >/dev/null

# Recent AGP versions compile against API 34-36; installing them up front
# avoids Gradle downloading SDK packages in the middle of a scan.
yes | sdkmanager --licenses >/dev/null || true
sdkmanager --install "platforms;android-34" "platforms;android-35" \
  "platforms;android-36" "build-tools;35.0.0" >/dev/null

# Some apps pin an exact Java toolchain (Allsafe: Java 18). Gradle only
# picks toolchains it can find, so extra JDKs are unpacked under ~/jdks and
# listed in ~/.gradle/gradle.properties.
JDK_DIR="$HOME/jdks"
install_temurin() {  # install_temurin MAJOR RELEASE_TAG FILE
  local dest="$JDK_DIR/temurin-$1" base
  [ -x "$dest/bin/java" ] && return
  base="https://github.com/adoptium/temurin$1-binaries/releases/download/$2"
  local tmp; tmp="$(mktemp -d)"
  curl -fsSL -o "$tmp/$3" "$base/$3"
  curl -fsSL -o "$tmp/$3.sha256.txt" "$base/$3.sha256.txt"
  (cd "$tmp" && sha256sum -c "$3.sha256.txt" >/dev/null)
  mkdir -p "$dest"
  tar -xzf "$tmp/$3" -C "$dest" --strip-components=1
  rm -rf "$tmp"
}
install_temurin 18 jdk-18.0.2.1%2B1 OpenJDK18U-jdk_x64_linux_hotspot_18.0.2.1_1.tar.gz
mkdir -p "$HOME/.gradle"
touch "$HOME/.gradle/gradle.properties"
sed -i '/^org.gradle.java.installations.paths=/d' "$HOME/.gradle/gradle.properties"
echo "org.gradle.java.installations.paths=$JDK_DIR/temurin-18" \
  >> "$HOME/.gradle/gradle.properties"

if [ ! -x "$FLUTTER_DIR/bin/flutter" ]; then
  git clone -q --depth 1 --branch stable \
    https://github.com/flutter/flutter.git "$FLUTTER_DIR"
fi
export PATH="$FLUTTER_DIR/bin:$PATH"
flutter config --no-analytics --android-sdk "$ANDROID_SDK_ROOT" >/dev/null
dart --disable-analytics >/dev/null 2>&1 || true
flutter precache --android >/dev/null
yes | flutter doctor --android-licenses >/dev/null 2>&1 || true

if ! grep -q 'flutter/bin' "$HOME/.android-env.sh"; then
  echo "export PATH=\"$FLUTTER_DIR/bin:\$PATH\"" >> "$HOME/.android-env.sh"
fi
flutter --version | head -1
