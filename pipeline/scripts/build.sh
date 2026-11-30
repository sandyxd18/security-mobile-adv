#!/usr/bin/env bash
# Build the checked-out app (./app) into an APK and write its path to
# out/apk_path. APP_BUILD selects the toolchain: gradle or flutter.
set -euo pipefail

APP_DIR="${APP_DIR:-app}"
OUT="${OUT:-out}"
FLUTTER_MODE="${FLUTTER_MODE:-release}"
[ -f "$HOME/.android-env.sh" ] && . "$HOME/.android-env.sh"
mkdir -p "$OUT"

pick_apk() {
  # Prefer a universal or x86_64 APK: the emulator is x86_64.
  find "$1" -name '*.apk' -path '*outputs*' ! -name '*androidTest*' \
    -printf '%T@ %p\n' 2>/dev/null | sort -rn | cut -d' ' -f2- \
    | grep -E 'universal|x86_64|app-(debug|release)\.apk' | head -1
}

FLUTTER_GIT=https://github.com/flutter/flutter.git

# Flutter release to build with: FLUTTER_VERSION if set, otherwise the
# release whose revision is recorded in the app's .metadata (the version
# the project was made with). Empty means the default SDK on PATH.
# Newer Flutter releases reject older Gradle wrappers, so pinning matters.
flutter_version() {
  if [ -n "${FLUTTER_VERSION:-}" ]; then
    echo "$FLUTTER_VERSION"
    return
  fi
  local rev
  rev="$(sed -n 's/^ *revision: *"\{0,1\}\([0-9a-f]\{40\}\)"\{0,1\}.*/\1/p' \
    "$APP_DIR/.metadata" 2>/dev/null | head -1)"
  [ -n "$rev" ] || return 0
  git ls-remote --tags "$FLUTTER_GIT" \
    | awk -v r="$rev" '$1 == r { sub("refs/tags/", "", $2); print $2 }' \
    | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' | head -1 || true
}

use_flutter() {
  local tag="$1" dir
  if [ -z "$tag" ] || ! [[ "$tag" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Flutter: default SDK ($(command -v flutter))"
    return
  fi
  dir="$HOME/flutter-sdks/$tag"
  if [ ! -x "$dir/bin/flutter" ]; then
    mkdir -p "$HOME/flutter-sdks"
    git clone -q --depth 1 --branch "$tag" "$FLUTTER_GIT" "$dir"
  fi
  export PATH="$dir/bin:$PATH"
  echo "Flutter: pinned $tag"
}

case "${APP_BUILD:?APP_BUILD is not set}" in
  gradle)
    chmod +x "$APP_DIR/gradlew"
    # shellcheck disable=SC2086  # BUILD_ARGS is a word list on purpose
    (cd "$APP_DIR" && ./gradlew --no-daemon --console=plain assembleDebug ${BUILD_ARGS:-})
    apk="$(pick_apk "$APP_DIR")"
    ;;
  flutter)
    use_flutter "$(flutter_version)"
    (cd "$APP_DIR" && flutter pub get \
      && flutter build apk "--$FLUTTER_MODE" --target-platform android-x64,android-arm64 \
           ${BUILD_ARGS:-})
    apk="$(pick_apk "$APP_DIR/build")"
    ;;
  *)
    echo "unknown APP_BUILD: $APP_BUILD" >&2
    exit 2
    ;;
esac

if [ -z "${apk:-}" ] || [ ! -f "$apk" ]; then
  echo "no APK produced" >&2
  exit 1
fi
realpath "$apk" > "$OUT/apk_path"
echo "APK: $apk ($(du -h "$apk" | cut -f1))"
