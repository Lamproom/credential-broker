#!/usr/bin/env bash
# Local release builder for credential-broker (no GitHub Actions CI/Release).
#
# Builds on this workstation:
#   - broker-board in broker-builder:trixie (Debian 13: GTK 4, WebKitGTK 6, gtk4-layer-shell)
#   - broker (CGO_ENABLED=0) and broker-dialog in broker-builder:ubuntu-22.04
#   - broker.exe and broker-dialog.exe (GOOS=windows GOARCH=amd64)
#   - signed broker_<v>_android.apk using ~/.android/broker-release.jks + broker secret
#
# macOS and aarch64 Linux users compile from source (README.md has the macOS codesign line).
#
# Usage:
#   scripts/release.sh [--dry-run] [--rebuild-image] [--skip-tests] [--no-pkgbuild] [--no-install] [vX.Y.Z]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

BOARD_IMAGE="broker-builder:trixie"
LINUX_IMAGE="broker-builder:ubuntu-22.04"
PKGBUILD_REPO="${LAMPROOM_PKGBUILDS:-$HOME/Sites/lamproom-pkgbuilds}"
CACHE_ROOT="${LAMPROOM_BUILDER_CACHE:-/scratch/lamproom-builder}"
GO_CACHE="$CACHE_ROOT/go"
KEYSTORE="${BROKER_KEYSTORE:-$HOME/.android/broker-release.jks}"
EXPECTED_CERT="7178684979e2cbb5d04d77b44e66b2c81d7944420a3869138b7a169b30b7b76e"
REPO_SLUG="Lamproom/credential-broker"

dry_run=0
rebuild_image=0
skip_tests=0
no_pkgbuild=0
no_install=0
tag_arg=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) dry_run=1 ;;
    --rebuild-image) rebuild_image=1 ;;
    --skip-tests) skip_tests=1 ;;
    --no-pkgbuild) no_pkgbuild=1 ;;
    --no-install) no_install=1 ;;
    -h|--help)
      sed -n '2,13p' "$0"
      exit 0
      ;;
    -*)
      echo "error: unknown flag: $1" >&2
      exit 2
      ;;
    *)
      if [[ -n $tag_arg ]]; then
        echo "error: unexpected extra argument: $1" >&2
        exit 2
      fi
      tag_arg="$1"
      ;;
  esac
  shift
done

run_heavy() {
  if command -v lowprio >/dev/null 2>&1; then
    LOWPRIO_HERE=1 lowprio "$@"
  else
    "$@"
  fi
}

if [[ -z $tag_arg ]]; then
  echo "error: usage: scripts/release.sh [flags] vX.Y.Z" >&2
  exit 2
fi
TAG="$tag_arg"
if [[ ! $TAG =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
  echo "error: tag must look like vX.Y.Z, got $TAG" >&2
  exit 2
fi
VERSION="${BASH_REMATCH[1]}"

if (( ! dry_run )); then
  if [[ -n "$(git status --porcelain)" ]]; then
    echo "error: working tree is dirty; commit or stash changes before releasing" >&2
    exit 1
  fi
  if gh release view "$TAG" -R "$REPO_SLUG" >/dev/null 2>&1; then
    echo "error: GitHub release $TAG already exists in $REPO_SLUG" >&2
    exit 1
  fi
fi

# Resolve tag (do not overwrite an existing tag).
created_tag=0
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null 2>&1; then
  REF="$TAG"
elif [[ -n "$(git ls-remote --tags origin "refs/tags/$TAG")" ]]; then
  git fetch origin "refs/tags/$TAG:refs/tags/$TAG"
  REF="$TAG"
elif (( dry_run )); then
  REF="HEAD"
else
  echo "error: tag $TAG does not exist yet; create an annotated tag first with release notes (git tag -a $TAG)" >&2
  exit 1
fi

WORK_ROOT="/tmp/broker-release-${TAG}"
rm -rf "$WORK_ROOT"
mkdir -p "$WORK_ROOT/artifacts" "$GO_CACHE/pkg/mod" "$GO_CACHE/build"
SRC_DIR="$WORK_ROOT/src"
ARTIFACTS="$WORK_ROOT/artifacts"

cleanup() {
  local rc=$?
  if [[ -d $SRC_DIR ]]; then
    git -C "$REPO_ROOT" worktree remove --force "$SRC_DIR" >/dev/null 2>&1 || true
  fi
  if (( rc != 0 && created_tag == 1 )); then
    if [[ -z "$(git -C "$REPO_ROOT" ls-remote --tags origin "refs/tags/$TAG")" ]]; then
      git -C "$REPO_ROOT" tag -d "$TAG" >/dev/null 2>&1 || true
    fi
  fi
  if (( rc == 0 && dry_run == 0 )); then
    rm -rf "$WORK_ROOT"
  fi
}
trap cleanup EXIT

git worktree add --detach "$SRC_DIR" "$REF" >/dev/null

echo "==> Releasing $REPO_SLUG $TAG (from $REF)"

# 1) Local checks.
if (( ! skip_tests )); then
  echo "==> Running go vet and go test"
  (
    cd "$SRC_DIR"
    run_heavy go vet ./...
    run_heavy go test ./...
    (cd broker-dialog && run_heavy go vet . && run_heavy go build -o /tmp/broker-dialog-check .)
    rm -f /tmp/broker-dialog-check
    (cd broker-board && run_heavy go vet . && run_heavy go build -o /tmp/broker-board-check .)
    rm -f /tmp/broker-board-check
    for m in . broker-board broker-dialog; do
      (cd "$m" && GOOS=windows run_heavy go vet ./...)
    done
    for m in . broker-board; do
      (cd "$m" && GOOS=darwin run_heavy go vet ./...)
    done
  )
fi

# 2) Ensure Docker builder images exist.
if (( rebuild_image )) || ! docker image inspect "$BOARD_IMAGE" >/dev/null 2>&1; then
  echo "==> Building Docker image $BOARD_IMAGE"
  run_heavy docker build -t "$BOARD_IMAGE" -f "$REPO_ROOT/scripts/Dockerfile.board" "$REPO_ROOT/scripts"
fi
if (( rebuild_image )) || ! docker image inspect "$LINUX_IMAGE" >/dev/null 2>&1; then
  echo "==> Building Docker image $LINUX_IMAGE"
  run_heavy docker build -t "$LINUX_IMAGE" -f "$REPO_ROOT/scripts/Dockerfile.linux" "$REPO_ROOT/scripts"
fi

# 3) Build broker-board inside Debian 13 container.
echo "==> Building broker-board in $BOARD_IMAGE"
run_heavy docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v "$SRC_DIR:/work" \
  -v "$WORK_ROOT:/out" \
  -v "$GO_CACHE/pkg/mod:/gomod" \
  -v "$GO_CACHE/build:/gocache" \
  -w /work/broker-board \
  -e HOME=/tmp \
  -e GOMODCACHE=/gomod \
  -e GOCACHE=/gocache \
  "$BOARD_IMAGE" \
  go build -buildvcs=false -trimpath -ldflags "-s -w" -o /out/broker-board .

# 4) Build broker + broker-dialog inside Ubuntu 22.04 container and pack linux archive.
echo "==> Building broker and broker-dialog in $LINUX_IMAGE"
run_heavy docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v "$SRC_DIR:/work" \
  -v "$WORK_ROOT:/out" \
  -v "$ARTIFACTS:/artifacts" \
  -v "$GO_CACHE/pkg/mod:/gomod" \
  -v "$GO_CACHE/build:/gocache" \
  -w /work \
  -e HOME=/tmp \
  -e GOMODCACHE=/gomod \
  -e GOCACHE=/gocache \
  -e VERSION="$VERSION" \
  "$LINUX_IMAGE" bash -euo pipefail -c '
    d="broker_${VERSION}_linux_amd64"
    stage="/tmp/$d"
    rm -rf "$stage"
    mkdir -p "$stage"
    CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$stage/broker" .
    (cd broker-dialog && go build -buildvcs=false -trimpath -ldflags "-s -w" -o "$stage/broker-dialog" .)
    install -m755 /out/broker-board "$stage/broker-board"
    cp LICENSE README.md "$stage/"
    got="$("$stage/broker" --version 2>&1 | head -n 1)"
    echo "  smoke: broker --version -> $got"
    [[ " $got " == *" $VERSION "* ]] || { echo "error: broker says $got, expected $VERSION" >&2; exit 1; }
    ldd_out="$(ldd "$stage/broker-dialog" 2>&1 || true)"
    ! grep -Fq "not found" <<<"$ldd_out" || { printf '%s\n' "$ldd_out" >&2; exit 1; }
    tar -czf "/artifacts/${d}.tar.gz" -C /tmp "$d"
  '

# 5) Build Windows amd64 archive natively.
echo "==> Building Windows amd64"
(
  cd "$SRC_DIR"
  d="broker_${VERSION}_windows_amd64"
  stage="$WORK_ROOT/$d"
  rm -rf "$stage"
  mkdir -p "$stage"
  GOOS=windows GOARCH=amd64 run_heavy go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$stage/broker.exe" .
  (cd broker-dialog && GOOS=windows GOARCH=amd64 run_heavy go build -trimpath -ldflags "-s -w -H=windowsgui" -o "$stage/broker-dialog.exe" .)
  cp LICENSE README.md "$stage/"
  (cd "$WORK_ROOT" && 7z a -bd "$ARTIFACTS/${d}.zip" "$d" >/dev/null)
)

# 6) Build and sign Android APK locally.
echo "==> Building and signing Android APK"
if [[ ! -f $KEYSTORE ]]; then
  echo "error: keystore missing at $KEYSTORE" >&2
  exit 1
fi
JAVA_HOME="${BROKER_JAVA_HOME:-/usr/lib/jvm/java-21-openjdk}"
ANDROID_HOME="${BROKER_ANDROID_HOME:-$HOME/Android/Sdk}"
export JAVA_HOME ANDROID_HOME ANDROID_SDK_ROOT="$ANDROID_HOME"
export PATH="$JAVA_HOME/bin:$PATH"

(
  cd "$SRC_DIR/android"
  printf 'sdk.dir=%s\n' "$ANDROID_HOME" > local.properties
  run_heavy env JAVA_HOME="$JAVA_HOME" ANDROID_HOME="$ANDROID_HOME" ANDROID_SDK_ROOT="$ANDROID_HOME" \
    ./gradlew --no-daemon --max-workers=4 \
    -Dorg.gradle.jvmargs="-Xmx4g -XX:MaxMetaspaceSize=1g -Dfile.encoding=UTF-8" \
    -Pkotlin.compiler.execution.strategy=in-process \
    -PbrokerUnsigned "-PbrokerVersion=$VERSION" \
    testReleaseUnitTest assembleRelease
  tools="$(ls -d "$ANDROID_HOME"/build-tools/* | sort -V | tail -n 1)"
  unsigned="app/build/outputs/apk/release/app-release-unsigned.apk"
  apk="$ARTIFACTS/broker_${VERSION}_android.apk"
  "$tools/zipalign" -c 4 "$unsigned"
  broker exec BROKER_ANDROID_KEYSTORE_PASSWORD -- \
    "$tools/apksigner" sign --ks "$KEYSTORE" --ks-key-alias broker \
    --ks-pass env:BROKER_ANDROID_KEYSTORE_PASSWORD \
    --key-pass env:BROKER_ANDROID_KEYSTORE_PASSWORD \
    --out "$apk" "$unsigned"
  certs="$("$tools/apksigner" verify --print-certs "$apk")"
  printf '%s\n' "$certs" >&2
  grep -Fq "$EXPECTED_CERT" <<<"$certs" || { echo "error: APK certificate does not match $EXPECTED_CERT" >&2; exit 1; }
)

# 7) Checksums.
(
  cd "$ARTIFACTS"
  sha256sum broker_* > SHA256SUMS
  echo "==> Built artifacts:"
  ls -lh
  echo "==> SHA256SUMS:"
  cat SHA256SUMS
)

if (( dry_run )); then
  echo "==> Dry run complete; artifacts left in $ARTIFACTS"
  exit 0
fi

# 8) Push and publish GitHub release.
echo "==> Pushing $TAG and publishing GitHub release"
cur_branch="$(git branch --show-current)"
if [[ -n $cur_branch ]]; then
  git push origin "$cur_branch"
fi
git push origin "$TAG"

(
  cd "$ARTIFACTS"
  notes="$(git -C "$REPO_ROOT" tag -l --format='%(contents)' "$TAG")"
  gh release create "$TAG" --repo "$REPO_SLUG" --verify-tag --notes "$notes" --title "$TAG" *
)

# 9) Update lamproom-pkgbuilds and install locally.
if (( ! no_pkgbuild )) && [[ -d $PKGBUILD_REPO ]]; then
  echo "==> Updating $PKGBUILD_REPO for credential-broker"
  pkg_dir="lamproom-credential-broker-bin"
  old_ver="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("credential-broker", {}).get("version", "new"))' "$PKGBUILD_REPO/versions.json")"
  (
    cd "$PKGBUILD_REPO"
    ./update.py credential-broker
    ./update.py --check
    run_heavy tools/build.sh "$pkg_dir"
    if ! git diff --quiet -- versions.json "$pkg_dir"; then
      git add versions.json "$pkg_dir"
      git commit -m "build: credential-broker ${old_ver} -> ${VERSION}"
      git push origin main
    fi
  )
  if (( ! no_install )); then
    inst_work="$(mktemp -d "${TMPDIR:-/tmp}/broker-install.XXXXXX")"
    (
      trap 'rm -rf "$inst_work"' EXIT
      cp -R "$PKGBUILD_REPO/$pkg_dir" "$inst_work/$pkg_dir"
      cd "$inst_work/$pkg_dir"
      PKGDEST="$inst_work/out" SRCDEST="$inst_work/src" makepkg --nodeps --noconfirm
      sudo -n pacman -U --noconfirm "$inst_work/out"/*.pkg.tar.zst
    )
    got="$(/usr/bin/broker --version 2>&1 | head -n 1)"
    echo "  installed: /usr/bin/broker --version -> $got"
    [[ " $got " == *" $VERSION "* ]] || { echo "error: installed broker says $got, expected $VERSION" >&2; exit 1; }
  fi
fi

echo "==> Done: $REPO_SLUG $TAG"
