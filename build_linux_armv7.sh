#!/bin/bash
# Builds cryptomator-cli for 32-bit ARM Linux, hard-float (armv7l) - e.g. WD My Cloud EX2 Ultra / OS 5.
#
# Result: target/cryptomator-cli-armv7.tar.gz - a folder with the launcher script, the app's jars and a trimmed
# Java runtime for ARM (BellSoft Liberica, which still builds Java 27 for 32-bit ARM). GraalVM native images and
# jpackage are not available for 32-bit ARM, hence the plain folder.
#
# Run on 64-bit x86 Linux with:  JAVA_HOME = a JDK 27 for x86-64 (used for maven; jlink comes from a matching
#                                 x86-64 Liberica that the script downloads next to the ARM JDK)
# Optional: arm-linux-gnueabihf-objcopy (Debian/Ubuntu: binutils-arm-linux-gnueabihf) to strip the ARM runtime,
#           SKIP_TESTS=1 to skip the unit tests.
set -euo pipefail
cd "$(dirname "$0")"

ARM_JDK_URL="https://github.com/bell-sw/Liberica/releases/download/27.0.1.0.3+5/bellsoft-jdk27.0.1.0.3+5-linux-arm32-vfp-hflt.tar.gz"
ARM_JDK_SHA1="52a28c94a174d3102c9e03322426564b603c8f63"   # as published by BellSoft
ARM_JDK_CACHE="${ARM_JDK_CACHE:-$HOME/.cache/cryptomator-cli-armv7}"   # kept outside target/, which "clean" deletes
ARM_JDK_DIR="$ARM_JDK_CACHE/jdk-27.0.1.0.3"
# jlink must be exactly the same build as the ARM JDK, so the matching x86-64 Liberica is fetched for it as well
JLINK_JDK_URL="https://github.com/bell-sw/Liberica/releases/download/27.0.1.0.3+5/bellsoft-jdk27.0.1.0.3+5-linux-amd64.tar.gz"
JLINK_JDK_SHA1="6bec7c1eb6b5d3477eacacd274c024a81123c076"   # as published by BellSoft
JLINK_JDK_DIR="$ARM_JDK_CACHE/x86-64/jdk-27.0.1.0.3"

die() { echo "build_linux_armv7.sh: $*" >&2; exit 1; }
[ -n "${JAVA_HOME:-}" ] || die "JAVA_HOME is not set (needs a JDK 27 for x86-64)"
export PATH="$JAVA_HOME/bin:$PATH"

VERSION=$(./mvnw -q help:evaluate -Dexpression=project.version -DforceStdout | sed 's/-SNAPSHOT$//')-armv7

echo "== building the app"
./mvnw -B -q clean package ${SKIP_TESTS:+-DskipTests}

echo "== ARM Java runtime"
if [ ! -d "$ARM_JDK_DIR/jmods" ]; then
    mkdir -p "$ARM_JDK_CACHE"
    curl -fsSL -o "$ARM_JDK_CACHE/jdk.tar.gz" "$ARM_JDK_URL"
    echo "$ARM_JDK_SHA1  $ARM_JDK_CACHE/jdk.tar.gz" | sha1sum -c --quiet - || die "checksum of the ARM JDK does not match"
    tar -xzf "$ARM_JDK_CACHE/jdk.tar.gz" -C "$ARM_JDK_CACHE"
    rm "$ARM_JDK_CACHE/jdk.tar.gz"
fi
[ -d "$ARM_JDK_DIR/jmods" ] || die "ARM JDK not found in $ARM_JDK_DIR"
if [ ! -x "$JLINK_JDK_DIR/bin/jlink" ]; then
    mkdir -p "$ARM_JDK_CACHE/x86-64"
    curl -fsSL -o "$ARM_JDK_CACHE/x86-64/jdk.tar.gz" "$JLINK_JDK_URL"
    echo "$JLINK_JDK_SHA1  $ARM_JDK_CACHE/x86-64/jdk.tar.gz" | sha1sum -c --quiet - || die "checksum of the x86-64 JDK for jlink does not match"
    tar -xzf "$ARM_JDK_CACHE/x86-64/jdk.tar.gz" -C "$ARM_JDK_CACHE/x86-64"
    rm "$ARM_JDK_CACHE/x86-64/jdk.tar.gz"
fi
[ -x "$JLINK_JDK_DIR/bin/jlink" ] || die "jlink not found in $JLINK_JDK_DIR"

OUT=target/armv7/cryptomator-cli
rm -rf target/armv7
mkdir -p "$OUT/mods" "$OUT/lib" "$OUT/conf"
STRIP=()
if command -v arm-linux-gnueabihf-objcopy >/dev/null; then
    STRIP=(--strip-native-debug-symbols "objcopy=$(command -v arm-linux-gnueabihf-objcopy)")
fi
# bin/java is kept (no --strip-native-commands): the launcher is a shell script, not jpackage's
"$JLINK_JDK_DIR/bin/jlink" --module-path "$ARM_JDK_DIR/jmods" --output "$OUT/runtime" \
    --add-modules java.base,java.compiler,java.naming,java.net.http,java.xml --vm=server \
    --no-header-files --no-man-pages --strip-java-debug-attributes "${STRIP[@]}" --compress zip-6

echo "== app files"
cp target/mods/*.jar "$OUT/mods/"
cp target/cryptomator-cli-*.jar "$OUT/mods/"
unzip -p "$OUT/mods/"jansi-*.jar org/fusesource/jansi/internal/native/Linux/armv7/libjansi.so > "$OUT/lib/libjansi.so"
chmod 755 "$OUT/lib/libjansi.so"
cp dist/linux-armv7/nas.security "$OUT/conf/"
sed "s/@VERSION@/$VERSION/" dist/linux-armv7/cryptomator-cli > "$OUT/cryptomator-cli"
chmod 755 "$OUT/cryptomator-cli"
cp dist/linux-armv7/README-NAS.txt LICENSE.txt "$OUT/"

tar --owner=0 --group=0 --numeric-owner -C target/armv7 -czf target/cryptomator-cli-armv7.tar.gz cryptomator-cli
echo "Built target/cryptomator-cli-armv7.tar.gz ($VERSION, $(du -h target/cryptomator-cli-armv7.tar.gz | cut -f1))"
