#!/bin/bash
# Builds cryptomator-cli for 32-bit ARM Linux, hard-float (armv7l) - e.g. WD My Cloud EX2 Ultra / OS 5.
#
# Result: target/cryptomator-cli-armv7.tar.gz - a folder with the launcher script, the app's jars and a trimmed
# Java runtime for ARM (BellSoft Liberica, which still builds Java 25 for 32-bit ARM). GraalVM native images and
# jpackage are not available for 32-bit ARM, hence the plain folder.
#
# Run on 64-bit x86 Linux with:  JAVA_HOME = a JDK 25 for x86-64 (used for maven and as jlink)
# Optional: arm-linux-gnueabihf-objcopy (Debian/Ubuntu: binutils-arm-linux-gnueabihf) to strip the ARM runtime,
#           SKIP_TESTS=1 to skip the unit tests.
set -euo pipefail
cd "$(dirname "$0")"

ARM_JDK_URL="https://github.com/bell-sw/Liberica/releases/download/25.0.5.1+5/bellsoft-jdk25.0.5.1+5-linux-arm32-vfp-hflt.tar.gz"
ARM_JDK_SHA1="5057ed2488cacabcb9b408c598ef7f5cb35b31fb"   # as published by BellSoft
ARM_JDK_CACHE="${ARM_JDK_CACHE:-$HOME/.cache/cryptomator-cli-armv7}"   # kept outside target/, which "clean" deletes
ARM_JDK_DIR="$ARM_JDK_CACHE/jdk-25.0.5.1"

die() { echo "build_linux_armv7.sh: $*" >&2; exit 1; }
[ -n "${JAVA_HOME:-}" ] || die "JAVA_HOME is not set (needs a JDK 25 for x86-64)"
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

OUT=target/armv7/cryptomator-cli
rm -rf target/armv7
mkdir -p "$OUT/mods" "$OUT/lib" "$OUT/conf"
STRIP=()
if command -v arm-linux-gnueabihf-objcopy >/dev/null; then
    STRIP=(--strip-native-debug-symbols "objcopy=$(command -v arm-linux-gnueabihf-objcopy)")
fi
# bin/java is kept (no --strip-native-commands): the launcher is a shell script, not jpackage's
"$JAVA_HOME/bin/jlink" --module-path "$ARM_JDK_DIR/jmods" --output "$OUT/runtime" \
    --add-modules java.base,java.compiler,java.naming,java.xml --vm=server \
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
