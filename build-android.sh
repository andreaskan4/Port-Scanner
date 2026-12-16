#!/bin/bash
# Builds the Android app into portable/android/PortWarden.apk
# Needs: .NET with its Android tools, the Android SDK, and Java 21. Change these if yours are elsewhere.
set -e
cd "$(dirname "$0")"
export DOTNET_ROOT="${ANDROID_DOTNET:-$HOME/.local/share/dotnet-android}"
sdk="${ANDROID_HOME:-$HOME/Android/Sdk}"
java="${JAVA_HOME:-$(ls -d "$HOME"/.local/share/jdk/jdk-21* /usr/lib/jvm/*21* 2>/dev/null | head -1)}"

[ -x "$DOTNET_ROOT/dotnet" ] || { echo ".NET with Android tools wasn't found in $DOTNET_ROOT. See \"Android\" in README.md."; exit 1; }
[ -d "$sdk/platforms" ] || { echo "The Android SDK wasn't found in $sdk. Set ANDROID_HOME to its folder."; exit 1; }
[ -x "$java/bin/javac" ] || { echo "Java 21 wasn't found. Set JAVA_HOME to its folder."; exit 1; }

"$DOTNET_ROOT/dotnet" publish src/PortWarden.Android -c "${CONFIGURATION:-Release}" -p:AndroidSdkDirectory="$sdk" -p:JavaSdkDirectory="$java" "$@"
mkdir -p portable/android
cp "src/PortWarden.Android/bin/${CONFIGURATION:-Release}/net10.0-android/publish/portwarden.companion-Signed.apk" portable/android/PortWarden.apk
echo "Built portable/android/PortWarden.apk ($(du -h portable/android/PortWarden.apk | cut -f1))"
