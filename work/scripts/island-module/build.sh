#!/bin/sh
set -eu

source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tools="$source_dir/../../tools/island-build"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

mkdir "$scratch/classes" "$scratch/dex"
java -jar "$tools/ecj.jar" -proc:none -source 8 -target 8 \
    -cp "$tools/android.jar:$tools/xposed.jar" -d "$scratch/classes" \
    "$source_dir/IslandPosition.java"
java -cp "$tools/r8.jar" com.android.tools.r8.D8 --min-api 33 \
    --lib "$tools/android.jar" --classpath "$tools/xposed.jar" \
    --output "$scratch/dex" "$scratch"/classes/com/projectki/islandposition/*.class
"$tools/aapt2" link -I "$tools/android.jar" \
    --manifest "$source_dir/AndroidManifest.xml" -o "$scratch/base.apk"

# An optional build directory keeps verification from replacing a staged release.
python3 "$source_dir/package.py" "$scratch" "${1:-}"
