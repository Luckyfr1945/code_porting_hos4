#!/system/bin/sh
# Read launcher results without clearing app data, forcing stops or tapping UI.
# Requires the corrected native image, not the failed managed-native fallback.
set -u
EXPECTED_SERVICES=7c2b46e89adcb072843ce8782a193c137ce99a771beb3c7c8906fd64321e06b8
EXPECTED_NATIVE=6963fb61b8b0a469610dc826b1d988dc8a7d6c9693443e119d64749af823d245
ACTUAL_SERVICES=$(sha256sum /system/framework/services.jar | cut -d ' ' -f 1)
ACTUAL_NATIVE=$(sha256sum /system/lib64/libzygote.dylib.so | cut -d ' ' -f 1)
if [ "$ACTUAL_SERVICES" != "$EXPECTED_SERVICES" ] || [ "$ACTUAL_NATIVE" != "$EXPECTED_NATIVE" ]; then
    echo "REFUSED: corrected native image is not installed"
    echo "services=$ACTUAL_SERVICES"
    echo "native=$ACTUAL_NATIVE"
    exit 2
fi
if [ "$(getprop sys.boot_completed)" != 1 ]; then
    echo "REFUSED: boot not complete"
    exit 2
fi
echo "PREFLIGHT_OK: corrected services and native library hashes match"
[ "${1:-}" != --preflight ] || exit 0

LIST=${1:-/data/local/tmp/ki-app-launch-components.txt}
START=${2:-1}
LIMIT=${3:-8}
case "$START:$LIMIT" in *[!0-9:]*|:*) echo "Invalid batch bounds"; exit 2;; esac
[ "$START" -ge 1 ] && [ "$LIMIT" -ge 1 ] && [ "$LIMIT" -le 12 ] || exit 2
[ -r "$LIST" ] || exit 2
OUT=/data/local/tmp/ki-app-launch-audit
mkdir -p "$OUT"
i=0
tested=0
while IFS= read -r component; do
    [ -n "$component" ] || continue
    i=$((i+1))
    [ "$i" -ge "$START" ] || continue
    [ "$tested" -lt "$LIMIT" ] || break
    case "$component" in
        com.android.camera/*|com.xiaomi.scanner/*) echo "SKIP_CAMERA $i"; continue;;
        *[!a-zA-Z0-9_./\$]*|*/*/*|/*|*/|*\ * ) echo "Invalid component"; exit 2;;
        */*) :;;
        *) echo "Invalid component"; exit 2;;
    esac
    package=${component%%/*}
    stem="$OUT/$i"
    timestamp=$(date '+%m-%d %H:%M:%S.000')
    echo "BEGIN $i $component"
    printf '%s\n%s\n' "$component" "$timestamp" > "$stem.meta"
    timeout 20 am start -W --user 0 -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -n "$component" > "$stem.start" 2>&1
    rc=$?
    printf '%s\n' "$rc" > "$stem.exitcode"
    # Observe startup failures, but do not mistake launch success for usability.
    sleep 3
    dumpsys activity activities | grep -e mResumedActivity -e topResumedActivity -e mLastResumedActivity -e mFocusedApp > "$stem.foreground"
    logcat -b crash -d -T "$timestamp" -v threadtime > "$stem.crashes"
    logcat -b events -d -T "$timestamp" -v threadtime -s am_crash am_anr wm_activity_launch_time > "$stem.events"
    dumpsys activity exit-info "$package" > "$stem.process-exits"
    cat /proc/pressure/memory > "$stem.memory-pressure"
    cat /proc/pressure/io > "$stem.io-pressure"
    printf 'END %s rc=%s component=%s\n' "$i" "$rc" "$component"
    cat "$stem.start"
    tested=$((tested+1))
    if [ "$rc" = 124 ]; then
        echo "STOP: launch timeout; investigate before continuing"
        exit 3
    fi
done < "$LIST"
echo "BATCH_FINISHED tested=$tested"
