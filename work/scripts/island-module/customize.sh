case "$(getprop ro.product.device)" in
    munch|munchin) ;;
    *) abort "! This module is for the POCO F4." ;;
esac

plugin=/product/app/MIUISystemUIPlugin/MIUISystemUIPlugin.apk
expected=a7abb534697ad0638bd82e932de9c622b5f2f124ffe717e5342fc4011a1ded2f
actual=$(sha256sum "$plugin") || abort "! Xiaomi SystemUI plugin not found."
[ "${actual%% *}" = "$expected" ] || abort "! Unsupported Xiaomi SystemUI plugin version."
[ -x /data/adb/lspd/cli ] && [ -d /data/adb/modules/zygisk_vector ] &&
    [ ! -e /data/adb/modules/zygisk_vector/disable ] &&
    [ ! -e /data/adb/modules/zygisk_vector/remove ] ||
    abort "! The Dynamic Island adjustment requires active Zygisk Vector."
