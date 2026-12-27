#!/usr/bin/env bash
# Read-only pre-flight gate for the unlock procedure.
# Run only after explicit user authorization, before toggling OEM unlocking.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"

PROFILE="${PROFILE:-byh2}"
EXPECTED_MODEL="${EXPECTED_MODEL:-SM-S928B}"
EXPECTED_BUILD="${EXPECTED_BUILD:-}"
MIN_BATTERY="${MIN_BATTERY:-50}"

case "$PROFILE" in
  byh2)
    SOURCE_ABL="$HERE/byh2/abl.elf"
    EXPECTED_SOURCE_ABL_SHA="b9084659255cd7a3fc5f2fe423fd49984e43ae9c5d87254998f53fc9bbe04428"
    TARGET_TOOLSFV="$HERE/toolsfv-byh2.bin"
    EXPECTED_TARGET_TOOLSFV_SHA="8ca8ccd582d38fac4120811cd1d04fd61ba515729b0aacc1eaf0a1cee1a34744"
    ;;
  byda)
    SOURCE_ABL="$HERE/../partitions/abl-oneui7.elf"
    EXPECTED_SOURCE_ABL_SHA="1d466d64d9952629b4570770294b1f52bb53cd8faacdba76cd4e91a168bade2f"
    TARGET_TOOLSFV="$HERE/toolsfv-byda.bin"
    EXPECTED_TARGET_TOOLSFV_SHA="85aed2f2d4b8ccf977e23f0666c87516e384862e824ff3ad946ba2ea61cea49f"
    ;;
  *)
    printf 'ERROR: unsupported PROFILE=%s (use byh2 or byda)\n' "$PROFILE"
    exit 1
    ;;
esac

BACKUP_TOOLSFV="$HERE/backup/toolsfv.orig.bin"
BACKUP_PERSISTENT="$HERE/backup/persistent.orig.bin"
BACKUP_ABL="$HERE/backup/abl.orig.img"

fails=0
ok() { printf 'PASS %s\n' "$*"; }
fail() { printf 'FAIL %s\n' "$*"; fails=$((fails + 1)); }

check_eq() {
  local name="$1" got="$2" want="$3"
  if [[ "$got" == "$want" ]]; then
    ok "$name = $got"
  else
    fail "$name = $got (expected $want)"
  fi
}

check_contains() {
  local name="$1" got="$2" want="$3"
  if [[ "$got" == *"$want"* ]]; then
    ok "$name contains $want"
  else
    fail "$name = $got (expected to contain $want)"
  fi
}

check_local_sha() {
  local path="$1" want="$2" got
  if [[ ! -f "$path" ]]; then
    fail "missing local file $path"
    return
  fi
  got="$(sha256sum "$path" | awk '{print $1}')"
  check_eq "local sha256 $(basename "$path")" "$got" "$want"
}

check_backup_size() {
  local path="$1" want_size="$2" got_size
  if [[ ! -f "$path" ]]; then
    fail "missing backup file $path"
    return 1
  fi
  got_size="$(stat -c %s "$path")"
  check_eq "size $(basename "$path")" "$got_size" "$want_size"
}

getprop() {
  adb shell getprop "$1" | tr -d '\r\n'
}

adb wait-for-device

echo "== local files ($PROFILE) =="
check_local_sha "$SOURCE_ABL" "$EXPECTED_SOURCE_ABL_SHA"
check_local_sha "$TARGET_TOOLSFV" "$EXPECTED_TARGET_TOOLSFV_SHA"
check_eq "size $(basename "$TARGET_TOOLSFV")" "$(stat -c %s "$TARGET_TOOLSFV" 2>/dev/null || echo missing)" "741376"
check_backup_size "$BACKUP_TOOLSFV" "2097152" || true
check_backup_size "$BACKUP_PERSISTENT" "524288" || true
check_backup_size "$BACKUP_ABL" "4194304" || true

EXPECTED_TOOLSFV_SHA="${EXPECTED_TOOLSFV_SHA:-$(sha256sum "$BACKUP_TOOLSFV" 2>/dev/null | awk '{print $1}')}"
EXPECTED_ABL_SHA="${EXPECTED_ABL_SHA:-$(sha256sum "$BACKUP_ABL" 2>/dev/null | awk '{print $1}')}"

echo "== device identity and root =="
check_eq "ro.product.model" "$(getprop ro.product.model)" "$EXPECTED_MODEL"
display_id="$(getprop ro.build.display.id)"
if [[ -n "$EXPECTED_BUILD" ]]; then
  check_contains "ro.build.display.id" "$display_id" "$EXPECTED_BUILD"
else
  printf 'INFO ro.build.display.id = %s\n' "$display_id"
fi
if adb shell "su -c id" | tr -d '\r' | grep 'uid=0' >/dev/null; then
  ok "root uid=0 available"
else
  fail "root uid=0 not available"
fi

echo "== pre-toggle lock state =="
check_eq "ro.boot.flash.locked" "$(getprop ro.boot.flash.locked)" "1"
check_eq "ro.boot.other.locked" "$(getprop ro.boot.other.locked)" "1"
check_eq "ro.boot.ulcnt" "$(getprop ro.boot.ulcnt)" "0"
check_eq "ro.boot.warranty_bit" "$(getprop ro.boot.warranty_bit)" "0"
check_eq "ro.boot.verifiedbootstate" "$(getprop ro.boot.verifiedbootstate)" "green"
check_eq "ro.boot.vbmeta.device_state" "$(getprop ro.boot.vbmeta.device_state)" "locked"
printf 'INFO ro.oem_unlock_supported = %s (will be set to 1 via resetprop)\n' "$(getprop ro.oem_unlock_supported)"
check_eq "ro.boot.kg" "$(getprop ro.boot.kg)" "0x4"
check_eq "knox.kg.state" "$(getprop knox.kg.state)" "Completed"
check_eq "ro.boot.kg.bit" "$(getprop ro.boot.kg.bit)" "00"

echo "== battery =="
bat="$(adb shell dumpsys battery | tr -d '\r' | awk -F': ' '/^  level:/ {print $2}')"
if [[ "$bat" =~ ^[0-9]+$ ]] && (( bat >= MIN_BATTERY )); then
  ok "battery level $bat >= $MIN_BATTERY"
else
  fail "battery level '$bat' (need >= $MIN_BATTERY)"
fi
printf 'INFO battery status: %s (2 = charging)\n' "$(adb shell dumpsys battery | tr -d '\r' | awk -F': ' '/^  status:/ {print $2}')"

echo "== partitions =="
size_toolsfv="$(adb shell "su -c 'blockdev --getsize64 /dev/block/by-name/toolsfv'" | tr -d '\r\n')"
size_persistent="$(adb shell "su -c 'blockdev --getsize64 /dev/block/by-name/persistent'" | tr -d '\r\n')"
size_abl="$(adb shell "su -c 'blockdev --getsize64 /dev/block/by-name/abl'" | tr -d '\r\n')"
check_eq "toolsfv size" "$size_toolsfv" "2097152"
check_eq "persistent size" "$size_persistent" "524288"
check_eq "abl size" "$size_abl" "4194304"

sha_toolsfv="$(adb shell "su -c 'sha256sum /dev/block/by-name/toolsfv'" | tr -d '\r' | awk '{print $1}')"
sha_persistent="$(adb shell "su -c 'sha256sum /dev/block/by-name/persistent'" | tr -d '\r' | awk '{print $1}')"
sha_abl="$(adb shell "su -c 'sha256sum /dev/block/by-name/abl'" | tr -d '\r' | awk '{print $1}')"
check_eq "toolsfv sha256 matches backup" "$sha_toolsfv" "$EXPECTED_TOOLSFV_SHA"
printf 'INFO persistent sha256 = %s (header records are volatile per boot; the gate is the last byte below)\n' "$sha_persistent"
check_eq "abl sha256 matches backup" "$sha_abl" "$EXPECTED_ABL_SHA"

last_byte="$(adb shell "su -c 'tail -c 1 /dev/block/by-name/persistent | od -An -tx1'" | tr -d ' \r\n')"
check_eq "persistent byte 0x7FFFF" "$last_byte" "00"

echo "== pending update gate =="
ota_files="$(adb shell "su -c 'ls -A /data/ota_package 2>/dev/null || true'" | tr -d '\r')"
if [[ -z "$ota_files" ]]; then
  ok "no files in /data/ota_package"
else
  fail "pending update files in /data/ota_package: $ota_files"
fi
printf 'INFO ota/update props:\n%s\n' "$(adb shell 'getprop | grep -iE "ota|update" | head -20' | tr -d '\r')"

echo "== info only =="
printf 'INFO development_settings_enabled: %s\n' "$(adb shell 'settings get global development_settings_enabled' | tr -d '\r')"

if (( fails > 0 )); then
  printf 'RESULT: %d check(s) failed. Do not write to the phone.\n' "$fails"
  exit 1
fi
printf 'RESULT: all pre-flight checks passed.\n'
