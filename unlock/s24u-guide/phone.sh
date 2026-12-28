#!/system/bin/sh
# phone.sh: the write into toolsfv, and the way back, on the phone as root.
#
#   sh phone.sh look    every check, read only, nothing written
#   sh phone.sh write   look, then one word from you, then the write
#   sh phone.sh back    the saved copy back, before the unlock and only then
#
# For Android's own sh and toybox.  No awk, no bash.
#
# Every end of write and of back prints one last line in capitals that names
# the end: WRITE GOOD, WRITE NOT NEEDED, WRITE STOPPED, RESTORED, NOT RESTORED,
# BACK GOOD, BACK FAILED, BACK REFUSED, BACK STOPPED.
#
# From the typed word on, write and back go on to their end even if the cable
# comes out or the window closes.  Nobody sees the end then, so it is also added
# to toolsfv-ends.txt beside the saved copy, and look shows the last line there.
# WRITE BEGUN, WRITE DIFFERS or BACK BEGUN as that last line: it has not ended.
#
# "The guide" is the README.md beside this, and "the issue", the place to ask, is
# https://github.com/keyarr/oems24-audit/issues/10
#
# The partitions and the file are taken from variables, so the whole thing can
# be tried on plain files first:
#
#   TOOLS_FV=/tmp/t.bin PERSISTENT=/tmp/p.bin NEW_FILE=/tmp/new.bin \
#   SAVE_DIR=/tmp sh phone.sh look

TOOLS_FV=${TOOLS_FV:-/dev/block/by-name/toolsfv}
PERSISTENT=${PERSISTENT:-/dev/block/by-name/persistent}
NEW_FILE=${NEW_FILE:-/data/local/tmp/toolsfv-BYH2.bin}
SAVE_DIR=${SAVE_DIR:-/sdcard}
SYSFS=${SYSFS:-/sys/class/block}
# Two more, for trying this on plain files: the sysfs name of the partition,
# and a folder in front of the paths of the waiting updates.
PART_DEV=${PART_DEV:-}
UPDATE_ROOT=${UPDATE_ROOT:-}
ENDS=$SAVE_DIR/toolsfv-ends.txt

MODEL=SM-S928B
BOOTLOADER=S928BXXS6DZG1
PARTNAME=toolsfv
SECTORS=4096
NEW_SIZE=741376
NEW_SHA=39f35bd87824a86d390f4e885d3895a3f2c97e05b4b441b957d58f3556a21361
STOCK_SIZE=590336
STOCK_SHA=1a2d8bd1164b278585b9014ecd9e3d5d93c14b6ee11be06e94701b4308dd5648
# The whole partition: 4096 sectors of 512 bytes.
PART_BYTES=2097152

bad=0
skip=0

say() { printf '%s\n' "$*"; }
ok()  { say "ok   $*"; }
no()  { say "BAD  $1: got [$2] want [$3]"; bad=$((bad + 1)); }
same() { if [ "$2" = "$3" ]; then ok "$1: $2"; else no "$1" "$2" "$3"; fi; }
gone() { say "skip $*"; skip=$((skip + 1)); }

# A line for the small file beside the saved copy, and one for both it and the
# screen.  A file that can't be written stops nothing.
note() { (say "$(date '+%F %T') $*" >> "$ENDS") 2>/dev/null; }
end()  { say "$*"; note "$*"; }

bytes_of() { wc -c < "$1" 2>/dev/null | tr -d ' '; }
sum_of()  { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
head_of() { head -c "$2" "$1" 2>/dev/null | sha256sum | cut -d' ' -f1; }

# The sysfs name of a block device, or nothing if it is not one.
dev_of() {
  r=$(readlink -f "$1" 2>/dev/null) || return 1
  case "$r" in
    /dev/block/*) printf '%s' "${r#/dev/block/}" ;;
  esac
}

# Sectors the drive has read: the third number in the stat file of a block
# device.  The kernel pads that list with spaces, so read takes it apart.
reads_of() {
  d=$PART_DEV
  [ -n "$d" ] || d=$(dev_of "$TOOLS_FV")
  [ -n "$d" ] || return 0
  [ -r "$SYSFS/$d/stat" ] || return 0
  read -r s1 s2 s3 s4 < "$SYSFS/$d/stat" && printf '%s' "$s3"
}

# What the partition holds now: stock, new, or other.  Sets PART_STATE.
partition_state() {
  a=$(head_of "$TOOLS_FV" "$STOCK_SIZE")
  if [ "$a" = "$STOCK_SHA" ]; then
    PART_STATE=stock
  else
    b=$(head_of "$TOOLS_FV" "$NEW_SIZE")
    if [ "$b" = "$NEW_SHA" ]; then
      PART_STATE=new
    else
      PART_STATE=other
    fi
  fi
}

# The partition as a write target: a block device named toolsfv, 4096 sectors,
# not read only.  A plain file is skipped, as in look.  Counts into bad.
check_target() {
  d=$PART_DEV
  [ -n "$d" ] || d=$(dev_of "$TOOLS_FV")
  if [ -b "$TOOLS_FV" ]; then
    ok "$TOOLS_FV is a block device"
  elif [ -f "$TOOLS_FV" ]; then
    gone "$TOOLS_FV is a plain file, so it is not a block device"
  else
    no 'the partition' 'no such file' 'a block device'
  fi
  if [ -n "$d" ] && [ -r "$SYSFS/$d/uevent" ]; then
    same 'the partition names itself' "$(sed -n 's/^PARTNAME=//p' "$SYSFS/$d/uevent")" "$PARTNAME"
    same 'the partition, sectors' "$(cat "$SYSFS/$d/size")" "$SECTORS"
    same 'the partition, read only' "$(cat "$SYSFS/$d/ro")" 0
  elif [ -z "$d" ]; then
    gone 'the partition has no sysfs entry, so its name, its size and its read only flag are not checked'
  else
    no 'the partition, sysfs' "no entry at $SYSFS/$d" 'uevent, size and ro'
  fi
}

# The saved copy: exactly the whole partition, and Samsung's own file in its
# first bytes.  A cut-off copy or a copy of the new file is named as such.
# Sets SAVED_SHA and SAVED_OK.
check_saved() {
  SAVE=$SAVE_DIR/toolsfv-before.bin
  if [ ! -f "$SAVE" ]; then
    say "BAD  no saved copy at $SAVE"
    SAVED_OK=0
    return 1
  fi
  n=$(bytes_of "$SAVE")
  if [ "$n" != "$PART_BYTES" ]; then
    if [ -n "$n" ] && [ "$n" -lt "$PART_BYTES" ] 2>/dev/null; then
      say "BAD  the saved copy is cut short: $n bytes, the whole partition is $PART_BYTES"
    else
      say "BAD  the saved copy has the wrong size: [$n] want [$PART_BYTES] bytes"
    fi
    SAVED_OK=0
    return 1
  fi
  a=$(head_of "$SAVE" "$STOCK_SIZE")
  if [ "$a" != "$STOCK_SHA" ]; then
    b=$(head_of "$SAVE" "$NEW_SIZE")
    if [ "$b" = "$NEW_SHA" ]; then
      say "BAD  the saved copy holds the new file, not Samsung's own file"
    else
      say "BAD  the saved copy is not Samsung's own file: its first $STOCK_SIZE bytes read $a"
    fi
    SAVED_OK=0
    return 1
  fi
  SAVED_SHA=$(sum_of "$SAVE")
  SAVED_OK=1
  return 0
}

# The lock, as back must find it before it writes: 1, locked, goes on.
# 0, unlocked, would lock and erase the phone.  Anything else is unknown.
check_lock() {
  v=$(getprop ro.boot.flash.locked 2>/dev/null)
  case "$v" in
    1) return 0 ;;
    0)
      say 'REFUSED: the phone is unlocked.'
      say 'Putting the file back now would lock the phone again, and erase everything.'
      return 1
      ;;
    *)
      say "REFUSED: the lock property reads [$v], which is neither 0 nor 1, so the state of the lock is unknown."
      return 1
      ;;
  esac
}

# Dumps the page cache, so the reads below go to the drive.
drop_cache() {
  sync
  if (echo 3 > /proc/sys/vm/drop_caches) 2>/dev/null; then
    ok 'the cache is dropped, so the reads below go to the drive'
  else
    gone 'the cache could not be dropped'
  fi
}

# A back that wrote nothing is no all clear: half a file may still be in there.
half_file() {
  say 'if a write or a put-back broke off before this: do not restart the phone,'
  say "do not switch it off, and $1"
}

# Puts the saved copy back and reads the partition back.  SAVED_SHA must hold
# the copy's checksum.  Returns 0 only when dd worked and the read is equal.
putback() {
  dd if="$SAVE" of="$TOOLS_FV" bs=4096 conv=notrunc,fsync 2>/dev/null
  rc=$?
  say "dd exit $rc"
  drop_cache
  a=$(sum_of "$TOOLS_FV")
  say "the partition reads: $a"
  if [ "$rc" -eq 0 ] && [ "$a" = "$SAVED_SHA" ]; then
    ok "the partition is the saved copy back: $a"
    return 0
  fi
  return 1
}

look() {
  bad=0
  skip=0
  say "phone.sh look, at $(date '+%F %T')"

  same 'root' "$(id -u)" 0

  same 'model' "$(getprop ro.product.model)" "$MODEL"
  same 'bootloader' "$(getprop ro.boot.bootloader)" "$BOOTLOADER"
  same 'build' "$(getprop ro.build.version.incremental)" "$BOOTLOADER"

  check_target

  partition_state
  case "$PART_STATE" in
    stock) ok "the partition holds Samsung's own file" ;;
    new)   ok 'the file is in already' ;;
    other) no 'the partition holds' "$(head_of "$TOOLS_FV" "$STOCK_SIZE")" "Samsung's own file, $STOCK_SHA, or the file already"
           say '     if a write or a put-back was ever begun: do not restart, do not switch off,'
           say '     and run sh /data/local/tmp/phone.sh back' ;;
  esac

  if [ -f "$NEW_FILE" ]; then
    same 'the new file, bytes' "$(bytes_of "$NEW_FILE")" "$NEW_SIZE"
    same 'the new file, sha256' "$(sum_of "$NEW_FILE")" "$NEW_SHA"
  else
    no 'the new file' "no such file, $NEW_FILE" "$NEW_SIZE bytes, sha256 $NEW_SHA"
  fi

  same 'OEM unlocking, the byte' "$(tail -c 1 "$PERSISTENT" 2>/dev/null | od -An -tx1 | tr -d ' ')" 01

  same 'Knox Guard' "$(getprop knox.kg.state)" Completed

  lv=$(dumpsys battery 2>/dev/null | sed -n 's/^  level: //p' | head -1)
  if [ "$lv" -gt 60 ] 2>/dev/null; then
    ok "battery: $lv %"
  else
    no 'battery' "$lv" 'over 60 %'
  fi

  # With a screen lock set, Samsung's newer bootloaders refuse Download mode, and
  # step 0 of the guide, the way back, goes through it.  The first line is the
  # owner's.
  same 'the screen lock' "$(dumpsys lock_settings 2>/dev/null | sed -n 's/^ *CredentialType: *//p' | head -1)" NONE

  # With Auto Blocker on, Download mode takes no file, so step 0 of the guide, the
  # way back, would not work. Its second option turns it on again 30 minutes after it was turned
  # off. "null" is a setting nobody has touched yet, and says nothing. The strict
  # part can't be on without the switch, so there "null" is off.
  same 'Auto Blocker, the switch' "$(settings get secure rampart_main_switch_enabled)" 0
  same 'Auto Blocker, turn on automatically' "$(settings get secure rampart_auto_enabled_switch_enabled)" 0
  v=$(settings get secure rampart_strict_protection_switch_enabled); [ "$v" = null ] && v=0
  same 'Auto Blocker, strict' "$v" 0

  n=0
  for d in "$UPDATE_ROOT/cache/fota" "$UPDATE_ROOT/data/fota" "$UPDATE_ROOT/data/ota_package" \
           "$UPDATE_ROOT/data/misc/update_engine"; do
    [ -d "$d" ] || continue
    n=$((n + $(ls -A "$d" | wc -l)))
  done
  [ -e "$UPDATE_ROOT/cache/recovery/command" ] && n=$((n + 1))
  same 'waiting updates' "$n" 0

  # How the last write or put-back ended, for one whose end nobody saw.
  [ -s "$ENDS" ] && say "last $(tail -n 1 "$ENDS")"

  say "look: $bad BAD, $skip skipped"
  [ "$bad" = 0 ]
}

write() {
  look || { say 'WRITE STOPPED: a guard failed, this run wrote nothing'; exit 6; }

  SAVE=$SAVE_DIR/toolsfv-before.bin

  partition_state
  if [ "$PART_STATE" = new ]; then
    say 'the partition already holds the new file, so nothing needs writing'
    say 'nothing was written and nothing was saved'
    say 'WRITE NOT NEEDED: the file is in already'
    exit 0
  fi
  if [ "$PART_STATE" != stock ]; then
    say "WRITE STOPPED: the partition does not hold Samsung's own file, and a second save could hold the wrong thing"
    say 'look again: sh /data/local/tmp/phone.sh look'
    exit 6
  fi

  printf 'Type WRITE to go on, or anything else to stop: '
  read word
  if [ "$word" != WRITE ]; then
    say 'WRITE STOPPED: nothing was written'
    exit 3
  fi

  # From here a pulled cable, a closed window or Ctrl-C must not leave half a
  # file behind, so this script and what it starts ignore them.  Android's dd
  # doesn't: it sets handlers of its own (read, toybox 0.8.12).  Cut in that very
  # instant it ends in an error, and then the saved copy goes back.
  trap '' HUP INT TERM PIPE
  say 'from here it goes on to its end by itself, even if the cable comes out'

  if [ -e "$SAVE" ]; then
    h1=$(sum_of "$TOOLS_FV")
    h2=$(sum_of "$SAVE")
    if [ "$h2" = "$h1" ]; then
      ok "the copy at $SAVE already equals the partition, $h1, so it is used as it is"
      SAVED_OK=1
      SAVED_SHA=$h2
    else
      say "the copy at $SAVE is not equal to the partition, so it is kept and nothing is written over it"
      say "rename it and keep it, for example: mv $SAVE $SAVE.old"
      say 'then come back and run the write again, and a new copy will be saved'
      end 'WRITE STOPPED: the old copy is in the way, nothing was written'
      exit 4
    fi
  else
    say "saving the whole partition to $SAVE"
    dd if="$TOOLS_FV" of="$SAVE" bs=4096 2>/dev/null
    rc=$?
    if [ "$rc" -ne 0 ]; then
      say "the save failed, dd exit $rc, nothing was written"
      end 'WRITE STOPPED: nothing was written'
      exit 5
    fi
    h1=$(sum_of "$TOOLS_FV")
    h2=$(sum_of "$SAVE")
    if [ "$h2" != "$h1" ]; then
      say "the copy is not equal to the partition, $h2 against $h1, nothing was written"
      end 'WRITE STOPPED: nothing was written'
      exit 5
    fi
    ok "the copy equals the partition, $h1"
    SAVED_OK=1
    SAVED_SHA=$h1
  fi

  say "the write at $(date '+%F %T')"
  note 'WRITE BEGUN: if no other line follows this one, it has not ended'
  dd if="$NEW_FILE" of="$TOOLS_FV" bs=4096 count=181 conv=notrunc,fsync 2>&1
  rc=$?
  say "dd exit $rc"

  drop_cache
  r0=$(reads_of)
  a=$(head_of "$TOOLS_FV" "$NEW_SIZE"); r1=$(reads_of)
  b=$(head_of "$TOOLS_FV" "$NEW_SIZE"); r2=$(reads_of)
  say "read back, the first $NEW_SIZE bytes: $a"
  say "read back, again: $b"
  if [ -n "$r0" ]; then
    say "sectors read from the drive: $((r1 - r0)), $((r2 - r1))"
  fi

  if [ "$rc" -eq 0 ] && [ "$a" = "$NEW_SHA" ] && [ "$b" = "$NEW_SHA" ]; then
    end "WRITE GOOD: the file is in, and the saved copy is at $SAVE"
    say 'copy the saved copy to your computer now, before the restart'
    say 'then the keys: the phone off, both volume keys held, the cable in'
    exit 0
  fi

  end 'WRITE DIFFERS: the saved copy goes back at once'
  if putback; then
    end 'RESTORED: the partition is as it was before the write'
    say 'the copy is kept at '"$SAVE"
    exit 7
  fi
  say 'the put-back did not land, so it is tried once more'
  if putback; then
    end 'RESTORED: the partition is as it was before the write'
    say 'the copy is kept at '"$SAVE"
    exit 7
  fi
  end 'NOT RESTORED: the partition does not read the saved copy back'
  say 'do not restart the phone and do not switch it off'
  say 'run sh /data/local/tmp/phone.sh back'
  say 'and if that fails too, leave the phone on and charging,'
  say 'and ask in the issue before anything else'
  exit 9
}

back() {
  bad=0
  same 'root' "$(id -u)" 0

  check_target
  if ! check_saved; then
    say 'BACK REFUSED: nothing was written'
    half_file 'ask in the issue'
    exit 8
  fi

  if ! check_lock; then
    say 'BACK REFUSED: nothing was written'
    half_file 'ask in the issue'
    exit 8
  fi

  if [ "$bad" != 0 ]; then
    say 'BACK REFUSED: the partition is not fit, nothing was written'
    half_file 'ask in the issue'
    exit 8
  fi

  printf 'Type BACK to put %s back into %s: ' "$SAVE" "$TOOLS_FV"
  read word
  if [ "$word" != BACK ]; then
    say 'BACK STOPPED: nothing was written'
    half_file 'run sh /data/local/tmp/phone.sh back again'
    exit 3
  fi

  # As in write: from here this goes on to its end.  Cut in dd's own instant, it
  # ends in BACK FAILED, and a second back lands.
  trap '' HUP INT TERM PIPE
  say 'from here it goes on to its end by itself, even if the cable comes out'

  note 'BACK BEGUN: if no other line follows this one, it has not ended'
  if putback; then
    say 'the copy is kept at '"$SAVE"
    end 'BACK GOOD: the partition is the saved copy back'
    exit 0
  fi
  end 'BACK FAILED: the partition does not read the saved copy back'
  say 'do not restart the phone and do not switch it off'
  say 'run sh /data/local/tmp/phone.sh back once more'
  say 'and if it fails again, leave the phone on and charging,'
  say 'and ask in the issue before anything else'
  exit 9
}

case "$1" in
  look)  look ;;
  write) write ;;
  back)  back ;;
  *)     say 'usage: sh phone.sh look | write | back'; exit 2 ;;
esac
