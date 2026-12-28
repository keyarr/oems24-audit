# Unlock SM-S928B (e3q) with One UI 7 toolsfv

Credit: this method was discovered by `@rabaimor` (see `keyarr/oems24-audit`
issue #10). All credit for the discovery goes to them.

Their own step-by-step guide, with the files used on their phone:
[s24u-guide/](s24u-guide/README.md), newest version at
https://github.com/rabaimor/s24u-unlock

Status: UNLOCKED on 2026-12-27. Harmless dry run with `QET DOWNLOAD = 1` on
DZDP, OEM toggle enabled via UI (byte `0x7FFFF` of `persistent` set to `01`),
`toolsfv-byh2.bin` written (741,376 bytes, hash `8ca8ccd5...`), and unlock
confirmed on the BYH2 loader warning screen. Measured post-unlock state:
`flash.locked=0`, `ulcnt=1`, `verifiedbootstate=orange`,
`vbmeta.device_state=unlocked`, `warranty_bit=0`, with DZDP Android booting
under the BYH2 loader.

## Device (reference run)

- Model: SM-S928B (e3q), CSC ZTO.
- Build: S928BXXU5DZDP (One UI 8.5, patch 2026-04-05), bit 5.
- Root: KernelSU active (`su` -> `u:r:ksu:s0`).
- Initial locked state: `ro.boot.flash.locked=1`, `ro.boot.other.locked=1`,
  `ro.boot.ulcnt=0`, `ro.boot.warranty_bit=0`, `ro.boot.verifiedbootstate=green`.
- Knox Guard: `ro.boot.kg=0x4`, `knox.kg.state=Completed`, `ro.boot.kg.bit=00`.
- `ro.oem_unlock_supported` is empty/absent in the initial state and is set
  to `1` via `resetprop`, as described in the issue.
- Partitions: `toolsfv` = `/dev/block/sda44` (2 MiB),
  `persistent` = `/dev/block/sda20` (512 KiB, last byte `00`).

## Generated files

Selected source: One UI 7 BYH2 ABL (same build as the issue #10 report).

| File | Origin | SHA-256 |
|---|---|---|
| `unlock/byh2/abl.elf` | BL `S928BXXS4BYH2` (Portugal/EUR, multi-CSC) | `b9084659255cd7a3fc5f2fe423fd49984e43ae9c5d87254998f53fc9bbe04428` |
| `unlock/toolsfv-byh2.bin` | Repacked outer FV from BYH2 | `8ca8ccd582d38fac4120811cd1d04fd61ba515729b0aacc1eaf0a1cee1a34744` |

Download provenance: zip `BL_S928BXXS4BYH2_...zip`
SHA-256 `bf82f18312847c25e3275aec064b94431f773673a12eced84e6a80762a8089b8`;
inner tar `BL_S928BXXS4BYH2_...tar.md5`
SHA-256 `9bad47a42e29cdbf5af163b116f25871fd433b3d8a15f44bda3e084f11a67f5f`.
The Samsung signature on the tar was not verified locally.

Available alternative: `unlock/toolsfv-byda.bin`
(`85aed2f2d4b8ccf977e23f0666c87516e384862e824ff3ad946ba2ea61cea49f`),
generated from BYDA `S928BXXU4BYDA` (`partitions/abl-oneui7.elf`, tracked
in git). BYH2 is preferred as the build tested in the report.

Local backups of the original partitions go in `unlock/backup/` (gitignored).
Example hashes from the reference unit:

| File | Reference SHA-256 |
|---|---|
| `toolsfv.orig.bin` | `f474462dfcb6b7b0e48213e87ce20805701615a4092970b2efd59dc6f878d03b` |
| `persistent.orig.bin` | `066f72695e6b8c0e7771774e2665540b7c2f35d9674361d34eaee03792144fb6` |
| `abl.orig.img` | `49ff63c8b82e1513ea6c41cd5229fa088eee272e238419a8f3067b1abcb9d7eb` |

The original tail of `toolsfv` after `0xB5000` contains zeros and old logs in
`0x10A000..0x14E807`; the old signer sits in `0x90000..0x91000`, inside the
741,376 bytes that get overwritten.

## Preparation on your device

To run these tools on another SM-S928B from a fresh clone:

1. Back up your own device partitions via root ADB (needed both for recovery
   and for GUID collision checks):

   ```bash
   mkdir -p unlock/backup unlock/byh2
   adb shell "su -c 'dd if=/dev/block/by-name/toolsfv bs=4096'" > unlock/backup/toolsfv.orig.bin
   adb shell "su -c 'dd if=/dev/block/by-name/persistent bs=4096'" > unlock/backup/persistent.orig.bin
   adb shell "su -c 'dd if=/dev/block/by-name/abl bs=4096'" > unlock/backup/abl.orig.img
   # Optional: dump your current uefi partition for --uefi collision scanning
   adb shell "su -c 'dd if=/dev/block/by-name/uefi bs=4096'" > unlock/backup/uefi.orig.img
   ```

2. Extract `unlock/byh2/abl.elf` from a Samsung `BL_S928BXXS4BYH2_*.tar.md5`
   package (or use `--profile byda`, which builds from the tracked
   `partitions/abl-oneui7.elf`):

   ```bash
   tar -xf BL_S928BXXS4BYH2_*.tar.md5 abl.elf.lz4
   lz4 -d abl.elf.lz4 unlock/byh2/abl.elf
   rm -f abl.elf.lz4
   ```

3. Build `toolsfv-byh2.bin` (pass `--uefi unlock/backup/uefi.orig.img` if you
   dumped `uefi` above) and run the offline tests:

   ```bash
   python3 unlock/build_toolsfv.py --profile byh2 --uefi unlock/backup/uefi.orig.img
   python3 unlock/test_build_toolsfv.py
   # Optional harmless smoke-test image:
   python3 unlock/build_smoke_fv.py --scan unlock/backup/uefi.orig.img
   ```

4. Run the read-only pre-flight check against your own backups (set
   `PROFILE=byda` if using BYDA, and optionally `EXPECTED_BUILD=...`):

   ```bash
   unlock/precheck.sh
   ```

## Building toolsfv

Script: `unlock/build_toolsfv.py` (`byh2` and `byda` profiles, pinned ABL SHA).
Offline tests: `unlock/test_build_toolsfv.py`.

The outer FV of the ABL is 0x252000 bytes (larger than the 2 MiB partition).
Changes relative to the Samsung FV:

- `FvLength` at 0x20: 0x252000 -> 0xB5000 (741,376 bytes).
- Block map at 0x38: 4752 x 0x200 -> 1448 x 0x200.
- FV header checksum at 0x32.
- Compressed FFS GUID at 0x48: `9e21fd93-...` -> new GUID
  `1be3d2e3-26a3-5a04-a7a1-1a32db4a9f75`, collision-free across
  `uefioneui8.5.img`, the ABLs, the backups, and `persistent`.
- FFS header checksum at 0x58.

The LZMA payload, inner FV `046fae99-cf2e-49ed-a6a8-a1488b7e80d3`, and BYH2
`LinuxLoader` remain byte-for-byte identical to Samsung's. Validated with a
custom parser, `uefi_firmware`, and a regression test: 23 bytes modified,
181 blocks of 4096 bytes, valid checksums and 0xFF padding.

## Risks and recovery

- Unlocking triggers a factory reset and wipes all user data.
- An invalid `toolsfv` can leave the device without Android and without
  Download mode, leaving only Samsung service repair.
- Restoring `toolsfv.orig.bin` via `dd` requires working Android and root.
  The fallback measured in the issue is flashing Samsung's signed `quest.fv`
  via Odin/odin4 while Download mode is reachable, or flashing full stock
  firmware; this path can also fail if the bootloader does not start.
- Keep `toolsfv-byh2.bin` and the partition backups in more than one place.
- Do not install system updates after unlocking. Updates can patch the boot
  code/UEFI bug or overwrite `toolsfv`; the old BYH2 LinuxLoader must remain
  in `toolsfv`. If the original loader runs again, the new gate always denies
  unlocking and may re-lock with a wipe.
- The unlock only persists while the BYH2 copy stays in `toolsfv` and the
  device does not receive a patched bootloader/boot chain.

## Pre-write checklist

1. Confirm personal data backup is complete. DONE on 2026-12-27.
2. Harmless volume dry run on DZDP: DONE on 2026-12-27.
   `QET DOWNLOAD = 1` confirmed on the blue Odin screen and `toolsfv.orig.bin`
   restored with hash verified. Reaching Download mode on DZDP required
   enabling Maintenance mode with "create log" disabled; otherwise the blue
   screen shows `[Reboot Device - D145]` with no USB and no QET line.
3. Authorize device write. DONE on 2026-12-27: toggle enabled,
   `toolsfv-byh2.bin` written with hash verified, and unlock completed via
   the key sequence from step 5 onward.

## Procedure (only after approval)

1. Run `unlock/precheck.sh` (read-only) and require every check to PASS:
   build/model, root, initial locked state, Knox Guard `Completed`, partition
   and local file hashes, last byte of `persistent` equal to `00`,
   battery >= 50 percent, and no pending update in `/data/ota_package`.
2. Expose the "OEM unlocking" toggle in memory with `resetprop`:
   `ro.boot.other.locked=0` and `ro.oem_unlock_supported=1` (observed empty in
   the initial state, so both props must be set). On DZDP plain `resetprop`
   does not update the second prop because it already exists empty as `ro.*`;
   `resetprop -n ro.oem_unlock_supported 1` worked there.
   Enable the toggle in the UI (the path measured in the issue), confirm byte
   524287 (`0x7FFFF`) of `persistent` is `01`, and compare the rest against
   the backup. Direct writes to `persistent` are only a fallback if the UI
   fails, also with backup and readback.
3. Power off or continue to write via root. Write exactly 741,376 bytes to
   the start of `toolsfv`:
   `dd if=toolsfv-byh2.bin of=/dev/block/by-name/toolsfv bs=4096 count=181 conv=fsync`
   followed by `sync`.
4. Read back: the first 741,376 bytes must have SHA-256
   `8ca8ccd582d38fac4120811cd1d04fd61ba515729b0aacc1eaf0a1cee1a34744`;
   the tail `0xB5000..0x1FFFFF` must remain identical to `toolsfv.orig.bin`.
5. With Maintenance mode active and "create log" disabled, power off from
   inside it, hold Volume+ and Volume-, and connect the USB cable. Without
   Maintenance mode, DZDP shows `[Reboot Device - D145]` instead of the
   warning screen.
6. On the warning screen: hold Volume+ (`Device unlock mode`), confirm
   `Unlock bootloader?` with Volume+. The device wipes data and reboots.
   The issue observed three boots: two short ones and the third stable.
7. Verify post-unlock state: `ro.boot.ulcnt=1`, `ro.boot.verifiedbootstate`
   orange/Unverified, `ro.boot.warranty_bit` observed, and Android booting.
   Do not accept updates and keep `toolsfv-byh2.bin` in place.
