# Samsung Galaxy S24 Ultra Independent Audit

This repository documents what changed in Samsung's bootloader unlock path between One UI 7 and One UI 8/8.5 on the Galaxy S24 Ultra (`SM-S928B` / `e3q`), using read-only evidence collected from a locked device, firmware images, static analysis outputs, and reproduction scripts.

My work in this repository focuses on researching what changed on the device between One UI 7 and One UI 8. I do not do security or exploit research here. If you find a CVE that may apply to your device, open an issue with it here so anyone interested can investigate.

## What changed between One UI 7 and One UI 8

On One UI 7, the owner still had a user-facing OEM unlock path. The framework policy could read the persistent OEM state and authorize the unlock flow.

On One UI 8 and later builds checked here, including the audited One UI 8.5 build `S928BXXU5DZDP` for the `SM-S928B`, Samsung removed that user-facing access. The old OEM and FRP policy is gone, the replacement OEM policy returns false, and the bootloader command line forces `androidboot.other.locked=1`.

The underlying bootloader mechanism was not removed:

- ABL still reads `IsUnlocked` from `devinfo` (`devinfo+0x0d`), passes it to the AVB decision, and updates it through `SetUnlocked` fed by `GetEMBit(3)` (Engineering Mode bit 3). The parser reads a fixed `0xcd0` bytes, so editing `devinfo`, `/steady`, or other normal partitions directly does not create a valid unlock state.
- The normal boot path runs Engineering Mode synchronization before the AVB decision. A separate error edge skips that block while still loading `DeviceInfo` before AVB, which can preserve an existing valid value rather than create one.
- Mode 3 lives inside a signed Engineering Mode token bound to Samsung-controlled RSA anchors, with `MODE` inside the signed body and validated state stored in protected storage. The request path still serializes mode 3 without a local mode filter.
- On the audited device, the live DID starts with `30`, which selects the TLC and TrustZone path (recorded in [decompiled/em-did-backend-evidence.txt](decompiled/em-did-backend-evidence.txt)). The lite backend remains a separate path for DID families such as `25` and `15`.
- In HLOS, Settings still queries `OemLockService` and notifies KMX when user-side state changes. Collected KMX code shows monitoring and delayed TrustChain scanning, with no write to `devinfo` or independent unlock authority. `OemLockService` delegates to an AIDL HAL, a HIDL HAL, or the persistent data block fallback; runtime evidence shows the service and persistent data block service, without conclusively identifying which backend was active.

The read-only audit itself found no local path that restores the removed One UI 7 user flow or mints a valid Engineering Mode token. The consolidated report is in [notes/findings.md](notes/findings.md).

### Audited baseline

- Target device: `SM-S928B` (`e3q`)
- Audited build: `S928BXXU5DZDP`, Android 16, security patch `2026-04-05`
- ABL baseline: `S928BXXU4BYDA` (One UI 7 official bootloader tar), with additional comparisons against One UI 8.0 `CZD1` and later `DZG1` bootloader material
- Device state during read-only collection: locked, green, enforcing, warranty bit `0`

## Unlockable devices

This section tracks confirmed bootloader unlock methods for devices affected by the One UI 8 removal. Unlike the read-only audit in the rest of this repository, unlock procedures require existing privileges and write to device partitions.

### Samsung Galaxy S24 Ultra (SM-S928B / `e3q`)

Status: confirmed on `S928BXXU5DZDP` (One UI 8.5, bit 5). Discovered by `@rabaimor` (issue #10); full credit for this method goes to them.

High-level steps (requires existing root access on the locked device):

- Expose the OEM unlocking toggle in memory via `resetprop` (`ro.boot.other.locked=0` and `resetprop -n ro.oem_unlock_supported 1`) and enable it in Settings so byte `0x7FFFF` of `persistent` is set to `01`.
- Repack the outer Firmware Volume from the One UI 7 `S928BXXS4BYH2` ABL to fit the 2 MiB `toolsfv` partition (741,376 bytes) with a fresh non-colliding FFS GUID, leaving the compressed inner FV and `LinuxLoader` untouched.
- Write the repacked image to the start of `/dev/block/by-name/toolsfv` via `dd`, using the unverified non-ELF volume path in `QcomBds` so the One UI 7 `LinuxLoader` runs at boot.
- Enter Download mode (using Maintenance mode with log creation disabled on `DZDP`) and confirm the bootloader unlock on the `BYH2` loader warning screen.

The builder, precheck script, hashes, risks, and full reproduction steps are in [unlock/README.md](unlock/README.md).

## Additional triage notes in the tree

Earlier in this repository I also ran limited static, read-only checks on adjacent attack surfaces and public advisories. These notes are kept for reference and are not an active security research effort:

- [notes/engmode-hlos-tz-boundary-audit.md](notes/engmode-hlos-tz-boundary-audit.md): HLOS-to-TrustZone boundary check for Engineering Mode tokens (bounds-checked pre-auth parser, OR-only flags, no state write from tested TOCTOU/BUG-1 paths).
- [notes/vuln-research-map-adversarial-v2.md](notes/vuln-research-map-adversarial-v2.md) and [notes/keymaster-initial-findings.md](notes/keymaster-initial-findings.md): static triage of pre-AVB inputs, UEFI variables, Odin dispatcher, and the `CVE-2026-21046` patch diff in SPU `fabrickeymaster` between `DZDP` and `DZG1`.
- [notes/sve-2026-3546-triage.md](notes/sve-2026-3546-triage.md) and [notes/sve-2026-3546-s24.md](notes/sve-2026-3546-s24.md): portability check of the public `SVE-2026-3546` Exynos PoC against the `SM-S928B` Qualcomm ABL Odin handler.

## Safety boundary

- Audit scripts under `scripts/` are read-only. They do not invoke token installation or removal APIs, mutating ESS commands, fuse commands, or `AT+FRPUNLCK`, and they do not write to partitions. Partition collection reads with `dd if=...` on the device and redirects bytes to a host file. Live Binder probes are query-only.
- Unlock tooling and instructions under `unlock/` are separate from the read-only audit and involve modifying `persistent` and writing to `toolsfv`. Review [unlock/README.md](unlock/README.md) before touching a device.

## Repository layout

- `device/`: properties, bootconfig, services, processes, and runtime evidence.
- `partitions/`: images read directly from relevant block devices.
- `binaries/`: device executables and libraries.
- `framework/`: JARs, APKs, manifests, and init files.
- `decompiled/`: derived extraction and disassembly outputs, including `decompiled/dex-hlos-oem-policy-evidence.txt` and `decompiled/oem-lock-service-evidence.txt`.
- `logs/`: collection and analysis logs.
- `manifests/`: origin, size, SHA-256, timestamp, and collection command.
- `notes/`: findings ([notes/findings.md](notes/findings.md)), original RE input ([notes/original-research.md](notes/original-research.md)), historical public DASEUL/ESS reference ([notes/historical-daseul-ess.md](notes/historical-daseul-ess.md)), and archived triage notes.
- `scripts/`: read-only collection and analysis procedures.
- `unlock/`: `toolsfv` repacker, smoke test, precheck, and reproduction notes for the confirmed `SM-S928B` unlock.

## Reproducing the read-only audit

### Device collection

The collectors require a connected device and `adb shell su -c id`:

```sh
./scripts/collect_runtime_readonly.sh
./scripts/collect_runtime_supplement_readonly.sh
./scripts/pull_artifacts_readonly.sh
./scripts/collect_level0_readonly.sh
```

Manifests use UTC timestamps. `collect_level0_readonly.sh` adds the later read-only checks for OEM lock inventory, identity, efivars, bounded logs, and optional tracing.

### Offline analysis

```sh
python3 scripts/abl_audit.py
python3 scripts/abl_audit_czd1.py
python3 scripts/abl_preavb_input_map.py
python3 scripts/ta_audit.py
python3 scripts/native_audit.py
python3 scripts/dex_audit.py
./scripts/services_dex_audit.sh
./scripts/probe_engmode_readonly.sh
python3 scripts/build_derived_manifest.py
```

Notes:

- `abl_audit.py` requires `radare2` (`r2`) on `PATH` (a local `tools/` tree is used automatically when present).
- `dex_audit.py` exits non-zero and lists missing packages if the required HLOS APKs are absent from `framework/`. `framework/SecSettings.apk` is gitignored because it exceeds GitHub's file size limit and must be collected before regenerating HLOS evidence.
- `build_derived_manifest.py` records the hash, size, and producer of scripts, extracts, reports, and this README.

## Credits

- `adfree` on XDA forums for help with the Engineering Mode and token side.
- `@rabaimor` (issue #10) for discovering the `SM-S928B` `toolsfv` unlock method.
