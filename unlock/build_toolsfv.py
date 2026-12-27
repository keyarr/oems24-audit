#!/usr/bin/env python3
"""Build a toolsfv image from a Samsung One UI 7 ABL (BYDA or BYH2).

The outer FV that ships inside abl.elf is too large for the toolsfv
partition (0x252000 > 0x200000).  This script only changes packaging:

  * FV length (offset 0x20) -> aligned up size of the FFS file
  * FV block-map block count (offset 0x38) -> new length / block size
  * FV header checksum (offset 0x32)
  * FFS file name GUID (offset 0x48) -> fresh, unused GUID
  * FFS header checksum (offset 0x58)

The LZMA compressed payload (and therefore the inner FV named
046fae99-..., including Samsung's untouched LinuxLoader) is not modified.
"""

from __future__ import annotations

import argparse
import hashlib
import lzma
import struct
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
DEFAULT_UEFI = ROOT / "uefioneui8.5.img"
OLD_PACKED_GUID = uuid.UUID("9e21fd93-9c72-4c15-8c4b-e77f1db2d792")
BOOTVOL_GUID = uuid.UUID("046fae99-cf2e-49ed-a6a8-a1488b7e80d3")
LZMA_SECTION_GUID = uuid.UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf")

# Deterministic fresh names, derived from the CVE issue URL and build tag.
def fresh_guid(tag: str) -> uuid.UUID:
    return uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"https://github.com/keyarr/oems24-audit/issues/10/toolsfv/{tag}",
    )


PROFILES = {
    "byda": {
        "elf": ROOT / "partitions/abl-oneui7.elf",
        "out": HERE / "toolsfv-byda.bin",
        "sha256": "1d466d64d9952629b4570770294b1f52bb53cd8faacdba76cd4e91a168bade2f",
        "guid": fresh_guid("byda"),
    },
    "byh2": {
        "elf": HERE / "byh2/abl.elf",
        "out": HERE / "toolsfv-byh2.bin",
        "sha256": "b9084659255cd7a3fc5f2fe423fd49984e43ae9c5d87254998f53fc9bbe04428",
        "guid": fresh_guid("byh2"),
    },
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def parse_outer_fv(abl: bytes) -> dict:
    assert abl[:4] == b"\x7fELF", "not an ELF"
    phoff = struct.unpack_from("<I", abl, 0x1C)[0]
    phentsize, phnum = struct.unpack_from("<HH", abl, 0x2A)
    loads = []
    for i in range(phnum):
        pos = phoff + i * phentsize
        ptype, off, va, pa, filesz, memsz = struct.unpack_from("<IIIIII", abl, pos)
        if ptype == 1:
            loads.append((off, filesz))
    assert len(loads) == 1, loads
    fv_base, fv_load_size = loads[0]
    fv = abl[fv_base : fv_base + fv_load_size]
    assert fv[0x28:0x2C] == b"_FVH", "outer FV signature missing"
    length = struct.unpack_from("<Q", fv, 0x20)[0]
    hdrlen, checksum, extoff = struct.unpack_from("<HHH", fv, 0x30)
    assert length <= len(fv), (hex(length), hex(len(fv)))
    fv = fv[:length]
    assert hdrlen % 2 == 0 and hdrlen <= 0x80, hex(hdrlen)
    assert sum(struct.unpack_from(f"<{hdrlen // 2}H", fv, 0)) & 0xFFFF == 0

    block_entries = []
    pos = 0x38
    while pos + 8 <= hdrlen:
        count, block_size = struct.unpack_from("<II", fv, pos)
        block_entries.append((count, block_size))
        pos += 8
        if count == 0:
            break
    assert len(block_entries) == 2 and block_entries[-1] == (0, 0)
    block_count, block_size = block_entries[0]
    assert block_size and block_size & (block_size - 1) == 0
    total = block_count * block_size
    assert total == length, (hex(total), hex(length))

    ffs_pos = align_up(hdrlen, 8)
    ffs_guid = uuid.UUID(bytes_le=fv[ffs_pos : ffs_pos + 16])
    hdr_checksum = fv[ffs_pos + 16]
    data_checksum = fv[ffs_pos + 17]
    ffs_type = fv[ffs_pos + 18]
    ffs_attrs = fv[ffs_pos + 19]
    ffs_size = int.from_bytes(fv[ffs_pos + 20 : ffs_pos + 23], "little")
    ffs_state = fv[ffs_pos + 23]
    assert ffs_guid == OLD_PACKED_GUID
    assert ffs_type == 0x0B  # EFI_FV_FILETYPE_FIRMWARE_VOLUME_IMAGE
    assert data_checksum == 0xAA
    assert sum(fv[ffs_pos : ffs_pos + 24]) - data_checksum - ffs_state & 0xFF == 0

    # Parse the GUID-defined LZMA section and verify the inner FV.
    section_pos = ffs_pos + 24
    sec_size = int.from_bytes(fv[section_pos : section_pos + 3], "little")
    sec_type = fv[section_pos + 3]
    assert sec_type == 0x02, hex(sec_type)
    payload = section_pos + 4
    guided_guid = uuid.UUID(bytes_le=fv[payload : payload + 16])
    data_offset = struct.unpack_from("<H", fv, payload + 16)[0]
    assert guided_guid == LZMA_SECTION_GUID
    compressed = fv[section_pos + data_offset : section_pos + sec_size]
    inner = lzma.decompress(compressed, format=lzma.FORMAT_ALONE)
    assert inner[0:4] == b"\x04\x00\x00\x19"
    sec2_size = int.from_bytes(inner[4:7], "little")
    sec2_type = inner[7]
    assert sec2_type == 0x17  # EFI_SECTION_FIRMWARE_VOLUME_IMAGE
    fvb = 8
    assert inner[fvb : fvb + 16] == b"\x00" * 16
    assert inner[fvb + 0x28 : fvb + 0x2C] == b"_FVH"
    ext_off = struct.unpack_from("<H", inner, fvb + 0x34)[0]
    assert ext_off
    ext = fvb + ext_off
    ext_guid = uuid.UUID(bytes_le=inner[ext : ext + 16])
    assert ext_guid == BOOTVOL_GUID, str(ext_guid)

    return {
        "fv_base": fv_base,
        "fv": fv,
        "length": length,
        "hdrlen": hdrlen,
        "block_entries": block_entries,
        "ffs_pos": ffs_pos,
        "ffs_size": ffs_size,
        "ffs_end": ffs_pos + ffs_size,
        "compressed": compressed,
        "inner": inner,
    }


def build(
    elf_path: Path,
    out_path: Path,
    uefi_path: Path,
    force: bool,
    expected_sha: str,
    new_guid: uuid.UUID,
    extra_scans: list[Path] | None = None,
    require_uefi: bool = False,
) -> None:
    abl = elf_path.read_bytes()
    actual = sha256(abl)
    if actual != expected_sha:
        raise SystemExit(f"unexpected ABL sha256: {actual}")
    info = parse_outer_fv(abl)
    fv = bytearray(info["fv"])
    ffs_pos = info["ffs_pos"]
    ffs_size = info["ffs_size"]
    new_len = align_up(ffs_pos + ffs_size, 0x1000)
    block_count, block_size = info["block_entries"][0]
    assert new_len % block_size == 0
    new_block_count = new_len // block_size
    assert new_len <= len(fv), (hex(new_len), hex(len(fv)))
    assert new_len <= 0x200000, hex(new_len)

    # Collision checks against images that a boot-time GUID lookup or fallback
    # path could see. Explicitly passed files and the source ELF are required;
    # optional local dumps/backups are scanned when present.
    new_guid_bytes = new_guid.bytes_le
    required_scans = [elf_path, *(extra_scans or [])]
    if require_uefi:
        required_scans.append(uefi_path)
    optional_scans = [
        uefi_path,
        HERE / "backup/toolsfv.orig.bin",
        HERE / "backup/persistent.orig.bin",
        HERE / "backup/abl.orig.img",
        ROOT / "partitions/abl.img",
        ROOT / "partitions/abl-oneui7.elf",
        HERE / "byh2/abl.elf",
    ]
    seen = set()
    for path in required_scans:
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if not path.is_file():
            raise SystemExit(f"required collision-scan file missing: {path}")
        if new_guid_bytes in path.read_bytes():
            raise SystemExit(f"new GUID already present in {path}")
    skipped_optional = []
    for path in optional_scans:
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if not path.is_file():
            skipped_optional.append(str(path))
            continue
        if new_guid_bytes in path.read_bytes():
            raise SystemExit(f"new GUID already present in {path}")
    if skipped_optional:
        print(f"skipped missing optional scan files: {', '.join(skipped_optional)}")

    # 1) FV length (8 bytes, only low bytes differ in practice)
    struct.pack_into("<Q", fv, 0x20, new_len)
    # 2) block-map block count (keep block size 0x200)
    struct.pack_into("<I", fv, 0x38, new_block_count)
    # 3) FV header checksum
    struct.pack_into("<H", fv, 0x32, 0)
    hdrlen = info["hdrlen"]
    words = struct.unpack_from(f"<{hdrlen // 2}H", fv, 0)
    csum = (-sum(words)) & 0xFFFF
    struct.pack_into("<H", fv, 0x32, csum)
    assert sum(struct.unpack_from(f"<{hdrlen // 2}H", fv, 0)) & 0xFFFF == 0

    # 4) new name for the packed FFS file
    fv[ffs_pos : ffs_pos + 16] = new_guid_bytes
    # 5) FFS header checksum: sum of header bytes excluding Checksum.File
    #    (offset 17) and State (offset 23) must be 0 mod 256.
    fv[ffs_pos + 16] = 0
    hdr = fv[ffs_pos : ffs_pos + 24]
    chk = (-(sum(hdr[0:16]) + sum(hdr[18:23]))) & 0xFF
    fv[ffs_pos + 16] = chk
    hdr = fv[ffs_pos : ffs_pos + 24]
    assert (sum(hdr) - hdr[17] - hdr[23]) & 0xFF == 0

    out = bytearray(fv[:new_len])
    # Keep the exact erase-style 0xFF padding already present in Samsung's FV.
    assert all(b == 0xFF for b in out[info["ffs_end"] : new_len])

    # Re-validate the resulting standalone FV.
    assert out[0x28:0x2C] == b"_FVH"
    assert struct.unpack_from("<Q", out, 0x20)[0] == new_len
    assert sum(struct.unpack_from(f"<{hdrlen // 2}H", out, 0)) & 0xFFFF == 0
    blockmap = []
    pos = 0x38
    while True:
        count, size = struct.unpack_from("<II", out, pos)
        blockmap.append((count, size))
        pos += 8
        if count == 0:
            break
    assert sum(c * s for c, s in blockmap[:-1]) == new_len
    assert uuid.UUID(bytes_le=bytes(out[ffs_pos : ffs_pos + 16])) == new_guid
    assert uuid.UUID(bytes_le=bytes(out[ffs_pos : ffs_pos + 16])) != OLD_PACKED_GUID
    assert sum(bytes(out[ffs_pos : ffs_pos + 24])) - out[ffs_pos + 17] - out[ffs_pos + 23] & 0xFF == 0
    ffs_size2 = int.from_bytes(out[ffs_pos + 20 : ffs_pos + 23], "little")
    assert ffs_size2 == ffs_size
    assert ffs_pos + ffs_size2 <= new_len
    # The whole FFS payload (sections and compressed data) must be unchanged.
    section_pos = ffs_pos + 24
    sec_size = int.from_bytes(out[section_pos : section_pos + 3], "little")
    assert out[section_pos : section_pos + sec_size] == info["fv"][section_pos : section_pos + sec_size]
    # Decompress again from the final image and compare the inner FV.
    data_offset = struct.unpack_from("<H", out, section_pos + 4 + 16)[0]
    compressed2 = bytes(out[section_pos + data_offset : section_pos + sec_size])
    assert compressed2 == info["compressed"]
    inner2 = lzma.decompress(compressed2, format=lzma.FORMAT_ALONE)
    assert inner2 == info["inner"]

    if out_path.exists() and not force:
        raise SystemExit(f"refusing to overwrite {out_path} without --force")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(out)

    # Show exact changed-byte count against the original outer FV prefix.
    old = bytes(info["fv"][:new_len])
    diffs = [(i, old[i], out[i]) for i in range(new_len) if old[i] != out[i]]
    print(f"source ABL           {elf_path}")
    print(f"source SHA-256       {actual}")
    print(f"outer FV offset      0x{info['fv_base']:x}")
    print(f"old FV length        0x{info['length']:x} ({info['length']})")
    print(f"new FV length        0x{new_len:x} ({new_len}, {new_len // 4096} x 4 KiB)")
    print(f"block map            {block_count} x 0x{block_size:x} -> {new_block_count} x 0x{block_size:x}")
    print(f"old packed GUID      {OLD_PACKED_GUID}")
    print(f"new packed GUID      {new_guid}")
    print(f"inner FV hash        {sha256(info['inner'])}")
    print(f"inner boot volume    {BOOTVOL_GUID}")
    print(f"output               {out_path}")
    print(f"output size          {len(out)}")
    print(f"output SHA-256       {sha256(bytes(out))}")
    print(f"changed bytes        {len(diffs)}")
    for i, a, b in diffs:
        print(f"  0x{i:04x}: {a:02x} -> {b:02x}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=sorted(PROFILES), default="byh2")
    parser.add_argument("--elf", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--uefi", type=Path, default=None)
    parser.add_argument("--scan", action="append", type=Path, default=[])
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    profile = PROFILES[args.profile]
    build(
        args.elf or profile["elf"],
        args.out or profile["out"],
        args.uefi or DEFAULT_UEFI,
        args.force,
        profile["sha256"],
        profile["guid"],
        extra_scans=args.scan,
        require_uefi=args.uefi is not None,
    )


if __name__ == "__main__":
    main()
