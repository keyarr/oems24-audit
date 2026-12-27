#!/usr/bin/env python3
"""Build the harmless toolsfv smoke-test volume (offline only).

Structure mirrors the packaging of the real One UI 7 toolsfv image, with a
harmless payload:

  outer FV (4 KiB)
    FFS file (type 0x0B, FIRMWARE_VOLUME_IMAGE)
      GUID_DEFINED section (type 0x02, LZMA GUID)
        section stream: empty RAW section + FV_IMAGE section
          inner FV (4 KiB)
            PAD file carrying the FV extension header with FvNameGuid
              c4be3b58-1c19-4881-b101-8d02fce6708b (QcomBds tools FV name)
            FREEFORM file with one RAW text section

No executable payload and no bootloader volume GUID (046fae99-...).
"""

from __future__ import annotations

import argparse
import hashlib
import lzma
import struct
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DEFAULT_OUT = HERE / "toolsfv-smoke.bin"

FS_GUID = uuid.UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3")
BOOTVOL_GUID = uuid.UUID("046fae99-cf2e-49ed-a6a8-a1488b7e80d3")
TOOLS_FV_GUID = uuid.UUID("c4be3b58-1c19-4881-b101-8d02fce6708b")
LZMA_SECTION_GUID = uuid.UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf")
NEW_FILE_GUID = uuid.uuid5(
    uuid.NAMESPACE_URL,
    "https://github.com/keyarr/oems24-audit/issues/10/toolsfv/smoke/outer",
)
NEW_INNER_FILE_GUID = uuid.uuid5(
    uuid.NAMESPACE_URL,
    "https://github.com/keyarr/oems24-audit/issues/10/toolsfv/smoke/inner",
)
FV_LENGTH = 0x1000
BLOCK_SIZE = 0x200
HEADER_LENGTH = 0x48
EXT_HEADER_OFFSET = 0x60
TEXT = b"SMOKE toolsfv harmless test, no executable payload.\n"


def fv_header(length: int, ext_offset: int = 0) -> bytearray:
    hdr = bytearray(HEADER_LENGTH)
    hdr[0x10:0x20] = FS_GUID.bytes_le
    struct.pack_into("<Q", hdr, 0x20, length)
    hdr[0x28:0x2C] = b"_FVH"
    struct.pack_into("<I", hdr, 0x2C, 0x0003FEFF)
    struct.pack_into("<H", hdr, 0x30, HEADER_LENGTH)
    struct.pack_into("<H", hdr, 0x32, 0)
    struct.pack_into("<H", hdr, 0x34, ext_offset)
    hdr[0x36] = 0
    hdr[0x37] = 2
    struct.pack_into("<II", hdr, 0x38, length // BLOCK_SIZE, BLOCK_SIZE)
    struct.pack_into("<II", hdr, 0x40, 0, 0)
    words = struct.unpack_from(f"<{HEADER_LENGTH // 2}H", hdr, 0)
    struct.pack_into("<H", hdr, 0x32, (-sum(words)) & 0xFFFF)
    assert sum(struct.unpack_from(f"<{HEADER_LENGTH // 2}H", hdr, 0)) & 0xFFFF == 0
    return hdr


def ffs_header(name_guid: uuid.UUID, ftype: int, body_len: int) -> bytearray:
    total = 24 + body_len
    ffs = bytearray(24)
    ffs[0:16] = name_guid.bytes_le
    ffs[16] = 0
    ffs[17] = 0xAA
    ffs[18] = ftype
    ffs[19] = 0x00
    ffs[20:23] = total.to_bytes(3, "little")
    ffs[23] = 0xF8
    ffs[16] = (-(sum(ffs[0:16]) + sum(ffs[18:23]))) & 0xFF
    assert (sum(ffs) - ffs[17] - ffs[23]) & 0xFF == 0
    return ffs


def build_inner_fv() -> bytes:
    fv = bytearray(b"\xFF" * FV_LENGTH)
    fv[0:HEADER_LENGTH] = fv_header(FV_LENGTH, EXT_HEADER_OFFSET)

    # PAD file at 0x48: header (24) + FvNameGuid (16) + ExtHeaderSize (4).
    ext_payload = TOOLS_FV_GUID.bytes_le + struct.pack("<I", 0x14)
    pad = ffs_header(uuid.UUID("ffffffff-ffff-ffff-ffff-ffffffffffff"), 0xF0, len(ext_payload))
    assert pad[16] == 0xF4
    assert EXT_HEADER_OFFSET == HEADER_LENGTH + 24
    fv[0x48 : 0x48 + len(pad) + len(ext_payload)] = pad + ext_payload
    assert fv[EXT_HEADER_OFFSET : EXT_HEADER_OFFSET + 16] == TOOLS_FV_GUID.bytes_le

    text_sec = (4 + len(TEXT)).to_bytes(3, "little") + bytes([0x19]) + TEXT
    ffs = ffs_header(NEW_INNER_FILE_GUID, 0x02, len(text_sec))  # FREEFORM
    pos = 0x78  # 0x48 + align8(0x2c)
    fv[pos : pos + len(ffs) + len(text_sec)] = ffs + text_sec
    return bytes(fv)


def build_guided_section(inner_stream: bytes) -> bytes:
    comp = lzma.compress(
        inner_stream,
        format=lzma.FORMAT_ALONE,
        filters=[{
            "id": lzma.FILTER_LZMA1,
            "dict_size": 1 << 24,
            "lc": 3,
            "lp": 0,
            "pb": 2,
        }],
    )
    hdr = bytearray(comp)
    struct.pack_into("<Q", hdr, 5, len(inner_stream))
    comp = bytes(hdr)
    assert lzma.decompress(comp, format=lzma.FORMAT_ALONE) == inner_stream
    sec_size = 0x18 + len(comp)
    sec = bytearray(sec_size)
    sec[0:3] = sec_size.to_bytes(3, "little")
    sec[3] = 0x02
    sec[4:20] = LZMA_SECTION_GUID.bytes_le
    struct.pack_into("<HH", sec, 20, 0x18, 0x0001)
    sec[0x18:] = comp
    return bytes(sec)


def build_fv(extra_scans: list[Path] | None = None) -> bytes:
    inner_fv = build_inner_fv()
    inner_stream = (
        b"\x04\x00\x00\x19"
        + (len(inner_fv) + 4).to_bytes(3, "little")
        + b"\x17"
        + inner_fv
    )
    guided = build_guided_section(inner_stream)
    outer_ffs = ffs_header(NEW_FILE_GUID, 0x0B, len(guided))
    outer = bytearray(b"\xFF" * FV_LENGTH)
    outer[0:HEADER_LENGTH] = fv_header(FV_LENGTH, 0)
    outer[HEADER_LENGTH : HEADER_LENGTH + len(outer_ffs) + len(guided)] = outer_ffs + guided
    assert BOOTVOL_GUID.bytes_le not in outer
    optional_scans = [
        ROOT / "uefioneui8.5.img",
        HERE / "backup/toolsfv.orig.bin",
        HERE / "byh2/abl.elf",
        ROOT / "partitions/abl.img",
        ROOT / "partitions/abl-oneui7.elf",
    ]
    seen = set()
    for path in extra_scans or []:
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if not path.is_file():
            raise SystemExit(f"required collision-scan file missing: {path}")
        assert NEW_FILE_GUID.bytes_le not in path.read_bytes(), f"GUID collision in {path}"
    for path in optional_scans:
        resolved = path.resolve()
        if resolved in seen or not path.is_file():
            continue
        seen.add(resolved)
        assert NEW_FILE_GUID.bytes_le not in path.read_bytes(), f"GUID collision in {path}"
    return bytes(outer)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--scan", action="append", type=Path, default=[])
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    fv = build_fv(extra_scans=args.scan)
    if args.out.exists() and not args.force:
        raise SystemExit(f"refusing to overwrite {args.out} without --force")
    args.out.write_bytes(fv)
    print(f"output    {args.out}")
    print(f"size      {len(fv)}")
    print(f"SHA-256   {hashlib.sha256(fv).hexdigest()}")
    print(f"file GUID {NEW_FILE_GUID}")


if __name__ == "__main__":
    main()
