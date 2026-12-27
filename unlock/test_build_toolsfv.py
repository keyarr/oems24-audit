#!/usr/bin/env python3
"""Offline regression tests for build_toolsfv.py. Never touches the phone."""

from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

import build_toolsfv as bt

HERE = Path(__file__).resolve().parent
EXPECTED = {
    "byda": (
        "85aed2f2d4b8ccf977e23f0666c87516e384862e824ff3ad946ba2ea61cea49f",
        22,
    ),
    "byh2": (
        "8ca8ccd582d38fac4120811cd1d04fd61ba515729b0aacc1eaf0a1cee1a34744",
        23,
    ),
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_profiles() -> None:
    for name, (expected_sha, expected_diffs) in EXPECTED.items():
        profile = bt.PROFILES[name]
        if name == "byh2" and not profile["elf"].is_file():
            print("skip byh2: local unlock/byh2/abl.elf not present")
            continue
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / f"{name}.bin"
            subprocess.run(
                [
                    sys.executable,
                    str(HERE / "build_toolsfv.py"),
                    "--profile",
                    name,
                    "--out",
                    str(out),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            data = out.read_bytes()
            assert len(data) == 741376
            assert sha256(data) == expected_sha, name
            source = profile["elf"].read_bytes()
            info = bt.parse_outer_fv(source)
            prefix = bytes(info["fv"][: len(data)])
            diffs = sum(a != b for a, b in zip(prefix, data))
            assert diffs == expected_diffs, (name, diffs)


def _pick_profile() -> dict:
    if bt.PROFILES["byh2"]["elf"].is_file():
        return bt.PROFILES["byh2"]
    return bt.PROFILES["byda"]


def test_bad_source_hash() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        profile = _pick_profile()
        try:
            bt.build(
                profile["elf"],
                Path(tmp) / "bad.bin",
                bt.DEFAULT_UEFI,
                True,
                "0" * 64,
                profile["guid"],
            )
        except SystemExit as exc:
            assert "unexpected ABL sha256" in str(exc)
        else:
            raise AssertionError("wrong source SHA was accepted")


def test_guid_collision() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        profile = _pick_profile()
        try:
            bt.build(
                profile["elf"],
                Path(tmp) / "collision.bin",
                bt.DEFAULT_UEFI,
                True,
                profile["sha256"],
                bt.OLD_PACKED_GUID,
            )
        except SystemExit as exc:
            assert "new GUID already present" in str(exc)
        else:
            raise AssertionError("colliding GUID was accepted")


if __name__ == "__main__":
    test_profiles()
    test_bad_source_hash()
    test_guid_collision()
    print("all offline tests passed")
