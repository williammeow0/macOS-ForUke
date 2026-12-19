#!/usr/bin/env python3
"""Pure-Python Android sparse image converter with streaming SHA-256 verification.

Converts a 4 KiB-aligned raw userdata-root.img into an Android sparse image (.simg)
with 64 MiB max RAW chunks (friendly to `fastboot -S 256M`), then independently parses
the sparse output and verifies its reconstructed raw SHA-256 matches the input.

Usage:
    python make-sparse-userdata.py <input_raw.img> <output.simg> [expected_sha256]
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import sys

BLK = 4096
MAX_RAW_BLKS = 16384  # 64 MiB max per RAW chunk
ZERO_BLK = bytes(BLK)


def convert_and_verify(src: Path, dst: Path, exp_sha: str | None = None) -> None:
    size = src.stat().st_size
    assert size % BLK == 0, f"Size {size} not 4K-aligned"
    total_blks = size // BLK
    print(f"[1/2] Converting {src.name} ({size:,} B, {total_blks:,} blocks) -> {dst.name} ...", flush=True)

    src_hash = hashlib.sha256()
    total_chunks = 0
    fill_blks_total = 0
    raw_blks_total = 0

    with src.open("rb") as fin, dst.open("wb") as fout:
        fout.write(bytes(28))  # Placeholder 28-byte sparse header

        pending_zero = 0
        raw_buf = bytearray()
        raw_blks = 0

        def flush_zero() -> None:
            nonlocal total_chunks, fill_blks_total, pending_zero
            if pending_zero:
                fout.write(struct.pack("<2H2II", 0xCAC2, 0, pending_zero, 16, 0))
                total_chunks += 1
                fill_blks_total += pending_zero
                pending_zero = 0

        def flush_raw() -> None:
            nonlocal total_chunks, raw_blks_total, raw_blks
            if raw_blks:
                fout.write(struct.pack("<2H2I", 0xCAC1, 0, raw_blks, 12 + len(raw_buf)))
                fout.write(raw_buf)
                raw_buf.clear()
                total_chunks += 1
                raw_blks_total += raw_blks
                raw_blks = 0

        batch = 4096 * BLK  # 16 MiB batches
        done_blks = 0
        while True:
            chunk = fin.read(batch)
            if not chunk:
                break
            src_hash.update(chunk)
            n = len(chunk) // BLK
            mv = memoryview(chunk)
            for i in range(n):
                b = mv[i * BLK : (i + 1) * BLK]
                if b == ZERO_BLK:
                    if raw_blks:
                        flush_raw()
                    pending_zero += 1
                else:
                    if pending_zero:
                        flush_zero()
                    raw_buf += b
                    raw_blks += 1
                    if raw_blks >= MAX_RAW_BLKS:
                        flush_raw()
            done_blks += n
            if done_blks % (512 * 256) == 0:
                print(f"  progress: {done_blks * 100 // total_blks}% ({done_blks:,}/{total_blks:,} blks)", flush=True)

        flush_zero()
        flush_raw()

        assert raw_blks_total + fill_blks_total == total_blks
        fout.seek(0)
        fout.write(struct.pack("<I4H4I", 0xED26FF3A, 1, 0, 28, 12, BLK, total_blks, total_chunks, 0))

    target_sha = (exp_sha or src_hash.hexdigest()).lower()
    if exp_sha and src_hash.hexdigest().lower() != target_sha:
        raise SystemExit(f"Input SHA-256 mismatch! expected={target_sha} actual={src_hash.hexdigest()}")

    simg_sz = dst.stat().st_size
    print(
        f"Sparse image written: {simg_sz:,} B ({simg_sz/1073741824:.2f} GiB), "
        f"chunks={total_chunks}, raw_blks={raw_blks_total:,}, zero_fill_blks={fill_blks_total:,}",
        flush=True,
    )

    print("[2/2] Independent sparse->raw stream SHA-256 verification ...", flush=True)
    h = hashlib.sha256()
    with dst.open("rb") as f:
        magic, maj, minv, fhdr, chdr, blk_sz, t_blks, t_chunks, _ = struct.unpack("<I4H4I", f.read(28))
        assert (magic, maj, minv, fhdr, chdr, blk_sz, t_blks) == (0xED26FF3A, 1, 0, 28, 12, BLK, total_blks)
        seen_blks = 0
        zero_1m = bytes(256 * BLK)
        for _ in range(t_chunks):
            ctype, _, csz, tsz = struct.unpack("<2H2I", f.read(12))
            if ctype == 0xCAC1:
                assert tsz == 12 + csz * BLK
                rem = csz * BLK
                while rem > 0:
                    d = f.read(min(rem, 4 * 1024 * 1024))
                    assert d
                    h.update(d)
                    rem -= len(d)
            elif ctype == 0xCAC2:
                assert tsz == 16
                val = struct.unpack("<I", f.read(4))[0]
                assert val == 0
                rem = csz * BLK
                while rem > 0:
                    n = min(rem, len(zero_1m))
                    h.update(zero_1m[:n])
                    rem -= n
            else:
                raise SystemExit(f"Unexpected chunk type {ctype:#x}")
            seen_blks += csz
        assert seen_blks == t_blks
        assert f.read(1) == b""

    got = h.hexdigest().lower()
    print(f"  expected = {target_sha}", flush=True)
    print(f"  actual   = {got}", flush=True)
    assert got == target_sha, "SPARSE SHA-256 MISMATCH!"
    print("SPARSE VERIFICATION PASSED 100%!", flush=True)


def main(argv: list[str]) -> None:
    if len(argv) not in (3, 4):
        raise SystemExit(f"Usage: {argv[0]} <input_raw.img> <output.simg> [expected_sha256]")
    convert_and_verify(Path(argv[1]), Path(argv[2]), argv[3] if len(argv) == 4 else None)


if __name__ == "__main__":
    main(sys.argv)
