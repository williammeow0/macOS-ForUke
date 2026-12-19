#!/usr/bin/env python3
"""100% local offline assembler for macOS 27.3 (26C5035r) vendor_boot_a.img on Windows.

Merges:
  - Public open-source macOS shims + apple-trust.bundle + hardware.dtb (from public-shims)
  - Local private bt267d kernel.macho + root-policies.bin
  - Local 192 GiB APFS Data seed (data.dbr, auto-login recommended)
  - Local Dec 17 NativeAdrenoMetalV2.bundle (9ab2d5af) + both .publish markers
  - Local OS3.0.302.0 WCN6750 Bluetooth firmware (msbtfw12.mbn/tlv, msnv12.bin)
  - Local device platform seed (unique-chip-id.txt; never committed to Git)
  - Local stock-vendor_boot_a.img backup

Produces verified <BASE>/out/final/vendor_boot_a.img (<= 96 MiB) using a pure-Python
strict Microsoft FAT32 (fatgen103) formatter with LFN support and byte-for-byte
round-trip verification (no mtools or macOS host required).

Override workspace root via environment variable MACOS_FOR_UKE_BASE.
"""
from __future__ import annotations

import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zlib

BASE = Path(os.environ.get("MACOS_FOR_UKE_BASE", r"D:\Antigravity\macOS-ForUke"))
UNIXNU = BASE / "repos/UniXNU"
DEVICE = BASE / "repos/macOS-ForUke"
SOC = BASE / "repos/UniXNU-sm7675-common"
PUB_SHIMS = BASE / "out/public-shims"
KERNEL_DIR = BASE / "out/kernel-bt267d"
DATA_SEED = Path(os.environ.get("MACOS_FOR_UKE_DATA_SEED", str(BASE / "out/data-seed-autologin/data.dbr")))
if not DATA_SEED.is_file():
    DATA_SEED = BASE / "out/data-seed/data.dbr"
METAL_DIR = BASE / "out/native-metal-9ab2d5af"
BT_FW_DIR = BASE / "firmware/qca"
CHIP_ID_FILE = BASE / "firmware/unique-chip-id.txt"
STOCK_VBOOT = BASE / "backup/stock-vendor_boot_a.img"
FINAL_DIR = BASE / "out/final"

# Hardware-verified daily boot flags on Xiaomi Pad 7 (uke, 8+256GB UFS 4.0, Tianma panel):
# - gpu-metal=2: required by macOS 27.3 WindowServer (WSSystemCanCompositeWithMetal)
# - native-ufs-mcq=0: avoids APFS write hang on 256GB UFS 4.0
# - -v -uketextconsole: avoids gc_graphics_boot instant reboot before WindowServer handoff
# - sep=3 / bluetooth=1 omitted by default (see docs/BRINGUP-MACOS27-UKE-20261219.md)
EXTRA_KERNEL_ARGS = ["gpu-metal=2", "native-ufs-mcq=0", "-v", "-uketextconsole"]

sys.path.insert(0, str(UNIXNU / "scripts"))
from unixnu.profiles import merge as toml_merge  # noqa: E402
from unixnu.devicetree import generate as generate_adt  # noqa: E402


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(4 * 1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def load_merged_board() -> dict:
    files = [
        UNIXNU / "profiles/arch/arm64e/profile.toml",
        SOC / "soc.toml",
        UNIXNU / "profiles/os/macos-27.3-uke/profile.toml",
        DEVICE / "board.toml",
    ]
    result: dict = {}
    for p in files:
        result = toml_merge(result, tomllib.loads(p.read_text(encoding="utf-8")))
    overrides = result.pop("os_overrides", {})
    chosen = dict(overrides.get("macos-27.3-uke", {}))
    removed = chosen.pop("remove", [])
    result = toml_merge(result, chosen)
    for dotted in removed:
        *parents, leaf = dotted.split(".")
        node = result
        for k in parents:
            node = node.get(k, {})
        node.pop(leaf, None)
    result.setdefault("board", {})["os_profile"] = "macos-27.3-uke"
    return result


def pad8(b: bytes) -> bytes:
    return b + bytes(-len(b) % 8)


def build_gpuaddon(out_path: Path) -> tuple[bytes, list[str]]:
    entries: dict[str, tuple[int, bytes]] = {}

    # 1. Public shims from addon-root.tar.gz (preserves exact POSIX modes 0755/0644)
    tar_path = PUB_SHIMS / "addon-root.tar.gz"
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            rel = member.name.lstrip("./")
            if rel.startswith("addon-root/"):
                rel = rel[len("addon-root/"):]
            mode = 0o755 if (member.mode & 0o111) else 0o644
            data = tf.extractfile(member).read()
            entries[rel] = (mode, data)
            print(f"  [addon/shims] {mode:04o} {len(data):>10} {rel}")

    # 2. Local Dec 17 NativeAdrenoMetalV2.bundle + publish markers
    bundle_src = METAL_DIR / "NativeAdrenoMetalV2.bundle"
    trust_meta = json.loads((METAL_DIR / "trust.json").read_text(encoding="utf-8"))
    metal_exe = bundle_src / "Contents/MacOS/NativeAdrenoMetalV2"
    if sha256_file(metal_exe) != trust_meta["executable_sha256"]:
        raise SystemExit("NativeAdrenoMetalV2 executable SHA-256 mismatch!")
    for p in sorted(bundle_src.rglob("*")):
        if not p.is_file():
            continue
        rel = "GPUBundles/NativeAdrenoMetalV2.bundle/" + p.relative_to(bundle_src).as_posix()
        mode = 0o755 if p.name == "NativeAdrenoMetalV2" else 0o644
        data = p.read_bytes()
        entries[rel] = (mode, data)
        print(f"  [addon/metal] {mode:04o} {len(data):>10} {rel}")
    # CRITICAL: NativeAdrenoMetalV2 checks NativeAdrenoMetal.publish (offset 0xd5f83f),
    # not only NativeAdrenoMetalV2.publish.
    entries["GPUBundles/NativeAdrenoMetal.publish"] = (0o644, b"1\n")
    entries["GPUBundles/NativeAdrenoMetalV2.publish"] = (0o644, b"1\n")

    # 3. Local private OS3.0.302.0 Bluetooth firmware (verified against firmware/bluetooth/manifest.json)
    bt_manifest = json.loads((DEVICE / "firmware/bluetooth/manifest.json").read_text(encoding="utf-8"))
    for fname, expected in bt_manifest["files"].items():
        fpath = BT_FW_DIR / fname
        data = fpath.read_bytes()
        if len(data) != expected["bytes"] or sha256_bytes(data) != expected["sha256"]:
            raise SystemExit(f"BT firmware mismatch for {fname}!")
        rel = f"firmware/qca/{fname}"
        entries[rel] = (0o644, data)
        print(f"  [addon/bt-fw] 0644 {len(data):>10} {rel}")

    # Pack NGPUADD2 format (exact match to UniXNU/scripts/addon-add-dir.py)
    ordered = [(name, mode, data) for name, (mode, data) in sorted(entries.items())]
    body = bytearray()
    for name, mode, data in ordered:
        raw_name = name.encode("utf-8") + b"\0"
        if len(raw_name) > 160 or ".." in name.split("/") or name.startswith("/"):
            raise SystemExit(f"Invalid addon path: {name}")
        packed = zlib.compress(data, 9)
        body += struct.pack("<IIQQ", len(raw_name), mode, len(data), len(packed))
        body += pad8(raw_name)
        body += pad8(packed)
    blob = b"NGPUADD2" + struct.pack("<IIQ", len(ordered), 0, 24 + len(body)) + bytes(body)
    out_path.write_bytes(blob)

    # Round-trip verify NGPUADD2
    verify = out_path.read_bytes()
    assert verify[:8] == b"NGPUADD2"
    count, _, total_len = struct.unpack_from("<IIQ", verify, 8)
    assert count == len(ordered) and total_len == len(verify)
    at = 24
    for exp_name, exp_mode, exp_data in ordered:
        nlen, mode, size, plen = struct.unpack_from("<IIQQ", verify, at)
        at += 24
        got_name = verify[at:at + nlen - 1].decode("utf-8")
        at += (nlen + 7) & ~7
        got_data = zlib.decompress(verify[at:at + plen])
        at += (plen + 7) & ~7
        assert got_name == exp_name and mode == exp_mode and len(got_data) == size and got_data == exp_data
    assert at == len(verify)
    print(f"Verified NGPUADD2 {out_path.name}: {len(ordered)} files, {len(blob):,} bytes")

    shims_manifest = json.loads((PUB_SHIMS / "shims-manifest.json").read_text(encoding="utf-8"))
    cdhashes = sorted(set(shims_manifest["cdhashes"] + [trust_meta["cdhash"]]))
    return blob, cdhashes


# ---------------------------------------------------------------------------
# Strict Microsoft FAT32 Spec (fatgen103) formatter + LFN writer + verifier
# ---------------------------------------------------------------------------
def _dos_checksum(short11: bytes) -> int:
    s = 0
    for b in short11:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s


def _make_short_name(name: str, used: set[bytes]) -> bytes:
    parts = name.rsplit(".", 1)
    stem = parts[0]
    ext = parts[1] if len(parts) == 2 else ""
    valid_re = re.compile(r"^[A-Za-z0-9!#$%&'()\-@^_`{}~]+$")
    if (
        1 <= len(stem) <= 8
        and len(ext) <= 3
        and valid_re.match(stem)
        and (not ext or valid_re.match(ext))
        and name == name.upper()
    ):
        cand = stem.upper().ljust(8).encode("ascii") + ext.upper().ljust(3).encode("ascii")
        if cand not in used:
            used.add(cand)
            return cand
    clean_stem = re.sub(r"[^A-Z0-9]", "", stem.upper()) or "FILE"
    clean_ext = re.sub(r"[^A-Z0-9]", "", ext.upper())[:3]
    for n in range(1, 999999):
        suffix = f"~{n}"
        base = clean_stem[: 8 - len(suffix)] + suffix
        cand = base.ljust(8).encode("ascii") + clean_ext.ljust(3).encode("ascii")
        if cand not in used:
            used.add(cand)
            return cand
    raise RuntimeError("Exhausted short names")


def _lfn_entries(name: str, short11: bytes) -> bytes:
    chk = _dos_checksum(short11)
    u16 = name.encode("utf-16-le")
    chars = [struct.unpack_from("<H", u16, i)[0] for i in range(0, len(u16), 2)]
    if len(chars) % 13 != 0:
        chars.append(0x0000)
        while len(chars) % 13 != 0:
            chars.append(0xFFFF)
    chunks = [chars[i : i + 13] for i in range(0, len(chars), 13)]
    out = bytearray()
    total = len(chunks)
    for seq in range(total, 0, -1):
        c = chunks[seq - 1]
        ord_byte = seq | (0x40 if seq == total else 0)
        entry = bytearray(32)
        entry[0] = ord_byte
        struct.pack_into("<5H", entry, 1, *c[0:5])
        entry[11] = 0x0F  # ATTR_LONG_NAME
        entry[12] = 0x00
        entry[13] = chk
        struct.pack_into("<6H", entry, 14, *c[5:11])
        struct.pack_into("<H", entry, 26, 0)
        struct.pack_into("<2H", entry, 28, *c[11:13])
        out += entry
    return bytes(out)


def _dir_entry_83(short11: bytes, attr: int, cluster: int, size: int) -> bytes:
    d = 0x0021
    t = 0x0000
    return struct.pack(
        "<11sBBBHHHHHHHL",
        short11,
        attr,
        0,
        0,
        t,
        d,
        d,
        (cluster >> 16) & 0xFFFF,
        t,
        d,
        cluster & 0xFFFF,
        size,
    )


def write_fat32_image(stage_dir: Path, image_path: Path, volume_label: str, size_mib: int) -> None:
    bps = 512
    spc = 2  # 1024 B/cluster -> ~81,268 clusters for 80 MiB (>= 65,525 FAT32 minimum)
    cluster_bytes = bps * spc
    tot_sec = size_mib * 2048
    rsvd_sec = 32
    num_fats = 2
    fat_sz = 1
    while True:
        data_sec = tot_sec - rsvd_sec - num_fats * fat_sz
        total_clusters = data_sec // spc
        needed_fat_sec = ((total_clusters + 2) * 4 + bps - 1) // bps
        if needed_fat_sec <= fat_sz:
            break
        fat_sz = needed_fat_sec
    if total_clusters < 65525:
        raise SystemExit(f"FAT32 requires >= 65525 clusters, got {total_clusters}")

    fat = [0] * (total_clusters + 2)
    fat[0] = 0x0FFFFFF8
    fat[1] = 0x0FFFFFFF
    next_cluster = 2
    cluster_data: dict[int, bytes] = {}

    def alloc_chain(data: bytes) -> int:
        nonlocal next_cluster
        if not data:
            return 0
        n_clus = (len(data) + cluster_bytes - 1) // cluster_bytes
        if next_cluster + n_clus > total_clusters + 2:
            raise SystemExit("FAT32 image out of space!")
        first = next_cluster
        for i in range(n_clus):
            c = first + i
            fat[c] = (c + 1) if (i + 1 < n_clus) else 0x0FFFFFFF
            chunk = data[i * cluster_bytes : (i + 1) * cluster_bytes]
            if len(chunk) < cluster_bytes:
                chunk += bytes(cluster_bytes - len(chunk))
            cluster_data[c] = chunk
        next_cluster += n_clus
        return first

    root_cluster = 2
    fat[root_cluster] = 0x0FFFFFFF
    next_cluster = 3

    def build_dir(src_dir: Path, parent_cluster: int, is_root: bool) -> int:
        nonlocal next_cluster
        my_cluster = root_cluster if is_root else next_cluster
        if not is_root:
            fat[my_cluster] = 0x0FFFFFFF
            next_cluster += 1

        used: set[bytes] = set()
        raw = bytearray()
        if is_root:
            lbl = volume_label.upper()[:11].ljust(11).encode("ascii")
            raw += _dir_entry_83(lbl, 0x08, 0, 0)
        else:
            raw += _dir_entry_83(b".          ", 0x10, my_cluster, 0)
            raw += _dir_entry_83(b"..         ", 0x10, 0 if parent_cluster == root_cluster else parent_cluster, 0)

        for item in sorted(src_dir.iterdir(), key=lambda p: p.name):
            short11 = _make_short_name(item.name, used)
            raw += _lfn_entries(item.name, short11)
            if item.is_dir():
                sub_clus = build_dir(item, my_cluster, False)
                raw += _dir_entry_83(short11, 0x10, sub_clus, 0)
            else:
                fbytes = item.read_bytes()
                fclus = alloc_chain(fbytes)
                raw += _dir_entry_83(short11, 0x20, fclus, len(fbytes))

        n_clus = max(1, (len(raw) + cluster_bytes - 1) // cluster_bytes)
        prev = my_cluster
        for i in range(n_clus):
            c = my_cluster if i == 0 else next_cluster
            if i > 0:
                fat[prev] = c
                fat[c] = 0x0FFFFFFF
                next_cluster += 1
                prev = c
            chunk = bytes(raw[i * cluster_bytes : (i + 1) * cluster_bytes])
            if len(chunk) < cluster_bytes:
                chunk += bytes(cluster_bytes - len(chunk))
            cluster_data[c] = chunk
        return my_cluster

    build_dir(stage_dir, root_cluster, True)
    free_clusters = (total_clusters + 2) - next_cluster

    vbr = bytearray(bps)
    vbr[0:3] = b"\xEB\x58\x90"
    vbr[3:11] = b"MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHLL", vbr, 11, bps, spc, rsvd_sec, num_fats, 0, 0, 0xF8, 0, 63, 255, 0, tot_sec)
    struct.pack_into("<LHHLLHH", vbr, 36, fat_sz, 0, 0, root_cluster, 1, 6, 0)
    vbr[64] = 0x80
    vbr[66] = 0x29
    struct.pack_into("<L", vbr, 67, 0x53484E47)
    vbr[71:82] = volume_label.upper()[:11].ljust(11).encode("ascii")
    vbr[82:90] = b"FAT32   "
    vbr[510:512] = b"\x55\xAA"

    fsinfo = bytearray(bps)
    struct.pack_into("<L", fsinfo, 0, 0x41615252)
    struct.pack_into("<L", fsinfo, 484, 0x61417272)
    struct.pack_into("<LL", fsinfo, 488, free_clusters, next_cluster)
    struct.pack_into("<L", fsinfo, 508, 0xAA550000)

    fat_bytes = bytearray(fat_sz * bps)
    for idx, val in enumerate(fat):
        struct.pack_into("<L", fat_bytes, idx * 4, val)

    with image_path.open("wb") as f:
        f.truncate(tot_sec * bps)
        f.seek(0)
        f.write(vbr)
        f.seek(1 * bps)
        f.write(fsinfo)
        f.seek(6 * bps)
        f.write(vbr)
        f.seek(7 * bps)
        f.write(fsinfo)
        f.seek(rsvd_sec * bps)
        f.write(fat_bytes)
        f.seek((rsvd_sec + fat_sz) * bps)
        f.write(fat_bytes)
        data_start = (rsvd_sec + num_fats * fat_sz) * bps
        for clus, cdata in sorted(cluster_data.items()):
            f.seek(data_start + (clus - 2) * cluster_bytes)
            f.write(cdata)

    print(f"Wrote FAT32 {image_path.name}: {tot_sec * bps:,} B ({size_mib} MiB), clusters={total_clusters}, free={free_clusters}")


def verify_fat32_roundtrip(image_path: Path, expected_stage: Path) -> None:
    """Independent FAT32 reader that parses VBR, FAT1==FAT2, LFN entries & verifies EVERY file SHA-256."""
    img = image_path.read_bytes()
    assert img[510:512] == b"\x55\xAA" and img[82:90] == b"FAT32   "
    bps, spc, rsvd_sec, num_fats = struct.unpack_from("<HBHB", img, 11)
    tot_sec = struct.unpack_from("<L", img, 32)[0]
    fat_sz = struct.unpack_from("<L", img, 36)[0]
    root_clus = struct.unpack_from("<L", img, 44)[0]
    assert len(img) == tot_sec * bps and num_fats == 2
    fat1 = img[rsvd_sec * bps : (rsvd_sec + fat_sz) * bps]
    fat2 = img[(rsvd_sec + fat_sz) * bps : (rsvd_sec + 2 * fat_sz) * bps]
    assert fat1 == fat2, "FAT1 != FAT2"
    data_start = (rsvd_sec + num_fats * fat_sz) * bps
    csize = bps * spc

    def read_chain(start_clus: int) -> bytes:
        if start_clus == 0:
            return b""
        out = bytearray()
        c = start_clus
        seen = set()
        while 2 <= c < 0x0FFFFFF8:
            assert c not in seen, f"FAT loop at {c}"
            seen.add(c)
            off = data_start + (c - 2) * csize
            out += img[off : off + csize]
            c = struct.unpack_from("<L", fat1, c * 4)[0] & 0x0FFFFFFF
        return bytes(out)

    found: dict[str, bytes] = {}

    def walk(clus: int, prefix: str) -> None:
        buf = read_chain(clus)
        lfn_parts: list[tuple[int, str]] = []
        for off in range(0, len(buf), 32):
            e = buf[off : off + 32]
            if e[0] == 0x00:
                break
            if e[0] == 0xE5:
                lfn_parts.clear()
                continue
            attr = e[11]
            if attr == 0x0F:
                seq = e[0] & 0x1F
                u16 = e[1:11] + e[14:26] + e[28:32]
                chars = []
                for i in range(0, 26, 2):
                    code = struct.unpack_from("<H", u16, i)[0]
                    if code in (0x0000, 0xFFFF):
                        break
                    chars.append(chr(code))
                lfn_parts.append((seq, "".join(chars)))
                continue
            if attr & 0x08:
                lfn_parts.clear()
                continue
            short11 = e[0:11]
            if lfn_parts:
                lfn_parts.sort(key=lambda x: x[0])
                name = "".join(p for _, p in lfn_parts)
                lfn_parts.clear()
            else:
                s = short11[:8].decode("ascii").rstrip()
                ext = short11[8:11].decode("ascii").rstrip()
                name = f"{s}.{ext}" if ext else s
            if name in (".", ".."):
                continue
            hi = struct.unpack_from("<H", e, 20)[0]
            lo = struct.unpack_from("<H", e, 26)[0]
            fclus = (hi << 16) | lo
            fsize = struct.unpack_from("<L", e, 28)[0]
            full = f"{prefix}/{name}" if prefix else name
            if attr & 0x10:
                walk(fclus, full)
            else:
                found[full] = read_chain(fclus)[:fsize]

    walk(root_clus, "")
    expected_files = {
        p.relative_to(expected_stage).as_posix(): p.read_bytes()
        for p in expected_stage.rglob("*")
        if p.is_file()
    }
    if set(found.keys()) != set(expected_files.keys()):
        raise SystemExit(f"FAT32 file set mismatch!\n  got={sorted(found.keys())}\n  exp={sorted(expected_files.keys())}")
    for rel, exp_data in sorted(expected_files.items()):
        if found[rel] != exp_data:
            raise SystemExit(f"FAT32 content mismatch for {rel}!")
        print(f"  [FAT32 OK] {rel} ({len(exp_data):,} B, sha256={sha256_bytes(exp_data)[:16]})")
    print(f"FAT32 round-trip verification PASSED: all {len(found)} files match byte-for-byte!")


def main() -> None:
    FINAL_DIR.mkdir(parents=True, exist_ok=True)
    board = load_merged_board()
    spec = board["payload"]

    names = {item.split("=", 1)[0] for item in EXTRA_KERNEL_ARGS}
    arguments = EXTRA_KERNEL_ARGS + [item for item in spec["kernel_args"] if item.split("=", 1)[0] not in names]
    line = " ".join(arguments)
    print(f"kernel_args ({len(line)}/1000 B): {line}")
    if len(line) > 1000:
        raise SystemExit(f"kernel_args too long ({len(line)} > 1000)!")

    seed = CHIP_ID_FILE.read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{8}", seed):
        raise SystemExit(f"Bad unique-chip-id: {seed}")

    with tempfile.TemporaryDirectory(prefix="uke-local-asm-", dir=str(BASE / "out")) as td:
        work = Path(td)
        stage = work / "stage"
        payloads = stage / "EFI/UniXNU/Payloads"
        payloads.mkdir(parents=True)

        print("\n=== [1/6] Building gpuaddon-macos27.bin (MetalV2 + Wi-Fi + BT + shims + OS3 BT fw) ===")
        addon_path = FINAL_DIR / "gpuaddon-macos27.bin"
        _, cdhashes = build_gpuaddon(addon_path)

        print("\n=== [2/6] Building v2 owner-trust.bundle ===")
        owner_trust = FINAL_DIR / "owner-trust.bundle"
        subprocess.run(
            [sys.executable, str(UNIXNU / "scripts/trust-append-module.py"),
             str(PUB_SHIMS / "apple-trust.bundle"), str(owner_trust), *cdhashes],
            check=True,
        )
        (FINAL_DIR / "cdhashes.json").write_text(json.dumps({"cdhashes": cdhashes}, indent=2) + "\n", encoding="utf-8")

        print("\n=== [3/6] Sealing & LZMA-compressing bt267d kernel.macho ===")
        k_copy = work / "kernel.macho"
        shutil.copyfile(KERNEL_DIR / "kernel.macho", k_copy)
        env = dict(os.environ, UNIXNU_XNU_ARCH="arm64e")
        subprocess.run(
            [sys.executable, str(UNIXNU / "scripts/seal-source-crypto-kernel.py"),
             str(k_copy), "--kernel-args", line],
            env=env,
            check=True,
        )
        raw_k = k_copy.read_bytes()
        lz_blob = bytearray(lzma.compress(raw_k, format=lzma.FORMAT_ALONE, preset=int(spec.get("compress_preset", 6))))
        lz_blob[5:13] = struct.pack("<Q", len(raw_k))
        (payloads / "kernel.macho.lzma").write_bytes(bytes(lz_blob))
        print(f"Compressed kernel.macho: {len(raw_k):,} B -> {len(lz_blob):,} B ({len(lz_blob)/1048576:.2f} MiB)")

        print("\n=== [4/6] Generating kernel.macho.adt & staging payloads ===")
        adt_bytes = generate_adt(
            PUB_SHIMS / "hardware.dtb",
            board,
            unique_chip_id=seed,
            data=True,
            trust=True,
            addon=True,
            root_policies=True,
        )
        (payloads / "kernel.macho.adt").write_bytes(adt_bytes)
        shutil.copyfile(owner_trust, payloads / "kernel.macho.trustcache")
        shutil.copyfile(addon_path, payloads / "kernel.macho.gpuaddon")
        shutil.copyfile(KERNEL_DIR / "root-policies.bin", payloads / "kernel.macho.vroot")
        shutil.copyfile(DATA_SEED, payloads / "scratch-data.img")

        config = (
            f'version = 1\n[boot]\ntimeout = {spec.get("timeout", 3)}\ndefault = "xnu"\n'
            f'[kits]\nautoload = false\n'
            f'[[entry]]\nid = "xnu"\ntitle = "{spec.get("title", "UniXNU")}"\ntype = "xnu"\n'
            f'path = "Payloads/kernel.macho"\ninitrd = "Payloads/scratch-data.img"\n'
            f'args = "{line}"\n'
            f'[[entry]]\nid = "reset"\ntitle = "Restart"\ntype = "action"\naction = "reset"\n'
            f'[[entry]]\nid = "shutdown"\ntitle = "Power off"\ntype = "action"\naction = "shutdown"\n'
        )
        if spec.get("tools"):
            config += '[[entry]]\nid = "tools"\ntitle = "Tools"\ntype = "action"\naction = "tools"\n'
        (stage / "EFI/UniXNU/unixnu.toml").write_text(config, encoding="utf-8", newline="\n")

        total_staged = sum(p.stat().st_size for p in stage.rglob("*") if p.is_file())
        size_mib = int(spec.get("size_mib", 80))
        print(f"Total staged payload files: {total_staged:,} B ({total_staged/1048576:.2f} MiB) / {size_mib} MiB FAT32")
        if total_staged > size_mib * 1024 * 1024 * 0.95:
            raise SystemExit(f"Staged payload ({total_staged}) exceeds 95% of {size_mib} MiB FAT32!")

        print("\n=== [5/6] Writing & round-trip verifying 80 MiB FAT32 payload.img ===")
        payload_img = FINAL_DIR / "payload.img"
        write_fat32_image(stage, payload_img, spec.get("volume", "UKEESP")[:11], size_mib)
        verify_fat32_roundtrip(payload_img, stage)

        print("\n=== [6/6] Patching stock-vendor_boot_a.img -> vendor_boot_a.img ===")
        vboot_out = FINAL_DIR / "vendor_boot_a.img"
        subprocess.run(
            [sys.executable, str(DEVICE / "scripts/patch-vendor-boot.py"),
             "--base", str(STOCK_VBOOT),
             "--payload", str(payload_img),
             "--output", str(vboot_out)],
            check=True,
        )
        vsize = vboot_out.stat().st_size
        print(f"vendor_boot_a.img: {vsize:,} B (partition limit = 100,663,296 B / 96 MiB)")
        if vsize > 100663296:
            raise SystemExit("ERROR: vendor_boot_a.img exceeds 96 MiB!")

        sums = []
        for fname in ("boot_a.img", "vendor_boot_a.img", "userdata-root.img"):
            p = FINAL_DIR / fname
            if p.is_file():
                h = sha256_file(p)
                sums.append(f"{h}  {fname}")
                print(f"FINAL SHA256 {fname}: {h} ({p.stat().st_size:,} B)")
        (FINAL_DIR / "FINAL-SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")
        print("\nALL DONE! Final flashable images verified in", FINAL_DIR)


if __name__ == "__main__":
    main()
