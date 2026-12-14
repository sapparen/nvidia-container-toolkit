#!/usr/bin/env python3
"""Generate a bounded, deterministic, one-field-at-a-time ELF/archive corpus."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def patch_int(data: bytes, offset: int, width: int, value: int, endian: str) -> tuple[bytes, dict[str, Any]]:
    if offset < 0 or offset + width > len(data):
        raise ValueError(f"patch outside input: offset={offset} width={width} len={len(data)}")
    before = int.from_bytes(data[offset : offset + width], endian)
    maximum = (1 << (width * 8)) - 1
    value &= maximum
    out = bytearray(data)
    out[offset : offset + width] = value.to_bytes(width, endian)
    return bytes(out), {
        "offset": offset,
        "width": width,
        "before": before,
        "after": value,
        "encoding": endian,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--object", required=True, type=Path)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    obj = args.object.read_bytes()
    archive = args.archive.read_bytes()
    manifest: list[dict[str, Any]] = []

    def emit(name: str, data: bytes, source: str, category: str, changes: list[dict[str, Any]]) -> None:
        path = args.out / name
        path.write_bytes(data)
        manifest.append(
            {
                "name": name,
                "source": source,
                "category": category,
                "size": len(data),
                "sha256": sha256(data),
                "changes": changes,
            }
        )

    emit("000-baseline-object.o", obj, args.object.name, "positive-control", [])
    emit("001-baseline-archive.a", archive, args.archive.name, "positive-control", [])

    cut_points = sorted({0, 1, 4, 8, 16, 31, 51, 52, 63, 64, len(obj) // 2, max(0, len(obj) - 1)})
    for index, cut in enumerate(cut_points, start=10):
        emit(
            f"{index:03d}-object-truncate-{cut}.o",
            obj[:cut],
            args.object.name,
            "matched-negative-truncation",
            [{"operation": "truncate", "before_size": len(obj), "after_size": cut}],
        )

    if len(obj) < 16 or obj[:4] != b"\x7fELF":
        raise SystemExit("baseline object is not ELF")
    elf_class = obj[4]
    data_encoding = obj[5]
    if data_encoding == 1:
        endian = "little"
    elif data_encoding == 2:
        endian = "big"
    else:
        raise SystemExit(f"unsupported ELF data encoding {data_encoding}")

    if elf_class == 2:
        fields = {
            "e_phoff": (32, 8),
            "e_shoff": (40, 8),
            "e_ehsize": (52, 2),
            "e_phentsize": (54, 2),
            "e_phnum": (56, 2),
            "e_shentsize": (58, 2),
            "e_shnum": (60, 2),
            "e_shstrndx": (62, 2),
        }
        sh_offset_field = 24
        sh_size_field = 32
    elif elf_class == 1:
        fields = {
            "e_phoff": (28, 4),
            "e_shoff": (32, 4),
            "e_ehsize": (40, 2),
            "e_phentsize": (42, 2),
            "e_phnum": (44, 2),
            "e_shentsize": (46, 2),
            "e_shnum": (48, 2),
            "e_shstrndx": (50, 2),
        }
        sh_offset_field = 16
        sh_size_field = 20
    else:
        raise SystemExit(f"unsupported ELF class {elf_class}")

    case_index = 100
    field_values: dict[str, list[int]] = {
        "e_phoff": [len(obj) - 1, len(obj), len(obj) + 1, (1 << (fields["e_phoff"][1] * 8)) - 1],
        "e_shoff": [len(obj) - 1, len(obj), len(obj) + 1, (1 << (fields["e_shoff"][1] * 8)) - 1],
        "e_ehsize": [0, 1, 0xFFFF],
        "e_phentsize": [0, 1, 0xFFFF],
        "e_phnum": [0xFFFF],
        "e_shentsize": [0, 1, 0xFFFF],
        "e_shnum": [0xFFFF],
        "e_shstrndx": [0xFFFF],
    }
    for field, values in field_values.items():
        offset, width = fields[field]
        for value in values:
            mutated, change = patch_int(obj, offset, width, value, endian)
            change["field"] = field
            emit(
                f"{case_index:03d}-{field}-{value:x}.o",
                mutated,
                args.object.name,
                "elf-header-single-field",
                [change],
            )
            case_index += 1

    shoff_off, shoff_width = fields["e_shoff"]
    shentsize_off, shentsize_width = fields["e_shentsize"]
    shnum_off, shnum_width = fields["e_shnum"]
    shoff = int.from_bytes(obj[shoff_off : shoff_off + shoff_width], endian)
    shentsize = int.from_bytes(obj[shentsize_off : shentsize_off + shentsize_width], endian)
    shnum = int.from_bytes(obj[shnum_off : shnum_off + shnum_width], endian)

    if shentsize and shoff < len(obj):
        for section_index in range(min(shnum, 12)):
            entry = shoff + section_index * shentsize
            width = 8 if elf_class == 2 else 4
            if entry + max(sh_offset_field, sh_size_field) + width > len(obj):
                break
            for local_name, local_offset, values in (
                ("sh_offset", sh_offset_field, [len(obj), len(obj) + 1, (1 << (width * 8)) - 1]),
                ("sh_size", sh_size_field, [len(obj) + 1, (1 << (width * 8)) - 1]),
            ):
                for value in values:
                    mutated, change = patch_int(obj, entry + local_offset, width, value, endian)
                    change.update({"field": local_name, "section_index": section_index})
                    emit(
                        f"{case_index:03d}-section-{section_index}-{local_name}-{value:x}.o",
                        mutated,
                        args.object.name,
                        "section-header-single-field",
                        [change],
                    )
                    case_index += 1

    archive_cuts = sorted({0, 1, 7, 8, 59, 60, 67, 68, len(archive) // 2, max(0, len(archive) - 1)})
    for cut in archive_cuts:
        emit(
            f"{case_index:03d}-archive-truncate-{cut}.a",
            archive[:cut],
            args.archive.name,
            "archive-matched-negative-truncation",
            [{"operation": "truncate", "before_size": len(archive), "after_size": cut}],
        )
        case_index += 1

    if archive.startswith(b"!<arch>\n") and len(archive) >= 68:
        member_size_offset = 8 + 48
        for raw in (b"9999999999", b"1844674407", b"-1        ", b"AAAAAAAAAA"):
            mutated = bytearray(archive)
            before = bytes(mutated[member_size_offset : member_size_offset + 10])
            mutated[member_size_offset : member_size_offset + 10] = raw
            label = raw.decode("ascii", "replace").strip() or "blank"
            emit(
                f"{case_index:03d}-archive-member-size-{label}.a",
                bytes(mutated),
                args.archive.name,
                "archive-header-single-field",
                [{
                    "field": "ar_member_size",
                    "offset": member_size_offset,
                    "width": 10,
                    "before_ascii": before.decode("ascii", "replace"),
                    "after_ascii": raw.decode("ascii", "replace"),
                }],
            )
            case_index += 1

    manifest_path = args.out / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"cases": len(manifest), "manifest": str(manifest_path), "sha256": sha256(manifest_path.read_bytes())}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
