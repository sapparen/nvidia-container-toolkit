#!/usr/bin/env python3
"""Create exact one-field nvFatbin __nv_relfatbin data_size cases."""
from __future__ import annotations
import argparse, hashlib, json, struct
from pathlib import Path

VALUES = [496, 497, 4096, 65535, 65536, 1048576, 16777216, 268435456]

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def cstr(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data): return "<invalid>"
    end = data.find(b"\0", offset)
    return data[offset:(len(data) if end < 0 else end)].decode("utf-8", "replace")

def locate(data: bytes) -> dict:
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
        raise ValueError("ELF64 little-endian object required")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    if e_shentsize < 64 or e_shnum == 0 or e_shstrndx >= e_shnum:
        raise ValueError("invalid section-table metadata")
    if e_shoff + e_shentsize * e_shnum > len(data):
        raise ValueError("section table outside object")
    sections = []
    for index in range(e_shnum):
        header_offset = e_shoff + index * e_shentsize
        fields = struct.unpack_from("<IIQQQQIIQQ", data, header_offset)
        sections.append({
            "index": index,
            "header_offset": header_offset,
            "sh_name": fields[0],
            "sh_type": fields[1],
            "sh_flags": fields[2],
            "sh_addr": fields[3],
            "sh_offset": fields[4],
            "sh_size": fields[5],
            "sh_link": fields[6],
            "sh_info": fields[7],
            "sh_addralign": fields[8],
            "sh_entsize": fields[9],
        })
    names_header = sections[e_shstrndx]
    start = names_header["sh_offset"]
    end = start + names_header["sh_size"]
    if end > len(data): raise ValueError("section-name table outside object")
    names = data[start:end]
    for section in sections:
        section["name"] = cstr(names, section["sh_name"])
    matches = [section for section in sections if section["name"] == "__nv_relfatbin"]
    if len(matches) != 1: raise ValueError("expected exactly one __nv_relfatbin section")
    section = matches[0]
    section_start = int(section["sh_offset"])
    section_end = section_start + int(section["sh_size"])
    if section_end > len(data) or section["sh_size"] < 16:
        raise ValueError("__nv_relfatbin section outside object or too small")
    magic, version, header_size, data_size = struct.unpack_from("<IHHQ", data, section_start)
    if magic != 0xBA55ED50 or version != 1 or header_size != 16:
        raise ValueError(f"unexpected wrapper header: {(magic, version, header_size)}")
    return {
        "e_shoff": e_shoff,
        "e_shentsize": e_shentsize,
        "e_shnum": e_shnum,
        "e_shstrndx": e_shstrndx,
        "section": section,
        "wrapper_offset": section_start,
        "data_size_offset": section_start + 8,
        "original_data_size": data_size,
    }

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--object", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    base = args.object.read_bytes()
    metadata = locate(base)
    if metadata["original_data_size"] != 496:
        raise SystemExit(f"unexpected canonical data_size={metadata['original_data_size']}")
    args.out.mkdir(parents=True, exist_ok=True)
    manifest = []
    for value in VALUES:
        mutated = bytearray(base)
        offset = metadata["data_size_offset"]
        before = int.from_bytes(mutated[offset:offset + 8], "little")
        mutated[offset:offset + 8] = value.to_bytes(8, "little")
        name = f"data-size-{value:016x}.o"
        payload = bytes(mutated)
        (args.out / name).write_bytes(payload)
        manifest.append({
            "name": name,
            "value": value,
            "hex": f"0x{value:016x}",
            "size": len(payload),
            "sha256": sha256(payload),
            "change": {"field": "__nv_relfatbin.wrapper.data_size", "offset": offset, "width": 8, "before": before, "after": value},
        })
    evidence = {
        "source": str(args.object),
        "source_size": len(base),
        "source_sha256": sha256(base),
        "metadata": metadata,
        "cases": manifest,
    }
    (args.out / "manifest.json").write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"cases": len(manifest), "data_size_offset": metadata["data_size_offset"], "source_sha256": sha256(base)}, sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
