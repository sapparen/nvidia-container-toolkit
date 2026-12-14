#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

EXPECTED_TREE = "f6913565e860631c94879f463d0f3e0a7e7da9e2"
TEXT_SUFFIXES = {".c", ".h", ".cc", ".cpp"}


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()


def line_no(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def extract_braced_function(text: str, name: str) -> tuple[int, str] | None:
    matches = list(re.finditer(r"\b" + re.escape(name) + r"\s*\(", text))
    for match in reversed(matches):
        brace = text.find("{", match.end())
        if brace < 0 or brace - match.end() > 2500:
            continue
        semi = text.find(";", match.end(), brace)
        if semi >= 0:
            continue
        depth = 0
        i = brace
        state = "code"
        while i < len(text):
            c = text[i]
            n = text[i + 1] if i + 1 < len(text) else ""
            if state == "code":
                if c == "/" and n == "*":
                    state = "block"; i += 2; continue
                if c == "/" and n == "/":
                    state = "line"; i += 2; continue
                if c == '"':
                    state = "string"; i += 1; continue
                if c == "'":
                    state = "char"; i += 1; continue
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        start = text.rfind("\n", 0, match.start()) + 1
                        return line_no(text, start), text[start:i + 1]
            elif state == "block":
                if c == "*" and n == "/":
                    state = "code"; i += 2; continue
            elif state == "line":
                if c == "\n": state = "code"
            elif state in {"string", "char"}:
                if c == "\\": i += 2; continue
                if (state == "string" and c == '"') or (state == "char" and c == "'"):
                    state = "code"
            i += 1
    return None


def context(lines: list[str], index: int, radius: int = 8) -> str:
    lo = max(0, index - radius)
    hi = min(len(lines), index + radius + 1)
    return "\n".join(f"{j + 1:6d}: {lines[j]}" for j in range(lo, hi))


def iter_source(root: Path):
    for base in (root / "kernel-open", root / "src" / "nvidia"):
        for path in base.rglob("*"):
            if path.suffix in TEXT_SUFFIXES and path.is_file():
                try:
                    yield path, path.read_text(errors="replace")
                except OSError:
                    pass


def emit_function(root: Path, relative: str, name: str) -> None:
    path = root / relative
    text = path.read_text(errors="replace")
    result = extract_braced_function(text, name)
    print(f"\n===== FUNCTION {name} :: {relative} =====")
    if result is None:
        print("NOT_FOUND")
        return
    start, body = result
    print(f"START_LINE={start} SHA256={hashlib.sha256(body.encode()).hexdigest()}")
    print(body)


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <open-gpu-kernel-modules-checkout>", file=sys.stderr)
        return 2
    root = Path(sys.argv[1]).resolve()
    tree = git(root, "rev-parse", "HEAD^{tree}")
    commit = git(root, "rev-parse", "HEAD")
    describe = git(root, "describe", "--tags", "--always", "--dirty")
    print("R620_IOCTL_TRIAGE_V1")
    print(f"COMMIT={commit}")
    print(f"TREE={tree}")
    print(f"DESCRIBE={describe}")
    print(f"TREE_MATCH={tree == EXPECTED_TREE}")
    if tree != EXPECTED_TREE:
        print("FATAL: unexpected source tree", file=sys.stderr)
        return 3

    emit_function(root, "kernel-open/nvidia/nv.c", "nv_validate_ioctl_data")
    emit_function(root, "kernel-open/nvidia/nv.c", "nvidia_ioctl")
    emit_function(root, "src/nvidia/arch/nvalloc/unix/src/osapi.c", "rm_validate_ioctls")
    emit_function(root, "src/nvidia/arch/nvalloc/unix/src/osapi.c", "rm_ioctl")

    pointer_tokens = (
        "NvP64_VALUE(", "KERNEL_POINTER_FROM_NvP64", "copy_from_user(",
        "copy_to_user(", "os_memcpy_from_user", "os_memcpy_to_user",
        "osCopyIn", "osCopyOut", "portMemCopyFromUser", "portMemCopyToUser",
    )
    sink_tokens = (
        "NV_KMALLOC", "NV_KZALLOC", "portMemAlloc", "os_alloc_mem",
        "copy_from_user", "copy_to_user", "portMemCopy", "os_mem_copy",
        "memcpy", "memmove",
    )
    size_re = re.compile(r"(?i)\b(size|count|length|len|num|offset|bytes|pitch|pages?)\w*\b")
    mult_re = re.compile(r"(?i)(\b\w*(?:size|count|length|len|num|bytes|pages?)\w*\b\s*\*|\*\s*\b\w*(?:size|count|length|len|num|bytes|pages?)\w*\b)")

    pointer_hits: list[tuple[str, int, str]] = []
    arithmetic_hits: list[tuple[str, int, str]] = []
    for path, text in iter_source(root):
        rel = str(path.relative_to(root))
        lines = text.splitlines()
        for i, line in enumerate(lines):
            if any(tok in line for tok in pointer_tokens):
                nearby = "\n".join(lines[max(0, i - 10):min(len(lines), i + 11)])
                if size_re.search(nearby) or any(tok in nearby for tok in sink_tokens):
                    pointer_hits.append((rel, i + 1, context(lines, i, 10)))
            if mult_re.search(line):
                nearby = "\n".join(lines[max(0, i - 7):min(len(lines), i + 8)])
                if any(tok in nearby for tok in sink_tokens):
                    arithmetic_hits.append((rel, i + 1, context(lines, i, 7)))

    def dedup(hits: list[tuple[str, int, str]], distance: int = 12):
        out = []
        last: dict[str, int] = {}
        for item in sorted(hits, key=lambda x: (x[0], x[1])):
            if item[1] - last.get(item[0], -10_000) <= distance:
                continue
            out.append(item)
            last[item[0]] = item[1]
        return out

    pointer_hits = dedup(pointer_hits)
    arithmetic_hits = dedup(arithmetic_hits)

    print(f"\n===== NESTED USER POINTER / COPY CANDIDATES total={len(pointer_hits)} showing=160 =====")
    for rel, line, snippet in pointer_hits[:160]:
        print(f"\n--- {rel}:{line} ---\n{snippet}")

    print(f"\n===== SIZE ARITHMETIC NEAR ALLOCATION/COPY total={len(arithmetic_hits)} showing=160 =====")
    for rel, line, snippet in arithmetic_hits[:160]:
        print(f"\n--- {rel}:{line} ---\n{snippet}")

    # High-signal released ioctl parameter declarations with embedded 64-bit pointers.
    decl_hits = []
    decl_re = re.compile(r"NvP64|NV_DECLARE_ALIGNED\([^\n]*NvP64")
    for path, text in iter_source(root):
        rel = str(path.relative_to(root))
        lines = text.splitlines()
        for i, line in enumerate(lines):
            if decl_re.search(line):
                before = "\n".join(lines[max(0, i - 18):i + 1])
                if re.search(r"(?i)(PARAMS|PARAMETERS|IOCTL|ALLOC|CONTROL|MAP|IMPORT|EXPORT|MEMORY|OBJECT)", before):
                    decl_hits.append((rel, i + 1, context(lines, i, 8)))
    decl_hits = dedup(decl_hits, distance=8)
    print(f"\n===== PARAMETER STRUCT POINTER DECLARATIONS total={len(decl_hits)} showing=220 =====")
    for rel, line, snippet in decl_hits[:220]:
        print(f"\n--- {rel}:{line} ---\n{snippet}")

    print("\nTRIAGE_COMPLETE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
