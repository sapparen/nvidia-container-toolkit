#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from pathlib import Path

EXPECTED_COMMIT = "f6913565e860631c94879f463d0f3e0a7e7da9e2"
EXPECTED_TREE = "41bde4f89e3a91b4c6a177fccd262e871cce4f09"
TEXT_SUFFIXES = {".c", ".h", ".cc", ".cpp"}


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(root), *args], text=True
    ).strip()


def line_no(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def extract_braced_function(text: str, name: str) -> tuple[int, str] | None:
    """Extract the last non-prototype definition of name from a C source file."""
    matches = list(re.finditer(r"\b" + re.escape(name) + r"\s*\(", text))
    for match in reversed(matches):
        brace = text.find("{", match.end())
        if brace < 0 or brace - match.end() > 2500:
            continue
        if text.find(";", match.end(), brace) >= 0:
            continue

        depth = 0
        state = "code"
        i = brace
        while i < len(text):
            c = text[i]
            n = text[i + 1] if i + 1 < len(text) else ""
            if state == "code":
                if c == "/" and n == "*":
                    state = "block"
                    i += 2
                    continue
                if c == "/" and n == "/":
                    state = "line"
                    i += 2
                    continue
                if c == '"':
                    state = "string"
                    i += 1
                    continue
                if c == "'":
                    state = "char"
                    i += 1
                    continue
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        start = text.rfind("\n", 0, match.start()) + 1
                        return line_no(text, start), text[start : i + 1]
            elif state == "block":
                if c == "*" and n == "/":
                    state = "code"
                    i += 2
                    continue
            elif state == "line":
                if c == "\n":
                    state = "code"
            else:  # string or character literal
                if c == "\\":
                    i += 2
                    continue
                if (state == "string" and c == '"') or (
                    state == "char" and c == "'"
                ):
                    state = "code"
            i += 1
    return None


def context(lines: list[str], index: int, radius: int) -> str:
    lo = max(0, index - radius)
    hi = min(len(lines), index + radius + 1)
    return "\n".join(f"{j + 1:6d}: {lines[j]}" for j in range(lo, hi))


def iter_source(root: Path):
    for base in (root / "kernel-open", root / "src" / "nvidia"):
        for path in base.rglob("*"):
            if path.is_file() and path.suffix in TEXT_SUFFIXES:
                try:
                    yield path, path.read_text(errors="replace")
                except OSError:
                    continue


def emit_function(root: Path, relative: str, name: str) -> None:
    path = root / relative
    text = path.read_text(errors="replace")
    result = extract_braced_function(text, name)
    print(f"\n===== FUNCTION {name} :: {relative} =====")
    if result is None:
        print("NOT_FOUND")
        return
    start, body = result
    digest = hashlib.sha256(body.encode()).hexdigest()
    print(f"START_LINE={start} SHA256={digest}")
    print(body)


def deduplicate(
    hits: list[tuple[str, int, str]], distance: int
) -> list[tuple[str, int, str]]:
    output: list[tuple[str, int, str]] = []
    last: dict[str, int] = {}
    for item in sorted(hits, key=lambda value: (value[0], value[1])):
        if item[1] - last.get(item[0], -10000) <= distance:
            continue
        output.append(item)
        last[item[0]] = item[1]
    return output


def print_hits(
    title: str, hits: list[tuple[str, int, str]], limit: int
) -> None:
    print(f"\n===== {title} total={len(hits)} showing={min(limit, len(hits))} =====")
    for relative, line, snippet in hits[:limit]:
        print(f"\n--- {relative}:{line} ---\n{snippet}")


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <open-gpu-kernel-modules-checkout>", file=sys.stderr)
        return 2

    root = Path(sys.argv[1]).resolve()
    commit = git(root, "rev-parse", "HEAD")
    tree = git(root, "rev-parse", "HEAD^{tree}")
    describe = git(root, "describe", "--tags", "--always", "--dirty")
    commit_match = commit == EXPECTED_COMMIT
    tree_match = tree == EXPECTED_TREE

    print("R620_IOCTL_TRIAGE_V2")
    print(f"COMMIT={commit}")
    print(f"TREE={tree}")
    print(f"DESCRIBE={describe}")
    print(f"COMMIT_MATCH={commit_match}")
    print(f"TREE_MATCH={tree_match}")
    if not commit_match or not tree_match:
        print("FATAL: unexpected source identity", file=sys.stderr)
        return 3

    emit_function(root, "kernel-open/nvidia/nv.c", "nv_validate_ioctl_data")
    emit_function(root, "kernel-open/nvidia/nv.c", "nvidia_ioctl")
    emit_function(
        root,
        "src/nvidia/arch/nvalloc/unix/src/osapi.c",
        "rm_validate_ioctls",
    )
    emit_function(root, "src/nvidia/arch/nvalloc/unix/src/osapi.c", "rm_ioctl")

    pointer_tokens = (
        "NvP64_VALUE(",
        "KERNEL_POINTER_FROM_NvP64",
        "copy_from_user(",
        "copy_to_user(",
        "os_memcpy_from_user",
        "os_memcpy_to_user",
        "osCopyIn",
        "osCopyOut",
        "portMemCopyFromUser",
        "portMemCopyToUser",
    )
    sink_tokens = (
        "NV_KMALLOC",
        "NV_KZALLOC",
        "portMemAlloc",
        "os_alloc_mem",
        "copy_from_user",
        "copy_to_user",
        "portMemCopy",
        "os_mem_copy",
        "memcpy",
        "memmove",
    )
    size_re = re.compile(
        r"(?i)\b(size|count|length|len|num|offset|bytes|pitch|pages?)\w*\b"
    )
    multiplication_re = re.compile(
        r"(?i)(\b\w*(?:size|count|length|len|num|bytes|pages?)\w*\b\s*\*"
        r"|\*\s*\b\w*(?:size|count|length|len|num|bytes|pages?)\w*\b)"
    )
    declaration_re = re.compile(r"NvP64|NV_DECLARE_ALIGNED\([^\n]*NvP64")

    pointer_hits: list[tuple[str, int, str]] = []
    arithmetic_hits: list[tuple[str, int, str]] = []
    declaration_hits: list[tuple[str, int, str]] = []

    for path, text in iter_source(root):
        relative = str(path.relative_to(root))
        lines = text.splitlines()
        for index, line in enumerate(lines):
            nearby = "\n".join(
                lines[max(0, index - 10) : min(len(lines), index + 11)]
            )
            if any(token in line for token in pointer_tokens):
                if size_re.search(nearby) or any(
                    token in nearby for token in sink_tokens
                ):
                    pointer_hits.append(
                        (relative, index + 1, context(lines, index, 10))
                    )
            if multiplication_re.search(line) and any(
                token in nearby for token in sink_tokens
            ):
                arithmetic_hits.append(
                    (relative, index + 1, context(lines, index, 7))
                )
            if declaration_re.search(line):
                prior = "\n".join(lines[max(0, index - 18) : index + 1])
                if re.search(
                    r"(?i)(PARAMS|PARAMETERS|IOCTL|ALLOC|CONTROL|MAP|IMPORT|EXPORT|MEMORY|OBJECT)",
                    prior,
                ):
                    declaration_hits.append(
                        (relative, index + 1, context(lines, index, 8))
                    )

    pointer_hits = deduplicate(pointer_hits, 12)
    arithmetic_hits = deduplicate(arithmetic_hits, 12)
    declaration_hits = deduplicate(declaration_hits, 8)

    print_hits("NESTED USER POINTER / COPY CANDIDATES", pointer_hits, 160)
    print_hits("SIZE ARITHMETIC NEAR ALLOCATION/COPY", arithmetic_hits, 160)
    print_hits("PARAMETER STRUCT POINTER DECLARATIONS", declaration_hits, 220)

    print("\nTRIAGE_COMPLETE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
