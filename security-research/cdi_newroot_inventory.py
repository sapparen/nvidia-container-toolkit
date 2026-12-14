#!/usr/bin/env python3
"""Deterministic source inventory for NVIDIA Container Toolkit v1.20.2.

This script is intentionally non-exploitative. It inventories production code paths
that may cross a host/container trust boundary so that each candidate can later be
validated with exact-source positive, negative, and causal controls.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "_research"

SCAN_ROOTS = (
    "cmd/nvidia-cdi-hook",
    "cmd/nvidia-ctk",
    "internal/discover",
    "internal/edits",
    "internal/ldconfig",
    "pkg/nvcdi",
    "pkg/lookup",
    "pkg/config",
)

SKIP_PARTS = {
    "vendor",
    "mocks",
    "mock",
    "gen",
    "generated",
    "testdata",
}

ABSOLUTE_LITERAL = re.compile(r'"(/(?:[^"\\]|\\.)*)"')
RISKY_API = re.compile(
    r"(?:"
    r"New(?:File|Directory|Symlink)[A-Za-z0-9_]*Locator|"
    r"HostPath|ContainerPath|Mounts\s*\(|Hooks\s*\(|"
    r"ContainerEdits|CreateContainer|StartContainer|Prestart|"
    r"os\.(?:Stat|Lstat|Open|OpenFile|Readlink|Rename|Remove|RemoveAll|WriteFile)|"
    r"filepath\.(?:Glob|EvalSymlinks|Clean|Join|Abs)|"
    r"OpenatInRoot|OpenInRoot|EvalSymlinksInRoot|"
    r"exec\.Command(?:Context)?|syscall\.(?:Mount|Chroot|PivotRoot)"
    r")"
)
SINK = re.compile(
    r"(?:specs\.(?:Mount|Hook)|Mount\s*\{|Hook\s*\{|"
    r"ContainerEdits|HostPath|ContainerPath|Args\s*:|Env\s*:|"
    r"CreateContainer|StartContainer|Prestart)"
)


@dataclass(frozen=True)
class Finding:
    rank: str
    category: str
    path: str
    line: int
    literal: str
    symbol: str
    context: str


def iter_go_files() -> Iterable[Path]:
    for relative in SCAN_ROOTS:
        base = ROOT / relative
        if not base.exists():
            continue
        for path in sorted(base.rglob("*.go")):
            rel = path.relative_to(ROOT)
            if path.name.endswith("_test.go"):
                continue
            if any(part.lower() in SKIP_PARTS for part in rel.parts):
                continue
            yield path


def rank_path(value: str) -> str:
    high = ("/tmp", "/var/tmp", "/dev/shm", "/run/user")
    medium = ("/run", "/var/run", "/dev", "/proc", "/sys")
    if value == "/" or value.startswith("/../"):
        return "HIGH"
    if any(value == prefix or value.startswith(prefix + "/") for prefix in high):
        return "HIGH"
    if any(value == prefix or value.startswith(prefix + "/") for prefix in medium):
        return "MEDIUM"
    return "LOW"


def compact_context(lines: list[str], index: int, radius: int = 2) -> str:
    start = max(0, index - radius)
    end = min(len(lines), index + radius + 1)
    return " ".join(part.strip() for part in lines[start:end] if part.strip())[:1000]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    findings: list[Finding] = []
    risky_lines: list[str] = []
    sink_lines: list[str] = []
    scanned: list[str] = []

    for path in iter_go_files():
        rel = path.relative_to(ROOT).as_posix()
        scanned.append(rel)
        text = path.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        for index, line in enumerate(lines):
            line_number = index + 1
            api_match = RISKY_API.search(line)
            sink_match = SINK.search(line)
            if api_match:
                risky_lines.append(f"{rel}:{line_number}:{line.strip()}")
            if sink_match:
                sink_lines.append(f"{rel}:{line_number}:{line.strip()}")

            literals = [match.group(1) for match in ABSOLUTE_LITERAL.finditer(line)]
            for literal in literals:
                # Ignore documentation URLs and format fragments that are not paths.
                if literal.startswith("//") or literal.startswith("/\""):
                    continue
                category = "absolute-path"
                symbol = ""
                if api_match:
                    category = "path-near-risky-api"
                    symbol = api_match.group(0)
                elif sink_match:
                    category = "path-near-cdi-sink"
                    symbol = sink_match.group(0)
                findings.append(
                    Finding(
                        rank=rank_path(literal),
                        category=category,
                        path=rel,
                        line=line_number,
                        literal=literal,
                        symbol=symbol,
                        context=compact_context(lines, index),
                    )
                )

    findings.sort(
        key=lambda item: (
            {"HIGH": 0, "MEDIUM": 1, "LOW": 2}[item.rank],
            item.path,
            item.line,
            item.literal,
        )
    )
    risky_lines = sorted(set(risky_lines))
    sink_lines = sorted(set(sink_lines))

    inventory = OUT / "cdi_path_inventory.tsv"
    with inventory.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=list(asdict(findings[0]).keys()) if findings else list(Finding.__annotations__),
            delimiter="\t",
        )
        writer.writeheader()
        for finding in findings:
            writer.writerow(asdict(finding))

    risky = OUT / "risky_api_inventory.txt"
    risky.write_text("\n".join(risky_lines) + "\n", encoding="utf-8")
    sinks = OUT / "mount_hook_inventory.txt"
    sinks.write_text("\n".join(sink_lines) + "\n", encoding="utf-8")

    counts: dict[str, int] = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for finding in findings:
        counts[finding.rank] += 1

    summary = {
        "script": Path(__file__).relative_to(ROOT).as_posix(),
        "scan_roots": list(SCAN_ROOTS),
        "scanned_file_count": len(scanned),
        "absolute_path_observation_count": len(findings),
        "rank_counts": counts,
        "risky_api_line_count": len(risky_lines),
        "mount_hook_line_count": len(sink_lines),
        "top_candidates": [asdict(item) for item in findings[:50]],
        "scanned_files": scanned,
    }
    summary_path = OUT / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    manifest = OUT / "MANIFEST.sha256"
    outputs = (inventory, risky, sinks, summary_path)
    manifest.write_text(
        "".join(f"{sha256(path)}  {path.relative_to(ROOT).as_posix()}\n" for path in outputs),
        encoding="utf-8",
    )

    print(json.dumps({
        "status": "PASS",
        "scanned_file_count": len(scanned),
        "rank_counts": counts,
        "risky_api_line_count": len(risky_lines),
        "mount_hook_line_count": len(sink_lines),
        "manifest_sha256": sha256(manifest),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
