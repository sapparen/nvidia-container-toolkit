#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

EXPECTED_BASE_COMMIT = "f6913565e860631c94879f463d0f3e0a7e7da9e2"

SCOPED_PATHS = (
    "kernel-open/nvidia",
    "kernel-open/nvidia-uvm",
    "src/nvidia/arch/nvalloc/unix",
    "src/nvidia/src/kernel/rmapi",
    "src/nvidia/src/kernel/gpu",
    "src/nvidia/src/kernel/mem_mgr",
    "src/nvidia/src/kernel/platform",
    "src/nvidia/src/kernel/compute",
    "src/common/sdk/nvidia/inc/ctrl",
)

# Added checks and changed data-flow around these tokens are useful discovery clues.
CHECK_PATTERNS = {
    "bounds": re.compile(
        r"(?i)(overflow|underflow|out[_ -]?of[_ -]?range|bounds?|range check|"
        r"safe[_a-z]*(?:add|sub|mul|mult)|(?:add|mul|mult).*overflow|"
        r"NV_ERR_INVALID_(?:ARGUMENT|LIMIT|INDEX)|NV_ERR_OUT_OF_RANGE|"
        r"NV_CHECK(?:_OR_RETURN|_OR_GOTO)?|NV_ASSERT_OR_RETURN)"
    ),
    "usercopy": re.compile(
        r"(?i)(copy_(?:from|to)_user|os_memcpy_(?:from|to)_user|"
        r"portMemCopy(?:From|To)User|NvP64_VALUE|KERNEL_POINTER_FROM_NvP64|"
        r"access_ok|user pointer|user-space|userspace)"
    ),
    "size_math": re.compile(
        r"(?i)(paramsSize|bufferSize|dataSize|byteCount|numEntries|numPages|"
        r"elementCount|entryCount|offset|length|\blen\b|\bcount\b|\bsize\b|"
        r"sizeof\s*\([^)]*\)\s*[*+]|[*+]\s*sizeof)"
    ),
    "lifetime": re.compile(
        r"(?i)(use.after.free|double.free|refcount|reference count|retain|release|"
        r"destroy|teardown|unmap|unregister|race|lock|atomic|lifetime|stale)"
    ),
    "privilege": re.compile(
        r"(?i)(privilege|privileged|superuser|root|access right|permission|"
        r"security token|RS_PRIV_LEVEL|osCheckAccess|accessCallback|owner)"
    ),
    "memory_sink": re.compile(
        r"(?i)(memcpy|memmove|portMemCopy|os_mem_copy|NV_KMALLOC|NV_KZALLOC|"
        r"portMemAlloc|os_alloc_mem|alloc|map|write|read)"
    ),
}

NOISE_PATH = re.compile(
    r"(?i)(/generated/|_nvoc\.[ch]$|/documentation/|/doc/|README|CHANGELOG)"
)


@dataclass
class Hunk:
    path: str
    header: str
    lines: list[str]

    @property
    def text(self) -> str:
        return "\n".join(self.lines)

    @property
    def added(self) -> str:
        return "\n".join(
            line[1:] for line in self.lines if line.startswith("+") and not line.startswith("+++")
        )

    @property
    def removed(self) -> str:
        return "\n".join(
            line[1:] for line in self.lines if line.startswith("-") and not line.startswith("---")
        )


def run(repo: Path, *args: str, check: bool = True) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if check and proc.returncode != 0:
        print(proc.stderr, file=sys.stderr)
        raise subprocess.CalledProcessError(proc.returncode, proc.args)
    return proc.stdout


def parse_hunks(diff: str) -> list[Hunk]:
    hunks: list[Hunk] = []
    path = ""
    current: Hunk | None = None
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            current = None
            match = re.match(r"diff --git a/(.*?) b/(.*)", line)
            path = match.group(2) if match else ""
        elif line.startswith("@@"):
            current = Hunk(path=path, header=line, lines=[])
            hunks.append(current)
        elif current is not None:
            current.lines.append(line)
    return hunks


def score_hunk(hunk: Hunk) -> tuple[int, list[str]]:
    added = hunk.added
    removed = hunk.removed
    combined = hunk.text
    labels: list[str] = []
    score = 0

    for label, pattern in CHECK_PATTERNS.items():
        if pattern.search(added):
            labels.append(label)
            score += {
                "bounds": 5,
                "usercopy": 4,
                "size_math": 3,
                "lifetime": 4,
                "privilege": 5,
                "memory_sink": 2,
            }[label]
        elif pattern.search(combined):
            score += 1

    # Strong signal: a new guard in a hunk that also contains an old copy/allocation/index path.
    if CHECK_PATTERNS["bounds"].search(added) and (
        CHECK_PATTERNS["usercopy"].search(combined)
        or CHECK_PATTERNS["memory_sink"].search(combined)
        or CHECK_PATTERNS["size_math"].search(combined)
    ):
        score += 7
        labels.append("new_guard_near_dataflow")

    # Strong signal: size or pointer behavior changed rather than merely being mentioned.
    if (
        CHECK_PATTERNS["size_math"].search(added)
        and CHECK_PATTERNS["size_math"].search(removed)
    ):
        score += 4
        labels.append("size_semantics_changed")
    if (
        CHECK_PATTERNS["usercopy"].search(added)
        and CHECK_PATTERNS["usercopy"].search(removed)
    ):
        score += 4
        labels.append("pointer_copy_changed")

    if NOISE_PATH.search(hunk.path):
        score -= 4
    if not added.strip():
        score = 0

    return score, sorted(set(labels))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("repo", type=Path)
    parser.add_argument("base")
    parser.add_argument("head")
    parser.add_argument("--limit", type=int, default=240)
    args = parser.parse_args()

    repo = args.repo.resolve()
    base_commit = run(repo, "rev-list", "-n", "1", args.base).strip()
    head_commit = run(repo, "rev-list", "-n", "1", args.head).strip()
    base_tree = run(repo, "rev-parse", f"{args.base}^{{tree}}").strip()
    head_tree = run(repo, "rev-parse", f"{args.head}^{{tree}}").strip()

    print("R620_R621_SECURITY_DELTA_V1")
    print(f"BASE_REF={args.base}")
    print(f"BASE_COMMIT={base_commit}")
    print(f"BASE_TREE={base_tree}")
    print(f"BASE_COMMIT_MATCH={base_commit == EXPECTED_BASE_COMMIT}")
    print(f"HEAD_REF={args.head}")
    print(f"HEAD_COMMIT={head_commit}")
    print(f"HEAD_TREE={head_tree}")
    if base_commit != EXPECTED_BASE_COMMIT:
        print("FATAL: unexpected GA base identity", file=sys.stderr)
        return 3

    paths = ["--", *SCOPED_PATHS]
    name_status = run(repo, "diff", "--name-status", args.base, args.head, *paths)
    stat = run(repo, "diff", "--stat", args.base, args.head, *paths)
    diff = run(
        repo,
        "diff",
        "--find-renames=60%",
        "--find-copies=60%",
        "--unified=25",
        "--no-ext-diff",
        args.base,
        args.head,
        *paths,
    )

    print(f"NAME_STATUS_SHA256={hashlib.sha256(name_status.encode()).hexdigest()}")
    print(f"STAT_SHA256={hashlib.sha256(stat.encode()).hexdigest()}")
    print(f"DIFF_SHA256={hashlib.sha256(diff.encode()).hexdigest()}")
    print("\n===== CHANGED FILES =====")
    print(name_status.rstrip())
    print("\n===== DIFF STAT =====")
    print(stat.rstrip())

    ranked: list[tuple[int, list[str], Hunk]] = []
    for hunk in parse_hunks(diff):
        score, labels = score_hunk(hunk)
        if score >= 7:
            ranked.append((score, labels, hunk))
    ranked.sort(key=lambda item: (-item[0], item[2].path, item[2].header))

    print(f"\n===== SECURITY-RELEVANT HUNKS total={len(ranked)} showing={min(len(ranked), args.limit)} =====")
    for index, (score, labels, hunk) in enumerate(ranked[: args.limit], 1):
        print(
            f"\n--- CANDIDATE {index} score={score} labels={','.join(labels)} "
            f"path={hunk.path} hunk={hunk.header} ---"
        )
        print(hunk.text)

    # A compact inventory of newly introduced guard/error lines, useful even when a hunk
    # scores below the main threshold.
    guard_lines: list[tuple[str, str, str]] = []
    for hunk in parse_hunks(diff):
        for line in hunk.lines:
            if not line.startswith("+") or line.startswith("+++"):
                continue
            code = line[1:]
            if CHECK_PATTERNS["bounds"].search(code) or CHECK_PATTERNS["privilege"].search(code):
                guard_lines.append((hunk.path, hunk.header, code))

    print(f"\n===== ADDED GUARD/PRIVILEGE LINES total={len(guard_lines)} showing={min(len(guard_lines), 500)} =====")
    for path, header, code in guard_lines[:500]:
        print(f"{path}\t{header}\t{code}")

    print("\nDELTA_TRIAGE_COMPLETE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
