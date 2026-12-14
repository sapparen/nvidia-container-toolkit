#!/usr/bin/env python3
"""Capture the exact credentials and protected-file effects of an Nsight target.

The probe only touches researcher-created files under the supplied work directory.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import pathlib
import platform
import sys
import time
import traceback
from typing import Any

STATUS_KEYS = {
    "Uid",
    "Gid",
    "Groups",
    "CapInh",
    "CapPrm",
    "CapEff",
    "CapBnd",
    "CapAmb",
    "NoNewPrivs",
    "Seccomp",
}


def read_status() -> dict[str, str]:
    selected: dict[str, str] = {}
    with open("/proc/self/status", "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            key, separator, value = line.partition(":")
            if separator and key in STATUS_KEYS:
                selected[key] = value.strip()
    return selected


def stat_record(path: pathlib.Path) -> dict[str, Any]:
    st = path.stat()
    return {
        "path": str(path),
        "mode": oct(st.st_mode & 0o7777),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "size": st.st_size,
    }


def exception_record(exc: BaseException) -> dict[str, Any]:
    return {
        "type": type(exc).__name__,
        "errno": getattr(exc, "errno", None),
        "errno_name": errno.errorcode.get(getattr(exc, "errno", None), None),
        "message": str(exc),
    }


def main() -> int:
    if len(sys.argv) != 4:
        raise SystemExit(f"usage: {sys.argv[0]} CASE RESULTS_DIR PROTECTED_DIR")

    case = sys.argv[1]
    results_dir = pathlib.Path(sys.argv[2]).resolve()
    protected_dir = pathlib.Path(sys.argv[3]).resolve()
    read_path = protected_dir / "secret-read"
    write_path = protected_dir / "secret-write"
    output_path = results_dir / f"{case}.json"

    result: dict[str, Any] = {
        "schema": "nsys-runas-supplementary-groups-km1/probe-v1",
        "case": case,
        "timestamp_ns": time.time_ns(),
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "cwd": os.getcwd(),
        "argv": sys.argv,
        "platform": platform.platform(),
        "credentials": {
            "uid": os.getuid(),
            "euid": os.geteuid(),
            "gid": os.getgid(),
            "egid": os.getegid(),
            "supplementary_groups": sorted(os.getgroups()),
            "proc_status": read_status(),
        },
        "protected_files": {
            "read": stat_record(read_path),
            "write": stat_record(write_path),
        },
    }

    try:
        data = read_path.read_bytes()
        result["read_attempt"] = {
            "ok": True,
            "length": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
    except BaseException as exc:  # preserve exact OS denial or unexpected error
        result["read_attempt"] = {"ok": False, "error": exception_record(exc)}

    marker = f"{case}:{os.getpid()}:{time.time_ns()}\n".encode()
    try:
        with open(write_path, "ab", buffering=0) as handle:
            handle.write(marker)
            os.fsync(handle.fileno())
        result["write_attempt"] = {
            "ok": True,
            "marker_sha256": hashlib.sha256(marker).hexdigest(),
            "post_size": write_path.stat().st_size,
        }
    except BaseException as exc:
        result["write_attempt"] = {"ok": False, "error": exception_record(exc)}

    tmp_path = results_dir / f".{case}.{os.getpid()}.tmp"
    encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
    tmp_path.write_text(encoded, encoding="utf-8")
    os.replace(tmp_path, output_path)
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BaseException as exc:
        print(
            json.dumps(
                {
                    "fatal": True,
                    "exception": exception_record(exc),
                    "traceback": traceback.format_exc(limit=30),
                },
                sort_keys=True,
            ),
            file=sys.stderr,
            flush=True,
        )
        raise
