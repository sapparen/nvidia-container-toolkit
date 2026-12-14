#!/usr/bin/env python3
"""Corrected launcher for the bounded libNVVM 13.5.79 isolation probe."""
from __future__ import annotations

import importlib.util
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
CORE_PATH = HERE / "libnvvm_thread_isolation_probe.py"
spec = importlib.util.spec_from_file_location("libnvvm_thread_isolation_core", CORE_PATH)
core = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = core
assert spec.loader is not None
spec.loader.exec_module(core)

core.EXPECTED_WHEEL_SHA256 = "6344a46b0d656b8a895ccce0e6e8d0d367b323dccaa6d8c3b0018d6d06c7caa9"

NVPTX64_DATALAYOUT = (
    "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-i64:64:64-"
    "i128:128:128-f32:32:32-f64:64:64-v16:16:16-v32:32:32-v64:64:64-"
    "v128:128:128-n16:32:64"
)


def valid_ir(marker: str, dialect: str) -> bytes:
    annotation_ptr = "ptr" if dialect == "opaque" else "void ()*"
    return (
        f'target datalayout = "{NVPTX64_DATALAYOUT}"\n'
        'target triple = "nvptx64-nvidia-cuda"\n\n'
        f'define void @{marker}() {{\nentry:\n  ret void\n}}\n\n'
        f'!nvvm.annotations = !{{!0}}\n'
        f'!nvvmir.version = !{{!1}}\n'
        f'!0 = !{{{annotation_ptr} @{marker}, !"kernel", i32 1}}\n'
        f'!1 = !{{i32 2, i32 0, i32 3, i32 0}}\n'
    ).encode()


def select_dialect(nv):
    attempts = []
    for dialect in ("typed", "opaque"):
        marker = f"BASELINE_DIALECT_{dialect.upper()}"
        rec = core.run_job(nv, core.Job(marker, False), dialect, None, (marker,), ())
        attempts.append(rec | {"dialect": dialect})
        if (
            rec.get("add_rc") == core.NVVM_SUCCESS
            and rec.get("compile_rc") == core.NVVM_SUCCESS
            and rec.get("result_rc") == core.NVVM_SUCCESS
            and rec.get("own_marker_in_result") is True
        ):
            return dialect, attempts
    return "none", attempts


core.valid_ir = valid_ir
core.select_dialect = select_dialect

if __name__ == "__main__":
    raise SystemExit(core.main())
