#!/usr/bin/env python3
"""Run the cross-program isolation harness with valid NVVM IR 2.0 modules."""

from __future__ import annotations

import cross_program_state_test as harness


NVVM_64_DATA_LAYOUT = (
    "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-"
    "i64:64:64-i128:128:128-f32:32:32-f64:64:64-v16:16:16-"
    "v32:32:32-v64:64:64-v128:128:128-n16:32:64"
)


def module_text(kernel: str, opaque_pointer: bool) -> bytes:
    annotation_value = f"ptr @{kernel}" if opaque_pointer else f"void ()* @{kernel}"
    text = f'''target datalayout = "{NVVM_64_DATA_LAYOUT}"
target triple = "nvptx64-nvidia-cuda"

define void @{kernel}() {{
entry:
  ret void
}}

!nvvm.annotations = !{{!0}}
!nvvmir.version = !{{!1}}
!0 = !{{{annotation_value}, !"kernel", i32 1}}
!1 = !{{i32 2, i32 0, i32 3, i32 2}}
'''
    return text.encode("utf-8")


harness.module_text = module_text

if __name__ == "__main__":
    raise SystemExit(harness.main())
