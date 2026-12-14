#!/usr/bin/env python3
"""Run the cross-program isolation harness with explicit NVVM IR 2.0 metadata."""

from __future__ import annotations

import cross_program_state_test as harness


def module_text(kernel: str, opaque_pointer: bool) -> bytes:
    annotation_value = f"ptr @{kernel}" if opaque_pointer else f"void ()* @{kernel}"
    text = f'''target triple = "nvptx64-nvidia-cuda"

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
