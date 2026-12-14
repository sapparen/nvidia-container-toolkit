"""Minimal ctypes binding and valid synthetic NVVM IR for the KM1 concurrency probe."""
from __future__ import annotations

import ctypes
import hashlib
import os
import re
import subprocess
from dataclasses import dataclass
from typing import Any, Iterable

NVVM_SUCCESS = 0
RESULT_NAMES = {
    0: "NVVM_SUCCESS", 1: "NVVM_ERROR_OUT_OF_MEMORY",
    2: "NVVM_ERROR_PROGRAM_CREATION_FAILURE", 3: "NVVM_ERROR_IR_VERSION_MISMATCH",
    4: "NVVM_ERROR_INVALID_INPUT", 5: "NVVM_ERROR_INVALID_PROGRAM",
    6: "NVVM_ERROR_INVALID_IR", 7: "NVVM_ERROR_INVALID_OPTION",
    8: "NVVM_ERROR_NO_MODULE_IN_PROGRAM", 9: "NVVM_ERROR_COMPILATION",
}
EXPECTED_PACKAGE_VERSION = "13.5.79"
EXPECTED_LIBRARY_SHA256 = "2ed123395ddb65aa20403f84dce922d5a0951bbe40d5b57fd42a9cb842665bde"
EXPECTED_BUILD_ID = "e2cc09f0519aeb9e6a41767b1a98c4fe1161810f"
KERNEL = "kernel_SAME_HANDLE_KM1"
OPTIONS = ("-arch=compute_75", "-opt=0")
DATA_LAYOUT = (
    "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-"
    "i64:64:64-i128:128:128-f32:32:32-f64:64:64-v16:16:16-"
    "v32:32:32-v64:64:64-v128:128:128-n16:32:64"
)
VALID_MODULE = f'''target datalayout = "{DATA_LAYOUT}"
target triple = "nvptx64-nvidia-cuda"

define void @{KERNEL}() {{
entry:
  ret void
}}

!nvvm.annotations = !{{!0}}
!nvvmir.version = !{{!1}}
!0 = !{{void ()* @{KERNEL}, !"kernel", i32 1}}
!1 = !{{i32 2, i32 0, i32 3, i32 2}}
'''.encode()


def rc_name(rc: int | None) -> str:
    return "NONE" if rc is None else RESULT_NAMES.get(rc, f"UNKNOWN_{rc}")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def safe_text(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def normalize_ptx(data: bytes) -> str:
    lines: list[str] = []
    for raw in safe_text(data).replace("\r\n", "\n").split("\n"):
        line = raw.split("//", 1)[0].strip()
        if line and not line.startswith(".file"):
            lines.append(re.sub(r"\s+", " ", line))
    return "\n".join(lines)


def extract_target(data: bytes) -> str | None:
    for line in safe_text(data).splitlines():
        match = re.match(r"\s*\.target\s+([^\s,]+)", line)
        if match:
            return match.group(1)
    return None


def read_build_id(path: str) -> str | None:
    try:
        proc = subprocess.run(
            ["readelf", "-n", path], check=True, capture_output=True, text=True, timeout=30
        )
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(r"Build ID:\s*([0-9a-fA-F]+)", proc.stdout)
    return match.group(1).lower() if match else None


def option_array(options: Iterable[str]) -> tuple[Any, list[bytes]]:
    storage = [item.encode() for item in options]
    if not storage:
        return None, storage
    return (ctypes.c_char_p * len(storage))(*storage), storage


class NVVM:
    def __init__(self, library_path: str) -> None:
        mode = getattr(os, "RTLD_LOCAL", 0) | getattr(os, "RTLD_NOW", 0)
        self.lib = ctypes.CDLL(library_path, mode=mode)
        program = ctypes.c_void_p
        self.lib.nvvmCreateProgram.argtypes = [ctypes.POINTER(program)]
        self.lib.nvvmCreateProgram.restype = ctypes.c_int
        self.lib.nvvmDestroyProgram.argtypes = [ctypes.POINTER(program)]
        self.lib.nvvmDestroyProgram.restype = ctypes.c_int
        self.lib.nvvmAddModuleToProgram.argtypes = [program, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p]
        self.lib.nvvmAddModuleToProgram.restype = ctypes.c_int
        self.lib.nvvmVerifyProgram.argtypes = [program, ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]
        self.lib.nvvmVerifyProgram.restype = ctypes.c_int
        self.lib.nvvmCompileProgram.argtypes = [program, ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]
        self.lib.nvvmCompileProgram.restype = ctypes.c_int
        self.lib.nvvmGetCompiledResultSize.argtypes = [program, ctypes.POINTER(ctypes.c_size_t)]
        self.lib.nvvmGetCompiledResultSize.restype = ctypes.c_int
        self.lib.nvvmGetCompiledResult.argtypes = [program, ctypes.c_void_p]
        self.lib.nvvmGetCompiledResult.restype = ctypes.c_int
        self.lib.nvvmGetProgramLogSize.argtypes = [program, ctypes.POINTER(ctypes.c_size_t)]
        self.lib.nvvmGetProgramLogSize.restype = ctypes.c_int
        self.lib.nvvmGetProgramLog.argtypes = [program, ctypes.c_void_p]
        self.lib.nvvmGetProgramLog.restype = ctypes.c_int

    def create_program(self) -> "Program":
        handle = ctypes.c_void_p()
        rc = int(self.lib.nvvmCreateProgram(ctypes.byref(handle)))
        if rc != NVVM_SUCCESS:
            raise RuntimeError(f"nvvmCreateProgram: {rc_name(rc)}")
        module = ctypes.create_string_buffer(VALID_MODULE)
        rc = int(self.lib.nvvmAddModuleToProgram(
            handle, ctypes.cast(module, ctypes.c_void_p), len(VALID_MODULE), b"same_program_km1.ll"
        ))
        if rc != NVVM_SUCCESS:
            self.lib.nvvmDestroyProgram(ctypes.byref(handle))
            raise RuntimeError(f"nvvmAddModuleToProgram: {rc_name(rc)}")
        return Program(self, handle, module)

    def compile(self, program: "Program") -> int:
        array, storage = option_array(OPTIONS)
        _ = storage
        return int(self.lib.nvvmCompileProgram(program.handle, len(OPTIONS), array))

    def verify(self, program: "Program") -> int:
        return int(self.lib.nvvmVerifyProgram(program.handle, 0, None))

    def get_log(self, program: "Program") -> tuple[int, bytes]:
        size = ctypes.c_size_t()
        rc = int(self.lib.nvvmGetProgramLogSize(program.handle, ctypes.byref(size)))
        if rc != NVVM_SUCCESS or not size.value:
            return rc, b""
        buf = ctypes.create_string_buffer(size.value)
        rc = int(self.lib.nvvmGetProgramLog(program.handle, ctypes.cast(buf, ctypes.c_void_p)))
        return rc, bytes(buf.raw[:size.value]).rstrip(b"\x00")

    def get_result(self, program: "Program") -> tuple[int, int | None, bytes]:
        size = ctypes.c_size_t()
        size_rc = int(self.lib.nvvmGetCompiledResultSize(program.handle, ctypes.byref(size)))
        if size_rc != NVVM_SUCCESS or not size.value:
            return size_rc, None, b""
        buf = ctypes.create_string_buffer(size.value)
        get_rc = int(self.lib.nvvmGetCompiledResult(program.handle, ctypes.cast(buf, ctypes.c_void_p)))
        return size_rc, get_rc, bytes(buf.raw[:size.value]).rstrip(b"\x00")


@dataclass
class Program:
    api: NVVM
    handle: ctypes.c_void_p
    module_buffer: Any
    destroyed: bool = False

    def destroy(self) -> int:
        if self.destroyed:
            return NVVM_SUCCESS
        self.destroyed = True
        return int(self.api.lib.nvvmDestroyProgram(ctypes.byref(self.handle)))


def program_state(api: NVVM, program: Program, expect_result: bool) -> dict[str, Any]:
    log_rc, log = api.get_log(program)
    size_rc, result_rc, result = api.get_result(program)
    normalized = normalize_ptx(result).encode()
    target = extract_target(result)
    result_valid = True
    if expect_result:
        result_valid = (
            size_rc == NVVM_SUCCESS and result_rc == NVVM_SUCCESS and bool(result)
            and KERNEL in safe_text(result) and target == "sm_75"
        )
    return {
        "log_rc": log_rc, "log_rc_name": rc_name(log_rc),
        "log_sha256": sha256_bytes(log), "log_length": len(log),
        "log_excerpt": safe_text(log[:1200]),
        "result_size_rc": size_rc, "result_size_rc_name": rc_name(size_rc),
        "result_rc": result_rc, "result_rc_name": rc_name(result_rc),
        "result_length": len(result), "result_sha256": sha256_bytes(result),
        "semantic_sha256": sha256_bytes(normalized), "target": target,
        "kernel_present": KERNEL in safe_text(result), "expect_result": expect_result,
        "result_valid": result_valid,
    }
