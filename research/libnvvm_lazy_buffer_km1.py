#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import mmap
import os
import pathlib
import subprocess
import sys
import time
from dataclasses import dataclass

NVVM_SUCCESS = 0
PAGE = mmap.PAGESIZE
PROT_NONE = 0
LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
LIBC.mprotect.restype = ctypes.c_int

PRIMARY_IR = b'''target triple = "nvptx64-nvidia-cuda"\n\ndeclare double @__nv_sin(double)\n\ndefine void @entry(double* %out) {\nentry:\n  %v = call double @__nv_sin(double 5.000000e-01)\n  store double %v, double* %out, align 8\n  ret void\n}\n\n!nvvm.annotations = !{!0}\n!nvvmir.version = !{!1}\n!0 = !{void (double*)* @entry, !"kernel", i32 1}\n!1 = !{i32 2, i32 0, i32 3, i32 2}\n'''


class Nvvm:
    def __init__(self, path: str):
        self.lib = ctypes.CDLL(path)
        self._bind()

    def _bind(self) -> None:
        L = self.lib
        L.nvvmVersion.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int)]
        L.nvvmVersion.restype = ctypes.c_int
        L.nvvmCreateProgram.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        L.nvvmCreateProgram.restype = ctypes.c_int
        L.nvvmDestroyProgram.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        L.nvvmDestroyProgram.restype = ctypes.c_int
        for name in ("nvvmAddModuleToProgram", "nvvmLazyAddModuleToProgram"):
            fn = getattr(L, name)
            fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p]
            fn.restype = ctypes.c_int
        L.nvvmCompileProgram.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]
        L.nvvmCompileProgram.restype = ctypes.c_int
        L.nvvmGetProgramLogSize.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t)]
        L.nvvmGetProgramLogSize.restype = ctypes.c_int
        L.nvvmGetProgramLog.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        L.nvvmGetProgramLog.restype = ctypes.c_int
        L.nvvmGetCompiledResultSize.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t)]
        L.nvvmGetCompiledResultSize.restype = ctypes.c_int
        L.nvvmGetCompiledResult.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        L.nvvmGetCompiledResult.restype = ctypes.c_int

    def version(self) -> tuple[int, int, int]:
        major = ctypes.c_int()
        minor = ctypes.c_int()
        rc = int(self.lib.nvvmVersion(ctypes.byref(major), ctypes.byref(minor)))
        return rc, major.value, minor.value

    def create(self) -> ctypes.c_void_p:
        p = ctypes.c_void_p()
        rc = int(self.lib.nvvmCreateProgram(ctypes.byref(p)))
        if rc != NVVM_SUCCESS:
            raise RuntimeError(f"nvvmCreateProgram={rc}")
        return p

    def destroy(self, p: ctypes.c_void_p) -> int:
        return int(self.lib.nvvmDestroyProgram(ctypes.byref(p)))

    def log(self, p: ctypes.c_void_p) -> str:
        size = ctypes.c_size_t()
        rc = int(self.lib.nvvmGetProgramLogSize(p, ctypes.byref(size)))
        if rc != NVVM_SUCCESS or size.value == 0:
            return f"<log-size rc={rc} size={size.value}>"
        buf = ctypes.create_string_buffer(size.value)
        rc2 = int(self.lib.nvvmGetProgramLog(p, ctypes.cast(buf, ctypes.c_void_p)))
        text = bytes(buf.raw).rstrip(b"\0").decode("utf-8", "replace")
        return f"<get-log rc={rc2}>\n{text}"

    def result(self, p: ctypes.c_void_p) -> tuple[int, bytes]:
        size = ctypes.c_size_t()
        rc = int(self.lib.nvvmGetCompiledResultSize(p, ctypes.byref(size)))
        if rc != NVVM_SUCCESS or size.value == 0:
            return rc, b""
        buf = ctypes.create_string_buffer(size.value)
        rc2 = int(self.lib.nvvmGetCompiledResult(p, ctypes.cast(buf, ctypes.c_void_p)))
        return rc2, bytes(buf.raw)


@dataclass
class Region:
    mm: mmap.mmap
    base: int
    data_ptr: int
    data_len: int
    rounded_len: int
    guard: bool
    protected: bool = False

    @classmethod
    def from_bytes(cls, data: bytes, guard: bool) -> "Region":
        if not data:
            raise ValueError("empty region")
        rounded = ((len(data) + PAGE - 1) // PAGE) * PAGE
        total = rounded + (PAGE if guard else 0)
        mm = mmap.mmap(-1, total, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        base = ctypes.addressof(ctypes.c_char.from_buffer(mm))
        if guard:
            cls._mprotect(base + rounded, PAGE, PROT_NONE)
        ptr = base + rounded - len(data)
        ctypes.memmove(ptr, data, len(data))
        return cls(mm=mm, base=base, data_ptr=ptr, data_len=len(data), rounded_len=rounded, guard=guard)

    @staticmethod
    def _mprotect(addr: int, length: int, prot: int) -> None:
        rc = LIBC.mprotect(ctypes.c_void_p(addr), ctypes.c_size_t(length), prot)
        if rc != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))

    def protect_data(self) -> None:
        self._mprotect(self.base, self.rounded_len, PROT_NONE)
        self.protected = True

    def unprotect_data(self) -> None:
        if self.protected:
            self._mprotect(self.base, self.rounded_len, mmap.PROT_READ | mmap.PROT_WRITE)
            self.protected = False

    def close(self) -> None:
        self.unprotect_data()
        if self.guard:
            self._mprotect(self.base + self.rounded_len, PAGE, mmap.PROT_READ | mmap.PROT_WRITE)
        self.mm.close()


def emit(stage: str, **fields: object) -> None:
    print(json.dumps({"stage": stage, **fields}, sort_keys=True), flush=True)


def add_bytes(nv: Nvvm, p: ctypes.c_void_p, data: bytes, name: bytes, lazy: bool, guard: bool, declared_delta: int = 0):
    region = Region.from_bytes(data, guard=guard)
    fn = nv.lib.nvvmLazyAddModuleToProgram if lazy else nv.lib.nvvmAddModuleToProgram
    declared = len(data) + declared_delta
    if declared < 0:
        raise ValueError("negative declared size")
    rc = int(fn(p, ctypes.c_void_p(region.data_ptr), declared, name))
    return rc, region, declared


def child(lib_path: str, bitcode_path: pathlib.Path, case: str) -> int:
    bitcode = bitcode_path.read_bytes()
    nv = Nvvm(lib_path)
    emit("start", case=case, pid=os.getpid(), bitcode_size=len(bitcode), bitcode_sha256=hashlib.sha256(bitcode).hexdigest(), version=nv.version())
    p = nv.create()
    primary_owner = ctypes.create_string_buffer(len(PRIMARY_IR))
    ctypes.memmove(ctypes.addressof(primary_owner), PRIMARY_IR, len(PRIMARY_IR))
    device_region: Region | None = None
    try:
        rc_primary = int(nv.lib.nvvmAddModuleToProgram(p, ctypes.c_void_p(ctypes.addressof(primary_owner)), len(PRIMARY_IR), b"primary.ll"))
        emit("primary_added", rc=rc_primary)
        if rc_primary != NVVM_SUCCESS:
            emit("primary_rejected", log=nv.log(p))
            return 20

        lazy = case.startswith("lazy_")
        guard = case in {"eager_guard_exact", "eager_protected_after_add", "lazy_guard_exact", "lazy_protected_after_add", "lazy_truncated_minus1"}
        delta = -1 if case == "lazy_truncated_minus1" else 0
        rc_device, device_region, declared = add_bytes(nv, p, bitcode, b"libdevice.10.bc", lazy=lazy, guard=guard, declared_delta=delta)
        emit("device_added", rc=rc_device, lazy=lazy, declared_size=declared, actual_size=len(bitcode), guard=guard)
        if rc_device != NVVM_SUCCESS:
            emit("device_rejected", log=nv.log(p))
            return 0 if case == "lazy_truncated_minus1" else 21

        if case in {"eager_protected_after_add", "lazy_protected_after_add"}:
            device_region.protect_data()
            emit("caller_buffer_protected", protection="PROT_NONE", protected_bytes=device_region.rounded_len)

        opts = (ctypes.c_char_p * 1)(b"-arch=compute_75")
        emit("before_compile")
        compile_rc = int(nv.lib.nvvmCompileProgram(p, 1, opts))
        emit("after_compile", rc=compile_rc)

        if device_region.protected:
            device_region.unprotect_data()
            emit("caller_buffer_unprotected")

        log = nv.log(p)
        result_rc, result = nv.result(p)
        emit("completed", compile_rc=compile_rc, result_rc=result_rc, result_size=len(result), result_sha256=hashlib.sha256(result).hexdigest() if result else None, contains_entry=(b"entry" in result), contains_nv_sin=(b"__nv_sin" in result), log=log)
        if case == "lazy_truncated_minus1":
            return 22 if compile_rc == NVVM_SUCCESS else 0
        return 0 if compile_rc == NVVM_SUCCESS and len(result) > 0 else 23
    finally:
        if device_region is not None:
            device_region.unprotect_data()
        destroy_rc = nv.destroy(p)
        emit("destroyed", rc=destroy_rc)
        if device_region is not None:
            device_region.close()


def driver(lib_path: str, bitcode_path: pathlib.Path, output: pathlib.Path, repeats: int) -> int:
    cases = ["eager_normal", "eager_guard_exact", "eager_protected_after_add", "lazy_normal", "lazy_guard_exact", "lazy_protected_after_add", "lazy_truncated_minus1"]
    records: list[dict[str, object]] = []
    script = pathlib.Path(__file__).resolve()
    for case in cases:
        for rep in range(1, repeats + 1):
            started = time.time()
            try:
                cp = subprocess.run([sys.executable, str(script), "--lib", lib_path, "--bitcode", str(bitcode_path), "--case", case], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=90, check=False)
                rec: dict[str, object] = {"case": case, "repeat": rep, "returncode": cp.returncode, "signal": -cp.returncode if cp.returncode < 0 else None, "duration_seconds": round(time.time() - started, 3), "stdout": cp.stdout, "stderr": cp.stderr}
            except subprocess.TimeoutExpired as exc:
                rec = {"case": case, "repeat": rep, "returncode": None, "signal": None, "timed_out": True, "duration_seconds": round(time.time() - started, 3), "stdout": exc.stdout or "", "stderr": exc.stderr or ""}
            records.append(rec)
            print(json.dumps({k: rec.get(k) for k in ("case", "repeat", "returncode", "signal", "timed_out", "duration_seconds")}, sort_keys=True), flush=True)

    data = {"schema": 1, "library": lib_path, "bitcode": str(bitcode_path), "bitcode_sha256": hashlib.sha256(bitcode_path.read_bytes()).hexdigest(), "repeats": repeats, "records": records}
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True)
    ap.add_argument("--bitcode", type=pathlib.Path, required=True)
    ap.add_argument("--case")
    ap.add_argument("--driver", action="store_true")
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--output", type=pathlib.Path, default=pathlib.Path("results.json"))
    ns = ap.parse_args()
    if ns.driver:
        return driver(ns.lib, ns.bitcode, ns.output, ns.repeats)
    if not ns.case:
        ap.error("--case is required outside --driver mode")
    return child(ns.lib, ns.bitcode, ns.case)


if __name__ == "__main__":
    raise SystemExit(main())
