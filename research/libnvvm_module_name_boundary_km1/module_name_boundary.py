#!/usr/bin/env python3
"""Isolated libNVVM 13.5.79 module-name boundary validation.

This harness tests only the documented ``name`` parameter of
nvvmAddModuleToProgram. Each native-call case runs in a child process so that a
SIGSEGV/SIGABRT/SIGBUS is preserved as evidence without terminating the matrix.
The caller-owned NVVM IR buffers remain alive for the complete program lifetime;
only the module-name storage is varied.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import platform
import resource
import signal
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

NVVM_SUCCESS = 0
NVVM_RESULT_NAMES = {
    0: "NVVM_SUCCESS",
    1: "NVVM_ERROR_OUT_OF_MEMORY",
    2: "NVVM_ERROR_PROGRAM_CREATION_FAILURE",
    3: "NVVM_ERROR_IR_VERSION_MISMATCH",
    4: "NVVM_ERROR_INVALID_INPUT",
    5: "NVVM_ERROR_INVALID_PROGRAM",
    6: "NVVM_ERROR_INVALID_IR",
    7: "NVVM_ERROR_INVALID_OPTION",
    8: "NVVM_ERROR_NO_MODULE_IN_PROGRAM",
    9: "NVVM_ERROR_COMPILATION",
}

PROT_NONE = 0
PROT_READ = 1
PROT_WRITE = 2
MAP_PRIVATE = 2
MAP_ANONYMOUS = 0x20
MAP_FAILED = ctypes.c_void_p(-1).value

DATA_LAYOUT = (
    "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-"
    "i64:64:64-i128:128:128-f32:32:32-f64:64:64-v16:16:16-"
    "v32:32:32-v64:64:64-v128:128:128-n16:32:64"
)


def valid_module(symbol: str, value: int = 1) -> bytes:
    text = f'''target datalayout = "{DATA_LAYOUT}"
target triple = "nvptx64-nvidia-cuda"

define i32 @{symbol}() {{
entry:
  ret i32 {value}
}}

!nvvmir.version = !{{!0}}
!0 = !{{i32 2, i32 0, i32 3, i32 2}}
'''
    return text.encode("utf-8")


INVALID_MODULE = b'''target triple = "nvptx64-nvidia-cuda"
define void @broken( {
'''


@dataclass(frozen=True)
class Case:
    case_id: str
    payload: str
    module_name: str
    mutation: str = "keep"
    boundary_guard: bool = False


CASES: tuple[Case, ...] = (
    Case("valid_keep_control", "valid", "control-valid.ll"),
    Case("valid_guard_page", "valid", "guard-page-name.ll", boundary_guard=True),
    Case("valid_protect_name", "valid", "protected-valid.ll", "protect"),
    Case("valid_unmap_name", "valid", "unmapped-valid.ll", "unmap"),
    Case("duplicate_keep_control", "duplicate", "control-duplicate.ll"),
    Case("duplicate_overwrite_name", "duplicate", "ORIGINAL-DUPLICATE-NAME.ll", "overwrite"),
    Case("duplicate_protect_name", "duplicate", "protected-duplicate.ll", "protect"),
    Case("duplicate_unmap_name", "duplicate", "unmapped-duplicate.ll", "unmap"),
    Case("duplicate_format_percent_n", "duplicate", "%n%n%n%n-duplicate.ll"),
    Case("duplicate_format_percent_s", "duplicate", "%s%s%s%s-duplicate.ll"),
    Case("duplicate_format_positional", "duplicate", "%1$lln-%999999999$s-duplicate.ll"),
    Case("invalid_keep_control", "invalid", "control-invalid.ll"),
    Case("invalid_format_percent_n", "invalid", "%n%n%n%n-invalid.ll"),
    Case("invalid_format_percent_s", "invalid", "%s%s%s%s-invalid.ll"),
    Case("invalid_format_positional", "invalid", "%1$lln-%999999999$s-invalid.ll"),
)

CASE_BY_ID = {case.case_id: case for case in CASES}


def stage(name: str) -> None:
    print(f"KM1_STAGE={name}", file=sys.stderr, flush=True)


def safe_text(data: bytes, limit: int = 8192) -> str:
    return data[:limit].decode("utf-8", errors="replace")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class NativeMapping:
    def __init__(self, data: bytes, boundary_guard: bool = False) -> None:
        if b"\x00" in data:
            raise ValueError("module name must not contain embedded NUL")
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.mmap.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_long,
        ]
        self.libc.mmap.restype = ctypes.c_void_p
        self.libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        self.libc.mprotect.restype = ctypes.c_int
        self.libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        self.libc.munmap.restype = ctypes.c_int

        self.page_size = os.sysconf("SC_PAGE_SIZE")
        self.length = self.page_size * (2 if boundary_guard else 1)
        raw = self.libc.mmap(
            None,
            self.length,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
        value = ctypes.cast(raw, ctypes.c_void_p).value
        if value in (None, MAP_FAILED):
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        self.base = int(value)
        self.mapped = True
        self.protected = False
        self.boundary_guard = boundary_guard

        encoded = data + b"\x00"
        if len(encoded) > self.page_size:
            self.close()
            raise ValueError("name is larger than one page")

        if boundary_guard:
            guard = self.base + self.page_size
            if self.libc.mprotect(ctypes.c_void_p(guard), self.page_size, PROT_NONE) != 0:
                err = ctypes.get_errno()
                self.close()
                raise OSError(err, os.strerror(err))
            self.pointer = guard - len(encoded)
        else:
            self.pointer = self.base + 64
        ctypes.memmove(self.pointer, encoded, len(encoded))
        self.capacity = len(encoded)

    def as_void_p(self) -> ctypes.c_void_p:
        return ctypes.c_void_p(self.pointer)

    def overwrite(self, data: bytes) -> None:
        encoded = data + b"\x00"
        if not self.mapped or self.protected:
            raise RuntimeError("mapping is not writable")
        if len(encoded) > self.capacity:
            raise ValueError("replacement does not fit")
        ctypes.memset(self.pointer, ord("X"), self.capacity)
        ctypes.memmove(self.pointer, encoded, len(encoded))

    def protect(self) -> None:
        if not self.mapped:
            raise RuntimeError("mapping already unmapped")
        if self.libc.mprotect(ctypes.c_void_p(self.base), self.page_size, PROT_NONE) != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err))
        self.protected = True

    def restore(self) -> None:
        if self.mapped and self.protected:
            if self.libc.mprotect(
                ctypes.c_void_p(self.base), self.page_size, PROT_READ | PROT_WRITE
            ) != 0:
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err))
            self.protected = False

    def unmap(self) -> None:
        if self.mapped:
            if self.libc.munmap(ctypes.c_void_p(self.base), self.length) != 0:
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err))
            self.mapped = False
            self.protected = False

    def close(self) -> None:
        if self.mapped:
            if self.protected:
                self.restore()
            self.unmap()


class NVVM:
    def __init__(self, library_path: str) -> None:
        mode = getattr(os, "RTLD_LOCAL", 0) | getattr(os, "RTLD_NOW", 0)
        self.lib = ctypes.CDLL(library_path, mode=mode)
        program = ctypes.c_void_p

        self.lib.nvvmCreateProgram.argtypes = [ctypes.POINTER(program)]
        self.lib.nvvmCreateProgram.restype = ctypes.c_int
        self.lib.nvvmDestroyProgram.argtypes = [ctypes.POINTER(program)]
        self.lib.nvvmDestroyProgram.restype = ctypes.c_int
        self.lib.nvvmAddModuleToProgram.argtypes = [
            program,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
        ]
        self.lib.nvvmAddModuleToProgram.restype = ctypes.c_int
        self.lib.nvvmCompileProgram.argtypes = [
            program,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_char_p),
        ]
        self.lib.nvvmCompileProgram.restype = ctypes.c_int
        self.lib.nvvmGetProgramLogSize.argtypes = [program, ctypes.POINTER(ctypes.c_size_t)]
        self.lib.nvvmGetProgramLogSize.restype = ctypes.c_int
        self.lib.nvvmGetProgramLog.argtypes = [program, ctypes.c_void_p]
        self.lib.nvvmGetProgramLog.restype = ctypes.c_int

    def log(self, prog: ctypes.c_void_p) -> tuple[int, bytes]:
        size = ctypes.c_size_t()
        rc = int(self.lib.nvvmGetProgramLogSize(prog, ctypes.byref(size)))
        if rc != NVVM_SUCCESS or size.value == 0:
            return rc, b""
        buffer = ctypes.create_string_buffer(size.value)
        rc = int(self.lib.nvvmGetProgramLog(prog, ctypes.cast(buffer, ctypes.c_void_p)))
        return rc, bytes(buffer.raw[: size.value]).rstrip(b"\x00")


def add_module(
    nvvm: NVVM,
    prog: ctypes.c_void_p,
    module: bytes,
    name_pointer: ctypes.c_void_p,
    keepalive: list[Any],
) -> int:
    module_buffer = ctypes.create_string_buffer(module)
    keepalive.append(module_buffer)
    return int(
        nvvm.lib.nvvmAddModuleToProgram(
            prog,
            ctypes.cast(module_buffer, ctypes.c_void_p),
            len(module),
            name_pointer,
        )
    )


def static_name_pointer(value: bytes, keepalive: list[Any]) -> ctypes.c_void_p:
    buffer = ctypes.create_string_buffer(value + b"\x00")
    keepalive.append(buffer)
    return ctypes.cast(buffer, ctypes.c_void_p)


def run_child(case: Case, library_path: str) -> int:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    started_ns = time.monotonic_ns()
    nvvm = NVVM(library_path)
    prog = ctypes.c_void_p()
    keepalive: list[Any] = []
    name_mapping: NativeMapping | None = None
    result: dict[str, Any] = {
        "case": asdict(case),
        "library": library_path,
        "pid": os.getpid(),
    }

    stage("loaded_library")
    create_rc = int(nvvm.lib.nvvmCreateProgram(ctypes.byref(prog)))
    result["create_rc"] = create_rc
    result["create_rc_name"] = NVVM_RESULT_NAMES.get(create_rc, "UNKNOWN")
    stage(f"created_program_rc_{create_rc}")
    if create_rc != NVVM_SUCCESS:
        print(json.dumps(result, sort_keys=True), flush=True)
        return 0

    destroyed = False
    try:
        if case.payload == "duplicate":
            anchor_name = static_name_pointer(b"anchor-module.ll", keepalive)
            anchor_rc = add_module(
                nvvm,
                prog,
                valid_module("shared_duplicate_symbol", 1),
                anchor_name,
                keepalive,
            )
            result["anchor_add_rc"] = anchor_rc
            result["anchor_add_rc_name"] = NVVM_RESULT_NAMES.get(anchor_rc, "UNKNOWN")
            stage(f"added_anchor_rc_{anchor_rc}")
            candidate_module = valid_module("shared_duplicate_symbol", 2)
        elif case.payload == "invalid":
            candidate_module = INVALID_MODULE
        elif case.payload == "valid":
            candidate_module = valid_module("unique_valid_symbol", 7)
        else:
            raise ValueError(f"unknown payload: {case.payload}")

        original_name = case.module_name.encode("utf-8")
        name_mapping = NativeMapping(original_name, boundary_guard=case.boundary_guard)
        result["name_sha256"] = sha256_bytes(original_name)
        result["name_length"] = len(original_name)
        stage("allocated_name")

        candidate_add_rc = add_module(
            nvvm,
            prog,
            candidate_module,
            name_mapping.as_void_p(),
            keepalive,
        )
        result["candidate_add_rc"] = candidate_add_rc
        result["candidate_add_rc_name"] = NVVM_RESULT_NAMES.get(candidate_add_rc, "UNKNOWN")
        stage(f"added_candidate_rc_{candidate_add_rc}")

        replacement = b"MUTATED-DUPLICATE-NAME.ll"
        if candidate_add_rc == NVVM_SUCCESS:
            if case.mutation == "overwrite":
                name_mapping.overwrite(replacement)
                stage("name_overwritten")
            elif case.mutation == "protect":
                name_mapping.protect()
                stage("name_protected")
            elif case.mutation == "unmap":
                name_mapping.unmap()
                stage("name_unmapped")
            elif case.mutation != "keep":
                raise ValueError(f"unknown mutation: {case.mutation}")

        option_storage = [b"-arch=compute_75", b"-opt=0"]
        option_array_type = ctypes.c_char_p * len(option_storage)
        option_array = option_array_type(*option_storage)
        stage("before_compile")
        compile_rc = int(
            nvvm.lib.nvvmCompileProgram(prog, len(option_storage), option_array)
        )
        stage(f"after_compile_rc_{compile_rc}")
        result["compile_rc"] = compile_rc
        result["compile_rc_name"] = NVVM_RESULT_NAMES.get(compile_rc, "UNKNOWN")

        log_rc, log = nvvm.log(prog)
        stage(f"after_log_rc_{log_rc}")
        result.update(
            {
                "log_rc": log_rc,
                "log_rc_name": NVVM_RESULT_NAMES.get(log_rc, "UNKNOWN"),
                "log_length": len(log),
                "log_sha256": sha256_bytes(log),
                "log_excerpt": safe_text(log),
                "log_contains_original_name": original_name in log,
                "log_contains_replacement_name": replacement in log,
                "log_contains_literal_percent_n": b"%n" in log,
                "log_contains_literal_percent_s": b"%s" in log,
            }
        )

        stage("before_destroy")
        destroy_rc = int(nvvm.lib.nvvmDestroyProgram(ctypes.byref(prog)))
        destroyed = True
        stage(f"after_destroy_rc_{destroy_rc}")
        result["destroy_rc"] = destroy_rc
        result["destroy_rc_name"] = NVVM_RESULT_NAMES.get(destroy_rc, "UNKNOWN")
        result["elapsed_ns"] = time.monotonic_ns() - started_ns
        print(json.dumps(result, sort_keys=True), flush=True)
        return 0
    finally:
        if not destroyed and prog.value:
            try:
                nvvm.lib.nvvmDestroyProgram(ctypes.byref(prog))
            except BaseException:
                pass
        if name_mapping is not None:
            try:
                name_mapping.close()
            except BaseException:
                pass


def last_stage(stderr: str) -> str | None:
    stages = [line.split("=", 1)[1] for line in stderr.splitlines() if line.startswith("KM1_STAGE=")]
    return stages[-1] if stages else None


def run_one_case(case: Case, library_path: str, timeout_seconds: int) -> dict[str, Any]:
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--child",
        case.case_id,
        "--library",
        library_path,
    ]
    started_ns = time.monotonic_ns()
    try:
        completed = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout_seconds,
            check=False,
            env={**os.environ, "PYTHONUNBUFFERED": "1"},
        )
    except subprocess.TimeoutExpired as exc:
        return {
            "case_id": case.case_id,
            "timeout": True,
            "returncode": None,
            "signal": None,
            "last_stage": last_stage(exc.stderr or ""),
            "stdout": (exc.stdout or "")[-4096:],
            "stderr": (exc.stderr or "")[-4096:],
            "elapsed_ns": time.monotonic_ns() - started_ns,
        }

    parsed: dict[str, Any] | None = None
    for line in reversed(completed.stdout.splitlines()):
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            parsed = value
            break

    signum = -completed.returncode if completed.returncode < 0 else None
    signal_name = None
    if signum is not None:
        try:
            signal_name = signal.Signals(signum).name
        except ValueError:
            signal_name = f"SIGNAL_{signum}"

    return {
        "case_id": case.case_id,
        "timeout": False,
        "returncode": completed.returncode,
        "signal": signal_name,
        "last_stage": last_stage(completed.stderr),
        "stdout_tail": completed.stdout[-4096:],
        "stderr_tail": completed.stderr[-4096:],
        "child_result": parsed,
        "elapsed_ns": time.monotonic_ns() - started_ns,
    }


def classify(runs: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
    by_case: dict[str, list[dict[str, Any]]] = {}
    for run in runs:
        by_case.setdefault(run["case_id"], []).append(run)

    candidates: list[dict[str, Any]] = []
    control_ids = {"valid_keep_control", "duplicate_keep_control", "invalid_keep_control"}
    controls_clean = all(
        all(item.get("returncode") == 0 and not item.get("timeout") for item in by_case.get(case_id, []))
        and bool(by_case.get(case_id))
        for case_id in control_ids
    )

    for run in runs:
        case_id = run["case_id"]
        native_fault = bool(run.get("signal"))
        timed_out = bool(run.get("timeout"))
        if (native_fault or timed_out) and case_id not in control_ids and controls_clean:
            category = "native_fault" if native_fault else "timeout"
            candidates.append(
                {
                    "case_id": case_id,
                    "category": category,
                    "signal": run.get("signal"),
                    "last_stage": run.get("last_stage"),
                }
            )

        child = run.get("child_result") or {}
        if case_id == "duplicate_overwrite_name" and child.get("log_contains_replacement_name"):
            candidates.append(
                {
                    "case_id": case_id,
                    "category": "borrowed_name_observed",
                    "last_stage": run.get("last_stage"),
                }
            )

    if not controls_clean:
        return "INCONCLUSIVE_CONTROL_FAILURE", candidates
    if any(item["category"] in {"native_fault", "timeout"} for item in candidates):
        return "CANDIDATE_NATIVE_NAME_BOUNDARY_FAULT", candidates
    if candidates:
        return "BORROWED_NAME_OBSERVED_NO_NATIVE_FAULT", candidates
    return "PASS_NO_MODULE_NAME_BOUNDARY_FAULT", candidates


def parent_main(library_path: str, output: Path, rounds: int, timeout_seconds: int) -> int:
    runs: list[dict[str, Any]] = []
    for round_index in range(rounds):
        for case in CASES:
            print(f"[round {round_index + 1}/{rounds}] {case.case_id}", flush=True)
            item = run_one_case(case, library_path, timeout_seconds)
            item["round"] = round_index + 1
            runs.append(item)
            print(
                json.dumps(
                    {
                        "case_id": case.case_id,
                        "returncode": item.get("returncode"),
                        "signal": item.get("signal"),
                        "timeout": item.get("timeout"),
                        "last_stage": item.get("last_stage"),
                    },
                    sort_keys=True,
                ),
                flush=True,
            )

    verdict, candidates = classify(runs)
    summary = {
        "schema": "LIBNVVM_MODULE_NAME_BOUNDARY_KM1_V1",
        "generated_unix_ns": time.time_ns(),
        "verdict": verdict,
        "candidates": candidates,
        "configuration": {
            "rounds": rounds,
            "timeout_seconds": timeout_seconds,
            "case_count": len(CASES),
            "case_ids": [case.case_id for case in CASES],
        },
        "environment": {
            "python": sys.version,
            "platform": platform.platform(),
            "machine": platform.machine(),
            "library_path": library_path,
            "nvvm_package_version": os.environ.get("NVVM_PACKAGE_VERSION"),
            "nvvm_wheel_sha256": os.environ.get("NVVM_WHEEL_SHA256"),
            "nvvm_library_sha256": os.environ.get("NVVM_LIB_SHA256"),
            "nvvm_build_id": os.environ.get("NVVM_BUILD_ID"),
            "github_run_id": os.environ.get("GITHUB_RUN_ID"),
            "github_sha": os.environ.get("GITHUB_SHA"),
        },
        "runs": runs,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"verdict": verdict, "candidates": candidates}, indent=2, sort_keys=True))
    return 2 if verdict == "INCONCLUSIVE_CONTROL_FAILURE" else 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--library", default=os.environ.get("LIBNVVM_PATH"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--timeout-seconds", type=int, default=45)
    parser.add_argument("--child", choices=sorted(CASE_BY_ID))
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not args.library:
        raise SystemExit("--library or LIBNVVM_PATH is required")
    if args.child:
        return run_child(CASE_BY_ID[args.child], args.library)
    if args.output is None:
        raise SystemExit("--output is required in parent mode")
    if args.rounds < 1 or args.rounds > 20:
        raise SystemExit("--rounds must be between 1 and 20")
    return parent_main(args.library, args.output, args.rounds, args.timeout_seconds)


if __name__ == "__main__":
    raise SystemExit(main())
