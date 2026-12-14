#!/usr/bin/env python3
"""Safe libNVVM 13.5.79 cross-program thread/state-isolation probe.

The probe creates independent nvvmProgram objects in one process. It compares
sequential baselines with barrier-synchronized concurrent valid and invalid jobs.
It only records cross-program result/log contamination, deterministic API errors,
hangs, or process-level failures; it does not claim a security boundary by itself.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import hashlib
import json
import pathlib
import threading
import time
from dataclasses import dataclass
from typing import Iterable

NVVM_SUCCESS = 0
EXPECTED_WHEEL_SHA256 = "0c4a398bf0b3e91d9c728b5c0ad9cafd038fbf32c31a8a2805645199893fbd5e"


class Nvvm:
    def __init__(self, path: str) -> None:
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
        L.nvvmAddModuleToProgram.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
        ]
        L.nvvmAddModuleToProgram.restype = ctypes.c_int
        L.nvvmCompileProgram.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_char_p),
        ]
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
        program = ctypes.c_void_p()
        rc = int(self.lib.nvvmCreateProgram(ctypes.byref(program)))
        if rc != NVVM_SUCCESS or not program.value:
            raise RuntimeError(f"nvvmCreateProgram rc={rc} program={program.value}")
        return program

    def destroy(self, program: ctypes.c_void_p) -> int:
        return int(self.lib.nvvmDestroyProgram(ctypes.byref(program)))

    def log(self, program: ctypes.c_void_p) -> tuple[int, int, str]:
        size = ctypes.c_size_t()
        size_rc = int(self.lib.nvvmGetProgramLogSize(program, ctypes.byref(size)))
        if size_rc != NVVM_SUCCESS or size.value == 0:
            return size_rc, 0, ""
        buf = ctypes.create_string_buffer(size.value)
        get_rc = int(self.lib.nvvmGetProgramLog(program, buf))
        return get_rc, size.value, buf.raw.rstrip(b"\0").decode("utf-8", "replace")

    def result(self, program: ctypes.c_void_p) -> tuple[int, int, bytes]:
        size = ctypes.c_size_t()
        size_rc = int(self.lib.nvvmGetCompiledResultSize(program, ctypes.byref(size)))
        if size_rc != NVVM_SUCCESS or size.value == 0:
            return size_rc, size.value, b""
        buf = ctypes.create_string_buffer(size.value)
        get_rc = int(self.lib.nvvmGetCompiledResult(program, buf))
        return get_rc, size.value, bytes(buf.raw)


def valid_ir(marker: str, dialect: str) -> bytes:
    annotation_ptr = "ptr" if dialect == "opaque" else "void ()*"
    return (
        'target triple = "nvptx64-nvidia-cuda"\n\n'
        f'define void @{marker}() {{\nentry:\n  ret void\n}}\n\n'
        f'!nvvm.annotations = !{{!0}}\n!0 = !{{{annotation_ptr} @{marker}, !"kernel", i32 1}}\n'
    ).encode()


def invalid_ir(marker: str) -> bytes:
    return (
        'target triple = "nvptx64-nvidia-cuda"\n\n'
        f'; INVALID_MARKER_{marker}\n'
        f'define void @{marker}( {{\nentry:\n  ret void\n}}\n'
    ).encode()


@dataclass(frozen=True)
class Job:
    marker: str
    invalid: bool


def run_job(
    nv: Nvvm,
    job: Job,
    dialect: str,
    barrier: threading.Barrier | None,
    all_markers: tuple[str, ...],
    invalid_markers: tuple[str, ...],
) -> dict:
    started = time.monotonic()
    program = nv.create()
    owner = None
    record: dict = {
        "marker": job.marker,
        "invalid": job.invalid,
        "thread": threading.current_thread().name,
    }
    try:
        payload = invalid_ir(job.marker) if job.invalid else valid_ir(job.marker, dialect)
        owner = ctypes.create_string_buffer(payload)
        name = f"{job.marker}.ll".encode()
        add_rc = int(
            nv.lib.nvvmAddModuleToProgram(
                program,
                ctypes.cast(owner, ctypes.c_void_p),
                len(payload),
                name,
            )
        )
        record["add_rc"] = add_rc

        if barrier is not None:
            barrier.wait(timeout=90)

        compile_rc = int(nv.lib.nvvmCompileProgram(program, 0, None))
        record["compile_rc"] = compile_rc
        log_rc, log_size, log = nv.log(program)
        record.update(
            log_rc=log_rc,
            log_size=log_size,
            log_sha256=hashlib.sha256(log.encode()).hexdigest(),
            log_prefix=log[:1000],
        )

        result_rc, reported_size, result = nv.result(program)
        result_text = result.decode("utf-8", "replace") if result else ""
        record.update(
            result_rc=result_rc,
            result_reported_size=reported_size,
            result_actual_size=len(result),
            result_sha256=hashlib.sha256(result).hexdigest() if result else None,
            own_marker_in_result=job.marker in result_text,
            foreign_markers_in_result=[m for m in all_markers if m != job.marker and m in result_text],
            foreign_invalid_markers_in_log=[m for m in invalid_markers if m != job.marker and m in log],
            own_invalid_marker_in_log=(job.marker in log) if job.invalid else False,
            result_prefix=result_text[:1000],
        )
        return record
    except BaseException as exc:
        record["python_exception"] = f"{type(exc).__name__}: {exc}"
        return record
    finally:
        try:
            record["destroy_rc"] = nv.destroy(program)
        except BaseException as exc:
            record["destroy_exception"] = f"{type(exc).__name__}: {exc}"
        record["duration_seconds"] = round(time.monotonic() - started, 6)
        _ = owner


def select_dialect(nv: Nvvm) -> tuple[str, list[dict]]:
    attempts: list[dict] = []
    for dialect in ("opaque", "typed"):
        marker = f"BASELINE_DIALECT_{dialect.upper()}"
        rec = run_job(nv, Job(marker, False), dialect, None, (marker,), ())
        attempts.append(rec | {"dialect": dialect})
        if (
            rec.get("add_rc") == NVVM_SUCCESS
            and rec.get("compile_rc") == NVVM_SUCCESS
            and rec.get("result_rc") == NVVM_SUCCESS
            and rec.get("own_marker_in_result") is True
        ):
            return dialect, attempts
    return "none", attempts


def sequential_controls(nv: Nvvm, dialect: str) -> list[dict]:
    jobs = [Job(f"SEQ_VALID_{i:02d}", False) for i in range(4)] + [Job("SEQ_INVALID_00", True)]
    markers = tuple(j.marker for j in jobs)
    invalid_markers = tuple(j.marker for j in jobs if j.invalid)
    return [run_job(nv, j, dialect, None, markers, invalid_markers) for j in jobs]


def concurrent_round(nv: Nvvm, dialect: str, round_no: int, workers: int) -> list[dict]:
    invalid_count = max(1, workers // 4)
    jobs = [
        Job(f"R{round_no:03d}_W{i:02d}_{'BAD' if i >= workers - invalid_count else 'OK'}", i >= workers - invalid_count)
        for i in range(workers)
    ]
    markers = tuple(j.marker for j in jobs)
    invalid_markers = tuple(j.marker for j in jobs if j.invalid)
    barrier = threading.Barrier(workers)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix=f"nvvm-r{round_no}") as pool:
        futures = [pool.submit(run_job, nv, j, dialect, barrier, markers, invalid_markers) for j in jobs]
        return [f.result(timeout=180) for f in futures]


def evaluate(records: Iterable[dict], dialect: str) -> dict:
    records = list(records)
    valid = [r for r in records if not r.get("invalid")]
    invalid = [r for r in records if r.get("invalid")]
    cross_result = [r for r in valid if r.get("foreign_markers_in_result")]
    cross_log = [r for r in valid if r.get("foreign_invalid_markers_in_log")]
    valid_failures = [
        r
        for r in valid
        if r.get("add_rc") != 0
        or r.get("compile_rc") != 0
        or r.get("result_rc") != 0
        or r.get("own_marker_in_result") is not True
        or r.get("result_reported_size") != r.get("result_actual_size")
        or r.get("python_exception")
        or r.get("destroy_rc") != 0
    ]
    invalid_unexpected_success = [
        r for r in invalid if r.get("compile_rc") == 0 and r.get("result_actual_size", 0) > 0
    ]
    if dialect == "none":
        status = "HARNESS_BASELINE_NOT_ACCEPTED"
    elif cross_result or cross_log:
        status = "CANDIDATE_CROSS_PROGRAM_STATE_CONTAMINATION"
    elif valid_failures:
        status = "CANDIDATE_CONCURRENT_VALID_JOB_INTEGRITY_OR_AVAILABILITY_FAILURE"
    elif invalid_unexpected_success:
        status = "INVALID_CONTROL_UNEXPECTEDLY_COMPILED"
    else:
        status = "NO_CROSS_PROGRAM_CONTAMINATION_OBSERVED"
    return {
        "status": status,
        "dialect": dialect,
        "record_count": len(records),
        "valid_count": len(valid),
        "invalid_count": len(invalid),
        "cross_result_count": len(cross_result),
        "cross_log_count": len(cross_log),
        "valid_failure_count": len(valid_failures),
        "invalid_unexpected_success_count": len(invalid_unexpected_success),
        "cross_result_markers": [r["marker"] for r in cross_result],
        "cross_log_markers": [r["marker"] for r in cross_log],
        "valid_failure_markers": [r["marker"] for r in valid_failures],
        "report_gate_passed": False,
        "security_note": (
            "Even a technical anomaly is not a vulnerability finding until a realistic separate-authority "
            "boundary, default/released-product reachability, scope, impact, and duplicate gates are proven."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lib", required=True)
    parser.add_argument("--rounds", type=int, default=8)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    if args.workers < 2 or args.workers > 32:
        parser.error("--workers must be between 2 and 32")
    if args.rounds < 1 or args.rounds > 100:
        parser.error("--rounds must be between 1 and 100")

    nv = Nvvm(args.lib)
    version = nv.version()
    dialect, dialect_attempts = select_dialect(nv)
    records: list[dict] = []
    if dialect != "none":
        records.extend(sequential_controls(nv, dialect))
        for round_no in range(1, args.rounds + 1):
            records.extend(concurrent_round(nv, dialect, round_no, args.workers))
            print(json.dumps({"round": round_no, "records": len(records)}, sort_keys=True), flush=True)

    decision = evaluate(records, dialect)
    document = {
        "schema": 1,
        "product": "NVIDIA CUDA libNVVM",
        "expected_release_version": "13.5.79",
        "expected_wheel_sha256": EXPECTED_WHEEL_SHA256,
        "api_version": version,
        "dialect_attempts": dialect_attempts,
        "rounds": args.rounds,
        "workers": args.workers,
        "decision": decision,
        "records": records,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(json.dumps(decision, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
