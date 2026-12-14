#!/usr/bin/env python3
"""Validate libNVVM state isolation across independent concurrent programs.

This harness intentionally uses only documented, valid API operations on separate
nvvmProgram objects. It does not share or destroy a handle while another thread
uses it. Results are compared with serial baselines from the same exact library.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import hashlib
import json
import os
import random
import re
import sys
import threading
import time
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


NVVM_SUCCESS = 0
RESULT_NAMES = {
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

EXPECTED_PACKAGE_VERSION = "13.5.79"
EXPECTED_WHEEL_SHA256 = "e9087ccae045b65690b0fd995b07885c060107cb7c7025206f819da0fdc2cb12"
EXPECTED_LIBRARY_SHA256 = "2ed123395ddb65aa20403f84dce922d5a0951bbe40d5b57fd42a9cb842665bde"
EXPECTED_BUILD_ID = "e2cc09f0519aeb9e6a41767b1a98c4fe1161810f"


@dataclass(frozen=True)
class Case:
    label: str
    kernel: str
    other_kernel: str
    module: bytes
    options: tuple[str, ...]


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
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
        ]
        self.lib.nvvmAddModuleToProgram.restype = ctypes.c_int
        self.lib.nvvmCompileProgram.argtypes = [
            program,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_char_p),
        ]
        self.lib.nvvmCompileProgram.restype = ctypes.c_int
        self.lib.nvvmGetCompiledResultSize.argtypes = [
            program,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.lib.nvvmGetCompiledResultSize.restype = ctypes.c_int
        self.lib.nvvmGetCompiledResult.argtypes = [program, ctypes.c_char_p]
        self.lib.nvvmGetCompiledResult.restype = ctypes.c_int
        self.lib.nvvmGetProgramLogSize.argtypes = [
            program,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.lib.nvvmGetProgramLogSize.restype = ctypes.c_int
        self.lib.nvvmGetProgramLog.argtypes = [program, ctypes.c_char_p]
        self.lib.nvvmGetProgramLog.restype = ctypes.c_int

    @staticmethod
    def _option_array(options: Iterable[str]) -> tuple[Any, list[bytes]]:
        encoded = [item.encode("utf-8") for item in options]
        array_type = ctypes.c_char_p * len(encoded)
        return array_type(*encoded), encoded

    def _get_log(self, prog: ctypes.c_void_p) -> tuple[int, bytes]:
        size = ctypes.c_size_t()
        rc = int(self.lib.nvvmGetProgramLogSize(prog, ctypes.byref(size)))
        if rc != NVVM_SUCCESS or size.value == 0:
            return rc, b""
        buffer = ctypes.create_string_buffer(size.value)
        rc = int(self.lib.nvvmGetProgramLog(prog, buffer))
        return rc, bytes(buffer.raw[: size.value]).rstrip(b"\x00")

    def _get_result(self, prog: ctypes.c_void_p) -> tuple[int, bytes]:
        size = ctypes.c_size_t()
        rc = int(self.lib.nvvmGetCompiledResultSize(prog, ctypes.byref(size)))
        if rc != NVVM_SUCCESS or size.value == 0:
            return rc, b""
        buffer = ctypes.create_string_buffer(size.value)
        rc = int(self.lib.nvvmGetCompiledResult(prog, buffer))
        return rc, bytes(buffer.raw[: size.value]).rstrip(b"\x00")

    def compile_case(
        self,
        case: Case,
        barrier: threading.Barrier | None = None,
    ) -> dict[str, Any]:
        started_ns = time.monotonic_ns()
        prog = ctypes.c_void_p()
        created = False
        module_buffer: Any | None = None
        destroy_rc: int | None = None
        try:
            create_rc = int(self.lib.nvvmCreateProgram(ctypes.byref(prog)))
            if create_rc != NVVM_SUCCESS:
                if barrier is not None:
                    barrier.abort()
                return {
                    "case": case.label,
                    "stage": "create",
                    "compile_rc": create_rc,
                    "compile_rc_name": RESULT_NAMES.get(create_rc, "UNKNOWN"),
                    "ok": False,
                }
            created = True

            # Keep the caller-owned module buffer alive for the entire compile.
            # This avoids overlapping the separate lazy/borrowed-buffer research root.
            module_buffer = ctypes.create_string_buffer(case.module)
            add_rc = int(
                self.lib.nvvmAddModuleToProgram(
                    prog,
                    ctypes.cast(module_buffer, ctypes.c_char_p),
                    len(case.module),
                    f"{case.label}.ll".encode("ascii"),
                )
            )
            if add_rc != NVVM_SUCCESS:
                if barrier is not None:
                    barrier.abort()
                log_rc, log = self._get_log(prog)
                return {
                    "case": case.label,
                    "stage": "add-module",
                    "compile_rc": add_rc,
                    "compile_rc_name": RESULT_NAMES.get(add_rc, "UNKNOWN"),
                    "log_rc": log_rc,
                    "log": safe_text(log),
                    "ok": False,
                }

            if barrier is not None:
                try:
                    barrier.wait(timeout=90)
                except threading.BrokenBarrierError as exc:
                    return {
                        "case": case.label,
                        "stage": "barrier",
                        "compile_rc": None,
                        "error": str(exc),
                        "ok": False,
                    }

            option_array, option_storage = self._option_array(case.options)
            _ = option_storage  # Keep bytes alive through the C call.
            compile_rc = int(
                self.lib.nvvmCompileProgram(
                    prog,
                    len(case.options),
                    option_array,
                )
            )
            log_rc, log = self._get_log(prog)
            result_rc: int | None = None
            result = b""
            if compile_rc == NVVM_SUCCESS:
                result_rc, result = self._get_result(prog)

            analysis = analyze_output(case, result, log)
            return {
                "case": case.label,
                "stage": "compile",
                "options": list(case.options),
                "compile_rc": compile_rc,
                "compile_rc_name": RESULT_NAMES.get(compile_rc, "UNKNOWN"),
                "result_rc": result_rc,
                "result_rc_name": RESULT_NAMES.get(result_rc, "UNKNOWN")
                if result_rc is not None
                else None,
                "log_rc": log_rc,
                "log_sha256": sha256(log),
                "log_length": len(log),
                "log_excerpt": safe_text(log[:1000]),
                "elapsed_ns": time.monotonic_ns() - started_ns,
                "ok": compile_rc == NVVM_SUCCESS and result_rc == NVVM_SUCCESS,
                **analysis,
            }
        except BaseException as exc:  # Preserve evidence from native-call failures.
            if barrier is not None:
                try:
                    barrier.abort()
                except BaseException:
                    pass
            return {
                "case": case.label,
                "stage": "exception",
                "compile_rc": None,
                "ok": False,
                "exception_type": type(exc).__name__,
                "exception": str(exc),
                "traceback": traceback.format_exc(limit=20),
            }
        finally:
            if created:
                try:
                    destroy_rc = int(self.lib.nvvmDestroyProgram(ctypes.byref(prog)))
                except BaseException:
                    destroy_rc = -1
            # destroy_rc is intentionally not allowed to mask the primary result.
            _ = destroy_rc
            _ = module_buffer


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_text(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def normalize_ptx(text: str) -> str:
    normalized: list[str] = []
    for raw_line in text.replace("\r\n", "\n").split("\n"):
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        # Source-file records and comment-only provenance are not semantic codegen.
        if line.startswith(".file"):
            continue
        normalized.append(re.sub(r"\s+", " ", line))
    return "\n".join(normalized)


def extract_target(text: str) -> str | None:
    for line in text.splitlines():
        match = re.match(r"\s*\.target\s+([^\s,]+)", line)
        if match:
            return match.group(1)
    return None


def analyze_output(case: Case, result: bytes, log: bytes) -> dict[str, Any]:
    ptx = safe_text(result)
    normalized = normalize_ptx(ptx)
    return {
        "result_sha256": sha256(result),
        "semantic_sha256": hashlib.sha256(normalized.encode("utf-8")).hexdigest(),
        "result_length": len(result),
        "target": extract_target(ptx),
        "own_kernel_present": case.kernel in ptx,
        "foreign_kernel_present": case.other_kernel in ptx,
        "foreign_kernel_in_log": case.other_kernel in safe_text(log),
        "ptx_excerpt": "\n".join(ptx.splitlines()[:30]),
    }


def module_text(kernel: str, opaque_pointer: bool) -> bytes:
    annotation_value = f"ptr @{kernel}" if opaque_pointer else f"void ()* @{kernel}"
    text = f'''target triple = "nvptx64-nvidia-cuda"

define void @{kernel}() {{
entry:
  ret void
}}

!nvvm.annotations = !{{!0}}
!0 = !{{{annotation_value}, !"kernel", i32 1}}
'''
    return text.encode("utf-8")


def make_cases(
    arch_a: str,
    arch_b: str,
    opaque_pointer: bool,
    with_opt_levels: bool,
) -> dict[str, Case]:
    opts_a = [f"-arch={arch_a}"]
    opts_b = [f"-arch={arch_b}"]
    if with_opt_levels:
        opts_a.append("-opt=0")
        opts_b.append("-opt=3")
    return {
        "A": Case(
            label="A",
            kernel="kernel_ALPHA",
            other_kernel="kernel_BETA",
            module=module_text("kernel_ALPHA", opaque_pointer),
            options=tuple(opts_a),
        ),
        "B": Case(
            label="B",
            kernel="kernel_BETA",
            other_kernel="kernel_ALPHA",
            module=module_text("kernel_BETA", opaque_pointer),
            options=tuple(opts_b),
        ),
    }


def summarize_baseline(records: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "runs": len(records),
        "all_ok": all(item.get("ok") for item in records),
        "compile_rcs": sorted({item.get("compile_rc") for item in records}, key=str),
        "targets": sorted({item.get("target") for item in records if item.get("target")}),
        "result_sha256": sorted(
            {item.get("result_sha256") for item in records if item.get("result_sha256")}
        ),
        "semantic_sha256": sorted(
            {item.get("semantic_sha256") for item in records if item.get("semantic_sha256")}
        ),
        "log_sha256": sorted(
            {item.get("log_sha256") for item in records if item.get("log_sha256")}
        ),
        "own_kernel_all": all(item.get("own_kernel_present") for item in records),
        "foreign_kernel_any": any(item.get("foreign_kernel_present") for item in records),
        "sample_log": records[0].get("log_excerpt", "") if records else "",
        "sample_ptx": records[0].get("ptx_excerpt", "") if records else "",
    }


def baseline_is_usable(summary: dict[str, Any]) -> bool:
    return bool(
        summary["all_ok"]
        and len(summary["targets"]) == 1
        and len(summary["semantic_sha256"]) == 1
        and summary["own_kernel_all"]
        and not summary["foreign_kernel_any"]
    )


def choose_valid_cases(api: NVVM, baseline_runs: int) -> tuple[dict[str, Case], dict[str, Any]]:
    candidates = [
        ("compute_75", "compute_100", True),
        ("compute_80", "compute_90", True),
        ("compute_75", "compute_100", False),
        ("compute_80", "compute_90", False),
    ]
    attempts: list[dict[str, Any]] = []
    for opaque_pointer in (True, False):
        for arch_a, arch_b, with_opt_levels in candidates:
            cases = make_cases(arch_a, arch_b, opaque_pointer, with_opt_levels)
            records = {
                label: [api.compile_case(case) for _ in range(baseline_runs)]
                for label, case in cases.items()
            }
            summaries = {label: summarize_baseline(items) for label, items in records.items()}
            attempt = {
                "opaque_pointer": opaque_pointer,
                "arch_a": arch_a,
                "arch_b": arch_b,
                "with_opt_levels": with_opt_levels,
                "summaries": summaries,
            }
            attempts.append(attempt)
            if not all(baseline_is_usable(summaries[label]) for label in ("A", "B")):
                continue
            if summaries["A"]["targets"] == summaries["B"]["targets"]:
                continue
            return cases, {
                "selected": attempt,
                "attempt_count": len(attempts),
                "failed_attempts": attempts[:-1],
                "records": records,
            }
    raise RuntimeError(
        "No valid distinguishable libNVVM baseline was found; attempts="
        + json.dumps(attempts, sort_keys=True)
    )


def classify_record(
    record: dict[str, Any],
    expected: dict[str, Any],
) -> tuple[list[str], list[str]]:
    anomalies: list[str] = []
    observations: list[str] = []
    if not record.get("ok"):
        anomalies.append("concurrent_compile_or_result_failure")
        return anomalies, observations
    if record.get("target") not in expected["targets"]:
        anomalies.append("target_differs_from_serial_baseline")
    if not record.get("own_kernel_present"):
        anomalies.append("own_kernel_missing")
    if record.get("foreign_kernel_present"):
        anomalies.append("foreign_kernel_present")
    if record.get("foreign_kernel_in_log"):
        anomalies.append("foreign_kernel_in_program_log")
    if record.get("semantic_sha256") not in expected["semantic_sha256"]:
        anomalies.append("semantic_result_differs_from_serial_baseline")
    if record.get("result_sha256") not in expected["result_sha256"]:
        observations.append("exact_result_hash_variation")
    if record.get("log_sha256") not in expected["log_sha256"]:
        observations.append("program_log_variation")
    return anomalies, observations


def environment_metadata(library_path: str) -> dict[str, Any]:
    package_version = os.environ.get("NVVM_PACKAGE_VERSION", "")
    wheel_sha = os.environ.get("NVVM_WHEEL_SHA256", "").lower()
    library_sha = os.environ.get("NVVM_LIB_SHA256", "").lower()
    build_id = os.environ.get("NVVM_BUILD_ID", "").lower()
    return {
        "package_version": package_version,
        "wheel_sha256": wheel_sha,
        "library_path": os.path.realpath(library_path),
        "library_sha256": library_sha,
        "elf_build_id": build_id,
        "expected": {
            "package_version": EXPECTED_PACKAGE_VERSION,
            "wheel_sha256": EXPECTED_WHEEL_SHA256,
            "library_sha256": EXPECTED_LIBRARY_SHA256,
            "elf_build_id": EXPECTED_BUILD_ID,
        },
        "identity_match": {
            "package_version": package_version == EXPECTED_PACKAGE_VERSION,
            "wheel_sha256": wheel_sha == EXPECTED_WHEEL_SHA256,
            "library_sha256": library_sha == EXPECTED_LIBRARY_SHA256,
            "elf_build_id": build_id == EXPECTED_BUILD_ID,
        },
        "github": {
            "repository": os.environ.get("GITHUB_REPOSITORY"),
            "sha": os.environ.get("GITHUB_SHA"),
            "ref": os.environ.get("GITHUB_REF"),
            "run_id": os.environ.get("GITHUB_RUN_ID"),
            "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
            "runner_os": os.environ.get("RUNNER_OS"),
            "runner_arch": os.environ.get("RUNNER_ARCH"),
        },
        "python": {
            "version": sys.version,
            "executable": sys.executable,
        },
    }


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def run(args: argparse.Namespace) -> dict[str, Any]:
    library_path = os.environ.get("LIBNVVM_PATH", "")
    if not library_path or not os.path.isfile(library_path):
        raise RuntimeError(f"LIBNVVM_PATH is not a regular file: {library_path!r}")
    if args.workers < 2:
        raise ValueError("workers must be at least 2")
    if args.rounds < 1:
        raise ValueError("rounds must be at least 1")

    metadata = environment_metadata(library_path)
    api = NVVM(library_path)
    cases, baseline_selection = choose_valid_cases(api, args.baseline_runs)
    baseline_summaries = baseline_selection["selected"]["summaries"]

    anomalies: list[dict[str, Any]] = []
    observations: dict[str, int] = {}
    counts = {"A": 0, "B": 0}
    all_elapsed_ns: list[int] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
        for round_index in range(args.rounds):
            labels = ["A" if index % 2 == 0 else "B" for index in range(args.workers)]
            if round_index % 2:
                labels.reverse()
            random.Random(0x4B4D3100 + round_index).shuffle(labels)
            barrier = threading.Barrier(args.workers)
            futures = [
                executor.submit(api.compile_case, cases[label], barrier)
                for label in labels
            ]
            for slot, (label, future) in enumerate(zip(labels, futures, strict=True)):
                record = future.result(timeout=180)
                counts[label] += 1
                if isinstance(record.get("elapsed_ns"), int):
                    all_elapsed_ns.append(record["elapsed_ns"])
                problems, notes = classify_record(record, baseline_summaries[label])
                for note in notes:
                    observations[note] = observations.get(note, 0) + 1
                if problems:
                    anomalies.append(
                        {
                            "round": round_index,
                            "slot": slot,
                            "expected_case": label,
                            "problems": problems,
                            "record": record,
                        }
                    )

    # Matched post-contention controls detect persistent corruption separately from
    # transient scheduling effects.
    post_records = {
        label: [api.compile_case(case) for _ in range(args.baseline_runs)]
        for label, case in cases.items()
    }
    post_summaries = {label: summarize_baseline(items) for label, items in post_records.items()}
    for label in ("A", "B"):
        for index, record in enumerate(post_records[label]):
            problems, notes = classify_record(record, baseline_summaries[label])
            for note in notes:
                observations[f"post_control_{note}"] = observations.get(
                    f"post_control_{note}", 0
                ) + 1
            if problems:
                anomalies.append(
                    {
                        "round": "post-control",
                        "slot": index,
                        "expected_case": label,
                        "problems": problems,
                        "record": record,
                    }
                )

    total = sum(counts.values())
    verdict = "PASS_ISOLATED" if not anomalies else "ANOMALY_REQUIRES_REPRODUCTION"
    timing: dict[str, Any] = {}
    if all_elapsed_ns:
        sorted_elapsed = sorted(all_elapsed_ns)
        timing = {
            "min_ns": sorted_elapsed[0],
            "median_ns": sorted_elapsed[len(sorted_elapsed) // 2],
            "max_ns": sorted_elapsed[-1],
        }

    return {
        "schema": "libnvvm-cross-program-state-km1/v1",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "question": (
            "Can valid concurrent compilations on separate nvvmProgram objects "
            "contaminate each other's options, target, result, status, or log?"
        ),
        "safety_model": (
            "Separate valid program handles only; live caller-owned module buffers; "
            "no shared-handle races, invalid pointers, third-party data, or production targets."
        ),
        "metadata": metadata,
        "configuration": {
            "rounds": args.rounds,
            "workers": args.workers,
            "baseline_runs": args.baseline_runs,
            "selected_module_form": "opaque-pointer"
            if baseline_selection["selected"]["opaque_pointer"]
            else "typed-pointer",
            "cases": {
                label: {
                    "kernel": case.kernel,
                    "options": list(case.options),
                }
                for label, case in cases.items()
            },
        },
        "baseline_selection": {
            key: value
            for key, value in baseline_selection.items()
            if key != "records"
        },
        "serial_baseline": baseline_summaries,
        "concurrent": {
            "total_compiles": total,
            "case_counts": counts,
            "timing_observation_only": timing,
            "non_security_observations": observations,
        },
        "post_contention_serial_control": post_summaries,
        "anomaly_count": len(anomalies),
        "anomalies": anomalies[:100],
        "anomalies_truncated": len(anomalies) > 100,
        "verdict": verdict,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=50)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--baseline-runs", type=int, default=3)
    parser.add_argument("--output", type=Path, required=True)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        payload = run(args)
    except BaseException as exc:
        payload = {
            "schema": "libnvvm-cross-program-state-km1/v1",
            "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "verdict": "HARNESS_ERROR",
            "exception_type": type(exc).__name__,
            "exception": str(exc),
            "traceback": traceback.format_exc(limit=50),
            "metadata": environment_metadata(os.environ.get("LIBNVVM_PATH", "")),
        }
    write_json(args.output, payload)
    print(json.dumps(payload, indent=2, sort_keys=True))
    # Preserve RESULT.json even for anomalies; the workflow enforces the verdict later.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
