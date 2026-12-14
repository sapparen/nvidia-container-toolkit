#!/usr/bin/env python3
"""Parent/child driver for the libNVVM 13.5.79 same-program concurrency probe.

Technical anomalies remain candidates until same-handle contract, realistic protected
impact, Tier-1 eligibility, and duplicate gates are independently established.
"""
from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import signal
import subprocess
import sys
import time
import traceback
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from nvvm_api import (
    EXPECTED_BUILD_ID, EXPECTED_LIBRARY_SHA256, EXPECTED_PACKAGE_VERSION,
    KERNEL, OPTIONS, VALID_MODULE, read_build_id, sha256_bytes, sha256_file,
)
from same_program_child import run_child as execute_child


@dataclass(frozen=True)
class Spec:
    name: str; mode: str; workers: int; iterations: int; repetitions: int
    timeout_seconds: int; category: str; paired_control: str | None = None


def product_identity(library: str) -> dict[str, Any]:
    try:
        package = importlib.metadata.version("nvidia-nvvm")
    except importlib.metadata.PackageNotFoundError:
        package = None
    sha = sha256_file(library); build_id = read_build_id(library)
    return {
        "package_version": package, "library_path": library,
        "library_realpath": os.path.realpath(library), "library_sha256": sha,
        "elf_build_id": build_id,
        "expected": {"package_version": EXPECTED_PACKAGE_VERSION,
                     "library_sha256": EXPECTED_LIBRARY_SHA256, "elf_build_id": EXPECTED_BUILD_ID},
        "matches_expected": package == EXPECTED_PACKAGE_VERSION
                            and sha == EXPECTED_LIBRARY_SHA256 and build_id == EXPECTED_BUILD_ID,
    }


def invoke(spec: Spec, repetition: int, library: str) -> dict[str, Any]:
    command = [sys.executable, os.path.realpath(__file__), "--child", "--library", library,
               "--mode", spec.mode, "--workers", str(spec.workers),
               "--iterations", str(spec.iterations)]
    env = os.environ.copy()
    env.update({"PYTHONFAULTHANDLER": "1", "PYTHONHASHSEED": "0",
                "MALLOC_CHECK_": "3", "MALLOC_PERTURB_": str(17 + repetition * 31)})
    started = time.monotonic_ns()
    try:
        proc = subprocess.run(command, env=env, capture_output=True, text=True,
                              timeout=spec.timeout_seconds, check=False)
    except subprocess.TimeoutExpired as exc:
        return {"spec": spec.name, "mode": spec.mode, "repetition": repetition,
                "timed_out": True, "returncode": None, "signal": None,
                "elapsed_ns": time.monotonic_ns() - started,
                "stdout_tail": (exc.stdout or "")[-4000:] if isinstance(exc.stdout, str) else "",
                "stderr_tail": (exc.stderr or "")[-8000:] if isinstance(exc.stderr, str) else "",
                "payload": None, "process_ok": False}
    payload = None
    for line in reversed([line for line in proc.stdout.splitlines() if line.strip()]):
        try:
            candidate = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(candidate, dict): payload = candidate; break
    sig = -proc.returncode if proc.returncode < 0 else None
    return {
        "spec": spec.name, "mode": spec.mode, "repetition": repetition,
        "timed_out": False, "returncode": proc.returncode, "signal": sig,
        "signal_name": signal.Signals(sig).name if sig else None,
        "elapsed_ns": time.monotonic_ns() - started,
        "stdout_tail": proc.stdout[-4000:], "stderr_tail": proc.stderr[-8000:],
        "parse_error": None if payload is not None else "no JSON object in child stdout",
        "payload": payload,
        "process_ok": proc.returncode == 0 and payload is not None and payload.get("all_ok") is True,
    }


def summarize_runs(runs: list[dict[str, Any]]) -> dict[str, Any]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for run in runs: grouped.setdefault(run["spec"], []).append(run)
    result: dict[str, Any] = {}
    for name, items in grouped.items():
        failed = [item for item in items if not item.get("process_ok")]
        result[name] = {
            "repetitions": len(items), "pass_count": len(items) - len(failed),
            "failure_count": len(failed), "reproducible_failure": len(failed) >= 2,
            "signals": [item.get("signal_name") for item in failed if item.get("signal_name")],
            "timeouts": sum(bool(item.get("timed_out")) for item in failed),
            "returncodes": [item.get("returncode") for item in items],
            "payload_failure_counts": [(item.get("payload") or {}).get("failure_count") for item in items],
        }
    return result


def matrix() -> list[Spec]:
    return [
        Spec("control_single_compile", "single_compile", 1, 3, 2, 90, "control"),
        Spec("control_single_verify", "single_verify", 1, 3, 2, 90, "control"),
        Spec("control_separate_compile_8", "separate_compile", 8, 5, 2, 180, "control"),
        Spec("control_separate_verify_8", "separate_verify", 8, 5, 2, 180, "control"),
        Spec("control_serial_compile_2", "serial_compile", 2, 5, 2, 180, "control"),
        Spec("control_serial_verify_8", "serial_verify", 8, 5, 2, 180, "control"),
        Spec("control_serial_mixed_vc", "serial_mixed_vc", 2, 5, 2, 180, "control"),
        Spec("control_serial_mixed_cv", "serial_mixed_cv", 2, 5, 2, 180, "control"),
        Spec("control_mutex_compile_2", "mutex_compile", 2, 8, 2, 240, "control"),
        Spec("control_mutex_compile_8", "mutex_compile", 8, 5, 2, 240, "control"),
        Spec("control_mutex_verify_8", "mutex_verify", 8, 10, 2, 240, "control"),
        Spec("control_mutex_mixed_2", "mutex_mixed", 2, 10, 2, 240, "control"),
        Spec("control_mutex_mixed_8", "mutex_mixed", 8, 6, 2, 240, "control"),
        Spec("stress_concurrent_compile_2", "concurrent_compile", 2, 20, 3, 300, "stress", "control_mutex_compile_2"),
        Spec("stress_concurrent_compile_8", "concurrent_compile", 8, 12, 3, 300, "stress", "control_mutex_compile_8"),
        Spec("stress_concurrent_verify_8", "concurrent_verify", 8, 30, 3, 300, "stress", "control_mutex_verify_8"),
        Spec("stress_concurrent_mixed_2", "concurrent_mixed", 2, 25, 3, 300, "stress", "control_mutex_mixed_2"),
        Spec("stress_concurrent_mixed_8", "concurrent_mixed", 8, 15, 3, 300, "stress", "control_mutex_mixed_8"),
    ]


def parent(args: argparse.Namespace) -> int:
    library = os.path.realpath(args.library or os.environ.get("LIBNVVM_PATH", ""))
    if not os.path.isfile(library): raise RuntimeError(f"LIBNVVM_PATH is not a file: {library!r}")
    identity = product_identity(library); specs = matrix(); runs: list[dict[str, Any]] = []
    for spec in specs:
        for repetition in range(spec.repetitions):
            run = invoke(spec, repetition, library); runs.append(run)
            print(json.dumps({"spec": spec.name, "repetition": repetition,
                              "process_ok": run["process_ok"], "returncode": run["returncode"],
                              "signal": run.get("signal_name"), "timed_out": run["timed_out"],
                              "payload_failure_count": (run.get("payload") or {}).get("failure_count")},
                             sort_keys=True), flush=True)
    outcomes = summarize_runs(runs)
    essential = ["control_single_compile", "control_single_verify", "control_separate_compile_8",
                 "control_separate_verify_8", "control_serial_mixed_vc", "control_serial_mixed_cv"]
    essential_pass = all(outcomes.get(name, {}).get("failure_count") == 0 for name in essential)
    assessments = []; candidates = []; non_actionable = []
    for spec in specs:
        if spec.category != "stress": continue
        stress = outcomes[spec.name]; control = outcomes.get(spec.paired_control or "", {})
        control_pass = control.get("failure_count") == 0
        candidate = bool(stress["reproducible_failure"] and control_pass)
        if candidate: candidates.append(spec.name)
        elif stress["failure_count"] and not control_pass: non_actionable.append(spec.name)
        assessments.append({"stress_spec": spec.name, "paired_control": spec.paired_control,
                            "paired_control_pass": control_pass,
                            "stress_failure_count": stress["failure_count"],
                            "reproducible_failure": stress["reproducible_failure"],
                            "technical_candidate": candidate})
    if not identity["matches_expected"] or not essential_pass:
        verdict = "HARNESS_INVALID_OR_PRODUCT_IDENTITY_MISMATCH"
    elif candidates:
        verdict = "TECHNICAL_ANOMALY_REPRODUCIBLE_CONTRACT_REVIEW_REQUIRED"
    else:
        verdict = "PASS_NO_TECHNICAL_ANOMALY"
    result = {
        "schema": "libnvvm-same-program-concurrency-km1/v1",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "research_question": "Can concurrent valid compile/verify operations on one live nvvmProgram corrupt state, output/logs, crash, or hang when matched controls pass?",
        "contract_caveat": "Technical anomaly is not a vulnerability without same-handle contract coverage and realistic protected impact.",
        "product_identity": identity,
        "configuration": {"kernel": KERNEL, "options": list(OPTIONS),
                          "module_sha256": sha256_bytes(VALID_MODULE),
                          "specs": [asdict(spec) for spec in specs]},
        "outcomes": outcomes, "stress_assessments": assessments,
        "reproducible_candidates": candidates,
        "non_actionable_stress_failures": non_actionable,
        "essential_controls_pass": essential_pass, "verdict": verdict, "runs": runs,
    }
    output = Path(args.output); output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"verdict": verdict, "identity_matches": identity["matches_expected"],
                      "essential_controls_pass": essential_pass,
                      "reproducible_candidates": candidates,
                      "non_actionable_stress_failures": non_actionable,
                      "output": str(output)}, indent=2, sort_keys=True), flush=True)
    return 4 if verdict.startswith("HARNESS_INVALID") else 0


def arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(); parser.add_argument("--library")
    parser.add_argument("--output", default="evidence/RESULT.json")
    parser.add_argument("--child", action="store_true"); parser.add_argument("--mode", default="single_compile")
    parser.add_argument("--workers", type=int, default=1); parser.add_argument("--iterations", type=int, default=1)
    return parser.parse_args()


def main() -> int:
    args = arguments()
    try:
        library = os.path.realpath(args.library or os.environ.get("LIBNVVM_PATH", ""))
        return execute_child(library, args.mode, args.workers, args.iterations) if args.child else parent(args)
    except BaseException as exc:
        print(json.dumps({"fatal": True, "exception_type": type(exc).__name__,
                          "exception": str(exc), "traceback": traceback.format_exc(limit=30)},
                         sort_keys=True), file=sys.stderr, flush=True)
        return 99


if __name__ == "__main__": raise SystemExit(main())
