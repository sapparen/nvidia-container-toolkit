#!/usr/bin/env python3
"""Run normal and sanitizer C-only libNVVM same-program concurrency controls."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import subprocess
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

EXPECTED_VERSION = "13.5.79"
EXPECTED_LIBRARY_SHA256 = "2ed123395ddb65aa20403f84dce922d5a0951bbe40d5b57fd42a9cb842665bde"
EXPECTED_BUILD_ID = "e2cc09f0519aeb9e6a41767b1a98c4fe1161810f"

MEMORY_MARKERS = (
    "double free or corruption",
    "AddressSanitizer",
    "attempting double-free",
    "heap-use-after-free",
    "heap-buffer-overflow",
    "corrupted size vs. prev_size",
    "malloc(): corrupted",
    "free(): invalid",
)


@dataclass(frozen=True)
class Spec:
    name: str
    binary: str
    mode: str
    workers: int
    iterations: int
    repetitions: int
    category: str
    paired_control: str | None = None
    timeout_seconds: int = 180


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def build_id(path: str) -> str | None:
    try:
        proc = subprocess.run(
            ["readelf", "-n", path], text=True, capture_output=True, check=True, timeout=30
        )
    except (OSError, subprocess.SubprocessError):
        return None
    for line in proc.stdout.splitlines():
        if "Build ID:" in line:
            return line.split("Build ID:", 1)[1].strip().lower()
    return None


def matrix() -> list[Spec]:
    return [
        Spec("normal_single", "normal", "single", 1, 5, 2, "control"),
        Spec("normal_serial_2", "normal", "serial", 2, 8, 2, "control"),
        Spec("normal_mutex_compile_8", "normal", "mutex-compile", 8, 8, 2, "control"),
        Spec("normal_separate_compile_8", "normal", "separate-compile", 8, 8, 2, "control"),
        Spec("normal_same_verify_8", "normal", "same-verify", 8, 20, 2, "control"),
        Spec("normal_same_compile_2", "normal", "same-compile", 2, 25, 5, "stress", "normal_mutex_compile_8"),
        Spec("normal_same_compile_8", "normal", "same-compile", 8, 12, 3, "stress", "normal_mutex_compile_8"),
        Spec("asan_mutex_compile_8", "asan", "mutex-compile", 8, 5, 1, "control"),
        Spec("asan_separate_compile_8", "asan", "separate-compile", 8, 5, 1, "control"),
        Spec("asan_same_compile_2", "asan", "same-compile", 2, 15, 4, "stress", "asan_mutex_compile_8"),
        Spec("asan_same_compile_8", "asan", "same-compile", 8, 8, 3, "stress", "asan_mutex_compile_8"),
    ]


def invoke(spec: Spec, repetition: int, library: str, binaries: dict[str, str]) -> dict[str, Any]:
    command = [
        binaries[spec.binary], library, spec.mode, str(spec.workers), str(spec.iterations)
    ]
    env = os.environ.copy()
    env.update(
        {
            "MALLOC_CHECK_": "3",
            "MALLOC_PERTURB_": str(23 + repetition * 37),
            "LIBC_FATAL_STDERR_": "1",
            "ASAN_OPTIONS": (
                "detect_leaks=0:abort_on_error=1:halt_on_error=1:"
                "allocator_may_return_null=1:fast_unwind_on_malloc=0:"
                "symbolize=1:strict_string_checks=1"
            ),
            "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1",
        }
    )
    started = time.monotonic_ns()
    try:
        proc = subprocess.run(
            command,
            env=env,
            text=True,
            capture_output=True,
            check=False,
            timeout=spec.timeout_seconds,
        )
        timed_out = False
        returncode = proc.returncode
        stdout = proc.stdout
        stderr = proc.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        returncode = None
        stdout = exc.stdout if isinstance(exc.stdout, str) else ""
        stderr = exc.stderr if isinstance(exc.stderr, str) else ""
    marker_hits = [marker for marker in MEMORY_MARKERS if marker.lower() in stderr.lower()]
    signal_number = -returncode if isinstance(returncode, int) and returncode < 0 else None
    signal_name = None
    if signal_number:
        try:
            signal_name = signal.Signals(signal_number).name
        except ValueError:
            signal_name = f"SIGNAL_{signal_number}"
    return {
        "spec": spec.name,
        "binary": spec.binary,
        "mode": spec.mode,
        "workers": spec.workers,
        "iterations": spec.iterations,
        "repetition": repetition,
        "command": command,
        "elapsed_ns": time.monotonic_ns() - started,
        "timed_out": timed_out,
        "returncode": returncode,
        "signal": signal_number,
        "signal_name": signal_name,
        "stdout": stdout[-20000:],
        "stderr": stderr[-100000:],
        "memory_error_markers": marker_hits,
        "process_ok": returncode == 0 and not timed_out,
    }


def summarize(specs: list[Spec], runs: list[dict[str, Any]]) -> dict[str, Any]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for run in runs:
        grouped.setdefault(run["spec"], []).append(run)
    summary: dict[str, Any] = {}
    for spec in specs:
        items = grouped.get(spec.name, [])
        failed = [item for item in items if not item["process_ok"]]
        memory_failures = [item for item in failed if item["memory_error_markers"]]
        summary[spec.name] = {
            "category": spec.category,
            "paired_control": spec.paired_control,
            "repetitions": len(items),
            "pass_count": len(items) - len(failed),
            "failure_count": len(failed),
            "memory_failure_count": len(memory_failures),
            "signals": [item["signal_name"] for item in failed if item["signal_name"]],
            "timeouts": sum(bool(item["timed_out"]) for item in failed),
            "returncodes": [item["returncode"] for item in items],
            "marker_sets": [item["memory_error_markers"] for item in memory_failures],
        }
    return summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--library", required=True)
    parser.add_argument("--normal", required=True)
    parser.add_argument("--asan", required=True)
    parser.add_argument("--package-version", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    library = os.path.realpath(args.library)
    binaries = {"normal": os.path.realpath(args.normal), "asan": os.path.realpath(args.asan)}
    for path in [library, *binaries.values()]:
        if not os.path.isfile(path):
            raise SystemExit(f"not a regular file: {path}")

    identity = {
        "package_version": args.package_version,
        "library_path": library,
        "library_sha256": sha256_file(library),
        "library_build_id": build_id(library),
        "expected_package_version": EXPECTED_VERSION,
        "expected_library_sha256": EXPECTED_LIBRARY_SHA256,
        "expected_library_build_id": EXPECTED_BUILD_ID,
    }
    identity["matches_expected"] = (
        identity["package_version"] == EXPECTED_VERSION
        and identity["library_sha256"] == EXPECTED_LIBRARY_SHA256
        and identity["library_build_id"] == EXPECTED_BUILD_ID
    )
    binary_identity = {
        name: {"path": path, "sha256": sha256_file(path), "build_id": build_id(path)}
        for name, path in binaries.items()
    }

    specs = matrix()
    runs: list[dict[str, Any]] = []
    for spec in specs:
        for repetition in range(spec.repetitions):
            run = invoke(spec, repetition, library, binaries)
            runs.append(run)
            print(
                json.dumps(
                    {
                        "spec": spec.name,
                        "repetition": repetition,
                        "process_ok": run["process_ok"],
                        "returncode": run["returncode"],
                        "signal_name": run["signal_name"],
                        "memory_error_markers": run["memory_error_markers"],
                    },
                    sort_keys=True,
                ),
                flush=True,
            )

    outcomes = summarize(specs, runs)
    controls = [spec for spec in specs if spec.category == "control"]
    controls_pass = all(outcomes[spec.name]["failure_count"] == 0 for spec in controls)
    assessments: list[dict[str, Any]] = []
    candidates: list[str] = []
    for spec in specs:
        if spec.category != "stress":
            continue
        outcome = outcomes[spec.name]
        paired = outcomes.get(spec.paired_control or "", {})
        paired_pass = paired.get("failure_count") == 0
        reproducible_memory_error = outcome["memory_failure_count"] >= 2
        candidate = bool(paired_pass and reproducible_memory_error)
        if candidate:
            candidates.append(spec.name)
        assessments.append(
            {
                "spec": spec.name,
                "paired_control": spec.paired_control,
                "paired_control_pass": paired_pass,
                "failure_count": outcome["failure_count"],
                "memory_failure_count": outcome["memory_failure_count"],
                "reproducible_memory_error": reproducible_memory_error,
                "technical_candidate": candidate,
            }
        )

    if not identity["matches_expected"]:
        verdict = "PRODUCT_IDENTITY_MISMATCH"
    elif not controls_pass:
        verdict = "CONTROL_FAILURE_HARNESS_INVALID"
    elif candidates:
        verdict = "C_ONLY_REPRODUCIBLE_HEAP_CORRUPTION_CONTRACT_AND_IMPACT_REVIEW_REQUIRED"
    else:
        verdict = "NO_C_ONLY_REPRODUCIBLE_HEAP_CORRUPTION"

    result = {
        "schema": "libnvvm-c-only-same-program-causal-km1/v1",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "research_question": (
            "Does exact libNVVM 13.5.79 corrupt native heap state when its documented "
            "thread-safe API is used to compile one live nvvmProgram concurrently?"
        ),
        "security_caveat": (
            "A reproducible memory-safety failure is not promoted without a supported same-handle "
            "contract and a realistic attacker-controlled protected effect."
        ),
        "product_identity": identity,
        "binary_identity": binary_identity,
        "specs": [asdict(spec) for spec in specs],
        "controls_pass": controls_pass,
        "outcomes": outcomes,
        "assessments": assessments,
        "technical_candidates": candidates,
        "verdict": verdict,
        "runs": runs,
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "verdict": verdict,
                "controls_pass": controls_pass,
                "identity_matches": identity["matches_expected"],
                "technical_candidates": candidates,
                "output": str(output),
            },
            indent=2,
            sort_keys=True,
        ),
        flush=True,
    )
    return 5 if verdict in {"PRODUCT_IDENTITY_MISMATCH", "CONTROL_FAILURE_HARNESS_INVALID"} else 0


if __name__ == "__main__":
    raise SystemExit(main())
