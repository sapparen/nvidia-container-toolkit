#!/usr/bin/env python3
"""Exact libNVVM 13.5.79 default/-nvvm-latest isolation matrix."""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any

CORE = Path(__file__).resolve().parents[1] / "libnvvm_cross_program_state_km1"
sys.path.insert(0, str(CORE))
import cross_program_state_test as core  # noqa: E402

EXPECTED_PACKAGE_SHA256 = "908895f2ca10314633a607099077e9bdc43dd50a6eff351f642b756f6f31c638"
EXPECTED_LIBRARY_SHA256 = "2ed123395ddb65aa20403f84dce922d5a0951bbe40d5b57fd42a9cb842665bde"
EXPECTED_BUILD_ID = "e2cc09f0519aeb9e6a41767b1a98c4fe1161810f"
LAYOUT = (
    "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-"
    "i64:64:64-i128:128:128-f32:32:32-f64:64:64-v16:16:16-"
    "v32:32:32-v64:64:64-v128:128:128-n16:32:64"
)
KERNEL = "kernel_MIXED_BACKEND"
NEVER = "kernel_NEVER_PRESENT"


def module(name: str) -> bytes:
    if name == "empty-opaque":
        body = f"define void @{KERNEL}() {{\nentry:\n  ret void\n}}"
        annotation = f"ptr @{KERNEL}"
    elif name == "empty-typed":
        body = f"define void @{KERNEL}() {{\nentry:\n  ret void\n}}"
        annotation = f"void ()* @{KERNEL}"
    elif name == "memory-typed":
        body = f'''@sink = internal addrspace(1) global i32 0, align 4

define void @{KERNEL}(i32 %x) {{
entry:
  %a = mul i32 %x, 37
  %b = add i32 %a, 11
  store volatile i32 %b, i32 addrspace(1)* @sink, align 4
  ret void
}}'''
        annotation = f"void (i32)* @{KERNEL}"
    else:
        raise ValueError(name)
    return f'''target datalayout = "{LAYOUT}"
target triple = "nvptx64-nvidia-cuda"

{body}

!nvvm.annotations = !{{!0}}
!nvvmir.version = !{{!1}}
!0 = !{{{annotation}, !"kernel", i32 1}}
!1 = !{{i32 2, i32 0, i32 3, i32 2}}
'''.encode()


def cases(name: str) -> dict[str, core.Case]:
    ir = module(name)
    return {
        "default": core.Case(
            label="default", kernel=KERNEL, other_kernel=NEVER, module=ir,
            options=("-arch=compute_80", "-opt=3"),
        ),
        "latest": core.Case(
            label="latest", kernel=KERNEL, other_kernel=NEVER, module=ir,
            options=("-arch=compute_80", "-opt=3", "-nvvm-latest"),
        ),
    }


def one(summary: dict[str, Any], field: str) -> str | None:
    values = summary.get(field, [])
    return str(values[0]) if summary.get("all_ok") and len(values) == 1 else None


def select(api: core.NVVM, runs: int) -> tuple[dict[str, core.Case] | None, dict[str, Any]]:
    attempts = []
    for name in ("empty-opaque", "empty-typed", "memory-typed"):
        pair = cases(name)
        records = {m: [api.compile_case(c) for _ in range(runs)] for m, c in pair.items()}
        summaries = {m: core.summarize_baseline(r) for m, r in records.items()}
        field = None
        for candidate in ("result_sha256", "semantic_sha256", "log_sha256"):
            a, b = one(summaries["default"], candidate), one(summaries["latest"], candidate)
            if a is not None and b is not None and a != b:
                field = candidate
                break
        attempt = {"name": name, "records": records, "summaries": summaries, "field": field}
        attempts.append(attempt)
        if field and all(core.baseline_is_usable(summaries[m]) for m in pair):
            return pair, {"selected": attempt, "attempts": attempts}
    return None, {"selected": None, "attempts": attempts}


def run_pair(api: core.NVVM, a: core.Case, b: core.Case) -> list[dict[str, Any]]:
    barrier = threading.Barrier(2)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        fs = [pool.submit(api.compile_case, a, barrier), pool.submit(api.compile_case, b, barrier)]
        return [f.result(timeout=240) for f in fs]


def run_batch(api: core.NVVM, batch: list[core.Case]) -> list[dict[str, Any]]:
    barrier = threading.Barrier(len(batch))
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(batch)) as pool:
        fs = [pool.submit(api.compile_case, c, barrier) for c in batch]
        return [f.result(timeout=300) for f in fs]


def classify(record: dict[str, Any], field: str, expected: dict[str, str]) -> list[str]:
    mode = str(record.get("case"))
    if not record.get("ok"):
        return ["compile_or_result_failure"]
    problems = []
    got = record.get(field)
    if got != expected[mode]:
        problems.append("differs_from_own_serial_baseline")
    other = "latest" if mode == "default" else "default"
    if got == expected[other]:
        problems.append("matches_other_backend_baseline")
    if not record.get("own_kernel_present") or record.get("foreign_kernel_present"):
        problems.append("kernel_canary_failure")
    return problems


def annotate(records: list[dict[str, Any]], field: str, expected: dict[str, str]) -> tuple[list[dict[str, Any]], int]:
    out, total = [], 0
    for record in records:
        item = dict(record)
        item["anomalies"] = classify(record, field, expected)
        total += len(item["anomalies"])
        out.append(item)
    return out, total


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--baseline-runs", type=int, default=5)
    p.add_argument("--pair-rounds", type=int, default=40)
    p.add_argument("--same-rounds", type=int, default=10)
    p.add_argument("--contention-rounds", type=int, default=20)
    p.add_argument("--workers", type=int, default=8)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()

    metadata = {
        "package_sha256": os.environ.get("NVVM_PACKAGE_SHA256", "").lower(),
        "library_path": os.path.realpath(os.environ.get("LIBNVVM_PATH", "")),
        "library_sha256": os.environ.get("NVVM_LIB_SHA256", "").lower(),
        "elf_build_id": os.environ.get("NVVM_BUILD_ID", "").lower(),
        "github_sha": os.environ.get("GITHUB_SHA"),
        "github_run_id": os.environ.get("GITHUB_RUN_ID"),
        "runner_os": os.environ.get("RUNNER_OS"),
        "python": sys.version,
    }
    identity = {
        "package": metadata["package_sha256"] == EXPECTED_PACKAGE_SHA256,
        "library": metadata["library_sha256"] == EXPECTED_LIBRARY_SHA256,
        "build_id": metadata["elf_build_id"] == EXPECTED_BUILD_ID,
    }
    result: dict[str, Any] = {
        "schema": "libnvvm-mixed-backend-state-km1/v1",
        "instruction_version": "v2.0-KM1",
        "root_key": "LIBNVVM13_5_79-MIXED-BACKEND-PROCESS-GLOBAL-STATE-ISOLATION",
        "metadata": metadata,
        "identity_match": identity,
        "configuration": vars(args) | {"output": str(args.output)},
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    try:
        if not all(identity.values()):
            result.update(verdict="TEST_BLOCKED_IDENTITY_MISMATCH", anomaly_count=0)
        else:
            api = core.NVVM(metadata["library_path"])
            pair, baseline = select(api, args.baseline_runs)
            result["baseline"] = baseline
            if pair is None:
                result.update(verdict="NO_STABLE_BACKEND_DISCRIMINATOR", anomaly_count=0)
            else:
                selected = baseline["selected"]
                field = str(selected["field"])
                expected = {m: str(selected["summaries"][m][field][0]) for m in pair}
                result["discriminator"] = {"field": field, "expected": expected}

                serialized = []
                for r in range(args.pair_rounds):
                    order = ("default", "latest") if r % 2 == 0 else ("latest", "default")
                    for mode in order:
                        rec = api.compile_case(pair[mode]); rec.update(round=r, order=list(order)); serialized.append(rec)

                same = []
                for mode in pair:
                    for r in range(args.same_rounds):
                        records = run_pair(api, pair[mode], pair[mode])
                        for rec in records: rec.update(round=r, control_mode=mode)
                        same.extend(records)

                mixed = []
                for r in range(args.pair_rounds):
                    order = ("default", "latest") if r % 2 == 0 else ("latest", "default")
                    records = run_pair(api, pair[order[0]], pair[order[1]])
                    for rec in records: rec.update(round=r, submission_order=list(order))
                    mixed.extend(records)

                contention = []
                for r in range(args.contention_rounds):
                    modes = ["default" if (i + r) % 2 == 0 else "latest" for i in range(args.workers)]
                    records = run_batch(api, [pair[m] for m in modes])
                    for i, rec in enumerate(records): rec.update(round=r, worker=i, scheduled_mode=modes[i])
                    contention.extend(records)

                serialized, a = annotate(serialized, field, expected)
                same, b = annotate(same, field, expected)
                mixed, c = annotate(mixed, field, expected)
                contention, d = annotate(contention, field, expected)
                result["controls"] = {"serialized": {"anomaly_count": a, "records": serialized}, "same_mode": {"anomaly_count": b, "records": same}}
                result["mixed"] = {"anomaly_count": c, "records": mixed}
                result["contention"] = {"anomaly_count": d, "records": contention}
                result["anomaly_count"] = a + b + c + d
                result["verdict"] = "NON_SPECIFIC_CONTROL_ANOMALY" if a or b else "MIXED_BACKEND_ANOMALY_REQUIRES_REDUCTION" if c or d else "PASS_ISOLATED"
    except BaseException as exc:
        import traceback
        result.update(verdict="HARNESS_ERROR", anomaly_count=0, exception_type=type(exc).__name__, exception=str(exc), traceback=traceback.format_exc(limit=50))

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"verdict": result.get("verdict"), "anomaly_count": result.get("anomaly_count"), "discriminator": result.get("discriminator")}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
