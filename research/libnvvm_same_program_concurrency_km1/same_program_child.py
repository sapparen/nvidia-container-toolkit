"""Child-side process-isolated same-program and separate-program test cases."""
from __future__ import annotations

import concurrent.futures
import json
import sys
import threading
import time
from collections import Counter
from typing import Any, Callable, Sequence

from nvvm_api import NVVM, NVVM_SUCCESS, program_state, rc_name


def call_record(op: str, rc: int, started: int, index: int) -> dict[str, Any]:
    return {"op": op, "thread_index": index, "rc": rc, "rc_name": rc_name(rc),
            "elapsed_ns": time.monotonic_ns() - started}


def run_threads(operations: Sequence[Callable[[], tuple[str, int]]], use_mutex: bool) -> list[dict[str, Any]]:
    barrier = threading.Barrier(len(operations) + 1)
    lock = threading.Lock()

    def worker(index: int, operation: Callable[[], tuple[str, int]]) -> dict[str, Any]:
        barrier.wait(timeout=60)
        started = time.monotonic_ns()
        if use_mutex:
            with lock:
                op, rc = operation()
        else:
            op, rc = operation()
        return call_record(op, rc, started, index)

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(operations)) as pool:
        futures = [pool.submit(worker, i, op) for i, op in enumerate(operations)]
        barrier.wait(timeout=60)
        return [future.result(timeout=180) for future in futures]


def same_program_iteration(api: NVVM, mode: str, workers: int) -> dict[str, Any]:
    program = api.create_program()
    calls: list[dict[str, Any]] = []
    expect_result = False
    try:
        if mode == "single_compile":
            started = time.monotonic_ns(); calls = [call_record("compile", api.compile(program), started, 0)]
            expect_result = True
        elif mode == "single_verify":
            started = time.monotonic_ns(); calls = [call_record("verify", api.verify(program), started, 0)]
        elif mode in {"serial_compile", "serial_verify"}:
            op = "compile" if mode.endswith("compile") else "verify"
            for index in range(workers):
                started = time.monotonic_ns()
                rc = api.compile(program) if op == "compile" else api.verify(program)
                calls.append(call_record(op, rc, started, index))
            expect_result = op == "compile"
        elif mode in {"serial_mixed_vc", "serial_mixed_cv"}:
            order = ("verify", "compile") if mode.endswith("vc") else ("compile", "verify")
            for index, op in enumerate(order):
                started = time.monotonic_ns()
                rc = api.compile(program) if op == "compile" else api.verify(program)
                calls.append(call_record(op, rc, started, index))
            expect_result = True
        elif mode in {"mutex_compile", "concurrent_compile"}:
            operations = [lambda p=program: ("compile", api.compile(p)) for _ in range(workers)]
            calls = run_threads(operations, mode.startswith("mutex_")); expect_result = True
        elif mode in {"mutex_verify", "concurrent_verify"}:
            operations = [lambda p=program: ("verify", api.verify(p)) for _ in range(workers)]
            calls = run_threads(operations, mode.startswith("mutex_"))
        elif mode in {"mutex_mixed", "concurrent_mixed"}:
            operations: list[Callable[[], tuple[str, int]]] = []
            for index in range(workers):
                if index % 2 == 0:
                    operations.append(lambda p=program: ("compile", api.compile(p))); expect_result = True
                else:
                    operations.append(lambda p=program: ("verify", api.verify(p)))
            calls = run_threads(operations, mode.startswith("mutex_"))
        else:
            raise ValueError(f"unsupported mode: {mode}")
        state = program_state(api, program, expect_result)
        call_success = all(call["rc"] == NVVM_SUCCESS for call in calls)
        return {"mode": mode, "workers": workers, "calls": calls, "state": state,
                "call_success": call_success, "ok": call_success and state["result_valid"]}
    finally:
        destroy_rc = program.destroy()
        if destroy_rc != NVVM_SUCCESS and sys.exc_info()[0] is None:
            raise RuntimeError(f"nvvmDestroyProgram: {rc_name(destroy_rc)}")


def separate_program_iteration(api: NVVM, mode: str, workers: int) -> dict[str, Any]:
    programs = [api.create_program() for _ in range(workers)]
    try:
        operations: list[Callable[[], tuple[str, int]]] = []
        expected: list[bool] = []
        for index, program in enumerate(programs):
            compile_op = mode == "separate_compile" or (mode == "separate_mixed" and index % 2 == 0)
            if compile_op:
                operations.append(lambda p=program: ("compile", api.compile(p))); expected.append(True)
            else:
                operations.append(lambda p=program: ("verify", api.verify(p))); expected.append(False)
        calls = run_threads(operations, False)
        states = [program_state(api, p, expect) for p, expect in zip(programs, expected, strict=True)]
        call_success = all(call["rc"] == NVVM_SUCCESS for call in calls)
        return {"mode": mode, "workers": workers, "calls": calls, "states": states,
                "call_success": call_success,
                "ok": call_success and all(state["result_valid"] for state in states)}
    finally:
        failures = [program.destroy() for program in programs]
        if any(rc != NVVM_SUCCESS for rc in failures) and sys.exc_info()[0] is None:
            raise RuntimeError(f"destroy failures: {failures}")


def summarize(mode: str, workers: int, records: list[dict[str, Any]]) -> dict[str, Any]:
    rcs: Counter[str] = Counter(); semantic: set[str] = set(); results: set[str] = set(); targets: set[str] = set()
    failures: list[dict[str, Any]] = []
    for iteration, record in enumerate(records):
        for call in record.get("calls", []):
            rcs[call.get("rc_name", "MISSING")] += 1
        states = record.get("states") or [record.get("state", {})]
        for state in states:
            if state.get("result_length", 0):
                semantic.add(state.get("semantic_sha256", "")); results.add(state.get("result_sha256", ""))
                if state.get("target"): targets.add(state["target"])
        if not record.get("ok"):
            failures.append({"iteration": iteration, "record": record})
    return {
        "mode": mode, "workers": workers, "iterations": len(records), "all_ok": not failures,
        "failure_count": len(failures), "call_rc_histogram": dict(sorted(rcs.items())),
        "semantic_sha256": sorted(filter(None, semantic)), "result_sha256": sorted(filter(None, results)),
        "targets": sorted(targets), "sample": records[0] if records else None, "failures": failures[:10],
    }


def run_child(library: str, mode: str, workers: int, iterations: int) -> int:
    api = NVVM(library); records: list[dict[str, Any]] = []
    for _ in range(iterations):
        records.append(
            separate_program_iteration(api, mode, workers)
            if mode.startswith("separate_") else same_program_iteration(api, mode, workers)
        )
    payload = summarize(mode, workers, records)
    print(json.dumps(payload, sort_keys=True, separators=(",", ":")), flush=True)
    return 0 if payload["all_ok"] else 3
