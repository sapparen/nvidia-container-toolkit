#!/usr/bin/env python3
"""Bounded libNVVM __nvvm_reflect constant-operand research harness.

Only researcher-owned processes and syntactically constructed NVVM IR are used.
Every case is isolated in a subprocess. A clean canary is compiled before and
after every surviving test case in the same process. Native crashes are recorded
separately and are never treated as a reportable protected effect by themselves.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import resource
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Iterable

NVVM_SUCCESS = 0
EXPECTED_PACKAGE_VERSION = "13.5.79"
EXPECTED_LIBRARY_SHA256 = "2ed123395ddb65aa20403f84dce922d5a0951bbe40d5b57fd42a9cb842665bde"
EXPECTED_BUILD_ID = "e2cc09f0519aeb9e6a41767b1a98c4fe1161810f"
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
NVVM_64_DATA_LAYOUT = (
    "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-"
    "i64:64:64-i128:128:128-f32:32:32-f64:64:64-v16:16:16-"
    "v32:32:32-v64:64-v128:128-n16:32:64"
)
ARCH = "compute_100"
MARKER = "NVVM_REFLECT_RESEARCH_MARKER_7E21D6A1"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_text(data: bytes, limit: int = 1600) -> str:
    return data[:limit].decode("utf-8", errors="replace")


def normalize_ptx(text: str) -> str:
    normalized: list[str] = []
    for raw_line in text.replace("\r\n", "\n").split("\n"):
        line = raw_line.split("//", 1)[0].strip()
        if not line or line.startswith(".file"):
            continue
        normalized.append(re.sub(r"\s+", " ", line))
    return "\n".join(normalized)


def extract_target(text: str) -> str | None:
    for line in text.splitlines():
        match = re.match(r"\s*\.target\s+([^\s,]+)", line)
        if match:
            return match.group(1)
    return None


def atomic_write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def ir_c_string(name: str, value: bytes, address_space: int = 1) -> str:
    escaped = "".join(chr(byte) if 32 <= byte <= 126 and chr(byte) not in {'"', '\\'}
                      else f"\\{byte:02X}" for byte in value)
    return (
        f"@{name} = private unnamed_addr addrspace({address_space}) "
        f'constant [{len(value)} x i8] c"{escaped}", align 1'
    )


def module_prelude() -> str:
    return (
        f'target datalayout = "{NVVM_64_DATA_LAYOUT}"\n'
        'target triple = "nvptx64-nvidia-cuda"\n\n'
    )


def module_metadata(kernel: str) -> str:
    return (
        f"\n!nvvm.annotations = !{{!0}}\n"
        "!nvvmir.version = !{!1}\n"
        f'!0 = !{{ptr @{kernel}, !"kernel", i32 1}}\n'
        "!1 = !{i32 2, i32 0, i32 3, i32 2}\n"
    )


def canary_module(kernel: str = "kernel_CANARY_STABLE") -> bytes:
    return (
        module_prelude()
        + f"define void @{kernel}() {{\nentry:\n  ret void\n}}\n"
        + module_metadata(kernel)
    ).encode("utf-8")


def reflect_module(case: str) -> bytes:
    kernel = "kernel_REFLECT_" + re.sub(r"[^A-Za-z0-9_]", "_", case).upper()
    globals_text = ""
    declarations = "declare i32 @__nvvm_reflect(ptr)\n"
    helpers = ""
    argument = "ptr null"
    return_type = "i32"
    expected_value = "0"

    if case == "positive_arch":
        raw = b"__CUDA_ARCH\x00"
        globals_text = ir_c_string("reflect_key", raw) + "\n"
        argument = "ptr addrspacecast (ptr addrspace(1) @reflect_key to ptr)"
        expected_value = "1000"
    elif case == "positive_unknown":
        raw = b"UNKNOWN_KEY\x00"
        globals_text = ir_c_string("reflect_key", raw) + "\n"
        argument = "ptr addrspacecast (ptr addrspace(1) @reflect_key to ptr)"
    elif case == "null":
        argument = "ptr null"
    elif case == "undef":
        argument = "ptr undef"
    elif case == "poison":
        argument = "ptr poison"
    elif case == "addrspace_null_cast":
        argument = "ptr addrspacecast (ptr addrspace(1) null to ptr)"
    elif case == "inttoptr_one":
        argument = "ptr inttoptr (i64 1 to ptr)"
    elif case == "external_global":
        globals_text = "@external_key = external global i8\n"
        argument = "ptr @external_key"
    elif case == "external_constant":
        globals_text = "@external_key = external constant i8\n"
        argument = "ptr @external_key"
    elif case == "function_pointer":
        helpers = "define internal void @reflect_target() {\nentry:\n  ret void\n}\n"
        argument = "ptr @reflect_target"
    elif case == "function_declaration":
        helpers = "declare void @reflect_target()\n"
        argument = "ptr @reflect_target"
    elif case == "global_i8":
        globals_text = "@reflect_obj = private global i8 65, align 1\n"
        argument = "ptr @reflect_obj"
    elif case == "global_struct":
        globals_text = "@reflect_obj = private global { i32 } { i32 7 }, align 4\n"
        argument = "ptr @reflect_obj"
    elif case == "empty_cstring":
        globals_text = ir_c_string("reflect_key", b"\x00") + "\n"
        argument = "ptr addrspacecast (ptr addrspace(1) @reflect_key to ptr)"
    elif case == "unterminated_string":
        globals_text = ir_c_string("reflect_key", b"ABCD") + "\n"
        argument = "ptr addrspacecast (ptr addrspace(1) @reflect_key to ptr)"
    elif case == "zero_length_array":
        globals_text = (
            "@reflect_key = private unnamed_addr addrspace(1) "
            "constant [0 x i8] zeroinitializer, align 1\n"
        )
        argument = "ptr addrspacecast (ptr addrspace(1) @reflect_key to ptr)"
    elif case == "wrong_return_ptr":
        declarations = "declare ptr @__nvvm_reflect(ptr)\n"
        return_type = "ptr"
        expected_value = "null"
    elif case == "wrong_return_i64":
        declarations = "declare i64 @__nvvm_reflect(ptr)\n"
        return_type = "i64"
    elif case == "defined_reflect_body":
        declarations = (
            "define i32 @__nvvm_reflect(ptr %p) {\n"
            "entry:\n"
            "  ret i32 7\n"
            "}\n"
        )
        expected_value = "7"
    elif case == "zero_arguments":
        declarations = "declare i32 @__nvvm_reflect()\n"
    elif case == "two_arguments":
        declarations = "declare i32 @__nvvm_reflect(ptr, i32)\n"
    elif case == "noncall_use":
        globals_text = "@reflect_fp = internal global ptr @__nvvm_reflect\n"
    else:
        raise ValueError(f"unknown case: {case}")

    if case == "noncall_use":
        call_block = "  ret void\n"
    elif case == "zero_arguments":
        call_block = (
            "  %v = call i32 @__nvvm_reflect()\n"
            "  %cmp = icmp eq i32 %v, 0\n"
            "  br i1 %cmp, label %yes, label %no\n"
            "yes:\n  ret void\n"
            "no:\n  ret void\n"
        )
    elif case == "two_arguments":
        call_block = (
            "  %v = call i32 @__nvvm_reflect(ptr null, i32 1)\n"
            "  %cmp = icmp eq i32 %v, 0\n"
            "  br i1 %cmp, label %yes, label %no\n"
            "yes:\n  ret void\n"
            "no:\n  ret void\n"
        )
    elif return_type == "ptr":
        call_block = (
            f"  %v = call ptr @__nvvm_reflect({argument})\n"
            f"  %cmp = icmp eq ptr %v, {expected_value}\n"
            "  br i1 %cmp, label %yes, label %no\n"
            "yes:\n  ret void\n"
            "no:\n  ret void\n"
        )
    else:
        call_block = (
            f"  %v = call {return_type} @__nvvm_reflect({argument})\n"
            f"  %cmp = icmp eq {return_type} %v, {expected_value}\n"
            "  br i1 %cmp, label %yes, label %no\n"
            "yes:\n  ret void\n"
            "no:\n  ret void\n"
        )

    text = (
        module_prelude()
        + globals_text
        + declarations
        + helpers
        + f"\ndefine void @{kernel}() {{\nentry:\n"
        + call_block
        + "}\n"
        + module_metadata(kernel)
    )
    return text.encode("utf-8")


CASES = [
    "positive_arch", "positive_unknown", "null", "undef", "poison",
    "addrspace_null_cast", "inttoptr_one", "external_global",
    "external_constant", "function_pointer", "function_declaration",
    "global_i8", "global_struct", "empty_cstring", "unterminated_string",
    "zero_length_array", "wrong_return_ptr", "wrong_return_i64",
    "defined_reflect_body", "zero_arguments", "two_arguments", "noncall_use",
]


class NVVM:
    def __init__(self, library_path: str) -> None:
        mode = getattr(os, "RTLD_LOCAL", 0) | getattr(os, "RTLD_NOW", 0)
        self.lib = ctypes.CDLL(library_path, mode=mode)
        program = ctypes.c_void_p
        self.lib.nvvmCreateProgram.argtypes = [ctypes.POINTER(program)]
        self.lib.nvvmCreateProgram.restype = ctypes.c_int
        self.lib.nvvmDestroyProgram.argtypes = [ctypes.POINTER(program)]
        self.lib.nvvmDestroyProgram.restype = ctypes.c_int
        self.lib.nvvmAddModuleToProgram.argtypes = [program, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
        self.lib.nvvmAddModuleToProgram.restype = ctypes.c_int
        self.lib.nvvmVerifyProgram.argtypes = [program, ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]
        self.lib.nvvmVerifyProgram.restype = ctypes.c_int
        self.lib.nvvmCompileProgram.argtypes = [program, ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]
        self.lib.nvvmCompileProgram.restype = ctypes.c_int
        self.lib.nvvmGetCompiledResultSize.argtypes = [program, ctypes.POINTER(ctypes.c_size_t)]
        self.lib.nvvmGetCompiledResultSize.restype = ctypes.c_int
        self.lib.nvvmGetCompiledResult.argtypes = [program, ctypes.c_char_p]
        self.lib.nvvmGetCompiledResult.restype = ctypes.c_int
        self.lib.nvvmGetProgramLogSize.argtypes = [program, ctypes.POINTER(ctypes.c_size_t)]
        self.lib.nvvmGetProgramLogSize.restype = ctypes.c_int
        self.lib.nvvmGetProgramLog.argtypes = [program, ctypes.c_char_p]
        self.lib.nvvmGetProgramLog.restype = ctypes.c_int

    @staticmethod
    def option_array(options: Iterable[str]) -> tuple[Any, list[bytes]]:
        encoded = [item.encode("utf-8") for item in options]
        array_type = ctypes.c_char_p * len(encoded)
        return array_type(*encoded), encoded

    def get_log(self, prog: ctypes.c_void_p) -> tuple[int, bytes]:
        size = ctypes.c_size_t()
        rc = int(self.lib.nvvmGetProgramLogSize(prog, ctypes.byref(size)))
        if rc != NVVM_SUCCESS or size.value == 0:
            return rc, b""
        buffer = ctypes.create_string_buffer(size.value)
        rc = int(self.lib.nvvmGetProgramLog(prog, buffer))
        return rc, bytes(buffer.raw[: size.value]).rstrip(b"\x00")

    def get_result(self, prog: ctypes.c_void_p) -> tuple[int, bytes]:
        size = ctypes.c_size_t()
        rc = int(self.lib.nvvmGetCompiledResultSize(prog, ctypes.byref(size)))
        if rc != NVVM_SUCCESS or size.value == 0:
            return rc, b""
        buffer = ctypes.create_string_buffer(size.value)
        rc = int(self.lib.nvvmGetCompiledResult(prog, buffer))
        return rc, bytes(buffer.raw[: size.value]).rstrip(b"\x00")

    def compile_module(self, module: bytes, module_name: str) -> dict[str, Any]:
        started = time.monotonic_ns()
        prog = ctypes.c_void_p()
        create_rc = int(self.lib.nvvmCreateProgram(ctypes.byref(prog)))
        if create_rc != NVVM_SUCCESS:
            return {"stage": "create", "create_rc": create_rc,
                    "create_rc_name": RESULT_NAMES.get(create_rc, "UNKNOWN")}
        buffer = ctypes.create_string_buffer(module, max(1, len(module) + 1))
        options = (f"-arch={ARCH}",)
        option_array, option_storage = self.option_array(options)
        _ = option_storage
        try:
            add_rc = int(self.lib.nvvmAddModuleToProgram(
                prog, ctypes.cast(buffer, ctypes.c_char_p), len(module), module_name.encode("utf-8")))
            verify_rc = None
            compile_rc = None
            result_rc = None
            result = b""
            if add_rc == NVVM_SUCCESS:
                verify_rc = int(self.lib.nvvmVerifyProgram(prog, len(options), option_array))
                compile_rc = int(self.lib.nvvmCompileProgram(prog, len(options), option_array))
                if compile_rc == NVVM_SUCCESS:
                    result_rc, result = self.get_result(prog)
            log_rc, log = self.get_log(prog)
            ptx = result.decode("utf-8", errors="replace")
            normalized = normalize_ptx(ptx)
            return {
                "stage": "complete", "module_length": len(module), "module_sha256": sha256(module),
                "create_rc": create_rc, "add_rc": add_rc,
                "add_rc_name": RESULT_NAMES.get(add_rc, "UNKNOWN"), "verify_rc": verify_rc,
                "verify_rc_name": RESULT_NAMES.get(verify_rc, "UNKNOWN") if verify_rc is not None else None,
                "compile_rc": compile_rc,
                "compile_rc_name": RESULT_NAMES.get(compile_rc, "UNKNOWN") if compile_rc is not None else None,
                "result_rc": result_rc,
                "result_rc_name": RESULT_NAMES.get(result_rc, "UNKNOWN") if result_rc is not None else None,
                "log_rc": log_rc, "log_sha256": sha256(log), "log_length": len(log),
                "log_excerpt": safe_text(log), "result_sha256": sha256(result),
                "semantic_sha256": sha256(normalized.encode("utf-8")), "result_length": len(result),
                "target": extract_target(ptx), "marker_in_log": MARKER.encode() in log,
                "marker_in_result": MARKER.encode() in result,
                "elapsed_ns": time.monotonic_ns() - started,
            }
        finally:
            self.lib.nvvmDestroyProgram(ctypes.byref(prog))
            _ = buffer


def canary_key(record: dict[str, Any]) -> dict[str, Any]:
    return {key: record.get(key) for key in (
        "compile_rc", "result_rc", "log_sha256", "result_sha256",
        "semantic_sha256", "result_length", "target")}


def apply_child_limits() -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (35, 35))
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024 * 1024, 32 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    if os.environ.get("NVVM_REFLECT_DIAGNOSTIC_TOOL") != "1":
        limit = 3 * 1024 * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))


def run_child(library: str, case: str, output: Path) -> int:
    apply_child_limits()
    os.environ["NVVM_REFLECT_RESEARCH_MARKER"] = MARKER
    api = NVVM(library)
    pre = api.compile_module(canary_module(), "canary-stable.ll")
    attack = api.compile_module(reflect_module(case), f"reflect-{case}.ll")
    post = api.compile_module(canary_module(), "canary-stable.ll")
    record = {
        "case": case, "pre": pre, "attack": attack, "post": post,
        "pre_key": canary_key(pre), "post_key": canary_key(post),
        "post_changed": canary_key(pre) != canary_key(post),
        "marker_observed": any(bool(item.get("marker_in_log") or item.get("marker_in_result"))
                               for item in (pre, attack, post)),
    }
    atomic_write_json(output, record)
    return 0


def run_isolated(script: Path, library: str, case: str, output_dir: Path,
                 timeout_seconds: int) -> dict[str, Any]:
    child_output = output_dir / f"{case}.json"
    stdout_path = output_dir / f"{case}.stdout.txt"
    stderr_path = output_dir / f"{case}.stderr.txt"
    command = [sys.executable, str(script), "--lib", library, "--child", case,
               "--child-output", str(child_output)]
    started = time.monotonic()
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               start_new_session=True,
                               env={**os.environ, "NVVM_REFLECT_RESEARCH_MARKER": MARKER})
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stdout, stderr = process.communicate()
    stdout_path.write_bytes(stdout[:256 * 1024])
    stderr_path.write_bytes(stderr[:256 * 1024])
    child_record = None
    if child_output.is_file():
        try:
            child_record = json.loads(child_output.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            child_record = {"parse_error": repr(exc)}
    return {
        "case": case, "returncode": process.returncode, "timed_out": timed_out,
        "elapsed_seconds": round(time.monotonic() - started, 6),
        "stdout_sha256": sha256(stdout), "stdout_length": len(stdout),
        "stdout_excerpt": safe_text(stdout), "stderr_sha256": sha256(stderr),
        "stderr_length": len(stderr), "stderr_excerpt": safe_text(stderr),
        "child_record": child_record,
    }


def orchestrate(library: str, output: Path, timeout_seconds: int) -> int:
    script = Path(__file__).resolve()
    evidence_dir = output.parent / "child-evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    records = [run_isolated(script, library, case, evidence_dir, timeout_seconds) for case in CASES]
    crashes = [item["case"] for item in records
               if not item["timed_out"] and item["returncode"] not in (0, None)]
    timeouts = [item["case"] for item in records if item["timed_out"]]
    post_changes = [item["case"] for item in records
                    if isinstance(item.get("child_record"), dict)
                    and item["child_record"].get("post_changed")]
    marker_cases = [item["case"] for item in records
                    if isinstance(item.get("child_record"), dict)
                    and item["child_record"].get("marker_observed")]
    parser_rejected = []
    compile_completed = []
    for item in records:
        child = item.get("child_record")
        if not isinstance(child, dict):
            continue
        attack = child.get("attack") or {}
        if attack.get("add_rc") not in (None, NVVM_SUCCESS) or (
            attack.get("verify_rc") not in (None, NVVM_SUCCESS)
            and attack.get("compile_rc") not in (NVVM_SUCCESS,)
        ):
            parser_rejected.append(item["case"])
        if attack.get("compile_rc") is not None:
            compile_completed.append(item["case"])
    protected_effect = bool(post_changes or marker_cases)
    if protected_effect:
        verdict = "POTENTIAL_PROTECTED_EFFECT_REVIEW_REQUIRED"
        claim_status = "REVIEW_REQUIRED"
    elif crashes or timeouts:
        verdict = "CRASH_OR_TIMEOUT_ONLY_NONQUALIFYING"
        claim_status = "NO_REPORTABLE_FINDING"
    else:
        verdict = "PASS_CONTAINED_OR_REJECTED"
        claim_status = "NO_REPORTABLE_FINDING"
    result = {
        "instruction_version": "v2.0-KM1",
        "root_key": "LIBNVVM13_5_79-NVVM-REFLECT-CONSTANT-OPERAND",
        "verdict": verdict, "claim_status": claim_status,
        "metadata": {
            "package_version": EXPECTED_PACKAGE_VERSION,
            "library_path": os.path.realpath(library),
            "library_sha256": sha256(Path(library).read_bytes()),
            "expected_library_sha256": EXPECTED_LIBRARY_SHA256,
            "expected_build_id": EXPECTED_BUILD_ID,
            "architecture": ARCH, "harness_sha256": sha256(script.read_bytes()),
            "case_count": len(CASES),
        },
        "summary": {
            "completed_children": sum(1 for item in records if item["returncode"] == 0),
            "crash_cases": crashes, "timeout_cases": timeouts,
            "parser_rejected_cases": parser_rejected,
            "compile_attempted_cases": compile_completed,
            "post_canary_change_cases": post_changes,
            "marker_observed_cases": marker_cases,
            "protected_effect": protected_effect,
        },
        "interpretation": (
            "Promotion requires a reproducible protected effect on a separate later request. "
            "Crash, abort, assertion, timeout, parser rejection, and current-request failure "
            "are retained only as negative/nonqualifying evidence."
        ),
        "cases": records,
    }
    atomic_write_json(output, result)
    print(json.dumps({"verdict": verdict, "summary": result["summary"]}, indent=2))
    return 0


def emit_modules(directory: Path) -> int:
    directory.mkdir(parents=True, exist_ok=True)
    for case in CASES:
        (directory / f"{case}.ll").write_bytes(reflect_module(case))
    (directory / "canary.ll").write_bytes(canary_module())
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lib")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--child", choices=CASES)
    parser.add_argument("--child-output", type=Path)
    parser.add_argument("--emit-modules", type=Path)
    parser.add_argument("--timeout", type=int, default=55)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.emit_modules:
        return emit_modules(args.emit_modules)
    if not args.lib:
        raise SystemExit("--lib is required")
    if args.child:
        if not args.child_output:
            raise SystemExit("--child-output is required with --child")
        return run_child(args.lib, args.child, args.child_output)
    if not args.output:
        raise SystemExit("--output is required")
    actual_hash = sha256(Path(args.lib).read_bytes())
    if actual_hash != EXPECTED_LIBRARY_SHA256:
        raise SystemExit(f"library hash mismatch: expected {EXPECTED_LIBRARY_SHA256}, got {actual_hash}")
    return orchestrate(args.lib, args.output, args.timeout)


if __name__ == "__main__":
    raise SystemExit(main())
