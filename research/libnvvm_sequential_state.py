#!/usr/bin/env python3
import ctypes
import hashlib
import json
import os
import resource
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

BASE_URL = "https://developer.download.nvidia.com/compute/cuda/repos/debian13/x86_64"
PACKAGE_NAME = "libnvvm-13-5_13.5.79-1_amd64.deb"
PACKAGE_SHA256 = "908895f2ca10314633a607099077e9bdc43dd50a6eff351f642b756f6f31c638"
LIB_SHA256 = "2ed123395ddb65aa20403f84dce922d5a0951bbe40d5b57fd42a9cb842665bde"
ROOT = Path(os.environ.get("LAB_ROOT", os.environ.get("RUNNER_TEMP", "/tmp") + "/libnvvm-sequential-state"))
OUT = ROOT / "out"
EXTRACT = ROOT / "extract"
PROG = ctypes.c_void_p

IR_A = b'''source_filename = "seq-a"
target datalayout = "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-i64:64:64-i128:128:128-f32:32:32-f64:64:64-v16:16:16-v32:32:32-v64:64:64-v128:128:128-n16:32:64"
target triple = "nvptx64-nvidia-cuda"
define i32 @seq_first(i32 %a, i32 %b) {
entry:
  %sum = add i32 %a, %b
  %scaled = mul i32 %sum, 3
  ret i32 %scaled
}
!nvvmir.version = !{!0}
!0 = !{i32 2, i32 0, i32 3, i32 1}
'''

IR_B = b'''source_filename = "seq-b"
target datalayout = "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-i64:64:64-i128:128:128-f32:32:32-f64:64:64-v16:16:16-v32:32:32-v64:64:64-v128:128:128-n16:32:64"
target triple = "nvptx64-nvidia-cuda"
define i32 @seq_second(i32 %x) {
entry:
  %inc = add i32 %x, 7
  ret i32 %inc
}
!nvvmir.version = !{!0}
!0 = !{i32 2, i32 0, i32 3, i32 1}
'''

CASES = {
    "fresh_75": [("compile", ["-arch=compute_75"])],
    "fresh_90": [("compile", ["-arch=compute_90"])],
    "fresh_verify_90": [("verify", ["-arch=compute_90"]), ("compile", ["-arch=compute_90"])],
    "seq_75_90": [("compile", ["-arch=compute_75"]), ("compile", ["-arch=compute_90"])],
    "seq_90_75": [("compile", ["-arch=compute_90"]), ("compile", ["-arch=compute_75"])],
    "seq_90_90": [("compile", ["-arch=compute_90"]), ("compile", ["-arch=compute_90"])],
    "seq_bad_90": [("compile", ["-arch=SEQ_SECRET_CANARY_6B5A"]), ("compile", ["-arch=compute_90"])],
    "seq_verify_bad_90": [("verify", ["-arch=SEQ_SECRET_CANARY_6B5A"]), ("compile", ["-arch=compute_90"])],
    "compile_add_compile": [("compile", ["-arch=compute_90"]), ("add_b", []), ("compile", ["-arch=compute_90"])],
    "fresh_ab_90": [("add_b", []), ("compile", ["-arch=compute_90"])],
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def download(url: str, path: Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "libnvvm-sequential-state-km1/1"})
    with urllib.request.urlopen(req, timeout=240) as response, path.open("wb") as out:
        shutil.copyfileobj(response, out, length=1024 * 1024)


def load_api(path: str):
    lib = ctypes.CDLL(path, mode=os.RTLD_NOW | os.RTLD_LOCAL)
    lib.nvvmVersion.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int)]
    lib.nvvmVersion.restype = ctypes.c_int
    lib.nvvmCreateProgram.argtypes = [ctypes.POINTER(PROG)]
    lib.nvvmCreateProgram.restype = ctypes.c_int
    lib.nvvmDestroyProgram.argtypes = [ctypes.POINTER(PROG)]
    lib.nvvmDestroyProgram.restype = ctypes.c_int
    lib.nvvmAddModuleToProgram.argtypes = [PROG, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p]
    lib.nvvmAddModuleToProgram.restype = ctypes.c_int
    lib.nvvmVerifyProgram.argtypes = [PROG, ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]
    lib.nvvmVerifyProgram.restype = ctypes.c_int
    lib.nvvmCompileProgram.argtypes = [PROG, ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]
    lib.nvvmCompileProgram.restype = ctypes.c_int
    lib.nvvmGetCompiledResultSize.argtypes = [PROG, ctypes.POINTER(ctypes.c_size_t)]
    lib.nvvmGetCompiledResultSize.restype = ctypes.c_int
    lib.nvvmGetCompiledResult.argtypes = [PROG, ctypes.c_void_p]
    lib.nvvmGetCompiledResult.restype = ctypes.c_int
    lib.nvvmGetProgramLogSize.argtypes = [PROG, ctypes.POINTER(ctypes.c_size_t)]
    lib.nvvmGetProgramLogSize.restype = ctypes.c_int
    lib.nvvmGetProgramLog.argtypes = [PROG, ctypes.c_void_p]
    lib.nvvmGetProgramLog.restype = ctypes.c_int
    return lib


def option_array(options):
    raw = [x.encode("ascii") for x in options]
    if not raw:
        return raw, None
    return raw, (ctypes.c_char_p * len(raw))(*raw)


def add_module(lib, prog, data: bytes, name: str):
    backing = ctypes.create_string_buffer(data, len(data))
    rc = lib.nvvmAddModuleToProgram(prog, ctypes.cast(backing, ctypes.c_void_p), len(data), name.encode("ascii"))
    return rc, backing


def get_log(lib, prog):
    n = ctypes.c_size_t(0)
    size_rc = lib.nvvmGetProgramLogSize(prog, ctypes.byref(n))
    out = {"size_rc": size_rc, "size": n.value}
    if size_rc == 0 and 0 < n.value <= 16 * 1024 * 1024:
        buf = ctypes.create_string_buffer(n.value)
        get_rc = lib.nvvmGetProgramLog(prog, buf)
        raw = bytes(buf.raw)
        out.update({
            "get_rc": get_rc,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "text": raw.rstrip(b"\0").decode("utf-8", "replace")[:65536],
        })
    return out


def get_result(lib, prog):
    n = ctypes.c_size_t(0)
    size_rc = lib.nvvmGetCompiledResultSize(prog, ctypes.byref(n))
    out = {"size_rc": size_rc, "size": n.value}
    if size_rc == 0 and 0 < n.value <= 256 * 1024 * 1024:
        buf = ctypes.create_string_buffer(n.value)
        get_rc = lib.nvvmGetCompiledResult(prog, buf)
        raw = bytes(buf.raw)
        text = raw.rstrip(b"\0").decode("utf-8", "replace")
        target = next((line.strip() for line in text.splitlines() if line.strip().startswith(".target")), None)
        out.update({
            "get_rc": get_rc,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "target": target,
            "contains_seq_first": "seq_first" in text,
            "contains_seq_second": "seq_second" in text,
            "prefix": text[:512],
        })
    return out


def run_case(case_name: str, lib_path: str):
    resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
    resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    lib = load_api(lib_path)
    major, minor = ctypes.c_int(), ctypes.c_int()
    version_rc = lib.nvvmVersion(ctypes.byref(major), ctypes.byref(minor))
    prog = PROG()
    create_rc = lib.nvvmCreateProgram(ctypes.byref(prog))
    out = {
        "case": case_name,
        "version_rc": version_rc,
        "version": [major.value, minor.value],
        "create_rc": create_rc,
        "steps": [],
    }
    keepalive = []
    if create_rc != 0 or not prog.value:
        return out
    try:
        add_rc, backing = add_module(lib, prog, IR_A, "seq-a")
        keepalive.append(backing)
        out["initial_add_rc"] = add_rc
        out["initial_log"] = get_log(lib, prog)
        if add_rc != 0:
            return out
        for index, (operation, options) in enumerate(CASES[case_name]):
            step = {"index": index, "operation": operation, "options": options}
            if operation == "add_b":
                rc, backing_b = add_module(lib, prog, IR_B, "seq-b")
                keepalive.append(backing_b)
                step["rc"] = rc
                step["log"] = get_log(lib, prog)
            else:
                raw, arr = option_array(options)
                if operation == "compile":
                    rc = lib.nvvmCompileProgram(prog, len(raw), arr)
                elif operation == "verify":
                    rc = lib.nvvmVerifyProgram(prog, len(raw), arr)
                else:
                    raise ValueError(operation)
                step["rc"] = rc
                step["log"] = get_log(lib, prog)
                if operation == "compile" and rc == 0:
                    step["result"] = get_result(lib, prog)
            out["steps"].append(step)
    finally:
        out["destroy_rc"] = lib.nvvmDestroyProgram(ctypes.byref(prog))
        out["post_destroy_handle"] = prog.value
    return out


def analyze(all_runs):
    by_case = {}
    for row in all_runs:
        by_case.setdefault(row["case"], []).append(row)

    def last_success_result(case):
        results = []
        for row in by_case[case]:
            found = None
            for step in row.get("steps", []):
                if step.get("operation") == "compile" and step.get("rc") == 0 and "result" in step:
                    found = step["result"]
            results.append(found)
        return results

    summary = {"candidate": False, "checks": {}, "case_count": len(by_case), "run_count": len(all_runs)}
    fresh75 = last_success_result("fresh_75")
    fresh90 = last_success_result("fresh_90")
    seq7590 = last_success_result("seq_75_90")
    seq9075 = last_success_result("seq_90_75")
    seq9090 = last_success_result("seq_90_90")
    bad90 = last_success_result("seq_bad_90")
    verifybad90 = last_success_result("seq_verify_bad_90")
    freshab = last_success_result("fresh_ab_90")
    addseq = last_success_result("compile_add_compile")

    def hashes(rows):
        return [x.get("sha256") if x else None for x in rows]

    summary["checks"]["fresh_deterministic"] = {
        "fresh_75": hashes(fresh75),
        "fresh_90": hashes(fresh90),
        "pass": len(set(hashes(fresh75))) == 1 and None not in hashes(fresh75)
                and len(set(hashes(fresh90))) == 1 and None not in hashes(fresh90),
    }
    expected75 = fresh75[0].get("sha256") if fresh75 and fresh75[0] else None
    expected90 = fresh90[0].get("sha256") if fresh90 and fresh90[0] else None
    expectedab = freshab[0].get("sha256") if freshab and freshab[0] else None
    comparisons = {
        "seq_75_90_matches_fresh_90": all(x and x.get("sha256") == expected90 for x in seq7590),
        "seq_90_75_matches_fresh_75": all(x and x.get("sha256") == expected75 for x in seq9075),
        "seq_90_90_matches_fresh_90": all(x and x.get("sha256") == expected90 for x in seq9090),
        "invalid_then_90_matches_fresh_90": all(x and x.get("sha256") == expected90 for x in bad90),
        "invalid_verify_then_90_matches_fresh_90": all(x and x.get("sha256") == expected90 for x in verifybad90),
        "compile_add_compile_matches_fresh_ab": all(x and x.get("sha256") == expectedab for x in addseq),
    }
    summary["checks"]["sequential_equivalence"] = comparisons

    secret_residue = []
    for case in ("seq_bad_90", "seq_verify_bad_90"):
        for row in by_case[case]:
            successful_logs = [s.get("log", {}).get("text", "") for s in row.get("steps", []) if s.get("operation") == "compile" and s.get("rc") == 0]
            secret_residue.append({"case": case, "present": any("SEQ_SECRET_CANARY_6B5A" in x for x in successful_logs)})
    summary["checks"]["successful_log_secret_residue"] = secret_residue

    crashes = [r for r in all_runs if r.get("worker_returncode") not in (None, 0) or r.get("worker_timeout")]
    summary["checks"]["worker_failures"] = crashes
    state_mismatch = not all(comparisons.values())
    secret_leak = any(x["present"] for x in secret_residue)
    summary["candidate"] = bool(crashes or state_mismatch or secret_leak)
    summary["classification"] = (
        "CANDIDATE_REQUIRES_REVIEW" if summary["candidate"]
        else "NO_ANOMALY_OBSERVED"
    )
    return summary


def orchestrate():
    ROOT.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)
    package = ROOT / PACKAGE_NAME
    download(f"{BASE_URL}/{PACKAGE_NAME}", package)
    package_sha = sha256_file(package)
    if package_sha != PACKAGE_SHA256:
        raise SystemExit(f"package sha256 mismatch: {package_sha}")
    if EXTRACT.exists():
        shutil.rmtree(EXTRACT)
    EXTRACT.mkdir(parents=True)
    subprocess.run(["dpkg-deb", "-x", str(package), str(EXTRACT)], check=True)
    libs = sorted(EXTRACT.rglob("libnvvm.so.4.0.0"))
    if len(libs) != 1:
        raise SystemExit(f"expected one libnvvm.so.4.0.0, found {libs}")
    lib_path = libs[0]
    lib_sha = sha256_file(lib_path)
    if lib_sha != LIB_SHA256:
        raise SystemExit(f"library sha256 mismatch: {lib_sha}")
    control = subprocess.run(["dpkg-deb", "-f", str(package), "Package", "Version", "Architecture"], capture_output=True, text=True, check=True)
    identity = {
        "package": PACKAGE_NAME,
        "package_sha256": package_sha,
        "library_path": str(lib_path.relative_to(EXTRACT)),
        "library_sha256": lib_sha,
        "dpkg_fields": control.stdout.splitlines(),
        "workflow_sha": os.environ.get("GITHUB_SHA"),
        "workflow_ref": os.environ.get("GITHUB_REF"),
        "runner_os": os.environ.get("RUNNER_OS"),
    }
    (OUT / "identity.json").write_text(json.dumps(identity, indent=2, sort_keys=True) + "\n")

    all_runs = []
    for repeat in range(3):
        for case in CASES:
            cmd = [sys.executable, str(Path(__file__).resolve()), "--worker", case, str(lib_path)]
            try:
                cp = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
                row = {"case": case, "repeat": repeat, "worker_returncode": cp.returncode, "worker_stderr": cp.stderr[-8192:]}
                if cp.stdout.strip():
                    try:
                        row.update(json.loads(cp.stdout.strip().splitlines()[-1]))
                    except json.JSONDecodeError:
                        row["worker_stdout"] = cp.stdout[-8192:]
                all_runs.append(row)
            except subprocess.TimeoutExpired as exc:
                all_runs.append({"case": case, "repeat": repeat, "worker_timeout": True, "stdout": (exc.stdout or "")[-8192:], "stderr": (exc.stderr or "")[-8192:]})
    (OUT / "runs.json").write_text(json.dumps(all_runs, indent=2, sort_keys=True) + "\n")
    summary = analyze(all_runs)
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    (OUT / "VERDICT.txt").write_text(summary["classification"] + "\n")
    print(json.dumps({"identity": identity, "summary": summary}, indent=2, sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--worker":
        print(json.dumps(run_case(sys.argv[2], sys.argv[3]), sort_keys=True))
    else:
        orchestrate()
