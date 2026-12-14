#!/usr/bin/env python3
"""Bounded exact-release libNVVM 13.5.79 parser/compiler probe.

This is a research harness, not an exploit. It retrieves the NVIDIA package from
NVIDIA's Ubuntu repository, verifies the repository-published SHA-256, extracts
without installing, and runs each input in a fresh resource-limited subprocess.
"""
from __future__ import annotations

import argparse
import ctypes
import gzip
import hashlib
import json
import os
import random
import re
import resource
import shutil
import subprocess
import sys
import time
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

TARGET_PACKAGE = "libnvvm-13-5"
TARGET_VERSION = "13.5.79-1"
REPO = "https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2404/x86_64"
MAX_INPUT = 1 << 20
MAX_LOG = 32 << 20
MAX_RESULT = 64 << 20
MEM_LIMIT = 4 << 30
CHILD_TIMEOUT = 15

DATA_LAYOUT = b'target datalayout = "e-p:64:64:64-i1:8:8-i8:8:8-i16:16:16-i32:32:32-i64:64:64-i128:128:128-f32:32:32-f64:64:64-v16:16:16-v32:32:32-v64:64:64-v128:128:128-n16:32:64"\n'
MODULE_PREFIX = b'source_filename = "case.ll"\n' + DATA_LAYOUT + b'target triple = "nvptx64-nvidia-cuda"\n'
VERSION_METADATA = b'!nvvmir.version = !{!9000}\n!9000 = !{i32 2, i32 0, i32 3, i32 1}\n'
VALID_SIMPLE = MODULE_PREFIX + b'define void @kernel() {\nentry:\n  ret void\n}\n' + VERSION_METADATA
VALID_TYPED = MODULE_PREFIX + b'define void @kernel() {\nentry:\n  ret void\n}\n!nvvm.annotations = !{!0}\n!0 = !{void ()* @kernel, !"kernel", i32 1}\n' + VERSION_METADATA
# Opaque pointers are a matched negative control for compute_75; NVIDIA documents them for Blackwell+ only.
VALID_OPAQUE = MODULE_PREFIX + b'define void @kernel() {\nentry:\n  ret void\n}\n!nvvm.annotations = !{!0}\n!0 = !{ptr @kernel, !"kernel", i32 1}\n' + VERSION_METADATA


@dataclass
class Case:
    name: str
    family: str
    data: bytes


@dataclass
class Run:
    case: str
    family: str
    action: str
    returncode: int | None
    signal: int | None
    timeout: bool
    seconds: float
    parsed: dict[str, Any] | None
    stdout_tail: str
    stderr_tail: str
    anomaly: bool
    reason: str


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def get(url: str, path: Path, cap: int) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "bounded-libnvvm-research/1.0"})
    path.parent.mkdir(parents=True, exist_ok=True)
    total = 0
    with urllib.request.urlopen(req, timeout=120) as r, path.open("wb") as f:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > cap:
                raise RuntimeError(f"download cap exceeded for {url}")
            f.write(chunk)


def package_stanza(text: str) -> dict[str, str]:
    for raw in text.split("\n\n"):
        fields: dict[str, str] = {}
        for line in raw.splitlines():
            if ": " in line:
                k, v = line.split(": ", 1)
                fields[k] = v
        if fields.get("Package") == TARGET_PACKAGE and fields.get("Version") == TARGET_VERSION and fields.get("Architecture") == "amd64":
            return fields
    raise RuntimeError(f"{TARGET_PACKAGE}={TARGET_VERSION} amd64 missing from NVIDIA Packages.gz")


def acquire(work: Path, out: Path) -> tuple[Path, dict[str, Any]]:
    pkg_index = work / "Packages.gz"
    get(f"{REPO}/Packages.gz", pkg_index, 32 << 20)
    stanza = package_stanza(gzip.decompress(pkg_index.read_bytes()).decode("utf-8", "replace"))
    filename = stanza["Filename"]
    expected_sha = stanza["SHA256"].lower()
    expected_size = int(stanza["Size"])
    deb = work / Path(filename).name
    get(f"{REPO}/{filename}", deb, 128 << 20)
    actual_sha = sha256(deb)
    if deb.stat().st_size != expected_size:
        raise RuntimeError(f"package size mismatch {deb.stat().st_size} != {expected_size}")
    if actual_sha != expected_sha:
        raise RuntimeError(f"package SHA-256 mismatch {actual_sha} != {expected_sha}")
    root = work / "root"
    subprocess.run(["dpkg-deb", "-x", str(deb), str(root)], check=True, timeout=120)
    libs = sorted(p for p in root.rglob("libnvvm.so*") if p.is_file())
    if not libs:
        raise RuntimeError("libnvvm.so not found in exact package")
    # Prefer the versioned regular file over a symlink.
    lib = sorted(libs, key=lambda p: (p.is_symlink(), len(p.name), p.name))[0]
    meta = {
        "repository": REPO,
        "package": TARGET_PACKAGE,
        "version": TARGET_VERSION,
        "filename": filename,
        "package_sha256_repository": expected_sha,
        "package_sha256_actual": actual_sha,
        "package_size_repository": expected_size,
        "package_size_actual": deb.stat().st_size,
        "library_relative_path": str(lib.relative_to(root)),
        "library_sha256": sha256(lib),
        "library_size": lib.stat().st_size,
        "package_fields": {k: stanza.get(k) for k in ("Package", "Version", "Architecture", "Depends", "Description")},
    }
    (out / "acquisition.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")
    return lib, meta


def configure(lib: ctypes.CDLL) -> None:
    P = ctypes.c_void_p
    lib.nvvmCreateProgram.argtypes = [ctypes.POINTER(P)]; lib.nvvmCreateProgram.restype = ctypes.c_int
    lib.nvvmDestroyProgram.argtypes = [ctypes.POINTER(P)]; lib.nvvmDestroyProgram.restype = ctypes.c_int
    lib.nvvmAddModuleToProgram.argtypes = [P, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p]; lib.nvvmAddModuleToProgram.restype = ctypes.c_int
    lib.nvvmVerifyProgram.argtypes = [P, ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]; lib.nvvmVerifyProgram.restype = ctypes.c_int
    lib.nvvmCompileProgram.argtypes = [P, ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]; lib.nvvmCompileProgram.restype = ctypes.c_int
    lib.nvvmGetProgramLogSize.argtypes = [P, ctypes.POINTER(ctypes.c_size_t)]; lib.nvvmGetProgramLogSize.restype = ctypes.c_int
    lib.nvvmGetProgramLog.argtypes = [P, ctypes.c_void_p]; lib.nvvmGetProgramLog.restype = ctypes.c_int
    lib.nvvmGetCompiledResultSize.argtypes = [P, ctypes.POINTER(ctypes.c_size_t)]; lib.nvvmGetCompiledResultSize.restype = ctypes.c_int
    lib.nvvmGetCompiledResult.argtypes = [P, ctypes.c_void_p]; lib.nvvmGetCompiledResult.restype = ctypes.c_int
    lib.nvvmVersion.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int)]; lib.nvvmVersion.restype = ctypes.c_int
    if hasattr(lib, "nvvmIRVersion"):
        lib.nvvmIRVersion.argtypes = [ctypes.POINTER(ctypes.c_int)] * 4; lib.nvvmIRVersion.restype = ctypes.c_int
    if hasattr(lib, "nvvmGetErrorString"):
        lib.nvvmGetErrorString.argtypes = [ctypes.c_int]; lib.nvvmGetErrorString.restype = ctypes.c_char_p


def errstr(lib: ctypes.CDLL, rc: int) -> str:
    try:
        p = lib.nvvmGetErrorString(rc) if hasattr(lib, "nvvmGetErrorString") else None
        return p.decode("utf-8", "replace") if p else f"nvvmResult({rc})"
    except Exception:
        return f"nvvmResult({rc})"


def log_text(lib: ctypes.CDLL, prog: ctypes.c_void_p) -> str:
    n = ctypes.c_size_t()
    rc = int(lib.nvvmGetProgramLogSize(prog, ctypes.byref(n)))
    if rc != 0:
        return f"<log-size rc={rc}>"
    if n.value == 0:
        return ""
    if n.value > MAX_LOG:
        return f"<log-size {n.value} exceeds cap>"
    b = ctypes.create_string_buffer(n.value)
    rc = int(lib.nvvmGetProgramLog(prog, b))
    return bytes(b.raw[:n.value]).rstrip(b"\0").decode("utf-8", "replace") if rc == 0 else f"<log rc={rc}>"


def child(args: argparse.Namespace) -> int:
    resource.setrlimit(resource.RLIMIT_AS, (MEM_LIMIT, MEM_LIMIT))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 11))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_RESULT, MAX_RESULT))
    data = Path(args.input).read_bytes()
    if len(data) > MAX_INPUT:
        raise RuntimeError("input cap exceeded")
    lib = ctypes.CDLL(str(Path(args.lib).resolve()), mode=getattr(os, "RTLD_LOCAL", 0))
    configure(lib)
    major = ctypes.c_int(); minor = ctypes.c_int()
    result: dict[str, Any] = {"action": args.action, "input_size": len(data), "version_rc": int(lib.nvvmVersion(ctypes.byref(major), ctypes.byref(minor))), "api_version": [major.value, minor.value]}
    if hasattr(lib, "nvvmIRVersion"):
        a = ctypes.c_int(); b = ctypes.c_int(); c = ctypes.c_int(); d = ctypes.c_int()
        result["ir_version_rc"] = int(lib.nvvmIRVersion(ctypes.byref(a), ctypes.byref(b), ctypes.byref(c), ctypes.byref(d)))
        result["ir_version"] = [a.value, b.value, c.value, d.value]
    prog = ctypes.c_void_p()
    result["create_rc"] = int(lib.nvvmCreateProgram(ctypes.byref(prog)))
    if result["create_rc"] != 0:
        print(json.dumps(result, sort_keys=True)); return 0
    # NVIDIA's official text-IR sample allocates and passes the trailing NUL byte.
    module_size = len(data) + 1
    raw = ctypes.create_string_buffer(module_size)
    if data:
        ctypes.memmove(raw, data, len(data))
    result["module_size_with_nul"] = module_size
    try:
        add = int(lib.nvvmAddModuleToProgram(prog, ctypes.cast(raw, ctypes.c_void_p), module_size, b"case.ll"))
        result.update(add_rc=add, add_error=errstr(lib, add), log_after_add=log_text(lib, prog))
        if add != 0:
            print(json.dumps(result, sort_keys=True)); return 0
        if args.action == "verify":
            rc = int(lib.nvvmVerifyProgram(prog, 0, None))
            result.update(verify_rc=rc, verify_error=errstr(lib, rc), log=log_text(lib, prog))
        else:
            values = [b"-arch=compute_75", f"-opt={args.opt}".encode()]
            opts = (ctypes.c_char_p * len(values))(*values)
            rc = int(lib.nvvmCompileProgram(prog, len(values), opts))
            result.update(compile_rc=rc, compile_error=errstr(lib, rc), log=log_text(lib, prog))
            if rc == 0:
                n = ctypes.c_size_t(); src = int(lib.nvvmGetCompiledResultSize(prog, ctypes.byref(n)))
                result.update(result_size_rc=src, result_size=n.value)
                if src == 0 and 0 < n.value <= MAX_RESULT:
                    buf = ctypes.create_string_buffer(n.value)
                    grc = int(lib.nvvmGetCompiledResult(prog, buf))
                    result.update(result_get_rc=grc, result_sha256=hashlib.sha256(bytes(buf.raw[:n.value])).hexdigest() if grc == 0 else None)
        print(json.dumps(result, sort_keys=True)); return 0
    finally:
        lib.nvvmDestroyProgram(ctypes.byref(prog))


def cases() -> list[Case]:
    out = [
        Case("control-valid-simple", "control", VALID_SIMPLE),
        Case("control-expected-invalid-opaque-compute75", "control", VALID_OPAQUE),
        Case("control-valid-typed-metadata", "control", VALID_TYPED),
        Case("control-invalid-syntax", "control", b"not LLVM IR\n"),
        Case("control-empty", "control", b""),
    ]
    base = VALID_TYPED
    for n in (1, 2, 4, 8, 16, 32, 64, 96, len(base)//2, len(base)-2, len(base)-1):
        out.append(Case(f"truncate-{n}", "truncation", base[:n]))
    for p in (0, 1, 8, 32, len(base)//2, len(base)-1, len(base)):
        out.append(Case(f"nul-{p}", "nul", base[:p] + b"\0" + base[p:]))
    for width in (0, 1, 3, 65535, 2147483647, 4294967295):
        out.append(Case(f"vector-{width}", "numeric", f'target triple = "nvptx64-nvidia-cuda"\n@g = global <{width} x i8> zeroinitializer\n'.encode()))
    for space in (-1, 0, 5, 100, 101, 2147483647, 4294967295):
        out.append(Case(f"addrspace-{space}", "numeric", f'target triple = "nvptx64-nvidia-cuda"\n@g = addrspace({space}) global i32 0\n'.encode()))
    for depth in (8, 32, 128, 256, 512):
        ty = "i8"
        for _ in range(depth): ty = f"[1 x {ty}]"
        data = f'target triple = "nvptx64-nvidia-cuda"\n@g = global {ty} zeroinitializer\n'.encode()
        if len(data) <= MAX_INPUT: out.append(Case(f"nested-array-{depth}", "nesting", data))
    for count in (1, 16, 128, 512, 2048):
        refs = ", ".join(f"!{i}" for i in range(count))
        nodes = "\n".join(f'!{i} = !{{void ()* @kernel, !"kernel", i32 1}}' for i in range(count))
        data = MODULE_PREFIX + b'define void @kernel() { ret void }\n' + f"!nvvm.annotations = !{{{refs}}}\n{nodes}\n".encode() + VERSION_METADATA
        if len(data) <= MAX_INPUT: out.append(Case(f"metadata-{count}", "metadata", data))
    for n in (256, 4096, 65536, 262144):
        out.append(Case(f"symbol-{n}", "long-token", b'target triple = "nvptx64-nvidia-cuda"\ndefine void @' + b"k"*n + b'() { ret void }\n'))
    for n in (4096, 65536, 262144):
        out.append(Case(f"comment-{n}", "long-line", VALID_SIMPLE + b";" + b"A"*n + b"\n"))
    out.extend([
        Case("metadata-unresolved", "metadata", VALID_OPAQUE.replace(b"!{!0}", b"!{!999999999}")),
        Case("metadata-cycle", "metadata", b'target triple = "nvptx64-nvidia-cuda"\n!0 = !{!0}\n'),
        Case("duplicate-definition", "linkage", VALID_SIMPLE + b'define void @kernel() { ret void }\n'),
        Case("invalid-utf8", "encoding", b'target triple = "nvptx64-nvidia-cuda"\ndefine void @\xff\xfe() { ret void }\n'),
        Case("deep-parentheses", "nesting", b'target triple = "nvptx64-nvidia-cuda"\n' + b"("*262144 + b")"*262144),
        Case("huge-integer", "numeric", b'target triple = "nvptx64-nvidia-cuda"\ndefine i64 @f() { ret i64 ' + b"9"*262144 + b' }\n'),
    ])
    rng = random.Random(0x4E56564D13579)
    tokens = [b"i1", b"i8", b"i32", b"i64", b"ptr", b"void", b"addrspace", b"metadata", b"null", b"undef", b"poison", b"4294967295", b"-2147483648", b"!999999999"]
    for i in range(160):
        d = bytearray(base); op = i % 5
        if op == 0:
            for _ in range(1 + rng.randrange(8)):
                p = rng.randrange(len(d)); d[p] ^= 1 << rng.randrange(8)
        elif op == 1:
            a = rng.randrange(len(d)); del d[a:min(len(d), a+1+rng.randrange(32))]
        elif op == 2:
            p = rng.randrange(len(d)+1); d[p:p] = rng.choice(tokens)
        elif op == 3:
            a = rng.randrange(len(d)); b = min(len(d), a+1+rng.randrange(64)); p = rng.randrange(len(d)+1); d[p:p] = d[a:b]
        else:
            d = bytearray(re.sub(rb"\bi32\b", rng.choice(tokens), bytes(d), count=1))
        out.append(Case(f"mutation-{i:03d}", "deterministic-mutation", bytes(d)))
    return out


def limits() -> None:
    resource.setrlimit(resource.RLIMIT_AS, (MEM_LIMIT, MEM_LIMIT))
    resource.setrlimit(resource.RLIMIT_CPU, (11, 12))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def run_one(script: Path, lib: Path, case: Case, action: str, path: Path, opt: int = 0) -> Run:
    cmd = [sys.executable, str(script), "--child", "--lib", str(lib), "--input", str(path), "--action", action, "--opt", str(opt)]
    env = os.environ.copy(); env["LD_LIBRARY_PATH"] = str(lib.parent) + (":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else ""); env["CUDA_CACHE_DISABLE"] = "1"
    start = time.monotonic(); timeout = False
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=CHILD_TIMEOUT, env=env, preexec_fn=limits)
        rc = p.returncode; so = p.stdout.decode("utf-8", "replace"); se = p.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as e:
        timeout = True; rc = None
        so = (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else str(e.stdout or "")
        se = (e.stderr or b"").decode("utf-8", "replace") if isinstance(e.stderr, bytes) else str(e.stderr or "")
    parsed = None
    for line in reversed([x for x in so.splitlines() if x.strip()]):
        try:
            value = json.loads(line)
            if isinstance(value, dict): parsed = value; break
        except json.JSONDecodeError: pass
    sig = -rc if rc is not None and rc < 0 else None
    anomaly, reason = False, "ordinary-api-result"
    if timeout: anomaly, reason = True, "timeout"
    elif sig is not None: anomaly, reason = True, f"signal-{sig}"
    elif rc != 0: anomaly, reason = True, f"exit-{rc}"
    elif parsed is None: anomaly, reason = True, "missing-json"
    return Run(case.name, case.family, action, rc, sig, timeout, round(time.monotonic()-start, 6), parsed, so[-4000:], se[-8000:], anomaly, reason)


def command(cmd: list[str], env: dict[str, str] | None = None) -> str:
    try:
        p = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, env=env)
        return f"$ {' '.join(cmd)}\nexit={p.returncode}\n{p.stdout}\n"
    except Exception as e:
        return f"$ {' '.join(cmd)}\nERROR {type(e).__name__}: {e}\n"


def orchestrate(args: argparse.Namespace) -> int:
    work = Path(args.work).resolve(); out = Path(args.output).resolve()
    shutil.rmtree(work, ignore_errors=True); work.mkdir(parents=True); out.mkdir(parents=True, exist_ok=True)
    summary: dict[str, Any] = {"instruction_version": "v2.0-KM1", "target": f"{TARGET_PACKAGE}={TARGET_VERSION}", "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "reportable_finding": False, "report_folder_created": False}
    try:
        lib, acquisition = acquire(work, out)
        env = os.environ.copy(); env["LD_LIBRARY_PATH"] = str(lib.parent)
        (out / "binary-inspection.txt").write_text(command(["dpkg-deb", "-I", str(next(work.glob("*.deb")))]) + command(["sha256sum", str(lib)]) + command(["file", str(lib)]) + command(["ldd", str(lib)], env) + command(["readelf", "-n", str(lib)]))
        all_cases = cases(); cdir = work / "cases"; cdir.mkdir()
        results: list[Run] = []; candidates: list[dict[str, Any]] = []; valid_controls: list[str] = []
        for i, c in enumerate(all_cases):
            p = cdir / f"{i:04d}.bin"; p.write_bytes(c.data)
            vr = run_one(Path(__file__).resolve(), lib, c, "verify", p); results.append(vr)
            if vr.anomaly: candidates.append({"case": c.name, "family": c.family, "action": "verify", "initial": asdict(vr), "index": i})
            if vr.parsed and vr.parsed.get("verify_rc") == 0:
                if c.name in {"control-valid-simple", "control-valid-typed-metadata"}:
                    valid_controls.append(c.name)
                for opt in (0, 3):
                    cr = run_one(Path(__file__).resolve(), lib, c, "compile", p, opt); cr.action = f"compile-opt{opt}"; results.append(cr)
                    if cr.anomaly: candidates.append({"case": c.name, "family": c.family, "action": cr.action, "initial": asdict(cr), "index": i})
        with (out / "executions-initial.jsonl").open("w") as f:
            for x in results:
                f.write(json.dumps(asdict(x), sort_keys=True) + "\n")
        (out / "positive-control-diagnostics.json").write_text(
            json.dumps([asdict(x) for x in results if x.family == "control"], indent=2, sort_keys=True) + "\n"
        )
        if not valid_controls:
            raise RuntimeError("positive-control failure: no nominal module verified")
        reproduced = []
        for cand in candidates:
            c = all_cases[cand["index"]]; p = cdir / f"{cand['index']:04d}.bin"; action = "compile" if cand["action"].startswith("compile") else "verify"; opt = 3 if cand["action"] == "compile-opt3" else 0
            replay = [run_one(Path(__file__).resolve(), lib, c, action, p, opt) for _ in range(3)]
            cand["replays"] = [asdict(x) for x in replay]
            cand["reproduced_3_of_3"] = all(x.anomaly and x.reason == cand["initial"]["reason"] for x in replay)
            if cand["reproduced_3_of_3"]:
                reproduced.append(cand); d = out / "candidate-inputs"; d.mkdir(exist_ok=True); (d / f"{c.name}.bin").write_bytes(c.data)
        with (out / "executions.jsonl").open("w") as f:
            for x in results: f.write(json.dumps(asdict(x), sort_keys=True) + "\n")
        (out / "candidate-replays.json").write_text(json.dumps(candidates, indent=2, sort_keys=True) + "\n")
        summary.update(status="COMPLETE_NO_VALIDATED_REPORTABLE_FINDING" if not reproduced else "DETERMINISTIC_PROCESS_ANOMALY_REQUIRES_MEMORY_CORRUPTION_AND_AUTHORITY_VALIDATION", acquisition=acquisition, case_count=len(all_cases), execution_count=len(results), positive_controls=valid_controls, initial_anomaly_count=len(candidates), reproduced_anomaly_count=len(reproduced), reproduced_anomalies=[{"case": x["case"], "action": x["action"], "reason": x["initial"]["reason"]} for x in reproduced], scope_changed_demonstrated=False, protected_authority_compromised=False)
    except Exception as e:
        import traceback
        summary.update(status="TEST_BLOCKED", blocker=f"{type(e).__name__}: {e}", traceback=traceback.format_exc())
    summary["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    summary["next_point"] = "A reproduced process anomaly is only a candidate. Minimize it, prove a corruption primitive, and demonstrate a realistic separate-authority consumer before any report. Otherwise close this root and move to a distinct Tier 1/Tier 2 surface."
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def main() -> int:
    p = argparse.ArgumentParser(); p.add_argument("--child", action="store_true"); p.add_argument("--lib"); p.add_argument("--input"); p.add_argument("--action", choices=["verify", "compile"], default="verify"); p.add_argument("--opt", type=int, choices=[0, 3], default=0); p.add_argument("--work", default="/tmp/libnvvm-13579"); p.add_argument("--output", default="research-output/libnvvm-13579")
    args = p.parse_args()
    return child(args) if args.child else orchestrate(args)


if __name__ == "__main__":
    raise SystemExit(main())
