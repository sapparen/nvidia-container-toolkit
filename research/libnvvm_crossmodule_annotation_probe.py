#!/usr/bin/env python3
import ctypes
import gzip
import hashlib
import json
import os
import re
import resource
import subprocess
import sys
import urllib.request
from pathlib import Path

BASE = "https://developer.download.nvidia.com/compute/cuda/repos/debian13/x86_64"
PACKAGE = "libnvvm-13-5"
VERSION = "13.5.79-1"
EXPECTED_PACKAGE_SHA256 = "908895f2ca10314633a607099077e9bdc43dd50a6eff351f642b756f6f31c638"
EXPECTED_LIBRARY_SHA256 = "2ed123395ddb65aa20403f84dce922d5a0951bbe40d5b57fd42a9cb842665bde"
ROOT = Path(os.environ.get("ROOT", Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "libnvvm-crossmodule-annotation"))
ROOT.mkdir(parents=True, exist_ok=True)
EVENTS = ROOT / "events.jsonl"

DL = (
    'target datalayout = "e-p:64:64:64-p1:64:64:64-p3:64:64:64-'
    'p4:64:64:64-p5:64:64:64-i1:8:8-i8:8:8-i16:16:16-'
    'i32:32:32-i64:64:64-i128:128:128-f32:32:32-f64:64:64-'
    'v16:16:16-v32:32:32-v64:64:64-v128:128-n16:32:64"\n'
)
TRIPLE = 'target triple = "nvptx64-nvidia-cuda"\n'
NVVMVER = '!nvvmir.version = !{!0}\n!0 = !{i32 2, i32 0, i32 3, i32 1}\n'
P1 = "i32 addrspace(1)*"
META2 = "void (i32 addrspace(1)*, i32)*"
META1 = "void (i32 addrspace(1)*)*"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def emit(kind, obj):
    rec = {"kind": kind, **obj}
    line = json.dumps(rec, sort_keys=True)
    print(line, flush=True)
    with EVENTS.open("a") as f:
        f.write(line + "\n")


def fetch(url, path):
    req = urllib.request.Request(url, headers={"User-Agent": "authorized-libnvvm-km1-research/1"})
    h = hashlib.sha256()
    size = 0
    with urllib.request.urlopen(req, timeout=180) as r, open(path, "wb") as f:
        while True:
            chunk = r.read(1024 * 1024)
            if not chunk:
                break
            f.write(chunk)
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def parse_packages(text):
    entries = []
    for raw in text.split("\n\n"):
        entry = {}
        key = None
        for line in raw.splitlines():
            if line.startswith((" ", "\t")) and key:
                entry[key] += "\n" + line[1:]
            elif ": " in line:
                key, value = line.split(": ", 1)
                entry[key] = value
        if entry:
            entries.append(entry)
    return entries


def acquire():
    packages_gz = ROOT / "Packages.gz"
    index_sha, index_size = fetch(BASE + "/Packages.gz", packages_gz)
    entries = parse_packages(gzip.decompress(packages_gz.read_bytes()).decode("utf-8", "replace"))
    matches = [e for e in entries if e.get("Package") == PACKAGE and e.get("Version") == VERSION]
    if len(matches) != 1:
        raise RuntimeError(f"expected one exact package, got {len(matches)}")
    entry = matches[0]
    deb = ROOT / Path(entry["Filename"]).name
    observed_sha, observed_size = fetch(BASE + "/" + entry["Filename"], deb)
    index_expected = entry.get("SHA256", "")
    if observed_sha != index_expected:
        raise RuntimeError(f"package index hash mismatch {observed_sha} != {index_expected}")
    if observed_sha != EXPECTED_PACKAGE_SHA256:
        raise RuntimeError(f"known package hash mismatch {observed_sha} != {EXPECTED_PACKAGE_SHA256}")
    extract = ROOT / "pkg"
    subprocess.run(["dpkg-deb", "-x", str(deb), str(extract)], check=True)
    libs = sorted(extract.rglob("libnvvm.so.4.0.0"))
    if len(libs) != 1:
        raise RuntimeError(f"expected one libnvvm.so.4.0.0, got {len(libs)}")
    lib = libs[0]
    lib_sha = sha256(lib)
    if lib_sha != EXPECTED_LIBRARY_SHA256:
        raise RuntimeError(f"known library hash mismatch {lib_sha} != {EXPECTED_LIBRARY_SHA256}")
    meta = {
        "package": PACKAGE,
        "version": VERSION,
        "filename": entry["Filename"],
        "package_sha256": observed_sha,
        "package_size": observed_size,
        "library": str(lib),
        "library_sha256": lib_sha,
        "index_sha256": index_sha,
        "index_size": index_size,
    }
    (ROOT / "artifact.json").write_text(json.dumps(meta, indent=2, sort_keys=True))
    emit("ARTIFACT", meta)
    return lib


def module_prefix():
    return DL + TRIPLE


def trusted_external():
    return (module_prefix() + f'''
@protected_ext = internal addrspace(4) constant [2 x i32] [i32 287454020, i32 1432778632], align 4

define void @trusted_helper_ext({P1} %out, i32 %selector) #0 {{
entry:
  %masked = and i32 %selector, 1
  %idx = zext i32 %masked to i64
  %ptr = getelementptr inbounds [2 x i32], [2 x i32] addrspace(4)* @protected_ext, i64 0, i64 %idx
  %value = load volatile i32, i32 addrspace(4)* %ptr, align 4
  store volatile i32 %value, {P1} %out, align 4
  ret void
}}

define void @trusted_wrapper_ext({P1} %out) {{
entry:
  call void @trusted_helper_ext({P1} %out, i32 0)
  ret void
}}

attributes #0 = {{ noinline }}
!nvvm.annotations = !{{!1}}
!1 = !{{{META1} @trusted_wrapper_ext, !"kernel", i32 1}}
''' + NVVMVER).encode()


def trusted_internal():
    return (module_prefix() + f'''
@protected_int = internal addrspace(4) constant [2 x i32] [i32 324478056, i32 610800471], align 4

define internal void @trusted_helper_int({P1} %out, i32 %selector) #0 {{
entry:
  %masked = and i32 %selector, 1
  %idx = zext i32 %masked to i64
  %ptr = getelementptr inbounds [2 x i32], [2 x i32] addrspace(4)* @protected_int, i64 0, i64 %idx
  %value = load volatile i32, i32 addrspace(4)* %ptr, align 4
  store volatile i32 %value, {P1} %out, align 4
  ret void
}}

define void @trusted_wrapper_int({P1} %out) {{
entry:
  call void @trusted_helper_int({P1} %out, i32 0)
  ret void
}}

attributes #0 = {{ noinline }}
!nvvm.annotations = !{{!1}}
!1 = !{{{META1} @trusted_wrapper_int, !"kernel", i32 1}}
''' + NVVMVER).encode()


def attacker_decl(symbol, annotate=False):
    ann = ""
    if annotate:
        ann = f'''!nvvm.annotations = !{{!1}}
!1 = !{{{META2} @{symbol}, !"kernel", i32 1}}
'''
    return (module_prefix() + f'''
declare void @{symbol}({P1}, i32)
{ann}''' + NVVMVER).encode()


def attacker_call(symbol, kernel):
    return (module_prefix() + f'''
declare void @{symbol}({P1}, i32)

define void @{kernel}({P1} %out) {{
entry:
  call void @{symbol}({P1} %out, i32 1)
  ret void
}}

!nvvm.annotations = !{{!1}}
!1 = !{{{META1} @{kernel}, !"kernel", i32 1}}
''' + NVVMVER).encode()


def attacker_owned():
    return (module_prefix() + f'''
define void @attacker_owned({P1} %out, i32 %v) {{
entry:
  store volatile i32 %v, {P1} %out, align 4
  ret void
}}
!nvvm.annotations = !{{!1}}
!1 = !{{{META2} @attacker_owned, !"kernel", i32 1}}
''' + NVVMVER).encode()


def attacker_mismatch():
    return (module_prefix() + f'''
declare void @trusted_helper_ext(i64)
!nvvm.annotations = !{{!1}}
!1 = !{{void (i64)* @trusted_helper_ext, !"kernel", i32 1}}
''' + NVVMVER).encode()


def build_cases():
    return {
        "external_baseline": [
            ("trusted-external", trusted_external(), False),
            ("attacker-decl-ext", attacker_decl("trusted_helper_ext", False), False),
        ],
        "external_cross_annotation": [
            ("trusted-external", trusted_external(), False),
            ("attacker-annotation-ext", attacker_decl("trusted_helper_ext", True), False),
        ],
        "external_cross_annotation_reverse": [
            ("attacker-annotation-ext", attacker_decl("trusted_helper_ext", True), False),
            ("trusted-external", trusted_external(), False),
        ],
        "external_call_control": [
            ("trusted-external", trusted_external(), False),
            ("attacker-call-ext", attacker_call("trusted_helper_ext", "attacker_call_ext"), False),
        ],
        "internal_baseline": [
            ("trusted-internal", trusted_internal(), False),
            ("attacker-decl-int", attacker_decl("trusted_helper_int", False), False),
        ],
        "internal_cross_annotation": [
            ("trusted-internal", trusted_internal(), False),
            ("attacker-annotation-int", attacker_decl("trusted_helper_int", True), False),
        ],
        "internal_cross_annotation_reverse": [
            ("attacker-annotation-int", attacker_decl("trusted_helper_int", True), False),
            ("trusted-internal", trusted_internal(), False),
        ],
        "internal_call_control": [
            ("trusted-internal", trusted_internal(), False),
            ("attacker-call-int", attacker_call("trusted_helper_int", "attacker_call_int"), False),
        ],
        "attacker_owned_kernel": [
            ("trusted-external", trusted_external(), False),
            ("attacker-owned", attacker_owned(), False),
        ],
        "signature_mismatch": [
            ("trusted-external", trusted_external(), False),
            ("attacker-mismatch", attacker_mismatch(), False),
        ],
        "metadata_without_definition": [
            ("attacker-annotation-ext", attacker_decl("trusted_helper_ext", True), False),
        ],
    }


def load_api(path):
    lib = ctypes.CDLL(path)
    program = ctypes.c_void_p
    lib.nvvmVersion.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int)]
    lib.nvvmVersion.restype = ctypes.c_int
    lib.nvvmCreateProgram.argtypes = [ctypes.POINTER(program)]
    lib.nvvmCreateProgram.restype = ctypes.c_int
    lib.nvvmDestroyProgram.argtypes = [ctypes.POINTER(program)]
    lib.nvvmDestroyProgram.restype = ctypes.c_int
    lib.nvvmAddModuleToProgram.argtypes = [program, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p]
    lib.nvvmAddModuleToProgram.restype = ctypes.c_int
    lib.nvvmVerifyProgram.argtypes = [program, ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]
    lib.nvvmVerifyProgram.restype = ctypes.c_int
    lib.nvvmCompileProgram.argtypes = [program, ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]
    lib.nvvmCompileProgram.restype = ctypes.c_int
    lib.nvvmGetCompiledResultSize.argtypes = [program, ctypes.POINTER(ctypes.c_size_t)]
    lib.nvvmGetCompiledResultSize.restype = ctypes.c_int
    lib.nvvmGetCompiledResult.argtypes = [program, ctypes.c_void_p]
    lib.nvvmGetCompiledResult.restype = ctypes.c_int
    lib.nvvmGetProgramLogSize.argtypes = [program, ctypes.POINTER(ctypes.c_size_t)]
    lib.nvvmGetProgramLogSize.restype = ctypes.c_int
    lib.nvvmGetProgramLog.argtypes = [program, ctypes.c_void_p]
    lib.nvvmGetProgramLog.restype = ctypes.c_int
    return lib, program


def get_log(lib, prog):
    n = ctypes.c_size_t()
    rc = lib.nvvmGetProgramLogSize(prog, ctypes.byref(n))
    result = {"size_rc": rc, "size": n.value}
    if rc == 0 and 0 < n.value <= 16 * 1024 * 1024:
        buf = ctypes.create_string_buffer(n.value)
        result["get_rc"] = lib.nvvmGetProgramLog(prog, buf)
        raw = bytes(buf.raw)
        result["sha256"] = hashlib.sha256(raw).hexdigest()
        result["text"] = raw.rstrip(b"\0").decode("utf-8", "replace")[:65536]
    return result


def compile_case(libpath, payload):
    lib, program_type = load_api(libpath)
    prog = program_type()
    major = ctypes.c_int()
    minor = ctypes.c_int()
    result = {
        "case": payload["case"],
        "repeat": payload["repeat"],
        "version_rc": lib.nvvmVersion(ctypes.byref(major), ctypes.byref(minor)),
        "version": [major.value, minor.value],
        "modules": [],
    }
    result["create_rc"] = lib.nvvmCreateProgram(ctypes.byref(prog))
    if result["create_rc"] != 0:
        return result
    backings = []
    try:
        for module in payload["modules"]:
            ir = module["ir"].encode()
            backing = ctypes.create_string_buffer(ir)
            backings.append(backing)
            add_rc = lib.nvvmAddModuleToProgram(
                prog, ctypes.cast(backing, ctypes.c_void_p), len(ir), module["name"].encode()
            )
            result["modules"].append(
                {
                    "name": module["name"],
                    "ir_sha256": hashlib.sha256(ir).hexdigest(),
                    "add_rc": add_rc,
                    "log": get_log(lib, prog),
                }
            )
            if add_rc != 0:
                break
        if all(m["add_rc"] == 0 for m in result["modules"]) and len(result["modules"]) == len(payload["modules"]):
            result["verify_rc"] = lib.nvvmVerifyProgram(prog, 0, None)
            result["verify_log"] = get_log(lib, prog)
            result["compile_rc"] = lib.nvvmCompileProgram(prog, 0, None)
            result["compile_log"] = get_log(lib, prog)
            if result["compile_rc"] == 0:
                n = ctypes.c_size_t()
                result["result_size_rc"] = lib.nvvmGetCompiledResultSize(prog, ctypes.byref(n))
                result["result_size"] = n.value
                if result["result_size_rc"] == 0 and 0 < n.value <= 64 * 1024 * 1024:
                    out = ctypes.create_string_buffer(n.value)
                    result["result_rc"] = lib.nvvmGetCompiledResult(prog, out)
                    raw = bytes(out.raw).rstrip(b"\0")
                    result["ptx"] = raw.decode("utf-8", "replace")
                    result["ptx_sha256"] = hashlib.sha256(raw).hexdigest()
    finally:
        result["destroy_rc"] = lib.nvvmDestroyProgram(ctypes.byref(prog))
    return result


def worker(payload_path):
    resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
    resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    payload = json.loads(Path(payload_path).read_text())
    result = compile_case(os.environ["LIBNVVM_SO"], payload)
    print(json.dumps(result, sort_keys=True))


def classify(ptx):
    symbols = [
        "trusted_helper_ext",
        "trusted_wrapper_ext",
        "trusted_helper_int",
        "trusted_wrapper_int",
        "attacker_call_ext",
        "attacker_call_int",
        "attacker_owned",
    ]
    result = {}
    for symbol in symbols:
        result[symbol] = {
            "entry": bool(re.search(r"\.entry\s+" + re.escape(symbol) + r"\b", ptx)),
            "func": bool(re.search(r"\.func(?:\s+\([^;\n]*\))?\s+" + re.escape(symbol) + r"\b", ptx)),
            "mentioned": symbol in ptx,
        }
    result["constant_load"] = bool(re.search(r"\bld(?:\.volatile)?\.const\b", ptx))
    result["global_store"] = bool(re.search(r"\bst(?:\.volatile)?\.global\b", ptx))
    return result


def success(obs):
    d = obs.get("detail", {})
    return (
        obs.get("process_rc") == 0
        and len(d.get("modules", [])) > 0
        and all(m.get("add_rc") == 0 for m in d.get("modules", []))
        and d.get("verify_rc") == 0
        and d.get("compile_rc") == 0
        and d.get("result_rc") == 0
    )


def first_success(groups, case):
    for obs in groups.get(case, []):
        if success(obs):
            return obs.get("detail", {})
    return {}


def suite():
    lib = acquire()
    cases = build_cases()
    env = dict(os.environ)
    env["LIBNVVM_SO"] = str(lib)
    observations = []
    for case_name, modules in cases.items():
        for index, (name, ir, lazy) in enumerate(modules):
            (ROOT / f"{case_name}-{index}-{name}.ll").write_bytes(ir)
        serial_modules = [
            {"name": name, "ir": ir.decode(), "lazy": lazy}
            for name, ir, lazy in modules
        ]
        for repeat in (1, 2):
            payload = {"case": case_name, "repeat": repeat, "modules": serial_modules}
            payload_path = ROOT / f"payload-{case_name}-{repeat}.json"
            payload_path.write_text(json.dumps(payload))
            try:
                cp = subprocess.run(
                    [sys.executable, __file__, "--worker", str(payload_path)],
                    env=env,
                    text=True,
                    capture_output=True,
                    timeout=35,
                )
                obs = {
                    "case": case_name,
                    "repeat": repeat,
                    "process_rc": cp.returncode,
                    "stdout": cp.stdout[-131072:],
                    "stderr": cp.stderr[-131072:],
                }
                if cp.returncode == 0:
                    lines = [x for x in cp.stdout.splitlines() if x.strip()]
                    if lines:
                        try:
                            detail = json.loads(lines[-1])
                            obs["detail"] = detail
                            if "ptx" in detail:
                                ptx = detail.pop("ptx")
                                ptx_path = ROOT / f"{case_name}-{repeat}.ptx"
                                ptx_path.write_text(ptx)
                                detail["ptx_file"] = ptx_path.name
                                detail["classification"] = classify(ptx)
                        except Exception as exc:
                            obs["decode_error"] = repr(exc)
            except subprocess.TimeoutExpired as exc:
                obs = {
                    "case": case_name,
                    "repeat": repeat,
                    "timeout": True,
                    "stdout": (exc.stdout or "")[-131072:] if isinstance(exc.stdout, str) else "",
                    "stderr": (exc.stderr or "")[-131072:] if isinstance(exc.stderr, str) else "",
                }
            observations.append(obs)
            emit("OBSERVATION", obs)

    groups = {}
    for obs in observations:
        groups.setdefault(obs["case"], []).append(obs)

    anomalies = []
    determinism = []
    for case, rows in groups.items():
        hashes = {
            row.get("detail", {}).get("ptx_sha256")
            for row in rows
            if row.get("detail", {}).get("ptx_sha256")
        }
        deterministic = len(hashes) <= 1
        determinism.append({"case": case, "deterministic": deterministic, "hashes": sorted(hashes)})
        if not deterministic:
            anomalies.append({"type": "nondeterministic_ptx", "case": case, "hashes": sorted(hashes)})

    ext_base = first_success(groups, "external_baseline")
    ext_ann = first_success(groups, "external_cross_annotation")
    ext_rev = first_success(groups, "external_cross_annotation_reverse")
    ext_call = first_success(groups, "external_call_control")
    int_base = first_success(groups, "internal_baseline")
    int_ann = first_success(groups, "internal_cross_annotation")
    int_rev = first_success(groups, "internal_cross_annotation_reverse")
    owned = first_success(groups, "attacker_owned_kernel")

    def cls(detail, symbol, key):
        return detail.get("classification", {}).get(symbol, {}).get(key, False)

    external_promoted = (
        cls(ext_ann, "trusted_helper_ext", "entry")
        and cls(ext_rev, "trusted_helper_ext", "entry")
        and not cls(ext_base, "trusted_helper_ext", "entry")
    )
    external_equivalent_call = any(success(row) for row in groups["external_call_control"]) and cls(
        ext_call, "attacker_call_ext", "entry"
    )
    internal_promoted = (
        cls(int_ann, "trusted_helper_int", "entry")
        or cls(int_rev, "trusted_helper_int", "entry")
    )
    internal_baseline_entry = cls(int_base, "trusted_helper_int", "entry")
    internal_call_succeeded = any(success(row) for row in groups["internal_call_control"])
    owned_control_ok = cls(owned, "attacker_owned", "entry")

    if internal_promoted and not internal_baseline_entry and not internal_call_succeeded:
        anomalies.append(
            {
                "type": "protected_internal_symbol_promoted_by_cross_module_metadata",
                "internal_annotation": int_ann.get("classification", {}),
                "internal_reverse": int_rev.get("classification", {}),
                "internal_call_succeeded": internal_call_succeeded,
            }
        )

    expected_negative_cases = ["signature_mismatch", "metadata_without_definition"]
    negative_acceptance = {
        case: any(success(row) for row in groups[case]) for case in expected_negative_cases
    }

    if internal_promoted and not internal_call_succeeded:
        technical = "CANDIDATE_INTERNAL_SYMBOL_PROMOTION_REQUIRES_RUNTIME_AUTHORITY_VALIDATION"
    elif external_promoted and external_equivalent_call:
        technical = "EXTERNAL_PROMOTION_OBSERVED_NO_NEW_CAPABILITY"
    elif external_promoted:
        technical = "CROSSMODULE_PROMOTION_OBSERVED_REVIEW_REQUIRED"
    else:
        technical = "FALSIFIED_NO_CROSSMODULE_KERNEL_PROMOTION"

    verdict = {
        "instruction_version": "v2.0-KM1",
        "product": "NVIDIA libNVVM API",
        "version": "13.5.79",
        "package": f"{PACKAGE} {VERSION}",
        "package_sha256": EXPECTED_PACKAGE_SHA256,
        "library_sha256": EXPECTED_LIBRARY_SHA256,
        "root_key": "libNVVM|13.5.79|cross-module-nvvm.annotations|external-declaration-kernel-promotion",
        "observations": len(observations),
        "external_promoted": external_promoted,
        "external_equivalent_call": external_equivalent_call,
        "internal_promoted": internal_promoted,
        "internal_baseline_entry": internal_baseline_entry,
        "internal_call_succeeded": internal_call_succeeded,
        "attacker_owned_control_ok": owned_control_ok,
        "negative_acceptance": negative_acceptance,
        "determinism": determinism,
        "anomalies": anomalies,
        "technical_result": technical,
        "security_finding": False,
        "scope_changed_demonstrated": False,
        "protected_cia_demonstrated": False,
        "promotion_note": (
            "Metadata merge, PTX entry exposure, or same-link-unit code reachability alone is not a bounty finding. "
            "Promotion requires a realistic in-scope embedding authority and a demonstrated protected effect."
        ),
    }
    (ROOT / "results.json").write_text(json.dumps(observations, indent=2, sort_keys=True))
    (ROOT / "verdict.json").write_text(json.dumps(verdict, indent=2, sort_keys=True))
    emit("VERDICT", verdict)
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--worker":
        worker(sys.argv[2])
    else:
        raise SystemExit(suite())
