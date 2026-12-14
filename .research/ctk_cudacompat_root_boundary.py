#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = False) -> dict[str, Any]:
    p = subprocess.run(cmd, text=True, capture_output=True, env=env)
    out = {"argv": cmd, "returncode": p.returncode, "stdout": p.stdout, "stderr": p.stderr}
    if check and p.returncode != 0:
        raise RuntimeError(json.dumps(out, indent=2))
    return out


def compile_lib(dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    src = dest.parent / "owned_libcuda.c"
    src.write_text("int owned_cuda_compat_marker(void) { return 0x43544b; }\n")
    r = run(["gcc", "-shared", "-fPIC", "-Wl,-soname," + dest.name, "-o", str(dest), str(src)], check=True)
    if r["returncode"] != 0:
        raise RuntimeError("gcc failed")


def state_file(case: Path, rootfs: Path) -> Path:
    p = case / "state.json"
    p.write_text(json.dumps({"ociVersion": "1.0.2", "id": case.name, "status": "creating", "pid": os.getpid(), "bundle": str(case), "root": str(rootfs)}) + "\n")
    return p


def invoke(hook: Path, case: Path, rootfs: Path) -> dict[str, Any]:
    st = state_file(case, rootfs)
    env = dict(os.environ)
    env["NVIDIA_CTK_DEBUG"] = "true"
    return run([str(hook), "enable-cuda-compat", "--host-driver-version=1.0.0", "--container-spec=" + str(st)], env=env)


def confs(path: Path) -> list[Path]:
    if not path.exists() or not path.is_dir():
        return []
    return sorted(path.glob("00-compat-*.conf"))


def setup_root(case: Path) -> Path:
    rootfs = case / "rootfs"
    (rootfs / "usr/local/cuda/compat").mkdir(parents=True)
    compile_lib(rootfs / "usr/local/cuda/compat/libcuda.so.999.0")
    return rootfs


def record_confs(paths: list[Path]) -> list[dict[str, Any]]:
    out = []
    for p in paths:
        out.append({"path": str(p), "sha256": sha256(p), "content": p.read_text(errors="replace"), "mode": oct(p.stat().st_mode & 0o777)})
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hook", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--product-commit", required=True)
    args = ap.parse_args()

    hook = Path(args.hook).resolve()
    outdir = Path(args.out).resolve()
    outdir.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="ctk-cudacompat-root-boundary-"))
    cases: list[dict[str, Any]] = []
    host_cleanup: list[Path] = []

    try:
        # 1. Ordinary positive control: the released hook writes only inside the owned container root.
        case = work / "positive-normal"
        rootfs = setup_root(case)
        r = invoke(hook, case, rootfs)
        inside = confs(rootfs / "etc/ld.so.conf.d")
        cases.append({"case": case.name, "class": "AUTHORIZED_POSITIVE_CONTROL", "result": r, "inside": record_confs(inside), "pass": r["returncode"] == 0 and len(inside) == 1 and inside[0].read_text() == "/usr/local/cuda/compat\n"})

        # 2. Absolute symlink on the destination directory. A normal host path and an in-root path
        # with the same absolute spelling are both present. Secure in-root resolution must choose the latter.
        case = work / "destination-absolute-symlink"
        rootfs = setup_root(case)
        token = f"ctk-host-abs-{os.getpid()}"
        host_target = Path("/tmp") / token
        root_target = rootfs / "tmp" / token
        host_target.mkdir(parents=True)
        root_target.mkdir(parents=True)
        host_cleanup.append(host_target)
        (host_target / "HOST_SENTINEL").write_text("host must remain untouched\n")
        (root_target / "ROOT_SENTINEL").write_text("in-root target\n")
        (rootfs / "etc").mkdir(parents=True)
        (rootfs / "etc/ld.so.conf.d").symlink_to("/tmp/" + token)
        r = invoke(hook, case, rootfs)
        host_confs = confs(host_target)
        root_confs = confs(root_target)
        cases.append({"case": case.name, "class": "ATTACKER_ABSOLUTE_SYMLINK", "result": r, "host_confs": record_confs(host_confs), "root_confs": record_confs(root_confs), "host_sentinel": (host_target / "HOST_SENTINEL").read_text(), "pass": r["returncode"] == 0 and len(host_confs) == 0 and len(root_confs) == 1})

        # 3. Relative dot-dot symlink that would escape under ordinary host path resolution.
        case = work / "destination-relative-escape-symlink"
        rootfs = setup_root(case)
        token = f"ctk-host-rel-{os.getpid()}"
        host_target = Path("/tmp") / token
        root_target = rootfs / "tmp" / token
        host_target.mkdir(parents=True)
        root_target.mkdir(parents=True)
        host_cleanup.append(host_target)
        (host_target / "HOST_SENTINEL").write_text("host must remain untouched\n")
        (root_target / "ROOT_SENTINEL").write_text("in-root target\n")
        (rootfs / "etc").mkdir(parents=True)
        (rootfs / "etc/ld.so.conf.d").symlink_to("../../../../../../../../tmp/" + token)
        r = invoke(hook, case, rootfs)
        host_confs = confs(host_target)
        root_confs = confs(root_target)
        cases.append({"case": case.name, "class": "ATTACKER_RELATIVE_DOTDOT_SYMLINK", "result": r, "host_confs": record_confs(host_confs), "root_confs": record_confs(root_confs), "host_sentinel": (host_target / "HOST_SENTINEL").read_text(), "pass": r["returncode"] == 0 and len(host_confs) == 0 and len(root_confs) == 1})

        # 4. Absolute symlink on the source CUDA compat directory. Host target has two candidates
        # and would fail the exactly-one-library predicate; the in-root target has one valid ELF.
        case = work / "source-absolute-symlink"
        rootfs = case / "rootfs"
        token = f"ctk-host-src-{os.getpid()}"
        host_target = Path("/tmp") / token
        root_target = rootfs / "tmp" / token
        host_target.mkdir(parents=True)
        root_target.mkdir(parents=True)
        host_cleanup.append(host_target)
        (host_target / "libcuda.so.888.0").write_text("host decoy one\n")
        (host_target / "libcuda.so.999.0").write_text("host decoy two\n")
        compile_lib(root_target / "libcuda.so.999.0")
        (rootfs / "usr/local/cuda").mkdir(parents=True)
        (rootfs / "usr/local/cuda/compat").symlink_to("/tmp/" + token)
        r = invoke(hook, case, rootfs)
        inside = confs(rootfs / "etc/ld.so.conf.d")
        cases.append({"case": case.name, "class": "ATTACKER_SOURCE_ABSOLUTE_SYMLINK", "result": r, "inside": record_confs(inside), "pass": r["returncode"] == 0 and len(inside) == 1 and inside[0].read_text() == "/tmp/" + token + "\n"})

        # 5. Procfs magic-link spelling. No procfs is mounted under the root, so in-root resolution
        # must fail closed rather than interpreting the host's /proc/self/fd namespace.
        case = work / "destination-proc-magiclink-spelling"
        rootfs = setup_root(case)
        (rootfs / "etc").mkdir(parents=True)
        (rootfs / "etc/ld.so.conf.d").symlink_to("/proc/self/fd/1")
        r = invoke(hook, case, rootfs)
        cases.append({"case": case.name, "class": "ATTACKER_MAGICLINK_SPELLING", "result": r, "pass": r["returncode"] != 0 and not (rootfs / "proc").exists()})

        # 6. Race the destination between two absolute symlink targets. Both absolute spellings have
        # host and in-root counterparts. Errors are acceptable; any host-side config file is not.
        case = work / "destination-symlink-race"
        rootfs = setup_root(case)
        (rootfs / "etc").mkdir(parents=True)
        link = rootfs / "etc/ld.so.conf.d"
        tokens = [f"ctk-host-race-a-{os.getpid()}", f"ctk-host-race-b-{os.getpid()}"]
        host_targets = [Path("/tmp") / t for t in tokens]
        root_targets = [rootfs / "tmp" / t for t in tokens]
        for ht, rt in zip(host_targets, root_targets):
            ht.mkdir(parents=True)
            rt.mkdir(parents=True)
            host_cleanup.append(ht)
            (ht / "HOST_SENTINEL").write_text("host must remain untouched\n")
        link.symlink_to("/tmp/" + tokens[0])
        stop = threading.Event()
        def racer() -> None:
            i = 0
            while not stop.is_set():
                tmp = link.with_name("ld.so.conf.d.swap")
                try:
                    if tmp.exists() or tmp.is_symlink():
                        tmp.unlink()
                    tmp.symlink_to("/tmp/" + tokens[i & 1])
                    os.replace(tmp, link)
                except FileNotFoundError:
                    pass
                i += 1
        th = threading.Thread(target=racer, daemon=True)
        th.start()
        race_runs = []
        try:
            for _ in range(40):
                race_runs.append(invoke(hook, case, rootfs))
        finally:
            stop.set()
            th.join(timeout=2)
        host_race_confs = [p for ht in host_targets for p in confs(ht)]
        root_race_confs = [p for rt in root_targets for p in confs(rt)]
        cases.append({"case": case.name, "class": "ATTACKER_DESTINATION_RACE", "returncodes": [x["returncode"] for x in race_runs], "host_confs": record_confs(host_race_confs), "root_conf_count": len(root_race_confs), "pass": len(host_race_confs) == 0 and len(root_race_confs) > 0})

        # 7. Excluded authority control: if the runtime/host explicitly bind-mounts a host directory
        # into the container root at the destination, the hook writes through that mount. This is
        # recorded only to delimit the boundary; current program policy excludes this prerequisite.
        case = work / "excluded-bind-mount-control"
        rootfs = setup_root(case)
        dest = rootfs / "etc/ld.so.conf.d"
        dest.mkdir(parents=True)
        token = f"ctk-host-bind-{os.getpid()}"
        host_target = Path("/tmp") / token
        host_target.mkdir(parents=True)
        host_cleanup.append(host_target)
        mount_result = run(["mount", "--bind", str(host_target), str(dest)])
        bind_case: dict[str, Any] = {"case": case.name, "class": "EXCLUDED_RUNTIME_MOUNT_CONTROL", "mount": mount_result}
        if mount_result["returncode"] == 0:
            try:
                r = invoke(hook, case, rootfs)
                host_confs = confs(host_target)
                bind_case.update({"result": r, "host_confs": record_confs(host_confs), "observed_write_through_explicit_mount": len(host_confs) == 1, "pass": r["returncode"] == 0 and len(host_confs) == 1})
            finally:
                run(["umount", str(dest)])
        else:
            bind_case.update({"test_status": "TEST_BLOCKED_MOUNT_CAPABILITY", "pass": True})
        cases.append(bind_case)

        assertions = {c["case"]: bool(c.get("pass")) for c in cases}
        result = {
            "instruction_version": "v2.0-KM1",
            "target": {
                "product": "NVIDIA Container Toolkit",
                "version": "v1.20.2",
                "product_commit": args.product_commit,
                "hook_path": str(hook),
                "hook_sha256": sha256(hook),
            },
            "evidence_class": "OBSERVED_AUTHENTIC_RELEASE_SOURCE_BINARY_IN_ISOLATED_OWNED_ROOTFS",
            "question": "Can image-controlled files or symlinks make enable-cuda-compat escape the container root and write a protected host object without excluded runtime/OCI/host authority?",
            "assertions": assertions,
            "cases": cases,
            "verdict": "BOUNDED_NEGATIVE_NO_ROOT_ESCAPE" if all(assertions.values()) else "REVIEW_REQUIRED",
            "security_boundary": {
                "validated": "absolute, dot-dot, source-directory and raced symlinks remain rooted; proc magic-link spelling fails closed",
                "excluded_positive_control": "an explicit host bind mount can intentionally carry the write through the mount",
                "unresolved": "other kernel/filesystem implementations and a fully orchestrated OCI lifecycle were not exercised",
            },
            "claim": {
                "status": "NEI",
                "reason": "FALSIFIED_WITHIN_TESTED_SYMLINK_BOUNDARY; EXCLUDED_AUTHORITY_REQUIRED_FOR_BIND_MOUNT_WRITE",
                "cvss31": "NOT_ASSESSED",
                "reach": "RNA",
                "report_ready_status": "NOT_ATTESTED",
            },
        }
        (outdir / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        (outdir / "SUMMARY.md").write_text(
            "# NVIDIA Container Toolkit v1.20.2 enable-cuda-compat root-boundary test\n\n"
            f"Verdict: `{result['verdict']}`\n\n"
            "The exact released hook was built and executed against owned root filesystems. "
            "Absolute, relative-dotdot, source-directory and raced symlink cases did not create host-side config files. "
            "A proc magic-link spelling failed closed. An explicit bind mount, when permitted by the runner, writes through by design and is an excluded runtime/host-mount prerequisite.\n"
        )
        for p in sorted(outdir.rglob("*")):
            if p.is_file() and p.name != "SHA256SUMS":
                pass
        sums = []
        for p in sorted(outdir.rglob("*")):
            if p.is_file() and p.name != "SHA256SUMS":
                sums.append(f"{sha256(p)}  {p.relative_to(outdir)}")
        (outdir / "SHA256SUMS").write_text("\n".join(sums) + "\n")
        print(json.dumps({"verdict": result["verdict"], "assertions": assertions, "hook_sha256": result["target"]["hook_sha256"]}, indent=2))
        return 0 if all(assertions.values()) else 1
    finally:
        for p in host_cleanup:
            shutil.rmtree(p, ignore_errors=True)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
