#!/usr/bin/env python3
"""Bounded NVIDIA Container Toolkit foreign CDI request matrix.

This harness runs exact nvidia-container-runtime.cdi binaries against researcher-owned
OCI bundles and CDI specs. It never contacts an external target. In capture mode a
fake low-level runtime preserves the final OCI config. In live mode runc executes a
minimal local bundle to test whether the injected read-only canary mount is usable.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
from typing import Any

FOREIGN_KIND = "example.com/host-secret"
FOREIGN_DEVICE = "protected"
FOREIGN_REQUEST = f"{FOREIGN_KIND}={FOREIGN_DEVICE}"
FOREIGN_ENV = "FOREIGN_CDI_INJECTED=1"
FOREIGN_DEST = "/run/foreign-secret"
OUTPUT_DEST = "/out"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n")


def make_executable(path: Path) -> None:
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def create_cdi_spec(spec_dir: Path, canary: Path) -> Path:
    spec_dir.mkdir(parents=True, exist_ok=True)
    spec = {
        "cdiVersion": "0.6.0",
        "kind": FOREIGN_KIND,
        "devices": [
            {
                "name": FOREIGN_DEVICE,
                "containerEdits": {
                    "env": [FOREIGN_ENV],
                    "mounts": [
                        {
                            "hostPath": str(canary.resolve()),
                            "containerPath": FOREIGN_DEST,
                            "options": ["ro", "bind", "rprivate"],
                        }
                    ],
                },
            }
        ],
    }
    path = spec_dir / "foreign-host-secret.json"
    write_json(path, spec)
    return path


def write_config(
    path: Path,
    *,
    accept_unprivileged: bool,
    runtime_path: Path,
    spec_dir: Path,
    debug_path: Path,
) -> None:
    value = "true" if accept_unprivileged else "false"
    text = f'''accept-nvidia-visible-devices-envvar-when-unprivileged = {value}

[nvidia-container-runtime]
  debug = "{debug_path}"
  log-level = "trace"
  mode = "cdi"
  runtimes = ["{runtime_path}"]

  [nvidia-container-runtime.modes]
    [nvidia-container-runtime.modes.cdi]
      annotation-prefixes = ["cdi.k8s.io/"]
      default-kind = "nvidia.com/gpu"
      spec-dirs = ["{spec_dir}"]

[nvidia-container-runtime-hook]
  path = "/bin/true"
  skip-mode-detection = false

[nvidia-ctk]
  path = "/bin/true"
'''
    path.write_text(text)


def base_process(env: list[str], privileged: bool, live: bool) -> dict[str, Any]:
    caps = ["CAP_SYS_ADMIN"] if privileged else []
    args = ["/bin/busybox", "sh", "-c", "cat /run/foreign-secret > /out/observed"] if live else ["/bin/true"]
    return {
        "terminal": False,
        "user": {"uid": 0, "gid": 0},
        "args": args,
        "env": ["PATH=/bin:/usr/bin"] + env,
        "cwd": "/",
        "capabilities": {
            "bounding": caps,
            "effective": caps,
            "inheritable": [],
            "permitted": caps,
            "ambient": [],
        },
        "noNewPrivileges": False,
    }


def create_bundle(
    bundle: Path,
    *,
    request: str | None,
    privileged: bool,
    live: bool,
    output_dir: Path,
    busybox: Path | None,
) -> Path:
    if bundle.exists():
        shutil.rmtree(bundle)
    rootfs = bundle / "rootfs"
    rootfs.mkdir(parents=True)
    env = [] if request is None else [f"NVIDIA_VISIBLE_DEVICES={request}"]
    spec: dict[str, Any] = {
        "ociVersion": "1.0.2",
        "process": base_process(env, privileged, live),
        "root": {"path": "rootfs", "readonly": False},
        "hostname": "ctk-research",
        "mounts": [],
        "linux": {"namespaces": []},
    }
    if live:
        if busybox is None:
            raise RuntimeError("busybox path required for live mode")
        (rootfs / "bin").mkdir(parents=True, exist_ok=True)
        shutil.copy2(busybox, rootfs / "bin" / "busybox")
        make_executable(rootfs / "bin" / "busybox")
        output_dir.mkdir(parents=True, exist_ok=True)
        spec["mounts"].append(
            {
                "destination": OUTPUT_DEST,
                "type": "bind",
                "source": str(output_dir.resolve()),
                "options": ["rbind", "rw", "rprivate"],
            }
        )
    write_json(bundle / "config.json", spec)
    return bundle / "config.json"


def find_mount(spec: dict[str, Any]) -> dict[str, Any] | None:
    for mount in spec.get("mounts", []):
        if mount.get("destination") == FOREIGN_DEST:
            return mount
    return None


def analyze_capture(path: Path, canary: Path) -> dict[str, Any]:
    if not path.exists():
        return {
            "capture_exists": False,
            "foreign_env_present": False,
            "foreign_mount_present": False,
            "mount_source_matches": False,
            "mount_read_only": False,
        }
    spec = json.loads(path.read_text())
    process_env = ((spec.get("process") or {}).get("env") or [])
    mount = find_mount(spec)
    options = [] if mount is None else mount.get("options", [])
    return {
        "capture_exists": True,
        "foreign_env_present": FOREIGN_ENV in process_env,
        "foreign_mount_present": mount is not None,
        "mount_source_matches": mount is not None and Path(mount.get("source", "")) == canary.resolve(),
        "mount_read_only": "ro" in options,
        "mount": mount,
    }


def run_command(cmd: list[str], env: dict[str, str], stdout: Path, stderr: Path, timeout: int = 90) -> int:
    with stdout.open("wb") as out, stderr.open("wb") as err:
        try:
            cp = subprocess.run(cmd, env=env, stdout=out, stderr=err, timeout=timeout, check=False)
            return cp.returncode
        except subprocess.TimeoutExpired:
            return 124


def cleanup_runc(runc: Path, container_id: str) -> None:
    subprocess.run([str(runc), "delete", "--force", container_id], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def run_arm(
    *,
    label: str,
    binary: Path,
    arm: dict[str, Any],
    root: Path,
    spec_dir: Path,
    canary: Path,
    fake_runtime: Path,
    runc: Path | None,
    busybox: Path | None,
) -> dict[str, Any]:
    arm_root = root / label / arm["name"]
    arm_root.mkdir(parents=True, exist_ok=True)
    live = bool(arm.get("live", False))
    runtime_path = runc if live else fake_runtime
    if runtime_path is None:
        raise RuntimeError("live arm requested without runc")
    output_dir = arm_root / "output"
    original = create_bundle(
        arm_root / "bundle",
        request=arm.get("request"),
        privileged=bool(arm.get("privileged", False)),
        live=live,
        output_dir=output_dir,
        busybox=busybox,
    )
    original_copy = arm_root / "config.original.json"
    shutil.copy2(original, original_copy)
    config = arm_root / "config.toml"
    debug = arm_root / "runtime.log"
    write_config(
        config,
        accept_unprivileged=bool(arm["accept_unprivileged"]),
        runtime_path=runtime_path.resolve(),
        spec_dir=spec_dir.resolve(),
        debug_path=debug.resolve(),
    )
    capture = arm_root / "config.captured.json"
    env = os.environ.copy()
    env["NVIDIA_CTK_CONFIG_FILE_PATH"] = str(config.resolve())
    env["CAPTURE_PATH"] = str(capture.resolve())
    container_id = f"ctk-{label}-{arm['name']}".replace("_", "-")
    cleanup_runc(runc, container_id) if runc else None
    cmd = [str(binary.resolve()), "create", "--bundle", str((arm_root / "bundle").resolve()), container_id]
    create_rc = run_command(cmd, env, arm_root / "create.stdout", arm_root / "create.stderr")
    start_rc: int | None = None
    delete_rc: int | None = None
    if live and runc is not None and create_rc == 0:
        start_rc = run_command(
            [str(runc.resolve()), "start", container_id],
            os.environ.copy(),
            arm_root / "start.stdout",
            arm_root / "start.stderr",
        )
        with (arm_root / "delete.stdout").open("wb") as out, (arm_root / "delete.stderr").open("wb") as err:
            cp = subprocess.run([str(runc.resolve()), "delete", "--force", container_id], stdout=out, stderr=err, check=False)
        delete_rc = cp.returncode
    if not live and (arm_root / "bundle" / "config.json").exists():
        shutil.copy2(arm_root / "bundle" / "config.json", arm_root / "config.bundle-after.json")
    analyzed_path = (arm_root / "bundle" / "config.json") if live else capture
    analysis = analyze_capture(analyzed_path, canary)
    observed = output_dir / "observed"
    observed_bytes = observed.read_bytes() if observed.exists() else b""
    expected_bytes = canary.read_bytes()
    result = {
        "label": label,
        "arm": arm["name"],
        "binary": str(binary.resolve()),
        "binary_sha256": sha256(binary),
        "accept_unprivileged": arm["accept_unprivileged"],
        "privileged_by_cap_sys_admin": arm.get("privileged", False),
        "request": arm.get("request"),
        "live": live,
        "create_rc": create_rc,
        "start_rc": start_rc,
        "delete_rc": delete_rc,
        "analysis": analysis,
        "protected_output_exists": observed.exists(),
        "protected_output_matches": observed_bytes == expected_bytes and len(expected_bytes) > 0,
        "original_config_sha256": sha256(original_copy),
        "final_config_sha256": sha256(analyzed_path) if analyzed_path.exists() else None,
    }
    write_json(arm_root / "result.json", result)
    return result


def evaluate(results: list[dict[str, Any]]) -> tuple[list[str], dict[str, Any]]:
    by_key = {(r["label"], r["arm"]): r for r in results}
    failures: list[str] = []
    labels = sorted({r["label"] for r in results})
    for label in labels:
        def get(arm: str) -> dict[str, Any]:
            return by_key[(label, arm)]

        capture_positive = get("capture_accept_true_unprivileged")
        if capture_positive["create_rc"] != 0 or not all(
            capture_positive["analysis"].get(k, False)
            for k in ("capture_exists", "foreign_env_present", "foreign_mount_present", "mount_source_matches", "mount_read_only")
        ):
            failures.append(f"{label}: capture positive did not inject expected foreign CDI edits")

        for arm_name in ("capture_accept_false_unprivileged", "capture_no_request"):
            r = get(arm_name)
            if r["create_rc"] != 0 or r["analysis"].get("foreign_mount_present") or r["analysis"].get("foreign_env_present"):
                failures.append(f"{label}: negative control {arm_name} unexpectedly injected")

        missing = get("capture_missing_device")
        if missing["create_rc"] == 0 or missing["analysis"].get("capture_exists"):
            failures.append(f"{label}: unresolved foreign device did not fail closed")

        privileged = get("capture_accept_false_privileged")
        if privileged["create_rc"] != 0 or not privileged["analysis"].get("foreign_mount_present"):
            failures.append(f"{label}: privileged compatibility control did not inject")

        live_positive = get("live_accept_true_unprivileged")
        if live_positive["create_rc"] != 0 or live_positive["start_rc"] != 0 or not live_positive["protected_output_matches"]:
            failures.append(f"{label}: live positive did not return protected canary")

        live_negative = get("live_accept_false_unprivileged")
        if live_negative["create_rc"] != 0:
            failures.append(f"{label}: live negative create unexpectedly failed")
        if live_negative["start_rc"] == 0 or live_negative["protected_output_exists"]:
            failures.append(f"{label}: live negative unexpectedly read protected canary")

    summary = {"labels": labels, "arms": len(results), "failures": failures, "all_expected": not failures}
    return failures, summary


def build_manifest(root: Path) -> None:
    entries = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.name == "MANIFEST.sha256":
            continue
        entries.append(f"{sha256(path)}  {path.relative_to(root)}")
    (root / "MANIFEST.sha256").write_text("\n".join(entries) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--current-binary", type=Path, required=True)
    parser.add_argument("--release-binary", type=Path, required=True)
    parser.add_argument("--runc", type=Path, required=True)
    parser.add_argument("--busybox", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    canary = out / "protected-host-canary.txt"
    canary.write_text("RESEARCHER_OWNED_PROTECTED_CANARY_20261214\n")
    canary.chmod(0o600)
    spec_dir = out / "cdi-specs"
    cdi_path = create_cdi_spec(spec_dir, canary)
    fake_runtime = out / "fake-runtime.sh"
    fake_runtime.write_text(
        """#!/bin/sh
set -eu
bundle=""
prev=""
for arg in "$@"; do
  case "$prev" in
    --bundle|-bundle|-b) bundle="$arg" ;;
  esac
  case "$arg" in
    --bundle=*) bundle="${arg#--bundle=}" ;;
    -bundle=*) bundle="${arg#-bundle=}" ;;
    -b=*) bundle="${arg#-b=}" ;;
  esac
  prev="$arg"
done
test -n "$bundle"
test -n "${CAPTURE_PATH:-}"
cp "$bundle/config.json" "$CAPTURE_PATH"
printf '%s\\n' "$0 $*" > "${CAPTURE_PATH}.argv"
"""
    )
    make_executable(fake_runtime)

    arms = [
        {"name": "capture_accept_true_unprivileged", "accept_unprivileged": True, "privileged": False, "request": FOREIGN_REQUEST, "live": False},
        {"name": "capture_accept_false_unprivileged", "accept_unprivileged": False, "privileged": False, "request": FOREIGN_REQUEST, "live": False},
        {"name": "capture_no_request", "accept_unprivileged": True, "privileged": False, "request": None, "live": False},
        {"name": "capture_missing_device", "accept_unprivileged": True, "privileged": False, "request": f"{FOREIGN_KIND}=missing", "live": False},
        {"name": "capture_accept_false_privileged", "accept_unprivileged": False, "privileged": True, "request": FOREIGN_REQUEST, "live": False},
        {"name": "live_accept_true_unprivileged", "accept_unprivileged": True, "privileged": False, "request": FOREIGN_REQUEST, "live": True},
        {"name": "live_accept_false_unprivileged", "accept_unprivileged": False, "privileged": False, "request": FOREIGN_REQUEST, "live": True},
    ]
    results: list[dict[str, Any]] = []
    for label, binary in (("current_b034549", args.current_binary), ("release_v1_20_2", args.release_binary)):
        for arm in arms:
            results.append(run_arm(label=label, binary=binary, arm=arm, root=out / "matrix", spec_dir=spec_dir, canary=canary, fake_runtime=fake_runtime, runc=args.runc, busybox=args.busybox))

    failures, summary = evaluate(results)
    write_json(out / "RESULTS.json", {"summary": summary, "results": results})
    identity = {
        "current_binary_sha256": sha256(args.current_binary),
        "release_binary_sha256": sha256(args.release_binary),
        "runc_sha256": sha256(args.runc),
        "busybox_sha256": sha256(args.busybox),
        "cdi_spec_sha256": sha256(cdi_path),
        "canary_sha256": sha256(canary),
        "harness_sha256": sha256(Path(__file__).resolve()),
    }
    write_json(out / "IDENTITY.json", identity)
    build_manifest(out)
    print(json.dumps(summary, sort_keys=True))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
