#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ctk_foreign_cdi_env_authz_probe as h


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--current-binary", type=Path, required=True)
    p.add_argument("--release-binary", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()

    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    canary = out / "protected-host-canary.txt"
    canary.write_text("RESEARCHER_OWNED_PROTECTED_CANARY_CAPTURE_ONLY_20261214\n")
    canary.chmod(0o600)
    spec_dir = out / "cdi-specs"
    spec = h.create_cdi_spec(spec_dir, canary)
    fake = out / "fake-runtime.sh"
    fake.write_text(
        """#!/bin/sh
set -eu
bundle=""
prev=""
for arg in "$@"; do
  case "$prev" in --bundle|-bundle|-b) bundle="$arg" ;; esac
  case "$arg" in --bundle=*|-bundle=*) bundle="${arg#*=}" ;; -b=*) bundle="${arg#*=}" ;; esac
  prev="$arg"
done
test -n "$bundle"
test -n "${CAPTURE_PATH:-}"
cp "$bundle/config.json" "$CAPTURE_PATH"
printf '%s\\n' "$0 $*" > "${CAPTURE_PATH}.argv"
"""
    )
    h.make_executable(fake)

    arms = [
        {"name": "accept_true_unprivileged", "accept_unprivileged": True, "privileged": False, "request": h.FOREIGN_REQUEST, "live": False},
        {"name": "accept_false_unprivileged", "accept_unprivileged": False, "privileged": False, "request": h.FOREIGN_REQUEST, "live": False},
        {"name": "no_request", "accept_unprivileged": True, "privileged": False, "request": None, "live": False},
        {"name": "missing_device", "accept_unprivileged": True, "privileged": False, "request": f"{h.FOREIGN_KIND}=missing", "live": False},
        {"name": "accept_false_privileged", "accept_unprivileged": False, "privileged": True, "request": h.FOREIGN_REQUEST, "live": False},
    ]
    results = []
    for label, binary in (("current_b034549", args.current_binary), ("release_v1_20_2", args.release_binary)):
        for arm in arms:
            results.append(
                h.run_arm(
                    label=label,
                    binary=binary,
                    arm=arm,
                    root=out / "matrix",
                    spec_dir=spec_dir,
                    canary=canary,
                    fake_runtime=fake,
                    runc=None,
                    busybox=None,
                )
            )

    failures = []
    by = {(r["label"], r["arm"]): r for r in results}
    for label in ("current_b034549", "release_v1_20_2"):
        positive = by[(label, "accept_true_unprivileged")]
        required = ("capture_exists", "foreign_env_present", "foreign_mount_present", "mount_source_matches", "mount_read_only")
        if positive["create_rc"] != 0 or not all(positive["analysis"].get(k, False) for k in required):
            failures.append(f"{label}: positive foreign CDI request was not injected")
        for name in ("accept_false_unprivileged", "no_request"):
            r = by[(label, name)]
            if r["create_rc"] != 0 or r["analysis"].get("foreign_mount_present") or r["analysis"].get("foreign_env_present"):
                failures.append(f"{label}: negative control {name} did not remain clean")
        missing = by[(label, "missing_device")]
        if missing["create_rc"] == 0 or missing["analysis"].get("capture_exists"):
            failures.append(f"{label}: missing foreign CDI device did not fail closed")
        privileged = by[(label, "accept_false_privileged")]
        if privileged["create_rc"] != 0 or not privileged["analysis"].get("foreign_mount_present"):
            failures.append(f"{label}: privileged compatibility control did not inject")

    summary = {"arms": len(results), "failures": failures, "all_expected": not failures}
    h.write_json(out / "CAPTURE_RESULTS.json", {"summary": summary, "results": results})
    h.write_json(
        out / "CAPTURE_IDENTITY.json",
        {
            "current_binary_sha256": h.sha256(args.current_binary),
            "release_binary_sha256": h.sha256(args.release_binary),
            "cdi_spec_sha256": h.sha256(spec),
            "canary_sha256": h.sha256(canary),
            "base_harness_sha256": h.sha256(Path(h.__file__).resolve()),
            "capture_harness_sha256": h.sha256(Path(__file__).resolve()),
        },
    )
    h.build_manifest(out)
    print(json.dumps(summary, sort_keys=True))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
