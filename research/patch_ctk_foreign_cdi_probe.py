#!/usr/bin/env python3
from pathlib import Path
import sys

if len(sys.argv) != 3:
    raise SystemExit("usage: patch_ctk_foreign_cdi_probe.py INPUT OUTPUT")

source = Path(sys.argv[1])
target = Path(sys.argv[2])
s = source.read_text()

if "import time\n" not in s:
    s = s.replace("import subprocess\n", "import subprocess\nimport time\n")

s = s.replace(
    '"linux": {"namespaces": []},',
    '"linux": {"namespaces": [{"type": "pid"}, {"type": "mount"}, {"type": "ipc"}, {"type": "uts"}]},',
)

s = s.replace(
    '        (rootfs / "bin").mkdir(parents=True, exist_ok=True)\n'
    '        shutil.copy2(busybox, rootfs / "bin" / "busybox")',
    '        for directory in ("bin", "run", "out", "tmp"):\n'
    '            (rootfs / directory).mkdir(parents=True, exist_ok=True)\n'
    '        shutil.copy2(busybox, rootfs / "bin" / "busybox")',
)

start = s.index('    if live and runc is not None and create_rc == 0:\n')
end = s.index('    if not live and (arm_root / "bundle" / "config.json").exists():\n', start)
replacement = """    state_status: str | None = None
    if live and runc is not None and create_rc == 0:
        start_rc = run_command(
            [str(runc.resolve()), "start", container_id],
            os.environ.copy(),
            arm_root / "start.stdout",
            arm_root / "start.stderr",
        )
        state_records = []
        for _ in range(100):
            cp_state = subprocess.run(
                [str(runc.resolve()), "state", container_id],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                text=True,
            )
            record = {"rc": cp_state.returncode, "stdout": cp_state.stdout, "stderr": cp_state.stderr}
            state_records.append(record)
            if cp_state.returncode != 0:
                break
            try:
                state_status = json.loads(cp_state.stdout).get("status")
            except json.JSONDecodeError:
                state_status = "invalid-json"
                break
            if state_status == "stopped":
                break
            time.sleep(0.05)
        write_json(arm_root / "state-poll.json", state_records)
        with (arm_root / "delete.stdout").open("wb") as out, (arm_root / "delete.stderr").open("wb") as err:
            cp = subprocess.run(
                [str(runc.resolve()), "delete", "--force", container_id],
                stdout=out,
                stderr=err,
                check=False,
            )
        delete_rc = cp.returncode
"""
s = s[:start] + replacement + s[end:]

s = s.replace(
    '        "delete_rc": delete_rc,\n        "analysis": analysis,',
    '        "delete_rc": delete_rc,\n        "final_runc_state": state_status,\n        "analysis": analysis,',
)

s = s.replace(
    '        if live_negative["start_rc"] == 0 or live_negative["protected_output_exists"]:\n'
    '            failures.append(f"{label}: live negative unexpectedly read protected canary")',
    '        if live_negative["start_rc"] != 0:\n'
    '            failures.append(f"{label}: live negative did not start for the causal control")\n'
    '        if live_negative["protected_output_matches"]:\n'
    '            failures.append(f"{label}: live negative unexpectedly read protected canary")',
)

target.parent.mkdir(parents=True, exist_ok=True)
target.write_text(s)
