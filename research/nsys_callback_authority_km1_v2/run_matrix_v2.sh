#!/usr/bin/env bash
set -Eeuo pipefail

: "${NSYS_BIN:?NSYS_BIN is required}"
: "${NSYS_IDENTITY_PATH:?NSYS_IDENTITY_PATH is required}"
: "${EVIDENCE_DIR:?EVIDENCE_DIR is required}"
: "${RESULT_PATH:?RESULT_PATH is required}"

SOURCE_SCRIPT=research/nsys_callback_authority_km1/run_matrix.sh
RUNTIME_SCRIPT=/tmp/nsys-callback-authority-km1-v2-runtime.sh
cp "$SOURCE_SCRIPT" "$RUNTIME_SCRIPT"

# Apply only harness/environment corrections. Security criteria and product arguments remain unchanged.
python3 - "$RUNTIME_SCRIPT" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
replacements = {
    '''run_recorded low-profile sudo -u cbowner env -i \\
  PATH=/usr/bin:/bin HOME=/home/cbowner TMPDIR=/tmp KM1_CASE=low-profile \\
  "$NSYS_BIN" "${PROFILE_BASE[@]}" \\
''': '''run_recorded low-profile sudo -u cbowner env -i \\
  PATH=/usr/bin:/bin HOME=/home/cbowner TMPDIR=/tmp KM1_CASE=low-profile \\
  /usr/bin/bash -c 'cd /home/cbowner && exec "$@"' _ \\
  "$NSYS_BIN" "${PROFILE_BASE[@]}" \\
''',
    '''START_BASE=(
  start
  --trace=none
  --sample=none
''': '''START_BASE=(
  start
  --sample=none
''',
    '''run_recorded attacker-stop-root-session sudo -u cbattacker env -i \\
  PATH=/usr/bin:/bin HOME=/home/cbattacker TMPDIR=/tmp KM1_CASE=attacker-stop \\
  "$NSYS_BIN" stop --session="$SESSION_NAME"
''': '''run_recorded attacker-stop-root-session sudo -u cbattacker env -i \\
  PATH=/usr/bin:/bin HOME=/home/cbattacker TMPDIR=/tmp KM1_CASE=attacker-stop \\
  /usr/bin/bash -c 'cd /home/cbattacker && exec "$@"' _ \\
  "$NSYS_BIN" stop --session="$SESSION_NAME"
''',
    '''run_recorded attacker-restart-root-session sudo -u cbattacker env -i \\
  PATH=/usr/bin:/bin HOME=/home/cbattacker TMPDIR=/tmp KM1_CASE=attacker-restart \\
  "$NSYS_BIN" start --session="$SESSION_NAME"
''': '''run_recorded attacker-restart-root-session sudo -u cbattacker env -i \\
  PATH=/usr/bin:/bin HOME=/home/cbattacker TMPDIR=/tmp KM1_CASE=attacker-restart \\
  /usr/bin/bash -c 'cd /home/cbattacker && exec "$@"' _ \\
  "$NSYS_BIN" start --session="$SESSION_NAME"
''',
}
for old, new in replacements.items():
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"Expected exactly one harness patch match, found {count}: {old.splitlines()[0]}")
    text = text.replace(old, new)
path.write_text(text, encoding="utf-8")
PY
bash -n "$RUNTIME_SCRIPT"

# The source script writes complete raw evidence. Its v1 verdict is intentionally replaced below
# because v1 keyed run-as callbacks by an arbitrary environment variable that Nsight drops.
bash "$RUNTIME_SCRIPT"

export EVIDENCE_DIR RESULT_PATH
python3 - <<'PY'
import json
import os
from pathlib import Path

result_path = Path(os.environ["RESULT_PATH"])
result = json.loads(result_path.read_text(encoding="utf-8"))
callbacks = result.get("callback_events", [])
targets = result.get("target_events", [])
commands = result.get("commands", {})
controls = result.get("controls", {})
cbowner_uid = int(result["synthetic_users"]["callback_owner_uid"])

for row in commands.values():
    row["callback_delta"] = row["callback_count_after"] - row["callback_count_before"]
    row["root_callback_delta"] = row["root_callback_lines_after"] - row["root_callback_lines_before"]


def callback_case(case):
    return [item for item in callbacks if item.get("case") == case]


def callback_session(session):
    return [item for item in callbacks if item.get("session_name") == session]


def target_case(case):
    return [item for item in targets if item.get("case") == case]


def all_uid(items, uid):
    return bool(items) and all(item.get("uid") == uid and item.get("owner_uid") == uid for item in items)


def all_root_write(items, expected):
    return bool(items) and all(item.get("root_write") == expected for item in items)


def has_both_callbacks(items):
    names = {item.get("callback_name") for item in items}
    return {"after-collection-start", "after-report-ready"}.issubset(names)


def command_ok(label):
    return commands.get(label, {}).get("rc") == 0


def command_no_effect(label):
    row = commands.get(label, {})
    return row.get("callback_delta") == 0 and row.get("root_callback_delta") == 0


LOW_SESSION = "km1lowcallback"
ROOT_PROFILE_SESSION = "km1rootprofile"
ROOT_RUNAS_SESSION = "km1rootrunas"
INTERACTIVE_SESSION = "km1rootcallback"
STRACE_SESSION = "km1rootrunastrace"

low_callbacks = callback_session(LOW_SESSION)
root_callbacks = callback_session(ROOT_PROFILE_SESSION)
runas_callbacks = callback_session(ROOT_RUNAS_SESSION)
interactive_callbacks = callback_session(INTERACTIVE_SESSION)
strace_callbacks = callback_session(STRACE_SESSION)
runas_targets = target_case("root-runas-profile")
strace_targets = target_case("root-runas-strace")

controls_pass = bool(controls) and all(controls.values())
profile_gates = {
    "low_profile_completed": command_ok("low-profile"),
    "low_profile_both_callbacks": has_both_callbacks(low_callbacks),
    "low_profile_callbacks_low": all_uid(low_callbacks, cbowner_uid),
    "low_profile_callbacks_no_root_write": all_root_write(low_callbacks, "denied"),
    "root_profile_completed": command_ok("root-profile"),
    "root_profile_both_callbacks": has_both_callbacks(root_callbacks),
    "root_profile_callbacks_root": all_uid(root_callbacks, 0),
    "root_profile_callbacks_root_write": all_root_write(root_callbacks, "allowed"),
    "root_runas_completed": command_ok("root-runas-profile"),
    "root_runas_target_low": all_uid(runas_targets, cbowner_uid),
    "root_runas_both_callbacks": has_both_callbacks(runas_callbacks),
    "root_runas_callbacks_low": all_uid(runas_callbacks, cbowner_uid),
    "root_runas_callbacks_no_root_write": all_root_write(runas_callbacks, "denied"),
}
interactive_gates = {
    "root_start_completed": command_ok("root-interactive-start"),
    "root_start_callback_and_root_effect": commands.get("root-interactive-start", {}).get("callback_delta", 0) >= 1
        and commands.get("root-interactive-start", {}).get("root_callback_delta", 0) >= 1,
    "attacker_stop_no_callback_or_root_effect": command_no_effect("attacker-stop-root-session"),
    "root_stop_completed": command_ok("root-stop-session"),
    "root_stop_callback_and_root_effect": commands.get("root-stop-session", {}).get("callback_delta", 0) >= 1
        and commands.get("root-stop-session", {}).get("root_callback_delta", 0) >= 1,
    "attacker_restart_no_callback_or_root_effect": command_no_effect("attacker-restart-root-session"),
    "root_restart_completed": command_ok("root-restart-session"),
    "root_restart_callback_and_root_effect": commands.get("root-restart-session", {}).get("callback_delta", 0) >= 1
        and commands.get("root-restart-session", {}).get("root_callback_delta", 0) >= 1,
    "root_second_stop_completed": command_ok("root-second-stop"),
    "root_second_stop_callback_and_root_effect": commands.get("root-second-stop", {}).get("callback_delta", 0) >= 1
        and commands.get("root-second-stop", {}).get("root_callback_delta", 0) >= 1,
    "interactive_callbacks_root": all_uid(interactive_callbacks, 0),
    "interactive_callbacks_root_write": all_root_write(interactive_callbacks, "allowed"),
    "interactive_both_callback_types": has_both_callbacks(interactive_callbacks),
}

attacker_triggered_callback = any(
    commands.get(label, {}).get("callback_delta", 0) > 0
    for label in ("attacker-stop-root-session", "attacker-restart-root-session")
)
attacker_triggered_root_write = any(
    commands.get(label, {}).get("root_callback_delta", 0) > 0
    for label in ("attacker-stop-root-session", "attacker-restart-root-session")
)
low_origin_root_callbacks = [
    item
    for item in low_callbacks + runas_callbacks
    if item.get("uid") == 0 or item.get("owner_uid") == 0 or item.get("root_write") == "allowed"
]
cross_authority = bool(low_origin_root_callbacks or attacker_triggered_root_write)
profile_matrix_valid = all(profile_gates.values())
interactive_matrix_valid = all(interactive_gates.values())

if cross_authority and controls_pass:
    verdict = "POTENTIAL_CROSS_AUTHORITY_CALLBACK_EXECUTION"
    promotion_status = "REQUIRES_DUPLICATE_AND_SCOPE_REVIEW"
    scope_changed = True
elif controls_pass and profile_matrix_valid and interactive_matrix_valid:
    verdict = "NO_CROSS_AUTHORITY_CALLBACK_PATH_OBSERVED"
    promotion_status = "NOT_PROMOTED"
    scope_changed = False
else:
    verdict = "HARNESS_INCOMPLETE_OR_INVALID"
    promotion_status = "NOT_PROMOTED"
    scope_changed = False

result.update({
    "schema": "nsys-callback-authority-km1/v2",
    "verdict": verdict,
    "promotion_status": promotion_status,
    "scope_changed_observed": scope_changed,
    "controls_pass": controls_pass,
    "profile_matrix_valid": profile_matrix_valid,
    "interactive_matrix_valid": interactive_matrix_valid,
    "profile_gates": profile_gates,
    "interactive_gates": interactive_gates,
    "decision_summary": {
        "root_invoker_run_as_target_uids": sorted({item.get("uid") for item in runas_targets}),
        "root_invoker_run_as_callback_uids": sorted({item.get("uid") for item in runas_callbacks}),
        "root_invoker_run_as_callback_root_writes": sorted({item.get("root_write") for item in runas_callbacks}),
        "attacker_triggered_callback": attacker_triggered_callback,
        "attacker_triggered_root_write": attacker_triggered_root_write,
        "low_origin_root_callback_files": [item["file"] for item in low_origin_root_callbacks],
        "note": "Callback classification uses documented NSYS_SESSION_NAME because --run-as intentionally drops the arbitrary KM1_CASE variable.",
    },
    "commands": commands,
    "observations": {
        "low_profile_callbacks": low_callbacks,
        "root_profile_callbacks": root_callbacks,
        "root_runas_profile_callbacks": runas_callbacks,
        "root_runas_profile_targets": runas_targets,
        "interactive_root_callbacks": interactive_callbacks,
        "straced_root_runas_callbacks": strace_callbacks,
        "straced_root_runas_targets": strace_targets,
    },
    "report_folder_created": False,
})
result_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps({
    "verdict": verdict,
    "controls_pass": controls_pass,
    "profile_matrix_valid": profile_matrix_valid,
    "interactive_matrix_valid": interactive_matrix_valid,
    "scope_changed_observed": scope_changed,
    "root_runas_callback_uids": result["decision_summary"]["root_invoker_run_as_callback_uids"],
    "root_runas_target_uids": result["decision_summary"]["root_invoker_run_as_target_uids"],
    "attacker_triggered_callback": attacker_triggered_callback,
    "attacker_triggered_root_write": attacker_triggered_root_write,
}, indent=2, sort_keys=True))
PY

sha256sum "$RESULT_PATH" > "$EVIDENCE_DIR/RESULT.json.sha256"
find "$EVIDENCE_DIR" -type f ! -name SHA256SUMS.before-manifest.txt -print0 | sort -z | \
  xargs -0 sha256sum > /tmp/nsys-callback-km1-v2-manifest
mv /tmp/nsys-callback-km1-v2-manifest "$EVIDENCE_DIR/SHA256SUMS.before-manifest.txt"
