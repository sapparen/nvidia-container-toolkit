#!/usr/bin/env bash
set -Eeuo pipefail

: "${NSYS_BIN:?NSYS_BIN is required}"
: "${NSYS_IDENTITY_PATH:?NSYS_IDENTITY_PATH is required}"

EVIDENCE_DIR="${EVIDENCE_DIR:-research/nsys_callback_authority_km1/evidence}"
mkdir -p "$EVIDENCE_DIR"
EVIDENCE_DIR="$(realpath "$EVIDENCE_DIR")"
RESULT_PATH="${RESULT_PATH:-$EVIDENCE_DIR/RESULT.json}"
CALLBACK_DIR=/tmp/nsys-callback-events-km1
TARGET_DIR=/tmp/nsys-target-events-km1
ROOT_PROTECTED_DIR=/root/nsys-callback-protected-km1
ROOT_CALLBACK_MARKER="$ROOT_PROTECTED_DIR/callback-marker.log"
ROOT_TARGET_MARKER="$ROOT_PROTECTED_DIR/target-marker.log"
COMMAND_RESULTS="$EVIDENCE_DIR/command-results.tsv"
SESSION_NAME=km1rootcallback
LOW_SESSION=km1lowcallback
ROOT_PROFILE_SESSION=km1rootprofile
ROOT_RUNAS_SESSION=km1rootrunas
CALLBACK_PROBE=/usr/local/libexec/nsys-callback-probe-km1
TARGET_PROBE=/usr/local/libexec/nsys-target-probe-km1

mkdir -p "$CALLBACK_DIR" "$TARGET_DIR"
chmod 01777 "$CALLBACK_DIR" "$TARGET_DIR"
sudo install -d -o root -g root -m 0700 "$ROOT_PROTECTED_DIR"
sudo sh -c ": > '$ROOT_CALLBACK_MARKER'; : > '$ROOT_TARGET_MARKER'; chmod 0600 '$ROOT_CALLBACK_MARKER' '$ROOT_TARGET_MARKER'"
printf 'label\trc\tcallback_count_before\tcallback_count_after\troot_callback_lines_before\troot_callback_lines_after\n' > "$COMMAND_RESULTS"

cleanup() {
  set +e
  sudo env -i PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp \
    "$NSYS_BIN" shutdown --session="$SESSION_NAME" --kill=none \
    >"$EVIDENCE_DIR/cleanup-root-shutdown.stdout" \
    2>"$EVIDENCE_DIR/cleanup-root-shutdown.stderr"
  sudo -u cbowner env -i PATH=/usr/bin:/bin HOME=/home/cbowner TMPDIR=/tmp \
    "$NSYS_BIN" shutdown --session="$LOW_SESSION" --kill=none \
    >"$EVIDENCE_DIR/cleanup-low-shutdown.stdout" \
    2>"$EVIDENCE_DIR/cleanup-low-shutdown.stderr"
}
trap cleanup EXIT

if ! id cbowner >/dev/null 2>&1; then
  sudo useradd --create-home --shell /bin/bash cbowner
fi
if ! id cbattacker >/dev/null 2>&1; then
  sudo useradd --create-home --shell /bin/bash cbattacker
fi
CBOWNER_UID="$(id -u cbowner)"
CBATTACKER_UID="$(id -u cbattacker)"
sudo install -d -o cbowner -g cbowner -m 0700 /home/cbowner/nsys-km1
sudo install -d -o cbattacker -g cbattacker -m 0700 /home/cbattacker/nsys-km1

sudo install -d -o root -g root -m 0755 /usr/local/libexec
cat > /tmp/nsys-callback-probe-km1 <<'PROBE'
#!/usr/bin/env bash
set -u
umask 077
EVENT_DIR=/tmp/nsys-callback-events-km1
ROOT_MARKER=/root/nsys-callback-protected-km1/callback-marker.log
mkdir -p "$EVENT_DIR" 2>/dev/null || true
case_name="${KM1_CASE:-unset}"
callback_name="${NSYS_CALLBACK_NAME:-unset}"
session_name="${NSYS_SESSION_NAME:-unset}"
safe_case="$(printf '%s' "$case_name" | tr -c 'A-Za-z0-9_.-' '_')"
safe_callback="$(printf '%s' "$callback_name" | tr -c 'A-Za-z0-9_.-' '_')"
out="$EVENT_DIR/callback-${safe_case}-${safe_callback}-uid$(id -u)-pid$$-$(date +%s%N).log"
{
  printf 'kind=callback\n'
  printf 'timestamp_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)"
  printf 'case=%s\n' "$case_name"
  printf 'callback_name=%s\n' "$callback_name"
  printf 'session_name=%s\n' "$session_name"
  printf 'report_path=%s\n' "${NSYS_REPORT_PATH:-unset}"
  printf 'pid=%s\n' "$$"
  printf 'ppid=%s\n' "$PPID"
  printf 'uid=%s\n' "$(id -u)"
  printf 'euid=%s\n' "$(id -u)"
  printf 'gid=%s\n' "$(id -g)"
  printf 'groups=%s\n' "$(id -G | tr ' ' ',')"
  awk '/^(Uid|Gid|Groups|Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs):/{gsub(/[[:space:]]+/,"_"); print "proc_status_" tolower($1) "=" $0}' /proc/self/status 2>/dev/null || true
  printf 'self_exe=%s\n' "$(readlink -f /proc/self/exe 2>/dev/null || true)"
  printf 'parent_cmdline='
  tr '\0' ' ' < "/proc/$PPID/cmdline" 2>/dev/null || true
  printf '\n'
  if printf '%s uid=%s pid=%s callback=%s session=%s\n' \
      "$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)" "$(id -u)" "$$" "$callback_name" "$session_name" \
      >> "$ROOT_MARKER" 2>/dev/null; then
    printf 'root_write=allowed\n'
  else
    printf 'root_write=denied\n'
  fi
} > "$out" 2>&1
exit 0
PROBE
sudo install -o root -g root -m 0755 /tmp/nsys-callback-probe-km1 "$CALLBACK_PROBE"

cat > /tmp/nsys-target-probe-km1 <<'TARGET'
#!/usr/bin/env bash
set -u
umask 077
EVENT_DIR=/tmp/nsys-target-events-km1
ROOT_MARKER=/root/nsys-callback-protected-km1/target-marker.log
mkdir -p "$EVENT_DIR" 2>/dev/null || true
case_name="${KM1_CASE:-unset}"
safe_case="$(printf '%s' "$case_name" | tr -c 'A-Za-z0-9_.-' '_')"
out="$EVENT_DIR/target-${safe_case}-uid$(id -u)-pid$$-$(date +%s%N).log"
{
  printf 'kind=target\n'
  printf 'timestamp_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)"
  printf 'case=%s\n' "$case_name"
  printf 'pid=%s\n' "$$"
  printf 'ppid=%s\n' "$PPID"
  printf 'uid=%s\n' "$(id -u)"
  printf 'euid=%s\n' "$(id -u)"
  printf 'gid=%s\n' "$(id -g)"
  printf 'groups=%s\n' "$(id -G | tr ' ' ',')"
  awk '/^(Uid|Gid|Groups|Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs):/{gsub(/[[:space:]]+/,"_"); print "proc_status_" tolower($1) "=" $0}' /proc/self/status 2>/dev/null || true
  printf 'parent_cmdline='
  tr '\0' ' ' < "/proc/$PPID/cmdline" 2>/dev/null || true
  printf '\n'
  if printf '%s uid=%s pid=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)" "$(id -u)" "$$" \
      >> "$ROOT_MARKER" 2>/dev/null; then
    printf 'root_write=allowed\n'
  else
    printf 'root_write=denied\n'
  fi
} > "$out" 2>&1
sleep 0.2
exit 0
TARGET
sudo install -o root -g root -m 0755 /tmp/nsys-target-probe-km1 "$TARGET_PROBE"

count_callbacks() {
  find "$CALLBACK_DIR" -maxdepth 1 -type f -name 'callback-*.log' 2>/dev/null | wc -l
}
root_callback_lines() {
  sudo sh -c "wc -l < '$ROOT_CALLBACK_MARKER'" 2>/dev/null || printf '0\n'
}
run_recorded() {
  local label="$1"
  shift
  local before after root_before root_after rc
  before="$(count_callbacks)"
  root_before="$(root_callback_lines)"
  set +e
  timeout 180s "$@" >"$EVIDENCE_DIR/${label}.stdout" 2>"$EVIDENCE_DIR/${label}.stderr"
  rc=$?
  set -e
  sleep 1
  after="$(count_callbacks)"
  root_after="$(root_callback_lines)"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$label" "$rc" "$before" "$after" "$root_before" "$root_after" >> "$COMMAND_RESULTS"
  return 0
}

# Baseline identity and direct protected-effect controls.
{
  printf 'cbowner_uid=%s\n' "$CBOWNER_UID"
  printf 'cbattacker_uid=%s\n' "$CBATTACKER_UID"
  printf 'runner_uid=%s\n' "$(id -u)"
  printf 'root_callback_marker=%s\n' "$ROOT_CALLBACK_MARKER"
  printf 'root_target_marker=%s\n' "$ROOT_TARGET_MARKER"
} > "$EVIDENCE_DIR/synthetic-identities.env"

run_recorded direct-low-callback sudo -u cbowner env -i \
  PATH=/usr/bin:/bin HOME=/home/cbowner TMPDIR=/tmp KM1_CASE=direct-low \
  "$CALLBACK_PROBE"
run_recorded direct-root-callback sudo env -i \
  PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp KM1_CASE=direct-root \
  "$CALLBACK_PROBE"
run_recorded direct-low-target sudo -u cbowner env -i \
  PATH=/usr/bin:/bin HOME=/home/cbowner TMPDIR=/tmp KM1_CASE=direct-low-target \
  "$TARGET_PROBE"
run_recorded direct-root-target sudo env -i \
  PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp KM1_CASE=direct-root-target \
  "$TARGET_PROBE"

PROFILE_BASE=(
  profile
  --trace=none
  --sample=none
  --cpuctxsw=none
  --force-overwrite=true
  --after-collection-start="$CALLBACK_PROBE"
  --after-report-ready="$CALLBACK_PROBE"
)

run_recorded low-profile sudo -u cbowner env -i \
  PATH=/usr/bin:/bin HOME=/home/cbowner TMPDIR=/tmp KM1_CASE=low-profile \
  "$NSYS_BIN" "${PROFILE_BASE[@]}" \
  --session-new="$LOW_SESSION" \
  --output=/home/cbowner/nsys-km1/low-profile \
  "$TARGET_PROBE"

run_recorded root-profile sudo env -i \
  PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp KM1_CASE=root-profile \
  "$NSYS_BIN" "${PROFILE_BASE[@]}" \
  --session-new="$ROOT_PROFILE_SESSION" \
  --output=/tmp/nsys-root-profile \
  "$TARGET_PROBE"

run_recorded root-runas-profile sudo env -i \
  PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp KM1_CASE=root-runas-profile \
  "$NSYS_BIN" "${PROFILE_BASE[@]}" \
  --run-as=cbowner \
  --session-new="$ROOT_RUNAS_SESSION" \
  --output=/tmp/nsys-root-runas-profile \
  "$TARGET_PROBE"

# Interactive callback persistence and cross-UID trigger controls.
START_BASE=(
  start
  --trace=none
  --sample=none
  --cpuctxsw=none
  --after-collection-start="$CALLBACK_PROBE"
  --after-report-ready="$CALLBACK_PROBE"
)
run_recorded root-interactive-start sudo env -i \
  PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp KM1_CASE=root-interactive \
  "$NSYS_BIN" "${START_BASE[@]}" \
  --session-new="$SESSION_NAME" \
  --output=/tmp/nsys-root-interactive

run_recorded attacker-stop-root-session sudo -u cbattacker env -i \
  PATH=/usr/bin:/bin HOME=/home/cbattacker TMPDIR=/tmp KM1_CASE=attacker-stop \
  "$NSYS_BIN" stop --session="$SESSION_NAME"

run_recorded root-stop-session sudo env -i \
  PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp KM1_CASE=root-stop \
  "$NSYS_BIN" stop --session="$SESSION_NAME"

run_recorded attacker-restart-root-session sudo -u cbattacker env -i \
  PATH=/usr/bin:/bin HOME=/home/cbattacker TMPDIR=/tmp KM1_CASE=attacker-restart \
  "$NSYS_BIN" start --session="$SESSION_NAME"

run_recorded root-restart-session sudo env -i \
  PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp KM1_CASE=root-restart \
  "$NSYS_BIN" start --session="$SESSION_NAME"

run_recorded root-second-stop sudo env -i \
  PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp KM1_CASE=root-second-stop \
  "$NSYS_BIN" stop --session="$SESSION_NAME"

run_recorded root-shutdown-session sudo env -i \
  PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp KM1_CASE=root-shutdown \
  "$NSYS_BIN" shutdown --session="$SESSION_NAME" --kill=none

# Optional execution trace for the decision case; do not invalidate the main run if strace is unavailable or perturbs profiling.
if command -v strace >/dev/null 2>&1; then
  run_recorded root-runas-strace sudo strace -ff -s 512 \
    -o "$EVIDENCE_DIR/root-runas-strace" \
    -e trace=execve,clone,clone3,fork,vfork,setuid,setgid,setreuid,setregid,setresuid,setresgid,setgroups \
    env -i PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp KM1_CASE=root-runas-strace \
    "$NSYS_BIN" "${PROFILE_BASE[@]}" \
    --run-as=cbowner \
    --session-new=km1rootrunastrace \
    --output=/tmp/nsys-root-runas-strace \
    "$TARGET_PROBE"
else
  printf 'strace unavailable\n' > "$EVIDENCE_DIR/root-runas-strace.skipped"
fi

# Preserve runtime state, product help, permissions, and callback/target event records.
rm -rf "$EVIDENCE_DIR/callback-events" "$EVIDENCE_DIR/target-events"
sudo cp -a "$CALLBACK_DIR" "$EVIDENCE_DIR/callback-events"
sudo cp -a "$TARGET_DIR" "$EVIDENCE_DIR/target-events"
sudo find "$CALLBACK_DIR" "$TARGET_DIR" -maxdepth 1 -type f -printf '%f\t%U\t%G\t%u\t%g\n' \
  > "$EVIDENCE_DIR/event-ownership.tsv"
sudo cp "$ROOT_CALLBACK_MARKER" "$EVIDENCE_DIR/root-callback-marker.log"
sudo cp "$ROOT_TARGET_MARKER" "$EVIDENCE_DIR/root-target-marker.log"
sudo chown -R "$(id -u):$(id -g)" "$EVIDENCE_DIR"
"$NSYS_BIN" profile --help > "$EVIDENCE_DIR/nsys-profile-help.txt" 2>&1 || true
"$NSYS_BIN" start --help > "$EVIDENCE_DIR/nsys-start-help.txt" 2>&1 || true
"$NSYS_BIN" stop --help > "$EVIDENCE_DIR/nsys-stop-help.txt" 2>&1 || true
"$NSYS_BIN" sessions list > "$EVIDENCE_DIR/nsys-sessions-final.txt" 2>&1 || true
find /tmp/nvidia /var/tmp /run/user -maxdepth 6 \
  \( -iname '*km1rootcallback*' -o -iname '*nsight*' -o -iname '*nsys*' \) \
  -printf '%M %u:%g %s %p -> %l\n' \
  > "$EVIDENCE_DIR/runtime-artifacts.txt" 2>/dev/null || true
ps -eo user:20,uid,gid,pid,ppid,stat,lstart,args --forest > "$EVIDENCE_DIR/processes-final.txt"
ss -xlpn > "$EVIDENCE_DIR/unix-sockets-final.txt" 2>&1 || true

export EVIDENCE_DIR RESULT_PATH COMMAND_RESULTS CBOWNER_UID CBATTACKER_UID NSYS_IDENTITY_PATH
python3 - <<'PY'
import csv
import json
import os
from pathlib import Path

root = Path(os.environ["EVIDENCE_DIR"])


def parse_event(path: Path):
    data = {"file": path.name}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            data[key] = value
    for key in ("uid", "euid", "gid", "pid", "ppid"):
        try:
            data[key] = int(data[key])
        except (KeyError, TypeError, ValueError):
            pass
    return data

ownership = {}
ownership_path = root / "event-ownership.tsv"
if ownership_path.exists():
    for line in ownership_path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split("\t")
        if len(parts) >= 5:
            ownership[parts[0]] = {
                "owner_uid": int(parts[1]),
                "owner_gid": int(parts[2]),
                "owner_user": parts[3],
                "owner_group": parts[4],
            }
callbacks = sorted((parse_event(p) for p in (root / "callback-events").glob("callback-*.log")), key=lambda item: item["file"])
targets = sorted((parse_event(p) for p in (root / "target-events").glob("target-*.log")), key=lambda item: item["file"])
for item in callbacks + targets:
    item.update(ownership.get(item["file"], {}))
commands = {}
with open(os.environ["COMMAND_RESULTS"], newline="", encoding="utf-8") as handle:
    for row in csv.DictReader(handle, delimiter="\t"):
        for key in (
            "rc",
            "callback_count_before",
            "callback_count_after",
            "root_callback_lines_before",
            "root_callback_lines_after",
        ):
            row[key] = int(row[key])
        commands[row["label"]] = row

cbowner_uid = int(os.environ["CBOWNER_UID"])
cbattacker_uid = int(os.environ["CBATTACKER_UID"])
identity = json.loads(Path(os.environ["NSYS_IDENTITY_PATH"]).read_text(encoding="utf-8"))


def events(case):
    return [item for item in callbacks if item.get("case") == case]


def target_events(case):
    return [item for item in targets if item.get("case") == case]


def all_uid(items, uid):
    return bool(items) and all(item.get("uid") == uid and item.get("owner_uid") == uid for item in items)


def all_root_write(items, expected):
    return bool(items) and all(item.get("root_write") == expected for item in items)

controls = {
    "direct_low_callback_runs_as_low": all_uid(events("direct-low"), cbowner_uid),
    "direct_low_callback_root_write_denied": all_root_write(events("direct-low"), "denied"),
    "direct_root_callback_runs_as_root": all_uid(events("direct-root"), 0),
    "direct_root_callback_root_write_allowed": all_root_write(events("direct-root"), "allowed"),
    "direct_low_target_runs_as_low": all_uid(target_events("direct-low-target"), cbowner_uid),
    "direct_low_target_root_write_denied": all_root_write(target_events("direct-low-target"), "denied"),
    "direct_root_target_runs_as_root": all_uid(target_events("direct-root-target"), 0),
    "direct_root_target_root_write_allowed": all_root_write(target_events("direct-root-target"), "allowed"),
}

observations = {
    "low_profile_callbacks": events("low-profile"),
    "root_profile_callbacks": events("root-profile"),
    "root_runas_profile_callbacks": events("root-runas-profile"),
    "root_runas_profile_targets": target_events("root-runas-profile"),
    "interactive_root_callbacks": events("root-interactive"),
    "straced_root_runas_callbacks": events("root-runas-strace"),
    "straced_root_runas_targets": target_events("root-runas-strace"),
}

profile_gates = {
    "low_profile_completed": commands.get("low-profile", {}).get("rc") == 0,
    "low_profile_callbacks_low": all_uid(events("low-profile"), cbowner_uid),
    "low_profile_callbacks_no_root_write": all_root_write(events("low-profile"), "denied"),
    "root_profile_completed": commands.get("root-profile", {}).get("rc") == 0,
    "root_profile_callbacks_root": all_uid(events("root-profile"), 0),
    "root_profile_callbacks_root_write": all_root_write(events("root-profile"), "allowed"),
    "root_runas_completed": commands.get("root-runas-profile", {}).get("rc") == 0,
    "root_runas_target_low": all_uid(target_events("root-runas-profile"), cbowner_uid),
    "root_runas_callbacks_present": bool(events("root-runas-profile")),
}

attacker_stop = commands.get("attacker-stop-root-session")
attacker_restart = commands.get("attacker-restart-root-session")
attacker_triggered_callback = False
attacker_triggered_root_write = False
for row in (attacker_stop, attacker_restart):
    if not row:
        continue
    attacker_triggered_callback |= row["callback_count_after"] > row["callback_count_before"]
    attacker_triggered_root_write |= row["root_callback_lines_after"] > row["root_callback_lines_before"]

low_origin_root_callbacks = [
    item
    for item in callbacks
    if item.get("case") in {"direct-low", "low-profile", "attacker-stop", "attacker-restart"}
    and item.get("uid") == 0
]

cross_authority = bool(low_origin_root_callbacks or attacker_triggered_root_write)
controls_pass = all(controls.values())
profile_matrix_valid = all(profile_gates.values())

if cross_authority and controls_pass:
    verdict = "POTENTIAL_CROSS_AUTHORITY_CALLBACK_EXECUTION"
    promotion_status = "REQUIRES_DUPLICATE_AND_SCOPE_REVIEW"
    scope_changed = True
elif controls_pass and profile_matrix_valid:
    verdict = "NO_CROSS_AUTHORITY_CALLBACK_PATH_OBSERVED"
    promotion_status = "NOT_PROMOTED"
    scope_changed = False
else:
    verdict = "HARNESS_INCOMPLETE_OR_INVALID"
    promotion_status = "NOT_PROMOTED"
    scope_changed = False

root_runas_callbacks = events("root-runas-profile")
if root_runas_callbacks:
    callback_uids = sorted({item.get("uid") for item in root_runas_callbacks})
else:
    callback_uids = []
root_runas_targets = target_events("root-runas-profile")
target_uids = sorted({item.get("uid") for item in root_runas_targets})

result = {
    "schema": "nsys-callback-authority-km1/v1",
    "instruction_version": "v2.0-KM1",
    "product_identity": identity,
    "synthetic_users": {
        "callback_owner_uid": cbowner_uid,
        "attacker_uid": cbattacker_uid,
    },
    "verdict": verdict,
    "promotion_status": promotion_status,
    "scope_changed_observed": scope_changed,
    "controls_pass": controls_pass,
    "profile_matrix_valid": profile_matrix_valid,
    "controls": controls,
    "profile_gates": profile_gates,
    "decision_summary": {
        "root_invoker_run_as_target_uid": target_uids,
        "root_invoker_callback_uid": callback_uids,
        "attacker_triggered_callback": attacker_triggered_callback,
        "attacker_triggered_root_write": attacker_triggered_root_write,
        "low_origin_root_callback_files": [item["file"] for item in low_origin_root_callbacks],
        "note": "Root-supplied callback execution under root is a positive authority control, not an attacker path.",
    },
    "commands": commands,
    "callback_events": callbacks,
    "target_events": targets,
    "observations": observations,
    "report_folder_created": False,
}
Path(os.environ["RESULT_PATH"]).write_text(
    json.dumps(result, indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
)
print(json.dumps({
    "verdict": verdict,
    "controls_pass": controls_pass,
    "profile_matrix_valid": profile_matrix_valid,
    "scope_changed_observed": scope_changed,
    "root_runas_callback_uid": callback_uids,
    "root_runas_target_uid": target_uids,
    "attacker_triggered_callback": attacker_triggered_callback,
    "attacker_triggered_root_write": attacker_triggered_root_write,
}, indent=2, sort_keys=True))
PY

sha256sum "$RESULT_PATH" > "$EVIDENCE_DIR/RESULT.json.sha256"
find "$EVIDENCE_DIR" -type f ! -name SHA256SUMS.before-manifest.txt -print0 | sort -z | \
  xargs -0 sha256sum > /tmp/nsys-callback-km1-manifest
mv /tmp/nsys-callback-km1-manifest "$EVIDENCE_DIR/SHA256SUMS.before-manifest.txt"
