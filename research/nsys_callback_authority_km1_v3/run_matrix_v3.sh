#!/usr/bin/env bash
set -Eeuo pipefail

: "${NSYS_BIN:?NSYS_BIN is required}"
: "${NSYS_IDENTITY_PATH:?NSYS_IDENTITY_PATH is required}"
: "${EVIDENCE_DIR:?EVIDENCE_DIR is required}"
: "${RESULT_PATH:?RESULT_PATH is required}"

BASE_RESULT_PATH="${BASE_RESULT_PATH:-research/nsys_callback_authority_km1_v2/evidence/RESULT.json}"
SESSION_NAME=km1rootlifecyclev3
CALLBACK_DIR=/tmp/nsys-callback-events-km1-v3
TARGET_DIR=/tmp/nsys-target-events-km1-v3
ROOT_PROTECTED_DIR=/root/nsys-callback-lifecycle-km1-v3
ROOT_CALLBACK_MARKER="$ROOT_PROTECTED_DIR/callback-marker.log"
ROOT_TARGET_MARKER="$ROOT_PROTECTED_DIR/target-marker.log"
CALLBACK_PROBE=/usr/local/libexec/nsys-callback-probe-km1-v3
TARGET_PROBE=/usr/local/libexec/nsys-target-lifecycle-km1-v3
COMMAND_RESULTS="$EVIDENCE_DIR/lifecycle-command-results.tsv"

mkdir -p "$EVIDENCE_DIR"
EVIDENCE_DIR="$(realpath "$EVIDENCE_DIR")"
RESULT_PATH="$(realpath -m "$RESULT_PATH")"
BASE_RESULT_PATH="$(realpath "$BASE_RESULT_PATH")"

sudo rm -rf "$CALLBACK_DIR" "$TARGET_DIR" "$ROOT_PROTECTED_DIR"
sudo install -d -o root -g root -m 01777 "$CALLBACK_DIR" "$TARGET_DIR"
sudo install -d -o root -g root -m 0700 "$ROOT_PROTECTED_DIR"
sudo touch "$ROOT_CALLBACK_MARKER" "$ROOT_TARGET_MARKER"
sudo chmod 0600 "$ROOT_CALLBACK_MARKER" "$ROOT_TARGET_MARKER"
sudo install -d -o root -g root -m 0755 /usr/local/libexec
printf 'label\trc\tcallback_count_before\tcallback_count_after\troot_lines_before\troot_lines_after\n' > "$COMMAND_RESULTS"

cleanup() {
  set +e
  sudo env -i PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp \
    "$NSYS_BIN" shutdown --session="$SESSION_NAME" --kill=sigterm \
    >"$EVIDENCE_DIR/cleanup-shutdown.stdout" \
    2>"$EVIDENCE_DIR/cleanup-shutdown.stderr"
}
trap cleanup EXIT

cat > /tmp/nsys-callback-probe-km1-v3 <<'PROBE'
#!/usr/bin/env bash
set -u
umask 077
EVENT_DIR=/tmp/nsys-callback-events-km1-v3
ROOT_MARKER=/root/nsys-callback-lifecycle-km1-v3/callback-marker.log
mkdir -p "$EVENT_DIR" 2>/dev/null || true
callback_name="${NSYS_CALLBACK_NAME:-unset}"
session_name="${NSYS_SESSION_NAME:-unset}"
safe_callback="$(printf '%s' "$callback_name" | tr -c 'A-Za-z0-9_.-' '_')"
out="$EVENT_DIR/callback-${safe_callback}-uid$(id -u)-pid$$-$(date +%s%N).log"
{
  printf 'kind=callback\n'
  printf 'timestamp_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)"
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
sudo install -o root -g root -m 0755 /tmp/nsys-callback-probe-km1-v3 "$CALLBACK_PROBE"

cat > /tmp/nsys-target-lifecycle-km1-v3 <<'TARGET'
#!/usr/bin/env bash
set -u
umask 077
EVENT_DIR=/tmp/nsys-target-events-km1-v3
ROOT_MARKER=/root/nsys-callback-lifecycle-km1-v3/target-marker.log
mkdir -p "$EVENT_DIR" 2>/dev/null || true
out="$EVENT_DIR/target-uid$(id -u)-pid$$-$(date +%s%N).log"
{
  printf 'kind=target\n'
  printf 'timestamp_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)"
  printf 'pid=%s\n' "$$"
  printf 'ppid=%s\n' "$PPID"
  printf 'uid=%s\n' "$(id -u)"
  printf 'euid=%s\n' "$(id -u)"
  printf 'gid=%s\n' "$(id -g)"
  printf 'groups=%s\n' "$(id -G | tr ' ' ',')"
  awk '/^(Uid|Gid|Groups|Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs):/{gsub(/[[:space:]]+/,"_"); print "proc_status_" tolower($1) "=" $0}' /proc/self/status 2>/dev/null || true
  if printf '%s uid=%s pid=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)" "$(id -u)" "$$" \
      >> "$ROOT_MARKER" 2>/dev/null; then
    printf 'root_write=allowed\n'
  else
    printf 'root_write=denied\n'
  fi
} > "$out" 2>&1
trap 'exit 0' TERM INT
sleep 90
TARGET
sudo install -o root -g root -m 0755 /tmp/nsys-target-lifecycle-km1-v3 "$TARGET_PROBE"

callback_count() {
  find "$CALLBACK_DIR" -maxdepth 1 -type f -name 'callback-*.log' 2>/dev/null | wc -l
}
root_line_count() {
  sudo sh -c "wc -l < '$ROOT_CALLBACK_MARKER'" 2>/dev/null || printf '0\n'
}
wait_for_callbacks() {
  local expected="$1"
  local attempts="${2:-300}"
  local i
  for ((i=0; i<attempts; i++)); do
    if (( $(callback_count) >= expected )); then
      return 0
    fi
    sleep 0.1
  done
  return 1
}
record_cmd() {
  local label="$1"
  shift
  local before after root_before root_after rc
  before="$(callback_count)"
  root_before="$(root_line_count)"
  set +e
  timeout 180s "$@" >"$EVIDENCE_DIR/${label}.stdout" 2>"$EVIDENCE_DIR/${label}.stderr"
  rc=$?
  set -e
  sleep 0.5
  after="$(callback_count)"
  root_after="$(root_line_count)"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$label" "$rc" "$before" "$after" "$root_before" "$root_after" >> "$COMMAND_RESULTS"
  return 0
}

# The official sequence requires start + launch before collection begins.
record_cmd lifecycle-start sudo env -i \
  PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp \
  "$NSYS_BIN" start \
  --sample=none \
  --cpuctxsw=none \
  --stop-on-exit=false \
  --force-overwrite=true \
  --after-collection-start="$CALLBACK_PROBE" \
  --after-report-ready="$CALLBACK_PROBE" \
  --session-new="$SESSION_NAME" \
  --output=/tmp/nsys-callback-lifecycle-v3

"$NSYS_BIN" sessions list --output-format=json > "$EVIDENCE_DIR/sessions-after-start.json" 2> "$EVIDENCE_DIR/sessions-after-start.stderr" || true
"$NSYS_BIN" status --session="$SESSION_NAME" > "$EVIDENCE_DIR/status-after-start.txt" 2>&1 || true

record_cmd lifecycle-launch sudo env -i \
  PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp \
  "$NSYS_BIN" launch \
  --session="$SESSION_NAME" \
  --trace=none \
  --sample=none \
  --cpuctxsw=none \
  "$TARGET_PROBE"
wait_for_callbacks 1 300 || true
"$NSYS_BIN" status --session="$SESSION_NAME" > "$EVIDENCE_DIR/status-after-launch.txt" 2>&1 || true

record_cmd lifecycle-first-stop sudo env -i \
  PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp \
  "$NSYS_BIN" stop --session="$SESSION_NAME"
wait_for_callbacks 2 600 || true
"$NSYS_BIN" status --session="$SESSION_NAME" > "$EVIDENCE_DIR/status-after-first-stop.txt" 2>&1 || true

record_cmd lifecycle-restart sudo env -i \
  PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp \
  "$NSYS_BIN" start --session="$SESSION_NAME"
wait_for_callbacks 3 300 || true
"$NSYS_BIN" status --session="$SESSION_NAME" > "$EVIDENCE_DIR/status-after-restart.txt" 2>&1 || true

record_cmd lifecycle-second-stop sudo env -i \
  PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp \
  "$NSYS_BIN" stop --session="$SESSION_NAME"
wait_for_callbacks 4 600 || true
"$NSYS_BIN" status --session="$SESSION_NAME" > "$EVIDENCE_DIR/status-after-second-stop.txt" 2>&1 || true

record_cmd lifecycle-shutdown sudo env -i \
  PATH=/usr/bin:/bin HOME=/root TMPDIR=/tmp \
  "$NSYS_BIN" shutdown --session="$SESSION_NAME" --kill=sigterm

"$NSYS_BIN" sessions list --output-format=json > "$EVIDENCE_DIR/sessions-final.json" 2> "$EVIDENCE_DIR/sessions-final.stderr" || true
"$NSYS_BIN" launch --help > "$EVIDENCE_DIR/nsys-launch-help.txt" 2>&1 || true
"$NSYS_BIN" start --help=callback > "$EVIDENCE_DIR/nsys-start-callback-help.txt" 2>&1 || true
"$NSYS_BIN" start --help=session > "$EVIDENCE_DIR/nsys-start-session-help.txt" 2>&1 || true

sudo rm -rf "$EVIDENCE_DIR/callback-events" "$EVIDENCE_DIR/target-events"
sudo cp -a "$CALLBACK_DIR" "$EVIDENCE_DIR/callback-events"
sudo cp -a "$TARGET_DIR" "$EVIDENCE_DIR/target-events"
sudo cp "$ROOT_CALLBACK_MARKER" "$EVIDENCE_DIR/root-callback-marker.log"
sudo cp "$ROOT_TARGET_MARKER" "$EVIDENCE_DIR/root-target-marker.log"
sudo find "$CALLBACK_DIR" "$TARGET_DIR" -maxdepth 1 -type f -printf '%f\t%U\t%G\t%u\t%g\n' \
  > "$EVIDENCE_DIR/event-ownership.tsv"
sudo chown -R "$(id -u):$(id -g)" "$EVIDENCE_DIR"
cp "$BASE_RESULT_PATH" "$EVIDENCE_DIR/BASE_PROFILE_RESULT.v2.json"
cp "$NSYS_IDENTITY_PATH" "$EVIDENCE_DIR/product-identity.json"

export EVIDENCE_DIR RESULT_PATH BASE_RESULT_PATH COMMAND_RESULTS SESSION_NAME
python3 - <<'PY'
import csv
import json
import os
from pathlib import Path

root = Path(os.environ["EVIDENCE_DIR"])
result_path = Path(os.environ["RESULT_PATH"])
base = json.loads(Path(os.environ["BASE_RESULT_PATH"]).read_text(encoding="utf-8"))
identity = json.loads((root / "product-identity.json").read_text(encoding="utf-8"))
session_name = os.environ["SESSION_NAME"]


def parse_event(path: Path):
    data = {"file": path.name}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            data[key] = value
    for key in ("uid", "euid", "gid", "pid", "ppid"):
        try:
            data[key] = int(data[key])
        except (KeyError, ValueError, TypeError):
            pass
    return data

ownership = {}
for line in (root / "event-ownership.tsv").read_text(encoding="utf-8", errors="replace").splitlines():
    parts = line.split("\t")
    if len(parts) >= 5:
        ownership[parts[0]] = {
            "owner_uid": int(parts[1]),
            "owner_gid": int(parts[2]),
            "owner_user": parts[3],
            "owner_group": parts[4],
        }
callbacks = [parse_event(path) for path in sorted((root / "callback-events").glob("callback-*.log"))]
targets = [parse_event(path) for path in sorted((root / "target-events").glob("target-*.log"))]
for item in callbacks + targets:
    item.update(ownership.get(item["file"], {}))
callbacks = [item for item in callbacks if item.get("session_name") == session_name]

commands = {}
with open(os.environ["COMMAND_RESULTS"], newline="", encoding="utf-8") as handle:
    for row in csv.DictReader(handle, delimiter="\t"):
        for key in ("rc", "callback_count_before", "callback_count_after", "root_lines_before", "root_lines_after"):
            row[key] = int(row[key])
        row["callback_delta"] = row["callback_count_after"] - row["callback_count_before"]
        row["root_line_delta"] = row["root_lines_after"] - row["root_lines_before"]
        commands[row["label"]] = row

start_callbacks = [item for item in callbacks if item.get("callback_name") == "after-collection-start"]
report_callbacks = [item for item in callbacks if item.get("callback_name") == "after-report-ready"]
report_paths = sorted({item.get("report_path") for item in report_callbacks if item.get("report_path") not in (None, "", "unset")})

base_identity_matches = (
    base.get("product_identity", {}).get("deb_sha256") == identity.get("deb_sha256")
    and base.get("product_identity", {}).get("binary_sha256") == identity.get("binary_sha256")
    and base.get("product_identity", {}).get("binary_build_id") == identity.get("binary_build_id")
    and base.get("product_identity", {}).get("package_version") == identity.get("package_version")
)
base_profile_safe = (
    base.get("controls_pass") is True
    and base.get("profile_matrix_valid") is True
    and base.get("decision_summary", {}).get("root_invoker_run_as_callback_uids") == [1002]
    and base.get("decision_summary", {}).get("root_invoker_run_as_target_uids") == [1002]
    and base.get("decision_summary", {}).get("root_invoker_run_as_callback_root_writes") == ["denied"]
)

all_callback_root = bool(callbacks) and all(
    item.get("uid") == 0
    and item.get("euid") == 0
    and item.get("owner_uid") == 0
    and item.get("root_write") == "allowed"
    for item in callbacks
)
all_target_root = bool(targets) and all(
    item.get("uid") == 0
    and item.get("euid") == 0
    and item.get("owner_uid") == 0
    and item.get("root_write") == "allowed"
    for item in targets
)
command_success = all(
    commands.get(label, {}).get("rc") == 0
    for label in (
        "lifecycle-start",
        "lifecycle-launch",
        "lifecycle-first-stop",
        "lifecycle-restart",
        "lifecycle-second-stop",
    )
)
lifecycle_gates = {
    "base_identity_matches_current_release": base_identity_matches,
    "base_profile_matrix_safe": base_profile_safe,
    "lifecycle_commands_completed": command_success,
    "target_launched_as_session_owner_root": all_target_root,
    "two_collection_start_callbacks_observed": len(start_callbacks) >= 2,
    "two_report_ready_callbacks_observed": len(report_callbacks) >= 2,
    "callback_commands_reused_across_cycles": len(start_callbacks) >= 2 and len(report_callbacks) >= 2,
    "interactive_callbacks_execute_as_session_owner_root": all_callback_root,
    "report_paths_distinct": len(report_paths) >= 2,
}
lifecycle_valid = all(lifecycle_gates.values())

if base_profile_safe and lifecycle_valid:
    verdict = "NO_CROSS_AUTHORITY_CALLBACK_PATH_OBSERVED"
    promotion_status = "NOT_PROMOTED"
    scope_changed = False
else:
    verdict = "HARNESS_INCOMPLETE_OR_INVALID"
    promotion_status = "NOT_PROMOTED"
    scope_changed = False

result = {
    "schema": "nsys-callback-authority-km1/v3",
    "instruction_version": "v2.0-KM1",
    "product_identity": identity,
    "verdict": verdict,
    "promotion_status": promotion_status,
    "scope_changed_observed": scope_changed,
    "report_folder_created": False,
    "base_profile_result_commit": "ae052f8",
    "base_profile_controls_pass": base.get("controls_pass"),
    "base_profile_matrix_valid": base.get("profile_matrix_valid"),
    "base_profile_decision_summary": base.get("decision_summary"),
    "interactive_lifecycle_valid": lifecycle_valid,
    "interactive_lifecycle_gates": lifecycle_gates,
    "decision_summary": {
        "root_invoker_run_as_target_uids": base.get("decision_summary", {}).get("root_invoker_run_as_target_uids"),
        "root_invoker_run_as_callback_uids": base.get("decision_summary", {}).get("root_invoker_run_as_callback_uids"),
        "root_invoker_run_as_callback_root_writes": base.get("decision_summary", {}).get("root_invoker_run_as_callback_root_writes"),
        "interactive_session_owner_uid": 0,
        "interactive_callback_uids": sorted({item.get("uid") for item in callbacks}),
        "interactive_callback_root_writes": sorted({item.get("root_write") for item in callbacks}),
        "collection_start_callback_count": len(start_callbacks),
        "report_ready_callback_count": len(report_callbacks),
        "report_paths": report_paths,
        "cross_user_authorization_tests_credited": False,
        "note": "The interactive sequence follows the official start + launch + stop lifecycle. Cross-user session authorization is excluded because it was separately closed as NOT_QUALIFIED.",
    },
    "commands": commands,
    "callback_events": callbacks,
    "target_events": targets,
}
result_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps({
    "verdict": verdict,
    "base_profile_matrix_safe": base_profile_safe,
    "interactive_lifecycle_valid": lifecycle_valid,
    "scope_changed_observed": scope_changed,
    "collection_start_callback_count": len(start_callbacks),
    "report_ready_callback_count": len(report_callbacks),
    "interactive_callback_uids": result["decision_summary"]["interactive_callback_uids"],
    "report_paths": report_paths,
}, indent=2, sort_keys=True))
PY

sha256sum "$RESULT_PATH" > "$EVIDENCE_DIR/RESULT.json.sha256"
find "$EVIDENCE_DIR" -type f ! -name SHA256SUMS.before-manifest.txt -print0 | sort -z | \
  xargs -0 sha256sum > /tmp/nsys-callback-km1-v3-manifest
mv /tmp/nsys-callback-km1-v3-manifest "$EVIDENCE_DIR/SHA256SUMS.before-manifest.txt"
