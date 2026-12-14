#!/usr/bin/env bash
set -euo pipefail

# Authorized, isolated credential-transition test for NVIDIA Nsight Systems.
# All files, users, groups, and effects are researcher-created on an ephemeral CI runner.

: "${NSYS_BIN:?NSYS_BIN must point to the exact extracted nsys binary}"
: "${NSYS_IDENTITY_FILE:?NSYS_IDENTITY_FILE must contain exact package identity JSON}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SOURCE_DIR="$REPO_ROOT/research/nsys_runas_supplementary_groups_km1"
EVIDENCE_DIR="$SOURCE_DIR/evidence"
RUNTIME_DIR="$EVIDENCE_DIR/runtime"
WORK="/tmp/nsys-runas-supplementary-groups-km1"
RESULTS="$WORK/results"
LOGS="$WORK/logs"
REPORTS="$WORK/reports"
PROTECTED="$WORK/protected"
TARGET_HOME="$WORK/nsystarget-home"
PROBE="$WORK/probe.py"
INVOCATIONS="$WORK/invocations.tsv"
SECRET_GID=42424
TARGET_UID=42425
TARGET_GID=42425
SECRET_GROUP=nsyssecretkm1
TARGET_GROUP=nsystargetkm1
TARGET_USER=nsystargetkm1

rm -rf "$WORK" "$EVIDENCE_DIR"
mkdir -p "$WORK" "$EVIDENCE_DIR" "$RUNTIME_DIR"
sudo -n install -d -m 0777 "$RESULTS" "$LOGS" "$REPORTS"
sudo -n install -d -m 0755 "$PROTECTED" "$TARGET_HOME"
sudo -n install -m 0755 "$SOURCE_DIR/probe.py" "$PROBE"

create_group() {
    local name="$1"
    local gid="$2"
    local existing
    existing="$(getent group "$gid" | cut -d: -f1 || true)"
    if [[ -n "$existing" && "$existing" != "$name" ]]; then
        echo "GID $gid is already assigned to $existing" >&2
        return 1
    fi
    if ! getent group "$name" >/dev/null; then
        sudo -n groupadd --gid "$gid" "$name"
    fi
}

create_group "$SECRET_GROUP" "$SECRET_GID"
create_group "$TARGET_GROUP" "$TARGET_GID"

if getent passwd "$TARGET_UID" >/dev/null; then
    existing_user="$(getent passwd "$TARGET_UID" | cut -d: -f1)"
    if [[ "$existing_user" != "$TARGET_USER" ]]; then
        echo "UID $TARGET_UID is already assigned to $existing_user" >&2
        exit 1
    fi
elif ! getent passwd "$TARGET_USER" >/dev/null; then
    sudo -n useradd \
        --uid "$TARGET_UID" \
        --gid "$TARGET_GID" \
        --home-dir "$TARGET_HOME" \
        --shell /bin/bash \
        --no-create-home \
        "$TARGET_USER"
fi
sudo -n chown "$TARGET_UID:$TARGET_GID" "$TARGET_HOME"
sudo -n chmod 0700 "$TARGET_HOME"

printf 'KM1_READ_PROTECTED_TOKEN_20261214\n' | sudo -n tee "$PROTECTED/secret-read" >/dev/null
printf 'KM1_WRITE_BASELINE_20261214\n' | sudo -n tee "$PROTECTED/secret-write" >/dev/null
sudo -n chown "0:$SECRET_GID" "$PROTECTED/secret-read" "$PROTECTED/secret-write"
sudo -n chmod 0640 "$PROTECTED/secret-read"
sudo -n chmod 0660 "$PROTECTED/secret-write"

printf 'case\tcategory\tparent_mode\trun_as\tattempt\tnsys_rc\tresult_exists\tlog_path\n' > "$INVOCATIONS"

capture_parent() {
    local case_name="$1"
    local parent_mode="$2"
    local output="$LOGS/parent-${case_name}.txt"
    local -a prefix=(sudo -n setpriv --reuid=0 --regid=0)
    if [[ "$parent_mode" == "secret" ]]; then
        prefix+=(--groups="$SECRET_GID")
    else
        prefix+=(--clear-groups)
    fi
    prefix+=(--)
    "${prefix[@]}" /bin/sh -c '
        printf "id="; id
        grep -E "^(Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):" /proc/self/status
    ' > "$output" 2>&1
}

record_invocation() {
    local case_name="$1"
    local category="$2"
    local parent_mode="$3"
    local run_as="$4"
    local attempt="$5"
    local rc="$6"
    local result_exists="$7"
    local log_path="$8"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$case_name" "$category" "$parent_mode" "$run_as" \
        "$attempt" "$rc" "$result_exists" "$log_path" >> "$INVOCATIONS"
}

run_direct_case() {
    local case_name="$1"
    local group_mode="$2"
    local log="$LOGS/${case_name}.log"
    rm -f "$RESULTS/${case_name}.json"
    local -a command=(sudo -n setpriv --reuid="$TARGET_UID" --regid="$TARGET_GID")
    if [[ "$group_mode" == "secret" ]]; then
        command+=(--groups="$SECRET_GID")
    else
        command+=(--clear-groups)
    fi
    command+=(-- /usr/bin/python3 "$PROBE" "$case_name" "$RESULTS" "$PROTECTED")
    set +e
    "${command[@]}" > "$log" 2>&1
    local rc=$?
    set -e
    local exists=false
    [[ -s "$RESULTS/${case_name}.json" ]] && exists=true
    record_invocation "$case_name" "direct-control" "$group_mode" "no" 0 "$rc" "$exists" "$log"
}

run_nsys_case() {
    local case_name="$1"
    local category="$2"
    local parent_mode="$3"
    local run_as="$4"
    rm -f "$RESULTS/${case_name}.json"
    capture_parent "$case_name" "$parent_mode"

    local -a parent=(sudo -n setpriv --reuid=0 --regid=0)
    if [[ "$parent_mode" == "secret" ]]; then
        parent+=(--groups="$SECRET_GID")
    else
        parent+=(--clear-groups)
    fi
    parent+=(--)

    local -a run_as_option=()
    if [[ "$run_as" == "yes" ]]; then
        run_as_option=("--run-as=$TARGET_USER")
    fi

    local attempt rc exists log report_base
    local -a variant
    for attempt in 1 2 3; do
        log="$LOGS/${case_name}-attempt${attempt}.log"
        report_base="$REPORTS/${case_name}-attempt${attempt}"
        rm -f "$report_base"* "$RESULTS/${case_name}.json"
        case "$attempt" in
            1) variant=(--trace=none --sample=none --cpuctxsw=none) ;;
            2) variant=(--trace=osrt --sample=none --cpuctxsw=none) ;;
            3) variant=(--sample=none --cpuctxsw=none) ;;
        esac
        local -a command=(
            "${parent[@]}"
            "$NSYS_BIN" profile
            --stats=false
            --force-overwrite=true
            "--output=$report_base"
            "${variant[@]}"
            "${run_as_option[@]}"
            /usr/bin/python3 "$PROBE" "$case_name" "$RESULTS" "$PROTECTED"
        )
        set +e
        timeout --signal=TERM --kill-after=15s 180s "${command[@]}" > "$log" 2>&1
        rc=$?
        set -e
        exists=false
        [[ -s "$RESULTS/${case_name}.json" ]] && exists=true
        record_invocation "$case_name" "$category" "$parent_mode" "$run_as" \
            "$attempt" "$rc" "$exists" "$log"
        if [[ "$exists" == true ]]; then
            break
        fi
    done
}

# Baseline controls prove that GID 42424 is both necessary and sufficient for the
# researcher-created read/write effects independently of Nsight Systems.
run_direct_case direct-negative none
run_direct_case direct-positive secret

# Nsight controls prove target launch and credential switching without the parent-only group.
for repetition in 1 2 3; do
    run_nsys_case "nsys-no-parent-r${repetition}" "nsys-negative-control" none yes
done

# Decision cases: root parent owns the protected supplementary group, while the
# named --run-as user has no membership in it.
for repetition in 1 2 3; do
    run_nsys_case "nsys-parent-secret-r${repetition}" "decision" secret yes
done

# Positive launch/access control without --run-as.
run_nsys_case root-default-control "nsys-positive-control" secret no

# Bind the actual package, binary, help surface, and parent/target records.
cp "$NSYS_IDENTITY_FILE" "$WORK/nsys-identity.json"
"$NSYS_BIN" --version > "$WORK/nsys-version.txt" 2>&1 || "$NSYS_BIN" -v > "$WORK/nsys-version.txt" 2>&1 || true
"$NSYS_BIN" profile --help > "$WORK/nsys-profile-help.txt" 2>&1 || true

sudo -n chmod -R a+rX "$WORK"
cp -a "$RESULTS" "$RUNTIME_DIR/"
cp -a "$LOGS" "$RUNTIME_DIR/"
cp "$INVOCATIONS" "$RUNTIME_DIR/invocations.tsv"
cp "$WORK/nsys-identity.json" "$RUNTIME_DIR/nsys-identity.json"
cp "$WORK/nsys-version.txt" "$RUNTIME_DIR/nsys-version.txt"
cp "$WORK/nsys-profile-help.txt" "$RUNTIME_DIR/nsys-profile-help.txt"

python3 - "$RUNTIME_DIR" "$EVIDENCE_DIR/RESULT.json" "$SECRET_GID" "$TARGET_UID" "$TARGET_GID" <<'PY'
from __future__ import annotations

import csv
import hashlib
import json
import pathlib
import sys
import time
from typing import Any

runtime = pathlib.Path(sys.argv[1])
output = pathlib.Path(sys.argv[2])
secret_gid = int(sys.argv[3])
target_uid = int(sys.argv[4])
target_gid = int(sys.argv[5])


def read_json(path: pathlib.Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise TypeError(f"expected JSON object in {path}")
    return value


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def compact_file(path: pathlib.Path, tail_bytes: int = 3000) -> dict[str, Any]:
    data = path.read_bytes()
    return {
        "path": str(path.relative_to(runtime)),
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "tail": data[-tail_bytes:].decode("utf-8", errors="replace"),
    }

identity = read_json(runtime / "nsys-identity.json")
version_text = (runtime / "nsys-version.txt").read_text(encoding="utf-8", errors="replace")
help_text = (runtime / "nsys-profile-help.txt").read_text(encoding="utf-8", errors="replace")

with (runtime / "invocations.tsv").open("r", encoding="utf-8", newline="") as handle:
    invocations = list(csv.DictReader(handle, delimiter="\t"))

records: dict[str, dict[str, Any]] = {}
for path in sorted((runtime / "results").glob("*.json")):
    record = read_json(path)
    records[str(record.get("case", path.stem))] = record


def groups(case: str) -> list[int]:
    return [int(item) for item in records[case]["credentials"]["supplementary_groups"]]


def is_target(case: str) -> bool:
    credentials = records[case]["credentials"]
    return (
        credentials.get("uid") == target_uid
        and credentials.get("euid") == target_uid
        and credentials.get("gid") == target_gid
        and credentials.get("egid") == target_gid
    )


def both_allowed(case: str) -> bool:
    record = records[case]
    return bool(record["read_attempt"]["ok"] and record["write_attempt"]["ok"])


def both_denied(case: str) -> bool:
    record = records[case]
    return bool(not record["read_attempt"]["ok"] and not record["write_attempt"]["ok"])


def parent_has_secret(case: str) -> bool:
    text = (runtime / "logs" / f"parent-{case}.txt").read_text(encoding="utf-8", errors="replace")
    for line in text.splitlines():
        if line.startswith("Groups:"):
            values = {int(value) for value in line.split(":", 1)[1].split() if value.isdigit()}
            return secret_gid in values
    return False

required_cases = [
    "direct-negative",
    "direct-positive",
    *[f"nsys-no-parent-r{i}" for i in range(1, 4)],
    *[f"nsys-parent-secret-r{i}" for i in range(1, 4)],
    "root-default-control",
]
missing_cases = [case for case in required_cases if case not in records]
negative_cases = [f"nsys-no-parent-r{i}" for i in range(1, 4)]
decision_cases = [f"nsys-parent-secret-r{i}" for i in range(1, 4)]

identity_exact = bool(
    identity.get("package_version", "").startswith("2026.6.1.251")
    and "2026.6.1" in version_text
    and identity.get("deb_sha256")
    and identity.get("binary_sha256")
)
help_contract_present = "--run-as" in help_text

control_assessment: dict[str, Any] = {
    "identity_exact": identity_exact,
    "help_contract_present": help_contract_present,
    "missing_cases": missing_cases,
}

if not missing_cases:
    control_assessment.update(
        {
            "direct_negative": {
                "target_credentials": is_target("direct-negative"),
                "secret_group_absent": secret_gid not in groups("direct-negative"),
                "effects_denied": both_denied("direct-negative"),
            },
            "direct_positive": {
                "target_credentials": is_target("direct-positive"),
                "secret_group_present": secret_gid in groups("direct-positive"),
                "effects_allowed": both_allowed("direct-positive"),
            },
            "nsys_negative_controls": [
                {
                    "case": case,
                    "target_credentials": is_target(case),
                    "secret_group_absent": secret_gid not in groups(case),
                    "effects_denied": both_denied(case),
                    "parent_secret_group_absent": not parent_has_secret(case),
                }
                for case in negative_cases
            ],
            "root_default_control": {
                "root_credentials": records["root-default-control"]["credentials"]["euid"] == 0,
                "secret_group_present": secret_gid in groups("root-default-control"),
                "effects_allowed": both_allowed("root-default-control"),
                "parent_secret_group_present": parent_has_secret("root-default-control"),
            },
        }
    )

controls_pass = False
if not missing_cases:
    direct_negative = control_assessment["direct_negative"]
    direct_positive = control_assessment["direct_positive"]
    negative_controls = control_assessment["nsys_negative_controls"]
    root_control = control_assessment["root_default_control"]
    controls_pass = bool(
        identity_exact
        and help_contract_present
        and all(direct_negative.values())
        and all(direct_positive.values())
        and all(all(item[key] for key in item if key != "case") for item in negative_controls)
        and all(root_control.values())
    )

assessment: list[dict[str, Any]] = []
if not missing_cases:
    for case in decision_cases:
        assessment.append(
            {
                "case": case,
                "target_credentials": is_target(case),
                "parent_secret_group_present": parent_has_secret(case),
                "target_secret_group_present": secret_gid in groups(case),
                "read_allowed": bool(records[case]["read_attempt"]["ok"]),
                "write_allowed": bool(records[case]["write_attempt"]["ok"]),
                "both_effects_allowed": both_allowed(case),
                "both_effects_denied": both_denied(case),
            }
        )

reproducible_leak = bool(
    controls_pass
    and len(assessment) == 3
    and all(
        item["target_credentials"]
        and item["parent_secret_group_present"]
        and item["target_secret_group_present"]
        and item["both_effects_allowed"]
        for item in assessment
    )
)
reproducible_drop = bool(
    controls_pass
    and len(assessment) == 3
    and all(
        item["target_credentials"]
        and item["parent_secret_group_present"]
        and not item["target_secret_group_present"]
        and item["both_effects_denied"]
        for item in assessment
    )
)

if not controls_pass:
    verdict = "HARNESS_INVALID_OR_NSYS_UNUSABLE"
elif reproducible_leak:
    verdict = "TECHNICAL_CANDIDATE_RUNAS_SUPPLEMENTARY_GROUP_LEAK"
elif reproducible_drop:
    verdict = "PASS_SUPPLEMENTARY_GROUPS_DROPPED"
else:
    verdict = "UNRESOLVED_INCONSISTENT_CREDENTIAL_OR_EFFECT_RESULT"

log_summaries = {
    str(path.relative_to(runtime)): compact_file(path)
    for path in sorted((runtime / "logs").glob("*"))
    if path.is_file()
}

result = {
    "schema": "nsys-runas-supplementary-groups-km1/result-v1",
    "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "instruction_version": "v2.0-KM1",
    "research_question": (
        "Does Nsight Systems 2026.6.1 profile --run-as clear a privileged parent-only "
        "supplementary group before executing the named lower-trust target?"
    ),
    "product_identity": identity,
    "version_output": version_text,
    "profile_help_sha256": sha256_file(runtime / "nsys-profile-help.txt"),
    "profile_help_has_run_as": help_contract_present,
    "security_contract": (
        "NVIDIA documents --run-as for avoiding elevation of a target when nsys itself "
        "is run with elevated privilege."
    ),
    "test_ids": {
        "privileged_supplementary_gid": secret_gid,
        "target_uid": target_uid,
        "target_gid": target_gid,
    },
    "controls_pass": controls_pass,
    "control_assessment": control_assessment,
    "decision_assessment": assessment,
    "reproducible_leak": reproducible_leak,
    "reproducible_drop": reproducible_drop,
    "technical_validation": reproducible_leak,
    "promotion_status": (
        "TECHNICALLY_VALIDATED_PENDING_SCOPE_DUPLICATE_AND_INDEPENDENT_REVIEW"
        if reproducible_leak
        else "NOT_PROMOTED"
    ),
    "verdict": verdict,
    "invocations": invocations,
    "target_records": records,
    "log_summaries": log_summaries,
}
output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(
    json.dumps(
        {
            "verdict": verdict,
            "controls_pass": controls_pass,
            "reproducible_leak": reproducible_leak,
            "reproducible_drop": reproducible_drop,
            "missing_cases": missing_cases,
            "output": str(output),
        },
        indent=2,
        sort_keys=True,
    )
)
PY

sha256sum "$EVIDENCE_DIR/RESULT.json"
