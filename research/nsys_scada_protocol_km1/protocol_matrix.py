#!/usr/bin/env python3
"""Bounded local protocol mapping for Nsight Systems scada_metrics.

The harness binds attacker-owned AF_UNIX stream sockets under /tmp, launches the
exact released plugin as root via sudo in an isolated CI runner, captures peer
credentials and the plugin's first request, and replies with small, fixed test
frames. It does not target any external service or persistent host resource.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import signal
import socket
import struct
import subprocess
import time
from dataclasses import dataclass
from typing import Any

MAX_READ = 65536
CONNECT_TIMEOUT = 5.0
IO_TIMEOUT = 3.0
PROCESS_TIMEOUT = 10.0


@dataclass(frozen=True)
class Case:
    name: str
    opcode: int
    payload: bytes
    layout: str = "opcode_len_le"


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def frame(case: Case) -> bytes:
    n = len(case.payload)
    if case.layout == "opcode_len_le":
        return bytes([case.opcode]) + struct.pack("<I", n) + case.payload
    if case.layout == "len_le_opcode":
        return struct.pack("<I", n) + bytes([case.opcode]) + case.payload
    if case.layout == "opcode_len_be":
        return bytes([case.opcode]) + struct.pack(">I", n) + case.payload
    if case.layout == "len_be_opcode":
        return struct.pack(">I", n) + bytes([case.opcode]) + case.payload
    raise ValueError(f"unknown layout: {case.layout}")


def read_available(conn: socket.socket, timeout: float = IO_TIMEOUT) -> bytes:
    conn.settimeout(timeout)
    data = bytearray()
    while len(data) < MAX_READ:
        try:
            chunk = conn.recv(min(4096, MAX_READ - len(data)))
        except socket.timeout:
            break
        if not chunk:
            break
        data.extend(chunk)
        if len(data) >= 5:
            conn.settimeout(0.25)
    return bytes(data)


def peer_credentials(conn: socket.socket) -> dict[str, int] | None:
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        pid, uid, gid = struct.unpack("3i", raw)
        return {"pid": pid, "uid": uid, "gid": gid}
    except (AttributeError, OSError, struct.error):
        return None


def process_identity(pid: int | None) -> dict[str, Any]:
    out: dict[str, Any] = {"pid": pid, "exe": None, "status_uid": None, "status_gid": None}
    if not pid:
        return out
    try:
        out["exe"] = os.readlink(f"/proc/{pid}/exe")
    except OSError as exc:
        out["exe_error"] = repr(exc)
    try:
        status = pathlib.Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
        for line in status.splitlines():
            if line.startswith("Uid:"):
                out["status_uid"] = [int(x) for x in line.split()[1:]]
            elif line.startswith("Gid:"):
                out["status_gid"] = [int(x) for x in line.split()[1:]]
    except OSError as exc:
        out["status_error"] = repr(exc)
    return out


def stop_process(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=2)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass


def run_case(binary: pathlib.Path, out_dir: pathlib.Path, case: Case) -> dict[str, Any]:
    sock_path = pathlib.Path(f"/tmp/nsys-scada-proto-{os.getpid()}-{case.name}.sock")
    if len(str(sock_path).encode()) >= 100:
        raise RuntimeError(f"socket path too long: {sock_path}")
    try:
        sock_path.unlink()
    except FileNotFoundError:
        pass

    case_dir = out_dir / "cases" / case.name
    case_dir.mkdir(parents=True, exist_ok=True)
    response = frame(case)
    result: dict[str, Any] = {
        "name": case.name,
        "layout": case.layout,
        "opcode": case.opcode,
        "payload_utf8": case.payload.decode("utf-8", errors="replace"),
        "payload_len": len(case.payload),
        "response_hex": response.hex(),
        "socket_path": str(sock_path),
        "listener_uid": os.getuid(),
        "listener_gid": os.getgid(),
        "accepted": False,
        "peer": None,
        "peer_identity": None,
        "first_request_hex": "",
        "first_request_len": 0,
        "post_response_hex": "",
        "post_response_len": 0,
        "send_error": None,
        "server_error": None,
        "process_rc": None,
        "process_timed_out": False,
        "stdout": "",
        "stderr": "",
    }

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.settimeout(CONNECT_TIMEOUT)
    proc: subprocess.Popen[str] | None = None
    try:
        old_umask = os.umask(0)
        try:
            server.bind(str(sock_path))
        finally:
            os.umask(old_umask)
        os.chmod(sock_path, 0o777)
        server.listen(1)
        cmd = [
            "sudo", "-n", str(binary),
            "--socket-path", str(sock_path),
            "--sampling-frequency", "1",
        ]
        result["command"] = cmd
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        conn, _ = server.accept()
        result["accepted"] = True
        with conn:
            peer = peer_credentials(conn)
            result["peer"] = peer
            result["peer_identity"] = process_identity((peer or {}).get("pid"))
            first = read_available(conn, 1.5)
            result["first_request_hex"] = first.hex()
            result["first_request_len"] = len(first)
            try:
                conn.sendall(response)
            except OSError as exc:
                result["send_error"] = repr(exc)
            if result["send_error"] is None:
                after = read_available(conn, 2.5)
                result["post_response_hex"] = after.hex()
                result["post_response_len"] = len(after)
    except Exception as exc:
        result["server_error"] = repr(exc)
    finally:
        server.close()
        try:
            sock_path.unlink()
        except FileNotFoundError:
            pass

    if proc is not None:
        try:
            stdout, stderr = proc.communicate(timeout=PROCESS_TIMEOUT)
        except subprocess.TimeoutExpired:
            result["process_timed_out"] = True
            stop_process(proc)
            stdout, stderr = proc.communicate()
        result["process_rc"] = proc.returncode
        result["stdout"] = stdout[-20000:]
        result["stderr"] = stderr[-20000:]
    (case_dir / "result.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return result


def classify(cases: list[dict[str, Any]]) -> dict[str, Any]:
    text = "\n".join((c.get("stdout", "") + "\n" + c.get("stderr", "")) for c in cases)
    parsed = [
        c["name"] for c in cases
        if "Metrics schema parsed successfully" in (c.get("stdout", "") + c.get("stderr", ""))
    ]
    validation_markers = (
        "Schema JSON failed validation",
        "Mismatched schema version",
        "Missing or invalid 'SchemaVersion'",
        "Missing or invalid 'Counters'",
        "Missing or invalid 'Histograms'",
    )
    validation = [
        c["name"] for c in cases
        if any(m in (c.get("stdout", "") + c.get("stderr", "")) for m in validation_markers)
    ]
    parse_errors = [
        c["name"] for c in cases
        if "Failed to parse schema JSON" in (c.get("stdout", "") + c.get("stderr", ""))
    ]
    second_requests = [c["name"] for c in cases if c.get("post_response_len", 0) >= 5]
    root_peers = [c["name"] for c in cases if ((c.get("peer") or {}).get("uid") == 0)]
    return {
        "root_peer_cases": root_peers,
        "schema_parsed_cases": parsed,
        "schema_validation_cases": validation,
        "schema_parse_error_cases": parse_errors,
        "second_request_cases": second_requests,
        "parser_consumed_attacker_bytes": bool(parsed or validation or parse_errors),
        "protocol_state_advanced": bool(parsed and second_requests),
        "protected_effect_demonstrated": False,
        "scope_changed_demonstrated": False,
        "code_execution_demonstrated": False,
        "crash_demonstrated": False,
        "bounty_qualification": "NOT_QUALIFIED",
        "promotion_status": "NOT_PROMOTED",
        "combined_output_markers": {
            "expected_get_opcode": "Expected GET_METRICS_SCHEMA opcode" in text,
            "expected_start_opcode": "Expected START_METRICS_SAMPLING opcode" in text,
            "sampling_payload_error": "sampling data payload" in text.lower(),
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--expected-sha256", required=True)
    args = ap.parse_args()

    binary = pathlib.Path(args.binary).resolve()
    out_path = pathlib.Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    actual = sha256_file(binary)
    if actual != args.expected_sha256:
        raise SystemExit(f"binary SHA-256 mismatch: {actual} != {args.expected_sha256}")

    def minimal(version: int) -> bytes:
        return json.dumps(
            {"SchemaVersion": version, "Counters": [], "Histograms": []},
            separators=(",", ":"),
        ).encode()

    cases = [
        Case("empty_object_opcode_len_le", 0, b"{}"),
        Case("minimal_v0_opcode_len_le", 0, minimal(0)),
        Case("minimal_v1_opcode_len_le", 0, minimal(1)),
        Case("minimal_v2_opcode_len_le", 0, minimal(2)),
        Case("invalid_json_opcode_len_le", 0, b"{"),
        Case("minimal_v1_len_le_opcode", 0, minimal(1), "len_le_opcode"),
        Case("minimal_v1_opcode_len_be", 0, minimal(1), "opcode_len_be"),
        Case("wrong_opcode_minimal_v1", 127, minimal(1)),
    ]

    root = out_path.parent
    case_results = [run_case(binary, root, c) for c in cases]
    assessment = classify(case_results)
    result = {
        "schema": "nsys-scada-protocol-km1/v1",
        "instruction_version": "v2.0-KM1",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "research_question": "Can an unprivileged local owner of the fixed legacy SCADA Unix socket supply bytes that the authentic root-run Nsight Systems 2026.6.1 scada_metrics plugin parses or advances into sampling state?",
        "binary": {"path": str(binary), "sha256": actual},
        "safety_bounds": {
            "external_targets": False,
            "persistent_changes": False,
            "max_response_bytes": max(len(frame(c)) for c in cases),
            "max_read_bytes_per_phase": MAX_READ,
            "socket_namespace": "/tmp/nsys-scada-proto-*",
            "payloads": "fixed small JSON/error-control frames only",
        },
        "cases": case_results,
        "assessment": assessment,
        "limitations": [
            "This maps framing and parser reachability only; it does not claim arbitrary code execution or a protected integrity/availability impact.",
            "The plugin is deliberately run as root by the isolated harness; Linux Nsight Systems does not generally require root.",
            "The fixed /tmp endpoint is the legacy_nsys compatibility mode; NVIDIA's scadactl managed mode uses /var/run/scada and is recommended.",
            "No CVSS score or Scope Changed claim is assigned without a distinct protected effect and realistic supported workflow.",
        ],
    }
    out_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(assessment, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
