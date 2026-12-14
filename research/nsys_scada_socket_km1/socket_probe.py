#!/usr/bin/env python3
"""Safe local AF_UNIX listener used to observe Nsight Systems SCADA plugin behavior."""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import socket
import struct
import time
from typing import Any


def write_json(path: pathlib.Path, obj: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("stream", "dgram"), required=True)
    parser.add_argument("--path", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--ready", required=True)
    parser.add_argument("--timeout", type=float, default=20.0)
    args = parser.parse_args()

    sock_path = pathlib.Path(args.path)
    log_path = pathlib.Path(args.log)
    ready_path = pathlib.Path(args.ready)
    result: dict[str, Any] = {
        "schema": "nsys-scada-socket-listener/v1",
        "mode": args.mode,
        "path": str(sock_path),
        "uid": os.getuid(),
        "gid": os.getgid(),
        "started_epoch": time.time(),
        "accepted": False,
        "received_len": 0,
        "received_hex": "",
        "peer": None,
        "error": None,
    }

    try:
        if sock_path.exists() or sock_path.is_symlink():
            sock_path.unlink()
        sock_type = socket.SOCK_STREAM if args.mode == "stream" else socket.SOCK_DGRAM
        with socket.socket(socket.AF_UNIX, sock_type) as server:
            server.settimeout(args.timeout)
            old_umask = os.umask(0)
            try:
                server.bind(str(sock_path))
            finally:
                os.umask(old_umask)
            os.chmod(sock_path, 0o777)
            if args.mode == "stream":
                server.listen(4)
            ready_path.write_text("ready\n", encoding="utf-8")

            if args.mode == "stream":
                conn, _ = server.accept()
                with conn:
                    result["accepted"] = True
                    try:
                        raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                        pid, uid, gid = struct.unpack("3i", raw)
                        result["peer"] = {"pid": pid, "uid": uid, "gid": gid}
                    except (AttributeError, OSError, struct.error) as exc:
                        result["peer_error"] = repr(exc)
                    conn.settimeout(2.0)
                    try:
                        data = conn.recv(4096)
                    except socket.timeout:
                        data = b""
                    result["received_len"] = len(data)
                    result["received_hex"] = data.hex()
            else:
                server.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
                data, ancdata, _flags, peer = server.recvmsg(4096, socket.CMSG_SPACE(12))
                result["accepted"] = True
                result["peer_address"] = repr(peer)
                for level, ctype, cdata in ancdata:
                    if level == socket.SOL_SOCKET and ctype == socket.SCM_CREDENTIALS and len(cdata) >= 12:
                        pid, uid, gid = struct.unpack("3i", cdata[:12])
                        result["peer"] = {"pid": pid, "uid": uid, "gid": gid}
                result["received_len"] = len(data)
                result["received_hex"] = data.hex()
    except Exception as exc:  # evidence capture must survive every outcome
        result["error"] = repr(exc)
    finally:
        result["finished_epoch"] = time.time()
        try:
            if not ready_path.exists():
                ready_path.write_text("failed\n", encoding="utf-8")
        except OSError:
            pass
        write_json(log_path, result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
