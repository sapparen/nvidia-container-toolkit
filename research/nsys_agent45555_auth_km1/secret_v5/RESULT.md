# Nsight Systems 2026.6.1 named UUID agent-secret boundary v5

- INSTRUCTION_VERSION: v2.0-KM1
- Package SHA-256: 3455b6832266542fcf3b5a4c60a3abcdd1340444c7307c9ad20731efbeb0686a
- Isolation: private_network_namespace=true;
- Vulnerability claim: none
- Report folder: none

## Case summary

```
case	agent_pid	listener_45555	observer_read_uuid	observer_connect_ok	stderr_first
braced_uuid	no	no	no	no	/tmp/nsys-cli-root/opt/nvidia/nsight-systems-cli/2026.6.1/target-linux-x64/nsys: unrecognized option '--nsys_old_agent_secret' 
compact_uuid	no	no	no	no	/tmp/nsys-cli-root/opt/nvidia/nsight-systems-cli/2026.6.1/target-linux-x64/nsys: unrecognized option '--nsys_old_agent_secret' 
named_uuid	no	no	no	no	/tmp/nsys-cli-root/opt/nvidia/nsight-systems-cli/2026.6.1/target-linux-x64/nsys: unrecognized option '--nsys_old_agent_secret' 
named_uuid_localhost	no	no	no	no	/tmp/nsys-cli-root/opt/nvidia/nsight-systems-cli/2026.6.1/target-linux-x64/nsys: unrecognized option '--nsys_old_agent_secret' 
secret_first	no	no	no	no	/tmp/nsys-cli-root/opt/nvidia/nsight-systems-cli/2026.6.1/target-linux-x64/nsys: unrecognized option '--nsys_old_agent_secret' 
```

## Gate

A named secret that starts a listener, appears in another user’s process view, or accepts TCP connections is implementation evidence only. Promotion requires authentic secret recovery plus a successful protocol operation that crosses into the owner agent’s protected command or data authority, with negative controls and current scope/duplicate clearance.
