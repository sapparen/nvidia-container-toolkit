# Nsight Systems 2026.6.1 raw-agent boundary — dynamic v2

- INSTRUCTION_VERSION: v2.0-KM1
- Package SHA-256: 3455b6832266542fcf3b5a4c60a3abcdd1340444c7307c9ad20731efbeb0686a
- Isolation: private_network_namespace=true;
- Vulnerability claim: none
- Report folder: none

## Case summary

```
case	listener_45555	connect_ok	alive_after_probes
root_daemon_lock	no	no	false
root_service	no	no	false
user_daemon_lock	no	no	false
user_profile_control	no	no	true
user_service	no	no	false
```

## Gate

A report requires an unauthenticated peer to obtain a protected command or data capability from a separately privileged released-product agent, plus a legitimate-controller control and scope/duplicate clearance. An open port, cleartext transport, accepted connection, malformed-frame behavior, or crash is not sufficient.
