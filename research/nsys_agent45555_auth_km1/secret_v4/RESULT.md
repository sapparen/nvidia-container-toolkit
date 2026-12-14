# Nsight Systems 2026.6.1 agent-secret boundary v4 — corrected harness

- INSTRUCTION_VERSION: v2.0-KM1
- Package SHA-256: 3455b6832266542fcf3b5a4c60a3abcdd1340444c7307c9ad20731efbeb0686a
- Isolation: private_network_namespace=true;
- Vulnerability claim: none
- Report folder: none

## Corrected case summary

```
case	agent_pid	listener_45555	observer_read_secret	observer_connect_ok	stderr_first
localhost_before_secret	no	no	no	no	Agent secret is expected.
localhost_first	no	no	no	no	Agent secret is expected.
positional_equals	no	no	no	no	Agent secret is expected.
positional_space	no	no	no	no	Agent secret is expected.
secret_before_localhost	no	no	no	no	Agent secret is expected.
```

## Gate

Only an authentic listener and process owned by the target user count. Promotion additionally requires cross-user recovery of controller-created secret material and successful authenticated protocol use yielding a protected command or data capability.
