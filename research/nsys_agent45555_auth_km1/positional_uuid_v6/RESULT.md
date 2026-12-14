# Nsight Systems 2026.6.1 Linux positional UUID boundary v6

- INSTRUCTION_VERSION: v2.0-KM1
- Package SHA-256: 3455b6832266542fcf3b5a4c60a3abcdd1340444c7307c9ad20731efbeb0686a
- Isolation: private_network_namespace=true;
- Vulnerability claim: none
- Report folder: none

## Case summary

```
case	agent_pid	listener_45555	observer_read_uuid	observer_connect_ok	good_raw_timeout	wrong_raw_timeout	stderr_first
braced_uuid	no	no	no	no	no	no	Agent secret is expected.
canonical_uuid	no	no	no	no	no	no	Agent secret is expected.
canonical_uuid_localhost_after	no	no	no	no	no	no	Agent secret is expected.
compact_uuid	no	no	no	no	no	no	Agent secret is expected.
localhost_before_uuid	no	no	no	no	no	no	Agent secret is expected.
```

## Gate

Listener startup, cross-user argv visibility, or a differentiated secret handshake is not sufficient alone. Promotion requires an authentic controller operation that grants the observer a protected command or data capability over the owner agent, plus current scope and duplicate clearance.
