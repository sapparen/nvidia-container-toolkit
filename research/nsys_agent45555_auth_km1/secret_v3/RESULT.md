# Nsight Systems 2026.6.1 agent-secret boundary v3

- INSTRUCTION_VERSION: v2.0-KM1
- Package SHA-256: 3455b6832266542fcf3b5a4c60a3abcdd1340444c7307c9ad20731efbeb0686a
- Isolation: private_network_namespace=true;
- Vulnerability claim: none
- Report folder: none

## Case summary

```
case	listener_45555	agent_alive	observer_cmdline_contains_secret	observer_connect_ok
localhost_before_secret	no	yes	no	no
localhost_first	no	yes	no	no
positional_equals	no	yes	no	no
positional_space	no	yes	no	no
secret_before_localhost	no	yes	no	no
```

## Gate

Secret presence in argv or connection acceptance is implementation evidence only. Promotion requires a second user to recover the real controller-created secret and use it in the authentic protocol to gain a protected command or data capability from the owner agent. A listener, readable argv, cleartext transport, malformed-frame behavior, or crash alone is insufficient.
