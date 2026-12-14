# NVIDIA Nsight Systems 2026.6.1 injection-config causal result

- `INSTRUCTION_VERSION=v2.0-KM1`
- Product: NVIDIA Nsight Systems CLI 2026.6.1
- Debian version: `2026.6.1.251-266139333969v0` (`amd64`)
- Package SHA-256: `3455b6832266542fcf3b5a4c60a3abcdd1340444c7307c9ad20731efbeb0686a`
- Test environment: ephemeral Ubuntu 24.04 GitHub Actions runner
- Workflow run: `49366668204`
- Immutable artifact ID: `16798281524`
- Artifact digest: `sha256:ca931a2c205b006537f554a94e64de5743cc78323fffdbccf38b76ff19d3ed60`
- Generated UTC: `2026-12-14T19:00:51Z`

## Hypothesis

A lower-privileged local user might predict, force, pre-create, or redirect `/tmp/injection_config_<8 lowercase hex>` before a higher-authority Nsight Systems profiling operation opens it with `O_CREAT|O_TRUNC`, causing a protected-file write or later configuration substitution.

## Released-product observations

Twenty-four authentic root `nsys profile` executions completed successfully. Each execution created two configuration paths, for 48 writer observations total. Every observed suffix was unique.

The writer used:

```text
openat(..., "/tmp/injection_config_<8hex>", O_WRONLY|O_CREAT|O_TRUNC, 0666)
```

No `O_EXCL` or `O_NOFOLLOW` was present. Files were created in `/tmp` (`1777`, root-owned) and became root-owned mode `0644` under the runner umask. The package imports `getrandom@GLIBC_2.25`; observed bit fractions across the 48 32-bit suffixes ranged from 0.375 to 0.6875. This is consistent with randomized generation but is not a formal entropy proof.

The launched target ran as UID/GID `1001` and received a generated `QUADD_INJECTION_CONFIG=/tmp/injection_config_<8hex>` value. All 24 generated paths observed by the target were product-selected values.

## Causal controls

A lower-privileged user created:

```text
/tmp/injection_config_feedface -> /tmp/km1-protected/marker
```

The destination was root-owned, mode `0600`, beneath a root-owned mode `0700` directory. The root profiling operation was started with operator environment value:

```text
QUADD_INJECTION_CONFIG=/tmp/injection_config_feedface
```

Nsight replaced that value with a newly generated path (`/tmp/injection_config_f0c7612a`) for the target. The writer opened newly generated paths `/tmp/injection_config_17727bea` and `/tmp/injection_config_f0c7612a`; it never opened `feedface`. The symlink remained present and the protected marker hash was unchanged:

```text
before_sha256=0f9574dc3bf5e86036118e7d2c41e8335697d2b919fc92b3ae90f982c4fe1abb
after_sha256=0f9574dc3bf5e86036118e7d2c41e8335697d2b919fc92b3ae90f982c4fe1abb
marker_changed=false
```

Kernel controls were `fs.protected_symlinks=1` and `fs.protected_regular=2`.

## Result

- Unsafe temporary-file open flags: **confirmed**
- Authentic released-product execution: **confirmed**
- Lower-trust name prediction/control: **not demonstrated**
- Operator-forced writer path: **not honored**
- Pre-created symlink reached by the writer: **no**
- Protected confidentiality/integrity/availability effect: **none demonstrated**
- Separate security authority compromised: **no**
- Technical vulnerability validation: **false**
- CVSS: **not scored; no exploitable path**
- Promotion: **NO_REPORT**

Verdict: `RANDOM_UNFORCED_NAME_NO_REALISTIC_ATTACKER_CONTROL_DEMONSTRATED`.

Under the current NVIDIA program requirements, the unsafe API form alone is theoretical and insufficient. This root is closed as negative unless new first-party evidence establishes realistic pre-open control or prediction of the generated name.

## Duplicate check

Exact internal searches for `/tmp/injection_config_`, `/tmp/devtool-injection`, `libPreRunProcessInjector`, `devtool-inj`, and the root fingerprint found no existing report or matching active intent. Public exact-string searches found no NVIDIA advisory, CVE, or issue documenting this privilege-boundary root as a vulnerability. Existing Nsight package-inventory, `--run-as`, capture-range, perf-daemon, helper-search-path, report-processing, and Python tracks were treated only as duplicate controls.

## Sampled suffixes

```text
0ed3e3d1 84a9320d b405d78c 200372ca 2805c80a 9bb7acda
38363d93 a469ffe3 d1a582bc 780fd728 628e17f0 e88f0527
14c6dc69 d839f96a 28cc88b1 e595864a d968589f 8a3aedaa
dbb372ed 17fe458d c47bf85a 8cdec142 8550f559 6194b52e
93cbcdcf 7bdb687f cf834814 6fcfc490 419dec23 c4136bd4
72d2dc2a cfe75c66 27a16614 f59f6aa0 0f95974b d81f63ee
d5b0a7be df0cc0ad 5c67fdb1 944defaa 2a4029fd 5ec33862
f6bf48ae 49f12199 de8fce15 068cad18 46630612 220d9176
```
