# Nsight Systems 2026.6.1 source-to-sink gate

- Status: SOURCE_TO_SINK_SIGNAL_REQUIRES_CAUSAL_PARSER_TESTING
- Technical vulnerability validated: false
- Separate authority compromise: false
- Protected effect: false
- Report folder: none

## Modes
- systemwide: exit_code=143
- runas: exit_code=193

## Observations
- perf_map_access_observed: false
- jit_dump_access_observed: false
- target_elf_access_observed: true
- target_proc_mapping_access_observed: true

## Promotion gate
No promotion from file access, output pollution, parser rejection, or process crash alone. A deterministic compromise of a separate privileged authority and a protected confidentiality, integrity, or availability effect are required.
