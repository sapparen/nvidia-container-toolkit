# libNVVM 13.5.79 mixed-backend state isolation

This isolated research branch tests whether concurrent valid compilations on separate `nvvmProgram` objects can leak process-global backend selection between the documented default backend and the documented `-nvvm-latest` backend.

The experiment requires a stable serial backend discriminator before concurrency results are interpreted. It uses the exact NVIDIA `libnvvm-13-5` version `13.5.79-1`, matched same-mode and serialized controls, reversed mixed pairs, and eight-worker contention. It is research evidence only and is not `REPORT_READY`.
