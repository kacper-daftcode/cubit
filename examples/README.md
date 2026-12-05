# Examples

This directory contains two categories of files:

## 1. Runnable SM120 SASS Kernel Examples

Hand-written Blackwell SASS kernels and CUDA driver host harnesses demonstrating standalone assembly with `cubit asm`:

| File | Description |
|---|---|
| `qmma_fp8.sass` | FP8 `QMMA.16832` tensor-core GEMM/GEMV kernel |
| `qmma_gemv_nodesc.sass`, `test_qmma_gemv.cu` | Descriptor-less `QMMA` GEMV kernel + host runner |
| `qmma_sp_gemv_nodesc.sass` | 2:4 structured-sparse `QMMA.SP` GEMV kernel |
| `qmma_pipelined.sass`, `qmma_pipelined_v2.sass`, `test_pipelined.cu` | Software-pipelined `LDGSTS` + `QMMA` kernels + host runner |
| `imma_u8.sass` | INT8 `IMMA.16832.U8.U8` tensor-core kernel |

Assemble any `.sass` kernel directly to a `.cubin` with zero `nvcc`/`ptxas`:

```bash
cubit asm examples/qmma_fp8.sass -o /tmp/qmma_fp8.cubin
```

## 2. Cargo Audit & Analysis Utilities (`cargo run --release --example <name>`)

Small Rust binaries used by the test suite and `tools/` scripts:

| Example Binary | Purpose |
|---|---|
| `audit_manifest` | Batch strict round-trip verification across cubin manifests |
| `audit_words` | High-speed decode/print/re-encode oracle used by `tools/audit_dynamic.py` |
| `depdump` | Dump per-instruction register defs/uses (`rd`/`ru` and scheduler `sd`/`su`) |
| `depslack` | Inspect dependency stall slack across scheduled kernels |
| `opgaps` | Report instructions lacking def/use modeling in `src/sync_class.rs` |
| `ptxlower` | Minimal PTX-lowering experiment harness |
| `recheck_failures` | Re-test saved `failures.jsonl` records against an updated table |
| `text_keys` | List canonical instruction keys matched by SASS text lines |
