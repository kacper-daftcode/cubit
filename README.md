# cubit

**An open-source Rust assembler, disassembler, and scheduler for NVIDIA Blackwell SASS (`SM120`, `SM103a`, `SM100a`, `SM121a`) — zero `nvcc`, zero `ptxas`, zero PTX.**

**[ISA Databases (`blackwell-isa`) →](https://github.com/kacper-daftcode/blackwell-isa)** · **[Online ISA Reference →](https://kacper-daftcode.github.io/blackwell-isa/)** · **[Tuner & Physics (`sasskit`) →](https://github.com/kacper-daftcode/sasskit)** · **[Benchmarks & Writeups (`blackwellsmatter.com`) →](https://blackwellsmatter.com)**

---

## What `cubit` Does

`cubit` encodes NVIDIA Blackwell SASS text directly into 128-bit machine-code instruction words, decodes cubins back to re-assemblable text, rebuilds existing cubins byte-for-byte, and emits standalone ELF `.cubin` binaries ready for `cuModuleLoad` / `cuLaunchKernel` — completely bypassing `nvcc` and `ptxas`.

### Proven on Blackwell Silicon
- **1,811,600 / 1,811,600 strict round-trip (SM120, gated on every push):** Every 128-bit instruction word across 169 production SM120 cubins (FlashInfer 0.7.2 sparse-MLA & MXFP8 GEMMs, DeepGEMM FP4/FP8, b12x MoE) decodes, prints, re-parses, and re-encodes identically. **157 / 157** code-bearing cubins rebuild byte-for-byte via `disassemble --frozen → asm -T`.
- **Beating closed-source hand assembly by 20%+ on RTX 5090:** Bare-metal `secp256k1` Pollard's Kangaroo kernels written in `cubit` SASS hit **25.36 GH/s Boost / 23.48 GH/s Steady @ 600 W / 23.1–23.4 GH/s live ECDLP solving** on RTX 5090 (**+20.5% to +21.8%** over RetiredCoder's closed-source `RCAsm` binary, **+26.7%** iso-clock on RTX PRO 6000) with **0 `nvdisasm` OPEX errors** (vs 171 in the closed-source cubin) — full writeup at [blackwellsmatter.com](https://blackwellsmatter.com).
- **Fail-closed safety:** Refuses unverified operand combinations, illegal multi-register alignments (`BUG-037`/`BUG-488`), odd `IMAD.WIDE` 64-bit accumulators (`BUG-008`), reserved OPEX control codes, and regcount shadow violations (`BUG-040`).

> **Note for old forks:** Repository history was rewritten once on `2026-11-03` (`v0.2.0`) to purge a committed 195 MB build tree. Re-clone if your fork predates that date.

---

## Install

```bash
git clone https://github.com/kacper-daftcode/cubit.git
cd cubit
cargo build --release       # Rust 1.87+; gzipped ISA tables ship in tables/ and load directly
./target/release/cubit --help
```

No CUDA toolkit is required to assemble or disassemble. Optional verification against NVIDIA's tools (`cubit roundtrip`, `tools/probes/`) uses `nvdisasm` / `cuobjdump` from CUDA 13.

### Python Bindings

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install maturin && pip install -e .
```

```python
import cubit

lo, hi = cubit.encode("IADD3 R5, PT, PT, R9, R4, R5 ;", addr=0)
info   = cubit.decode(lo, hi, addr=0)            # key, mod_group, fields ...
code, n = cubit.asm("    EXIT ;\n", addr=0)      # raw bytes, instruction count
insns  = cubit.decode_kernel("kernel.cubin", "my_kernel")
cubit.select_table("sm103a")                     # switch architecture table per process

# In-memory v2 pipeline API (GIL-released, thread-safe SchedConfig dicts)
arch    = cubit.cubin_arch(cubin_bytes)          # "sm_120" | "sm_103a" | "sm_100a" | "sm_121a"
frozen  = cubit.disassemble_frozen(cubin_bytes)  # {kernel_name: frozen_sass_text}
rebuilt, meta = cubit.asm_template(
    sass_text, cubin_bytes,
    config={"sync_classes": True, "sched2": True, "sched2_lat": "sm120", "sched2_lower": True},
)
seed_leg = cubit.legality_report(frozen["my_kernel"], flow=True)
cand_leg = cubit.legality_report(sass_text, config={"sync_classes": True}, flow=True)
diff     = cubit.legality_diff(seed_leg[0], cand_leg[0])  # diff["ok"] == True iff 0 new/tighter hazards
cfg      = cubit.cfg_analyze(frozen["my_kernel"])         # basic blocks + natural loops
```

See [`docs/PYTHON_API_ARCH_SELECT.md`](docs/PYTHON_API_ARCH_SELECT.md).

---

## Quickstart

```bash
# 1. Decode a 128-bit instruction word and re-encode SASS text
cubit decode 0x000fe200002000007780778068687832
cubit encode "HMUL2.BF16_V2 R104, R104, 5.19229685853482762853e+33, 5.19229685853482762853e+33 ;"

# 2. Disassemble a cubin (--frozen preserves exact [B:R:W:Y:S] schedule + .entry metadata)
cubit disassemble kernel.cubin -k my_kernel
cubit disassemble --frozen kernel.cubin -o kernel.sass

# 3. Rebuild a cubin byte-for-byte from frozen SASS
cubit asm -T kernel.cubin kernel.sass -o rebuilt.cubin && cmp kernel.cubin rebuilt.cubin

# 4. Prove 100% 128-bit round-trip coverage on any cubin
cubit roundtrip-strict kernel.cubin --report report.json --failures failures.jsonl

# 5. Assemble a standalone SM120 kernel from scratch (no nvcc / no ptxas)
cat > add_one.sass <<'EOF'
.entry add_one
    .reg R0-R7
    .param ptr out
    LDCU.64 UR4, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R4, 0x1 ;
    STG.E desc[UR4][R2.64], R4 ;
    EXIT ;
.endentry
EOF
cubit asm add_one.sass -o add_one.cubin
```

Instruction syntax matches NVIDIA `nvdisasm`. On SM120, kernel parameters begin at `c[0x0][0x380]` and the global-memory descriptor lives at `c[0x0][0x358]`. Instructions without a `[B------:R-:W-:Y:S01]` prefix are scheduled automatically; an explicit prefix freezes that instruction's exact control word.

---

## CLI Commands

| Command | Summary |
|---|---|
| `asm` | Assemble `.sass` → `.cubin` (standalone, `-T <template.cubin>` ELF rebuild, or `--eiattr-from`) |
| `disassemble` | Cubin or host ELF → SASS text (`--frozen` emits re-assemblable text with exact schedules) |
| `roundtrip-strict` | Decode → print → re-parse → re-encode every 128-bit word and assert bit-equality |
| `encode` / `decode` / `asm-text` | Single instruction or raw text block ↔ 128-bit words |
| `patch` | Disassemble → re-encode → write patched cubin |
| `ra` / `sched` / `render` | Symbolic register allocation (`--mode full --target sm120`), list scheduling, and text rendering |
| `stallfix` | Raise stalls in hand-scheduled windows to silicon-measured dependency floors (`SM120`, `SM103a`) |
| `legality-diff` | Compare two `CUBIT_VERIFY_JSON` legality reports (regression gate for schedule searches) |
| `merc-dump` / `info` | Dump `.nv.capmerc` Mercury companion sections or print table statistics |

Run `cubit <command> --help` for full flags. Advanced opt-in scheduler, barrier-colouring, yield-policy, and verifier flags (`CUBIT_SCHED2`, `CUBIT_SYNC_CLASSES`, `CUBIT_VERIFY`, etc.) are documented in [`docs/SCHEDULER_FLAGS.md`](docs/SCHEDULER_FLAGS.md).

### Directive Format

```sass
.entry <name>
    .reg R0-R<n>               # register range used by the kernel
    .regcount <N>              # optional: explicit EIATTR_REGCOUNT (emitted by --frozen)
    .param <type> <name> [offset=0x..] [space=N] [logalign=N]
                               # u8/u16/u32/u64/s*/f16/f32/f64, ptr, b8[N]
    .shared [.align A] <name>[<bytes>]
    <instructions, labels, optional [B:R:W:Y:S] control prefixes>
.endentry
```

Multiple `.entry` blocks in one `.sass` file assemble into a single multi-kernel `.cubin`.

---

## Supported Architectures & Vendored ISA Tables

`cubit` vendors gzip-compressed copies of all four [`blackwell-isa`](https://github.com/kacper-daftcode/blackwell-isa) databases in `tables/` (2.5 MB compressed total; decompressed transparently in ~30 ms on load) pinned by SHA-256 in [`tables/SOURCE.json`](tables/SOURCE.json). Select a target with `-t tables/<arch>.json.gz` or `CUBIT_TABLE`.

| Table | Target Silicon | Forms | Variants | Provenance (`_src`) | Verification Gate |
|---|---|---:|---:|---:|---|
| `tables/sm120.json.gz` | RTX 5090 / RTX PRO 6000 (GB202) | 1,030 | 39,568 | **100.00%** (0 unmeasured) | **1,811,600 / 1,811,600** strict words, 157 / 157 cubins byte-exact |
| `tables/sm103a.json.gz` | Blackwell Ultra (B300 SXM6) | 1,053 | 39,399 | **99.32%** | 85,721 / 85,792 strict words across 328 B300/B200 cubins (328/328 frozen exact) |
| `tables/sm100a.json.gz` | Blackwell Datacenter (B200) | 1,051 | 39,219 | **99.22%** | 99.924% exact-minus-schedule on 20.0M-instruction corpus (1,134 cubins) |
| `tables/sm121a.json.gz` | Grace-Blackwell (DGX Spark / GB10) | 1,658 | 50,479 | **98.52%** | 91,927 / 91,927 decode, 91,926 / 91,927 strict re-encode |

Table management commands:
```bash
python3 tools/sync_table.py --check           # verify SHA-256 pins against tables/SOURCE.json
python3 tools/sync_table.py --validate-only   # validate schema, provenance, canonical layout & ratchet
python3 tools/sync_table.py --unpack          # optionally unpack plain .json copies locally (gitignored)
```

---

## Silicon-Verified Blackwell Hardware Laws & Guardrails

Key hardware behaviors measured directly on RTX 5090, RTX PRO 6000 (SM120), and HGX B300 (SM103a) silicon and enforced natively by `cubit`:

- **Register granule shadow (`BUG-040`/`075`):** Declaring `.regcount N` exposes only `R0..R(N-3)`; touching `R(N-2)` or `R(N-1)` raises `CUDA_ERROR_ILLEGAL_INSTRUCTION` (except kernels using `USETMAXREG`).
- **Universal multi-register operand alignment & `.ADD.S64` trap guard (`BUG-037`/`488`):** Measured across 310+ isolated SM120 Probe-B silicon kernels (15 instruction families): every 64-bit register pair (`R`/`UR`) must start on an even register (`%2`), every 128-bit quad (including both quad operands of `LDG.E.256`/`STG.E.256`, `LDCU.128`, `LDSM`/`STSM` quad widths, and 128-bit atomics/`LDGMC`) on a multiple of 4 (`%4`), and `ATOMG`/`ATOM`/`REDG` `.ADD.S64` (Trap 715 even when aligned; use `.ADD.64`) plus `LDCU.256` (`A111`) are refused fail-closed on SM120 (`RZ`/`URZ` and 32-bit operands exempt).
- **RD8 / RD9 Universal Yield & Latency Guardrails (`flag_rule` / `dep_stall`):**
  - **`R2UR -> Stage-0` (`Y=0` + `12c` floor, RD8 Front U C11):** `R2UR` ignores hardware scoreboards; any non-frozen `R2UR` feeding a Tier-3 Stage-0 consumer (`LDCU`, `LDS`, `STS`, `LDG`, `STG`, `LDGSTS`, `ARRIVES`, `SYNCS`, `UTMA*`, `UTC*MMA`) automatically enforces `Y=0` (`0` extra cycles) and Stage-0 latency floors.
  - **`[Y=1, S12..S15]` prohibition (RD9 Front V / SM120 OPEX):** Non-frozen instructions with `stall >= 12` unconditionally enforce `yield_flag = false` (`S12..S15` with `Y=1` collapses to `<= 1..7c` on B300 and is illegal OPEX on SM120).
  - **`sm_103a` carry/guard yield guard (`K4-L`):** Clears `Y` on fixed-latency vector predicate holds (`stall >= 3`) feeding `.X` / `SEL` / `@P` consumers.
- **Barrier-preserving re-scheduling (`CUBIT_KEEP_BARRIERS=1` / `keep_barriers=True`):** Preserves `ptxas`'s `[B:R:W]` scoreboards verbatim (0 instruction insertions, 0 recycle-stale delta) while re-solving fixed-latency/MMA stalls (`mma_spacing`, `mma_acc_latency`) and yield flags.
- **Fail-closed ELF & opaque-word safety:** PC-sensitive offset-shift guard (refuses silent code-size shifts when `.nv.info` carries PC-relative metadata), opaque `__raw__` stall guards, `BRX`/`BRXU` RA fail-closed guard, `DEPBAR` scoreboard reservation, and native `LDG.E.NA{,.64,.128}` decode/encode across all four Blackwell tables.
- **Predicate-guard latency floor (`S13`):** A predicate producer feeding a `@P` guard or guarded branch requires a 13-cycle stall floor (`S12` fails on silicon; `S00` acts as a hardware interlock).
- **Atomics return via write barrier (`BUG-482`):** Consumers of `Rd` from `ATOM`/`ATOMG`/`ATOMS` must wait on the atomic's write barrier.
- **Exact `.nv.shared` sizing (`BUG-483`):** `.nv.shared` controls the exact per-CTA shared-memory carveout; over-declaring by even 1 KB can halve occupancy across carveout boundaries.
- **CUDA 13 ELF identity:** Standalone cubins emit CUDA 13 ELF headers (`EI_OSABI 0x41`, `EI_ABIVERSION 8`); requires driver 580+ (CUDA 13.x).

---

## Testing & CI

```bash
# Fast parallel release test suite (~2 min on 16 cores across 781 integration test binaries)
python3 tools/test_suite.py --release -j "$(nproc)" -t 2

# Doc tests, clippy, and table gates (exact CI checks)
python3 tools/sync_table.py --validate-only
python3 tools/sync_table.py --check
cargo test --release --doc
cargo clippy --release -- -D warnings
```

---

## Repository Layout & Documentation

```text
src/               Rust crate (library, CLI binary, optional PyO3 Python extension)
tables/            Vendored gzipped ISA tables (SM120/SM103a/SM100a/SM121a), dep_latency_*.json, SOURCE.json
examples/          Runnable SM120 SASS kernels + Cargo audit/analysis utilities (see examples/README.md)
tests/             781 integration tests + tests/fixtures/ nvdisasm verification fixtures
tools/             sync_table.py, tablefmt.py, test_suite.py, audit_*.py, probes/, stallfloor/
docs/              Detailed engineering documentation (indexed below)
```

### Documentation Index
- [`docs/SCHEDULER_FLAGS.md`](docs/SCHEDULER_FLAGS.md) — opt-in scheduler, barrier-colouring, yield-policy, and legality-verifier environment flags
- [`docs/ENCODER_GUARDS.md`](docs/ENCODER_GUARDS.md) — fail-closed encoder checks and the silicon faults behind them
- [`docs/SM120_CONTROL_OPEX.md`](docs/SM120_CONTROL_OPEX.md) — 128-bit control-word layout and illegal OPEX stall/yield combinations
- [`docs/SM120_ASYNC_IDIOMS.md`](docs/SM120_ASYNC_IDIOMS.md) — mbarriers, bulk copies, release/acquire chains, `USETMAXREG`, and `VOTEU` on SM120
- [`docs/RA_SYMBOLIC_REGISTERS.md`](docs/RA_SYMBOLIC_REGISTERS.md) — symbolic register allocation (`cubit ra --target sm120`) for kernel generators
- [`docs/MERC13_COMPANIONS.md`](docs/MERC13_COMPANIONS.md) — CUDA 13 ELF & `.nv.capmerc` Mercury companion metadata
- [`docs/sasstuning.md`](docs/sasstuning.md) & [`docs/nvcc-kloop-reference.md`](docs/nvcc-kloop-reference.md) — bare-metal scheduling notes for hand-written SM120 kernels
- [`docs/SM120_STALLFIX_PLAN.md`](docs/SM120_STALLFIX_PLAN.md), [`docs/POSTFIX103_STALLFIX.md`](docs/POSTFIX103_STALLFIX.md), [`docs/SCHED_LEGALITY_ORACLE.md`](docs/SCHED_LEGALITY_ORACLE.md) — stall-floor legality & verification
- [`docs/KNOWN_ISSUES.md`](docs/KNOWN_ISSUES.md), [`docs/TESTS.md`](docs/TESTS.md), [`CHANGELOG.md`](CHANGELOG.md) — open items, test index, and full changelog

---

## Related Projects & Blackwell Stack

- **[blackwell-isa](https://github.com/kacper-daftcode/blackwell-isa)** — Machine-readable Blackwell ISA databases (`168,665` variants across SM120 / SM103a / SM100a / SM121a) and online HTML references vendored by `cubit`.
- **[sasskit](https://github.com/kacper-daftcode/sasskit)** — Post-compilation Blackwell SASS auditor (38 RD1–RD9 rules), 14-pass deterministic rewriter, pure-stdlib TDP/DVFS physics engine (`sasskit.physics`), 4-gate certified tuner, and `.nvlop` factory built on `cubit`'s PyO3 v2 API.
- **[vLLM-Moet](https://github.com/kacper-daftcode/vLLM-Moet)** — Production Blackwell LLM inference stacks combining hand-scheduled `cubit` SASS kernels and `sasskit`-certified binary patches.
- **[blackwellsmatter.com](https://blackwellsmatter.com)** — Blackwell bare-metal engineering deep-dives (#001–#032) and benchmarks powered by `cubit`.

## License

MIT — see [`LICENSE`](LICENSE).
