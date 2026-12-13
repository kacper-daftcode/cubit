# Scheduler, Barrier & Verifier Environment Flags

By default, `cubit asm` schedules instructions that do not carry an explicit `[B:R:W:Y:S]` frozen control code using a conservative, safety-first scoreboard and stall allocator. Every advanced scheduler, barrier-colouring, yield-policy, and legality-verifier flag below is **opt-in** via environment variables.

For historical measurement notes and open items referenced as `A*` below, see [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md).

---

## 1. Scoreboard & Barrier Allocation

| Environment Variable | Scope | Behavior |
|---|---|---|
| `CUBIT_SB_SHARE=1` | Scheduler | Enables counter-semantics scoreboard sharing (matching `ptxas`). Significantly helps scoreboard-starved kernels such as sparse-MLA attention (up to 1.6×), time-neutral on non-starved MoE kernels (`A13`). |
| `CUBIT_SB_LONG_KEEP=1` | With `CUBIT_SB_SHARE=1` | Dedicates the top scoreboards exclusively to long loads and long store latches so short-latency waits do not prematurely drain prefetches. |
| `CUBIT_RB_CHAIN=1` | Scheduler | Adds read-barrier chaining on sub-word global loads. Helpful on select high-K prefill kernels, can add overhead on others (`A19`). |
| `CUBIT_MMA_SRC_RB=0` | Scheduler | Drops read barriers automatically placed on MMA source fragments (matching `ptxas`; default keeps them on, `A22`). |
| `CUBIT_GUARDED_READER_SETTLES=1` | Scheduler | Allows a guarded first reader of a load to settle its write barrier (`A24`). |
| `CUBIT_WAW_WAIT=0\|1` | Scheduler | Controls whether the barrier allocator inserts a wait before a write-after-write on a still-pending scoreboarded register (`BUG-489`). |
| `CUBIT_SYNC_CLASSES=1` | SM120 | Assigns full control classes to synchronization/async words (mbarriers, bulk copies, async-proxy fences, `USETMAXREG`, collectives) and extends operand modeling for `nvcc`-shaped kernels (`docs/SM120_ASYNC_IDIOMS.md`, `A29`). |
| `CUBIT_WAIT_POLICY=1` | With `CUBIT_SYNC_CLASSES=1` | Combines scoreboard wait-placement policies so instructions do not wait behind young results they do not read while preserving guarded-producer safety (`A49`, `A50`). |
| `CUBIT_LOAD_COVER=1` | With `CUBIT_WAIT_POLICY=1` | Matches vendor shared-memory load batching (omits redundant barriers under younger shared loads, `A57`). |
| `CUBIT_CONST_ALONE=1` | Scheduler | Keeps independent `LDC`/`LDCU` constant loads on separate scoreboards while scoreboards are available (`A59`). |
| `CUBIT_WAIT_DRAINED=head\|paths` | With `CUBIT_WAIT_POLICY=1` | Omits waits on scoreboards already drained by an earlier wait on every reaching CFG path (`head` for loop-head rounds, `paths` across full CFG including jump tables, `A63`, `A67`). |
| `CUBIT_SB_KIND=narrow\|wide` | With `CUBIT_WAIT_POLICY=1` | Assigns scoreboards by barrier kind (read barriers separated from own write barriers and global loads, `A65`). |
| `CUBIT_LOAD_TOP=1` | With `CUBIT_WAIT_POLICY=1` | Hoists global-load waits to the loop header branch and mirrors ordered-event waits when read barriers move (`A68`). |
| `CUBIT_SB_APART=1` | With `CUBIT_WAIT_POLICY=1` | Prevents write-barrier uses from sharing a scoreboard with an overlapping pending read barrier (`A69`). |
| `CUBIT_SB_NEAR=1` | With `CUBIT_WAIT_POLICY=1` | Reassigns short-flight `LDC`/`S2R`/`CS2R` results and copy-word read barriers inside `LDGSTS` inner loops to free scoreboards (`A70`). |

---

## 2. Dependency-Aware Stall Scheduler (`CUBIT_SCHED2`)

`CUBIT_SCHED2` switches stall charging from producer-side margins to consumer-side dependency-aware stalls (`cubit asm` CLI only).

| Environment Variable | Scope | Behavior |
|---|---|---|
| `CUBIT_SCHED2=1` | `cubit asm` | Enables dependency-aware stall calculation. |
| `CUBIT_SCHED2_LAT=<arch\|path>` | With `CUBIT_SCHED2=1` | Loads pair dependency latencies from `tables/dep_latency_sm120.json` (`sm120`), `tables/dep_latency_sm120_silicon.json` (`sm120-silicon`), `tables/dep_latency_sm103a.json` (`sm103a`), or a custom JSON path. |
| `CUBIT_SCHED2_STRICT=1` | With `CUBIT_SCHED2=1` | Fails assembly if an instruction has unmodeled operand defs/uses. |
| `CUBIT_MMA_PTXAS=1` | With `CUBIT_SCHED2=1` | Replaces conservative MMA writeback drains with `ptxas`-style issue distances. |
| `CUBIT_SCHED2_MEMSTALL=table` | With `CUBIT_SCHED2_LAT` | Delegates memory-instruction stall margins to the latency table rather than fixed pass defaults (`A38`). |
| `CUBIT_SCHED2_LOWER=1` | With `CUBIT_SCHED2_MEMSTALL=table` | Runs a post-legalizer pass to lower stalls that no active requirement demands (`A46`). |
| `CUBIT_SCHED2_PACE=tensor` | With legalizer | Enforces minimum stall 2 between consecutive `IADD3`/`LEA`/`LOP3`/`PRMT`/`SHF` ops inside tensor loops (`A61`). |
| `CUBIT_CELL_ROWS=<file>` | With `CUBIT_SCHED2_LAT` | Overrides specific latency-table cells for a single build with validated floor-checked rows (`A73`; optional `CUBIT_CELL_ROWS_HIS=<file>` reference dump). |

---

## 3. Yield-Flag Policies

| Environment Variable | Scope | Behavior |
|---|---|---|
| `CUBIT_YIELD_HOLD=1\|2\|1n\|2n\|1n:nodiv\|2n:nodiv` | With `CUBIT_SYNC_CLASSES=1` | Clears the yield flag on fixed-latency non-barrier instructions at stall 1 (or 1..2) outside tensor loops (`n` restricts to natural non-tensor loops; `:nodiv` skips loops with `BRA.DIV`, `A55`, `A56`, `A75`). |
| `CUBIT_YIELD_HOLD_FRAME=1` | With `CUBIT_YIELD_HOLD=1n\|2n` | Extends `CUBIT_YIELD_HOLD` to pre-scheduled frame instructions inside natural non-tensor loops (`A58`). |
| `CUBIT_TENSOR_YIELD=holds` | With `CUBIT_SYNC_CLASSES=1` | Sets the yield flag on plain fixed-latency instructions with stall `3..=11` inside tensor loops (`A60`). |
| `CUBIT_FLAG_RULE=1\|<kinds>\|none` | With `CUBIT_SCHED2_LAT` | Final pass computing yield flags purely from final stalls and dropping `.reuse` on flagless words (`kinds` subset of `alu,mma,nop`; mutually exclusive with `CUBIT_YIELD_HOLD` / `CUBIT_TENSOR_YIELD`, `A74`). |

---

## 4. Legality Verifier & Diagnostics (Read-Only)

None of the diagnostic flags modify generated bytes.

| Environment Variable / CLI | Behavior |
|---|---|
| `CUBIT_VERIFY=1` | Runs the scoreboard & hazard verifier on every assembled kernel (frozen or scheduled), reporting unprotected RAW/WAR, store/`LDGSTS` register-overwrite paths (`STORE PATH`), `WRITE AFTER WRITE`, `SHUFFLE SOURCE` overwrites (`A34`), illegal `.reuse` clobbers (`REUSE FLAG`, `A39`), and SM120 tensor register-hold/landing rules (`TENSOR HOLD`/`TENSOR LANDING`, `A66`). |
| `CUBIT_VERIFY_FLOW=1` | Adds full CFG path-sensitive verification alongside linear text simulation (`A43`). |
| `CUBIT_VERIFY_RBPROBE=1` | Enables the read-barrier coverage probe for `tools/sched_oracle.py` (`A4`). |
| `CUBIT_DEP_VERIFY=1` | Checks all fixed-latency dependencies against the dependency table (select table with `CUBIT_DEP_TABLE=<sm120\|sm120-silicon\|path>`). |
| `CUBIT_VERIFY_JSON=<file>` | Appends one `cubit-legality-1` JSON record per kernel for automated diffing via `cubit legality-diff <seed.jsonl> <candidate.jsonl>` (exits 0 only when the candidate introduces no new or tighter hazards). |
| `CUBIT_DUMP_COLOUR=1` | Prints per-use scoreboard colouring to `stderr`. |
| `CUBIT_DUMP_STALL=1` | Prints the binding stall requirement (`REQ`/`FIRST`/`LEFT`/`UNREACHED`) for every instruction to `stderr`. |
| `CUBIT_ALLOW_OFF_GRID=1` | Disables the SM120 multi-register alignment refusal (`BUG-488`) for deliberate hardware-fault probe generators. |
