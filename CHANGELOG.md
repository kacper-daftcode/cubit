# cubit changelog

User-visible changes, newest first. Table syncs name the blackwell-isa revision they vendor
(`tables/SOURCE.json` pins it byte for byte). Numbered `BUG-NNN` entries are the encoder /
decoder findings whose executable specification is `tests/bugNNN_*.rs` (index: `docs/TESTS.md`).

## [Unreleased] — 2026-12-27

- **Vendor `blackwell-isa` `isa14` (`4a0ef6c9`) and retire all Rust ISA row synthesis** (`tables/sm*.json.gz`, `tables/SOURCE.json`, `src/table.rs`, `src/decoder.rs`, `src/printer.rs`):
  - Syncs all four canonical ISA tables to `blackwell-isa@4a0ef6c9` (`sm120`: `1,030` forms / `39,568` variants, `sm103a`: `1,053` / `39,399`, `sm100a`: `1,051` / `39,219`, `sm121a`: `1,658` / `50,479`; `168,665` total variants).
  - Completely retires `IsaTable::supplemental_entries` and `build_supplemental_entries` so zero ISA instruction rows are synthesized in Rust.
  - Adds `DecodedInst::base_opcode()` and fixes dotted-key SASS printing across `src/decoder.rs` and `src/printer.rs`.
- **Exhaustive `reg_liveness`, `pred_liveness`, and `vgpu_pipeline` closure across `sm120`, `sm103a`, and `sm121a`** (`src/reg_liveness.rs`, `src/pred_liveness.rs`, `src/vgpu_pipeline.rs`, `tests/sm120_liveness_and_vgpu_parity.rs`):
  - Closes register/predicate liveness transfer functions across all three architectures, including 64-bit `URm+1` pair tracking on ARURI/ARURI64 addressing and `LDCU.256`.
  - Adds `PipelineConfig::sm120_default()` and `PipelineConfig::for_arch()`, enforces the SM120 uniform-register cap (`<= 62`), and wires `check_register_grid_sm120` (BUG-488) directly into `assemble_and_legalize`.
- **Probe-B live SM120 silicon universal BUG-488 register-grid law & `.ADD.S64` trap guard** (`src/encoder.rs`, `tests/sm120_bug488_register_grid.rs`, `docs/ENCODER_GUARDS.md`):
  - Enforces the universal SM120 alignment law measured across 310+ isolated kernels on RTX PRO 6000 Blackwell: all 64-bit `R`/`UR` pairs `%2` and all 128-bit quads `%4` (including both quad operands of `LDG.E.256`/`STG.E.256`, exact matrix-shape `LDSM`/`STSM` widths via `ldsm_stsm_width` such as `LDSM.8.MT1616.2` `%4`, `FRND.F64`, `LDGMC`, and suffix-less `.E` `[Rn]`/`[Rn+URm]` global/generic addresses).
  - Adds fail-closed refusal in `check_register_grid_sm120` for `ATOMG`/`ATOM`/`REDG` `.ADD.S64` (Trap 715 even on aligned registers; use `.ADD.64`) and `LDCU.256` (`A111`, Trap 715 / Xid 13).
- **Probe-C live SM120 silicon `dep_latency_sm120.json` closure** (`tables/dep_latency_sm120.json`, `src/dep_stall.rs`, `tests/sm120_dep_latency_silicon_closure.rs`):
  - Expands `tables/dep_latency_sm120.json` from `674` to `705` cells, promotes `-> VOTE`/`VOTEU` unconditionally to the `13c` guard-stage floor, and enforces the SM120 out-of-order URF writeback WAW clobber guard across `dep_stall::check` and `dep_stall::apply`.

## Unreleased — 2026-12-25 (RT3A P0/P1/WARN remediation: `isa13` `LDG_R_dARI` `SM,STRONG` `LTC*` vendor, `TRAP_715` encoder enforcement, `legality::compare` & RD12/RD13/LDS-WAR soundness fixes)

- **Re-vendor `blackwell-isa` `b570f79efa94` & fix RT3A-01/02/03/07/08/09/14 defects** (`tables/sm*.json.gz`, `tables/SOURCE.json`, `tables/cost_sm103a.json`, `src/table.rs`, `src/encoder.rs`, `src/legality.rs`, `tests/cr25_rd10_rd13_silicon_laws.rs`, `tests/bug234_ffma2_parity.rs`, `tests/encoding.rs`, re-pinned `tests/bug*.rs`):
  - **RT3A-01 & RT3A-14:** Vendors `blackwell-isa@b570f79efa94` (`sm120`: `39,052`, `sm103a`: `38,987`, `sm100a`: `38,807`) closing symmetric `LDG_R_dARI` (`0x0981`) `{128,64,32},E,LTC{64B,128B,256B},SM,STRONG` (`glm54_loop_boundary_sm120.cubin` `roundtrip-strict` `0 __raw__`, `100% PASS`) and fixes stale `credux_max_ops_per_cy_sm` (`1.55 -> 0.4906`) in `tables/cost_sm103a.json`.
  - **RT3A-02 (P0):** Adds `bar_defer_blocking_slip_past` and `usetmaxreg_ungated_inc` (`severity == "error"`) to `legality::compare()` fail-closed regression gates.
  - **RT3A-03 (P0):** Parses `"silicon_status"` on key & mod-group entries (`src/table.rs`) and enforces fail-closed refusal in `encode_instruction_inner` whenever `silicon_status` starts with `"TRAP_715"` (refusing `FFMA2` on `sm120` in `cubit encode` and `cubit asm` while preserving `DecodeIndex::decode` / `cubit disassemble` for forensic auditing).
  - **RT3A-07 (P1):** Fixes `rd12_tma_smem_partition_check` so `resolve_addr` returns `None` on dynamic/unknown `base_reg` or `ur_reg` (never falling through to `Some(offset)`/`Some(0)`) and only flags when `dyn_smem_bytes >= split_bytes` or resolved addresses explicitly prove `>= split_bytes` SMEM.
  - **RT3A-08 (P1):** Fixes `rd13_usetmaxreg_lint` to classify only strictly backward branches (`target <= i`) as ungated spin-wait loops (removing the `|| j <= i + 2` forward-branch false positive).
  - **RT3A-09 (P1):** Fixes `unwaited_lds_addr_overwrites` to account for in-order MIO batch coalescing when a later unguarded `LDS` in the same basic block arms `read_bar`/`write_bar` that is waited on before the address GPR overwrite.

## Unreleased — 2026-12-25 (RD10–RD13 silicon laws `cr22..cr25`, vendored `isa13`, cost/dep-latency bug fixes, & P0 soundness guards, A133)

- **Vendor `blackwell-isa` `isa13` (`31d7864221f0`), close RD10–RD13 cost/dep-latency bugs, and add RD10–RD13 P0 legality/soundness guards** (`tables/sm*.json.gz`, `tables/SOURCE.json`, `tables/cost_{sm120,sm103a}.json`, `tables/dep_latency_{sm120,sm103a}.json`, `src/legality.rs`, `src/sched.rs`, `src/dep_stall.rs`, `src/sync_class.rs`, `src/reg_liveness.rs`, `src/scheduling_pass.rs`, `src/parser.rs`, `src/printer.rs`, `tests/cr25_rd10_rd13_silicon_laws.rs`, A133):
  - **Vendored `isa13` (`31d7864221f0`):** unlocks SM120 live `UTMASTG.2D.SCATTER4` (`0x3b5, b83=1`), `UTMALDG.2D.GATHER4` (`0x5b4, b84=1`), `UTMAPF.L2.2D.GATHER4` (`0x5b8, b84=1`), `UTMALDG.3D.W`, SM120 bit-81 `UFHADD`/`UFHFMA` (`0x254/0x255 | b81`, `.FTZ/.FMZ` Trap `715` fail-closed), SM120 `UF2FP` `F16`/`BF16` (`0x2ba`/`0x8ba`), `BAR.RED.POPC.DEFER_BLOCKING` (`bits[75:74]=00`) on SM120/SM103a/SM100a, SM120 `FFMA2` quarantine (`TRAP_715_ON_SM120`), B300 live FP16-only `UF2FP` (`0x2ba`/`0x8ba`), B300-exclusive `UTMALDG.3D.W128`, and missing B300 `F2FP.*.RS` (`F16`/`BF16`/`E2M3`/`E4M3`/`E5M2` on `0x23e` & `0x83e`).
  - **Cost-table bug fixes & RD10–RD13 models:** removes erroneous `"CS2UR"` from `cost_sm103a.json` `pipes.UDP`, removes `"FFMA2"` & `"CREDUX"` from `cost_sm120.json`, adds `"ATOMS"` to `cost_sm103a.json` `pipes.LSU` and `"UF2FP"` to `pipes.UDP`, fixes stale `S2R`/`S2UR` `var_latency_hide_cy` (`25c` uni / `27c` SM120 & `32c` B300 MIO / `34–35c` `S2UR`), updates `MUFU.EX2` (`14c/4c` scalar, `18c/8c` packed), `DMMA` (`584`), `IMMA.16832.S8` (`65`), `UTCSHIFT` (`11.96`), and adds structured RD10–RD13 blocks (`special_reg_pipes`, `smem_atoms`, `smem_dual_partition`, `smem_broadcast_and_banks`, `tma_engines`, `tma_swizzle_7`, `usetmaxreg`, `barriers`), maintaining byte-for-key parity between `tables/cost_sm103a.json` and `sm103a.json["cost_model"]`.
  - **Exact dependency latencies & pair tracking:** tracks 64-bit `CS2UR` upper register `URd+1` in `scheduling_pass::dest_regs_plain`, adds SM120 `CS2UR` consumer-pipe split (`4c` `UIADD3` vs `6c` `UMOV`/`MOV R,UR` on both `UR_lo` & `UR_hi`), symmetric `CS2R.64` `lo=6/hi=6` (`CS2R.32 -> MOV = 4c`), B300 `CREDUX` (`8c` UR / `10c` R) & `UF2FP` (`4c`), SM120 `UFHADD`/`UFHFMA`/`UFADD`/`UFFMA`/`UFMUL` (`4c`), `UMEMSETS` async sync class, and `SCATTER4` 5-coord `tma_rank`.
  - **RD10–RD13 P0 legality/soundness guards (`src/legality.rs`):** adds `cctl_rml2_dirty_hazard`, `umemsets_missing_fence_view`, `utccp_to_ldtm_raw`, `tcgen05_2cta_hazards`, B300 `BAR.SYNC.DEFER_BLOCKING >= S08`, B300 `BRA >= S04` wrong-path warning, `arch_illegal_trap715`, `rd13_usetmaxreg_lint` (ungated spin-wait + 3-WG `504` cap), `rd13_bar0_partial_count_trap715`, `rd13_mbar_expect_tx_20bit`, `rd12_tma_smem_partition_check` (`bit 16 / 64 KiB` SM120 vs `bit 17 / 128 KiB` B300), `rd12_atoms_lint_checks`, `sm103a_sts128_throttle_bursts` `Q_hw=14` + rewrite hints, and `rd13_tma_swizzle_alignment_check` (`0x080` phase-shift trap), with fail-closed regression gating in `legality::compare`.

## Unreleased — 2026-12-23 (RD8 & RD9 silicon laws: `sm_103a` `tcgen05` 5-tier `UR/UP` latencies, dynamic `LDGDEPBAR[Wx]`, P0 soundness linters, `isa12` native `FHFMA`, V3 cost tables & `CR17-R3` unit hardening, A129–A132)

- **V3 MIO / scoreboard / energy / RD9 cost tables, optional serde fields, `CR17-R3` unit hardening, and comprehensive red-first RD8/RD9 test suite** (`tables/cost_sm120.json`, `tables/cost_sm103a.json`, `src/sched.rs`, `src/scheduling_pass.rs`, `tests/cr22_rd8_rd9_silicon_laws.rs`, `tests/b300_tooling_fixes.rs`, `README.md`, `docs/TESTS.md`, `docs/KNOWN_ISSUES.md` A132):
  - Adds additive `mio_credit_queue` (`Q_hw = 5` SM120 vs `10` SM103a, `y0_s01_per_warp_floor_cy = 2.0`), `scoreboard_hw` (`6 x 54`, `depbar_le_min_stall_both_y = 4`), `energy_pj_warp_v3` & `subinsn_physics_v3` (`delta_XOR = 0.50` standardized), `special_value_mult_rd9` (`MUFU.EX2` `|x| >= 128.0f`), and `tc_ba_spatial_ratio_rd9` to `tables/cost_sm120.json` and `tables/cost_sm103a.json` (preserving 100 % of existing RD7 keys and exact byte-for-key parity with `sm103a.json["cost_model"]`), plus optional serde structs/fields on `CostModel` & `Tier2CostHints`.
  - Hardens `scheduling_pass::apply_post_wait_drained_cr17_r3` against two synthetic unit edge cases with zero production cubin diffs: (1) `bare_lds_cover_limit` only breaks at an intervening unguarded `LDS` whose write barrier was already drained before `old_w`; (2) Phase B surplus-SB reclamation guards `insns[w_idx].ctrl.write_bar != old_b && insns[w_idx].ctrl.read_bar != old_b`.
- **Vendor `isa12` (`6a8e026f9ed5`), retire `FHFMA_R_R_R_R` runtime workaround, split `BRA.U` vs `@UP BRA` roles, and close RD8 `dep_latency` tables** (`tables/sm*.json.gz`, `tables/SOURCE.json`, `src/table.rs`, `src/dep_stall.rs`, `tools/stallfloor/gen_dep_latency.py`, `tables/dep_latency_sm120.json`, `tables/dep_latency_sm103a.json`, `tests/hidden_b300_fhfma_bf16.rs`, `docs/KNOWN_ISSUES.md` A131):
  - Vendors `blackwell-isa` `6a8e026f9ed5` (`sm120`: `1,018 / 38,986`, `sm103a`: `1,045 / 38,918`, `sm100a`: `1,044 / 38,770`, `sm121a`: `1,658 / 49,965`) serving all 16 native FP16 + BF16 `FHFMA_R_R_R_R` (`0x223`) variants across all four architectures, and retires the SM120 runtime `FHFMA` supplemental branch in `src/table.rs`.
  - Distinguishes `BRA.U UP0, label` operand-0 condition (`role = "p"`) from `@UP0 BRA` guard (`role = "gc"`, `L = 10` preserved) in `src/dep_stall.rs`.
  - Expands `tables/dep_latency_sm120.json` via `tools/stallfloor/gen_dep_latency.py` (`631 -> 647`: `+9` `FHFMA` `L=4`, `+3` `UMOV -> {LDG,LDCU,LDS} u1` `L=2`, `R2UR -> LDG u1` `L=12`, `UIADD3 -> LDCU u1` `L=8`, `UISETP -> BRA gc=10`, and `UISETP -> BRA p=13` retaining the SM120 scheduling floor backed by live SM120 ablation `L=8..13`) and `tables/dep_latency_sm103a.json` (`950 -> 961`, `841 -> 853` silicon: `+9` `FHFMA` `L=4`, `UMOV -> LDG u1` `L=2`, `UISETP -> BRA p=8`, plus RD8 provenance on `R2UR -> LDG u1` retaining `L=13`).
- **Dynamic `LDGDEPBAR[Wx]` reservation/preservation and RD8/RD9 P0 soundness linters** (`src/sync_class.rs`, `src/scheduling_pass.rs`, `src/dep_stall.rs`, `src/stall_lower.rs`, `src/legality.rs`, `src/pipeline.rs`, `src/vgpu_pipeline.rs`, `src/microjit.rs`, `src/tensor_yield.rs`, `docs/KNOWN_ISSUES.md` A130):
  - Reserves `1 << write_bar` when `LDGDEPBAR` carries `write_bar < 6` (fallback `SB0` only when unscheduled, retaining `0x36` exclusion) and preserves valid `W0..W5` across `assign_barriers_colour`.
  - Adds additive read-only `cubit-legality-1` diagnostics (omitted when empty): `opex_y1_stall_ge12` (fail-closed in `legality::compare` + post-pass `sm_103a` assertion in `src/pipeline.rs`), unconditional `wx_yield_s01_hazards`, unconditional `DEPBAR` `stall >= 4` (`depbar_stall_violations` + `dep_stall::{check,apply}` + `stall_lower::floor` + `DEPBAR` schedule reinjection), `scoreboard_54_overflow`, `ldgsts_bypass_waw`, `s2ur_hazards`, universal post-FIFO `lds_addr_war` (ignoring guarded `@P0 [Bx]` waits that may not execute on active lanes), predicated RFC `predicated_d8_reuse_clear` + `@!PT` flush, opt-in `y0_s01_floor_warnings` under `CUBIT_ENERGY_HINTS=1`, and `tensor_yield` `tcgen05` compatibility.
- **Fix live `sm_103a` `tcgen05` `UISETP -> UTC*MMA` `acc_op` & 5-tier `UR/UP` latency bug (`606,206/606,208` silent corruption)** (`src/dep_stall.rs`, `src/flag_rule.rs`, `tables/dep_latency_sm103a.json`, `docs/KNOWN_ISSUES.md` A129):
  - Evaluates `@UP`/`@P` guards before `cons_mma` and prices `tcgen05` uniform `acc_op` (`ROLE_P`, `key >= KEY_UPRED`) at `uguard` (`10`) instead of `pred_operand` (`5`) in `class_number`, `default_latency`, and `latency_at`; surfaces `tcgen05` operand 0 and `sm_103a` `UP0..UP6` defs in `dep_stall::semantics` even when `CUBIT_SYNC_CLASSES=0`.
  - Adds the 5-tier silicon-certified `tcgen05` `UR/UP` matrix to `tables/dep_latency_sm103a.json` (`921 -> 950` total, `813 -> 841` silicon: `+29` new cells, `10` upgraded) and extends `flag_rule::guard_sm103a_carry_yield` to track `UP0..UP6` holds (`MAX_UGUARD_DIST = 12`) plus belt-and-suspenders non-frozen `stall >= 12` `Y=0`.

## Unreleased — 2026-12-22 (`CUBIT_SM120_PRESET=1` fail-closed guard, SM120 `CUBIT_LDS_DEBATCH=1` pinpoints & WAR guards, and Stage-17 `b116` 3-column `LAW` provenance, A126–A128)

- **Upgrade all `14 / 14` remaining single-GPU `b114` SM120 cells in `tables/dep_latency_sm120.json` to three-column silicon `LAW` (`b116`) provenance with zero latency-value (`L`) mutations** (`tables/dep_latency_sm120.json`, `tools/stallfloor/gen_dep_latency.py`, `tests/sm120_b116_law_provenance.rs`, `tests/dep_latency_sm120_b114.rs`, `README.md`, `docs/TESTS.md`, `docs/KNOWN_ISSUES.md` A128):
  - Behind Stage-17 `b116` three-column silicon closure (`Server pr-sch-116 | Card-6 FREE j116f | Card-6 CAPPED j116c`, `0` diffs across all `6` occupancies, `15/15` stale controls `100.00 % stale`, `0` Xids), upgrades `(R2UR,UFFMA,u1)=8`, `(R2UR,UIMAD,u1)=8`, `(R2UR,UMOV,u1)=10`, `(UF2FP,UIADD3,u1)=4`, `(UF2FP,UMOV,u1)=6`, `(UFADD,UFFMA,u1)=4`, `(UFFMA,FFMA,u2)=6`, `(UFFMA,UFFMA,u1)=4`, `(UFMUL,UFFMA,u1)=4`, `(UFSETP,UIADD3,g)=10`, `(UIADD3,UMOV,u1)=6`, `(ULEA,LDL,u1)=8`, `(UMOV,UMOV,u1)=1`, and `(VOTEU,UIADD3,g)=5` from single-GPU `b114` to three-column silicon `LAW` (`b116`), reproducibly regenerated byte-for-byte via `tools/stallfloor/gen_dep_latency.py` (`631 == 631` cells, `0` latency-value mutations, `0` remaining `"not 3-column law"` cells).
- **Close the `2` SM120 opt-in `CUBIT_LDS_DEBATCH=1` headroom pinpoints and harden post-`wait_drained` WAR soundness with zero default-path or `sm_103a` changes** (`src/scheduling_pass.rs`, `tests/sm120_cr21_lds_debatch_pinpoints.rs`, `docs/TESTS.md`, `docs/KNOWN_ISSUES.md` A127):
  - **Pinpoint B (`Wide` pre-colouring gate):** gates pre-colouring `lds_batch` and `Wide` `CR17-R3` pre-colouring tweaks (`lds_debatch_pre`) strictly to `sm120_v5`, non-`Wide`, or `CUBIT_DRAM_WAVE_COALESCE=1`, avoiding `woa_v3c_mt2` `Red2` flight cuts / extra wait instructions and `sparse_mla_dec` `MUFU.RCP` cuts while 100 % preserving `woa_v3c_mt4` `R3` gains and `woa_v3c_sk1`/`mt1`/`mt3` parity.
  - **Pinpoint A & WAR soundness (`apply_post_wait_drained_cr17_r3`):** enforces `insns[i].ctrl.read_bar != old_b` in Phase A `sole_on_old` and strict `war_safe_to_defer()` across both Phase A and Phase B (`0` broken WAR under both default `sb_flow::walk` and `CUBIT_VERIFY_RBPROBE=1`), adds Phase A 6-SB saturated same-pipe `LDS`/`LDSM` tail-sharing fallback with exact `bare_lds_cover_limit`, narrows tail-sharing span checks strictly to `k..target_w`, and adds Phase B `SHFL`/`LDC`/`LDCU` free-SB de-batching plus 6-SB saturated surplus-SB reclamation & short-flight tail-sharing (preserving `DRAM_W`-loop `SB5` reservation, `CR16-P0b` pipe isolation, and `B1` `0 W-` soundness).
- **Fail closed when `CUBIT_SM120_PRESET=1|beat` is requested without `CUBIT_SYNC_CLASSES=1` and `CUBIT_WAIT_POLICY=1`** (`src/sb_dealias.rs`, `src/sched_config.rs`, `src/lib.rs`, `src/pipeline.rs`, `src/main.rs`, `src/python.rs`, `tests/sm120_preset_fail_closed.rs`, `tests/test_python_v2_api.py`, `docs/TESTS.md`, `docs/KNOWN_ISSUES.md` A126):
  - Refuses `"1"`/`"beat"` in `sb_dealias::preset_request()` whenever either prerequisite is missing (naming `CUBIT_SM120_PRESET=1 requires CUBIT_SYNC_CLASSES=1 and CUBIT_WAIT_POLICY=1` instead of silently falling back to `preset = false`), adds `SchedConfig::{validate,from_env_checked}`, validates inside `SchedConfig::from_json_value()` (PyO3 `parse_py_config` -> `ValueError`), and enforces across CLI `cubit asm` / `asm-text`, library `cubit::assemble()`, `pipeline::{assemble_directive_to_bytes,legality_report_for_sass}`, and `python::verify_report()`.

## Unreleased — 2026-12-22 (Run RD8/RD9 yield guard before `apply_yield_hold_opts`, A125)

- **Run `flag_rule::guard_r2ur_stage0_and_stall12_yield()` strictly before `scheduling_pass::apply_yield_hold_opts()` in `src/pipeline.rs::schedule_directive_kernel_post()` so `CUBIT_YIELD_HOLD` obeys `THE SWITCH'S LAW` without dropping RD8/RD9 coverage** (`src/pipeline.rs`, `tests/yield_hold.rs`, `docs/TESTS.md`, `docs/KNOWN_ISSUES.md` A125):
  - Places `apply_yield_hold_opts()` (both explicit `CUBIT_YIELD_HOLD={1,2,1n,2n,1n:nodiv,2n:nodiv}` and `CUBIT_SM120_PRESET=1` `2n:nodiv`) strictly after `guard_r2ur_stage0_and_stall12_yield()` (and after `tensor_yield`, OPEX legalisation, `settle_reuse`, `flag_rule`, and `guard_sm103a_carry_yield`), right before the final `.reuse` safety sweep. Because `apply_yield_hold_opts()` only clears `Y=1 -> Y=0` on non-barrier, non-`.reuse` words at `stall 1..=n`, RD8/RD9 invariants remain 100 % enforced on every pipeline exit while `CUBIT_YIELD_HOLD` can no longer pre-clear an intervening word and cause `guard_r2ur` to skip `R2UR` words that the base schedule cleared to `Y=0` (and stripped `.reuse` from).

## Unreleased — 2026-12-21 (Exclude `tcgen05.alloc` prologue `DEPBAR.LE SBx, 0x36` from `depbar_reserved_mask`, A124)

- **Skip `threshold == 0x36` (`54`) in `src/sync_class.rs::depbar_reserved_mask()` so Blackwell `tcgen05.alloc` (`UTCATOMSWS`) prologue drains do not globally reserve `SB0`/`SB1` across hot loops** (`src/sync_class.rs`, `tests/depbar_stsm_sched.rs`, `docs/TESTS.md`, `docs/KNOWN_ISSUES.md` A124):
  - `DEPBAR.LE SB0, 0x36` before `UTCATOMSWS` (with no `LDGDEPBAR`/`UTMACMDFLUSH`/`LDGSTS`) now returns `0x00` instead of banning `SB0` kernel-wide, and `UTMACMDFLUSH` + `DEPBAR.LE SB1, 0x36` now returns `0x01` (`SB0` only) instead of dual-banning `SB0`/`SB1` (`0x03`), restoring full `sm_103a` scoreboard pool parity while preserving every genuine `LDGSTS`/`LDGDEPBAR`/`UTMACMDFLUSH`/`DEPBAR.LE` reservation (`sm_120` 100 % byte-identical).

## Unreleased — 2026-12-21 (Scalar RF / wide-op cost helpers & strictly opt-in `CUBIT_ENERGY_HINTS=1` via `SchedConfig`, A123)

- **Add pure scalar RF / wide-op cost helpers and strictly opt-in `CUBIT_ENERGY_HINTS=1` (`SchedConfig.energy_hints`) energy-aware Tier-2 tie-breaking & advisories** (`src/sched_config.rs`, `src/sched.rs`, `src/legality.rs`, `tests/cr20_rd7_silicon_laws.rs`, `docs/TESTS.md`, `docs/KNOWN_ISSUES.md` A123):
  1. Pure RD7 `#024` cost helpers in `src/sched.rs`: `scalar_rf_bank_conflict_cy`, `b300_ffma2_port_wall_cy`, and `imad_wide_same_parity_cy` (leaving default-path `CostModel::credit_of` for non-UDP ops untouched).
  2. Opt-in `CUBIT_ENERGY_HINTS=1` / `SchedConfig.energy_hints: Option<bool>` (`0` raw `std::env::var`, strict unknown-key rejection): parses `energy_pj_iso_dyn` & `energy_pj_total_tdp` in `Tier2CostHints`, uses `energy_hint_pj()` strictly as a final tie-breaker in `schedule_tier2_block()` when enabled, and emits `line["energy_advisories"]` (`udp_address_offload`, `shadow_power_theft`, `credux_warp_reduction`, `hfma2_bf16_fusion`, `sts_width_energy_choice`, `mufu_tanh_silu`) ONLY when `CUBIT_ENERGY_HINTS=1`.

## Unreleased — 2026-12-21 (Four RD7 `#024–#025` P0/P1 soundness linters in `src/legality.rs` & `store_paths.rs` doc reconciliation, A122)

- **Add four read-only P0/P1 soundness linters to `src/legality.rs` (omitted when empty under `cubit-legality-1`) and reconcile `ReuseFlagFinding` documentation in `src/store_paths.rs`** (`src/legality.rs`, `src/store_paths.rs`, `tests/cr20_rd7_silicon_laws.rs`, `docs/KNOWN_ISSUES.md` A122):
  1. `rfc_zero_write_snoop_hazard()`: 6-entry `(3 ports × 2 banks R%2)` RFC abstract state machine across all pipes + self-overwrite, exact `(p, R%2)` read-eviction, unconditional `hi[45]==0` flush, `"error"` at `stall_since_write >= 6 || var_lat_writer` vs `"warn"` at `< 6` (`line["rfc_zero_write_snoop"]`).
  2. `proxy_fence_and_sttm_hoist_checks()`: `fence_proxy_alias_expansion`, P0 `sts_to_async_missing_fence_s` (cleared strictly by `FENCE.VIEW.ASYNC.S`, never `MEMBAR.{ALL,SC}.CTA`), P0 `sm_103a` `syncs_arrive_hoisted_above_sttm`, and `utmacmdflush_behind_inflight_tma` (`line["proxy_fence_audit"]`).
  3. `ffma2_six_read_port_wall()` (`sm_103a` `3.0c` 6-read port wall) and `imad_wide_same_parity_warnings()` (`sm_103a` & `sm_120` same-parity `4->5c` wall with zero `src2` dedup).

## Unreleased — 2026-12-21 (`isa11` `aae7f15f05fb` sync, 128-bit quad URF read port across 21/21 UDP, RD7 cost/MOV tables, A121)

- **Vendor `blackwell-isa@aae7f15f05fb` (`isa11` RD7 `#024–#027` silicon notes, 128b URF quad erratum, & iso-clock energy model on `4555e55c`; 0 encoding mutations across all 4 tables)** (`tables/sm120.json.gz`, `tables/sm103a.json.gz`, `tables/SOURCE.json`, `tables/cost_sm103a.json`, `tables/cost_sm120.json`, `tables/dep_latency_sm103a.json`, `tables/dep_latency_sm120.json`, `tools/stallfloor/gen_dep_latency.py`, `src/sched.rs`, `src/dep_stall.rs`, `tests/cr20_rd7_silicon_laws.rs`, `tests/cr19_sm121a_and_urf_port.rs`, `tests/cr18_rd5_rd6_silicon_laws.rs`, `tests/bug*.rs`, `docs/KNOWN_ISSUES.md` A121):
  1. **Single 128-bit aligned quad URF read port (`UR >> 2`, superseding `#020`/`cr18` 64-bit pair):** replaces `urf_64b_pair_read_port` / `urf_distinct_64b_source_pairs` with `urf_128b_quad_read_port` (`UrfQuadPortModel`, `quad_alignment = 4`) / `urf_distinct_128b_source_quads` in `src/sched.rs`, keeping complete 21/21 UDP opcode coverage (`is_udp_alu_or_mov`, 0/1/2-pred dest exclusion, `!s.desc_ns`, `URZ`/`255`/real-`UR63`, `.64`/`.WIDE` widths).
  2. **RD7 `cost_{sm103a,sm120}.json` sync:** syncs `tables/cost_sm103a.json` 1:1 with `sm103a.json["cost_model"]` (`urf_128b_quad_read_port`, `scalar_rf_banking`, calibrated iso-clock `energy_pj_iso_dyn`, exact `energy_pj_total_tdp`) and applies matching RD7 fields to `tables/cost_sm120.json`.
  3. **Sorted `MOV` pipe-flip cells (`SM120` `w32 = 5c` soundness guard):** expands `dep_latency_sm103a.json` (`905 -> 912`, silicon `800 -> 807`: `+7` `MOV -> {FADD, FFMA, FMUL} = 5`) and `dep_latency_sm120.json` via `gen_dep_latency.py` (`627 -> 631`: `+4` `MOV -> {FFMA r1/r2/r3, FMUL r1} = 5`, retaining `L = 5` for SM120 multi-occupancy soundness), fixes test-target `clippy::manual-is-multiple-of`/`useless-format` lints, and refreshes `README.md` (`771` tests) / `docs/TESTS.md`.

## Unreleased — 2026-12-21 (Issue #8 waited-MEMBAR store protection, `sm121a` table-shadowing & default-path fixes, and Rust 1.95 clippy cleanup)

- **Resolve GitHub Issue #8 (`kacper-daftcode/cubit#8`) and restore 100 % green CI across all 770 integration test binaries and `cargo clippy --release -- -D warnings`** (`src/store_paths.rs`, `src/table.rs`, `src/scheduling_pass.rs`, `src/elf_builder.rs`, `src/reg_liveness.rs`, `examples/depdump.rs`, `tools/sbcheck.py`, `tests/*.rs`, `Cargo.toml`, `README.md`, `docs/TESTS.md`):
  1. **Waited `MEMBAR` / `FENCE` / `BAR.SYNC` store-read protection (`src/store_paths.rs`):** carries the own scoreboard (`W<b>`/`R<b>`) of any `MEMBAR`, `FENCE`, or `BAR.SYNC*` that certainly executes after a regular store (`STG`/`STS`/`STL`/`ST`/`STGX`/`STSM`) through `Flow::walk_from`, treating a strictly-later wait on that scoreboard (at or before the overwriter) as protecting earlier store operand reads while keeping unwaited barriers, waits before barriers, self-waits, stores after barriers, unknown-guard/`@!PT` barriers, `BAR.ARV`, loads (`unwaited_rewrites`), and `LDGSTS` uncovered.
  2. **High-UR / `ELECT` / `desc_ur` / `SYNCS` oracle parity (`src/scheduling_pass.rs`, `examples/depdump.rs`, `tools/sbcheck.py`):** stops `src_regs_plain` from treating `ELECT Pd, URd, Pin`'s destination `URd` as a source under `CUBIT_SYNC_CLASSES=1`; aligns `depdump --scheduler` with `UPRED_KEY = 256` (preventing `UR64..UR254` from rendering as `["q", ...]`) and emits `desc[UR]`/`c[..][UR]` uniform slots; fixes `UR63` filtering (`!= 255`) and Stage-0 uniform addresses on `SYNCS.ARRIVE` / `SYNCS.PHASECHK` read-barrier holders in `tools/sbcheck.py`.
  3. **CI regression & clippy fixes (`src/table.rs`, `src/scheduling_pass.rs`, `src/elf_builder.rs`, `src/reg_liveness.rs`, `tests/*.rs`):** prevents `IsaTable::build_supplemental_entries()` from shadowing measured dotted keys already owning the same `and_base` (restoring `sm121a` `LDG.E.EF.{S8,U16}_R_dARI` decode ownership); gates `schedule()`'s legacy text-order `same_completion_class` batching behind `CUBIT_SYNC_CLASSES=1` while keeping `reallocate_barriers_in()`'s pairwise `same_completion_class` check unconditional (restoring 34/34 SHA-256 identity in `sync_classes::the_default_path_is_byte_for_byte`); fixes Rust 1.95 `clippy::manual_is_multiple_of` and `clippy::if_same_then_else` errors; updates stale key-count / modeled-op / `blackwell-isa@810603b` `SOURCE.json` pins (`bug176`, `bug289`, `bug371..bug476`, `ra_m43`, `ra_m61`, `scheduler_view_of_unlisted_words`), `Cargo.toml` description, `README.md` test count, and `docs/TESTS.md`.

## Unreleased — 2026-12-21 (Universal RD8/RD9 yield guardrails, `LDGSTS` Stage-0, and `blackwell-isa@810603b` `LDG.E.NA` sync)

- **Enforce universal Blackwell RD8 (`R2UR -> Stage-0` `Y=0`) & RD9 (`stall >= 12 => Y=0`) yield guardrails, add `LDGSTS` as a Stage-0 uniform consumer, and vendor `blackwell-isa@810603b` (`LDG.E.NA{,.64,.128}` across all 4 tables)** (`src/flag_rule.rs`, `src/dep_stall.rs`, `src/pipeline.rs`, `tables/sm*.json.gz`, `tables/SOURCE.json`, `tests/test_ldg_na_and_r2ur_stage0.rs`, `README.md`).

## Unreleased — 2026-12-15 (`blackwell-isa@692ea38` `HMUL2_R_R_FI_FI` sync)

- **Vendor `blackwell-isa@692ea38` adding `HMUL2_R_R_FI_FI` (`0x0832`) on `sm103a` / `sm100a` / `sm121a`** (`tables/sm{100a,103a,121a}.json.gz`, `tables/SOURCE.json`, `tests/sm103a_sm100a_sm121a_hmul2_imm.rs`).

## Unreleased — 2026-12-14 (`CUBIT_KEEP_BARRIERS=1`, pairwise load batching, `HMMA.1688.F32.TF32` width, ELF/raw guards, & SM120 codec/RA/sched expansion)

- **Land SM120/Blackwell scheduler, liveness, ELF, and codec enhancements (`0e2ffe2..a4bc505`):**
  1. **Barrier-preserving re-scheduling (`CUBIT_KEEP_BARRIERS=1`):** preserves `ptxas` `[B:R:W]` scoreboards verbatim while re-solving fixed-latency/MMA stalls and yield flags (`src/pipeline.rs`, `src/sched_config.rs`, `tests/depbar_stsm_sched.rs`).
  2. **Load batching & MMA operand-width soundness:** enforces pairwise `same_completion_class` in load barrier batching (fixing cross-cache-line `LDL.LU` `recycle-stale` in `causal_conv1d_bwd_kernel`, `src/scheduling_pass.rs`) and exact 2-register B-fragment width for `HMMA.1688.F32.TF32` (`src/reg_liveness.rs`, `src/dep_stall.rs`).
  3. **ELF, opaque-word & CFG safety:** adds PC-sensitive offset-shift guard and ISA-verified `EIATTR_REGCOUNT` lowering (`verified_decoded_min_regcount`, `src/elf_builder.rs`), conservative opaque `__raw__` stall & stall-lowering guards (`src/dep_stall.rs`, `src/stall_lower.rs`), 64-bit `F2I`/`I2F` `.U64`/`.S64` pairs (`src/reg_liveness.rs`), opt-in `CUBIT_MMA_SPACING`/`CUBIT_MMA_ACC_LATENCY` overrides (`src/dep_stall.rs`, `src/sched_config.rs`), `BRX`/`BRXU` RA fail-closed guard (`src/ra.rs`), and conditional `BRA.U`/`@P EXIT`/`@P RET` CFG fallthrough (`src/pred_liveness.rs`).
  4. **`STSM`/`DEPBAR` & SM120 codec/role closure:** adds `STSM` store-WAR tracking, `DEPBAR` scoreboard reservation (`sync_class::depbar_reserved_mask`), SM120 supplemental `LDG_R_dARI`/`UI2FP_UR_UR`/`UF2I_UR_UR` rows (`src/table.rs`), expanded `reg_liveness`/`pred_liveness` roles (`DSETP`, `HSETP2`, `LDGSTS`, `VOTEU`, `IMNMX`, `IADD.64`, `ULEA`, `USHF`, `LDL`/`STL`, etc.), and `blackwell-isa@68dc5e4` (`FFMA2_R_R_R_R` tok4 `LO_HI@84` + `NP@86`).

## Unreleased — 2026-12-14 (Close `N-URF1`: complete 21/21 UDP opcode 64-bit-pair URF read port coverage in `src/sched.rs`, A120)

- **Close `N-URF1` so `urf_distinct_64b_source_pairs()` accurately prices all 21/21 UDP ALU/MOV opcodes in `is_udp_alu_or_mov` without mutating `reg_liveness::reg_xfer` invariants** (`src/sched.rs`, `tests/cr19_sm121a_and_urf_port.rs`, `docs/KNOWN_ISSUES.md` A120):
  - Inspects parsed source `UR` operands directly for all 21 UDP opcodes in `is_udp_alu_or_mov` (including the 16 opcodes unlisted in `operand_roles` such as `ULEA`, `USHF`, `USEL`, `UPRMT`, `UIMNMX`, `UVIMNMX`, `UFLO`, `UPOPC`, `UBREV`, `UFFMA`, `UFADD`, `UFMUL`, `UF2FP`, `UFSEL`, `UFSETP`, `UPLOP3`, plus slot-1 `URd` exclusion on `ULOP3 UPd, URd` and slot-2 `URd` exclusion on `UIMNMX UP0, UP1, URd`), excludes `URZ` (`is_zero` / `255`), counts real `UR63` as pair `31`, expands 64-bit `.64`/`.U64`/`.S64` and `UIMAD.WIDE` addend pairs, and keeps legacy `CostModel` fixtures and `reg_liveness::reg_xfer` fail-closed semantics 100 % unchanged.

## Unreleased — 2026-12-14 (`isa10` `f3fc886026bd` `sm121a` sync, 50 `QMMA.SF` + 2 `OMMA.SF` fixes, & clippy cleanup, A119)

- **Vendor `blackwell-isa` `f3fc886026bd` (`isa10`, updating `tables/sm121a.json.gz` & `tables/SOURCE.json` on top of `exp05`), retire 52 `sm121a` `QMMA.SF`/`OMMA.SF` exceptions, update `base_revision` pins, and resolve `1.95.0`/`1.100.0` clippy `-D warnings` lints** (`tables/sm121a.json.gz`, `tables/SOURCE.json`, `tests/sm121a_rows_tensor.rs`, `tests/hidden_b300_f2fp_unpackb.rs`, `tests/vgpu_pipeline.rs`, `tests/bug*.rs`, `src/decoder.rs`, `src/elf_builder.rs`, `src/scheduling_pass.rs`, `src/vgpu_pipeline.rs`, `docs/TESTS.md`, `docs/KNOWN_ISSUES.md` A119):
  1. **`isa10` `sm121a` table sync (`tables/sm121a.json.gz`, `tables/SOURCE.json`):** updates `sm121a` (`1,655` forms / `49,926` variants / `23,519` `claim_forbid`, `rows_without_src 807 -> 755`: 50 documented `QMMA.SF` `0x47a` + 2 existing `OMMA.SF` `0x47f` keys ported from `sm120.json` and verified `50/50` exact on `nvdisasm 13.3.73 -b SM121`), keeping `sm120.json.gz`, `sm103a.json.gz`, and `sm100a.json.gz` 100 % byte-identical.
  2. **Test verification, `base_revision` pin updates & `docs/TESTS.md` refresh:** marks all 52 closed `QMMA.SF`/`OMMA.SF` `EXCEPTIONS` entries `re-measured since: qmma-omma-sm121a-fix-2026-12-13` with explicit `sm121a`/`sm120` bit-parity & `UR12`/sparse round-trip assertions in `tests/sm121a_rows_tensor.rs`, updates all 42 `tests/bug*.rs` `base_revision` pins (`861f9e4e81e5 -> f3fc886026bd`), and refreshes `docs/TESTS.md` via `tools/gen_tests_index.py`.
  3. **Zero-warning clippy cleanup (`1.95.0` & `1.100.0` `-D warnings`):** fixes `clippy::unnecessary_map_or` (`N-CLIPPY1`, `tests/hidden_b300_f2fp_unpackb.rs`), `clippy::manual_is_multiple_of` (`src/elf_builder.rs`, `src/vgpu_pipeline.rs`), `clippy::nonminimal_bool` (`src/decoder.rs`), `clippy::type_complexity` (`RegKeyList` alias in `src/scheduling_pass.rs`), and `clippy::useless_vec` (`tests/vgpu_pipeline.rs`).

## Unreleased — 2026-12-13 (Opt-in `sm_120`-only 1-bit `yield=0` pass for `FFMA || SHFL` via `SchedConfig`, A118)

- **Implement strictly opt-in `sm_120`-only `CUBIT_SM120_SHFL_FFMA_Y0=1|s2` (`hi[45]: 1 -> 0`) pass wired through `SchedConfig` & `src/pipeline.rs` with zero raw `std::env::var` bypasses** (`src/sched_config.rs`, `src/scheduling_pass.rs`, `src/pipeline.rs`, `tests/cr18_rd5_rd6_silicon_laws.rs`, `docs/KNOWN_ISSUES.md` A118):
  - Adds `SchedConfig.sm120_shfl_ffma_y0: Option<String>` (`"1"` keeping stalls, `"s2"` raising `S01 -> S02`, `"0"`/unset off) and `scheduling_pass::apply_sm120_shfl_ffma_y0()`, strictly fail-closed on non-SM120 targets and conflicting `CUBIT_FLAG_RULE`, targeting non-`hand_sched`, non-barrier-setter scalar vector `FFMA`s (`stall 1..=2`) inside natural loops with `>= 4` `FFMA`s and `0` warp-MMA ops in kernels containing `SHFL`, clearing `hi[45]` (`yield_flag = false`) and stripping `.reuse` via `sync_class::drop_reuse()`.

## Unreleased — 2026-12-13 (Single 64-bit-pair URF read port cost model & 4 read-only RD5–RD6 silicon verifier advisories, A117)

- **Model Blackwell's single 64-bit-pair URF read port in `src/sched.rs` and surface 4 read-only RD5–RD6 silicon verifier advisories in `src/legality.rs` with zero ELF byte changes** (`src/sched.rs`, `src/legality.rs`, `tests/cr18_rd5_rd6_silicon_laws.rs`, `docs/KNOWN_ISSUES.md` A117):
  1. **Rule 2 — Single 64-bit-pair URF read port (`src/sched.rs`):** adds backward-compatible `#[serde(default)] pub urf_64b_pair_read_port: Option<UrfPortModel>` on `CostModel`, `urf_distinct_64b_source_pairs()`, `effective_credit_of()` (`max(II_ALU, r_64)` on UDP ALU/MOV when enabled; legacy fixtures unchanged), and `Tier2CostHints::urf_port_cy()`.
  2. **Rule 3 — Read-only silicon verifier advisories (`src/legality.rs`):** emits `r2ur_scoreboard_ignored` (any `R2UR` with `write_bar != 7`), `bar_defer_blocking_slip_past` (high-severity `CS2R`/`CS2UR` and info-severity `>= 4` coupled ALU ops before the first `mio_pipe`/`cbu_pipe` blocker), `sm103a_sts128_throttle_bursts` (`>= 4` back-to-back `STS.128`/`STSM.*.4` on `sm_103a`), and `sm103a_icache_32kb_warning` (`> 32,768` code bytes on `sm_103a`) inside `legality::report()`, omitting all 4 fields when clean.

## Unreleased — 2026-12-13 (`isa9` `8b2e3d70ce74` sync + RD5–RD6 `cost`/`dep_latency` tables + P0 `R2UR` `left_to_its_barrier` soundness fix, A116)

- **Vendor `blackwell-isa` `8b2e3d70ce74` (`isa9`), update `cost_{sm103a,sm120}.json` & `dep_latency_{sm103a,sm120}.json` with RD5–RD6 silicon laws, and close the P0 `R2UR` `W0/B0` soundness bypass in `src/dep_stall.rs`** (`tables/sm*.json.gz`, `tables/SOURCE.json`, `tables/cost_sm103a.json`, `tables/cost_sm120.json`, `tables/dep_latency_sm103a.json`, `tables/dep_latency_sm120.json`, `tools/stallfloor/gen_dep_latency.py`, `src/dep_stall.rs`, `tests/cr18_rd5_rd6_silicon_laws.rs`, `docs/KNOWN_ISSUES.md` A116):
  1. **`isa9` table sync (`tables/sm*.json.gz`, `tables/SOURCE.json`):** vendors `sm103a` (`1,030 / 38,673`, canonical RD5–RD6 `cost_model` + `_note` laws), `sm120` (`1,017 / 38,967`, RD5–RD6 `_note` laws + `VABSDIFF4` errata), `sm121a` (`1,655 / 49,926 / 23,519` `claim_forbid`: 22 `E3M4` fixes, `0x47e` `MXINT8` replacing obsolete `IMMA.SF` into `_meta.key_aliases`, 24 `4X` `OMMA.SF E0M3`, 12 non-`.RS` `F2FP E0M3`), and `sm100a` (`1,029 / 38,525 / 13,050` non-empty `claim_forbid`: 12 non-`.RS` `F2FP E0M3`, strictly excluding all 8 `.RS` rows).
  2. **RD5–RD6 cost & dependency tables (`tables/cost_{sm103a,sm120}.json`, `tables/dep_latency_{sm103a,sm120}.json`, `tools/stallfloor/gen_dep_latency.py`):** syncs `cost_sm103a.json` byte-for-key with `sm103a.json["cost_model"]` (`STS.128`/`STSM.*.4 = 1.143`, `STS.64`/`STSM.*.2 = 1.0`, UDP ALU `2` vs `UMOV = 1`, `FHADD = 1`, `TEX`/`TLD = 2.0`, `TLD4 = 4.0`, `CREDUX = 1`, `REDUX = 3`, `UTCSHIFT = 12.05` + `31.0c` `UTCSHIFT × UTC*MMA` anti-pairing, `32 KB/TPC` `icache_limits`, `LDC = 28.0`/`LDCU = 10.0`), updates `cost_sm120.json` (`FHADD`, `urf_64b_pair_read_port`, `LDC = 28.0`/`LDCU = 10.0`/`SHFL = 29.0`/`REDUX = 45.0`), expands `dep_latency_sm103a.json` (`897 -> 905`, `792 -> 800` silicon: `+8` `FHADD` 4c cells), and regenerates `dep_latency_sm120.json` (`611 -> 627`: `+8` `FHADD` 4c, `+2` `R2UR -> UIADD3` 8c, `+2` `R2UR -> FFMA` 10c, `+2` `UIADD3 -> FFMA` 6c, `+2` `IADD3/FFMA -> R2UR` 4c/5c) reproducibly via `gen_dep_latency.py`.
  3. **P0 Soundness Fix — `R2UR` ignores `W0..W5`/`B0..B5` (`src/dep_stall.rs::left_to_its_barrier`):** excludes `"R2UR"` alongside `"CS2R" | "CS2UR"` so `dep_stall::check()` and `dep_stall::apply()` always enforce fixed-latency spacing (`8c` UDP / `10c` Vector / `12–13c` Stage-0) even if a listing arms a write barrier on `R2UR`.

## Unreleased — 2026-12-13 (`sm_120` `cr17` opt-in headroom rules `CR17-R2..R6` wired through `SchedConfig` & `pipeline.rs`, A115)

- **Implement strictly opt-in / `sm_120`-scoped `CR17-R2..R6` headroom rules wired through `SchedConfig` & `src/pipeline.rs` with zero raw `std::env::var` bypasses, zero `sm_120` default baseline diffs, and 100 % `sm_103a` parity** (`src/sched_config.rs`, `src/pipeline.rs`, `src/flag_rule.rs`, `src/sb_dealias.rs`, `src/scheduling_pass.rs`, `tests/sm120_cr17_headroom_r2_r6.rs`, `docs/KNOWN_ISSUES.md` A115):
  1. **`CR17-R2` (`src/scheduling_pass.rs`, `src/sb_dealias.rs`):** under `sm_120` `SbKind::Wide` + explicit `CUBIT_SB_NO_EARLY_ALIAS=1`, isolates `DRAM_W` (`LDG`/`LD`) from `:R` (`10_000_000` overflow penalty, reserving `SB0` for `:R0` in `:R0` loops, and relocating colliding `:R` cutters in `dealias_uses()` while respecting `pin_of[w].is_none()`) and separates short-span `DRAM_W` (`span <= 16`) from overlapping long-horizon `DRAM_W` (`span >= 48`, `v_wmin > u_wmin + 15`).
  2. **`CR17-R3` (`src/scheduling_pass.rs`, `src/sb_dealias.rs`, `src/sched_config.rs`, `src/pipeline.rs`):** adds thread-safe `SchedConfig`-wired opt-in `CUBIT_LDS_DEBATCH=1` (`lds_debatch`), strictly gated on `regcount >= 64` (preserving `regcount <= 63` 100 % byte-identical), un-batching staggered-consumer straight-line plain `LDS` batches (`>= 3` estimated post-SCHED2 cycles) with transitive leader-only `lds_lead` (`lds_lead[group[b]] == group[b]`), guarding `tail_mate` with straight-line single-exit `(set[0]..last)` + `!is_cfg_break_op` + `guarded_reader_settles()`, and running post-`wait_drained` straight-line `LDS`/`MUFU` debatching across both `Wide` and `v5` colouring (keeping `DRAM_W`-loop `SB5` reservation and `CUBIT_LOAD_COVER` bare-SMEM coverage intact).
  3. **`CR17-R4` (`src/sb_dealias.rs`, `src/scheduling_pass.rs`):** upgrades `dram_wave_uses()` to return distinct per-wave `Option<usize>` IDs (supporting multi-setter same-line batches while retaining the early-outlier + 3-horizon stagger rejection guard), scopes `color_sm120_v5()` `min_w > max_s` overlap checks to same-wave uses so earlier waves never block Wave 1 / Wave 2 `SB5` coalescing, and extends `CUBIT_DRAM_WAVE_COALESCE=1` to `Wide + NEA` via `SB5` pre-assignment while skipping `SB5` pre-assign when any overlapping pinned `pin_of[v] == Some(5)` or live `hand_sched` `W5`/`R5` conflicts.
  4. **`CR17-R5` (`src/scheduling_pass.rs`, `src/sched_config.rs`, `src/pipeline.rs`):** adds thread-safe `SchedConfig`-wired opt-in `CUBIT_SETTLE_SHFL_MUFU=1` (`settle_shfl_mufu`) settling non-recycling same-pipe `SHFL`/`MUFU` `CUBIT_RECYCLE_DRAIN=8` stalls back to `dep_latency_sm120.json` table latency (`DEP_VERIFY == [0,0,0,0]`).
  5. **`CR17-R6` (`src/flag_rule.rs`, `src/pipeline.rs`):** adds opt-in `:hold4` modifier (`hold_min_stall = 4`, default `3`), guards `PlainHold` from clobbering `.reuse` at `st <= 3` under `preserve_reuse`, and resets `c = 0` when `PlainTwoAtTen` is suppressed solely by `preserve_reuse` (without affecting `IADD.64` 1-instruction lookahead).

## Unreleased — 2026-12-13 (`sm_120` `cr17` P0 soundness fixes: `.reuse`/`!rsd[122..124]` strip, `IMNMX`/`UIMNMX` 64-bit xfer, `sb_flow` `W-` verifier closure, & store `desc[UR]` CFG WAR tracking + `CR17-R1` same-pipe `LDG`/`LD` co-flight in `wait_drained`, A114)

- **Close `sm_120` P0 verifier soundness bugs (`ISETP.*.S64/U64` `S14` `.reuse` / `!rsd[122..124]` strip, `IMNMX`/`UIMNMX` 64-bit operand & destination transfer coverage, `sb_flow` `W-` scoreboarded producer RAW verifier blind spot, and store `desc[UR]` CFG WAR protection) and implement `CR17-R1` same-pipe vector global load (`LDG`/`LD`) co-flight in `wait_drained` with zero `sm_120` default baseline diffs and 100 % `sm_103a` parity** (`src/sync_class.rs`, `src/dep_stall.rs`, `src/flag_rule.rs`, `src/tensor_yield.rs`, `src/sched.rs`, `src/pipeline.rs`, `src/sb_flow.rs`, `src/scheduling_pass.rs`, `src/wait_drained.rs`, `tests/sm120_cr17_p0_soundness_and_r1.rs`, `docs/KNOWN_ISSUES.md` A114):
  1. **P0 Soundness #1 — `.reuse` / `!rsd[122..=124]` strip & `IMNMX`/`UIMNMX` 64-bit xfer (`src/sync_class.rs`, `src/dep_stall.rs`, `src/flag_rule.rs`, `src/tensor_yield.rs`, `src/sched.rs`, `src/pipeline.rs`, `src/scheduling_pass.rs`):** introduces `sync_class::drop_reuse()` clearing both operand `.reuse` marks and covert `!rsd[122..=124]` reuse residue bits carried over from disassembled vendor `Y=0` words (e.g. `ISETP.GE.U64.AND` at `S14`), strips covert reuse residue in `settle_reuse()`, drops `.reuse` in `dep_stall::apply()` when clearing `yield_flag` outside `sync_classes`, enforces a pre-emit `sync_classes` backstop for non-frozen words with `stall` outside `1..=2` or `!yield_flag`, adds `"IMNMX" | "UIMNMX"` (`skip_dest = true`) to `sync_class::wide_operand_uses()` and `"IMNMX"` to `dep_stall` 64-bit width checks, and records 64-bit `IMNMX`/`UIMNMX` `Rd:Rd+1` definitions in `dest_regs_plain`, `src_regs_plain`, and `certified_xfer` (`REUSE == 0`).
  2. **Verifier closure — `W-` scoreboarded producer RAW check (`src/sb_flow.rs`):** closes the `sb_flow::walk` blind spot for scoreboarded producers left with `write_bar >= NUM_BARRIERS` (`W-`) via `Walker::readers_bare`, flagging unwaited reads while honoring FIFO in-order same-pipe coverage (`CUBIT_LOAD_COVER` / `same_completion_class`) with zero false positives.
  3. **P0 Soundness #2 — store descriptor/base `UR` CFG WAR tracking & Dijkstra hardening (`src/scheduling_pass.rs`):** tracks `sync_class::store_uniform_operands()` (`STG.E.* desc[URn]` / `STS [R+URn]`) inside `reallocate_barriers()` under `CUBIT_SYNC_CLASSES=1` so fixed-latency non-straight-line overwriters reachable in `< STORE_UNIFORM_OPERAND_HOLD` (7) issue cycles across a loop back-edge or conditional branch wait the store's `:R` barrier even when GPR operands are immutable (`FLOW == [0,0,*]`), hardens the `< 7 cy` Dijkstra with post-`settle_recycle_drains` lower-bound stalls against Pass-1 stall TOCTOU, and preserves straight-line `hold_operands` sites and `STS :R` cover UR-equality.
  4. **`CR17-R1` same-pipe `LDG`/`LD` co-flight (`src/wait_drained.rs`):** extends `wait_drained::may_fly_together()` to permit same-pipe vector global load sets (`LDG`/`LD`, any width, guarded or unguarded, `!hand_sched`, `sp::batch_form`) while keeping `CR16-P0b` cross-pipe uniform/vector protection strictly intact, and restores nearest removed wait(s) in front of `b`'s setter word first in `apply()` when `a` is already pending at `b`, eliding redundant WAW waits inside software-pipelined `LDG` prefetch waves.

## Unreleased — 2026-12-12 (`sm_120` `cost_sm120.json` Class A / Class S / Port B pipe fix + `CR16-R1..R4` opt-in polish rules, A113)

- **Fix `tables/cost_sm120.json` physical SMSP pipes (`CLASS_A`/`CLASS_S`/`PORT_B`) and implement strictly opt-in / `sm_120`-scoped `CR16-R1..R4` rules wired through `SchedConfig` & `src/pipeline.rs` with zero `sm_120` default baseline diffs** (`tables/cost_sm120.json`, `src/sched.rs`, `src/flag_rule.rs`, `src/sb_dealias.rs`, `src/scheduling_pass.rs`, `src/sched_config.rs`, `src/pipeline.rs`, `tests/sm120_cr16_cost_pipes_and_rules.rs`, `docs/KNOWN_ISSUES.md` A113):
  1. **`cost_sm120.json` physical Class A / Class S / Port B pipes & overlap weighting (`tables/cost_sm120.json`, `src/sched.rs`):** replaces legacy `"FMA"`/`"INT"` split with `"CLASS_A"` (`0.50` shared: `IMAD`/`IDP`/`HFMA2`/`HADD2`/`HMUL2`/`FFMA`/`FADD`/`FMUL`/`IADD3`/`LEA`/`MOV`/etc.), `"CLASS_S"` (`SHF`/`SGXT`/`BMSK`; `A|S = 0.94`), and `"PORT_B"` (`LOP3`/`PRMT`; `A|B = 0.66`, `B|S = 0.50`), adding `Tier2CostHints::pipe_pair_overlap()` tie-breaking in `schedule_tier2_block()` (Tier-2 only, zero baseline diffs).
  2. **`CR16-R1` (`src/flag_rule.rs`, `src/pipeline.rs`):** adds 1-instruction `IADD.64` lookahead alongside `.reuse`-preserving Clause (3) on `CUBIT_FLAG_RULE=auto` and `:keep_reuse`, never forcing unrelated `IADD.64 S02 Y=0` and keeping classic `CUBIT_FLAG_RULE=1` and `regcount <= 63` untouched.
  3. **`CR16-R2` (`src/sb_dealias.rs`):** refines opt-in `CUBIT_DRAM_WAVE_COALESCE=1` (`color_sm120_v5`) with max inter-load gap `<= 28`, fall-through inner-label support, early-outlier + dead-gap guard (rejecting only waves with `min_c < s_hi + 12` and a `>= 28`-insn dead consumer gap while coalescing continuous compute waves onto `SB5`), and short `LDS`/`MUFU` relocation off `SB5`.
  4. **`CR16-R3` (`src/scheduling_pass.rs`, `src/sb_dealias.rs`, `src/sched_config.rs`, `src/pipeline.rs`):** adds thread-safe `SchedConfig`-wired opt-in `CUBIT_SHFL_STS_RB_ELIDE=1` (`shfl_sts_rb_elide`) eliding redundant same-BB `SHFL :R` (requiring `!hand_sched && can_wait && !never_executes` on `rc` and scanning `idx..rc` inclusive of `idx`) and straight-line same-base `STS :R` (reverse-order uncovered cover validating all waiters and late-operand writes directly against final `v`), keeping non-global `wb` off `SB0` (`first_colour.max(1)`) when `SB0` carries `:R0` in the loop, and anti-aliasing `MUFU`/`SHFL` off overlapping later-consumer `LDS`/`LDSM` under `Wide`.
  5. **`CR16-R4` (`src/scheduling_pass.rs`, `src/sched_config.rs`):** gates `CUBIT_SB_NO_EARLY_ALIAS=1` OFF on `sm_120` kernels containing `LDGDEPBAR` (`=force` explicitly overrides), plus `CR16-R5` cross-model sparse-MMA `tensor_yield::apply_auto` regression coverage.

## Unreleased — 2026-12-12 (`sm_103a` `CR16-A1..A4` unified Tier-2 scheduler + 16/16 K4-L Phase 2 cells + `cost_sm103a.json`, A112)

- **Implement `sm_103a` (`B300`) `CR16-A1..A4` unified Tier-2 guards, integrate 16/16 K4-L Phase 2 silicon latency cells (`882 -> 897`), update `tables/cost_sm103a.json`, and protect `FFMA2 .reuse + Y=1` in `raise_linear()` with 100 % `sm_120` byte-identity** (`tables/dep_latency_sm103a.json`, `tables/cost_sm103a.json`, `src/sched.rs`, `src/dep_stall.rs`, `src/pipeline.rs`, `src/main.rs`, `tests/sm103a_cr16_k4l_phase2_cells.rs`, `tests/sm103a_cr16_tier2_b300_guards.rs`, `docs/KNOWN_ISSUES.md` A112):
  1. **K4-L Phase 2 silicon cells (`tables/dep_latency_sm103a.json`):** expands `882 -> 897` unique sorted cells (`776 -> 792` silicon-measured), adding the 15 measured cells (`F2FP.PACK/HFMA2 -> STL r1=4`, `FADD -> FMUL r1=4`, `FADD2 -> FADD2 r2=4`, `FMUL -> FFMA2 r3=4`, `FMUL -> MUFU r1=4`, `IADD3 -> ISETP r0=4`, `SHF -> ISETP r1=4`, `ISETP -> ISETP p=4`, `MOV -> LDC a1=4`, `UIADD3.X/UIMAD/USEL -> UTCBAR u2=4`, `UISETP -> UISETP p=4`, `ULEA -> SYNCS u0=9`) and upgrading `ISETP -> VOTEU p` to silicon-measured `L=13`.
  2. **B300 cost model & Tier-2 arch dispatch (`tables/cost_sm103a.json`, `src/sched.rs`, `src/pipeline.rs`, `src/main.rs`):** adds `sm_103a` `pipes` (`FP2`/`FMA`/`INT`/`LSU`/`UDP`/`XU`/`QPIPE`), `var_latency_hide_cy` (`LDL:24`, `LDTM:32`, `MUFU:16`, `LDG:300`, `LDS:48`, `LDC:20`), `LDTM`/`STTM` `16dp256bit` (`2.78`/`3.24`) and `UTCCP` (`2.0`) throughputs, `QPIPE <-> {HFMA2,HADD2,HMUL2}` `anti_pairing`, and `Tier2CostHints::sm103a()` dispatch.
  3. **`CR16-A1..A4` Tier-2 guards (`src/sched.rs`) & `FFMA2 .reuse` stall protection (`src/dep_stall.rs`):** models `anti_pairing.penalty_cy` in `simulate_tier2_times` (zero on `sm_120`), prices cross-boundary fixed-latency edges into `insns[e]` (`ULEA -> SYNCS` `L=9` in `reorder_unfrozen_blocks`), blocks new `d=1` `FP2`/`QPIPE` anti-pairing collisions (`CR16-A1`), bounds `MUFU -> MUFU` clumping (`CR16-A2`), preserves `LDL` spill-burst issue order (`ldl_cnt >= 8 && !has_prmt`, `CR16-A3`), skips clean `FP2` blocks unless an existing `d=1` anti-pairing collision is strictly reduced (`CR16-A4`), and places `S03+` stalls on non-`.reuse` neighbors first in `dep_stall::raise_linear()` Pass 1.

## Unreleased — 2026-12-12 (`isa8` `052a5105c32e` sync + `CR16-P0b` cross-pipe `wait_drained` guard + `ISETP.*.S64/U64` 14-cy guard floor + `LDCU.256` SM120 guard, A111)

- **Sync `blackwell-isa` `052a5105c32e` (`isa8`), harden `wait_drained::apply()` across uniform/vector write pipes (`CR16-P0b`), enforce the 14-cycle SM120 silicon guard floor for 64-bit `ISETP.*.S64/U64`, and add the `LDCU.256` (`0xdac`) SM120 fail-closed encode guard** (`tables/sm*.json.gz`, `tables/SOURCE.json`, `src/wait_drained.rs`, `src/dep_stall.rs`, `src/encoder.rs`, `src/decoder.rs`, `src/printer.rs`, `src/parser.rs`, `src/pipeline.rs`, `src/legality.rs`, `tests/sm120_cr16_p0_ldc_ldcu_pipe_isolation.rs`, `tests/isa8_encodings.rs`, `docs/KNOWN_ISSUES.md` A111):
  1. **`CR16-P0b` cross-pipe `wait_drained` guard (`src/wait_drained.rs`) & 64-bit `ISETP.*.S64/U64` guard floor (`src/dep_stall.rs`):** hardens `wait_drained::apply()` so an earlier wait for a uniform write barrier (`LDCU`/`ULDC`/`S2UR`/`CS2UR`) never elides a consumer's wait for a vector write barrier (`LDC`/`LDG`/`LD`/`LDGX`/`LDS`/`LDSM`/`LDL`/`LDTM`/`S2R`/`CS2R`) sharing the same scoreboard (with zero barrier-coloring perturbation or forced pre-issue drains), and enforces the silicon-measured `14`-cycle guard floor (`role == "g" || role == "gc"`) alongside the `6`-cycle `role == "p"` floor for `ISETP.*.S64` / `ISETP.*.U64`.
  2. **`LDCU.256` (`0xdac`) SM120 fail-closed encode guard (`src/encoder.rs`):** refuses `LDCU.256` assembly on `sm_120` (live GB202GL traps `CUDA_ERROR_ILLEGAL_INSTRUCTION (715)` / `Xid 13`; recommends `LDCU.128 (0x77ac)`) while keeping decode/print intact for RE and keeping `sm121a` roundtrip intact.
  3. **`isa8` table sync & codec support (`tables/sm*.json.gz`, `tables/SOURCE.json`, `src/{printer,encoder,decoder,parser,pipeline,legality}.rs`):** vendors `LDTM.STAT` `0x5ee` (`sm103a`-only `MAXABS`/`MINABS`/`NAN`), `.A_KEEP@84`/`.A_REUSE@86` token-1 modifiers across all 7 `UTC*MMA` keys, rebuilt `FFMA2_R_R_UR_R` (`0xc49`) + `FMUL2_R_R_FI` (`0x84a`) + `FFMA2_R_R_FI_R` (`0x849`), silicon-legal `QFMA4`/`QMUL4`/`QADD4` (`0x27b..0x27d`, retiring trap-715 `E2M1x4`/`E0M3x4`), `E3M4` & `S2_6` `F2FP`, `UP2UR` (`0x883`/`0xc83`), and `ATOMG_P_R_ARURI64_R` (`0x9a8`, including set-equivalent mod-group lookup in `src/encoder.rs` so `ATOMG.E.{ADD,MIN,MAX}.STRONG.GPU` roundtrip on all 4 targets), adds lossless `0xffc00000F` fallback in `pipeline::disassemble_section_frozen_lines` (closing `0x908 MUFU.RSQ -QNAN` `__raw__` words), and surfaces `ffma2_reuse_without_yield` advisory on `sm_103a` in `legality::report`.

## Unreleased — 2026-12-12 (`sm_120` `cr15` opt-in scheduler & yield polish rules `CR15-R1..R6`, A110)

- **Implement six strictly opt-in / `sm_120`-scoped `cr15` scheduler & yield polish rules (`CR15-R1..R6`) with zero kernel hardcoding and 100 % byte-identity across all default `sm_120` baselines and `sm_103a`** (`src/pipeline.rs`, `src/sched_config.rs`, `src/sb_dealias.rs`, `src/scheduling_pass.rs`, `src/flag_rule.rs`, `src/tensor_yield.rs`, `tests/sm120_cr15_live_mt_rules.rs`, `docs/KNOWN_ISSUES.md` A110):
  1. **`CR15-R1` (`src/pipeline.rs`, `src/tensor_yield.rs`):** composes disjoint `YIELD_HOLD=2n:nodiv` (non-tensor loops skipping `BRA.DIV`) with `TENSOR_YIELD=auto` (`holds` on tensor loops) under `CUBIT_SM120_PRESET=1` for warp-specialized persistent GEMMs (`max_regs >= 148`, both tensor and non-tensor loops) and allows explicit `CUBIT_YIELD_HOLD=<n>n[:nodiv]` to compose with `preset_auto_ty`.
  2. **`CR15-R2` & `CR15-R6` (`src/sb_dealias.rs`, `src/scheduling_pass.rs`):** disables `CUBIT_SB_DEALIAS=1` under `CUBIT_SB_KIND=narrow` (preserving `wda_narrow` byte-exact), and gates `dealias_uses()` `w_min` horizon checking and `use_mutual_cut()` overflow hardening behind explicit `CUBIT_SB_NO_EARLY_ALIAS=1` (off under default `CUBIT_SM120_PRESET=1` so dense GEMM and fused kernels stay non-regressed).
  3. **`CR15-R3` (`src/scheduling_pass.rs`):** steers non-global write-barrier producers (`LDS`/`MUFU`/`SHFL`/`LDC`) off `k.rb`-occupied `SB0` under `SbKind::Wide` when explicit `CUBIT_SB_NO_EARLY_ALIAS=1` is set (strictly explicit opt-in on `sm_120`, NOT default under `CUBIT_SM120_PRESET=1`).
  4. **`CR15-R4` (`src/tensor_yield.rs`, `src/flag_rule.rs`, `src/pipeline.rs`, `src/sched_config.rs`):** gates `tensor_yield::apply_auto` `Mode::Hmma` on warp-MMA density (`mma_count / tloop_words >= 0.08`, protecting sparse-MMA ALU-dominated loops) and adds `CUBIT_FLAG_RULE=auto` (`regcount >= 64` occupancy gate + `.reuse`-preserving Clause (3)) and `<kinds>:keep_reuse` while keeping classic `CUBIT_FLAG_RULE=1` untouched.
  5. **`CR15-R5` (`src/sb_dealias.rs`, `src/scheduling_pass.rs`, `src/pipeline.rs`, `src/sched_config.rs`):** adds thread-safe `SchedConfig`-wired opt-in `CUBIT_DRAM_WAVE_COALESCE=1` (`dram_wave_coalesce`) strictly on the proven `CUBIT_SB_SM120=v5` (`color_sm120_v5`) path (coalescing K-loop straight-line `>= 4`-load `DRAM_W` waves onto `SB5` without perturbing `SbKind::Wide`) and `CUBIT_LDG_SAMEBASE_RB=1` (`ldg_samebase_rb`, default ON under `CUBIT_SM120_PRESET=1`, opt-out `=0`: straight-line same-base `LDG :R` cover under identical guard requiring zero intervening guard-predicate writes / predicate-writing opcodes, zero base writes, exact waiter parity, and zero control-flow/barrier opcodes), verified `CUBIT_VERIFY_FLOW == [0,0,*]`, `CUBIT_HAZ == [0,0]`, and `DEP_VERIFY == [0,0,0,0]`.

## Unreleased — 2026-12-12 (`sm_103a` Mode A `cr15` headroom: retire global `"fp2"` resource, producer-first `mem`-resource spacing, and sound interleaved `LDG` + `STS` pipeline allocation, A109)

- **Implement `sm_103a` Mode A `cr15` headroom improvements (`CR15-1`, `CR15-2`, `CR15-3a/b/c`) with `DEP_VERIFY == [0,0,0,0]`, `CUBIT_VERIFY_FLOW == [0,0,*]`, and 100 % `sm_120` byte-identity** (`tables/dep_latency_sm103a.json`, `src/dep_stall.rs`, `src/scheduling_pass.rs`, `tests/sm103a_cr15_fp2_and_mem_split.rs`, `tests/sm103a_cr15_kda_interleaved_p04c.rs`, `tests/sm103a_cr14_k4l_fp2.rs`, `docs/KNOWN_ISSUES.md` A109):
  1. **`CR15-1` (`tables/dep_latency_sm103a.json`):** removes global `"fp2"` resource pacing (`spacing = 2` on independent back-to-back `FMUL2`/`FFMA2`/`FADD2`/`FMNMX3`) while preserving all `882` unique sorted cells, `"ualu"`/`"lea"` `spacing = 2`, and `dep_stall::raise_linear()` Pass 0 `0.5`-IPC deficit smoothing.
  2. **`CR15-2` (`src/dep_stall.rs`):** places `sm103_opt` `mem`-resource spacing (`c == nd.def + 2`, single-predecessor unguarded producer) on the memory producer first (`[mem S03:Y, mid S01:Y]`, consistently across Phase 1 and Phase 2), keeping `yield_flag = true` on both producer and non-RAW-bound ALU word while leaving RAW-bound `mid` words and `sm_120` untouched.
  3. **`CR15-3a/b/c` (`src/scheduling_pass.rs`):** under `sm10x_mode_a`, pre-drains outer-loop-invariant unguarded `"LDC"` loads spanning an inner loop in the straight-line pre-header (gated to `<= 4` outer-loop `LDC`/`LDCU` loads per pre-header and guarded against `CALL`/`BRX`/`JMP`/control-flow ops), enables unguarded single-drain scoreboard handoff (`[B..b..]` before `:R{b}`/`:W{b}`, including `k.rb`-tracked short stores under `SbKind::Wide`), coalesces overflowing short non-`P0-4e` write-barriers onto earliest unguarded straight-line drains, upgrades `P0-4c` with interleaved tail SB merging, endpoint waiter self-drain, balanced `[2, 2, 2]` 6-load splitting, and 3-load secondary `LDG` de-aliasing, and coalesces straight-line early `STS :R` (`5 <= m_idx - s_u <= 16`, rejecting `CALL`/`BRX`/`JMP`/control-flow ops) onto post-dominating `MEMBAR.ALL.CTA :R -> FENCE.VIEW.ASYNC* [B..b..]` (preserving `BUG-5` final-4 disjointness, freeing `SB0`, and emitting the coalesced wait directly on `FENCE` without duplicating a wait on `MEMBAR`).

## Unreleased — 2026-12-10 (`blackwell-isa` `21f7530792b2` sync for `BAR.SYNC.DEFER_BLOCKING` `0x51d` + `BAR.SYNC*` GPR `late_operands` read-barrier awareness, A108)

- **Sync `blackwell-isa` `21f7530792b2` (`BAR.SYNC.DEFER_BLOCKING_R_II` & `BAR.SYNC.DEFER_BLOCKING_R`, `0x51d`) on `sm120`/`sm121a` and add `BAR.SYNC*` GPR `src_regs`/`late_operands` read-barrier awareness** (`tables/sm120.json.gz`, `tables/sm121a.json.gz`, `tables/SOURCE.json`, `src/scheduling_pass.rs`, `src/sb_flow.rs`, `tests/sm120_bar_sync_defer_blocking_r_ii.rs`, `docs/KNOWN_ISSUES.md` A108):
  1. **Vendored table sync (`tables/sm120.json.gz`, `tables/sm121a.json.gz`, `tables/SOURCE.json`):** vendors `BAR.SYNC.DEFER_BLOCKING_R_II` (`0x51d`, `claim_forbid` count `0`) and its elided zero-count twin `BAR.SYNC.DEFER_BLOCKING_R` (`sm120` `1012 -> 1014` forms / `38937 -> 38939` variants; `sm121a` `1626 -> 1628` forms / `49860 -> 49862` variants; `sm100a`/`sm103a` untouched; 4-target `779,944`-word record check `LOST = 0`, `new-row T = 0`, `NEW OTHER TEXT = 0`; all `12/12` production GEMV `0x51d` words round-trip bit-exact with `0 __raw__`).
  2. **`BAR.SYNC*` GPR read-barrier awareness (`src/scheduling_pass.rs`, `src/sb_flow.rs`):** adds `bar_sync_gpr_operands()`, reads operand `0` for `"BAR"` in `src_regs_plain()`, enables `:R` encoding in `insn_can_set_write_bar()` when GPR operands are present (keeping `insn_needs_write_bar() == false`), includes `BAR.SYNC*` GPR operands in `late_operands()` and `sb_flow::late_operands()` so `reallocate_barriers()` allocates `:R` protecting the barrier-ID register against overwriters (matching vendor `12/12`), and leaves immediate-only `BAR.SYNC.DEFER_BLOCKING 0x0` untouched (`read_bar = None`, `sync_class::classify() = None`) with 100 % byte-identity across all existing `sm_120` baselines.

## Unreleased — 2026-12-12 (Thread-safe `SchedConfig` & in-memory PyO3 v2 pipeline API)

- **Add explicit thread-local `SchedConfig` (`src/sched_config.rs`), shared in-memory pipeline (`src/pipeline.rs`), `Cfg::analyze()`, `elf::cubin_arch()`, and 7 GIL-released PyO3 v2 API functions (`src/python.rs`)** (`src/sched_config.rs`, `src/pipeline.rs`, `src/cfg_flow.rs`, `src/elf.rs`, `src/encoder.rs`, `src/main.rs`, `src/python.rs`, `tests/test_python_v2_api.py`):
  1. **`SchedConfig` (`src/sched_config.rs`):** typed struct covering all 38 opt-in `CUBIT_*` scheduler, barrier, yield, and verifier knobs with `#[serde(deny_unknown_fields)]`, `from_env()`, fail-closed `from_json_value()`, and nestable thread-local `with_config()` / `env_var()` scoping so concurrent Python/Rust threads can evaluate distinct scheduling configs with zero env races while preserving 100 % byte-for-byte CLI invariance when unset.
  2. **In-memory PyO3 v2 API (`src/python.rs`, `src/pipeline.rs`):** adds `cubin_arch`, `disassemble_frozen`, `asm_template`, `asm_standalone`, `legality_report`, `legality_diff`, and `cfg_analyze` (dominator/backedge natural loops + basic blocks), sharing one Rust implementation with `src/main.rs` and releasing the Python GIL across assembly, disassembly, and verification.

## Unreleased — 2026-12-09 (`.F32x2` pair-width & immutable-`R1` `rb_early` soundness fixes + `sm_103a` Gap A/B/C barrier & FIFO allocation, A107)

- **Fix `.F32x2` 64-bit pair width and immutable-register `rb_early` phantom barriers, and implement `sm_103a` Mode A Gap A/B/C barrier & FIFO allocation improvements with 100 % SM120 baseline invariance** (`src/sync_class.rs`, `src/dep_stall.rs`, `src/cfg_flow.rs`, `src/scheduling_pass.rs`, `tests/sm103a_cr14_headroom_soundness.rs`, `tests/sm103a_cr12_perf_p04e_and_phase1_zero_raw.rs`, `docs/KNOWN_ISSUES.md` A107):
  1. **`.F32x2` 64-bit pair width (`src/sync_class.rs`, `src/scheduling_pass.rs`, `src/dep_stall.rs`):** tracks 64-bit register pairs `Rd:Rd+1` / `Rn:Rn+1` on `.F32x2` operands of `FADD2`/`FMUL2`/`FFMA2` (distinct from scalar `.F32` broadcast operands) across `wide_operand_uses()`, `dest_regs_plain()`, `src_regs_plain()`, and `dep_stall::roles_of()`.
  2. **Immutable-register `rb_early` fix (`src/cfg_flow.rs`, `src/scheduling_pass.rs`):** adds `Cfg::first_overwriters_ex(..., skip_immutable)` and `war_overwriter(..., skip_immutable)` so zero reachable overwriters (e.g. stack pointer `R1`) returns empty instead of emitting phantom `rb_early` `:R` barriers on `sm_10x` and opt-in SM120 modes (`CUBIT_SB_DEALIAS=1`/`CUBIT_SM120_PRESET=1`/`CUBIT_RB_SKIP_IMMUTABLE=1`), preserving 100 % byte-identity on existing SM120 baselines.
  3. **Gap A (`src/scheduling_pass.rs`, `src/cfg_flow.rs`):** extends `sm_10x` Mode A cold prologue unpinning to `"LDC"` (`base_ltop == usize::MAX` & `spans_inner_loop`), upgrades `P0-4c` to unified multi-SB `LDG`/`LDL` burst collection (distinct-SB prefix + overflow tail) with safe `TOKEN_FENCE` scoreboard reuse (walking `c.pred[p]` past `FENCE`, requiring `!guarded[p]` on `FENCE` and `c.pred[p] == [p - 1] && !guarded[p - 1]` on guard-predicate drains, checking `sync_class::token_reads()` for `TOKEN_FENCE`/`TOKEN_MBAR` in `on_b`, `CUBIT_VERIFY_FLOW == [0,0,*]`), guards `enters_foreign_loop` on `s == ltop[s]` and `!is_bra_div[j]` so `STS :R` defers off cold out-of-line `BRA.DIV` exits to true GPR overwriters, and adds strictly opt-in `CUBIT_ELIDE_MEMBAR_FENCE_RB=1` (default OFF, requiring single-predecessor straight-line CFG `(k_sts+1)..=idx` & `c.pred[idx+1] == [idx]` and failing closed on `BAR`/`BARRIER`/`SYNCS`/`WARPSYNC`/`ARRIVES`/`UTCBAR`/`UTCCP`/`UTMASTG`/`UTMALDG`/`JMP`/`BRX`/`JMX`/`BRXU`/`JMXU`) for intra-warp `STS -> MEMBAR.ALL.CTA -> FENCE.VIEW.ASYNC* -> UTCHMMA`.
  4. **Gap B (`src/scheduling_pass.rs`):** avoids unnecessary cold prologue `LDCU`/`S2UR` early-drain onto `SB4` when spanned inner loops are softmax `MUFU`+`STL` loops (or lack `P0-4e` long-latency loops needing `SB4`) and coalesces tight softmax-loop `STL :R` with post-dominating short `MUFU` consumer waits (`<= 12` insns, `0` early cuts on long loads, preserved across `sb_apart::moves()`).
  5. **Gap C (`src/scheduling_pass.rs`):** drains single-insn pre-merge prologue `LDC` blocks onto immediate post-dominating unguarded prologue merge blocks, excludes 4-insn `SYNCS.PHASECHK` spin-loop `NANOSLEEP` interiors from `rb_early` drain, and de-aliases `UTCBAR` `:R` off `SB0` onto free non-`SB0` scoreboards when available while keeping `cuts_assigned_p04e` backedge protection (`REG-1 == 0`) intact.

## Unreleased — 2026-12-09 (`sm_103a` `K4-L` silicon-measured table expansion `872 -> 882` & `0.5`-IPC `FP2`/`FMNMX3` deficit smoothing, A106)

- **Expand `tables/dep_latency_sm103a.json` (`872 -> 882` silicon-measured cells + `fp2` resource `spacing = 2`) and add `sm103_opt` `0.5`-IPC deficit smoothing in `src/dep_stall.rs::raise_linear()`** (`tables/dep_latency_sm103a.json`, `src/dep_stall.rs`, `tests/sm103a_cr14_k4l_fp2.rs`, `tests/dep_latency_sm103a.rs`, `docs/KNOWN_ISSUES.md` A106):
  1. **Silicon-measured `sm_103a` table expansion (`872 -> 882` cells, `fp2` resource):** removes mis-roled `R2UR -> UTCBAR u1 = 13` and inserts `11` `K4-L`-measured cells (`R2UR -> UTCBAR u2 = 8`, `{UIADD3,ULOP3,ULEA,USHF} -> UTCBAR u2 = 4`, `UMOV -> UTCBAR {u0,u2} = 2`, `UISETP -> USEL p = 4`, `{SHF,IADD3,LOP3} -> SYNCS r1 = 4` matching `dep_stall::roles_of` `"r1"`) plus `{"name": "fp2", "members": ["FMUL2", "FFMA2", "FADD2", "FMNMX3"], "spacing": 2}`, keeping `k4l4_export` (`75/252`) and `tables/dep_latency_sm120.json` 100 % untouched.
  2. **`0.5`-IPC deficit smoothing (`src/dep_stall.rs::raise_linear()`):** under `sm103_opt`, when `deficit >= 2`, smooths `0.5`-IPC words (`FMUL2`/`FFMA2`/`FADD2`/`FMNMX3`/`LEA`/`uALU`) at `stall == 1` in `[def + 1, c)` from `1 -> 2` (up to `deficit`) before dumping remainder onto `c - 1`, preserving `.reuse`, `DEP_VERIFY == [0,0,0,0]`, and zero changes on `sm_120`.

## Unreleased — 2026-12-09 (Hardened opt-in SM120 Tier-2 v2 load-hoisting intra-block list scheduler & `cost_sm120.json`, A105)

- **Add strictly opt-in SM120 Tier-2 v2 load-hoisting intra-block list scheduler (`CUBIT_SCHED_TIER2=1` / `CUBIT_SCHED2_REORDER=1` / `cubit sched --arch sm_120 --mode list2`) and `tables/cost_sm120.json`** (`tables/cost_sm120.json`, `src/sched.rs`, `src/elf_builder.rs`, `src/dep_stall.rs`, `src/main.rs`, `tests/sm120_sched_tier2.rs`, `docs/KNOWN_ISSUES.md` A105):
  1. **`tables/cost_sm120.json`:** SM120 SMSP pipe/credit/resource model with realistic Tier-2 v2 memory-hierarchy hiding targets (`LDG`/`LD = 300.0`, `LDGSTS = 150.0`, `LDS`/`LDSM = 48.0`, `LDC = 20.0`, `LDL = 24.0`).
  2. **Hardened Tier-2 v2 list scheduler (`src/sched.rs`, `src/elf_builder.rs`, `src/dep_stall.rs`, `src/main.rs`):** preserves all `F1..F5` & 70-op soundness closures (`positional_eiattr_offsets`, unconditional `sync_class::certified_xfer()` `LOP3`/`ULOP3` defs, memory-ordering qualifier anchoring, 64-bit `R`/`UR` pair tracking on FP64/`F2F`/`F2I`/`I2F`, exact `LDSM`/`STSM` widths & fail-closed anchoring, `MMA -> non-MMA` WAW `>= 25` cyc, hard anchoring of all `dep_stall::blind_spots()` instructions, and `0`-spill kernel-wide pressure ceiling), and adds Tier-2 v2 load-hoisting ready-list priority (`var_hide_ready` consumer deferral + DRAM load-first priority bands + scale-invariant per-block load-hiding guard `tier2_load_hoist_ok`). Verified across all `7/7` real SM120 production kernels (`0` spills, `0` RAW/WAR, `[0,0,0,0]` `DEP_VERIFY`, `0` `REUSE FLAG`, `7/7` `roundtrip-strict` PASS, `v46` `LDG` distance `806.0` cyc preserved 100 %) while keeping default and existing `CUBIT_SCHED2` paths 100 % byte-for-byte untouched when unset/0.

## Unreleased — 2026-12-09 (Generalizable opt-in SM120 Beat-Vendor barrier & yield rules, A104)

- **Implement generalizable opt-in SM120 Beat-Vendor barrier & yield rules (`CUBIT_LOAD_COVER=all`, `CUBIT_SB_DEALIAS=1`, `CUBIT_SB_SM120=v5`, `CUBIT_TENSOR_YIELD=auto`, `CUBIT_SM120_PRESET=1`) with zero kernel hardcoding and 100 % baseline invariance when unset** (`src/sb_dealias.rs`, `src/lib.rs`, `src/scheduling_pass.rs`, `src/tensor_yield.rs`, `src/main.rs`, `tests/sm120_beat_vendor_barriers.rs`, `docs/KNOWN_ISSUES.md` A104):
  1. **Unified SMEM pipe load-cover (`CUBIT_LOAD_COVER=all`, `src/scheduling_pass.rs`):** extends Clause-1 write-barrier cover from `LDS`/`LDS.64`/`LDS.U16` to all unguarded non-`@!PT` `LDS.*` + `LDSM.*` within straight-line basic blocks (`LDS` covers older `LDS`/`LDSM`; `LDSM` covers older `LDSM` only; requiring `(!guarded[w] || w == t) && !never_executes(w)` and keeping `CUBIT_LOAD_COVER=1` byte-for-byte unchanged), and adds same-BB (`cur_bb` + `!never_executes`) SMEM pipe load-cover tracking to `report_hazards()` so `CUBIT_HAZ=1` reports `0` false-positive RAWs while catching cross-BB bare `LDS`.
  2. **Latency-class overflow guard, 2-pass multi-class `P0-4e`, consistent `LDG`-burst `:R` anchor, & `CUBIT_RB_EARLY=256` default (`CUBIT_SB_DEALIAS=1`, `src/sb_dealias.rs`, `src/scheduling_pass.rs`):** keeps overflowing short/SMEM write-barrier uses off active `DRAM_W` and `RB` scoreboards, runs 2-pass multi-class `P0-4e` de-aliasing (`DRAM_W`/`SMEM_W`/`MUFU`/`SHFL`/`LDC`, including predicate-guarded setters) and straight-line `LDG`-burst `:R` unification (refusing any blocker eviction with `cut > 0` or `non_dram`) BEFORE emit and `wait_drained::apply()`, and defaults `CUBIT_RB_EARLY` to `256` under `wide + wait_drained`.
  3. **SM120 `v5` loop-aware latency-class colourer (`CUBIT_SB_SM120=v5`, `src/sb_dealias.rs`, `src/scheduling_pass.rs`):** prunes CFG-dominated dead in-loop waiters of pre-loop loads before colouring (fail-closed on `BRX`/`JMX`/`BRXU`/`JMXU` indirect branches and `@!PT` waiters), early-releases stale in-loop `STS`/`STG` `:R` uses before 5-way `SMEM_W` windows strictly within straight-line basic blocks, coalesces in-loop long-horizon `DRAM_W` bursts onto `SB5`, and rotates free scoreboards FIFO LRU for `SMEM_W` and `RB` (capping free `:R` rotation to `[0..=3]`).
  4. **Occupancy & loop-size-aware yield policy & SM120 preset (`CUBIT_TENSOR_YIELD=auto`, `CUBIT_SM120_PRESET=1`, `src/tensor_yield.rs`, `src/main.rs`):** checks low-occupancy tensor loops (`max_regs >= 148 && tloop_words > 0`) -> `Holds` first, then higher-occupancy short tensor loops (`tloop_words <= 512`) -> `Hmma`, and baseline yields otherwise; `CUBIT_SM120_PRESET=1` bundles verified SM120 defaults strictly on `sm_120` (no-op on `sm_103a` and overridable by explicit flags).

## Unreleased — 2026-12-08 (B300 Mode A `P0-1..P0-4e`, `BSYNC` join-NOP & multi-pred join avoidance, and synced `blackwell-isa` Phase 1 zero-`__raw__` tables, A103)

- **Implement B300 `sm_103a` Mode A performance pass (`P0-1..P0-4e`), `BSYNC` join-NOP relaxation & multi-predecessor join avoidance, and sync `blackwell-isa` `a7cd0d3b4339` (`sm103a.json.gz` / `sm100a.json.gz` FlashMLA Phase 1 zero-`__raw__`)** (`src/dep_stall.rs`, `src/scheduling_pass.rs`, `tables/dep_latency_sm103a.json`, `tables/sm103a.json.gz`, `tables/sm100a.json.gz`, `tables/SOURCE.json`, `tests/sm103a_cr12_perf_p04e_and_phase1_zero_raw.rs`, `tests/hidden_b300_f2fp_bf16_e8_unpackb.rs`, `tests/hidden_b300_utmaldg_gather4_desc.rs`, `docs/KNOWN_ISSUES.md` A103):
  1. **`BSYNC` join-NOP relaxation & multi-predecessor join avoidance (`src/dep_stall.rs`):** relaxes `BSYNC` `Landing::Register` settle on `sm_103a` (`7 -> 1`, with `CUBIT_BSYNC_SETTLE=<n>` override; SM120 stays `7`) and upgrades `apply()`/`raise_linear()` on `sm_103a` so Phase 1 skips multi-predecessor CFG join nodes (`pred[j].len() > 1`) and Phase 2 repairs each offending branch arm before falling back to shared join nodes.
  2. **`P0-1` overlap-aware `STTM`/`LDTM` stall placement (`src/dep_stall.rs`):** on `sm_103a`, `raise_linear()` prefers preceding non-`STTM`/non-`LDTM` overlap slots (`def..c-1`) before falling back to `STTM`/`LDTM` at `c - 1`, placing shared stalls on overlap words (e.g., `ISETP` in `R2UR -> ISETP -> STTM -> @!P BRA`).
  3. **`P0-4` Mode A defaults (`wide + drained=paths + apart`), `LEPC` fixed `S07` no-`:W`, `SYNCS.PHASECHK` Stage-0 `[URn]` WAR audit, and deferred `STTM :R` (`src/scheduling_pass.rs`, `tables/dep_latency_sm103a.json`):** removes `LEPC` from `sm_103a` `variable_latency` and adds `producer_forms[LEPC] = 7` (`insn_needs_write_bar` returns `false` on `sm_10x` strictly when `CUBIT_SCHED2_LAT` is active, keeping `:W` on default/plain `CUBIT_SCHED2=1`), excludes `SYNCS.PHASECHK` Stage-0 `[URn]` alongside `STTM` in `report_war_on_paths()` while keeping GPR `Rm` WAR checks intact, defers `STTM :R` (`rb_early = None`) to actual GPR overwriters instead of adjacent `@!P BRA`, and defaults `SbKind::Wide` + `sb_apart` + `wait_drained=paths` ON for `sm_10x` Mode A (honouring explicit `=0` overrides; SM120 unchanged).
  4. **`P0-4e` (`no_early_wait_alias`) + `P0-4c`/`P0-4d` FIFO load-burst bucketing & `STL` ping-pong + `BUG-1..BUG-6` / `F3` / `F4` / `REG-1` / `GAP-2..4` live-B300 closures (`src/cfg_flow.rs`, `src/dep_stall.rs`, `src/scheduling_pass.rs`, `tables/dep_latency_sm103a.json`):** default ON on `sm_10x` Mode A (disable with `CUBIT_SB_NO_EARLY_ALIAS=0`) and strictly opt-in (`CUBIT_SB_NO_EARLY_ALIAS=1`) on SM120; removes `"UMOV"` from `is_uniform_consumer()` (`uALU -> UMOV >= 6`, `R2UR -> UMOV >= 10`), adds `UIMAD -> UMOV u1 = 7` + `.WIDE` floor `>= 7` and `UMOV -> BRA.DIV u0 = 3` on `sm_103a` ONLY (`870 -> 872` cells; SM120 untouched); emits `:W` on `FCHK` on `sm_10x` (tracking `P0` in `is_pred_writer()`); checks BOTH forward (`early_wait_cut`) and reverse (`cuts_assigned_p04e`) segment-aware early-wait cuts across ALL live segments `(seg_lo, seg_hi)` (covering loop-carried backedge prefetches) across `wb`, `wide` `rb_joins`, and overflow (preferring high SBs for long `wb`s on `sm_10x` Mode A); drains cold prologue / pre-inner-loop `LDCU`/`S2UR`/`LDG` loads strictly onto unguarded instructions (`!guarded[k]`), un-merges `LDTM` pairs with separated consumers and differently-guarded loads, drains outer/consumer store `:R` barriers at unguarded foreign-loop pre-headers (`first_overwriters_with_loop_stop`), de-aliases short forward-WAR `STS` read barriers, splits pre-merged & post-colouring `>= 6` `LDG`/`LDL` bursts (`[0, 1, 2, 5, L]` / `[0, 2, 5, 11, L]`) with CFG-verified `!guarded[p]` live-in and side-entry `sb0` preservation, ping-pongs consecutive `STL`s across `R1`/`R2`, omits orphan `recycle_drain` on non-batched `sm_10x` Mode A loads, colours `MEMBAR.ALL.CTA :R` disjoint from pending `STS` `rb`s, keeps `SYNCS.PHASECHK :R` off `SB0` under tcgen05, avoids dumping `S11`/`S12` onto `never_executes` `@!UPT` pads in `dep_stall`, and strips stale outer `B0` on `NANOSLEEP` spin loops (including `sb_apart::armed_beside`).
  5. **`blackwell-isa` `a7cd0d3b4339` table sync (`tables/sm103a.json.gz`, `tables/sm100a.json.gz`, `tables/SOURCE.json`):** vendors `UTMALDG.2CTA` (`0x75b4` `1D`/`5D`/`2D,GATHER4` + widened 7 `tc5-mk307` rows), `F2FP.BF16.E8.UNPACK_B` (`0x723e` `opmod:H1@88`, `claim_forbid [122, 124]`), and `UTCHMMA` 8-bit `tmem_ur` + `2CTA tmem[UR]` (`0x9ea`), achieving zero `__raw__` on FlashMLA Phase 1 (`phase1_decode_k512`, `phase1_prefill_k512`, `v32`) with `0` regressions on `sm120`/`sm121a`.

## Unreleased — 2026-12-08 (B300 `sm_103a` CUTLASS 4.x Mode A rules, `UTCOMMA.4X`, `LDTM` no-`:R`, `+26` & `47`-pair `UMOV`/`uALU`/`R2UR` floors, `ualu`/`lea` `spacing=2`, and `SYNCS.PHASECHK` Stage-0 `[URn]`, A102)

- **Implement B300 `sm_103a` CUTLASS 4.x Mode A rules, `UTCOMMA.4X`, `LDTM` no-`:R`, `UTMALDG S02:Y`, `tma_rank` `.GATHER4`, `SYNCS.PHASECHK` Stage-0 `[URn]`, `ualu`/`lea` `spacing=2`, and silicon-certified `UMOV`/`uALU`/`R2UR` floors (`tables/dep_latency_sm103a.json` `726 -> 870` cells)** (`src/sync_class.rs`, `src/flag_rule.rs`, `src/scheduling_pass.rs`, `src/dep_stall.rs`, `tables/dep_latency_sm103a.json`, `tests/sm103a_cr12_cutlass_modea_and_ualu.rs`, `tests/dep_latency_sm103a.rs`, `tests/sm103a_tcgen05_tma_sched.rs`, `docs/KNOWN_ISSUES.md` A102):
  1. **CUTLASS 4.x Mode A sync-class & barrier rules (`src/sync_class.rs`, `src/scheduling_pass.rs`, `src/flag_rule.rs`):** adds `STTM` (`.xN` GPR span, Stage-0 `tmem[URn]`), `USETMAXREG.DEALLOC` (`TOKEN_REGPOOL`, `S00` no-Y exempt from `barrier_arm`, pre-`USETMAXREG` `S08` no-Y on `sm_10x`), `UGETNEXTWORKID` (`[URn]`/`[URn+1]`), `UTMAPF` (`rank` coords + 64-bit `[UR_tmap]`), `tma_rank` `.GATHER4` (`UR+0..UR+6`), `UTCOMMA` (`UTCOMMA.4X` 7-operand block-scaled UR extractor), `MEMBAR.ALL.CTA -> FENCE` `:R` wait on `sm_10x`, `UTCATOMSWS.AND` fallback `:R`, `SYNCS.EXCH.64` `WriteBar::Token(_)` `:R` preservation across init runs, `UTMALDG S02:Y` on `sm_10x` (preserving `S12:-` on SM120), `LDTM` (incl. `LDTM.F32.MAX.STAT.xN`) no-`:R` prohibition + 2-dest `LDTM.STAT` modeling, and `SYNCS.PHASECHK` Stage-0 `[URn]` (`late_read_regs` guards GPR operands only on `sm_10x`).
  2. **Silicon-certified `sm_103a` latency table & domain-typed uniform defaults (`src/dep_stall.rs`, `tables/dep_latency_sm103a.json`, `726 -> 870` cells):** adds optional domain-typed uniform defaults (`uniform_from_umov=2`, `uniform_alu_to_{uniform=4,vector=6,stage0=9}`, `r2ur_to_{uniform=8,vector=10,stage0=13}`, keeping `BRA.DIV` on `defaults.uniform=10` and `None` on SM120), removes async `UTCQMMA` from warp-sync `mma.classes`, adds `ualu` (`spacing=2`) and `lea` (`spacing=2`) resources, and adds `+26` CUTLASS Mode A cells, `47`-pair `UMOV`/`uALU`/`R2UR` silicon floors, and `54` `UTCOMMA` cells while preserving `k4l4_export` (`75/252`), SM120 tables, and the default path 100 % byte-for-byte identical.

## Unreleased — 2026-12-08 (SM120 soundness fixes: `MMA -> non-MMA` WAW `>= 25`, `LDSM`/`STSM` spans, `ISETP.{S64,U64}` floor `6`, and `28` `b115a+b115b` three-column silicon-law keys, A101)

- **Fix three SM120 silicon-proven soundness bugs and promote all `28` three-column `b115a+b115b` silicon-law keys into `tables/dep_latency_sm120.json` (`587 -> 611` cells, reproducibly generated by `tools/stallfloor/gen_dep_latency.py`)** (`src/dep_stall.rs`, `src/scheduling_pass.rs`, `src/reg_liveness.rs`, `src/ra_target.rs`, `tools/stallfloor/gen_dep_latency.py`, `tables/dep_latency_sm120.json`, `tests/sm120_cr12_soundness_and_b115.rs`, `tests/dep_latency_sm120_b114.rs`, `docs/KNOWN_ISSUES.md` A101):
  1. **`MMA -> non-MMA` WAW `>= 25` cyc (`src/dep_stall.rs`):** adds `mma.to_waw = 25` (`DepLatTable::mma_waw_latency()`, fallback `to_data`) and emits `"waw"` requirements in `needs_of()` when a non-MMA writer overwrites a warp-cooperative MMA destination register (`Rd..Rd+3`), closing the `21` cyc fail / `22` cyc pass SM120 silent corruption cliff while keeping `MMA -> MMA` on `resources["mma"]` and `ALU -> ALU` WAW at `S01`.
  2. **Unified `LDSM`/`STSM` multi-register spans (`src/scheduling_pass.rs`, `src/reg_liveness.rs`, `src/ra_target.rs`):** adds `scheduling_pass::ldsm_stsm_width()` (`((elems * bits) / 1024).max(1) * count`: `LDSM.8.MT1616.2` = `4`, `LDSM.16.M88.4` = `4`, `LDSM.16.M88.2` = `2`, `STSM.16.MT168` = `2`) across `dest_regs_plain()`, `src_regs_plain()`, `reg_liveness::reg_xfer()`, and `ra_target`, preventing dropped write-barrier waits on `Rd+1..Rd+3` readers.
  3. **64-bit `ISETP.{S64,U64}` predicate floor `>= 6` cyc (`src/dep_stall.rs`):** enforces `>= 6` cycles on `ISETP.{S64,U64} -> ISETP` (`role == "p"`) in `DepLatTable::latency_at()` while preserving `5` cycles on 32-bit `ISETP`.
  4. **Stage-16 `b115a+b115b` three-column silicon-law promotion (`tables/dep_latency_sm120.json`, `587 -> 611` cells):** adds `24` new cells (`14` `b115a`, `10` `b115b`), updates `MOV -> MOV r1` (`6 -> 5`), promotes `I2FP -> FMUL r1 = 5` and `USHF -> UIMAD u1 = 4` from single-GPU `b114` to three-column silicon law, adds `result_high` `IMAD.WIDE -> IMAD r2 = 4` (`7 -> 8`), adds `STG r1` to `producer_forms[CS2R].except`, and keeps `F2FP.UNPACK -> STS r1h = 1` behind `CUBIT_CELL_ROWS` so all `6/6` (+`v45`/`v46`) committed SM120 attention cubins, `memstall 18/18`, `have_gate 14/14`, `124/124` E0 default path, and `reuse 4/4` vendor exact stay 100 % byte-for-byte identical.

## Unreleased — 2026-12-08 (SM120 scheduler: fix `dep_stall::roles_of()` UR `u0`/false-pair, `IADD.64`/`QMMA`/`BRX` `"*"`, and `LOP3 -> IADD` guard-`13` poisoning, A99)

- **Fix four `dep_stall::roles_of()` / `any_role` operand-role classification bugs without changing `tables/dep_latency_sm120.json` (`ede87c20…`)** (`src/dep_stall.rs`, `tests/sm120_roles_of_v2.rs`, `docs/KNOWN_ISSUES.md` A99):
  1. **Uniform destination `u0` skip & 64-bit `UR+1` gating:** mirrors `Operand::Reg` by skipping `pos == 0 && dests.contains(&(true, target))` on `Operand::UReg` and restricts `ur + 1` pair matching to genuine 64-bit uniform operands (from `reg_liveness` `UR` spans, `.64`/`.S64`/`.U64`/`.F64` wide ops, `.WIDE` addends, and FP64 ops) instead of unconditionally matching `URn + 1` on 32-bit uniform ops (`ULEA`, `ULOP3.LUT`, `USHF`, `UIADD3`, `UIMAD`). Fixes `UMOV UR5 -> ULEA UR5, UR4, UR5, 0x18` (`13 -> 2` cy) and `UIMAD.WIDE.U32 UR10 -> ULEA.HI.X UR9, UR10, UR13, UR9` (`13 -> 4` cy via `b113` `u1`).
  2. **Explicit wide-operand widths for `IADD.64`, `QMMA`/`HMMA`/`IMMA`/`DMMA`/`OMMA`, and `BRX`/`JMX`/`RET`:** separates `RegDom::R` vs `RegDom::UR` spans in `roles_of()`, resolves high halves of `IADD.64` (`r1h`/`r2h`), `QMMA` A/B/C fragments (`r1h`/`r2h`/`r3h`), and `BRX` 64-bit targets (`r0h`, no longer skipped as a destination at `pos == 0`) instead of emitting `"*"`.
  3. **Guard-cell isolation for GPR/UR `"*"` fallback:** stores non-guard/non-predicate maxima in `DepLatTable::any_role_data` so a predicate guard cell (`("LOP3", "IADD", "g") = 13`) can never poison a GPR or UR `"*"` lookup (`LOP3 R11 -> IADD.64 R10` drops from `13 -> 6` while real `@P0` guards remain at `13`).
  Preserves `tables/dep_latency_sm120.json` (`ede87c20…`), `tables/dep_latency_sm103a.json`, and the default path 100 % byte-for-byte untouched.

## Unreleased — 2026-12-08 (SM120 scheduler: eliminate phantom read barriers on `@!PT LDS RZ, [RZ]` pads and `RZ` base registers, A98)

- **Stop arming phantom `:R` read barriers on never-executed `@!PT` padding words and `RZ` (`255`) address bases under `CUBIT_SYNC_CLASSES=1`** (`src/scheduling_pass.rs`, `tests/sm120_never_exec_rb.rs`, `docs/KNOWN_ISSUES.md` A98):
  previously `scheduling_pass::load_addr_gprs()` pushed register `255` (`RZ`) as a late-latched address GPR (and `r + 1 == 255` on wide loads with `R254`) while `reallocate_barriers_in()` did not skip `sync_class::never_executes()` (`@!PT ...`) words during WAR read-barrier allocation. Under `CUBIT_SYNC_CLASSES=1 CUBIT_WAIT_POLICY=1` (or `CUBIT_SB_SHARE=1`), `first_overwriters()` walked `rb_early = 64` instructions down every path looking for a nonexistent `RZ` writer and emitted synthetic early waiters, arming `92` phantom read barriers across production SM120 MoE kernels (`46` in `moe_fused`, `16` in `fc2`, `15` in `fc1`, `15` in `fz`), saturating `4/5` (`80 %`) of non-copy scoreboards in hot `LDGSTS`/`QMMA` loops, and injecting phantom barrier-arm stalls and `341` redundant wait bits. Filtering `r == 255` (`r < 254` for wide pairs) in `load_addr_gprs()` under `CUBIT_SYNC_CLASSES=1` and skipping `sync_class::never_executes()` in `reallocate_barriers_in()` eliminates all `92` phantom read barriers (`0` RAW / `0` WAR / `[0,0,0,0]` `DEP_VERIFY`) while keeping the default path (without `CUBIT_SYNC_CLASSES=1`) 100 % byte-for-byte identical.

## Unreleased — 2026-12-07 (ISA sync: port `BUG-045` `ULOP3` `UPd`/`UPin` layout to `sm103a`/`sm100a` and unify scheduler `UPd`/`UPin` tracking, A97)

- **Port `BUG-045` bit-field definitions for `ULOP3_UP_UR_UR_UR_UR_II_UP` and `ULOP3_UR_UR_UR_UR_II_UP` (`0x292`) to `sm103a.json` and `sm100a.json` and remove the obsolete pre-`BUG-045` trailing-`UPd` scheduler workaround** (`tables/sm103a.json.gz`, `tables/sm100a.json.gz`, `tables/SOURCE.json`, `src/pred_liveness.rs`, `src/scheduling_pass.rs`, `src/sync_class.rs`, `tests/sm103a_bug045_ulop3_updest.rs`, `tests/sm103a_tcgen05_tma_sched.rs`, `tests/sm103a_rows_uniform.rs`, `tests/sm100a_rows_uniform.rs`, `docs/KNOWN_ISSUES.md` A97; vendored from `blackwell-isa` `9b3b124e7d7a`):
  previously `sm103a.json` and `sm100a.json` carried legacy harvest fields where `ULOP3_UP_UR_UR_UR_UR_II_UP` baked `[83:81]=0` with bogus `UPd` at bit 39 while `ULOP3_UR_UR_UR_UR_II_UP` mapped trailing `UPin` into `[83:81]` (`UPd`) instead of `[90:87]`, causing real `UPd` words (`0x000fe2000f88c0ff0000004209ff7292`, `ULOP3.LUT UP4, URZ, UR9, UR66, URZ, 0xc0, !UPT`) to decode with inverted syntax (`ULOP3.LUT URZ, UR9, UR66, URZ, 0xc0, !UP4`) and mis-encoding trailing `UPin` words into `[83:81]`. Syncs clean `BUG-045` bit-field definitions (`UPd` at `[83:81]` on `ULOP3_UP_UR_UR_UR_UR_II_UP` with guard `[15:12]`, full 8-bit `UR` fields, and `UPin` at `[90:87]`; `[83:81]=7` baked + `UPin` at `[90:87]` on `ULOP3_UR_UR_UR_UR_II_UP`; improving `rows_without_src` `321 -> 319` on both `sm103a` [`38 022`] and `sm100a` [`37 996`], `0` new rows, `sm120.json.gz` and `sm121a.json.gz` byte-for-byte untouched), and cleanly removes the pre-`BUG-045` `is_ulop3_upd` / `is_reg3_upd` trailing-`UPd` workaround in `src/pred_liveness.rs` and `src/scheduling_pass.rs` so slot-0 `UPd` is a DEF and trailing `UPin` is a USE uniformly across all four Blackwell targets (`sm120` / `sm121a` / `sm103a` / `sm100a`). Preserves `src/encoder.rs`, `src/decoder.rs`, `src/printer.rs`, `src/table.rs`, `src/dep_stall.rs`, `tables/dep_latency_sm120.json`, all SM120 gates, and the default path 100 % byte-for-byte identical.

## Unreleased — 2026-12-07 (B300 `sm_103a`: close `LDTM:u2` two-destination `LDTM.F32.MAX.STAT.xN` role gap `724 -> 726`, A96)

- **Add two conservative `LDTM:u2` latency cells (`R2UR -> LDTM u2 L = 13` and `UIADD3 -> LDTM u2 L = 9`; `724 -> 726` cells) to `tables/dep_latency_sm103a.json`** (`tables/dep_latency_sm103a.json`, `tests/sm103a_tcgen05_tma_sched.rs`, `tests/dep_latency_sm103a.rs`, `docs/KNOWN_ISSUES.md` A96):
  two-destination `LDTM.F32.MAX.STAT.xN RZ, Rd, tmem[UR]` instructions carry two GPR destination operands before `tmem[UR]`, so `dep_stall::roles_of()` classifies `tmem[UR]` as role `LDTM:u2` rather than `LDTM:u1`, previously missing A93's `R2UR -> LDTM:u1` (`L = 13`) cell and falling back to `defaults.uniform = 10` (below the `LDTM:u1` silicon floor `12` vs `ptxas = 13`). Adds conservative sibling cells `R2UR -> LDTM u2 L = 13` (automatic `no-Y` on `S12..S15`) and `UIADD3 -> LDTM u2 L = 9` (omitting `"silicon"` and stating conservative sibling basis of `LDTM:u1` silicon floors `12` / `8`), keeping `k4l4_export` provenance (`75` source cells / `252` rows), `tables/dep_latency_sm120.json`, SM120 / SM121a / SM100a, and the default path 100 % byte-for-byte untouched.

## Unreleased — 2026-12-07 (ISA sync `d4af2eabca1e`: `E0M3` full suite, `QMMA.SF` `E3M4` double errata fix, `desc[UR]` L2 policy doc, B300 `cost_sm103a.json` microarchitecture laws, A95)

- **Sync `sm120.json.gz` (`988 -> 1 012` forms, `38 901 -> 38 937` variants, `0` without `_src`) and `sm103a.json.gz` (`562` forms, `38 002 -> 38 022` variants, `321` without `_src`) from `blackwell-isa` `d4af2eabca1e`** (`tables/sm120.json.gz`, `tables/sm103a.json.gz`, `tables/SOURCE.json`, `tables/cost_sm103a.json`, `src/printer.rs`, `src/encoder.rs`, `src/dep_stall.rs`, `src/sched.rs`, `tests/e0m3_e3m4_b300_laws.rs`, `docs/SM120_ASYNC_IDIOMS.md`, `docs/KNOWN_ISSUES.md` A95):
  1. **`QMMA.SF` (`0x47a`) `E3M4` double errata fix (22 InsKeys in `sm120.json`):** swaps operand A (`hi[18]=0x040000`) vs operand B (`hi[20]=0x100000`) on all 20 asymmetric rows, strips baked guard `0x7000` (and sparse `0x600000000000747a`), aligns `fields`/`variable_mask` with canonical `E4M3` templates (`neg`, `reuse`, `ureg_shr3`, sparse `imm`), removes `encode_only` for full encode/decode round-trip, and updates provenance with `0x7F/0xFF=NaN, max_finite=0x7E (+/-30.0)`.
  2. **`OMMA.SF` (`0x47f`) `E0M3` (`NVINT4`, +24 InsKeys in `sm120.json`):** adds all 12 dense `16864` and 12 sparse `SP.168128` strictly `4X` (`.E8.4X` / `.UE4M3.4X`) InsKeys while excluding hardware-illegal `2X` `.E8`/`.UE4M3` (traps `CUDA 715` on SM120 silicon).
  3. **`F2FP` (`0x63e` & `0x23e`) `E0M3` (+12 `mod_groups` in `sm120.json`, +20 in `sm103a.json`):** adds 4 scaled BF16 unpack (`0x63e`), 2 unscaled F16 unpack (`0x23e` with `.B0..B3`), 2 F32→E0M3 RN pack (`0x23e`), and 4 BF16/F16→E0M3 pack (`0x23e`) on both tables, plus **8 `.RS` stochastic-rounding `mod_groups` strictly on `sm103a.json`** (traps `CUDA 715` on SM120). Updates `src/printer.rs` (`unpack_merge` + `E0M3`/`E3M4` operand-mod rank), `src/encoder.rs` diagnostic, and `src/dep_stall.rs` tests; achieves `424/424` strict 128-bit round-trip across all 4 live SM120 `E0M3` PoC cubins.
  4. **B300 `sm_103a` `cost_sm103a.json` / `sm103a.json["cost_model"]` & `src/sched.rs` microarchitecture laws:** adds `anti_pairing` (`FFMA2/FMUL2/FADD2 × {IMAD, HFMA2, HADD2, HMUL2}` `0%` overlap, `penalty_cy = 2.0`) enforced in `sched.rs::simulate_order_span` & `schedule_segment` (with `sched`-scoped pair-aware `FFMA2`/`FMUL2`/`FADD2` roles preserving `reg_liveness`/`stallfix` parity), `IMAD|LOP3 = 0.94`, `IMAD|SHF = 0.923`, `1× FFMA2 : 2× MUFU.EX2` pacing & `MUFU.EX2.BF16x2` advisory, and `LDTM.16dp256bit` (`2.25`) vs `LDTM.x32`/`32x32b` (`1.0`) credit differentiation.
  5. **Documentation:** documents the decoded 64-bit `desc[UR]` L2 cache policy bitfield (`bits[63:52]`) in `docs/SM120_ASYNC_IDIOMS.md`.

## Unreleased — 2026-12-07 (B300 `sm_103a`: `TOKEN_FENCE` wait on `tcgen05` async-proxy ops under `CUBIT_WAIT_POLICY=1`, A94)

- **Add `.waits(&[TOKEN_FENCE])` to `UTCQMMA` / `UTCHMMA` / `UTCIMMA` / `UTCMMA`, `UTCCP`, and `UTCBAR` in `src/sync_class.rs`** (`src/sync_class.rs`, `tests/sm103a_tcgen05_tma_sched.rs`, `docs/KNOWN_ISSUES.md` A94):
  matches `UTMALDG` / `UTMASTG` / `UBLKCP` so `FENCE.VIEW.ASYNC.S` write barriers are always waited on or before `tcgen05` async-proxy operations under `CUBIT_SYNC_CLASSES=1 CUBIT_WAIT_POLICY=1` (previously `FENCE.VIEW.ASYNC.S` received a dedicated scoreboard `Wk` under `CUBIT_WAIT_POLICY=1` that `UTCHMMA` / `UTCCP` / `UTCBAR` never waited, causing silent SMEM read corruption of `2.08M–3.18M` bits on fused `sm_103a` `tcgen05` kernels). Zero changes to SM120, `tables/dep_latency_sm120.json`, or the default assembly path.

## Unreleased — 2026-12-07 (B300 `sm_103a`: `R2UR` / uniform-ALU -> `tcgen05` & TMA/bulk-copy latency cells `675 -> 724`, A93)

- **Add `49` sorted `R2UR` / uniform-ALU -> `tcgen05` & TMA/bulk-copy latency cells (`25` silicon-measured + `24` conservative sibling cells; `675 -> 724` cells) to `tables/dep_latency_sm103a.json`** (`tables/dep_latency_sm103a.json`, `tests/sm103a_tcgen05_tma_sched.rs`, `tests/dep_latency_sm103a.rs`, `docs/KNOWN_ISSUES.md` A93):
  closes two `sm_103a` scheduling soundness gaps measured by a zero-XID dual-valid-target silicon sweep (`nvcc 13.3.73`, `1 788` tuples across `22` `(consumer, role)` pairs, `628` CTAs/cliff point, `64/64` `compute-sanitizer` memchecks `0 errors`, `0` new Xids):
  1. **`R2UR` -> `10x {UTCHMMA, UTCQMMA, UTCBAR, UTCCP, UTCATOMSWS, LDTM, UBLKCP, UTMALDG, UTMASTG}` Stage-0 `L = 13` (`silicon floor = 12`, `ptxas = 13`, automatic `no-Y` on `S12..S15`):** every Stage-0 uniform role fails at `L = 11` and passes `628/628` at `L = 12` (`Y=0`), while `S12..S15` with `Y=1` collapses multi-warp pass rate from `592/592` to `0/592` across all `10` consumers (`dep_stall::apply` enforces `yield_flag = false` at `stall >= 12`); secondary collector roles are silicon-locked at `L = 8` (`UTCHMMA u1`, `UTCCP u1`, `UTMALDG u0`, `UTMASTG u0`), `L = 7` (`UTCHMMA u2`, `UTCQMMA u2`, `UBLKCP u0`), and `L = 6` (`UTCHMMA u4`, `UTCQMMA u4`), and unmeasured sibling roles (`UTCIMMA`/`UTCMMA` `u0..u4`, `UTCQMMA u1/u3/u5`, `UTCHMMA u3`, `UTCBAR u1`, `UBLKCP u2`, `UTMALDG u2`, `UTMASTG u2`) carry explicit `L = 13` conservative soundness floors (omitting `"silicon"`).
  2. **`UIADD3` / uniform-ALU -> `UTCQMMA u0` `L = 9` (`silicon floor = 8`, `ptxas = 9`) and `UIADD3` -> `{LDTM u1, UBLKCP u1, UTCBAR u0, UTCCP u0, UTCHMMA u0, UTMALDG u1}` `L = 9`:** closes the `UTCQMMA` `defaults.mma_input = 7 < 8` soundness trap (`UIADD3` and conservative uniform-ALU siblings `UIADD3.X`/`UIMAD`/`ULEA`/`ULOP3`/`USEL`/`USHF` -> `UTCQMMA u0` at `L = 9`) without reordering `src/dep_stall.rs::latency_at`.
  Keeps `k4l4_export` provenance honestly unchanged (`75` source cells / `252` rows), leaves `src/dep_stall.rs`, `tables/dep_latency_sm120.json`, SM120 / SM121a / SM100a, and the default path 100 % byte-for-byte untouched.

## Unreleased — 2026-12-07 (B300 `sm_103a`: `tcgen05`/TMA operand & barrier tracking, `UR64..UR254` / `UPRED_KEY=256`, predicate coverage, `LDTM.xN` / `TOKEN_TMEM`, A92)

- **Fix five Blackwell `sm_103a` scheduler blind spots for `tcgen05` / TMA kernels under `CUBIT_SYNC_CLASSES=1` (`CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=sm103a`)** (`src/sync_class.rs`, `src/scheduling_pass.rs`, `src/dep_stall.rs`, `src/pred_liveness.rs`, `src/reg_liveness.rs`, `src/cell_rows.rs`, `src/flag_rule.rs`, `src/guard_cells.rs`, `src/sb_flow.rs`, `src/stall_lower.rs`, `src/store_paths.rs`, `tests/scheduler_view_of_unlisted_words.rs`, `tests/sm103a_tcgen05_tma_sched.rs`, `docs/KNOWN_ISSUES.md` A92):
  1. **`tcgen05` / TMA label descriptors & sync classes:** extract `UR` (and pair) operands from `gdesc[URn]`, `tmem[URn]`, `idesc[URn]`, and `desc[URn]` labels; classify `UTCQMMA` / `UTCHMMA` / `UTCIMMA` / `UTCMMA` / `UTCCP` / `UTCBAR` / `UTMACCTL` / `CCTL.E.C.LDCU` / no-dest `UTCATOMSWS.AND URZ, URn` as late-operand sync ops; add `TOKEN_CCTL` ordering for `CCTL.E.C.LDCU -> UTMACCTL`.
  2. **Implicit multi-`UR` tuples on TMA & bulk copies:** track `UTMALDG.3D` / `UTMASTG` multi-`UR` address/coord/tmap/desc spans and `UBLKCP.S.G` / `UBLKCP.G.S` 64-bit base pairs.
  3. **`UR64..UR254` key-space expansion (`UPRED_KEY = 256`):** widen uniform register tracking from `0..63` to `UR0..UR254` (`URZ` checked via `is_zero`, never stripping real `UR63`), relocate uniform predicates `UP0..UP6` from `64+p` (which collided with `UR64..UR70`) to `UPRED_KEY = 256` (`KEY_UPRED = KEY_UNI + 256` in `dep_stall`, preserving `A85` `UFSETP` tracking and `UP0..UP6` scoreboard/RAW hazard checks in `sched2_raw_deficit`, `hazards_in_text_order`, and `report_hazards_on_paths`).
  4. **Predicate tracking & `VOTE`/`VOTEU`:** track `ELECT`, `UPLOP3`, reg-reg-reg `ULOP3` trailing `!UPd`, `ULEA` carry `UPd`, `LEA` carry `Pd` (`Strict`), and `VOTE`/`VOTEU` (both 2-operand and 3-operand `Rd/URd, Pd/UPd, Ps` forms; `XferMode::Strict` tracks `VOTEU` `P` source while preserving `XferMode::Compat` parity); enforce `defaults.guard` on `VOTE`/`VOTEU` predicate inputs under `CUBIT_SYNC_CLASSES=1` alongside `A89`'s explicit `-> VOTEU` `L=13` cells.
  5. **`LDTM.xN` span & async token ordering:** track full `Rd..Rd+N` register defs on `LDTM.xN`, tag `LDTM` write barriers with `TOKEN_TMEM` waited by `SYNCS.ARRIVE`, honour direct waits on `SYNCS` on `sm_100a`/`sm_103a` when no intervening waitable slot exists (preserving SM120's `never_waits()` practice), order `UTMACMDFLUSH -> UTMACCTL.PF` on `SB0`, and order `FENCE <-> BAR`.
  Preserves all `A82`–`A89` improvements (`BUG-080` stays retired per `A88`, `tables/dep_latency_sm120.json` untouched), keeps `sync_classes::the_default_path_is_byte_for_byte` (`34/34`), all six committed SM120 attention cubins, `124/124` default-path production `.sass`, `memstall`, `have_gate`, and `fc2` (`9/9`) 100 % byte-for-byte identical; fixing the pre-existing `pred_liveness` `VOTEU` source-predicate bug (`def_at` -> `use_at` in `Strict` mode) cleanly eliminates the phantom `VOTEU -> @P` false dependency on `fc1`/`fz` (`-1` false `DEP_VERIFY` default each, `-7/-8/-9` phantom stalls, `-36` phantom reuse apart rows, `0` hazard regressions).

## Unreleased — 2026-12-07 (B300 `sm_103a`: exclude async `tcgen05` `UTCQMMA` from sync `mma` resource `spacing: 16`, A91)

- **Remove async `tcgen05` `UTCQMMA` from warp-synchronous `resources[mma]` (`spacing: 16`) in `tables/dep_latency_sm103a.json`** (`tables/dep_latency_sm103a.json`, `tests/dep_latency_sm103a.rs`, `docs/KNOWN_ISSUES.md` A91):
  Blackwell `tcgen05` `UTCQMMA` instructions are issued asynchronously by a single elected thread back-to-back at `S01`/`S02` (`39/39` pairs in Kimi K3.1 `experts_b4`, `10` adjacent at `S01`), so listing `UTCQMMA` inside warp-synchronous `resources[mma]` (`spacing: 16`, exceeding max stall `S15`) made adjacent `UTCQMMA` pairs unschedulable under `CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=sm103a` (`unresolved distance 15 < 16`) and raised `31` false `DEP res` findings under `CUBIT_DEP_VERIFY=1`. Keeps warp-synchronous `["HMMA", "QMMA", "IMMA", "DMMA"]` at `spacing: 16`, retains `UTCQMMA` in `mma.classes` (`defaults.mma_input = 7`), and preserves all `675` `sm_103a` pair cells (`K4-L..K4-L4` + `A89` `VOTEU L=13`). Zero changes to `tables/dep_latency_sm120.json` or the default assembly path.

## Unreleased — 2026-12-07 (ISA sync: remove bogus `2aE` reuse fields `shift: 109`/`121` from `PRMT_R_R_R_R` on `sm103a`/`sm100a`, A90)

- **Remove bogus era-`2aE` `reuse` fields (`shift: 109` = `Y`, `shift: 121` = `B5`) from `PRMT_R_R_R_R` (`mod_groups[""]`) in `sm103a.json` and `sm100a.json`** (`tables/sm103a.json.gz`, `tables/sm100a.json.gz`, `tables/SOURCE.json`, `tests/sm103a_prmt_reuse_bits.rs`, `docs/KNOWN_ISSUES.md` A90; vendored from `blackwell-isa` `6e99a79aa2dd`):
  eliminates false `.reuse` decoding on operand 3 whenever `Y=1` (`bit 109`) or operand 2 whenever `B5` (`bit 121`) is set, which previously flipped `bit 123` / `bit 122` on re-encode (`15` strict 128-bit round-trip mismatches in `sm_103a` `tcgen05` `q11` kernels -> **`28 016 / 28 016 = 100.0 %` strict-exact**). Audited all four tables (`sm100a`, `sm103a`, `sm120`, `sm121a`): `sm120.json` and `sm121a.json` are untouched (`0` scheduling-bit reuse overlaps; byte-for-byte identical), genuine reuse bits `122`/`123` on `PRMT_R_R_R_R` stay intact, and `instruction_forms`/`encoding_variants`/`0` baked control bits stay unchanged.

## Unreleased — 2026-12-06 (B300 `sm_103a` conservative `ISETP -> VOTEU` soundness floor `L = 13`, A89)

- **Add conservative `ISETP`/`FSETP`/`DSETP`/`HSETP2`/`PLOP3`/`ELECT`/`LOP3` -> `VOTEU` (`role = "p"`, `L = 13`) soundness cells to `tables/dep_latency_sm103a.json` (`668 -> 675` pair cells) and guard `VOTEU` vector-predicate holds in `flag_rule::guard_sm103a_carry_yield`** (`tables/dep_latency_sm103a.json`, `src/flag_rule.rs`, `tests/dep_latency_sm103a.rs`, `docs/KNOWN_ISSUES.md` A89):
  prevents `CUBIT_SCHED2_LAT=sm103a` from lowering `ISETP.LT.AND P2, ... -> VOTEU.ALL UP0, P2` from `ptxas`'s `S13` down to `defaults.pred_operand = 5` (`S05`), which caused `VOTEU.ALL` to read stale `P2` and `@!P2 LDL R20, [UR6]` to fault with `Out Of Range Address` (`Xid 13`) in `k3_fullreg_prefill`. Honestly documented as `ptxas=13 / conservative soundness floor` (without claiming a `K4-L` silicon sweep, keeping `K4-L..K4-L4` provenance at `75` source cells / `252` rows), raising `ISETP -> VOTEU` to `>= 13` cycles (`S13`, `no-Y`) and catching lowered `S05`/`S12` via `CUBIT_DEP_VERIFY=1` (`below a table cell`). Zero changes to `tables/dep_latency_sm120.json`, SM120 / SM121a / SM100a, or the default path.

## Unreleased — 2026-12-06 (Retire false `BUG-080` guarded-atomic encoder ban on `sm_103a`, A88)

- **Retire the false `BUG-080` guarded-atomic encoder refusal on `sm_103a` and align `stallfix` v3 `"atomic"` guard-D1 with `"data"` (`11+2=13` cycles)** (`src/encoder.rs`, `src/stallfix.rs`, `tests/bug080_guarded_atomic.rs`, `tests/stallfix_sm103a_v3.rs`, `tests/corpus_pins.rs`, `tests/sm120_rows_common.inc`, `tests/bug128_redg_pt_alias.rs`, `tests/bug161_atom_dari_imm_windows.rs`, `tests/bug195_atom_scope_width.rs`, `tests/bug196_atom_pred_windows.rs`, `tests/bug203_atom_coverage.rs`, `tests/bug204_atoms_auri_watch.rs`, `tests/bug206_redg_scope.rs`, `tests/bug454_redg_plain_aruri.rs`, `tests/sm103a_sm100a_redg_aruri.rs`, `tests/hidden_b300_atom*_production.rs`, `docs/KNOWN_ISSUES.md` A88 & V1):
  backed by a `512`-kernel / `81.85M`-thread B300 `sm_103a` silicon sweep (`6 144` launches across `{1x32, 8x256, 148x256}` × `4` reps, `512/512` `memcheck: 0 errors`, `0` new Xids: **`401/401` PASS** at `>= 13` effective cycles vs **`111/111` FAIL** at `<= 12` cycles, plus `997` guarded non-EL atomics in shipping CUDA 13.3 `sm_103` libraries), removes the blanket `check_guarded_atomic_sm103` refusal in `src/encoder.rs` and updates `src/stallfix.rs` so `sm_103a` v3 (`guard_d1_data_floor = 11`) raises `"atomic"` guard-D1 to `11` (`11+2=13` cycles with no-Y filler) while legacy v2 rules (`guard_d1_data_floor = 0`) keep the ban. Preserves all real safety guards unchanged (`A16` `@UPn` bank mismatch, `BUG-078` odd 64-bit `desc` base, `BUG-004` invalid predicate indices `>= 7`, `K4-L L6-1` `>= 13` cy & `L5-2` `no-Y` on `S12..S15` + `guard_sm103a_carry_yield`, `ptx_lower::lower_atomic` fail-closed, and refusal of all `7` synthetic hand-corrupted `fa4lab` `0x0802`/`0x0882` words), lifting the `328`-cubin B300 strict corpus from **`296 -> 322 / 328` exact cubins (`85 721 -> 85 785 / 85 792` words, `99.992 %`)**.

## Unreleased — 2026-12-06 (`BUG-060` `sm_103a` `.U32`-only scoping for `LDG.E.*.EFL2.256` 64-bit `desc[UR][Rn.64]`)

- **Scope `BUG-060` (`src/encoder.rs::check_efl2_addr_parity_sm103`) strictly to 32-bit `.U32` (non-`.64`) address forms on `sm_103a`** (`src/encoder.rs`, `tests/bug060_efl2_desc64.rs`, `tests/bug077_ldg_desc_pair_parity.rs`, `tests/b4fill3_rows.rs`, `tests/bug450_efl2_dari_nonna.rs`, `tests/bug450_data.inc`, `tests/bug453_data.inc`, `tests/bug474_data.inc`, `tests/sm103a_sm100a_ldg256_dari.rs`, `tests/sm103a_sm100a_ldg256_aruri64.rs`, `docs/KNOWN_ISSUES.md` A87):
  exempts 64-bit pointer pairs (`desc[UR][Rn.64]` and `[Rn.64+URm]`, matching both `"64"` and `".64"`) from the 32-bit `[Rn.U32+URm]` odd-base guard so `nvcc 13.3.73`-emitted `LDG.E.EF.EFL2.256 R20, R16, desc[UR8][R34.64]` (and `LDG.E.NA.EFL2.256 ... desc[UR][Rn.64]`) assemble cleanly without falling back to `__raw__` (`71` instructions executing cleanly on `sm_103a` silicon at `10.43 TB/s`, `0` bad bits, `0` memcheck errors, `0` Xids). Preserves all 32-bit `[Rn.U32+URm]` `BUG-060` odd-parity rejections and all `BUG-077` non-exempt `desc[UR][Rn.64]` even-pair requirements unchanged.

## Unreleased — 2026-12-06 (`BUG-088` `sm_103a` unscaled `LDS.128`/`STS.128` odd-quad `>= 44` relaxation)

- **Relax `BUG-088` (`src/encoder.rs::check_wide_mem_reg_align_sm103`) strictly for unscaled `LDS.128` / `STS.128` on `sm_103a` (`Rn % 4 == 0 && Rn <= 248`)** (`src/encoder.rs`, `tests/bug088_wide_mem_reg_align.rs`, `tests/bug488_sm120_register_grid.rs`, `tests/bug094_lds_ldl_stl_cas.rs`, `docs/KNOWN_ISSUES.md` A83 & A86):
  permits unscaled `LDS.128` and `STS.128` odd-quad registers `R44..R244` (and `R248` / `RZ`) on `sm_103a` after `62/62` live `sm_103a` silicon probes (`R36..R248`, `0` bad bits, `0` sentinel clobbers, `0` memcheck errors, `0` new Xids) and a `1 568`-cubin CUDA 13.3 Blackwell census (`16 863` native `sm_103` odd-quad `>= 44` instructions across `71` shipping cubins), closing the A83 item 2 `__raw__` fallback caveat. Preserves all validated guards unchanged: `LDCU.64` (`URn % 2 == 1`), `LDC.64`/`LDS.64`/`STS.64` (`Rn % 2 == 1`), off-quad `Rn % 4 != 0`, `R252` (`R252..R255` overlaps `BUG-075` shadow `R253..R254` & `RZ`), and conservative scaled `.X4`/`.X8`/`.X16` address forms (`Rn % 8 == 0 || (Rn < 44 && Rn % 4 == 0)`). Zero changes to SM120, SM121a, SM100a, or ISA/latency tables.

## Unreleased — 2026-12-05 (SM120 single-GPU silicon-measured `b114` promotion: `tables/dep_latency_sm120.json` 573 -> 587 cells + `UFSETP` uniform-predicate tracking)

- **Promote 20 single-GPU SM120 silicon-measured `b114` cells (`14` new cells, `2` dense census cells updated, `1` existing 3-column cell confirmed, `2` 64-bit `CS2R` probes recorded while keeping `L = 7`; `573 -> 587` cells, byte-for-byte via `tools/stallfloor/gen_dep_latency.py`) and wire `UFSETP` uniform-predicate tracking** (`tables/dep_latency_sm120.json`, `tools/stallfloor/gen_dep_latency.py`, `src/scheduling_pass.rs`, `src/pred_liveness.rs`, `src/dep_stall.rs`, `tests/dep_latency_sm120_b114.rs`, `docs/KNOWN_ISSUES.md` A85):
  integrates all 20 SM120 (`RTX PRO 6000 Blackwell Server Edition`, `1w`/`8w` `d0/d1/d2`, `22/22` `100 %` stale controls, `0` memcheck errors, `0` certified probe Xids; honestly classified as single-GPU SM120 silicon, NOT three-column silicon law): Group A `USHF -> UIMAD u1 = 4` (covers both `UIMAD` and `UIMAD.WIDE.U32` via shared `dep_class == "UIMAD"`), Group B `UFFMA / UFMUL / UFADD -> UFFMA u1 = 4`, `UFFMA -> FFMA u2 = 6`, `R2UR -> UFFMA / UIMAD u1 = 8`, `UFSETP -> UIADD3 g = 10` (`UP1`, never `UP0`), `UF2FP -> UIADD3 u1 = 4`, `UF2FP -> UMOV u1 = 6`, Group C `I2FP -> FMUL r1 = 5`, `VOTEU -> UIADD3 g = 5`, `ULEA -> LDL u1 = 8` (matching confirmed 3-column `ULEA -> LDS u1 = 8`, and recording 64-bit `CS2R -> IADD3` `6/4/2` & `6/4/0` confirmation while preserving `producer_forms L = 7`), and Group D `UMOV -> UMOV u1 = 1` (was `4`), `UIADD3 -> UMOV u1 = 6` (was `7`), `R2UR -> UMOV u1 = 10`. Adds `UFSETP` uniform-predicate def/use tracking in `scheduling_pass::{dest_regs_plain,src_regs_plain}` and `pred_liveness::pred_xfer` so `UFSETP -> @UPn` dependencies are priced instead of staying at `S01`. Preserves 100 % byte-for-byte identity of all six committed SM120 attention cubins (`v41s1`, `v42`, `v43`, `v43b`, `v41s1b`, `v43c`), `memstall`, `have_gate` (`14/14`), all 24 `fc1`/`fc2`/`fz` gate builds, and the default path without `CUBIT_SCHED2_LAT`.

## Unreleased — 2026-12-05 (B300 `sm_103a` K4-L4 promotion: `45 -> 75` silicon cells in `tables/dep_latency_sm103a.json`)

- **Promote all 30 newly silicon-measured non-`BRA.DIV` K4-L4 `sm_103a` cells (`45 -> 75` source cells, `162 -> 252` exported rows, `633 -> 668` pair cells) into `tables/dep_latency_sm103a.json`** (`tables/dep_latency_sm103a.json`, `src/dep_stall.rs`, `tests/dep_latency_sm103a.rs`, `docs/KNOWN_ISSUES.md` A84):
  adds full `1w`/`8w` `d0/d1/d2` provenance (`32/32` `100 %` stale-control sensitivity, `0` memcheck errors, `0` probe Xids, export SHA-256 `f29038b9…`) and silicon-locks all 30 K4-L4 cells (`19` tighter than defaults including `UMOV -> UMOV = 1`, `UIADD3 -> UMOV = 6`, `HMUL2 / F2FP.PACK -> STS.128 r1h = 2`, `FFMA2 -> MUFU = 4`, `FADD2 -> FADD2 = 4`, `IMAD / VIADD -> VIADD = 4`, `USHF -> IMAD = 6`, `ULEA -> LDS = 8`, `VOTEU -> @UP = 5`; `9` confirmed at default including `I2FP -> FMUL = 5/4/0`; `2` stricter `64-bit CS2R -> IADD3` low/high = `6/4/0`). Preserves the `STS`/`STS.128` `a0 = 5` aliasing guardrail (never lowered while allowing `r1h = 2`), all `8` explicit unmeasured `BRA.DIV` exclusions, and all `3` live B300 floors from A81; cuts CUTLASS FlashAttention-4 `hdim64` `DEP_VERIFY` false defaults from `300 -> 208` (`-92`) with zero changes to `tables/dep_latency_sm120.json` or the default path.

## Unreleased — 2026-12-05 (B300 `sm_103a` carry/guard yield-hazard guardrail and `LDS.128 R44/R52` `__raw__` caveat)

- **Guard `sm_103a` fixed-latency predicate-carry and `@P`-guard holds against yield (`Y`) emission at `stall >= 3`** (`src/flag_rule.rs`, `src/main.rs`, `tests/dep_latency_sm103a.rs`, `docs/KNOWN_ISSUES.md` A83):
  adds `flag_rule::guard_sm103a_carry_yield` for non-frozen `sm_103a` assemblies (`table.target_sm() == 103 && !fully_frozen`), clearing `yield_flag` (and dropping `.reuse` on cleared words) on plain fixed-latency ALU holds (`stall >= 3`) that produce or hold a live vector predicate (`P0..P6`) consumed by a `.X` carry-in / `SEL` / `FSEL` or `@P` guard within the fixed-latency window (extending K4-L `L5-2` below `S12` after live B300 silicon bisected `25 164` bad bits to `IADD3 (P2/P3) -> IADD3.X` @ `S04:Y`/`S05:Y` under `CUBIT_FLAG_RULE=none`). Leaves non-carry ALU holds, hand-scheduled words, and SM120 / SM121a / SM100a builds byte-for-byte unchanged, and documents the `BUG-088` `LDS.128 R44/R52` `__raw__` rescheduling caveat in `docs/KNOWN_ISSUES.md` A83.

## Unreleased — 2026-12-05 (B300 `sm_103a` `variable_latency` soundness fix, uniform `[UR]` `LDL`/`STL` address pricing, and 64-bit `CS2R` floor `6`)

- **Fix `tables/dep_latency_sm103a.json` `variable_latency` mismatch, uniform-only `[UR]` `LDL`/`STL` address pricing, and 64-bit `CS2R` floor `6`** (`src/scheduling_pass.rs`, `src/dep_stall.rs`, `tables/dep_latency_sm103a.json`, `tests/dep_latency_sm103a.rs`, `docs/KNOWN_ISSUES.md` A82):
  removes the six fixed-latency (`W-`) opcodes (`CS2R`, `I2FP`, `VOTEU`, `VOTE`, `FRND`, `UFLO`) erroneously listed in `tables/dep_latency_sm103a.json["variable_latency"]` (`38 -> 32`), adds a structural soundness invariant test checking both `dep_latency_sm103a.json` and `dep_latency_sm120.json` against `scheduling_pass::is_scoreboarded_producer_sched2`, extracts uniform-only `[URn]` address operands on `LDL` / `STL` in `src_regs_plain` and `mem_addr_base_regs` (pricing `ULEA -> LDL [UR]` / `STL [UR]` and tracking `S2UR -> LDL [UR]` write barriers), and adds `producer_forms` for 64-bit `CS2R` (without `.32`) at silicon floor `L = 6` (`K4L4_27`/`K4L4_28`, 1 cycle above `defaults.data = 5`). Zero changes to `tables/dep_latency_sm120.json`, all six SM120 attention cubins, `memstall`, or the default path.

## Unreleased — 2026-12-04 (B300 `sm_103a` K4-L3 `32 -> 45` cells + `STS.128` aliasing & three new silicon-floor guardrails in `tables/dep_latency_sm103a.json`)

- **Extend `tables/dep_latency_sm103a.json` with all 13 K4-L3 silicon cells (`32 -> 45` source cells, `162` rows) and three new live B300 silicon guardrails** (`tables/dep_latency_sm103a.json`, `src/dep_stall.rs`, `tests/dep_latency_sm103a.rs`, `docs/KNOWN_ISSUES.md` A81):
  adds silicon-locked `LEA/IADD3/IMAD -> LDS a1 = 5` (`5/4/0 @8w`, `5/3/0 @1w`), preserves the `STS` (`2/0/0`) vs `STS.128` (`5/3/0`, `0xe30` `MISALIGNED_ADDRESS` root cause) `dep_class()` aliasing guardrail by silicon-locking `LEA/IADD3/IMAD -> STS a0 = 5` (never lowered to `2`), adds full K4-L3 provenance for all 9 address cells, all 4 exact tensor operand-role cells (`K4L3-umov_utcqmma_{idesc,gdesc,tmem_second}`, `K4L3-umov_utccp_gdesc`, keeping `value_inert_exact_idesc_0x8820280` + live scale-pair control scope explicit), and all 8 unmeasured `BRA.DIV` hang-risk exclusions (`80edbe30…`), and locks three newly discovered live B300 silicon floors (`620 -> 633` pair cells + expanded `result_high.cells`): (a) signed `IMAD.WIDE` high-word `-> LDG.E [R.64] >= 5` real stall cycles (`S01+S03=4` faults, `S01+S04=5` clean; never lowered to `2`), (b) `LOP3.LUT -> VIADD @ d0 >= 5` (`S04` produces `32 885 047` bad bits), and (c) `IMAD.SHL.U32 -> LOP3.LUT @ d1 >= 5/3/0`. Zero changes to `tables/dep_latency_sm120.json` or the default path.

## Unreleased — 2026-12-04 (SM120 three-column silicon-law batch `b113` promotion: `tables/dep_latency_sm120.json` 562 -> 573 cells)

- **Promote 14 three-column-verified `b113` SM120 silicon-law keys (12 distinct cells) into `tables/dep_latency_sm120.json`** (`tables/dep_latency_sm120.json`, `tools/stallfloor/gen_dep_latency.py`, `src/dep_stall.rs`, `tests/dep_latency_sm120_law.rs`, `docs/KNOWN_ISSUES.md` A80):
  adds 11 new silicon-locked cells and updates 1 existing cell (`562 -> 573` cells, byte-for-byte reproducible via `gen_dep_latency.py`), each verified identically across Server Edition, uncapped Workstation Edition, and 400-W-capped Workstation Edition with 100% stale controls: `UMOV -> QMMA u6 = 1` (bare and yield, 12 series incl. `mmax1@15`), `SHF -> SYNCS r1 = 1` (bare and yield), `LEA -> STG a0 = 1` (`LEA.HI.X -> STG.E.128`, 0 traps), `SEL -> SEL r2 = 5`, `SHF -> FFMA r1 = 5`, `FADD -> FFMA r1 = 4`, `FFMA -> FMUL r2 = 4`, `IMAD -> FFMA r1 = 4` (replacing the stale `v6` census-7 silicon note), `UMOV -> IADD u2 = 1`, `USHF -> IMAD u2 = 6`, `UIMAD -> ULEA u1 = 4`, and `ULEA -> LDS u1 = 8` (1 cycle below ptxas 9). Preserves byte-for-byte identity of all six committed SM120 attention cubins (`v41s1`, `v42`, `v43`, `v43b`, `v41s1b`, `v43c`), `memstall`, and the default path without `CUBIT_SCHED2_LAT`.

## Unreleased — 2026-12-04 (ISA closure: `BUG-037` `HMMA.1688.F32` `A%2`, `UIMNMX`, `WARPSYNC.COLLECTIVE` s56 + `group_aliases` (`sm120` T1 `7 -> 0`), `DFMA`, `T8` `HFMA2`, `UMEMSETS.64`, `UTMAPF`, `LDCU.256`)

- **`BUG-037` `HMMA.1688.F32` A-register alignment (`src/encoder.rs`, `tests/bug037_mma_align.rs`, `tests/corpus_pins.rs`):**
  corrects `HMMA.1688.F32` (2-register A fragment, single-register B fragment) from `A % 4` to `A % 2` while keeping `D % 4`, `C % 4`, odd-A rejection, and `A % 4` on `HMMA.16816.F32` / `IMMA.16832` / `QMMA.16832.F32` (confirmed by `ptxas 13.3.73` emitting `HMMA.1688.F32 R4, R2, R0, R4`). Brings GB10 `sm_121a` strict re-encode parity to **91 927 / 91 927 (100.000 %)**.
- **`UIMNMX` `0x285` / `0x885` lattice and `sm121a` `token_idx` 6/7 fix (`src/printer.rs`, `src/decoder.rs`, `tables/sm120.json.gz`, `tables/sm121a.json.gz`, `tests/sm120_uimnmx.rs`):**
  adds the plain signed 32-bit group on `0x285` and the full 4-type immediate key `UIMNMX_UP_UP_UR_UR_II_UP_UP` (`0x885`: `U32`, plain, `U64`, `S64`) to SM120 and SM121a (SM103a / SM100a stay fail-closed), fixes the swapped predicate fields on `sm121a` `0x885` (`token 6` at `[89:87]/inv@90`, `token 7` at `[79:77]/inv@80`), prints 32-bit signed negative immediates matching `nvdisasm`, and closes the final cuBLASLt SM120 decode hole (**92 543 / 92 543** decode and strict re-encode).
- **`WARPSYNC.COLLECTIVE` s56 and `_meta.group_aliases` — SM120 T1 `7 -> 0` (`src/table.rs`, `src/printer.rs`, `src/encoder.rs`, `src/decoder.rs`, `tools/sync_table.py`, `tables/sm120.json.gz`, `tests/sm120_warpsync_collective.rs`):**
  adds schema-validated `_meta.group_aliases` (`encode_only` aliases for retired `(key, mod_group)` rows on mixed keys), retires the 6 redundant mixed-key harvest rows and legacy `WARPSYNC.COLLECTIVE_{R,P_R}_II`, measures all four `WARPSYNC.COLLECTIVE` `0x348` / `0x948` forms (`R_II`, `P_R_II`, `II`, `P_II`) with the exact 56-bit signed PC-relative target (`pc + 0x10 + (sext56([81:34]<<8 | [23:16]) << 2)`), and closes SM120 `rows_without_src` from **7 to 0**.
- **SM120 `DFMA` 20-row lattice (`tables/sm120.json.gz`, `tests/sm120_dfma_masks.rs`):**
  measures all 5 `DFMA` opcodes (`0x22b`, `0x42b`, `0x82b`, `0xc2b`, `0xe2b`) across all 4 rounding modes (plain, `RM`, `RP`, `RZ`) with full guard `[15:12]`, 8-bit register masks, and per-operand `abs`/`neg` fields, eliminating all 142 cuBLASLt SM120 DFMA mask misses.
- **T8 closed: `HFMA2_R_R_R_FI_FI` (36/36) and 12 `HFMA2.*RELU_R_R_R_FI_FI_P` keys on SM103a / SM100a (`tables/sm103a.json.gz`, `tables/sm100a.json.gz`, `tests/sm103a_sm100a_hfma2_t8.rs`, `docs/KNOWN_ISSUES.md` T8):**
  clears baked `0xff` at `[71:64]`, adds `Rb.reuse@123` (and `Ra.reuse@122` on all 12 RELU `_P` keys), narrows `variable_mask` to the measured field union, and forbids illegal bit 124.
- **`UMEMSETS.64` (`0x3cb`), `UTMAPF` (`0x5b8`), and SM120 / SM121a `LDCU.256` (`0xdac`) (`src/printer.rs`, `src/decoder.rs`, `tables/*.json.gz`, `tests/sm120_umemsets_utmapf_ldcu256.rs`, `tests/hidden_b300_umemsets64_production.rs`, `docs/KNOWN_ISSUES.md` T9):**
  adds `UMEMSETS.64` with full 24-bit signed offset `[63:40]` (`sub_imm1_s24`) and `URZ`-enforced `[39:32]` across all four architectures, completes `UTMAPF.L2.{1D..5D}[.GATHER4]` with and without `desc[URc]` (fixing `1D` / `GATHER4` print rank), and adds SM120 / SM121a-only `LDCU.256` (`URd1@[79:72]`, `URd2@[23:16]`, `c[bank][URa+s17]`, split `imm8`). **Silicon caveat (`T9`):** although `LDCU.256` (`0xdac`) decodes cleanly in `nvdisasm 13.1.80 -b SM120`, it empirically traps `CUDA_ERROR_ILLEGAL_INSTRUCTION (715)` / `Xid 13` on `GB202GL` SM120 silicon — use `LDCU.128` (`0x77ac`) for live SM120 execution. Vendored from blackwell-isa `224a67ae02b7`.

## Unreleased — 2026-12-04 (B300 `sm_103a` silicon stall-floor dependency table: `tables/dep_latency_sm103a.json` + `CUBIT_SCHED2_LAT=sm103a`)

- **Add bundled B300 `sm_103a` silicon dependency-latency table (`CUBIT_SCHED2_LAT=sm103a`, `CUBIT_DEP_TABLE=sm103a`)** (`tables/dep_latency_sm103a.json`, `src/dep_stall.rs`, `tests/dep_latency_sm103a.rs`, `docs/KNOWN_ISSUES.md` A79):
  integrates all 32 silicon-measured `sm_103a` K4-L (22/22) + K4-L2 (10/10) stall-floor cells (`620` pair cells, `IMAD.WIDE` `result_high.floor = 5`, optional `defaults.uguard = 10` for `@UP` guards vs `guard = 13` no-Y for `@P` guards, explicit `d0`/`d1`/`d2` and `L5-2` + `L7` yield-hazard provenance) behind opt-in `CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=sm103a` and `CUBIT_DEP_TABLE=sm103a`. Architecture-locked to SM103 (`sm103a` refused on SM120 and vice versa), verified against `cubit::stallfix` v3 rules, with zero default-path changes.

## Unreleased — 2026-12-04 (Opt-in decode-kernel scheduler passes: `CUBIT_SB_NEAR=all` and `CUBIT_DEP_UNIFORM_FORMS=1`)

- **Extend `CUBIT_SB_NEAR` with opt-in `CUBIT_SB_NEAR=all` for non-`LDGSTS` loops** (`src/scheduling_pass.rs`, `src/sb_near.rs`, `src/main.rs`, `tests/sb_near.rs`, `docs/KNOWN_ISSUES.md` A78):
  adds `SbNearMode::{CopyLoops, AllLoops}` (`sb_near_mode`, `sb_near_request`, refusing invalid values). `CUBIT_SB_NEAR=1` (`CopyLoops`) remains byte for byte unchanged; `CUBIT_SB_NEAR=all` (`AllLoops`) extends field-level empty-scoreboard separation to the union of natural loops and back-edge loops containing any live `LDGSTS`, `LDS`, `LDSM`, `LDG`, or `SHFL`, leaving straight-line code outside loops untouched.
- **Add opt-in `CUBIT_DEP_UNIFORM_FORMS=1` for A54 finer uniform consumer-form split** (`src/dep_stall.rs`, `tests/uniform_form_split.rs`, `docs/KNOWN_ISSUES.md` A78):
  under `CUBIT_DEP_UNIFORM_FORMS=1` on `sm_120`, prices `UMOV URx, ... -> USHF.R.U32 URx, URx, ...` (in-place) and `UMOV URx, ... -> ULOP3.LUT URx, URx, op2, URy, lut, !UPT` (3-source in-place, `URy != URZ`) at ptxas's census minimum `2` (silicon floor `1 | 1`), while keeping `USHF.L.U32`, 2-source `ULOP3.LUT` (`URZ`), and non-in-place forms at `defaults.uniform = 13`. Without the switches nothing changes byte for byte.

## Unreleased — 2026-12-04 (SM120 three-column silicon-law cell promotion: `tables/dep_latency_sm120.json` 551 -> 562 cells)

- **Promote 13 three-column-verified SM120 cells into `tables/dep_latency_sm120.json`** (`tables/dep_latency_sm120.json`, `tools/stallfloor/gen_dep_latency.py`, `src/dep_stall.rs`, `tests/dep_latency_sm120_law.rs`, `docs/KNOWN_ISSUES.md` A77):
  adds 11 new cells and updates 2 existing census cells (`551 -> 562` cells, reproducibly generated by `gen_dep_latency.py`), each backed by three-column silicon sweeps (Server Edition, uncapped Workstation Edition, 400-W-capped Workstation Edition, 100% stale controls) and kept at or above ptxas's served-kernel minimum: `F2FP.PACK -> IMAD r1 = 5`, `F2FP.PACK -> SEL r1 = 5`, `IADD3 -> I2FP r1 = 4`, `IADD3 -> SHF r1 = 4`, `IADD -> LEA r1 = 5`, `PRMT -> SEL r1 = 5`, `SEL -> MOV r1 = 5`, `SEL -> PRMT r3 = 5`, `LEA -> LEA p = 4`, `VOTEU -> UMOV g = 5` (was `6`), `R2UR -> ARRIVES u0 = 12`, plus `IMAD -> LDC a1 = 4` and `LEA -> SYNCS a0 = 4` (was `6`, both without a `silicon` lock so `CUBIT_CELL_ROWS` may still apply their measured floor `3`). `SHF -> SEL r1 = 5` stays behind `CUBIT_CELL_ROWS` to preserve byte-for-byte identity of the five committed SM120 attention cubins (`v41s1`/`v42`/`v43`/`v43b`/`v41s1b`) built under `CUBIT_SCHED2_LAT=sm120`; form-scoped or high-word-unmeasured pairs (`SHF -> BRX r0`, `MOV/LOP3 -> QMMA`, `MOV/IADD/SHF/IMAD.WIDE -> IADD`) also remain behind `CUBIT_CELL_ROWS`. Default path without `CUBIT_SCHED2_LAT` is byte for byte unchanged.

## Unreleased — 2026-12-03 (SM120 dependency soundness fix: `LDGSTS` trailing predicate latency = 13 guard stage)

- **Raise `LDGSTS` trailing predicate operand (`role == "p"`) from 6 to 13 cycles** (`tables/dep_latency_sm120.json`, `tools/stallfloor/gen_dep_latency.py`, `src/dep_stall.rs`, `tests/ldgsts_pred_latency.rs`, `docs/KNOWN_ISSUES.md` A76):
  three-column silicon measurement across Server Edition, Workstation Edition uncapped, and Workstation Edition at 400 W cap proved a razor-sharp `12 -> 13` cliff for both `LOP3.LUT P2 -> LDGSTS ..., P2` (100.00% not-good below 13) and `ISETP P2 -> LDGSTS ..., P2` (>= 99.22% not-good below 13). Previously `tables/dep_latency_sm120.json` carried no `(producer, LDGSTS, p)` cells and `dep_stall` priced `role == "p"` with `defaults.pred_operand` (6), 7 cycles below silicon law. Both cells now stand at `L = 13` with silicon notes, `PRMT -> LOP3 r1 = 4` carries its three-column floor note, and `DepLatTable::latency_at` / `class_number` default any uncelled `(producer, LDGSTS, p)` to `defaults.guard` (13). Non-`LDGSTS` predicate operands and the default path without `CUBIT_SCHED2_LAT` stay byte for byte unchanged.

## Unreleased — 2026-12-03 (`CUBIT_YIELD_HOLD=<n>n:nodiv`: skip non-tensor loops whose exclusive body holds `BRA.DIV`)

- **Divergent-loop filter for `CUBIT_YIELD_HOLD`** (`src/scheduling_pass.rs`, `src/main.rs`, `tests/yield_hold.rs`, `docs/KNOWN_ISSUES.md` A75):
  adds opt-in values `CUBIT_YIELD_HOLD=1n:nodiv` and `2n:nodiv` (`scheduling_pass::nest_words_nodiv`, `apply_yield_hold_opts`). Any non-tensor natural loop whose exclusive body (words not in a strictly smaller nested non-tensor loop) holds `BRA.DIV` keeps its yield flags (including its out-of-line blocks and child loops), while enclosing and sibling non-tensor loops without `BRA.DIV` in their exclusive body still clear qualifying flags at stall `1..=n`. Composes with `CUBIT_YIELD_HOLD_FRAME=1`; `1`, `2`, `1n`, `2n` and the default path are byte for byte unchanged.

## Unreleased — 2026-12-03 (`dep_edition::FAST_CLOCK_MIN_MHZ`: lower Workstation fast-clock threshold to `2700.0` MHz)

- **Workstation fast-clock classification (`src/dep_edition.rs`, `src/cell_rows.rs`, `tests/dep_edition_silicon.rs`):**
  lowers `FAST_CLOCK_MIN_MHZ` from `2800.0` to `2700.0` MHz (`ClockState::Fast` text updated to `2.7 GHz`) so uncapped Workstation tensor-probe digests running above `2.7 GHz` (e.g. `2 737 MHz` mean, well above the capped `2.44 GHz` and Server `2.36 GHz` states) classify as `ClockState::Fast` for both `dep_edition` and `CUBIT_CELL_ROWS` `law` validation.

## Unreleased — 2026-12-03 (`CUBIT_SB_NEAR=1` clause (i): narrow the copy-word read-barrier clause to `BRA` | `P2R` within `1..=8` issue cycles)

- **Clause (i) of `CUBIT_SB_NEAR=1` now matches the measured key exactly** (`src/sb_near.rs`, `src/scheduling_pass.rs`, `docs/KNOWN_ISSUES.md` A70): a copy word's (`LDGSTS`) read barrier leaves its scoreboard under a near waiting word only when that word is `BRA` or `P2R` and stands `1..=8` issue cycles (`sb_near::EVENT_CYCLES`) behind the copy word. Every other event word — including warp-ordering words (`SYNCS`, `BAR`, `WARPSYNC`, `BSYNC`, `MEMBAR`, ...) — keeps the recipe's wait, and a `BRA` | `P2R` at `0` or `> 8` cycles leaves the read barrier untouched. Both `fc2_kernel_ws<4,2,1,0>` and `fc1_kernel_wg<4,1,1,0,0>` builds under `CUBIT_SB_NEAR=1` remain byte for byte unchanged; without the switch nothing moves (`tests/sb_near.rs`).

## Unreleased — 2026-12-03 (`CUBIT_FLAG_RULE=<1 | kinds | none>`, opt-in with `CUBIT_SCHED2_LAT`: one end pass that writes the yield flag bit alone from the written stall counts, with the stripped plain kinds as a datum of the switch)

- **One end pass behind every stall-moving pass and `settle_reuse`, in front of the encoder** (`src/flag_rule.rs`, `docs/KNOWN_ISSUES.md` A74). Without the variable nothing runs and every product stays byte for byte. Under the variable, on every non-frozen word the pass writes only `yield_flag` (and drops `.reuse` marks on words it leaves flagless; stalls, wait masks and barriers stay untouched):
  - **clause (1):** any word at stall `0` or `12..=15` is flagless;
  - **clause (2):** a plain word (no load, store, synchronisation or branch word, and no read or write barrier armed) whose kind is enabled by the switch datum at stall `3` or more is flagless, and a `NOP` (when `nop` is enabled) directly behind a flagless word at stall `15` is flagless;
  - **clause (3):** a plain word of an enabled kind at stall `2` is flagless once `10` cycles of stall counts have elapsed in its text block since the last flagless word ended its stall (counter reset to `0` at every label, behind every branch word, and behind every flagless word; `@!PT` words add nothing);
  - **otherwise:** the word carries the yield flag.
- **The stripped plain kinds are a datum of the switch.** `CUBIT_FLAG_RULE=1` enables all three plain kinds (`alu,mma,nop` — the vendor's full rule, returning the vendor's flag on 17 704 of 17 704 words across five sm_120 listings); a comma-separated subset of `alu`, `mma` (alias `qmma`), `nop` strips only those kinds and keeps excluded plain kinds flagged at stalls `1..=11`; `none` strips no plain kind beyond clause (1). Refused by name without `CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=<table>`, beside `CUBIT_YIELD_HOLD` or `CUBIT_TENSOR_YIELD`, and on unknown, empty-item or duplicate kinds (`tests/flag_rule.rs`).

## Unreleased — 2026-12-03 (`CUBIT_CELL_ROWS=<file>`, opt-in with `CUBIT_SCHED2_LAT`: rows that price requirements of the dependency-latency table for one assembly — a `law` row on probe digests the assembly reads, a `trial` row by name; the table file does not change)

- **A row of the file is a cell for the build that reads it.** `producer`, `consumer`, `role`, `L` as in
  `tables/dep_latency_sm120.json`: the row prices a requirement in the role it names, a role `<r>h` without a cell
  of its own by the row of `<r>`, and the role the scan cannot resolve (`*`) by the largest number the pair then
  holds — what a table with that cell does (`tests/cell_rows.rs` holds the two builds byte for byte). The table
  file is not touched; without the variable no line of the path runs and every product is what it was.
- **A row acts on the forms it names.** `consumer_forms` and `producer_forms` list the words a row was read at,
  each as the opcode with its modifiers and the kinds of its sources (`IADD.64 R,R`, `IADD.64 R,imm`, `MOV RZ`).
  A requirement whose consumer is of another form keeps today's number. One whose producer alone is of another
  form keeps it too, unless `CUBIT_CELL_ROWS_HIS=<file>` — the read-only dump `CUBIT_DEP_CELLS` of the vendor's
  own text of the kernel — shows the same requirement at the same two words at the row's `L` or nearer.
- **A row only lowers, and never below what is measured.** Refused by name, the assembly fails: a row at or above
  today's number, a row on a cell that carries a silicon note, a row below the number of a producer form, a row
  below its own `floor` (a law the table does not hold), a key twice, an unknown kind, role or field. A `law` row
  names its probe digests (`evidence`: file, sha256, request) and the assembly reads them — the request with the
  row's own key, complete, a binding floor at or below `L`, a wrong rung below the floor in every condition, a
  stale control where the digest holds one, and three runs: the Server Edition card, the Workstation Edition card
  at a fast clock and under its power cap. A `trial` row carries none; the assembly names the trial rows and says
  that the build is no law.
- **The assembly prints what the file did.** One line a row (today's number and the row's, the requirements it
  prices by the consumer's form), one line a requirement whose need a row changed and that stands nearer than its
  old need — the two words, the class, the need before and behind, every word between them whose stall moved with
  its stall before | behind, and whether the row stands there on its forms or on the vendor's distance — and the
  totals. "Before" is measured: the table path runs once more on a copy of the same words with the table without
  the rows. `src/cell_rows.rs`; `docs/KNOWN_ISSUES.md` A73.

## Unreleased — 2026-12-03 (engine unit E2/L1a: FP32x2 source shapes of `FADD2` / `FMUL2` / `FFMA2`)

- On SM100a and SM103a (gated on `is_sm103a_encoding_family`; SM120 and SM121a tables and print/encode
  behavior are unchanged), `FADD2`, `FMUL2`, and `FFMA2` share one measured source-shape bit mapping and
  one printer/encoder guard (`src/table.rs`, `src/encoder.rs`, `src/printer.rs`). Measured register and
  uniform-register families use real table fields from blackwell-isa `eae82ec0` (`FADD2_R_R_R`,
  `FFMA2_R_R_R_R`, `FMUL2_R_R_R` `` and `RZ`, `FADD2_R_R_UR`, `FMUL2_R_R_UR`, `FFMA2_R_R_R_UR`),
  supporting independent per-operand `.reuse` (including 532 FlashMLA `FMUL2` words / 2,510 occurrences)
  and refusing unowned `[75:74]` on three-token rows.
- Added `tests/engine_l1_fp32x2_shapes.rs`, `tests/engine_l1_reuse_controls.rs`, and 11 `hidden_b300_*`
  FP32x2 regression tests with complete-word nvdisasm fixtures; updated census pins (`docs/KNOWN_ISSUES.md`
  A72; CPU/SASS encoding evidence only, no GPU execution or timing claim).

## Unreleased — 2026-12-03 (warp-specialized SM120 scheduling, direct `LDGSTS` write barriers, drainless `CUBIT_SYNC_CLASSES` MMA, predicate-invariant path sensitivity, and `CUBIT_TENSOR_YIELD=hmma`)

- **Direct `LDGSTS` write barriers and CFG-aware barrier parking** (`src/sync_class.rs`, `src/scheduling_pass.rs`, `src/store_paths.rs`, `src/sb_flow.rs`, `tests/ldgsts_wb.rs`):
  in kernels without copy-group commits (`LDGDEPBAR` / `ARRIVES.LDGSTSBAR`), consecutive direct `LDGSTS` copies batch onto one counting write barrier waited by the first reachable SMEM reader (`LDS`/`LDSM`/`LD`/`ATOMS`/`ATOM`) or CTA/warp sync barrier (`BAR`/`BARRIER`/`SYNCS`/`MEMBAR`/`WARPSYNC`/`FENCE`) without prematurely draining on `STS`. Batching stops at CFG branch targets, live segments cover the full `first..=last` span without interior holes, CFG parking for `!can_wait` waiters requires every live predecessor path to park (otherwise warning and keeping the producer latch fallback), `store_paths` treats `LDGSTS`'s write barrier as releasing its address registers, and `CUBIT_VERIFY_FLOW` verifies direct `LDGSTS` write barriers reaching a CTA barrier (`BAR`/`BARRIER`) without a wait on an executing instruction are waited by the same warp before exit, barrier recycle, or loop-back (allowing warp-private double-buffered `LDGSTS` pipelined across an unrelated `BAR.SYNC`).
- **Drainless SM120 MMA by default under `CUBIT_SYNC_CLASSES=1`** (`src/dep_stall.rs`, `src/main.rs`, `src/scheduling_pass.rs`, `tests/hmma_no_uiadd3_drain.rs`):
  under `CUBIT_SYNC_CLASSES=1` on SM120 (`table.target_sm() == 120`, opt-out via `CUBIT_MMA_PTXAS=0`), warp MMAs (`HMMA`/`QMMA`/`IMMA`/`DMMA`) use issue-distance synchronization (`DepLatTable::mma_and_barriers_sm120` fallback when `CUBIT_SCHED2_LAT` is unset) instead of inserting legacy `@!UPT UIADD3` writeback drains. Non-SM120 targets (`sm_100a`/`sm_103a`/`sm_121a`) keep legacy drains and back-edge stall `11` via the shared `scheduling_pass::mma_ptxas_enabled` guard; default behavior without `CUBIT_SYNC_CLASSES=1` is byte-for-byte unchanged.
- **Predicate-invariant path sensitivity for warp-specialized roles** (`src/store_paths.rs`, `src/scheduling_pass.rs`, `src/sb_flow.rs`, `tests/ws_pred_hazards.rs`):
  widens `Facts` to `P0..P6` and `UP0..UP6` (including `BRA.U UPn` and never-taken `BRA.U !UPT`), uses 3-tier `Correlate::{All, PredOnly, None}` budget fallback so `UP0..UP6` state growth degrades to vector `P0..P6` correlation before uncorrelated walks, computes forward must-hold entry facts (`entry_facts_for`), adds memoized `Flow::are_predicate_disjoint` (restricting warp-wide `UR` disjointness checks to uniform predicates `UP0..UP6` only), fails closed in `pred_dests` by killing all `Pred`/`UPred` operands (`num < 7`) when `pred_xfer(Strict)` is unknown, and correlates `report_hazards_on_paths` / `report_war_on_paths` with budget fallback.
- **`CUBIT_TENSOR_YIELD=hmma`** (`src/tensor_yield.rs`, `src/main.rs`, `tests/tensor_yield.rs`):
  opt-in mode (with `CUBIT_SYNC_CLASSES=1`) setting `Y=1` on interior non-barrier-setting warp tensor words at stall `1..=11`, clearing `Y=0` (and stripping `.reuse` per SM120 OPEX) on pre-transition / stall-`12..=15` non-setter tensor words, and clearing `Y=0` on non-tensor fixed-latency ALU words (excluding barrier setters and `.reuse` words).

## Unreleased — 2026-12-03 (engine unit E1/X3a: F2FP E2M1 selectors beside `.reuse` and `F16.E2M1.UNPACK_B`)

- `op_f2fp_ra_sel` accepts one E2M1 source byte selector (`B0..B3`) and one `.reuse` flag in either order;
  an omitted selector remains `B0`, and repeated or unknown suffixes are refused (`src/encoder.rs`). SM103a
  and SM100a gain the measured `F16.E2M1.UNPACK_B` row from blackwell-isa `007545b5`; its F16-before-E2M1
  print order follows the row type and the `F2FP_R_R` key (`src/printer.rs`).
- `tests/hidden_b300_f2fp_bf16_e2m1_reuse_selector.rs` (188 production words, 4,534 controlled positives per
  target), `tests/hidden_b300_f2fp_f16_e2m1_unpackb.rs` (264 production, 2,524 positives per target), and
  `tests/f2fp_e2m1_selector_sm120.rs` (sm_120 production shapes, `.reuse` ordering, and suffix refusals).
  CPU/SASS evidence only; no GPU or silicon claim (`docs/KNOWN_ISSUES.md` A71).

## Unreleased — 2026-11-20 (`CUBIT_SB_NEAR=1`, opt-in with `CUBIT_WAIT_POLICY=1`: in a loop that holds a copy word, a near result and the read barrier of a copy word stand alone on their scoreboards)

- **The result of a constant load or of a register read whose scoreboard a near word waits for another use takes
  a scoreboard that is empty over its flight** (`sb_near::moves`, KNOWN_ISSUES A70). A scoreboard counts: a word
  that waits it stands until everything armed on it has come back. Where the waits stand is written behind the
  colouring — the wait rule, the early release of a far read barrier, the batches of constant loads —, and there
  a word comes to wait a scoreboard a few words behind a setter whose use it neither reads nor rewrites: the
  rewriter of a load's address register behind a register read, the reader of one constant load of a batch
  behind the other. Under the switch, at the end of the allocation and on the fields of the schedule as every
  clause in front left them, the result of `LDC`, `LDCU`, `S2R`, `S2UR`, `CS2R` or `CS2UR` in the innermost loop
  round a copy word (`LDGSTS`) is named when the first word that waits its scoreboard on a path behind it stands
  at most eight words behind it, needs nothing of it and needs no younger use on that scoreboard. A named result
  takes the lowest scoreboard that is empty over its flight by the fields — nothing pending there on any path,
  nothing armed there inside the flight, no word of the flight that waits it but the words that need the result;
  never below the copy group's —, in text order, each on the fields the moves in front of it left.
- **A load of a batch leaves it as a use of its own.** The other loads keep the scoreboard and the batch's
  waiters; the load that leaves is waited by the first words behind it that read or rewrite what it writes — its
  flight goes through the other loads of the batch, which read nothing of it and get no wait.
- **The read barrier of a copy word stands alone where the word of an ordered event waits behind it for another
  use.** The early release of a far read barrier lands on the first word that can wait — a branch, a `P2R` — and
  that word may stand one word behind a copy word whose own read barrier is armed on the same scoreboard. Such a
  read barrier is named as a result is — the first word that waits its scoreboard at most eight words behind the
  copy word is the word of an ordered event (`wait_drained::ordered_event`), is no waiter of the use and needs no
  younger use there — and takes the lowest scoreboard that is empty over its flight by the fields. **The
  registers of a moved copy word count the uniform register of its descriptor**: the first word on a path that
  rewrites it waits the new number as the first rewriter of an operand register does.
- **The wait of the new number goes on the first word that needs the use on every path, and no wait bit comes
  off.** One scoreboard number changes on the setter and no barrier comes or goes; every word keeps every bit it
  has.
- **What it does not do.** Nothing outside the loops that hold a copy word, nothing for a result of another
  kind, nothing for the read barrier of another word and nothing for a copy word's where the near wait is no
  word of an ordered event. Where no scoreboard is empty by the fields the use stays; so does a use the author
  numbered, one with a setter under a guard and one with a word that needs the use and cannot carry a wait.
  Nothing in a trial of the allocator and nothing without the flow graph of `CUBIT_SYNC_CLASSES`. The switch needs
  neither `CUBIT_LOAD_TOP` nor `CUBIT_SB_APART`.
- **What it leaves.** The word that waited the old scoreboard for another use issues with the use that moved
  still in flight, as every word of the flight that needs nothing of it does (`CUBIT_DUMP_USES`: one `NEAR` line a
  named use). Behind a copy word that word is the word of an ordered event: it keeps its bit, is no longer a wait
  on the copy word's operand read, and the latency legaliser no longer asks the arming distance between the two
  — the copy word's stall may fall. Such a pair is the vendor's practice at these words and was measured at one
  warp an SM on one card model, no further. A build under the switch is a candidate only after its own text has
  been read on both card models.
- **What it writes (static).** In cubit's own frame of `fc2_kernel_ws<4,2,1,0>` under the recipe
  `CUBIT_WAIT_POLICY=1 CUBIT_LOAD_COVER=1 CUBIT_WAIT_DRAINED=paths CUBIT_SB_KIND=wide CUBIT_LOAD_TOP=1
  CUBIT_SB_APART=1` the switch names four uses, all in the loop round its copy words, and changes the control
  field of eight words: the result of an `S2UR` goes from scoreboard 0 to 3 and its reader, six words on, gets
  bit 3 — the rewriter of a global load's address register three words behind the `S2UR` keeps its wait of 0
  —; the second `LDCU.64` of a batch of two goes from scoreboard 2 to 3 and its reader gets bit 3 — the reader
  of the first load, seven words behind the second, keeps its wait of 2 —; the read barrier of one copy word
  goes from 0 to 3 and the constant load that rewrites its descriptor's uniform register gets bit 3 — the
  branch one word behind the copy word keeps its wait of 0 —; the read barrier of a second copy word goes from 0
  to 4, the result of that `LDCU.64` being in flight on 3 there, and the first rewriter of its base gets bit 4
  beside the bit 0 it has — the `P2R` one word behind it keeps its wait of 0. The stall of both copy words falls
  from 2 to 1: the arming distance to the next word, which the legaliser asked while that word waited the copy
  word's scoreboard, is no longer asked. `CUBIT_VERIFY` names 8 `UNPROTECTED RAW` lines and 144 `RECYCLE-STALE`
  lines with and without the variable (no proof of legality either way). Without the variable every schedule is
  byte for byte what it was.
- Inside: the rule is `src/sb_near.rs` (`REACH`, `moves`); the pass stands at the end of
  `reallocate_barriers_in`, behind the mirror clause of `CUBIT_LOAD_TOP`. Tests: `tests/sb_near.rs` (9: six of
  the near result, three of the read barrier of a copy word), `sb_near::tests` (9).

## Unreleased — 2026-11-20 (`CUBIT_SB_APART=1`, opt-in with `CUBIT_WAIT_POLICY=1`: a write-barrier use shares no scoreboard with a read barrier that is pending over its flight)

- **A use that shares moves to a scoreboard on which nothing is in flight over its flight** (`sb_apart::moves`,
  KNOWN_ISSUES A69). A scoreboard counts: a word that waits it stands until everything armed on it has come back —
  the result it reads and every operand read another word still has pending there. Under `CUBIT_SB_KIND=wide` a
  read barrier joins the low scoreboards and keeps none of them busy; a short producer behind it (`S2R`, `POPC`, a
  constant load) takes the same scoreboard, and its reader waits behind the operand reads. Under the switch,
  behind the colouring, a write-barrier use that has a read-barrier use on its own scoreboard whose flight meets
  its own moves to the lowest scoreboard that is free over its flight — no read barrier, no other result, no use
  the author numbered, no word that already carries a wait on it — and its setters and waiters take the new
  number together. Where no scoreboard is free it stays. `CUBIT_DUMP_USES` prints one `APART` line a use that
  shares, with what bars each scoreboard.
- **The clause of `CUBIT_LOAD_TOP` takes no scoreboard on which a read barrier is pending over the load's flight**
  (`load_top::scoreboards`, its `apart`): a load that waits at the tops of its loops then keeps the allocator's
  scoreboard where the clause had moved it beside such a read barrier.
- **A word of an ordered event keeps the first wait on a read barrier that keeps its number** (`sb_apart::kept`).
  Where a waiter of a use whose scoreboard the switch changes is the word of an ordered event
  (`wait_drained::ordered_event`) and a read-barrier use that keeps its number is pending on the word, the one bit
  the word carried was a wait on that read barrier too: the word keeps its bit on the scoreboard the use left,
  beside the bit of the new one. A wait whose number changes while its setter does not would be a wait taken off
  the word. `CUBIT_DUMP_USES` prints one `KEPT` line a bit.
- **A waiter that is no word of an ordered event keeps its bit where a second use would be armed beside the read
  barrier of a synchronisation word or a copy word** (`sb_apart::beside_an_event`, `sb_apart::armed_beside`).
  Where the read barrier of such a word keeps the number the use left and is pending on the waiter — by the
  allocator's flights, and by a path from its setter with no wait of the number on the way — and the waiter
  itself, or a word a path behind it reaches before a wait of the number, arms the scoreboard, the waiter keeps
  its bit on that scoreboard beside the new one: without it two uses would fly on one scoreboard beside a
  synchronisation word or a copy word, a pair the schedule without the switch does not have. Where every path
  behind the waiter meets a wait of the scoreboard first, the waiter goes with its number: the clause speaks of
  pairs of uses, not of waits. It is judged at the end of the allocation, on the fields as they stand, and only
  adds wait bits. `CUBIT_DUMP_USES` prints one `BESIDE` line a bit.
- **Under `CUBIT_LOAD_TOP=1` a word of an ordered event that was a first wait behind a read barrier waits the
  number the switch gives that read barrier** (`load_top::mirror`, the mirror clause; KNOWN_ISSUES A68). The rule
  of A68 rewrites no read-barrier use, but the colouring answers the new flights of the loads and may give a
  read-barrier use another scoreboard than without the switch — beside a word of an ordered event that keeps its
  mask because the bit it carries is written for another use. Without the switch that word was the first wait
  behind the read barrier; under it the event would overtake the operand read. The allocator therefore asks, on
  a copy and in silence, what the same recipe writes without the switches that renumber (`CUBIT_LOAD_TOP`,
  `CUBIT_SB_APART`), and at the end of the allocation every word of an ordered event that was a first wait on
  the old number of such a read barrier, and that a path still reaches with no wait of the new number in front
  of it, waits the new number too; a wait of the new number in front of the word on every path is no wait taken
  off, and a read barrier that keeps its number gives no bit. Only wait bits are added; `CUBIT_DUMP_USES` prints
  one `MIRROR` line a bit. The sentence "no read-barrier use is touched" of the rule's documents is mended: the
  RULE touches none, the colouring under the switch may renumber one.
- **What the rule does not do**, each with a test: no use loses a setter or a waiter; no word of an ordered event
  loses the first wait on a read barrier that keeps its number; no read barrier moves; no use joins
  another result in flight; none takes the scoreboard of a load that waits at a top, wherever that load flies;
  nothing for a use with a setter under a guard (the policy's fourth clause may write that producer's wait on a
  later reader, behind the colouring), for a use the author numbered, or without `CUBIT_WAIT_POLICY=1`.
- **What it does not promise**: that every wait the build without the variable writes is written under it. Which
  waiter's bit is written is the wait rule's (`CUBIT_WAIT_DRAINED`), read on the new numbers: a wait that was
  written goes only where a wait of that scoreboard stands in front of the word on every path. On the frame of
  KNOWN_ISSUES A69 two readers of a result carry no bit where they carried one (the reader of the second of two
  loads on one scoreboard, behind the wait for the first; a reader of a shared load that stayed on the read
  barriers' scoreboard, behind a word that waits that scoreboard), and four waits of read-barrier uses are not
  written on three words whose own bit went to another scoreboard with the use that moved — none of them the
  word of an ordered event.
- What moves: nothing without the variable — the default path and every recipe that does not name it build byte
  for byte as before. In cubit's own frame of `fc2_kernel_ws<4,2,1,0>` under the recipe with both rules and
  `CUBIT_LOAD_TOP=1`, 89 of the 399 write-barrier uses stand beside a read-barrier use in flight on their own
  scoreboard by the allocator's dump; under the switch 46 move and 45 are left (41 find no scoreboard free), 18
  words of ordered events keep a bit, 103 words carry another control field, the stall fields' sum goes from
  9 301 to 9 299 and the wait bits go from 589 to 617; no word of an ordered event carries fewer wait bits than
  without the switch. What the numbers leave open is in KNOWN_ISSUES A69. The second half of the bits that stay
  and the mirror clause write nothing on that frame: its builds under `CUBIT_LOAD_TOP=1` and under both switches
  are byte for byte what they were without the two clauses. In cubit's own frame of `fc1_kernel_wg<4,1,1,0,0>`
  under its recipe, `CUBIT_LOAD_TOP=1` gives nine read barriers (nine `LDS` words) another scoreboard and the
  mirror clause writes two bits — on a `BRA` and a `BSYNC` that were the first waits behind them —; with
  `CUBIT_SB_APART=1` beside it the second half writes one bit, on an `IADD.64` on which the read barrier of a
  `SYNCS.ARRIVE` is pending and behind which three `LDS` and a copy word arm the scoreboard with no wait between.
- Inside: the rule is `src/sb_apart.rs`; `load_top::scoreboards` takes `apart`; the clauses read the uses
  through one view (`use_views` in `reallocate_barriers_in`); the mirror clause is `load_top::mirror`, fed by a
  second, silent allocation on a copy (`scheduling_pass::unswitched`). Tests: `tests/sb_apart.rs` (15: twelve of
  the rule, one of the second half of the bits that stay, and two of what its sentences are on a text — two
  loads at one top on one number, each waiter with the bit of that number and the top with the kept bit beside
  it; a written wait that goes behind a wait of its scoreboard in front on the only path and is written where
  one path goes round it), `sb_apart::tests` (6); `tests/load_top.rs` (18: three of the mirror clause),
  `load_top::tests` (3).

## Unreleased — 2026-11-20 (`CUBIT_DUMP_STALL=1`, a look: why every stall field has the value it has; every schedule is what it was)

- **One `STALL` line a word** (stderr; `stall_lower::reasons`). A schedule's stall fields are written by the first
  pass, raised by the latency legaliser and by the operand hold, and — under `CUBIT_SCHED2_LOWER=1` — taken back
  where nothing asks for them; none of these passes says afterwards what a field stands on. The dump reads it off
  the schedule as it is written, with the lowering pass's own two dataflows: the smallest stall the word could
  carry with every requirement through it kept (`floor`), and the requirement that sets that floor — `cell` or
  `default` with the table's pair class and the two words, a `resource` spacing, the arming distance (`arm`), a
  landing row (`settle`), an operand hold (`hold`), the scoreboard simulation's distance (`sim`); `+N` says how
  many more requirements set the same floor.
- **The classes** (the head line counts them): `REQ` — the stall stands exactly on a requirement, one cycle less
  breaks it; `FIRST` — the first pass's stall, above every requirement; `LEFT` — above the first pass's stall and
  above every requirement, a raise that nothing asks for any more; `HAND` — a hand-scheduled word; `BELOW` — a
  stall below the first pass's (counted; no pass is meant to leave one); `UNREACHED` — a word no path of the flow
  graph reaches (the word behind an `EXIT` that nothing jumps to): no requirement is read through it and the
  lowering leaves it alone, so it stands on none and its line names none. Until this class such a word was
  counted as `REQ` and its line named no requirement (the last `BRA` of a kernel, behind its `EXIT`); the six
  counts of the head line are the lines' own. It needs `CUBIT_SCHED2=1
  CUBIT_SCHED2_LAT=<table>`; without the table, and for a kernel that is hand-scheduled as a whole, one line says so.
- What it is not: a proof of legality (it names the requirement that is met exactly, by the table as it stands),
  and it does not say which rule of the first pass wrote a `FIRST` stall.
- What moves: nothing. Without the variable no line is printed; with it the cubin is byte for byte the one built
  without it. `stall_lower::run` builds its dataflows through `Lowering::new` — the same statements, taken out so
  that the dump reads what the pass reads.
- Inside: `dep_stall::edge_of` (one requirement by name, as `usage` names an edge). Tests:
  `tests/stall_reason.rs` (6: five fail without the dump, one control),
  `stall_lower::tests::the_reasons_name_what_holds_a_stall_and_a_raise_nothing_asks_for`.

## Unreleased — 2026-11-18 (`CUBIT_LOAD_TOP=1`, opt-in with `CUBIT_WAIT_POLICY=1`: the wait for a global load stands at the top of the loop that holds it, not at the reader)

- **The walk for the first consumers ends at the tops** (`load_top::covers`, KNOWN_ISSUES A68). The allocator
  writes the wait for a load on the first word that reads or rewrites the pending register on every path behind
  it. Where the next pass of a loop reads the load, that word stands a few words behind the loop's top, and every
  word that waits the load's scoreboard for something else on the way round holds for the load too. Under the
  switch, for a use whose setters are `LDG` words in a natural loop, the walk ends at the `BRA` that ends the
  header's block of every natural loop that holds the load: the use's waiters are the tops a path reaches and the
  first consumers a path reaches without a top. A reader — or a rewriter of the register — loses its wait only
  where every path from the load to it passes a top; a top is taken only if it takes a reader.
- **Behind the colouring the use takes the scoreboard on which no word waits for another use while its loads are
  in flight** (`load_top::scoreboards`), and on which none of its own readers that keep their wait stands behind
  the result of another use: none inside the loops that hold the loads, then the fewest outside, then the lowest
  number. If no scoreboard is clean it keeps the allocator's. `CUBIT_DUMP_USES` prints one `TOP` line a use.
- **What the rule does not do**, each with a test: no wait comes off a word of an ordered event; no read-barrier
  use is touched (the wait that releases the read barrier of a word whose source the waiting word rewrites stays
  on that word, and the load's own read barrier is waited where it was: a top is a cover of the write barrier
  alone); a reader that a path reaches without a top keeps its wait; no top in a header block that holds a
  word with a write barrier; a flight that crosses a register-indirect branch is not covered (the flow graph reads
  no jump table, A67); nothing for a hand-scheduled load, in a text without a loop, or without
  `CUBIT_WAIT_POLICY=1`.
- **Two loads in flight on one write barrier — named; measured for five shapes of one form, no further.** Loads
  that wait at one top may take one scoreboard; the younger is then issued while the older is in flight. That is
  the vendor's practice at such words; it is measured on two card models for two loads of the one form
  `LDG.E.CONSTANT` of one thread on one write barrier, in five shapes; pairs of other forms, of more than two
  loads or further apart than 24 cycles are not measured (two global loads of different forms: on one card model
  only), and this allocator's batching rule ("a write barrier is last-only") says the opposite for global loads
  of different address streams. The rule shares a barrier between the loads it covers only under its switch; the
  rule that takes waits off (`wait_drained::may_fly_together`) learns nothing from it; `CUBIT_VERIFY` names the
  readers of the older load of such a pair (`RECYCLE-STALE`).
  A build under the switch is a candidate only after its own text has been read on both card models.
- What moves: nothing without the variable — the default path and every recipe that does not name it build byte
  for byte as before. In cubit's own frame of `fc2_kernel_ws<4,2,1,0>` under the recipe with both rules ten
  global loads of the producer warp's two loops wait at three branches, and 45 words carry another control field
  (14 wait bits fewer).
- Inside: `cfg_flow::Cfg::first_consumers` takes the words at which a path ends (`stops`; empty for every other
  caller); `scheduling_pass::natural_loops` is the loops `nest_words` built, taken out; the rule is
  `src/load_top.rs`. Tests: `tests/load_top.rs` (15), `cfg_flow::tests::first_consumers_end_at_a_stop_word`.

## Unreleased — 2026-11-18 (`CUBIT_WAIT_DRAINED`: the legality of taking a wait off beyond the uses — the jump tables, the wait `CUBIT_LOAD_COVER` shares, a guard on the fields)

- **The closing check walks the jump tables** (`wait_drained`, KNOWN_ISSUES A67). The rule's flow graph reads no
  table: a register-indirect branch gets the word behind it, every block no branch names and the join of its case
  blocks. An entry of its table may name a word that a branch names too — in the vendor's own 55 kernels of the MoE
  cubin 20 of the 522 entries of 113 dispatches, five in each of the four instances `fc1_kernel_wg<4,1,1,*,*>` —,
  and on that path the rule had walked nothing. The check that every waiter of every use stands behind a wait on
  every path now runs a second time with every entry of every dispatch's table as an edge: `cubit asm -T` hands
  the rule the kernel's constant section of bank 2 as the template holds it, `wait_drained::jump_table` reads the
  one form the vendor's compiler writes. A dispatch whose table cannot be read (no template, another form, an
  entry that is no word of the kernel) keeps every wait written for a barrier that can still be armed where it
  issues.
- **The sharing tells the rule, and a guard on the fields stands behind it.** `CUBIT_LOAD_COVER`'s sharing leaves
  the read barrier of a `SYNCS.ARRIVE` in front of a backward branch to a wait that a word of the loop's head
  carries for another use, and told the rule nothing: under `paths` the wait went with the use it was written
  for, and the word behind it rewrote the arrive's address register with the arrive in flight — one pair, in
  every build of cubit's own frame of `fc2_kernel_ws<4,2,1,0>` under the rule, named by the path audit
  (`CUBIT_HAZ`). Now that wait is written for the arrive's use too (`SHARED` in `CUBIT_DUMP_USES`). And whatever
  else shares a wait without saying so is held by the fields: behind every other step the rule runs the
  write-after-read half of the path audit on the schedule it leaves, and while it names a rewrite that the
  allocator's schedule did not have, the wait that ended the reader's flight comes back. Each of the two alone
  holds the pair.
- **What moves.** Without the variable nothing: the production sources build byte for byte under the default path
  and under every view. Under `paths`, the builds of `fc1_kernel_wg<4,1,1,0,0>` (four recipes) and of
  `fc2_kernel_ws<4,2,1,0>` in the vendor's frame (four) are byte for byte what they were; the three builds of
  cubit's own frame of `fc2_kernel_ws<4,2,1,0>` carry one wait bit more, scoreboard 0 on the `SHF.L.U32` that
  rewrites the arrive's register, and the audit names no rewrite on them. The rule's count line names the waits
  it keeps for a jump table and in front of a rewrite where there are any.
- `tests/wait_legality.rs` (6: five fail on the rule as it was — the pair as the sharing leaves it; the pair on
  the fields, in the library and with a read barrier of the author's that no use names; a table entry that names
  a word a branch names; a dispatch without a readable table — and one is a control).

## Unreleased — 2026-11-18 (`CUBIT_SB_KIND`: the trial sends back only the uses the clause moved onto a use's own scoreboard — its fallback left uses without one)

- **The trial's fallback is gone** (`scheduling_pass::SbKind`, KNOWN_ISSUES A65). A use of another kind that lost
  its scoreboard under the clause sent back the uses of the two kinds that the clause had moved onto that
  scoreboard across its flight — and, where there was none, EVERY use the clause had moved across its flight. A
  use that goes back is coloured by the allocator's rule on the scoreboards as the clause left them: a read
  barrier that went back for nothing took a free scoreboard and kept it busy, or shared the busiest, where a
  global load flies. On the instance of FC1 with m-tile loops (`fc1_kernel_wg<4,1,1,0,0>`) under `wide` the
  trial's last round sent back 28 uses for six it could not help; behind it 17 uses were without a scoreboard of
  their own and 13 read-barrier uses shared theirs with a global load in flight. Now, where no use the clause
  moved stands on the lost use's own scoreboard, nothing goes back for it: it is named and left.
- **What moves.** Under `narrow` nothing: every build of the three kernels is byte for byte what it was. Under
  `wide`, that instance: 7 uses go back where 41 did, 6 are left where 17 were (one long `LDC` of the head; five
  `LDS`, each the last load of a set in front of a tensor word) and no read-barrier use shares its scoreboard with
  a global load in flight. Cubit's own frame of FC2 (`fc2_kernel_ws<4,1>`): 14 go back where 23 did, the one load
  is left as before, read barriers 195 0 0 0 0 0 (187 0 0 0 2 6), the global loads' write barriers 0 0 10 3 17 11
  (0 0 10 2 9 20), 732 wait bits (739), 479 with `CUBIT_WAIT_DRAINED=paths` beside it (478), no read-barrier use
  beside a global load in flight (6). The record recipe of FC1 (`fc1_kernel_wg<4,1>`): 3 go back where 9 did, the
  same two loads are left, read barriers 143 33 0 0 0 0 as before. On the builds of these two kernels the audit
  names no read and no rewrite on a path.
- **First read on a card on 2026-11-18, on one card model**, as the clause.
- `tests/sb_kind.rs` (13: two fail on the trial with the fallback — a kernel in which the fallback sent back a
  global load that took its scoreboard again, and one in which it sent back a read barrier that then kept a
  scoreboard busy and cost the global load its own). Without the variable every schedule is byte for byte what
  it was.

## Unreleased — 2026-11-18 (`CUBIT_SB_KIND=narrow | wide`, opt-in with `CUBIT_WAIT_POLICY=1`: a use takes its scoreboard by its kind — read barriers off the scoreboards where global loads fly)

- **The clause** (`scheduling_pass::SbKind`, KNOWN_ISSUES A65). The colouring gives every use the lowest scoreboard
  free over its flight, whatever the use is, and a use that finds none shares the busiest. Read barriers end up
  where the results of global loads fly — a word that waits such a scoreboard for the release of a read barrier, an
  operand long read, blocks behind a load from memory — and the read barrier of a load can stand on the scoreboard
  of the load's own result. The vendor keeps the kinds apart: his read barriers stand on the two lowest scoreboards,
  his global loads on the upper ones, loads of one form together.
- **Two values**, in the one loop where a number is chosen. Both: **(R)** a read-barrier use never takes the
  scoreboard of its own word's write barrier (nor a write barrier its own word's read barrier's), free or shared;
  **(G)** a write-barrier use of global loads — `LDG` in every form, an atomic with a result — takes the HIGHEST
  free scoreboard and, where none is free, joins global loads of its own form, then of any form, then the busiest.
  `narrow` is that. `wide` adds: a read barrier takes the LOWEST scoreboard on which no result of a global load is
  pending over its flight, free or not, and keeps no scoreboard busy for the uses behind it in the colouring; a
  global load takes no scoreboard that carries a read barrier. Every other use is coloured as before. Any other
  value is refused by `cubit asm`; without `CUBIT_WAIT_POLICY=1` the variable changes nothing.
- **Nobody else pays — by trial**, as for `CUBIT_CONST_ALONE` (and behind it: the sets first, the numbers second).
  A use of another kind that has a scoreboard to itself without the variable and finds none under it sends back the
  uses of the two kinds that the clause moved onto its scoreboard across its flight; they are coloured by the
  allocator's rule as before (but for the first sentence of (R)) — on the scoreboards as the clause left them, not
  put back on the scoreboard they had —, and the trial runs again until it finds no use to send back. A use that is
  still without a scoreboard of its own at that point has nobody left to send back: the trial names it and it
  shares a scoreboard (one plain shared load in cubit's own frame of FC2 under either value, two in the record recipe
  of FC1 under `wide` — each behind a use that finds no scoreboard free without the variable and finds one under
  it, under `wide` behind a read barrier that went back as well; without the variable 158 uses of that frame find
  no scoreboard free at their turn, under `wide` 40). On the instance of FC1 with m-tile loops
  (`fc1_kernel_wg<4,1,1,0,0>`) under `wide` 41 uses go back for 18 and 17 are left, and 13 of its 207
  read-barrier uses share their scoreboard with a global load in flight
  (KNOWN_ISSUES A65, the limits). One line
  a kernel: `scoreboard by kind (wide): R read barrier(s) and G use(s) of global loads by the clause, M of them on
  another scoreboard than without it; B went back for L use(s) of another kind that lost theirs: …; S still without
  a scoreboard of their own: …`.
- **Counts** (static; scoreboards 0 … 5). cubit's own frame of FC2 without m-tile loops (`fc2_kernel_ws<4,1>`) (`CUBIT_WAIT_POLICY=1
  CUBIT_LOAD_COVER=1`): read barriers 80 36 17 13 12 37 and the write barriers of the global loads 7 3 4 0 1 26
  without the variable, ten words with the read barrier on their own write barrier's scoreboard; `narrow` 82 38 18
  11 26 20 and 1 0 2 6 7 25, no such word, one use sent back; `wide` 187 0 0 0 2 6 and 0 0 10 2 9 20, no such word,
  23 uses sent back for 10 (the vendor's schedule of that text: 121 43 8 8 17 1 and 0 0 9 7 6 19, one such word).
  With `CUBIT_WAIT_DRAINED=paths` beside it: 509 wait bits under `narrow` and 478 under `wide`, where the rule alone
  leaves 510 and the vendor's schedule has 458; under `wide` the nine words of the pair region that he keeps on
  scoreboard 0 carry his read and write barriers field for field and the two words that rewrite their registers
  carry no wait, as his. The record recipe of FC1 without m-tile loops (`fc1_kernel_wg<4,1>`): 22 such words and read barriers 16 56 33 16 52 3
  without the variable; `narrow` 15 40 41 16 56 8, `wide` 143 33 0 0 0 0, no such word (the vendor: 97 18 27 13 19
  0). On every one of these builds the audit names no read and no rewrite on a path.
- **First read on a card on 2026-11-18, on one card model.** A read barrier's scoreboard is part
  of a measured shape: a text under the clause is first silicon of its barrier numbers.
- `tests/sb_kind.rs` (12: ten fail on the allocator without the clause, two controls; five of the ten reach the
  trial and the ladder — a word with both barriers, a load that finds no scoreboard free, a use that goes back, the
  same beside `CUBIT_CONST_ALONE`, a use the trial leaves). Without the variable every schedule is byte for byte what it was.

## Unreleased — 2026-11-18 (the scoreboard audit `CUBIT_HAZ` reads read barriers: a word that rewrites an operand of a word in flight is named, on the paths of the kernel)

- **The write-after-read half of the audit** (`scheduling_pass::report_war_on_paths`, printed under `CUBIT_HAZ`;
  KNOWN_ISSUES A64). A word that carries a read barrier reads its register operands after it issues. Until a word
  waits that scoreboard — or, where the reader has a result on a write barrier of its own, the scoreboard of that
  result — the operands are in flight, and a word that rewrites one of them races the read. The audit's two RAW walks
  hold results, not operands: a schedule in which the rewriter of a store's data had lost its wait drew no line.
- **The scan** runs on the control-flow graph like the path-aware RAW scan. The state at a word is the set of
  (register, reader) pairs that some path leaves unawaited; a wait bit or a `DEPBAR` of the read barrier's scoreboard
  or of the reader's own result takes the reader's pairs out, a word that rewrites the register takes the register's
  pairs out, the sets unite where paths meet. A word that rewrites a register with a pair in the state behind its own
  wait is a finding: `HAZ WAR @0x… <word> rewrites R<n> <- 0x… <reader> (rb<b>, NOT awaited on a path; <c> cycle(s)
  behind it on the shortest)` — the fewest static cycles such a path has between the two issues. A rewriter under a
  guard is named and leaves the pair to the next rewriter; a word under `@!PT` neither reads nor rewrites.
- **Counted, not named** — one summary line a kernel says how many: a rewrite by a producer of the reader's own
  completion class with a result of its own (its result returns behind the reader's), and a rewrite of a uniform
  register of a reader that is no synchronisation word (a descriptor, the uniform base of a shared store). Both stand
  in the vendor's own schedules: 8 + 4 places in his FC2, 8 + 3 in his FC2 with m-tile loops, none in his FC1.
- **What it reads on real texts:** 8 rewrites at four words, 86 … 101 cycles behind their readers, on a schedule of
  cubit's own frame of FC2 from which two words had lost their wait for the read barriers of a pair region; nothing
  on that frame as cubit builds it — without `CUBIT_WAIT_DRAINED`, under `head` and under `paths` —, on the record
  builds of FC1 and FC2 and on the vendor's four schedules. It reads the hazard, not a colouring's bookkeeping: a
  schedule that lost six waits which only ended a flight, with no rewriter in front of the next wait, draws no line.
- **On vLLM-Moet's production sources, on the default path** (101 sources, each under its own environment; the
  report alone, no cubin moves): 14 lines in four kernels — `sparse_mla_prefill_v42` 2 and `sparse_mla_prefill_v43`
  4, `sparse_mla_prefill_v41` 4, `mla_prefill_state2` 4 —, none in the other 97 and none in any of the 101 under
  `CUBIT_WAIT_POLICY=1`; on the committed `sparse_mla_prefill_v43c.cubin`, assembled as written, none. What each
  line is against vLLM-Moet's record of the stores rewritten without a wait, and the limit the lines of `v41` show
  (the audit holds no predicate): KNOWN_ISSUES A64.
- `tests/haz_war_paths.rs` (11: eight fail on the audit without the scan, three controls). Printed under `CUBIT_HAZ`
  alone; the audit writes no field and without the variable the log of a build is what it was.

## Unreleased — 2026-11-18 (two laws of a tensor instruction: `CS2R` keeps the source hold, a plain `BRA` the landing distance, and `CUBIT_VERIFY` names a place below either — cubit's own schedule of a kernel with m-tile loops broke both at six places and no check of cubit read the distances)

- **The hole** (KNOWN_ISSUES A66): `QMMA ..., R48, ... [S01] ; CS2R R50, SRZ [S01] ; CS2R R48, SRZ [S01] ; NOP [S01] ;
  BRA L_a160` — the accumulate re-zeroed one and two issue cycles behind the tensor instruction that reads it, where
  the source hold is 8, and the branch four cycles behind it, where the landing distance is 14; a second `QMMA` 11
  cycles in front of the same plain branch. Four registers and two branches, in every schedule of the FC2 instance
  with m-tile loops (`fc2_kernel_ws<4,2,1,0>`) whose words are all cubit's. The vendor's schedule of that kernel
  stands at 8 | 9 and 14 | 14.
- **The source hold binds `CS2R`** (`sync_class::hold_need`): the hold took its slow writers — the ones that may
  follow a tensor instruction at once — from the first pass's list of long-latency opcodes, which names `CS2R`
  beside the loads. `CS2R` is a fixed-latency word: the allocator never gives it a write barrier, the dependency
  table prices its result (`producer_forms`, 7) and does not list it among the variable-latency classes. It is no
  slow writer now, and neither is `CS2UR`, whatever barrier a text gives them. `CS2R` was the only opcode the hold
  called slow and the allocator fast.
- **The landing row covers every `BRA`** (`sync_class::settle_need`, `MMA_BRANCH_LANDING` = 14): the row "a tensor
  instruction 14 issue cycles in front of a branch" was written for a branch with a guard, a predicate operand or
  `.DIV`; the vendor keeps the distance in front of a plain `BRA` too. Of the 23 landing rows of the law's table it
  was the one `settle_need` left out.
- **`CUBIT_VERIFY_TENSOR`** (`tensor_laws::check`, printed under `CUBIT_VERIFY` for an sm_120 kernel that holds a
  tensor instruction): a read-only walk that asks neither pass — every general register a tensor instruction reads
  (the A fragment four registers, the B fragment two, the accumulate four, each further register operand one)
  against every fixed-latency word that rewrites it closer than 8 issue cycles behind it, and every `BRA` closer
  than 14 behind a tensor instruction, over the paths of the flow graph with the stalls as written. One
  `TENSOR HOLD` / `TENSOR LANDING` line a place and one count line, printed with or without a place; a writer whose
  result lands late and the next tensor instruction are counted beside the places. The scoreboard simulation, the
  audit and `CUBIT_DEP_VERIFY` named nothing in the schedule above: the first two read barriers and waits, the third
  the requirements the legaliser itself derives — a form a row leaves out was left out of the check with it.
- **What moves.** Under the scheduler's switches (`CUBIT_SYNC_CLASSES`, `CUBIT_SCHED2_MEMSTALL=table`): in the FC2
  instance with m-tile loops three control words — the stall of the tensor instruction 1 → 8, of two `NOP` 1 → 4,
  the vendor's stalls at the three words — and no other byte; the FC1 instance with m-tile loops, the instances
  without them and the schedules that keep the vendor's frame are byte for byte what they were. Without a switch
  nothing moves: neither pass runs there. The log under `CUBIT_VERIFY` gains the count line (and the lines of the
  places) for an sm_120 kernel with a tensor instruction; no cubin moves with the variable.
- **Tests:** `tests/tensor_laws.rs` (8: the six places of the kernel, word for word — the two `CS2R` 8 and 9 cycles
  behind the tensor instruction, both branches 14 behind theirs; the smallest kernel of each kind; the check on the
  schedule as it was written, which names the six places, and on the vendor's three stalls, which names none; the
  23 landing rows one by one; a load right behind a tensor instruction and a guarded branch as controls — six fail
  without the fix), the unit tests of `tensor_laws` (6); the line of `sync_class`'s unit test that asserted no row
  for a plain branch asserts 14.

## Unreleased — 2026-11-18 (`tools/stallfloor/probe.py` 34, thirteenth build, and the sm_120 dependency table: a new row `hold_flag` — in the pairs measured the yield flag on a word that holds the distance to a fixed-latency reader moves no floor — and seven more rows of `barrier_arm.wait_forms` — sets of producers on one write barrier read behind one wait; one card model each, no number the scheduler reads moves)

- **`tables/dep_latency_sm120.json`: ONE line differs from the parent's (`barrier_arm`) and ONE line is new
  (`hold_flag`); `cycles` stays 2, and every `L` — `cells`, `defaults`, `mma`, `resources`, `result_high`,
  `producer_forms` — is what it was** (the scheduler reads no member this commit touches; the table regenerates byte
  for byte by the README's command). Everything the three new result files add stands on ONE card model, a card of
  the Server Edition, with `card_models` 1 in its row: a measurement, not a law.
  - `hold_flag`, a new row — FOR THE WORDS IT NAMES, at the stall counts it names, the yield flag on a word that
    HOLDS the distance between a producer and its fixed-latency reader moves no floor; the row is read word by word
    (the opcode of the word that carries the flag, its stall count, the kind, the pair), and a flagged hold of
    another opcode, at another stall count or in front of another reader is not measured. Kind A, the flag on the producer itself (its stall count is the distance):
    for each of fourteen pairs the smallest distance from which the reader is right in every condition is the same
    with the flag and without it; the fourteen controls are right in 0 of 336 cells. Kind B, the flag on ONE word
    that stands between the producer and its reader: the same floor behind the flagged hold and behind the hold
    without the flag in 19 of 19 forms, and from the table's number of the pair up the reader is right in 732 of
    732 cells behind the flagged hold and in 732 of 732 behind the other; the seven controls are right in 0 of 168
    cells. Each floor stands at or below the table's number of its pair, but for the one form whose request starts
    above that number (`MOV -> QMMA.r1` behind the hold at stall count 7: its floor is its smallest distance, 8 over
    the table's 7, as the row's member `L` says). Below a floor the flag can change how many conditions fail (one
    cycle behind `VOTEU` and `LOP3` in front of `FLO` and `QMMA`; below the table's number behind a hold) — the row
    holds the counts; no prohibition is read from them.
  - `barrier_arm.wait_forms`, seven rows more — sets of producers on one write barrier read behind ONE wait: an
    older `LDG.E.CONSTANT` beside a younger `LDG.E.128.STRONG.GPU` in eight shapes (the younger read first among
    them), `LDC.64` beside eight strong loads, `LDC.64` and `LDCU.64`, four and five `LDG.E.CONSTANT`, four with a
    `SHFL.IDX` between them, two guarded constant loads in front of an unguarded one, five strong loads under three
    predicates: 576 of 576 cells that carry their waits right, the twins without the wait right in 0 of 216. A row
    names its sets by their members (`sets`). The basis of the row gains one sentence.
  - `barrier_arm.wait_forms[3]` and `[5]`, the member `cells` — the cells of the reference and of the control
    request with every member on its own barrier and wait are named too: the rows of the data waiting word now
    name the 288 cells that were counted (240 before); no count changes.
- **`tools/stallfloor/probe.py` 34, thirteenth build** (kind `raw`; selftest 6 798): `"via": "hold"` — the producer
  at stall 1 without the yield flag, ONE word that sets no barrier, waits none and writes a register nobody reads at
  stall d - 1, then the reader; `"hold"` (ten words), `"hflag": "set"` (the hold carries the yield flag), `"hstall"`
  (the hold at a fixed stall, the producer holds the rest). A request without these keys builds the text it built;
  a kind-`raw` `via` that is none of `stall`, `fill`, `hold` is refused.
- **Result files** (a card of the Server Edition, the probe alone, no power limit, driver 610.43.02; the second card
  model's files come in a commit of their own): `probe_sm120_20261118_b80.json`, `_b81.json`, `_b82.json` —
  `tools/stallfloor/README.md`: one kind row, three result rows.

## Unreleased — 2026-11-18 (`CUBIT_WAIT_DRAINED`: a wait parked for a reader that cannot wait is told to the rule — found in review; what `CUBIT_VERIFY` counts under the rule)

- **The finding** (review of the rule; KNOWN_ISSUES A63). A reader that cannot carry a wait — `LDGSTS`, `FENCE`,
  `SYNCS.ARRIVE`, the re-check `SYNCS.PHASECHK` under `CUBIT_SYNC_CLASSES` — has its wait PARKED by the allocator on
  the latest word in front of it that can wait. The emit step did not tell the rule of that bit. Where the word that
  carries it is a waiter of another use on the same scoreboard, the rule judged the bit by that use alone and took
  it off: under `paths` on a straight line (two loads, their readers, a third load between the readers whose reader
  is a `SYNCS.ARRIVE` — the wait of the word in front of it went, `CUBIT_VERIFY` counted one unprotected RAW and the
  audit named the read with both walks), under `head` in a round (the word in front of the reader waits for a load of
  the round before behind the first wait of its own round).
- **The fix** (`scheduling_pass::reallocate_barriers_in`, the emit step): a parked bit is a bit written for the
  reader's use and goes into the rule's list like any other; a bit is judged by every use it was written for and
  goes only where all of them are drained. Under `CUBIT_DUMP_USES` the allocator prints one `PARKED` line a parked
  wait (the scoreboard, the reader, the word that carries the bit, the setters).
- **Counted on the recipes** (static): cubit's own frame of FC2 without m-tile loops (`fc2_kernel_ws<4,1>`), the record recipe of FC1 without m-tile loops (`fc1_kernel_wg<4,1>`) and
  the two instances with m-tile loops hold no parked wait at all (0 of 544 | 550 | 756 | 829 uses), so neither value
  could strike there, and every one of their builds under `head` and under `paths` is byte for byte what the rule
  built before the fix. On the kernel of the finding the dump names one parked wait and both values keep it.
- **`CUBIT_VERIFY` under the rule** (A63): its counts rise and are no statement about paths — on cubit's own frame of
  FC2 0 | 0 | 111 without the rule, 0 | 7 | 119 under `head`, 1 | 7 | 131 under `paths` (unprotected RAW | broken WAR
  | recycle-stale). The verifier walks the text and keeps the last armer of a scoreboard: the seven and the one stand
  on text that is no path, the 8 | 20 are reads behind a wait that stands, of a result in a pair the guard allows.
- `tests/wait_drained.rs`: 14 (the two new tests fail on the rule as it was first written; 12 as before). Without
  the variable every schedule is byte for byte what it was.

## Unreleased — 2026-11-18 (`CUBIT_TENSOR_YIELD=holds`, `CUBIT_SCHED2_PACE=tensor`: what a card read on FC2 without m-tile loops (`fc2_kernel_ws<4,1>`) in the full form)

- **KNOWN_ISSUES A60 | A61, one sentence each** (documents only; no schedule moves). In the recipe of the record
  text of FC2 without m-tile loops (`fc2_kernel_ws<4,1>`) the build under `CUBIT_TENSOR_YIELD=holds` reads 0.787 ± 0.017 % ahead of ptxas and the span
  of the call 0.307 ± 0.009 %, where the record text reads 0.134 ± 0.016 % and 0.051 ± 0.009 %; with
  `CUBIT_SCHED2_PACE=tensor` beside it the build reads 0.800 ± 0.018 % and 0.314 ± 0.011 % — the pacing adds nothing
  a card can see there (0.078 ± 0.106 µs a call apart), where on FC1 without m-tile loops (`fc1_kernel_wg<4,1>`) the build under both reads
  1.375 ± 0.011 % and under the clause alone 0.815 ± 0.011 %. The full form: both load orders, 4 096 rows; one
  Server card, free of its power limit.

## Unreleased — 2026-11-18 (`CUBIT_WAIT_DRAINED=head | paths`, opt-in with `CUBIT_WAIT_POLICY=1`: the barrier allocator writes no wait on a scoreboard that another wait has drained)

- **The rule** (`src/wait_drained.rs`, KNOWN_ISSUES A63). The allocator writes waits use by use: the first readers
  of a use wait its scoreboard, and a wait that another use wrote on the same scoreboard is never credited. Where
  scoreboards are shared, a word waits for a barrier of the round before although the first wait of its own round
  has drained the scoreboard, and a second reader waits again behind the wait of another use. On an empty
  scoreboard such a bit is nothing; where a younger result has armed the scoreboard since, the word blocks behind a
  result it does not read. One forward scan of the control-flow graph (`wait_drained::Armers::scan`) holds at every
  word the barriers — write and read — that some path has armed and no word has waited since: a wait bit of any
  word, hand-scheduled or not, and a `DEPBAR` drain their scoreboard, and the sets are united where paths meet.
- **Two values.** `head`: a wait written for barriers of the round before is not written where every path from
  every loop head down to its word holds another wait of the scoreboard in front of it. `paths`: the fixed point —
  in the order of the flow a wait is placed where a barrier it was written for can still be armed, then, one at a
  time, a placed wait is taken off again while every waiter of every use still stands behind a wait of its
  scoreboard on every path from its setters. Any other value is refused by `cubit asm`; without
  `CUBIT_WAIT_POLICY=1` the variable changes nothing.
- **The guard.** A bit that goes on an empty scoreboard changes no state. A bit that released something its word
  does not need hands it to the next wait of the scoreboard, and that can put two results on one scoreboard in
  front of one wait that the allocator's own waits kept apart. Such a pair is formed in two shapes only
  (`wait_drained::may_fly_together`): plain shared loads that are one of `MEASURED_SHARED_SETS` by their forms, and
  guarded loads of one form the allocator batches, each under a predicate of its own (the vendor's practice: the
  row loop of FC2 without m-tile loops (`fc2_kernel_ws<4,1>`) flies eight guarded `LDG.E.128.STRONG.GPU` on one barrier in front of one wait). For
  any other pair the nearest wait in front of the place where the two would meet stays. The scan unites the paths,
  so two results that reach one word on two paths count as a pair.
- **Not touched**: the colouring and every barrier, a hand-scheduled word, a wait the allocator did not write for a
  use, the word of an ordered event (control flow, the thread set, synchronisation, an atomic, the predicate set, a
  timer read: what a wait holds back there is not an operand), and a wait whose own barrier can still be armed —
  the release of a read barrier among them. The rule stands in front of the allocator's two closing clauses, which
  close the schedule on the waits that are left. The rounds are read on the flow graph with a dispatch's own case
  blocks and the word they leave to; what they propose is checked on the whole graph.
- **Counts** (static). cubit's own frame of FC2 without m-tile loops (`fc2_kernel_ws<4,1>`) (`CUBIT_WAIT_POLICY=1 CUBIT_LOAD_COVER=1`; 748 wait bits
  on 618 words): `head` leaves 132 bits on 122 words unwritten — 121 on an empty scoreboard, 11 behind a landed
  result — and keeps 6 for an unmeasured set; `paths` 238 on 217 words — 217 and 21 — and keeps 7. The record recipe
  of FC1 without m-tile loops (`fc1_kernel_wg<4,1>`) (every word cubit's): 76 | 204 bits; the same recipe of the kernel's other build form: 77 |
  195; the record text of FC2, where cubit schedules the stage loop alone: none. Behind the masks the legaliser
  moves the stall or the flag of at most seven words. One count line a kernel (`wait rule (head): N wait bit(s)
  not written: E on an empty scoreboard | L behind a result the word does not need; K kept for an unmeasured
  set`). No schedule built under the switch has been on a card.
- `tests/wait_drained.rs` (12: seven fail on the allocator without the rule, five controls hold it in) and six unit
  tests of the scan. Without the variable every schedule is byte for byte what it was.

## Unreleased — 2026-11-18 (the scoreboard audit `CUBIT_HAZ` follows the paths of a kernel: a second, path-aware scan names the reads of an unwaited result that the text walk does not reach, and counts the text walk's false alarms)

- **The path-aware scan of the audit** (`scheduling_pass::report_hazards_on_paths`, printed under `CUBIT_HAZ`;
  KNOWN_ISSUES A62): the audit's RAW check (`report_hazards`) walks the text in order and replays the first loop —
  at a word it holds the scoreboard state that the TEXT in front of the word leaves. A block that execution enters
  from elsewhere — the out-of-line block of a `BRA.DIV` behind the last `EXIT`, the arm behind an unconditional
  `BRA`, a case block of a `BRX`, the next round of every loop but the first — was read with waits its paths never
  issue, and a read there of a result that no word waited was not named. The new scan runs on the control-flow graph
  (`cfg_flow`): the state at a word is the set of (register, producer) pairs that SOME path leaves unwaited — a wait
  bit or a `DEPBAR` takes the barrier's pairs out, a definition takes the register's pairs out and, with a write
  barrier, puts its own in; where paths meet the sets unite. A read with a pair in the state is a finding.
- **What is printed, and when:** under `CUBIT_HAZ` the text walk's lines as before, then the reads the scan alone
  names (`HAZ RAW … (wbN, NOT waited on a path)`), then one line `HAZ paths: …` with three counts — the reads some
  path leaves unwaited, those of them the text walk names too, and the reads the text walk names that no path of the
  flow graph shows (a word waits on every path that reaches them; the count also holds a read whose register every
  path rewrites first and a read in a word the graph does not reach). The text walk's lines stay as they are.
  Without the variable nothing new is printed, frozen or not: the log of a build is what it was. The audit writes no
  field: no schedule moves. **What it does not read:** a read barrier — neither walk names a word that rewrites an
  operand of a word in flight.
- **What it reads on real texts:** on the vendor's own schedules of FC1, of its r33 form and of FC2 — the instances
  without m-tile loops, every control word kept — the scan names nothing, and all 4 | 4 | 20 reads the text walk
  names there are reads no path of the flow graph shows; on cubit's schedules of FC1 and of its r33 form in the recipe of the record text — FC1 also under
  `CUBIT_SCHED2_PACE=tensor` and with `CUBIT_TENSOR_YIELD=holds` beside it — and on cubit's own schedule of the
  whole FC2 neither walk names a read; on the record text of FC2 (the vendor's control words outside one loop) the
  scan names nothing and the text walk's 20 are the vendor's 20. On a hybrid text — the vendor's control words kept
  on words that read a load cubit had moved to another scoreboard — three reads have no wait on some path: the text
  walk named one, the scan names the other two, one of them in the out-of-line block of a `BRA.DIV`.
- **Tests:** `tests/haz_paths.rs` (8; five fail without the scan, three are controls).

## Unreleased — 2026-11-18 (`tools/stallfloor/probe.py` 34, builds ten to twelve, and the row `barrier_arm` of the sm_120 dependency table: every row says on how many card models it stands — the prohibition binds behind three more setters, the yield flag on the first waiting word reads right behind twenty-one setters, five more forms of a set's waits; one card model each)

- **`tables/dep_latency_sm120.json`, the row `barrier_arm`: `card_models` in every row of its members, the member
  `setter_flag.one_card_model`, five rows more in `wait_forms`, a third member `waiter_flag`; `cycles` stays 2** (the
  scheduler reads `cycles` alone, under `CUBIT_SCHED2_LAT=sm120` — no cell, no default and no schedule changes; the
  table regenerates byte for byte by the README's command and ONE line of it differs). What stands on TWO card models
  reads as before (`card_models` 2: the law of the fourteen setters, three forms of a set's waits). What the four new
  result files add stands on ONE card model, a card of the Server Edition, and is a measurement, not a law:
  - `setter_flag.one_card_model` — behind three more setters, each waited by its first reader as a served kernel holds
    it (`MUFU.LG2` read in place by `FADD.FTZ`, `S2R R32, SR_TID.X` by `SHF.R.U32.HI`, `SHFL.BFLY` by `SEL`), the
    reader is right from stall count 1 without the yield flag on the setter and from 2 with it; with the flag at 1 it
    is right in 0 of 36 cells. THE PROHIBITION — a setter with the yield flag at stall count 1 and the word that waits
    on its barrier as the next word — binds behind these three too: a prohibition binds from one card model.
  - `wait_forms`, five rows — the data word that carries a set's one wait with the yield flag, with two barriers in
    its wait mask, in the place cubit's own builds give it (the event pair 101 or 7 cycles behind it), and the reader
    into the set's own predicate with a wait bit of its own: 288 of 288 cells that carry their waits right.
  - `waiter_flag` — the yield flag on the FIRST WAITING WORD behind a single setter without the flag does not change
    what the word reads at stall count 1 and 2: twenty-one setters, 504 of 504 cells with the flag and 504 of 504
    without it; the controls without barrier and wait are not right 1 and 2 cycles behind the word; `POPC` at three
    cycles 12 of 12 with the flag and without it.
- **`tools/stallfloor/probe.py` 34, builds ten to twelve** (kind `ord`; selftest 5 262): the data waiting word and the
  own-predicate reader as cubit's own builds hold them (`"wflag"`, `"wover"`, `"wplace"`, `"rgap"`, `"pown"`); the
  diagnostic of the wait behind one producer with its served first reader (`"forms": "A"`, `"served"`); the yield flag
  on the word that carries the wait (`"rflag": "set"`) and `POPC` as a producer of the diagnostic.
- **Result files** (a card of the Server Edition, the probe alone, no power limit, driver 610.43.02; the second card
  model's files come in a commit of their own): `probe_sm120_20261118_b76.json`, `_b73.json`, `_b77.json`,
  `_b79.json` — `tools/stallfloor/README.md`: one kind row, four result rows.

## Unreleased — 2026-11-18 (`CUBIT_SCHED2_PACE=tensor`, opt-in with the legaliser: in a tensor loop a word of the unit `IADD3`, `LEA`, `LOP3`, `PRMT`, `SHF` stands at a stall count of 2 at least in front of another word of the unit — the vendor's pacing as a floor in front of the legaliser; every schedule without the variable is what it was)

- **`CUBIT_SCHED2_PACE=tensor`** (needs `CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=<table>`, refused without; KNOWN_ISSUES A61): in
  the text range of a tensor loop (the innermost loop around a warp tensor word, first word to backward branch) a word
  cubit schedules whose opcode is `IADD3`, `LEA`, `LOP3`, `PRMT` or `SHF` and whose next word in the text is one of the
  five takes a stall count of 2 as its floor — in front of the legaliser and of the snapshot the lowering pass takes
  its floors from (`sched2_pace`). The legaliser and the lowering pass run as without the switch and never go below
  the floor. A word in front of another opcode, a hand-scheduled word and every word outside the tensor loops stay as
  they are; the pass sets no flag, wait or barrier, and no row of the dependency table moves. Any other value is
  refused by name.
- **Where it comes from:** the vendor's schedules of the served module pace that unit everywhere — a word of it in
  front of another word of it stands at a stall count of 2 or more in 507 of 507 places (FC1 215, its r33 form 213,
  FC2 79; inside the tensor loop and outside it), never at 1; cubit's schedule of the served FC1 carries 1 in 48 of the
  tensor loop's 56 places. His holds in front of a reader are shorter than cubit's by the cycles that pacing has
  already put between a producer and its reader: "his waits stand early" is that effect — no wait is placed elsewhere.
- **What it writes:** in the recipe of the record text of the served FC1, 56 words of the tensor loop take the floor;
  behind the legaliser 50 of the loop's 443 words stand longer and 21 shorter than without the switch (one pass of the
  loop 1 312 → 1 332 static cycles), and 439 of the 443 stall counts are those of the vendor's schedule as far as
  cubit's table allows it — a text made by hand, which carries the vendor's own stall count on 388 of the loop's 443
  words; the build carries it on 384. The four others keep the count they have without the switch — an `IMAD` at 2
  (his 1), a `NOP` at 1 (2), a `SYNCS.ARRIVE` at 6 (5) and a `SYNCS.PHASECHK` at 2 (3) — around one pair of
  synchronisation words, the same cycles on other words. With the stall counts 11 yield flags move — 10 set at a
  stall count of 1 or 2, one cleared at 3 — by the flag rules behind the legaliser, not by the pass itself. Two words
  that now stand at a stall count of 2 keep the `.reuse` operand of the source text. No word outside
  the loop moves; the dependency check reads 0 below a cell, a spacing, a default and the arming distance; the lowering
  pass is not withdrawn. Elsewhere: the r33 form of FC1 56 words (the pass 1 239 → 1 253); the record text of the
  served FC2 — the vendor's frame, cubit's stage loop — 26 words (1 192 → 1 198); cubit's own frame of FC2 41.
- **Measured:** the served FC1 under the switch, in the recipe of the record text, reads 5.24 ± 0.12 µs a call below
  the schedule without it and 0.873 ± 0.014 % ahead of ptxas (the short form: one load order, 4 096 rows; one Server
  card, free of its power limit; every call's result compared) — a ranking: the full form has not read the switch
  alone. With `CUBIT_TENSOR_YIELD=holds` beside it the build reads 12.26 ± 0.10 µs a call and 1.375 ± 0.011 % ahead
  of ptxas and the span of the call 0.733 ± 0.009 % in the full form (both load orders, 4 096 rows; the same card),
  5.00 ± 0.10 µs below the build under that switch alone. A text of the served FC1 made by hand — the record text
  with the vendor's stall count and yield flag
  on the words of the tensor loop where cubit's table allows his — had read 1.31 ± 0.12 µs a call below the record
  text (the short form); the build has that text's stall counts on 439 of the loop's 443 words and cubit's own
  flags, and which of the two differences carries what the build reads beyond it is not measured. One cycle between
  two words of the unit is legal by every probe and is what cubit's schedules carry on cards; the pacing says where
  cycles stand.
- **Tests:** `tests/sched2_pace.rs` (6; the first five fail without the variable) and five unit tests in
  `sched2_pace::tests`.

## Unreleased — 2026-11-18 (`CUBIT_TENSOR_YIELD=holds`, opt-in: in a tensor loop every hold of the fixed-latency datapath takes the yield flag; every schedule without the variable is what it was)

- **`CUBIT_TENSOR_YIELD=holds`** (honoured only together with `CUBIT_SYNC_CLASSES=1`; KNOWN_ISSUES A60): one clause of
  the flag pass, behind `CUBIT_YIELD_HOLD` and in front of the OPEX law. In the text range of a tensor loop (the
  innermost loop around a warp tensor word, first word to backward branch) a HOLD takes the yield flag: a word cubit
  scheduled, of an opcode of `HOLD_OPCODES`, at a stall count of 3 ..= 11, that carries no flag, sets no barrier,
  waits on none and is on no path the first word behind a wait on a write barrier that reads a register a setter of
  that barrier wrote (`tensor_yield::holds`, `first_readers_behind_a_wait`). No stall count, wait or barrier moves; no
  flag is taken off; a word at a stall count of 12 ..= 15 never takes the flag (a reserved code); the tensor words, a
  hand-scheduled word and every word outside the tensor loops stay as they are. Any other value of the variable is
  refused by name.
- **Why:** the legaliser takes the flag off a stall that carries a dependency, and ptxas's tensor loops look the
  same — a word that holds at a stall count of 4 or more right in front of a tensor word never carries it. A search
  on a card (the flag moved on groups of words of one schedule of the served FC1, each text read against its start)
  read the opposite faster in both load orders, and read the holds as one gain: the holds of the loop's two halves
  together read like those of one half alone.
- **What it writes:** in the recipe of the record text of the served FC1 (`CUBIT_WAIT_POLICY=1 CUBIT_YIELD_HOLD=2n`)
  45 of the tensor loop's 443 words take the flag (17 at a stall count of 3, 7 at 4, 2 at 5, 7 at 6, 10 at 7, one
  each at 8 and 11) and nothing else differs; 37 in its r33 form; 30 in the record text of the served FC2 (the
  vendor's frame, cubit's stage loop); 80 in cubit's own frame of FC2.
- **Measured:** the served FC1 under the switch, in the recipe of the record text, reads 4.52 ± 0.12 µs a call below
  the schedule without it and 0.801 ± 0.014 % ahead of ptxas (the short form: one load order, 4 096 rows; one Server
  card, free of its power limit; every call's result compared) — a ranking. In the full form (both load orders,
  4 096 rows; the same card) it reads 7.26 ± 0.10 µs a call and 0.815 ± 0.011 % ahead of ptxas and the span of the
  call 0.421 ± 0.009 %, where the schedule without the switch reads 0.306 ± 0.012 % and 0.142 ± 0.010 %. A flag on
  a hold moves no floor of a fixed-latency distance, neither
  where the producer holds the stall itself nor where the hold stands between producer and reader (probes on one
  card model). Nothing is known of FC2 under it, of the state at the power limit, of production's card model or of
  a server.
- **Not in it:** a word at a stall count of 1 or 2 in front of a hold keeps its flag — with those flags taken off
  beside the holds' the same card read the kernel 1.73 ± 0.14 µs a call slower (the short form, as above); the tensor
  words' own flags; an exception for a hold that carries a requirement that is exactly met — the clause takes a list
  of words that keep their flag as it stands, empty today, and has no value for it.
- **Tests:** `tests/tensor_yield.rs` (5; the first four fail without the variable) and seven unit tests in
  `tensor_yield::tests`.

## Unreleased — 2026-11-18 (`CUBIT_CONST_ALONE=1`, opt-in: a constant load shares no barrier with another constant load while a scoreboard is free; `CUBIT_DUMP_COLOUR=1`, a look at the colouring; every schedule without the switch is what it was)

- **`CUBIT_CONST_ALONE=1`** (KNOWN_ISSUES A59): the allocator batches consecutive loads of one opcode, one width and one
  line of the constant bank onto ONE write barrier — the first reader of any of them waits the scoreboard and with it
  every load of the batch. The vendor gives each of these loads a scoreboard of its own (`[W0]` | `[W1]` | `[W2]` on
  the three `LDC` of the served FC2 that cubit arms on one), under two different guards too. Under the switch a batch
  of constant loads (`LDC`, `LDCU`; every width, guarded or not) is taken apart in front of the colouring: one use a
  load, each with its own first readers.
- **The exception — one first reader, one barrier:** loads of the batch that the same words read first stay on one
  barrier; one wait settles them. It is the vendor's practice for two producers of one kind that ONE word reads
  first, whether scoreboards are free or not (`[W0] LDCU.64 … ; [W0] LDC.64 …` and `[B0]` on the word that reads both,
  five scoreboards free; ten of ten such sets in his schedules of the served FC1, FC2 and the r33 form of FC1). No
  batch of constant loads in those three kernels is of that kind.
- **"While a scoreboard is free" is decided by the colouring itself, by trial** (`scheduling_pass::reallocate_barriers`
  runs the allocator on copies): a load that finds no scoreboard free over its flight goes back onto the barrier of
  the nearest load of its batch that has one, when that scoreboard carries nothing else across the flight of the two
  (three loads and two free scoreboards: one alone, two together); a batch stays WHOLE, as without the switch, when
  one of its loads finds no scoreboard and cannot go back, and when a use that has a scoreboard to itself without the
  switch would lose it. Loads that are not constant loads keep their batches; two constant loads that are no batch
  and overflow onto one scoreboard stay there.
- **What it moves in the served kernels as cubit schedules them** (`CUBIT_WAIT_POLICY=1 CUBIT_LOAD_COVER=1`; no text,
  stall count or yield flag moves but one stall count behind an arming distance in FC2): FC2 — six batches apart, one
  kept whole, 23 control words; FC1 — two apart, one back together, one kept whole, 4 words; the r33 form of FC1 —
  three apart, one back together, 6 words. Without the wait policy almost no scoreboard is free: FC1 and its r33 form
  do not move, FC2 moves in 18 words.
- **The count in cubit's own frame of FC2:** 47 reads wait a scoreboard on which more than one producer is pending
  (nine sets); under the switch 19 of them wait their one producer — the two pairs of guarded `LDC.64` (7 + 6), the two
  `LDCU` (2) and two pairs of `LDC.64` (2 + 2). The three `LDC` in front of the row loop stand as one alone and two
  together (17 reads): the third finds no scoreboard free, because the colouring counts along every PATH and at the
  loop's head the read barriers of the loop's own eight `LDG.E.128` are pending from the round before on five
  scoreboards (the vendor holds one for all eight). An `LDC.64` and an `LDCU.64` there are no batch and overflow onto
  one scoreboard (4 reads); the other 7 reads are of eight guarded `LDG.E.CONSTANT` on one barrier and of three scalar
  producers, where the vendor shares too. A card read cubit's own frame of the served FC2 under the switch: no
  difference in time against the same frame without it (−0.04 ± 0.16 µs a call at 4 096 rows; the short form, one
  load order; one Server card, free of its power limit); that frame stands 4.6 % of FC2 behind ptxas with the switch
  and without it — the rule changes what a read waits for, not the kernel's time.
- **`CUBIT_DUMP_COLOUR=1`** (stderr): one `COL` line a use in the order of the colouring — its scoreboard, setters,
  waiters and flight, the scoreboards busy over the flight (`busy=`, scoreboard 0 first) with one use that holds each,
  ` over` when none was free, ` const[<first load of the batch>]` on a load of a batch taken apart, ` joined[..]` when
  it went back; under `CUBIT_CONST_ALONE` one more line names the batches kept whole.
- **Tests:** `tests/const_alone.rs` (10; six fail without the switch; three are controls — texts the switch must leave
  byte for byte; one is the exception's own, and with one of the six it failed on the rule before its exception).

## Unreleased — 2026-11-18 (`CUBIT_YIELD_HOLD_FRAME=1`, opt-in with `CUBIT_YIELD_HOLD=<n>n`: in the nests a word that came in with its own control word gives the yield flag up too — the frame of a text scheduled in part; every schedule without the variable is what it was)

- **`CUBIT_YIELD_HOLD_FRAME=1`** (honoured only together with `CUBIT_YIELD_HOLD=1n` or `2n`): the nests' clause takes
  the yield flag also off a hand-scheduled word — the same kind of word (the flag at a stall count of 1 ..= n, no
  barrier set, no `.reuse` operand, an opcode of `HOLD_OPCODES`) in the same place (a natural loop that holds no tensor
  word). No stall count, wait or barrier moves; nothing outside the nests; a text that is all frame is not touched;
  without `<n>n` the variable is not honoured (`scheduling_pass::yield_hold_frame`, `apply_yield_hold_framed`).
- **What it is for:** a text scheduled in part — control words kept on a frame, a range freed for cubit. The record
  text of the served FC2 is one: the vendor's control words on the 2 116 words outside the stage loop, cubit's schedule
  of the loop's 460 words under `CUBIT_WAIT_POLICY=1 CUBIT_LOAD_COVER=1`. The 216 words of the clause's kind in its
  nest are all the frame's, so `CUBIT_YIELD_HOLD=2n` alone builds the record text byte for byte; with
  `CUBIT_YIELD_HOLD_FRAME=1` beside it the build gives those 216 flags up and nothing else differs.
- **Measured:** under these two switches, in the recipe of the record text, FC2 reads 0.124 ± 0.018 % ahead of ptxas
  (the full form: both load orders, 4 096 rows; one Server card, free of its power limit; every call's result
  compared) and 1.03 ± 0.10 µs a call below the record text; FC1 in the same calls is untouched. Nothing is known of
  the state at the power limit, of production's card model or of a server. On the default path and in cubit's own
  frame FC2 stays behind ptxas.
- **Tests:** `tests/yield_hold_frame.rs` (4; the first two fail without the variable) and two unit tests in
  `scheduling_pass::yield_hold_tests`.

## Unreleased — 2026-11-18 (the sm_120 dependency table's row `barrier_arm` names what was measured on two card models: the yield flag that matters stands on the SETTER — the next word may wait from stall count 2 with it and from 1 without it, behind fourteen setters; three forms of a set's reader words and waits; `tools/stallfloor/probe.py` 34 — no schedule changes)

- **`tables/dep_latency_sm120.json`, the row `barrier_arm`: two new members, `setter_flag` and `wait_forms`; `cycles`
  stays 2** (KNOWN_ISSUES A26; the scheduler reads `cycles` alone, under `CUBIT_SCHED2_LAT=sm120` — no cell, no default
  and no schedule changes; the table regenerates byte for byte by the README's command and ONE line of it differs).
  `setter_flag`: behind each of fourteen setters of a write barrier — `MUFU.EX2`, `MUFU.RCP`, `I2F`, `F2I`, `F2F`,
  `SHFL.IDX`, `S2R`, `LDCU`, `LDCU.64`, `LDC.64`, the register-indexed `LDC`, `@P0 LDG.E.CONSTANT`, `LDG.E`, `LDS.128` —
  the word that waits on that barrier as the NEXT word is right from stall count 1 of the setter when the setter carries
  no yield flag (168 of 168 cells on a card of the Server Edition and on a card of the Workstation Edition; 0 of
  3 449 815 040 thread-launches not right on each over 1 … 8 cycles) and only from stall count 2 when the SETTER carries
  the flag (at 1: 0 of 168 cells right, every thread-launch not right; at 2: 168 of 168 — on each card). In every probe
  kernel the flag stands on the setter and on no other word; the waiting word carries none. The row's basis of
  2026-11-10 said the same of four setters on one card model ("setter with yield at S01 and its waiter next = every
  thread wrong"). The yield flag on the WAITING word one cycle behind a setter is not measured. Each row quotes the
  setter, the waiting word and the first reader as the probe kernel prints them: thirteen setters are waited by their
  first reader (`LDS.128` by a reader of its third register), `LDG.E` by a word that does not read, its reader one cycle
  behind that word. `wait_forms` — three forms of a set of producers on one write barrier in front of one wait, each
  right in every measured cell on both cards, each with a control that is not right in every thread-launch: the FIRST
  reader word behind the wait is `ISETP.GE.AND` of a guarded load's register into ANOTHER predicate, with the third write
  of the set's own predicate one cycle in front of the waiting word (48 of 48 cells); the first reader word is
  `ISETP.GE.AND` of the shuffle's register into the set's OWN predicate (24 of 24); TWO waiting words on one barrier — a
  word that reads no member, then the event word `BAR.SYNC.DEFER_BLOCKING 0x0` 7 and 101 cycles behind it (24 of 24 at
  each distance). Both cards on driver 610.43.02, each with the probe alone and no power limit, the Workstation Edition
  card with its standing memory clock offset of +5000 MHz.
- **`tools/stallfloor/gen_dep_latency.py`** holds the two members — the words are the probe kernels' own, the numbers
  those of the result files the rows name — and one sentence more in the row's basis.
- **`tools/stallfloor/probe.py` 33 and 34** (nine builds of 34; selftest 5 184; old requests give the same texts — each
  build against its predecessor, the ninth against the eighth on 27 482 kernel texts of 895 requests): version 33 — the
  three forms of the uniform-branch diagnostic (`gen` refuses a batch that holds a uniform branch closer than 9 cycles
  behind the producer of its predicate unless `PROBE_BRAU_BELOW9=diagnostic` is set; in no result file); version 34 —
  kind `ord`: the sets of producers on one write barrier as cubit's own builds lay them out (the letters `L`, `i`, `N`,
  `Y`, `x`, `r`; the fields `"rbar"`, `"wait": "front"`, `"preader"`, `"pthird"`, `"reader": "gsts"`, `"sguard"`,
  `"sreader"`, `"waitword"`, `"wdist"`) and the diagnostic of the wait behind ONE producer, with the yield flag on the
  producer (`"yield": "set"`) or without. README: two kind rows, three result rows.
- **Result files** (`tools/stallfloor/`): `probe_sm120_20261113_b71.json`, `_b72.json` (a card of the Server Edition);
  `probe_sm120_20261118_b71_ws_<card>_alone.json`, `_alone_2.json`, `_b72_ws_<card>_alone.json` (a card of the
  Workstation Edition; `_alone_2` is a second run of the batch `_b71` with its two requests that hold a named-barrier word);
  `probe_sm120_20261118_b74.json`, `_b75.json` and their `_ws_<card>_alone.json` files. The same verdict in 4 016 of
  4 020 cells of `_b71` and `_b72` (every measuring cell the same on both cards; the four are three cells of a replay that
  measures no pair and one cell of a control without barrier and wait), the same verdict and count in 66 of 66 cells of
  `_b74` and in 246 of 246 of `_b75`. Each file's `conditions` carries the card's state (`memory_clock_offset_mhz`,
  `card_state`).

## Unreleased — 2026-11-18 (`CUBIT_DEP_CELLS_GUARD=1|all`, a switch of the dump `CUBIT_DEP_CELLS` alone: the cell kind `guard-settled` — the read that rests solely on a wait carried by a word under a guard; without the switch the dump and every schedule are what they were)

- **`CUBIT_DEP_CELLS_GUARD=1`** (with `CUBIT_DEP_CELLS=<file>`; read-only, on a schedule cubit builds and on a frozen
  listing alike): one more line of the dump per read of a scoreboarded result that carries no bit of the producer's
  write barrier in its own wait mask and stands behind waiters of that barrier that are ALL under a guard —
  `"kind":"guard-settled"`, `"role":"guarded"`, `prod` the word that arms the barrier, `cons` the reader, `via` the
  first guarded word that waits the barrier between them, `have` the tightest issue distance producer → reader over the
  paths on which only guarded words wait between them, `need` 0 (no row of the table asks for a distance here). Such a
  read is covered by the wait only if a wait carried by a word whose guard is false is honoured (ptxas's practice, the
  ground of `CUBIT_GUARDED_READER_SETTLES`); otherwise it rests on the distance.
- **`CUBIT_DEP_CELLS_GUARD=all`** adds every other read of such a result as `"kind":"barrier-read"` with its cover in
  `role`: `own` (the reader waits the barrier itself), `unguarded` (a word under no guard waits it between them),
  `none` (no word waits it between them), `bare` (the producer is a word the scheduler would scoreboard and the text
  gives it no write barrier). One line per (producer, reader, cover), with the tightest distance of the paths that
  give the reader that cover. Two schedules of one text arm different words; under `all` the dump of each names the
  same pairs, so the distance the other schedule gives a pair is one lookup whatever its cover is there.
- **What it is for:** a counter of the `guard-settled` reads of a schedule whose distance is below the distance
  ptxas's schedule of the same text gives the pair. Until now the dump had a distance cell for a producer of a fixed
  latency only; the readers of a load had none.
- **What it reads** (static counts; the operand sets of `CUBIT_SYNC_CLASSES=1`; FC1 | FC2 | the r33 form of FC1 —
  served are FC1 and FC2): the same 2 808 | 1 081 | 2 768 pairs in every schedule of a text; in ptxas's schedule
  106 | 136 | 99 of them are `guard-settled` and 99 | 73 | 144 stand behind a load he leaves bare. In cubit's schedules
  without the wait policy (the dependency-aware scheduler, also with the table's stalls behind memory words and with
  the lowering pass) 5 | 2 | 5 reads are `guard-settled`, each of them `guard-settled` in ptxas's schedule too, and
  none stands below his distance of the same pair. Under `CUBIT_WAIT_POLICY=1` 170 | 17 | 81 are, and 133 | 5 | 39 of
  them stand below ptxas's distance of the same pair (59 | 5 | 34 of the 170 | 17 | 81 behind a load he leaves bare).
  No card has ranked a schedule by this count.
- **How it walks** (`src/guard_cells.rs`): behind every word that arms a write barrier and writes a register, the
  paths of the flow graph the dump's other cells stand on, in order of distance, with the scheduler's operand sets. A
  register is followed until a word under no guard rewrites it; a path ends back at the producer; a `DEPBAR` waits
  its scoreboard; a waiter whose guard is the pending result itself counts as a word under no guard. A value that is
  neither `1` nor `all` is refused; an empty value and `0` are no switch.
- Tests: `tests/guard_settled_cells.rs` (9, through the binary: the cell behind a guarded waiter and none behind an
  unguarded one, two paths, no waiter, a bare load, cubit's schedule under `CUBIT_GUARDED_READER_SETTLES=1`, cubit's
  default behind a guarded overwriter — the reader behind it carries no wait —, the dump and the cubin without the
  switch byte for byte, the refused value).

## Unreleased — 2026-11-13 (`CUBIT_LOAD_COVER=1`: the vendor's SHARING at the colouring — a shared load without a free scoreboard joins the load in front as ONE set with ONE wait; the read barrier of a `SYNCS.ARRIVE` in front of a backward branch is waited where its scoreboard is armed again; a card has read FC2's stage loop under the switch inside the vendor's frame — 0.054 ± 0.017 % behind ptxas's build where its base stands 0.190 ± 0.018 % behind: cubit is still behind on FC2; without the switch nothing changes)

- **Why.** With its three clauses the switch gave FC2's stage loop the vendor's 17 bare loads, not his sets: his set
  of five in the ninth stage (`[W4] LDS R89 ; [R5:W4] LDS.U16 R14 ; [W4] LDS.64 R48 ; [W4] LDS.64 R10 ; [W4] LDS R87
  ... [B4] QMMA ... R89`) came out as one load alone and a set of four, so the bare `LDS.U16` in front of it stood
  under another cover than his. Who kept a scoreboard from the first stage was the read barrier of the loop's last
  `SYNCS.ARRIVE`: by paths it lives through the backward branch up to the load that rewrites its address register at
  the loop's top, 88 words — a long use, coloured first, on scoreboard 0 over the whole first stage — and
  `CUBIT_WAIT_POLICY=1` moves its wait onto the branch only behind the colouring.
- **The set** (`scheduling_pass::load_cover`, at the colouring): a word's read barrier takes its scoreboard in front
  of its write barrier; a shared load that then finds no scoreboard free joins the shared load in front of it that is
  still in flight — one use, ONE wait on the first reader of any of its loads; the readers behind that word do not
  wait again and the scoreboard is free behind it.
- **The arrive** (`scheduling_pass::arrive_split`): the read barrier of a `SYNCS.ARRIVE` whose first branch behind it
  jumps back is coloured over its part behind the arrive — it holds its scoreboard up to the overwriter behind the
  branch, which waits it (`[B0] LDS.64 R68`). On each path through the branch the first word of the straight head
  that arms that scoreboard again waits it first (`[B0:W0] S2R R75, SR_CgaCtaId`); a head that waits the scoreboard
  before arming it needs nothing; a head that does neither keeps the policy's wait on the branch.
- **What it gives (static).** FC2's stage loop inside the vendor's own frame: his wait bits, read barriers and write
  barriers on 458 of its 460 words (the two that differ are the place of one wait — the read barrier of another
  arrive, which he waits on a branch and cubit on the overwriter); 17 bare loads, 13 in his three sets, 42 alone; 58
  wait bits as his 58. What still differs there is cubit's own: 90 stall counts (sum 1 192 against 1 175) and 45
  yield flags. cubit's own schedules of the three served texts move 224 | 143 | 417 control words against
  `CUBIT_WAIT_POLICY=1` alone (FC1 | its r33 form | FC2) — most of them scoreboard numbers, which follow the order of
  the colouring; stall counts on 2 | 2 | 3 words, no yield flag. `CUBIT_VERIFY`'s plain view counts no more than
  under the policy alone: broken WAR 8 | 2 | 0 (unchanged), recycle-stale 53 | 44 | 111 against 68 | 76 | 159. No
  word that sets a write barrier with the yield flag has its first wait one issue cycle behind it.
- **What a card says — cubit is still behind ptxas on FC2.** The text that ran: the served FC2 with the vendor's own
  control codes on every word outside the stage loop, and the loop's 460 words, its 72 shared loads among them,
  scheduled by cubit under `CUBIT_WAIT_POLICY=1 CUBIT_LOAD_COVER=1`. Its base: the same frame with the loop under
  the policy alone and the vendor's 72 load words carried over by hand. **Numbers of record** (the full form: both
  load orders, 1 200 pairs an order at 4 096 rows; one card model, free of its power limit; every call's result
  compared and identical; each text against ptxas's own build): the text reads fc2 0.054 ± 0.017 % ABOVE ptxas's
  build (0.31 ± 0.09 µs on his 571.15 µs) and the span of the call 0.025 ± 0.009 % above; its base 0.190 ± 0.018 %
  and 0.076 ± 0.009 % above in the same block; the text minus its base −0.78 ± 0.11 µs a call. The loop as the
  allocator writes it under the switch brings home 0.72 of the base's shortfall and is not level with ptxas. With
  fewer rows the text is not told apart from ptxas's build (fc2 −0.040 ± 0.057 | −0.043 ± 0.133 | +0.008 ±
  0.037 % at 2 048 | 1 024 | 256 rows): what is left stands in the per-row part between 2 048 and 4 096 rows. A
  ranking in front of it (one block in one load order, a shorter form) had read the same: 0.053 ± 0.020 % above
  ptxas on fc2, the text minus its base −0.83 ± 0.12 µs. cubit's own schedule of the WHOLE text under the switch
  has gone to no card.
- **Not known.** Why the loop is still behind: inside it cubit's stall counts and yield flags are its own (the 90
  and 45 words above). Both sentences are the vendor's practice in this kernel: a set of five shared loads of three
  widths with a read barrier on its second load, and an arrive's operand released by the wait of a word that arms
  the scoreboard again, are not shapes a probe has measured — one text that holds them has read every result right
  on one card model, which is no law. The power limit; another card model. The entry below counts the three
  clauses alone (30 | 35 | 97 control words; 12 loads in three sets, 43 alone); a schedule under the three clauses
  alone has gone to no card.
- `tests/load_cover.rs` (7 tests; the two new ones fail on the switch with its three clauses alone): a row of four
  loads behind four wide loads in flight is ONE set with ONE wait and the read barrier of its second load on the last
  free scoreboard; in a loop that ends in an arrive and the backward branch, the special-register word at the loop's
  top waits the arrive's read barrier and arms the scoreboard, the load behind the branch waits it, the branch does
  not.

## Unreleased — 2026-11-13 (`CUBIT_LOAD_COVER=1`, opt-in: the vendor's form of a shared-memory load — a load under the wait of a younger load carries no barrier; static, no card has read a schedule under it; without the switch nothing changes)

- **`CUBIT_LOAD_COVER=1`** (honoured only together with `CUBIT_WAIT_POLICY=1`; KNOWN_ISSUES A57): the memory pipe of a
  thread delivers in issue order, and ptxas lets ONE wait on a younger shared load stand for the older ones in front
  of it. Three clauses in `reallocate_barriers`, each in front of the colouring — a use that is dropped takes no
  scoreboard, so the loads that keep one share less:
  1. a shared load (`LDS`, `LDS.64`, `LDS.U16`) carries no write barrier when the wait of a younger shared load stands
     at or in front of each of its own first readers: the load is BARE and no word waits for it;
  2. no read barrier on the base of a shared load that a younger shared load rewrites — the clause of
     `CUBIT_WAIT_POLICY` for a plain `LDS`, here also for `LDS.64` and `LDS.U16` on either side; the younger load keeps
     4 issue cycles (`sync_class::SHARED_LOAD_BASE_HOLD`);
  3. of the shared loads off one base register that the same word rewrites, the youngest carries the read barrier.
  Every load in question is unguarded and stands with its cover and its readers on one straight line of the text. No
  stall count and no yield flag moves; a hand-scheduled word is not touched.
- **Where it comes from: the vendor's schedule, read load by load.** In the stage loop of the served FC2 kernel (460
  words, 72 shared loads) ptxas leaves 17 loads bare, keeps 13 in three sets on one scoreboard and 42 alone. One
  sentence names his bare loads on all 102 shared loads of the kernel that have a reader and names no other: a load
  is bare exactly when a younger shared load, issued in front of its first reader, has its own first reader at or in
  front of that word. cubit under `CUBIT_WAIT_POLICY=1` gave every one of the 72 a scoreboard —
  34 of them in nine shared sets, 12 read barriers, and one load that waits four scoreboards before it rewrites the
  base register of six loads in flight.
- **What moves under the switch** (cubit's schedules of the three served texts under `CUBIT_WAIT_POLICY=1`; FC1 | its
  r33 form | FC2): 30 | 35 | 97 control words — write barriers 14 | 14 | 45, read barriers 8 | 13 | 16, wait bits on
  8 | 12 | 45 words — and nothing else. FC2's stage loop: 17 bare loads, the vendor's 17 load for load, each under his
  own covering load waited at his own word; 12 loads in three sets (his two sets of four; his set of five is a set of
  four and one load alone); 43 alone; 3 read barriers on the loads (his 3); no load word waits. With the vendor's
  control codes around it, that loop differs from the schedule with his load words carried over in 51 control words:
  scoreboard numbers, the one split set, 18 stall counts of the same sum and 4 yield flags. In FC1 and its r33 form 3
  loads become bare (the vendor has 15 | 23 bare there: guarded loads and loads across a branch, which this clause
  leaves alone).
- **Not known — and the reason the switch is for exploration:** no card has read a schedule under it. What silicon
  has measured of the form is clause 1 in its simplest shape (ONE bare load under ONE younger load, the base not
  rewritten, no read barrier, no other word on the cover's scoreboard). The shapes of the served kernel beyond it —
  several bare loads under one cover, several covers, the base rewritten on the way to the reader, a bare `LDS.U16` —
  and clauses 2 (for `LDS.64` / `LDS.U16`) and 3 are the vendor's practice in that kernel, not a measurement. Why the
  vendor shares a scoreboard where he does is not read. cubit's verifier knows a producer by its write barrier: the
  reader of a bare load is not checked by `CUBIT_VERIFY`.
- `tests/load_cover.rs` (5 tests; four fail without the change, the fifth is their control): a load under the wait of
  a younger one is bare; the base of an `LDS.64` rewritten by a younger `LDS.64` carries no read barrier; of two loads
  off one base the younger carries it; the variable alone changes nothing; and the control — a load read in front of
  every younger load, and a guarded load, keep their barrier.

## Unreleased — 2026-11-13 (`CUBIT_YIELD_HOLD=1n|2n`, opt-in: the rule of `CUBIT_YIELD_HOLD` in the nests alone — the natural loops that hold no tensor word; the values 1 and 2 and every schedule without the switch are what they were)

- **`CUBIT_YIELD_HOLD=<n>n`**, `1n` or `2n` (honoured only together with `CUBIT_SYNC_CLASSES=1`; KNOWN_ISSUES A56): the
  word `CUBIT_YIELD_HOLD=<n>` names gives the yield flag up only where it stands in a NEST — a natural loop that holds
  no tensor word. A word in no loop, the frame of a loop that holds a tensor loop and the tensor loop keep their flags.
  No stall count, wait or barrier moves; a hand-scheduled word is not touched.
- **Natural loops, not the text's layout** (`scheduling_pass::nest_words`): a loop is named by a branch to a word that
  dominates it and holds every word that reaches that branch without passing its target, so a loop's out-of-line block
  is the loop's wherever the text puts it and the words between the two are not. The values 1 and 2 keep naming the
  tensor loop by the innermost backward branch around a tensor word.
- **Where it comes from: a card.** Rankings — one block in one load order on each form; 4 096 rows; one card model,
  free of its power limit; every call's result compared — with the flag taken off the rule's words of ONE region and
  nothing else changed, each against the schedule with its flags (the served FC1 | its r33 form): off the 262 | 261
  words of the nests 2.71 ± 0.11 | 6.66 ± 0.11 µs a call faster, where the whole rule (955 | 979 words) read
  2.54 ± 0.10 | 6.27 ± 0.12 in the same blocks; off the 158 | 157 words in no loop nothing (0.07 ± 0.10 faster |
  0.08 ± 0.11 slower); off the 535 | 561 words of the frame around the tensor loop 0.21 ± 0.10 | 0.63 ± 0.11 µs
  SLOWER. The rule's whole gain stands in the nests; against ptxas's own build the schedule with the nests' flags off
  read 0.290 ± 0.014 % | 0.719 ± 0.015 % below, the whole rule's 0.270 ± 0.014 | 0.675 ± 0.015.
- **What moves under the new values:** in cubit's schedule of the three texts (`CUBIT_WAIT_POLICY=1`) 220 | 214 |
  191 words give up the flag at `1n` and 262 | 261 | 231 at `2n` (FC1 | its r33 form | FC2 — served are FC1 and FC2; the
  r33 form of the FC1 kernel stands in the image under a key that is switched off as served) and nothing else moves; in
  FC1 and its r33 form they are words the value without `n` takes as well, and the schedules under `2n` are byte for
  byte the two schedules the card ranked; in FC2 30 of them stand in a loop behind the tensor loop that the values 1
  and 2 leave alone because the text's layout puts it inside a backward branch around tensor words. Under the values 1
  and 2 and without the switch every schedule is byte for byte what it was.
- **Numbers of record** (the full form: both load orders, 1 200 pairs at 4 096 rows; one card model, free of its
  power limit; every call's result compared; the schedule cubit writes under `CUBIT_WAIT_POLICY=1 CUBIT_YIELD_HOLD=2n`
  against ptxas's own build of the kernel): the served FC1 reads fc1 0.287 ± 0.011 % and the span of the call
  0.139 ± 0.009 % below; its r33 form 0.721 ± 0.014 % and 0.372 ± 0.010 % below ptxas's build of that form. In the
  same blocks the schedule under the value `2` — the whole rule — read 0.252 ± 0.011 % | 0.666 ± 0.013 % below: the
  nests alone are the better schedule at 4 096 rows, by 0.034 ± 0.011 | 0.055 ± 0.013 points of fc1. At the lower
  row counts (200 pairs) the two are not told apart: 2 048 rows +0.034 ± 0.028 | −0.036 ± 0.028 points (the nests'
  schedule minus the whole rule's), 1 024 rows −0.014 ± 0.036 | +0.006 ± 0.035, 256 rows −0.007 ± 0.028 |
  −0.014 ± 0.028. The untouched FC2 kernel behind the changed FC1 reads 0.6 – 0.9 µs a call slower than behind
  ptxas's FC1 (the span has it in); why is not known.
- **Not known:** FC2 under it; the power limit; another card model; why a yield costs in a loop without a tensor
  word and pays around one.
- `tests/yield_hold.rs` (5 tests; the new one fails without the change): under `1n` and `2n` the nest's words give up
  the flag, the frame's words in no loop and around the tensor loop keep it where the values 1 and 2 take it, nothing
  else moves. Two unit tests of `nest_words` (`src/scheduling_pass.rs`): the nests are the loops that hold no tensor
  word; a nest holds its out-of-line block wherever the text puts it.

## Unreleased — 2026-11-13 (`CUBIT_YIELD_HOLD=1|2`, opt-in: outside the tensor loops a datapath word that sets no barrier gives up the yield flag at stall 1, or 1 and 2 — measured on the served FC1 and its r33 form as cubit lays them out; without the switch nothing changes)

- **`CUBIT_YIELD_HOLD=<n>`**, n = 1 or 2 (honoured only together with `CUBIT_SYNC_CLASSES=1`; KNOWN_ISSUES A55): on
  the schedule the stall passes leave, in front of the OPEX law, a word that carries the yield flag at a stall of
  1 ..= n, sets neither a write nor a read barrier, carries no `.reuse` operand, whose opcode ptxas has without the
  flag at stall 2 on a word that sets no barrier (41 opcodes, the tensor words left out) and that stands in no
  tensor loop gives the flag up. A tensor loop is the innermost resolved loop around a `QMMA`, `HMMA`, `IMMA` or
  `DMMA`. No stall count, wait or barrier moves; a hand-scheduled word is not touched.
- **Where it comes from: a card, not ptxas.** He carries the flag on almost every stall-1 word. The served FC1 as
  `CUBIT_WAIT_POLICY=1` builds it was read with the flag taken off sets of words and nothing else changed (4 096
  rows; one card model, free of its power limit; one block, one load order; every call's result compared): off the
  qualifying words outside the tensor loop at stall 1 (876) 2.19 ± 0.10 µs a call faster, at stall 1 and 2 (944)
  2.47 ± 0.10; on today's table (955 words — the schedule the switch builds) 2.57 ± 0.15 µs faster than without and
  0.27 % below ptxas's own build; off the 223 qualifying words of the tensor loop as well, 11.07 ± 0.14 µs slower
  than without those. In the full form (both load orders; one block) the schedule the switch builds reads fc1
  0.276 ± 0.023 % and the span of the call 0.118 ± 0.017 % below ptxas's own build at 4 096 rows; at 2 048 rows and
  below it reads like the kernel's best schedule without the rule — the gain is of 4 096 rows alone. The r33 form
  of the kernel under the switch reads fc1 0.652 ± 0.024 % and the span 0.336 ± 0.018 % below ptxas's own build of
  that form (full form; one block). Both halves of the rule stand on those two forms of one kernel, as cubit lays
  their frames out; off the same class of words in a schedule of FC2 whose frame is ptxas's own the flag bought
  nothing (0.01 ± 0.11 µs a call at 4 096 rows; one block, one load order) — on FC2 the rule gains nothing. A
  ranking on each form (one block in one load order; the flag taken off by hand) then separated the kernel from
  the author of the frame: with the rule's flags off ptxas's OWN frame of FC1 | its r33 form the schedule read
  1.19 ± 0.14 | 4.77 ± 0.15 µs a call faster than with them — the kernel decides; cubit's frame under the rule
  stayed the faster of the two (by 0.35 ± 0.10 | 2.34 ± 0.11 µs). In the same rankings one stall cycle more on
  the rule's stall-1 words, without the flag, was not seen (0.10 ± 0.10 slower | 0.14 ± 0.11 faster), and the flag
  on them at a stall of 2 cost 1.26 ± 0.10 | 1.41 ± 0.11 µs where the schedule without the rule — the flag on them
  at a stall of 1, and on the rule's stall-2 words — costs 2.43 ± 0.10 | 6.14 ± 0.11: the rule's time is the time
  of the yield flag, not of a stall cycle.
- **What moves under the switch:** in cubit's schedule of the three texts (`CUBIT_WAIT_POLICY=1`) 882 | 897 | 587 words
  give up the flag at n = 1 and 955 | 979 | 643 at n = 2 (FC1 | its r33 form | FC2 — served are FC1 and FC2, the r33 form
  is not) and nothing else moves; ptxas carries the
  flag on 914 | 937 | 600 of the latter, so the words whose flag differs from his rise 148 → 1021 | 145 → 1040 | 108 → 665. Without the switch every schedule
  is byte for byte what it was.
- **Not known:** whether the rule holds on FC2 as cubit lays it out, at the power limit, on another card model;
  why a yield costs in the frame and pays in the tensor loop, and why its price falls with the stall count.
- `tests/yield_hold.rs` (4 tests; 3 fail without the change): the flag off the frame's words; nothing else moved; the
  tensor loop and the barrier setters as they were; the variable alone, a value that is no switch, the default path
  and an author's schedule untouched. Five unit tests of `apply_yield_hold` and `tensor_loop_words`
  (`src/scheduling_pass.rs`).

## Unreleased — 2026-11-13 (the sm_120 dependency table: sixteen cells of eleven pairs on a uniform register, measured on two card models; the verifier's census of the uniform datapath)

- **`tables/dep_latency_sm120.json`: fourteen new cells and two lowered ones** (KNOWN_ISSUES A54; read only under
  `CUBIT_SCHED2_LAT=sm120` — the default path does not read the table and is byte for byte what it was): `UIADD3` → `ULEA` (roles `u0`, `u2`) 4; `UMOV` → `ULEA` (`u0`, `u2`) 2; `ULEA` → `ULEA` (`u0`, `u2`) 4; `ULEA` → `LEA` (`u2`) 6; `ULEA` → `IADD3` (`u2`) 6; `ULEA` → the uniform base of `STS` (`u0`) 9; `VOTEU` → `FLO` (`u1`) 2; `VOTEU` → `POPC` (`u1`) 3; `USHF` → `ULOP3` (`u3`) 4; `ULOP3` → `USHF` (`u0`, `u1`) 4; `UMOV` → `UIADD3` (`u0`, `u1`) 2, where the global floor had clamped the cell to 4.
  Each is ptxas's census minimum; `tools/stallfloor/probe_sm120_20261113_b63.json` and its `_ws_` file read every one of
  these pairs right from its floor on — at or below the cell — on a Server Edition card and on a Workstation Edition card.
- **The verifier's census** (`tools/stallfloor/uniform_pairs_census.py` → `census_pairs_uniform_sm120.json`): the census
  pairs are mined from the certified operand sets, which do not know `ULEA`, `USHF` or the uniform result of `VOTEU`; the
  same frozen modules read by `CUBIT_DEP_VERIFY` give ptxas's smallest distance of every pair on a uniform register that
  stands below a default or a clamped cell, per set of roles the register has in the consumer (28 519 pairs, 268 classes).
- **`gen_dep_latency.py`:** `MEASURED_MIN_CELLS` reads a pair's minimum from that census where the census pairs have no
  row, checks every probe file of an entry (both card models, every request named), and stops when the cells of a pair
  would put a role set of the verifier's census below ptxas's own minimum for the set. That check keeps `UMOV` → `USHF`
  and `UMOV` → `ULOP3` (in place) of the same batch at the default: their cells would price a form ptxas keeps farther
  apart (`USHF.L.U32`: 6; `ULOP3.LUT` without the third source: 12) at 2. The table is the generator's output byte for byte.
- **What moves under the opt-in:** in cubit's schedule of the three texts (`CUBIT_WAIT_POLICY=1`; FC1 | its r33 form |
  FC2 — served are FC1 and FC2, the r33 form is not) 26 | 26 | 16
  control words; the stall sum 8 574 → 8 443 | 8 541 → 8 410 | 7 072 → 6 979 (ptxas 8 404 | 8 354 | 7 003); the words at a
  stall of 12 or more 114 → 102 | 116 → 104 | 76 → 66. `CUBIT_DEP_VERIFY` finds nothing in the three. No card has seen
  the moved schedules.
- `tests/sync_classes.rs`: four of its seventeen `sched2` pins (the fixtures built with `CUBIT_SCHED2=1
  CUBIT_SCHED2_LAT=sm120` and no other switch — `mbar_init`, `bulk`, `sync_probes`, `operand_hold`) hold a pair that has a
  cell now; their listings and cubin pins are re-written. None of the seventeen `default` pins moves.
- `src/dep_stall.rs`: the two unit pins of the bundled table's pair cells 535 → 549. `tests/uniform_pair_cells.rs`
  (6 tests; with the census file in place the two new ones fail on the parent): every cell of the batch against ptxas's minimum and both result files;
  no role set below ptxas's own minimum; the two pairs that stay at the default; cubit's schedule of a constant into
  `ULEA` in place (2) and of `ULEA` into `LEA R, R, UR` (6), and the verifier's reading of the pair one cycle closer.

## Unreleased — 2026-11-12 (the sm_120 dependency table: a pair on a uniform register takes ptxas's census minimum once its floor is measured — the first cell, `UMOV` → `MOV R, UR` = 2)

- **`tables/dep_latency_sm120.json`: one new cell, `UMOV` → `MOV` (role `u1`) = 2** (KNOWN_ISSUES A52; read only under
  `CUBIT_SCHED2_LAT=sm120` — the default path does not read the table and is byte for byte what it was). The pair was
  priced by `defaults.uniform` = 13: the census has it 751 times but only 4 times at its minimum of 2, below the
  dense-cell rule. `tools/stallfloor/probe_sm120_20261111_b46.json` and its two `_ws_` files read the form
  `UMOV UR, imm` → `MOV R, UR` right from 1 issue cycle on a Server Edition card and on a Workstation Edition card
  alone and at its power limit. The cell is ptxas's minimum, not the floor: cubit does not stand closer than ptxas
  ever does.
- **The rule, for the pairs that follow:** a pair on a uniform register without a dense cell takes ptxas's census
  minimum as its cell only where a probe measured its floor at or below that minimum on both card models
  (`tools/stallfloor/gen_dep_latency.py`, `MEASURED_MIN_CELLS`: the generator reads the census row and the result
  files and refuses an entry they do not carry). In ptxas's schedules of the served FC1 | its r33 form | FC2, 29 | 29 |
  27 word pairs of 17 such classes stand below the default at 2 … 11 issue cycles where cubit's schedule stands at
  13 … 15; 16 classes wait for their floors.
- **What moves under the opt-in:** `UMOV UR4, 0x400 ; MOV R26, UR4` is scheduled 2 issue cycles apart with the yield
  flag kept (it was 13, and a stall of 12 … 15 cannot carry the flag); in cubit's schedule of the three texts
  (FC1 | its r33 form | FC2 — served are FC1 and FC2, the r33 form is not) 6 | 4 | 2 control words, the stall sum
  −32 | −31 | −22 cycles. `CUBIT_DEP_VERIFY` reads ptxas's own distance on the
  pair as no finding and one cycle closer as a finding against the cell. No card has seen the moved schedules.
- **The generator carries the `CS2UR` rows:** the cell `CS2UR` → `IADD` (role `u2`) = 6 and the `CS2UR` entry of
  `producer_forms` had been written into the table only; `gen_dep_latency.py` writes them now (`WRITTEN_CELLS`,
  `PRODUCER_FORMS`), and the table is its output byte for byte again (the command in `tools/stallfloor/README.md`).
  The same for the sentence of the cell `ISETP` → `ISETP` (role `p`), whose pair row names the measurement that
  superseded it (`SUPERSEDED_SILICON`; a row with that key and no sentence stops the generator).
- `tests/uniform_pair_cells.rs`: the cell against the census row and the three result files; cubit's schedule of the
  pair; the verifier's reading of an author's schedule; the default path.

## Unreleased — 2026-11-13 (the dependency table's cell `ISETP` → `ISETP` p and the old pair `isetp_isetp` name the measurement: a prohibition below 5 on two card models)

- **Documents only: no cell and no number of `tables/dep_latency_sm120.json` moves.** The cell `ISETP` → the predicate
  input of `ISETP` (5, ptxas's census minimum) carried the string `floor d0 S01` of the pair `isetp_isetp` of
  `tools/stallfloor/stall_floors_sm120_20261110_pairs.json` — a pair that measured nothing: its consumer is true
  whatever the predicate holds. The measurement is `tools/stallfloor/probe_sm120_20261112_b61.json` and its two `_ws_`
  files (a card of the Server Edition; a card of the Workstation Edition alone and at its 400-W limit): four requests
  on six grids each — the `AND` and the `OR` form of the consumer, without and with the yield flag —, the binding floor
  5 in every one. At 1 … 3 issue cycles 0 of 220 753 920 thread-launches are right in each of the three files; at 4
  issue cycles 0 | 1 920 | 7 264 of 73 584 640 (the Server card | the Workstation card alone | at its limit);
  from 5 every one is: **a prohibition below 5 on two card models**, equal to the cell, no cycle to spare. The cell's
  `silicon` string says so; the pair's row in the old file carries `floor_d0` 5 and a key `superseded`, and the raw
  rows of the old probe (`isetp_isetp_d0` … `_d2` = 1 and their counts) stay as the record of what it returned.

## Unreleased — 2026-11-12 (`CUBIT_WAIT_POLICY=1`, measured: the policy does not carry from FC1 to its r33 form)

- **No code change — a limit of the opt-in switch, measured** (KNOWN_ISSUES A51; one card model, the state free of the
  power limit, 4 096 rows, bits identical). With ptxas's control words kept on every word outside the consumer loop and
  the loop scheduled under the switch, the served FC1 reads −0.10 … −0.12 % against ptxas (two blocks), and its r33
  form **+0.17 %** (one block) — 0.19 points above the hand-made text of that kernel, which stands equal with ptxas in
  the same block (the −0.07 % in the section below was one earlier block, at the edge of its interval). cubit's own
  schedule of the whole FC1 text under the switch reads −0.05 % (two blocks).
- The two loops of the r33 form differ in nine control words, all at the scale loads, where the third clause regroups
  them. The switch is a policy for FC1's consumer loop: a schedule it builds for another kernel has to be measured
  before anything is said about its speed.
- **Measured since (2026-11-13): which of the nine control words cost on the r33 form — none** (KNOWN_ISSUES A51). The
  hand-made text's loop inside ptxas's schedule of the rest of the kernel reads +0.14 % against ptxas (+0.138 ± 0.026,
  one block), like the switch's loop there (+0.16 % in the same block) and 0.21 points above the hand-made text
  itself, whose schedule outside the loop is cubit's. The loss is not made at the scale loads; clause (3) is not
  changed. Which words outside the loop carry it is open. No code change.

## Unreleased — 2026-11-12 (`CUBIT_WAIT_POLICY=1`: a reader waits both guarded producers that may have written its register)

- **A fourth clause of the opt-in switch** (KNOWN_ISSUES A50; without `CUBIT_WAIT_POLICY=1` nothing changes, and the
  three older switches alone give the schedule they gave). `@!P4 LDC.64 R20 ; @!P4 IADD.64 R18, R18, R20 ; … ; SEL R20,
  … ; … ; @!P0 LDC.64 R20 ; @!P0 IADD.64 R18, R18, R20` (the store epilogue of the served FC1's r33 form): a producer
  under a guard may not write, so the upper register stays the first load's past the second one, and the second reader
  waited the second load's scoreboard only — for the first load it rested on the wait of a word under another guard
  (the switch lets the first reader settle a scoreboard, guarded or not). The reader now waits both scoreboards
  (`cfg_flow::Cfg::stacked_guarded_readers`: a walk behind every guarded scoreboarded producer that keeps a register
  past guarded writers and ends at an unguarded word that waits the scoreboard). Only waits are added, behind the
  colouring: no scoreboard number moves.
- **What it changes on the served kernels' text:** ONE control word of 3 040 on the r33 form (that reader: the place
  where the hand-made text has its wait too; that text read −0.07 % in one block and equal with ptxas in a later one
  — the section on A51 above), one of 2 576 on FC2 (`@P0 LDG.E.CONSTANT R30` in the front end), none of 3 048 on FC1.
  The schedule cubit builds by itself has not been on a card.
- `tests/wait_policy.rs` (a fourth test; it fails without the clause).

## Unreleased — 2026-11-12 (`CUBIT_WAIT_POLICY=1`, opt-in: where the waits of an nvcc-shaped kernel stand — no word waits behind a young result that it does not read)

- **One switch for the wait placement that a search with silicon in the loop kept on the consumer loops of the served
  MoE kernels** (KNOWN_ISSUES A49; honoured only with `CUBIT_SYNC_CLASSES=1`; default off — without it nothing changes).
  cubit's schedule of the vendor's own text of those kernels was slower than ptxas's of the same text, and what
  carried the difference was neither the stall sum nor the yield flags but the waits that BLOCK: a word waiting a
  scoreboard on which a young result is armed that the word does not read. The switch contains the three older ones —
  `CUBIT_SB_SHARE=1`, `CUBIT_GUARDED_READER_SETTLES=1`, `CUBIT_MMA_SRC_RB=0` — and adds three clauses behind the
  colouring (the scoreboard numbers of that allocation stay):
  - no read barrier on the base of a plain shared load that a younger plain shared load rewrites (`LDS R151,
    [R153+0x3300] ; LDS R153, [R153+0x3320]`: the last load off a base no longer waits the loads in front of it); the
    younger load keeps 4 issue cycles, an operand hold (`sync_class::SHARED_LOAD_BASE_HOLD`);
  - the read barrier of a `SYNCS.ARRIVE` whose address register a scoreboarded producer rewrites is waited by the
    branch in front of the overwriters, ptxas's place;
  - a scale load — a plain shared load whose first readers are tensor instructions — does not stay on a scoreboard
    on which another kind of use has a waiter inside the run of scale loads: it joins the scoreboard of the nearest
    scale load, one set in front of one wait.
- **Measured** (one card model, the state free of the power limit, 4 096 rows, bits identical; the clauses made by
  hand on the frozen listing): the served FC1's consumer kernel +15.9 % against ptxas with the stalls lowered, +2.0 %
  with the three older switches, **−0.03 % with the clauses — at ptxas, the difference inside what the instrument
  resolves**; its r33 form −0.07 % in that block (a later block: equal with ptxas — the section on A51 above). The
  schedule cubit builds by itself under the switch differs from the measured text in 13 control words of 3 048 (14
  of 3 040 on the r33 form) and had not been on a card when this was written.
- `tests/wait_policy.rs` (three tests; all three fail without the clauses). No production build sets the switch.

## Unreleased — 2026-11-12 (pull-request pair cubit #9 + blackwell-isa #6 of the B300 lane: the sm_103a `stallfix` section v3 — measured floors — with its test and the five rule keys it needs)

- **Tables vendored from blackwell-isa `8ce9074`: the `stallfix` section of `sm103a.json` is v3** — floors measured on
  B300 with the stall-floor harness of `tools/stallfloor` ported to sm_103a: 42 paths, each at d0 / d1 / d2 for S00..S15,
  655 360 thread-runs per kernel, four nights (2026-11-07, -09, -10, -11). It replaces v2, the census of 2026-08, whose
  guard floors the measurement contradicts: a predicate producer directly in front of its `@P` guard needs 13 (v2
  raised to 7) — above `cap_stall` 11, so the site is a violation unless the producer already stands at S13..S15
  without the yield flag —, with one instruction between 11 for a data consumer (v2: a violation), with two between 9
  (v2: 5). New in the section: `FSETP` and `ELECT` as predicate producers, the split `R2UR` hops (in 4, out 8 / 6 / 4),
  the data classes (IMAD 5 / 3, the FMA pipe 4 / 3, `F2FP` 4, `UMOV` free, `MUFU` scoreboard only) and two
  consumer-class rules (a vector ALU result read by an IMAD 5 / 4; an IMAD result read by an IMAD 4). No encoding row
  moves; `sm100a.json` has no section; sm120 / sm121a are untouched.
- **`src/stallfix.rs` — five rule keys and one meaning, each "no rule" unless a rule set carries it:**
  `measured_guard_d0` (it was informational: under `guard_d0_forbid` a producer already at that stall or above without
  the yield flag now passes untouched; the reason text of the violation is built from the rule set),
  `guard_d1_data_floor`, `pred_producers_op0`, `floor_alu_imad_d0` / `floor_alu_imad_d1`, `floor_imad_imad_d0` (the
  measured forms only). The sm_120 section (v4) sets neither `guard_d0_forbid` nor any of them: `cubit stallfix` on
  sm_120 text is unchanged. The pass is the `cubit stallfix` subcommand and its Python binding; the assembler, the
  scheduler and the verifier do not call it.
- **A rule set that carries `guard_d0_forbid` together with `measured_guard_d0` changes behaviour by the engine alone:**
  a predicate producer directly in front of its `@P` guard that already stands at `measured_guard_d0` or above without
  the yield flag was a violation and now passes untouched; with the yield flag, or below that stall, it stays a
  violation. One such rule set exists in the tree: the inline `v3-data` set of `tests/stallfix_v3data.rs` (sm_103a; its
  eight tests have no such site). The vendored sm_120 section sets neither key: `cubit stallfix` on sm_120 text is
  unchanged.
- Tests: `tests/stallfix_sm103a_v3.rs` (16) with the four raw result files of the measurement as fixtures
  (`tests/fixtures/stallfix_sm103a/stall_floors_*.json`; the section names their SHA-256): every floor is recomputed
  from the per-stall counts and each numeric key is held against every path it stands for. The v0..v2 tests
  (`stallfix_ss.rs`, `stallfix_v3data.rs`, one test of `stallfix_sm120.rs`) now load the v2 rule set frozen as
  `tests/fixtures/stallfix_sm103a/rules_v2.json`. `docs/POSTFIX103_STALLFIX.md` has the section "v3".
- Not in it: `cap_stall` stays 11 (the pass writes no S12..S15 on sm_103a); the scheduler's dependency rows have no
  consumer class; `PLOP3` is no predicate producer of the pass; no operand roles for `FMUL2` / `FADD2` / `FFMA2`.
  One card model (B300), one occupancy (32 CTAs × 1 024 threads); the yield flag at S12..S15 is not measured.

## Unreleased — 2026-11-12 (KNOWN_ISSUES A48 and the dependency table name the measurement of a `CS2UR` result's readers; the prohibition stands on two card models)

- **Documents only: no cell and no number of `tables/dep_latency_sm120.json` moves.** The floor 6 of a reader of a `CS2UR`
  result is `tools/stallfloor/probe_sm120_20261112_b53.json` (a card of the Server Edition: 16 requests on six grids, the
  binding floor 6 in eight of them, the high word of `IADD.64` from 5, `UIADD3` from 4, the five controls never right),
  and the same floors, request by request, on a card of the Workstation Edition alone and at its 400-W limit
  (`probe_sm120_20261112_b53_ws_2eabe5dcdba4_alone.json`, `probe_sm120_20261112_b53_ws_2eabe5dcdba4_capped.json`): a prohibition on two card models.
  KNOWN_ISSUES A48 and the `silicon` texts of the table's producer form `CS2UR` and of its cell
  `CS2UR` → `IADD` say so; A48's open point "one card model in one clock state" is closed.

## Unreleased — 2026-11-12 (`CS2UR` is a fixed-latency word: no write barrier, every reader six issue cycles behind it; the checks name a write barrier on a `CS2R` / `CS2UR` and price the pair through it)

- **A schedule bug in every recipe, the default one included, for a kernel that copies a special register into a uniform
  register.** `CS2UR UR4, SR_GLOBALTIMERLO` is `CS2R` for the uniform register file: a fixed-latency word. ptxas gives
  neither a write barrier — in the vendor's sm_120 kernels the 190 `CS2UR` words stand without one and their first reader
  6 issue cycles behind them or later, never closer. cubit had taken `CS2R` out of the scoreboarded producers and not its
  twin: the class tables call `CS2UR` a special-register load, so the allocator gave it a write barrier and put the wait
  on its reader — 5 issue cycles behind the word, 2 under `CUBIT_SCHED2_MEMSTALL=table`. The word has no scoreboard
  result: the wait holds nothing, and the reader takes the register's old content. On silicon (one card model): the schedules that carried the barrier with the reader on a wait on it alone — five runs of four schedules, the reader 2 or 5 issue cycles behind the word — all ended in the kernel's own timeout trap, at their first launches or after some calls; the same text with the place in ptxas's form (no barrier, the reader 6 behind) computes bit-identical results, and so did the schedules in which the reader's wait also covered a load issued between the two. The probe of the pair (one card
  model; a prohibition counts from one): a reader of the result is not right in every thread-launch at 1 … 4 issue
  cycles, in almost every one at 5, and right from 6 — with a write barrier on the word and a wait on the reader exactly
  as without them.
- **Now:** `scheduling_pass::insn_needs_write_bar` answers no for `CS2UR`; the scheduler's latency of the word is
  `CS2UR_RESULT_LATENCY` = 6; the dependency table names the form (`producer_forms`: the result of a `CS2UR` is read
  no closer than 6 in any role) and has the cell `CS2UR` → `IADD` (the uniform operand) = 6 — ptxas's distance and the
  measured floor, the same number: no cycle of margin.
- **The checks.** `CUBIT_VERIFY` prints, beside its three counts and only when there is such a word,
  `CUBIT_VERIFY_FIXED: n fixed-latency special-register read(s) carry a write barrier …` with one `FIXED-LATENCY BARRIER`
  line per word (`scheduling_pass::fixed_latency_write_barriers`); the three counts do not move — the simulation takes
  every write barrier for a pending result. `CUBIT_DEP_VERIFY` (and the legaliser) price the readers of a `CS2R` /
  `CS2UR` by the table whatever write barrier a text gives the word: the schedule cubit built before — the reader 2
  cycles behind on a wait on the word's barrier — is `1 below a table cell`, `distance 2 < 6`.
- **What moves:** the schedule of a kernel with a `CS2UR` word, at that word and its reader — cubit's schedules of the
  vendor's MoE kernel with the spin-wait's timeout check among them; the table has 534 cells and two producer forms.
  None of the production SASS sources of vLLM-Moet has a `CS2UR` word: their cubins are byte for byte. Test:
  `tests/cs2ur_fixed_latency.rs` (three tests; all three fail on the parent). KNOWN_ISSUES A48.

## Unreleased — 2026-11-11 (pull-request pair cubit #4 + blackwell-isa #2 of the B300 lane: the measured register-result forms of `HSET2` — 384 modifier groups — and `FHADD` — 16 — on sm103a / sm100a)

- **Tables vendored from blackwell-isa `033b50d`: 400 measured rows per table** — the lane's three table commits re-applied
  row for row on top of the two batches of the served K3.1 kernels (sm103a 555 → 556 forms, 37 545 → 37 943 rows; sm100a
  554 → 555, 37 539 → 37 937; sm120 / sm121a unchanged; **rows without `_src` 336 → 334 on each**). **`HSET2[.BF16_V2][.BF]
  .<cmp>[.FTZ].<bool> Rd, Ra, Rb, Pc`** (`HSET2_R_R_R_P`): 384 measured modifier groups replace the two harvest groups that
  had no tag (`AND,EQ`, `AND,BF,BF16_V2,EQ`) and add 382 — exact fields, guard, registers, the measured reuse flags (bits
  122 and 124; 123 stays closed); `HSET2_R_R_FI_FI_P` is unchanged. **`FHADD[...] Rd, Ra, Rb`** (`FHADD_R_R_R`, a new key on
  these two tables): 16 measured modifier groups. Every mask is exactly its fields.
- **Engine — the lane's change as written** (printer +10): the modifiers of `HSET2` print in the vendor's order — `BF16_V2`,
  `BF`, the comparison, `FTZ`, the boolean. sm120's only `HSET2` group (`AND,EQ` of the immediate form) names none of them.
- `tests/hidden_b300_hset2_rrr.rs` (2), `tests/hidden_b300_fhadd_bf16.rs` (2) over four fixtures (1 632 + 1 222 records per
  target, nvdisasm 13.3); the two rows of `tests/sm10{3,0}a_rows_half.rs` that documented the untagged groups say
  "re-measured since". The gatekeeper named every fixture word again with nvdisasm 13.1: 5 650 of 5 650 recorded texts identical, 58 of 58 negatives not named.
  Encoding evidence only in these rows: no GPU execution, no numerical semantics, no timing.

## Unreleased — 2026-11-11 (pull-request pair cubit #6 + blackwell-isa #4 of the B300 lane: the FlashKDA forms on sm103a / sm100a — `MOVM.16.MT88`, the `UTMALDG.1D` descriptor form, `UBLKCP.G.S`, the RC byte of `F2FP.BF16.F32.PACK_AB Rd, Ra, URb`)

- **Tables vendored from blackwell-isa `306d13d`: batch 2 of the lane's K3.1 served-kernel forms** — the lane's three
  table commits re-applied row for row on top of batch 1 (sm103a 553 → 555 forms, 37 542 → 37 545 rows; sm100a 552 → 554,
  37 536 → 37 539; sm120 / sm121a unchanged; rows without `_src` unchanged, 336 / 336). **`MOVM.16.MT88 Rd, Ra`** (a new
  key, ONE row whose mask is exactly its three fields: guard, `Rd`, `Ra`; [95:32] is closed — the 534 text-inert words of
  the candidate returned earlier are refused). **`UTMALDG.1D [URa], [URb], desc[URc]`** (a new row of an existing key).
  **`UBLKCP.G.S [URa], [URb], URc`** (a new key, dotted as on sm120). **`F2FP.BF16.F32.PACK_AB Rd, Ra, URb`** (an
  existing row CHANGED): the vendor's inert RC byte `0xff` at [71:64] is now in `and_base` and outside the mask — the
  canonical word is the compiler's; a word with another value there no longer decodes by this row (no word of the
  gate's B300 corpus did). The row is otherwise the legacy row it was: its mask is not yet its fields.
- No engine change. `tests/k31_movm.rs` (3) over `tests/fixtures/k31_movm_nvdisasm.jsonl` (1 971 records),
  `tests/k31_flashkda_residue.rs` (3) over `k31_flashkda_residue_nvdisasm.jsonl` (296); the probes
  `tools/probes/re_k31_movm.py`, `re_k31_flashkda_residue.py`. Two existing pins change meaning: the donor tables now
  carry exactly one `MOVM` key (`tests/bug283_movm_lane.rs`, `tests/bug316_movm_namespace.rs`). The gatekeeper named
  every fixture word again with nvdisasm 13.1: 1 970 of 1 970 and 293 of 293 distinct (word, target) texts identical.
  The lane's count on the served FlashKDA cubin (sm_100, 132 kernels): `roundtrip-strict` 280 960 → 289 088 of
  289 088 words. Encoding evidence only: no GPU execution, no semantics, no timing.

## Unreleased — 2026-11-11 (session T-32: KNOWN_ISSUES A47 — law (d) over what serves: the twelve places one cycle under it, the baseline of the push gate's hold step)

- **Documents only, no code.** The push gate's hold step judges law (d) as it stands since the probes of the accumulator
  (A42): a fixed-latency rewrite of ANY register a tensor instruction reads — the A quad, the B pair, the accumulator, the
  further register operands of `QMMA.SF` — closer than 8 issue cycles, over everything that serves. It finds twelve
  places, all of one kernel family whose schedule is written by hand in its frozen sources (`exl3-wave-m8`: the upper B
  register 7 cycles behind `HMMA.16816.F32`, six cycles over the measured hold of that pair); they are the step's
  recorded baseline and KNOWN_ISSUES A47. A uniform operand is reported apart, without a threshold.
- KNOWN_ISSUES A42 and A45 gain a measurement each (`tools/stallfloor/probe_sm120_20261111_b45.json` and its two `_ws_`
  files): law (d)'s 8 holds for the vendor's own overwriters of an accumulator register too — `CS2R R, SRZ` and `PRMT`
  exactly 8 cycles behind a tensor instruction are right, 7 is not, on both card models —, and the uniform base of a
  shared store holds 1 against a `UMOV`, beside the rule 7 for a store's uniform operands, which stays.
- KNOWN_ISSUES A41 and A42 gain a measurement each (`tools/stallfloor/probe_sm120_20261111_b47.json` and its two `_ws_`
  files): five cells of the dependency table that bind inside the tensor loop stand exactly on their silicon floor on
  both card models — one cycle below the cell is prohibited, the cells stay —, and the uniform selector of a `QMMA.SF`
  is held 1, a trial floor: the hold step keeps reporting that operand apart, without a threshold.

## Unreleased — 2026-11-11 (the note beside the operand hold of a tensor instruction names the registers it was measured on)

- `src/sync_class.rs` and `docs/SM120_ASYNC_IDIOMS.md` said of the 8 issue cycles a tensor instruction holds its source
  registers: "wrong bits at 2 and at 4, identical at 6". That is the A and the B fragment. A rewrite of the accumulator's
  third or fourth register is still wrong 7 cycles behind the word and right from 8 (KNOWN_ISSUES A42): the rule's 8 has no
  cycle to spare, and the note now says which register it speaks of. A comment and a table cell; no code.
- The comments beside the hold of a store's uniform address register (`src/sync_class.rs`, the header of
  `tests/store_uniform_operand_hold.rs`) quoted the census row of ONE overwriter ("174 sites, 84 at exactly 7, none
  below" is `UMOV`). They now say what KNOWN_ISSUES A45 says: over every fixed-latency writer 656 rewrites stand at 7
  or more, 82 at exactly 7, and 14 stand closer (one `ULOP3` at 3, the same place in 14 builds); the rule stays 7 for
  every such writer. Comments only.

## Unreleased — 2026-11-11 (`CUBIT_SCHED2_LOWER=1` — behind the legaliser the stalls no requirement asks for are taken back; opt-in on top of `CUBIT_SCHED2_MEMSTALL=table`, the default path and that variable's own schedules byte for byte without it)

- **The passes that make a schedule legal only raise a stall, one requirement after another, and none looks back**
  (KNOWN_ISSUES A46). The latency legaliser puts 13 cycles on the word in front of the second of two tensor instructions
  for their spacing of 16; the operand hold then raises the first tensor instruction to 8 (a fixed-latency overwriter of its
  fragment stands right behind it) — and the spacing is 22, six cycles of it asked for by nothing. On the vendor's own
  texts those cycles were the largest single part of what cubit's schedule of a tensor loop stood above the vendor's.
- **`CUBIT_SCHED2_LOWER=1` (with `CUBIT_SCHED2_MEMSTALL=table`; refused without, and for any value but `1`) runs a pass behind
  the legaliser and the operand hold that takes a raise back as far as every requirement that spans the word keeps its
  distance** (`src/stall_lower.rs`): the table's requirements on every path — the legaliser's own forward dataflow gives the
  smallest elapsed distance of every reaching definition in front of a word, a backward dataflow what each still has to have
  elapsed behind it, a stall goes down to the largest difference, and both are continued after every change; the operand
  holds — a rewrite of ANY register a tensor instruction reads (the quads of its fragments and of its accumulator, its
  uniform operands, its guard) keeps 8 issue cycles behind it whatever writes it, the uniform register of a store's address
  7, a uniform-datapath reader's operand 3 against a `UMOV`, and a pair that stands closer today keeps what it has; and the
  one distance the scoreboard simulation counts (the overwriter of a global load's address, 3). It never goes below the
  stall a word had in front of the legaliser: a stall the first pass wrote is not this pass's. Behind it the legaliser and
  the operand hold run once more and must have nothing to raise; the simulation's counts are compared in both views, and
  if one moved the lowering is withdrawn. The yield flag of a lowered word is the first pass's where the stall is back at
  its value, the legaliser's rule where it still carries a requirement.
- **The vendor's texts, one pass of the tensor loop (static cycles; no schedule of this pass has been on a card):** fc1 / fc2
  / the FZ form — the vendor 1 309 / 792 / 1 262; cubit under `CUBIT_SCHED2_MEMSTALL=table` 1 399 / 826 / 1 326; with `CUBIT_SCHED2_LOWER=1`
  **1 319 / 805 / 1 289** (+6.9, +4.3, +5.1 % → +0.8, +1.6, +2.1 % against the vendor). Stall sums: 8 404 / 7 003 / 8 354 | 8 756 / 7 172 / 8 704 | 8 674 / 7 126 / 8 665.
  Every count of every check is what it is without the variable — the simulation's three in three views, the path walks,
  `CUBIT_DEP_VERIFY`'s four classes, the hold survey of the tensor instructions' fragments (0).
- **Reach:** of cubit's schedules of the five served MoE kernels (persistent, fc1, fc2, m-tile fc1, m-tile fc2) under the
  two variables the stall sums go 17 006 → 16 887, 8 756 → 8 674, 7 172 → 7 126, 15 161 → 14 753, 9 659 → 9 500; control words that differ: 33 (33 stalls, 2 yield flags, 0 reuse flags), 16 (16 stalls, 6 yield flags, 0 reuse flags), 16 (16 stalls, 5 yield flags, 2 reuse flags), 101 (101 stalls, 13 yield flags, 0 reuse flags), 48 (48 stalls, 10 yield flags, 4 reuse flags) — no wait
  mask and no barrier. Of its schedules of the vendor's 749 census kernels 588 have a smaller stall sum, 161 the same,
  none a larger one: 4 309 545 → 4 294 022 (−0.36 %; 6 224 words, 15 523 cycles); the legaliser raised nothing again and the
  operand hold moved nothing in any of them, no lowering was withdrawn, no check count moved. **The attention source: nothing
  to take back** — its legaliser ran one tight round and the operand hold moved nothing; the schedule under
  `CUBIT_SCHED2_MEMSTALL=table` is byte for byte the same with and without the new variable.
- Greedy: every word ends at its first-pass stall or at a requirement that is exactly met; what still stands above the
  vendor's loop is what the table asks for (defaults for pairs without a cell, cells, the arming distance).
- `tests/sched2_lower.rs` (3; 3 red before), unit tests of `stall_lower` (4).

## Unreleased — 2026-11-11 (the operand hold has a third reader: a fixed-latency rewrite of the uniform register of a store's address stands 7 issue cycles behind the store — under `CUBIT_SYNC_CLASSES` and `CUBIT_SCHED2_MEMSTALL=table`; the default path is not touched)

- **A store reads the uniform register of its address — the descriptor of `STG.E desc[UR4][Ra.64], Rd`, the uniform base of
  `STS [UR4+imm], Rd` — when the memory pipe serves it, and nothing held a rewrite of it off** (KNOWN_ISSUES A45). The read
  barrier a store carries is waited by the overwriters of its GENERAL registers (the allocator's late operands are general
  registers), the dependency table has no write-after-read row, and the operand hold knew two readers (a tensor
  instruction, a word of the uniform datapath). What kept `UMOV UR4, …` away was the first scheduling pass's blanket stall
  of 4 behind every store — the margin `CUBIT_SCHED2_MEMSTALL=table` takes away. cubit's schedule of the served fc2 under
  that variable had `@P0 STG.E.128 desc[UR4][R22.64], R16 [S01] ; BSYNC.RECONVERGENT B2 [S05] ; UMOV UR4, 0xffffffff`: 6 issue
  cycles and no wait on the store's read barrier, where the vendor's schedule of the same words has 7. Found by an
  independent check of that schedule.
- **`sync_class::hold_need` has the third reader: a fixed-latency writer of the uniform register of a store's address
  stands `STORE_UNIFORM_OPERAND_HOLD` = 7 issue cycles behind the store** — the distance the vendor's schedules keep where
  no word waits the store's barrier (656 such rewrites in the vendor's census from 7 on, 82 at exactly 7); a scoreboarded writer
  of the register (`LDCU`) lands late and is not held. The number is the vendor's practice, not a measured floor: one shape
  of the census stands closer (a `ULOP3` on the uniform index of a guarded `STS.128`, 3 cycles, 14 builds of one kernel) and no
  probe has run on the pair. `sync_class::hold_operands` reads a store's uniform registers off its operands (the
  scheduler's convention does not list the base of `[URn+imm]`).
- **Reach:** the operand hold runs under `CUBIT_SYNC_CLASSES` and under `CUBIT_SCHED2_MEMSTALL=table` only: the default
  path, every production source and every committed cubin are byte for byte what they were, and the attention source under
  `CUBIT_SCHED2_MEMSTALL=table` builds the same schedule (it has no such pair). Of cubit's schedules of the five served MoE
  kernels ONE control word moves: fc2 under `CUBIT_SCHED2_MEMSTALL=table`, the `BSYNC` in front of the `UMOV` from 5 to 6
  (stall sum 7 171 → 7 172); the other four and all five without that variable are byte for byte, and every count of every
  check on them is what it was. Of cubit's schedules of the vendor's 749 census kernels 0 change under the switch set
  (stall sum 4 696 940 → 4 696 940) and 94 with `CUBIT_SCHED2_MEMSTALL=table` (4 309 395 → 4 309 545); no check count moves.
- `tests/store_uniform_operand_hold.rs` (2; 1 red before), a unit test of `sync_class`.

## Unreleased — 2026-11-11 (`CUBIT_VERIFY_FLOW=1`: the three kinds of the scoreboard simulation — unprotected RAW, broken WAR, recycle-stale — walked on the paths of the flow graph; a view of its own beside the three counts of `CUBIT_VERIFY`, opt-in, nothing recorded moves)

- **`CUBIT_VERIFY=1 CUBIT_VERIFY_FLOW=1` prints, behind the classic line, `CUBIT_VERIFY_FLOW: N unprotected RAW, N broken WAR,
  N recycle-stale on the paths of the flow graph`, one `FLOW RAW` / `FLOW WAR` / `FLOW RECYCLE-STALE` line per finding, and what
  it counts apart; `CUBIT_VERIFY_JSON` carries the object `flow` under the variable** (`src/sb_flow.rs`; KNOWN_ISSUES A43).
  The simulation behind the three classic counts walks the words in TEXT order: the scoreboard of one word is handed to the
  next, also across a word that never falls through, and its loop pass re-walks the text from the target of every backward
  branch. On a kernel laid out with out-of-line blocks — behind the hot text, entered by a forward branch, left by a
  backward one — that is not the execution, in both directions: it reports what no path has, and a forward branch carries
  nothing to its target. The view asks the same questions of the paths (the walk of `store_paths`: every path, predicates
  correlated, a dispatch followed): from every scoreboarded producer the readers reached with its write barrier unwaited (or
  set again for a result of another completion class), from every memory word with a read barrier the first overwriter of
  a late operand on each path with nothing that releases it in front. The per-word rules are the simulation's.
- **What started it:** cubit's `CUBIT_SYNC_CLASSES` schedule of a served kernel (the m-tile form of fc1) has 276 "broken WAR"
  lines, all of ONE store at the end of a loop body. Its read barrier is waited by the first overwriter on its only path —
  the third word behind the back branch's target; the vendor's schedule of the same store has the same shape. The 276 are
  the words of the out-of-line blocks that stand behind the unconditional back branch in the text (45) and of the text from
  the targets of those blocks' backward returns (231). On the paths: 0.
- **The five served MoE kernels, classic → view (unprotected RAW / broken WAR / recycle-stale; persistent, fc1, fc2, m-tile
  fc1, m-tile fc2).** The vendor's own schedules under `CUBIT_SYNC_CLASSES`: 4 / 0 / 278, 4 / 2 / 143, 10 / 2 / 292, 4 / 1 / 155, 10 / 2 / 347 → 0 / 0 / 278, 0 / 0 / 139, 0 / 0 / 219, 0 / 0 / 156, 0 / 0 / 275
  — every unprotected RAW and every broken WAR the simulation reports on them is a line of the text order. cubit's schedules
  of the same texts, under the switch: 0 / 0 / 22, 1 / 0 / 1, 0 / 0 / 4, 0 / 276 / 1, 0 / 0 / 10 → 0 / 0 / 22, 0 / 0 / 1, 0 / 0 / 4, 0 / 0 / 1, 0 / 0 / 10; read without the switch:
  0 / 26 / 22, 1 / 0 / 1, 0 / 3 / 4, 0 / 302 / 1, 0 / 3 / 10 → 0 / 0 / 22, 0 / 0 / 2, 0 / 0 / 4, 0 / 0 / 1, 0 / 0 / 10; in the read-barrier probe's view: 0 / 26 / 22, 1 / 25 / 1, 0 / 30 / 4, 0 / 339 / 1, 0 / 39 / 10 → 0 / 0 / 22, 0 / 0 / 2, 0 / 0 / 4, 0 / 0 / 1, 0 / 0 / 10.
- **What serves:** the 101 production sources as they assemble — classic 0 / 4 / 926, view 0 / 0 / 926 (the four
  broken WAR of the simulation are loads that rewrite a tensor instruction's fragment 42 – 47 issue cycles behind it: counted
  apart by the view, see below); the 160 committed production cubins — classic 0 / 0 / 2 257, view 0 / 2 / 2 257: **two places in one
  cubin of an older build, which the text order does not see** (KNOWN_ISSUES A44; no hazard by the measured operand hold). The
  attention kernels are the same in both views.
- **A store's uniform address register** — the descriptor of `STG.E desc[UR4][Ra.64], Rd`, the uniform base of
  `STS [UR4+imm], Rd` — is read as late as its general registers and no walk of the stores named it. The view walks it: a
  rewrite on a path with no wait on the store's read barrier is a finding closer than 7 issue cycles and is counted apart
  from 7 on (`sync_class::STORE_UNIFORM_OPERAND_HOLD`: the distance the vendor's schedules keep). What serves has none of
  either (101 sources, 160 cubins). The vendor's census (752 kernels): 656 such rewrites from 7 on, 82 of them at exactly 7 —
  and 14 closer, one place in 14 builds of one kernel (a `ULOP3` on the uniform index of a guarded `STS.128` 3 cycles behind it).
  The same register of a LOAD's address is counted in a rubric of its own at every distance, never as a finding — no rule
  names it: the vendor's census has 6 such rewrites behind a load that carries a read barrier, 6 of them at the
  nearest distance, 1; what serves from cubit has none (0 in the sources, 0 in the committed cubins).
- **Counted apart, not findings:** an overwriter whose own result lands late (a load, a scoreboarded producer, a tensor
  instruction) — the vendor's practice, right where it was measured — and the uniform-register rewrites from 7 on. A word
  under `@!PT` never executes and `RZ` / `URZ` are no registers: the view leaves both out (the simulation counts an
  "overwrite of R255" on the vendor's pads in the views that track a word without a read barrier).
- **What the view does not decide** (A43): a dispatch is followed into every block only a register-indirect branch can
  reach — neither the table nor a superset of it; a path ends at a return and a called routine is not entered (the walks that
  end so are counted); the operand model is the simulation's (the vendor's census: 418 unprotected RAW of the view, all in
  12 kernels of one family, on the B fragment of `HMMA.1688.F32.TF32`).
- The three classic counts, their lines and the keys of `CUBIT_VERIFY_JSON` are unchanged; without the variable nothing is
  printed or written that was not before.
- `tests/verify_flow.rs` (3; 3 red before), unit tests of `sb_flow` (7).

## Unreleased — 2026-11-11 (pull-request pair cubit #5 + blackwell-isa #3 of the B300 lane: the four `ExpertsKernel` forms on sm103a / sm100a — `DEPBAR {…}`, the uniform `CCTL.E.C.LDCU.IV.DEEP`, `UBLKCP.S.G` with a descriptor, `UBLKPF.L2`)

- **Tables vendored from blackwell-isa `ff1c320`: batch 1 of the lane's K3.1 served-kernel forms — four rows per table
  on sm103a / sm100a** (sm103a 549 → 553 forms, 37 538 → 37 542 rows; sm100a 548 → 552, 37 532 → 37 536; sm120 / sm121a
  unchanged; rows without `_src` unchanged, 336 / 336; one tag, `rows-k1-experts-forms-2026-11-10`). **`DEPBAR
  {5,4,3,2,1,0}`** — the plain form: ONE operand, a brace list that is a six-bit mask (scoreboard N = bit N); the empty
  mask is refused (`claim_forbid`); `DEPBAR.LE` keeps its own key. **`CCTL.E.C.LDCU.IV.DEEP [UR+imm32]`** — the uniform
  form with a signed 32-bit offset. **`UBLKCP.S.G [UR], [UR], UR, desc[UR]`** and **`UBLKPF.L2 [UR], UR`**. Every mask
  is exactly the measured fields and no row carries a bit of the control code.
- **Engine — the lane's change as written** (parser +23 −2, printer +19 −1): an operand `{…}` of distinct ids 0 … 5 is
  ONE mask operand and braces nest in the operand splitter; the modifiers of `CCTL` print in the vendor's order
  (`E.C.LDCU.IV.DEEP`; the group key stays sorted); the plain `DEPBAR` prints its brace list in descending ids.
- `tests/k1_experts_forms.rs` (3) over `tests/fixtures/k1_experts_{sm103a,sm100a}_nvdisasm.jsonl` (505 records each: 8
  production words, field sweeps, every one-bit neighbour outside the fields as a negative; measured with nvdisasm
  13.3.73); the probe `tools/probes/re_k1_experts_forms.py`. The gatekeeper named every fixture word again with
  nvdisasm 13.1, per target: 460 of 460 recorded texts identical (357 with the fixture's own control code, 103 only
  with a production control code of the same form — 13.1 does not name those words with an empty one), 45 of 45
  negatives not named. The lane's count on its three builds of the kernel: `roundtrip-strict` 12 498 → 12 548 of
  12 560 words; the 12 left are guard-predicated `ATOMG` words, refused on purpose (BUG-080). Encoding evidence only:
  no GPU execution, no semantics, no timing.

## Unreleased — 2026-11-11 (session T-32: three sentences in KNOWN_ISSUES — A40's count is the simulation's, A41's open forms are measured, A42's evidence is in the tree)

- **Documents only — no source, no table, no test.** A40 and the BUG-491 section below: m-tile fc1's broken WAR
  272 → 276 are lines of the scoreboard simulation, which walks the words in text order — not places on a path; the
  path walk of the rule (`STORE PATH`) reports 0 for that kernel in every view. A41: the forms it left open are
  measured on two card models (`tools/stallfloor/probe_sm120_20261111_b40.json` and its `_ws_` files) — the 64-bit
  `CS2R R, SR_GLOBALTIMERLO` has floor 6 like `SRZ`, under the entry's 7; `CS2R.32 R, SR_CgaSize` → `IMAD` has floor
  5, one cycle under the cell and the default 6; no new cell. A42: the accumulator's evidence is
  `tools/stallfloor/probe_sm120_20261111_b44.json`, and the `_ws_` files of `_b43` / `_b44` read the same holds on
  a card of the Workstation Edition, alone and at its 400-W limit.

## Unreleased — 2026-11-11 (session T-31: KNOWN_ISSUES A42 — the measured holds of a tensor instruction's operand registers)

- **Measurements beside an existing rule, no code:** against a fixed-latency rewrite the ACCUMULATOR of a tensor
  instruction (its third and fourth register) must be held 8 issue cycles — 7 is wrong in more than nine
  thread-launches of ten (`QMMA.SF` and `HMMA.16816.F32.BF16`) —, the A fragment 6 (its fourth register), the B
  fragment 1. cubit's 8 for every register a tensor instruction reads (`sync_class::MMA_OPERAND_HOLD`) is the rule
  and has no cycle over the accumulator's hold; the numbers per fragment are measurements, not thresholds.
  KNOWN_ISSUES A42; evidence `tools/stallfloor/probe_sm120_20261111_b43.json` (A), `_b8` / `_b9` / `_b13` (B); the
  accumulator's digest comes with the stall-floor session's next commit.

## Unreleased — 2026-11-11 (session T-31: BUG-491 in every view — the second register of a 64-bit `CS2R` in the scheduler's destination convention and in the certified transfer function)

- **BUG-491, the other views: every `CS2R` without `.32` defines `Rd` and `Rd+1` in the scheduler's destination
  convention (`scheduling_pass::dest_regs_plain`) and in the certified transfer function (`reg_liveness::reg_xfer`,
  which had the pair for an `SR_*LO` register only)** (KNOWN_ISSUES A40). The dependency walk has had the pair
  since the first step; now the barrier allocator and the scoreboard verifier have it: a store that reads `Rd+1`
  carries a read barrier that the `CS2R` waits, a `CS2R` that rewrites a pending result in `Rd+1` waits the
  producer's write barrier, and `CUBIT_VERIFY` counts an overwrite of `Rd+1` in front of the wait as a broken WAR.
  `CS2R.32` writes one register, as before.
- **The BEHAVIOUR of the default path's allocator changes with it (it is the same allocator) — for a source in
  which the second register of a 64-bit `CS2R` is a memory word's late operand in flight or holds a pending result;
  the PRODUCTS of what serves do not change:** the production sources assemble to the
  same `.text`, the attention source to the committed cubins and, under `CUBIT_SCHED2_MEMSTALL=table`, to the same
  schedule — nothing that serves has a `CS2R` whose second register meets a memory word's read barrier or a pending
  result. The new rule acts on 0 sites of the 101 production sources: of their 144 `CS2R` words (all of the 64-bit form, in 3 sources) none rewrites, through either register, a late operand of a memory word — counted in the probe's view, which tracks memory words without a read barrier too — or a pending result, and the 101 cubins are byte for byte what they were.
- **cubit's `CUBIT_SYNC_CLASSES` schedules of the five served MoE kernels move** — barriers and wait masks around
  their `CS2R` words, no stall: 36 control words in the persistent kernel, 68 in fc1, 36 in fc2, 114 in m-tile fc1,
  48 in m-tile fc2. Every count of the checks on them is unchanged but m-tile fc1's broken WAR (272 → 276: three
  sites the schedule before the fix has too, counted now; one that an accidental wait used to cover — the class of
  that schedule's other 272). All 276 are lines of the scoreboard simulation, which walks the words in text order — not places on a path: the path walk of the rule (`STORE PATH`) reports 0 for that kernel in every view. Of cubit's `CUBIT_SYNC_CLASSES` schedules of the vendor's 749 census kernels 323 change (311 with `CUBIT_SCHED2_MEMSTALL=table`): what the path walks had reported about the second register of a `CS2R` is closed by the allocator — store → overwriter pairs 146 → 16, rewritten sources of a shuffle 20 → 0 — and the simulation counts what it now sees: broken WAR 3 119 → 3 205 (more in 57 kernels, fewer in 18), recycle-stale 6 971 → 6 921; unprotected RAW, write after write and the four classes of the dependency table do not move.
- The register allocator reads the certified function: on every target a 64-bit `CS2R` is a span of two registers
  now (the sm_120 target had the pair in its footprints since BUG-488). The sm_120 plan of the attention kernel is
  unchanged; its target-neutral plan has other homes for the same groups.
- `tests/bug491_cs2r_views.rs` (4; 4 red before); `tests/ra_sm120_target.rs` and `tests/ra_sm120_attention.rs`
  follow (the certified reading of `CS2R R88, SRZ`; the fixture's 48 `CS2R Rn, SRZ` words as spans of the
  allocator's grid, pairs 379 → 427; the homes of the target-neutral plan).

## Unreleased — 2026-11-11 (session T-31: the dependency table prices the result of the 64-bit `CS2R` at the vendor's 7 — the default 6 was its silicon floor, with no margin)

- **`tables/dep_latency_sm120.json` has a section `producer_forms`, and its one entry prices the result of `CS2R`
  without `.32` (the pair form, A40) at 7 issue cycles instead of the default 6** (KNOWN_ISSUES A41). Silicon reads
  either register of the pair right from 6 and not right one cycle closer, into every register consumer measured, on
  two card models (`tools/stallfloor/probe_sm120_20261111_b33.json` and its `_ws_` files: 6 | 6 | 6) — the default
  was the floor itself, where every other number of the table is the vendor's practice; the vendor never reads the
  form closer than 7 (22 116 words of the form in the census, 26 readers at exactly 7, none closer). The table's
  class `CS2R` does not tell the form from `CS2R.32`, so the number is not a cell: an entry of `producer_forms` is a
  producer class, the modifiers the form does not carry (`without`), `L`, and the (consumer, role) pairs that keep
  their number (`except`); a consumer that reads the form's result in any register or address role is charged the
  larger of `L` and the pair's cell or default.
- **What keeps its number:** `CS2R` → the data of an `STS` (measured floor 3: the default 6) and the 32-bit form
  (the class's cell `CS2R` → `IMAD` r1 = 6 and the default) — until their forms are measured. A table file without
  the section loads and prices the form as before; a reader that does not know the section reads the same 533 cells.
  `tools/stallfloor/gen_dep_latency.py` writes the section from its `PRODUCER_FORMS` (the table is still its output
  byte for byte).
- **Reach:** only a schedule built under `CUBIT_SCHED2_LAT` reads the table. Nothing that serves has a reader within
  9 issue cycles of a `CS2R`, so no production source, attention build or committed cubin moves. Of cubit's
  schedules of the five served MoE kernels the persistent kernel's two timer reads move from 6 to 7 (2 control
  words; the other four byte for byte; the same with `CUBIT_SCHED2_MEMSTALL=table`); of cubit's own schedules of the vendor's 749 census kernels under that switch set 12 change, each by one stall cycle (the twelve `tp_moe.dynamic` kernels, where a reader of a second register stood at exactly 6), and 22 with `CUBIT_SCHED2_MEMSTALL=table`; no check count moves in any kernel.
  `CUBIT_DEP_VERIFY` names a reader 6 behind the form as below a table cell.
- `tests/cs2r_pair_form_cell.rs` (4; 4 red before), `tests/bug491_cs2r_pair.rs` (its numbers follow from 6 to 7),
  unit tests of `dep_stall`.

## Unreleased — 2026-11-11 (session T-30: BUG-491 — a 64-bit `CS2R` writes a register pair; the scheduler's dependency model knew one register)

- **BUG-491: `CS2R Rd, <SR>` without `.32` writes the pair `Rd:Rd+1`, and a reader of `Rd+1` was tied to nothing**
  (KNOWN_ISSUES A40). The scheduler's destination convention named `Rd` only and the certified transfer function
  named the pair only for an `SR_*LO` register, so the dependency legaliser left a reader of the second register at
  any distance behind the `CS2R` — `CS2R R32, SRZ` with `FMUL.FTZ R4, R6, R33` right behind it was scheduled 4 cycles
  apart — and `CUBIT_DEP_VERIFY` reported nothing; the pair's floor on silicon is 6 for either register. The
  dependency walk takes the pair now (`dep_stall::dest_regs`: the legaliser and `CUBIT_DEP_VERIFY`), as the
  encoder's register grid and the register allocator's target have since BUG-488. `CS2R.32` writes one register, as
  before. The barrier allocator, the liveness and the scoreboard verifier keep the scheduler's convention: with the
  pair there the schedules of the five served MoE kernels re-derive their scoreboard, which wants its own
  measurement (KNOWN_ISSUES A40).
- **Reach:** cubit's own `CUBIT_SYNC_CLASSES` schedules of the vendor's census texts held 24 readers of a second
  register closer than 6 in 12 kernels (4 and 5 cycles, where the vendor keeps 7 and 8; 1 and 2 under
  `CUBIT_SCHED2_MEMSTALL=table`); after the fix: the same 24 stand at 6 and 7 — 12 of the census's 749 schedules change, by 2 stall cycles each (by 5 under the variable); every other schedule is byte for byte what it was and no check count moves. Nothing that serves has a reader of either
  register within 9 issue cycles of a `CS2R` (267 kernels, 768 `CS2R` words), so no production source and no
  committed cubin moves; cubit's schedules of the five served MoE kernels are byte for byte what they were (their
  four pairs within 9 cycles stand at exactly 6: a 64-bit reader takes both registers).
- `tests/bug491_cs2r_pair.rs` (2; 2 red before).

## Unreleased — 2026-11-11 (session T-30: under `CUBIT_SCHED2_MEMSTALL=table` the stall of the first pass's recycle drain is judged on the final allocation — kept only where a barrier is set over producers in flight that are not a measured set)

- **`CUBIT_SCHED2_MEMSTALL=table`: the retirement stall of the recycle drain (8, `CUBIT_RECYCLE_DRAIN`) stays only where
  the final allocation needs it** (`scheduling_pass::settle_recycle_drains`, behind the barrier allocator and in front
  of the legaliser; it replaces "the 8 stays under the variable" of the section below). The first pass writes the stall
  on a load for which its own text-order allocation had no free barrier; the allocator behind it replaces that
  allocation, and on the final one the word does one of three things with its write barrier. Nothing is in flight on
  it (the last producer was waited): nobody is displaced — the table's value. The word WAITS the barrier and sets it
  again over one producer in flight (the recycle behind a wait): measured right, the reader of the older register one
  cycle behind the word, for the pairs `LDS` / `LDS`, `LDS` / `LDS.128`, `LDS.64` / `LDS.64`, `LDG.E` / `LDG.E`
  (`tools/stallfloor`, result file b29 and its `_ws_` files: two card models, both clock states) — the table's value
  for those pairs, the stall for every other. The word sets the barrier WITHOUT waiting it while producers are in
  flight on it (a shared barrier, released by one wait): measured right with all producers on one barrier for two,
  four and eight plain `LDS` and for one mixed set of six (b16, b29, b30) — the table's value when the producers on
  the barrier up to its wait are one of those sets, the stall when they are anything else. The pairs and the sets
  are the measured ones (`MEASURED_RECYCLE_PAIRS`, `MEASURED_SHARED_SETS`), not a range: nothing between two numbers
  of loads, nothing above the largest.
- **The sparse-MLA attention kernel:** the first pass writes the stall on 12 words; 5 take the table's value (two
  constant loads on a barrier that had been waited; three `LDS` that join a fourth on one barrier in front of its one
  wait) and 7 keep it (two sets of constant loads, and an `LDS` on a barrier with an `LDSM`). Against the earlier form
  of the variable exactly 4 control words differ (8 → 2, 8 → 4, 8 → 4, 8 → 1). 65 of the 66 hand-lowered stalls stand
  at or below the hand's value (61 before); one pass of the loop 2 804 static cycles (2 819 before; 2 791 with the
  knob at 0; the hand-lowered schedule 2 935; the default dependency-aware schedule 3 134); stall sum 4 566. Every
  check as before: `CUBIT_VERIFY` 0 unprotected RAW, 0 broken WAR, the three walks 0, `CUBIT_DEP_VERIFY` 0 in all four
  classes under the default table, the edition and `CUBIT_SYNC_CLASSES`, the probe's view 0 / 0, `cubit legality-diff`
  against the default schedule 0 new, 0 closer. Static cycles, not time.
- **Nothing else moves:** the default path and plain `CUBIT_SCHED2` are byte for byte; under `CUBIT_SYNC_CLASSES` the
  drain's stall was never written, so cubit's schedules of the five served MoE kernels with the variable are byte for
  byte what they were. `CUBIT_RECYCLE_DRAIN=<n>` is still the stall's knob under the variable (0 takes it from every
  word: an experiment). `cubit asm` prints how many words keep the stall and how many take the table's value.
- `tests/sched2_memstall_table.rs` (7; the new one red before): a kernel on which the final allocation shows the
  three cases — an `LDS` that waits its barrier behind an `LDS`, a constant load that waits it behind that `LDS`, two
  loads on barriers that had been waited. One unit test of `store_paths::barrier_sets` (the producers in flight on a
  word's write barrier and those that join before its wait, on the flow graph).

## Unreleased — 2026-11-11 (session T-30: `CUBIT_VERIFY` walks the operand-reuse flags — a register read through a slot with `.reuse` and written before the next reader through that slot is reported, on every path)

- **`CUBIT_VERIFY` reports a register that a word reads through an operand slot with the operand-reuse flag and that
  is written before the next word that reads it through the same slot** (`REUSE FLAG:` lines and a
  `CUBIT_VERIFY_REUSE` summary; `src/store_paths.rs`, `reuse_flag_rewrites`; KNOWN_ISSUES A39). The flag leaves the
  operand latched for that next reader: with the register written in between, the reader gets the OLD content —
  measured on two card models in two clock states, in every shape with a fixed-latency write, at every distance
  (`tools/stallfloor`, result file b27). No scoreboard count sees it and no stall count repairs it. The walk follows
  every path of the flow graph from each flagged read. The window ends at the next word that reads the register
  through the slot, with the flag or without (a write behind that reader is outside it). A branch does not end it —
  that a taken branch ends the entry was read as right without a wait: a trial, not a permission — and a missing yield
  flag on the flagged word does not switch the walk off; the flagged word's own write counts.
- **The slot of an operand is the flag bit its `.reuse` sets — 122 / 123 / 124 = A / B / C — not the position of its
  register field.** The table gives the pairing per form: in most forms the fields at bit 24 / 32 / 64, but `FADD`,
  `FHADD`, `HADD2` and `HSETP2` with two register sources take the second (the field at bit 32) through slot C, and
  eight forms with an immediate or a uniform register as their last source (`IMAD R, R, R, UR`, `FFMA R, R, R, imm`,
  `PRMT R, R, R, UR` …) take the register at bit 64 through slot B. In the vendor's text (the sm_120 census, 225 182
  flags) the first later reader of a flagged register stands in the flag's slot by the flag bit and not by the
  position in 780 cases, by the position and not by the flag bit in 0. Twelve `SHF` / `LEA` forms carry flags in the
  vendor's text and no reuse field in the table's rows (11 440 census flags): there the walk takes the slot from the
  field's position.
- **Counted apart, not findings:** a write that is reached only past a word of the slot whose guard does not hold, or
  past a word that takes the register as part of a wider operand (the upper half of a 64-bit pair). Whether such a
  word takes the latched operand was not measured, and the vendor's own text has both (7 661 of the census's 225 182
  flags). One `CUBIT_VERIFY_REUSE: counted apart` line per kernel gives their number by kind.
- **Findings: 0 in every text looked at** — the vendor's (752 kernels of the sm_120 census: 225 182 flags on 219 187
  words; its four served MoE texts: 1 308 flags) and cubit's `CUBIT_SYNC_CLASSES` schedules of the vendor's texts
  (the five served MoE kernels: 1 761 flags, 1 759 with `CUBIT_SCHED2_MEMSTALL=table`; 749 census kernels: 219 706,
  219 404 with it). Nothing that serves carries a flag: the production sources, the attention builds and the
  committed cubins (267 kernels) have no flag bit set.
- `CUBIT_VERIFY_JSON`: each kernel's line gains the object `reuse` — the flags walked, `rewritten` (the findings),
  `apart` by kind, `clean`, and every row with its three instruction indices — and `cubit legality-diff` compares its
  findings by key (`reuse-flag <path> [flagged] -> [reader] Rn (slot X)`): a candidate that adds a flag in front of a
  write, or a write inside the window of a flag it keeps, is refused. The line is written behind the encoder (the
  slots are read off the final words); its other objects are unchanged.
- Read-only: no byte of any output changes, with or without `CUBIT_VERIFY`. `tests/reuse_flag_paths.rs` (5; 5 red
  before) and three unit tests of the walk.

## Unreleased — 2026-11-11 (session T-30: `CUBIT_SCHED2_MEMSTALL=table` — under the dependency-aware schedule the stall behind a memory word is the dependency table's and no margin of the first pass; opt-in, the default path and every existing switch set byte for byte)

- **`CUBIT_SCHED2_MEMSTALL=table`** (opt-in; `cubit asm` with `CUBIT_SCHED2=1` and a table in `CUBIT_SCHED2_LAT`, refused
  without the table and with any other value). Under `CUBIT_SCHED2` the first scheduling pass still wrote stalls of its
  own on memory words, all older than the dependency table and than the allocator behind the pass: **4** on every load
  and every store (9 on a store in front of a back edge) — the margin for an overwriter of a late operand from the time
  before the read barriers were set by liveness; **10** on a load whose destination register number a predicate writer
  reads earlier in the text of the loop ("the next iteration's compare reads it") — a test on register numbers, which a
  register the loop uses for two values trips; **8** on a load for which the pass's own text-order barrier allocation
  had no free barrier (the retirement stall of its recycle drain). ptxas writes none of them: behind a shared-memory
  load it stalls 4 where the next word is a memory word (27 718 of 32 718 sites in the 381 distinct kernels of the
  sm_120 census, never more than 7) and 1 where it is not (32 628 of 38 298). The schedule search found the
  difference as time: the sparse-MLA attention kernel's dependency-aware schedule with 66 such stalls lowered by hand
  — legal by every check — runs 1.0 % faster on two card models. With the variable the 4 / 9 and the 10 are not
  written: a memory word is held to the table's rows (`mem` 4, `ldc` 8, `bar` → `mem` 6, the arming distance 2),
  which the legaliser enforces on every path behind the allocator, and to the pass's spacing of two adjacent words
  of one memory pipe.
- **Two distances those margins had kept by accident are requirements by name under the variable**, as under
  `CUBIT_SYNC_CLASSES`: what has to have landed in front of `EXIT` and the other settle words (the legaliser's landing
  rows — the attention kernel's epilogue stood 15 cycles behind a predicate result by the margins and would stand at
  12 without them; the row is 13) and the operand hold of an MMA and of a uniform-datapath reader. `CUBIT_DEP_VERIFY`
  on a frozen listing knows the landing rows only under `CUBIT_SYNC_CLASSES`: a schedule made with the older switch
  `CUBIT_SCHED2_NOMEMSTALL` (the margins off, nothing in their place; unchanged) can break one unseen.
- **The 8 stays under the variable** — it is the margin of a barrier re-used while its first group is in flight, which
  has not been measured (KNOWN_ISSUES A32) — and has its name there: `CUBIT_RECYCLE_DRAIN=<n>` (default 8, the knob of
  the default scheduler's drain; in the batched-load branch it is read only under the variable). Lowering it is an
  experiment, not a form for production.
- **What it does, in static issue cycles — not time: no schedule made with the variable has run on silicon yet.**
  The sparse-MLA attention kernel (1 489 instructions): 308 control words differ from the default dependency-aware
  schedule (222 stalls lower, 86 higher — the legaliser placing the table's distances —, 18 yield flags), no wait mask
  and no barrier; stall sum 5 160 → 4 587; one pass of its loop 3 134 → 2 819 cycles (the hand-lowered schedule:
  2 935); 61 of the 66 hand-lowered stalls stand at or below the hand's value, the other 5 are the loads that carry
  the 8. cubit's five schedules of the served MoE kernels under `CUBIT_SYNC_CLASSES` (under which the 10 and the
  batched loads' 8 were never written): stall sums −6.7 %, −6.0 %, −8.5 %, −10.0 %, −8.3 % (246 … 747 control words
  each). cubit's own schedules of the vendor's texts, the sm_120 census under the same switch set (749 of 752 kernels
  schedule, with and without the variable; 1 807 964 instructions): stall sum 4 696 818 → 4 309 356 (−8.25 %),
  smaller in every kernel.
- **Legality:** in each of those kernels every count of the three checks is what it was without the variable
  (`CUBIT_VERIFY`'s scoreboard and its three path walks, `CUBIT_DEP_VERIFY` 0 below the table in all four classes — on
  the attention kernel also under `CUBIT_SYNC_CLASSES`, under the edition, and in the probe's view
  `CUBIT_VERIFY_RBPROBE=1`, which tracks the loads and stores that carry no read barrier: the margins' own subject);
  `cubit legality-diff` of the attention schedule against the default one: 0 new, 0 closer. On the census 2 851 more
  overwriters are moved behind an operand hold (12 719 → 15 570): distances the margins had kept.
- `tests/sched2_memstall_table.rs` (6; 4 red before): the margins as the default writes them and the table's numbers
  under the variable on a small loop, legality in every view, the refusals, the drain's stall and its name, the landing
  row and the operand hold; the default path and the older switch byte for byte.

## Unreleased — 2026-11-11 (session T-29: write after write — `CUBIT_VERIFY` reports a register whose scoreboarded result is pending and is written again, on every path; under `CUBIT_SYNC_CLASSES` the barrier allocator closes its own schedule under that walk, BUG-489; `CUBIT_VERIFY` checks the source registers of a warp shuffle on every path; BUG-490: in the certified transfer sets an atomic or `SYNCS` word that returns nothing reads the register behind its memory operand; the default path byte for byte)

- **`CUBIT_VERIFY` reports write after write on every path** (`store_paths::unwaited_rewrites`; lines `WRITE AFTER WRITE` and
  `CUBIT_VERIFY_WAW`; in `CUBIT_VERIFY_JSON` findings of kind `waw` in the scoreboard list and the counts `scoreboard.waw` /
  `scoreboard.waw_shuffle_into_load`; `cubit legality-diff` compares them by key like every scoreboard finding). The
  scoreboard simulation dropped a pending result silently when its register was written again: a schedule with two results
  in flight for one register passed with every count at 0. The walk is the store walk's — the flow graph, predicates
  correlated along a path, a dispatch followed, a return ends it — from every instruction that carries a write barrier and
  writes general registers to the instructions that write one of them again with no wait on that barrier on the way. It
  starts with the producer's guard known to hold, so a writer under the complementary guard is no pair until the predicate
  is rewritten (`@P2 LDG … R14` / `@!P2 LDG … R14`: one of the two executes); a producer reached again by its own loop
  with nobody having waited is a pair with itself. Beside the three classic counts, not inside them; read-only.
  **What it says about the vendor's own text** (the sm_120 census: 166 listings, 12 of them empty, 752 kernels): 3 pairs of
  ONE shape — a `SHFL.IDX` without a write barrier into the fourth register of an `LDS.128` that is in flight 4 issue
  cycles before it, one in each of three kernels of one family. That shape is counted apart (`CUBIT_VERIFY_WAW: + N`, kind
  `waw-shuffle-into-load`) and no pair line is printed for it: the census has 0 pairs, the vendor's five schedules of the
  served MoE kernels 0 — under either operand model. **What silicon says** (the stall-floor probes of the same day on two
  card models — session SCH-5 below, KNOWN_ISSUES A36): with the second writer waiting on the first's barrier the
  result is right every time; a fixed-latency second writer that does not wait leaves the FIRST writer's value at every
  distance tried, up to 90 cycles, behind a pending `LDS` / `LDG` / `S2R` / `SHFL` once an SM runs 8 warps or more (behind
  a constant-bank load it is right from 45); two producers of one in-order unit that do not wait — `LDS` ← `LDS`, `LDG` ←
  `LDG`, `SHFL` ← `LDS` and the vendor's `LDS.128` ← `SHFL` — are right from distance 1, across the two memory pipes they
  are not. The shape of the site below, two constant-bank loads into one register, is not measured (KNOWN_ISSUES A35). A
  permission without a wait is a trial, not a rule: every form that serves keeps the wait.
- **BUG-489 — the barrier allocator left three shapes of write after write without a wait.** Outside them an overwriter of a
  pending result has waited like a reader since BUG-485. (1) Two loads of one batch into one register: consecutive loads of
  one opcode, width and address line share a write barrier, and the batch loop ends at a READER of the group's results, not
  at a second writer. Found in cubit's own schedule of a served kernel under `CUBIT_SYNC_CLASSES`: a default and its
  guarded override, `LDC.64 R28, c[0x0][0x388]` … `@P0 LDC.64 R28, c[0x0][0x3b8]`, both on barrier 5 with no wait between —
  two results in flight for one register, ordered by nothing but the pipe; ptxas schedules the same two words `[W3]` …
  `[B---3--:W1]`. (2) A fixed-latency overwriter standing between two batch-mates: the scan for a group's first consumers
  starts behind its last setter. (3) A producer issued again by its own loop when nobody read or rewrote its last result
  on the way round: that scan ends back at the producer. **Fix, under `CUBIT_SYNC_CLASSES`** (the switch under which the
  pair was found): the allocator's last pass closes the schedule under the verifier's walk — every second writer it finds
  waits the producer's write barrier. Only waits are added, and only where the walk finds a pair; writers under
  complementary guards stay as they were. **The default path is byte for byte what it was** — there the verifier names
  such a pair and `CUBIT_WAW_WAIT=1` turns the pass on; `CUBIT_WAW_WAIT=0` turns it off under the switch (the allocator as
  it was, for an A/B measurement). **What moves:** of cubit's five schedules of the served MoE kernels one control word
  (the second load waits the barrier before it sets it again: `[B-----5:R-:W5]`); the other four schedules are
  byte-identical, and nothing built without the switch changes. `tests/bug489_waw_in_a_batch.rs` (8, all red before),
  `tests/ps_s2_sites.rs` (3, written by session EM-7 as failing-first tests; 1 red before).
- **`CUBIT_VERIFY` checks the source registers of a warp shuffle on every path** (`store_paths::unwaited_shuffle_sources`;
  lines `SHUFFLE SOURCE` and `CUBIT_VERIFY_SHFL`; in `CUBIT_VERIFY_JSON` findings of kind `shfl-source` in the scoreboard
  list, counts `scoreboard.shfl_sources` / `scoreboard.shfl_sources_practice`; KNOWN_ISSUES A34). A `SHFL` reads its
  register operands when its unit serves it, not at issue, and the scoreboard simulation registers under a read barrier
  only the address registers of a long-latency producer: a shuffle has none, so a schedule that dropped the wait of an
  overwriter of a shuffle's source passed with every count at 0 — while the barrier allocator under `CUBIT_SYNC_CLASSES`
  did protect that operand. The walk goes from every shuffle, along every path, to the first instruction that rewrites
  one of its general-register sources. Three waits release the source — each measured right by the stall-floor probes of
  the same day, on both card models: on the shuffle's read barrier, on its own write barrier, on the write barrier of a
  younger shuffle (the unit is served in order). A shuffle that rewrites the register is no pair (the vendor chains
  shuffles through one register 4 cycles apart), and the walk goes on behind it. **What it says about the vendor's own
  text** (the sm_120 census, every path): 0 pairs outside FIVE covers — the three measured ones and two more that are
  the vendor's practice and are counted apart (`CUBIT_VERIFY_SHFL: + N`, kind `shfl-source-practice`): a wait on the READ
  barrier of a younger shuffle (several shuffles read one register, only the youngest carries the read barrier, and the
  overwriter waits on that one) and a wait on the write barrier of a younger shared-memory load (a shuffle with no
  barrier at all in front of an `LDS`). 188 pairs of the census stand behind those two alone — 121 behind the first, 55
  behind the second, 12 behind either —, all on shuffles without a read barrier; the vendor's five schedules of the
  served MoE kernels and cubit's five have 0 of either kind. No schedule changes: under `CUBIT_SYNC_CLASSES` the allocator
  protects a shuffle's source already; on the default path it does not, the verifier names such a pair, and nothing that
  serves has one. `tests/shfl_source_paths.rs` (3), `tests/ps_s2_sites.rs` (+3, written by session EM-7; 1 red before),
  five unit tests.
- **BUG-490 — the certified transfer function took the first register that is not `RZ` for the destination of an atomic,
  a `SYNCS` word, a shuffle and a uniform-result warp word** (`reg_liveness::reg_xfer`: the sets `cubit ra`, `cubit sched`,
  `stallfix` and the path walks of `CUBIT_VERIFY` stand on, and under `CUBIT_SYNC_CLASSES` the scheduler's operand model).
  When the destination slot held `RZ` / `URZ` — a word that returns nothing — or the word has no slot at all, the NEXT
  register became a definition and was no use, with `known: true`: the datum of `ATOMS.MAX.S32 RZ, [..], R58` and of
  `ATOMG.E.ADD.S32.STRONG.GPU PT, RZ, desc[UR10][R10.64], R17`, the value of `SYNCS.EXCH.64 URZ, [..], UR4`, the count of
  `SYNCS.ARRIVE.TRANS64 RZ, [..], R0`, the phase of `SYNCS.PHASECHK.TRANS64.TRYWAIT P0, [..], R2`. To the register
  allocator a value that only such a word reads was dead from its last other reader on: it shared a register with a
  value that lives in between. Found by the write-after-write walk above, which printed 168 false pairs in 14 census
  listings when it took a producer's result from these sets. **Now the slot is positional:** the register in front of the
  memory operand (the first register operand of a word without one); `RZ` / `URZ` there defines nothing and does not
  hand the role on; every register behind the memory operand is read. **What the vendor's text says** (the sm_120 census,
  154 listings, an edge vote inside one basic block; 12 620 registers behind the memory operand of such a word — `ATOMS`
  3 864, `ATOMG` 18, `SYNCS.ARRIVE` 1 100, `SYNCS.EXCH` 2 670, `SYNCS.PHASECHK` 4 968): written immediately in front of
  the word with no other reader 4 972 times (a dead write if the word did not read it), read behind the word before the
  next write 0 times, written again first 3 899 times (a dead definition if the word had defined it). **Reach:** nothing
  that serves carries such a word — 101 production sources, 160 committed cubins, the attention builds: no atomic, no
  `SYNCS`, no `ELECT` / `REDUX`, and every shuffle has a real destination — and the default assembly path does not read
  these sets. cubit's five schedules of the served MoE kernels under `CUBIT_SYNC_CLASSES` are byte for byte what they
  were; on the vendor's census under the switch 7 false `UNPROTECTED RAW` lines (a reader of the datum behind
  `ATOMG … PT, RZ`) and 2 false hazard warnings are gone and nothing else moves; without the switch nothing moves.
  `tests/bug490_zero_destination_slot.rs` (6, 5 red before); KNOWN_ISSUES A37.

## Unreleased — 2026-11-11 (session SCH-5: the covers of a warp shuffle's source on two card models, write after write, producers of other classes on one write barrier, the yield flag — a tool version and result files only, no source line changes)

- **`tools/stallfloor/probe.py` 16 – 18.** Kind `war` on a shuffle's source: the overwriter `IADD3.it` (it adds (iteration index + 1) × a
  constant, so a wrong thread names its late iteration), `behind: write_waiter` (the overwriter behind a waiter of the shuffle's
  own write barrier), `behind: younger_write` (a barrier-less shuffle under a younger shuffle's write barrier). Version 18: WRITE
  AFTER WRITE — `store` names the first writer of a register (`LDS.dst`, `LDG.dst`, `LDC.dst`, `S2R.dst`, `SHFL.dst`, `LDS128.dst`),
  the overwriter is the second (`IADD3`, `IADD3.it`, or a scoreboarded `LDS` / `LDG` / `SHFL`); kind `ord` with a younger producer
  of another class (`S2R`, `S2UR`, `LDC.64`; older `LDC` / `SHFL`), on one write barrier with `older_barrier: same`; `"yield": "set"`
  puts the yield flag on the swept instruction of a `raw` / `mma` request. The runner is still version 12's: every batch of these
  files also ran under `probe.py 14` with the same floors. Selftest 1 054 models.
- **The three covers of a shuffle's source that vendor text uses are right — on the Server card and on a card of the Workstation
  Edition alone and at its 400-W limit** (KNOWN_ISSUES A34; `probe_sm120_20261111_b20.json`, `_b21.json`, `_b25.json` and the `_ws_`
  files of `_b20` / `_b21`). The overwriter behind a waiter of the shuffle's own write barrier 0 not right of 993 392 640
  thread-launches (0 of 662 261 760 when the shuffle also carries a read barrier nobody waits), a barrier-less shuffle under a
  younger shuffle's write barrier 0 of 1 324 523 520 — in each of four runs. Without a cover the rewrite is wrong at every
  occupancy above one warp per SM (654 214 848 of 1 324 523 520 on the Server card); the late read is the loop's first iteration,
  reaches to 200 cycles, is gone at 300, and with stores in flight in front of the shuffle every iteration is late — a start-up
  effect of the memory traffic ahead, not a distance to schedule by.
- **Write after write** (KNOWN_ISSUES A36; `_b22.json`). With the second writer waiting the first's barrier 0 not right of
  1 379 712 000; an ALU second writer that does not wait leaves the first writer's value at every distance up to 90 once an SM
  runs 8 warps (behind `LDS`, `LDG`, `S2R`, `SHFL`); behind `LDC` there is a floor, 20 – 45 by occupancy; two producers one unit
  serves in order need no wait, a shared and a global load in either order do. The scheduler's WAW rule (BUG-485) is what the
  silicon needs. The same classes and binding floors on a card of the Workstation Edition, alone
  and at its 400-W limit (`_b22_ws_…`, `_b23_ws_…`).
- **A write barrier counts producers of different classes too** (KNOWN_ISSUES A32; `_b23.json`): `SHFL` + `LDC.64`, `LDG` + `S2R`,
  `LDG` + `S2UR`, `LDG` + `LDC.64` on one barrier 0 not right of 369 141 760 each, the same pairs with the older producer bare
  183 037 088 … 367 697 920.
- **The yield flag moves no floor** (`_b24.json`): seven pairs with and without it — ALU → store data 3, → load address 4, ALU →
  ALU 4 / 5, two `QMMA.SF` 1, the A-fragment hold 5, the B fragment 1 — on six grids.
- **`probe.py` 19 and two more cover shapes of a bare shared load** (KNOWN_ISSUES A32; `_b26.json`): two-load requests learn
  `far: base2` (the younger load through another base register that holds the same address) and `older_guard: true` (selftest
  1 072). A bare older load under a younger load's barrier is right in all ten shapes — the vendor's four pairs with the
  younger load through another base register on the same line (also under a true and a false guard), and four with a guarded
  older load: 0 not right of 5 465 415 680 thread-launches, the block's positive control wrong in 285 467 168 of
  286 361 600; the same zeros on a card of the Workstation Edition, alone and at its 400-W limit
  (`_b26_ws_…`).
- **`probe.py` 20 and the operand-reuse flag** (KNOWN_ISSUES A39; `_b27.json`): a new kind, `reuse` (selftest 2 353) — a word
  reads a register through a source-register slot with the flag, the register is written, a reader takes it through the same
  slot 1 … 5 words later. The reader gets the OLD value: not right in 1 082 070 784 of 4 434 032 640 thread-launches, in 36
  of 36 shapes with an ALU writer, where the same text without the flag has 0; on a card of the Workstation Edition
  1 074 012 576 alone and 1 023 852 000 at its 400-W limit (`_b27_ws_…`). Zero in every run: across a taken
  branch, behind a write by an unflagged reader of the slot, through another slot, without the yield flag, with no write.
  A flag may stay only where the register is not written before the next reader through that slot; clearing it is always
  correct.
- **`probe.py` 21: the barrier recycle, two further covers of a shuffle's source, mixed-form load bursts** (KNOWN_ISSUES A32,
  A34; `_b28.json` – `_b30.json`; selftest 2 429). A reader of the OLDER load's register with no wait, 1 / 2 / 4 cycles behind
  a younger load whose own word waited the older load's barrier and set it again: 0 not right of 3 941 683 200 thread-launches
  in six shapes. The overwriter of a shuffle's source behind a wait on a younger shuffle's READ barrier, or on a younger
  `LDS`'s write barrier: 0 of 1 793 049 600 each (the unwaited rewrite of the same block wrong in 196 597 600 of 312 734 720).
  N = 3 … 13 shared loads of mixed forms behind one wait: 0 of 5 955 840 000; N loads with the yield flag on every load: 0 of
  1 905 868 800. The Server card; the same zeros, with both positive controls wrong, on a card of the Workstation Edition
  alone and at its 400-W limit (`_b28_ws_…`, `_b29_ws_…`, `_b30_ws_…`).
- **Fifteen pair classes without a table cell, measured** (`_b31.json`; `probe.py` 21 as it is): producer → consumer classes the
  dependency table prices by its default 6 have floors of 3 (eight classes into store data), 4 (`PRMT` → `LEA`), 5 (five
  classes) and 6 (`CS2R` → `LOP3` r1) — none above the default; 0 not right of 2 207 539 200 thread-launches at and above
  the floors. The Server card; the same floors on every grid, with the same zero, on a card of the Workstation Edition alone
  and at its 400-W limit (`_b31_ws_…`).
- **`probe.py` 22 and 22 more pair classes without a table cell** (`_b33.json`, `_b35.json`; selftest 2 891): kind `raw` learns float
  consumers (`FMUL`, `FADD`, `FFMA`), `MUFU.RCP`, the multiplier register of `IMAD` / `IMAD.WIDE`, the 32-bit `IADD`, `IABS`, the
  second register of a pair producer, and a salt in the checksum (a producer of zeros left the checksum of a kernel that never
  ran). None of the 22 floors is above the default 6; the eight classes with the producer `CS2R` sit exactly on it (`CS2R` →
  `FMUL` r2: 6 for both registers of the pair), the others at 1 … 5; 0 not right of 2 759 424 000 thread-launches at and above
  the floors. `CS2R` → `STS` data stays 3 with the salt. The Server card; the same floors on every grid, with the same zeros,
  on a card of the Workstation Edition alone and at its 400-W limit (`_b33_ws_…`, `_b35_ws_…`): no floor is above the default
  there either, and the `CS2R` classes sit on it in both clock states.
- **N shared loads all on one write barrier in front of one wait, N = 3 … 13** (`_b34.json`; `probe.py` 21): 0 not right of
  4 288 204 800 thread-launches in 18 sets of plain and mixed forms; each set's twin without a barrier and a wait is wrong in
  100 %. The Server card, one clock state — and, with the same zeros, a card of the Workstation Edition alone and at its 400-W limit
  (`_b34_ws_…`).
- **`probe.py` 23: sets of producers on one write barrier, and a load behind a tensor instruction** (`_b36`, `_b37`, `_b38` and their
  `_ws_` files; selftest 3 213). Kind `ord` learns sets of 2 … 17 producers — global loads of 128 bits and of a byte, `LDC`, `LDC.64`,
  `MUFU.EX2`, a shuffle, a tensor set whose reader is an `HMMA` — with kernels of 88 registers, and a cold variant whose loads read
  never-written lines of the output buffer; kind `mma` learns a load as the overwriter of a fragment register. Eleven producer sets
  of an attention kernel (up to 17 global loads on one barrier in front of one wait): 0 not right of 1 626 726 400 thread-launches;
  the tensor set `LDSM.16.M88.4` + `LDS` + `LDS` with its `HMMA` reader: 0 of 300 318 720; the cold 17 and 9 loads: 0 of 375 398 400,
  the cold kernels 18 – 29 × slower than the warm ones at 16 and at 2 × 9 warps per SM; every twin without a barrier and a wait wrong in 100 %.
  A load (`LDS`, `LDSM.16.M88.4`) that rewrites a register of an `HMMA`'s A or B fragment is right from the next issue cycle on:
  0 of 4 885 171 200 at 1 … 8 and 45, where a fixed-latency `MOV` on the A fragment is wrong at 2 and 4. Each on a card of the
  Server Edition and on a card of the Workstation Edition alone and at its 400-W limit.
- **`probe.py` 24: a fixed-latency producer in front of ONE operand register of a tensor instruction, relative consumers, and the
  hold of each register of the A quad** (`_b40` … `_b43`; selftest 3 296; a card of the Server Edition, one clock state). Kind `raw`
  learns tensor consumers — a register of the accumulator, of the A quad, of the B pair of a `QMMA.SF` / `HMMA` with uniform
  fragments — and relative consumers for content the host does not know (the uniform operand of a `QMMA.SF`, the `CS2R` forms
  that read a special register); every request has a positive control of its own, and a class whose control is not wrong has no
  result. The dependency table prices every one of these pairs by its default 7 and no floor is above it: the accumulator behind
  the 64-bit `CS2R` and behind `MOV` 1 (0 not right of 735 846 400 thread-launches in each of five requests), `FMUL` → the
  accumulator of an `HMMA` 2, the B pair behind the immediate-mask `LOP3` 2, the uniform operand behind `UMOV` 1, the A quad behind
  `MOV` 6, 1, 5, 1 for its four registers. The hold of the A quad BEHIND the instruction is 1, 5, 1, 6: the fourth register is held
  one cycle longer than the second, on which the hold of 5 had been measured (a rewrite 5 cycles behind: not right in 27 238 016 of
  36 792 320; the verifier's 8 covers it). `CS2R.32 R, SR_CgaSize` → `IMAD`: floor 5, one cycle under the 64-bit forms (`SRZ`, the
  timer: 6).
- **`probe.py` 24, second part: the accumulator of a tensor instruction is held 8 cycles — the verifier's hold, with no cycle to
  spare** (`_b44`; selftest 3 330). Kind `mma` learns `hold_c_mov`: an instruction whose result goes to another quad than its
  accumulator, and a `MOV` that rewrites one accumulator register behind it. The hold is 1, 1, 8, 8 for the four registers, for
  `QMMA.SF` and `HMMA.16816.F32.BF16`: a rewrite of the third or fourth register 7 cycles behind is not right in 16 950 080 and
  18 137 728 of 18 396 160 thread-launches, never from 8 on; the same on a card of the Workstation Edition alone and at its
  400-W limit.
  The `_ws_` files of `_b40` … `_b43`: on a card of the Workstation Edition, alone and at its 400-W limit, 34 of 36 classes give
  the Server card's floor; `MOV` in front of the accumulator's second register 1 | 2 | 1 and `FMUL` in front of the accumulator of an
  `HMMA` 2 | 2 | 1 (a rare event at distance 1; the floor over the three states is 2 for both); none above the default 7.
- **`probe.py` 25: a positive control for every kind-`raw` pair; the accumulator's hold against `CS2R` and `PRMT` is 8 too; the
  uniform base of a shared store is held 1 cycle** (`_b45`, `_b46` and their `_ws_` files; selftest 3 604). `"control": "stale"`
  now works on any `raw` request: the producer's instruction behind the consumer and its checksum — a class whose control is not
  wrong has no result. New consumers: the register-register `IADD.64` (low and high word of either operand pair), `PRMT.r3`,
  `STG.a0`; kind `mma` `hold_c_cs2r` / `hold_c_prmt` with `"dest": "a"`; kind `war` `STS.ubase`; `table_cell` reads
  `producer_forms`. Measured on a card of each edition, the Workstation card alone and at its 400-W limit: `CS2R R, SRZ` and `PRMT`
  on the third or fourth accumulator register 8 cycles behind a tensor instruction are right (0 of 18 396 160), 7 cycles behind
  not right in 15 652 160 … 18 143 936; `UMOV` rewriting the uniform base of a shared store 1 cycle behind it
  never reaches the store; 28 pair requests of default-priced classes give floors 1 … 5, none above the default.
- **`probe.py` 25, second part: five cells of the dependency table stand exactly on their measured floor; the uniform selector
  of a `QMMA.SF` is held 1 cycle** (`_b47` and its two `_ws_` files; selftest 3 656). New: the consumer `LEA.r2` (the unshifted
  operand of `LEA`), kind `mma` `hold_u_umov` / `sens_u_umov` (the selector's hold, relative to the same instruction issued 60
  cycles earlier). Measured on a card of each edition, the Workstation card alone and at its 400-W limit: `PRMT → LOP3` r1 4,
  `LEA → IMAD` r3 5, `SHF → PRMT` r3 4, `IMAD → PRMT` r1 5, `IADD3 → LEA` r2 4 — each equal to its cell in every state, one
  cycle closer not right in 94.0 … 99.99 % of the thread-launches; `UMOV` rewriting the selector 1 … 45 cycles behind a
  `QMMA.SF` never reaches it; every positive control not right in every thread-launch.
- **`probe.py` 26: a throughput probe (kind `thr`), a wait carried by a guarded instruction (kind `gw`), the base register of a
  load rewritten by a younger load (kind `lb`)** (`_b48`, `_b49`, `_b50`, a card of the Server Edition; selftest 3 696; readers
  `read_thr.py`, `read_gw.py`). Kind `thr` times a synthetic stage loop with four `QMMA.SF`, one `LDS.128` and `PRMT` /
  `LOP3.LUT` groups in which one control field changes per slot, at one warp per SM and at full grids, every kernel checked: a
  wait bit on a free barrier, a read barrier on the tensor instructions and the re-arm wait change nothing (−0.11 % … +0.02 % at
  one warp), one instruction that waits on a load in flight earlier than its reader costs +14.3 % at one warp per SM, +19.6 % at
  8 and +1.6 % at 32. Kind `gw`: a wait on an instruction whose guard is false holds the reader behind it (0 of 1 913 200 640;
  the same text without the wait bit is not right). Kind `lb`: right at every distance 1 … 45 (0 of 239 150 080; with the yield
  flag 0 of 220 753 920).
- **`probe.py` 27 and 28: a wait under another predicate (kind `gp`), the readers of a `CS2UR` result, a set of global loads
  under two predicates on one write barrier (kind `ord` with `pguard`)** (`_b51` … `_b56`, a card of the Server Edition;
  selftest 4 047; readers `read_lt.py`, `read_gp.py`, `read_raw27.py`, `read_set2p.py`). `_b51`: the landing time behind a
  scoreboarded producer grows with the warps an SM runs (32 / 63 cycles at one warp per SM, not up to 255 at 2 × 9) — a
  measurement, never a permission. `_b52`: a wait carried by an instruction that another predicate nullifies holds (0 of 4 341
  493 760; the same text without the wait bit not right up to 17 cycles). `_b53`: a reader of a `CS2UR` result closer than 6
  cycles reads the old content and a write barrier named by the `CS2UR` holds nothing (the same counts with the barrier and the
  wait as without). `_b54` … `_b56`: one wait of the reader holds a write barrier armed by global loads under two different
  predicates — the 2-set and the 17-producer chain of an attention kernel, each predicate true, false, a lane bit or a counter
  bit, P0 the same or another value from pair to pair, warm and cold lines: 0 of 1 601 699 840 over 56 requests; the same texts
  with that wait bit moved behind the reader not right wherever a producer executes. Twenty requests are void and left out of
  two files (`void_requests`); `_b56` shows on outputs why the ten of `_b55` are.
- **`probe.py` 29: the scale set — unguarded shared-memory loads armed on one write barrier without a wait, read behind ONE wait
  by guarded tensor instructions and by `MOV` (kind `ord`, the letters `S` and `D`)** (`_b57` … `_b59` and their `_ws_` files;
  selftest 4 198; reader `read_set2p.py`). Two and three plain `LDS`, and two mixed flights of `LDS` + `LDS.64` (seven and five
  loads) of a schedule of a vendor's MoE kernel whose loop loads do not wait on the barrier they arm, with their views by single
  readers: 0 of 877 854 720 thread-launches not right over 31 requests on a card of the Server Edition, on a card of the
  Workstation Edition alone and at its 400-W limit (522 cells, the same verdict in the three states); the same texts with that
  one wait bit behind the reader instructions not right. The generator counts the cycles of every such body. Four requests under
  lane-dependent guards of a tensor instruction are void and left out. **The Workstation column of `_b49` … `_b56`** (twenty
  `_ws_` files with those of `_b57` … `_b59`): every request with its wait right in every thread-launch in the three states,
  every floor the same, 6 558 of 6 564 cells with the Server card's verdict — a wait carried by an instruction whose guard is
  false or that another predicate nullifies, and one wait on a write barrier armed under two predicates, are right on two card
  models; a reader of a `CS2UR` result closer than 6 cycles is wrong on both.
- **`probe.py` 30: the cover set — a bare shared-memory load under the write barrier of a younger load of the same pipe (kind
  `ord`, `"forms": "<bare>,<cover>"`), and `"noload"`** (`_b60` and its two `_ws_` files; selftest 4 416; reader
  `read_set2p.py`). The reader of the bare load's register stands behind ONE wait on the younger load's barrier: a bare `LDS`,
  `LDS.64` and guarded `LDS.128` under a younger `@P LDS.128` whose guard is false, true or a counter bit; the bare load 3 … 66
  cycles in front of the reader; the bare load slow (the 32 lanes of a warp on one bank) under a fast or a nullified cover and
  the reverse — 0 of 808 550 400 thread-launches not right over 25 requests on a card of the Server Edition, on a card of the
  Workstation Edition alone and at its 400-W limit; the same texts with the reader in front of the wait not right. A
  bank-conflict load lands later than 66 cycles where a conflict-free one has landed by 32 at one warp per SM. A scale set with
  no load at all shows that a tensor instruction under a guard that differs between the lanes of one warp departs from the
  lane-by-lane host model — the four void requests of `_b57`.
- **`probe.py` 31: a predicate producer (kind `raw`: `ISETP` → the predicate input of `ISETP`, → a guard), two producers on one
  write barrier read at the YOUNGER result (kind `ord`, `"read": "younger"`), a set under THREE predicates with negated guards
  (`"pneg"`, the prefix `j`, the set letter `T` = `LDG.E.128.STRONG.GPU`)** (`_b61` and its two `_ws_` files; selftest 4 733;
  old requests give the same texts). On a card of the Server Edition, on a card of the Workstation Edition alone and at its
  400-W limit — the same verdict in 1 284 of 1 284 cells: three guarded `LDG.E.128.STRONG.GPU` on one write barrier behind ONE
  wait, 0 of 338 821 120 thread-launches not right (without the wait every thread-launch in which a load executes is wrong, also
  180 cycles behind the loads); `LDC` + `S2UR` on one write barrier, the reader of the `S2UR`'s result behind the one wait, 0 of
  202 357 760 — also where the `LDC` lands while the `S2UR` is still in flight: the barrier holds the reader until both have
  landed; a predicate written by `ISETP` is read by the predicate input of another `ISETP` from 5 cycles (at 1 … 4 the previous
  predicate) and by the guard of a load from 13 — both equal to the table's cells, no cycle to spare. The pair `isetp_isetp` of
  `stall_floors_sm120_20261110_pairs.json` (floor 1) measured nothing: its consumer was true whatever the predicate held (the
  README's row says so).
- **`probe.py` 32: pairs on a uniform register (kind `raw`: the uniform producers `ULEA`, `USHF`, `ULOP3`, `VOTEU`, the uniform
  predicate producer `UISETP`, fourteen consumers) and a tensor reader under a guard (`"rguard"`, `"upguard"`)** (`_b63` and its
  `_ws_` file; selftest 4 835; old requests give the same texts). On a card of the Server Edition and on a card of the
  Workstation Edition, each with the probe alone — the same verdict in 4 776 of 4 776 cells and the same floor in 228 of 228:
  thirteen pairs on a uniform register that the table prices by its default of 13 have floors of 1 (`UMOV` → `ULEA`, → `USHF`, →
  `ULOP3`), 2 (`VOTEU` → `FLO`, → `POPC`), 4 (`UIADD3` → `ULEA`, `ULEA` → `ULEA`, `USHF` → `ULOP3`, `ULOP3` → `USHF`), 6 (`ULEA`
  → `LEA`, → `IADD3`) and 8 cycles (`ULEA` → the uniform base of a shared store, two forms); `UMOV` → `UIADD3` has floor 1 (the
  cell is 4); a `CS2R` result is read by the accumulator of a guarded `QMMA.SF` from 1 cycle (0 of 7 358 464 000 thread-launches
  not right on each card, the guard true, a bit of the iteration counter or false), as is a guarded `UMOV` by the word's uniform
  operand. No cell of the table changes in this commit. The pair `UISETP` → `BRA.U` of the tool is in no result file: its batch
  hung a launch on one card (the README's kind row says so).

## Unreleased — 2026-11-11 (session SCH-4: the stall-floor probes on grids that hold two CTAs per SM and on production's card model in two clock states — tools and result files only, no source line changes)

- **`tools/stallfloor/probe.py` 12 – 15.** The shared memory a probe kernel declares is per grid: `c2w9s` (49 152 B per CTA) and `c4w8`
  (24 576 B) really hold two and four CTAs per SM — `c2w9` never did (the label correction of the same day, KNOWN_ISSUES A31) —, and
  the runner records the launch → synchronize time per kernel, from which co-residency is read (`probe_sm120_20261111_b14.json`:
  376 CTAs take 246.7 µs with 65 536 B each and 129.0 µs with 49 152 B, against 128.5 µs for 188). **`probe.py run` refuses outside a
  container**: it opens a CUDA context on device 0, which on a shared machine is somebody else's card (`PROBE_FAKE=1 | 2` for a CPU
  rehearsal, `PROBE_ALLOW_HOST=1` where device 0 is yours). New `ord` shapes: N = 2 … 8 shared loads in flight behind one wait
  (`nload`, `place`, `barrier`; the reader takes every register within N / 2 cycles of its wake-up; `barrier: none` is the positive
  control), two loads on ONE write barrier (`older_barrier: same`), the younger load on the same base register 0x200 away
  (`far: off`), a guarded younger load (`younger_guard`), pairs with `LDS.64` and `LDS.U16`; `gen` refuses a 64-bit data pair on an
  odd register. Version 15: kind `war` learns the SOURCE register of a warp shuffle (`SHFL.BFLY.src`, `SHFL.IDX.src`; the host
  model's new operation moves a register between lanes). Selftest 951 models.
- **A write barrier counts its producers; the eight-load counter-example of the load batching did not reproduce; the allocator is
  unchanged** (KNOWN_ISSUES A32; `probe_sm120_20261111_b16.json`, `_b18.json`). A global and a shared load of one thread on one write
  barrier: 0 not right of 241 361 920 thread-launches per pair, while the same pair with the older load bare is not right in
  97.5 – 100 %. N shared loads behind one wait, also eight `LDS` 1 KB apart on one barrier at 2 CTAs per SM: 0 of 2.1 × 10^9, the
  positive control 100 %. A bare load covered by a younger load's barrier in the shapes of a vendor-compiled serving kernel
  (`LDS.64`, `LDS.U16`, a guarded younger load with its guard true and false): 0 of 3.0 × 10^9.
- **The MMA rows on production's card model, two cards, two clock states** (`probe_sm120_20261111_b<n>_ws_<card>_{alone,capped}.json`):
  two `QMMA.SF` of a warp right from 1, the A-fragment hold 5 (wrong at 1 – 4), the B fragment 1 — the Server card's numbers on two
  cards of the Workstation Edition, alone (busy clock mean 2 708 – 2 864 MHz) and at the 400-W limit beside a sustained load (400 W
  median, 2 286 – 2 449 MHz); 0 not right of 110 376 960 thread-launches at the floor and at floor + 1 per request in every run
  (`_b13`); the same on the served grid 2 × 9 as it really is and on `g32` (`_b14`, `_b17`). The digests carry `conditions.card`,
  `power_median_w`, the clock percentiles and the state's name. The load family (`_b16`, `_b18`) and the grids of `_b14` read the
  same on both cards in both states. The fast state (busy clock mean ≥ 2 800 MHz) was reached on one of the two cards only. No
  table and no edition entry changes with these files.
- **The source register of a warp shuffle has no safe distance without the wait** (KNOWN_ISSUES A34; `probe_sm120_20261111_b19.json`).
  `SHFL.BFLY` / `SHFL.IDX` and an ALU rewrite of the source register 1 … 45 cycles behind it: with the read barrier on the shuffle
  and the overwriter waiting it 0 not right of 447 078 400 thread-launches; the overwriter not waiting — right from 1 at one warp
  per SM, not right in 83 – 100 % of the thread-launches at every distance at 8 warps per SM and in 33 – 59 % at 32, one late
  iteration of 256 per wrong thread. Measured are the overwriter that waits nothing and the one that waits the read barrier; the
  two other covers of vendor text (the shuffle's own write barrier, a younger shuffle's) are not. The allocator keeps a wait; the
  verifier does not see it gone.

## Unreleased — 2026-11-11 (session T-28: a candidate schedule is held to its seed by the DISTANCE of every finding, not only by its key — `cubit legality-diff`; the mechanics of a 'silicon' edition of the sm_120 dependency table — opt-in by name, shipped with no entry; `cubit asm` refuses a kernel with a multi-register operand off its grid on sm_120 — BUG-488; `CUBIT_VERIFY`'s store-path walk follows a dispatch; `depdump --scheduler`; every other default path byte for byte)

- **`cubit legality-diff <seed.jsonl> <candidate.jsonl>` — the rule a candidate schedule is held to against its seed: no
  finding the seed does not have, and none CLOSER than the seed has it.** `CUBIT_VERIFY_JSON` gives the findings of the three
  legality checks with their instruction indices, and the rule of 2026-11-10 was a set difference of the keys (kind + indices):
  the counts are not a verdict, because a listing of the vendor's assembler has findings of every class. A schedule search
  then took one cycle off pairs the vendor's schedule ALREADY has below the table — `[225] IMAD.SHL.U32 R6` → `[226] LDC R44,
  c[0x2][R6]` from 4 to 3, the index of a jump table; `[227] SHF` → `[228] BRX` from 4 to 3 — and the key of such a pair does
  not change: **12 of 14 one-cycle lowerings on a served kernel left the three key sets identical.** The line always carried
  the distance; `legality::compare` reads it now: a dependency finding with a smaller `have`, a store path with a smaller
  `distance` is `closer`, and `closer` refuses a candidate like `new` does (the scoreboard findings carry no distance and are
  compared by key). All 14 are refused. Every finding of the line counts, whatever its class — a store → overwriter pair on
  the address register of a shared store, which the count of `CUBIT_VERIFY_PATHS` leaves apart, is `new` when the seed does
  not have it. Two lines that are not reports of one instruction list under one model and one table (another kernel,
  instruction count, `sync_classes`, dependency table) are not comparable, and that is not clean either. Exit code 0 only when
  every kernel of both files is clean; `--json <file>` writes one object per kernel (schema `cubit-legality-diff-1`).
  `tests/legality_diff.rs`.

- **`tables/dep_latency_sm120_silicon.json` — an edition of the dependency table, read only when named.** The table of
  `CUBIT_SCHED2_LAT=sm120` is the vendor assembler's practice, raised where silicon asked for more; the probes of
  `tools/stallfloor/` also find floors BELOW some of its numbers (two block-scaled MMAs of a warp are right from 1, the row says
  16). Such a number is only as good as its evidence, so it does not go into the table: it goes into an edition — the same table
  with a lower number in exactly the entries the file lists (`src/dep_edition.rs`). `CUBIT_SCHED2_LAT=sm120-silicon` gives it to
  the scheduler (with `CUBIT_SCHED2`, like every table), and the new `CUBIT_DEP_TABLE=<sm120 | sm120-silicon | path>` names the
  table of the read-only checks (`CUBIT_DEP_VERIFY`, `CUBIT_VERIFY_JSON`, `CUBIT_DEP_CELLS`) — until now a frozen listing could
  only be checked against the default table, because `CUBIT_SCHED2_LAT` is refused without `CUBIT_SCHED2`. The check's line
  names the edition (`table sm_120 edition sm120-silicon (N entries)`); the JSON line gains `dep.edition` under it and only
  under it. Unset, nothing changes: the same table, the same lines, the same bytes.
- **The rule an entry is held to is code, not a convention.** `L` = measured floor + 1; the floor has a wrong result below it
  in the same family, or is the declared interlock at 1; an entry names an existing cell, one pair of member classes of a
  resource, or a hold, and never raises it; a role that borrowed a lowered cell (`r3h` from `r3`) keeps today's number. The
  evidence — probe digests under `tools/stallfloor/silicon/`, each named with its sha256 — must hold the Server Edition card
  and at least two Workstation Edition cards (the floor of a model is the maximum over its cards: two cards of one model were
  measured one cycle apart on events of the order of 10^-4), each of those in two clock states — the SM clock at 2.8 GHz or
  more, and the card at its 400 W cap under load; every run with the floor right at the four occupancies (and at the served
  grids for a tensor row), clean controls, nothing wrong at or above the floor, and 10^8 thread-launches right at the entry's
  own distance. An edition with an entry also records the floors of four production cards beside it (`witnesses`), and no
  cell lies below any of them + 1. `tests/dep_edition_silicon.rs` refuses an entry without its files, with an altered file,
  with one card model, with one card of the Workstation model, with one clock state, with fewer thread-launches, without its
  positive control, without its witnesses, below a witness — a test per way of falling short
  ([tools/stallfloor/silicon/README.md](tools/stallfloor/silicon/README.md)).
- **It ships with no entry:** none of the floors measured so far has the evidence the rule asks for. An edition without entries prices every
  kernel like the default table — pinned on the read-only check of two frozen listings and on the scheduler's build of eight
  sources, identical under both names. The write-after-read holds are a section of the format under the same rule; they are
  validated and carried, and the scheduler does not read them yet.

- **BUG-488 — on sm_120 `cubit asm` refuses a kernel with an operand that spans several registers and does not start on its
  grid: a pair on an odd register, a quad off a multiple of four.** Such a word assembles, disassembles and loads, and the kernel ends at
  its first launch with CUDA_ERROR_ILLEGAL_INSTRUCTION (715) or traps the card ("Misaligned Register") — on 2026-11-10 two
  probe kernels with an `IADD.64` pair on an odd register did. The grid was measured the same day (`tools/ra/`,
  `align_probes_sm120_20261110.json`: 23 of 23 off-grid kernels fault, 15 of 15 controls run) and only the wide `IMAD` had a
  guard (BUG-008). Refused now, each with the measurement in the message: the destination of `LDG.E.64` / `.128`, `LDS.64` /
  `.128`, `LDC.64`, `CS2R` (its pair form), `LDSM.….2` / `.4`, `LDCU.64`; the data of `STS.64` / `.128`; the 64-bit address
  pair of `LDG` / `STG`; every pair of `IADD.64`. The vendor's assembler emits none of it — 0 of 407 551 such operands in the
  sm_120 census, 0 of 43 896 in the hand-written production kernels — so no existing kernel changes; `RZ`, the one-register
  forms and the other architectures are not touched. The guard sits in the kernel assembler (`cubit asm`, its three assembly
  paths), not in the word-level encoder: `encode_instruction`, `cubit encode` and `asm-text` still assemble every register
  number a field holds — a word is a word, and the tables' measured rows are re-assembled that way. `CUBIT_ALLOW_OFF_GRID=1`
  writes the kernel anyway (a probe generator that measures this fault), as `CUBIT_DISABLE_ERRATA=1` does. Not covered,
  because not measured on sm_120: `MOV.64`, the data of a wide `STG`, the tensor forms outside BUG-037 (`.SF`, `.SP`).
  `tests/bug488_sm120_register_grid.rs` reads the result file: a kernel around every word that faulted is refused, a kernel
  around every control is written.

- **`CUBIT_VERIFY`: the store-path walk follows a dispatch.** The path-sensitive check of the stores' read barriers
  (`src/store_paths.rs`, 2026-11-10) ended its walk at a register-indirect branch, so a store in front of a `BRX` was
  checked against nothing behind it — in an nvcc-shaped kernel that is every store in front of a `switch`. The table of a
  dispatch lives in the constant section, not in the text; the walk now continues in every block that only a
  register-indirect branch can reach (no branch names it, no fall-through enters it: `cfg_flow`, the graph the barrier
  allocator already walks under `CUBIT_SYNC_CLASSES`) and in the block behind the dispatch — a superset of the table, so a
  path that exists is not missed and a pair may be reported along an edge the table does not have. Measured: the vendor's
  schedule of a served kernel with three dispatches stays at 0 pairs and a candidate of it that faulted on silicon keeps
  its 4; the production sources, the attention builds and the committed production cubins keep their 36 recorded pairs;
  the 166 census listings contain no dispatch. What stays outside the walk: a return (`RET` — a return site is not in the
  text, and "every instruction behind a `CALL`" reports pairs no execution has), a called routine's own writes and waits,
  and the same walk for scoreboarded results (a reader of a load on a path without the wait) — KNOWN_ISSUES A30. A local
  store (`STL`) is walked like a shared one. Read-only as before: no schedule changes, no byte changes.
  `src/store_paths.rs` (3 more unit tests, the first two red on the old walk), `tests/store_paths_verify.rs`.

- **`examples/depdump.rs --scheduler`: the scheduler's view of every instruction beside the certified sets.** The
  certified transfer functions (`reg_liveness::reg_xfer`, `pred_liveness::pred_xfer`) are fail-closed — a family outside
  their table has `known: false` and EMPTY definition / use sets: 59 008 of the 1 811 600 instructions of the sm_120 census
  (28 opcodes: `IADD` / `IADD.64` 18 738, `QMMA` 12 448, `USHF` 7 076, `ULEA` 6 823, `OMMA` 4 290, `USEL` 2 356, …), 111 of
  the 2 576 of a served MoE kernel. A schedule search that builds its dependency graph from `depdump` patched those words by
  hand. The sets exist: under `CUBIT_SYNC_CLASSES=1` the scheduler's own operand model (`sync_class::scheduler_xfer` — what
  the verifier and the barrier allocator judge an nvcc-shaped kernel with) lists them, with the pair of every 64-bit operand,
  the high half of a 64-bit address base and the fragments of a tensor instruction. `--scheduler` prints that view as
  `"sd"` / `"su"` (`[domain, number]`: `r`, `p`, `u`, `q`); without the flag the output is byte for byte what it was.
  **Neither view is complete alone — a graph takes the union** (docs/SM120_ASYNC_IDIOMS.md, "The two operand models";
  KNOWN_ISSUES A33): the scheduler's has nothing at all for 741 census instructions (the unguarded `ELECT`, `UTMACCTL`,
  `UPLOP3` from true inputs, `UGETNEXTWORKID`), one destination register for the 4-bit tensor instruction `OMMA`, and not
  the shared destination base of the three-operand `LDGSTS`. No rule of either model changes with this commit.
  `tests/scheduler_view_of_unlisted_words.rs` pins the view for the words of the served kernel and for the four gaps.

## Unreleased — 2026-11-10 (session SCH-3: the stall-floor probes as one tool with an absolute, host-computed oracle; the store cells of the sm_120 dependency table re-measured — no cell moves; tools and result files only, no source line changes)

- **`tools/stallfloor/probe.py` — one request, one isolated kernel family, an absolute oracle.** A request names a producer and a
  consumer form (`raw`), a store and an overwriter form (`war`), two loads (`ord`) or a tensor form (`mma`) and what is swept — the
  issue distance, the occupancy (1 … 32 warps per SM, the served MoE kernels' grids), the memory traffic in front. `gen` builds one
  frozen kernel per point and computes on the host the checksum every thread must end with, for "right" and for each failure
  hypothesis; `run` classifies every thread of every launch (one process per request); no reference kernel is the judge. The
  tensor family needs no fragment layout (uniform fragments, integer-valued accumulators: each result is its accumulator + K·a·b).
  `gen` refuses a kernel text the card would trap on (a 64-bit pair on an odd register). `tools/stallfloor/README.md`, harness v8.
  A hold request has a positive control (the same rewrite in front of the instruction must change the result) and may put
  tensor instructions in front (`front: mmaxK@S`).
- **The store latch against that oracle (KNOWN_ISSUES A27): the earlier distances were lower bounds.** An ALU instruction that
  rewrites the data or address register of a bare store: right from 1 at one warp per SM, from 105 at 8 warps with an idle memory
  pipe, at no distance up to 300 at 8 warps with 15 stores in front or (a shared store) at 32 warps; a global store at 32 warps
  without traffic from 90 … 300. A load that rewrites it never reached the store
  (six store / load pairs, also across the shared and the global pipe; 0 of 1.03 × 10^11 events each). The rule — a wait on the
  store's read barrier, never a distance — is unchanged.
- **Producer → store data 3, → the last register of `STS.128` 1, → `STS` address 1, → `LDS` address 4** at 1 / 8 / 32 warps per SM —
  the v5 floors, now absolute; every cell of the table is at or above them.
- **Two block-scaled MMAs of one warp are right at every issue distance from 1** (`QMMA.SF.16832.F32.E4M3.E2M1.E8`; another
  accumulator, the same, under guards; the served kernels' grids; also `HMMA.16816.F32` / `.BF16`): the resource row `mma` (16) is
  the vendor's spacing, not a silicon floor. **The operand hold of an MMA: a fixed-latency instruction that rewrites a register of
  the A fragment changes the result up to 4 cycles behind the MMA and never from 5** (the vendor keeps 8) — also with tensor
  instructions issued in front (one 7 / 8 cycles in front, eight back to back). **A register of the B fragment, upper or lower,
  is not a late operand at all**: rewritten 1 … 90 cycles behind the MMA it never changed the result, while the same rewrite in
  front of the MMA changes it in every thread (the positive control; `probe_sm120_20261111_b8.json`, `_b9.json`).
- **An older load without a write barrier, read when a younger load's barrier clears: across the two memory pipes there is no
  order in either direction** (`probe_sm120_20261111_b7.json`: older `LDS` / younger `LDG` wrong in 91 % of the thread-launches,
  older `LDG` / younger `LDS` in 49 %). Inside a pipe the probe stands on the allocator's own ground only — two loads of one
  thread from one line, one CTA per SM: 0 of 1.9 × 10^8 thread-launches each for `LDS`–`LDS`, `LDS`–`LDSM`, `LDS.128`–`LDS`,
  `LDG`–`LDG` — and does NOT widen the batching key (same opcode, same width, same address stream): the counter-examples in the
  comment of the load batching (shared loads 1 KB apart at 2 CTAs per SM, global loads of different streams) are not re-measured.
  With TWO loads in flight the order inside the shared pipe also held — at ONE CTA per SM (8 / 9 / 12 / 32 warps; the grid first
  reported here as "2 CTAs per SM" holds one: the correction below) — when the younger load reads another line
  1 KB away or is 16 bytes wide (`probe_sm120_20261111_b12.json`: 0 of 2.9 × 10^8 thread-launches in each of four shapes; `_b10`:
  the in-line pairs and the load-overwriter pairs on the same 376-CTA grid, 0 again) — a count per shape, not a wider key.
- **Correction, 2026-11-11: the probe grid `c2w9` is ONE CTA of 9 warps per SM, not two.** It launches 376 CTAs × 288 threads, every
  kernel of the tool declares 65 536 B of shared memory, and an SM of these cards has 102 400 B: one CTA is resident per SM, the
  grid runs as two waves of 188. `probe.py`'s text for the grid, the README rows and the result files `probe_sm120_20261110_b5.json`,
  `probe_sm120_20261111_b10.json` and `_b12.json` said "2 CTAs of 9 warps per SM"; the labels are corrected (each file carries a
  `correction` field), no count and no floor changes, and nothing under `tools/stallfloor` is measured at two CTAs per SM yet
  (KNOWN_ISSUES A31). The allocator's counter-example at ≥ 2 CTAs per SM is therefore not touched by these files.
- **The upper register of an `IMAD.WIDE` addend (role `r3h`) has a floor of its own: 3** (`probe_sm120_20261111_b11.json`; `MOV`,
  `IADD3`, `SHF`, `LEA`; the lower register in the same batch: 5, as known). The cell 4, whose basis was the vendor's census,
  holds with one cycle to spare.
- **Write-after-read behind a bare store, swept to 900 cycles with the number of late iterations**: a shared store's data is
  right from 450 – 600 cycles under load, a global store's with 32 warps and 15 stores in front not at 900; the tail is one
  iteration of 256 in a few threads. A load that rewrites a shared store's ADDRESS register never reached it either.
- Pairs the vendor's schedule of the served MoE kernels holds below the table, measured: `F2FP.SATFINITE…PACK_AB → IMAD.SHL.U32` 5,
  `IADD.64 → SHF.L.U64.HI` 5 (defaults 6; the vendor at 5), `UMOV → UIADD3` 1 (cell 4; the vendor at 2), `UMOV → MOV R, UR` 1
  (uniform default 13); `UIADD3 → UIADD3` 4, `UIADD3 → MOV R, UR` 6 and `CS2R → IMAD / IADD3 / LOP3` 6 are exactly the table's prices.
  Seventeen more (`_b7.json`): `IADD.64 → IADD.64` 4, `MOV → MOV` 5, `IADD3 (−R + imm) → I2FP / SHF` 4, `SEL ↔ PRMT` 5,
  `SHF / F2FP…PACK_AB → SEL` 5, `LOP3 / MOV → IADD.64` 5, `IADD.64 → LEA` 5 — the vendor's distances are the floors, the default 6
  is one or two above; `CS2R → IADD.64` 6 is the default itself.
  Result files `tools/stallfloor/probe_sm120_20261110_b*.json`, `probe_sm120_20261111_b*.json`. No cell is changed by this entry.

## Unreleased — 2026-11-10 (sessions CS-1 / CS-2: control classes of the synchronisation words — mbarriers, bulk copies, fences, release / acquire, `setmaxnreg`, collective regions —, the scheduler on the control-flow graph of an nvcc kernel, and the operand laws such a kernel needs; one opt-in switch, the default schedule unchanged)

- **`CUBIT_SYNC_CLASSES=1` (opt-in, sm_120): the synchronisation words have control classes** (`src/sync_class.rs`). Until now a
  `SYNCS.PHASECHK.TRANS64.TRYWAIT P0, …` left the scheduler without a barrier and its `@!P0 BRA` without a wait — on silicon the branch
  reads the stale predicate at every stall from 1 to 15 (327 680 of 327 680 consumer thread-launches of the probe): the predicate is a
  scoreboard result. Under the switch: the phase checks and `USETMAXREG.TRY_ALLOC` set a write barrier their reader waits (arming
  distance 2); the mbarrier words, the bulk copies and a cache control on one line read their operands late (read barrier, the
  overwriter waits); the async-proxy fence, the mbarrier init and `SYNCS.CCTL.IVALL` are ordered by tokens the next word of the family
  waits; `UBLKCP.S.G` / `UTMALDG` are issued at S12 without yield (**below 12 the launch fails**: measured at 1, 2, 4, 8); scoreboard 0
  belongs to the copy group in a kernel that commits one (`LDGDEPBAR` W0, `UTMACMDFLUSH` R0, `DEPBAR.LE SB0`); the release chain
  (`MEMBAR` S00 / S06, `ERRBAR` S00, `CGAERRBAR` S06) and the acquire (`CCTL.IVALL` waits the `.STRONG` load); `NANOSLEEP`, `YIELD`,
  `WARPSYNC`, `ENDCOLLECTIVE` at S05; the collective region of a diverged `shfl.sync` in ptxas's shape (the instruction in front of
  `WARPSYNC.COLLECTIVE` at S01 / S02 is an illegal-instruction fault). Table and evidence: `docs/SM120_ASYNC_IDIOMS.md`.
- **The same switch schedules a kernel of nvcc in place** (`src/cfg_flow.rs`): the barrier allocator and the latency legaliser run on
  the kernel's control-flow graph — out-of-line slow paths behind the last `EXIT` that return with a backward `BRA` are not loops,
  `BRA.DIV` / `.CONV` fall through, a `BRX` reaches its case blocks, `WARPSYNC.COLLECTIVE R, L` forks — and nothing is inserted (a
  branch carries its wait itself): the instruction count and the layout hold, so `cubit asm -T` over ptxas's cubin accepts the result
  without `--allow-stale-metadata`.
- **What such a kernel needs beyond the classes — six laws of the silicon, each isolated by ONE changed distance on ptxas's own
  schedule of the served MoE kernels** (wrong bits or a fault; ptxas's minimum from 1.9 M instructions of its schedules):
  (1) the high half of a 64-bit address base is a use — `LEA.HI.X R5` → `LDG [R4.64]` at 1 cycle is CUDA_ERROR_ILLEGAL_ADDRESS (ptxas:
  never below 5, 34 581 sites) — and so is the high half of a 64-bit register operand (`IADD.64`, `ISETP.*64`, the `BRX` / `RET`
  target: 15 681 sites, never below 5); (2) a predicate destination is a result — `LOP3.LUT Pd, Rd, …` had no destination for the
  scheduler, the guarded instruction stood one cycle behind it: wrong bits (ptxas: 13, 59 084 sites); (3) an MMA holds its source
  registers against a fixed-latency overwriter — at 2 and at 4 cycles wrong bits, at 6 identical; ptxas keeps 8 (56 723 sites) and sets
  no read barrier on an MMA, and cubit's read barrier does not replace the distance; (4) a uniform-datapath reader holds its uniform
  operands against a `UMOV` — `ULEA UR4, UR5, UR4 ; UMOV UR5` at 1 and at 2 cycles is CUDA_ERROR_ILLEGAL_ADDRESS (ptxas: 3, 2 246
  sites); (5) `F2F`, the float-format conversion, is a scoreboard result — it stood in no variable-latency list (they were learned
  from kernels without one) and was priced with the default 6; ptxas reads every one of 104 results behind a scoreboard wait, and
  without the barrier the reader 2, 6, 9, 12 and 15 cycles behind gives wrong bits (`BREV` is treated the same by census: 48 of 48
  with a write barrier, no silicon run); (6) the entry of a collective region (above).
  (3) and (4) are write-after-read distances, which no rule of the scheduler and no cell of the latency table covered
  (`sync_class::hold_operands`, a pass behind the stall model). **Followed as ptxas's
  practice, not law** (each broken alone gives identical bits): a result has landed 7 / 13 / 29 cycles before a word that changes the
  warp's thread set and an MMA 14 before a conditional branch (11 controls); control transfers at S05 or more with yield (`BRX` was an
  ALU instruction for `CUBIT_SCHED2`: S01); a reuse flag only on a word with yield and a stall of 1 or 2 (else the flag is dropped);
  no wait mask on `LDGSTS` / `SYNCS.ARRIVE` / the re-check / `FENCE` / the never-executed pads.
- **Where it stands on the served MoE kernels** (cubit's schedule from the plain instruction text, in the served module on the test
  host, bits against two recorded dumps): **`fc1_kernel_wg<4,1>` and `fc2_kernel_ws<4,1>` — bits identical in 7 of 7 processes,
  190 calls each, and in 190 calls with both in one module: the first mbarrier kernels scheduled by cubit that are right on
  silicon — at +16.7 % and +12.7 % kernel time (4 096 rows; +1.3 % and +0.6 % at 256).** The time is the barrier allocator's
  (ptxas's barriers with cubit's stalls: +1.2 %; cubit's barriers with ptxas's stalls: +17.8 %: 294 of 384 write barriers on
  scoreboard 0 against ptxas's 119 of 369); with `CUBIT_SB_SHARE=1` `fc1` is identical at +6.3 %, `fc2` fails to launch. Not a
  production path: KNOWN_ISSUES A29.
- **Measured, not copied**: `tools/stallfloor/` harness v7 (`sync_probes.cu`, `coll_probe.cu`, `syncfloor_gen.py`, `syncfloor_run.py`
  with one process per variant for the words whose wrong schedule faults or hangs) and its result files; `tools/sbcheck.py`, a
  path-aware scoreboard check on the same control-flow graph (0 unprotected reads in ptxas's own 36 kernels of the served MoE cubin,
  128 528 instructions); `tools/ccdev.py`, the control codes of a schedule that ptxas never puts on the opcode;
  `tools/stallfloor/war_census.py`, the write-after-read distances of a corpus and what a schedule has below them;
  `tools/stallfloor/scoreboard_class_census.py`, the opcodes whose results a corpus never reads without a scoreboard;
  `examples/opgaps.rs`, the definitions and uses the scheduler's operand convention misses; `examples/depslack.rs`.
- **Tests**: `tests/sync_classes.rs` (21) with seventeen fixtures; the cubins origin/main built from them without the switch (default
  model and `CUBIT_SCHED2` + table) are pinned by sha256 — the default path is byte for byte. Known and left as it is in the default
  path (KNOWN_ISSUES A29): the operand gaps of the first two laws, no operand hold, `F2F` at a fixed latency, a `BRX` at S01 under
  `CUBIT_SCHED2`, reuse flags
  kept on re-scheduled words, the convergence-barrier id written into byte 3 of a `BRA` inside a `BSSY` region, the read barrier of a
  hand-scheduled accumulator store rewritten to 0 in a partly frozen kernel, `BRA.DIV` taken for an unconditional branch by the
  allocator and by the legaliser.
## Unreleased — 2026-11-10 (session SCH-2: two prices of the sm_120 dependency table that were one cycle short — opt-in path only)

- **`CUBIT_SCHED2_LAT=sm120`: the upper register of an `IMAD.WIDE` result is priced apart, and `CS2R → IMAD` is 6**
  (`tables/dep_latency_sm120.json`: section `result_high`, one pair cell; `src/dep_stall.rs`; `tools/stallfloor/README.md`).
  A second session's probe (`stall_floors_sm120_20261110_em_blk3.json`: 392 kernels, three geometries, 20 launches) found the first
  kernels that the table called safe and silicon did not: a reader of the HIGH register of a 64-bit product one cycle too close
  (`IMAD.WIDE → LOP3` / `→ LEA` at the cell's 4: wrong; clean from 5), and `CS2R Rn, SRZ → IMAD` at the cell's 5 (clean from 6). The
  two registers of a wide product are not ready together: low from 1–3 issue cycles, high from 3–5. ptxas knows — the census split
  by result register (`result_register_census.py`, 63 701 pairs) has the low register read from 3 and the high one never closer than
  5, or 4 into the multiplier — but the cells were mined from the merged pairs. Now a reader of the upper register takes the larger of
  the pair's cell and its own (`result_high.cells`: 7, by the dense-cell rule of the table), and without one the pair's cell lifted to
  the largest measured floor (5). `CS2R → IMAD` takes the measured 6 (its 24 census pairs are the 32-bit form). **Nothing else moves:**
  532 of the 533 pair cells are byte for byte, the generator without the two new options still writes the previous table, a table
  without the section loads and prices as before, and no production kernel has either form — the attention cubins (`v41s1`, `v42`,
  `v43`, `v43b`, `v41s1b`) and the MoE schedule set rebuild to their digests. Tests: three in `src/dep_stall.rs` (every floor of the
  probe at or below what that register's reader is charged) and `the_upper_register_of_a_wide_product_is_read_later` in
  `tests/sched2_dep_latency.rs` with the schedule the parent built pinned next to it (three stalls 4 → 5); all four are red on the
  previous table. The default path does not read the table.

## Unreleased — 2026-11-10 (session T-27: `CUBIT_VERIFY` checks the read barriers of stores on every path — three unprotected store → overwriter pairs of a production kernel had passed as "0 broken WAR"; batches 6 and 7 of the B300 lane's candidate forms on sm103a / sm100a — `QMUL4` / `QADD4` with their operand selectors, the uniform-source `VIMNMX3` forms, one more scaled F2FP form (57 of 69 refs taken); a test of the suite that failed at random; the two results of `R2UR Pd, URd, Rs`; the legality checks as JSON)

- **`CUBIT_VERIFY_JSON=<file>`: the legality checks as data** (`src/legality.rs`, `tests/verify_json.rs`). `cubit asm` appends one
  JSON line per kernel (schema `cubit-legality-1`): `scoreboard` (the three counts of the `CUBIT_VERIFY` line, the wrap counts,
  the unresolved edges, and one finding per distinct kind / reader or overwriter / producer or memory operation / register),
  `store_paths` (the pairs of `CUBIT_VERIFY_PATHS`, the shared-address class apart, each with store, overwriter, register,
  operand, read barrier, distance) and `dep` (the four counts of `CUBIT_DEP_VERIFY`, every finding with producer, consumer,
  have, need, whether the price is a default, and the line of the text report; the blind spots). Read-only: the same bytes and
  the same output with and without it, no other variable needed. Written for a schedule search that holds each candidate against
  its seed: on the vendor's own `fc2` (10 / 2 / 233 on the scoreboard line, 96 dependency findings) and the candidate that faulted
  on silicon, candidate minus seed is exactly the four store pairs and seed minus candidate is empty. `scheduling_pass` gained
  `verify_scoreboard_findings` (the report plus the findings behind it; `verify_scoreboard_report` is unchanged).
- **`R2UR Pd, URd, Rs` has two results — the uniform register and a per-thread predicate — and the scheduler saw neither**
  (`dest_regs_plain` / `src_regs_plain` in `src/scheduling_pass.rs`; `tests/r2ur_pred_dest.rs`, fixtures
  `tests/fixtures/r2ur_pred/`). The operand convention takes operand 0 for the destination; operand 0 of this form is a predicate, so
  the instruction had no destination and its uniform register was listed as a source. Nothing waited for either result: in cubit's
  schedule of a kernel of nvcc with the idiom `@P0 R2UR P1, UR4, R3 ; @P0 PLOP3.LUT P0, PT, P1, … ; @!P1 ARRIVES.LDGSTSBAR.64.ARVCNT [UR4]`
  the guarded word stood 4 / 9 / 9 / 12 issue cycles behind the `R2UR` and the `PLOP3` one to three, and `CUBIT_DEP_VERIFY` called it
  clean — found by an independent legality gate that prices a predicate destination as a result. ptxas, on every site of the form in
  the 166 listings of the sm_120 census, a served 36-kernel cubin and that kernel (93 sites, 40 more with a modifier): the guard 13
  cycles behind the `R2UR` at 53 of 53 sites, the predicate as an operand 8 at 133 of 133, the first reader of the uniform register
  never closer than 13. Now both are definitions on every path: the default scheduler charges its `R2UR` latency (8) to their readers,
  the dependency table its defaults (a predicate into a guard 13, into an operand 6, a uniform register 13 — **the table has no cell
  for the form; its operand default is two cycles below ptxas's 8, a cell for the table's census**), and `CUBIT_DEP_VERIFY` names
  the readers of a schedule that ignores them (12 lines on the schedule above, 0 new on the vendor's text of the same kernel, of the
  served cubin and of the two census listings that carry the form — its counts there are unchanged). No production source carries the
  form (0 of 101); a kernel without it builds the same bytes.
- **The same check covers the asynchronous copy `LDGSTS`: its address registers are read when the copy is served** (`src/store_paths.rs`,
  `the_address_pair_of_an_asynchronous_copy_is_read_late`). Found on silicon by the schedule-search session the same evening: the
  vendor's own `fc2` kernel with the wait on the copy's read barrier dropped from two instructions — `MOV R61, RZ` nine instructions
  behind `LDGSTS.E.BYPASS.128 [R77+0x1000], desc[UR8][R60.64], P1` (read barrier 1), and `SEL R57, RZ, 0x1, P5` behind the copy from
  `[R56.64]` — ends in CUDA_ERROR_ILLEGAL_ADDRESS in 3 of 3 processes, and every offline check had passed the candidate, `CUBIT_VERIFY`
  included: its simulation covers an `LDGSTS` by distance as if it were a global load (three issue cycles). The path check now walks
  from every `LDGSTS` that holds a read barrier as it does from a store: the source address pair of `desc[URn][Ra.64]` (both
  registers) counts in `CUBIT_VERIFY_PATHS: N`; the base of the shared destination is the class counted apart, like a shared store's
  address. On the two listings of the case: the vendor's schedule 0 pairs; the faulting candidate 4 — `[602] → [611] MOV R61` and
  `[635] → [645] SEL R57`, the two edits, and two later writers of `R56` that the dropped wait had covered as well. **The vendor's
  schedules stay clean:** 0 pairs in the 166 listings of the sm_120 census (59 of them hold 3 202 `LDGSTS`). The simulation's "broken
  WAR" is unchanged (making the copy a late latcher there adds lines on the vendor's own kernel, because it follows the text across an
  unconditional branch and takes `R77 + 1` for part of the shared address).
- **`CUBIT_VERIFY` checks the read barriers of stores on every path of the flow graph** (`src/store_paths.rs`; lines `STORE PATH: …` and
  `CUBIT_VERIFY_PATHS: N …`, `VerifyReport.store_paths`; read-only). A store reads its address and data registers when the memory pipe
  serves it, so whoever rewrites one of them must first wait on the store's read barrier (KNOWN_ISSUES A27). The scoreboard simulation
  behind "N broken WAR" could not check that in a kernel with control flow: it does not track shared stores at all, and its loop pass
  re-walks the TEXT of the loop body, so a wait that sits in a block the last iteration branches around counted as protection. **Found
  on a production kernel** (the sm_120 scheduler session, with a path walk of the frozen listing written independently in Python): in
  `sparse_mla_prefill_v43` / `v43b` three `STS.128` of the in-loop dequant have their data quads rewritten by the next chunk's
  `LDSM.16.M88.4` 58 / 67 issue cycles later with nobody having waited on their read barriers (4 pairs in `v42`; the shipped kernel and
  the `v41s1` schedules: none) — and `CUBIT_VERIFY` said "0 broken WAR". The new check walks from every store that holds a read barrier
  along every path — both outcomes of a guarded branch, loops included, a predicate known from the last branch on it until something
  writes it — to the first writer of each register the store reads; a path with no wait on the store's barrier is a finding, reported
  with the smallest issue distance. **It reproduces the independent walk row for row** (store, overwriter, register, barrier, distance)
  on the six attention listings (0 / 0 / 0 / 4 / 3 / 3) and on the 116 committed production cubins it was run on (112 × 0; 4, 3, 3,
  and 12 on an old build of the state kernel — here 8 + the 4 of the class counted apart, below). **The vendor's own schedules are clean under it:** in the 166 listings of the sm_120 census, 0 pairs on a data
  register of any store and 0 on the address pair of a global store; 97 pairs (two copies of each) sit on the ADDRESS register of a
  shared store, 8 to 24 issue cycles behind it — ptxas does not wait there — so that class is printed as a second count (`+ N …`) and
  is not in `N`. The three old counters and their line are unchanged ("broken WAR" keeps its meaning; the new line says what it could
  not see); a write is taken from the scheduler's operand model and from the register allocator's sm_120 footprints (`LDSM.….4` writes
  four registers). `tests/store_paths_verify.rs` (the frozen listing of `v43b` as the fixture: the three pairs, the unchanged bytes,
  the report's counts) + 4 unit tests. **Not fixed here: the allocator itself** — `war_overwriter` looks for the next iteration's
  overwriter along the same text, which is why the wait was placed where only the non-final iterations pass (KNOWN_ISSUES A30).
- **Tables vendored from blackwell-isa `6bb25fa`: batch 7 of the B300 measurement lane's candidates — the uniform-source `VIMNMX3` forms
  and `F2FP.SATFINITE.E4M3.F16.UNPACK_B_MERGE_C`** (`hidden-b300/vimnmx3` and the lane's 69th review ref
  `hidden-b300/f2fp-e4m3-f16-unpack-merge-c`, published on 2026-11-10; 57 of the 69 refs are taken; sm103a 37 530 → 37 538 rows, sm100a
  37 524 → 37 532, forms unchanged; sm120 / sm121a unchanged; rows without `_src` unchanged, 336). **`VIMNMX3[.U32|.U16x2|.S16x2][.RELU]
  Rd, Ra, URb, Rc, Pd`** (opcode 0xc0f): seven new groups on `VIMNMX3_R_R_UR_R_P` — the integer / packed type and `RELU`, the predicate
  with its negation, reuse on `Ra` and `Rc`. The plain group is the row measured on 2026-11-07; the candidate's row has the same
  `and_base`, mask and fields, so the measured row and its tag stay and it gains the one thing the candidate adds: **the reuse flag of the
  uniform operand (bit 123) is refused** — the row decoded a word with that bit to the plain text, and nvdisasm 13.1 refuses the word on
  `-b SM103` and `-b SM100` with an empty and with a production control word. **`F2FP.SATFINITE.E4M3.F16.UNPACK_B_MERGE_C Rd, Rs,
  Rc[.H1]`** (0x23e; one new group on `F2FP_R_R_R`; 194 production observations / 189 distinct words; no engine change; its test runs as
  the lane wrote it). **Engine — the vimnmx3 candidate's own change, as written** (7 lines): `VIMNMX3` among the decoder's opcodes
  without a sign-tolerant fallback, and the printer puts its type modifier in front of `RELU` (`VIMNMX3.U32.RELU`); sm120 / sm121a have
  no `VIMNMX3` key. **The gatekeeper's checks.** The engine differential — 1 692 763 words (every row of the four tables and the
  sign-window words of the `VIMNMX3` keys; engine and tables before the batch against after): 1 660 043 identical, 27 848 refused by
  both, **4 872 differ, every one a word of `VIMNMX3_R_R_UR_R_P` that had no row before** (the measured register form
  `VIMNMX3_R_R_R_R_P` does not move; nothing on sm120 / sm121a). nvdisasm 13.1 on all 4 872: the 1 338 without a reuse flag print the
  vendor's text and round-trip; the 3 534 with one are refused in the list's empty control word and print the vendor's text and
  round-trip with a production control word (3 492 distinct). The fixtures named again with nvdisasm 13.1 on both targets: `VIMNMX3`
  1 444 word / target pairs, 1 362 identical, 82 without text on both, 0 different; the two F2FP files 6 616 pairs, 4 430 identical,
  2 184 without text on both, and one neighbour word (opcode 0x22c) on both targets that nvdisasm 13.3 names `CLMAD.HI` and 13.1 does
  not. **Pins moved to `main`'s layout, none of the measurement:** the lane's source counts its seven new `VIMNMX3` rows (it declares
  eight: the plain one is the measured row), that group keeps its tag and the tags of its own fields, a field's own `_src` reads
  "absent or equal".
- **Tables vendored from blackwell-isa `1fb517a`: batch 6 of the B300 measurement lane's candidates — `QMUL4` and `QADD4`** (two more of the
  review refs `hidden-b300/*`, `qmul4` and `qadd4`; 55 of the 68 refs are taken; sm103a 545 → 549 forms, 37 524 → 37 530 rows; sm100a
  544 → 548, 37 518 → 37 524; the rows of sm120 / sm121a unchanged; rows without `_src` unchanged, 336). Forms added (6 rows per table):
  **`QMUL4.E4M3x4.E2M1x4.E4M3x4[.SATFINITE] Rd, Ra.<sel>, Rb.<sel>`** (opcode 0x27c — the packed FP4 × FP8 multiply of the vendor's
  production code, three production witnesses; a selector is mandatory on each source: `.B3210`, `.B3` … `.B0`, `.N7654`, `.N3210`,
  `.N6420` — three bits at [76:74] and [61:59] —, sign and abs on both) and **`QADD4.E4M3x4.E2M1x4[.SATFINITE] Rd, Ra.<sel>, Rc.<sel>`**
  (0x27d — a controlled vendor-text form, the lane has no production witness of it: the same eight selectors on `Ra`; `.B3210` / `.B3` …
  `.B0` on `Rc` at [87:85], whose values 5 – 7 nvdisasm prints as `.INVALID5` … `.INVALID7` and the rows refuse). Each form also
  assembles from the spelling with the modifier in the mnemonic (an encode-only twin key `<op>.SATFINITE_R_R_R`). Vendor text and CPU
  round trips of complete words, no execution claim. **Engine — the candidates' own changes, applied as written behind the lines of the
  scaled F2FP unpack** (their bases are 46 / 48 commits old; ten "both added a line here" conflicts): three extractions `qmul4_sel`,
  `qadd4_ra_sel`, `qadd4_rc_sel` (loader, encoder, decoder, printer, `tools/sync_table.py`), each read only on its own opcode, and
  `QADD4` among the decoder's opcodes without a sign-tolerant fallback. **The gatekeeper's checks.** The engine differential:
  1 688 900 words — every row of the four tables (its constant word, each field at all ones, random fillings) and the sign-window
  combinations of the new keys — through the engine and tables before the batch and after it: 1 657 942 decode, print and re-assemble
  identically, 26 430 are refused by both, **4 528 differ, every one a word of the two new keys on sm103a / sm100a that had no row
  before; no word of sm120 / sm121a and no word of an existing row changes.** nvdisasm 13.1 on all 4 528: the 1 497 without a reuse flag
  print the vendor's text and re-assemble to themselves; the 3 031 with a reuse flag in the list's otherwise empty control word are
  refused by nvdisasm as control words, and with the production control word of the lane's first witness in its place every one prints
  the vendor's text and round-trips (3 011 distinct words). The two fixtures named again with nvdisasm 13.1 on `-b SM103` and
  `-b SM100` (the lane measured with 13.3 on SM103; the rows are on both tables): 3 170 word / target pairs, 2 624 texts identical,
  546 without text on both, none different. **Pins moved to `main`'s table layout, none of them of the measurement:** a source's
  `rows` counts every row that resolves to its tag — 3, the twin key included (the lane declared 2); a field's own `_src` reads
  "absent or equal"; the twin key's row is compared with its key-level note resolved. Ten refs are pending (the five packed-FP32
  immediate forms, where the compiler sets a bit the candidates' rows leave clear; `vimnmx3` and the four `VIADDMNMX` refs, which
  change rows measured since their bases), `movm` is returned to the lane.
- **`tests/kand058_ufadd_imm_neg.rs` no longer races on its own scratch table.** The test wrote its two-row table to a temporary file
  named by the process id and the Debug text of `Instant::now()`; two of its test threads that read the clock at the same reading shared
  the path, and one thread's rewrite emptied the file the other was parsing (`floatimm_negative`: "failed to parse table JSON — EOF while
  parsing a value at line 1 column 0"). Measured on the test binary alone: 259 failing runs of 10 000 at three test threads and 8 of
  10 000 at two (the suite's setting — one push gate went red on it); with a counter of the process in the name 0 of 20 000 and 0 of
  10 000 (0 of 10 000 at sixteen threads). The file is removed once the table is loaded (every run used to leave four in the temporary
  directory). No other test names a file by the clock; the encoder is not touched.

## Unreleased — 2026-11-10 (session SD-1: the sm_120 dependency table checked against the other hand-written production kernels — evidence only, no behaviour change)

- **The pair-latency table beyond the attention kernel: `QMMA.SF` and `IADD.64` in the census, 31 more pair floors on two card types**
  (`tools/stallfloor/README_v5e.md`, `tests/dep_latency_corpus.rs`). The 92 auto-scheduled production sources of vLLM-Moet (89 MoE GEMM
  kernels on 2-bit / FP4 / quintal planes, the state-prefill kernel, the two attention kernels) assemble with
  `CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=sm120 CUBIT_MMA_PTXAS=1` — the same instruction words, both verifiers clean, the MoE set's stall cycles
  per warp 704 309 → 325 130 — and bind on pairs the table's census could not see: the register-liveness model has no def / use rule for
  the 7-operand `QMMA.SF` form nor for `IADD.64` (`depdump`: `known: false`), so `census_pairs_sm120.json` holds no row through either.
  `slot_census.py` and `qmma_census.py` mine them through the operand slots (142 rows, 146 962 pairs): ptxas's practice for QMMA is exactly
  the MMA rows (a reader 28, the accumulate operand 29, issue spacing 16, an ALU result into a fragment 7) and no default is below ptxas's
  dense practice. Silicon (harness v5e, 874 probe kernels; RTX PRO 6000 Blackwell Server Edition at ≤ 2 370 MHz and Workstation Edition at
  ≤ 2 820 MHz — the same floors and the same verdict of every kernel in every run): `QMMA → FFMA` 20, the QMMA chain and spacing
  interlocked by the tensor pipe, `R2UR → UIADD3` 8, everything else 1 … 5. **No price is below a floor; four are exactly the floor —
  `ISETP →` the guard of `BRA` / `EXIT` (13), `LOP3 → PRMT` (4), `UIADD3 → UISETP` (4).** No cell, default or source line changes.
- **The MMA reader row is the floor of a QMMA's upper result registers, as it is for HMMA**
  (`tools/stallfloor/mma_result_registers_sm120_20261110_qmma.json`, the layout of the HMMA file). `QMMA.SF` result register k → `FFMA`,
  nothing waited, distance 1 … 45, two runs on each of the two card types with the same verdict of all 165 kernels: registers 0 / 1 are
  wrong at every distance up to 19 and clean from 20; **registers 2 / 3 are wrong up to 27 — on every thread to 24, on a quarter of them
  at 27 — and clean from 28, the `to_data` row exactly.** The first measurement of the row (20) had read register 0. ptxas never reads a
  QMMA result earlier than 28 (13 204 `FFMA` readers); the 89 MoE GEMM sources under the three switches read registers 0 / 1 / 2 / 3 at
  28 / 29 / 36 / 37 cycles at the earliest. `pairfloor_gen_e.py` gains the three pairs (`qmma_data_r1..3`, 138 kernels; its other 874
  kernels are byte for byte what they were); `tests/dep_latency_corpus.rs` pins the four floors against the row. No cell moves.

## Unreleased — 2026-11-10 (session RA-1: `cubit ra` on a production sm_120 kernel — the register allocator certified on the sparse-MLA prefill attention kernel; two fixes of the pass, `--target sm120` and `--no-share` opt-in, the default allocation unchanged)

- **`cubit ra` reads the attention kernel.** Every mode refused it (`unknown predicate-role op(s): VIMNMX.S32, FMNMX.FTZ`, then
  `FSETP`). The Strict predicate families now know the min/max selector (`FMNMX` / `VIMNMX` / `HMNMX2` with one predicate, in
  the last slot: a use) and `FSETP` (ISETP's shape); Compat keeps the reference's list. Identity on the kernel: zero changed
  numerals.
- **The renderer keeps register operand selectors; its proof compares them** (`cubit render`, `ra --mode full`, `ra --mode apply`).
  `.H1` / `.H0_H0` / `.H1_H1` / `.B0`…`.B3` and the operand modifier flags live in the source text, where the encoder reads
  them; the renderer printed operands from the structured form and dropped them, and `structural_eq` compared two parses that
  both lack them. On the kernel's v41 text 608 selectors went and the output still assembled — into another kernel, with a
  clean scoreboard verifier. A bare register token that carries a suffix chain besides `.reuse` is now re-printed from its
  source token with only the register name replaced, and the proof fails on a chain that is dropped, moved or changed. Text
  without selectors renders byte for byte as before.
- **`cubit ra --mode full|apply --target sm120`** (`src/ra_target.rs`) — the allocation made for the silicon: 64-bit pairs on even
  registers and quads on multiples of four; the footprints the role table does not carry (the address pair and the descriptor
  pair of `desc[UR][R.64]`, the pair `CS2R` writes, the two registers of `LDSM.2`); liveness in which a guarded write does not
  end the life of the value it may overwrite; three group orders, the plan with the lowest watermark kept; the plan audited
  against the footprints (also a plan given with `--mode apply`); a register read before it is written is an error; `.reg`
  rewritten to the registers the plan uses; `target`, `regcount`, `peak_live_r` in the report. Without `--target` the pass is
  what it was — and its plan for this kernel is not sm_120 code (pairs on odd registers; KNOWN_ISSUES A28).
- **`cubit ra --mode full --no-share`**: every numeral keeps a register of its own — an injective renaming, so the result has the
  register dependencies of the source and assembles to the same schedule. By default two values that are never alive together
  may share a register, which saves registers and can add a wait (the second value's write behind a load address or store data
  the memory pipe has not latched yet).
- **Measured** (the kernel's two source texts, 2 535 and 1 449 instructions, R0–R125 by hand): re-numbered from zero on
  R0–R124 (register count 128 as by hand; 126 registers with `--no-share`); `CUBIT_VERIFY` 0 / 0, `CUBIT_DEP_VERIFY` 0, strict
  round trip complete; every control word equal to the hand-numbered build's; on silicon (RTX PRO 6000 Server and Workstation
  Edition) output and lse identical on 8 synthetic cases and 8 real-prefill dumps in 30 warm launches and 30 fresh processes,
  times within ±0.3 % at every shape, as for two further numberings.
- **The register grid of sm_120 is silicon law** (`tools/ra/`): 38 probe kernels, every multi-register operand off its grid
  faults the launch (CUDA 715) — 23 of 23, 15 shapes; ptxas is never off it in 1 811 600 census instructions.
- **BUG-008: the wide IMAD's pairs are checked in every form — addend, destination, uniform addend.** The guard saw only
  the 4-operand spelling: `IMAD.WIDE.U32 R10, PT, R4, R5, R7` assembled silently to the word that faults (and the message
  recommended that spelling). Measured on silicon (two probe sets, `tools/ra/`): a pair on an odd register ends the launch
  with CUDA 715 whatever the form — the odd addend in the `PT` spelling, an odd destination, both again with a real
  carry-out predicate (`IMAD.WIDE.U32 R12, P0, …`) and in the carry-in form (`.X`), an odd destination with a uniform
  addend, and an odd uniform addend pair (`IMAD.WIDE.U32 R12, R6, R7, UR7`). All are hard errors now
  (`CUBIT_DISABLE_ERRATA=1` assembles them for RE). The measured rows of the table re-assemble such field words: the 32
  that are refused now carry the `silicon_bits` mark in `tests/fixtures/sm120_rows_intalu_nvdisasm.jsonl` (the mark the
  row probe gives a field word the encoder refuses on a silicon law; written by that rule, 784 field words of the 16
  `IMAD.WIDE` rows re-assembled). The predicate behind `Rd` is the carry of the 64-bit sum (four more kernels,
  `tools/ra/gen_carry_probes.py --set3`), and a guard six issue cycles behind the IMAD — where the default schedule
  puts one — still reads its earlier value: KNOWN_ISSUES A2. The other 21 off-grid shapes still assemble:
  KNOWN_ISSUES A28 (1).
- `docs/RA_SYMBOLIC_REGISTERS.md`: how to write a generator with symbolic registers and what the pass guarantees. With the measured
  tables of the attention kernel: v41 / v42 (125 registers for 126 numerals, 0 control words differ) and v43 (127 for 130;
  4 of 1 489 control words differ with sharing, 0 with `--no-share`; bits and times the hand-numbered kernel's in both).
  `tools/ra/ra_equiv.py`: an independent check of a renaming (its own footprints, liveness and control flow).
  Tests: `tests/ra_sm120_attention.rs`, `ra_sm120_target.rs`, `ra_sm120_target_cli.rs`.

## Unreleased — 2026-11-10 (session SCH-1: the automatic scheduler on sm_120 — the `CUBIT_SCHED2` failures root-caused and fixed, a pair-latency table measured on sm_120 silicon, ptxas's MMA discipline; every switch opt-in, the default schedule unchanged)

- **`CUBIT_SCHED2`: the scoreboard arming rule — the fix for both silicon failures of the opt-in stall model** (`49f8340`). RULE 2 put the yield flag
  on a scoreboard producer whose waiter is the very next instruction, one cycle behind it (`MUFU.EX2 [W:Y:S01]` / `FSEL [B]`,
  `MUFU.LG2 [W:Y:S01]` / `FADD [B]`); the waiter passes its wait before the barrier is armed and reads the stale register. Isolated on
  sm_120 silicon (32 CTAs × 1 024 threads × 256 iterations × 20 launches): `MUFU`, `SHFL`, `LDC` and `LDS` setters alike — every thread
  wrong with yield at S01, clean without the yield, at S02, or with one instruction between; ptxas never schedules it (0 of ~70 000
  setter → first-waiter pairs of the sm_120 census closer than 2). Under `CUBIT_SCHED2` a waiter is now never closer than 2 issue cycles
  behind the instruction that set its barrier; `CUBIT_SCHED2_NOARM=1` keeps the old schedule for A/B runs. The default scheduler emits the
  same adjacency without the yield flag and is correct — it is not touched (KNOWN_ISSUES A26).
- **`CUBIT_SCHED2_LAT=sm120|<file>` (with `CUBIT_SCHED2`): a dependency latency is a property of the pair, enforced on every control-flow
  path.** `tables/dep_latency_sm120.json` prices a fixed-latency dependency by (producer class, consumer class, operand role): same unit 4,
  cross unit 5, predicate into a guard 13 but into a select 5, into an MMA fragment 7, the low half of an `IMAD.WIDE` addend 5 where its
  high half, read later, needs 4. `src/dep_stall.rs` computes, on the final instruction list and the final barriers, the minimum issue
  distance from every producer to every reader over the control-flow graph (fall-through, taken branches, joins, back edges) and raises
  stalls until every requirement holds — it never lowers a stall and never touches a hand-scheduled line. The issue spacing of the shared
  pipes (memory 4, `LDC` 8, multiplier 2 / 4, `BAR` → memory 6, MMA 16) and the arming rule run through the same machinery. A requirement
  stalls cannot reach fails the assembly; a table of another architecture is refused (latencies are measured per architecture: no sm_103a
  number is in the sm_120 table).
- **`CUBIT_MMA_PTXAS=1` (with the table): the warp-cooperative MMA as ptxas schedules it** — no `@!UPT UIADD3` writeback drain behind the
  MMA; two MMAs never closer than 16 issue cycles, the accumulate operand of the next MMA 29 behind the previous one, any other reader 28
  (the table's `mma` rows; 39 624 HMMA / QMMA of the census); one `NOP` where two text-adjacent MMAs need the 16 cycles. Default: the
  drain scheme, unchanged.
- **`CUBIT_SB_LONG_KEEP=1` (opt-in, with `CUBIT_SB_SHARE=1`): a prefetch keeps its scoreboard to itself.** Scoreboards are counters, so a
  wait on a scoreboard waits for everything counted on it. Under the sharing policy three kinds of use ended up on the scoreboard of a long
  prefetch and drained it early: a short use coloured before the long ones, a short use that overflowed onto "the busiest" scoreboard, and
  the read barrier of a store whose data registers are next written far away (a long use itself). In the production attention kernel the
  fifth `LDSM` of the QK chain waited for all 16 gather loads (`[B-1---5]`); one more load in the loop moved the gather to scoreboard 4,
  where the first instruction of QK waited. Under the switch the colouring takes long uses first, puts long loads on the top scoreboard and
  long store latches on the one below, and never lets a short use share either; waits move between scoreboards, none is dropped
  (`CUBIT_VERIFY` 0 / 0, `CUBIT_DEP_VERIFY` clean on the kernel). RTX PRO 6000, the kernel's own text: −1.4…−2.0 % where the gather misses the
  cache (random indices), ±0 on real prefill inputs; what it buys is that the prefetch survives changes of the kernel's text. Default off:
  every existing build is byte-identical (`tests/sb_long_keep.rs`: the drain pinned without the switch, absent with it; the same with the gather's scoreboard pinned by control codes - a pin
  alone does not keep the prefetch; opt-in; KNOWN_ISSUES A13). Minimal kernels (session RA-1; `tests/fixtures/sb_long_keep/edit_*.sass`,
  generated by `gen_edits.py` there): a four-load prefetch read ~300 instructions later over 32 rounds of four shared loads — without the
  switch the prefetch is split over scoreboards 4 and 5 and any one-line edit of the compute (a fifth load in a round, a load through its
  own address register, a temp renumbered onto it, no quiet stretch behind the prefetch) puts a waiter on it 33–214 instructions behind
  its last load; with the switch it sits alone on 5 and nothing waits before its first reader (two more tests, six in all).
- **`CUBIT_SCHED2` / `CUBIT_SCHED2_LAT` outside `cubit asm`: the library path no longer emits an illegal schedule when the switches are in
  the environment.** `cubit asm` runs `schedule()`, `reallocate_barriers()` and then the legaliser `dep_stall::apply`; `cubit::assemble` and
  the Python module's verifier ran the first two only, while `schedule()` read the switches from the environment. With `CUBIT_SCHED2_LAT`
  set it left every fixed-latency dependency to a legaliser that never came (`ISETP` → its guard at S01, measured floor 13; an `IMAD.WIDE`
  producer at S01); under plain `CUBIT_SCHED2` the arming rule was missing (`MUFU [W:Y:S01]` one cycle in front of its waiter — the
  schedule that reads a stale register on sm_120 silicon). Found by running cubit's own suite with the switches set (14 tests that call the
  passes directly failed on missing stalls). Now `schedule()` leaves the fixed latencies to the legaliser only for a caller that declared
  one (`scheduling_pass::DEP_LEGALISER_FOLLOWS`; `cubit asm` sets it), and `assemble` / the Python verifier run the arming rule
  (`dep_stall::apply_library_path`). The table stays a `cubit asm` feature — on the library path `CUBIT_SCHED2_LAT` gives plain
  `CUBIT_SCHED2`'s stream. `cubit asm` output is unchanged under every switch, the default path everywhere
  (`tests/sched2_library_path.rs`; KNOWN_ISSUES A26).
- **`CUBIT_SCHED2`: the instructions the dependency model does not see are named, and `CUBIT_SCHED2_STRICT=1` refuses a kernel that has
  one.** The switch charges a stall where a consumer needs it, so a producer without a definition in the scheduler's operand model, or a
  read missing from it, gets none — and neither the table's legaliser nor `CUBIT_DEP_VERIFY` can know. Every whole-kernel `CUBIT_SCHED2`
  build of the ptxas-compiled MoE kernels of the serving stack faulted on sm_120 silicon on such forms: the predicate-result
  `LOP3.LUT Pn, Rd, …`, definitions of uniform predicates (`UISETP`, `VOTEU`), `BRA.DIV` / `BRA.CONV` / `BRX`, 64-bit operands whose
  halves have different producers. `dep_stall::blind_spots` lists them; `cubit asm` prints the list under `CUBIT_SCHED2` and under
  `CUBIT_DEP_VERIFY` (only when it is not empty), and with `CUBIT_SCHED2_STRICT=1` writes no kernel. No stall of any kernel changes; the
  attention kernel has no such form and builds byte for byte with and without the strict switch (`tests/sched2_blind_spots.rs`, which also
  pins the minimal case of the hole; KNOWN_ISSUES A26). The operand model itself is not extended here — the default scheduler shares it.
- **The table's MMA → reader row is a measured floor, not ptxas's caution: result registers 2 and 3 of an `HMMA` need 28 issue cycles.**
  The session's own probe read the first result register only and reported "floor 20"; a second session's per-register probes
  (`tools/stallfloor/mma_result_registers_sm120_20261110_em.json`, 60 kernels × 20 launches) show registers 0 / 1 clean from 20 and
  registers 2 / 3 wrong up to 27, clean from 28. The row stays 28 (no cell or row changes; `tables/dep_latency_sm120.json` changes in the
  `mma` note and in `provenance` only and regenerates byte for byte with the README command, which gains `--mma-registers`); the unit test
  `the_mma_data_row_holds_every_result_register` fails if the row is ever lowered below a register's floor. The attention kernel reads the
  four registers at 28 / 29 / 30 / 31, as ptxas does (KNOWN_ISSUES A26).
- **The scaled BF16 unpack under the table (`F2FP.BF16.<E4M3|E2M1>.UNPACK_B Rd, Rs[.sel], Rscale.B0`, the row of `89564ac`): measured,
  no cell moved.** It is of the class `F2FP.UNPACK` (source r1, scale register r2). Harness v5 on sm_120 silicon
  (`tools/stallfloor/pairfloor_gen_d.py`, 175 kernels; `stall_floors_sm120_20261110_pairs_d.json`): `MOV` → its scale register 5, `SEL` →
  its source 5, `SHF` → its source 4, its result → `HMUL2` 5 (either operand), → `STS` data 3, → the last register of `STS.128` 1 — the
  floors of the plain forms of the class, all at or below the cells and the default 6 that price them (`dep_stall`'s
  `no_cell_is_below_a_silicon_measurement` now reads the file; `the_scaled_unpack_is_priced_as_f2fp_unpack`). A dequant written with it
  — eight unpacks behind their loads' barriers, two `STS.128`; the unit scale code, the byte selectors, `HMUL2` by a block scale —
  schedules at S01 per unpack under `CUBIT_SCHED2_LAT=sm120` (`tests/sched2_dep_latency.rs`
  `the_scaled_unpack_dequant_holds_the_table`, fixture `dequant_unpackb.sass`); the table file changes in its `provenance` only.
- **Small switches of the same family**: `CUBIT_SCHED2_YIELD=loads` (the default scheduler's yield policy under SCHED2's stalls),
  `CUBIT_DEP_VERIFY=1` (read-only: every fixed-latency dependency below its table latency on some path, waits inside the arming distance,
  spacings — also on frozen kernels), `CUBIT_DEP_CELLS=<file>` (one JSON line per requirement a schedule rests on, for weighing the
  table's cells by execution count).
- **The table is measured, not copied** (test host, 4× RTX PRO 6000 Server Edition, GPU 0; `tools/stallfloor/`, harness v5 / v6 with an
  S15 reference kernel per pair as the oracle). 533 cells = the minimum distance ptxas ever schedules, dense cells only (166 cubins,
  1 811 600 instructions; `examples/depdump.rs` + `dep_latency_census.py`). Silicon: 45 pair floors, every one at or below its cell;
  populations of 20 624 kernels over 200 cells (random registers, yield flag, neighbours) at the cell's latency and one cycle below —
  8 958 of 10 312 fail one cycle below, 99 failed AT the latency, all in three cells whose role had merged the two halves of an
  `IMAD.WIDE` addend (split into `r3` / `r3h`, re-measured clean; `dep_stall::tests::no_cell_is_below_a_silicon_measurement` pins the
  table against the result files). MMA: result → ALU reader floor 20 (row 28); the accumulate operand and two MMAs back to back are
  clean at every distance 1…30 — the tensor pipe interlocks them, the rows keep ptxas's spacing. Producer → store data floor 3 (cells
  5). The table regenerates byte for byte from the files in `tools/stallfloor/` (`gen_dep_latency.py`).
- **The cells the attention kernel binds on that were census-only, measured** (harness v5c, `pairfloor_gen_c.py`; two identical
  runs + a store-address run): `IADD3` / `IMAD` → `LDS` address 4, → `STS` address and `IMAD.WIDE` → `LDG` address clean from S01 (a
  memory instruction reads its address when the pipe serves it), `FADD` / `FMNMX` → `SHFL` 3, `F2FP.PACK` / `FSEL` → `STG` data 3 (cells
  5); `ISETP` → the guard of a store / a load 13 / 11 / 9 at d0 / d1 / d2 (cell 13); the high half of an `IMAD.WIDE` addend clean from
  S01 (cell 4). No latency of the table moved: twelve more cells carry a `silicon` note (213 of 533), the pinning unit test reads the
  two new result files. Every binding requirement of that kernel now rests on a silicon run at or below its cell.
- **`dep_stall`: the accumulate operand of an MMA is all four of its registers** — after the `r3` / `r3h` split of multi-register
  third operands the lookup priced only the first register of an MMA's accumulate operand with the `mma.to_mma_accumulate` row and
  the upper three with `mma.to_data`. With the shipped rows (29 / 28) the binding value is the same 29 and no schedule moves; a table
  whose accumulate row is below its reader row was priced wrong. `dep_stall::tests::bundled_table_parses_and_names_the_measured_pairs`
  asserts the row on each of the four registers.
- **The store latch (NEEDS_OWNER 38 (ii)) measured** (`latch_gen.py` / `latch_run.py`): a bare `STS` / `STG` whose data register is
  overwritten d issue cycles later stores the NEW value under load — at 32 warps per SM `STS` is wrong on every thread for d ≤ 19, on
  96 % of the threads at 20, 63–77 % at 21–30, last mismatch at 48 (`STG`: 56); with one warp per SM it is clean from d = 1; without the
  overwriter, or with a read barrier on the store and the overwriter waiting on it, clean at every distance. A store's operand latch is
  the memory pipe's service time, not a count of issue cycles: cubit's rule (a read barrier, never a distance) stays (KNOWN_ISSUES A27).
  The load series (one CTA per SM, 1 … 32 warps storing in lockstep): `STS` clean from d = 1 up to 8 warps per SM, last mismatch at 12
  with 16 warps and at 48 with 32; `STG` clean up to 4 warps, 6 with 8, 38 with 16.
- **On the kernel the model was written for** (the sparse-MLA prefill attention `sparse_mla_prefill_v41` of vLLM-Moet, 2 535
  instructions; its own harness, µs per launch at four shapes, the shipped schedule in the same rounds): stall cycles per token-warp
  67 807 → 44 165 (`CUBIT_SCHED2`) → 41 979 (+ the table) → 35 555 (+ `CUBIT_MMA_PTXAS`); time 1 058 / 1 153 / 2 503 / 1 025 →
  933 / 1 021 / 2 240 / 903 → 922 / 1 011 / 2 222 / 892 → **898 / 986 / 2 162 / 864 (−15.1 / −14.5 / −13.6 / −15.7 %)**; output and lse
  bit-identical on 8 synthetic cases and 8 real-prefill dumps, 30 warm launches and 30 fresh processes each. Stall cycles −48 % buy
  −15 % of time: ncu on the last schedule shows the fixed-stall `wait` at 2.78 of 9.4 warp-cycles per issued instruction (5.34 of 10.0
  before) and the tensor-pipe throttle, the scoreboards and the barrier taking up what the stalls released.
- **Default path**: the 99 production sources re-assemble with identical `.text` and control words, the attention build with the
  switches off equals its pinned reference; `tests/sched2_dep_latency.rs` (11 tests, 9 red before the change) and 6 unit tests.

## Unreleased — 2026-11-10 (session T-26: the review queue — the B300 latency model of pull request 3; `USETMAXREG` measured and the SM120 async idioms document from the megakernel branch; the sm_120 scheduler session's opt-in switches; the first five batches (53 refs) of the B300 lane's candidate forms on sm103a / sm100a; the scaled F2FP unpack on the four tables; the CI's clippy)

- **`cubit asm` on sm_120, opt-in: `CUBIT_SCHED2` with the scoreboard arming rule, a pair-latency table enforced on every control-flow path
  (`CUBIT_SCHED2_LAT=sm120`), ptxas's MMA discipline (`CUBIT_MMA_PTXAS=1`)** (`49f8340`, the sm_120 scheduler session's commit). `CUBIT_SCHED2=1`
  built the production attention kernel wrong on silicon: its yield rule put the yield flag on a scoreboard producer one cycle in front of
  its waiter (`MUFU.EX2 [W:Y:S01]` / `FSEL [B]`), and the waiter read the stale register — measured in isolation on MUFU / SHFL / LDC / LDS
  setters (655 360 of 655 360 thread-runs wrong; clean without the yield, at S02, or with one instruction between); a waiter is now never
  closer than two issue cycles behind the instruction that set its barrier (`CUBIT_SCHED2_NOARM=1` = the old schedule). With
  `CUBIT_SCHED2_LAT` the fixed-latency dependencies are priced per (producer class, consumer class, operand role) pair from
  `tables/dep_latency_sm120.json` (533 cells: ptxas's practice in the sm_120 census, checked on sm_120 silicon; arch-locked — refused against
  another architecture's ISA table) by a forward min-distance dataflow on the final instruction list (`src/dep_stall.rs`), so a consumer at a
  branch target or behind a join can no longer sit below its latency; a requirement stalls cannot reach fails the assembly.
  `CUBIT_DEP_VERIFY=1` / `CUBIT_DEP_CELLS=<file>` are the read-only forms. **Without a switch nothing changes**: the 99 production sources
  assemble byte-identically and the attention build is the pinned one (the push gate's checks). `tests/sched2_dep_latency.rs` (11) + 5 unit
  tests; the scheduler session's own text is the section above (KNOWN_ISSUES A26 / A27; the stall-floor harness and its result files:
  `tools/stallfloor/README.md`).
- **A report of 2026-09-18 pinned as a test** (`979365c`, `tests/sm120_omma_uri_split.rs`; reported by ComradePenguin-1917 in pull request 2
  and blackwell-isa pull request 1): the SM120 OMMA block-scale operand `URi` is an eight-bit register number split across `ureg` [62:60] +
  `ureg_shr3` [77:73] (255 = `URZ`); in September the table declared one four-bit field and the printer assigned each slice instead of
  merging them. Both were fixed in October from measurement (blackwell-isa `fcb8132` / `59561b2`, cubit `94489ed`); the test holds the
  report's cases — every OMMA key × `UR0`..`UR63`, `URZ` (1 040 texts, each word named the same by nvdisasm 13.1), the `.reuse` at bit 51,
  the `CS2R` / `CS2UR` system-register reads.
- **`sched`: per-class dependency latency (cost-model schema 2; pull request 3, `94e7dae`).** A cost file may carry `dep_latency_cy` — rows
  (producer class, consumer kind) → cycles — and `dep_latency_default_cy`; a RAW edge is then priced from the producer's *start*
  (`avail(consumer) = start(producer) + L`, the semantics of the stall-floor measurement), ordering edges (WAR / WAW / memory chain) carry no
  latency, and an edge whose class the table does not name takes the default and is counted in the report's new `dep_class_defaulted`
  (`dep_latency_model` says `legacy` or `per_class`). A file without the table — the vendored sm_103a `cost_model` section, every existing
  plan — keeps the single `dep_link_latency_slots` after the producer's end, byte for byte (`tests/sched_m3_dep_latency.rs`).
- **`stallfix`: the producer classes of the B300 stall-floor measurement of 2026-11-07 (pull request 3, `26a1681`).** New optional rule keys,
  each defaulting to "no rule" so that the vendored sm_103a (v2) and SM120 (v4) sections behave as before: `floor_imad_d0` / `_d1` (IMAD /
  IMAD.WIDE data result → consumer, measured 5 / 3), `floor_fma_d0` / `_d1` (FFMA / FMUL / HFMA2 / FMUL2, 4 / 3), `floor_f2fp_d0` (F2FP pack /
  unpack, 4), `floor_umov_d0` (0), the R2UR boundary split into `floor_r2ur_in_d0` (4) and `floor_r2ur_out_d1` / `_d2` (6 / 4), and
  `mufu_scoreboard_only` (a MUFU result read within three slots without a write barrier on the MUFU is a violation: no stall count up to S15
  makes it right). The rule values are data of the rule file, scope-locked by `arch`; no shipped section carries them yet
  (`tests/stallfix_v3data.rs`).
- **The IMAD display aliases are members of the measured IMAD class** — `IMAD.MOV`, `IMAD.IADD`, `IMAD.SHL` and the `.U32` / `.HI` forms have
  the stall floors of the arithmetic IMAD on sm_103a silicon (5 / 3 / 0 at d0 / d1 / d2 in front of an IADD3 consumer; MOV / IADD3 / LOP3 4 / 0 /
  0 in the same run; B300, 2026-11-09, 588 kernels × 655 360 thread-runs — the table is in the review of pull request 3), and ptxas never
  schedules an alias → ALU-consumer pair with a producer stall below 5 (240 sm_103a cubins of one image; the 328 cubins of the B300 publish
  corpus). The pull request's third commit (a separate alias class priced with the 4-cycle default and exempt from `floor_imad_d0`) had no
  measurement behind it and is not taken; `t_m3_imad_display_aliases_take_the_measured_imad_class` and
  `imad_display_aliases_take_the_measured_imad_floor` pin the measured membership instead. Not measured: the constant load
  `IMAD.MOV.U32 R, RZ, RZ, imm` (kept in the class, the conservative side) and the edges into an IMAD, carry, guard or cross-domain consumer.

- **`USETMAXREG` measured** (`tools/probes/re_sm120_usetmaxreg.py`, 73 form + 148 lattice words; measured 2026-11-08 on the branch `r0b-mk-items`; tables vendored from blackwell-isa
  `5043aee` = that branch's `940fb83` on today's tip: sm120 only, rows unchanged at 38 848): the uniform guard, the ten-bit register count [41:32] (the count itself, in hex — ptxas emits multiples of 8 in 24..256,
  the field admits 0..1023), the operation [73:72] (1 DEALLOC, 2 TRY_ALLOC), the pool bit 74 (clear = the unclaimed vendor glyph `.???0`),
  UPd [83:81] on TRY_ALLOC (text-inert on DEALLOC, baked at 7); the reuse bits are illegal on the opcode (nvdisasm refuses the opex-table
  value) — a control-word law the scheduler respects. The DEALLOC row had no guard field and neither row was measured per field
  (KNOWN_ISSUES T1 exception 9, closed); USETMAXREG joins the decoder's fail-closed bases — none of BUG-225's four exposed bases is on the
  sign-bit fallback any more (`tests/sm120_usetmaxreg.rs`). `nvprobe.nvdisasm_text` accepts nvdisasm's second rejection spelling
  (`undefined value … for table 'TABLES_opex_0'`) as an illegal word.

- **Tables vendored from blackwell-isa `5629154`: batch 4 of the B300 measurement lane's candidates** (seven more of the review refs
  `hidden-b300/*` — the ones of the lane's first days, 7–8 November, that change no engine code; 42 of the 68 refs are taken; sm103a
  533 → 534 forms, 37 366 → 37 418 rows; sm100a 532 → 533, 37 360 → 37 412; sm120 / sm121a unchanged). **Rows without `_src`: sm103a /
  sm100a 339 → 338** (`USETMAXREG.TRY_ALLOC.CTAPOOL UPd, count` re-measured: guard, UPd [83:81], the ten-bit count — after the constant
  bits under its fields were cleared the row is, field for field, the row SM120 carries from its own measurement of 2026-11-08).
  Forms added: **the compressed-matrix loads `LDSM.U4x16P64TO8` / `LDSM.U6x16P32TO8 Rd, [addr]`** on the three address forms — the `M816`
  shape ×1 / ×2 / ×4 on both datatypes, `MT1616` on U4 and, with a uniform-only address, on U6 (22 rows from two refs; four rows the
  second ref measured again are kept once, under the first ref's tag); **`F2FP.<E2M1|E3M2|S2_6>.F32.PACK_AB_MERGE_C Rd, Ra, Rb, Rc`**
  with `SATFINITE` / `RELU` / `RS` (24 rows; the two E2M1 forms SM120 has measured since 2026-10-22 carry the same bits);
  **`STSM.8.MT168 [addr], Rs`** ×1 / ×2 / ×4 on the register and the register + uniform address forms. Each with its complete-word
  fixture and test (`tests/hidden_b300_<name>.rs`); text and CPU round trips, no execution claim. **Brought to the measured-row form by
  the gatekeeper (blackwell-isa `5629154`, no change of the measurement):** the 24 pack-merge rows carried the whole control code [127:105]
  in their mask next to the fields — the mask is the fields now (decoding unchanged: the control code is stripped before a word is
  matched); the `USETMAXREG` row's constant bits cleared under its fields. **Known and left:** each pack-merge form sits under two group
  names with identical bits — the sorted one and the vendor's modifier order — because on these two tables the decoder and encoder go
  through the vendor-order name (as for the harvest E4M3 / E5M2 pairs already there; SM120 has the sorted name alone); one pass over the key
  removes the fourteen pairs. **Not taken: `hidden-b300/movm`** — its six rows leave the bits outside their fields open in the mask and
  its fixture adopts 534 text-inert words whose text assembles to a different word; a measured row fails closed on those bits. Returned to
  the lane. **Pins moved to the batch:** the three pack-merge tests each required the other two types to stay unclaimed and
  unassemblable (now: a sibling's measured word prints the vendor text through the sibling's row, never through a group of the candidate
  under test; 4 / 8 / 8 such words); the second LDSM ref's tag counts its fourteen own rows; a field's own `_src` reads "absent or equal"
  (the canonical layout writes a tag once per level); the legacy censuses of the LDSM groups (`bug426`, `bug429`) carry the lane's
  compressed-matrix groups on sm103a / sm100a (22 / 22 / 23 groups) next to the original fifteen. **Gatekeeper check:** the ten fixtures
  named again with nvdisasm 13.1 on a second host, every word on `-b SM103` and `-b SM100` — 35 100 word / target pairs: 30 808 texts
  identical, 4 290 without text on both, and one word that 13.1 names `F2FP.SATFINITE.E0M3.F32.PACK_AB_MERGE_C` where the lane's 13.3
  prints no line (unclaimed either way); on the 53 rows taken per table the mask is the fields' bits, the constant bits are clear under
  it and carry no control bit.
- **Tables vendored from blackwell-isa `018a927`: batch 5 of the B300 measurement lane's candidates** (eleven more of the review refs
  `hidden-b300/*` — the ones whose cubit side changes a line or two of the engine; 53 of the 68 refs are taken; sm103a 534 → 545 forms,
  37 418 → 37 524 rows; sm100a 533 → 544, 37 412 → 37 518; the rows of sm120 / sm121a unchanged). **Rows without `_src`: sm103a / sm100a
  338 → 336** (the plain `STAS [Ra.64+imm], Rs` and `VIMNMX.S16x2 Rd, Pd, Pe, Ra, Rb, Pc` re-measured). Forms added (106 rows per table):
  **`FHFMA.BF16[.RM|.RP|.RZ][.SAT] Rd, Ra, Rb, Rc`** (the mixed bf16 / f32 fused multiply-add; `.H1` on the two bf16 sources);
  **`HMNMX2[.BF16_V2][.FTZ][.NAN][.XORSIGN]`** in the register form `Rd, Ra, Rb, Pc` and with two f16 / bf16 immediates;
  **`STAS`, `STAS.64`, `STAS.128`** on `[Ra.64+imm]` and `[Ra.64+URb+imm]`; **the `SYNCS.ARRIVE.TRANS64.RED[.OPTOUT]` selectors `.A0T1` /
  `.A0TR` / `.A0TX` / `.ART0`**; **`FMNMX[.FTZ][.NAN][.XORSIGN].IS_A Rd, Pd, Ra, {Rb | URb | fimm}, Pc`** (the float min / max with its
  predicate output); **`LDGMC.E.{ADD.F32 | .F32x2 | .F32x4 | HPADD.F16x2 | .F16x8 | .BF16x2 | .BF16x4 | .BF16x8}.RN.STRONG.SYS Rd,
  [Ra.64+URb+imm]`**; **`VIMNMX.{S16x2 | U16x2}[.RELU]`** with a register or a uniform second source; **`USGXT URd, URa, imm`**,
  **`SGXT.U32 Rd, Ra, URb`**; **`VHMNMX[.BF16_V2][.NAN]`** with `.H0_H0` / `.H1_H1` on each source; **`UP2UR.B3 URd, UPR, URs, imm`**
  and **`UR2UP UPR, URs.B3`**. Each with its complete-word fixture and test (`tests/hidden_b300_<name>.rs`); text and CPU round trips,
  no execution claim. **Engine — the candidates' own changes, applied as written:** the printer ranks `FHFMA`'s modifiers as `FHADD`'s
  (type, rounding, `SAT`), `VHMNMX`'s as `HMNMX2`'s, knows `F32x2` / `BF16x4` among `LDGMC`'s types, prints `SYNCS`'s `.OPTOUT` and then
  the A-selector last (`A0T1`, `A0TX`, `ART0` are new), prints a uniform-indexed `STAS` address as `[Ra.64+URb]` (and `UR63` by its name
  there), `USGXT`'s immediate unsigned, and the bank token `UPR` for `UP2UR`'s second and `UR2UP`'s first operand (the harvest row of
  `UP2UR` printed `0x0` there); the encoder accepts `UPR` on `UR2UP`; the parser reads `HMNMX2`'s integral immediates as floats (they
  did not assemble); on sm103a / sm100a `VIMNMX` has no sign-tolerant fallback. **One change widened by the gatekeeper:** the candidate
  printed `UP2UR.B3`'s immediate unsigned; nvdisasm 13.1 prints `0xffffffff` for the plain, `.B1`, `.B2` and `.B3` words on all four
  targets, so every group of the key prints unsigned (`tests/sm103a_up2ur_imm_unsigned.rs`). **Two changes not taken, shown
  unnecessary:** fmnmx-is-a-schedule's rank for `IS_A` (the generic rank already prints it last; its three tests pass without) and
  sgxt-u32-production's second look at `claim_forbid` entries at or above bit 96 (the candidate filter evaluates every exclusion on the
  complete word since BUG-512 / 518; its two tests pass without). **Brought to the measured-row form by the gatekeeper (blackwell-isa
  `3a30f62`; what the rows claim gets narrower):** the `FHFMA` and `HMNMX2` rows carried every text-inert bit of their lattice as a
  one-bit field without an extraction (34 / 37 / 17 bits per row), so a word with such a bit set decoded to the text of the word without
  it — the fields are gone, the rows fail closed on those bits (472 + 180 fixture words per table are refused now; none of the 389 + 629
  production witnesses has such a bit set, and every other adopted word, the production ones included, re-assembles to itself: 1 418 and
  3 604 words over the two tables, where the candidates asserted the exact round trip for a part); the `USGXT` row's constant bits
  cleared under its guard field. **The gatekeeper's engine differential (new with this batch):** every row of the four tables — its
  constant word, each field at all ones, random fillings; 3 143 050 words — decoded, printed and re-assembled by the engine before and
  after the `src/` changes on the same tables: 2 250 words differ, all on sm103a / sm100a and all in keys this batch adds or
  re-measures; of the 630 sent to nvdisasm 13.1 the new text is the vendor's in 500, the word re-assembles now where it did not in 74,
  48 are synthetic control words nvdisasm refuses and both engines decode, 6 are `.INVALID1` spellings neither re-assembles, and 2 were
  the plain `UP2UR` immediate (fixed by the widening above); none where the old engine was right and the new one wrong; **no word of
  sm120 / sm121a changes.** For the decoder arm, 14 960 words around the `VIMNMX` rows with every combination of the six sign-window bits:
  1 476 differ, all on sm103a / sm100a, all refusals of words the fallback had absorbed — 1 069 printed a text nvdisasm does not print
  for the word, 221 nvdisasm refuses, 186 were text-inert neighbours that did not re-assemble to themselves. The twenty fixtures named
  again with nvdisasm 13.1 on a second host: 121 498 word / target pairs, 118 244 texts identical, 3 254 without text on both, none
  different. **Superseded, not taken separately:** `hidden-b300/fmnmx-is-a` (the same 24 rows with `claim_forbid` lists on the
  scheduler's bits, which rejected real scheduled words — the lane's own repair is the ref taken). **Pins moved to the batch:** a field's
  own `_src` reads "absent or equal"; the `USGXT` test pins the cleared `and_base`; the per-row pass's exception on
  `VIMNMX_R_P_P_R_R_P` `S16x2` (sm103a / sm100a `rows_intalu`) reads "re-measured since: <the lane's tag>"; `sm103a_sm100a_fp32_alu`
  lets the `FMNMX.IS_A` neighbours decode through the new keys (the lane's own edit); the SGXT row model the lane kept at the repository
  root is `tests/fixtures/sgxt_u32_table_model.json`.
- **The vendor's degenerate glyphs and the frozen path (KNOWN_ISSUES A23; the owner's decision of 2026-11-10 to let the frozen path
  carry them): already carried — pinned.** A word nvdisasm prints as `LDG.E.LTC128B R4, [???255.64+UR6+0x10]` is printed that way by
  `disassemble`, and that text cannot be assembled; `disassemble --frozen` has re-assembled every non-branch line before writing it since
  2026-07-31 and writes such a word as `__raw__0x<128 bits>`, so `asm -T` of the frozen listing reproduces the cubin.
  `tests/a23_degenerate_glyph_frozen.rs` builds a cubin with the four glyph words of T-11's audit and takes it through plain listing,
  frozen listing and `asm -T`: byte-identical. No engine change; A23 is closed.
- **`FHADD` has operand roles** (blackwell-isa `018a927`: `operand_roles.base_ops.FHADD`, class `alu` — dest first, two register
  sources). The measured row of `FHADD[.BF16] Rd, Ra[.H1], Rb` (ptxas's mixed bf16 → f32 accumulate) had no role entry, so
  `cubit sched --mode list`, `ra`, `stallfix` and the register liveness stopped on it ("unknown operand roles"); reported by session
  BQ-1 from the production Triton top-k-sum kernel of the MoE (20 of its 176 instructions). `tests/reg_liveness.rs`
  `fhadd_is_a_dest_first_alu`.
- **The scaled F2FP unpack on the four tables — `F2FP.BF16.<E2M1|E2M3|E3M2|E4M3|E5M2>[.RELU][.SATFINITE].UNPACK_B Rd, Rs, Rscale.<sel>`
  (opcode 0x63e; tables vendored from blackwell-isa `05068b6`: batch 3 of the B300 lane's candidates + the same rows measured for SM120 /
  SM121A).** The unpack of a low-precision pair to bf16 with an E8M0 block scale taken from a register: the scale selector [26:24] is
  printed on the scale register (`.H0`, `.H1`, `.B0`..`.B3` — mandatory, selector 0 is `.H0`; 6 / 7 are the vendor's `INVALID6` /
  `INVALID7` and unclaimed), the source half [88] as `Rs.H1`, for E2M1 the source byte (bits 88 / 72) as `Rs.B1` / `.B2` / `.B3`; RELU bit
  75, SATFINITE bit 77. No table had a row at 0x63e (`no instruction matches opcode 0x063e`). **sm103a / sm100a:** the lane's refs
  `hidden-b300/f2fp-unpackb` (20 rows per table: five source types × plain / RELU / SATFINITE / both; 2 396 complete words per target) and
  `hidden-b300/f2fp-e4m3-source-h1` (the plain E4M3 row measured a second time to the same fields — the table keeps the row once, under
  the first tag; its 23-word fixture is a second witness) — 35 of the 68 refs are taken; rows 37 346 → 37 366 / 37 340 → 37 360, rows
  without `_src` unchanged (339). **sm120 / sm121a: the same 20 rows, measured, not copied** — the 2 406 distinct words of the lane's two
  lattices named again with nvdisasm 13.1 on `-b SM120` and `-b SM121`, one word per call: identical on the two targets and identical to
  `-b SM103` / `-b SM100` (328 named — 212 of them the rows' words —, 914 printed with a vendor glyph, 1 164 rejected; against the lane's
  nvdisasm 13.3 records every text and rejection agrees except 128 glyph words on which 13.3 exits 0 without an instruction line); the rows
  carry tags of their own, sm120 38 848 → 38 868 rows, sm121a 49 824 → 49 844. **Why sm120:** the scheduler session executed
  `F2FP.BF16.E4M3.UNPACK_B Rd, Rs, Rscale.B0` / `.H0` and the E2M1 twin on sm_120 silicon — equal to the five-instruction dequantisation on
  all 65 536 byte pairs × 256 scale bytes, both halves — and the production attention kernel's two-instruction dequant needs the word as
  text; the other types and selectors are text-measured only, nothing was executed on GB10. **Engine (the lane's change, reviewed and taken
  as written):** two extractions — `f2fp_scale_sel` (the mandatory selector suffix; refused on any opcode but F2FP) and `f2fp_ra_b1` /
  `f2fp_ra_b2` (the E2M1 source byte, one bit each) — in the table loader, encoder, decoder and printer; `tools/sync_table.py` knows the
  three names and gains `--stage-only` (vendor without the built-in `cargo test`). `tests/hidden_b300_f2fp_unpackb.rs`,
  `tests/hidden_b300_f2fp_e4m3_source_h1.rs` (two pins of the second ref that describe it alone moved to the batch: the tag on the row, and
  three of its "unclaimed" neighbours that are words of measured sibling rows and must print the vendor text through them) and
  **`tests/sm120_f2fp_unpackb_scaled.rs`** (sm120 / sm121a: the 212 words decode to nvdisasm's text and re-encode, the other 2 162
  instruction words of the lattice fail closed — text-inert neighbours, the unclaimed types E0M3 / S2_6, the immediate-scale form at
  0xe3e —, `F2FP.BF16.E4M3.UNPACK_B R11, R2, R5.B0` assembles from text to the compiler's word, the rows equal sm103a's field for field).
  The immediate-scale form `… Rd, Rs, FIMM.<sel>` (0xe3e) has no row yet on any table.
- **Tables vendored from blackwell-isa `c3b2d5e`: batch 2 of the B300 measurement lane's candidates** (23 more of the review refs
  `hidden-b300/*` — the ones without engine changes on the bases of 8–9.11; sm103a 517 → 533 forms, 35 894 → 37 346 rows; sm100a 516 → 532,
  35 888 → 37 340; sm120 / sm121a unchanged). **Rows without `_src`: sm103a / sm100a 357 → 339** — eighteen harvest rows per table are
  re-measured by the lane (`F2F.F16.F32` plain / `.RM` / `.RP`, `FCHK P, R, UR`, twelve `HSETP2` groups incl. two dual-immediate ones,
  `SYNCS.ARRIVE.TRANS64.RED.A0TR`, `UFLO.U32`): exactly the rows whose defects session T-23 had named as exceptions (a sign / abs /
  half-selector bit outside the fields moving an operand, a 9-bit uniform field, a predicate field at the wrong position).
  Forms added: `BMSK Rd, Ra, Rb|URb`, `BMSK.W`, `UBMSK` (UR / immediate), `UBREV`, `UFLO` (the four `SH` / `U32` groups);
  `F2F.BF16.F16` / `F2F.F16.BF16`; `F2F.F16.F32` with the sign fields, the three rounding modes and the four `FTZ` rows; the `FSET.BF`
  comparison family on the three operand forms `R, R, R` / `R, R, FIMM` / `R, R, UR` (96 groups each); **`HSETP2` complete on the register,
  uniform and dual-immediate forms** (384 groups each; the register and uniform rows are, group for group, the rows SM120 carries from its
  own measurement of 2026-11-06 — the only difference is the lane's fail-closed list on the unused reuse bits); `FMNMX3.NAN`; plain
  `VHMNMX`; `I2I.S8.S32.SAT`, `I2IP.S8.S32.SAT`, `I2FP.F32.U32.RZ`; `R2UR.OR P, UR, R`; `SHF R, R, R, UR` (left / right). Each with its
  complete-word fixture and test (`tests/hidden_b300_<name>.rs`); text and CPU round trips, no execution claim.
  **A change of meaning on sm103a / sm100a to know about: a bare `HSETP2` register operand and `.H0_H0` are different words** —
  `HSETP2.GEU.AND P1, PT, R9, R24, PT` (selector 0) and `… R9.H0_H0, R24.H0_H0 …` (selector 2) are both named by nvdisasm (13.1 and 13.3,
  `-b SM103` / `SM100` / `SM120`) exactly as written; until now the two spellings encoded to the same word (the harvest rows baked selector
  2, the printer added `.H0_H0` as a default notation). Compiler output always carries the suffix, so the B300 corpus is unchanged;
  hand-written text that relied on the bare spelling meaning `.H0_H0` must say `.H0_H0` (`tests/bug272_enopsuffix.rs`, re-pinned to the
  five measured words; `tests/b9_ptx_lower.rs`: `HSETP2.GTU` assembles now, the PTX lowering of the f16 / bf16 `setp` forms stays refused).
  **How the batch was taken:** as batch 1 (row deltas, pins re-derived); three pins of the lane's tests that describe one candidate alone
  moved to the batch (`F2F_R_R` has ten groups when the four F2F refs meet; the plain `BMSK` word next to `BMSK.W` decodes through the
  sibling's row; the plain `R2UR` group next to `R2UR.OR` is `main`'s measured row); the six `sm103a` / `sm100a` `rows_{half,misc,uniform}`
  tests of 2026-11-08 keep their fixtures, and the 18 exceptions per table the lane closed say `re-measured since: <tag>` in their reason
  (`tests/sm120_rows_common.inc` then requires exactly that tag on the row). **Gatekeeper check:** all 65 676 fixture words (46 files)
  named again with nvdisasm 13.1 on a second host — 64 426 texts identical, 1 250 without text on both, none different.
- **Tables vendored from blackwell-isa `0f20ae6`: batch 1 of the B300 measurement lane's candidates** (the review refs `hidden-b300/*`,
  ten one-commit pairs measuring production forms of sm_103a / sm_100a with nvdisasm 13.3 on the B300 host; sm103a 514 → 517 forms,
  35 875 → 35 894 rows; sm100a 513 → 516, 35 869 → 35 888; sm120 / sm121a unchanged; rows without `_src` unchanged at 357 / 357 — every
  row added is measured). New forms, each with its fixture of complete probe records and a test (`tests/hidden_b300_<name>.rs`:
  every positive word decodes to the row, prints nvdisasm's text and re-encodes; the negatives fail closed):
  `ATOMS.MAX Rd, [Ra+URb+imm], Rc` (new key `ATOMS_R_ARURI_R`) and `ATOMS.MIN Rd, [URa+imm], Rb` (`ATOMS_R_AURI_R`); `UMEMSETS.64
  [URa+imm], URZ, URb` (new key `UMEMSETS_AURI_UR_UR`); `F2F.BF16.F32 Rd, URs` (the source also as `-URs`, `|URs|`, `-|URs|`) with the four rounding modes × FTZ (eight groups
  of `F2F_R_UR`); `F2FP.BF16.E8.UNPACK_B Rd, Rs` (`F2FP_R_R`); `UBLKRED.G.S.ADD.{F16,BF16,F32,F64}.RN [URa], [URb], URc` (new key
  `UBLKRED_AURI_AURI_UR`); `STL.U16` / `STL.U8 [Ra+imm], Rb` (`STL_ARI_R`); `LDG.E.S16 Rd, desc[URa][Rb.64+imm]` (`LDG_R_dARI`).
  The lane's evidence is nvdisasm text and CPU round trips — no execution claim is made for any of the forms.
  **How the candidates were taken:** each blackwell-isa candidate re-applied as its row delta (not a textual cherry-pick: the count and
  revision pins of ~55 legacy tests are re-derived, not merged); `F2F.BF16.F32 R, UR` was proposed twice from the same base — the
  later row (with the fail-closed list over the text-inert bits) is the table's, the earlier candidate's production fixture reads it
  through the later tag; the masks of the new rows carry the `0x` prefix. **Gatekeeper check:** all 49 098 fixture words named again
  with nvdisasm 13.1 on a second host — every text identical, every negative without text on both. **Fixtures of this lane are
  vendored gzip-compressed** (`tests/fixtures/<name>.jsonl.gz`, read through `tests/hb300_fixture.inc`; digests of the decompressed
  bytes in `tests/fixtures/hidden_b300.sha256`): the 22 files are 45 MB of complete nvdisasm records, 3.3 MB compressed.

## Unreleased — 2026-11-09 (sessions T-23 / T-24 / T-25: the sm121a / sm103a / sm100a long tails verified row by row — T1 2 654 → 811 and 893 → 357 / 357 —, the decoder's fail-closed zone around a measured row, the 2026-08/09 battery re-pinned to the measured-row doctrine)

- **Tables vendored from blackwell-isa `04bcb53`** (sm121a 50 444 → 49 824 rows, 2 150 → 1 624 forms, 21 750 → 22 227 aliases; sm103a 35 876 →
  35 875 / 516 → 514; sm100a 35 870 → 35 869 / 515 → 513; sm120 unchanged). Rows without `_src` (`tools/audit_table.py --summary`): sm121a
  **2 654 → 811**, sm103a / sm100a **893 → 357**, sm120 7. What the revision carries:
  - **T-23's per-row passes** (`6428595` / `ddac54d` / `21fc69a`): `tools/probes/re_sm120_rows.py --arch SM121 / SM103 / SM100` — the canonical
    word + every single-bit flip named by nvdisasm 13.1, cubit's decode / print / re-encode of every word, the GB10 census (sm121a) and the
    B300 publish corpus (sm103a / sm100a) as witnesses — over the eight families (memory, atomic, tensor, half, intalu, uniform, misc, control):
    sm121a 1 185 rows measured, 511 shadowed harvest keys retired as `_meta.key_aliases` clones, 52 unreachable rows deleted; sm103a / sm100a
    529 rows measured each, 3 keys aliased, 1 dead row deleted. The 24 new tests `tests/{sm121a,sm103a,sm100a}_rows_<family>.rs` (+ fixtures)
    pin every record: measured rows (fields, fail-closed mask), the aliases, the deleted keys, the named harvest leftovers and the `modelled`
    retention rows (the note resolved row → key → tag, `tools/tablefmt.py`'s three levels).
  - **T-24's correction** (`ad7804a`): two T-23 alias retirements whose targets could not decode the retired keys' words reverted
    (`HFMA2_R_R_II_II_R` — the II immediates had fallen to a field-less dotted row printing `0x0, 0x0` for `1, 1` —, `F2FP.BF16.F32.PACK_AB_P_R_R_R`).
  - **T-25's table fixes** (`64db08b` / `daac080` / `04bcb53`, each with its nvdisasm measurement in the commit): the sm121a junk keys that printed
    vendor-nonexistent text for the measured rows' text-inert neighbours deleted (`LDS.128_R_AR` — `LDS.128 R91, ?AR` for `LDS.U8 R91, [R10]` —,
    `UIADD3_UR_UP_UP_UR_UR_R_II_P`, `HADD2_R_R_II_II_II_II_?`, `MOV_P0_R_II` (a UMOV word), `QMMA.16816.F16.E4M3.E4M3_P_R_R_R_R` (a MOVM word),
    `HFMA2_R_R_FI_FI_R` (31 rows at an illegal opcode claiming the LEA lattice's illegal words)); the sm121a **LEA family rebuilt from
    measurement** (`re_sm120_lea.py --arch SM121`: 824 / 824 words identical to the SM120 law; 24 keys / 36 rows for 23 harvest keys / 58 rows,
    `tests/sm120_lea.rs` on the four tables); `LDG_P_R_ARI_P` / `LDG_R_ARI_P` `.64` rows measured with the `_P_R_` claim exclusion; on sm103a /
    sm100a the plain `LDG_R_ARURI` row's **UR field widened 6 → 8 bits** (cubit printed `UR0` for `UR64`; the word decoded through the `E,LTC128B`
    sibling), the `LDG_P_R_dARI` rows re-measured, **`IMAD_R_R_R_R` `U32` added** (the plain `IMAD.U32 Rd, Ra, Rb, Rc` had no row — the encoder
    minted a word its own decoder rejected, BUG-303, b9_ptx_lower's `mad.lo.cc.u32`; on the pushed tables the `.U32` was silently dropped), the
    `REDG_P_dARI_R` retention key restored as 13 `modelled` rows (BUG-128). T-23's sm121a / sm103a / sm100a row notes say `-b SM120; session G
    run 5` where the measurement was `-b SM121` / `SM103` / `SM100` by T-23 — a wording defect of the probe's note writer, fixed for the rows
    T-25 wrote (`note_for(…, arch, session)`); the earlier notes are corrected with the next per-row pass.
- **Decoder: a measured row's fail-closed zone (T-24 + T-25, `src/decoder.rs`).** A harvest sibling may take a word through the broad address
  fallback (priority 2) only where no measured row of the opcode agrees with the word on every fixed bit outside the four standard operand slots
  up to one more bit; on the sign-tolerant path (priority 3) a harvest sibling loses the match when it fixes a bit on which the word departs from
  the near measured row to another value, or bakes a window bit ([75:72] / [63:62]) the word has clear. Why: T-23's passes measured the plain
  rows but left their harvest siblings, and the sibling then absorbed the measured row's text-inert neighbour with a modifier the vendor does
  not print — `LDG.E` + an inert bit → `LDG.E.LTC128B`, `LDS.U8` → `LDS.128 ?AR`, `IMAD.WIDE` + bit 78 → `IMAD.WIDE.U32`, `IADD3` → `IADD3.X … P0, P1`,
  `CREDUX.MIN.S32` → `CREDUX.MIN.F32` (`T/t25/inert_check.py`: 339 / 176 / 176 such words on sm121a / sm103a / sm100a, 0 on sm120, nvdisasm 13.1
  the truth) — the measured row fails closed on the bit and the sibling must not reopen it; the legitimate priority-3 words (`HFMA2.SAT R2, R3,
  |UR4|, R5`, `HFMA2.BF16_V2 R0, -R0, 1, 1, R0`) stay. Production identity: **0 differences on the 249 929-word production census**, GB10
  **91 927 / 91 927** decode (91 926 re-encode, the BUG-037 refusal), B300 **85 721 / 85 792** words (296 / 328 cubins strict-exact), the sm120
  table byte-identical. Wrong-text words left in the 8 550 bug-wave test words: **0** on the three tables; inert-neighbour wrong texts
  (`inert_check.py`) 17 / 17 on sm103a / sm100a and 113 on sm121a, all pre-existing (`docs/KNOWN_ISSUES.md` T1).
- **Encoder:** the IMAD high-half rule (`native_hi`, the NEEDS 53 refusal) applies on sm120 and on every measured IMAD row (`row_probe`), not on
  the harvest rows of the other tables.
- **The 2026-08/09 battery re-pinned to the measured-row doctrine (84 binaries; the T-18 convention):** a word a measured row fails closed on is a
  HOLE, read through its clean word — `tests/t25_fail_closed.inc` (`t25_closed_as`: the witness with its junk bits cleared, of the nearest row of
  its opcode whose clean word renders the vendor text) —, structural pins switch on `row_probe` (a measured row's mask is its fields; the harvest
  reference stands in where the donor is measured: bug381's SAT rows, bug429's `16,MT88`), the census pins moved to the vendored state
  (forms 1 624 / 514 / 513, loader keys 23 849, claim_forbid 23 482 / 10 977 / 10 978), the 42 canonical-revision pins to `04bcb53`. Four words
  are pinned as holes because their form is not a row of the measured table (`STG.E.U8 [R.64+UR]` on sm100a / sm103a / sm121a, bug442 / 443; the
  predicated `.U32` ARURI loads `LDG.E P3, R7, [R69.U32+UR67+0x5bda4], !P0` / `LDG.E.LTC256B …, !P4` on sm121a, bug469) — the next rows to measure
  (`docs/KNOWN_ISSUES.md` T1). Suite 547 / 547 binaries green.

## Unreleased — 2026-11-08 (the bulk store `UBLKCP.G.S`, the async-proxy fence `FENCE.VIEW.ASYNC.G` and the warp votes: forms a persistent / TMA kernel needs, measured; a silent wrong-direction encode closed)

- **Tables vendored from blackwell-isa `c374bad`** (sm120 38 838 → 38 848 rows, 979 → 983 forms; sm103a / sm100a / sm121a unchanged).
- **`VOTE` / `VOTEU` measured — `.ALL` / `.ANY` / `.EQ` on the four keys.** Both opcodes (0x806 / 0x886) share one layout: guard, ballot
  destination [23:16] (255 = RZ / URZ, elided by nvdisasm — the two-operand keys `VOTE_P_P` / `VOTEU_UP_P`), mode [73:72] (3 = INVALID3,
  unclaimed), predicate destination [83:81], source predicate [89:87] with its negation bit 90 (`tools/probes/re_sm120_vote.py`, 516 form +
  154 lattice words). The harvest rows (`bug226d`, `audit-fix-2026-11-06-t10`) carried `.ANY` only on `VOTEU_UR_UP_P` / `VOTE_R_P_P` with a
  predicate baked at PT — `VOTEU.ALL UR4, UPT, PT` (a comm warp's "every lane ready") and `VOTEU.ANY UR4, UPT, P1` did not assemble — and
  no `.EQ` anywhere; 6 → 12 rows. VOTE / VOTEU join the decoder's fail-closed bases (`tests/sm120_vote.rs`).
- **`UBLKCP.G.S` had no row and its text minted the load.** The bulk copy's direction is the code [74:73] — 0 `.G.G`, 1 `.S.G` (the load,
  global → shared), 2 `.G.S` (the store, shared → global: PTX `cp.async.bulk.global.shared::cta.bulk_group`), 3 `.S.S` — measured with
  nvdisasm 13.1 (`tools/probes/re_sm120_ublkcp_dir.py`, 167 form + 48 lattice words). The table carried the codes 0 and 1 as the plain
  key's groups `G,G` / `G,S`; a mod-group name is the *sorted* modifier set, so nvcc 13.0's store word decoded as an unknown word and the
  text `UBLKCP.G.S [UR4], [UR36], UR6` assembled to the load word `UBLKCP.S.G` — a kernel built from that text would have copied in the
  wrong direction. Like the conversions (`F2F.BF16.F32_R_R` next to `F2F.F32.F64_R_R`) the ordered pair lives on dotted keys now
  (`UBLKCP.G.S_AURI_AURI_UR[_II]`, `UBLKCP.S.S_AURI_AURI_UR[_II]`), and the encoder serves a `.G.S` / `.S.S` text from those keys only — a
  table without the row refuses the text instead of minting the other direction (`tests/sm120_ublkcp_dir.rs`). The modifier bits 75
  `.MULTICAST`, 81 `.LTC64B`, 82 `.LTC128B`, 83 `.SEQUENCED`, 84 `.DST_G_BYTE_MASK` are recorded as unclaimed lattice.
- **`FENCE.VIEW.ASYNC.G` measured; the donor `.T` row retired on SM120.** The async-proxy fence (0x3c6) carried two donor rows of the
  2026-08 census (`bug226e`): `ASYNC,S,VIEW` and `ASYNC,T,VIEW`, no fields. nvdisasm 13.1 (`tools/probes/re_sm120_fence_view_async.py`):
  bit 72 is the scope — clear `.S` (`fence.proxy.async.shared::cta`, also nvcc's lowering of the generic `fence.proxy.async` behind
  `MEMBAR.ALL.GPU`), set `.G` (`fence.proxy.async.global`; its word decoded as `.S` with a reserved-bit residue through the sign-bit
  fallback and did not assemble) — the predicate guard [15:12] is live, bit 73 (`.T`, the tensor-memory scope of sm_100 / sm_103, legal
  on `-b SM100` / `-b SM103`) is illegal on SM120 and SM121, every other bit text-inert. `FENCE` joins the decoder's fail-closed bases
  (BUG-225 list). Control law recorded with the rows: a read barrier on the word ([115:113] ≠ 7) is illegal — the fence carries a write
  barrier at most (nvcc: wrtbar + stall 4); `ctrl_class` stays unset (the static `barrier` class would drop the write barrier nvcc's
  consumers wait on — a scheduler item). Both scopes assemble; `.T` is refused (`tests/sm120_fence_view_async.rs`; bug225 / bug226e pins
  moved to the measured state). The `.G` rows on sm103a / sm100a / sm121a (where `FENCE` is absent) are open.
- **The megakernel corpus as a suite pin** (`tests/corpus_pins.rs::megakernel_corpus_sm120_strict`,
  `tests/fixtures/corpus_megakernel_sm120.jsonl.gz`): the 32 963 distinct words nvcc 13.0 emits for the persistent-kernel programme's
  kernels — the primitive probe (bulk copies, mbarriers, fences, `USETMAXREG`, timers, acquire / release idioms), the fused persistent MoE
  kernels (427 120 words over four cubins) and the hybrid's device-side collective kernel (`LDGSTS.E.BYPASS.128`, `LDGDEPBAR`, `DEPBAR.LE
  SB0`, `F2F.BF16.F32`, `ATOMG.E.EXCH.STRONG.GPU`, the `MEMBAR.SC.SYS; ERRBAR; CGAERRBAR; CCTL.IVALL` fence). None of these kernels is in the
  census corpora; every word decodes and re-encodes bit for bit (on the previous table two did not: `UBLKCP.G.S`, `FENCE.VIEW.ASYNC.G`).
- Suite 2 916 → 2 929 passed / 0 failed / 9 ignored; the form / variant pins of 13 tests moved (979 → 983, 38 838 → 38 848, 15 897 →
  15 901 loader keys); census strict 1 811 600 / 1 811 600, `asm -T` 157 / 157, the 99 production sources byte-identical, and the
  megakernel probe cubins (472 + 80 words of nvcc 13.0's persistent-kernel primitives) round-trip strictly for the first time.

## Unreleased — 2026-11-08 (session T-23: the canonical tables in the compact one-row-per-line layout with the provenance written once per level — NEEDS 61 (a) + (b); `tools/tablefmt.py`)

- **Tables vendored from blackwell-isa `4f72245`** — the same 38 838 / 35 876 / 35 870 / 50 444 rows (sm120 / sm103a / sm100a / sm121a; rows
  without `_src` unchanged at 7 / 893 / 893 / 2 654), rewritten: `sm121a.json` **87.0 → 32.8 MiB**, `sm120.json` 73.6 → 28.0, `sm103a.json` /
  `sm100a.json` 67.8 → 23.7 / 23.6 (the vendored `.gz` 1.08 → 0.69 MB on sm121a). Why: GitHub refuses files over 100 MiB and the next sm121a
  lattices would not have fit (`T/NEEDS_OWNER.md` 61; R's decision 12:40Z). What moved: a lattice family's measurement note is written once
  — in `_meta.provenance.sources[<tag>].note` when every row of the tag shares it, on `instructions.<key>._note` when every row of the key
  shares it, on the row only where the row's own differs (24.0 MiB of repeated prose on sm121a); `instructions.<key>._src` is set on every
  key whose rows all carry one tag (the rows keep their `_src`); a field carries `_src` only when measured by another tag than its row
  (6.6 MiB); the layout is compact JSON with one encoding row per line (24 MiB of `indent=1` whitespace), `_meta` indented. For every row
  the encoding record and the resolved provenance (tag, note, per-field tag) are identical before and after (`T/t23/probe/fmt/equiv_check.py`,
  0 differences, idempotent); whole-census parity, the two corpus pins and every suite count are unchanged.
- **`tools/tablefmt.py`** (new) is the canonical reader / writer: `load_table` refuses any other layout, `save_table` hoists and writes,
  `row_src()` / `row_note()` resolve a row's provenance (row → key → tag), `--check` / `--rewrite` / `--stats`. `tools/probes/nvprobe.py`
  and the twelve probes with their own writers go through it (`nvprobe.row()` may keep producing verbose rows — the hoisting happens on
  save); `tools/sync_table.py --validate-only` refuses a canonical table in any other layout or with un-hoisted provenance, and documents
  key-level `_src` tags like row tags; `tools/audit_table.py` and the loader (`IsaTable::load`: the `rows-` arm) read a row's tag as its
  own or its key's. Tests re-pinned to the convention: a field's tag is its own or its row's (`sm120_{prmt_ur,arrives_ldgstsbar,mufu_ur,
  hmul2_imm,ldsm_fp4,ldl_aruri,utmastg_dims}`, bug175 / 202 / 371), the `sm120_ldsm8_mt1616` snapshot projected by the same rule; the
  42 canonical-revision pins moved once.
- **CI (NEEDS 62):** `cargo test` in CI ran the 520 integration-test binaries one after another in the debug profile, each parsing its
  tables cold — 1 h 50 to 3 h 35 per run on the hosted runner (six runs of 2026-11-08 still in progress at 13:00Z) against the 6-hour job
  limit. The workflow now runs the push gate's runner, `tools/test_suite.py --release -j $(nproc) -t 2` (the same binaries built with
  `cargo test --release --no-run`, run in parallel longest first, exit 1 on any failure), plus `cargo test --release --doc`, with
  `Swatinem/rust-cache` for the dependency builds; `--validate-only` also checks the canonical layout.

## Unreleased — 2026-11-08 (session T-22, batch 9: the UIADD3 `.64` groups on sm103a / sm100a / sm121a — the B300 corpus' last `UIADD3.64` holes, the GB10 16-word residue)

- **Tables vendored from blackwell-isa `fddd1b3` + `3fb3b82`** (sm103a 516 forms / 35 876 variants, rows without `_src` 898 → 893; sm100a 515 /
  35 870, 898 → 893; sm121a 2 150 / 50 444, 2 663 → 2 654). sm120's measured UIADD3 `.64` rows (the UR form 0x297, the immediate form
  0x897) placed as the `64` groups of the plain keys of the three tables and re-measured there with `tools/probes/re_sm120_rows.py
  --family uniform --arch SM103` / `SM100` / `SM121` (the corpus words as witnesses: sm103a 6 + 3, sm100a 3, sm121a 19 + 16; the plain
  `""` rows of the two keys measured on the way); sm121a's three dotted `UIADD3.64_*` harvest keys are aliases. Test
  `tests/sm121a_sm103a_sm100a_uiadd3_64.rs`. **The `.X` rows measured too** (`3fb3b82`): once the plain rows failed closed on their dead
  bits [90:77], the harvest `UIADD3_…_UP_UP` rows were found claiming those words (`UP15, !UPT` / `!UPT, !UP6` for the vendor's plain
  6-token text — bug459a's 2026-09 "x3 standing" overprint); sm120's field lists measured on the three targets, bug459a's EXACT /
  X3STANDING cells re-pinned to the sm120 hole-parity doctrine.
- Corpus pins (`tests/corpus_pins.rs`): **B300 85 707 → 85 721 / 85 792 words, 288 → 296 / 328 cubins strict-exact** (sm103a 3 959 /
  3 962 decoded — the 3 `MOV` probe-cubin words with text-inert bits are the last holes —, sm100a every word decodes); **GB10 91 926 /
  91 927 re-encode** (the one left is BUG-037's alignment refusal of a cuBLASLt `HMMA.1688.F32` word).
- Found on the way by the lattice sweep (counted by the test, the uniform family's next items on these tables): the sm121a junk
  key `UIADD3_UR_UP_UP_UR_UR_R_II_P` (it claims the UR form's words with bits in the unused immediate window), sm103a / sm100a's
  harvest `ULOP3 LUT` row (a 6-bit `pred`, a 9-bit LUT, no `.PAND`: the ULOP3 immediate word renders vendor-false).

## Unreleased — 2026-11-08 (session T-22, batch 8: sm121a ATOM / ATOMG in the plain uniform-indexed form measured on `-b SM121`)

- **Tables vendored from blackwell-isa `ce51005`** (sm121a 2 153 forms / 50 447 variants, rows without `_src` 9 575 → **2 663**). New
  probe `tools/probes/re_sm120_atom_aruri.py` (modelled on `re_sm120_redg.py` and T-6's `re_sm120_atomg_el_aruri.py`): `probe --arch
  SM121 --witnesses <corpus>` — 18 398 form words print the law's text, 55 lattice words are illegal / `INVALIDn` / inert twins / other
  forms' words (`-b SM120` / `SM103` / `SM100` print the same text for the canonical words); `apply` creates `ATOM_P_R_ARURI_R` /
  `ATOMG_P_R_ARURI_R` (8 640 + 9 600 groups: 2 (`.E`) × 9 / 10 ops × 5 types incl. `.128` × 6 cache × 16 scope; SAFEADD is ATOMG's op 9,
  `INVALID9` on ATOM) and retires the 6 912 dotted one-group keys as aliases. The 15 ATOMG words of the GB10 corpus are the descriptor
  form: 0 witnesses in this form, the census unchanged. Test `tests/sm121a_atom_aruri.rs`.
- Printer: the atomics' `_P_R_ARURI_R` keys print `[Ra.U32+URb(+off)]` with RZ printed and the width taken from the key — on ATOM /
  ATOMG bit 90 is the top bit of the 4-bit op field, so the generic width rule (`[91:90] == 3` → `.64`) printed a false `.64` on every
  EXCH / SAFEADD word, and sm121a's dotted `ATOM.E.*` keys printed `desc[UR][R.64]` for a `[R.U32+UR]` word (0 GB10 witnesses);
  `SAFEADD` joins the atomics' op slot of the modifier order. Whole-census parity 0 on the 249 929 production words.
- **The table-size wall** (`T/NEEDS_OWNER.md` 61): `sm121a.json` is 87 MiB after this batch — GitHub refuses files over 100 MiB. The
  ATOM rows carry a one-line `_note` (the family's law once, in `_meta.provenance.sources[tag].note`) and no per-field `_src`; the
  next sm121a lattice waits for the owner's schema decision.
- Census pins: sm121a forms 9 063 → 2 153, variants 39 119 → 50 447, aliases 14 835 → 21 747, claim_forbid 5 253 → 23 493.

## Unreleased — 2026-11-08 (sessions T-21 / T-22, batch 7 + NEEDS 59: the conversions and the FP32 ALU on sm121a / sm103a / sm100a; VIMNMX3 measured on sm103a / sm100a; sm121a's MUFU_R_L retired)

- **Tables vendored from blackwell-isa `15435a0`** (sm121a 9 063 forms / 39 119 variants, rows without `_src` 10 000 → 9 575; sm103a
  516 / 35 875, 1 280 → 898; sm100a 515 / 35 869, 1 280 → 898). `tools/probes/re_sm120_conv.py` and `re_sm120_fp32_alu.py` (G's
  batch 6 / 8 probes) run with `--arch SM121` / `SM103` / `SM100`: every word obeys the sm120 law on the three targets (conv 2 494 form
  + 18 glyph + 547 lattice words, FP32 ALU 1 636 + 30 + 492 + 16 neighbour, per target); the conv `apply` keeps measured rows outside
  its lattice (T-14's sm103a MUFU packed-half lanes) and aliases the mis-tokenised keys by their `and_base`'s form. Tests
  `tests/sm121a_conv.rs`, `tests/sm121a_fp32_alu.rs`, `tests/sm103a_sm100a_conv.rs`, `tests/sm103a_sm100a_fp32_alu.rs`.
- **NEEDS 59** (two harvest rows the new lattice tests exposed): the sm103a / sm100a `VIMNMX3_R_R_R_R_P` / `VIMNMX3_R_R_UR_R_P` rows
  declared the fifth operand's predicate as a 4-bit field at shift 1 — inside the opcode nibble — and claimed FMNMX words
  (`FMNMX R4, R2, R3, PT` decoded as `VIMNMX3 R4, R2, R3, R1, P4`); the form is real (nvdisasm names it, harvest count 1 139 / 944),
  so the three rows were measured, not deleted (`re_sm120_rows.py --family intalu --arch SM103` / `SM100`: the predicate at [89:87]
  with its sign at 90, the `.U32` / `.S16x2` / `.RELU` bits other groups' words; `tests/sm103a_sm100a_vimnmx3.rs`). sm121a's
  label-typed junk key `MUFU_R_L` (a whole-key twin of the measured `MUFU_R_R`; it claimed `MUFU.INVALID6.F16`) is an alias.
  `re_sm120_rows.py`: VIMNMX3 in the `intalu` family with its measured field lists, `apply --arch / --test` for the other tables.
- Corpus pins: B300 sm103a 3 950 / 3 962 decoded, 3 933 bit-exact (the `I2F.U16[.RZ]` ×2 and `FMUL.RZ` ×1 holes closed; the strict
  round trip 85 704 → **85 707 / 85 792**); GB10 strict residue **40 → 17** (the 23 `FFMA_R_R_R_II` words re-encode — the measured
  `FFMA_R_R_R_FI` row carries the `.reuse` field of the second register; left: the harvest `UIADD3` `64` group ×16, one BUG-037 refusal).
- Re-pins of the 2026-08/09 F2I / MUFU / FADD / FMNMX wave suites on their sm121a / sm103a / sm100a legs (15 binaries, 31 tests): G's
  sm120 arms extended to the measured legs by a documented `conv_measured(leg)` where the arm is the inert-bit convention (the F2I
  alias bits 73 / 74 fail closed on every table; bug339 / 341 / 361 / 362 / 363 / 379_380 / 390 / 403 / 265 / 270); bug125 (the sm103a
  F2I forms carry 512 measured groups each, the immediate typed by the source lane); bug159 / bug178 (the sm103a `MUFU_R_FI` /
  `FMUL_R_R_FI` immediates are f32 fields, not the harvest's baked corpus constant — the vendor's `-QNAN` glyph is the display print,
  the lossless `0xffc00000F` literal re-encodes (A8), a symbol on the typed field is refused, nothing is fabricated); bug247
  (`.XORSIGN` / `.FTZ.NAN` measured FMNMX groups on the four legs); bug261 (the measured and_base is clear in the guard field); the
  census pins (sm121a forms 9 064 → 9 063 after the alias).

## Unreleased — 2026-11-08 (session T-21, batch 6: ISETP / UISETP on sm121a / sm103a / sm100a, FSETP / DSETP on sm103a / sm100a, PLOP3 / P2R / R2P on the three)

- **Tables vendored from blackwell-isa `0525e95`** (sm121a 9 334 forms / 36 884 variants, rows without `_src` 11 160 → 10 000;
  sm103a 651 / 33 532, 1 584 → 1 280; sm100a 650 / 33 526, 1 584 → 1 280). `tools/probes/re_sm120_isetp.py` gains `--arch SM121`
  (the 64-bit compare renders there as on SM120) and `--witnesses`, and an `apply` for the other tables (subsets, retired
  out-of-lattice groups, dotted keys → aliases; on SM103 / SM100 two types and bit 80 fail-closed — NEEDS 46, the four phantom
  `.S64` / `.U64` groups retired). Measurement: SM121 1 944 form + 192 lattice + **3 155 GB10 witness words** (579 64-bit compares)
  obey the SM120 law; SM103 / SM100 967 form + 1 169 lattice words (the 977 bit-80 words print the 32-bit text).
  `re_sm120_fsetp_dsetp.py --arch SM103` / `SM100` (NEEDS 58): the sm120 law holds word for word; the donors' `.OR` reading of bit 75
  and the baked `|Rb|` of `DSETP LTU,OR` are gone. `re_sm120_plop3_p2r_r2p.py --arch SM103` / `SM100` / `SM121`: the law holds; the
  sm103a / sm100a harvest `PLOP3_P_P_P_P_P_II_II` row with a "pred" field inside the opcode nibble (it claimed the bit-80 ISETP
  words and encoded PLOP3 texts as R2P words) retired. Tests `tests/sm121a_isetp.rs`, `tests/sm103a_sm100a_isetp.rs`,
  `tests/sm103a_sm100a_fsetp_dsetp.rs`, `tests/sm121a_plop3_p2r_r2p.rs`, `tests/sm103a_sm100a_plop3_p2r_r2p.rs`.
- Decoder: the DSETP sign-law arm (the boolean `INVALID3` fails closed instead of printing `.XOR`) covers every table now that the
  family is measured on all four.
- Re-pins: bug254 (the donors decode the boolean like sm120; no injected `|R116|`), bug139 / bug140 (the 2026-08 "byte-exact"
  PLOP3 words were `R2P PR, R0.B3, 0x0` for nvdisasm — the measured words are the vendor's PLOP3), the census pins.
- Gates: GB10 91 927 / 91 927 (287 ISETP words moved to the plain keys, texts unchanged); B300 85 704 / 85 792, 0 words with a
  changed text or key.

## Unreleased — 2026-11-08 (session T-21, batch 5: sm121a LDG.256 (three address forms) + STG.256 + REDG uniform-indexed forms measured on `-b SM121`; the GB10 and B300 corpora as suite pins)

- **Tables vendored from blackwell-isa `f254702`** (sm121a 9 488 forms / 37 077 variants from 23 754 / 26 595; rows without
  `_src` 25 427 → 11 160). G's batch 10–14 probes gain `--arch SM121` and `--witnesses <corpus.jsonl>` (the form's words of a
  census corpus as `witness` fixture rows with their own control codes): `tools/probes/re_sm120_ldg256.py --form dARI /
  ARURI64 / ARURI`, `re_sm120_stg256.py`, `re_sm120_redg.py` — all five runs passed on `-b SM121` (every form word prints the
  SM120 text; the 99 LDG.256 + 68 STG.256 words of the GB10 census corpus obey the law). `LDG_R_R_{dARI,ARURI64,ARURI}[_II][_P]`,
  `STG_{dARI,ARURI,ARURI64}_R_R[_II]` and `REDG_ARURI_R` / `REDG_ARURI64_R` created with the measured rows; the 14 286 dotted
  2026-08/09 keys retired as `_meta.key_aliases` (167 corpus words moved to the plain keys, texts unchanged). Tests
  `tests/sm121a_{ldg256_dari,ldg256_aruri64,ldg256_aruri,stg256,redg_aruri}.rs` (G's sm120 checks over this table + the GB10
  witness words).
- Re-pins of the sm121a legs of the 2026-09 EFL2.256 wave suites to the measured doctrine (the text-inert bits fail closed;
  the vendor-named words the 2026-09 HOLEs stood on decode — bug476's "sm121a coverage gap" and bug475's "121a HOLE-keep"
  closed; the R3b anomaly and 469 graft keys are aliases), the sm121a key / variant / `claim_forbid` census pins, arch_vendoring's
  pred_inv4 probe on the measured `LDG_R_R_dARI_P` row.
- **`tests/corpus_pins.rs` (NEEDS 56):** the GB10 census (`tests/fixtures/corpus_gb10_sm121a.jsonl.gz`, 91 927 words with
  nvdisasm 13.0 texts) and the B300 publish corpus (`corpus_b300_sm103a.jsonl` / `corpus_b300_sm100a.jsonl`, the 3 962 + 1 116
  distinct instruction words of the 328 cubins) are suite tests: every word decoded, printed losslessly, re-parsed and
  re-encoded, the counts exact and the residues named (GB10: 91 927 / 91 927 decode, 40 re-encode residues of three keys;
  sm103a: 15 holes by opcode — `UIADD3.64`, `I2F.U16`, `FMUL.RZ`, three `MOV` words with text-inert bits —, 9 BUG-080
  refusals, 8 isolated-word artefacts; sm100a: 3 `UIADD3.64` holes, 3 artefacts). A regression of the 2026-11-06..08 class
  (564 GB10 words without a decode for two days) fails `cargo test` now, not the field.

## Unreleased — 2026-11-08 (sessions T-20 / T-21, batch 4: sm103a / sm100a LDG.256 (three address forms) + STG.256 measured on `-b SM103` / `SM100`)

- **Tables vendored from blackwell-isa `39d0372`** (sm103a 650 forms / 32 916 variants from 8 784 / 25 517, sm100a 649 / 32 910
  from 8 783 / 25 511; rows without `_src` 9 714 → 1 584 on both). G's batch 10–13 probes `tools/probes/re_sm120_ldg256.py
  --form dARI / ARURI64 / ARURI` and `re_sm120_stg256.py` run with `--arch SM103` / `SM100` (nvdisasm 13.1): all eight runs
  passed — every form word prints the SM120 text on both targets (the L2 = 3 plane is `INVALID3` there, a lattice plane on
  every target); fixtures `tests/fixtures/sm103a_{ldg256_dari,ldg256_aruri64,ldg256_aruri,stg256}_nvdisasm.jsonl` and
  `sm100a_…`. `LDG_R_R_{dARI,ARURI64,ARURI}[_II][_P]` and `STG_{dARI,ARURI,ARURI64}_R_R[_II]` created with 13 824 + 1 728
  measured rows per table, the 7 782 + 1 164 dotted 2026-09 keys of each retired as `_meta.key_aliases`. Tests
  `tests/sm103a_sm100a_{ldg256_dari,ldg256_aruri64,ldg256_aruri,stg256}.rs` (G's sm120 checks over the two tables; on sm103a
  the encoder's silicon laws BUG-060 — an EFL2.256 load with an even base is refused — and BUG-077 — the descriptor form's
  true-pair classes need an even base — are accepted exactly where they fire, the byte mapping proven under
  `CUBIT_DISABLE_ERRATA`).
- Re-pins of the 2026-09 EFL2.256 wave suites on their sm103a / sm100a legs (18 binaries; the sm120 arms G added per batch
  extended to the measured legs, the measurement cited in each file): the text-inert bits of the 256-bit load (83, [95:92]) and
  store ([74:72], 83, 87, [95:92]) fail closed on the measured rows; words nvdisasm names that the 2026-09 HOLEs stood on decode
  through the plain keys (the EU / NA cache-code drills, the LTC × ENL2 crosses); the bare `[URb]` spelling mints the `.64`
  word (BUG-464's rule); the NA.EFL2 descriptor spellings of LDG / STG are legal words the vendor names on SM103 / SM100 /
  SM120 and mint (bug076 / bug077 — the "era desc spelling must be dead" pins of 2026-09 stood on the harvest's silence;
  BUG-060 / BUG-076 keep their arms); the sm103a table-shape anchors of bug123 / bug147 (`LDG_R_R_dARI[_II]` 1 152 measured
  groups each, `STG_dARI_R_R` present with 288, the 475-lattice keys aliases); the `_src463` / `_src465` / 468-graft key
  censuses → 0 on the measured legs; the key / variant / `claim_forbid` counts of sm103a / sm100a and the canonical revision
  in 58 files.
- Gates for the batch: the B300 publish corpus strict round trip unchanged at 85 704 / 85 792 words and 288 / 328 cubins
  strict-exact (0 cubins with a changed count); the GB10 census and the sm120 census untouched; the full suite green.

## Unreleased — 2026-11-08 (session T-20, batch 3: sm103a / sm100a REDG uniform-indexed forms measured on `-b SM103` / `SM100` — the first batch of the B300 line)

- **Tables vendored from blackwell-isa `6a468a2`** (sm103a 8 784 forms / 25 517 variants from 14 926 / 22 445, sm100a 8 783 /
  25 511 from 14 925 / 22 439; rows without `_src` 15 858 → 9 714 on both). `tools/probes/re_sm120_redg.py --arch SM103` /
  `SM100`: G's batch-14 sweep (9 334 form + 58 lattice words) prints the same text on both targets word for word;
  `REDG_ARURI_R` / `REDG_ARURI64_R` created with the 9 216 measured rows per table, the 6 144 dotted harvest keys of each
  retired as `_meta.key_aliases`. Test `tests/sm103a_sm100a_redg_aruri.rs` (the five sm120 checks over the two tables; on
  sm103a a guard-predicated non-EL REDG is refused by BUG-080 — the silicon law — and the test accepts exactly that).
- Re-pins: bug452 / bug461 (the measured plain key on the two legs; the 2026-09 fuzz words with a text-inert bit fail closed
  on the measured rows as on sm120 since batch 14), bug176 / bug381 / bug463 / bug467 and the data of bug450 / 453 / 459a /
  468 / 469 / 474 / 475 / 476 (the sm103a / sm100a key / variant census).
- Gate: the B300 publish corpus strict round trip unchanged at 85 704 / 85 792 words, 288 / 328 cubins strict-exact.

## Unreleased — 2026-11-08 (session T-20, batch 2: sm121a FSETP / DSETP measured on `-b SM121` — the first batch of the GB10 line; a GB10 census regression closed)

- **Tables vendored from blackwell-isa `75e9d20`** (sm121a 23 754 forms / 26 595 variants, from 23 860 / 26 421; rows without `_src`
  25 685 → 25 427; the other tables unchanged). `tools/probes/re_sm120_fsetp_dsetp.py --arch SM121`: the sm120 law of 2026-11-06
  holds word for word on SM121 (1 022 form + 12 glyph + 223 lattice words) and on all 2 688 FSETP / DSETP words of the GB10 census
  corpus (`--witnesses`, their own control codes); 432 measured rows on the six plain keys (`FSETP_P_P_R_UR_P` created, 312 groups
  added), 105 dotted harvest keys + the 7 junk keys of the sm120 batch retired as `_meta.key_aliases`. `apply` generalised for a
  table whose plain keys hold a subset of the lattice (byte-identical on sm120). Test `tests/sm121a_fsetp_dsetp.rs` (6 pins).
- **Decoder:** DSETP off the priority-3 sign-tolerant match on sm121a as on sm120 (its boolean sits in the sign window).
- **GB10 census regression closed (KNOWN_ISSUES V3):** since G's batch 3 (2026-11-06) the FSETP decoder arm applied to every table
  while the sm121a harvest rows had no sign fields — **564 signed FSETP words of the 91 927-word GB10 corpus had no decode** at the
  2026-11-06..08 tips (found by running the census locally, `T/t20/gb10_census.py`); with the measured rows 91 927 / 91 927 decode,
  1 text mismatch (`LEPC`), strict re-encode 91 887 / 91 927 (40 words outside the family, as before). The GB10 census joins the
  gate of every change that touches the decoder or `sm121a.json`.
- **Inventories of the three remaining tables** (KNOWN_ISSUES T1): sm121a 25 427 of 26 595 rows without `_src`, sm103a 15 858 of
  22 445, sm100a 15 858 of 22 439 — the LDG / REDG / STG (/ ATOM / ATOMG on sm121a) lattices are 85–91 % of them.
- Pins: the sm121a key / variant census in the bug439 / 441 / 442 / 450 / 453 / 459a / 462 / 463 / 468 / 469 / 474 / 475 / 476 data.

## Unreleased — 2026-11-08 (session T-20: the IMAD `-Ra` reading of bit 72 retired — NEEDS 53 measured compute-inert on silicon)

- **Tables vendored from blackwell-isa `27b1272`** (sm120 979 forms / 38 838 variants, unchanged counts; 7 rows without `_src`,
  unchanged). The 24 measured non-HI IMAD rows lose the `neg@72` field they carried as cubit's own law (BUG-296: `-Ra` at
  bit 72, re-affirmed by T-3 on 2026-11-04 with the U32 twins; the T-19 fixture's class `cubit_law`). **Silicon (session T-19,
  test host GPU 0, `pt-needs53`, 2026-11-08): plain `IMAD` and the same word with bit 72 set both compute a·b+c; the `-Rc`
  control (bit 75) computes a·b−c; `IMAD.U32` agrees** — and nvdisasm 13.1 prints nothing for the bit on any IMAD form on the
  four targets (62 / 63 text-inert too; 73 = `.U32`, 74 = `.X`, 75 = `-Rc`). Bit 72 is a text-inert bit like any other: the
  rows fail closed on it. Whole production census (249 929 words): decoded and re-encoded bit-exact before and after, 0 text /
  key / group changes (0 census words carry bit 72 on IMAD).
- **Encoder (SM120):** the whole IMAD base is off the generic ALU sign emit (until now the `.HI` groups only), and a `-` / `|`
  glyph on an IMAD register operand without a field of the row is refused with the measurement named (`NEEDS 53: IMAD has no
  encoding for the signed / absolute operand …`) — `IMAD R5, -R4, R3, R2` used to assemble to the plain a·b+c word plus bit 72
  (silent wrong code), `|R4|` was dropped silently, `-R3` minted the text-inert bit 63. `-Rc` (bit 75) and `-URc` (bit 63 on
  the UR-addend form) stay as the measured fields. Other tables unchanged (their IMAD rows are harvest rows).
- **Decoder (SM120):** the whole IMAD base is off the priority-3 sign-tolerant match and the ghost-sign post-pass: the bit-62 /
  63 / 72 words fail closed (`no instruction matches`) — on the T-19 tree the bit-63 neighbour of `IMAD R32, R48, R80, R24`
  decoded through the T-3 `U32` twin as `IMAD.U32 R32, |R48|, -R80, R24`; 73 / 74 / 75 decode as `.U32` / `.X` / `-Rc`.
- **`tools/probes/re_sm120_rows.py`:** `MANUAL_FIELDS` emptied (its one entry was this law) and the inverse `RETIRED_FIELDS`
  added — a declared field dropped before the sweep so the bit takes its measured class; the intalu family re-probed on the
  applied table (183 / 183 rows measured, pass 2 structurally identical to pass 1). Tests: `bug296_i2ip_sign`'s IMAD control
  re-pinned on the sm120 leg (`-Ra` / `|Ra|` refused, `-Rc` = bit 75 round-trips, the bit-72 word fails closed; the sm121a leg
  keeps the harvest behaviour until that table's measurement), the 24 records of
  `tests/fixtures/sm120_rows_intalu_nvdisasm.jsonl` updated, 58 revision / SHA pins moved to `27b1272`.

## Unreleased — 2026-11-08 (session T-19: the last 111 harvest rows of sm120 closed — 7 documented rows left)

- **Tables vendored from blackwell-isa `89dc967`** (sm120 979 forms / 38 838 variants, from 1 015 / 38 866 at `7f12b68`).
  KNOWN_ISSUES T1: **38 838 rows, 38 831 with `_src` — 7 harvest rows left, every one a documented owner item** (111 at
  `7f12b68`): the alias-able groups of the four mixed keys `F2FP_R_R` / `FLO_R_UR` / `WARPSYNC` / `WARPSYNC_R` (a group-level
  alias is a schema item) and `WARPSYNC.COLLECTIVE_R_II`'s 50-bit immediate (NEEDS_OWNER 55c). The decisions of NEEDS 55 (R,
  2026-11-08 03:05Z) measured with `tools/probes/re_sm120_rows.py`: 71 rows measured with their field lists corrected from the
  sweep (`MANUAL_ROW_FIELDS`: the destination-predicate windows narrowed to 3 bits, the STS / STL `sub_ur` 9 → 8 bits, IADD3's
  second carry-out predicate [86:84], BSSY's `imm_shr2` target at [63:34], the `.H1` merge selector `opmod:H1` on the F2FP /
  F2IP / UF2FP merge forms, …), 15 HADD2 / HFMA2 immediate-pair rows (bit 85 `BF16_V2` re-types both packed-half immediates —
  a modifier bit, `PAIRED_TYPE_BITS`), the four PT-elided `IMAD.HI` / `R2UR.FILL` plain groups, 17 mis-named keys renamed to
  the vendor's spelling (`RENAMED_FROM`), 12 keys retired as `_meta.key_aliases` (the five `CALL.REL.NOINC_*` spellings →
  `CALL_II`, the five F2FP `*PACK_AB_P_R_R_R` phantom-predicate keys, `IADD.X_R_P_R_R_R`, the dotted
  `ULOP3.LUT_UP_UR_UR_II_UR_II_UP`), 4 dead rows and 12 junk keys deleted (`DELETE`: every canonical word nvdisasm rejects, or
  another form's words), 6 design rows marked `_src: "modelled"` (`MODELLED`: the IADD3.X encode / decode pair of bug089 /
  bug012, `HFMA2_R_R_R_II_FI`'s plain group, `UBLKPF.L2_AUR_UR`, the `encode_only` retention rows of bug193 / bug092). Whole
  production census (249 929 words): 249 929 decoded, 249 929 re-encoded bit-exact, 0 text changes; the only key / group
  moves are the two deliberate renames (`F2FP_R_R_R_R`'s sorted group name, 2 759 words; `UIADD3_UR_UP_UP_UR_II_UR` `64`,
  160 words).
- **Printer:** branch targets print as full signed values — `decode_branch_target` returns the 64-bit target and
  `fmt_branch_target` spells a backward target of an isolated word `-0x…` as nvdisasm does (the old print wrapped BSSY /
  CALL targets to 32 bits: `0xe9696978` for `-0x16969688`); BSSY reads its target from the measured `imm_shr2` field at
  [63:34]. `UF2FP` prints `SATFINITE` / `RELU` before the types like F2FP; `UBLKRED` prints the two address spaces, then the
  operation, then the element type (`UBLKRED.G.S.ADD.S32`). HSET2 joins the packed-half compares' `INVALID1` half-selector
  law (`r_hsel_invalid1_slot`). No production word changes text (whole-census parity).
- **Encoder:** BUG-048 kept on the measured rows — on the IADD3 / IADD `.X` carry forms a `-Rn` lands on the register's
  `inv` bit (nvdisasm 13.1 prints `~Rn` for every one of them; the harvest had `neg` and `inv` stacked on bit 63).
- **Tests:** the six `tests/sm120_rows_*.rs` regenerated from the T-19 fixtures; `tests/sm120_rows_common.inc` knows the
  `deleted` (a key gone whole) and `modelled` (`_src: "modelled"`, the pinning test named in the note) statuses; 30 bug-wave
  tests re-pinned to the measured doctrine with the measurement cited in each (bug399 / 412413 / 413ii / 425 / 425b / 433 /
  438 / 443: the bit-72 and bit-91 carriers of the STS grids fail closed on the measured rows; bug419: HADD2 / HFMA2 cells with
  text-inert modifier bits; bug165 / 172: the measured LDC donors' masks are their fields; bug048: `~R92` on IADD3.X's bit 75;
  bug289: the `HFMA2_R_R_R_UR` reuse drill with a live control word, bit 124 is nvdisasm-rejected; bug308: the F2IP text's
  fourth operand is a register; sm120_era_keys: the `MOV_P0_R_II` UMOV words carry the inert bits [75:72]; the census /
  claim_forbid / alias counts). `tests/sm120_rows_common.inc` is shared by all seven family tests.
- **Probe tool `tools/probes/re_sm120_rows.py`:** `MANUAL_ROW_FIELDS` (per-row corrected field lists), `MANUAL_SPELLING_OK`,
  `PAIRED_TYPE_BITS`, `MODELLED`, `DELETE`, `RENAMED_FROM`; an applied row's cubit-law field (IMAD's `neg@72`) re-probes as
  `cubit_law`, not as a text-inert defect; a flip whose text is an existing row's spelling is a modifier bit (F2FP's bit 78
  `PACK_AB` ↔ `MERGE_C`).

## Unreleased — 2026-11-08 (session T-18 batch 2: the exceptions phase — 32 whole-key twins retired as aliases)

- **Tables vendored from blackwell-isa `7f12b68`** (sm120 1 015 forms / 38 866 variants, from 1 047 / 38 898 at `fd736a7`).
  KNOWN_ISSUES T1: **38 866 rows, 38 755 with `_src` — 111 harvest rows left** (143 at `fd736a7`). The key-naming decisions
  of G's NEEDS 10–12, decided by the table's existing convention "aliases for twins": 32 harvest keys whose name does not
  spell the vendor text of their own canonical word, each a whole-key twin — the single group's canonical word decodes
  through an existing family key with the vendor's exact text and re-encodes bit for bit, 0 census witnesses — retired as
  `_meta.key_aliases` forwarding to the real key (ATOMG.E.{MAX.S32,MIN}.STRONG.GPU_P_R_dARI_UR → ATOMG_P_R_dARI_R; the
  BSSY / BMOV / BREAK / CCTL.IVALL / PREEXIT / CS2R / S2UR control & sysreg mis-keys; the five IADD3 immediate mis-keys;
  the five LOP3.LUT_*_II_II → LOP3_*_II_P; VIMNMX.S32 / VIMNMX.U32_R_R_II_II; the UIADD3 / ULOP3.LUT / UPRMT / USEL /
  UVIMNMX uniform mis-keys). Kept as named exceptions (owner decision, the project models them deliberately with
  dedicated tests): IADD.X_R_P_R_R_R (bug089/012), IADD3.X_R_P_P_R_II_R_P_P (bug089), UBLKPF.L2_AUR_UR (sm120_ublkpf_l2);
  and the four mixed keys F2FP_R_R / FLO_R_UR / WARPSYNC / WARPSYNC_R (a live or non-aliasable group among theirs).
  The five family tests regenerated (the 32 move from EXCEPTIONS to ALIAS_KEYS); era-keys alias count 14 874 → 14 906;
  the claim_forbid census pins of bug459a / 461 / 462 / 463 / 476 re-pinned 11 001 → 10 999. Whole-census parity batch 1
  → batch 2 (249 929 words): 0 text / re-encode / key moves. Suite 496 binaries 2 799 / 0 / 9.

## Unreleased — 2026-11-08 (session T-18: the 192 wave-pinned rows take their measured status; the 2026-08/09 bug-wave suites re-pinned to the measured doctrine)

- **Tables vendored from blackwell-isa `fd736a7`** (sm120 1 047 forms / 38 898 variants, from 1 083 / 38 966 at `37d030f`; sm103a /
  sm100a / sm121a unchanged at `b214b0e`). KNOWN_ISSUES T1: **38 898 rows, 38 755 with `_src` — 143 harvest rows left** (304 at `37d030f`).
  Session G run 5 had verified 192 of the 304 remaining rows field by field but left them harvest because 46 test binaries (67 tests) of the
  2026-08/09 bug waves pinned their harvest structure or the tolerant decode of a text-inert bit (`EXCEPTION_PREFIXES` in
  `tools/probes/re_sm120_rows.py`; G's NEEDS 10–12). T-18 lifts the pin and re-pins those suites to the measured doctrine (a measured row's
  mask is its fields, fail closed on the text-inert bits — T-10's convention, every batch since). Of the 192: **93 measured** (`rows-half`
  43 → 51, `rows-intalu` 164 → 167, `rows-memory` 199 → 270, `rows-atomic` 57 → 68), **65 aliased** (the HFMA2 integer-immediate spellings
  `*_R_R_II_II_R*` → `*_R_R_FI_FI_R*`, the HADD2.F32 dotted twins, `F2F.F64.F32_R_R_R` → `F2F.F64.F32_R_R`, the LDC[.64]_R_cAI_II junk,
  `ATOMS_R_ARI` → `ATOMS_R_ARURI`), **3 deleted** (unreachable; `F2IP.U8.F32.NTZ_P_R_R_R_R` is an HMMA.1688.F16 word under a conversion
  key — no alias across mnemonics), **31 stay harvest** (their probe finds a real problem that folds into the named classes: the HADD2 /
  HFMA2 bit-85 immediate-pair rows, the STS / STL over-wide `sub_ur`, F2FP's `.H1`). Whole-census parity (249 929 production words, old
  engine + `655a2f1` vs new): **0 text / re-encode / key-group changes** — the measurement only narrows masks on words with no census
  witness. The 143 left = those 31 + the 112 named exceptions.
- **Re-pins of the 2026-08/09 bug-wave suites to the measured doctrine** (the measurement cited in each): the half / I2IP / MOVM cluster
  (`bug265 / 271 / 272 / 274 / 275 / 276 / 279 / 282 / 283 / 284 / 285 / 286 / 288 / 296 / 330 / 419 / 226e / 340` — the widened windows and
  the MOVM sub-op band and the HFMA2.F32 FTZ/SAT absorb window are text-inert and fail closed; the integer-immediate spellings and the
  dotted twins are aliases; two unreachable rows are dead), LDC (`bug145 / 163 / 167 / 172` — the measured rows carry the guard field, mask =
  fields), LDGSTS / LDS / STS / LDL / STL (`bug148 / 164 / 188 / 204 / 311 / 359 / 360 / 413ii / 415 / 420 / 425 / 425b / 427 / 433 / 438` —
  the synthetic bit-32 / bit-72 / scale / era-band words fail closed instead of folding or tolerating; the and_base lattice deltas are
  compared outside the measured fields; the STS_AURI b95 "era-band relax" is gone on the measured rows), and `sm120_audit_20261103` (one
  deleted-row word now decodes to a hole). `re_sm120_rows.py`: `EXCEPTION_PREFIXES` emptied, the IMAD HI-group exclusion for the neg@72
  law baked in, `apply` idempotent on tagged rows. The four `tests/sm120_rows_{half,intalu,memory,atomic}.rs` regenerated; era-keys alias
  count 14 839 → 14 874. Suite 496 binaries 2 799 / 0 / 9.

## Unreleased — 2026-11-07 (session T-17, gate 1: the T1 production line's run 5 — the long tail verified row by row by session G, batch 16)

- **Tables vendored from blackwell-isa `37d030f`** (sm120 1 083 forms / 38 966 variants, from 1 231 / 39 125; sm103a / sm100a /
  sm121a unchanged at `b214b0e`). KNOWN_ISSUES T1: **38 966 rows, 38 662 with `_src` — 304 harvest rows left** (1 034 at `3dde6e1`;
  18 841 of 26 598 on 2026-11-06): 192 of them verify field by field (their records are in the fixtures) but stay harvest until the
  2026-08/09 bug-wave suites that pin the tolerant decode of their text-inert bits (46 binaries, 67 tests) are re-pinned to the measured
  doctrine — the next T batch; the other 112 are the long tail's named remainder (the `EXCEPTIONS` of `tests/sm120_rows_<family>.rs`,
  G's NEEDS 10–12). Session G's run-5 batch 16, re-measured by T-17 (`T/t17/review/b16`, `b16b`): all 101 393 distinct words of the six
  fixtures (the canonical word and the single-bit flips of every row with their recorded texts or rejections, the 512 census witnesses)
  re-rendered with nvdisasm 13.1 on SM120; the whole production census (249 929 distinct words) decodes to the same display text,
  lossless text and re-encode verdict before and after — the one key move is the 272 census words of the retired integer-spelling twin
  `S2R_R_II`, now on their alias target `S2R_R_L` with identical text; the six tests are red on the previous table and green on this one.
  - **The long tail verified row by row — half-precision, integer ALU, uniform datapath, control, memory, atomics** (G's `2f56ae5`,
    taken as `37d030f` by G's own `tools/probes/re_sm120_rows.py apply --family {half,intalu,uniform,control,memory,atomic}` run on
    T's table — the six runs reproduce G's commit byte for byte on G's base, and T's result is exactly T's base + G's delta;
    `tests/fixtures/sm120_rows_{half,intalu,uniform,control,memory,atomic}_nvdisasm.jsonl`, `tests/sm120_rows_<family>.rs` on the
    shared body `tests/sm120_rows_common.inc`): the method of batch 15 over the 1 034 remaining harvest rows of 85 mnemonics —
    **571 rows measured** (`rows-half-2026-11-07` 43, `rows-intalu-…` 164, `rows-uniform-…` 95, `rows-control-…` 13, `rows-memory-…`
    199, `rows-atomic-…` 57; 237 fields added or retyped from the sweep: undeclared guard / `-X` / `~X` / `|X|` / `!P` / `.reuse` bits,
    f16 / bf16 immediates the harvest spelled as integers, 4-bit predicate windows split into predicate + negation; `variable_mask` =
    exactly the field bits, fail closed on the text-inert ones), **148 shadowed twin keys retired as `_meta.key_aliases`** (dotted
    twins, integer spellings of float-immediate forms, `?` / phantom-token junk, byte-identical rows — every one decoded through its
    target with the vendor text; 0 census witnesses but the 272 `S2R_R_II` words above, which the target prints identically), **11
    unreachable rows deleted** (dead rows of staying keys — the six `F2FP_R_R_R_R` junk groups, three `IADD3_R_P_P_R_*_R_P_P`
    spellings, `IMAD_R_P_R_II_R_P` `B90,U32,WIDE,X`, `WARPSYNC_R_II` — cubit decodes their words elsewhere; 0 census witnesses).
    **The 304 rows left:** 192 verified field by field but left harvest because the 2026-08/09 bug-wave suites pin the tolerant decode
    of their text-inert bits (field counts, `variable_mask` equal to a donor's, inert-bit "polygons") — G hands their re-pin to T; the
    other 112 are named exceptions (G's NEEDS 10–12): 82 keys whose name does not spell the vendor text of their own word (renames or
    deletions — a key-naming decision), 17 over-wide harvest fields, 15 HADD2 / HFMA2 immediate-pair rows whose bit 85 re-types both
    immediates, 12 undeclared operand bits, 8 keys whose every canonical word nvdisasm rejects, the PT-elided `IMAD.HI` / `R2UR.FILL`
    spellings, `WARPSYNC.COLLECTIVE`'s 50-bit immediate. Engine: a row tagged `rows-<family>-…` (`ModGroupEntry::row_probe`) stays on
    the strict / relaxed decode paths — off the broad match of memory keys and off the priority-3 sign-tolerant fallback (it has a
    field on every live slot; the batch-14 REDG guard by tag, next to the by-name one, which stays for the `redg-aruri-family` rows);
    LDGMC / STSM on the fallback's fail-closed list. Printer: `FHADD[.BF16][.RM|.RP|.RZ][.SAT]`, `I2FP.<dst>.<src>[.RZ]`,
    `LDGMC.E.<op>.<type>[.RN].<strength>.<scope>`. Re-pinned on sm120: era-keys 14 691 → 14 839, the 55 revision / count pins, the
    `bug400` LDG inert-bit words to the `_P` sibling (the measured plain row fails closed on bits 70 / 71), the claim_forbid census of
    bug459a / bug461 / bug462 / bug476 11 013 → 11 001 (12 claim_forbid-bearing junk rows gone with the aliases and deletions);
    `LEFT_TO_OTHER_BATCHES` of the memory / atomic tests 0 on this base (batches 12–14 are here). Of the three F2F harvest rows
    `F2F.F64.F32_R_R_R` is an alias now and the two typed keys `F2F.BF16.F32_R_R` / `F2F.F16.F32_R_R` verify field by field (pinned by
    `bug226e`, left for the re-pin batch) — the typed-key convention (D2) is the one the table already carries for F2F; the full
    type-pair × rounding × FTZ lattice stays a coverage item, not a T1 one.
- **T-17's re-pins for batch 16 on the sm120 leg, and one correction of the batch** (the gate's five red binaries): `bug463`'s
  claim_forbid census 11 013 → 11 001; `bug442`'s `???0` glyph cell and 97 of `bug443`'s 210 heal cells are holes on sm120 (the
  measured ordinary-store rows fail closed on their text-inert bits and on the `.64` uniform-indexed form `[R4.64+UR4]`, which has no
  row of its own — a `STG_ARURI64_R` probe is the fix; the other three legs keep the heal); the `sm120_ldsm8_mt1616` snapshot carries
  the three measured LDSM rows' form; and **the row probe's manual IMAD `-Ra` law at bit 72 (BUG-296) is withdrawn from the 12 IMAD HI
  rows** (blackwell-isa `37d030f`): the HI packet's bit 72 is not a negation — cubit's `native_hi` law and `tests/sm120_oracle_semantics.rs`
  (NVIDIA-confirmed inert) — so `IMAD.HI.U32.X R31, -R45, …` is refused again; the rows stay measured.
- **Docs hygiene after the week (T-17):** README's `sm120.json` row carries the live T1 count and the audit's end state (0 rows;
  the former `IMMA.SF` hypothesis is the measured `QMMA.SF` MXINT8 variant, T5) instead of the 2026-11-06 figures; KNOWN_ISSUES T1
  carries batch 16 and the 304-row inventory.

## Unreleased — 2026-11-07 (session T-16, gate 2: the T1 production line's run 5 — the tensor-core long tail verified row by row by session G)

- **Tables vendored from blackwell-isa `3dde6e1`** (sm120 1 231 forms / 39 125 variants, from 1 309 / 39 203; sm103a / sm100a /
  sm121a unchanged). KNOWN_ISSUES T1: **39 125 rows, 38 091 with `_src` — 1 034 harvest rows left** (1 376 at `3a94df3`).
  Session G's run-5 batch 15, re-measured by T-16 (`T/t16/review/b15`): all 28 288 distinct words of the fixture (the canonical word
  and the 109 single-bit flips of every row, their recorded texts or rejections, the 21 census witnesses) re-rendered identical with
  nvdisasm 13.1 on SM120 (on `-b SM103` / `SM100` the tensor words differ, as the five mnemonics do there); the whole production
  census (249 929 distinct words, among them 6 249 on the seven census-bearing tensor keys whose rows were rewritten) decodes to the
  same key, display text, lossless text and re-encode verdict before and after, 0 text differences vs nvdisasm on those 6 249; the
  batch's test fails 3 / 4 on the previous table and passes 4 / 4 on its own.
  - **The tensor-core long tail — QMMA / HMMA / OMMA / DMMA / IMMA — verified row by row** (G's `b1b332b`, taken as `1886972` by G's own
    `tools/probes/re_sm120_rows.py apply --family tensor` run on T's table — the tool reproduces G's commit byte for byte on G's base,
    and T's result is exactly T's base + G's delta; `tests/fixtures/sm120_rows_tensor_nvdisasm.jsonl`, `tests/sm120_rows_tensor.rs`,
    the shared body `tests/sm120_rows_common.inc`, `examples/text_keys.rs`): **a new method for the long tail** — per harvest row the
    canonical word and every single-bit flip of bits 0..104 / 122..125 are rendered by nvdisasm and diffed token by token against the
    canonical text; the row is measured (`rows-tensor-2026-11-07`, 264 rows) when every declared field bit moves exactly its own operand
    token, no undeclared bit moves an operand of the same form, cubit decodes the canonical word to the row with the vendor text and
    re-encodes it, and every census witness does too; `variable_mask` becomes exactly the field bits (fail closed on the text-inert
    bits); 149 undeclared fields the vendor names were added (`.reuse` on the B operand at bit 123 on 137 rows, the guard on 4 HMMA
    rows, `-Ra` 72 / `-Rb` 63 on 4 HMMA rows each); **78 shadowed twin keys are `_meta.key_aliases`** (73 byte-identical `_P_` twins of
    the plain `QMMA.SP` / `HMMA.SP` / `HMMA` / `DMMA` keys, the `_UP_II_?` / `_R_R_R_R_?` junk spellings, the dotted
    `HMMA.1684.F32.TF32_R_R_R_R` twin of `HMMA_R_R_R_R`'s group; 0 deletions, 0 census witnesses). Laws recorded: QMMA shape 75 /
    accumulator 77 / A type [79:78] + 83 / B type 79 + 85, `.SP` 80, the `UP` gate [89:87] printed inverted (`UP0` = 7) with `!` at 90,
    `.reuse` only on the B operand (122 / 124 are nvdisasm's "undefined opex value"); HMMA shape 75 (+ 78 = `INVALID3`), accumulator 76,
    BF16 82 / TF32 83, `.SP` 73; DMMA rounding [79:78], `|Ra|` 73 / `|Rb|` 62 / `|Rc|` 74 / `-Rc` 75; IMMA's `ROW` / `COL` glyph planes
    at 73 / 74. cubit: HMMA / DMMA / OMMA join IMMA / IDP off the priority-3 sign-tolerant decode fallback (HMMA's shape bit sits in the
    sign window — the `HMMA.INVALID3.F16.BF16` word decoded as the 1684 row); 30 rows have field flips the encoder refuses on the
    BUG-037 alignment law (text checked, refusal accepted on exactly those words). The 25 `INVALIDn`-keyed rows are verified as faithful
    glyph keys (keep or fail closed = the owner's, G's NEEDS 9 / T's NEEDS 41). Re-pinned on sm120: bug276 / bug280 / bug283 (the measured
    `QMMA.16816.F16.E4M3.E4M3` row fails closed on its text-inert bit 74; the BUG-280 reclaim stands on sm121a), era-keys 14 613 → 14 691.
  - **15 stale provenance legends re-counted** (blackwell-isa `3dde6e1`, found by T-16's merge check): the `_meta.provenance.sources`
    row counts of fifteen pre-2026-11 tags lagged the table since their rows were rewritten or retired (`dsv41-sm120-2026-10-22` 529 →
    516, `bug226d` 36 → 28, `bug226e` 17 → 4, `bug339` 9 → 0, …); the entries with 0 live rows stay as history. No row changes.
  - **The same hygiene on the other three tables** (blackwell-isa `b214b0e`, vendored as `124299b`): `sm103a.json` two LEA legends and
    `rows_total` 22 439 → 22 445 (the six MUFU packed-half rows of `8aa5f34` never updated it), `sm100a.json` the two LEA legends,
    `sm121a.json` `bug226d` 1 → 0; the revision pins `3dde6e1 → b214b0e`, no count changes.

## Unreleased — 2026-11-07 (session T-16: the T1 production line's run 4 — the 256-bit global load's U32 uniform-indexed form, the 256-bit global store and the global reduction's uniform-indexed forms measured whole by session G)

- **Tables vendored from blackwell-isa `3a94df3`** (sm120 1 309 forms / 39 203 variants, from 11 725 / 34 079; sm103a / sm100a /
  sm121a unchanged). KNOWN_ISSUES T1: **39 203 rows, 37 827 with `_src` — 1 376 harvest rows left** (11 789 at `5cb10e5`).
  Session G's run-4 batches 12–14, re-measured word by word by T-16 (`T/t16/review/b12` … `b14`: 4 969 + 2 233 + 9 392 fixture
  words identical on SM120, the same text on `-b SM103` / `SM100` except the five L2 = 3 lattice words of batch 12) with the census
  text-parity check widened to **the whole production census** — all 249 929 distinct words of the production cubins and our
  kernels decoded with each batch's engine and table before and after it: the same key, display text, lossless text and
  re-encode verdict for every word (0 changes per batch; the memory family — `LDG_R_dARI`, `STG_dARI_R`, `LD_R_dARI`, `REDG_dARI_R`,
  `LDS_R_ARURI`, `LDSM_R_ARURI`, `LDGSTS_ARI_dARI[_P]`, `STS_ARURI_R`, `ATOMS_*`, `ATOMG_P_R_dARI_R`, `SYNCS_*_ARURI_R`, … — 19 387 words on 18
  keys, 0 text differences vs nvdisasm 13.1); the census carries no word of the 10 428 retired keys or the 12 added ones. Each
  batch's test fails 5 / 5 on the previous table and passes 5 / 5 on its own (T's runs).
  - **LDG.256 ARURI measured whole** (G's `020ab68`, taken as `10b1a6a`; `tools/probes/re_sm120_ldg256.py --form ARURI`, 4 952
    form + 17 lattice words; `tests/fixtures/sm120_ldg256_aruri_nvdisasm.jsonl`, `tests/sm120_ldg256_aruri.rs`): the 256-bit global
    load (opcode 0x97e, frame bit 91) in its 32-bit uniform-indexed form `[Ra.U32+URb(+off)]` (bits 75 / 76 clear) — the four new
    plain keys `LDG_R_R_ARURI[_II][_P]` with 1 152 measured groups each (6 cache × 3 L2 × 4 LTC × the 16-value strength / scope /
    PRIVATE enum), provenance `ldg256-family-2026-11-07` (the legend 9 216 → 13 824: **the whole 0x97e opcode is measured on its
    twelve plain keys**); **the 3 120 dotted one-group harvest keys of the form are `_meta.key_aliases`** of the plain key of their
    signature (11 of their rows carried `wave11-integration-2026-11-05` — reproduced, that legend 36 → 25; 5 carried a `claim_forbid`,
    10 833 → 10 828: RZ is a legal elided base). Law = batches 10–11's with bits 75 / 76 clear; RZ elides to `[URb(+off)]` — the
    `.64` twin's text, so the lossless print spells `[RZ.U32+URb(+off)]` (re-encodes the U32 word) and the bare spelling mints the
    `.64` word (BUG-464 / 474). Printer only: the plain keys on the BUG-474 `plain_u32` arm. Re-pinned on sm120: bug474 (8 heal words
    with bit 92 fail closed; **5 `b86-zone` anchor drills — `LDG.E.EU.EFL2.256`, `LDG.E.NA.EFL2.256` bare / `0x99` / `LTC128B`,
    `LDG.E.NA.ELL2.256` on `[R28.U32+UR38]` — are legal words the vendor names on the three targets, HOLE lifted**), bug468 graft
    census 16 → 0, claim_forbid census in bug459a / 461 / 462 / 463 / 476, era-keys 4 185 → 7 305.
  - **STG.256 measured whole** (G's `722e69e`, taken as `3216477`; `tools/probes/re_sm120_stg256.py`, 2 140 form + 93 lattice
    words — **the same text on the three targets for every word**; `tests/fixtures/sm120_stg256_nvdisasm.jsonl`,
    `tests/sm120_stg256.rs`): the 256-bit global store (opcode 0x97f, frame bit 91) in its three address forms — the six new plain
    keys `STG_{dARI,ARURI,ARURI64}_R_R[_II]` with 288 measured groups each (6 cache × 3 L2 × the store's 16-value enum), provenance
    `stg256-family-2026-11-07` (1 728 rows); **the 1 164 dotted one-group harvest keys of the opcode are `_meta.key_aliases`** (4
    wave11 rows reproduced, that legend 25 → 21). Law: Rs1 [23:16], Ra [31:24] (RZ illegal on the descriptor form → `claim_forbid`,
    elided on the uniform-indexed forms), Rs0 [39:32], **a signed 19-bit 32-byte-unit offset [58:40]** (the load's is 17 bits),
    **the trailing byte split [63:59] + [90:88]** (elided at 0xff; `imm@59:5` + `imm_shr5@88:3` on the `_II` keys), URb [71:64],
    75 / 76 the address form, **the store's own enum [80:77] — STRONG.SM.PRIVATE at 4, SYS.ORDERED / STRONG.SYS.ORDERED /
    MMIO.SYS.ORDERED at 13–15** (the load has CONSTANT / CONSTANT.VC / .VC.PRIVATE / .GPU there), L2 [82:81], cache [86:84]; no LTC
    width and no trailing predicate — [74:72], 83, 87, [95:92] text-inert, fail closed. Printer only: the plain store keys on the
    ARURI64 / U32 arms, **`ORDERED` in the LDG / STG modifier rank after the scope** (the generic rank printed
    `STG.E.NA.EFL2.ORDERED.256.MMIO.SYS`). Re-pinned on sm120 (the STG half of the 2026-09 EFL2.256 waves): the inert-bit cells 72 /
    73 / 74 / 87 / 94 fail closed (bug446 / 447 / 453 / 463 / 464 / 466 / 474 / 475 / 476), bug448 (the bare `[UR38]` store spelling
    mints `.64`), bug452 inventory 1 → 0, bug465 (the STG half of the graft on the plain keys; `_src465` 382 → 0), **bug466
    `STG.E.NA.ELL2.256.STRONG.GPU desc[UR4][R5.64], R8, R12` is legal — the store's refusal lifted like the load's**, **bug474's
    three store `b86-zone` drills legal, HOLE lifted**, bug475 (`STG_dARI_R_R` is the measured plain key), claim_forbid 10 828 →
    11 013 (+576 measured descriptor rows with the RZ exclusion, −391 retired), era-keys 7 305 → 8 469.
  - **REDG uniform-indexed forms measured whole** (G's `13ff289`, taken as `3a94df3`; `tools/probes/re_sm120_redg.py`, 9 334 form +
    58 lattice words — the same text on the three targets for every word; `tests/fixtures/sm120_redg_aruri_nvdisasm.jsonl`,
    `tests/sm120_redg_aruri.rs`): the global reduction (opcode 0x98e, bit 91 = the uniform-indexed form, bit 90 = the base width) —
    the two new plain keys `REDG_ARURI_R` (6 144 groups = 2 `.E` × 8 ops × 4 types × 6 cache × 16 scope; **the no-`.E` plane of the
    U32 form is legal, 3 072 groups the harvest never saw**) and `REDG_ARURI64_R` (3 072 groups — **the `.64` base needs `.E`; without
    it the vendor prints the `REDG.???0.<op>` glyph plane**), provenance `redg-aruri-family-2026-11-07` (9 216 rows); **the 6 144
    dotted one-group harvest keys are `_meta.key_aliases`** (0 census witnesses; the census REDG words are the descriptor form's,
    `REDG_dARI_R`, untouched). Law: [23:16] text-inert (the atomic's destination slot), Ra [31:24] (RZ prints `[RZ.U32+URb]` on U32
    and the `???255` glyph on `.64` — printed, never minted, BUG-461), Rb [39:32], a signed 24-bit byte offset [63:40], URb [71:64],
    `.E` 72, type [75:73], the load's enum [80:77], cache [86:84], op [89:87]; 76, 82, 83, [95:92] inert, fail closed. cubit: the
    printer arms for the two keys and **two key-scoped engine guards** — the decoder's broad match (which frees the standard register
    slots for memory keys with narrow harvest masks) is off for exactly `REDG_ARURI_R` / `REDG_ARURI64_R` (their only slot without a
    field is the inert [23:16]; measured rows fail closed on it), and the encoder refuses a `.64` uniform-indexed text whose
    mnemonic has a measured plain `_ARURI64` key (LDG.256, STG.256, REDG — the only ones) but no row for the text's modifier group,
    instead of minting the U32 twin (`REDG.ADD.EL.STRONG.GPU [R2.64+UR4], R6` minted the U32 word before); the ordinary `LDG.E.64 …
    [R.64+UR]` chain and the ATOMG `.EL` pair are untouched. Verified by T-16: the 99 production sources byte-identical in `.text`,
    the frozen census 157 / 157, the strict census 1 811 600 / 1 811 600, every census word's key / text / re-encode unchanged.
    Re-pinned on sm120: bug452 / bug461 (the 3 072 dotted `.64` keys → the one plain key), era-keys 8 469 → 14 613.
  - Base shifts handled by T-16 as the exact three-way merge: G's three commits cherry-picked (`-x`) onto the NEEDS 48 tip, every
    revision pin re-pointed to T's blackwell-isa commit and T-14's sm103a pins kept (`T/t16/reapply.py`; T's tables == G's bytes
    at every step, the engine == G's `ab2900e`).
- **BUG-487 — `_meta.key_aliases` deep-copied their target's whole group map; the alias now shares it** (`cubit::table::ModGroups`,
  an `Arc` behind `InsKeyEntry::mod_groups`; `tests/bug487_alias_shared_groups.rs`). Found by T-16's gate on the batch-14 table: with
  14 613 aliases whose targets carry up to 6 144 groups the loader materialised **36 804 246 cloned rows for 39 203 real ones** —
  `cubit decode` of one word took **21 GB and 8.5 s** (3.9 GB / 1.9 s at `5cb10e5`; the growth since the first aliases of 2026-11-04),
  every test binary 40–55 GB, and `tools/test_suite.py -j 16` drove the build host out of memory (the production worker was
  OOM-killed at 18:59Z — T-16's incident, logged). Fixed: the same `cubit decode` is **0.56 GB / 0.7 s** on the batch-14 table
  (0.54 GB on `5cb10e5`'s), the heaviest test binary 2.0 GB; the alias contract is unchanged (present in `entries`, `encode_only`,
  the target's rows by name and value; copy-on-write through `ModGroups::make_mut` for the tests that poison rows) and
  `num_groups()` counts each shared map once (it summed the alias copies before). The push gate measures `cubit decode`'s peak RSS
  and caps every test process (`ulimit -v`) before any parallel run.

## Unreleased — 2026-11-07 (session T-15: the T1 production line's run 3 / 4 — the 256-bit global load's 64-bit uniform-indexed address form measured whole by session G)

- **Tables vendored from blackwell-isa `5cb10e5`** (sm120 11 725 forms / 34 079 variants, from 14 805 / 32 555; sm103a / sm100a /
  sm121a unchanged). KNOWN_ISSUES T1: **34 079 rows, 22 290 with `_src` — 11 789 harvest rows left** (14 865 at `8aa5f34`).
  Session G's run-3 batch 11 (measured by G run 3, committed and announced by G run 4), re-measured word by word by T-15
  (`T/t15/review/b11`) with the full census text-parity check: the whole production LDG / STG / LD / `ARURI` witness set — 13
  keys, **18 346 / 18 346 words** (`LDS_R_ARURI` 5 857, `LDG_R_dARI` 4 372, `STG_dARI_R` 3 381, `LDSM_R_ARURI` 1 648, …) — prints
  nvdisasm 13.1's text with the new table and G's printer, 0 undecoded, 0 re-encode failures; the census carries no word of the
  touched keys themselves (0 witnesses on all 3 088).
  - **LDG.256 ARURI64 measured whole** (G's `af3329f`, taken as `5cb10e5`; `tools/probes/re_sm120_ldg256.py --form ARURI64`, 4 952
    form + 17 lattice words — the same text on `-b SM103` / `SM100` for every form word, the L2 = 3 lattice plane `INVALID3` there
    as in batch 10; `tests/fixtures/sm120_ldg256_aruri64_nvdisasm.jsonl`, `tests/sm120_ldg256_aruri64.rs`): the 256-bit global
    load (opcode 0x97e, frame bit 91) in its 64-bit uniform-indexed address form `[Ra.64+URb(+off)]` (bit 75 = `.64`, bit 76
    clear) — the four new plain keys `LDG_R_R_ARURI64[_II][_P]` carry 1 152 measured groups each (6 cache × 3 L2 × 4 LTC × the
    16-value strength / scope / PRIVATE enum), provenance `ldg256-family-2026-11-07` (the legend 4 608 → 9 216); **the 3 084
    dotted one-group harvest keys of the form are `_meta.key_aliases` of the plain key of their operand signature** (every one
    names a group of its target; 8 of their rows carried coldface's `wave11-integration-2026-11-05` tag — reproduced by the
    measured rows, that legend 44 → 36; 0 census witnesses). Law = batch 10's with bit 76 clear: guard [15:12], Rd1 [23:16], Ra
    [31:24] — **RZ legal and elided (`[URb(+off)]`, the U32 twin's text)**, URb [39:32] (255 = `URZ`, printed), the signed 17-bit
    offset in 32-byte units [56:40], the trailing byte [63:57] + 72 elided at 0xff (the `_II` keys), Rd0 [71:64], LTC [74:73],
    the strength / scope / PRIVATE enum [80:77], L2 [82:81], cache [86:84], the trailing predicate [90:87] (`pred_inv4`, the `_P`
    keys); bit 83 and [95:92] text-inert, fail-closed; no `claim_forbid` (every base is legal). Printer only (2 hunks): the plain
    keys print the `[Ra.64+URb(+off)]` arm; **BUG-464's rule widened to the whole 256-bit family — the bare `[URm(+off)]`
    spelling of the NA family mints the `.64` word** now that every group has a measured `.64` twin (the lossless print keeps
    `[RZ.U32+URm(+off)]` for the U32 word, so it re-encodes bit-exact; the census round trip is unchanged). Re-pinned on sm120:
    bug448 (the new mint), bug461 / 463 heal words with bits 83 / 92–95 fail closed, **bug464 `.C3.ldg_b86` (`LDG.E.NA.EFL2.256
    …, 0x99`) is a legal word the vendor names — HOLE lifted**, bug465 (the LDG half of the graft lives on the plain keys' groups;
    the STG half stays until STG.256), bug468 graft census 2 320 → 16, claim_forbid rows 10 837 → 10 833, era-keys 1 101 → 4 185.

## Unreleased — 2026-11-07 (session T-14, gated and pushed by T-15: the T1 production line's run 3 — the 256-bit global load's descriptor form measured whole by session G; the sm103a MUFU packed-half lanes measured by T on the B300; NEEDS 46 measured)

- **Tables vendored from blackwell-isa `8aa5f34`** (sm120 14 805 forms / 32 555 variants, from 15 583 / 28 729; sm103a
  14 926 forms / 22 445 variants, from 14 925 / 22 439; sm100a / sm121a unchanged). KNOWN_ISSUES T1: **32 555 rows, 17 690 with
  `_src` — 14 865 harvest rows left** (15 647 at `94ff281`). Session G's run-3 batch 10, re-measured word by word by T
  (`T/t14/review/b10`) with, new for this run, the **full census text-parity check**: every one of the 249 929 distinct
  words of the production census + our kernels is decoded with the old and the new table, and every word of a touched key
  (all of them, not a sample) is compared with nvdisasm 13.1's text — the whole production LDG / STG / LD witness
  set, 8 020 / 8 020 words print the vendor's text with the new table and the new printer rank.
  - **LDG.256 dARI measured whole** (G's `348535f`; `tools/probes/re_sm120_ldg256.py --form dari`, 4 888 form + 81 lattice
    words — the same text on `-b SM103` / `SM100` for every form word, the L2 = 3 plane prints `INVALID3` there against
    SM120's `RML2.???` glyphs (lattice either way); `tests/fixtures/sm120_ldg256_dari_nvdisasm.jsonl`, `tests/sm120_ldg256_dari.rs`):
    the 256-bit global load (opcode 0x97e, frame bit 91) in its descriptor address form `desc[URb][Ra.64(+off)]` — the four
    plain keys `LDG_R_R_dARI[_II][_P]` carry 1 152 measured groups each (6 cache × 3 L2 × 4 LTC × the 16-value strength /
    scope / PRIVATE enum; 4 607 groups added), provenance `ldg256-family-2026-11-07`; **the 781 dotted one-group harvest
    keys of the form are `_meta.key_aliases` of the plain key of their operand signature** (every one names a group of its
    target; 0 census witnesses). Law: guard [15:12], Rd1 [23:16], Ra [31:24] (RZ illegal → `claim_forbid`), URb [39:32], the
    signed 17-bit offset in 32-byte units [56:40], the trailing byte [63:57] + 72 elided at 0xff (the `_II` keys), Rd0
    [71:64], LTC [74:73], bits 75 / 76 = base width + descriptor, the strength / scope / PRIVATE enum [80:77], L2 [82:81],
    cache [86:84] (EF / none / EL / LU / EU / NA), the trailing predicate [90:87] (`pred_inv4`, PT elided: the `_P` keys);
    bit 83 and [95:92] text-inert, fail-closed. Printer: the LDG / STG modifier rank gains the LTC widths (after the L2 hint,
    before the size), MMIO (the STRONG / CONSTANT slot), VC (a scope) and LU (the cache slot) — 2 590 of the 4 888 words
    printed out of order before. Re-pinned on sm120: the claim_forbid census 7 011 → 10 837, bug466's "legacy desc-form"
    refusal lifted for `LDG.E.NA.ELL2.256.STRONG.GPU desc[..]` (a legal word the vendor names), the heal words of
    bug453 / 463 / 475 with the text-inert bits 92–95 fail closed, era-keys 320 → 1 101.
- **The sm103a MUFU packed-half lanes measured** (blackwell-isa `8aa5f34`; `tools/probes/re_sm103_mufu_x2.py`, run on the
  B300 host with **nvdisasm 13.3.73** on `-b SM103` — 13.0.85 and 13.1 print the same text for every one of the 384 lattice +
  674 single-bit sweep + 281 fixture words; `tests/fixtures/sm103a_mufu_x2_nvdisasm.jsonl` (108 form + 173 lattice words),
  `tests/sm103a_mufu_x2.rs`): `MUFU.EX2.BF16x2` / `MUFU.EX2.F16x2 Rd, [-|]Ra[|] | [-|]URa[|] | imm_hi, imm_lo` — `.BF16x2` =
  bit 80 with the half code 0, `.F16x2` = the half code 3 ([73:72]); **EX2 is the only function the packed lanes admit** (the
  other 15 values print `INVALIDn`, unclaimed); the immediate form carries two halves, hi [63:48] printed first and lo
  [47:32], as bf16 / f16 literals; bit 60 (`.H1` of the scalar half lanes) is text-inert in the lanes; bit 80 with a half
  code and half 3 with bit 80 are illegal. On `-b SM120` / `SM100` bit 80 is text-inert and half 3 illegal, so the rows live
  on sm103a only: the groups `BF16x2,EX2` / `EX2,F16x2` on `MUFU_R_R` and `MUFU_R_UR` and the new key `MUFU_R_FI_FI` (the
  HMUL2 / HADD2 packed-immediate convention), provenance `mufu-x2-sm103a-2026-11-07` (6 rows). No code change: every form
  word decodes to its measured row (which wins the decoder's unexplained-variance tiebreak over the harvest `EX2` row whose
  mask lets bit 80 float), prints the vendor's text — the lossless print spells a NaN half's payload as a hex literal
  (A8) — and re-encodes bit for bit; sm120 / sm100a decode none of the lane words. The scalar sm103a MUFU harvest rows are
  the family proper (`re_sm120_conv.py --arch SM103`), a later batch. Silicon not measured (the B300 was busy); no compiler
  word of the B300 corpora (2 145 cubins, 149 934 sm_100 / sm_103 MUFU words) uses either lane. The sm103a census pins
  re-pinned (`bug381` pins the two sparse legs separately now).
- **NEEDS 46 measured, not decided** (T-14 on the B300, nvdisasm 13.3.73 + 13.0.85; `T/NEEDS_OWNER.md` 46): the 64-bit ISETP
  compare (bit 80, `.S64` / `.U64`) is SM120-only in every nvdisasm 13.x build — on `-b SM103` / `SM100` bit 80 is text-inert
  (0 of the 2 136 ISETP sweep words carry the suffix there). The four sm103a / sm100a harvest `S64` / `U64` groups
  (`ISETP_P_P_R_UR_P`: AND,GE,U64 / AND,GT,U64 / AND,NE,S64 / NE,OR,S64, identical on both tables) are text phantoms —
  their canonical words print `.U32` compares or are illegal on every target — and no ISETP word of 2 145 corpus cubins
  (1 347 282 sm_100 + 688 446 sm_103 + 43 886 sm_120 ISETP words) sets bit 80. Whether sm_103a silicon compares 64 bits
  with the bit is a 2-second probe when the B300 is idle; the groups stay until the owner / G run 3 decide.

## Unreleased — 2026-11-07 (session T-13: the T1 production line's batches 5–9 — UFSETP, the FP32 ALU, its uniform twin, the conversions and FSET / FSEL / FCHK measured whole by session G; NEEDS 44 closed on silicon — the QMMA.SF opcode-bit-2 variant is MXINT8 × MXINT8; R1 at zero lints; R2's Polish headers gone)

- **Tables vendored from blackwell-isa `94ff281`** (sm120 15 583 forms / 28 729 variants, from 15 807 / 26 581; sm103a /
  sm100a / sm121a unchanged). KNOWN_ISSUES T1: **28 729 rows, 13 082 with `_src` — 15 647 harvest rows left** (16 156 at
  `dac48ad`). Session G's batches 7, 8 and 9, re-measured word by word by T and re-applied on T's table (G's commits were
  stacked on batch 6; each probe's `apply` on T's table is byte-identical to G's table plus the NEEDS 44 rename):
  - **Uniform FP32 ALU measured whole — UFADD / UFMUL / UFFMA / UFSEL** (`tools/probes/re_sm120_ufp32_alu.py`, 1 025 form +
    30 glyph + 278 lattice + 4 neighbour words; `tests/fixtures/sm120_ufp32_alu_nvdisasm.jsonl`, `tests/sm120_ufp32_alu.rs`):
    444 rows on the 9 plain keys `UFADD_UR_UR_{UR,FI}` (0x254 / 0x454 + 91; **URb in the C slot [71:64]**), `UFMUL_UR_UR_{UR,FI}`
    (0x256 / 0x856 + 91), `UFFMA_UR_UR_UR_UR` / `_UR_FI` / `_FI_UR` (0x255 / 0x455 / 0x855 + 91), `UFSEL_UR_UR_{UR,FI}_UP`
    (0x251 / 0x851 + 91) — 441 with `ufp32-alu-family-2026-11-07`, 3 dsv41 rows reproduced field for field and kept with their
    tag; 143 harvest rows rewritten (T-10's `UFMUL_UR_UR_UR` row lacked the sign fields — its legend count follows, 25 → 24)
    and **298 missing groups added** (`UFMUL_UR_UR_UR` had 1 of 168, `UFADD_UR_UR_UR` 1 of 16, `UFFMA_UR_UR_UR_UR` 1 of 24);
    9 junk keys retired as aliases (the `_II` / `_L` / `_?` spellings → the f32 key; the hexadecimal f32 literal still
    assembles through them). **The family is SM120-only: every one of the 1 337 sweep words is illegal on `-b SM103` /
    `SM100`** (like UFSETP; the sm103a / sm100a tables carry none of the four mnemonics). Law = the FP32 ALU law in the uniform
    datapath (guard `@[!]UPn`; URa `-` 72 / `|` 73; B [39:32] `|` 62 / `-` 63 or f32 [63:32]; the C slot `|` 74 / `-` 75; the
    FADD / FMUL / FFMA modifiers as on the vector family; UFSEL `[.FTZ]` + UPc [89:87] / `!` 90 with `UPT` spelled); no
    `.reuse`; bit 81 on the register forms of UFADD / UFFMA = `UFHADD` / `UFHFMA` (neighbours, no key anywhere). Decoder: the
    four mnemonics on the priority-3 fail-closed list; printer: the FP32 order arm covers the uniform twins
    (`UFMUL.FTZ.D2.RM.SAT`; 442 words printed `.SAT` first before).
  - **Conversions measured whole — F2I / I2F / FRND / MUFU** (`tools/probes/re_sm120_conv.py`, 2 494 form + 18 glyph + 547
    lattice words; `-b SM100` identical, `-b SM103` differs on 6 MUFU words — the B300 packed-half lanes `.F16x2` / `.BF16x2`,
    text-inert / illegal on SM120 and SM100; `tests/fixtures/sm120_conv_nvdisasm.jsonl`, `tests/sm120_conv.rs`): 2 030 rows on
    the 12 plain keys `F2I_R_{R,UR,FI}` (0x305 / 0x311), `I2F_R_{R,UR,II}` (0x306 / 0x312), `FRND_R_{R,UR,FI}` (0x307 / 0x313),
    `MUFU_R_{R,UR,FI}` (0x308) — 2 020 with `conv-family-2026-11-07`, 10 of T-4's `MUFU_R_UR` rows kept with their tag (the 16
    `.F16` / `.BF16` rows gain the `.H1` selector); 130 harvest rows rewritten and **1 890 missing groups added** (the F2I
    lattice is 512 per form; four keys are new: `F2I_R_FI`, `I2F_R_II`, `FRND_R_UR`, `FRND_R_FI`); **213 junk keys retired as
    aliases — the 207 dotted F2I keys** (`F2I.FTZ.U32.TRUNC.NTZ_R_R` had 190 census words; they decode on `F2I_R_R` and print
    the vendor's text), `I2F.RP_R_R`, four dotted FRND keys, `MUFU_R_II` → `_FI`; the 2026-09 bug-wave legends (bug380 / 390 /
    403) follow their live count 0. Law: two opcodes per conversion × R / UR (+0xc00, bit 91) / imm (+0x800); F2I dst width
    [76:75] + signed 72, src [86:84], NTZ 77, rounding [79:78], FTZ 80 → `F2I[.FTZ][.dst][.src][.rnd][.NTZ]`; I2F dst [77:75],
    src width [85:84] + signed 74, `.B1..B3` [61:60] / `.H1` 60 on the 8- / 16-bit sources, the immediate signed for S-types;
    FRND type [77:75] = [86:84] → `FRND[.FTZ][.type][.rnd]`; MUFU fn [77:74], half [73:72]; **the F16 / BF16 sources of F2I /
    FRND / MUFU take `.H1` at bit 60 too, composed inside the sign pipes (`-|R2.H1|`)**; no `.reuse` (text-inert); the `???n` /
    `INVALIDn` states fail closed. **F2F excluded** (its type pair is order-significant — `G/NEEDS_OWNER.md` 3). Doctrine, as
    on every measured family: the 2026-09 F2I pins (bug339 / 341 / 361 / 362 / 363 / 379-380 / 390 / 403) expected the
    text-inert bits 73 / 74 to decode as aliases; the measured sm120 rows fail closed on them (0 census words carry the bits;
    the other three legs unchanged) — those tests are re-pinned on the sm120 leg, bug308 / bug341's signed F2I mints are legal
    now, bug226d's `-QNAN` is the lossless hex. Decoder: I2F / FRND on the priority-3 fail-closed list; printer: the FRND
    `[.FTZ][.type][.rnd]` order, the BUG-125 key-scoped `F2I_R_FI` arm folded into the BUG-361 mnemonic law, `.B<n>` / `.H1`
    rendered on UR operands, `.H1` inside the sign pipes, the I2F immediate signed / unsigned by type; parser: FRND's float
    immediate; encoder: the suffix scrape accepts `|R2.H1|`.
  - **FSET / FSEL / FCHK measured whole** (`tools/probes/re_sm120_fset_fsel_fchk.py`, 885 form + 15 glyph + 375 lattice
    words, the same text on the three targets; `tests/fixtures/sm120_fset_fsel_fchk_nvdisasm.jsonl`,
    `tests/sm120_fset_fsel_fchk.rs`): 297 rows with `fset-fsel-fchk-family-2026-11-07` on the 9 plain keys `FSET_R_R_{R,FI,UR}_P`
    (0x20a / 0x80a / 0xc0a + 91; `_FI_P` / `_UR_P` are new keys), `FSEL_R_R_{R,FI,UR}_P` (0x208 / 0x808 / 0xc08 + 91), `FCHK_P_R_{R,FI,UR}`
    (0x302 / 0x902 / 0xd02 + 91) — 102 rows rewritten in place (the 2026-10-22 FSET mode grid, the FSEL / FCHK harvest rows,
    three of the four bug249 FSEL rows with the same fields; that legend 4 → 1) and **195 groups added**; 8 junk keys retired as
    aliases (`FSET.BF.F.AND_R_R_R_P`, six FSEL tokenisations, `FCHK_P_R_II` → `_FI`); **`FSEL_R_R_II_P` kept** — the BUG-178 /
    BUG-249 canonical `+QNAN` lane, measured by that wave. Law: FSET = the FSETP law with a register destination (bool
    [75:74], cmp [79:76], FTZ 80, Pc [89:87] / `!` 90; **`.BF` on every word** → `FSET.BF.<cmp>[.FTZ].<bool>`), FSEL `[.FTZ]` + Pc
    (PT spelled), FCHK Pd [83:81] with no modifier and no `.reuse` (text-inert); `-Ra` 72 / `|Ra|` 73 / reuse 122, `|B|` 62 /
    `-B` 63 / Rb reuse 123 or f32 [63:32]. Decoder: the three mnemonics on the priority-3 fail-closed list; printer: the
    `FSET.BF.<cmp>[.FTZ].<bool>` order (115 words printed `FSET.NEU.FTZ.BF.XOR` before); parser: FCHK's immediate is a float
    (`FCHK P0, R2, 1` encoded the integer 1 before). Re-pinned by G: bug249 / bug265, the `claim_forbid` census 7 012 → 7 011 in
    bug459a / 461 / 462 / 463 / 476 (the junk `FCHK_P_R_UR` row carried a `claim_forbid` on the opcode nibble; the measured
    row pins the whole opcode).
- **Tables vendored from blackwell-isa `dac48ad`** (sm120 15 807 forms / 26 581 variants, from 15 834 / 26 341; sm103a /
  sm100a / sm121a unchanged). KNOWN_ISSUES T1: **26 581 rows, 10 425 with `_src` — 16 156 harvest rows left** (16 612 at
  `63e5040`). Session G's batch 6 and T-13's NEEDS 44 closure:
  - **FP32 ALU measured whole — FADD / FMUL / FFMA / FMNMX** (G's `dad8393`; `tools/probes/re_sm120_fp32_alu.py`, 1 636 form
    + 30 glyph + 492 lattice + 16 neighbour words, the same text on `-b SM120` / `SM103` / `SM100`;
    `tests/fixtures/sm120_fp32_alu_nvdisasm.jsonl`, `tests/sm120_fp32_alu.rs`; re-measured word by word by T): 696 rows
    with `fp32-alu-family-2026-11-07` on the 14 plain keys `FADD_R_R_{R,FI,UR}`, `FMUL_R_R_{R,FI,UR}`, `FFMA_R_R_R_R` /
    `_R_R_R_FI` / `_R_R_FI_R` / `_R_R_UR_R` / `_R_R_R_UR`, `FMNMX_R_R_{R,FI,UR}_P` — 355 harvest rows rewritten in place
    (`FADD_R_R_R` baked a sample's guard and claimed the unused reuse bit 123; the `|Rb|` 62 field was missing) and **341
    missing groups added** (`FMUL_R_R_FI` / `_UR` had 3 of 168 groups, `FADD_R_R_R` 5 of 16); 27 junk keys retired as
    `_meta.key_aliases` (the `_?` / `_L` / `_R_R_R_R` mis-tokenised harvest keys, the dotted twins with the modifier in
    the key — `FADD.RZ_R_R_R`'s row decoded the `.RM` word as `.RZ` —, the integer-spelling `*_II*` twins of the f32
    forms: the 185 census words of `FMUL_R_R_II` decode on `FMUL_R_R_FI` now and still print nvdisasm's text — checked
    by T on 733 sampled census words of the 14 keys). Law: Ra [31:24] (`-` 72, `|` 73, `.reuse` 122); B [39:32] (Rb /
    URb, `|` 62, `-` 63) or f32 [63:32]; the C slot [71:64] (FFMA Rc with `|` 74 / `-` 75; text-inert on the
    three-operand forms); FADD `[.FTZ][.RM|.RP|.RZ][.SAT]` (80 / [79:78] / 77); FMUL `[.FTZ|.FMZ][.D8…M8][.RND][.SAT]`
    (scale [86:84]: 4 = unspelled, 0 = `INVALID0`, FTZ + FMZ = `INVALID3`); FFMA the same without the scale; FMNMX
    `[.FTZ][.NAN][.XORSIGN]` + Pc [89:87] / `!` 90; `.reuse` per form (FADD Rb = 124; FFMA by slot). Measured and left
    unclaimed: bit 81 on the register / UR forms of FADD / FFMA = `FHADD` / `FHFMA`, bit 65 on FMNMX = `FMNMX.IS_A Rd, Pd,
    Ra, Rb, Pc`. Decoder: the four mnemonics off the priority-3 sign-tolerant fallback (it absorbed the text-inert C-slot
    sign bit 74); printer: `FMUL.FTZ.D2.RM.SAT` / `FFMA.RM.SAT` / `FADD.FTZ.RP.SAT` order (751 of the form words printed
    `FMUL.SAT.D2` before). bug132 / bug226c re-pinned to the measured grid.
  - **NEEDS 44 closed on silicon: the QMMA.SF opcode-bit-2 variant (0x47e) is the block-scaled MMA over MXINT8 × MXINT8**
    (T-13's `dac48ad`; test host GPU 0, RTX PRO 6000 Blackwell SE, kernel `needs44_types` with the five documented
    diagonal type pairs and the 0x47e word on identical fragments): byte-value sweeps of A and of B against three
    references give 32 · (int8(a)/64) · (int8(b)/64) exactly for all 6 × 256 cases — OCP MX INT8 elements
    (two's-complement int8 with six fractional bits, range [−2, 1.984375], under the E8M0 block scale), fp32 output; one-hot
    bytes light one D row (A) / one D column (B) exactly as `E4M3.E4M3` does (the m16n8k32 8-bit fragment layout); a byte
    is one element; D · 2^(s−127) for every scale with NaN at 0xff. The row is
    `QMMA.SF.16832.F32.MXINT8.MXINT8.E8_R_R_R_R_R_R_UR`, the hypothesis key and the interim `UNIDENTIFIED` key its aliases,
    provenance `qmma-sf-mxint8-silicon-2026-11-07`; `tests/fixtures/sm120_qmma_sf_mxint8_silicon.jsonl` (the measured
    sweeps) and `tests/needs44_qmma_sf_bit2.rs` (6 pins incl. the MXINT8 law on the 1 536 measured values). Side result
    from the same run: the documented `E2M1` type code computes exactly the E2M3 map on bits [5:0] of the container for
    every byte value (PTX puts `.e2m1` in bits [5:2]; the silicon does not mask bits [1:0]) — the rows are correctly
    named; R's 2026-11-06 `E2M1.E2M1` results were unpadded inputs. Not measured: the type-field lattice under bit 2.
- **R1 closed — `cargo clippy --release --all-targets` at 0 warnings**: the 84 hand lints left after T-11's mechanical
  pass (21 `get(k).is_some()` → `contains_key`, 13 hex-literal regroupings, 9 unused test helpers deleted, 10 documentary
  constants kept under an explicit `#[allow(dead_code)]`, the generated witness tables under
  `#[allow(clippy::type_complexity)]`, seven `TABLES` index loops as `enumerate`, bug444's two identical heal arms
  merged, a handful of one-offs) and the printer's `#[cfg(test)]` module moved to the end of the file (a pure reorder).
- **R2**: the nine remaining Polish `//!` headers translated (bug168, bug169, bug170, bug194, bug459a, bug464, bug465,
  bug467, bug476; doc comments only). A wider census afterwards: 11 files still carry two or more Polish lines inside
  otherwise English headers (listed in KNOWN_ISSUES R2).
- **Tables vendored from blackwell-isa `63e5040`** (sm120 15 834 forms / 26 341 variants, from 15 840 / 26 442; sm103a /
  sm100a / sm121a unchanged). KNOWN_ISSUES T1: **26 341 rows, 9 729 with `_src` — 16 612 harvest rows left** (16 905 at
  `e1e8598`). Session G's batch 5, re-measured word by word by T before the take:
  - **UFSETP measured whole** (`tools/probes/re_sm120_ufsetp.py`, 394 form + 6 glyph + 66 lattice words;
    `tests/fixtures/sm120_ufsetp_nvdisasm.jsonl`, `tests/sm120_ufsetp.rs`): the 96 + 96 "mode grid" rows of
    `UFSETP_UP_UP_UR_UR_UP` (0x253 + 91) / `UFSETP_UP_UP_UR_FI_UP` (0x853 + 91) of 2026-10-22 were field-correct and are
    re-emitted from the measurement with provenance `ufsetp-family-2026-11-06`. **The family is SM120-only: nvdisasm 13.1
    rejects every one of the 466 sweep words on `-b SM103` / `SM100`** (the sm103a / sm100a tables have no UFSETP key).
    Six keys retired as `_meta.key_aliases` (0 census witnesses): the encode-only integer-spelling twin
    `UFSETP_UP_UP_UR_II_UP` → `_FI_UP` (the hexadecimal f32 literal still assembles through the alias) and five dotted
    harvest samples with a baked guard and predicates (`UFSETP.GT.AND_UP_UP_UR_UR_UP`, `UFSETP.NEU.{AND,OR}_UP_UP_UR_UR_UP`,
    `UFSETP.NEU.AND_UP_UP_UR_{FI,II}_UP`). Law = FSETP in the uniform datapath: guard [15:12] (`@[!]UPn`); URa [31:24],
    `-URa` 72, `|URa|` 73; URb [39:32] with `|URb|` 62, `-URb` 63, or the f32 immediate at [63:32]; the boolean [75:74]
    (3 = `INVALID3`); the comparison [79:76]; `.FTZ` 80; UPd0 [83:81]; UPd1 [86:84]; UPc [89:87] + `!` 90; bit 91 set
    (clear = illegal); no `.reuse` (nvdisasm rejects the reuse bits on the uniform opclass); [23:16], the unused part of
    [71:40] and [95:92] text-inert (fail-closed). Decoder: UFSETP joins FSETP off the priority-3 sign-tolerant fallback
    (`UFSETP.GT.INVALID3` used to print as `.XOR`); printer: `UFSETP.F.FTZ.AND` / `UFSETP.T.FTZ.OR` order (the constant
    comparisons precede FTZ, as on FSETP).

## Unreleased — 2026-11-06/07 (session T-12: the T1 production line's first two batches — HSETP2 and ISETP / UISETP measured whole by session G; the suite in 2 minutes (R3); the template rebuild checks its positional metadata (A5); EiFmt named after cuobjdump (A7); NaN payloads on every immediate lane (A8))

- **Tables vendored from blackwell-isa `6dff9c7`** (sm120 15 961 forms / 26 662 variants, from 15 964 / 26 598; sm103a /
  sm100a / sm121a unchanged). KNOWN_ISSUES T1: **26 662 rows, 9 101 with `_src` — 17 561 harvest rows left** (18 841 at
  `78285f5`). Both batches are session G's (the T1 production line: G measures, T reviews, gates and pushes); each word of
  their fixtures was re-measured by T with nvdisasm 13.1 on `-b SM120` / `SM103` / `SM100` before the take.
  - **HSETP2 measured whole** (`tools/probes/re_sm120_hsetp2.py`, 1 002 form + 88 lattice words, the same text on the three
    targets; `tests/fixtures/sm120_hsetp2_nvdisasm.jsonl`, `tests/sm120_hsetp2.rs`): the 384 + 384 "mode grid" rows of
    `HSETP2_P_P_R_R_P` / `HSETP2_P_P_R_UR_P` (2026-10-22, no `_src`) were field-correct and are re-emitted from the
    measurement with provenance `hsetp2-family-2026-11-06`; three dotted harvest keys (`HSETP2.GEU.AND_P_P_R_R_P` encode-only
    twin, `HSETP2.GEU.AND_P_P_R_R_R` / `_P_P_R_UR_UR` — a `R2.H0_H0, R3.H0_H0` sample mis-tokenised as a third register) are
    `_meta.key_aliases` of the plain keys (0 census witnesses). Law: opcode 0x234 (register) / 0xe34 + bit 91 (uniform);
    Ra [31:24] with `-Ra` 72, `|Ra|` 73, selector [75:74]; Rb / URb [39:32] with selector [61:60], `|Rb|` 62, `-Rb` 63; the
    type [65:64] (fp16 / `.BF16_V2`; 1, 3 = `INVALID1` / `INVALID3`), the boolean [70:69] (AND / OR / XOR; 3 = `INVALID3`),
    `.H_AND` 71, the comparison [79:76], `.FTZ` 80, Pd0 [83:81], Pd1 [86:84], Pc [89:87] + `!` 90; [23:16], [59:40], 66–68,
    [95:92] text-inert (fail-closed). `nvprobe.probe_words(jobs=N)` runs nvdisasm in parallel on per-worker scratch files.
  - **ISETP / UISETP measured whole** (`tools/probes/re_sm120_isetp.py`, 1 944 form + 192 lattice words;
    `tests/fixtures/sm120_isetp_nvdisasm.jsonl`, `tests/sm120_isetp.rs`): 960 groups on the ten keys
    `ISETP_P_P_R_{R,UR,II}_P`, `UISETP_UP_UP_UR_{UR,II}_UP` and their `.EX` twins — 576 rows with `isetp-family-2026-11-06`
    (509 harvest rows rebuilt: they baked PT guards and a sample's predicates and their masks excluded their own fields; 67
    missing immediate-form groups added) + the 384 dsv41 rows of 2026-10-22 reproduced field for field and kept. Law: the
    `.EX` carry-in `[!]Pn` at [71:68] is read only with bit 72 (`.EX`); without it the window is text-inert and nvcc writes
    PT (7 414 / 7 414 census words), so the non-EX rows bake `[70:68] = 7` and fail closed elsewhere; 73 signed, [75:74] the
    boolean (3 = `INVALID3`), [78:76] the comparison, **80 = the 64-bit compare (`.S64` / `.U64`) — SM120-only: text-inert on
    `-b SM103` / `SM100`** (977 of the 2 136 sweep words differ by that suffix alone; the sm103a / sm100a harvest `S64` / `U64`
    groups are a question for the B300 lane). Decoder: ISETP / UISETP off the priority-3 sign-tolerant fallback
    (`ISETP.GE.INVALID3` used to print as `.XOR`). Census strict 1 811 600 / 1 811 600 with 7 414 ISETP / UISETP words.
  - A vendor rendering rule met in both reviews, for the record: nvdisasm prints `.reuse` only when the control word's yield
    bit (109) is set — a fixture's `.reuse` texts are reproducible only under the probe's control code (`0x000fe200`).
- **R3 closed — the test suite runs in 2 minutes** (was 32 min in `--release` on 16 cores at the T-11 gate, ~90 in debug):
  `IsaTable::load` caches a parsed table per process from its second load on (keyed by path, size and mtime; the CLI, which
  loads once, keeps no copy; `CUBIT_TABLE_CACHE=0` disables it) — `cargo test --release` alone drops to 12.5 min; and
  **`tools/test_suite.py`** runs the test binaries in parallel, longest first, with the `cargo test` totals (`--release -j 16
  -t 2`: 2.0 min, the same 2 68x passed / 0 failed / 9 ignored as `cargo test`). The push gate uses it from T-12 on; plain
  `cargo test` stays the reference.
- **A5 — the template rebuild (`asm -T` / `--eiattr-from`) checks the positional `.nv.info.<kernel>` records it copies.**
  Measured on the 759 kernels of the sm_120 census: four records are lists of byte offsets into the code — EXIT_INSTR_OFFSETS
  (exactly the EXIT words, 759 / 759), COOP_GROUP_INSTR_OFFSETS (661), INT_WARP_WIDE_INSTR_OFFSETS (208),
  MBARRIER_INSTR_OFFSETS (522, 16-byte entries); only the EXIT list has a code-only law, the other three are compiler analysis
  (translatable along an edit, not regenerable); no census record points elsewhere into the code, no census cubin relocates
  into `.text`. The frozen path (A20) keeps every instruction in place, so verbatim copying stays exact there; an edit that
  moves a listed instruction is refused with the record, the offset and both opcodes named (`--allow-stale-metadata` writes
  the cubin with the template's records as they are). A `KernelEntry` built from code bytes without `exit_offsets` had its
  EXIT list written as a single `0x0`; it is the code's EXIT words now (`tests/a5_positional_metadata.rs`).
- **A7 — `EiFmt` variants are cuobjdump's names** (`NVal` 0x01, `BVal` 0x02, `HVal` 0x03, `SVal` 0x04; the historical `Byte`
  / `Half` / `BValAlt` / `Sized` contradicted their bytes and `from_u8` was not the inverse of `to_u8`); the pre-2026-08
  record set `KernelMeta::to_kernel_records` and friends removed. No byte changes.
- **A8 — NaN immediates keep their payload through the lossless print on every lane.** Measured (nvdisasm 13.1, SM120 =
  SM103): every payload of the f64 high dword (DFMA, MUFU.RCP64H) and of the fp16 / bf16 halves of HFMA2 prints the same
  `+/-QNAN` / `+/-SNAN` glyph — the vendor's text cannot carry it. The lossless print spells a NaN f64 immediate as
  `0x<8 hex>D` (the high dword, which is all the word holds; the parser reads it back) and the half lanes under `II`-typed
  tokens as the half's f32 literal; every case re-encodes bit for bit (`tests/a8_nan_payload_lanes.rs`). The display print
  is the vendor's, unchanged.
- **Tables vendored from blackwell-isa `e1e8598`** (sm120 15 840 forms / 26 442 variants, from 15 961 / 26 662;
  **rows without `_src` 17 561 → 16 905**) — session G's batches 3 and 4, each re-measured word by word by T:
  - **FSETP / DSETP measured whole** (`tools/probes/re_sm120_fsetp_dsetp.py`, 1 022 form + 12 glyph + 223 lattice
    words, the same text on the three targets; `tests/fixtures/sm120_fsetp_dsetp_nvdisasm.jsonl`,
    `tests/sm120_fsetp_dsetp.rs`): the 432 "mode grid" rows of the six keys `FSETP_P_P_R_{R,UR,FI}_P` (0x20b / 0xc0b +
    91 / 0x80b) and `DSETP_P_P_R_{R,UR,FI}_P` (0x22a / 0xe2a + 91 / 0x42a) confirmed field by field and re-emitted with
    provenance `fsetp-dsetp-family-2026-11-06` (DSETP's `reuse` fields dropped: text-inert there). 112 junk keys gone:
    100 dotted encode-only twins `FSETP.<cmp>[.FTZ].<bool>_P_P_R_{R,UR,FI,II}_P` (byte-identical copies of the plain
    keys' groups, decoder-invisible, 0 witnesses — deleted, the SHF / HADD2 precedent; the spellings still assemble
    through the plain keys), `FSETP_P_P_L_L_P` (five vendor-rejected "label" rows — deleted), 11 aliases
    (`FSETP.{GE,NAN}.FTZ.AND_P_P_R_R_R`, `FSETP.{GEU,NEU}.AND_P_P_R_UR_UR`, `FSETP.NEU.OR_P_P_R_UR_UR`,
    `FSETP.NE.FTZ.AND_P_P_R_R_?`, `FSETP.NEU.{AND,OR}_P_P_R_R_P_?`, `FSETP_P_P_II_II_P`, `FSETP_P_P_II_R_P` → the plain
    key of their opcode; `FSETP_P_P_R_II_P` → `FSETP_P_P_R_FI_P` — the hexadecimal-f32 spelling `0x3f800000` still
    encodes through the alias). Law: Ra [31:24] with `-Ra` 72, `|Ra|` 73; Rb / URb [39:32] with `|Rb|` 62, `-Rb` 63, or
    the immediate at [63:32] (f32 / the f64 high half); the boolean [75:74] (3 = `INVALID3`); the comparison [79:76]
    (**DSETP names 0 / 15 `MIN` / `MAX`**); 80 `.FTZ` on FSETP, text-inert on DSETP; Pd0 [83:81], Pd1 [86:84], Pc
    [89:87] + `!` 90. Decoder: FSETP off the priority-3 sign-tolerant fallback (`FSETP.GT.INVALID3` printed as `.XOR` —
    the bug226 "226-forward" item); printer: `FSETP.F.FTZ.AND` / `DSETP.MIN.AND` order, the f64 `-0.0 ` token pad
    mid-line.
  - **PLOP3 / P2R / R2P measured whole** (`tools/probes/re_sm120_plop3_p2r_r2p.py`, 202 form + 158 lattice words;
    `tests/sm120_plop3_p2r_r2p.rs`): 8 rows with `plop3-p2r-r2p-family-2026-11-06` — the two PLOP3 harvest rows rebuilt
    (LUT = [66:64] + [76:72]; bit 67 = the third source predicate is uniform, the `_UP_` key; Pc [70:68] + `!` 71, Pb
    [79:77] + `!` 80, Pd0 / Pd1 / Pa as the SETP family), the four P2R dsv41 rows with **the mask widened to 32 bits**
    (`P2R R17, PR, RZ, 0x80000040`; the 2026-10-22 rows had swept 0..255 and carried an 8-bit field, so masks above 0xff
    did not decode; `.B1` / `.B2` / `.B3` at [77:76]), the R2P dsv41 row reproduced (`R20.reuse.B2`; the mask prints
    unsigned) and the new encode-only `R2P_II_R` — the vendor's bare spelling `R2P PR, R0` = the mask 0xff baked, which
    cubit's printer now elides like the vendor (the explicit `, 0xff` stays a bitwise alias). 10 junk keys retired as
    aliases (`PLOP3.LUT_P_P_P_P_P_II_II` and its era alias, seven P2R shapes with `PR` read as a register / label and
    6–7-bit masks, `R2P_?_R_II`, `R2P_L_R_II`).
- **Tables vendored from blackwell-isa `39bafbb` — NEEDS 44: the `IMMA.SF.16832.U8.U8_R_R_R_R_R_R_UR` hypothesis row
  (opcode 0x47e, 2026-03-26, no numerical oracle) is the measured `QMMA.SF.16832.F32.UNIDENTIFIED.E8_R_R_R_R_R_R_UR`.**
  Session R measured the word on sm_120 silicon (2026-11-06, test host GPU 0; cubit-assembled probes next to the documented
  QMMA.SF E4M3.E4M3 / E2M1.E2M1 forms on identical fragments): it executes, writes fp32, honours the E8M0 block scales
  (scale 0xff → NaN, scale ×2 → result ×2) and matches neither documented input type (64.0 / 0.0 / 28.0 on A = 0x38,
  B = 0x40) — an undocumented QMMA.SF-family variant selected by opcode bit 2, input element types unidentified, not an
  integer MMA. The row carries the family's fields (the hypothesis read R6 at [55:48] and had no UR field — R's first probe
  on that model scattered garbage), provenance `qmma-sf-opcode-bit2-silicon-2026-11-06` (`nvdisasm_sm120: "no text"`), the
  old key as an alias (`tests/needs44_qmma_sf_bit2.rs`; the IMMA / U8 claims withdrawn). **The SM120 dynamic audit's
  replay at this table (`T/audit/dyn23`, 85 873 words): 0 rows with a finding** — the last named exception is gone, and
  the `nan_glyph` class is empty (A8). KNOWN_ISSUES T1 17 560, T5 closed as measured.
- **NEEDS 39** — `docs/SCHED_LEGALITY_ORACLE.md` carries the design note for the path-aware verifier walk (blocks, joined
  states, a worklist fixpoint; ~400 lines, a session's work; acceptance criteria) — not implemented, the owner's call.

## Unreleased — 2026-11-06 (session T-11: coldface's D2 reviewed and the IDP family measured whole; A16 closed; the SM120 audit's 14 named exceptions → 1; NEEDS 37 measured as `CUBIT_GUARDED_READER_SETTLES=1`)

- **Tables vendored from blackwell-isa `c896e8f`** (sm120 15 964 forms / 26 598 variants, from 15 953 / 26 580;
  sm103a / sm100a 14 925 / 22 439, from 14 913 / 22 420; sm121a 23 860 / 26 421, from 23 850 / 26 406):
  - **The `IDP` family measured whole on the four tables** (`tools/probes/re_sm120_idp.py`, nvdisasm 13.1: 128 form +
    480 lattice words per table, the same text on `-b SM120` / `SM103` / `SM100` / `SM121` for every word; fixtures
    `tests/fixtures/{sm120,sm103a,sm100a,sm121a}_idp_nvdisasm.jsonl`, test `tests/sm120_idp.rs`). Law: guard [15:12],
    Rd [23:16], Ra [31:24], Rb [39:32] (0x7226) / URb [39:32] (opcode byte 0xc26 + bit 91), Rc [71:64]; [77:76] the
    mode (`4A` / `2A.LO` / `2A.HI`, 10 illegal), 73 / 74 the signedness of the two types, 75 `-Rc`; 72, 78, 79,
    [63:40], [95:80] text-inert. Twelve legal forms per operand shape; the mixed-type forms carry typed keys
    (NEEDS 36 = the owner's D2 of 2026-11-06 — coldface's `IDP.4A.{S8.U8,U8.S8}_R_R_R_R` rows, blackwell-isa `42192f0`,
    are the first of them and were taken as they are; his test `tests/wave11_idp_type_law.rs` fails on the pre-D2
    tables and passes here), the symmetric forms stay mod-group rows of `IDP_R_R_R_R` / `IDP_R_R_UR_R`; sm121a keeps
    typed keys for every register form. **What the measurement closed:** the uniform-register rows (the 2026-08
    harvest donor and D2's three copies of it) had no `-Rc` field and failed closed on the inert bit 72, so
    `IDP.4A.U8.U8 R15, R15, UR6, -R7` printed as the `S8.S8` row through the sign-tolerant fallback; the 2A half of
    the family had no rows (the mixed `LO` types, every `HI` form — 6 register + 8 uniform forms) and a `2A.LO.U16.U8`
    word with bit 72 set printed as `2A.LO.S16.S8`; the sm121a register rows lacked `-Rc` and baked `Rc = RZ`, its
    two `_?` twins of the S8.S8 row are retired (aliases). The decoder's sign-tolerant fallback is off for IDP; the
    printer orders `IDP.2A.HI.U16.U8` as nvdisasm does.
  - **The SM120 dynamic audit's named exceptions: 14 → 1** (the replay of the complete audit word set at this table,
    `T/audit/dyn22`, 85 886 words: text differences 0, re-encode mismatches 0; the row left is the documented
    `IMMA.SF.16832.U8.U8` hypothesis — every probe word vendor-rejected, kept by the owner's rule until a numerical
    oracle on silicon). Each re-measured with nvdisasm 13.1 on the four targets (`tests/sm120_audit_t11.rs`):
    `DEPBAR.LE`'s scoreboard field names SB0..SB5 (6 / 7 are `INVALID6` / `INVALID7` — claim-forbidden now, the
    encoder refuses `SB7`); `FADD.SAT_R_R_R` was a SAT-less harvest row (no bit 77, `Ra = RZ` baked; retired, alias
    `FADD_R_R_R`); ULEA's bit 72 is `-URa` (a field on the 4-operand row) and its UP operand prints `UP0..UP6` and is
    elided at 7 (the printer elides a `UPT` operand; the explicit spelling stays a bitwise alias as BUG-045 does for
    ULOP3); ULOP3's dest-less row baked the source predicate as `!UPT` ([89:87] + 90 are fields now — the
    UPT-destination words print the vendor's six operands and `UPT` / `!UPn` sources round-trip); `BMOV.64`'s first
    operand is the special register `ATEXIT_PC` (printed and parsed as the literal; the old `0x0` stays accepted);
    USETMAXREG is off the sign-tolerant fallback (72 = DEALLOC, 73 = TRY_ALLOC, 74 = CTAPOOL, 63 text-inert — the
    bit-63 DEALLOC word used to print as `TRY_ALLOC … UPT, 0x0`, it fails closed now); the plain 64-bit-base
    `LDG` / `STG` / `ST` forms with base 255 print the vendor's degenerate glyph `[???255.64+UR6+0x10]` (the U32 width
    prints `[RZ.U32+UR6+0x10]` normally) — the BUG-461 doctrine of the REDG / ATOMG `.EL` twins applied consistently:
    decode text-faithful, the encoder refuses to mint the glyph (and the old cubit-only `[RZ.64+UR..]` spelling);
    `tools/audit_dynamic.py` names the class (`vendor_glyph`) instead of counting it.
- **A16 closed — the encoder refuses a guard whose predicate bank disagrees with the instruction's family**
  (`tests/a16_guard_class.rs`): `@!P2 SYNCS.EXCH.64 URZ, [UR8], UR6` used to assemble silently as the word nvdisasm
  names `@!UP2 SYNCS.EXCH.64 …` (the guard bits carry only predicate + negation; the bank follows the family — U*,
  LDCU, SYNCS_UR*, S2UR, CS2UR, LDTM, STTM); only the strict code-only path checked it, after the fact. Every encode
  refuses now with both classes named ("predicate bank mismatch (A16) — … Write the @UPn guard, or guard a branch
  around the instruction"); `@PT` / `@UPT` stay interchangeable; decode and print are unchanged. `bug171` t171_3 pinned
  the silence as "a print-level distinction" — it pins the refusal now.
- **NEEDS 37 measured, not decided — `CUBIT_GUARDED_READER_SETTLES=1`** (`tests/needs37_guarded_reader.rs`; default =
  today's rule): the first reader of a load settles its write barrier guarded or not (the ptxas evidence: a predicated
  instruction's wait is honoured whether or not its guard is true, 50 / 50 census sites); today's rule makes the
  reader behind a guarded first reader wait too. On the production set the switch changes nothing in the 89 MoE
  sources (byte-identical) and removes 6 waits from V's `sparse_mla_prefill_v41` prologue; on silicon (test host, V's
  harness) bits identical 8 / 8 cases and time within the run-to-run band (1 054 / 1 152 / 2 445 / 1 055 µs vs
  1 055 / 1 154 / 2 445 / 1 054). The default stays — the owner's (KNOWN_ISSUES A24).

## Unreleased — 2026-11-06 (session T-10: the SM120 dynamic audit to its end state — 14 named exceptions; BRA on sm103a / sm100a; the BRX / BRXU / RET and dense IMMA families; NEEDS 38 measured as `CUBIT_MMA_SRC_RB=0`; the public-face review)

- **Tables vendored from blackwell-isa `c258f8a`** (sm120 15 953 forms / 26 580 variants, from 16 045 / 26 646;
  sm103a / sm100a 14 913 / 22 420, from 14 912 / 22 363; sm121a unchanged):
  - **`BRA` on sm103a / sm100a is the measured SM120 family** (`tools/probes/re_sm120_bra.py probe --arch SM103` /
    `SM100`: the 551 words of the SM120 sweep print the same text on the three nvdisasm targets, the uniform-predicate
    form 0x547 included — T-9's "sm_120-only" note was wrong; fixtures `tests/fixtures/{sm103a,sm100a}_bra_nvdisasm.jsonl`,
    test `tests/sm103a_sm100a_bra.rs`): 6 keys / 66 rows per table replace the 5 harvest keys / 9 rows (`BRA_P_UR_II`
    with `imm@18:6` + `imm@34:5` junk target fields, `BRA_UP_II [ANY,U]` with a `pred@24:4` field over the UP operand).
    The sm_103a encoder routed `BRA.DIV` / `BRA.CONV` through the REL16 arm (a 21-bit `rq`, [81:64] untouched) — a
    sub-case of the 56-bit law for 16-byte-aligned targets within 2^24 bytes, wrong beyond it; BRA takes the dword-split
    path on every table now (CALL / RET / WARPSYNC keep the REL16 law). `b4fill3` re-pinned: the rt98 gold `BRA 0x170`
    words carry the mode bits [33:32] and are `BRA.U` / `BRA.CONV` for nvdisasm on `-b SM103` as on SM120.
  - **The `BRX` / `BRXU` / `RET` family measured** (`tools/probes/re_sm120_brx_ret.py`, nvdisasm 13.1 `-b SM120`,
    506 form + 29 lattice words, every form text predicted by the layout; `tests/sm120_brx_ret.rs`): register [31:24],
    a signed 56-bit dword offset at [23:16] + [81:34] (the BRA split) printed as `Rn off*4` by BRX / BRXU (0 elided) and
    RET.ABS, `Rn PC+16+off*4` by RET.REL; predicate operand [89:87] + `!` 90 before the register; BRX / BRXU 85 `.INC`,
    86 `.DEC`, BRXU mode [33:32] `.U` / `.DIV` / `.CONV`; RET 85 `.ABS` (else `.REL`), 86 `.NODEC`, bit 91 = the
    uniform-register form (`RET.REL URZ 0x110`). Eight keys `{BRX,BRXU,RET}[_P]_{R,UR}_II` / 46 rows replace 13 harvest
    keys / 16 rows (`BRX_II` with `imm@18:20` + `reg@25:8`, `BRXU_II` printing `BRXU 0xfffe0220` for the vendor's
    `BRXU UR20 -0x1fdf0`, `RET.REL.NODEC_II` without a register, `RET.ABS.NODEC_?` without fields; aliases
    `RET.REL.NODEC_R_II` / `RET.REL.NODEC_R` → `RET_R_II`). **What changes for users:** the printer spells the family as
    nvdisasm does — register and target as one operand, no comma (`BRX R8 -0x3f00`, `RET.REL.NODEC R2 0x0`,
    `BRXU.INC.U !P4, UR8 0x100`); both spellings assemble; `BRX R8` (a zero offset) assembles; the encoder writes the
    56-bit offset without touching BRXU's mode bits (the old 32-bit write cleared `.U` / `.DIV` / `.CONV`) and without
    the wrong sign fill of [81:64] below −2^40. `strict_brxu_offsets` re-pinned to the vendor print.
  - **The dense `IMMA` family measured** (`tools/probes/re_sm120_imma.py`, nvdisasm 13.1 `-b SM120`, 240 form + 16 lattice
    words, fixture `tests/fixtures/sm120_imma_nvdisasm.jsonl`, test `tests/sm120_imma.rs`; measured by the session's second
    instance, reviewed and applied by T-10): opcode 0x237, Rd [23:16], Ra [31:24] `.ROW`, Rb [39:32] `.COL`, Rc [71:64];
    bit 86 the dense frame, 75 the shape (`16816` / `16832`), 76 A = `S8` (else `U8`), 78 B = `S8`, 82 `.SAT`; bits 73 /
    74 the only legal layouts (`???1` / `???0` otherwise — baked, fail-closed); the fifth operand `[!]UPn` = the 4-bit
    `pred_inv4` window [90:87]; bit 72 the sparse form. Typed keys `IMMA.<shape>.<A>.<B>[.SAT]_R_R_R_R[_UP]` (the type
    pair is order-sensitive, a sorted mod-group name cannot tell `S8.U8` from `U8.S8`): 32 keys × 1 row replace the 14
    dense harvest keys (2-bit-shifted register fields that printed `R4, R6.ROW, R8.COL, R10` for the vendor's `R16,
    R24.ROW, R8.COL, R40`, `neg` junk on the layout bits whose canonical words rendered `R8.???0`, the `_P_` / `_?`
    twins → aliases). The decoder's sign-tolerant fallback is off for IMMA (bits 72–79 carry the family's law).
  - **The dynamic audit of the SM120 harvest rows is at its end state: 215 → 14 rows, every one a named exception**
    (`T/audit/dyn21`; KNOWN_ISSUES T1 lists the 14 with what closes each: the T5 `IMMA.SF` hypothesis, the seven RZ-base
    64-bit descriptor words the decoder tolerates and the encoder refuses (BUG-461), the `UPT`-destination elision of
    ULEA / ULOP3, `BMOV.64 ATEXIT_PC`, `DEPBAR SB7`, `FADD.SAT` bit 62, `USETMAXREG` bit 63; the eight IMMA.16816/16832
    harvest rows of the 22 at `dyn20` left with the IMMA family).
    Closed by T-10 (`blackwell-isa-internal tools/audit_fix_20261106_t10.py` + `_t10b.py`, every repair asserted against
    nvdisasm 13.1 before the write, retirements checked against the 249 929 distinct words of the production census +
    our kernels; `tests/sm120_audit_t10.rs`): 15 harvest-row field repairs — ATOMG CAS Pd = [83:81] (the harvest's
    `pred@7` sat on the opcode bits and let the row claim illegal words), STS.64 opcode bit 9 baked (the 0x188 words
    are illegal) and the text-inert [71:64] fail-closed, the MOV / WARPSYNC / VOTE / VOTEU junk fields, IMAD.X Ra = RZ
    baked, UFMUL's three 8-bit URs, UTMAREDG's operand slots, USETMAXREG's 10-bit count, the LDCU index field (the size
    groups could not mint `c[0x0][URn]`), BAR.RED.{AND,OR} count-less twins (the vendor elides a zero thread count),
    HADD2 fp16 immediates, the SYNCS RED.A1T0 destination [23:16], the F2I.NTZ UR-form fields — and 105 junk keys / 5
    groups retired (the `_?` partial keys, the shifted-field `_P_R_R_R_R` HMMA ×5 / QMMA ×51 twins, SULD (nvdisasm:
    `SULD.P.1D.EF.INVALID0.IGN`), the FSETP / FSEL / IADD / IADD3 / UIADD3 junk shapes, the LDGSTS `[64,E,LTC128B]`
    harvest twin, …); three batch-1 retirements that cubit's pins refuted were undone with the measurement (`_t10c.py` /
    `_t10d.py`: `LD_R_ARURI [E]` with measured fields, `IADD3_R_P_P_R_II_R [X]`, the LDGSTS `[128,E,LTC128B]` rows + a
    PT-baked twin for the vendor's elided PT operand) and `STS_ARI_R [64]` keeps the BUG-425 / 425b tolerance bits with
    opcode bit 9 baked (`_t10e.py`). Printer: a zero f64 immediate prints `0` / `-0.0` as nvdisasm does (DFMA / DADD / DMUL / MUFU.RCP64H —
    the old arm printed `1` and re-encoded 1.0), the SYNCS `[R+UR+-0x..]` glyph, `[URZ+0x10]` / `[URZ]` for an RZ base on
    the SYNCS / ATOMS baked-sink rows, no `+URZ` splice when a register operand lives in the UR window
    (`ATOMS.CAST.SPIN PT, [R7+0x10], R8, RZ`), UCLEA / UBMSK immediates unsigned, no IMAD `.MOV` alias with a UR b
    operand (`IMAD R4, RZ, UR7, R10`); parser: MUFU is a float-immediate opcode (`MUFU.RCP64H R4, 0`). The audit tool
    names six measured non-defect classes instead of counting them (`reuse_rejected`, `inert_failclosed`, `inert_bits`,
    `vendor_invalid`, `nan_glyph`, `silicon_illegal` — a text both oracles print that the encoder refuses under a
    silicon-measured law, BUG-037's MMA operand alignment; `tools/audit_dynamic.py`). Census 1 811 600 / 1 811 600 and the 99 production sources
    byte-identical throughout (gate below).
- **NEEDS 38 (i) measured, not decided — `CUBIT_MMA_SRC_RB=0`** (default = today's rule; `tests/needs38_mma_src_rb.rs`):
  the MMA-source read-barrier rule as an opt-in relaxation. Test host GPU 0, K's K1 harness (`pt2-needs38-moe`, 25 reps,
  E = 64 / 8) and V's harness (`pt2-needs38-v41`): the switch removes every MMA read barrier of the 90 production
  kernels (2 696; 6 133 control words), bits identical everywhere (84 / 84 MoE kernels B = C, 81 / 81 = shipped,
  deterministic; V's kernel output and lse identical), time-neutral (C/B median 1.000 at E = 64, 79 / 84 within ±1 %;
  V 1 055 → 1 054 µs). KNOWN_ISSUES A22; the owner's decision (NEEDS_OWNER 38).

## Unreleased — 2026-11-06 (session T-9: coldface's B300 s3 commits C10 / C11 / C13 reviewed and taken, BUG-486, the legality oracle verified against the census, A19 measured with `CUBIT_RB_CHAIN`, the BRA family, the reproduction contract)

- **Tables vendored from blackwell-isa `b75cc20`** (sm120 16 045 forms / 26 646 variants; the other three
  tables unchanged): **the `BRA` family rebuilt from measurement** (`tools/probes/re_sm120_bra.py`, nvdisasm
  13.1 `-b SM120`, 519 form words every text predicted by the layout + 32 lattice words, fixture
  `tests/fixtures/sm120_bra_nvdisasm.jsonl`, test `tests/sm120_bra.rs`): target = PC + 16 + a signed 56-bit dword
  offset ([23:16] + [81:34]), guard [15:12], predicate operand [89:87] + `!` 90 (PT elided), mode [33:32] plain /
  `.U` / `.DIV` / `.CONV`, 85 `.INC`, 86 `.DEC`, 84 `.ANY` and 83 `.NOT_TID0` with `.U`, the UR operand [31:24] +
  `~` 82 behind the frame bit 91 (`.DIV` / `.CONV` only), `[!]UPn` [26:24] + 27 on the 0x547 form. Six keys
  `BRA[_P][_UR|_UP]_II` × one group per legal modifier set = 66 rows replace 15 harvest keys / 31 rows
  (`BRA_II_II_II_?` and the other `_?` junk keys, the triplicated `CONV` / `DIV` groups with `guard@29` /
  `imm_shr3@28` junk fields, `BRA_UP_II [""]` / `BRA_UR_II [""]`, `BRA_UP_II [U]` that claimed `BRA.INVALID1` words,
  `BRA_P_UR_II [CONV]` that printed `PT, UR6` for the vendor's `~UR6`; the dotted keys `BRA.U_UP_II`, `BRA.DIV_UR_II`,
  `BRA.U_?_II` are `_meta.key_aliases`). What changes for users: the printer prints the family in the vendor's
  order and glyphs (`BRA.INC.U.ANY.NOT_TID0`, `BRA.CONV ~URZ, 0x20`, `BRA.U.ANY !UP3, -0x40`, `BRA.DIV !P2, UR6,
  0x110`) and **a negative target as nvdisasm prints it** (`BRA -0x14a0` for an isolated backward word; before: the
  32-bit wrap `BRA 0xffffeb60`); text-inert bits (92-95, the UR field without the frame bit, 83 / 84 without `.U`)
  fail closed like in every measured family. Census 1 811 600 / 1 811 600 unchanged; `b4fill2` re-pinned (`~URZ`,
  the rt98 gold text was an era rendering). Dynamic audit at these tables: **230 → 215 rows** (`T/audit/dyn15`;
  the six BRA rows left are 29 harvest-junk words with inert bits set, `decode_miss` by the fail-closed
  convention). Census pins re-pinned (keys 16 054 → 16 045, variants 26 611 → 26 646, `claim_forbid` 7 013 → 7 011).
- **BUG-486 — register-indirect control flow is not a static branch target; three verifier model gaps**
  (found reviewing the A4 oracle against the sm_120 census). `branch_target` resolved the `0x0` of
  `RET.REL.NODEC R2, 0x0` to instruction 0, so every in-kernel subroutine return was a back-edge over the whole
  kernel for `resolved_back_edges` (the loop-aware verifier re-walked the kernel as a loop body and reported the
  prologue's `S2R` / `MOV` / `LEA` as loop-carried overwriters of a bare store — 16 of the oracle's 16 REJECTs on
  the B300 corpus; `load_result_loop_carried` and the allocator's loop logic saw the same phantom loop; no
  production source has a RET). RET/PRET, BRX/BRXU, JMX/JMXU, `CALL.ABS` and any control-flow op carrying a
  non-RZ GPR have no static target. The verifier: a waited WRITE barrier releases a mem-op's late-latched
  operands too (the result landed, the address was consumed — ptxas's `LDS R3, [R2]` W0 → `… R3` B0 → `MOV R2`
  shape); `DEPBAR.<m> SBb, imm` drains scoreboard b (the allocator's audit did since rt98); `src_regs` no longer
  counts `Rd` of `SHFL.* Pd, Rd, …` as a source. `tests/bug486_ret_not_a_back_edge.rs` (5 pins, 2 red before);
  the 99 production sources re-assemble byte-identical. `tests/bug347_verify_wrap.rs::t347_4` re-pinned (its
  dropped wrap wait is caught with the load's write barrier removed — with it, the inner loop's data wait makes
  the drop physically harmless under the new rule).
- **The scheduling-legality oracle (KNOWN_ISSUES A4) verified against the production census** — coldface's C11
  (`tools/sched_oracle.py`, `tests/sched_legality_oracle.rs`, two publish-corpus fixtures) taken with its
  authorship and two corrections: the read-barrier coverage probe is a **verifier mode**
  (`verify_scoreboard_rb_probe` / `CUBIT_VERIFY_RBPROBE=1`: every bare late-latching mem-op tracked under a
  virtual barrier nothing waits — the first design injected a free barrier index into the R slot and nvcc uses
  all six on most real kernels, so it ran on none of them), and findings are routed into **measured classes**
  before the verdict: `mma-source-rb` (ptxas sets a read barrier on 0 of the census's 39 624 HMMA/QMMA, 717 720
  overwriter sites — cubit protects MMA sources against an overwriting load), `store-latch-distance` (ptxas
  overwrites a store's registers without its rb from 20 issue cycles on the shortest control-flow path; cubit
  never covers a store by distance), `lds-address-latch`, `load-address-latch`, `recycle` (counter semantics),
  `guard-complement` (`@P1 LDG R19` … `@!P1 PRMT R19`), `nonlinear-path` (two instructions connected only through
  a jump — the linear walk's limitation), `unreachable` (listed, not counted). Over the 752 frozen nvcc kernels of
  the census every verdict is ACCEPT or a named divergence; **no REJECT** — the bar the review set. The two
  places where cubit's allocator pays for the stricter model in production (MMA-source read barriers, the store
  latch) are named in KNOWN_ISSUES A4 for an A/B.
- **A19: `CUBIT_RB_CHAIN=1` (default off)** — the shipped `5912400` read-barrier chain on the sub-word global
  loads (byte load k → the next global load waits its rb; `tests/a19_rb_chain.rs`) as an opt-in switch, measured on
  the test host with K's method (bits identical in every arm): `mc4_k4096_a32` shipped 340.6 µs — default 1.379×,
  chain 1.156×, `CUBIT_SB_SHARE=1` 1.177×, **both 1.012×**; `mc4_k6144_a32` shipped 533.1 — 1.608× / 1.569× /
  1.588× / **0.962×**. Over the whole MoE set (K's K1 harness, 84 kernels, bits S = B = C identical 84 / 84) both
  switches close the five MC4 K ≥ 4096 prefill kernels and cost 3–30 % on 57 of the other 79 — a per-kernel
  opt-in, not a default (the flip is the owner's decision, NEEDS_OWNER 31). KNOWN_ISSUES A19 carries the table.
- **Reproduction contract (KNOWN_ISSUES A20):** a shipped cubin is reproduced byte for byte from its frozen text
  (`disassemble --frozen` → `asm -T`, the path the gate holds at 157 / 157) with any cubit since 0.2.0;
  re-assembling the `.sass` source is a *regeneration* whose control codes follow the current allocator
  (BUG-485 added two waits to `sparse_mla_prefill_v41`) and needs its validation pass before it ships. No
  `--at <rev>` mode.
- **C14 (IDP mixed types): D2 — typed keys** (R's rule; the case in `T/NEEDS_OWNER.md` 36): the mod-group model
  canonicalises by sorting and cannot express `S8.U8` vs `U8.S8`; the schema already uses typed keys for this
  collision (`IMMA.16816.{S8.U8,U8.S8}_…` on sm120, `IDP.4A.{S8.U8,U8.S8}_R_R_R_R` on sm121a). Rows + fixture +
  test are coldface's next step; nvdisasm 13.1 confirms his eight fixture words on the three sm_120-family targets.
- **CI green again**: the `cargo doc --no-deps` step (`RUSTDOCFLAGS=-D warnings`) had failed since `1d8c450`
  (2026-11-06 03:22Z, `52767f9`'s run) on four rustdoc intra-doc links in the `--driver-abi 12` comment of
  `src/elf.rs` (`[15:8]`, `[7:0]`, `[23:16]`, `[11:8]` read as links); the test and clippy steps were green.
  The bit ranges are code spans now. `f064bed`'s and `bc8c2bd`'s runs fail the same way at their end.
- **KNOWN_ISSUES A14 closed** (coldface's C10 verified from the artefacts: the native `--driver-abi 12` cubin equals
  the `cubin12.py` rewrite byte for byte and executes on `rtx` / driver 575.51.02; the default identity still
  crashes that loader — the README's "driver ≥ 580 or `--driver-abi 12`" stands); **R1's seven tautological
  assertions are real pins** (coldface's C13, taken as is).

### Coldface's own notes for the three commits (B300 s3, kept for the record)

- **KNOWN_ISSUES A14: fixed, measured (C10)**: silicon re-verification of the native `--driver-abi 12`
  emitter on rtx (GB202, driver 575.51.02 / CUDA 12.9): the freshly assembled 12-identity cubin
  loads and executes (bug008_even stores `0x2222222411151113`, the A2 even-pair law, equal to the
  580-host value); its header is byte-identical to the `cubin12.py` rewrite (`EI_OSABI 0x33` /
  `EI_ABIVERSION 7` / `e_flags 0x00780578`) and the a12/a13 cubins differ in the three identity
  fields only; the default-13 cubin still SIGSEGVs `cuModuleLoad` (subprocess, rc -11) while a
  garbage file returns `CUDA_ERROR_INVALID_IMAGE` 200 cleanly. Artifacts:
  `pubwave/wave11/b300/c10_a14_silicon/` (B300 host).
- **KNOWN_ISSUES A4 implemented (C11)**: the static scheduling-legality oracle of
  `docs/SCHED_LEGALITY_ORACLE.md` as `tools/sched_oracle.py` (corpus driver over
  `disassemble --frozen` + `CUBIT_VERIFY=1 asm` -- cubit's own scoreboard verifier does all
  operand extraction) plus the **rb-coverage probe** for the `ebbd1dc` shape the verifier cannot
  see by construction: a schedule that never SET a store's read barrier is invisible to it, so the
  probe injects a free barrier index into every bare late-latching mem-op (batched by disjoint
  register sets; R255/RZ findings are non-events) and re-verifies. `tests/sched_legality_oracle.rs`
  pins P1 (clean frozen schedule accepted), P2a (wait-stripped variant -> BROKEN WAR),
  P2b (rb-missing variant -> the probe), the probe's no-false-positive property and two
  publish-corpus fixtures. `--stats` emits the per-kernel rb/wb/wait/stall accounting (A19 data:
  where extra read barriers come from), `--resched` oracles cubit's own emitted schedule of the
  same stream, `--stallfix` reports stall-floor raises (invariant 6, report-only).
## Unreleased — 2026-11-06 (session T-8: the LEA family, the allocator's WAW rule, the audit oracle corrected)

- **Tables vendored from blackwell-isa `7094efc`** (sm120 16 054 forms / 26 611 variants, sm103a / sm100a
  14 912 / 22 363, sm121a unchanged): the **`LEA` family rebuilt from measurement on the three tables**
  (`tools/probes/re_sm120_lea.py`, nvdisasm 13.1 `-b SM120`, `-b SM103` / `-b SM100` text-identical for
  all 824 probe words per target; fixtures `tests/fixtures/{sm120,sm103a,sm100a}_lea_nvdisasm.jsonl`, test
  `tests/sm120_lea.rs`): `LEA[.HI][.X][.SX32] Rd, [Pd,] Ra, <b>, [Rc,] imm5 [, Pcin]` × register / imm32 /
  UR forms × {a `Pd` token, `PT` baked} = 36 rows on 24 keys replace 56 / 18 / 18 harvest keys (NEEDS_OWNER
  30, the audit's largest family). What changes for users: the plain `LEA R4, R8, R10, 0x1` word no longer
  decodes as `LEA.HI.X … RZ, 0x1, PT`, the `.X` forms print their carry-in (`, PT` / `, !P2`) and nvdisasm's
  bitwise-inverse glyph (`LEA.HI.X R9, ~R12, UR14, RZ, 0x2, PT` — before: `-R12`), 26 372 production LEA
  words and the census round-trip unchanged (1 811 600 / 1 811 600). The decoder's sign-tolerant fallback
  is off for `LEA` (every legal combination is a measured row; text-inert bits fail closed), and the
  **encoder refuses a sign glyph the row has no field for** instead of dropping it: `LEA.HI.X R4, -R8, …`
  (an `.X` form wants `~`) and `LEA R4, ~R8, …` are errors naming the law — before, `LEA.HI.X R4, ~R8,
  UR10, R6, 0x1, PT` minted the word WITHOUT bit 72 through the sm103a B300-4 row (`neg` field, `~` text).
  Also: the two `F2FP.*.F32.PACK_AB_R_R_R_?` junk twins and the duplicate `F2FP_R_R` TF32 group retired
  (their words decode through the measured rows unchanged); the printer prints the `UNPACK_B_MERGE_C`
  conversions in the vendor's order — source type first, `F2FP.SATFINITE.RELU.E4M3.BF16.UNPACK_B_MERGE_C`
  (96 audit words were `BF16.E4M3`). Census pins re-pinned (`tests/bug*_data.inc`, `bug176`, `bug289`,
  `bug381`, `bug459a`, `bug476`); `bug229` / `bug230` / `b3004` re-pinned to the measured family (the
  `.X` pivot word of `bug229` now prints the vendor's 6-token text that the 2026-08 pin had parked as a
  known gap).
- **`ATOMS_R_ARURI_R` measured over its whole operation × type lattice** (`tools/probes/re_sm120_atoms_aruri_ops.py`,
  nvdisasm 13.1 `-b SM120`, 720 form + 27 lattice words; `tests/sm120_atoms_aruri_ops.rs`; blackwell-isa
  `0a0f539`): `ATOMS.<op>[.S32|.64|.128] Rd, [Ra+URb(+imm)], Rb` (0x98c + frame bit 91) — operation [90:87]
  ADD / MIN / MAX / INC / DEC / AND / OR / XOR / EXCH (9+ `INVALIDn`), type [75:73] plain / S32 / 64 / 128
  (others `INVALIDn`), 36 groups replace the one measured (`MAX,S32`, 2026-10-29) and six harvest groups that
  read the UR byte as a fourth register (`ATOMS.AND R4, [R7+UR4], R8` printed `ATOMS.AND R4, [R7], R8, R4` and
  did not re-encode); the four 0x98c junk groups of `ATOMS_R_ARI_R_R` and the mis-keyed `ATOMS_R_AURI_R`
  [EXCH] (it absorbed `ATOMS.INVALID10` words as `EXCH`) retired. `bug211` re-pinned: the `.64` word of the
  RZ-base AND form now prints the vendor text on sm120 (`@P0 ATOMS.AND.64 RZ, [UR8+0x14], R3`), the sm103a /
  sm100a tables keep the hole.
- **Nine harvest keys whose every probe word nvdisasm rejects retired** (`DADD_R_II_R`, `DMUL_R_R_R_II_?`,
  `DMUL_R_R_R_II_II_II_?`, `DMUL_R_R_R_R`, `MOV_R_UR_II_?`, `MOV_R_UR_II_II_?`, `MOV.64_R_UR_II_?`,
  `MOV.64_R_UR_II_II_?`, `MOV.64_R_UR_UR`; blackwell-isa `5222c58`): re-measured after the oracle correction,
  no witness among the 237 844 distinct words of the production census (every word decoded once per row for
  the count), no alias target, a measured sibling carries the real form. The audit's "every probe word
  illegal" class is 17 rows after the oracle correction (168 on 2026-11-05 — the race's artefact); the eight
  left are the documented `IMMA.SF.16832.U8.U8` hypothesis and rows whose canonical word decodes through
  another row with one illegal reuse-bit variant. **Audit at the pushed tables: 230 rows** (`T/audit/dyn14`;
  LEA, ATOMS and F2FP closed; nvdisasm-rejects-cubit-decodes 59 words).
- **BUG-485 — the barrier allocator has a WAW rule** (KNOWN_ISSUES A17's open remainder, NEEDS_OWNER 34).
  `raw_consumers` collected only the READERS of a variable-latency producer's destinations as waiters; an
  instruction that overwrote a still-live destination merely dropped it from the live set, so a dead load
  (never read before the register is rewritten by an ALU op, a load of another class or a load of another
  address stream) got no write barrier and the overwriter no wait — its asynchronous writeback could land
  after the new value. Now the overwriter is a waiter like a reader (ptxas waits the barrier there too);
  an unguarded one ends the scan on its path. `tests/bug485_waw_dead_load.rs` (5 pins; 3 red on the old
  allocator). Effect on the production sources (`T/t8/moe/cmp_prod_485b.log`): 97 of 99 byte-identical in
  `.text`; `sparse_mla_prefill_v41` (2 control words: the guarded `@P0 VIMNMX.S32 R18/R19, R2, RZ, !PT`
  overwriters of `LDC R18/R19` wait their barrier) and `mla_prefill_state2` (the same pattern + a
  recolouring) carry additional waits — the shipped cubins stay pinned; a regeneration of either carries
  the extra waits. Evidence recorded on the way (50 / 50 sites of the sm_120 census): a wait on a
  PREDICATED instruction is honoured whether or not the guard is true — ptxas puts no wait on the next
  unguarded reader behind `@P0 SHF … R10` of an `LDC R10` — so cubit's "a guarded first reader may be
  skipped" rule is conservative, not a hazard (left as is; relaxing it removes waits, needs an A/B).
- **`tools/audit_dynamic.py`: the nvdisasm scratch-file race fixed.** Two rows probing the same word in
  parallel shared `<word>.bin`; one unlinked the file the other was about to pass to nvdisasm, and the
  tool recorded the failure as "rejected". The 2026-11-04 record set had 386 such legal words (LDG 163,
  IMMA 32, SHF 28, LEA 18, …, F2FP 13); re-measured 2026-11-06 (`T/audit/dyn/words_in_fixed.jsonl`), the
  scratch name is unique per call and a failure that is not nvdisasm's own verdict raises. With the
  corrected oracle and this entry's rows the audit stands at **255 rows** with at least one defect
  (418 on the T-7 tables: 43 LEA rows gone, 120 of the rest are the "nvdisasm rejects, cubit decodes"
  class that the race had inflated to 474).

## Unreleased — 2026-11-05 (session B300 / coldface, reviewed and taken by T-7 2026-11-06) — `asm --driver-abi 12`: the CUDA-12 ELF identity for the 12.9 driver

- **KNOWN_ISSUES A14 fixed (pending silicon — measured 2026-11-06, see the T-9 entry: closed)**: `asm` writes the CUDA-13 ELF identity
  (`EI_OSABI 0x41`, `EI_ABIVERSION 8`, `e_flags 0x06_00_SS_fX`), which SIGSEGVs `cuModuleLoad` on
  the CUDA-12.9 driver (measured 2026-11-05 on rtx, driver 575.51.02; a garbage file fails cleanly
  with `CUDA_ERROR_INVALID_IMAGE`). `--driver-abi 12` rewrites the three header fields to the
  CUDA-12 convention (`EI_OSABI 0x33`, `EI_ABIVERSION 7`, `e_flags 0x00_SS_0A_SS` -- SM in [7:0] and
  [23:16], `0x5 | ('a' ? 0x8 : 0)` in [11:8]); the same bytes then load and run on 12.9 (specification
  `T/gpu/cubin12.py`). Default stays 13 -- today's cubins are byte-identical (frozen `asm -T` tests
  green). Applies to all three `asm` paths (template rebuild, standalone ELF build, directive format);
  `src/elf.rs::rewrite_driver_abi_12` carries the unit test. The 580.x drivers load both identities.
  Silicon re-verification of the emitted 12-identity on rtx: T/K (the measurement that motivated the
  feature used the Python rewrite, not this emitter).

## Unreleased — 2026-11-06 (session T-7: the scheduler's atomics, the shared footprint)

- **BUG-482 — the scheduler tracks the atomics' operands** (KNOWN_ISSUES A17, found 2026-11-05 by the
  NEEDS 28 silicon probe). `dest_regs` took operand 0 as every instruction's destination; on nvcc's shape
  `ATOMG.E.ADD.STRONG.GPU PT, R6, desc[UR4][R2.64], R7` — and every `ATOM* Pd, Rd, …` form — that is the
  predicate, so `Rd` had no producer, the write barrier the long-latency class requests was dropped as
  waiter-less, and a consumer of `Rd` read it before the atomic returned (test host, RTX PRO 6000 Server
  Edition: old values `0xac0799b5` / `0x9d0c99b5` / `0x8d059935` instead of `0x100`; correct with a
  hand-written `W2` / `B--2---`). `Rd` was also a false *source*, the address of `RED`/`REDG` (operand 0)
  was not a source at all, `.64` data operands were single registers, and the family's data registers
  had no WAR protection (ptxas tags every `ATOMS.MAX.S32 RZ, [R157+UR7+0x15100], R58` of the sparse-MLA
  kernels with a read barrier — 1 248 sites in the census). Now: on `ATOM`/`ATOMG`/`ATOMS` the first
  REGISTER operand is the destination (operand 1 behind a `Pd`; `RZ` = no result), spanning the access
  width (`.64`/`.S64`/`.U64`/`.F64`/`.F32x2`/`.F16x4` a pair, `.128`/`.F32x4`/`.F16x8` a quad), a real
  `Pn` destination is a result too, sources start after `Rd`, `RED`/`REDG` sources start at the address,
  data operands span the access width and are late-latched like a store's (read barrier, waited by the
  overwriter). Mirrors the "atom" role class of `reg_liveness.rs`. `tests/bug482_atom_pd_rd_dest.rs`
  (7 pins; 6 fail on the previous scheduler). Exposure: the 97 production SASS sources that assemble carry
  no atomics and re-assemble byte-identical in `.text`; frozen (`[CC]`-prefixed) kernels keep their control
  codes.
- **BUG-483 — `.nv.shared.<K>` is the declared footprint, not footprint + 0x400** (session K's finding of
  2026-11-05, `K/REPORT.md` §1.2). Since `a0e5438` (2026-08-24, b10 F-2) the ELF builder sized every
  kernel's shared section `.shared smem[N]` + 0x400, reading ptxas's output as a driver law. It is ptxas's
  LAYOUT: user shared data starts at window offset 0x400 behind a 1 KB system head, so `sh_size = user +
  0x400` follows (all 668 nvcc sm_120 census kernels have `sh_size >= 0x400`, exactly 0x400 without
  statics). The section size is the whole per-CTA static allocation — the driver adds nothing on top (K,
  test host GPU 0: 4 CTAs × 8 192 B fit the 32 KB carveout step, 4 × 9 216 B need the next one → smaller L1
  → the re-assembled L1-bound MC4/AFRAG MoE prefill kernels ran 1.4–2.0× slower than the shipped 2026-06
  cubins, `mc4_k4096_a32` 337 → 670 µs; with the section patched back to 8 192 the shipped time returns,
  `K/k1/smem_probe2.py`). The b10 PTX kernels had faulted in 2026-08 because the PTX path lays their data
  out at 0x400+ (`ptx_parse` shared layout) but declared only the user bytes — the fix landed one layer too
  low and every hand-written kernel, which addresses the window from 0, paid 1 KB per CTA. Now `.shared
  smem[N]` is the section size verbatim (as `disassemble --frozen` already reads it and `asm -T` already
  reproduces it), PT_LOAD RW memsz = footprint + 0x40, and the PTX path declares its 0x400-based footprint
  (`PtxKernel::shared_footprint` = head + aligned statics; the head alone for extern-only kernels, which
  previously declared nothing although their lowered addresses start at 0x400) — the b10 cubins are
  byte-identical to before. The 97 production sources re-assemble with `.nv.shared` = the shipped cubins'
  (8 192 / 7 168 / 4 096 / 3 072 / 1 024 / 32 768 / 40 960 / 45 376), `.text` unchanged.
  `tests/bug483_nv_shared_footprint.rs`; `b10_harness_fixes` F-2 and `merc_companions` re-pinned to the
  declared size.

- **BUG-484 — `HADD2.H1H1A Rd, Ra, Rb` assembles again, as the vendor's `HADD2 Rd, Ra.H1_H1, Rb`; the
  SM120 `HADD2` register form rebuilt from measurement** (session K's finding of 2026-11-05: the production
  kernels `exl3-wave-m8/k1_m8{,g}.sass` — 256 sites, built by cubit `5912400` — did not assemble on `main`).
  `H1H1A` was cubit's own 2026-08-08 mnemonic-suffix row (blackwell-isa `8f773da`, "Ra = H1_H1 baked into
  the mnemonic", added because the plain row then dropped the selector), retired at the O2 cut without an
  alias. nvdisasm 13.1 names the words `HADD2 Rn, Rn.H1_H1, Rn`; the spelling is now an INPUT alias in the
  parser (rewritten before encoding, never printed; `HADD2.H1H1A` with a non-register Ra is refused). Both
  kernels re-assemble to the shipped `.text` (`k1_m8` 923 / 923 words identical; `k1_m8g` 934 / 935 — the
  one difference is `ISETP … R24, RZ` written as the register form the source spells, where the 2026-06
  encoder minted the equivalent immediate `0x0` form). Measuring the form showed the plain row itself
  incomplete (`tools/probes/re_sm120_hadd2_sel.py`, 181 form + 36 lattice words): **blackwell-isa
  `ac04a77`** rebuilds `HADD2_R_R_R` with 12 measured groups — Ra selector [75:74], Rb [61:60] (0 natural,
  2 `.H0_H0`, 3 `.H1_H1`, 1 = `INVALID1` outside the rows), `-Ra` 72, `|Ra|` 73 (text-inert under `.F32`),
  `-Rb` 63, `|Rb|` 62, `.SAT` 77, `.F32` 78, `.FTZ` 80, `.BF16_V2` 85 — and retires the dotted twins
  `HADD2.F32_R_R_R` / `HADD2.BF16_V2_R_R_R` and five register-opcode junk rows (`HADD2_R_R_R_R`,
  `HADD2_R_R_R_II_?`, `HADD2_R_R_R_II_II_?`, `HADD2_R_R_II`, `HADD2_R_R_II_II_II_II_?`): before, a word
  with `|R5|` printed `HADD2 R9, R2, 0x7000, 0x5, 0, 0, UR0`, the `F32` group was a harvest sample with
  `-Ra`, `Rd = RZ`, `Rb.H0_H0` baked into `and_base`, and `BF16_V2` had no sign fields. The decoder's
  `.F32` bit-73 arm (`hadd2_f32_abs_inert`) now covers the register form. Keys 16 103 → 16 096, variants
  26 656 → 26 658; the BUG-261/265/266/274/276 pins that asserted the junk "keeper" row on sm120 are
  re-pinned (its witness decodes through `HFMA2_R_R_R_R` since the September HFMA2 closures; sm121a keeps
  the era row). `tests/bug484_hadd2_h1h1a_spelling.rs`, fixture `sm120_hadd2_sel_nvdisasm.jsonl`.

- **KNOWN_ISSUES A13 closed as documented: `CUBIT_SB_SHARE=1` stays opt-in.** Session K measured the policy
  on the production MoE set (2026-11-05, test host GPU 0): 84 / 84 kernels bit-identical to the shipped
  cubins and to the default re-assembly, deterministic; time-neutral (median +0.3 % at E=64, 0.0 % at E=8,
  range −6.9…+4.2 % on small kernels). The gain is for scoreboard-starved kernels (session V's sparse-MLA
  attention, 1.6×); flipping the default would re-schedule every cubit-assembled production kernel for no
  measured gain there. The README names the switch. **New A19:** with the BUG-483 size restored, the
  default scheduler is still +34…37 % (`mc4_k4096_a32`) / +58 % (`mc4_k6144_a32`) slower than the 2026-06
  `5912400` schedule on the MC4 MoE prefill kernels (34 read barriers where the shipped schedule set 75 —
  the fragment-register WAR protection; AFRAG and k2048 at or below the shipped time); the shipped cubins
  stay pinned, the frozen shipped schedules are the safe regeneration path and the oracle for the allocator.

- **Tables: the 64-bit-base twin of the plain `.EL` atomic** (blackwell-isa `582dfd8`, provenance
  `atomg-el-aruri64-2026-11-06`; `tools/probes/re_sm120_atomg_el_aruri64.py`, nvdisasm 13.1, 74 form + 8 lattice
  words, text-identical on `-b SM120` / `SM103` / `SM100`): `ATOMG.E.{ADD,OR}.EL.STRONG.GPU Pd, Rd,
  [Ra.64+URb(+off)], Rb` — the fields of the 2026-11-05 U32 rows with the width bit 63 set, bit 76 (the
  descriptor form) excluded; base 255 prints the degenerate `???255.64` glyph like the REDG twin (BUG-461,
  decode only). The U32 rows exclude bit 63 since 2026-11-05, so these words failed closed — the four
  `[R8.64+UR7(+-0x1)]` decode misses of the dynamic audit (`T/audit/dyn10`) decode and round-trip now
  (`tests/sm120_atomg_el_aruri64.rs`). Keys +2 per table (sm120 16 098, sm103a / sm100a 14 904), the
  claim_forbid census +2 per table (the BUG-461 REDG census now counts REDG keys only).

## Unreleased — 2026-11-05 (session T-6: BUG-041 doctrine lifted by the owner)

- **`ATOMG.E.<op>.EL.STRONG.GPU Pd, Rd, desc[URm][Rn.64], Rb` assembles** — the `.EL` descriptor-pair form
  (bits 76 + 63). It was a hard error since 2026-03 because the text silently minted the plain U32 word
  (`[Rn.U32+URm]`, bit 76 clear; `CUDA_ERROR_ILLEGAL_ADDRESS` on silicon) through a mis-keyed row; the
  wave-11 tables carry the real pair row, nvdisasm 13.0 / 13.3 / 13.4 render the word as written on the
  four models (coldface, `HANDOVER_TO_T6.md` §3: word `000fc200082ef10480000028053a79a8` →
  `ATOMG.E.ADD.EL.STRONG.GPU PT, R58, desc[UR4][R5.64], R40`), and the silicon probe of 2026-11-05 17:27Z
  (test host, RTX PRO 6000 Server Edition, driver 580; `atomg_el_pair` vs the nvcc pair `atomg_desc_ctl` and
  the plain `.EL` form `atomg_el_plain`, one thread each, `out` above 4 GiB) shows the pair form **executes
  through the 64-bit descriptor-pair address and returns the old value**, identical to the other two. Owner's
  decision 21:59 CET: the doctrine is lifted. The explicit guard `check_atom_el_desc64_bug041` (`44c9a4d`) is
  removed; the hazard stays pinned positively — `tests/bug041_atomg_el_desc.rs` asserts the minted word carries
  bits 63 + 76, is never the U32 word, and decodes back to the same text (also through the CLI); on sm_103a the
  pair rides the BUG-078 odd-base rule (`bug078` t3b). REDG has no `.EL` pair row on sm120 and stays a hard
  error. KNOWN_ISSUES A15 closed.

## Unreleased — 2026-11-05 (session T-6, item 2: session T-5's gate-2 measurement landed on the wave-11 tables)

Session T-5 measured these on `bb11659` and died before gating them; re-applied with the same probes on
blackwell-isa `377b507` (on top of the wave-11 tables), gated and pushed by T-6.

- **Tables: tcgen05 `LDTM`/`STTM` rebuilt from measurement on sm100a and sm103a** (blackwell-isa, provenance
  `ldtm-sttm-sm100-2026-11-05`; `tools/probes/re_sm100_ldtm_sttm.py`, nvdisasm 13.1 `-b SM100` / `-b SM103`,
  576 form + 80 lattice words, text-identical on both targets): `LDTM_R_II` and `STTM_II_R` carry 96 measured
  groups each (shape enum bits {87, 82, 81}, count `x2^n` at [85:83], `PACK16BIT` / `EXPAND16BIT` bit 80,
  8-bit register and UR fields with 255 = RZ / URZ, the 24-bit tmem offset at [63:40], bit 91 = frame). This
  closes KNOWN_ISSUES V5 (a): the five tcgen05 words of the 2026-11-03 B300 strict round trip — the
  `16dp32bit_t16_t31` x2 / x8 / x32 harvest rows had no UR field (`tmem[URZ+0x20]` re-encoded as
  `tmem[UR192+0x20]`) — now round-trip (`tests/sm100a_ldtm_sttm.rs`). Printer: the LDTM/STTM guard is
  **uniform** (`@UP0 LDTM …`, nvdisasm prints all 16 guard codes as `@UPn`), and `PACK16BIT` /
  `EXPAND16BIT` print after the count (`LDTM.16dp32bit_t16_t31.x8.PACK16BIT`). V5 (b)/(c) — a reuse bit
  on an immediate-source `UMOV`, the mode bit of `I2F.S16` — stay text-inert bits the strict path cannot
  carry (the frozen `!rsd` path does); documented, not fixed.
- **Tables: the SM120 `SHF` family rebuilt from measurement** (dynamic-audit batch 3, blackwell-isa
  provenance `shf-sm120-2026-11-05`; `tools/probes/re_sm120_shf.py`, 380 form + 78 lattice words): the 40
  dotted harvest keys (`SHF.L.U32_R_R_II_R`, `SHF.R.S32.HI_R_R_II_R_II_II_?`, …) are gone and the five forms
  — 0x219 `Rd, Ra, Rb, Rc`, 0x419 `Rd, Ra, Rc, imm32`, 0x819 `Rd, Ra, imm32, Rc`, 0xc19 `Rd, Ra, URb, Rc`,
  0xe19 `Rd, Ra, Rc, URb` — carry 32 measured modifier groups each (bit 73 unsigned, 74 32-bit, 75 `.W`,
  76 `.R`, 80 `.HI`). The decoder's prio-3 sign-window fallback no longer absorbs SHF words (bit 72 is
  text-inert; the b72 neighbour of `SHF.R.U32` printed as `SHF.R.W.U32 R2, -R4, …`). `tests/sm120_shf.rs`.
  Keys 16 143 → 16 103, variants 26 612 → 26 656 (on the wave-11 tables; T-5 measured the family on
  `bb11659`, the rows are re-applied unchanged). Audit replay of the complete 2026-11-04 word set at this
  tree (`T/audit/dyn10`): **463 → 423 rows** with at least one defect (444 after wave 11 alone; SHF 13 → 1 —
  the one left is a reuse-bit variant nvdisasm refuses on the UR form); the production census is unchanged
  (session report part 6).
- **`stallfix` v4 for SM120** (blackwell-isa `377b507`): `guard_d0_forbid` false, `floor_guard_d0` 13,
  `cap_stall` 15, `legacy_stall_risk_from` 15. Harness v4 (T-5, 2026-11-05, `rtx` = 2× RTX 5090 / GB202, 98
  kernels; the `guard` path swept to S15 and a new `guardbra` path `ISETP → @P BRA`): S12 still wrong
  (618 880 / 655 360 threads), S13 / S14 / S15 clean, on the data consumer and on the guarded branch alike.
  The v3 sweep had ended at S11 and called the site a violation, which refused session V's silicon-validated
  kernel (S14 at its 7 guard-d0 sites) and cubit's own `schedule()` output (S14 before `@P BRA`).
  `tests/stallfix_sm120.rs`: `guard_d0_is_raised_to_13_on_sm120`. The RTX PRO 6000 confirmation of the
  S13 point is still owed (NEEDS_OWNER 24); every other floor agreed on both SKUs field by field.
- `docs/SM120_STALLFIX_PLAN.md` §4 carries the v4 reading; `tools/probes/README.md` lists the two probes.

## Unreleased — 2026-11-05 (session T-6: wave 11 merged onto main, the suite green again)

Another agent ("coldface", B300 host) moved both public `main`s on 2026-11-05: blackwell-isa `e99598a`
(wave 11, the "lane October stack": +1 285 310 / −63 555 table lines, see its CHANGELOG) and cubit
`f452227` + `9ff63c8` (the lane's engine arms BUG-479b / 495 / 496 / 458b / 458c / 505b / 512 / 518 / 493 /
051, tables re-vendored from `e99598a`, tests `wave11_fmnmx3_f32_imm.rs`, `wave11_idp_type_law.rs`), gated
by the lane's census (sm120 238 848 / 238 848, deep_gemm 56 248 / 56 248) but **not by `cargo test`**.
`1312d44` merges that `main` with session T-5's `ed4d316` (no conflicts; T's commits touch only
`src/scheduling_pass.rs`). On the merged tree the suite was red; this entry is the triage.

- **Wave 11 arms, as merged (from the lane's commit messages; measured on nvdisasm 13.3 / silicon by the
  lane):** `claim_forbid` evaluated on the full 128-bit word (BUG-512/518: exclusions above bit 96 were
  inert under `code_clean`); IDP excluded from the decoder's ghost-sign synthesis (b72 printed a ghost
  `-R15`); F2FP ghost-sign suppression per bit, `UNPACK_B` 4-operand junk collapsed to the vendor 2-operand
  form, `MERGE_C` `.H1` selector (b72), the five `PACK_AB_P_R_R_R` keys' `PT` destination elided (BUG-458b/c);
  VIADD `|R|` ghost suppressed (BUG-505b); `ENDCOLLECTIVE` trailing `PT` elided (BUG-495); the sm120/sm121
  `WARPSYNC.COLLECTIVE [P,] Rn, <target>` 8-bit target law (target = addr + 0x10 + (byte2 << 2), BUG-496)
  with the `ALL.COLLECTIVE` form kept on the dword-split layout (`9ff63c8`); `FMNMX3` immediates parsed as
  f32 (the harvest key baked 0x3f800000 and routed the text into a 6-bit field).
- **ATOMG `.EL` plain form — "our pin was wrong" (`tests/b4fill2_rows.rs`, `bug041`, `bug078` t3,
  `bug080` t4):** the sm103a / sm100a era keys `ATOMG.E.{ADD,OR}.EL.STRONG.GPU_P_R_dARI_R` keyed the plain
  `[Ra.U32+URb(+off)]` word (bit 76 clear) as a 64-bit descriptor form, so cubit printed
  `desc[UR6][RZ.64]` for a word nvdisasm 13.1 reads as `[RZ.U32+UR6]` on SM103 / SM120 / SM100 alike, and
  the era text `desc[URm][Rn.64]` + `.EL` minted the plain word — the BUG-041 downcast kept alive on
  sm103a as "era fixed points". Wave 11 carries the real `.EL` descriptor rows (`ATOMG_P_R_dARI_R`, bits
  76 + 63 set), so the era text now mints the faithful pair word and the mis-keyed text re-encoded to a
  different word. Measured (`tools/probes/re_sm120_atomg_el_aruri.py`, 98 form + 25 lattice words on each
  of `-b SM120` / `SM103` / `SM100`, text-identical): the rows are rebuilt as `…_P_R_ARURI_R` on the three
  tables (blackwell-isa, provenance `atomg-el-aruri-2026-11-05`): Pd [83:81], Rd, Ra, Rb, 8-bit URb
  [71:64], **signed 23-bit offset [62:40]** (the sm120 rows had a 24-bit field that swallowed the width
  bit 63 — `+-0x10` minted the `.64` word — a 6-bit UR field and no Pd field); bit 63 (address width) and
  bit 76 (descriptor) are `claim_forbid` so the decoder's broad operand-window match cannot claim the
  `[Ra.64+URb]` word. Printer: the 23-bit window at [62:40] prints the vendor's `+-0x…` glyph. Tests:
  `tests/sm120_atomg_el_aruri.rs` (the fixture replayed on the three tables, lattice fail-closed); the
  pins of `b4fill2`, `bug078` t3 and `bug080` t4 re-spelled with the vendor's text for the same words.
  **BUG-041 doctrine unchanged** (owner decision pending at the time, NEEDS_OWNER 28 — lifted 2026-11-05, see the T-7 entry): `.EL` + `desc[URm][Rn.64]` stays
  a hard error. The wave-11 rows would mint the real pair word (bits 63 + 76, rendered by nvdisasm as
  written, never executed), so the refusal no longer falls out of the tables — it is an explicit encoder
  guard now (`check_atom_el_desc64_bug041`, `CUBIT_DISABLE_ERRATA=1` lifts it for RE; `bug041` unchanged,
  `bug078` t3b). **BUG-078:** the `.EL` text exemption is gone (it assumed the text could only mint the
  plain word); the plain `.EL` form (`[Rn.U32+URm]`, an Addr operand) was never subject to the rule. REDG
  keeps the BUG-454 era-glyph fallback (`PT, desc[..]` → plain word).
- **The other agent's own fixes of the same red suite, reviewed and taken:** coldface fixed 47 of its 49
  red tests on its branch `wave-11/integration` (six commits after `9ff63c8`, cherry-picked here with their
  authorship: `165b986b` behavioural pins, `40a91c13` / `c646cad5` / `eca1fe84` census counters, variant
  snapshots and table digests, `b12b226e` / `3eab74e2` printer arm + the t195_4 / t199_3 / t199_7 pins).
  Independent check (T-6, nvdisasm 13.1): the t195_4 / t199_3 / t199_7 / t373_1 / t476 verdicts agree
  with ours; the counter re-pins are taken with the values of the final tree (two more `claim_forbid`
  rows per table from the ATOMG rows, canonical `2eed3ac`, sm120 digest `d756d8c7…`); their `bug078` t3 /
  `bug080` t4 re-pins (the `.EL` descriptor text → pair word) are replaced by the vendor-text pins above
  (they contradict the BUG-041 doctrine and left the sm103a decode text wrong); their ATOM printer arm
  (CONSTANT < scope < PRIVATE) is superseded by the family arm measured on the whole lattice (it left
  `.64.EF`, `.EF.MMIO.S32`, `.CONSTANT.EF.VC` out of order). Per-test comparison: session report part 6.

## Unreleased — 2026-11-05 (session T-5: session V's scheduler fixes integrated)

Session V (the sparse-MLA prefill SASS kernel, 2026-11-04) found three defects in the auto-scheduler
that every cubit kernel with if/else arms, a barrier followed by a shared-memory access, or registers
above R127 was exposed to; earlier kernels were protected by accidental overflow drains. V's two commits
(`b17895d`, `1f1a998` on `53e9ed8`) are cherry-picked verbatim, then renumbered: V reported them as
"BUG-421/422", numbers that `tests/bug421422_ldsm_enum_s16.rs` already owns.

- **BUG-478 — the barrier allocator follows forward control flow** (`reallocate_barriers`):
  `raw_consumers` / `war_overwriter` scanned program order linearly, so after an unconditional
  `BRA join` closing an if/else arm the scan walked into the other (dead) arm and took its first
  match as the waiter, and a guarded forward branch did not fork the scan (the taken arm's first
  consumer never waited). Silicon symptom (sm_120, 1 CTA/SM): the fp8 dequant arm's last
  `STS.128 …, R8` was "waited" by an instruction of the fp4 arm; the join's `IADD3 R11` clobbered the
  store data → nondeterministic wrong KV rows in ~1 % of the tokens. Now: path-following scans
  (`FlowInfo`: unconditional forward branch = continue at the target, guarded forward branch = fork,
  first consumer / overwriter on every path, `seen` sets bound the walk on diamonds and joins) with
  V's refinements — predicate knowledge along a path (`@!P5 BRA a` … `@!P5 BRA b` is one path, not
  four), a load's address latch is released by its own unguarded RAW waiter, loop-carried
  consumers / overwriters only when a path reaches an enclosing back-edge with the operand pending.
  Maintainer refinement (T-5): a path that leaves a loop through a guarded forward jump resumes at
  the jump target, not at the loop-exit fall-through (pre-fix a consumer at the target never waited
  when the fall-through exit code read the register first; `t478_6`). Tests
  `tests/bug478_fwd_branch_join_barriers.rs` (6), `bug342` / `bug347` fixtures made consumer-guarded so
  their wrap-WAR pins stay real hazards. `CUBIT_BUG478_LEGACY=<bits>` restores the pre-refinement
  behaviours for bisection.
- **BUG-479 — `BAR.SYNC` stall floor 6**: `BAR.SYNC` / `BAR.RED` block deferred; a shared-memory
  access issued within 5 cycles of the barrier slips past it (silicon: the softmax cross-warp
  reduction `STS; BAR.SYNC; LDS ×8` wrong in ~40 % of the tokens at S01..S05, exact at S06; ptxas
  never goes below 6). `schedule()` had no floor for `BAR` (the `main.rs` re-injection comment promised
  "BAR=6" without anything computing it) → S01 in every cubit kernel; `LATENCY_BAR_SYNC = 6` now
  reaches the bytes through the static-control re-injection. Frozen (`[CC]`-prefixed) barriers are
  untouched, so the census / frozen round trips are unchanged by construction. Tests
  `tests/bug479_bar_sync_stall_floor.rs`.
- **`CUBIT_SB_SHARE=1` — scoreboard-sharing colouring policy (opt-in)**: scoreboards are counters;
  ptxas puts several in-flight loads on one and waits once. Under the knob a use that finds no free
  scoreboard shares the busiest one instead of draining its setter (the drain serialised a 16-load
  register prefetch), long uses (span > `CUBIT_SB_LONG`, default 256) are confined to the top two
  scoreboards, far WAR uses are released early (`CUBIT_RB_EARLY`, default 64 walked instructions).
  Effect on V's kernel: 1.09–1.13× → 0.66–0.72× of the ptxas reference, bits unchanged. **Stays
  opt-in** (see `docs/KNOWN_ISSUES.md` A13 for the measurement on the production kernels and what a
  default change needs).
- **BUG-480 — the scheduler now tracks R128–R254** (V's "BUG gpr128"): registers were keyed as
  `(uniform, u8)` with vector predicates at `128 + n`, so every GPR ≥ R128 was taken for a
  predicate — a load into R128+ got no scoreboard, a store with data in R128+ no read barrier, and a
  write to R128..R134 "redefined" P0..P6 for the predicate-latency model (V kept its kernel in R0–R125
  because of it). Predicates now live at `PRED_KEY + n` in a `u16` key space; the R128+ kernel and its
  R<128 twin schedule identically (`tests/bug480_sched_gpr128.rs`).
- V's kernel build (`vllm-moet tools/dsv41_sm120/sparse_mla_sass/build_sparse_mla_sass.sh`) reproduces
  the validated cubin **byte for byte** from this tree (2 663 words; checked 2026-11-05).
## Unreleased — 2026-11-04 (session T-4)

- **SM121a text parity to 100 %** (blackwell-isa `bb11659`, owner decision NEEDS_OWNER 17):
  the 60 remaining GB10-census text differences (`docs/KNOWN_ISSUES.md` V3) are closed. Table side
  (`blackwell-isa-internal/tools/t4_sm121a_parity.py`, SM121a is delta-driven vs SM120): the measured
  SM120 rows adopted for `R2P`, `IMNMX`, `SEL.64` (its 33-bit immediate → `-0x1`), `REDUX` (the
  duplicate op=0 `.AND` group gone), `BAR` (the era rows that baked a spurious second immediate
  replaced by SM120's per-form keys), `DEPBAR` (the `SBn` token restored); the one SM121a-only harvest
  row `UIMNMX.U64` immediate form rebuilt from the SM120 register-form layout. Printer side (shared
  with SM120): `ATOMS`/`ARRIVES` `[Rm+URn(+off)]` glyph now fires for the whole sm_120 encoding family
  (`table::is_sm120_encoding_family`, which includes sm_121a — it was gated on sm_120 only, so SM121a
  rendered the descriptor form `desc[UR][R.64]`); the `F2IP` modifier order (`.U8.F32.TRUNC.NTZ`, same
  law as F2I); the `IMMA` `.ROW`/`.COL` matrix-layout print on the A/B operands (the layout bits are
  baked ROW/COL in `and_base`, so the parser already re-encodes the identical word). Parity on the 373
  recorded mismatch words: **372 / 373** — the residue is `LEPC` (a PC-relative target the isolated-word
  census renders at address 0; byte-identical to the vendor in a full disassembly). Confirmed by the
  full GB10 census re-run at this revision (`gx4`, 2026-11-05: 91 927 / 91 927 decode, 1 text
  mismatch = `LEPC`; the sm_120 half 0 text mismatches). Test
  `tests/sm121a_parity_20261104.rs` + fixture; SM121a 23 823 → 23 825 forms / 26 380 → 26 381 variants
  (the census tests re-pinned to blackwell-isa `bb11659`).
- **SM120 `stallfix` r2ur floor measured** (silicon v3, 2026-11-04, 4× RTX PRO 6000 Server Edition):
  `floor_r2ur_d0` 11 → **4** (== `floor_global`). Harness v3 r2ur kernels with warp-uniform inputs:
  `model_r2ur` PASS, 26 floors PASS on every path (R2UR broadcasts one lane; the v2 model that summed
  per-thread values was wrong). `tests/stallfix_sm120.rs` re-pinned; `docs/KNOWN_ISSUES.md` A3 closed
  in full. The register-shadow law (A1) was re-confirmed on the same run (regcount 64 and 128 → 715),
  the LDC-bound loop passed 4/4 (A10); the LDSM FP4 fragment was executed (A3/T6, layout recorded).
- **The four blackwell-isa HTML references** regenerated with the merged `export_html.py` (origin
  lineage + the ported measured control-word layout / per-variant provenance / date·revision·SHA header;
  NEEDS_OWNER 14). `blackwell-isa-internal` merged onto origin (`1c7c4c2`, no force push).

## Unreleased — 2026-11-04

- **Tables vendored as gzip**: `tables/<arch>.json.gz` (0.5–0.9 MB each) replace the 38–59 MB
  plain files in git; `tables/SOURCE.json` still pins the SHA-256 of the decompressed JSON. The
  loader (`cubit::table::read_table_bytes` / `read_table_text`) serves `tables/sm120.json` from
  the plain file when one exists and from the `.gz` twin otherwise (30 ms), the CLI, the Python
  bindings, the tests (54 files that opened the JSON directly now go through it) and the Python
  tools (`tools/tablefile.py`) all use it; the bundled SM120 table is `include_bytes!` of the gz
  (binary 54 → 8 MB). `tools/sync_table.py` writes the gz (deterministic, mtime 0), `--check`
  decompresses and compares and rejects a stale unpacked copy, `--unpack` writes the plain JSON
  (git-ignored) for people who want it. New dependency `flate2`.
- **Silicon results of 2026-11-03** (4x NVIDIA RTX PRO 6000 Server Edition, cubit-assembled probes;
  README "SM120 laws measured on silicon"): **BUG-008** — even c reads the pair c:c+1, the PT form
  is the same, RZ zero-extends, an odd c faults (715): the encoder refuses an odd c with the
  measurement in the message (an odd destination stays a warning; `CUBIT_DISABLE_ERRATA` for RE).
  **BUG-040/075** confirmed at 64 and 128 with both controls. **BUG-362a** — `F2I` with reuse bits
  executes with the plain result; the decoder's ~130-row fail-closed arm is removed, the words
  decode (the source slot's bit prints `.reuse` and re-encodes), the fixture records the silicon
  verdict per word. **HMUL2** packed immediates 4/4. **`stallfix` for SM120**: 23 measured floors →
  rules v3 in `tables/sm120.json` (`floor_pcarry_d0/d1`, `guard_d0_forbid`, `floor_guard_d1`,
  `floor_urpath_d1`, `floor_xread_d1/d2`, `floor_uguard_d2` are new keys, all defaulting to "no
  rule" so the sm_103a v2 section is unchanged; a predicate producer directly followed by its `@P`
  guard consumer is a violation on SM120; R2UR boundaries raise to the cap until the corrected
  `r2ur` kernel runs); the harness lives in `tools/stallfloor/`; `tests/stallfix_sm120.rs`;
  `docs/SM120_STALLFIX_PLAN.md` §4. `SEL`/`FSEL`/`DSEL` read their trailing predicate in the
  Strict predicate-transfer mode.
- **Tables: era keys retired** (blackwell-isa 2026-11-04): the 20 SM120 keys with a glued predicate
  token in the mnemonic (`QMMA.16816.F16.E4M3.E4M3_P0_R_R_R_R`, `F2IP.U8.F32_P2_…`, `DMMA.8x8x4_P5_…`,
  `S2R_P0_R_L`, `MOV_P0_R_II`, …; 10 of them in sm121a) are `_meta.key_aliases` of the plain keys —
  the loader resolves an alias as an encoder-visible, decoder-invisible copy, so `bug280`/`bug340`
  and old text keep working while the decoder never prints a glued mnemonic. The DMMA.8x8x4 and
  F2FP.F16.F32.PACK_AB plain rows gained their guard field (and PACK_AB the text-inert [71:64])
  by probe; `MOV_P0`/`PLOP3.LUT_P1` had claimed UMOV/UPLOP3 words. Test
  `tests/sm120_era_keys_20261104.rs` + fixture.
- **Tables: undocumented forms stay and are marked** (owner's decision): the E3M4 block-scaled MMA
  rows (22; 11 dense combinations executed on RTX PRO 6000), the tcgen05 kinds the SM120 silicon
  runs (UTCHMMA/UTCIMMA/UTCQMMA.1CTA on RTX 5090, UTCATOMSWS) and FFMA2 carry a `_src` whose
  provenance says `nvdisasm_sm120: "no text"`; `tools/audit_dynamic.py` classifies their words as
  `vendor_unknown` (never a defect). Audit state replayed against this tree: 483 → **463 rows**
  (`docs/KNOWN_ISSUES.md` T1).
- **Printer / decoder**: `F2FP.SATFINITE…` modifier order; F2FP excluded from the sign-window
  fallback (bits 73/74/82/83 are rejected by nvdisasm, 79–81 are `???n`); the F2FP PACK_AB lattice
  recorded in the era-keys fixture.
- **Validation claims**: SM121a re-run on the GB10 host `gx4` (2026-11-04): 91 927 / 91 927 words
  decode, text parity 99.59 % (373 differences in 17 keys — the 2026-09 "0 differences" does not
  reproduce for text parity; KNOWN_ISSUES V3); the same corpus's sm_120 half revealed 97 `LDL.64
  [R+UR+imm]` decode holes and a `MUFU` UR-form function field — fixed below.
- **Tables: GB10-census follow-up** (blackwell-isa `15caf70`): `LDL_R_ARURI` (`LDL[.size][.LU] Rd,
  [Ra+URb+imm]`, 14 groups, 351 probe words; the printer prints the plain `[R+UR+imm]` sum for LDL/STL
  like LDS/STS instead of a fabricated `desc[UR][R.64+off]`), `MUFU_R_UR` rebuilt (10 functions × the
  half types they take, abs/neg on the UR operand, 494 words; four harvest rows had decoded EX2 as
  LG2 and RSQ as RCP / RCP64H; `MUFU.<fn>.F16` order; MUFU excluded from the sign-window fallback),
  `F2F.F64.F32_R_R` / `F2F.F32.F64_R_R` rebuilt on SM120 and SM121a (the sm121a rows had their
  register fields one bit off and the `F2F_R_R` harvest group swallowed 217 census words with the
  wrong type order; on SM120 that group assembled `F2F.F32.F64 R8, |R15|` without the abs), and
  **nvdisasm's `IMAD.MOV` / `.IADD` / `.SHL` display law** measured on 144 words (`.MOV` when a = RZ,
  b = RZ, b = 0, or b = 1 with c = RZ; `.IADD` when b = 1 and c is a register; `.SHL` when b is a
  power of two in 2..2^30 and c = RZ; never with a UR c): the printer derives the name, the encoder
  accepts an alias only in that shape, the seven alias-named harvest groups (which had put the Ra
  token on the Rb field: `IMAD.MOV.U32 R4, RZ, R14, 0x10` printed as `R4, R14, R14, 0x10`) are gone
  and every four-operand form has a `U32` twin. Probes `tools/probes/re_sm120_{ldl_aruri,mufu_ur,
  imad_alias}.py`, tests `sm120_ldl_aruri`, `sm120_mufu_ur`, `sm120_f2f_pair_20261104`,
  `sm120_imad_alias`. SM120: 16 107 forms / 20 894 variants.
- NaN immediates: the display print keeps the lossless payload (decision recorded in KNOWN_ISSUES A8).

## 2026-11-03 (`6392786`, after `v0.2.0`)

- **Tables: hygiene pass** (blackwell-isa `64eaa21`): the control-code bits [127:105] every harvest
  template still baked (880 SM120 / 1 670 SM103a / 1 674 SM100a / 546 SM121a variants) are cleared
  and the 43 + 17 + 17 + 52 entries without `base_op` / `operand_sig` carry them. No decode or
  encode change: census 1 811 600 / 1 811 600 identical per cubin (166 cubins), 157 / 157 cubins
  byte-identical through `disassemble --frozen → asm -T`. `tools/sync_table.py`'s baked-control
  ratchet is zero for every table now.
- **Tables: dynamic-audit batch 1** (blackwell-isa `6619782`, SM120): LDGSTS shared-address base
  field 9 → 8 bits (70 rows; `[R5+0x10]` printed as `[R261+0x10]`), the text-inert `reuse` field
  removed from 13 LDC/LDCU rows, 22 harvest rows removed whose words nvdisasm names as other
  instructions (FSETP → P2R.B3, F2FP ↔ HMMA, LOP3.LUT → SEL, QMMA → MOVM, the HMMA `_P0_`
  mnemonics); 16 126 forms / 20 883 variants; census identical. Fixture
  `tests/fixtures/sm120_audit_20261103_nvdisasm.jsonl`, test `tests/sm120_audit_20261103.rs`.
  Audit state: 1 977 flagged rows (2026-11-02) → 483 (`docs/KNOWN_ISSUES.md` T1 lists the
  remaining families); `tools/audit_dynamic.py --replay` re-scores an earlier run's words and
  nvdisasm texts against the current table, and compares the display print with the vendor while
  re-encoding the lossless print.
- **Printer**: the lossless print spells the U32 twin of a UR-indexed global address with an RZ
  base as `[RZ.U32+URm(+off)]` (the display print keeps the vendor's `[URm(+off)]`, which the
  assembler mints as the .64 twin); `BRA.U.ANY` (was `BRA.ANY.U`).
- **ELF: `a`-variant e_flags were parsed as sm_10** (`0x0600_640a`: the low byte 0x0a failed the
  `< 10` flag-byte test). Every cubin assembled with `sm100a.json` carried `.note.nv.cuinfo` SM byte
  0x0a, the legacy `.nv.compat` blob and the non-sm_100 Mercury variant, and the table could not be
  used on real sm_100 cubins without `--allow-arch-mismatch`. Fixed (`parse_sm_version`: any low
  byte below 0x10 is a flag byte); `tests/encoding.rs::ef_flags_arch_detection` pins the variants.
  Found re-verifying the SM100a corpus on cold-face-bounces-fin-02 (KNOWN_ISSUES A11).
- **BUG-040/075 WARN** is suppressed for kernels that reconfigure their register budget
  (`USETMAXREG`); the law itself is confirmed on sm_120 silicon (KNOWN_ISSUES A1).
- **BUG-362a, two text oracles**: the 30 reuse-armed F2I TRUNC lattice words are refused by
  nvdisasm 13.1 and 13.3 alike (`TABLES_opex_0` undefined value = the reuse/yield byte);
  fixture `tests/fixtures/sm120_f2i_reuse_362a_nvdisasm.jsonl`, test
  `tests/sm120_f2i_reuse_362a.rs`; the decoder stays fail-closed until the silicon probe
  (`T/gpu/kernels/f2i_reuse_362a_b{122,123,124}`) answers (KNOWN_ISSUES A12).
- **Validation claims re-run on the B300 host** (cold-face-bounces-fin-02, 2026-11-03): SM103a
  publish corpus 177 / 177 and SM100a 151 / 151 cubins byte-identical through `--frozen → asm -T`,
  strict 85 646 / 85 792 words; SM100a archive 99.924 % exact-minus-schedule over 20 024 512
  instructions (gate 99.90 PASS). The GB10 corpus is not on that host (README, KNOWN_ISSUES V1–V3).

## 0.2.0 — 2026-11-03 (tag `v0.2.0`)

**History rewritten on 2026-11-03 — clones made before that date must be re-cloned.** The committed
Cargo build directory `tests/target-suite/` (458 files, 195 MB, commit `07b331b` of 2026-09-05) was
removed from the whole history with `git filter-repo --path tests/target-suite --invert-paths
--preserve-commit-hashes`; 461 commits stay 461, every commit message, author and date is unchanged,
the tree at `main` is identical, 18 commits from `07b331b` onwards have new ids (`fd11931` → `cd88768`,
`0d51705` → `02c1b30`, `c2d83a5` → `d7413e6`, `accd984` → `fc18522`; the ids quoted in older entries
below and in commit messages are the pre-rewrite ids). Pack size 56.5 MB → 12.6 MB. `main` was
force-pushed once, with the owner's sanction; no other branch exists on the public remote.

GPU results of the 2026-11-02 night window (RTX 5090, cubit-assembled probe kernels): the packed
HMUL2 immediates behave as the register form (4/4 PASS: identity, negation, `.H1_H1` broadcast), a loop
with an LDC-loaded bound iterates exactly n times (4/4), standalone cubins launch; a kernel declared
at regcount 64 touching R62/R63 and one at regcount 128 touching R126/R127 both fault with
`CUDA_ERROR_ILLEGAL_INSTRUCTION` (715) while R60/R61 at 64 work — **the BUG-040/075 shadow law is
confirmed at 64 and 128**. The "nvcc contradicts it" note of 2026-11-02 was wrong: FlashInfer's
`sparse_mla_streaming_dsv4_nvfp4` kernels use `USETMAXREG.TRY_ALLOC.CTAPOOL 0xd8` (register
reconfiguration, `EIATTR_REG_RECONFIG`), so their text legitimately uses registers above the launch
regcount 128 (up to R213). The BUG-008 probe (one kernel with four IMAD.WIDE variants incl. an odd
pair base R7) also faulted with 715 — consistent with "an odd pair base is illegal", but the four
variants are split into separate kernels for the next window before that is recorded as measured.


Quality session over the whole public face (cubit + blackwell-isa); every change below was gated by
`tools/sync_table.py` (vendoring + the full suite), `cargo clippy --release -- -D warnings` on the
host (1.95.0) and CI (1.99.1) toolchains, the strict census over the production kernel set and the
strict round trip of the project's own kernels.

### ISA table: SM120 census at 100 %
- Vendored blackwell-isa `77a3dfa`: `HMUL2_R_R_FI_FI` (packed-immediate multiply, 12 664 census
  words), `LDSM_R_ARI` FP4/FP6 unpacking loads (`U4x16P64TO8` / `U6x16P32TO8`, 576 words),
  `PRMT_R_R_UR_R` (uniform selector, 544), `ARRIVES_ARURI` (`ARRIVES.LDGSTSBAR.64[.ARVCNT]`, 297),
  `UTMASTG` 1D/2D/4D/5D (36). Each measured with nvdisasm 13.1 (`tools/probes/re_sm120_*.py`,
  fixtures `tests/fixtures/sm120_*_nvdisasm.jsonl`, tests `tests/sm120_*.rs`). The strict census of
  the 169 production cubins (1 811 600 instructions: FlashInfer sparse-MLA, CAKE DSV4.1, MXFP8
  GEMM, b12x MoE, DeepGEMM) is now **1 811 600 / 1 811 600** (was 1 797 483).
- Printer: `LDSM.U4x16P64TO8.M816.2` / `ARRIVES.LDGSTSBAR.64.ARVCNT` modifier order; ARRIVES
  prints the `[URn(+off)]` / `[Rm+URn(+off)]` address like ATOMS. Decoder: ARRIVES and PRMT are
  excluded from the sign-window fallback (a PRMT neighbour with bit 63 set used to decode as an
  arbitrary `.RC16` mode).
- Table metadata: `_meta.provenance` (legend, every `_src` tag documented with tool/test, the former
  loose `_meta.bugNNN` notes under `history`); `tools/sync_table.py --validate-only` enforces it and
  rejects undocumented top-level records.

### Table audit (static + nvdisasm cross-check)
- `tools/audit_table.py` over `sm120.json` (20 905 variants, 1 565 with `_src`): 6 410 operand bytes
  baked into `and_base` without a field (4 316 in the immediate window), 1 223 fields addressing an
  operand token the key does not have, 994 `reg`/`ureg` fields off the standard slots, 257
  immediate-bearing keys without an immediate field, 1 462 masks narrower than their fields,
  14 634 same-opcode row pairs separated only by the decoder's tiebreak (10 438 on opcode 0x97e).
  Output: `static_findings.jsonl` (session `T/audit/`).
- `tools/audit_dynamic.py` + `examples/audit_words.rs`: 88 388 probe words over the 6 000 flagged
  rows (canonical word + each field at its boundary values), nvdisasm 13.1 vs cubit decode + print
  + re-encode: 51 526 identical and bit-exact, 27 855 decoded through a sibling row with the same
  text, 437 rejected by both; **1 977 rows with at least one defect**: 6 288 text mismatches (3 584
  HSETP2 / 144 ISETP / 247 F2FP modifier order — fixed in the printer below; 906 LDGSTS words whose
  9-bit base field prints `R261`; LEA.HI.X rows dropping the trailing predicate; `F2FP_R_R
  BF16,F32,PACK_AB` missing its UR operand; `BRA.DIV URZ`/`BRA.CONV` glyphs; ATOMG `.64` address
  width), 1 403 re-encode mismatches (1 129 `LDG … ELL2.256` rows with an RZ base), 671 words of 194
  rows that nvdisasm rejects but cubit decodes (`LDG … CONSTANT.SM.PRIVATE`, `MOV.64_R_UR_II_?`,
  ATOMG CAS with a real output predicate, IMMA/UTC* field values), 208 words of 27 rows whose own
  canonical word cubit cannot decode (FSETP rows whose word nvdisasm names FSEL/P2R; F2I with reuse
  bits — accepted by nvdisasm 13.1, rejected by cubit per the 13.3.73 measurement of BUG-362a).
  None of these rows is reached by the production census; the list is `docs/KNOWN_ISSUES.md` T1 and
  the per-row data is in the session's `T/audit/dyn/`.
- Printer: `HSETP2.<cmp>.H_AND.FTZ.<bool>`, `ISETP.T.<width>.<bool>`, `F2FP.RELU.<types>` now follow
  nvdisasm's order (3 975 of the mismatching probe words).

### Assembler path for whole-cubin reassembly (`disassemble --frozen` → `asm -T`)
- `.param` declarations reproduce `EIATTR_KPARAM_INFO` exactly: new type `b8[N]` for by-value
  aggregates, per-parameter `offset=` / `space=` / `logalign=` attributes, `CBANK_PARAM_SIZE` as the
  unrounded end of the last parameter (768 census kernels measured). `--frozen` writes them;
  `asm -T` / `--eiattr-from` compare every parameter with the reference and print the declared vs
  recorded layout and the declarations to use (previously: an 8-byte `.param u64` for a 112-byte
  struct and a one-line refusal).
- New directive `.regcount N`: the exact `EIATTR_REGCOUNT` (ptxas records the highest register
  touched + 3, unrounded; cubit's `.reg`-derived count rounds to 8). `--frozen` writes it; on a
  template rebuild whose instruction payload changed, the register-count floor is the `.entry`'s
  own count (never the byte-lane guess), the rebuild **refuses** a count that moves the kernel to
  another allocation class (units of 8 registers per thread; e.g. 128 → 136 = 16 → 15 resident
  warps per SM) unless `--allow-regcount-change`, and the effective `EIATTR_REGCOUNT in cubin` is
  printed after the write.
- EIATTR: identifiers corrected against `cuobjdump` (0x05 MAX_THREADS, 0x0a PARAM_CBANK, 0x12
  MIN_STACK_SIZE, 0x17 KPARAM_INFO, 0x1e CRS_STACK_SIZE, 0x36 SW_WAR, 0x4a VRC_CTA_INIT_COUNT, 0x4c
  NUM_BARRIERS, …); fmt byte 3 is a 16-bit value (`CBANK_PARAM_SIZE` 0x300 of the DeepGEMM MQA
  kernels was read and written as 0); the global `.nv.info` REGCOUNT / FRAME_SIZE records are now
  attributed to the kernel by symbol index (a multi-kernel cubin handed every kernel the last
  record's value).
- New `tools/asm_roundtrip.py`: frozen → `asm -T` → byte comparison with a per-section explanation
  (`.text` words, EIATTR records, Mercury, string tables), `__raw__` words counted. Result at this
  revision: **157 / 157** code-bearing census cubins and the project's own kernels (`v5_final`,
  `v6_retile`, spec B) byte-identical.
- BUG-008 (`IMAD.WIDE` with a register c): the even-register pair idiom nvcc emits (`Rd:Rd+1 =
  Ra*Rb + Rc:Rc+1`, 190 sites in the MoE kernels) no longer warns; an **odd** base register of c or
  d warns, naming the register and the pair; `CUBIT_NOTE_IDIOMS=1` prints an informational note for
  the idiom. The silicon re-check of the pair semantics is a listed GPU item (`docs/KNOWN_ISSUES.md`).
- BUG-040/075 shadow-register warning stays a warning under `.regcount`: nvcc's own
  `sparse_mla_streaming_dsv4_nvfp4` kernel touches R126/R127 at `EIATTR_REGCOUNT` 128
  (`docs/KNOWN_ISSUES.md`).

### Repository
- `cargo clippy --release -- -D warnings` clean on 1.95.0 and 1.99.1 (10 library + 3 binary lints
  fixed, the `-A clippy::if_same_then_else` CI exception dropped); `cargo doc --no-deps` free of
  rustdoc warnings (184 fixed); CI runs both.
- `tests/target-suite/` — a Cargo build directory of 458 files (195 MB) committed in `07b331b` —
  removed from the tree and ignored (history unchanged).
- The twelve `tools/re_sm120_*.py` probes moved to `tools/probes/` with a README that names what
  each measured and which rows and tests cite it; `tools/audit_table.py` (static table audit),
  `tools/audit_dynamic.py` + `examples/audit_words.rs` (nvdisasm cross-check), `tools/gen_tests_index.py`
  → `docs/TESTS.md` (index of the 425 test files).
- CLI help texts without internal codenames; `cubit --help` describes the tool.
- `docs/KNOWN_ISSUES.md`: every known shortcoming with status, evidence and what it needs;
  `docs/SM120_STALLFIX_PLAN.md`, `docs/SCHED_LEGALITY_ORACLE.md`.
- README rewritten; `Cargo.toml` version 0.1.0 → 0.2.0.

## 2026-11-02 (`accd984`) — SM120 ATOMS `[R+UR+imm]`, STSM.8.MT168, UBLKPF.L2
Vendored blackwell-isa `137cd34`. The last three forms of FlashInfer 0.7.2's sparse-MLA prefill
cubin: `ATOMS_R_ARURI_R / MAX,S32` re-measured (the harvest row read the UR byte as a fourth
register), `STSM_ARI_R` 8-bit MT168 groups, `UBLKPF.L2` with and without `desc[UR]`. Printer:
the 8-bit datatype prints before the shape (`STSM.8.MT168.4`, `LDSM.8.MT1616.2`). Both sparse-MLA
census cubins round-trip completely (544 064 / 544 064 and 544 200 / 544 200). Suite 2 496 tests.

## 2026-10-29 (`4737391`) — SM120 F2FP.BF16.E8.UNPACK_B
Vendored blackwell-isa `f1e02b3`: the UE8M0 → BF16x2 unpack (48 words of the DSV4.1 BF16 prefill
kernel). Suite 2 483 tests.

## 2026-10-26 (`f8605f6`) — SM120 CCTL `.E` register-address forms
Vendored blackwell-isa `8d26508`: the seven missing `CCTL.E` operations (PF1, WB, IV, RS, PML2,
DML2, RML2). Found by the image gate on `moe_l2_discard`; every extension cubin of vLLM-Moet image
r21 (11 cubins, 504 128 instructions) round-trips.

## 2026-10-23 (`e4aed20`) — SM120 CS2UR
Measured uniform guard, URd and system-register fields (blackwell-isa `59561b2`); the junk
`CS2UR_UR_II` row is gone.

## 2026-10-22 — control-code legality, byte-exact semantic round trips, LDSM.8
- `80d7495`: the encoder rejects the reserved SM120 yield/stall combinations (yield with stall 0 or
  12–15; `docs/SM120_CONTROL_OPEX.md`, fixture of all 32 combinations on six anchors).
- `73455d8`: `roundtrip-strict` compares complete 128-bit words (scheduling included), forbids
  `__raw__` words and `!rsd` residue overlays, and writes a report with SHA-256 pins.
- `845e43e`: scheduling claims of the `IMMA.SF.16832.U8.U8` row qualified as unvalidated.
- `5122015`: `LDSM.8.MT1616` x1/x2 (blackwell-isa `afa885f`).

## 2026-08-28 … 09-19 — fleet waves 1–10 (BUG-207 … BUG-476)
Ten batches of encoder/decoder findings with their table grafts (blackwell-isa canonical cuts
`b3efa8f` … `96372cb`): vendor-parity of sign windows, LDG/STG `ELL2.256` and `dARI` lattices,
LDGSTS descriptor forms, F2I/F2FP/HFMA2/HADD2 lattices, SHFL windows, LDS/STS/LDSM/STSM address
scales and enums. Each finding is a `tests/bugNNN_*.rs` file (`docs/TESTS.md`).

## 2026-08-25 … 08-27 — O2 layout and the wave-2/3 landings (BUG-127 … BUG-206)
- `9e2d9cd` / `711f20c`: one canonical table per architecture under `tables/` with a single
  `tables/SOURCE.json` manifest pinned to a blackwell-isa revision; `1e1a5b2`: all four tables
  (sm120, sm103a, sm100a, sm121a) vendored.
- `7d53405` BUG-127: deterministic multi-kernel emission order in `cubit asm`.
- LDC/LDCU constant-address windows (BUG-162…175), ATOM/REDG/ATOMS descriptor forms (BUG-142…161),
  SYNCS render parity (BUG-157), nvdisasm numeric glyph laws for immediates (BUG-146, BUG-177).

## 2026-07-31 — SM103a
ISA table derivation and architecture guard for sm_103a (B300), the `!rsd[..]` residue
annotations for the legacy round trip, the SM103a regression battery.

## 2026-06-25 — initial public release (0.1.0)
SM120 assembler/disassembler, `asm` with `.entry` directive format and template (`-T`) rebuilds,
`disassemble`, `roundtrip`, `patch`, `encode` / `decode`, Mercury (`.nv.capmerc`) emission,
automatic scheduling, Python bindings.
