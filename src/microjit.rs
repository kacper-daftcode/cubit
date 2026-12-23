//! Public, thread-safe, sub-millisecond `sm_103a` Micro-JIT compilation API.
//!
//! Provides a cached, deterministic SASS → machine-code / standalone-ELF pipeline
//! without spawning CLI subprocesses or mutating process-global environment
//! variables:
//!
//! - [`MicroJitCompiler`] loads and caches `IsaTable`, pre-warms its
//!   `DecodeIndex`, and parses `DepLatTable::from_json(SM103A_TABLE)` once.
//! - [`MicroJitCompiler::global_sm103a`] exposes a process-wide `OnceLock`
//!   singleton so warm compiles run in `< 1 ms`.
//! - [`MicroJitCompiler::compile_sass`] executes the full scheduling, barrier
//!   allocation, silicon dependency-latency legalisation, OPEX legalisation,
//!   static control-word reinjection, legality verification, and optional
//!   Mercury-free ELF cubin emission (including `_ZN2mk22g_code_prefetch_nativeE`).
//! - Seamless `RET.ABS.NODEC Rn 0x0` and `__raw__0x<32hex>` encode/disassemble
//!   support for MegaVM tasklets.

use crate::dep_stall::{self, DepLatTable};
use crate::eiattr::{KernelMeta, KernelParam};
use crate::elf_builder::{build_cubin_for_arch_with_code_prefetch, KernelEntry};
use crate::ir::{ControlCode, Instruction, Operand};
use crate::legality;
use crate::parser::{parse_multi_sass_strict, resolve_labels};
use crate::printer;
use crate::scheduling::{
    decode_control_code, encode_control_code, extract_sched_from_ctrl, format_control_code,
    inject_sched_into_code128, CC_MASK,
};
use crate::scheduling_pass::{
    self, is_static_sched_reinject, opex1_lop3_legalize, reallocate_barriers_with_config,
    schedule_with_config, with_schedule_config, SchedPassConfig, ScheduleConfig,
};
use crate::sync_class;
use crate::table::{table_file_available, IsaTable};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

/// Canonical CUDA ELF `e_flags` for NVIDIA Blackwell B300 (`sm_103a`).
pub const SM103A_EF_FLAGS: u32 = 0x0600_6702;

/// Canonical SM103a `NOP` word (`[B------:R-:W-:-:S01] NOP`):
/// `lo = 0x0000_0000_0000_7918`, `hi = (encode_control_code(S01) << 41) = 0x000f_c200_0000_0000`.
const SM103A_NOP_CODE128: u128 = (0x000f_c200_0000_0000u128 << 64) | 0x0000_0000_0000_7918u128;

/// Base upper-64 bits of `RET.ABS.NODEC Rn 0x0` outside the 17-bit control field (`CC_MASK`).
const RET_ABS_NODEC_HI_BASE: u64 = 0x0000_0000_03e0_0000;
/// Base lower-64 opcode bits `[11:0]` of `RET.ABS.NODEC`.
const RET_ABS_NODEC_OPCODE: u64 = 0x0950;
/// Mask of variable bits in `word_lo` of `RET.ABS.NODEC Rn 0x0`: guard `[15:12]` and reg `[31:24]`.
const RET_ABS_NODEC_LO_VAR_MASK: u64 = (0xFu64 << 12) | (0xFFu64 << 24);

/// Cached, thread-safe `sm_103a` Micro-JIT compiler.
///
/// Cloning is cheap (`Arc` increments only) and `&MicroJitCompiler` is `Send + Sync`
/// so multiple threads can compile concurrently with distinct [`CompileOptions`].
#[derive(Debug, Clone)]
pub struct MicroJitCompiler {
    table: Arc<IsaTable>,
    dep_table: Arc<DepLatTable>,
}

/// Compilation options controlling scheduling, legalisation, verification, padding,
/// and optional standalone ELF cubin emission.
#[derive(Debug, Clone)]
pub struct CompileOptions {
    /// Target ELF `e_flags` (default: `0x0600_6702` for `sm_103a`).
    pub arch_ef_flags: u32,
    /// Enable `CUBIT_SCHED2` ptxas-style barrier batching and stage-3 stall model.
    pub sched2: bool,
    /// Enable silicon dependency-latency legalisation (`dep_stall::pads_needed` + `dep_stall::apply`).
    pub dep_lat: bool,
    /// Enable synchronisation control classes (`sync_class`) and uniform/wide operand tracking.
    pub sync_classes: bool,
    /// Enable OPEX control-word legalisation (`opex1_lop3_legalize` and no `stall >= 12 && yield`).
    pub opex_legalize: bool,
    /// Run `legality::report` over the scheduled instructions and populate `legality_report` / `legality_ok`.
    pub check_legality: bool,
    /// Emit a standalone Mercury-free ELF cubin in `CompiledKernel::elf_cubin`.
    pub emit_elf: bool,
    /// When `emit_elf` is true, emit `.nv.global.init` + `.rela.nv.global.init` (`R_CUDA_64`)
    /// exporting `_ZN2mk22g_code_prefetch_nativeE` = `{ uint64_t entry_va; uint64_t code_bytes; }`.
    pub emit_code_prefetch_sym: bool,
    /// Static shared memory size in bytes for ELF emission.
    pub shared_size: u32,
    /// Optional minimum register count floor. `None` computes the BUG-040/075 safe
    /// allocation granule `((max_reg + 3 + 7) & !7).clamp(32, 255)`.
    pub min_regcount: Option<u32>,
    /// Standalone kernel parameter layout: `(offset, size, is_ptr)`. Empty for MegaVM tasklets.
    pub params: Vec<(u32, u32, bool)>,
    /// Pad `raw_sass` with SM103a `NOP`s to a 128-byte multiple (default: `true`).
    pub pad_128b: bool,
}

impl CompileOptions {
    /// Build default options with `arch_ef_flags` taken directly from `table.ef_flags`.
    pub fn for_table(table: &IsaTable) -> Self {
        Self {
            arch_ef_flags: table.ef_flags,
            ..Self::default()
        }
    }
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            arch_ef_flags: SM103A_EF_FLAGS,
            sched2: true,
            dep_lat: true,
            sync_classes: true,
            opex_legalize: true,
            check_legality: true,
            emit_elf: false,
            emit_code_prefetch_sym: false,
            shared_size: 0,
            min_regcount: None,
            params: Vec::new(),
            pad_128b: true,
        }
    }
}

/// Output of [`MicroJitCompiler::compile_sass`].
#[derive(Debug, Clone)]
pub struct CompiledKernel {
    /// Kernel or tasklet name.
    pub kernel_name: String,
    /// Encoded 128-bit little-endian SASS instruction bytes (padded to 128B multiple if `pad_128b`).
    pub raw_sass: Vec<u8>,
    /// Unpadded encoded instruction byte length (`insn_count * 16`).
    pub unpadded_bytes: usize,
    /// Number of scheduled instructions (excluding trailing 128B alignment padding).
    pub insn_count: usize,
    /// Highest non-RZ GPR index touched (`0..=254`).
    pub max_reg: u8,
    /// Highest non-URZ uniform register index touched (`0..=254`).
    pub max_ureg: u8,
    /// Effective register allocation count (BUG-040/075 granule-safe).
    pub regcount: u32,
    /// Optional standalone Mercury-free ELF cubin bytes (when `opts.emit_elf` is true).
    pub elf_cubin: Option<Vec<u8>>,
    /// Optional `legality::report` JSON (when `opts.check_legality` is true).
    pub legality_report: Option<serde_json::Value>,
    /// True when legality checking found zero hazards/violations (or when `check_legality` is false).
    pub legality_ok: bool,
    /// End-to-end wall-clock compilation latency in microseconds.
    pub compile_us: f64,
}

impl MicroJitCompiler {
    /// Initialize a new `sm_103a` Micro-JIT compiler, loading `IsaTable`,
    /// pre-warming its `DecodeIndex`, and parsing `dep_stall::SM103A_TABLE` once.
    ///
    /// Table search order when `isa_path` is `None`:
    /// 1. `<CARGO_MANIFEST_DIR>/tables/sm103a.json.gz`
    /// 2. `/root/work/cubit/tables/sm103a.json.gz`
    /// 3. `/root/work/blackwell-isa/sm103a.json`
    /// 4. `tables/sm103a.json.gz` (relative to cwd)
    pub fn new_sm103a(isa_path: Option<&Path>) -> Result<Self> {
        let resolved = resolve_sm103a_table_path(isa_path)?;
        let table = IsaTable::load(&resolved)
            .with_context(|| format!("microjit: failed to load sm_103a ISA table from {}", resolved.display()))?;
        let table = Arc::new(table);
        // Pre-warm the decode index once at init so warm compiles / disassembles pay zero index build cost.
        let _ = table.decode_index();

        let dep_table = DepLatTable::from_json(dep_stall::SM103A_TABLE)
            .context("microjit: failed to parse bundled SM103A_TABLE")?;
        let dep_table = Arc::new(dep_table);

        Ok(Self { table, dep_table })
    }

    /// Process-wide cached `sm_103a` compiler backed by `std::sync::OnceLock`.
    /// Cold load happens once per process; subsequent calls are lock-free.
    pub fn global_sm103a() -> Result<&'static Self> {
        static GLOBAL: OnceLock<std::result::Result<MicroJitCompiler, String>> = OnceLock::new();
        GLOBAL
            .get_or_init(|| Self::new_sm103a(None).map_err(|e| format!("{e:#}")))
            .as_ref()
            .map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// Borrow the cached `IsaTable`.
    pub fn table(&self) -> &IsaTable {
        &self.table
    }

    /// Borrow the cached `DepLatTable` (`sm_103a`).
    pub fn dep_table(&self) -> &DepLatTable {
        &self.dep_table
    }

    /// Compile a SASS source string into scheduled, legalised, encoded machine code
    /// (and optionally a standalone Mercury-free ELF cubin).
    pub fn compile_sass(
        &self,
        kernel_name: &str,
        sass: &str,
        opts: &CompileOptions,
    ) -> Result<CompiledKernel> {
        let t0 = Instant::now();

        let stmts = parse_multi_sass_strict(sass, 0)
            .with_context(|| format!("microjit [{kernel_name}]: strict SASS parse failed"))?;
        let mut insns = resolve_labels(stmts, 0);
        if insns.is_empty() {
            bail!("microjit [{kernel_name}]: empty SASS instruction stream");
        }

        let fully_frozen = insns.iter().all(|x| x.hand_sched);
        let sched_cfg = ScheduleConfig {
            sched2: opts.sched2,
            dep_lat: opts.dep_lat,
            sync_classes: opts.sync_classes,
            mem_war_stall: true,
            mem_table: false,
        };

        let (raw_sass, unpadded_bytes, insn_count, max_reg, max_ureg, regcount, legality_report, legality_ok) =
            with_schedule_config(sched_cfg, || -> Result<_> {
                let mut dep_verified_monotone = false;
                let sched_pass_cfg = SchedPassConfig {
                    sched2: opts.sched2,
                    dep_legaliser_follows: opts.dep_lat,
                    sync_classes: opts.sync_classes,
                };
                if !fully_frozen {
                    // 1. Primary scheduling pass (thread-safe explicit config, no global env/atomic races).
                    schedule_with_config(&mut insns, Some(&self.table), sched_pass_cfg);

                    // 2. Insert stall gaps for ctrl_classes that cannot encode stall > 1,
                    // fixing up branch targets if any gaps were inserted.
                    let before_gaps = insns.len();
                    scheduling_pass::insert_stall_gaps(&mut insns, Some(&self.table));
                    if insns.len() != before_gaps {
                        fixup_branch_targets_after_insertions(&mut insns, |ins| {
                            ins.raw_text.contains("stall gap")
                        });
                    }

                    // 3. Insert NOP pads where dep_stall requires spacing > MAX_STALL (e.g. adjacent MMAs).
                    if opts.dep_lat {
                        let pads = dep_stall::pads_needed(&insns, &self.dep_table);
                        if !pads.is_empty() {
                            let mut inserted = vec![false; insns.len()];
                            for (idx, k) in pads.into_iter().rev() {
                                for _ in 0..k {
                                    insns.insert(idx, make_pad_nop());
                                    inserted.insert(idx, true);
                                }
                            }
                            fixup_branch_targets_with_mask(&mut insns, &inserted);
                        }
                    }

                    // 4. Unified liveness-based scoreboard barrier allocator (RAW write-barriers + WAR read-barriers).
                    reallocate_barriers_with_config(&mut insns, Some(&self.table), opts.sync_classes);

                    // Pre-set RET wait_mask = 0x3F (B0..B5 drain) before dep_stall::apply so
                    // the barrier-arming rule guarantees >= 2 cycles between any barrier setter
                    // right before RET and the RET's wait_mask.
                    enforce_ret_controls(&mut insns);

                    // 5. Silicon dependency-latency legalisation — fail closed on unresolved deps.
                    let mut post_apply_ctrl: Option<Vec<(u8, u8, u8, u8)>> = None;
                    if opts.dep_lat {
                        let rep = dep_stall::apply(&mut insns, &self.dep_table);
                        if !rep.unresolved.is_empty() {
                            let details: Vec<String> = rep
                                .unresolved
                                .iter()
                                .take(8)
                                .map(|v| dep_stall::describe(&insns, v))
                                .collect();
                            bail!(
                                "microjit [{kernel_name}]: {} unresolved dep-latency violation(s): {}",
                                rep.unresolved.len(),
                                details.join("; ")
                            );
                        }
                        post_apply_ctrl = Some(
                            insns
                                .iter()
                                .map(|i| {
                                    (
                                        i.ctrl.stall,
                                        i.ctrl.write_bar,
                                        i.ctrl.read_bar,
                                        i.ctrl.wait_mask,
                                    )
                                })
                                .collect(),
                        );
                    }

                    // Operand-hold and reuse-flag settlement under sync_classes (mirrors cubit asm).
                    if opts.sync_classes {
                        sync_class::hold_operands(&mut insns);
                        sync_class::settle_reuse(&mut insns);
                    }

                    // 6. OPEX legalisation (UPLOP3/PLOP3 + BUG-036 / K4-L L5-2: never yield at stall 0 or >= 12).
                    if opts.opex_legalize {
                        for insn in insns.iter_mut() {
                            if insn.hand_sched {
                                continue;
                            }
                            opex1_lop3_legalize(&insn.opcode, &mut insn.ctrl);
                            if insn.ctrl.yield_flag && (insn.ctrl.stall == 0 || insn.ctrl.stall >= 12) {
                                insn.ctrl.yield_flag = false;
                            }
                        }
                    }

                    // 7. Re-verify RET invariants (wait_mask = 0x3F, stall = 5, yield = 1, no >= 12 && yield).
                    enforce_ret_controls(&mut insns);

                    // Monotonicity proof: `dep_stall::check` only checks `have >= need` where
                    // `have` is the path sum of stalls and barrier-arm depends on `write_bar`/`read_bar`/`wait_mask`.
                    // If `dep_stall::apply` exited with 0 unresolved violations and no stall decreased
                    // nor any barrier changed afterward, re-running `dep_stall::check` is guaranteed empty.
                    dep_verified_monotone = post_apply_ctrl.as_ref().is_some_and(|snap| {
                        snap.len() == insns.len()
                            && insns.iter().zip(snap.iter()).all(|(ins, &(s, wb, rb, wm))| {
                                ins.ctrl.stall >= s
                                    && ins.ctrl.write_bar == wb
                                    && ins.ctrl.read_bar == rb
                                    && ins.ctrl.wait_mask == wm
                            })
                    });
                }

                // Final safety check: no instruction may emit reserved OPEX stall >= 12 && yield (BUG-036 / L5-2).
                if opts.opex_legalize {
                    for insn in &insns {
                        if insn.ctrl.stall >= 12 && insn.ctrl.yield_flag {
                            bail!(
                                "microjit [{kernel_name}]: illegal OPEX control Y+S{:02} at 0x{:04x} ({})",
                                insn.ctrl.stall,
                                insn.addr,
                                insn.raw_text.trim()
                            );
                        }
                    }
                }

                // Compute register footprints and BUG-040/075 safe allocation granule.
                let (max_reg, max_ureg) = scan_max_registers(&insns);
                let auto_rc = ((max_reg as u32 + 3 + 7) & !7).clamp(32, 255);
                let regcount = match opts.min_regcount {
                    Some(min_rc) => auto_rc.max(min_rc).min(255),
                    None => auto_rc,
                };

                // 8. Encode every instruction + static control-word reinjection.
                let insn_count = insns.len();
                let unpadded_bytes = insn_count * 16;
                let capacity = if opts.pad_128b {
                    unpadded_bytes.div_ceil(128) * 128
                } else {
                    unpadded_bytes
                };
                let mut raw_sass = Vec::with_capacity(capacity);

                for insn in &insns {
                    let code128 = if insn.opcode == "__raw__" {
                        parse_raw_word(insn)?
                    } else if is_ret_abs_nodec(insn) {
                        encode_ret_abs_nodec(insn)?
                    } else {
                        let mut code = crate::encoder::encode_instruction(insn, &self.table)
                            .with_context(|| {
                                format!(
                                    "microjit [{kernel_name}]: encode failed at 0x{:04x} ({})",
                                    insn.addr,
                                    insn.raw_text.trim()
                                )
                            })?;
                        let reinject = is_static_sched_reinject(&insn.opcode)
                            || opts.sync_classes
                            || (insn.opcode == "DEPBAR" && insn.ctrl.stall >= 4);
                        if reinject {
                            let sched = encode_control_code(&insn.ctrl);
                            code = inject_sched_into_code128(code, sched);
                        }
                        code
                    };
                    raw_sass.extend_from_slice(&code128.to_le_bytes());
                }

                if !fully_frozen && !opts.sync_classes {
                    scheduling_pass::apply_convergence_barriers(&mut raw_sass, &insns);
                }

                // 9. Legality check over scheduled instructions (typed fast path; full JSON on failure).
                let (legality_report, legality_ok) = if opts.check_legality {
                    let data = legality::check_typed_with_dep_verified(
                        &insns,
                        Some(&self.table),
                        &self.dep_table,
                        dep_verified_monotone,
                    );
                    let ok = evaluate_legality_ok_typed(&data, &insns, opts.sync_classes);
                    let rep = if ok {
                        serde_json::json!({
                            "schema": legality::SCHEMA,
                            "kernel": kernel_name,
                            "instructions": insns.len(),
                            "sync_classes": opts.sync_classes,
                            "ok": true,
                        })
                    } else {
                        legality::format_report(
                            kernel_name,
                            &insns,
                            Some(&self.table),
                            &self.dep_table,
                            &data,
                        )
                    };
                    (Some(rep), ok)
                } else {
                    (None, true)
                };

                // Optional 128-byte NOP padding for raw MegaVM SASS blobs.
                if opts.pad_128b {
                    let aligned = raw_sass.len().div_ceil(128) * 128;
                    while raw_sass.len() < aligned {
                        raw_sass.extend_from_slice(&SM103A_NOP_CODE128.to_le_bytes());
                    }
                }

                Ok((
                    raw_sass,
                    unpadded_bytes,
                    insn_count,
                    max_reg,
                    max_ureg,
                    regcount,
                    legality_report,
                    legality_ok,
                ))
            })?;

        // 10. Optional standalone Mercury-free ELF cubin emission.
        let elf_cubin = if opts.emit_elf {
            let meta = build_kernel_meta(kernel_name, &insns, &raw_sass[..unpadded_bytes], regcount, opts);
            let entry = KernelEntry {
                name: kernel_name.to_string(),
                code: raw_sass.clone(),
                meta,
                mercury_stub: None,
                opcodes: None,
            };
            let ef_flags = if opts.arch_ef_flags != 0 {
                opts.arch_ef_flags
            } else {
                self.table.ef_flags
            };
            let cubin = build_cubin_for_arch_with_code_prefetch(
                &[entry],
                ef_flags,
                opts.emit_code_prefetch_sym,
            )
            .with_context(|| format!("microjit [{kernel_name}]: ELF cubin emission failed"))?;
            Some(cubin)
        } else {
            None
        };

        let compile_us = t0.elapsed().as_secs_f64() * 1e6;

        Ok(CompiledKernel {
            kernel_name: kernel_name.to_string(),
            raw_sass,
            unpadded_bytes,
            insn_count,
            max_reg,
            max_ureg,
            regcount,
            elf_cubin,
            legality_report,
            legality_ok,
            compile_us,
        })
    }

    /// Disassemble a raw 128-bit little-endian SASS byte stream into
    /// `[B...:R.:W.:Y:S..] <mnemonic>` lines using the cached `DecodeIndex` + `printer::to_sass`,
    /// including exact recognition of `RET.ABS.NODEC` words.
    pub fn disassemble(&self, raw_bytes: &[u8]) -> Result<Vec<String>> {
        if !raw_bytes.len().is_multiple_of(16) {
            bail!(
                "microjit::disassemble: byte length {} is not a multiple of 16",
                raw_bytes.len()
            );
        }
        let idx = self.table.decode_index();
        let mut out = Vec::with_capacity(raw_bytes.len() / 16);
        for (i, chunk) in raw_bytes.chunks_exact(16).enumerate() {
            let addr = (i * 16) as u32;
            let lo = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
            let hi = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
            let code = ((hi as u128) << 64) | (lo as u128);
            let ctrl = decode_control_code(extract_sched_from_ctrl(hi));
            let cc_str = format_control_code(&ctrl);
            if let Some(ret_asm) = decode_ret_abs_nodec(lo, hi) {
                out.push(format!("[{cc_str}] {ret_asm}"));
                continue;
            }
            match idx.decode(code, addr, &self.table) {
                Ok(decoded) => {
                    let asm = printer::to_sass(&decoded);
                    out.push(format!("[{cc_str}] {asm}"));
                }
                Err(_) => {
                    out.push(format!("[{cc_str}] __raw__0x{code:032x}"));
                }
            }
        }
        Ok(out)
    }
}

// ── Internal helpers ──────────────────────────────────────────────────────────

fn resolve_sm103a_table_path(isa_path: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = isa_path {
        if table_file_available(p) {
            return Ok(p.to_path_buf());
        }
        bail!("microjit: explicit sm_103a ISA table not found at {}", p.display());
    }
    let candidates = [
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tables/sm103a.json.gz"),
        PathBuf::from("/root/work/cubit/tables/sm103a.json.gz"),
        PathBuf::from("/root/work/blackwell-isa/sm103a.json"),
        PathBuf::from("tables/sm103a.json.gz"),
    ];
    for p in &candidates {
        if table_file_available(p) {
            return Ok(p.clone());
        }
    }
    bail!(
        "microjit: could not find sm_103a ISA table in any default location: {:?}",
        candidates
    );
}

fn is_ret_abs_nodec(insn: &Instruction) -> bool {
    insn.opcode == "RET"
        && insn.modifiers.iter().any(|m| m == ".ABS")
        && insn.modifiers.iter().any(|m| m == ".NODEC")
}

fn encode_ret_abs_nodec(insn: &Instruction) -> Result<u128> {
    let reg = match insn.operands.first() {
        Some(Operand::Reg { num, .. }) => *num,
        other => bail!(
            "RET.ABS.NODEC requires a GPR operand (e.g. `RET.ABS.NODEC R20 0x0`), got {other:?} in {:?}",
            insn.raw_text
        ),
    };
    match insn.operands.get(1) {
        None | Some(Operand::Imm32(0)) | Some(Operand::BranchTarget(0)) => {}
        other => bail!(
            "RET.ABS.NODEC only supports zero offset (0x0), got {other:?} in {:?}",
            insn.raw_text
        ),
    }
    if insn.operands.len() > 2 {
        bail!(
            "RET.ABS.NODEC expects at most 2 operands, got {} in {:?}",
            insn.operands.len(),
            insn.raw_text
        );
    }
    let guard: u64 = match &insn.guard {
        None => 7,
        Some(g) => {
            if g.uniform {
                bail!(
                    "RET.ABS.NODEC does not support uniform guard predicate in {:?}",
                    insn.raw_text
                );
            }
            (((g.negated as u64) & 1) << 3) | ((g.pred as u64) & 0x7)
        }
    };
    let word_lo: u64 = (guard << 12) | ((reg as u64) << 24) | RET_ABS_NODEC_OPCODE;
    let ctrl_bits = encode_control_code(&insn.ctrl) as u64;
    let word_hi: u64 = RET_ABS_NODEC_HI_BASE | (ctrl_bits << 41);
    Ok(((word_hi as u128) << 64) | (word_lo as u128))
}

fn decode_ret_abs_nodec(lo: u64, hi: u64) -> Option<String> {
    if (lo & !RET_ABS_NODEC_LO_VAR_MASK) != RET_ABS_NODEC_OPCODE {
        return None;
    }
    if (hi & !CC_MASK) != RET_ABS_NODEC_HI_BASE {
        return None;
    }
    let raw_guard = ((lo >> 12) & 0xF) as u8;
    let pred = raw_guard & 0x7;
    let neg = ((raw_guard >> 3) & 1) != 0;
    let guard_prefix = if pred == 7 && !neg {
        String::new()
    } else if pred == 7 && neg {
        "@!PT ".to_string()
    } else if neg {
        format!("@!P{pred} ")
    } else {
        format!("@P{pred} ")
    };
    let reg = ((lo >> 24) & 0xFF) as u8;
    let reg_s = if reg == 255 {
        "RZ".to_string()
    } else {
        format!("R{reg}")
    };
    Some(format!("{guard_prefix}RET.ABS.NODEC {reg_s} 0x0"))
}

fn parse_raw_word(insn: &Instruction) -> Result<u128> {
    insn.raw_text
        .strip_prefix("__raw__0x")
        .and_then(|h| u128::from_str_radix(h.trim(), 16).ok())
        .with_context(|| format!("malformed __raw__ instruction: {:?}", insn.raw_text))
}

fn make_pad_nop() -> Instruction {
    Instruction {
        addr: 0,
        opcode: "NOP".to_string(),
        opcode_full: "NOP".to_string(),
        key: "NOP".to_string(),
        guard: None,
        operands: Vec::new(),
        modifiers: Vec::new(),
        ctrl: ControlCode::default(),
        hand_sched: false,
        rsd: None,
        raw_text: "NOP /* MMA issue spacing (inserted pad, drain class) */".to_string(),
    }
}

fn enforce_ret_controls(insns: &mut [Instruction]) {
    for insn in insns.iter_mut() {
        if insn.opcode != "RET" {
            continue;
        }
        if insn.hand_sched {
            insn.ctrl.wait_mask |= 0x3F;
            if insn.ctrl.stall >= 12 && insn.ctrl.yield_flag {
                insn.ctrl.yield_flag = false;
            }
            continue;
        }
        insn.ctrl.wait_mask = 0x3F;
        insn.ctrl.write_bar = 7;
        insn.ctrl.read_bar = 7;
        let is_unconditional = insn.guard.as_ref().is_none_or(|g| g.pred == 7 && !g.negated);
        if is_unconditional || insn.ctrl.stall < 5 {
            insn.ctrl.stall = 5;
            insn.ctrl.yield_flag = true;
        } else {
            insn.ctrl.yield_flag = insn.ctrl.stall < 12;
        }
    }
}

fn fixup_branch_targets_after_insertions(
    insns: &mut [Instruction],
    is_inserted: impl Fn(&Instruction) -> bool,
) {
    let inserted: Vec<bool> = insns.iter().map(is_inserted).collect();
    fixup_branch_targets_with_mask(insns, &inserted);
}

fn fixup_branch_targets_with_mask(insns: &mut [Instruction], inserted: &[bool]) {
    for (i, insn) in insns.iter_mut().enumerate() {
        insn.addr = (i * 16) as u32;
    }
    let mut addr_map: HashMap<u32, u32> = HashMap::with_capacity(insns.len());
    let mut old_addr: u32 = 0;
    for (i, insn) in insns.iter().enumerate() {
        if inserted.get(i).copied().unwrap_or(false) {
            addr_map.entry(old_addr).or_insert(insn.addr);
        } else {
            addr_map.entry(old_addr).or_insert(insn.addr);
            old_addr = old_addr.wrapping_add(16);
        }
    }
    for insn in insns.iter_mut() {
        let abs_imm_branch = insn.opcode == "BRA"
            || insn.opcode == "BSSY"
            || ((insn.opcode == "BRX" || insn.opcode == "BRXU") && insn.operands.len() == 1);
        for op in insn.operands.iter_mut() {
            if let Operand::BranchTarget(ref mut target) = op {
                if let Some(&new_addr) = addr_map.get(target) {
                    *target = new_addr;
                }
            }
            if let Operand::Imm32(ref mut v) = op {
                if abs_imm_branch {
                    if let Some(&new_addr) = addr_map.get(&(*v as u32)) {
                        *v = new_addr as i64;
                    }
                }
            }
        }
    }
}

fn scan_max_registers(insns: &[Instruction]) -> (u8, u8) {
    let mut max_reg: u8 = 0;
    let mut max_ureg: u8 = 0;
    for insn in insns {
        for op in &insn.operands {
            match op {
                Operand::Reg { num, .. } if *num < 255 => {
                    max_reg = max_reg.max(*num);
                }
                Operand::UReg { num, is_zero: false, .. } if *num < 255 => {
                    max_ureg = max_ureg.max(*num);
                }
                Operand::Addr { base_reg, base_reg_suffix, ur_reg, .. } => {
                    if let Some(b) = base_reg {
                        if *b < 255 {
                            max_reg = max_reg.max(*b);
                            if base_reg_suffix.as_deref().is_some_and(|s| s.contains("64")) && *b < 254 {
                                max_reg = max_reg.max(*b + 1);
                            }
                        }
                    }
                    if let Some(u) = ur_reg {
                        if *u < 255 {
                            max_ureg = max_ureg.max(*u);
                        }
                    }
                }
                Operand::ConstMem { base_reg, ur_reg, .. } => {
                    if let Some(b) = base_reg {
                        if *b < 255 {
                            max_reg = max_reg.max(*b);
                        }
                    }
                    if let Some(u) = ur_reg {
                        if *u < 255 {
                            max_ureg = max_ureg.max(*u);
                        }
                    }
                }
                Operand::Desc { ur_idx, base_reg, base_reg_suffix, .. } => {
                    if *ur_idx < 255 {
                        max_ureg = max_ureg.max(if *ur_idx < 254 { *ur_idx + 1 } else { *ur_idx });
                    }
                    if let Some(b) = base_reg {
                        if *b < 255 {
                            max_reg = max_reg.max(*b);
                            if base_reg_suffix.as_deref().is_some_and(|s| s.contains("64")) && *b < 254 {
                                max_reg = max_reg.max(*b + 1);
                            }
                        }
                    }
                }
                Operand::Label(s) => {
                    if let Some((u, is_pair)) = sync_class::desc_label_ur(s) {
                        max_ureg = max_ureg.max(if is_pair && u < 254 { u + 1 } else { u });
                    }
                }
                _ => {}
            }
        }
        // Fold multi-register spans from scheduler transfer sets (e.g. LDG.128, LDTM.x8, LDCU.64, RET R20:R21).
        let (dests, srcs) = scheduling_pass::dest_and_src_regs(insn);
        for (is_u, k) in dests.into_iter().chain(srcs) {
            if k < 255 {
                if is_u {
                    max_ureg = max_ureg.max(k as u8);
                } else {
                    max_reg = max_reg.max(k as u8);
                }
            }
        }
    }
    (max_reg, max_ureg)
}

fn evaluate_legality_ok_typed(
    data: &legality::LegalityCheck,
    insns: &[Instruction],
    sync_classes: bool,
) -> bool {
    let sb_counts_zero = data.rep.raw == 0
        && data.rep.war == 0
        && data.rep.recycle == 0
        && data.rep.wrap_raw == 0
        && data.rep.wrap_war == 0
        && data.rep.wrap_recycle == 0
        && data.rep.waw == 0;
    if !data.sb.is_empty()
        || !sb_counts_zero
        || !data.store_paths.is_empty()
        || !data.viol.is_empty()
    {
        return false;
    }

    // Check blind spots: under sync_classes=true, `sync_class` explicitly tracks
    // uniform predicate defs (UISETP/VOTEU/UPLOP3/etc.), predicate-result LOP3,
    // and split 64-bit address/operand pairs — only genuinely unmodeled ops fail.
    for &(at, why) in &data.blind {
        if !sync_classes {
            return false;
        }
        let covered_by_sync = if why.contains("uniform predicate is defined") {
            insns.get(at).is_some_and(|ins| {
                scheduling_pass::dest_regs(ins)
                    .iter()
                    .any(|&(u, k)| u && k >= scheduling_pass::UPRED_KEY)
            })
        } else if why.contains("predicate-result LOP3") {
            insns.get(at).is_some_and(|ins| {
                scheduling_pass::dest_regs(ins)
                    .iter()
                    .any(|&(u, k)| !u && k >= scheduling_pass::PRED_KEY)
            })
        } else if why.contains("64-bit operand whose halves have different producers") {
            insns.get(at).is_some_and(|ins| {
                !sync_class::wide_address_uses(ins).is_empty()
                    || !sync_class::wide_operand_uses(ins).is_empty()
            })
        } else {
            false
        };
        if !covered_by_sync {
            return false;
        }
    }

    true
}

fn build_kernel_meta(
    kernel_name: &str,
    insns: &[Instruction],
    unpadded_code: &[u8],
    regcount: u32,
    opts: &CompileOptions,
) -> KernelMeta {
    let mut exit_offsets = Vec::new();
    for (i, chunk) in unpadded_code.chunks_exact(16).enumerate() {
        let lo12 = u16::from_le_bytes([chunk[0], chunk[1]]) & 0x0FFF;
        if lo12 == 0x094d || lo12 == 0x094e || lo12 == 0x094f {
            exit_offsets.push((i * 16) as u32);
        }
    }

    let params: Vec<KernelParam> = opts
        .params
        .iter()
        .enumerate()
        .map(|(i, &(offset, size, is_ptr))| KernelParam {
            index: i as u32,
            ordinal: i as u32,
            offset,
            size,
            space: if is_ptr { 5 } else { 0 },
            log_align: 0,
        })
        .collect();
    let cbank_param_size = params
        .iter()
        .map(|p| p.offset + p.size)
        .max()
        .unwrap_or(0) as u16;

    let mut num_barriers: u8 = 0;
    for insn in insns {
        if insn.opcode == "BAR" || insn.opcode == "BARRIER" {
            let bar_id = insn
                .operands
                .first()
                .and_then(|o| match o {
                    Operand::Imm32(v) if *v >= 0 && *v < 16 => Some(*v as u8),
                    Operand::Barrier(b) => Some(*b),
                    _ => None,
                })
                .unwrap_or(0);
            num_barriers = num_barriers.max(bar_id.saturating_add(1));
        }
    }

    KernelMeta {
        name: kernel_name.to_string(),
        regcount,
        frame_size: 0,
        min_stack_size: 0,
        maxreg_count: 0xFF,
        num_barriers,
        exit_offsets,
        cbank_param_size,
        params,
        cuda_api_version: 0x83,
        shared_size: opts.shared_size,
        ..KernelMeta::default()
    }
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use object::read::elf::{ElfFile64, FileHeader as _, ProgramHeader as _, SectionHeader as _, Sym as _};
    use object::{elf, Endianness};

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn microjit_compiler_is_send_sync_and_cached() {
        assert_send_sync::<MicroJitCompiler>();
        let c1 = MicroJitCompiler::global_sm103a().expect("load global sm103a");
        let c2 = MicroJitCompiler::global_sm103a().expect("cached global sm103a");
        assert!(std::ptr::eq(c1, c2));
        assert_eq!(c1.table().ef_flags, SM103A_EF_FLAGS);
        assert_eq!(c1.table().target_sm(), 103);
        assert_eq!(c1.dep_table().arch, "sm_103a");
    }

    #[test]
    fn vector_tasklet_with_ret_abs_nodec_and_roundtrip_disassembly() {
        let compiler = MicroJitCompiler::global_sm103a().unwrap();
        let sass = r#"
            S2R R2, SR_TID.X ;
            MOV R3, 0x4 ;
            IADD3 R4, PT, PT, R2, R3, RZ ;
            FFMA R5, R4, R4, R3 ;
            IADD3 R6, PT, PT, R5, 0x1, RZ ;
            RET.ABS.NODEC R20 0x0 ;
        "#;
        let opts = CompileOptions::default();
        let out = compiler
            .compile_sass("vec_tasklet", sass, &opts)
            .expect("compile vec_tasklet");

        assert_eq!(out.kernel_name, "vec_tasklet");
        assert_eq!(out.insn_count, 6);
        assert_eq!(out.unpadded_bytes, 6 * 16);
        assert_eq!(out.raw_sass.len(), 128, "pad_128b should align 96B -> 128B");
        assert!(out.legality_ok, "legality report: {:?}", out.legality_report);
        assert!(out.legality_report.is_some());
        assert!(out.elf_cubin.is_none());
        assert!(out.max_reg >= 20, "max_reg should reflect R20: got {}", out.max_reg);
        assert_eq!(out.regcount, 32);

        // Verify exact RET.ABS.NODEC R20 0x0 encoding at slot 5 (offset 0x50).
        let ret_off = 5 * 16;
        let ret_lo = u64::from_le_bytes(out.raw_sass[ret_off..ret_off + 8].try_into().unwrap());
        let ret_hi = u64::from_le_bytes(out.raw_sass[ret_off + 8..ret_off + 16].try_into().unwrap());
        assert_eq!(ret_lo, 0x0000_0000_1400_7950, "exact RET.ABS.NODEC R20 word_lo");
        let expected_ctrl = encode_control_code(&ControlCode {
            stall: 5,
            yield_flag: true,
            write_bar: 7,
            read_bar: 7,
            wait_mask: 0x3F,
        }) as u64;
        assert_eq!(ret_hi, 0x0000_0000_03e0_0000 | (expected_ctrl << 41));
        let decoded_ret_ctrl = decode_control_code(extract_sched_from_ctrl(ret_hi));
        assert_eq!(decoded_ret_ctrl.wait_mask, 0x3F);
        assert_eq!(decoded_ret_ctrl.stall, 5);
        assert!(decoded_ret_ctrl.yield_flag);
        assert_eq!(decoded_ret_ctrl.write_bar, 7);
        assert_eq!(decoded_ret_ctrl.read_bar, 7);

        // Verify no instruction has illegal OPEX stall >= 12 && yield.
        for chunk in out.raw_sass.chunks_exact(16) {
            let hi = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
            let cc = decode_control_code(extract_sched_from_ctrl(hi));
            assert!(
                !(cc.stall >= 12 && cc.yield_flag),
                "illegal OPEX control word found: {:?}",
                cc
            );
        }

        // Verify roundtrip disassembly (including exact RET.ABS.NODEC & trailing NOPs).
        let disasm = compiler.disassemble(&out.raw_sass).expect("disassemble");
        assert_eq!(disasm.len(), 8); // 6 insns + 2 NOP pads = 128B
        assert_eq!(disasm[5], "[B012345:R-:W-:Y:S05] RET.ABS.NODEC R20 0x0");
        assert_eq!(disasm[6], "[B------:R-:W-:-:S01] NOP");
        assert_eq!(disasm[7], "[B------:R-:W-:-:S01] NOP");
        assert!(disasm[0].contains("S2R"), "slot 0: {}", disasm[0]);

        // Re-assemble the frozen disassembly (first 6 lines) and verify bit-identical bytes.
        let frozen_src = disasm[..6].join(" ;\n") + " ;\n";
        let recomp = compiler
            .compile_sass("vec_tasklet_rt", &frozen_src, &opts)
            .expect("roundtrip recompile");
        assert_eq!(recomp.raw_sass, out.raw_sass, "frozen roundtrip must be bit-identical");
    }

    #[test]
    fn uniform_only_tasklet_branch_resolution_and_legality() {
        let compiler = MicroJitCompiler::global_sm103a().unwrap();
        let sass = r#"
            UMOV UR4, 0x10 ;
            UMOV UR5, 0x3 ;
            UIADD3 UR6, UPT, UPT, UR4, 0x5, URZ ;
            UIMAD UR7, UR6, UR5, URZ ;
            USHF.L.U32.HI UR8, URZ, 0x2, UR7 ;
            UISETP.GT.U32.AND UP0, UPT, UR8, UR4, UPT ;
            BRA.U UP0, L_taken ;
            UMOV UR19, 0x1 ;
            BRA L_done ;
        L_taken:
            USEL UR19, UR8, UR7, UP0 ;
        L_done:
            UIADD3 UR18, UPT, UPT, UR19, UR6, URZ ;
            RET.ABS.NODEC R20 0x0 ;
        "#;
        let opts = CompileOptions::default();
        let out = compiler
            .compile_sass("uniform_tasklet", sass, &opts)
            .expect("compile uniform_tasklet");

        assert_eq!(out.insn_count, 12);
        assert_eq!(out.max_ureg, 19, "highest UR touched is UR19");
        assert!(out.max_reg >= 20 && out.max_reg <= 21, "R20(:R21) from RET: {}", out.max_reg);
        assert_eq!(out.regcount, 32);
        assert!(
            out.legality_ok,
            "uniform-only tasklet must be legal: {:?}",
            out.legality_report
        );

        // Verify forward branch targets resolved and BRA.U + BRA got non-zero settle stalls reinjected.
        let disasm = compiler.disassemble(&out.raw_sass[..out.unpadded_bytes]).unwrap();
        assert_eq!(disasm.len(), 12);
        assert!(
            disasm[6].contains("BRA.U") && disasm[6].contains("0x90"),
            "BRA.U UP0 should target L_taken @ 0x90: {}",
            disasm[6]
        );
        assert!(
            disasm[8].contains("BRA") && disasm[8].contains("0xa0"),
            "BRA should target L_done @ 0xa0: {}",
            disasm[8]
        );
        assert_eq!(disasm[11], "[B012345:R-:W-:Y:S05] RET.ABS.NODEC R20 0x0");

        // Verify BRA.U (slot 6) received its reinjected settle stall (S05).
        let bra_hi = u64::from_le_bytes(out.raw_sass[6 * 16 + 8..6 * 16 + 16].try_into().unwrap());
        let bra_cc = decode_control_code(extract_sched_from_ctrl(bra_hi));
        assert!(bra_cc.stall >= 5, "BRA.U settle stall must be reinjected: {:?}", bra_cc);
    }

    #[test]
    fn raw_passthrough_and_custom_ret_register() {
        let compiler = MicroJitCompiler::global_sm103a().unwrap();
        let sass = r#"
            __raw__0x000fc200000000000000000000007918 ;
            @P0 RET.ABS.NODEC R12 0x0 ;
            RET.ABS.NODEC R24 0x0 ;
        "#;
        let opts = CompileOptions {
            pad_128b: false,
            ..CompileOptions::default()
        };
        let out = compiler
            .compile_sass("raw_and_ret", sass, &opts)
            .expect("compile raw_and_ret");
        assert_eq!(out.insn_count, 3);
        assert_eq!(out.raw_sass.len(), 48);

        // Slot 0: verbatim __raw__ NOP word.
        let w0 = u128::from_le_bytes(out.raw_sass[0..16].try_into().unwrap());
        assert_eq!(w0, SM103A_NOP_CODE128);

        // Slot 1: @P0 RET.ABS.NODEC R12 0x0 (guard = 0, reg = 12 = 0x0c).
        let lo1 = u64::from_le_bytes(out.raw_sass[16..24].try_into().unwrap());
        assert_eq!(lo1, (12u64 << 24) | 0x0950);

        // Slot 2: RET.ABS.NODEC R24 0x0 (guard = 7, reg = 24 = 0x18).
        let lo2 = u64::from_le_bytes(out.raw_sass[32..40].try_into().unwrap());
        assert_eq!(lo2, (7u64 << 12) | (24u64 << 24) | 0x0950);

        let disasm = compiler.disassemble(&out.raw_sass).unwrap();
        assert_eq!(disasm[0], "[B------:R-:W-:-:S01] NOP");
        assert_eq!(disasm[1], "[B012345:R-:W-:Y:S05] @P0 RET.ABS.NODEC R12 0x0");
        assert_eq!(disasm[2], "[B012345:R-:W-:Y:S05] RET.ABS.NODEC R24 0x0");
    }

    #[test]
    fn standalone_elf_cubin_with_code_prefetch_symbol() {
        let compiler = MicroJitCompiler::global_sm103a().unwrap();
        let sass = r#"
            S2R R2, SR_TID.X ;
            IADD3 R3, PT, PT, R2, 0x1, RZ ;
            EXIT ;
        "#;
        let opts = CompileOptions {
            emit_elf: true,
            emit_code_prefetch_sym: true,
            params: vec![(0, 8, true), (8, 4, false)],
            shared_size: 256,
            ..CompileOptions::default()
        };
        let out = compiler
            .compile_sass("prefetch_kernel", sass, &opts)
            .expect("compile standalone ELF");
        assert!(out.legality_ok, "legality report: {:?}", out.legality_report);
        let cubin = out.elf_cubin.as_ref().expect("elf_cubin must be emitted");

        // Parse ELF64 headers, sections, symbols, relocations, and PT_LOAD segments.
        let elf_file = ElfFile64::<Endianness>::parse(cubin.as_slice()).expect("valid ELF64");
        let endian = elf_file.endian();
        let hdr = elf_file.elf_header();
        assert_eq!(hdr.e_flags(endian), SM103A_EF_FLAGS, "e_flags must be sm_103a (0x0600_6702)");

        let sections = hdr.sections(endian, cubin.as_slice()).expect("sections");

        let mut text_idx = None;
        let mut text_size = 0u64;
        let mut text_align = 0u64;
        let mut global_init_idx = None;
        let mut global_init_off = 0u64;
        let mut global_init_bytes: Vec<u8> = Vec::new();
        let mut rela_bytes: Vec<u8> = Vec::new();
        let mut rela_link = 0u32;
        let mut rela_info = 0u32;
        let mut symtab_idx = None;

        for (idx, sh) in sections.iter().enumerate() {
            let name = std::str::from_utf8(sections.section_name(endian, sh).unwrap()).unwrap();
            match name {
                ".text.prefetch_kernel" => {
                    text_idx = Some(idx);
                    text_size = sh.sh_size(endian);
                    text_align = sh.sh_addralign(endian);
                }
                ".nv.global.init" => {
                    global_init_idx = Some(idx);
                    global_init_off = sh.sh_offset(endian);
                    assert_eq!(sh.sh_type(endian), elf::SHT_PROGBITS);
                    assert_eq!(sh.sh_flags(endian), (elf::SHF_WRITE | elf::SHF_ALLOC) as u64);
                    assert_eq!(sh.sh_size(endian), 16);
                    global_init_bytes = sh.data(endian, cubin.as_slice()).unwrap().to_vec();
                }
                ".rela.nv.global.init" => {
                    assert_eq!(sh.sh_type(endian), elf::SHT_RELA);
                    assert_eq!(sh.sh_entsize(endian), 24);
                    rela_link = sh.sh_link(endian);
                    rela_info = sh.sh_info(endian);
                    rela_bytes = sh.data(endian, cubin.as_slice()).unwrap().to_vec();
                }
                ".symtab" => {
                    symtab_idx = Some(idx);
                }
                _ => {}
            }
        }

        let text_idx = text_idx.expect(".text.prefetch_kernel missing");
        let global_init_idx = global_init_idx.expect(".nv.global.init missing");
        let symtab_idx = symtab_idx.expect(".symtab missing");

        assert!(text_size > 0 && text_size.is_multiple_of(128), ".text.<K> must be 128B aligned: {text_size}");
        assert_eq!(text_align, 128);
        assert_eq!(rela_link, symtab_idx as u32);
        assert_eq!(rela_info, global_init_idx as u32);

        // Verify .nv.global.init = { entry_va = 0u64, code_bytes = text_size as u64 }.
        assert_eq!(global_init_bytes.len(), 16);
        let init_entry_va = u64::from_le_bytes(global_init_bytes[0..8].try_into().unwrap());
        let init_code_bytes = u64::from_le_bytes(global_init_bytes[8..16].try_into().unwrap());
        assert_eq!(init_entry_va, 0);
        assert_eq!(init_code_bytes, text_size);

        // Verify .symtab has both `prefetch_kernel` (STB_GLOBAL|STT_FUNC) and
        // `_ZN2mk22g_code_prefetch_nativeE` (STB_GLOBAL|STT_OBJECT, size 16, shndx=.nv.global.init),
        // with strict local-before-global ordering (`first_global`).
        let symtab_sh = sections.section(object::SectionIndex(symtab_idx)).unwrap();
        let first_global = symtab_sh.sh_info(endian) as usize;
        let symtab = sections
            .symbol_table_by_index(endian, cubin.as_slice(), object::SectionIndex(symtab_idx))
            .expect("parse symtab");
        let mut func_sym_index = None;
        let mut prefetch_sym_found = false;
        for (si, sym) in symtab.symbols().iter().enumerate() {
            let bind = sym.st_bind();
            if si < first_global {
                assert_eq!(bind, elf::STB_LOCAL, "sym {si} below sh_info must be STB_LOCAL");
            } else {
                assert_eq!(bind, elf::STB_GLOBAL, "sym {si} >= sh_info must be STB_GLOBAL");
            }
            let name = std::str::from_utf8(symtab.symbol_name(endian, sym).unwrap()).unwrap();
            if name == "prefetch_kernel" {
                func_sym_index = Some(si);
                assert_eq!(sym.st_type(), elf::STT_FUNC);
                assert_eq!(sym.st_shndx(endian) as usize, text_idx);
                assert_eq!(sym.st_size(endian), text_size);
            } else if name == "_ZN2mk22g_code_prefetch_nativeE" {
                prefetch_sym_found = true;
                assert_eq!(sym.st_type(), elf::STT_OBJECT);
                assert_eq!(sym.st_bind(), elf::STB_GLOBAL);
                assert_eq!(sym.st_shndx(endian) as usize, global_init_idx);
                assert_eq!(sym.st_value(endian), 0);
                assert_eq!(sym.st_size(endian), 16);
            }
        }
        let func_sym_index = func_sym_index.expect("kernel func symbol missing");
        assert!(prefetch_sym_found, "_ZN2mk22g_code_prefetch_nativeE symbol missing");

        // Verify .rela.nv.global.init contains R_CUDA_64 (type 2) at offset 0 -> func_sym_index.
        assert_eq!(rela_bytes.len(), 24);
        let r_offset = u64::from_le_bytes(rela_bytes[0..8].try_into().unwrap());
        let r_info = u64::from_le_bytes(rela_bytes[8..16].try_into().unwrap());
        let r_addend = i64::from_le_bytes(rela_bytes[16..24].try_into().unwrap());
        assert_eq!(r_offset, 0);
        assert_eq!(r_info & 0xFFFF_FFFF, 2, "R_CUDA_64 must be type 2");
        assert_eq!((r_info >> 32) as usize, func_sym_index);
        assert_eq!(r_addend, 0);

        // Verify PT_LOAD covers .nv.global.init with PF_R | PF_W.
        let phdrs = hdr.program_headers(endian, cubin.as_slice()).expect("phdrs");
        let covered = phdrs.iter().any(|ph| {
            ph.p_type(endian) == elf::PT_LOAD
                && ph.p_offset(endian) == global_init_off
                && ph.p_filesz(endian) == 16
                && ph.p_memsz(endian) == 16
                && (ph.p_flags(endian) & (elf::PF_R | elf::PF_W)) == (elf::PF_R | elf::PF_W)
        });
        assert!(covered, "PT_LOAD RW segment covering .nv.global.init missing");
    }

    #[test]
    fn concurrent_multithreaded_compilation_is_deterministic() {
        let compiler = MicroJitCompiler::global_sm103a().unwrap().clone();
        let sass_a = r#"
            S2R R2, SR_TID.X ;
            IADD3 R3, PT, PT, R2, 0x1, RZ ;
            FFMA R4, R3, R2, R3 ;
            RET.ABS.NODEC R20 0x0 ;
        "#;
        let sass_b = r#"
            UMOV UR4, 0x7 ;
            UIADD3 UR5, UPT, UPT, UR4, 0x3, URZ ;
            UISETP.GT.U32.AND UP0, UPT, UR5, UR4, UPT ;
            USEL UR6, UR5, UR4, UP0 ;
            RET.ABS.NODEC R20 0x0 ;
        "#;
        let baseline_a = compiler
            .compile_sass("a", sass_a, &CompileOptions::default())
            .unwrap()
            .raw_sass;
        let baseline_b = compiler
            .compile_sass("b", sass_b, &CompileOptions::default())
            .unwrap()
            .raw_sass;

        std::thread::scope(|s| {
            for t in 0..8 {
                let comp = compiler.clone();
                let ba = &baseline_a;
                let bb = &baseline_b;
                s.spawn(move || {
                    for iter in 0..10 {
                        if (t + iter) % 2 == 0 {
                            let res = comp.compile_sass("a", sass_a, &CompileOptions::default()).unwrap();
                            assert!(res.legality_ok);
                            assert_eq!(&res.raw_sass, ba);
                        } else {
                            let res = comp.compile_sass("b", sass_b, &CompileOptions::default()).unwrap();
                            assert!(res.legality_ok);
                            assert_eq!(&res.raw_sass, bb);
                        }
                    }
                });
            }
        });
    }

    fn build_synthetic_kernel(n_insns: usize) -> String {
        assert!(n_insns >= 4);
        let mut s = String::with_capacity(n_insns * 48);
        s.push_str("S2R R2, SR_TID.X ;\n");
        s.push_str("MOV R3, 0x1 ;\n");
        for i in 0..(n_insns - 3) {
            let dst = 4 + (i % 12);
            let src1 = 4 + ((i + 11) % 12);
            let src2 = 2 + (i % 2);
            if i % 3 == 0 {
                s.push_str(&format!("IADD3 R{dst}, PT, PT, R{src1}, R{src2}, RZ ;\n"));
            } else if i % 3 == 1 {
                s.push_str(&format!("FFMA R{dst}, R{src1}, R{src2}, R{dst} ;\n"));
            } else {
                s.push_str(&format!("IMAD R{dst}, R{src1}, 0x3, R{src2} ;\n"));
            }
        }
        s.push_str("RET.ABS.NODEC R20 0x0 ;\n");
        s
    }

    #[test]
    fn warm_compile_latency_32_and_128_insns() {
        let compiler = MicroJitCompiler::global_sm103a().unwrap();
        let sass_32 = build_synthetic_kernel(32);
        let sass_128 = build_synthetic_kernel(128);
        let sass_256 = build_synthetic_kernel(256);
        let opts = CompileOptions::default();

        // Warm up caches and allocator.
        let w32 = compiler.compile_sass("bench_32", &sass_32, &opts).unwrap();
        assert_eq!(w32.insn_count, 32);
        assert!(w32.legality_ok, "bench_32 legality: {:?}", w32.legality_report);
        let w128 = compiler.compile_sass("bench_128", &sass_128, &opts).unwrap();
        assert_eq!(w128.insn_count, 128);
        assert!(w128.legality_ok, "bench_128 legality: {:?}", w128.legality_report);
        let w256 = compiler.compile_sass("bench_256", &sass_256, &opts).unwrap();
        assert_eq!(w256.insn_count, 256);
        assert!(w256.legality_ok, "bench_256 legality: {:?}", w256.legality_report);

        let iters = if cfg!(debug_assertions) { 5 } else { 50 };
        let mut times_32 = Vec::with_capacity(iters);
        let mut times_128 = Vec::with_capacity(iters);
        let mut times_256 = Vec::with_capacity(iters);
        for _ in 0..iters {
            times_32.push(compiler.compile_sass("bench_32", &sass_32, &opts).unwrap().compile_us);
            times_128.push(compiler.compile_sass("bench_128", &sass_128, &opts).unwrap().compile_us);
            times_256.push(compiler.compile_sass("bench_256", &sass_256, &opts).unwrap().compile_us);
        }
        times_32.sort_by(|a, b| a.total_cmp(b));
        times_128.sort_by(|a, b| a.total_cmp(b));
        times_256.sort_by(|a, b| a.total_cmp(b));
        let med_32 = times_32[times_32.len() / 2];
        let med_128 = times_128[times_128.len() / 2];
        let med_256 = times_256[times_256.len() / 2];

        eprintln!(
            "microjit warm compile median ({} mode): 32-insn = {:.1} us, 128-insn = {:.1} us, 256-insn = {:.1} us",
            if cfg!(debug_assertions) { "debug" } else { "release" },
            med_32,
            med_128,
            med_256
        );

        // Enforce sub-2ms warm 32-insn compile budget in --release builds.
        if !cfg!(debug_assertions) {
            assert!(
                med_32 < 2000.0,
                "warm 32-insn compile latency {:.1} us exceeded 2000 us budget",
                med_32
            );
        }
    }

    #[test]
    fn memory_ldg_stg_tasklet_arms_barriers_before_ret() {
        let compiler = MicroJitCompiler::global_sm103a().unwrap();
        let sass = r#"
            LDG.E R4, [R2.64] ;
            IADD3 R5, PT, PT, R4, 0x7, RZ ;
            STG.E [R2.64], R5 ;
            RET.ABS.NODEC R20 0x0 ;
        "#;
        let out = compiler
            .compile_sass("mem_tasklet", sass, &CompileOptions::default())
            .expect("compile mem_tasklet");
        assert!(out.legality_ok, "memory tasklet legality failed: {:?}", out.legality_report);
        assert_eq!(out.insn_count, 4);

        // Slot 0 (LDG.E) must set a write barrier; slot 1 (IADD3) must wait it; slot 3 (RET) waits 0x3F.
        let ldg_hi = u64::from_le_bytes(out.raw_sass[8..16].try_into().unwrap());
        let ldg_cc = decode_control_code(extract_sched_from_ctrl(ldg_hi));
        assert!(ldg_cc.write_bar < 6, "LDG.E must set a write barrier: {:?}", ldg_cc);

        let add_hi = u64::from_le_bytes(out.raw_sass[16 + 8..16 + 16].try_into().unwrap());
        let add_cc = decode_control_code(extract_sched_from_ctrl(add_hi));
        assert_ne!(
            add_cc.wait_mask & (1 << ldg_cc.write_bar),
            0,
            "IADD3 must wait LDG.E's write barrier: ldg={:?}, add={:?}",
            ldg_cc,
            add_cc
        );

        let ret_hi = u64::from_le_bytes(out.raw_sass[3 * 16 + 8..3 * 16 + 16].try_into().unwrap());
        let ret_cc = decode_control_code(extract_sched_from_ctrl(ret_hi));
        assert_eq!(ret_cc.wait_mask, 0x3F);
        assert_eq!(ret_cc.stall, 5);
        assert!(ret_cc.yield_flag);
    }

    #[test]
    fn bug040_regcount_granule_and_min_regcount_override() {
        let compiler = MicroJitCompiler::global_sm103a().unwrap();
        // R62 would hit BUG-040/075 shadow at regcount=64 -> must round up to 72!
        let sass_r62 = r#"
            MOV R62, 0x1 ;
            IADD3 R62, PT, PT, R62, 0x2, RZ ;
            RET.ABS.NODEC R20 0x0 ;
        "#;
        let out62 = compiler
            .compile_sass("r62_tasklet", sass_r62, &CompileOptions::default())
            .expect("compile r62");
        assert_eq!(out62.max_reg, 62);
        assert_eq!(out62.regcount, 72, "R62 must avoid rc=64 shadow (BUG-040/075)");
        assert!(out62.legality_ok);

        // min_regcount raises small kernels above 32.
        let sass_small = "MOV R4, 0x1 ;\nRET.ABS.NODEC R20 0x0 ;\n";
        let opts_min = CompileOptions {
            min_regcount: Some(64),
            ..CompileOptions::default()
        };
        let out_min = compiler
            .compile_sass("min_rc", sass_small, &opts_min)
            .expect("compile min_rc");
        assert_eq!(out_min.regcount, 64);
    }

    #[test]
    fn frozen_understalled_kernel_flags_legality_false() {
        let compiler = MicroJitCompiler::global_sm103a().unwrap();
        let bad_frozen = r#"
            [B------:R-:W-:-:S01] IADD3 R4, PT, PT, R2, R3, RZ ;
            [B------:R-:W-:-:S01] IADD3 R5, PT, PT, R4, R2, RZ ;
            [B012345:R-:W-:Y:S05] RET.ABS.NODEC R20 0x0 ;
        "#;
        let out = compiler
            .compile_sass("bad_frozen", bad_frozen, &CompileOptions::default())
            .expect("compile bad_frozen");
        assert!(!out.legality_ok, "under-stalled frozen IADD3->IADD3 must fail legality");
        let rep = out.legality_report.as_ref().unwrap();
        assert!(
            !rep["dep"]["findings"].as_array().unwrap().is_empty(),
            "expected dep violation in report: {rep}"
        );
    }

    #[test]
    fn standalone_elf_without_code_prefetch_omits_global_init() {
        let compiler = MicroJitCompiler::global_sm103a().unwrap();
        let opts = CompileOptions {
            emit_elf: true,
            emit_code_prefetch_sym: false,
            ..CompileOptions::for_table(compiler.table())
        };
        let out = compiler
            .compile_sass("plain_elf", "NOP ;\nEXIT ;\n", &opts)
            .expect("compile plain ELF");
        let cubin = out.elf_cubin.as_ref().unwrap();
        let elf_file = ElfFile64::<Endianness>::parse(cubin.as_slice()).unwrap();
        let endian = elf_file.endian();
        let hdr = elf_file.elf_header();
        assert_eq!(hdr.e_flags(endian), SM103A_EF_FLAGS);
        let sections = hdr.sections(endian, cubin.as_slice()).unwrap();
        let names: Vec<String> = sections
            .iter()
            .map(|sh| std::str::from_utf8(sections.section_name(endian, sh).unwrap()).unwrap().to_string())
            .collect();
        assert!(names.iter().any(|n| n == ".text.plain_elf"));
        assert!(!names.iter().any(|n| n == ".nv.global.init"));
        assert!(!names.iter().any(|n| n == ".rela.nv.global.init"));
    }

    #[test]
    fn fail_closed_invalid_inputs() {
        let compiler = MicroJitCompiler::global_sm103a().unwrap();
        let opts = CompileOptions::default();
        assert!(compiler.compile_sass("empty", "   \n// only comments\n", &opts).is_err());
        assert!(compiler.compile_sass("bad_ret_off", "RET.ABS.NODEC R20 0x10 ;\n", &opts).is_err());
        assert!(compiler.compile_sass("double_pred", "@P0 @P1 MOV R0, R1 ;\n", &opts).is_err());
        assert!(compiler.disassemble(&[0u8; 15]).is_err());
    }
}
