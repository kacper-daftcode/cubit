//! Control classes of the synchronisation words (`CUBIT_SYNC_CLASSES=1`, opt-in; sm_120).
//!
//! A kernel built from warp groups talks through words the scheduler had no class for:
//! mbarriers (`SYNCS.*`, `ARRIVES.*`), bulk copies (`UBLKCP`, `UTMALDG` / `UTMASTG`,
//! `UTMACMDFLUSH`, `DEPBAR.LE SB0`, `LDGDEPBAR`), the async-proxy fence (`FENCE.VIEW.ASYNC`),
//! the memory-ordering chains (`MEMBAR.*`, `ERRBAR`, `CGAERRBAR`, `CCTL.IVALL`), named
//! barriers (`BAR.ARV`), `USETMAXREG`, and the words nvcc wraps warp-wide operations in
//! (`WARPSYNC`, `ENDCOLLECTIVE`, `YIELD`, `NANOSLEEP`). Their rows are `ctrl_class none` or a
//! static class, so a cubit-scheduled kernel got them without a barrier and at the ISA default
//! stall: `SYNCS.PHASECHK.TRANS64.TRYWAIT P0, ...` followed one cycle later by `@!P0 BRA`
//! reads the stale predicate.
//!
//! This module is what ptxas does with them, as the frozen census shows it (the served
//! MoE cubin of vLLM-Moet, 36 kernels, and the primitive probe of `docs/SM120_ASYNC_IDIOMS.md`)
//! and as the floor probes of `tools/stallfloor/syncfloor_*.py` measure it on silicon:
//!
//! | word | write barrier | read barrier on | stall | waits |
//! |---|---|---|---|---|
//! | `SYNCS.PHASECHK.TRANS64[.TRYWAIT] P, [a], R` | on the predicate (a scoreboard result) | `a`, `R` | 2 | the fence / init token |
//! | `USETMAXREG.TRY_ALLOC.CTAPOOL UP, n` | on the uniform predicate | – | 2 | – |
//! | `SYNCS.EXCH.64 URZ, [a], UR` (init) | a token the next mbarrier word / `BAR` waits | `a`, `UR` | 2 | the fence token |
//! | `SYNCS.ARRIVE.TRANS64[.A1T0] RZ, [a], R` | – | `a`, `R` | 1 | the fence / init token |
//! | `SYNCS.CCTL.IVALL` | a token the next mbarrier word / `BAR` waits | – | 2 | the fence token |
//! | `ARRIVES.LDGSTSBAR.64.ARVCNT [a]` | – | – | 1 (8 in front of a branch) | – |
//! | `FENCE.VIEW.ASYNC.{S,G}` | a token the next mbarrier / bulk word waits | – | 2 | – |
//! | `UBLKCP.S.G`, `UTMALDG` (the loads) | – | every operand | 12 | the fence token |
//! | `UBLKCP.G.S`, `UTMASTG` (the stores) | – | every operand | 1 | the fence token |
//! | `UTMACMDFLUSH` | – | scoreboard 0 (the group) | 1 | – |
//! | `LDGDEPBAR` | scoreboard 0 (the group) | – | 1 | – |
//! | `DEPBAR.LE SB0, n` | – | – | 4, no yield | – |
//! | `MEMBAR.{ALL,SC}.{GPU,SYS}` | – | – | 6 | – |
//! | `MEMBAR.*.CTA` | – | – | 6 (0 in front of another `MEMBAR`) | – |
//! | `ERRBAR` | – | – | 0, no yield | – |
//! | `CGAERRBAR` | – | – | 6 | – |
//! | `CCTL.IVALL` | – | – | 1 (4 in front of a memory instruction) | the barrier of the `.STRONG` load / atomic in front of it (the acquire) |
//! | `BAR.ARV` | – | – | 8 | – |
//! | `NANOSLEEP[.SYNCS]`, `YIELD`, `WARPSYNC.*`, `ENDCOLLECTIVE` | – | – | 5 | their guard's producer |
//!
//! What a plain instruction text of nvcc needs beyond the classes (found on the served MoE
//! kernels `fc1` / `fc2`; "law" = broken ALONE on ptxas's own schedule of the kernel the bits are
//! wrong or the launch faults on sm_120 silicon, "practice" = ptxas never does otherwise but the
//! single break gives identical bits; `docs/SM120_ASYNC_IDIOMS.md`, "What an nvcc kernel needs"):
//!
//! * **law — every definition and use**: the scheduler's operand convention misses the predicate
//!   destination of `LOP3` and the register behind it, the second register of `LDCU.64`,
//!   `UISETP`'s uniform predicate, `R2P` / `P2R`, the high half of a `.64` address base and of a
//!   64-bit register operand (`certified_xfer`, `predicate_register_xfer`, `wide_address_uses`,
//!   `wide_operand_uses`) — a guarded instruction one cycle behind its `LOP3` gives wrong bits
//!   (ptxas: 13), a load one cycle behind the `LEA.HI.X` of its address faults (ptxas: 5);
//! * **law — a reader holds its operands against a fast overwriter** (`hold_need`, a
//!   write-after-read distance no barrier covers): an MMA its source registers for 8 cycles (a
//!   register of its A or B fragment: wrong bits at 2 and at 4, identical at 6; of its accumulator:
//!   wrong at 7), a uniform-datapath instruction its uniform operands for 3 against a `UMOV` (a fault at 1 and at 2);
//! * **law — `F2F` is a scoreboard result** (`unlisted_scoreboard_result`): no variable-latency
//!   list named it; its reader 2 … 15 cycles behind and without a wait gives wrong bits (`BREV`
//!   the same by census);
//! * **law — the collective region** (below): the instruction in front of `WARPSYNC.COLLECTIVE`
//!   at S01 / S02 is an illegal-instruction fault, the region's `SHFL` at S01 gives wrong bits;
//! * practice — a result has landed before the warp's thread set changes (`settle_need`): 7 cycles
//!   for an ALU result, 13 for a predicate, 29 for an MMA in front of `BSYNC` / `CALL` /
//!   `WARPSYNC.COLLECTIVE` / `NANOSLEEP.SYNCS` / `EXIT`, 4 in front of `BRX` / `RET`, an MMA 14 in
//!   front of a conditional branch (11 single-row controls on the register and MMA rows:
//!   identical bits);
//! * practice — control transfers at stall 5 or more with yield (`is_unlisted_transfer`: `BRX`,
//!   `JMX`, `PRET`, `BPT` were ALU instructions for the scheduler; a `BRX` at S01 alone:
//!   identical bits);
//! * practice — a reuse flag only on a word with yield and a stall of 1 or 2 (`settle_reuse`;
//!   10 155 of 10 155 reuse words; ten flags at S03 / S05 without yield: identical bits);
//! * practice — no wait mask on `LDGSTS`, `SYNCS.ARRIVE`, the re-check `SYNCS.PHASECHK`, `FENCE`,
//!   the pads (`never_waits`; 0 of 2 433; such a wait: identical bits).
//!
//! A collective region — `WARPSYNC.COLLECTIVE R, L ; SHFL ... ; ENDCOLLECTIVE`, the fallback
//! nvcc emits behind the `BRA.DIV` of every `shfl.sync` — has its own shape under ptxas
//! (1 808 of 1 808 regions of the census): the instruction in front of the `WARPSYNC` carries
//! stall 7 without yield (6 on a local store), the shuffle sets a write barrier AND a read
//! barrier on two scoreboards at stall 2, and `ENDCOLLECTIVE` waits both: nothing of the
//! region is in flight when the warp's mask is restored.
//!
//! Scoreboard 0 belongs to the copy group in a kernel that commits one (`LDGDEPBAR`,
//! `UTMACMDFLUSH`): ptxas gives it to nothing else there (10 of 10 kernels of the census; a
//! kernel that only waits, `DEPBAR.LE SB0, 0` in front of its `EXIT`, uses it freely).
//!
//! The hooks are in `scheduling_pass.rs` (`insn_needs_write_bar`, the wait / barrier
//! capability, `dest_regs` / `src_regs`, the stall of `schedule`, the uses and the colouring
//! of `reallocate_barriers`) and in the assembler (the encoder's static classes get the
//! scheduler's control code injected; the legacy convergence-barrier byte is not written).
//! With the switch unset none of them runs: the default path is byte for byte.

use crate::ir::{Instruction, Operand};

/// Run `f` with `sync_class::enabled()` explicitly set to `val` on the current thread,
/// without mutating process environment variables or global atomics.
///
/// Clones the currently active thread-local [`crate::sched_config::SchedConfig`]
/// (or snapshots [`crate::sched_config::SchedConfig::from_env`] if none is active),
/// sets `sync_classes = Some(val)`, and runs `f` via [`crate::sched_config::with_config`].
pub fn with_enabled<R>(val: bool, f: impl FnOnce() -> R) -> R {
    let mut cfg = crate::sched_config::current_config()
        .unwrap_or_else(crate::sched_config::SchedConfig::from_env);
    cfg.sync_classes = Some(val);
    crate::sched_config::with_config(&cfg, f)
}

/// Alias for [`with_enabled`]: execute `f` with `sync_class::enabled()` set to `on`
/// via the unified thread-local [`crate::sched_config::SchedConfig`], without touching
/// process-global environment variables.
pub fn with_sync_classes<R>(on: bool, f: impl FnOnce() -> R) -> R {
    with_enabled(on, f)
}

/// `CUBIT_SYNC_CLASSES=1` (from the active thread-local [`crate::sched_config::SchedConfig`]
/// or process environment). Also implied by `CUBIT_KEEP_BARRIERS=1`, since barrier-preserving
/// stall re-solving on frozen ptxas SASS requires the full sync-class operand/CFG model and must
/// never run legacy `apply_convergence_barriers` over frozen `BRA`/`JMP` words.
pub fn enabled() -> bool {
    crate::sched_config::env_var("CUBIT_SYNC_CLASSES").as_deref() == Some("1")
        || crate::sched_config::env_var("CUBIT_KEEP_BARRIERS").as_deref() == Some("1")
}

/// Ordering tokens: pseudo-registers of the barrier allocator (never a real register key —
/// GPRs are 0..=254, predicates 256.., uniform keys carry bit 9).
pub const TOKEN_FENCE: u16 = 0x4000;
/// The mbarrier state behind `SYNCS.EXCH.64` (init) / `SYNCS.CCTL.IVALL`.
pub const TOKEN_MBAR: u16 = 0x4001;
/// The constant-cache deep invalidate behind `CCTL.E.C.LDCU.IV.DEEP [URn]` before `UTMACCTL.IV`.
pub const TOKEN_CCTL: u16 = 0x4002;
/// The TMEM readout behind `LDTM.xN` before `SYNCS.ARRIVE` releases TMEM back to the MMA warp.
pub const TOKEN_TMEM: u16 = 0x4004;
/// CTA register-pool release behind `USETMAXREG.DEALLOC.CTAPOOL` before subsequent use.
pub const TOKEN_REGPOOL: u16 = 0x4005;
/// CTA memory-barrier completion (`MEMBAR.ALL.CTA` `:R<bar>`) waited by `FENCE.VIEW.ASYNC`.
pub const TOKEN_MEMBAR: u16 = 0x4006;

/// What a write barrier of a synchronisation word stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteBar {
    None,
    /// the word's predicate / uniform-predicate result (variable latency: a scoreboard result)
    Result,
    /// an ordering token: no register, the next word of the family waits it
    Token(u16),
    /// the copy group's scoreboard, always 0 (`LDGDEPBAR`)
    Group,
}

/// The control class of one synchronisation word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncClass {
    pub name: &'static str,
    pub write_bar: WriteBar,
    /// every register operand is read late (asynchronously): a read barrier protects it
    pub late_operands: bool,
    /// the word's read barrier is the copy group's scoreboard 0 (`UTMACMDFLUSH`)
    pub group_read_bar: bool,
    /// tokens the word waits for
    pub waits: &'static [u16],
    /// issue floor: the word's stall
    pub stall: u8,
    pub yield_flag: bool,
}

impl SyncClass {
    const fn new(name: &'static str, stall: u8, yield_flag: bool) -> Self {
        SyncClass { name, write_bar: WriteBar::None, late_operands: false, group_read_bar: false, waits: &[], stall, yield_flag }
    }
    const fn wb(mut self, w: WriteBar) -> Self {
        self.write_bar = w;
        self
    }
    const fn late(mut self) -> Self {
        self.late_operands = true;
        self
    }
    const fn waits(mut self, w: &'static [u16]) -> Self {
        self.waits = w;
        self
    }
    pub fn sets_write_barrier(&self) -> bool {
        self.write_bar != WriteBar::None
    }
}

fn has(insn: &Instruction, m: &str) -> bool {
    insn.opcode_full.split('.').any(|x| x == m)
}

/// An instruction under `@!PT` never executes: ptxas places `@!PT LDS RZ, [RZ]` in front of a
/// run of `LDGSTS` as padding. It sets no barrier and waits for nothing.
pub fn never_executes(insn: &Instruction) -> bool {
    insn.guard.as_ref().is_some_and(|g| g.pred == 7 && g.negated)
}

/// The class of `insn`, or `None` when it is not a synchronisation word.
pub fn classify(insn: &Instruction) -> Option<SyncClass> {
    let op = insn.opcode.as_str();
    if never_executes(insn) {
        return Some(SyncClass::new("never-executed pad", 1, true));
    }
    let c = match op {
        "SYNCS" => {
            if has(insn, "PHASECHK") {
                SyncClass::new("mbarrier phase check", 2, true).wb(WriteBar::Result).late().waits(&[TOKEN_FENCE, TOKEN_MBAR])
            } else if has(insn, "EXCH") {
                SyncClass::new("mbarrier init", 2, true).wb(WriteBar::Token(TOKEN_MBAR)).late().waits(&[TOKEN_FENCE])
            } else if has(insn, "ARRIVE") {
                SyncClass::new("mbarrier arrive", 1, true).late().waits(&[TOKEN_FENCE, TOKEN_MBAR, TOKEN_TMEM])
            } else if has(insn, "CCTL") {
                SyncClass::new("mbarrier cache control", 2, true).wb(WriteBar::Token(TOKEN_MBAR)).waits(&[TOKEN_FENCE])
            } else {
                SyncClass::new("mbarrier word", 2, true).late().waits(&[TOKEN_FENCE, TOKEN_MBAR])
            }
        }
        "ARRIVES" => SyncClass::new("copy arrive", 1, true).waits(&[TOKEN_MBAR]),
        "FENCE" => SyncClass::new("async-proxy fence", 2, true)
            .wb(WriteBar::Token(TOKEN_FENCE))
            .waits(&[TOKEN_MEMBAR, TOKEN_TMEM]),
        "UBLKCP" => {
            // `.S.G` = global -> shared (the load: ptxas issues it at S12), `.G.S` the store
            let load = insn.opcode_full.contains(".S.G") || insn.opcode_full.contains(".S.S");
            SyncClass::new("bulk copy", if load { 12 } else { 1 }, !load).late().waits(&[TOKEN_FENCE])
        }
        "UMEMSETS" => SyncClass::new("async smem zero", 1, true).late(),
        "UTMALDG" => SyncClass::new("tensor-map load", 12, false).late().waits(&[TOKEN_FENCE]),
        "UTMASTG" => SyncClass::new("tensor-map store", 1, true).late().waits(&[TOKEN_FENCE]),
        "UTMAPF" => SyncClass::new("tensor-map prefetch", 1, true).late().waits(&[TOKEN_CCTL]),
        "UTMACCTL" => SyncClass::new("tma cache control", 1, true).late().waits(&[TOKEN_CCTL]),
        "UGETNEXTWORKID" => SyncClass::new("clc work request", 6, true).late().waits(&[TOKEN_FENCE, TOKEN_MBAR]),
        "UTCQMMA" | "UTCHMMA" | "UTCIMMA" | "UTCMMA" | "UTCOMMA" => {
            SyncClass::new("tcgen05 mma", 1, true).late().waits(&[TOKEN_FENCE])
        }
        "UTCCP" => SyncClass::new("tcgen05 smem->tmem copy", 1, true).late().waits(&[TOKEN_FENCE]),
        "UTCBAR" => SyncClass::new("tcgen05 mbarrier arrive", 1, true).late().waits(&[TOKEN_FENCE]),
        "STTM" => SyncClass::new("tcgen05 tmem store", 1, true).late().waits(&[TOKEN_FENCE]),
        "UTCATOMSWS" if matches!(insn.operands.first(), Some(Operand::UReg { is_zero: true, .. })) => {
            // `UTCATOMSWS.AND URZ, URn`: deallocates TMEM without returning a result; reads URn late.
            SyncClass::new("tcgen05 tmem dealloc", 1, true).late()
        }
        "UTMACMDFLUSH" => {
            let mut c = SyncClass::new("bulk commit", 1, true);
            c.group_read_bar = true;
            c
        }
        "LDGDEPBAR" => SyncClass::new("copy-group commit", 1, true).wb(WriteBar::Group),
        "DEPBAR" => SyncClass::new("copy-group wait", 4, false),
        "MEMBAR" => SyncClass::new("memory barrier", 6, true),
        "ERRBAR" => SyncClass::new("error barrier", 0, false),
        "CGAERRBAR" => SyncClass::new("cga error barrier", 6, true),
        "CCTL" if has(insn, "IVALL") => SyncClass::new("L1 invalidate", 1, true),
        // `CCTL.E.C.LDCU.IV.DEEP [URn]` (sm_103a tensor-map constant-cache deep invalidate):
        // sets a write barrier that the immediately following `UTMACCTL.IV [URn]` waits on,
        // and reads the 64-bit uniform address pair `URn:UR(n+1)` late.
        "CCTL" if has(insn, "LDCU") && line_address_ur(insn).is_some() => {
            SyncClass::new("const-cache invalidate", 2, true).wb(WriteBar::Token(TOKEN_CCTL)).late()
        }
        // cache control on ONE line (`CCTL.E.RML2 [R48]` behind a `.STRONG` load, `CCTL.E.PF2
        // [R4+0x80]`): the address is read late, like a store's -- ptxas puts a read barrier on
        // every one of them (52 of 52 in the two censuses) and the next writer of the address
        // waits it. Without the class the word had no late operand: the next work item's
        // `IMAD.WIDE R48, ...` overwrote the address of a line control still in flight (served
        // fc2: wrong bits with cubit's barriers under the vendor's own stalls).
        "CCTL" if line_address(insn).is_some() || line_address_ur(insn).is_some() => {
            SyncClass::new("cache-line control", 1, true).late()
        }
        "BAR" if has(insn, "ARV") => SyncClass::new("named-barrier arrive", 8, true),
        "USETMAXREG" => {
            if has(insn, "TRY_ALLOC") {
                SyncClass::new("register-pool allocation", 2, true).wb(WriteBar::Result)
            } else {
                // DEALLOC: async CTA reg-pool release (ptxas: S00 no-Y; W<bar> waited on sm_10x)
                SyncClass::new("register-pool release", 0, false).wb(WriteBar::Token(TOKEN_REGPOOL))
            }
        }
        "NANOSLEEP" => SyncClass::new("sleep", 5, true),
        "YIELD" => SyncClass::new("yield", 5, true),
        "WARPSYNC" => SyncClass::new("warp sync", 5, true),
        "ENDCOLLECTIVE" => SyncClass::new("end of a collective region", 5, true),
        _ => return None,
    };
    Some(c)
}

/// The stall of `insns[i]` under its class, with the two context rules of ptxas's practice.
pub fn stall_of(insns: &[Instruction], i: usize, c: &SyncClass) -> u8 {
    let next = insns.get(i + 1).map(|x| x.opcode.as_str()).unwrap_or("");
    match insns[i].opcode.as_str() {
        // `MEMBAR.ALL.CTA [S00]; MEMBAR.ALL.GPU [S06]`: the chain's first word carries no stall
        "MEMBAR" if next == "MEMBAR" => 0,
        // the invalidate in front of a memory instruction keeps the memory-pipe spacing
        "CCTL" if is_memory_op(next) => 4,
        // a run of line controls keeps the spacing too (ptxas: `@P1 CCTL.E.RML2 [R48]` ... at S04)
        "CCTL" if next == "CCTL" && line_address(&insns[i]).is_some() => 4,
        // an `ARRIVES` in front of a branch settles first (ptxas: S08, 49 of 49)
        "ARRIVES" if matches!(next, "BRA" | "BRX" | "JMP" | "EXIT" | "RET") => 8,
        _ => c.stall,
    }
}

/// The base register of the line a `CCTL.E.*` word names.
fn line_address(insn: &Instruction) -> Option<u8> {
    insn.operands.iter().find_map(|o| match o {
        Operand::Addr { base_reg: Some(b), .. } if *b != 255 => Some(*b),
        _ => None,
    })
}

/// The uniform base register of the line a `CCTL.E.* [URn]` word names.
fn line_address_ur(insn: &Instruction) -> Option<u8> {
    insn.operands.iter().find_map(|o| match o {
        Operand::Addr { base_reg: None, ur_reg: Some(u), .. } if *u < 255 => Some(*u),
        _ => None,
    })
}

/// Extract uniform register(s) referenced inside tcgen05/TMA label operands:
/// `gdesc[URn]` (64-bit pair `URn:URn+1`), `desc[URn]` (64-bit pair `URn:URn+1`),
/// `tmem[URn(+off)]` (32-bit `URn`), `idesc[URn]` (32-bit `URn`).
/// Returns `(base_ur, is_64bit_pair)`; ignores `URZ` and absolute `tmem[0x...]`.
pub fn desc_label_ur(s: &str) -> Option<(u8, bool)> {
    let (prefix, is_pair) = if s.starts_with("gdesc[UR") {
        ("gdesc[UR", true)
    } else if s.starts_with("desc[UR") {
        ("desc[UR", true)
    } else if s.starts_with("tmem[UR") {
        ("tmem[UR", false)
    } else if s.starts_with("idesc[UR") {
        ("idesc[UR", false)
    } else {
        return None;
    };
    let rest = s.strip_prefix(prefix)?;
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    let n: u8 = rest[..end].parse().ok()?;
    if n == 255 {
        return None;
    }
    Some((n, is_pair))
}

fn tma_rank(insn: &Instruction) -> u16 {
    if insn.opcode_full.contains(".GATHER4") || insn.opcode_full.contains(".SCATTER4") {
        // 1 col + 4 row indices => 5 coordinate URs.
        return 5;
    }
    for (m, r) in [(".5D", 5), (".4D", 4), (".3D", 3), (".2D", 2), (".1D", 1)] {
        if insn.opcode_full.contains(m) {
            return r;
        }
    }
    0
}

fn is_memory_op(op: &str) -> bool {
    matches!(op, "LDG" | "LD" | "LDS" | "LDL" | "LDSM" | "STG" | "ST" | "STS" | "STL" | "STSM" | "LDGSTS" | "ATOM" | "ATOMG" | "ATOMS" | "RED" | "REDG")
}

/// Predicate result of a phase check: `(uniform, predicate number)`.
pub fn result_pred(insn: &Instruction) -> Option<(bool, u8)> {
    match classify(insn)?.write_bar {
        WriteBar::Result => match insn.operands.first() {
            Some(Operand::Pred { num, .. }) if *num < 7 => Some((false, *num)),
            Some(Operand::UPred { num, .. }) if *num < 7 => Some((true, *num)),
            _ => None,
        },
        _ => None,
    }
}

/// Every register a synchronisation word reads: `(uniform, number)`; RZ / URZ never count.
/// The words name their operands in forms the generic source scan does not see (an address
/// that is a uniform register alone, a first operand that is a source, tcgen05/TMA
/// `gdesc[UR]`/`tmem[UR]`/`idesc[UR]`/`desc[UR]` labels, and implicit TMA/bulk-copy UR tuples).
pub fn source_regs(insn: &Instruction) -> Vec<(bool, u16)> {
    let mut out: Vec<(bool, u16)> = Vec::new();
    if never_executes(insn) {
        return out;
    }
    let mut push = |u: bool, r: u16| {
        // RZ is 255; on sm_103a UR63..UR254 are real registers and URZ is 255 (or is_zero).
        // Predicate keys sit at PRED_KEY.. / UPRED_KEY.. (>= 256) and are never zero-filtered.
        let zero = r == 255;
        if !zero && !out.contains(&(u, r)) {
            out.push((u, r));
        }
    };
    let op = insn.opcode.as_str();
    let is_utc_mma = matches!(op, "UTCQMMA" | "UTCHMMA" | "UTCIMMA" | "UTCMMA" | "UTCOMMA");
    let mut addr_ord = 0usize;
    for (op_idx, o) in insn.operands.iter().enumerate() {
        match o {
            Operand::Reg { num, .. } => {
                push(false, *num as u16);
                // `STTM.xN tmem[URn], Rm`: reads N consecutive GPRs Rm..Rm+N-1 (e.g. .x2/.x16/.x32).
                if op == "STTM" && *num < 255 {
                    let w: u16 = insn
                        .opcode_full
                        .split('.')
                        .find_map(|seg| seg.strip_prefix('x').and_then(|d| d.parse::<u16>().ok()))
                        .unwrap_or(1);
                    for r in 1..w {
                        if (*num as u16) + r < 255 {
                            push(false, *num as u16 + r);
                        }
                    }
                }
            }
            Operand::UReg { num, is_zero, .. } if !*is_zero => push(true, *num as u16),
            Operand::Pred { num, .. } if *num < 7 => {
                // On SYNCS.PHASECHK, operand 0 is the predicate result (not a source).
                if !(op == "SYNCS" && op_idx == 0 && has(insn, "PHASECHK")) {
                    push(false, crate::scheduling_pass::PRED_KEY + *num as u16);
                }
            }
            Operand::UPred { num, .. } if *num < 7 => {
                // On USETMAXREG.TRY_ALLOC, operand 0 is the uniform predicate result.
                if !(op == "USETMAXREG" && op_idx == 0 && has(insn, "TRY_ALLOC")) {
                    push(true, crate::scheduling_pass::UPRED_KEY + *num as u16);
                }
            }
            Operand::Addr { base_reg, ur_reg, .. } => {
                if let Some(b) = base_reg {
                    push(false, *b as u16);
                    // the line of a cache control is a 64-bit address without the suffix
                    if op == "CCTL" && *b < 254 {
                        push(false, *b as u16 + 1);
                    }
                }
                if let Some(u) = ur_reg {
                    if *u < 255 {
                        push(true, *u as u16);
                        match op {
                            "UTMALDG" | "UTMASTG" => {
                                if addr_ord == 0 {
                                    // [UR_smem]: UR_smem = smem addr; for UTMALDG, UR_smem+1 =
                                    // mbarrier addr, followed by `rank` coordinate URs.
                                    let extra = (if op == "UTMALDG" { 1 } else { 0 }) + tma_rank(insn);
                                    for k in 1..=extra {
                                        if (*u as u16) + k < 255 {
                                            push(true, *u as u16 + k);
                                        }
                                    }
                                } else if addr_ord == 1 && *u < 254 {
                                    // [UR_tmap]: 64-bit tensor map address pair UR_tmap:UR_tmap+1.
                                    push(true, *u as u16 + 1);
                                }
                            }
                            "UTMAPF" => {
                                if addr_ord == 0 {
                                    // [UR_coords]: `rank` consecutive coordinate URs (no smem/mbar!).
                                    let extra = tma_rank(insn).saturating_sub(1);
                                    for k in 1..=extra {
                                        if (*u as u16) + k < 255 {
                                            push(true, *u as u16 + k);
                                        }
                                    }
                                } else if addr_ord == 1 && *u < 254 {
                                    // [UR_tmap]: 64-bit tensor map address pair UR_tmap:UR_tmap+1.
                                    push(true, *u as u16 + 1);
                                }
                            }
                            "UGETNEXTWORKID" => {
                                // Both [URn] (addr_ord 0) and [URn+1] (addr_ord 1) are single 32-bit SMEM addrs.
                            }
                            "UBLKCP" | "UBLKRED" => {
                                // Operand 0 ([UR_dst]): always a 2-UR pair — (smem_dst, mbarrier) for .S.G/.S.S,
                                // or 64-bit global destination pointer UR_dst:UR_dst+1 for .G.S/.G.G.
                                // Operand 1 ([UR_src]): 64-bit global source pointer UR_src:UR_src+1 ONLY for .S.G/.G.G
                                // (single 32-bit smem offset for .G.S/.S.S).
                                let src_is_global = insn.opcode_full.contains(".S.G") || insn.opcode_full.contains(".G.G");
                                if (addr_ord == 0 || (addr_ord == 1 && src_is_global)) && *u < 254 {
                                    push(true, *u as u16 + 1);
                                }
                            }
                            "UBLKPF" => {
                                // Operand 0 ([UR_gmem]): 64-bit global prefetch address pair URn:URn+1
                                // (e.g. `UBLKPF.L2 [UR6], UR4` reads UR6:UR7 and UR4).
                                if addr_ord == 0 && *u < 254 {
                                    push(true, *u as u16 + 1);
                                }
                            }
                            "CCTL" | "UTMACCTL" => {
                                // 64-bit uniform address / tensor-map descriptor pointer.
                                if *u < 254 {
                                    push(true, *u as u16 + 1);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                addr_ord += 1;
            }
            Operand::Desc { ur_idx, base_reg, .. } => {
                if *ur_idx < 255 {
                    push(true, *ur_idx as u16);
                    if *ur_idx < 254 {
                        push(true, *ur_idx as u16 + 1);
                    }
                }
                if let Some(b) = base_reg {
                    push(false, *b as u16);
                }
            }
            Operand::Label(s) => {
                if let Some((u, is_pair)) = desc_label_ur(s) {
                    push(true, u as u16);
                    // Block-scaled 7-operand UTCQMMA carries scale-factor TMEM pair (SFA, SFB)
                    // in operand 5 (`tmem[URn]` -> URn:URn+1).
                    let sf_tmem_pair = is_utc_mma && op_idx == 5 && insn.operands.len() >= 7 && s.starts_with("tmem[UR");
                    if (is_pair || sf_tmem_pair) && u < 254 {
                        push(true, u as u16 + 1);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Registers guarded by a synchronisation word's `:R` read barrier.
///
/// On `sm_100a`/`sm_103a`, `SYNCS.PHASECHK.*` reads `[URn]` in Stage-0 (already guarded by
/// `uALU -> SYNCS = 9` / `R2UR -> SYNCS = 13`), so its `:R` read barrier guards GPR operands only
/// (phase register `Rm` and any GPR address base `[Ra+URn]`). Likewise `STTM.xN tmem[URn], Rm`
/// latches `tmem[URn]` at Stage-0 (`R2UR -> STTM = 13`, `UIADD3 -> STTM = 9`), so its `:R` guards
/// only data GPRs `Rm..Rm+N-1`.
pub fn late_read_regs(insn: &Instruction, is_sm10x: bool) -> Vec<(bool, u16)> {
    let regs = source_regs(insn);
    if is_sm10x
        && ((insn.opcode == "SYNCS" && has(insn, "PHASECHK")) || insn.opcode == "STTM")
    {
        regs.into_iter().filter(|(u, _)| !*u).collect()
    } else {
        regs
    }
}

/// True when the word names its operands itself (see `source_regs`): the generic scan of
/// `scheduling_pass::src_regs` treats operand 0 as a destination.
pub fn owns_operands(insn: &Instruction) -> bool {
    never_executes(insn)
        || matches!(
            insn.opcode.as_str(),
            "SYNCS"
                | "ARRIVES"
                | "UBLKCP"
                | "UBLKPF"
                | "UBLKRED"
                | "UMEMSETS"
                | "UTMALDG"
                | "UTMASTG"
                | "UTMAPF"
                | "UTMACMDFLUSH"
                | "UTMACCTL"
                | "UGETNEXTWORKID"
                | "UTCQMMA"
                | "UTCHMMA"
                | "UTCIMMA"
                | "UTCMMA"
                | "UTCOMMA"
                | "UTCCP"
                | "UTCBAR"
                | "STTM"
                | "LDGDEPBAR"
                | "DEPBAR"
                | "FENCE"
                | "USETMAXREG"
                | "WARPSYNC"
        )
        || (insn.opcode == "CCTL" && (line_address(insn).is_some() || line_address_ur(insn).is_some()))
        || (insn.opcode == "UTCATOMSWS" && matches!(insn.operands.first(), Some(Operand::UReg { is_zero: true, .. })))
}

/// The collective region instruction `i` stands in: `(WARPSYNC.COLLECTIVE, ENDCOLLECTIVE)`.
/// The region is straight-line code of a few instructions (a shuffle, or a pad).
pub fn collective_region(insns: &[Instruction], i: usize) -> Option<(usize, usize)> {
    const SPAN: usize = 6;
    let is_entry = |x: &Instruction| x.opcode == "WARPSYNC" && has(x, "COLLECTIVE");
    if is_entry(&insns[i]) || insns[i].opcode == "ENDCOLLECTIVE" {
        return None;
    }
    let straight = |x: &Instruction| !matches!(x.opcode.as_str(), "BRA" | "BRX" | "JMP" | "EXIT" | "RET" | "CALL" | "BSYNC" | "BSSY" | "WARPSYNC" | "ENDCOLLECTIVE");
    let mut a = i;
    loop {
        if a == 0 || i - a >= SPAN {
            return None;
        }
        a -= 1;
        if is_entry(&insns[a]) {
            break;
        }
        if !straight(&insns[a]) {
            return None;
        }
    }
    let mut e = i;
    loop {
        e += 1;
        if e >= insns.len() || e - i > SPAN {
            return None;
        }
        if insns[e].opcode == "ENDCOLLECTIVE" {
            return Some((a, e));
        }
        if !straight(&insns[e]) {
            return None;
        }
    }
}

/// The stall an instruction in front of a collective region carries (ptxas: 7, no yield).
pub const COLLECTIVE_ENTRY_STALL: u8 = 7;
/// The stall of the shuffle inside a collective region (ptxas: 2, with its two barriers).
pub const COLLECTIVE_BODY_STALL: u8 = 2;

/// True when the next instruction opens a collective region.
pub fn enters_collective(insns: &[Instruction], i: usize) -> bool {
    insns.get(i + 1).is_some_and(|x| x.opcode == "WARPSYNC" && has(x, "COLLECTIVE"))
}

/// A control transfer the scheduler has no class for. ptxas issues every transfer at stall 5 or
/// more, with yield (`BRX` 58 of 58 at `[Y:S05]`, `RET`, `CALL`, `BPT`, `BREAK` likewise): the
/// instruction behind a branch must not issue before the branch has resolved. The scheduler's
/// own list (`BRA`, `JMP`, `CALL`, `RET`, `EXIT`, ...) lacks the register-indirect forms -- a
/// `BRX` got an ALU stall of 1 under `CUBIT_SCHED2`. ptxas's practice, followed here; alone on
/// ptxas's own schedule of the served `fc1` a `BRX` at S01 gives identical bits (2026-11-10).
pub fn is_unlisted_transfer(insn: &Instruction) -> bool {
    matches!(insn.opcode.as_str(), "BRX" | "BRXU" | "JMX" | "JMXU" | "PRET" | "BPT")
}

/// The stall floor of a control transfer.
pub const TRANSFER_STALL: u8 = 5;

/// Words ptxas never puts a wait mask on (the served MoE cubin, 128 528 instructions: `LDGSTS`
/// 0 of 1 163, `SYNCS.ARRIVE*` 0 of 168, the re-check `SYNCS.PHASECHK.TRANS64` 0 of 200, `FENCE`
/// 0 of 27, the never-executed pads 0 of 875): the wait goes on the instruction in front.
/// Practice, not a law: a wait on every `LDGSTS` (27), `SYNCS.ARRIVE` (4) and re-check (5) of the
/// served `fc1` gives identical bits on silicon. `CUBIT_SYNC_WAIT_ALL=1` lets them wait.
pub fn never_waits(insn: &Instruction) -> bool {
    if crate::sched_config::env_var("CUBIT_SYNC_WAIT_ALL").as_deref() == Some("1") {
        return false;
    }
    if never_executes(insn) {
        return true; // a pad under `@!PT` (ptxas: 0 of 875 wait)
    }
    match insn.opcode.as_str() {
        "LDGSTS" | "FENCE" => true,
        "SYNCS" => has(insn, "ARRIVE") || (has(insn, "PHASECHK") && !has(insn, "TRYWAIT")),
        _ => false,
    }
}

/// Clear `.reuse` operand marks AND covert `!rsd[122..=124:1]` reuse residue bits on `insn`.
/// Returns `true` if at least one operand `.reuse` mark or reuse residue bit was removed.
pub fn drop_reuse(insn: &mut Instruction) -> bool {
    let mut dropped = false;
    for o in insn.operands.iter_mut() {
        if let Operand::Reg { reuse, .. } | Operand::UReg { reuse, .. } = o {
            if *reuse {
                *reuse = false;
                dropped = true;
            }
        }
    }
    if let Some(rsd) = insn.rsd.as_mut() {
        let before = rsd.len();
        rsd.retain(|&(bit, _)| !(122..=124).contains(&bit));
        if rsd.len() != before {
            dropped = true;
        }
        if rsd.is_empty() {
            insn.rsd = None;
        }
    }
    dropped
}

/// The operand-reuse flag (`R6.reuse`) under a changed schedule (ptxas's practice, followed
/// conservatively: ten flags at S03 / S05 without yield give identical bits on silicon, which
/// does not show the flag is safe at any stall). ptxas sets it only on a word
/// with yield and a stall of 1 or 2 (10 155 of 10 155 reuse words of the served MoE cubin: 7 476
/// at S01, 2 679 at S02; nvdisasm does not even render `.reuse` without the yield bit). A plain
/// instruction text of nvcc carries the flags of ptxas's schedule: where this schedule gives the
/// word another stall the flag is dropped (the operand is read from the register file -- always
/// correct), where it keeps a stall of 1 or 2 the word keeps its yield. Covert `!rsd[122..=124]`
/// reuse residue bits from disassembled vendor `Y=0` words are always stripped on non-frozen words.
pub fn settle_reuse(insns: &mut [Instruction]) -> usize {
    let mut dropped = 0;
    for ins in insns.iter_mut().filter(|x| !x.hand_sched) {
        let mut rsd_dropped = false;
        if let Some(rsd) = ins.rsd.as_mut() {
            let before = rsd.len();
            rsd.retain(|&(bit, _)| !(122..=124).contains(&bit));
            if rsd.len() != before {
                rsd_dropped = true;
            }
            if rsd.is_empty() {
                ins.rsd = None;
            }
        }
        let flagged = ins.operands.iter().any(|o| matches!(o, Operand::Reg { reuse: true, .. } | Operand::UReg { reuse: true, .. }));
        if !flagged {
            if rsd_dropped {
                dropped += 1;
            }
            continue;
        }
        if (1..=2).contains(&ins.ctrl.stall) {
            ins.ctrl.yield_flag = true;
            if rsd_dropped {
                dropped += 1;
            }
        } else {
            for o in ins.operands.iter_mut() {
                if let Operand::Reg { reuse, .. } | Operand::UReg { reuse, .. } = o {
                    *reuse = false;
                }
            }
            dropped += 1;
        }
    }
    dropped
}

/// Instructions whose result is a scoreboard result and that the scheduler's variable-latency
/// lists do not name. The lists were learned from cubit's own kernels and a production census;
/// an instruction those corpora do not have, or have rarely, is in none of them and was priced
/// as a fixed-latency instruction with the table's default.
///
/// * **`F2F`** (`F2F.BF16.F32 R17, R88`, the float-format conversion): the served MoE cubin has
///   104, and ptxas reads every one of their results behind a scoreboard wait — 52 carry a write
///   barrier, and the first reader of each of the other 52 waits the barrier of a later `F2F` it
///   reads as well (the conversions complete in issue order; smallest distance 4, never without
///   a wait). cubit had `F2F.BF16.F32 R87, R87 ; ... ; PRMT R16, R16, 0x5410, R87` six cycles
///   apart and no wait, and the served `fc2` packed stale halves into its BF16 output: wrong
///   bits in every call. Silicon, alone on ptxas's own schedule of that kernel (the write
///   barriers of its four barriered `F2F` and the waits of their `PRMT` removed): wrong bits with
///   the reader 2, 6, 9, 12 and 15 cycles behind — no distance replaces the barrier. With `F2F`
///   a scoreboard result the whole `fc2` scheduled by cubit is bit-identical (190 calls).
/// * **`BREV`** — by census only: all 48 of the production census carry a write barrier (cubit:
///   none, stall 5 – 6). No kernel of ours has one and no silicon run exists; the vendor's
///   practice is followed.
///
/// `tools/stallfloor/scoreboard_class_census.py` lists the opcodes whose results a corpus never
/// reads without a scoreboard: `LDG`, `LDCU`, `LDC`, `LD`, `S2R`, `S2UR`, `F2I`, `FLO`, `POPC`,
/// `ATOM`, `ATOMG`, the `SYNCS` results — and these two.
pub fn unlisted_scoreboard_result(op: &str) -> bool {
    matches!(op, "F2F" | "BREV")
}

/// How long a reader HOLDS a source register against a fast overwriter: the minimum issue
/// distance from `reader` to `writer` when `writer` rewrites a register `reader` reads. The
/// vendor covers these two cases by distance, never by a barrier (the censuses of the served MoE
/// cubin and of the 166 production cubins, 1.9 M instructions; `tools/stallfloor/war_census.py`):
///
/// * **an MMA reads its fragment / scale registers over 8 cycles**: a fixed-latency overwriter
///   (`MOV`, `PRMT`, `IADD3`, `SEL`, `F2FP`, `HADD2`, ...) never comes sooner (56 723 sites,
///   16 524 at exactly 8, 28 below in two classes; a load may follow at 1 -- its result lands
///   late), and no MMA carries a read barrier (0 of 39 624). cubit's read barrier on the MMA
///   (`CUBIT_MMA_SRC_RB`) does not hold such an overwriter: `QMMA R56, R96, R26, ... [R0:S02] ;
///   [B0] IADD3 R26, ...` gave wrong bits in the consumer loop of the served fc1;
/// * **a uniform-datapath instruction reads its uniform operands 3 cycles deep against a
///   `UMOV`**, which lands at once: `ULEA UR4, UR5, UR4, 0x18 [S03] ; UMOV UR5, 0xffffffff`
///   (`UIADD3` / `ULEA` / `UIMAD` / `UISETP` / `ULOP3` / `USHF` -> `UMOV`: 3 in every class,
///   2 246 sites, none below; a per-thread reader of the same register may be followed at 1).
///   One cycle there computed the shared-memory address of an mbarrier from 0xffffffff: the
///   ILLEGAL_ADDRESS of the producer loop of the served fc1.
/// * **a store reads the uniform register of its address late** — `STG.E.128 desc[UR4][R22.64],
///   R16 [S02] ; BSYNC [S05] ; UMOV UR4, 0xffffffff`: where no word waits the store's read
///   barrier the vendor rewrites it from 7 issue cycles on (the flow view over the ptxas census:
///   656 such rewrites at 7 or more, 82 at exactly 7; 14 stand closer -- one `ULOP3` at 3 behind
///   an `STS.128`, the same place in 14 builds). A fixed-latency writer of the register keeps 7,
///   whatever its opcode; a scoreboarded one lands late (KNOWN_ISSUES A45).
pub fn hold_need(reader: &Instruction, writer: &Instruction, key: RegKey) -> Option<u8> {
    let (uniform, k) = key;
    let w = writer.opcode.as_str();
    if !uniform && k < 255 && crate::scheduling_pass::is_warp_mma(reader.opcode.as_str()) {
        // A slow writer lands late and may follow at once: a load and the other scoreboard
        // results. `CS2R` is none of them -- a fixed-latency read of a special register, it never
        // carries a write barrier (`insn_needs_write_bar`) and a barrier a text gives it covers
        // nothing -- though the first pass's list of long-latency opcodes names it: with the
        // list alone `QMMA ..., R48, ... [S01] ; CS2R R50, SRZ ; CS2R R48, SRZ` re-zeroed the
        // accumulate one and two cycles behind the tensor instruction that reads it (the
        // vendor: 8 and 9; KNOWN_ISSUES A66).
        let fixed_special = matches!(w, "CS2R" | "CS2UR");
        let slow = (!fixed_special && (crate::scheduling_pass::is_long_latency(w) || writer.ctrl.write_bar != 7))
            || crate::scheduling_pass::is_warp_mma(w)
            || classify(writer).is_some();
        return if slow { None } else { Some(MMA_OPERAND_HOLD) };
    }
    // a store reads the uniform register of its address — the descriptor of a global store, the
    // uniform base of a shared one — when the memory pipe serves it, like its general registers;
    // the read barrier it carries is waited by the overwriters of those, and a uniform register
    // is not among them. The vendor's schedules keep a rewrite of it 7 issue cycles behind the
    // store where nothing waits the barrier (the flow view over the ptxas census: 656 such
    // rewrites at 7 or more, 82 at exactly 7; 14 closer, one `ULOP3` at 3 in 14 builds). The rule
    // is the safe side of that practice: 7 for every fixed-latency writer (KNOWN_ISSUES A45).
    if uniform && k < 255 && crate::scheduling_pass::is_store(reader.opcode.as_str()) {
        let slow = crate::scheduling_pass::is_long_latency(w) || writer.ctrl.write_bar != 7 || classify(writer).is_some();
        return if slow { None } else { Some(STORE_UNIFORM_OPERAND_HOLD) };
    }
    // `CUBIT_WAIT_POLICY`: a plain shared load carries no read barrier for a base that a younger
    // plain shared load rewrites (`LDS R151, [R153+0x3300] ; LDS R153, [R153+0x3320]`); the
    // younger load stands 4 issue cycles behind it or later, the vendor's smallest distance in
    // every pair of the kind.
    if !uniform
        && k < 255
        && crate::scheduling_pass::wait_policy()
        && reader.opcode_full == "LDS"
        && writer.opcode_full == "LDS"
        && reader.ctrl.read_bar == 7
        && reader.guard.as_ref().is_none_or(|g| g.pred >= 7)
    {
        return Some(SHARED_LOAD_BASE_HOLD);
    }
    // `CUBIT_LOAD_COVER`: the same for `LDS.64` and `LDS.U16` on either side
    if !uniform
        && k < 255
        && crate::scheduling_pass::load_cover()
        && crate::scheduling_pass::plain_shared_load(reader)
        && matches!(writer.opcode_full.as_str(), "LDS" | "LDS.64" | "LDS.U16")
        && reader.ctrl.read_bar == 7
    {
        return Some(SHARED_LOAD_BASE_HOLD);
    }
    if uniform && k < 255 && w == "UMOV" {
        let r = reader.opcode.as_str();
        // (`ISETP` on a uniform operand keeps 3 as well: 44 + 6 sites, none below; `IADD3`,
        // `IMAD`, `LEA`, `MOV`, a load, an MMA are followed at 1)
        let uniform_pipe = (r.starts_with('U') && r != "UMOV" && classify(reader).is_none()) || r == "ISETP";
        return if uniform_pipe { Some(UNIFORM_OPERAND_HOLD) } else { None };
    }
    None
}

/// The uniform registers of a store's address: the descriptor of `desc[URn][Ra.64]`, the uniform
/// base of `[URn+imm]` / `[Ra+URn+imm]` (the scheduler's convention does not list the base of
/// the form without a general register). Empty for a word that is not a store.
pub fn store_uniform_operands(insn: &Instruction) -> Vec<RegKey> {
    let mut out: Vec<RegKey> = Vec::new();
    if !crate::scheduling_pass::is_store(insn.opcode.as_str()) {
        return out;
    }
    for o in &insn.operands {
        let u = match o {
            Operand::Desc { ur_idx, .. } => Some(*ur_idx),
            Operand::Addr { ur_reg: Some(u), .. } => Some(*u),
            _ => None,
        };
        if let Some(u) = u {
            if u < 255 && !out.contains(&(true, u as u16)) {
                out.push((true, u as u16));
            }
        }
    }
    out
}

/// An MMA's source registers are read over this many issue cycles.
pub const MMA_OPERAND_HOLD: u8 = 8;
/// An MMA stands this many issue cycles in front of a `BRA`, guarded or not (`settle_need`).
pub const MMA_BRANCH_LANDING: u8 = 14;
/// A uniform-datapath reader against a `UMOV` of one of its operands.
pub const UNIFORM_OPERAND_HOLD: u8 = 3;
/// A store against a fixed-latency rewrite of the uniform register of its address (the vendor's
/// smallest distance; no measurement below it).
pub const STORE_UNIFORM_OPERAND_HOLD: u8 = 7;
/// A plain shared load without a read barrier against a younger plain shared load that rewrites
/// its base register (`CUBIT_WAIT_POLICY`): the vendor's smallest distance. Measured right from
/// 1 cycle on two card models; the rule keeps the vendor's 4.
pub const SHARED_LOAD_BASE_HOLD: u8 = 4;

fn reader_may_hold(reader: &Instruction) -> bool {
    let r = reader.opcode.as_str();
    crate::scheduling_pass::is_warp_mma(r)
        || crate::scheduling_pass::is_store(r)
        || (r == "LDS" && reader.ctrl.read_bar == 7)
        || (r.starts_with('U') && r != "UMOV")
        || r == "ISETP"
}

/// Raises stalls until every overwriter stands `hold_need` cycles behind the readers in front of
/// it on the straight-line text (a transfer that cannot fall through ends the walk; the stall of
/// the last schedulable instruction in front of the overwriter carries the difference). Runs
/// behind the stall model and the latency legaliser: a longer stall breaks none of their
/// distances. Returns `(overwriters moved, cycles added)`.
pub fn hold_operands(insns: &mut [Instruction]) -> (usize, u32) {
    const WINDOW: usize = 12;
    let n = insns.len();
    if n < 2 {
        return (0, 0);
    }
    let may_hold: Vec<bool> = insns.iter().map(reader_may_hold).collect();
    if !may_hold.iter().any(|&h| h) {
        return (0, 0);
    }
    let mut uses_cache: Vec<Option<Vec<RegKey>>> = vec![None; n];
    let (mut moved, mut cycles) = (0usize, 0u32);
    for j in 1..n {
        let start = j.saturating_sub(WINDOW);
        if !may_hold[start..j].iter().any(|&h| h) {
            continue;
        }
        let defs = crate::scheduling_pass::dest_regs(&insns[j]);
        if defs.is_empty() {
            continue;
        }
        let mut short: u8 = 0;
        let mut d: u32 = 0;
        for i in (start..j).rev() {
            d += insns[i].ctrl.stall as u32;
            if d >= MMA_OPERAND_HOLD as u32 {
                break;
            }
            let op = insns[i].opcode.as_str();
            if matches!(op, "EXIT" | "RET" | "BRX" | "JMX") || (op == "BRA" && !crate::cfg_flow::is_conditional(&insns[i])) {
                break;
            }
            if !may_hold[i] {
                continue;
            }
            let uses = uses_cache[i].get_or_insert_with(|| {
                let mut u = crate::scheduling_pass::src_regs(&insns[i]);
                for k in store_uniform_operands(&insns[i]) {
                    if !u.contains(&k) {
                        u.push(k);
                    }
                }
                u
            });
            for key in defs.iter().filter(|k| uses.contains(k)) {
                if let Some(h) = hold_need(&insns[i], &insns[j], *key) {
                    if (h as u32) > d {
                        short = short.max((h as u32 - d) as u8);
                    }
                }
            }
        }
        if short == 0 {
            continue;
        }
        // the nearest instruction in front of the overwriter that this schedule owns
        let Some(c) = (start..j).rev().find(|&c| !insns[c].hand_sched && insns[c].ctrl.stall as u32 + short as u32 <= 15) else {
            continue;
        };
        insns[c].ctrl.stall += short;
        if insns[c].ctrl.stall >= 12 {
            insns[c].ctrl.yield_flag = false;
        }
        moved += 1;
        cycles += short as u32;
    }
    (moved, cycles)
}

/// A register key of the scheduler: `(uniform, key)`.
pub type RegKey = (bool, u16);
/// `(definitions, uses)` of one instruction.
pub type Xfer = (Vec<RegKey>, Vec<RegKey>);

/// Definitions and uses the certified transfer functions (`reg_liveness::reg_xfer`,
/// `pred_liveness::pred_xfer`) list for `insn` — `(uniform, key)` in the scheduler's key space
/// (GPR number, `256 + predicate`, uniform register number, `UPRED_KEY + uniform predicate`). `None` when
/// either function does not know the instruction's family.
///
/// The scheduler's own operand convention (`scheduling_pass::dest_regs` / `src_regs`) was written
/// for cubit's kernels: it takes operand 0 for the destination and knows a short list of
/// predicate writers. An instruction of nvcc such as `LOP3.LUT P4, RZ, R21, 0x7fffff, RZ, 0xc0, !PT`
/// (a predicate AND a register destination) had no destination at all for it: the guarded
/// instruction behind it was scheduled one cycle later (ptxas: 13) and ran on the stale
/// predicate. Under the switch the two functions take the union with these sets.
pub fn certified_xfer(insn: &Instruction) -> Option<Xfer> {
    use crate::pred_liveness::{pred_xfer, XferMode};
    let rx = crate::reg_liveness::reg_xfer(insn);
    let px = pred_xfer(insn, XferMode::Strict);
    certified_xfer_from(insn, &rx, &px)
}

pub(crate) fn certified_xfer_from(
    insn: &Instruction,
    rx: &crate::reg_liveness::RegXfer,
    px: &crate::pred_liveness::PredXfer,
) -> Option<Xfer> {
    if !rx.known || !px.known {
        return None;
    }
    const PRED_KEY: u16 = crate::scheduling_pass::PRED_KEY;
    const UPRED_KEY: u16 = crate::scheduling_pass::UPRED_KEY;
    let mut defs: Vec<(bool, u16)> = Vec::new();
    let mut uses: Vec<(bool, u16)> = Vec::new();
    defs.extend(rx.rdefs.iter().filter(|r| **r != 255).map(|r| (false, *r as u16)));
    defs.extend(rx.udefs.iter().filter(|r| **r != 255).map(|r| (true, *r as u16)));
    defs.extend(px.defs.iter().map(|p| (false, PRED_KEY + *p as u16)));
    defs.extend(px.udefs.iter().map(|p| (true, UPRED_KEY + *p as u16)));
    uses.extend(rx.ruses.iter().filter(|r| **r != 255).map(|r| (false, *r as u16)));
    uses.extend(rx.uuses.iter().filter(|r| **r != 255).map(|r| (true, *r as u16)));
    uses.extend(px.uses.iter().map(|p| (false, PRED_KEY + *p as u16)));
    uses.extend(px.uuses.iter().map(|p| (true, UPRED_KEY + *p as u16)));
    // `LOP3.LUT Pd, Rd, Ra, Rb, Rc, lut, Pin` / `ULOP3.LUT UPd, URd, ...`: the register behind the
    // predicate destination is the result register (RZ when only the predicate is wanted), not a
    // source -- `reg_xfer` lists it as a use. ptxas: `[S04] LOP3.LUT P5, R4, R31, 0xff, RZ, 0xc0, !PT`
    // in front of `IADD3 R4, PT, PT, -R4, 0x7f, RZ`.
    if matches!(insn.opcode.as_str(), "LOP3" | "ULOP3") {
        match (insn.operands.first(), insn.operands.get(1)) {
            (Some(Operand::Pred { .. }), Some(Operand::Reg { num, .. })) if *num != 255 => {
                let k = (false, *num as u16);
                let read_elsewhere = insn.operands.iter().skip(2).any(|o| matches!(o, Operand::Reg { num: n, .. } if n == num));
                if !read_elsewhere {
                    uses.retain(|x| *x != k);
                }
                if !defs.contains(&k) {
                    defs.push(k);
                }
            }
            (Some(Operand::UPred { .. }), Some(Operand::UReg { num, is_zero: false, .. })) => {
                let k = (true, *num as u16);
                let read_elsewhere = insn.operands.iter().skip(2).any(|o| {
                    matches!(o, Operand::UReg { num: n, is_zero: false, .. } if n == num)
                });
                if !read_elsewhere {
                    uses.retain(|x| *x != k);
                }
                if !defs.contains(&k) {
                    defs.push(k);
                }
            }
            _ => {}
        }
    }
    // `IMNMX[.U64|.S64] P0, P1, Rd, Ra, Rb, Pin0, Pin1`: operand 2 is the register destination
    // (`Rd`, or `Rd:Rd+1` for 64-bit forms), while `reg_xfer` (`alu`) checks operand 0 and lists
    // operand 2 as a use.
    if insn.opcode == "IMNMX" {
        let is64 = insn.opcode_full.split('.').any(|m| matches!(m, "64" | "U64" | "S64"));
        if let Some(Operand::Reg { num, .. }) = insn.operands.get(2) {
            if *num < 255 {
                let k0 = (false, *num as u16);
                let read_elsewhere = insn
                    .operands
                    .iter()
                    .skip(3)
                    .any(|o| matches!(o, Operand::Reg { num: n, .. } if n == num));
                if !read_elsewhere {
                    uses.retain(|x| *x != k0);
                }
                if !defs.contains(&k0) {
                    defs.push(k0);
                }
                if is64 && *num < 254 {
                    let k1 = (false, *num as u16 + 1);
                    if !defs.contains(&k1) {
                        defs.push(k1);
                    }
                }
            }
        }
    }
    Some((defs, uses))
}

/// The predicate register as a whole: `R2P PR, R, mask` writes the predicates of its mask,
/// `P2R R, PR, R, mask` reads them (no family rule in the certified functions; the scheduler's
/// convention sees neither). Returns `(written, read)` predicate numbers.
pub fn predicate_register_xfer(insn: &Instruction) -> (Vec<u8>, Vec<u8>) {
    let op = insn.opcode.as_str();
    if op != "R2P" && op != "P2R" {
        return (Vec::new(), Vec::new());
    }
    let mask = insn
        .operands
        .iter()
        .rev()
        .find_map(|o| match o {
            Operand::Imm32(v) => Some(*v as u32),
            _ => None,
        })
        .unwrap_or(0x7f);
    let preds: Vec<u8> = (0..7u8).filter(|p| mask & (1 << p) != 0).collect();
    if op == "R2P" {
        (preds, Vec::new())
    } else {
        (Vec::new(), preds)
    }
}

/// What has to have landed before a word that changes the warp's thread set or transfers control
/// through a register: the minimum issue distance from a fixed-latency result in flight to `word`.
///
/// ptxas keeps it everywhere (the served MoE cubin; nearest producer in front of the word on the
/// straight-line text): in front of `BSYNC[.RECONVERGENT]`, `CALL`, `WARPSYNC.COLLECTIVE` and
/// `NANOSLEEP.SYNCS` the last ALU result is 7 cycles old (1 170 / 828 / 167 / 1 938 / 180 sites,
/// never less; 376 + 161 + 1 938 + 180 exactly 7), a predicate 13, an MMA 29 (47 sites, 35 at
/// exactly 29); in front of `BRX` / `RET` an ALU result 4 (58 / 13 sites, all exactly 4); in
/// front of a conditional `BRA` an MMA 14 (166 sites, 53 at exactly 14) — the `NOP [S13]` /
/// `@!P6 BRA [S15]` behind a QMMA in ptxas's consumer loops is these two rows — and in front of
/// an unguarded `BRA` the same 14 (`QMMA [S08] ; CS2R ; CS2R ; NOP [S04] ; BRA L_a160` in a
/// kernel with m-tile loops: the row covers every form of the word since KNOWN_ISSUES A66).
///
/// **ptxas's practice, not a law of the silicon** where it could be tested: broken alone on
/// ptxas's own schedule of the served `fc1` / `fc2` (the stall in front of the word moved behind
/// it) — a register result 1 / 4 cycles in front of `BSYNC.RECONVERGENT` (both kernels; in
/// `fc2`'s chain of per-thread branches the warp really splits and rejoins), 6 / 2 in front of
/// `BSYNC`, a `QMMA` 8 / 2 (`fc1`) and 6 / 7 (`fc2`) cycles in front of a guarded `BRA`, 19 in
/// front of `BSYNC` (both) — 11 controls, identical bits in 10 of 10 calls each (test host,
/// 2026-11-10). Not tested alone: the predicate rows, `CALL`, `NANOSLEEP.SYNCS`, `EXIT`; the
/// `BRX` / `RET` row is the transfer's own 64-bit operand (`wide_operand_uses`); the entry of a
/// collective region has a measured floor of 3 (`COLLECTIVE_ENTRY_STALL` keeps ptxas's 7). The
/// scheduler keeps the rows under the switch because ptxas has no site below them in 1.9 M
/// instructions — a schedule below the vendor's minimum has run nowhere else; they are not what
/// made the first cubit schedules of these kernels fault (that was the operand model and the
/// operand hold above).
pub fn settle_need(word: &Instruction, what: Landing) -> Option<u8> {
    let op = word.opcode.as_str();
    let row = |reg: u8, pred: u8, mma: u8| -> Option<u8> {
        Some(match what {
            Landing::Register => reg,
            Landing::Predicate => pred,
            Landing::Mma => mma,
        })
    };
    match op {
        "BSYNC" | "CALL" | "BREAK" => row(7, 13, 29),
        "WARPSYNC" if has(word, "COLLECTIVE") => row(7, 13, 29),
        "NANOSLEEP" if has(word, "SYNCS") => row(7, 13, 29),
        "EXIT" => row(6, 13, 29),
        "BRX" | "BRXU" | "JMX" | "JMXU" | "RET" | "PRET" => row(4, 4, 14),
        // a cooperative MMA has to be through in front of a branch -- of EVERY form. The row
        // knew the conditional branch alone ("it splits the warp"); the vendor keeps the 14 in
        // front of an unguarded `BRA` as well (his minimum in every form of the word), and
        // without the row a `QMMA` stood 4 and 11 cycles in front of `BRA L_a160` in cubit's
        // schedule of a kernel whose text carries the branch unguarded (KNOWN_ISSUES A66)
        "BRA" if what == Landing::Mma => Some(MMA_BRANCH_LANDING),
        _ => None,
    }
}

/// What is in flight in front of a settle word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Landing {
    /// a register or uniform-register result of a fixed-latency instruction
    Register,
    /// a predicate / uniform-predicate result
    Predicate,
    /// the accumulator of a warp-cooperative MMA
    Mma,
}

/// True for a word `settle_need` has a row for.
pub fn is_settle_word(word: &Instruction) -> bool {
    matches!(word.opcode.as_str(), "BSYNC" | "CALL" | "EXIT" | "BREAK" | "BRX" | "BRXU" | "JMX" | "JMXU" | "RET" | "PRET" | "BRA")
        || (word.opcode == "WARPSYNC" && has(word, "COLLECTIVE"))
        || (word.opcode == "NANOSLEEP" && has(word, "SYNCS"))
}

/// True for global/generic memory instructions whose `[R+URm+imm]` / `[R.64+URm+imm]`
/// (`ARURI` / `ARURI64`) uniform address component is a 64-bit pair `URm:URm+1`
/// (distinct from 32-bit shared/local memory ops `LDS`/`STS`/`LDL`/`STL`/`ATOMS`/`SYNCS`/`LDSM`/`STSM`).
#[inline]
pub(crate) fn is_global_64b_ur_addr_op(op: &str) -> bool {
    matches!(
        op,
        "LDG" | "STG" | "LD" | "ST" | "ATOMG" | "REDG" | "ATOM" | "LDGMC"
    )
}

/// The registers of a 64-bit address that neither the scheduler's convention nor `reg_xfer`
/// lists: the HIGH half of a `.64` base (`desc[UR8][R4.64]` reads R4 and R5), the HIGH half of a
/// 64-bit global/generic uniform address component (`[R6.U32+UR8]` / `[R6.64+UR8]` reads UR8:UR9),
/// and the second uniform register of the descriptor (`LDCU.64 UR8` fills UR8:UR9). nvcc builds
/// the base as `LEA R4, P2, ... ; LEA.HI.X R5, ..., P2 ; LDG ... [R4.64]`: without the use the
/// load was issued ONE cycle behind the `LEA.HI.X` (ptxas: never below 5 in 34 581 sites of the
/// two censuses) and read a stale upper half of its address. Silicon: that one distance alone on
/// ptxas's schedule of the served `fc1` is CUDA_ERROR_ILLEGAL_ADDRESS.
pub fn wide_address_uses(insn: &Instruction) -> Vec<(bool, u16)> {
    let ur_addr_wide = is_global_64b_ur_addr_op(insn.opcode.as_str());
    let mut out: Vec<(bool, u16)> = Vec::new();
    for o in insn.operands.iter() {
        match o {
            Operand::Addr { base_reg, base_reg_suffix, ur_reg, .. } => {
                if let (Some(b), Some(sfx)) = (base_reg, base_reg_suffix) {
                    if sfx.contains("64") && *b < 254 {
                        out.push((false, *b as u16 + 1));
                    }
                }
                if ur_addr_wide {
                    if let Some(u) = ur_reg {
                        if *u < 254 {
                            out.push((true, *u as u16 + 1));
                        }
                    }
                }
            }
            Operand::Desc { ur_idx, base_reg, base_reg_suffix, .. } => {
                if let (Some(b), Some(sfx)) = (base_reg, base_reg_suffix) {
                    if sfx.contains("64") && *b < 254 {
                        out.push((false, *b as u16 + 1));
                    }
                }
                if *ur_idx < 254 {
                    out.push((true, *ur_idx as u16 + 1));
                }
            }
            _ => {}
        }
    }
    out
}

/// The HIGH half of a 64-bit REGISTER operand, which neither the scheduler's convention nor the
/// certified functions list (`IADD.64` has no family rule at all): `IADD.64 R28, R28, UR4` reads
/// R28:R29 and UR4:UR5, `ISETP.GT.U64.AND P0, PT, R14, UR6, PT` reads R14:R15 and UR6:UR7,
/// `MOV.64 R34, UR4` reads UR4:UR5, `BRX R44 -0xe50` / `RET.REL.NODEC R152 0x0` read the 64-bit
/// target R44:R45. nvcc builds the high half with its own instruction
/// (`SHF.L.U64.HI R29, R26, 0x2, R27 ; IADD.64 R28, R28, UR4`, `SHF.R.S32.HI R45, RZ, 0x1f, R44 ;
/// BRX R44`): without the use the add was issued ONE cycle behind the shift (ptxas: never below 5
/// in 15 681 sites of the two censuses; a `BRX` / `RET` target 4). The law of `wide_address_uses`
/// for an operand instead of an address base; its silicon run is the address form's (this form
/// has no single-distance control of its own).
/// True when operand `op_idx` (0 = destination, >= 1 = source) of a Blackwell packed FP32x2
/// instruction (`FADD2`, `FMUL2`, `FFMA2`) operates on a 64-bit register pair `Rn:Rn+1` rather
/// than a 32-bit scalar `.F32` broadcast operand (`R3.F32`).
pub fn fp32x2_operand_is_pair(insn: &Instruction, op_idx: usize) -> bool {
    if !matches!(insn.opcode.as_str(), "FADD2" | "FMUL2" | "FFMA2") {
        return false;
    }
    if op_idx == 0 {
        return true;
    }
    let text = insn.raw_text.split(';').next().unwrap_or(&insn.raw_text);
    let text = text.split("//").next().unwrap_or(text);
    let text = text.split("!rsd[").next().unwrap_or(text).trim();
    let opf = insn.opcode_full.as_str();
    let bytes = text.as_bytes();
    let rest = text
        .match_indices(opf)
        .find_map(|(pos, _)| {
            let left_ok = pos == 0 || bytes[pos - 1].is_ascii_whitespace();
            let end = pos + opf.len();
            let right_ok = end == bytes.len() || bytes[end].is_ascii_whitespace();
            (left_ok && right_ok).then_some(&text[end..])
        });
    let Some(rest) = rest else {
        return true;
    };
    let Some(tok) = rest.split(',').nth(op_idx).map(str::trim) else {
        return true;
    };
    let has_f32 = tok.split('.').any(|p| p == "F32");
    let has_f32x2 = tok.split('.').any(|p| p == "F32x2");
    has_f32x2 || !has_f32
}

pub fn wide_operand_uses(insn: &Instruction) -> Vec<(bool, u16)> {
    let op = insn.opcode.as_str();
    if matches!(op, "FADD2" | "FMUL2" | "FFMA2") {
        let mut out: Vec<(bool, u16)> = Vec::new();
        for (op_idx, o) in insn.operands.iter().enumerate().skip(1) {
            if !fp32x2_operand_is_pair(insn, op_idx) {
                continue;
            }
            match o {
                Operand::Reg { num, .. } => {
                    if *num < 254 && !out.contains(&(false, *num as u16 + 1)) {
                        out.push((false, *num as u16 + 1));
                    }
                }
                Operand::UReg { num, is_zero, .. } => {
                    if !*is_zero && *num < 254 && !out.contains(&(true, *num as u16 + 1)) {
                        out.push((true, *num as u16 + 1));
                    }
                }
                _ => {}
            }
        }
        return out;
    }
    let wide = |full: &str| full.split('.').any(|m| m == "64" || m == "U64" || m == "S64");
    // (64-bit operands, the destination is operand 0)
    let (is_wide, skip_dest) = match op {
        "IADD" | "MOV" | "UMOV" | "SEL" | "USEL" | "UIADD3" | "I2F" | "IMNMX" | "UIMNMX" => (wide(insn.opcode_full.as_str()), true),
        "ISETP" | "UISETP" => (wide(insn.opcode_full.as_str()), false),
        "BRX" | "JMX" | "RET" => (true, false),
        _ => (false, false),
    };
    if !is_wide {
        return Vec::new();
    }
    let mut out: Vec<(bool, u16)> = Vec::new();
    let mut first_reg = skip_dest;
    for o in insn.operands.iter() {
        match o {
            Operand::Reg { num, .. } => {
                if std::mem::take(&mut first_reg) {
                    continue;
                }
                if *num < 254 && !out.contains(&(false, *num as u16 + 1)) {
                    out.push((false, *num as u16 + 1));
                }
            }
            Operand::UReg { num, is_zero, .. } => {
                if std::mem::take(&mut first_reg) {
                    continue;
                }
                if !*is_zero && *num < 254 && !out.contains(&(true, *num as u16 + 1)) {
                    out.push((true, *num as u16 + 1));
                }
            }
            _ => {}
        }
    }
    out
}

/// The scheduler's view of `insn` under the current switches: `(definitions, uses)` (for
/// `examples/opgaps.rs --dump`).
pub fn scheduler_xfer(insn: &Instruction) -> Xfer {
    (crate::scheduling_pass::dest_regs(insn), crate::scheduling_pass::src_regs(insn))
}

/// What the scheduler's operand convention misses against `certified_xfer`: `(missing
/// definitions, missing uses)` (a census tool: `examples/opgaps.rs`).
pub fn operand_gaps(insn: &Instruction) -> Xfer {
    let Some((defs, uses)) = certified_xfer(insn) else { return (Vec::new(), Vec::new()) };
    let d = crate::scheduling_pass::dest_regs_plain(insn);
    let u = crate::scheduling_pass::src_regs_plain(insn);
    (defs.into_iter().filter(|k| !d.contains(k)).collect(), uses.into_iter().filter(|k| !u.contains(k)).collect())
}

/// A kernel that commits a copy group keeps scoreboard 0 for it.
pub fn commits_group(insn: &Instruction) -> bool {
    matches!(insn.opcode.as_str(), "LDGDEPBAR" | "UTMACMDFLUSH")
}

/// Hardware scoreboard bitmask (`bit b` -> `SB<b>` for `0..6`) reserved by explicit
/// async copy-group commit (`LDGDEPBAR`, `UTMACMDFLUSH`) and `DEPBAR.* SB<b>, imm`
/// instructions.
///
/// Rules:
/// - `LDGDEPBAR` binds dynamically to its own `Wx` (`W0..W5`) when `< 6` (RD8 Front T C5),
///   falling back to `SB0` ONLY when unscheduled (`write_bar >= 6`); `UTMACMDFLUSH` commits to `SB0`.
/// - `DEPBAR.LE SB<b>, 0x36` (`0x36 = 54`) is Blackwell's `tcgen05.alloc` (`UTCATOMSWS`)
///   prologue hardware drain (never paired with async-copy ring buffers) and does not
///   reserve `SB<b>` kernel-wide.
/// - Other `DEPBAR.* SB<b>, imm` instructions reserve bit `b` whenever the kernel contains
///   an async-copy producer (`LDGSTS` / `LDGDEPBAR` / `UTMACMDFLUSH`) OR wait on a non-zero
///   count threshold (`imm > 0`, e.g. `DEPBAR.LE SB0, 0x2`).
/// - A lone `DEPBAR.LE SB0, 0x0` drain (no `LDGSTS`/`LDGDEPBAR`/`UTMACMDFLUSH`) does not
///   reserve `SB0`, preserving ptxas's free use of `SB0` before `EXIT`.
pub fn depbar_reserved_mask(insns: &[Instruction]) -> u8 {
    /// Blackwell `tcgen05.alloc` / `UTCATOMSWS` prologue drain threshold (`0x36 = 54`).
    const TCGEN05_ALLOC_DEPBAR_THRESHOLD: i64 = 0x36;

    let mut mask = 0u8;
    let mut has_async_copy = false;
    for ins in insns {
        if never_executes(ins) {
            continue;
        }
        if ins.opcode == "LDGDEPBAR" {
            let bar = if ins.ctrl.write_bar < 6 { ins.ctrl.write_bar } else { 0 };
            mask |= 1u8 << bar;
            has_async_copy = true;
        } else if commits_group(ins) {
            mask |= 1u8 << 0;
            has_async_copy = true;
        } else if ins.opcode == "LDGSTS" {
            has_async_copy = true;
        }
    }
    for ins in insns {
        if never_executes(ins) || ins.opcode != "DEPBAR" {
            continue;
        }
        if let Some(Operand::Imm32(sb)) = ins.operands.first() {
            if (0..6).contains(sb) {
                let threshold = match ins.operands.get(1) {
                    Some(Operand::Imm32(v)) => *v,
                    _ => 0,
                };
                if threshold == TCGEN05_ALLOC_DEPBAR_THRESHOLD {
                    continue;
                }
                if has_async_copy || threshold > 0 {
                    mask |= 1u8 << (*sb as u8);
                }
            }
        }
    }
    // Fail-safe: never leave 0 usable scoreboards on synthetic inputs reserving all 6.
    if mask & 0x3F == 0x3F {
        0
    } else {
        mask & 0x3F
    }
}

/// True when the kernel uses the async copy-group / mbarrier protocol for `LDGSTS`
/// (`LDGDEPBAR` -> `DEPBAR.LE SB0`, or `ARRIVES.LDGSTSBAR` -> `SYNCS.PHASECHK`).
/// When false, `LDGSTS` carries a direct hardware write barrier (`W<bar>`) waited by the
/// first reachable shared-memory consumer or CTA/warp synchronization barrier.
pub fn uses_copy_group(insns: &[Instruction]) -> bool {
    insns.iter().any(|x| {
        x.opcode == "LDGDEPBAR" || (x.opcode == "ARRIVES" && has(x, "LDGSTSBAR"))
    })
}

/// Shared-memory readers and CTA/warp synchronization words that consume or publish the
/// shared-memory data written asynchronously by a direct-barrier `LDGSTS`.
/// `STS`/`STSM`/`STG`/`LDG`/`LDGSTS` are deliberately excluded so async copies overlap
/// with disjoint shared stores and back-to-back copies batch onto one counting scoreboard.
pub fn is_ldgsts_smem_consumer(insn: &Instruction) -> bool {
    if never_executes(insn) {
        return false;
    }
    matches!(
        insn.opcode.as_str(),
        "LDS" | "LDSM" | "LD" | "ATOMS" | "ATOM"
            | "BAR" | "BARRIER" | "SYNCS" | "MEMBAR" | "WARPSYNC" | "FENCE"
    )
}

/// CTA barrier instructions that must not execute while a direct-write-barrier `LDGSTS`
/// is still in flight on the reaching path (`sb_flow` verification).
pub fn is_ldgsts_sync_barrier(insn: &Instruction) -> bool {
    !never_executes(insn) && matches!(insn.opcode.as_str(), "BAR" | "BARRIER")
}

/// `BAR.SYNC` (and the other `BAR` forms) drain the mbarrier tokens: ptxas waits the init's /
/// `SYNCS.CCTL.IVALL`'s barrier on the `__syncthreads` behind it.
pub fn token_reads(insn: &Instruction) -> Vec<u16> {
    if let Some(c) = classify(insn) {
        return c.waits.to_vec();
    }
    if insn.opcode == "BAR" {
        return vec![TOKEN_MBAR, TOKEN_FENCE];
    }
    Vec::new()
}

/// The acquire idiom: `CCTL.IVALL` behind a `.STRONG` load / atomic invalidates L1 AFTER the
/// load returned — it waits the load's write barrier. Returns the index of that load.
pub fn acquire_load(insns: &[Instruction], i: usize) -> Option<usize> {
    if insns[i].opcode != "CCTL" || !has(&insns[i], "IVALL") {
        return None;
    }
    let mut k = i;
    let mut steps = 0;
    while k > 0 && steps < 4 {
        k -= 1;
        steps += 1;
        let op = insns[k].opcode.as_str();
        if matches!(op, "LDG" | "LD" | "ATOMG" | "ATOM") && insns[k].opcode_full.contains("STRONG") {
            return Some(k);
        }
        if matches!(op, "BRA" | "BRX" | "JMP" | "EXIT" | "RET" | "CALL" | "BSYNC" | "BSSY" | "MEMBAR" | "CGAERRBAR") {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first(body: &str) -> Instruction {
        let src = format!(".entry t\n    .param u64 io\n{body}    EXIT ;\n.endentry\n");
        let f = crate::sass_file::parse_sass_file_str_strict(&src).unwrap();
        f.kernels[0].instructions[0].clone()
    }

    /// The third reader of the operand hold: a store, for the uniform register of its address, against a
    /// fixed-latency writer.
    #[test]
    fn the_hold_names_the_uniform_registers_of_a_store_and_fixed_latency_writers_only() {
        let ins = |s: &str| crate::parse_sass(s, 0).unwrap();
        assert_eq!(STORE_UNIFORM_OPERAND_HOLD, 7);
        assert_eq!(store_uniform_operands(&ins("STG.E.128 desc[UR4][R22.64], R16")), [(true, 4)]);
        assert_eq!(store_uniform_operands(&ins("STS.128 [UR4+0x10], R8")), [(true, 4)]);
        assert_eq!(store_uniform_operands(&ins("STS [R20+UR5+0x20], R6")), [(true, 5)]);
        assert_eq!(store_uniform_operands(&ins("STS [R20+0x20], R6")), []);
        assert_eq!(store_uniform_operands(&ins("LDG.E R4, desc[UR4][R2.64]")), [], "a load is not a store");
        let store = ins("@P0 STG.E.128 desc[UR4][R22.64], R16");
        assert_eq!(hold_need(&store, &ins("UMOV UR4, 0xffffffff"), (true, 4)), Some(7));
        assert_eq!(hold_need(&store, &ins("R2UR UR4, R20"), (true, 4)), Some(7));
        assert_eq!(hold_need(&store, &ins("UIADD3 UR4, UPT, UPT, UR4, 0x1, URZ"), (true, 4)), Some(7));
        // a load of the register lands late: no distance is asked of it
        assert_eq!(hold_need(&store, &ins("LDCU.64 UR4, c[0x0][0x358]"), (true, 4)), None);
        // the store's general registers are the read barrier's, not the hold's
        assert_eq!(hold_need(&store, &ins("MOV R22, RZ"), (false, 22)), None);
        // a load that reads the descriptor is followed at once, as before; the uniform datapath keeps its 3
        assert_eq!(hold_need(&ins("LDG.E R4, desc[UR4][R2.64]"), &ins("UMOV UR4, 0x400"), (true, 4)), None);
        assert_eq!(hold_need(&ins("ULEA UR4, UR5, UR4, 0x18"), &ins("UMOV UR5, 0xffffffff"), (true, 5)), Some(UNIFORM_OPERAND_HOLD));
    }

    #[test]
    fn the_phase_check_is_a_scoreboard_result_with_late_operands() {
        let i = first("    SYNCS.PHASECHK.TRANS64.TRYWAIT P3, [R4+URZ], R7 ;\n");
        let c = classify(&i).unwrap();
        assert_eq!(c.write_bar, WriteBar::Result);
        assert!(c.late_operands);
        assert_eq!(c.stall, 2);
        assert_eq!(result_pred(&i), Some((false, 3)));
        let s = source_regs(&i);
        assert!(s.contains(&(false, 4)) && s.contains(&(false, 7)), "{s:?}");
        let j = first("    SYNCS.PHASECHK.TRANS64 P0, [R3+URZ], R0 ;\n");
        assert_eq!(classify(&j).unwrap().write_bar, WriteBar::Result);
    }

    #[test]
    fn arrive_and_init_read_their_operands_late() {
        let a = first("    SYNCS.ARRIVE.TRANS64.A1T0 RZ, [R26+URZ], RZ ;\n");
        let c = classify(&a).unwrap();
        assert_eq!(c.write_bar, WriteBar::None);
        assert!(c.late_operands);
        assert_eq!(source_regs(&a), vec![(false, 26)]);
        let e = first("    SYNCS.EXCH.64 URZ, [UR37], UR4 ;\n");
        let c = classify(&e).unwrap();
        assert_eq!(c.write_bar, WriteBar::Token(TOKEN_MBAR));
        let s = source_regs(&e);
        assert!(s.contains(&(true, 37)) && s.contains(&(true, 4)), "{s:?}");
        let u = first("    ARRIVES.LDGSTSBAR.64.ARVCNT [UR4] ;\n");
        assert_eq!(source_regs(&u), vec![(true, 4)]);
    }

    #[test]
    fn bulk_words() {
        let l = first("    UBLKCP.S.G [UR42], [UR4], UR6 ;\n");
        let c = classify(&l).unwrap();
        assert_eq!((c.stall, c.yield_flag, c.late_operands), (12, false, true));
        // [UR42] = (UR42 smem, UR43 mbarrier), [UR4] = (UR4:UR5 64-bit GMEM ptr), UR6 = size
        assert_eq!(source_regs(&l).len(), 5);
        let s = first("    UBLKCP.G.S [UR38], [UR42], UR4 ;\n");
        assert_eq!(classify(&s).unwrap().stall, 1);
        let f = first("    UTMACMDFLUSH ;\n");
        assert!(classify(&f).unwrap().group_read_bar && commits_group(&f));
        let g = first("    LDGDEPBAR ;\n");
        assert_eq!(classify(&g).unwrap().write_bar, WriteBar::Group);
        let d = first("    DEPBAR.LE SB0, 0x0 ;\n");
        let c = classify(&d).unwrap();
        assert_eq!((c.stall, c.yield_flag), (4, false));
    }

    #[test]
    fn the_release_chain_and_the_acquire() {
        let src = ".entry t\n    .param u64 io\n    MEMBAR.ALL.CTA ;\n    MEMBAR.ALL.GPU ;\n    ERRBAR ;\n    CGAERRBAR ;\n    LDG.E.STRONG.GPU R0, desc[UR6][R4.64] ;\n    CCTL.IVALL ;\n    CCTL.IVALL ;\n    STG.E desc[UR6][R4.64], R0 ;\n    EXIT ;\n.endentry\n";
        let f = crate::sass_file::parse_sass_file_str_strict(src).unwrap();
        let k = &f.kernels[0].instructions;
        let st = |i: usize| stall_of(k, i, &classify(&k[i]).unwrap());
        assert_eq!((st(0), st(1), st(2), st(3)), (0, 6, 0, 6));
        assert_eq!(acquire_load(k, 5), Some(4));
        assert_eq!(st(5), 1);
        assert_eq!(st(6), 4, "in front of a store the invalidate keeps the memory spacing");
        assert_eq!(acquire_load(k, 1), None);
    }

    #[test]
    fn setmaxnreg_and_the_named_arrive() {
        let t = first("    USETMAXREG.TRY_ALLOC.CTAPOOL UP0, 0x68 ;\n");
        assert_eq!(classify(&t).unwrap().write_bar, WriteBar::Result);
        assert_eq!(result_pred(&t), Some((true, 0)));
        let d = first("    USETMAXREG.DEALLOC.CTAPOOL 0x20 ;\n");
        assert_eq!(classify(&d).unwrap().stall, 0);
        let a = first("    BAR.ARV 0x1, 0x400 ;\n");
        assert_eq!(classify(&a).unwrap().stall, 8);
        let s = first("    BAR.SYNC.DEFER_BLOCKING 0x1, 0x400 ;\n");
        assert!(classify(&s).is_none(), "BAR.SYNC keeps the scheduler's existing floor");
        assert_eq!(token_reads(&s), vec![TOKEN_MBAR, TOKEN_FENCE]);
    }

    #[test]
    fn a_pad_under_not_pt_sets_and_reads_nothing() {
        let p = first("    @!PT LDS RZ, [RZ] ;\n");
        assert!(never_executes(&p));
        let c = classify(&p).unwrap();
        assert_eq!((c.write_bar, c.late_operands, c.stall), (WriteBar::None, false, 1));
        assert!(owns_operands(&p) && source_regs(&p).is_empty());
    }

    #[test]
    fn a_collective_region_is_found_from_its_body() {
        let src = ".entry t\n    .param u64 io\n    MOV R10, 0xffffffff ;\n    MOV R21, R18 ;\n    WARPSYNC.COLLECTIVE R10, L_c ;\nL_c:\n    SHFL.BFLY P6, R18, R19, R16, R17 ;\n    ENDCOLLECTIVE ;\n    SEL R40, R40, R21, !P3 ;\n    EXIT ;\n.endentry\n";
        let f = crate::sass_file::parse_sass_file_str_strict(src).unwrap();
        let k = &f.kernels[0].instructions;
        assert_eq!(collective_region(k, 3), Some((2, 4)));
        assert!(owns_operands(&k[2]), "WARPSYNC.COLLECTIVE R10 reads its mask: no destination");
        assert_eq!(source_regs(&k[2]), vec![(false, 10)]);
        assert_eq!(collective_region(k, 1), None);
        assert_eq!(collective_region(k, 5), None);
        assert!(enters_collective(k, 1) && !enters_collective(k, 0));
    }

    #[test]
    fn a_reuse_flag_follows_the_vendor_law() {
        let src = ".entry t\n    .param u64 io\n    IADD3 R4, PT, PT, R6.reuse, R7, RZ ;\n    IADD3 R5, PT, PT, R6.reuse, R8, RZ ;\n    IADD3 R9, PT, PT, R6, R8, RZ ;\n    EXIT ;\n.endentry\n";
        let mut k = crate::sass_file::parse_sass_file_str_strict(src).unwrap().kernels[0].instructions.clone();
        k[0].ctrl.stall = 2;
        k[0].ctrl.yield_flag = false;
        k[1].ctrl.stall = 5;
        k[1].ctrl.yield_flag = false;
        assert_eq!(settle_reuse(&mut k), 1);
        let reuse = |i: &Instruction| i.operands.iter().any(|o| matches!(o, Operand::Reg { reuse: true, .. }));
        assert!(reuse(&k[0]) && k[0].ctrl.yield_flag, "S02: the flag stays, with yield");
        assert!(!reuse(&k[1]) && !k[1].ctrl.yield_flag && k[1].ctrl.stall == 5, "S05: the flag is dropped, the control code is untouched");
    }

    #[test]
    fn transfers_and_words_that_never_wait() {
        assert!(is_unlisted_transfer(&first("    BRX R50 -0x1330 ;\n")));
        assert!(!never_waits(&first("    BRX R50 -0x1330 ;\n")), "a dispatch directly behind its load waits itself");
        assert!(!is_unlisted_transfer(&first("    BRA.DIV UR4, L_x ;\nL_x:\n")));
        assert!(never_waits(&first("    LDGSTS.E.BYPASS.128 [R41], desc[UR8][R34.64] ;\n")));
        assert!(never_waits(&first("    SYNCS.ARRIVE.TRANS64.A1T0 RZ, [R26+URZ], RZ ;\n")));
        assert!(never_waits(&first("    @!P0 SYNCS.PHASECHK.TRANS64 P0, [R3+URZ], R0 ;\n")));
        assert!(!never_waits(&first("    SYNCS.PHASECHK.TRANS64.TRYWAIT P0, [R3+URZ], R0 ;\n")));
        assert!(!never_waits(&first("    LDS R4, [R5] ;\n")));
        // what the vendor scoreboards and no list of the scheduler names
        assert!(unlisted_scoreboard_result(first("    F2F.BF16.F32 R17, R88 ;\n").opcode.as_str()));
        assert!(unlisted_scoreboard_result(first("    BREV R5, R4 ;\n").opcode.as_str()));
        assert!(!unlisted_scoreboard_result(first("    F2FP.BF16.F32.PACK_AB R17, R88, R89 ;\n").opcode.as_str()));
    }

    #[test]
    fn the_certified_sets_complete_the_operand_convention() {
        const P: u16 = 256;
        // a predicate destination, and the register behind it
        let (d, u) = certified_xfer(&first("    LOP3.LUT P4, RZ, R21, 0x7fffff, RZ, 0xc0, !PT ;\n")).unwrap();
        assert_eq!((d, u), (vec![(false, P + 4)], vec![(false, 21)]));
        let (d, u) = certified_xfer(&first("    LOP3.LUT P5, R4, R31, 0xff, RZ, 0xc0, !PT ;\n")).unwrap();
        assert!(d.contains(&(false, P + 5)) && d.contains(&(false, 4)), "{d:?}");
        assert_eq!(u, vec![(false, 31)], "the result register is not a source");
        // the second register of a 64-bit uniform load, a uniform predicate
        let (d, _) = certified_xfer(&first("    LDCU.64 UR16, c[0x0][0x358] ;\n")).unwrap();
        assert_eq!(d, vec![(true, 16), (true, 17)]);
        let (d, u) = certified_xfer(&first("    UISETP.NE.AND UP0, UPT, UR8, 0x3, UPT ;\n")).unwrap();
        assert_eq!((d, u), (vec![(true, crate::scheduling_pass::UPRED_KEY)], vec![(true, 8)]));
        // what has to land before a reconvergence point / a dispatch
        use Landing::{Mma, Predicate, Register};
        let bsync = first("    BSYNC.RECONVERGENT B2 ;\n");
        assert_eq!((settle_need(&bsync, Register), settle_need(&bsync, Predicate), settle_need(&bsync, Mma)), (Some(7), Some(13), Some(29)));
        assert_eq!(settle_need(&first("    BRX R50 -0x1330 ;\n"), Register), Some(4));
        assert_eq!(settle_need(&first("    EXIT ;\n"), Register), Some(6));
        let bra = first("    @!P6 BRA L_x ;\nL_x:\n");
        assert_eq!((settle_need(&bra, Mma), settle_need(&bra, Register)), (Some(14), None));
        // every form of the branch: the vendor keeps the 14 in front of an unguarded `BRA` too (A66)
        assert_eq!(settle_need(&first("    BRA L_x ;\nL_x:\n"), Mma), Some(MMA_BRANCH_LANDING));
        assert_eq!(settle_need(&first("    BRA L_x ;\nL_x:\n"), Register), None, "a register result has no row in front of a branch");
        assert_eq!(settle_need(&first("    BSSY B0, L_x ;\nL_x:\n"), Register), None);
        // the high half of a 64-bit address base, the descriptor's second register
        assert_eq!(wide_address_uses(&first("    LDG.E.CONSTANT R7, desc[UR8][R4.64] ;\n")), vec![(false, 5), (true, 9)]);
        assert_eq!(wide_address_uses(&first("    LDS R7, [R4+0x10] ;\n")), vec![]);
        // the high half of a 64-bit register operand (the destination is not a source)
        assert_eq!(wide_operand_uses(&first("    IADD.64 R28, R28, UR4 ;\n")), vec![(false, 29), (true, 5)]);
        assert_eq!(wide_operand_uses(&first("    IADD.64 R32, R32, 0x8 ;\n")), vec![(false, 33)]);
        assert_eq!(wide_operand_uses(&first("    ISETP.GT.U64.AND P0, PT, R14, UR6, PT ;\n")), vec![(false, 15), (true, 7)]);
        assert_eq!(wide_operand_uses(&first("    ISETP.NE.S64.AND P0, PT, RZ, UR6, PT ;\n")), vec![(true, 7)]);
        assert_eq!(wide_operand_uses(&first("    MOV.64 R34, UR4 ;\n")), vec![(true, 5)]);
        assert_eq!(wide_operand_uses(&first("    BRX R44 -0xe50 ;\n")), vec![(false, 45)]);
        assert_eq!(wide_operand_uses(&first("    IADD3 R28, PT, PT, R28, R4, RZ ;\n")), vec![]);
        assert_eq!(wide_operand_uses(&first("    ISETP.GE.AND P0, PT, R22, UR24, PT ;\n")), vec![]);
        // what a reader holds its operands for: an MMA 8 cycles against an ALU overwriter (a load may
        // follow at once), a uniform-datapath reader 3 against a UMOV
        let qmma = first("    QMMA.SF.16832.F32.E4M3.E2M1.E8 R56, R96, R26, R56, R164, R152, UR4 ;\n");
        assert_eq!(hold_need(&qmma, &first("    IADD3 R26, PT, PT, R149, 0x1, RZ ;\n"), (false, 26)), Some(8));
        assert_eq!(hold_need(&qmma, &first("    LDS R26, [R161] ;\n"), (false, 26)), None);
        let ulea = first("    ULEA UR4, UR5, UR4, 0x18 ;\n");
        assert_eq!(hold_need(&ulea, &first("    UMOV UR5, 0xffffffff ;\n"), (true, 5)), Some(3));
        assert_eq!(hold_need(&ulea, &first("    USHF.L.U32 UR5, UR6, 0x8, URZ ;\n"), (true, 5)), None);
        assert_eq!(hold_need(&first("    LEA R65, R13, UR5, 0x3 ;\n"), &first("    UMOV UR5, 0xffffffff ;\n"), (true, 5)), None);
        // the predicate register
        assert_eq!(predicate_register_xfer(&first("    R2P PR, R72, 0x7e ;\n")), (vec![1, 2, 3, 4, 5, 6], vec![]));
        assert_eq!(predicate_register_xfer(&first("    P2R R37, PR, RZ, 0x20 ;\n")), (vec![], vec![5]));
        // what the scheduler's own convention misses of them
        let (md, _) = operand_gaps(&first("    LOP3.LUT P4, RZ, R21, 0x7fffff, RZ, 0xc0, !PT ;\n"));
        assert_eq!(md, vec![(false, P + 4)], "LOP3 with a predicate destination has no destination for the plain convention");
    }

    #[test]
    fn ordinary_instructions_have_no_class() {
        for t in ["    IADD3 R4, PT, PT, R4, 0x1, RZ ;\n", "    LDG.E R0, desc[UR6][R4.64] ;\n", "    NOP ;\n"] {
            assert!(classify(&first(t)).is_none(), "{t}");
        }
        // a cache control on one line reads its address late (both halves)
        let c = classify(&first("    @P1 CCTL.E.RML2 [R48] ;\n")).unwrap();
        assert_eq!((c.name, c.late_operands, c.write_bar), ("cache-line control", true, WriteBar::None));
        assert_eq!(source_regs(&first("    @P1 CCTL.E.RML2 [R48] ;\n")), vec![(false, 48), (false, 49)]);
        assert_eq!(classify(&first("    CCTL.IVALL ;\n")).unwrap().name, "L1 invalidate");
    }

    #[test]
    fn sm103a_tcgen05_tma_pred_and_high_ur_coverage() {
        const P: u16 = crate::scheduling_pass::PRED_KEY;
        const UP: u16 = crate::scheduling_pass::UPRED_KEY;

        // 1. Real UR63..UR77 are tracked without colliding with UP0..UP6 (UPRED_KEY=256).
        let (d, u) = certified_xfer(&first("    ULOP3.LUT UR63, UR14, 0x10000, URZ, 0xfc, !UPT ;\n")).unwrap();
        assert!(d.contains(&(true, 63)), "real UR63 must be tracked as def: {d:?}");
        assert!(u.contains(&(true, 14)) && !u.contains(&(true, 63)), "{u:?}");
        let ulea = first("    ULEA UR22, UP1, UR18, UR67, 0x6 ;\n");
        let (d, u) = scheduler_xfer(&ulea);
        assert!(d.contains(&(true, 22)) && u.contains(&(true, 67)), "UR67 must not drop or collide: d={d:?} u={u:?}");
        let px = crate::pred_liveness::pred_xfer(&ulea, crate::pred_liveness::XferMode::Strict);
        assert!(px.known && px.udefs.contains(&1), "ULEA UP1 carry def must be tracked: {px:?}");

        // 2. ELECT, UPLOP3, canonical BUG-045 ULOP3 (slot-0 UPd vs trailing UPin), and VOTEU.
        let (d, _) = certified_xfer(&first("    ELECT P0, URZ, PT ;\n")).unwrap();
        assert_eq!(d, vec![(false, P)], "ELECT must define P0");
        let (d, u) = certified_xfer(&first("    UPLOP3.LUT UP5, UPT, UPT, UPT, UP2, 0x80, 0x8 ;\n")).unwrap();
        assert_eq!((d, u), (vec![(true, UP + 5)], vec![(true, UP + 2)]));
        let (d, u) = certified_xfer(&first("    ULOP3.LUT UP4, URZ, UR9, UR66, URZ, 0xc0, !UPT ;\n")).unwrap();
        assert!(d.contains(&(true, UP + 4)), "canonical ULOP3 slot-0 UP4 must be UPd: {d:?}");
        assert!(u.contains(&(true, 9)) && u.contains(&(true, 66)) && !u.contains(&(true, UP + 4)), "{u:?}");
        let (d, u) = certified_xfer(&first("    ULOP3.LUT UR6, UR10, UR6, UR7, 0xb8, UP4 ;\n")).unwrap();
        assert!(d.contains(&(true, 6)) && !d.contains(&(true, UP + 4)), "trailing UP4 is UPin, not UPd: {d:?}");
        assert!(u.contains(&(true, UP + 4)) && u.contains(&(true, 10)) && u.contains(&(true, 7)), "{u:?}");
        let (d, u) = certified_xfer(&first("    VOTEU.ALL UP0, P2 ;\n")).unwrap();
        assert_eq!(d, vec![(true, UP)], "VOTEU must define UP0");
        assert_eq!(u, vec![(false, P + 2)], "VOTEU must read P2, not define it");

        // 3. tcgen05 UTCQMMA / UTCCP / UTCBAR / CCTL.LDCU / UTMACCTL / UTCATOMSWS.AND classify as late + extract all URs.
        let qmma = first("    UTCQMMA gdesc[UR12], gdesc[UR8], tmem[UR11], tmem[UR76], idesc[UR77], tmem[UR16], UP6 ;\n");
        assert!(classify(&qmma).unwrap().late_operands);
        let qs = source_regs(&qmma);
        for req in [(true, 12), (true, 13), (true, 8), (true, 9), (true, 11), (true, 76), (true, 77), (true, 16), (true, 17), (true, UP + 6)] {
            assert!(qs.contains(&req), "UTCQMMA missing source {req:?} in {qs:?}");
        }
        let cp = first("    UTCCP.T.S.4x32dp128bit tmem[UR16+0x4], gdesc[UR24] ;\n");
        assert!(classify(&cp).unwrap().late_operands);
        let cps = source_regs(&cp);
        assert!(cps.contains(&(true, 16)) && cps.contains(&(true, 24)) && cps.contains(&(true, 25)), "{cps:?}");
        let bar = first("    UTCBAR [UR8], URZ ;\n");
        assert!(classify(&bar).unwrap().late_operands);
        assert_eq!(source_regs(&bar), vec![(true, 8)]);

        // 4. UTMALDG.3D implicit tuple (smem, mbar, 3D coords, 64-bit tmap, 64-bit desc) & UBLKCP.S.G pairs.
        let tma = first("    UTMALDG.3D [UR8], [UR66], desc[UR14] ;\n");
        let ts = source_regs(&tma);
        for req in [(true, 8), (true, 9), (true, 10), (true, 11), (true, 12), (true, 66), (true, 67), (true, 14), (true, 15)] {
            assert!(ts.contains(&req), "UTMALDG.3D missing source {req:?} in {ts:?}");
        }
        let blk = first("    UBLKCP.S.G [UR6], [UR10], UR5, desc[UR14] ;\n");
        let bs = source_regs(&blk);
        for req in [(true, 6), (true, 7), (true, 10), (true, 11), (true, 5), (true, 14), (true, 15)] {
            assert!(bs.contains(&req), "UBLKCP.S.G missing source {req:?} in {bs:?}");
        }

        // 5. LDTM.x8 writes all 8 registers R4..R11 and reads tmem[UR5].
        let ldtm = first("    LDTM.x8 R4, tmem[UR5] ;\n");
        let ld = crate::scheduling_pass::dest_regs_plain(&ldtm);
        let lu = crate::scheduling_pass::src_regs_plain(&ldtm);
        for r in 4..12u16 {
            assert!(ld.contains(&(false, r)), "LDTM.x8 missing def R{r}: {ld:?}");
        }
        assert!(lu.contains(&(true, 5)), "LDTM.x8 missing tmem[UR5] use: {lu:?}");

        // 6. CCTL.E.C.LDCU.IV.DEEP [UR14] -> TOKEN_CCTL -> UTMACCTL.IV [UR14].
        let cctl = first("    CCTL.E.C.LDCU.IV.DEEP [UR14] ;\n");
        assert_eq!(classify(&cctl).unwrap().write_bar, WriteBar::Token(TOKEN_CCTL));
        assert!(source_regs(&cctl).contains(&(true, 14)) && source_regs(&cctl).contains(&(true, 15)));
        let utma_iv = first("    UTMACCTL.IV [UR14] ;\n");
        assert!(classify(&utma_iv).unwrap().late_operands);
        assert!(classify(&utma_iv).unwrap().waits.contains(&TOKEN_CCTL));
    }

    #[test]
    fn ublkcp_all_four_direction_ur_pairs() {
        // 1. UBLKCP.G.S [UR38], [UR42], UR4: 64-bit global dst UR38:UR39, 32-bit smem src UR42 (UR43 excluded).
        let gs = first("    UBLKCP.G.S [UR38], [UR42], UR4 ;\n");
        let gss = source_regs(&gs);
        for req in [(true, 38), (true, 39), (true, 42), (true, 4)] {
            assert!(gss.contains(&req), "UBLKCP.G.S missing {req:?} in {gss:?}");
        }
        assert!(
            !gss.contains(&(true, 43)),
            "UBLKCP.G.S must not include unrelated UR43 (32-bit smem src): {gss:?}"
        );

        // 2. UBLKCP.S.G [UR42], [UR38], UR4: (smem_dst, mbarrier) UR42:UR43 AND 64-bit global src UR38:UR39.
        let sg = first("    UBLKCP.S.G [UR42], [UR38], UR4 ;\n");
        let sgs = source_regs(&sg);
        for req in [(true, 42), (true, 43), (true, 38), (true, 39), (true, 4)] {
            assert!(sgs.contains(&req), "UBLKCP.S.G missing {req:?} in {sgs:?}");
        }

        // 3. UBLKCP.G.G [UR38], [UR42], UR4: both 64-bit global dst UR38:UR39 and 64-bit global src UR42:UR43.
        let gg = first("    UBLKCP.G.G [UR38], [UR42], UR4 ;\n");
        let ggs = source_regs(&gg);
        for req in [(true, 38), (true, 39), (true, 42), (true, 43), (true, 4)] {
            assert!(ggs.contains(&req), "UBLKCP.G.G missing {req:?} in {ggs:?}");
        }

        // 4. UBLKCP.S.S [UR42], [UR38], UR4: (smem_dst, mbarrier) UR42:UR43 included, 32-bit smem src UR38 (UR39 excluded).
        let ss = first("    UBLKCP.S.S [UR42], [UR38], UR4 ;\n");
        let sss = source_regs(&ss);
        for req in [(true, 42), (true, 43), (true, 38), (true, 4)] {
            assert!(sss.contains(&req), "UBLKCP.S.S missing {req:?} in {sss:?}");
        }
        assert!(
            !sss.contains(&(true, 39)),
            "UBLKCP.S.S must not include unrelated UR39 (32-bit smem src): {sss:?}"
        );
    }

    #[test]
    fn depbar_reserved_mask_covers_copy_groups_and_explicit_depbar() {
        let parse = |body: &str| {
            let src = format!(".entry t\n    .param u64 io\n{body}    EXIT ;\n.endentry\n");
            crate::sass_file::parse_sass_file_str_strict(&src).unwrap().kernels[0].instructions.clone()
        };
        // LDGDEPBAR + DEPBAR.LE SB0, 0x2 -> reserves SB0 (0x01)
        let k1 = parse("    LDGSTS.E.BYPASS.128 [R4], desc[UR4][R2.64], P0 ;\n    LDGDEPBAR ;\n    DEPBAR.LE SB0, 0x2 ;\n");
        assert_eq!(depbar_reserved_mask(&k1), 0x01);
        // LDGSTS + DEPBAR.LE SB2, 0x0 -> reserves SB2 (0x04)
        let k2 = parse("    LDGSTS.E.BYPASS.128 [R4], desc[UR4][R2.64], P0 ;\n    DEPBAR.LE SB2, 0x0 ;\n");
        assert_eq!(depbar_reserved_mask(&k2), 0x04);
        // Non-zero threshold DEPBAR.LE SB1, 0x1 -> reserves SB1 (0x02)
        let k3 = parse("    DEPBAR.LE SB1, 0x1 ;\n");
        assert_eq!(depbar_reserved_mask(&k3), 0x02);
        // Lone DEPBAR.LE SB0, 0x0 before EXIT (no LDGSTS/LDGDEPBAR/UTMACMDFLUSH) -> 0x00
        let k4 = parse("    LDG.E R4, desc[UR4][R2.64] ;\n    DEPBAR.LE SB0, 0x0 ;\n");
        assert_eq!(depbar_reserved_mask(&k4), 0x00);
        // UTMACMDFLUSH -> reserves SB0 (0x01)
        let k5 = parse("    UTMACMDFLUSH ;\n");
        assert_eq!(depbar_reserved_mask(&k5), 0x01);
    }

    #[test]
    fn depbar_reserved_mask_excludes_tcgen05_alloc_0x36_prologue() {
        let parse = |body: &str| {
            let src = format!(".entry t\n    .param u64 io\n{body}    EXIT ;\n.endentry\n");
            crate::sass_file::parse_sass_file_str_strict(&src).unwrap().kernels[0].instructions.clone()
        };
        // B300 tcgen05.alloc prologue (`DEPBAR.LE SB0, 0x36` before `UTCATOMSWS`, no async-copy
        // commit/LDGSTS) must NOT reserve SB0 (returns 0x00, not 0x01).
        let tcgen_sb0 = parse(
            "    DEPBAR.LE SB0, 0x36 ;\n    UTCATOMSWS.FIND_AND_SET.ALIGN UP0, UR4, UR4 ;\n",
        );
        assert_eq!(
            depbar_reserved_mask(&tcgen_sb0),
            0x00,
            "tcgen05.alloc prologue DEPBAR.LE SB0, 0x36 must not reserve SB0"
        );

        // B300 MLA/FMHA pattern: `UTMACMDFLUSH` + TMA epilogue `DEPBAR.LE SB0, 0x1/0x0` plus
        // tcgen05.alloc prologue `DEPBAR.LE SB1, 0x36` must reserve SB0 ONLY (0x01), NOT dual-ban SB1 (0x03).
        let mla_fmha = parse(
            "    DEPBAR.LE SB1, 0x36 ;\n    UTCATOMSWS.FIND_AND_SET.ALIGN UP0, UR4, UR4 ;\n    UTMACMDFLUSH ;\n    DEPBAR.LE SB0, 0x1 ;\n    DEPBAR.LE SB0, 0x0 ;\n",
        );
        assert_eq!(
            depbar_reserved_mask(&mla_fmha),
            0x01,
            "UTMACMDFLUSH + DEPBAR.LE SB1, 0x36 must reserve SB0 only (0x01), not dual-ban SB1"
        );

        // Even if a kernel also contains LDGSTS, `DEPBAR.LE SBx, 0x36` is never an async-copy drain.
        let with_ldgsts = parse(
            "    LDGSTS.E.BYPASS.128 [R4], desc[UR4][R2.64], P0 ;\n    DEPBAR.LE SB1, 0x36 ;\n    DEPBAR.LE SB0, 0x0 ;\n",
        );
        assert_eq!(
            depbar_reserved_mask(&with_ldgsts),
            0x01,
            "DEPBAR.LE SB1, 0x36 must not reserve SB1 even alongside LDGSTS + DEPBAR.LE SB0, 0x0"
        );

        // All genuine SM120/B300 async-copy cases remain 100% intact.
        assert_eq!(
            depbar_reserved_mask(&parse(
                "    LDGSTS.E.BYPASS.128 [R4], desc[UR4][R2.64], P0 ;\n    LDGDEPBAR ;\n    DEPBAR.LE SB0, 0x2 ;\n"
            )),
            0x01
        );
        assert_eq!(
            depbar_reserved_mask(&parse(
                "    LDGSTS.E.BYPASS.128 [R4], desc[UR4][R2.64], P0 ;\n    DEPBAR.LE SB2, 0x0 ;\n"
            )),
            0x04
        );
        assert_eq!(depbar_reserved_mask(&parse("    DEPBAR.LE SB1, 0x1 ;\n")), 0x02);
        assert_eq!(
            depbar_reserved_mask(&parse("    LDG.E R4, desc[UR4][R2.64] ;\n    DEPBAR.LE SB0, 0x0 ;\n")),
            0x00
        );
        assert_eq!(depbar_reserved_mask(&parse("    UTMACMDFLUSH ;\n")), 0x01);
    }
}
