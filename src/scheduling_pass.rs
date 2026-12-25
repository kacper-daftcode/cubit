//! Scheduling pass: register dependency tracking, barrier allocation,
//! stall-count computation, and convergence-barrier assignment.
//!
//! Replaces the simple single-barrier pass with a proper multi-barrier
//! scheduler modeled after ptxas behavior on SM120.
//!
//! When an `IsaTable` is provided, per-InsKey `ctrl_class` information
//! is used to enforce hardware-verified scheduling constraints:
//! - MUFU: wait_mask forbidden (corrupts TABLES_opex_0 decode)
//! - IADD3+RZ: wait_mask and write_bar forbidden (hi\[7:0\]=0xFF forced)
//! - Correct long-latency detection (write_bar assignment) per class

use crate::ctrl_class::{CtrlClass, iadd3_rc2_is_rz};
use crate::ir::{Instruction, Operand};
use crate::table::IsaTable;

/// Set by a caller of [`schedule`] that runs the dependency-latency legaliser
/// (`dep_stall::apply` with the table of `CUBIT_SCHED2_LAT`) on the result - `cubit asm` does,
/// and refuses to write a kernel the legaliser cannot make legal.
///
/// Under `CUBIT_SCHED2` + `CUBIT_SCHED2_LAT`, `schedule()` leaves the fixed-latency RAW deficits
/// to that legaliser. The environment alone must not switch them off: `cubit::assemble`, the
/// Python module and anything else that calls the passes directly have no legaliser behind
/// them, and with the switch in the environment they emitted every fixed-latency pair one cycle
/// apart (`ISETP` -> its guard at S01). Without this flag `schedule()` charges the fixed
/// latencies itself, as under plain `CUBIT_SCHED2`.
pub static DEP_LEGALISER_FOLLOWS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

thread_local! {
    static DEP_LEGALISER_FOLLOWS_TLS: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Thread-local scoped override for [`DEP_LEGALISER_FOLLOWS`], safe across
/// concurrent threads running different pipelines.
pub(crate) fn with_dep_legaliser_follows<R>(follows: bool, f: impl FnOnce() -> R) -> R {
    struct Reset(Option<bool>);
    impl Drop for Reset {
        fn drop(&mut self) {
            DEP_LEGALISER_FOLLOWS_TLS.with(|c| c.set(self.0));
        }
    }
    let prev = DEP_LEGALISER_FOLLOWS_TLS.with(|c| c.replace(Some(follows)));
    let _guard = Reset(prev);
    f()
}

fn dep_legaliser_follows() -> bool {
    DEP_LEGALISER_FOLLOWS_TLS
        .with(|c| c.get())
        .unwrap_or_else(|| DEP_LEGALISER_FOLLOWS.load(std::sync::atomic::Ordering::Relaxed))
}

thread_local! {
    /// When true, encoder/scheduling helpers ignore process environment variables
    /// (`CUBIT_DISABLE_ERRATA`, `CUBIT_FIT_LINT`, etc.) and honor only explicit configs.
    static ENV_FREE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(crate) fn is_env_free() -> bool {
    ENV_FREE.with(|c| c.get())
}

/// Run `f` with `ENV_FREE` set and `cfg` installed as the thread-local
/// [`crate::sched_config::SchedConfig`], isolating `f` from process environment variables.
pub fn with_env_free_config<R>(
    cfg: &crate::sched_config::SchedConfig,
    f: impl FnOnce() -> R,
) -> R {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            ENV_FREE.with(|c| c.set(self.0));
        }
    }
    let prev = ENV_FREE.with(|c| c.replace(true));
    let _guard = Reset(prev);
    crate::sched_config::with_config(cfg, f)
}

/// Run `f` with `ENV_FREE` set and a clean default [`crate::sched_config::SchedConfig`].
pub fn with_env_free<R>(f: impl FnOnce() -> R) -> R {
    let cfg = crate::sched_config::SchedConfig::default();
    with_env_free_config(&cfg, f)
}

/// Explicit, environment-free configuration for [`schedule_with_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchedPassConfig {
    pub sched2: bool,
    pub dep_legaliser_follows: bool,
    pub sync_classes: bool,
}

/// Explicit, thread-safe configuration for [`with_schedule_config`].
/// Backed by the unified thread-local [`crate::sched_config::SchedConfig`], avoiding
/// process-global environment variables or `DEP_LEGALISER_FOLLOWS` races.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduleConfig {
    pub sched2: bool,
    pub dep_lat: bool,
    pub sync_classes: bool,
    pub mem_war_stall: bool,
    pub mem_table: bool,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            sched2: true,
            dep_lat: true,
            sync_classes: true,
            mem_war_stall: true,
            mem_table: false,
        }
    }
}

/// Run `f` with `cfg` installed on the unified thread-local [`crate::sched_config::SchedConfig`]
/// and `DEP_LEGALISER_FOLLOWS_TLS`, isolating `f` from process-global environment variables.
pub fn with_schedule_config<R>(cfg: ScheduleConfig, f: impl FnOnce() -> R) -> R {
    let scfg = crate::sched_config::SchedConfig {
        sched2: Some(cfg.sched2),
        sched2_lat: (cfg.sched2 && cfg.dep_lat).then(|| "1".to_string()),
        sync_classes: Some(cfg.sync_classes),
        sched2_memstall: (cfg.mem_table && cfg.sched2 && cfg.dep_lat)
            .then(|| "table".to_string()),
        ..Default::default()
    };
    with_dep_legaliser_follows(cfg.dep_lat, || {
        with_env_free_config(&scfg, f)
    })
}

/// `CUBIT_SCHED2_MEMSTALL=table` (opt-in; `cubit asm` with `CUBIT_SCHED2=1` and a table in
/// `CUBIT_SCHED2_LAT`): the stall behind a memory word is the dependency table's.
///
/// Under `CUBIT_SCHED2` [`schedule`] still writes stalls of its own on memory words. They are
/// older than the table and than the allocator that runs behind this pass:
///
/// * **4** on every load and special-register read ("memory-issue / address-WAR margin") and on
///   every store (the operand-latch margin; **9** in front of a back edge) - the cover of a time
///   when the read-barrier pass did not reach every overwriter. `reallocate_barriers` sets the
///   read barriers by liveness, and `CUBIT_VERIFY` checks them on every path
///   (`CUBIT_VERIFY_RBPROBE=1`: also for a word that carries no read barrier);
/// * **10** on a load whose destination register number a predicate writer reads earlier in the
///   text of the loop (`load_result_loop_carried`, "retired before the back edge") - a reader of
///   the result waits the load's write barrier on every path, whatever the register is called.
///
/// ptxas writes neither. Behind a shared-memory load it stalls 4 where the next word is a
/// memory word (27 718 of 32 718 sites in the 381 distinct kernels of the sm_120 census, never
/// more than 7) and 1 where it is not (32 628 of 38 298). With the variable neither is written.
/// A memory word is then held to what the table says - its `mem`, `ldc` and `bar` rows and the
/// scoreboard arming distance, which `dep_stall::apply` enforces on every control-flow path
/// behind the allocator - and to this pass's spacing of two adjacent words of one memory pipe
/// (`issue_pipe`).
///
/// Two distances that those margins kept by accident become requirements by name under the
/// variable, as under `CUBIT_SYNC_CLASSES` (`cubit asm` sets both up): what has to have landed
/// in front of `EXIT` and the other settle words (`dep_stall`'s landing rows,
/// `sync_class::settle_need`), and the operand hold of an MMA and of a uniform-datapath reader
/// (`sync_class::hold_operands`).
///
/// **One stall of this pass stays where the final allocation needs it:** **8** on a load for
/// which the pass's own text-order barrier allocation had no free barrier (its "recycle
/// drain"). `reallocate_barriers` replaces that allocation, and [`settle_recycle_drains`] judges
/// the word on the final one: the stall goes where nothing is in flight on the barrier the word
/// sets, where the word waits that barrier and sets it again behind a load of a measured pair,
/// and where the producers that share the barrier up to its wait are a measured set of shared
/// loads; it stays where the set is anything else (KNOWN_ISSUES A32, A38). Under the variable
/// the stall has its name, `CUBIT_RECYCLE_DRAIN=<n>` (default 8; the knob of the default
/// scheduler's drain): lowering it for every word is an experiment, not a form for production.
///
/// Honoured only where the legaliser follows ([`DEP_LEGALISER_FOLLOWS`] with a table in
/// `CUBIT_SCHED2_LAT`): without it the margins are all that stands behind a memory word.
/// `cubit asm` refuses the variable without the table, and any value but `table`
/// ([`mem_stall_request`]). Unset: nothing changes.
/// True when the `CUBIT_SCHED2` + `CUBIT_SCHED2_LAT` dependency-latency legaliser runs behind
/// `schedule()` and `reallocate_barriers()` ([`DEP_LEGALISER_FOLLOWS`]).
fn dep_lat_active() -> bool {
    crate::sched_config::env_var("CUBIT_SCHED2").is_some()
        && crate::sched_config::env_var("CUBIT_SCHED2_LAT").is_some_and(|v| !v.is_empty() && v != "0")
        && dep_legaliser_follows()
}

pub fn mem_stall_from_table() -> bool {
    matches!(mem_stall_request(), Ok(true)) && dep_lat_active()
}

// `CUBIT_SCHED2_MEMSTALL=table`: the words on which the first pass wrote the retirement stall of
// its recycle drain -- (the word, its ordinal among the words of the same text, its stall in front
// of the drain, its stall with it) -- for `settle_recycle_drains`, which runs behind the allocator
// on the final instruction list (instructions are inserted in between: an index would not hold).
thread_local! {
    static DRAIN_WORDS: std::cell::RefCell<Vec<(Instruction, usize, u8, u8)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The (older, younger) pairs of the recycle of a write barrier behind a wait that were measured
/// right: the older load on the barrier, the younger load's own word waits it and sets it again,
/// the reader of the older register one cycle behind that word with no wait (the stall-floor
/// probes of 2026-11-11, result file b29 `rc_*` and its `_ws_` files: two card models, both
/// clock states).
pub const MEASURED_RECYCLE_PAIRS: &[(&str, &str)] = &[("LDS", "LDS"), ("LDS", "LDS.128"), ("LDS.64", "LDS.64"), ("LDG.E", "LDG.E")];

/// The sets of producers that were measured right with ALL of them on one write barrier in front
/// of one wait, by their forms in text order (result files b16 `m2|m4|m8_*_all`, b29
/// `my2|my4|my8_*_all`, b30 `mx6_mix_all` and their `_ws_` files): two, four and eight plain
/// shared loads, and one mixed set of six.
pub const MEASURED_SHARED_SETS: &[&[&str]] = &[
    &["LDS", "LDS"],
    &["LDS", "LDS", "LDS", "LDS"],
    &["LDS", "LDS", "LDS", "LDS", "LDS", "LDS", "LDS", "LDS"],
    &["LDS", "LDS.64", "LDS", "LDS.128", "LDS", "LDS.64"],
];

/// Two instructions are the same word of the text: guard, opcode with its modifiers, operands.
fn same_word(a: &Instruction, b: &Instruction) -> bool {
    a.opcode_full == b.opcode_full && a.operands == b.operands && format!("{:?}", a.guard) == format!("{:?}", b.guard)
}

/// Thread-local declared `.regcount` of the kernel currently being scheduled (panic-safe RAII
/// scope), used by `CR17-R3` (`CUBIT_LDS_DEBATCH=1`) to enforce the `regcount >= 64` occupancy
/// gate cleanly without changing public function signatures.
pub(crate) fn with_kernel_regcount<R>(rc: Option<u32>, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<u32>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let prev = self.0;
            KERNEL_REGCOUNT.with(|c| c.set(prev));
        }
    }
    let prev = KERNEL_REGCOUNT.with(|c| c.replace(rc));
    let _guard = Restore(prev);
    f()
}

thread_local! {
    static KERNEL_REGCOUNT: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// Validate `CUBIT_SETTLE_SHFL_MUFU` (opt-in `CR17-R5`, default off): unset / `""` / `"0"` ->
/// `false`, `"1"` -> `true` (on `sm_120`, settles non-recycling same-pipe `SHFL`/`MUFU`
/// `CUBIT_RECYCLE_DRAIN=8` stalls back to `dep_latency_sm120.json` table latency), anything
/// else -> refusal by name.
pub fn settle_shfl_mufu_request() -> Result<bool, String> {
    match crate::sched_config::env_var("CUBIT_SETTLE_SHFL_MUFU") {
        None => Ok(false),
        Some(v) if v.is_empty() || v == "0" => Ok(false),
        Some(v) if v == "1" => Ok(true),
        Some(v) => Err(format!(
            "CUBIT_SETTLE_SHFL_MUFU={v}: expected `1` or `0` (`1`: settle non-recycling same-pipe SHFL/MUFU recycle drains on sm_120 under CUBIT_SCHED2_MEMSTALL=table); unset = off"
        )),
    }
}

/// `CUBIT_SCHED2_MEMSTALL=table`, behind the barrier allocator: the retirement stall of the first
/// pass's recycle drain (`CUBIT_RECYCLE_DRAIN`, default 8) is kept only where the FINAL
/// allocation needs it. The first pass writes it on a load for which its own text-order
/// allocation had no free barrier; `reallocate_barriers` replaces that allocation, and what the
/// word then does with its write barrier is one of three things:
///
/// * nothing is in flight on the barrier when the word sets it (the last producer was waited):
///   no producer is displaced and the stall guards nothing -- the table's value;
/// * the word WAITS the barrier and sets it again over ONE producer in flight (the recycle
///   behind a wait): measured right with the reader of the older register one cycle behind the
///   word for the pairs of [`MEASURED_RECYCLE_PAIRS`] -- the table's value for those, the stall
///   for every other;
/// * the word sets the barrier WITHOUT waiting it while producers are in flight on it (a shared
///   barrier: one wait releases the set): measured right for the sets of
///   [`MEASURED_SHARED_SETS`] -- the table's value when the producers on the barrier up to its
///   wait are one of those sets, the stall when they are anything else (another number of
///   loads, an `LDSM`, an `LDC`, a global load, a shuffle ...).
///
/// The sets and the pairs are the measured ones, not a range: nothing between two numbers of
/// loads and nothing above the largest.
///
/// That every reader of a pending result stands behind a wait is the allocator's rule and the
/// verifier's first count; it is not judged again here. Returns (words that take the table's
/// value, words that keep the stall because of what stands on their barrier, words left alone:
/// a stall some pass in between has changed, a word that is not on the final list).
pub fn settle_recycle_drains(insns: &mut [Instruction]) -> (usize, usize, usize) {
    settle_recycle_drains_with_opts(insns, false)
}

/// Same as [`settle_recycle_drains`], with optional `CR17-R5` (`settle_shfl_mufu`) settling
/// non-recycling same-pipe `SHFL`/`MUFU` shared-scoreboard words back to table latency.
pub(crate) fn settle_recycle_drains_with_opts(
    insns: &mut [Instruction],
    settle_shfl_mufu: bool,
) -> (usize, usize, usize) {
    let recorded = DRAIN_WORDS.with(|d| std::mem::take(&mut *d.borrow_mut()));
    if recorded.is_empty() {
        return (0, 0, 0);
    }
    // the recorded words on the final list
    let at: Vec<(usize, u8, u8)> = recorded
        .iter()
        .filter_map(|(word, ordinal, base, drained)| insns.iter().enumerate().filter(|(_, x)| same_word(x, word)).nth(*ordinal).map(|(i, _)| (i, *base, *drained)))
        .collect();
    let sets = crate::store_paths::barrier_sets(insns, &at.iter().map(|x| x.0).collect::<Vec<_>>());
    let form = |k: usize| insns[k].opcode_full.as_str();
    let mut lower: Vec<(usize, u8)> = Vec::new();
    let mut kept = 0;
    for ((i, base, drained), set) in at.iter().zip(&sets) {
        if insns[*i].ctrl.stall != *drained {
            continue;
        }
        let not_needed = match set {
            None => true,
            Some((in_flight, _)) if in_flight.is_empty() => true,
            Some((in_flight, joiners)) => {
                if insns[*i].ctrl.wait_mask & (1 << insns[*i].ctrl.write_bar) != 0 {
                    in_flight.len() == 1 && MEASURED_RECYCLE_PAIRS.contains(&(form(in_flight[0]), form(*i)))
                } else {
                    let mut set: Vec<usize> = in_flight.iter().chain(joiners).chain(std::iter::once(i)).copied().collect();
                    set.sort_unstable();
                    set.dedup();
                    let forms: Vec<&str> = set.iter().map(|&k| form(k)).collect();
                    let same_pipe_shfl_mufu = settle_shfl_mufu
                        && matches!(insns[*i].opcode.as_str(), "SHFL" | "MUFU")
                        && set.iter().all(|&k| insns[k].opcode == insns[*i].opcode);
                    MEASURED_SHARED_SETS.contains(&forms.as_slice()) || same_pipe_shfl_mufu
                }
            }
        };
        if not_needed {
            lower.push((*i, *base));
        } else {
            kept += 1;
        }
    }
    for (i, base) in &lower {
        insns[*i].ctrl.stall = *base;
    }
    (lower.len(), kept, recorded.len() - lower.len() - kept)
}

/// `CUBIT_SCHED2_MEMSTALL` as written: `Ok(true)` for `table`, `Ok(false)` when unset or empty,
/// the message of the refusal for any other value (a misspelt opt-in must not build the default
/// schedule silently).
pub fn mem_stall_request() -> Result<bool, String> {
    match crate::sched_config::env_var("CUBIT_SCHED2_MEMSTALL") {
        None => Ok(false),
        Some(v) if v.is_empty() => Ok(false),
        Some(v) if v == "table" => Ok(true),
        Some(v) => Err(format!(
            "CUBIT_SCHED2_MEMSTALL={v}: the only value is `table` (the stall behind a memory word from the dependency table); unset = the scheduler's own margins"
        )),
    }
}

// ── Latency model (SM120 / Blackwell) ────────────────────────────────────────

const LATENCY_ALU: u8 = 4;      // IADD3, LOP3, SHF, SEL, MOV, PRMT
const LATENCY_FMA: u8 = 5;      // IMAD, LEA, FFMA, FMUL, FADD
const LATENCY_FP64: u8 = 8;     // DFMA, DMUL, DADD
const LATENCY_PRED: u8 = 13;    // ISETP, FSETP — predicate write (consumed by ALU)
const LATENCY_PRED_BRANCH: u8 = 9; // ISETP/UISETP whose predicate is consumed by a branch
const STORE_LATCH: u8 = 9;      // store operand-latch latency across a loop back-edge (WAR)
const LOAD_LOOPCARRY_STALL: u8 = 10; // load whose result is loop-carried: retire before back-edge
const LATENCY_CTRL: u8 = 5;     // EXIT, BRA, RET
/// BUG-479: minimum stall on BAR.SYNC/BAR.RED before the next instruction — a shared-memory
/// access issued within 5 cycles of the barrier slips past it (silicon sm120; ptxas floor 6).
const LATENCY_BAR_SYNC: u8 = 6;
const LATENCY_S2R: u8 = 4;      // S2R, CS2R
/// Issue cycles from a `CS2UR` (a special register copied into a uniform register) to the first reader
/// of its result. The word is fixed-latency: ptxas gives it no write barrier and issues the reader 6
/// behind it or later, never closer (the vendor's sm_120 kernels: every `CS2UR` word without a write
/// barrier, the nearest reader at 6). cubit took the word for a special-register load, gave it a write
/// barrier and let the reader wait on it, two to five cycles behind; every schedule of that form that
/// reached silicon stopped in the kernel's own timeout check, whose only input is that register. The
/// 6 is ptxas's distance and the measured floor, without a margin: on silicon a reader closer than 6
/// takes the register's old content (not right in every thread-launch at 1 … 4, in almost every one
/// at 5, right from 6), and a write barrier on the word with a wait on its reader changes no count
/// (KNOWN_ISSUES A48 has the measurement). No barrier covers this word and no pass goes below 6.
pub const CS2UR_RESULT_LATENCY: u8 = 6;
/// BUG-480: key of vector predicate P<n> in the `(uniform, reg)` register-key space of
/// `src_regs` / `dest_regs`. GPRs occupy 0..=254 (R255 = RZ is never keyed), so predicates sit
/// above the GPR file; before 2026-11-05 they were keyed as `128 + n` in a `u8`, which made every
/// GPR R128..R254 look like a predicate (no scoreboard, no read barrier — session V's "BUG gpr128").
pub(crate) const PRED_KEY: u16 = 256;
/// Key of uniform predicate UP<n> in the `(uniform=true, reg)` register-key space.
/// On sm_103a real uniform registers extend past UR63 (UR0..UR254; URZ = is_zero / 255),
/// so uniform predicates sit at 256..262 instead of colliding with UR64..UR70.
pub(crate) const UPRED_KEY: u16 = 256;
// Stores latch their source operands (address + data) a few cycles after issue.
// A following writer of a store source reg (pointer bump / accumulator re-zero)
// must be held off this long so the store reads the intended values (WAR).
const STORE_OPERAND_READ_STALL: u8 = 4;
// Empirically measured on SM120: IADD3 carry-pred → @P BRA requires ~10 cycles.
// This is higher than the ALU data latency (4 cycles) because the branch
// predicate evaluation pipeline has extra stages.
// Note: 9 is insufficient (BRA reads P1 one cycle before it's available),
// causing the loop to always use the stale P1 value (0 from ISETP) and run 0 times.
const LATENCY_CARRY_PRED_BRANCH: u8 = 10;

pub(crate) fn is_long_latency(op: &str) -> bool {
    matches!(op,
        "LDG" | "LDL" | "LDS" | "LDC" | "LDCU" | "LDGX" | "LDSM" | "LDGSTS" |
        "LD"  | "LDGDEPBAR" |
        "S2R" | "CS2R" | "LEPC" | "GETLMEMBASE" |
        "TEX" | "TLD" | "TXQ" |
        "ATOM" | "ATOMS" | "ATOMG" | "RED" | "REDG" |
        "REDUX" | // warp reduction -> uniform reg; long-latency, requires a write barrier
        "SHFL"    // cross-lane shuffle -> register; long-latency, requires a write barrier
    )
}

/// tcgen05 / uniform-datapath control ops whose result arrives asynchronously
/// (SM103a F1): UTCATOMSWS.* returns (UP, UR) — the TMEM bitmap find/set completes
/// unboundedly late (pool contention in the retry loop). Without a scoreboard write
/// barrier a consumer reads the STALE UP/UR (observed: UP0=0 on the first attempt ->
/// the retry re-enters FIND_AND_SET while the in-flight one completes -> ILLEGAL_
/// INSTRUCTION). nvcc/ptxas assigns these a write barrier and puts the matching wait
/// bit on every UR/UP consumer (probe.cubin: wbar=4/0 on the op, wait bit4/bit0 on the
/// consuming IMAD.U32; the UR4 consumer covers BRA.U UP0 transitively). LDTM returns
/// GPRs from TMEM with the same async behavior (nvcc: wbar on LDTM, waited consumers),
/// so it belongs to the same producer class.
fn is_udp_async_result(op: &str) -> bool {
    matches!(op, "UTCATOMSWS" | "LDTM")
}

pub(crate) fn is_store(op: &str) -> bool {
    matches!(op, "STG" | "STS" | "STL" | "ST" | "STGX" | "STSM" | "STTM")
}

/// Data (non-address) source GPRs of a store — the values it latches asynchronously a
/// few cycles AFTER issue. A later writer of one of these before the latch is a store-
/// operand WAR (the store commits stale data); ptxas protects it with a read-barrier on
/// the store (e.g. the `STS.64_AR` gather-address staging). Excludes the address base.
pub(crate) fn store_data_gprs(insn: &Instruction) -> Vec<u8> {
    if !is_store(insn.opcode.as_str()) { return Vec::new(); }
    let bases: Vec<u8> = mem_addr_base_regs(insn).into_iter()
        .filter(|(u, _)| !*u).map(|(_, r)| r).collect();
    src_regs(insn).into_iter()
        .filter(|(u, r)| !*u && *r < PRED_KEY && !bases.contains(&(*r as u8)))
        .map(|(_, r)| r as u8).collect()
}

/// Data GPRs of an atomic / reduction (`Rb`, and `Rc` of CAS, at the access width) — latched
/// asynchronously after issue exactly like a store's data (BUG-482: ptxas tags every
/// `ATOMS.MAX.S32 RZ, [R157+UR7+0x15100], R58` of the sparse-MLA kernels with a read barrier;
/// cubit protected only the address registers of the family). A later writer of one of these
/// before the latch is a WAR the overwriter must wait.
pub(crate) fn atom_data_gprs(insn: &Instruction) -> Vec<u8> {
    let op = insn.opcode.as_str();
    if !(is_atom_with_return(op) || is_reduction(op)) { return Vec::new(); }
    let bases: Vec<u8> = mem_addr_base_regs(insn).into_iter()
        .filter(|(u, _)| !*u).map(|(_, r)| r).collect();
    src_regs(insn).into_iter()
        .filter(|(u, r)| !*u && *r < PRED_KEY && !bases.contains(&(*r as u8)))
        .map(|(_, r)| r as u8).collect()
}

/// Source GPRs a warp-cooperative MMA (QMMA/HMMA/IMMA/DMMA) latches over its long
/// multi-cycle read window after issue: A/B fragments, the C accumulator and the QMMA.SF
/// scale-factor registers. Exactly the store-data situation: a later writer of one of
/// these (typically the next iteration's LDG refilling the same fragment register) lands
/// inside that window whenever the load completes fast — e.g. L2/TLB-hot lines after other
/// kernels ran in the process — and the MMA computes on torn operands. Issue distance does
/// NOT cover this against a warm cache (observed: deterministic wrong logits on the first
/// QK tiles of the leading warp per SMSP, cold-context runs pass). ptxas avoids the hazard
/// structurally (double-buffered fragments); cubit reuses fragment registers, so it must
/// protect them with a read-barrier on the MMA, waited by the overwriting load.
pub(crate) fn mma_src_gprs(insn: &Instruction) -> Vec<u8> {
    if !is_warp_mma(insn.opcode.as_str()) { return Vec::new(); }
    // NEEDS 38 (T-10, 2026-11-06): `CUBIT_MMA_SRC_RB=0` switches the rule OFF -- no read barrier on an
    // MMA for its source fragments, so an overwriting load does not wait it (ptxas sets a read barrier
    // on 0 of the 39 624 HMMA/QMMA of the sm_120 census and overwrites fragments with LDS/LDSM at S01).
    // An A/B switch for the owner's decision, measured with K's harness (bits + time); the default is
    // today's rule, which the 2026-06 warm-cache corruption above was measured against.
    if !mma_src_rb_enabled() { return Vec::new(); }
    let mut out: Vec<u8> = Vec::new();
    for (u, r) in src_regs(insn) {
        if !u && r < PRED_KEY && !out.contains(&(r as u8)) { out.push(r as u8); }
    }
    out
}

/// NEEDS 38 switch: the MMA-source read-barrier rule is on unless `CUBIT_MMA_SRC_RB=0`
/// (or [`wait_policy`], which contains that switch).
pub fn mma_src_rb_enabled() -> bool {
    crate::sched_config::env_var("CUBIT_MMA_SRC_RB").as_deref() != Some("0") && !wait_policy()
}

/// `CUBIT_WAIT_POLICY=1` (opt-in, default off; honoured only together with `CUBIT_SYNC_CLASSES=1`,
/// whose flow graph it works on): where the waits of an nvcc-shaped kernel stand. One switch for
/// the clauses that a search with silicon in the loop kept on the consumer loops of the served MoE
/// kernels, cubit's schedule against ptxas's of the same text (KNOWN_ISSUES A49). It contains the
/// three older switches -- `CUBIT_SB_SHARE=1` (scoreboards are counters: a use that finds none
/// free shares one), `CUBIT_GUARDED_READER_SETTLES=1` (the first reader settles a barrier, guarded
/// or not), `CUBIT_MMA_SRC_RB=0` (no read barrier on a tensor instruction) -- and adds, behind the
/// colouring of [`reallocate_barriers`] (the scoreboard numbers of that allocation stay):
///
/// * **no read barrier on the base of a plain shared load that a younger plain shared load
///   rewrites.** `LDS R151, [R153+0x3300] ; LDS R153, [R153+0x3320]`: the last load off a base
///   register rewrites the base, and the allocator made it wait the read barriers of the loads in
///   front -- on a scoreboard that results in flight share. ptxas sets no read barrier there and
///   never issues the younger load closer than 4 cycles; the distance is kept as an operand hold
///   (`sync_class::SHARED_LOAD_BASE_HOLD`). Both loads unguarded, 32-bit, no modifier.
/// * **the read barrier of a `SYNCS.ARRIVE` is waited by the branch in front of its overwriters**
///   (ptxas's place) where one of the overwriters is itself a scoreboarded producer -- in the
///   consumer loop a load, which waited behind every result armed on that scoreboard -- and a
///   branch stands between the word and all of them.
/// * **a scale load shares a scoreboard with scale loads only.** A scale load is a plain
///   unguarded shared load whose first readers are tensor instructions: they stand tens of cycles
///   behind it. Where the colouring put one on a scoreboard on which another kind of use has a
///   waiter INSIDE the run of scale loads (the unpack of a fragment load, a few words on, a
///   later scale load still to issue), it moves to the scoreboard of the nearest scale load and
///   the two become ONE set in front of ONE wait, the first reader of the set (sets of plain
///   shared loads on one barrier in front of one wait: [`MEASURED_SHARED_SETS`]). A set of more
///   than eight loads is not formed.
///
/// What these clauses have in common: no word waits behind a young result that it does not read.
/// A wait bit costs nothing; a wait that blocks while its producer is in flight does.
///
/// A fourth clause adds a wait instead of taking one away:
///
/// * **a reader waits both guarded producers that may have written its register.** With the first
///   reader settling a barrier, the reader behind `@!P0 LDC.64 R20` waited that load only — and
///   for the upper register, which an earlier `@!P4 LDC.64 R20` may have written (the word
///   between them rewrites the lower one alone), it rested on the wait of a word under another
///   guard. It waits both barriers ([`crate::cfg_flow::Cfg::stacked_guarded_readers`]); the wait
///   is added behind the colouring.
pub fn wait_policy() -> bool {
    crate::sched_config::env_var("CUBIT_WAIT_POLICY").as_deref() == Some("1") && crate::sync_class::enabled()
}

/// `CUBIT_LOAD_COVER=1` (opt-in, default off; honoured only together with [`wait_policy`]): the
/// vendor's form of a shared-memory load. The memory pipe of a thread delivers in issue order, and
/// ptxas lets ONE wait on a younger shared load stand for the older ones in front of it. Three
/// clauses, each in front of the colouring of [`reallocate_barriers`] (a use that is dropped
/// takes no scoreboard, so the loads that keep one share less):
///
/// * **a shared load carries no write barrier when the wait of a younger shared load stands at or
///   in front of each of its own first readers.** `LDS R86, [R12+0x2100] ; LDS R91, [R90+0x2000]
///   [W3] ... QMMA ... R91, R86 [B3]`: the reader waits the younger load and reads both. The older
///   load is BARE; no word waits for it. On the 102 shared loads of the served fc2 kernel as the
///   vendor schedules it this one sentence names his 17 bare loads and no other (KNOWN_ISSUES
///   A57).
/// * **no read barrier on the base of a shared load that a younger shared load rewrites** -- the
///   clause of [`wait_policy`] for a plain `LDS`, here also for `LDS.64` and `LDS.U16` on either
///   side (`LDS.64 R58, [R64+0x1e00] ... LDS.64 R64, [R92]`); the distance is the same operand
///   hold (`sync_class::SHARED_LOAD_BASE_HOLD`).
/// * **of the shared loads off one base register that the same words rewrite, the youngest
///   carries the read barrier** (`LDS R86, [R12+0x2100] ... LDS R81, [R12+0x2120] [R4] ...
///   LOP3.LUT R12, ... [B4]`): when the youngest has read its address, the older ones have.
///
/// And the vendor's SHARING, at the colouring itself (scoreboards count: one wait releases every
/// result and every operand armed on the scoreboard):
///
/// * **a word's read barrier takes its scoreboard in front of its write barrier, and a shared
///   load that finds no scoreboard free joins the shared load in front of it that is still in
///   flight** -- ONE set in front of ONE wait, the first reader of any of its loads; the readers
///   behind that word do not wait again and the scoreboard is free behind it (`[W4] LDS R89 ;
///   [R5:W4] LDS.U16 R14 ; [W4] LDS.64 R48 ; [W4] LDS.64 R10 ; [W4] LDS R87 ... [B4] QMMA ...
///   R89`: his set of five in the ninth stage of the served fc2 kernel, where five scoreboards
///   are busy; in the first stage one more is free and the first load stands alone).
/// * **the read barrier of a `SYNCS.ARRIVE` in front of a BACKWARD branch holds its scoreboard
///   up to the overwriter behind the branch, which waits it; on the path through the branch the
///   first word that arms that scoreboard again waits it first** (`[R0] @!P5 SYNCS.ARRIVE ... ;
///   @!P6 BRA L_49f0 ; ... [B0] LDS.64 R68` and, behind `L_49f0`, `[B0:W0] S2R R75,
///   SR_CgaCtaId`). [`wait_policy`] alone waits it on the branch: the use is then short, but it
///   was coloured as the long use it is by paths -- through the branch it reaches the overwriter
///   at the loop's top -- and kept scoreboard 0 off the whole first stage. Where a path through
///   the branch neither arms nor waits the scoreboard on its straight head, the policy's wait on
///   the branch stays (`arrive_split`).
///
/// Every load in question is unguarded and stands with its cover and its readers on one straight
/// line of the text. What silicon has measured of this form is the first clause's simplest shape
/// (ONE bare load under ONE younger load, the base not rewritten: `tools/probe_sm120`, the cover
/// set); the shapes a served kernel has beyond it -- several bare loads under one cover, a bare
/// `LDS.U16`, the second and third clause, the two sentences of the sharing as this kernel has
/// them -- are the vendor's practice, not a measurement. The switch is for exploration.
/// Scope of `CUBIT_LOAD_COVER` (opt-in, honoured only together with [`wait_policy`]):
/// - `Plain` (`CUBIT_LOAD_COVER=1`): original unguarded `LDS` / `LDS.64` / `LDS.U16` cover.
/// - `AllSmem` (`CUBIT_LOAD_COVER=all`): extends Clause 1 write-barrier cover to ALL unguarded
///   `LDS.*` (`LDS`, `LDS.U8`, `LDS.U16`, `LDS.64`, `LDS.128`) and `LDSM.*` on the same in-order
///   per-warp SMEM load pipe (`SM120_BEAT_VENDOR_SPEC.md` Rule 1, KNOWN_ISSUES A104).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadCoverMode {
    Plain,
    AllSmem,
}

/// Validate `CUBIT_LOAD_COVER`: unset / `""` / `"0"` -> `None`, `"1"` -> `Plain`,
/// `"all"` -> `AllSmem` (active only with [`wait_policy`]); anything else is refused by name.
pub fn load_cover_request() -> Result<Option<LoadCoverMode>, String> {
    let on = |m: LoadCoverMode| Ok(wait_policy().then_some(m));
    match crate::sched_config::env_var("CUBIT_LOAD_COVER") {
        None => Ok(None),
        Some(v) if v.is_empty() || v == "0" => Ok(None),
        Some(v) if v == "1" => on(LoadCoverMode::Plain),
        Some(v) if v == "all" => on(LoadCoverMode::AllSmem),
        Some(v) => Err(format!(
            "CUBIT_LOAD_COVER={v}: expected `1`, `all`, or `0` (`1`: plain LDS/LDS.64/LDS.U16 load cover; `all`: unified LDS.* + LDSM.* Clause-1 SMEM pipe load cover under CUBIT_WAIT_POLICY=1); unset = off"
        )),
    }
}

pub fn load_cover() -> bool {
    load_cover_request().ok().flatten().is_some()
}

/// True when `CUBIT_LOAD_COVER=all` (unified `LDS.*` + `LDSM.*` Clause-1 write-barrier cover)
/// is active under [`wait_policy`].
pub fn load_cover_all() -> bool {
    matches!(load_cover_request().ok().flatten(), Some(LoadCoverMode::AllSmem))
}

/// `CUBIT_LOAD_TOP=1` (opt-in, default off; honoured only together with [`wait_policy`]): the
/// wait for the result of a global load stands at the top of the loop that holds the load, not
/// at the reader (`crate::load_top`, KNOWN_ISSUES A68).
///
/// The allocator fixes the place of a wait before a scoreboard exists -- the first word that
/// reads or rewrites the pending register on every path behind the load -- and what else holds
/// for the load is decided by the colouring: every waiter of another use on its scoreboard.
/// Where the NEXT pass of a loop reads the load, both stand a few cycles behind a result that
/// is still in flight. The vendor's assembler waits for such loads once, on the branch that
/// ends the block of the loop's header. Three clauses:
///
/// * **in front of the colouring, the walk for the first consumers of an `LDG` in a natural
///   loop ends at the tops** -- the `BRA` that ends the header's block of every natural loop
///   that holds the load. The use's waiters are the tops a path reaches and the first consumers
///   a path reaches without a top: a reader loses its wait only where EVERY path from the load
///   to it passes a top, and a top is taken only if it takes a reader.
/// * **behind the colouring, such a use moves to the scoreboard on which no word waits for
///   another use while its loads are in flight** (none inside the loops that hold them; then
///   the fewest outside, then the lowest number). If there is none it keeps the allocator's.
/// * **at the end of the allocation, a word of an ordered event that was a first wait behind a
///   read barrier waits the number the colouring gave that read barrier under the switch**
///   (`load_top::mirror`, the mirror clause; what the same recipe writes without the switch is
///   asked on a copy, in silence). Only wait bits are added.
///
/// No wait comes off a word of an ordered event; the rule rewrites no read-barrier use (the
/// colouring may give one another scoreboard under the switch: the third clause); a flight that
/// crosses a register-indirect branch is not covered, and nothing moves for a hand-scheduled
/// producer or in a text without a loop. Loads that wait at one top may then fly TOGETHER on
/// one write barrier in front of one wait. That is the vendor's practice at such words: measured
/// on two card models for two loads of the one form `LDG.E.CONSTANT` of one thread on one write
/// barrier, in five shapes, no further; this allocator's batching rule (`reallocate_barriers`: "a
/// write barrier is last-only") says the opposite for global loads of different address streams.
/// A build under the switch is a candidate only after its own text is read on both card models.
pub fn load_top() -> bool {
    crate::sched_config::env_var("CUBIT_LOAD_TOP").as_deref() == Some("1") && wait_policy() && !unswitched()
}

/// `CUBIT_SB_APART=1` (opt-in, default off; honoured only together with [`wait_policy`]): a
/// write-barrier use shares no scoreboard with a read barrier that is pending over its flight
/// (`crate::sb_apart`, KNOWN_ISSUES A69).
///
/// A scoreboard counts: a word that waits it stands until everything armed on it has come back
/// -- the result it reads and every operand read another word still has pending there. Under
/// `CUBIT_SB_KIND=wide` a read barrier joins the low scoreboards and keeps none of them busy; a
/// short producer behind it takes the same scoreboard, and its reader waits behind the operand
/// reads that are pending there. Two clauses, behind the colouring of [`reallocate_barriers`]:
///
/// * **a write-barrier use that has a read-barrier use on its scoreboard whose flight meets its
///   own moves to the lowest scoreboard on which nothing is in flight over its flight** -- no
///   read barrier, no other result, no use the author numbered --, never below the copy
///   group's; its setters arm the new scoreboard and its waiters wait the new one. Where no
///   scoreboard is free it stays.
/// * **the clause of [`load_top`] takes no scoreboard on which a read barrier is pending over
///   the flight of the load.**
///
/// No use loses a setter or a waiter and no barrier goes: the rule changes a number on a use's
/// setters and waiters together; a written wait goes only where a wait of that scoreboard
/// stands in front of the word on every path (the wait rule reads the new numbers), and a word
/// of an ordered event keeps the first wait on a read barrier that keeps its number -- its bit
/// on the scoreboard the use left stays (`sb_apart::kept`) --, and a waiter that is no such word
/// keeps its bit there where a second use would be armed beside the pending read barrier of a
/// synchronisation word or a copy word (`sb_apart::beside_an_event`). No read barrier moves, no
/// use joins another use in flight or takes the scoreboard of a load that waits at a top, and
/// nothing moves for a use the author numbered or one with a setter under a guard.
pub fn sb_apart() -> bool {
    crate::sched_config::env_var("CUBIT_SB_APART").as_deref() == Some("1") && wait_policy() && !unswitched()
}

/// `CUBIT_SB_NEAR=1` (opt-in, default off; honoured only together with [`wait_policy`]): in a
/// loop that holds a copy word, no word waits for a use it does not need when that use was
/// armed a few words in front of it (`crate::sb_near`, KNOWN_ISSUES A70).
///
/// Where the waits stand is written behind the colouring, and there a word comes to wait a
/// scoreboard a few words behind a setter whose use it neither reads nor rewrites: it stands
/// until that near use has landed. Two clauses, at the end of [`reallocate_barriers`], on the
/// fields of the schedule as every clause in front of it left them:
///
/// * **the result of a constant load or of a register read in the innermost loop round a copy
///   word, whose scoreboard the first waiting word behind it -- at most eight words on
///   (`sb_near::REACH`) -- waits for another use, takes the lowest scoreboard
///   that is empty over its flight by the fields** (nothing pending there, nothing armed there,
///   no word that waits it but the words that need the result; never below the copy group's); a
///   load of a batch leaves the batch as a use of its own; the first word that needs the result
///   on every path waits the new number.
/// * **the read barrier of a copy word in such a loop, where that first waiting word is the word
///   of an ordered event that rewrites none of its registers, takes the lowest scoreboard that
///   is empty over its flight in the same way**; the first rewriter of the copy word's
///   registers on every path waits the new number, and the uniform register of its descriptor
///   counts among them.
///
/// No wait bit comes off and no barrier comes or goes; where no scoreboard is empty the use
/// stays, and nothing moves outside such a loop, for a use the author numbered or one with a
/// setter under a guard. The event word behind a moved copy word keeps its bit and no longer
/// waits the copy word's operand read: such a pair is the vendor's practice at these words and
/// was measured at one warp an SM on one card model, no further -- a build under the switch is
/// a candidate only after its own text has been read. The switch needs neither [`load_top`]
/// nor [`sb_apart`].
/// Loop scope of `CUBIT_SB_NEAR`:
/// - `CopyLoops` (`CUBIT_SB_NEAR=1`): innermost loops holding a live `LDGSTS` copy word (A70).
/// - `AllLoops` (`CUBIT_SB_NEAR=all`): any natural loop holding a live memory/shuffle load
///   (`LDGSTS`, `LDS`, `LDSM`, `LDG`, `SHFL`), extending near-use separation to non-`LDGSTS`
///   decode loops while keeping `CUBIT_SB_NEAR=1` byte for byte unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SbNearMode {
    CopyLoops,
    AllLoops,
}

/// Validate `CUBIT_SB_NEAR` (opt-in): unset / `""` / `"0"` -> `None`, `"1"` -> `CopyLoops`,
/// `"all"` -> `AllLoops`; any other value is refused.
pub fn sb_near_request() -> Result<Option<SbNearMode>, String> {
    match crate::sched_config::env_var("CUBIT_SB_NEAR").as_deref() {
        None | Some("") | Some("0") => Ok(None),
        Some("1") => Ok(Some(SbNearMode::CopyLoops)),
        Some("all") => Ok(Some(SbNearMode::AllLoops)),
        Some(v) => Err(format!("CUBIT_SB_NEAR: expected 1, all, or 0, got `{v}`")),
    }
}

/// Active `CUBIT_SB_NEAR` mode when [`wait_policy`] is on and not in the unswitched mirror run.
pub fn sb_near_mode() -> Option<SbNearMode> {
    if !wait_policy() || unswitched() {
        return None;
    }
    sb_near_request().ok().flatten()
}

pub fn sb_near() -> bool {
    sb_near_mode().is_some()
}

thread_local! {
    /// Set while [`reallocate_barriers`] asks, on a copy, what the same recipe writes WITHOUT the
    /// switches that give a use another scoreboard ([`load_top`], [`sb_apart`], [`sb_near`]): they
    /// read as off, and that run prints nothing. For the mirror clause of `CUBIT_LOAD_TOP`
    /// (`crate::load_top::mirror`).
    static UNSWITCHED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Is this the run that asks what the recipe writes without [`load_top`] and [`sb_apart`]?
fn unswitched() -> bool {
    UNSWITCHED.with(|u| u.get())
}

/// A shared-memory load of the forms [`load_cover`] speaks of: `LDS`, `LDS.64`, `LDS.U16`, with
/// no guard, scheduled by cubit.
pub(crate) fn plain_shared_load(insn: &Instruction) -> bool {
    matches!(insn.opcode_full.as_str(), "LDS" | "LDS.64" | "LDS.U16")
        && insn.guard.as_ref().is_none_or(|g| g.pred >= 7)
        && !insn.hand_sched
}

/// Extended SMEM pipe load-cover (`CUBIT_LOAD_COVER=all`, `SM120_BEAT_VENDOR_SPEC.md` Rule 1):
/// covers all unguarded `LDS.*` (`LDS`, `LDS.U8`, `LDS.U16`, `LDS.64`, `LDS.128`) and `LDSM.*`
/// on the same in-order per-warp SMEM load pipe.
/// Safety invariant: an `LDS` covers older `LDS`/`LDSM`; an `LDSM` covers older `LDSM`
/// (strictly within one straight-line basic block with exact `ldsm_stsm_width` liveness).
pub(crate) fn smem_pipe_load(insn: &Instruction) -> bool {
    matches!(insn.opcode.as_str(), "LDS" | "LDSM")
        && insn.guard.as_ref().is_none_or(|g| g.pred >= 7)
        && !crate::sync_class::never_executes(insn)
        && !insn.hand_sched
}

/// The word [`wait_policy`] lets wait the read barrier of the `SYNCS.ARRIVE` at `idx`: the first
/// word behind it that does not simply fall through, when it is a `BRA` that can carry a wait
/// and no overwriter stands in front of it.
fn arrive_branch(c: &crate::cfg_flow::Cfg, use_: &BarUse, idx: usize, can_wait: &[bool], insns: &[Instruction]) -> Option<usize> {
    let n = insns.len();
    let mut k = idx + 1;
    while k < n && !use_.waiters.contains(&k) && c.succ[k].len() == 1 && c.succ[k][0] == k + 1 {
        k += 1;
    }
    (k < n && !use_.waiters.contains(&k) && insns[k].opcode == "BRA" && can_wait[k] && !insns[k].hand_sched).then_some(k)
}

/// The parts of a read-barrier use (see [`arrive_split`]): the runs it is live on behind its
/// word, the overwriters that end them, and the heads `(target, overwriter)` of the paths
/// through the backward branch.
type ArriveParts = (Vec<(usize, usize)>, Vec<usize>, Vec<(usize, usize)>);

/// A read-barrier use that was coloured over its part behind the arrive: (the use, the arrive,
/// the backward branch, the heads of the paths through it).
type ArriveBack = (usize, usize, usize, Vec<(usize, usize)>);

/// [`load_cover`], the fourth clause: the read barrier of the `SYNCS.ARRIVE` at `idx` whose
/// branch `k` ([`arrive_branch`]) jumps BACK. The use has two parts -- the words behind the
/// arrive on the paths that do not take the branch, up to the overwriters there, and, for each
/// path through the branch, the run from the branch's target to the overwriter in front of the
/// arrive. `None` when the use does not have both parts or one of them is not of that shape (an
/// overwriter behind the branch that cannot carry a wait; an overwriter in front that does not
/// end the run of a target).
fn arrive_split(c: &crate::cfg_flow::Cfg, use_: &BarUse, idx: usize, k: usize, can_wait: &[bool], insns: &[Instruction]) -> Option<ArriveParts> {
    let back: Vec<usize> = c.succ[k].iter().copied().filter(|&t| t <= idx).collect();
    if back.is_empty() {
        return None;
    }
    let live = |j: usize| use_.segs.iter().any(|&(a, b)| a <= j && j <= b);
    let mut seen = vec![false; c.succ.len()];
    let mut stack = vec![idx];
    let mut ahead: Vec<usize> = Vec::new();
    while let Some(j) = stack.pop() {
        if seen[j] || !live(j) {
            continue;
        }
        seen[j] = true;
        ahead.push(j);
        if j != idx && use_.waiters.contains(&j) {
            continue;
        }
        for &t in &c.succ[j] {
            if !(j == k && t <= idx) {
                stack.push(t);
            }
        }
    }
    ahead.sort_unstable();
    let behind: Vec<usize> = use_.waiters.iter().copied().filter(|&w| seen[w]).collect();
    let front: Vec<usize> = use_.waiters.iter().copied().filter(|&w| !seen[w]).collect();
    if behind.is_empty() || front.is_empty() || !behind.iter().all(|&w| can_wait[w] && !insns[w].hand_sched) {
        return None;
    }
    let mut heads: Vec<(usize, usize)> = Vec::new();
    for &w in &front {
        let run = use_.segs.iter().copied().find(|&(a, b)| a <= w && w <= b)?;
        if run.1 != w || run.1 >= idx || !back.contains(&run.0) {
            return None;
        }
        if !heads.contains(&run) {
            heads.push(run);
        }
    }
    Some((crate::cfg_flow::runs(&ahead), behind, heads))
}

/// A producer of a form the barrier allocator batches on one write barrier (the key of its
/// batches by form: no learned variable-latency scalar, no `REDUX`, no `SHFL`, no
/// synchronisation word). For `wait_drained::may_fly_together`.
pub(crate) fn batch_form(insn: &Instruction) -> bool {
    let op = insn.opcode.as_str();
    !is_variable_latency_sched2(op)
        && op != "REDUX"
        && op != "SHFL"
        && !(crate::sync_class::enabled() && crate::sync_class::classify(insn).is_some())
}

/// `CUBIT_SB_SHARE=1`, or [`wait_policy`], which contains it.
fn sb_share_enabled() -> bool {
    crate::sched_config::env_var("CUBIT_SB_SHARE").as_deref() == Some("1") || wait_policy()
}

/// `CUBIT_CONST_ALONE=1` (opt-in, 2026-11-18): **a constant load shares no barrier with another
/// constant load while a scoreboard is free.**
///
/// The allocator batches consecutive loads of one opcode, one width and one line of the constant
/// bank onto ONE write barrier (`[W1] LDC R11, c[0x0][0x3e8] ; [W1] LDC R73, c[0x0][0x3f8] ;
/// [W1] LDC R78, c[0x0][0x3f8]`): the first reader of any of them waits the scoreboard and with
/// it every load of the batch -- three producers are pending where one is read. The vendor's
/// assembler gives each of these loads a scoreboard of its own (`[W0]` | `[W1]` | `[W2]` on the
/// same three words of the served fc2 kernel), under two different guards too (`[W0] @!P0 LDC.64
/// R18 ; [W1] @!P1 LDC.64 R20`): every reader waits the one producer it reads.
///
/// Under the switch a batch of constant loads (`is_const_load`: `LDC` and `LDCU` of any width,
/// guarded or not) is taken apart in front of the colouring -- one use a load, each with its own
/// first readers. THE EXCEPTION: loads of the batch that the same words read first stay on one
/// barrier -- one wait settles them, and the vendor keeps two producers of one kind that ONE
/// word reads first on one scoreboard whether scoreboards are free or not (`[W0] LDCU.64 UR4 ;
/// [W0] LDC.64 R2 ; ... [B0]` on the word that reads both, five scoreboards free; ten of ten
/// such sets in his schedules of the served kernels). "While a scoreboard is free" is decided
/// by the colouring itself, by trial ([`reallocate_barriers`]):
///
/// * a load of such a batch that finds NO scoreboard free over its flight goes back onto the
///   barrier of the nearest load of its batch that has one, when that scoreboard carries nothing
///   else across the flight of the two: there the loads stand as the batch they were, one set in
///   front of one wait (three loads and two free scoreboards: one alone, two together);
/// * a batch stays WHOLE, as without the switch, when one of its loads finds no scoreboard and
///   cannot go back, and when a use that has a scoreboard to itself without the switch would
///   lose it to a load that stands alone across its flight -- no other use pays for the rule.
///
/// Loads that are not constant loads keep their batches (`LDG`, `LDS`, ...); two constant loads that are no batch (an
/// `LDC.64` and an `LDCU.64`) and overflow onto one scoreboard stay there -- no scoreboard is free. The colouring
/// counts a scoreboard as busy along every PATH: at the head of a loop the read barriers of the loop's own loads are
/// pending from the round before. A card read cubit's own frame of the served FC2 under the switch: no difference in
/// time against the same frame without it (−0.04 ± 0.16 µs a call at 4 096 rows; the short form, one load order; one
/// Server card, free of its power limit); the frame stands 4.6 % of FC2 behind ptxas either way.
/// `CUBIT_DUMP_COLOUR=1` prints the colouring use by use (`COL` lines on stderr: the scoreboards busy over the use's
/// flight, ` over` = none was free, ` const[<batch>]` = a load of a batch taken apart, ` joined[..]` = it went back).
pub fn const_alone() -> bool {
    crate::sched_config::env_var("CUBIT_CONST_ALONE").as_deref() == Some("1")
}

/// A load from the constant bank -- `LDC`, `LDCU` (every width, with or without a guard): the
/// loads [`const_alone`] speaks of.
fn is_const_load(op: &str) -> bool {
    matches!(op, "LDC" | "LDCU")
}

/// `CUBIT_SB_KIND=narrow | wide` (opt-in, 2026-11-18; honoured only with `CUBIT_WAIT_POLICY=1`):
/// **a use takes its scoreboard by its kind.**
///
/// The colouring gives every use the lowest scoreboard that is free over its flight, whatever
/// the use is, and a use that finds none shares the busiest. So read barriers end up where the
/// results of global loads fly: a word that waits such a scoreboard for the release of a read
/// barrier -- an operand long read -- blocks behind a load from memory, and the read barrier of
/// a load can stand on the scoreboard of the load's own result. The vendor's assembler keeps the
/// kinds apart: his read barriers stand on the two lowest scoreboards, his global loads on the
/// upper ones, loads of one form together.
///
/// Under the switch, in the one loop where a number is chosen ([`reallocate_barriers`]):
///
/// * **(R)** a read-barrier use never takes the scoreboard of its own word's write barrier, free
///   or shared. `wide`: it takes the LOWEST scoreboard on which no result of a global load is
///   pending over its flight, FREE OR NOT, and keeps no scoreboard busy for the uses behind it
///   in the colouring. The read of an operand is over a few cycles behind the word's issue: the
///   waits that stand on a low scoreboard release the read barrier with whatever else they wait
///   for, and the wait of its own first rewriter is one more wait there -- which
///   `CUBIT_WAIT_DRAINED` takes off where another wait has drained the scoreboard. Where a
///   global load flies on every scoreboard over its flight it takes a free one as without the
///   switch; where none is free it joins read barriers alone, then the busiest.
/// * **(G)** a write-barrier use of global loads (`LDG` in every form, an atomic with a result)
///   takes the HIGHEST free scoreboard (`wide`: that carries no read barrier over its flight),
///   and never the one of its own word's read barrier; where none is free it joins global loads
///   of its own form, then global loads of any form, then (`wide`: a scoreboard that carries no
///   read barrier, then) the busiest.
/// * every other use as without the switch -- but for the scoreboard of the other barrier of
///   its own word.
///
/// `narrow` is the first clause without its direction and the second whole: a read barrier off
/// its own word's write barrier, the global loads from the top and by form. `wide` adds: no read
/// barrier where a global load flies. No scoreboard is added. Whether a use of another kind pays
/// is found by trial, as for [`const_alone`]: a use that has a scoreboard to itself without the
/// switch and finds none under it sends the uses of the two kinds that the clause moved ONTO THAT
/// SCOREBOARD across its flight back to the colouring without the switch, and the trial runs again
/// until it finds no use to send back. Where no such use stands on its scoreboard nothing goes
/// back for it, and a use of another kind can be left without a scoreboard of its own:
/// a use that finds none free without the switch finds one under it and holds it, or a use that
/// went back took it again (it is coloured by the allocator's rule on the scoreboards as the
/// clause left them). A line a kernel names it ([`take_kind_report`]). Any other value is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SbKind {
    Narrow,
    Wide,
}

impl SbKind {
    pub fn name(self) -> &'static str {
        match self {
            SbKind::Narrow => "narrow",
            SbKind::Wide => "wide",
        }
    }
}

/// `CUBIT_SB_KIND` as written: `Ok(None)` when unset, empty or `0`, and when
/// `CUBIT_WAIT_POLICY=1` is not honoured; the value for `narrow` and `wide`; the message of the
/// refusal for anything else.
pub fn sb_kind_request() -> Result<Option<SbKind>, String> {
    let on = |v: SbKind| Ok(wait_policy().then_some(v));
    match crate::sched_config::env_var("CUBIT_SB_KIND") {
        None => Ok(None),
        Some(v) if v.is_empty() || v == "0" => Ok(None),
        Some(v) if v == "narrow" => on(SbKind::Narrow),
        Some(v) if v == "wide" => on(SbKind::Wide),
        Some(v) => Err(format!(
            "CUBIT_SB_KIND={v}: the values are `narrow` (a read barrier never on the scoreboard of its own word's write barrier; global loads from the top, loads of one form together) and `wide` (and no read barrier where a global load flies); unset = every use takes the lowest free scoreboard"
        )),
    }
}

/// True when `sm_10x` Mode A (`CUBIT_SYNC_CLASSES=1` + `CUBIT_WAIT_POLICY=1` on `sm_100a`/`sm_103a`)
/// defaults (`wide + drained=paths + apart + P0-4e`) apply. SM120 is always `false`.
fn sm10x_mode_a_default(table: Option<&IsaTable>) -> bool {
    table.is_some_and(|t| matches!(t.target_sm(), 100 | 103))
        && crate::sync_class::enabled()
        && wait_policy()
        && !unswitched()
}

/// True when the opt-in SM120 Beat-Vendor preset (`CUBIT_SM120_PRESET=1|beat`) is active on
/// `sm_120` with `CUBIT_SYNC_CLASSES=1` and `CUBIT_WAIT_POLICY=1`. Strictly `false` on `sm_10x`
/// and when unset/0.
pub fn sm120_preset_active(table: Option<&IsaTable>) -> bool {
    table.is_some_and(|t| t.target_sm() == 120)
        && crate::sync_class::enabled()
        && wait_policy()
        && !unswitched()
        && crate::sb_dealias::preset_request().ok().unwrap_or(false)
}

/// Effective `CUBIT_SB_SM120=v5` colourer state (strictly opt-in, default off).
fn effective_sm120_v5() -> bool {
    !unswitched() && crate::sb_dealias::sm120_color_request().ok().unwrap_or(false)
}

/// Effective `CUBIT_SB_DEALIAS=1` state: honours explicit `CUBIT_SB_DEALIAS` (`"0"` disables);
/// defaults ON under `CUBIT_SM120_PRESET=1` on `sm_120`, OFF otherwise.
fn effective_sb_dealias(table: Option<&IsaTable>) -> bool {
    if unswitched() {
        return false;
    }
    if crate::sched_config::env_var("CUBIT_SB_DEALIAS").is_some() {
        crate::sb_dealias::request().ok().unwrap_or(false)
    } else {
        sm120_preset_active(table)
    }
}

/// Effective `CUBIT_LOAD_COVER` mode: honours explicit `CUBIT_LOAD_COVER` (`"0"` disables);
/// defaults to `AllSmem` under `CUBIT_SM120_PRESET=1` on `sm_120`.
fn effective_load_cover_mode(table: Option<&IsaTable>) -> Option<LoadCoverMode> {
    if crate::sched_config::env_var("CUBIT_LOAD_COVER").is_some() {
        load_cover_request().ok().flatten()
    } else if sm120_preset_active(table) {
        Some(LoadCoverMode::AllSmem)
    } else {
        None
    }
}

/// Effective `SbKind`: honours explicit `CUBIT_SB_KIND` (including `"0"` -> `None`); defaults to
/// `SbKind::Wide` on `sm_10x` Mode A and under `CUBIT_SM120_PRESET=1` on `sm_120`, `None` otherwise.
fn effective_sb_kind(table: Option<&IsaTable>) -> Option<SbKind> {
    if crate::sched_config::env_var("CUBIT_SB_KIND").is_some() {
        sb_kind_request().ok().flatten()
    } else if sm10x_mode_a_default(table) || sm120_preset_active(table) {
        Some(SbKind::Wide)
    } else {
        None
    }
}

/// Effective `sb_apart`: honours explicit `CUBIT_SB_APART` (`"0"` disables); defaults ON on
/// `sm_10x` Mode A and under `CUBIT_SM120_PRESET=1` on `sm_120`, OFF otherwise.
fn effective_sb_apart(table: Option<&IsaTable>) -> bool {
    if crate::sched_config::env_var("CUBIT_SB_APART").is_some() {
        sb_apart()
    } else {
        sm10x_mode_a_default(table) || sm120_preset_active(table)
    }
}

/// Effective `wait_drained` mode: honours explicit `CUBIT_WAIT_DRAINED` (`"0"` disables); defaults
/// to `Drained::Paths` on `sm_10x` Mode A, `CUBIT_SB_SM120=v5`, and `CUBIT_SM120_PRESET=1` on
/// `sm_120`, `None` otherwise.
fn effective_wait_drained(table: Option<&IsaTable>) -> Option<crate::wait_drained::Drained> {
    if crate::sched_config::env_var("CUBIT_WAIT_DRAINED").is_some() {
        crate::wait_drained::request().ok().flatten()
    } else if sm10x_mode_a_default(table) || effective_sm120_v5() || sm120_preset_active(table) {
        Some(crate::wait_drained::Drained::Paths)
    } else {
        None
    }
}

/// Public query for whether `wait_drained` is active on `table` (used by `cubit asm` to preload
/// `.nv.constant2` jump-table sections for `BRX` verification).
pub fn effective_wait_drained_mode(table: Option<&IsaTable>) -> Option<crate::wait_drained::Drained> {
    effective_wait_drained(table)
}

/// `P0-4e` (`no_early_wait_alias`): default ON on `sm_10x` Mode A (disable with
/// `CUBIT_SB_NO_EARLY_ALIAS=0`), strictly explicit opt-in (`CUBIT_SB_NO_EARLY_ALIAS=1`) on
/// `sm_120` (default OFF under `CUBIT_SM120_PRESET=1` to protect dense GEMM & fused kernels).
/// `CR16-R4`: on `sm_120`, automatically gated OFF when `LDGDEPBAR` (`SB0`-pinned async-copy
/// group barrier) is present unless explicitly overridden with `CUBIT_SB_NO_EARLY_ALIAS=force`.
fn sb_no_early_alias(table: Option<&IsaTable>, has_ldgdepbar: bool) -> bool {
    match crate::sched_config::env_var("CUBIT_SB_NO_EARLY_ALIAS").as_deref() {
        Some("force") => !unswitched(),
        Some("1") => !unswitched() && (sm10x_mode_a_default(table) || !has_ldgdepbar),
        Some("0") => false,
        _ => sm10x_mode_a_default(table),
    }
}

/// Effective `CUBIT_LDG_SAMEBASE_RB` (`CR15-R5`): explicit `1`/`0`, or default ON under
/// `CUBIT_SM120_PRESET=1` on `sm_120` (default OFF on all existing SM120 baselines).
fn effective_ldg_samebase_rb(table: Option<&IsaTable>) -> bool {
    match crate::sb_dealias::ldg_samebase_rb_request().ok().flatten() {
        Some(v) => v,
        None => sm120_preset_active(table),
    }
}

/// Long-latency write-barrier producers eligible for `P0-4e` (`no_early_wait_alias`).
/// Short read-barrier stores (`STS`/`STG`) are intentionally excluded so they never displace
/// long-horizon loads.
fn is_p04e_long_wb(insn: &Instruction) -> bool {
    matches!(insn.opcode.as_str(), "LDTM" | "MUFU" | "LDL" | "LDG" | "FENCE")
        || (insn.opcode == "SYNCS" && insn.opcode_full.contains("PHASECHK"))
}

/// Blackwell tcgen05 async read-barrier producers that share `SB0` under `wide`
/// (`UTCBAR` excluded so short `UTCBAR` UR overwriters de-alias onto free non-`SB0` SBs
/// rather than draining in-flight `UTCCP`/`UTCOMMA` pipelines on `SB0`).
fn is_tcgen05_async_rb(insn: &Instruction) -> bool {
    matches!(
        insn.opcode.as_str(),
        "UTCCP" | "UTCQMMA" | "UTCHMMA" | "UTCIMMA" | "UTCMMA" | "UTCOMMA"
    )
}

/// Strictly opt-in (`CUBIT_ELIDE_MEMBAR_FENCE_RB=1`, default OFF): elides intra-warp
/// `MEMBAR.ALL.CTA :R -> FENCE.VIEW.ASYNC.S` read barriers strictly for single-warp
/// `STS -> MEMBAR.ALL.CTA -> FENCE.VIEW.ASYNC.S -> UTCHMMA`/`UTC*MMA` sequences with
/// zero intervening `BAR.SYNC`/cross-warp syncs.
fn elide_membar_fence_rb_enabled() -> bool {
    crate::sched_config::env_var("CUBIT_ELIDE_MEMBAR_FENCE_RB").as_deref() == Some("1")
}

/// True when `insns[idx]` is `MEMBAR.ALL.CTA` immediately preceding `FENCE.VIEW.ASYNC*`
/// inside a single-predecessor straight-line intra-warp
/// `STS -> MEMBAR.ALL.CTA -> FENCE.VIEW.ASYNC* -> UTCHMMA`/`UTC*MMA` sequence with zero
/// intervening cross-warp/async-proxy/indirect-control-flow blockers.
fn is_intrawarp_sts_membar_fence_utchmma(
    insns: &[Instruction],
    c: &crate::cfg_flow::Cfg,
    idx: usize,
) -> bool {
    if idx + 1 >= insns.len()
        || insns[idx].opcode_full != "MEMBAR.ALL.CTA"
        || !insns[idx + 1].opcode_full.starts_with("FENCE.VIEW.ASYNC")
        || c.pred[idx + 1] != [idx]
    {
        return false;
    }
    let is_blocker = |op: &str| {
        matches!(
            op,
            "BAR"
                | "BARRIER"
                | "WARPSYNC"
                | "SYNCS"
                | "MEMBAR"
                | "ARRIVES"
                | "UTCBAR"
                | "UTCCP"
                | "UTMASTG"
                | "UTMALDG"
                | "CALL"
                | "RET"
                | "EXIT"
                | "JMP"
                | "BRX"
                | "JMX"
                | "BRXU"
                | "JMXU"
        )
    };
    let mut found_sts = false;
    let back_lo = idx.saturating_sub(32);
    for k in (back_lo..idx).rev() {
        if c.pred[k + 1] != [k] {
            return false;
        }
        let op = insns[k].opcode.as_str();
        if matches!(op, "STS" | "STSM") && !crate::sync_class::never_executes(&insns[k]) {
            found_sts = true;
            break;
        }
        if is_blocker(op) {
            return false;
        }
    }
    if !found_sts {
        return false;
    }
    let fwd_hi = (idx + 66).min(insns.len());
    for k in (idx + 2)..fwd_hi {
        let op = insns[k].opcode.as_str();
        if matches!(op, "UTCHMMA" | "UTCQMMA" | "UTCOMMA" | "UTCIMMA" | "UTCMMA") {
            return true;
        }
        if is_blocker(op) || op == "FENCE" {
            return false;
        }
    }
    false
}

/// True when `insn` is a `SYNCS.PHASECHK.*` mbarrier phase check.
fn is_syncs_phasechk(insn: &Instruction) -> bool {
    insn.opcode == "SYNCS" && insn.opcode_full.contains("PHASECHK")
}

/// True when `insns[idx]` is the `NANOSLEEP` inside a 4-instruction
/// `SYNCS.PHASECHK.TRYWAIT ; @!Pp NANOSLEEP ; @!Pp SYNCS.PHASECHK ; @!Pp BRA` spin loop.
fn is_syncs_spin_nanosleep(insns: &[Instruction], idx: usize) -> bool {
    idx >= 1
        && idx + 2 < insns.len()
        && insns[idx].opcode == "NANOSLEEP"
        && is_syncs_phasechk(&insns[idx - 1])
        && is_syncs_phasechk(&insns[idx + 1])
        && insns[idx + 2].opcode == "BRA"
}

/// A load from global memory with a result on a write barrier: `LDG` in every form, an atomic
/// with a result -- the loads the clause (G) of [`SbKind`] speaks of.
fn is_global_load(insn: &Instruction) -> bool {
    insn.opcode == "LDG" || (is_atom_with_return(insn.opcode.as_str()) && !dest_regs(insn).is_empty())
}

/// The form of a write-barrier use for [`KindOcc`]: 0 when one of its setters is no global load,
/// else 1 + the place of the first setter's full opcode in `forms`.
fn global_form(insns: &[Instruction], setters: &[usize], forms: &mut Vec<String>) -> u16 {
    if setters.is_empty() || !setters.iter().all(|&s| is_global_load(&insns[s])) {
        return 0;
    }
    let f = &insns[setters[0]].opcode_full;
    match forms.iter().position(|x| x == f) {
        Some(p) => p as u16 + 1,
        None => {
            forms.push(f.clone());
            forms.len() as u16
        }
    }
}

/// What the trial of `CUBIT_SB_KIND` found on one kernel.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KindReport {
    /// read-barrier uses | uses of global loads that took their scoreboard by the clause
    pub read: usize,
    pub global: usize,
    /// of both, the uses on another scoreboard than without the switch
    pub moved: usize,
    /// uses of the two kinds that went back to the colouring without the switch
    pub back: usize,
    /// the uses of another kind that had lost a scoreboard to them: (a read barrier?, the first
    /// setter)
    pub lost: Vec<(bool, usize)>,
    /// of those, the uses that are still without a scoreboard of their own when the trial ends:
    /// no use of the two kinds that the clause moved stands on their scoreboard across their flight:
    /// a use that finds none free without the switch holds it now, or a use that went back
    pub still: Vec<(bool, usize)>,
}

thread_local! {
    static KIND_REPORT: std::cell::RefCell<Option<(SbKind, KindReport)>> = const { std::cell::RefCell::new(None) };
}

/// The report of the last kernel the allocator coloured under `CUBIT_SB_KIND` (once).
pub fn take_kind_report() -> Option<(SbKind, KindReport)> {
    KIND_REPORT.with(|r| r.borrow_mut().take())
}

/// The occupancy of the scoreboards by kind, word by word, for the clause of [`SbKind`]: where a
/// read barrier is pending, where a write barrier, where the result of a global load and where
/// any other use; and the form of the global loads on a scoreboard (0 = none, `MIXED` = more
/// than one).
struct KindOcc {
    rb: Vec<u8>,
    wb: Vec<u8>,
    global: Vec<u8>,
    other: Vec<u8>,
    form: Vec<[u16; NUM_BARRIERS]>,
}

impl KindOcc {
    const MIXED: u16 = u16::MAX;

    fn new(n: usize) -> KindOcc {
        KindOcc { rb: vec![0; n], wb: vec![0; n], global: vec![0; n], other: vec![0; n], form: vec![[0; NUM_BARRIERS]; n] }
    }

    /// A use on scoreboard `b` over the words `idx`: a read barrier, or a write barrier whose
    /// setters are global loads of the form `form` (0 = it is no use of global loads).
    fn mark(&mut self, idx: &[usize], b: u8, is_rb: bool, form: u16) {
        let bit = 1u8 << b;
        for &i in idx {
            if is_rb {
                self.rb[i] |= bit;
            } else {
                self.wb[i] |= bit;
            }
            if !is_rb && form != 0 {
                self.global[i] |= bit;
                let f = &mut self.form[i][b as usize];
                *f = if *f == 0 || *f == form { form } else { Self::MIXED };
            } else {
                self.other[i] |= bit;
            }
        }
    }
}

/// NEEDS 37 switch (T-11, 2026-11-06): with `CUBIT_GUARDED_READER_SETTLES=1` the FIRST reader of a
/// load on an execution path settles its write barrier whether or not that reader is guarded --
/// the readers behind it carry no wait of their own. The ptxas evidence (50 / 50 census sites,
/// NEEDS_OWNER 37): a wait carried by a predicated instruction is honoured whether or not the guard
/// is true, so the barrier is released at the first reader either way. Today's rule (the default)
/// collects consumers up to and including the first UNGUARDED one per path, so a guarded first
/// reader makes the next reader wait too (V's `sparse_mla_prefill_v41`: 2 extra waits since BUG-485;
/// the production MoE set: see `T/REPORT.md` part 11). An A/B switch for the owner's decision.
pub fn guarded_reader_settles() -> bool {
    crate::sched_config::env_var("CUBIT_GUARDED_READER_SETTLES").as_deref() == Some("1") || wait_policy()
}

/// The GPR(s) holding a store's ADDRESS (a store latches its address late, exactly like
/// its data). If that pointer is overwritten before the store retires its address read
/// (e.g. a loop-carried `IADD.64 Rptr, Rptr, stride` bumping the output pointer), the
/// store lands at the wrong location — a real WAR that ptxas protects with a read-barrier
/// and that races only at high occupancy (>1 CTA/SM). Global stores use a 64-bit address
/// pair (base, base+1); shared/local use a single register.
pub(crate) fn store_addr_gprs(insn: &Instruction) -> Vec<u8> {
    let op = insn.opcode.as_str();
    if !is_store(op) { return Vec::new(); }
    let wide = matches!(op, "STG" | "STGX" | "ST" | "ATOMG" | "RED" | "REDG" | "ATOM");
    let mut out = Vec::new();
    for (u, r) in mem_addr_base_regs(insn) {
        if u { continue; }
        out.push(r);
        if wide && r < 255 { out.push(r + 1); }
    }
    out
}

/// BUG-489: does the barrier allocator close its schedule under `store_paths::unwaited_rewrites`
/// -- a second writer of a pending result that its scans do not see (two loads of one batch
/// into one register, a fixed-latency overwriter between two batch-mates, a producer issued
/// again by its own loop) waits the producer's write barrier? Under `CUBIT_SYNC_CLASSES` yes;
/// on the default path no: it stays byte for byte what it was, and the verifier names such a
/// pair. `CUBIT_WAW_WAIT=1` turns the pass on there too, `CUBIT_WAW_WAIT=0` off under the
/// switch (the allocator as it was until 2026-11-11, for an A/B measurement).
pub fn waw_wait_enabled() -> bool {
    match crate::sched_config::env_var("CUBIT_WAW_WAIT").as_deref() {
        Some("0") => false,
        Some("1") => true,
        _ => crate::sync_class::enabled(),
    }
}

/// CUBIT_SCHED2 load memory-class, used to batch consecutive same-class loads onto
/// one (counting) write barrier. 2 = shared/predictable (LDS/LDSM/LDL — fixed,
/// in-order latency); 1 = global/variable (LDG/LDC/LD/… — variable latency).
/// Loads of the *same* class issued back-to-back share a barrier; a class change
/// (or a consumer waiting the open batch) starts a fresh barrier. This mirrors
/// ptxas's PV discipline (e.g. 6 consecutive `LDG` all set `W5`, the consumer waits
/// `B5` once) instead of cubit's default one-barrier-per-load over-allocation.
fn load_kind_sched2(op: &str) -> u8 {
    match op {
        "LDS" | "LDSM" | "LDL" => 2,
        _ => 1,
    }
}

/// Address key of a load's memory operand: (stream key, immediate offset). Two loads
/// belong to the same *stream* only when they use the same base register (or same
/// UR/const base). Used to restrict write-barrier batching of GLOBAL loads to
/// provably same-line accesses — see the batching rule in `reallocate_barriers`.
fn load_addr_key(insn: &Instruction) -> Option<(u16, i64)> {
    for o in &insn.operands {
        match o {
            Operand::Addr { base_reg, ur_reg, offset, .. } => {
                let k = match (base_reg, ur_reg) {
                    (Some(r), _) => *r as u16,
                    (None, Some(u)) => 0x100 | (*u as u16),
                    _ => 0x3FF,
                };
                return Some((k, *offset));
            }
            Operand::Desc { base_reg, ur_idx, offset, .. } => {
                let k = match base_reg { Some(r) => *r as u16, None => 0x200 | (*ur_idx as u16) };
                return Some((k, *offset));
            }
            Operand::ConstMem { base_reg, offset, .. } => {
                let k = 0x300 | base_reg.unwrap_or(0xFF) as u16;
                return Some((k, *offset));
            }
            _ => {}
        }
    }
    None
}

pub(crate) fn is_control_flow(op: &str) -> bool {
    matches!(op, "EXIT" | "BRA" | "RET" | "BREAK" | "CONT" | "KILL" | "JMP" | "CALL" |
                 "BSSY" | "BSYNC" | "BBREAK" | "BMOV")
}

/// Control-flow / indirect-transfer opcodes that break straight-line CFG assumptions even when
/// `Cfg::build` emits a fall-through edge `succ[k] == [k + 1]` (e.g. unresolved `CALL`/`BRX`/`JMP`).
fn is_cfg_break_op(op: &str) -> bool {
    matches!(
        op,
        "CALL" | "JCAL" | "JMP" | "BRX" | "JMX" | "BRXU" | "JMXU" | "RET" | "EXIT" | "BRA"
    )
}

/// CUBIT_SCHED2 (RULE 3): opcodes whose scheduling the encoder treats as "fully
/// static" (it keeps the ISA-table default and drops the scheduler's stall/yield).
/// main.rs re-injects the scheduler's `[stall|yield]` for these under sched2 so the
/// learned branch / back-edge settle stalls reach the encoded bytes. NOP is excluded
/// (the encoder already honours NOP's scheduling override).
pub fn is_static_sched_reinject(op: &str) -> bool {
    // Control-flow AND barrier-sync are "static-ctrl": the encoder leaves their schedule at
    // the ISA default, so a real (frozen or learned) stall/yield must be re-injected or it
    // silently becomes S01 (e.g. ptxas's `BAR.SYNC ... S06` -> cubit S01).
    is_control_flow(op) || op == "BAR" || op == "BARRIER"
}

fn is_barrier_insn(op: &str) -> bool {
    matches!(op, "BAR" | "BARRIER" | "FENCE" | "MEMBAR" | "NOP" | "DEPBAR")
}

// ── ctrl_class-aware wrappers ─────────────────────────────────────────────────

/// Returns true when the instruction is long-latency and needs a write_bar.
/// Uses ctrl_class when available (preferred); falls back to opcode string.
///
/// Only memory loads and special-register reads use write barriers.
/// ALU instructions (including IMAD.WIDE) use stall-based synchronization
/// instead — matching nvcc behavior where IMAD.WIDE gets stall=6, wbar=7.
pub(crate) fn insn_needs_write_bar(insn: &Instruction, table: Option<&IsaTable>, sched2: bool) -> bool {
    let op = insn.opcode.as_str();
    // `CS2UR` is `CS2R` into the uniform register file: a fixed-latency read of a special register. It has
    // no scoreboard result -- a wait on a barrier it "sets" releases at once and the reader takes the old
    // register (KNOWN_ISSUES A48; see `CS2UR_RESULT_LATENCY`). Before anything else: the class tables call it
    // a special-register load.
    if op == "CS2UR" {
        return false;
    }
    // CUBIT_SYNC_CLASSES: a synchronisation word's class decides. The predicate of a phase check
    // (`SYNCS.PHASECHK.TRANS64[.TRYWAIT]`) and of `USETMAXREG.TRY_ALLOC` is a scoreboard result;
    // the fence, the mbarrier init and `SYNCS.CCTL.IVALL` set a barrier the next word of their
    // family waits (an ordering token). The copy group's scoreboard 0 is pinned by the allocator.
    if crate::sync_class::enabled() {
        if let Some(c) = crate::sync_class::classify(insn) {
            return matches!(c.write_bar, crate::sync_class::WriteBar::Result | crate::sync_class::WriteBar::Token(_));
        }
        // ... and `F2F` / `BREV` are scoreboard results (ptxas: every reader of one waits)
        if crate::sync_class::unlisted_scoreboard_result(op) {
            return true;
        }
    }
    // Cooperative MMA writeback is NOT scoreboardable on SM120 (write_bar ignored by HW;
    // empirically re-confirmed). It is synced by a timing drain in the main.rs post-pass.
    if is_warp_mma(op) {
        return false;
    }
    // CS2R (copy special-register, e.g. accumulator zero-init from SR) is FAST on SM120 —
    // ptxas synchronises it with a stall, NOT a write barrier (unlike S2R which it does
    // barrier). Giving CS2R a write barrier consumes a scoreboard slot that then gets
    // recycled in the tight slice-setup/inner-loop region, corrupting the schedule
    // (pinpointed: cubit's CS2R barriers break the pipelined PV at 1 CTA/SM). The corpus
    // confirms this: CS2R sets a write barrier 0% of the time.
    if op == "CS2R" {
        return false;
    }
    // sm_10x P0-4b: LEPC is a fixed-latency PC read (ptxas schedules S07:- with 0 write barriers)
    // when the sm_10x dependency-latency legaliser (`CUBIT_SCHED2=1` + `CUBIT_SCHED2_LAT`, where
    // `producer_forms[LEPC] = 7` raises S07) is active. Without the dep-latency legaliser (default
    // `cubit asm` or plain `CUBIT_SCHED2=1`), keep LEPC's scoreboard write barrier so Phase 1 never
    // leaves `LEPC -> consumer` under-stalled at S04:Y with no `:W`.
    if op == "LEPC"
        && sched2
        && table.is_some_and(|t| matches!(t.target_sm(), 100 | 103))
        && dep_lat_active()
    {
        return false;
    }
    // sm_10x: FCHK writes its predicate result asynchronously via a scoreboard write barrier.
    if op == "FCHK" && table.is_some_and(|t| matches!(t.target_sm(), 100 | 103)) {
        return true;
    }
    // BUG-108 (TS2-WIDEX i235): IMAD/UIMAD (all forms, INCLUDING the .WIDE
    // pair-writers) are fixed-latency ALU — hardware does NOT scoreboard
    // them, consumers are synchronised by the producer stall only
    // (nvcc: stall=6, wbar=7). The sm120 table tags the imm-src2 carry
    // forms (IMAD_R_P_R_II_R[_P], UIMAD.WIDE.U32_UR_UR_*_UR) ctrl_class
    // "imad_wide" with needs_write_bar=true, which let the scheduler
    // substitute a write barrier for the stall: Q got S01+wb, the consumer
    // read the WIDE result pair +2 slots in (< S0c floor lo=3 / hi=5) and
    // silicon deterministically returned torn/stale values. An ALU barrier
    // is also batchable garbage for the load-batching pass (last-only
    // semantics). Force the stall path here, table-side tag or not.
    if matches!(op, "IMAD" | "UIMAD") {
        return false;
    }
    // Opcode-level long-latency producers (loads, S2R, ATOM, REDUX, SHFL, …) ALWAYS
    // need a write barrier. This takes precedence over a mis-assigned ctrl_class —
    // e.g. SHFL is tagged 'alu_simple' in the table, which would otherwise drop the
    // barrier and let a consumer read a stale cross-lane result.
    if is_long_latency(op) && !is_store(op) { return true; }
    // tcgen05 UDP-result producers (UTCATOMSWS, LDTM): asynchronous UR/UP/GPR result
    // — unconditionally need a scoreboard write barrier (takes precedence like the
    // long-latency class above; ctrl_class has no opinion for these keys).
    // Note: `UTCATOMSWS.AND URZ, URn` (dealloc) writes nothing and uses a read barrier instead.
    if is_udp_async_result(op) {
        if op == "UTCATOMSWS" && dest_regs_plain(insn).is_empty() {
            return false;
        }
        return true;
    }
    // CUBIT_SCHED2: enforce the learned variable-latency set so the consumer WAITS the
    // write barrier (occupancy-robust) rather than using a fixed stall. Covers the
    // special-register / conversion / bit-count producers (S2UR/B2R/MUFU/F2I/I2F/FLO/POPC)
    // that the opcode path misses and ctrl_class may not tag. Gated → default unchanged.
    if sched2 && is_variable_latency_sched2(op) && !is_store(op) { return true; }
    if let Some(cc) = table.and_then(|t| t.ctrl_class(&insn.key)) {
        return cc.needs_write_bar();
    }
    matches!(op, "MUFU")
}

/// Warp-cooperative tensor-core MMA ops. On SM120 these all use the same
/// writeback-sync path (no usable write_bar; stall + @!UPT drains).
pub(crate) fn is_warp_mma(op: &str) -> bool {
    matches!(op, "QMMA" | "HMMA" | "IMMA" | "DMMA")
}

/// Exact per-thread GPR span for all `LDSM` / `STSM` matrix shapes, element sizes, and matrix
/// counts: `((elems * bits) / 1024).max(1) * count`.
/// Examples: `LDSM.16.M88` = 1, `LDSM.16.M88.2` = 2, `LDSM.16.M88.4` = 4,
/// `LDSM.8.MT1616.2` = 4 (`R64..R67`), `STSM.16.MT168` = 2.
pub(crate) fn ldsm_stsm_width(insn: &Instruction) -> u16 {
    let mods: Vec<&str> = insn.opcode_full.split('.').skip(1).collect();
    let count: usize = if mods.contains(&"4") {
        4
    } else if mods.contains(&"2") {
        2
    } else {
        1
    };
    let elems: usize = if mods.iter().any(|m| matches!(*m, "M88" | "MT88")) {
        64
    } else if mods.iter().any(|m| matches!(*m, "M816" | "MT168")) {
        128
    } else {
        256
    };
    let bits: usize = if mods.iter().any(|m| matches!(*m, "8" | "U4x16P64TO8" | "U6x16P32TO8")) {
        8
    } else {
        16
    };
    (((elems * bits) / 1024).max(1) * count).min(16) as u16
}

/// Returns true when the instruction is a store (no result, fire-and-forget).
#[allow(dead_code)]
pub(crate) fn insn_is_store(insn: &Instruction, table: Option<&IsaTable>) -> bool {
    if let Some(cc) = table.and_then(|t| t.ctrl_class(&insn.key)) {
        return cc.is_store();
    }
    is_store(insn.opcode.as_str())
}

/// Returns true when the instruction is control flow or a barrier.
#[allow(dead_code)]
fn insn_is_ctrl(insn: &Instruction, table: Option<&IsaTable>) -> bool {
    if let Some(cc) = table.and_then(|t| t.ctrl_class(&insn.key)) {
        return cc.is_static_ctrl();
    }
    is_control_flow(insn.opcode.as_str()) || is_barrier_insn(insn.opcode.as_str())
}

/// Returns true when the scheduler may set wait_mask for this instruction.
///
/// Hardware-verified restrictions:
/// - MUFU: wait_mask corrupts opex_0 table decode → FORBIDDEN
/// - IADD3+RZ: hi[7:0]=0xFF forced; wait_mask causes ILLEGAL_INSTRUCTION
fn insn_can_set_wait_mask(insn: &Instruction, table: Option<&IsaTable>) -> bool {
    // CUBIT_SYNC_CLASSES: the synchronisation words, control flow and `BAR` carry their wait
    // themselves, as ptxas schedules them (`[B-1----] @!P0 BRA` behind a phase check,
    // `[B--2---] @!P0 NANOSLEEP.SYNCS`, `[B---3--] CCTL.IVALL` behind an acquire load). Their
    // static table classes are honoured by the assembler's control-code injection.
    // The two "cannot wait" laws of the default path are not ptxas's on sm_120 either: 131 `MUFU`
    // words and 689 `IADD3 ..., RZ` words of the served MoE cubin carry a wait mask
    // (`[B0-----] MUFU.RCP R8, R8` behind `I2F.RP R8 [W0]`). Under the switch every instruction
    // waits itself -- no operand swap, no producer-side latch stall, no wait parked on the
    // instruction that happens to stand in front in the text.
    if crate::sync_class::enabled() {
        // ... except the words ptxas never lets wait (`LDGSTS`, `SYNCS.ARRIVE`, the re-check
        // `SYNCS.PHASECHK`, `FENCE`): their wait goes on the instruction in front.
        return !crate::sync_class::never_waits(insn);
    }
    if let Some(cc) = table.and_then(|t| t.ctrl_class(&insn.key)) {
        if !cc.can_set_wait_mask() {
            return false;
        }
        // IADD3+RZ special case: Rc2=RZ forces hi[7:0]=0xFF, no wait_mask allowed
        if *cc == CtrlClass::AluIadd3 && iadd3_rc2_is_rz(insn) {
            return false;
        }
        return true;
    }
    // Fallback (no ctrl_class): apply conservative restrictions
    let op = insn.opcode.as_str();
    if matches!(op, "MUFU") { return false; }
    !(matches!(op, "IADD3" | "UIADD3") && iadd3_rc2_is_rz(insn))
}

/// GPR operand numbers (`< 255`, excluding `RZ`) of `BAR.SYNC*` instructions
/// (e.g., `BAR.SYNC.DEFER_BLOCKING R32, 0x80`, `BAR.SYNC.DEFER_BLOCKING R4`,
/// `BAR.SYNC.DEFER_BLOCKING 0x1, R5`, `BAR.SYNC.DEFER_BLOCKING R32, R32`).
/// Returns empty for immediate-only forms (`BAR.SYNC.DEFER_BLOCKING 0x0`).
pub(crate) fn bar_sync_gpr_operands(insn: &Instruction) -> Vec<u8> {
    if insn.opcode != "BAR" || !insn.opcode_full.starts_with("BAR.SYNC") {
        return Vec::new();
    }
    let mut out = Vec::new();
    for o in &insn.operands {
        if let Operand::Reg { num, .. } = o {
            if *num < 255 && !out.contains(num) {
                out.push(*num);
            }
        }
    }
    out
}

/// Returns true when the scheduler may assign write_bar for this instruction.
///
/// Hardware-verified: IADD3+RZ cannot set write_bar (hi[7:0]=0xFF forced).
fn insn_can_set_write_bar(insn: &Instruction, table: Option<&IsaTable>) -> bool {
    // CUBIT_SYNC_CLASSES: a synchronisation word carries its write / read barrier whatever
    // its table class says (`SYNCS.*` rows are `none`, `FENCE` has no class).
    if crate::sync_class::enabled() && crate::sync_class::classify(insn).is_some() {
        return true;
    }
    // `BAR.SYNC*` with GPR barrier-ID / thread-count operands (`0x51d`/`0x91d`/`0x31d`)
    // carries a `:R` read barrier protecting its late GPR read (matching vendor `12/12`);
    // `insn_needs_write_bar` stays false so it never gets a `:W` write barrier.
    if !bar_sync_gpr_operands(insn).is_empty() {
        return true;
    }
    if let Some(cc) = table.and_then(|t| t.ctrl_class(&insn.key)) {
        if !cc.can_set_write_bar() {
            return false;
        }
        if *cc == CtrlClass::AluIadd3 && iadd3_rc2_is_rz(insn) {
            return false;
        }
        return true;
    }
    // Fallback
    let op = insn.opcode.as_str();
    !(matches!(op, "IADD3" | "UIADD3") && iadd3_rc2_is_rz(insn))
}

fn is_pred_writer(op: &str) -> bool {
    matches!(op,
        "ISETP" | "ISETP3" | "FSETP" | "DSETP" | "HSETP2" | "FCHK" |
        "PSETP" | "PLOP3" | "UPLOP3" | "UISETP" | "UFSETP" |
        "IMNMX" | "UIMNMX" | "VIMNMX" | "UVIMNMX"
    )
}

/// Instructions that write carry predicates (IADD3, HADD2 — NOT IADD3.X).
/// Carry predicates have ALU latency (4 cycles), not full LATENCY_PRED (13).
/// Uses opcode_full to distinguish IADD3 (no .X) from IADD3.X.
fn is_carry_pred_writer(op_full: &str) -> bool {
    matches!(op_full, "IADD3" | "HADD2" | "UIADD3")
}

/// All carry-predicate writers including .X variants (IADD3 and IADD3.X).
/// Used when tracking whether a predicate def is a carry pred for latency.
fn is_any_carry_pred_writer(op_full: &str) -> bool {
    op_full == "IADD3" || op_full == "IADD3.X"
        || op_full == "HADD2" || op_full.starts_with("HADD2.")
        || op_full == "UIADD3" || op_full == "UIADD3.64"
}

/// True when the predicate(s) written by `insns[i]` (a SETP-like compare) are
/// consumed FIRST by a control-flow (branch) instruction — the loop-guard pattern.
/// Such a predicate only needs the branch-resolve latency (~9), not the full
/// register-predicate forwarding latency (13). If an ALU instruction reads the
/// predicate first, returns false (that path needs the full latency).
fn pred_feeds_branch(insns: &[Instruction], i: usize) -> bool {
    // Only the UNIFORM datapath compare (UISETP → BRA.U) qualifies: the uniform
    // predicate→branch resolve latency (~9) is shorter than the vector
    // predicate→branch latency (~13), and over-stalling a uniform loop-guard compare
    // desynchronises cooperative-MMA loop timing. Vector ISETP→@P BRA is left at the
    // full latency (lowering it caused OOB regressions on other kernels).
    let mut written: Vec<(bool, u8)> = Vec::new();
    for o in insns[i].operands.iter().take(2) {
        if let Operand::UPred { num, .. } = o {
            if *num < 7 { written.push((true, *num)); }
        }
    }
    if written.is_empty() { return false; }
    for j in (i + 1)..insns.len() {
        let cons_writes_pred = is_pred_writer(insns[j].opcode.as_str())
            || is_carry_pred_writer(insns[j].opcode_full.as_str());
        // Does j READ the predicate — as a guard (`@P0 BRA`) or an operand
        // (`BRA.U !UP0`, `SEL`, …)? Skip the destination predicate slots of a
        // SETP-like consumer (those are writes, not reads).
        let mut reads = false;
        if let Some(g) = &insns[j].guard {
            if g.pred < 7 && written.contains(&(g.uniform, g.pred)) { reads = true; }
        }
        for (oi, o) in insns[j].operands.iter().enumerate() {
            if cons_writes_pred && oi < 2 { continue; }
            match o {
                Operand::Pred { num, .. } if written.contains(&(false, *num)) => reads = true,
                Operand::UPred { num, .. } if written.contains(&(true, *num)) => reads = true,
                _ => {}
            }
        }
        if reads {
            // First consumer wins: a branch needs only branch-resolve latency; an ALU
            // consumer needs the full predicate-forward latency.
            return is_control_flow(insns[j].opcode.as_str());
        }
        // Redefinition of the predicate ends the search (a later writer owns it).
        let redefined = insns[j].operands.iter().take(2).any(|o| match o {
            Operand::Pred { num, .. } => written.contains(&(false, *num)),
            Operand::UPred { num, .. } => written.contains(&(true, *num)),
            _ => false,
        });
        if redefined { return false; }
    }
    false
}

/// True when a store at index `i` is followed (within a few instructions) by a
/// backward branch — its asynchronous operand latch then races the NEXT loop
/// iteration's overwrite of the same registers (accumulator re-init / MMA), a WAR
/// across the back-edge that the default few-cycle store stall does not cover.
fn store_precedes_backedge(insns: &[Instruction], i: usize) -> bool {
    const WINDOW: usize = 4;
    let end = (i + 1 + WINDOW).min(insns.len());
    for j in (i + 1)..end {
        if !is_control_flow(insns[j].opcode.as_str()) { continue; }
        let ja = if insns[j].addr > 0 { insns[j].addr } else { (j * 16) as u32 };
        if let Some(target) = insns[j].operands.iter().find_map(|o| match o {
            Operand::Imm32(v) => Some(*v as u32),
            Operand::BranchTarget(a) => Some(*a),
            _ => None,
        }) {
            if target < ja { return true; }
        }
    }
    false
}

pub(crate) fn branch_target(insn: &Instruction) -> Option<u32> {
    // BUG-486: register-indirect control flow has no static target. `RET.REL.NODEC R2, 0x0`
    // returns to R2 + imm, `BRX R4, 0x10` / `JMX` dispatch through the register and
    // `CALL.ABS.NOINC 0x0` carries a relocation; their immediate must not resolve to an
    // in-kernel address (0x0 is instruction 0 — every subroutine return used to become a
    // back-edge over the whole kernel, and the loop-aware verifier / allocator walked it).
    // Mirrors `unresolved_edge_class`: a non-RZ GPR on a control-flow op = register-indirect.
    let op = insn.opcode.as_str();
    if matches!(op, "RET" | "PRET" | "BRX" | "BRXU" | "JMX" | "JMXU") {
        return None;
    }
    if op == "CALL" && insn.opcode_full.contains(".ABS") {
        return None;
    }
    if insn.operands.iter().any(|o| matches!(o, Operand::Reg { num, .. } if *num != 255)) {
        return None;
    }
    insn.operands.iter().find_map(|o| match o {
        Operand::Imm32(v) => Some(*v as u32),
        Operand::BranchTarget(a) => Some(*a),
        _ => None,
    })
}

/// True when the long-latency load at index `i` produces a LOOP-CARRIED result: one
/// of its destination registers is read by an instruction earlier in program order
/// but within the enclosing loop body (i.e. the value is consumed by a later
/// iteration across the back-edge — e.g. a gather load feeding the next iteration's
/// loop-guard compare). Such a load must be sufficiently retired before the back-edge;
/// the default load stall is too short at high occupancy (>1 CTA/SM).
fn load_result_loop_carried(insns: &[Instruction], i: usize) -> bool {
    let dsts = dest_regs(&insns[i]);
    if dsts.is_empty() { return false; }
    let my_addr = if insns[i].addr > 0 { insns[i].addr } else { (i * 16) as u32 };
    // Outermost enclosing loop top = smallest backward-branch target after i.
    let mut top: Option<u32> = None;
    for k in (i + 1)..insns.len() {
        if is_control_flow(insns[k].opcode.as_str()) {
            if let Some(t) = branch_target(&insns[k]) {
                if t < my_addr { top = Some(top.map_or(t, |x: u32| x.min(t))); }
            }
        }
    }
    let top = match top { Some(t) => t, None => return false };
    for j in 0..i {
        let ja = if insns[j].addr > 0 { insns[j].addr } else { (j * 16) as u32 };
        if ja < top { continue; }
        // Only the loop-GUARD path qualifies: the loop-carried result is consumed by a
        // compare (predicate writer) that drives the back-edge — that load must retire
        // before the next iteration's guard at high occupancy. A loop-carried result
        // feeding the MMA/ALU datapath is barrier-synced by its consumer and must NOT be
        // extra-stalled (over-stalling pre-MMA loads desyncs cooperative-MMA timing —
        // breaks pv_cache and similar single-warp cooperative kernels).
        if is_pred_writer(insns[j].opcode.as_str())
            && src_regs(&insns[j]).iter().any(|s| dsts.contains(s)) {
            return true;
        }
    }
    false
}

// Constant-bank load (LDC/LDCU) pipeline latency, MEASURED on RTX 5090 silicon
// (tools/ldc_latency_test.sass + tools/ldc_latency_validate.py): a barrier-less
// LDC -> consumer distance of 15 cycles is stale 100% of the time, 30 cycles is
// always fresh on an idle GPU (constant-cache hit path). Under load (4096 CTAs,
// first-touch constants) even 60 cycles still missed 1.3% of samples — a
// constant-cache MISS cannot be bounded by any stall, so the ONLY occupancy-
// robust sync for LDC is its write barrier (which the normal scheduling path
// always assigns; hand-scheduled producers get theirs tracked via record_defs).
// This fixed latency is the fallback used when an LDC def carries no barrier;
// it was previously 1 (the generic long-latency arm), which let a consumer sit
// 1-2 instructions after a hand-prologue LDC and read garbage CTA-dependently.
const LATENCY_LDC: u8 = 30;

/// BUG-170 (2026-08-26, front-M iter88): the opclasses `uplop3_lut_2out_` /
/// `plop3_lut_2out_` (every PLOP3.LUT / UPLOP3.LUT form) reinterpret ctrl word
/// bits [105:110) = stall[0:4) | yield<<4 as an index into TABLES_opex_1
/// (nvdisasm 13.3.73, "Opclass '`<u>`plop3_lut_2out_', undefined value 0x1e for
/// table 'TABLES_opex_1'" + dataflow abort). Empirical law, 32-value bit-scan
/// on corpus payloads + vendor census (hexdb 32.2M: 5,970 UPLOP3 + 144,796
/// PLOP3 rows, zero outliers): DEFINED = 0x00..=0x0F and 0x11..=0x1B;
/// undefined = 0x10 (yield with stall 0) and 0x1C..=0x1F (yield with stall
/// 12..=15). The stage-3 RULE-2 shaping already clears yield at stall==0 /
/// stall>=12 for every op, i.e. its ptxas-derived shape IS this law on the
/// LOP3 class; the legacy path set yield on UPLOP3 unconditionally and stacked
/// the predicate-latency stall (13+1=14) on top => 0x1e on every standalone
/// text-assembled UPLOP3 (170 repro).
/// Repair maps to the NEAREST vendor-observed legal shape and preserves the
/// wanted delay: stall 0 -> 1 next to yield (0x11, the dominant vendor yield
/// form); stall >= 12 keeps its stall and drops the yield bit (yield-free
/// S12..S15 forms exist in the corpus: 0x0C/0x0F). R/W/wait bits are never
/// touched. Legal-set boundary (0x0F / 0x10 hole / 0x1B / 0x1C) is the load-
/// bearing detail; do not "tidy" it into a plain 5-bit cap.
pub fn opex1_lop3_legalize(op: &str, ctrl: &mut crate::ir::ControlCode) -> bool {
    if !matches!(op, "UPLOP3" | "PLOP3") || !ctrl.yield_flag {
        return false;
    }
    if ctrl.stall == 0 {
        ctrl.stall = 1;
    } else if ctrl.stall >= 12 {
        ctrl.yield_flag = false;
    } else {
        return false;
    }
    true
}

fn base_latency(op: &str) -> u8 {
    if is_pred_writer(op) { return LATENCY_PRED; }
    if is_control_flow(op) { return LATENCY_CTRL; }
    match op {
        "S2R" | "CS2R" => LATENCY_S2R,
        "CS2UR" => CS2UR_RESULT_LATENCY,
        // Cross-datapath transfers (vector<->uniform). The result lands in the uniform
        // register file several cycles after issue; a consumer (e.g. UIADD3 UR reading
        // an R2UR'd counter at a loop top) must wait or it reads a stale uniform value.
        // Modeled higher than vector ALU (4) — verified: R2UR'd loop counters mis-iterate
        // at <8 cycles when the consumer is the immediate next instruction.
        "R2UR" | "S2UR" | "R2P" | "P2R" | "R2B" => 8,
        "DFMA" | "DMUL" | "DADD" | "DSETP" => LATENCY_FP64,
        "IMAD" | "LEA" | "FFMA" | "FMUL" | "FADD" | "FHADD" | "HFMA2" | "HMMA" |
        "QMMA" | "IMMA" | "DMMA" => LATENCY_FMA,
        "FHFMA" => 6,
        // Constant loads: real hit latency (hardware-measured, see LATENCY_LDC).
        // Only consulted for barrier-less defs — stall arithmetic clamps at 15,
        // so consumers also pick up the deficit across intervening issue slots.
        "LDC" | "LDCU" => LATENCY_LDC,
        _ if is_long_latency(op) => 1,
        _ if is_store(op) => 1,
        _ if is_barrier_insn(op) => 1,
        _ => LATENCY_ALU,
    }
}

/// CUBIT_SCHED2 — learned variable-latency producer set (model.json `variable`: these
/// set a write barrier in ≈90-100% of the corpus). The consumer must WAIT the barrier
/// — the scoreboard enforces the true, occupancy-robust memory/pipe latency — instead
/// of substituting a fixed stall. Loads / S2R / ATOMG / REDUX / SHFL are already
/// covered by `is_long_latency`; this adds the special-register, conversion and
/// bit-count producers that the opcode path would otherwise miss.
///
/// Deliberately EXCLUDED: CS2R (corpus: 0% wbar — ptxas syncs it with a stall; a write
/// barrier here breaks the pipelined PV at 1 CTA/SM) and FP64 (DADD/DMUL/DFMA, "mixed":
/// kept on their existing ctrl_class-driven handling). LDS is also "mixed" and stays on
/// its existing handling (it is already a load, barriered when ctrl_class says so).
fn is_variable_latency_sched2_base(op: &str) -> bool {
    matches!(op,
        "S2UR" | "B2R" |
        "MUFU" |
        "F2I" | "I2F" |
        "FLO" | "POPC"
    )
}

fn is_variable_latency_sched2(op: &str) -> bool {
    is_variable_latency_sched2_base(op)
    // CUBIT_SYNC_CLASSES: `F2F` and `BREV` belong to the set (their own barrier, never in a load batch)
    || (crate::sync_class::enabled() && crate::sync_class::unlisted_scoreboard_result(op))
}

/// Structural soundness predicate for dependency-latency tables: returns `true` iff
/// `scheduling_pass` (`CUBIT_SCHED2=1`) assigns a scoreboard write barrier to base
/// opcode `op` (when `sync_classes` is `true`, also includes `CUBIT_SYNC_CLASSES=1`
/// scoreboard producers such as `F2F`, `BREV`, `SYNCS`, and `USETMAXREG`).
///
/// Every opcode listed in `tables/dep_latency_*.json["variable_latency"]` must satisfy
/// this predicate; otherwise `dep_stall` silently skips fixed-latency producers that
/// `scheduling_pass` emits with `W-`.
pub fn is_scoreboarded_producer_sched2(op: &str, sync_classes: bool) -> bool {
    if matches!(op, "CS2R" | "CS2UR" | "IMAD" | "UIMAD") || is_warp_mma(op) || is_store(op) {
        return false;
    }
    if is_long_latency(op) || is_udp_async_result(op) || is_variable_latency_sched2_base(op) {
        return true;
    }
    sync_classes
        && (crate::sync_class::unlisted_scoreboard_result(op)
            || matches!(op, "SYNCS" | "USETMAXREG"))
}

// ── CUBIT_SCHED2 stage-3 learned rules ────────────────────────────────────────

/// CUBIT_SCHED2 RULE 1 — per-opcode RAW latency used for the deficit (the `mode`
/// from stage3 model.json / report 1c: the d=1 stall mode, held-out-confirmed). This
/// is the value that lands as the producer's own stall when its consumer is the very
/// next instruction. Distinct from `sched2_latency` (the p1 write-barrier floor):
/// e.g. IMAD/IADD3/LEA mode=5 (not 4), IADD mode=6, FFMA/FADD/FMUL=4, preds=13.
fn sched2_deficit_lat(op: &str) -> u8 {
    match op {
        // 4-cycle FMA-pipe results
        "FFMA" | "FADD" | "FMUL" => 4,
        // 5-cycle ALU / select / convert / min-max (mode=5)
        "IMAD" | "IADD3" | "LEA" | "LOP3" | "SHF" | "HADD2" | "HFMA2"
        | "MOV" | "SEL" | "FSEL" | "FMNMX" | "VIMNMX" | "F2FP" | "PRMT"
        | "I2FP" | "IDP" | "HMUL2" | "F2IP" => 5,
        // 6-cycle int add / mixed-precision FP16->FP32 FHFMA
        "IADD" | "FHFMA" => 6,
        // predicate writers (consumed by ALU/branch) — full predicate forward latency
        "ISETP" | "FSETP" | "DSETP" | "HSETP2" | "PLOP3" | "UPLOP3"
        | "UISETP" | "UFSETP" | "ELECT" | "VOTE" | "VOTEU" => LATENCY_PRED,
        // uniform datapath (mode column)
        "UIADD3" | "UIMAD" | "USHF" | "USEL" | "UVIMNMX" | "UPRMT" => 4,
        "UMOV" => 2,
        "ULEA" | "UFLO" => 6,
        "UI2F" | "UI2FP" | "UF2I" => 9,
        "R2UR" | "S2UR" | "R2P" | "P2R" | "R2B" => 8,
        "DADD" | "DMUL" | "DFMA" => LATENCY_FP64,
        _ => base_latency(op),
    }
}

/// CUBIT_SCHED2 issue-throughput pipe. Some multi-cycle units only accept a new op
/// every few cycles, so ptxas spaces CONSECUTIVE same-pipe ops by `spacing` regardless
/// of data deps (the report's "+1 same-unit throughput floor", generalised). Returns
/// `(pipe_id, spacing)`; `None` = not throughput-limited (use the RAW deficit only).
///   global mem (LDG/STG/…) = 4,  shared mem (LDS/STS/…) = 4,  IMAD.WIDE = 4.
fn issue_pipe(insn: &Instruction) -> Option<(u8, u8)> {
    if insn.opcode_full.contains("WIDE") { return Some((3, 4)); }
    match insn.opcode.as_str() {
        "LDG" | "LD" | "LDGSTS" | "LDGDEPBAR" | "LDGX"
        | "STG" | "ST" | "STGX" => Some((1, 4)),
        "LDS" | "LDSM" | "LDL" | "STS" | "STSM" | "STL" => Some((2, 4)),
        _ => None,
    }
}

/// RULE 1 (stall placement / deficit model). Returns how many cycles the gap
/// BEFORE consumer `cons` must be, so that `cons` safely reads its fixed-latency
/// (non-barrier) RAW producers, given that `cons` issues at `ref_clock` PLUS that
/// gap. i.e. `stall = max(1, L(producer) − elapsed)` charged to the pre-consumer
/// gap (the producer's own stall, when the consumer is the next instruction;
/// otherwise distributed across the intervening issue slots — see report Rule 1).
///
/// Only fixed-latency producers (no write barrier) contribute: barrier'd producers
/// (loads, etc.) are synchronised by the consumer's `wait_mask`, not a stall.
/// Both register/uniform and predicate RAW deps are considered (predicate latency
/// follows the carry/branch model used elsewhere in this pass).
fn sched2_raw_deficit_cached(
    insns: &[Instruction],
    st: &SchedulerState,
    cons: usize,
    cons_srcs: &[(bool, u16)],
    ref_clock: usize,
) -> u8 {
    if cons >= insns.len() { return 0; }
    let cons_is_ctrl = is_control_flow(insns[cons].opcode.as_str());
    // A cooperative MMA reads its A/B fragments with a longer input latency than a plain
    // ALU consumer (gt: F2FP → HMMA = S07). Under-stalling this feeds the tensor core a
    // STALE fragment → wrong result (and a racing address → OOB). The C accumulator read
    // is loop-carried (far → deficit 0), so a flat floor on all MMA reads is safe.
    let cons_is_mma = is_warp_mma(insns[cons].opcode.as_str());
    let mma_in_lat = crate::sched_config::env_var("CUBIT_MMA_INPUT_LAT")
        .and_then(|s| s.parse().ok()).unwrap_or(7usize);
    let mut need: usize = 0;
    for &(is_u, reg) in cons_srcs {
        if !is_u && reg >= PRED_KEY {
            // vector predicate RAW (uniform predicates UP0..UP6 live in st.ureg_defs at UPRED_KEY..263)
            if let Some(pd) = st.pred_defs.get((reg - PRED_KEY) as usize).and_then(|d| d.as_ref()) {
                let lat = if pd.is_carry {
                    if cons_is_ctrl { LATENCY_CARRY_PRED_BRANCH as usize } else { LATENCY_ALU as usize }
                } else {
                    LATENCY_PRED as usize
                };
                let elapsed = ref_clock.saturating_sub(pd.clock);
                if elapsed < lat { need = need.max(lat - elapsed); }
            }
            continue;
        }
        let def = if is_u {
            st.ureg_defs.get(reg as usize).and_then(|d| d.as_ref())
        } else {
            st.gpr_defs.get(reg as usize).and_then(|d| d.as_ref())
        };
        if let Some(def) = def {
            if def.barrier.is_some() { continue; } // synced by wait_mask, not a stall
            let def_op = insns[def.insn_idx].opcode.as_str();
            let mut lat = sched2_deficit_lat(def_op) as usize + st.deficit_margin;
            if cons_is_mma { lat = lat.max(mma_in_lat); }
            let elapsed = ref_clock.saturating_sub(def.clock);
            if elapsed < lat { need = need.max(lat - elapsed); }
        }
    }
    need.min(15) as u8
}

/// RULE 2 helper: does the NEXT instruction read a result this instruction writes?
fn sched2_next_insn_depends_cached(dsts: &[(bool, u16)], next_srcs: &[(bool, u16)]) -> bool {
    if dsts.is_empty() { return false; }
    next_srcs.iter().any(|s| dsts.contains(s))
}

/// Whether ptxas's drainless MMA discipline is active for `table`:
/// explicit `CUBIT_MMA_PTXAS=1` enables it; explicit `CUBIT_MMA_PTXAS=0` disables it;
/// otherwise `CUBIT_SYNC_CLASSES=1` enables it by default on SM120 only.
pub fn mma_ptxas_enabled(table: Option<&IsaTable>) -> bool {
    match crate::sched_config::env_var("CUBIT_MMA_PTXAS").as_deref() {
        Some("1") => true,
        Some("0") => false,
        _ => crate::sync_class::enabled() && table.is_some_and(|t| t.target_sm() == 120),
    }
}

/// RULE 3 (branch / back-edge stall). Returns the learned settle stall for a
/// control-flow instruction, or `None` to leave it at the scheduler baseline.
///   forward branch / non-MMA back-edge / BSYNC / EXIT / RET / CALL = 5
///   back-edge whose IMMEDIATE loop body has a cooperative MMA (HMMA/QMMA/IMMA)
///       = CUBIT_MMA_BACKEDGE (default 11; the PV reference uses 15)
///   back-edge whose immediate loop body has a DMMA = 8
/// Back-edges wait no barrier (handled by the existing drain logic).
fn sched2_branch_stall(insns: &[Instruction], i: usize, mma_ptxas: bool) -> Option<u8> {
    let op = insns[i].opcode.as_str();
    let my_addr = if insns[i].addr > 0 { insns[i].addr } else { (i * 16) as u32 };
    let tgt = branch_target(&insns[i]);
    // self-loop / dead tail branch: leave at baseline (ptxas uses S00 there).
    if let Some(t) = tgt { if t == my_addr { return None; } }
    let is_be = matches!(op, "BRA" | "JMP") && tgt.is_some_and(|t| t < my_addr);
    if is_be {
        let t = tgt.unwrap();
        let body_idx = |a: u32| -> usize { (a / 16) as usize };
        let top = body_idx(t);
        // Classify the MMA(s) DIRECTLY in this loop (not inside a nested back-edge).
        let mut low = false;
        let mut dmma = false;
        for k in top..i {
            let kop = insns[k].opcode.as_str();
            let is_low = matches!(kop, "HMMA" | "QMMA" | "IMMA");
            let is_d = kop == "DMMA";
            if !(is_low || is_d) { continue; }
            let ka = if insns[k].addr > 0 { insns[k].addr } else { (k * 16) as u32 };
            // tighter (nested) back-edge enclosing k?  then k is not in THIS loop body.
            let nested = (k + 1..i).any(|j| {
                matches!(insns[j].opcode.as_str(), "BRA" | "JMP")
                    && branch_target(&insns[j]).is_some_and(|tj| tj <= ka)
            });
            if nested { continue; }
            if is_low { low = true; }
            if is_d { dmma = true; }
        }
        if low {
            // `CUBIT_MMA_PTXAS=1` (or `CUBIT_SYNC_CLASSES=1` on SM120 unless `CUBIT_MMA_PTXAS=0`):
            // the MMA -> consumer distances around the back-edge are the legaliser's (`dep_stall`),
            // so the branch keeps the plain settle stall.
            let dflt: u8 = if mma_ptxas { 5 } else { 11 };
            let v: u8 = crate::sched_config::env_var("CUBIT_MMA_BACKEDGE")
                .and_then(|s| s.parse().ok()).unwrap_or(dflt);
            return Some(v);
        }
        if dmma { return Some(8); }
        return Some(5);
    }
    // forward branch / BSYNC / EXIT / RET / CALL / uncond BRA: settle 5.
    // BSSY (convergence setup) is left at baseline (report: mode 1, kernel-specific).
    if matches!(op, "BSSY") { return None; }
    Some(5)
}

// ── Register tracking ────────────────────────────────────────────────────────

pub(crate) const NUM_BARRIERS: usize = 6;
const BARRIER_MASK: u8 = (1u8 << NUM_BARRIERS) - 1; // 0x3F

/// Max loads CUBIT_SCHED2 will batch onto a single counting write barrier. Generous
/// (the PV loop's largest run is 8 consecutive `LDG`); bounds the scoreboard count.
const SCHED2_MAX_BATCH: u8 = 16;

/// Barrier-recycling strategy for `alloc_barrier`. Selected once via the
/// `CUBIT_BARRIER_ALLOC` env var (default `Lru`).
///
/// Both strategies enforce the same correctness invariant — a barrier with a
/// *pending consumer* (a producer whose result no instruction has waited on yet)
/// is never silently reassigned; reuse of a pending barrier always forces a drain
/// so "its consumer has waited it" holds. They differ only in *which* truly-free
/// barrier they prefer:
/// - `Lru` (default): the least-recently-allocated free barrier, i.e. the one that
///   has been free the longest. This maximises the idle gap before a barrier is
///   reused (so its previous producer is the most likely to have fully retired —
///   the safest choice at high occupancy) while still spreading in-flight loads
///   across distinct barriers the way nvcc's PV loop does.
/// - `Legacy`: the historical round-robin from `next_barrier`. Functionally
///   equivalent to `Lru` for fully-pipelined loops (only the barrier *ids* differ);
///   kept as an A/B and rollback escape hatch for this core-scheduler change.
///
/// (A `compact`/lowest-index policy was evaluated and rejected: it reuses a barrier
/// the instant its consumer drains it, which serialises independent loads through a
/// single barrier and collapsed the 2-CTA sparse-MLA pass rate from ~10/16 to 0/16.)
#[derive(Clone, Copy, PartialEq, Eq)]
enum BarrierAlloc {
    Lru,
    Legacy,
}

impl BarrierAlloc {
    fn from_env() -> Self {
        match crate::sched_config::env_var("CUBIT_BARRIER_ALLOC").as_deref() {
            Some("legacy") => BarrierAlloc::Legacy,
            _ => BarrierAlloc::Lru,
        }
    }
}

struct RegDef {
    insn_idx: usize,
    barrier: Option<u8>,
    clock: usize,   // issue clock of the defining instruction
}

struct PredDef {
    clock: usize,
    is_carry: bool,  // true if written by IADD3/IADD3.X carry pred
}

struct SchedulerState {
    gpr_defs: [Option<RegDef>; 256],
    /// 0..254 = uniform registers (UR0..UR254); 256..262 = uniform predicates UP0..UP6
    ureg_defs: [Option<RegDef>; 264],
    pred_defs: [Option<PredDef>; 8],
    barrier_age: [usize; NUM_BARRIERS],
    /// Bitmask: bit i set = barrier i has a *pending consumer* — it has been
    /// assigned to a long-latency producer (write_bar=i) that no instruction has
    /// waited on yet. Such a barrier must NOT be recycled without a drain. A clear
    /// bit means the barrier is "truly free" (never used, or its producer's result
    /// has already been waited and is therefore complete).
    barrier_pending: u8,
    next_barrier: u8,
    clock: usize,
    /// Bitmask of barriers that were recycled and need draining before next use.
    pending_drain: u8,
    current_load_barrier: Option<u8>,
    current_batch_count: u8,
    /// CUBIT_SCHED2: memory class of the currently open load batch (see `load_kind_sched2`).
    current_batch_kind: u8,
    /// CUBIT_SCHED2: instruction indices in the currently open load batch, checked pairwise via
    /// `same_completion_class` so out-of-line loads (e.g. `LDL.LU [R1+0x10]` + `[R1+0xf0]`,
    /// `|Δoff| >= 0x80`) never share a write barrier and trigger `recycle-stale`.
    current_batch_insns: Vec<usize>,
    /// CUBIT_SCHED2: ptxas-like barrier batching + MMA-waits-its-barrier discipline.
    sched2: bool,
    /// Stage-3 learned rules active (= sched2 AND not CUBIT_SCHED2_LEGACY). When false but
    /// sched2 is true, the pre-rules SCHED2 behavior runs (larger occupancy-safe stalls).
    /// This is the A/B + rollback switch for the stall-placement / yield / branch rules.
    stage3: bool,
    /// RULE 2 yield model: false = literal compact rule (prompt, the default and best),
    /// true = the experimental settle-LUT refinement (CUBIT_SCHED2_YIELD=lut). The
    /// refinement was measured WORSE on the gt diff (ptxas keeps Y=1 for most ALU at
    /// settle stalls), so the compact rule is the default.
    yield_lut: bool,
    /// RULE 2 disabled (CUBIT_SCHED2_NOYIELD=1): leave yields untouched (GPU on/off A/B).
    no_yield: bool,
    /// `CUBIT_SCHED2_YIELD=loads`: the DEFAULT scheduler's yield policy under SCHED2's stalls --
    /// loads / special-register reads / SHFL and the MMAs yield, nothing else does (no RULE 2).
    /// The policy the attention kernel's SCHED2 stalls are bit-exact with on silicon (2026-11-10).
    yield_loads: bool,
    /// CUBIT_SCHED2 RULE 1 safety margin (CUBIT_SCHED2_MARGIN, default 1). The deficit
    /// uses the LEARNED MODE latency, which under-predicts ~12% of RAW pairs (report 1d) —
    /// a stale read on cubit's fragile cooperative-MMA / dequant chains. A small +margin
    /// over-stalls (gap = L+margin) to stay on the safe side. margin=0 = pure mode latency
    /// (best diff, but breaks the MMA kernels); margin=1 is the correctness default.
    deficit_margin: usize,
    /// `CUBIT_SCHED2_LAT` (with `CUBIT_SCHED2`): the fixed-latency RAW deficits are NOT charged
    /// here on the instruction text — `dep_stall::apply` charges them after the barrier allocator
    /// on the final instruction list, per pair of the latency table and on every control-flow
    /// path. `schedule()` then leaves only the structural stalls (memory issue spacing, BAR,
    /// branches, the store / load WAR margins). Only for a caller that runs that legaliser
    /// ([`DEP_LEGALISER_FOLLOWS`]).
    dep_lat: bool,
    /// CUBIT_SCHED2: keep the load/store WAR-protection producer stalls (occupancy-safe
    /// gather-address / store-operand latch margin). ptxas protects these with read-
    /// barriers instead; cubit's rb pass does not yet cover every case, so the stalls are
    /// kept ON by default for GPU correctness. CUBIT_SCHED2_NOMEMSTALL=1 drops them
    /// (smaller stalls, closer to the gt diff — but exposes the WAR at high occupancy).
    mem_war_stall: bool,
    /// `CUBIT_SCHED2_MEMSTALL=table` ([`mem_stall_from_table`]): behind a memory word this pass
    /// writes what the table's rows ask for and no margin of its own -- `mem_war_stall` is off.
    mem_table: bool,
    /// Under `mem_table`: the retirement stall of this pass's recycle drain (`CUBIT_RECYCLE_DRAIN`,
    /// default 8 -- what the pass writes without the variable).
    recycle_drain: u8,
    strategy: BarrierAlloc,
    /// When set (`CUBIT_GATHER_RDBAR`), reserve barrier 0 for read-barriers and set
    /// `rb=0` on every gather load — mirroring nvcc's PV discipline (experimental).
    reserve_rb: bool,
    /// When set, reserve barrier 0 exclusively for the cooperative-MMA accumulator
    /// store WAR read-barrier (set in main.rs). Unlike `reserve_rb` this ONLY removes
    /// barrier 0 from the load write-barrier pool; it does NOT put rb on loads.
    /// Auto-enabled when the kernel has an MMA whose accumulator is read by a store.
    reserve_war_rb: bool,
    /// Bitmask of barriers kept out of the write-barrier pool so they are available
    /// as read-barriers for load-address WAR hazards (`assign_war_read_barriers`).
    /// Computed once per kernel: {0,1} when the kernel has tight load-operand reuse
    /// (a gather load whose address reg is overwritten before the load latches it,
    /// the pattern nvcc/ptxas protects with rb). 0 (no reservation) otherwise.
    rb_reserve_mask: u8,
}

impl SchedulerState {
    fn new() -> Self {
        Self {
            gpr_defs: std::array::from_fn(|_| None),
            ureg_defs: std::array::from_fn(|_| None),
            pred_defs: std::array::from_fn(|_| None),
            barrier_age: [0; NUM_BARRIERS],
            barrier_pending: 0, // all barriers start truly free (no pending consumer)
            next_barrier: 0,
            clock: 0,
            pending_drain: 0,
            current_load_barrier: None,
            current_batch_count: 0,
            current_batch_kind: 0,
            current_batch_insns: Vec::new(),
            sched2: crate::sched_config::env_var("CUBIT_SCHED2").is_some(),
            stage3: crate::sched_config::env_var("CUBIT_SCHED2").is_some(),
            yield_lut: crate::sched_config::env_var("CUBIT_SCHED2_YIELD").as_deref() == Some("lut"),
            no_yield: crate::sched_config::env_var("CUBIT_SCHED2_NOYIELD").is_some()
                || crate::sched_config::env_var("CUBIT_SCHED2_YIELD").as_deref() == Some("loads"),
            yield_loads: crate::sched_config::env_var("CUBIT_SCHED2").is_some()
                && crate::sched_config::env_var("CUBIT_SCHED2_YIELD").as_deref() == Some("loads"),
            dep_lat: dep_lat_active(),
            mem_war_stall: crate::sched_config::env_var("CUBIT_SCHED2_NOMEMSTALL").is_none() && !mem_stall_from_table(),
            mem_table: mem_stall_from_table(),
            recycle_drain: crate::sched_config::env_var("CUBIT_RECYCLE_DRAIN").and_then(|s| s.parse().ok()).unwrap_or(8),
            deficit_margin: crate::sched_config::env_var("CUBIT_SCHED2_MARGIN")
                .and_then(|s| s.parse().ok()).unwrap_or(1),
            strategy: BarrierAlloc::from_env(),
            reserve_rb: crate::sched_config::env_var("CUBIT_GATHER_RDBAR").is_some(),
            reserve_war_rb: false,
            rb_reserve_mask: 0,
        }
    }

    /// An instruction waited on `wait_mask`: every barrier it names now has its
    /// pending producer drained, so those barriers become truly free again.
    fn mark_consumed(&mut self, wait_mask: u8) {
        self.barrier_pending &= !(wait_mask & BARRIER_MASK);
    }

    /// Record that barrier `b` now tracks a (newly issued) long-latency producer
    /// whose result has not been consumed yet — i.e. it has a pending consumer.
    /// Re-asserting this AFTER `mark_consumed` is what makes a self-draining reuse
    /// safe: the drain waits the *previous* producer, then the barrier is correctly
    /// left pending for the new one.
    fn mark_pending(&mut self, b: u8) {
        if (b as usize) < NUM_BARRIERS {
            self.barrier_pending |= 1 << b;
            self.barrier_age[b as usize] = self.clock;
        }
    }

    /// Allocate a barrier for a new long-latency producer.
    ///
    /// Prefers a *truly-free* barrier (no pending consumer) so we never reuse a
    /// barrier whose producer hasn't been waited on. Only when every barrier still
    /// has a pending consumer do we recycle one, and then we queue a forced drain
    /// (`pending_drain`) so the new producer waits the displaced one first — at
    /// which point "its consumer has waited it" holds for the recycled barrier too.
    ///
    /// Returns the barrier id; the returned barrier is left marked pending (it now
    /// tracks the new producer).
    fn alloc_barrier(&mut self) -> u8 {
        // Barriers reserved for read-barriers are kept out of the write-barrier pool:
        // - bit 0: nvcc-style gather-load rb / cooperative-MMA accumulator-store WAR rb
        // - rb_reserve_mask: barriers held for load-address WAR rb (assign_war_read_barriers)
        let mut reserved = self.rb_reserve_mask;
        if self.reserve_rb || self.reserve_war_rb { reserved |= 1u8; }
        let pool = BARRIER_MASK & !reserved;
        let free = !self.barrier_pending & pool;
        if free != 0 {
            let b = match self.strategy {
                // Least-recently-allocated free barrier (largest idle gap before reuse).
                BarrierAlloc::Lru => {
                    let mut best = 0u8;
                    let mut best_age = usize::MAX;
                    for b in 0..NUM_BARRIERS {
                        if free & (1 << b) != 0 && self.barrier_age[b] < best_age {
                            best_age = self.barrier_age[b];
                            best = b as u8;
                        }
                    }
                    best
                }
                // Historical round-robin from next_barrier over free barriers.
                BarrierAlloc::Legacy => {
                    let mut chosen = free.trailing_zeros() as u8;
                    for offset in 0..NUM_BARRIERS {
                        let b = ((self.next_barrier as usize + offset) % NUM_BARRIERS) as u8;
                        if free & (1 << b) != 0 { chosen = b; break; }
                    }
                    chosen
                }
            };
            self.mark_pending(b);
            self.next_barrier = (b + 1) % NUM_BARRIERS as u8;
            return b;
        }
        // No truly-free barrier — every one still has a pending consumer. Recycle
        // the oldest (its producer is the most likely to have already retired) and
        // force a drain so its consumer "waits it" before the new producer reuses it.
        // Never recycle a reserved (read-barrier) slot.
        let mut reserved = self.rb_reserve_mask;
        if self.reserve_rb || self.reserve_war_rb { reserved |= 1u8; }
        let mut oldest = (reserved.trailing_ones() as u8).min(NUM_BARRIERS as u8 - 1);
        let mut oldest_age = usize::MAX;
        for b in 0..NUM_BARRIERS {
            if reserved & (1 << b) != 0 { continue; }
            if self.barrier_age[b] < oldest_age {
                oldest_age = self.barrier_age[b];
                oldest = b as u8;
            }
        }
        self.pending_drain |= 1 << oldest;
        self.barrier_age[oldest as usize] = self.clock; // stays pending (new producer)
        self.next_barrier = (oldest + 1) % NUM_BARRIERS as u8;
        oldest
    }
}

// ── Operand extraction helpers ───────────────────────────────────────────────

/// Atomics with a register return: `ATOM` / `ATOMG` (global) and `ATOMS` (shared).
/// `RED` / `REDG` are the reductions without a return (see `is_reduction`).
fn is_atom_with_return(op: &str) -> bool {
    matches!(op, "ATOM" | "ATOMG" | "ATOMS")
}

/// Reductions: `RED.E.ADD.STRONG.GPU desc[UR4][R2.64], R7` — operand 0 is the ADDRESS,
/// operand 1 the data; there is no destination (BUG-482: the generic skip-1 source rule
/// used to drop the address registers of a reduction).
fn is_reduction(op: &str) -> bool {
    matches!(op, "RED" | "REDG")
}

/// BUG-482 (KNOWN_ISSUES A17): index of the register destination of an atomic with a
/// register return. The family prints `[Pd,] Rd, [addr], Rb[, Rc]`; nvcc's shape carries
/// the predicate destination first (`ATOMG.E.ADD.STRONG.GPU PT, R6, desc[UR4][R2.64], R7`),
/// so `Rd` is operand 1 whenever operand 0 is a predicate. `ATOMS.CAST.SPIN P0, [R2], R4,
/// R5` has a predicate result and no register result → `None`. Mirrors the "atom" role
/// class of `reg_liveness.rs` (the first register operand is the destination). Before
/// the fix `dest_regs` took operand 0 — the predicate — so `Rd` had no producer, the write
/// barrier the long-latency class requests was dropped as waiter-less, and a consumer of
/// `Rd` read the register before the atomic returned (silicon: wrong old values,
/// `T/gpu/kernels/atomg_*.sass`, 2026-11-05).
fn atom_rd_index(insn: &Instruction) -> Option<usize> {
    if !is_atom_with_return(insn.opcode.as_str()) {
        return None;
    }
    match (insn.operands.first(), insn.operands.get(1)) {
        (Some(Operand::Reg { .. }), _) => Some(0),
        (Some(Operand::Pred { .. }), Some(Operand::Reg { .. })) => Some(1),
        _ => None,
    }
}

/// Access width of an atomic / reduction in 32-bit registers, from the opcode modifiers:
/// `.64` / `.S64` / `.U64` / `.F64` / `.F32x2` / `.F16x4` = a pair, `.128` / `.F32x4` /
/// `.F16x8` = a quad, else one register. Both the destination and the data operands
/// (`Rb`, and `Rc` of CAS) are read/written at this width.
fn atom_access_regs(opcode_full: &str) -> u16 {
    let has = |m: &str| opcode_full.contains(m);
    if has(".128") || has(".F32x4") || has(".F16x8") {
        4
    } else if has(".64") || has(".S64") || has(".U64") || has(".F64") || has(".F32x2") || has(".F16x4") {
        2
    } else {
        1
    }
}

pub(crate) fn dest_regs(insn: &Instruction) -> Vec<(bool, u16)> {
    let mut out = dest_regs_plain(insn);
    // CUBIT_SYNC_CLASSES: the convention below (`dest_regs_plain`) completed by the certified
    // transfer functions -- a predicate destination of `LOP3`, the register behind it, the second
    // register of `LDCU.64`, a uniform predicate (`sync_class::certified_xfer`)
    if crate::sync_class::enabled() && !crate::sync_class::owns_operands(insn) && !is_store(insn.opcode.as_str()) {
        if let Some((defs, _)) = crate::sync_class::certified_xfer(insn) {
            for k in defs {
                if !out.contains(&k) { out.push(k); }
            }
        }
        for p in crate::sync_class::predicate_register_xfer(insn).0 {
            let k = (false, PRED_KEY + p as u16);
            if !out.contains(&k) { out.push(k); }
        }
    }
    out
}

pub(crate) fn dest_regs_with_xfer(
    insn: &Instruction,
    rx: &crate::reg_liveness::RegXfer,
    px: &crate::pred_liveness::PredXfer,
) -> Vec<(bool, u16)> {
    let mut out = dest_regs_plain(insn);
    if crate::sync_class::enabled() && !crate::sync_class::owns_operands(insn) && !is_store(insn.opcode.as_str()) {
        if let Some((defs, _)) = crate::sync_class::certified_xfer_from(insn, rx, px) {
            for k in defs {
                if !out.contains(&k) { out.push(k); }
            }
        }
        for p in crate::sync_class::predicate_register_xfer(insn).0 {
            let k = (false, PRED_KEY + p as u16);
            if !out.contains(&k) { out.push(k); }
        }
    }
    out
}

pub(crate) type RegKeyList = Vec<(bool, u16)>;

pub(crate) fn dest_and_src_regs_with_rx(
    insn: &Instruction,
) -> (RegKeyList, RegKeyList, Option<crate::reg_liveness::RegXfer>) {
    let mut dests = dest_regs_plain(insn);
    let mut srcs = src_regs_plain(insn);
    let mut rx_out = None;
    if crate::sync_class::enabled() && !crate::sync_class::owns_operands(insn) {
        let rx = crate::reg_liveness::reg_xfer(insn);
        let px = crate::pred_liveness::pred_xfer(insn, crate::pred_liveness::XferMode::Strict);
        if let Some((defs, uses)) = crate::sync_class::certified_xfer_from(insn, &rx, &px) {
            if !is_store(insn.opcode.as_str()) {
                for k in defs {
                    if !dests.contains(&k) { dests.push(k); }
                }
            }
            for k in uses {
                if !srcs.contains(&k) { srcs.push(k); }
            }
        }
        rx_out = Some(rx);
        let (pdefs, puses) = crate::sync_class::predicate_register_xfer(insn);
        if !is_store(insn.opcode.as_str()) {
            for p in pdefs {
                let k = (false, PRED_KEY + p as u16);
                if !dests.contains(&k) { dests.push(k); }
            }
        }
        for p in puses {
            let k = (false, PRED_KEY + p as u16);
            if !srcs.contains(&k) { srcs.push(k); }
        }
        for k in crate::sync_class::wide_address_uses(insn) {
            if !srcs.contains(&k) { srcs.push(k); }
        }
        for k in crate::sync_class::wide_operand_uses(insn) {
            if !srcs.contains(&k) { srcs.push(k); }
        }
    }
    (dests, srcs, rx_out)
}

pub(crate) fn dest_and_src_regs(insn: &Instruction) -> (RegKeyList, RegKeyList) {
    let (d, s, _) = dest_and_src_regs_with_rx(insn);
    (d, s)
}

/// The scheduler's own destination convention (see `dest_regs`).
pub(crate) fn dest_regs_plain(insn: &Instruction) -> Vec<(bool, u16)> {
    let mut out = Vec::new();
    let op = insn.opcode.as_str();
    // CUBIT_SYNC_CLASSES: the words that name their operands themselves write no register
    // (`SYNCS.ARRIVE.TRANS64 RZ, ...`, `SYNCS.EXCH.64 URZ, ...`); a phase check and
    // `USETMAXREG.TRY_ALLOC` write their predicate -- a result the generic scan does not see.
    if crate::sync_class::enabled() && crate::sync_class::owns_operands(insn) {
        if let Some((u, p)) = crate::sync_class::result_pred(insn) {
            out.push((u, if u { UPRED_KEY + p as u16 } else { PRED_KEY + p as u16 }));
        }
        return out;
    }
    if is_store(op) || is_control_flow(op) || is_barrier_insn(op) {
        return out;
    }
    // BUG-482: the ATOM family — `Rd` is the first REGISTER operand (operand 1 behind a
    // predicate destination), spanning the access width; a real predicate destination
    // (`Pn`, not `PT`) is a result too. Nothing else of the instruction is written.
    if is_atom_with_return(op) {
        if let Some(idx) = atom_rd_index(insn) {
            if let Some(Operand::Reg { num, .. }) = insn.operands.get(idx) {
                if *num < 255 {
                    for r in 0..atom_access_regs(&insn.opcode_full) {
                        if (*num as u16) + r < 255 { out.push((false, *num as u16 + r)); }
                    }
                }
            }
        }
        if let Some(Operand::Pred { num, .. }) = insn.operands.first() {
            if *num < 7 { out.push((false, PRED_KEY + *num as u16)); }
        }
        return out;
    }
    if is_reduction(op) {
        return out;
    }
    if let Some(first) = insn.operands.first() {
        match first {
            Operand::Reg { num, .. } => {
                out.push((false, *num as u16));
                if (insn.opcode_full.contains(".64") || insn.opcode_full.contains(".128")
                    || insn.opcode_full.contains("WIDE")) && *num < 255 {
                    out.push((false, *num as u16 + 1));
                }
                // BUG-491: `CS2R Rd, <SR>` without `.32` writes the pair `Rd:Rd+1` (`CS2R R8, SRZ`
                // zeroes R8 and R9; the encoder's register grid and the register allocator's target
                // have had the pair since BUG-488). Without the second register here a store that
                // reads `Rd+1` got no read barrier against the `CS2R` that rewrites it, a `CS2R` that
                // rewrites a pending result in `Rd+1` did not wait its producer, the scoreboard
                // verifier counted neither, and a reader of `Rd+1` had no producer in the dependency
                // walk (which took the pair on its own from 2026-11-11 until this line).
                if op == "CS2R" && !insn.modifiers.iter().any(|m| m == ".32") && *num < 254 {
                    out.push((false, *num as u16 + 1));
                }
                // Packed FP32x2 instructions write a 64-bit pair Rd:Rd+1.
                if matches!(op, "FADD2" | "FMUL2" | "FFMA2") && *num < 254 {
                    out.push((false, *num as u16 + 1));
                }
                if insn.opcode_full.contains(".128") {
                    if *num < 254 { out.push((false, *num as u16 + 2)); }
                    if *num < 253 { out.push((false, *num as u16 + 3)); }
                }
                // BUG-101: .256 memory forms (LDG_R_R_dARI family) write a 256-bit
                // payload; per the M3.5 census doctrine the two printed base registers
                // each name a 128-bit dest quad (Rhi -> Rhi+0..=3, Rlo likewise).
                // Without the span, a consumer of e.g. Rhi+1 or any reg of the second
                // quad never sees the load as producer -> no write-barrier / wait ->
                // stale read (TS2-LDG-WAIT sibling class). Mirror reg_liveness.rs.
                if insn.opcode_full.contains(".256") {
                    for r in 1..4u8 {
                        if *num <= 255 - r { out.push((false, *num as u16 + r as u16)); }
                    }
                }
                // tcgen05 LDTM.xN:
                // - 1-dest `LDTM.xN Rd, tmem[UR]`: writes N consecutive GPRs Rd..Rd+N-1.
                // - 2-dest `LDTM.F32.*.STAT.xN Rd_stat, Rd_vec, tmem[UR]`: operand 0 is the scalar
                //   stat dest (`Rd_stat` or `RZ`), operand 1 is the N-reg vector dest `Rd_vec..+N`.
                if op == "LDTM" {
                    let w: u16 = insn.opcode_full.split('.').find_map(|seg| {
                        seg.strip_prefix('x').and_then(|d| d.parse::<u16>().ok())
                    }).unwrap_or(1);
                    if let Some(Operand::Reg { num: vnum, .. }) = insn.operands.get(1) {
                        if *vnum < 255 {
                            for r in 0..w {
                                if (*vnum as u16) + r < 255 { out.push((false, *vnum as u16 + r)); }
                            }
                        }
                    } else if *num < 255 {
                        for r in 1..w {
                            if (*num as u16) + r < 255 { out.push((false, *num as u16 + r)); }
                        }
                    }
                }
                // LDSM writes `ldsm_stsm_width(insn)` consecutive GPRs (e.g. `LDSM.8.MT1616.2 R64`
                // -> R64..R67, `LDSM.16.M88.4 R48` -> R48..R51, `LDSM.16.M88.2 R16` -> R16..R17).
                if op == "LDSM" {
                    for r in 1..ldsm_stsm_width(insn) {
                        if (*num as u16) + r < 255 { out.push((false, *num as u16 + r)); }
                    }
                }
                // MMA writes a multi-register accumulator: m16n8 F32 = 4 regs, F16 = 2.
                // Without this, consumers of D[1..] (e.g. R1..R3) never see the MMA as
                // the producer and the stall/dep tracking is wrong (stale tensor readout).
                if matches!(op, "QMMA" | "HMMA" | "IMMA" | "DMMA") {
                    let w: u16 = if insn.opcode_full.contains(".F32") { 4 } else { 2 };
                    for r in 1..w {
                        if (*num as u16) + r < 256 { out.push((false, *num as u16 + r)); }
                    }
                }
            }
            Operand::UReg { num, is_zero, .. } if !*is_zero && *num < 255 => {
                out.push((true, *num as u16));
                // UIMAD.WIDE.* / LDCU.64 / ULDC.64 write a 64-bit uniform result = UR pair
                // (M3.5 doctrine). Without the +1, a consumer of the hi
                // half (URd+1) never sees this producer (BUG-108 sibling
                // of the BUG-101 span hole, uniform domain).
                // RD13 JJ-14: 64-bit `CS2UR` (without `.32`) writes `URd:URd+1` identically to
                // BUG-491 on 64-bit `CS2R`, so consumers of `URd+1` (e.g. `MOV R2, UR5`) track
                // the `CS2UR` producer and enforce the 6-cycle non-UDP-ALU floor.
                if (insn.opcode_full.contains("WIDE")
                    || (crate::sync_class::enabled() && insn.opcode_full.contains(".64"))
                    || (op == "CS2UR" && !insn.modifiers.iter().any(|m| m == ".32")))
                    && *num < 254
                {
                    out.push((true, *num as u16 + 1));
                }
            }
            _ => {}
        }
    }
    // BUG-101 (cont.): the second leading register of a .256 two-reg memory
    // form is the second dest quad, not a source (stores returned empty above).
    if insn.opcode_full.contains(".256") && !is_store(insn.opcode.as_str()) {
        if let Some(Operand::Reg { num: n2, .. }) = insn.operands.get(1) {
            for r in 0..4u8 {
                if *n2 <= 255 - r { out.push((false, *n2 as u16 + r as u16)); }
            }
        }
    }
    // ELECT Pd, URd, Pin: operand 0 is the elected lane predicate; operand 1 (if non-zero UR) is URd.
    if crate::sync_class::enabled() && op == "ELECT" {
        if let Some(Operand::Pred { num, .. }) = insn.operands.first() {
            if *num < 7 { out.push((false, PRED_KEY + *num as u16)); }
        }
        if let Some(Operand::UReg { num, is_zero, .. }) = insn.operands.get(1) {
            if !*is_zero && *num < 255 { out.push((true, *num as u16)); }
        }
    }
    // UDP async results (see is_udp_async_result): in the predicated form
    // `UTCATOMSWS.* UPk, URr, URn` the op writes BOTH its uniform predicate
    // (operand 0) and its uniform register (operand 1, the bitmap find/set result).
    // The generic first-operand match above misses the UPred form entirely; track
    // both so the write-barrier/wait machinery covers every consumer. (The 2-operand
    // `UTCATOMSWS.* URd, URn` form is already covered by the generic UReg match.)
    if op == "UTCATOMSWS" {
        if let Some(Operand::UPred { num, .. }) = insn.operands.first() {
            if *num < 7 { out.push((true, UPRED_KEY + *num as u16)); }
            if let Some(Operand::UReg { num, is_zero, .. }) = insn.operands.get(1) {
                if !*is_zero && *num < 255 { out.push((true, *num as u16)); }
            }
        }
    }
    // `R2UR Pd, URd, Rs` -- the broadcast form of the register -> uniform move writes the uniform
    // register (operand 1) AND a per-thread predicate (operand 0). The generic match above sees
    // neither (operand 0 is a predicate), so no reader waited for them: the guard of
    // `@!P1 ARRIVES.LDGSTSBAR.64.ARVCNT [UR4]` behind `@P0 R2UR P1, UR4, R3` was scheduled 4 / 9 /
    // 9 / 12 issue cycles behind it and `PLOP3.LUT P0, PT, P1, ...` one. ptxas (93 sites + 40 with
    // a modifier in the sm_120 census, the served MoE cubin and the persistent kernel): the guard
    // 13 at 53 of 53 sites, the predicate as an operand 8 at 133 of 133, the uniform register 13.
    if op == "R2UR" {
        if let Some(Operand::Pred { num, .. }) = insn.operands.first() {
            if *num < 7 { out.push((false, PRED_KEY + *num as u16)); }
            if let Some(Operand::UReg { num, is_zero, .. }) = insn.operands.get(1) {
                if !*is_zero && *num < 255 { out.push((true, *num as u16)); }
            }
        }
    }
    // SHFL: operand 0 is the dst PREDICATE, the register result is operand 1.
    // Record the register so consumers see SHFL (with its write barrier) as producer.
    if op == "SHFL" {
        if let Some(Operand::Reg { num, .. }) = insn.operands.get(1) {
            out.push((false, *num as u16));
        }
        // CUBIT_SYNC_CLASSES: ... and a real predicate destination is a result of the same
        // write-back (`SHFL.BFLY P6, R18, R19, R16, R17` in every collective region of nvcc):
        // the `ISETP P6` behind it must not overtake it.
        if crate::sync_class::enabled() {
            if let Some(Operand::Pred { num, .. }) = insn.operands.first() {
                if *num < 7 { out.push((false, PRED_KEY + *num as u16)); }
            }
        }
    }
    // UFSETP UPd0, UPd1, URa, URb/imm, UPs: writes up to two uniform predicates
    // (skipping UPT = 7). Not yet in the ISA table's operand_roles section, so
    // record its UP destinations here to keep UFSETP -> @UPn / UPs dependencies priced.
    if op == "UFSETP" {
        for idx in 0..2 {
            if let Some(Operand::UPred { num, .. }) = insn.operands.get(idx) {
                if *num < 7 {
                    let k = (true, UPRED_KEY + *num as u16);
                    if !out.contains(&k) { out.push(k); }
                }
            }
        }
    }
    // `IMNMX[.U64|.S64] P0, P1, Rd, Ra, Rb, Pin0, Pin1` / `UIMNMX[.U64|.S64] UP0, UP1, URd, ...`:
    // operand 2 is the register destination (`Rd:Rd+1` for 64-bit forms).
    if matches!(op, "IMNMX" | "UIMNMX") {
        let is64 = insn.opcode_full.split('.').any(|m| matches!(m, "64" | "U64" | "S64"));
        match insn.operands.get(2) {
            Some(Operand::Reg { num, .. }) if *num < 255 => {
                let k0 = (false, *num as u16);
                if !out.contains(&k0) { out.push(k0); }
                if is64 && *num < 254 {
                    let k1 = (false, *num as u16 + 1);
                    if !out.contains(&k1) { out.push(k1); }
                }
            }
            Some(Operand::UReg { num, is_zero, .. }) if !*is_zero && *num < 255 => {
                let k0 = (true, *num as u16);
                if !out.contains(&k0) { out.push(k0); }
                if is64 && *num < 254 {
                    let k1 = (true, *num as u16 + 1);
                    if !out.contains(&k1) { out.push(k1); }
                }
            }
            _ => {}
        }
    }
    // Pred outputs for ISETP, LEA, IADD3, UISETP, UPLOP3, UIADD3, ULEA, VOTE, VOTEU, ULOP3, etc.
    // ISETP: operand 0 = P0 (primary result), operand 1 = PT (secondary)
    // IADD3: operand 1 = carry pred, operand 2 = overflow pred
    let sync_on = crate::sync_class::enabled();
    if is_pred_writer(op) || op == "LEA" || is_carry_pred_writer(op)
        || (sync_on && (op == "ULEA" || matches!(op, "VOTE" | "VOTEU" | "ULOP3")))
    {
        // Capture pred from operand 0 (ISETP / VOTE primary result)
        if let Some(Operand::Pred { num, .. }) = insn.operands.first() {
            if *num < 7 {
                let k = (false, PRED_KEY + *num as u16);
                if !out.contains(&k) { out.push(k); }
            }
        }
        if sync_on {
            if let Some(Operand::UPred { num, .. }) = insn.operands.first() {
                if *num < 7 {
                    let k = (true, UPRED_KEY + *num as u16);
                    if !out.contains(&k) { out.push(k); }
                }
            }
        }
        // Capture pred from operand 1 (ISETP / UISETP / UPLOP3 secondary, IADD3 / UIADD3 / ULEA carry,
        // and 3-op VOTE Rd, Pd, Ps / VOTEU URd, UPd, Ps where operand 0 is a register, not a predicate).
        let vote_2op = matches!(op, "VOTE" | "VOTEU")
            && matches!(insn.operands.first(), Some(Operand::Pred { .. } | Operand::UPred { .. }));
        if let Some(Operand::Pred { num, .. }) = insn.operands.get(1) {
            if *num < 7 && !vote_2op && op != "VOTEU" {
                let k = (false, PRED_KEY + *num as u16);
                if !out.contains(&k) { out.push(k); }
            }
        }
        if sync_on {
            if let Some(Operand::UPred { num, .. }) = insn.operands.get(1) {
                if *num < 7 && !vote_2op {
                    let k = (true, UPRED_KEY + *num as u16);
                    if !out.contains(&k) { out.push(k); }
                }
            }
        }
    }
    out
}

pub(crate) fn src_regs(insn: &Instruction) -> Vec<(bool, u16)> {
    let mut out = src_regs_plain(insn);
    // CUBIT_SYNC_CLASSES: the convention below (`src_regs_plain`) completed by the certified
    // transfer functions, by the high half of a 64-bit address base and the descriptor's second
    // register ...
    if crate::sync_class::enabled() && !crate::sync_class::owns_operands(insn) {
        if let Some((_, uses)) = crate::sync_class::certified_xfer(insn) {
            for k in uses {
                if !out.contains(&k) { out.push(k); }
            }
        }
        for p in crate::sync_class::predicate_register_xfer(insn).1 {
            let k = (false, PRED_KEY + p as u16);
            if !out.contains(&k) { out.push(k); }
        }
        for k in crate::sync_class::wide_address_uses(insn) {
            if !out.contains(&k) { out.push(k); }
        }
        // ... and by the high half of a 64-bit register operand (`IADD.64`, `ISETP.*64`, `BRX`)
        for k in crate::sync_class::wide_operand_uses(insn) {
            if !out.contains(&k) { out.push(k); }
        }
    }
    out
}

/// The scheduler's own source convention (see `src_regs`).
pub(crate) fn src_regs_plain(insn: &Instruction) -> Vec<(bool, u16)> {
    let mut out = Vec::new();
    let op = insn.opcode.as_str();
    // CUBIT_SYNC_CLASSES: every register operand of these words is a source (the address of
    // `ARRIVES.LDGSTSBAR.64.ARVCNT [UR4]` is operand 0; a bulk copy reads all three operands).
    if crate::sync_class::enabled() && crate::sync_class::owns_operands(insn) {
        out = crate::sync_class::source_regs(insn);
        if let Some(g) = &insn.guard {
            if g.pred < 7 {
                out.push((g.uniform, if g.uniform { UPRED_KEY + g.pred as u16 } else { PRED_KEY + g.pred as u16 }));
            }
        }
        return out;
    }
    let is_mma = matches!(op, "QMMA" | "HMMA" | "IMMA" | "DMMA");
    let is_wide_src = insn.opcode_full.contains("WIDE");
    // BUG-110: for WIDE forms the 64-bit addend is the last NON-PREDICATE
    // operand (certified reg_liveness.rs M3.5 shape law): [dest,a,b,c] and
    // [dest,Pout,a,b,c,Pin]; multiplicands a/b are 32-bit (BUG-108). If the
    // addend slot is RZ/an immediate there is no pair read at all.
    let wide_addend_idx: Option<usize> = if is_wide_src && !is_store(op) {
        insn.operands.iter().rposition(|o| !matches!(o, Operand::Pred { .. } | Operand::UPred { .. }))
    } else {
        None
    };
    // BUG-101: .256 loads name TWO dest base registers (each a 128-bit quad);
    // the second leading Reg is a destination, not a source.
    // BUG-482: a reduction's operand 0 is its ADDRESS (a source); an atomic with a
    // register return starts its sources after `Rd` (operand 1 behind a `Pd`); the
    // predicate-only `ATOMS.CAST.SPIN Pd, [addr], …` starts after `Pd` like everything else.
    // BUG-486: `SHFL.* Pd, Rd, Ra, Rb, imm` — operand 0 is the predicate result, operand 1 the
    // register result (dest_regs records it); the sources start behind it. Counting Rd as a
    // source made the verifier report a false RAW (`SHFL.IDX PT, R35, …` "reads" the R35 an
    // LDS.128 was still writing) and gave the allocator a false waiter.
    let shfl_pd_rd = op == "SHFL" && matches!(insn.operands.first(), Some(Operand::Pred { .. }));
    // `R2UR Pd, URd, Rs`: operand 0 is the predicate result, operand 1 the uniform result
    // (`dest_regs_plain`); the one source is the register behind them.
    let r2ur_pd_urd = op == "R2UR" && matches!(insn.operands.first(), Some(Operand::Pred { .. }));
    // `ELECT Pd, URd, Pin`: operand 0 is the elected predicate, operand 1 the uniform result
    // (`dest_regs_plain` under CUBIT_SYNC_CLASSES=1); the election input starts at operand 2.
    let elect_pd_urd = crate::sync_class::enabled()
        && op == "ELECT"
        && matches!(insn.operands.first(), Some(Operand::Pred { .. }));
    // `UFSETP UPd0, UPd1, URa, URb/imm, UPs`: operands 0 and 1 are both uniform predicate
    // destinations (`dest_regs_plain`); sources start at operand 2.
    let ufsetp_2up = op == "UFSETP"
        && matches!(insn.operands.first(), Some(Operand::UPred { .. }))
        && matches!(insn.operands.get(1), Some(Operand::UPred { .. }));
    let ldtm_2dest = op == "LDTM"
        && matches!(insn.operands.first(), Some(Operand::Reg { .. }))
        && matches!(insn.operands.get(1), Some(Operand::Reg { .. }));
    let imnmx_2p_rd = matches!(op, "IMNMX" | "UIMNMX")
        && matches!(insn.operands.first(), Some(Operand::Pred { .. } | Operand::UPred { .. }))
        && matches!(insn.operands.get(1), Some(Operand::Pred { .. } | Operand::UPred { .. }))
        && matches!(insn.operands.get(2), Some(Operand::Reg { .. } | Operand::UReg { .. }));
    let start = if is_store(op) || is_reduction(op) || op == "BAR"
        || matches!(op, "UBLKPF" | "UBLKRED" | "UMEMSETS") { 0 }
        else if let Some(rd) = atom_rd_index(insn) { rd + 1 }
        else if imnmx_2p_rd { 3 }
        else if shfl_pd_rd || r2ur_pd_urd || elect_pd_urd || ufsetp_2up || ldtm_2dest
            || (insn.opcode_full.contains(".256")
                && matches!(insn.operands.first(), Some(Operand::Reg { .. }))
                && matches!(insn.operands.get(1), Some(Operand::Reg { .. }))) { 2 }
        else { 1 };
    for (op_idx, operand) in insn.operands.iter().enumerate().skip(start) {
        match operand {
            Operand::Reg { num, .. } if *num < 255 => {
                if op != "BAR" || !out.contains(&(false, *num as u16)) {
                    out.push((false, *num as u16));
                }
                // MMA instructions read multi-register operands:
                // operand 1 (A): 4 regs, operand 2 (B): 2 regs, operand 3 (C/acc): 4 regs
                if is_mma {
                    let width = match op_idx {
                        1 => 4, // A fragment
                        2 => 2, // B fragment
                        3 => 4, // C accumulator
                        _ => 1,
                    };
                    for r in 1..width {
                        if *num + r < 255 { out.push((false, *num as u16 + r as u16)); }
                    }
                } else if is_atom_with_return(op) || is_reduction(op) {
                    // BUG-482: the data operands of an atomic / reduction (`Rb`, and `Rc`
                    // of CAS) are read at the access width — `.64` forms read a pair.
                    for r in 1..atom_access_regs(&insn.opcode_full) {
                        if (*num as u16) + r < 255 { out.push((false, *num as u16 + r)); }
                    }
                } else if op == "STSM" {
                    for r in 1..ldsm_stsm_width(insn) {
                        if (*num as u16) + r < 255 { out.push((false, *num as u16 + r)); }
                    }
                } else if op == "STTM" {
                    let w: u16 = insn
                        .opcode_full
                        .split('.')
                        .find_map(|seg| seg.strip_prefix('x').and_then(|d| d.parse::<u16>().ok()))
                        .unwrap_or(1);
                    for r in 1..w {
                        if (*num as u16) + r < 255 { out.push((false, *num as u16 + r)); }
                    }
                } else if is_store(op) {
                    // Store data operand spans multiple regs for wide stores:
                    // .128 = 4 regs, .64 = 2. Without this, STG.E.128 reading a tensor
                    // accumulator (R0..R3) only registers R0 as a source → the scheduler
                    // misses the dep on the MMA writeback of R1..R3 (stale store).
                    // BUG-101: .256 stores name two data base registers (STG_dARI_R_R),
                    // each a 128-bit source quad (M3.5 doctrine) -> 4 per reg here.
                    let w: u16 = if insn.opcode_full.contains(".256") || insn.opcode_full.contains(".128") { 4 }
                                 else if insn.opcode_full.contains(".64") { 2 } else { 1 };
                    for r in 1..w {
                        if (*num as u16) + r < 256 { out.push((false, *num as u16 + r)); }
                    }
                } else if is_wide_src && op_idx > 1 && Some(op_idx) == wide_addend_idx {
                    // BUG-110: WIDE pair span applies ONLY to the addend
                    // (last non-predicate operand — mirror of the certified
                    // reg_liveness.rs M3.5 doctrine, BUG-108: multiplicands
                    // are 32-bit). Extending it to every register past op 1
                    // fabricated phantom R(n+1) reads (~78 FP on rt98).
                    if *num < 255 { out.push((false, *num as u16 + 1)); }
                } else if crate::sync_class::fp32x2_operand_is_pair(insn, op_idx) && *num < 254 {
                    // Packed FP32x2 (`.F32x2`) reads a 64-bit pair Rn:Rn+1 (scalar `.F32` stays 32-bit).
                    out.push((false, *num as u16 + 1));
                }
            }
            Operand::UReg { num, is_zero, .. } if !*is_zero && *num < 255 => {
                out.push((true, *num as u16));
                // UIMAD.WIDE reads its 64-bit uniform addend as a UR pair;
                // the addend is the last non-predicate operand — same
                // BUG-110 doctrine as the register arm above.
                if (is_wide_src && op_idx > 1 && Some(op_idx) == wide_addend_idx && *num + 1 < 255)
                    || (crate::sync_class::fp32x2_operand_is_pair(insn, op_idx) && *num < 254)
                {
                    out.push((true, *num as u16 + 1));
                }
            }
            Operand::Pred { num, .. } if *num < 7 => {
                // Skip Pd destination at slot 1 of 3-op `VOTE Rd, Pd, Ps`.
                let is_vote_pd_dest = crate::sync_class::enabled()
                    && op == "VOTE"
                    && op_idx == 1
                    && matches!(insn.operands.first(), Some(Operand::Reg { .. }));
                if !is_vote_pd_dest {
                    out.push((false, PRED_KEY + *num as u16));
                }
            }
            Operand::UPred { num, .. } if *num < 7 => {
                // Skip carry-out destination at operand 1 of ULEA (`ULEA URd, UPd, URa, URb, imm`)
                // and UPd destination at slot 1 of 3-op `VOTEU URd, UPd, Ps`.
                // Canonical ULOP3 puts UPd at operand 0 (skipped by `start >= 1`) and trailing
                // UPin at [90:87] is always a source across all four Blackwell targets (BUG-045).
                let is_ulea_carry_dest = crate::sync_class::enabled() && op == "ULEA" && op_idx == 1;
                let is_voteu_upd_dest = crate::sync_class::enabled()
                    && op == "VOTEU"
                    && op_idx == 1
                    && matches!(insn.operands.first(), Some(Operand::UReg { .. }));
                if !is_ulea_carry_dest && !is_voteu_upd_dest {
                    out.push((true, UPRED_KEY + *num as u16));
                }
            }
            Operand::Addr { base_reg: Some(r), ur_reg, .. } => {
                out.push((false, *r as u16));
                if let Some(u) = ur_reg {
                    if *u < 255 { out.push((true, *u as u16)); }
                }
            }
            Operand::Addr { base_reg: None, ur_reg: Some(u), .. }
                if (matches!(op, "LDL" | "STL" | "UBLKPF" | "UBLKRED" | "UMEMSETS")
                    || crate::sync_class::enabled())
                    && *u < 255 =>
            {
                out.push((true, *u as u16));
                if matches!(op, "UBLKPF" | "UBLKRED") && *u < 254 {
                    out.push((true, *u as u16 + 1));
                }
            }
            Operand::Desc { ur_idx, base_reg, .. } => {
                if *ur_idx < 255 { out.push((true, *ur_idx as u16)); }
                if let Some(r) = base_reg { out.push((false, *r as u16)); }
            }
            Operand::ConstMem { base_reg: Some(r), ur_reg, .. } => {
                out.push((false, *r as u16));
                if let Some(u) = ur_reg {
                    if *u < 255 { out.push((true, *u as u16)); }
                }
            }
            Operand::ConstMem { base_reg: None, ur_reg: Some(u), .. } if crate::sync_class::enabled() => {
                if *u < 255 { out.push((true, *u as u16)); }
            }
            Operand::Label(s) => {
                // tcgen05/TMA label operands: `tmem[UR5]` on LDTM/STTM, `gdesc[URn]`, `idesc[URn]`, `desc[URn]`
                if let Some((u, is_pair)) = crate::sync_class::desc_label_ur(s) {
                    out.push((true, u as u16));
                    if is_pair && u < 254 {
                        out.push((true, u as u16 + 1));
                    }
                }
            }
            _ => {}
        }
    }
    // A control-flow op carries its branch predicate as OPERAND 0 (`BRA.U UP0, lbl`),
    // not as a guard — the skip-1 loop above misses it. Track it so the producer of
    // that uniform/vector predicate (UTCATOMSWS UP0, ...) is waited before the branch
    // resolves (same mechanism as the guard-operand below).
    if is_control_flow(op) {
        if let Some(first) = insn.operands.first() {
            match first {
                Operand::Pred { num, .. } if *num < 7 => out.push((false, PRED_KEY + *num as u16)),
                Operand::UPred { num, .. } if *num < 7 => out.push((true, UPRED_KEY + *num as u16)),
                _ => {}
            }
        }
    }
    // Guard predicate is a source
    if let Some(g) = &insn.guard {
        if g.pred < 7 {
            out.push((g.uniform, if g.uniform { UPRED_KEY + g.pred as u16 } else { PRED_KEY + g.pred as u16 }));
        }
    }
    out
}

// ── Load-address WAR (write-after-read) helpers ──────────────────────────────

/// Source GPRs that a load latches asynchronously from the register file a few
/// cycles AFTER issue: the address registers. SM120 64-bit addressing reads a
/// register pair (base, base+1), so both are exposed to a WAR if a later
/// instruction overwrites them before the memory pipe latches them.
///
/// Returns the address GPR numbers read by a long-latency load. Empty for
/// non-loads (we only protect the memory-pipe operand read here).
pub(crate) fn load_addr_gprs(insn: &Instruction) -> Vec<u8> {
    let op = insn.opcode.as_str();
    if !is_long_latency(op) || is_store(op) { return Vec::new(); }
    // Global memory uses a 64-bit address pair (base, base+1); shared/local (LDS/LDL)
    // use a single 32-bit address register.
    let wide = matches!(op,
        "LDG" | "LDGX" | "LDGSTS" | "LD" | "ATOM" | "ATOMG" | "RED" | "REDG" | "LDGDEPBAR");
    let skip_rz = crate::sync_class::enabled();
    let mut out = Vec::new();
    let mut push = |r: u8| {
        if skip_rz && r == 255 { return; }
        out.push(r);
        if wide && r < if skip_rz { 254 } else { 255 } { out.push(r + 1); }
    };
    for operand in &insn.operands {
        match operand {
            Operand::Addr { base_reg: Some(r), .. } => push(*r),
            Operand::Desc { base_reg: Some(r), .. } => push(*r),
            Operand::ConstMem { base_reg: Some(r), .. } => push(*r),
            _ => {}
        }
    }
    out
}

/// GPR destinations of an instruction (R0..R254), for WAR-writer detection.
fn dest_gprs(insn: &Instruction) -> Vec<u8> {
    dest_regs(insn).into_iter()
        .filter(|(u, r)| !*u && *r < PRED_KEY)
        .map(|(_, r)| r as u8)
        .collect()
}

/// True when the kernel contains a load-address WAR: a long-latency load whose
/// address register is overwritten by a later instruction within the same basic
/// block (before the next control-flow edge). This is the pattern nvcc/ptxas
/// protect with a read-barrier; when present we reserve barriers {0,1} so
/// `assign_war_read_barriers` has slots that never alias a load write-barrier.
fn detect_load_war(insns: &[Instruction]) -> bool {
    const WINDOW: usize = 40;
    for (i, insn) in insns.iter().enumerate() {
        let addrs = load_addr_gprs(insn);
        if addrs.is_empty() { continue; }
        let end = (i + 1 + WINDOW).min(insns.len());
        for j in (i + 1)..end {
            if is_control_flow(insns[j].opcode.as_str()) { break; }
            let dsts = dest_gprs(&insns[j]);
            if addrs.iter().any(|a| dsts.contains(a)) { return true; }
        }
    }
    false
}

/// Address base registers referenced by a memory instruction's operands (the regs
/// whose VALUE forms the effective address). Used to seed the address-feeding taint.
fn mem_addr_base_regs(insn: &Instruction) -> Vec<(bool, u8)> {
    let op = insn.opcode.as_str();
    if !(is_long_latency(op) || is_store(op)) { return Vec::new(); }
    let mut out = Vec::new();
    for o in &insn.operands {
        match o {
            Operand::Addr { base_reg: Some(r), ur_reg, .. } => {
                out.push((false, *r));
                if let Some(u) = ur_reg { out.push((true, *u)); }
            }
            Operand::Addr { base_reg: None, ur_reg: Some(u), .. }
                if matches!(op, "LDL" | "STL") && *u < 255 =>
            {
                out.push((true, *u));
            }
            Operand::Desc { base_reg, ur_idx, .. } => {
                if let Some(r) = base_reg { out.push((false, *r)); }
                out.push((true, *ur_idx));
            }
            Operand::ConstMem { base_reg: Some(r), ur_reg, .. } => {
                out.push((false, *r));
                if let Some(u) = ur_reg { out.push((true, *u)); }
            }
            _ => {}
        }
    }
    out
}

/// CUBIT_SCHED2: identify loads whose *result* feeds (transitively) a memory ADDRESS —
/// i.e. a gather/scatter pointer chain (`LDS.128 → IADD.64 → LDG[Raddr]`). Such loads
/// must NOT share a (last-only) write barrier: at high occupancy variable load latency
/// (e.g. shared-mem bank conflicts) lets the consumer proceed on the batch's LAST load
/// while an earlier one is still in flight → a stale address register → OOB. ptxas gives
/// every address-feeding load its own barrier; only pure-compute loads (e.g. the PV
/// dequant `LDG.E.U8 → F2FP → HMMA`, whose data never forms an address) are batched.
///
/// Single backward pass with per-def kill (so a register reused first as an address and
/// then as load data — common in gather loops — is classified per live-range, not
/// conflated). Conservative: only the address-BASE of a memory op seeds the taint (a
/// store's DATA does not), so the output-store path does not taint the dequant loads.
fn compute_addr_feeding_cached(
    insns: &[Instruction],
    all_dests: &[Vec<(bool, u16)>],
    all_srcs: &[Vec<(bool, u16)>],
) -> Vec<bool> {
    let n = insns.len();
    let mut feeds = vec![false; n];
    let mut tg = [false; 256];
    let mut tu = [false; 256];
    for i in (0..n).rev() {
        let insn = &insns[i];
        let op = insn.opcode.as_str();
        let dests = &all_dests[i];
        let dest_tainted = dests.iter().any(|(u, r)| {
            if *u { (*r as usize) < 256 && tu[*r as usize] }
            else { (*r as usize) < 256 && tg[*r as usize] }
        });
        if dest_tainted && is_long_latency(op) && !is_store(op) {
            feeds[i] = true;
        }
        // Kill: this instruction defines its dests; taint above comes from uses above.
        for (u, r) in dests {
            if *u { if (*r as usize) < 256 { tu[*r as usize] = false; } }
            else if (*r as usize) < 256 { tg[*r as usize] = false; }
        }
        // Propagate: an instruction computing an address-feeding value taints its sources.
        if dest_tainted {
            for &(u, r) in &all_srcs[i] {
                if u { if (r as usize) < 256 { tu[r as usize] = true; } }
                else if r < PRED_KEY { tg[r as usize] = true; }
            }
        }
        // Seed: the address-base registers of a memory op carry an address.
        for (u, r) in mem_addr_base_regs(insn) {
            if u { if (r as usize) < 256 { tu[r as usize] = true; } }
            else if (r as usize) < 256 { tg[r as usize] = true; }
        }
        // Seed: a value stored to SHARED/LOCAL scratch may be re-loaded and used as a
        // gather address later (the slot/address staging pattern: QK computes pointers,
        // `STS`s them to smem, the PV phase `LDS`es them back as `LDG` bases). Taint such
        // store DATA so the load producing it isn't batched either. GLOBAL stores (`STG`)
        // are final outputs — NOT tainted (so the PV dequant loads stay batchable).
        if matches!(op, "STS" | "STSM" | "STL") {
            for &(u, r) in &all_srcs[i] {
                if u { if (r as usize) < 256 { tu[r as usize] = true; } }
                else if r < PRED_KEY { tg[r as usize] = true; }
            }
        }
    }
    feeds
}

// ── Main scheduling pass ─────────────────────────────────────────────────────

/// Full scheduling pass: register dependency tracking + multi-barrier allocation.
///
/// For each instruction (in program order):
/// 1. Compute wait_mask from source register dependencies
/// 2. Compute stall count from def-use distances (short-latency producers)
/// 3. Assign write_bar for long-latency producers
/// 4. Handle pred-only stall counts (no barrier mechanism for predicates)
///
/// When `table` is provided, per-InsKey `ctrl_class` constraints are enforced:
/// - MUFU: wait_mask not assigned (use NOP gap for dependencies)
/// - IADD3+RZ: neither wait_mask nor write_bar are assigned
///
/// Environment-free variant of [`schedule`] driven solely by [`SchedPassConfig`].
/// Never reads process environment variables or the global `DEP_LEGALISER_FOLLOWS` atomic.
pub fn schedule_with_config(
    insns: &mut [Instruction],
    table: Option<&IsaTable>,
    cfg: SchedPassConfig,
) {
    let scfg = crate::sched_config::SchedConfig {
        sched2: Some(cfg.sched2),
        sync_classes: Some(cfg.sync_classes),
        sched2_lat: (cfg.sched2 && cfg.dep_legaliser_follows).then(|| "1".to_string()),
        ..Default::default()
    };
    with_dep_legaliser_follows(cfg.dep_legaliser_follows, || {
        with_env_free_config(&scfg, || {
            schedule(insns, table);
        })
    });
}

/// Skips instructions that have user-specified control codes.
pub fn schedule(insns: &mut [Instruction], table: Option<&IsaTable>) {
    let mut st = SchedulerState::new();
    DRAIN_WORDS.with(|d| d.borrow_mut().clear());
    // The pass also accepts explicit controls supplied directly through IR,
    // without a source [CC] marker. Do not silently repair those either.
    let generated_controls: Vec<bool> = insns.iter().map(|x| {
        !x.hand_sched && x.ctrl.write_bar == 7 && x.ctrl.wait_mask == 0
            && x.ctrl.stall == 1 && x.ctrl.read_bar == 7
    }).collect();

    // Precompute per-instruction `(dest_regs, src_regs)` once for the whole scheduling pass.
    let mut all_dests: Vec<Vec<(bool, u16)>> = Vec::with_capacity(insns.len());
    let mut all_srcs: Vec<Vec<(bool, u16)>> = Vec::with_capacity(insns.len());
    for ins in insns.iter() {
        let (d, s) = dest_and_src_regs(ins);
        all_dests.push(d);
        all_srcs.push(s);
    }

    // CUBIT_SCHED2: loads whose result feeds a memory address are kept out of barrier
    // batches (one barrier each) so a gather pointer never reads a stale address at high
    // occupancy. Disable-able via CUBIT_SCHED2_ADDRBATCH=1 for A/B.
    let addr_feeding: Vec<bool> = if st.sched2
        && crate::sched_config::env_var("CUBIT_SCHED2_ADDRBATCH").as_deref() != Some("1") {
        compute_addr_feeding_cached(insns, &all_dests, &all_srcs)
    } else {
        vec![false; insns.len()]
    };

    // Reserve barrier 0 for the cooperative-MMA accumulator-store WAR read-barrier
    // when the kernel has an MMA whose accumulator (dest..dest+4) is later read by a
    // store. The unscoreboarded MMA writeback means a later MMA can overwrite the
    // accumulator before that store finishes reading it (WAR), wrong at >=2 CTAs/SM
    // (and across the loop back-edge, where a stall can't reach). main.rs sets rb=0 on
    // the store and makes each MMA input-drain wait B0; here we just keep B0 out of the
    // load write-barrier pool so the rb/wait pair is never aliased by a gather load.
    if !st.reserve_rb {
        let mma_accs: Vec<u8> = insns.iter()
            .filter(|x| is_warp_mma(x.opcode.as_str()))
            .filter_map(|x| match x.operands.first() {
                Some(Operand::Reg { num, .. }) => Some(*num),
                _ => None,
            }).collect();
        if !mma_accs.is_empty() {
            let store_reads_acc = insns.iter().any(|x| is_store(x.opcode.as_str())
                && x.operands.iter().any(|o| matches!(o,
                    Operand::Reg { num, .. } if mma_accs.iter().any(|&a| *num >= a && *num < a.saturating_add(4)))));
            // Reserving barrier 0 for the WAR rb reassigns ALL load barriers, which on the
            // fused MLA kernel only phase-shifts the separate cooperative-writeback resonance
            // (clock-pinned A/B measured WORSE). So the rb is set on the store WITHOUT a
            // global reservation (main.rs uses barrier 0, shared with loads — the drain
            // over-waits, which is safe). Reservation is opt-in for experiments only.
            let _ = store_reads_acc;
            st.reserve_war_rb = crate::sched_config::env_var("CUBIT_WAR_RESERVE").as_deref() == Some("1");
        }
    }

    // Reserve barriers {0,1} for load-address WAR read-barriers when the kernel has
    // tight load-operand reuse (a gather load whose address reg is overwritten before
    // the async memory pipe latches it). `assign_war_read_barriers` (run after this
    // pass) sets rb on those loads and waits it on the overwriting instruction.
    // Disable-able via CUBIT_LOAD_WAR_RB=0 for A/B.
    // Default reserves {0,1} for rb. Under CUBIT_SCHED2 we instead MULTIPLEX read-barriers
    // onto the full 6-barrier pool (ptxas discipline) via the liveness-aware assignment in
    // `assign_war_read_barriers`, so loads may use all 6 — reserving 2 here would starve the
    // PV-loop top (5 loads: 4×LDS.128 + LDC) and force a premature recycle → OOB at 2 CTAs/SM.
    let load_war_rb_enabled = crate::sched_config::env_var("CUBIT_LOAD_WAR_RB").as_deref() != Some("0");
    if load_war_rb_enabled && !st.sched2 && detect_load_war(insns) {
        st.rb_reserve_mask |= 0b11; // barriers 0 and 1
    }
    // Under CUBIT_SYNC_CLASSES=1, keep DEPBAR / copy-group scoreboards (e.g. SB0 for
    // LDGDEPBAR + DEPBAR.LE SB0) out of the general barrier allocator pool.
    if crate::sync_class::enabled() {
        st.rb_reserve_mask |= crate::sync_class::depbar_reserved_mask(insns);
    }

    for i in 0..insns.len() {
        let op = insns[i].opcode.as_str();
        let op_full = insns[i].opcode_full.as_str();

        // st.clock = issue clock of instruction i (= sum of stall[0..i-1])
        let issue_clock = st.clock;

        // Skip user-overridden control codes.
        // `hand_sched` (a `[CC]` prefix in source) freezes the instruction outright.
        // Otherwise: stall==1 is the default reset value, so we only skip when the
        // user has explicitly set a non-default scheduling field.
        let user_specified = insns[i].hand_sched
            || insns[i].ctrl.write_bar != 7
            || insns[i].ctrl.wait_mask != 0
            || insns[i].ctrl.stall != 1
            || insns[i].ctrl.read_bar != 7;
        if user_specified {
            // Still track register defs so downstream instructions get correct deps.
            // Order matters: clear pending for barriers this insn waits on, THEN mark
            // its own write barrier pending (a user insn may both wait and set a bar).
            st.mark_consumed(insns[i].ctrl.wait_mask);
            // Track the author's write barrier on the defs: an auto-scheduled
            // consumer of a hand-scheduled load must WAIT that barrier. Previously
            // the def was recorded barrier-less, so the consumer fell back to the
            // fixed-latency stall path — for LDC that latency was modeled as 1
            // cycle, and a consumer 1-2 instructions after a hand-prologue LDC
            // read garbage CTA-dependently under load (hardware-confirmed; the
            // measured barrier-less LDC->consumer minimum is 30 cycles on an idle
            // GPU and UNBOUNDED under load — see tools/ldc_latency_validate.py).
            let hand_bar = insns[i].ctrl.write_bar;
            let hand_bar = (hand_bar < NUM_BARRIERS as u8).then_some(hand_bar);
            record_defs_cached(&mut st, &insns[i], &all_dests[i], i, hand_bar, issue_clock);
            if insns[i].ctrl.write_bar < NUM_BARRIERS as u8 {
                st.mark_pending(insns[i].ctrl.write_bar);
            }
            st.clock += insns[i].ctrl.stall as usize;
            continue;
        }

        // MEMBAR/FENCE: clears all pending barrier deps on GPR/UReg registers.
        // After a memory barrier, all previously issued LDG/LDS/LDC results are
        // guaranteed visible.  Without this, IADD3+RZ instructions (which cannot
        // encode wait_mask due to a hardware constraint) would get an inflated
        // LONG_LATENCY_ESTIMATE stall for every LDG-sourced register they read.
        if matches!(op, "MEMBAR" | "FENCE") {
            for d in st.gpr_defs.iter_mut().chain(st.ureg_defs.iter_mut()).flatten() {
                if d.barrier.is_some() {
                    d.barrier = None; // barrier satisfied by MEMBAR
                }
            }
            // Also release all barriers: reset age and clear pending consumers, so
            // subsequent loads see them as truly free (MEMBAR drained everything).
            st.barrier_age = [0; NUM_BARRIERS];
            st.barrier_pending = 0;
        }

        // Phase 1: compute wait_mask and stall from source dependencies.
        // Uses clock-based distance (not instruction-index distance) to correctly
        // handle interleaved chains where intermediate instructions have stall > 1.
        let mut wait_mask: u8 = 0;
        let mut min_stall: u8 = 1; // nvcc uses 0-2; dep tracking adds more when needed
        let can_wait  = insn_can_set_wait_mask(&insns[i], table);
        let can_write = insn_can_set_write_bar(&insns[i], table);

        let srcs = &all_srcs[i];
        for (is_uniform, reg) in srcs {
            let def = if *is_uniform {
                st.ureg_defs.get(*reg as usize).and_then(|d| d.as_ref())
            } else if *reg >= PRED_KEY {
                // Predicate register — stall only, no barrier
                if let Some(pdef) = st.pred_defs.get((*reg - PRED_KEY) as usize).and_then(|d| d.as_ref()) {
                    let clock_dist = issue_clock.saturating_sub(pdef.clock);
                    let lat = if pdef.is_carry {
                        // Carry pred → @P BRA needs extra cycles (branch pred pipeline)
                        if is_control_flow(op) {
                            LATENCY_CARRY_PRED_BRANCH as usize
                        } else {
                            LATENCY_ALU as usize
                        }
                    } else {
                        LATENCY_PRED as usize
                    };
                    // CUBIT_SCHED2 (RULE 1): the predicate RAW stall is charged to the
                    // gap BEFORE this consumer (= the previous instruction's look-ahead
                    // deficit), not to the consumer itself. Skip here under stage-3.
                    if !st.stage3 && clock_dist < lat {
                        min_stall = min_stall.max((lat - clock_dist) as u8);
                    }
                }
                continue;
            } else {
                st.gpr_defs.get(*reg as usize).and_then(|d| d.as_ref())
            };

            if let Some(def) = def {
                if let Some(b) = def.barrier {
                    if can_wait {
                        wait_mask |= 1 << b;
                    } else {
                        let clock_dist = issue_clock.saturating_sub(def.clock);
                        const LONG_LATENCY_ESTIMATE: usize = 16;
                        if clock_dist < LONG_LATENCY_ESTIMATE {
                            min_stall = min_stall.max((LONG_LATENCY_ESTIMATE - clock_dist) as u8);
                        }
                    }
                } else if !st.stage3 {
                    let clock_dist = issue_clock.saturating_sub(def.clock);
                    let def_op = insns[def.insn_idx].opcode.as_str();
                    let lat = base_latency(def_op) as usize;
                    if clock_dist < lat {
                        // Tungsten adds +2 margin for SM120 ALU pipeline
                        let need = (lat - clock_dist).min(15);
                        min_stall = min_stall.max(need as u8);
                    }
                }
                // CUBIT_SCHED2 (RULE 1): a fixed-latency producer's RAW stall is charged
                // to the gap BEFORE its consumer (the look-ahead deficit applied to the
                // previous instruction), NOT to the consumer here — see sched2_raw_deficit.
            }
        }

        // Phase 1b: WAW (write-after-write) dependencies.
        // If this instruction writes a register that a pending long-latency
        // producer also writes, we must wait for the producer to complete.
        // Otherwise our write lands first and the late producer overwrites it.
        // Example: LDC.64 R2 writes R2:R3, then MOV R3 writes R3 — without
        // WAW check, LDC.64's late writeback overwrites MOV's R3 value.
        {
            let dsts = &all_dests[i];
            for (is_uniform, reg) in dsts {
                let def = if *is_uniform {
                    st.ureg_defs.get(*reg as usize).and_then(|d| d.as_ref())
                } else if *reg < PRED_KEY {
                    st.gpr_defs.get(*reg as usize).and_then(|d| d.as_ref())
                } else {
                    None
                };
                if let Some(def) = def {
                    if let Some(b) = def.barrier {
                        if can_wait {
                            wait_mask |= 1 << b;
                        } else {
                            let clock_dist = issue_clock.saturating_sub(def.clock);
                            const LONG_LATENCY_ESTIMATE: usize = 16;
                            if clock_dist < LONG_LATENCY_ESTIMATE {
                                min_stall = min_stall.max((LONG_LATENCY_ESTIMATE - clock_dist) as u8);
                            }
                        }
                    }
                }
            }
        }

        // CUBIT_SCHED2: an instruction that waits the currently open load-batch barrier
        // is that batch's consumer — close the batch so the next load opens a fresh
        // (counting) barrier instead of piling onto an already-consumed one.
        if st.sched2 {
            if let Some(b) = st.current_load_barrier {
                if (wait_mask & (1 << b)) != 0 {
                    st.current_load_barrier = None;
                    st.current_batch_count = 0;
                    st.current_batch_kind = 0;
                    st.current_batch_insns.clear();
                }
            }
        }

        // Phase 2: apply scheduling
        insns[i].ctrl.wait_mask = wait_mask;
        insns[i].ctrl.stall = min_stall;
        // the stall the instruction's own sources ask for (before the per-class producer stalls)
        let phase1_stall = min_stall;

        // Tungsten per-class constraints:
        // IADD3: stall 1-3 hardware forbidden; with wait_mask: min stall=5
        // CUBIT_SCHED2: ptxas freely uses IADD3 S01-S03 (corpus + gt), so this
        // "1-3 forbidden" bump is disabled under sched2 (it over-stalls IADD3).
        if matches!(op, "IADD3" | "UIADD3") && !st.stage3 {
            if insns[i].ctrl.stall >= 1 && insns[i].ctrl.stall <= 3 {
                insns[i].ctrl.stall = 4;
            }
            if wait_mask != 0 && insns[i].ctrl.stall < 5 {
                insns[i].ctrl.stall = 5;
            }
        }

        // QMMA: SM120 warp-cooperative mode requires:
        // - No write_bar (already excluded from needs_write_bar)
        // - stall >= 11 (matching nvcc behavior for accumulation pipeline)
        // - yield = true (let other warps run during accumulation)
        //
        // wait_mask is computed normally (for LDG/LDC/S2R deps) but MUST NOT
        // remain on the QMMA instruction itself (each bit halves K-accumulation).
        // The main.rs drain pass moves it to a preceding UIADD3 URZ.
        if is_warp_mma(op) {
            // The MMA's own stall must stay ~11 (nvcc value): the @!UPT writeback drains
            // (inserted in main.rs) must fire within a short window after the MMA, so
            // a larger stall pushes them out of the window and the cooperative
            // writeback is never forced. Full accumulator commit is covered by the drain
            // stalls AFTER the MMA, not by inflating the MMA stall here.
            //
            // CUBIT_SCHED2: ptxas runs the cooperative HMMA TIGHT (S01) — it waits its input
            // barrier directly and settles the writeback on the FOLLOWING instruction
            // (`NOP S13`, applied in main.rs). Don't inflate the MMA's own stall here.
            if st.sched2 {
                insns[i].ctrl.stall = insns[i].ctrl.stall.max(1);
            } else {
                insns[i].ctrl.stall = insns[i].ctrl.stall.max(11);
            }
            insns[i].ctrl.yield_flag = true;
            insns[i].ctrl.write_bar = 7; // SM120 ignores write_bar on warp MMA (QMMA/HMMA/…)
            // wait_mask is LEFT IN PLACE for main.rs drain pass to extract and move
        }

        // Memory loads: yield to allow warp switching during memory access.
        // stall=4 matches nvcc behavior: gives memory subsystem time to queue
        // requests before issuing next instruction from same warp.
        // CUBIT_SCHED2: ptxas does NOT blanket-stall every load by 4 — it spaces only
        // CONSECUTIVE same-pipe loads (memory issue throughput) and lets isolated loads
        // run at S01. That spacing + the load yield are applied in the stage-3 end-block.
        if is_long_latency(op) && !is_store(op) {
            if !st.stage3 || st.yield_loads {
                insns[i].ctrl.yield_flag = true;
            }
            // Memory-issue / address-WAR margin (delays the overwriter so the load latches
            // its address). ptxas uses a read-barrier; cubit's rb pass does not cover every
            // case, so the 4-cycle margin is kept for GPU correctness (drop via NOMEMSTALL).
            if !st.stage3 || st.mem_war_stall {
                insns[i].ctrl.stall = insns[i].ctrl.stall.max(4);
            }
            // A load whose result is loop-carried (read by the next iteration across the
            // back-edge, e.g. a gather load feeding the loop-guard compare) must be more
            // retired before the back-edge; the default 4 is too short at high occupancy
            // (>1 CTA/SM). (Root-caused by stall minimisation vs ptxas at 4-CTA.)
            // CUBIT_SCHED2: kept as a WAR-protection stall (ptxas uses a read-barrier; the
            // diff cost is small — only loop-carried gather loads). Drop with NOMEMSTALL.
            // CUBIT_SYNC_CLASSES: not there -- the heuristic reads loops off the text (every
            // backward branch a back-edge), so on nvcc's layout, where the out-of-line slow
            // paths return backwards, it holds half the loads of a hot loop at S10; the
            // allocator's scans run on the control-flow graph under the switch and the next
            // iteration's reader waits the load's barrier.
            if (!st.stage3 || st.mem_war_stall)
                && !crate::sync_class::enabled()
                && load_result_loop_carried(insns, i)
                && crate::sched_config::env_var("CUBIT_FIX_LOAD").as_deref() != Some("0") {
                insns[i].ctrl.stall = insns[i].ctrl.stall.max(LOAD_LOOPCARRY_STALL);
            }
        }

        // Stores latch their address+data operands a few cycles AFTER issue (the
        // memory pipe reads them post-issue), but the scheduler tracks no WAR
        // (write-after-read) hazard. A following instruction that overwrites a
        // store source register — e.g. `IADD.64 Raddr` bumping the store address
        // in a pointer-walk loop, or `MOV Rdata, RZ` re-zeroing an accumulator —
        // would clobber it before the store consumes it (store writes to the
        // wrong address / stores stale data). Hold the next instruction off with
        // a producer-side stall so the store finishes reading its operands.
        // CUBIT_SCHED2: ptxas keeps store stalls small (S01-S04) and protects the
        // operand-latch WAR with a READ-BARRIER (assign_war_read_barriers), not a big
        // producer stall. The store→store issue spacing is applied in the end-block.
        if is_store(op) {
            // Store-operand latch WAR margin (delays the overwriter so the store reads its
            // intended address+data). ptxas uses a read-barrier; kept as a stall for cubit's
            // partial rb coverage (drop via NOMEMSTALL to study the pure ptxas-style schedule).
            if !st.stage3 || st.mem_war_stall {
                insns[i].ctrl.stall = insns[i].ctrl.stall.max(STORE_OPERAND_READ_STALL);
            }
            // A store right before a loop back-edge has its async operand latch racing
            // the next iteration's overwrite of the same registers (e.g. the cooperative
            // MMA accumulator). The few-cycle default is too short across the back-edge;
            // use the full operand-latch latency. (Root-caused by stall minimisation vs
            // ptxas on the fused PV loop: STG.E.128 reading the accumulator needed 9.)
            // CUBIT_SCHED2: kept as a WAR-protection stall (small diff cost). Drop with
            // NOMEMSTALL to study the pure ptxas-style schedule.
            if (!st.stage3 || st.mem_war_stall)
                && store_precedes_backedge(insns, i)
                && crate::sched_config::env_var("CUBIT_FIX_STORE").as_deref() != Some("0") {
                insns[i].ctrl.stall = insns[i].ctrl.stall.max(STORE_LATCH);
            }
        }

        // ISETP: stall capped at 7 (opex_8 table restriction from tungsten)
        // CUBIT_SCHED2: the predicate latency is charged to the pre-consumer gap
        // (RULE 1), so the SETP itself is NOT force-stalled/capped here.
        if matches!(op, "ISETP" | "FSETP" | "DSETP" | "UISETP") && !st.stage3 {
            insns[i].ctrl.stall = insns[i].ctrl.stall.min(7);
        }

        if is_pred_writer(op) && !st.stage3 {
            // SM120, measured (tools/predguard_validate.py + sass/predguard_test.sass):
            // the YIELD flag forfeits the stall's latency guarantee for a @P-guard
            // consumer at multi-warp occupancy — `ISETP ... S15+Y` still delivers a
            // STALE predicate to a following `@P` instruction at 8 warps, while a
            // yield-free S13 is always sufficient (1 and 8 warps). A stale guard is
            // catastrophic and environment-dependent: predicate registers are NOT
            // cleared between launches, so the consumer executes under the PREVIOUS
            // kernel's leftover predicate. (Root cause of the warm-context mw8 bug:
            // the slot-clamp `@P1 MOV R22, RZ` fired with leftover P1=true after
            // torch/cuBLAS kernels ran, sending every first-tile QK gather to slot 0;
            // cold contexts pass only because leftover P1 happens to be false.)
            // Vector predicate writers therefore issue YIELD-FREE; the uniform
            // datapath writers (UISETP -> BRA.U loop guards) keep the yield — they
            // are modeled separately (LATENCY_PRED_BRANCH) and extensively validated.
            insns[i].ctrl.yield_flag =
                matches!(op, "UISETP" | "UFSETP" | "UPLOP3" | "UIMNMX" | "UVIMNMX");
        }
        if is_any_carry_pred_writer(op_full) && !st.stage3 {
            insns[i].ctrl.stall = insns[i].ctrl.stall.max(LATENCY_ALU + 1);
        }
        if is_control_flow(op) && !st.stage3 {
            insns[i].ctrl.stall = insns[i].ctrl.stall.max(LATENCY_CTRL);
        }
        // BUG-479: `BAR.SYNC` / `BAR.RED` block *deferred* — the warp keeps issuing for a
        // few cycles after the barrier instruction, and a shared-memory access issued
        // within 5 cycles of it slips past the barrier. Silicon (sm120, sparse-MLA
        // softmax: cross-warp max/sum reduction `STS; BAR.SYNC; LDS x8`): S01..S05 on the
        // BAR -> nondeterministic stale LDS values (wrong output in ~40 % of the tokens),
        // S06 -> bit-exact. ptxas never goes below 6 cycles between a BAR.SYNC and the next
        // shared-memory instruction (`BAR.SYNC ... S06` before an LDS, or S01 followed by a
        // non-memory S05). The floor is applied to every BAR form; the encoder re-injects
        // the scheduler's stall for barrier-class instructions (main.rs, static-ctrl
        // reinject), so this reaches the bytes in the default path as well.
        if op == "BAR"
            && !(dep_lat_active()
                && insns[i].opcode_full == "BAR.SYNC.DEFER_BLOCKING"
                && !bar_sync_gpr_operands(&insns[i]).is_empty())
        {
            insns[i].ctrl.stall = insns[i].ctrl.stall.max(LATENCY_BAR_SYNC);
        }

        // Producer-side stall for multi-cycle ALU without write barriers.
        // nvcc uses stall-based synchronization (not barriers) for ALU results:
        //   IMAD.WIDE → stall=6 (LATENCY_FMA+1), MUFU → stall based on latency
        // The +1 margin matches nvcc behavior and covers pipeline forwarding delay.
        // CUBIT_SCHED2 (RULE 1): DON'T put the full latency on the producer — that is
        // exactly cubit's over-stall bug (S05 where ptxas uses S01). The latency is
        // charged to the gap before the consumer via the look-ahead deficit instead.
        if !st.stage3
            && !insn_needs_write_bar(&insns[i], table, st.sched2) && !is_store(op) && !is_control_flow(op) {
            let lat = base_latency(op);
            if lat > 1 {
                let s = ((lat as u16) + 1).min(15) as u8;
                insns[i].ctrl.stall = insns[i].ctrl.stall.max(s);
            }
        }
        if matches!(op, "ISETP" | "FSETP" | "DSETP" | "UISETP") && !st.stage3 {
            insns[i].ctrl.stall = insns[i].ctrl.stall.max(LATENCY_PRED);
            // A predicate consumed FIRST by a branch (loop-guard compare) needs only the
            // branch-resolve latency (~9), not the full register-predicate forwarding
            // latency (13/14). Over-stalling the loop-guard compare lengthens every
            // iteration and desynchronises the timing-based cooperative-MMA writeback,
            // corrupting the fused PV result. (Root-caused by stall minimisation vs ptxas.)
            if pred_feeds_branch(insns, i)
                && crate::sched_config::env_var("CUBIT_FIX_PRED").as_deref() != Some("0") {
                insns[i].ctrl.stall = LATENCY_PRED_BRANCH;
            }
        }

        // Retroactive stall correction for carry pred → conditional branch.
        // BRA is fully static → encoder ignores scheduling pass stall.
        // Increase preceding instruction's stall for carry preds (IADD3→@P BRA).
        // Non-carry preds (ISETP→@P BRA) are handled by the manual drain in SASS
        // which provides enough delay via barrier waits.
        // CUBIT_SCHED2 (RULE 1): the carry-pred → branch latency is charged to the
        // pre-branch gap by the look-ahead deficit, so skip the retroactive bump.
        if is_control_flow(op) && !st.stage3 {
            if let Some(g) = &insns[i].guard {
                if !g.uniform && g.pred < 7 {
                    if let Some(pdef) = st.pred_defs.get(g.pred as usize).and_then(|d| d.as_ref()) {
                        if pdef.is_carry {
                            let need_t = pdef.clock + LATENCY_CARRY_PRED_BRANCH as usize;
                            if issue_clock < need_t {
                                let deficit = need_t - issue_clock;
                                if i > 0 {
                                    let prev_user_specified = insns[i-1].ctrl.write_bar != 7
                                        || insns[i-1].ctrl.wait_mask != 0
                                        || insns[i-1].ctrl.read_bar != 7;
                                    if !prev_user_specified {
                                        insns[i-1].ctrl.stall += deficit as u8;
                                    }
                                }
                                st.clock = need_t;
                            }
                        }
                    }
                }
            }
        }

        // Phase 3: assign write_bar — with barrier batching.
        let mut assigned_barrier: Option<u8> = None;
        let is_load = insn_needs_write_bar(&insns[i], table, st.sched2) && can_write;
        // REDUX/SHFL (warp reduction / cross-lane shuffle) are NOT batchable async ops
        // like LDG: multiple sharing one write barrier is illegal on SM120. Force a
        // fresh barrier per op and don't let it join or extend a load batch.
        // CUBIT_SCHED2: the learned non-load variable-latency producers (S2UR/B2R/MUFU/
        // F2I/I2F/FLO/POPC) likewise get their OWN barrier — they are not memory loads and
        // must not share a counting load batch (ptxas gives each its own scoreboard).
        let no_batch = op == "REDUX" || op == "SHFL" || op == "FCHK"
            || (st.sched2 && is_variable_latency_sched2(op));
        if !is_load || no_batch {
            st.current_load_barrier = None;
            st.current_batch_count = 0;
            st.current_batch_kind = 0;
            st.current_batch_insns.clear();
        }
        if is_load && st.sched2 && !no_batch {
            // CUBIT_SCHED2: ptxas-like barrier batching. Consecutive loads of the same
            // memory class AND pairwise `same_completion_class` (same opcode, width, and
            // `< 0x80` cache-line proximity) share ONE counting write barrier; the consumer
            // waits it once (drains the whole group). The batch was already closed above if a
            // consumer waited it; a class or cache-line change also starts a fresh barrier.
            let kind = load_kind_sched2(op);
            // Experiment knob: CUBIT_SCHED2_NOGBATCH disables batching of global/variable
            // loads (kind 1), giving each its own barrier (A/B for the last-only question).
            let no_gbatch = kind == 1 && crate::sched_config::env_var("CUBIT_SCHED2_NOGBATCH").is_some();
            // Address-feeding loads never join a batch (own barrier — see compute_addr_feeding).
            // Such a load also doesn't anchor a batch the next load could join.
            let solo = addr_feeding[i];
            // Under CUBIT_SYNC_CLASSES=1, enforce pairwise `same_completion_class` inside
            // `schedule()` itself (for standalone `schedule_with_config` callers). On the legacy
            // default path (`!sync_class::enabled()`), `reallocate_barriers()` immediately
            // replaces all barriers with unconditional pairwise `same_completion_class` grouping,
            // so keeping `schedule()`'s legacy batching avoids stamping spurious `S08` text-order
            // recycle-drain stalls onto non-draining loads (`sync_classes::the_default_path_is_byte_for_byte`).
            let same_class = !crate::sync_class::enabled()
                || (!st.current_batch_insns.is_empty()
                    && st
                        .current_batch_insns
                        .iter()
                        .all(|&prev| same_completion_class(&insns[prev], &insns[i])));
            let reuse = st.current_load_barrier.is_some()
                && st.current_batch_kind == kind
                && st.current_batch_count < SCHED2_MAX_BATCH
                && !no_gbatch
                && !solo
                && same_class;
            let b = if reuse {
                st.current_batch_count += 1;
                st.current_batch_insns.push(i);
                st.current_load_barrier.unwrap()
            } else {
                let nb = st.alloc_barrier();
                // Only fires if every barrier is still pending (budget exhausted) — with
                // batching this is rare; keep the drain for safety on pathological inputs.
                if st.pending_drain != 0 {
                    insns[i].ctrl.wait_mask |= st.pending_drain;
                    st.pending_drain = 0;
                    // (CUBIT_SYNC_CLASSES: this pass's barriers are re-derived on the control-flow
                    // graph by `reallocate_barriers`; the drain's retirement stall of its text-order
                    // allocation would stay behind as eight idle cycles on a load that drains nothing.
                    // CUBIT_SCHED2_MEMSTALL=table: the stall is written under its name -- `CUBIT_RECYCLE_DRAIN`,
                    // the knob of the default scheduler's drain below -- and judged again behind the
                    // allocator: `settle_recycle_drains` keeps it only where the final allocation sets a
                    // barrier with producers in flight that are not a measured set)
                    if !crate::sync_class::enabled() {
                        let drain = if st.mem_table { st.recycle_drain } else { 8 };
                        let base = insns[i].ctrl.stall;
                        insns[i].ctrl.stall = insns[i].ctrl.stall.max(drain);
                        if st.mem_table && insns[i].ctrl.stall != base {
                            // judged again on the final allocation: `settle_recycle_drains`
                            let ordinal = insns[..i].iter().filter(|x| same_word(x, &insns[i])).count();
                            DRAIN_WORDS.with(|d| d.borrow_mut().push((insns[i].clone(), ordinal, base, insns[i].ctrl.stall)));
                        }
                    }
                }
                st.current_load_barrier = Some(nb);
                st.current_batch_kind = kind;
                st.current_batch_count = 1;
                st.current_batch_insns.clear();
                st.current_batch_insns.push(i);
                nb
            };
            insns[i].ctrl.write_bar = b;
            assigned_barrier = Some(b);
            if st.reserve_rb && can_write {
                insns[i].ctrl.read_bar = 0;
            }
            // A solo (address-feeding) load must not anchor a batch for the following load.
            if solo {
                st.current_load_barrier = None;
                st.current_batch_count = 0;
                st.current_batch_kind = 0;
                st.current_batch_insns.clear();
            }
        } else if is_load {
            // SM120 write barriers are LAST-ONLY (not counting): if N in-flight loads share
            // one write barrier, the barrier only tracks the most-recently-issued load. At
            // high occupancy (>1 CTA/SM) loads complete out of order, so a consumer waiting
            // the shared barrier can proceed while an *earlier* batched load is still in
            // flight -> stale read -> wrong result / bad address (OOB). nvcc never shares a
            // barrier among independently-consumed loads; it uses one barrier per in-flight
            // load (max 6) and recycles via drains. Default to that (batch=1). The env knob
            // is retained for experiments only; >1 is UNSAFE on SM120 at multi-CTA occupancy.
            let max_batch: u8 = crate::sched_config::env_var("CUBIT_MAX_BATCH")
                .and_then(|s| s.parse().ok()).unwrap_or(1);
            // Recycle drain: Finding 1 — a barrier-drain (wait_mask set) needs a stall for the
            // displaced producer to retire at high occupancy (>1 CTA/SM); without it a recycled
            // wbar slot's previous load isn't retired -> stale read at 2 CTAs/SM. The wait_mask
            // is the correctness part; this stall is the retirement margin. 8 is the largest
            // value that still retires the 2-CTA case (validated on mla_decode_cache @ 2-CTA)
            // WITHOUT over-stalling single-warp cooperative-MMA kernels — a drain of 12 sits in
            // the pre-MMA load window and desynchronises the timing-based cooperative writeback
            // (corrupts pv_cache: O = half/zero). Tunable for experiments.
            let recycle_drain: u8 = crate::sched_config::env_var("CUBIT_RECYCLE_DRAIN")
                .and_then(|s| s.parse().ok()).unwrap_or(8);
            let record_shfl_mufu = st.mem_table
                && !sm10x_mode_a_default(table)
                && matches!(insns[i].opcode.as_str(), "SHFL" | "MUFU")
                && settle_shfl_mufu_request().unwrap_or(false);
            let needs_new = st.current_load_barrier.is_none() || st.current_batch_count >= max_batch;
            let b = if needs_new {
                let b = st.alloc_barrier();
                if st.pending_drain != 0 {
                    insns[i].ctrl.wait_mask |= st.pending_drain;
                    st.pending_drain = 0;
                    if !sm10x_mode_a_default(table) {
                        let base = insns[i].ctrl.stall;
                        insns[i].ctrl.stall = insns[i].ctrl.stall.max(recycle_drain);
                        if record_shfl_mufu && insns[i].ctrl.stall != base {
                            let ordinal = insns[..i].iter().filter(|x| same_word(x, &insns[i])).count();
                            DRAIN_WORDS.with(|d| d.borrow_mut().push((insns[i].clone(), ordinal, base, insns[i].ctrl.stall)));
                        }
                    }
                }
                st.current_load_barrier = Some(b); st.current_batch_count = 1; b
            } else {
                if st.pending_drain != 0 {
                    insns[i].ctrl.wait_mask |= st.pending_drain;
                    st.pending_drain = 0;
                    if !sm10x_mode_a_default(table) {
                        let base = insns[i].ctrl.stall;
                        insns[i].ctrl.stall = insns[i].ctrl.stall.max(recycle_drain);
                        if record_shfl_mufu && insns[i].ctrl.stall != base {
                            let ordinal = insns[..i].iter().filter(|x| same_word(x, &insns[i])).count();
                            DRAIN_WORDS.with(|d| d.borrow_mut().push((insns[i].clone(), ordinal, base, insns[i].ctrl.stall)));
                        }
                    }
                }
                st.current_batch_count += 1; st.current_load_barrier.unwrap()
            };
            insns[i].ctrl.write_bar = b;
            assigned_barrier = Some(b);
            // nvcc-style: set a read-barrier on the load (address-operand WAR), on the
            // reserved barrier 0. Experimental (CUBIT_GATHER_RDBAR).
            if st.reserve_rb && can_write {
                insns[i].ctrl.read_bar = 0;
            }
            if no_batch { st.current_load_barrier = None; st.current_batch_count = 0; }
        }

        // Phase 4: drain all outstanding barriers before kernel exit.
        //
        // EXIT is static-ctrl — it CANNOT encode wait_mask (the encoder uses
        // epoch_upper32_static which discards scheduling fields).  Apply the
        // drain to the LAST non-static instruction before EXIT instead.
        //
        // Only drain barriers that are still pending (not yet consumed) and
        // skip any barrier owned by the drain target instruction itself
        // (waiting for your own write_bar would deadlock the warp).
        if matches!(op, "EXIT" | "RET") {
            let mut exit_wait: u8 = 0;
            for b in 0..NUM_BARRIERS {
                if st.barrier_age[b] > 0 && (st.barrier_pending & (1 << b)) != 0 {
                    exit_wait |= 1 << b;
                }
            }
            if exit_wait != 0 {
                for j in (0..i).rev() {
                    if insn_can_set_wait_mask(&insns[j], table) {
                        // Don't wait for our own write barrier
                        let own_bar = insns[j].ctrl.write_bar;
                        let safe_wait = if own_bar < NUM_BARRIERS as u8 {
                            exit_wait & !(1u8 << own_bar)
                        } else {
                            exit_wait
                        };
                        if safe_wait != 0 {
                            insns[j].ctrl.wait_mask |= safe_wait;
                            break;
                        }
                        // If nothing safe to drain here, try earlier instruction
                    }
                }
            }
        }

        // Phase 5: drain active barriers on backward branches (loop back-edges).
        // When a BRA jumps backwards (loop iteration), any barriers set within
        // the loop body must be drained before the next iteration's LDGs reuse
        // the same barrier slots. Without this drain, LDG data from the previous
        // iteration leaks into the next iteration's QMMA reads.
        //
        // Fix: set wait_mask on the backward BRA itself to drain all active barriers.
        // Previous attempt (on ISETP) failed due to stall cap; BRA has no such limit.
        if is_control_flow(op) {
            // Detect backward branch: target address < current address.
            // During scheduling, addr may not be assigned yet (== 0).
            // Use instruction index as fallback: addr = index * 16.
            let my_addr = if insns[i].addr > 0 { insns[i].addr } else { (i * 16) as u32 };
            if let Some(target) = insns[i].operands.iter().find_map(|o| {
                match o {
                    crate::ir::Operand::Imm32(v) => Some(*v as u32),
                    crate::ir::Operand::BranchTarget(a) => Some(*a),
                    _ => None,
                }
            }) {
                if target < my_addr {
                    // Backward branch — drain all barriers that still have a pending
                    // consumer (their producer's result hasn't been waited on yet) so
                    // the next iteration's loads don't reuse a still-in-flight slot.
                    let mut drain: u8 = 0;
                    for b in 0..NUM_BARRIERS {
                        if st.barrier_age[b] > 0 && (st.barrier_pending & (1 << b)) != 0 {
                            drain |= 1 << b;
                        }
                    }
                    // Don't wait for own write barrier
                    if insns[i].ctrl.write_bar < NUM_BARRIERS as u8 {
                        drain &= !(1u8 << insns[i].ctrl.write_bar);
                    }
                    if drain != 0 {
                        insns[i].ctrl.wait_mask |= drain;
                    }
                }
            }
        }

        // Update pending-consumer state. Clear pending for every barrier this insn
        // waited on (their producers are now drained), THEN re-assert pending for the
        // barrier this insn itself just allocated. The ordering is essential for a
        // self-draining reuse (write_bar == a waited bar): the wait drained the OLD
        // producer, but the barrier must stay pending for the NEW one.
        st.mark_consumed(insns[i].ctrl.wait_mask);
        if let Some(b) = assigned_barrier {
            st.mark_pending(b);
        }

        // Record definitions
        record_defs_cached(&mut st, &insns[i], &all_dests[i], i, assigned_barrier, issue_clock);

        // ── CUBIT_SCHED2 stage-3 rules: stall placement (1), branch (3), yield (2) ──
        let mut spaced_compute = false;
        if st.stage3 {
            if is_control_flow(op) {
                // RULE 3: branch / back-edge settle stall (overrides the baseline).
                if let Some(s) = sched2_branch_stall(insns, i, mma_ptxas_enabled(table)) {
                    insns[i].ctrl.stall = s;
                }
            } else {
                // RULE 1: charge the binding RAW latency to the gap BEFORE the next
                // instruction (the deficit), now that i (and all prior) are recorded.
                let deficit = if st.dep_lat || i + 1 >= insns.len() {
                    0
                } else {
                    sched2_raw_deficit_cached(insns, &st, i + 1, &all_srcs[i + 1], issue_clock)
                };
                let mut s = insns[i].ctrl.stall.max(deficit).max(1);
                // Issue-throughput spacing: consecutive same-pipe ops (global/shared
                // memory, IMAD.WIDE) are spaced regardless of data deps.
                if i + 1 < insns.len() {
                    if let (Some((p0, sp)), Some((p1, _))) =
                        (issue_pipe(&insns[i]), issue_pipe(&insns[i + 1])) {
                        if p0 == p1 {
                            s = s.max(sp);
                            // A COMPUTE-throughput stall (IMAD.WIDE, pipe 3) holds the warp
                            // on a busy ALU pipe → ptxas clears Y. (A MEMORY-throughput stall,
                            // pipes 1/2, keeps Y=1 — the warp yields during memory latency.)
                            if p0 == 3 { spaced_compute = true; }
                        }
                    }
                }
                // 64-bit integer ALU (IADD.64 / IADD3.64) occupies 2 issue slots.
                if matches!(op, "IADD" | "IADD3") && insns[i].opcode_full.contains(".64") {
                    s = s.max(2);
                }
                insns[i].ctrl.stall = s;
            }
            // RULE 2: yield bit.  Compact rule (prompt):
            //   Y=0 if stall==0 OR stall>=12 OR (next-dep AND stall>=4); else Y=1.
            // Refinement (default; report 2a/2b/2c): loads (write-barrier producers) and
            // branches keep Y=1; a non-load non-branch ALU also clears Y at the "settle"
            // stalls {3,4,5,7,9} (where ptxas holds the warp even with no i+1 dependence).
            if !st.no_yield {
                let s = insns[i].ctrl.stall;
                let next_dep = i + 1 < insns.len()
                    && sched2_next_insn_depends_cached(&all_dests[i], &all_srcs[i + 1]);
                let mut clear = s == 0 || s >= 12 || (next_dep && s >= 4) || spaced_compute;
                if st.yield_lut {
                    let wb = assigned_barrier.is_some()
                        || insns[i].ctrl.write_bar < NUM_BARRIERS as u8;
                    if !wb && !is_control_flow(op) && matches!(s, 3 | 4 | 5 | 7 | 9) {
                        clear = true;
                    }
                }
                insns[i].ctrl.yield_flag = !clear;
            }
        }

        // CUBIT_SYNC_CLASSES: a synchronisation word's stall is its class's issue floor -- not an
        // ALU latency. Under the stage-3 rules it keeps what the next instruction's fixed-latency
        // sources charged to it (the look-ahead deficit); in the default model what its own
        // sources asked for.
        if crate::sync_class::enabled() {
            let is_sm10x = table.is_some_and(|t| matches!(t.target_sm(), 100 | 103));
            if let Some(c) = crate::sync_class::classify(&insns[i]) {
                let utmaldg_10x = is_sm10x && insns[i].opcode == "UTMALDG";
                let floor = if utmaldg_10x {
                    // sm_103a/sm_100a: UTMALDG issues at S02:Y (ptxas 13.3); SM120 stays S12:-.
                    2
                } else {
                    crate::sync_class::stall_of(insns, i, &c)
                };
                let carried = if st.stage3 { insns[i].ctrl.stall } else { phase1_stall };
                // (a never-executed pad carries nothing of its opcode's class: the legaliser
                // adds what the instruction behind it needs)
                let s = if crate::sync_class::never_executes(&insns[i]) {
                    floor
                } else if floor == 0 && carried <= 1 {
                    0
                } else {
                    carried.max(floor)
                };
                insns[i].ctrl.stall = s;
                let y_allowed = c.yield_flag || utmaldg_10x;
                insns[i].ctrl.yield_flag = y_allowed && s != 0 && s < 12;
            } else if crate::sync_class::is_unlisted_transfer(&insns[i]) {
                // a register-indirect branch is a branch: S05 with yield (ptxas: 58 of 58 `BRX`)
                insns[i].ctrl.stall = insns[i].ctrl.stall.max(crate::sync_class::TRANSFER_STALL);
                insns[i].ctrl.yield_flag = insns[i].ctrl.stall < 12;
            } else if !st.dep_lat && insns.get(i + 1).is_some_and(|w| crate::sync_class::is_settle_word(w) && w.opcode != "BRA")
                && !is_control_flow(op) && !insn_is_store(&insns[i], table)
            {
                // without the latency legaliser: the instruction in front of a reconvergence point /
                // a dispatch carries what has to land (ptxas: S07 in front of BSYNC / CALL, S04 in
                // front of BRX); with the legaliser the distances hold on every path
                let dests = &all_dests[i];
                let what = if is_warp_mma(op) {
                    crate::sync_class::Landing::Mma
                } else if dests.iter().all(|(u, k)| if *u { *k >= UPRED_KEY } else { *k >= PRED_KEY }) {
                    crate::sync_class::Landing::Predicate
                } else {
                    crate::sync_class::Landing::Register
                };
                if let Some(l) = crate::sync_class::settle_need(&insns[i + 1], what).filter(|_| !dests.is_empty()) {
                    if !insn_needs_write_bar(&insns[i], table, true) && insns[i].ctrl.stall < l.min(15) {
                        insns[i].ctrl.stall = l.min(15);
                        insns[i].ctrl.yield_flag = false; // ptxas: `[-:S07]`
                    }
                }
            } else if crate::sync_class::enters_collective(insns, i) {
                // nothing is in flight when the warp's mask changes (ptxas: S07, no yield)
                insns[i].ctrl.stall = insns[i].ctrl.stall.max(crate::sync_class::COLLECTIVE_ENTRY_STALL);
                insns[i].ctrl.yield_flag = false;
            } else if is_sm10x && insns.get(i + 1).is_some_and(|w| w.opcode == "USETMAXREG") {
                // sm_10x ptxas places S08 no-Y immediately before USETMAXREG.{DEALLOC,TRY_ALLOC}.
                insns[i].ctrl.stall = insns[i].ctrl.stall.max(8);
                insns[i].ctrl.yield_flag = false;
            } else if crate::sync_class::collective_region(insns, i).is_some() && insn_needs_write_bar(&insns[i], table, true) {
                // the region's shuffle: both barriers, waited by ENDCOLLECTIVE right behind it
                insns[i].ctrl.stall = crate::sync_class::COLLECTIVE_BODY_STALL;
                insns[i].ctrl.yield_flag = true;
            }
        }

        st.clock += insns[i].ctrl.stall as usize;
    }

    // CUBIT_SCHED2: dead padding after the final EXIT (the tail self-branch + NOPs)
    // carries S00 / no-yield in ptxas. Zero them so the diff isn't polluted by the
    // scheduler's default S01 on unreachable instructions.
    if st.stage3 {
        if let Some(last_exit) = insns.iter().rposition(|x| x.opcode == "EXIT") {
            // CUBIT_SYNC_CLASSES: only the dead tail (the self-branch and the NOPs behind it). A
            // kernel of nvcc keeps live out-of-line blocks behind its last EXIT -- the suspend
            // loops of its mbarrier waits, the fallbacks of its collective regions, a whole
            // warp group's code: zeroing every stall there left them to the legaliser alone.
            let mut tail = last_exit + 1;
            if crate::sync_class::enabled() {
                let n = insns.len();
                tail = n;
                while tail > last_exit + 1 {
                    let x = &insns[tail - 1];
                    let xa = if x.addr > 0 { x.addr } else { ((tail - 1) * 16) as u32 };
                    let dead = x.opcode == "NOP" || (x.opcode == "BRA" && x.guard.is_none() && branch_target(x) == Some(xa));
                    if !dead { break; }
                    tail -= 1;
                }
            }
            for x in insns.iter_mut().skip(tail) {
                if x.hand_sched { continue; }
                x.ctrl.stall = 0;
                x.ctrl.yield_flag = false;
            }
        }
    }

    // SM120 OPEX legality applies to every generated native instruction. Keep
    // the earlier BUG-170 LOP3-only rule on other architectures. Author-owned
    // controls are validated at encoding, never silently normalized here.
    for (i, x) in insns.iter_mut().enumerate() {
        if x.hand_sched {
            continue;
        }
        if table.is_some_and(|t| t.target_sm() == 120) {
            if generated_controls[i] {
                crate::scheduling::legalize_generated_sm120_control(&mut x.ctrl);
            }
        } else {
            opex1_lop3_legalize(&x.opcode, &mut x.ctrl);
        }
    }
}

/// Apply SM120 OPEX legality after CLI scheduling post-passes. Only controls
/// owned by the generator may be passed here; \[CC\] instructions stay frozen.
/// The encoder rejects reserved author controls instead of calling this helper.
pub fn legalize_generated_sm120_controls(insns: &mut [Instruction]) {
    for insn in insns.iter_mut().filter(|x| !x.hand_sched) {
        crate::scheduling::legalize_generated_sm120_control(&mut insn.ctrl);
    }
}

/// BUG-102: write-barrier batchability class for the RECYCLE audit. TRUE for
/// producers with an asynchronous scoreboard write-back (the `is_long_latency`
/// set minus stores), which ptxas legitimately accumulates on ONE shared write
/// barrier with a single downstream drain (certified rt98 text, silicon-EXACT).
/// FALSE for everything else (fixed-latency ALU, conversions like MUFU, stores),
/// so re-arming an armed barrier from those classes still warns fail-closed.
/// S2UR/B2R (special->register reads) are batchable on the same evidence as
/// S2R (rt98 prologue batches S2UR with the S2R/LDCU run on wb0); they sit
/// outside is_long_latency because the default scheduler reaches them via the
/// learned variable-latency class instead. MUFU/F2I/I2F/FLO/POPC stay loud
/// (each gets its own scoreboard by doctrine; no batching evidence). REDUX
/// stays loud deliberately: no corpus evidence of legal batching and the
/// allocator marks it no-batch on SM120.
fn hazard_recycle_batchable(op: &str) -> bool {
    (is_long_latency(op) || matches!(op, "S2UR" | "B2R")) && !is_store(op) && op != "REDUX"
}

/// A single hazard finding of `report_hazards`.
/// `frozen` = the hazard involves at least one hand_sched (`[CC]`-prefixed)
/// instruction: the auto-scheduler could not repair it by construction, so callers
/// print these unconditionally (fail-closed doctrine) instead of gating on CUBIT_HAZ.
pub struct HazardReport {
    pub msg: String,
    pub frozen: bool,
}

/// Accurate barrier-RAW hazard checker: simulates the scoreboard over the final
/// control codes using the EXACT src/dest extraction, replaying the first backward-
/// branch body once to expose loop-carried hazards. Reports each source register read
/// whose producer set a write-barrier that no intervening instruction waited (i.e. a
/// missing wait → stale read). Also reports reads of a long-latency producer that
/// carries NO write barrier (reachable via a hand_sched `[W-]` tag on a load-like op,
/// which freezes the barrier field off) when the issue-clock distance is below the
/// fixed-latency floor — the consumer reads a stale value with zero tool indication
/// (probe: tagged LDG + white consumer → S05, no wait, silent; BUG-046 family).
/// Used to diff a broken cubit schedule against a known-
/// good (frozen) one: hazards present only in the broken schedule are the bug.
pub fn report_hazards(insns: &[Instruction]) -> Vec<HazardReport> {
    hazards_in_text_order(insns).0
}

/// [`report_hazards`], and the reads its `NOT waited` findings name: (address, uniform register?,
/// register).
fn hazards_in_text_order(insns: &[Instruction]) -> (Vec<HazardReport>, std::collections::HashSet<(u32, bool, u16)>) {
    let pred_flow = crate::store_paths::Flow::new(insns);
    hazards_in_text_order_with_flow(insns, &pred_flow)
}

fn hazards_in_text_order_with_flow(
    insns: &[Instruction],
    pred_flow: &crate::store_paths::Flow<'_>,
) -> (Vec<HazardReport>, std::collections::HashSet<(u32, bool, u16)>) {
    // Build the replay sequence: linear, plus one replay of the first conditional
    // backward-branch loop body (to surface loop-carried deps).
    let mut seq: Vec<usize> = (0..insns.len()).collect();
    for (i, x) in insns.iter().enumerate() {
        if !is_control_flow(x.opcode.as_str()) { continue; }
        let cond = x.guard.is_some() || x.operands.iter().any(|o| matches!(o,
            Operand::Pred { num, .. } | Operand::UPred { num, .. } if *num != 7));
        if !cond { continue; }
        let tgt = x.operands.iter().find_map(|o| match o {
            Operand::Imm32(v) => Some(*v as u32),
            Operand::BranchTarget(a) => Some(*a),
            _ => None,
        });
        if let Some(t) = tgt {
            if t < x.addr {
                if let Some(ti) = insns.iter().position(|y| y.addr == t) {
                    seq.extend(ti..=i);
                    break;
                }
            }
        }
    }

    // Precompute per-instruction `(dest_regs, src_regs)` once for linear + replay walk.
    let mut all_dests: Vec<Vec<(bool, u16)>> = Vec::with_capacity(insns.len());
    let mut all_srcs: Vec<Vec<(bool, u16)>> = Vec::with_capacity(insns.len());
    for ins in insns {
        let (d, s) = dest_and_src_regs(ins);
        all_dests.push(d);
        all_srcs.push(s);
    }

    let mut gpr_owner: [Option<(usize, Option<u8>, usize)>; 256] = [None; 256];
    let mut ureg_owner: [Option<(usize, Option<u8>, usize)>; 264] = [None; 264];
    // BUG-110: a barrier may be armed by a WHOLE BATCH of producers between
    // drains (legal vendor doctrine, BUG-102): the HW scoreboard barrier is a
    // counter, not a last-writer slot, and a wait clears all of its pending
    // producers. Tracking only the last armer (previous `Option<usize>`)
    // silently passed a no-wait read of any non-last batch member (false
    // negative): `armed[b] == Some(pidx)` fired only for the newest armer.
    let mut armed: [Vec<usize>; NUM_BARRIERS] = std::array::from_fn(|_| Vec::new());
    let mut out: Vec<HazardReport> = Vec::new();
    let mut seen: std::collections::HashSet<(u32, bool, u16)> = std::collections::HashSet::new();
    // the reads of the `NOT waited` findings alone (the path-aware scan speaks of these)
    let mut unwaited: std::collections::HashSet<(u32, bool, u16)> = std::collections::HashSet::new();
    let mut clock: usize = 0;
    // Floor for barrier-less long-latency RAW: mirrors the LONG_LATENCY_ESTIMATE used
    // by the auto path when a consumer cannot encode a wait. A producer->consumer
    // issue gap below this with no scoreboard cover is a stale-read candidate.
    const NOBAR_FLOOR: usize = 16;
    // BUG-062 (sm120 i134/i135): flag-latency floor for PLOP3/ISETP predicate
    // producers. Silicon fact: a consumer of a fresh flag (guard @Pn or predicate
    // operand) issued less than 13 issue-clocks after the producer's issue reads
    // the STALE predicate (BUG-046 family: trunc-loops / total-fail on INV bodies
    // whose hand tags lowered flag stalls below the floor). Calibration: i134
    // autosched census (flags S14), global class sweep (S12 FAIL / S13 SAFE) and
    // the per-slot map (15/15 flag slots SAFE @ S13); i135 re-confirmed S13 as the
    // target-safe point at production occupancy (24 warp/SM). Floors are
    // occupancy-CONTEXTUAL (values measured @ low-occ ~1-2 warp/SMSP on the i134
    // harness do NOT transfer verbatim to other kernels) -> this class is a WARN,
    // never a hard gate.
    const FLAG_FLOOR: usize = 13;
    // Only the silicon-measured flag producer classes get a tracked producer;
    // every other predicate writer (carry-outs, VOTE, LEA, FSETP, ...) resets the
    // owner to None so we never invent floors for unmeasured classes.
    let mut pred_owner: [Option<(usize, usize)>; 7] = [None; 7];
    let mut seen_flag: std::collections::HashSet<(u32, u8)> = std::collections::HashSet::new();
    // Intra-BB in-order SMEM pipe load-cover tracking (`CUBIT_LOAD_COVER=1|all`):
    // an unguarded younger `LDS` whose `:W` is drained covers older unguarded `LDS`/`LDSM`;
    // an unguarded younger `LDSM` whose `:W` is drained covers older unguarded `LDSM` only.
    let mut smem_armed: [Vec<(usize, bool)>; NUM_BARRIERS] = std::array::from_fn(|_| Vec::new());
    let mut smem_drained_lds: Option<usize> = None;
    let mut smem_drained_ldsm: Option<usize> = None;
    let mut insn_step: Vec<Option<(usize, usize)>> = vec![None; insns.len()];
    let mut cur_bb: usize = 0;
    let mut branch_targets = vec![false; insns.len()];
    for x in insns {
        for o in &x.operands {
            if let Operand::BranchTarget(a) = o {
                if let Some(ti) = insns.iter().position(|y| y.addr == *a) {
                    branch_targets[ti] = true;
                }
            }
        }
    }

    for (step, &i) in seq.iter().enumerate() {
        let insn = &insns[i];
        let my_clock = clock;
        clock += insn.ctrl.stall as usize;
        let insn_never = crate::sync_class::never_executes(insn);
        let insn_unguarded = insn.guard.as_ref().is_none_or(|g| g.pred >= 7) && !insn_never;
        if branch_targets[i] || (step > 0 && i != seq[step - 1] + 1) {
            cur_bb += 1;
            for slot in &mut smem_armed {
                slot.clear();
            }
            smem_drained_lds = None;
            smem_drained_ldsm = None;
        }
        let mut local_drained_lds = smem_drained_lds;
        let mut local_drained_ldsm = smem_drained_ldsm;
        // 1) apply wait_mask: those barriers' producers are now satisfied.
        for b in 0..NUM_BARRIERS {
            if insn.ctrl.wait_mask & (1 << b) != 0 {
                armed[b].clear();
                if insn_unguarded {
                    for (q_step, is_lds) in smem_armed[b].drain(..) {
                        smem_drained_ldsm = Some(smem_drained_ldsm.map_or(q_step, |cur| cur.max(q_step)));
                        if is_lds {
                            smem_drained_lds = Some(smem_drained_lds.map_or(q_step, |cur| cur.max(q_step)));
                        }
                    }
                    local_drained_ldsm = smem_drained_ldsm;
                    local_drained_lds = smem_drained_lds;
                } else if !insn_never {
                    for &(q_step, is_lds) in &smem_armed[b] {
                        local_drained_ldsm = Some(local_drained_ldsm.map_or(q_step, |cur| cur.max(q_step)));
                        if is_lds {
                            local_drained_lds = Some(local_drained_lds.map_or(q_step, |cur| cur.max(q_step)));
                        }
                    }
                }
            }
        }
        // DEPBAR is the instruction-level scoreboard drain: it carries NO
        // ctrl wait_mask bit (its barrier operand lives in the payload), so
        // step (1) above misses it and every read after a DEPBAR drained
        // barrier falsely warned "NOT waited" on the certified rt98 publish
        // text (9x KernelB pipelined-loop MOV consumers; kernel is
        // silicon-EXACT). Model: `DEPBAR.<m> SBb, imm` (operand 0 = barrier
        // index) satisfies all current armers of b. The second immediate
        // (LE threshold, 0x9 in rt98) is treated as a full drain: the
        // certified text arms up to 48 producers on wb0 in the prologue
        // batch yet reads them right after DEPBAR with silicon-EXACT
        // results, i.e. HW retires the batch by drain time. Fail-closed
        // by construction: an unrecognised operand shape clears nothing.
        if insn.opcode == "DEPBAR" {
            if let Some(Operand::Imm32(v)) = insn.operands.first() {
                if (*v as usize) < NUM_BARRIERS && *v >= 0 {
                    armed[*v as usize].clear();
                    if insn_unguarded {
                        for (q_step, is_lds) in smem_armed[*v as usize].drain(..) {
                            smem_drained_ldsm = Some(smem_drained_ldsm.map_or(q_step, |cur| cur.max(q_step)));
                            if is_lds {
                                smem_drained_lds = Some(smem_drained_lds.map_or(q_step, |cur| cur.max(q_step)));
                            }
                        }
                        local_drained_ldsm = smem_drained_ldsm;
                        local_drained_lds = smem_drained_lds;
                    } else if !insn_never {
                        for &(q_step, is_lds) in &smem_armed[*v as usize] {
                            local_drained_ldsm = Some(local_drained_ldsm.map_or(q_step, |cur| cur.max(q_step)));
                            if is_lds {
                                local_drained_lds = Some(local_drained_lds.map_or(q_step, |cur| cur.max(q_step)));
                            }
                        }
                    }
                }
            }
        }
        // 2) check sources.
        let fmt_reg = |is_u: bool, reg: u16| -> String {
            if is_u && reg >= UPRED_KEY {
                format!("UP{}", reg - UPRED_KEY)
            } else if is_u {
                format!("UR{reg}")
            } else {
                format!("R{reg}")
            }
        };
        for &(is_u, reg) in &all_srcs[i] {
            if !is_u && reg >= PRED_KEY { continue; } // vector predicate — no barrier mechanism; UP0..UP6 live in ureg_owner[UPRED_KEY..263]
            let owner = if is_u { ureg_owner.get(reg as usize).copied().flatten() }
                        else { gpr_owner[reg as usize] };
            if let Some((pidx, maybe_wb, pclock)) = owner {
                if pred_flow.are_predicate_disjoint(pidx, i, is_u) {
                    continue;
                }
                let frozen = insn.hand_sched || insns[pidx].hand_sched;
                match maybe_wb {
                    Some(b) => {
                        if armed[b as usize].contains(&pidx) {
                            let key = (insn.addr, is_u, reg);
                            if seen.insert(key) {
                                unwaited.insert(key);
                                out.push(HazardReport { frozen, msg: format!("RAW @0x{:04x} {:38} reads {} <- 0x{:04x} {} (wb{}, NOT waited)",
                                    insn.addr, insn.raw_text.split('/').next().unwrap_or(&insn.opcode).trim(),
                                    fmt_reg(is_u, reg),
                                    insns[pidx].addr, insns[pidx].opcode, b)});
                            }
                        }
                    }
                    None => {
                        // Barrier-less producer: no scoreboard cover exists at all, EXCEPT
                        // intra-BB in-order SMEM pipe load-cover (older unguarded LDS/LDSM
                        // covered by a younger drained unguarded LDS, or older unguarded LDSM
                        // covered by a younger drained unguarded LDSM).
                        let pop = insns[pidx].opcode.as_str();
                        let smem_covered = insns[pidx].guard.as_ref().is_none_or(|g| g.pred >= 7)
                            && !crate::sync_class::never_executes(&insns[pidx])
                            && insn_step[pidx].is_some_and(|(p_bb, ps)| {
                                p_bb == cur_bb
                                    && match pop {
                                        "LDSM" => local_drained_ldsm.is_some_and(|ds| ds > ps),
                                        "LDS" => local_drained_lds.is_some_and(|ds| ds > ps),
                                        _ => false,
                                    }
                            });
                        if !smem_covered && is_long_latency(pop) && my_clock.saturating_sub(pclock) < NOBAR_FLOOR {
                            let key = (insn.addr, is_u, reg);
                            if seen.insert(key) {
                                out.push(HazardReport { frozen, msg: format!("RAW @0x{:04x} {:38} reads {} <- 0x{:04x} {} (NO barrier, gap {}cy < {}cy floor)",
                                    insn.addr, insn.raw_text.split('/').next().unwrap_or(&insn.opcode).trim(),
                                    fmt_reg(is_u, reg),
                                    insns[pidx].addr, insns[pidx].opcode,
                                    my_clock.saturating_sub(pclock), NOBAR_FLOOR)});
                            }
                        }
                    }
                }
            }
        }
        // 2b) BUG-062 flag-latency: a consumer of a freshly produced predicate
        // (guard @Pn or predicate source operand) issued below the silicon floor
        // reads the STALE flag. Same issue-clock model as the RAW audit
        // (stall(i) spans issue(i) -> issue(i+1), so the producer's own stall is
        // part of the gap, matching the i134 slotmap convention).
        {
            let mut flag_srcs: Vec<u8> = Vec::new();
            if let Some(g) = &insn.guard {
                if !g.uniform && g.pred < 7 { flag_srcs.push(g.pred); }
            }
            for &(is_u, reg) in &all_srcs[i] {
                if !is_u && (PRED_KEY..PRED_KEY + 7).contains(&reg) { flag_srcs.push((reg - PRED_KEY) as u8); }
            }
            flag_srcs.sort_unstable();
            flag_srcs.dedup();
            for p in flag_srcs {
                if let Some((pidx, pclock)) = pred_owner[p as usize] {
                    let gap = my_clock.saturating_sub(pclock);
                    if gap < FLAG_FLOOR && seen_flag.insert((insn.addr, p)) {
                        // Falsified as an unconditional (fail-loud) class on the
                        // certified R0b publish text (rt98, 5640 ins): 193 findings
                        // at gaps 1..12cy on a kernel that passes silicon EXACT —
                        // the i134 floor does NOT generalise across kernels
                        // (i135's occupancy-context warning, confirmed by direct
                        // measurement). Therefore this class is always reported
                        // with frozen=false, i.e. printed only under CUBIT_HAZ as
                        // a manual probe aid, never into a publish pipeline.
                        out.push(HazardReport { frozen: false, msg: format!("FLAG-LATENCY @0x{:04x} {:36} reads P{} <- 0x{:04x} {} (gap {}cy < {}cy flag floor, i134 low-occ; heuristic - FP on high-quality schedules, see BUG-062 report)",
                            insn.addr, insn.raw_text.split('/').next().unwrap_or(&insn.opcode).trim(),
                            p, insns[pidx].addr, insns[pidx].opcode,
                            gap, FLAG_FLOOR)});
                    }
                }
            }
        }
        // 3) record defs.
        let wb = if insn.ctrl.write_bar < NUM_BARRIERS as u8 { Some(insn.ctrl.write_bar) } else { None };
        for &(is_u, reg) in &all_dests[i] {
            if !is_u && reg >= PRED_KEY {
                // predicate defs for the BUG-062 flag-latency audit: only the
                // silicon-measured producer classes (ISETP*/PLOP3* family of the
                // i134 census) register a floor; any other predicate writer makes
                // the producer unknown (None) so unmeasured classes stay silent.
                if reg < PRED_KEY + 7 {
                    let op = insn.opcode.as_str();
                    pred_owner[(reg - PRED_KEY) as usize] =
                        if op.starts_with("ISETP") || op.starts_with("PLOP3") {
                            Some((i, my_clock))
                        } else {
                            None
                        };
                }
                continue;
            }
            if is_u { if (reg as usize) < 264 { ureg_owner[reg as usize] = Some((i, wb, my_clock)); } }
            else { gpr_owner[reg as usize] = Some((i, wb, my_clock)); }
        }
        if let Some(b) = wb {
            // RECYCLE conflict: setting barrier b while it's still armed by a DIFFERENT
            // producer means no instruction waited b since (no drain).
            //
            // BUG-102 (102-kand): shared-barrier load batching is a LEGAL vendor
            // doctrine, so the naive "armed by a different producer -> warn" rule was
            // all noise on real code: on the certified, silicon-EXACT rt98 publish
            // text (S2R/S2UR/LDCU prologue runs on wb0, ALU-interleaved LDG batches,
            // 55x SHFL.BFLY on wb0) 160/160 findings were false positives. ptxas
            // accumulates many async producers on ONE barrier and drains the batch
            // once (e.g. the `[B0-----] NOP` stall point); RAW under-waiting of batch
            // members is audited separately above. Suppress the warn when BOTH the
            // previous armer and the new setter are async write-back producer classes
            // (hazard_recycle_batchable). The warn stays fail-closed for setters with
            // no async write-back (e.g. a stray W-tag on ALU / MUFU), where re-arming
            // an armed barrier still indicates an authoring mistake, not a batch.
            // The RECYCLE message names the most recent armer (`last`) for
            // continuity with the BUG-102 report; with batch tracking the set
            // may hold earlier armers too, but the newest one is the member
            // the new setter races with first.
            if let Some(&prev) = armed[b as usize].last() {
                if prev != i {
                    let batch = hazard_recycle_batchable(insns[prev].opcode.as_str())
                        && hazard_recycle_batchable(insn.opcode.as_str());
                    if !batch {
                        let frozen = insn.hand_sched || insns[prev].hand_sched;
                        out.push(HazardReport { frozen, msg: format!("RECYCLE @0x{:04x} {:34} sets wb{} still armed by 0x{:04x} {} (no drain -> prior consumers orphaned)",
                            insn.addr, insn.raw_text.split('/').next().unwrap_or(&insn.opcode).trim(),
                            b, insns[prev].addr, insns[prev].opcode)});
                    }
                }
            }
            armed[b as usize].push(i);
            if insn_unguarded && matches!(insn.opcode.as_str(), "LDS" | "LDSM") {
                smem_armed[b as usize].push((step, insn.opcode == "LDS"));
            }
        }
        insn_step[i] = Some((cur_bb, step));
        if is_control_flow(insn.opcode.as_str()) {
            cur_bb += 1;
            for slot in &mut smem_armed {
                slot.clear();
            }
            smem_drained_lds = None;
            smem_drained_ldsm = None;
        }
    }
    (out, unwaited)
}

/// What [`report_hazards_on_paths`] found.
pub struct PathHazards {
    /// the reads of an unwaited result that [`report_hazards`] does not name
    pub added: Vec<HazardReport>,
    /// reads of a result that some path leaves unwaited, in all
    pub on_paths: usize,
    /// of those, the reads the text walk names too
    pub both: usize,
    /// `NOT waited` reads of the text walk that no path of the flow graph shows
    pub walk_only: usize,
}

/// The path-aware half of the RAW audit (`CUBIT_HAZ`). [`report_hazards`] walks the text in
/// order and replays one loop body: the scoreboard state it holds at a word is what the TEXT in
/// front of the word leaves, not what any path that reaches the word leaves. The out-of-line
/// block of a `BRA.DIV` (it stands behind the last `EXIT`), the arm behind an unconditional
/// `BRA`, the case blocks of a `BRX` and every loop but the first are entered there with waits
/// their paths never issued, and a read of a result that no word waited was not named.
///
/// This scan runs on the control-flow graph ([`crate::cfg_flow::Cfg`]). The state at a word is
/// the set of (register, producer) pairs for which SOME path from the producer to the word
/// redefines the register nowhere and waits the producer's write barrier nowhere. Word by word
/// it moves as the text walk's state does: a wait bit (and a `DEPBAR` of the barrier) takes the
/// barrier's pairs out, a definition takes the register's pairs out and, with a write barrier,
/// puts its own in; where paths meet the sets are united. A read of a register with a pair in
/// the state is a finding.
///
/// `added` holds only the reads [`report_hazards`] does not name, so the two lists add; a
/// finding here reads `NOT waited on a path`. The three counts say how the two walks stand to
/// each other: the reads some path leaves unwaited, those of them the text walk names too, and
/// the `NOT waited` reads of the text walk that no path shows -- on every path that reaches the
/// read a word waits the producer's barrier or rewrites the register first, or the graph does not
/// reach the read's word at all; the text walk came to them by the text. All of it is
/// printed under `CUBIT_HAZ` alone, frozen or not: without the variable the log is the text
/// walk's, as it was.
pub fn report_hazards_on_paths(insns: &[Instruction]) -> PathHazards {
    let n = insns.len();
    let none = |walk_only: usize| PathHazards { added: Vec::new(), on_paths: 0, both: 0, walk_only };
    if n == 0 {
        return none(0);
    }
    let flow = crate::store_paths::Flow::new(insns);
    let (_, walk) = hazards_in_text_order_with_flow(insns, &flow);
    let key = |is_u: bool, reg: u16| -> Option<usize> {
        if !is_u && reg >= PRED_KEY {
            None
        } else if is_u {
            ((reg as usize) < 264).then_some(256 + reg as usize)
        } else {
            ((reg as usize) < 256).then_some(reg as usize)
        }
    };
    // Precompute per-instruction dest_keys and src_keys ONCE before the fixpoint loop.
    let mut dest_keys: Vec<Vec<usize>> = Vec::with_capacity(n);
    let mut src_keys: Vec<Vec<(bool, u16, usize)>> = Vec::with_capacity(n);
    // the pairs: one for every register a scoreboarded producer writes
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    let mut of_key: Vec<Vec<usize>> = vec![Vec::new(); 256 + 264];
    let mut of_bar: [Vec<usize>; NUM_BARRIERS] = std::array::from_fn(|_| Vec::new());
    let mut of_word: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, x) in insns.iter().enumerate() {
        let (dests, srcs) = dest_and_src_regs(x);
        let dkeys: Vec<usize> = dests.into_iter().filter_map(|(is_u, reg)| key(is_u, reg)).collect();
        if x.ctrl.write_bar < NUM_BARRIERS as u8 {
            for &k in &dkeys {
                let id = pairs.len();
                pairs.push((k, i));
                of_key[k].push(id);
                of_bar[x.ctrl.write_bar as usize].push(id);
                of_word[i].push(id);
            }
        }
        let skeys: Vec<(bool, u16, usize)> = srcs
            .into_iter()
            .filter_map(|(is_u, reg)| key(is_u, reg).map(|k| (is_u, reg, k)))
            .collect();
        dest_keys.push(dkeys);
        src_keys.push(skeys);
    }
    if pairs.is_empty() {
        return none(walk.len());
    }
    let words = pairs.len().div_ceil(64);
    let clear = |s: &mut [u64], ids: &[usize]| {
        for &id in ids {
            s[id / 64] &= !(1u64 << (id % 64));
        }
    };
    // what the word's own wait does to the state that enters it (its wait mask, or the
    // scoreboard a `DEPBAR` drains)
    let waited = |s: &mut [u64], x: &Instruction| {
        let mask = crate::store_paths::waits(x);
        for (b, ids) in of_bar.iter().enumerate() {
            if mask & (1 << b) != 0 {
                clear(s, ids);
            }
        }
    };
    let run_df = |correlate: bool| -> Option<std::collections::HashMap<(usize, crate::store_paths::Facts), Vec<u64>>> {
        use std::collections::hash_map::Entry;
        let mut state: std::collections::HashMap<(usize, crate::store_paths::Facts), Vec<u64>> = std::collections::HashMap::with_capacity(n);
        let f0 = crate::store_paths::Facts::default();
        state.insert((0, f0), vec![0u64; words]);
        let mut work: Vec<(usize, crate::store_paths::Facts)> = vec![(0, f0)];
        let mut s = vec![0u64; words];
        while let Some((j, f)) = work.pop() {
            s.copy_from_slice(&state[&(j, f)]);
            let runs = crate::store_paths::executes(&insns[j], f) && !crate::sync_class::never_executes(&insns[j]);
            if runs {
                waited(&mut s, &insns[j]);
                for &k in &dest_keys[j] {
                    clear(&mut s, &of_key[k]);
                }
                for &id in &of_word[j] {
                    s[id / 64] |= 1u64 << (id % 64);
                }
            }
            for (t, g) in flow.succ(j, f, correlate) {
                let len_before = state.len();
                match state.entry((t, g)) {
                    Entry::Vacant(v) => {
                        if correlate && len_before >= crate::store_paths::FACT_STATE_BUDGET {
                            return None;
                        }
                        v.insert(s.clone());
                        work.push((t, g));
                    }
                    Entry::Occupied(mut o) => {
                        let entry = o.get_mut();
                        let mut grew = false;
                        for (a, b) in entry.iter_mut().zip(&s) {
                            if *b & !*a != 0 {
                                *a |= *b;
                                grew = true;
                            }
                        }
                        if grew {
                            work.push((t, g));
                        }
                    }
                }
            }
        }
        Some(state)
    };
    let state = run_df(true).unwrap_or_else(|| run_df(false).expect("uncorrelated dataflow has <= N states"));
    // Collect reached facts per instruction in deterministic order.
    let mut by_word: Vec<Vec<(crate::store_paths::Facts, Vec<u64>)>> = vec![Vec::new(); n];
    for ((j, f), s) in state {
        by_word[j].push((f, s));
    }
    for v in &mut by_word {
        v.sort_by_key(|(f, _)| *f);
    }
    let mut found: std::collections::HashSet<(u32, bool, u16)> = std::collections::HashSet::new();
    let mut added = Vec::new();
    for (j, x) in insns.iter().enumerate() {
        if by_word[j].is_empty() || crate::sync_class::never_executes(x) {
            continue;
        }
        // Union pending bits across all reached predicate states where `x` actually executes.
        let mut s = vec![0u64; words];
        let mut any_exec = false;
        for (f, st) in &by_word[j] {
            if !crate::store_paths::executes(x, *f) {
                continue;
            }
            any_exec = true;
            for (a, b) in s.iter_mut().zip(st) {
                *a |= *b;
            }
        }
        if !any_exec {
            continue;
        }
        waited(&mut s, x);
        for &(is_u, reg, k) in &src_keys[j] {
            let pending: Vec<usize> = of_key[k].iter().copied().filter(|&id| (s[id / 64] >> (id % 64)) & 1 == 1).collect();
            let Some(&first) = pending.first() else { continue };
            let read = (x.addr, is_u, reg);
            if !found.insert(read) || walk.contains(&read) {
                continue;
            }
            let p = pairs[first].1;
            let more = if pending.len() > 1 { format!(", and {} more producer(s)", pending.len() - 1) } else { String::new() };
            let reg_label = if is_u && reg >= UPRED_KEY {
                format!("UP{}", reg - UPRED_KEY)
            } else if is_u {
                format!("UR{reg}")
            } else {
                format!("R{reg}")
            };
            added.push(HazardReport {
                frozen: x.hand_sched || insns[p].hand_sched,
                msg: format!(
                    "RAW @0x{:04x} {:38} reads {} <- 0x{:04x} {} (wb{}, NOT waited on a path{})",
                    x.addr,
                    x.raw_text.split('/').next().unwrap_or(&x.opcode).trim(),
                    reg_label,
                    insns[p].addr,
                    insns[p].opcode,
                    insns[p].ctrl.write_bar,
                    more
                ),
            });
        }
    }
    let both = found.intersection(&walk).count();
    PathHazards { added, on_paths: found.len(), both, walk_only: walk.len() - both }
}

/// What [`report_war_on_paths`] found.
pub struct PathWar {
    /// one finding for every (word, register): the word rewrites the register while a word that
    /// reads it is in flight
    pub found: Vec<HazardReport>,
    /// the words of the text that carry a read barrier and execute
    pub read_barriers: usize,
    /// the findings by the reader in flight: a global store, a shared or local store, a load (a
    /// word with a result on a write barrier of its own), any other word
    pub by_reader: [usize; 4],
    /// rewrites that are counted and not named: by a producer of the reader's own completion
    /// class; of a uniform register of a reader that is no synchronisation word
    pub not_named: [usize; 2],
    /// the named rewrites reader by reader, as (the rewriting word, the reader in flight, the
    /// register: a general register by its number, a uniform register by 256 + its number).
    /// `found` holds one line for a word and a register and counts the readers behind the
    /// first; here every reader stands. For `wait_drained::apply`, which compares the list of a
    /// schedule with the list of the fields it started from.
    pub pairs: Vec<(usize, usize, usize)>,
}

/// The write-after-read half of the path audit (`CUBIT_HAZ`).
///
/// A word that carries a read barrier reads its register operands after it issues. From that
/// word on its operands are IN FLIGHT -- until a word waits the scoreboard of the read barrier
/// or, where the reader has a result on a write barrier of its own, the scoreboard of that
/// result (a result does not return in front of the read of its operands). A word that rewrites
/// an operand in flight races the read: the reader may latch the new value.
///
/// The two RAW walks hold results, not operands: neither reads a read barrier. A text in which
/// the rewriter of a store's data lost its wait -- by hand, by a rule that takes waits off, by a
/// rule that moves a read barrier onto another scoreboard -- drew no line from them.
///
/// The scan runs on the control-flow graph as [`report_hazards_on_paths`] does. The state at a
/// word is the set of (register, reader) pairs for which SOME path from the reader to the word
/// holds no wait of either scoreboard and no word that rewrites the register. A word that
/// rewrites a register with a pair in the state behind its own wait is a finding, `NOT awaited
/// on a path`, with the fewest static cycles such a path has from the reader's issue to the
/// word's. A word under a guard may be skipped: it is named, and the pair stays for the next
/// rewriter. A word under `@!PT` never executes: it neither reads nor rewrites. `RZ` and `URZ`
/// are no registers. The registers of a word are the scheduler's operand model in force
/// (`src_regs`, `dest_regs`): under `CUBIT_SYNC_CLASSES` it holds the high half of a 64-bit
/// base and the second register of a pair.
///
/// Two kinds of rewrite are counted and not named -- both are the vendor's practice in his own
/// schedules, and neither is a write at the rewriter's issue into an operand that is read late:
/// * the rewriter is a producer of the reader's own completion class with a result on a write
///   barrier (`same_completion_class`: a `SHFL` whose result register is the operand of the
///   `SHFL` in front of it) -- its result returns behind the reader's, which returns behind the
///   reader's read;
/// * the register is a uniform register and the reader is no synchronisation word with late
///   operands (`sync_class`): the descriptor of a memory word, the uniform base of a shared
///   store. A synchronisation word reads its uniform operands late, and they count.
///
/// What it is NOT. It holds no clock and no class beside those two: the read barrier is taken
/// at the text's word, for every general register the reader reads, however far behind it the
/// rewriter stands. And a wait that a colouring placed to END a flight -- so that the
/// scoreboard is free for another use -- can go without a finding here, as long as no word
/// rewrites an operand in front of the next wait of the scoreboard: that is the bookkeeping of
/// the colouring that built the text (its waiters against its waits), not a hazard of the text.
pub fn report_war_on_paths(insns: &[Instruction]) -> PathWar {
    let n = insns.len();
    let mut out = PathWar { found: Vec::new(), read_barriers: 0, by_reader: [0; 4], not_named: [0; 2], pairs: Vec::new() };
    if n == 0 {
        return out;
    }
    let key = |is_u: bool, reg: u16| -> Option<usize> {
        if is_u {
            (reg < 255).then_some(256 + reg as usize)
        } else {
            (reg < 255).then_some(reg as usize)
        }
    };
    let never = |x: &Instruction| x.guard.as_ref().is_some_and(|g| g.pred == 7 && g.negated);
    let skipped = |x: &Instruction| x.guard.as_ref().is_some_and(|g| g.pred < 7);
    // the pairs: one for every register a word with a read barrier reads; `late_uniform`: the
    // readers whose uniform operands are read late
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    let mut of_key: Vec<Vec<usize>> = vec![Vec::new(); 256 + 256];
    let mut of_bar: [Vec<usize>; NUM_BARRIERS] = std::array::from_fn(|_| Vec::new());
    let mut of_word: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut late_uniform = vec![false; n];
    for (i, x) in insns.iter().enumerate() {
        if x.ctrl.read_bar >= NUM_BARRIERS as u8 || never(x) {
            continue;
        }
        out.read_barriers += 1;
        // STTM and SYNCS.PHASECHK.* latch their uniform address `[URn]` in Stage-0;
        // only their GPR operands (`Rm..Rm+N-1` / phase reg `Rm` / base `Ra`) are read late.
        let stage0_uniform_addr = x.opcode == "STTM"
            || (x.opcode == "SYNCS" && x.opcode_full.contains("PHASECHK"));
        late_uniform[i] = !stage0_uniform_addr
            && crate::sync_class::classify(x).is_some_and(|c| c.late_operands);
        let mut srcs = src_regs(x);
        if late_uniform[i] {
            for r in crate::sync_class::source_regs(x) {
                if !srcs.contains(&r) {
                    srcs.push(r);
                }
            }
        }
        for (is_u, reg) in srcs {
            let Some(k) = key(is_u, reg) else { continue };
            if of_word[i].iter().any(|&id| pairs[id].0 == k) {
                continue;
            }
            let id = pairs.len();
            pairs.push((k, i));
            of_key[k].push(id);
            of_bar[x.ctrl.read_bar as usize].push(id);
            if x.ctrl.write_bar < NUM_BARRIERS as u8 && x.ctrl.write_bar != x.ctrl.read_bar {
                of_bar[x.ctrl.write_bar as usize].push(id);
            }
            of_word[i].push(id);
        }
    }
    if pairs.is_empty() {
        return out;
    }
    let words = pairs.len().div_ceil(64);
    let clear = |s: &mut [u64], ids: &[usize]| {
        for &id in ids {
            s[id / 64] &= !(1u64 << (id % 64));
        }
    };
    let waited = |s: &mut [u64], x: &Instruction| {
        let mask = crate::store_paths::waits(x);
        for (b, ids) in of_bar.iter().enumerate() {
            if mask & (1 << b) != 0 {
                clear(s, ids);
            }
        }
    };
    // Precompute the registers each word rewrites once before the fixpoint loop.
    let rewrite_keys: Vec<Vec<(bool, u16, usize)>> = insns
        .iter()
        .map(|x| {
            if never(x) {
                Vec::new()
            } else {
                dest_regs(x)
                    .into_iter()
                    .filter_map(|(is_u, reg)| key(is_u, reg).map(|k| (is_u, reg, k)))
                    .collect()
            }
        })
        .collect();
    let flow = crate::store_paths::Flow::new(insns);
    let run_war_df = |correlate: bool| -> Option<std::collections::HashMap<(usize, crate::store_paths::Facts), Vec<u64>>> {
        use std::collections::hash_map::Entry;
        let mut state: std::collections::HashMap<(usize, crate::store_paths::Facts), Vec<u64>> = std::collections::HashMap::with_capacity(n);
        let f0 = crate::store_paths::Facts::default();
        state.insert((0, f0), vec![0u64; words]);
        let mut work: Vec<(usize, crate::store_paths::Facts)> = vec![(0, f0)];
        let mut s = vec![0u64; words];
        while let Some((j, f)) = work.pop() {
            s.copy_from_slice(&state[&(j, f)]);
            let runs = crate::store_paths::executes(&insns[j], f) && !never(&insns[j]);
            if runs {
                waited(&mut s, &insns[j]);
                if !skipped(&insns[j]) {
                    for &(_, _, k) in &rewrite_keys[j] {
                        clear(&mut s, &of_key[k]);
                    }
                }
                for &id in &of_word[j] {
                    s[id / 64] |= 1u64 << (id % 64);
                }
            }
            for (t, g) in flow.succ(j, f, correlate) {
                let len_before = state.len();
                match state.entry((t, g)) {
                    Entry::Vacant(v) => {
                        if correlate && len_before >= crate::store_paths::FACT_STATE_BUDGET {
                            return None;
                        }
                        v.insert(s.clone());
                        work.push((t, g));
                    }
                    Entry::Occupied(mut o) => {
                        let entry = o.get_mut();
                        let mut grew = false;
                        for (a, b) in entry.iter_mut().zip(&s) {
                            if *b & !*a != 0 {
                                *a |= *b;
                                grew = true;
                            }
                        }
                        if grew {
                            work.push((t, g));
                        }
                    }
                }
            }
        }
        Some(state)
    };
    let war_state = run_war_df(true).unwrap_or_else(|| run_war_df(false).expect("uncorrelated dataflow has <= N states"));
    let mut war_by_word: Vec<Vec<(crate::store_paths::Facts, Vec<u64>)>> = vec![Vec::new(); n];
    for ((j, f), s) in war_state {
        war_by_word[j].push((f, s));
    }
    for v in &mut war_by_word {
        v.sort_by_key(|(f, _)| *f);
    }
    let c = crate::cfg_flow::Cfg::build(insns);
    // the fewest static cycles from the issue of `from` to the issue of `to` on a path that holds
    // no wait of `mask` and no word that rewrites the register `k`
    let fewest = |from: usize, to: usize, mask: u8, k: usize| -> Option<u32> {
        let mut best = vec![u32::MAX; n];
        let mut heap = std::collections::BinaryHeap::new();
        let leave = |j: usize, d: u32, best: &mut [u32], heap: &mut std::collections::BinaryHeap<std::cmp::Reverse<(u32, usize)>>| {
            let nd = d + insns[j].ctrl.stall as u32;
            for &t in &c.succ[j] {
                if nd < best[t] {
                    best[t] = nd;
                    heap.push(std::cmp::Reverse((nd, t)));
                }
            }
        };
        leave(from, 0, &mut best, &mut heap);
        while let Some(std::cmp::Reverse((d, j))) = heap.pop() {
            if d > best[j] {
                continue;
            }
            if crate::store_paths::waits(&insns[j]) & mask != 0 {
                continue;
            }
            if j == to {
                return Some(d);
            }
            if !skipped(&insns[j]) && rewrite_keys[j].iter().any(|r| r.2 == k) {
                continue;
            }
            leave(j, d, &mut best, &mut heap);
        }
        None
    };
    for (j, x) in insns.iter().enumerate() {
        if war_by_word[j].is_empty() || never(x) {
            continue;
        }
        let mut s = vec![0u64; words];
        let mut any_exec = false;
        for (f, st) in &war_by_word[j] {
            if !crate::store_paths::executes(x, *f) {
                continue;
            }
            any_exec = true;
            for (a, b) in s.iter_mut().zip(st) {
                *a |= *b;
            }
        }
        if !any_exec {
            continue;
        }
        waited(&mut s, x);
        for &(is_u, reg, k) in &rewrite_keys[j] {
            let pending: Vec<usize> = of_key[k].iter().copied().filter(|&id| (s[id / 64] >> (id % 64)) & 1 == 1).collect();
            if pending.is_empty() {
                continue;
            }
            // the rewriter's result returns behind the reader's: one completion class
            let in_order = |p: usize| {
                x.ctrl.write_bar < NUM_BARRIERS as u8 && insns[p].ctrl.write_bar < NUM_BARRIERS as u8 && same_completion_class(&insns[p], x)
            };
            let named: Vec<usize> = pending.iter().copied().filter(|&id| !in_order(pairs[id].1) && (!is_u || late_uniform[pairs[id].1])).collect();
            let Some(&first) = named.first() else {
                out.not_named[if pending.iter().any(|&id| in_order(pairs[id].1)) { 0 } else { 1 }] += 1;
                continue;
            };
            let pending = named;
            out.pairs.extend(pending.iter().map(|&id| (j, pairs[id].1, k)));
            let p = pairs[first].1;
            let r = &insns[p];
            let mut mask = 1u8 << r.ctrl.read_bar;
            if r.ctrl.write_bar < NUM_BARRIERS as u8 {
                mask |= 1 << r.ctrl.write_bar;
            }
            let behind = match fewest(p, j, mask, k) {
                Some(d) => format!("; {d} cycle(s) behind it on the shortest"),
                None => String::new(),
            };
            let more = if pending.len() > 1 { format!(", and {} more reader(s)", pending.len() - 1) } else { String::new() };
            let op = r.opcode.as_str();
            let kind = if matches!(op, "STS" | "STSM" | "STL") {
                1
            } else if is_store(op) {
                0
            } else if r.ctrl.write_bar < NUM_BARRIERS as u8 {
                2
            } else {
                3
            };
            out.by_reader[kind] += 1;
            out.found.push(HazardReport {
                frozen: x.hand_sched || r.hand_sched,
                msg: format!(
                    "WAR @0x{:04x} {:38} rewrites {}{} <- 0x{:04x} {} (rb{}, NOT awaited on a path{}{})",
                    x.addr,
                    x.raw_text.split('/').next().unwrap_or(&x.opcode).trim(),
                    if is_u { "UR" } else { "R" },
                    reg,
                    r.addr,
                    r.opcode,
                    r.ctrl.read_bar,
                    more,
                    behind
                ),
            });
        }
    }
    out
}

fn record_defs_cached(
    st: &mut SchedulerState,
    insn: &Instruction,
    dests: &[(bool, u16)],
    idx: usize,
    barrier: Option<u8>,
    clock: usize,
) {
    let is_carry = is_any_carry_pred_writer(insn.opcode_full.as_str());
    for &(is_uniform, reg) in dests {
        let def = RegDef { insn_idx: idx, barrier, clock };
        if is_uniform {
            if (reg as usize) < st.ureg_defs.len() {
                st.ureg_defs[reg as usize] = Some(def);
            }
        } else if reg >= PRED_KEY {
            // CUBIT_SYNC_CLASSES: a phase check's predicate is synchronised by its write barrier,
            // not by the fixed predicate latency (no stall is charged for it)
            if crate::sync_class::enabled() && crate::sync_class::result_pred(insn).is_some() {
                continue;
            }
            let pidx = (reg - PRED_KEY) as usize;
            if pidx < st.pred_defs.len() {
                st.pred_defs[pidx] = Some(PredDef { clock, is_carry });
            }
        } else {
            st.gpr_defs[reg as usize] = Some(def);
        }
    }
}

// ── Correct, interval-based SM120 scoreboard allocator ───────────────────────

/// RAW consumers of the destination set `dsts` produced by the batch ending at
/// `last_setter`. Returns (waiters, wrap) where `wrap` means a consumer reads the
/// value in the NEXT loop iteration (loop-carried). Forward consumers are found
/// until each destination is redefined; loop-carried consumers are the reads in
/// `[ltop, last_setter)` that precede a redefinition.
/// (The doc block above describes `raw_consumers` below; `FlowInfo` sits between them.)
///
/// BUG-478: forward control flow of the kernel, consulted by the consumer / overwriter
/// scans so they follow EXECUTION paths instead of textual order.
///
/// * `fwd[j] = Some(target)` for a branch at `j` whose resolved target lies AFTER `j`;
///   `cond[j]` = its condition: `None` = unconditional (`BRA join` closing an if/else arm:
///   the scan CONTINUES AT THE TARGET — the code textually after it is the other arm, dead
///   on this path), `Some(Some((p, neg)))` = vector-predicate guard `@P`/`@!P`,
///   `Some(None)` = other condition (uniform guard / predicate operand: always a fork).
/// * `term[j]` — unguarded `EXIT` / `RET`: the path ends here.
/// * Predicate knowledge along a path (`Known`): after `@!P5 BRA skip` falls through, P5
///   is known TRUE until something redefines it, so a later `@!P5 BRA skip2` on the same
///   path is NOT a fork (the same uniform predicate guards both blocks: the infeasible
///   "skip the first block, execute the second" path would otherwise manufacture
///   loop-carried consumers whose segments span the whole loop and exhaust the six
///   scoreboards — every load then overflows onto one barrier with drains).
///
/// Backward branches (loop back-edges) keep the existing treatment: the scan falls
/// through (= the loop-exit path, the guard known FALSE there) and the loop-carried
/// paths are covered by the `edges` / wrap logic of the callers.
struct FlowInfo {
    fwd: Vec<Option<usize>>,
    cond: Vec<Option<Option<(u8, bool)>>>,
    /// Backward guarded branch at `j`: `(p, neg)` of its vector guard (fall-through knowledge).
    back_guard: Vec<Option<(u8, bool)>>,
    term: Vec<bool>,
}

/// Known value of P0..P6 along a scan path: -1 unknown, 0 false, 1 true.
type Known = [i8; 7];

/// Debug bisection of the BUG-478 refinements (CUBIT_BUG478_LEGACY bitmask): 1 = no
/// predicate knowledge, 2 = no RAW-waiter stop, 4 = loop-carried overwriter always,
/// 8 = loop-carried consumer scan always.
fn bug478_legacy(bit: u8) -> bool {
    crate::sched_config::env_var("CUBIT_BUG478_LEGACY").and_then(|v| v.parse::<u8>().ok()).is_some_and(|m| m & bit != 0)
}
const KNOWN_NONE: Known = [-1; 7];

/// `a` knows no more than `b` (every fact of `a` holds in `b`).
fn known_le(a: &Known, b: &Known) -> bool {
    (0..7).all(|p| a[p] == -1 || a[p] == b[p])
}

impl FlowInfo {
    fn build(insns: &[Instruction]) -> FlowInfo {
        use std::collections::HashMap;
        let n = insns.len();
        let mut addr2idx: HashMap<u32, usize> = HashMap::new();
        for (i, ins) in insns.iter().enumerate() {
            addr2idx.insert(ins.addr, i);
        }
        let mut fwd = vec![None; n];
        let mut cond = vec![None; n];
        let mut back_guard = vec![None; n];
        let mut term = vec![false; n];
        for (j, ins) in insns.iter().enumerate() {
            let op = ins.opcode.as_str();
            let vguard: Option<(u8, bool)> = ins
                .guard
                .as_ref()
                .filter(|g| g.pred < 7 && !g.uniform)
                .map(|g| (g.pred, g.negated));
            let guarded = ins.guard.as_ref().is_some_and(|g| g.pred < 7);
            // `BRA.U UP0, lbl` / `BRA !P0, lbl`: a predicate OPERAND makes it conditional.
            let pred_operand = ins
                .operands
                .iter()
                .any(|o| matches!(o, Operand::Pred { num, .. } | Operand::UPred { num, .. } if *num < 7));
            let unconditional = !guarded && !pred_operand;
            if matches!(op, "EXIT" | "RET") {
                // `@P0 EXIT` (the early-out of a CTA-index guard) is NOT a terminator:
                // the path continues when the predicate is false.
                term[j] = unconditional;
                continue;
            }
            if !matches!(op, "BRA" | "JMP") {
                continue;
            }
            let Some(t) = branch_target(ins) else { continue };
            let Some(&ti) = addr2idx.get(&t) else { continue };
            if ti <= j {
                if !pred_operand { back_guard[j] = vguard; }
                continue;
            }
            fwd[j] = Some(ti);
            cond[j] = if unconditional { None } else if pred_operand { Some(None) } else { Some(vguard) };
        }
        FlowInfo { fwd, cond, back_guard, term }
    }

    /// Forget what is known about every predicate written by instruction `j`.
    fn kill(writes_j: &[u16], known: &mut Known) {
        for w in writes_j {
            if (PRED_KEY..PRED_KEY + 7).contains(w) { known[(*w - PRED_KEY) as usize] = -1; }
        }
    }

    /// Successors of `j` in scan order with the predicate knowledge of each path.
    /// Empty = path ends. Two entries = fork (taken first).
    fn next(&self, j: usize, n: usize, known: &Known) -> Vec<(usize, Known)> {
        if self.term[j] {
            return Vec::new();
        }
        let fall = |k: Known| -> Vec<(usize, Known)> { if j + 1 < n { vec![(j + 1, k)] } else { Vec::new() } };
        match self.fwd[j] {
            Some(t) => match self.cond[j] {
                None => vec![(t, *known)],
                Some(Some((p, neg))) => {
                    let taken_val: i8 = if neg { 0 } else { 1 };
                    if bug478_legacy(1) {
                        let mut v = vec![(t, *known)];
                        v.extend(fall(*known));
                        return v;
                    }
                    if known[p as usize] != -1 {
                        if known[p as usize] == taken_val { vec![(t, *known)] } else { fall(*known) }
                    } else {
                        let mut kt = *known; kt[p as usize] = taken_val;
                        let mut kf = *known; kf[p as usize] = 1 - taken_val;
                        let mut v = vec![(t, kt)];
                        v.extend(fall(kf));
                        v
                    }
                }
                Some(None) => {
                    let mut v = vec![(t, *known)];
                    v.extend(fall(*known));
                    v
                }
            },
            None => {
                // backward guarded branch: on the fall-through its guard is known false
                let mut k = *known;
                if let Some((p, neg)) = self.back_guard[j] {
                    if k[p as usize] == -1 { k[p as usize] = if neg { 1 } else { 0 }; }
                }
                fall(k)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn raw_consumers(
    reads: &[Vec<u16>],
    writes: &[Vec<u16>],
    guarded: &[bool],
    flow: &FlowInfo,
    last_setter: usize,
    dsts: &[u16],
    ltop: usize,
    lback: usize,
    edges: &[(usize, usize)],
    n: usize,
) -> (Vec<usize>, bool) {
    // Only the FIRST consumer on each control path needs to wait the write-barrier — once
    // it waits, the load has completed and the destination registers are ready for every
    // later reader. Collect consumers up to and INCLUDING the first UNGUARDED one per path
    // (a guarded first reader may be skipped, so a following reader still needs the wait).
    //
    // BUG-478: "path" is an EXECUTION path — the scan follows forward control flow
    // (`FlowInfo`): an unconditional forward branch continues at its target, a guarded
    // forward branch forks unless the predicate's value is already known on the path.
    // `seen[j]` = (live set, knowledge) pairs already scanned from `j`; a path arriving
    // with no new live register and at least the knowledge of an earlier walk is
    // redundant (that walk explored a superset of its paths and found the same first
    // consumers), which bounds the walk on diamonds and joins.
    let mut waiters: Vec<usize> = Vec::new();
    let mut seen: Vec<Vec<(Vec<u16>, Known)>> = vec![Vec::new(); n];
    let settles = guarded_reader_settles();
    // Back-edges of the loops enclosing the producer: a path reaching one of them with
    // live destinations still unconsumed makes the NEXT iteration's readers consumers.
    let is_backedge = |j: usize| -> bool {
        edges.iter().any(|&(t, b)| t <= last_setter && last_setter <= b && j == b)
    };
    // Returns (exits, open_back): `exits` = the states `(index, live, known)` of every path
    // that left [lo, hi) with unconsumed live destinations — at `hi` itself (the loop-exit
    // fall-through) or at the target of a forward jump out of the range (`@P BRA out` from
    // inside the loop; T-5 refinement: before, every such path was resumed at `lback + 1`,
    // so a consumer at the jump target never waited when an earlier instruction of the
    // fall-through exit code read the register); `open_back` = some path reached an
    // enclosing back-edge with unconsumed live destinations.
    type Exit = (usize, Vec<u16>, Known);
    let scan = |waiters: &mut Vec<usize>, seen: &mut Vec<Vec<(Vec<u16>, Known)>>, lo: usize, hi: usize, dsts: &[u16], known_lo: Known| -> (Vec<Exit>, bool) {
        let mut exits: Vec<Exit> = Vec::new();
        if lo >= hi || dsts.is_empty() { return (exits, false); }
        let mut work: Vec<(usize, Vec<u16>, Known)> = vec![(lo, dsts.to_vec(), known_lo)];
        let mut open_back = false;
        while let Some((start, live0, known0)) = work.pop() {
            let mut live = live0;
            let mut known = known0;
            let mut j = start;
            let mut done = false;
            while j < hi && !live.is_empty() {
                if seen[j].iter().any(|(l, k)| live.iter().all(|d| l.contains(d)) && known_le(k, &known)) {
                    done = true;
                    break;
                }
                seen[j].push((live.clone(), known));
                // BUG-485 (NEEDS_OWNER 34, 2026-11-06): an instruction that OVERWRITES a still-live
                // destination without reading it is a waiter too (WAW). The producer's writeback is
                // asynchronous: without the wait it can land AFTER the overwriter's value and the
                // register ends up holding the dead load's result (ptxas waits the barrier on such
                // overwriters). Before, the register merely dropped out of the live set and a dead
                // load with no reader before an overwriter of another class got no barrier at all
                // (same-class loads of one address stream are issue-ordered and batched instead).
                let reads_live = reads[j].iter().any(|r| live.contains(r));
                let overwrites_live = writes[j].iter().any(|w| live.contains(w));
                if reads_live || overwrites_live {
                    if !waiters.contains(&j) { waiters.push(j); }
                    // NEEDS 37 (`CUBIT_GUARDED_READER_SETTLES=1`): the first reader settles the
                    // barrier guarded or not (its wait is honoured either way -- the ptxas evidence
                    // below); today's rule needs an unguarded one.
                    if !guarded[j] || settles { done = true; break; }
                }
                // (ptxas evidence, 2026-11-06, 50 / 50 sites in the sm_120 census: a wait carried by a
                // PREDICATED instruction is honoured whether or not the guard is true — the next
                // unguarded reader of the same load behind `@P0 SHF … R10` carries no wait of its
                // own — so a guarded overwriter that waited here settles the register for the readers
                // behind it, and the live set drops it like before.)
                live.retain(|d| !writes[j].contains(d));
                if is_backedge(j) && !live.is_empty() { open_back = true; }
                FlowInfo::kill(&writes[j], &mut known);
                let succ = flow.next(j, n, &known);
                match succ.len() {
                    0 => { done = true; break; }       // EXIT / RET / end of text
                    1 => { j = succ[0].0; known = succ[0].1; }
                    _ => {
                        // fork: taken arm on the worklist, fall-through continues here
                        work.push((succ[0].0, live.clone(), succ[0].1));
                        j = succ[1].0;
                        known = succ[1].1;
                    }
                }
            }
            if !done && !live.is_empty() && j >= hi { exits.push((j, live, known)); }
        }
        (exits, open_back)
    };
    let fwd_end = if lback != usize::MAX { (lback + 1).min(n) } else { n };
    let (exits, mut open_back) = scan(&mut waiters, &mut seen, last_setter + 1, fwd_end, dsts, KNOWN_NONE);
    if lback != usize::MAX {
        // the loop-exit paths: each resumes where it left the loop (the fall-through at
        // `lback + 1`, or the target of a forward jump out of the loop) with its own live
        // set and predicate knowledge
        for (j, live, known) in exits {
            let (_, ob) = scan(&mut waiters, &mut seen, j, n, &live, known);
            open_back |= ob;
        }
    }
    let done = !open_back;
    let mut wrap = false;
    // BUG-478: when EVERY forward path found an unguarded consumer inside the iteration
    // (`done`), the barrier is waited before the back-edge and the next iteration's
    // readers are covered — no loop-carried waiter (which would stretch the use over
    // the whole loop and starve the scoreboard colouring).
    if ltop != usize::MAX && last_setter <= lback && (!done || bug478_legacy(8)) {
        // BUG-342: consumers reachable via ANY enclosing back-edge, not only the
        // innermost loop. A producer inside a nested loop whose consumer sits in
        // an outer loop head (textually above, below the outer top) is a genuine
        // loop-carried RAW; scanning only [innermost_top, setter) misses it, so
        // the producer was emitted with NO write barrier (wbar=7) while its
        // consumer waited a barrier armed on a different path -> stale reads on
        // silicon (sm120 i290). Scan the head region of every enclosing loop,
        // innermost first, each with a fresh live set (per-path doctrine).
        let mut enc: Vec<(usize, usize)> = edges
            .iter()
            .copied()
            .filter(|&(t, b)| t <= last_setter && last_setter <= b)
            .collect();
        enc.sort_by_key(|&(t, b)| b - t);
        let mut hi = last_setter;
        for (t, _b) in enc {
            let before = waiters.len();
            scan(&mut waiters, &mut seen, t, hi, dsts, KNOWN_NONE);
            if waiters.len() > before {
                wrap = true;
            }
            hi = t;
        }
    }
    (waiters, wrap)
}

/// Instructions that overwrite a late-latched operand GPR `opk` of a memory op at
/// `i` (WAR hazards) — there can be TWO distinct first-overwriters that must each
/// wait the read-barrier: the linear fall-through one (covers the last loop
/// iteration / straight-line code) and the loop-carried one across the back-edge
/// (covers every non-last iteration). Returns each as (overwriter, wrap).
#[allow(clippy::too_many_arguments)]
fn war_overwriter(
    writes: &[Vec<u16>],
    flow: &FlowInfo,
    i: usize,
    opk: &[u16],
    stop_at: &[usize],
    early: Option<(usize, &[bool])>,
    ltop: usize,
    lback: usize,
    edges: &[(usize, usize)],
    n: usize,
    skip_immutable: bool,
) -> Vec<(usize, bool)> {
    // `early = Some((dist, can_wait))` (CUBIT_SB_SHARE policy): a path that has advanced
    // `dist` instructions from the memory op without meeting an overwriter gets the read
    // barrier waited RIGHT THERE (first waitable instruction) instead of at the far
    // overwriter. A wait is always correct wherever it sits; by then the latch is long
    // released, so it costs nothing — and the use no longer reserves a scoreboard across
    // hundreds of instructions (a gather's address pair rewritten only by the softmax, a
    // reduction store's data rewritten only in the epilogue: such uses took every colour
    // of the HMMA chain between them).
    // `stop_at`: instructions after which the late operand is certainly released on any
    // path through them — for a LOAD, its unguarded RAW waiters: the address is read when
    // the load issues to the memory pipe, strictly before its data (write barrier) returns,
    // so an overwriter beyond such a waiter needs no read-barrier wait (BUG-478 colouring
    // relief: without it the WAR of e.g. a softmax mask `LDS R2, [R0]` stayed pending until
    // the loop's next iteration and reserved a scoreboard over the whole loop body).
    let mut out = Vec::new();
    // Fall-through: first overwriter on EVERY forward execution path (BUG-478: follow
    // forward control flow — an unconditional `BRA join` continues at the join instead
    // of walking into the other, dead arm; a guarded forward branch forks). Within the
    // loop or after it.
    // `need_carried`: some path reaches the loop back-edge (index > lback, or the end of
    // the walk inside the loop) WITHOUT an overwriter — only then can the next iteration's
    // first overwriter be the first to touch the operand. When every path overwrites (and
    // therefore waits the read barrier) inside the iteration, the loop-carried waiter is
    // redundant: it would stretch the use over the whole loop body, and 64 such uses (one
    // per HMMA of a QK chain) exhaust the six scoreboards -> every load overflows onto one
    // barrier with drains (observed: all QK fragment loads on B0, each HMMA waiting for the
    // loads of the NEXT k-step, software pipelining defeated).
    // A path that LEAVES the loop (forward jump past the back-edge, fall-through of the
    // back-edge branch) never re-enters: only a path that reaches an enclosing loop's
    // back-edge instruction itself without an overwriter needs the next iteration's one.
    let in_loop = ltop != usize::MAX && i <= lback;
    let is_backedge_of_i = |j: usize| -> bool {
        edges.iter().any(|&(t, b)| t <= i && i <= b && j == b)
    };
    // Immutable-register guard: when `skip_immutable && early.is_some()`, check whether any
    // reachable instruction (fall-through before `stop_at`, or in an enclosing loop if a path
    // reaches its back-edge) actually writes a register in `opk`. If none does (e.g. stack
    // pointer `R1` written only in the prologue), return empty instead of letting `rb_early`
    // fabricate phantom `:R` barriers.
    if skip_immutable && early.is_some() {
        let mut chk_has_ow = false;
        let mut chk_need_carried = false;
        let mut chk_vis: Vec<Vec<Known>> = vec![Vec::new(); n];
        let mut chk_work: Vec<(usize, Known)> = flow.next(i, n, &KNOWN_NONE);
        while let Some((start, known0)) = chk_work.pop() {
            let mut j = start;
            let mut known = known0;
            loop {
                if j >= n || chk_has_ow { break; }
                if chk_vis[j].iter().any(|k| known_le(k, &known)) { break; }
                chk_vis[j].push(known);
                if writes[j].iter().any(|w| opk.contains(w)) {
                    chk_has_ow = true;
                    break;
                }
                if !bug478_legacy(2) && stop_at.contains(&j) { break; }
                if in_loop && is_backedge_of_i(j) { chk_need_carried = true; }
                FlowInfo::kill(&writes[j], &mut known);
                let succ = flow.next(j, n, &known);
                match succ.len() {
                    0 => break,
                    1 => { j = succ[0].0; known = succ[0].1; }
                    _ => { chk_work.push(succ[0]); j = succ[1].0; known = succ[1].1; }
                }
            }
        }
        if !chk_has_ow && in_loop && (chk_need_carried || bug478_legacy(4)) {
            let outer_top = edges
                .iter()
                .filter(|&&(t, b)| t <= i && i <= b)
                .map(|&(t, _)| t)
                .min()
                .unwrap_or(ltop);
            chk_has_ow = (outer_top..i).any(|j| writes[j].iter().any(|w| opk.contains(w)));
        }
        if !chk_has_ow {
            return Vec::new();
        }
    }
    let mut need_carried = false;
    let mut visited: Vec<Vec<Known>> = vec![Vec::new(); n];
    let mut work: Vec<(usize, Known, usize)> = flow.next(i, n, &KNOWN_NONE)
        .into_iter().map(|(j, k)| (j, k, 1usize)).collect();
    while let Some((start, known0, dist0)) = work.pop() {
        let mut j = start;
        let mut known = known0;
        let mut dist = dist0;
        loop {
            if j >= n { break; }
            if visited[j].iter().any(|k| known_le(k, &known)) { break; }
            visited[j].push(known);
            if writes[j].iter().any(|w| opk.contains(w)) {
                if !out.contains(&(j, false)) { out.push((j, false)); }
                break;
            }
            if !bug478_legacy(2) && stop_at.contains(&j) { break; }
            if let Some((d, can_wait)) = early {
                if dist >= d && can_wait[j] {
                    if !out.contains(&(j, false)) { out.push((j, false)); }
                    break;
                }
            }
            if in_loop && is_backedge_of_i(j) { need_carried = true; }
            FlowInfo::kill(&writes[j], &mut known);
            let succ = flow.next(j, n, &known);
            dist += 1;
            match succ.len() {
                0 => break,
                1 => { j = succ[0].0; known = succ[0].1; }
                _ => { work.push((succ[0].0, succ[0].1, dist)); j = succ[1].0; known = succ[1].1; }
            }
        }
    }
    // Loop-carried: first overwriter at/after the OUTERMOST enclosing loop top in
    // the next iteration (BUG-342): an overwriter in an outer loop head is earlier
    // in re-entry order than any inner one; scanning only [innermost_top, i)
    // missed it and left the late-latched operand unprotected across that edge.
    if in_loop && (need_carried || bug478_legacy(4)) {
        let outer_top = edges
            .iter()
            .filter(|&&(t, b)| t <= i && i <= b)
            .map(|&(t, _)| t)
            .min()
            .unwrap_or(ltop);
        let mut k = outer_top;
        while k < i {
            if writes[k].iter().any(|w| opk.contains(w)) { out.push((k, true)); break; }
            k += 1;
        }
    }
    out
}

#[derive(Clone)]
struct BarUse {
    setters: Vec<usize>,        // instructions that SET the barrier (>1 only for a batched load group)
    waiters: Vec<usize>,        // instructions that must WAIT it
    is_rb: bool,                // true = read-barrier (WAR), false = write-barrier (RAW)
    segs: Vec<(usize, usize)>,  // occupied program-order index ranges (2 for a loop-carried use)
}

/// Build the occupied index segments of a barrier use from its first setter and
/// waiters. A use with only forward waiters occupies one interval [first, maxFwd].
/// A loop-carried use (some waiter is the NEXT iteration's, i.e. index < first)
/// occupies TWO disjoint segments — [first, loopEnd] this iteration and
/// [loopTop, wrapWaiter] the next — leaving the loop's middle free (so it does NOT
/// reserve the whole loop body, unlike a coarse single interval).
fn build_segs(
    first: usize,
    waiters: &[usize],
    ltop: usize,
    lback: usize,
    edges: &[(usize, usize)],
) -> Vec<(usize, usize)> {
    let mut fwd_hi = first;
    let mut wraps: Vec<usize> = Vec::new();
    for &w in waiters {
        if w >= first {
            fwd_hi = fwd_hi.max(w);
        } else {
            wraps.push(w);
        }
    }
    if wraps.is_empty() {
        return vec![(first, fwd_hi)];
    }
    // BUG-342: pair each wrap waiter with the TIGHTEST back-edge that encloses
    // both the producer and the waiter. The setter segment must span to that
    // edge (seg_hi) and the head segment starts at that edge's loop top;
    // waiters in different enclosing loops get one head segment per loop top.
    // Identical to the legacy two-segment shape whenever every wrap waiter
    // lives in the innermost loop (all previously-correct uses unchanged).
    let mut seg_hi = fwd_hi;
    let mut heads: Vec<(usize, usize)> = Vec::new(); // (loop_top, max waiter)
    for &w in &wraps {
        let pick = edges
            .iter()
            .filter(|&&(t, b)| t <= w && w <= b && t <= first && first <= b)
            .min_by_key(|&&(t, b)| b - t)
            .copied();
        let (top, lb) = match pick {
            Some(e) => e,
            None => {
                let lb = if lback != usize::MAX { lback } else { fwd_hi };
                let top = if ltop != usize::MAX { ltop } else { first };
                (top, lb)
            }
        };
        seg_hi = seg_hi.max(lb);
        match heads.iter_mut().find(|(ht, _)| *ht == top) {
            Some(h) => h.1 = h.1.max(w),
            None => heads.push((top, w)),
        }
    }
    let mut out = vec![(first, seg_hi)];
    for (t, hw) in heads {
        out.push((t, hw));
    }
    out
}

/// Correct unified SM120 scoreboard barrier allocator.
///
/// Replaces the legacy greedy per-op write-barrier pass + the separate load-WAR
/// pass with one interval allocation that is occupancy-robust by construction:
///   * every variable-latency producer with a consumer gets a write-barrier and
///     each consumer waits it (RAW); consecutive same-class loads share one
///     counting barrier (batch);
///   * every memory op whose late-latched operand (load address / store data) is
///     overwritten later gets a read-barrier, waited by the overwriter (WAR),
///     including loop-carried overwrites across the back-edge;
///   * the live barrier intervals are coloured onto the 6 physical scoreboards;
///     loop-carried (wrapping) uses reserve a scoreboard for the whole loop body,
///     transient uses time-multiplex the rest; on overflow it DRAINS (forces the
///     reusing instruction to wait the displaced barrier) instead of silently
///     dropping protection or falling back to an occupancy-blind stall.
///
/// MMAs get NO write-barrier (SM120 cooperative-MMA writeback is unscoreboarded,
/// synchronised by issue distance, which the stall pass already provides); an MMA
/// is treated only as a CONSUMER of its input loads.
/// Make an unwaitable `IADD3 ..., RZ` waitable by swapping the RZ last-source
/// with a plain non-RZ earlier source. The wait/barrier denial is purely
/// POSITIONAL (Rc2==RZ forces hi[7:0]=0xFF); the add is commutative, so the
/// swapped form is semantically identical and encodes wait_mask normally.
/// Returns true when the instruction can now carry a wait.
///
/// This matters for the shared-load address WAR: `LDS R, [R5]` followed
/// immediately by `IADD3 R5, PT, PT, R4, imm, RZ` has NO waitable slot in
/// between, and the old producer-side stall fallback does NOT bound the
/// address-latch window — at >=2 CTAs/SM the LDS can be REPLAYED by MIO
/// arbitration and re-latch its address AFTER the bump (measured: skinny
/// tree-reduce, nondeterministic stale-address gathers, 0/16 at 2 CTAs/SM
/// with stall=9; exact with the swapped-IADD3 wait).
fn try_make_waitable(insn: &mut Instruction) -> bool {
    if insn.opcode != "IADD3" || !iadd3_rc2_is_rz(insn) { return false; }
    let reg_idx: Vec<usize> = insn.operands.iter().enumerate().skip(1)
        .filter(|(_, o)| matches!(o, Operand::Reg { .. }))
        .map(|(i, _)| i).collect();
    let Some(&last) = reg_idx.last() else { return false; };
    if !matches!(&insn.operands[last],
                 Operand::Reg { num: 255, neg: false, abs: false, inv: false, .. }) {
        return false;
    }
    for &i in &reg_idx {
        if i == last { break; }
        let ok = matches!(&insn.operands[i],
            Operand::Reg { num, neg: false, abs: false, inv: false, .. } if *num != 255);
        if ok {
            insn.operands.swap(i, last);
            for o in insn.operands.iter_mut() {
                if let Operand::Reg { reuse, .. } = o { *reuse = false; }
            }
            return true;
        }
    }
    false
}

/// Resolved backward branches (loop back-edges), shared by the barrier
/// allocator (BUG-342 wrap liveness) and the scoreboard verifier (BUG-347
/// loop-aware wrap pass).
///
/// Returns (`edges`, `ltop`, `lback`): `edges` = (target_idx, branch_idx) for
/// every backward control-flow edge whose target is STATICALLY resolvable
/// (register-indirect / addr-missing targets are excluded -- the verifier
/// flags those loudly, BUG-347). `ltop[i]`/`lback[i]` = innermost enclosing
/// resolved loop for instruction i (usize::MAX when outside any).
pub(crate) fn resolved_back_edges(insns: &[Instruction]) -> (Vec<(usize, usize)>, Vec<usize>, Vec<usize>) {
    use std::collections::HashMap;
    let n = insns.len();
    let mut addr2idx: HashMap<u32, usize> = HashMap::new();
    for (i, ins) in insns.iter().enumerate() {
        addr2idx.insert(ins.addr, i);
    }
    let mut ltop = vec![usize::MAX; n];
    let mut lback = vec![usize::MAX; n];
    let mut edges: Vec<(usize, usize)> = Vec::new();
    for (j, ins) in insns.iter().enumerate() {
        if !is_control_flow(ins.opcode.as_str()) {
            continue;
        }
        let Some(t) = branch_target(ins) else {
            continue;
        };
        let Some(&ti) = addr2idx.get(&t) else {
            continue;
        };
        if ti > j {
            continue;
        }
        edges.push((ti, j));
        for k in ti..=j {
            let cur = if ltop[k] == usize::MAX {
                usize::MAX
            } else {
                lback[k] - ltop[k]
            };
            if j - ti < cur {
                ltop[k] = ti;
                lback[k] = j;
            }
        }
    }
    (edges, ltop, lback)
}

/// `CUBIT_YIELD_HOLD=<n>` (n = 1 or 2; opt-in, honoured only together with `CUBIT_SYNC_CLASSES=1`):
/// the largest stall at which a word of the fixed-latency datapath outside the tensor loops gives
/// up the yield flag ([`apply_yield_hold`], in front of the OPEX law). Without it nothing changes.
///
/// Measured, not taken from ptxas: he carries the flag on almost every such word at stall 1. The
/// served FC1 as `CUBIT_WAIT_POLICY=1` builds it read 2.57 µs a call faster with the flag off its
/// 955 such words at stall 1 and 2 -- 0.27 % below ptxas's own build (4 096 rows; one card
/// model, free of its power limit; one block, one load order). A schedule of that kernel with
/// the flag also off the 223 such words of its tensor loop read 11 µs a call SLOWER than without
/// those -- so the words of a tensor loop keep their flags.
pub fn yield_hold() -> Option<u8> {
    yield_hold_value().map(|(n, _, _)| n)
}

/// `CUBIT_YIELD_HOLD=<n>n` (`1n` or `2n`, or `1n:nodiv` / `2n:nodiv`): the rule of [`yield_hold`] IN THE NESTS ALONE -- a word gives the
/// flag up only where it stands in a natural loop that holds no tensor word ([`nest_words`]); the words in no
/// loop and the frame of a loop that holds a tensor loop keep theirs, as the tensor loop's words do.
///
/// Measured, as rankings (one block in one load order on each form; 4 096 rows; one card model, free of its
/// power limit): with the flag off the rule's words of the nests alone -- 262 of its 955 words in the served
/// FC1, 261 of 979 in its r33 form -- the kernel read 2.71 ± 0.11 | 6.66 ± 0.11 µs a call faster than with its
/// flags, where the whole rule read 2.54 ± 0.10 | 6.27 ± 0.12; off the rule's words in no loop it read like the
/// schedule with its flags (0.07 ± 0.10 faster | 0.08 ± 0.11 slower), off those of the loop around the tensor
/// loop 0.21 ± 0.10 | 0.63 ± 0.11 µs SLOWER.
pub fn yield_hold_nests() -> bool {
    yield_hold_value().is_some_and(|(_, nests, _)| nests)
}

/// `CUBIT_YIELD_HOLD=<n>n:nodiv` (`1n:nodiv` or `2n:nodiv`): like `<n>n`, skipping any non-tensor
/// natural loop whose exclusive body holds `BRA.DIV` ([`nest_words_nodiv`]). Default off; `1n` and
/// `2n` stay byte for byte unchanged.
pub fn yield_hold_nodiv() -> bool {
    yield_hold_value().is_some_and(|(_, _, nodiv)| nodiv)
}

/// `CUBIT_YIELD_HOLD_FRAME=1` (opt-in; honoured only with `CUBIT_YIELD_HOLD=<n>n` or `<n>n:nodiv`): in the nests the rule of
/// [`yield_hold`] takes the flag ALSO off a word that came in with its own control word -- the FRAME of a text
/// that is scheduled in part (the vendor's control words kept on every word but those of a freed range, which
/// cubit schedules). No stall, wait or barrier moves and nothing outside the nests; a text that is all frame is
/// not touched.
///
/// Why: the record text of the served FC2 is such a text -- his frame, cubit's stage loop -- and all the words
/// of its nest are the frame's, so [`yield_hold_nests`] alone finds no word there. Measured: under these two
/// switches, in the recipe of the record text, FC2 reads 0.124 ± 0.018 % ahead of ptxas (the full form: both
/// load orders, 4 096 rows; one Server card, free of its power limit) -- the flag is off the 216 words of the
/// rule's kind in the nest AS HE SCHEDULED IT, and the text reads 1.03 ± 0.10 µs a call faster than the record
/// text. On the default path and in cubit's own frame FC2 still stands behind ptxas.
pub fn yield_hold_frame() -> bool {
    yield_hold_nests() && crate::sched_config::env_var("CUBIT_YIELD_HOLD_FRAME").as_deref() == Some("1")
}

fn yield_hold_value() -> Option<(u8, bool, bool)> {
    if !crate::sync_class::enabled() {
        return None;
    }
    match crate::sched_config::env_var("CUBIT_YIELD_HOLD").as_deref() {
        Some("1") => Some((1, false, false)),
        Some("2") => Some((2, false, false)),
        Some("1n") => Some((1, true, false)),
        Some("2n") => Some((2, true, false)),
        Some("1n:nodiv") => Some((1, true, true)),
        Some("2n:nodiv") => Some((2, true, true)),
        _ => None,
    }
}

/// The opcodes of [`apply_yield_hold`]: those ptxas's sm_120 schedules (166 modules) carry
/// WITHOUT the yield flag at stall 2 on a word that sets no barrier, the tensor words left out.
/// It leaves out the words on which a flag may be more than a hint -- memory words, `SHFL`,
/// `MUFU`, `BSSY`, `BAR`, `P2R`, the synchronisation words: at stall 2 he carries the flag on
/// every one of them.
pub const HOLD_OPCODES: [&str; 41] = [
    "CS2R", "ELECT", "F2FP", "FADD", "FFMA", "FMNMX", "FMUL", "FSEL", "FSETP", "HADD2", "HFMA2", "HMUL2", "IABS", "IADD",
    "IADD3", "IMAD", "ISETP", "LEA", "LOP3", "MOV", "NOP", "PLOP3", "PRMT", "R2UR", "SEL", "SGXT", "SHF", "UFLO", "UFMUL",
    "UIADD3", "UIMAD", "UISETP", "ULEA", "ULOP3", "UMOV", "UPLOP3", "USEL", "USHF", "UVIMNMX", "VIMNMX", "VOTEU",
];

/// The words of the tensor loops: for every warp tensor word (`QMMA`, `HMMA`, `IMMA`, `DMMA`)
/// the innermost resolved loop around it (`resolved_back_edges`), first word to back edge.
pub fn tensor_loop_words(insns: &[Instruction]) -> Vec<bool> {
    let (_, ltop, lback) = resolved_back_edges(insns);
    let mut inside = vec![false; insns.len()];
    for i in 0..insns.len() {
        if is_warp_mma(insns[i].opcode.as_str()) && ltop[i] != usize::MAX {
            for w in inside.iter_mut().take(lback[i] + 1).skip(ltop[i]) {
                *w = true;
            }
        }
    }
    inside
}

/// The words of the NESTS: a word that stands in a natural loop and in no natural loop that holds a warp tensor
/// word (`QMMA`, `HMMA`, `IMMA`, `DMMA`).
///
/// A natural loop is named by a back edge -- a branch to a word that dominates it -- and holds every word that
/// reaches the branch without passing its target; back edges to one word make one loop. The flow graph is the
/// text's own: a `BRA` goes to its target, and falls through when it is guarded or a `BRA.U` / `BRA.DIV`; `EXIT`
/// and `RET` fall through when guarded; every other word falls through (a register-indirect transfer has no
/// target in the text, a `BSYNC` stands in front of its label). A word the entry does not reach this way -- the
/// blocks behind a register-indirect dispatch -- belongs to the loops it flows into.
///
/// Unlike [`tensor_loop_words`] this does not go by the text's layout: a loop's out-of-line block may stand
/// anywhere in the text, and the words between a loop and that block are not the loop's.
pub fn nest_words(insns: &[Instruction]) -> Vec<bool> {
    let n = insns.len();
    let mut nest = vec![false; n];
    let mut holds_tensor = vec![false; n];
    for body in natural_loops(insns).values() {
        let tensor = (0..n).any(|i| body[i] && is_warp_mma(insns[i].opcode.as_str()));
        for i in (0..n).filter(|&i| body[i]) {
            if tensor {
                holds_tensor[i] = true;
            } else {
                nest[i] = true;
            }
        }
    }
    for (x, &h) in nest.iter_mut().zip(&holds_tensor) {
        *x = *x && !h;
    }
    nest
}

/// The words of the NESTS excluding divergent-branch loops (`CUBIT_YIELD_HOLD=<n>n:nodiv`):
/// every word of [`nest_words`] except those inside any non-tensor natural loop whose exclusive
/// body (the loop's words not belonging to a strictly smaller nested non-tensor natural loop)
/// holds `BRA.DIV`.
pub fn nest_words_nodiv(insns: &[Instruction]) -> Vec<bool> {
    let n = insns.len();
    let loops = natural_loops(insns);
    let mut nest = vec![false; n];
    let mut holds_tensor = vec![false; n];
    let mut non_tensor: Vec<(usize, &Vec<bool>, usize)> = Vec::new();
    for (&h, body) in &loops {
        let tensor = (0..n).any(|i| body[i] && is_warp_mma(insns[i].opcode.as_str()));
        if tensor {
            for (h_flag, &in_body) in holds_tensor.iter_mut().zip(body) {
                if in_body {
                    *h_flag = true;
                }
            }
        } else {
            let sz = body.iter().filter(|&&b| b).count();
            for (n_flag, &in_body) in nest.iter_mut().zip(body) {
                if in_body {
                    *n_flag = true;
                }
            }
            non_tensor.push((h, body, sz));
        }
    }
    let mut holds_div = vec![false; n];
    for &(h, body, sz) in &non_tensor {
        let has_div = (0..n).any(|i| {
            if !body[i] || insns[i].opcode_full != "BRA.DIV" {
                return false;
            }
            !non_tensor
                .iter()
                .any(|&(ch, cbody, csz)| ch != h && body[ch] && csz < sz && cbody[i])
        });
        if has_div {
            for (d_flag, &in_body) in holds_div.iter_mut().zip(body) {
                if in_body {
                    *d_flag = true;
                }
            }
        }
    }
    for ((x, &ht), &hd) in nest.iter_mut().zip(&holds_tensor).zip(&holds_div) {
        *x = *x && !ht && !hd;
    }
    nest
}

/// Opt-in `sm_120`-only 1-bit `yield=0` (`hi[45]: 1 -> 0`) mode for vector `FFMA`
/// loops co-resident with `SHFL` warps (`CUBIT_SM120_SHFL_FFMA_Y0`, RD6 #023).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sm120ShflFfmaY0Mode {
    /// `"1"`: clear `yield_flag` (`hi[45]: 1 -> 0`) on qualifying `FFMA`s keeping `stall` (`S01`/`S02`).
    KeepStall,
    /// `"s2"`: clear `yield_flag` (`hi[45]: 1 -> 0`) and raise `S01 -> S02` on qualifying `FFMA`s.
    MinStall2,
}

/// Parse `CUBIT_SM120_SHFL_FFMA_Y0` strictly through [`crate::sched_config::env_var`].
/// Unset / `""` / `"0"` -> `Ok(None)`; `"1"` -> `KeepStall`; `"s2"` -> `MinStall2`;
/// any other value fails closed.
pub fn sm120_shfl_ffma_y0_request() -> Result<Option<Sm120ShflFfmaY0Mode>, String> {
    match crate::sched_config::env_var("CUBIT_SM120_SHFL_FFMA_Y0").as_deref() {
        None | Some("") | Some("0") => Ok(None),
        Some("1") => Ok(Some(Sm120ShflFfmaY0Mode::KeepStall)),
        Some("s2") => Ok(Some(Sm120ShflFfmaY0Mode::MinStall2)),
        Some(other) => Err(format!(
            "CUBIT_SM120_SHFL_FFMA_Y0: expected 1, s2, or 0, got `{other}`"
        )),
    }
}

/// Opt-in SM120 1-bit `yield=0` (`hi[45]: 1 -> 0`) pass for split-warp `SHFL || FFMA`
/// kernels (RD6 #020 / #023):
/// - Requires at least one `SHFL` instruction in the kernel.
/// - Targets every non-`hand_sched` scalar vector `FFMA` inside any natural loop holding
///   `>= 4` vector `FFMA`s and `0` warp-MMA (`HMMA`/`QMMA`/`IMMA`/`DMMA`/`OMMA`) instructions
///   (and outside any enclosing warp-MMA natural loop), where `ctrl.yield_flag == true`,
///   `ctrl.write_bar == 7 && ctrl.read_bar == 7`, and `(1..=2).contains(&ctrl.stall)`.
/// - Clears `ctrl.yield_flag = false` (`hi[45]: 1 -> 0`), optionally raises `S01 -> S02`
///   under `MinStall2`, and strips `.reuse` operand marks / residue via
///   [`crate::sync_class::drop_reuse`].
///
/// Returns `(flipped_count, reuse_dropped_count)`.
pub fn apply_sm120_shfl_ffma_y0(
    insns: &mut [Instruction],
    mode: Sm120ShflFfmaY0Mode,
) -> (usize, usize) {
    let n = insns.len();
    if n == 0 || !insns.iter().any(|i| i.opcode == "SHFL") {
        return (0, 0);
    }
    let is_any_warp_mma = |op: &str| is_warp_mma(op) || op == "OMMA";
    let loops = natural_loops(insns);
    let mut in_tensor_loop = vec![false; n];
    let mut in_ffma_loop = vec![false; n];
    for body in loops.values() {
        let has_mma = (0..n).any(|i| body[i] && is_any_warp_mma(insns[i].opcode.as_str()));
        if has_mma {
            for (t, &b) in in_tensor_loop.iter_mut().zip(body) {
                if b {
                    *t = true;
                }
            }
        } else {
            let ffma_cnt = (0..n)
                .filter(|&i| body[i] && insns[i].opcode == "FFMA")
                .count();
            if ffma_cnt >= 4 {
                for (f, &b) in in_ffma_loop.iter_mut().zip(body) {
                    if b {
                        *f = true;
                    }
                }
            }
        }
    }

    let mut flipped = 0usize;
    let mut reuse_dropped = 0usize;
    for (i, w) in insns.iter_mut().enumerate() {
        if !in_ffma_loop[i] || in_tensor_loop[i] || w.hand_sched {
            continue;
        }
        if w.opcode != "FFMA"
            || !w.ctrl.yield_flag
            || w.ctrl.write_bar != 7
            || w.ctrl.read_bar != 7
            || !(1..=2).contains(&w.ctrl.stall)
        {
            continue;
        }
        w.ctrl.yield_flag = false;
        if mode == Sm120ShflFfmaY0Mode::MinStall2 && w.ctrl.stall == 1 {
            w.ctrl.stall = 2;
        }
        if crate::sync_class::drop_reuse(w) {
            reuse_dropped += 1;
        }
        flipped += 1;
    }
    (flipped, reuse_dropped)
}

/// The natural loops of a kernel's text on the flow graph [`nest_words`] describes, each by its
/// header: the words it holds (the header among them).
pub(crate) fn natural_loops(insns: &[Instruction]) -> std::collections::BTreeMap<usize, Vec<bool>> {
    let n = insns.len();
    if n == 0 {
        return std::collections::BTreeMap::new();
    }
    let at: std::collections::HashMap<u32, usize> = insns.iter().enumerate().map(|(i, w)| (w.addr, i)).collect();
    let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, w) in insns.iter().enumerate() {
        let mut falls = true;
        match w.opcode.as_str() {
            "BRA" => {
                if let Some(t) = branch_target(w).and_then(|a| at.get(&a).copied()) {
                    succ[i].push(t);
                }
                falls = w.guard.is_some() || matches!(w.opcode_full.as_str(), "BRA.U" | "BRA.DIV");
            }
            "EXIT" | "RET" => falls = w.guard.is_some(),
            _ => {}
        }
        if falls && i + 1 < n {
            succ[i].push(i + 1);
        }
    }
    let mut pred: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, s) in succ.iter().enumerate() {
        for &j in s {
            pred[j].push(i);
        }
    }
    // the words the entry reaches, in reverse postorder
    let mut seen = vec![false; n];
    let mut order: Vec<usize> = Vec::with_capacity(n);
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
    seen[0] = true;
    while let Some(&(v, k)) = stack.last() {
        if k < succ[v].len() {
            stack.last_mut().expect("the stack holds the word").1 += 1;
            let w = succ[v][k];
            if !seen[w] {
                seen[w] = true;
                stack.push((w, 0));
            }
        } else {
            order.push(v);
            stack.pop();
        }
    }
    order.reverse();
    let mut num = vec![usize::MAX; n];
    for (k, &v) in order.iter().enumerate() {
        num[v] = k;
    }
    // immediate dominators (Cooper, Harvey, Kennedy)
    let mut idom = vec![usize::MAX; n];
    idom[0] = 0;
    let mut changed = true;
    while changed {
        changed = false;
        for &v in order.iter().skip(1) {
            let mut new = usize::MAX;
            for &p in &pred[v] {
                if idom[p] == usize::MAX {
                    continue;
                }
                if new == usize::MAX {
                    new = p;
                    continue;
                }
                let (mut a, mut b) = (new, p);
                while a != b {
                    while num[a] > num[b] {
                        a = idom[a];
                    }
                    while num[b] > num[a] {
                        b = idom[b];
                    }
                }
                new = a;
            }
            if new != usize::MAX && idom[v] != new {
                idom[v] = new;
                changed = true;
            }
        }
    }
    // the natural loops, one a header
    let mut loops: std::collections::BTreeMap<usize, Vec<bool>> = std::collections::BTreeMap::new();
    for j in (0..n).filter(|&j| seen[j]) {
        for &k in &succ[j] {
            let mut b = j;
            let dominates = loop {
                if b == k {
                    break true;
                }
                if idom[b] == b {
                    break false;
                }
                b = idom[b];
            };
            if !dominates {
                continue;
            }
            let body = loops.entry(k).or_insert_with(|| {
                let mut v = vec![false; n];
                v[k] = true;
                v
            });
            let mut walk = vec![j];
            while let Some(v) = walk.pop() {
                if !body[v] {
                    body[v] = true;
                    walk.extend(pred[v].iter().copied());
                }
            }
        }
    }
    loops
}

/// [`yield_hold`] on a finished schedule: a word that carries the yield flag at a stall of
/// 1 ..= `max_stall`, sets no barrier, carries no `.reuse` operand, whose opcode is one of
/// [`HOLD_OPCODES`] and that stands in no tensor loop loses the flag. Returns the number of such
/// words. No stall, wait or barrier moves; a hand-scheduled word is not touched.
///
/// What stays out and why: a word that sets a barrier (ptxas carries the flag on 243 696 of
/// 243 720 of them at a stall of 1 … 11, and a waiter one cycle behind a setter WITH the flag
/// does not see the barrier -- clearing it there would arm what the schedule left unarmed); a
/// word with a `.reuse` operand (every one of ptxas's 219 187 carries the flag); the words of a
/// tensor loop (measured: there the flag is worth time).
pub fn apply_yield_hold(insns: &mut [Instruction], max_stall: u8) -> usize {
    apply_yield_hold_in(insns, max_stall, false)
}

/// [`apply_yield_hold`] with the place named: with `nests_alone` ([`yield_hold_nests`]) only a word of the nests
/// ([`nest_words`]) gives the flag up -- a word in no loop and a word of a loop that holds a tensor word keep
/// theirs; without it every word outside the tensor loops does ([`tensor_loop_words`]).
pub fn apply_yield_hold_in(insns: &mut [Instruction], max_stall: u8, nests_alone: bool) -> usize {
    apply_yield_hold_framed(insns, max_stall, nests_alone, false)
}

/// [`apply_yield_hold_in`] with the frame named: with `frame` ([`yield_hold_frame`]) and `nests_alone` a
/// hand-scheduled word of the nests gives the flag up like a word cubit scheduled -- the same kind of word, the
/// same place, nothing else. Without `nests_alone` the frame is not touched.
pub fn apply_yield_hold_framed(insns: &mut [Instruction], max_stall: u8, nests_alone: bool, frame: bool) -> usize {
    apply_yield_hold_opts(insns, max_stall, nests_alone, false, frame)
}

/// [`apply_yield_hold_framed`] with `nodiv` ([`yield_hold_nodiv`]): when `nests_alone && nodiv`,
/// selects [`nest_words_nodiv`] instead of [`nest_words`], skipping non-tensor loops whose
/// exclusive body holds `BRA.DIV`.
pub fn apply_yield_hold_opts(insns: &mut [Instruction], max_stall: u8, nests_alone: bool, nodiv: bool, frame: bool) -> usize {
    let inside: Vec<bool> = if nests_alone {
        let mask = if nodiv { nest_words_nodiv(insns) } else { nest_words(insns) };
        mask.iter().map(|x| !x).collect()
    } else {
        tensor_loop_words(insns)
    };
    let frame = frame && nests_alone;
    let mut cleared = 0;
    for (i, w) in insns.iter_mut().enumerate() {
        if (w.hand_sched && !frame) || inside[i] || !w.ctrl.yield_flag || !(1..=max_stall).contains(&w.ctrl.stall) {
            continue;
        }
        let sets = (w.ctrl.write_bar as usize) < NUM_BARRIERS || (w.ctrl.read_bar as usize) < NUM_BARRIERS;
        let reuse = w.operands.iter().any(|o| matches!(o, Operand::Reg { reuse: true, .. } | Operand::UReg { reuse: true, .. }));
        if sets || reuse || !HOLD_OPCODES.contains(&w.opcode.as_str()) {
            continue;
        }
        w.ctrl.yield_flag = false;
        cleared += 1;
    }
    cleared
}

#[cfg(test)]
mod yield_hold_tests {
    use super::*;

    const NONE: u8 = 7;

    fn word(s: &str, addr: u32, stall: u8, wb: u8) -> Instruction {
        let mut i = crate::parse_sass(s, addr).unwrap();
        i.hand_sched = false;
        i.ctrl.stall = stall;
        i.ctrl.yield_flag = true;
        i.ctrl.write_bar = wb;
        i.ctrl.read_bar = NONE;
        i.ctrl.wait_mask = 0;
        i
    }

    fn flags(k: &[Instruction]) -> Vec<bool> {
        k.iter().map(|x| x.ctrl.yield_flag).collect()
    }

    #[test]
    fn a_datapath_word_at_stall_1_gives_up_the_flag_and_nothing_else_moves() {
        let mut k = vec![
            word("MOV R4, R5", 0x00, 1, NONE),
            word("IADD3 R6, PT, PT, R4, 0x40, RZ", 0x10, 1, NONE),
            word("FMUL R7, R6, R6", 0x20, 1, NONE),
        ];
        let before: Vec<_> = k.iter().map(|x| (x.ctrl.stall, x.ctrl.write_bar, x.ctrl.read_bar, x.ctrl.wait_mask)).collect();
        assert_eq!(apply_yield_hold(&mut k, 1), 3);
        assert_eq!(flags(&k), [false, false, false]);
        assert_eq!(k.iter().map(|x| (x.ctrl.stall, x.ctrl.write_bar, x.ctrl.read_bar, x.ctrl.wait_mask)).collect::<Vec<_>>(), before);
        assert_eq!(apply_yield_hold(&mut k, 1), 0, "a second pass finds nothing");
    }

    #[test]
    fn a_setter_a_reuse_word_another_opcode_and_an_authors_word_keep_the_flag() {
        let mut k = vec![
            word("MUFU.EX2 R8, R8", 0x00, 1, 2),                    // sets a write barrier
            word("FMNMX R10, R10, R6.reuse, PT", 0x10, 1, NONE),     // a `.reuse` operand
            word("LDC R6, c[0x0][0x388]", 0x20, 1, NONE),            // an opcode outside the list
            word("MOV R4, R5", 0x30, 1, NONE),                       // hand-scheduled
            word("MOV R4, R5", 0x40, 1, NONE),
        ];
        k[3].hand_sched = true;
        let mut rb = word("FADD R9, R8, R4", 0x50, 1, NONE);       // sets a read barrier
        rb.ctrl.read_bar = 1;
        k.push(rb);
        assert_eq!(apply_yield_hold(&mut k, 2), 1);
        assert_eq!(flags(&k), [true, true, true, true, false, true]);
    }

    #[test]
    fn the_argument_is_the_largest_stall() {
        let build = || vec![word("MOV R4, R5", 0x00, 1, NONE), word("IADD3 R6, PT, PT, R4, 0x40, RZ", 0x10, 2, NONE), word("FMUL R7, R6, R6", 0x20, 3, NONE)];
        let mut k = build();
        assert_eq!(apply_yield_hold(&mut k, 1), 1);
        assert_eq!(flags(&k), [false, true, true]);
        let mut k = build();
        assert_eq!(apply_yield_hold(&mut k, 2), 2);
        assert_eq!(flags(&k), [false, false, true], "a stall of 3 keeps the flag under either value");
    }

    #[test]
    fn the_words_of_a_tensor_loop_keep_their_flags() {
        // [0] frame | [1 ..= 3] a loop around a tensor word | [4] frame | [5 ..= 6] a loop without one
        let mut k = vec![
            word("MOV R4, R5", 0x00, 1, NONE),
            word("MOV R6, R7", 0x10, 1, NONE),
            word("HMMA.16816.F32 R8, R12, R16, R8", 0x20, 1, NONE),
            word("BRA 0x10", 0x30, 5, NONE),
            word("MOV R9, R10", 0x40, 1, NONE),
            word("IADD3 R6, PT, PT, R4, 0x40, RZ", 0x50, 1, NONE),
            word("BRA 0x50", 0x60, 5, NONE),
        ];
        assert_eq!(tensor_loop_words(&k), [false, true, true, true, false, false, false]);
        assert_eq!(apply_yield_hold(&mut k, 2), 3);
        assert_eq!(flags(&k), [false, true, true, true, false, false, true]);
    }

    #[test]
    fn the_tensor_loop_is_the_innermost_loop_around_the_tensor_word() {
        // an outer loop [0 ..= 5] around the tensor loop [2 ..= 3]: the outer loop's own words are frame
        let mut k = vec![
            word("MOV R4, R5", 0x00, 1, NONE),
            word("MOV R6, R7", 0x10, 1, NONE),
            word("HMMA.16816.F32 R8, R12, R16, R8", 0x20, 1, NONE),
            word("BRA 0x20", 0x30, 5, NONE),
            word("MOV R9, R10", 0x40, 1, NONE),
            word("BRA 0x0", 0x50, 5, NONE),
        ];
        assert_eq!(tensor_loop_words(&k), [false, false, true, true, false, false]);
        assert_eq!(apply_yield_hold(&mut k, 1), 3);
        assert_eq!(flags(&k), [false, false, true, true, false, true]);
    }

    #[test]
    fn the_nests_are_the_loops_that_hold_no_tensor_word() {
        // [0] no loop | [1 ..= 2] a nest | [3] the frame of the loop [3 ..= 7] around the tensor loop [4 ..= 6] | [8] no loop
        let mut k = vec![
            word("MOV R4, R5", 0x00, 1, NONE),
            word("MOV R6, R7", 0x10, 1, NONE),
            word("@P1 BRA 0x10", 0x20, 5, NONE),
            word("MOV R9, R10", 0x30, 1, NONE),
            word("MOV R11, R12", 0x40, 1, NONE),
            word("HMMA.16816.F32 R8, R12, R16, R8", 0x50, 1, NONE),
            word("@P0 BRA 0x40", 0x60, 5, NONE),
            word("@P2 BRA 0x30", 0x70, 5, NONE),
            word("MOV R13, R14", 0x80, 1, NONE),
        ];
        assert_eq!(nest_words(&k), [false, true, true, false, false, false, false, false, false]);
        let all = apply_yield_hold(&mut k.clone(), 2);
        assert_eq!(all, 4, "outside the tensor loop four datapath words carry the flag");
        assert_eq!(apply_yield_hold_in(&mut k, 2, true), 1, "in the nests alone: one");
        assert_eq!(flags(&k), [true, false, true, true, true, true, true, true, true]);
    }

    #[test]
    fn a_nest_holds_its_out_of_line_block_wherever_the_text_puts_it() {
        // the nest [1 ..= 3] leaves for the block [8 ..= 9], which stands BEHIND the tensor loop [5 ..= 6] and returns
        // into the nest: by the flow graph the block is the nest's and the words between them ([4 ..= 7]) are not
        let mut k = vec![
            word("MOV R4, R5", 0x00, 1, NONE),
            word("MOV R6, R7", 0x10, 1, NONE),
            word("@P3 BRA 0x80", 0x20, 5, NONE),
            word("@P1 BRA 0x10", 0x30, 5, NONE),
            word("MOV R9, R10", 0x40, 1, NONE),
            word("HMMA.16816.F32 R8, R12, R16, R8", 0x50, 1, NONE),
            word("@P0 BRA 0x50", 0x60, 5, NONE),
            word("EXIT", 0x70, 1, NONE),
            word("MOV R13, R14", 0x80, 1, NONE),
            word("BRA 0x30", 0x90, 5, NONE),
        ];
        assert_eq!(nest_words(&k), [false, true, true, true, false, false, false, false, true, true]);
        assert_eq!(apply_yield_hold_in(&mut k, 1, true), 2);
        assert_eq!(flags(&k), [true, false, true, true, true, true, true, true, false, true]);
    }

    /// A word that came in with its control word (the frame of a text scheduled in part).
    fn framed(s: &str, addr: u32, stall: u8, wb: u8) -> Instruction {
        let mut i = word(s, addr, stall, wb);
        i.hand_sched = true;
        i
    }

    /// All frame: a word in no loop, a nest [1 ..= 5] (two words of the rule's kind, a setter, a `.reuse`
    /// word, its branch), a tensor loop [6 ..= 8].
    fn framed_kernel() -> Vec<Instruction> {
        vec![
            framed("MOV R4, R5", 0x00, 1, NONE),
            framed("MOV R6, R7", 0x10, 1, NONE),
            framed("IADD3 R6, PT, PT, R6, 0x1, RZ", 0x20, 2, NONE),
            framed("MOV R11, R6", 0x30, 1, 1),
            framed("FMNMX R14, R14, R6.reuse, PT", 0x40, 1, NONE),
            framed("@P1 BRA 0x10", 0x50, 5, NONE),
            framed("MOV R9, R10", 0x60, 1, NONE),
            framed("HMMA.16816.F32 R8, R12, R16, R8", 0x70, 1, NONE),
            framed("@P0 BRA 0x60", 0x80, 5, NONE),
            framed("EXIT", 0x90, 1, NONE),
        ]
    }

    #[test]
    fn a_framed_word_of_a_nest_gives_up_the_flag_only_with_the_frame_named() {
        let mut k = framed_kernel();
        assert_eq!(nest_words(&k), [false, true, true, true, true, true, false, false, false, false]);
        assert_eq!(apply_yield_hold_in(&mut k, 2, true), 0, "the clause alone does not touch the frame");
        assert!(flags(&k).iter().all(|&f| f));
        assert_eq!(apply_yield_hold_framed(&mut k, 2, true, true), 2);
        assert_eq!(flags(&k), [true, false, false, true, true, true, true, true, true, true]);
        let before: Vec<(u8, u8, u8, u8)> = framed_kernel().iter().map(|x| (x.ctrl.stall, x.ctrl.write_bar, x.ctrl.read_bar, x.ctrl.wait_mask)).collect();
        let after: Vec<(u8, u8, u8, u8)> = k.iter().map(|x| (x.ctrl.stall, x.ctrl.write_bar, x.ctrl.read_bar, x.ctrl.wait_mask)).collect();
        assert_eq!(before, after, "no stall, wait or barrier moves");
    }

    #[test]
    fn the_frame_follows_the_largest_stall_and_is_named_for_the_nests_alone() {
        let mut k = framed_kernel();
        assert_eq!(apply_yield_hold_framed(&mut k, 1, true, true), 1, "stall 1 alone");
        assert_eq!(flags(&k), [true, false, true, true, true, true, true, true, true, true]);
        // the whole rule (every word outside the tensor loops) does not take the frame
        let mut k = framed_kernel();
        assert_eq!(apply_yield_hold_framed(&mut k, 2, false, true), 0);
        assert!(flags(&k).iter().all(|&f| f));
        // a word cubit scheduled gives the flag up beside the frame as it does without it
        let mut k = framed_kernel();
        k[1].hand_sched = false;
        assert_eq!(apply_yield_hold_in(&mut k, 2, true), 1);
        assert_eq!(apply_yield_hold_framed(&mut k, 2, true, true), 1);
        assert_eq!(flags(&k), [true, false, false, true, true, true, true, true, true, true]);
    }

    #[test]
    fn nest_words_nodiv_excludes_bra_div_loop_and_its_child_but_keeps_clean_outer_loop() {
        // Outer clean loop [1..=8] encloses inner BRA.DIV loop [2..=6] (which has OOL [10..=11]
        // and a nested 2-word spin loop [4..=5]); word 0 and EXIT [9] are outside all loops.
        let k = vec![
            word("MOV R1, RZ", 0x00, 1, NONE),
            word("MOV R2, R1", 0x10, 1, NONE),            // outer excl
            word("MOV R3, R2", 0x20, 1, NONE),            // inner div hdr
            word("BRA.DIV UR4, 0xa0", 0x30, 1, NONE),     // BRA.DIV -> OOL at 0xa0
            word("MOV R4, R3", 0x40, 1, NONE),            // spin hdr inside div
            word("@P2 BRA 0x40", 0x50, 1, NONE),          // spin back edge
            word("@P1 BRA 0x20", 0x60, 1, NONE),          // div back edge
            word("MOV R5, R2", 0x70, 1, NONE),            // outer excl
            word("@P0 BRA 0x10", 0x80, 1, NONE),          // outer back edge
            word("EXIT", 0x90, 1, NONE),
            word("MOV R6, R3", 0xa0, 1, NONE),            // OOL block of div
            word("BRA 0x40", 0xb0, 1, NONE),              // return into div
        ];
        // Plain nest_words includes outer, div, spin, and OOL.
        assert_eq!(
            nest_words(&k),
            [false, true, true, true, true, true, true, true, true, false, true, true]
        );
        // nest_words_nodiv keeps ONLY outer exclusive words (1, 7, 8) and excludes div + spin + OOL.
        assert_eq!(
            nest_words_nodiv(&k),
            [false, true, false, false, false, false, false, true, true, false, false, false]
        );
        let mut k2 = k.clone();
        assert_eq!(apply_yield_hold_opts(&mut k2, 2, true, true, false), 2);
        assert_eq!(
            flags(&k2),
            [true, false, true, true, true, true, true, false, true, true, true, true]
        );
    }
}

/// What one run of the barrier allocator tells [`reallocate_barriers`] under `CUBIT_CONST_ALONE`
/// (see [`const_alone`]); a flight is the runs of words a use is pending on.
#[derive(Default)]
struct ColourReport {
    /// the uses that found no scoreboard free at their turn of the colouring and did not go back
    /// onto the barrier of their batch: (a read barrier?, the first setter, the flight)
    over: Vec<(bool, usize, Flight)>,
    /// the loads of the batches of constant loads that were taken apart: (the batch's first
    /// load, the load, the flight of the use that carries it)
    apart: Vec<(usize, usize, Flight)>,
    /// (for the trial of `CUBIT_SB_KIND`) every use the loop coloured: ((a read barrier?, the
    /// first setter), its scoreboard, its flight)
    coloured: Vec<((bool, usize), u8, Flight)>,
    /// of those, the uses that took their scoreboard by the clause: (a read barrier?, the first
    /// setter)
    by_kind: Vec<(bool, usize)>,
}

/// The runs of words a use is pending on, first word to last.
type Flight = Vec<(usize, usize)>;

/// Environment-free variant of [`reallocate_barriers`] taking an explicit `sync_classes` flag.
pub fn reallocate_barriers_with_config(
    insns: &mut [Instruction],
    table: Option<&IsaTable>,
    sync_classes: bool,
) {
    let scfg = crate::sched_config::SchedConfig {
        sync_classes: Some(sync_classes),
        ..Default::default()
    };
    with_env_free_config(&scfg, || reallocate_barriers(insns, table));
}

pub fn reallocate_barriers(insns: &mut [Instruction], table: Option<&IsaTable>) {
    // CUBIT_LOAD_TOP, the mirror clause (`load_top::mirror`): what the same recipe writes without
    // the switch -- the whole allocation asked a second time, on a copy and in silence, with
    // `load_top` and `sb_apart` read as off: a word, its read barrier and the scoreboards it waits
    let before: Option<Vec<(u8, u8)>> = if load_top() {
        let mut copy = insns.to_vec();
        UNSWITCHED.with(|u| u.set(true));
        reallocate_barriers(&mut copy, table);
        UNSWITCHED.with(|u| u.set(false));
        Some(copy.iter().map(|x| (x.ctrl.read_bar, crate::store_paths::waits(x))).collect())
    } else {
        None
    };
    let before = before.as_deref();
    let clause = if effective_sm120_v5() {
        None
    } else {
        effective_sb_kind(table)
    };
    if !const_alone() {
        match clause {
            None => {
                reallocate_barriers_in(insns, table, None, None, false, before);
            }
            Some(mode) => {
                let back = kind_trial(insns, table, None, mode);
                reallocate_barriers_in(insns, table, None, Some(&back), false, before);
            }
        }
        return;
    }
    // CUBIT_CONST_ALONE: which batches of constant loads stand apart is found by trial, on
    // copies. A batch stays as it was when one of its loads finds no scoreboard free and cannot
    // go back onto the barrier of its batch, and when a use that has a scoreboard to itself
    // without the rule loses it to a load that stands alone across its flight -- the rule takes
    // a scoreboard only while one is free.
    let base = reallocate_barriers_in(&mut insns.to_vec(), table, None, None, true, None);
    let touch = |a: &[(usize, usize)], b: &[(usize, usize)]| a.iter().any(|&(a0, a1)| b.iter().any(|&(b0, b1)| a0 <= b1 && b0 <= a1));
    let mut keep: Vec<usize> = Vec::new();
    loop {
        let run = reallocate_barriers_in(&mut insns.to_vec(), table, Some(&keep), None, true, None);
        let mut blame: Vec<usize> = Vec::new();
        for (is_rb, first, flight) in &run.over {
            if let Some(a) = run.apart.iter().find(|a| !*is_rb && a.1 == *first) {
                blame.push(a.0);
            } else if !base.over.iter().any(|b| b.0 == *is_rb && b.1 == *first) {
                blame.extend(run.apart.iter().filter(|a| touch(&a.2, flight)).map(|a| a.0));
            }
        }
        blame.retain(|b| !keep.contains(b));
        blame.sort_unstable();
        blame.dedup();
        if blame.is_empty() {
            break;
        }
        keep.extend(blame);
    }
    if !unswitched() && crate::sched_config::env_var("CUBIT_DUMP_COLOUR").is_some() {
        keep.sort_unstable();
        eprintln!("CONST_ALONE batches kept whole (by their first load): {keep:?}");
    }
    // (the sets first, the numbers behind them: the same trial and the same sentence)
    let back = clause.map(|mode| kind_trial(insns, table, Some(&keep), mode));
    reallocate_barriers_in(insns, table, Some(&keep), back.as_deref(), false, before);
}

/// The trial of `CUBIT_SB_KIND` ([`SbKind`]), on copies: the uses of the two kinds that go back
/// to the colouring without the switch -- (a read barrier?, the first setter). A use of another
/// kind that has a scoreboard to itself without the switch and finds none under it sends back
/// the uses of the two kinds that the clause moved onto its scoreboard across its flight (where
/// there is none, nothing goes back for it: it is named and left); the trial is run again until
/// it finds no use to send back. Its report goes to [`take_kind_report`].
fn kind_trial(insns: &[Instruction], table: Option<&IsaTable>, const_keep: Option<&[usize]>, mode: SbKind) -> Vec<(bool, usize)> {
    let base = reallocate_barriers_in(&mut insns.to_vec(), table, const_keep, None, true, None);
    let touch = |a: &[(usize, usize)], b: &[(usize, usize)]| a.iter().any(|&(a0, a1)| b.iter().any(|&(b0, b1)| a0 <= b1 && b0 <= a1));
    let moved = |run: &ColourReport, k: &(bool, usize), b: u8| run.by_kind.contains(k) && base.coloured.iter().any(|(bk, bb, _)| bk == k && *bb != b);
    let mut back: Vec<(bool, usize)> = Vec::new();
    let mut lost: Vec<(bool, usize)> = Vec::new();
    let run = loop {
        let run = reallocate_barriers_in(&mut insns.to_vec(), table, const_keep, Some(&back), true, None);
        let mut blame: Vec<(bool, usize)> = Vec::new();
        for (is_rb, first, flight) in &run.over {
            let key = (*is_rb, *first);
            if run.by_kind.contains(&key) || base.over.iter().any(|o| (o.0, o.1) == key) {
                continue;
            }
            if !lost.contains(&key) {
                lost.push(key);
            }
            // who took it: the uses of the two kinds that the clause moved onto the scoreboard this
            // use has without the switch, across its flight. Where there is none (another use
            // holds that scoreboard now) nothing goes back for it: the use is named and left
            let home = base.coloured.iter().find(|(k, _, _)| *k == key).map(|(_, b, _)| *b);
            blame.extend(run.coloured.iter().filter(|(k, b, f)| moved(&run, k, *b) && Some(*b) == home && touch(f, flight)).map(|(k, _, _)| *k));
        }
        blame.retain(|k| !back.contains(k));
        blame.sort_unstable();
        blame.dedup();
        if blame.is_empty() {
            break run;
        }
        back.extend(blame);
    };
    let report = KindReport {
        read: run.by_kind.iter().filter(|k| k.0).count(),
        global: run.by_kind.iter().filter(|k| !k.0).count(),
        moved: run.coloured.iter().filter(|(k, b, _)| moved(&run, k, *b)).count(),
        back: back.len(),
        lost,
        still: run.over.iter().map(|o| (o.0, o.1)).filter(|k| !run.by_kind.contains(k) && !base.over.iter().any(|o| (o.0, o.1) == *k)).collect(),
    };
    KIND_REPORT.with(|r| *r.borrow_mut() = Some((mode, report)));
    back
}

/// The barrier allocator. `const_keep`: `None` without `CUBIT_CONST_ALONE`; under it the batches
/// of constant loads (by their first load) that stay as they are. `kind_back`: `None` without
/// `CUBIT_SB_KIND`; under it the uses that are coloured as without the switch ([`kind_trial`]).
/// `trial`: a run on a copy -- no dump and no verifier line is printed. `before`: `None` but in
/// the run that writes the schedule under `CUBIT_LOAD_TOP`; there, a word, the read barrier and
/// the scoreboards it waits in the schedule of the same recipe without the switch (the mirror
/// clause, `crate::load_top::mirror`).
fn reallocate_barriers_in(
    insns: &mut [Instruction],
    table: Option<&IsaTable>,
    const_keep: Option<&[usize]>,
    kind_back: Option<&[(bool, usize)]>,
    trial: bool,
    before: Option<&[(u8, u8)]>,
) -> ColourReport {
    let n = insns.len();
    if n == 0 { return ColourReport::default(); }
    // (the run that asks what the recipe writes without the switches prints nothing either)
    let quiet = trial || unswitched() || is_env_free();
    // Preserve mode: a fully hand-scheduled kernel owns its schedule verbatim
    // (still run the read-only scoreboard verifier on it when requested).
    if insns.iter().all(|x| x.hand_sched) {
        if !quiet && crate::sched_config::env_var("CUBIT_VERIFY").is_some() {
            verify_scoreboard(insns, table);
        }
        return ColourReport::default();
    }

    let rk = |u: bool, r: u16| -> u16 { ((u as u16) << 9) | r };

    let sync_on = crate::sync_class::enabled();
    // RD8 Front T C5: snapshot valid dynamic `LDGDEPBAR[W0..W5]` write barriers and compute
    // `depbar_res` BEFORE clearing non-frozen barrier fields so `W1..W5` are never clobbered.
    let saved_ldgdepbar_wb: Vec<Option<u8>> = insns
        .iter()
        .map(|ins| (ins.opcode == "LDGDEPBAR" && ins.ctrl.write_bar < 6).then_some(ins.ctrl.write_bar))
        .collect();
    let depbar_res: u8 = if sync_on {
        crate::sync_class::depbar_reserved_mask(insns)
    } else {
        0
    };

    // Clear barrier fields on non-frozen insns (keep stalls/yields from `schedule`).
    for ins in insns.iter_mut() {
        if !ins.hand_sched {
            ins.ctrl.write_bar = 7;
            ins.ctrl.read_bar = 7;
            ins.ctrl.wait_mask = 0;
        }
    }

    // addr -> index, and innermost loop [top, back] per instruction.
    // `edges` = every resolved backward branch (target_idx, branch_idx): the
    // loop-NEST view for BUG-342 wrap-liveness (consumers / WAR overwriters can
    // sit in ANY enclosing loop, not only the innermost one).
    let (edges, ltop, lback) = resolved_back_edges(insns);
    // BUG-478: forward control flow for path-following consumer / overwriter scans
    // (only consulted when `cfg` is `None`, i.e. `!sync_on`).
    let flow = if sync_on { None } else { Some(FlowInfo::build(insns)) };

    let mut writes: Vec<Vec<u16>> = Vec::with_capacity(n);
    let mut reads: Vec<Vec<u16>> = Vec::with_capacity(n);
    for x in insns.iter() {
        let (d, s) = dest_and_src_regs(x);
        writes.push(d.into_iter().map(|(u, r)| rk(u, r)).collect());
        reads.push(s.into_iter().map(|(u, r)| rk(u, r)).collect());
    }
    // CUBIT_SYNC_CLASSES: the ordering tokens of the synchronisation words (the async-proxy
    // fence, the mbarrier init) are pseudo-registers here -- the word that sets one gets a write
    // barrier, the next word of the family waits it; and the acquire's `CCTL.IVALL` reads what
    // the `.STRONG` load in front of it writes (the invalidate waits the load's barrier).
    let is_sm10x_table = table.is_some_and(|t| matches!(t.target_sm(), 100 | 103));
    if sync_on {
        for i in 0..n {
            if let Some(crate::sync_class::WriteBar::Token(t)) = crate::sync_class::classify(&insns[i]).map(|c| c.write_bar) {
                writes[i].push(t);
                // sm_10x USETMAXREG.DEALLOC.CTAPOOL: wait TOKEN_REGPOOL at the first non-NOP/non-EXIT
                // instruction on the fall-through path (leaves DEALLOC immediately before EXIT bare).
                if is_sm10x_table && t == crate::sync_class::TOKEN_REGPOOL {
                    if let Some(w) = ((i + 1)..n).find(|&k| {
                        let kop = insns[k].opcode.as_str();
                        kop != "NOP" && kop != "ELECT" && !crate::sync_class::never_executes(&insns[k])
                    }) {
                        if insns[w].opcode != "EXIT" && !reads[w].contains(&t) {
                            reads[w].push(t);
                        }
                    }
                }
            }
            // tcgen05 LDTM reads TMEM asynchronously: tag its write barrier with TOKEN_TMEM so a
            // following SYNCS.ARRIVE does not release TMEM back to the MMA warp while LDTM is live.
            if insns[i].opcode == "LDTM" {
                writes[i].push(crate::sync_class::TOKEN_TMEM);
            }
            for t in crate::sync_class::token_reads(&insns[i]) {
                if !reads[i].contains(&t) { reads[i].push(t); }
            }
            if let Some(k) = crate::sync_class::acquire_load(insns, i) {
                for w in writes[k].clone() {
                    if !reads[i].contains(&w) { reads[i].push(w); }
                }
            }
            // the end of a collective region waits what the region produced
            if let Some((_, e)) = crate::sync_class::collective_region(insns, i) {
                for w in writes[i].clone() {
                    if !reads[e].contains(&w) { reads[e].push(w); }
                }
            }
        }
    }
    // `depbar_res` was computed above from pre-clear `LDGDEPBAR[Wx]` & `DEPBAR.* SB<b>` state.
    // CUBIT_SYNC_CLASSES: the scans run on the control-flow graph (`cfg_flow`) instead of the
    // text: nvcc's layout keeps slow paths behind the last EXIT that return with a backward
    // `BRA` (not loops), `BRA.DIV` falls through, `BRX` dispatches through a table.
    let cfg = if sync_on { Some(crate::cfg_flow::Cfg::build(insns)) } else { None };
    let copy_group = crate::sync_class::uses_copy_group(insns);
    let has_direct_ldgsts = !copy_group && insns.iter().any(|x| x.opcode == "LDGSTS" && !crate::sync_class::never_executes(x));
    let ldgsts_cfg = if cfg.is_none() && has_direct_ldgsts {
        Some(crate::cfg_flow::Cfg::build(insns))
    } else {
        None
    };
    let mut can_wait: Vec<bool> = insns.iter().map(|x| insn_can_set_wait_mask(x, table)).collect();
    let can_wb: Vec<bool> = insns.iter().map(|x| insn_can_set_write_bar(x, table)).collect();
    // A consumer is "guarded" if it executes under a non-PT predicate (may be skipped) —
    // then a following reader still needs the producer's write-barrier wait.
    let guarded: Vec<bool> = insns.iter()
        .map(|x| x.guard.as_ref().is_some_and(|g| g.pred < 7)).collect();
    // (the register key of each instruction's guard predicate, for CUBIT_SYNC_CLASSES)
    let guard_key: Vec<Option<u16>> = insns.iter()
        .map(|x| x.guard.as_ref().filter(|g| g.pred < 7)
            .map(|g| rk(g.uniform, if g.uniform { UPRED_KEY + g.pred as u16 } else { PRED_KEY + g.pred as u16 })))
        .collect();

    let mut uses: Vec<BarUse> = Vec::new();
    // Fixed barrier colour for uses pushed by the PINNED pass below (None for
    // normal allocator-coloured uses).
    let mut pin_of: Vec<Option<u8>> = Vec::new();
    // CUBIT_WAIT_POLICY: the uses that are coloured (the numbers of the allocation stay) and not
    // written -- the read barrier of a plain shared load whose base a younger plain shared load
    // rewrites, a set of scale loads that became part of another -- and the read-barrier uses of
    // the `SYNCS.ARRIVE` words (use, word).
    let policy = wait_policy() && cfg.is_some();
    // CUBIT_LOAD_COVER: the uses a younger shared load stands for -- neither coloured nor written
    let cover_mode = effective_load_cover_mode(table);
    let cover = cover_mode.is_some() && cfg.is_some();
    let cover_all = matches!(cover_mode, Some(LoadCoverMode::AllSmem)) && cfg.is_some();
    let sb_dealias_on = effective_sb_dealias(table) && cfg.is_some();
    let sm120_v5 = !trial && effective_sm120_v5() && cfg.is_some();
    let sm10x_mode_a = sm10x_mode_a_default(table);
    let same_guard = |a: &Instruction, b: &Instruction| -> bool {
        match (&a.guard, &b.guard) {
            (None, None) => true,
            (Some(x), Some(y)) => x.pred == y.pred && x.negated == y.negated && x.uniform == y.uniform,
            _ => false,
        }
    };
    let hand_sched_flags: Vec<bool> = insns.iter().map(|x| x.hand_sched).collect();
    let mut covered: Vec<usize> = Vec::new();
    let mut not_written: Vec<usize> = Vec::new();
    let mut arrive_uses: Vec<(usize, usize)> = Vec::new();
    // BUG-478: per load, its UNGUARDED RAW waiters — past them the load's address latch
    // is certainly released (see `war_overwriter::stop_at`).
    let mut raw_stop: Vec<Vec<usize>> = vec![Vec::new(); n];
    // CUBIT_CONST_ALONE: per constant load of a batch that was taken apart, the first load of
    // that batch (see `const_alone`), and the first load of the batch with the same first readers
    // -- the load that leads its set (a load with readers of its own leads itself)
    let mut const_batch: Vec<Option<usize>> = vec![None; n];
    let mut const_lead: Vec<usize> = (0..n).collect();
    // CR17-R3 (`CUBIT_LDS_DEBATCH=1`, gated `regcount >= 64`): twin of `const_batch` for
    // staggered-consumer straight-line plain `LDS` batches (protects `regcount <= 63` byte-exact).
    let eff_regcount: usize = KERNEL_REGCOUNT
        .with(|c| c.get())
        .map(|v| v as usize)
        .unwrap_or_else(|| crate::tensor_yield::max_gpr_count(insns));
    let lds_debatch_on: bool = !sm10x_mode_a
        && eff_regcount >= 64
        && crate::sb_dealias::lds_debatch_request().unwrap_or(false);
    // A127 Pinpoint B: under `SbKind::Wide` without `CUBIT_DRAM_WAVE_COALESCE=1` (e.g.
    // `woa_v3c_mt2` `nea_sbrb_r3_r6_hold4` and `sparse_mla_dec` `ca_nea_r3_r5`), pre-colouring
    // `lds_batch` reshuffles `Wide` colouring under 6-SB contention before `wait_drained` reclaims
    // dead waits (cutting long-flight `LDS`/`MUFU` uses and adding extra wait instructions).
    // Gate pre-colouring `CR17-R3` strictly to `sm120_v5`, non-`Wide`, or
    // `CUBIT_DRAM_WAVE_COALESCE=1`, while running the upgraded post-`wait_drained` `CR17-R3` pass
    // for all `lds_debatch_on` modes (`0` cuts on `mt2`/`sparse_mla_dec`, 100 % parity on
    // `mt4`/`mt3`/`sk1`/`mt1`).
    let lds_debatch_pre: bool = lds_debatch_on
        && (sm120_v5
            || effective_sb_kind(table) != Some(SbKind::Wide)
            || crate::sb_dealias::dram_wave_coalesce_request().unwrap_or(false));
    let mut lds_batch: Vec<Option<usize>> = vec![None; n];
    let mut lds_lead: Vec<usize> = (0..n).collect();
    // (the first readers of the results of `set`, found as the batching below finds a group's)
    let first_readers = |set: &[usize]| -> Vec<usize> {
        let last = *set.last().unwrap();
        let mut gd: Vec<u16> = set.iter().flat_map(|&g| writes[g].clone()).collect();
        gd.sort_unstable();
        gd.dedup();
        let mut w = match &cfg {
            Some(c) => {
                let guarded_here: Vec<bool> = (0..n).map(|j| guarded[j] && !guard_key[j].is_some_and(|k| gd.contains(&k))).collect();
                c.first_consumers(&reads, &writes, &guarded_here, set, &gd, guarded_reader_settles(), &[]).0
            }
            None => raw_consumers(&reads, &writes, &guarded, flow.as_ref().unwrap(), last, &gd, ltop[last], lback[last], &edges, n).0,
        };
        w.sort_unstable();
        w
    };

    // CUBIT_LOAD_TOP (see `load_top`): the natural loops that have a top -- the `BRA` that ends
    // the block of the header --, and the uses that wait there with what the rule made of them
    let top_loops: Option<Vec<crate::load_top::Loop>> = match &cfg {
        Some(c) if load_top() => {
            let arms: Vec<bool> = insns.iter().map(|x| insn_needs_write_bar(x, table, true)).collect();
            Some(crate::load_top::tops(insns, c, &can_wait, &arms))
        }
        _ => None,
    };
    let mut topped: Vec<(usize, crate::load_top::Cover)> = Vec::new();

    // First SMEM readers / CTA barriers reachable from a direct-write-barrier `LDGSTS` group.
    // Under `CUBIT_WAIT_POLICY=1` (nvcc overlap policy), double-buffered loops overlap `LDGSTS`
    // into one SMEM stage with `LDS` from another and synchronize at CTA barriers or copy-group
    // commits (`LDGDEPBAR` / `ARRIVES.LDGSTSBAR`), so only CTA/sync barriers act as consumers there.
    let is_ldgsts_waiter = |ins: &Instruction| -> bool {
        if policy {
            crate::sync_class::is_ldgsts_sync_barrier(ins)
        } else {
            crate::sync_class::is_ldgsts_smem_consumer(ins)
        }
    };
    let ldgsts_consumers = |c: &crate::cfg_flow::Cfg, setters: &[usize]| -> (Vec<usize>, Vec<usize>) {
        let mut waiters: Vec<usize> = Vec::new();
        let mut live_on = vec![false; n];
        let (Some(&first), Some(&last)) = (setters.iter().min(), setters.iter().max()) else {
            return (waiters, Vec::new());
        };
        // Mark the entire contiguous span `first..=last` live so non-adjacent `LDGSTS` batches
        // (with intervening non-waiter instructions) leave no hole in `segs`.
        live_on[first..=last].fill(true);
        let settles = guarded_reader_settles();
        let mut seen = vec![false; n];
        let mut work: Vec<usize> = c.succ[last].clone();
        while let Some(j) = work.pop() {
            if setters.contains(&j) || seen[j] {
                continue;
            }
            seen[j] = true;
            live_on[j] = true;
            if is_ldgsts_waiter(&insns[j]) {
                if !waiters.contains(&j) {
                    waiters.push(j);
                }
                if !guarded[j] || settles {
                    continue;
                }
            }
            work.extend(c.succ[j].iter().copied());
        }
        waiters.sort_unstable();
        let on: Vec<usize> = (0..n).filter(|&k| live_on[k]).collect();
        (waiters, on)
    };

    // ---- RAW: variable-latency producers (loads batched, MMA excluded) ----
    let mut i = 0usize;
    while i < n {
        let op = insns[i].opcode.as_str();
        // Direct async global->shared copy (`LDGSTS` without `LDGDEPBAR` / `ARRIVES.LDGSTSBAR`):
        // writes SMEM (no GPR destination), so `dest_regs` is empty. Batch consecutive `LDGSTS`
        // onto one counting write barrier (`W<bar>`) and wait at the first reachable SMEM reader
        // (`LDS`/`LDSM`/`LD`/`ATOMS`) or CTA/warp sync (`BAR`/`SYNCS`/`MEMBAR`/`WARPSYNC`/`FENCE`).
        if op == "LDGSTS" && !copy_group && !crate::sync_class::never_executes(&insns[i]) && can_wb[i] && !insns[i].hand_sched {
            let c = cfg.as_ref().or(ldgsts_cfg.as_ref()).expect("CFG built when direct LDGSTS present");
            let mut group = vec![i];
            let mut j = i + 1;
            while j < n {
                // Do not merge across a CFG branch target (e.g. prologue LDGSTS before a loop header).
                if c.pred[j].iter().any(|&p| p != j - 1) {
                    break;
                }
                let opj = insns[j].opcode.as_str();
                if is_control_flow(opj) || is_ldgsts_waiter(&insns[j]) {
                    break;
                }
                if opj == "LDGSTS" {
                    if !crate::sync_class::never_executes(&insns[j]) && can_wb[j] && !insns[j].hand_sched {
                        group.push(j);
                    }
                } else if insn_needs_write_bar(&insns[j], table, true) && !is_warp_mma(opj) && can_wb[j] && !insns[j].hand_sched {
                    break;
                }
                j += 1;
            }
            let last = *group.last().unwrap();
            let (waiters, on) = ldgsts_consumers(c, &group);
            if !waiters.is_empty() {
                let settles = guarded_reader_settles();
                let stops: Vec<usize> = waiters.iter().copied().filter(|&w| settles || !guarded[w]).collect();
                for &g in &group {
                    raw_stop[g] = stops.clone();
                }
                uses.push(BarUse {
                    setters: group,
                    waiters,
                    is_rb: false,
                    segs: crate::cfg_flow::runs(&on),
                });
                pin_of.push(None);
            }
            i = last + 1;
            continue;
        }
        // EXPERIMENT (CUBIT_MMA_WB): also scoreboard the MMA so its loop-carried accumulator
        // writeback is deterministic (consumers wait it) instead of distance/phasing-based.
        let mma_wb = crate::sched_config::env_var("CUBIT_MMA_WB").is_some();
        let is_prod = (insn_needs_write_bar(&insns[i], table, true) || (mma_wb && is_warp_mma(op)))
            && can_wb[i] && !insns[i].hand_sched;
        if !is_prod { i += 1; continue; }
        // Batch consecutive same-LATENCY memory loads onto one counting barrier (not the
        // learned scalar variable-latency producers, REDUX/SHFL — those get their own
        // barrier). A SM120 write barrier is last-only, so a consumer waiting it only
        // guarantees the most-recently-issued load on it. Sharing is therefore safe ONLY
        // among loads that complete in issue order — i.e. the SAME opcode and SAME access
        // width. Mixing e.g. LDG.E.128 with LDG.E (different latency) lets the wide/slow
        // load finish AFTER the barrier clears → the consumer reads a stale value.
        let width_of = |of: &str| -> u8 {
            if of.contains(".256") { 32 } else if of.contains(".128") { 16 } else if of.contains(".64") { 8 }
            else if of.contains(".U16") || of.contains(".S16") { 2 }
            else if of.contains(".U8") || of.contains(".S8") { 1 } else { 4 }
        };
        // Batch only consecutive loads of identical opcode AND width (same latency class):
        // a last-only barrier waited once then drains the whole group because same-class
        // loads retire in issue order. Mixing classes (e.g. LDG.E.128 + LDG.E) is unsafe
        // (the slow one finishes after the barrier clears) and is excluded by the key below.
        //
        // MEMORY loads additionally require the SAME ADDRESS STREAM (same base register,
        // immediate offsets within one 128-byte line, base not redefined in between).
        // Same opcode+width does NOT imply in-order completion:
        //  - GLOBAL: two LDG.E from different streams (e.g. a small L2-resident table vs
        //    scattered cache rows) complete in cache-outcome order, so the last-only
        //    barrier clears on the fast one while the slow one is still in flight -> the
        //    consumer reads a STALE register. (Observed: deterministic wrong QK logits
        //    whenever prior kernels left the L2 warm; cold-context runs pass because all
        //    streams miss alike. ptxas batches only contiguous same-line loads — e.g. its
        //    4 slot-index loads on one barrier — and gives scattered loads separate
        //    barriers.)
        //  - SHARED/LOCAL: retirement is NOT issue-ordered across different smem addresses
        //    at >=2 CTAs/SM (cross-CTA MIO/LSU arbitration). Measured (skinny_fp8_mm
        //    split-K reduce, 8x LDS from 1KB-apart addresses batched on one barrier with
        //    a single consumer wait): nondeterministic stale reads, 0/10 at 2 CTAs/SM;
        //    per-load barriers, same kernel: 10/10. Same-base nearby-offset LDS batches
        //    (e.g. mw8's PV 4x LDS.128 [R+0..0x30]) remain provably in-order and batch.
        // Non-memory producers (no address operand) stay class-batchable (in-order on
        // their pipe). CUBIT_SHARED_BATCH=1 restores the old unsafe shared batching (A/B).
        let shared_batch_unsafe =
            crate::sched_config::env_var("CUBIT_SHARED_BATCH").as_deref() == Some("1");
        // (a synchronisation word's result / token is never batched: its own scoreboard)
        let is_sync_word = |k: usize| sync_on && crate::sync_class::classify(&insns[k]).is_some();
        let batchable = !is_variable_latency_sched2(op) && op != "REDUX" && op != "SHFL" && op != "FCHK" && !is_sync_word(i);
        let kind = load_kind_sched2(op);
        let w0 = width_of(insns[i].opcode_full.as_str());
        let key0 = load_addr_key(&insns[i]);
        let mut group = vec![i];
        // (CUBIT_CONST_ALONE / CR17-R3: a load of a batch that was taken apart stands alone)
        if batchable && const_batch[i].is_none() && lds_batch[i].is_none() {
            let mut gd: Vec<u16> = writes[i].clone();
            let mut j = i + 1;
            while j < n {
                let opj = insns[j].opcode.as_str();
                if is_control_flow(opj) { break; }
                // stop if this insn consumes a value already loaded by the group
                if reads[j].iter().any(|r| gd.contains(r)) { break; }
                // (an instruction that WRITES one of them again does not end the batch: under
                // CUBIT_SYNC_CLASSES it is made to wait by the pass at the end of this function,
                // BUG-489; on the default path `CUBIT_VERIFY` names the pair)
                let prodj = insn_needs_write_bar(&insns[j], table, true)
                    && !is_warp_mma(opj) && can_wb[j] && !insns[j].hand_sched;
                if prodj {
                    let batchablej = !is_variable_latency_sched2(opj) && opj != "REDUX" && opj != "SHFL" && opj != "FCHK" && !is_sync_word(j);
                    if !batchablej || load_kind_sched2(opj) != kind
                        || opj != op || width_of(insns[j].opcode_full.as_str()) != w0 { break; }
                    if sm10x_mode_a && !same_guard(&insns[i], &insns[j]) {
                        break;
                    }
                    if sm10x_mode_a && op == "LDTM" {
                        let r0 = first_readers(&[group[0]]).into_iter().min();
                        let rj = first_readers(&[j]).into_iter().min();
                        if let (Some(r0), Some(rj)) = (r0, rj) {
                            let r_min = r0.min(rj);
                            let reads_both = reads[r_min].iter().any(|r| writes[group[0]].contains(r))
                                && reads[r_min].iter().any(|r| writes[j].contains(r));
                            if r0.abs_diff(rj) > 2 && !reads_both {
                                break;
                            }
                        }
                    }
                    if !(kind == 2 && shared_batch_unsafe) {
                        // memory loads: provably same-line pairwise across EVERY load already in
                        // `group` (not just `group[0]`), since `|o_a - o_b| < 0x80` is non-transitive!
                        let same_line = group
                            .iter()
                            .all(|&g| same_completion_class(&insns[g], &insns[j]));
                        if !same_line { break; }
                    }
                    group.push(j);
                    for w in &writes[j] { if !gd.contains(w) { gd.push(*w); } }
                } else if !(kind == 2 && shared_batch_unsafe) {
                    // a gap instruction redefining the stream's base register splits the
                    // line (the next "same-key" load actually targets a different line)
                    if let Some((k0, _)) = key0 {
                        if k0 < 0x100 {
                            let b = k0 as u8;
                            let pair = [rk(false, b as u16), rk(false, b as u16 + 1)];
                            if writes[j].iter().any(|w| pair.contains(w)) { break; }
                        }
                    }
                }
                j += 1;
            }
        }
        // CUBIT_CONST_ALONE: a batch of constant loads is taken apart -- every load a use of its
        // own, with its own first readers; the loads remember their batch (at the colouring a
        // load that finds no scoreboard free goes back onto the barrier of a load of its batch)
        // -- BUT FOR the loads of the batch that the same words read first: one wait settles them,
        // and they stay on one barrier under the first of them (the vendor's practice, scoreboards
        // free or not)
        if group.len() > 1 && is_const_load(op) && const_keep.is_some_and(|keep| !keep.contains(&i)) {
            let readers: Vec<Vec<usize>> = group.iter().map(|&g| first_readers(&[g])).collect();
            for (a, &g) in group.iter().enumerate() {
                const_batch[g] = Some(i);
                let lead = (0..a).find(|&b| !readers[a].is_empty() && readers[b] == readers[a]).unwrap_or(a);
                const_lead[g] = group[lead];
            }
        }
        // CR17-R3 (`CUBIT_LDS_DEBATCH=1`, gated `regcount >= 64`): inside a straight-line basic
        // block, un-batch consecutive plain `LDS` loads whose earliest forward consumers are
        // staggered by `>= 3` estimated cycles (twin of `const_alone`), grouping only loads
        // whose earliest consumers sit `< 3` cycles apart. Gated via `lds_debatch_pre` (`A127`)
        // so `Wide` without `DRAM_WAVE_COALESCE` avoids pre-colouring reshuffles and runs
        // `CR17-R3` strictly post-`wait_drained`.
        if lds_debatch_pre
            && group.len() > 1
            && plain_shared_load(&insns[i])
            && lds_batch[i].is_none()
            && const_batch[i].is_none()
        {
            let g_last = *group.last().unwrap();
            let straight_group = cfg.as_ref().is_none_or(|c| {
                (group[0]..g_last)
                    .all(|k| c.succ[k].len() == 1 && c.succ[k][0] == k + 1 && c.pred[k + 1].len() == 1 && c.pred[k + 1][0] == k)
            });
            if straight_group {
                let c_of: Vec<Option<usize>> = group
                    .iter()
                    .map(|&g| first_readers(&[g]).into_iter().filter(|&w| w > g).min())
                    .collect();
                // SM120 G1: `reallocate_barriers` runs before `SCHED2` stall lowering while
                // stalls are still uniform `1`; estimate post-SCHED2 local cycle latency
                // (fixed-latency RAW + memory-pipe spacing) so staggered consumers 2 insns
                // apart (e.g. `FADD -> FADD` = 5 cy) debatch cleanly.
                let est_stall = |k: usize| -> usize {
                    let base = insns[k].ctrl.stall.max(1) as usize;
                    if k + 1 >= n {
                        return base;
                    }
                    let op_k = insns[k].opcode.as_str();
                    let op_next = insns[k + 1].opcode.as_str();
                    let mut est = base;
                    if !insn_needs_write_bar(&insns[k], table, true)
                        && !writes[k].is_empty()
                        && reads[k + 1].iter().any(|r| writes[k].contains(r))
                    {
                        let writes_pred = writes[k]
                            .iter()
                            .any(|&w| (w & 0x7fff) >= PRED_KEY && reads[k + 1].contains(&w));
                        let lat = if writes_pred {
                            if is_control_flow(op_next) { 9 } else { 13 }
                        } else {
                            4
                        };
                        est = est.max(lat);
                    }
                    let is_mem = |op: &str| {
                        matches!(
                            op,
                            "LDS" | "LDSM" | "STS" | "STSM" | "LDG" | "STG" | "LDL" | "STL" | "LD" | "ST" | "SHFL"
                        )
                    };
                    if is_mem(op_k) && is_mem(op_next) {
                        est = est.max(4);
                    }
                    est
                };
                let est_gap = |a: usize, b: usize| -> usize {
                    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                    (lo..hi).map(est_stall).sum()
                };
                if let (Some(c_min), Some(c_max)) = (
                    c_of.iter().flatten().copied().min(),
                    c_of.iter().flatten().copied().max(),
                ) {
                    if est_gap(c_min, c_max) >= 3 {
                        for (a, &g) in group.iter().enumerate() {
                            lds_batch[g] = Some(i);
                            // SM120 B1: filter `b` strictly to leaders (`lds_lead[group[b]] == group[b]`)
                            // so `lds_lead` is transitive and NEVER points to a non-leader (which
                            // silently dropped `LDS R68` to `W-` on `sparse_mla_dec @2029..@2033`!).
                            let lead = match c_of[a] {
                                Some(ca) => (0..a)
                                    .find(|&b| {
                                        lds_lead[group[b]] == group[b]
                                            && c_of[b].is_some_and(|cb| est_gap(ca, cb) < 3)
                                    })
                                    .unwrap_or(a),
                                None => a,
                            };
                            lds_lead[g] = group[lead];
                        }
                    }
                }
            }
        }
        if lds_batch[i].is_some() {
            if lds_lead[i] != i {
                i += 1;
                continue;
            }
            group = (i..n)
                .filter(|&g| lds_batch[g] == lds_batch[i] && lds_lead[g] == i)
                .collect();
        }
        if const_batch[i].is_some() {
            if const_lead[i] != i {
                // (carried by the use of the load that leads its set)
                i += 1;
                continue;
            }
            group = (i..n).filter(|&g| const_batch[g] == const_batch[i] && const_lead[g] == i).collect();
        }
        let last = *group.last().unwrap();
        let mut gd: Vec<u16> = group.iter().flat_map(|&g| writes[g].clone()).collect();
        gd.sort_unstable();
        gd.dedup();
        // CUBIT_SYNC_CLASSES: a reader whose GUARD is the pending result cannot be skipped
        // before the result is there (`SYNCS...TRYWAIT P5 [W0]` / `@!P5 BRA [B0]`): it settles
        // the barrier like an unguarded reader (ptxas: no second waiter behind it).
        let guarded_here: Vec<bool> = if cfg.is_some() {
            (0..n).map(|j| guarded[j] && !guard_key[j].is_some_and(|k| gd.contains(&k))).collect()
        } else {
            Vec::new()
        };
        let (waiters, live_on) = match &cfg {
            Some(c) => {
                // CUBIT_LOAD_TOP: the wait for a global load stands at the tops of the loops that
                // hold it -- the walk ends there, and a top is taken only if it takes a reader
                let top = top_loops.as_ref().and_then(|loops| {
                    crate::load_top::covers(c, loops, insns, &reads, &writes, &guarded_here, &group, &gd, guarded_reader_settles())
                });
                match top {
                    Some(t) => {
                        let w = (t.waiters.clone(), Some(t.on.clone()));
                        topped.push((uses.len(), t));
                        w
                    }
                    None => {
                        let (w, on) = c.first_consumers(&reads, &writes, &guarded_here, &group, &gd, guarded_reader_settles(), &[]);
                        (w, Some(on))
                    }
                }
            }
            None => {
                let (w, _wrap) = raw_consumers(
                    &reads,
                    &writes,
                    &guarded,
                    flow.as_ref().unwrap(),
                    last,
                    &gd,
                    ltop[last],
                    lback[last],
                    &edges,
                    n,
                );
                (w, None)
            }
        };
        if !waiters.is_empty() {
            // the waiters after which the load has certainly issued: the unguarded ones -- every
            // waiter under the NEEDS 37 switch (a guarded waiter's wait is honoured too)
            let settles = guarded_reader_settles();
            // (CUBIT_LOAD_TOP: the load's own read barrier keeps the words it had -- a top is a
            // cover of the write barrier, and no read-barrier use gets one)
            let stop_at: &[usize] = match topped.last() {
                Some((u, t)) if *u == uses.len() => &t.plain,
                _ => &waiters,
            };
            let stops: Vec<usize> = stop_at.iter().copied()
                .filter(|&w| settles || !(if cfg.is_some() { guarded_here[w] } else { guarded[w] }))
                .collect();
            for &g in &group { raw_stop[g] = stops.clone(); }
            let segs = match &live_on {
                Some(on) => crate::cfg_flow::runs(on),
                None => build_segs(group[0], &waiters, ltop[last], lback[last], &edges),
            };
            uses.push(BarUse {
                setters: group.clone(),
                waiters,
                is_rb: false,
                segs,
            });
            pin_of.push(None);
        }
        // (CUBIT_CONST_ALONE / CR17-R3: through a batch that was taken apart word by word -- a set's loads
        // need not stand side by side)
        i = if const_batch[i].is_some() || lds_batch[i].is_some() { i + 1 } else { last + 1 };
    }

    // sm_10x Mode A (`BUG-4` / `F3` / `REG-1` / `GAP-3` cold prologue & pre-inner-loop unpinning):
    // an unguarded `LDCU` / `S2UR` (non-loop or outer-loop pre-header) or non-loop prologue `LDG`
    // whose consumer sits inside/behind an inner loop would otherwise pin `SB4`/`SB5` across every
    // iteration of the inner mainloop (`bf16`/`fp8` `wb[31,222]`, `fp4` `wb[42,45]`, `fmha`/`mla`
    // `S2UR UR37` & `LDCU UR38/UR46`). Drain it on an UNGUARDED (`!guarded[k]`) instruction at the
    // end of its straight-line block (strictly post-dominating all setters before any branch or
    // inner-loop header) so scoreboards stay free inside inner mainloops with zero RAW risk.
    if sm10x_mode_a {
        if let Some(c) = cfg.as_ref() {
            for (u, use_) in uses.iter_mut().enumerate() {
                if use_.is_rb
                    || pin_of[u].is_some()
                    || use_.setters.is_empty()
                    || use_.waiters.is_empty()
                {
                    continue;
                }
                let base_ltop = ltop[use_.setters[0]];
                let all_same_loop = use_.setters.iter().all(|&s| ltop[s] == base_ltop);
                if !all_same_loop {
                    continue;
                }
                let all_ldcu_or_s2ur = use_.setters.iter().all(|&s| {
                    matches!(insns[s].opcode.as_str(), "LDCU" | "S2UR")
                        && !guarded[s]
                        && !insns[s].hand_sched
                });
                let all_ldg_or_ldc = !all_ldcu_or_s2ur
                    && base_ltop == usize::MAX
                    && use_.setters.iter().all(|&s| {
                        matches!(insns[s].opcode.as_str(), "LDG" | "LDC")
                            && !guarded[s]
                            && !insns[s].hand_sched
                    });
                // CR15-3a: outer-loop-invariant unguarded `LDC` spanning an inner loop pre-drains
                // in the straight-line pre-header before the inner loop (keeping `LDG` restricted
                // to prologue `base_ltop == usize::MAX`).
                let all_ldc_outer_to_inner = !all_ldcu_or_s2ur
                    && base_ltop != usize::MAX
                    && use_.setters.iter().all(|&s| {
                        insns[s].opcode == "LDC"
                            && !guarded[s]
                            && !insns[s].hand_sched
                    });
                if !all_ldcu_or_s2ur && !all_ldg_or_ldc && !all_ldc_outer_to_inner {
                    continue;
                }
                let first_s = *use_.setters.iter().min().unwrap();
                let last_s = *use_.setters.iter().max().unwrap();
                if !(first_s..last_s).all(|m| c.succ[m].len() == 1 && c.succ[m][0] == m + 1)
                    || (first_s..=last_s).any(|m| is_cfg_break_op(&insns[m].opcode))
                {
                    continue;
                }
                let mut spanned_loops: Vec<(usize, usize)> = Vec::new();
                for &(a, b) in &use_.segs {
                    for k in a..=b.min(n - 1) {
                        let lt = ltop[k];
                        if lt != usize::MAX && lt != base_ltop {
                            let pair = (lt, lback[k].min(n - 1));
                            if !spanned_loops.contains(&pair) {
                                spanned_loops.push(pair);
                            }
                        }
                    }
                }
                let spans_inner_loop = !spanned_loops.is_empty();
                let span: usize = use_.segs.iter().map(|&(a, b)| b.saturating_sub(a) + 1).sum();
                if all_ldg_or_ldc || base_ltop != usize::MAX {
                    if !spans_inner_loop {
                        continue;
                    }
                } else if !spans_inner_loop && span <= 128 {
                    continue;
                }
                // Gap B selectivity: avoid early-draining `LDCU`/`S2UR` onto `SB4` when the
                // spanned inner loops are softmax `MUFU`+`STL` loops (or lack `P0-4e` long-latency
                // `tcgen05`/`SYNCS.PHASECHK`/`LDG`/`LDL` loops needing `SB4`), so softmax `MUFU`
                // stays aligned with `STL :R` and avoids extra `B5` waits on calls.
                if all_ldcu_or_s2ur && spans_inner_loop {
                    let spans_softmax_loop = spanned_loops.iter().any(|&(lt, lb)| {
                        let has_mufu = (lt..=lb).any(|m| insns[m].opcode == "MUFU");
                        let has_stl = (lt..=lb).any(|m| insns[m].opcode == "STL");
                        let has_tc_or_ldg = (lt..=lb).any(|m| {
                            matches!(
                                insns[m].opcode.as_str(),
                                "UTCHMMA" | "UTCQMMA" | "UTCOMMA" | "UTCIMMA" | "UTCMMA" | "LDG"
                            )
                        });
                        has_mufu && has_stl && !has_tc_or_ldg
                    });
                    let needs_sb4 = spanned_loops.iter().any(|&(lt, lb)| {
                        (lt..=lb).any(|m| {
                            matches!(
                                insns[m].opcode.as_str(),
                                "UTCHMMA"
                                    | "UTCQMMA"
                                    | "UTCOMMA"
                                    | "UTCIMMA"
                                    | "UTCMMA"
                                    | "UTCCP"
                                    | "UTCBAR"
                                    | "LDG"
                                    | "LDL"
                                    | "LDTM"
                            ) || is_syncs_phasechk(&insns[m])
                        })
                    });
                    if spans_softmax_loop || !needs_sb4 {
                        continue;
                    }
                }
                let mut end_bb = last_s;
                while end_bb + 1 < n
                    && c.succ[end_bb].len() == 1
                    && c.succ[end_bb][0] == end_bb + 1
                    && c.pred[end_bb + 1].len() == 1
                    && ltop[end_bb + 1] == base_ltop
                    && !use_.waiters.contains(&(end_bb + 1))
                    && !is_cfg_break_op(&insns[end_bb].opcode)
                    && !(is_cfg_break_op(&insns[end_bb + 1].opcode)
                        && insns[end_bb + 1].opcode != "BRA")
                {
                    end_bb += 1;
                }
                let (drain_lo, drain_hi) = if end_bb > last_s {
                    (last_s + 1, end_bb)
                } else if all_ldg_or_ldc
                    && base_ltop == usize::MAX
                    && use_.setters.len() == 1
                    && last_s + 1 < n
                    && c.succ[last_s].len() == 1
                    && c.succ[last_s][0] == last_s + 1
                    && ltop[last_s + 1] == usize::MAX
                    && !use_.waiters.contains(&(last_s + 1))
                    && !is_cfg_break_op(&insns[last_s].opcode)
                    && !is_cfg_break_op(&insns[last_s + 1].opcode)
                {
                    // Gap C: single-instruction pre-merge prologue block (e.g. `L_cold: LDC R69 ;`
                    // falling straight into unguarded prologue merge block `L_merge: ... ; @P BRA`).
                    // Walk the straight-line post-dominating merge block while it stays in prologue
                    // and neither reads nor overwrites the load's destination.
                    let m0 = last_s + 1;
                    let mut end_m = m0;
                    let dsts = &writes[last_s];
                    let mut clean = !writes[m0].iter().any(|w| dsts.contains(w));
                    while clean
                        && end_m + 1 < n
                        && c.succ[end_m].len() == 1
                        && c.succ[end_m][0] == end_m + 1
                        && c.pred[end_m + 1].len() == 1
                        && ltop[end_m + 1] == usize::MAX
                        && !use_.waiters.contains(&(end_m + 1))
                        && !is_cfg_break_op(&insns[end_m].opcode)
                        && !(is_cfg_break_op(&insns[end_m + 1].opcode)
                            && insns[end_m + 1].opcode != "BRA")
                    {
                        if writes[end_m + 1].iter().any(|w| dsts.contains(w)) {
                            clean = false;
                            break;
                        }
                        end_m += 1;
                    }
                    if clean {
                        (m0, end_m)
                    } else {
                        continue;
                    }
                } else {
                    continue;
                };
                // CR15-BUG-3: gate outer-loop `LDC` pre-drain so large pre-headers (> 4 `LDC`/`LDCU`
                // loads, e.g. persistent TMA pre-headers) do not pile up and overflow a single SB.
                if all_ldc_outer_to_inner {
                    let mut bb_lo = first_s;
                    while bb_lo > 0
                        && c.pred[bb_lo].len() == 1
                        && c.pred[bb_lo][0] == bb_lo - 1
                        && c.succ[bb_lo - 1].len() == 1
                        && c.succ[bb_lo - 1][0] == bb_lo
                        && ltop[bb_lo - 1] == base_ltop
                        && !is_cfg_break_op(&insns[bb_lo - 1].opcode)
                    {
                        bb_lo -= 1;
                    }
                    let pre_ldc_cnt = (bb_lo..=drain_hi)
                        .filter(|&k| matches!(insns[k].opcode.as_str(), "LDC" | "LDCU"))
                        .count();
                    if pre_ldc_cnt > 4 {
                        continue;
                    }
                }
                if !use_.waiters.iter().all(|&w| w > drain_hi || w < first_s) {
                    continue;
                }
                let w_early = (drain_lo..=drain_hi)
                    .rev()
                    .find(|&k| {
                        can_wait[k]
                            && !guarded[k]
                            && !crate::sync_class::never_executes(&insns[k])
                            && !insns[k].hand_sched
                            && !matches!(insns[k].opcode.as_str(), "LDCU" | "LDG" | "LDC" | "S2UR")
                    })
                    .or_else(|| {
                        (drain_lo..=drain_hi).rev().find(|&k| {
                            can_wait[k]
                                && !guarded[k]
                                && !crate::sync_class::never_executes(&insns[k])
                                && !insns[k].hand_sched
                        })
                    });
                if let Some(we) = w_early {
                    use_.waiters = vec![we];
                    use_.segs = vec![(first_s, we)];
                    for &s in &use_.setters {
                        raw_stop[s] = vec![we];
                    }
                }
            }
        }
    }

    // ---- WAR: read-barriers on memory ops whose late operands are overwritten ----
    // CUBIT_SB_SHARE policy: early release of far WAR uses (see war_overwriter::early).
    let sb_share_policy = sb_share_enabled();
    let default_rb_early: usize = if sb_dealias_on
        && effective_sb_kind(table) == Some(SbKind::Wide)
        && effective_wait_drained(table).is_some()
    {
        256
    } else {
        64
    };
    let rb_early_dist: usize = crate::sched_config::env_var("CUBIT_RB_EARLY")
        .and_then(|s| s.parse().ok())
        .unwrap_or(default_rb_early);
    // Gap C: on `sm_10x` Mode A, exclude 4-instruction `SYNCS.PHASECHK` spin-loop bodies
    // (`SYNCS.PHASECHK.TRYWAIT ; @!Pp NANOSLEEP.SYNCS ; @!Pp SYNCS.PHASECHK ; @!Pp BRA`) from
    // `rb_early` drain placement so outer `UTCCP`/`UTCOMMA` `:R` early waits defer cleanly to
    // the post-spin exit branch instead of landing `B0` inside the spin loop.
    let mut rb_early_can_wait = can_wait.clone();
    if sm10x_mode_a {
        for k in 0..n.saturating_sub(3) {
            if is_syncs_spin_nanosleep(insns, k + 1) {
                for m in k..=(k + 3) {
                    rb_early_can_wait[m] = false;
                }
            }
        }
    }
    let is_bra_div: Vec<bool> = insns
        .iter()
        .map(|ins| ins.opcode_full.starts_with("BRA.DIV"))
        .collect();
    // Soundness Fix 2: skip phantom `rb_early` read barriers on immutable registers (zero
    // reachable overwriters, e.g. stack pointer `R1`) on `sm_10x` and opt-in SM120 modes
    // (`CUBIT_SB_DEALIAS=1` / `CUBIT_SM120_PRESET=1` / `CUBIT_RB_SKIP_IMMUTABLE=1`), preserving
    // 100% byte-identity on existing SM120 baselines.
    let skip_immutable_rb = is_sm10x_table
        || sb_dealias_on
        || crate::sched_config::env_var("CUBIT_RB_SKIP_IMMUTABLE").as_deref() == Some("1");
    let rb_early: Option<(usize, &[bool])> = if sb_share_policy { Some((rb_early_dist, &rb_early_can_wait)) } else { None };
    // Late-latched operand set of memory op `idx` (address regs of loads, data+address
    // of stores, fragment regs of cooperative MMA). Shared by the auto WAR pass and the
    // PINNED pass below (BUG-117: a hand_sched memory op whose tag carries `R{b}`).
    let late_operands = |idx: usize| -> Vec<u8> {
        let op = insns[idx].opcode.as_str();
        if insn_is_store(&insns[idx], table) {
            // A store latches BOTH its data AND its address late — protect both against a
            // later overwriter (the store-address WAR is what ptxas guards on the output
            // pointer bump; cubit previously protected only the data, so the bump raced the
            // in-flight store at 2 CTAs/SM and the result landed at the wrong address).
            let mut v = store_data_gprs(&insns[idx]);
            for r in store_addr_gprs(&insns[idx]) { if !v.contains(&r) { v.push(r); } }
            v
        } else if is_warp_mma(op) {
            // MMA source-operand WAR (third late-latcher class, see mma_src_gprs): the
            // cooperative MMA reads its fragments/scale-factors over a long window; the
            // next iteration's load refilling the same registers must wait the MMA's rb.
            // Without it the kernel is correct only while those loads are slow (cold
            // L2/TLB) — fast completions land inside the read window and tear the
            // operands (warm-context corruption, first tiles of the leading warps).
            mma_src_gprs(&insns[idx])
        } else if is_long_latency(op) {
            // Self-referencing load (`LDG.E.U8 R12, [R12.64]`: an address reg is also the
            // dest) consumes its address at issue, before writing the dest — there is no
            // cross-iteration address-WAR. ptxas leaves these bare; read-barriering them
            // over-allocates the PV-loop scoreboards (recycle pressure → wrong at 2 CTAs/SM).
            let dests = dest_gprs(&insns[idx]);
            let a = load_addr_gprs(&insns[idx]);
            let mut v = if a.iter().any(|x| dests.contains(x)) { Vec::new() } else { a.clone() };
            // BUG-482: an atomic / reduction latches its DATA late like a store (ptxas: a
            // read barrier on every `ATOMS.MAX.S32 RZ, [..], R58`); protect it too.
            for r in atom_data_gprs(&insns[idx]) { if !v.contains(&r) { v.push(r); } }
            // CUBIT_SYNC_CLASSES: the address of a self-referencing load is read late as well
            // (ptxas: `[R0:W5] LDG.E.CONSTANT R4, desc[UR8][R4.64]` -- the pair R4:R5 is the
            // address, an overwriter of R5 waits).
            if sync_on && v.is_empty() {
                for r in a { if !dests.contains(&r) && !v.contains(&r) { v.push(r); } }
            }
            // ... and a producer of this class without an address (`SHFL`) reads its register
            // operands late: see the arm below.
            if sync_on && v.is_empty() && load_addr_gprs(&insns[idx]).is_empty() {
                for (u, r) in src_regs(&insns[idx]) {
                    if !u && r < 255 && !dests.contains(&(r as u8)) && !v.contains(&(r as u8)) { v.push(r as u8); }
                }
            }
            v
        } else if !bar_sync_gpr_operands(&insns[idx]).is_empty() {
            // `BAR.SYNC*` with GPR operand(s) (`BAR.SYNC.DEFER_BLOCKING R32, 0x80`,
            // `BAR.SYNC.DEFER_BLOCKING R0`, etc.) latches its barrier-ID / count GPR late;
            // allocate a `:R` read barrier protecting it against subsequent overwriters
            // while leaving immediate-only `BAR.SYNC.DEFER_BLOCKING 0x0` untouched.
            bar_sync_gpr_operands(&insns[idx])
        } else if sync_on
            && op != "LDTM"
            && insn_needs_write_bar(&insns[idx], table, true)
            && crate::sync_class::classify(&insns[idx]).is_none()
        {
            // CUBIT_SYNC_CLASSES: every scoreboarded producer reads its register operands in its
            // own pipe, after issue -- `SHFL` (62 of the 64 in fc1 carry a read barrier under
            // ptxas: `[R2:W3] SHFL.IDX PT, R8, R4, RZ, 0x1f` ... `[B--2---] MOV R4, R9`), `MUFU`,
            // `F2I` / `I2F`, `POPC` / `FLO`. Note: `LDTM` (incl. `LDTM.F32.MAX.STAT.xN`) reads
            // `tmem[URn]` in Stage-0 and MUST NEVER emit a `:R` read barrier on sm_10x.
            let dests = dest_gprs(&insns[idx]);
            let mut v: Vec<u8> = Vec::new();
            for (u, r) in src_regs(&insns[idx]) {
                if !u && r < 255 && !dests.contains(&(r as u8)) && !v.contains(&(r as u8)) { v.push(r as u8); }
            }
            v
        } else { Vec::new() }
    };
    for idx in 0..n {
        if insns[idx].hand_sched
            || (sync_on && crate::sync_class::never_executes(&insns[idx]))
        {
            continue;
        }
        let late: Vec<u8> = late_operands(idx);
        let store_urs: Vec<(bool, u16)> = if sync_on && cfg.is_some() && insn_is_store(&insns[idx], table) {
            crate::sync_class::store_uniform_operands(&insns[idx])
        } else {
            Vec::new()
        };
        if late.is_empty() && store_urs.is_empty() { continue; }
        if !insn_can_set_write_bar(&insns[idx], table) { continue; } // rb shares the same field encoding
        let opk: Vec<u16> = late.iter().map(|&r| rk(false, r as u16)).collect();
        // Protect BOTH the within-iteration (fall-through) and the loop-carried
        // (next-iteration) overwriter of every late-latched operand (load address or store
        // data). Both are real WARs at high occupancy and are load-bearing for correctness
        // (dropping the loop-carried load-address rb corrupts the gather: 337/340 wrong).
        let mut waiters: Vec<usize> = Vec::new();
        let region = if sync_on && insn_needs_write_bar(&insns[idx], table, true) { crate::sync_class::collective_region(insns, idx) } else { None };
        let segs = match &cfg {
            Some(_) if region.is_some() => {
                // CUBIT_SYNC_CLASSES: inside a collective region the read barrier is set
                // whatever follows, and the region's end waits it
                let e = region.unwrap().1;
                waiters = vec![e];
                vec![(idx, e)]
            }
            Some(c) => {
                let (mut w, mut on) = if opk.is_empty() {
                    (Vec::new(), Vec::new())
                } else if sm10x_mode_a && insn_is_store(&insns[idx], table) {
                    c.first_overwriters_with_loop_stop(
                        &writes,
                        idx,
                        &opk,
                        &raw_stop[idx],
                        rb_early,
                        &ltop,
                        &lback,
                        &guarded,
                        &hand_sched_flags,
                        &can_wait,
                        &is_bra_div,
                    )
                } else {
                    c.first_overwriters_ex(&writes, idx, &opk, &raw_stop[idx], rb_early, skip_immutable_rb)
                };
                // CR17-P1 (`A114`): protect store descriptor / uniform base registers
                // (`STG.E.* desc[URn]`, `STS [R+URn]`) against non-straight-line CFG WAR
                // overwriters (`< STORE_UNIFORM_OPERAND_HOLD` issue cycles across a loop
                // back-edge or conditional branch, where straight-line `hold_operands` does
                // not reach; e.g. `silu_and_mul.so` `STG.E.128 desc[UR8]` -> `R2UR UR8`).
                if !store_urs.is_empty() {
                    let opk_ur: Vec<u16> = store_urs.iter().map(|&(_, u)| rk(true, u)).collect();
                    let (ur_w, ur_on) = c.first_overwriters_ex(&writes, idx, &opk_ur, &raw_stop[idx], None, true);
                    let hold = crate::sync_class::STORE_UNIFORM_OPERAND_HOLD as u32;
                    // CR17-P1: use post-`settle_recycle_drains` lower-bound stalls so Pass-1
                    // recycle-drain `S08` words (`DRAIN_WORDS` / `SHFL`/`MUFU` settled back to
                    // table stalls) never mask a `< 7 cy` store-UR WAR across a branch!
                    let mem_tbl = mem_stall_from_table();
                    let eff_stall = |k: usize| -> u32 {
                        let mut st = insns[k].ctrl.stall;
                        if mem_tbl && !insns[k].hand_sched {
                            if matches!(insns[k].opcode.as_str(), "SHFL" | "MUFU") && st >= 8 {
                                st = 1;
                            }
                            DRAIN_WORDS.with(|d| {
                                let list = d.borrow();
                                if !list.is_empty() {
                                    for (word, ordinal, base, drained) in list.iter() {
                                        if insns[k].ctrl.stall == *drained
                                            && same_word(&insns[k], word)
                                            && insns[..k]
                                                .iter()
                                                .filter(|x| same_word(x, word))
                                                .count()
                                                == *ordinal
                                        {
                                            st = st.min(*base);
                                        }
                                    }
                                }
                            });
                        }
                        st as u32
                    };
                    let mut ur_need_w: Vec<usize> = Vec::new();
                    for &ow in &ur_w {
                        if w.contains(&ow) {
                            continue;
                        }
                        let op_ow = insns[ow].opcode.as_str();
                        let slow = is_long_latency(op_ow)
                            || insns[ow].ctrl.write_bar != 7
                            || crate::sync_class::classify(&insns[ow]).is_some();
                        if slow {
                            continue;
                        }
                        // Straight-line overwriters within `hold_operands`'s window are already
                        // held at `>= STORE_UNIFORM_OPERAND_HOLD` cycles without a `:R` wait.
                        let straight_window = ow > idx
                            && ow - idx <= 12
                            && (idx..ow).all(|k| {
                                c.succ[k].len() == 1
                                    && c.succ[k][0] == k + 1
                                    && !is_cfg_break_op(insns[k].opcode.as_str())
                            });
                        if straight_window {
                            continue;
                        }
                        // Bounded shortest-path check (< 7 issue cycles on an unwaited CFG path).
                        let mut best_d: std::collections::HashMap<usize, u32> = std::collections::HashMap::new();
                        let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u32, usize)>> =
                            std::collections::BinaryHeap::new();
                        let d0 = eff_stall(idx);
                        if d0 < hold {
                            for &s in &c.succ[idx] {
                                if best_d.get(&s).is_none_or(|&prev| d0 < prev) {
                                    best_d.insert(s, d0);
                                    heap.push(std::cmp::Reverse((d0, s)));
                                }
                            }
                        }
                        let mut short_path = false;
                        while let Some(std::cmp::Reverse((d, u))) = heap.pop() {
                            if d > best_d[&u] || d >= hold {
                                continue;
                            }
                            if u == ow {
                                short_path = true;
                                break;
                            }
                            if w.contains(&u) && !guarded[u] {
                                continue;
                            }
                            let d2 = d + eff_stall(u);
                            if d2 < hold {
                                for &s in &c.succ[u] {
                                    if best_d.get(&s).is_none_or(|&prev| d2 < prev) {
                                        best_d.insert(s, d2);
                                        heap.push(std::cmp::Reverse((d2, s)));
                                    }
                                }
                            }
                        }
                        if short_path {
                            ur_need_w.push(ow);
                        }
                    }
                    if !ur_need_w.is_empty() {
                        for ow in ur_need_w {
                            if !w.contains(&ow) {
                                w.push(ow);
                            }
                        }
                        w.sort_unstable();
                        on.extend(ur_on);
                        on.sort_unstable();
                        on.dedup();
                    }
                }
                waiters = w;
                crate::cfg_flow::runs(&on)
            }
            None => {
                if !opk.is_empty() {
                    for (ow, _w) in war_overwriter(&writes, flow.as_ref().unwrap(), idx, &opk, &raw_stop[idx], rb_early, ltop[idx], lback[idx], &edges, n, skip_immutable_rb) {
                        if !waiters.contains(&ow) {
                            waiters.push(ow);
                        }
                    }
                }
                Vec::new()
            }
        };
        if waiters.is_empty() { continue; }
        // CR16-R3 (`CUBIT_SHFL_STS_RB_ELIDE=1`, strictly opt-in on `sm_120`): if `SHFL` has a
        // write barrier `W{b}` whose waiter `rc` sits in the same straight-line BB at or before
        // every source overwriter `w` with matching guard (and zero intervening guard writes),
        // `W{b}` is guaranteed retired before any overwriter executes -> skip emitting `:R`.
        let shfl_sts_elide = !sm10x_mode_a
            && crate::sb_dealias::shfl_sts_rb_elide_request().unwrap_or(false);
        if shfl_sts_elide && insns[idx].opcode == "SHFL" {
            if let Some(c) = cfg.as_ref() {
                let min_w = waiters.iter().copied().min().unwrap_or(0);
                let max_w = waiters.iter().copied().max().unwrap_or(0);
                let straight_bb_range = |a: usize, b: usize| {
                    a < b
                        && (a..b).all(|k| {
                            c.succ[k].len() == 1
                                && c.succ[k][0] == k + 1
                                && c.pred[k + 1].len() == 1
                                && c.pred[k + 1][0] == k
                                && !is_cfg_break_op(&insns[k].opcode)
                                && !matches!(
                                    insns[k].opcode.as_str(),
                                    "BAR" | "BARRIER" | "SYNCS" | "WARPSYNC" | "BSYNC"
                                )
                        })
                };
                if min_w > idx && straight_bb_range(idx, max_w) {
                    let wb_dominates = uses.iter().any(|wu| {
                        !wu.is_rb
                            && wu.setters.contains(&idx)
                            && wu.waiters.iter().any(|&rc| {
                                rc > idx
                                    && rc <= min_w
                                    && !insns[rc].hand_sched
                                    && can_wait[rc]
                                    && !crate::sync_class::never_executes(&insns[rc])
                                    && (!guarded[rc]
                                        || (insns[rc].guard == insns[idx].guard
                                            && !(idx..rc).any(|k| {
                                                !crate::sync_class::never_executes(&insns[k])
                                                    && guard_key[rc].is_some_and(|gk| {
                                                        writes[k].contains(&gk)
                                                            || (k == idx
                                                                && matches!(
                                                                    insns[idx].operands.first(),
                                                                    Some(Operand::Pred { num, .. })
                                                                        if *num < 7
                                                                            && rk(false, PRED_KEY + *num as u16) == gk
                                                                ))
                                                    })
                                            })))
                            })
                    });
                    if wb_dominates {
                        continue;
                    }
                }
            }
        }
        let segs = if cfg.is_some() { segs } else { build_segs(idx, &waiters, ltop[idx], lback[idx], &edges) };
        // CUBIT_WAIT_POLICY: the base of a plain shared load, rewritten on every path first by a
        // younger plain shared load (the last load off the base) -- no read barrier, the younger
        // load does not wait; the distance is `sync_class::SHARED_LOAD_BASE_HOLD`
        let plain_lds = |k: usize| insns[k].opcode_full == "LDS" && !guarded[k];
        if cover && plain_shared_load(&insns[idx]) && waiters.iter().all(|&w| w > idx && plain_shared_load(&insns[w])) {
            // CUBIT_LOAD_COVER: the same for `LDS.64` and `LDS.U16` on either side -- and the use
            // takes no scoreboard
            covered.push(uses.len());
        } else if policy && plain_lds(idx) && waiters.iter().all(|&w| w > idx && plain_lds(w)) {
            not_written.push(uses.len());
        }
        uses.push(BarUse {
            setters: vec![idx],
            waiters,
            is_rb: true,
            segs,
        });
        pin_of.push(None);
    }

    // ---- CUBIT_SYNC_CLASSES: read barriers on the late operands of the synchronisation words ----
    // An mbarrier word and a bulk copy read their operands (the barrier's address, the parity /
    // transaction count, the copy's two addresses and size -- GPRs or uniform registers) after
    // issue, like a store; ptxas puts a read barrier on the word and the overwriter waits it
    // (`[R2:W3] SYNCS.EXCH.64 URZ, [UR37], UR4` ... `[B--2---] UMOV UR4, UR36`).
    if sync_on {
        for idx in 0..n {
            if insns[idx].hand_sched { continue; }
            let Some(sc) = crate::sync_class::classify(&insns[idx]) else { continue };
            if !sc.late_operands { continue; }
            let opk: Vec<u16> = crate::sync_class::late_read_regs(&insns[idx], is_sm10x_table)
                .into_iter()
                .map(|(u, r)| rk(u, r))
                .collect();
            if opk.is_empty() { continue; }
            let c = cfg.as_ref().expect("the control-flow graph exists under the switch");
            // WriteBar::Token producers (e.g. consecutive SYNCS.EXCH.64 init runs) must NOT
            // truncate WAR scanning at raw_stop[idx] (the next SYNCS.EXCH.64 overwriting
            // TOKEN_MBAR), which dropped :R across init runs.
            let stop_slice: &[usize] = match sc.write_bar {
                crate::sync_class::WriteBar::Token(_) => &[],
                _ => &raw_stop[idx],
            };
            // P0-4a: STTM defers its :R read barrier to the actual GPR overwriter of Rm..Rm+N-1
            // rather than truncating prematurely onto an adjacent `@!P BRA` (`rb_early = None`).
            let sync_rb_early = if insns[idx].opcode == "STTM" { None } else { rb_early };
            let (mut waiters, mut on) = c.first_overwriters_ex(&writes, idx, &opk, stop_slice, sync_rb_early, skip_immutable_rb);
            // UTCATOMSWS.AND URZ, URn (tcgen05.dealloc): even if URn is never overwritten before
            // EXIT, arm :R and wait on the immediately following waitable op.
            if waiters.is_empty() && insns[idx].opcode == "UTCATOMSWS" {
                if let Some(w) = ((idx + 1)..n.min(idx + 4)).find(|&k| can_wait[k] && !insns[k].hand_sched) {
                    waiters = vec![w];
                    on = (idx..=w).collect();
                }
            }
            if waiters.is_empty() { continue; }
            if policy && insns[idx].opcode_full.starts_with("SYNCS.ARRIVE") {
                arrive_uses.push((uses.len(), idx));
            }
            uses.push(BarUse { setters: vec![idx], waiters, is_rb: true, segs: crate::cfg_flow::runs(&on) });
            pin_of.push(None);
        }
        // MEMBAR.ALL.CTA -> FENCE.VIEW.ASYNC on sm_10x: MEMBAR arms a read barrier (:R<bar>)
        // waited directly by the immediately following FENCE.VIEW.ASYNC (default ON, 100%
        // ptxas-faithful). Strictly opt-in `CUBIT_ELIDE_MEMBAR_FENCE_RB=1` elides `:R` only for
        // single-warp `STS -> MEMBAR.ALL.CTA -> FENCE.VIEW.ASYNC* -> UTCHMMA` with zero
        // intervening `BAR.SYNC`/cross-warp syncs.
        if is_sm10x_table {
            let elide_membar_rb = elide_membar_fence_rb_enabled();
            let c = cfg.as_ref().expect("the control-flow graph exists under the switch");
            for idx in 0..n.saturating_sub(1) {
                if !insns[idx].hand_sched && insns[idx].opcode == "MEMBAR" && insns[idx + 1].opcode == "FENCE" {
                    if elide_membar_rb && is_intrawarp_sts_membar_fence_utchmma(insns, c, idx) {
                        continue;
                    }
                    uses.push(BarUse { setters: vec![idx], waiters: vec![idx + 1], is_rb: true, segs: vec![(idx, idx + 1)] });
                    pin_of.push(None);
                }
            }
        }
    }

    // ---- A19 experiment (CUBIT_RB_CHAIN=1, default off; KNOWN_ISSUES A19, T-9 2026-11-06) ----
    // The 2026-06 `5912400` schedules of the MC4 MoE prefill kernels (the shipped cubins, +34…58 %
    // faster than today's default on `mc4_k4096` / `mc4_k6144`) carry a read barrier on every
    // sub-word global load (`LDG.E.U8` scale bytes) that the NEXT global load in program order
    // waits — a chain that paces the issue of consecutive scalar loads (T-8 report part 8 §5:
    // 32 of the 41 extra read barriers). Not a WAR protection (the address register is never
    // rewritten in the loop), so the WAR pass above never produces it. Under the switch the
    // chain is reproduced as plain rb uses (setter = the sub-word load, waiter = the next global
    // load before the next control-flow instruction; merged into the load's WAR use when it has
    // one). Legality is unaffected either way (a wait is never a hazard); the switch exists to
    // measure the mechanism on silicon — the default flip is the owner's decision (NEEDS 31).
    if crate::sched_config::env_var("CUBIT_RB_CHAIN").as_deref() == Some("1") {
        let is_global_load = |i: usize| -> bool {
            matches!(insns[i].opcode.as_str(), "LDG" | "LD") && !insns[i].hand_sched
        };
        let sub_word = |i: usize| -> bool {
            let f = insns[i].opcode_full.as_str();
            f.contains(".U8") || f.contains(".S8") || f.contains(".U16") || f.contains(".S16")
        };
        for i in 0..n {
            if !is_global_load(i) || !sub_word(i) || !insn_can_set_write_bar(&insns[i], table) {
                continue;
            }
            let mut waiter: Option<usize> = None;
            for j in (i + 1)..n {
                if is_control_flow(insns[j].opcode.as_str()) {
                    break;
                }
                if is_global_load(j) {
                    waiter = Some(j);
                    break;
                }
            }
            let Some(j) = waiter else { continue };
            let existing = uses
                .iter()
                .enumerate()
                .position(|(k, u)| u.is_rb && u.setters == [i] && pin_of[k].is_none());
            if let Some(u) = existing {
                if !uses[u].waiters.contains(&j) {
                    uses[u].waiters.push(j);
                    let w = uses[u].waiters.clone();
                    uses[u].segs = build_segs(i, &w, ltop[i], lback[i], &edges);
                }
            } else {
                let segs = build_segs(i, &[j], ltop[i], lback[i], &edges);
                uses.push(BarUse { setters: vec![i], waiters: vec![j], is_rb: true, segs });
                pin_of.push(None);
            }
        }
    }

    // ---- PINNED producers (BUG-117 / TS2-LDG256-AUTOWAIT exp-5): a hand_sched
    // `[CC]`-tagged variable-latency producer (e.g. an LDG.E.NA.ELL2.256.STRONG.GPU
    // carrying a verbatim champion tag) keeps its write-barrier word untouched,
    // but the auto RAW pass above skips it, so without this block its AUTO
    // consumers get NO wait bit — they read the register file before the load
    // retires (deterministic garbage limbs on silicon; spacers do not help,
    // only a wait does). Register the pinned producer as a fixed-colour use:
    // its tag's write-barrier index is honoured verbatim (never reallocated —
    // it is the author's), the auto waiters up to the next redefinition get
    // the wait injected by the common emit path (frozen waiters keep their
    // own tags), and the barrier index is marked occupied over the use's
    // segments so the allocator never hands it to an auto producer while the
    // pinned one may still be in flight. A `[W-]`-tagged producer has no
    // pinned barrier to wait — that shape belongs to the stall doctrine and
    // is reported by report_hazards, not repaired here.
    for i in 0..n {
        if !insns[i].hand_sched { continue; }
        let b = insns[i].ctrl.write_bar;
        if b >= NUM_BARRIERS as u8 { continue; }
        if !insn_needs_write_bar(&insns[i], table, true) { continue; }
        let gd = writes[i].clone();
        if gd.is_empty() {
            if insns[i].opcode == "LDGSTS" && !copy_group && !crate::sync_class::never_executes(&insns[i]) {
                let c = cfg.as_ref().or(ldgsts_cfg.as_ref()).expect("CFG built when direct LDGSTS present");
                let (waiters, on) = ldgsts_consumers(c, &[i]);
                let auto_waiters: Vec<usize> = waiters.into_iter().filter(|&w| !insns[w].hand_sched).collect();
                if !auto_waiters.is_empty() {
                    uses.push(BarUse {
                        setters: vec![i],
                        waiters: auto_waiters,
                        is_rb: false,
                        segs: crate::cfg_flow::runs(&on),
                    });
                    pin_of.push(Some(b));
                }
            }
            continue;
        }
        let (waiters, live_on) = match &cfg {
            Some(c) => {
                let guarded_here: Vec<bool> = (0..n).map(|j| guarded[j] && !guard_key[j].is_some_and(|k| gd.contains(&k))).collect();
                let (w, on) = c.first_consumers(&reads, &writes, &guarded_here, &[i], &gd, guarded_reader_settles(), &[]);
                (w, Some(on))
            }
            None => {
                let (w, _wrap) = raw_consumers(&reads, &writes, &guarded, flow.as_ref().unwrap(), i, &gd, ltop[i], lback[i], &edges, n);
                (w, None)
            }
        };
        let auto_waiters: Vec<usize> = waiters
            .into_iter()
            .filter(|&w| !insns[w].hand_sched)
            .collect();
        if auto_waiters.is_empty() {
            continue;
        }
        let segs = match &live_on {
            Some(on) => crate::cfg_flow::runs(on),
            None => build_segs(i, &auto_waiters, ltop[i], lback[i], &edges),
        };
        uses.push(BarUse {
            setters: vec![i],
            waiters: auto_waiters,
            is_rb: false,
            segs,
        });
        pin_of.push(Some(b));
    }
    // PINNED read-barrier arm: a hand_sched memory op whose tag claims `R{b}`
    // (verbatim champion tags do; TS2-LDG256-AUTOWAIT exp-5 wore `R4`) has its
    // late-latched operands protected against AUTO overwriters — the WAR pass
    // above skips frozen instructions, so without this a white address-bump
    // after a tagged load races the in-flight latch. The pinned rb index is
    // honoured verbatim and reserved over the use's segments exactly like wb.
    for i in 0..n {
        if !insns[i].hand_sched { continue; }
        let b = insns[i].ctrl.read_bar;
        if b >= NUM_BARRIERS as u8 { continue; }
        let late: Vec<u8> = late_operands(i);
        if late.is_empty() { continue; }
        let opk: Vec<u16> = late.iter().map(|&r| rk(false, r as u16)).collect();
        let mut waiters: Vec<usize> = Vec::new();
        let mut live_on: Option<Vec<usize>> = None;
        match &cfg {
            Some(c) => {
                let (w, on) = c.first_overwriters_ex(&writes, i, &opk, &raw_stop[i], rb_early, skip_immutable_rb);
                waiters = w.into_iter().filter(|&ow| !insns[ow].hand_sched).collect();
                live_on = Some(on);
            }
            None => {
                for (ow, _w) in war_overwriter(&writes, flow.as_ref().unwrap(), i, &opk, &raw_stop[i], rb_early, ltop[i], lback[i], &edges, n, skip_immutable_rb) {
                    if !insns[ow].hand_sched && !waiters.contains(&ow) { waiters.push(ow); }
                }
            }
        }
        if waiters.is_empty() { continue; }
        let segs = match &live_on {
            Some(on) => crate::cfg_flow::runs(on),
            None => build_segs(i, &waiters, ltop[i], lback[i], &edges),
        };
        uses.push(BarUse { setters: vec![i], waiters, is_rb: true, segs });
        pin_of.push(Some(b));
    }

    // ---- CUBIT_LOAD_COVER: the uses a younger shared load stands for (see `load_cover`) ----
    if let (true, Some(c)) = (cover, &cfg) {
        // one straight line of the text from a to b: every word falls through to the next and
        // no other word enters between
        let straight = |a: usize, b: usize| (a..b).all(|k| c.succ[k].len() == 1 && c.succ[k][0] == k + 1 && c.pred[k + 1].len() == 1);
        if cover_all {
            // `CUBIT_LOAD_COVER=all` (`SM120_BEAT_VENDOR_SPEC.md` Rule 1):
            //  - Clause 1 (`!is_rb`) walks in reverse setter order so younger kept covers resolve
            //    first, covering ALL unguarded `LDS.*` + `LDSM.*` on the same in-order SMEM pipe
            //    (`LDS` covers older `LDS`/`LDSM`; `LDSM` covers older `LDSM` ONLY).
            //  - Clause 3 (`is_rb`) retains the exact `plain_shared_load` rule.
            let mut wb_order: Vec<usize> = (0..uses.len())
                .filter(|&u| !uses[u].is_rb && !uses[u].setters.is_empty())
                .collect();
            wb_order.sort_by_key(|&u| std::cmp::Reverse(*uses[u].setters.iter().max().unwrap()));
            for u in wb_order {
                if pin_of[u].is_some() || covered.contains(&u) || not_written.contains(&u) {
                    continue;
                }
                let (first, l) = (*uses[u].setters.iter().min().unwrap(), *uses[u].setters.iter().max().unwrap());
                if !uses[u].setters.iter().all(|&s| smem_pipe_load(&insns[s]))
                    || uses[u].waiters.is_empty()
                    || uses[u].waiters.iter().any(|&t| t <= l)
                {
                    continue;
                }
                let far = *uses[u].waiters.iter().max().unwrap();
                if !straight(first, far) {
                    continue;
                }
                let older_is_ldsm = uses[u].setters.iter().all(|&s| insns[s].opcode == "LDSM");
                let hit = (0..uses.len()).any(|v| {
                    if v == u
                        || pin_of[v].is_some()
                        || uses[v].is_rb
                        || covered.contains(&v)
                        || not_written.contains(&v)
                        || uses[v].setters.is_empty()
                        || !uses[v].setters.iter().all(|&s| smem_pipe_load(&insns[s]))
                    {
                        return false;
                    }
                    let younger_is_lds = uses[v].setters.iter().all(|&s| insns[s].opcode == "LDS");
                    let younger_is_ldsm = uses[v].setters.iter().all(|&s| insns[s].opcode == "LDSM");
                    let pipe_ok = younger_is_lds || (older_is_ldsm && younger_is_ldsm);
                    if !pipe_ok {
                        return false;
                    }
                    let v_min_s = *uses[v].setters.iter().min().unwrap();
                    let v_max_s = *uses[v].setters.iter().max().unwrap();
                    if v_min_s <= l {
                        return false;
                    }
                    uses[u].waiters.iter().all(|&t| {
                        uses[v].waiters.iter().any(|&w| {
                            w > v_max_s
                                && w <= t
                                && can_wait[w]
                                && (!guarded[w] || w == t)
                                && !crate::sync_class::never_executes(&insns[w])
                        })
                    })
                });
                if hit {
                    covered.push(u);
                }
            }
            for u in 0..uses.len() {
                if !uses[u].is_rb || pin_of[u].is_some() || covered.contains(&u) || not_written.contains(&u) || uses[u].setters.is_empty() {
                    continue;
                }
                let (first, l) = (*uses[u].setters.iter().min().unwrap(), *uses[u].setters.iter().max().unwrap());
                if !uses[u].setters.iter().all(|&s| plain_shared_load(&insns[s])) || uses[u].waiters.is_empty() || uses[u].waiters.iter().any(|&t| t <= l) {
                    continue;
                }
                let far = *uses[u].waiters.iter().max().unwrap();
                if !straight(first, far) {
                    continue;
                }
                let hit = (0..uses.len()).any(|v| {
                    v != u
                        && pin_of[v].is_none()
                        && uses[v].is_rb
                        && !not_written.contains(&v)
                        && uses[v].setters.len() == 1
                        && uses[v].setters[0] > l
                        && plain_shared_load(&insns[uses[v].setters[0]])
                        && !covered.contains(&v)
                        && uses[v].waiters == uses[u].waiters
                        && uses[v].waiters.iter().all(|&w| can_wait[w])
                        && late_operands(l).iter().all(|r| late_operands(uses[v].setters[0]).contains(r))
                });
                if hit {
                    covered.push(u);
                }
            }
        } else {
            for u in 0..uses.len() {
                if pin_of[u].is_some() || covered.contains(&u) || not_written.contains(&u) || uses[u].setters.is_empty() {
                    continue;
                }
                // (a batch of loads off one line is one use: its youngest load decides)
                let (first, l) = (*uses[u].setters.iter().min().unwrap(), *uses[u].setters.iter().max().unwrap());
                if !uses[u].setters.iter().all(|&s| plain_shared_load(&insns[s])) || uses[u].waiters.is_empty() || uses[u].waiters.iter().any(|&t| t <= l) {
                    continue;
                }
                let far = *uses[u].waiters.iter().max().unwrap();
                if !straight(first, far) {
                    continue;
                }
                let stands_for = |v: usize| -> bool {
                    if v == u || pin_of[v].is_some() || uses[v].is_rb != uses[u].is_rb || not_written.contains(&v) {
                        return false;
                    }
                    if uses[u].is_rb {
                        // the read barrier of a younger load off the same base, waited by the same words
                        uses[v].setters.len() == 1
                            && uses[v].setters[0] > l
                            && plain_shared_load(&insns[uses[v].setters[0]])
                            && !covered.contains(&v)
                            && uses[v].waiters == uses[u].waiters
                            && uses[v].waiters.iter().all(|&w| can_wait[w])
                            && late_operands(l).iter().all(|r| late_operands(uses[v].setters[0]).contains(r))
                    } else {
                        // a younger load whose wait stands at or in front of every first reader
                        uses[u].waiters.iter().all(|&t| {
                            uses[v].waiters.iter().any(|&w| {
                                w <= t && can_wait[w] && uses[v].setters.iter().any(|&s| s > l && s < w && plain_shared_load(&insns[s]))
                            })
                        })
                    }
                };
                let hit = (0..uses.len()).any(stands_for);
                if hit {
                    covered.push(u);
                }
            }
        }
    }

    // ---- CR15-R5 (`CUBIT_LDG_SAMEBASE_RB=1` / `CUBIT_SM120_PRESET=1`): straight-line same-base
    // `LDG :R` cover ----
    let ldg_samebase_on = effective_ldg_samebase_rb(table);
    if let (true, Some(c)) = (ldg_samebase_on && !sm10x_mode_a, &cfg) {
        let straight_bb = |a: usize, b: usize| {
            (a..b).all(|k| {
                c.succ[k].len() == 1
                    && c.succ[k][0] == k + 1
                    && c.pred[k + 1].len() == 1
                    && c.pred[k + 1][0] == k
                    && !is_cfg_break_op(&insns[k].opcode)
                    && !matches!(
                        insns[k].opcode.as_str(),
                        "BAR" | "BARRIER" | "SYNCS" | "WARPSYNC" | "BSYNC"
                    )
            })
        };
        let writes_any_pred = |ins: &Instruction, w_keys: &[u16]| -> bool {
            let op = ins.opcode.as_str();
            is_pred_writer(op)
                || is_any_carry_pred_writer(&ins.opcode_full)
                || matches!(
                    op,
                    "R2P" | "P2R" | "UR2UP" | "UP2UR" | "VOTE" | "VOTEU" | "ELECT" | "SYNCS"
                        | "FCHK" | "PSETP" | "PLOP3" | "UPLOP3" | "ISETP" | "FSETP" | "HSETP"
                        | "HSETP2" | "DSETP" | "UISETP" | "UFSETP"
                )
                || w_keys.iter().any(|&w| (w & 0x7fff) >= PRED_KEY)
                || ins.operands.iter().take(3).any(|o| {
                    matches!(o, Operand::Pred { num, .. } | Operand::UPred { num, .. } if *num < 7)
                })
        };
        let mut ldg_rb_covered: Vec<usize> = Vec::new();
        for u in 0..uses.len() {
            if !uses[u].is_rb
                || pin_of[u].is_some()
                || covered.contains(&u)
                || not_written.contains(&u)
                || uses[u].setters.len() != 1
                || uses[u].waiters.is_empty()
            {
                continue;
            }
            let s_u = uses[u].setters[0];
            if insns[s_u].opcode != "LDG"
                || insns[s_u].hand_sched
                || crate::sync_class::never_executes(&insns[s_u])
            {
                continue;
            }
            let mut late_u = late_operands(s_u);
            late_u.sort_unstable();
            late_u.dedup();
            if late_u.is_empty() {
                continue;
            }
            let late_keys_u: Vec<u16> = late_u.iter().map(|&r| rk(false, r as u16)).collect();
            let covered_by_younger = (0..uses.len()).any(|v| {
                if v == u
                    || !uses[v].is_rb
                    || pin_of[v].is_some()
                    || covered.contains(&v)
                    || not_written.contains(&v)
                    || uses[v].setters.len() != 1
                {
                    return false;
                }
                let s_v = uses[v].setters[0];
                if s_v <= s_u
                    || insns[s_v].opcode != "LDG"
                    || insns[s_v].hand_sched
                    || crate::sync_class::never_executes(&insns[s_v])
                {
                    return false;
                }
                if !(insns[s_v].guard.is_none() || insns[s_v].guard == insns[s_u].guard) {
                    return false;
                }
                if !straight_bb(s_u, s_v) {
                    return false;
                }
                // Soundness guard: if `s_v` is predicated (`guard == insns[s_u].guard`), no
                // intervening instruction in `(s_u + 1)..s_v` may overwrite the guard predicate
                // or execute any predicate-writing opcode (otherwise `s_u` may fire while `s_v`
                // is predicated off, leaving `s_u`'s address GPRs unprotected against WAR).
                if insns[s_v].guard.is_some()
                    && ((s_u + 1)..s_v).any(|k| {
                        !crate::sync_class::never_executes(&insns[k])
                            && (guard_key[s_u].is_some_and(|gk| writes[k].contains(&gk))
                                || guard_key[s_v].is_some_and(|gk| writes[k].contains(&gk))
                                || writes_any_pred(&insns[k], &writes[k]))
                    })
                {
                    return false;
                }
                if ((s_u + 1)..=s_v).any(|k| {
                    !crate::sync_class::never_executes(&insns[k])
                        && writes[k].iter().any(|w| late_keys_u.contains(w))
                }) {
                    return false;
                }
                let mut late_v = late_operands(s_v);
                late_v.sort_unstable();
                late_v.dedup();
                if late_v != late_u {
                    return false;
                }
                uses[v].waiters == uses[u].waiters
                    && !uses[u].waiters.iter().any(|&w| w > s_u && w <= s_v)
                    && uses[v].waiters.iter().all(|&w| can_wait[w])
            });
            if covered_by_younger {
                ldg_rb_covered.push(u);
            }
        }
        covered.extend(ldg_rb_covered);
    }

    // ---- CR16-R3 (`CUBIT_SHFL_STS_RB_ELIDE=1`, opt-in on `sm_120`): straight-line same-base
    // `STS :R` cover ----
    let shfl_sts_elide = !sm10x_mode_a
        && crate::sb_dealias::shfl_sts_rb_elide_request().unwrap_or(false);
    if let (true, Some(c)) = (shfl_sts_elide, &cfg) {
        let straight_bb = |a: usize, b: usize| {
            (a..b).all(|k| {
                c.succ[k].len() == 1
                    && c.succ[k][0] == k + 1
                    && c.pred[k + 1].len() == 1
                    && c.pred[k + 1][0] == k
                    && !is_cfg_break_op(&insns[k].opcode)
                    && !matches!(
                        insns[k].opcode.as_str(),
                        "BAR" | "BARRIER" | "SYNCS" | "WARPSYNC" | "BSYNC"
                    )
            })
        };
        let writes_any_pred = |ins: &Instruction, w_keys: &[u16]| -> bool {
            let op = ins.opcode.as_str();
            is_pred_writer(op)
                || is_any_carry_pred_writer(&ins.opcode_full)
                || matches!(
                    op,
                    "R2P" | "P2R" | "UR2UP" | "UP2UR" | "VOTE" | "VOTEU" | "ELECT" | "SYNCS"
                        | "FCHK" | "PSETP" | "PLOP3" | "UPLOP3" | "ISETP" | "FSETP" | "HSETP"
                        | "HSETP2" | "DSETP" | "UISETP" | "UFSETP"
                )
                || w_keys.iter().any(|&w| (w & 0x7fff) >= PRED_KEY)
                || ins.operands.iter().take(3).any(|o| {
                    matches!(o, Operand::Pred { num, .. } | Operand::UPred { num, .. } if *num < 7)
                })
        };
        // Process eligible STS :R uses from youngest to oldest (`s_u` descending) so every
        // candidate cover `v` is guaranteed to remain UNCOVERED (never chained transitively past
        // an intervening waiter or data-register overwrite of `u`).
        let mut sts_cands: Vec<(usize, usize)> = (0..uses.len())
            .filter_map(|u| {
                if !uses[u].is_rb
                    || pin_of[u].is_some()
                    || covered.contains(&u)
                    || not_written.contains(&u)
                    || uses[u].setters.len() != 1
                    || uses[u].waiters.is_empty()
                {
                    return None;
                }
                let s_u = uses[u].setters[0];
                if insns[s_u].opcode != "STS"
                    || insns[s_u].hand_sched
                    || crate::sync_class::never_executes(&insns[s_u])
                {
                    return None;
                }
                Some((s_u, u))
            })
            .collect();
        sts_cands.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let mut uncovered_sts: Vec<usize> = Vec::new();
        for (s_u, u) in sts_cands {
            let mut addr_u = store_addr_gprs(&insns[s_u]);
            addr_u.sort_unstable();
            addr_u.dedup();
            if addr_u.is_empty() {
                uncovered_sts.push(u);
                continue;
            }
            let mut late_u = late_operands(s_u);
            late_u.sort_unstable();
            late_u.dedup();
            let mut late_keys_u: Vec<u16> = late_u.iter().map(|&r| rk(false, r as u16)).collect();
            let urs_u = crate::sync_class::store_uniform_operands(&insns[s_u]);
            for &(_, u_reg) in &urs_u {
                let k = rk(true, u_reg);
                if !late_keys_u.contains(&k) {
                    late_keys_u.push(k);
                }
            }
            let cover_v = uncovered_sts
                .iter()
                .copied()
                .filter(|&v| {
                    let s_v = uses[v].setters[0];
                    if s_v <= s_u {
                        return false;
                    }
                    if !(insns[s_v].guard.is_none() || insns[s_v].guard == insns[s_u].guard) {
                        return false;
                    }
                    if !straight_bb(s_u, s_v) {
                        return false;
                    }
                    if insns[s_v].guard.is_some()
                        && (s_u..s_v).any(|k| {
                            !crate::sync_class::never_executes(&insns[k])
                                && (guard_key[s_u].is_some_and(|gk| writes[k].contains(&gk))
                                    || guard_key[s_v].is_some_and(|gk| writes[k].contains(&gk))
                                    || writes_any_pred(&insns[k], &writes[k]))
                        })
                    {
                        return false;
                    }
                    if ((s_u + 1)..=s_v).any(|k| {
                        !crate::sync_class::never_executes(&insns[k])
                            && writes[k].iter().any(|w| late_keys_u.contains(w))
                    }) {
                        return false;
                    }
                    let mut addr_v = store_addr_gprs(&insns[s_v]);
                    addr_v.sort_unstable();
                    addr_v.dedup();
                    if addr_v != addr_u
                        || crate::sync_class::store_uniform_operands(&insns[s_v]) != urs_u
                    {
                        return false;
                    }
                    !uses[u].waiters.iter().any(|&w| w > s_u && w <= s_v)
                        && uses[u].waiters.iter().all(|&w| {
                            can_wait[w]
                                && !insns[w].hand_sched
                                && !crate::sync_class::never_executes(&insns[w])
                        })
                        && uses[u]
                            .waiters
                            .iter()
                            .all(|&w| uses[v].waiters.contains(&w) || (w > s_v && straight_bb(s_v, w)))
                })
                .min_by_key(|&v| uses[v].setters[0]);
            if let Some(v) = cover_v {
                let s_v = uses[v].setters[0];
                let extra_w: Vec<usize> = uses[u]
                    .waiters
                    .iter()
                    .copied()
                    .filter(|w| !uses[v].waiters.contains(w))
                    .collect();
                for w in extra_w {
                    uses[v].waiters.push(w);
                    if w > s_v {
                        uses[v].segs.push((s_v, w));
                    }
                }
                uses[v].waiters.sort_unstable();
                uses[v].waiters.dedup();
                covered.push(u);
            } else {
                uncovered_sts.push(u);
            }
        }
    }

    // ---- CUBIT_LOAD_COVER, the sharing: the read barrier of a `SYNCS.ARRIVE` in front of a
    // backward branch is coloured over its part BEHIND the arrive (see `load_cover`); whether
    // the paths through the branch are covered is decided behind the colouring ----
    let mut arrive_back: Vec<ArriveBack> = Vec::new();
    if let (true, Some(c)) = (cover, &cfg) {
        for &(u, idx) in &arrive_uses {
            if !uses[u].waiters.iter().any(|&w| insns[w].ctrl.write_bar != 7 || insn_needs_write_bar(&insns[w], table, true)) {
                continue;
            }
            let Some(k) = arrive_branch(c, &uses[u], idx, &can_wait, insns) else { continue };
            let Some((segs, behind, heads)) = arrive_split(c, &uses[u], idx, k, &can_wait, insns) else { continue };
            uses[u].waiters = behind;
            uses[u].segs = segs;
            arrive_back.push((u, idx, k, heads));
        }
    }

    // ---- colour the uses onto 6 scoreboards via per-instruction occupancy ----
    // `occ[i]` = bitmask of scoreboards live at instruction i. A use takes a barrier
    // free across ALL of its occupied indices (its 1-2 segments). Loop-carried uses
    // (2 segments) are coloured first since they are the most constrained.
    let mut occ = vec![depbar_res; n];
    let mut assigned: Vec<u8> = vec![7; uses.len()];
    let mut mufu_stl_coalesced: Vec<usize> = Vec::new();
    // CR15-3c (`sm_10x` Mode A): straight-line `STS :R` (`5 <= m_idx - s_u <= 16`) coalesced
    // onto post-dominating `MEMBAR.ALL.CTA :R -> FENCE.VIEW.ASYNC* [B..b..]`, keeping the
    // final 4 stores (`m_idx - s_u <= 4`) disjoint from `MEMBAR :R` (`BUG-5`) and freeing `SB0`.
    let mut sts_membar_coal: Vec<Option<(usize, usize)>> = vec![None; uses.len()];
    let mut sts_membar_coalesced: Vec<usize> = Vec::new();
    if sm10x_mode_a {
        if let Some(c) = cfg.as_ref() {
            let membar_uses: Vec<(usize, usize)> = (0..uses.len())
                .filter_map(|v| {
                    if !uses[v].is_rb
                        || pin_of[v].is_some()
                        || uses[v].setters.len() != 1
                        || uses[v].waiters.len() != 1
                    {
                        return None;
                    }
                    let m = uses[v].setters[0];
                    let f = m + 1;
                    if f >= n || uses[v].waiters[0] != f {
                        return None;
                    }
                    if insns[m].opcode == "MEMBAR"
                        && insns[m].opcode_full.contains("CTA")
                        && insns[f].opcode == "FENCE"
                        && insns[f].opcode_full.contains("VIEW.ASYNC")
                        && !guarded[m]
                        && !guarded[f]
                        && !crate::sync_class::never_executes(&insns[m])
                        && !crate::sync_class::never_executes(&insns[f])
                        && !insns[m].hand_sched
                        && !insns[f].hand_sched
                    {
                        Some((v, m))
                    } else {
                        None
                    }
                })
                .collect();
            for u in 0..uses.len() {
                if !uses[u].is_rb
                    || pin_of[u].is_some()
                    || uses[u].setters.len() != 1
                    || covered.contains(&u)
                    || not_written.contains(&u)
                {
                    continue;
                }
                let s_u = uses[u].setters[0];
                if insns[s_u].opcode != "STS"
                    || guarded[s_u]
                    || crate::sync_class::never_executes(&insns[s_u])
                    || insns[s_u].hand_sched
                {
                    continue;
                }
                let mut late_keys: Vec<u16> = store_data_gprs(&insns[s_u])
                    .into_iter()
                    .map(|r| rk(false, r as u16))
                    .collect();
                for r in store_addr_gprs(&insns[s_u]) {
                    let k = rk(false, r as u16);
                    if !late_keys.contains(&k) {
                        late_keys.push(k);
                    }
                }
                if let Some((v_mb, m_idx)) = membar_uses.iter().copied().find(|&(_, m)| {
                    m >= s_u + 5
                        && m <= s_u + 16
                        && (s_u..=m).all(|k| {
                            c.succ[k].len() == 1
                                && c.succ[k][0] == k + 1
                                && c.pred[k + 1].len() == 1
                                && c.pred[k + 1][0] == k
                                && !guarded[k]
                                && !crate::sync_class::never_executes(&insns[k])
                                && !is_cfg_break_op(&insns[k].opcode)
                        })
                        && uses[u].waiters.iter().all(|&w| w > m || w < s_u)
                        && !((s_u + 1)..=m).any(|k| {
                            !crate::sync_class::never_executes(&insns[k])
                                && writes[k].iter().any(|w| late_keys.contains(w))
                        })
                }) {
                    sts_membar_coal[u] = Some((v_mb, m_idx));
                }
            }
        }
    }
    let mut inject_wait = vec![0u8; n];
    let mut over_uses: Vec<(bool, usize, Flight)> = Vec::new();
    let mut coloured: Vec<((bool, usize), u8, Flight)> = Vec::new();
    let mut by_kind: Vec<(bool, usize)> = Vec::new();
    let has_ldgdepbar = insns.iter().any(|ins| ins.opcode == "LDGDEPBAR");
    let wide_kind_pre = kind_back.and_then(|_| effective_sb_kind(table)) == Some(SbKind::Wide);
    let no_early_alias_pre = sb_no_early_alias(table, has_ldgdepbar);
    let dram_wave_on = !sm10x_mode_a
        && (sm120_v5 || (wide_kind_pre && no_early_alias_pre))
        && crate::sb_dealias::dram_wave_coalesce_request().unwrap_or(false);
    let wave_sb5: Vec<Option<usize>> = if let (true, Some(c)) = (dram_wave_on, &cfg) {
        let d_view: Vec<crate::sb_dealias::DealiasUse> = uses
            .iter()
            .map(|x| crate::sb_dealias::DealiasUse {
                setters: x.setters.clone(),
                waiters: x.waiters.clone(),
                is_rb: x.is_rb,
                segs: x.segs.clone(),
            })
            .collect();
        crate::sb_dealias::dram_wave_uses(
            insns,
            c,
            &ltop,
            &lback,
            &d_view,
            &pin_of,
            &covered,
            &not_written,
        )
    } else {
        Vec::new()
    };
    // CR17-R3 / CR17-R4: loops containing `DRAM_W` (`LDG`/`LD`) or `wave_sb5` keep `SB5` reserved
    // off `LDS`/`MUFU` (and non-`DRAM_W` uses inside `wave_loops`). Hoisted above `sm120_v5` so
    // BOTH `Wide` and post-`wait_drained` `CR17-R3` (including `v5`) share the exact `dram_loops` set.
    let dram_loops: std::collections::HashSet<usize> = if lds_debatch_on || !wave_sb5.is_empty() {
        insns
            .iter()
            .enumerate()
            .filter(|&(_, ins)| matches!(ins.opcode.as_str(), "LDG" | "LD"))
            .filter_map(|(k, _)| (k < ltop.len() && ltop[k] != usize::MAX).then_some(ltop[k]))
            .collect()
    } else {
        std::collections::HashSet::new()
    };
    if let (true, Some(c)) = (sm120_v5, &cfg) {
        // `CUBIT_SB_SM120=v5` (`SM120_BEAT_VENDOR_SPEC.md` Rule 3):
        //  1. Prune CFG-dominated dead prologue-waiters before colouring.
        //  2. Early-release stale in-loop `STS`/`STG` `:R` before 5-way `SMEM_W` windows.
        //  3. Colour by latency class with 1-SB `DRAM_W` SB5 coalescing & FIFO LRU rotation.
        let mut d_uses: Vec<crate::sb_dealias::DealiasUse> = uses
            .iter()
            .map(|x| crate::sb_dealias::DealiasUse {
                setters: x.setters.clone(),
                waiters: x.waiters.clone(),
                is_rb: x.is_rb,
                segs: x.segs.clone(),
            })
            .collect();
        crate::sb_dealias::prune_dead_prologue_waiters(
            insns,
            c,
            &ltop,
            &can_wait,
            &guarded,
            &mut d_uses,
            &pin_of,
            &covered,
            &not_written,
        );
        crate::sb_dealias::early_release_sts_rb(
            insns,
            c,
            &ltop,
            &can_wait,
            &guarded,
            &mut d_uses,
            &pin_of,
            &covered,
            &not_written,
        );
        for (dst, src) in uses.iter_mut().zip(d_uses.iter()) {
            dst.waiters = src.waiters.clone();
            dst.segs = src.segs.clone();
        }
        assigned = crate::sb_dealias::color_sm120_v5(
            insns,
            &ltop,
            &d_uses,
            &pin_of,
            &covered,
            &not_written,
            &wave_sb5,
            depbar_res,
        );
    } else {
    let mut order: Vec<usize> = (0..uses.len()).filter(|u| !covered.contains(u)).collect();
    order.sort_by_key(|&u| (uses[u].segs.len() == 1, uses[u].segs[0].0));
    // CUBIT_SB_LONG_KEEP=1 (with CUBIT_SB_SHARE=1; default off): a prefetch keeps its scoreboard
    // to itself. Scoreboards are counters, so every wait on a scoreboard waits for everything
    // counted on it. Without the switch three kinds of use end up on the scoreboard of a long
    // prefetch (loads whose readers are a chunk of compute away) and their waits drain it in
    // the middle of the compute it was issued to overlap:
    //  * a short use whose setter comes earlier in the text is coloured first and takes
    //    scoreboard 4 or 5 while it is still free;
    //  * a short use that overflows shares "the busiest" scoreboard over its segment - the
    //    long one, live all across it;
    //  * the READ barrier of a store whose data registers are next written far away on some
    //    path is itself a long use, coloured from the top two - and its waiter is the first
    //    instruction that rewrites the register (sm_120 sparse_mla_prefill_v42: the dequant's
    //    last STS.128 of chunk c, waited by the second LDSM of chunk c+1's QK: `[B--2-4-]` /
    //    the fifth: `[B-1---5]` - the gather was in flight for four k-steps, not for the chunk;
    //    one extra load in the loop moved the gather to scoreboard 4, where the FIRST
    //    instruction of QK waited for it).
    // Under the switch: long uses are coloured before short ones; long WRITE uses (the loads)
    // share the top scoreboard, long READ-barrier uses (store latches) the one below it; a
    // short use neither takes nor shares a scoreboard on which a long use is live anywhere
    // over its segment. Waits only move between scoreboards - protection is never dropped.
    let sb_long_keep = sb_share_enabled()
        && crate::sched_config::env_var("CUBIT_SB_LONG_KEEP").as_deref() == Some("1");
    let sb_long_thr: usize = crate::sched_config::env_var("CUBIT_SB_LONG").and_then(|s| s.parse().ok()).unwrap_or(256);
    let use_span = |u: usize| -> usize { uses[u].segs.iter().map(|&(a, b)| b.saturating_sub(a)).sum() };
    if sb_long_keep {
        order.sort_by_key(|&u| (pin_of[u].is_some() || use_span(u) <= sb_long_thr, uses[u].segs.len() == 1, uses[u].segs[0].0));
    }
    let mut occ_long = vec![0u8; n];
    if cfg.is_some() && !sb_long_keep {
        // (CUBIT_SYNC_CLASSES, occupancy by execution paths: the long-lived uses first, then in text order)
        let span_of = |u: usize| -> usize { uses[u].segs.iter().map(|&(a, b)| b - a + 1).sum() };
        if sm10x_mode_a {
            order.sort_by_key(|&u| {
                let short = span_of(u) <= 64 || sts_membar_coal[u].is_some();
                // Under CR15-3c, colour non-coalesced uses (including final-4 `STS :R`s) before
                // `MEMBAR.ALL.CTA :R` (preserving `BUG-5` disjointness) and colour coalesced
                // early `STS :R`s right after `MEMBAR.ALL.CTA :R`.
                let coal_rank: u8 = if sts_membar_coal[u].is_some() {
                    2
                } else if uses[u].is_rb
                    && uses[u].setters.len() == 1
                    && insns[uses[u].setters[0]].opcode == "MEMBAR"
                {
                    1
                } else {
                    0
                };
                (short, coal_rank, uses[u].segs[0].0)
            });
        } else {
            order.sort_by_key(|&u| (span_of(u) <= 64, uses[u].segs[0].0));
        }
        if cover {
            // CUBIT_LOAD_COVER: a word's read barrier takes its scoreboard in front of its write
            // barrier (the vendor: `[R5:W4] LDS.U16` -- the read barrier on the free scoreboard,
            // the write barrier shared with the load in front)
            order.sort_by_key(|&u| (span_of(u) <= 64, uses[u].segs[0].0, !uses[u].is_rb));
        }
    }
    let idxset = |segs: &[(usize, usize)]| -> Vec<usize> {
        let mut v = Vec::new();
        for &(a, b) in segs { let b = b.min(n - 1); for i in a..=b { v.push(i); } }
        v
    };

    // BUG-478 (colouring policy, CUBIT_SB_SHARE=1): SM120 scoreboards are COUNTERS — ptxas
    // puts several in-flight loads of different widths and address streams on one
    // scoreboard with no drain between them and lets the consumer wait once (spec B,
    // sparse_mla_prefill_dsv41_bf16: `LDG.E.U8 R67 … W5`, `LDG.E.U8 R66 … W5`,
    // `LDG.E.64 R64 … W5`, `LDG.E.64 R62 … W5`, consumer `[B-----5]`). Sharing is therefore
    // safe; its only cost is a coarser wait. Under this policy:
    //  * a use that finds no free scoreboard SHARES the one whose occupants overlap it the
    //    most (long-lived uses cluster together) instead of forcing its setter to DRAIN a
    //    displaced barrier (the drain serialised a register-prefetch stream: each gather
    //    load waited for the previous one to RETURN — 1/3 of all stall samples of the
    //    sparse-MLA kernel sat on those loads);
    //  * a LONG use (span > CUBIT_SB_LONG, default 256 instructions: a prefetch whose
    //    consumer is far away) is coloured only from the top two scoreboards, so the short
    //    uses of the compute between (fragment loads of an HMMA chain) keep four colours of
    //    their own instead of overflowing onto the prefetch barrier and waiting for DRAM.
    // Default (unset) keeps the drain-on-overflow behaviour.
    let sb_share = sb_share_enabled();
    let sb_long: usize = crate::sched_config::env_var("CUBIT_SB_LONG").and_then(|s| s.parse().ok()).unwrap_or(256);
    // CUBIT_DUMP_COLOUR (a look, stderr): one `COL` line a use, in the order of the colouring
    let dump_colour = !quiet && crate::sched_config::env_var("CUBIT_DUMP_COLOUR").is_some();
    // CUBIT_SB_KIND (see `SbKind`): the clause's value, the occupancy by kind it reads, the forms
    // of the global loads, and what the trial is told of this run
    let kind_mode: Option<SbKind> = kind_back.and_then(|_| effective_sb_kind(table));
    let no_early_alias = sb_no_early_alias(table, has_ldgdepbar);
    // CR16-R3 / CR17-R2 / CR17-R3: identify loops whose SB0 carries `:R0` so non-global `wb`
    // (and `DRAM_W` under `Wide + NEA`) keep SB0 free for `:R0` instead of cross-aliasing.
    let loops_with_sb0_rb: std::collections::HashSet<usize> = if kind_mode == Some(SbKind::Wide)
        && (shfl_sts_elide || (!sm10x_mode_a && (no_early_alias || lds_debatch_pre)))
    {
        (0..uses.len())
            .filter(|&v| {
                uses[v].is_rb
                    && !covered.contains(&v)
                    && !not_written.contains(&v)
                    && pin_of[v].is_none_or(|p| p == 0)
            })
            .flat_map(|v| uses[v].setters.iter().copied())
            .filter_map(|s| (s < ltop.len() && ltop[s] != usize::MAX).then_some(ltop[s]))
            .collect()
    } else {
        std::collections::HashSet::new()
    };
    // CR17-R4: loops containing `wave_sb5` keep `SB5` reserved off non-`DRAM_W` uses.
    let wave_loops: std::collections::HashSet<usize> = wave_sb5
        .iter()
        .enumerate()
        .filter(|&(_, w)| w.is_some())
        .flat_map(|(v, _)| uses[v].setters.iter().copied())
        .filter_map(|s| (s < ltop.len() && ltop[s] != usize::MAX).then_some(ltop[s]))
        .collect();
    let has_tcgen05 = sm10x_mode_a && insns.iter().any(is_tcgen05_async_rb);
    let mut kocc: Option<KindOcc> = (kind_mode.is_some() || sb_dealias_on).then(|| KindOcc::new(n));
    let mut g_forms: Vec<String> = Vec::new();
    // CR17-R4: under `Wide + NEA + CUBIT_DRAM_WAVE_COALESCE=1`, pre-assign all tagged K-loop
    // `DRAM_W` wave uses onto `SB5` before the main colouring loop so `:R` and `LDS`/`MUFU` see
    // `SB5` occupied across the waves and stay cleanly off `SB5`.
    // CR17-R4: never stomp `SB5` when any active pinned use (`pin_of[v] == Some(5)`) overlaps
    // `uses[u].segs` or shares a setter with `u`.
    if dram_wave_on && (depbar_res & (1 << 5)) == 0 && kind_mode == Some(SbKind::Wide) && wave_sb5.iter().any(|w| w.is_some()) {
        // Also collect PCs where a `hand_sched` instruction's `W5`/`R5` may be live on any CFG
        // path (including pairs whose waiter is also `hand_sched`, which sit outside `pin_of`).
        let mut hand_sb5_live = vec![false; n];
        if let Some(c) = cfg.as_ref() {
            let mut work: Vec<usize> = (0..n)
                .filter(|&k| {
                    insns[k].hand_sched
                        && !crate::sync_class::never_executes(&insns[k])
                        && (insns[k].ctrl.write_bar == 5 || insns[k].ctrl.read_bar == 5)
                })
                .collect();
            for &h in &work {
                hand_sb5_live[h] = true;
            }
            while let Some(k) = work.pop() {
                for &s in &c.succ[k] {
                    if hand_sb5_live[s] {
                        continue;
                    }
                    let drained = !guarded[s]
                        && !crate::sync_class::never_executes(&insns[s])
                        && (insns[s].ctrl.wait_mask & (1 << 5)) != 0;
                    hand_sb5_live[s] = true;
                    if !drained {
                        work.push(s);
                    }
                }
            }
        }
        for (k, &live) in hand_sb5_live.iter().enumerate() {
            if live {
                occ[k] |= 1 << 5;
            }
        }
        for &u in &order {
            if wave_sb5.get(u).copied().flatten().is_none()
                || pin_of[u].is_some()
                || covered.contains(&u)
                || not_written.contains(&u)
            {
                continue;
            }
            let pin5_conflict = (0..uses.len()).any(|v| {
                v != u
                    && pin_of[v] == Some(5)
                    && !covered.contains(&v)
                    && !not_written.contains(&v)
                    && (uses[v]
                        .segs
                        .iter()
                        .any(|&(a, e)| uses[u].segs.iter().any(|&(c0, c1)| a <= c1 && c0 <= e))
                        || uses[v].setters.iter().any(|s| uses[u].setters.contains(s)))
            }) || uses[u]
                .segs
                .iter()
                .any(|&(a, e)| (a..=e.min(n.saturating_sub(1))).any(|k| hand_sb5_live[k]));
            if pin5_conflict {
                continue;
            }
            let b = 5u8;
            let sidx = idxset(&uses[u].segs);
            assigned[u] = b;
            for &i in &sidx {
                occ[i] |= 1 << b;
            }
            if let Some(k) = kocc.as_mut() {
                let f = global_form(insns, &uses[u].setters, &mut g_forms);
                k.mark(&sidx, b, false, f);
            }
            if trial || const_keep.is_some() {
                coloured.push(((false, uses[u].setters[0]), b, uses[u].segs.clone()));
            }
        }
    }
    for &u in &order {
        if assigned[u] < NUM_BARRIERS as u8 && pin_of[u].is_none() {
            continue;
        }
        let mut sidx = idxset(&uses[u].segs);
        if let Some(b) = pin_of[u] {
            if let Some(k) = kocc.as_mut() {
                let f = if uses[u].is_rb { 0 } else { global_form(insns, &uses[u].setters, &mut g_forms) };
                k.mark(&sidx, b, uses[u].is_rb, f);
            }
            // PINNED use: the colour is the author's, never reallocated; only
            // reserve it so auto uses stay off the in-flight window.
            if dump_colour {
                eprintln!(
                    "COL b={} {} pin={} setters={:?} waiters={:?} segs={:?}",
                    b,
                    if uses[u].is_rb { "rb" } else { "wb" },
                    b,
                    uses[u].setters,
                    uses[u].waiters,
                    uses[u].segs
                );
            }
            assigned[u] = b;
            for &i in &sidx { occ[i] |= 1 << b; }
            continue;
        }
        let span: usize = uses[u].segs.iter().map(|&(a, b)| b.saturating_sub(a)).sum();
        let is_long = sb_share && span > sb_long;
        // (Copy-group / DEPBAR scoreboards are kept out of the general allocator pool)
        let lowest: u8 = (0..NUM_BARRIERS as u8)
            .find(|&b| (depbar_res & (1 << b)) == 0)
            .unwrap_or(0);
        let first_colour: u8 = if is_long {
            ((NUM_BARRIERS as u8).saturating_sub(2)..NUM_BARRIERS as u8)
                .find(|&b| (depbar_res & (1 << b)) == 0)
                .unwrap_or(lowest)
        } else {
            lowest
        };
        let mut chosen: Option<u8> = None;
        if sb_long_keep && is_long {
            // CUBIT_SB_LONG_KEEP: the long WRITE uses (prefetch loads) share the top scoreboard, the long
            // READ-barrier uses (a store's operands whose next writer is far, on some path) the one
            // below it - a wait for a store's latch never drains the loads in flight.
            let pref = if uses[u].is_rb { NUM_BARRIERS as u8 - 2 } else { NUM_BARRIERS as u8 - 1 };
            chosen = if (depbar_res & (1 << pref)) == 0 {
                Some(pref)
            } else {
                (0..NUM_BARRIERS as u8).rev().find(|&b| (depbar_res & (1 << b)) == 0)
            };
        }
        // CUBIT_SB_KIND: the use's kind -- a read barrier, or a write barrier of global loads
        // (`gform` != 0) -- takes its scoreboard by the clause unless the trial sent it back
        let gform = if kocc.is_some() && !uses[u].is_rb { global_form(insns, &uses[u].setters, &mut g_forms) } else { 0 };
        let sent_back = kind_back.is_some_and(|back| back.contains(&(uses[u].is_rb, uses[u].setters[0])));
        let by_clause = kind_mode.filter(|_| chosen.is_none() && !sent_back && (uses[u].is_rb || gform != 0));
        // ... and no use takes the scoreboard of the other barrier of its own word (a use the
        // trial sent back keeps that much of the clause) or any DEPBAR-reserved scoreboard.
        let own_other: u8 = depbar_res
            | if kind_mode.is_some() || no_early_alias {
                (0..uses.len())
                    .filter(|&v| {
                        v != u
                            && uses[v].is_rb != uses[u].is_rb
                            && assigned[v] < NUM_BARRIERS as u8
                            && !not_written.contains(&v)
                            && uses[v].setters.iter().any(|s| uses[u].setters.contains(s))
                    })
                    .fold(0u8, |m, v| m | (1 << assigned[v]))
            } else {
                0
            };
        // P0-4e (`no_early_wait_alias`): active on sm_10x Mode A (default ON) and SM120 opt-in,
        // restricted strictly to long-latency `wb` producers (`SYNCS.PHASECHK`, `LDTM`, `MUFU`,
        // `LDL`, `LDG`, `FENCE`) so short `rb` stores never displace long-horizon loads. Checks
        // BOTH directions:
        //  - forward (`early_wait_cut`): no already-assigned `wb`/`rb` cuts `u` early;
        //  - reverse (`cuts_assigned_p04e`): assigning `u` (including `wide` `rb_joins` and
        //    overflowing short `wb`s) never cuts an already-assigned long-latency `wb` (or
        //    tcgen05 `SYNCS.PHASECHK :R`) early!
        let is_p04e_wb = no_early_alias
            && !uses[u].is_rb
            && uses[u].setters.iter().any(|&s| is_p04e_long_wb(&insns[s]));
        let s_u = uses[u].setters[0];
        let is_membar_rb = sm10x_mode_a
            && uses[u].is_rb
            && uses[u].setters.len() == 1
            && insns[s_u].opcode == "MEMBAR";
        let is_syncs_pc_rb = has_tcgen05
            && uses[u].is_rb
            && uses[u].setters.iter().any(|&s| is_syncs_phasechk(&insns[s]));
        let is_utcbar_rb = sm10x_mode_a
            && has_tcgen05
            && uses[u].is_rb
            && uses[u].setters.iter().all(|&s| insns[s].opcode == "UTCBAR");
        let is_stl_rb = sm10x_mode_a
            && uses[u].is_rb
            && uses[u].setters.len() == 1
            && insns[s_u].opcode == "STL";
        let w_u = uses[u]
            .waiters
            .iter()
            .copied()
            .filter(|&w| w > s_u)
            .min()
            .unwrap_or(usize::MAX);
        // Segment-aware early-wait cut (`REG-1`): checks whether a wait at `w_hit` lands inside
        // ANY live segment `(seg_lo, seg_hi)` of `target` (covering BOTH forward flights AND
        // loop-carried backedge prefetches like `bf16_gemm`/`fp8_gemm` `@797 SYNCS.PHASECHK`!).
        let seg_cut = |target: &BarUse, w_hit: usize| -> usize {
            if target.setters.contains(&w_hit) || target.waiters.contains(&w_hit) {
                return 0;
            }
            let mut best = 0usize;
            for &(seg_lo, seg_hi) in &target.segs {
                if w_hit < seg_lo || w_hit > seg_hi {
                    continue;
                }
                let cut = if target.waiters.contains(&seg_hi) {
                    seg_hi.saturating_sub(w_hit)
                } else {
                    seg_hi.saturating_sub(w_hit) + 1
                };
                if cut > best {
                    best = cut;
                }
            }
            best
        };
        let early_wait_cut = |b: u8| -> usize {
            if !(is_p04e_wb || is_syncs_pc_rb) {
                return 0;
            }
            (0..uses.len())
                .filter(|&v| {
                    v != u
                        && assigned[v] == b
                        && !covered.contains(&v)
                        && !not_written.contains(&v)
                })
                .flat_map(|v| uses[v].waiters.iter().copied())
                .map(|w_v| seg_cut(&uses[u], w_v))
                .max()
                .unwrap_or(0)
        };
        let cuts_assigned_p04e = |b: u8, drain_at_first: bool| -> usize {
            if !no_early_alias {
                return 0;
            }
            let mut max_cut = 0usize;
            for v in 0..uses.len() {
                if v == u || assigned[v] != b || covered.contains(&v) || not_written.contains(&v) {
                    continue;
                }
                let protected = (!uses[v].is_rb
                    && uses[v].setters.iter().any(|&s| is_p04e_long_wb(&insns[s])))
                    || (has_tcgen05
                        && uses[v].is_rb
                        && uses[v].setters.iter().any(|&s| is_syncs_phasechk(&insns[s])));
                if !protected {
                    continue;
                }
                for &w_hit in &uses[u].waiters {
                    max_cut = max_cut.max(seg_cut(&uses[v], w_hit));
                }
                if drain_at_first {
                    max_cut = max_cut.max(seg_cut(&uses[v], s_u));
                }
            }
            max_cut
        };
        // sm_10x Mode A (`GAP-4`): split pre-merged multi-setter `LDL`/`LDG` batches of length
        // >= 6 (`mla` 31x `LDL`, `fmha_bf16` 23x `LDL`) directly at colouring time whenever >= 2
        // clean free scoreboards exist over their full consumer flights, preserving `lowest` for
        // any own `:R` read barrier so later shorter uses never steal their scoreboards.
        if sm10x_mode_a
            && !trial
            && !uses[u].is_rb
            && pin_of[u].is_none()
            && chosen.is_none()
            && !sent_back
            && uses[u].setters.len() >= 6
        {
            let op0 = insns[uses[u].setters[0]].opcode.as_str();
            if matches!(op0, "LDL" | "LDG")
                && uses[u]
                    .setters
                    .iter()
                    .all(|&s| insns[s].opcode == op0 && !guarded[s] && !insns[s].hand_sched)
            {
                if let Some(c) = cfg.as_ref() {
                    let first_ld = *uses[u].setters.iter().min().unwrap();
                    let last_ld = *uses[u].setters.iter().max().unwrap();
                    let orig_first_w = uses[u].waiters.iter().copied().min().unwrap_or(usize::MAX);
                    let mut loads: Vec<(usize, usize)> = Vec::with_capacity(uses[u].setters.len());
                    let mut split_ok = true;
                    for &k in &uses[u].setters {
                        if writes[k].is_empty() {
                            split_ok = false;
                            break;
                        }
                        let guarded_here: Vec<bool> = (0..n)
                            .map(|m| guarded[m] && !guard_key[m].is_some_and(|gk| writes[k].contains(&gk)))
                            .collect();
                        let (w_k, on_k) = c.first_consumers(
                            &reads,
                            &writes,
                            &guarded_here,
                            &[k],
                            &writes[k],
                            guarded_reader_settles(),
                            &[],
                        );
                        if w_k.is_empty()
                            || !w_k.iter().all(|&w| {
                                w > last_ld
                                    && w <= last_ld + 512
                                    && can_wait[w]
                                    && !insns[w].hand_sched
                                    && !guarded[w]
                            })
                            || !on_k.iter().all(|&x| x >= first_ld && x <= last_ld + 512)
                        {
                            split_ok = false;
                            break;
                        }
                        let max_wk = *w_k.iter().max().unwrap();
                        if max_wk > orig_first_w {
                            let has_rb_k = (0..uses.len()).any(|v| {
                                uses[v].is_rb
                                    && !covered.contains(&v)
                                    && !not_written.contains(&v)
                                    && uses[v].setters.contains(&k)
                            });
                            if !has_rb_k {
                                let addr_keys: Vec<u16> = load_addr_gprs(&insns[k])
                                    .into_iter()
                                    .map(|r| rk(false, r as u16))
                                    .collect();
                                if on_k
                                    .iter()
                                    .any(|&m| m != k && writes[m].iter().any(|w| addr_keys.contains(w)))
                                {
                                    split_ok = false;
                                    break;
                                }
                            }
                        }
                        loads.push((*w_k.iter().min().unwrap(), k));
                    }
                    if split_ok {
                        loads.sort_unstable();
                        let len = loads.len();
                        if loads[0].0 != loads[len - 1].0 {
                            let has_own_rb = (0..uses.len()).any(|v| {
                                uses[v].is_rb
                                    && !covered.contains(&v)
                                    && !not_written.contains(&v)
                                    && uses[v].setters.iter().any(|s| uses[u].setters.contains(s))
                            });
                            let min_sb = if has_own_rb {
                                lowest.saturating_add(1).min(NUM_BARRIERS as u8 - 1)
                            } else {
                                lowest
                            };
                            let mut col_layouts: Vec<Vec<usize>> = Vec::new();
                            if op0 == "LDG" {
                                if len > 5 {
                                    col_layouts.push(vec![0, 1, 2, 5, len]);
                                }
                                if len > 2 {
                                    col_layouts.push(vec![0, 1, 2, len]);
                                }
                                col_layouts.push(vec![0, 1.min(len), len]);
                            } else {
                                if len > 11 {
                                    col_layouts.push(vec![0, 2, 5, 11, len]);
                                }
                                if len > 5 {
                                    col_layouts.push(vec![0, 2, 5, len]);
                                }
                                col_layouts.push(vec![0, 2.min(len), len]);
                            }
                            let mut chosen_col: Option<Vec<(u8, BarUse)>> = None;
                            for cuts in col_layouts {
                                let nb = cuts.len() - 1;
                                let mut b_uses: Vec<(BarUse, Vec<u8>)> = Vec::with_capacity(nb);
                                let mut ok_lay = true;
                                for bi in 0..nb {
                                    let grp = &loads[cuts[bi]..cuts[bi + 1]];
                                    if grp.is_empty() {
                                        ok_lay = false;
                                        break;
                                    }
                                    let mut grp_pcs: Vec<usize> = grp.iter().map(|&(_, pc)| pc).collect();
                                    grp_pcs.sort_unstable();
                                    let mut gd_b: Vec<u16> = Vec::new();
                                    for &pc in &grp_pcs {
                                        for &d in &writes[pc] {
                                            if !gd_b.contains(&d) {
                                                gd_b.push(d);
                                            }
                                        }
                                    }
                                    let guarded_here: Vec<bool> = (0..n)
                                        .map(|m| guarded[m] && !guard_key[m].is_some_and(|gk| gd_b.contains(&gk)))
                                        .collect();
                                    let (w_b, on_b) = c.first_consumers(
                                        &reads,
                                        &writes,
                                        &guarded_here,
                                        &grp_pcs,
                                        &gd_b,
                                        guarded_reader_settles(),
                                        &[],
                                    );
                                    if w_b.is_empty() || on_b.is_empty() {
                                        ok_lay = false;
                                        break;
                                    }
                                    let segs_b = crate::cfg_flow::runs(&on_b);
                                    let idx_b = idxset(&segs_b);
                                    let bu = BarUse {
                                        setters: grp_pcs,
                                        waiters: w_b.clone(),
                                        is_rb: false,
                                        segs: segs_b,
                                    };
                                    let mut elig: Vec<u8> = Vec::new();
                                    for b in (min_sb..NUM_BARRIERS as u8).rev() {
                                        if own_other & (1 << b) != 0 {
                                            continue;
                                        }
                                        if !idx_b.iter().all(|&x| occ[x] & (1 << b) == 0) {
                                            continue;
                                        }
                                        if let Some(ko) = kocc.as_ref() {
                                            if !idx_b.iter().all(|&x| ko.rb[x] & (1 << b) == 0) {
                                                continue;
                                            }
                                        }
                                        let e_cut = (0..uses.len())
                                            .filter(|&v| {
                                                v != u
                                                    && assigned[v] == b
                                                    && !covered.contains(&v)
                                                    && !not_written.contains(&v)
                                            })
                                            .flat_map(|v| uses[v].waiters.iter().copied())
                                            .map(|w_v| seg_cut(&bu, w_v))
                                            .max()
                                            .unwrap_or(0);
                                        if e_cut > 0 {
                                            continue;
                                        }
                                        let mut r_cut = 0usize;
                                        for v in 0..uses.len() {
                                            if v == u
                                                || assigned[v] != b
                                                || covered.contains(&v)
                                                || not_written.contains(&v)
                                            {
                                                continue;
                                            }
                                            let prot = (!uses[v].is_rb
                                                && uses[v].setters.iter().any(|&s| is_p04e_long_wb(&insns[s])))
                                                || (has_tcgen05
                                                    && uses[v].is_rb
                                                    && uses[v].setters.iter().any(|&s| is_syncs_phasechk(&insns[s])));
                                            if prot {
                                                for &w_hit in &w_b {
                                                    r_cut = r_cut.max(seg_cut(&uses[v], w_hit));
                                                }
                                            }
                                        }
                                        if r_cut > 0 {
                                            continue;
                                        }
                                        elig.push(b);
                                    }
                                    if elig.is_empty() {
                                        ok_lay = false;
                                        break;
                                    }
                                    b_uses.push((bu, elig));
                                }
                                if !ok_lay {
                                    continue;
                                }
                                fn match_col_sbs(
                                    idx: usize,
                                    info: &[(BarUse, Vec<u8>)],
                                    used: u8,
                                    out: &mut Vec<u8>,
                                ) -> bool {
                                    if idx == info.len() {
                                        return true;
                                    }
                                    for &sb in &info[idx].1 {
                                        if used & (1 << sb) != 0 {
                                            continue;
                                        }
                                        out.push(sb);
                                        if match_col_sbs(idx + 1, info, used | (1 << sb), out) {
                                            return true;
                                        }
                                        out.pop();
                                    }
                                    false
                                }
                                let mut pick: Vec<u8> = Vec::with_capacity(nb);
                                if match_col_sbs(0, &b_uses, 0, &mut pick) {
                                    chosen_col = Some(
                                        pick.into_iter()
                                            .zip(b_uses.into_iter().map(|(bu, _)| bu))
                                            .collect(),
                                    );
                                    break;
                                }
                            }
                            if let Some(sub_uses) = chosen_col {
                                if sub_uses.len() >= 2 {
                                    let mut it = sub_uses.into_iter();
                                    let (sb0_b, use0) = it.next().unwrap();
                                    let idx0 = idxset(&use0.segs);
                                    for &x in &idx0 {
                                        occ[x] |= 1 << sb0_b;
                                    }
                                    if let Some(k) = kocc.as_mut() {
                                        k.mark(&idx0, sb0_b, false, gform);
                                    }
                                    if dump_colour {
                                        eprintln!(
                                            "COL b={} wb pin=- setters={:?} waiters={:?} segs={:?} split_p04c",
                                            sb0_b, use0.setters, use0.waiters, use0.segs
                                        );
                                    }
                                    uses[u] = use0;
                                    assigned[u] = sb0_b;
                                    for (sb_k, use_k) in it {
                                        let idx_k = idxset(&use_k.segs);
                                        for &x in &idx_k {
                                            occ[x] |= 1 << sb_k;
                                        }
                                        if let Some(k) = kocc.as_mut() {
                                            k.mark(&idx_k, sb_k, false, gform);
                                        }
                                        if dump_colour {
                                            eprintln!(
                                                "COL b={} wb pin=- setters={:?} waiters={:?} segs={:?} split_p04c",
                                                sb_k, use_k.setters, use_k.waiters, use_k.segs
                                            );
                                        }
                                        uses.push(use_k);
                                        pin_of.push(None);
                                        assigned.push(sb_k);
                                    }
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }
        // (a read barrier that JOINS the low scoreboards under `wide` keeps no scoreboard busy)
        let mut rb_joins = false;
        let mut sts_mb_commit: Option<(usize, usize)> = None;
        let mut short_wb_commit: Option<usize> = None;
        // CR15-3b (`sm_10x` Mode A): unguarded self-drain scoreboard handoff at sole setter `s_u`.
        // On Blackwell SASS `[B..b..]` drains `b` at issue strictly before `:R{b}` / `:W{b}`
        // increments `b`; when every active use `v` on `b` covering `s_u` drains unconditionally
        // at `s_u` without remaining live past `s_u`, `u` may reuse `b` cleanly.
        let self_drain_eligible = sm10x_mode_a
            && uses[u].setters.len() == 1
            && !guarded[s_u]
            && !crate::sync_class::never_executes(&insns[s_u])
            && uses[u].segs.iter().all(|&(a, e)| !(a < s_u && s_u <= e));
        let self_drain_handoff = |b: u8| -> bool {
            let busy_at_su = occ[s_u]
                | kocc.as_ref().map_or(0, |k| {
                    if uses[u].is_rb {
                        k.global[s_u]
                    } else if kind_mode == Some(SbKind::Wide) {
                        k.rb[s_u]
                    } else {
                        0
                    }
                });
            if !self_drain_eligible || (own_other & (1 << b)) != 0 || (busy_at_su & (1 << b)) == 0 {
                return false;
            }
            if !sidx.iter().all(|&i| i == s_u || (occ[i] & (1 << b)) == 0) {
                return false;
            }
            if let Some(k) = kocc.as_ref() {
                if uses[u].is_rb {
                    if !sidx.iter().all(|&i| i == s_u || (k.global[i] & (1 << b)) == 0) {
                        return false;
                    }
                } else if kind_mode == Some(SbKind::Wide)
                    && !sidx.iter().all(|&i| i == s_u || (k.rb[i] & (1 << b)) == 0)
                {
                    return false;
                }
            }
            let mut saw_drain = false;
            for v in 0..uses.len() {
                if v == u
                    || assigned[v] != b
                    || covered.contains(&v)
                    || not_written.contains(&v)
                {
                    continue;
                }
                if !uses[v].segs.iter().any(|&(a, e)| a <= s_u && s_u <= e) {
                    continue;
                }
                if uses[v].setters.contains(&s_u) || !uses[v].waiters.contains(&s_u) {
                    return false;
                }
                if uses[v].segs.iter().any(|&(a, e)| a <= s_u && e > s_u) {
                    return false;
                }
                if let Some(c) = cfg.as_ref() {
                    if c.succ[s_u]
                        .iter()
                        .any(|&sc| uses[v].segs.iter().any(|&(a, e)| a <= sc && sc <= e))
                    {
                        return false;
                    }
                } else if uses[v].segs.iter().any(|&(a, e)| a <= s_u + 1 && s_u < e) {
                    return false;
                }
                saw_drain = true;
            }
            saw_drain && cuts_assigned_p04e(b, false) == 0 && early_wait_cut(b) == 0
        };
        // CR17-R2 (`!sm10x_mode_a && no_early_alias`): `DRAM_W` vs `:R` isolation (`SB0` kept
        // free for `:R0` in `:R0` loops) and short-on-long `LDG` anti-aliasing (`span <= 16` vs
        // overlapping `span >= 48` with `v_wmin > u_wmin + 15`).
        let cr17_r2_on = !sm10x_mode_a && kind_mode == Some(SbKind::Wide) && no_early_alias;
        let u_smax_dram = uses[u].setters.iter().copied().max().unwrap_or(0);
        let u_wmin_dram = uses[u].waiters.iter().copied().filter(|&w| w > u_smax_dram).min();
        let u_span_dram = u_wmin_dram.map(|w| w.saturating_sub(u_smax_dram));
        let dram_avoid_sb0 = cr17_r2_on
            && !uses[u].is_rb
            && gform != 0
            && uses[u]
                .setters
                .iter()
                .any(|&s| s < ltop.len() && loops_with_sb0_rb.contains(&ltop[s]));
        let short_on_long_ldg = |b: u8| -> bool {
            if !cr17_r2_on || uses[u].is_rb || gform == 0 {
                return false;
            }
            let (Some(wu), Some(su_span)) = (u_wmin_dram, u_span_dram) else {
                return false;
            };
            if su_span > 16 && su_span < 48 {
                return false;
            }
            (0..uses.len()).any(|v| {
                if v == u
                    || uses[v].is_rb
                    || assigned[v] != b
                    || covered.contains(&v)
                    || not_written.contains(&v)
                    || !uses[v].setters.iter().any(|&s| matches!(insns[s].opcode.as_str(), "LDG" | "LD"))
                    || !uses[v].segs.iter().any(|&(a0, a1)| uses[u].segs.iter().any(|&(b0, b1)| a0 <= b1 && b0 <= a1))
                {
                    return false;
                }
                let sv = uses[v].setters.iter().copied().max().unwrap_or(0);
                let Some(wv) = uses[v].waiters.iter().copied().filter(|&w| w > sv).min() else {
                    return false;
                };
                let sv_span = wv.saturating_sub(sv);
                (su_span <= 16 && sv_span >= 48 && wv > wu.saturating_add(15))
                    || (su_span >= 48 && sv_span <= 16 && wu > wv.saturating_add(15))
            })
        };
        if let (Some(mode), Some(k)) = (by_clause, kocc.as_ref()) {
            let wide = mode == SbKind::Wide;
            let free_on = |b: &u8| own_other & (1 << *b) == 0 && sidx.iter().all(|&i| occ[i] & (1 << *b) == 0);
            chosen = if !uses[u].is_rb {
                // (G) the highest free scoreboard -- `wide`: that carries no read barrier either
                // Under `sm_10x` Mode A (`CR15-3b`), `LDG` `wb` also allows and prefers an
                // unguarded self-drain scoreboard handoff at `s_u`. Under `CR17-R2`, short
                // `DRAM_W` (`span <= 16`) may also self-drain a non-long-LDG scoreboard, and
                // in-loop `DRAM_W` avoids stealing `SB0` from `:R0`.
                let is_ldg_wb = sm10x_mode_a && uses[u].setters.len() == 1 && insns[s_u].opcode == "LDG";
                let short_sd_ok = cr17_r2_on
                    && gform != 0
                    && uses[u].setters.len() == 1
                    && u_span_dram.is_some_and(|sp| sp <= 16);
                if is_p04e_wb {
                    (lowest..NUM_BARRIERS as u8)
                        .rev()
                        .filter(|b| {
                            if dram_avoid_sb0 && *b == 0 {
                                return false;
                            }
                            (free_on(b) && (!wide || sidx.iter().all(|&i| k.rb[i] & (1 << *b) == 0)))
                                || (is_ldg_wb && self_drain_handoff(*b))
                                || (short_sd_ok
                                    && self_drain_handoff(*b)
                                    && !short_on_long_ldg(*b)
                                    && (!wide || sidx.iter().all(|&i| k.rb[i] & (1 << *b) == 0)))
                        })
                        .min_by_key(|&b| {
                            let c = early_wait_cut(b).max(cuts_assigned_p04e(b, false));
                            let pref_sd = is_ldg_wb && self_drain_handoff(b);
                            (short_on_long_ldg(b), c > 0, c, !pref_sd, std::cmp::Reverse(b))
                        })
                } else {
                    (lowest..NUM_BARRIERS as u8).rev().find(|b| {
                        !(dram_avoid_sb0 && *b == 0)
                            && free_on(b)
                            && (!wide || sidx.iter().all(|&i| k.rb[i] & (1 << *b) == 0))
                    })
                }
            } else if wide && is_membar_rb {
                // sm_10x Mode A (`BUG-5` + `CR15-3c`): colour `MEMBAR.ALL.CTA :R` disjoint from
                // pending non-coalesced store (`STS`) read barriers so `FENCE.VIEW.ASYNC.S` never
                // synchronously drains the final stores; among clean SBs prefer one that cleanly
                // accommodates the most coalescable early straight-line `STS :R` uses.
                let fence_i = (s_u + 1).min(n - 1);
                let mut store_rb_mask = 0u8;
                let mut coal_sts: Vec<usize> = Vec::new();
                for v in 0..uses.len() {
                    if v == u
                        || !uses[v].is_rb
                        || covered.contains(&v)
                        || not_written.contains(&v)
                    {
                        continue;
                    }
                    if sts_membar_coal[v] == Some((u, s_u)) {
                        coal_sts.push(uses[v].setters[0]);
                        continue;
                    }
                    if assigned[v] >= NUM_BARRIERS as u8 {
                        continue;
                    }
                    if uses[v].setters.iter().any(|&s| is_store(insns[s].opcode.as_str()))
                        && uses[v]
                            .segs
                            .iter()
                            .any(|&(a, e)| (a <= s_u && s_u <= e) || (a <= fence_i && fence_i <= e))
                    {
                        store_rb_mask |= 1 << assigned[v];
                    }
                }
                let s_drains_cleanly = |s_v: usize, b: u8| -> bool {
                    if ((s_v + 1)..=fence_i).any(|i| k.global[i] & (1 << b) != 0) {
                        return false;
                    }
                    if k.global[s_v] & (1 << b) == 0 {
                        return true;
                    }
                    let mut saw = false;
                    for w in 0..uses.len() {
                        if assigned[w] != b || covered.contains(&w) || not_written.contains(&w) {
                            continue;
                        }
                        if !uses[w].segs.iter().any(|&(a, e)| a <= s_v && s_v <= e) {
                            continue;
                        }
                        if uses[w].setters.contains(&s_v)
                            || !uses[w].waiters.contains(&s_v)
                            || uses[w].segs.iter().any(|&(a, e)| a <= s_v && e > s_v)
                        {
                            return false;
                        }
                        if let Some(c) = cfg.as_ref() {
                            if c.succ[s_v]
                                .iter()
                                .any(|&sc| uses[w].segs.iter().any(|&(a, e)| a <= sc && sc <= e))
                            {
                                return false;
                            }
                        } else if uses[w].segs.iter().any(|&(a, e)| a <= s_v + 1 && s_v < e) {
                            return false;
                        }
                        saw = true;
                    }
                    saw
                };
                rb_joins = false;
                (lowest..NUM_BARRIERS as u8)
                    .filter(|&b| own_other & (1 << b) == 0)
                    .min_by_key(|&b| {
                        let cut = cuts_assigned_p04e(b, false);
                        let coal_miss = coal_sts
                            .iter()
                            .filter(|&&s_v| !s_drains_cleanly(s_v, b))
                            .count();
                        (
                            store_rb_mask & (1 << b) != 0,
                            cut > 0,
                            cut,
                            occ[fence_i] & (1 << b) != 0,
                            k.rb[s_u] & (1 << b) != 0,
                            coal_miss,
                            b,
                        )
                    })
            } else if wide && is_syncs_pc_rb {
                // sm_10x Mode A (`BUG-6a`): keep `SYNCS.PHASECHK :R` off `SB0` (and off any SB
                // holding tcgen05 `UTCCP`/`UTCOMMA`/`UTCBAR` `rb`s) so `UIADD3 [B0]` never drains
                // a prefetched `SYNCS.PHASECHK` early.
                let mut tc_rb_mask: u8 = 1 << 0;
                for v in 0..uses.len() {
                    if v == u
                        || !uses[v].is_rb
                        || assigned[v] >= NUM_BARRIERS as u8
                        || covered.contains(&v)
                        || not_written.contains(&v)
                    {
                        continue;
                    }
                    if uses[v].setters.iter().any(|&s| is_tcgen05_async_rb(&insns[s]))
                        && uses[v]
                            .segs
                            .iter()
                            .any(|&(a0, a1)| uses[u].segs.iter().any(|&(b0, b1)| a0 <= b1 && b0 <= a1))
                    {
                        tc_rb_mask |= 1 << assigned[v];
                    }
                }
                let best = (lowest..NUM_BARRIERS as u8)
                    .filter(|&b| own_other & (1 << b) == 0)
                    .min_by_key(|&b| {
                        let c = early_wait_cut(b).max(cuts_assigned_p04e(b, false));
                        let g_busy = !sidx.iter().all(|&i| k.global[i] & (1 << b) == 0);
                        let o_busy = !sidx.iter().all(|&i| occ[i] & (1 << b) == 0);
                        (tc_rb_mask & (1 << b) != 0, c > 0, c, g_busy, o_busy, b)
                    });
                rb_joins = best.is_some_and(|b| !sidx.iter().all(|&i| occ[i] & (1 << b) == 0));
                best
            } else if wide && is_utcbar_rb {
                // sm_10x Mode A (Gap C): de-alias `UTCBAR` `:R` off `SB0` onto a free non-`SB0`
                // scoreboard (preferring highest free SB like freed `SB5`/`SB4`) so short `UTCBAR`
                // UR overwriters do not drain in-flight `UTCCP`/`UTCOMMA` pipelines on `SB0`.
                let free_non_sb0 = (lowest.max(1)..NUM_BARRIERS as u8)
                    .rev()
                    .find(|&b| {
                        own_other & (1 << b) == 0
                            && sidx.iter().all(|&i| {
                                occ[i] & (1 << b) == 0
                                    && k.global[i] & (1 << b) == 0
                                    && k.rb[i] & (1 << b) == 0
                            })
                            && cuts_assigned_p04e(b, false) == 0
                            && early_wait_cut(b) == 0
                    });
                if let Some(b) = free_non_sb0 {
                    rb_joins = false;
                    Some(b)
                } else {
                    let low = if no_early_alias {
                        (lowest..NUM_BARRIERS as u8)
                            .filter(|b| own_other & (1 << *b) == 0 && sidx.iter().all(|&i| k.global[i] & (1 << *b) == 0))
                            .min_by_key(|&b| {
                                let c = cuts_assigned_p04e(b, false);
                                (c > 0, c, b)
                            })
                    } else {
                        (lowest..NUM_BARRIERS as u8)
                            .find(|b| own_other & (1 << *b) == 0 && sidx.iter().all(|&i| k.global[i] & (1 << *b) == 0))
                    };
                    rb_joins = low.is_some();
                    low.or_else(|| (first_colour..NUM_BARRIERS as u8).find(free_on))
                }
            } else if wide {
                // sm_10x Mode A (`BUG-4` `P0-4d` & Gap B):
                //  1. Consecutive `STL` bursts ping-pong across `R1`/`R2` when both are clean and
                //     non-cutting, avoiding serializing all `STL`s onto one read barrier.
                //  2. In tight softmax loops where `MUFU` and `STL` interleave (not a consecutive
                //     `STL` burst), prefer coalescing `STL :R` with an active short `MUFU` barrier
                //     whose existing consumer wait drains within `<= 12` insns of `STL` issue and
                //     post-dominates `STL` ahead of `STL`'s overwriters (with `0` early cuts on
                //     long loads), letting `wait_drained=paths` strip separate `[B-1----]` waits.
                let mut stl_pick: Option<u8> = None;
                if is_stl_rb {
                    let lo_w = s_u.saturating_sub(3);
                    let hi_w = (s_u + 3).min(n - 1);
                    let in_stl_burst = (lo_w..=hi_w)
                        .any(|j| j != s_u && insns[j].opcode == "STL");
                    if in_stl_burst {
                        let prev_b = (lo_w..s_u).rev().find_map(|p| {
                            if insns[p].opcode != "STL" {
                                return None;
                            }
                            (0..uses.len()).find_map(|v| {
                                (uses[v].is_rb
                                    && uses[v].setters == [p]
                                    && assigned[v] < NUM_BARRIERS as u8)
                                    .then_some(assigned[v])
                            })
                        });
                        let pref = if prev_b == Some(1) { [2u8, 1u8] } else { [1u8, 2u8] };
                        stl_pick = pref.into_iter().find(|&b| {
                            b >= lowest
                                && own_other & (1 << b) == 0
                                && sidx.iter().all(|&i| k.global[i] & (1 << b) == 0)
                                && sidx.iter().all(|&i| occ[i] & (1 << b) == 0)
                                && cuts_assigned_p04e(b, false) == 0
                        });
                    } else if let Some(c) = cfg.as_ref() {
                        if let Some((v_mufu, b)) = (0..uses.len())
                            .filter_map(|v| {
                                if v == u
                                    || uses[v].is_rb
                                    || assigned[v] >= NUM_BARRIERS as u8
                                    || covered.contains(&v)
                                    || not_written.contains(&v)
                                    || uses[v].setters.is_empty()
                                    || uses[v].waiters.is_empty()
                                    || !uses[v].setters.iter().all(|&s| insns[s].opcode == "MUFU")
                                {
                                    return None;
                                }
                                let b = assigned[v];
                                if b < lowest
                                    || own_other & (1 << b) != 0
                                    || !sidx.iter().all(|&i| k.global[i] & (1 << b) == 0)
                                    || cuts_assigned_p04e(b, false) != 0
                                {
                                    return None;
                                }
                                // Every MUFU consumer wait must drain shortly after `s_u` (`<= 12` insns)
                                // and at/before every `STL :R` overwriter so `STL`'s waiter never cuts
                                // `MUFU` early and `MUFU`'s existing wait drains `STL :R` for free.
                                let min_u_w = uses[u].waiters.iter().copied().filter(|&w| w > s_u).min()?;
                                let straight_drain = uses[v].waiters.iter().copied().find(|&w_v| {
                                    w_v > s_u
                                        && w_v <= s_u + 12
                                        && w_v <= min_u_w
                                        && (s_u..w_v).all(|m| c.succ[m].len() == 1 && c.succ[m][0] == m + 1)
                                        && (!guarded[w_v]
                                            || insns[w_v].guard == insns[s_u].guard
                                            || uses[u].waiters.iter().all(|&w_u| insns[w_v].guard == insns[w_u].guard))
                                })?;
                                Some((straight_drain, v, b))
                            })
                            .min_by_key(|&(w_v, _, b)| (w_v, b))
                            .map(|(_, v, b)| (v, b))
                        {
                            stl_pick = Some(b);
                            mufu_stl_coalesced.push(v_mufu);
                        }
                    }
                }
                // (R) the lowest scoreboard on which no global load flies over the flight, free
                // or not: the waits that stand on it release the read barrier with the rest.
                // Under P0-4e (`no_early_alias`), never join a scoreboard `b` that would cut an
                // already-assigned long-latency `wb` use (`LDTM`/`MUFU`/`SYNCS.PHASECHK`/`LDL`/`LDG`) early!
                // On `sm_10x` Mode A (`GAP-2`), short forward-WAR stores (e.g. `kda` wave-1 `STS.128`
                // -> wave-2 `LDG` 3 insns later) also avoid aliasing onto another short store `:R`
                // with a different waiter when a free non-global scoreboard exists.
                let is_short_store_rb = sm10x_mode_a
                    && uses[u].setters.len() == 1
                    && is_store(insns[s_u].opcode.as_str())
                    && w_u < usize::MAX
                    && w_u > s_u
                    && w_u - s_u <= 8;
                let short_store_alias = |b: u8| -> bool {
                    if !is_short_store_rb {
                        return false;
                    }
                    (0..uses.len()).any(|v| {
                        v != u
                            && uses[v].is_rb
                            && assigned[v] == b
                            && !covered.contains(&v)
                            && !not_written.contains(&v)
                            && uses[v].setters.len() == 1
                            && is_store(insns[uses[v].setters[0]].opcode.as_str())
                            && uses[v].waiters != uses[u].waiters
                            && uses[v]
                                .segs
                                .iter()
                                .any(|&(a0, a1)| uses[u].segs.iter().any(|&(b0, b1)| a0 <= b1 && b0 <= a1))
                    })
                };
                // CR15-3c (`sm_10x` Mode A): straight-line `STS :R` (`5 <= m_idx - s_u <= 16`)
                // coalesces onto post-dominating `MEMBAR.ALL.CTA :R -> FENCE [B..b..]` freeing `SB0`.
                // Deferred commit (`sts_mb_commit`) mutates `uses[u]`/`sidx` only when selected.
                let sts_mb_pick: Option<u8> = if stl_pick.is_none() {
                    sts_membar_coal[u].and_then(|(v_mb, m_idx)| {
                        let b = assigned[v_mb];
                        let fence_i = m_idx + 1;
                        if b >= NUM_BARRIERS as u8 || b < lowest || (own_other & (1 << b)) != 0 {
                            return None;
                        }
                        if k.global[fence_i] & (1 << b) != 0 {
                            return None;
                        }
                        // Allow sharing `MEMBAR`'s `b` across an in-flight global load on `b` only
                        // when that global load drains strictly inside `(s_u..fence_i)` (so
                        // `FENCE [B..b..]` never cuts it early and `STS :R` is short local store).
                        let global_spans_fence = (0..uses.len()).any(|v| {
                            v != u
                                && !uses[v].is_rb
                                && assigned[v] == b
                                && !covered.contains(&v)
                                && !not_written.contains(&v)
                                && uses[v].setters.iter().any(|&s| matches!(insns[s].opcode.as_str(), "LDG" | "LD"))
                                && uses[v].segs.iter().any(|&(a, e)| a <= fence_i && e >= fence_i)
                        });
                        if global_spans_fence {
                            return None;
                        }
                        let cut_at_fence = (0..uses.len()).any(|v| {
                            v != u
                                && assigned[v] == b
                                && !covered.contains(&v)
                                && !not_written.contains(&v)
                                && ((!uses[v].is_rb
                                    && uses[v].setters.iter().any(|&s| is_p04e_long_wb(&insns[s])))
                                    || (has_tcgen05
                                        && uses[v].is_rb
                                        && uses[v].setters.iter().any(|&s| is_syncs_phasechk(&insns[s]))))
                                && seg_cut(&uses[v], fence_i) > 0
                        });
                        if cut_at_fence {
                            return None;
                        }
                        sts_mb_commit = Some((v_mb, fence_i));
                        Some(b)
                    })
                } else {
                    None
                };
                let low = stl_pick.or(sts_mb_pick).or_else(|| {
                    if no_early_alias {
                        (lowest..NUM_BARRIERS as u8)
                            .filter(|b| {
                                (own_other & (1 << *b) == 0
                                    && sidx.iter().all(|&i| k.global[i] & (1 << *b) == 0))
                                    || (is_short_store_rb && self_drain_handoff(*b))
                            })
                            .min_by_key(|&b| {
                                let c = cuts_assigned_p04e(b, false);
                                let sd = is_short_store_rb && self_drain_handoff(b);
                                let sa = short_store_alias(b);
                                let o_busy = is_short_store_rb && !sd && !sidx.iter().all(|&i| occ[i] & (1 << b) == 0);
                                (c > 0, c, !sd, sa, o_busy, b)
                            })
                    } else {
                        (lowest..NUM_BARRIERS as u8).find(|b| own_other & (1 << *b) == 0 && sidx.iter().all(|&i| k.global[i] & (1 << *b) == 0))
                    }
                });
                rb_joins = low.is_some();
                low.or_else(|| (first_colour..NUM_BARRIERS as u8).find(free_on))
            } else {
                (first_colour..NUM_BARRIERS as u8).find(free_on)
            };
        }
        // CR17-R3 / CR17-R4: keep `SB5` clear of `LDS`/`LDSM`/`MUFU` inside `DRAM_W` loops
        // (under `CUBIT_LDS_DEBATCH=1` pre-colouring) and clear of all non-`DRAM_W` `wb` inside `wave_loops`.
        let avoid_sb5 = !sm10x_mode_a
            && !uses[u].is_rb
            && gform == 0
            && ((lds_debatch_pre
                && uses[u].setters.iter().any(|&s| {
                    s < ltop.len()
                        && dram_loops.contains(&ltop[s])
                        && matches!(insns[s].opcode.as_str(), "LDS" | "LDSM" | "MUFU")
                }))
                || uses[u]
                    .setters
                    .iter()
                    .any(|&s| s < ltop.len() && wave_loops.contains(&ltop[s])));
        if chosen.is_none() && by_clause.is_none() {
            if is_p04e_wb {
                // Gap B symmetric coalescing: when a short `MUFU` `wb` (`<= 12` insns) is
                // coloured after an enclosing `STL :R` use whose overwriter sits at/behind the
                // `MUFU` consumer wait, reuse `STL :R`'s free non-cutting SB so `MUFU`'s existing
                // wait drains `STL :R` for free under `wait_drained=paths`.
                let mut mufu_stl_pick: Option<u8> = None;
                if sm10x_mode_a
                    && uses[u].setters.len() == 1
                    && insns[s_u].opcode == "MUFU"
                    && w_u < usize::MAX
                    && w_u > s_u
                    && w_u <= s_u + 12
                {
                    if let Some(c) = cfg.as_ref() {
                        mufu_stl_pick = (0..uses.len())
                            .filter_map(|v| {
                                if v == u
                                    || !uses[v].is_rb
                                    || assigned[v] >= NUM_BARRIERS as u8
                                    || covered.contains(&v)
                                    || not_written.contains(&v)
                                    || uses[v].setters.len() != 1
                                    || insns[uses[v].setters[0]].opcode != "STL"
                                {
                                    return None;
                                }
                                let s_v = uses[v].setters[0];
                                let b = assigned[v];
                                if b < first_colour
                                    || own_other & (1 << b) != 0
                                    || !sidx.iter().all(|&i| occ[i] & (1 << b) == 0)
                                    || early_wait_cut(b) != 0
                                    || cuts_assigned_p04e(b, false) != 0
                                {
                                    return None;
                                }
                                let min_v_w = uses[v].waiters.iter().copied().filter(|&w| w > s_v).min()?;
                                if s_v < s_u
                                    && w_u <= s_v + 12
                                    && w_u <= min_v_w
                                    && (s_v..w_u).all(|m| c.succ[m].len() == 1 && c.succ[m][0] == m + 1)
                                    && (!guarded[w_u]
                                        || insns[w_u].guard == insns[s_v].guard
                                        || uses[v].waiters.iter().all(|&w_v| insns[w_u].guard == insns[w_v].guard))
                                {
                                    Some((s_u - s_v, b))
                                } else {
                                    None
                                }
                            })
                            .min_by_key(|&(dist, b)| (dist, b))
                            .map(|(_, b)| b);
                        if mufu_stl_pick.is_some() {
                            mufu_stl_coalesced.push(u);
                        }
                    }
                }
                let keep_wb_off_sb0 = (shfl_sts_elide
                    && !uses[u].is_rb
                    && kind_mode == Some(SbKind::Wide)
                    && uses[u]
                        .setters
                        .iter()
                        .any(|&s| s < ltop.len() && loops_with_sb0_rb.contains(&ltop[s])))
                    || dram_avoid_sb0;
                let wb_start = if keep_wb_off_sb0 {
                    first_colour.max(1)
                } else {
                    first_colour
                };
                let avoid_rb_sb0 = !sm10x_mode_a
                    && !uses[u].is_rb
                    && kind_mode == Some(SbKind::Wide)
                    && no_early_alias;
                let rb_busy_on = |b: u8| -> bool {
                    avoid_rb_sb0
                        && kocc
                            .as_ref()
                            .is_some_and(|k| sidx.iter().any(|&i| k.rb[i] & (1 << b) != 0))
                };
                chosen = mufu_stl_pick.or_else(|| {
                    (wb_start..NUM_BARRIERS as u8)
                        .filter(|&b| own_other & (1 << b) == 0 && sidx.iter().all(|&i| occ[i] & (1 << b) == 0))
                        .min_by_key(|&b| {
                            let c = early_wait_cut(b).max(cuts_assigned_p04e(b, false));
                            let pref = if sm10x_mode_a { NUM_BARRIERS as u8 - 1 - b } else { b };
                            (avoid_sb5 && b == 5, rb_busy_on(b), c > 0, c, pref)
                        })
                });
            } else if no_early_alias {
                let keep_wb_off_sb0 = (shfl_sts_elide
                    && !uses[u].is_rb
                    && kind_mode == Some(SbKind::Wide)
                    && uses[u]
                        .setters
                        .iter()
                        .any(|&s| s < ltop.len() && loops_with_sb0_rb.contains(&ltop[s])))
                    || dram_avoid_sb0;
                let wb_start = if keep_wb_off_sb0 {
                    first_colour.max(1)
                } else {
                    first_colour
                };
                let avoid_rb_sb0 = !sm10x_mode_a
                    && !uses[u].is_rb
                    && kind_mode == Some(SbKind::Wide)
                    && no_early_alias;
                let rb_busy_on = |b: u8| -> bool {
                    avoid_rb_sb0
                        && kocc
                            .as_ref()
                            .is_some_and(|k| sidx.iter().any(|&i| k.rb[i] & (1 << b) != 0))
                };
                let sb0_last = lds_debatch_pre
                    && !uses[u].is_rb
                    && uses[u]
                        .setters
                        .iter()
                        .any(|&s| s < ltop.len() && loops_with_sb0_rb.contains(&ltop[s]));
                chosen = (wb_start..NUM_BARRIERS as u8)
                    .filter(|&b| own_other & (1 << b) == 0 && sidx.iter().all(|&i| occ[i] & (1 << b) == 0))
                    .min_by_key(|&b| {
                        let c = cuts_assigned_p04e(b, false);
                        (avoid_sb5 && b == 5, sb0_last && b == 0, rb_busy_on(b), c > 0, c, b)
                    });
            } else if shfl_sts_elide && !uses[u].is_rb && kind_mode == Some(SbKind::Wide) {
                // CR16-R3 (`CUBIT_SHFL_STS_RB_ELIDE=1`): under `Wide`, keep non-global `wb` uses
                // (`LDS`/`MUFU`/`SHFL`/`LDC`) off `SB0` (`first_colour.max(1)`) whenever `SB0`
                // carries `:R0` in the loop, prefer scoreboards free of BOTH `occ` and `k.rb`, and
                // anti-alias `MUFU`/`SHFL` off overlapping `LDS`/`LDSM` whose consumer is later.
                let keep_wb_off_sb0 = uses[u]
                    .setters
                    .iter()
                    .any(|&s| s < ltop.len() && loops_with_sb0_rb.contains(&ltop[s]));
                let wb_start = if keep_wb_off_sb0 {
                    first_colour.max(1)
                } else {
                    first_colour
                };
                let is_mufu_shfl_wb = uses[u]
                    .setters
                    .iter()
                    .all(|&s| matches!(insns[s].opcode.as_str(), "MUFU" | "SHFL"));
                let rb_busy_on = |b: u8| -> bool {
                    kocc.as_ref()
                        .is_some_and(|k| sidx.iter().any(|&i| k.rb[i] & (1 << b) != 0))
                };
                let lds_cut_on = |b: u8| -> usize {
                    if !is_mufu_shfl_wb {
                        return 0;
                    }
                    (0..uses.len())
                        .filter(|&v| {
                            v != u
                                && !uses[v].is_rb
                                && assigned[v] == b
                                && !covered.contains(&v)
                                && !not_written.contains(&v)
                                && uses[v]
                                    .setters
                                    .iter()
                                    .any(|&s| matches!(insns[s].opcode.as_str(), "LDS" | "LDSM"))
                                && uses[v].segs.iter().any(|&(a0, a1)| {
                                    uses[u].segs.iter().any(|&(b0, b1)| a0 <= b1 && b0 <= a1)
                                })
                        })
                        .map(|v| {
                            crate::sb_dealias::use_mutual_cut(
                                insns,
                                &uses[u].setters,
                                &uses[u].waiters,
                                &uses[v].setters,
                                &uses[v].waiters,
                            )
                        })
                        .sum()
                };
                chosen = (wb_start..NUM_BARRIERS as u8)
                    .filter(|&b| own_other & (1 << b) == 0 && sidx.iter().all(|&i| occ[i] & (1 << b) == 0))
                    .min_by_key(|&b| {
                        let c = lds_cut_on(b);
                        (avoid_sb5 && b == 5, rb_busy_on(b), c > 0, c, b)
                    });
            } else if lds_debatch_pre
                && !uses[u].is_rb
                && uses[u]
                    .setters
                    .iter()
                    .any(|&s| matches!(insns[s].opcode.as_str(), "LDS" | "LDSM" | "MUFU"))
            {
                // CR17-R3 (`CUBIT_LDS_DEBATCH=1`, gated `regcount >= 64`): prefer `1..=4` first
                // (keeping `SB0` for `:R0` in loops with `:R0` and keeping `SB5` off `LDS`/`MUFU`
                // inside any `DRAM_W` loop).
                let sb0_last = uses[u]
                    .setters
                    .iter()
                    .any(|&s| s < ltop.len() && loops_with_sb0_rb.contains(&ltop[s]));
                let rb_busy_on = |b: u8| -> bool {
                    kocc.as_ref()
                        .is_some_and(|k| sidx.iter().any(|&i| k.rb[i] & (1 << b) != 0))
                };
                chosen = (first_colour..NUM_BARRIERS as u8)
                    .filter(|&b| own_other & (1 << b) == 0 && sidx.iter().all(|&i| occ[i] & (1 << b) == 0))
                    .min_by_key(|&b| (avoid_sb5 && b == 5, sb0_last && b == 0, rb_busy_on(b), b));
            } else {
                for b in first_colour..NUM_BARRIERS as u8 {
                    // CUBIT_SB_KIND: never the scoreboard of the other barrier of the use's own word
                    if own_other & (1 << b) != 0 { continue; }
                    if sidx.iter().all(|&i| occ[i] & (1 << b) == 0) { chosen = Some(b); break; }
                }
            }
        }
        // (for CUBIT_DUMP_COLOUR: no scoreboard was free over the use's flight)
        let over = chosen.is_none();
        // CUBIT_LOAD_COVER: a shared load that finds no scoreboard free joins the shared load in
        // front of it that is still in flight -- ONE set in front of ONE wait, the first reader
        // of any of its loads; the readers behind that word do not wait again and the scoreboard
        // is free behind it (the vendor's sets of four and five loads: `[W4] LDS R89 ; [R5:W4]
        // LDS.U16 R14 ; [W4] LDS.64 R48 ; [W4] LDS.64 R10 ; [W4] LDS R87 ... [B4] QMMA ... R89`)
        let mut joined: Option<(usize, BarUse)> = None;
        if chosen.is_none() && cover && !uses[u].is_rb && uses[u].setters.iter().all(|&s| plain_shared_load(&insns[s])) {
            let first = uses[u].setters[0];
            let front = (0..uses.len())
                .filter(|&v| {
                    v != u
                        && assigned[v] < NUM_BARRIERS as u8
                        && !uses[v].is_rb
                        && pin_of[v].is_none()
                        && !not_written.contains(&v)
                        && uses[v].setters.iter().all(|&s| s < first && plain_shared_load(&insns[s]))
                        && uses[v].segs.iter().any(|&(a, b)| a <= first && first <= b)
                })
                .max_by_key(|&v| *uses[v].setters.iter().max().unwrap());
            if let (Some(v), Some(c)) = (front, &cfg) {
                let mut set: Vec<usize> = uses[v].setters.clone();
                set.extend(uses[u].setters.iter().copied());
                set.sort_unstable();
                set.dedup();
                let last = *set.last().unwrap();
                if uses[u].waiters.iter().chain(uses[v].waiters.iter()).all(|&w| w > last) {
                    let mut gd: Vec<u16> = set.iter().flat_map(|&g| writes[g].clone()).collect();
                    gd.sort_unstable();
                    gd.dedup();
                    let guarded_here: Vec<bool> = (0..n).map(|j| guarded[j] && !guard_key[j].is_some_and(|k| gd.contains(&k))).collect();
                    let (waiters, on) = c.first_consumers(&reads, &writes, &guarded_here, &set, &gd, true, &[]);
                    if !waiters.is_empty() && waiters.iter().all(|&w| w > last && can_wait[w]) {
                        chosen = Some(assigned[v]);
                        joined = Some((v, BarUse { setters: set, waiters, is_rb: false, segs: crate::cfg_flow::runs(&on) }));
                    }
                }
            }
        }
        // CR17-R3 tail-sharing fallback (`CUBIT_LDS_DEBATCH=1`, gated `regcount >= 64`): when all
        // free scoreboards are occupied, join a same-pipe plain `LDS` scoreboard (not `SB5` inside a
        // `DRAM_W` loop, and with zero overlapping `:R`) whose earliest forward wait lies at/after
        // `u`'s earliest wait (closest to `u`'s consumer, matching vendor `W0..W3, W4-tail` layout).
        if chosen.is_none()
            && lds_debatch_pre
            && !uses[u].is_rb
            && uses[u].setters.iter().all(|&s| plain_shared_load(&insns[s]))
        {
            let first = uses[u].setters[0];
            if let (Some(w_u_min), Some(c)) = (
                uses[u].waiters.iter().copied().filter(|&w| w > first).min(),
                &cfg,
            ) {
                let tail_mate = (0..uses.len())
                    .filter_map(|v| {
                        if v == u
                            || assigned[v] >= NUM_BARRIERS as u8
                            || uses[v].is_rb
                            || pin_of[v].is_some()
                            || covered.contains(&v)
                            || not_written.contains(&v)
                            || (own_other & (1 << assigned[v])) != 0
                            || (avoid_sb5 && assigned[v] == 5)
                            || !uses[v].setters.iter().all(|&s| plain_shared_load(&insns[s]))
                            || !uses[v]
                                .segs
                                .iter()
                                .any(|&(a, b)| uses[u].segs.iter().any(|&(c0, c1)| a <= c1 && c0 <= b))
                        {
                            return None;
                        }
                        if let Some(k) = kocc.as_ref() {
                            if sidx.iter().any(|&i| (k.rb[i] | k.global[i]) & (1 << assigned[v]) != 0) {
                                return None;
                            }
                        }
                        let v_last = *uses[v].setters.iter().max()?;
                        let w_v_min = uses[v].waiters.iter().copied().filter(|&w| w > v_last).min()?;
                        if w_v_min < w_u_min {
                            return None;
                        }
                        Some((w_v_min - w_u_min, assigned[v], v))
                    })
                    .min_by_key(|&(dist, b, v)| (dist, b, v))
                    .map(|(_, _, v)| v);
                if let Some(v) = tail_mate {
                    let mut set: Vec<usize> = uses[v].setters.clone();
                    set.extend(uses[u].setters.iter().copied());
                    set.sort_unstable();
                    set.dedup();
                    let first_s = set[0];
                    let last = *set.last().unwrap();
                    // CR17-R3: `Cfg::first_consumers()` walks ONLY from `c.succ[last]`, so require
                    // straight-line single-exit/single-entry `(set[0]..last)` with no intervening
                    // CFG break op and no intervening reader of `gd`, and honour `guarded_reader_settles()`.
                    let straight_set = (first_s..last).all(|k| {
                        c.succ[k].len() == 1
                            && c.succ[k][0] == k + 1
                            && c.pred[k + 1].len() == 1
                            && c.pred[k + 1][0] == k
                            && !is_cfg_break_op(insns[k].opcode.as_str())
                    }) && !is_cfg_break_op(insns[last].opcode.as_str());
                    if straight_set
                        && uses[u].waiters.iter().chain(uses[v].waiters.iter()).all(|&w| w > last)
                    {
                        let mut gd: Vec<u16> = set.iter().flat_map(|&g| writes[g].clone()).collect();
                        gd.sort_unstable();
                        gd.dedup();
                        if !((first_s + 1)..=last).any(|k| reads[k].iter().any(|r| gd.contains(r))) {
                            let guarded_here: Vec<bool> = (0..n)
                                .map(|j| guarded[j] && !guard_key[j].is_some_and(|k| gd.contains(&k)))
                                .collect();
                            let (waiters, on) = c.first_consumers(
                                &reads,
                                &writes,
                                &guarded_here,
                                &set,
                                &gd,
                                guarded_reader_settles(),
                                &[],
                            );
                            let segs = crate::cfg_flow::runs(&on);
                            let clear = !(0..uses.len()).any(|w| {
                                w != v
                                    && w != u
                                    && assigned[w] == assigned[v]
                                    && !covered.contains(&w)
                                    && !not_written.contains(&w)
                                    && uses[w]
                                        .segs
                                        .iter()
                                        .any(|&(a0, a1)| segs.iter().any(|&(b0, b1)| a0 <= b1 && b0 <= a1))
                            });
                            if !waiters.is_empty()
                                && waiters.iter().all(|&w| w > last && can_wait[w])
                                && clear
                            {
                                chosen = Some(assigned[v]);
                                joined = Some((v, BarUse { setters: set, waiters, is_rb: false, segs }));
                            }
                        }
                    }
                }
            }
        }
        // CUBIT_CONST_ALONE: a constant load of a batch that was taken apart finds no scoreboard
        // free -- it goes back onto the barrier of the nearest load of its batch that has one:
        // there the loads stand as the batch stood, ONE set in front of ONE wait (the first
        // readers of the set, found as the batch's are)
        let mut const_joined = false;
        if chosen.is_none() && !uses[u].is_rb {
            if let Some(batch) = uses[u].setters.first().and_then(|&s| const_batch[s]) {
                let first = uses[u].setters[0];
                let mate = (0..uses.len())
                    .filter(|&v| {
                        v != u
                            && assigned[v] < NUM_BARRIERS as u8
                            && !uses[v].is_rb
                            && pin_of[v].is_none()
                            && !covered.contains(&v)
                            && !not_written.contains(&v)
                            && uses[v].setters.iter().all(|&s| const_batch[s] == Some(batch))
                    })
                    .min_by_key(|&v| uses[v].setters.iter().map(|&s| s.abs_diff(first)).min().unwrap_or(usize::MAX));
                if let Some(v) = mate {
                    let mut set: Vec<usize> = uses[v].setters.clone();
                    set.extend(uses[u].setters.iter().copied());
                    set.sort_unstable();
                    set.dedup();
                    let last = *set.last().unwrap();
                    let mut gd: Vec<u16> = set.iter().flat_map(|&g| writes[g].clone()).collect();
                    gd.sort_unstable();
                    gd.dedup();
                    let (waiters, segs) = match &cfg {
                        Some(c) => {
                            let guarded_here: Vec<bool> =
                                (0..n).map(|j| guarded[j] && !guard_key[j].is_some_and(|k| gd.contains(&k))).collect();
                            let (w, on) = c.first_consumers(&reads, &writes, &guarded_here, &set, &gd, guarded_reader_settles(), &[]);
                            (w, crate::cfg_flow::runs(&on))
                        }
                        None => {
                            let (w, _wrap) = raw_consumers(&reads, &writes, &guarded, flow.as_ref().unwrap(), last, &gd, ltop[last], lback[last], &edges, n);
                            let segs = build_segs(set[0], &w, ltop[last], lback[last], &edges);
                            (w, segs)
                        }
                    };
                    // (the mate's scoreboard carries nothing else across the set's flight)
                    let clear = !(0..uses.len()).any(|w| {
                        w != v
                            && w != u
                            && assigned[w] == assigned[v]
                            && uses[w].segs.iter().any(|&(a0, a1)| segs.iter().any(|&(b0, b1)| a0 <= b1 && b0 <= a1))
                    });
                    if !waiters.is_empty() && clear {
                        chosen = Some(assigned[v]);
                        joined = Some((v, BarUse { setters: set, waiters, is_rb: false, segs }));
                        const_joined = true;
                    }
                }
            }
        }
        // (for CUBIT_CONST_ALONE: the uses that found no scoreboard free, but for a constant
        // load that went back onto the barrier of its batch)
        if over && !const_joined && (trial || const_keep.is_some()) {
            over_uses.push((uses[u].is_rb, uses[u].setters[0], uses[u].segs.clone()));
        }
        if let (true, Some(mode), Some(k)) = (chosen.is_none() && sb_share, by_clause, kocc.as_ref()) {
            // CUBIT_SB_KIND, no scoreboard free: the ladder -- the busiest scoreboard of the first
            // step that has one, never the one of the other barrier of the use's own word.
            // CR17-R2 (`cr17_r2_on`): include `DRAM_W` vs `:R` isolation (`10_000_000`) and
            // short-on-long `LDG` anti-aliasing (`5_000_000`) in the overflow cost tuple.
            let busiest = |ok: &dyn Fn(u8) -> bool| -> Option<u8> {
                let mut best: Option<((u64, bool, usize, usize), u8)> = None;
                for b in lowest..NUM_BARRIERS as u8 {
                    if own_other & (1 << b) != 0 || !ok(b) { continue; }
                    let free = sidx.iter().filter(|&&i| occ[i] & (1 << b) == 0).count();
                    let cut = early_wait_cut(b).max(cuts_assigned_p04e(b, false));
                    let tier_pen: u64 = if cr17_r2_on {
                        if !uses[u].is_rb && gform != 0 {
                            let mut p = 0u64;
                            if (dram_avoid_sb0 && b == 0)
                                || sidx.iter().any(|&i| k.rb[i] & (1 << b) != 0)
                            {
                                p += 10_000_000;
                            }
                            if short_on_long_ldg(b) {
                                p += 5_000_000;
                            }
                            p
                        } else if uses[u].is_rb && sidx.iter().any(|&i| k.global[i] & (1 << b) != 0) {
                            10_000_000
                        } else {
                            0
                        }
                    } else {
                        0
                    };
                    let key = (tier_pen, cut > 0, cut, free);
                    if best.is_none_or(|(k, _)| key < k) { best = Some((key, b)); }
                }
                best.map(|(_, b)| b)
            };
            let wide = mode == SbKind::Wide;
            if !uses[u].is_rb {
                // (G) global loads of its own form, then of any form, then (wide) no read barrier.
                // Under CR17-R2, a short `DRAM_W` (`span <= 16`) avoids sharing a long-horizon
                // `DRAM_W` scoreboard while any non-`short_on_long_ldg` non-`:R` SB exists.
                let short_ldg_avoid = cr17_r2_on
                    && gform != 0
                    && u_span_dram.is_some_and(|sp| sp <= 16);
                let no_sol = |b: u8| !short_ldg_avoid || !short_on_long_ldg(b);
                chosen = busiest(&|b| {
                    no_sol(b)
                        && !(dram_avoid_sb0 && b == 0)
                        && sidx.iter().all(|&i| {
                            k.other[i] & (1 << b) == 0
                                && (!cr17_r2_on || k.rb[i] & (1 << b) == 0)
                                && (k.form[i][b as usize] == 0 || k.form[i][b as usize] == gform)
                        })
                })
                .or_else(|| {
                    busiest(&|b| {
                        no_sol(b)
                            && !(dram_avoid_sb0 && b == 0)
                            && sidx.iter().all(|&i| {
                                k.other[i] & (1 << b) == 0
                                    && (!cr17_r2_on || k.rb[i] & (1 << b) == 0)
                            })
                    })
                })
                .or_else(|| {
                    if wide {
                        busiest(&|b| {
                            no_sol(b)
                                && !(dram_avoid_sb0 && b == 0)
                                && sidx.iter().all(|&i| k.rb[i] & (1 << b) == 0)
                        })
                    } else {
                        None
                    }
                })
                .or_else(|| busiest(&|_| true));
            } else if wide {
                // (R) read barriers alone, then no global load
                chosen = busiest(&|b| sidx.iter().all(|&i| k.wb[i] & (1 << b) == 0))
                    .or_else(|| busiest(&|b| sidx.iter().all(|&i| k.global[i] & (1 << b) == 0)))
                    .or_else(|| busiest(&|_| true));
            }
        }
        // CR15-BUG-2 (`sm_10x` Mode A): when a short non-`P0-4e` write-barrier producer (e.g.
        // `S2R`) overflows (`chosen.is_none()`), prefer coalescing onto an already-assigned SB
        // that drains unconditionally at an earlier straight-line instruction `w_v <= w_u`
        // (shrinking its live segment to `(s_u, w_v)` so it never spills across or blocks
        // downstream self-drain handoffs on later SBs).
        if chosen.is_none()
            && sm10x_mode_a
            && !uses[u].is_rb
            && !is_p04e_wb
            && uses[u].setters.len() == 1
            && insns[s_u].opcode == "S2R"
            && !guarded[s_u]
            && !crate::sync_class::never_executes(&insns[s_u])
            && w_u < usize::MAX
        {
            if let Some(c) = cfg.as_ref() {
                let mut best_coal: Option<(usize, u8)> = None;
                for v in 0..uses.len() {
                    if v == u
                        || uses[v].is_rb
                        || assigned[v] >= NUM_BARRIERS as u8
                        || covered.contains(&v)
                        || not_written.contains(&v)
                        || !uses[v].setters.iter().all(|&s| insns[s].opcode == "LDG")
                    {
                        continue;
                    }
                    let b = assigned[v];
                    if b < first_colour || (own_other & (1 << b)) != 0 {
                        continue;
                    }
                    if !uses[v].segs.iter().any(|&(a, e)| a <= s_u && s_u <= e) {
                        continue;
                    }
                    for &w_v in &uses[v].waiters {
                        if w_v <= s_u
                            || w_v > w_u
                            || w_v > s_u + 4
                            || !uses[u].waiters.iter().all(|&w| w >= w_v || w < s_u)
                            || guarded[w_v]
                            || crate::sync_class::never_executes(&insns[w_v])
                            || is_cfg_break_op(&insns[w_v].opcode)
                        {
                            continue;
                        }
                        let straight = (s_u..w_v).all(|m| {
                            c.succ[m].len() == 1
                                && c.succ[m][0] == m + 1
                                && c.pred[m + 1].len() == 1
                                && c.pred[m + 1][0] == m
                                && !guarded[m]
                                && !crate::sync_class::never_executes(&insns[m])
                                && !is_cfg_break_op(&insns[m].opcode)
                        });
                        if !straight {
                            continue;
                        }
                        // Every active use on `b` covering `s_u..=w_v` must terminate at `w_v`
                        // (so `w_v` cleanly drains `b` without leaving `b` busy past `w_v`).
                        let clean_end = (0..uses.len()).all(|x| {
                            if x == u || assigned[x] != b || covered.contains(&x) || not_written.contains(&x) {
                                return true;
                            }
                            if !uses[x].segs.iter().any(|&(a, e)| a <= w_v && e >= s_u) {
                                return true;
                            }
                            uses[x].waiters.contains(&w_v)
                                && !uses[x].setters.contains(&w_v)
                                && !uses[x].segs.iter().any(|&(a, e)| a <= w_v && e > w_v)
                                && !c.succ[w_v].iter().any(|&sc| uses[x].segs.iter().any(|&(a, e)| a <= sc && sc <= e))
                        });
                        if !clean_end {
                            continue;
                        }
                        if best_coal.is_none_or(|(bw, bb)| (w_v, std::cmp::Reverse(b)) < (bw, std::cmp::Reverse(bb))) {
                            best_coal = Some((w_v, b));
                        }
                    }
                }
                if let Some((w_v, b)) = best_coal {
                    chosen = Some(b);
                    short_wb_commit = Some(w_v);
                }
            }
        }
        if chosen.is_none() && sb_share {
            // share: the scoreboard already busiest over our segment (clustering), or under P0-4e
            // the scoreboard with minimum early-wait cut first, or under `CUBIT_SB_DEALIAS=1`
            // latency-class-aware overflow guarding (`SM120_BEAT_VENDOR_SPEC.md` Rule 2A).
            if sb_dealias_on {
                let is_dram_wb = !uses[u].is_rb && gform != 0;
                let mut best: Option<((u64, bool, usize, usize), u8)> = None;
                for b in first_colour..NUM_BARRIERS as u8 {
                    if sb_long_keep && !is_long && sidx.iter().any(|&i| occ_long[i] & (1 << b) != 0) { continue; }
                    if own_other & (1 << b) != 0 { continue; }
                    let tier_pen = if let Some(k) = kocc.as_ref() {
                        let has_glob = sidx.iter().any(|&i| k.global[i] & (1 << b) != 0);
                        let has_rb = sidx.iter().any(|&i| k.rb[i] & (1 << b) != 0);
                        let has_wb = sidx.iter().any(|&i| k.wb[i] & (1 << b) != 0);
                        crate::sb_dealias::overflow_tier_penalty(
                            uses[u].is_rb,
                            is_dram_wb,
                            has_glob,
                            has_rb,
                            has_wb,
                        )
                    } else {
                        0
                    };
                    let free = sidx.iter().filter(|&&i| occ[i] & (1 << b) == 0).count();
                    let cut = early_wait_cut(b).max(cuts_assigned_p04e(b, false));
                    // CR15-R2 & CR15-R6: compute `mutual_cut_cyc` across overlapping `DramW` &
                    // `SmemW` (`LDG`/`LD`/`LDS`/`LDSM`) uses under explicit `no_early_alias`
                    // (gated off default `CUBIT_SM120_PRESET=1` so dense GEMM & fused kernels
                    // preserve baseline flight).
                    let mcut: usize = if no_early_alias
                        || (shfl_sts_elide
                            && !uses[u].is_rb
                            && uses[u]
                                .setters
                                .iter()
                                .all(|&s| matches!(insns[s].opcode.as_str(), "MUFU" | "SHFL")))
                    {
                        (0..uses.len())
                            .filter(|&v| {
                                v != u
                                    && !uses[v].is_rb
                                    && assigned[v] == b
                                    && !covered.contains(&v)
                                    && !not_written.contains(&v)
                                    && uses[v].setters.iter().any(|&s| {
                                        matches!(
                                            insns[s].opcode.as_str(),
                                            "LDG" | "LD" | "LDS" | "LDSM"
                                        )
                                    })
                                    && uses[v].segs.iter().any(|&(a0, a1)| {
                                        uses[u].segs.iter().any(|&(b0, b1)| a0 <= b1 && b0 <= a1)
                                    })
                            })
                            .map(|v| {
                                crate::sb_dealias::use_mutual_cut(
                                    insns,
                                    &uses[u].setters,
                                    &uses[u].waiters,
                                    &uses[v].setters,
                                    &uses[v].waiters,
                                )
                            })
                            .sum()
                    } else {
                        0
                    };
                    let eff_cut = cut.max(mcut);
                    let sb5_pen: u64 = if avoid_sb5 && b == 5 { 500_000_000 } else { 0 };
                    let sol_pen: u64 = if short_on_long_ldg(b) { 5_000_000 } else { 0 };
                    let key = (tier_pen.saturating_add(sb5_pen).saturating_add(sol_pen), eff_cut > 0, eff_cut, free);
                    if best.is_none_or(|(bk, _)| key < bk) {
                        best = Some((key, b));
                    }
                }
                chosen = Some(best.map(|(_, b)| b).unwrap_or(first_colour));
            } else {
                let mut best = first_colour;
                let mut best_cost = (u64::MAX, true, usize::MAX, usize::MAX);
                for b in first_colour..NUM_BARRIERS as u8 {
                    // CUBIT_SB_LONG_KEEP: a short use never shares with a long one
                    if sb_long_keep && !is_long && sidx.iter().any(|&i| occ_long[i] & (1 << b) != 0) { continue; }
                    // CUBIT_SB_KIND: never the scoreboard of the other barrier of the use's own word
                    if own_other & (1 << b) != 0 { continue; }
                    let free = sidx.iter().filter(|&&i| occ[i] & (1 << b) == 0).count();
                    let smem_cut: usize = if shfl_sts_elide
                        && !uses[u].is_rb
                        && uses[u]
                            .setters
                            .iter()
                            .all(|&s| matches!(insns[s].opcode.as_str(), "MUFU" | "SHFL"))
                    {
                        (0..uses.len())
                            .filter(|&v| {
                                v != u
                                    && !uses[v].is_rb
                                    && assigned[v] == b
                                    && !covered.contains(&v)
                                    && !not_written.contains(&v)
                                    && uses[v].setters.iter().any(|&s| {
                                        matches!(insns[s].opcode.as_str(), "LDS" | "LDSM")
                                    })
                                    && uses[v].segs.iter().any(|&(a0, a1)| {
                                        uses[u].segs.iter().any(|&(b0, b1)| a0 <= b1 && b0 <= a1)
                                    })
                            })
                            .map(|v| {
                                crate::sb_dealias::use_mutual_cut(
                                    insns,
                                    &uses[u].setters,
                                    &uses[u].waiters,
                                    &uses[v].setters,
                                    &uses[v].waiters,
                                )
                            })
                            .sum()
                    } else {
                        0
                    };
                    let mut pen: u64 = if avoid_sb5 && b == 5 { 500_000_000 } else { 0 };
                    if cr17_r2_on {
                        if let Some(k) = kocc.as_ref() {
                            let has_glob = sidx.iter().any(|&i| k.global[i] & (1 << b) != 0);
                            let has_rb = sidx.iter().any(|&i| k.rb[i] & (1 << b) != 0);
                            if (!uses[u].is_rb && gform != 0 && (has_rb || (dram_avoid_sb0 && b == 0)))
                                || (uses[u].is_rb && has_glob)
                            {
                                pen = pen.saturating_add(10_000_000);
                            }
                        }
                        if short_on_long_ldg(b) {
                            pen = pen.saturating_add(5_000_000);
                        }
                    }
                    let cut = early_wait_cut(b).max(cuts_assigned_p04e(b, false)).max(smem_cut);
                    let key = (pen, cut > 0, cut, free);
                    if key < best_cost { best_cost = key; best = b; }
                }
                chosen = Some(best);
            }
        }
        let b = match chosen {
            Some(b) => b,
            None => {
                // Overflow (>6 simultaneously live): drain. Force the first setter to WAIT
                // a displaced barrier so its prior producers retire, then share it. Pick a
                // barrier NOT already live at the setter (so it never aliases this insn's own
                // other barrier → no rb==wb) and least-occupied over our segments. Displaced
                // waiters keep their wait (they harmlessly over-wait) — protection is never
                // dropped, only serialised.
                let first = uses[u].setters[0];
                let mut best = lowest;
                if no_early_alias {
                    let mut best_key = (true, true, usize::MAX, usize::MAX);
                    for b in lowest..NUM_BARRIERS as u8 {
                        if own_other & (1 << b) != 0 { continue; }
                        let live_at_first = occ[first] & (1 << b) != 0;
                        let cut = early_wait_cut(b).max(cuts_assigned_p04e(b, true));
                        let cost = sidx.iter().filter(|&&i| occ[i] & (1 << b) != 0).count();
                        let key = (cut > 0, live_at_first, cut, cost);
                        if key < best_key { best_key = key; best = b; }
                    }
                } else {
                    let mut best_cost = usize::MAX;
                    for b in lowest..NUM_BARRIERS as u8 {
                        if occ[first] & (1 << b) != 0 { continue; }
                        let cost = sidx.iter().filter(|&&i| occ[i] & (1 << b) != 0).count();
                        if cost < best_cost { best_cost = cost; best = b; }
                    }
                }
                inject_wait[first] |= 1 << best;
                best
            }
        };
        if let Some(w_v) = short_wb_commit {
            uses[u].waiters = vec![w_v];
            uses[u].segs = vec![(s_u, w_v)];
            sidx = (s_u..=w_v).collect();
        }
        if let Some((v_mb, fence_i)) = sts_mb_commit {
            uses[u].waiters = vec![fence_i];
            uses[u].segs = vec![(s_u, fence_i)];
            sidx = (s_u..=fence_i).collect();
            sts_membar_coalesced.push(u);
            if !sts_membar_coalesced.contains(&v_mb) {
                sts_membar_coalesced.push(v_mb);
            }
        }
        if dump_colour {
            // CUBIT_DUMP_COLOUR: the use at its turn of the colouring -- the scoreboards busy
            // over its flight (sb0 first), one use that holds each, and what became of it
            let busy: String = (0..NUM_BARRIERS as u8)
                .map(|k| if sidx.iter().any(|&i| occ[i] & (1 << k) != 0) { '1' } else { '0' })
                .collect();
            let beside = |v: usize| uses[v].segs.iter().any(|&(a0, a1)| uses[u].segs.iter().any(|&(b0, b1)| a0 <= b1 && b0 <= a1));
            let mut notes = String::new();
            for k in 0..NUM_BARRIERS as u8 {
                if let Some(&v) = order.iter().find(|&&v| v != u && assigned[v] == k && beside(v)) {
                    notes.push_str(&format!(" sb{}<-{}[{}]", k, if uses[v].is_rb { "rb" } else { "wb" }, uses[v].setters[0]));
                }
            }
            if over {
                notes.push_str(" over");
            }
            if let Some(batch) = uses[u].setters.first().and_then(|&s| const_batch[s]).filter(|_| !uses[u].is_rb) {
                notes.push_str(&format!(" const[{batch}]"));
            }
            if let Some((v, set_use)) = &joined {
                notes.push_str(&format!(" joined[{}] set={:?} waiters={:?}", uses[*v].setters[0], set_use.setters, set_use.waiters));
            }
            eprintln!(
                "COL b={} {} pin=- setters={:?} waiters={:?} segs={:?} busy={} lowest={} first_colour={}{}",
                b,
                if uses[u].is_rb { "rb" } else { "wb" },
                uses[u].setters,
                uses[u].waiters,
                uses[u].segs,
                busy,
                lowest,
                first_colour,
                notes
            );
        }
        if let Some((v, set_use)) = joined {
            // (the loads stand in the set of `v`: that use carries them, this one is not written)
            for i in idxset(&set_use.segs) { occ[i] |= 1 << b; }
            if let Some(k) = kocc.as_mut() {
                k.mark(&idxset(&set_use.segs), b, false, 0);
            }
            uses[v] = set_use;
            assigned[u] = b;
            not_written.push(u);
            continue;
        }
        assigned[u] = b;
        if !rb_joins {
            for &i in &sidx { occ[i] |= 1 << b; }
            if is_long { for &i in &sidx { occ_long[i] |= 1 << b; } }
        }
        if let Some(k) = kocc.as_mut() {
            k.mark(&sidx, b, uses[u].is_rb, gform);
        }
        if trial {
            coloured.push(((uses[u].is_rb, uses[u].setters[0]), b, uses[u].segs.clone()));
            if by_clause.is_some() {
                by_kind.push((uses[u].is_rb, uses[u].setters[0]));
            }
        }
    }
    } // end `if sm120_v5 { ... } else { ... }`

    // ---- CUBIT_LOAD_TOP: the uses that wait at the tops of their loops take the scoreboard on
    // which no word waits for another use while their loads are in flight (see `load_top`) ----
    // (the uses as the colouring left them, for the two clauses behind it)
    let use_views = |assigned: &[u8]| -> Vec<crate::load_top::UseView> {
        (0..uses.len())
            .map(|v| crate::load_top::UseView {
                setters: uses[v].setters.clone(),
                waiters: uses[v].waiters.clone(),
                segs: uses[v].segs.clone(),
                is_rb: uses[v].is_rb,
                colour: if covered.contains(&v) || not_written.contains(&v) { 7 } else { assigned[v] },
                pinned: pin_of[v].is_some(),
            })
            .collect()
    };
    let apart = !trial && cfg.is_some() && effective_sb_apart(table);
    // (CUBIT_SB_APART: the uses' scoreboards as the recipe WITHOUT the switch leaves them -- what a
    // waiter's bit was, for the bits that stay: `sb_apart::kept`, at the emit below)
    let mut unbarred: Option<Vec<u8>> = if apart { Some(assigned.clone()) } else { None };
    if let (false, Some(c)) = (trial || topped.is_empty(), &cfg) {
        let view = use_views(&assigned);
        let waits: Vec<u8> = (0..n).map(|j| insns[j].ctrl.wait_mask | inject_wait[j]).collect();
        if let Some(old) = unbarred.as_mut() {
            for (u, b) in crate::load_top::scoreboards_with_reserved(c, &view, &topped, &waits, depbar_res, false, false) {
                old[u] = b;
            }
        }
        for (u, b) in crate::load_top::scoreboards_with_reserved(c, &view, &topped, &waits, depbar_res, apart, crate::sched_config::env_var("CUBIT_DUMP_USES").is_some()) {
            assigned[u] = b;
        }
    }

    // ---- CUBIT_SB_APART: a write-barrier use that has a read barrier pending over its flight on
    // its own scoreboard takes the lowest scoreboard on which nothing is in flight over its
    // flight (see `sb_apart`) -- behind the clause of the loads above, on the numbers it left,
    // and in front of every clause below: they read the numbers as they stand now ----
    if apart {
        let view = use_views(&assigned);
        let waits: Vec<u8> = (0..n).map(|j| insns[j].ctrl.wait_mask | inject_wait[j]).collect();
        let at_tops: Vec<usize> = topped.iter().map(|t| t.0).collect();
        // (a producer under a guard: the policy's fourth clause may write its wait on a later
        // reader, behind the colouring -- its flight here is not all of it)
        let under_a_guard: Vec<usize> = (0..uses.len()).filter(|&u| uses[u].setters.iter().any(|&s| guarded[s])).collect();
        for (u, b) in crate::sb_apart::moves_with_reserved(&view, &at_tops, &under_a_guard, &waits, depbar_res) {
            if sm10x_mode_a && (mufu_stl_coalesced.contains(&u) || sts_membar_coalesced.contains(&u)) {
                continue;
            }
            if dram_wave_on && wave_sb5.get(u).copied().flatten().is_some() && assigned[u] == 5 {
                continue;
            }
            assigned[u] = b;
        }
    }

    // ---- CUBIT_SB_DEALIAS: 2-pass multi-class P0-4e + consistent LDG-burst :R anchor ----
    // Runs right after `sb_apart::moves()` and BEFORE emit & `wait_drained::apply()` so every
    // relocated use updates setters and waiters atomically before CFG wait elision (`A104`).
    if let (true, false, Some(c)) = (sb_dealias_on, trial, &cfg) {
        let d_uses: Vec<crate::sb_dealias::DealiasUse> = uses
            .iter()
            .map(|x| crate::sb_dealias::DealiasUse {
                setters: x.setters.clone(),
                waiters: x.waiters.clone(),
                is_rb: x.is_rb,
                segs: x.segs.clone(),
            })
            .collect();
        let at_tops: Vec<usize> = topped.iter().map(|t| t.0).collect();
        let waits: Vec<u8> = (0..n).map(|j| insns[j].ctrl.wait_mask | inject_wait[j]).collect();
        crate::sb_dealias::dealias_uses(
            insns,
            &d_uses,
            &mut assigned,
            &pin_of,
            &covered,
            &not_written,
            &at_tops,
            &waits,
            &wave_sb5,
            depbar_res,
            sb_no_early_alias(table, has_ldgdepbar),
        );
        crate::sb_dealias::unify_ldg_burst_rb(
            insns,
            c,
            &d_uses,
            &mut assigned,
            &pin_of,
            &covered,
            &not_written,
            &guarded,
            &at_tops,
            &waits,
            depbar_res,
        );
    }

    // CUBIT_LOAD_COVER, the sharing: (the word, the overwriter behind it, the use) where the wait
    // a word carries for another use stands in for the overwriter's wait of this use -- nothing
    // is written there, and the rule that takes waits off (`wait_drained`) has to be told
    let mut shared_waits: Vec<(usize, usize, usize)> = Vec::new();

    // ---- CUBIT_WAIT_POLICY: where the waits stand, on the coloured uses (see `wait_policy`) ----
    if let (true, Some(c)) = (policy, &cfg) {
        // the read barrier of a `SYNCS.ARRIVE`: waited by the branch in front of its overwriters
        // -- the first word behind it that does not simply fall through, when no overwriter
        // stands in front of that word and it can carry a wait
        for &(u, idx) in &arrive_uses {
            // (CUBIT_LOAD_COVER: a use that was coloured over its part behind the arrive is
            // decided behind the scale loads' clause)
            if arrive_back.iter().any(|x| x.0 == u) {
                continue;
            }
            // (only where an overwriter is itself a scoreboarded producer: its wait would stand
            // behind every result armed on the scoreboard)
            if !uses[u].waiters.iter().any(|&w| insns[w].ctrl.write_bar != 7 || insn_needs_write_bar(&insns[w], table, true)) {
                continue;
            }
            let mut k = idx + 1;
            while k < n && !uses[u].waiters.contains(&k) && c.succ[k].len() == 1 && c.succ[k][0] == k + 1 {
                k += 1;
            }
            if k < n && !uses[u].waiters.contains(&k) && insns[k].opcode == "BRA" && can_wait[k] && !insns[k].hand_sched {
                uses[u].waiters = vec![k];
                uses[u].segs = vec![(idx, k)];
            }
        }
        // a scale load shares a scoreboard with scale loads only
        let overlap = |a: &[(usize, usize)], b: &[(usize, usize)]| a.iter().any(|&(a0, a1)| b.iter().any(|&(b0, b1)| a0 <= b1 && b0 <= a1));
        let is_scale = |x: &BarUse, pinned: bool| -> bool {
            !x.is_rb
                && !pinned
                && !x.waiters.is_empty()
                && x.setters.iter().all(|&s| insns[s].opcode_full == "LDS" && !guarded[s])
                && x.waiters.iter().all(|&w| is_warp_mma(insns[w].opcode.as_str()))
        };
        let mut scale: Vec<usize> = (0..uses.len()).filter(|&u| is_scale(&uses[u], pin_of[u].is_some()) && !covered.contains(&u)).collect();
        scale.sort_by_key(|&u| uses[u].setters[0]);
        let scale_setters: Vec<usize> = scale.iter().flat_map(|&u| uses[u].setters.clone()).collect();
        for &u in &scale {
            if not_written.contains(&u) || assigned[u] >= NUM_BARRIERS as u8 {
                continue;
            }
            let beside = |v: usize, colour: u8| -> bool {
                v != u && assigned[v] == colour && !not_written.contains(&v) && overlap(&uses[u].segs, &uses[v].segs)
            };
            // another kind of use on its scoreboard whose waiter stands INSIDE the run of scale
            // loads -- where this load is pending, a later scale load still to issue -- and does
            // not read it: that word would wait behind the young result and hold the run back
            let own = assigned[u];
            let first = uses[u].setters[0];
            let pending_at = |w: usize| w > first && uses[u].segs.iter().any(|&(a, b)| a <= w && w <= b);
            let inside_run = |w: usize| pending_at(w) && scale_setters.iter().any(|&s| s > w && pending_at(s));
            let foreign = (0..uses.len()).any(|v| {
                beside(v, own)
                    && !is_scale(&uses[v], pin_of[v].is_some())
                    && uses[v].waiters.iter().any(|&w| inside_run(w) && !uses[u].waiters.contains(&w) && !uses[u].setters.contains(&w))
            });
            if !foreign {
                continue;
            }
            // the scoreboards on which only scale loads are live beside this one: the nearest
            // setter in the text decides, the one behind it at the same distance
            let mut best: Option<(usize, usize, u8)> = None; // (distance, setter, colour)
            for colour in 0..NUM_BARRIERS as u8 {
                if colour == own {
                    continue;
                }
                let mates: Vec<usize> = (0..uses.len()).filter(|&v| beside(v, colour)).collect();
                if mates.is_empty() || !mates.iter().all(|&v| is_scale(&uses[v], pin_of[v].is_some())) {
                    continue;
                }
                for &v in &mates {
                    for &sv in &uses[v].setters {
                        for &su in &uses[u].setters {
                            let key = (sv.abs_diff(su), usize::MAX - sv, colour);
                            if best.is_none_or(|b| key < (b.0, usize::MAX - b.1, b.2)) {
                                best = Some((sv.abs_diff(su), sv, colour));
                            }
                        }
                    }
                }
            }
            let Some((_, _, colour)) = best else { continue };
            let mates: Vec<usize> = (0..uses.len()).filter(|&v| beside(v, colour)).collect();
            let mut set: Vec<usize> = uses[u].setters.clone();
            for &v in &mates {
                set.extend(uses[v].setters.iter().copied());
            }
            set.sort_unstable();
            set.dedup();
            // ONE set in front of ONE wait: every waiter of its parts stands behind its last load
            let last = *set.last().unwrap();
            let behind = |x: &BarUse| x.waiters.iter().all(|&w| w > last);
            if set.len() > 8 || !behind(&uses[u]) || !mates.iter().all(|&v| behind(&uses[v])) {
                continue;
            }
            let mut gd: Vec<u16> = set.iter().flat_map(|&g| writes[g].clone()).collect();
            gd.sort_unstable();
            gd.dedup();
            let guarded_here: Vec<bool> = (0..n).map(|j| guarded[j] && !guard_key[j].is_some_and(|k| gd.contains(&k))).collect();
            let (waiters, on) = c.first_consumers(&reads, &writes, &guarded_here, &set, &gd, true, &[]);
            if waiters.is_empty() {
                continue;
            }
            uses[u] = BarUse { setters: set, waiters, is_rb: false, segs: crate::cfg_flow::runs(&on) };
            assigned[u] = colour;
            not_written.extend(mates);
        }
        // CUBIT_LOAD_COVER, the sharing: the read barrier of a `SYNCS.ARRIVE` in front of a
        // backward branch stands as it was coloured -- the overwriter behind the branch waits it
        // -- when every path through the branch releases it on its straight head, in front of
        // the overwriter there: the first word of the head that touches ITS scoreboard either
        // waits it already (scoreboards count: that wait releases the arrive's operand too) or
        // arms it again -- then that word waits it first (the vendor: `[R0] @!P5 SYNCS.ARRIVE
        // ... @!P6 BRA L_49f0` and, two words behind L_49f0, `[B0:W0] S2R R75, SR_CgaCtaId`).
        // A head that does neither keeps the policy's wait on the branch.
        for (u, idx, k, heads) in &arrive_back {
            let (u, b) = (*u, assigned[*u]);
            let straight = |a: usize, j: usize| (a..j).all(|x| c.succ[x].len() == 1 && c.succ[x][0] == x + 1 && c.pred[x + 1].len() == 1);
            let on_b = |v: usize| v != u && assigned[v] == b && !covered.contains(&v) && !not_written.contains(&v);
            let mut arms: Vec<(usize, usize)> = Vec::new(); // (the head's first word, the word that arms the scoreboard again)
            let mut stands_in: Vec<(usize, usize)> = Vec::new(); // (the word whose wait for another use releases the arrive's operand, the overwriter)
            let mut released = b < NUM_BARRIERS as u8;
            for &(a, w) in heads {
                if !released {
                    break;
                }
                let first = (a..w).take_while(|&x| straight(a, x)).find_map(|x| {
                    if (0..uses.len()).any(|v| on_b(v) && uses[v].waiters.contains(&x)) {
                        Some((x, true))
                    } else if (0..uses.len()).any(|v| on_b(v) && uses[v].setters.contains(&x)) {
                        Some((x, false))
                    } else {
                        None
                    }
                });
                match first {
                    Some((x, waits)) if can_wait[x] && !insns[x].hand_sched => {
                        if waits {
                            stands_in.push((x, w));
                        } else {
                            arms.push((a, x));
                        }
                    }
                    _ => released = false,
                }
            }
            if released {
                // (the wait of such a word is written for another use; it is the wait of this
                // read barrier too, and CUBIT_WAIT_DRAINED is told so behind the emit step)
                shared_waits.extend(stands_in.into_iter().map(|(x, w)| (x, w, u)));
                for (a, x) in arms {
                    if !uses[u].waiters.contains(&x) {
                        uses[u].waiters.push(x);
                        uses[u].segs.push((a, x));
                    }
                }
                uses[u].segs.sort_unstable();
                continue;
            }
            uses[u].waiters = vec![*k];
            uses[u].segs = vec![(*idx, *k)];
        }
    }

    if !quiet && crate::sched_config::env_var("CUBIT_DUMP_USES").is_some() {
        for (u, use_) in uses.iter().enumerate() {
            eprintln!("USE b={} {} setters={:?} waiters={:?} segs={:?}{}",
                assigned[u], if use_.is_rb {"rb"} else {"wb"}, use_.setters, use_.waiters, use_.segs,
                if covered.contains(&u) { " (covered)" } else if not_written.contains(&u) { " (not written)" } else { "" });
        }
    }

    // CUBIT_WAIT_DRAINED (with CUBIT_WAIT_POLICY): the rule that does not write a wait on a drained
    // scoreboard (`wait_drained`) -- it is told which wait bit is written for which use
    let drained = if trial || !policy { None } else { effective_wait_drained(table) };
    let mut written_for: Vec<crate::wait_drained::Written> = Vec::new();

    // ---- emit barrier fields ----
    for (u, use_) in uses.iter().enumerate() {
        let b = assigned[u];
        if b >= NUM_BARRIERS as u8 || not_written.contains(&u) { continue; }
        for &s in &use_.setters {
            if insns[s].hand_sched { continue; }
            if use_.is_rb { insns[s].ctrl.read_bar = b; }
            else { insns[s].ctrl.write_bar = b; }
        }
        let earliest_setter = use_.setters.iter().copied().min().unwrap_or(0);
        for &w in &use_.waiters {
            let direct_fence_wait = sm10x_mode_a
                && insns[w].opcode == "FENCE"
                && !insns[w].hand_sched
                && sts_membar_coalesced.contains(&u);
            if can_wait[w] || direct_fence_wait {
                inject_wait[w] |= 1 << b;
                if drained.is_some() {
                    written_for.push(crate::wait_drained::Written { word: w, sb: b, setters: use_.setters.clone() });
                }
            } else if !insns[w].hand_sched && try_make_waitable(&mut insns[w]) {
                // The dependent was unwaitable only POSITIONALLY (IADD3+RZ):
                // operand-swap it into a waitable form and put the wait where it
                // belongs — on the dependent itself. (The old fallbacks below are
                // occupancy-fragile: a producer-side stall does not bound a shared
                // load's address latch under >=2-CTA MIO replay.)
                can_wait[w] = true;
                inject_wait[w] |= 1 << b;
                if drained.is_some() {
                    written_for.push(crate::wait_drained::Written { word: w, sb: b, setters: use_.setters.clone() });
                }
            } else {
                // The dependent instruction can't encode a wait (e.g. IADD3+RZ or BAR without
                // CUBIT_SYNC_CLASSES). Place the wait on the LATEST waitable instruction strictly
                // between the producer and the dependent — that still drains the barrier before
                // the dependent runs (over-waits, but correct). Never push it before the producer
                // (which sets the barrier) — that wait would target a stale/previous use of the
                // scoreboard.
                //
                // When the waiter is reached over a non-fallthrough CFG edge (e.g. `BRA L_BAR`
                // jumping over another warp role's block to `L_BAR: BAR.SYNC`), walking `w - 1`
                // in text order would park the wait on the WRONG branch! Walk CFG predecessors
                // inside `use_.segs` instead so every incoming path carrying the in-flight barrier
                // gets its wait right before reaching `w`.
                let lb = use_.setters.iter().copied().filter(|&s| s < w).max().unwrap_or(earliest_setter);
                let mut placed = false;
                let mut cfg_attempted = false;
                if let Some(c) = cfg.as_ref().or(ldgsts_cfg.as_ref()) {
                    let in_segs = |x: usize| use_.segs.iter().any(|&(a, e)| a <= x && x <= e);
                    let live_preds: Vec<usize> = c.pred[w]
                        .iter()
                        .copied()
                        .filter(|&p| in_segs(p))
                        .collect();
                    let non_fallthrough = !live_preds.is_empty()
                        && (live_preds.len() > 1 || !live_preds.contains(&w.saturating_sub(1)) || insns[w].opcode == "BAR");
                    if non_fallthrough {
                        cfg_attempted = true;
                        let mut park_on: Vec<usize> = Vec::new();
                        let mut all_parked = true;
                        let mut visited = vec![false; n];
                        let mut stack: Vec<usize> = Vec::new();
                        for &p in &live_preds {
                            if use_.setters.contains(&p) {
                                // Direct edge `setter -> !can_wait waiter`: no waitable slot on this path.
                                all_parked = false;
                            } else if !visited[p] {
                                visited[p] = true;
                                stack.push(p);
                            }
                        }
                        while let Some(p) = stack.pop() {
                            if can_wait[p] {
                                park_on.push(p);
                            } else {
                                let mut had_live_pred = false;
                                for &q in &c.pred[p] {
                                    if !in_segs(q) {
                                        continue;
                                    }
                                    had_live_pred = true;
                                    if use_.setters.contains(&q) {
                                        // Reached a setter without passing any waitable instruction.
                                        all_parked = false;
                                    } else if !visited[q] {
                                        visited[q] = true;
                                        stack.push(q);
                                    }
                                }
                                if !had_live_pred {
                                    all_parked = false;
                                }
                            }
                        }
                        park_on.sort_unstable();
                        for &p in &park_on {
                            inject_wait[p] |= 1 << b;
                            if drained.is_some() {
                                written_for.push(crate::wait_drained::Written { word: p, sb: b, setters: use_.setters.clone() });
                            }
                            if !quiet && crate::sched_config::env_var("CUBIT_DUMP_USES").is_some() {
                                eprintln!(
                                    "PARKED{} b={b} {} waiter={w} on={p} setters={:?}",
                                    if all_parked { "" } else { "(partial)" },
                                    if use_.is_rb { "rb" } else { "wb" },
                                    use_.setters
                                );
                            }
                        }
                        if all_parked && !park_on.is_empty() {
                            placed = true;
                        } else if !quiet {
                            eprintln!(
                                "WARNING: cannot park wait for barrier {b} ({}) before unwaitable waiter [{w}] {} on all live CFG paths (setters {:?})",
                                if use_.is_rb { "rb" } else { "wb" },
                                insns[w].opcode_full,
                                use_.setters
                            );
                        }
                    }
                }
                if !placed && !cfg_attempted {
                    let mut k = w;
                    while k > lb + 1 { k -= 1; if can_wait[k] { inject_wait[k] |= 1 << b; placed = true; break; } }
                    if placed {
                        // CUBIT_WAIT_DRAINED: the parked bit is written for this use like any other --
                        // the word that carries it may be a waiter of another use on the same
                        // scoreboard, and the rule judges a bit by every use it was written for
                        if drained.is_some() {
                            written_for.push(crate::wait_drained::Written { word: k, sb: b, setters: use_.setters.clone() });
                        }
                        if !quiet && crate::sched_config::env_var("CUBIT_DUMP_USES").is_some() {
                            eprintln!("PARKED b={b} {} waiter={w} on={k} setters={:?}", if use_.is_rb { "rb" } else { "wb" }, use_.setters);
                        }
                    }
                }
                if !placed {
                    // On sm_100a/sm_103a, when SYNCS.ARRIVE (in never_waits() by SM120 practice)
                    // directly follows its barrier setter (e.g. `LDTM.xN ; SYNCS.ARRIVE` or
                    // `FENCE.VIEW.ASYNC.S ; SYNCS.ARRIVE`), there is no intervening slot to park
                    // the wait on; ptxas places the wait directly on SYNCS.ARRIVE itself, so
                    // honour the wait directly on sm_100a/sm_103a while keeping SM120's
                    // never_waits() practice unchanged.
                    if sync_on
                        && table.is_some_and(|t| matches!(t.target_sm(), 100 | 103))
                        && matches!(insns[w].opcode.as_str(), "SYNCS" | "FENCE")
                        && !insns[w].hand_sched
                    {
                        inject_wait[w] |= 1 << b;
                    } else {
                        // No waitable slot between producer and dependent: fall back to a
                        // producer-side latch stall (occupancy-blind, last resort).
                        let s = use_.setters.iter().copied().filter(|&s| s < w).max().unwrap_or(earliest_setter);
                        let latch = if use_.is_rb { 9u8 } else { 6u8 };
                        insns[s].ctrl.stall = insns[s].ctrl.stall.max(latch);
                    }
                }
            }
        }
    }
    // ---- CUBIT_SB_APART, the bits that stay: a waiter that is the word of an ordered event keeps
    // its bit on the scoreboard its use left while a read barrier that keeps that number is
    // pending on it (see `sb_apart::kept`) -- written for that read-barrier use ----
    // (`beside`: the waiters that are no such words, each with the setters of the read barriers of
    // words of ordered events that are pending on it -- judged at the end, on the fields as they
    // stand: `sb_apart::armed_beside`)
    let mut beside: Vec<(usize, u8, Vec<usize>)> = Vec::new();
    if let Some(old) = unbarred.take() {
        let view: Vec<crate::load_top::UseView> = (0..uses.len())
            .map(|v| crate::load_top::UseView {
                setters: uses[v].setters.clone(),
                waiters: uses[v].waiters.clone(),
                segs: uses[v].segs.clone(),
                is_rb: uses[v].is_rb,
                colour: if covered.contains(&v) || not_written.contains(&v) { 7 } else { assigned[v] },
                pinned: pin_of[v].is_some(),
            })
            .collect();
        let ordered: Vec<bool> = insns.iter().map(crate::wait_drained::ordered_event).collect();
        for (w, a, v) in crate::sb_apart::kept(&view, &old, &ordered) {
            if sm10x_mode_a && is_syncs_spin_nanosleep(insns, w) {
                continue;
            }
            if can_wait[w] && !insns[w].hand_sched {
                inject_wait[w] |= 1 << a;
                if drained.is_some() {
                    written_for.push(crate::wait_drained::Written { word: w, sb: a, setters: uses[v].setters.clone() });
                }
            }
        }
        beside = crate::sb_apart::beside_an_event(&view, &old, &ordered)
            .into_iter()
            .map(|(w, a, vs)| (w, a, vs.into_iter().flat_map(|v| uses[v].setters.clone()).collect()))
            .collect();
    }
    // CUBIT_WAIT_DRAINED: a wait that stands in for the wait of another use (CUBIT_LOAD_COVER, the
    // sharing: a word of the loop's head waits the scoreboard for a use of its own, and that wait
    // releases the arrive's operand in front of the overwriter there) is written for that use
    // too -- as the parked wait is: the rule judges a bit by every use it was written for. The
    // bit that is told is the overwriter's own where the overwriter waits the scoreboard itself
    // (the wait at the rewrite: every wait in front of it may then go with its own uses), else
    // the bit of the word that stands in for it
    for &(x, w, u) in &shared_waits {
        let b = assigned[u];
        let carries = |j: usize| inject_wait[j] & (1 << b) != 0 && can_wait[j] && !insns[j].hand_sched;
        if b >= NUM_BARRIERS as u8 || not_written.contains(&u) {
            continue;
        }
        let Some(on) = [w, x].into_iter().find(|&j| carries(j)) else { continue };
        if drained.is_some() {
            written_for.push(crate::wait_drained::Written { word: on, sb: b, setters: uses[u].setters.clone() });
        }
        if !quiet && crate::sched_config::env_var("CUBIT_DUMP_USES").is_some() {
            eprintln!("SHARED b={b} {} for={w} on={on} setters={:?}", if uses[u].is_rb { "rb" } else { "wb" }, uses[u].setters);
        }
    }
    let is_sm10x = table.is_some_and(|t| matches!(t.target_sm(), 100 | 103));
    for j in 0..n {
        if inject_wait[j] != 0
            && !insns[j].hand_sched
            && (can_wait[j] || (sync_on && is_sm10x && matches!(insns[j].opcode.as_str(), "SYNCS" | "FENCE")))
        {
            insns[j].ctrl.wait_mask |= inject_wait[j];
        }
    }
    // Copy-group commit scoreboards: `LDGDEPBAR` binds dynamically to its own `W0..W5`
    // (preserving valid `W1..W5` and assigning `0` only when unscheduled), while
    // `UTMACMDFLUSH` commits to read-barrier `0`.
    if sync_on || depbar_res != 0 {
        let first_depbar_sb = insns.iter().find_map(|w| {
            if w.opcode == "DEPBAR" && !crate::sync_class::never_executes(w) {
                let threshold = match w.operands.get(1) {
                    Some(Operand::Imm32(v)) => *v,
                    _ => 0,
                };
                if threshold == 0x36 {
                    return None;
                }
                if let Some(Operand::Imm32(sb)) = w.operands.first() {
                    if (0..6).contains(sb) {
                        return Some(*sb as u8);
                    }
                }
            }
            None
        });
        for idx in 0..n {
            if insns[idx].hand_sched { continue; }
            match crate::sync_class::classify(&insns[idx]) {
                Some(c) if c.write_bar == crate::sync_class::WriteBar::Group => {
                    if insns[idx].opcode == "LDGDEPBAR" {
                        insns[idx].ctrl.write_bar = saved_ldgdepbar_wb[idx]
                            .or(first_depbar_sb)
                            .unwrap_or(0);
                    } else {
                        insns[idx].ctrl.write_bar = 0;
                    }
                }
                Some(c) if c.group_read_bar => {
                    insns[idx].ctrl.read_bar = 0;
                    // On sm_103a `UTMACMDFLUSH ; [NOP] ; UTMACCTL.PF` drains the flush barrier
                    // before the prefetch (ptxas waits on the intervening NOP).
                    if insns[idx].opcode == "UTMACMDFLUSH" {
                        let next_pf = ((idx + 1)..n.min(idx + 4)).find(|&k| insns[k].opcode != "NOP");
                        if let Some(pf) = next_pf.filter(|&k| insns[k].opcode == "UTMACCTL") {
                            let waiter = if pf > idx + 1 && !insns[pf - 1].hand_sched { pf - 1 } else { pf };
                            if !insns[waiter].hand_sched {
                                insns[waiter].ctrl.wait_mask |= 1 << 0;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // ---- CUBIT_WAIT_DRAINED: no wait on a drained scoreboard (see `wait_drained`) ----
    // Behind the emit step, on the fields as they stand, and in front of `P0-4c` + the two closing
    // clauses below so `P0-4c` sees scoreboards already freed by drained-wait stripping (e.g.
    // `fmha_fwd_fp8` `SB2` behind `@1303 [B2]`).
    let mut drained_off: Vec<(usize, u8, bool)> = Vec::new();
    let mut drained_kept = [0usize; 3]; // for an unmeasured set, for a jump table, for the fields
    if let (Some(mode), Some(c)) = (drained, &cfg) {
        let out = crate::wait_drained::apply(insns, c, &written_for, mode);
        drained_off = out.off;
        drained_kept = [out.kept, out.tables, out.fields];
    }

    // ---- CR17-R3 (`CUBIT_LDS_DEBATCH=1`, gated `regcount >= 64`, SM120 G1 + A127) ----
    // Runs AFTER `wait_drained::apply()` for BOTH `Wide` and `v5` colouring so dead prologue /
    // K-loop waits have already been elided and free scoreboards (`SB4`/`SB5` outside `DRAM_W`
    // loops) are reclaimed for staggered straight-line loads whose wait sits `>= 3` estimated
    // post-SCHED2 cycles ahead of their earliest real consumer (`0` RAW/WAR).
    if !sm10x_mode_a && !trial && lds_debatch_on {
        if let Some(c) = cfg.as_ref() {
            apply_post_wait_drained_cr17_r3(
                insns,
                table,
                &PostR3Ctx {
                    cfg: c,
                    reads: &reads,
                    writes: &writes,
                    guarded: &guarded,
                    can_wait: &can_wait,
                    ltop: &ltop,
                    dram_loops: &dram_loops,
                    depbar_res,
                    full_post_r3: !lds_debatch_pre,
                },
            );
        }
    }

    // ---- sm_10x Mode A (`BUG-4` / Gap A `P0-4c`): FIFO load-burst bucketing for LDG/LDL ----
    // Collects contiguous (or <= 2-insn ALU-gapped) unguarded `LDG`/`LDL` bursts across BOTH any
    // initial distinct-SB prefix and the collapsed overflow tail on `sb0`, splitting the overflow
    // tail into consumer-PC-ordered FIFO buckets across CFG-free scoreboards (plus safe
    // `TOKEN_FENCE` scoreboard reuse when all bucket waits are unguarded and strictly precede the
    // `FENCE` consumer), using exact CFG `first_consumers` per bucket (`0` RAW/WAR).
    if sm10x_mode_a && !trial {
        if let Some(c) = cfg.as_ref() {
            let mut i = 0usize;
            while i < n {
                let op_kind = insns[i].opcode.as_str();
                if !matches!(op_kind, "LDG" | "LDL")
                    || insns[i].hand_sched
                    || guarded[i]
                    || insns[i].ctrl.write_bar >= NUM_BARRIERS as u8
                {
                    i += 1;
                    continue;
                }
                let mut run_pcs: Vec<usize> = vec![i];
                let mut run_dsts: Vec<u16> = writes[i].clone();
                let mut run_wbs: u8 = 1u8 << insns[i].ctrl.write_bar;
                let mut j = i + 1;
                let mut gap = 0usize;
                while j < n {
                    if c.pred[j].len() != 1 || c.pred[j][0] != j - 1 {
                        break;
                    }
                    let opj = insns[j].opcode.as_str();
                    if opj == op_kind
                        && !insns[j].hand_sched
                        && !guarded[j]
                        && insns[j].ctrl.write_bar < NUM_BARRIERS as u8
                    {
                        if (insns[j].ctrl.wait_mask & run_wbs) != 0
                            || reads[j].iter().any(|r| run_dsts.contains(r))
                            || writes[j].iter().any(|w| run_dsts.contains(w))
                        {
                            break;
                        }
                        run_pcs.push(j);
                        run_wbs |= 1u8 << insns[j].ctrl.write_bar;
                        for &d in &writes[j] {
                            if !run_dsts.contains(&d) {
                                run_dsts.push(d);
                            }
                        }
                        gap = 0;
                        j += 1;
                    } else if gap < 2
                        && !is_control_flow(opj)
                        && !is_barrier_insn(opj)
                        && !matches!(
                            opj,
                            "SYNCS" | "ARRIVES" | "LDG" | "LDL" | "LDS" | "LDSM"
                                | "STG" | "STS" | "STL" | "STTM" | "LDTM"
                        )
                        && (insns[j].ctrl.write_bar >= NUM_BARRIERS as u8
                            || (run_wbs & (1u8 << insns[j].ctrl.write_bar)) == 0)
                        && (insns[j].ctrl.read_bar >= NUM_BARRIERS as u8
                            || (run_wbs & (1u8 << insns[j].ctrl.read_bar)) == 0)
                        && (insns[j].ctrl.wait_mask & run_wbs) == 0
                        && !reads[j].iter().any(|r| run_dsts.contains(r))
                        && !writes[j].iter().any(|w| run_dsts.contains(w))
                    {
                        gap += 1;
                        j += 1;
                    } else {
                        break;
                    }
                }
                let run_end = *run_pcs.last().unwrap();
                let min_run = if op_kind == "LDG" { 3 } else { 6 };
                let min_max_cnt = if op_kind == "LDG" { 2 } else { 3 };
                if run_pcs.len() < min_run {
                    i = (run_end + 1).max(i + 1);
                    continue;
                }
                // Identify the dominant overflow scoreboard `sb0` inside this unified burst.
                let mut sb_counts = [0usize; NUM_BARRIERS];
                for &pc in &run_pcs {
                    sb_counts[insns[pc].ctrl.write_bar as usize] += 1;
                }
                let (sb0_usize, max_cnt) = sb_counts
                    .iter()
                    .enumerate()
                    .max_by_key(|&(sb, &cnt)| (cnt, sb))
                    .map(|(sb, &cnt)| (sb, cnt))
                    .unwrap_or((0, 0));
                let sb0 = sb0_usize as u8;
                let mut burst_pcs: Vec<usize> = run_pcs
                    .iter()
                    .copied()
                    .filter(|&pc| insns[pc].ctrl.write_bar == sb0)
                    .collect();
                if max_cnt < min_max_cnt {
                    i = run_end + 1;
                    continue;
                }
                // CR15-BUG-2: when `op_kind == "LDG"`, also inspect any single-SB `sb_mid != sb0`
                // strictly interleaved inside `first_sb0 < pc < last_sb0` so `P0-4c` can reclaim
                // `sb_mid` alongside `sb0` and split the full tail cleanly (e.g. `[2, 2, 2]` with
                // zero cross-wave aliasing).
                let first_sb0 = burst_pcs[0];
                let last_sb0 = *burst_pcs.last().unwrap();
                let mut extra_sbs: Vec<u8> = Vec::new();
                if op_kind == "LDG" && burst_pcs.len() >= 2 {
                    for sb_mid in 0..NUM_BARRIERS as u8 {
                        if sb_mid == sb0 || (sb_mid == 0 && copy_group) {
                            continue;
                        }
                        let mid_pcs: Vec<usize> = run_pcs
                            .iter()
                            .copied()
                            .filter(|&pc| insns[pc].ctrl.write_bar == sb_mid)
                            .collect();
                        if !mid_pcs.is_empty()
                            && mid_pcs.iter().all(|&pc| {
                                pc > first_sb0
                                    && pc < last_sb0
                                    && insns[pc].ctrl.read_bar != sb_mid
                            })
                        {
                            extra_sbs.push(sb_mid);
                            burst_pcs.extend(mid_pcs);
                        }
                    }
                    burst_pcs.sort_unstable();
                }
                let first_ld = burst_pcs[0];
                let last_ld = *burst_pcs.last().unwrap();
                let mut loads: Vec<(usize, usize)> = Vec::with_capacity(burst_pcs.len());
                let mut max_c = last_ld;
                let mut ok = true;
                for &k in &burst_pcs {
                    if writes[k].is_empty() {
                        ok = false;
                        break;
                    }
                    let guarded_here: Vec<bool> = (0..n)
                        .map(|m| guarded[m] && !guard_key[m].is_some_and(|gk| writes[k].contains(&gk)))
                        .collect();
                    let (w_k, on_k) = c.first_consumers(
                        &reads,
                        &writes,
                        &guarded_here,
                        &[k],
                        &writes[k],
                        guarded_reader_settles(),
                        &[],
                    );
                    if w_k.is_empty()
                        || !w_k
                            .iter()
                            .all(|&w| w > last_ld && w <= last_ld + 512 && can_wait[w] && !insns[w].hand_sched)
                        || !on_k.iter().all(|&x| x >= first_ld && x <= last_ld + 512)
                    {
                        ok = false;
                        break;
                    }
                    let first_c = *w_k.iter().min().unwrap();
                    let last_c = *w_k.iter().max().unwrap();
                    if last_c > max_c {
                        max_c = last_c;
                    }
                    loads.push((first_c, k));
                }
                if !ok {
                    i = run_end + 1;
                    continue;
                }
                // Re-check every `on_k` stays inside `first_ld..=max_c` so every exit drains inside window.
                let all_inside_max = burst_pcs.iter().all(|&k| {
                    let guarded_here: Vec<bool> = (0..n)
                        .map(|m| guarded[m] && !guard_key[m].is_some_and(|gk| writes[k].contains(&gk)))
                        .collect();
                    let (_, on_k) = c.first_consumers(
                        &reads,
                        &writes,
                        &guarded_here,
                        &[k],
                        &writes[k],
                        guarded_reader_settles(),
                        &[],
                    );
                    on_k.iter().all(|&x| x >= first_ld && x <= max_c)
                });
                // Walk `c.pred[p]` past `FENCE [W{bp}]` so earlier live non-`FENCE` producers on
                // `bp` are never hidden, and require a single unguarded CFG predecessor
                // (`c.pred[p] == [p - 1] && !guarded[p - 1]`) when treating a guard-predicate
                // wait on `bp` as draining `bp`.
                let sb_live_producers = |bp: u8, seeds: &[usize]| -> Vec<usize> {
                    let mut seen = vec![false; n];
                    let mut stack: Vec<usize> = seeds.to_vec();
                    let mut prods: Vec<usize> = Vec::new();
                    while let Some(p) = stack.pop() {
                        if seen[p] {
                            continue;
                        }
                        seen[p] = true;
                        if insns[p].ctrl.write_bar == bp || insns[p].ctrl.read_bar == bp {
                            prods.push(p);
                            if insns[p].opcode != "FENCE" {
                                continue;
                            }
                        }
                        let drains_bp = (insns[p].ctrl.wait_mask & (1 << bp)) != 0
                            && !crate::sync_class::never_executes(&insns[p])
                            && (!guarded[p]
                                || (p > 0
                                    && c.pred[p] == [p - 1]
                                    && !guarded[p - 1]
                                    && !crate::sync_class::never_executes(&insns[p - 1])
                                    && insns[p - 1].ctrl.write_bar == bp
                                    && guard_key[p].is_some_and(|gk| writes[p - 1].contains(&gk))));
                        if drains_bp {
                            continue;
                        }
                        stack.extend(c.pred[p].iter().copied());
                    }
                    prods
                };
                let sb_live_from = |bp: u8, seeds: &[usize]| -> bool {
                    !sb_live_producers(bp, seeds).is_empty()
                };
                let first_ext_of = |sb: u8| -> usize {
                    ((last_ld + 1)..=max_c)
                        .find(|&k| insns[k].ctrl.write_bar == sb || insns[k].ctrl.read_bar == sb)
                        .unwrap_or(max_c + 1)
                };
                let first_ext_sb0 = first_ext_of(sb0);
                let clr_end = first_ext_sb0.min(max_c + 1);
                let mut sb0_side_seeds: Vec<usize> = Vec::new();
                for k in (last_ld + 1)..clr_end {
                    for &p in &c.pred[k] {
                        if (p < first_ld || p >= clr_end) && !sb0_side_seeds.contains(&p) {
                            sb0_side_seeds.push(p);
                        }
                    }
                }
                let sb0_live_external = sb_live_from(sb0, &c.pred[first_ld])
                    || sb_live_from(sb0, &sb0_side_seeds);
                let old_sb0_waits: Vec<usize> = ((last_ld + 1)..clr_end)
                    .filter(|&k| !insns[k].hand_sched && (insns[k].ctrl.wait_mask & (1 << sb0)) != 0)
                    .collect();
                // Validate every extra interleaved SB is completely self-contained and not live
                // externally; if any extra SB fails, fall back cleanly to `sb0` alone.
                let extra_sbs_clean = extra_sbs.iter().all(|&sb_m| {
                    let fe_m = first_ext_of(sb_m);
                    let ce_m = fe_m.min(max_c + 1);
                    let mut m_side_seeds: Vec<usize> = Vec::new();
                    for k in (last_ld + 1)..ce_m {
                        for &p in &c.pred[k] {
                            if (p < first_ld || p >= ce_m) && !m_side_seeds.contains(&p) {
                                m_side_seeds.push(p);
                            }
                        }
                    }
                    let ext_live = sb_live_from(sb_m, &c.pred[first_ld])
                        || sb_live_from(sb_m, &m_side_seeds);
                    let burst_clean = (first_ld..=last_ld).all(|k| {
                        burst_pcs.contains(&k)
                            || (insns[k].ctrl.write_bar != sb_m && insns[k].ctrl.read_bar != sb_m)
                    }) && burst_pcs.iter().all(|&k| insns[k].ctrl.read_bar != sb_m);
                    !ext_live && burst_clean
                });
                let reclaimed_sbs: Vec<u8> = if extra_sbs_clean {
                    let mut v = vec![sb0];
                    v.extend(extra_sbs.iter().copied());
                    v
                } else {
                    vec![sb0]
                };
                let sb0_in_burst_clean = all_inside_max
                    && extra_sbs_clean
                    && (first_ld..=last_ld).all(|k| {
                        burst_pcs.contains(&k)
                            || (insns[k].ctrl.write_bar != sb0 && insns[k].ctrl.read_bar != sb0)
                    })
                    && burst_pcs.iter().all(|&k| insns[k].ctrl.read_bar != sb0);
                if sb0_in_burst_clean {
                    loads.sort_unstable();
                    let len = loads.len();
                    let orig_first_w = loads[0].0;
                    // Build candidate bucket layouts (4 -> 3 -> 2 SBs) and pick the highest-bucket
                    // layout whose buckets all have clean per-bucket CFG-free (or TOKEN_FENCE-safe) SBs!
                    let mut layouts: Vec<Vec<usize>> = Vec::new();
                    if op_kind == "LDG" {
                        if len > 5 {
                            layouts.push(vec![0, 1, 2, 5, len]);
                        }
                        if len == 6 {
                            // Balanced `[2, 2, 2]` split across 3 SBs minimizes max bucket depth
                            // and eliminates cross-wave aliasing on 6-load K-panel tails.
                            layouts.push(vec![0, 2, 4, 6]);
                        }
                        if len > 2 {
                            layouts.push(vec![0, 1, 2, len]);
                        }
                        if len >= 3 {
                            layouts.push(vec![0, 2.min(len - 1), len]);
                        }
                        if len == 2 {
                            layouts.push(vec![0, 1, 2]);
                        }
                    } else {
                        if len > 11 {
                            layouts.push(vec![0, 2, 5, 11, len]);
                        }
                        if len > 7 {
                            layouts.push(vec![0, 2, 7, len]);
                        }
                        if len > 5 {
                            layouts.push(vec![0, if len > 11 { 6 } else { 5.min(len - 1) }, len]);
                        } else if len >= 3 {
                            layouts.push(vec![0, 2.min(len - 1), len]);
                        }
                    }
                    type BucketPlan = (Vec<u8>, Vec<(Vec<usize>, Vec<usize>)>);
                    let mut chosen_plan: Option<BucketPlan> = None;
                    for cuts in layouts {
                        let nb = cuts.len() - 1;
                        let mut bucket_info: Vec<(Vec<usize>, Vec<usize>, Vec<u8>)> = Vec::with_capacity(nb);
                        let mut layout_ok = true;
                        for bi in 0..nb {
                            let grp = &loads[cuts[bi]..cuts[bi + 1]];
                            if grp.is_empty() {
                                layout_ok = false;
                                break;
                            }
                            let grp_pcs: Vec<usize> = grp.iter().map(|&(_, pc)| pc).collect();
                            let mut gd: Vec<u16> = Vec::new();
                            for &pc in &grp_pcs {
                                for &d in &writes[pc] {
                                    if !gd.contains(&d) {
                                        gd.push(d);
                                    }
                                }
                            }
                            let guarded_here: Vec<bool> = (0..n)
                                .map(|m| guarded[m] && !guard_key[m].is_some_and(|gk| gd.contains(&gk)))
                                .collect();
                            let (w_b, on_b) = c.first_consumers(
                                &reads,
                                &writes,
                                &guarded_here,
                                &grp_pcs,
                                &gd,
                                guarded_reader_settles(),
                                &[],
                            );
                            if w_b.is_empty()
                                || on_b.is_empty()
                                || !w_b.iter().all(|&w| can_wait[w] && !insns[w].hand_sched && (!guarded[w] || !guarded_here[w]))
                            {
                                layout_ok = false;
                                break;
                            }
                            // WAR safety: if moving a load's waiter past `orig_first_w`, ensure
                            // its address registers are either already read-barriered or never
                            // overwritten inside `on_b`.
                            let max_wb = *w_b.iter().max().unwrap();
                            if max_wb > orig_first_w {
                                let war_unsafe = grp_pcs.iter().any(|&pc| {
                                    if insns[pc].ctrl.read_bar < NUM_BARRIERS as u8 {
                                        return false;
                                    }
                                    let addr_keys: Vec<u16> = load_addr_gprs(&insns[pc])
                                        .into_iter()
                                        .map(|r| rk(false, r as u16))
                                        .collect();
                                    on_b.iter().any(|&m| m != pc && writes[m].iter().any(|w| addr_keys.contains(w)))
                                });
                                if war_unsafe {
                                    layout_ok = false;
                                    break;
                                }
                            }
                            let b_lo = *on_b.iter().min().unwrap();
                            let b_hi = *on_b.iter().max().unwrap();
                            let mut in_on = vec![false; n];
                            for &x in &on_b {
                                in_on[x] = true;
                            }
                            let mut entry_preds: Vec<usize> = Vec::new();
                            for &x in &on_b {
                                for &p in &c.pred[x] {
                                    if !in_on[p] && !entry_preds.contains(&p) {
                                        entry_preds.push(p);
                                    }
                                }
                            }
                            let mut elig: Vec<u8> = Vec::new();
                            let mut fence_elig: Vec<u8> = Vec::new();
                            let unguarded_endpoint_handoff = w_b.len() == 1
                                && w_b[0] == b_hi
                                && !guarded[b_hi]
                                && !crate::sync_class::never_executes(&insns[b_hi])
                                && !grp_pcs.contains(&b_hi);
                            for &rsb in &reclaimed_sbs {
                                let fe = first_ext_of(rsb);
                                let strictly_before =
                                    w_b.iter().all(|&w| w < fe) && on_b.iter().all(|&x| x < fe);
                                let at_endpoint_handoff =
                                    unguarded_endpoint_handoff && fe == b_hi && on_b.iter().all(|&x| x <= fe);
                                if strictly_before || at_endpoint_handoff {
                                    elig.push(rsb);
                                }
                            }
                            let no_fence_consumer_in_window = !on_b.iter().any(|&x| {
                                let tr = crate::sync_class::token_reads(&insns[x]);
                                tr.contains(&crate::sync_class::TOKEN_FENCE)
                                    || tr.contains(&crate::sync_class::TOKEN_MBAR)
                            });
                            let all_wb_unguarded = w_b.iter().all(|&w| !guarded[w]);
                            for bp in [2u8, 3, 4, 5, 1, 0] {
                                if reclaimed_sbs.contains(&bp) || (bp == 0 && copy_group) {
                                    continue;
                                }
                                // CR15-3b: allow `bp` when `b_lo` is a bucket setter that
                                // unconditionally drains `bp` at issue before arming `W{bp}` and
                                // `bp` is completely free across `(b_lo + 1)..=b_hi` with no
                                // live-in `bp` on side-entries into `on_b \ {b_lo}`.
                                let self_drain_b_lo = grp_pcs.contains(&b_lo)
                                    && (insns[b_lo].ctrl.wait_mask & (1 << bp)) != 0
                                    && !guarded[b_lo]
                                    && !crate::sync_class::never_executes(&insns[b_lo])
                                    && insns[b_lo].ctrl.write_bar != bp
                                    && insns[b_lo].ctrl.read_bar != bp;
                                let check_lo = if self_drain_b_lo { b_lo + 1 } else { b_lo };
                                let free_b = (check_lo..=b_hi).all(|k| {
                                    if k == b_hi && unguarded_endpoint_handoff {
                                        (insns[k].ctrl.wait_mask & (1 << bp)) == 0
                                    } else {
                                        insns[k].ctrl.write_bar != bp
                                            && insns[k].ctrl.read_bar != bp
                                            && (insns[k].ctrl.wait_mask & (1 << bp)) == 0
                                    }
                                });
                                if !free_b {
                                    continue;
                                }
                                let live_prods = if self_drain_b_lo {
                                    let mut side_preds: Vec<usize> = Vec::new();
                                    for &x in &on_b {
                                        if x == b_lo {
                                            continue;
                                        }
                                        for &p in &c.pred[x] {
                                            if !in_on[p] && !side_preds.contains(&p) {
                                                side_preds.push(p);
                                            }
                                        }
                                    }
                                    sb_live_producers(bp, &side_preds)
                                } else {
                                    sb_live_producers(bp, &entry_preds)
                                };
                                if live_prods.is_empty() {
                                    elig.push(bp);
                                } else if all_wb_unguarded
                                    && no_fence_consumer_in_window
                                    && live_prods.iter().all(|&p| {
                                        insns[p].opcode == "FENCE"
                                            && !guarded[p]
                                            && !crate::sync_class::never_executes(&insns[p])
                                            && insns[p].ctrl.write_bar == bp
                                            && insns[p].ctrl.read_bar != bp
                                    })
                                {
                                    // Safe TOKEN_FENCE reuse: every bucket wait unconditionally
                                    // drains `bp` strictly ahead of the `FENCE` consumer (so both
                                    // the prior `FENCE` and the bucket's loads complete first).
                                    fence_elig.push(bp);
                                }
                            }
                            elig.extend(fence_elig);
                            if elig.is_empty() {
                                layout_ok = false;
                                break;
                            }
                            bucket_info.push((grp_pcs, w_b, elig));
                        }
                        if !layout_ok {
                            continue;
                        }
                        // Small exact backtracking matcher over <= 4 buckets to assign distinct SBs.
                        fn match_sbs(
                            idx: usize,
                            info: &[(Vec<usize>, Vec<usize>, Vec<u8>)],
                            used: u8,
                            out: &mut Vec<u8>,
                        ) -> bool {
                            if idx == info.len() {
                                return true;
                            }
                            for &sb in &info[idx].2 {
                                if used & (1 << sb) != 0 {
                                    continue;
                                }
                                out.push(sb);
                                if match_sbs(idx + 1, info, used | (1 << sb), out) {
                                    return true;
                                }
                                out.pop();
                            }
                            false
                        }
                        let mut sbs_pick: Vec<u8> = Vec::with_capacity(nb);
                        if match_sbs(0, &bucket_info, 0, &mut sbs_pick) {
                            let sb0_preserved = !sb0_live_external
                                || sbs_pick.iter().enumerate().any(|(bi, &sb)| {
                                    sb == sb0
                                        && old_sb0_waits
                                            .iter()
                                            .all(|w| bucket_info[bi].1.contains(w))
                                });
                            if sb0_preserved {
                                let pairs: Vec<(Vec<usize>, Vec<usize>)> =
                                    bucket_info.into_iter().map(|(p, w, _)| (p, w)).collect();
                                chosen_plan = Some((sbs_pick, pairs));
                                break;
                            }
                        }
                    }
                    if let Some((sbs_pick, pairs)) = chosen_plan {
                        let extra_clr_ends: Vec<(u8, usize)> = reclaimed_sbs
                            .iter()
                            .copied()
                            .filter(|&sb_m| sb_m != sb0)
                            .map(|sb_m| (sb_m, first_ext_of(sb_m).min(max_c + 1)))
                            .collect();
                        if !sb0_live_external {
                            for k in (last_ld + 1)..clr_end {
                                if !insns[k].hand_sched {
                                    insns[k].ctrl.wait_mask &= !(1 << sb0);
                                }
                            }
                        }
                        for (sb_m, ce_m) in extra_clr_ends {
                            for k in (last_ld + 1)..ce_m {
                                if !insns[k].hand_sched {
                                    insns[k].ctrl.wait_mask &= !(1 << sb_m);
                                }
                            }
                        }
                        for (sb, (grp_pcs, b_waiters)) in sbs_pick.into_iter().zip(pairs) {
                            for &pc in &grp_pcs {
                                insns[pc].ctrl.write_bar = sb;
                            }
                            for w in b_waiters {
                                if can_wait[w] && !insns[w].hand_sched {
                                    insns[w].ctrl.wait_mask |= 1 << sb;
                                }
                            }
                        }
                    }
                }
                i = run_end + 1;
            }
        }
    }

    // ---- BUG-489: write after write the scans above do not see ----
    // A register whose scoreboarded result is pending, written again on some path with no wait
    // on the producer's write barrier:
    //  * the second load of a batch into a register the batch already produced -- the batch
    //    loop ends at a READER of the group's results, not at a second writer (the persistent
    //    MoE kernel: `LDC.64 R28, c[0x0][0x388]` ... `@P0 LDC.64 R28, c[0x0][0x3b8]`, both on
    //    one barrier with no wait between; ptxas: `[W3]` ... `[B---3--:W1]`);
    //  * a fixed-latency overwriter between two batch-mates -- the scan for a group's first
    //    consumers starts behind its last setter;
    //  * a producer issued again by its own loop when nobody read or rewrote its last result
    //    on the way round -- that scan ends back at the setter.
    // Outside those the overwriter of a pending result is a waiter already (BUG-485). Here the
    // schedule is closed under the verifier's own walk of the flow graph
    // (`store_paths::unwaited_rewrites`; predicates are correlated along a path, so writers
    // under complementary guards -- `@P2 LDG ... R14` / `@!P2 LDG ... R14`, one of them
    // executes, ptxas keeps them on one barrier -- are no pair): the second writer waits the
    // producer's write barrier. Only waits are added; a wait is legal wherever it stands. A
    // writer that cannot carry one is left to `CUBIT_VERIFY`, which reports the pair.
    // Under `CUBIT_SYNC_CLASSES` (or `CUBIT_WAW_WAIT=1`); the default path is not touched.
    if waw_wait_enabled() {
        for f in crate::store_paths::unwaited_rewrites(insns) {
            let w = f.writer;
            if insns[w].hand_sched {
                continue;
            }
            if !can_wait[w] && try_make_waitable(&mut insns[w]) {
                can_wait[w] = true;
            }
            if can_wait[w] {
                insns[w].ctrl.wait_mask |= 1 << f.write_bar;
            }
        }
    }

    // ---- CUBIT_WAIT_POLICY: a register two guarded producers may have written ----
    // `@!P4 LDC.64 R20` .. `@!P4 IADD.64 R18, R18, R20` .. `@!P0 LDC.64 R20` ..
    // `@!P0 IADD.64 R18, R18, R20` (the store epilogue of the served FZ kernel): with the first
    // reader settling a barrier, the second reader waited its own producer only and rested,
    // for the first producer's upper register, on the wait of a word under another guard. It
    // waits both barriers. Only waits are added, behind the colouring: no number moves.
    if policy {
        if let Some(c) = &cfg {
            let wbs: Vec<Option<u8>> = insns.iter()
                .map(|x| (x.ctrl.write_bar < NUM_BARRIERS as u8).then_some(x.ctrl.write_bar)).collect();
            let wms: Vec<u8> = insns.iter().map(|x| x.ctrl.wait_mask).collect();
            for (r, b) in c.stacked_guarded_readers(&reads, &writes, &guarded, &wbs, &wms) {
                if insns[r].hand_sched {
                    continue;
                }
                if !can_wait[r] && try_make_waitable(&mut insns[r]) {
                    can_wait[r] = true;
                }
                if can_wait[r] {
                    insns[r].ctrl.wait_mask |= 1 << b;
                }
            }
        }
    }

    // ---- CUBIT_SB_APART, the bits that stay, for a waiter that is no word of an ordered event:
    // it keeps its bit on the scoreboard its use left where the read barrier of a synchronisation
    // word or a copy word is pending on it and a second use is armed on that scoreboard behind
    // it before a wait (see `sb_apart::armed_beside`) ----
    // Behind every clause above, on the fields as they stand. Only waits are added.
    if let (false, Some(c)) = (beside.is_empty(), &cfg) {
        let paths = crate::wait_drained::paths(insns, c);
        let nb = NUM_BARRIERS as u8;
        let arms = |x: &Instruction| -> u8 {
            (if x.ctrl.read_bar < nb { 1 << x.ctrl.read_bar } else { 0 }) | (if x.ctrl.write_bar < nb { 1 << x.ctrl.write_bar } else { 0 })
        };
        for (w, a, setters) in &beside {
            if !can_wait[*w] || insns[*w].hand_sched {
                continue;
            }
            if sm10x_mode_a && is_syncs_spin_nanosleep(insns, *w) {
                continue;
            }
            let fields: Vec<(u8, u8)> = insns.iter().map(|x| (arms(x), crate::store_paths::waits(x))).collect();
            if crate::sb_apart::armed_beside(&paths, &fields, setters, *w, *a) {
                insns[*w].ctrl.wait_mask |= 1 << *a;
                if !quiet && crate::sched_config::env_var("CUBIT_DUMP_USES").is_some() {
                    eprintln!("BESIDE b={a} word={w} rb={setters:?}");
                }
            }
        }
    }

    // sm_10x Mode A (`BUG-6c` / `GAP-3`): strip stale outer `B0` on `NANOSLEEP` inside a
    // 4-instruction `SYNCS.PHASECHK.TRYWAIT ; @!Pp NANOSLEEP ; @!Pp SYNCS.PHASECHK ; @!Pp BRA`
    // spin loop when `TRYWAIT` uses a different write barrier (`W != 0`) and no `SB0` use
    // genuinely waits there (placed AFTER `sb_apart::armed_beside` so `beside` cannot re-add `B0`).
    if sm10x_mode_a && !trial {
        for k in 0..n.saturating_sub(3) {
            if !is_syncs_spin_nanosleep(insns, k + 1) || insns[k + 1].hand_sched {
                continue;
            }
            let tw_wb = insns[k].ctrl.write_bar;
            if tw_wb < NUM_BARRIERS as u8 && tw_wb != 0 && (insns[k + 1].ctrl.wait_mask & 1) != 0 {
                let real_sb0 = (0..uses.len()).any(|v| {
                    assigned[v] == 0
                        && !covered.contains(&v)
                        && !not_written.contains(&v)
                        && (uses[v].waiters.contains(&(k + 1)) || uses[v].waiters.contains(&(k + 2)))
                }) || (k..=(k + 3)).any(|m| {
                    insns[m].ctrl.write_bar == 0 || insns[m].ctrl.read_bar == 0
                });
                if !real_sb0 {
                    insns[k + 1].ctrl.wait_mask &= !1;
                }
            }
        }
    }

    // ---- CUBIT_LOAD_TOP, the mirror clause: a word of an ordered event that was a first wait
    // behind a read barrier stays a wait behind it where the switch gives that read barrier
    // another scoreboard (see `load_top::mirror`) ----
    // Behind every clause above, on the fields as they stand, against the fields the same recipe
    // writes without the switch (`before`), over the paths the wait rule knows. Only waits are
    // added, on words that keep every bit they have.
    if let (false, Some(before), Some(c)) = (trial, before.filter(|b| b.len() == n), &cfg) {
        let paths = crate::wait_drained::paths(insns, c);
        let now: Vec<(u8, u8)> = insns.iter().map(|x| (x.ctrl.read_bar, crate::store_paths::waits(x))).collect();
        let able: Vec<bool> = (0..n)
            .map(|j| crate::wait_drained::ordered_event(&insns[j]) && can_wait[j] && !insns[j].hand_sched)
            .collect();
        for (w, b, _) in crate::load_top::mirror(&paths, before, &now, &able) {
            insns[w].ctrl.wait_mask |= 1 << b;
        }
    }

    // ---- CUBIT_SB_NEAR: in a target loop (`=1`: innermost loop round a copy word; `=all`: any
    // natural loop holding a live LDGSTS / LDS / LDSM / LDG / SHFL), a use whose scoreboard a near
    // word waits for another use -- the result of a constant load or of a register read; the read
    // barrier of a copy word under BRA | P2R within 1..=8 cycles -- takes a scoreboard that is
    // empty over its flight (see `sb_near`) ----
    // Behind every clause above, on the fields as they stand: one scoreboard number changes on
    // the setter, the first words that need the use get the wait of the new number, and no bit
    // comes off.
    if let (Some(near_mode), Some(c)) = (if trial { None } else { sb_near_mode() }, &cfg) {
        let paths = crate::wait_drained::paths(insns, c);
        let can_run = |k: usize| !insns[k].guard.as_ref().is_some_and(|g| g.pred == 7 && g.negated);
        let in_target_loop: Vec<bool> = match near_mode {
            SbNearMode::CopyLoops => {
                // (the innermost loop round every copy word that can run -- byte-identical to A70)
                let copy_loops: Vec<(usize, usize)> = (0..n)
                    .filter(|&k| insns[k].opcode == "LDGSTS" && ltop[k] != usize::MAX && can_run(k))
                    .map(|k| (ltop[k], lback[k]))
                    .collect();
                (0..n).map(|j| copy_loops.iter().any(|&(top, back)| top <= j && j <= back)).collect()
            }
            SbNearMode::AllLoops => {
                let is_loop_load = |k: usize| {
                    can_run(k) && matches!(insns[k].opcode.as_str(), "LDGSTS" | "LDS" | "LDSM" | "LDG" | "SHFL")
                };
                let mut mask = vec![false; n];
                for body in natural_loops(insns).values() {
                    if (0..n).any(|k| body[k] && is_loop_load(k)) {
                        for j in 0..n {
                            if body[j] {
                                mask[j] = true;
                            }
                        }
                    }
                }
                // Also include every back-edge loop (`ltop..=lback`) holding a live load/shuffle
                // so `all` is always a strict superset of `1` even for irreducible loops.
                for k in 0..n {
                    if is_loop_load(k) && ltop[k] != usize::MAX {
                        for m in mask.iter_mut().take(lback[k] + 1).skip(ltop[k]) {
                            *m = true;
                        }
                    }
                }
                mask
            }
        };
        let words: Vec<crate::sb_near::Word> = (0..n)
            .map(|j| crate::sb_near::Word {
                waits: crate::store_paths::waits(&insns[j]),
                rb: insns[j].ctrl.read_bar,
                wb: insns[j].ctrl.write_bar,
                stall: insns[j].ctrl.stall,
                reads: reads[j].clone(),
                writes: writes[j].clone(),
                constant: matches!(insns[j].opcode.as_str(), "LDC" | "LDCU" | "S2R" | "S2UR" | "CS2R" | "CS2UR"),
                copy: can_run(j) && insns[j].opcode == "LDGSTS",
                desc: insns[j]
                    .operands
                    .iter()
                    .filter_map(|o| match o {
                        crate::ir::Operand::Desc { ur_idx, .. } => Some(*ur_idx as u16),
                        _ => None,
                    })
                    .flat_map(|ur| [rk(true, ur), rk(true, ur + 1)])
                    .collect(),
                event: matches!(insns[j].opcode.as_str(), "BRA" | "P2R"),
                in_copy_loop: in_target_loop[j],
                guarded: guarded[j],
                free: !insns[j].hand_sched,
                can_wait: can_wait[j],
            })
            .collect();
        let view: Vec<crate::load_top::UseView> = (0..uses.len())
            .map(|v| crate::load_top::UseView {
                setters: uses[v].setters.clone(),
                waiters: uses[v].waiters.clone(),
                segs: uses[v].segs.clone(),
                is_rb: uses[v].is_rb,
                colour: if covered.contains(&v) || not_written.contains(&v) { 7 } else { assigned[v] },
                pinned: pin_of[v].is_some(),
            })
            .collect();
        for m in crate::sb_near::moves_with_reserved(&paths, &words, &view, depbar_res) {
            if m.read_barrier {
                insns[m.setter].ctrl.read_bar = m.to;
            } else {
                insns[m.setter].ctrl.write_bar = m.to;
            }
            for w in m.waiters {
                insns[w].ctrl.wait_mask |= 1 << m.to;
            }
        }
    }

    // CUBIT_WAIT_DRAINED: the kernel's count -- the bits that are still off behind the closing
    // clauses, by what stood on their scoreboard
    if let Some(mode) = drained {
        let still = |x: &&(usize, u8, bool)| insns[x.0].ctrl.wait_mask & (1 << x.1) == 0;
        let landed = drained_off.iter().filter(still).filter(|x| x.2).count();
        let empty = drained_off.iter().filter(still).count() - landed;
        let [kept, tables, fields] = drained_kept;
        crate::wait_drained::put_report(mode, crate::wait_drained::Report { empty, landed, kept, tables, fields });
    }

    if !quiet && crate::sched_config::env_var("CUBIT_VERIFY").is_some() {
        verify_scoreboard(insns, table);
    }
    // CUBIT_CONST_ALONE: what the colouring did, for `reallocate_barriers`
    let mut report = ColourReport { over: over_uses, apart: Vec::new(), coloured, by_kind };
    for (u, use_) in uses.iter().enumerate() {
        if use_.is_rb || covered.contains(&u) || not_written.contains(&u) {
            continue;
        }
        for &g in &use_.setters {
            if let Some(batch) = const_batch[g] {
                report.apart.push((batch, g, use_.segs.clone()));
            }
        }
    }
    report
}

/// Structured result of the read-only scoreboard verifier (BUG-347). The three
/// classic counters are EXACTLY the numbers on the CUBIT_VERIFY line (wrap
/// findings are included in them and additionally broken out in `wrap_*`);
/// `unresolved_edges` drives the separate, additive CUBIT_VERIFY_LOOP line.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct VerifyReport {
    /// variable-latency result read before its write-barrier was waited
    pub raw: usize,
    /// late-latched mem-op operand overwritten before its read-barrier was waited
    pub war: usize,
    /// result read after its barrier was recycled by a different-latency producer
    pub recycle: usize,
    /// of `raw`: findings only visible across a resolved loop back-edge
    pub wrap_raw: usize,
    /// of `war`: wrap findings
    pub wrap_war: usize,
    /// of `recycle`: wrap findings
    pub wrap_recycle: usize,
    /// control-flow edges whose target is not statically resolvable
    /// (register-indirect BRA/BRX/BRXU/JMP/CALL or a target outside the
    /// kernel): loop-carried scoreboard relations across them are UNVERIFIED.
    pub unresolved_edges: usize,
    /// of `unresolved_edges` (BUG-370 decomposition, additive): the target
    /// role carries a NON-ZERO register (GPR != RZ on any branch-class op,
    /// or UR != URZ on BRX/BRXU-class) -- genuinely data-dependent dispatch.
    pub unresolved_reg_target: usize,
    /// of `unresolved_edges` (BUG-370): BRX/BRXU with a ZERO base (URZ/RZ) --
    /// the target is raw-immediate based (constant in principle, but the
    /// immediate's unit is not interpreted by the verifier, so the relation
    /// across the edge stays UNVERIFIED). Attribution class only.
    pub unresolved_const_base: usize,
    /// of `unresolved_edges` (BUG-370): static-target class whose target is
    /// outside this kernel, or whose Label operand never resolved.
    pub unresolved_outtarget: usize,
    /// store -> overwriter pairs that some path of the flow graph reaches without a wait on the
    /// store's read barrier (`store_paths::unwaited_store_overwrites`; not part of `war`, which
    /// is the count of the scoreboard simulation along the text)
    pub store_paths: usize,
    /// of `store_paths`: pairs of a store that carries no read barrier (probe mode only)
    pub store_paths_bare: usize,
    /// such pairs on the ADDRESS register of a shared / local store — not in `store_paths`: the
    /// vendor's assembler rewrites those registers from 8 issue cycles behind the store without
    /// a wait (97 pairs in the sm_120 census; 0 on a data register, 0 on a global store)
    pub store_paths_shared_addr: usize,
    /// producer -> second writer pairs: a register whose scoreboarded result is pending, written
    /// again on some path of the flow graph with no wait on the producer's write barrier
    /// (`store_paths::unwaited_rewrites`; not part of the three classic counts)
    pub waw: usize,
    /// such pairs of a shared-memory load and a shuffle without a write barrier — not in `waw`:
    /// the one shape the vendor's assembler leaves without a wait (3 pairs in the sm_120 census)
    pub waw_shuffle_into_load: usize,
    /// shuffle -> overwriter pairs: a source register of a `SHFL` rewritten on some path of the
    /// flow graph with none of the three waits that release it
    /// (`store_paths::unwaited_shuffle_sources`; not part of the three classic counts)
    pub shfl_sources: usize,
    /// such pairs behind a wait of the vendor's two further covers only (a younger shuffle's read
    /// barrier, a younger shared-memory load's write barrier) — not in `shfl_sources`
    pub shfl_sources_practice: usize,
}

/// BUG-370: classification of a statically UNRESOLVABLE control-flow edge,
/// grounded in the vendor ISA reference (SM120_ISA_REFERENCE: BRA = "Branch.
/// PC-relative target" on EVERY form incl. DIV/CONV; BRX = "Indirect branch
/// via register"; BRXU = "Indirect branch via uniform register"; CALL/JMP/JMX
/// carried over from the BUG-347 linter). The 347 detector used a flat
/// "any Reg/UReg operand in {BRA,BRX,BRXU,JMP,JMX,CALL}" heuristic which
/// misflagged two rt98 classes (census: results/cubitfix/370.md):
///   (a) BRA.DIV P0, URZ, <label> / BRA.CONV !P5, URZ, <label> — the UR is an
///       AUXILIARY operand (convergence bookkeeping), the branch target is the
///       PC-relative label and is statically resolved. These edges must not be
///       reported as unresolved (they were 20/64 of the rt98 LOOP lines).
///   (b) BRXU.U URZ, <imm> — URZ-based indirect: constant-in-principle, but
///       the immediate's unit is not interpreted here; reported under the
///       distinct `ConstBase` class instead of "register-indirect".
/// Zero-count rules: RZ (GPR 255) and URZ (UR 63) are the architectural zero
/// registers and never make a target data-dependent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnresClass {
    /// genuine data-dependent target (non-zero GPR, or non-zero UR on
    /// BRX/BRXU-class, or non-zero GPR on JMP/JMX/CALL-class).
    RegTarget,
    /// zero-base indirect (BRX/BRXU via URZ/RZ): constant-in-principle raw
    /// immediate target; unit uninterpreted -> stays UNVERIFIED.
    ConstBase,
    /// static-target branch whose resolved address is outside this kernel.
    OutKernel,
    /// control-flow op whose Label operand never resolved to an address.
    UnresolvedLabel,
}

impl UnresClass {
    fn reason(self) -> &'static str {
        match self {
            UnresClass::RegTarget => "register-indirect target",
            UnresClass::ConstBase => {
                "constant-base indirect target (zero register base; raw immediate unit uninterpreted)"
            }
            UnresClass::OutKernel => "branch target outside this kernel",
            UnresClass::UnresolvedLabel => "unresolved label target",
        }
    }
}

/// Classify one instruction for the BUG-347/370 unresolved-edge linter.
/// Returns None when the edge is statically resolvable (or not control flow).
fn unresolved_edge_class(
    ins: &Instruction,
    addr2idx: &std::collections::HashMap<u32, usize>,
) -> Option<UnresClass> {
    let op = ins.opcode.as_str();
    let mut any_gpr_nonzero = false;
    let mut any_ureg_nonzero = false;
    let mut any_zero_reg = false;
    for o in &ins.operands {
        match o {
            Operand::Reg { num, .. } => {
                if *num == 255 {
                    any_zero_reg = true;
                } else {
                    any_gpr_nonzero = true;
                }
            }
            Operand::UReg { is_zero, .. } => {
                if *is_zero {
                    any_zero_reg = true;
                } else {
                    any_ureg_nonzero = true;
                }
            }
            _ => {}
        }
    }
    if matches!(op, "BRX" | "BRXU") {
        // Indirect-branch class: the register IS the target base.
        if any_gpr_nonzero || any_ureg_nonzero {
            return Some(UnresClass::RegTarget);
        }
        if any_zero_reg {
            return Some(UnresClass::ConstBase);
        }
        // single-token absolute/label form (BUG-027): fall through to the
        // static-target arms below.
    } else if matches!(op, "JMP" | "JMX" | "JMXU" | "CALL") {
        if any_gpr_nonzero || any_ureg_nonzero {
            return Some(UnresClass::RegTarget);
        }
    } else if is_control_flow(op) {
        // BRA-family (all modifiers): PC-relative static target, auxiliary
        // P/UR operands (incl. real URs) are NOT the target (vendor law).
        if any_gpr_nonzero {
            return Some(UnresClass::RegTarget); // defensive: GPR in a BRA-class target role
        }
    } else if !(matches!(op, "RET" | "PRET") && ins.operands.is_empty()) {
        // Not a control-flow op the linter watches (BUG-347 set + EXIT/RET/
        // BREAK/CONT/KILL/BSSY/BSYNC/BBREAK/BMOV via is_control_flow).
        return None;
    }
    if !is_control_flow(op) && !matches!(op, "BRX" | "BRXU" | "JMP" | "JMX" | "JMXU" | "CALL") {
        return None;
    }
    // Static-target arms.
    match branch_target(ins) {
        Some(t) if !addr2idx.contains_key(&t) => Some(UnresClass::OutKernel),
        Some(_) => None,
        None => {
            if ins.operands.iter().any(|o| matches!(o, Operand::Label(_))) {
                Some(UnresClass::UnresolvedLabel)
            } else {
                None
            }
        }
    }
}

/// Read-only scoreboard verification as a pure report (no printing) so tests
/// and tooling can assert on it. Same analysis the CUBIT_VERIFY path runs.
pub fn verify_scoreboard_report(insns: &[Instruction], table: Option<&IsaTable>) -> VerifyReport {
    run_verify(insns, table, false, false)
}

/// One finding behind the three classic counts of `CUBIT_VERIFY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScoreboardFinding {
    /// `"raw"` (a variable-latency result read before its write barrier was waited), `"war"` (a
    /// late operand of a memory operation overwritten before its read barrier was waited),
    /// `"recycle-stale"`; and, from the walk of the flow graph and outside the three counts,
    /// `"waw"` (a register whose scoreboarded result is pending, written again with no wait on
    /// the producer's write barrier) or `"waw-shuffle-into-load"` (that on the one shape the
    /// vendor's assembler leaves unwaited, counted apart)
    pub kind: &'static str,
    /// the reader of the result (`raw`, `recycle-stale`) / the overwriter (`war`) / the second
    /// writer (`waw`)
    pub at: usize,
    /// the producer of the result / the memory operation
    pub other: usize,
    /// the register as it is printed: `R12`, `P3`, `UR4`, `UP1`
    pub register: String,
}

/// The same read-only verification with its findings as data (no printing): the report and one
/// entry per distinct (kind, instruction pair, register). The counts of the report are per event
/// of the walk and can exceed the number of entries.
/// Environment-free variant of [`verify_scoreboard_findings`] with explicit `sync_classes`.
pub fn verify_scoreboard_findings_with_config(
    insns: &[Instruction],
    table: Option<&IsaTable>,
    sync_classes: bool,
) -> (VerifyReport, Vec<ScoreboardFinding>) {
    let scfg = crate::sched_config::SchedConfig {
        sync_classes: Some(sync_classes),
        ..Default::default()
    };
    with_env_free_config(&scfg, || verify_scoreboard_findings(insns, table))
}

pub fn verify_scoreboard_findings(insns: &[Instruction], table: Option<&IsaTable>) -> (VerifyReport, Vec<ScoreboardFinding>) {
    let (rep, findings, _) = verify_scoreboard_findings_full(insns, table);
    (rep, findings)
}

/// Like [`verify_scoreboard_findings`], also returning the `store_paths::unwaited_store_overwrites`
/// findings computed on the shared `store_paths::Flow` so callers (such as `legality::report`)
/// do not walk the flow graph a second time.
pub fn verify_scoreboard_findings_full(
    insns: &[Instruction],
    table: Option<&IsaTable>,
) -> (VerifyReport, Vec<ScoreboardFinding>, Vec<crate::store_paths::StorePathFinding>) {
    let (rep, keys, store_paths) = run_verify_keys_full(insns, table, false, false);
    let name = |regk: u16| -> String {
        let (uniform, k) = (regk >> 9 != 0, regk & 0x1ff);
        match (uniform, k) {
            (false, k) if k >= PRED_KEY => format!("P{}", k - PRED_KEY),
            (false, k) => format!("R{k}"),
            (true, k) if k >= UPRED_KEY => format!("UP{}", k - UPRED_KEY),
            (true, k) => format!("UR{k}"),
        }
    };
    let findings = keys
        .into_iter()
        .map(|(kind, at, other, regk)| ScoreboardFinding {
            kind: match kind {
                0 => "raw",
                1 => "war",
                2 => "recycle-stale",
                3 => "waw",
                4 => "waw-shuffle-into-load",
                5 => "shfl-source",
                _ => "shfl-source-practice",
            },
            at,
            other,
            register: name(regk),
        })
        .collect();
    (rep, findings, store_paths)
}

/// The scheduling-legality oracle's read-barrier coverage probe (KNOWN_ISSUES A4,
/// `tools/sched_oracle.py`): the same read-only verification, but every late-latching
/// mem-op WITHOUT a read barrier is tracked as if it carried one that nothing ever waits
/// (the virtual barrier `VIRTUAL_RB`). A schedule that never SET a store's read barrier
/// is invisible to the plain verifier by construction (the 2026-06 `ebbd1dc` shape); in
/// this mode every overwriter of such a mem-op's late-latched operands is a BROKEN WAR
/// (released only by the mem-op's waited write barrier, BUG-486). Replaces the tool's
/// first design (inject a free barrier index into the R slot and re-verify), which has no
/// barrier to inject on the kernels that matter — nvcc uses all six on most census kernels.
pub fn verify_scoreboard_rb_probe(insns: &[Instruction], table: Option<&IsaTable>) -> VerifyReport {
    run_verify(insns, table, false, true)
}

/// Public wrapper so main.rs can run the verifier on fully-frozen kernels (where
/// `reallocate_barriers` is skipped in preserve mode).
pub fn verify_scoreboard_public(insns: &[Instruction], table: Option<&IsaTable>) {
    verify_scoreboard(insns, table);
}

/// Debug: simulate the per-warp scoreboard over the final schedule and report any
/// variable-latency result that is READ before its write-barrier is waited (an
/// unprotected RAW → nondeterministic stale read), or a barrier recycled before
/// its result was waited. Gated by CUBIT_VERIFY.
///
/// BUG-347: the simulation is LOOP-AWARE. A single linear pass is blind to
/// loop-carried (wrap) relations in both directions: a loop-head consumer of a
/// body-tail producer is checked BEFORE the producer is ever seen (real bugs
/// silently pass — BUG-342's class was exactly this), and in-flight state
/// armed inside the body is never re-checked against the head of the next
/// iteration. After the classic pass, the walk therefore re-runs every resolved
/// loop body once from its end-of-body snapshot (innermost first), deduping
/// against first-pass findings; genuinely new violations join the classic
/// counters and are tagged "(loop-carried wrap)". Control-flow edges whose
/// target cannot be statically resolved (register-indirect BRA/BRX/BRXU/JMP, or
/// a target missing from the kernel) bound loops the wrap pass CANNOT walk —
/// those are counted in `unresolved_edges` and printed on a separate
/// CUBIT_VERIFY_LOOP line instead of being silently skipped (fail-loud).
fn verify_scoreboard(insns: &[Instruction], table: Option<&IsaTable>) {
    let probe = crate::sched_config::env_var("CUBIT_VERIFY_RBPROBE").as_deref() == Some("1");
    run_verify(insns, table, true, probe);
}

/// One finding of [`fixed_latency_write_barriers`]: (the word, its write barrier, the first reader of its result
/// and that reader's issue distance).
pub type FixedLatencyBarrier = (usize, u8, Option<(usize, u32)>);

/// The fixed-latency reads of a special register (`CS2R`, `CS2UR`) that carry a WRITE barrier, each with
/// the barrier and the first word behind it in the text that reads its result, with the issue distance
/// (within 64 words; a rewrite of the result by an unguarded word ends the search). ptxas gives neither
/// word a write barrier; a schedule that does and rests the reader on a wait on it is judged clean by
/// the scoreboard simulation, which takes every write barrier for a pending result (KNOWN_ISSUES A48).
pub fn fixed_latency_write_barriers(insns: &[Instruction]) -> Vec<FixedLatencyBarrier> {
    let mut out = Vec::new();
    for (i, ins) in insns.iter().enumerate() {
        if !matches!(ins.opcode.as_str(), "CS2R" | "CS2UR") || ins.ctrl.write_bar as usize >= NUM_BARRIERS {
            continue;
        }
        let defs = dest_regs(ins);
        let mut reader = None;
        let mut d = 0u32;
        for j in i + 1..insns.len().min(i + 65) {
            d += insns[j - 1].ctrl.stall as u32;
            if src_regs(&insns[j]).iter().any(|r| defs.contains(r)) {
                reader = Some((j, d));
                break;
            }
            if insns[j].guard.is_none() && !defs.is_empty() && defs.iter().all(|r| dest_regs(&insns[j]).contains(r)) {
                break;
            }
        }
        out.push((i, ins.ctrl.write_bar, reader));
    }
    out
}

/// Barrier id of the rb-coverage probe (`verify_scoreboard_rb_probe`): outside the six
/// real scoreboards, so no wait mask ever releases it.
const VIRTUAL_RB: u8 = NUM_BARRIERS as u8;

/// Live barrier state of the simulated warp scoreboard. Cloned at loop backs so
/// the BUG-347 wrap pass can re-run a loop body from its end-of-iteration
/// state.
#[derive(Clone, Default)]
struct SbState {
    pending: std::collections::HashMap<u16, (u8, usize)>, // reg -> (barrier, producer idx)
    lost: std::collections::HashMap<u16, usize>, // reg -> producer idx (barrier recycled before waited)
    rbp: std::collections::HashMap<u8, (u8, usize)>, // GPR -> (rb barrier, memop idx) late-latched operand
}

/// Issue distance (sum of stalls) between two slots. On a wrap re-walk with
/// `wrap = Some((top, back))`, a pair (midx > i) sits one iteration apart:
/// midx..=back then top..i.
fn stall_gap(insns: &[Instruction], midx: usize, i: usize, wrap: Option<(usize, usize)>) -> u32 {
    match wrap {
        Some((top, back)) if midx > i => (midx..=back)
            .chain(top..i)
            .map(|k| insns[k].ctrl.stall as u32)
            .sum(),
        _ => (midx..i).map(|k| insns[k].ctrl.stall as u32).sum(),
    }
}

/// Two producers on one write barrier complete in issue order (the younger does not displace
/// the older's result from the barrier): the same completion-latency class = same opcode +
/// width AND (for MEMORY loads) the same address stream/line — completion order across
/// different streams is not issue order: global is cache-outcome order; shared/local reorders
/// under cross-CTA MIO arbitration at >=2 CTAs/SM (the skinny_fp8_mm tree-reduce repro).
/// Non-memory variable-latency producers (MUFU, S2R, ...) of the same opcode complete in order
/// on their pipe. CUBIT_SHARED_BATCH=1 restores the old (unsafe) shared assumption to mirror
/// the allocator's A/B gate.
pub(crate) fn same_completion_class(older: &Instruction, younger: &Instruction) -> bool {
    let wof = |of: &str| {
        if of.contains(".128") {
            16u8
        } else if of.contains(".64") {
            8
        } else if of.contains(".U16") || of.contains(".S16") {
            2
        } else if of.contains(".U8") || of.contains(".S8") {
            1
        } else {
            4
        }
    };
    if older.opcode != younger.opcode {
        return false;
    }
    if wof(older.opcode_full.as_str()) != wof(younger.opcode_full.as_str()) {
        return false;
    }
    if load_kind_sched2(younger.opcode.as_str()) == 2 && crate::sched_config::env_var("CUBIT_SHARED_BATCH").as_deref() == Some("1") {
        return true;
    }
    match (load_addr_key(older), load_addr_key(younger)) {
        (Some((kp, op_)), Some((ki, oi))) => kp == ki && (oi - op_).abs() < 0x80,
        (None, None) => true,
        _ => false,
    }
}

/// One instruction of the scoreboard simulation: checks first (RAW / recycle /
/// WAR), then state updates — the exact internal order the pre-347 single
/// pass used. `wrap = Some(..)` marks a wrap re-walk: findings dedupe against
/// the linear pass through `seen` and count additionally as wrap findings.
#[allow(clippy::too_many_arguments)]
fn sb_step(
    insns: &[Instruction],
    i: usize,
    dests_i: &[(bool, u16)],
    srcs_i: &[(bool, u16)],
    table: Option<&IsaTable>,
    st: &mut SbState,
    rep: &mut VerifyReport,
    seen: &mut std::collections::HashSet<(u8, usize, usize, u16)>,
    wrap: Option<(usize, usize)>,
    print: bool,
    rb_probe: bool,
) {
    let rk = |u: bool, r: u16| -> u16 { ((u as u16) << 9) | r };
    // kind: 0 = unprotected RAW, 1 = broken WAR, 2 = recycle-stale. The linear
    // pass always counts/prints (identical to pre-347, per-event) and only
    // RECORDS its keys; the wrap pass counts/prints strictly-new keys.
    // Keys carry the (UR<<8|reg) code so several registers of one pair do
    // not collapse.
    let mut note =
        |kind: u8, at: usize, other: usize, regk: u16, msg: String, rep: &mut VerifyReport| {
            if wrap.is_some() && !seen.insert((kind, at, other, regk)) {
                return;
            }
            if wrap.is_none() {
                seen.insert((kind, at, other, regk));
            }
            match kind {
                0 => {
                    rep.raw += 1;
                    if wrap.is_some() {
                        rep.wrap_raw += 1;
                    }
                }
                1 => {
                    rep.war += 1;
                    if wrap.is_some() {
                        rep.wrap_war += 1;
                    }
                }
                _ => {
                    rep.recycle += 1;
                    if wrap.is_some() {
                        rep.wrap_recycle += 1;
                    }
                }
            }
            if print {
                eprintln!(
                    "{msg}{}",
                    if wrap.is_some() {
                        " (loop-carried wrap)"
                    } else {
                        ""
                    }
                );
            }
        };
    let mut wm = insns[i].ctrl.wait_mask;
    // `DEPBAR.<m> SBb, imm` is the instruction-level drain of scoreboard b: it carries no
    // wait-mask bit (the barrier index is operand 0), so without this the verifier reported
    // every read behind a DEPBAR-drained barrier as an unprotected RAW (the allocator's hazard
    // audit has modelled it since rt98; BUG-486 brings the verifier in line, same full-drain
    // reading of the LE threshold).
    if insns[i].opcode == "DEPBAR" {
        if let Some(Operand::Imm32(v)) = insns[i].operands.first() {
            if (0..NUM_BARRIERS as i64).contains(v) {
                wm |= 1 << *v;
            }
        }
    }
    if wm != 0 {
        st.pending.retain(|_, &mut (b, _)| (wm & (1 << b)) == 0);
        // A late-latched operand is released by a wait on the mem-op's read barrier, and
        // (BUG-486) by a wait on the mem-op's WRITE barrier: a variable-latency op whose
        // result has landed has consumed its operands (ptxas schedules `LDS R3, [R2]` W0 →
        // `… R3` B0 → `MOV R2, …` with no read barrier on the LDS — the address cannot be
        // re-latched after completion). Stores have no write barrier and keep the rb rule.
        st.rbp.retain(|_, &mut (b, midx)| {
            if (wm & (1 << b)) != 0 {
                return false;
            }
            let wb = insns[midx].ctrl.write_bar;
            !(wb < NUM_BARRIERS as u8 && (wm & (1 << wb)) != 0)
        });
    }
    for &(u, r) in srcs_i {
        if let Some(&(b, pidx)) = st.pending.get(&rk(u, r)) {
            note(
                0,
                i,
                pidx,
                rk(u, r),
                format!(
                    "  UNPROTECTED RAW: insn[{i}] {} reads {}{} <- var-producer insn[{pidx}] {} (barrier {b} not waited)",
                    insns[i].opcode_full,
                    if u { "UR" } else { "R" },
                    r,
                    insns[pidx].opcode_full
                ),
                rep,
            );
        }
        if let Some(&pidx) = st.lost.get(&rk(u, r)) {
            note(
                2,
                i,
                pidx,
                rk(u, r),
                format!(
                    "  RECYCLE-STALE: insn[{i}] {} reads {}{} <- var-producer insn[{pidx}] {} (barrier recycled before waited)",
                    insns[i].opcode_full,
                    if u { "UR" } else { "R" },
                    r,
                    insns[pidx].opcode_full
                ),
                rep,
            );
        }
    }
    // WAR: this insn writes a GPR that is an in-flight late-latched operand whose rb
    // it did NOT wait → the memory op may latch the overwritten value (broken rb).
    for r in dests_i
        .iter()
        .copied()
        .filter(|(u, r)| !*u && *r < PRED_KEY)
        .map(|(_, r)| r as u8)
    {
        if let Some(&(b, midx)) = st.rbp.get(&r) {
            // Distance coverage: a GLOBAL LOAD consumes its address ~at issue, so an
            // overwriter that issues a few cycles later is safe even without waiting the
            // rb (the within-iteration pointer bump). A GLOBAL STORE queues and latches
            // its operands very late at >1 CTA/SM — distance does NOT cover it (the
            // store-address WAR raced even at 25 cycles), so the overwriter MUST wait the
            // rb. A warp-cooperative MMA likewise latches its source fragments over a
            // long window — distance does not cover an overwriting load that completes
            // fast (L2-hot), so MMA-source overwriters must wait the rb too.
            // A SHARED/LOCAL LOAD can be REPLAYED by MIO arbitration at >=2 CTAs/SM
            // and re-latch its address after the bump — distance does NOT cover it
            // (measured: skinny tree-reduce, stall=9 between LDS and the IADD3 bump,
            // nondeterministic stale-address gathers at 2 CTAs/SM; exact at 1 CTA/SM).
            // On a wrap re-walk (BUG-347) the distance wraps the back-edge: the rb is
            // normally waited at the loop top, which clears `rbp` before the next-iter
            // overwriter; an un-waited head overwriter races the tail mem-op.
            const LOAD_ADDR_LATCH: u32 = 3;
            let dist: u32 = stall_gap(insns, midx, i, wrap);
            let late_latcher = insn_is_store(&insns[midx], table)
                || is_warp_mma(insns[midx].opcode.as_str())
                || matches!(insns[midx].opcode.as_str(), "LDS" | "LDSM" | "LDL");
            let covered = !late_latcher && dist >= LOAD_ADDR_LATCH;
            if !covered {
                note(
                    1,
                    i,
                    midx,
                    rk(false, r as u16),
                    format!(
                        "  BROKEN WAR: insn[{i}] {} overwrites R{r} before rb (barrier {b}) of mem-op insn[{midx}] {} is waited{}",
                        insns[i].opcode_full,
                        insns[midx].opcode_full,
                        if b == VIRTUAL_RB { " (probe: the mem-op has no read barrier)" } else { "" }
                    ),
                    rep,
                );
            }
        }
    }
    let var =
        insn_needs_write_bar(&insns[i], table, true) && !is_warp_mma(insns[i].opcode.as_str());
    let wb = insns[i].ctrl.write_bar;
    let dsts: Vec<u16> = dests_i
        .iter()
        .map(|&(u, r)| rk(u, r))
        .collect();
    for d in &dsts {
        st.pending.remove(d);
        st.lost.remove(d);
    }
    if var && wb < NUM_BARRIERS as u8 {
        // recycle: regs still pending on wb from an EARLIER producer of a DIFFERENT
        // latency class (opcode/width) become unprotected — the last-only barrier now
        // tracks this producer, which may complete first. Same-opcode/width batch-mates
        // complete in issue order, so they stay protected (not a recycle).
        let same_lat = |p: usize| same_completion_class(&insns[p], &insns[i]);
        let losers: Vec<u16> = st
            .pending
            .iter()
            .filter(|(_, &(b, p))| b == wb && !same_lat(p))
            .map(|(&k, _)| k)
            .collect();
        for l in losers {
            let (_, pidx) = st.pending.remove(&l).unwrap();
            st.lost.insert(l, pidx);
        }
        for d in &dsts {
            st.pending.insert(*d, (wb, i));
        }
    }
    // register this mem-op's rb-protected late operands (in probe mode also the operands
    // of a mem-op that carries NO read barrier, under the never-waited virtual barrier)
    let rb = match insns[i].ctrl.read_bar {
        b if b < NUM_BARRIERS as u8 => b,
        _ if rb_probe => VIRTUAL_RB,
        _ => 7,
    };
    if rb <= VIRTUAL_RB {
        let op = insns[i].opcode.as_str();
        let late = if matches!(op, "STS" | "STSM" | "STL") {
            // Shared/local stores latch their operands fast (on-chip) and any reader is
            // gated by a CTA barrier, so a later overwrite is covered by issue distance —
            // tracking them only yields false positives.
            Vec::new()
        } else if insn_is_store(&insns[i], table) {
            // GLOBAL stores latch BOTH address and data late and queue at >1 CTA/SM —
            // a later overwrite of either races the in-flight store (the store-ADDRESS
            // WAR bug). Track both; the rb must be waited by the overwriter.
            let mut v = store_addr_gprs(&insns[i]);
            for r in store_data_gprs(&insns[i]) {
                if !v.contains(&r) {
                    v.push(r);
                }
            }
            v
        } else if is_warp_mma(op) {
            // MMA fragments/scale-factors latch over a long read window (see
            // mma_src_gprs) — an overwriting load must wait the MMA's rb.
            mma_src_gprs(&insns[i])
        } else if is_long_latency(op) {
            // BUG-482: the data registers of an atomic / reduction are late-latched too.
            let mut v = load_addr_gprs(&insns[i]);
            for r in atom_data_gprs(&insns[i]) {
                if !v.contains(&r) {
                    v.push(r);
                }
            }
            v
        } else {
            Vec::new()
        };
        for l in late {
            st.rbp.insert(l, (rb, i));
        }
    }
}

fn run_verify(insns: &[Instruction], table: Option<&IsaTable>, print: bool, rb_probe: bool) -> VerifyReport {
    run_verify_keys_full(insns, table, print, rb_probe).0
}

/// The three counts of the scoreboard simulation alone (unprotected RAW, broken WAR,
/// recycle-stale; `rb_probe`: the read-barrier probe's view) -- the linear pass and the wrap
/// re-walks of [`run_verify_keys_full`] without its walks of the flow graph and without printing.
/// For a pass that changes stalls only and has to show that these counts did not move
/// (`stall_lower`): of the simulation only the issue distance of a load's address overwriter
/// reads the stalls.
pub(crate) fn sim_counts(insns: &[Instruction], table: Option<&IsaTable>, rb_probe: bool) -> [usize; 3] {
    use std::collections::{HashMap, HashSet};
    let mut rep = VerifyReport::default();
    let mut seen: HashSet<(u8, usize, usize, u16)> = HashSet::new();
    let mut all_dests: Vec<Vec<(bool, u16)>> = Vec::with_capacity(insns.len());
    let mut all_srcs: Vec<Vec<(bool, u16)>> = Vec::with_capacity(insns.len());
    for ins in insns {
        let (d, s) = dest_and_src_regs(ins);
        all_dests.push(d);
        all_srcs.push(s);
    }
    let (edges, _, _) = resolved_back_edges(insns);
    let mut back2edge: HashMap<usize, usize> = HashMap::new();
    for (ei, &(_, b)) in edges.iter().enumerate() {
        back2edge.insert(b, ei);
    }
    let mut snaps: Vec<Option<SbState>> = vec![None; edges.len()];
    let mut st = SbState::default();
    for i in 0..insns.len() {
        sb_step(insns, i, &all_dests[i], &all_srcs[i], table, &mut st, &mut rep, &mut seen, None, false, rb_probe);
        if let Some(&ei) = back2edge.get(&i) {
            snaps[ei] = Some(st.clone());
        }
    }
    let mut order: Vec<usize> = (0..edges.len()).collect();
    order.sort_by_key(|&ei| edges[ei].1 - edges[ei].0);
    for ei in order {
        let Some(snap) = snaps[ei].take() else {
            continue;
        };
        let (top, back) = edges[ei];
        let mut wst = snap;
        for i in top..=back {
            sb_step(insns, i, &all_dests[i], &all_srcs[i], table, &mut wst, &mut rep, &mut seen, Some((top, back)), false, rb_probe);
        }
    }
    [rep.raw, rep.war, rep.recycle]
}

/// `run_verify` with the keys of its findings: (kind, at, other, register) -- kind 0 an unprotected
/// RAW (`at` reads the result of `other`), 1 a broken WAR (`at` overwrites a late operand of the
/// memory operation `other`), 2 recycle-stale (as 0), 3 write after write (`at` writes a register
/// whose result of `other` is pending; 4: that on the shuffle-into-load shape); the register as
/// `(uniform << 9) | key`; plus the full `store_paths::StorePathFinding` list.
#[allow(clippy::type_complexity)]
fn run_verify_keys_full(
    insns: &[Instruction],
    table: Option<&IsaTable>,
    print: bool,
    rb_probe: bool,
) -> (VerifyReport, Vec<(u8, usize, usize, u16)>, Vec<crate::store_paths::StorePathFinding>) {
    use std::collections::{HashMap, HashSet};
    let mut rep = VerifyReport::default();
    let mut seen: HashSet<(u8, usize, usize, u16)> = HashSet::new();
    let mut all_dests: Vec<Vec<(bool, u16)>> = Vec::with_capacity(insns.len());
    let mut all_srcs: Vec<Vec<(bool, u16)>> = Vec::with_capacity(insns.len());
    for ins in insns {
        let (d, s) = dest_and_src_regs(ins);
        all_dests.push(d);
        all_srcs.push(s);
    }
    // BUG-347 (wrap): resolved loop back-edges + end-of-body state snapshots.
    let (edges, _, _) = resolved_back_edges(insns);
    let mut back2edge: HashMap<usize, usize> = HashMap::new();
    for (ei, &(_, b)) in edges.iter().enumerate() {
        back2edge.insert(b, ei);
    }
    let mut snaps: Vec<Option<SbState>> = vec![None; edges.len()];
    let mut st = SbState::default();
    for i in 0..insns.len() {
        sb_step(insns, i, &all_dests[i], &all_srcs[i], table, &mut st, &mut rep, &mut seen, None, print, rb_probe);
        if let Some(&ei) = back2edge.get(&i) {
            snaps[ei] = Some(st.clone());
        }
    }
    // Wrap re-walks (innermost first): re-run every resolved loop body once
    // from its end-of-iteration snapshot, so loop-carried protection (or the
    // LACK of it) is checked against the head of the next iteration — the
    // class the single-pass walk could not see in either direction.
    let mut order: Vec<usize> = (0..edges.len()).collect();
    order.sort_by_key(|&ei| edges[ei].1 - edges[ei].0);
    for ei in order {
        let Some(snap) = snaps[ei].take() else {
            continue;
        };
        let (top, back) = edges[ei];
        let mut wst = snap;
        for i in top..=back {
            sb_step(
                insns,
                i,
                &all_dests[i],
                &all_srcs[i],
                table,
                &mut wst,
                &mut rep,
                &mut seen,
                Some((top, back)),
                print,
                rb_probe,
            );
        }
    }
    // Unresolvable control flow: register-indirect branches bound loops the
    // wrap pass cannot walk (the allocator's `edges` skip them for the same
    // reason), and targets missing from the kernel are not indexable. Fail
    // LOUD on the class instead of leaving it silently blind (BUG-347).
    let mut addr2idx: HashMap<u32, usize> = HashMap::with_capacity(insns.len());
    for (i, ins) in insns.iter().enumerate() {
        addr2idx.insert(ins.addr, i);
    }
    for (j, ins) in insns.iter().enumerate() {
        let Some(class) = unresolved_edge_class(ins, &addr2idx) else {
            continue;
        };
        rep.unresolved_edges += 1;
        match class {
            UnresClass::RegTarget => rep.unresolved_reg_target += 1,
            UnresClass::ConstBase => rep.unresolved_const_base += 1,
            UnresClass::OutKernel | UnresClass::UnresolvedLabel => rep.unresolved_outtarget += 1,
        }
        if print {
            eprintln!(
                "  UNRESOLVED-EDGE: insn[{j}] {} — {}; loop-carried scoreboard protection across this edge is UNVERIFIED",
                ins.opcode_full,
                class.reason(),
            );
        }
    }
    // Share ONE `store_paths::Flow` across all three flow-graph walks (and skip building
    // `Flow` entirely when no stores, write-barriers, or SHFLs exist).
    let has_store_cand = insns.iter().any(|ins| {
        (is_store(ins.opcode.as_str()) || ins.opcode == "LDGSTS")
            && (rb_probe || ins.ctrl.read_bar < NUM_BARRIERS as u8)
    });
    let has_wb_cand = insns.iter().any(|ins| ins.ctrl.write_bar < NUM_BARRIERS as u8);
    let has_shfl_cand = insns.iter().any(|ins| ins.opcode == "SHFL");
    let shared_flow = (has_store_cand || has_wb_cand || has_shfl_cand)
        .then(|| crate::store_paths::Flow::new(insns));

    // The stores' read barriers on every path of the flow graph (`store_paths`): the simulation
    // above follows the text and does not track shared stores, so a wait the last iteration
    // branches around passed as protection. Reported next to the three counts, not inside them.
    let store_paths_all = if has_store_cand {
        crate::store_paths::unwaited_store_overwrites_with_flow(shared_flow.as_ref().unwrap(), insns, rb_probe)
    } else {
        Vec::new()
    };
    for f in &store_paths_all {
        if crate::store_paths::is_shared_store_address(insns, f) {
            rep.store_paths_shared_addr += 1;
        } else {
            rep.store_paths += 1;
            if f.read_bar.is_none() {
                rep.store_paths_bare += 1;
            }
        }
    }
    // Write after write on every path of the flow graph (`store_paths::unwaited_rewrites`): the
    // simulation above drops a pending result silently when its register is written again.
    // Reported next to the three counts, not inside them.
    let (shuffle_into_load, rewrites): (Vec<_>, Vec<_>) = if has_wb_cand {
        crate::store_paths::unwaited_rewrites_with_flow(shared_flow.as_ref().unwrap(), insns)
            .into_iter()
            .partition(|f| crate::store_paths::is_shuffle_into_shared_load(insns, f))
    } else {
        (Vec::new(), Vec::new())
    };
    rep.waw = rewrites.len();
    rep.waw_shuffle_into_load = shuffle_into_load.len();
    // A shuffle's source registers on every path (`store_paths::unwaited_shuffle_sources`): the
    // simulation above registers under a read barrier only address registers (and an atomic's
    // data); a shuffle has none, so its sources were protected by nothing here (KNOWN_ISSUES A34).
    let (shuffle_practice, shuffle_sources): (Vec<_>, Vec<_>) = if has_shfl_cand {
        crate::store_paths::unwaited_shuffle_sources_with_flow(shared_flow.as_ref().unwrap(), insns)
            .into_iter()
            .partition(|f| f.practice)
    } else {
        (Vec::new(), Vec::new())
    };
    rep.shfl_sources = shuffle_sources.len();
    rep.shfl_sources_practice = shuffle_practice.len();
    if print {
        for f in store_paths_all.iter().filter(|f| !crate::store_paths::is_shared_store_address(insns, f)) {
            eprintln!("{}", crate::store_paths::describe(insns, f));
        }
        for f in &rewrites {
            eprintln!("{}", crate::store_paths::describe_rewrite(insns, f));
        }
        for f in &shuffle_sources {
            eprintln!("{}", crate::store_paths::describe_shuffle_source(insns, f));
        }
        eprintln!(
            "CUBIT_VERIFY: {} unprotected RAW, {} broken WAR, {} recycle-stale",
            rep.raw, rep.war, rep.recycle
        );
        // CUBIT_VERIFY_FLOW=1: the same three kinds on the paths of the flow graph (`sb_flow`): the
        // simulation above follows the text, also across a word that never falls through. A view
        // of its own, next to the three counts; nothing above changes with it.
        if crate::sb_flow::enabled() {
            let flow = crate::sb_flow::walk(insns, table, rb_probe);
            for f in &flow.findings {
                eprintln!("{}", crate::sb_flow::describe(insns, f));
            }
            eprintln!(
                "CUBIT_VERIFY_FLOW: {} unprotected RAW, {} broken WAR, {} recycle-stale on the paths of the flow graph ({} walk(s) end at a return or an absolute jump with their barrier unwaited, {} without the correlation of predicates)",
                flow.count("raw"),
                flow.count("war"),
                flow.count("recycle-stale"),
                flow.ends,
                flow.uncorrelated
            );
            for line in crate::sb_flow::describe_apart(&flow) {
                eprintln!("{line}");
            }
        }
        if rep.waw > 0 {
            eprintln!(
                "CUBIT_VERIFY_WAW: {} pending result(s) written again on a path with no wait on the producer's write barrier; not in the counts above",
                rep.waw
            );
        }
        // A fixed-latency read of a special register (`CS2R`, `CS2UR`) with a write barrier: the simulation
        // above takes a wait on that barrier for the reader's cover, and it is none (KNOWN_ISSUES A48).
        let fixed = fixed_latency_write_barriers(insns);
        if !fixed.is_empty() {
            for (i, bar, reader) in &fixed {
                let behind = match reader {
                    Some((j, d)) => format!("its first reader insn[{}] {} {} issue cycle(s) behind it", j, insns[*j].opcode_full, d),
                    None => "no reader within 64 words".to_string(),
                };
                eprintln!(
                    "  FIXED-LATENCY BARRIER: insn[{}] {} carries write barrier {} -- a fixed-latency word has no scoreboard result; {}",
                    i, insns[*i].opcode_full, bar, behind
                );
            }
            eprintln!(
                "CUBIT_VERIFY_FIXED: {} fixed-latency special-register read(s) carry a write barrier (a wait on it covers nothing; ptxas: none, the reader of a `CS2UR` {} issue cycles behind it); not in the counts above",
                fixed.len(),
                CS2UR_RESULT_LATENCY
            );
        }
        if rep.shfl_sources > 0 {
            eprintln!(
                "CUBIT_VERIFY_SHFL: {} source register(s) of a shuffle rewritten on a path with none of the waits that release it; not in the counts above",
                rep.shfl_sources
            );
        }
        if rep.shfl_sources_practice > 0 {
            eprintln!(
                "CUBIT_VERIFY_SHFL: + {} such pair(s) behind a wait on a younger shuffle's read barrier or a younger shared-memory load's write barrier only (not counted: the vendor's practice, the unit is served in order)",
                rep.shfl_sources_practice
            );
        }
        if rep.waw_shuffle_into_load > 0 {
            eprintln!(
                "CUBIT_VERIFY_WAW: + {} such pair(s) of a shared-memory load and a shuffle without a write barrier into one register of its result (not counted: the vendor's assembler leaves that shape without a wait)",
                rep.waw_shuffle_into_load
            );
        }
        if rep.store_paths > 0 {
            eprintln!(
                "CUBIT_VERIFY_PATHS: {} store -> overwriter pair(s) reached on a path with no wait on the store's read barrier ({} of them on a store without one); not in the counts above",
                rep.store_paths, rep.store_paths_bare
            );
        }
        if rep.store_paths_shared_addr > 0 {
            eprintln!(
                "CUBIT_VERIFY_PATHS: + {} such pair(s) on the address register of a shared / local store (not counted: the vendor's assembler rewrites those from 8 issue cycles behind the store)",
                rep.store_paths_shared_addr
            );
        }
        if rep.unresolved_edges > 0 {
            eprintln!(
                "CUBIT_VERIFY_LOOP: {} unresolvable control-flow edge(s); loop-carried scoreboard relations across them are UNVERIFIED",
                rep.unresolved_edges
            );
        }
    }
    let mut keys: Vec<(u8, usize, usize, u16)> = seen.into_iter().collect();
    // kind 3: write after write (`at` writes a register whose result of `other` is pending);
    // kind 4: the same on the vendor's shuffle-into-load shape, counted apart
    keys.extend(rewrites.iter().map(|f| (3u8, f.writer, f.producer, f.reg as u16)));
    keys.extend(shuffle_into_load.iter().map(|f| (4u8, f.writer, f.producer, f.reg as u16)));
    // kind 5: a shuffle's source rewritten (`at` rewrites a source register of the shuffle `other`)
    keys.extend(shuffle_sources.iter().map(|f| (5u8, f.overwriter, f.shuffle, f.reg as u16)));
    keys.extend(shuffle_practice.iter().map(|f| (6u8, f.overwriter, f.shuffle, f.reg as u16)));
    keys.sort_unstable();
    (rep, keys, store_paths_all)
}

// ── Stall-gap insertion for non-standard scheduling classes ──────────────────

/// Insert IADD3+RZ delay instructions where the scheduler computed a stall
/// that cannot be encoded in the instruction's non-standard scheduling layout.
///
/// IADD3 with Rc2=RZ forces hi_lower32\[7:0\]=0xFF, giving a hardware-enforced
/// 15-cycle stall regardless of upper32 scheduling bits.
pub fn insert_stall_gaps(insns: &mut Vec<Instruction>, table: Option<&IsaTable>) {
    // Preserve mode: never widen stalls on a fully hand-scheduled kernel.
    if !insns.is_empty() && insns.iter().all(|x| x.hand_sched) { return; }
    let mut i = 0;
    while i < insns.len() {
        let cc = table.and_then(|t| t.ctrl_class(&insns[i].key));
        let can_encode_stall = cc.is_none_or(|c| c.has_standard_upper32_sched() || c.is_static_ctrl());

        if !can_encode_stall && insns[i].ctrl.stall > 1 {
            let needed = insns[i].ctrl.stall as usize;
            let nops = needed.div_ceil(15); // each IADD3+RZ gives 15 cycles
            insns[i].ctrl.stall = 1;

            for j in 0..nops {
                let delay_insn = Instruction {
                    addr: 0,
                    opcode: "IADD3".into(),
                    opcode_full: "IADD3".into(),
                    key: "IADD3_R_P_P_R_R_R".into(),
                    guard: None,
                    operands: vec![
                        Operand::Reg { num: 255, neg: false, abs: false, inv: false, reuse: false },
                        Operand::Pred { num: 7, neg: false },
                        Operand::Pred { num: 7, neg: false },
                        Operand::Reg { num: 255, neg: false, abs: false, inv: false, reuse: false },
                        Operand::Reg { num: 255, neg: false, abs: false, inv: false, reuse: false },
                        Operand::Reg { num: 255, neg: false, abs: false, inv: false, reuse: false },
                    ],
                    modifiers: vec![],
                    ctrl: crate::ir::ControlCode { stall: 15, ..Default::default() },
                    hand_sched: false,
                    rsd: None,
                    raw_text: format!("/* stall gap {}/{} */", j + 1, nops),
                };
                insns.insert(i, delay_insn);
                i += 1;
            }
        }
        i += 1;
    }

    // Re-assign addresses
    for (idx, insn) in insns.iter_mut().enumerate() {
        insn.addr = (idx * 16) as u32;
    }
}

/// Check if an instruction is a backward branch (target < own address).
#[allow(dead_code)]
fn insn_is_backward_branch(insn: &Instruction) -> bool {
    if !is_control_flow(insn.opcode.as_str()) { return false; }
    // Check operands for BranchTarget with address < insn.addr
    for op in &insn.operands {
        if let Operand::BranchTarget(target) = op {
            return *target <= insn.addr;
        }
    }
    false
}

// ── Convergence barrier pass ─────────────────────────────────────────────────

/// Post-encoding pass: set BRA bits\[31:24\] to the convergence barrier ID.
///
/// Algorithm:
/// 1. Scan for BSSY instructions → record (barrier_id, bssy_addr, target_addr)
/// 2. For each BRA in the encoded bytes, check if it falls inside a BSSY region
/// 3. If so, patch byte at offset+3 (bits\[31:24\]) with the barrier number
///
/// A BRA at address A is "inside" a BSSY region if bssy_addr < A < target_addr.
/// Handles nesting: innermost BSSY wins (highest start address).
pub fn apply_convergence_barriers(code_bytes: &mut [u8], insns: &[Instruction]) {
    struct BssyRegion { barrier: u8, start: u32, end: u32 }

    let mut regions: Vec<BssyRegion> = Vec::new();
    for insn in insns {
        if insn.opcode != "BSSY" { continue; }
        let barrier = insn.operands.iter().find_map(|op| {
            if let Operand::Barrier(b) = op { Some(*b) } else { None }
        });
        let target = insn.operands.iter().find_map(|op| {
            if let Operand::BranchTarget(t) = op { Some(*t) } else { None }
        });
        if let (Some(b), Some(t)) = (barrier, target) {
            regions.push(BssyRegion { barrier: b, start: insn.addr, end: t });
        }
    }

    if regions.is_empty() { return; }

    for insn in insns {
        if !matches!(insn.opcode.as_str(), "BRA" | "JMP" | "CALL") { continue; }
        let addr = insn.addr;
        // Find innermost enclosing BSSY region
        let best = regions.iter()
            .filter(|r| addr > r.start && addr < r.end)
            .max_by_key(|r| r.start);
        if let Some(region) = best {
            let off = addr as usize;
            if off + 3 < code_bytes.len() {
                code_bytes[off + 3] = region.barrier;
            }
        }
    }
}

#[cfg(test)]
mod bug102_tests {
    //! White-box pins for the BUG-102 batchability classes used by the
    //! RECYCLE audit: async write-back producer classes (the ones vendors
    //! batch on one shared barrier) stay quiet; everything else re-arms
    //! loudly.
    use super::*;

    #[test]
    fn batchable_classes_match_certified_batches() {
        // Classes OBSERVED batched on the silicon-EXACT rt98 publish text.
        for op in ["S2R", "S2UR", "LDC", "LDCU", "LDG", "SHFL", "LDS", "LDL", "LDSM", "LDGSTS"] {
            assert!(hazard_recycle_batchable(op), "{op} must be batchable");
        }
        // Classes without async scoreboard write-back (stray W-tag case) and
        // the deliberately loud REDUX (allocator no-batch, no corpus evidence).
        for op in ["IMAD", "IADD3", "MOV", "UIMAD", "MUFU", "F2I", "POPC", "ISETP", "STG", "STS", "REDUX", "EXIT"] {
            assert!(!hazard_recycle_batchable(op), "{op} must warn on re-arm");
        }
    }
}

#[cfg(test)]
mod bug108_tests {
    //! White-box pins for the BUG-108 span halves: the uniform-domain
    //! UIMAD.WIDE UR-pair spans are invisible in the default pipeline
    //! (the producer-side stall floor swamps the observable effect), so
    //! they are pinned here directly on dest_regs/src_regs.
    use super::*;

    fn first_insn(body: &str) -> Instruction {
        let src = format!(".entry t\n    .param u64 io\n{body}    EXIT ;\n");
        let f = crate::sass_file::parse_sass_file_str_strict(&src).unwrap();
        f.kernels[0].instructions[0].clone()
    }

    #[test]
    fn uimad_wide_dest_ur_pair() {
        let i = first_insn("    UIMAD.WIDE.U32 UR10, UR20, 0x5, UR22 ;\n");
        let d = dest_regs(&i);
        assert!(d.contains(&(true, 10)), "dest pair lo UR10 missing: {d:?}");
        assert!(d.contains(&(true, 11)), "dest pair hi (UR11) missing: {d:?}");
    }

    #[test]
    fn uimad_wide_addend_ur_pair_not_multiplicand() {
        let i = first_insn("    UIMAD.WIDE.U32 UR10, UR20, 0x5, UR22 ;\n");
        let s = src_regs(&i);
        assert!(s.contains(&(true, 22)) && s.contains(&(true, 23)),
            "64-bit addend must register as UR pair (UR22/UR23): {s:?}");
        assert!(!s.contains(&(true, 21)),
            "A multiplicand is 32-bit: UR21 must NOT be spanned: {s:?}");
    }

    #[test]
    fn vector_wide_dest_pair_unchanged() {
        let i = first_insn("    IMAD.WIDE.U32.X R212, P0, R233, 0x3d1, R232, P6 ;\n");
        let d = dest_regs(&i);
        assert!(d.contains(&(false, 212)) && d.contains(&(false, 213)),
            "vector WIDE dest pair pre-existing span must hold: {d:?}");
    }

    #[test]
    fn imad_wide_never_needs_write_bar() {
        let tab = crate::table::IsaTable::load(std::path::Path::new("tables/sm120.json")).unwrap();
        let i = first_insn("    IMAD.WIDE.U32.X R212, P0, R233, 0x3d1, R232, P6 ;\n");
        assert!(!insn_needs_write_bar(&i, Some(&tab), false),
            "imad_wide class must not force a scoreboard barrier (fixed-latency ALU)");
        assert!(!insn_needs_write_bar(&i, Some(&tab), true),
            "same under sched2");
    }
}

#[cfg(test)]
mod bug170_opex1_unit {
    //! White-box matrix for the TABLES_opex_1 law on (U)PLOP3 (BUG-170):
    //! legal index set = 0x00..=0x0F | 0x11..=0x1B; repair = stall 0 -> 1
    //! beside yield, stall >= 12 drops yield and keeps its stall. Bars, wait
    //! mask and already-legal pairs are bit-exact untouched; non-LOP3 ops and
    //! hand-scheduled words are out of scope by contract.
    use super::*;

    fn cc(stall: u8, yield_flag: bool) -> crate::ir::ControlCode {
        crate::ir::ControlCode {
            stall,
            yield_flag,
            write_bar: 3,
            read_bar: 5,
            wait_mask: 0b10101,
        }
    }

    fn low5(c: &crate::ir::ControlCode) -> u8 {
        (c.stall & 0xF) | ((c.yield_flag as u8) << 4)
    }

    #[test]
    fn law_set_boundary() {
        for s in 0u8..=15 {
            assert!(matches!(s | 0x10, 0x11..=0x1B) == (1..=11).contains(&s),
                "yield legality must hold exactly for stall 1..=11 (s={s})");
        }
    }

    #[test]
    fn repair_matrix() {
        // (0, Y) -> (1, Y): delay minimum is the dominant vendor yield form 0x11.
        let mut c = cc(0, true);
        assert!(opex1_lop3_legalize("UPLOP3", &mut c));
        assert_eq!((c.stall, c.yield_flag), (1, true));
        // (12..=15, Y) -> (s, no-Y): delay preserved, vendor 0x0C/0x0F shape.
        for s in 12u8..=15 {
            let mut c = cc(s, true);
            assert!(opex1_lop3_legalize("PLOP3", &mut c));
            assert_eq!((c.stall, c.yield_flag), (s, false));
            assert_eq!((c.write_bar, c.read_bar, c.wait_mask), (3, 5, 0b10101));
        }
        // Already-legal pairs are untouched (both arms).
        for s in [1u8, 2, 5, 10, 11] {
            let mut c = cc(s, true);
            assert!(!opex1_lop3_legalize("UPLOP3", &mut c));
            assert_eq!(low5(&c), s | 0x10);
        }
        for s in [0u8, 1, 9, 12, 15] {
            let mut c = cc(s, false);
            assert!(!opex1_lop3_legalize("UPLOP3", &mut c));
            assert_eq!(low5(&c), s);
        }
        // Scope: sibling uniform-LOP3 and pred writers are NOT the opex_1 class.
        for op in ["ULOP3", "UISETP", "ISETP", "LOP3", "QMMA"] {
            let mut c = cc(13, true);
            assert!(!opex1_lop3_legalize(op, &mut c), "{op} must be out of scope");
            assert_eq!((c.stall, c.yield_flag), (13, true));
        }
    }
}

#[cfg(test)]
mod sync_class_symmetry_tests {
    use super::*;

    #[test]
    fn ulop3_trailing_upred_default_path_symmetry() {
        assert!(
            !crate::sync_class::enabled(),
            "lib unit tests run with CUBIT_SYNC_CLASSES disabled"
        );
        // Under canonical BUG-045 ULOP3 encoding across all four Blackwell targets,
        // trailing UP on ULOP3_UR_UR_UR_UR_II_UP is always a source (UPin at [90:87]),
        // never a destination, on both the default path and CUBIT_SYNC_CLASSES=1.
        let src = ".entry t\n    .param u64 io\n    ULOP3.LUT UR6, UR10, UR6, UR7, 0xb8, UP4 ;\n    EXIT ;\n";
        let insn = crate::sass_file::parse_sass_file_str_strict(src)
            .unwrap()
            .kernels[0]
            .instructions[0]
            .clone();
        let defs = dest_regs_plain(&insn);
        let uses = src_regs_plain(&insn);
        assert!(
            !defs.contains(&(true, UPRED_KEY + 4)),
            "trailing UP4 is UPin (source), never a dest: {defs:?}"
        );
        assert!(
            uses.contains(&(true, UPRED_KEY + 4)),
            "trailing UP4 must stay in src_regs_plain: {uses:?}"
        );
    }

    #[test]
    fn ldl_cross_cacheline_batch_never_recycles_stale() {
        // Exact spill-reload pattern from Triton `causal_conv1d_bwd_kernel` under `.maxnreg 240`:
        // consecutive `LDL.LU` loads jumping across `>= 0x80` stack offsets (`0xd8 -> 0x04 -> 0xf4`
        // and `0x10 -> 0xf0`) violate pairwise `same_completion_class` and MUST NOT share a write
        // barrier without draining, under BOTH `schedule_with_config` and `reallocate_barriers_with_config`.
        let src = ".entry ldl_spill_test\n\
            .param u64 io\n\
            LDL.LU R226, [R1+0x10] ;\n\
            LDL.LU R209, [R1+0xf0] ;\n\
            LDL.LU R235, [R1+0xd8] ;\n\
            LDL.LU R216, [R1+0xc8] ;\n\
            LDL.LU R211, [R1+0xb4] ;\n\
            LDL.LU R224, [R1+0xa0] ;\n\
            LDL.LU R225, [R1+0x4] ;\n\
            LDL.LU R234, [R1+0xf4] ;\n\
            LDL.LU R222, [R1+0xe0] ;\n\
            FFMA R39, R110, R14, R226 ;\n\
            FFMA R130, R130, R24, R209 ;\n\
            FFMA R150, R26, R150, R235 ;\n\
            FFMA R151, R27, R151, R216 ;\n\
            FFMA R148, R108, R148, R211 ;\n\
            FFMA R146, R110, R146, R225 ;\n\
            FFMA R149, R109, R149, R224 ;\n\
            FFMA R56, R42, R24, R234 ;\n\
            FFMA R41, R41, R25, R222 ;\n\
            EXIT ;\n";
        let base_insns = crate::sass_file::parse_sass_file_str_strict(src)
            .unwrap()
            .kernels[0]
            .instructions
            .clone();

        let cfg = SchedPassConfig {
            sched2: true,
            dep_legaliser_follows: true,
            sync_classes: true,
        };

        // 1. `schedule_with_config` alone (fallback path in SFI) must emit 0 `recycle-stale`!
        let mut insns1 = base_insns.clone();
        schedule_with_config(&mut insns1, None, cfg);
        let flow1 = crate::sb_flow::walk(&insns1, None, false);
        assert_eq!(
            flow1.count("recycle-stale"),
            0,
            "schedule_with_config produced recycle-stale on cross-line LDL.LU: {:?}",
            flow1.findings
        );
        assert_eq!(flow1.count("raw"), 0);

        // 2. `schedule_with_config` + `reallocate_barriers_with_config` must emit 0 with
        //    BOTH `sync_classes: true` and `sync_classes: false` (unconditional pairwise check
        //    in `reallocate_barriers_in`).
        let mut insns2 = base_insns.clone();
        schedule_with_config(&mut insns2, None, cfg);
        reallocate_barriers_with_config(&mut insns2, None, true);
        let flow2 = crate::sb_flow::walk(&insns2, None, false);
        assert_eq!(
            flow2.count("recycle-stale"),
            0,
            "reallocate_barriers_with_config(sync=true) produced recycle-stale on cross-line LDL.LU: {:?}",
            flow2.findings
        );
        assert_eq!(flow2.count("raw"), 0);

        let mut insns3 = base_insns;
        let cfg_legacy = SchedPassConfig {
            sched2: true,
            dep_legaliser_follows: true,
            sync_classes: false,
        };
        schedule_with_config(&mut insns3, None, cfg_legacy);
        reallocate_barriers_with_config(&mut insns3, None, false);
        let flow3 = crate::sb_flow::walk(&insns3, None, false);
        assert_eq!(
            flow3.count("recycle-stale"),
            0,
            "reallocate_barriers_with_config(sync=false) produced recycle-stale on cross-line LDL.LU: {:?}",
            flow3.findings
        );
        assert_eq!(flow3.count("raw"), 0);
    }

    #[test]
    fn cr21_post_wait_drained_phase_a_rb_antialias_exact_and_sound() {
        // Exact `@2628 [R1:W2] MUFU.RCP -> @2631 [W1] LDS R77 -> @2633 [B-1----] MOV R40 ->
        // ... -> IADD3 R60, R77` pattern where `SB0` is free over `[MUFU..MOV R40]` while
        // `SB2..SB5` are occupied. Phase A MUST move `MUFU.RCP :R1 -> :R0`, shift `LDS R77`'s
        // `B1` wait from `MOV R40` straight to `IADD3 R60, R77`, and leave 0 RAW / 0 WAR.
        let src = ".entry rb_aa_unit\n\
            [B------:R1:W2:Y:S01] MUFU.RCP R41, R40 ;\n\
            [B------:R-:W1:Y:S02] LDS R77, [R20+0x40] ;\n\
            [B-1----:R-:W-:Y:S01] MOV R40, 0x40000000 ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x1, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x2, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x3, RZ ;\n\
            [B--2---:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, R41, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, R77, R40 ;\n\
            [B------:R-:W-:Y:S05] EXIT ;\n";
        let mut insns = crate::sass_file::parse_sass_file_str_strict(src)
            .unwrap()
            .kernels[0]
            .instructions
            .clone();
        for ins in &mut insns {
            ins.hand_sched = false;
        }
        let c = crate::cfg_flow::Cfg::build(&insns);
        let rk = |u: bool, r: u16| if u { r | 0x8000 } else { r };
        let reads: Vec<Vec<u16>> = insns
            .iter()
            .map(|i| src_regs_plain(i).into_iter().map(|(u, r)| rk(u, r)).collect())
            .collect();
        let writes: Vec<Vec<u16>> = insns
            .iter()
            .map(|i| dest_regs_plain(i).into_iter().map(|(u, r)| rk(u, r)).collect())
            .collect();
        let guarded = vec![false; insns.len()];
        let can_wait = vec![true; insns.len()];
        let ltop = vec![usize::MAX; insns.len()];
        let dram_loops = std::collections::HashSet::new();

        apply_post_wait_drained_cr17_r3(
            &mut insns,
            None,
            &PostR3Ctx {
                cfg: &c,
                reads: &reads,
                writes: &writes,
                guarded: &guarded,
                can_wait: &can_wait,
                ltop: &ltop,
                dram_loops: &dram_loops,
                depbar_res: 0,
                full_post_r3: true,
            },
        );

        assert_eq!(insns[0].ctrl.read_bar, 0, "MUFU.RCP :R1 must relocate to free SB0");
        assert_eq!(insns[1].ctrl.write_bar, 1, "LDS R77 keeps :W1");
        assert_eq!(
            insns[2].ctrl.wait_mask,
            1 << 0,
            "MOV R40 must wait ONLY R0 (not prematurely drain LDS R77 W1!)"
        );
        assert_ne!(
            insns[7].ctrl.wait_mask & (1 << 1),
            0,
            "IADD3 R60, R77 must receive shifted W1 wait"
        );
        let flow = crate::sb_flow::walk(&insns, None, false);
        assert_eq!(flow.count("raw"), 0, "0 RAW: {:?}", flow.findings);
        assert_eq!(flow.count("war"), 0, "0 WAR: {:?}", flow.findings);

        // Soundness guard: if an earlier `LDS R76` on `W1` is also pending at `MOV R40`,
        // Phase A may move `MUFU :R1 -> :R0` ONLY while keeping `B1` at `MOV R40` (or moving
        // `LDS R77` safely), NEVER dropping `LDS R76`'s wait (`0` RAW / `0` WAR)!
        let src_other = ".entry rb_aa_other_setter\n\
            [B------:R-:W1:Y:S01] LDS R76, [R20+0x00] ;\n\
            [B------:R1:W2:Y:S01] MUFU.RCP R41, R40 ;\n\
            [B------:R-:W1:Y:S02] LDS R77, [R20+0x40] ;\n\
            [B-1----:R-:W-:Y:S01] IADD3 R40, PT, PT, R76, 0x1, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x2, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x3, RZ ;\n\
            [B--2---:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, R41, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, R77, R40 ;\n\
            [B------:R-:W-:Y:S05] EXIT ;\n";
        let mut insns2 = crate::sass_file::parse_sass_file_str_strict(src_other)
            .unwrap()
            .kernels[0]
            .instructions
            .clone();
        for ins in &mut insns2 {
            ins.hand_sched = false;
        }
        let c2 = crate::cfg_flow::Cfg::build(&insns2);
        let reads2: Vec<Vec<u16>> = insns2
            .iter()
            .map(|i| src_regs_plain(i).into_iter().map(|(u, r)| rk(u, r)).collect())
            .collect();
        let writes2: Vec<Vec<u16>> = insns2
            .iter()
            .map(|i| dest_regs_plain(i).into_iter().map(|(u, r)| rk(u, r)).collect())
            .collect();
        let guarded2 = vec![false; insns2.len()];
        let can_wait2 = vec![true; insns2.len()];
        let ltop2 = vec![usize::MAX; insns2.len()];
        apply_post_wait_drained_cr17_r3(
            &mut insns2,
            None,
            &PostR3Ctx {
                cfg: &c2,
                reads: &reads2,
                writes: &writes2,
                guarded: &guarded2,
                can_wait: &can_wait2,
                ltop: &ltop2,
                dram_loops: &dram_loops,
                depbar_res: 0,
                full_post_r3: true,
            },
        );
        assert_ne!(
            insns2[3].ctrl.wait_mask & (1 << 1),
            0,
            "earlier LDS R76 consumer MUST retain B1"
        );
        let flow2 = crate::sb_flow::walk(&insns2, None, false);
        assert_eq!(flow2.count("raw"), 0, "0 RAW: {:?}", flow2.findings);
        assert_eq!(flow2.count("war"), 0, "0 WAR: {:?}", flow2.findings);
    }

    #[test]
    fn cr21_post_wait_drained_phase_a_self_rb_eq_wb_never_breaks_war() {
        // Defect #2 regression guard: when `insns[i]` itself carries `[R1:W1]` (self `read_bar ==
        // old_b`), Phase A `sole_on_old` MUST NOT drop `B1` from `MOV R20` (1-cycle WAR even under
        // default `sb_flow::walk(..., false)`!).
        let src = ".entry self_rb_eq_wb\n\
            [B------:R1:W2:Y:S01] MUFU.RCP R41, R40 ;\n\
            [B------:R1:W1:Y:S01] LDS R77, [R20+0x40] ;\n\
            [B-1----:R-:W-:Y:S01] MOV R20, 0x100 ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x1, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x2, RZ ;\n\
            [B--2---:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, R41, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, R77, R20 ;\n\
            [B------:R-:W-:Y:S05] EXIT ;\n";
        let mut insns = crate::sass_file::parse_sass_file_str_strict(src)
            .unwrap()
            .kernels[0]
            .instructions
            .clone();
        for ins in &mut insns {
            ins.hand_sched = false;
        }
        let c = crate::cfg_flow::Cfg::build(&insns);
        let rk = |u: bool, r: u16| ((u as u16) << 9) | r;
        let reads: Vec<Vec<u16>> = insns
            .iter()
            .map(|i| src_regs_plain(i).into_iter().map(|(u, r)| rk(u, r)).collect())
            .collect();
        let writes: Vec<Vec<u16>> = insns
            .iter()
            .map(|i| dest_regs_plain(i).into_iter().map(|(u, r)| rk(u, r)).collect())
            .collect();
        let guarded = vec![false; insns.len()];
        let can_wait = vec![true; insns.len()];
        let ltop = vec![usize::MAX; insns.len()];
        let dram_loops = std::collections::HashSet::new();

        let before = crate::sb_flow::walk(&insns, None, false);
        assert_eq!((before.count("raw"), before.count("war")), (0, 0));

        apply_post_wait_drained_cr17_r3(
            &mut insns,
            None,
            &PostR3Ctx {
                cfg: &c,
                reads: &reads,
                writes: &writes,
                guarded: &guarded,
                can_wait: &can_wait,
                ltop: &ltop,
                dram_loops: &dram_loops,
                depbar_res: 0,
                full_post_r3: true,
            },
        );

        assert_ne!(
            insns[2].ctrl.wait_mask & (1 << 1),
            0,
            "MOV R20 MUST retain B1 for LDS R77's own R1"
        );
        let flow_def = crate::sb_flow::walk(&insns, None, false);
        assert_eq!(flow_def.count("raw"), 0, "default RAW: {:?}", flow_def.findings);
        assert_eq!(flow_def.count("war"), 0, "default WAR: {:?}", flow_def.findings);
        let flow_rb = crate::sb_flow::walk(&insns, None, true);
        assert_eq!(flow_rb.count("raw"), 0, "rbprobe RAW: {:?}", flow_rb.findings);
        assert_eq!(flow_rb.count("war"), 0, "rbprobe WAR: {:?}", flow_rb.findings);
    }

    #[test]
    fn cr21_post_wait_drained_phase_a_6sb_tail_share_and_bare_cover() {
        // Exact 6-SB saturated `@2628 [R1:W5] MUFU -> @2631 [W1] LDS R77` shape with a preceding
        // bare (`W-`) `LDS R81`, same-pipe `LDS R85 [W4]` drained at `w_sb` (and `W4` reused right
        // after `w_sb`!), and 0/6 free SBs over `[MUFU..FMNMX R83]`:
        // Phase A tail-sharing MUST move `LDS R77` onto `W4` (respecting `bare_lds_cover_limit` and
        // `k..target_w` span), lengthening flight from 2 -> >= 14 cy with 0 RAW / 0 WAR!
        let src = ".entry pa_6sb_tail_share\n\
            [B------:R-:W2:Y:S01] LDS R164, [R48+0x10] ;\n\
            [B------:R-:W3:Y:S01] LDS R165, [R48+0x20] ;\n\
            [B------:R-:W4:Y:S01] LDS R85, [R48+0x30] ;\n\
            [B------:R-:W0:Y:S01] MUFU.RCP R150, R150 ;\n\
            [B------:R-:W-:Y:S01] LDS R81, [R48+0x40] ;\n\
            [B------:R1:W5:Y:S01] MUFU.RCP R78, R83 ;\n\
            [B------:R-:W1:Y:S01] LDS R77, [R48+0x50] ;\n\
            [B-1----:R-:W-:Y:S01] FMNMX.FTZ R83, R80, -448, !PT ;\n\
            [B0-----:R-:W-:Y:S04] FMUL.FTZ R76, R76, R150 ;\n\
            [B-----5:R-:W-:Y:S04] FMUL.FTZ R50, R50, R78 ;\n\
            [B--2---:R-:W2:Y:S04] MUFU.RCP R61, R164 ;\n\
            [B---3--:R-:W0:Y:S04] MUFU.RCP R62, R165 ;\n\
            [B----4-:R-:W3:Y:S04] MUFU.RCP R74, R85 ;\n\
            [B------:R-:W4:Y:S04] MUFU.RCP R47, R77 ;\n\
            [B--2---:R-:W-:Y:S04] FMUL.FTZ R68, R68, R61 ;\n\
            [B0--34-:R-:W-:Y:S04] IADD3 R60, PT, PT, R47, R81, R62 ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, R74, R68 ;\n\
            [B------:R-:W-:Y:S05] EXIT ;\n";
        let mut insns = crate::sass_file::parse_sass_file_str_strict(src)
            .unwrap()
            .kernels[0]
            .instructions
            .clone();
        for ins in &mut insns {
            ins.hand_sched = false;
        }
        let c = crate::cfg_flow::Cfg::build(&insns);
        let rk = |u: bool, r: u16| ((u as u16) << 9) | r;
        let reads: Vec<Vec<u16>> = insns
            .iter()
            .map(|i| src_regs_plain(i).into_iter().map(|(u, r)| rk(u, r)).collect())
            .collect();
        let writes: Vec<Vec<u16>> = insns
            .iter()
            .map(|i| dest_regs_plain(i).into_iter().map(|(u, r)| rk(u, r)).collect())
            .collect();
        let guarded = vec![false; insns.len()];
        let can_wait = vec![true; insns.len()];
        let ltop = vec![usize::MAX; insns.len()];
        let dram_loops = std::collections::HashSet::new();

        apply_post_wait_drained_cr17_r3(
            &mut insns,
            None,
            &PostR3Ctx {
                cfg: &c,
                reads: &reads,
                writes: &writes,
                guarded: &guarded,
                can_wait: &can_wait,
                ltop: &ltop,
                dram_loops: &dram_loops,
                depbar_res: 0,
                full_post_r3: true,
            },
        );

        assert_eq!(
            insns[6].ctrl.write_bar, 4,
            "6-SB Phase A tail-share MUST move LDS R77 onto same-pipe W4 (@12 MUFU.RCP R74, R85)"
        );
        assert_ne!(
            insns[7].ctrl.wait_mask & (1 << 1),
            0,
            "FMNMX R83 MUST retain B1 for MUFU :R1"
        );
        let flow_rb = crate::sb_flow::walk(&insns, None, true);
        assert_eq!(flow_rb.count("raw"), 0, "0 RAW: {:?}", flow_rb.findings);
        assert_eq!(flow_rb.count("war"), 0, "0 WAR: {:?}", flow_rb.findings);

        // Negative WAR guard: if `R49` (address of `R-` `LDS R77`) is overwritten before `w_sb`,
        // Phase A tail-sharing MUST refuse so `RBPROBE=1` remains 0 broken WAR!
        let src_war = src
            .replace("LDS R77, [R48+0x50] ;", "LDS R77, [R49+0x50] ;")
            .replace(
                "[B0-----:R-:W-:Y:S04] FMUL.FTZ R76, R76, R150 ;",
                "[B0-----:R-:W-:Y:S04] MOV R49, 0x200 ;",
            );
        let mut insns_w = crate::sass_file::parse_sass_file_str_strict(&src_war)
            .unwrap()
            .kernels[0]
            .instructions
            .clone();
        for ins in &mut insns_w {
            ins.hand_sched = false;
        }
        let cw = crate::cfg_flow::Cfg::build(&insns_w);
        let rw: Vec<Vec<u16>> = insns_w
            .iter()
            .map(|i| src_regs_plain(i).into_iter().map(|(u, r)| rk(u, r)).collect())
            .collect();
        let ww: Vec<Vec<u16>> = insns_w
            .iter()
            .map(|i| dest_regs_plain(i).into_iter().map(|(u, r)| rk(u, r)).collect())
            .collect();
        apply_post_wait_drained_cr17_r3(
            &mut insns_w,
            None,
            &PostR3Ctx {
                cfg: &cw,
                reads: &rw,
                writes: &ww,
                guarded: &guarded,
                can_wait: &can_wait,
                ltop: &ltop,
                dram_loops: &dram_loops,
                depbar_res: 0,
                full_post_r3: true,
            },
        );
        assert_eq!(
            insns_w[6].ctrl.write_bar, 1,
            "war_safe_to_defer MUST block tail-sharing R- LDS R77 past MOV R48"
        );
        let flow_w = crate::sb_flow::walk(&insns_w, None, true);
        assert_eq!(flow_w.count("raw"), 0, "0 RAW: {:?}", flow_w.findings);
        assert_eq!(flow_w.count("war"), 0, "0 WAR: {:?}", flow_w.findings);
    }

    #[test]
    fn cr21_post_wait_drained_surplus_sb_reclamation_and_short_tail_share() {
        // Exact 6-SB saturated `loop3` shape (`@2525..@2562`):
        // - `LDS R44..R47` all start on `W1 -> MUFU R153` (`< 32 cy` on `R46`/`R47`)
        // - `LDS R147 [W2]` -> late, `LDS R152 [W4]` -> late (`>= 36 cy` even for `R150`)
        // - `MUFU R153 [B1:R0:W3]`, `LDS R150 [W1]` (surplus pure-LDS on `old_b=1`),
        //   `MUFU R154 [R0:W5]` (short single-setter on `SB5`)
        // Surplus-SB reclamation merges `LDS R150` `W1 -> W4`, slides `MUFU R154` `W5 -> W1`
        // (empty `SB1`, `0` recycle), and frees `SB5` for `LDS R47` + short-flight `LDS R46`!
        let src = ".entry loop3_reclaim\n\
            [B------:R-:W1:Y:S04] LDS R44, [R48+0x00] ;\n\
            [B------:R-:W1:Y:S04] LDS R45, [R48+0x20] ;\n\
            [B------:R-:W1:Y:S04] LDS R46, [R48+0x40] ;\n\
            [B------:R-:W1:Y:S04] LDS R47, [R48+0x60] ;\n\
            [B------:R-:W2:Y:S04] LDS R147, [R48+0xa0] ;\n\
            [B------:R-:W4:Y:S04] LDS R152, [R48+0xc0] ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0xa, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0xb, RZ ;\n\
            [B-1----:R0:W3:Y:S03] MUFU.RCP R153, R44 ;\n\
            [B------:R-:W1:Y:S04] LDS R150, [R48+0xe0] ;\n\
            [B------:R0:W5:Y:S03] MUFU.RCP R154, R45 ;\n\
            [B0-----:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x1, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0xc, RZ ;\n\
            [B------:R0:W2:Y:S04] MUFU.RCP R155, R46 ;\n\
            [B---3--:R-:W-:Y:S04] FMUL.FTZ R82, R82, R153 ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x2, RZ ;\n\
            [B------:R-:W3:Y:S04] MUFU.RCP R156, R47 ;\n\
            [B0-----:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x3, RZ ;\n\
            [B-----5:R-:W-:Y:S04] FMUL.FTZ R142, R142, R154 ;\n\
            [B--2---:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, R147, R155 ;\n\
            [B---3--:R-:W-:Y:S04] FMUL.FTZ R85, R85, R156 ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x4, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x5, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x6, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x7, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x8, RZ ;\n\
            [B----4-:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, R152, RZ ;\n\
            [B-1----:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, R150, RZ ;\n\
            [B------:R-:W-:Y:S05] EXIT ;\n";
        let mut insns = crate::sass_file::parse_sass_file_str_strict(src)
            .unwrap()
            .kernels[0]
            .instructions
            .clone();
        for ins in &mut insns {
            ins.hand_sched = false;
        }
        let c = crate::cfg_flow::Cfg::build(&insns);
        let rk = |u: bool, r: u16| ((u as u16) << 9) | r;
        let reads: Vec<Vec<u16>> = insns
            .iter()
            .map(|i| src_regs_plain(i).into_iter().map(|(u, r)| rk(u, r)).collect())
            .collect();
        let writes: Vec<Vec<u16>> = insns
            .iter()
            .map(|i| dest_regs_plain(i).into_iter().map(|(u, r)| rk(u, r)).collect())
            .collect();
        let guarded = vec![false; insns.len()];
        let can_wait = vec![true; insns.len()];
        let ltop = vec![usize::MAX; insns.len()];
        let dram_loops = std::collections::HashSet::new();

        apply_post_wait_drained_cr17_r3(
            &mut insns,
            None,
            &PostR3Ctx {
                cfg: &c,
                reads: &reads,
                writes: &writes,
                guarded: &guarded,
                can_wait: &can_wait,
                ltop: &ltop,
                dram_loops: &dram_loops,
                depbar_res: 0,
                full_post_r3: true,
            },
        );

        assert_eq!(insns[2].ctrl.write_bar, 5, "LDS R46 must debatch onto reclaimed SB5");
        assert_eq!(insns[3].ctrl.write_bar, 5, "LDS R47 must debatch onto reclaimed SB5");
        assert_eq!(insns[9].ctrl.write_bar, 4, "surplus LDS R150 must merge onto pure-LDS W4");
        assert_eq!(insns[10].ctrl.write_bar, 1, "MUFU R154 must slide cleanly onto empty SB1");
        assert_ne!(
            insns[13].ctrl.wait_mask & (1 << 5),
            0,
            "MUFU R155 must wait SB5 for LDS R46/R47"
        );
        let flow_def = crate::sb_flow::walk(&insns, None, false);
        assert_eq!(flow_def.count("raw"), 0, "0 RAW: {:?}", flow_def.findings);
        assert_eq!(flow_def.count("war"), 0, "0 WAR: {:?}", flow_def.findings);
        let flow_rb = crate::sb_flow::walk(&insns, None, true);
        assert_eq!(flow_rb.count("raw"), 0, "0 RAW rb: {:?}", flow_rb.findings);
        assert_eq!(flow_rb.count("war"), 0, "0 WAR rb: {:?}", flow_rb.findings);
    }

    #[test]
    fn cr22_bare_lds_cover_limit_intervening_late_lds_never_exposes_bare_raw() {
        // Synthetic unit edge case: `[W- LDS R40, W2 LDS R41 (waited late), W1 LDS R42 (waited early)]`
        // where `R40` is read right behind `W1`'s early wait while `R41` and `R42` are read late.
        // An unconditional early `break` at `W2 LDS R41` misses bare `R40` and lets `W1 LDS R42`
        // defer past `R40`'s reader -> exposing bare `R40` to RAW.
        let src = ".entry bare_lds_late_intervening\n\
            [B------:R-:W-:Y:S04] LDS R40, [R48+0x00] ;\n\
            [B------:R-:W2:Y:S04] LDS R41, [R48+0x10] ;\n\
            [B------:R-:W1:Y:S04] LDS R42, [R48+0x20] ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x1, RZ ;\n\
            [B-1----:R-:W-:Y:S04] IADD3 R61, PT, PT, R40, 0x1, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x2, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x3, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x4, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x5, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x6, RZ ;\n\
            [B--2---:R-:W-:Y:S04] IADD3 R62, PT, PT, R41, R42, RZ ;\n\
            [B------:R-:W-:Y:S05] EXIT ;\n";
        let mut insns = crate::sass_file::parse_sass_file_str_strict(src)
            .unwrap()
            .kernels[0]
            .instructions
            .clone();
        for ins in &mut insns {
            ins.hand_sched = false;
        }
        let c = crate::cfg_flow::Cfg::build(&insns);
        let rk = |u: bool, r: u16| ((u as u16) << 9) | r;
        let reads: Vec<Vec<u16>> = insns
            .iter()
            .map(|i| src_regs_plain(i).into_iter().map(|(u, r)| rk(u, r)).collect())
            .collect();
        let writes: Vec<Vec<u16>> = insns
            .iter()
            .map(|i| dest_regs_plain(i).into_iter().map(|(u, r)| rk(u, r)).collect())
            .collect();
        let guarded = vec![false; insns.len()];
        let can_wait = vec![true; insns.len()];
        let ltop = vec![usize::MAX; insns.len()];
        let dram_loops = std::collections::HashSet::new();

        apply_post_wait_drained_cr17_r3(
            &mut insns,
            None,
            &PostR3Ctx {
                cfg: &c,
                reads: &reads,
                writes: &writes,
                guarded: &guarded,
                can_wait: &can_wait,
                ltop: &ltop,
                dram_loops: &dram_loops,
                depbar_res: 0,
                full_post_r3: true,
            },
        );
        let flow = crate::sb_flow::walk(&insns, None, true);
        assert_eq!(flow.count("raw"), 0, "bare LDS R40 must stay covered (0 RAW): {:?}", flow.findings);
        assert_eq!(flow.count("war"), 0, "0 WAR: {:?}", flow.findings);
        assert_eq!(flow.count("recycle-stale"), 0, "0 recycle-stale: {:?}", flow.findings);
    }

    #[test]
    fn cr22_phase_b_surplus_sb_reclamation_guards_w_idx_write_bar_against_recycle_stale() {
        // Synthetic unit edge case: `w_idx` (`MUFU.RCP R153 [B1:R0:W1]`) both waits `SB1` AND
        // re-arms `W1` on the same word. Phase B surplus-SB reclamation must NOT slide `MUFU R154`
        // onto `SB1` while `w_idx` owns `W1` (would create synthetic `recycle-stale`).
        let src = ".entry loop3_w_idx_rearms_s_sb\n\
            [B------:R-:W1:Y:S04] LDS R44, [R48+0x00] ;\n\
            [B------:R-:W1:Y:S04] LDS R45, [R48+0x20] ;\n\
            [B------:R-:W1:Y:S04] LDS R46, [R48+0x40] ;\n\
            [B------:R-:W1:Y:S04] LDS R47, [R48+0x60] ;\n\
            [B------:R-:W2:Y:S04] LDS R147, [R48+0xa0] ;\n\
            [B------:R-:W4:Y:S04] LDS R152, [R48+0xc0] ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0xa, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0xb, RZ ;\n\
            [B-1----:R0:W1:Y:S03] MUFU.RCP R153, R44 ;\n\
            [B------:R-:W1:Y:S04] LDS R150, [R48+0xe0] ;\n\
            [B------:R0:W5:Y:S03] MUFU.RCP R154, R45 ;\n\
            [B0-----:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x1, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0xc, RZ ;\n\
            [B------:R0:W2:Y:S04] MUFU.RCP R155, R46 ;\n\
            [B-1----:R-:W-:Y:S04] FMUL.FTZ R82, R82, R153 ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x2, RZ ;\n\
            [B------:R0:W3:Y:S04] MUFU.RCP R156, R47 ;\n\
            [B0-----:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x3, RZ ;\n\
            [B-----5:R-:W-:Y:S04] FMUL.FTZ R142, R142, R154 ;\n\
            [B--2---:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, R147, R155 ;\n\
            [B---3--:R-:W-:Y:S04] FMUL.FTZ R85, R85, R156 ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x4, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x5, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x6, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x7, RZ ;\n\
            [B------:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, 0x8, RZ ;\n\
            [B----4-:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, R152, RZ ;\n\
            [B-1----:R-:W-:Y:S04] IADD3 R60, PT, PT, R60, R150, RZ ;\n\
            [B------:R-:W-:Y:S05] EXIT ;\n";
        let mut insns = crate::sass_file::parse_sass_file_str_strict(src)
            .unwrap()
            .kernels[0]
            .instructions
            .clone();
        for ins in &mut insns {
            ins.hand_sched = false;
        }
        let c = crate::cfg_flow::Cfg::build(&insns);
        let rk = |u: bool, r: u16| ((u as u16) << 9) | r;
        let reads: Vec<Vec<u16>> = insns
            .iter()
            .map(|i| src_regs_plain(i).into_iter().map(|(u, r)| rk(u, r)).collect())
            .collect();
        let writes: Vec<Vec<u16>> = insns
            .iter()
            .map(|i| dest_regs_plain(i).into_iter().map(|(u, r)| rk(u, r)).collect())
            .collect();
        let guarded = vec![false; insns.len()];
        let can_wait = vec![true; insns.len()];
        let ltop = vec![usize::MAX; insns.len()];
        let dram_loops = std::collections::HashSet::new();

        apply_post_wait_drained_cr17_r3(
            &mut insns,
            None,
            &PostR3Ctx {
                cfg: &c,
                reads: &reads,
                writes: &writes,
                guarded: &guarded,
                can_wait: &can_wait,
                ltop: &ltop,
                dram_loops: &dram_loops,
                depbar_res: 0,
                full_post_r3: true,
            },
        );
        assert_ne!(
            insns[10].ctrl.write_bar, 1,
            "Phase B must not reclaim s_sb=1 when w_idx sets write_bar == s_sb"
        );
    }
}

struct PostR3Ctx<'a> {
    cfg: &'a crate::cfg_flow::Cfg,
    reads: &'a [Vec<u16>],
    writes: &'a [Vec<u16>],
    guarded: &'a [bool],
    can_wait: &'a [bool],
    ltop: &'a [usize],
    dram_loops: &'a std::collections::HashSet<usize>,
    depbar_res: u8,
    full_post_r3: bool,
}

/// True iff deferring `insns[k]`'s write-barrier wait from `old_b` to `target_w` introduces zero
/// WAR hazards on any late-latched operand of `insns[k]` (including `R-` loads that relied on
/// `old_b`'s earlier wait as `raw_stop`, verified under `CUBIT_VERIFY_RBPROBE=1`).
///
/// Any overwriter `u` in `(k + 1)..target_w` of a late operand of `insns[k]` is safe ONLY if
/// `insns[k]` carries an independent read barrier `rb < NUM_BARRIERS && rb != old_b` that is
/// drained by an unguarded wait (or `DEPBAR`) at or before `u`.
fn war_safe_to_defer(
    insns: &[Instruction],
    table: Option<&IsaTable>,
    k: usize,
    target_w: usize,
    writes: &[Vec<u16>],
    guarded: &[bool],
) -> bool {
    let ins = &insns[k];
    let op = ins.opcode.as_str();
    let mut late: Vec<u8> = if insn_is_store(ins, table) {
        let mut v = store_addr_gprs(ins);
        for r in store_data_gprs(ins) {
            if !v.contains(&r) {
                v.push(r);
            }
        }
        v
    } else if is_warp_mma(op) {
        mma_src_gprs(ins)
    } else if is_long_latency(op) {
        let mut v = load_addr_gprs(ins);
        for r in atom_data_gprs(ins) {
            if !v.contains(&r) {
                v.push(r);
            }
        }
        if v.is_empty() {
            let dests = dest_gprs(ins);
            for (u, r) in src_regs(ins) {
                if !u && r < 255 && !dests.contains(&(r as u8)) && !v.contains(&(r as u8)) {
                    v.push(r as u8);
                }
            }
        }
        v
    } else if insn_needs_write_bar(ins, table, true) {
        let dests = dest_gprs(ins);
        let mut v = Vec::new();
        for (u, r) in src_regs(ins) {
            if !u && r < 255 && !dests.contains(&(r as u8)) && !v.contains(&(r as u8)) {
                v.push(r as u8);
            }
        }
        v
    } else {
        Vec::new()
    };
    late.retain(|&r| r != 255);
    if late.is_empty() {
        return true;
    }
    let old_b = ins.ctrl.write_bar;
    let rb = ins.ctrl.read_bar;
    let has_safe_rb = rb < NUM_BARRIERS as u8 && rb != old_b;
    for u in (k + 1)..target_w {
        if crate::sync_class::never_executes(&insns[u]) {
            continue;
        }
        if has_safe_rb && !guarded[u] {
            let mut wm = insns[u].ctrl.wait_mask;
            if insns[u].opcode == "DEPBAR" {
                if let Some(Operand::Imm32(v)) = insns[u].operands.first() {
                    if (0..NUM_BARRIERS as i64).contains(v) {
                        wm |= 1 << *v;
                    }
                }
            }
            if (wm & (1 << rb)) != 0 {
                return true;
            }
        }
        if late.iter().any(|&r| writes[u].contains(&(r as u16))) {
            return false;
        }
    }
    true
}

/// Post-`wait_drained` `CR17-R3` (`CUBIT_LDS_DEBATCH=1`, gated `regcount >= 64`, SM120 G1 + A127):
///
/// - Phase A (`full_post_r3`): relocates short-lived `:R` barriers in `[blo..i)` that alias and
///   prematurely cut an overlapping `LDS`/`LDSM`/`MUFU` `:W` (`@2628 :R1 -> @2631 LDS :W1`),
///   shifting `old_b`'s wait straight to `real_c` when `i` is the sole remaining setter on `old_b`.
/// - Phase B: full-convergence staggered-consumer de-batching onto free SBs (`LDS`/`MUFU`, plus
///   `SHFL`/`LDC`/`LDCU` when `full_post_r3`) and strict same-pipe `LDS`/`MUFU` tail-sharing
///   fallback under 6-SB saturation (`DRAM_W`-loop `SB5` reservation, `CR16-P0b` pipe isolation,
///   and `CUBIT_LOAD_COVER` bare-SMEM protection preserved 100 %).
fn apply_post_wait_drained_cr17_r3(
    insns: &mut [Instruction],
    table: Option<&IsaTable>,
    ctx: &PostR3Ctx<'_>,
) {
    const PEND_RB: u8 = 1 << 0;
    const PEND_LDS: u8 = 1 << 1;
    const PEND_MUFU: u8 = 1 << 2;
    const PEND_OTHER_WB: u8 = 1 << 3;
    const PEND_HAND: u8 = 1 << 4;

    let n = insns.len();
    let c = ctx.cfg;
    let reads = ctx.reads;
    let writes = ctx.writes;
    let guarded = ctx.guarded;
    let can_wait = ctx.can_wait;
    let ltop = ctx.ltop;
    let dram_loops = ctx.dram_loops;
    let depbar_res = ctx.depbar_res;
    let full_post_r3 = ctx.full_post_r3;

    let mut bb_starts: Vec<usize> = vec![0];
    for k in 1..n {
        let straight_in = c.succ[k - 1].len() == 1
            && c.succ[k - 1][0] == k
            && c.pred[k].len() == 1
            && c.pred[k][0] == k - 1
            && !is_cfg_break_op(insns[k - 1].opcode.as_str());
        if !straight_in {
            bb_starts.push(k);
        }
    }
    bb_starts.push(n);

    let est_stall_r3: Vec<usize> = (0..n)
        .map(|k| {
            let base = insns[k].ctrl.stall.max(1) as usize;
            if k + 1 >= n {
                return base;
            }
            let op_k = insns[k].opcode.as_str();
            let op_next = insns[k + 1].opcode.as_str();
            let mut est = base;
            if !insn_needs_write_bar(&insns[k], table, true)
                && !writes[k].is_empty()
                && reads[k + 1].iter().any(|r| writes[k].contains(r))
            {
                let writes_pred = writes[k]
                    .iter()
                    .any(|&w| (w & 0x7fff) >= PRED_KEY && reads[k + 1].contains(&w));
                est = est.max(if writes_pred {
                    if is_control_flow(op_next) { 9 } else { 13 }
                } else {
                    4
                });
            }
            let is_mem = |op: &str| {
                matches!(
                    op,
                    "LDS" | "LDSM" | "STS" | "STSM" | "LDG" | "STG" | "LDL" | "STL" | "LD" | "ST" | "SHFL"
                )
            };
            if is_mem(op_k) && is_mem(op_next) {
                est = est.max(4);
            }
            est
        })
        .collect();

    // Post-settle cycle estimate for flight thresholds (before `settle_recycle_drains` lowers
    // pass-1 `S08` recycle drains back to table latency, raw `ctrl.stall` overstates short flights).
    let settled_cyc = |insns: &[Instruction], lo: usize, hi: usize| -> usize {
        (lo..hi)
            .map(|j| {
                let s = insns[j].ctrl.stall.max(1) as usize;
                if s >= 8 && matches!(insns[j].opcode.as_str(), "LDS" | "LDSM" | "MUFU" | "SHFL") {
                    4
                } else {
                    s
                }
            })
            .sum()
    };

    let compute_pend_detail = |insns: &[Instruction]| -> Vec<[u8; NUM_BARRIERS]> {
        let mut in_m = vec![[0u8; NUM_BARRIERS]; n];
        let mut work: Vec<usize> = (0..n).collect();
        let mut in_q = vec![true; n];
        while let Some(u) = work.pop() {
            in_q[u] = false;
            let mut m = in_m[u];
            let ins = &insns[u];
            if !crate::sync_class::never_executes(ins) {
                if !guarded[u] {
                    let mut wm = ins.ctrl.wait_mask;
                    if ins.opcode == "DEPBAR" {
                        if let Some(Operand::Imm32(v)) = ins.operands.first() {
                            if (0..NUM_BARRIERS as i64).contains(v) {
                                wm |= 1 << *v;
                            }
                        }
                    }
                    for sb in 0..NUM_BARRIERS {
                        if (wm & (1 << sb)) != 0 {
                            m[sb] = 0;
                        }
                    }
                }
                if (ins.ctrl.write_bar as usize) < NUM_BARRIERS {
                    let sb = ins.ctrl.write_bar as usize;
                    let kind_bit = match ins.opcode.as_str() {
                        "LDS" | "LDSM" => PEND_LDS,
                        "MUFU" => PEND_MUFU,
                        _ => PEND_OTHER_WB,
                    };
                    m[sb] |= kind_bit | if ins.hand_sched { PEND_HAND } else { 0 };
                }
                if (ins.ctrl.read_bar as usize) < NUM_BARRIERS {
                    let sb = ins.ctrl.read_bar as usize;
                    m[sb] |= PEND_RB | if ins.hand_sched { PEND_HAND } else { 0 };
                }
            }
            for &s in &c.succ[u] {
                let mut changed = false;
                for sb in 0..NUM_BARRIERS {
                    let merged = in_m[s][sb] | m[sb];
                    if merged != in_m[s][sb] {
                        in_m[s][sb] = merged;
                        changed = true;
                    }
                }
                if changed && !in_q[s] {
                    in_q[s] = true;
                    work.push(s);
                }
            }
        }
        in_m
    };

    // Earliest instruction index in `(k + 1)..=bhi` beyond which `insns[k]`'s write-barrier wait
    // MUST NOT be deferred without exposing a preceding bare (`W-`) `LDS`/`LDSM` load covered by
    // `k`'s in-order SMEM completion (`sb_flow::readers_bare`). Returns `bhi` when `k` covers no
    // bare SMEM load, and `0` when `k` cannot safely preserve coverage (e.g. guarded `k` or `LDSM`
    // covering a bare load, or a covered bare load with empty `writes`).
    let bare_lds_cover_limit = |insns: &[Instruction], blo: usize, bhi: usize, k: usize, old_w: usize| -> usize {
        let opk = insns[k].opcode.as_str();
        if !matches!(opk, "LDS" | "LDSM") {
            return bhi;
        }
        let mut limit = bhi;
        for m in (blo..k).rev() {
            if crate::sync_class::never_executes(&insns[m]) {
                continue;
            }
            let opm = insns[m].opcode.as_str();
            if matches!(opm, "LDS" | "LDSM") {
                if insns[m].ctrl.write_bar >= NUM_BARRIERS as u8 {
                    if opk != "LDS" || guarded[k] || writes[m].is_empty() {
                        return 0;
                    }
                    let c_m = ((k + 1)..bhi)
                        .find(|&j| {
                            !crate::sync_class::never_executes(&insns[j])
                                && (reads[j].iter().any(|r| writes[m].contains(r))
                                    || writes[j].iter().any(|w| writes[m].contains(w)))
                        })
                        .unwrap_or(bhi);
                    limit = limit.min(c_m);
                    let mut addr_gprs = load_addr_gprs(&insns[m]);
                    addr_gprs.retain(|&r| r != 255);
                    if !addr_gprs.is_empty()
                        && (insns[m].ctrl.read_bar >= NUM_BARRIERS as u8
                            || insns[m].ctrl.read_bar == insns[k].ctrl.write_bar)
                    {
                        if let Some(ow) = ((k + 1)..limit).find(|&j| {
                            !crate::sync_class::never_executes(&insns[j])
                                && addr_gprs.iter().any(|&r| writes[j].contains(&(r as u16)))
                        }) {
                            limit = limit.min(ow);
                        }
                    }
                } else if opm == "LDS" && !guarded[m] {
                    // Only stop scanning backward if `m`'s write barrier is ALREADY drained at
                    // or before `k`'s old wait `old_w`; an intervening late-waited `LDS`
                    // (waited strictly after `old_w`) does NOT guarantee earlier bare `LDS`
                    // loads completed before consumers that relied on `old_w`.
                    let wb_m = insns[m].ctrl.write_bar;
                    let drained_by_old_w = wb_m < NUM_BARRIERS as u8
                        && ((m + 1)..=old_w.min(bhi.saturating_sub(1))).any(|j| {
                            !crate::sync_class::never_executes(&insns[j])
                                && !guarded[j]
                                && (((insns[j].ctrl.wait_mask >> wb_m) & 1 != 0)
                                    || insns[j].opcode == "DEPBAR")
                        });
                    if drained_by_old_w {
                        break;
                    }
                }
            }
        }
        limit
    };

    for win in bb_starts.windows(2) {
        let (blo, bhi) = (win[0], win[1]);
        if bhi - blo < 6 {
            continue;
        }
        let mut touched_old: u8 = 0;

        if full_post_r3 {
            for _rpass in 0..16 {
                let pend = compute_pend_detail(insns);
                let mut moved_rb = false;
                for i in blo..bhi {
                    if insns[i].hand_sched
                        || guarded[i]
                        || crate::sync_class::never_executes(&insns[i])
                        || !matches!(insns[i].opcode.as_str(), "LDS" | "LDSM" | "MUFU")
                    {
                        continue;
                    }
                    let old_b = insns[i].ctrl.write_bar;
                    if old_b >= NUM_BARRIERS as u8 || writes[i].is_empty() {
                        continue;
                    }
                    let Some(w_idx) =
                        ((i + 1)..bhi).find(|&j| (insns[j].ctrl.wait_mask & (1 << old_b)) != 0)
                    else {
                        continue;
                    };
                    if guarded[w_idx]
                        || !can_wait[w_idx]
                        || insns[w_idx].hand_sched
                        || crate::sync_class::never_executes(&insns[w_idx])
                    {
                        continue;
                    }
                    let Some(real_c) = ((i + 1)..bhi).find(|&j| {
                        !crate::sync_class::never_executes(&insns[j])
                            && (reads[j].iter().any(|r| writes[i].contains(r))
                                || writes[j].iter().any(|w| writes[i].contains(w)))
                    }) else {
                        continue;
                    };
                    if real_c <= w_idx {
                        continue;
                    }
                    let rbs: Vec<usize> = (blo..i)
                        .filter(|&k| {
                            !crate::sync_class::never_executes(&insns[k])
                                && insns[k].ctrl.read_bar == old_b
                        })
                        .collect();
                    if rbs.is_empty() || rbs.iter().any(|&k| insns[k].hand_sched) {
                        continue;
                    }
                    let r_lo = rbs[0];
                    if ((r_lo + 1)..w_idx)
                        .any(|k| (insns[k].ctrl.wait_mask & (1 << old_b)) != 0)
                        || (r_lo..=w_idx).any(|k| insns[k].opcode == "DEPBAR")
                    {
                        continue;
                    }
                    let in_dram_lp = r_lo < ltop.len() && dram_loops.contains(&ltop[r_lo]);
                    let rb_pref: &[u8] = if in_dram_lp {
                        &[0, 1, 2, 3, 4]
                    } else {
                        &[0, 1, 2, 3, 4, 5]
                    };
                    let chosen_nb = rb_pref.iter().copied().find(|&nb| {
                        if nb == old_b
                            || (depbar_res & (1 << nb)) != 0
                            || pend[r_lo][nb as usize] != 0
                        {
                            return false;
                        }
                        (r_lo..=w_idx).all(|m| {
                            insns[m].ctrl.write_bar != nb
                                && insns[m].ctrl.read_bar != nb
                                && (insns[m].ctrl.wait_mask & (1 << nb)) == 0
                                && insns[m].opcode != "DEPBAR"
                        })
                    });
                    let cover_lim = bare_lds_cover_limit(insns, blo, bhi, i, w_idx);
                    if let Some(nb) = chosen_nb {
                        for &k in &rbs {
                            insns[k].ctrl.read_bar = nb;
                        }
                        insns[w_idx].ctrl.wait_mask |= 1 << nb;
                        touched_old |= 1 << old_b;
                        let sole_on_old = pend[blo][old_b as usize] == 0
                            && insns[i].ctrl.read_bar != old_b
                            && real_c <= cover_lim
                            && !guarded[real_c]
                            && can_wait[real_c]
                            && !insns[real_c].hand_sched
                            && !crate::sync_class::never_executes(&insns[real_c])
                            && war_safe_to_defer(insns, table, i, real_c, writes, guarded)
                            && (blo..w_idx).all(|k| {
                                k == i
                                    || crate::sync_class::never_executes(&insns[k])
                                    || (insns[k].ctrl.write_bar != old_b
                                        && insns[k].ctrl.read_bar != old_b)
                            })
                            && ((i + 1)..real_c).all(|k| {
                                insns[k].ctrl.write_bar != old_b
                                    && insns[k].ctrl.read_bar != old_b
                                    && (k == w_idx
                                        || (insns[k].ctrl.wait_mask & (1 << old_b)) == 0)
                                    && insns[k].opcode != "DEPBAR"
                            });
                        if sole_on_old {
                            insns[w_idx].ctrl.wait_mask &= !(1 << old_b);
                            insns[real_c].ctrl.wait_mask |= 1 << old_b;
                        }
                        moved_rb = true;
                        break;
                    } else if matches!(insns[i].opcode.as_str(), "LDS" | "LDSM")
                        && cover_lim > w_idx
                    {
                        let in_dram_lp_i = i < ltop.len() && dram_loops.contains(&ltop[i]);
                        let tail_pref: &[u8] = if in_dram_lp_i {
                            &[4, 3, 2, 1]
                        } else {
                            &[5, 4, 3, 2, 1]
                        };
                        let lost_cyc: usize = est_stall_r3[w_idx..real_c].iter().sum();
                        if lost_cyc >= 3 {
                            let mut best_tail: Option<(usize, u8, bool)> = None;
                            for &sb in tail_pref {
                                if sb == old_b
                                    || (depbar_res & (1 << sb)) != 0
                                    || insns[i].ctrl.read_bar == sb
                                    || (pend[i][sb as usize] & !PEND_LDS) != 0
                                {
                                    continue;
                                }
                                let Some(w_sb) = ((i + 1)..bhi)
                                    .find(|&j| (insns[j].ctrl.wait_mask & (1 << sb)) != 0)
                                else {
                                    continue;
                                };
                                if guarded[w_sb]
                                    || insns[w_sb].hand_sched
                                    || crate::sync_class::never_executes(&insns[w_sb])
                                    || insns[w_sb].opcode == "DEPBAR"
                                {
                                    continue;
                                }
                                let target_w = w_sb.min(real_c);
                                if target_w <= w_idx
                                    || target_w > cover_lim
                                    || !war_safe_to_defer(
                                        insns, table, i, target_w, writes, guarded,
                                    )
                                {
                                    continue;
                                }
                                let clean_span = (i..target_w).all(|m| {
                                    insns[m].opcode != "DEPBAR"
                                        && insns[m].ctrl.read_bar != sb
                                        && (insns[m].ctrl.write_bar != sb
                                            || (!insns[m].hand_sched
                                                && matches!(
                                                    insns[m].opcode.as_str(),
                                                    "LDS" | "LDSM"
                                                )))
                                });
                                if !clean_span {
                                    continue;
                                }
                                if w_sb > w_idx + 2 && w_sb <= real_c {
                                    let gain: usize = est_stall_r3[w_idx..w_sb].iter().sum();
                                    if gain >= 5 && best_tail.is_none_or(|(bg, _, _)| gain > bg) {
                                        best_tail = Some((gain, sb, false));
                                    }
                                } else if w_sb > real_c
                                    && w_sb <= real_c + 4
                                    && !guarded[real_c]
                                    && can_wait[real_c]
                                    && !insns[real_c].hand_sched
                                    && !crate::sync_class::never_executes(&insns[real_c])
                                    && insns[real_c].opcode != "DEPBAR"
                                {
                                    let cut_other: usize = est_stall_r3[real_c..w_sb].iter().sum();
                                    if cut_other + 6 < lost_cyc {
                                        let net = lost_cyc - cut_other;
                                        if best_tail.is_none_or(|(bg, _, _)| net > bg) {
                                            best_tail = Some((net, sb, true));
                                        }
                                    }
                                }
                            }
                            if let Some((_, sb, add_w)) = best_tail {
                                insns[i].ctrl.write_bar = sb;
                                if add_w {
                                    insns[real_c].ctrl.wait_mask |= 1 << sb;
                                    touched_old |= 1 << sb;
                                }
                                touched_old |= 1 << old_b;
                                moved_rb = true;
                                break;
                            }
                        }
                    }
                }
                if !moved_rb {
                    break;
                }
            }
        }

        let max_passes = if full_post_r3 { 80 } else { 64 };
        for _pass in 0..max_passes {
            let pend = compute_pend_detail(insns);
            let mut cands: Vec<(usize, usize, usize, u8, usize, usize)> = Vec::new();
            for k in blo..bhi {
                if insns[k].hand_sched
                    || guarded[k]
                    || crate::sync_class::never_executes(&insns[k])
                {
                    continue;
                }
                let opk = insns[k].opcode.as_str();
                let eligible = if full_post_r3 {
                    matches!(opk, "LDS" | "MUFU" | "SHFL" | "LDC" | "LDCU")
                } else {
                    matches!(opk, "LDS" | "MUFU")
                };
                if !eligible {
                    continue;
                }
                let old_b = insns[k].ctrl.write_bar;
                if old_b >= NUM_BARRIERS as u8 || writes[k].is_empty() {
                    continue;
                }
                let Some(w_idx) =
                    ((k + 1)..bhi).find(|&j| (insns[j].ctrl.wait_mask & (1 << old_b)) != 0)
                else {
                    continue;
                };
                let cover_lim = bare_lds_cover_limit(insns, blo, bhi, k, w_idx);
                if cover_lim <= w_idx {
                    continue;
                }
                let Some(real_c) = ((k + 1)..bhi).find(|&j| {
                    !crate::sync_class::never_executes(&insns[j])
                        && (reads[j].iter().any(|r| writes[k].contains(r))
                            || writes[j].iter().any(|w| writes[k].contains(w)))
                }) else {
                    continue;
                };
                if real_c <= w_idx
                    || !can_wait[real_c]
                    || insns[real_c].hand_sched
                    || guarded[real_c]
                {
                    continue;
                }
                let eff_c = real_c.min(cover_lim);
                if eff_c <= w_idx
                    || !can_wait[eff_c]
                    || insns[eff_c].hand_sched
                    || guarded[eff_c]
                {
                    continue;
                }
                let lost_cyc: usize = est_stall_r3[w_idx..eff_c].iter().sum();
                if lost_cyc < 3 {
                    continue;
                }
                cands.push((lost_cyc, eff_c - w_idx, k, old_b, w_idx, eff_c));
            }
            cands.sort_by_key(|&(lc, di, k, _, _, _)| {
                (std::cmp::Reverse(lc), std::cmp::Reverse(di), k)
            });
            let mut moved = false;
            for &(lost_cyc, _, k, old_b, w_idx, real_c) in &cands {
                if insns[k].ctrl.write_bar != old_b {
                    continue;
                }
                let in_dram_lp = k < ltop.len() && dram_loops.contains(&ltop[k]);
                let pref: &[u8] = if in_dram_lp {
                    &[1, 2, 3, 4, 0]
                } else {
                    &[1, 2, 3, 4, 5, 0]
                };
                let chosen = if war_safe_to_defer(insns, table, k, real_c, writes, guarded) {
                    pref.iter().copied().find(|&sb| {
                        if sb == old_b
                            || (depbar_res & (1 << sb)) != 0
                            || insns[k].ctrl.read_bar == sb
                            || pend[k][sb as usize] != 0
                        {
                            return false;
                        }
                        (k..=real_c).all(|m| {
                            insns[m].ctrl.write_bar != sb
                                && insns[m].ctrl.read_bar != sb
                                && (insns[m].ctrl.wait_mask & (1 << sb)) == 0
                                && insns[m].opcode != "DEPBAR"
                        })
                    })
                } else {
                    None
                };
                if let Some(sb) = chosen {
                    insns[k].ctrl.write_bar = sb;
                    insns[real_c].ctrl.wait_mask |= 1 << sb;
                    touched_old |= 1 << old_b;
                    moved = true;
                    break;
                }
                if full_post_r3 && matches!(insns[k].opcode.as_str(), "LDS" | "MUFU") {
                    let want_flag = if insns[k].opcode == "MUFU" {
                        PEND_MUFU
                    } else {
                        PEND_LDS
                    };
                    let ok_tail_op = |op: &str| {
                        if want_flag == PEND_MUFU {
                            op == "MUFU"
                        } else {
                            matches!(op, "LDS" | "LDSM")
                        }
                    };
                    let sb5_is_dram = in_dram_lp
                        && (pend[blo][5] != 0
                            || (blo..bhi).any(|j| {
                                insns[j].ctrl.write_bar == 5
                                    && !matches!(insns[j].opcode.as_str(), "LDS" | "LDSM" | "MUFU")
                            }));
                    let tail_pref: &[u8] = if sb5_is_dram {
                        &[4, 3, 2, 1]
                    } else {
                        &[5, 4, 3, 2, 1]
                    };
                    let mut best_tail: Option<(usize, u8, bool)> = None;
                    for &sb in tail_pref {
                        if sb == old_b
                            || (depbar_res & (1 << sb)) != 0
                            || insns[k].ctrl.read_bar == sb
                            || (pend[k][sb as usize] & !want_flag) != 0
                        {
                            continue;
                        }
                        let Some(w_sb) = ((k + 1)..bhi)
                            .find(|&j| (insns[j].ctrl.wait_mask & (1 << sb)) != 0)
                        else {
                            continue;
                        };
                        if guarded[w_sb]
                            || insns[w_sb].hand_sched
                            || crate::sync_class::never_executes(&insns[w_sb])
                            || insns[w_sb].opcode == "DEPBAR"
                        {
                            continue;
                        }
                        let target_w = w_sb.min(real_c);
                        if target_w <= w_idx
                            || !war_safe_to_defer(insns, table, k, target_w, writes, guarded)
                        {
                            continue;
                        }
                        let clean_span = (k..target_w).all(|m| {
                            insns[m].opcode != "DEPBAR"
                                && insns[m].ctrl.read_bar != sb
                                && (insns[m].ctrl.write_bar != sb
                                    || (!insns[m].hand_sched
                                        && ok_tail_op(insns[m].opcode.as_str())))
                        });
                        if !clean_span {
                            continue;
                        }
                        if w_sb > w_idx + 2 && w_sb <= real_c {
                            let gain: usize = est_stall_r3[w_idx..w_sb].iter().sum();
                            if gain >= 5 && best_tail.is_none_or(|(bg, _, _)| gain > bg) {
                                best_tail = Some((gain, sb, false));
                            }
                        } else if w_sb > real_c
                            && insns[real_c].opcode != "DEPBAR"
                        {
                            let cut_other: usize = est_stall_r3[real_c..w_sb].iter().sum();
                            if w_sb <= real_c + 4 && cut_other + 6 < lost_cyc {
                                let net = lost_cyc - cut_other;
                                if best_tail.is_none_or(|(bg, _, _)| net > bg) {
                                    best_tail = Some((net, sb, true));
                                }
                            } else if insns[k].opcode == "LDS"
                                && w_sb <= real_c + 8
                                && lost_cyc >= 10
                                && settled_cyc(insns, k, w_idx) < 32
                                && pend[blo][sb as usize] == 0
                            {
                                let prev_w = (blo..real_c)
                                    .rev()
                                    .find(|&j| (insns[j].ctrl.wait_mask & (1 << sb)) != 0)
                                    .map_or(blo, |j| j + 1);
                                let others_ok = (prev_w..real_c).all(|s| {
                                    insns[s].ctrl.write_bar != sb
                                        || (matches!(insns[s].opcode.as_str(), "LDS" | "LDSM")
                                            && settled_cyc(insns, s, real_c) >= 36)
                                });
                                if others_ok && best_tail.is_none_or(|(bg, _, _)| lost_cyc > bg) {
                                    best_tail = Some((lost_cyc, sb, true));
                                }
                            }
                        }
                    }
                    if let Some((_, sb, add_w)) = best_tail {
                        insns[k].ctrl.write_bar = sb;
                        if add_w {
                            insns[real_c].ctrl.wait_mask |= 1 << sb;
                            touched_old |= 1 << sb;
                        }
                        touched_old |= 1 << old_b;
                        moved = true;
                        break;
                    }
                    // Surplus-SB reclamation under 6-SB saturation: when a short-flight staggered
                    // `LDS` (`< 32 cy`, `lost_cyc >= 10`) has no free SB or tail-share target,
                    // merge a pure same-pipe `LDS` group `S` on `s_sb = old_b` (after `w_idx`)
                    // into another pure same-pipe `LDS` SB `r_sb` (keeping every load in `S` at
                    // `>= 36 cy` flight with 0 recycle) so a short single-setter producer `m` in
                    // `(w_idx..real_c)` can slide cleanly into empty `s_sb` (`0` new `S08`),
                    // freeing `m`'s SB for `k`.
                    if insns[k].opcode == "LDS"
                        && lost_cyc >= 10
                        && settled_cyc(insns, k, w_idx) < 32
                        && !guarded[w_idx]
                        && !insns[w_idx].hand_sched
                        && !crate::sync_class::never_executes(&insns[w_idx])
                        && insns[w_idx].opcode != "DEPBAR"
                        && insns[real_c].opcode != "DEPBAR"
                        && insns[w_idx].ctrl.write_bar != old_b
                        && insns[w_idx].ctrl.read_bar != old_b
                        && war_safe_to_defer(insns, table, k, real_c, writes, guarded)
                    {
                        let s_sb = old_b;
                        let s_set: Vec<usize> = ((w_idx + 1)..real_c)
                            .filter(|&j| {
                                !crate::sync_class::never_executes(&insns[j])
                                    && insns[j].ctrl.write_bar == s_sb
                            })
                            .collect();
                        let s_ok = !s_set.is_empty()
                            && s_set.iter().all(|&s| {
                                !insns[s].hand_sched
                                    && !guarded[s]
                                    && matches!(insns[s].opcode.as_str(), "LDS" | "LDSM")
                            })
                            && ((w_idx + 1)..=*s_set.last().unwrap()).all(|j| {
                                insns[j].opcode != "DEPBAR"
                                    && insns[j].ctrl.read_bar != s_sb
                                    && (insns[j].ctrl.wait_mask & (1 << s_sb)) == 0
                            });
                        if s_ok {
                            let s_first = s_set[0];
                            let s_last = *s_set.last().unwrap();
                            let w_s_opt = ((s_last + 1)..bhi)
                                .find(|&j| (insns[j].ctrl.wait_mask & (1 << s_sb)) != 0);
                            let next_s_use = ((s_last + 1)..bhi)
                                .find(|&j| {
                                    insns[j].opcode == "DEPBAR"
                                        || insns[j].ctrl.write_bar == s_sb
                                        || insns[j].ctrl.read_bar == s_sb
                                        || (insns[j].ctrl.wait_mask & (1 << s_sb)) != 0
                                })
                                .unwrap_or(bhi);
                            if let Some(w_s) = w_s_opt.filter(|&w| {
                                w > real_c
                                    && !guarded[w]
                                    && !insns[w].hand_sched
                                    && !crate::sync_class::never_executes(&insns[w])
                            }) {
                                let r_sb_opt = tail_pref.iter().copied().find(|&r_sb| {
                                    if r_sb == s_sb || (depbar_res & (1 << r_sb)) != 0 {
                                        return false;
                                    }
                                    let Some(w_r) = ((s_last + 1)..bhi)
                                        .find(|&j| (insns[j].ctrl.wait_mask & (1 << r_sb)) != 0)
                                    else {
                                        return false;
                                    };
                                    if w_r <= real_c
                                        || w_r > w_s
                                        || guarded[w_r]
                                        || insns[w_r].hand_sched
                                        || crate::sync_class::never_executes(&insns[w_r])
                                        || insns[w_r].opcode == "DEPBAR"
                                    {
                                        return false;
                                    }
                                    let setters_ok = s_set.iter().all(|&s| {
                                        insns[s].ctrl.read_bar != r_sb
                                            && (pend[s][r_sb as usize] & !PEND_LDS) == 0
                                            && w_r <= bare_lds_cover_limit(insns, blo, bhi, s, w_s)
                                            && settled_cyc(insns, s, w_r) >= 36
                                    });
                                    if !setters_ok {
                                        return false;
                                    }
                                    (s_first..w_r).all(|j| {
                                        insns[j].opcode != "DEPBAR"
                                            && insns[j].ctrl.read_bar != r_sb
                                            && (insns[j].ctrl.wait_mask & (1 << r_sb)) == 0
                                            && (insns[j].ctrl.write_bar != r_sb
                                                || (!insns[j].hand_sched
                                                    && matches!(
                                                        insns[j].opcode.as_str(),
                                                        "LDS" | "LDSM"
                                                    )))
                                    })
                                });
                                if let Some(r_sb) = r_sb_opt {
                                    let slide_opt = ((w_idx + 1)..real_c).find_map(|m| {
                                        if insns[m].hand_sched
                                            || guarded[m]
                                            || crate::sync_class::never_executes(&insns[m])
                                            || s_set.contains(&m)
                                            || matches!(
                                                insns[m].opcode.as_str(),
                                                "LDG" | "LDGX" | "LDGSTS" | "LD"
                                            )
                                        {
                                            return None;
                                        }
                                        let m_sb = insns[m].ctrl.write_bar;
                                        if m_sb >= NUM_BARRIERS as u8
                                            || m_sb == s_sb
                                            || m_sb == r_sb
                                            || (depbar_res & (1 << m_sb)) != 0
                                            || (sb5_is_dram && m_sb == 5)
                                            || insns[m].ctrl.read_bar == s_sb
                                            || insns[k].ctrl.read_bar == m_sb
                                            || pend[k][m_sb as usize] != 0
                                        {
                                            return None;
                                        }
                                        let w_m = ((m + 1)..bhi)
                                            .find(|&j| (insns[j].ctrl.wait_mask & (1 << m_sb)) != 0)?;
                                        if w_m >= next_s_use
                                            || guarded[w_m]
                                            || insns[w_m].hand_sched
                                            || crate::sync_class::never_executes(&insns[w_m])
                                            || insns[w_m].opcode == "DEPBAR"
                                        {
                                            return None;
                                        }
                                        let hi_m = real_c.max(w_m);
                                        let m_sb_sole = (k..=hi_m).all(|j| {
                                            insns[j].opcode != "DEPBAR"
                                                && insns[j].ctrl.read_bar != m_sb
                                                && (insns[j].ctrl.write_bar != m_sb || j == m)
                                                && ((insns[j].ctrl.wait_mask & (1 << m_sb)) == 0
                                                    || j == w_m)
                                        });
                                        let s_sb_empty = (m..=w_m).all(|j| {
                                            insns[j].opcode != "DEPBAR"
                                                && insns[j].ctrl.read_bar != s_sb
                                                && (insns[j].ctrl.write_bar != s_sb
                                                    || s_set.contains(&j))
                                                && (insns[j].ctrl.wait_mask & (1 << s_sb)) == 0
                                        });
                                        if m_sb_sole && s_sb_empty {
                                            Some((m, m_sb, w_m))
                                        } else {
                                            None
                                        }
                                    });
                                    if let Some((m, m_sb, w_m)) = slide_opt {
                                        for &s in &s_set {
                                            insns[s].ctrl.write_bar = r_sb;
                                        }
                                        insns[m].ctrl.write_bar = s_sb;
                                        insns[w_m].ctrl.wait_mask &= !(1 << m_sb);
                                        insns[w_m].ctrl.wait_mask |= 1 << s_sb;
                                        insns[k].ctrl.write_bar = m_sb;
                                        insns[real_c].ctrl.wait_mask |= 1 << m_sb;
                                        touched_old |= (1 << old_b) | (1 << m_sb);
                                        moved = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if !moved {
                break;
            }
        }
        if touched_old != 0 {
            let pend = compute_pend_detail(insns);
            for sb in 0..NUM_BARRIERS as u8 {
                let bit = 1u8 << sb;
                if (touched_old & bit) == 0 || pend[blo][sb as usize] != 0 {
                    continue;
                }
                for j in blo..bhi {
                    if !insns[j].hand_sched
                        && (insns[j].ctrl.wait_mask & bit) != 0
                        && pend[j][sb as usize] == 0
                    {
                        insns[j].ctrl.wait_mask &= !bit;
                    }
                }
            }
        }
    }
}
