//! `CUBIT_FLAG_RULE=<1 | kinds | none>` (opt-in, default off; with `CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=<table>`):
//! one end pass behind every stall-moving pass and `settle_reuse`, in front of the encoder, that writes the
//! yield flag bit alone from the written stall counts (and drops `.reuse` marks on any word it leaves flagless).
//!
//! The vendor's rule (read off his sm_120 listings) sets a word flagless (`yield_flag = false`) when it holds:
//!
//! 1. **clause (1) — SM120 hardware range:** any word at a stall count of `0` or `12..=15`;
//! 2. **clause (2) — plain holds:** a **plain** word — no load, store, synchronisation or branch word, and no
//!    word that arms a read or write barrier — whose kind is enabled by the switch datum, at a stall count of
//!    `3` or more; and a `NOP` (when `nop` is enabled) standing directly behind a flagless word at stall `15`;
//! 3. **clause (3) — plain stall of 2 behind ten cycles:** a plain word of an enabled kind at a stall count of
//!    `2` once `10` cycles of stall counts have run in its text block since the last flagless word ended its
//!    stall (the counter resets to `0` at every label, behind every branch word, and behind every flagless word;
//!    a never-executed `@!PT` word adds nothing);
//! 4. **otherwise:** the word carries the yield flag (`yield_flag = true`).
//!
//! The list of plain kinds from which clauses (2) and (3) take the flag off (`alu`, `mma`, `nop`) is a datum of
//! the switch rather than a constant of the code:
//!
//! * unset, empty, or `0` — disabled (default path untouched byte for byte);
//! * `1` — `alu,mma,nop` (the full vendor rule);
//! * a comma-separated subset of `alu`, `mma` (alias `qmma`), `nop` — only those plain kinds lose the flag under
//!   clauses (2) and (3); excluded plain kinds keep the flag at stalls `1..=11`;
//! * `none` — no plain kind loses the flag under clauses (2) and (3) (only clause (1) clears the flag at `0` and
//!   `12..=15`; every word at `1..=11` carries the flag).
//!
//! Combining `CUBIT_FLAG_RULE` with `CUBIT_YIELD_HOLD` or `CUBIT_TENSOR_YIELD` is refused by name, because this
//! pass writes the yield flag of every non-frozen word and would overwrite those clauses.

use crate::ir::{Guard, Instruction, Operand};
use crate::scheduling_pass as sp;
use std::collections::{BTreeMap, HashSet};
use std::fmt;

/// The cycle threshold of clause (3): a plain word at stall 2 gives up the flag once this many cycles of
/// stall counts have elapsed in the block since the last flagless word ended its stall.
pub const CLAUSE3_CYCLES: u32 = 10;

/// Instruction kind for the flag rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Fixed-latency arithmetic, moves, predicates, uniform-datapath ops, `CS2R`/`CS2UR`, `VOTEU`, `DEPBAR`,
    /// conversions (when not arming a barrier).
    Alu,
    /// Warp/group tensor MMA instructions (`QMMA`, `HMMA`, `IMMA`, `DMMA`, ...).
    Mma,
    /// `NOP`.
    Nop,
    /// Memory loads, atomics, reductions, and special-register reads (`S2R`/`S2UR`).
    Load,
    /// Memory stores and cache-control instructions (`CCTL`).
    Store,
    /// Synchronisation, convergence, collective, shuffle, and barrier-event instructions.
    Sync,
    /// Branch, call, return, and exit instructions (also reset the clause (3) block counter behind them).
    Branch,
}

/// Which plain word kinds may lose the yield flag under clauses (2) and (3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StripKinds {
    pub alu: bool,
    pub mma: bool,
    pub nop: bool,
}

impl StripKinds {
    /// Full vendor rule (`CUBIT_FLAG_RULE=1`): `alu`, `mma`, and `nop`.
    pub const ALL: Self = Self { alu: true, mma: true, nop: true };
    /// Empty strip set (`CUBIT_FLAG_RULE=none`): only clause (1) (`0 | 12+`) clears the flag.
    pub const NONE: Self = Self { alu: false, mma: false, nop: false };

    /// Returns whether `k` is in the strip set.
    pub const fn contains(self, k: Kind) -> bool {
        match k {
            Kind::Alu => self.alu,
            Kind::Mma => self.mma,
            Kind::Nop => self.nop,
            Kind::Load | Kind::Store | Kind::Sync | Kind::Branch => false,
        }
    }
}

impl fmt::Display for StripKinds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::with_capacity(3);
        if self.alu {
            parts.push("alu");
        }
        if self.mma {
            parts.push("mma");
        }
        if self.nop {
            parts.push("nop");
        }
        if parts.is_empty() {
            f.write_str("none")
        } else {
            f.write_str(&parts.join(","))
        }
    }
}

/// Which clause decided a word's yield flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clause {
    /// Clause (1): stall `0` or `>= 12` (flag off).
    Range,
    /// Clause (2): enabled plain word at stall `>= 3` (flag off).
    PlainHold,
    /// Clause (2n): `NOP` directly behind a flagless word at stall `15` (flag off).
    NopAfter15,
    /// Clause (3): enabled plain word at stall `2` with `C >= 10` (flag off).
    PlainTwoAtTen,
    /// Flag kept on (`yield_flag = true`).
    Keep,
}

impl Clause {
    /// Whether this clause sets `yield_flag = true`.
    pub const fn yield_flag(self) -> bool {
        matches!(self, Self::Keep)
    }
}

/// Read-only decision for one instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub yield_flag: bool,
    pub clause: Clause,
    pub c_before: u32,
}

/// Tunable rule parameters (defaults equal the vendor rule; non-default values are for ablation tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub kinds: StripKinds,
    pub cycle_threshold: u32,
    pub reset_at_label: bool,
    pub reset_after_branch: bool,
    pub skip_never_executed: bool,
    pub nop_after_15: bool,
    pub barrier_keeps_flag: bool,
    pub clause_one: bool,
    /// When `true` (`CUBIT_FLAG_RULE=auto` / `:keep_reuse`, `CR15-R4`), Clause (3)
    /// (`PlainTwoAtTen`) preserves `Y=1` and `.reuse` on `S02` instructions carrying an
    /// active `.reuse` operand mark.
    pub preserve_reuse: bool,
    /// When `true` (`CUBIT_FLAG_RULE=auto` / `:keep_reuse`, `CR16-R1`), when Clause (3)
    /// (`PlainTwoAtTen`) would fire on `insns[i]` and `insns[i + 1]` is an unlabeled
    /// non-barrier-arming `IADD.64` at `S02`, defer Clause (3) by 1 instruction so
    /// `insns[i + 1]` takes the single `Y=0` reset (never forcing unrelated `IADD.64`s).
    pub iadd64_lookahead: bool,
    /// Minimum stall count for Clause (2) (`PlainHold`, `CR17-R6`): default `3`, opt-in `4`
    /// via `:hold4` (e.g. `auto:hold4`, `1:keep_reuse:hold4`).
    pub hold_min_stall: u8,
}

impl Options {
    /// Standard rule options for `kinds`.
    pub const fn new(kinds: StripKinds) -> Self {
        Self {
            kinds,
            cycle_threshold: CLAUSE3_CYCLES,
            reset_at_label: true,
            reset_after_branch: true,
            skip_never_executed: true,
            nop_after_15: true,
            barrier_keeps_flag: true,
            clause_one: true,
            preserve_reuse: false,
            iadd64_lookahead: false,
            hold_min_stall: 3,
        }
    }

    /// Return a copy with `preserve_reuse` set to `v`.
    pub const fn with_preserve_reuse(mut self, v: bool) -> Self {
        self.preserve_reuse = v;
        self
    }

    /// Return a copy with `iadd64_lookahead` set to `v`.
    pub const fn with_iadd64_lookahead(mut self, v: bool) -> Self {
        self.iadd64_lookahead = v;
        self
    }

    /// Return a copy with `hold_min_stall` set to `v` (default `3`, opt-in `4` via `:hold4`).
    pub const fn with_hold_min_stall(mut self, v: u8) -> Self {
        self.hold_min_stall = v;
        self
    }
}

/// Parsed `CUBIT_FLAG_RULE` request including optional `CR15-R4`/`CR16-R1`/`CR17-R6` occupancy gate,
/// `.reuse` preservation, 1-instruction `IADD.64` lookahead for Clause (3), and `:hold4` threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    pub kinds: StripKinds,
    pub preserve_reuse: bool,
    pub iadd64_lookahead: bool,
    /// Minimum effective register count required before applying the rule (`0` = always apply;
    /// `64` under `CUBIT_FLAG_RULE=auto`, protecting high-occupancy `regcount <= 63` kernels).
    pub min_regcount: usize,
    /// Minimum stall count for Clause (2) (`PlainHold`, default `3`; `:hold4` sets `4`).
    pub hold_min_stall: u8,
}

impl fmt::Display for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.min_regcount >= 64 && self.preserve_reuse && self.kinds == StripKinds::ALL {
            f.write_str("auto")?;
        } else if self.preserve_reuse {
            write!(f, "{}:keep_reuse", self.kinds)?;
        } else {
            write!(f, "{}", self.kinds)?;
        }
        if self.hold_min_stall >= 4 {
            write!(f, ":hold{}", self.hold_min_stall)?;
        }
        Ok(())
    }
}

/// Summary returned by [`apply`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    /// Words whose yield flag moved from `true` to `false`.
    pub cleared: usize,
    /// Words whose yield flag moved from `false` to `true`.
    pub set: usize,
    /// Words whose `.reuse` operand mark(s) were dropped because the rule left them flagless.
    pub reuse_dropped: usize,
    /// Non-frozen words left flagless by each clause.
    pub c1: usize,
    pub c2: usize,
    pub c2n: usize,
    pub c3: usize,
    /// Non-frozen words left flagged.
    pub kept: usize,
}

impl Report {
    /// Total words whose yield flag changed.
    pub const fn changed(self) -> usize {
        self.cleared + self.set
    }

    /// Total non-frozen words left without the yield flag.
    pub const fn flagless(self) -> usize {
        self.c1 + self.c2 + self.c2n + self.c3
    }
}

/// Summary returned by [`guard_sm103a_carry_yield`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Sm103aCarryYieldReport {
    /// Non-frozen fixed-latency predicate-carry / guard hold words whose `yield_flag` was cleared.
    pub cleared: usize,
    /// Words whose `.reuse` operand mark(s) were dropped after becoming flagless.
    pub reuse_dropped: usize,
}

/// Parse a `CUBIT_FLAG_RULE` value: `Ok(None)` for empty or `"0"`, `Ok(Some(kinds))` for `"1"`, `"none"`, or a
/// comma-separated list of distinct plain kinds from `{alu, mma (alias qmma), nop}`, or `Err` naming the problem.
pub fn parse_value(raw: &str) -> Result<Option<StripKinds>, String> {
    let v = raw.trim();
    if v.is_empty() || v == "0" {
        return Ok(None);
    }
    if v == "1" {
        return Ok(Some(StripKinds::ALL));
    }
    if v == "none" {
        return Ok(Some(StripKinds::NONE));
    }
    let mut kinds = StripKinds::NONE;
    for part in v.split(',') {
        let tok = part.trim();
        if tok.is_empty() {
            return Err(format!(
                "CUBIT_FLAG_RULE={raw:?}: empty item in kind list (expected `1`, `none`, or a comma-separated subset of `alu,mma,nop`)"
            ));
        }
        match tok {
            "alu" => {
                if kinds.alu {
                    return Err(format!("CUBIT_FLAG_RULE={raw:?}: kind `alu` listed twice"));
                }
                kinds.alu = true;
            }
            "mma" | "qmma" => {
                if kinds.mma {
                    return Err(format!("CUBIT_FLAG_RULE={raw:?}: kind `mma` listed twice"));
                }
                kinds.mma = true;
            }
            "nop" => {
                if kinds.nop {
                    return Err(format!("CUBIT_FLAG_RULE={raw:?}: kind `nop` listed twice"));
                }
                kinds.nop = true;
            }
            other => {
                return Err(format!(
                    "CUBIT_FLAG_RULE={raw:?}: unknown kind `{other}` (expected `1`, `none`, or a comma-separated subset of `alu,mma,nop`; `qmma` is an alias for `mma`)"
                ));
            }
        }
    }
    Ok(Some(kinds))
}

/// `CUBIT_FLAG_RULE` as read from the environment: `Ok(None)` when unset, empty or `0`.
pub fn request() -> Result<Option<StripKinds>, String> {
    match crate::sched_config::env_var("CUBIT_FLAG_RULE") {
        None => Ok(None),
        Some(v) => parse_value(&v),
    }
}

/// Parse a `CUBIT_FLAG_RULE` value including `auto` (`regcount >= 64` + Clause (3) `.reuse`
/// preservation, `CR15-R4`), `<kinds>:keep_reuse` (explicit Clause (3) `.reuse` preservation),
/// and `:hold4` (`PlainHold` threshold `st >= 4`, `CR17-R6`), delegating classic values
/// (`1`, `none`, `alu,mma,nop`) verbatim to [`parse_value`].
pub fn parse_request(raw: &str) -> Result<Option<Request>, String> {
    let v = raw.trim();
    if v.is_empty() || v == "0" {
        return Ok(None);
    }
    let mut parts = v.split(':');
    let base = parts.next().unwrap_or("").trim();
    let mut keep_reuse_suffix = false;
    let mut hold_min_stall: u8 = 3;
    for suf in parts {
        match suf.trim() {
            "keep_reuse" => {
                if keep_reuse_suffix {
                    return Err(format!("CUBIT_FLAG_RULE={raw:?}: duplicate `:keep_reuse` suffix"));
                }
                keep_reuse_suffix = true;
            }
            "hold4" => {
                if hold_min_stall == 4 {
                    return Err(format!("CUBIT_FLAG_RULE={raw:?}: duplicate `:hold4` suffix"));
                }
                hold_min_stall = 4;
            }
            other => {
                return Err(format!(
                    "CUBIT_FLAG_RULE={raw:?}: unknown modifier `:{other}` (expected `:keep_reuse` and/or `:hold4`)"
                ));
            }
        }
    }
    if base == "auto" {
        return Ok(Some(Request {
            kinds: StripKinds::ALL,
            preserve_reuse: true,
            iadd64_lookahead: true,
            min_regcount: 64,
            hold_min_stall,
        }));
    }
    let Some(kinds) = parse_value(base)? else {
        return Err(format!(
            "CUBIT_FLAG_RULE={raw:?}: empty or disabled base `{base}` before modifier suffix"
        ));
    };
    Ok(Some(Request {
        kinds,
        preserve_reuse: keep_reuse_suffix,
        iadd64_lookahead: keep_reuse_suffix,
        min_regcount: 0,
        hold_min_stall,
    }))
}

/// Extended `CUBIT_FLAG_RULE` request as read from the environment (`auto`, `:keep_reuse`, or
/// classic `1` / `none` / `<kinds>`).
pub fn request_opts() -> Result<Option<Request>, String> {
    match crate::sched_config::env_var("CUBIT_FLAG_RULE") {
        None => Ok(None),
        Some(v) => parse_request(&v),
    }
}

/// True when any GPR or uniform-register operand of `insn` carries an active `.reuse` mark.
pub fn has_reuse(insn: &Instruction) -> bool {
    insn.operands
        .iter()
        .any(|op| matches!(op, Operand::Reg { reuse: true, .. } | Operand::UReg { reuse: true, .. }))
}

/// Classify an instruction's base opcode for the flag rule.
///
/// Note: `CS2R`, `CS2UR`, `VOTEU`, and `DEPBAR` are `Alu` (plain when they arm no barrier); `BSSY`, `BSYNC`,
/// and `BMOV` are `Sync` (they keep the flag at stalls `1..=11` and do NOT reset the block cycle counter behind
/// them, unlike `Branch`).
pub fn kind(insn: &Instruction) -> Kind {
    match insn.opcode.as_str() {
        "NOP" => Kind::Nop,
        "QMMA" | "HMMA" | "IMMA" | "DMMA" | "BMMA" | "OMMA" | "QGMMA" | "HGMMA" | "IGMMA" | "BGMMA"
        | "UTCMMA" | "UTCQMMA" | "UTCHMMA" | "UTCIMMA" | "UTCOMMA" => Kind::Mma,
        "LDS" | "LDG" | "LDC" | "LDCU" | "LDL" | "LDGSTS" | "LD" | "LDGX" | "LDSM" | "LDTM" | "ATOM"
        | "ATOMG" | "ATOMS" | "RED" | "REDG" | "REDS" | "REDUX" | "S2R" | "S2UR" | "TEX" | "TLD" | "TXQ"
        | "UTMALDG" | "UTMAPF" | "UTCATOMSWS" | "UTCCP" | "UBLKCP" => Kind::Load,
        "STS" | "STG" | "ST" | "STL" | "STGX" | "STASYNC" | "CCTL" | "CCTLL" | "CCTLT" | "UTMASTG"
        | "UTMACCTL" => Kind::Store,
        "WARPSYNC" | "BSSY" | "BSYNC" | "ENDCOLLECTIVE" | "SYNCS" | "YIELD" | "MEMBAR" | "ARRIVES"
        | "ERRBAR" | "CGAERRBAR" | "FENCE" | "BAR" | "BARRIER" | "NANOSLEEP" | "SHFL" | "BMOV"
        | "LDGDEPBAR" | "UTMACMDFLUSH" | "ACQBULK" | "RELBULK" | "BBREAK" | "UTCBAR" => Kind::Sync,
        "BRA" | "BRX" | "BRXU" | "JMP" | "JMX" | "JMXU" | "CALL" | "CAL" | "PRET" | "RET" | "EXIT"
        | "BPT" | "BREAK" | "CONT" | "KILL" | "TRAP" => Kind::Branch,
        _ => Kind::Alu,
    }
}

/// Whether the instruction arms a read or write scoreboard barrier (`0..6`).
pub fn arms_barrier(insn: &Instruction) -> bool {
    (insn.ctrl.read_bar as usize) < sp::NUM_BARRIERS || (insn.ctrl.write_bar as usize) < sp::NUM_BARRIERS
}

/// Whether the instruction is guarded by `@!PT` (never executed).
pub fn is_never_executed(insn: &Instruction) -> bool {
    matches!(insn.guard, Some(Guard { pred: 7, negated: true, uniform: false }))
}

/// Build the set of instruction addresses that carry a label anchor.
///
/// When no instruction was inserted since parsing (`insns.len() == orig_len`), every address in `def_labels`
/// matches `insn.addr` verbatim (including indirect jump-table targets). If a pass inserted instructions and
/// shifted addresses, resolved branch targets in `insns` provide the block-start addresses.
pub fn label_set(
    def_labels: &BTreeMap<u32, Vec<String>>,
    insns: &[Instruction],
    orig_len: usize,
) -> HashSet<u32> {
    if insns.len() == orig_len {
        return def_labels.keys().copied().collect();
    }
    let mut set = HashSet::new();
    for insn in insns {
        if kind(insn) == Kind::Branch {
            for op in &insn.operands {
                match *op {
                    Operand::BranchTarget(a) => {
                        set.insert(a);
                    }
                    Operand::Imm32(v) if v >= 0 => {
                        set.insert(v as u32);
                    }
                    _ => {}
                }
            }
        }
    }
    set
}

/// Evaluate the flag rule read-only on `insns` (including hand-scheduled listings) with standard options.
pub fn evaluate(insns: &[Instruction], labels: &HashSet<u32>, kinds: StripKinds) -> Vec<Decision> {
    evaluate_with_options(insns, labels, Options::new(kinds))
}

/// True when `insn` is `IADD.64` (the 64-bit integer add targeted by `CR16-R1` 1-insn lookahead).
fn is_iadd64(insn: &Instruction) -> bool {
    insn.opcode == "IADD"
        && (insn.modifiers.iter().any(|m| m == ".64" || m == "64")
            || insn.opcode_full == "IADD.64"
            || insn.opcode_full.starts_with("IADD.64."))
}

/// True when `CR16-R1` should defer `PlainTwoAtTen` from `insns[i]` by 1 instruction so
/// `insns[i + 1]` (an unlabeled non-barrier-arming `IADD.64 S02`) takes the single `Y=0` reset.
fn defer_to_next_iadd64(
    insns: &[Instruction],
    i: usize,
    labels: &HashSet<u32>,
    opts: Options,
) -> bool {
    if !opts.iadd64_lookahead || is_iadd64(&insns[i]) || i + 1 >= insns.len() {
        return false;
    }
    let next = &insns[i + 1];
    is_iadd64(next)
        && !next.hand_sched
        && next.ctrl.stall == 2
        && opts.kinds.contains(kind(next))
        && (!opts.barrier_keeps_flag || !arms_barrier(next))
        && (!opts.reset_at_label || !labels.contains(&next.addr))
        && (!opts.preserve_reuse || !has_reuse(next))
}

/// Evaluate the flag rule read-only on `insns` with explicit [`Options`].
pub fn evaluate_with_options(
    insns: &[Instruction],
    labels: &HashSet<u32>,
    opts: Options,
) -> Vec<Decision> {
    let mut out = Vec::with_capacity(insns.len());
    let mut c: u32 = 0;
    let mut prev_yield = true;
    for (i, insn) in insns.iter().enumerate() {
        if opts.reset_at_label && labels.contains(&insn.addr) {
            c = 0;
        }
        if opts.reset_after_branch && i > 0 && kind(&insns[i - 1]) == Kind::Branch {
            c = 0;
        }
        let c_before = c;
        let k = kind(insn);
        let plain_eligible = opts.kinds.contains(k) && (!opts.barrier_keeps_flag || !arms_barrier(insn));
        let st = insn.ctrl.stall;
        let clause = if opts.clause_one && (st == 0 || st >= 12) {
            Clause::Range
        } else if plain_eligible
            && st >= opts.hold_min_stall
            && (!opts.preserve_reuse || st >= 4 || !has_reuse(insn))
        {
            Clause::PlainHold
        } else if opts.nop_after_15
            && opts.kinds.nop
            && k == Kind::Nop
            && (!opts.barrier_keeps_flag || !arms_barrier(insn))
            && i > 0
            && insns[i - 1].ctrl.stall == 15
            && !prev_yield
        {
            Clause::NopAfter15
        } else if plain_eligible
            && st == 2
            && c >= opts.cycle_threshold
            && (!opts.preserve_reuse || !has_reuse(insn))
            && !defer_to_next_iadd64(insns, i, labels, opts)
        {
            Clause::PlainTwoAtTen
        } else {
            Clause::Keep
        };
        let reuse_suppressed_c3 = clause == Clause::Keep
            && plain_eligible
            && st == 2
            && c >= opts.cycle_threshold
            && opts.preserve_reuse
            && has_reuse(insn);
        let y = clause.yield_flag();
        out.push(Decision { yield_flag: y, clause, c_before });
        prev_yield = y;
        if !y || reuse_suppressed_c3 {
            c = 0;
        } else if !(opts.skip_never_executed && is_never_executed(insn)) {
            c = c.saturating_add(st as u32);
        }
    }
    out
}

/// Drop `.reuse` flags (and covert `!rsd[122..=124]` reuse residue bits) on `insn`;
/// returns `true` if at least one mark or residue bit was dropped.
fn drop_reuse(insn: &mut Instruction) -> bool {
    crate::sync_class::drop_reuse(insn)
}

/// Apply the flag rule in place to every non-frozen (`!hand_sched`) instruction in `insns`.
///
/// Only `ctrl.yield_flag` and `.reuse` operand marks on newly/remaining flagless non-frozen words are written.
/// Stalls, wait masks, read barriers, write barriers, and `hand_sched` words are never modified.
pub fn apply(insns: &mut [Instruction], labels: &HashSet<u32>, kinds: StripKinds) -> Report {
    apply_with_options(insns, labels, Options::new(kinds))
}

/// Apply the flag rule in place with explicit [`Options`] (supporting `CR15-R4` `preserve_reuse`
/// on Clause (3) while leaving classic [`apply`] 100 % identical).
pub fn apply_with_options(
    insns: &mut [Instruction],
    labels: &HashSet<u32>,
    opts: Options,
) -> Report {
    let mut rep = Report::default();
    let mut c: u32 = 0;
    let mut prev_stall: u8 = 0;
    let mut prev_yield = true;
    let mut prev_is_branch = false;
    for i in 0..insns.len() {
        let defer = defer_to_next_iadd64(insns, i, labels, opts);
        let insn = &mut insns[i];
        if opts.reset_at_label && labels.contains(&insn.addr) {
            c = 0;
        }
        if opts.reset_after_branch && i > 0 && prev_is_branch {
            c = 0;
        }
        let k = kind(insn);
        let st = insn.ctrl.stall;
        let (final_yield, reuse_suppressed_c3) = if insn.hand_sched {
            (insn.ctrl.yield_flag, false)
        } else {
            let plain_eligible = opts.kinds.contains(k) && (!opts.barrier_keeps_flag || !arms_barrier(insn));
            let clause = if opts.clause_one && (st == 0 || st >= 12) {
                Clause::Range
            } else if plain_eligible
                && st >= opts.hold_min_stall
                && (!opts.preserve_reuse || st >= 4 || !has_reuse(insn))
            {
                Clause::PlainHold
            } else if opts.nop_after_15
                && opts.kinds.nop
                && k == Kind::Nop
                && (!opts.barrier_keeps_flag || !arms_barrier(insn))
                && i > 0
                && prev_stall == 15
                && !prev_yield
            {
                Clause::NopAfter15
            } else if plain_eligible
                && st == 2
                && c >= opts.cycle_threshold
                && (!opts.preserve_reuse || !has_reuse(insn))
                && !defer
            {
                Clause::PlainTwoAtTen
            } else {
                Clause::Keep
            };
            let suppressed = clause == Clause::Keep
                && plain_eligible
                && st == 2
                && c >= opts.cycle_threshold
                && opts.preserve_reuse
                && has_reuse(insn);
            match clause {
                Clause::Range => rep.c1 += 1,
                Clause::PlainHold => rep.c2 += 1,
                Clause::NopAfter15 => rep.c2n += 1,
                Clause::PlainTwoAtTen => rep.c3 += 1,
                Clause::Keep => rep.kept += 1,
            }
            let want = clause.yield_flag();
            if insn.ctrl.yield_flag != want {
                if want {
                    rep.set += 1;
                } else {
                    rep.cleared += 1;
                }
                insn.ctrl.yield_flag = want;
            }
            if !want && drop_reuse(insn) {
                rep.reuse_dropped += 1;
            }
            (want, suppressed)
        };
        prev_stall = st;
        prev_yield = final_yield;
        prev_is_branch = k == Kind::Branch;
        if !final_yield || reuse_suppressed_c3 {
            c = 0;
        } else if !(opts.skip_never_executed && is_never_executed(insn)) {
            c = c.saturating_add(st as u32);
        }
    }
    rep
}

/// Bitmask of real vector predicates (`P0..P6`, bit `p`) written by a fixed-latency ALU word.
fn vector_pred_defs(insn: &Instruction) -> u8 {
    let mut mask = 0u8;
    match insn.opcode.as_str() {
        "IADD3" | "ISETP" | "FSETP" | "DSETP" | "HSETP2" | "PLOP3" | "IMNMX" => {
            // First two predicate operands (counting PT slots as well) are outputs;
            // any 3rd+ predicate operand is an input and must never shift into ord < 2.
            let mut ord = 0usize;
            for o in &insn.operands {
                if let Operand::Pred { num, .. } = o {
                    if ord < 2 && *num < 7 {
                        mask |= 1u8 << *num;
                    }
                    ord += 1;
                }
            }
        }
        "LEA" | "IADD" | "IMAD" => {
            // Carry-out sits at operand index 1 (behind the register destination); trailing predicate on .X is carry-in.
            if let Some(Operand::Pred { num, .. }) = insn.operands.get(1) {
                if *num < 7 {
                    mask |= 1u8 << *num;
                }
            }
        }
        "LOP3" | "ELECT" => {
            if let Some(Operand::Pred { num, .. }) = insn.operands.first() {
                if *num < 7 {
                    mask |= 1u8 << *num;
                }
            }
        }
        "VOTE" => match insn.operands.first() {
            Some(Operand::Pred { num, .. }) => {
                if *num < 7 {
                    mask |= 1u8 << *num;
                }
            }
            Some(Operand::Reg { .. }) => {
                if let Some(Operand::Pred { num, .. }) = insn.operands.get(1) {
                    if *num < 7 {
                        mask |= 1u8 << *num;
                    }
                }
            }
            _ => {}
        },
        _ => {}
    }
    mask
}

/// Bitmasks `(carry_operand_uses, guard_uses)` of real vector predicates (`P0..P6`) read by `insn`.
fn vector_pred_carry_and_guard_uses(insn: &Instruction) -> (u8, u8) {
    let mut carry = 0u8;
    let mut guard = 0u8;
    if let Some(g) = &insn.guard {
        if !g.uniform && g.pred < 7 {
            guard |= 1u8 << g.pred;
        }
    }
    let is_x = insn.modifiers.iter().any(|m| m == ".X");
    let op = insn.opcode.as_str();
    if is_x {
        if op == "IADD3" {
            let mut ord = 0usize;
            for o in &insn.operands {
                if let Operand::Pred { num, .. } = o {
                    if ord >= 2 && *num < 7 {
                        carry |= 1u8 << *num;
                    }
                    ord += 1;
                }
            }
        } else if let Some(Operand::Pred { num, .. }) = insn
            .operands
            .iter()
            .rev()
            .find(|o| matches!(o, Operand::Pred { .. }))
        {
            if *num < 7 {
                carry |= 1u8 << *num;
            }
        }
    } else if matches!(op, "SEL" | "FSEL" | "DSEL") {
        if let Some(Operand::Pred { num, .. }) = insn
            .operands
            .iter()
            .rev()
            .find(|o| matches!(o, Operand::Pred { .. }))
        {
            if *num < 7 {
                carry |= 1u8 << *num;
            }
        }
    } else if op == "VOTEU" {
        if let Some(Operand::Pred { num, .. }) = insn
            .operands
            .iter()
            .rev()
            .find(|o| matches!(o, Operand::Pred { .. }))
        {
            if *num < 7 {
                guard |= 1u8 << *num;
            }
        }
    }
    (carry, guard)
}

/// Bitmask of real uniform predicates (`UP0..UP6`, bit `u`) written by a fixed-latency ALU word.
fn uniform_pred_defs(insn: &Instruction) -> u8 {
    let mut mask = 0u8;
    match insn.opcode.as_str() {
        "UISETP" | "UFSETP" | "UPLOP3" | "UIADD3" | "UIMNMX" => {
            let mut ord = 0usize;
            for o in &insn.operands {
                if let Operand::UPred { num, .. } = o {
                    if ord < 2 && *num < 7 {
                        mask |= 1u8 << *num;
                    }
                    ord += 1;
                }
            }
        }
        "ULEA" | "UIADD" | "UIMAD" => {
            if let Some(Operand::UPred { num, .. }) = insn.operands.get(1) {
                if *num < 7 {
                    mask |= 1u8 << *num;
                }
            }
        }
        "ULOP3" | "UR2UP" | "R2UP" => {
            if let Some(Operand::UPred { num, .. }) = insn.operands.first() {
                if *num < 7 {
                    mask |= 1u8 << *num;
                }
            }
        }
        "VOTEU" => match insn.operands.first() {
            Some(Operand::UPred { num, .. }) => {
                if *num < 7 {
                    mask |= 1u8 << *num;
                }
            }
            Some(Operand::UReg { .. }) => {
                if let Some(Operand::UPred { num, .. }) = insn.operands.get(1) {
                    if *num < 7 {
                        mask |= 1u8 << *num;
                    }
                }
            }
            _ => {}
        },
        _ => {}
    }
    mask
}

/// Bitmask of real uniform predicates (`UP0..UP6`) consumed by `insn` as a `@UPx` guard or as a
/// `tcgen05` (`UTC*MMA` / `UTCBAR`) accumulator/control predicate operand (`acc_op`).
fn uniform_pred_tcgen05_and_guard_uses(insn: &Instruction) -> u8 {
    let mut mask = 0u8;
    if let Some(g) = &insn.guard {
        if g.uniform && g.pred < 7 {
            mask |= 1u8 << g.pred;
        }
    }
    if matches!(
        insn.opcode.as_str(),
        "UTCHMMA" | "UTCQMMA" | "UTCOMMA" | "UTCIMMA" | "UTCMMA" | "UTCBAR"
    ) {
        for o in &insn.operands {
            if let Operand::UPred { num, .. } = o {
                if *num < 7 {
                    mask |= 1u8 << *num;
                }
            }
        }
    }
    mask
}

/// B300 `sm_103a` carry/guard yield-hazard guardrail (extending K4-L `L5-2` below `S12` + RD9
/// `tcgen05` `UP0..UP6` holds & `[Y=1, S12..S15]` belt-and-suspenders): clears `yield_flag` (and
/// drops `.reuse` marks on newly flagless words) on any non-frozen plain fixed-latency ALU hold
/// (`stall >= 3`, no barrier armed) that produces or holds a live vector predicate (`P0..P6`)
/// consumed by a carry-in (`.X` / `SEL` / `FSEL`) or `@P` guard consumer, OR a live uniform
/// predicate (`UP0..UP6`) feeding a `UTC*MMA`/`UTCBAR` `acc_op` or `@UPx` guard within the
/// fixed-latency hold window, plus any non-frozen `stall >= 12` word.
///
/// Hand-scheduled (`hand_sched`) words, stalls, wait masks, and barriers are never modified.
pub fn guard_sm103a_carry_yield(insns: &mut [Instruction]) -> Sm103aCarryYieldReport {
    const WINDOW: usize = 24;
    const MAX_CARRY_DIST: u32 = 11;
    const MAX_GUARD_DIST: u32 = 13;
    const MAX_UGUARD_DIST: u32 = 12;

    let n = insns.len();
    let mut clear_mask = vec![false; n];

    for d in 0..n {
        if kind(&insns[d]) != Kind::Alu || arms_barrier(&insns[d]) {
            continue;
        }
        let mut live = vector_pred_defs(&insns[d]);
        let mut live_up = uniform_pred_defs(&insns[d]);
        if live == 0 && live_up == 0 {
            continue;
        }
        let mut dist: u32 = insns[d].ctrl.stall as u32;
        let end = (d + 1 + WINDOW).min(n);
        for c in (d + 1)..end {
            let (carry_u, guard_u) = vector_pred_carry_and_guard_uses(&insns[c]);
            let up_u = uniform_pred_tcgen05_and_guard_uses(&insns[c]);
            let hit_carry = (live & carry_u) != 0 && dist <= MAX_CARRY_DIST;
            let hit_guard = (live & guard_u) != 0 && dist <= MAX_GUARD_DIST;
            let hit_up = (live_up & up_u) != 0 && dist <= MAX_UGUARD_DIST;
            if hit_carry || hit_guard || hit_up {
                for (k, ins) in insns.iter().enumerate().take(c).skip(d) {
                    let hold_ok = if hit_up {
                        matches!(kind(ins), Kind::Alu | Kind::Nop)
                    } else {
                        kind(ins) == Kind::Alu
                    };
                    if !ins.hand_sched
                        && hold_ok
                        && !arms_barrier(ins)
                        && ins.ctrl.stall >= 3
                        && ins.ctrl.yield_flag
                    {
                        clear_mask[k] = true;
                    }
                }
            }
            // Stop at unconditional control transfers.
            let is_uncond_branch = kind(&insns[c]) == Kind::Branch
                && insns[c].guard.as_ref().is_none_or(|g| g.pred >= 7)
                && !insns[c].operands.iter().any(|o| {
                    matches!(o, Operand::Pred { num, .. } | Operand::UPred { num, .. } if *num < 7)
                });
            if is_uncond_branch {
                break;
            }
            // An unguarded writer of a predicate kills our earlier definition of that predicate.
            if insns[c].guard.as_ref().is_none_or(|g| g.pred >= 7) {
                live &= !vector_pred_defs(&insns[c]);
                live_up &= !uniform_pred_defs(&insns[c]);
                if live == 0 && live_up == 0 {
                    break;
                }
            }
            dist = dist.saturating_add(insns[c].ctrl.stall as u32);
            if dist > MAX_GUARD_DIST {
                break;
            }
        }
    }

    // Belt-and-suspenders RD9 enforcement: on sm_103a, any non-frozen stall >= 12 must have Y=0.
    for (i, ins) in insns.iter().enumerate() {
        if !ins.hand_sched && ins.ctrl.stall >= 12 && ins.ctrl.yield_flag {
            clear_mask[i] = true;
        }
    }

    let mut rep = Sm103aCarryYieldReport::default();
    for (i, ins) in insns.iter_mut().enumerate() {
        if clear_mask[i] {
            ins.ctrl.yield_flag = false;
            rep.cleared += 1;
            if drop_reuse(ins) {
                rep.reuse_dropped += 1;
            }
        }
    }
    rep
}

/// Summary of [`guard_r2ur_stage0_and_stall12_yield`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct R2urStage0YieldReport {
    /// Non-frozen `R2UR` instructions cleared from `Y=1` to `Y=0` for a Stage-0 consumer (RD8 C11).
    pub cleared_r2ur: usize,
    /// Non-frozen instructions with `stall >= 12` cleared from `Y=1` to `Y=0` (RD9 Front V / OPEX).
    pub cleared_stall_ge12: usize,
    /// `.reuse` flags dropped from words whose `yield_flag` was cleared.
    pub reuse_dropped: usize,
}

fn is_r2ur_stage0_consumer_op(op: &str) -> bool {
    matches!(
        op,
        "LDCU"
            | "LDS"
            | "STS"
            | "LDL"
            | "STL"
            | "LDG"
            | "STG"
            | "LDGSTS"
            | "ATOMS"
            | "ATOMG"
            | "ATOM"
            | "RED"
            | "REDG"
            | "ARRIVES"
            | "SYNCS"
            | "UGETNEXTWORKID"
            | "UTCBAR"
            | "UTCCP"
            | "UTCATOMSWS"
            | "UTCSHIFT"
            | "UBLKCP"
            | "UBLKPF"
            | "UBLKRED"
            | "UMEMSETS"
            | "CCTL"
            | "UTMACCTL"
            | "UTMAREDG"
            | "STTM"
            | "LDTM"
            | "UTMALDG"
            | "UTMASTG"
            | "UTMAPF"
            | "UTCHMMA"
            | "UTCQMMA"
            | "UTCIMMA"
            | "UTCMMA"
            | "UTCOMMA"
    )
}

/// Uniform registers written by an `R2UR` instruction (bit `u` set for `UR<u>`, `u < 63`).
fn r2ur_dst_ureg_mask(insn: &Instruction) -> u64 {
    if insn.opcode != "R2UR" || is_never_executed(insn) {
        return 0;
    }
    let is_64 = insn.modifiers.iter().any(|m| m.eq_ignore_ascii_case(".64"));
    // Both `R2UR URd, Rs` (op 0) and `R2UR Pd, URd, Rs` (op 1).
    for op in insn.operands.iter().take(2) {
        if let Operand::UReg { num, is_zero: false, .. } = *op {
            if num < 63 {
                let mut m = 1u64 << num;
                if is_64 && num + 1 < 63 {
                    m |= 1u64 << (num + 1);
                }
                return m;
            }
        }
    }
    0
}

/// Uniform registers unconditionally overwritten by `insn` (for killing an earlier `R2UR` def).
fn uncond_dst_ureg_mask(insn: &Instruction) -> u64 {
    if is_never_executed(insn) {
        return 0;
    }
    let is_uncond = insn.guard.as_ref().is_none_or(|g| g.pred >= 7);
    if !is_uncond {
        return 0;
    }
    let op = insn.opcode.as_str();
    let is_u_writer = op.starts_with('U')
        || matches!(op, "R2UR" | "S2UR" | "LDCU" | "CS2UR" | "VOTEU");
    if !is_u_writer {
        return 0;
    }
    let is_64 = insn.modifiers.iter().any(|m| {
        m.eq_ignore_ascii_case(".64") || m.eq_ignore_ascii_case(".WIDE")
    });
    let is_128 = insn.modifiers.iter().any(|m| m.eq_ignore_ascii_case(".128"));
    for operand in insn.operands.iter().take(2) {
        if let Operand::UReg { num, is_zero: false, .. } = *operand {
            if num < 63 {
                let width: u8 = if is_128 { 4 } else if is_64 { 2 } else { 1 };
                let mut m = 0u64;
                for k in 0..width {
                    if num + k < 63 {
                        m |= 1u64 << (num + k);
                    }
                }
                return m;
            }
        }
    }
    0
}

/// Uniform registers read by a Stage-0 consumer (desc[UR], [..+UR], c[..][UR], and source UReg).
fn stage0_read_ureg_mask(insn: &Instruction) -> u64 {
    if is_never_executed(insn) {
        return 0;
    }
    let mut mask = 0u64;
    let first_is_ur_dst = matches!(
        insn.opcode.as_str(),
        "LDCU" | "UGETNEXTWORKID"
    );
    let is_64_addr = insn.modifiers.iter().any(|m| m.eq_ignore_ascii_case(".64"));
    for (idx, op) in insn.operands.iter().enumerate() {
        match *op {
            Operand::Desc { ur_idx, .. } => {
                if ur_idx < 63 {
                    mask |= 1u64 << ur_idx;
                    if ur_idx + 1 < 63 {
                        mask |= 1u64 << (ur_idx + 1);
                    }
                }
            }
            Operand::Addr { ur_reg: Some(u), ref base_reg_suffix, .. } => {
                if u < 63 {
                    mask |= 1u64 << u;
                    let wide = is_64_addr
                        || base_reg_suffix
                            .as_deref()
                            .is_some_and(|s| s.eq_ignore_ascii_case(".64"))
                        || matches!(
                            insn.opcode.as_str(),
                            "UBLKCP" | "UBLKPF" | "UBLKRED" | "CCTL" | "UTMACCTL"
                        );
                    if wide && u + 1 < 63 {
                        mask |= 1u64 << (u + 1);
                    }
                }
            }
            Operand::ConstMem { ur_reg: Some(u), .. } => {
                if u < 63 {
                    mask |= 1u64 << u;
                }
            }
            Operand::UReg { num, is_zero: false, .. } => {
                if idx == 0 && first_is_ur_dst {
                    continue;
                }
                if num < 63 {
                    mask |= 1u64 << num;
                    if num + 1 < 63
                        && matches!(
                            insn.opcode.as_str(),
                            "UTCHMMA"
                                | "UTCQMMA"
                                | "UTCIMMA"
                                | "UTCMMA"
                                | "UTCOMMA"
                                | "UTMALDG"
                                | "UTMASTG"
                                | "UTMAPF"
                        )
                    {
                        mask |= 1u64 << (num + 1);
                    }
                }
            }
            _ => {}
        }
    }
    mask
}

/// Universal Blackwell RD8/RD9 yield guardrail (SM120 / SM121a / SM100a / SM103a):
///
/// 1. **RD8 Front U C11 (`R2UR -> Stage-0`):** Hardware scoreboards do not interlock `R2UR`, and
///    feeding a Tier-3 Stage-0 consumer (`LDCU`/`LDS`/`STS`/`LDG`/`STG`/`LDGSTS`/`ARRIVES`/
///    `SYNCS`/`UTMALDG`/`UTCHMMA`/...) without at least one `Y=0` instruction between `R2UR` and
///    the consumer silently reads stale uniform data on both SM120 and B300. Whenever a non-frozen
///    `R2UR` with `yield_flag == true` reaches a Stage-0 consumer within the block with no
///    intervening `Y=0`, clears `R2UR.ctrl.yield_flag = false` (0 extra cycles).
/// 2. **RD9 Front V (`RD9_B300_Y1_STALL_GE12` / SM120 OPEX):** Any non-frozen instruction with
///    `stall >= 12` and `yield_flag == true` collapses to `<= 1..7c` on B300 and is illegal OPEX on
///    SM120; enforces `yield_flag = false` unconditionally.
///
/// Frozen (`hand_sched`) instructions, stalls, wait masks, and barriers are never modified.
pub fn guard_r2ur_stage0_and_stall12_yield(insns: &mut [Instruction]) -> R2urStage0YieldReport {
    let n = insns.len();
    let mut rep = R2urStage0YieldReport::default();

    // Pass 1: enforce stall >= 12 => yield_flag = false on every non-frozen instruction.
    for ins in insns.iter_mut() {
        if !ins.hand_sched && ins.ctrl.stall >= 12 && ins.ctrl.yield_flag {
            ins.ctrl.yield_flag = false;
            rep.cleared_stall_ge12 += 1;
            if drop_reuse(ins) {
                rep.reuse_dropped += 1;
            }
        }
    }

    // Pass 2: RD8 C11 — ensure every non-frozen `R2UR` feeding a Stage-0 consumer has at least
    // one `Y=0` on `R2UR` or before the consumer.
    let mut clear_r2ur = vec![false; n];
    for d in 0..n {
        if insns[d].hand_sched || !insns[d].ctrl.yield_flag {
            continue;
        }
        let mut live = r2ur_dst_ureg_mask(&insns[d]);
        if live == 0 {
            continue;
        }
        for c in (d + 1)..n {
            // If an intervening instruction already carries Y=0, the Stage-0 drain condition holds.
            if c > d + 1 && !insns[c - 1].ctrl.yield_flag {
                break;
            }
            if is_r2ur_stage0_consumer_op(&insns[c].opcode)
                && (live & stage0_read_ureg_mask(&insns[c])) != 0
            {
                clear_r2ur[d] = true;
                break;
            }
            // Stop at unconditional control transfers (EXIT, RET, unguarded BRA/BRX).
            let is_uncond_branch = kind(&insns[c]) == Kind::Branch
                && insns[c].guard.as_ref().is_none_or(|g| g.pred >= 7);
            if is_uncond_branch {
                break;
            }
            live &= !uncond_dst_ureg_mask(&insns[c]);
            if live == 0 {
                break;
            }
        }
    }

    for (i, ins) in insns.iter_mut().enumerate() {
        if clear_r2ur[i] {
            ins.ctrl.yield_flag = false;
            rep.cleared_r2ur += 1;
            if drop_reuse(ins) {
                rep.reuse_dropped += 1;
            }
        }
    }
    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(src: &str, addr: u32, stall: u8, yield_flag: bool) -> Instruction {
        let mut i = crate::parse_sass(src, addr).unwrap();
        i.hand_sched = false;
        i.ctrl.stall = stall;
        i.ctrl.yield_flag = yield_flag;
        i.ctrl.read_bar = 7;
        i.ctrl.write_bar = 7;
        i.ctrl.wait_mask = 0;
        i
    }

    #[test]
    fn parse_value_accepts_expected_forms_and_refuses_bad_ones() {
        assert_eq!(parse_value(""), Ok(None));
        assert_eq!(parse_value("0"), Ok(None));
        assert_eq!(parse_value("1"), Ok(Some(StripKinds::ALL)));
        assert_eq!(parse_value("none"), Ok(Some(StripKinds::NONE)));
        assert_eq!(
            parse_value("alu,nop"),
            Ok(Some(StripKinds { alu: true, mma: false, nop: true }))
        );
        assert_eq!(
            parse_value("qmma"),
            Ok(Some(StripKinds { alu: false, mma: true, nop: false }))
        );
        assert_eq!(parse_value("mma"), parse_value("qmma"));
        assert_eq!(StripKinds::ALL.to_string(), "alu,mma,nop");
        assert_eq!(StripKinds::NONE.to_string(), "none");
        assert_eq!(
            StripKinds { alu: true, mma: false, nop: true }.to_string(),
            "alu,nop"
        );
        for bad in ["2", "bogus", "load", "store", "sync", "branch", "alu,", ",alu", "alu,alu", "mma,qmma", "none,alu"] {
            assert!(parse_value(bad).is_err(), "expected refusal for {bad:?}");
        }
    }

    #[test]
    fn evaluate_and_apply_cover_all_clauses_and_hand_sched() {
        let mut k = vec![
            mk("MOV R1, R2", 0x00, 1, false),       // S01 -> Y (C: 0 -> 1)
            mk("@!PT MOV R3, R2", 0x10, 9, true),   // S09 plain hold -> off (clause 2, C -> 0)
            mk("LDG.E R4, desc[UR8][R2.64]", 0x20, 5, false), // non-plain S05 -> Y (C: 0 -> 5)
            mk("SYNCS.ARRIVE.TRANS64.A1T0 [R2]", 0x30, 5, false), // sync S05 -> Y (C: 5 -> 10)
            mk("MOV R5, R2.reuse", 0x40, 2, true),  // plain S02, C=10 -> off (clause 3) + drop reuse
            mk("IADD3 R6, PT, PT, R1, R2, RZ", 0x50, 15, true), // S15 -> off (clause 1)
            mk("NOP", 0x60, 1, true),               // NOP behind flagless S15 -> off (clause 2n)
        ];
        // A plain opcode that arms a write barrier is NOT plain.
        let mut f2f = mk("F2F.BF16.F32 R7, R5", 0x70, 4, false);
        f2f.ctrl.write_bar = 2;
        k.push(f2f);
        // A hand-scheduled word stays untouched by apply().
        let mut frozen = mk("MOV R8, R2", 0x80, 6, true);
        frozen.hand_sched = true;
        k.push(frozen);

        let labels = HashSet::new();
        let dec = evaluate(&k, &labels, StripKinds::ALL);
        assert_eq!(
            dec.iter().map(|d| d.clause).collect::<Vec<_>>(),
            vec![
                Clause::Keep,
                Clause::PlainHold,
                Clause::Keep,
                Clause::Keep,
                Clause::PlainTwoAtTen,
                Clause::Range,
                Clause::NopAfter15,
                Clause::Keep,
                Clause::PlainHold,
            ]
        );

        let before_ctrl: Vec<(u8, u8, u8, u8)> = k
            .iter()
            .map(|x| (x.ctrl.stall, x.ctrl.read_bar, x.ctrl.write_bar, x.ctrl.wait_mask))
            .collect();
        let rep = apply(&mut k, &labels, StripKinds::ALL);
        assert_eq!(rep.reuse_dropped, 1);
        assert_eq!(rep.c1, 1);
        assert_eq!(rep.c2, 1);
        assert_eq!(rep.c2n, 1);
        assert_eq!(rep.c3, 1);
        assert_eq!(rep.kept, 4);
        assert!(k[8].ctrl.yield_flag, "hand_sched word must remain untouched");
        assert!(
            k[4].operands.iter().all(|o| !matches!(o, Operand::Reg { reuse: true, .. })),
            "flagless word must drop .reuse"
        );
        let after_ctrl: Vec<(u8, u8, u8, u8)> = k
            .iter()
            .map(|x| (x.ctrl.stall, x.ctrl.read_bar, x.ctrl.write_bar, x.ctrl.wait_mask))
            .collect();
        assert_eq!(before_ctrl, after_ctrl, "no non-flag control field may move");
    }

    #[test]
    fn guard_sm103a_carry_yield_clears_carry_and_guard_holds_only() {
        let mut k = vec![
            mk("@!P1 IADD3 R14, P2, PT, R19.reuse, R14, RZ", 0x00, 5, true), // direct carry hold -> clear + drop reuse
            mk("@!P1 IADD3.X R15, PT, PT, RZ, R15, RZ, P2, !PT", 0x10, 1, true),
            mk("@!P0 IADD3 R12, P3, PT, R16, R12, RZ", 0x20, 4, true),       // d1 carry hold -> clear
            mk("@!P1 LDG.E.U8.CONSTANT R22, desc[UR12][R14.64]", 0x30, 1, true),
            mk("@!P0 IADD3.X R13, PT, PT, R17, R13, RZ, P3, !PT", 0x40, 5, true), // reads P3, writes PT -> stays Y
            mk("IMAD R28, R18, 0x3, R21", 0x50, 5, true),                     // ordinary ALU hold -> stays Y
        ];
        let mut frozen = mk("IADD3 R20, P4, PT, R18, R19, RZ", 0x60, 5, true);
        frozen.hand_sched = true;
        k.push(frozen);
        k.push(mk("IADD3.X R21, PT, PT, RZ, R21, RZ, P4, !PT", 0x70, 1, true));

        let rep = guard_sm103a_carry_yield(&mut k);
        assert_eq!(rep.cleared, 2);
        assert_eq!(rep.reuse_dropped, 1);
        assert!(!k[0].ctrl.yield_flag, "d0 IADD3 P2 carry hold must be flagless");
        assert!(
            k[0].operands.iter().all(|o| !matches!(o, Operand::Reg { reuse: true, .. })),
            "cleared carry hold must drop .reuse"
        );
        assert!(!k[2].ctrl.yield_flag, "d1 IADD3 P3 carry hold must be flagless");
        assert!(k[4].ctrl.yield_flag, "IADD3.X (writes PT) keeps Y");
        assert!(k[5].ctrl.yield_flag, "non-carry IMAD hold keeps Y");
        assert!(k[6].ctrl.yield_flag, "hand_sched carry producer stays untouched");
    }

    #[test]
    fn vector_pred_defs_counts_pt_slots_and_handles_vote_and_elect() {
        // Pure consumer with PT in both destination slots must NOT shift input P2 into defs.
        assert_eq!(
            vector_pred_defs(&mk("IADD3.X R15, PT, PT, RZ, R15, RZ, P2, !PT", 0x00, 1, true)),
            0,
            "IADD3.X with PT, PT destinations must define 0 predicates"
        );
        assert_eq!(
            vector_pred_defs(&mk("IADD3 R6, P2, PT, R4, 0x1, RZ", 0x00, 1, true)),
            1 << 2
        );
        assert_eq!(
            vector_pred_defs(&mk("IADD3 R6, PT, P2, R4, 0x1, RZ", 0x00, 1, true)),
            1 << 2
        );
        assert_eq!(
            vector_pred_defs(&mk("IADD3 R6, P2, P3, R4, 0x1, RZ", 0x00, 1, true)),
            (1 << 2) | (1 << 3)
        );
        // PLOP3 / ISETP / FSETP / DSETP / HSETP2 / IMNMX with PT in destination slot 1
        // must report ONLY slot 0 (P4), never shifting input P2 into ord < 2.
        assert_eq!(
            vector_pred_defs(&mk("PLOP3.LUT P4, PT, P2, PT, PT, 0xf0, 0x0", 0x00, 1, true)),
            1 << 4
        );
        assert_eq!(
            vector_pred_defs(&mk("PLOP3.LUT PT, PT, P2, P3, P4, 0xf0, 0x0", 0x00, 1, true)),
            0
        );
        assert_eq!(
            vector_pred_defs(&mk("ISETP.GT.U32.AND P4, PT, R5, 0x3, P2", 0x00, 1, true)),
            1 << 4
        );
        assert_eq!(
            vector_pred_defs(&mk("ISETP.NE.U32.AND PT, P4, R5, 0x3, P2", 0x00, 1, true)),
            1 << 4
        );
        assert_eq!(
            vector_pred_defs(&mk("FSETP.GT.FTZ.AND P4, PT, R5, RZ, P2", 0x00, 1, true)),
            1 << 4
        );
        assert_eq!(
            vector_pred_defs(&mk("DSETP.GT.AND P4, PT, R4, R6, P2", 0x00, 1, true)),
            1 << 4
        );
        assert_eq!(
            vector_pred_defs(&mk("HSETP2.GT.AND P4, PT, R4, R5, P2", 0x00, 1, true)),
            1 << 4
        );
        assert_eq!(
            vector_pred_defs(&mk("IMNMX P4, PT, R4, R5, 0x0, P2, !PT", 0x00, 1, true)),
            1 << 4
        );
        // VOTE_P_P, VOTE_R_P_P, and ELECT_P_UR_P destination predicate forms.
        assert_eq!(
            vector_pred_defs(&mk("VOTE.ALL P1, !P0", 0x00, 1, true)),
            1 << 1
        );
        assert_eq!(
            vector_pred_defs(&mk("VOTE.ALL PT, !P0", 0x00, 1, true)),
            0
        );
        assert_eq!(
            vector_pred_defs(&mk("VOTE.ANY R4, P1, P0", 0x00, 1, true)),
            1 << 1
        );
        assert_eq!(
            vector_pred_defs(&mk("VOTE.ANY R4, PT, P0", 0x00, 1, true)),
            0
        );
        assert_eq!(
            vector_pred_defs(&mk("ELECT P1, UR79, P2", 0x00, 1, true)),
            1 << 1
        );
        assert_eq!(
            vector_pred_defs(&mk("ELECT PT, UR79, P2", 0x00, 1, true)),
            0
        );
    }

    #[test]
    fn guard_sm103a_carry_yield_preserves_live_pred_across_pt_dest_readers() {
        // Intervening PLOP3.LUT P4, PT, P2, PT, PT reads P2 without defining it; IADD3 P2 hold must clear Y.
        let mut k = vec![
            mk("IADD3 R6, P2, PT, R4, 0x1, RZ", 0x00, 5, true),
            mk("PLOP3.LUT P4, PT, P2, PT, PT, 0xf0, 0x0", 0x10, 1, true),
            mk("IADD3.X R7, PT, PT, RZ, R5, RZ, P2, !PT", 0x20, 1, true),
        ];
        let rep = guard_sm103a_carry_yield(&mut k);
        assert_eq!(rep.cleared, 1);
        assert!(
            !k[0].ctrl.yield_flag,
            "IADD3 P2 carry hold must be cleared despite intervening PLOP3 reading P2"
        );

        // Intervening ISETP.GT P4, PT, ..., P2 reads P2 without defining it; ISETP.NE P2 hold must clear Y.
        let mut k2 = vec![
            mk("ISETP.NE.U32.AND P2, PT, R4, RZ, PT", 0x00, 5, true),
            mk("ISETP.GT.U32.AND P4, PT, R5, 0x3, P2", 0x10, 8, true),
            mk("@P2 IADD3 R6, PT, PT, R4, R5, RZ", 0x20, 5, true),
            mk("@P4 IADD3 R7, PT, PT, R6, R4, RZ", 0x30, 5, true),
        ];
        let rep2 = guard_sm103a_carry_yield(&mut k2);
        assert_eq!(rep2.cleared, 3);
        assert!(!k2[0].ctrl.yield_flag, "ISETP P2 guard hold must be cleared");
        assert!(!k2[1].ctrl.yield_flag, "ISETP P4 guard hold must be cleared");
        assert!(!k2[2].ctrl.yield_flag, "hold ahead of @P4 consumer must be cleared");
        assert!(k2[3].ctrl.yield_flag, "@P4 consumer keeps Y");

        // VOTE_R_P_P and ELECT predicate producers are tracked both as defs and as kills.
        let mut k3 = vec![
            mk("VOTE.ANY R4, P2, P0", 0x00, 5, true),
            mk("@P2 IADD3 R6, PT, PT, R4, R5, RZ", 0x10, 1, true),
        ];
        assert_eq!(guard_sm103a_carry_yield(&mut k3).cleared, 1);
        assert!(!k3[0].ctrl.yield_flag, "VOTE_R_P_P P2 guard hold must be cleared");

        let mut k4 = vec![
            mk("ELECT P2, UR79, PT", 0x00, 5, true),
            mk("@P2 IADD3 R6, PT, PT, R4, R5, RZ", 0x10, 1, true),
        ];
        assert_eq!(guard_sm103a_carry_yield(&mut k4).cleared, 1);
        assert!(!k4[0].ctrl.yield_flag, "ELECT P2 guard hold must be cleared");

        let mut k5 = vec![
            mk("IADD3 R6, P2, PT, R4, 0x1, RZ", 0x00, 5, true),
            mk("VOTE.ANY R4, P2, P0", 0x10, 5, true),
            mk("@P2 IADD3 R7, PT, PT, R4, R5, RZ", 0x20, 1, true),
        ];
        assert_eq!(guard_sm103a_carry_yield(&mut k5).cleared, 1);
        assert!(k5[0].ctrl.yield_flag, "killed earlier P2 hold stays Y");
        assert!(!k5[1].ctrl.yield_flag, "live VOTE_R_P_P P2 hold is cleared");

        // VOTEU reading vector predicate P2 keeps preceding fixed-latency hold flagless.
        let mut k6 = vec![
            mk("ISETP.LT.AND P2, PT, R24, UR6, PT", 0x00, 11, true),
            mk("MOV R12, R24", 0x10, 2, true),
            mk("VOTEU.ALL UP0, P2", 0x20, 5, true),
        ];
        assert_eq!(guard_sm103a_carry_yield(&mut k6).cleared, 1);
        assert!(!k6[0].ctrl.yield_flag, "ISETP P2 hold feeding VOTEU must be flagless");
    }

    #[test]
    fn check_frozen_listings_from_env_or_embedded_sample() {
        let embedded = ".entry sample
    .reg R0-R15
    [B------:R-:W0:Y:S05] S2R R2, SR_TID.X ;
    [B0-----:R-:W-:Y:S05] BRA L_end ;
L_blk:
    [B------:R-:W-:Y:S01] @!PT MOV R3, R2 ;
    [B------:R-:W-:Y:S02] MOV R4, R2 ;
    [B------:R-:W-:-:S15] IADD3 R5, PT, PT, R2, 0x1, RZ ;
    [B------:R-:W-:-:S01] NOP ;
L_end:
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
";
        let sf = crate::sass_file::parse_sass_file_str(embedded).unwrap();
        let def = &sf.kernels[0];
        let labels = label_set(&def.labels, &def.instructions, def.instructions.len());
        let dec = evaluate(&def.instructions, &labels, StripKinds::ALL);
        for (i, (ins, d)) in def.instructions.iter().zip(&dec).enumerate() {
            assert_eq!(d.yield_flag, ins.ctrl.yield_flag, "embedded mismatch at [{i}] {}", ins.raw_text);
        }

        // Optional external acceptance check on frozen vendor listings supplied via env (colon-separated paths).
        let Ok(paths) = std::env::var("CUBIT_FLAG_RULE_LISTINGS") else {
            return;
        };
        let mut total_words = 0usize;
        let mut total_bad = 0usize;
        for path in paths.split(':').filter(|s| !s.is_empty()) {
            let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
            let sf = crate::sass_file::parse_sass_file_str(&text)
                .unwrap_or_else(|e| panic!("parse {path}: {e}"));
            assert_eq!(sf.kernels.len(), 1, "expected 1 kernel in {path}");
            let def = &sf.kernels[0];
            let labels = label_set(&def.labels, &def.instructions, def.instructions.len());
            let dec = evaluate(&def.instructions, &labels, StripKinds::ALL);
            let bad: Vec<usize> = def
                .instructions
                .iter()
                .zip(&dec)
                .enumerate()
                .filter_map(|(i, (ins, d))| (d.yield_flag != ins.ctrl.yield_flag).then_some(i))
                .collect();
            let (mut c1, mut c2, mut c2n, mut c3, mut keep) = (0, 0, 0, 0, 0);
            for d in &dec {
                match d.clause {
                    Clause::Range => c1 += 1,
                    Clause::PlainHold => c2 += 1,
                    Clause::NopAfter15 => c2n += 1,
                    Clause::PlainTwoAtTen => c3 += 1,
                    Clause::Keep => keep += 1,
                }
            }
            let ablations = [
                ("q=9", Options { cycle_threshold: 9, ..Options::new(StripKinds::ALL) }),
                ("q=11", Options { cycle_threshold: 11, ..Options::new(StripKinds::ALL) }),
                ("no_label", Options { reset_at_label: false, ..Options::new(StripKinds::ALL) }),
                ("no_branch", Options { reset_after_branch: false, ..Options::new(StripKinds::ALL) }),
                ("count_notpt", Options { skip_never_executed: false, ..Options::new(StripKinds::ALL) }),
                ("no_nop15", Options { nop_after_15: false, ..Options::new(StripKinds::ALL) }),
                ("bar_plain", Options { barrier_keeps_flag: false, ..Options::new(StripKinds::ALL) }),
                ("no_c1", Options { clause_one: false, ..Options::new(StripKinds::ALL) }),
            ];
            let abl_summary: Vec<String> = ablations
                .iter()
                .map(|(name, opts)| {
                    let ad = evaluate_with_options(&def.instructions, &labels, *opts);
                    let diff = def
                        .instructions
                        .iter()
                        .zip(&ad)
                        .filter(|(ins, d)| d.yield_flag != ins.ctrl.yield_flag)
                        .count();
                    format!("{name}={diff}")
                })
                .collect();
            eprintln!(
                "FLAG_RULE_LISTING {path}: words={} matched={} bad={} | c1={} c2={} c2n={} c3={} keep={} | ablations: {}",
                def.instructions.len(),
                def.instructions.len() - bad.len(),
                bad.len(),
                c1,
                c2,
                c2n,
                c3,
                keep,
                abl_summary.join(" ")
            );
            total_words += def.instructions.len();
            total_bad += bad.len();
            assert!(bad.is_empty(), "{path}: {} mismatches, first {:?}", bad.len(), &bad[..bad.len().min(10)]);
        }
        eprintln!("FLAG_RULE_TOTAL: matched {}/{total_words} (bad={total_bad})", total_words - total_bad);
        assert_eq!(total_bad, 0);
    }

    #[test]
    fn guard_r2ur_stage0_and_stall12_enforces_rd8_c11_and_rd9_laws() {
        // 1. R2UR (Y=1) -> intervening Y=1 ALU -> LDG.E.64 desc[UR4] must clear Y on R2UR
        let mut k1 = vec![
            mk("R2UR UR4, R8 ;", 0x00, 1, true),
            mk("IADD3 R6, PT, PT, R6, 0x1, RZ ;", 0x10, 6, true),
            mk("IADD3 R7, PT, PT, R7, 0x1, RZ ;", 0x20, 6, true),
            mk("LDG.E.64 R10, desc[UR4][R2.64] ;", 0x30, 1, true),
        ];
        let r1 = guard_r2ur_stage0_and_stall12_yield(&mut k1);
        assert_eq!(r1.cleared_r2ur, 1);
        assert_eq!(r1.cleared_stall_ge12, 0);
        assert!(!k1[0].ctrl.yield_flag, "R2UR feeding Stage-0 LDG must have Y=0");
        assert!(k1[1].ctrl.yield_flag, "intervening ALU stays untouched");

        // 2. Intervening Y=0 already satisfies RD8 C11 -> R2UR stays Y=1
        let mut k2 = vec![
            mk("R2UR UR4, R8 ;", 0x00, 1, true),
            mk("IADD3 R6, PT, PT, R6, 0x1, RZ ;", 0x10, 11, false),
            mk("LDGSTS.E.BYPASS.128 [R4], desc[UR4][R2.64] ;", 0x20, 1, true),
        ];
        let r2 = guard_r2ur_stage0_and_stall12_yield(&mut k2);
        assert_eq!(r2.cleared_r2ur, 0);
        assert!(k2[0].ctrl.yield_flag, "intervening Y=0 already satisfies Stage-0 drain");

        // 3. R2UR -> LDGSTS desc[UR5] (high half of UR4:UR5 pair) with all Y=1 clears Y on R2UR
        let mut k3 = vec![
            mk("R2UR UR5, R9 ;", 0x00, 1, true),
            mk("LDGSTS.E.BYPASS.128 [R4], desc[UR4][R2.64] ;", 0x10, 1, true),
        ];
        let r3 = guard_r2ur_stage0_and_stall12_yield(&mut k3);
        assert_eq!(r3.cleared_r2ur, 1);
        assert!(!k3[0].ctrl.yield_flag);

        // 4. RD9_B300_Y1_STALL_GE12: any non-frozen instruction with stall >= 12 gets Y=0,
        //    while frozen hand_sched instructions remain untouched.
        let mut k4 = vec![
            mk("UMOV UR4, 0x1 ;", 0x00, 12, true),
            mk("UMOV UR5, 0x2 ;", 0x10, 13, true),
        ];
        k4[1].hand_sched = true;
        let r4 = guard_r2ur_stage0_and_stall12_yield(&mut k4);
        assert_eq!(r4.cleared_stall_ge12, 1);
        assert!(!k4[0].ctrl.yield_flag);
        assert!(k4[1].ctrl.yield_flag, "hand_sched word must not be altered");
    }
}
