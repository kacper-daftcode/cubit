//! Register-allocation pass (M4/BARRACUDA b1): plan -> validate -> apply.
//!
//! M4.1 scope: mode "identity" only. The plan maps every structurally-used
//! physical register 1:1 (`virt == phys`). `apply` is the real rewriter of
//! the IR (registers are per-operand struct fields, so a remap is a field
//! rewrite, not text surgery); in identity mode it must report ZERO
//! changed numerals -- that is the machine-checked proof the pass observed
//! every register occurrence the liveness engine knows.
//!
//! Fail-closed doctrine (as M2/M3), RA-level: unknown register-role
//! families stop the run; an incomplete plan (register without a mapping)
//! is an error, never a passthrough; identity drift (changed != 0) is an
//! internal error. SPAN SHAPE observations (odd WIDE/.64 pair bases,
//! non-4-aligned .128/.256 dest quads, R-domain crossing at 255) are
//! REPORTED as `span_notes`, not errors: the M4.1 corpus census on the
//! silicon-certified R0b REFUTED the naive legality readings (see
//! results/fe/M4/M4_1 report): LDG.E.*.128 dest quads appear at R4k+2
//! bases, UIMAD.WIDE appears with odd UR dest (UR13 -- legal), and
//! desc\[URx\] is a separate 8-bit descriptor namespace (UR64..UR252 in
//! certified code) exempt from architectural-UR rules. The only
//! silicon-positive alignment constraint today is the MMA-tuple rule
//! (BUG-037), enforced in the ENCODER -- RA does not double-gate it.
//! `span_notes` is the tripwire channel for M4.2's allocator policy:
//! silicon-unknown shapes get flagged and gate-snapshotted, never
//! silently accepted into NEW allocations without evidence.
//!
//! Non-identity modes (pin-override M4.2, full allocation M4.3) plug in at
//! [`plan_for_mode`]; their text emission goes through the printer, NOT
//! the byte-verbatim path identity uses.
//!
//! M6.1 (pred-liveness-RA, first slice): the plan gained the predicate
//! domains P (P0..P6) and UP (UP0..UP6). 7 = PT/UPT is the constant-true
//! SINK and is never a plan key (same doctrine as RZ=255 / URZ). The
//! rewriter now visits Pred/UPred operands AND the instruction guard
//! (guard = USE; the neg bit never moves). Every mode carries the
//! predicate IDENTITY plan today: moving predicates is M6.2 (pin) /
//! M6.3 (full) territory, and the windowed recorder fails loud if a
//! predicate numeral ever changes before those modes exist. Plan keys
//! come from the STRICT predicate transfer sets (documented superset of
//! predcheck.py, M2); unknown predicate families stop the run exactly
//! like unknown register-role families.

use crate::ir::{Instruction, Operand};
use crate::pred_liveness::{InsLive, PredXfer};
use crate::reg_liveness::{self, InsRegLive, RegDom, RegXfer};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Allocation mode. M4.1 gates `identity`; M4.2 adds `pin` (windowed
/// pin-override splice).
#[derive(Debug, Clone)]
pub enum RaMode {
    Identity,
    Pin(PinPlan),
    /// M4.3b: full allocation FROM ZERO on the lifted kernel -- the plan is
    /// computed by ra_full (linear-scan over liveness span groups) and APPLIED
    /// whole-kernel; emission goes through the M4.3a renderer (no splicing).
    Full,
    /// M4.3b: apply an EXPLICIT whole-kernel renaming plan (the decode-
    /// transfer gate's T0 side; also the future barracuda-side plan intake).
    /// Span-aware by construction: ra_full::audit_injectivity machine-checks
    /// the plan against the kernel liveness before anything is applied.
    ApplyFile(ApplyPlan),
}

/// CLI/pyo3 mode spelling. `pin` carries its plan separately, so this only
/// validates the name; builders live in main.rs / python.rs.
pub fn parse_mode_kind(s: &str) -> Result<&'static str> {
    match s {
        "identity" => Ok("identity"),
        "pin" => Ok("pin"),
        "full" => Ok("full"),
        "apply" => Ok("apply"),
        other => bail!(
            "ra: unknown mode '{other}' (implemented: 'identity', 'pin', 'full' -- \
             pin-override needs a plan, M4.2; full = M4.3b allocate-from-zero)"
        ),
    }
}

/// Legacy single-arg mode parse (identity only; kept for M4.1 callers).
pub fn parse_mode(s: &str) -> Result<RaMode> {
    match parse_mode_kind(s)? {
        "identity" => Ok(RaMode::Identity),
        "full" => Ok(RaMode::Full),
        _ => bail!("ra: mode 'pin' requires a plan (use ra_apply / --plan)"),
    }
}

/// Pin-override plan for ONE kernel (M4.2 R/UR, M6.2 P/UP). The rename
/// applies ONLY to instructions whose index falls inside a declared
/// window; everything outside the windows keeps its numerals (splice
/// semantics).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PinKernelPlan {
    /// `[start, end)` instruction indices, 0-based, end-exclusive
    /// (G8b-window convention). Sorted, non-overlapping (validated).
    #[serde(default)]
    pub windows: Vec<(u32, u32)>,
    /// Partial override map: unlisted registers map to themselves.
    #[serde(default)]
    pub r: BTreeMap<u8, u8>,
    #[serde(default)]
    pub ur: BTreeMap<u8, u8>,
    /// M6.2: predicate override maps. Same splash semantics as r/ur;
    /// 7 (PT/UPT) is the constant-true sink and is rejected on both
    /// sides (validate rule). Predicates have NO spans/geometry, so a
    /// legal pin is a pure boundary-dead permutation inside the window.
    #[serde(default)]
    pub p: BTreeMap<u8, u8>,
    #[serde(default)]
    pub up: BTreeMap<u8, u8>,
}

/// Whole-file pin plan, keyed by kernel name.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PinPlan {
    #[serde(default)]
    pub kernels: BTreeMap<String, PinKernelPlan>,
}

/// M4.3b apply-plan for ONE kernel (string keys match the JSON mirrors).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ApplyPlanKernel {
    #[serde(default)]
    pub r: BTreeMap<String, u8>,
    #[serde(default)]
    pub ur: BTreeMap<String, u8>,
    /// M6.3: predicate-domain maps for apply plans (serde-additive, same
    /// shape as r/ur; keys accept plain numerals or "P3"/"UP2" spellings).
    /// PT/UPT (7) is rejected on keys and values by the sink rule; plans
    /// must pass the per-instruction predicate injectivity audit (the
    /// def-tuple anti-tearing check, see ra_full::audit_pred_injectivity).
    #[serde(default)]
    pub p: BTreeMap<String, u8>,
    #[serde(default)]
    pub up: BTreeMap<String, u8>,
}

impl ApplyPlanKernel {
    pub fn to_plan(&self) -> Result<RegPlan> {
        let mut p = RegPlan::default();
        for (k, v) in &self.r {
            let n: u8 = k.parse().with_context(|| format!("apply plan r key {k:?} not a u8"))?;
            p.r.insert(n, *v);
        }
        for (k, v) in &self.ur {
            let n: u8 = k.parse().with_context(|| format!("apply plan ur key {k:?} not a u8"))?;
            p.ur.insert(n, *v);
        }
        for (k, v) in parse_pred_map(&self.p, "P")? {
            p.p.insert(k, v);
        }
        for (k, v) in parse_pred_map(&self.up, "UP")? {
            p.up.insert(k, v);
        }
        Ok(p)
    }
}

/// Predicate apply-map key parse (M6.3): plain numerals or prefixed
/// "P3"/"UP2" spellings, parsed against the map's own domain prefix.
fn parse_pred_map(m: &BTreeMap<String, u8>, dom: &str) -> Result<Vec<(u8, u8)>> {
    let mut out = Vec::with_capacity(m.len());
    for (k, &v) in m {
        let bare = k.strip_prefix(dom).unwrap_or(k);
        let n: u8 = bare.parse().with_context(|| {
            format!("apply plan {dom} key {k:?} not a u8 (plain numeral or {dom}N)")
        })?;
        out.push((n, v));
    }
    Ok(out)
}

/// Whole-file apply plan, keyed by kernel name. Every kernel of the file
/// must be named (fail-closed: partial application would number-space-mix
/// renamed and unrenamed domains across the same file).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ApplyPlan {
    #[serde(default)]
    pub kernels: BTreeMap<String, ApplyPlanKernel>,
}

impl ApplyPlan {
    fn get(&self, kname: &str) -> Result<&ApplyPlanKernel> {
        self.kernels.get(kname).with_context(|| {
            format!("ra apply: plan does not name kernel {kname:?} (apply is whole-file)")
        })
    }
}

/// Whole-kernel register plan: virtual -> physical per domain.
/// Identity mode: virtual numbers ARE the physical ones (text is already
/// register-assigned; BARRACUDA kernels are static-shape, the RA contract
/// starts from a fully-numbered seed).
///
/// M6.1: `p`/`up` carry the predicate domains. PT/UPT (index 7) is the
/// constant-true sink: never a key, never a value (validate_coverage is
/// fail-closed on it). Predicate spans do not exist -- the domain is
/// width-1 with NO pairs/alignment (the ISETP two-destination form is two
/// independent registers bound by a same-ins-def edge, corpus-proven with
/// non-adjacent bases; see results/fe/M6/design.md sec.2/3).
#[derive(Debug, Clone, Default)]
pub struct RegPlan {
    pub r: BTreeMap<u8, u8>,
    pub ur: BTreeMap<u8, u8>,
    pub p: BTreeMap<u8, u8>,
    pub up: BTreeMap<u8, u8>,
}

/// String-keyed JSON mirror (M4.3b reports / pin-plan compatibility:
/// `{"r": {"25": 200}, ...}` matches PinKernelPlan's serde shape).
/// M6.1 adds `p`/`up`; consumers that build apply plans pick the keys
/// they implement (the m43 gate pair-picks r/ur), so the extra fields
/// are additive-only on the wire.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RegPlanJson {
    pub r: BTreeMap<String, u8>,
    pub ur: BTreeMap<String, u8>,
    pub p: BTreeMap<String, u8>,
    pub up: BTreeMap<String, u8>,
}

impl RegPlan {
    pub fn to_json_maps(&self) -> RegPlanJson {
        RegPlanJson {
            r: self.r.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
            ur: self.ur.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
            p: self.p.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
            up: self.up.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
        }
    }
}

/// Per-kernel pass report (JSON-serializable for the CLI --report stream).
#[derive(Debug, Clone, Serialize)]
pub struct KernelRaReport {
    pub name: String,
    pub n_ins: usize,
    /// Sorted union of structurally-used registers (span-expanded), per
    /// domain. Plan keys equal these sets in identity mode.
    pub r_used: Vec<u8>,
    pub ur_used: Vec<u8>,
    /// M6.1: predicate-domain coverage (plan keys), P and UP.
    pub p_used: Vec<u8>,
    pub up_used: Vec<u8>,
    /// Highest register touched per domain (None when untouched).
    pub r_max: Option<u8>,
    pub ur_max: Option<u8>,
    /// Operand-occurrence numerals the rewriter changed. Invariant 0 for
    /// identity mode; surfaced so a future accidental mutation fails loud.
    pub changed: usize,
    /// unknown role families (module-level fail-closed: run() rejects when
    /// non-empty; recorded here for the report).
    pub unknown_ops: Vec<String>,
    /// Advisory span-shape observations (see module docs): unusual but
    /// silicon-certified-legal shapes, tripwire for M4.2 policy. First N
    /// entries; `span_notes_total` carries the full count.
    pub span_notes: Vec<String>,
    pub span_notes_total: usize,
    /// M4.3b allocator stats (mode == "full" only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full: Option<crate::ra_full::FullAllocStats>,
    /// The target policy the run was made under (`--target`; absent without one).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Under a target: the register count the output's `.reg` line gives the cubin (the
    /// highest register of the plan + 1 + the two shadow registers, in granules of 8).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regcount: Option<u32>,
    /// Under a target, full mode: the largest number of R registers that hold a value at one
    /// point of the kernel -- no renaming without splitting a value can use fewer; the
    /// distance to `full.r.watermark` is what the grid and the scan's order cost.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peak_live_r: Option<usize>,
    /// M4.3b: the computed renaming map (mode == "full" only) -- exported so
    /// the decode-transfer gate can renumber the ORIGINAL kernel's decoded
    /// stream and compare against the renamed kernel's decoded stream.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<RegPlanJson>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RaRunReport {
    pub mode: String,
    pub kernels: Vec<KernelRaReport>,
}

/// Domain-exclusive ends: R255 (RZ) / UR64. Mirrors reg_liveness::put.
fn dom_max(dom: RegDom) -> u32 {
    match dom {
        RegDom::R => 255,
        RegDom::UR => 64,
    }
}

fn dom_name(dom: RegDom) -> &'static str {
    match dom {
        RegDom::R => "R",
        RegDom::UR => "UR",
    }
}

/// Collect advisory span-shape notes for one kernel (never errors).
/// Classes flagged: width-2/4/8 spans whose bases break the EVEN/QUAD
/// regularities (corpus says: happen and are legal), R/UR spans crossing
/// the domain end, and any width outside 1/2/4/8 (unprecedented class).
/// desc_namespace spans (desc\[URx\]) are exempt: separate 8-bit namespace.
pub fn span_notes(insns: &[Instruction], xfers: &[RegXfer]) -> Vec<String> {
    let mut notes: Vec<String> = Vec::new();
    for (ins, x) in insns.iter().zip(xfers.iter()) {
        for sp in &x.spans {
            if sp.desc_ns {
                continue;
            }
            let top = sp.base as u32 + sp.width as u32;
            if top > dom_max(sp.dom) {
                notes.push(format!(
                    "0x{:x} {}: {}{} width {} crosses domain end {}",
                    ins.addr,
                    ins.opcode_full,
                    dom_name(sp.dom),
                    sp.base,
                    sp.width,
                    dom_max(sp.dom)
                ));
            }
            let unusual = match sp.width {
                0 | 1 => false,
                2 => sp.base % 2 != 0,
                4 => sp.base % 4 != 0,
                8 => sp.base % 4 != 0,
                _ => true,
            };
            if unusual {
                notes.push(format!(
                    "0x{:x} {}: {}{} width {} unusual base ({})",
                    ins.addr,
                    ins.opcode_full,
                    dom_name(sp.dom),
                    sp.base,
                    sp.width,
                    if sp.is_def { "def" } else { "use" }
                ));
            }
        }
    }
    notes.sort();
    notes.dedup();
    notes
}

/// Build the plan for `mode` on kernel `kname`. Identity covers every
/// register appearing in the span-expanded transfer sets; Pin is the
/// identity plan with the kernel's overrides merged on top (unlisted
/// registers keep their numerals; windows do not shape the plan, they
/// gate where it is APPLIED).
pub fn plan_for_mode(
    mode: &RaMode,
    kname: &str,
    xfers: &[RegXfer],
    pxfers: &[PredXfer],
) -> Result<RegPlan> {
    let mut p = RegPlan::default();
    for x in xfers {
        for &r in x.rdefs.iter().chain(x.ruses.iter()) {
            p.r.insert(r, r);
        }
        for &u in x.udefs.iter().chain(x.uuses.iter()) {
            p.ur.insert(u, u);
        }
    }
    let (pid, upid) = identity_pred_plans(pxfers);
    p.p = pid;
    p.up = upid;
    if let RaMode::Pin(pin) = mode {
        // Subset semantics: kernels the plan does not name pass through
        // untouched (windows gate where renames apply; unnamed kernels are
        // simply outside every window).
        if let Some(kp) = pin.kernels.get(kname) {
            for (&s, &d) in &kp.r {
                p.r.insert(s, d);
            }
            for (&s, &d) in &kp.ur {
                p.ur.insert(s, d);
            }
            for (&s, &d) in &kp.p {
                p.p.insert(s, d);
            }
            for (&s, &d) in &kp.up {
                p.up.insert(s, d);
            }
        }
    }
    Ok(p)
}

/// Change-domain of one recorded windowed rewrite. R/UR mirror the
/// register domains; P/UP arrived with M6.2 (pin-mode predicate renames).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeDom {
    R,
    UR,
    P,
    UP,
}

/// Operand index sentinel for guard rewrites (the guard token lives
/// before the operand list, so it has no operand index).
pub const GUARD_OPERAND_IDX: usize = usize::MAX;

/// One numeral rewrite produced by the windowed rewriter.
#[derive(Debug, Clone)]
pub struct OperandChange {
    pub insn_idx: usize,
    pub operand_idx: usize,
    pub dom: ChangeDom,
    pub from: u8,
    pub to: u8,
}

/// Validate a pin plan against the kernel's liveness and return the set of
/// instruction indices the rename applies to. Fail-closed (M4.2 contract):
///   * windows: at least one, sorted, non-overlapping, inside the kernel;
///   * pins: R src/dst != RZ(255); UR src/dst < 64 (desc[URx>=64] is a
///     separate namespace -- M3.5/M4.1; pinning it is M4.3 territory);
///     src must occur in the kernel (typo trap); no-op pins rejected;
///   * BOUNDARY: src AND dst of every pin must be dead at each window edge
///     (live_in\[start\] and live_out[end-1]) -- renaming a value that
///     crosses the window edge would desync it from its partner occurrences
///     outside the window;
///   * SPAN-INTEGRITY: width>1 spans (WIDE/.64 pairs, .128/.256 quads)
///     must be untouched (pin moving/tearing a multi-register span is
///     M4.3 full-allocation territory);
///   * INJECTIVITY: per instruction in the window, the map restricted to
///     the occupancy set (live_in + defs + uses, span-expanded) must be
///     injective -- the kernel soundness check against live-value clobber.
///
/// M4.3b apply-mode coverage: every planned SOURCE numeral must occur in the
/// kernel (typo trap; subset semantics otherwise) and targets stay inside
/// the allocatable domain ends (RZ and the desc namespace stay out of plans).
///
/// M6.3: the predicate maps join the contract, sourced from the STRICT
/// predicate transfer sets; PT/UPT keys are rejected by the sink rule on
/// the merged plan (validate_pred_sink_range), the typo trap lives here.
pub fn validate_coverage_apply(
    plan: &RegPlan,
    xfers: &[RegXfer],
    pxfers: &[PredXfer],
) -> Result<()> {
    let mut r_occ: BTreeSet<u8> = BTreeSet::new();
    let mut u_occ: BTreeSet<u8> = BTreeSet::new();
    let mut p_occ: BTreeSet<u8> = BTreeSet::new();
    let mut up_occ: BTreeSet<u8> = BTreeSet::new();
    for x in xfers {
        r_occ.extend(x.rdefs.iter().chain(x.ruses.iter()).copied());
        u_occ.extend(x.udefs.iter().chain(x.uuses.iter()).copied());
    }
    for x in pxfers {
        p_occ.extend(x.defs.iter().chain(x.uses.iter()).copied());
        up_occ.extend(x.udefs.iter().chain(x.uuses.iter()).copied());
    }
    for &k in plan.r.keys() {
        if k == 255 {
            bail!("ra apply: RZ is not allocatable (plan names R255)");
        }
        if !r_occ.contains(&k) {
            bail!("ra apply: plan names R{k} which never occurs (typo trap)");
        }
    }
    for &k in plan.ur.keys() {
        if k >= 64 {
            bail!("ra apply: UR{k}>=64 is the desc namespace -- not allocatable");
        }
        if !u_occ.contains(&k) {
            bail!("ra apply: plan names UR{k} which never occurs (typo trap)");
        }
    }
    for &k in plan.p.keys() {
        if k >= 7 {
            bail!("ra apply: P{k}>=7 is the PT constant-true sink -- not allocatable");
        }
        if !p_occ.contains(&k) {
            bail!("ra apply: plan names P{k} which never occurs (typo trap)");
        }
    }
    for &k in plan.up.keys() {
        if k >= 7 {
            bail!("ra apply: UP{k}>=7 is the UPT constant-true sink -- not allocatable");
        }
        if !up_occ.contains(&k) {
            bail!("ra apply: plan names UP{k} which never occurs (typo trap)");
        }
    }
    Ok(())
}

/// M6.2 extends the contract to the predicate maps, sourced from the
/// STRICT predicate transfer sets + dataflow (incl. guard uses):
///   * pins: P/UP src/dst != 7 (PT/UPT sink); src must occur (typo trap);
///     no-op pins rejected;
///   * BOUNDARY: src AND dst dead at each window edge (P: live_in/live_out;
///     UP: ulive_in / union of successor ulive_in) -- same desync argument
///     as R/UR;
///   * injectivity per in-window instruction over the pred occupancy set
///     (live_in + defs + uses; guards land in uses via the transfer sets);
///   * predicates have NO spans: there is no span-integrity rule (design
///     sec.3 -- the ISETP two-destination form is two independent symbols
///     bound by a same-ins-def edge, corpus-proven with non-adjacent bases).
#[allow(clippy::too_many_arguments)]
pub fn validate_pin(
    kname: &str,
    n_ins: usize,
    xfers: &[RegXfer],
    live: &[InsRegLive],
    pxfers: &[PredXfer],
    plive: &[InsLive],
    insns: &[Instruction],
    kp: &PinKernelPlan,
) -> Result<BTreeSet<usize>> {
    if kp.windows.is_empty() {
        bail!("ra: pin plan for {kname:?}: no windows (M4.2 needs >=1 splice window)");
    }
    let mut prev_end = None;
    for &(s, e) in &kp.windows {
        if s >= e {
            bail!("ra: pin plan for {kname:?}: bad window [{s},{e})");
        }
        if e as usize > n_ins {
            bail!("ra: pin plan for {kname:?}: window [{s},{e}) past kernel end {n_ins}");
        }
        if let Some(pe) = prev_end {
            if s < pe {
                bail!("ra: pin plan for {kname:?}: overlapping/unsorted windows (at [{s},{e}))");
            }
        }
        prev_end = Some(e);
    }
    // pin sanity + occurrence
    let mut r_occ: BTreeSet<u8> = BTreeSet::new();
    let mut u_occ: BTreeSet<u8> = BTreeSet::new();
    let mut p_occ: BTreeSet<u8> = BTreeSet::new();
    let mut up_occ: BTreeSet<u8> = BTreeSet::new();
    for x in xfers {
        r_occ.extend(x.rdefs.iter().chain(x.ruses.iter()).copied());
        u_occ.extend(x.udefs.iter().chain(x.uuses.iter()).copied());
    }
    for x in pxfers {
        p_occ.extend(x.defs.iter().chain(x.uses.iter()).copied());
        up_occ.extend(x.udefs.iter().chain(x.uuses.iter()).copied());
    }
    for (map, dname, occ) in [(&kp.p, "P", &p_occ), (&kp.up, "UP", &up_occ)] {
        for (&s, &d) in map {
            if s >= 7 || d >= 7 {
                bail!(
                    "ra: pin {kname:?} {dname}{s}->{dname}{d}: PT/UPT (7) is \
                     the constant-true sink and is never allocatable"
                );
            }
            if s == d {
                bail!("ra: pin {kname:?} {dname}{s}->{dname}{d}: no-op pin");
            }
            if !occ.contains(&s) {
                bail!(
                    "ra: pin {kname:?} {dname}{s}->{dname}{d}: source {dname}{s} \
                     never occurs in kernel"
                );
            }
        }
    }
    for (&s, &d) in &kp.r {
        if s == 255 || d == 255 {
            bail!("ra: pin {kname:?} R{s}->R{d}: RZ is not allocatable");
        }
        if s == d {
            bail!("ra: pin {kname:?} R{s}->R{d}: no-op pin");
        }
        if !r_occ.contains(&s) {
            bail!("ra: pin {kname:?} R{s}->R{d}: source R{s} never occurs in kernel");
        }
    }
    for (&s, &d) in &kp.ur {
        if s >= 64 || d >= 64 {
            bail!(
                "ra: pin {kname:?} UR{s}->UR{d}: UR>=64 is the desc-namespace \
                 (separate 8-bit space, M4.1 census) -- desc-index pinning is \
                 out of M4.2 scope"
            );
        }
        if s == d {
            bail!("ra: pin {kname:?} UR{s}->UR{d}: no-op pin");
        }
        if !u_occ.contains(&s) {
            bail!("ra: pin {kname:?} UR{s}->UR{d}: source UR{s} never occurs in kernel");
        }
    }
    // window instruction set + boundary checks
    //
    // M6.2 BOUNDARY RULE, border-edge exact (all four domains): a pinned
    // numeral must not cross ANY CFG edge over the window border, in either
    // direction (desync = the in-window occurrence gets renamed while its
    // outside partner stays put). The M4.2-era rule checked only the two
    // fall-through ends (live_in[start], live_out[end-1]); the G18c inverse
    // round-trip exposed the miss: a window wrapping the divmod loop's back
    // edge (BRA L_ca50 from inside the window to just before its start) let
    // a renamed in-window def feed unrenamed outside uses. Rule v2 scans
    // every border edge under the same may-liveness as the domain's
    // dataflow; straight-line windows reduce byte-for-byte to the old rule
    // (the G11c R-swap pins are clean under it: zero border crossings).
    let mut in_window: BTreeSet<usize> = BTreeSet::new();
    let mut in_win_flag = vec![false; n_ins];
    for &(s, e) in &kp.windows {
        in_window.extend(s as usize..e as usize);
        for i in s as usize..e as usize {
            in_win_flag[i] = true;
        }
    }
    let mr = |v: u8| kp.r.get(&v).copied().unwrap_or(v);
    let mu = |v: u8| kp.ur.get(&v).copied().unwrap_or(v);
    let mp = |v: u8| kp.p.get(&v).copied().unwrap_or(v);
    let mup = |v: u8| kp.up.get(&v).copied().unwrap_or(v);
    {
        // Border-edge scan, one pass over the kernel per domain.
        // R domain
        if !kp.r.is_empty() {
            for i in 0..n_ins {
                for &t in &live[i].succ {
                    let inside = in_win_flag[i];
                    if inside == in_win_flag[t] {
                        continue;
                    }
                    for (&src, &dst) in &kp.r {
                        for v in [src, dst] {
                            let crosses = if inside {
                                live[i].rlive_out.contains(&v)
                            } else {
                                live[t].rlive_in.contains(&v)
                            };
                            if crosses {
                                bail!(
                                    "ra: pin {kname:?} R{src}->R{dst}: R{v} crosses \
                                     window border (edge 0x{:x} -> 0x{:x}, {}; R{v} is \
                                     live-{} there) -- splice rename would desync \
                                     from the occurrences outside the window",
                                    live[i].addr,
                                    live[t].addr,
                                    if inside { "exit" } else { "entry" },
                                    if inside { "out" } else { "in" }
                                );
                            }
                        }
                    }
                }
            }
        }
        // UR domain (live-out via succ ulive_in -- InsRegLive convention)
        if !kp.ur.is_empty() {
            for i in 0..n_ins {
                for &t in &live[i].succ {
                    let inside = in_win_flag[i];
                    if inside == in_win_flag[t] {
                        continue;
                    }
                    for (&src, &dst) in &kp.ur {
                        for v in [src, dst] {
                            let crosses = if inside {
                                // exit side: value must not be live-out of
                                // any instruction having an out-of-window
                                // successor (may-edge approximation, shared
                                // with R/P).
                                live[i].succ.iter().any(|&s2| live[s2].ulive_in.contains(&v))
                            } else {
                                live[t].ulive_in.contains(&v)
                            };
                            if crosses {
                                bail!(
                                    "ra: pin {kname:?} UR{src}->UR{dst}: UR{v} crosses \
                                     window border (edge 0x{:x} -> 0x{:x}, {}; UR{v} is \
                                     live-{} there)",
                                    live[i].addr,
                                    live[t].addr,
                                    if inside { "exit" } else { "entry" },
                                    if inside { "out" } else { "in" }
                                );
                            }
                        }
                    }
                }
            }
        }
        // P domain (pred CFG from the same edges plive was computed with)
        if !kp.p.is_empty() {
            for i in 0..n_ins {
                for t in crate::pred_liveness::cfg_successors(insns, i) {
                    let inside = in_win_flag[i];
                    if inside == in_win_flag[t] {
                        continue;
                    }
                    for (&src, &dst) in &kp.p {
                        for v in [src, dst] {
                            let crosses = if inside {
                                plive[i].live_out.contains(&v)
                            } else {
                                plive[t].live_in.contains(&v)
                            };
                            if crosses {
                                bail!(
                                    "ra: pin {kname:?} P{src}->P{dst}: P{v} crosses \
                                     window border (edge 0x{:x} -> 0x{:x}, {}; P{v} is \
                                     live-{} there) -- splice rename would desync \
                                     from the predicate occurrences outside the window",
                                    plive[i].addr,
                                    plive[t].addr,
                                    if inside { "exit" } else { "entry" },
                                    if inside { "out" } else { "in" }
                                );
                            }
                        }
                    }
                }
            }
        }
        // UP domain (live-out via successor ulive_in)
        if !kp.up.is_empty() {
            for i in 0..n_ins {
                let succs = crate::pred_liveness::cfg_successors(insns, i);
                let up_out: BTreeSet<u8> = succs
                    .iter()
                    .flat_map(|&s2| plive[s2].ulive_in.iter().copied())
                    .collect();
                for &t in &succs {
                    let inside = in_win_flag[i];
                    if inside == in_win_flag[t] {
                        continue;
                    }
                    for (&src, &dst) in &kp.up {
                        for v in [src, dst] {
                            let crosses = if inside {
                                up_out.contains(&v)
                            } else {
                                plive[t].ulive_in.contains(&v)
                            };
                            if crosses {
                                bail!(
                                    "ra: pin {kname:?} UP{src}->UP{dst}: UP{v} crosses \
                                     window border (edge 0x{:x} -> 0x{:x}, {}; UP{v} is \
                                     live-{} there)",
                                    plive[i].addr,
                                    plive[t].addr,
                                    if inside { "exit" } else { "entry" },
                                    if inside { "out" } else { "in" }
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    // span-integrity + per-instruction injectivity over the occupancy set
    for &i in &in_window {
        let x = &xfers[i];
        for sp in &x.spans {
            if sp.desc_ns || sp.width <= 1 {
                continue;
            }
            let (map, dname) = match sp.dom {
                RegDom::R => (&kp.r, "R"),
                RegDom::UR => (&kp.ur, "UR"),
            };
            for v in sp.base..sp.base + sp.width as u8 {
                if map.get(&v).copied().unwrap_or(v) != v {
                    bail!(
                        "ra: pin {kname:?} {dname}{v} moves inside width-{} span \
                         {}{} (+def={}) at 0x{:x} -- tearing multi-register \
                         spans is M4.3 territory",
                        sp.width, dname, sp.base, sp.is_def, live[i].addr
                    );
                }
            }
        }
        for dom in [RegDom::R, RegDom::UR] {
            let occ: BTreeSet<u8> = match dom {
                RegDom::R => live[i]
                    .rlive_in
                    .iter()
                    .chain(x.rdefs.iter())
                    .chain(x.ruses.iter())
                    .copied()
                    .collect(),
                RegDom::UR => live[i]
                    .ulive_in
                    .iter()
                    .chain(x.udefs.iter())
                    .chain(x.uuses.iter())
                    .copied()
                    .collect(),
            };
            let m: &dyn Fn(u8) -> u8 = match dom {
                RegDom::R => &mr,
                RegDom::UR => &mu,
            };
            // target -> distinct sources; a target with >1 source, or a
            // moved value landing on a stationary occupant, is a collision.
            let mut by_target: BTreeMap<u8, u8> = BTreeMap::new();
            for &v in &occ {
                let t = m(v);
                if let Some(&prev) = by_target.get(&t) {
                    if prev != v {
                        bail!(
                            "ra: pin {kname:?}: collision at insn {i} (0x{:x}): \
                             {} {} and {} both land on {}{}",
                            live[i].addr,
                            match dom { RegDom::R => "R", RegDom::UR => "UR" },
                            prev,
                            v,
                            match dom { RegDom::R => "R", RegDom::UR => "UR" },
                            t
                        );
                    }
                } else {
                    by_target.insert(t, v);
                }
            }
        }
        // M6.2: per-instruction predicate injectivity over the occupancy
        // set (live_in + defs + uses; guard uses are in the transfer sets).
        // No span rule: predicates carry no geometry.
        for (m, dname, occ) in [
            (
                &mp as &dyn Fn(u8) -> u8,
                "P",
                plive[i]
                    .live_in
                    .iter()
                    .chain(pxfers[i].defs.iter())
                    .chain(pxfers[i].uses.iter())
                    .copied()
                    .collect::<BTreeSet<u8>>(),
            ),
            (
                &mup as &dyn Fn(u8) -> u8,
                "UP",
                plive[i]
                    .ulive_in
                    .iter()
                    .chain(pxfers[i].udefs.iter())
                    .chain(pxfers[i].uuses.iter())
                    .copied()
                    .collect::<BTreeSet<u8>>(),
            ),
        ] {
            let mut by_target: BTreeMap<u8, u8> = BTreeMap::new();
            for &v in &occ {
                let t = m(v);
                if let Some(&prev) = by_target.get(&t) {
                    if prev != v {
                        bail!(
                            "ra: pin {kname:?}: collision at insn {i} (0x{:x}): \
                             {dname} {prev} and {v} both land on {dname}{t}",
                            plive[i].addr
                        );
                    }
                } else {
                    by_target.insert(t, v);
                }
            }
        }
    }
    Ok(in_window)
}

/// Identity predicate-domain plans from the STRICT transfer sets (the
/// documented predcheck.py superset, M2; PT/UPT never occur as keys --
/// pred_liveness drops sink numerals at source).
fn identity_pred_plans(
    pxfers: &[PredXfer],
) -> (BTreeMap<u8, u8>, BTreeMap<u8, u8>) {
    let mut p = BTreeMap::new();
    let mut up = BTreeMap::new();
    for x in pxfers {
        for &v in x.defs.iter().chain(x.uses.iter()) {
            p.insert(v, v);
        }
        for &v in x.udefs.iter().chain(x.uuses.iter()) {
            up.insert(v, v);
        }
    }
    (p, up)
}

/// Coverage check: every span-expanded register a kernel touches must map
/// (R/UR from the register transfer sets, P/UP from the strict predicate
/// transfer sets). Identity mode satisfies this by construction; the check
/// exists so the M4.2+ plan sources (pins, allocators) can never silently
/// pass through. Predicate sink rule (M6.1): PT/UPT = index 7 is the
/// constant-true sink and may NEVER appear as a plan key or value -- a
/// rewrite of the constant would be a silent semantic change.
pub fn validate_coverage(plan: &RegPlan, xfers: &[RegXfer], pxfers: &[PredXfer]) -> Result<()> {
    for (i, x) in xfers.iter().enumerate() {
        for &r in x.rdefs.iter().chain(x.ruses.iter()) {
            if !plan.r.contains_key(&r) {
                bail!("ra: plan misses R{r} (insn index {i})");
            }
        }
        for &u in x.udefs.iter().chain(x.uuses.iter()) {
            if !plan.ur.contains_key(&u) {
                bail!("ra: plan misses UR{u} (insn index {i})");
            }
        }
    }
    for (i, x) in pxfers.iter().enumerate() {
        for &v in x.defs.iter().chain(x.uses.iter()) {
            if !plan.p.contains_key(&v) {
                bail!("ra: plan misses P{v} (insn index {i})");
            }
        }
        for &v in x.udefs.iter().chain(x.uuses.iter()) {
            if !plan.up.contains_key(&v) {
                bail!("ra: plan misses UP{v} (insn index {i})");
            }
        }
    }
    validate_pred_sink_range(plan)
}

/// Predicate sink rule (M6.1), checked on EVERY mode's merged plan:
/// PT/UPT = index 7 is the constant-true sink and may NEVER appear as a
/// plan key or value -- a rewrite of the constant would be a silent
/// semantic change. (Coverage per mode: identity/pin go through
/// validate_coverage above; full/apply keep their own contracts --
/// planner totality / subset pass-through + validate_coverage_apply.)
pub fn validate_pred_sink_range(plan: &RegPlan) -> Result<()> {
    for (dom, m) in [("P", &plan.p), ("UP", &plan.up)] {
        for (&k, &v) in m {
            if k >= 7 || v >= 7 {
                bail!(
                    "ra: predicate plan names {dom}{k}->{dom}{v}: PT/UPT (7) \
                     is the constant-true sink and is never allocatable"
                );
            }
        }
    }
    Ok(())
}

/// Remap every register numeral in the operands of `insns` per `plan`
/// (operands AND the guard). Returns the number of occurrences whose
/// value CHANGED. Unmapped non-sink numerals are an error (coverage
/// should have caught them).
pub fn apply_plan(insns: &mut [Instruction], plan: &RegPlan) -> Result<usize> {
    let mut changed = 0usize;
    for ins in insns.iter_mut() {
        if let Some(g) = ins.guard.as_mut() {
            changed += remap_guard(g, plan).with_context(|| {
                format!("ra: guard remap failed at 0x{:x} {}", ins.addr, ins.opcode_full)
            })?;
        }
        for o in ins.operands.iter_mut() {
            changed += remap_operand(o, plan).with_context(|| {
                format!("ra: remap failed at 0x{:x} {}", ins.addr, ins.opcode_full)
            })?;
        }
    }
    Ok(changed)
}

/// Windowed sibling of [`apply_plan`] (M4.2 pin mode): only instructions
/// whose index is in `in_window` are rewritten; every numeral change is
/// recorded as an [`OperandChange`] (the splice emitter consumes these).
pub fn apply_plan_windowed(
    insns: &mut [Instruction],
    plan: &RegPlan,
    in_window: &BTreeSet<usize>,
) -> Result<(usize, Vec<OperandChange>)> {
    let mut changed = 0usize;
    let mut edits: Vec<OperandChange> = Vec::new();
    for (i, ins) in insns.iter_mut().enumerate() {
        if !in_window.contains(&i) {
            continue;
        }
        if let Some(g) = ins.guard.as_mut() {
            // M6.2: guards record under the GUARD_OPERAND_IDX sentinel;
            // the guard token is rewritten by the splice emitter.
            let (uniform, before) = (g.uniform, g.pred);
            remap_guard(g, plan).with_context(|| {
                format!("ra: guard remap failed at 0x{:x} {}", ins.addr, ins.opcode_full)
            })?;
            if g.pred != before {
                changed += 1;
                edits.push(OperandChange {
                    insn_idx: i,
                    operand_idx: GUARD_OPERAND_IDX,
                    dom: if uniform { ChangeDom::UP } else { ChangeDom::P },
                    from: before,
                    to: g.pred,
                });
            }
        }
        for (oi, o) in ins.operands.iter_mut().enumerate() {
            let recs = remap_operand_rec(o, plan).with_context(|| {
                format!("ra: remap failed at 0x{:x} {}", ins.addr, ins.opcode_full)
            })?;
            changed += recs.len();
            edits.extend(recs.into_iter().map(|(dom, from, to)| OperandChange {
                insn_idx: i,
                operand_idx: oi,
                dom,
                from,
                to,
            }));
        }
    }
    Ok((changed, edits))
}

/// UR slot of a bracket address (`[R.U32+URm..]`, `c[..][..+URm..]`): values
/// >= 64 are the desc/payload namespace (era LTC128B-era words surface here
/// > after the BUG-099 canon plain-render; plans never cover them -- coverage
/// > validation rejects UR>=64 keys), so they pass through opaque like the
/// > Desc arm does. Values < 64 are architectural uniform registers and are
/// > remapped through the plan (same discipline as desc[URx<64]).
fn remap_ur_slot(u: &mut u8, plan: &RegPlan) -> Result<usize> {
    if *u >= 64 {
        Ok(0)
    } else {
        remap1(u, &plan.ur, "UR")
    }
}

/// Predicate numeral remap (M6.1): PT/UPT (7) is the constant-true sink
/// and passes through like RZ; below 7 the numeral goes through the plan
/// (fail-closed on a gap). The NEG bit is never touched -- negation is an
/// attribute of the read, not of the register's identity.
fn remap_pred_slot(n: &mut u8, plan: &RegPlan) -> Result<usize> {
    if *n >= 7 {
        Ok(0)
    } else {
        remap1(n, &plan.p, "P")
    }
}

fn remap_upred_slot(n: &mut u8, plan: &RegPlan) -> Result<usize> {
    if *n >= 7 {
        Ok(0)
    } else {
        remap1(n, &plan.up, "UP")
    }
}

/// Guard remap (guard = USE of its predicate; M2 doctrine).
fn remap_guard(g: &mut crate::ir::Guard, plan: &RegPlan) -> Result<usize> {
    if g.uniform {
        remap_upred_slot(&mut g.pred, plan)
    } else {
        remap_pred_slot(&mut g.pred, plan)
    }
}

/// Recording sibling of [`remap_ur_slot`].
fn remap_ur_slot_rec(
    u: &mut u8,
    plan: &RegPlan,
) -> Result<Option<(u8, u8)>> {
    if *u >= 64 {
        Ok(None)
    } else {
        remap1_rec(u, &plan.ur, "UR")
    }
}

fn remap1(slot: &mut u8, map: &BTreeMap<u8, u8>, dom: &str) -> Result<usize> {
    match map.get(slot) {
        Some(&to) => {
            let ch = usize::from(to != *slot);
            *slot = to;
            Ok(ch)
        }
        None => bail!("plan misses {dom}{slot} in remap"),
    }
}

/// Recording remap1: returns the (from, to) pair when the numeral changed.
fn remap1_rec(
    slot: &mut u8,
    map: &BTreeMap<u8, u8>,
    dom: &str,
) -> Result<Option<(u8, u8)>> {
    match map.get(slot) {
        Some(&to) => {
            let from = *slot;
            *slot = to;
            Ok((to != from).then_some((from, to)))
        }
        None => bail!("plan misses {dom}{slot} in remap"),
    }
}

fn remap_operand(o: &mut Operand, plan: &RegPlan) -> Result<usize> {
    match o {
        Operand::Reg { num, .. } => {
            if *num == 255 {
                Ok(0) // RZ sink: architectural constant, never allocated
            } else {
                remap1(num, &plan.r, "R")
            }
        }
        Operand::UReg { num, is_zero, .. } => {
            if *is_zero {
                Ok(0) // URZ literal
            } else {
                remap1(num, &plan.ur, "UR")
            }
        }
        Operand::Addr {
            base_reg, ur_reg, ..
        } => {
            let mut ch = 0;
            if let Some(b) = base_reg {
                if *b != 255 {
                    ch += remap1(b, &plan.r, "R")?;
                }
            }
            if let Some(u) = ur_reg {
                ch += remap_ur_slot(u, plan)?;
            }
            Ok(ch)
        }
        Operand::ConstMem {
            base_reg, ur_reg, ..
        } => {
            let mut ch = 0;
            if let Some(b) = base_reg {
                if *b != 255 {
                    ch += remap1(b, &plan.r, "R")?;
                }
            }
            if let Some(u) = ur_reg {
                ch += remap_ur_slot(u, plan)?;
            }
            Ok(ch)
        }
        Operand::Desc {
            ur_idx, base_reg, ..
        } => {
            // desc[URx] is a descriptor-table namespace, not an
            // architectural UR (M4.1 corpus finding: certified code uses
            // indices >= 64 with rsd-overlay bits). Remap only indices the
            // plan explicitly covers (identity covers the <64 ones that
            // liveness tracks); everything else passes through opaque.
            let mut ch = match plan.ur.get(ur_idx) {
                Some(&to) => {
                    let c = usize::from(to != *ur_idx);
                    *ur_idx = to;
                    c
                }
                None => 0,
            };
            if let Some(b) = base_reg {
                if *b != 255 {
                    ch += remap1(b, &plan.r, "R")?;
                }
            }
            Ok(ch)
        }
        Operand::Pred { num, .. } => remap_pred_slot(num, plan),
        Operand::UPred { num, .. } => remap_upred_slot(num, plan),
        _ => Ok(0),
    }
}

/// Recording sibling of [`remap_operand`]: returns the list of
/// (dom, from, to) numeral changes performed on this operand (upto one per
/// domain; Desc may yield both a UR-index and an R-base change).
fn remap_operand_rec(
    o: &mut Operand,
    plan: &RegPlan,
) -> Result<Vec<(ChangeDom, u8, u8)>> {
    let mut out: Vec<(ChangeDom, u8, u8)> = Vec::new();
    match o {
        Operand::Reg { num, .. } => {
            if *num != 255 {
                if let Some((f, t)) = remap1_rec(num, &plan.r, "R")? {
                    out.push((ChangeDom::R, f, t));
                }
            }
        }
        Operand::UReg { num, is_zero, .. } => {
            if !*is_zero {
                if let Some((f, t)) = remap1_rec(num, &plan.ur, "UR")? {
                    out.push((ChangeDom::UR, f, t));
                }
            }
        }
        Operand::Addr { base_reg, ur_reg, .. } | Operand::ConstMem { base_reg, ur_reg, .. } => {
            if let Some(b) = base_reg {
                if *b != 255 {
                    if let Some((f, t)) = remap1_rec(b, &plan.r, "R")? {
                        out.push((ChangeDom::R, f, t));
                    }
                }
            }
            if let Some(u) = ur_reg {
                if let Some((f, t)) = remap_ur_slot_rec(u, plan)? {
                    out.push((ChangeDom::UR, f, t));
                }
            }
        }
        Operand::Desc { ur_idx, base_reg, .. } => {
            // Same desc-namespace discipline as remap_operand: only indices
            // the plan explicitly covers are remapped.
            if let Some(&to) = plan.ur.get(ur_idx) {
                if to != *ur_idx {
                    let f = *ur_idx;
                    *ur_idx = to;
                    out.push((ChangeDom::UR, f, to));
                }
            }
            if let Some(b) = base_reg {
                if *b != 255 {
                    if let Some((f, t)) = remap1_rec(b, &plan.r, "R")? {
                        out.push((ChangeDom::R, f, t));
                    }
                }
            }
        }
        // M6.2: predicate operands record like any register slot; the
        // splice emitter rewrites the token with the pred-aware needle
        // (a P-needle never matches inside a UPx token).
        Operand::Pred { num, .. } => {
            if *num < 7 {
                if let Some((f, t)) = remap1_rec(num, &plan.p, "P")? {
                    out.push((ChangeDom::P, f, t));
                }
            }
        }
        Operand::UPred { num, .. } => {
            if *num < 7 {
                if let Some((f, t)) = remap1_rec(num, &plan.up, "UP")? {
                    out.push((ChangeDom::UP, f, t));
                }
            }
        }
        _ => {}
    }
    Ok(out)
}

/// Cap of span notes carried per kernel in the report (the aggregate count
/// is always exact). 32 keeps reports readable on the certified corpus.
const SPAN_NOTES_REPORT_CAP: usize = 32;

/// Full result of one RA pass over a .sass source.
#[derive(Debug)]
pub struct RaRun {
    /// Rewritten IR (identity mode: numerals untouched).
    pub file: crate::sass_file::SassFile,
    /// Emitted output text. Identity mode: the input VERBATIM (byte-
    /// conservative). Pin mode: splice emission (lines outside windows are
    /// verbatim; window lines carry the pin renames) proven by full
    /// re-parse equality against the rewritten IR.
    pub out_text: String,
    pub report: RaRunReport,
}

/// Run the RA pass over a whole .sass source. Strict parse, liveness
/// (shared CFG/dataflow with M2/M3), machine-checked mode semantics:
///   plan(mode) -> validate coverage -> span notes (advisory) -> apply.
/// Fail-closed on: unparsable lines, unknown role families, plan gaps,
/// (identity) any nonzero change count, and (pin) the validate_pin
/// contract -- window sanity, boundary-dead pins, span integrity,
/// per-instruction injectivity -- plus the splice-emission proof.
pub fn run_file(text: &str, mode: RaMode) -> Result<RaRun> {
    run_file_opts(text, mode, &RaOptions::default())
}

/// What a run may be told besides its mode. The default is the pass as it always was.
#[derive(Debug, Clone, Default)]
pub struct RaOptions {
    /// The silicon a full allocation (or an applied plan) is made for: hardware footprints,
    /// the register grid, guard-aware liveness, the span audit and the `.reg` rewrite of
    /// [`crate::ra_target`]. `None` = none of it.
    pub target: Option<crate::ra_target::RaTarget>,
    /// Full allocation only: every R / UR numeral of the source keeps a register of its own
    /// (an injective renaming). By default two values that are never alive together may be
    /// given one register, which saves registers and adds a dependency between them that the
    /// source did not have: the later value is written after the earlier one was read, and
    /// where that read is a load's address or a store's data -- latched when the memory pipe
    /// serves the instruction, not at issue -- the scheduler must make the write wait. With
    /// `no_share` the result has the dependencies of the source and no other: assembled with
    /// the same switches it gets the same control word on every instruction.
    pub no_share: bool,
    /// Full allocation under `--target sm120` only: allow renaming GPRs that are live at
    /// kernel entry when EVERY such GPR is written on some path in the kernel (e.g. `ptxas`
    /// 16-bit `PRMT Rd, Ra, 0x7610, Rd` or lane-predicated `@!P3 LDS Rd ; SHFL.BFLY ... Rd`)
    /// and the kernel contains no `CALL`/`RET` subroutine boundaries. Unwritten registers
    /// (`STS [R9], R200`), `CALL`/`RET` kernels, and entry-live `UR`/`P`/`UP` still fail closed.
    pub allow_uninit_entry: bool,
}

/// [`run_file`] with options.
pub fn run_file_opts(text: &str, mode: RaMode, opts: &RaOptions) -> Result<RaRun> {
    if opts.target.is_some() && !matches!(mode, RaMode::Full | RaMode::ApplyFile(_)) {
        bail!("ra: --target shapes an allocation: it goes with --mode full or --mode apply");
    }
    if opts.no_share && !matches!(mode, RaMode::Full) {
        bail!("ra: --no-share shapes an allocation: it goes with --mode full");
    }
    let file = crate::sass_file::parse_sass_file_str_strict(text)
        .context("ra: strict parse failed")?;
    let is_identity = matches!(mode, RaMode::Identity);
    let mode_name = match &mode {
        RaMode::Identity => "identity".to_string(),
        RaMode::Pin(_) => "pin".to_string(),
        RaMode::Full => "full".to_string(),
        RaMode::ApplyFile(_) => "apply".to_string(),
    };
    if let RaMode::Pin(pin) = &mode {
        // kernel-name typo trap: every planned kernel must exist.
        for kname in pin.kernels.keys() {
            if !file.kernels.iter().any(|k| &k.name == kname) {
                bail!(
                    "ra: pin plan names unknown kernel {kname:?} (file has: {:?})",
                    file.kernels.iter().map(|k| &k.name).collect::<Vec<_>>()
                );
            }
        }
    }
    let mut out = file.clone();
    let mut reports = Vec::new();
    let mut all_edits: BTreeMap<(usize, usize), Vec<OperandChange>> = BTreeMap::new();
    for (kidx, (src_k, k)) in file.kernels.iter().zip(out.kernels.iter_mut()).enumerate() {
        let xfers: Vec<RegXfer> = match opts.target {
            Some(t) => src_k.instructions.iter().map(|i| crate::ra_target::target_xfer(t, i)).collect(),
            None => src_k.instructions.iter().map(reg_liveness::reg_xfer).collect(),
        };
        let unknown: Vec<String> = src_k
            .instructions
            .iter()
            .zip(xfers.iter())
            .filter(|(_, x)| !x.known)
            .map(|(ins, _)| format!("{} @0x{:x}", ins.opcode_full, ins.addr))
            .collect();
        if !unknown.is_empty() {
            bail!(
                "ra: kernel {} has {} unknown register-role op(s): {}",
                src_k.name,
                unknown.len(),
                unknown[..unknown.len().min(8)].join(", ")
            );
        }
        // M6.1: predicate transfer sets (STRICT mode -- the documented
        // superset, M2). The P/UP domains are in the plan now, so unknown
        // predicate families stop the run with the same doctrine as
        // unknown register roles.
        let pxfers: Vec<PredXfer> = src_k
            .instructions
            .iter()
            .map(|ins| crate::pred_liveness::pred_xfer(ins, crate::pred_liveness::XferMode::Strict))
            .collect();
        let unknown_pred: Vec<String> = src_k
            .instructions
            .iter()
            .zip(pxfers.iter())
            .filter(|(_, x)| !x.known)
            .map(|(ins, _)| format!("{} @0x{:x}", ins.opcode_full, ins.addr))
            .collect();
        if !unknown_pred.is_empty() {
            bail!(
                "ra: kernel {} has {} unknown predicate-role op(s): {}",
                src_k.name,
                unknown_pred.len(),
                unknown_pred[..unknown_pred.len().min(8)].join(", ")
            );
        }
        let mut peak_live_r: Option<usize> = None;
        let (mut plan, mut full_stats) = match &mode {
            RaMode::Full => {
                // Fail-closed: indirect register-computed branches (BRX/BRXU/JMX/JMXU) have
                // CFG targets that static liveness cannot resolve (e.g. RCKangaroo KernelB's
                // `BRXU.U UR22 -0x2fe0` loop back-edge), so full RA would miscompute live
                // ranges across the indirect edge and clobber loop-live registers.
                if let Some(ind) = src_k.instructions.iter().find(|ins| {
                    matches!(ins.opcode.as_str(), "BRX" | "BRXU" | "JMX" | "JMXU")
                }) {
                    bail!(
                        "ra: kernel {} contains indirect register branch {} @0x{:x}; refusing \
                         full register reallocation over unresolvable CFG targets",
                        src_k.name,
                        ind.opcode_full,
                        ind.addr
                    );
                }
                let (live, plive) = match opts.target {
                    Some(_) => crate::ra_target::target_liveness(&src_k.instructions, &xfers, &pxfers),
                    None => (
                        reg_liveness::liveness(&src_k.instructions),
                        crate::pred_liveness::liveness(
                            &src_k.instructions,
                            crate::pred_liveness::XferMode::Strict,
                        ),
                    ),
                };
                let orders: &[crate::ra_full::GroupOrder] = match opts.target {
                    Some(_) => &crate::ra_target::GROUP_ORDERS,
                    None => &[crate::ra_full::GroupOrder::FirstLive],
                };
                let unpin_r_entry = if opts.target.is_some() && opts.allow_uninit_entry {
                    // Fail-closed: never rename across subroutine CALL/RET calling conventions.
                    let has_call_or_ret = src_k
                        .instructions
                        .iter()
                        .any(|ins| matches!(ins.opcode.as_str(), "CALL" | "RET" | "PRET"));
                    if has_call_or_ret {
                        bail!(
                            "ra: kernel {} contains CALL/RET subroutine boundaries; refusing \
                             allow_uninit_entry register reallocation",
                            src_k.name
                        );
                    }
                    // Fail-closed: every entry-live R register must be written by at least one
                    // instruction in the kernel (partial/predicated write idiom like PRMT 0x7610
                    // or `@!P3 LDS` + `SHFL.BFLY`); completely unwritten registers still fail closed.
                    let mut all_rdefs: BTreeSet<u8> = BTreeSet::new();
                    for x in &xfers {
                        all_rdefs.extend(x.rdefs.iter().copied());
                    }
                    let unwritten: Vec<String> = live
                        .first()
                        .map(|row| {
                            row.rlive_in
                                .iter()
                                .filter(|r| !all_rdefs.contains(r))
                                .map(|r| format!("R{r}"))
                                .collect()
                        })
                        .unwrap_or_default();
                    if !unwritten.is_empty() {
                        bail!(
                            "ra: kernel {} reads {} never-written register(s) at entry: {}",
                            src_k.name,
                            unwritten.len(),
                            unwritten.join(", ")
                        );
                    }
                    true
                } else {
                    false
                };
                let (p, st) = crate::ra_full::plan_full_kernel_orders(
                    &src_k.name,
                    &xfers,
                    &live,
                    &pxfers,
                    &plive,
                    &src_k.instructions,
                    crate::ra_full::Placement {
                        orders,
                        share: !opts.no_share,
                        pin_entry_r: !unpin_r_entry,
                    },
                )?;
                if opts.target.is_some() {
                    // A register that is live at the entry is read on some path before anything
                    // wrote it. The target-neutral pass pins such a register to its numeral (the
                    // sm_103a corpus carries state in at the entry); a kernel written for an
                    // allocator has none, and a pin on a freely chosen numeral would silently set
                    // the register count.
                    if !st.entry_pins.is_empty() {
                        bail!(
                            "ra: kernel {} reads {} register(s) before any instruction wrote them on \
                             some path: {}",
                            src_k.name,
                            st.entry_pins.len(),
                            st.entry_pins.join(", ")
                        );
                    }
                    crate::ra_target::audit_spans(&src_k.name, &src_k.instructions, &xfers, &p.r, &p.ur)?;
                    peak_live_r = live.iter().map(|row| row.rlive_out.union(&row.rdefs).count()).max();
                }
                (p, Some(st))
            }
            RaMode::ApplyFile(ap) => {
                let (live, plive) = match opts.target {
                    Some(_) => crate::ra_target::target_liveness(&src_k.instructions, &xfers, &pxfers),
                    None => (
                        reg_liveness::liveness(&src_k.instructions),
                        crate::pred_liveness::liveness(
                            &src_k.instructions,
                            crate::pred_liveness::XferMode::Strict,
                        ),
                    ),
                };
                // The plan is authoritative INPUT here; subset semantics:
                // kernels/registers the plan does not name map to themselves.
                let kp = ap.get(&src_k.name)?;
                let p: RegPlan = kp.to_plan()?;
                crate::ra_full::audit_injectivity_pub(&src_k.name, &live, &p)?;
                // M6.3: predicate co-occurrence sets + audit (def-tuple
                // anti-tearing rides on this) and the p/up typo trap.
                let co = crate::ra_full::build_pred_cosets(
                    &pxfers,
                    &plive,
                    &src_k.instructions,
                );
                crate::ra_full::audit_pred_injectivity_pub(&src_k.name, &co, &p)?;
                validate_coverage_apply(&p, &xfers, &pxfers)?;
                if opts.target.is_some() {
                    crate::ra_target::audit_spans(&src_k.name, &src_k.instructions, &xfers, &p.r, &p.ur)?;
                }
                (p, None)
            }
            _ => {
                let p = plan_for_mode(&mode, &src_k.name, &xfers, &pxfers)?;
                validate_coverage(&p, &xfers, &pxfers)?;
                (p, None)
            }
        };
        // M6.1/M6.2: the identity/pin arms carry their predicate plans from
        // plan_for_mode (pin overlays its overrides there); the planner-
        // sourced arms (full / apply) have no p/up intake today, so fill
        // the IDENTITY predicate plans here to keep the whole-kernel
        // rewriter total on the P/UP domains. Fill-if-empty keeps the pin
        // overlay intact.
        {
            let (pid, upid) = identity_pred_plans(&pxfers);
            if plan.p.is_empty() {
                plan.p = pid;
            }
            if plan.up.is_empty() {
                plan.up = upid;
            }
        }
        // Sink rule on the merged plan, every mode (cheap, fail-closed).
        // Per-mode coverage keeps its own contract: validate_coverage in
        // the identity/pin arm above; full = planner totality; apply =
        // subset pass-through (validate_coverage_apply) -- Do NOT re-run
        // validate_coverage on full/apply plans: apply plans are
        // intentionally partial and only the printed numerals get visited.
        validate_pred_sink_range(&plan)?;
        let notes_all = span_notes(&src_k.instructions, &xfers);
        let span_notes_total = notes_all.len();
        let span_notes: Vec<String> =
            notes_all.into_iter().take(SPAN_NOTES_REPORT_CAP).collect();
        let (changed, edits) = match &mode {
            RaMode::Identity | RaMode::Full | RaMode::ApplyFile(_) => {
                let changed = apply_plan(&mut k.instructions, &plan)?;
                (changed, Vec::new())
            }
            RaMode::Pin(pin) => match pin.kernels.get(&src_k.name) {
                Some(kp) => {
                    let live = reg_liveness::liveness(&src_k.instructions);
                    let plive = crate::pred_liveness::liveness(
                        &src_k.instructions,
                        crate::pred_liveness::XferMode::Strict,
                    );
                    let in_window = validate_pin(
                        &src_k.name,
                        src_k.instructions.len(),
                        &xfers,
                        &live,
                        &pxfers,
                        &plive,
                        &src_k.instructions,
                        kp,
                    )?;
                    apply_plan_windowed(&mut k.instructions, &plan, &in_window)?
                }
                None => {
                    // kernel not named by the plan: verify identity passes
                    // cleanly (changed must be zero by construction).
                    let changed = apply_plan(&mut k.instructions, &plan)?;
                    if changed != 0 {
                        bail!(
                            "ra: pin plan left unplanned kernel {} changed ({}) \
                             -- internal error",
                            src_k.name,
                            changed
                        );
                    }
                    (0, Vec::new())
                }
            },
        };
        if let Some(st) = full_stats.as_mut() {
            st.renamed = changed;
        }
        // Under a target the output declares the registers the plan uses (module docs of
        // ra_target): `.reg R0-R<highest home>`; an explicit `.regcount` must cover it.
        let mut target_regcount: Option<u32> = None;
        if opts.target.is_some() {
            let highest = src_k
                .instructions
                .iter()
                .zip(xfers.iter())
                .flat_map(|(_, x)| x.rdefs.iter().chain(x.ruses.iter()))
                .map(|r| plan.r.get(r).copied().unwrap_or(*r) as u32)
                .max();
            if let Some(hi) = highest {
                if hi > 252 {
                    bail!(
                        "ra: kernel {} needs R{hi}: the largest register count (255) leaves R0..R252 \
                         usable (KNOWN_ISSUES A1)",
                        src_k.name
                    );
                }
                k.resources.max_reg = Some(hi);
                if let Some(n) = k.resources.regcount {
                    if n < hi + 3 {
                        bail!(
                            "ra: kernel {} declares `.regcount {n}` but the allocation reaches R{hi}: \
                             a register count N leaves R0..R(N-3) usable (KNOWN_ISSUES A1)",
                            src_k.name
                        );
                    }
                }
            }
            target_regcount = Some(k.resources.reg_count());
        }
        if is_identity && changed != 0 {
            bail!(
                "ra: identity mode changed {} numeral(s) in {} -- internal error",
                changed,
                src_k.name
            );
        }
        for e in edits {
            all_edits.entry((kidx, e.insn_idx)).or_default().push(e);
        }
        let r_used: Vec<u8> = plan.r.keys().copied().collect();
        let ur_used: Vec<u8> = plan.ur.keys().copied().collect();
        let p_used: Vec<u8> = plan.p.keys().copied().collect();
        let up_used: Vec<u8> = plan.up.keys().copied().collect();
        reports.push(KernelRaReport {
            name: src_k.name.clone(),
            n_ins: src_k.instructions.len(),
            r_max: r_used.last().copied(),
            ur_max: ur_used.last().copied(),
            r_used,
            ur_used,
            p_used,
            up_used,
            changed,
            unknown_ops: unknown,
            span_notes,
            span_notes_total,
            full: full_stats,
            target: opts.target.map(|t| t.name().to_string()),
            regcount: target_regcount,
            peak_live_r,
            plan: if matches!(mode, RaMode::Full | RaMode::ApplyFile(_)) {
                Some(plan.to_json_maps())
            } else {
                None
            },
        });
    }
    let out_text = if is_identity {
        text.to_string()
    } else if matches!(mode, RaMode::Full | RaMode::ApplyFile(_)) {
        // M4.3b: emission is RENDER, never splice -- every numeral may
        // change. The renderer's own structural self-check runs below in
        // verify_render_proof.
        crate::render::render_file(&out).context("ra full/apply: render failed")?
    } else {
        emit_spliced(text, &all_edits).context("ra: splice emission failed")?
    };
    let run = RaRun {
        file: out,
        out_text,
        report: RaRunReport {
            mode: mode_name,
            kernels: reports,
        },
    };
    if matches!(mode, RaMode::Full | RaMode::ApplyFile(_)) {
        verify_render_proof(&run)?;
    } else if !is_identity {
        verify_splice_proof(&run)?;
    }
    Ok(run)
}

/// Re-parse the emitted splice text and require structural equality with
/// the rewritten IR (opcode, modifiers, guard, operands, control code, rsd,
/// hand_sched per instruction; same kernels, same counts). This is the
/// fail-closed proof that the line-level emitter changed EXACTLY the
/// planned numerals -- any renderer slip aborts the run instead of writing
/// a drifting file.
fn verify_splice_proof(run: &RaRun) -> Result<()> {
    let re = crate::sass_file::parse_sass_file_str_strict(&run.out_text)
        .context("ra: splice output failed strict re-parse")?;
    if re.kernels.len() != run.file.kernels.len() {
        bail!("ra: splice proof: kernel count drifted");
    }
    for (a, b) in run.file.kernels.iter().zip(re.kernels.iter()) {
        if a.name != b.name || a.instructions.len() != b.instructions.len() {
            bail!("ra: splice proof: kernel {} shape drifted", a.name);
        }
        for (i, (x, y)) in a.instructions.iter().zip(b.instructions.iter()).enumerate() {
            if x.opcode_full != y.opcode_full
                || x.modifiers != y.modifiers
                || x.guard != y.guard
                || x.operands != y.operands
                || x.ctrl != y.ctrl
                || x.rsd != y.rsd
                || x.hand_sched != y.hand_sched
            {
                bail!(
                    "ra: splice proof: instruction {} ({}) of kernel {} drifted \
                     past the planned renames",
                    i, x.opcode_full, a.name
                );
            }
        }
    }
    Ok(())
}


// ---------------------------------------------------------------------------
/// M4.3b render proof: re-parse the rendered text and require structural
/// equality with the rewritten IR (render::structural_eq covers
/// opcode/guard/operands/ctrl/rsd and the label anchors). A renderer slip
/// after a whole-kernel rename would otherwise become silent text drift.
fn verify_render_proof(run: &RaRun) -> Result<()> {
    let parsed = crate::sass_file::parse_sass_file_str_strict(&run.out_text)
        .context("ra full: rendered output failed strict re-parse")?;
    crate::render::structural_eq(&run.file, &parsed)
        .context("ra full: render proof failed")?;
    Ok(())
}

// Splice emitter (M4.2 pin mode)
// ---------------------------------------------------------------------------
//
// Emission contract: lines outside splice windows are BYTE-VERBATIM from the
// input. Inside a window, only the planned register numerals change, applied
// in place inside their operand token (all whitespace/labels/control
// prefixes/!rsd annotations preserved). The result is proven by
// verify_splice_proof (full re-parse equality vs the rewritten IR), so the
// emitter never trusts its own string handling.
//
// One instruction per line is required (labels on the same line are fine);
// anything else aborts the run (fail-closed).

/// Emit the pin-mode output text from the original source and the recorded
/// numeral changes, keyed by (kernel index, instruction index).
pub fn emit_spliced(
    original: &str,
    edits: &BTreeMap<(usize, usize), Vec<OperandChange>>,
) -> Result<String> {
    use regex::Regex;
    use std::sync::LazyLock;
    static RE_LABEL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_.$]*\s*:\s*").unwrap());

    let mut consumed: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut out_lines: Vec<String> = Vec::new();
    let mut in_kernel = false;
    let mut kidx: isize = -1;
    let mut kernel_insn_counts: Vec<usize> = Vec::new();

    let lines = original.lines().peekable();
    for line in lines {
        let t = line.trim();
        if t.starts_with(".entry") || t.starts_with(".func") {
            in_kernel = true;
            kidx += 1;
            out_lines.push(line.to_string());
            kernel_insn_counts.push(0usize);
            continue;
        }
        if t.starts_with(".endentry") || t.starts_with(".endfunc") {
            in_kernel = false;
            out_lines.push(line.to_string());
            continue;
        }
        if !in_kernel || t.is_empty() || t.starts_with("//") || t.starts_with('#') {
            out_lines.push(line.to_string());
            continue;
        }
        if t.starts_with('.') {
            // in-kernel directives (.reg/.param/.shared/...) are not
            // instructions -- the strict parser excludes them too.
            out_lines.push(line.to_string());
            continue;
        }
        let cur_k = kidx as usize;

        // Strip leading labels from a COPY to decide instruction-ness; the
        // emitted line keeps them verbatim (they sit before asm_off).
        let mut rest = t;
        let mut label_len = 0usize;
        while let Some(c) = RE_LABEL.captures(rest) {
            let m = c.get(0).unwrap().as_str();
            label_len += m.len();
            rest = &rest[m.len()..];
        }
        if rest.is_empty() {
            out_lines.push(line.to_string()); // lone label line
            continue;
        }
        // Candidate instruction line: census it (strict parse already
        // accepted it, so classification matches the parser's).
        if !line.is_ascii() {
            bail!("ra: splice emitter: non-ASCII line in kernel body (unsupported)");
        }
        let count = &mut kernel_insn_counts[cur_k];
        let i_idx = *count;
        *count += 1;
        let Some(changes) = edits.get(&(cur_k, i_idx)) else {
            out_lines.push(line.to_string());
            continue;
        };
        consumed.insert((cur_k, i_idx));
        out_lines.push(rewrite_instruction_line(line, label_len, changes, cur_k, i_idx)?);
    }
    let missing: Vec<&(usize, usize)> =
        edits.keys().filter(|k| !consumed.contains(*k)).collect();
    if !missing.is_empty() {
        bail!(
            "ra: splice emitter: {} edit(s) targeted non-existent lines (first: {:?})",
            missing.len(),
            missing[0]
        );
    }
    let mut out = out_lines.join("\n");
    if original.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

/// Rewrite the operand numerals of one instruction line in place.
/// `label_len` = byte length of the stripped leading label chain.
fn rewrite_instruction_line(
    line: &str,
    label_len: usize,
    changes: &[OperandChange],
    kidx: usize,
    iidx: usize,
) -> Result<String> {
    // Locate the asm text region within the line: after the leading
    // whitespace + labels + optional "[B..:R..:W..:Y:S..]" prefix, and
    // before " !rsd[" / " ;" terminators.
    let lead_ws = line.len() - line.trim_start().len();
    let mut asm_start = lead_ws + label_len;
    let bytes = line.as_bytes();
    if bytes[asm_start] == b'[' {
        let close = line[asm_start..]
            .find(']')
            .with_context(|| format!("ra: splice: unterminated ctrl prefix on kernel {kidx} insn {iidx}"))?;
        asm_start += close + 1;
        while asm_start < line.len() && bytes[asm_start] == b' ' {
            asm_start += 1;
        }
    }
    let mut asm_end = line.len();
    for marker in [" !rsd[", " ;", ";"] {
        if let Some(pos) = line[asm_start..].find(marker) {
            asm_end = asm_end.min(asm_start + pos);
        }
    }
    let region = &line[asm_start..asm_end];
    if region.contains(';') {
        bail!(
            "ra: splice emitter: multiple instructions on one line (kernel {kidx} \
             insn {iidx}) -- unsupported in splice mode"
        );
    }

    // Split into guard?/opcode + operand tokens, tracking token spans so
    // reassembly can be byte-conservative.
    let mut pos = 0usize;
    let rbytes = region.as_bytes();
    let mut guard_span: Option<(usize, usize)> = None;
    if rbytes.first() == Some(&b'@') {
        while pos < region.len() && !rbytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        guard_span = Some((0, pos));
        while pos < region.len() && rbytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
    }
    // opcode token
    while pos < region.len() && !rbytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    while pos < region.len() && rbytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    // operand tokens with spans (comma split at bracket depth 0)
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut depth = 0i32;
    let mut tok_start: Option<usize> = None;
    let mut i = pos;
    while i <= region.len() {
        let at_end = i == region.len();
        let ch = if at_end { None } else { Some(rbytes[i]) };
        match ch {
            Some(b'[') | Some(b'(') => depth += 1,
            Some(b']') | Some(b')') => depth -= 1,
            Some(b',') if depth == 0 => {
                if let Some(s) = tok_start.take() {
                    spans.push((s, trim_end(region, s, i)));
                }
            }
            None => {
                if let Some(s) = tok_start.take() {
                    spans.push((s, trim_end(region, s, i)));
                }
                break;
            }
            Some(c) if !c.is_ascii_whitespace() && tok_start.is_none() => {
                tok_start = Some(i);
            }
            _ => {}
        }
        i += 1;
    }

    // Apply the planned changes token-locally, exactly one hit each.
    // Changes are grouped per operand token (a Desc token can carry both a
    // UR-index and an R-base rename); the GUARD_OPERAND_IDX sentinel
    // rewrites the guard token. Replaced tokens are spliced back in
    // DESCENDING span order so earlier offsets stay valid.
    let mut by_op: Vec<(usize, Vec<&OperandChange>)> = Vec::new();
    let mut guard_changes: Vec<&OperandChange> = Vec::new();
    for ch in changes {
        if ch.operand_idx == GUARD_OPERAND_IDX {
            guard_changes.push(ch);
        } else {
            match by_op.iter_mut().find(|(i, _)| *i == ch.operand_idx) {
                Some((_, v)) => v.push(ch),
                None => by_op.push((ch.operand_idx, vec![ch])),
            }
        }
    }
    let mut replaced_tokens: Vec<(usize, String)> = Vec::new();
    for (oi, chs) in &by_op {
        let Some(&(ts, te)) = spans.get(*oi) else {
            bail!(
                "ra: splice: change targets operand {oi} but line has {} token(s) \
                 (kernel {kidx} insn {iidx})",
                spans.len()
            );
        };
        let mut token = region[ts..te].to_string();
        for ch in chs {
            let (needle, replacement) = match ch.dom {
                ChangeDom::R => (format!("R{}", ch.from), format!("R{}", ch.to)),
                ChangeDom::UR => (format!("UR{}", ch.from), format!("UR{}", ch.to)),
                ChangeDom::P => (format!("P{}", ch.from), format!("P{}", ch.to)),
                ChangeDom::UP => (format!("UP{}", ch.from), format!("UP{}", ch.to)),
            };
            // M6.2: predicate needles are identifier-aware: a P-needle must
            // never match inside a UPx token ("P4" -> the tail of "UP4").
            // The R/UR paths keep their M4.2 mechanics byte-pinned by gates.
            let pred_aware = matches!(ch.dom, ChangeDom::P | ChangeDom::UP);
            token = replace_reg_numeral(&token, &needle, &replacement, pred_aware)
                .with_context(|| {
                format!(
                    "ra: splice: kernel {kidx} insn {iidx} operand {oi}: expected \
                     exactly one {needle} in token {token:?}"
                )
            })?;
        }
        replaced_tokens.push((*oi, token));
    }
    if !guard_changes.is_empty() {
        let Some((gs, ge)) = guard_span else {
            bail!(
                "ra: splice: guard change planned but line has no guard token \
                 (kernel {kidx} insn {iidx})"
            );
        };
        let mut gtoken = region[gs..ge].to_string();
        for ch in guard_changes {
            let (needle, replacement) = match ch.dom {
                ChangeDom::P => (format!("P{}", ch.from), format!("P{}", ch.to)),
                ChangeDom::UP => (format!("UP{}", ch.from), format!("UP{}", ch.to)),
                other => bail!(
                    "ra: splice: guard change carries non-predicate domain {other:?} \
                     (kernel {kidx} insn {iidx})"
                ),
            };
            gtoken = replace_reg_numeral(&gtoken, &needle, &replacement, true)
                .with_context(|| {
                    format!(
                        "ra: splice: kernel {kidx} insn {iidx} guard: expected \
                         exactly one {needle} in token {gtoken:?}"
                    )
                })?;
        }
        replaced_tokens.push((usize::MAX, gtoken)); // resolved via guard_span below
    }
    let mut new_region = region.to_string();
    // Descending SPAN-START order: spans come from the ORIGINAL region, so
    // a replacement that changes a token's length must not shift spans that
    // still wait their turn. The guard span (start 0) goes last.
    replaced_tokens.sort_by_key(|(oi, _)| {
        if *oi == usize::MAX {
            guard_span.map(|(gs, _)| gs).unwrap_or(0)
        } else {
            spans[*oi].0
        }
    });
    for (oi, token) in replaced_tokens.into_iter().rev() {
        let (ts, te) = if oi == usize::MAX {
            guard_span.expect("guard span captured")
        } else {
            spans[oi]
        };
        new_region.replace_range(ts..te, &token);
    }
    Ok(format!(
        "{}{}{}",
        &line[..asm_start],
        new_region,
        &line[asm_end..]
    ))
}

fn trim_end(s: &str, start: usize, end: usize) -> usize {
    let b = s.as_bytes();
    let mut e = end;
    while e > start && b[e - 1].is_ascii_whitespace() {
        e -= 1;
    }
    e
}

/// Replace exactly one standalone occurrence of register literal `needle`
/// (`R<num>` / `UR<num>` / `P<num>` / `UP<num>`) inside an operand token.
/// The numeral must be delimited by a non-register-numeral character so
/// `R2` never matches the head of `R20`. Zero or multiple hits are an
/// error (fail-closed). With `pred_aware` (M6.2 predicate needles), the
/// character BEFORE the needle must also not be alphanumeric, so a P-needle
/// can never match the tail of a UPx token (`P4` vs `UP4`); the R/UR
/// mechanics stay byte-pinned by the M4.2 gates and keep their historical
/// rule (before-char unchecked: `-R4`, `|R4|`, `desc[UR38][R4.64]` rely on
/// it, cf. tests/ra_m42.rs).
fn replace_reg_numeral(
    token: &str,
    needle: &str,
    replacement: &str,
    pred_aware: bool,
) -> Result<String> {
    let b = token.as_bytes();
    let n = needle.len();
    let mut hits: Vec<usize> = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = token[from..].find(needle) {
        let at = from + rel;
        let end = at + n;
        let after_ok = end >= token.len() || !b[end].is_ascii_digit();
        let before_ok =
            !pred_aware || at == 0 || !b[at - 1].is_ascii_alphanumeric();
        // the char BEFORE is fine whatever it is ('-', '|', '[', ' '):
        // needle itself starts with the domain letter which can't extend
        // an identifier we care about in operand position (UR vs R distinct).
        if after_ok && before_ok {
            hits.push(at);
        }
        from = at + 1;
    }
    if hits.len() != 1 {
        bail!("found {} occurrence(s), need exactly 1", hits.len());
    }
    let at = hits[0];
    Ok(format!("{}{}{}", &token[..at], replacement, &token[at + n..]))
}
