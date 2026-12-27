//! Instruction-reordering scheduler pass (M4.5/BARRACUDA b1):
//! plan (permutation) -> legality check -> apply.
//!
//! M4.5 scope: mode "identity" only. The pass builds the dependency graph
//! any future reordering must respect, then applies the ZERO permutation and
//! emits the input byte-verbatim. The machine-checked content (mirroring the
//! M4.1 RA identity doctrine) is:
//!   * every instruction was classified (register roles from M3.5 data,
//!     predicate roles Strict-mode M2, ctrl class from the active ISA
//!     table) -- anything unknown fails the run closed;
//!   * the dependency graph was CONSTRUCTED and the identity permutation was
//!     verified against EVERY edge by the same checker a later mutating
//!     mode must pass (`verify_permutation`);
//!   * zero instructions moved (machine-counted, not claimed).
//!
//! Dependency semantics (what a legal permutation must preserve):
//!   * RAW/WAW/WAR on the R and UR domains (reg_liveness transfer roles;
//!     RZ/URZ sinks are already excluded there) and on the P and UP
//!     domains (pred_liveness Strict mode -- the documented superset);
//!   * a conservative MEMORY chain over the read/write memory classes
//!     (LDG/STG/LDS/STS/LDL/STL/generic/atomics/TEX/LDGSTS): consecutive
//!     memory ops stay ordered (aliasing undecidable statically at this
//!     layer). Constant-bank reads (LDC family) are NOT in the chain --
//!     c[..] is read-only and cannot alias the writable spaces;
//!   * ANCHORs, which no instruction may cross: control flow (BRA/CALL/
//!     RET/EXIT/BSSY/BSYNC...), barriers (BAR/DEPBAR...), NOP, hand-sched
//!     instructions (`[B..:R..:W..:Y:S..]` prefix = owner-authored schedule),
//!     and the LDCU family (constant-uniform epoch/discriminator risk,
//!     design.md sec.7: relative positions of LDCU vs desc\[UR\] users are
//!     load-bearing). Anchor edges are emitted against the surrounding
//!     anchor pair (previous-anchor -> i -> next-anchor plus the
//!     consecutive-anchor chain), which transitivity lifts to full
//!     no-crossing at O(n) edges.
//!
//! Deferred (M4.6): non-identity modes (windowed list scheduler), ctrl-word
//! re-derivation after moves (reallocate_barriers + scoreboard verify),
//! m9 cost-plugin oracle. The ctrl words ride WITH their instructions in
//! identity mode; after any real move they must be re-derived (see
//! design.md sec.5), which is why `scoreboard_bound` is counted in the
//! report now.

use crate::ctrl_class::CtrlClass;
use crate::ir::Instruction;
use crate::pred_liveness::{self, XferMode};
use crate::reg_liveness;
use crate::table::IsaTable;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Scheduling mode. M4.5 gates `identity`; M4.6 adds `list` (windowed list
/// scheduler with the m9 cost plugin, plan-driven like RA's pin mode); `list2`
/// adds opt-in SM120 Tier-2 intra-block list scheduling.
#[derive(Debug, Clone)]
pub enum SchedMode {
    Identity,
    List(SchedPlan),
    ListTier2(Option<SchedPlan>),
}

/// CLI/pyo3 mode spelling. `list` carries its plan separately, so this only
/// validates the name; builders live in main.rs / python.rs.
pub fn parse_mode_kind(s: &str) -> Result<&'static str> {
    match s {
        "identity" => Ok("identity"),
        "list" => Ok("list"),
        "list2" => Ok("list2"),
        other => bail!(
            "sched: unknown mode '{other}' (implemented: 'identity' -- M4.5, \
             'list' -- M4.6 windowed list scheduling, 'list2' -- opt-in SM120 Tier-2)"
        ),
    }
}

/// Windowed scheduling plan for ONE kernel (M4.6). Moves apply ONLY inside
/// the declared windows ([start, end) instruction indices, 0-based,
/// end-exclusive -- G8b-window convention, same as RA's pin plan).
/// Everything outside the windows keeps its line byte-verbatim (splice
/// semantics), and pinned interior instructions keep their positions.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SchedKernelPlan {
    #[serde(default)]
    pub windows: Vec<(u32, u32)>,
    /// M4.7 replay: explicit per-window orders (OLD instruction indices in
    /// NEW program order; each entry must be a permutation of its window
    /// [s, e)). When present, the list optimizer is BYPASSED for that
    /// window: the given order is machine-checked (pin fixed points +
    /// verify_permutation over the whole kernel) and priced by the same
    /// cost model, then emitted. This is the eDSL seed-mutation contract:
    /// the author assigns the order by hand, the pass proves legality and
    /// emits exactly it -- the scheduler never silently "repairs" an
    /// authored schedule, it refuses illegal ones.
    #[serde(default)]
    pub orders: Option<Vec<Vec<u32>>>,
}

/// Whole-file scheduling plan, keyed by kernel name.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SchedPlan {
    #[serde(default)]
    pub kernels: BTreeMap<String, SchedKernelPlan>,
}

/// m9-derived cost model (DATA per arch, carried as the cost_model section of the canonical table).
/// The scheduler never invents physics: it reads credits and the
/// quantum-masked dependency latency from this file; anything the file
/// does not classify takes `credits_default` and is counted in the
/// `credits_defaulted` tripwire (explicit, like the M4.5 class fallback).
#[derive(Debug, Clone, Deserialize)]
pub struct CostModel {
    pub arch: String,
    /// Dispatch quantum estimate in cycles (m9 warp-ipc inversion).
    pub quantum_cy: f64,
    /// Producer->consumer link latency in issue slots (quantum-masked ALU
    /// dependency distance on sm_103a/sm_120, ceil(quantum)).
    pub dep_link_latency_slots: f64,
    pub credits_default: f64,
    #[serde(default)]
    pub credits: BTreeMap<String, f64>,
    /// BARRACUDA cost model v2 (tables/cost_sm103a_20261107.json, B300 night
    /// slot 2026-11-07): producer class x consumer kind -> latency in cycles,
    /// semantics `avail(consumer) = start(producer) + L` (the stall-floor
    /// measurement: consumer directly next at stall S == S cycles). Absent
    /// (v1 files) = the legacy single `dep_link_latency_slots` after the
    /// producer's END, byte for byte the M4.6 behaviour.
    #[serde(default)]
    pub dep_latency_cy: Option<Vec<DepLatencyRow>>,
    /// v2: latency for an edge class the table does not name (counted in
    /// the `dep_class_defaulted` tripwire like `credits_default`).
    #[serde(default)]
    pub dep_latency_default_cy: Option<ValueCy>,
    /// Adjacent-issue (d=1) anti-pairing rules (e.g. B300 sm_103a 0% overlap
    /// between FFMA2/FMUL2/FADD2 and IMAD/HFMA2/HADD2/HMUL2). Empty by default
    /// for v1/legacy cost models (zero behaviour change).
    #[serde(default)]
    pub anti_pairing: Vec<AntiPairRule>,
    /// Single 128-bit aligned quad URF read port model (`UR[4k:4k+3]`, `UR >> 2`, RD7 #024;
    /// supersedes #020/cr18 64b-pair spec). Absent (`None`) in legacy cost-model fixtures for
    /// 100 % backward compatibility.
    #[serde(default)]
    pub urf_128b_quad_read_port: Option<UrfQuadPortModel>,
    /// RD8 exact credit-return MIO FIFO model (`Q_hw = 5` SM120 vs `10` SM103a).
    #[serde(default)]
    pub mio_credit_queue: Option<MioCreditQueueModel>,
    /// RD8/RD9 hardware scoreboard capacity & soundness laws (`6 x 54`, `DEPBAR.LE S>=4`).
    #[serde(default)]
    pub scoreboard_hw: Option<ScoreboardHwModel>,
    /// RD8 RedTeam-S V3 (`delta_XOR = 0.50`) calibrated warp dynamic energy table (raw JSON).
    #[serde(default)]
    pub energy_pj_warp_v3: Option<serde_json::Value>,
    /// RD8 sub-instruction energy physics V3 (width multipliers, `.reuse`, RF write, bank conflict).
    #[serde(default)]
    pub subinsn_physics_v3: Option<serde_json::Value>,
    /// RD9 certified special-value dynamic energy multipliers & `MUFU.EX2` `|x| >= 128.0f` early-out.
    #[serde(default)]
    pub special_value_mult_rd9: Option<serde_json::Value>,
    /// RD9 universal Blackwell `A`-stationary / `B`-streaming spatial energy ratios.
    #[serde(default)]
    pub tc_ba_spatial_ratio_rd9: Option<serde_json::Value>,
}

/// RD8 exact credit-return MIO FIFO parameters (`Q_hw = 5` SM120 vs `10` SM103a, `2.00x`).
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub struct MioCreditQueueModel {
    #[serde(default)]
    pub formula: String,
    #[serde(default)]
    pub vector_mio_q_hw: u32,
    #[serde(default)]
    pub vector_mio_l_ret_cy: Vec<u32>,
    #[serde(default)]
    pub ldcu_q_hw: u32,
    #[serde(default)]
    pub sfu_q_hw: u32,
    #[serde(default)]
    pub hmma_q_hw: u32,
    #[serde(default)]
    pub utchmma_q_hw: Option<u32>,
    #[serde(default)]
    pub pred_0_of_32_bypasses_mio: bool,
    #[serde(default)]
    pub y0_s01_per_warp_floor_cy: f64,
}

/// RD8/RD9 hardware scoreboard capacity and barrier soundness invariants (`6 x 54`).
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub struct ScoreboardHwModel {
    #[serde(default)]
    pub num_barriers: u8,
    #[serde(default)]
    pub counter_depth: u32,
    #[serde(default)]
    pub counter_depth_hex: String,
    #[serde(default)]
    pub depbar_le_min_stall_both_y: u8,
    #[serde(default)]
    pub wx_y_s01_to_bx_illegal: bool,
    #[serde(default)]
    pub ldgdepbar_dynamic_wx: bool,
    #[serde(default)]
    pub lds_addr_post_fifo_war: bool,
    #[serde(default)]
    pub y1_stall_ge12_illegal: bool,
}

/// Blackwell single 128-bit aligned quad URF read port model (`UR[4k:4k+3]`, `UR >> 2`,
/// RD7 #024): effective UDP issue cost is `max(II_ALU, r_128)` where `r_128` is the count
/// of distinct non-`URZ` aligned 128-bit uniform register quads read by the instruction.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub struct UrfQuadPortModel {
    #[serde(default)]
    pub enabled: bool,
    /// Architectural quad alignment in 32-bit uniform registers (`4` = 128-bit `UR[4k:4k+3]`).
    #[serde(default = "default_urf_quad_align")]
    pub quad_alignment: u8,
    #[serde(default)]
    pub cy_by_distinct_quads: BTreeMap<String, f64>,
}

fn default_urf_quad_align() -> u8 {
    4
}

/// One adjacent-issue (d=1) anti-pairing penalty rule in a cost model.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct AntiPairRule {
    /// First instruction opcode class (base opcodes, e.g. `["FFMA2", "FMUL2", "FADD2"]`).
    pub a: Vec<String>,
    /// Second instruction opcode class (base opcodes, e.g. `["IMAD", "HFMA2", "HADD2", "HMUL2"]`).
    pub b: Vec<String>,
    /// Measured dual-issue overlap fraction (`0.0` = full serialization).
    #[serde(default)]
    pub overlap: f64,
    /// Penalty in cycles applied when an `a` instruction and a `b` instruction
    /// are issued directly adjacent (`d=1`) in either order.
    #[serde(default)]
    pub penalty_cy: f64,
}

/// One row of the v2 per-class dependency-latency table.
#[derive(Debug, Clone, Deserialize)]
pub struct DepLatencyRow {
    /// Producer class key: base opcode, with the measured distinctions kept
    /// (`IADD3.X`, `IMAD.WIDE`, `F2FP.PACK` / `F2FP.UNPACK`, `MUFU.EX2`).
    pub producer_class: String,
    /// data | carry | sel | guard | uniform | xread | r2ur.
    pub consumer_kind: String,
    /// Cycles; None = variable latency (scoreboard only) without a timing
    /// chain -- priced with the default.
    #[serde(rename = "L_cy", default)]
    pub l_cy: Option<f64>,
    #[serde(default)]
    pub scoreboard_only: bool,
}

/// `{"value": x, ...}` scalar sections of the v2 file (notes ignored).
#[derive(Debug, Clone, Deserialize)]
pub struct ValueCy {
    #[serde(default)]
    pub value: Option<f64>,
}

/// Dependency-latency model handed to the ready-time simulation.
#[derive(Debug, Clone)]
pub struct EdgeLat {
    legacy_slots: f64,
    per_edge: Option<HashMap<(u32, u32), f64>>,
}

impl EdgeLat {
    pub fn legacy(slots: f64) -> Self {
        Self { legacy_slots: slots, per_edge: None }
    }

    pub fn per_class(map: HashMap<(u32, u32), f64>, default_cy: f64) -> Self {
        Self { legacy_slots: default_cy, per_edge: Some(map) }
    }

    pub fn is_per_class(&self) -> bool {
        self.per_edge.is_some()
    }

    /// Earliest start of consumer `b` given producer `a` started at
    /// `start_a` and ended at `end_a` (end = start + credit + stall).
    pub fn avail(&self, a: u32, b: u32, start_a: f64, end_a: f64) -> f64 {
        match &self.per_edge {
            Some(m) => start_a + m.get(&(a, b)).copied().unwrap_or(self.legacy_slots),
            None => end_a + self.legacy_slots,
        }
    }

    /// Edge weight for the critical-path height.
    pub fn height_add(&self, a: u32, b: u32) -> f64 {
        match &self.per_edge {
            Some(m) => m.get(&(a, b)).copied().unwrap_or(self.legacy_slots),
            None => self.legacy_slots,
        }
    }
}

impl CostModel {
    pub fn has_per_class_latency(&self) -> bool {
        self.dep_latency_cy.as_ref().is_some_and(|v| !v.is_empty())
    }

    /// Default latency of the v2 model (falls back to the legacy link).
    pub fn default_latency_cy(&self) -> f64 {
        self.dep_latency_default_cy
            .as_ref()
            .and_then(|v| v.value)
            .unwrap_or(self.dep_link_latency_slots)
    }

    /// Producer-class key of the v2 table (mirror of BARRACUDA
    /// `model_sm103a_20261107._mnemonic`): modifiers carry a leading dot.
    ///
    /// Every IMAD form without `.X` / `.WIDE` is the class `IMAD` -- by
    /// measurement, not by default. nvdisasm's display aliases `IMAD.MOV`,
    /// `IMAD.IADD`, `IMAD.SHL` and the `.U32` / `.HI` forms have the stall
    /// floors of the arithmetic IMAD on sm_103a silicon: 5 / 3 / 0 at d0 /
    /// d1 / d2 in front of an IADD3 consumer, where `MOV`, `IADD3` and
    /// `LOP3` measure 4 / 0 / 0 in the same run (B300, 2026-11-09, the
    /// stall-floor harness of 2026-11-07, 655 360 thread-runs per kernel;
    /// the table is in the review of cubit pull request 3). ptxas schedules
    /// them the same way: an alias whose result the next ALU instruction
    /// reads never carries a stall below 5. Not measured: the constant load
    /// `IMAD.MOV.U32 R, RZ, RZ, imm` (a constant has no stale value to tell
    /// apart) -- it stays in the class, the conservative side; `IMAD.SHR`
    /// has no witness in compiler output and no table row.
    pub fn producer_class(ins: &Instruction) -> String {
        let base = ins.opcode.as_str();
        let has = |m: &str| ins.modifiers.iter().any(|x| x == m);
        match base {
            "F2FP" => {
                if ins.modifiers.iter().any(|m| m.starts_with(".PACK")) {
                    "F2FP.PACK".to_string()
                } else if ins.modifiers.iter().any(|m| m.starts_with(".UNPACK")) {
                    "F2FP.UNPACK".to_string()
                } else {
                    base.to_string()
                }
            }
            "MUFU" => match ins.modifiers.first() {
                Some(m) => format!("MUFU{m}"),
                None => base.to_string(),
            },
            "IADD3" | "UIADD3" | "IMAD" if has(".X") => format!("{base}.X"),
            "IMAD" if has(".WIDE") => "IMAD.WIDE".to_string(),
            _ => base.to_string(),
        }
    }

    /// Consumer kind of a RAW edge; None for ordering-only edges (WAR / WAW
    /// / mem-chain), which carry no latency in the per-class model.
    pub fn consumer_kind(cls: EdgeClass, prod: &Instruction, cons: &Instruction) -> Option<&'static str> {
        match cls {
            EdgeClass::RawR => Some(if cons.opcode == "R2UR" { "r2ur" } else { "data" }),
            EdgeClass::RawUr => Some(if cons.opcode.starts_with('U') { "uniform" } else { "xread" }),
            EdgeClass::RawP => {
                let px = pred_liveness::pred_xfer(prod, XferMode::Strict);
                match &cons.guard {
                    Some(g) if !g.uniform && px.defs.contains(&g.pred) => Some("guard"),
                    _ if cons.modifiers.iter().any(|m| m == ".X") => Some("carry"),
                    _ => Some("sel"),
                }
            }
            EdgeClass::RawUp => {
                let px = pred_liveness::pred_xfer(prod, XferMode::Strict);
                match &cons.guard {
                    Some(g) if g.uniform && px.udefs.contains(&g.pred) => Some("guard"),
                    _ => Some("uniform"),
                }
            }
            _ => None,
        }
    }

    /// (latency cycles, defaulted) of one edge under the v2 table. Ordering
    /// edges are 0; a RAW edge whose (producer class, consumer kind) has no
    /// row takes `dep_latency_default_cy` and is counted by the caller.
    pub fn edge_latency_cy(&self, cls: EdgeClass, prod: &Instruction, cons: &Instruction) -> (f64, bool) {
        let kind = match Self::consumer_kind(cls, prod, cons) {
            Some(k) => k,
            None => return (0.0, false),
        };
        let rows = match &self.dep_latency_cy {
            Some(r) => r,
            None => return (self.dep_link_latency_slots, false),
        };
        let pc = Self::producer_class(prod);
        let find = |p: &str| rows.iter().find(|r| r.producer_class == p && r.consumer_kind == kind);
        let row = find(&pc).or_else(|| if pc.starts_with("MUFU.") { find("MUFU") } else { None });
        match row {
            Some(r) => (r.l_cy.unwrap_or_else(|| self.default_latency_cy()), false),
            None => (self.default_latency_cy(), true),
        }
    }

    pub fn load(path: &std::path::Path) -> Result<Self> {
        let text = crate::table::read_table_text(path)
            .with_context(|| format!("sched: cannot read cost model {}", path.display()))?;
        let mut cm = Self::from_str_json(&text)
            .with_context(|| format!("sched: cost model {} is not valid M4.6 JSON (neither a bare cost model nor a canonical table carrying a cost_model section)", path.display()))?;
        cm.credits.retain(|_, v| *v >= 0.0);
        Ok(cm)
    }

    pub fn from_str_json(text: &str) -> Result<Self> {
        let owned;
        let text = match crate::table::IsaTable::embedded_section(text, "cost_model") {
            Some(sec) => { owned = sec; &owned }
            None => text,
        };
        let cm: CostModel = serde_json::from_str(text)
            .context("sched: inline cost model is not valid M4.6 JSON")?;
        if cm.arch.is_empty() || cm.quantum_cy <= 0.0 || cm.dep_link_latency_slots < 0.0 {
            bail!("sched: inline cost model fails sanity (arch/quantum/dep_link)");
        }
        Ok(cm)
    }

    fn lookup_credit(&self, ins: &Instruction, defaulted: &mut usize) -> f64 {
        let mut cand: Vec<String> = vec![ins.opcode_full.clone()];
        for m in &ins.modifiers {
            cand.push(format!("{}{}", ins.opcode, m));
        }
        cand.push(ins.opcode.clone());
        for c in cand {
            if let Some(v) = self.credits.get(&c) {
                return *v;
            }
        }
        *defaulted += 1;
        self.credits_default
    }

    /// Effective issue-slot cost of one instruction, applying Blackwell's single
    /// 128-bit aligned quad URF read port law (`max(II_ALU, r_128)`, `UR >> 2`) to
    /// UDP ALU/MOV instructions whenever `urf_128b_quad_read_port` is enabled.
    pub fn effective_credit_of(&self, ins: &Instruction, defaulted: &mut usize) -> f64 {
        let base = self.lookup_credit(ins, defaulted);
        if self
            .urf_128b_quad_read_port
            .as_ref()
            .is_some_and(|p| p.enabled)
            && is_udp_alu_or_mov(ins.opcode.as_str())
        {
            let r128 = urf_distinct_128b_source_quads(ins) as f64;
            base.max(r128)
        } else {
            base
        }
    }

    /// Issue-slot cost of one instruction. Lookup order: full opcode
    /// (`IMAD.WIDE.MOV`), then base + each single modifier (`IMAD.WIDE`),
    /// then base opcode (`IMAD`), then `credits_default` (counted), followed by
    /// the single 128-bit aligned quad URF read port floor when enabled.
    pub fn credit_of(&self, ins: &Instruction, defaulted: &mut usize) -> f64 {
        self.effective_credit_of(ins, defaulted)
    }

    /// Adjacent-issue (`d=1`) serialization penalty in cycles between `prev`
    /// and `next` from the cost model's `anti_pairing` rules (symmetric in
    /// `(prev, next)`; `0.0` when no rule matches or `anti_pairing` is empty).
    pub fn adjacent_penalty_cy(&self, prev: &Instruction, next: &Instruction) -> f64 {
        let mut max_pen = 0.0f64;
        for rule in &self.anti_pairing {
            let p_in_a = rule.a.iter().any(|op| op == &prev.opcode);
            let p_in_b = rule.b.iter().any(|op| op == &prev.opcode);
            let n_in_a = rule.a.iter().any(|op| op == &next.opcode);
            let n_in_b = rule.b.iter().any(|op| op == &next.opcode);
            if (p_in_a && n_in_b) || (p_in_b && n_in_a) {
                max_pen = max_pen.max(rule.penalty_cy.max(0.0));
            }
        }
        max_pen
    }

    /// True if `a` and `b` match an `anti_pairing` rule with positive penalty.
    pub fn is_anti_paired(&self, a: &Instruction, b: &Instruction) -> bool {
        self.adjacent_penalty_cy(a, b) > 0.0
    }
}

/// True for Uniform Datapath (UDP) ALU and `UMOV` instructions subject to
/// Blackwell's single 128-bit aligned quad URF read port (`UR[4k:4k+3]`, `UR >> 2`).
pub fn is_udp_alu_or_mov(op: &str) -> bool {
    matches!(
        op,
        "UIADD3"
            | "ULOP3"
            | "UIMAD"
            | "ULEA"
            | "USHF"
            | "UISETP"
            | "USEL"
            | "UPRMT"
            | "UMOV"
            | "UIMNMX"
            | "UVIMNMX"
            | "UFLO"
            | "UPOPC"
            | "UBREV"
            | "UFFMA"
            | "UFADD"
            | "UFHADD"
            | "UFHFMA"
            | "UFMUL"
            | "UF2FP"
            | "UFSEL"
            | "UFSETP"
            | "UPLOP3"
    )
}

/// Count distinct non-`URZ` aligned 128-bit uniform register quads `UR[4k:4k+3]` (`UR >> 2`)
/// read (source operands only) by `ins` (RD7 #024: supersedes 64-bit-pair model).
///
/// Preserves complete 21/21 UDP ALU/MOV opcode coverage in [`is_udp_alu_or_mov`] directly
/// from parsed operands — excluding destination `UR` slots (including slot-1 `URd` on
/// `ULOP3 UPd, URd, ...` and slot-2 `URd` on `UIMNMX UP0, UP1, URd, ...`), excluding
/// `URZ` (`is_zero` or `255`), counting real `UR63` as quad `15` (`63 >> 2`), and expanding
/// 64-bit `.64`/`.U64`/`.S64` sources and `UIMAD.WIDE` 64-bit addends — while leaving
/// [`crate::reg_liveness::reg_xfer`] invariants untouched and excluding `desc_ns`
/// descriptor-table indices in the fallback path.
pub fn urf_distinct_128b_source_quads(ins: &Instruction) -> usize {
    use crate::ir::Operand;
    let mut quads = BTreeSet::<u8>::new();
    let record_ur = |quads: &mut BTreeSet<u8>, base: u8, width: usize| {
        for off in 0..width {
            let u = base.saturating_add(off as u8);
            if u < 255 {
                quads.insert(u >> 2);
            }
        }
    };
    let op = ins.opcode.as_str();
    if is_udp_alu_or_mov(op) {
        let dest_idx: Option<usize> = match op {
            "UISETP" | "UFSETP" | "UPLOP3" => None,
            "ULOP3" => {
                if matches!(ins.operands.first(), Some(Operand::UPred { .. })) {
                    Some(1)
                } else {
                    Some(0)
                }
            }
            "UIMNMX" => {
                if matches!(ins.operands.first(), Some(Operand::UPred { .. })) {
                    ins.operands
                        .iter()
                        .position(|o| matches!(o, Operand::UReg { .. }))
                } else {
                    Some(0)
                }
            }
            _ => Some(0),
        };
        let has_64 = ins
            .modifiers
            .iter()
            .any(|m| matches!(m.as_str(), ".64" | ".U64" | ".S64"));
        let src_pair_op = has_64
            && matches!(op, "UMOV" | "USEL" | "UIADD3" | "UISETP" | "UIMNMX");
        let is_wide_mul =
            op == "UIMAD" && ins.modifiers.iter().any(|m| m == ".WIDE");
        let wide_addend_idx = if is_wide_mul {
            ins.operands
                .iter()
                .enumerate()
                .rev()
                .find(|(i, o)| {
                    Some(*i) != dest_idx
                        && !matches!(o, Operand::Pred { .. } | Operand::UPred { .. })
                })
                .map(|(i, _)| i)
        } else {
            None
        };
        for (idx, operand) in ins.operands.iter().enumerate() {
            if Some(idx) == dest_idx {
                continue;
            }
            match operand {
                Operand::UReg { num, is_zero, .. } if !*is_zero && *num < 255 => {
                    let w = if src_pair_op || Some(idx) == wide_addend_idx {
                        2
                    } else {
                        1
                    };
                    record_ur(&mut quads, *num, w);
                }
                Operand::Addr { ur_reg: Some(u), .. }
                | Operand::ConstMem { ur_reg: Some(u), .. }
                    if *u < 255 =>
                {
                    record_ur(&mut quads, *u, 1);
                }
                _ => {}
            }
        }
        return quads.len();
    }
    let xfer = crate::reg_liveness::reg_xfer(ins);
    for sp in xfer
        .spans
        .iter()
        .filter(|s| !s.is_def && !s.desc_ns && s.dom == crate::reg_liveness::RegDom::UR)
    {
        record_ur(&mut quads, sp.base, sp.width);
    }
    quads.len()
}

/// Dependency-edge classes. R/UR/P/UP triples come straight from the
/// transfer-role data; `MemChain` and `Anchor` are the conservative
/// semantic orderings documented in the module header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EdgeClass {
    RawR,
    WarR,
    WawR,
    RawUr,
    WarUr,
    WawUr,
    RawP,
    WarP,
    WawP,
    RawUp,
    WarUp,
    WawUp,
    MemChain,
    Anchor,
}

impl EdgeClass {
    pub fn name(&self) -> &'static str {
        match self {
            Self::RawR => "raw_r",
            Self::WarR => "war_r",
            Self::WawR => "waw_r",
            Self::RawUr => "raw_ur",
            Self::WarUr => "war_ur",
            Self::WawUr => "waw_ur",
            Self::RawP => "raw_p",
            Self::WarP => "war_p",
            Self::WawP => "waw_p",
            Self::RawUp => "raw_up",
            Self::WarUp => "war_up",
            Self::WawUp => "waw_up",
            Self::MemChain => "mem_chain",
            Self::Anchor => "anchor",
        }
    }
}

/// Dependency graph over one kernel's instruction stream.
#[derive(Debug, Clone)]
pub struct DepGraph {
    pub n: usize,
    /// (producer_or_earlier, consumer_or_later, class); deduped, sorted.
    pub edges: Vec<(u32, u32, EdgeClass)>,
    /// Indices the anchor policy froze (boundary set).
    pub anchors: Vec<u32>,
    pub n_hand_sched: usize,
    /// Instructions whose ctrl word participates in the scoreboard
    /// (wait_mask != 0 or a real barrier assigned) -- M4.6 must re-derive
    /// these after any move; counted now for visibility.
    pub n_scoreboard_bound: usize,
    /// Peak live sets (pressure data for the M4.6 cost plugin).
    pub live_peak_r: usize,
    pub live_peak_ur: usize,
    /// Instructions classified via the explicit base-op fallback (table
    /// gap census; tripwire for the sm103a ctrl_class completion).
    pub n_class_fallback: usize,
}

/// Per-kernel pass report (JSON-serializable for the CLI --report stream).
#[derive(Debug, Clone, Serialize)]
pub struct KernelSchedReport {
    pub name: String,
    pub n_ins: usize,
    pub anchors: usize,
    pub hand_sched: usize,
    pub scoreboard_bound: usize,
    pub edges_total: usize,
    pub edges_by_class: BTreeMap<String, usize>,
    pub live_peak_r: usize,
    pub live_peak_ur: usize,
    /// Instructions whose position changed. Invariant 0 in identity mode.
    pub moved: usize,
    /// Explicit base-op fallback classifications (table-gap census).
    pub class_fallback: usize,
    /// Fail-closed signals (run refuses to produce output when non-empty;
    /// recorded for the report on the validation path).
    pub unknown_ops: Vec<String>,
    pub unknown_classes: Vec<String>,
    /// M4.6 list mode: per-window outcome (empty in identity mode).
    #[serde(default)]
    pub windows: Vec<WindowSchedReport>,
    /// M4.6 list mode: instructions priced via `credits_default` because
    /// the cost model names neither their full opcode nor their base
    /// (tripwire for cost-table completion, like `class_fallback`).
    #[serde(default)]
    pub credits_defaulted: usize,
    /// M3: "legacy" (single dep_link_latency_slots after the producer end)
    /// or "per_class" (v2 dep_latency_cy after the producer start).
    #[serde(default)]
    pub dep_latency_model: String,
    /// M3: RAW edges priced with dep_latency_default_cy because the v2 table
    /// names neither (producer class, consumer kind) (tripwire).
    #[serde(default)]
    pub dep_class_defaulted: usize,
}

/// M4.6 per-window report entry.
#[derive(Debug, Clone, Serialize)]
pub struct WindowSchedReport {
    pub start: u32,
    pub end: u32,
    /// Instructions eligible to move (not pinned).
    pub movers: usize,
    /// In-window instructions holding their position, by reason.
    pub pinned: usize,
    pub pin_reasons: BTreeMap<String, usize>,
    /// Segments = maximal mover runs between pins/anchors.
    pub segments: usize,
    /// Ready-time model span of the original in-segment order.
    pub cost_before: f64,
    /// Same model applied to the scheduled order.
    pub cost_after: f64,
    /// Movers that actually changed position inside the window.
    pub moved: usize,
    /// M4.7: true when the emitted order came from an explicit plan entry
    /// (authored replay) rather than the list optimizer.
    pub replay: bool,
}

/// M5 (BARRACUDA author surface): pin/mover introspection entry for one
/// scheduling window. `movable` = sorted instruction indices the author may
/// permute; `pins` = fixed points with reasons; `segments` = maximal mover
/// runs between pins (the true authoring units -- a mover can never cross
/// a pin, `verify_permutation` already enforces it at apply time).
#[derive(Debug, Clone, Serialize)]
pub struct WindowPinsReport {
    pub kernel: String,
    pub start: u32,
    pub end: u32,
    pub movable: Vec<u32>,
    pub pins: BTreeMap<u32, String>,
    pub segments: Vec<Vec<u32>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SchedRunReport {
    pub mode: String,
    pub kernels: Vec<KernelSchedReport>,
}

/// Full pass output. `out_text` is byte-verbatim input in identity mode;
/// mutating modes (M4.6) will route through an emitter with a re-parse
/// proof, like RA's splice emitter (M4.2).
pub struct SchedRun {
    pub file: crate::sass_file::SassFile,
    pub out_text: String,
    pub report: SchedRunReport,
}

/// Raw/WAW/WAR edges for one register domain. `defs`/`uses` are the
/// transfer sets per instruction (any of R/UR/P/UP).
fn domain_edges(
    n: usize,
    defs: &dyn Fn(usize) -> BTreeSet<u8>,
    uses: &dyn Fn(usize) -> BTreeSet<u8>,
    raw: EdgeClass,
    war: EdgeClass,
    waw: EdgeClass,
    out: &mut BTreeSet<(u32, u32, EdgeClass)>,
) {
    let mut last_def: HashMap<u8, u32> = HashMap::new();
    let mut readers: HashMap<u8, Vec<u32>> = HashMap::new();
    for i in 0..n {
        let iu = i as u32;
        for r in uses(i) {
            if let Some(&d) = last_def.get(&r) {
                out.insert((d, iu, raw));
            }
            readers.entry(r).or_default().push(iu);
        }
        for r in defs(i) {
            if let Some(&d) = last_def.get(&r) {
                out.insert((d, iu, waw));
            }
            if let Some(rs) = readers.get(&r) {
                for &u in rs {
                    // self-dependency (instruction reads and writes the same
                    // register) is inherent, not an ordering constraint.
                    if u != iu {
                        out.insert((u, iu, war));
                    }
                }
            }
            last_def.insert(r, iu);
            readers.insert(r, Vec::new());
        }
    }
}

/// True for ctrl classes that read or write an aliasing-capable memory
/// space (conservative program-order chain members).
fn is_mem_chain_class(cc: &CtrlClass) -> bool {
    matches!(
        cc,
        CtrlClass::Ldg
            | CtrlClass::LdGeneric
            | CtrlClass::Lds
            | CtrlClass::Ldl
            | CtrlClass::Stg
            | CtrlClass::StGeneric
            | CtrlClass::Sts
            | CtrlClass::Stl
            | CtrlClass::Atomg
            | CtrlClass::Atoms
            | CtrlClass::Ldgsts
            | CtrlClass::Tex
    )
}

/// Base-op fallback classes for rows the active table does not classify
/// (M4.5 doctrine: classification is load-bearing data, so a fallback must
/// be EXPLICIT and anchored in the fleet's production knowledge -- the
/// opcode lists scheduling_pass already runs on silicon-published kernels
/// -- never silent). Every fallback hit is counted in the report
/// (`class_fallback` tripwire); the census feeds the sm103a table ctrl_class
/// completion tracked as M4-open/b4-follow-up.
/// Members semantic-only: MEM = reads/writes an aliasing-capable space
/// (constant-bank reads LDC are NOT members); ANCHOR = control flow /
/// barrier-sync / NOP / LDCU-family (c\[0x0\] uniform epoch, design.md sec.7).
pub fn fallback_class(ins: &Instruction) -> Option<CtrlClass> {
    const MEM: &[&str] = &[
        "LDG", "LDGX", "LD", "LDS", "LDSM", "LDTM", "LDL", "LDGSTS", "LDGDEPBAR",
        "ST", "STG", "STS", "STL", "STTM", "STAS",
        "ATOM", "ATOMS", "ATOMG", "RED", "REDG",
        "UTMALDG", "UTMASTG", "UTMAREDG", "STSM", "UTCATOMSWS",
        "UTCCP", "UBLKCP", "UBLKPF", "UBLKRED", "UMEMSETS", "ARRIVES",
        "TEX", "TLD", "TXQ",
    ];
    const ANCHOR: &[&str] = &[
        // control flow (fixes block boundaries)
        "BRA", "BRX", "BRXU", "CALL", "JMP", "JMX", "JMXU", "RET", "EXIT",
        "PREEXIT", "BREAK", "BPT", "RPCMOV",
        // barriers / sync / fences / cache control
        "BAR", "DEPBAR", "MEMBAR", "ERRBAR", "CGAERRBAR", "FENCE", "CCTL",
        "BSSY", "BSYNC", "WARPSYNC", "ACQBULK", "ELECT", "USETMAXREG",
        // cluster/tensor-memory sync & administrative barriers
        "SYNCS", "UCGABAR", "UTCBAR", "UTMACCTL", "UTMACMDFLUSH", "UTMAPF",
        "UGETNEXTWORKID", "ENDCOLLECTIVE",
        // static-issue nops / timing
        "NOP", "NANOSLEEP", "YIELD", "KILL",
        // constant-uniform epoch (prolog descriptor/table reloads)
        "LDCU", "ULDC",
    ];
    let op = ins.opcode.as_str();
    if MEM.contains(&op) {
        // Map store-ish bases to the store class; loads to their load class.
        // The sched pass consumes only the two predicates (mem-chain /
        // anchor), so the exact class returned here is documentary.
        return Some(match op {
            "ST" | "STG" => CtrlClass::Stg,
            "STS" => CtrlClass::Sts,
            "STL" => CtrlClass::Stl,
            "LDL" => CtrlClass::Ldl,
            "LDS" | "LDSM" => CtrlClass::Lds,
            "ATOM" | "ATOMG" | "RED" | "REDG" => CtrlClass::Atomg,
            "ATOMS" => CtrlClass::Atoms,
            "TEX" | "TLD" | "TXQ" => CtrlClass::Tex,
            "LDGSTS" | "LDGDEPBAR" => CtrlClass::Ldgsts,
            _ => CtrlClass::Ldg,
        });
    }
    if ANCHOR.contains(&op) {
        return Some(match op {
            "LDCU" | "ULDC" => CtrlClass::Ldcu,
            "NOP" => CtrlClass::Nop,
            "EXIT" => CtrlClass::ExitStatic,
            "BAR" | "DEPBAR" | "MEMBAR" | "ERRBAR" | "CGAERRBAR" | "FENCE" | "CCTL"
            | "WARPSYNC" | "ACQBULK" | "ELECT" | "USETMAXREG" => CtrlClass::Barrier,
            _ => CtrlClass::CtrlFlow,
        });
    }
    // Data-processing base ops whose rows the table may not classify; none
    // of them touches memory-order or control anchoring, so AluSimple is the
    // truthful neutral class for THIS pass's two predicates.
    const NEUTRAL_ALU: &[&str] = &[
        "UIMAD", "UIADD3", "ULOP3", "ULEA", "UISETP", "USEL", "UMOV", "USHF",
        "UPLOP3", "UPRMT", "UIDP", "VIADD", "VIMNMX", "VIADDMNMX", "VIMNMX3",
        "IMAD", "IADD3", "LOP3", "LEA", "ISETP", "SEL", "MOV", "SHF", "PRMT", "IMNMX",
        "FADD", "FMUL", "FFMA", "FHFMA", "FHADD", "HFMA2", "HMUL2", "HADD2", "HSET2", "HSETP2",
        "DFMA", "DMUL", "DADD", "DSETP", "FSETP", "FSEL", "FMNMX", "FMNMX3",
        "FADD2", "FMUL2", "FFMA2", "IDP", "MUFU", "FCHK", "FLO", "UFLO",
        "POPC", "BREV", "IABS", "FRND", "I2F", "I2FP", "F2F", "F2FP", "F2I",
        "F2IP", "I2D", "D2I", "UI2F", "UI2FP", "UF2I", "P2R", "R2P", "S2R", "CS2R", "S2UR", "UP2UR",
        "R2UR", "R2P", "S2P", "B2R", "QSPC", "LEPC", "PLOP3", "VOTE", "VOTEU",
        "CREDUX", "REDUX", "MATCH", "SHFL", "SGXT", "USGXT", "BMOV", "LDC",
        // warp/tensor-cooperative MMA families: accumulator legality flows
        // through the R/UR transfer sets (BUG-037 quad-alignment is enforced
        // in the encoder); neither mem-chain nor anchor members.
        "IMMA", "QMMA", "OMMA", "HMMA", "DMMA", "UTCHMMA", "UTCIMMA", "UTCQMMA",
        "UTCMMA", "UTCOMMA", "UPOPC",
    ];
    if NEUTRAL_ALU.contains(&op) {
        return Some(CtrlClass::AluSimple);
    }
    None
}

/// True for ctrl classes the anchor policy freezes. hand_sched is handled
/// separately (IR flag, not a class).
fn is_anchor_class(cc: &CtrlClass) -> bool {
    matches!(
        cc,
        CtrlClass::Barrier
            | CtrlClass::CtrlFlow
            | CtrlClass::ExitStatic
            | CtrlClass::Nop
            | CtrlClass::Ldcu
            | CtrlClass::Ldcu64
    )
}

/// Build the dependency graph for one kernel. Fail-closed: any
/// instruction with unknown register roles, unknown predicate roles
/// (Strict mode), or a ctrl class the active table cannot classify stops
/// the pass with attribution.
pub fn build_graph(insns: &[Instruction], table: &IsaTable) -> Result<DepGraph> {
    build_graph_ex(insns, table, &BTreeSet::new())
}

/// `build_graph` with the M4.6 anchor override: indices in `movable` lose
/// their hand_sched freeze (a declared scheduling window un-pins owner
/// control words ONLY there). Anchor-CLASS membership is untouched -- the
/// pass never unfreezes control flow / barriers / NOP / LDCU semantics.
/// Pair-aware register transfer for Blackwell packed FP32x2 ALU (`FFMA2`, `FMUL2`, `FADD2`),
/// scoped to `sched` so `reg_liveness::reg_xfer` and `stallfix` stay unchanged.
/// Destination `Rd` is always a 64-bit pair `(Rd, Rd+1)` (unless `RZ`); each source operand
/// is a 64-bit pair unless its surface token carries scalar `.F32` (without `.F32x2`).
fn fp32x2_sched_reg_xfer(ins: &Instruction) -> Option<reg_liveness::RegXfer> {
    if !matches!(ins.opcode.as_str(), "FFMA2" | "FMUL2" | "FADD2") {
        return None;
    }
    let mut x = reg_liveness::RegXfer {
        known: true,
        ..Default::default()
    };
    if let Some(crate::ir::Operand::Reg { num, .. }) = ins.operands.first() {
        if *num != 255 {
            x.rdefs.insert(*num);
            if let Some(hi) = num.checked_add(1).filter(|&r| r < 255) {
                x.rdefs.insert(hi);
            }
        }
    }
    // Parse raw operand tokens (comma-separated after opcode) to detect scalar `.F32` sources;
    // any unrecognized or `.F32x2` source conservatively reads the 2-register pair `(n, n+1)`.
    let raw_ops: Vec<&str> = ins
        .raw_text
        .trim_end_matches(|c: char| c == ';' || c.is_whitespace())
        .split_once(&ins.opcode_full)
        .map(|(_, rest)| rest.split(',').map(str::trim).collect())
        .unwrap_or_default();
    let is_scalar_tok = |idx: usize| -> bool {
        raw_ops.get(idx).is_some_and(|tok| {
            let parts: Vec<&str> = tok.split('.').collect();
            parts.contains(&"F32") && !parts.contains(&"F32x2")
        })
    };
    for (idx, op) in ins.operands.iter().enumerate().skip(1) {
        let scalar = is_scalar_tok(idx);
        match op {
            crate::ir::Operand::Reg { num, .. } if *num != 255 => {
                x.ruses.insert(*num);
                if !scalar {
                    if let Some(hi) = num.checked_add(1).filter(|&r| r < 255) {
                        x.ruses.insert(hi);
                    }
                }
            }
            crate::ir::Operand::UReg { num, is_zero, .. } if !*is_zero && *num < 255 => {
                x.uuses.insert(*num);
                if !scalar {
                    if let Some(hi) = num.checked_add(1).filter(|&r| r < 255) {
                        x.uuses.insert(hi);
                    }
                }
            }
            _ => {}
        }
    }
    Some(x)
}

pub fn build_graph_ex(
    insns: &[Instruction],
    table: &IsaTable,
    movable: &BTreeSet<u32>,
) -> Result<DepGraph> {
    build_graph_scoped(insns, table, movable, None)
}

/// Build the dependency graph with optional window scoping (`active_scope`).
///
/// When `active_scope` is `None` (full-kernel `identity` mode / `build_graph_ex`),
/// every instruction in the kernel must have known register/predicate roles and a
/// known `ctrl_class` (fail-closed).
///
/// When `active_scope` is `Some(scope)` (windowed `list` / replay mode), only
/// instructions *inside* `scope` fail closed on unknown operand roles or unknown
/// `ctrl_class`. Any unknown instruction strictly *outside* `scope` is treated as
/// a hard anchor/barrier (`CtrlClass::Barrier`, included in `anchors`), matching
/// `mode="list2"` so reordered windows can never cross it while unrelated ops
/// elsewhere in the kernel do not abort window replay.
fn build_graph_scoped(
    insns: &[Instruction],
    table: &IsaTable,
    movable: &BTreeSet<u32>,
    active_scope: Option<&BTreeSet<u32>>,
) -> Result<DepGraph> {
    let n = insns.len();
    let rx: Vec<reg_liveness::RegXfer> = insns
        .iter()
        .map(|i| {
            let r = reg_liveness::reg_xfer(i);
            if r.known {
                r
            } else {
                fp32x2_sched_reg_xfer(i).unwrap_or(r)
            }
        })
        .collect();
    let px: Vec<pred_liveness::PredXfer> =
        insns.iter().map(|i| pred_liveness::pred_xfer(i, XferMode::Strict)).collect();

    let in_scope = |i: usize| -> bool {
        active_scope.is_none_or(|s| s.contains(&(i as u32)))
    };

    let mut unknown_anchor = vec![false; n];
    let mut unknown_ops: Vec<String> = Vec::new();
    for (i, (ins, (r, p))) in insns.iter().zip(rx.iter().zip(px.iter())).enumerate() {
        if !r.known || !p.known {
            if in_scope(i) {
                unknown_ops.push(format!("{} @0x{:x} (idx {i})", ins.opcode_full, ins.addr));
            } else {
                unknown_anchor[i] = true;
            }
        }
    }
    if !unknown_ops.is_empty() {
        bail!(
            "sched: {} instruction(s) with unknown operand roles: {}",
            unknown_ops.len(),
            unknown_ops[..unknown_ops.len().min(8)].join(", ")
        );
    }

    let mut classes = Vec::with_capacity(n);
    let mut unknown_classes: Vec<String> = Vec::new();
    let mut n_class_fallback = 0usize;
    for (i, ins) in insns.iter().enumerate() {
        let cc = match table.ctrl_class(&ins.key).cloned() {
            Some(cc) if cc != CtrlClass::Unknown => cc,
            _ => match fallback_class(ins) {
                Some(cc) => {
                    n_class_fallback += 1;
                    cc
                }
                None => {
                    if in_scope(i) {
                        unknown_classes.push(format!(
                            "{} key {} @0x{:x} (idx {i})",
                            ins.opcode_full, ins.key, ins.addr
                        ));
                        CtrlClass::Unknown
                    } else {
                        unknown_anchor[i] = true;
                        CtrlClass::Barrier
                    }
                }
            },
        };
        classes.push(cc);
    }
    if !unknown_classes.is_empty() {
        bail!(
            "sched: {} instruction(s) with no ctrl_class in the active table and no              grounded fallback base-op: {}",
            unknown_classes.len(),
            unknown_classes[..unknown_classes.len().min(8)].join(", ")
        );
    }

    let mut edges: BTreeSet<(u32, u32, EdgeClass)> = BTreeSet::new();

    // Register domains.
    domain_edges(
        n,
        &|i| rx[i].rdefs.clone(),
        &|i| rx[i].ruses.clone(),
        EdgeClass::RawR,
        EdgeClass::WarR,
        EdgeClass::WawR,
        &mut edges,
    );
    domain_edges(
        n,
        &|i| rx[i].udefs.clone(),
        &|i| rx[i].uuses.clone(),
        EdgeClass::RawUr,
        EdgeClass::WarUr,
        EdgeClass::WawUr,
        &mut edges,
    );
    // Predicate domains (Strict: P domain plus the documented UP superset).
    domain_edges(
        n,
        &|i| px[i].defs.clone(),
        &|i| px[i].uses.clone(),
        EdgeClass::RawP,
        EdgeClass::WarP,
        EdgeClass::WawP,
        &mut edges,
    );
    domain_edges(
        n,
        &|i| px[i].udefs.clone(),
        &|i| px[i].uuses.clone(),
        EdgeClass::RawUp,
        EdgeClass::WarUp,
        EdgeClass::WawUp,
        &mut edges,
    );

    // Conservative memory chain: consecutive memory-class ops stay ordered.
    let mut prev_mem: Option<u32> = None;
    for (i, cc) in classes.iter().enumerate() {
        if is_mem_chain_class(cc) {
            if let Some(p) = prev_mem {
                edges.insert((p, i as u32, EdgeClass::MemChain));
            }
            prev_mem = Some(i as u32);
        }
    }

    // Anchors + their no-crossing edges (previous-anchor -> i -> next-anchor,
    // plus the consecutive-anchor chain; transitivity covers the rest).
    let anchors: Vec<u32> = (0..n)
        .filter(|&i| {
            unknown_anchor[i]
                || is_anchor_class(&classes[i])
                || (insns[i].hand_sched && !movable.contains(&(i as u32)))
        })
        .map(|i| i as u32)
        .collect();
    let aset: BTreeSet<u32> = anchors.iter().copied().collect();
    for w in anchors.windows(2) {
        edges.insert((w[0], w[1], EdgeClass::Anchor));
    }
    for i in 0..n as u32 {
        if aset.contains(&i) {
            continue;
        }
        let next = anchors.partition_point(|&a| a < i);
        if next > 0 {
            edges.insert((anchors[next - 1], i, EdgeClass::Anchor));
        }
        if next < anchors.len() {
            edges.insert((i, anchors[next], EdgeClass::Anchor));
        }
    }

    let n_hand_sched = insns.iter().filter(|i| i.hand_sched).count();
    let n_scoreboard_bound = insns
        .iter()
        .filter(|i| i.ctrl.wait_mask != 0 || i.ctrl.write_bar != 7 || i.ctrl.read_bar != 7)
        .count();

    // Pressure snapshot for the M4.6 cost plugin (peak live-in sets).
    let live = reg_liveness::liveness(insns);
    let live_peak_r = live.iter().map(|l| l.rlive_in.len()).max().unwrap_or(0);
    let live_peak_ur = live.iter().map(|l| l.ulive_in.len()).max().unwrap_or(0);

    Ok(DepGraph {
        n,
        edges: edges.into_iter().collect(),
        anchors,
        n_hand_sched,
        n_scoreboard_bound,
        live_peak_r,
        live_peak_ur,
        n_class_fallback,
    })
}

/// Check a permutation against every dependency edge. `perm` lists OLD
/// instruction indices in NEW program order. This is the legality gate a
/// mutating M4.6 mode must pass after every move; identity mode exercises
/// it on the trivial permutation so the checker itself is machine-verified
/// on real graphs.
pub fn verify_permutation(g: &DepGraph, perm: &[u32]) -> Result<()> {
    if perm.len() != g.n {
        bail!(
            "sched: permutation length {} != kernel length {}",
            perm.len(),
            g.n
        );
    }
    let mut pos = vec![u32::MAX; g.n];
    for (k, &old) in perm.iter().enumerate() {
        if old as usize >= g.n {
            bail!("sched: permutation index {old} out of range {}", g.n);
        }
        if pos[old as usize] != u32::MAX {
            bail!("sched: permutation repeats instruction {old}");
        }
        pos[old as usize] = k as u32;
    }
    for &(a, b, cls) in &g.edges {
        if pos[a as usize] >= pos[b as usize] {
            bail!(
                "sched: illegal permutation -- {} edge {} -> {} inverted \
                 (positions {} >= {})",
                cls.name(),
                a,
                b,
                pos[a as usize],
                pos[b as usize]
            );
        }
    }
    Ok(())
}

/// Run the pass over a whole SASS file.
pub fn run_file(text: &str, mode: SchedMode, table: &IsaTable) -> Result<SchedRun> {
    match mode {
        SchedMode::Identity => run_file_identity(text, table, None),
        SchedMode::List(_) => bail!(
            "sched: mode 'list' requires a cost model -- use run_file_cost()"
        ),
        SchedMode::ListTier2(plan) => {
            let cm = CostModel::from_str_json(SM120_COST_MODEL)?;
            let hints = Tier2CostHints::from_str_json(SM120_COST_MODEL);
            let dt = crate::dep_stall::DepLatTable::from_json(crate::dep_stall::SM120_TABLE)?;
            run_file_list2(text, plan.as_ref(), table, &dt, &cm, &hints)
        }
    }
}

/// M4.6 entry point: `run_file` plus the cost model the list scheduler
/// prices moves with. Identity mode ignores the model (kept out of the
/// report; the identity gates pin zero cost-table coupling).
pub fn run_file_cost(
    text: &str,
    mode: SchedMode,
    table: &IsaTable,
    cost: Option<&CostModel>,
) -> Result<SchedRun> {
    match mode {
        SchedMode::Identity => run_file_identity(text, table, None),
        SchedMode::List(plan) => run_file_list(text, &plan, table, cost),
        SchedMode::ListTier2(plan) => {
            let default_cm = CostModel::from_str_json(SM120_COST_MODEL)?;
            let cm = cost.unwrap_or(&default_cm);
            let hints = Tier2CostHints::from_str_json(SM120_COST_MODEL);
            let dt = crate::dep_stall::DepLatTable::from_json(crate::dep_stall::SM120_TABLE)?;
            run_file_list2(text, plan.as_ref(), table, &dt, cm, &hints)
        }
    }
}

fn run_file_identity(
    text: &str,
    table: &IsaTable,
    _plan: Option<&SchedPlan>,
) -> Result<SchedRun> {
    let file = crate::sass_file::parse_sass_file_str_strict(text)
        .context("sched: strict parse failed")?;

    let mut reports = Vec::new();
    for k in &file.kernels {
        let g = build_graph(&k.instructions, table)
            .with_context(|| format!("sched: kernel {}", k.name))?;
        let perm: Vec<u32> = (0..g.n as u32).collect();
        verify_permutation(&g, &perm)
            .with_context(|| format!("sched: kernel {}", k.name))?;
        let moved = perm.iter().enumerate().filter(|(k, &o)| o != *k as u32).count();
        if moved != 0 {
            bail!(
                "sched: identity mode moved {moved} instruction(s) in {} -- internal error",
                k.name
            );
        }
        let mut by_class: BTreeMap<String, usize> = BTreeMap::new();
        for &(_, _, cls) in &g.edges {
            *by_class.entry(cls.name().to_string()).or_default() += 1;
        }
        reports.push(KernelSchedReport {
            name: k.name.clone(),
            n_ins: g.n,
            anchors: g.anchors.len(),
            hand_sched: g.n_hand_sched,
            scoreboard_bound: g.n_scoreboard_bound,
            edges_total: g.edges.len(),
            edges_by_class: by_class,
            live_peak_r: g.live_peak_r,
            live_peak_ur: g.live_peak_ur,
            moved,
            class_fallback: g.n_class_fallback,
            unknown_ops: Vec::new(),
            unknown_classes: Vec::new(),
            windows: Vec::new(),
            credits_defaulted: 0,
            dep_latency_model: "legacy".to_string(),
            dep_class_defaulted: 0,
        });
    }

    // Identity emission: byte-verbatim input. A drifting renderer would be
    // caught downstream by the byte-exact gates (G11b); mutating modes get
    // a re-parse proof here (M4.6), mirroring ra::verify_splice_proof.
    let out_text = text.to_string();
    Ok(SchedRun {
        file,
        out_text,
        report: SchedRunReport {
            mode: "identity".to_string(),
            kernels: reports,
        },
    })
}

// ===========================================================================
// M4.6: windowed list scheduling (m9 cost plugin)
// ===========================================================================
//
// Mechanics (design.md sec.5 "M4.6 sched-move"):
//   * declared windows un-pin the owner control words there and ONLY there;
//     everything outside the windows stays byte-verbatim (splice doctrine,
//     same as RA's pin mode);
//   * an in-window instruction is PINNED (holds its position) when it is
//     a label carrier (branch targets = absolute addresses, moving them
//     would change bytes outside the window), a memory-chain member, a
//     scoreboard participant (wait/read/write barrier bits set), or a NOP;
//     control-flow / barrier / LDCU-class instructions inside a window
//     ABORT the run (a scheduling window crossing those is a plan error);
//   * pinned instructions are anchors, so the M4.5 anchor-edge construction
//     confines every mover to its segment automatically -- the same
//     `verify_permutation` checker proves segment discipline for free;
//   * movers keep their ctrl words (stall fields ride with the seed --
//     raise-only doctrine, BUG-036 cap 11); only the ORDER of lines is
//     optimized, priced by the m9 cost model (ready-time + critical-path
//     slack, single-warp issue stream).
//
// Emission: window lines are the ORIGINAL lines reordered (verbatim,
// labels/prefixes/!rsd included); the result is proven by a full re-parse
// equality against the planned permutation (mirrors ra::verify_splice_proof).

/// Why an in-window instruction may not move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinReason {
    Label,
    MemChain,
    Scoreboard,
    Nop,
}

impl PinReason {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Label => "label",
            Self::MemChain => "mem_chain",
            Self::Scoreboard => "scoreboard",
            Self::Nop => "nop",
        }
    }
}

/// Classification of one instruction line inside a body scan.
#[derive(Debug, Clone)]
enum BodyLine {
    /// Instruction line; value = (instruction index, carries a label).
    Ins(usize, bool),
    /// Label-only line; value = instructions seen before it in this kernel.
    LabelOnly(usize),
    /// Anything else (directives, blanks, comments).
    Other,
}

/// Scan one .entry body per kernel the way the strict parser counts
/// instructions (same line-walk convention as ra::emit_spliced; aligned by
/// the byte-exact gates). Returns per kernel (name, lines).
fn scan_body_lines(text: &str) -> Vec<(String, Vec<BodyLine>)> {
    use regex::Regex;
    use std::sync::LazyLock;
    static RE_LABEL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_.$]*\s*:\s*").unwrap());

    let mut out: Vec<(String, Vec<BodyLine>)> = Vec::new();
    let mut in_kernel = false;
    let mut cur_name = String::new();
    let mut lines: Vec<BodyLine> = Vec::new();
    let mut ins_count = 0usize;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with(".entry") || t.starts_with(".func") {
            if in_kernel {
                out.push((std::mem::take(&mut cur_name), std::mem::take(&mut lines)));
            }
            in_kernel = true;
            cur_name = t.split_whitespace().nth(1).unwrap_or("").to_string();
            ins_count = 0;
            continue;
        }
        if t.starts_with(".endentry") || t.starts_with(".endfunc") {
            if in_kernel {
                out.push((std::mem::take(&mut cur_name), std::mem::take(&mut lines)));
            }
            in_kernel = false;
            continue;
        }
        if !in_kernel {
            continue;
        }
        if t.is_empty() || t.starts_with("//") || t.starts_with('#') || t.starts_with('.') {
            lines.push(BodyLine::Other);
            continue;
        }
        let mut rest = t;
        let mut had_label = false;
        while let Some(c) = RE_LABEL.captures(rest) {
            had_label = true;
            rest = &rest[c.get(0).unwrap().as_str().len()..];
        }
        if rest.is_empty() {
            lines.push(BodyLine::LabelOnly(ins_count));
            continue;
        }
        lines.push(BodyLine::Ins(ins_count, had_label));
        ins_count += 1;
    }
    if in_kernel {
        out.push((cur_name, lines));
    }
    out
}

/// One permuted window for the emitter: lines of instructions
/// [start, start + new_order.len()) re-emitted in `new_order` sequence
/// (original indices; pinned entries hold their offsets).
pub struct WindowEmit {
    pub kernel_idx: usize,
    pub start: u32,
    pub new_order: Vec<u32>,
}

/// Emit the list-mode output text: outside windows byte-verbatim; inside a
/// window the ORIGINAL instruction lines reordered per plan. One
/// instruction per line is required (labels on the same line are fine);
/// anything else aborts the run (fail-closed).
pub fn emit_permuted_splice(original: &str, edits: &[WindowEmit]) -> Result<String> {
    emit_permuted_splice_impl(original, edits, false)
}

fn strip_reuse_from_insn_line(line: &str) -> String {
    let (code, comment) = match line.find("//") {
        Some(pos) => (&line[..pos], &line[pos..]),
        None => (line, ""),
    };
    if !code.contains(".reuse") {
        return line.to_string();
    }
    format!("{}{}", code.replace(".reuse", ""), comment)
}

fn emit_permuted_splice_impl(
    original: &str,
    edits: &[WindowEmit],
    clear_reuse: bool,
) -> Result<String> {
    use regex::Regex;
    use std::sync::LazyLock;
    static RE_LABEL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_.$]*\s*:\s*").unwrap());

    // (kernel_idx, ins_idx) -> new position's source is derived per window:
    // map each edited window to (start, set of covered indices).
    let mut per_kernel: BTreeMap<usize, Vec<&WindowEmit>> = BTreeMap::new();
    for e in edits {
        per_kernel.entry(e.kernel_idx).or_default().push(e);
    }
    for (kidx, ws) in &per_kernel {
        let mut covered: BTreeSet<u32> = BTreeSet::new();
        for w in ws {
            if w.new_order.is_empty() {
                bail!("sched: emitter: empty window edit on kernel {kidx}");
            }
            let expect: Vec<u32> = (w.start..w.start + w.new_order.len() as u32).collect();
            let mut sorted = w.new_order.clone();
            sorted.sort();
            if sorted != expect {
                bail!(
                    "sched: emitter: window @{kidx}[{}] new_order is not a \
                     permutation of its own range",
                    w.start
                );
            }
            for &i in &w.new_order {
                if !covered.insert(i) {
                    bail!("sched: emitter: overlapping window edits on kernel {kidx}");
                }
            }
        }
    }

    let mut out_lines: Vec<String> = Vec::new();
    let mut in_kernel = false;
    let mut kidx: isize = -1;
    let mut ins_count = 0usize;
    let mut pending: Option<(&WindowEmit, Vec<String>)> = None;

    let lines_iter = original.lines().peekable();
    for line in lines_iter {
        let t = line.trim();
        if t.starts_with(".entry") || t.starts_with(".func") {
            in_kernel = true;
            kidx += 1;
            ins_count = 0;
            out_lines.push(line.to_string());
            continue;
        }
        if t.starts_with(".endentry") || t.starts_with(".endfunc") {
            in_kernel = false;
            out_lines.push(line.to_string());
            continue;
        }
        if !in_kernel || t.is_empty() || t.starts_with("//") || t.starts_with('#') || t.starts_with('.')
        {
            out_lines.push(line.to_string());
            continue;
        }
        let mut rest = t;
        while let Some(c) = RE_LABEL.captures(rest) {
            rest = &rest[c.get(0).unwrap().as_str().len()..];
        }
        if rest.is_empty() {
            out_lines.push(line.to_string()); // lone label line
            continue;
        }
        let idx = ins_count;
        ins_count += 1;
        let cur_k = kidx as usize;
        // inside a window? buffer; at window end, flush permuted.
        let hit = per_kernel.get(&cur_k).and_then(|ws| {
            ws.iter()
                .find(|w| w.start <= idx as u32 && (idx as u32) < w.start + w.new_order.len() as u32)
        });
        match (pending.take(), hit) {
            (None, None) => out_lines.push(line.to_string()),
            (None, Some(w)) => pending = Some((w, vec![line.to_string()])),
            (Some((w, mut buf)), Some(_)) => {
                buf.push(line.to_string());
                pending = Some((w, buf));
            }
            (Some((w, buf)), None) => {
                bail!(
                    "sched: emitter: window @{cur_k}[{}] underflow: got {} line(s)",
                    w.start,
                    buf.len()
                );
            }
        }
        if let Some((w, buf)) = &pending {
            if buf.len() == w.new_order.len() {
                let (w, buf) = pending.take().unwrap();
                for &oi in &w.new_order {
                    let off = (oi - w.start) as usize;
                    if clear_reuse {
                        out_lines.push(strip_reuse_from_insn_line(&buf[off]));
                    } else {
                        out_lines.push(buf[off].clone());
                    }
                }
            }
        }
    }
    if pending.is_some() {
        bail!("sched: emitter: unterminated window buffer at EOF");
    }
    let mut out = out_lines.join("\n");
    if original.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

/// Field-level equality between the planned permutation of the IR and the
/// re-parsed emitted text (mirrors ra::verify_splice_proof).
fn verify_permute_proof(
    orig: &crate::sass_file::SassFile,
    out_text: &str,
    perms: &BTreeMap<usize, Vec<u32>>,
) -> Result<()> {
    let re = crate::sass_file::parse_sass_file_str_strict(out_text)
        .context("sched: permuted output failed strict re-parse")?;
    if re.kernels.len() != orig.kernels.len() {
        bail!("sched: permute proof: kernel count drifted");
    }
    for (kidx, (a, b)) in orig.kernels.iter().zip(re.kernels.iter()).enumerate() {
        if a.name != b.name || a.instructions.len() != b.instructions.len() {
            bail!("sched: permute proof: kernel {} shape drifted", a.name);
        }
        let identity: Vec<u32> = (0..a.instructions.len() as u32).collect();
        let perm = perms.get(&kidx).unwrap_or(&identity);
        for (p, (x, &src)) in b.instructions.iter().zip(perm.iter()).enumerate() {
            let y = &a.instructions[src as usize];
            if x.opcode_full != y.opcode_full
                || x.modifiers != y.modifiers
                || x.guard != y.guard
                || x.operands != y.operands
                || x.ctrl != y.ctrl
                || x.rsd != y.rsd
                || x.hand_sched != y.hand_sched
            {
                bail!(
                    "sched: permute proof: instruction {p} of kernel {} does not \
                     carry the fields of source instruction {src} ({})",
                    a.name,
                    y.opcode_full
                );
            }
        }
    }
    Ok(())
}

fn strip_operand_reuse(ops: &[crate::ir::Operand]) -> Vec<crate::ir::Operand> {
    ops.iter()
        .map(|o| {
            let mut c = o.clone();
            if let crate::ir::Operand::Reg { reuse, .. }
            | crate::ir::Operand::UReg { reuse, .. } = &mut c
            {
                *reuse = false;
            }
            c
        })
        .collect()
}

/// Tier-2 permutation proof: identical to `verify_permute_proof`, except that
/// instructions inside moved segments (`cleared_reuse`) are proven to have ZERO
/// remaining `.reuse` flags and to match every other operand/control field.
fn verify_tier2_permute_proof(
    orig: &crate::sass_file::SassFile,
    out_text: &str,
    perms: &BTreeMap<usize, Vec<u32>>,
    cleared_reuse: &BTreeSet<(usize, usize)>,
) -> Result<()> {
    let re = crate::sass_file::parse_sass_file_str_strict(out_text)
        .context("sched [list2]: permuted output failed strict re-parse")?;
    if re.kernels.len() != orig.kernels.len() {
        bail!("sched [list2]: permute proof: kernel count drifted");
    }
    for (kidx, (a, b)) in orig.kernels.iter().zip(re.kernels.iter()).enumerate() {
        if a.name != b.name || a.instructions.len() != b.instructions.len() {
            bail!("sched [list2]: permute proof: kernel {} shape drifted", a.name);
        }
        let identity: Vec<u32> = (0..a.instructions.len() as u32).collect();
        let perm = perms.get(&kidx).unwrap_or(&identity);
        for (p, (x, &src)) in b.instructions.iter().zip(perm.iter()).enumerate() {
            let y = &a.instructions[src as usize];
            let ops_ok = if cleared_reuse.contains(&(kidx, p)) {
                let has_stale_reuse = x.operands.iter().any(|o| {
                    matches!(
                        o,
                        crate::ir::Operand::Reg { reuse: true, .. }
                            | crate::ir::Operand::UReg { reuse: true, .. }
                    )
                });
                !has_stale_reuse
                    && strip_operand_reuse(&x.operands) == strip_operand_reuse(&y.operands)
            } else {
                x.operands == y.operands
            };
            if x.opcode_full != y.opcode_full
                || x.modifiers != y.modifiers
                || x.guard != y.guard
                || !ops_ok
                || x.ctrl != y.ctrl
                || x.rsd != y.rsd
                || x.hand_sched != y.hand_sched
            {
                bail!(
                    "sched [list2]: permute proof: instruction {p} of kernel {} does not \
                     carry the fields of source instruction {src} ({})",
                    a.name,
                    y.opcode_full
                );
            }
        }
    }
    Ok(())
}

/// Critical-path height + ready-time evaluation live inline in
/// `run_file_list` (baseline) and `schedule_segment` (policy).
///
/// List-schedule one segment of movers. `edges_in`/`edges_out`: interior
/// edges (both endpoints movers of this segment). Deterministic: priority
/// tuple (earliest availability, -critical_path_height, original index).
/// Ready-time span of a GIVEN order over one segment (the same model the
/// list scheduler prices moves with; M4.6 baseline + M4.7 replay share it).
fn simulate_order_span(
    order: &[u32],
    insns: &[Instruction],
    credits: &HashMap<u32, f64>,
    lat: &EdgeLat,
    pred: &HashMap<u32, Vec<u32>>,
    cost: &CostModel,
) -> f64 {
    let mut start: HashMap<u32, f64> = HashMap::new();
    let mut end: HashMap<u32, f64> = HashMap::new();
    let mut cursor = 0.0f64;
    let mut span = 0.0f64;
    let mut prev: Option<u32> = None;
    for &i in order {
        let mut avail = 0.0f64;
        if let Some(ps) = pred.get(&i) {
            for &p in ps {
                // Replay mode tolerates illegal authored orders through the
                // SIMULATION (the mandatory verify_permutation afterwards is
                // what refuses them): an uninverted producer is always in
                // `end`; an inverted one is ignored here so the cost number
                // is still well-defined for the report.
                if let Some(&pe) = end.get(&p) {
                    avail = avail.max(lat.avail(p, i, start[&p], pe));
                }
            }
        }
        let pen = prev.map_or(0.0, |p| {
            cost.adjacent_penalty_cy(&insns[p as usize], &insns[i as usize])
        });
        let t = (cursor + pen).max(avail);
        let e = t + credits[&i] + insns[i as usize].ctrl.stall as f64;
        start.insert(i, t);
        end.insert(i, e);
        cursor = e;
        span = span.max(e);
        prev = Some(i);
    }
    span
}

#[allow(clippy::too_many_arguments)]
fn schedule_segment(
    movers: &[u32],
    insns: &[Instruction],
    credits: &HashMap<u32, f64>,
    lat: &EdgeLat,
    succ: &HashMap<u32, Vec<u32>>,
    pred: &HashMap<u32, Vec<u32>>,
    height: &HashMap<u32, f64>,
    cost: &CostModel,
) -> (Vec<u32>, f64) {
    let mut indeg: HashMap<u32, usize> = movers.iter().map(|&m| (m, 0)).collect();
    for (&s, ps) in pred {
        indeg.insert(s, ps.len());
    }
    let mut avail: HashMap<u32, f64> = movers.iter().map(|&m| (m, 0.0)).collect();
    let mut end: HashMap<u32, f64> = HashMap::new();
    let mut ready: Vec<u32> = movers
        .iter()
        .copied()
        .filter(|m| *indeg.get(m).unwrap_or(&0) == 0)
        .collect();
    let mut order = Vec::with_capacity(movers.len());
    let mut cursor = 0.0f64;
    let mut span = 0.0f64;
    let mut prev: Option<u32> = None;
    while !ready.is_empty() {
        // No voluntary bubble while useful work exists: prefer the most
        // critical node that can issue AT the cursor without an adjacent
        // anti-pairing penalty (eff_avail <= cursor); only when nothing is
        // cleanly issuable does the cursor jump to the earliest effective
        // availability, taking the most critical node there. Ties: min
        // effective availability, then min index (deterministic).
        const EPS: f64 = 1e-9;
        let eff_avail = |v: u32| -> f64 {
            let pen = prev.map_or(0.0, |p| {
                cost.adjacent_penalty_cy(&insns[p as usize], &insns[v as usize])
            });
            avail[&v].max(cursor + pen)
        };
        let issuable: Vec<u32> = ready
            .iter()
            .copied()
            .filter(|&v| eff_avail(v) <= cursor + EPS)
            .collect();
        let mut pool: Vec<u32> = if issuable.is_empty() {
            let nxt = ready.iter().map(|&v| eff_avail(v)).fold(f64::INFINITY, f64::min);
            ready.iter().copied().filter(|&v| eff_avail(v) <= nxt + EPS).collect()
        } else {
            issuable
        };
        pool.sort_by(|&a, &b| {
            height[&b]
                .partial_cmp(&height[&a])
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| eff_avail(a).partial_cmp(&eff_avail(b)).unwrap_or(std::cmp::Ordering::Equal))
                .then_with(|| a.cmp(&b))
        });
        let v = pool[0];
        let t = eff_avail(v);
        ready.retain(|x| *x != v);
        let e = t + credits[&v] + insns[v as usize].ctrl.stall as f64;
        end.insert(v, e);
        cursor = e;
        span = span.max(e);
        order.push(v);
        prev = Some(v);
        if let Some(ss) = succ.get(&v) {
            for &s in ss {
                let a = avail.entry(s).or_insert(0.0);
                *a = a.max(lat.avail(v, s, t, e));
                let d = indeg.get_mut(&s).expect("segment indegree");
                *d -= 1;
                if *d == 0 {
                    ready.push(s);
                }
            }
        }
    }
    (order, span)
}

/// Run the M4.6 windowed list scheduler over a whole SASS file.
/// M5 (BARRACUDA author surface): pin/mover introspection for a
/// scheduling plan. Read-only: same strict parse, same plan/window shape
/// validation, same pin classification (`classify_window`) as the
/// list/replay planner; no cost model, no emission. Fail-closed like the
/// planner: any contract violation is an error and no partial report is
/// produced for the offending kernel.
pub fn window_pins(
    text: &str,
    plan: &SchedPlan,
    table: &IsaTable,
) -> Result<Vec<WindowPinsReport>> {
    let file = crate::sass_file::parse_sass_file_str_strict(text)
        .context("sched: strict parse failed")?;
    for kname in plan.kernels.keys() {
        if !file.kernels.iter().any(|k| &k.name == kname) {
            bail!(
                "sched: plan names unknown kernel {kname:?} (file has: {:?})",
                file.kernels.iter().map(|k| &k.name).collect::<Vec<_>>()
            );
        }
    }
    let scans = scan_body_lines(text);
    if scans.len() != file.kernels.len() {
        bail!("sched: body-line scan and parser disagree on kernel count");
    }
    let mut out = Vec::new();
    for (kidx, k) in file.kernels.iter().enumerate() {
        let Some(kp) = plan.kernels.get(&k.name) else {
            continue;
        };
        let n = k.instructions.len();
        let (scan_name, scan_lines) = &scans[kidx];
        if scan_name != &k.name {
            bail!(
                "sched: body-line scan / parser kernel-name mismatch ({scan_name} vs {})",
                k.name
            );
        }
        let scan_ins = scan_lines
            .iter()
            .filter(|l| matches!(l, BodyLine::Ins(_, _)))
            .count();
        if scan_ins != n {
            bail!(
                "sched: body-line scan counted {scan_ins} instructions in {} but \
                 the parser sees {n}",
                k.name
            );
        }
        let mut labeled: BTreeSet<u32> = BTreeSet::new();
        for l in scan_lines {
            if let BodyLine::Ins(i, true) = l {
                labeled.insert(*i as u32);
            }
        }
        // identical window-shape validation as the list planner
        let mut prev_e = 0u32;
        let mut first = true;
        for &(s, e) in &kp.windows {
            if !first && s < prev_e {
                bail!("sched: plan for {}: overlapping/unsorted windows (at [{s},{e}))", k.name);
            }
            first = false;
            prev_e = e;
            if s >= e {
                bail!("sched: plan for {}: empty window [{s},{e})", k.name);
            }
            if e as usize > n {
                bail!(
                    "sched: plan for {}: window [{s},{e}) out of range ({n} instructions)",
                    k.name
                );
            }
        }
        for &(s, e) in &kp.windows {
            let (mv, pins) = classify_window(k, table, &labeled, scan_lines, s, e)
                .with_context(|| format!("sched: kernel {}", k.name))?;
            let mut segments: Vec<Vec<u32>> = Vec::new();
            for &i in &mv {
                match segments.last_mut() {
                    Some(run) if *run.last().expect("nonempty run") + 1 == i => run.push(i),
                    _ => segments.push(vec![i]),
                }
            }
            out.push(WindowPinsReport {
                kernel: k.name.clone(),
                start: s,
                end: e,
                movable: mv.into_iter().collect(),
                pins: pins
                    .into_iter()
                    .map(|(i, r)| (i, r.name().to_string()))
                    .collect(),
                segments,
            });
        }
    }
    Ok(out)
}


type ClassifyWindowOut = (BTreeSet<u32>, Vec<(u32, PinReason)>);

/// Classify one scheduling window into movers and pins; the single source
/// of truth for pin semantics, shared by the list/replay planner
/// (`run_file_list`) and the pin-introspection entry (`window_pins`, M5).
/// Fail-closed: anchor-class crossing (non-NOP), label-only line strictly
/// inside the window, or zero movable instructions.
#[allow(clippy::too_many_arguments)]
fn classify_window(
    k: &crate::sass_file::KernelDef,
    table: &IsaTable,
    labeled: &BTreeSet<u32>,
    scan_lines: &[BodyLine],
    s: u32,
    e: u32,
) -> Result<ClassifyWindowOut> {
    let mut movable: BTreeSet<u32> = BTreeSet::new();
    let mut pins: Vec<(u32, PinReason)> = Vec::new();
    for i in s..e {
        let ins = &k.instructions[i as usize];
        let cc = match table.ctrl_class(&ins.key).cloned() {
            Some(cc) if cc != CtrlClass::Unknown => cc,
            _ => fallback_class(ins).with_context(|| {
                format!(
                    "sched: no ctrl_class for {} key {} @0x{:x} (idx {i})",
                    ins.opcode_full, ins.key, ins.addr
                )
            })?,
        };
        if is_anchor_class(&cc) {
            if matches!(cc, CtrlClass::Nop) {
                pins.push((i, PinReason::Nop));
                continue;
            }
            bail!(
                "sched: window [{s},{e}) of {} contains anchor-class \
                 instruction {} (idx {i}, class {:?}) -- scheduling \
                 windows must not cross control flow / barriers / LDCU",
                k.name,
                ins.opcode_full,
                cc
            );
        }
        if is_mem_chain_class(&cc) {
            pins.push((i, PinReason::MemChain));
            continue;
        }
        if ins.ctrl.wait_mask != 0 || ins.ctrl.write_bar != 7 || ins.ctrl.read_bar != 7 {
            pins.push((i, PinReason::Scoreboard));
            continue;
        }
        if labeled.contains(&i) {
            pins.push((i, PinReason::Label));
            continue;
        }
        movable.insert(i);
    }
    // label-only lines strictly inside the window text region would float
    // under reordering -- refuse them (fail-closed).
    for l in scan_lines {
        if let BodyLine::LabelOnly(before) = l {
            let b = *before as u32;
            if s < b && b < e {
                bail!(
                    "sched: window [{s},{e}) of {} contains a label-only \
                     line after instruction {b} -- unsupported (put the \
                     label on an instruction line)",
                    k.name
                );
            }
        }
    }
    if movable.is_empty() {
        bail!(
            "sched: window [{s},{e}) of {} has zero movable instructions",
            k.name
        );
    }
    Ok((movable, pins))
}

fn run_file_list(
    text: &str,
    plan: &SchedPlan,
    table: &IsaTable,
    cost: Option<&CostModel>,
) -> Result<SchedRun> {
    let cost = cost
        .ok_or_else(|| anyhow::anyhow!("sched: mode 'list' requires a cost model (--cost)"))?;
    let file = crate::sass_file::parse_sass_file_str_strict(text)
        .context("sched: strict parse failed")?;
    for kname in plan.kernels.keys() {
        if !file.kernels.iter().any(|k| &k.name == kname) {
            bail!(
                "sched: plan names unknown kernel {kname:?} (file has: {:?})",
                file.kernels.iter().map(|k| &k.name).collect::<Vec<_>>()
            );
        }
    }
    let scans = scan_body_lines(text);
    if scans.len() != file.kernels.len() {
        bail!("sched: body-line scan and parser disagree on kernel count");
    }

    let mut perms: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
    let mut edits: Vec<WindowEmit> = Vec::new();
    let mut reports = Vec::new();

    for (kidx, k) in file.kernels.iter().enumerate() {
        let n = k.instructions.len();
        let (scan_name, scan_lines) = &scans[kidx];
        if scan_name != &k.name {
            bail!("sched: body-line scan / parser kernel-name mismatch ({scan_name} vs {})", k.name);
        }
        let scan_ins = scan_lines
            .iter()
            .filter(|l| matches!(l, BodyLine::Ins(_, _)))
            .count();
        if scan_ins != n {
            bail!(
                "sched: body-line scan counted {scan_ins} instructions in {} but \
                 the parser sees {n}",
                k.name
            );
        }
        // label carriers and label-only lines
        let mut labeled: BTreeSet<u32> = BTreeSet::new();
        for l in scan_lines {
            if let BodyLine::Ins(i, true) = l {
                labeled.insert(*i as u32);
            }
        }
        let kp = match plan.kernels.get(&k.name) {
            None => {
                // kernel not planned: identity; report via the shared census
                // path so the run report stays complete for every kernel without
                // aborting on unrelated kernels that are not being reordered.
                let empty_set = BTreeSet::new();
                let g = build_graph_scoped(&k.instructions, table, &empty_set, Some(&empty_set))
                    .with_context(|| format!("sched: kernel {}", k.name))?;
                let mut by_class: BTreeMap<String, usize> = BTreeMap::new();
                for &(_, _, cls) in &g.edges {
                    *by_class.entry(cls.name().to_string()).or_default() += 1;
                }
                reports.push(KernelSchedReport {
                    name: k.name.clone(),
                    n_ins: n,
                    anchors: g.anchors.len(),
                    hand_sched: g.n_hand_sched,
                    scoreboard_bound: g.n_scoreboard_bound,
                    edges_total: g.edges.len(),
                    edges_by_class: by_class,
                    live_peak_r: g.live_peak_r,
                    live_peak_ur: g.live_peak_ur,
                    moved: 0,
                    class_fallback: g.n_class_fallback,
                    unknown_ops: Vec::new(),
                    unknown_classes: Vec::new(),
                    windows: Vec::new(),
                    credits_defaulted: 0,
                    dep_latency_model: "legacy".to_string(),
                    dep_class_defaulted: 0,
                });
                continue;
            }
            Some(kp) => kp,
        };
        if kp.windows.is_empty() {
            bail!("sched: plan for kernel {}: no windows (list mode needs >=1)", k.name);
        }
        let mut prev_e = 0u32;
        let mut first = true;
        for &(s, e) in &kp.windows {
            if !first && s < prev_e {
                bail!("sched: plan for {}: overlapping/unsorted windows (at [{s},{e}))", k.name);
            }
            first = false;
            prev_e = e;
            if s >= e {
                bail!("sched: plan for {}: empty window [{s},{e})", k.name);
            }
            if e as usize > n {
                bail!(
                    "sched: plan for {}: window [{s},{e}) out of range ({n} instructions)",
                    k.name
                );
            }
        }

        // classify + graph with movable override (single source of truth:
        // classify_window, shared with the M5 pin-introspection entry)
        let mut movable: BTreeSet<u32> = BTreeSet::new();
        let mut pin_of: HashMap<u32, PinReason> = HashMap::new();
        for &(s, e) in &kp.windows {
            let (mv, pins) = classify_window(k, table, &labeled, scan_lines, s, e)
                .with_context(|| format!("sched: kernel {}", k.name))?;
            movable.extend(mv);
            for (i, r) in pins {
                pin_of.insert(i, r);
            }
        }

        // M4.7 replay: validate explicit orders BEFORE building the scoped graph
        // (fail-closed; no partial output survives a contract violation).
        let mut active_scope: BTreeSet<u32> = BTreeSet::new();
        if let Some(ords) = &kp.orders {
            if ords.len() != kp.windows.len() {
                bail!(
                    "sched: plan for {}: orders has {} entries for {} windows",
                    k.name,
                    ords.len(),
                    kp.windows.len()
                );
            }
            for (&(ws, we), wo) in kp.windows.iter().zip(ords.iter()) {
                let mut sorted = wo.clone();
                sorted.sort();
                let expect: Vec<u32> = (ws..we).collect();
                if sorted != expect {
                    bail!(
                        "sched: replay order for {} [{ws},{we}) is not a                          permutation of its window range (gaps/duplicates/                         out-of-range entries)",
                        k.name
                    );
                }
                for (j, &oi) in wo.iter().enumerate() {
                    let pos = ws + j as u32;
                    if pin_of.contains_key(&pos) && oi != pos {
                        bail!(
                            "sched: replay order for {} [{ws},{we}) moves pinned                              instruction {pos} ({}) -- authored orders may only                              permute movable instructions",
                            k.name,
                            pin_of[&pos].name()
                        );
                    }
                }
                // Only non-identity replay windows actively permute instructions;
                // instructions outside every non-identity window stay fixed anchors.
                if wo != &expect {
                    active_scope.extend(ws..we);
                }
            }
        } else {
            for &(ws, we) in &kp.windows {
                active_scope.extend(ws..we);
            }
        }

        let g = build_graph_scoped(&k.instructions, table, &movable, Some(&active_scope))
            .with_context(|| format!("sched: kernel {}", k.name))?;

        // per-window scheduling
        let mut perm: Vec<u32> = (0..n as u32).collect();
        let mut win_reports = Vec::new();
        let mut credits_defaulted = 0usize;
        let mut dep_class_defaulted = 0usize;
        let mut credits: HashMap<u32, f64> = HashMap::new();
        for i in 0..n as u32 {
            if movable.contains(&i) {
                let c = cost.credit_of(&k.instructions[i as usize], &mut credits_defaulted);
                credits.insert(i, c);
            }
        }
        for (wi, &(ws, we)) in kp.windows.iter().enumerate() {
            let replay_order: Option<Vec<u32>> =
                kp.orders.as_ref().map(|ords| ords[wi].clone());
            // segments = maximal mover runs
            let mut segments: Vec<Vec<u32>> = Vec::new();
            let mut cur: Vec<u32> = Vec::new();
            for i in ws..we {
                if movable.contains(&i) {
                    cur.push(i);
                } else if !cur.is_empty() {
                    segments.push(std::mem::take(&mut cur));
                }
            }
            if !cur.is_empty() {
                segments.push(cur);
            }
            let in_win: BTreeSet<u32> = (ws..we).collect();
            let mut succ: HashMap<u32, Vec<u32>> = HashMap::new();
            let mut pred: HashMap<u32, Vec<u32>> = HashMap::new();
            // M3 (cost model v2): per-class edge latency map for this
            // window, or the legacy single link when the file has no table.
            let mut edge_lat_map: HashMap<(u32, u32), f64> = HashMap::new();
            {
                let mut seen: BTreeSet<(u32, u32)> = BTreeSet::new();
                for &(a, b, cls) in &g.edges {
                    if cls == EdgeClass::Anchor {
                        continue;
                    }
                    if !in_win.contains(&a) || !in_win.contains(&b) {
                        continue;
                    }
                    if !movable.contains(&a) || !movable.contains(&b) {
                        // edges touching pins are position-guaranteed already
                        continue;
                    }
                    if seen.insert((a, b)) {
                        succ.entry(a).or_default().push(b);
                        pred.entry(b).or_default().push(a);
                    }
                    if cost.has_per_class_latency() {
                        let (l, defaulted) = cost.edge_latency_cy(
                            cls,
                            &k.instructions[a as usize],
                            &k.instructions[b as usize],
                        );
                        if defaulted {
                            dep_class_defaulted += 1;
                        }
                        // several classes on one pair: the longest latency wins
                        let e = edge_lat_map.entry((a, b)).or_insert(0.0);
                        if l > *e {
                            *e = l;
                        }
                    }
                }
            }
            let edge_lat = if cost.has_per_class_latency() {
                EdgeLat::per_class(edge_lat_map, cost.default_latency_cy())
            } else {
                EdgeLat::legacy(cost.dep_link_latency_slots)
            };
            // critical-path heights on the interior DAG (movers only)
            let mut height: HashMap<u32, f64> = HashMap::new();
            {
                // longest path to segment end: reverse topo (segments are
                // small; simple relaxation over topological order).
                let mut topo: Vec<u32> = Vec::new();
                {
                    let seg_set: BTreeSet<u32> = segments.iter().flatten().copied().collect();
                    let mut ind: HashMap<u32, usize> =
                        seg_set.iter().map(|&m| (m, 0)).collect();
                    for (&b, ps) in &pred {
                        if seg_set.contains(&b) {
                            ind.insert(b, ps.len());
                        }
                    }
                    let mut rq: Vec<u32> =
                        ind.iter().filter(|(_, &d)| d == 0).map(|(&m, _)| m).collect();
                    while let Some(v) = rq.pop() {
                        topo.push(v);
                        if let Some(ss) = succ.get(&v) {
                            for &s2 in ss {
                                let d = ind.get_mut(&s2).unwrap();
                                *d -= 1;
                                if *d == 0 {
                                    rq.push(s2);
                                }
                            }
                        }
                    }
                }
                for &v in topo.iter().rev() {
                    let h = succ.get(&v).map(|ss| {
                        ss.iter()
                            .map(|s2| height[s2] + edge_lat.height_add(v, *s2))
                            .fold(0.0f64, f64::max)
                    });
                    height.insert(v, credits[&v] + h.unwrap_or(0.0));
                }
            }
            let mut win_before = 0.0f64;
            let mut win_after = 0.0f64;
            let mut win_moved = 0usize;
            for seg in &segments {
                // interior edges of THIS segment only
                let seg_set: BTreeSet<u32> = seg.iter().copied().collect();
                let s_succ: HashMap<u32, Vec<u32>> = succ
                    .iter()
                    .filter(|(a, _)| seg_set.contains(a))
                    .map(|(a, bs)| {
                        (
                            *a,
                            bs.iter().copied().filter(|b| seg_set.contains(b)).collect(),
                        )
                    })
                    .collect();
                let s_pred: HashMap<u32, Vec<u32>> = pred
                    .iter()
                    .filter(|(b, _)| seg_set.contains(b))
                    .map(|(b, as_)| {
                        (
                            *b,
                            as_.iter().copied().filter(|a| seg_set.contains(a)).collect(),
                        )
                    })
                    .collect();
                // baseline: original order under the same model
                let before = simulate_order_span(
                    seg,
                    &k.instructions,
                    &credits,
                    &edge_lat,
                    &s_pred,
                    cost,
                );
                let (order, after) = match &replay_order {
                    Some(wo) => {
                        // M4.7 replay: forced order -- the author's sequence
                        // restricted to this segment's movers (pins are
                        // fixed points, validated above). Priced by the same
                        // model, never re-optimized, never parity-flattened.
                        let forced: Vec<u32> =
                            wo.iter().copied().filter(|x| seg_set.contains(x)).collect();
                        let a = simulate_order_span(
                            &forced,
                            &k.instructions,
                            &credits,
                            &edge_lat,
                            &s_pred,
                            cost,
                        );
                        (forced, a)
                    }
                    None => {
                        let (mut order, mut after) = schedule_segment(
                            seg,
                            &k.instructions,
                            &credits,
                            &edge_lat,
                            &s_succ,
                            &s_pred,
                            &height,
                            cost,
                        );
                        // Parity keeps the seed: on a cost-neutral segment the
                        // owner's order IS the optimum the model can see (mulmod
                        // is stall-saturated; measured physics already lives in
                        // the stall fields), so emit the original order rather
                        // than churning a certified schedule for zero gain.
                        if after >= before - 1e-9 {
                            order = seg.clone();
                            after = before;
                        }
                        (order, after)
                    }
                };
                win_before += before;
                win_after += after;
                for (slot, &ni) in seg.iter().zip(order.iter()) {
                    win_moved += (slot != &ni) as usize;
                    perm[*slot as usize] = ni;
                }
            }
            let mut pin_reasons: BTreeMap<String, usize> = BTreeMap::new();
            for i in ws..we {
                if let Some(r) = pin_of.get(&i) {
                    *pin_reasons.entry(r.name().to_string()).or_default() += 1;
                }
            }
            // Replay windows are legality-gated EARLY: the full-kernel
            // permutation is complete up to and including this window
            // (identity outside), so an authored edge inversion is refused
            // here, before any cost bookkeeping or emission.
            if replay_order.is_some() {
                verify_permutation(&g, &perm).with_context(|| {
                    format!("sched: replay order for {} [{ws},{we})", k.name)
                })?;
            }
            // Regression refusal applies to OPTIMIZER-emitted orders only;
            // a replayed (authored) order is reported with its cost delta
            // and emitted as written -- author sovereignty (M4.7), the
            // legality proof is still mandatory above.
            if replay_order.is_none() && win_after > win_before + 1e-9 {
                bail!(
                    "sched: list policy made window [{ws},{we}) of {} WORSE by the \
                     cost model ({win_before:.1} -> {win_after:.1}) -- refusing to \
                     emit a regression",
                    k.name
                );
            }
            let new_order: Vec<u32> = (ws..we).map(|p| perm[p as usize]).collect();
            edits.push(WindowEmit {
                kernel_idx: kidx,
                start: ws,
                new_order,
            });
            win_reports.push(WindowSchedReport {
                start: ws,
                end: we,
                movers: (ws..we).filter(|i| movable.contains(i)).count(),
                pinned: (ws..we).filter(|i| pin_of.contains_key(i)).count(),
                pin_reasons,
                segments: segments.len(),
                cost_before: win_before,
                cost_after: win_after,
                moved: win_moved,
                replay: replay_order.is_some(),
            });
        }

        verify_permutation(&g, &perm)
            .with_context(|| format!("sched: kernel {}", k.name))?;
        let moved = perm.iter().enumerate().filter(|(p, &o)| o != *p as u32).count();
        perms.insert(kidx, perm);

        let mut by_class: BTreeMap<String, usize> = BTreeMap::new();
        for &(_, _, cls) in &g.edges {
            *by_class.entry(cls.name().to_string()).or_default() += 1;
        }
        reports.push(KernelSchedReport {
            name: k.name.clone(),
            n_ins: n,
            anchors: g.anchors.len(),
            hand_sched: g.n_hand_sched,
            scoreboard_bound: g.n_scoreboard_bound,
            edges_total: g.edges.len(),
            edges_by_class: by_class,
            live_peak_r: g.live_peak_r,
            live_peak_ur: g.live_peak_ur,
            moved,
            class_fallback: g.n_class_fallback,
            unknown_ops: Vec::new(),
            unknown_classes: Vec::new(),
            windows: win_reports,
            credits_defaulted,
            dep_latency_model: if cost.has_per_class_latency() { "per_class" } else { "legacy" }.to_string(),
            dep_class_defaulted,
        });
    }

    let out_text =
        emit_permuted_splice(text, &edits).context("sched: permuted splice emission failed")?;
    verify_permute_proof(&file, &out_text, &perms)?;
    Ok(SchedRun {
        file,
        out_text,
        report: SchedRunReport {
            mode: "list".to_string(),
            kernels: reports,
        },
    })
}

// ===========================================================================
// SM120 Tier-2 Opt-In Intra-Block List Scheduler (`CUBIT_SCHED_TIER2=1` /
// `CUBIT_SCHED2_REORDER=1` / `cubit sched --mode list2`; KNOWN_ISSUES A105)
// ===========================================================================

/// Bundled SM120 SMSP port/resource/hiding cost model (`tables/cost_sm120.json`).
pub const SM120_COST_MODEL: &str = include_str!("../tables/cost_sm120.json");

/// Bundled SM103a SMSP port/resource/hiding cost model (`tables/cost_sm103a.json`).
pub const SM103A_COST_MODEL: &str = include_str!("../tables/cost_sm103a.json");

/// Companion hints parsed from `tables/cost_sm120.json` / `tables/cost_sm103a.json` without
/// changing the public field layout of [`CostModel`].
#[derive(Debug, Clone, Default)]
pub struct Tier2CostHints {
    pub var_latency_hide_cy: BTreeMap<String, f64>,
    pub pipes: HashMap<String, String>,
    pub pipe_overlap: HashMap<(String, String), f64>,
    pub anti_pairing: Vec<AntiPairRule>,
    pub urf_128b_quad_read_port: Option<UrfQuadPortModel>,
    pub energy_pj_iso_dyn: BTreeMap<String, f64>,
    pub energy_pj_total_tdp: BTreeMap<String, f64>,
    pub mio_credit_queue: Option<MioCreditQueueModel>,
    pub scoreboard_hw: Option<ScoreboardHwModel>,
    pub energy_pj_warp_v3: BTreeMap<String, f64>,
    pub subinsn_physics_v3: Option<serde_json::Value>,
    pub special_value_mult_rd9: Option<serde_json::Value>,
    pub tc_ba_spatial_ratio_rd9: Option<serde_json::Value>,
    credits: BTreeMap<String, f64>,
}

impl Tier2CostHints {
    /// Parse `var_latency_hide_cy`, `pipes`, `pipe_overlap`, `anti_pairing`, `credits`,
    /// `urf_128b_quad_read_port`, `energy_pj_iso_dyn`, and `energy_pj_total_tdp` sections
    /// from a cost-model JSON string.
    pub fn from_str_json(text: &str) -> Self {
        let mut out = Self::default();
        let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
            return out;
        };
        if let Some(obj) = v.get("var_latency_hide_cy").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let Some(f) = val.as_f64() {
                    out.var_latency_hide_cy.insert(k.clone(), f);
                }
            }
        }
        if let Some(obj) = v.get("credits").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let Some(f) = val.as_f64() {
                    out.credits.insert(k.clone(), f);
                }
            }
        }
        if let Some(obj) = v.get("pipes").and_then(|x| x.as_object()) {
            for (pipe_name, arr) in obj {
                if let Some(ops) = arr.as_array() {
                    for op in ops {
                        if let Some(s) = op.as_str() {
                            out.pipes.insert(s.to_string(), pipe_name.clone());
                        }
                    }
                }
            }
        }
        if let Some(obj) = v.get("pipe_overlap").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let (Some((pa, pb)), Some(f)) = (k.split_once('|'), val.as_f64()) {
                    out.pipe_overlap
                        .insert((pa.to_string(), pb.to_string()), f);
                    out.pipe_overlap
                        .insert((pb.to_string(), pa.to_string()), f);
                }
            }
        }
        if let Some(arr) = v.get("anti_pairing") {
            if let Ok(rules) = serde_json::from_value::<Vec<AntiPairRule>>(arr.clone()) {
                out.anti_pairing = rules;
            }
        }
        if let Some(up) = v.get("urf_128b_quad_read_port") {
            if let Ok(m) = serde_json::from_value::<UrfQuadPortModel>(up.clone()) {
                out.urf_128b_quad_read_port = Some(m);
            }
        }
        if let Some(obj) = v.get("energy_pj_iso_dyn").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let Some(f) = val.as_f64() {
                    out.energy_pj_iso_dyn.insert(k.clone(), f);
                }
            }
        }
        if let Some(obj) = v.get("energy_pj_total_tdp").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let Some(f) = val.as_f64() {
                    out.energy_pj_total_tdp.insert(k.clone(), f);
                }
            }
        }
        if let Some(mq) = v.get("mio_credit_queue") {
            if let Ok(m) = serde_json::from_value::<MioCreditQueueModel>(mq.clone()) {
                out.mio_credit_queue = Some(m);
            }
        }
        if let Some(sb) = v.get("scoreboard_hw") {
            if let Ok(m) = serde_json::from_value::<ScoreboardHwModel>(sb.clone()) {
                out.scoreboard_hw = Some(m);
            }
        }
        if let Some(obj) = v.get("energy_pj_warp_v3").and_then(|x| x.as_object()) {
            for (k, val) in obj {
                if let Some(f) = val.as_f64() {
                    out.energy_pj_warp_v3.insert(k.clone(), f);
                }
            }
        }
        if let Some(sub) = v.get("subinsn_physics_v3") {
            out.subinsn_physics_v3 = Some(sub.clone());
        }
        if let Some(sv) = v.get("special_value_mult_rd9") {
            out.special_value_mult_rd9 = Some(sv.clone());
        }
        if let Some(ba) = v.get("tc_ba_spatial_ratio_rd9") {
            out.tc_ba_spatial_ratio_rd9 = Some(ba.clone());
        }
        out
    }

    /// Load Tier-2 hints from a JSON file on disk, falling back to defaults if absent.
    pub fn load(path: &std::path::Path) -> Self {
        match crate::table::read_table_text(path) {
            Ok(text) => Self::from_str_json(&text),
            Err(_) => Self::from_str_json(SM120_COST_MODEL),
        }
    }

    /// Bundled SM120 Tier-2 cost hints.
    pub fn sm120() -> Self {
        Self::from_str_json(SM120_COST_MODEL)
    }

    /// Bundled SM103a Tier-2 cost hints.
    pub fn sm103a() -> Self {
        Self::from_str_json(SM103A_COST_MODEL)
    }

    /// True if `a` and `b` match a positive-penalty `anti_pairing` rule (symmetric in `(a, b)`).
    pub fn is_anti_paired(&self, a: &Instruction, b: &Instruction) -> bool {
        self.anti_pair_penalty_cy(a, b) > 0
    }

    /// Silicon `d=1` structural serialization penalty (in cycles) for issuing `a` immediately
    /// before `b` (`0` when no `anti_pairing` rule matches, including all SM120 blocks).
    pub fn anti_pair_penalty_cy(&self, a: &Instruction, b: &Instruction) -> u64 {
        let mut max_pen = 0u64;
        for rule in &self.anti_pairing {
            if rule.penalty_cy <= 0.0 {
                continue;
            }
            let a_in_a = rule.a.iter().any(|op| op == &a.opcode);
            let a_in_b = rule.b.iter().any(|op| op == &a.opcode);
            let b_in_a = rule.a.iter().any(|op| op == &b.opcode);
            let b_in_b = rule.b.iter().any(|op| op == &b.opcode);
            if (a_in_a && b_in_b) || (a_in_b && b_in_a) {
                max_pen = max_pen.max(rule.penalty_cy.round() as u64);
            }
        }
        max_pen
    }

    fn var_hide_cy(&self, ins: &Instruction) -> f64 {
        self.var_latency_hide_cy
            .get(ins.opcode.as_str())
            .copied()
            .unwrap_or(16.0)
    }

    fn pipe_of(&self, ins: &Instruction) -> &str {
        self.pipes
            .get(ins.opcode.as_str())
            .map(String::as_str)
            .unwrap_or("OTHER")
    }

    /// Pairwise SMSP execution-pipe overlap score for adjacent `(pa, pb)` issue
    /// (`SM120`: `CLASS_A|CLASS_S = 0.94 > CLASS_A|PORT_B = 0.66 > CLASS_A|CLASS_A = 0.50 == PORT_B|CLASS_S = 0.50`;
    /// distinct unmapped pipes default to `1.0`, identical pipes to `0.5`).
    pub fn pipe_pair_overlap(&self, pa: &str, pb: &str) -> f64 {
        if let Some(&ov) = self.pipe_overlap.get(&(pa.to_string(), pb.to_string())) {
            ov
        } else if pa != pb {
            1.0
        } else {
            0.5
        }
    }

    /// Estimated URF read-port occupancy in cycles for a UDP ALU/MOV instruction under
    /// Blackwell's single 128-bit aligned quad URF read port law (`max(II_ALU, r_128)`, `UR >> 2`).
    /// Returns `1.0` for non-UDP instructions or when the port model is disabled.
    pub fn urf_port_cy(&self, ins: &Instruction) -> f64 {
        if !self
            .urf_128b_quad_read_port
            .as_ref()
            .is_some_and(|p| p.enabled)
            || !is_udp_alu_or_mov(ins.opcode.as_str())
        {
            return 1.0;
        }
        let base = self
            .credits
            .get(&ins.opcode_full)
            .or_else(|| {
                ins.modifiers
                    .iter()
                    .find_map(|m| self.credits.get(&format!("{}{}", ins.opcode, m)))
            })
            .or_else(|| self.credits.get(&ins.opcode))
            .copied()
            .unwrap_or(1.0);
        base.max(urf_distinct_128b_source_quads(ins) as f64)
    }

    /// Calibrated per-warp energy hint in picojoules (RD7 `#027`) used strictly as an
    /// opt-in final tie-breaker under `CUBIT_ENERGY_HINTS=1` (`SchedConfig.energy_hints`).
    /// Prefers uncapped iso-clock `energy_pj_iso_dyn` keys and falls back to exact
    /// `energy_pj_total_tdp` when a pipe only has TDP-capped measurements.
    pub fn energy_hint_pj(&self, ins: &Instruction) -> Option<f64> {
        let dyn_m = &self.energy_pj_iso_dyn;
        let tdp_m = &self.energy_pj_total_tdp;
        let warp = |k: &str| dyn_m.get(k).copied().or_else(|| tdp_m.get(k).copied());
        let op32 = |k: &str| {
            dyn_m
                .get(k)
                .copied()
                .or_else(|| tdp_m.get(k).copied())
                .map(|v| v * 32.0)
        };
        let op = ins.opcode.as_str();
        match op {
            "UMOV" => warp("UDP_UMOV_warp").or_else(|| warp("UDP_UIADD3_warp")),
            _ if is_udp_alu_or_mov(op) => warp("UDP_UIADD3_warp"),
            "CREDUX" => warp("CREDUX_MAX_F32_warp"),
            "REDUX" => warp("REDUX_SUM_S32_warp"),
            "MUFU" => {
                if ins.modifiers.iter().any(|m| m == ".TANH") {
                    op32("MUFU_TANH_op")
                } else if ins.modifiers.iter().any(|m| m == ".RCP") {
                    op32("MUFU_RCP_op")
                } else {
                    op32("MUFU_EX2_op")
                }
            }
            "FHADD" => op32("FHADD_BF16_op"),
            "HFMA2" | "HADD2" | "HMUL2" => {
                if ins.modifiers.iter().any(|m| m.contains("BF16")) {
                    op32("HFMA2_BF16_op")
                } else {
                    op32("HFMA2_FP16_op").or_else(|| op32("HFMA2_BF16_op"))
                }
            }
            "FFMA2" | "FADD2" | "FMUL2" => op32("FFMA2_op"),
            "FFMA" | "FADD" | "FMUL" => op32("FFMA_op").or_else(|| op32("FFMA_op_12sm")),
            "QFMA4" | "QADD4" | "QMUL4" => op32("QFMA4_op"),
            "DFMA" | "DADD" | "DMUL" => op32("DFMA_op"),
            "IMAD" => {
                if ins.modifiers.iter().any(|m| m == ".WIDE") {
                    op32("IMAD_WIDE_op").or_else(|| op32("IMAD_op"))
                } else {
                    op32("IMAD_op")
                }
            }
            "IADD3" | "IADD" | "LEA" => warp("IADD3_warp").or_else(|| op32("IADD3_op")),
            "LOP3" => op32("LOP3_op"),
            "SHF" => op32("SHF_op"),
            "SHFL" => op32("SHFL_BFLY_op"),
            "LDS" => dyn_m
                .get("LDS128_0WAY_byte")
                .or_else(|| tdp_m.get("LDS128_0WAY_byte"))
                .map(|v| v * 512.0),
            "STS" => {
                if ins.modifiers.iter().any(|m| m == ".64") {
                    dyn_m
                        .get("STS64_byte")
                        .or_else(|| tdp_m.get("STS64_byte"))
                        .map(|v| v * 256.0)
                } else {
                    dyn_m
                        .get("STS128_byte")
                        .or_else(|| tdp_m.get("STS128_byte"))
                        .map(|v| v * 512.0)
                }
            }
            _ => None,
        }
    }
}

/// Extract non-`RZ` source GPRs `(slot, reg, reuse)` of an ALU instruction for Blackwell's
/// 2-bank (`R % 2`) scalar RF bank-conflict model (RD7 `#024`).
fn scalar_rf_source_gprs(ins: &Instruction) -> Vec<(usize, u8, bool)> {
    use crate::ir::Operand;
    let is_store_or_cmp = matches!(
        ins.opcode.as_str(),
        "STS" | "STG" | "STL" | "ST" | "STSM" | "STTM" | "RED" | "REDG"
            | "ISETP" | "FSETP" | "DSETP" | "HSETP2"
    );
    let mut idx = 0usize;
    while matches!(
        ins.operands.get(idx),
        Some(Operand::Pred { .. } | Operand::UPred { .. })
    ) {
        idx += 1;
    }
    if !is_store_or_cmp
        && matches!(
            ins.operands.get(idx),
            Some(Operand::Reg { .. } | Operand::UReg { .. })
        )
    {
        idx += 1;
    }
    while matches!(
        ins.operands.get(idx),
        Some(Operand::Pred { .. } | Operand::UPred { .. })
    ) {
        idx += 1;
    }
    let mut out = Vec::new();
    let mut slot = 0usize;
    for op in ins.operands.iter().skip(idx) {
        if matches!(op, Operand::Pred { .. } | Operand::UPred { .. }) {
            continue;
        }
        if let Operand::Reg { num, reuse, .. } = *op {
            if num < 255 {
                out.push((slot, num, reuse));
            }
        }
        slot += 1;
    }
    out
}

/// Pure scalar RF bank-conflict cycle estimator (RD7 `#024`): models Blackwell's 2-bank
/// (`R % 2`), 1-read-port/bank scalar RF with `.reuse` RFC bypass from `prev` and 1-instruction
/// opposite-bank overlap lookahead (`max(1.50, (6k-4)/(2k))` for 3-src `FFMA EEE/OOO`,
/// `(4k-2)/(2k)` for 2-src `FADD EE/OO`).
pub fn scalar_rf_bank_conflict_cy(prev: Option<&Instruction>, ins: &Instruction) -> f64 {
    let cur_srcs = scalar_rf_source_gprs(ins);
    // Any (slot, reg) latched by `prev` with `.reuse` and `yield_flag == true` hits the RFC
    // when `ins.ctrl.yield_flag == true` and does not consume an RF bank read port.
    let prev_cached: Vec<(usize, u8)> = prev
        .filter(|p| p.ctrl.yield_flag && ins.ctrl.yield_flag)
        .map(|p| {
            scalar_rf_source_gprs(p)
                .into_iter()
                .filter_map(|(s, r, ru)| ru.then_some((s, r)))
                .collect()
        })
        .unwrap_or_default();

    let mut evens = BTreeSet::<u8>::new();
    let mut odds = BTreeSet::<u8>::new();
    for (slot, r, _ru) in cur_srcs {
        if prev_cached.contains(&(slot, r)) {
            continue;
        }
        if r % 2 == 0 {
            evens.insert(r);
        } else {
            odds.insert(r);
        }
    }
    let n_even = evens.len();
    let n_odd = odds.len();
    let cur_max = n_even.max(n_odd);
    let raw = (cur_max as f64).max(1.0);

    if cur_max >= 2 && n_even != n_odd {
        if let Some(p) = prev {
            let mut pe = BTreeSet::<u8>::new();
            let mut po = BTreeSet::<u8>::new();
            for (_, r, _) in scalar_rf_source_gprs(p) {
                if r % 2 == 0 {
                    pe.insert(r);
                } else {
                    po.insert(r);
                }
            }
            let prev_max = pe.len().max(po.len());
            let opp_banks =
                (pe.len() > po.len() && n_odd > n_even) || (po.len() > pe.len() && n_even > n_odd);
            if prev_max >= 2 && opp_banks {
                let credit = if cur_max == 2 { 1.0 } else { 0.5 };
                return (raw - credit).max(1.0);
            }
        }
    }
    raw
}

/// Pure `sm_103a` `FFMA2`/`FMUL2`/`FADD2` 6-read GPR port-wall cycle estimator (RD7 `#024`):
/// returns `3.0` (`3.07c` silicon) for 3 distinct non-`RZ` GPR sources with zero effective `.reuse`
/// (or `hi[45] == 0`), and `2.0` (`2.07c` silicon) when any `1` `.reuse` (`yield_flag == true`),
/// uniform/immediate source, or duplicate GPR source is present (zero mod-4 pair banking).
pub fn b300_ffma2_port_wall_cy(ins: &Instruction) -> f64 {
    use crate::ir::Operand;
    if !matches!(ins.opcode.as_str(), "FFMA2" | "FMUL2" | "FADD2") {
        return 1.0;
    }
    let mut gprs = Vec::with_capacity(3);
    let mut has_reuse = false;
    for op in ins.operands.iter().skip(1) {
        match op {
            Operand::UReg { .. }
            | Operand::FloatImm(_)
            | Operand::Imm32(_)
            | Operand::Imm64(_)
            | Operand::ConstMem { .. } => return 2.0,
            Operand::Reg { num, reuse, .. } if *num < 255 => {
                gprs.push(*num);
                if *reuse {
                    has_reuse = true;
                }
            }
            _ => {}
        }
    }
    if gprs.len() < 3 {
        return 2.0;
    }
    let distinct: BTreeSet<u8> = gprs.iter().copied().collect();
    if distinct.len() < 3 || (has_reuse && ins.ctrl.yield_flag) {
        2.0
    } else {
        3.0
    }
}

fn imad_wide_same_parity_bank(ins: &Instruction) -> Option<u8> {
    use crate::ir::Operand;
    if ins.opcode != "IMAD" || !ins.modifiers.iter().any(|m| m == ".WIDE") {
        return None;
    }
    let srcs: Vec<&Operand> = ins
        .operands
        .iter()
        .skip(1)
        .filter(|o| !matches!(o, Operand::Pred { .. } | Operand::UPred { .. }))
        .collect();
    if srcs.len() < 3 {
        return None;
    }
    if let (
        Operand::Reg { num: a, reuse: ru0, .. },
        Operand::Reg { num: b, reuse: ru1, .. },
        Operand::Reg { num: c, reuse: ru2, .. },
    ) = (srcs[0], srcs[1], srcs[2])
    {
        let effective_reuse = ins.ctrl.yield_flag && (*ru0 || *ru1 || *ru2);
        // Hardware deduplicates src0 == src1, but performs ZERO dedup against 64-bit GPR src2!
        if *a < 255 && *b < 255 && *c < 255 && *a != *b && (*a % 2) == (*b % 2) && !effective_reuse
        {
            return Some(*a % 2);
        }
    }
    None
}

/// Pure `IMAD.WIDE.U32` same-parity `4 -> 5c` bank-wall cycle estimator for both `sm_120` and
/// `sm_103a` (RD7 `#024`): returns `5.0` for distinct same-parity `(src0, src1)` + 64-bit GPR
/// `src2` with zero effective `.reuse` (ZERO hardware deduplication against `src2`, e.g.
/// `ovl_lo(24,20,24) = 5.0` and `ovl_hi(25,21,24) = 5.0`), unless `prev` is an opposite-parity
/// same-bank `IMAD.WIDE` (`alt_EE_OO` at `k = 1` restores `4.0`). Returns `4.0` otherwise.
pub fn imad_wide_same_parity_cy(prev: Option<&Instruction>, ins: &Instruction) -> f64 {
    if ins.opcode != "IMAD" || !ins.modifiers.iter().any(|m| m == ".WIDE") {
        return 1.0;
    }
    if let Some(bank) = imad_wide_same_parity_bank(ins) {
        if prev
            .and_then(imad_wide_same_parity_bank)
            .is_some_and(|pb| pb != bank)
        {
            return 4.0;
        }
        5.0
    } else {
        4.0
    }
}

/// Validate opt-in Tier-2 intra-block list-scheduling switches
/// (`CUBIT_SCHED_TIER2=1` or `CUBIT_SCHED2_REORDER=1`).
///
/// Unset / `""` / `"0"` -> `Ok(false)`; `"1"` -> `Ok(true)`; any other value
/// fails closed.
pub fn tier2_request() -> Result<bool> {
    let parse = |name: &str| -> Result<bool> {
        match crate::sched_config::env_var(name).as_deref() {
            None | Some("") | Some("0") => Ok(false),
            Some("1") => Ok(true),
            Some(v) => bail!("{name}: expected 1 or 0, got `{v}`"),
        }
    };
    let a = parse("CUBIT_SCHED_TIER2")?;
    let b = parse("CUBIT_SCHED2_REORDER")?;
    Ok(a || b)
}

/// Summary statistics from an opt-in SM120 Tier-2 intra-block reordering pass.
#[derive(Debug, Clone, Default)]
pub struct Tier2Summary {
    pub blocks_considered: usize,
    pub blocks_reordered: usize,
    pub moved: usize,
    pub span_before: u64,
    pub span_after: u64,
    pub peak_r_before: usize,
    pub peak_r_after: usize,
    pub peak_ur_before: usize,
    pub peak_ur_after: usize,
    pub spills: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tier2MemKind {
    None,
    ConstRead,
    SharedLoad,
    SharedStore,
    GlobalLoad,
    GlobalStore,
    LocalLoad,
    LocalStore,
    GenericLoad,
    GenericStore,
}

fn tier2_mem_kind(ins: &Instruction) -> Tier2MemKind {
    match ins.opcode.as_str() {
        "LDC" => Tier2MemKind::ConstRead,
        "LDS" | "LDSM" => Tier2MemKind::SharedLoad,
        "STS" | "STSM" => Tier2MemKind::SharedStore,
        "LDG" | "LDGX" | "TEX" | "TLD" | "TXQ" => Tier2MemKind::GlobalLoad,
        "STG" | "STGX" => Tier2MemKind::GlobalStore,
        "LDL" => Tier2MemKind::LocalLoad,
        "STL" => Tier2MemKind::LocalStore,
        "LD" => Tier2MemKind::GenericLoad,
        "ST" => Tier2MemKind::GenericStore,
        _ => Tier2MemKind::None,
    }
}

fn tier2_is_warp_mma(ins: &Instruction) -> bool {
    matches!(
        ins.opcode.as_str(),
        "QMMA" | "HMMA" | "IMMA" | "DMMA" | "OMMA"
    )
}

fn tier2_reg_xfer(ins: &Instruction) -> reg_liveness::RegXfer {
    let r = reg_liveness::reg_xfer(ins);
    if r.known {
        r
    } else {
        fp32x2_sched_reg_xfer(ins).unwrap_or(r)
    }
}

/// Ops outside `sm120.json` `operand_roles` (`!rx.known`) whose exact register
/// transfer semantics are explicitly modeled by `tier2_xfer()` + `scheduling_pass`.
/// Every other op with `!rx.known` (or ANY op with `!px.known`) fails closed to anchor.
fn tier2_is_explicitly_modeled(ins: &Instruction) -> bool {
    match ins.opcode.as_str() {
        // Dense warp QMMA (non-sparse; `_UP` forms are caught by `!px.known`).
        "QMMA" => !ins.modifiers.iter().any(|m| m == ".SP"),
        // 32/64-bit integer add (`dest_regs_plain` + `wide_operand_uses`).
        "IADD" => true,
        // 32-bit uniform address / shift ALU (`ULEA` carry UP handled by `pred_liveness`).
        "ULEA" | "USHF" => true,
        // Local memory load/store (`.64`/`.128`/`.256` widths in `dest_regs_plain`/`src_regs_plain`).
        "LDL" | "STL" => true,
        // Plain 32-bit uniform arithmetic/permute (no `.64`/`.F64` wide pairs).
        "UFMUL" | "UFADD" | "UFFMA" | "UPRMT" => !ins
            .opcode_full
            .split('.')
            .skip(1)
            .any(|m| matches!(m, "64" | "F64" | "U64" | "S64")),
        _ => false,
    }
}

/// True when the instruction carries a memory-ordering or scope qualifier that
/// must never cross or be crossed by intra-block reordering (preserves
/// `sync_class::acquire_load()`'s 4-insn `CCTL.IVALL` lookback AND acquire/release
/// ordering across all memory spaces).
fn tier2_has_ordering_qualifier(ins: &Instruction) -> bool {
    ins.opcode_full.split('.').skip(1).any(|m| {
        matches!(
            m,
            "STRONG"
                | "ACQUIRE"
                | "RELEASE"
                | "VOLATILE"
                | "MMIO"
                | "ORDERED"
                | "SYS"
                | "GPU"
                | "CTA"
                | "SM"
                | "CLUSTER"
        )
    })
}

/// Exact `(dest_width, src_width)` in 32-bit registers for float/int conversion
/// ops (`F2I`, `I2F`, `F2F`), independent of rounding/ftz modifier ordering.
fn tier2_fcvt_widths(ins: &Instruction) -> (u8, u8) {
    let mods: Vec<&str> = ins.opcode_full.split('.').skip(1).collect();
    match ins.opcode.as_str() {
        // F2I: integer type is ALWAYS the destination, float type is ALWAYS the source.
        "F2I" => {
            let wd = if mods.iter().any(|m| matches!(*m, "S64" | "U64" | "64")) {
                2
            } else {
                1
            };
            let ws = if mods.iter().any(|m| matches!(*m, "F64" | "64")) {
                2
            } else {
                1
            };
            (wd, ws)
        }
        // I2F: float type is ALWAYS the destination, integer type is ALWAYS the source.
        "I2F" => {
            let wd = if mods.iter().any(|m| matches!(*m, "F64" | "64")) {
                2
            } else {
                1
            };
            let ws = if mods.iter().any(|m| matches!(*m, "S64" | "U64" | "64")) {
                2
            } else {
                1
            };
            (wd, ws)
        }
        // F2F.<dst>.<src>: extract float type tokens in order, ignoring rounding/FTZ/SAT mods.
        "F2F" => {
            let ftypes: Vec<&str> = mods
                .iter()
                .copied()
                .filter(|m| {
                    matches!(
                        *m,
                        "F64"
                            | "F32"
                            | "F16"
                            | "BF16"
                            | "TF32"
                            | "E4M3"
                            | "E5M2"
                            | "E2M1"
                            | "E2M3"
                            | "E3M2"
                            | "E3M4"
                    )
                })
                .collect();
            if ftypes.len() == 2 {
                (
                    if ftypes[0] == "F64" { 2 } else { 1 },
                    if ftypes[1] == "F64" { 2 } else { 1 },
                )
            } else if mods.iter().any(|m| matches!(*m, "F64" | "64")) {
                (2, 2)
            } else {
                (1, 1)
            }
        }
        _ => (1, 1),
    }
}

/// Exact per-thread register span for all `LDSM` / `STSM` matrix shapes, element
/// widths, and matrix counts (`(rows * cols * out_elem_bits) / 1024 * count`,
/// e.g. `LDSM.8.MT1616.2` = `256 * 8 / 1024 * 2 = 4` regs, `STSM.16.MT168` = `2` regs).
fn tier2_ldsm_stsm_width(ins: &Instruction) -> u8 {
    let mods: Vec<&str> = ins.opcode_full.split('.').skip(1).collect();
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
        // M832 / MT1616 (256 elems) or unknown shape (conservative 256).
        256
    };
    let bits: usize = if mods
        .iter()
        .any(|m| matches!(*m, "8" | "U4x16P64TO8" | "U6x16P32TO8"))
    {
        8
    } else {
        // .16 or unknown element width (conservative 16).
        16
    };
    let regs_per_mat = ((elems * bits) / 1024).max(1);
    (regs_per_mat * count).min(16) as u8
}

/// True ONLY for `.16.{M88,MT88}` x1/`.4` `LDSM`/`STSM` forms whose exact register
/// widths match `reg_liveness` (`1` or `4`); all other matrix shapes/widths/counts
/// (`.2`, `.8`, `.M816`, `.M832`, `.MT1616`, `.MT168`, `.U4x16P64TO8`, `.U6x16P32TO8`,
/// or unknown modifiers) fail closed to anchor while still getting exact spans in `tier2_xfer()`.
fn tier2_is_modeled_ldsm_stsm(ins: &Instruction) -> bool {
    let mut has_16 = false;
    let mut has_m88 = false;
    let mut has_other = false;
    for m in ins.opcode_full.split('.').skip(1) {
        match m {
            "16" => has_16 = true,
            "M88" | "MT88" => has_m88 = true,
            "4" => {}
            _ => has_other = true,
        }
    }
    has_16 && has_m88 && !has_other
}

/// Instructions that must NEVER cross or be crossed by Tier-2 intra-block
/// reordering (control flow, barriers, async copies/syncs, special timers,
/// predicate-register bulk transfers, memory-ordering qualified ops, unmodeled
/// ops with `!rx.known || !px.known`, never-executed padding words, raw words).
fn tier2_is_anchor(ins: &Instruction, table: &IsaTable) -> bool {
    let op = ins.opcode.as_str();
    if op == "__raw__"
        || crate::sync_class::never_executes(ins)
        || crate::sync_class::classify(ins).is_some()
        || tier2_has_ordering_qualifier(ins)
    {
        return true;
    }
    if op.starts_with("UDLC")
        || (matches!(op, "LDSM" | "STSM") && !tier2_is_modeled_ldsm_stsm(ins))
        || (tier2_is_warp_mma(ins)
            && ins
                .opcode_full
                .split('.')
                .skip(1)
                .any(|m| m == "SP" || m == "16864" || m.starts_with("INVALID")))
        || matches!(
            op,
            "BRA" | "BRX" | "BRXU" | "CALL" | "JMP" | "JMX" | "JMXU" | "RET" | "PRET" | "EXIT"
                | "PREEXIT" | "BREAK" | "BBREAK" | "BPT" | "RPCMOV" | "BAR" | "BARRIER"
                | "DEPBAR" | "MEMBAR" | "ERRBAR" | "CGAERRBAR" | "FENCE" | "CCTL" | "BSSY"
                | "BSYNC" | "WARPSYNC" | "ACQBULK" | "RELBULK" | "ACQSHMINIT" | "ELECT"
                | "USETMAXREG" | "SYNCS" | "ARRIVES" | "UCGABAR" | "UTCBAR" | "TCBAR"
                | "TPCOMMIT" | "UTMACCTL" | "UTMACMDFLUSH" | "UTMAPF" | "UTMALDG" | "UTMASTG"
                | "UTMAREDG" | "UBLKCP" | "UBLKPF" | "UBLKRED" | "UMEMSETS" | "UGETNEXTWORKID"
                | "UVIRTCOUNT" | "LDGMC" | "UTCATOMSWS" | "ENDCOLLECTIVE" | "NOP" | "NANOSLEEP"
                | "YIELD" | "KILL" | "LDCU" | "ULDC" | "LEPC" | "LDGDEPBAR" | "LDGSTS" | "ATOM"
                | "ATOMG" | "ATOMS" | "RED" | "REDG" | "S2R" | "S2UR" | "CS2R" | "CS2UR"
                | "P2R" | "R2P" | "B2R" | "QSPC" | "BMOV" | "MOVM" | "MOV64IUR" | "GETLMEMBASE"
                | "LDTM" | "STTM" | "STAS" | "UTCHMMA" | "UTCQMMA" | "UTCIMMA" | "UTCMMA"
                | "UTCMXQMMA" | "UTCOMMA" | "UTCCP" | "OMMA" | "IMNMX"
                | "DSETP" | "USEL" | "UVIMNMX" | "FCHK"
        )
    {
        return true;
    }
    if let Some(cc) = table.ctrl_class(&ins.key) {
        if is_anchor_class(cc) {
            return true;
        }
    }
    // Fail-closed: anchor any instruction whose operand/predicate roles are unknown
    // outside the explicitly modeled Tier-2 ops.
    let rx = tier2_reg_xfer(ins);
    let px = pred_liveness::pred_xfer(ins, XferMode::Strict);
    !px.known || (!rx.known && !tier2_is_explicitly_modeled(ins))
}

#[derive(Debug, Clone, Default)]
struct Tier2Xfer {
    rdefs: BTreeSet<u8>,
    ruses: BTreeSet<u8>,
    udefs: BTreeSet<u8>,
    uuses: BTreeSet<u8>,
    pdefs: BTreeSet<u8>,
    puses: BTreeSet<u8>,
    updefs: BTreeSet<u8>,
    upuses: BTreeSet<u8>,
    /// True when the instruction carries a real predicate guard (`@P0..6` / `@UP0..6`),
    /// so its definitions are conditional merges rather than unconditional kills.
    guarded: bool,
}

fn tier2_xfer(ins: &Instruction) -> Tier2Xfer {
    use crate::ir::Operand;
    use crate::scheduling_pass as sp;
    let mut x = Tier2Xfer {
        guarded: ins.guard.as_ref().is_some_and(|g| g.pred < 7),
        ..Default::default()
    };

    let push_key = |u: bool, k: u16, is_def: bool, x: &mut Tier2Xfer| {
        if !u {
            if k < 255 {
                if is_def {
                    x.rdefs.insert(k as u8);
                } else {
                    x.ruses.insert(k as u8);
                }
            } else if (sp::PRED_KEY..sp::PRED_KEY + 7).contains(&k) {
                let p = (k - sp::PRED_KEY) as u8;
                if is_def {
                    x.pdefs.insert(p);
                } else {
                    x.puses.insert(p);
                }
            }
        } else if k < 255 {
            if is_def {
                x.udefs.insert(k as u8);
            } else {
                x.uuses.insert(k as u8);
            }
        } else if (sp::UPRED_KEY..sp::UPRED_KEY + 7).contains(&k) {
            let up = (k - sp::UPRED_KEY) as u8;
            if is_def {
                x.updefs.insert(up);
            } else {
                x.upuses.insert(up);
            }
        }
    };

    if crate::sync_class::owns_operands(ins) {
        if let Some((u, p)) = crate::sync_class::result_pred(ins) {
            if p < 7 {
                if u {
                    x.updefs.insert(p);
                } else {
                    x.pdefs.insert(p);
                }
            }
        }
        for (u, k) in crate::sync_class::source_regs(ins) {
            push_key(u, k, false, &mut x);
        }
    } else {
        // 1. Scheduler transfer sets (covers QMMA, IADD.64, ULEA, USHF, UFSETP, VOTEU, STS.128, etc.)
        for (u, k) in sp::dest_regs(ins) {
            push_key(u, k, true, &mut x);
        }
        for (u, k) in sp::src_regs(ins) {
            push_key(u, k, false, &mut x);
        }
        // 2. Always consult sync_class::certified_xfer(), predicate_register_xfer(),
        //    and wide address/operand/store-uniform uses regardless of CUBIT_SYNC_CLASSES!
        if !matches!(
            ins.opcode.as_str(),
            "ST" | "STG" | "STS" | "STL" | "STSM" | "STTM" | "STAS" | "RED" | "REDG"
        ) {
            if let Some((defs, uses)) = crate::sync_class::certified_xfer(ins) {
                for (u, k) in defs {
                    push_key(u, k, true, &mut x);
                }
                for (u, k) in uses {
                    push_key(u, k, false, &mut x);
                }
            }
        }
        let (pdefs, puses) = crate::sync_class::predicate_register_xfer(ins);
        for p in pdefs {
            if p < 7 {
                x.pdefs.insert(p);
            }
        }
        for p in puses {
            if p < 7 {
                x.puses.insert(p);
            }
        }
        for (u, k) in crate::sync_class::wide_address_uses(ins) {
            push_key(u, k, false, &mut x);
        }
        for (u, k) in crate::sync_class::wide_operand_uses(ins) {
            push_key(u, k, false, &mut x);
        }
        for (u, k) in crate::sync_class::store_uniform_operands(ins) {
            push_key(u, k, false, &mut x);
        }
        // 3. Union certified reg_liveness (or FP32x2 pair fallback) and Strict pred_liveness.
        let rx = tier2_reg_xfer(ins);
        if rx.known {
            for r in rx.rdefs.into_iter().filter(|&r| r < 255) {
                x.rdefs.insert(r);
            }
            for r in rx.ruses.into_iter().filter(|&r| r < 255) {
                x.ruses.insert(r);
            }
            for u in rx.udefs.into_iter().filter(|&u| u < 255) {
                x.udefs.insert(u);
            }
            for u in rx.uuses.into_iter().filter(|&u| u < 255) {
                x.uuses.insert(u);
            }
        }
        let px = pred_liveness::pred_xfer(ins, XferMode::Strict);
        for p in px.defs.into_iter().filter(|&p| p < 7) {
            x.pdefs.insert(p);
        }
        for p in px.uses.into_iter().filter(|&p| p < 7) {
            x.puses.insert(p);
        }
        for up in px.udefs.into_iter().filter(|&up| up < 7) {
            x.updefs.insert(up);
        }
        for up in px.uuses.into_iter().filter(|&up| up < 7) {
            x.upuses.insert(up);
        }
        // 4. LOP3.LUT Pd, Rd, ... / ULOP3.LUT UPd, URd, ...: slot-1 Rd/URd is always
        //    a register destination (never a spurious source unless read in operands[2..]).
        if matches!(ins.opcode.as_str(), "LOP3" | "ULOP3") {
            match (ins.operands.first(), ins.operands.get(1)) {
                (Some(Operand::Pred { .. }), Some(Operand::Reg { num, .. })) if *num < 255 => {
                    x.rdefs.insert(*num);
                    let read_elsewhere = ins
                        .operands
                        .iter()
                        .skip(2)
                        .any(|o| matches!(o, Operand::Reg { num: n, .. } if n == num));
                    if !read_elsewhere {
                        x.ruses.remove(num);
                    }
                }
                (Some(Operand::UPred { .. }), Some(Operand::UReg { num, is_zero: false, .. }))
                    if *num < 255 =>
                {
                    x.udefs.insert(*num);
                    let read_elsewhere = ins.operands.iter().skip(2).any(|o| {
                        matches!(o, Operand::UReg { num: n, is_zero: false, .. } if n == num)
                    });
                    if !read_elsewhere {
                        x.uuses.remove(num);
                    }
                }
                _ => {}
            }
        }
        // 5. Exact multi-register spans on OMMA / OMMA.SF (D/A/B/C/SFA/SFB/UR/UP)
        //    and 2-register pairs on LDSM.*.2 / STSM.*.2.
        if ins.opcode == "OMMA" {
            let d_w: u8 = if ins.opcode_full.contains(".F32") { 4 } else { 2 };
            let b_w: u8 = if ins.modifiers.iter().any(|m| m == ".SP" || m == ".168128") {
                4
            } else {
                2
            };
            let c_w: u8 = if ins.opcode_full.contains(".F32") { 4 } else { 2 };
            for (idx, o) in ins.operands.iter().enumerate() {
                match o {
                    Operand::Reg { num, .. } if *num < 255 => {
                        let (is_def, w) = match idx {
                            0 => (true, d_w),
                            1 => (false, 4),
                            2 => (false, b_w),
                            3 => (false, c_w),
                            _ => (false, 1),
                        };
                        for k in 0..w {
                            if let Some(r) = num.checked_add(k).filter(|&r| r < 255) {
                                if is_def {
                                    x.rdefs.insert(r);
                                } else {
                                    x.ruses.insert(r);
                                }
                            }
                        }
                    }
                    Operand::UReg { num, is_zero: false, .. } if *num < 255 => {
                        x.uuses.insert(*num);
                    }
                    Operand::UPred { num, .. } if *num < 7 => {
                        x.upuses.insert(*num);
                    }
                    _ => {}
                }
            }
        }
        if ins.opcode == "LDSM" {
            let w = tier2_ldsm_stsm_width(ins);
            if let Some(Operand::Reg { num, .. }) = ins.operands.first() {
                if *num < 255 {
                    for k in 0..w {
                        if let Some(r) = num.checked_add(k).filter(|&r| r < 255) {
                            x.rdefs.insert(r);
                        }
                    }
                }
            }
        }
        if ins.opcode == "STSM" {
            let w = tier2_ldsm_stsm_width(ins);
            for o in &ins.operands {
                if let Operand::Reg { num, .. } = o {
                    if *num < 255 {
                        for k in 0..w {
                            if let Some(r) = num.checked_add(k).filter(|&r| r < 255) {
                                x.ruses.insert(r);
                            }
                        }
                    }
                }
            }
        }
        // 6. 64-bit f64 ALU (`DFMA`/`DADD`/`DMUL`/`DSETP`) and float/int converts
        //    (`F2F`/`F2I`/`I2F`): expand 64-bit R/UR source pairs and position-
        //    independent 64-bit Rd:Rd+1 destinations (F5a/F5b).
        match ins.opcode.as_str() {
            "DFMA" | "DADD" | "DMUL" => {
                if let Some(Operand::Reg { num, .. }) = ins.operands.first() {
                    if *num < 255 {
                        x.rdefs.insert(*num);
                        if let Some(hi) = num.checked_add(1).filter(|&r| r < 255) {
                            x.rdefs.insert(hi);
                        }
                    }
                }
                for o in ins.operands.iter().skip(1) {
                    match o {
                        Operand::Reg { num, .. } if *num < 255 => {
                            x.ruses.insert(*num);
                            if let Some(hi) = num.checked_add(1).filter(|&r| r < 255) {
                                x.ruses.insert(hi);
                            }
                        }
                        Operand::UReg { num, is_zero: false, .. } if *num < 255 => {
                            x.uuses.insert(*num);
                            if let Some(hi) = num.checked_add(1).filter(|&u| u < 255) {
                                x.uuses.insert(hi);
                            }
                        }
                        _ => {}
                    }
                }
            }
            "DSETP" => {
                for o in &ins.operands {
                    match o {
                        Operand::Reg { num, .. } if *num < 255 => {
                            x.ruses.insert(*num);
                            if let Some(hi) = num.checked_add(1).filter(|&r| r < 255) {
                                x.ruses.insert(hi);
                            }
                        }
                        Operand::UReg { num, is_zero: false, .. } if *num < 255 => {
                            x.uuses.insert(*num);
                            if let Some(hi) = num.checked_add(1).filter(|&u| u < 255) {
                                x.uuses.insert(hi);
                            }
                        }
                        _ => {}
                    }
                }
            }
            "F2F" | "F2I" | "I2F" => {
                let (wd, ws) = tier2_fcvt_widths(ins);
                if wd > 1 {
                    if let Some(Operand::Reg { num, .. }) = ins.operands.first() {
                        if *num < 255 {
                            for k in 0..wd {
                                if let Some(r) = num.checked_add(k).filter(|&r| r < 255) {
                                    x.rdefs.insert(r);
                                }
                            }
                        }
                    }
                }
                if ws > 1 {
                    for o in ins.operands.iter().skip(1) {
                        match o {
                            Operand::Reg { num, .. } if *num < 255 => {
                                for k in 0..ws {
                                    if let Some(r) = num.checked_add(k).filter(|&r| r < 255) {
                                        x.ruses.insert(r);
                                    }
                                }
                            }
                            Operand::UReg { num, is_zero: false, .. } if *num < 255 => {
                                for k in 0..ws {
                                    if let Some(u) = num.checked_add(k).filter(|&u| u < 255) {
                                        x.uuses.insert(u);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            // Carry-out predicate at slot 1 of `IMAD.* Rd, Pout, ...` is always a def.
            "IMAD" => {
                if let Some(Operand::Pred { num, .. }) = ins.operands.get(1) {
                    if *num < 7 {
                        x.pdefs.insert(*num);
                    }
                }
            }
            // Sparse or TF32-16816 HMMA B-fragment spans 4 registers.
            "HMMA"
                if ins.modifiers.iter().any(|m| m == ".SP")
                    || (ins.modifiers.iter().any(|m| m == ".16816")
                        && ins.modifiers.iter().any(|m| m == ".TF32")) =>
            {
                if let Some(Operand::Reg { num, .. }) = ins.operands.get(2) {
                    if *num < 255 {
                        for k in 0..4u8 {
                            if let Some(r) = num.checked_add(k).filter(|&r| r < 255) {
                                x.ruses.insert(r);
                            }
                        }
                    }
                }
            }
            // IMNMX P0, P1, Rd, Ra, Rb, Pin0, Pin1 (anchored; exact liveness spans).
            "IMNMX" => {
                let w: u8 = if ins
                    .opcode_full
                    .split('.')
                    .skip(1)
                    .any(|m| matches!(m, "S64" | "U64" | "64"))
                {
                    2
                } else {
                    1
                };
                if let Some(Operand::Reg { num, .. }) = ins.operands.get(2) {
                    if *num < 255 {
                        for k in 0..w {
                            if let Some(r) = num.checked_add(k).filter(|&r| r < 255) {
                                x.rdefs.insert(r);
                            }
                        }
                    }
                }
                for o in ins.operands.iter().skip(3) {
                    match o {
                        Operand::Reg { num, .. } if *num < 255 => {
                            for k in 0..w {
                                if let Some(r) = num.checked_add(k).filter(|&r| r < 255) {
                                    x.ruses.insert(r);
                                }
                            }
                        }
                        Operand::UReg { num, is_zero: false, .. } if *num < 255 => {
                            for k in 0..w {
                                if let Some(u) = num.checked_add(k).filter(|&u| u < 255) {
                                    x.uuses.insert(u);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(g) = &ins.guard {
        if g.pred < 7 {
            if g.uniform {
                x.upuses.insert(g.pred);
            } else {
                x.puses.insert(g.pred);
            }
        }
    }
    x
}

/// Kernel-wide backward CFG liveness (R and UR domains) using `tier2_xfer`.
/// Returns `(live_out_r, live_out_ur)` per instruction index.
fn compute_tier2_liveness(
    insns: &[Instruction],
    xfers: &[Tier2Xfer],
) -> (Vec<BTreeSet<u8>>, Vec<BTreeSet<u8>>) {
    let n = insns.len();
    if n == 0 {
        return (Vec::new(), Vec::new());
    }
    let flow = crate::cfg_flow::Cfg::build(insns);
    let mut live_in_r: Vec<BTreeSet<u8>> = vec![BTreeSet::new(); n];
    let mut live_out_r: Vec<BTreeSet<u8>> = vec![BTreeSet::new(); n];
    let mut live_in_ur: Vec<BTreeSet<u8>> = vec![BTreeSet::new(); n];
    let mut live_out_ur: Vec<BTreeSet<u8>> = vec![BTreeSet::new(); n];

    let mut changed = true;
    while changed {
        changed = false;
        for i in (0..n).rev() {
            let mut out_r = BTreeSet::new();
            let mut out_ur = BTreeSet::new();
            for &s in &flow.succ[i] {
                if s < n {
                    out_r.extend(live_in_r[s].iter().copied());
                    out_ur.extend(live_in_ur[s].iter().copied());
                }
            }
            let mut in_r = out_r.clone();
            if !xfers[i].guarded {
                for r in &xfers[i].rdefs {
                    in_r.remove(r);
                }
            }
            in_r.extend(xfers[i].ruses.iter().copied());

            let mut in_ur = out_ur.clone();
            if !xfers[i].guarded {
                for u in &xfers[i].udefs {
                    in_ur.remove(u);
                }
            }
            in_ur.extend(xfers[i].uuses.iter().copied());

            if out_r != live_out_r[i] || in_r != live_in_r[i] {
                live_out_r[i] = out_r;
                live_in_r[i] = in_r;
                changed = true;
            }
            if out_ur != live_out_ur[i] || in_ur != live_in_ur[i] {
                live_out_ur[i] = out_ur;
                live_in_ur[i] = in_ur;
                changed = true;
            }
        }
    }
    (live_out_r, live_out_ur)
}

struct Tier2BlockDag {
    m: usize,
    edges: BTreeSet<(usize, usize)>,
    succ: Vec<Vec<usize>>,
    pred: Vec<Vec<usize>>,
    stall_lat: HashMap<(usize, usize), u32>,
    prio_lat: HashMap<(usize, usize), f64>,
    is_var_prod: Vec<bool>,
    res_uses: Vec<Vec<usize>>,
    res_defs: Vec<Vec<usize>>,
}

fn add_tier2_edge(
    edges: &mut BTreeSet<(usize, usize)>,
    stall_lat: &mut HashMap<(usize, usize), u32>,
    prio_lat: &mut HashMap<(usize, usize), f64>,
    a: usize,
    b: usize,
    s_lat: u32,
    p_lat: f64,
) {
    if a >= b {
        return;
    }
    edges.insert((a, b));
    let es = stall_lat.entry((a, b)).or_insert(1);
    if s_lat > *es {
        *es = s_lat;
    }
    let ep = prio_lat.entry((a, b)).or_insert(1.0);
    if p_lat > *ep {
        *ep = p_lat;
    }
}

fn build_tier2_block_dag(
    block: &[Instruction],
    xfers: &[Tier2Xfer],
    dep_table: &crate::dep_stall::DepLatTable,
    hints: &Tier2CostHints,
) -> Tier2BlockDag {
    let m = block.len();
    let mut edges: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut stall_lat: HashMap<(usize, usize), u32> = HashMap::new();
    let mut prio_lat: HashMap<(usize, usize), f64> = HashMap::new();

    let is_var_prod: Vec<bool> = block
        .iter()
        .map(|ins| {
            dep_table.is_variable(ins)
                || crate::scheduling_pass::is_scoreboarded_producer_sched2(
                    ins.opcode.as_str(),
                    false,
                )
        })
        .collect();

    let arm = dep_table.barrier_arm.max(2) as u32;

    // Guarded-safe RAW/WAR/WAW across all four register & predicate domains.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Tier2Dom {
        R,
        Ur,
        P,
        Up,
    }
    for dom in [Tier2Dom::R, Tier2Dom::Ur, Tier2Dom::P, Tier2Dom::Up] {
        let mut last_defs: HashMap<u8, Vec<usize>> = HashMap::new();
        let mut readers: HashMap<u8, Vec<usize>> = HashMap::new();
        for i in 0..m {
            let (defs_set, uses_set) = match dom {
                Tier2Dom::R => (&xfers[i].rdefs, &xfers[i].ruses),
                Tier2Dom::Ur => (&xfers[i].udefs, &xfers[i].uuses),
                Tier2Dom::P => (&xfers[i].pdefs, &xfers[i].puses),
                Tier2Dom::Up => (&xfers[i].updefs, &xfers[i].upuses),
            };
            let dep_key = |r: u8| -> u16 {
                match dom {
                    Tier2Dom::R => r as u16,
                    Tier2Dom::Ur => crate::dep_stall::KEY_UNI + r as u16,
                    Tier2Dom::P => crate::dep_stall::KEY_PRED + r as u16,
                    Tier2Dom::Up => crate::dep_stall::KEY_UPRED + r as u16,
                }
            };
            let hold_key = |r: u8| -> Option<(bool, u16)> {
                match dom {
                    Tier2Dom::R => Some((false, r as u16)),
                    Tier2Dom::Ur => Some((true, r as u16)),
                    Tier2Dom::P | Tier2Dom::Up => None,
                }
            };
            for &r in uses_set {
                if let Some(ds) = last_defs.get(&r) {
                    let dk = dep_key(r);
                    for &d in ds {
                        let (sl, pl) = if is_var_prod[d] {
                            (arm, hints.var_hide_cy(&block[d]))
                        } else {
                            let (l, _) = dep_table.latency_at(&block[d], &block[i], dk, None);
                            let l = l.max(1);
                            (l as u32, l as f64)
                        };
                        add_tier2_edge(&mut edges, &mut stall_lat, &mut prio_lat, d, i, sl, pl);
                    }
                }
                readers.entry(r).or_default().push(i);
            }
            for &r in defs_set {
                if let Some(ds) = last_defs.get(&r) {
                    let dk = dep_key(r);
                    for &d in ds {
                        let mma_waw = dom == Tier2Dom::R
                            && tier2_is_warp_mma(&block[d])
                            && !tier2_is_warp_mma(&block[i]);
                        let (mut sl, mut pl) = if xfers[i].guarded {
                            if is_var_prod[d] {
                                (arm, hints.var_hide_cy(&block[d]))
                            } else {
                                let (l, _) = dep_table.latency_at(&block[d], &block[i], dk, None);
                                let l = l.max(1);
                                (l as u32, l as f64)
                            }
                        } else {
                            (1, 1.0)
                        };
                        if mma_waw {
                            let l = dep_table.mma_waw_latency().max(25);
                            sl = sl.max(l as u32);
                            pl = pl.max(l as f64);
                        }
                        add_tier2_edge(&mut edges, &mut stall_lat, &mut prio_lat, d, i, sl, pl);
                    }
                }
                if let Some(rs) = readers.get(&r) {
                    for &u in rs {
                        if u != i {
                            let (sl, pl) = match hold_key(r).and_then(|hk| {
                                crate::sync_class::hold_need(&block[u], &block[i], hk)
                            }) {
                                Some(h) => (h as u32, h as f64),
                                None => (1, 1.0),
                            };
                            add_tier2_edge(&mut edges, &mut stall_lat, &mut prio_lat, u, i, sl, pl);
                        }
                    }
                }
                if xfers[i].guarded {
                    last_defs.entry(r).or_default().push(i);
                    readers.entry(r).or_default().push(i);
                } else {
                    last_defs.insert(r, vec![i]);
                    readers.insert(r, Vec::new());
                }
            }
        }
    }

    // Space-partitioned memory aliasing: 0 = Shared, 1 = Global, 2 = Local (ConstRead has no edges).
    let mut last_store: [Option<usize>; 3] = [None; 3];
    let mut loads_since: [Vec<usize>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for (i, ins) in block.iter().enumerate() {
        match tier2_mem_kind(ins) {
            Tier2MemKind::None | Tier2MemKind::ConstRead => {}
            Tier2MemKind::SharedLoad => {
                if let Some(st) = last_store[0] {
                    add_tier2_edge(&mut edges, &mut stall_lat, &mut prio_lat, st, i, 1, 1.0);
                }
                loads_since[0].push(i);
            }
            Tier2MemKind::GlobalLoad => {
                if let Some(st) = last_store[1] {
                    add_tier2_edge(&mut edges, &mut stall_lat, &mut prio_lat, st, i, 1, 1.0);
                }
                loads_since[1].push(i);
            }
            Tier2MemKind::LocalLoad => {
                if let Some(st) = last_store[2] {
                    add_tier2_edge(&mut edges, &mut stall_lat, &mut prio_lat, st, i, 1, 1.0);
                }
                loads_since[2].push(i);
            }
            Tier2MemKind::SharedStore => {
                if let Some(st) = last_store[0] {
                    add_tier2_edge(&mut edges, &mut stall_lat, &mut prio_lat, st, i, 1, 1.0);
                }
                for &ld in &loads_since[0] {
                    add_tier2_edge(&mut edges, &mut stall_lat, &mut prio_lat, ld, i, 1, 1.0);
                }
                loads_since[0].clear();
                last_store[0] = Some(i);
            }
            Tier2MemKind::GlobalStore => {
                if let Some(st) = last_store[1] {
                    add_tier2_edge(&mut edges, &mut stall_lat, &mut prio_lat, st, i, 1, 1.0);
                }
                for &ld in &loads_since[1] {
                    add_tier2_edge(&mut edges, &mut stall_lat, &mut prio_lat, ld, i, 1, 1.0);
                }
                loads_since[1].clear();
                last_store[1] = Some(i);
            }
            Tier2MemKind::LocalStore => {
                if let Some(st) = last_store[2] {
                    add_tier2_edge(&mut edges, &mut stall_lat, &mut prio_lat, st, i, 1, 1.0);
                }
                for &ld in &loads_since[2] {
                    add_tier2_edge(&mut edges, &mut stall_lat, &mut prio_lat, ld, i, 1, 1.0);
                }
                loads_since[2].clear();
                last_store[2] = Some(i);
            }
            Tier2MemKind::GenericLoad => {
                for sp_idx in 0..3 {
                    if let Some(st) = last_store[sp_idx] {
                        add_tier2_edge(&mut edges, &mut stall_lat, &mut prio_lat, st, i, 1, 1.0);
                    }
                    loads_since[sp_idx].push(i);
                }
            }
            Tier2MemKind::GenericStore => {
                for sp_idx in 0..3 {
                    if let Some(st) = last_store[sp_idx] {
                        add_tier2_edge(&mut edges, &mut stall_lat, &mut prio_lat, st, i, 1, 1.0);
                    }
                    for &ld in &loads_since[sp_idx] {
                        add_tier2_edge(&mut edges, &mut stall_lat, &mut prio_lat, ld, i, 1, 1.0);
                    }
                    loads_since[sp_idx].clear();
                    last_store[sp_idx] = Some(i);
                }
            }
        }
    }

    // Preserve warp-cooperative MMA program order.
    let mut prev_mma: Option<usize> = None;
    for (i, ins) in block.iter().enumerate() {
        if tier2_is_warp_mma(ins) {
            if let Some(pm) = prev_mma {
                add_tier2_edge(&mut edges, &mut stall_lat, &mut prio_lat, pm, i, 16, 16.0);
            }
            prev_mma = Some(i);
        }
    }

    let mut succ = vec![Vec::new(); m];
    let mut pred = vec![Vec::new(); m];
    for &(a, b) in &edges {
        succ[a].push(b);
        pred[b].push(a);
    }

    let mut res_uses = Vec::with_capacity(m);
    let mut res_defs = Vec::with_capacity(m);
    for ins in block {
        let (u, d) = dep_table.resource_use_def(ins);
        res_uses.push(u);
        res_defs.push(d);
    }

    Tier2BlockDag {
        m,
        edges,
        succ,
        pred,
        stall_lat,
        prio_lat,
        is_var_prod,
        res_uses,
        res_defs,
    }
}

/// Measure exact peak live R and UR counts along a given intra-block order,
/// given the sets of registers live out of the block.
fn block_pressure(
    order: &[usize],
    xfers: &[Tier2Xfer],
    live_out_r: &BTreeSet<u8>,
    live_out_ur: &BTreeSet<u8>,
) -> (usize, usize) {
    let mut rem_r: HashMap<u8, usize> = HashMap::new();
    let mut rem_ur: HashMap<u8, usize> = HashMap::new();
    for &r in live_out_r {
        *rem_r.entry(r).or_insert(0) += 1;
    }
    for &u in live_out_ur {
        *rem_ur.entry(u).or_insert(0) += 1;
    }
    for &v in order {
        for &r in &xfers[v].ruses {
            *rem_r.entry(r).or_insert(0) += 1;
        }
        for &u in &xfers[v].uuses {
            *rem_ur.entry(u).or_insert(0) += 1;
        }
    }
    // Initial live-in set: anything in live_out or read before its first unconditional def.
    let mut live_r: BTreeSet<u8> = live_out_r.clone();
    let mut live_ur: BTreeSet<u8> = live_out_ur.clone();
    let mut killed_r: BTreeSet<u8> = BTreeSet::new();
    let mut killed_ur: BTreeSet<u8> = BTreeSet::new();
    for &v in order {
        for &r in &xfers[v].ruses {
            if !killed_r.contains(&r) {
                live_r.insert(r);
            }
        }
        for &u in &xfers[v].uuses {
            if !killed_ur.contains(&u) {
                live_ur.insert(u);
            }
        }
        if !xfers[v].guarded {
            for &r in &xfers[v].rdefs {
                killed_r.insert(r);
            }
            for &u in &xfers[v].udefs {
                killed_ur.insert(u);
            }
        }
    }

    let mut peak_r = live_r.len();
    let mut peak_ur = live_ur.len();
    for &v in order {
        for &r in &xfers[v].rdefs {
            live_r.insert(r);
        }
        for &u in &xfers[v].udefs {
            live_ur.insert(u);
        }
        peak_r = peak_r.max(live_r.len());
        peak_ur = peak_ur.max(live_ur.len());
        for &r in &xfers[v].ruses {
            if let Some(c) = rem_r.get_mut(&r) {
                *c -= 1;
                if *c == 0 && !xfers[v].rdefs.contains(&r) {
                    live_r.remove(&r);
                }
            }
        }
        for &u in &xfers[v].uuses {
            if let Some(c) = rem_ur.get_mut(&u) {
                *c -= 1;
                if *c == 0 && !xfers[v].udefs.contains(&u) {
                    live_ur.remove(&u);
                }
            }
        }
        // Dead defs (never read in block and not in live_out) retire immediately after peak check.
        for &r in &xfers[v].rdefs {
            if rem_r.get(&r).copied().unwrap_or(0) == 0 {
                live_r.remove(&r);
            }
        }
        for &u in &xfers[v].udefs {
            if rem_ur.get(&u).copied().unwrap_or(0) == 0 {
                live_ur.remove(&u);
            }
        }
    }
    (peak_r, peak_ur)
}

fn verify_tier2_perm(dag: &Tier2BlockDag, perm: &[usize]) -> Result<()> {
    if perm.len() != dag.m {
        bail!("tier2: permutation length {} != block length {}", perm.len(), dag.m);
    }
    let mut pos = vec![usize::MAX; dag.m];
    for (k, &old) in perm.iter().enumerate() {
        if old >= dag.m || pos[old] != usize::MAX {
            bail!("tier2: invalid permutation entry {old}");
        }
        pos[old] = k;
    }
    for &(a, b) in &dag.edges {
        if pos[a] >= pos[b] {
            bail!("tier2: inverted dependency edge {a} -> {b}");
        }
    }
    Ok(())
}

struct Tier2PressureCap<'a> {
    live_out_r: &'a BTreeSet<u8>,
    live_out_ur: &'a BTreeSet<u8>,
    cap_r: usize,
    cap_ur: usize,
}

/// Schedule one SM120 Tier-2 basic block with latency + resource + hard
/// Memory-hierarchy load tier for Tier-2 v2 load-hoisting priority (`A105`):
/// - `2`: DRAM loads (`LDG`, `LD`, `LDGSTS`) — highest priority, must never sink onto waits.
/// - `1`: SMEM loads (`LDS`, `LDSM`) — stay hoisted above short ALU chains while letting
///   zero-bubble independent ALU pack into the 4-cycle `mem` spacing slot.
/// - `0`: all other instructions.
fn tier2_load_tier(ins: &Instruction) -> u8 {
    match ins.opcode.as_str() {
        "LDG" | "LD" | "LDGSTS" => 2,
        "LDS" | "LDSM" => 1,
        _ => 0,
    }
}

/// Simulate `order` under target latency + resource spacing + `anti_pairing` serialization
/// and return `(span, issue_times)`.
fn simulate_tier2_times(
    order: &[usize],
    block: &[Instruction],
    dag: &Tier2BlockDag,
    dep_table: &crate::dep_stall::DepLatTable,
    hints: &Tier2CostHints,
) -> (u64, Vec<u64>) {
    let m = dag.m;
    if m == 0 {
        return (0, Vec::new());
    }
    let mut issue_t = vec![0u64; m];
    let mut res_holder: HashMap<usize, (usize, u64)> = HashMap::new();
    let mut cur_t: u64 = 0;
    let mut prev_v: Option<usize> = None;
    for (pos, &v) in order.iter().enumerate() {
        let anti_pen = prev_v
            .map(|pv| hints.anti_pair_penalty_cy(&block[pv], &block[v]))
            .unwrap_or(0);
        let mut t = if pos == 0 { 0 } else { cur_t + 1 + anti_pen };
        for &p in &dag.pred[v] {
            let lat = dag.stall_lat.get(&(p, v)).copied().unwrap_or(1) as u64;
            t = t.max(issue_t[p] + lat);
        }
        for &ri in &dag.res_uses[v] {
            if let Some(&(holder, ht)) = res_holder.get(&ri) {
                let sp = dep_table.resource_spacing_between(&block[holder], &block[v], ri) as u64;
                t = t.max(ht + sp.max(1));
            }
        }
        issue_t[v] = t;
        cur_t = t;
        prev_v = Some(v);
        for &ri in &dag.res_defs[v] {
            res_holder.insert(ri, (v, t));
        }
    }
    (cur_t + 1, issue_t)
}

/// Per-block Tier-2 v2 load-hiding & issue-cycle regression guard (`A105`):
/// - DRAM loads (`LDG`/`LD`/`LDGSTS`):
///   1. Average issue cycle never slips (`dram_t_new <= dram_t_orig`);
///   2. Relative position within the block never sinks (`dram_t_new * orig_span <= dram_t_orig * new_span`),
///      except when already issuing at full hardware `mem`-spacing speed from `t = 0`
///      (`dram_t_new <= 4 * dram_cnt * (dram_cnt - 1) / 2 + 4 * dram_cnt`);
///   3. In-block `DRAM -> consumer` hiding never collapses below `80 %` of its relative original
///      hiding shadow (`inblk_new * orig_span * 10 >= inblk_orig * new_span * 8`).
/// - SMEM loads (`LDS`/`LDSM`): average issue cycle must not slip by more than 4 cycles
///   (`smem_t_new <= smem_t_orig + 4 * smem_cnt`).
fn tier2_load_hoist_ok(
    block: &[Instruction],
    dag: &Tier2BlockDag,
    orig_span: u64,
    orig_t: &[u64],
    new_span: u64,
    new_t: &[u64],
) -> bool {
    let mut dram_cnt = 0u64;
    let mut dram_t_orig = 0u64;
    let mut dram_t_new = 0u64;
    let mut dram_inblk_orig = 0u64;
    let mut dram_inblk_new = 0u64;
    let mut smem_t_orig = 0u64;
    let mut smem_t_new = 0u64;
    let mut smem_cnt = 0u64;

    for (v, ins) in block.iter().enumerate() {
        match tier2_load_tier(ins) {
            2 => {
                dram_cnt += 1;
                dram_t_orig += orig_t[v];
                dram_t_new += new_t[v];
                let cons_orig = dag.succ[v]
                    .iter()
                    .filter(|&&s| dag.prio_lat.get(&(v, s)).copied().unwrap_or(1.0) >= 20.0)
                    .map(|&s| orig_t[s])
                    .min();
                let cons_new = dag.succ[v]
                    .iter()
                    .filter(|&&s| dag.prio_lat.get(&(v, s)).copied().unwrap_or(1.0) >= 20.0)
                    .map(|&s| new_t[s])
                    .min();
                if let (Some(co), Some(cn)) = (cons_orig, cons_new) {
                    dram_inblk_orig += co.saturating_sub(orig_t[v]);
                    dram_inblk_new += cn.saturating_sub(new_t[v]);
                }
            }
            1 => {
                smem_t_orig += orig_t[v];
                smem_t_new += new_t[v];
                smem_cnt += 1;
            }
            _ => {}
        }
    }
    let hw_min_dram_t = 2 * dram_cnt * dram_cnt.saturating_sub(1) + 4 * dram_cnt;
    let dram_rel_ok = dram_t_new <= hw_min_dram_t
        || (dram_t_new as u128) * (orig_span as u128) <= (dram_t_orig as u128) * (new_span as u128);
    let dram_inblk_ok = dram_inblk_orig == 0
        || (dram_inblk_new as u128) * (orig_span as u128) * 10
            >= (dram_inblk_orig as u128) * (new_span as u128) * 8;
    dram_t_new <= dram_t_orig
        && dram_rel_ok
        && dram_inblk_ok
        && smem_t_new <= smem_t_orig + 4 * smem_cnt
}

/// Schedule one unfrozen basic block using SM120 Tier-2 v2 load-hoisting list scheduling
/// (critical-path height with slack-adjusted `height - 4.0 * bubble` priority, SM120 pipe
/// switching, and a hard register-pressure ceiling `<= (orig_peak_r, orig_peak_ur)`).
fn schedule_tier2_block(
    block: &[Instruction],
    xfers: &[Tier2Xfer],
    dag: &Tier2BlockDag,
    dep_table: &crate::dep_stall::DepLatTable,
    hints: &Tier2CostHints,
    cap: &Tier2PressureCap<'_>,
) -> Vec<usize> {
    let (live_out_r, live_out_ur, cap_r, cap_ur) =
        (cap.live_out_r, cap.live_out_ur, cap.cap_r, cap.cap_ur);
    let m = dag.m;
    if m <= 1 {
        return (0..m).collect();
    }

    // Critical-path height (reverse topological order; edges always satisfy a < b).
    let mut height = vec![1.0f64; m];
    for v in (0..m).rev() {
        let mut h = 0.0f64;
        for &s in &dag.succ[v] {
            let w = dag.prio_lat.get(&(v, s)).copied().unwrap_or(1.0);
            h = h.max(height[s] + w);
        }
        let base = if dag.is_var_prod[v] {
            hints.var_hide_cy(&block[v])
        } else {
            1.0
        };
        height[v] = base.max(h + 1.0);
    }

    // Exact dynamic register-pressure tracking initialized from original live-in set.
    let mut rem_r: HashMap<u8, usize> = HashMap::new();
    let mut rem_ur: HashMap<u8, usize> = HashMap::new();
    for &r in live_out_r {
        *rem_r.entry(r).or_insert(0) += 1;
    }
    for &u in live_out_ur {
        *rem_ur.entry(u).or_insert(0) += 1;
    }
    for x in xfers {
        for &r in &x.ruses {
            *rem_r.entry(r).or_insert(0) += 1;
        }
        for &u in &x.uuses {
            *rem_ur.entry(u).or_insert(0) += 1;
        }
    }
    let mut live_r: BTreeSet<u8> = live_out_r.clone();
    let mut live_ur: BTreeSet<u8> = live_out_ur.clone();
    let mut killed_r: BTreeSet<u8> = BTreeSet::new();
    let mut killed_ur: BTreeSet<u8> = BTreeSet::new();
    for x in xfers {
        for &r in &x.ruses {
            if !killed_r.contains(&r) {
                live_r.insert(r);
            }
        }
        for &u in &x.uuses {
            if !killed_ur.contains(&u) {
                live_ur.insert(u);
            }
        }
        if !x.guarded {
            for &r in &x.rdefs {
                killed_r.insert(r);
            }
            for &u in &x.udefs {
                killed_ur.insert(u);
            }
        }
    }

    let mut indeg: Vec<usize> = dag.pred.iter().map(Vec::len).collect();
    let mut ready: Vec<usize> = (0..m).filter(|&i| indeg[i] == 0).collect();
    let mut issue_t = vec![0u64; m];
    let mut issue_step = vec![0usize; m];
    let mut dep_ready = vec![0u64; m];
    // Soft hiding-target clock for consumers of variable-latency loads (`LDG`/`LDS`/`LDSM`):
    // consumers stay deferred behind independent work while `t < var_hide_ready[v]` so
    // Tier-2 v2 never collapses load->consumer shadow onto the load itself!
    let mut var_hide_ready = vec![0u64; m];
    let mut res_holder: HashMap<usize, (usize, u64)> = HashMap::new();
    let mut order = Vec::with_capacity(m);
    let mut cur_t: u64 = 0;
    let mut prev_pipe: Option<&str> = None;
    let mut prev_ins: Option<usize> = None;
    let mut last_mma_step: Option<usize> = None;
    let is_sm103a = dep_table.arch == "sm_103a";
    let has_anti = !hints.anti_pairing.is_empty();
    let use_energy_hints = crate::sched_config::energy_hints_enabled();

    for step in 0..m {
        let base_t = if step == 0 { 0 } else { cur_t + 1 };

        // True when scheduling `v` at `step` would force a NOP pad because the
        // SM120 4-bit stall field (max S15) cannot span the required distance
        // across `step - p_step` slots (e.g. adjacent MMA->MMA needs 16 > 15,
        // or adjacent MMA->reader needs 28/29 > 15).
        let needs_pad = |v: usize| -> bool {
            if tier2_is_warp_mma(&block[v])
                && last_mma_step.is_some_and(|ms| 15 * (step - ms) < 16)
            {
                return true;
            }
            for &p in &dag.pred[v] {
                let lat = dag.stall_lat.get(&(p, v)).copied().unwrap_or(1) as usize;
                if lat > 15 && 15 * (step - issue_step[p]) < lat {
                    return true;
                }
            }
            false
        };

        let eval_candidate = |v: usize| -> (bool, u64, usize, usize, isize) {
            let mut t = base_t.max(dep_ready[v]);
            for &ri in &dag.res_uses[v] {
                if let Some(&(holder, ht)) = res_holder.get(&ri) {
                    let sp =
                        dep_table.resource_spacing_between(&block[holder], &block[v], ri) as u64;
                    t = t.max(ht + sp.max(1));
                }
            }
            let new_r = xfers[v].rdefs.iter().filter(|r| !live_r.contains(r)).count();
            let new_ur = xfers[v]
                .udefs
                .iter()
                .filter(|u| !live_ur.contains(u))
                .count();
            let peak_r = live_r.len() + new_r;
            let peak_ur = live_ur.len() + new_ur;
            let killed_r_cnt = xfers[v]
                .ruses
                .iter()
                .filter(|r| {
                    rem_r.get(r).copied().unwrap_or(0) == 1 && !xfers[v].rdefs.contains(r)
                })
                .count();
            let delta = new_r as isize - killed_r_cnt as isize;
            (needs_pad(v), t - base_t, peak_r, peak_ur, delta)
        };

        // Prefer pressure-safe candidates (strictly <= cap_r and cap_ur),
        // strictly preferring candidates that never force a NOP pad.
        let mut safe_pool: Vec<(usize, bool, u64, isize)> = Vec::new();
        let mut fallback_pool: Vec<(usize, bool, u64, usize, isize)> = Vec::new();
        for &v in &ready {
            let (pad, bubble, pr, pur, delta) = eval_candidate(v);
            if pr <= cap_r && pur <= cap_ur {
                safe_pool.push((v, pad, bubble, delta));
            } else {
                fallback_pool.push((
                    v,
                    pad,
                    bubble,
                    pr.saturating_sub(cap_r) + pur.saturating_sub(cap_ur),
                    delta,
                ));
            }
        }

        let chosen = if !safe_pool.is_empty() {
            // Tier-2 v2 load-hoisting comparator (`A105`):
            //  * Never pull a consumer of an in-flight variable-latency load (`base_t + bubble < var_hide_ready[v]`)
            //    ahead of independent work whose loads are already hidden!
            //  0: ready (`bubble == 0`) DRAM load or its address-calc producer (`height >= 299.0`);
            //  1: ready (`bubble == 0`) pressure-neutral/shrinking (`delta <= 0`) op that packs
            //     into `mem`/ALU stall shadows for free without stealing DRAM load registers;
            //  2: DRAM load (`tier >= 2`) waiting only on standard `mem` spacing (`bubble <= 4`),
            //     kept ahead of pressure-growing ALU so it is never evicted from `safe_pool`;
            //  3: other ready (`bubble == 0`) ops (with `LDS`/`LDSM` `height >= 48` beating short ALU);
            //  4: stalled non-DRAM ops ordered by `bubble` then descending `height`.
            let prio_band = |v: usize, bubble: u64, delta: isize| -> u8 {
                if height[v] >= 299.0 && bubble == 0 {
                    0
                } else if bubble == 0 && delta <= 0 {
                    1
                } else if tier2_load_tier(&block[v]) >= 2 && bubble <= 4 {
                    2
                } else if bubble == 0 {
                    3
                } else {
                    4
                }
            };
            safe_pool.sort_by(|&(a, pa, ba, da), &(b, pb, bb, db)| {
                let unhid_a = base_t + ba < var_hide_ready[a];
                let unhid_b = base_t + bb < var_hide_ready[b];
                let rem_a = var_hide_ready[a].saturating_sub(base_t + ba);
                let rem_b = var_hide_ready[b].saturating_sub(base_t + bb);
                let anti_a = has_anti && prev_ins.is_some_and(|pi| hints.is_anti_paired(&block[pi], &block[a]));
                let anti_b = has_anti && prev_ins.is_some_and(|pi| hints.is_anti_paired(&block[pi], &block[b]));
                let mufu_a = is_sm103a && prev_ins.is_some_and(|pi| block[pi].opcode == "MUFU") && block[a].opcode == "MUFU";
                let mufu_b = is_sm103a && prev_ins.is_some_and(|pi| block[pi].opcode == "MUFU") && block[b].opcode == "MUFU";
                let bda = prio_band(a, ba, da);
                let bdb = prio_band(b, bb, db);
                pa.cmp(&pb)
                    .then_with(|| unhid_a.cmp(&unhid_b))
                    .then_with(|| rem_a.cmp(&rem_b))
                    .then_with(|| anti_a.cmp(&anti_b))
                    .then_with(|| mufu_a.cmp(&mufu_b))
                    .then_with(|| bda.cmp(&bdb))
                    .then_with(|| ba.cmp(&bb))
                    .then_with(|| {
                        height[b]
                            .partial_cmp(&height[a])
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .then_with(|| tier2_load_tier(&block[b]).cmp(&tier2_load_tier(&block[a])))
                    .then_with(|| dag.is_var_prod[b].cmp(&dag.is_var_prod[a]))
                    .then_with(|| {
                        let ova = prev_pipe
                            .map(|p| hints.pipe_pair_overlap(p, hints.pipe_of(&block[a])))
                            .unwrap_or(0.0);
                        let ovb = prev_pipe
                            .map(|p| hints.pipe_pair_overlap(p, hints.pipe_of(&block[b])))
                            .unwrap_or(0.0);
                        ovb.partial_cmp(&ova).unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .then_with(|| da.cmp(&db))
                    .then_with(|| {
                        if use_energy_hints {
                            let ea = hints.energy_hint_pj(&block[a]).unwrap_or(f64::INFINITY);
                            let eb = hints.energy_hint_pj(&block[b]).unwrap_or(f64::INFINITY);
                            ea.partial_cmp(&eb).unwrap_or(std::cmp::Ordering::Equal)
                        } else {
                            std::cmp::Ordering::Equal
                        }
                    })
                    .then_with(|| a.cmp(&b))
            });
            safe_pool[0].0
        } else {
            fallback_pool.sort_by(|&(a, pa, ba, oa, da), &(b, pb, bb, ob, db)| {
                let eff_a = height[a] - 4.0 * (ba as f64);
                let eff_b = height[b] - 4.0 * (bb as f64);
                pa.cmp(&pb)
                    .then_with(|| oa.cmp(&ob))
                    .then_with(|| da.cmp(&db))
                    .then_with(|| {
                        eff_b
                            .partial_cmp(&eff_a)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .then_with(|| ba.cmp(&bb))
                    .then_with(|| a.cmp(&b))
            });
            fallback_pool[0].0
        };

        let (_, bubble, _, _, _) = eval_candidate(chosen);
        let t = base_t + bubble;
        ready.retain(|&x| x != chosen);
        issue_t[chosen] = t;
        issue_step[chosen] = step;
        if tier2_is_warp_mma(&block[chosen]) {
            last_mma_step = Some(step);
        }
        cur_t = t;
        prev_pipe = Some(hints.pipe_of(&block[chosen]));
        prev_ins = Some(chosen);
        order.push(chosen);

        // Update resource holders.
        for &ri in &dag.res_defs[chosen] {
            res_holder.insert(ri, (chosen, t));
        }

        // Update live sets & remaining use counts.
        for &r in &xfers[chosen].rdefs {
            live_r.insert(r);
        }
        for &u in &xfers[chosen].udefs {
            live_ur.insert(u);
        }
        for &r in &xfers[chosen].ruses {
            if let Some(c) = rem_r.get_mut(&r) {
                *c -= 1;
                if *c == 0 && !xfers[chosen].rdefs.contains(&r) {
                    live_r.remove(&r);
                }
            }
        }
        for &u in &xfers[chosen].uuses {
            if let Some(c) = rem_ur.get_mut(&u) {
                *c -= 1;
                if *c == 0 && !xfers[chosen].udefs.contains(&u) {
                    live_ur.remove(&u);
                }
            }
        }
        for &r in &xfers[chosen].rdefs {
            if rem_r.get(&r).copied().unwrap_or(0) == 0 {
                live_r.remove(&r);
            }
        }
        for &u in &xfers[chosen].udefs {
            if rem_ur.get(&u).copied().unwrap_or(0) == 0 {
                live_ur.remove(&u);
            }
        }

        // Release successors.
        for &s in &dag.succ[chosen] {
            let lat = dag.stall_lat.get(&(chosen, s)).copied().unwrap_or(1) as u64;
            dep_ready[s] = dep_ready[s].max(t + lat);
            if dag.is_var_prod[chosen] {
                let prio = dag.prio_lat.get(&(chosen, s)).copied().unwrap_or(1.0);
                if prio >= 16.0 {
                    var_hide_ready[s] = var_hide_ready[s].max(t + prio as u64);
                }
            }
            indeg[s] -= 1;
            if indeg[s] == 0 {
                ready.push(s);
            }
        }
    }

    order
}

/// Count pairs in `order` whose required stall distance exceeds `15 * slot_gap`
/// (which would force `CUBIT_MMA_PTXAS` / `dep_stall` to insert a `NOP` pad).
fn count_tier2_pad_hazards(order: &[usize], block: &[Instruction], dag: &Tier2BlockDag) -> usize {
    let mut pos = vec![0usize; dag.m];
    for (k, &v) in order.iter().enumerate() {
        pos[v] = k;
    }
    let mut hazards = 0usize;
    for (&(a, b), &lat) in &dag.stall_lat {
        if lat > 15 && pos[b] > pos[a] && 15 * (pos[b] - pos[a]) < lat as usize {
            hazards += 1;
        }
    }
    let mut prev_mma_pos: Option<usize> = None;
    for (k, &v) in order.iter().enumerate() {
        if tier2_is_warp_mma(&block[v]) {
            if let Some(p) = prev_mma_pos {
                if 15 * (k - p) < 16 {
                    hazards += 1;
                }
            }
            prev_mma_pos = Some(k);
        }
    }
    hazards
}

/// `CR16-A1..A4` (`sm_103a`-only) per-block acceptance guards for Tier-2 intra-block
/// reordering (`A112`): returns `(accepted, strictly_reduced_anti_pairing)`.
/// Never invoked on `sm_120`, preserving 100% SM120 byte-identity.
fn sm103a_tier2_guards_ok(
    insns: &[Instruction],
    s: usize,
    e: usize,
    block: &[Instruction],
    new_order: &[usize],
    hints: &Tier2CostHints,
) -> (bool, bool) {
    let m = block.len();
    let count_anti = |ord: Option<&[usize]>| -> usize {
        let mut cnt = 0usize;
        let get = |idx: usize| -> &Instruction {
            match ord {
                Some(o) => &block[o[idx]],
                None => &block[idx],
            }
        };
        if s > 0 && m > 0 && hints.is_anti_paired(&insns[s - 1], get(0)) {
            cnt += 1;
        }
        for k in 0..m.saturating_sub(1) {
            if hints.is_anti_paired(get(k), get(k + 1)) {
                cnt += 1;
            }
        }
        if e < insns.len() && m > 0 && hints.is_anti_paired(get(m - 1), &insns[e]) {
            cnt += 1;
        }
        cnt
    };
    let anti_before = count_anti(None);
    let anti_after = count_anti(Some(new_order));
    // CR16-A1: zero new d=1 anti-pairing collisions (including both block boundaries).
    if anti_after > anti_before {
        return (false, false);
    }

    // CR16-A2: MUFU XU-pipe anti-clumping (`mufu_adj_after <= mufu_adj_before + 1`).
    let mufu_adj_before = (0..m.saturating_sub(1))
        .filter(|&k| block[k].opcode == "MUFU" && block[k + 1].opcode == "MUFU")
        .count();
    let mufu_adj_after = (0..m.saturating_sub(1))
        .filter(|&k| block[new_order[k]].opcode == "MUFU" && block[new_order[k + 1]].opcode == "MUFU")
        .count();
    if mufu_adj_after > mufu_adj_before + 1 {
        return (false, false);
    }

    // CR16-A3: LDL spill-burst load-hoist protection (`ldl_cnt >= 8 && !has_prmt`).
    let ldl_cnt = block.iter().filter(|x| x.opcode == "LDL").count();
    let has_prmt = block.iter().any(|x| x.opcode == "PRMT");
    if ldl_cnt >= 8 && !has_prmt {
        let ldl_pos_before: usize = block
            .iter()
            .enumerate()
            .filter(|(_, x)| x.opcode == "LDL")
            .map(|(p, _)| p)
            .sum();
        let ldl_pos_after: usize = new_order
            .iter()
            .enumerate()
            .filter(|(_, &old)| block[old].opcode == "LDL")
            .map(|(p, _)| p)
            .sum();
        if ldl_pos_after > ldl_pos_before {
            return (false, false);
        }
    }

    // CR16-A4: 0.5-IPC FP2 stream & `.reuse` protection — skip blocks containing
    // FADD2/FMUL2/FFMA2 unless an existing d=1 anti-pairing collision is strictly reduced.
    let has_fp2 = block
        .iter()
        .any(|x| matches!(x.opcode.as_str(), "FADD2" | "FMUL2" | "FFMA2"));
    if has_fp2 && anti_after >= anti_before {
        return (false, false);
    }

    (true, anti_after < anti_before)
}

/// Opt-in SM120 Tier-2 intra-block list scheduling pass for `cubit asm`
/// (`CUBIT_SCHED_TIER2=1` / `CUBIT_SCHED2_REORDER=1`).
///
/// Reorders instructions strictly inside unfrozen basic blocks bounded by
/// labels, CFG join targets, and anchor instructions (branches, barriers,
/// async/sync ops, `@!PT` pads). Unpins `Scoreboard` barrier-producing ops
/// because `scheduling_pass::schedule`, `reallocate_barriers`, `dep_stall`,
/// `sync_class::hold_operands`, and `stall_lower` run immediately after.
/// Enforces full RAW/WAR/WAW + space-partitioned memory aliasing + MMA program
/// order + hard register-pressure ceiling (`0` spills), and clears stale `.reuse`
/// bits on instructions inside moved blocks.
pub fn reorder_unfrozen_blocks(
    insns: &mut [Instruction],
    labels: &BTreeMap<u32, Vec<String>>,
    pinned_addrs: &BTreeSet<u32>,
    table: &IsaTable,
    dep_table: &crate::dep_stall::DepLatTable,
    hints: &Tier2CostHints,
) -> Result<Tier2Summary> {
    let n = insns.len();
    if n < 2 {
        return Ok(Tier2Summary::default());
    }

    let xfers: Vec<Tier2Xfer> = insns.iter().map(tier2_xfer).collect();
    let (live_out_r, live_out_ur) = compute_tier2_liveness(insns, &xfers);

    // Collect all basic-block boundary indices (explicit label addrs + non-fallthrough CFG targets).
    let mut block_starts: BTreeSet<usize> = BTreeSet::new();
    let addr_to_idx: HashMap<u32, usize> = insns
        .iter()
        .enumerate()
        .map(|(i, ins)| (ins.addr, i))
        .collect();
    for &addr in labels.keys() {
        if let Some(&idx) = addr_to_idx.get(&addr) {
            block_starts.insert(idx);
        }
    }
    let flow = crate::cfg_flow::Cfg::build(insns);
    for (i, succs) in flow.succ.iter().enumerate() {
        for &s in succs {
            if s < n && s != i + 1 {
                block_starts.insert(s);
            }
        }
    }

    // Hard-anchor every instruction blind to `DEP_VERIFY` (`LOP3.LUT P*`, `UISETP UP*`,
    // split-producer `IADD.64` / `.64` addr operands, `BRA.DIV`/`BRX`/`JMX`) alongside
    // `tier2_is_anchor()`'s fail-closed `reg_liveness`/`pred_liveness` checks (`A105`).
    let blind_set: BTreeSet<usize> = crate::dep_stall::blind_spots(insns)
        .into_iter()
        .map(|(i, _)| i)
        .collect();

    // Partition into maximal movable runs [s, e) not crossing anchors, blind ops, hand_sched, or block starts.
    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut cur_s: Option<usize> = None;
    for (i, ins) in insns.iter().enumerate() {
        let is_start = block_starts.contains(&i);
        let anchored = ins.hand_sched
            || pinned_addrs.contains(&ins.addr)
            || blind_set.contains(&i)
            || tier2_is_anchor(ins, table);
        if is_start {
            if let Some(s) = cur_s.take() {
                if i - s >= 2 {
                    runs.push((s, i));
                }
            }
        }
        if anchored {
            if let Some(s) = cur_s.take() {
                if i - s >= 2 {
                    runs.push((s, i));
                }
            }
        } else if cur_s.is_none() {
            cur_s = Some(i);
        }
    }
    if let Some(s) = cur_s {
        if n - s >= 2 {
            runs.push((s, n));
        }
    }

    // Pre-compute kernel-wide peak live R / UR across all movable blocks so
    // non-peak blocks can hoist wide loads (e.g. LDS.128 = 4 regs) up to the
    // kernel's existing register ceiling without ever increasing kernel peak
    // pressure (strict 0-spill / 0-occupancy-loss invariant).
    let mut kernel_peak_r = 0usize;
    let mut kernel_peak_ur = 0usize;
    for &(s, e) in &runs {
        let orig_order: Vec<usize> = (0..(e - s)).collect();
        let (pr, pur) = block_pressure(
            &orig_order,
            &xfers[s..e],
            &live_out_r[e - 1],
            &live_out_ur[e - 1],
        );
        kernel_peak_r = kernel_peak_r.max(pr);
        kernel_peak_ur = kernel_peak_ur.max(pur);
    }

    let mut summary = Tier2Summary::default();
    for (s, e) in runs {
        let m = e - s;
        summary.blocks_considered += 1;
        let block = &insns[s..e];
        let b_xfers = &xfers[s..e];
        let lo_r = &live_out_r[e - 1];
        let lo_ur = &live_out_ur[e - 1];

        let dag = build_tier2_block_dag(block, b_xfers, dep_table, hints);
        let orig_order: Vec<usize> = (0..m).collect();
        let (orig_span, orig_t) = simulate_tier2_times(&orig_order, block, &dag, dep_table, hints);
        let (orig_pr, orig_pur) = block_pressure(&orig_order, b_xfers, lo_r, lo_ur);

        summary.span_before += orig_span;
        summary.peak_r_before = summary.peak_r_before.max(orig_pr);
        summary.peak_ur_before = summary.peak_ur_before.max(orig_pur);

        let block_cap_r = (orig_pr + 4).min(kernel_peak_r.max(orig_pr));
        let block_cap_ur = (orig_pur + 2).min(kernel_peak_ur.max(orig_pur));
        let cap = Tier2PressureCap {
            live_out_r: lo_r,
            live_out_ur: lo_ur,
            cap_r: block_cap_r,
            cap_ur: block_cap_ur,
        };
        let new_order = schedule_tier2_block(block, b_xfers, &dag, dep_table, hints, &cap);
        verify_tier2_perm(&dag, &new_order)?;
        let (new_span, new_t) = simulate_tier2_times(&new_order, block, &dag, dep_table, hints);
        let (new_pr, new_pur) = block_pressure(&new_order, b_xfers, lo_r, lo_ur);

        let orig_pads = count_tier2_pad_hazards(&orig_order, block, &dag);
        let new_pads = count_tier2_pad_hazards(&new_order, block, &dag);
        // Never leave fewer than 2 slots after the last MMA if the original block had >= 2
        // (2 * S15 = 30 >= 29 covers cross-block MMA spacing & accumulate without NOP pads).
        let orig_last_mma = orig_order
            .iter()
            .rposition(|&v| tier2_is_warp_mma(&block[v]));
        let new_last_mma = new_order
            .iter()
            .rposition(|&v| tier2_is_warp_mma(&block[v]));
        let mma_tail_ok = match (orig_last_mma, new_last_mma) {
            (Some(o), Some(nw)) => nw <= o || (m - 1 - nw) >= 2,
            _ => true,
        };

        // Strict improvement (or strictly reduced sm_103a d=1 anti-pairing collision at non-worse span),
        // zero new pad hazards, load-hoisting invariant, sm_103a CR16-A1..A4 guards, and 0-spill ceiling.
        // On sm_103a, also price cross-boundary fixed-latency edges into `insns[e]` (e.g. `ULEA -> SYNCS`
        // L=9 on live-out `UR30` at block exit) so intra-block reordering never demotes a live-out
        // producer into a net-worse stall at the block boundary.
        let mut exit_edges: Vec<(usize, u64)> = Vec::new();
        if dep_table.arch == "sm_103a" && e < insns.len() {
            let ex = &xfers[e];
            let mut collect_dom = |get_defs: fn(&Tier2Xfer) -> &BTreeSet<u8>,
                                   uses_e: &BTreeSet<u8>,
                                   key_base: u16| {
                if uses_e.is_empty() {
                    return;
                }
                let mut last_defs: HashMap<u8, Vec<usize>> = HashMap::new();
                for (i, bx) in b_xfers.iter().enumerate() {
                    for &r in get_defs(bx) {
                        if bx.guarded {
                            last_defs.entry(r).or_default().push(i);
                        } else {
                            last_defs.insert(r, vec![i]);
                        }
                    }
                }
                for &r in uses_e {
                    if let Some(ds) = last_defs.get(&r) {
                        let dk = key_base + r as u16;
                        for &d in ds {
                            if !dag.is_var_prod[d] {
                                let (l, _) = dep_table.latency_at(&block[d], &insns[e], dk, None);
                                if l > 1 {
                                    exit_edges.push((d, l as u64));
                                }
                            }
                        }
                    }
                }
            };
            collect_dom(|x| &x.rdefs, &ex.ruses, 0);
            collect_dom(|x| &x.udefs, &ex.uuses, crate::dep_stall::KEY_UNI);
            collect_dom(|x| &x.pdefs, &ex.puses, crate::dep_stall::KEY_PRED);
            collect_dom(|x| &x.updefs, &ex.upuses, crate::dep_stall::KEY_UPRED);
        }
        let exit_span = |span: u64, times: &[u64]| -> u64 {
            let mut out = span;
            for &(d, lat) in &exit_edges {
                out = out.max(times[d] + lat);
            }
            out
        };
        let orig_exit_span = exit_span(orig_span, &orig_t);
        let new_exit_span = exit_span(new_span, &new_t);

        let (sm103_ok, anti_improved) = if dep_table.arch == "sm_103a" {
            sm103a_tier2_guards_ok(insns, s, e, block, &new_order, hints)
        } else {
            (true, false)
        };
        let span_ok = (new_span < orig_span && new_exit_span <= orig_exit_span)
            || (anti_improved && new_span <= orig_span && new_exit_span <= orig_exit_span);
        if span_ok
            && sm103_ok
            && new_pr <= block_cap_r
            && new_pur <= block_cap_ur
            && new_pads <= orig_pads
            && mma_tail_ok
            && tier2_load_hoist_ok(block, &dag, orig_span, &orig_t, new_span, &new_t)
        {
            let moved_here = new_order
                .iter()
                .enumerate()
                .filter(|&(pos, &old)| pos != old)
                .count();
            if moved_here > 0 {
                let orig_addrs: Vec<u32> = block.iter().map(|ins| ins.addr).collect();
                let mut reordered: Vec<Instruction> = new_order
                    .iter()
                    .enumerate()
                    .map(|(k, &old)| {
                        let mut ins = block[old].clone();
                        ins.addr = orig_addrs[k];
                        // Clear stale `.reuse` flags (and covert `!rsd[122..=124]` reuse residue)
                        // on instructions inside a reordered block.
                        crate::sync_class::drop_reuse(&mut ins);
                        ins
                    })
                    .collect();
                for (dst, src) in insns[s..e].iter_mut().zip(reordered.drain(..)) {
                    *dst = src;
                }
                summary.blocks_reordered += 1;
                summary.moved += moved_here;
                summary.span_after += new_span;
                summary.peak_r_after = summary.peak_r_after.max(new_pr);
                summary.peak_ur_after = summary.peak_ur_after.max(new_pur);
                continue;
            }
        }
        summary.span_after += orig_span;
        summary.peak_r_after = summary.peak_r_after.max(orig_pr);
        summary.peak_ur_after = summary.peak_ur_after.max(orig_pur);
    }

    Ok(summary)
}

/// CLI / library entry point for `cubit sched --mode list2`: opt-in SM120 Tier-2
/// intra-block list scheduling over a SASS text file (unpinning `Scoreboard`,
/// enforcing space-partitioned memory aliasing + hard register-pressure ceiling,
/// and proving every permutation with strict re-parse verification).
pub fn run_file_list2(
    text: &str,
    plan: Option<&SchedPlan>,
    table: &IsaTable,
    dep_table: &crate::dep_stall::DepLatTable,
    cost: &CostModel,
    hints: &Tier2CostHints,
) -> Result<SchedRun> {
    let file = crate::sass_file::parse_sass_file_str_strict(text)
        .context("sched [list2]: strict parse failed")?;
    if let Some(pl) = plan {
        for kname in pl.kernels.keys() {
            if !file.kernels.iter().any(|k| &k.name == kname) {
                bail!("sched [list2]: plan names unknown kernel {kname:?}");
            }
        }
    }
    let scans = scan_body_lines(text);
    if scans.len() != file.kernels.len() {
        bail!("sched [list2]: body-line scan and parser disagree on kernel count");
    }

    let mut perms: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
    let mut edits: Vec<WindowEmit> = Vec::new();
    let mut cleared_reuse: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut reports = Vec::new();

    for (kidx, k) in file.kernels.iter().enumerate() {
        let n = k.instructions.len();
        let (scan_name, scan_lines) = &scans[kidx];
        if scan_name != &k.name {
            bail!(
                "sched [list2]: body-line scan / parser mismatch ({scan_name} vs {})",
                k.name
            );
        }
        let mut inline_labeled: BTreeSet<usize> = BTreeSet::new();
        let mut lone_label_starts: BTreeSet<usize> = BTreeSet::new();
        for l in scan_lines {
            match l {
                BodyLine::Ins(i, true) => {
                    inline_labeled.insert(*i);
                }
                BodyLine::LabelOnly(before) => {
                    lone_label_starts.insert(*before);
                }
                _ => {}
            }
        }

        let xfers: Vec<Tier2Xfer> = k.instructions.iter().map(tier2_xfer).collect();
        let (live_out_r, live_out_ur) = compute_tier2_liveness(&k.instructions, &xfers);
        let blind_set: BTreeSet<usize> = crate::dep_stall::blind_spots(&k.instructions)
            .into_iter()
            .map(|(i, _)| i)
            .collect();
        let flow = crate::cfg_flow::Cfg::build(&k.instructions);
        let mut cfg_targets: BTreeSet<usize> = BTreeSet::new();
        for (i, succs) in flow.succ.iter().enumerate() {
            for &s in succs {
                if s < n && s != i + 1 {
                    cfg_targets.insert(s);
                }
            }
        }

        let ranges: Vec<(usize, usize)> = match plan {
            Some(pl) => match pl.kernels.get(&k.name) {
                Some(kp) => {
                    let mut v = Vec::new();
                    for &(s, e) in &kp.windows {
                        if s >= e || e as usize > n {
                            bail!("sched [list2]: invalid window [{s},{e}) for {}", k.name);
                        }
                        v.push((s as usize, e as usize));
                    }
                    v
                }
                None => Vec::new(),
            },
            None => {
                if n >= 2 {
                    vec![(0, n)]
                } else {
                    Vec::new()
                }
            }
        };

        if !ranges.is_empty() {
            // Fail-closed on frozen [CC] control words / scoreboard waits: `--mode list2`
            // unpins Scoreboard and cannot re-derive [CC] barriers/stalls in place.
            if let Some((idx, ins)) = k.instructions.iter().enumerate().find(|(_, ins)| {
                ins.hand_sched
                    || ins.ctrl.wait_mask != 0
                    || ins.ctrl.write_bar != 7
                    || ins.ctrl.read_bar != 7
            }) {
                bail!(
                    "sched [list2]: kernel {} carries frozen [CC] control words / scoreboard \
                     barriers (first at idx {}: {}); --mode list2 requires unfrozen SASS because \
                     it unpins Scoreboard and cannot re-derive [CC] control words (strip [CC] \
                     prefixes or use `cubit asm` with CUBIT_SCHED_TIER2=1)",
                    k.name,
                    idx,
                    ins.opcode_full
                );
            }
        }

        let mut perm: Vec<u32> = (0..n as u32).collect();
        let mut win_reports = Vec::new();
        let mut credits_defaulted = 0usize;
        for ins in &k.instructions {
            let _ = cost.credit_of(ins, &mut credits_defaulted);
        }

        let mut total_edges = 0usize;
        let mut anchors_count = 0usize;
        let mut peak_r_all = 0usize;
        let mut peak_ur_all = 0usize;

        for (ws, we) in ranges {
            // Split [ws, we) into maximal movable basic-block runs.
            let mut runs: Vec<(usize, usize)> = Vec::new();
            let mut cur_s: Option<usize> = None;
            let mut pin_reasons: BTreeMap<String, usize> = BTreeMap::new();
            let mut movers = 0usize;
            let mut pinned = 0usize;

            for i in ws..we {
                let is_split = lone_label_starts.contains(&i) || cfg_targets.contains(&i);
                if is_split {
                    if let Some(s) = cur_s.take() {
                        if i - s >= 2 {
                            runs.push((s, i));
                        }
                    }
                }
                let ins = &k.instructions[i];
                if inline_labeled.contains(&i) {
                    pinned += 1;
                    *pin_reasons.entry("label".to_string()).or_default() += 1;
                    if let Some(s) = cur_s.take() {
                        if i - s >= 2 {
                            runs.push((s, i));
                        }
                    }
                } else if blind_set.contains(&i) || tier2_is_anchor(ins, table) {
                    pinned += 1;
                    anchors_count += 1;
                    *pin_reasons
                        .entry(if blind_set.contains(&i) { "blind" } else { "anchor" }.to_string())
                        .or_default() += 1;
                    if let Some(s) = cur_s.take() {
                        if i - s >= 2 {
                            runs.push((s, i));
                        }
                    }
                } else {
                    movers += 1;
                    if cur_s.is_none() {
                        cur_s = Some(i);
                    }
                }
            }
            if let Some(s) = cur_s {
                if we - s >= 2 {
                    runs.push((s, we));
                }
            }

            let mut win_peak_r = 0usize;
            let mut win_peak_ur = 0usize;
            for &(s, e) in &runs {
                let orig_order: Vec<usize> = (0..(e - s)).collect();
                let (pr, pur) = block_pressure(
                    &orig_order,
                    &xfers[s..e],
                    &live_out_r[e - 1],
                    &live_out_ur[e - 1],
                );
                win_peak_r = win_peak_r.max(pr);
                win_peak_ur = win_peak_ur.max(pur);
            }

            let mut win_before = 0.0f64;
            let mut win_after = 0.0f64;
            let mut win_moved = 0usize;

            for &(s, e) in &runs {
                let m = e - s;
                let block = &k.instructions[s..e];
                let b_xfers = &xfers[s..e];
                let lo_r = &live_out_r[e - 1];
                let lo_ur = &live_out_ur[e - 1];
                let dag = build_tier2_block_dag(block, b_xfers, dep_table, hints);
                total_edges += dag.edges.len();

                let orig_order: Vec<usize> = (0..m).collect();
                let (orig_span, orig_t) = simulate_tier2_times(&orig_order, block, &dag, dep_table, hints);
                let (orig_pr, orig_pur) = block_pressure(&orig_order, b_xfers, lo_r, lo_ur);

                let block_cap_r = (orig_pr + 4).min(win_peak_r.max(orig_pr));
                let block_cap_ur = (orig_pur + 2).min(win_peak_ur.max(orig_pur));
                let cap = Tier2PressureCap {
                    live_out_r: lo_r,
                    live_out_ur: lo_ur,
                    cap_r: block_cap_r,
                    cap_ur: block_cap_ur,
                };
                let new_order =
                    schedule_tier2_block(block, b_xfers, &dag, dep_table, hints, &cap);
                verify_tier2_perm(&dag, &new_order)?;
                let (new_span, new_t) = simulate_tier2_times(&new_order, block, &dag, dep_table, hints);
                let (new_pr, new_pur) = block_pressure(&new_order, b_xfers, lo_r, lo_ur);

                let orig_pads = count_tier2_pad_hazards(&orig_order, block, &dag);
                let new_pads = count_tier2_pad_hazards(&new_order, block, &dag);
                let orig_last_mma = orig_order
                    .iter()
                    .rposition(|&v| tier2_is_warp_mma(&block[v]));
                let new_last_mma = new_order
                    .iter()
                    .rposition(|&v| tier2_is_warp_mma(&block[v]));
                let mma_tail_ok = match (orig_last_mma, new_last_mma) {
                    (Some(o), Some(nw)) => nw <= o || (m - 1 - nw) >= 2,
                    _ => true,
                };

                let (sm103_ok, anti_improved) = if dep_table.arch == "sm_103a" {
                    sm103a_tier2_guards_ok(&k.instructions, s, e, block, &new_order, hints)
                } else {
                    (true, false)
                };
                let span_ok = new_span < orig_span || (anti_improved && new_span <= orig_span);
                win_before += orig_span as f64;
                if span_ok
                    && sm103_ok
                    && new_pr <= block_cap_r
                    && new_pur <= block_cap_ur
                    && new_pads <= orig_pads
                    && mma_tail_ok
                    && tier2_load_hoist_ok(block, &dag, orig_span, &orig_t, new_span, &new_t)
                {
                    let moved_here = new_order
                        .iter()
                        .enumerate()
                        .filter(|&(p, &o)| p != o)
                        .count();
                    win_after += new_span as f64;
                    win_moved += moved_here;
                    peak_r_all = peak_r_all.max(new_pr);
                    peak_ur_all = peak_ur_all.max(new_pur);
                    if moved_here > 0 {
                        let emit_order: Vec<u32> =
                            new_order.iter().map(|&o| (s + o) as u32).collect();
                        for (off, &oi) in emit_order.iter().enumerate() {
                            perm[s + off] = oi;
                            cleared_reuse.insert((kidx, s + off));
                        }
                        edits.push(WindowEmit {
                            kernel_idx: kidx,
                            start: s as u32,
                            new_order: emit_order,
                        });
                    }
                } else {
                    win_after += orig_span as f64;
                    peak_r_all = peak_r_all.max(orig_pr);
                    peak_ur_all = peak_ur_all.max(orig_pur);
                }
            }

            win_reports.push(WindowSchedReport {
                start: ws as u32,
                end: we as u32,
                movers,
                pinned,
                pin_reasons,
                segments: runs.len(),
                cost_before: win_before,
                cost_after: win_after,
                moved: win_moved,
                replay: false,
            });
        }

        let moved = perm
            .iter()
            .enumerate()
            .filter(|&(p, &o)| o != p as u32)
            .count();
        perms.insert(kidx, perm);

        let n_hand_sched = k.instructions.iter().filter(|i| i.hand_sched).count();
        let n_sb = k
            .instructions
            .iter()
            .filter(|i| i.ctrl.wait_mask != 0 || i.ctrl.write_bar != 7 || i.ctrl.read_bar != 7)
            .count();
        reports.push(KernelSchedReport {
            name: k.name.clone(),
            n_ins: n,
            anchors: anchors_count,
            hand_sched: n_hand_sched,
            scoreboard_bound: n_sb,
            edges_total: total_edges,
            edges_by_class: BTreeMap::new(),
            live_peak_r: peak_r_all,
            live_peak_ur: peak_ur_all,
            moved,
            class_fallback: 0,
            unknown_ops: Vec::new(),
            unknown_classes: Vec::new(),
            windows: win_reports,
            credits_defaulted,
            dep_latency_model: format!("tier2-{}", dep_table.arch),
            dep_class_defaulted: 0,
        });
    }

    let out_text = emit_permuted_splice_impl(text, &edits, true)
        .context("sched [list2]: permuted splice emission failed")?;
    verify_tier2_permute_proof(&file, &out_text, &perms, &cleared_reuse)?;
    Ok(SchedRun {
        file,
        out_text,
        report: SchedRunReport {
            mode: "list2".to_string(),
            kernels: reports,
        },
    })
}

#[cfg(test)]
mod tier2_soundness_tests {
    use super::*;

    fn parse_one(line: &str) -> Instruction {
        let src = format!(".entry t\n    .param u64 io\n    {line} ;\n    EXIT ;\n.endentry\n");
        let f = crate::sass_file::parse_sass_file_str_strict(&src).expect("parse");
        f.kernels[0].instructions[0].clone()
    }

    fn sm120_table() -> IsaTable {
        IsaTable::load(std::path::Path::new("tables/sm120.json.gz")).expect("sm120 table")
    }

    #[test]
    fn f1_tier2_xfer_tracks_lop3_and_ulop3_slot1_defs_without_sync_classes() {
        let lop3 = parse_one("LOP3.LUT P5, R4, R31, 0xff, RZ, 0xc0, !PT");
        let x = tier2_xfer(&lop3);
        assert!(x.rdefs.contains(&4), "LOP3 Pd, Rd must define R4: {x:?}");
        assert!(x.pdefs.contains(&5), "LOP3 Pd, Rd must define P5: {x:?}");
        assert!(x.ruses.contains(&31) && !x.ruses.contains(&4), "R4 is dest-only: {x:?}");

        let ulop3 = parse_one("ULOP3.LUT UP4, UR4, UR31, 0xff, URZ, 0xc0, !UPT");
        let ux = tier2_xfer(&ulop3);
        assert!(ux.udefs.contains(&4), "ULOP3 UPd, URd must define UR4: {ux:?}");
        assert!(ux.updefs.contains(&4), "ULOP3 UPd, URd must define UP4: {ux:?}");
        assert!(ux.uuses.contains(&31) && !ux.uuses.contains(&4), "UR4 is dest-only: {ux:?}");
    }

    #[test]
    fn f3_and_f4_tier2_anchors_ordering_qualifiers_unmodeled_ops_and_unknown_roles() {
        let t = sm120_table();
        let must_anchor = [
            // F3: memory-ordering & scope qualifiers
            "LDG.E.STRONG.GPU R16, desc[UR8][R2.64]",
            "LDG.E.128.STRONG.GPU R16, desc[UR8][R2.64]",
            "STG.E.STRONG.GPU desc[UR8][R2.64], R8",
            "LDG.E.ACQUIRE.GPU R16, desc[UR8][R2.64]",
            "STG.E.RELEASE.GPU desc[UR8][R2.64], R8",
            "LDG.E.VOLATILE R16, desc[UR8][R2.64]",
            "LDG.E.MMIO.GPU R16, desc[UR8][R2.64]",
            "LD.E.STRONG.SYS R16, [R2.64]",
            "ST.E.STRONG.CTA [R2.64], R8",
            // F4: OMMA, LDSM.2, unmodeled memory/sync/async ops, and !rx.known || !px.known
            "OMMA.SF.16864.F32.E0M3.E0M3.E8.4X R12, R32, R40, R12, R48, R50, UR6",
            "LDSM.16.M88.2 R16, [R24]",
            "LDSM.16.MT88.2 R16, [R24]",
            "LDSM.8.MT1616.2 R16, [R24]",
            "LDGMC.E.ADD.F32.RN.STRONG.SYS R4, [R2.64]",
            "UMEMSETS [UR4], UR6, UR8",
            "ACQSHMINIT UR4",
            "UGETNEXTWORKID [UR4], [UR5]",
            "UBLKPF.G [UR4], UR6",
            "UBLKRED.G.S.ADD.S32 [UR4], [UR6], UR8",
            "TCBAR [UR4]",
            "TPCOMMIT",
            "UTCMXQMMA UR4, UR6",
            "UDLCQMMA UR4, UR6",
            "FCHK P0, R5, 448",
            "USEL UR7, UR7, URZ, UP0",
            "UVIMNMX.S32 UR7, UR4, UR7, UPT",
        ];
        for s in must_anchor {
            let ins = parse_one(s);
            assert!(tier2_is_anchor(&ins, &t), "expected `{s}` to be anchored in Tier-2");
        }

        // Exact multi-register spans on OMMA.SF and LDSM.16.M88.2 in tier2_xfer
        let omma = parse_one("OMMA.SF.16864.F32.E0M3.E0M3.E8.4X R12, R32, R40, R12, R48, R50, UR6");
        let ox = tier2_xfer(&omma);
        for r in [12u8, 13, 14, 15] {
            assert!(ox.rdefs.contains(&r), "OMMA D missing R{r}: {ox:?}");
            assert!(ox.ruses.contains(&r), "OMMA C missing R{r}: {ox:?}");
        }
        for r in [32u8, 33, 34, 35, 40, 41, 48, 50] {
            assert!(ox.ruses.contains(&r), "OMMA src missing R{r}: {ox:?}");
        }
        assert!(ox.uuses.contains(&6), "OMMA UR missing UR6: {ox:?}");

        let ldsm2 = parse_one("LDSM.16.M88.2 R16, [R24]");
        let lx = tier2_xfer(&ldsm2);
        assert!(lx.rdefs.contains(&16) && lx.rdefs.contains(&17), "LDSM.2 missing pair: {lx:?}");
        assert!(lx.ruses.contains(&24), "LDSM.2 missing addr: {lx:?}");

        // Explicitly modeled SM120 prod ops remain movable
        for s in [
            "FFMA R4, R4, R6, R4",
            "LDS.128 R16, [R24]",
            "LDSM.16.M88.4 R16, [R24]",
            "LDG.E.128 R16, desc[UR8][R2.64]",
            "QMMA.SF.16832.F32.E4M3.E2M1.E8 R12, R32, R40, R12, R48, R50, UR6",
            "IADD.64 R28, R28, UR4",
            "ULEA UR4, UR5, UR4, 0x18",
            "USHF.L.U32 UR5, UR5, 0x14, URZ",
        ] {
            let ins = parse_one(s);
            assert!(!tier2_is_anchor(&ins, &t), "expected `{s}` to remain movable in Tier-2");
        }
    }

    #[test]
    fn f5_tier2_xfer_and_anchors_cover_f64_ur_fcvt_ldsm_stsm_and_bonus_ops() {
        let t = sm120_table();

        // F5a: 64-bit UR pair reads on DFMA/DADD/DMUL/DSETP/F2F/F2I/I2F
        for s in [
            "DFMA R4, R6, UR4, R4",
            "DFMA R4, R6, R6, UR4",
            "DADD R4, R6, UR4",
            "DMUL R4, R6, UR4",
            "DSETP.LT.AND P0, PT, R6, UR4, PT",
            "F2F.F32.F64 R4, UR4",
            "F2I.F64.TRUNC R4, UR4",
            "F2I.S64.F64.TRUNC R4, UR4",
            "I2F.RM.F64.S64 R4, UR4",
            "I2F.S64 R4, UR4",
        ] {
            let ins = parse_one(s);
            let x = tier2_xfer(&ins);
            assert!(
                x.uuses.contains(&4) && x.uuses.contains(&5),
                "F5a `{s}` must read UR4:UR5: {x:?}"
            );
        }

        // F5b: 64-bit dest & src spans on F2I/I2F/F2F regardless of modifier order
        for (s, expect_r5_def, expect_r7_use) in [
            ("F2I.S64.TRUNC R4, R6", true, false),
            ("F2I.U64.TRUNC R4, R6", true, false),
            ("F2I.S64.F64.TRUNC R4, R6", true, true),
            ("F2I.F64.TRUNC R4, R6", false, true),
            ("I2F.RM.F64.S64 R4, R6", true, true),
            ("I2F.RM.F64 R4, R6", true, false),
            ("I2F.S64 R4, R6", false, true),
            ("F2F.F64.F32 R4, R6", true, false),
            ("F2F.F32.F64 R4, R6", false, true),
            ("F2F.F64.F32 R4, UR4", true, false),
        ] {
            let ins = parse_one(s);
            let x = tier2_xfer(&ins);
            assert_eq!(
                x.rdefs.contains(&5),
                expect_r5_def,
                "F5b `{s}` R5 def mismatch: {x:?}"
            );
            assert_eq!(
                x.ruses.contains(&7),
                expect_r7_use,
                "F5b `{s}` R7 use mismatch: {x:?}"
            );
        }

        // F5c: exact LDSM/STSM multi-reg widths & anchoring outside .16.{M88,MT88} x1/.4
        for (s, expected_regs, is_store, should_anchor) in [
            ("LDSM.16.M88 R16, [R24]", 1u8, false, false),
            ("LDSM.16.M88.4 R16, [R24]", 4, false, false),
            ("LDSM.16.MT88.4 R16, [R24]", 4, false, false),
            ("LDSM.16.M88.2 R16, [R24]", 2, false, true),
            ("LDSM.8.MT1616 R16, [R24]", 2, false, true),
            ("LDSM.8.MT1616.2 R56, [R141+UR18+0x2500]", 4, false, true),
            ("LDSM.16.M816 R16, [R24]", 2, false, true),
            ("LDSM.16.M832 R16, [R24]", 4, false, true),
            ("LDSM.16.MT1616 R16, [R24]", 4, false, true),
            ("LDSM.U4x16P64TO8.M816.2 R66, [R72+0xa000]", 2, false, true),
            ("STSM.16.M88.4 [R24], R16", 4, true, false),
            ("STSM.16.MT168 [R24], R16", 2, true, true),
            ("STSM.16.MT168.2 [R24], R16", 4, true, true),
            ("STSM.8.MT168.4 [R24], R68", 4, true, true),
        ] {
            let ins = parse_one(s);
            assert_eq!(
                tier2_is_anchor(&ins, &t),
                should_anchor,
                "F5c anchor mismatch for `{s}`"
            );
            let x = tier2_xfer(&ins);
            let base = if is_store {
                ins.operands
                    .iter()
                    .find_map(|o| match o {
                        crate::ir::Operand::Reg { num, .. } => Some(*num),
                        _ => None,
                    })
                    .unwrap()
            } else {
                match ins.operands[0] {
                    crate::ir::Operand::Reg { num, .. } => num,
                    _ => unreachable!(),
                }
            };
            let set = if is_store { &x.ruses } else { &x.rdefs };
            for k in 0..expected_regs {
                assert!(
                    set.contains(&(base + k)),
                    "F5c `{s}` missing R{} (expected {expected_regs} regs from R{base}): {x:?}",
                    base + k
                );
            }
        }

        // Bonus audit anchors: IMNMX, sparse HMMA/IMMA, DSETP
        for s in [
            "IMNMX.S64 P0, PT, R4, R6, R8, PT, PT",
            "HMMA.SP.16816.F32 R12, R32, R40, R12, R48, 0x0",
            "IMMA.SP.16832.S8.S8 R12, R32, R40, R12, R48, 0x0",
            "DSETP.LT.AND P0, PT, R6, UR4, PT",
        ] {
            let ins = parse_one(s);
            assert!(tier2_is_anchor(&ins, &t), "bonus `{s}` must be anchored");
        }
    }
}
