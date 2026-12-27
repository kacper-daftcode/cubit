//! Dependency-latency legalisation of a scheduled kernel on its control-flow graph
//! (`CUBIT_SCHED2_LAT`, opt-in; the sm_120 table is `tables/dep_latency_sm120.json`).
//!
//! `CUBIT_SCHED2` charges a fixed-latency producer's latency to the gap in front of its
//! consumer instead of to the producer (ptxas's discipline). Its stage-3 rules had two
//! holes on a kernel with control flow, both visible only on silicon:
//!
//! * the latency was a property of the PRODUCER opcode (plus a blanket margin). On sm_120
//!   it is a property of the PAIR — `IADD3 -> IADD3` 4 but `IADD3 -> IMAD` 5,
//!   `IMAD -> IMAD` 4 but `IMAD -> IADD3` 5, `MOV -> SEL` 5 / 6 by operand, anything
//!   `-> MMA fragment` 7, `MMA -> MMA accumulate` 29 (the pair matrix ptxas schedules by,
//!   mined from the frozen sm_120 census and checked on silicon with `tools/stallfloor/`);
//! * the deficit was computed on the instruction TEXT: the consumer at a branch target or
//!   behind a join was priced with the distance of the fall-through path, so a taken
//!   branch could reach it earlier than the producer's latency;
//!
//! This module is the replacement, run on the FINAL instruction list (after every
//! insertion and after the barrier allocator): a forward dataflow over the control-flow
//! graph gives, at every instruction, the minimum issue distance (sum of stalls) from
//! every reaching definition on ANY path; every pair below its latency is repaired by
//! raising the stall in front of the consumer on the offending edge. Stalls only grow,
//! so the repair converges; a pair that cannot be reached with 15-cycle stalls on the
//! instructions between producer and consumer is reported (the kernel then needs
//! padding) and the assembly fails closed.
//!
//! Besides register / predicate dependencies the table carries ptxas's issue-spacing
//! rules as resources (two MMAs never closer than 16, memory-pipe instructions 4,
//! `LDC` 8, the multiplier 2 / 4, `BAR` -> memory 6) — the same machinery with one
//! pseudo-register per resource.
//!
//! `check` is the read-only form (`CUBIT_DEP_VERIFY=1`, also on `[CC]`-frozen text): the
//! fixed-latency half of the scheduling-legality oracle (invariant 6 of
//! `docs/SCHED_LEGALITY_ORACLE.md`) with the pair table instead of one global floor.

use crate::ir::{Instruction, Operand};
use crate::scheduling_pass as sp;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

pub(crate) const KEY_PRED: u16 = 256; // == scheduling_pass::PRED_KEY
pub(crate) const KEY_UNI: u16 = 300; // uniform registers 300..554 (UR0..UR254)
pub(crate) const KEY_UPRED: u16 = KEY_UNI + sp::UPRED_KEY; // uniform predicates 556..562 (UP0..UP6)
pub(crate) const KEY_RES: u16 = 600; // one pseudo-register per resource
pub(crate) const KEY_BAR: u16 = 700; // the six scoreboards: set by a write / read barrier, used by a wait
/// Pseudo-key for sm_103a structural drain / control-transfer stall floors (`NOP -> USETMAXREG`, `BRX`).
pub(crate) const KEY_DRAIN: u16 = 750;
/// Pseudo-key range (`800..=1054`) for SM120 out-of-order URF WAW tracking when `CUBIT_SYNC_CLASSES=0`
/// (covers `.64` high halves and pred-dest `ULOP3`/`UIMNMX` without altering `sync_classes=0` RAW edges).
pub(crate) const KEY_URF_WAW: u16 = 800;
/// Distances are saturated here: no latency of the table is larger.
pub(crate) const CAP: u8 = 63;
const MAX_STALL: u8 = 15;

const ROLE_STAR: u8 = 0; // "*"
const ROLE_G: u8 = 1; // "g"
const ROLE_GC: u8 = 2; // "gc"
const ROLE_P: u8 = 3; // "p"
const ROLE_R_BASE: u8 = 16; // r<pos>  (0..32)
const ROLE_RH_BASE: u8 = 48; // r<pos>h (0..32)
const ROLE_A_BASE: u8 = 80; // a<pos>  (0..32)
const ROLE_AH_BASE: u8 = 112; // a<pos>h (0..32)
const ROLE_U_BASE: u8 = 144; // u<pos>  (0..32)
const ROLE_CUSTOM_BASE: u8 = 176;
const UNKNOWN_CLASS: u16 = u16::MAX;
const UNKNOWN_ROLE: u8 = u8::MAX;

#[inline]
fn parse_standard_role(s: &str) -> Option<u8> {
    match s {
        "*" => Some(ROLE_STAR),
        "g" => Some(ROLE_G),
        "gc" => Some(ROLE_GC),
        "p" => Some(ROLE_P),
        _ => {
            let b = s.as_bytes();
            if b.len() < 2 {
                return None;
            }
            let (prefix, rest) = (b[0], &s[1..]);
            let (is_high, digits) = if let Some(d) = rest.strip_suffix('h') {
                (true, d)
            } else {
                (false, rest)
            };
            let pos: u8 = digits.parse().ok()?;
            if pos >= 32 {
                return None;
            }
            match (prefix, is_high) {
                (b'r', false) => Some(ROLE_R_BASE + pos),
                (b'r', true) => Some(ROLE_RH_BASE + pos),
                (b'a', false) => Some(ROLE_A_BASE + pos),
                (b'a', true) => Some(ROLE_AH_BASE + pos),
                (b'u', false) => Some(ROLE_U_BASE + pos),
                _ => None,
            }
        }
    }
}

#[inline]
fn role_low(id: u8) -> Option<u8> {
    if (ROLE_RH_BASE..ROLE_RH_BASE + 32).contains(&id)
        || (ROLE_AH_BASE..ROLE_AH_BASE + 32).contains(&id)
    {
        Some(id - 32)
    } else {
        None
    }
}

#[inline]
fn role_plain(id: u8) -> u8 {
    role_low(id).unwrap_or(id)
}

fn role_to_string(id: u8) -> String {
    match id {
        ROLE_STAR => "*".to_string(),
        ROLE_G => "g".to_string(),
        ROLE_GC => "gc".to_string(),
        ROLE_P => "p".to_string(),
        x if (ROLE_R_BASE..ROLE_R_BASE + 32).contains(&x) => format!("r{}", x - ROLE_R_BASE),
        x if (ROLE_RH_BASE..ROLE_RH_BASE + 32).contains(&x) => format!("r{}h", x - ROLE_RH_BASE),
        x if (ROLE_A_BASE..ROLE_A_BASE + 32).contains(&x) => format!("a{}", x - ROLE_A_BASE),
        x if (ROLE_AH_BASE..ROLE_AH_BASE + 32).contains(&x) => format!("a{}h", x - ROLE_AH_BASE),
        x if (ROLE_U_BASE..ROLE_U_BASE + 32).contains(&x) => format!("u{}", x - ROLE_U_BASE),
        _ => "*".to_string(),
    }
}

#[derive(Debug, Clone)]
struct ProducerFormFast {
    producer_id: u16,
    with: Vec<String>,
    without: Vec<String>,
    l: u8,
    except: Vec<(u16, u8)>,
}

#[derive(Debug, Clone, Deserialize)]
struct CellJson {
    producer: String,
    consumer: String,
    role: String,
    #[serde(rename = "L")]
    l: u8,
    /// The cell's silicon note, where a probe measured the pair (kept for `cell_rows`: a row of
    /// `CUBIT_CELL_ROWS` never undercuts such a cell; nothing else reads it).
    #[serde(default)]
    silicon: Option<String>,
}

/// The upper register of a multi-register result, priced apart for the producers named here: the
/// two halves of a 64-bit product are not ready together. Silicon (2026-11-10, `IMAD.WIDE`): the
/// low register is readable from 1-3 issue cycles, the high one from 3-5; ptxas reads the low one
/// from 3 and the high one never closer than 5, or 4 into the multiplier (the census split by
/// result register). `cells` = ptxas's practice for a reader of the upper register where the census
/// is dense; `floor` = the largest floor measured for such a reader (what one without a cell is
/// never charged less than). A table without the section prices both registers with the pair's cell.
#[derive(Debug, Clone, Deserialize)]
struct ResultHighJson {
    producers: Vec<String>,
    floor: u8,
    #[serde(default)]
    cells: Vec<CellJson>,
}

/// The result of a producer FORM, priced apart from its class: the class of the table plus the
/// modifiers the form does NOT carry (`CS2R` without `.32` is the 64-bit form, which writes a
/// register pair; the class `CS2R` alone does not tell it from `CS2R.32`). A consumer that reads
/// such a result in any register or address role is never charged less than `L` -- the larger of
/// it and the pair's cell or default --, except in the (consumer, role) pairs of `except`, which
/// keep their cell or default (a trailing `h` of the role is ignored there, as for the cells).
/// The first entry (2026-11-11): silicon reads the 64-bit `CS2R`'s result right from 6 issue
/// cycles on two card models with one cycle closer wrong in 99 % of the thread-launches -- a floor
/// with no margin, where the table's default is that same 6 --, and ptxas never reads it closer
/// than 7 (the census's 22 140 `CS2R` words): the table prices the form by ptxas's practice. A
/// table without the section prices the form with the pair's cell or the default, as before.
#[derive(Debug, Clone, Deserialize)]
struct ProducerFormJson {
    producer: String,
    #[serde(default)]
    with: Vec<String>,
    #[serde(default)]
    without: Vec<String>,
    #[serde(rename = "L")]
    l: u8,
    #[serde(default)]
    except: Vec<FormExceptJson>,
}

#[derive(Debug, Clone, Deserialize)]
struct FormExceptJson {
    consumer: String,
    role: String,
}

#[derive(Debug, Clone, Deserialize)]
struct DefaultsJson {
    data: u8,
    mma_input: u8,
    guard: u8,
    /// Optional uniform-predicate guard (`@UP`) default (e.g. `10` on sm_103a per K4-L L6-2;
    /// `None` on sm_120, falling back to `guard`).
    #[serde(default)]
    uguard: Option<u8>,
    pred_operand: u8,
    uniform: u8,
    /// Optional domain-typed uniform defaults (sm_103a silicon-certified; `None` on sm_120).
    #[serde(default)]
    uniform_from_umov: Option<u8>,
    #[serde(default)]
    uniform_alu_to_uniform: Option<u8>,
    #[serde(default)]
    uniform_alu_to_vector: Option<u8>,
    #[serde(default)]
    uniform_alu_to_stage0: Option<u8>,
    #[serde(default)]
    r2ur_to_uniform: Option<u8>,
    #[serde(default)]
    r2ur_to_vector: Option<u8>,
    #[serde(default)]
    r2ur_to_stage0: Option<u8>,
}

fn is_uniform_alu_class(c: &str) -> bool {
    matches!(
        c,
        "UIADD3"
            | "UIADD3.X"
            | "ULEA"
            | "ULOP3"
            | "UPRMT"
            | "UIMAD"
            | "USEL"
            | "UISETP"
            | "USHF"
            | "UFLO"
            | "UPOPC"
            | "UBREV"
            | "UIMNMX"
            | "UVIMNMX"
            | "UFADD"
            | "UFHADD"
            | "UFHFMA"
            | "UFMUL"
            | "UFFMA"
            | "UFSEL"
            | "UF2FP"
            | "UFSETP"
            | "UP2UR"
    )
}

fn is_uniform_consumer(cc: &str) -> bool {
    is_uniform_alu_class(cc) || matches!(cc, "UPLOP3")
}

/// SM120 UDP-ALU uniform register writers (~6c URF writeback): retire after `UMOV`
/// (6c WAW clobber into `UMOV`) and ahead of `R2UR` (~10c URF writeback; 4c WAW clobber
/// from `R2UR` into UDP-ALU). Covers `UIMAD.WIDE` (whose `dep_class` is `"UIMAD"`).
fn is_sm120_udp_alu_writer(c: &str) -> bool {
    is_uniform_alu_class(c)
        || matches!(
            c,
            "USGXT"
                | "UBMSK"
                | "UI2FP"
                | "UF2I"
                | "UI2F"
                | "CS2UR"
                | "UCLEA"
                | "UIABS"
                | "UFMNMX"
        )
}

/// SM120 out-of-order URF writeback WAW clobber skew between producer class `pc` and consumer class `cc`.
#[inline]
fn sm120_urf_waw_base(pc: &str, cc: &str) -> u8 {
    if pc == "R2UR" && cc == "UMOV" {
        10
    } else if pc == "R2UR" && is_sm120_udp_alu_writer(cc) {
        4
    } else if is_sm120_udp_alu_writer(pc) && cc == "UMOV" {
        6
    } else {
        0
    }
}

/// Uniform registers (`0..=254`) written by `ins` that `scheduling_pass::dest_regs_plain`
/// omits when `CUBIT_SYNC_CLASSES=0`, needed for SM120 URF WAW completeness:
/// - High half `URd+1` of `.64`/`.S64`/`.U64` uniform writers (`UMOV.64`, `UIADD3.64`, `USEL.64`, etc.)
/// - Slot-1 `URd` of pred-dest `ULOP3.LUT UPd, URd, ...`
/// - `URd` (and `URd+1` for `.S64`/`.U64`) of `UIMNMX UP0, UP1, URd, ...`
fn sm120_extra_urf_waw_defs(ins: &Instruction) -> Vec<u8> {
    let mut extra = Vec::new();
    let op = ins.opcode.as_str();
    if sp::is_store(op)
        || sp::is_control_flow(op)
        || matches!(op, "RED" | "REDG" | "BAR" | "DEPBAR" | "MEMBAR" | "WARPSYNC")
    {
        return extra;
    }
    let has_64 = ins
        .modifiers
        .iter()
        .any(|m| matches!(m.as_str(), ".64" | ".S64" | ".U64"));
    if op == "ULOP3" {
        if let (Some(Operand::UPred { .. }), Some(Operand::UReg { num, is_zero, .. })) =
            (ins.operands.first(), ins.operands.get(1))
        {
            if !*is_zero && *num < 255 {
                extra.push(*num);
            }
        }
    } else if op == "UIMNMX" {
        if let Some(Operand::UReg { num, is_zero, .. }) =
            ins.operands.iter().find(|o| matches!(o, Operand::UReg { .. }))
        {
            if !*is_zero && *num < 255 {
                extra.push(*num);
                if has_64 && *num < 254 {
                    extra.push(*num + 1);
                }
            }
        }
    } else if has_64 {
        if let Some(Operand::UReg { num, is_zero, .. }) = ins.operands.first() {
            if !*is_zero && *num < 254 {
                extra.push(*num + 1);
            }
        }
    }
    extra
}

fn is_stage0_uniform_consumer(cc: &str, role: &str) -> bool {
    matches!(
        cc,
        "LDCU"
            | "STTM"
            | "LDTM"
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
    ) || (matches!(cc, "UTMALDG" | "UTMASTG" | "UTMAPF") && role != "u0")
        || (matches!(cc, "UTCHMMA" | "UTCQMMA" | "UTCIMMA" | "UTCMMA" | "UTCOMMA")
            && matches!(role, "u0" | "u1" | "u3" | "u5"))
}

fn is_stage0_uniform_consumer_role(cc: &str, role: u8) -> bool {
    matches!(
        cc,
        "LDCU"
            | "STTM"
            | "LDTM"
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
    ) || (matches!(cc, "UTMALDG" | "UTMASTG" | "UTMAPF") && role != ROLE_U_BASE)
        || (matches!(cc, "UTCHMMA" | "UTCQMMA" | "UTCIMMA" | "UTCMMA" | "UTCOMMA")
            && (role == ROLE_U_BASE
                || role == ROLE_U_BASE + 1
                || role == ROLE_U_BASE + 3
                || role == ROLE_U_BASE + 5))
}

#[derive(Debug, Clone, Deserialize)]
struct MmaJson {
    classes: Vec<String>,
    to_mma_accumulate: u8,
    to_data: u8,
    /// Minimum issue distance from a warp-cooperative MMA (`QMMA`/`HMMA`/`IMMA`/`DMMA`) to a
    /// non-MMA writer that overwrites one of its destination registers (WAW) without reading it.
    /// SM120 silicon cliff: 21 cyc FAIL / 22 cyc PASS; ptxas schedules 25 cyc across all sites.
    /// Defaults to `to_data` when omitted or 0.
    #[serde(default)]
    to_waw: u8,
}

#[derive(Debug, Clone, Deserialize)]
struct ResourceJson {
    name: String,
    members: Vec<String>,
    #[serde(default)]
    spacing: Option<u8>,
    #[serde(default)]
    spacing_by_first: Option<HashMap<String, u8>>,
    #[serde(default)]
    then: Option<HashMap<String, u8>>,
}

#[derive(Debug, Clone, Deserialize)]
struct TableJson {
    arch: String,
    defaults: DefaultsJson,
    mma: MmaJson,
    #[serde(default)]
    resources: Vec<ResourceJson>,
    #[serde(default)]
    variable_latency: Vec<String>,
    /// Minimum issue distance from the instruction that sets a scoreboard (write or read
    /// barrier) to an instruction that waits on it.
    #[serde(default)]
    barrier_arm: Option<BarrierArmJson>,
    #[serde(default)]
    result_high: Option<ResultHighJson>,
    #[serde(default)]
    producer_forms: Vec<ProducerFormJson>,
    #[serde(default)]
    cells: Vec<CellJson>,
}

#[derive(Debug, Clone, Deserialize)]
struct BarrierArmJson {
    cycles: u8,
}

/// The dependency-latency table of one architecture.
#[derive(Debug, Clone)]
pub struct DepLatTable {
    pub arch: String,
    cells: HashMap<(String, String, String), u8>,
    any_role: HashMap<(String, String), u8>,
    /// Largest non-guard / non-predicate cell per `(producer, consumer)` pair, used for GPR/UR
    /// `"*"` fallback so a predicate guard cell (e.g. `("LOP3", "IADD", "g") = 13`) can never
    /// poison an ordinary data-register `"*"` lookup.
    any_role_data: HashMap<(String, String), u8>,
    /// Cells of the readers of an upper result register (`result_high.cells`), same key.
    #[cfg_attr(not(test), allow(dead_code))]
    cells_high: HashMap<(String, String, String), u8>,
    /// The producers whose upper result register is priced apart, and the floor of such a
    /// reader where no `cells_high` entry names it.
    #[cfg_attr(not(test), allow(dead_code))]
    result_high: Option<(HashSet<String>, u8)>,
    /// The producer forms whose result is never read closer than their own number
    /// (`producer_forms`; empty for a table without the section).
    producer_forms: Vec<ProducerFormJson>,
    defaults: DefaultsJson,
    mma: MmaJson,
    resources: Vec<ResourceJson>,
    variable: HashSet<String>,
    /// Scoreboard arming distance (0 = no rule): a wait issued one cycle behind the instruction
    /// that set the barrier can pass before the barrier is armed. ptxas never schedules it (census:
    /// 0 of 70 000 setter -> first-waiter pairs closer than 2; an adjacent waiter always finds the
    /// setter at S02 or more); on silicon the pair `MUFU [W:Y:S01]` / waiter at S01 reads the
    /// stale register (the two CUBIT_SCHED2 failures of sparse_mla_prefill_v41, 2026-11-10).
    pub barrier_arm: u8,
    /// Only the scoreboard arming rule (plain CUBIT_SCHED2 without a latency table).
    pub only_barriers: bool,
    /// Added to every register / predicate latency (`CUBIT_SCHED2_MARGIN`, default 0 with a table).
    pub margin: u8,
    /// An edition applied on top of the table (`dep_edition`): its name and the number of its
    /// entries. `None` for every table that is not an edition -- the default path.
    pub edition: Option<(String, usize)>,
    /// Spacing of a resource for ONE pair of member classes (resource index, first, second), set
    /// by an edition only; empty otherwise, and then `resource_spacing` alone prices a spacing.
    resource_pairs: HashMap<(usize, String, String), u8>,
    /// The write-after-read holds an edition carries (name, cycles); empty otherwise.
    pub edition_holds: Vec<(String, u8)>,
    /// The landing rows (`sync_class::settle_need`: what has to have landed in front of `EXIT`,
    /// `BSYNC`, `CALL`, a register-indirect transfer, a branch of any form behind an MMA) are
    /// requirements of this table without `CUBIT_SYNC_CLASSES` too. Set by `cubit asm` under
    /// `CUBIT_SCHED2_MEMSTALL=table`: the scheduler's margins behind memory words kept those
    /// distances by accident, and without the margins nothing else does. `false` everywhere
    /// else -- the default path.
    pub landing_rows: bool,
    /// The cells of `cells` that carry a silicon note (`cell_rows`: what a row never undercuts).
    measured: HashSet<(String, String, String)>,
    /// The rows of `CUBIT_CELL_ROWS` (`cell_rows`); `None` without the variable -- the default
    /// path, on which `latency` asks nothing of them.
    rows: Option<std::sync::Arc<crate::cell_rows::Rows>>,
    /// `CUBIT_DEP_UNIFORM_FORMS=1` (opt-in, default false; SM120 A54 finer consumer-form split):
    /// prices `UMOV -> USHF.R.U32` (in-place `u0+u1`) and `UMOV -> ULOP3.LUT` (3-source in-place,
    /// non-`URZ` source 3) at ptxas's census minimum `2` (silicon floor `1 | 1`), leaving
    /// `USHF.L.U32`, 2-source `ULOP3.LUT`, and non-in-place forms at `defaults.uniform` (13).
    pub uniform_forms: bool,
    // ── Interned zero-allocation lookup tables (built once at table load) ──
    class_ids: HashMap<String, u16>,
    custom_roles: HashMap<String, u8>,
    cells_fast: HashMap<(u16, u16, u8), u8>,
    any_role_fast: HashMap<(u16, u16), u8>,
    any_role_data_fast: HashMap<(u16, u16), u8>,
    cells_high_fast: HashMap<(u16, u16, u8), u8>,
    result_high_ids: Option<(Vec<u16>, u8)>,
    mma_class_ids: Vec<u16>,
    producer_forms_fast: Vec<ProducerFormFast>,
    resource_pairs_fast: HashMap<(usize, u16, u16), u8>,
    max_cell_l: u8,
    max_cell_high_l: u8,
    max_prod_form_l: u8,
    max_res_non_mma: u8,
    max_res_all: u8,
}

/// The bundled sm_120 table (ptxas census + silicon floors; see its `provenance`).
pub const SM120_TABLE: &str = include_str!("../tables/dep_latency_sm120.json");
/// The bundled sm_103a table (B300 silicon K4-L + K4-L2 + K4-L3 + K4-L4 stall floors; see its `provenance`).
pub const SM103A_TABLE: &str = include_str!("../tables/dep_latency_sm103a.json");

fn intern_class(map: &mut HashMap<String, u16>, name: &str) -> u16 {
    if let Some(&id) = map.get(name) {
        return id;
    }
    let id = map.len() as u16;
    map.insert(name.to_string(), id);
    id
}

fn intern_role(custom: &mut HashMap<String, u8>, role: &str) -> u8 {
    if let Some(id) = parse_standard_role(role) {
        return id;
    }
    if let Some(&id) = custom.get(role) {
        return id;
    }
    let next = ROLE_CUSTOM_BASE.saturating_add(custom.len() as u8).min(UNKNOWN_ROLE - 1);
    custom.insert(role.to_string(), next);
    next
}

impl DepLatTable {
    pub fn from_json(text: &str) -> anyhow::Result<Self> {
        let j: TableJson = serde_json::from_str(text)?;
        let mut cells = HashMap::new();
        let mut any_role: HashMap<(String, String), u8> = HashMap::new();
        let mut any_role_data: HashMap<(String, String), u8> = HashMap::new();
        let mut measured = HashSet::new();
        let mut class_ids: HashMap<String, u16> = HashMap::new();
        let mut custom_roles: HashMap<String, u8> = HashMap::new();
        let mut cells_fast: HashMap<(u16, u16, u8), u8> = HashMap::with_capacity(j.cells.len());
        let mut any_role_fast: HashMap<(u16, u16), u8> = HashMap::new();
        let mut any_role_data_fast: HashMap<(u16, u16), u8> = HashMap::new();
        let mut max_cell_l: u8 = 0;
        for c in &j.cells {
            if c.silicon.is_some() {
                measured.insert((c.producer.clone(), c.consumer.clone(), c.role.clone()));
            }
            cells.insert((c.producer.clone(), c.consumer.clone(), c.role.clone()), c.l);
            let e = any_role.entry((c.producer.clone(), c.consumer.clone())).or_insert(0);
            *e = (*e).max(c.l);
            let pid = intern_class(&mut class_ids, &c.producer);
            let cid = intern_class(&mut class_ids, &c.consumer);
            let rid = intern_role(&mut custom_roles, &c.role);
            cells_fast.insert((pid, cid, rid), c.l);
            let ef = any_role_fast.entry((pid, cid)).or_insert(0);
            *ef = (*ef).max(c.l);
            if !matches!(c.role.as_str(), "g" | "gc" | "p") {
                let ed = any_role_data.entry((c.producer.clone(), c.consumer.clone())).or_insert(0);
                *ed = (*ed).max(c.l);
                let edf = any_role_data_fast.entry((pid, cid)).or_insert(0);
                *edf = (*edf).max(c.l);
            }
            max_cell_l = max_cell_l.max(c.l);
        }
        let mut cells_high = HashMap::new();
        let mut cells_high_fast = HashMap::new();
        let mut max_cell_high_l: u8 = 0;
        for c in j.result_high.iter().flat_map(|r| r.cells.iter()) {
            cells_high.insert((c.producer.clone(), c.consumer.clone(), c.role.clone()), c.l);
            let pid = intern_class(&mut class_ids, &c.producer);
            let cid = intern_class(&mut class_ids, &c.consumer);
            let rid = intern_role(&mut custom_roles, &c.role);
            cells_high_fast.insert((pid, cid, rid), c.l);
            max_cell_high_l = max_cell_high_l.max(c.l);
        }
        let result_high_ids = j.result_high.as_ref().map(|r| {
            max_cell_high_l = max_cell_high_l.max(r.floor);
            let ids = r.producers.iter().map(|p| intern_class(&mut class_ids, p)).collect();
            (ids, r.floor)
        });
        let mma_class_ids: Vec<u16> = j.mma.classes.iter().map(|c| intern_class(&mut class_ids, c)).collect();
        let mut max_prod_form_l: u8 = 0;
        let producer_forms_fast: Vec<ProducerFormFast> = j
            .producer_forms
            .iter()
            .map(|f| {
                max_prod_form_l = max_prod_form_l.max(f.l);
                ProducerFormFast {
                    producer_id: intern_class(&mut class_ids, &f.producer),
                    with: f.with.clone(),
                    without: f.without.clone(),
                    l: f.l,
                    except: f
                        .except
                        .iter()
                        .map(|e| (intern_class(&mut class_ids, &e.consumer), intern_role(&mut custom_roles, &e.role)))
                        .collect(),
                }
            })
            .collect();
        let mut max_res_non_mma: u8 = 0;
        let mut max_res_all: u8 = 0;
        for r in &j.resources {
            let mut rmax = r.spacing.unwrap_or(0);
            if let Some(by) = &r.spacing_by_first {
                for &v in by.values() {
                    rmax = rmax.max(v);
                }
            }
            if let Some(then) = &r.then {
                for &v in then.values() {
                    rmax = rmax.max(v);
                }
            }
            max_res_all = max_res_all.max(rmax);
            if r.name != "mma" {
                max_res_non_mma = max_res_non_mma.max(rmax);
            }
        }
        Ok(Self {
            arch: j.arch,
            cells,
            any_role,
            any_role_data,
            cells_high,
            result_high: j.result_high.map(|r| (r.producers.into_iter().collect(), r.floor)),
            producer_forms: j.producer_forms,
            defaults: j.defaults,
            mma: j.mma,
            resources: j.resources,
            variable: j.variable_latency.into_iter().collect(),
            barrier_arm: j.barrier_arm.map(|b| b.cycles).unwrap_or(0),
            only_barriers: false,
            margin: 0,
            edition: None,
            resource_pairs: HashMap::new(),
            edition_holds: Vec::new(),
            landing_rows: false,
            measured,
            rows: None,
            uniform_forms: false,
            class_ids,
            custom_roles,
            cells_fast,
            any_role_fast,
            any_role_data_fast,
            cells_high_fast,
            result_high_ids,
            mma_class_ids,
            producer_forms_fast,
            resource_pairs_fast: HashMap::new(),
            max_cell_l,
            max_cell_high_l,
            max_prod_form_l,
            max_res_non_mma,
            max_res_all,
        })
    }

    /// The scoreboard arming rule alone (no register latencies, no resources): what plain
    /// `CUBIT_SCHED2` needs behind the barrier allocator.
    pub fn barriers_only(cycles: u8) -> Self {
        Self {
            arch: "any".into(),
            cells: HashMap::new(),
            any_role: HashMap::new(),
            any_role_data: HashMap::new(),
            cells_high: HashMap::new(),
            result_high: None,
            producer_forms: Vec::new(),
            defaults: DefaultsJson {
                data: 0,
                mma_input: 0,
                guard: 0,
                uguard: None,
                pred_operand: 0,
                uniform: 0,
                uniform_from_umov: None,
                uniform_alu_to_uniform: None,
                uniform_alu_to_vector: None,
                uniform_alu_to_stage0: None,
                r2ur_to_uniform: None,
                r2ur_to_vector: None,
                r2ur_to_stage0: None,
            },
            mma: MmaJson { classes: Vec::new(), to_mma_accumulate: 0, to_data: 0, to_waw: 0 },
            resources: Vec::new(),
            variable: HashSet::new(),
            barrier_arm: cycles,
            only_barriers: true,
            margin: 0,
            edition: None,
            resource_pairs: HashMap::new(),
            edition_holds: Vec::new(),
            landing_rows: false,
            measured: HashSet::new(),
            rows: None,
            uniform_forms: false,
            class_ids: HashMap::new(),
            custom_roles: HashMap::new(),
            cells_fast: HashMap::new(),
            any_role_fast: HashMap::new(),
            any_role_data_fast: HashMap::new(),
            cells_high_fast: HashMap::new(),
            result_high_ids: None,
            mma_class_ids: Vec::new(),
            producer_forms_fast: Vec::new(),
            resource_pairs_fast: HashMap::new(),
            max_cell_l: 0,
            max_cell_high_l: 0,
            max_prod_form_l: 0,
            max_res_non_mma: 0,
            max_res_all: 0,
        }
    }

    /// SM120 MMA distance rows (`16` between two MMAs, `29` accumulate chain, `28` to any other
    /// consumer, plus `settle_need` `14` before `BRA`) and optional scoreboard arming, without
    /// altering non-MMA ALU latencies. Used when `CUBIT_SYNC_CLASSES=1` runs on SM120 without
    /// `CUBIT_SCHED2_LAT=sm120` so `HMMA`/`QMMA` avoids legacy `@!UPT UIADD3` drains while
    /// keeping every SM120 MMA distance legal.
    pub fn mma_and_barriers_sm120(arm_cycles: u8) -> Self {
        let mma_classes = vec!["HMMA".into(), "QMMA".into(), "IMMA".into(), "DMMA".into()];
        let mut class_ids = HashMap::new();
        let mma_class_ids: Vec<u16> = mma_classes.iter().map(|c: &String| intern_class(&mut class_ids, c)).collect();
        Self {
            arch: "sm_120".into(),
            cells: HashMap::new(),
            any_role: HashMap::new(),
            any_role_data: HashMap::new(),
            cells_high: HashMap::new(),
            result_high: None,
            producer_forms: Vec::new(),
            defaults: DefaultsJson {
                data: 0,
                mma_input: 0,
                guard: 0,
                uguard: None,
                pred_operand: 0,
                uniform: 0,
                uniform_from_umov: None,
                uniform_alu_to_uniform: None,
                uniform_alu_to_vector: None,
                uniform_alu_to_stage0: None,
                r2ur_to_uniform: None,
                r2ur_to_vector: None,
                r2ur_to_stage0: None,
            },
            mma: MmaJson {
                classes: mma_classes.clone(),
                to_mma_accumulate: 29,
                to_data: 28,
                to_waw: 25,
            },
            resources: vec![ResourceJson {
                name: "mma".into(),
                members: mma_classes,
                spacing: Some(16),
                spacing_by_first: None,
                then: None,
            }],
            variable: HashSet::new(),
            barrier_arm: arm_cycles,
            only_barriers: false,
            margin: 0,
            edition: None,
            resource_pairs: HashMap::new(),
            edition_holds: Vec::new(),
            landing_rows: false,
            measured: HashSet::new(),
            rows: None,
            uniform_forms: false,
            class_ids,
            custom_roles: HashMap::new(),
            cells_fast: HashMap::new(),
            any_role_fast: HashMap::new(),
            any_role_data_fast: HashMap::new(),
            cells_high_fast: HashMap::new(),
            result_high_ids: None,
            mma_class_ids,
            producer_forms_fast: Vec::new(),
            resource_pairs_fast: HashMap::new(),
            max_cell_l: 0,
            max_cell_high_l: 0,
            max_prod_form_l: 0,
            max_res_non_mma: 0,
            max_res_all: 16,
        }
    }

    /// Validate `CUBIT_DEP_UNIFORM_FORMS` (opt-in): unset / `""` / `"0"` -> `false`, `"1"` ->
    /// `true`; any other value is refused.
    pub fn uniform_forms_request() -> anyhow::Result<bool> {
        match crate::sched_config::env_var("CUBIT_DEP_UNIFORM_FORMS").as_deref() {
            None | Some("") | Some("0") => Ok(false),
            Some("1") => Ok(true),
            Some(v) => anyhow::bail!("CUBIT_DEP_UNIFORM_FORMS: expected 1 or 0, got `{v}`"),
        }
    }

    fn recompute_max_res(&mut self) {
        let mut max_res_non_mma: u8 = 0;
        let mut max_res_all: u8 = 0;
        for r in &self.resources {
            let mut rmax = r.spacing.unwrap_or(0);
            if let Some(by) = &r.spacing_by_first {
                for &v in by.values() {
                    rmax = rmax.max(v);
                }
            }
            if let Some(then) = &r.then {
                for &v in then.values() {
                    rmax = rmax.max(v);
                }
            }
            max_res_all = max_res_all.max(rmax);
            if r.name != "mma" {
                max_res_non_mma = max_res_non_mma.max(rmax);
            }
        }
        self.max_res_non_mma = max_res_non_mma;
        self.max_res_all = max_res_all;
    }

    /// Apply opt-in `CUBIT_MMA_SPACING` (`1..=16`) and `CUBIT_MMA_ACC_LATENCY` (`1..=32`) overrides.
    /// Leaves `mma.to_data` (`28`) and `mma.to_waw` (`25`) strictly untouched. Fails closed on
    /// invalid or out-of-range values.
    pub(crate) fn apply_mma_overrides(&mut self) -> anyhow::Result<()> {
        if let Some(raw) = crate::sched_config::env_var("CUBIT_MMA_SPACING") {
            let s = raw.trim();
            if !s.is_empty() {
                let v: u8 = s.parse().map_err(|_| {
                    anyhow::anyhow!("CUBIT_MMA_SPACING: expected integer in 1..=16, got `{s}`")
                })?;
                if !(1..=16).contains(&v) {
                    anyhow::bail!("CUBIT_MMA_SPACING: expected integer in 1..=16, got `{v}`");
                }
                for r in &mut self.resources {
                    if r.name == "mma" {
                        r.spacing = Some(v);
                        if let Some(by) = r.spacing_by_first.as_mut() {
                            for val in by.values_mut() {
                                *val = (*val).min(v);
                            }
                        }
                    }
                }
                self.recompute_max_res();
            }
        }
        if let Some(raw) = crate::sched_config::env_var("CUBIT_MMA_ACC_LATENCY") {
            let s = raw.trim();
            if !s.is_empty() {
                let v: u8 = s.parse().map_err(|_| {
                    anyhow::anyhow!("CUBIT_MMA_ACC_LATENCY: expected integer in 1..=32, got `{s}`")
                })?;
                if !(1..=32).contains(&v) {
                    anyhow::bail!("CUBIT_MMA_ACC_LATENCY: expected integer in 1..=32, got `{v}`");
                }
                if !self.mma.classes.is_empty() {
                    self.mma.to_mma_accumulate = v;
                }
            }
        }
        Ok(())
    }

    /// Load a dependency-latency table by canonical spec (`"sm120"`, `"sm103a"`,
    /// `"sm120-silicon"`, or a JSON file path) and verify architecture match against `target_sm`.
    pub fn from_spec(spec: &str, target_sm: u32) -> anyhow::Result<Self> {
        let mut t = if spec == "sm120" {
            Self::from_json(SM120_TABLE)?
        } else if spec == "sm103a" {
            Self::from_json(SM103A_TABLE)?
        } else if spec == crate::dep_edition::SM120_SILICON_NAME {
            crate::dep_edition::load_bundled()?
        } else {
            let text = std::fs::read_to_string(spec)
                .map_err(|e| anyhow::anyhow!("dep_table: cannot read {spec}: {e}"))?;
            Self::from_json(&text)?
        };
        if target_sm != 0 && !t.arch_matches(target_sm) {
            anyhow::bail!(
                "dep_table: the dependency-latency table is for {} but the ISA table is SM{target_sm} -- latencies are measured per architecture",
                t.arch
            );
        }
        t.uniform_forms |= Self::uniform_forms_request()?;
        t.apply_mma_overrides()?;
        Ok(t)
    }

    /// Auto-resolve the bundled dependency-latency table for a target SM architecture
    /// (`103 | 100` -> `sm_103a`, otherwise `sm_120`), applying `CUBIT_DEP_UNIFORM_FORMS`.
    pub fn default_for_sm(target_sm: u32) -> anyhow::Result<Self> {
        let mut t = if matches!(target_sm, 100 | 103) {
            Self::from_json(SM103A_TABLE)?
        } else {
            Self::from_json(SM120_TABLE)?
        };
        t.uniform_forms |= Self::uniform_forms_request()?;
        t.apply_mma_overrides()?;
        Ok(t)
    }

    /// `CUBIT_SCHED2_LAT`: unset / empty / `0` = off; `sm120` = the bundled sm_120 table;
    /// `sm103a` = the bundled B300 sm_103a silicon table; `sm120-silicon` = the bundled sm_120
    /// table under its 'silicon' edition (`dep_edition`: opt-in by this name only); anything else =
    /// the path of a table file. `CUBIT_SCHED2_MARGIN` adds to every latency.
    pub fn from_env() -> anyhow::Result<Option<Self>> {
        let v = match crate::sched_config::env_var("CUBIT_SCHED2_LAT") {
            Some(v) if !v.is_empty() && v != "0" => v,
            _ => return Ok(None),
        };
        let mut t = if v == "sm120" || v == "1" {
            Self::from_json(SM120_TABLE)?
        } else if v == "sm103a" {
            Self::from_json(SM103A_TABLE)?
        } else if v == crate::dep_edition::SM120_SILICON_NAME {
            crate::dep_edition::load_bundled()?
        } else {
            let text = std::fs::read_to_string(&v)
                .map_err(|e| anyhow::anyhow!("CUBIT_SCHED2_LAT: cannot read {v}: {e}"))?;
            Self::from_json(&text)?
        };
        t.margin = crate::sched_config::env_var("CUBIT_SCHED2_MARGIN")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        t.uniform_forms = Self::uniform_forms_request()?;
        t.apply_mma_overrides()?;
        Ok(Some(t))
    }

    /// The table of the READ-ONLY checks (`CUBIT_DEP_VERIFY`, `CUBIT_VERIFY_JSON`,
    /// `CUBIT_DEP_CELLS`). `CUBIT_DEP_TABLE=<sm120 | sm103a | sm120-silicon | path>` (opt-in)
    /// names it -- the way to check a frozen listing against a table the scheduler did not run
    /// with (`CUBIT_SCHED2_LAT` is refused without `CUBIT_SCHED2`). Unset / empty / `0`: the
    /// scheduler's table when there is one, else the bundled sm_120 table, as before.
    /// `target_sm`: the ISA table's SM number; a table named by the variable must be of that
    /// architecture.
    pub fn for_checks(scheduler: Option<&Self>, target_sm: u32) -> anyhow::Result<Self> {
        let uf = Self::uniform_forms_request()?;
        let mut t = match crate::sched_config::env_var("CUBIT_DEP_TABLE") {
            Some(v) if !v.is_empty() && v != "0" => {
                let t = if v == "sm120" {
                    Self::from_json(SM120_TABLE)?
                } else if v == "sm103a" {
                    Self::from_json(SM103A_TABLE)?
                } else if v == crate::dep_edition::SM120_SILICON_NAME {
                    crate::dep_edition::load_bundled()?
                } else {
                    let text = std::fs::read_to_string(&v)
                        .map_err(|e| anyhow::anyhow!("CUBIT_DEP_TABLE: cannot read {v}: {e}"))?;
                    Self::from_json(&text)?
                };
                if !t.arch_matches(target_sm) {
                    anyhow::bail!(
                        "CUBIT_DEP_TABLE: the dependency-latency table is for {} but the ISA table is SM{target_sm} -- latencies are measured per architecture",
                        t.arch
                    );
                }
                t
            }
            _ => match scheduler {
                Some(t) => t.clone(),
                None => Self::from_json(SM120_TABLE)?,
            },
        };
        t.uniform_forms |= uf;
        t.apply_mma_overrides()?;
        Ok(t)
    }

    /// What the read-only checks print for the table: its `arch`, and behind it the edition
    /// when one is applied (never for the default table: that text does not change).
    pub fn label(&self) -> String {
        let mut base = match &self.edition {
            None => self.arch.clone(),
            Some((name, n)) => format!("{} edition {name} ({n} entries)", self.arch),
        };
        if self.uniform_forms {
            base.push_str(" + uniform-forms");
        }
        match &self.rows {
            None => base,
            Some(r) => format!("{base} + cell rows {} ({} rows)", r.name, r.rows.len()),
        }
    }

    /// The rows of `CUBIT_CELL_ROWS` this table carries (`None` without the variable).
    pub fn rows(&self) -> Option<&crate::cell_rows::Rows> {
        self.rows.as_deref()
    }

    /// `cell_rows::load`: the table takes the rows of a file it has accepted.
    pub(crate) fn set_rows(&mut self, rows: crate::cell_rows::Rows) {
        self.rows = Some(std::sync::Arc::new(rows));
    }

    /// Today's number of a class as `latency` reads it for one role: the cell | for `<r>h` the cell
    /// of `<r>` | for `*` the largest cell of the pair | the default by the role's kind.
    pub fn class_number(&self, producer: &str, consumer: &str, role: &str) -> u8 {
        let key = |r: &str| (producer.to_string(), consumer.to_string(), r.to_string());
        let is_tcgen05_cons = matches!(
            consumer,
            "UTCHMMA" | "UTCQMMA" | "UTCOMMA" | "UTCIMMA" | "UTCMMA" | "UTCBAR"
        );
        let is_upred_prod = matches!(
            producer,
            "UISETP" | "UFSETP" | "UPLOP3" | "VOTEU" | "ULOP3" | "UIADD3" | "ULEA" | "UR2UP" | "UIMNMX" | "R2UP"
        );
        if let Some(l) = self.cells.get(&key(role)) {
            *l
        } else if let Some(l) = role.strip_suffix('h').and_then(|r| self.cells.get(&key(r))) {
            *l
        } else if let Some(l) = self.any_role.get(&(producer.to_string(), consumer.to_string())).filter(|_| role == "*") {
            *l
        } else if (role == "g" || role == "gc") && is_upred_prod {
            // Evaluate @UP guard BEFORE cons_mma so @UPx on any MMA never drops to mma_input=7.
            self.defaults.uguard.unwrap_or(self.defaults.guard)
        } else if role == "g" || role == "gc"
            || (role == "p" && matches!(consumer, "LDGSTS" | "VOTE" | "VOTEU"))
        {
            self.defaults.guard
        } else if role == "p" && is_tcgen05_cons && is_upred_prod {
            // RD9: UISETP/UP -> UTC*MMA acc_op fails 1..8c, passes >= 9c (L=10 with +1 margin).
            self.defaults.uguard.unwrap_or(10)
        } else if self.is_mma_class(consumer) {
            self.defaults.mma_input
        } else if role == "p" {
            self.defaults.pred_operand
        } else if role.starts_with('u') {
            self.defaults.uniform
        } else {
            self.defaults.data
        }
    }

    /// The cells of one pair (role, number), and whether each carries a silicon note.
    pub(crate) fn pair_cells(&self, producer: &str, consumer: &str) -> Vec<(String, u8, bool)> {
        let mut out: Vec<(String, u8, bool)> = self
            .cells
            .iter()
            .filter(|((p, c, _), _)| p == producer && c == consumer)
            .map(|(k, l)| (k.2.clone(), *l, self.measured.contains(k)))
            .collect();
        out.sort();
        out
    }

    /// The number a producer form of the table holds for a reader in this role (`None`: no form
    /// names the producer, or the reader is one of the form's exceptions).
    pub(crate) fn form_number(&self, producer: &str, consumer: &str, role: &str) -> Option<u8> {
        let plain = role.strip_suffix('h').unwrap_or(role);
        self.producer_forms
            .iter()
            .filter(|f| f.producer == producer && !f.except.iter().any(|e| e.consumer == consumer && e.role == plain))
            .map(|f| f.l)
            .max()
    }

    /// A tensor class of the table: its results are priced by the tensor rows, never by a cell.
    pub(crate) fn names_tensor_class(&self, class: &str) -> bool {
        self.is_mma_class(class)
    }

    /// `CUBIT_CELL_ROWS`: what the rows say for one role of one requirement, in front of the cells.
    /// Without the variable there are no rows and nothing is asked.
    fn row_price(&self, pc: &str, cc: &str, role: &str, prod: &Instruction, cons: &Instruction, at: Option<(usize, usize)>) -> Option<u8> {
        let rows = self.rows.as_ref()?;
        let own = self.cells.contains_key(&(pc.to_string(), cc.to_string(), role.to_string()));
        rows.price(pc, cc, role, own, (prod, cons), at)
    }

    /// Today's number of one pair cell (`cells`; not the `result_high` cells).
    pub(crate) fn cell_l(&self, producer: &str, consumer: &str, role: &str) -> Option<u8> {
        self.cells.get(&(producer.to_string(), consumer.to_string(), role.to_string())).copied()
    }

    /// An edition lowers ONE pair cell. Nothing else may follow it down: a role `<r>h` that had
    /// no cell of its own borrowed this one (`latency`), so it gets today's number as its own
    /// cell first; `any_role` (the price of a read the role scan cannot resolve) keeps today's
    /// maximum of the pair.
    pub(crate) fn lower_cell(&mut self, producer: &str, consumer: &str, role: &str, l: u8) {
        let key = |r: &str| (producer.to_string(), consumer.to_string(), r.to_string());
        if let Some(today) = self.cells.get(&key(role)).copied() {
            let pid = intern_class(&mut self.class_ids, producer);
            let cid = intern_class(&mut self.class_ids, consumer);
            if !role.ends_with('h') {
                let rh = format!("{role}h");
                self.cells.entry(key(&rh)).or_insert(today);
                let rh_id = intern_role(&mut self.custom_roles, &rh);
                self.cells_fast.entry((pid, cid, rh_id)).or_insert(today);
            }
            self.cells.insert(key(role), l);
            let rid = intern_role(&mut self.custom_roles, role);
            self.cells_fast.insert((pid, cid, rid), l);
        }
    }

    /// Resource index and today's spacing behind a holder of class `first` (`None`: no such
    /// resource, or `first` is not a member of it).
    pub(crate) fn resource_member_spacing(&self, resource: &str, first: &str) -> Option<(usize, u8)> {
        let ri = self.resources.iter().position(|r| r.name == resource)?;
        let r = &self.resources[ri];
        if !r.members.iter().any(|m| m == first) {
            return None;
        }
        let l = match r.spacing_by_first.as_ref().and_then(|by| by.get(first)) {
            Some(v) => *v,
            None => r.spacing.unwrap_or(1),
        };
        Some((ri, l))
    }

    pub(crate) fn is_resource_member(&self, ri: usize, class: &str) -> bool {
        self.resources[ri].members.iter().any(|m| m == class)
    }

    /// An edition lowers the spacing of ONE pair of member classes of a resource.
    pub(crate) fn set_resource_pair(&mut self, ri: usize, first: &str, second: &str, l: u8) {
        self.resource_pairs.insert((ri, first.to_string(), second.to_string()), l);
        let fid = intern_class(&mut self.class_ids, first);
        let sid = intern_class(&mut self.class_ids, second);
        self.resource_pairs_fast.insert((ri, fid, sid), l);
    }

    #[inline]
    fn class_id(&self, class: &str) -> u16 {
        self.class_ids.get(class).copied().unwrap_or(UNKNOWN_CLASS)
    }

    #[inline]
    fn is_mma_class_id(&self, id: u16) -> bool {
        id != UNKNOWN_CLASS && self.mma_class_ids.contains(&id)
    }

    /// Exact sound upper bound on any `Need::need` this table can produce for a kernel with or
    /// without MMA instructions. Entries with `elapsed >= max_possible_need(has_mma)` can never
    /// violate any latency / resource / barrier-arm / settle floor.
    pub(crate) fn max_possible_need(&self, has_mma: bool) -> u8 {
        if self.only_barriers {
            return self.barrier_arm.min(CAP);
        }
        if self.rows.is_some() {
            return CAP;
        }
        let mut reg_max = self
            .defaults
            .data
            .max(self.defaults.guard)
            .max(self.defaults.uguard.unwrap_or(self.defaults.guard))
            .max(self.defaults.pred_operand)
            .max(self.defaults.uniform)
            .max(self.defaults.uniform_from_umov.unwrap_or(0))
            .max(self.defaults.uniform_alu_to_uniform.unwrap_or(0))
            .max(self.defaults.uniform_alu_to_vector.unwrap_or(0))
            .max(self.defaults.uniform_alu_to_stage0.unwrap_or(0))
            .max(self.defaults.r2ur_to_uniform.unwrap_or(0))
            .max(self.defaults.r2ur_to_vector.unwrap_or(0))
            .max(self.defaults.r2ur_to_stage0.unwrap_or(0))
            .max(self.max_cell_l)
            .max(self.max_cell_high_l)
            .max(self.max_prod_form_l)
            .max(7);
        if self.arch == "sm_120" && self.defaults.uniform > 0 {
            reg_max = reg_max.max(10);
        }
        if has_mma {
            reg_max = reg_max
                .max(self.defaults.mma_input)
                .max(self.mma.to_mma_accumulate)
                .max(self.mma.to_data)
                .max(self.mma.to_waw);
        }
        let mut m = reg_max.saturating_add(self.margin);
        m = m.max(self.barrier_arm);
        m = m.max(if has_mma { self.max_res_all } else { self.max_res_non_mma });
        if crate::sync_class::enabled() || self.landing_rows {
            m = m.max(if has_mma { 29 } else { 13 });
            if let Some(ov) = bsync_settle_override() {
                m = m.max(ov);
            }
        }
        // Opaque `__raw__` words settle reaching fixed-latency producers unconditionally (even
        // without `CUBIT_SYNC_CLASSES`), so never prune below their settle horizon.
        m = m.max(if has_mma { 29 } else { 13 });
        m.min(CAP)
    }

    /// The table's `arch` (`sm_120`, `sm_103a`, ...) names the SM number of the ISA table in use.
    pub fn arch_matches(&self, target_sm: u32) -> bool {
        let digits: String = self.arch.trim_start_matches("sm_").chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u32>().is_ok_and(|n| n == target_sm)
    }

    fn is_mma_class(&self, class: &str) -> bool {
        self.mma.classes.iter().any(|c| c == class)
    }

    /// A producer of a variable-latency class of the table (its result is a scoreboard result).
    pub(crate) fn is_variable(&self, insn: &Instruction) -> bool {
        self.variable.contains(insn.opcode.as_str())
    }

    /// Base opcodes listed in this table's `"variable_latency"` section, sorted alphabetically.
    pub fn variable_latency_opcodes(&self) -> Vec<&str> {
        let mut ops: Vec<&str> = self.variable.iter().map(|s| s.as_str()).collect();
        ops.sort_unstable();
        ops
    }

    /// Latency of one dependency edge; `defaulted` = no cell names the pair.
    #[cfg(test)]
    fn latency(&self, prod: &Instruction, cons: &Instruction, key: u16) -> (u8, bool) {
        self.latency_at(prod, cons, key, None)
    }

    /// Opt-in A54 finer uniform consumer-form split (`CUBIT_DEP_UNIFORM_FORMS=1`, sm_120 only):
    /// distinguishes the two silicon-verified (`floor = 1 | 1`, ptxas min `2`) in-place forms from
    /// sibling forms that ptxas keeps farther apart (`USHF.L.U32` at 6, 2-source `ULOP3.LUT` at 12,
    /// non-in-place `ULOP3.LUT` at 7):
    /// - `UMOV URx, ... -> USHF.R.U32 URx, URx, ...` (in-place `u0+u1`) -> `Some(2)`
    /// - `UMOV URx, ... -> ULOP3.LUT URx, URx, op2, URy, lut, !UPT` (3-source in-place, `URy != URZ`) -> `Some(2)`
    fn uniform_form_latency(&self, pc: &str, cons: &Instruction, key: u16) -> Option<u8> {
        if !self.uniform_forms || self.arch != "sm_120" || pc != "UMOV" || !(KEY_UNI..KEY_UPRED).contains(&key) {
            return None;
        }
        let ur = (key - KEY_UNI) as u8;
        let same_ur = |o: Option<&Operand>| matches!(o, Some(Operand::UReg { num, is_zero: false, .. }) if *num == ur);
        let inplace = same_ur(cons.operands.first()) && same_ur(cons.operands.get(1));
        if !inplace {
            return None;
        }
        match cons.opcode_full.as_str() {
            "USHF.R.U32" => Some(2),
            "ULOP3.LUT" => {
                // Third source (operand 3) must be a real uniform register (non-URZ).
                matches!(cons.operands.get(3), Some(Operand::UReg { is_zero: false, .. })).then_some(2)
            }
            _ => None,
        }
    }

    #[inline]
    fn default_latency(&self, prod: &Instruction, cons: &Instruction, cons_mma: bool, role: u8, key: u16) -> u8 {
        let cc = dep_class_str(cons);
        let is_tcgen05_cons = matches!(
            cc,
            "UTCHMMA" | "UTCQMMA" | "UTCOMMA" | "UTCIMMA" | "UTCMMA" | "UTCBAR"
        );
        if (role == ROLE_G || role == ROLE_GC) && key >= KEY_UPRED {
            // Evaluate @UP guard BEFORE cons_mma so @UPx on any MMA never drops to mma_input=7.
            self.defaults.uguard.unwrap_or(self.defaults.guard)
        } else if role == ROLE_G
            || role == ROLE_GC
            || (role == ROLE_P && matches!(cc, "LDGSTS" | "VOTE" | "VOTEU"))
        {
            self.defaults.guard
        } else if role == ROLE_P && is_tcgen05_cons && key >= KEY_UPRED {
            // RD9: UISETP -> UTC*MMA acc_op fails 1..8c, passes >= 9c (L=10 with +1 margin).
            self.defaults.uguard.unwrap_or(10)
        } else if role == ROLE_P && cons.opcode_full == "BRA.U" && key >= KEY_UPRED {
            // Uncelled UP -> BRA.U stays conservatively at uguard (sm_103a UISETP->BRA p=8, sm_120 L=13).
            self.defaults.uguard.unwrap_or(self.defaults.guard)
        } else if cons_mma {
            self.defaults.mma_input
        } else if role == ROLE_P {
            self.defaults.pred_operand
        } else if key >= KEY_UNI {
            let pc = dep_class_str(prod);
            if cons.opcode_full.starts_with("BRA.DIV") {
                if self.arch == "sm_103a" && pc == "UMOV" {
                    3
                } else {
                    self.defaults.uniform
                }
            } else if pc == "UMOV" {
                self.defaults.uniform_from_umov.unwrap_or(self.defaults.uniform)
            } else if pc == "R2UR" {
                if is_stage0_uniform_consumer_role(cc, role) {
                    self.defaults.r2ur_to_stage0.unwrap_or(self.defaults.uniform)
                } else if is_uniform_consumer(cc) {
                    self.defaults.r2ur_to_uniform.unwrap_or(self.defaults.uniform)
                } else {
                    self.defaults.r2ur_to_vector.unwrap_or(self.defaults.uniform)
                }
            } else if is_uniform_alu_class(pc) {
                if is_stage0_uniform_consumer_role(cc, role) {
                    self.defaults.uniform_alu_to_stage0.unwrap_or(self.defaults.uniform)
                } else if is_uniform_consumer(cc) {
                    self.defaults.uniform_alu_to_uniform.unwrap_or(self.defaults.uniform)
                } else {
                    self.defaults.uniform_alu_to_vector.unwrap_or(self.defaults.uniform)
                }
            } else {
                self.defaults.uniform
            }
        } else {
            self.defaults.data
        }
    }

    /// Zero-allocation latency lookup using interned class IDs and precomputed consumer roles.
    #[allow(clippy::too_many_arguments)]
    fn latency_fast(
        &self,
        prod: &Instruction,
        cons: &Instruction,
        prod_sem: &Sem,
        cons_sem: &Sem,
        key: u16,
        roles: &[u8],
        at: Option<(usize, usize)>,
    ) -> (u8, bool) {
        let pc_id = prod_sem.class_id;
        let cc_id = cons_sem.class_id;
        let cons_mma = cons_sem.is_mma_class;
        if prod_sem.is_mma_class {
            let acc = cons_mma && roles.iter().any(|&r| r == ROLE_R_BASE + 3 || r == ROLE_RH_BASE + 3);
            return (if acc { self.mma.to_mma_accumulate } else { self.mma.to_data }, false);
        }
        if self.uniform_forms {
            let pc = dep_class_str(prod);
            if let Some(form_l) = self.uniform_form_latency(pc, cons, key) {
                let row_min = if self.rows.is_some() {
                    let cc = dep_class_str(cons);
                    roles
                        .iter()
                        .filter_map(|&r| self.row_price(pc, cc, &role_to_string(r), prod, cons, at))
                        .max()
                } else {
                    None
                };
                let l = row_min.unwrap_or(form_l).min(form_l);
                return (l.saturating_add(self.margin).min(CAP), false);
            }
        }
        let iadd64_implicit_high = !crate::sync_class::enabled()
            && cons.opcode == "IADD"
            && cons.modifiers.iter().any(|m| m == ".64")
            && roles.iter().any(|&r| r == ROLE_R_BASE + 1 || r == ROLE_R_BASE + 2);
        let high_floor = if prod_sem.has_result_high
            && ((key < KEY_PRED
                && prod_sem.min_gpr_def < key
                && prod_sem.defs.contains(&key))
                || iadd64_implicit_high)
        {
            self.result_high_ids.as_ref().map(|(_, floor)| *floor)
        } else {
            None
        };
        let form = prod_sem.producer_form_idx.map(|idx| &self.producer_forms_fast[idx]);
        let has_rows = self.rows.is_some();
        let known_pair = pc_id != UNKNOWN_CLASS && cc_id != UNKNOWN_CLASS;
        let any_map = if key < KEY_PRED || (KEY_UNI..KEY_UPRED).contains(&key) {
            &self.any_role_data_fast
        } else {
            &self.any_role_fast
        };
        let mut best: u8 = 0;
        let mut defaulted = false;
        for &role in roles {
            let low = role_low(role);
            let mut role_defaulted = false;
            let mut l = if has_rows {
                let pc = dep_class_str(prod);
                let cc = dep_class_str(cons);
                let rs = role_to_string(role);
                if let Some(rl) = self.row_price(pc, cc, &rs, prod, cons, at) {
                    rl
                } else if known_pair {
                    if let Some(&cl) = self.cells_fast.get(&(pc_id, cc_id, role)) {
                        cl
                    } else if let Some(&cl) = low.and_then(|lr| self.cells_fast.get(&(pc_id, cc_id, lr))) {
                        cl
                    } else if role == ROLE_STAR {
                        if let Some(&al) = any_map.get(&(pc_id, cc_id)) {
                            al
                        } else {
                            role_defaulted = true;
                            self.default_latency(prod, cons, cons_mma, role, key)
                        }
                    } else {
                        role_defaulted = true;
                        self.default_latency(prod, cons, cons_mma, role, key)
                    }
                } else {
                    role_defaulted = true;
                    self.default_latency(prod, cons, cons_mma, role, key)
                }
            } else if known_pair {
                if let Some(&cl) = self.cells_fast.get(&(pc_id, cc_id, role)) {
                    cl
                } else if let Some(&cl) = low.and_then(|lr| self.cells_fast.get(&(pc_id, cc_id, lr))) {
                    cl
                } else if role == ROLE_STAR {
                    if let Some(&al) = any_map.get(&(pc_id, cc_id)) {
                        al
                    } else {
                        role_defaulted = true;
                        self.default_latency(prod, cons, cons_mma, role, key)
                    }
                } else {
                    role_defaulted = true;
                    self.default_latency(prod, cons, cons_mma, role, key)
                }
            } else {
                role_defaulted = true;
                self.default_latency(prod, cons, cons_mma, role, key)
            };
            if let Some(floor) = high_floor {
                let own = if known_pair {
                    self.cells_high_fast
                        .get(&(pc_id, cc_id, role))
                        .or_else(|| low.and_then(|lr| self.cells_high_fast.get(&(pc_id, cc_id, lr))))
                } else {
                    None
                };
                match own {
                    Some(&h) => l = l.max(h),
                    None if !role_defaulted => l = l.max(floor),
                    None => {}
                }
            }
            if let Some(f) = form {
                let plain = role_plain(role);
                let kept = f.except.iter().any(|&(ec, er)| ec == cc_id && er == plain);
                if !kept && l < f.l {
                    l = f.l;
                    role_defaulted = false;
                }
            }
            // SM120 silicon: 64-bit integer predicate compares (`ISETP.*.S64` / `ISETP.*.U64`)
            // carry a +1 cycle silicon floor over 32-bit `ISETP`: 6 cycles for predicate operands
            // (`role == "p"`, S05 FAIL / S06 PASS) and 14 cycles for branch/instruction guards
            // (`role == "g" || role == "gc"`, S13 FAIL / S14 PASS).
            let pc = dep_class_str(prod);
            if pc == "ISETP"
                && prod.modifiers.iter().any(|m| matches!(m.as_str(), ".S64" | ".U64"))
            {
                if role == ROLE_P {
                    l = l.max(self.defaults.pred_operand.max(6));
                } else if role == ROLE_G || role == ROLE_GC {
                    l = l.max(14);
                }
            }
            // sm_103a silicon cliff (live B300 CUTLASS + EP2 MegaMoE bisection): `UIMAD.WIDE`
            // writes `URd:URd+1` with a 7-cycle RAW latency floor to ANY consumer (UMOV, UIMAD,
            // UIADD3, etc.; S02/5c fails with CUDA 715 / Xid 13, ptxas=7).
            if self.arch == "sm_103a"
                && pc == "UIMAD"
                && prod.modifiers.iter().any(|m| m == ".WIDE")
            {
                l = l.max(7);
            }
            // sm_103a STS.128 address aliasing guardrail (K4L3-e30-sts128): width-qualified
            // STS.128 requires >= 5 cycles on address role `a0` (`0xe30 MISALIGNED_ADDRESS` at
            // S04), even when bare `STS` / `STS.64` carries a tighter silicon cell (e.g.
            // `LOP3 -> STS a0 = 3`).
            if self.arch == "sm_103a"
                && cons.opcode == "STS"
                && cons.modifiers.iter().any(|m| m == ".128")
                && role == ROLE_A_BASE
            {
                l = l.max(5);
            }
            defaulted |= role_defaulted;
            best = best.max(l);
        }
        (best.saturating_add(self.margin).min(CAP), defaulted)
    }

    /// `latency` where the caller knows the two words' places in the kernel (`at`: producer, consumer) --
    /// `cell_rows` reads the vendor's own distance at the same two words there; nothing else does.
    pub(crate) fn latency_at(&self, prod: &Instruction, cons: &Instruction, key: u16, at: Option<(usize, usize)>) -> (u8, bool) {
        let pc = dep_class(prod);
        let cc = dep_class(cons);
        let cons_mma = self.is_mma_class(&cc);
        let roles = roles_of(cons, key);
        if self.is_mma_class(&pc) {
            // the accumulate operand of an MMA is its last register operand (position 3): all
            // four registers of it (`r3` and the upper ones, `r3h`)
            let acc = cons_mma && roles.iter().any(|r| r == "r3" || r == "r3h");
            return (if acc { self.mma.to_mma_accumulate } else { self.mma.to_data }, false);
        }
        if let Some(form_l) = self.uniform_form_latency(&pc, cons, key) {
            // Allow an explicit CUBIT_CELL_ROWS row to override if present, otherwise price at the
            // finer uniform consumer form's measured minimum (`form_l`).
            let row_min = roles
                .iter()
                .filter_map(|role| self.row_price(&pc, &cc, role, prod, cons, at))
                .max();
            let l = row_min.unwrap_or(form_l).min(form_l);
            return (l.saturating_add(self.margin).min(CAP), false);
        }
        // a read of an UPPER register of a multi-register result is priced apart for the producers
        // of `result_high` (the high half of an IMAD.WIDE product: silicon 5 into IADD3 / LEA /
        // LOP3 / SHF / MOV / SEL and 4 into ISETP / IMAD where the low half needs 1-3).
        // Without CUBIT_SYNC_CLASSES=1, `src_regs()` omits the upper register (`Rn+1`) of
        // `IADD.64`, so a 64-bit pair operand reading a `result_high` producer (`IMAD.WIDE`)
        // must still honour `result_high.floor` on its low-register edge.
        let iadd64_implicit_high = !crate::sync_class::enabled()
            && cons.opcode == "IADD"
            && cons.modifiers.iter().any(|m| m == ".64")
            && roles.iter().any(|r| r == "r1" || r == "r2");
        let high_floor = self
            .result_high
            .as_ref()
            .filter(|(producers, _)| {
                producers.contains(&pc) && (upper_result_register(prod, key) || iadd64_implicit_high)
            })
            .map(|(_, floor)| *floor);
        // the result of a producer FORM the table names (`producer_forms`: `CS2R` without `.32`, the
        // pair form) is never read closer than the form's own number, in any role but its exceptions
        let form = self
            .producer_forms
            .iter()
            .find(|f| {
                f.producer == pc
                    && f.with.iter().all(|m| prod.modifiers.iter().any(|x| x == m))
                    && !f.without.iter().any(|m| prod.modifiers.iter().any(|x| x == m))
            });
        let mut best: u8 = 0;
        let mut defaulted = false;
        for role in &roles {
            // exact cell; the high half of a multi-register operand falls back on its low half
            // (never cheaper in the census); a role the scan could not resolve (`*`) takes the
            // largest cell of the pair. Nothing else borrows another role's number: the low half
            // of an IMAD.WIDE addend needs 5 (silicon 2026-11-10: 99 kernels fail at 4) where
            // ptxas schedules its high half from 3.
            let low = role.strip_suffix('h').map(|r| (pc.clone(), cc.clone(), r.to_string()));
            let mut role_defaulted = false;
            let mut l = if let Some(l) = self.row_price(&pc, &cc, role, prod, cons, at) {
                // CUBIT_CELL_ROWS: a row of the file prices the requirement as a cell would
                l
            } else if let Some(l) = self.cells.get(&(pc.clone(), cc.clone(), role.clone())) {
                *l
            } else if let Some(l) = low.as_ref().and_then(|k| self.cells.get(k)) {
                *l
            } else if let Some(l) = (if key < KEY_PRED || (KEY_UNI..KEY_UPRED).contains(&key) {
                &self.any_role_data
            } else {
                &self.any_role
            })
            .get(&(pc.clone(), cc.clone()))
            .filter(|_| role == "*")
            {
                *l
            } else {
                role_defaulted = true;
                let is_tcgen05_cons = matches!(
                    cc.as_str(),
                    "UTCHMMA" | "UTCQMMA" | "UTCOMMA" | "UTCIMMA" | "UTCMMA" | "UTCBAR"
                );
                if (role == "g" || role == "gc") && key >= KEY_UPRED {
                    self.defaults.uguard.unwrap_or(self.defaults.guard)
                } else if role == "g" || role == "gc"
                    || (role == "p" && matches!(cc.as_str(), "LDGSTS" | "VOTE" | "VOTEU"))
                {
                    self.defaults.guard
                } else if role == "p" && is_tcgen05_cons && key >= KEY_UPRED {
                    self.defaults.uguard.unwrap_or(10)
                } else if role == "p" && cons.opcode_full == "BRA.U" && key >= KEY_UPRED {
                    self.defaults.uguard.unwrap_or(self.defaults.guard)
                } else if cons_mma {
                    self.defaults.mma_input
                } else if role == "p" {
                    self.defaults.pred_operand
                } else if key >= KEY_UNI {
                    if cons.opcode_full.starts_with("BRA.DIV") {
                        if self.arch == "sm_103a" && pc == "UMOV" {
                            3
                        } else {
                            self.defaults.uniform
                        }
                    } else if pc == "UMOV" {
                        self.defaults.uniform_from_umov.unwrap_or(self.defaults.uniform)
                    } else if pc == "R2UR" {
                        if is_stage0_uniform_consumer(&cc, role) {
                            self.defaults.r2ur_to_stage0.unwrap_or(self.defaults.uniform)
                        } else if is_uniform_consumer(&cc) {
                            self.defaults.r2ur_to_uniform.unwrap_or(self.defaults.uniform)
                        } else {
                            self.defaults.r2ur_to_vector.unwrap_or(self.defaults.uniform)
                        }
                    } else if is_uniform_alu_class(&pc) {
                        if is_stage0_uniform_consumer(&cc, role) {
                            self.defaults.uniform_alu_to_stage0.unwrap_or(self.defaults.uniform)
                        } else if is_uniform_consumer(&cc) {
                            self.defaults.uniform_alu_to_uniform.unwrap_or(self.defaults.uniform)
                        } else {
                            self.defaults.uniform_alu_to_vector.unwrap_or(self.defaults.uniform)
                        }
                    } else {
                        self.defaults.uniform
                    }
                } else {
                    self.defaults.data
                }
            };
            if let Some(floor) = high_floor {
                // the larger of the pair's cell and the upper register's own cell (ptxas's practice
                // for it, where dense); without one the pair's cell, never below the largest floor
                // measured for an upper register. A default already is above that floor.
                let own = self
                    .cells_high
                    .get(&(pc.clone(), cc.clone(), role.clone()))
                    .or_else(|| low.as_ref().and_then(|k| self.cells_high.get(k)));
                match own {
                    Some(h) => l = l.max(*h),
                    None if !role_defaulted => l = l.max(floor),
                    None => {}
                }
            }
            if let Some(f) = form {
                let plain = role.strip_suffix('h').unwrap_or(role);
                let kept = f.except.iter().any(|e| e.consumer == cc && e.role == plain);
                if !kept && l < f.l {
                    // the form's number binds: the table names the pair, it is not a default
                    l = f.l;
                    role_defaulted = false;
                }
            }
            // SM120 silicon: 64-bit integer predicate compares (`ISETP.*.S64` / `ISETP.*.U64`)
            // carry a +1 cycle silicon floor over 32-bit `ISETP`: 6 cycles for predicate operands
            // (`role == "p"`, S05 FAIL / S06 PASS) and 14 cycles for branch/instruction guards
            // (`role == "g" || role == "gc"`, S13 FAIL / S14 PASS).
            if pc == "ISETP"
                && prod.modifiers.iter().any(|m| matches!(m.as_str(), ".S64" | ".U64"))
            {
                if role == "p" {
                    l = l.max(self.defaults.pred_operand.max(6));
                } else if role == "g" || role == "gc" {
                    l = l.max(14);
                }
            }
            // sm_103a silicon cliff (live B300 CUTLASS + EP2 MegaMoE bisection): `UIMAD.WIDE`
            // writes `URd:URd+1` with a 7-cycle RAW latency floor to ANY consumer (UMOV, UIMAD,
            // UIADD3, etc.; S02/5c fails with CUDA 715 / Xid 13, ptxas=7).
            if self.arch == "sm_103a"
                && pc == "UIMAD"
                && prod.modifiers.iter().any(|m| m == ".WIDE")
            {
                l = l.max(7);
            }
            // sm_103a STS.128 address aliasing guardrail (K4L3-e30-sts128): width-qualified
            // STS.128 requires >= 5 cycles on address role `a0` (`0xe30 MISALIGNED_ADDRESS` at
            // S04), even when bare `STS` / `STS.64` carries a tighter silicon cell (e.g.
            // `LOP3 -> STS a0 = 3`).
            if self.arch == "sm_103a"
                && cons.opcode == "STS"
                && cons.modifiers.iter().any(|m| m == ".128")
                && role == "a0"
            {
                l = l.max(5);
            }
            defaulted |= role_defaulted;
            best = best.max(l);
        }
        (best.saturating_add(self.margin).min(CAP), defaulted)
    }

    /// Required WAW issue distance behind a warp-cooperative MMA destination register (`Rd..Rd+3`)
    /// before a non-MMA writer may overwrite that register.
    pub(crate) fn mma_waw_latency(&self) -> u8 {
        let base = if self.mma.to_waw > 0 { self.mma.to_waw } else { self.mma.to_data };
        if base == 0 {
            0
        } else {
            base.saturating_add(self.margin).min(CAP)
        }
    }

    /// Resources an instruction USES (it must keep the spacing to the last holder) and
    /// DEFINES (later members must keep a spacing to it): indices into `resources`.
    pub(crate) fn resource_use_def(&self, insn: &Instruction) -> (Vec<usize>, Vec<usize>) {
        let class = dep_class(insn);
        let op = insn.opcode.as_str();
        let member = |r: &ResourceJson| r.members.iter().any(|m| m == &class || m == op);
        let mut uses = Vec::new();
        let mut defs = Vec::new();
        for (i, r) in self.resources.iter().enumerate() {
            if member(r) {
                uses.push(i);
                defs.push(i);
            }
        }
        // `then`: a member of resource A is also a holder of the resources A names
        for r in self.resources.iter() {
            if !member(r) {
                continue;
            }
            if let Some(then) = &r.then {
                for name in then.keys() {
                    if let Some(j) = self.resources.iter().position(|x| &x.name == name) {
                        if !defs.contains(&j) {
                            defs.push(j);
                        }
                    }
                }
            }
        }
        (uses, defs)
    }

    /// Spacing a member `cons` of resource `ri` must keep to the holder `prod`.
    pub(crate) fn resource_spacing(&self, prod: &Instruction, ri: usize) -> u8 {
        let r = &self.resources[ri];
        let class = dep_class(prod);
        let op = prod.opcode.as_str();
        let mut best = 1u8;
        if r.members.iter().any(|m| m == &class || m == op) {
            let width_key = if op == "STS" {
                if prod.modifiers.iter().any(|m| m == ".128") {
                    Some("STS.128")
                } else if prod.modifiers.iter().any(|m| m == ".64") {
                    Some("STS.64")
                } else {
                    None
                }
            } else {
                None
            };
            best = match r.spacing_by_first.as_ref().and_then(|by| {
                width_key
                    .and_then(|wk| by.get(wk))
                    .or_else(|| by.get(&class))
                    .or_else(|| by.get(op))
            }) {
                Some(v) => *v,
                None => r.spacing.unwrap_or(1),
            };
        }
        // a holder through a resource's `then` (its own included: BAR -> BAR)
        for other in self.resources.iter() {
            if !other.members.iter().any(|m| m == &class || m == op) {
                continue;
            }
            if let Some(then) = &other.then {
                if let Some(v) = then.get(&r.name) {
                    best = best.max(*v);
                }
            }
        }
        best
    }

    /// `resource_spacing`, with the one difference an edition can make: a pair of member classes
    /// it names keeps ITS spacing instead of the resource's (a `then` spacing of another resource
    /// the holder belongs to still applies). Without an edition entry: `resource_spacing`.
    pub(crate) fn resource_spacing_between(&self, prod: &Instruction, cons: &Instruction, ri: usize) -> u8 {
        let base = self.resource_spacing(prod, ri);
        if self.resource_pairs.is_empty() {
            return base;
        }
        let Some(&l) = self.resource_pairs.get(&(ri, dep_class(prod), dep_class(cons))) else {
            return base;
        };
        let r = &self.resources[ri];
        let class = dep_class_str(prod);
        let op = prod.opcode.as_str();
        let mut best = l.max(1);
        for other in self.resources.iter() {
            if !other.members.iter().any(|m| m == class || m == op) {
                continue;
            }
            if let Some(v) = other.then.as_ref().and_then(|then| then.get(&r.name)) {
                best = best.max(*v);
            }
        }
        best.min(base)
    }

    fn resource_spacing_between_fast(
        &self,
        prod: &Instruction,
        prod_sem: &Sem,
        cons_sem: &Sem,
        ri: usize,
    ) -> u8 {
        let base = prod_sem
            .res_base_spacing
            .iter()
            .find(|&&(r, _)| r == ri)
            .map(|&(_, s)| s)
            .unwrap_or_else(|| self.resource_spacing(prod, ri));
        if self.resource_pairs_fast.is_empty() {
            return base;
        }
        let Some(&l) = self.resource_pairs_fast.get(&(ri, prod_sem.class_id, cons_sem.class_id)) else {
            return base;
        };
        let r = &self.resources[ri];
        let class = dep_class_str(prod);
        let op = prod.opcode.as_str();
        let mut best = l.max(1);
        for other in self.resources.iter() {
            if !other.members.iter().any(|m| m == class || m == op) {
                continue;
            }
            if let Some(v) = other.then.as_ref().and_then(|then| then.get(&r.name)) {
                best = best.max(*v);
            }
        }
        best.min(base)
    }
}

/// Zero-allocation producer / consumer class of the table.
pub(crate) fn dep_class_str(insn: &Instruction) -> &str {
    let op = insn.opcode.as_str();
    let has = |m: &str| insn.modifiers.iter().any(|x| x == m);
    match op {
        "F2FP" => {
            if insn.modifiers.iter().any(|m| m.starts_with(".PACK")) {
                "F2FP.PACK"
            } else if insn.modifiers.iter().any(|m| m.starts_with(".UNPACK")) {
                "F2FP.UNPACK"
            } else {
                op
            }
        }
        "IADD3" if has(".X") => "IADD3.X",
        "IADD" if has(".X") => "IADD.X",
        "UIADD3" if has(".X") => "UIADD3.X",
        "IMAD" => {
            if has(".WIDE") {
                "IMAD.WIDE"
            } else if has(".HI") {
                "IMAD.HI"
            } else {
                // .MOV / .IADD / .SHL / .SHR are display aliases of the same word (the source text
                // `IMAD R5, R5, 0x4, RZ` disassembles as IMAD.SHL): one class, whatever the spelling
                op
            }
        }
        "HADD2" if has(".F32") => "HADD2.F32",
        "MOV" if has(".64") => "MOV.64",
        _ => op,
    }
}

/// Producer / consumer class of the table (mirror of `tools/stallfloor/` and of the census
/// miner): the base opcode with the distinctions the latencies were found to depend on.
pub fn dep_class(insn: &Instruction) -> String {
    dep_class_str(insn).to_string()
}
/// The registers an instruction defines, for the dependency walk: the scheduler's destinations
/// ([`sp::dest_regs`]). BUG-491: a `CS2R` without `.32` defines the pair `Rd:Rd+1` there -- this
/// walk took the second register on its own for one commit, before the convention had it; a
/// reader of `Rd+1` is tied to the `CS2R` like a reader of `Rd` (KNOWN_ISSUES A40).
fn dest_regs(ins: &Instruction) -> Vec<(bool, u16)> {
    sp::dest_regs(ins)
}

/// `key` is a register ABOVE the first one of `prod`'s multi-register result (the high half of
/// an `IMAD.WIDE` product, the second register of a `.64` result).
fn upper_result_register(prod: &Instruction, key: u16) -> bool {
    if key >= KEY_PRED {
        return false;
    }
    let dests = dest_regs(prod);
    let gpr = |k: u16| dests.iter().any(|(uniform, d)| !*uniform && *d == k);
    gpr(key) && dests.iter().any(|(uniform, d)| !*uniform && *d < key)
}

/// Precomputed zero-allocation role IDs for one `(cons, key)` pair using pre-extracted
/// wide-operand widths (`!is_def && width > 1`, split by `R` vs `UR` domain) and destination keys.
/// Mirrors [`roles_of`] bit-for-bit (including A99 UR u0/width and A107 .F32x2 pair rules).
fn roles_of_ids_into(
    cons: &Instruction,
    key: u16,
    dests: &[(bool, u16)],
    r_widths: &[(u8, u16)],
    ur_widths: &[(u8, u16)],
    out: &mut Vec<u8>,
) {
    let start = out.len();
    let is_ctrl = sp::is_control_flow(cons.opcode.as_str());
    if (KEY_PRED..KEY_UNI).contains(&key) || key >= KEY_UPRED {
        let uniform = key >= KEY_UNI;
        let n = if uniform { key - KEY_UPRED } else { key - KEY_PRED } as u8;
        if let Some(g) = &cons.guard {
            if g.pred == n && g.uniform == uniform {
                out.push(if is_ctrl { ROLE_GC } else { ROLE_G });
            }
        }
        let named = cons.operands.iter().any(|o| match o {
            Operand::Pred { num, .. } => !uniform && *num == n,
            Operand::UPred { num, .. } => uniform && *num == n,
            _ => false,
        });
        if named {
            // RD8 Front U C11: `BRA.U UP0, label` operand-0 condition (no @UP guard) takes role "p"
            // (sm_103a L=8, sm_120 scheduling floor L=13), distinct from `@UP0 BRA` guard role "gc" (10c, K4-L L6-2).
            let is_bra_u = cons.opcode_full == "BRA.U" && uniform;
            out.push(if is_ctrl && !is_bra_u { ROLE_GC } else { ROLE_P });
        }
        if out.len() == start {
            out.push(ROLE_STAR);
        } else {
            out[start..].sort_unstable();
            let mut w = start + 1;
            for r in (start + 1)..out.len() {
                if out[r] != out[w - 1] {
                    out[w] = out[r];
                    w += 1;
                }
            }
            out.truncate(w);
        }
        return;
    }
    let op = cons.opcode.as_str();
    let is_indirect_branch = matches!(op, "BRX" | "BRXU" | "JMX" | "JMXU" | "RET" | "PRET");
    let has_64_mod = cons
        .opcode_full
        .split('.')
        .any(|m| matches!(m, "64" | "S64" | "U64" | "F64"));
    let is_wide_64_op = matches!(
        op,
        "IADD" | "MOV" | "UMOV" | "SEL" | "USEL" | "UIADD3" | "I2F" | "ISETP" | "UISETP" | "IMNMX" | "UIMNMX"
    ) && has_64_mod;
    let is_wide_addend_op = cons.modifiers.iter().any(|m| m == ".WIDE");
    let wide_addend_pos: Option<usize> = if is_wide_addend_op {
        let mut np = 0usize;
        let mut last_pos = None;
        for o in &cons.operands {
            if !matches!(o, Operand::Pred { .. } | Operand::UPred { .. }) {
                last_pos = Some(np);
                np += 1;
            }
        }
        last_pos.filter(|&p| p >= 2)
    } else {
        None
    };
    let r_width_of = |base: u8, pos: usize| -> u16 {
        let mut w = if r_widths.is_empty() {
            1
        } else {
            r_widths
                .iter()
                .filter(|&&(b, _)| b == base)
                .map(|&(_, w)| w)
                .max()
                .unwrap_or(1)
                .max(1)
        };
        if (is_wide_64_op && (pos > 0 || matches!(op, "ISETP" | "UISETP")))
            || matches!(op, "BRX" | "JMX" | "RET")
            || Some(pos) == wide_addend_pos
            || (pos > 0 && crate::sync_class::fp32x2_operand_is_pair(cons, pos))
        {
            w = w.max(2);
        } else if matches!(op, "QMMA" | "HMMA" | "IMMA" | "DMMA" | "OMMA") {
            let is_1688_non_tf32 = op == "HMMA"
                && cons.modifiers.iter().any(|m| m == ".1688")
                && !cons.modifiers.iter().any(|m| m == ".TF32");
            let mw = match pos {
                1 => {
                    if is_1688_non_tf32 {
                        2
                    } else {
                        4
                    }
                }
                2 => {
                    if is_1688_non_tf32 {
                        1
                    } else {
                        2
                    }
                }
                3 => 4,
                _ => 1,
            };
            w = w.max(mw);
        }
        w
    };
    let ur_width_of = |base: u8, pos: usize| -> u16 {
        let mut w = if ur_widths.is_empty() {
            1
        } else {
            ur_widths
                .iter()
                .filter(|&&(b, _)| b == base)
                .map(|&(_, w)| w)
                .max()
                .unwrap_or(1)
                .max(1)
        };
        if (is_wide_64_op && (pos > 0 || matches!(op, "ISETP" | "UISETP")))
            || Some(pos) == wide_addend_pos
            || matches!(op, "DFMA" | "DADD" | "DMUL" | "DSETP" | "D2I" | "I2D")
            || (pos > 0 && crate::sync_class::fp32x2_operand_is_pair(cons, pos))
        {
            w = w.max(2);
        }
        w
    };
    let mut npos: usize = 0;
    for o in cons.operands.iter() {
        let is_pred = matches!(o, Operand::Pred { .. } | Operand::UPred { .. });
        let pos = npos;
        if !is_pred {
            npos += 1;
        }
        let pos_u8 = pos as u8;
        match o {
            Operand::Reg { num, .. } if *num != 255 && key < KEY_PRED => {
                let b = *num as u16;
                if key >= b && key < b + r_width_of(*num, pos) {
                    if pos == 0 && !is_indirect_branch && dests.contains(&(false, key)) {
                        continue;
                    }
                    if pos < 32 {
                        out.push(if key > b { ROLE_RH_BASE + pos_u8 } else { ROLE_R_BASE + pos_u8 });
                    } else {
                        out.push(ROLE_STAR);
                    }
                }
            }
            Operand::Addr { base_reg: Some(b), .. }
            | Operand::Desc { base_reg: Some(b), .. }
            | Operand::ConstMem { base_reg: Some(b), .. }
                if key < KEY_PRED =>
            {
                let bb = *b as u16;
                if *b != 255 && key >= bb && key < bb + r_width_of(*b, pos).max(2) {
                    if pos < 32 {
                        out.push(if key > bb { ROLE_AH_BASE + pos_u8 } else { ROLE_A_BASE + pos_u8 });
                    } else {
                        out.push(ROLE_STAR);
                    }
                }
            }
            Operand::UReg { num, is_zero, .. } if !*is_zero && (KEY_UNI..KEY_UPRED).contains(&key) => {
                let target = key - KEY_UNI;
                let b = *num as u16;
                let w = ur_width_of(*num, pos);
                if target >= b && target < b + w {
                    if pos == 0 && !is_indirect_branch && dests.contains(&(true, target)) {
                        continue;
                    }
                    out.push(if pos < 32 { ROLE_U_BASE + pos_u8 } else { ROLE_STAR });
                }
            }
            Operand::Addr { ur_reg: Some(u), .. } | Operand::ConstMem { ur_reg: Some(u), .. }
                if *u < 255 && (KEY_UNI..KEY_UPRED).contains(&key) =>
            {
                let rel = (key - KEY_UNI) as i32 - (*u as i32);
                if rel == 0
                    || (rel > 0
                        && rel <= 6
                        && matches!(
                            cons.opcode.as_str(),
                            "UTMALDG" | "UTMASTG" | "UTMAPF" | "UBLKCP" | "UBLKPF" | "UBLKRED" | "CCTL" | "UTMACCTL"
                        ))
                {
                    out.push(if pos < 32 { ROLE_U_BASE + pos_u8 } else { ROLE_STAR });
                }
            }
            Operand::Desc { ur_idx, .. } if *ur_idx < 255 && (KEY_UNI..KEY_UPRED).contains(&key) => {
                if *ur_idx as u16 == key - KEY_UNI || (*ur_idx as u16) + 1 == key - KEY_UNI {
                    out.push(if pos < 32 { ROLE_U_BASE + pos_u8 } else { ROLE_STAR });
                }
            }
            Operand::Label(s) if (KEY_UNI..KEY_UPRED).contains(&key) => {
                if let Some((u, is_pair)) = crate::sync_class::desc_label_ur(s) {
                    let target = key - KEY_UNI;
                    if u as u16 == target
                        || ((is_pair || (pos == 5 && cons.opcode.starts_with("UTC"))) && (u as u16) + 1 == target)
                    {
                        out.push(if pos < 32 { ROLE_U_BASE + pos_u8 } else { ROLE_STAR });
                    }
                }
            }
            _ => {}
        }
    }
    if out.len() == start {
        out.push(ROLE_STAR);
    } else if out.len() - start > 1 {
        out[start..].sort_unstable();
        let mut w = start + 1;
        for r in (start + 1)..out.len() {
            if out[r] != out[w - 1] {
                out[w] = out[r];
                w += 1;
            }
        }
        out.truncate(w);
    }
}

/// Operand roles in which `cons` reads `key` (several when the register is named twice;
/// `*` when no operand names it — a span the role scan does not resolve). A register above the
/// named one of a multi-register operand (the high half of a 64-bit addend or address) has the
/// role of the operand with an `h`.
fn roles_of(cons: &Instruction, key: u16) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let is_ctrl = sp::is_control_flow(cons.opcode.as_str());
    if (KEY_PRED..KEY_UNI).contains(&key) || key >= KEY_UPRED {
        let uniform = key >= KEY_UNI;
        let n = if uniform { key - KEY_UPRED } else { key - KEY_PRED } as u8;
        if let Some(g) = &cons.guard {
            if g.pred == n && g.uniform == uniform {
                out.push(if is_ctrl { "gc".into() } else { "g".into() });
            }
        }
        let named = cons.operands.iter().any(|o| match o {
            Operand::Pred { num, .. } => !uniform && *num == n,
            Operand::UPred { num, .. } => uniform && *num == n,
            _ => false,
        });
        if named {
            // RD8 Front U C11: `BRA.U UP0, label` operand-0 condition takes role "p" (sm_103a L=8,
            // sm_120 scheduling floor L=13), distinct from `@UP0 BRA` guard role "gc" (L=10 preserved for K4-L L6-2).
            let is_bra_u = cons.opcode_full == "BRA.U" && uniform;
            out.push(if is_ctrl && !is_bra_u { "gc".into() } else { "p".into() });
        }
        if out.is_empty() {
            out.push("*".into());
        }
        return out;
    }
    let rx = crate::reg_liveness::reg_xfer(cons);
    let r_widths: Vec<(u8, usize)> = rx
        .spans
        .iter()
        .filter(|s| !s.is_def && s.dom == crate::reg_liveness::RegDom::R)
        .map(|s| (s.base, s.width))
        .collect();
    let ur_widths: Vec<(u8, usize)> = rx
        .spans
        .iter()
        .filter(|s| !s.is_def && s.dom == crate::reg_liveness::RegDom::UR)
        .map(|s| (s.base, s.width))
        .collect();
    let op = cons.opcode.as_str();
    let is_indirect_branch = matches!(op, "BRX" | "BRXU" | "JMX" | "JMXU" | "RET" | "PRET");
    let has_64_mod = cons
        .opcode_full
        .split('.')
        .any(|m| matches!(m, "64" | "S64" | "U64" | "F64"));
    let is_wide_64_op = matches!(
        op,
        "IADD" | "MOV" | "UMOV" | "SEL" | "USEL" | "UIADD3" | "I2F" | "ISETP" | "UISETP" | "IMNMX" | "UIMNMX"
    ) && has_64_mod;
    let is_wide_addend_op = cons.modifiers.iter().any(|m| m == ".WIDE");
    let wide_addend_pos: Option<usize> = if is_wide_addend_op {
        let mut np = 0usize;
        let mut last_pos = None;
        for o in &cons.operands {
            if !matches!(o, Operand::Pred { .. } | Operand::UPred { .. }) {
                last_pos = Some(np);
                np += 1;
            }
        }
        last_pos.filter(|&p| p >= 2)
    } else {
        None
    };
    let r_width_of = |base: u8, pos: usize| -> u16 {
        let mut w = r_widths
            .iter()
            .filter(|(b, _)| *b == base)
            .map(|(_, w)| *w as u16)
            .max()
            .unwrap_or(1)
            .max(1);
        if (is_wide_64_op && (pos > 0 || matches!(op, "ISETP" | "UISETP")))
            || matches!(op, "BRX" | "JMX" | "RET")
            || Some(pos) == wide_addend_pos
            || (pos > 0 && crate::sync_class::fp32x2_operand_is_pair(cons, pos))
        {
            w = w.max(2);
        } else if matches!(op, "QMMA" | "HMMA" | "IMMA" | "DMMA" | "OMMA") {
            let is_1688_non_tf32 = op == "HMMA"
                && cons.modifiers.iter().any(|m| m == ".1688")
                && !cons.modifiers.iter().any(|m| m == ".TF32");
            let mw = match pos {
                1 => {
                    if is_1688_non_tf32 {
                        2
                    } else {
                        4
                    }
                }
                2 => {
                    if is_1688_non_tf32 {
                        1
                    } else {
                        2
                    }
                }
                3 => 4,
                _ => 1,
            };
            w = w.max(mw);
        }
        w
    };
    let ur_width_of = |base: u8, pos: usize| -> u16 {
        let mut w = ur_widths
            .iter()
            .filter(|(b, _)| *b == base)
            .map(|(_, w)| *w as u16)
            .max()
            .unwrap_or(1)
            .max(1);
        if (is_wide_64_op && (pos > 0 || matches!(op, "ISETP" | "UISETP")))
            || Some(pos) == wide_addend_pos
            || matches!(op, "DFMA" | "DADD" | "DMUL" | "DSETP" | "D2I" | "I2D")
            || (pos > 0 && crate::sync_class::fp32x2_operand_is_pair(cons, pos))
        {
            w = w.max(2);
        }
        w
    };
    let dests: Vec<(bool, u16)> = dest_regs(cons);
    let mut npos: usize = 0;
    for o in cons.operands.iter() {
        let is_pred = matches!(o, Operand::Pred { .. } | Operand::UPred { .. });
        let pos = npos;
        if !is_pred {
            npos += 1;
        }
        match o {
            Operand::Reg { num, .. } if *num != 255 && key < KEY_PRED => {
                let b = *num as u16;
                if key >= b && key < b + r_width_of(*num, pos) {
                    // the destination slot: position 0 of an instruction that writes the register
                    // (indirect branches like `BRX R50` read R50:R51 at pos=0 and never write it)
                    if pos == 0 && !is_indirect_branch && dests.contains(&(false, key)) {
                        continue;
                    }
                    // the upper registers of a multi-register operand are their own role (`r3h`:
                    // the high half of a 64-bit addend is read later than its low half)
                    out.push(if key > b { format!("r{pos}h") } else { format!("r{pos}") });
                }
            }
            Operand::Addr { base_reg: Some(b), .. }
            | Operand::Desc { base_reg: Some(b), .. }
            | Operand::ConstMem { base_reg: Some(b), .. }
                if key < KEY_PRED =>
            {
                let bb = *b as u16;
                if *b != 255 && key >= bb && key < bb + r_width_of(*b, pos).max(2) {
                    out.push(if key > bb { format!("a{pos}h") } else { format!("a{pos}") });
                }
            }
            Operand::UReg { num, is_zero, .. } if !*is_zero && (KEY_UNI..KEY_UPRED).contains(&key) => {
                let target = key - KEY_UNI;
                let b = *num as u16;
                let w = ur_width_of(*num, pos);
                if target >= b && target < b + w {
                    if pos == 0 && !is_indirect_branch && dests.contains(&(true, target)) {
                        continue;
                    }
                    out.push(format!("u{pos}"));
                }
            }
            Operand::Addr { ur_reg: Some(u), .. } | Operand::ConstMem { ur_reg: Some(u), .. }
                if *u < 255 && (KEY_UNI..KEY_UPRED).contains(&key) =>
            {
                let rel = (key - KEY_UNI) as i32 - (*u as i32);
                if rel == 0
                    || (rel > 0
                        && rel <= 6
                        && matches!(
                            cons.opcode.as_str(),
                            "UTMALDG" | "UTMASTG" | "UTMAPF" | "UBLKCP" | "UBLKPF" | "UBLKRED" | "CCTL" | "UTMACCTL"
                        ))
                {
                    out.push(format!("u{pos}"));
                }
            }
            Operand::Desc { ur_idx, .. } if *ur_idx < 255 && (KEY_UNI..KEY_UPRED).contains(&key) => {
                if *ur_idx as u16 == key - KEY_UNI || (*ur_idx as u16) + 1 == key - KEY_UNI {
                    out.push(format!("u{pos}"));
                }
            }
            Operand::Label(s) if (KEY_UNI..KEY_UPRED).contains(&key) => {
                if let Some((u, is_pair)) = crate::sync_class::desc_label_ur(s) {
                    let target = key - KEY_UNI;
                    if u as u16 == target || ((is_pair || (pos == 5 && cons.opcode.starts_with("UTC"))) && (u as u16) + 1 == target) {
                        out.push(format!("u{pos}"));
                    }
                }
            }
            _ => {}
        }
    }
    if out.is_empty() {
        out.push("*".into());
    }
    out.sort();
    out.dedup();
    out
}

fn key_of(uniform: bool, k: u16) -> u16 {
    if uniform {
        KEY_UNI + k
    } else {
        k // GPRs 0..254, vector predicates PRED_KEY + n
    }
}

/// One reaching definition: (key, defining instruction, minimum elapsed issue cycles).
pub(crate) type Entry = (u16, u32, u8);

pub(crate) struct Flow {
    pub(crate) succ: Vec<Vec<usize>>,
    pub(crate) pred: Vec<Vec<usize>>,
    /// i -> i + 1 is an execution edge
    pub(crate) falls: Vec<bool>,
}

pub(crate) fn build_flow(insns: &[Instruction]) -> Flow {
    let n = insns.len();
    // CUBIT_SYNC_CLASSES: the control-flow graph of nvcc's layout (`cfg_flow`): `BRA.DIV` falls
    // through, a register-indirect dispatch reaches its case blocks -- with the text walk below
    // the fast path behind every `BRA.DIV` is unreachable and stays unlegalised.
    if crate::sync_class::enabled() {
        let c = crate::cfg_flow::Cfg::build(insns);
        let falls: Vec<bool> = (0..n).map(|i| c.succ[i].contains(&(i + 1))).collect();
        return Flow { succ: c.succ, pred: c.pred, falls };
    }
    let mut addr2idx: HashMap<u32, usize> = HashMap::new();
    for (i, ins) in insns.iter().enumerate() {
        let a = if ins.addr > 0 || i == 0 { ins.addr } else { (i * 16) as u32 };
        addr2idx.entry(a).or_insert(i);
    }
    let mut succ = vec![Vec::new(); n];
    let mut falls = vec![false; n];
    for (i, ins) in insns.iter().enumerate() {
        let op = ins.opcode.as_str();
        let guarded = ins.guard.as_ref().is_some_and(|g| g.pred < 7);
        let pred_operand = ins.operands.iter().any(
            |o| matches!(o, Operand::Pred { num, .. } | Operand::UPred { num, .. } if *num < 7),
        );
        let unconditional = !guarded && !pred_operand;
        let mut fall = true;
        if matches!(op, "EXIT" | "RET") {
            fall = !unconditional;
        } else if matches!(op, "BRA" | "JMP") {
            if let Some(t) = sp::branch_target(ins) {
                if let Some(&ti) = addr2idx.get(&t) {
                    succ[i].push(ti);
                    fall = !unconditional;
                }
            }
        }
        if fall && i + 1 < n {
            succ[i].push(i + 1);
            falls[i] = true;
        }
    }
    let mut pred = vec![Vec::new(); n];
    for (i, ss) in succ.iter().enumerate() {
        for &s in ss {
            if !pred[s].contains(&i) {
                pred[s].push(i);
            }
        }
    }
    Flow { succ, pred, falls }
}

pub(crate) struct Sem {
    /// (key, role-independent) keys read / written by the instruction
    pub(crate) uses: Vec<u16>,
    pub(crate) defs: Vec<u16>,
    pub(crate) guarded: bool,
    pub(crate) res_uses: Vec<usize>,
    pub(crate) res_defs: Vec<usize>,
    /// scoreboards the instruction waits on / sets (write or read barrier)
    pub(crate) bar_uses: Vec<u8>,
    pub(crate) bar_defs: Vec<u8>,
    /// SM120 `sync_classes=0` complete URF def set (`0..=254`) for out-of-order WAW tracking
    /// (empty when `sync_classes=1` or non-SM120, avoiding any RAW changes on default baselines).
    pub(crate) urf_waw_defs: Vec<u8>,
    // ── Precomputed zero-allocation metadata for latency_fast / needs_of ──
    class_id: u16,
    is_mma_class: bool,
    is_warp_mma: bool,
    is_uimad_wide: bool,
    skip_raw_prod: bool,
    is_settle_word: bool,
    min_gpr_def: u16,
    has_result_high: bool,
    producer_form_idx: Option<usize>,
    res_base_spacing: Vec<(usize, u8)>,
    /// Flat buffer of `u8` role IDs for each key in `uses`, indexed by `use_role_spans`.
    use_roles: Vec<u8>,
    use_role_spans: Vec<(u16, u8)>,
}

impl Sem {
    #[inline]
    fn roles_for_use_idx(&self, idx: usize) -> &[u8] {
        let (start, len) = self.use_role_spans[idx];
        &self.use_roles[start as usize..(start as usize + len as usize)]
    }
}

pub(crate) fn semantics(insns: &[Instruction], t: &DepLatTable) -> Vec<Sem> {
    let sync_on = crate::sync_class::enabled();
    insns
        .iter()
        .map(|ins| {
            let (raw_dests, raw_srcs, rx_opt) = sp::dest_and_src_regs_with_rx(ins);
            let mut uses: Vec<u16> = raw_srcs.iter().map(|&(u, k)| key_of(u, k)).collect();
            let mut defs: Vec<u16> = raw_dests.iter().map(|&(u, k)| key_of(u, k)).collect();
            // `ULOP3.LUT UPd, URd, URa, URb, URc, lut, UPin`: operand 1 is the uniform destination
            // `URd`, not a source (`scheduling_pass::src_regs_plain` starts scanning at operand 1).
            // Drop the phantom `URd` use unless `URd` is genuinely read in `operands[2..]`.
            if ins.opcode == "ULOP3" {
                if let (
                    Some(Operand::UPred { .. }),
                    Some(Operand::UReg { num: dst_u, is_zero: false, .. }),
                ) = (ins.operands.first(), ins.operands.get(1))
                {
                    let read_in_srcs = ins.operands.iter().skip(2).any(|o| {
                        matches!(o, Operand::UReg { num, is_zero, .. } if !*is_zero && *num == *dst_u)
                    });
                    if !read_in_srcs {
                        let phantom = KEY_UNI + *dst_u as u16;
                        uses.retain(|&k| k != phantom);
                    }
                }
            }
            // RD9 (`A129`): without `CUBIT_SYNC_CLASSES=1`, `scheduling_pass::{src,dest}_regs_plain`
            // skips operand 0 (`gdesc[UR]` / `[UR]`) on `tcgen05` ops and skips `UP0..UP6` defs on
            // `UISETP`/`UPLOP3`/`UIADD3`/`ULEA`/`ULOP3`/`VOTEU`. Surface both in `dep_stall` for
            // `sm_103a` / `tcgen05` so `CUBIT_SCHED2_LAT=sm103a CUBIT_SCHED2_LOWER=1` can never
            // drop `UISETP -> UTC*MMA` or `UMOV/UIADD3 -> gdesc_a` edges when `sync_classes=0`,
            // while keeping SM120 default-path and SM120 gate baselines 100% byte-identical.
            if !sync_on {
                let op = ins.opcode.as_str();
                if matches!(
                    op,
                    "UTCHMMA" | "UTCQMMA" | "UTCOMMA" | "UTCIMMA" | "UTCMMA" | "UTCBAR" | "UTCCP"
                ) {
                    if let Some(op0) = ins.operands.first() {
                        match op0 {
                            Operand::Label(s) => {
                                if let Some((u, is_pair)) = crate::sync_class::desc_label_ur(s) {
                                    uses.push(KEY_UNI + u as u16);
                                    if is_pair && u < 254 {
                                        uses.push(KEY_UNI + u as u16 + 1);
                                    }
                                }
                            }
                            Operand::Addr { ur_reg: Some(u), .. } if *u < 255 => {
                                uses.push(KEY_UNI + *u as u16);
                            }
                            _ => {}
                        }
                    }
                    if op.starts_with("UTC") {
                        if let Some(Operand::Label(s)) = ins.operands.get(5) {
                            if let Some((u, _)) = crate::sync_class::desc_label_ur(s) {
                                if u < 254 {
                                    uses.push(KEY_UNI + u as u16 + 1);
                                }
                            }
                        }
                    }
                }
                if t.arch == "sm_103a"
                    && matches!(
                        op,
                        "UISETP" | "UPLOP3" | "UIADD3" | "ULEA" | "ULOP3" | "VOTEU" | "UR2UP" | "R2UP"
                    )
                {
                    if let Some(Operand::UPred { num, .. }) = ins.operands.first() {
                        if *num < 7 {
                            defs.push(KEY_UPRED + *num as u16);
                        }
                    }
                    let vote_2op = op == "VOTEU"
                        && matches!(ins.operands.first(), Some(Operand::UPred { .. }));
                    if !vote_2op {
                        if let Some(Operand::UPred { num, .. }) = ins.operands.get(1) {
                            if *num < 7 {
                                defs.push(KEY_UPRED + *num as u16);
                            }
                        }
                    }
                }
            }
            uses.sort_unstable();
            uses.dedup();
            defs.sort_unstable();
            defs.dedup();
            // PT / UPT / RZ / URZ never carry a dependency (`@!UPT UIADD3 URZ, ...` writes nothing).
            // On sm_103a UR63 is a real register (URZ is 255 / is_zero=true), never strip KEY_UNI + 63!
            uses.retain(|k| *k != 255 && *k != KEY_PRED + 7 && *k != KEY_UNI + 255 && *k != KEY_UPRED + 7);
            defs.retain(|k| *k != 255 && *k != KEY_PRED + 7 && *k != KEY_UNI + 255 && *k != KEY_UPRED + 7);
            let (mut res_uses, mut res_defs) = if t.only_barriers {
                (Vec::new(), Vec::new())
            } else {
                t.resource_use_def(ins)
            };
            // CUBIT_SYNC_CLASSES: an instruction under `@!PT` never executes (ptxas's pads in
            // front of a run of `LDGSTS`, three `@!PT LDS RZ, [RZ]` at S01): no member of a pipe
            if sync_on && crate::sync_class::never_executes(ins) {
                uses.clear();
                defs.clear();
                res_uses.clear();
                res_defs.clear();
            }
            if t.only_barriers {
                uses.clear();
                defs.clear();
                res_uses.clear();
                res_defs.clear();
            }
            let mut bar_uses = Vec::new();
            let mut bar_defs = Vec::new();
            if t.barrier_arm > 0 {
                for b in 0..6u8 {
                    if (ins.ctrl.wait_mask >> b) & 1 == 1 {
                        bar_uses.push(b);
                    }
                }
                if ins.ctrl.write_bar < 6 {
                    bar_defs.push(ins.ctrl.write_bar);
                }
                if ins.ctrl.read_bar < 6 && !bar_defs.contains(&ins.ctrl.read_bar) {
                    bar_defs.push(ins.ctrl.read_bar);
                }
            }
            let class_str = dep_class_str(ins);
            let class_id = t.class_id(class_str);
            let is_mma_class = t.is_mma_class_id(class_id);
            let is_warp_mma = sp::is_warp_mma(ins.opcode.as_str());
            let is_uimad_wide = ins.opcode == "UIMAD" && ins.modifiers.iter().any(|m| m == ".WIDE");
            let skip_raw_prod = !is_warp_mma && (left_to_its_barrier(ins) || t.is_variable(ins));
            let is_settle_word = (sync_on || t.landing_rows) && !t.only_barriers && crate::sync_class::is_settle_word(ins);
            let min_gpr_def = defs
                .iter()
                .copied()
                .filter(|&k| k < KEY_PRED)
                .min()
                .unwrap_or(u16::MAX);
            let has_result_high = t
                .result_high_ids
                .as_ref()
                .is_some_and(|(prods, _)| class_id != UNKNOWN_CLASS && prods.contains(&class_id));
            let producer_form_idx = if class_id == UNKNOWN_CLASS || t.producer_forms_fast.is_empty() {
                None
            } else {
                t.producer_forms_fast.iter().position(|f| {
                    f.producer_id == class_id
                        && f.with.iter().all(|m| ins.modifiers.iter().any(|x| x == m))
                        && !f.without.iter().any(|m| ins.modifiers.iter().any(|x| x == m))
                })
            };
            let res_base_spacing: Vec<(usize, u8)> = res_defs
                .iter()
                .map(|&ri| (ri, t.resource_spacing(ins, ri)))
                .collect();

            // Precompute consumer role IDs for every key in `uses` ONCE (zero reg_xfer during needs_of!).
            let mut use_roles: Vec<u8> = Vec::with_capacity(uses.len());
            let mut use_role_spans: Vec<(u16, u8)> = Vec::with_capacity(uses.len());
            if !uses.is_empty() {
                let needs_reg_widths = uses
                    .iter()
                    .any(|&k| k < KEY_PRED || (KEY_UNI..KEY_UPRED).contains(&k));
                let mut r_widths: Vec<(u8, u16)> = Vec::new();
                let mut ur_widths: Vec<(u8, u16)> = Vec::new();
                if needs_reg_widths {
                    let rx_owned;
                    let rx = match rx_opt.as_ref() {
                        Some(rx) => rx,
                        None => {
                            rx_owned = crate::reg_liveness::reg_xfer(ins);
                            &rx_owned
                        }
                    };
                    for sp in &rx.spans {
                        if !sp.is_def && sp.width > 1 {
                            match sp.dom {
                                crate::reg_liveness::RegDom::R => r_widths.push((sp.base, sp.width as u16)),
                                crate::reg_liveness::RegDom::UR => ur_widths.push((sp.base, sp.width as u16)),
                            }
                        }
                    }
                }
                for &key in &uses {
                    let start = use_roles.len() as u16;
                    roles_of_ids_into(ins, key, &raw_dests, &r_widths, &ur_widths, &mut use_roles);
                    let len = (use_roles.len() - start as usize) as u8;
                    use_role_spans.push((start, len));
                }
            }

            let mut urf_waw_defs: Vec<u8> = Vec::new();
            if !sync_on && t.arch == "sm_120" && !t.only_barriers && t.defaults.uniform > 0 {
                for &k in &defs {
                    if (KEY_UNI..KEY_UPRED).contains(&k) {
                        urf_waw_defs.push((k - KEY_UNI) as u8);
                    }
                }
                urf_waw_defs.extend(sm120_extra_urf_waw_defs(ins));
                urf_waw_defs.sort_unstable();
                urf_waw_defs.dedup();
            }

            Sem {
                uses,
                defs,
                guarded: ins.guard.as_ref().is_some_and(|g| g.pred < 7),
                res_uses,
                res_defs,
                bar_uses,
                bar_defs,
                urf_waw_defs,
                class_id,
                is_mma_class,
                is_warp_mma,
                is_uimad_wide,
                skip_raw_prod,
                is_settle_word,
                min_gpr_def,
                has_result_high,
                producer_form_idx,
                res_base_spacing,
                use_roles,
                use_role_spans,
            }
        })
        .collect()
}

/// Does the instruction end the reaching definitions of key `k` that enter it (`transfer`)?
pub(crate) fn ends_key(sem: &Sem, k: u16) -> bool {
    if k >= KEY_URF_WAW {
        let u = (k - KEY_URF_WAW) as u8;
        sem.urf_waw_defs.contains(&u) && !sem.guarded
    } else if k >= KEY_BAR {
        // the barrier is re-set, or waited (its setter is then complete: nothing left to arm)
        let b = (k - KEY_BAR) as u8;
        sem.bar_defs.contains(&b) || sem.bar_uses.contains(&b)
    } else if k >= KEY_RES {
        sem.res_defs.contains(&((k - KEY_RES) as usize)) && !sem.guarded
    } else {
        sem.defs.contains(&k) && !sem.guarded
    }
}

#[inline]
fn defines_key(sem: &Sem, k: u16) -> bool {
    if k >= KEY_URF_WAW {
        sem.urf_waw_defs.contains(&((k - KEY_URF_WAW) as u8))
    } else if k >= KEY_BAR {
        sem.bar_defs.contains(&((k - KEY_BAR) as u8))
    } else if k >= KEY_RES {
        sem.res_defs.contains(&((k - KEY_RES) as usize))
    } else {
        sem.defs.contains(&k)
    }
}

/// OUT state of instruction `i` from its IN state, optionally pruning entries whose elapsed
/// distance reaches `prune_at` (sound whenever no table requirement can exceed `prune_at`).
pub(crate) fn transfer_pruned(i: usize, st: &[Entry], sem: &Sem, stall: u8, prune_at: Option<u8>) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::with_capacity(
        st.len() + sem.defs.len() + sem.res_defs.len() + sem.bar_defs.len() + sem.urf_waw_defs.len(),
    );
    let i_u32 = i as u32;
    let new_elapsed = stall.min(CAP);
    match prune_at {
        Some(limit) => {
            for &e in st {
                let next_e = e.2.saturating_add(stall).min(CAP);
                if next_e >= limit {
                    continue;
                }
                if ends_key(sem, e.0) {
                    continue;
                }
                if e.1 == i_u32 && defines_key(sem, e.0) {
                    continue;
                }
                out.push((e.0, e.1, next_e));
            }
            if new_elapsed < limit {
                for &k in &sem.defs {
                    out.push((k, i_u32, new_elapsed));
                }
                for &r in &sem.res_defs {
                    out.push((KEY_RES + r as u16, i_u32, new_elapsed));
                }
                for &b in &sem.bar_defs {
                    out.push((KEY_BAR + b as u16, i_u32, new_elapsed));
                }
                for &u in &sem.urf_waw_defs {
                    out.push((KEY_URF_WAW + u as u16, i_u32, new_elapsed));
                }
            }
        }
        None => {
            for &e in st {
                if ends_key(sem, e.0) {
                    continue;
                }
                if e.1 == i_u32 && defines_key(sem, e.0) {
                    continue;
                }
                out.push((e.0, e.1, e.2.saturating_add(stall).min(CAP)));
            }
            for &k in &sem.defs {
                out.push((k, i_u32, new_elapsed));
            }
            for &r in &sem.res_defs {
                out.push((KEY_RES + r as u16, i_u32, new_elapsed));
            }
            for &b in &sem.bar_defs {
                out.push((KEY_BAR + b as u16, i_u32, new_elapsed));
            }
            for &u in &sem.urf_waw_defs {
                out.push((KEY_URF_WAW + u as u16, i_u32, new_elapsed));
            }
        }
    }
    out.sort_unstable();
    out
}

/// OUT state of instruction `i` from its IN state: its own definitions (a guarded write
/// does not kill the older ones), then every distance advanced by its stall.
pub(crate) fn transfer(i: usize, st: &[Entry], sem: &Sem, stall: u8) -> Vec<Entry> {
    transfer_pruned(i, st, sem, stall, None)
}

/// Pointwise minimum-merge of `b` into `a` (both sorted by (key, def)); true when `a` changed.
pub(crate) fn merge(a: &mut Vec<Entry>, b: &[Entry]) -> bool {
    if b.is_empty() || a.as_slice() == b {
        return false;
    }
    let mut changed = false;
    let mut out: Vec<Entry> = Vec::with_capacity(a.len().max(b.len()));
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        if j >= b.len() || (i < a.len() && (a[i].0, a[i].1) < (b[j].0, b[j].1)) {
            out.push(a[i]);
            i += 1;
        } else if i >= a.len() || (b[j].0, b[j].1) < (a[i].0, a[i].1) {
            out.push(b[j]);
            j += 1;
            changed = true;
        } else {
            let e = a[i].2.min(b[j].2);
            if e < a[i].2 {
                changed = true;
            }
            out.push((a[i].0, a[i].1, e));
            i += 1;
            j += 1;
        }
    }
    if changed {
        *a = out;
    }
    changed
}

pub(crate) struct Analysis {
    /// IN state per instruction (None = unreachable)
    pub(crate) ins: Vec<Option<Vec<Entry>>>,
}

pub(crate) fn analyse(insns: &[Instruction], flow: &Flow, sem: &[Sem]) -> Analysis {
    analyse_with_prune(insns, flow, sem, None)
}

pub(crate) fn analyse_with_prune(
    insns: &[Instruction],
    flow: &Flow,
    sem: &[Sem],
    prune_at: Option<u8>,
) -> Analysis {
    let n = insns.len();
    let mut st: Vec<Option<Vec<Entry>>> = vec![None; n];
    if n == 0 {
        return Analysis { ins: st };
    }
    st[0] = Some(Vec::new());
    let mut work: std::collections::VecDeque<usize> = std::collections::VecDeque::new();
    let mut queued = vec![false; n];
    work.push_back(0);
    queued[0] = true;
    while let Some(i) = work.pop_front() {
        queued[i] = false;
        let out = transfer_pruned(i, st[i].as_ref().unwrap(), &sem[i], insns[i].ctrl.stall, prune_at);
        let succs = &flow.succ[i];
        if succs.len() == 1 {
            let s = succs[0];
            let changed = match &mut st[s] {
                None => {
                    st[s] = Some(out);
                    true
                }
                Some(cur) => merge(cur, &out),
            };
            if changed && !queued[s] {
                queued[s] = true;
                work.push_back(s);
            }
        } else {
            for &s in succs {
                let changed = match &mut st[s] {
                    None => {
                        st[s] = Some(out.clone());
                        true
                    }
                    Some(cur) => merge(cur, &out),
                };
                if changed && !queued[s] {
                    queued[s] = true;
                    work.push_back(s);
                }
            }
        }
    }
    Analysis { ins: st }
}

/// One dependency below its latency.
#[derive(Debug, Clone)]
pub struct Violation {
    pub producer: usize,
    pub consumer: usize,
    pub key: u16,
    pub have: u8,
    pub need: u8,
    /// "raw" | "barrier-arm" | the resource name
    pub kind: String,
    /// the latency is a default of the table (no cell names the pair), not a measured cell
    pub defaulted: bool,
}

/// What `apply` did.
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub raised: usize,
    pub added_cycles: usize,
    pub rounds: usize,
    pub defaulted: Vec<String>,
    pub unresolved: Vec<Violation>,
    /// `CUBIT_SYNC_CLASSES`: requirements between two hand-scheduled instructions that the
    /// schedule does not meet (the author's distances; not repaired, not fatal)
    pub frozen_pairs: usize,
}

pub(crate) struct Need {
    pub(crate) key: u16,
    pub(crate) def: usize,
    pub(crate) have: u8,
    pub(crate) need: u8,
    pub(crate) kind: &'static str,
    pub(crate) res: Option<usize>,
    /// priced with a default: no cell of the table names the pair
    pub(crate) defaulted: bool,
}

/// Every requirement instruction `c` puts on the reaching definitions in `st`, written into `out`.
pub(crate) fn needs_of_into(
    insns: &[Instruction],
    sem: &[Sem],
    t: &DepLatTable,
    c: usize,
    st: &[Entry],
    defaulted: &mut Option<&mut HashSet<String>>,
    out: &mut Vec<Need>,
) {
    out.clear();
    let cons = &insns[c];
    let csem = &sem[c];
    for e in st {
        let (key, d, have) = (e.0, e.1 as usize, e.2);
        let prod = &insns[d];
        let psem = &sem[d];
        if key >= KEY_URF_WAW {
            if !psem.skip_raw_prod && d != c {
                let u = (key - KEY_URF_WAW) as u8;
                if csem.urf_waw_defs.contains(&u) {
                    let waw_base = sm120_urf_waw_base(dep_class_str(prod), dep_class_str(cons));
                    if waw_base > 0 {
                        let l = waw_base.saturating_add(t.margin).min(CAP);
                        if !out.iter().any(|n| n.key == key && n.def == d && n.need >= l) {
                            out.push(Need { key, def: d, have, need: l, kind: "waw", res: None, defaulted: false });
                        }
                    }
                }
            }
            continue;
        }
        if key >= KEY_BAR {
            if csem.bar_uses.contains(&((key - KEY_BAR) as u8)) && d != c {
                // USETMAXREG.DEALLOC.CTAPOOL is a hardware-interlock S00 barrier setter;
                // ptxas waits its W<bar> immediately on the next instruction (0 cy).
                if !(prod.opcode == "USETMAXREG" && prod.opcode_full.contains("DEALLOC")) {
                    out.push(Need { key, def: d, have, need: t.barrier_arm, kind: "barrier-arm", res: None, defaulted: false });
                }
            }
            continue;
        }
        if key >= KEY_RES {
            let ri = (key - KEY_RES) as usize;
            if csem.res_uses.contains(&ri) {
                out.push(Need {
                    key,
                    def: d,
                    have,
                    need: t.resource_spacing_between_fast(prod, psem, csem, ri),
                    kind: "resource",
                    res: Some(ri),
                    defaulted: false,
                });
            }
            continue;
        }
        // a scoreboarded producer is synchronised by its barrier, a variable-latency class
        // without one is the allocator's (and the scoreboard verifier's) business
        if psem.skip_raw_prod {
            continue;
        }
        if let Some(use_idx) = csem.uses.iter().position(|&k| k == key) {
            let roles = csem.roles_for_use_idx(use_idx);
            let (mut l, mut dflt) = t.latency_fast(prod, cons, psem, csem, key, roles, Some((d, c)));
            // B300 sm_103a silicon law: `BAR.SYNC.DEFER_BLOCKING` is a non-blocking barrier;
            // uniform-ALU producers (`UIADD3`, etc.) feeding Stage-0/TMA/TMEM consumers
            // (`LDTM`, `STTM`, `UTMASTG`, `UTMALDG`, `UTMAREDG`, etc.) across an intervening
            // `BAR.SYNC.DEFER_BLOCKING` require cumulative >= 9 cycles (`S01 + S06 = 7`
            // silently corrupted nvjet output `max_abs_diff = 3.109375`; `S01 + S08 = 9`
            // bit-exact).
            if t.arch == "sm_103a"
                && (KEY_UNI..KEY_UPRED).contains(&key)
                && is_uniform_alu_class(dep_class_str(prod))
                && matches!(
                    dep_class_str(cons),
                    "LDTM"
                        | "STTM"
                        | "UTMASTG"
                        | "UTMALDG"
                        | "UTMAREDG"
                        | "UTMAPF"
                        | "SYNCS"
                        | "UTCHMMA"
                        | "UTCQMMA"
                        | "UTCIMMA"
                        | "UTCMMA"
                        | "UTCOMMA"
                        | "UTCCP"
                        | "UTCBAR"
                        | "UTCATOMSWS"
                        | "UGETNEXTWORKID"
                        | "UBLKCP"
                        | "UBLKPF"
                        | "UBLKRED"
                        | "UMEMSETS"
                )
                && d < c
                && insns[d + 1..c]
                    .iter()
                    .any(|x| x.opcode_full.starts_with("BAR.SYNC.DEFER_BLOCKING"))
            {
                let bar_floor = 9u8.saturating_add(t.margin).min(CAP);
                if bar_floor > l {
                    l = bar_floor;
                    dflt = false;
                }
            }
            if l == 0 {
                continue;
            }
            // a defaulted pair is worth naming only where the default could bind (within 16 cycles of it)
            if dflt && have < l.saturating_add(16) {
                if let Some(set) = defaulted.as_deref_mut() {
                    set.insert(format!("{} -> {}", dep_class_str(prod), dep_class_str(cons)));
                }
            }
            out.push(Need { key, def: d, have, need: l, kind: "raw", res: None, defaulted: dflt });
        }
        // ALU -> ALU fixed-latency writes land in issue order (`LOP3 -> MOV`, `IMAD.WIDE -> MOV`,
        // `FFMA -> FADD` at S01). Warp-cooperative tensor MMAs (`QMMA`/`HMMA`/`IMMA`/`DMMA`)
        // execute on the asynchronous tensor pipe (never scoreboarded, ~25-28 cyc writeback) and
        // retire out of order relative to fast non-MMA writers: overwriting a dead MMA destination
        // register closer than `mma_waw_latency()` lets the older MMA's late writeback clobber
        // the younger writer's result (SM120 silicon cliff: 21 cyc FAIL / 22 cyc PASS; ptxas = 25).
        // Another MMA on the same destination is interlocked by the tensor pipe (`resources["mma"]`).
        if psem.is_warp_mma && !csem.is_warp_mma && csem.defs.contains(&key) {
            let l = t.mma_waw_latency();
            if l > 0 && !out.iter().any(|n| n.key == key && n.def == d && n.need >= l) {
                out.push(Need { key, def: d, have, need: l, kind: "waw", res: None, defaulted: false });
            }
        }
        // sm_103a silicon cliff (live B300 EP2 MegaMoE bisection): `UIMAD.WIDE` writes `URd:URd+1`
        // out of order relative to faster uniform writers (`UMOV`, `UIADD3`, etc.) — overwriting
        // `URd` or `URd+1` closer than 7 cycles lets `UIMAD.WIDE`'s delayed writeback clobber the
        // younger writer (`[696] UIMAD.WIDE.U32 UR38, UR39, UR7, URZ` S07->S02 -> `[697] UMOV UR38, UR12`
        // corrupted UR38 and tripped CUDA_ERROR_ILLEGAL_INSTRUCTION 715 / tcgen05 trap; clean at >= 7c).
        if t.arch == "sm_103a"
            && psem.is_uimad_wide
            && d != c
            && (KEY_UNI..KEY_UPRED).contains(&key)
            && csem.defs.contains(&key)
        {
            let l = 7u8.saturating_add(t.margin).min(CAP);
            if !out.iter().any(|n| n.key == key && n.def == d && n.need >= l) {
                out.push(Need { key, def: d, have, need: l, kind: "waw", res: None, defaulted: false });
            }
        }
        // sm_120 silicon law (Probe-C GPU 6 RTX PRO 6000 Blackwell, 2026-12-27, w1/w32/g32,
        // 100% stale-control & frozen-disasm verified): slower URF writers (`R2UR` ~10c writeback,
        // UDP-ALU incl. `UIMAD.WIDE`/`UIADD3` ~6c writeback) retire out of order relative to
        // faster uniform writers (`UMOV`, UDP-ALU). Overwriting the same `URx` closer than the
        // writeback skew lets the older writer's delayed writeback clobber the younger writer:
        //   - `R2UR -> UMOV` WAW: fails S=1..9, passes >= 10c
        //   - `R2UR -> UDP-ALU` WAW: fails S=1..3, passes >= 4c
        //   - `UDP-ALU (incl. UIMAD.WIDE/UIADD3) -> UMOV` WAW: fails S=1..5, passes >= 6c
        if t.arch == "sm_120"
            && !t.only_barriers
            && t.defaults.uniform > 0
            && d != c
            && csem.urf_waw_defs.is_empty()
            && (KEY_UNI..KEY_UPRED).contains(&key)
            && csem.defs.contains(&key)
        {
            let waw_base = sm120_urf_waw_base(dep_class_str(prod), dep_class_str(cons));
            if waw_base > 0 {
                let l = waw_base.saturating_add(t.margin).min(CAP);
                if !out.iter().any(|n| n.key == key && n.def == d && n.need >= l) {
                    out.push(Need { key, def: d, have, need: l, kind: "waw", res: None, defaulted: false });
                }
            }
        }
    }
    // CUBIT_SYNC_CLASSES: what has to have landed before a word that changes the warp's thread
    // set (`BSYNC`, `CALL`, `WARPSYNC.COLLECTIVE`, `NANOSLEEP.SYNCS`, `EXIT`), dispatches through a
    // register (`BRX`, `RET`) or branches behind a cooperative MMA (a `BRA`, guarded or not):
    // every fixed-latency result in flight, whether the word reads it or not
    // (`sync_class::settle_need`: ptxas's distances in the served MoE cubin).
    // (`landing_rows`: the same rows by name, without the switch -- CUBIT_SCHED2_MEMSTALL=table)
    if csem.is_settle_word {
        for e in st {
            let (key, d, have) = (e.0, e.1 as usize, e.2);
            if key >= KEY_RES || d == c {
                continue;
            }
            let psem = &sem[d];
            if psem.skip_raw_prod {
                continue;
            }
            let what = if psem.is_warp_mma {
                crate::sync_class::Landing::Mma
            } else if (KEY_PRED..KEY_UNI).contains(&key) || key >= KEY_UPRED {
                crate::sync_class::Landing::Predicate
            } else {
                crate::sync_class::Landing::Register
            };
            if let Some(mut l) = crate::sync_class::settle_need(cons, what) {
                if cons.opcode == "BSYNC" && what == crate::sync_class::Landing::Register {
                    if let Some(ov) = bsync_settle_override() {
                        l = ov;
                    } else if t.arch == "sm_103a" {
                        l = 1;
                    }
                }
                if !out.iter().any(|n| n.def == d && n.need >= l) {
                    out.push(Need { key, def: d, have, need: l, kind: "settle", res: None, defaulted: false });
                }
            }
        }
    }
    // Fail-closed guard for opaque `__raw__` words: their operand reads are invisible to the
    // dependency graph, so settle every reaching fixed-latency producer conservatively before the
    // raw word (GPR=7, uniform/predicate=13, MMA=29) regardless of `CUBIT_SYNC_CLASSES`.
    if !t.only_barriers && cons.opcode == "__raw__" {
        for e in st {
            let (key, d, have) = (e.0, e.1 as usize, e.2);
            if key >= KEY_RES || d == c {
                continue;
            }
            let psem = &sem[d];
            if psem.skip_raw_prod {
                continue;
            }
            let l: u8 = if psem.is_warp_mma {
                29
            } else if key >= KEY_PRED {
                // Predicates, uniform registers, and uniform predicates
                13
            } else {
                // Fixed-latency GPR producers (IMAD/IADD3/LEA/MOV/SHF -> opaque LDG/STG/ALU)
                7
            };
            if !out.iter().any(|n| n.def == d && n.need >= l) {
                out.push(Need { key, def: d, have, need: l, kind: "opaque-raw", res: None, defaulted: false });
            }
        }
    }
}

/// Every requirement instruction `c` puts on the reaching definitions in `st`.
pub(crate) fn needs_of(
    insns: &[Instruction],
    sem: &[Sem],
    t: &DepLatTable,
    c: usize,
    st: &[Entry],
    defaulted: &mut Option<&mut HashSet<String>>,
) -> Vec<Need> {
    let mut out = Vec::new();
    needs_of_into(insns, sem, t, c, st, defaulted, &mut out);
    out
}

pub(crate) fn elapsed_in(st: &[Entry], key: u16, def: usize) -> Option<u8> {
    st.binary_search_by(|e| (e.0, e.1).cmp(&(key, def as u32))).ok().map(|i| st[i].2)
}

fn has_mma_insn(insns: &[Instruction], t: &DepLatTable) -> bool {
    insns.iter().any(|x| sp::is_warp_mma(x.opcode.as_str()) || t.is_mma_class(x.opcode.as_str()))
}

/// Read-only: every fixed-latency dependency below its table latency on some path.
pub fn check(insns: &[Instruction], t: &DepLatTable) -> Vec<Violation> {
    let flow = build_flow(insns);
    let sem = semantics(insns, t);
    let max_need = t.max_possible_need(has_mma_insn(insns, t));
    let an = analyse_with_prune(insns, &flow, &sem, Some(max_need));
    let mut out = Vec::new();
    let mut needs_buf = Vec::new();
    for c in 0..insns.len() {
        let Some(st) = &an.ins[c] else { continue };
        needs_of_into(insns, &sem, t, c, st, &mut None, &mut needs_buf);
        for nd in &needs_buf {
            if nd.have < nd.need {
                let pub_key = if nd.key >= KEY_URF_WAW {
                    KEY_UNI + (nd.key - KEY_URF_WAW)
                } else {
                    nd.key
                };
                out.push(Violation {
                    producer: nd.def,
                    consumer: c,
                    key: pub_key,
                    have: nd.have,
                    need: nd.need,
                    kind: match nd.res {
                        Some(ri) => t.resources[ri].name.clone(),
                        None => nd.kind.to_string(),
                    },
                    defaulted: nd.defaulted,
                });
            }
        }
    }
    // RD8 Front T C8: unconditional `DEPBAR` stall >= 4 for BOTH Y=0 and Y=1 across SM120 & SM103a
    // (`S03:Y` corrupts 12.5-48.8% SM120 / 38.1-55.0% SM103a at W=32).
    if !t.only_barriers {
        for i in 0..insns.len() {
            if crate::sync_class::never_executes(&insns[i]) {
                continue;
            }
            if insns[i].opcode == "DEPBAR" && insns[i].ctrl.stall < 4 {
                out.push(Violation {
                    producer: i,
                    consumer: i,
                    key: KEY_DRAIN,
                    have: insns[i].ctrl.stall,
                    need: 4,
                    kind: "depbar-stall-floor".to_string(),
                    defaulted: false,
                });
            }
        }
    }
    // sm_103a structural drain / indirect-transfer floors (live B300 MLA 5d88cf & MegaMoE bisection):
    // 1. `NOP` immediately preceding `USETMAXREG` / `SETMAXREG` is a mandatory 8-cycle drain barrier.
    // 2. Indirect control transfers (`BRX`/`BRXU`/`JMX`/`JMXU`) require `TRANSFER_STALL = 5`.
    if !t.only_barriers && t.arch == "sm_103a" {
        for i in 0..insns.len() {
            if crate::sync_class::never_executes(&insns[i]) {
                continue;
            }
            if insns[i].opcode == "NOP"
                && insns
                    .get(i + 1)
                    .is_some_and(|w| matches!(w.opcode.as_str(), "USETMAXREG" | "SETMAXREG"))
                && insns[i].ctrl.stall < 8
            {
                out.push(Violation {
                    producer: i,
                    consumer: i + 1,
                    key: KEY_DRAIN,
                    have: insns[i].ctrl.stall,
                    need: 8,
                    kind: "usetmaxreg-drain".to_string(),
                    defaulted: false,
                });
            }
            if matches!(insns[i].opcode.as_str(), "BRX" | "BRXU" | "JMX" | "JMXU")
                && insns[i].ctrl.stall < crate::sync_class::TRANSFER_STALL
            {
                out.push(Violation {
                    producer: i,
                    consumer: i,
                    key: KEY_DRAIN,
                    have: insns[i].ctrl.stall,
                    need: crate::sync_class::TRANSFER_STALL,
                    kind: "transfer-stall".to_string(),
                    defaulted: false,
                });
            }
        }
    }
    out
}

/// A producer with a write barrier is synchronised by that barrier and priced by nobody here -- unless it is a
/// fixed-latency op with no hardware scoreboard writeback (`CS2R`, `CS2UR`, `R2UR`): attaching `W0..W5` + `B0..B5`
/// holds nothing on Blackwell silicon (KNOWN_ISSUES A48 / A116), so readers are ALWAYS priced by the fixed-latency
/// table (`8c` UDP / `10c` Vector / `12-13c` Stage-0 for `R2UR`).
fn left_to_its_barrier(prod: &Instruction) -> bool {
    prod.ctrl.write_bar != 7 && !matches!(prod.opcode.as_str(), "CS2R" | "CS2UR" | "R2UR")
}

/// One dependency edge of a kernel as the table prices it (`CUBIT_DEP_CELLS`): which cell,
/// what it needs, what the schedule gives on the tightest path.
#[derive(Debug, Clone)]
pub struct EdgeUse {
    pub producer: usize,
    pub consumer: usize,
    pub producer_class: String,
    pub consumer_class: String,
    /// operand roles in which the consumer reads the value; the resource name for a spacing;
    /// `arm` for a scoreboard
    pub role: String,
    pub need: u8,
    pub have: u8,
    pub kind: String,
    pub defaulted: bool,
}

/// Read-only: every requirement of the table on the kernel with its tightest distance — the
/// cells a schedule rests on (`have == need` = binding).
pub fn usage(insns: &[Instruction], t: &DepLatTable) -> Vec<EdgeUse> {
    let flow = build_flow(insns);
    let sem = semantics(insns, t);
    let an = analyse(insns, &flow, &sem);
    let mut out = Vec::new();
    for c in 0..insns.len() {
        let Some(st) = &an.ins[c] else { continue };
        for nd in needs_of(insns, &sem, t, c, st, &mut None) {
            let have = elapsed_in(st, nd.key, nd.def).unwrap_or(CAP);
            let role_key = if nd.key >= KEY_URF_WAW {
                KEY_UNI + (nd.key - KEY_URF_WAW)
            } else {
                nd.key
            };
            let (kind, role) = match nd.res {
                Some(ri) => ("resource".to_string(), t.resources[ri].name.clone()),
                None if nd.kind == "barrier-arm" => (nd.kind.to_string(), "arm".to_string()),
                None => (nd.kind.to_string(), roles_of(&insns[c], role_key).join("+")),
            };
            out.push(EdgeUse {
                producer: nd.def,
                consumer: c,
                producer_class: dep_class(&insns[nd.def]),
                consumer_class: dep_class(&insns[c]),
                role,
                need: nd.need,
                have,
                kind,
                defaulted: nd.defaulted,
            });
        }
    }
    out
}

/// The requirement word `c` puts on the definition `def` of `key` that reaches it, named as `usage` names an
/// edge (the largest, where the word asks more than once) — `CUBIT_DUMP_STALL`: what holds a stall field.
pub(crate) fn edge_of(insns: &[Instruction], sem: &[Sem], t: &DepLatTable, c: usize, st: &[Entry], key: u16, def: usize) -> Option<EdgeUse> {
    let nd = needs_of(insns, sem, t, c, st, &mut None).into_iter().filter(|nd| nd.key == key && nd.def == def).max_by_key(|nd| nd.need)?;
    let role_key = if nd.key >= KEY_URF_WAW {
        KEY_UNI + (nd.key - KEY_URF_WAW)
    } else {
        nd.key
    };
    let (kind, role) = match nd.res {
        Some(ri) => ("resource".to_string(), t.resources[ri].name.clone()),
        None if nd.kind == "barrier-arm" => (nd.kind.to_string(), "arm".to_string()),
        None => (nd.kind.to_string(), roles_of(&insns[c], role_key).join("+")),
    };
    Some(EdgeUse {
        producer: nd.def,
        consumer: c,
        producer_class: dep_class(&insns[nd.def]),
        consumer_class: dep_class(&insns[c]),
        role,
        need: nd.need,
        have: elapsed_in(st, nd.key, nd.def).unwrap_or(CAP),
        kind,
        defaulted: nd.defaulted,
    })
}

/// Where one stall field cannot carry a requirement between two text-adjacent instructions (the
/// MMA rows of the table: 16 between any two MMAs, 28 / 29 from an MMA to a reader of its result):
/// `(i + 1, pads)` = the number of pad instructions to insert in front of instruction `i + 1`.
/// With them every requirement of the table is reachable by stalls alone on straight-line text.
/// Hand-scheduled (`[CC]`) neighbours are left alone (the legaliser reports what it cannot place).
pub fn pads_needed(insns: &[Instruction], t: &DepLatTable) -> Vec<(usize, usize)> {
    if !insns.iter().any(|x| !x.hand_sched && sp::is_warp_mma(x.opcode.as_str())) {
        return Vec::new();
    }
    let sem = semantics(insns, t);
    let mut out = Vec::new();
    for i in 0..insns.len().saturating_sub(1) {
        if insns[i].hand_sched || insns[i + 1].hand_sched || !sp::is_warp_mma(insns[i].opcode.as_str()) {
            continue;
        }
        let st = transfer(i, &[], &sem[i], 0);
        let need = needs_of(insns, &sem, t, i + 1, &st, &mut None).iter().map(|n| n.need).max().unwrap_or(0);
        if need > MAX_STALL {
            out.push((i + 1, ((need - 1) / MAX_STALL) as usize));
        }
    }
    out
}

fn room(insn: &Instruction) -> u8 {
    if insn.hand_sched {
        0
    } else {
        MAX_STALL.saturating_sub(insn.ctrl.stall)
    }
}

/// Raise the stalls in front of consumer `c` on the linear path so that the distance from
/// Optional `CUBIT_BSYNC_SETTLE=<n>` override for `BSYNC` register settle distance.
fn bsync_settle_override() -> Option<u8> {
    crate::sched_config::env_var("CUBIT_BSYNC_SETTLE").and_then(|v| v.parse::<u8>().ok())
}

fn is_half_ipc_sm103a(op: &str) -> bool {
    matches!(
        op,
        "FMUL2"
            | "FFMA2"
            | "FADD2"
            | "FMNMX3"
            | "LEA"
            | "UIADD3"
            | "ULEA"
            | "ULOP3"
            | "UPRMT"
            | "UIMAD"
            | "USEL"
            | "UISETP"
            | "USHF"
    )
}

/// Raise stalls along the linear fall-through segment `[def, c)` until the distance from
/// `def` reaches `need`: the instruction right before `c` first, then backwards down to the
/// producer itself. Updates `prefix[j+1..=c]` so O(1) prefix-sum distances stay exact.
/// When `sm103_opt` is true (`sm_103a`), smooth `0.5`-IPC words (`FMUL2`/`FFMA2`/`FADD2`/
/// `FMNMX3`/`LEA`/`uALU`) at `stall == 1` up to `2` when `deficit >= 2`, and prefer avoiding
/// multi-predecessor CFG join nodes (`pred[j].len() > 1`) and immediately preceding `STTM`/`LDTM`
/// slots (`P0-1`) before dumping remaining deficit onto `c - 1`.
/// Returns the cycles that could not be placed.
#[allow(clippy::too_many_arguments)]
fn raise_linear_prefix(
    insns: &mut [Instruction],
    binding: &mut [bool],
    prefix: &mut [u32],
    def: usize,
    c: usize,
    mut deficit: u8,
    rep: &mut Report,
    sm103_opt: bool,
    pred: &[Vec<usize>],
    prefer_def_first: bool,
) -> u8 {
    let place = |j: usize,
                 insns: &mut [Instruction],
                 binding: &mut [bool],
                 prefix: &mut [u32],
                 deficit: &mut u8,
                 rep: &mut Report| {
        let add = room(&insns[j]).min(*deficit);
        if add > 0 {
            insns[j].ctrl.stall += add;
            binding[j] = true;
            rep.raised += 1;
            rep.added_cycles += add as usize;
            for p in &mut prefix[(j + 1)..=c] {
                *p += add as u32;
            }
            *deficit -= add;
        }
    };
    if !sm103_opt {
        let mut j = c;
        while deficit > 0 && j > def {
            j -= 1;
            place(j, insns, binding, prefix, &mut deficit, rep);
        }
        return deficit;
    }
    if prefer_def_first && deficit > 0 {
        // CR15-2 (sm_103a): place mem-pipe spacing (e.g. `LDL -> PRMT -> LDL`, `spacing = 4`)
        // on the memory producer `def` first (`[mem S03:Y, mid S01:Y]`): `mem_like == true`
        // keeps `Y` intact while avoiding clearing `Y` (`-:S03`) on non-RAW-bound ALU words
        // between interleaved memory ops.
        place(def, insns, binding, prefix, &mut deficit, rep);
    }
    // Pass 0 (sm_103a): when `deficit >= 2`, smooth `0.5`-IPC words (`FMUL2`/`FFMA2`/`FADD2`/
    // `FMNMX3`/`LEA`/`uALU`) in `[def + 1, c)` from `stall == 1` to `2` (up to `deficit`) before
    // dumping remaining cycles onto `c - 1`. Each smoothed word already occupies 2 HW issue cycles
    // at `S01`, so absorbing 1 cycle of deficit into `1 -> 2` saves real cycles without perturbing
    // `.reuse` or breaking `DEP_VERIFY`.
    let skip_tmem = c > def + 1 && matches!(insns[c - 1].opcode.as_str(), "STTM" | "LDTM");
    if deficit >= 2 {
        let mut j = c;
        while deficit > 0 && j > def + 1 {
            j -= 1;
            if pred[j].len() > 1
                || (skip_tmem && j == c - 1)
                || crate::sync_class::never_executes(&insns[j])
                || insns[j].ctrl.stall != 1
                || !is_half_ipc_sm103a(insns[j].opcode.as_str())
                || room(&insns[j]) == 0
            {
                continue;
            }
            insns[j].ctrl.stall += 1;
            binding[j] = true;
            rep.raised += 1;
            rep.added_cycles += 1;
            for p in &mut prefix[(j + 1)..=c] {
                *p += 1;
            }
            deficit -= 1;
        }
    }
    // Pass 1 (sm_103a): non-join slots, skipping STTM/LDTM at c - 1 when def < c - 1 so shared
    // stalls land on overlapping words (e.g. ISETP in R2UR -> ISETP -> STTM -> BRA), and skipping
    // never-executed `@!UPT`/`@!PT` pads so S11/S12 stalls stay on the preceding producer rather
    // than dumping onto the pad and leaving unpaced S01 uALU pairs behind.
    // A112: also prefer placing S03+ increments on non-.reuse neighbors before raising an
    // FFMA2/FMUL2/FADD2 carrying `.reuse` above S02 (Y=0 disables .reuse on sm_103a, +41.2% RF-port cyc).
    let is_fp2_reuse = |ins: &Instruction| -> bool {
        matches!(ins.opcode.as_str(), "FFMA2" | "FMUL2" | "FADD2")
            && (ins.raw_text.contains(".reuse")
                || ins.operands.iter().any(|o| {
                    matches!(
                        o,
                        Operand::Reg { reuse: true, .. } | Operand::UReg { reuse: true, .. }
                    )
                }))
    };
    let has_pad = (def..c).any(|k| crate::sync_class::never_executes(&insns[k]));
    let pad_room: u8 = if has_pad {
        (def..c)
            .filter(|&k| crate::sync_class::never_executes(&insns[k]))
            .map(|k| room(&insns[k]))
            .fold(0u8, u8::saturating_add)
    } else {
        0
    };
    for allow_fp2_reuse in [false, true] {
        if deficit == 0 {
            break;
        }
        let mut j = c;
        while deficit > 0 && j > def {
            j -= 1;
            if pred[j].len() > 1
                || (skip_tmem && j == c - 1)
                || crate::sync_class::never_executes(&insns[j])
            {
                continue;
            }
            if !allow_fp2_reuse && is_fp2_reuse(&insns[j]) {
                // Keep `.reuse`-bearing FP2 at <= S02 while non-.reuse neighbors still have room.
                if insns[j].ctrl.stall >= 2 {
                    continue;
                }
                let max_add = (2u8 - insns[j].ctrl.stall).min(room(&insns[j])).min(deficit);
                if max_add > 0 {
                    insns[j].ctrl.stall += max_add;
                    binding[j] = true;
                    rep.raised += 1;
                    rep.added_cycles += max_add as usize;
                    for p in &mut prefix[(j + 1)..=c] {
                        *p += max_add as u32;
                    }
                    deficit -= max_add;
                }
                continue;
            }
            // When a `@!UPT` pad sits in `(def..c)` and keeping the producer at `<= S11` (yield-safe)
            // leaves only 1..=2 cycles for the pad (e.g. R2UR S11:Y + @!UPT pad S02:Y -> UTCBAR = 13),
            // split cleanly instead of pushing the producer to S12:- or dumping S12 on the pad.
            if has_pad && insns[j].ctrl.stall < 11 {
                let y_room = 11 - insns[j].ctrl.stall;
                if deficit > y_room && deficit - y_room <= 2 && deficit - y_room <= pad_room {
                    insns[j].ctrl.stall += y_room;
                    binding[j] = true;
                    rep.raised += 1;
                    rep.added_cycles += y_room as usize;
                    for p in &mut prefix[(j + 1)..=c] {
                        *p += y_room as u32;
                    }
                    deficit -= y_room;
                    continue;
                }
            }
            place(j, insns, binding, prefix, &mut deficit, rep);
        }
    }
    // Pass 2: allow STTM/LDTM at c - 1 and never-executed pads if deficit remains.
    if deficit > 0 && skip_tmem && pred[c - 1].len() <= 1 && !crate::sync_class::never_executes(&insns[c - 1]) {
        place(c - 1, insns, binding, prefix, &mut deficit, rep);
    }
    if deficit > 0 && has_pad {
        let mut j = c;
        while deficit > 0 && j > def {
            j -= 1;
            if pred[j].len() <= 1 && crate::sync_class::never_executes(&insns[j]) {
                place(j, insns, binding, prefix, &mut deficit, rep);
            }
        }
    }
    // Pass 3: fall back to join slots only if no non-join room existed in [def, c).
    if deficit > 0 {
        let mut j = c;
        while deficit > 0 && j > def {
            j -= 1;
            if pred[j].len() > 1 {
                place(j, insns, binding, prefix, &mut deficit, rep);
            }
        }
    }
    deficit
}

/// The instructions of a kernel whose results or reads the dependency model does not see.
///
/// The legaliser prices a dependency it can name: a definition from `scheduling_pass::dest_regs`
/// read through `scheduling_pass::src_regs`. A producer or a read missing from those sets has no
/// requirement at all - `apply` leaves the pair wherever `schedule()` put it (one cycle apart
/// under `CUBIT_SCHED2`) and `check` reports nothing. This is the list of the forms known to be
/// missing (found 2026-11-10 by an independent def / use model on kernels compiled by ptxas,
/// whose `CUBIT_SCHED2` builds fault on silicon):
///
///  * `LOP3.LUT Pn, Rd, ...` - the predicate-result form: neither `Pn` nor `Rd` is a definition
///    (`Rd` is taken for a source);
///  * a definition of a uniform predicate (`UISETP ... UPn`, `VOTEU UPn`, any other producer
///    whose first operand is `UPn`);
///  * `BRA.DIV` / `BRA.CONV` / `BRX` / `JMX` - the uniform operand is not read, and the flow
///    graph takes the first two for unconditional and follows no indexed branch;
///  * a 64-bit operand whose two halves have different producers: the upper register of
///    `[Rn.64]` and of the sources of `IADD.64` is not read, so only the producer of the lower
///    half is priced (a pair written by one `IMAD.WIDE` / `LDC.64` / `IADD.64` is fine).
///
/// Empty for a kernel the switches are certified on. `cubit asm` prints the list under
/// `CUBIT_SCHED2` and refuses to write the kernel under `CUBIT_SCHED2_STRICT=1`;
/// `CUBIT_DEP_VERIFY=1` prints it for any kernel. Text order stands in for the flow graph when
/// the producers of the two halves are compared (a loop-carried pair written by two instructions
/// is found; a pair written on two paths by one instruction each may be missed).
pub fn blind_spots(insns: &[Instruction]) -> Vec<(usize, &'static str)> {
    let sync_on = crate::sync_class::enabled();
    let mut out = Vec::new();
    let has_64bit_pair = !sync_on
        && insns.iter().any(|ins| {
            (ins.opcode == "IADD" && ins.modifiers.iter().any(|m| m == ".64"))
                || ins.operands.iter().any(|o| {
                    matches!(
                        o,
                        Operand::Desc { base_reg: Some(_), base_reg_suffix: Some(sfx), .. }
                        | Operand::Addr { base_reg: Some(_), base_reg_suffix: Some(sfx), .. }
                            if sfx == "64" || sfx == ".64"
                    )
                })
        });
    // last text-order writer of every general register (only maintained when a 64-bit pair exists)
    let mut last_def: [u32; 255] = [u32::MAX; 255];
    for (i, ins) in insns.iter().enumerate() {
        let first_upred = match ins.operands.first() {
            Some(Operand::UPred { num, .. }) if *num < 7 => Some(*num),
            _ => None,
        };
        let first_pred = matches!(ins.operands.first(), Some(Operand::Pred { num, .. }) if *num < 7);
        if ins.opcode == "LOP3" && (first_pred || first_upred.is_some()) {
            if !sync_on {
                out.push((i, "a predicate-result LOP3: its predicate and its register result are no definitions"));
            }
        } else if let Some(up) = first_upred {
            if !ins.opcode.starts_with("BRA") {
                let tracked =
                    sync_on && dest_regs(ins).contains(&(true, sp::UPRED_KEY + up as u16));
                if !tracked {
                    out.push((i, "a uniform predicate is defined: not a definition"));
                }
            }
        }
        let full = ins.opcode_full.as_str();
        if full.starts_with("BRA.DIV") || full.starts_with("BRA.CONV") || ins.opcode == "BRX" || ins.opcode == "JMX" {
            out.push((i, "a branch the flow graph does not follow / whose uniform operand is not read"));
        }
        if has_64bit_pair {
            // 64-bit operands: the upper register is not in the use set
            let mut pairs: Vec<u8> = Vec::new();
            for o in &ins.operands {
                match o {
                    Operand::Desc { base_reg: Some(b), base_reg_suffix: Some(sfx), .. }
                    | Operand::Addr { base_reg: Some(b), base_reg_suffix: Some(sfx), .. }
                        if sfx == "64" || sfx == ".64" =>
                    {
                        pairs.push(*b)
                    }
                    _ => {}
                }
            }
            if ins.opcode == "IADD" && ins.modifiers.iter().any(|m| m == ".64") {
                for o in ins.operands.iter().skip(1) {
                    if let Operand::Reg { num, .. } = o {
                        pairs.push(*num);
                    }
                }
            }
            for b in pairs {
                if b >= 254 {
                    continue;
                }
                let lo = last_def[b as usize];
                let hi = last_def[b as usize + 1];
                if lo != hi {
                    out.push((i, "a 64-bit operand whose halves have different producers: the upper register is not read"));
                    break;
                }
            }
            for (uniform, k) in dest_regs(ins) {
                if !uniform && k < 255 {
                    last_def[k as usize] = i as u32;
                }
            }
        }
    }
    out
}

/// The legaliser for the callers of `schedule()` + `reallocate_barriers()` that are not
/// `cubit asm` - the library's `assemble`, the Python module: under `CUBIT_SCHED2` the scoreboard
/// arming rule, exactly as `cubit asm` runs it behind the allocator (`CUBIT_SCHED2_NOARM` keeps
/// the old schedule there and here). `CUBIT_SCHED2_LAT` is NOT honoured on these paths:
/// `schedule()` keeps charging the fixed latencies itself unless its caller has declared a
/// legaliser (`scheduling_pass::DEP_LEGALISER_FOLLOWS`), because the table path also needs the
/// pads and the MMA discipline that `cubit asm` builds around it. Returns `None` when
/// `CUBIT_SCHED2` is off (the default path is untouched).
pub fn apply_library_path(insns: &mut [Instruction]) -> Option<Report> {
    if crate::sched_config::env_var("CUBIT_SCHED2").is_none()
        || crate::sched_config::env_var("CUBIT_SCHED2_NOARM").is_some()
    {
        return None;
    }
    Some(apply(insns, &DepLatTable::barriers_only(2)))
}

/// The legaliser: raise stalls until no fixed-latency dependency of the table is violated
/// on any control-flow path. Hand-scheduled (`[CC]`) instructions are never changed.
pub fn apply(insns: &mut [Instruction], t: &DepLatTable) -> Report {
    let n = insns.len();
    let mut rep = Report::default();
    if n == 0 {
        return rep;
    }
    let flow = build_flow(insns);
    let sem = semantics(insns, t);
    let max_need = t.max_possible_need(has_mma_insn(insns, t));
    let mut binding = vec![false; n];
    let mut defaulted: HashSet<String> = HashSet::new();
    let sm103_opt = t.arch == "sm_103a";
    let mut needs_buf: Vec<Need> = Vec::new();

    // RD8 Front T C8: unconditional `DEPBAR` stall >= 4 for BOTH Y=0 and Y=1 across SM120 & SM103a.
    if !t.only_barriers {
        for i in 0..n {
            if insns[i].hand_sched || crate::sync_class::never_executes(&insns[i]) {
                continue;
            }
            if insns[i].opcode == "DEPBAR" && insns[i].ctrl.stall < 4 {
                let add = 4 - insns[i].ctrl.stall;
                insns[i].ctrl.stall = 4;
                binding[i] = true;
                rep.raised += 1;
                rep.added_cycles += add as usize;
            }
        }
    }

    // sm_103a structural drain / indirect-transfer floors before dataflow phases:
    // keep pre-`USETMAXREG`/`SETMAXREG` drain `NOP`s at >= 8 (no-Y) and `BRX`/`JMX` at >= 5.
    if !t.only_barriers && sm103_opt {
        for i in 0..n {
            if insns[i].hand_sched || crate::sync_class::never_executes(&insns[i]) {
                continue;
            }
            if insns[i].opcode == "NOP"
                && insns
                    .get(i + 1)
                    .is_some_and(|w| matches!(w.opcode.as_str(), "USETMAXREG" | "SETMAXREG"))
                && insns[i].ctrl.stall < 8
            {
                let add = 8 - insns[i].ctrl.stall;
                insns[i].ctrl.stall = 8;
                insns[i].ctrl.yield_flag = false;
                rep.raised += 1;
                rep.added_cycles += add as usize;
            }
            if matches!(insns[i].opcode.as_str(), "BRX" | "BRXU" | "JMX" | "JMXU")
                && insns[i].ctrl.stall < crate::sync_class::TRANSFER_STALL
            {
                let add = crate::sync_class::TRANSFER_STALL - insns[i].ctrl.stall;
                insns[i].ctrl.stall = crate::sync_class::TRANSFER_STALL;
                rep.raised += 1;
                rep.added_cycles += add as usize;
            }
        }
    }

    // Phase 1 — the fall-through paths, tight: one forward walk with O(1) prefix-sum distances
    // and exact `max_need` pruning (reset where the text is not an execution path).
    {
        let mut st: Vec<Entry> = Vec::new();
        let mut prefix: Vec<u32> = vec![0; n + 1];
        let max_need_u32 = max_need as u32;
        for c in 0..n {
            if c > 0 {
                prefix[c] = prefix[c - 1] + insns[c - 1].ctrl.stall as u32;
                let pc = prefix[c];
                st.retain(|e| pc - prefix[e.1 as usize] < max_need_u32);
            }
            needs_of_into(insns, &sem, t, c, &st, &mut None, &mut needs_buf);
            for nd in &needs_buf {
                let have = (prefix[c] - prefix[nd.def]).min(CAP as u32);
                if (have as u8) < nd.need && have < CAP as u32 {
                    let prefer_def_first = sm103_opt
                        && c == nd.def + 2
                        && nd.res.is_some_and(|ri| t.resources[ri].name == "mem")
                        && flow.pred[nd.def].len() <= 1
                        && !crate::sync_class::never_executes(&insns[nd.def])
                        && !insns[nd.def].hand_sched;
                    let _ = raise_linear_prefix(
                        insns,
                        &mut binding,
                        &mut prefix,
                        nd.def,
                        c,
                        nd.need - have as u8,
                        &mut rep,
                        sm103_opt,
                        &flow.pred,
                        prefer_def_first,
                    );
                }
            }
            if flow.falls[c] {
                st = transfer_pruned(c, &st, &sem[c], 0, None);
            } else {
                st.clear();
            }
        }
    }

    // Phase 2 — every path: pruned dataflow (preserving `rep.defaulted` bit-for-bit via
    // `max_need + 16`), repair the first violating consumer on each offending predecessor edge,
    // update incrementally on DAG regions (exact fallback to full `analyse_with_prune` on cycles).
    let phase2_prune = if max_need.saturating_add(16) < CAP {
        Some(max_need + 16)
    } else {
        None
    };
    let max_rounds = 4 * n + 64;
    let mut an = analyse_with_prune(insns, &flow, &sem, phase2_prune);
    let mut out_cache: Option<Vec<Option<Vec<Entry>>>> = None;
    let mut dirty_in = vec![false; n];
    let mut dirty_out = vec![false; n];
    let mut modified_q: Vec<usize> = Vec::new();
    loop {
        rep.rounds += 1;
        let mut fixed_any = false;
        let mut pending: Vec<Violation> = Vec::new();
        modified_q.clear();
        'scan: for c in 0..n {
            let Some(st) = &an.ins[c] else { continue };
            let mut dref = Some(&mut defaulted);
            needs_of_into(insns, &sem, t, c, st, &mut dref, &mut needs_buf);
            let mut touched = false;
            for nd in &needs_buf {
                if nd.have >= nd.need {
                    continue;
                }
                // repair on every predecessor edge that carries the definition too early
                let mut placed_all = true;
                for &p in &flow.pred[c] {
                    let Some(pst) = &an.ins[p] else { continue };
                    let out = transfer_pruned(p, pst, &sem[p], insns[p].ctrl.stall, phase2_prune);
                    let Some(e) = elapsed_in(&out, nd.key, nd.def) else { continue };
                    if e >= nd.need {
                        continue;
                    }
                    // sm_103a join-node avoidance: when `p` is a multi-predecessor CFG join
                    // (e.g. `L_join: NOP` before `BSYNC` or a post-join consumer) and not the
                    // producer itself, place each offending branch arm's deficit on its incoming
                    // predecessor before falling back to raising the shared join node `p`.
                    if sm103_opt && p != nd.def && flow.pred[p].len() > 1 {
                        let p_stall = insns[p].ctrl.stall;
                        let mut arm_fixed = false;
                        let mut arm_all_ok = true;
                        for &pp in &flow.pred[p] {
                            let Some(ppst) = &an.ins[pp] else { continue };
                            let pp_out = transfer_pruned(pp, ppst, &sem[pp], insns[pp].ctrl.stall, phase2_prune);
                            let Some(e_pp) = elapsed_in(&pp_out, nd.key, nd.def) else { continue };
                            let via_p = e_pp.saturating_add(p_stall);
                            if via_p >= nd.need {
                                continue;
                            }
                            let mut d_arm = nd.need - via_p;
                            let mut q = pp;
                            loop {
                                if flow.pred[q].len() > 1 && q != nd.def {
                                    break;
                                }
                                let add = room(&insns[q]).min(d_arm);
                                if add > 0 {
                                    insns[q].ctrl.stall += add;
                                    binding[q] = true;
                                    rep.raised += 1;
                                    rep.added_cycles += add as usize;
                                    d_arm -= add;
                                    touched = true;
                                    arm_fixed = true;
                                    modified_q.push(q);
                                }
                                if d_arm == 0 || q == nd.def {
                                    break;
                                }
                                if q > 0 && flow.pred[q].len() == 1 && flow.pred[q][0] == q - 1 {
                                    q -= 1;
                                } else {
                                    break;
                                }
                            }
                            if d_arm > 0 {
                                arm_all_ok = false;
                            }
                        }
                        if arm_fixed && arm_all_ok {
                            continue;
                        }
                    }
                    let mut deficit = nd.need - e;
                    // sm_103a pad avoidance in Phase 2: if `p` is a never-executed `@!UPT`/`@!PT`
                    // pad on a single-predecessor fall-through chain behind `nd.def`, place the
                    // stall on the preceding producer first (keeping `<= S11` when the pad can
                    // carry a 1..=2 cycle remainder) before falling back to `p`.
                    if sm103_opt
                        && crate::sync_class::never_executes(&insns[p])
                        && p != nd.def
                        && p > 0
                        && flow.pred[p].len() == 1
                        && flow.pred[p][0] == p - 1
                    {
                        let mut q = p - 1;
                        loop {
                            if !crate::sync_class::never_executes(&insns[q]) {
                                let p_room = room(&insns[p]);
                                let add = if insns[q].ctrl.stall < 11
                                    && deficit > (11 - insns[q].ctrl.stall)
                                    && deficit - (11 - insns[q].ctrl.stall) <= 2
                                    && deficit - (11 - insns[q].ctrl.stall) <= p_room
                                {
                                    11 - insns[q].ctrl.stall
                                } else {
                                    room(&insns[q]).min(deficit)
                                };
                                if add > 0 {
                                    insns[q].ctrl.stall += add;
                                    binding[q] = true;
                                    rep.raised += 1;
                                    rep.added_cycles += add as usize;
                                    deficit -= add;
                                    touched = true;
                                    modified_q.push(q);
                                }
                            }
                            if deficit == 0 || q == nd.def {
                                break;
                            }
                            if q > 0 && flow.pred[q].len() == 1 && flow.pred[q][0] == q - 1 {
                                q -= 1;
                            } else {
                                break;
                            }
                        }
                    }
                    // CR15-2 Phase 2 consistency: for `sm103_opt` `mem`-resource spacing at
                    // `p == nd.def + 1` on a single-pred chain, place deficit on `nd.def` first.
                    if sm103_opt
                        && deficit > 0
                        && nd.res.is_some_and(|ri| t.resources[ri].name == "mem")
                        && p == nd.def + 1
                        && flow.pred[p] == [nd.def]
                        && flow.pred[nd.def].len() <= 1
                        && !crate::sync_class::never_executes(&insns[nd.def])
                        && !insns[nd.def].hand_sched
                    {
                        let add = room(&insns[nd.def]).min(deficit);
                        if add > 0 {
                            insns[nd.def].ctrl.stall += add;
                            binding[nd.def] = true;
                            rep.raised += 1;
                            rep.added_cycles += add as usize;
                            deficit -= add;
                            touched = true;
                            modified_q.push(nd.def);
                        }
                    }
                    // walk back from p along single-predecessor fall-through links
                    let mut q = p;
                    while deficit > 0 {
                        let add = room(&insns[q]).min(deficit);
                        if add > 0 {
                            insns[q].ctrl.stall += add;
                            binding[q] = true;
                            rep.raised += 1;
                            rep.added_cycles += add as usize;
                            deficit -= add;
                            touched = true;
                            modified_q.push(q);
                        }
                        if deficit == 0 || q == nd.def {
                            break;
                        }
                        // continue behind q only when q has exactly one predecessor (the text before it)
                        if q > 0 && flow.pred[q].len() == 1 && flow.pred[q][0] == q - 1 {
                            q -= 1;
                        } else {
                            break;
                        }
                    }
                    if deficit > 0 {
                        placed_all = false;
                    }
                }
                if !placed_all && !touched {
                    let pub_key = if nd.key >= KEY_URF_WAW {
                        KEY_UNI + (nd.key - KEY_URF_WAW)
                    } else {
                        nd.key
                    };
                    pending.push(Violation {
                        producer: nd.def,
                        consumer: c,
                        key: pub_key,
                        have: nd.have,
                        need: nd.need,
                        kind: match nd.res {
                            Some(ri) => t.resources[ri].name.clone(),
                            None => nd.kind.to_string(),
                        },
                        defaulted: nd.defaulted,
                    });
                }
            }
            if touched {
                fixed_any = true;
                break 'scan; // distances changed: update dataflow
            }
        }
        if !fixed_any {
            rep.unresolved = pending;
            break;
        }
        if rep.rounds > max_rounds {
            rep.unresolved = check(insns, t);
            break;
        }

        // Exact localized DAG propagation from `modified_q`; falls back to full `analyse_with_prune`
        // if propagation touches a loop header or back-edge.
        let just_initialized = out_cache.is_none();
        let oc = out_cache.get_or_insert_with(|| {
            (0..n)
                .map(|i| {
                    an.ins[i]
                        .as_deref()
                        .map(|st| transfer_pruned(i, st, &sem[i], insns[i].ctrl.stall, phase2_prune))
                })
                .collect()
        });
        let mut hit_cycle = false;
        let mut rem_dirty = 0usize;
        let mut min_dirty = n;
        if just_initialized {
            for &q in &modified_q {
                for &s in &flow.succ[q] {
                    if s <= q {
                        hit_cycle = true;
                        break;
                    }
                    if !dirty_in[s] {
                        dirty_in[s] = true;
                        rem_dirty += 1;
                        min_dirty = min_dirty.min(s);
                    }
                }
                if hit_cycle {
                    break;
                }
            }
        } else {
            for &q in &modified_q {
                if !dirty_out[q] {
                    dirty_out[q] = true;
                    rem_dirty += 1;
                    min_dirty = min_dirty.min(q);
                }
            }
        }
        if !hit_cycle && rem_dirty > 0 {
            for i in min_dirty..n {
                if rem_dirty == 0 {
                    break;
                }
                if dirty_in[i] {
                    dirty_in[i] = false;
                    rem_dirty -= 1;
                    if flow.pred[i].iter().any(|&p| p >= i) {
                        hit_cycle = true;
                        break;
                    }
                    let mut new_in: Option<Vec<Entry>> = if i == 0 { Some(Vec::new()) } else { None };
                    for &p in &flow.pred[i] {
                        if let Some(pout) = oc[p].as_deref() {
                            match &mut new_in {
                                None => new_in = Some(pout.to_vec()),
                                Some(cur) => {
                                    merge(cur, pout);
                                }
                            }
                        }
                    }
                    if new_in != an.ins[i] {
                        an.ins[i] = new_in;
                        if !dirty_out[i] {
                            dirty_out[i] = true;
                            rem_dirty += 1;
                        }
                    }
                }
                if dirty_out[i] {
                    dirty_out[i] = false;
                    rem_dirty -= 1;
                    let new_out = an.ins[i]
                        .as_deref()
                        .map(|st| transfer_pruned(i, st, &sem[i], insns[i].ctrl.stall, phase2_prune));
                    if new_out != oc[i] {
                        oc[i] = new_out;
                        for &s in &flow.succ[i] {
                            if s <= i {
                                hit_cycle = true;
                                break;
                            }
                            if !dirty_in[s] {
                                dirty_in[s] = true;
                                rem_dirty += 1;
                            }
                        }
                        if hit_cycle {
                            break;
                        }
                    }
                }
            }
        }
        if hit_cycle {
            dirty_in.fill(false);
            dirty_out.fill(false);
            an = analyse_with_prune(insns, &flow, &sem, phase2_prune);
            out_cache = None;
        }
    }

    // Yield: ptxas clears it on a stall that carries a dependency (census: an ALU stall >= 3
    // that binds a dependency is yield-free in 95 % of 180 000 sites; memory instructions and
    // branches keep it; >= 12 is yield-free by the OPEX law).
    for (i, ins) in insns.iter_mut().enumerate() {
        if ins.hand_sched {
            continue;
        }
        let op = ins.opcode.as_str();
        let mem_like = sp::is_long_latency(op) || sp::is_store(op) || sp::is_warp_mma(op) || sp::is_control_flow(op) || op == "BAR";
        if ins.ctrl.stall >= 12 || (binding[i] && ins.ctrl.stall >= 3 && !mem_like) {
            ins.ctrl.yield_flag = false;
            if !crate::sync_class::enabled() {
                crate::sync_class::drop_reuse(ins);
            }
        }
    }
    // CUBIT_SYNC_CLASSES: a requirement between two hand-scheduled instructions that nothing
    // between them could carry is the author's -- in a partly frozen kernel the frozen text is
    // ptxas's own schedule, and ptxas schedules below the table's defaults (and below a few
    // cells: `SHFL [S02]` -> `LDS`) where the table has no dense census. Reported, not fatal.
    if crate::sync_class::enabled() {
        let (frozen, open): (Vec<Violation>, Vec<Violation>) =
            std::mem::take(&mut rep.unresolved).into_iter().partition(|v| insns[v.producer].hand_sched && insns[v.consumer].hand_sched);
        rep.unresolved = open;
        rep.frozen_pairs = frozen.len();
    }
    let mut d: Vec<String> = defaulted.into_iter().collect();
    d.sort();
    rep.defaulted = d;
    rep
}

/// Human-readable form of a violation.
pub fn describe(insns: &[Instruction], v: &Violation) -> String {
    let key = if v.key >= KEY_URF_WAW {
        format!("UR{}", v.key - KEY_URF_WAW)
    } else if v.key == KEY_DRAIN {
        v.kind.clone()
    } else if v.key >= KEY_BAR {
        format!("scoreboard {}", v.key - KEY_BAR)
    } else if v.key >= KEY_RES {
        format!("resource {}", v.kind)
    } else if v.key >= KEY_UPRED {
        format!("UP{}", v.key - KEY_UPRED)
    } else if v.key >= KEY_UNI {
        format!("UR{}", v.key - KEY_UNI)
    } else if v.key >= KEY_PRED {
        format!("P{}", v.key - KEY_PRED)
    } else {
        format!("R{}", v.key)
    };
    format!(
        "[{}] {} -> [{}] {} ({} {}): distance {} < {}{}",
        v.producer,
        insns[v.producer].raw_text.trim(),
        v.consumer,
        insns[v.consumer].raw_text.trim(),
        v.kind,
        key,
        v.have,
        v.need,
        if v.defaulted { " (default: no cell for the pair)" } else { "" }
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> DepLatTable {
        DepLatTable::from_json(SM120_TABLE).unwrap()
    }

    #[test]
    fn bundled_table_parses_and_names_the_measured_pairs() {
        let t = table();
        assert_eq!(t.arch, "sm_120");
        assert!(t.arch_matches(120) && !t.arch_matches(103) && !t.arch_matches(121));
        let ins = |s: &str| crate::parse_sass(s, 0).unwrap();
        // the pair property (T-26's adjacent-pair census): same unit 4, cross unit 5
        let iadd = ins("IADD3 R6, PT, PT, R4, R5, RZ");
        assert_eq!(t.latency(&iadd, &ins("IADD3 R8, PT, PT, R6, R5, RZ"), 6), (4, false));
        assert_eq!(t.latency(&iadd, &ins("IMAD R8, R6, R5, RZ"), 6), (5, false));
        let imad = ins("IMAD R6, R4, R5, RZ");
        assert_eq!(t.latency(&imad, &ins("IMAD R8, R6, R5, RZ"), 6), (4, false));
        assert_eq!(t.latency(&imad, &ins("IADD3 R8, PT, PT, R6, R5, RZ"), 6), (5, false));
        // predicate: 13 into a guard, 5 into a select
        let setp = ins("ISETP.LT.U32.AND P0, PT, R4, R5, PT");
        assert_eq!(t.latency(&setp, &ins("@P0 IADD3 R8, PT, PT, R4, R5, RZ"), KEY_PRED), (13, false));
        assert_eq!(t.latency(&setp, &ins("SEL R8, R4, R5, P0"), KEY_PRED), (5, false));
        // MMA: 29 into the accumulate operand -- every register of it --, 28 into anything else
        let mma = ins("HMMA.16816.F32.BF16 R28, R64, R72, R28");
        let next = ins("HMMA.16816.F32.BF16 R28, R68, R74, R28");
        for key in 28..32 {
            assert_eq!(t.latency(&mma, &next, key), (29, false), "accumulate register R{key}");
        }
        assert_eq!(t.latency(&mma, &ins("FMUL.FTZ R28, R28, R23"), 28), (28, false));
    }

    /// The scaled BF16 unpack (`F2FP.BF16.<fmt>.UNPACK_B Rd, Rs[.sel], Rscale.B0`, opcode 0x63e -- two codes of
    /// Rs times 2^(a byte of Rscale - 127)) is of the class F2FP.UNPACK: its source is role r1, its scale
    /// register r2, and every pair a dequant written with it is made of is priced at or above the floor
    /// measured on sm_120 silicon (tools/stallfloor/stall_floors_sm120_20261110_pairs_d.json).
    #[test]
    fn the_scaled_unpack_is_priced_as_f2fp_unpack() {
        let t = table();
        let unp = ins("F2FP.BF16.E4M3.UNPACK_B R6, R4.H1, R17.B0");
        assert_eq!(dep_class(&unp), "F2FP.UNPACK");
        assert_eq!(dep_class(&ins("F2FP.BF16.E2M1.UNPACK_B R6, R4.B3, R18.B0")), "F2FP.UNPACK");
        assert_eq!(dep_class(&ins("F2FP.BF16.E0M3.UNPACK_B R6, R4.B3, R18.B0")), "F2FP.UNPACK");
        assert_eq!(dep_class(&ins("F2FP.SATFINITE.E0M3.F32.PACK_AB_MERGE_C R6, R2, R4, R5")), "F2FP.PACK");
        // (latency, priced with a default). Into its source (r1): SHF has a cell (floor 4), SEL the default (floor 5)
        assert_eq!(t.latency(&ins("SHF.R.U32.HI R4, RZ, 0x8, R5"), &unp, 4), (4, false));
        assert_eq!(t.latency(&ins("SEL R4, R5, R7, P2"), &unp, 4), (6, true));
        // into its scale register (r2): the default (floor 5)
        assert_eq!(t.latency(&ins("MOV R17, R19"), &unp, 17), (6, true));
        // its result: HMUL2's first operand the default (floor 5), the second the cell (floor 5),
        // a store's data the default (floors 3, and 1 for the last register of STS.128)
        assert_eq!(t.latency(&unp, &ins("HMUL2.BF16_V2 R8, R6, R5"), 6), (6, true));
        assert_eq!(t.latency(&unp, &ins("HMUL2.BF16_V2 R8, R5, R6.H0_H0"), 6), (5, false));
        assert_eq!(t.latency(&unp, &ins("STS.128 [R9], R4"), 6), (6, true));
        assert_eq!(t.latency(&unp, &ins("STS [R9], R6"), 6), (6, true));
    }

    fn ins(s: &str) -> Instruction {
        let mut i = crate::parse_sass(s, 0).unwrap();
        i.hand_sched = false;
        i
    }

    fn sched(s: &str, stall: u8, yld: bool, wb: u8, wait: u8) -> Instruction {
        let mut i = ins(s);
        i.ctrl.stall = stall;
        i.ctrl.yield_flag = yld;
        i.ctrl.write_bar = wb;
        i.ctrl.wait_mask = wait;
        i
    }

    /// The CUBIT_SCHED2 failure of 2026-11-10 as data: `MUFU [W0:Y:S01]` with its waiter right
    /// behind it. The arming rule sees it, raises the setter by one cycle and nothing else.
    fn kernel(lines: &[&str]) -> Vec<Instruction> {
        let text = format!(".entry k\nL_0:\n{}\n.endentry\n", lines.iter().map(|l| format!("    {l}")).collect::<Vec<_>>().join("\n"));
        crate::sass_file::parse_sass_file_str(&text).unwrap().kernels.remove(0).instructions
    }

    /// The forms the dependency model has no definition or read for are named, one by one; a
    /// 64-bit pair written by one instruction is not one of them.
    #[test]
    fn blind_spots_names_what_the_model_cannot_see() {
        let one = |l: &str| blind_spots(&kernel(&[l]));
        // ptxas's predicate-result LOP3, with and without a register result
        assert_eq!(one("LOP3.LUT P5, RZ, R33, 0x10, RZ, 0xc0, !PT ;").len(), 1);
        assert_eq!(one("LOP3.LUT P5, R4, R31, 0xff, RZ, 0xc0, !PT ;").len(), 1);
        assert!(one("LOP3.LUT R4, R4, R31, RZ, 0xc0, !PT ;").is_empty(), "the plain form is seen");
        // uniform predicate definitions; the branch that reads one is seen
        assert_eq!(one("UISETP.GE.AND UP0, UPT, UR4, 0x40, UPT ;").len(), 1);
        assert_eq!(one("VOTEU.ANY UP0, P4 ;").len(), 1);
        assert!(one("BRA.U !UP0, L_0 ;").is_empty());
        assert!(one("ISETP.NE.AND P6, PT, R14, RZ, PT ;").is_empty());
        // branches outside the flow graph
        assert_eq!(one("BRA.DIV UR4, L_0 ;").len(), 1);
        // 64-bit operands: one producer for both halves is fine, two producers are not
        let fine = kernel(&["IMAD.WIDE.U32 R6, R64, R73, R28 ;", "LDG.E.128 R88, desc[UR4][R6.64] ;"]);
        assert!(blind_spots(&fine).is_empty(), "{:?}", blind_spots(&fine));
        let fine = kernel(&["IADD.64 R20, R20, R32 ;", "STG.E.64 desc[UR8][R20.64], R34 ;"]);
        assert_eq!(blind_spots(&fine).len(), 0, "the pair of one IADD.64 (its own sources are unwritten here)");
        let split = kernel(&["LEA R26, R4, R6, 0x2 ;", "LEA.HI.X R27, R4, R7, R5, 0x2, P0 ;", "STG.E.128 desc[UR8][R26.64], R8 ;"]);
        let b = blind_spots(&split);
        assert_eq!(b.len(), 1, "{b:?}");
        assert_eq!(b[0].0, 2, "the store reads a pair with two producers");
        let split = kernel(&["MOV R36, R2 ;", "MOV R37, RZ ;", "IADD.64 R24, R24, R36 ;"]);
        assert_eq!(blind_spots(&split).iter().map(|x| x.0).collect::<Vec<_>>(), [2], "the upper half of an IADD.64 source");
    }

    /// The attention kernel - the kernel the switches are certified on - has none.
    #[test]
    fn the_attention_kernel_has_no_blind_spot() {
        let sf = crate::sass_file::parse_sass_file_str(include_str!("../tests/fixtures/sb_long_keep/attention_prefetch.sass")).unwrap();
        let k = &sf.kernels[0].instructions;
        assert!(k.len() > 1400);
        let wide = k.iter().filter(|i| i.operands.iter().any(|o| matches!(o, Operand::Desc { base_reg_suffix: Some(x), .. } if x == "64"))).count();
        assert!(wide >= 60, "its 64-bit addresses are checked: {wide}");
        let b = blind_spots(k);
        assert!(b.is_empty(), "{:?}", b.iter().map(|(i, w)| format!("[{i}] {} -- {w}", k[*i].raw_text.trim())).collect::<Vec<_>>());
    }

    #[test]
    fn the_arming_rule_finds_and_repairs_a_waiter_one_cycle_behind_its_setter() {
        let t = DepLatTable::barriers_only(2);
        let mut k = vec![
            sched("FADD.FTZ R8, R7, R5", 5, false, 7, 0),
            sched("MUFU.EX2 R8, R8", 1, true, 0, 0),
            sched("FSEL R8, R8, RZ, P0", 6, false, 7, 0b1),
            sched("MUFU.LG2 R9, R8", 3, true, 1, 0),
            sched("FADD.FTZ R9, R9, R6", 1, true, 7, 0b10),
        ];
        let v = check(&k, &t);
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!((v[0].producer, v[0].consumer, v[0].have, v[0].need, v[0].kind.as_str()), (1, 2, 1, 2, "barrier-arm"));
        let rep = apply(&mut k, &t);
        assert_eq!((rep.raised, rep.added_cycles, rep.unresolved.len()), (1, 1, 0));
        assert_eq!(k.iter().map(|i| i.ctrl.stall).collect::<Vec<_>>(), vec![5, 2, 6, 3, 1]);
        assert!(k[1].ctrl.yield_flag, "the arming rule leaves the yield flag alone");
        assert!(check(&k, &t).is_empty());
        // without a table the fixed latencies are not this rule's business
        assert!(t.only_barriers && t.cells.is_empty());
    }

    /// A frozen (`[CC]`) setter is never changed: the violation is reported, not repaired.
    #[test]
    fn a_hand_scheduled_setter_is_reported_not_changed() {
        let t = DepLatTable::barriers_only(2);
        let mut k = vec![sched("MUFU.EX2 R8, R8", 1, true, 0, 0), sched("FSEL R8, R8, RZ, P0", 6, false, 7, 0b1)];
        k[0].hand_sched = true;
        let rep = apply(&mut k, &t);
        assert_eq!((rep.raised, rep.unresolved.len(), k[0].ctrl.stall), (0, 1, 1));
    }

    #[test]
    fn classes_follow_the_word_not_the_spelling() {
        for (text, class) in [
            ("IMAD R5, R5, 0x4, RZ", "IMAD"),
            ("IMAD.MOV R5, RZ, RZ, R4", "IMAD"),
            ("IMAD.SHL R5, R5, 0x4, RZ", "IMAD"),
            ("IMAD.WIDE.U32 R2, R0, 0x4, R2", "IMAD.WIDE"),
            ("F2FP.BF16.F32.PACK_AB R9, R8, R7", "F2FP.PACK"),
            ("F2FP.F16.E4M3.UNPACK_B R6, R2", "F2FP.UNPACK"),
            ("HADD2.F32 R7, -RZ, R6.H0_H0", "HADD2.F32"),
            ("FADD.FTZ R8, R7, R5", "FADD"),
        ] {
            assert_eq!(dep_class(&ins(text)), class, "{text}");
        }
    }

    /// A row one stall field cannot carry between text-adjacent instructions asks for a pad:
    /// two MMAs back to back (16), an MMA in front of a reader of its result (28 / 29).
    #[test]
    fn pads_where_one_stall_field_cannot_carry_an_mma_row() {
        let t = table();
        let k = vec![
            ins("HMMA.16816.F32.BF16 R28, R64, R72, RZ"),
            ins("HMMA.16816.F32.BF16 R32, R68, R74, RZ"),
            ins("FADD.FTZ R4, R32, R5"),
            ins("FADD.FTZ R6, R4, R5"),
            ins("HMMA.16816.F32.BF16 R28, R64, R72, R28"),
            ins("IADD3 R7, PT, PT, R4, R5, RZ"),
            ins("FADD.FTZ R8, R28, R5"),
        ];
        assert_eq!(pads_needed(&k, &t), vec![(1, 1), (2, 1)]);
        // straight-line text with the pads in: stalls alone reach every row
        let mut p = k.clone();
        p.insert(2, ins("NOP"));
        p.insert(1, ins("NOP"));
        let rep = apply(&mut p, &t);
        assert!(rep.unresolved.is_empty(), "{:?}", rep.unresolved);
        assert!(check(&p, &t).is_empty());
        // and without them the legaliser says so instead of emitting a short distance
        let mut q = k.clone();
        assert!(!apply(&mut q, &t).unresolved.is_empty());
    }

    /// The table is never below a silicon measurement (the result files of 2026-11-10 under
    /// `tools/stallfloor/`): a pair floor of harness v5 (the smallest clean producer stall with
    /// the consumer right behind it), and every stall at which a population of harness v6 has a
    /// failing kernel. Red on the table as first generated: the two registers of an IMAD.WIDE
    /// addend shared one role, the low half took the high half's 4 and 99 kernels of the
    /// population run failed there (IADD3 / MOV / SHF producers).
    #[test]
    fn no_cell_is_below_a_silicon_measurement() {
        let t = table();
        let price = |p: &str, c: &str, role: &str| -> u8 {
            let key = |r: &str| (p.to_string(), c.to_string(), r.to_string());
            if let Some(l) = t.cells.get(&key(role)) {
                *l
            } else if let Some(l) = role.strip_suffix('h').and_then(|r| t.cells.get(&key(r))) {
                *l
            } else if t.is_mma_class(c) {
                t.defaults.mma_input
            } else if role == "g" || role == "gc" {
                t.defaults.guard
            } else if role == "p" {
                t.defaults.pred_operand
            } else if role.starts_with('u') {
                t.defaults.uniform
            } else {
                t.defaults.data
            }
        };
        let rows = |text: &str| -> Vec<serde_json::Value> {
            let j: serde_json::Value = serde_json::from_str(text).unwrap();
            j["cells"].as_array().unwrap().clone()
        };
        let (mut floors, mut failing) = (0, 0);
        for text in [
            include_str!("../tools/stallfloor/stall_floors_sm120_20261110_pairs.json"),
            include_str!("../tools/stallfloor/stall_floors_sm120_20261110_pairs_b.json"),
            include_str!("../tools/stallfloor/stall_floors_sm120_20261110_store_data.json"),
            include_str!("../tools/stallfloor/stall_floors_sm120_20261110_pairs_c.json"),
            include_str!("../tools/stallfloor/stall_floors_sm120_20261110_store_addr.json"),
            include_str!("../tools/stallfloor/stall_floors_sm120_20261110_pairs_d.json"),
        ] {
            for c in rows(text) {
                let Some(floor) = c["floor_d0"].as_u64() else { continue };
                let (p, cc, role) = (c["producer"].as_str().unwrap(), c["consumer"].as_str().unwrap(), c["role"].as_str().unwrap());
                let l = price(p, cc, role);
                assert!(u64::from(l) >= floor, "{p} -> {cc} {role}: the table has {l}, the measured floor is {floor}");
                floors += 1;
            }
        }
        for text in [
            include_str!("../tools/stallfloor/stall_floors_sm120_20261110_cells.json"),
            include_str!("../tools/stallfloor/stall_floors_sm120_20261110_cells_b.json"),
        ] {
            for c in rows(text) {
                if c["failing"].as_u64().unwrap() == 0 {
                    continue;
                }
                let (p, rest) = c["cell"].as_str().unwrap().split_once(" -> ").unwrap();
                let (cc, role) = rest.rsplit_once(' ').unwrap();
                let (stall, l) = (c["stall"].as_u64().unwrap(), price(p, cc, role));
                assert!(
                    u64::from(l) > stall,
                    "{p} -> {cc} {role}: the table has {l}, {} of {} kernels fail on silicon at S{stall:02}",
                    c["failing"], c["kernels"]
                );
                failing += 1;
            }
        }
        assert!(floors >= 50 && failing >= 200, "the result files are read: {floors} floors, {failing} failing populations");
    }

    /// The MMA -> reader row against a per-register probe (2026-11-10: `HMMA` result register k
    /// -> `FMUL` / `FADD`, nothing waited, distances 23..32): the upper two result registers
    /// are wrong up to 27 issue cycles and clean from 28, the lower two are clean over the whole
    /// range (their floor is 20). The row has to hold every register - it is the floor of the
    /// upper two, without a margin.
    #[test]
    fn the_mma_data_row_holds_every_result_register() {
        let t = table();
        let j: serde_json::Value =
            serde_json::from_str(include_str!("../tools/stallfloor/mma_result_registers_sm120_20261110_em.json")).unwrap();
        let (mut worst, mut upper) = (0u64, Vec::new());
        for f in j["floors"].as_array().unwrap() {
            let Some(last_wrong) = f["last_wrong"].as_u64() else { continue };
            let reg = f["result_register"].as_u64().unwrap();
            let floor = last_wrong + 1;
            assert_eq!(f["clean_from"].as_u64(), Some(floor), "result register {reg}: clean from the distance above the last wrong one");
            assert!(
                u64::from(t.mma.to_data) >= floor,
                "MMA -> reader: the row has {}, result register {reg} needs {floor} ({})",
                t.mma.to_data,
                f["reader"]
            );
            worst = worst.max(floor);
            upper.push(reg);
        }
        upper.sort_unstable();
        upper.dedup();
        assert_eq!(upper, [2, 3], "the result registers with a failing distance in the probe's range");
        assert_eq!(worst, 28, "the measured floor of the upper result registers");
    }

    /// The two registers of a 64-bit product are not ready together. Probe of 2026-11-10 (`IMAD.WIDE`
    /// -> a reader of its low / of its high register, nothing waited, stalls 1..7, three geometries,
    /// 20 launches; `stall_floors_sm120_20261110_em_blk3.json`): the low register is readable from
    /// 1-3 issue cycles, the high one from 3-5. ptxas reads the low one from 3 and the high one never
    /// closer than 5, or 4 into the multiplier (`census_pairs_result_sm120.json`). The cells were
    /// mined from the merged pairs, so a reader of the HIGH register was charged the LOW register's
    /// minimum where that is the closer -- red on that table: `-> LOP3`, `-> LEA` and the second
    /// addend of `IADD3` at 4 against a measured 5.
    #[test]
    fn the_upper_register_of_a_wide_product_is_priced_apart() {
        let t = table();
        let wide = ins("IMAD.WIDE.U32 R6, R4, R5, RZ");
        // the reader of R6 (low) and of R7 (high) in the same role, and the two prices
        let readers: [(&str, &str, &str, u8, u8); 10] = [
            ("LOP3 r1", "LOP3.LUT R8, R6, R5, RZ, 0x3c, !PT", "LOP3.LUT R8, R7, R5, RZ, 0x3c, !PT", 4, 5),
            ("LEA r1", "LEA R8, R6, R5, 0x2", "LEA R8, R7, R5, 0x2", 4, 5),
            ("IADD3 r2", "IADD3 R8, PT, PT, R5, R6, RZ", "IADD3 R8, PT, PT, R5, R7, RZ", 4, 5),
            ("IADD3 r1", "IADD3 R8, PT, PT, R6, R5, RZ", "IADD3 R8, PT, PT, R7, R5, RZ", 5, 5),
            ("MOV r1", "MOV R8, R6", "MOV R8, R7", 5, 5),
            ("SEL r1", "SEL R8, R6, R5, P2", "SEL R8, R7, R5, P2", 5, 5),
            ("ISETP r0", "ISETP.LT.U32.AND P4, PT, R6, R5, PT", "ISETP.LT.U32.AND P4, PT, R7, R5, PT", 5, 5),
            ("IMAD r1", "IMAD R8, R6, R5, RZ", "IMAD R8, R7, R5, RZ", 4, 4),
            ("SHF r3", "SHF.R.U32.HI R8, RZ, 0x3, R6", "SHF.R.U32.HI R8, RZ, 0x3, R7", 6, 6),
            ("STS r1", "STS [R9], R6", "STS [R9], R7", 6, 6),
        ];
        for (what, lo, hi, want_lo, want_hi) in readers {
            assert_eq!(t.latency(&wide, &ins(lo), 6).0, want_lo, "low register -> {what}");
            assert_eq!(t.latency(&wide, &ins(hi), 7).0, want_hi, "high register -> {what}");
        }
        // the 64-bit chain of an address computation keeps its price: the next product's addend takes
        // the pair, low into low and high into high (the multiplier interlocks them: clean from 1)
        let next = ins("IMAD.WIDE.U32 R10, R4, R5, R6");
        assert_eq!((t.latency(&wide, &next, 6).0, t.latency(&wide, &next, 7).0), (4, 4));
        // the high register as the LOW half of an addend has no cell of its own: the pair's 4, lifted
        // to the largest floor measured for an upper register
        assert_eq!(t.latency(&wide, &ins("IMAD.WIDE.U32 R10, R4, R5, R7"), 7).0, 5);
        // only the producers the table names are split: both registers of a 64-bit MOV keep one price
        let mov = ins("MOV.64 R6, R4");
        let l = |key| t.latency(&mov, &ins("IADD3 R8, PT, PT, R6, R7, RZ"), key).0;
        assert_eq!(l(6), l(7));
        // every floor of the probe is at or below what the reader of that register is charged
        let j: serde_json::Value =
            serde_json::from_str(include_str!("../tools/stallfloor/stall_floors_sm120_20261110_em_blk3.json")).unwrap();
        let (mut low, mut high) = (0, 0);
        for f in j["floors"].as_array().unwrap().iter().filter(|f| f["family"] == "wh") {
            let what = f["what"].as_str().unwrap().strip_prefix("IMAD.WIDE -> ").unwrap();
            let (_, lo, hi, _, _) = readers.iter().find(|r| r.0 == what).unwrap_or_else(|| panic!("no reader text for {what}"));
            let floor = j["geometries"].as_object().unwrap().keys().map(|g| f[g]["clean_from"].as_u64().unwrap()).max().unwrap();
            let (text, key) = if f["which"] == "hi" { (hi, 7) } else { (lo, 6) };
            let charged = t.latency(&wide, &ins(text), key).0;
            assert!(u64::from(charged) >= floor, "{what}, {} register: charged {charged}, measured floor {floor}", f["which"]);
            if f["which"] == "hi" {
                high += 1;
                assert!(floor <= u64::from(t.result_high.as_ref().unwrap().1), "{what}: floor {floor} above `result_high.floor`");
            } else {
                low += 1;
            }
        }
        assert_eq!((low, high), (9, 9), "the probe's pairs are read");
    }

    /// `CS2R Rn, SRZ` (the pair form: a 64-bit zero) into `IMAD` / `IADD3`: wrong at stalls 1..5 and
    /// clean at 6 for either register on silicon (the same probe). The cell `CS2R -> IMAD` was 5: the
    /// census pairs behind it are the 32-bit form (`CS2R.32 Rn, SR_CgaSize`), one class with the pair
    /// form. The cell takes the measured 6 -- which is what the 32-bit form keeps: since 2026-11-11
    /// the pair form is priced apart, one above its floor (`producer_forms`, the next test).
    #[test]
    fn cs2r_into_the_multiplier_holds_the_pair_forms_floor() {
        let t = table();
        let zero = ins("CS2R R6, SRZ");
        assert_eq!(t.latency(&zero, &ins("IMAD R8, R6, R5, R4"), 6), (7, false));
        assert_eq!(t.latency(&zero, &ins("IADD3 R8, PT, PT, R6, R5, RZ"), 6), (7, false));
        let half = ins("CS2R.32 R6, SRZ");
        assert_eq!(t.latency(&half, &ins("IMAD R8, R6, R5, R4"), 6), (6, false));
        assert_eq!(t.latency(&half, &ins("IADD3 R8, PT, PT, R6, R5, RZ"), 6), (6, true));
        let j: serde_json::Value =
            serde_json::from_str(include_str!("../tools/stallfloor/stall_floors_sm120_20261110_em_blk3.json")).unwrap();
        let mut n = 0;
        for f in j["floors"].as_array().unwrap().iter().filter(|f| f["family"] == "cs") {
            for g in j["geometries"].as_object().unwrap().keys() {
                assert_eq!(f[g]["clean_from"].as_u64(), Some(6), "{}: {g}", f["what"]);
                n += 1;
            }
        }
        assert_eq!(n, 12, "two readers, two registers, three geometries");
    }

    /// The result of the 64-bit `CS2R` (no `.32`: it writes a register pair) is priced by ptxas's
    /// practice, not by the table's default. Silicon (2026-11-11, `tools/stallfloor/` batches b33 /
    /// b35 and their `_ws_` files; b3 for `IMAD`): every register consumer measured -- `FMUL`,
    /// `FADD`, `LOP3`, `MOV`, `SHF`, `IADD`, `IMAD`, either result register -- reads it right from 6
    /// issue cycles and wrong in 99 % of the thread-launches one cycle closer, on two card models:
    /// the default 6 is the floor itself, with no margin. ptxas never reads the form closer than 7.
    /// So the form takes 7 in every register and address role (`producer_forms`); the data of a
    /// shared-memory store (floor 3) and the 32-bit form keep their cell or default.
    #[test]
    fn the_pair_form_of_cs2r_is_priced_at_ptxas_s_seven() {
        let t = table();
        let pair = ins("CS2R R6, SRZ");
        let readers: [(&str, &str, &str); 7] = [
            ("FMUL r2", "FMUL.FTZ R8, R5, R6", "FMUL.FTZ R8, R5, R7"),
            ("FADD r1", "FADD.FTZ R8, R6, R5", "FADD.FTZ R8, R7, R5"),
            ("LOP3 r1", "LOP3.LUT R8, R6, R5, RZ, 0x3c, !PT", "LOP3.LUT R8, R7, R5, RZ, 0x3c, !PT"),
            ("MOV r1", "MOV R8, R6", "MOV R8, R7"),
            ("SHF r3", "SHF.R.U32.HI R8, RZ, 0x3, R6", "SHF.R.U32.HI R8, RZ, 0x3, R7"),
            ("IMAD r1", "IMAD R8, R6, R5, RZ", "IMAD R8, R7, R5, RZ"),
            ("IADD3 r1", "IADD3 R8, PT, PT, R6, R5, RZ", "IADD3 R8, PT, PT, R7, R5, RZ"),
        ];
        for (what, lo, hi) in readers {
            assert_eq!(t.latency(&pair, &ins(lo), 6), (7, false), "the first register -> {what}");
            assert_eq!(t.latency(&pair, &ins(hi), 7), (7, false), "the second register -> {what}");
        }
        // a 64-bit reader takes both registers (the two shapes of the persistent MoE kernel's timer
        // reads): the data of a LOCAL store and a 64-bit add -- no exception names them
        let timer = ins("CS2R R6, SR_GLOBALTIMERLO");
        for key in [6, 7] {
            assert_eq!(t.latency(&timer, &ins("STL.64 [R1+0x10], R6"), key), (7, false), "STL.64 data, R{key}");
        }
        // (the walk reads the lower half of an `IADD.64` source -- `blind_spots` --: the pair is held
        // through its first register)
        assert_eq!(t.latency(&timer, &ins("IADD.64 R8, -R4, R6"), 6), (7, false));
        // the address of a store is a register role like any other
        assert_eq!(t.latency(&pair, &ins("STS [R6], R9"), 6), (7, false));
        // the one exception: the DATA of a shared-memory store keeps the default (its measured
        // floor is 3; no cell until the forms are measured), both registers of a 64-bit datum
        assert_eq!(t.latency(&pair, &ins("STS [R9], R6"), 6), (6, true));
        assert_eq!(t.latency(&pair, &ins("STS.64 [R9], R6"), 6), (6, true));
        assert_eq!(t.latency(&pair, &ins("STS.64 [R9], R6"), 7), (6, true));
        // an MMA fragment already takes the default 7: the form's number does not bind there
        assert_eq!(t.latency(&pair, &ins("HMMA.16816.F32.BF16 R12, R8, R6, R12"), 6).0, 7);
        // the 32-bit form writes one register and keeps the class's cell and the default
        let one = ins("CS2R.32 R6, SR_CLOCKLO");
        assert_eq!(t.latency(&one, &ins("FMUL.FTZ R8, R5, R6"), 6), (6, true));
        assert_eq!(t.latency(&one, &ins("IMAD R8, R6, R5, RZ"), 6), (6, false));
        // other pair producers are not touched: a 64-bit MOV keeps its cells
        let mov = ins("MOV.64 R6, R4");
        assert!(t.latency(&mov, &ins("IADD3 R8, PT, PT, R6, R5, RZ"), 6).0 < 7);
        // the entry itself
        assert_eq!(t.producer_forms.len(), 2);
        assert_eq!((t.producer_forms[1].producer.as_str(), t.producer_forms[1].l), ("CS2UR", 6));
        let f = &t.producer_forms[0];
        assert_eq!((f.producer.as_str(), f.without.as_slice(), f.l), ("CS2R", &[".32".to_string()][..], 7));
        assert_eq!(f.except.iter().map(|e| (e.consumer.as_str(), e.role.as_str())).collect::<Vec<_>>(), [("STS", "r1"), ("STG", "r1")]);
    }

    /// A table without `producer_forms` (every table written before it, a deployment's own copy)
    /// loads and prices the pair form with the pair's cell or the default, as before; the section
    /// touches no cell (a binary that does not know it reads the same 612 cells).
    #[test]
    fn a_table_without_the_producer_forms_prices_the_pair_form_by_its_cell() {
        let mut j: serde_json::Value = serde_json::from_str(SM120_TABLE).unwrap();
        let section = j.as_object_mut().unwrap().remove("producer_forms").expect("the bundled table has the section");
        assert_eq!(section.as_array().unwrap().len(), 2);
        assert_eq!(section[1]["producer"], "CS2UR");
        assert_eq!(section[0]["producer"], "CS2R");
        assert_eq!(section[0]["without"], serde_json::json!([".32"]));
        assert_eq!(section[0]["L"], 7);
        assert_eq!(section[0]["except"], serde_json::json!([{"consumer": "STS", "role": "r1"}, {"consumer": "STG", "role": "r1"}]));
        assert_eq!(j["cells"].as_array().unwrap().len(), 705);
        let old = DepLatTable::from_json(&j.to_string()).unwrap();
        let pair = ins("CS2R R6, SRZ");
        assert_eq!(old.latency(&pair, &ins("IMAD R8, R6, R5, R4"), 6), (6, false));
        assert_eq!(old.latency(&pair, &ins("FMUL.FTZ R8, R5, R7"), 7), (6, true));
        assert_eq!(table().latency(&pair, &ins("FMUL.FTZ R8, R5, R7"), 7), (7, false));
    }

    /// A table without the section (every table written before it, a deployment's own copy) loads
    /// and prices both registers with the pair's cell, as before; the section does not touch the
    /// pair cells (a binary that does not know it reads the same 631 cells).
    #[test]
    fn a_table_without_the_result_split_prices_the_pair() {
        let mut j: serde_json::Value = serde_json::from_str(SM120_TABLE).unwrap();
        let section = j.as_object_mut().unwrap().remove("result_high").expect("the bundled table has the section");
        assert_eq!(section["producers"], serde_json::json!(["IMAD.WIDE"]));
        assert_eq!(section["floor"], 5);
        assert_eq!(section["cells"].as_array().unwrap().len(), 8);
        assert_eq!(j["cells"].as_array().unwrap().len(), 705);
        let old = DepLatTable::from_json(&j.to_string()).unwrap();
        let wide = ins("IMAD.WIDE.U32 R6, R4, R5, RZ");
        let lop3 = ins("LOP3.LUT R8, R7, R5, RZ, 0x3c, !PT");
        assert_eq!((old.latency(&wide, &lop3, 7).0, table().latency(&wide, &lop3, 7).0), (4, 5));
        let addend = ins("IADD3 R8, PT, PT, R5, R7, RZ");
        assert_eq!((old.latency(&wide, &addend, 7).0, table().latency(&wide, &addend, 7).0), (4, 5));
    }

    /// Silicon law (2026-12-03, three columns Server | Workstation FREE | Workstation CAPPED):
    /// `LDGSTS`'s trailing predicate operand (`role == "p"`) is read at the guard stage (13),
    /// not `defaults.pred_operand` (6). `ISETP -> LDGSTS p` and `LOP3 -> LDGSTS p` stand as
    /// measured cells at 13, and any other predicate producer defaults to `defaults.guard` (13).
    #[test]
    fn ldgsts_trailing_predicate_takes_guard_stage_latency() {
        let t = table();
        let ldgsts = ins("LDGSTS.E.BYPASS.128 [R12], desc[UR8][R6.64], P2");
        assert_eq!(t.latency(&ins("ISETP.NE.AND P2, PT, R4, RZ, PT"), &ldgsts, KEY_PRED + 2), (13, false));
        assert_eq!(t.latency(&ins("LOP3.LUT P2, RZ, R4, 0x8, RZ, 0xc0, !PT"), &ldgsts, KEY_PRED + 2), (13, false));
        assert_eq!(t.latency(&ins("PLOP3.LUT P2, PT, P0, P1, PT, 0x80, 0x8"), &ldgsts, KEY_PRED + 2), (13, true));
        assert_eq!(t.class_number("ISETP", "LDGSTS", "p"), 13);
        assert_eq!(t.class_number("LOP3", "LDGSTS", "p"), 13);
        assert_eq!(t.class_number("PLOP3", "LDGSTS", "p"), 13);
        // Non-LDGSTS predicate operands remain unchanged.
        assert_eq!(t.latency(&ins("ISETP.NE.AND P2, PT, R4, RZ, PT"), &ins("SEL R8, R4, R5, P2"), KEY_PRED + 2), (5, false));
        assert_eq!(t.class_number("FSETP", "ISETP", "p"), 6);
    }

    #[test]
    fn opt_in_uniform_form_split_separates_a54_forms() {
        let mut t = table();
        let umov4 = ins("UMOV UR4, 0xf0");
        let umov5 = ins("UMOV UR5, 0x120");
        let shf_r = ins("USHF.R.U32 UR4, UR4, 0x4, URZ");
        let shf_l = ins("USHF.L.U32 UR4, UR4, 0x4, URZ");
        let shf_r_oob = ins("USHF.R.U32 UR6, UR4, 0x4, URZ");
        let lop3_3src = ins("ULOP3.LUT UR5, UR5, 0xf, UR4, 0xf8, !UPT");
        let lop3_2src = ins("ULOP3.LUT UR5, UR5, 0xf, URZ, 0xc0, !UPT");
        let lop3_oob = ins("ULOP3.LUT UR6, UR5, 0xf, UR4, 0xf8, !UPT");
        // Default off: all keep defaults.uniform = 13.
        assert_eq!(t.latency(&umov4, &shf_r, KEY_UNI + 4), (13, true));
        assert_eq!(t.latency(&umov5, &lop3_3src, KEY_UNI + 5), (13, true));
        // Enabled: only the two silicon-verified in-place forms lower to 2.
        t.uniform_forms = true;
        assert_eq!(t.latency(&umov4, &shf_r, KEY_UNI + 4), (2, false));
        assert_eq!(t.latency(&umov5, &lop3_3src, KEY_UNI + 5), (2, false));
        assert_eq!(t.latency(&umov4, &shf_l, KEY_UNI + 4), (13, true));
        assert_eq!(t.latency(&umov4, &shf_r_oob, KEY_UNI + 4), (13, true));
        assert_eq!(t.latency(&umov5, &lop3_2src, KEY_UNI + 5), (13, true));
        assert_eq!(t.latency(&umov5, &lop3_oob, KEY_UNI + 5), (13, true));
    }

    #[test]
    fn bundled_sm103a_table_parses_and_prices_k4l_cells() {
        let t = DepLatTable::from_json(SM103A_TABLE).unwrap();
        assert_eq!(t.arch, "sm_103a");
        assert!(t.arch_matches(103) && !t.arch_matches(120));
        assert_eq!(t.latency(&ins("IMAD R6, R4, 0x3, R5"), &ins("IMAD R7, R6, 0x5, R5"), 6), (4, false));
        assert_eq!(t.latency(&ins("IMAD R6, R4, 0x3, R5"), &ins("LOP3.LUT R8, R6, 0xff, RZ, 0xc0, !PT"), 6), (5, false));
        assert_eq!(t.latency(&ins("IADD3 R6, PT, PT, R4, 0x1, RZ"), &ins("IMAD R8, R6, 0x3, R5"), 6), (5, false));
        assert_eq!(t.latency(&ins("FMUL R6, R4, R5"), &ins("F2FP.BF16.F32.PACK_AB R8, R6, R6"), 6), (5, false));
        let wide = ins("IMAD.WIDE.U32 R6, R4, R5, RZ");
        assert_eq!(t.latency(&wide, &ins("LEA R8, R6, R5, 0x2"), 6), (3, false));
        assert_eq!(t.latency(&wide, &ins("R2UR UR4, R6"), 6), (3, false));
        assert_eq!(t.latency(&wide, &ins("IADD3 R8, PT, PT, R7, 0x1, RZ"), 7), (5, false));
        assert_eq!(t.latency(&ins("R2UR UR4, R6"), &ins("IMAD.U32 R8, R4, 0x3, UR4"), KEY_UNI + 4), (10, false));
        assert_eq!(t.latency(&ins("ISETP.NE.U32.AND P0, PT, R4, RZ, PT"), &ins("@P0 IADD3 R8, PT, PT, R4, 0x1, RZ"), KEY_PRED), (13, false));
        assert_eq!(t.latency(&ins("UISETP.NE.U32.AND UP0, UPT, UR4, URZ, UPT"), &ins("@UP0 UIADD3 UR5, UPT, UPT, UR4, 0x1, URZ"), KEY_UPRED), (10, false));
    }

    /// Structural soundness invariant: every opcode listed in `"variable_latency"` of a bundled
    /// dependency-latency table must be genuinely scoreboarded by `scheduling_pass` under
    /// `CUBIT_SCHED2=1`. Listing a fixed-latency (`W-`) opcode in `"variable_latency"` causes
    /// `dep_stall` and `CUBIT_DEP_VERIFY` to skip it silently while `scheduling_pass` assigns
    /// no write barrier (`CS2R`, `I2FP`, `VOTEU`, `VOTE`, `FRND`, `UFLO`).
    #[test]
    fn variable_latency_tables_match_sched2_scoreboarded_producers() {
        let sm120 = DepLatTable::from_json(SM120_TABLE).expect("parse sm120 table");
        let bad_sm120: Vec<&str> = sm120
            .variable_latency_opcodes()
            .into_iter()
            .filter(|op| !sp::is_scoreboarded_producer_sched2(op, false))
            .collect();
        assert!(
            bad_sm120.is_empty(),
            "tables/dep_latency_sm120.json variable_latency lists non-barriered sched2 opcodes: {bad_sm120:?}"
        );

        let sm103a = DepLatTable::from_json(SM103A_TABLE).expect("parse sm103a table");
        let bad_sm103a: Vec<&str> = sm103a
            .variable_latency_opcodes()
            .into_iter()
            .filter(|op| !sp::is_scoreboarded_producer_sched2(op, true))
            .collect();
        assert!(
            bad_sm103a.is_empty(),
            "tables/dep_latency_sm103a.json variable_latency lists non-barriered sched2 opcodes: {bad_sm103a:?}"
        );
        // Only sync-class-gated scoreboard producers (F2F, SYNCS) may differ from unconditional sched2.
        let sync_only_sm103a: Vec<&str> = sm103a
            .variable_latency_opcodes()
            .into_iter()
            .filter(|op| !sp::is_scoreboarded_producer_sched2(op, false))
            .collect();
        assert_eq!(
            sync_only_sm103a,
            vec!["F2F", "SYNCS"],
            "unexpected CUBIT_SYNC_CLASSES-only entries in sm103a variable_latency"
        );
    }

    #[test]
    fn mma_spacing_and_acc_overrides_eliminate_mma_pads_while_preserving_data_and_waw() {
        let k = vec![
            ins("HMMA.16816.F32 R20, R48, R4, R20"),
            ins("HMMA.16816.F32 R16, R60, R4, R16"),
            ins("FADD.FTZ R4, R16, R5"),
            ins("HMMA.16816.F32 R20, R72, R6, R20"),
            ins("HMMA.16816.F32 R20, R76, R8, R20"),
        ];
        // Default SM120 table: spacing=16 -> pads at (1,1), (2,1) [to_data=28], (4,1) [to_acc=29]
        let t_def = DepLatTable::from_spec("sm120", 120).unwrap();
        assert_eq!(pads_needed(&k, &t_def), vec![(1, 1), (2, 1), (4, 1)]);

        // mma_spacing=11 (ptxas 13.0 FP16 HMMA): eliminates independent HMMA->HMMA pad at idx 1,
        // keeps to_data=28 pad at idx 2 and to_acc=29 pad at idx 4.
        let cfg11 = crate::sched_config::SchedConfig {
            mma_spacing: Some(11),
            ..Default::default()
        };
        crate::sched_config::with_config(&cfg11, || {
            let t = DepLatTable::from_spec("sm120", 120).unwrap();
            assert_eq!(pads_needed(&k, &t), vec![(2, 1), (4, 1)]);
            assert_eq!(t.mma.to_data, 28);
            assert_eq!(t.mma.to_waw, 25);
            assert_eq!(t.mma.to_mma_accumulate, 29);
        });

        // mma_spacing=1 + mma_acc_latency=1 (SM120 TC hardware interlock): eliminates both MMA->MMA
        // pads while keeping non-MMA reader to_data=28 and to_waw=25 untouched.
        let cfg1 = crate::sched_config::SchedConfig {
            mma_spacing: Some(1),
            mma_acc_latency: Some(1),
            ..Default::default()
        };
        crate::sched_config::with_config(&cfg1, || {
            let t = DepLatTable::from_spec("sm120", 120).unwrap();
            assert_eq!(pads_needed(&k, &t), vec![(2, 1)]);
            assert_eq!(t.mma.to_data, 28);
            assert_eq!(t.mma.to_waw, 25);
            assert_eq!(t.mma.to_mma_accumulate, 1);
        });

        // Fail-closed validation on out-of-range values
        for bad in [
            crate::sched_config::SchedConfig { mma_spacing: Some(0), ..Default::default() },
            crate::sched_config::SchedConfig { mma_spacing: Some(17), ..Default::default() },
            crate::sched_config::SchedConfig { mma_acc_latency: Some(0), ..Default::default() },
            crate::sched_config::SchedConfig { mma_acc_latency: Some(33), ..Default::default() },
        ] {
            crate::sched_config::with_config(&bad, || {
                assert!(DepLatTable::from_spec("sm120", 120).is_err());
            });
        }
    }

    #[test]
    fn opaque_raw_settles_reaching_producers_conservatively() {
        let t = DepLatTable::from_json(SM120_TABLE).unwrap();
        let mut k = kernel(&[
            "IMAD.U32 R6, R0, 0x8, R3 ;",
            "__raw__0x000e2400181e0b000000000806087981 ;",
            "EXIT ;",
        ]);
        k[0].ctrl.stall = 1;
        k[1].ctrl.stall = 2;
        let rep = apply(&mut k, &t);
        assert!(rep.unresolved.is_empty(), "{rep:?}");
        assert!(
            k[0].ctrl.stall >= 7,
            "IMAD producer before opaque __raw__ must settle >= 7 cycles, got S{:02}",
            k[0].ctrl.stall
        );

        let mut ku = kernel(&[
            "UMOV UR8, 0x40 ;",
            "__raw__0x000e2400181e0b000000000806087981 ;",
            "EXIT ;",
        ]);
        ku[0].ctrl.stall = 1;
        ku[1].ctrl.stall = 2;
        let rep_u = apply(&mut ku, &t);
        assert!(rep_u.unresolved.is_empty(), "{rep_u:?}");
        assert!(
            ku[0].ctrl.stall >= 13,
            "uniform producer before opaque __raw__ must settle >= 13 cycles, got S{:02}",
            ku[0].ctrl.stall
        );
    }
}
