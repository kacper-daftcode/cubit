//! Register liveness pass over parsed SASS (M3/BARRACUDA, RA foundation b1).
//!
//! Domains: R (0..254; RZ=255 constant-zero sink never tracked) and UR
//! (0..63; literal URZ = is_zero sink never tracked), solved over the same
//! CFG as pred_liveness (cfg_successors) with the shared backward fixpoint
//! (pred_liveness::backward_liveness).
//!
//! Semantics status (honest): operand ROLES are structurally grounded on the
//! certified R0b corpus (73 distinct opcode_full -> bases below). Anything
//! outside the table carrying Reg/UReg operands is fail-closed:
//! known=false, surfaced per kernel (unknown_ops).
//!
//! Width discipline: defs expand to their physical span from opcode
//! modifiers (.WIDE/.64 -> 2, .128 -> 4, .256 -> 8); the WIDE multiply's
//! 64-bit addend reads (c, c+1). Def sets are intended as complete clobber
//! sets for RA; uncertain widths went to the superset-of-writes direction
//! and are pinned by tests.

use crate::ir::{Instruction, Operand};
use crate::pred_liveness::{backward_liveness, cfg_successors};
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

// ---------------------------------------------------------------------------
// Operand direction/width table (M3.5): the operand_roles section carried
// inside the canonical arch table (O2 single-table layout).
// Roles are DATA: scoreboard RAW/WAR edge census on the silicon-certified R0b
// schedule + SASS class semantics, provenance per base op. Address widths:
// desc[UR][Rx.64] base is a single 32-bit offset register (Q1 resolved
// 2026-08-20: 7 of 24 R0b desc bases never have x+1 anywhere in the kernel,
// odd bases are legal, producers are 32-bit ops) - not a register pair.
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct RolesMeta {
    address_suffix_widths: AddrWidths,
}

#[derive(serde::Deserialize)]
struct AddrWidths {
    desc_base: usize,
    plain_base_dot64: usize,
    x_scale_suffix: usize,
}

#[derive(serde::Deserialize)]
struct RolesTable {
    #[serde(rename = "_meta")]
    _meta: RolesMeta,
    base_ops: HashMap<String, RoleOp>,
}

#[derive(serde::Deserialize)]
struct RoleOp {
    #[serde(rename = "class")]
    cls: String,
}

fn roles_table() -> &'static RolesTable {
    static T: OnceLock<RolesTable> = OnceLock::new();
    T.get_or_init(|| {
        let v = crate::table::IsaTable::bundled_aux("operand_roles")
            .expect("bundled sm120 table must carry the operand_roles section");
        serde_json::from_value(v).expect("operand_roles section must parse")
    })
}

fn addr_widths() -> &'static AddrWidths {
    &roles_table()._meta.address_suffix_widths
}

/// Register domain of a span record (M4.1/RA).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegDom {
    R,
    UR,
}

/// Structural register span (base + width + direction), recorded alongside
/// the transfer sets during the SAME role-driven classification pass
/// (M4.1/RA). The liveness sets stay the semantic output; spans carry the
/// (base, width) pairing the RA validator needs for alignment checks
/// (even WIDE/.64 pairs, .128 quads, .256 two-quads) without re-deriving
/// roles. Recorded BEFORE domain clipping so domain-crossing spans stay
/// visible to the validator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegSpan {
    pub base: u8,
    pub width: usize,
    pub dom: RegDom,
    pub is_def: bool,
    /// Required alignment of the span BASE (1 = none). Grounded rule data:
    /// 4 for MMA-tuple positions (IMMA C/D/A/B quads -- the ENCODER rejects
    /// misaligned tuples per BUG-037; the one silicon-proven alignment
    /// rule, see the M4.1 corrigendum for the debunked LDG/.128 variants).
    /// RA-full must honor it when picking group homes.
    pub align: u8,
    /// True when this "UR" number is actually a descriptor-table index
    /// (desc\[URx\]): an 8-bit namespace distinct from architectural URs
    /// (certified kernels routinely use desc[UR64..UR252]; the liveness
    /// sets still clip at 64). RA validation must not apply UR-domain
    /// rules to these.
    pub desc_ns: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RegXfer {
    pub rdefs: BTreeSet<u8>,
    pub ruses: BTreeSet<u8>,
    pub udefs: BTreeSet<u8>,
    pub uuses: BTreeSet<u8>,
    pub known: bool,
    /// Span records parallel to the sets above (unsorted, un-deduped).
    pub spans: Vec<RegSpan>,
}

/// Destination span in 32-bit registers from opcode modifiers.
fn dest_width(insn: &Instruction) -> usize {
    for m in &insn.modifiers {
        match m.as_str() {
            ".256" => return 8,
            ".128" => return 4,
            ".64" | ".WIDE" => return 2,
            _ => {}
        }
    }
    1
}

/// Typed memory/atomic access width in 32-bit registers from opcode modifiers:
/// - `.256` -> 8 (two-reg `.256` LDG/STG shapes split into two 4-reg quads)
/// - `.128`, `.F32x4`, `.F16x8`, `.BF16x8` -> 4
/// - `.64`, `.S64`, `.U64`, `.F64`, `.F32x2`, `.F16x4`, `.BF16x4`, `.WIDE` -> 2
/// - else -> 1
fn mem_typed_width(insn: &Instruction) -> usize {
    let mut best = 1usize;
    for m in &insn.modifiers {
        let w = match m.as_str() {
            ".256" => 8,
            ".128" | ".F32x4" | ".F16x8" | ".BF16x8" => 4,
            ".64" | ".S64" | ".U64" | ".F64" | ".F32x2" | ".F16x4" | ".BF16x4" | ".WIDE" => 2,
            _ => 1,
        };
        best = best.max(w);
    }
    best
}

/// Exact `(dest_width, src_width)` in 32-bit registers for `F2F` / `I2F` / `F2I`,
/// scanning `insn.modifiers` for data-type tokens in order so leading `.FTZ` / rounding
/// modifiers (e.g. `F2F.FTZ.F32.F64`, `I2F.RM.F64.S32`, `F2I.TRUNC.S64.F32`) and 1-type
/// implicit forms (`F2I.F64`, `F2I.S64`, `I2F.F64`, `I2F.S64`) all resolve accurately.
fn fcvt_widths(insn: &Instruction) -> (usize, usize) {
    let types: Vec<&str> = insn
        .modifiers
        .iter()
        .map(String::as_str)
        .filter(|m| {
            matches!(
                *m,
                ".F64"
                    | ".F32"
                    | ".F16"
                    | ".BF16"
                    | ".TF32"
                    | ".E4M3"
                    | ".E5M2"
                    | ".E2M1"
                    | ".E2M3"
                    | ".E3M2"
                    | ".E3M4"
                    | ".S64"
                    | ".U64"
                    | ".S32"
                    | ".U32"
                    | ".S16"
                    | ".U16"
                    | ".S8"
                    | ".U8"
            )
        })
        .collect();
    match insn.opcode.as_str() {
        // F2I: integer type is ALWAYS dest, float type is ALWAYS src (implicit S32 dst / F32 src).
        "F2I" => {
            let wd = if types.iter().any(|m| matches!(*m, ".S64" | ".U64")) {
                2
            } else {
                1
            };
            let ws = if types.contains(&".F64") {
                2
            } else {
                1
            };
            (wd, ws)
        }
        // I2F: float type is ALWAYS dest, integer type is ALWAYS src (implicit F32 dst / S32 src).
        "I2F" => {
            let wd = if types.contains(&".F64") {
                2
            } else {
                1
            };
            let ws = if types.iter().any(|m| matches!(*m, ".S64" | ".U64")) {
                2
            } else {
                1
            };
            (wd, ws)
        }
        // F2F.<dst>.<src>: ordered float types; 1-type `.F64` stays conservative `(2, 2)`.
        _ => {
            if types.len() >= 2 {
                (
                    if types[0] == ".F64" { 2 } else { 1 },
                    if types[1] == ".F64" { 2 } else { 1 },
                )
            } else if types.first().is_some_and(|m| *m == ".F64") {
                (2, 2)
            } else {
                (1, 1)
            }
        }
    }
}

/// Address-base span from suffix (".64"/".X8" ...).
fn suffix_width(suffix: &Option<String>) -> usize {
    // Plain (non-desc) bracket forms. ".64" is a register-PAIR span
    // (table: plain_base_dot64; unobserved in the R0b corpus - every global
    // access there is desc-form). X-suffixed forms ([R5.X16] in STS/LDS)
    // are address SCALING on a single register (grounded: STS.128 [R5.X16]
    // smem bank math; table: x_scale_suffix).
    match suffix.as_deref() {
        Some(".64") | Some("64") => addr_widths().plain_base_dot64,
        _ => addr_widths().x_scale_suffix,
    }
}

fn put(
    set: &mut BTreeSet<u8>,
    spans: &mut Vec<RegSpan>,
    num: u8,
    w: usize,
    dom: RegDom,
    dom_max_excl: u32,
    is_def: bool,
) {
    put_ns(set, spans, num, w, dom, dom_max_excl, is_def, false);
}

/// Aligned sibling (MMA tuples, BUG-037): same set membership, span record
/// carries the alignment requirement for the allocator.
#[allow(clippy::too_many_arguments)]
fn put_aligned(
    set: &mut BTreeSet<u8>,
    spans: &mut Vec<RegSpan>,
    num: u8,
    w: usize,
    dom: RegDom,
    dom_max_excl: u32,
    is_def: bool,
    align: u8,
) {
    put_ns(set, spans, num, w, dom, dom_max_excl, is_def, false);
    if let Some(sp) = spans.last_mut() {
        sp.align = align;
    }
}

#[allow(clippy::too_many_arguments)]
fn put_ns(
    set: &mut BTreeSet<u8>,
    spans: &mut Vec<RegSpan>,
    num: u8,
    w: usize,
    dom: RegDom,
    dom_max_excl: u32,
    is_def: bool,
    desc_ns: bool,
) {
    spans.push(RegSpan {
        base: num,
        width: w,
        dom,
        is_def,
        align: 1,
        desc_ns,
    });
    for k in 0..w as u32 {
        let r = num as u32 + k;
        if r < dom_max_excl {
            set.insert(r as u8);
        }
    }
}

/// Record every register occurrence INSIDE one operand as a use
/// (top-level Reg/UReg, Addr/Desc/ConstMem bases and descriptor URs).
fn use_operand(o: &Operand, x: &mut RegXfer, width: usize, ur_addr_wide: bool) {
    match o {
        Operand::Reg { num, .. } => {
            if *num != 255 {
                put(&mut x.ruses, &mut x.spans, *num, width, RegDom::R, 255, false);
            }
        }
        Operand::UReg { num, is_zero, .. } => {
            if !is_zero && *num < 255 {
                put(&mut x.uuses, &mut x.spans, *num, width, RegDom::UR, 255, false);
            }
        }
        Operand::Addr {
            base_reg,
            base_reg_suffix,
            ur_reg,
            ..
        } => {
            if let Some(b) = base_reg {
                if *b != 255 {
                    put(&mut x.ruses, &mut x.spans, *b, suffix_width(base_reg_suffix), RegDom::R, 255, false);
                }
            }
            if let Some(u) = ur_reg {
                if *u < 255 {
                    let uw = if ur_addr_wide && *u < 254 { 2 } else { 1 };
                    put(&mut x.uuses, &mut x.spans, *u, uw, RegDom::UR, 255, false);
                }
            }
        }
        Operand::Desc {
            ur_idx,
            base_reg,
            ..
        } => {
            if *ur_idx < 255 {
                put_ns(
                    &mut x.uuses,
                    &mut x.spans,
                    *ur_idx,
                    1,
                    RegDom::UR,
                    255,
                    false,
                    true, // desc[URx] is the descriptor-table namespace, not an architectural UR
                );
            }
            if let Some(b) = base_reg {
                if *b != 255 {
                    // Q1: desc-form base is a single 32-bit offset register;
                    // the printed .64 is the effective-address width, not a
                    // register pair (table: address_suffix_widths.desc_base).
                    put(&mut x.ruses, &mut x.spans, *b, addr_widths().desc_base, RegDom::R, 255, false);
                }
            }
        }
        Operand::ConstMem {
            base_reg, ur_reg, ..
        } => {
            if let Some(b) = base_reg {
                if *b != 255 {
                    put(&mut x.ruses, &mut x.spans, *b, 1, RegDom::R, 255, false);
                }
            }
            if let Some(u) = ur_reg {
                if *u < 255 {
                    put(&mut x.uuses, &mut x.spans, *u, 1, RegDom::UR, 255, false);
                }
            }
        }
        Operand::Label(s) => {
            if let Some((u, is_pair)) = crate::sync_class::desc_label_ur(s) {
                let w = if is_pair { width.max(2) } else { width };
                put(&mut x.uuses, &mut x.spans, u, w, RegDom::UR, 255, false);
            }
        }
        _ => {}
    }
}

/// Vector register width of tcgen05 `LDTM`/`STTM` from `.x1`/`.x2`/`.x4`/`.x8`/`.x16`/`.x32`/`.x64`/`.x128`.
fn tmem_vec_width(insn: &Instruction) -> usize {
    insn.opcode_full
        .split('.')
        .find_map(|seg| seg.strip_prefix('x').and_then(|d| d.parse::<usize>().ok()))
        .filter(|&w| w > 0)
        .unwrap_or(1)
}

/// Coordinate rank for TMA instructions (`UTMALDG`/`UTMASTG`/`UTMAREDG`/`UTMAPF`).
fn tma_rank(insn: &Instruction) -> usize {
    if insn.opcode_full.contains(".GATHER4") || insn.opcode_full.contains(".SCATTER4") {
        return 5;
    }
    for (m, r) in [(".5D", 5), (".4D", 4), (".3D", 3), (".2D", 2), (".1D", 1)] {
        if insn.opcode_full.contains(m) {
            return r;
        }
    }
    0
}

/// Def the destination operand (position 0) with modifier-derived width.
fn def_operand0(insn: &Instruction, x: &mut RegXfer, w: usize) {
    match insn.operands.first() {
        Some(Operand::Reg { num, .. }) if *num != 255 => {
            put(&mut x.rdefs, &mut x.spans, *num, w, RegDom::R, 255, true)
        }
        Some(Operand::UReg { num, is_zero, .. }) if !is_zero && *num < 255 => {
            put(&mut x.udefs, &mut x.spans, *num, w, RegDom::UR, 255, true)
        }
        _ => {}
    }
}

/// Does this instruction carry any Reg/UReg operand (anywhere)?
fn has_reg_operands(insn: &Instruction) -> bool {
    insn.operands.iter().any(|o| {
        matches!(
            o,
            Operand::Reg { .. } | Operand::UReg { .. } | Operand::Addr { .. } | Operand::Desc { .. }
        ) || matches!(
            o,
            Operand::ConstMem { base_reg: Some(_), .. }
                | Operand::ConstMem { ur_reg: Some(_), .. }
        ) || matches!(o, Operand::Label(s) if crate::sync_class::desc_label_ur(s).is_some())
    })
}

/// Count leading consecutive top-level Reg or UReg operands (dest quads of .256
/// memory forms). .256 loads/stores print TWO 128-bit base registers
/// (LDG.E.*.256 Rhi, Rlo, desc[..] / STG.E.*.256 desc[..], Ra, Rb /
/// LDCU.256 URd0, URd1, c[..], imm): M3.5 census edge-votes DEF on pos1;
/// each leading reg spans half the width.
fn leading_reg_operands(insn: &Instruction) -> usize {
    insn.operands
        .iter()
        .take_while(|o| matches!(o, Operand::Reg { .. } | Operand::UReg { .. }))
        .count()
}

/// Role class of a base opcode from the operand_roles aux section (M3.5 data
/// table). None when the family is not in the table. Exposed for passes
/// that need the measured direction-class without the full transfer sets
/// (POSTFIX-103 v2 stallfix uniform/boundary rules).
pub fn role_class(base_op: &str) -> Option<&'static str> {
    roles_table()
        .base_ops
        .get(base_op)
        .map(|e| e.cls.as_str())
        .or(match base_op {
            // Verified SM120/SM103a/SM121a families absent from older operand_roles snapshots.
            "FHFMA" | "UI2FP" | "UF2I" | "UI2F" | "USHF" | "ULEA" | "UCLEA" | "UVIMNMX"
            | "FSET" | "UFMUL" | "UFFMA" | "UFADD" | "UFSEL" | "USEL" | "UPOPC" | "UFLO"
            | "P2R" | "UP2UR" | "UPRMT" | "VIADD" | "FMNMX3" | "USGXT" | "VIADDMNMX"
            | "BMSK" | "UBMSK" | "UBREV" | "F2IP" | "I2I" | "I2IP" | "IDP" | "MOVM"
            | "QADD4" | "QFMA4" | "QMUL4" | "HMNMX2" | "HSET2" | "VHMNMX" | "VIMNMX3" => {
                Some("alu")
            }
            "IADD" => Some("iadd"),
            "FRND" => Some("frnd"),
            "UIMNMX" => Some("uimnmx"),
            "LEPC" => Some("lepc"),
            "MOV64IUR" => Some("mov64iur"),
            "CS2UR" => Some("cs2r"),
            "FADD2" | "FMUL2" | "FFMA2" => Some("fp32x2"),
            "QMMA" | "OMMA" | "DMMA" => Some("mma"),
            "BMOV" => Some("bmov"),
            "RPCMOV" => Some("rpcmov"),
            "LDL" | "LDGMC" | "SULD" => Some("load"),
            "STL" | "STAS" => Some("store"),
            "LDTM" => Some("ldtm"),
            "STTM" => Some("sttm"),
            "UTMALDG" | "UTMASTG" | "UTMAREDG" | "UTMAPF" => Some("utma"),
            "UTMACCTL" => Some("utmacctl"),
            "UBLKPF" | "UBLKRED" => Some("ublk"),
            "UTCHMMA" | "UTCQMMA" | "UTCIMMA" | "UTCMMA" | "UTCOMMA" => Some("utcmma"),
            "UTCATOMSWS" => Some("urdef_first"),
            "UFSETP" | "USETMAXREG" | "UGETNEXTWORKID" | "UTCBAR" | "UTCCP"
            | "UTMACMDFLUSH" | "UMEMSETS" | "ARRIVES" | "FCHK" | "R2P" | "UR2UP"
            | "UTCSHIFT" | "UPLOP3" => Some("cmp"),
            "DSETP" => Some("f64cmp"),
            "ACQSHMINIT" | "FENCE" | "YIELD" | "UCGABAR" | "BREAK" | "PMTRIG"
            | "UVIRTCOUNT" => Some("none"),
            _ => None,
        })
}

/// The destination slot of an atomic or a `SYNCS` word (BUG-490): the first top-level register
/// operand in FRONT of the memory operand (`uniform_too`: a uniform register counts), or, for a
/// form without a memory operand, the first register operand. The slot is positional: `RZ` /
/// `URZ` in it returns nothing and defines nothing, and it does not pass the role on -- every
/// register behind the memory operand is read (the datum of an atomic, the count of an arrive,
/// the phase of a phase check, the value of an exchange). A word with no register in front of
/// its memory operand (`SYNCS.PHASECHK P0, [..], R2`) has no slot.
fn dest_slot(insn: &Instruction, uniform_too: bool) -> Option<usize> {
    let mem = insn
        .operands
        .iter()
        .position(|o| matches!(o, Operand::Addr { .. } | Operand::Desc { .. }));
    insn.operands[..mem.unwrap_or(insn.operands.len())]
        .iter()
        .position(|o| matches!(o, Operand::Reg { .. }) || (uniform_too && matches!(o, Operand::UReg { .. })))
}

/// Register transfer sets for one instruction. Roles come from
/// the operand_roles aux section (M3.5 data); unknown base opcodes
/// carrying registers stay fail-closed.
pub fn reg_xfer(insn: &Instruction) -> RegXfer {
    let mut x = RegXfer {
        known: true,
        ..Default::default()
    };
    let w = dest_width(insn);
    let op = insn.opcode.as_str();
    let wide = insn.modifiers.iter().any(|m| m == ".WIDE");
    let ur_addr_wide = crate::sync_class::is_global_64b_ur_addr_op(op);
    let use_op = |op_arg: &Operand, x: &mut RegXfer, width: usize| {
        use_operand(op_arg, x, width, ur_addr_wide)
    };

    // R2UR (overrides operand_roles "dest_only"):
    // - 3-op `R2UR Pd, URd, Rs`: defs URd (slot 1), uses Rs (slot 2).
    // - 2-op `R2UR URd, Rs`: defs URd (slot 0), uses Rs (slot 1).
    if op == "R2UR" {
        if matches!(insn.operands.first(), Some(Operand::Pred { .. })) {
            if let Some(Operand::UReg { num, is_zero, .. }) = insn.operands.get(1) {
                if !is_zero && *num < 255 {
                    put(&mut x.udefs, &mut x.spans, *num, 1, RegDom::UR, 255, true);
                }
            }
            for o in insn.operands.iter().skip(2) {
                use_op(o, &mut x, 1);
            }
        } else {
            def_operand0(insn, &mut x, 1);
            for o in insn.operands.iter().skip(1) {
                use_op(o, &mut x, 1);
            }
        }
        return x;
    }

    // Pred-dest forms where operand 0 is Pred/UPred and operand 1 is the register destination:
    // - `LOP3.LUT Pd, Rd, Ra, Rb, Rc, lut, Pin`
    // - `ULOP3.LUT UPd, URd, URa, URb, URc, lut, UPin`
    // - `MATCH.ALL Pd, Rd, Rs`
    if matches!(op, "LOP3" | "MATCH") {
        if let (Some(Operand::Pred { .. }), Some(Operand::Reg { num, .. })) =
            (insn.operands.first(), insn.operands.get(1))
        {
            if *num != 255 {
                put(&mut x.rdefs, &mut x.spans, *num, 1, RegDom::R, 255, true);
            }
            for o in insn.operands.iter().skip(2) {
                use_op(o, &mut x, 1);
            }
            return x;
        }
    }
    if op == "ULOP3" {
        if let (Some(Operand::UPred { .. }), Some(Operand::UReg { num, is_zero, .. })) =
            (insn.operands.first(), insn.operands.get(1))
        {
            if !is_zero && *num < 255 {
                put(&mut x.udefs, &mut x.spans, *num, 1, RegDom::UR, 255, true);
            }
            for o in insn.operands.iter().skip(2) {
                use_op(o, &mut x, 1);
            }
            return x;
        }
    }

    let Some(cls) = role_class(op) else {
        if has_reg_operands(insn) {
            // Unrecognized register-carrying family: fail closed.
            x.known = false;
        }
        // Predicate/imm-only instruction outside the table: nothing to track.
        return x;
    };

    // b9p13 (phase-3 #11): PLOP3 has two domains. The predicate-domain rows
    // (P_P_P_P_P_II_II, class "none") track nothing here; the b9p13 encode
    // row PLOP3_P_P_R_R_R_II_II (R.SIGN sign-inputs, add.sat.s32 family)
    // carries R operands. The roles table is keyed per base op (no per-sig
    // dispatch), so the SIGN shape gets a dedicated branch: every top-level
    // R operand is a USE (the .SIGN source registers; the sum dest appears
    // as its own IADD3 def). Pred dest stays pred-domain (M2 pred-liveness).
    // Evidence note: operand_roles section base_ops.PLOP3.
    // VOTEU: 3-op form `VOTEU.ANY URd, UPd, Ps` writes uniform destination `URd`
    // (2-op form `VOTEU.ALL UPd, Ps` carries no UReg and produces empty reg xfer).
    if op == "VOTEU" {
        let mut ureg_dst_seen = false;
        for o in &insn.operands {
            match o {
                Operand::UReg { num, is_zero, .. } if !ureg_dst_seen => {
                    if !is_zero && *num < 255 {
                        put(&mut x.udefs, &mut x.spans, *num, 1, RegDom::UR, 255, true);
                    }
                    ureg_dst_seen = true;
                }
                _ => use_op(o, &mut x, 1),
            }
        }
        return x;
    }
    if op == "PLOP3" {
        for o in &insn.operands {
            use_op(o, &mut x, 1);
        }
        return x;
    }
    // IMNMX[.S64|.U64]: leading predicate outputs (P0, P1) precede destination GPR Rd;
    // `.64`/`.S64`/`.U64` operate on 64-bit register/UR pairs (exact twin of UIMNMX).
    if op == "IMNMX" {
        let ew = if insn
            .modifiers
            .iter()
            .any(|m| matches!(m.as_str(), ".64" | ".S64" | ".U64"))
        {
            2
        } else {
            1
        };
        let mut dst_done = false;
        for o in &insn.operands {
            match o {
                Operand::Reg { num, .. } if !dst_done => {
                    if *num != 255 {
                        put(&mut x.rdefs, &mut x.spans, *num, ew, RegDom::R, 255, true);
                    }
                    dst_done = true;
                }
                Operand::Reg { .. } | Operand::UReg { .. } => use_op(o, &mut x, ew),
                _ => use_op(o, &mut x, 1),
            }
        }
        return x;
    }
    match cls {
        // Plain ALU / moves (R and UR twins): dest-first, rest read.
        // 64-bit MOV/UMOV/SEL/USEL/UIADD3 carry width-2 source pairs alongside dest width 2.
        "alu" => {
            let src_pair = matches!(op, "MOV" | "UMOV" | "SEL" | "USEL" | "UIADD3")
                && insn.modifiers.iter().any(|m| m == ".64");
            let sw = if src_pair { 2 } else { 1 };
            def_operand0(insn, &mut x, w);
            for o in &insn.operands[1.min(insn.operands.len())..] {
                match o {
                    Operand::Reg { .. } | Operand::UReg { .. } => use_op(o, &mut x, sw),
                    _ => use_op(o, &mut x, 1),
                }
            }
            if wide {
                // 64-bit addend c reads the (c, c+1) pair. Over all grounded
                // WIDE forms the addend is the last NON-PREDICATE operand:
                // [dest,a,b,c], [dest,Pout,a,b,c(,Pin)]. If c is RZ or an
                // immediate, there is no pair read.
                let c = insn
                    .operands
                    .iter()
                    .skip(1)
                    .rev()
                    .find(|o| !matches!(o, Operand::Pred { .. } | Operand::UPred { .. }));
                match c {
                    Some(Operand::Reg { num, .. }) if *num != 255 => {
                        put(&mut x.ruses, &mut x.spans, *num, 2, RegDom::R, 255, false);
                    }
                    Some(Operand::UReg { num, is_zero, .. }) if !is_zero && *num < 255 => {
                        put(&mut x.uuses, &mut x.spans, *num, 2, RegDom::UR, 255, false);
                    }
                    _ => {}
                }
            }
        }
        // MOV64IUR Rd, imm64: 64-bit immediate move into GPR pair Rd:Rd+1, no reg uses.
        "mov64iur" => {
            def_operand0(insn, &mut x, 2);
        }
        // Packed FP32x2 ALU (`FADD2`, `FMUL2`, `FFMA2`): dest is always a 64-bit pair Rd:Rd+1;
        // each source Reg/UReg is width 2 unless carrying a scalar `.F32` broadcast selector.
        "fp32x2" => {
            def_operand0(insn, &mut x, 2);
            for (idx, o) in insn.operands.iter().enumerate().skip(1) {
                let sw = if crate::sync_class::fp32x2_operand_is_pair(insn, idx) {
                    2
                } else {
                    1
                };
                match o {
                    Operand::Reg { .. } | Operand::UReg { .. } => use_op(o, &mut x, sw),
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // BMOV:
        // - `BMOV.64 <lbl/ATEXIT_PC>, URa`: reads 64-bit uniform pair URa:URa+1
        // - `BMOV.32 B0, Rs` (`BMOV_B_R`): reads 32-bit GPR Rs
        // - `BMOV.32 Rd, B0` / `BMOV.32 Rd, imm` (`BMOV_R_B`, `BMOV.32_R_II`): writes 32-bit GPR Rd
        "bmov" => {
            let bw = if insn.modifiers.iter().any(|m| m == ".64") {
                2
            } else {
                1
            };
            if matches!(
                insn.operands.first(),
                Some(Operand::Reg { .. } | Operand::UReg { .. })
            ) {
                def_operand0(insn, &mut x, bw);
                for o in insn.operands.iter().skip(1) {
                    match o {
                        Operand::Reg { .. } | Operand::UReg { .. } => use_op(o, &mut x, bw),
                        _ => use_op(o, &mut x, 1),
                    }
                }
            } else {
                for o in &insn.operands {
                    match o {
                        Operand::Reg { .. } | Operand::UReg { .. } => use_op(o, &mut x, bw),
                        _ => use_op(o, &mut x, 1),
                    }
                }
            }
        }
        // RPCMOV:
        // - `RPCMOV.32 Rd, Rpc.LO` (`RPCMOV_R_II`): writes GPR Rd
        // - `RPCMOV.32 Rpc.LO, Rs` (`RPCMOV_II_R`): reads GPR Rs
        "rpcmov" => {
            if matches!(insn.operands.first(), Some(Operand::Reg { .. })) {
                def_operand0(insn, &mut x, 1);
                for o in insn.operands.iter().skip(1) {
                    use_op(o, &mut x, 1);
                }
            } else {
                for o in &insn.operands {
                    use_op(o, &mut x, 1);
                }
            }
        }
        // tcgen05 LDTM.xN:
        // - 1-dest `LDTM[.16dp256bit][.xN] Rd, tmem[UR]`: writes Rd..Rd+N-1, reads tmem[UR].
        // - 2-dest `LDTM.F32.*.STAT.xN Rd_stat, Rd_vec, tmem[UR]`: writes scalar Rd_stat (width 1)
        //   and vector Rd_vec..Rd_vec+N-1 (width N), reads tmem[UR].
        "ldtm" => {
            let lw = tmem_vec_width(insn);
            let two_dest = matches!(insn.operands.first(), Some(Operand::Reg { .. }))
                && matches!(insn.operands.get(1), Some(Operand::Reg { .. }));
            if two_dest {
                def_operand0(insn, &mut x, 1);
                if let Some(Operand::Reg { num, .. }) = insn.operands.get(1) {
                    if *num != 255 {
                        put(&mut x.rdefs, &mut x.spans, *num, lw, RegDom::R, 255, true);
                    }
                }
                for o in &insn.operands[2.min(insn.operands.len())..] {
                    use_op(o, &mut x, 1);
                }
            } else {
                def_operand0(insn, &mut x, lw);
                for o in &insn.operands[1.min(insn.operands.len())..] {
                    use_op(o, &mut x, 1);
                }
            }
        }
        // tcgen05 STTM.xN `STTM[.16dp...][.xN] tmem[UR], Rm`: reads tmem[UR] and Rm..Rm+N-1.
        "sttm" => {
            let sw = tmem_vec_width(insn);
            for o in &insn.operands {
                match o {
                    Operand::Reg { .. } => use_op(o, &mut x, sw),
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // TMA async tensor ops (`UTMALDG`, `UTMASTG`, `UTMAREDG`, `UTMAPF`): no register defs;
        // addr 0 reads smem (+mbar for UTMALDG) + rank coords; addr 1 reads 64-bit tmap pair.
        "utma" => {
            let rank = tma_rank(insn);
            let mut addr_ord = 0usize;
            for o in &insn.operands {
                match o {
                    Operand::Addr {
                        base_reg,
                        base_reg_suffix,
                        ur_reg,
                        ..
                    } => {
                        if let Some(b) = base_reg {
                            if *b != 255 {
                                put(
                                    &mut x.ruses,
                                    &mut x.spans,
                                    *b,
                                    suffix_width(base_reg_suffix),
                                    RegDom::R,
                                    255,
                                    false,
                                );
                            }
                        }
                        if let Some(u) = ur_reg {
                            if *u < 255 {
                                let uw = if addr_ord == 0 {
                                    match op {
                                        "UTMALDG" => 2 + rank,
                                        "UTMAPF" => rank.max(1),
                                        _ => 1 + rank,
                                    }
                                } else if addr_ord == 1 {
                                    2
                                } else {
                                    1
                                };
                                put(&mut x.uuses, &mut x.spans, *u, uw, RegDom::UR, 255, false);
                            }
                        }
                        addr_ord += 1;
                    }
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // UTMACCTL: reads 64-bit tensor-map descriptor pointer pair `[URn]` -> URn:URn+1.
        "utmacctl" => {
            for o in &insn.operands {
                match o {
                    Operand::Addr {
                        base_reg,
                        base_reg_suffix,
                        ur_reg,
                        ..
                    } => {
                        if let Some(b) = base_reg {
                            if *b != 255 {
                                put(
                                    &mut x.ruses,
                                    &mut x.spans,
                                    *b,
                                    suffix_width(base_reg_suffix),
                                    RegDom::R,
                                    255,
                                    false,
                                );
                            }
                        }
                        if let Some(u) = ur_reg {
                            if *u < 255 {
                                put(&mut x.uuses, &mut x.spans, *u, 2, RegDom::UR, 255, false);
                            }
                        }
                    }
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // Bulk prefetch / reduction (`UBLKPF`, `UBLKRED`): no register defs; 64-bit UR address pairs.
        "ublk" => {
            let src_is_global =
                insn.opcode_full.contains(".S.G") || insn.opcode_full.contains(".G.G");
            let mut addr_ord = 0usize;
            for o in &insn.operands {
                match o {
                    Operand::Addr {
                        base_reg,
                        base_reg_suffix,
                        ur_reg,
                        ..
                    } => {
                        if let Some(b) = base_reg {
                            if *b != 255 {
                                put(
                                    &mut x.ruses,
                                    &mut x.spans,
                                    *b,
                                    suffix_width(base_reg_suffix),
                                    RegDom::R,
                                    255,
                                    false,
                                );
                            }
                        }
                        if let Some(u) = ur_reg {
                            if *u < 255 {
                                let uw = if addr_ord == 0
                                    || (op == "UBLKRED" && addr_ord == 1 && src_is_global)
                                {
                                    2
                                } else {
                                    1
                                };
                                put(&mut x.uuses, &mut x.spans, *u, uw, RegDom::UR, 255, false);
                            }
                        }
                        addr_ord += 1;
                    }
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // tcgen05 async UMMA (`UTCHMMA`, `UTCQMMA`, `UTCIMMA`, `UTCMMA`, `UTCOMMA`):
        // no register defs; reads gdesc[UR] pairs, idesc[UR], tmem[UR] (plus SFA/SFB pair at op 5).
        "utcmma" => {
            for (op_idx, o) in insn.operands.iter().enumerate() {
                match o {
                    Operand::Label(s) => {
                        if let Some((u, is_pair)) = crate::sync_class::desc_label_ur(s) {
                            let sf_tmem_pair = op_idx == 5
                                && insn.operands.len() >= 7
                                && s.starts_with("tmem[UR");
                            let uw = if is_pair || sf_tmem_pair { 2 } else { 1 };
                            put(&mut x.uuses, &mut x.spans, u, uw, RegDom::UR, 255, false);
                        }
                    }
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // SM120 IADD / IADD.64: `.64` operates on 64-bit register/UR pairs for dest AND sources.
        "iadd" => {
            let is64 = insn.modifiers.iter().any(|m| m == ".64");
            let ew = if is64 { 2 } else { 1 };
            def_operand0(insn, &mut x, ew);
            for o in &insn.operands[1.min(insn.operands.len())..] {
                match o {
                    Operand::Reg { .. } | Operand::UReg { .. } => use_op(o, &mut x, ew),
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // FRND: `.F64` operates on 64-bit pairs, otherwise 32-bit singles.
        "frnd" => {
            let ew = if insn.modifiers.iter().any(|m| m == ".F64") { 2 } else { 1 };
            def_operand0(insn, &mut x, ew);
            for o in &insn.operands[1.min(insn.operands.len())..] {
                match o {
                    Operand::Reg { .. } | Operand::UReg { .. } => use_op(o, &mut x, ew),
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // UIMNMX[.S64|.U64]: leading predicate outputs may precede destination UReg.
        "uimnmx" => {
            let ew = if insn.modifiers.iter().any(|m| matches!(m.as_str(), ".64" | ".S64" | ".U64")) {
                2
            } else {
                1
            };
            let mut dst_done = false;
            for o in &insn.operands {
                match o {
                    Operand::UReg { num, is_zero, .. } if !dst_done => {
                        if !is_zero && *num < 255 {
                            put(&mut x.udefs, &mut x.spans, *num, ew, RegDom::UR, 255, true);
                        }
                        dst_done = true;
                    }
                    Operand::UReg { .. } | Operand::Reg { .. } => use_op(o, &mut x, ew),
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // LEPC Rd, offset: writes 64-bit PC pair (Rd, Rd+1).
        "lepc" => {
            def_operand0(insn, &mut x, 2);
        }
        // DSETP: FP64 compare reading 64-bit GPR pairs, predicate dest only.
        "f64cmp" => {
            for o in &insn.operands {
                match o {
                    Operand::Reg { .. } | Operand::UReg { .. } => use_op(o, &mut x, 2),
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // Loads: dest width from typed/size modifier; address operands read.
        // - `LDG_P_R_*`: leading Pred at op 0, register destination at op 1.
        // - `.256` two-reg shape: two half-width dest quads (see
        //   leading_reg_operands; census-verified, fixes the M3 hand rule).
        "load" => {
            let lw = mem_typed_width(insn);
            let nlead = leading_reg_operands(insn);
            if matches!(insn.operands.first(), Some(Operand::Pred { .. }))
                && matches!(insn.operands.get(1), Some(Operand::Reg { .. }))
            {
                if let Some(Operand::Reg { num, .. }) = insn.operands.get(1) {
                    if *num != 255 {
                        put(&mut x.rdefs, &mut x.spans, *num, lw, RegDom::R, 255, true);
                    }
                }
                for o in &insn.operands[2.min(insn.operands.len())..] {
                    use_op(o, &mut x, 1);
                }
            } else if lw == 8 && nlead >= 2 {
                def_operand0(insn, &mut x, 4);
                match insn.operands.get(1) {
                    Some(Operand::Reg { num, .. }) if *num != 255 => {
                        put(&mut x.rdefs, &mut x.spans, *num, 4, RegDom::R, 255, true);
                    }
                    Some(Operand::UReg { num, is_zero, .. }) if !is_zero && *num < 255 => {
                        put(&mut x.udefs, &mut x.spans, *num, 4, RegDom::UR, 255, true);
                    }
                    _ => {}
                }
                for o in &insn.operands[2.min(insn.operands.len())..] {
                    use_op(o, &mut x, 1);
                }
            } else {
                def_operand0(insn, &mut x, lw);
                for o in &insn.operands[1.min(insn.operands.len())..] {
                    use_op(o, &mut x, 1);
                }
            }
        }
        // Stores / reductions (no return): no register def; every operand
        // read. Top-level data registers expand by the typed access width, split
        // per printed data register for the .256 two-reg shape.
        "store" => {
            let tw = mem_typed_width(insn);
            let ndata = insn
                .operands
                .iter()
                .filter(|o| matches!(o, Operand::Reg { .. }))
                .count();
            let dw = if tw == 8 && ndata == 2 { 4 } else { tw };
            for o in &insn.operands {
                match o {
                    Operand::Reg { .. } => use_op(o, &mut x, dw),
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // Global atomics (sig P_R_dARI_R): the register in the destination
        // slot (`dest_slot`: behind the predicate output, in front of the
        // memory operand) is the old-value destination (4 regs for .128/.F32x4/
        // .F16x8/.BF16x8; minimum 2 regs preserving the R0b return-pair convention
        // pinned by tests/reg_liveness.rs & tests/bug490_zero_destination_slot.rs;
        // SM120 32-bit narrowing happens in ra_target.rs), and data operands use
        // exact `mem_typed_width(insn)` (1/2/4). BUG-490: `RZ` in the slot defines nothing.
        "atomg" => {
            let tw = mem_typed_width(insn);
            let dst_w = tw.max(2);
            let slot = dest_slot(insn, false);
            for (i, o) in insn.operands.iter().enumerate() {
                match o {
                    Operand::Reg { num, .. } if Some(i) == slot => {
                        if *num != 255 {
                            put(&mut x.rdefs, &mut x.spans, *num, dst_w, RegDom::R, 255, true);
                        }
                    }
                    Operand::Reg { .. } => use_op(o, &mut x, tw),
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // Compares: no register def, all register operands read.
        // 64-bit ISETP.{S64,U64} / UISETP.{S64,U64} read width-2 register/UR pairs.
        "cmp" => {
            let cw = if matches!(op, "ISETP" | "UISETP")
                && insn
                    .modifiers
                    .iter()
                    .any(|m| matches!(m.as_str(), ".S64" | ".U64" | ".64"))
            {
                2
            } else {
                1
            };
            for o in &insn.operands {
                match o {
                    Operand::Reg { .. } | Operand::UReg { .. } => use_op(o, &mut x, cw),
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // Shuffle (sig P_R_R_..): destination is the first REGISTER operand
        // (token 0 may be the predicate output), remaining registers read.
        "shfl" => {
            // (BUG-490: positional -- a shuffle into `RZ` defines nothing and
            // its sources stay sources.)
            let mut first_reg_seen = false;
            for o in &insn.operands {
                match o {
                    Operand::Reg { num, .. } if !first_reg_seen => {
                        if *num != 255 {
                            put(&mut x.rdefs, &mut x.spans, *num, 1, RegDom::R, 255, true);
                        }
                        first_reg_seen = true;
                    }
                    _ => {
                        if first_reg_seen || matches!(o, Operand::Addr { .. } | Operand::Desc { .. }) {
                            use_op(o, &mut x, 1);
                        }
                    }
                }
            }
        }
        // Branches / dispatch: no defs; UR operands read.
        "branch" => {
            for o in &insn.operands {
                use_op(o, &mut x, 1);
            }
        }
        // 64-bit FP ALU (DADD/DMUL/DFMA, BUG-118): the
        // destination is a register PAIR and every Reg/UReg source reads a
        // pair (vendor anchors: ptxas 13.3 sm_103a pd64/p17_f64 nvcc
        // cubins, "DADD R8, R4, R8" / "DFMA R4, R2, UR4, R4", 2026-08-24).
        "f64alu" => {
            def_operand0(insn, &mut x, 2);
            for o in &insn.operands[1.min(insn.operands.len())..] {
                match o {
                    Operand::Reg { .. } | Operand::UReg { .. } => use_op(o, &mut x, 2),
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // Float/int converts around 64-bit types (BUG-118 + SM120 .U64/.S64):
        // scans data-type modifiers in order, skipping leading `.FTZ`/rounding mods.
        "fcvt" => {
            let (wd, ws) = fcvt_widths(insn);
            def_operand0(insn, &mut x, wd);
            for o in &insn.operands[1.min(insn.operands.len())..] {
                match o {
                    Operand::Reg { .. } | Operand::UReg { .. } => use_op(o, &mut x, ws),
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // Atomics with register return (ATOM/ATOMS, BUG-118):
        // the register in the destination slot (`dest_slot`: in front of the
        // memory operand) is the destination (access width from `mem_typed_width`);
        // every later register is a use at the same typed width. BUG-490: `RZ`
        // in the slot defines nothing.
        "atom" => {
            let tw = mem_typed_width(insn);
            let slot = dest_slot(insn, false);
            for (i, o) in insn.operands.iter().enumerate() {
                match o {
                    Operand::Reg { num, .. } if Some(i) == slot => {
                        if *num != 255 {
                            put(&mut x.rdefs, &mut x.spans, *num, tw, RegDom::R, 255, true);
                        }
                    }
                    Operand::Reg { .. } => use_op(o, &mut x, tw),
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // Uniform-result warp ops (ELECT/REDUX/CREDUX, BUG-118 gate
        // landing): the first non-zero UREG operand is the destination
        // (UR79 vendor scratch), remaining tracked operands are uses
        // (anchors: "ELECT P0, UR79, PT" / "REDUX.SUM UR79, R6", b9 p08/p10).
        // (BUG-490: positional -- `URZ` in the slot defines nothing and a
        // uniform register behind it stays a use.)
        "urdef_first" => {
            let mut ureg_dst_seen = false;
            for o in &insn.operands {
                match o {
                    Operand::UReg { num, is_zero, .. } if !ureg_dst_seen => {
                        if !is_zero && *num < 255 {
                            put(&mut x.udefs, &mut x.spans, *num, 1, RegDom::UR, 255, true);
                        }
                        ureg_dst_seen = true;
                    }
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // SYNCS-family (BUG-118 + BUG-490): the destination slot (`dest_slot`) sits
        // in front of the memory operand; `RZ` / `URZ` defines nothing.
        // `SYNCS.EXCH.64 URd, [URa], URs`: `.64` expands `URd` and `URs` to 64-bit
        // pairs while keeping `[URa]` smem address at width 1.
        "syncs" => {
            let sw = if insn.modifiers.iter().any(|m| m == ".64") {
                2
            } else {
                1
            };
            let slot = dest_slot(insn, true);
            for (i, o) in insn.operands.iter().enumerate() {
                match o {
                    Operand::Reg { num, .. } if Some(i) == slot => {
                        if *num != 255 {
                            put(&mut x.rdefs, &mut x.spans, *num, sw, RegDom::R, 255, true);
                        }
                    }
                    Operand::UReg { num, is_zero, .. } if Some(i) == slot => {
                        if !is_zero && *num < 255 {
                            put(&mut x.udefs, &mut x.spans, *num, sw, RegDom::UR, 255, true);
                        }
                    }
                    Operand::Reg { .. } | Operand::UReg { .. } => use_op(o, &mut x, sw),
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // LDSM writes `ldsm_stsm_width(insn)` consecutive GPRs (`LDSM.8.MT1616.2` = 4,
        // `LDSM.16.M88.4` = 4, `LDSM.16.M88.2` = 2, `LDSM.16.M88` = 1).
        "ldsm" => {
            let w = crate::scheduling_pass::ldsm_stsm_width(insn) as usize;
            def_operand0(insn, &mut x, w);
            for o in &insn.operands[1.min(insn.operands.len())..] {
                use_op(o, &mut x, 1);
            }
        }
        // stmatrix (mirror of ldsm): no register def; data source spans `ldsm_stsm_width(insn)`.
        "stsm" => {
            let w = crate::scheduling_pass::ldsm_stsm_width(insn) as usize;
            for o in &insn.operands {
                match o {
                    Operand::Reg { .. } => use_op(o, &mut x, w),
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        "mma" => {
            // Warp-cooperative MMA tuple spans & BUG-037 alignment:
            //   - `HMMA.16816`: D=4(%4), A=4(%4), B=2(%2) [or 4 if .SP], C=4(%4), meta=1
            //   - `HMMA.1688.F32.TF32`: D=4(%4), A=4(%4), B=2(%2), C=4(%4)
            //   - `HMMA.1688` (FP16/BF16): D=4(%4), A=2(%2), B=1(%1), C=4(%4)
            //   - `DMMA.8x8x4` (FP64): D=4(%4), A=2(%2), B=2(%2), C=4(%4)
            //   - `QMMA`/`OMMA`: D=4(%4) [2(%2) for .F16], A=4(%4), B=2(%2) [4(%4) for .SP/.168128],
            //     C=D, SFA/SFB/meta (`reg_ord >= 4`) = 1, scalar `UR` = 1
            //   - `IMMA`: D=4(%4), A=4(%4), B=4(%2), C=4(%4), meta=1
            const MMA_ALIGN: [u8; 4] = [4, 4, 2, 4];
            let has_mod = |m: &str| insn.modifiers.iter().any(|x| x == m);
            let is_hmma_1688 = op == "HMMA" && has_mod(".1688");
            let is_tf32 = has_mod(".TF32");
            let is_sp = has_mod(".SP");
            let is_f16_acc = matches!(op, "QMMA" | "OMMA") && has_mod(".F16") && !has_mod(".F32");
            let mut reg_ord = 0usize;
            for o in &insn.operands {
                match o {
                    Operand::Reg { num, .. } => {
                        let ord = reg_ord;
                        reg_ord += 1;
                        if *num == 255 {
                            continue;
                        }
                        let is_dest = ord == 0;
                        let set = if is_dest { &mut x.rdefs } else { &mut x.ruses };
                        let (bw, eff_align) = if ord >= 4 {
                            // Scale-factor registers (SFA/SFB on QMMA.SF/OMMA.SF) or sparse metadata.
                            (1, 1)
                        } else if op == "DMMA" {
                            match ord {
                                1 | 2 => (2, 2),
                                _ => (4, 4),
                            }
                        } else if matches!(op, "QMMA" | "OMMA") {
                            let dc_w = if is_f16_acc { 2 } else { 4 };
                            let dc_a = if is_f16_acc { 2 } else { 4 };
                            match ord {
                                0 | 3 => (dc_w, dc_a),
                                1 => (4, 4),
                                2 => {
                                    if is_sp || has_mod(".168128") {
                                        (4, 4)
                                    } else {
                                        (2, 2)
                                    }
                                }
                                _ => (1, 1),
                            }
                        } else if (op == "HMMA" && has_mod(".16816") && !is_sp && ord == 2)
                            || (is_hmma_1688 && ((is_tf32 && ord == 2) || (!is_tf32 && ord == 1)))
                        {
                            (2, 2)
                        } else if is_hmma_1688 && !is_tf32 && ord == 2 {
                            (1, 1)
                        } else {
                            (4, MMA_ALIGN.get(ord).copied().unwrap_or(4))
                        };
                        put_aligned(set, &mut x.spans, *num, bw, RegDom::R, 255, is_dest, eff_align);
                    }
                    Operand::UReg { num, is_zero, .. } if !is_zero && *num < 255 => {
                        // Scalar metadata/scale-factor selector UR on QMMA.SF / OMMA.SF is width 1.
                        put(&mut x.uuses, &mut x.spans, *num, 1, RegDom::UR, 255, false);
                    }
                    _ => use_op(o, &mut x, 1),
                }
            }
        }
        // System-register reads / uniform moves: dest-only.
        "dest_only" => {
            def_operand0(insn, &mut x, 1);
        }
        // CS2R (BUG-118): the hardware writes the whole even PAIR even though
        // only the low register prints (vendor anchor: ptxas 13.3 sm_103a
        // gt.ptx probe 2026-08-24 -- "CS2R R4, SR_GLOBALTIMERLO; STG.E.64
        // [..], R4"). BUG-491: the pair is a property of the FORM, not of the
        // register's name -- every `CS2R` without `.32` writes it (`CS2R R8,
        // SRZ` zeroes R8 and R9 on silicon; 22 116 `CS2R Rn, SRZ` in the
        // sm_120 census, every one on an even register). Until 2026-11-11 the
        // pair was given for an `SR_*LO` name only. `CS2R.32` keeps the
        // single-register def.
        "cs2r" => {
            let pair = !insn.modifiers.iter().any(|m| m == ".32");
            def_operand0(insn, &mut x, if pair { 2 } else { 1 });
        }
        // Predicate-only or operand-free: known, empty reg xfer.
        "none" => {}
        other => {
            // Corrupt table entry: fail closed rather than guess.
            if has_reg_operands(insn) {
                x.known = false;
            }
            debug_assert!(false, "unknown operand-role class {other}");
        }
    }
    apply_desc_addr_pair_align(insn, &mut x.spans);
    x
}

/// BUG-076/078 silicon alignment: desc-form 64-bit address operands
/// (desc[URm][Rn.64]) of stores/atomics require an EVEN pair base on
/// sm_103a (encoder guards fail-closed scoped-103; see encoder.rs).
/// Split of concern: span WIDTH stays 1 here (Q1 corpus semantics: the
/// producer dataflow covers the low half only) while the ALIGN mark on
/// the base span tells full-RA to place the base on an even boundary and
/// reserve base+1 atomically (ra_full build_groups union) -- even bases
/// are legal on every arch, so this stops full-RA from *planning* a
/// rename the assembler would reject (surfaced 2026-08-22 by G15a2 after
/// the pin advanced past the guards: m9a_im_ix planned desc[UR0][R7.64]).
/// Exemptions mirror the guard exactly: ELL2/EFL2 mod classes render
/// [Rn.U32+URm] (no register pair). LDG desc pairs stay unconstrained on
/// purpose: odd-base ENL2-load is 066-kand flaky, asm does not reject.
fn apply_desc_addr_pair_align(insn: &Instruction, spans: &mut [RegSpan]) {
    // Guards mirrored 1:1 (encoder.rs): BUG-076 covers STG with ELL2/EFL2
    // exempt; BUG-078 covers ATOMG/REDG with .EL exempt (single-offset desc
    // mode [Rn.U32+URm], no register pair in the word at all). ATOM/ATOMS/
    // RED and all LDG carry no encoder guard -> no allocator constraint
    // either (066-kand flaky-park documented in the guards).
    let covered = match insn.opcode.as_str() {
        "STG" => !insn
            .modifiers
            .iter()
            .any(|m| matches!(m.strip_prefix('.').unwrap_or(m), "ELL2" | "EFL2")),
        "ATOMG" | "REDG" => !insn
            .modifiers
            .iter()
            .any(|m| m.strip_prefix('.').unwrap_or(m) == "EL"),
        _ => false,
    };
    if !covered {
        return;
    }
    for op in &insn.operands {
        if let Operand::Desc {
            base_reg: Some(r),
            base_reg_suffix: Some(sfx),
            ..
        } = op
        {
            if sfx == "64" {
                for sp in spans.iter_mut() {
                    if sp.dom == RegDom::R && sp.base == *r && !sp.desc_ns {
                        sp.align = sp.align.max(2);
                    }
                }
            }
        }
    }
}

/// Per-instruction register liveness record.
#[derive(Debug, Clone)]
pub struct InsRegLive {
    pub addr: u32,
    pub opcode_full: String,
    pub raw_text: String,
    pub succ: Vec<usize>,
    pub rdefs: BTreeSet<u8>,
    pub ruses: BTreeSet<u8>,
    pub udefs: BTreeSet<u8>,
    pub uuses: BTreeSet<u8>,
    pub rlive_in: BTreeSet<u8>,
    pub rlive_out: BTreeSet<u8>,
    pub ulive_in: BTreeSet<u8>,
    pub known: bool,
}

pub fn liveness(insns: &[Instruction]) -> Vec<InsRegLive> {
    let n = insns.len();
    let xfer: Vec<RegXfer> = insns.iter().map(reg_xfer).collect();
    let succ: Vec<Vec<usize>> = (0..n).map(|i| cfg_successors(insns, i)).collect();
    let (rin, rout) = backward_liveness(
        &succ,
        &xfer.iter().map(|x| x.rdefs.clone()).collect::<Vec<_>>(),
        &xfer.iter().map(|x| x.ruses.clone()).collect::<Vec<_>>(),
    );
    let (uin, _uout) = backward_liveness(
        &succ,
        &xfer.iter().map(|x| x.udefs.clone()).collect::<Vec<_>>(),
        &xfer.iter().map(|x| x.uuses.clone()).collect::<Vec<_>>(),
    );
    insns
        .iter()
        .enumerate()
        .map(|(i, ins)| InsRegLive {
            addr: ins.addr,
            opcode_full: ins.opcode_full.clone(),
            raw_text: ins.raw_text.clone(),
            succ: succ[i].clone(),
            rdefs: xfer[i].rdefs.clone(),
            ruses: xfer[i].ruses.clone(),
            udefs: xfer[i].udefs.clone(),
            uuses: xfer[i].uuses.clone(),
            rlive_in: rin[i].clone(),
            rlive_out: rout[i].clone(),
            ulive_in: uin[i].clone(),
            known: xfer[i].known,
        })
        .collect()
}

pub struct KernelRegLiveness {
    pub name: String,
    pub ins: Vec<InsRegLive>,
    pub unknown_ops: Vec<String>,
}

pub fn liveness_file(text: &str) -> anyhow::Result<Vec<KernelRegLiveness>> {
    let file = crate::sass_file::parse_sass_file_str_strict(text)?;
    let mut out = Vec::new();
    for k in &file.kernels {
        let ins = liveness(&k.instructions);
        let unk: Vec<String> = ins
            .iter()
            .filter(|r| !r.known)
            .map(|r| format!("{} @0x{:x}", r.opcode_full, r.addr))
            .collect();
        out.push(KernelRegLiveness {
            name: k.name.clone(),
            ins,
            unknown_ops: unk,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_sass;

    #[test]
    fn hmma_1688_tf32_and_fp16_operand_widths() {
        // HMMA.1688.F32.TF32: D=4 (R92..95), A=4 (R68..71), B=2 (R78..79 — NOT R80..81!), C=RZ
        let tf32 = parse_sass("HMMA.1688.F32.TF32 R92, R68, R78, RZ", 0x10).unwrap();
        let xf = reg_xfer(&tf32);
        assert!(xf.rdefs.contains(&92) && xf.rdefs.contains(&95));
        assert!(xf.ruses.contains(&68) && xf.ruses.contains(&71));
        assert!(xf.ruses.contains(&78) && xf.ruses.contains(&79));
        assert!(
            !xf.ruses.contains(&80) && !xf.ruses.contains(&81),
            "HMMA.1688.F32.TF32 B fragment must be 2 regs (R78..R79), got {:?}",
            xf.ruses
        );

        // HMMA.1688.F32 (FP16/BF16): D=4, A=2 (R20..21), B=1 (R7 only!), C=4 (R24..27)
        let fp16 = parse_sass("HMMA.1688.F32 R24, R20, R7, R24", 0x20).unwrap();
        let xf16 = reg_xfer(&fp16);
        assert!(xf16.ruses.contains(&20) && xf16.ruses.contains(&21));
        assert!(!xf16.ruses.contains(&22));
        assert!(xf16.ruses.contains(&7) && !xf16.ruses.contains(&8));
    }
}
