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
fn use_operand(o: &Operand, x: &mut RegXfer, width: usize) {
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
                    put(&mut x.uuses, &mut x.spans, *u, 1, RegDom::UR, 255, false);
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

/// Count leading consecutive top-level Reg operands (dest quads of .256
/// memory forms). .256 loads/stores print TWO 128-bit base registers
/// (LDG.E.*.256 Rhi, Rlo, desc[..] / STG.E.*.256 desc[..], Ra, Rb): M3.5
/// census edge-votes DEF on pos1; each leading reg spans half the width.
fn leading_reg_operands(insn: &Instruction) -> usize {
    insn.operands
        .iter()
        .take_while(|o| matches!(o, Operand::Reg { .. }))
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
            // Verified SM120/SM103a families absent from older operand_roles snapshots.
            "FHFMA" | "UI2FP" | "UF2I" | "UI2F" | "USHF" | "ULEA" | "UVIMNMX" | "FSET"
            | "UFMUL" | "UFFMA" | "UFADD" | "UFSEL" | "USEL" | "UPOPC" | "UFLO" | "P2R"
            |             "UPRMT" | "VIADD" | "FMNMX3" | "USGXT" | "VIADDMNMX" => Some("alu"),
            "IADD" => Some("iadd"),
            "FRND" => Some("frnd"),
            "UIMNMX" => Some("uimnmx"),
            "LEPC" => Some("lepc"),
            "LDL" => Some("load"),
            "STL" | "STAS" => Some("store"),
            "LDTM" => Some("ldtm"),
            "STTM" => Some("sttm"),
            "UTMALDG" | "UTMASTG" | "UTMAREDG" | "UTMAPF" => Some("utma"),
            "UTMACCTL" => Some("utmacctl"),
            "UBLKPF" | "UBLKRED" => Some("ublk"),
            "UTCHMMA" | "UTCQMMA" | "UTCIMMA" | "UTCMMA" | "UTCOMMA" => Some("utcmma"),
            "UTCATOMSWS" => Some("urdef_first"),
            "UFSETP" | "USETMAXREG" | "UGETNEXTWORKID" | "UTCBAR" | "UTCCP"
            | "UTMACMDFLUSH" | "UMEMSETS" | "ARRIVES" => Some("cmp"),
            "DSETP" => Some("f64cmp"),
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
                _ => use_operand(o, &mut x, 1),
            }
        }
        return x;
    }
    if op == "PLOP3" {
        for o in &insn.operands {
            use_operand(o, &mut x, 1);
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
                Operand::Reg { .. } | Operand::UReg { .. } => use_operand(o, &mut x, ew),
                _ => use_operand(o, &mut x, 1),
            }
        }
        return x;
    }
    match cls {
        // Plain ALU / moves (R and UR twins): dest-first, rest read.
        "alu" => {
            def_operand0(insn, &mut x, w);
            for o in &insn.operands[1.min(insn.operands.len())..] {
                use_operand(o, &mut x, 1);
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
                    use_operand(o, &mut x, 1);
                }
            } else {
                def_operand0(insn, &mut x, lw);
                for o in &insn.operands[1.min(insn.operands.len())..] {
                    use_operand(o, &mut x, 1);
                }
            }
        }
        // tcgen05 STTM.xN `STTM[.16dp...][.xN] tmem[UR], Rm`: reads tmem[UR] and Rm..Rm+N-1.
        "sttm" => {
            let sw = tmem_vec_width(insn);
            for o in &insn.operands {
                match o {
                    Operand::Reg { .. } => use_operand(o, &mut x, sw),
                    _ => use_operand(o, &mut x, 1),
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
                    _ => use_operand(o, &mut x, 1),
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
                    _ => use_operand(o, &mut x, 1),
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
                    _ => use_operand(o, &mut x, 1),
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
                    _ => use_operand(o, &mut x, 1),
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
                    Operand::Reg { .. } | Operand::UReg { .. } => use_operand(o, &mut x, ew),
                    _ => use_operand(o, &mut x, 1),
                }
            }
        }
        // FRND: `.F64` operates on 64-bit pairs, otherwise 32-bit singles.
        "frnd" => {
            let ew = if insn.modifiers.iter().any(|m| m == ".F64") { 2 } else { 1 };
            def_operand0(insn, &mut x, ew);
            for o in &insn.operands[1.min(insn.operands.len())..] {
                match o {
                    Operand::Reg { .. } | Operand::UReg { .. } => use_operand(o, &mut x, ew),
                    _ => use_operand(o, &mut x, 1),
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
                    Operand::UReg { .. } | Operand::Reg { .. } => use_operand(o, &mut x, ew),
                    _ => use_operand(o, &mut x, 1),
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
                    Operand::Reg { .. } | Operand::UReg { .. } => use_operand(o, &mut x, 2),
                    _ => use_operand(o, &mut x, 1),
                }
            }
        }
        // Loads: dest width from modifier; address operands read.
        // .256 two-reg shape: two half-width dest quads (see
        // leading_reg_operands; census-verified, fixes the M3 hand rule).
        "load" => {
            let nlead = leading_reg_operands(insn);
            if w == 8 && nlead == 2 {
                def_operand0(insn, &mut x, 4);
                if let Some(Operand::Reg { num, .. }) = insn.operands.get(1) {
                    if *num != 255 {
                        put(&mut x.rdefs, &mut x.spans, *num, 4, RegDom::R, 255, true);
                    }
                }
                for o in &insn.operands[2.min(insn.operands.len())..] {
                    use_operand(o, &mut x, 1);
                }
            } else {
                def_operand0(insn, &mut x, w);
                for o in &insn.operands[1.min(insn.operands.len())..] {
                    use_operand(o, &mut x, 1);
                }
            }
        }
        // Stores / reductions (no return): no register def; every operand
        // read. Top-level data registers expand by the access width, split
        // per printed data register for the .256 two-reg shape.
        "store" => {
            let ndata = insn
                .operands
                .iter()
                .filter(|o| matches!(o, Operand::Reg { .. }))
                .count();
            let dw = if w == 8 && ndata == 2 { 4 } else { w };
            for o in &insn.operands {
                match o {
                    Operand::Reg { .. } => use_operand(o, &mut x, dw),
                    _ => use_operand(o, &mut x, 1),
                }
            }
        }
        // Global atomics (sig P_R_dARI_R): the register in the destination
        // slot (`dest_slot`: behind the predicate output, in front of the
        // memory operand) is the old-value destination pair (consumers in
        // R0b read both halves), everything else reads. BUG-490: `RZ` in the
        // slot returns nothing and defines nothing -- the first register
        // that is not `RZ` was taken instead, which made the DATA of
        // `ATOMG … PT, RZ, desc[..][..], R17` a definition and no use.
        "atomg" => {
            let slot = dest_slot(insn, false);
            for (i, o) in insn.operands.iter().enumerate() {
                match o {
                    Operand::Reg { num, .. } if Some(i) == slot => {
                        if *num != 255 {
                            put(&mut x.rdefs, &mut x.spans, *num, 2, RegDom::R, 255, true);
                        }
                    }
                    Operand::Reg { .. } => use_operand(o, &mut x, w),
                    _ => use_operand(o, &mut x, 1),
                }
            }
        }
        // Compares: no register def, all register operands read.
        "cmp" => {
            for o in &insn.operands {
                use_operand(o, &mut x, 1);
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
                            use_operand(o, &mut x, 1);
                        }
                    }
                }
            }
        }
        // Branches / dispatch: no defs; UR operands read.
        "branch" => {
            for o in &insn.operands {
                use_operand(o, &mut x, 1);
            }
        }
        // MMA tuple forms (IMMA.16832-era): C-accumulator and D-dest are
        // 4-register tuples (encoder-validated quad alignment, BUG-037);
        // A/B source tuples are quads on the grounded sond form. v0 keeps
        // ONE width for every position (conservative; a narrower B-pair
        // variant must land as data with evidence first).
        // 64-bit FP ALU (DADD/DMUL/DFMA, BUG-118): the
        // destination is a register PAIR and every register source reads a
        // pair (vendor anchors: ptxas 13.3 sm_103a pd64/p17_f64 nvcc
        // cubins, "DADD R8, R4, R8" / "DFMA R4, R2, 1.5, R4", 2026-08-24).
        "f64alu" => {
            def_operand0(insn, &mut x, 2);
            for o in &insn.operands[1.min(insn.operands.len())..] {
                if let Operand::Reg { num, .. } = *o {
                    if num != 255 {
                        put(&mut x.ruses, &mut x.spans, num, 2, RegDom::R, 255, false);
                    }
                }
            }
        }
        // Float/int converts around 64-bit types (BUG-118 + SM120 .U64/.S64):
        //   F2F.<dst>.<src>: dst type first, src second
        //   F2I[.<dst_int>][.<src_flt>]: `.U64`/`.S64` => 64-bit int dest pair; `.F64` => 64-bit float src pair
        //   I2F[.<dst_flt>][.<src_int>]: `.F64` first => 64-bit float dest pair; `.U64`/`.S64` => 64-bit int src pair
        "fcvt" => {
            let has_i64 = insn
                .modifiers
                .iter()
                .any(|m| matches!(m.as_str(), ".U64" | ".S64"));
            let (wd, ws) = match insn.opcode.as_str() {
                "F2I" => (
                    if has_i64 { 2 } else { 1 },
                    if insn.modifiers.iter().any(|m| m == ".F64") { 2 } else { 1 },
                ),
                "I2F" => (
                    if insn.modifiers.first().is_some_and(|m| m == ".F64") { 2 } else { 1 },
                    if has_i64 { 2 } else { 1 },
                ),
                // F2F and any other: both sides by modifier position,
                // conservative both-pairs when the shape is unclear.
                _ => (
                    if insn.modifiers.first().is_some_and(|m| m == ".F64") { 2 } else { 1 },
                    if insn.modifiers.get(1).is_some_and(|m| m == ".F64") { 2 } else { 1 },
                ),
            };
            def_operand0(insn, &mut x, wd);
            for o in &insn.operands[1.min(insn.operands.len())..] {
                match o {
                    Operand::Reg { .. } | Operand::UReg { .. } => use_operand(o, &mut x, ws),
                    _ => use_operand(o, &mut x, 1),
                }
            }
        }
        // Atomics with register return (ATOM/ATOMS, BUG-118):
        // the register in the destination slot (`dest_slot`: in front of the
        // memory operand) is the destination (access width from
        // the .64 modifier: ATOM.E.CAS.STRONG.GPU = 32-bit, ATOMS.*.64 =
        // pair); every later register is a use (compare/value operands read
        // at the same width -- conservative is correct here). BUG-490: `RZ`
        // in the slot defines nothing; `ATOMS.MAX.S32 RZ, [..], R58` READS
        // R58 (the first register that is not `RZ` was taken as the
        // destination).
        "atom" => {
            let slot = dest_slot(insn, false);
            for (i, o) in insn.operands.iter().enumerate() {
                match o {
                    Operand::Reg { num, .. } if Some(i) == slot => {
                        if *num != 255 {
                            put(&mut x.rdefs, &mut x.spans, *num, w, RegDom::R, 255, true);
                        }
                    }
                    Operand::Reg { .. } => use_operand(o, &mut x, w),
                    _ => use_operand(o, &mut x, 1),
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
                    _ => use_operand(o, &mut x, 1),
                }
            }
        }
        // ldmatrix (BUG-118): destination width is a quad only
        // SYNCS-family (BUG-118): the FIRST tracked register
        // operand is the destination state register (SYNCS.ARRIVE.TRANS64
        // [REDACTED-PAIR-lo|RZ], SYNCS.EXCH.64 URZ sink, ...); every later
        // operand is a use (addr brackets, UR state inputs).
        // BUG-490: the slot is `dest_slot` -- in front of the memory operand,
        // `RZ` / `URZ` in it defines nothing, and a word without one
        // (`SYNCS.PHASECHK P0, [..], R2`) defines no register: the register
        // behind the memory operand is READ (the vendor's text: written
        // right in front of the word with no other reader 2 502 times, read
        // behind it before the next write 0 times, in 8 738 sites).
        "syncs" => {
            let slot = dest_slot(insn, true);
            for (i, o) in insn.operands.iter().enumerate() {
                match o {
                    Operand::Reg { num, .. } if Some(i) == slot => {
                        if *num != 255 {
                            put(&mut x.rdefs, &mut x.spans, *num, 1, RegDom::R, 255, true);
                        }
                    }
                    Operand::UReg { num, is_zero, .. } if Some(i) == slot => {
                        if !is_zero && *num < 255 {
                            put(&mut x.udefs, &mut x.spans, *num, 1, RegDom::UR, 255, true);
                        }
                    }
                    _ => use_operand(o, &mut x, 1),
                }
            }
        }
        // LDSM writes `ldsm_stsm_width(insn)` consecutive GPRs (`LDSM.8.MT1616.2` = 4,
        // `LDSM.16.M88.4` = 4, `LDSM.16.M88.2` = 2, `LDSM.16.M88` = 1).
        "ldsm" => {
            let w = crate::scheduling_pass::ldsm_stsm_width(insn) as usize;
            def_operand0(insn, &mut x, w);
            for o in &insn.operands[1.min(insn.operands.len())..] {
                use_operand(o, &mut x, 1);
            }
        }
        // stmatrix (mirror of ldsm): no register def; data source spans `ldsm_stsm_width(insn)`.
        "stsm" => {
            let w = crate::scheduling_pass::ldsm_stsm_width(insn) as usize;
            for o in &insn.operands {
                match o {
                    Operand::Reg { .. } => use_operand(o, &mut x, w),
                    _ => use_operand(o, &mut x, 1),
                }
            }
        }
        "mma" => {
            // MMA tuple quads. Alignment per operand position follows the
            // silicon-measured BUG-037 legality table (encoder errata,
            // for IMMA/QMMA.16832(.F32) and HMMA.16816.F32 the
            // rule per position is D%4 A%4 B%2 C%4 (HMMA.1688.F32 has a
            // single-register B of any alignment; unidentified families keep
            // the encoder's previous acceptance -- mirrored loosely here as
            // the same D/A/B/C vector, which is the measured common shape of
            // the sond corpus IMMA.16832.S8.S8).
            const MMA_ALIGN: [u8; 4] = [4, 4, 2, 4];
            for (idx, o) in insn.operands.iter().enumerate() {
                let is_dest = idx == 0;
                let align = MMA_ALIGN.get(idx).copied().unwrap_or(4);
                match o {
                    Operand::Reg { num, .. } if *num != 255 => {
                        let set = if is_dest { &mut x.rdefs } else { &mut x.ruses };
                        // BUG-118: HMMA.16816's B fragment is a
                        // 64-bit PAIR (%2 align already implied this); the
                        // lowerer emits only the pair and the b10 matrix's
                        // mma-f16 A/B PASSes prove the pair shape on silicon.
                        // Similarly, HMMA.1688.F32.TF32 has a 2-reg B (%2),
                        // and HMMA.1688.F32 (FP16/BF16) has a 2-reg A (%2)
                        // and 1-reg B (any align) — see encoder.rs BUG-037.
                        // Other families keep the conservative quad.
                        let is_hmma_1688 = insn.opcode == "HMMA"
                            && insn.modifiers.iter().any(|m| m == ".1688");
                        let is_tf32 = insn.modifiers.iter().any(|m| m == ".TF32");
                        let (bw, eff_align) = if (insn.opcode == "HMMA"
                            && insn.modifiers.iter().any(|m| m == ".16816")
                            && idx == 2)
                            || (is_hmma_1688 && ((is_tf32 && idx == 2) || (!is_tf32 && idx == 1)))
                        {
                            (2, 2)
                        } else if is_hmma_1688 && !is_tf32 && idx == 2 {
                            (1, 1)
                        } else {
                            (4, align)
                        };
                        put_aligned(set, &mut x.spans, *num, bw, RegDom::R, 255, is_dest, eff_align);
                    }
                    Operand::UReg { num, is_zero, .. } if !is_zero => {
                        let set = if is_dest { &mut x.udefs } else { &mut x.uuses };
                        put_aligned(set, &mut x.spans, *num, 4, RegDom::UR, 255, is_dest, align);
                    }
                    _ => use_operand(o, &mut x, 1),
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
