//! Commit 2 (`A112`) red-first tests for B300 `sm_103a`-aware Tier-2 (`CR16-A1..A4`)
//! and `raise_linear()` `FFMA2 .reuse + Y=1` protection.

use cubit::{
    dep_stall::{self, DepLatTable},
    ir::Instruction,
    sched::{reorder_unfrozen_blocks, Tier2CostHints},
    table::IsaTable,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn parse_unfrozen(body: &str) -> (Vec<Instruction>, BTreeMap<u32, Vec<String>>) {
    let src = format!(".entry t\n    .reg R0-R63\n    .param u64 io\n{body}.endentry\n");
    let mut def = cubit::sass_file::parse_sass_file_str_strict(&src)
        .expect("parse sass")
        .kernels
        .remove(0);
    for ins in &mut def.instructions {
        ins.hand_sched = false;
    }
    (def.instructions, def.labels)
}

fn is_fp2(op: &str) -> bool {
    matches!(op, "FFMA2" | "FMUL2" | "FADD2")
}

fn is_imad_or_hf(op: &str) -> bool {
    matches!(op, "IMAD" | "HFMA2" | "HADD2" | "HMUL2")
}

fn count_fp2_anti(insns: &[Instruction]) -> usize {
    insns
        .windows(2)
        .filter(|w| {
            (is_fp2(&w[0].opcode) && is_imad_or_hf(&w[1].opcode))
                || (is_imad_or_hf(&w[0].opcode) && is_fp2(&w[1].opcode))
        })
        .count()
}

/// `CR16-A1`: `sm_103a` Tier-2 separates an existing `d=1` `IMAD ; FMUL2 ; LOP3` collision
/// into `IMAD ; LOP3 ; FMUL2` (reducing `anti_after < anti_before`) and never introduces new
/// `IMAD/HFMA2 <-> FFMA2/FMUL2/FADD2` collisions.
#[test]
fn cr16_a1_separates_existing_anti_pairing_and_prevents_new_collisions() {
    let table = IsaTable::load(Path::new("tables/sm103a.json")).unwrap();
    let dt = DepLatTable::from_spec("sm103a", 103).unwrap();
    let hints = Tier2CostHints::load(Path::new("tables/cost_sm103a.json"));

    // Existing d=1 collision: IMAD R10 -> IADD3 R12 (dep chain length 2), adjacent to FMUL2 R20;
    // independent LOP3 R30 sits behind FMUL2 and can separate IMAD from FMUL2 while reducing span!
    let body = "\
    IMAD R10, R2, R3, R4 ;
    FMUL2 R20, R6.F32x2.HI_LO, R8.F32x2.HI_LO ;
    LOP3.LUT R30, R14, R15, RZ, 0x96, !PT ;
    IADD3 R12, R10, R11, RZ ;
    FADD R22, R20, R21 ;
    EXIT ;
";
    let (mut insns, labels) = parse_unfrozen(body);
    let before = count_fp2_anti(&insns);
    assert_eq!(before, 1, "test setup must start with 1 d=1 IMAD;FMUL2 collision");

    let summary = reorder_unfrozen_blocks(&mut insns, &labels, &BTreeSet::new(), &table, &dt, &hints)
        .expect("tier2 reorder");
    let after = count_fp2_anti(&insns);
    assert_eq!(
        after, 0,
        "CR16-A1 must break IMAD;FMUL2 collision via LOP3 separator (reordered={}): {:?}",
        summary.blocks_reordered,
        insns.iter().map(|i| i.opcode.as_str()).collect::<Vec<_>>()
    );
}

/// `CR16-A2`: `sm_103a` Tier-2 bounds adjacent `MUFU -> MUFU` pairs (`mufu_adj_after <= mufu_adj_before + 1`),
/// protecting B300's `1x FFMA2 : 2x MUFU.EX2` pacing in Softmax blocks.
#[test]
fn cr16_a2_bounds_mufu_adjacent_clumping_on_sm103a() {
    let table = IsaTable::load(Path::new("tables/sm103a.json")).unwrap();
    let dt = DepLatTable::from_spec("sm103a", 103).unwrap();
    let hints = Tier2CostHints::load(Path::new("tables/cost_sm103a.json"));

    // Interleaved Softmax-like block: MUFU.EX2 separated by independent ALU ops (mufu_adj_before == 0),
    // plus a back-to-back IADD3 RAW pair so Tier-2 strictly improves span and (without CR16-A2)
    // clumps all MUFU.EX2 ops together (mufu_adj 0 -> 4+)!
    let body = "\
    IADD3 R30, R40, R41, RZ ;
    IADD3 R31, R30, R42, RZ ;
    MUFU.EX2 R10, R2 ;
    LOP3.LUT R32, R43, R44, RZ, 0x96, !PT ;
    MUFU.EX2 R11, R3 ;
    LOP3.LUT R33, R45, R46, RZ, 0x96, !PT ;
    MUFU.EX2 R12, R4 ;
    LOP3.LUT R34, R47, R48, RZ, 0x96, !PT ;
    MUFU.EX2 R13, R5 ;
    LOP3.LUT R35, R49, R50, RZ, 0x96, !PT ;
    MUFU.EX2 R14, R6 ;
    FADD R20, R10, R11 ;
    FADD R21, R12, R13 ;
    FADD R22, R14, R20 ;
    IADD3 R52, R31, R32, R33 ;
    IADD3 R53, R34, R35, R52 ;
    EXIT ;
";
    let (mut insns, labels) = parse_unfrozen(body);
    let mufu_adj = |v: &[Instruction]| v.windows(2).filter(|w| w[0].opcode == "MUFU" && w[1].opcode == "MUFU").count();
    let before = mufu_adj(&insns);
    assert_eq!(before, 0);

    let _ = reorder_unfrozen_blocks(&mut insns, &labels, &BTreeSet::new(), &table, &dt, &hints).unwrap();
    let after = mufu_adj(&insns);
    assert!(
        after <= before + 1,
        "CR16-A2 must bound MUFU->MUFU clumping to <= before+1 ({before} -> {after}): {:?}",
        insns.iter().map(|i| i.opcode.as_str()).collect::<Vec<_>>()
    );
}

/// `CR16-A3`: `sm_103a` Tier-2 protects `>= 8` `LDL` spill-reload bursts (without `PRMT`) from
/// being demoted behind ready `FADD`/`ALU` work (`ldl_pos_sum_after <= ldl_pos_sum_before`).
#[test]
fn cr16_a3_protects_ldl_spill_burst_positions_on_sm103a() {
    let table = IsaTable::load(Path::new("tables/sm103a.json")).unwrap();
    let dt = DepLatTable::from_spec("sm103a", 103).unwrap();
    let hints = Tier2CostHints::load(Path::new("tables/cost_sm103a.json"));

    let body = "\
    LDL.LU.64 R10, [R1+0x0] ;
    LDL.LU.64 R12, [R1+0x8] ;
    LDL.LU.64 R14, [R1+0x10] ;
    LDL.LU.64 R16, [R1+0x18] ;
    LDL.LU.64 R18, [R1+0x20] ;
    LDL.LU.64 R20, [R1+0x28] ;
    LDL.LU.64 R22, [R1+0x30] ;
    LDL.LU.64 R24, [R1+0x38] ;
    LDL.LU.64 R26, [R1+0x40] ;
    LDL.LU.64 R28, [R1+0x48] ;
    FADD R40, R40, R41 ;
    FADD R42, R42, R43 ;
    FADD R44, R44, R45 ;
    FADD R46, R46, R47 ;
    FADD R48, R48, R49 ;
    FADD R50, R50, R51 ;
    FADD R10, R10, R12 ;
    FADD R14, R14, R16 ;
    FADD R18, R18, R20 ;
    FADD R22, R22, R24 ;
    FADD R26, R26, R28 ;
    EXIT ;
";
    let (mut insns, labels) = parse_unfrozen(body);
    let ldl_pos_sum = |v: &[Instruction]| -> usize {
        v.iter().enumerate().filter(|(_, i)| i.opcode == "LDL").map(|(p, _)| p).sum()
    };
    let before = ldl_pos_sum(&insns);

    let _ = reorder_unfrozen_blocks(&mut insns, &labels, &BTreeSet::new(), &table, &dt, &hints).unwrap();
    let after = ldl_pos_sum(&insns);
    assert!(
        after <= before,
        "CR16-A3 must not push down 10x LDL burst (ldl_pos_sum {before} -> {after}): {:?}",
        insns.iter().map(|i| i.opcode.as_str()).collect::<Vec<_>>()
    );
}

/// `CR16-A4` + `raise_linear()` `FFMA2 .reuse` protection:
/// (1) Clean `FADD2`/`FMUL2`/`FFMA2` block with 0 `anti_pairing` collisions is NOT reordered on
///     `sm_103a`, preserving `.reuse` marks and `Pass 0` smoothing;
/// (2) `dep_stall::apply` on `sm_103a` prefers placing `S03+` increments on non-`.reuse` neighbors
///     before raising a `.reuse`-bearing `FFMA2`/`FMUL2`/`FADD2` (preserving `Y=1` + `.reuse`).
#[test]
fn cr16_a4_guards_clean_fp2_blocks_and_raise_linear_preserves_ffma2_reuse() {
    let table = IsaTable::load(Path::new("tables/sm103a.json")).unwrap();
    let dt = DepLatTable::from_spec("sm103a", 103).unwrap();
    let hints = Tier2CostHints::load(Path::new("tables/cost_sm103a.json"));

    // Clean FP2 block with 0 anti_pairing collisions (R2UR -> FMUL2 -> FADD2 + independent ALU):
    // without CR16-A4, Tier-2 reorders and strips .reuse!
    let body = "\
    FMUL2 R20, R4.reuse.F32x2.HI_LO, R6.F32x2.HI_LO ;
    FADD2 R22, R20.F32x2.HI_LO, R8.F32x2.HI_LO ;
    LOP3.LUT R30, R40, R41, RZ, 0x96, !PT ;
    LOP3.LUT R31, R42, R43, RZ, 0x96, !PT ;
    FADD2 R24, R22.F32x2.HI_LO, R10.F32x2.HI_LO ;
    EXIT ;
";
    let (mut insns, labels) = parse_unfrozen(body);
    let orig_ops: Vec<String> = insns.iter().map(|i| i.opcode.clone()).collect();
    let summary = reorder_unfrozen_blocks(&mut insns, &labels, &BTreeSet::new(), &table, &dt, &hints).unwrap();
    let after_ops: Vec<String> = insns.iter().map(|i| i.opcode.clone()).collect();
    assert_eq!(summary.blocks_reordered, 0, "CR16-A4 must skip clean FP2 block with 0 anti-pair collisions");
    assert_eq!(after_ops, orig_ops);
    assert!(
        insns[0].operands.iter().any(|o| matches!(o, cubit::ir::Operand::Reg { reuse: true, .. })),
        "CR16-A4 must preserve .reuse flag on clean FP2 block"
    );

    // Part 2: raise_linear() FFMA2 .reuse protection on sm_103a!
    // Producer IADD3 R10 -> consumer ISETP R10 needs L=4 across [def=0, mid1=1 (LOP3), mid2=2 (FFMA2.reuse)] -> c=3.
    // Total stall across [0,1,2] starts at 3 (1+1+1), deficit=1 (or L=5 for IADD3->ISETP? No, IMAD->IADD3=5 -> deficit=2!).
    // With deficit=2 over [IMAD=0, LOP3=1, FFMA2.reuse=2] -> IADD3=3:
    // Without protection, Pass 1 walks backwards from c-1=2 and raises FFMA2.reuse to S03 (which forces Y=0 and kills .reuse)!
    // With protection, Pass 1 prefers raising LOP3 (non-.reuse) to S03 first, keeping FFMA2.reuse at <= S02!
    let src2 = "\
.entry ffma2_reuse_raise_linear
    .reg R0-R31
    .param u64 io
    [B------:R-:W-:Y:S01] IMAD R10, R2, R3, R4 ;
    [B------:R-:W-:Y:S01] LOP3.LUT R12, R14, R15, RZ, 0x96, !PT ;
    [B------:R-:W-:Y:S01] FFMA2 R20, R6.reuse.F32x2.HI_LO, R8.F32x2.HI_LO, R20.F32x2.HI_LO ;
    [B------:R-:W-:Y:S01] IADD3 R16, R10, R11, RZ ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
";
    let mut insns2 = cubit::sass_file::parse_sass_file_str_strict(src2)
        .unwrap()
        .kernels[0]
        .instructions
        .clone();
    for i in &mut insns2 {
        i.hand_sched = false;
    }
    let _ = dep_stall::apply(&mut insns2, &dt);
    let viol = dep_stall::check(&insns2, &dt);
    assert!(viol.is_empty(), "DEP_VERIFY must be clean: {viol:?}");
    assert!(
        insns2[2].ctrl.stall <= 2,
        "raise_linear must keep .reuse-bearing FFMA2 at <= S02 (Y=1 safe) by placing S03+ on non-.reuse neighbor LOP3 first; got stalls: {:?}",
        insns2.iter().map(|x| x.ctrl.stall).collect::<Vec<_>>()
    );
}

/// Cross-boundary exit-latency guard on `sm_103a`: `reorder_unfrozen_blocks` must price
/// `ULEA UR30 -> SYNCS.PHASECHK [UR30]` (`L=9`) across the block exit so `fp4_v49_cl221`'s
/// `L_7140` block does not demote `ULEA UR30` into a `+3`-cycle boundary stall.
#[test]
fn cr16_b300_cross_boundary_ulea_syncs_l9_guard() {
    let table = IsaTable::load(Path::new("tables/sm103a.json")).unwrap();
    let dt = DepLatTable::from_spec("sm103a", 103).unwrap();
    let hints = Tier2CostHints::sm103a();
    let body = "\
L_7140:
    ULEA UR18, UR25, UR40, 0xa ;
    SHF.L.U32 R2, R10, 0x1f, RZ ;
    ULEA UR19, UR25, UR41, 0xa ;
    ELECT P1, URZ, PT ;
    ULEA UR30, UR22, UR51, 0x3 ;
    UPRMT UR5, UR18, 0x7632, UR5 ;
    ULOP3.LUT UR7, UR18, 0x3fff, URZ, 0xc0, !UPT ;
    ULOP3.LUT UR6, UR19, 0x3fff, URZ, 0xc0, !UPT ;
    UPRMT UR4, UR19, 0x7632, UR4 ;
    IMAD.U32 R6, RZ, RZ, UR5 ;
    UIADD3 UR21, UPT, UPT, UR18, 0x3, URZ ;
    IMAD.U32 R8, RZ, RZ, UR7 ;
    UIADD3 UR17, UPT, UPT, UR19, 0x3, URZ ;
    IMAD.U32 R7, RZ, RZ, UR6 ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P0, [UR30], R2 ;
    EXIT ;
";
    let (mut insns, labels) = parse_unfrozen(body);
    let summary = reorder_unfrozen_blocks(&mut insns, &labels, &BTreeSet::new(), &table, &dt, &hints)
        .expect("tier2 reorder");
    assert_eq!(
        summary.blocks_reordered, 0,
        "sm_103a Tier-2 must price cross-boundary ULEA -> SYNCS (L=9) and skip L_7140 demotion: {:?}",
        insns.iter().map(|i| i.raw_text.trim()).collect::<Vec<_>>()
    );
}
