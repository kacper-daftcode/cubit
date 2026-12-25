//! Comprehensive red-first verification suite for `A133` (`cr22..cr25`, RD10–RD13 silicon laws)
//! and vendored `blackwell-isa` `isa13` (`ts-isa13..16`).

use cubit::{
    decoder::DecodeIndex,
    dep_stall::{self, DepLatTable},
    encoder::encode_instruction,
    legality,
    parser::parse_sass,
    printer::to_sass_lossless,
    sass_file::parse_sass_file_str_strict,
    sched::{is_udp_alu_or_mov, CostModel},
    table::IsaTable,
};
use serde_json::Value;
use std::path::Path;

const INSN_MASK: u128 = (1u128 << 105) - 1;
const COST120_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/cost_sm120.json");
const COST103_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/cost_sm103a.json");
const DEP120_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/dep_latency_sm120.json");
const DEP103_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/dep_latency_sm103a.json");

fn load_arch(arch: &str) -> (IsaTable, DecodeIndex) {
    let p = format!("{}/tables/{arch}.json", env!("CARGO_MANIFEST_DIR"));
    let tbl = IsaTable::load(Path::new(&p)).unwrap();
    let idx = DecodeIndex::build(&tbl);
    (tbl, idx)
}

fn load_dep(path: &str) -> DepLatTable {
    DepLatTable::from_json(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn roundtrip(tbl: &IsaTable, idx: &DecodeIndex, text: &str) -> u128 {
    let ins = parse_sass(text, 0).unwrap_or_else(|e| panic!("parse `{text}`: {e}"));
    let w = encode_instruction(&ins, tbl).unwrap_or_else(|e| panic!("encode `{text}`: {e}"));
    let d = idx
        .decode(w, 0, tbl)
        .unwrap_or_else(|e| panic!("decode `{text}` (0x{w:032x}): {e}"));
    let printed = to_sass_lossless(&d);
    let ins2 = parse_sass(&printed, 0)
        .unwrap_or_else(|e| panic!("reparse `{printed}` (from `{text}`): {e}"));
    let w2 = encode_instruction(&ins2, tbl)
        .unwrap_or_else(|e| panic!("re-encode `{printed}` (from `{text}`): {e}"));
    assert_eq!(
        w & INSN_MASK,
        w2 & INSN_MASK,
        "roundtrip mismatch `{text}` -> `{printed}`: 0x{w:032x} vs 0x{w2:032x}"
    );
    w
}

#[test]
fn rd10_rd13_isa13_sm120_new_encodings_and_fail_closed_traps() {
    let (sm120, idx120) = load_arch("sm120");

    // 1. Live SM120 TMA: UTMASTG.2D.SCATTER4, UTMALDG.2D.GATHER4, UTMAPF.L2.2D.GATHER4, UTMALDG.3D.W
    let w_sc = roundtrip(&sm120, &idx120, "UTMASTG.2D.SCATTER4 [UR40], [UR30]");
    assert_eq!(w_sc & 0xfff, 0x3b5);
    assert_eq!((w_sc >> 83) & 1, 1, "SCATTER4 bit 83");
    let w_g4 = roundtrip(&sm120, &idx120, "UTMALDG.2D.GATHER4 [UR48], [UR56]");
    assert_eq!(w_g4 & 0xfff, 0x5b4);
    assert_eq!((w_g4 >> 84) & 1, 1, "GATHER4 bit 84");
    let w_pf = roundtrip(&sm120, &idx120, "UTMAPF.L2.2D.GATHER4 [UR8], [UR14]");
    assert_eq!(w_pf & 0xfff, 0x5b8);
    assert_eq!((w_pf >> 84) & 1, 1, "UTMAPF GATHER4 bit 84");
    let w_3dw = roundtrip(&sm120, &idx120, "UTMALDG.3D.W [UR24], [UR6], UR21");
    assert_eq!(w_3dw & 0xfff, 0x3b4);
    assert_eq!((w_3dw >> 83) & 1, 1);
    assert_eq!((w_3dw >> 82) & 1, 1);
    // UTMALDG.3D.W128 MUST be rejected on SM120 (B300-exclusive; SM120 Trap 715)!
    let bad_w128 = parse_sass("UTMALDG.3D.W128 [UR24], [UR6], UR21", 0).unwrap();
    assert!(
        encode_instruction(&bad_w128, &sm120).is_err(),
        "sm120 must reject B300-only UTMALDG.3D.W128"
    );

    // 2. Live SM120 bit-81 UFHADD & UFHFMA (FP16/BF16 x H0/H1 x RN/RM/RP/RZ x SAT) + fail-closed FTZ/FMZ
    for spec in [
        "UFHADD UR4, UR4, UR6",
        "UFHADD UR4, UR4.H1, UR6",
        "UFHADD.BF16 UR4, UR4, UR6",
        "UFHADD.BF16.RM.SAT UR4, UR4.H1, UR6",
        "UFHFMA UR4, UR4, UR5, UR6",
        "UFHFMA UR4, UR4.H1, UR5.H1, UR6",
        "UFHFMA.BF16 UR4, UR4.H1, UR5, UR6",
        "UFHFMA.BF16.RZ.SAT UR4, UR4, UR5.H1, UR6",
    ] {
        let w = roundtrip(&sm120, &idx120, spec);
        assert_eq!((w >> 81) & 1, 1, "{spec}: bit 81 must be set");
        assert_eq!((w >> 80) & 1, 0, "{spec}: bit 80 (.FTZ) must be 0");
        assert_eq!((w >> 76) & 1, 0, "{spec}: bit 76 (.FMZ) must be 0");
    }
    // Fail-closed: .FTZ (bit 80) and .FMZ (bit 76) MUST fail BOTH encode and decode!
    for bad in [
        "UFHADD.FTZ UR4, UR4, UR6",
        "UFHADD.BF16.FTZ UR4, UR4, UR6",
        "UFHFMA.FMZ UR4, UR4, UR5, UR6",
        "UFHFMA.FTZ UR4, UR4, UR5, UR6",
    ] {
        let ins = parse_sass(bad, 0).unwrap();
        assert!(encode_instruction(&ins, &sm120).is_err(), "sm120 must reject Trap-715 `{bad}`");
    }
    let w_ufh = roundtrip(&sm120, &idx120, "UFHFMA UR4, UR4, UR5, UR6");
    assert!(idx120.decode(w_ufh | (1u128 << 80), 0, &sm120).is_err());
    assert!(idx120.decode(w_ufh | (1u128 << 76), 0, &sm120).is_err());

    // 3. Live SM120 UF2FP F16/BF16 (0x2ba & 0x8ba) + fail-closed non-URZ unused operand
    for spec in [
        "UF2FP.F16.F32.PACK_AB UR4, UR4, UR5",
        "UF2FP.SATFINITE.F16.F32.PACK_AB UR4, UR4, UR5",
        "UF2FP.BF16.F32.PACK_AB UR4, UR4, UR5",
        "UF2FP.SATFINITE.BF16.F32.PACK_AB UR4, UR4, UR5",
        "UF2FP.F16.F32.MERGE_C UR4, UR5, UR6",
        "UF2FP.BF16.F32.MERGE_C UR4, UR5, UR6.H1",
        "UF2FP.F16.F32.PACK_AB UR15, UR12, 2.5",
        "UF2FP.F16.F32.MERGE_C UR15, 2.5, UR14.H1",
    ] {
        roundtrip(&sm120, &idx120, spec);
    }
    // Non-URZ in unused URc [71:64] of PACK_AB must fail decode (Trap 715)!
    let bad_pack_word: u128 = (0x000fe00008200806u128 << 64) | 0x00000005040472bau128;
    assert!(idx120.decode(bad_pack_word, 0, &sm120).is_err());

    // 4. SM120 BAR.RED.POPC.DEFER_BLOCKING (bits[75:74]=00)
    let w_bar = roundtrip(&sm120, &idx120, "BAR.RED.POPC.DEFER_BLOCKING R0, 0x40, P1");
    assert_eq!(w_bar & 0xfff, 0x51d);
    assert_eq!((w_bar >> 74) & 0x3, 0, "POPC bits[75:74]=00");
    roundtrip(&sm120, &idx120, "BAR.RED.POPC.DEFER_BLOCKING 0x0, 0x400, P1");
    roundtrip(&sm120, &idx120, "BAR.RED.POPC.DEFER_BLOCKING 0x1, R17, P0");
    roundtrip(&sm120, &idx120, "BAR.RED.POPC.DEFER_BLOCKING 0x1, P1");

    // 5. SM120 FFMA2_R_R_R_R quarantined in JSON with silicon_status = TRAP_715_ON_SM120
    let raw120: Value = serde_json::from_slice(
        &cubit::table::read_table_bytes(Path::new("tables/sm120.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        raw120["instructions"]["FFMA2_R_R_R_R"]["silicon_status"].as_str(),
        Some("TRAP_715_ON_SM120")
    );
}

#[test]
fn rd10_rd13_isa13_sm103a_new_encodings() {
    let (sm103, idx103) = load_arch("sm103a");

    // 1. Live B300 FP16-only UF2FP (0x2ba & 0x8ba, 4 rounding modes)
    for spec in [
        "UF2FP.PACK_AB UR15, UR12, UR13",
        "UF2FP.PACK_AB.RM UR15, UR12, UR13",
        "UF2FP.PACK_AB.RP UR15, UR12, UR13",
        "UF2FP.PACK_AB.RZ UR15, UR12, UR13",
        "UF2FP.MERGE_C UR15, UR13, UR14",
        "UF2FP.MERGE_C UR15, UR13, UR14.H1",
        "UF2FP.PACK_AB UR15, UR12, 2.5",
        "UF2FP.MERGE_C UR15, 2.5, UR14.H1",
    ] {
        roundtrip(&sm103, &idx103, spec);
    }

    // 2. Live B300 UTMALDG.3D.W128 (b83=1, b82=0), UTMALDG.3D.W, UTMASTG.2D.SCATTER4, UTMASTG.4D.IM2COL
    let w_w128 = roundtrip(&sm103, &idx103, "UTMALDG.3D.W128 [UR24], [UR6], UR21");
    assert_eq!(w_w128 & 0xfff, 0x3b4);
    assert_eq!((w_w128 >> 83) & 1, 1);
    assert_eq!((w_w128 >> 82) & 1, 0);
    roundtrip(&sm103, &idx103, "UTMALDG.3D.W [UR24], [UR6], UR21");
    roundtrip(&sm103, &idx103, "UTMASTG.2D.SCATTER4 [UR24], [UR6]");
    roundtrip(&sm103, &idx103, "UTMASTG.4D.IM2COL [UR8], [UR6]");

    // 3. Missing B300 F2FP.*.RS rows (F16, BF16, E2M3, E4M3, E5M2 on 0x23e & 0x83e)
    for spec in [
        "F2FP.F16.F32.PACK_AB.RS R6, R23, R22, R6",
        "F2FP.SATFINITE.F16.F32.PACK_AB.RS R6, R23, R22, R6",
        "F2FP.BF16.F32.PACK_AB.RS R6, R23, R22, R6",
        "F2FP.SATFINITE.BF16.F32.PACK_AB.RS R6, R23, R22, R6",
        "F2FP.SATFINITE.E2M3.F32.PACK_AB_MERGE_C.RS R5, R6, R7, R5",
        "F2FP.SATFINITE.RELU.E4M3.F32.PACK_AB_MERGE_C.RS R5, R6, R7, R5",
        "F2FP.SATFINITE.RELU.E5M2.F32.PACK_AB_MERGE_C.RS R5, R6, R7, R5",
        "F2FP.RELU.F16.F32.PACK_AB.RS R20, R20, -INF, R21",
        "F2FP.SATFINITE.BF16.F32.PACK_AB.RS R4, R11.reuse, -INF, R5",
        "F2FP.SATFINITE.RELU.E4M3.F32.PACK_AB_MERGE_C.RS R24, R26, -0.0, RZ",
    ] {
        roundtrip(&sm103, &idx103, spec);
    }

    // 4. B300 BAR.RED.POPC.DEFER_BLOCKING (bits[75:74]=00)
    roundtrip(&sm103, &idx103, "BAR.RED.POPC.DEFER_BLOCKING R0, 0x40, P1");
    roundtrip(&sm103, &idx103, "BAR.RED.POPC.DEFER_BLOCKING 0x0, 0x400, P1");
    roundtrip(&sm103, &idx103, "BAR.RED.POPC.DEFER_BLOCKING 0x1, R17, P0");
    roundtrip(&sm103, &idx103, "BAR.RED.POPC.DEFER_BLOCKING 0x1, P1");
}

#[test]
fn rd10_rd13_cost_table_bug_fixes_and_constants() {
    let raw120: Value = serde_json::from_str(&std::fs::read_to_string(COST120_PATH).unwrap()).unwrap();
    let raw103: Value = serde_json::from_str(&std::fs::read_to_string(COST103_PATH).unwrap()).unwrap();
    let tbl103: Value = serde_json::from_slice(
        &cubit::table::read_table_bytes(Path::new("tables/sm103a.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(raw103, tbl103["cost_model"], "cost_sm103a.json == sm103a.json[cost_model]");

    // Live bug fixes verified:
    let udp103: Vec<&str> = raw103["pipes"]["UDP"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert!(!udp103.contains(&"CS2UR"), "CS2UR must be removed from sm103a pipes.UDP");
    assert!(udp103.contains(&"UF2FP"), "UF2FP must be present in sm103a pipes.UDP");

    let lsu103: Vec<&str> = raw103["pipes"]["LSU"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert!(lsu103.contains(&"ATOMS"), "ATOMS must be present in sm103a pipes.LSU");

    let cls_a120: Vec<&str> = raw120["pipes"]["CLASS_A"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
    assert!(!cls_a120.contains(&"FFMA2"), "FFMA2 must be removed from sm120 pipes.CLASS_A");
    assert!(raw120["credits"].get("FFMA2").is_none(), "FFMA2 must be removed from sm120 credits");

    // Stale S2R/S2UR var_latency_hide_cy fixed on both chips:
    assert_eq!(raw120["var_latency_hide_cy"]["S2R_UNI"].as_f64(), Some(25.0));
    assert_eq!(raw120["var_latency_hide_cy"]["S2R_LANE"].as_f64(), Some(27.0));
    assert_eq!(raw120["var_latency_hide_cy"]["S2UR"].as_f64(), Some(35.0));
    assert_eq!(raw103["var_latency_hide_cy"]["S2R_UNI"].as_f64(), Some(25.0));
    assert_eq!(raw103["var_latency_hide_cy"]["S2R_LANE"].as_f64(), Some(32.0));
    assert_eq!(raw103["var_latency_hide_cy"]["S2UR_UIADD3"].as_f64(), Some(34.0));
    assert_eq!(raw103["var_latency_hide_cy"]["S2UR_VEC"].as_f64(), Some(35.0));

    // MUFU.EX2 14c/4c scalar vs 18c/8c packed on B300, DMMA 584, IMMA 65, UTCSHIFT 11.96:
    assert_eq!(raw103["credits"]["MUFU.EX2"].as_f64(), Some(4.0));
    assert_eq!(raw103["credits"]["MUFU.EX2.F16x2"].as_f64(), Some(8.0));
    assert_eq!(raw103["var_latency_hide_cy"]["MUFU.EX2"].as_f64(), Some(14.0));
    assert_eq!(raw103["var_latency_hide_cy"]["MUFU.EX2.F16x2"].as_f64(), Some(18.0));
    assert_eq!(raw103["credits"]["DMMA"].as_u64(), Some(584));
    assert_eq!(raw120["credits"]["DMMA"].as_u64(), Some(584));
    assert_eq!(raw103["credits"]["IMMA.16832.S8"].as_u64(), Some(65));
    assert_eq!(raw103["credits"]["UTCSHIFT"].as_f64(), Some(11.96));

    // Dual-half SMEM split bit 16 (SM120) vs bit 17 (B300) & TMA/ATOMS/USETMAXREG constants:
    assert_eq!(raw120["smem_dual_partition"]["split_bit"].as_u64(), Some(16));
    assert_eq!(raw103["smem_dual_partition"]["split_bit"].as_u64(), Some(17));
    assert_eq!(raw103["smem_broadcast_and_banks"]["lds64_bcast32_b_per_cy"].as_f64(), Some(254.51));
    assert_eq!(raw103["tma_engines"]["g2s_b_per_cy_sm"].as_f64(), Some(125.9));
    assert_eq!(raw103["usetmaxreg"]["three_wg_ctapool_cap"].as_u64(), Some(504));
    // RT3A-14: stale credux_max_ops_per_cy_sm fixed 1.55 -> 0.4906
    assert_eq!(raw103["ceilings_smsp_ipc"]["credux_max_ops_per_cy_sm"].as_f64(), Some(0.4906));

    // UFHADD & UFHFMA obey 128b-quad URF law on SM120, UF2FP on SM103a:
    assert!(is_udp_alu_or_mov("UFHADD"));
    assert!(is_udp_alu_or_mov("UFHFMA"));
    let cm120 = CostModel::load(Path::new(COST120_PATH)).unwrap();
    let cm103 = CostModel::load(Path::new(COST103_PATH)).unwrap();
    let mut def = 0;
    assert_eq!(cm120.credit_of(&parse_sass("UFHFMA UR4, UR20, UR21, UR22", 0).unwrap(), &mut def), 1.0);
    assert_eq!(cm120.credit_of(&parse_sass("UFHFMA UR4, UR15, UR16, UR20", 0).unwrap(), &mut def), 3.0);
    assert_eq!(cm103.credit_of(&parse_sass("UF2FP.PACK_AB UR4, UR20, UR21", 0).unwrap(), &mut def), 2.0);
    assert_eq!(def, 0);
}

#[test]
fn rd10_rd13_dep_latency_cs2ur_cs2r_credux_uf2fp_ufh() {
    let dt120 = load_dep(DEP120_PATH);
    let dt103 = load_dep(DEP103_PATH);

    let check = |src: &str, dt: &DepLatTable| {
        let insns = parse_sass_file_str_strict(src).unwrap().kernels[0].instructions.clone();
        dep_stall::check(&insns, dt)
    };

    // 1. SM120 CS2UR consumer-pipe split: 4c UIADD3 vs 6c UMOV/MOV (BOTH UR_lo and UR_hi!)
    let cs2ur_uiadd3_ok = ".entry t\n .reg R0-R7\n [B------:R-:W-:-:S04] CS2UR.32 UR4, SR_CLOCKLO ;\n [B------:R-:W-:-:S01] UIADD3 UR6, UR4, 0x1, URZ ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n";
    assert!(check(cs2ur_uiadd3_ok, &dt120).is_empty(), "CS2UR -> UIADD3 must pass at S04");

    let cs2ur_umov_s5 = ".entry t\n .reg R0-R7\n [B------:R-:W-:-:S05] CS2UR.32 UR4, SR_CLOCKLO ;\n [B------:R-:W-:-:S01] UMOV UR6, UR4 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n";
    let v_umov = check(cs2ur_umov_s5, &dt120);
    assert!(!v_umov.is_empty() && v_umov[0].need == 6, "CS2UR -> UMOV must fail at S05 (need=6): {v_umov:?}");

    let cs2ur_umov_s6 = ".entry t\n .reg R0-R7\n [B------:R-:W-:-:S06] CS2UR.32 UR4, SR_CLOCKLO ;\n [B------:R-:W-:-:S01] UMOV UR6, UR4 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n";
    assert!(check(cs2ur_umov_s6, &dt120).is_empty(), "CS2UR -> UMOV must pass at S06");

    // 64-bit CS2UR UR_hi (UR5) -> MOV R2, UR5 MUST fail at S05 and pass at S06!
    let cs2ur_hi_mov_s5 = ".entry t\n .reg R0-R7\n [B------:R-:W-:-:S05] CS2UR UR4, SR_CLOCKLO ;\n [B------:R-:W-:-:S01] MOV R2, UR5 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n";
    let v_hi = check(cs2ur_hi_mov_s5, &dt120);
    assert!(!v_hi.is_empty() && v_hi[0].need == 6, "CS2UR.64 UR_hi -> MOV must fail at S05 (need=6): {v_hi:?}");

    let cs2ur_hi_mov_s6 = ".entry t\n .reg R0-R7\n [B------:R-:W-:-:S06] CS2UR UR4, SR_CLOCKLO ;\n [B------:R-:W-:-:S01] MOV R2, UR5 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n";
    assert!(check(cs2ur_hi_mov_s6, &dt120).is_empty(), "CS2UR.64 UR_hi -> MOV must pass at S06");

    // 2. Symmetric CS2R.64 lo=6/hi=6 on B300 (S05 fails both lo/hi; S06 passes; CS2R.32 passes at S04)
    for reg in ["R6", "R7"] {
        let s5 = format!(".entry t\n .reg R0-R15\n [B------:R-:W-:-:S05] CS2R R6, SR_GLOBALTIMERLO ;\n [B------:R-:W-:-:S01] MOV R8, {reg} ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
        let s6 = format!(".entry t\n .reg R0-R15\n [B------:R-:W-:-:S06] CS2R R6, SR_GLOBALTIMERLO ;\n [B------:R-:W-:-:S01] MOV R8, {reg} ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
        assert!(!check(&s5, &dt103).is_empty(), "CS2R.64 {reg} must fail at S05 on sm_103a");
        assert!(check(&s6, &dt103).is_empty(), "CS2R.64 {reg} must pass at S06 on sm_103a");
    }
    let cs2r32_s4 = ".entry t\n .reg R0-R15\n [B------:R-:W-:-:S04] CS2R.32 R6, SR_CLOCKLO ;\n [B------:R-:W-:-:S01] MOV R8, R6 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n";
    assert!(check(cs2r32_s4, &dt103).is_empty());
    assert!(check(cs2r32_s4, &dt120).is_empty());

    // 3. B300 CREDUX 8c UR / 10c R & UF2FP 4c
    let credux_ur_s7 = ".entry t\n .reg R0-R15\n [B------:R-:W-:-:S07] CREDUX.MAX.F32 UR4, R8 ;\n [B------:R-:W-:-:S01] UIADD3 UR6, UR4, 0x1, URZ ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n";
    let credux_ur_s8 = ".entry t\n .reg R0-R15\n [B------:R-:W-:-:S08] CREDUX.MAX.F32 UR4, R8 ;\n [B------:R-:W-:-:S01] UIADD3 UR6, UR4, 0x1, URZ ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n";
    assert!(!check(credux_ur_s7, &dt103).is_empty());
    assert!(check(credux_ur_s8, &dt103).is_empty());

    let credux_r_s9 = ".entry t\n .reg R0-R15\n [B------:R-:W-:-:S09] CREDUX.MAX.F32 UR4, R8 ;\n [B------:R-:W-:-:S01] MOV R2, UR4 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n";
    let credux_r_s10 = ".entry t\n .reg R0-R15\n [B------:R-:W-:-:S10] CREDUX.MAX.F32 UR4, R8 ;\n [B------:R-:W-:-:S01] MOV R2, UR4 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n";
    assert!(!check(credux_r_s9, &dt103).is_empty());
    assert!(check(credux_r_s10, &dt103).is_empty());

    let uf2fp_s3 = ".entry t\n .reg R0-R15\n [B------:R-:W-:-:S03] UF2FP.PACK_AB UR4, UR6, UR7 ;\n [B------:R-:W-:-:S01] UIADD3 UR8, UR4, 0x1, URZ ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n";
    let uf2fp_s4 = ".entry t\n .reg R0-R15\n [B------:R-:W-:-:S04] UF2FP.PACK_AB UR4, UR6, UR7 ;\n [B------:R-:W-:-:S01] UIADD3 UR8, UR4, 0x1, URZ ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n";
    assert!(!check(uf2fp_s3, &dt103).is_empty());
    assert!(check(uf2fp_s4, &dt103).is_empty());

    // 4. SM120 UFHADD / UFHFMA 4c RAW
    let ufh_s3 = ".entry t\n .reg R0-R15\n [B------:R-:W-:-:S03] UFHFMA UR4, UR6, UR7, UR8 ;\n [B------:R-:W-:-:S01] UIADD3 UR10, UR4, 0x1, URZ ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n";
    let ufh_s4 = ".entry t\n .reg R0-R15\n [B------:R-:W-:-:S04] UFHFMA UR4, UR6, UR7, UR8 ;\n [B------:R-:W-:-:S01] UIADD3 UR10, UR4, 0x1, URZ ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n";
    assert!(!check(ufh_s3, &dt120).is_empty());
    assert!(check(ufh_s4, &dt120).is_empty());
}

#[test]
fn rd10_rd13_p0_legality_guards_unit_verification() {
    let dt120 = load_dep(DEP120_PATH);
    let dt103 = load_dep(DEP103_PATH);
    let parse_k = |src: &str| parse_sass_file_str_strict(src).unwrap().kernels[0].instructions.clone();

    // 1. cctl_rml2_dirty_hazard
    let rml2_dirty = parse_k(".entry t\n .reg R0-R7\n [B------:R-:W-:-:S01] STG.E [R2.64], R4 ;\n [B------:R-:W-:-:S01] CCTL.E.RML2 [R2.64] ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    let rep_rml2 = legality::report("rml2_dirty", &rml2_dirty, None, &dt120);
    assert_eq!(rep_rml2["cctl_rml2_dirty_hazard"][0]["severity"].as_str(), Some("error"));

    // 2. umemsets_missing_fence_view (BAR.SYNC alone does NOT clear; FENCE.VIEW.ASYNC.S clears!)
    let umem_bad = parse_k(".entry t\n .reg R0-R7\n [B------:R-:W-:-:S01] UMEMSETS.64 [UR4], URZ, UR6 ;\n [B------:R-:W-:Y:S08] BAR.SYNC.DEFER_BLOCKING 0x0 ;\n [B------:R-:W-:-:S01] LDS R2, [R4] ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert!(!legality::umemsets_missing_fence_view(&umem_bad).is_empty());
    let umem_ok = parse_k(".entry t\n .reg R0-R7\n [B------:R-:W-:-:S01] UMEMSETS.64 [UR4], URZ, UR6 ;\n [B------:R-:W-:-:S02] FENCE.VIEW.ASYNC.S ;\n [B------:R-:W-:Y:S08] BAR.SYNC.DEFER_BLOCKING 0x0 ;\n [B------:R-:W-:-:S01] LDS R2, [R4] ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert!(legality::umemsets_missing_fence_view(&umem_ok).is_empty());

    // 3. utccp_to_ldtm_raw
    let utccp_bad = parse_k(".entry t\n .reg R0-R15\n [B------:R-:W-:-:S01] UTCCP.128x256b tmem[UR4], gdesc[UR6] ;\n [B------:R-:W-:Y:S08] BAR.SYNC.DEFER_BLOCKING 0x0 ;\n [B------:R-:W-:-:S01] LDTM.32x32b.x16 R4, tmem[UR4] ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert_eq!(legality::utccp_to_ldtm_raw(&utccp_bad).len(), 1);
    let utccp_ok = parse_k(".entry t\n .reg R0-R15\n [B------:R-:W-:-:S01] UTCCP.128x256b tmem[UR4], gdesc[UR6] ;\n [B------:R-:W-:-:S01] UTCBAR.ARRIVE [UR8] ;\n [B------:R-:W-:-:S02] SYNCS.PHASECHK.TRANS64.TRYWAIT P0, [UR8], R2 ;\n [B------:R-:W-:-:S01] LDTM.32x32b.x16 R4, tmem[UR4] ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert!(legality::utccp_to_ldtm_raw(&utccp_ok).is_empty());

    // 4. B300 BAR.SYNC.DEFER_BLOCKING >= S08
    let bar_s01 = parse_k(".entry t\n .reg R0-R7\n [B------:R-:W-:Y:S01] BAR.SYNC.DEFER_BLOCKING 0x0 ;\n [B------:R-:W-:Y:S06] MEMBAR.SC.CTA ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    let rep_bar_bad = legality::report("bar_s01", &bar_s01, None, &dt103);
    assert_eq!(rep_bar_bad["bar_defer_blocking_slip_past"][0]["severity"].as_str(), Some("error"));
    let bar_s08 = parse_k(".entry t\n .reg R0-R7\n [B------:R-:W-:Y:S08] BAR.SYNC.DEFER_BLOCKING 0x0 ;\n [B------:R-:W-:Y:S06] MEMBAR.SC.CTA ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    let rep_bar_ok = legality::report("bar_s08", &bar_s08, None, &dt103);
    assert!(rep_bar_ok.get("bar_defer_blocking_slip_past").is_none());

    // 5. B300 BRA >= S04 wrong-path warning
    let bra_s02 = parse_k(".entry t\n .reg R0-R7\nL0:\n [B------:R-:W-:Y:S02] BRA L0 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    let bra_s04 = parse_k(".entry t\n .reg R0-R7\nL0:\n [B------:R-:W-:Y:S04] BRA L0 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert_eq!(legality::sm103a_bra_wrong_path_stall(&bra_s02).len(), 1);
    assert!(legality::sm103a_bra_wrong_path_stall(&bra_s04).is_empty());

    // 6. arch_illegal_trap715 (SM120 FFMA2 & W128; SM103a CS2UR & consumer UFPU)
    let sm120_bad = parse_k(".entry t\n .reg R0-R15\n [B------:R-:W-:-:S01] FFMA2 R4, R6, R8, R10 ;\n [B------:R-:W-:-:S01] UTMALDG.3D.W128 [UR24], [UR6], UR21 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    let hits120 = legality::arch_illegal_trap715(&sm120_bad, "sm_120");
    assert_eq!(hits120.len(), 2);
    assert_eq!(hits120[0].1, "sm120_ffma2_trap715");
    assert_eq!(hits120[1].1, "sm120_utmaldg_w128_trap715");

    let sm103_bad = parse_k(".entry t\n .reg R0-R15\n [B------:R-:W-:-:S06] CS2UR UR4, SR_CLOCKLO ;\n [B------:R-:W-:-:S04] UFHFMA UR6, UR4, UR5, UR6 ;\n [B------:R-:W-:-:S04] MUFU.RCP.F16x2 R4, R5 ;\n [B------:R-:W-:-:S04] MUFU.EX2.F16x2 R6, R5 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    let hits103 = legality::arch_illegal_trap715(&sm103_bad, "sm_103a");
    assert_eq!(hits103.len(), 3, "MUFU.EX2.F16x2 must be ALLOWED on sm_103a: {hits103:?}");
    assert_eq!(hits103[0].1, "sm103a_cs2ur_absent_trap715");

    // 7. usetmaxreg_ungated_inc & 3-WG 504 cap
    let uset_bad = parse_k(".entry t\n .reg R0-R7\nL_SPIN:\n [B------:R-:W0:Y:S02] USETMAXREG.TRY_ALLOC.CTAPOOL UP0, 0xb0 ;\n [B0-----:R-:W-:Y:S05] @!UP0 BRA L_SPIN ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    let uset_hits = legality::rd13_usetmaxreg_lint(&uset_bad, "sm_120", Some(384));
    assert!(uset_hits.iter().any(|h| h["kind"] == "usetmaxreg_ungated_inc"));
    assert!(uset_hits.iter().any(|h| h["kind"] == "usetmaxreg_3wg_cap_504"), "3 * 176 = 528 > 504 must fail: {uset_hits:?}");

    let uset_ok = parse_k(".entry t\n .reg R0-R7\n [B------:R-:W-:Y:S08] BAR.SYNC.DEFER_BLOCKING 0x1, 0x100 ;\nL_SPIN:\n [B------:R-:W0:Y:S02] USETMAXREG.TRY_ALLOC.CTAPOOL UP0, 0xa8 ;\n [B0-----:R-:W-:Y:S05] @!UP0 BRA L_SPIN ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert!(legality::rd13_usetmaxreg_lint(&uset_ok, "sm_120", Some(384)).is_empty(), "gated 3*168=504 must pass");

    // 8. bar0_partial_count Trap 715
    let bar0_bad = parse_k(".entry t\n .reg R0-R7\n [B------:R-:W-:Y:S08] BAR.SYNC.DEFER_BLOCKING 0x0, 0x80 ;\n [B------:R-:W-:Y:S08] BAR.SYNC.DEFER_BLOCKING 0x0 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert_eq!(legality::rd13_bar0_partial_count_trap715(&bar0_bad).len(), 1);
    let bar0_ok = parse_k(".entry t\n .reg R0-R7\n [B------:R-:W-:Y:S08] BAR.SYNC.DEFER_BLOCKING 0x1, 0x80 ;\n [B------:R-:W-:Y:S08] BAR.SYNC.DEFER_BLOCKING 0x0 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert!(legality::rd13_bar0_partial_count_trap715(&bar0_ok).is_empty());

    // 9. expect_tx_20bit (2^20 -> rc=719)
    let tx_bad = parse_k(".entry t\n .reg R0-R7\n [B------:R-:W-:-:S01] MOV R4, 0x100000 ;\n [B------:R-:W-:-:S01] SYNCS.ARRIVE.TRANS64.A1T0 RZ, [UR4], R4 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert_eq!(legality::rd13_mbar_expect_tx_20bit(&tx_bad).len(), 1);
    let tx_ok = parse_k(".entry t\n .reg R0-R7\n [B------:R-:W-:-:S01] MOV R4, 0xfffff ;\n [B------:R-:W-:-:S01] SYNCS.ARRIVE.TRANS64.A1T0 RZ, [UR4], R4 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert!(legality::rd13_mbar_expect_tx_20bit(&tx_ok).is_empty());

    // 10. Dual-half SMEM checker: bit 16 (64 KiB) SM120 vs bit 17 (128 KiB) B300
    let smem120_same = parse_k(".entry t\n .reg R0-R15\n [B------:R-:W-:-:S01] UMOV UR4, 0x0 ;\n [B------:R-:W-:-:S01] MOV R10, 0x0 ;\n [B------:R-:W-:-:S01] UBLKCP.S.G [UR4], [UR6] ;\n [B------:R-:W-:-:S01] STS.128 [R10+0x4000], R4 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert_eq!(legality::rd12_tma_smem_partition_check(&smem120_same, "sm_120", Some(98_304)).len(), 1);
    let smem120_split = parse_k(".entry t\n .reg R0-R15\n [B------:R-:W-:-:S01] UMOV UR4, 0x0 ;\n [B------:R-:W-:-:S01] MOV R10, 0x0 ;\n [B------:R-:W-:-:S01] UBLKCP.S.G [UR4], [UR6] ;\n [B------:R-:W-:-:S01] STS.128 [R10+0x10000], R4 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert!(legality::rd12_tma_smem_partition_check(&smem120_split, "sm_120", Some(98_304)).is_empty());

    // On B300, 0x10000 (64 KiB SM120 cure!) STILL shares bit 17 == 0 -> MUST flag! 0x20000 clears!
    let smem103_64k = parse_k(".entry t\n .reg R0-R15\n [B------:R-:W-:-:S01] UMOV UR6, 0x0 ;\n [B------:R-:W-:-:S01] MOV R10, 0x0 ;\n [B------:R-:W-:-:S01] UBLKCP.G.S [UR4], [UR6] ;\n [B------:R-:W-:-:S01] LDS.128 R4, [R10+0x10000] ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert_eq!(legality::rd12_tma_smem_partition_check(&smem103_64k, "sm_103a", Some(229_376)).len(), 1);
    let smem103_128k = parse_k(".entry t\n .reg R0-R15\n [B------:R-:W-:-:S01] UMOV UR6, 0x0 ;\n [B------:R-:W-:-:S01] MOV R10, 0x0 ;\n [B------:R-:W-:-:S01] UBLKCP.G.S [UR4], [UR6] ;\n [B------:R-:W-:-:S01] LDS.128 R4, [R10+0x20000] ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert!(legality::rd12_tma_smem_partition_check(&smem103_128k, "sm_103a", Some(229_376)).is_empty());

    // Opposite-direction (W+R) inside single half is exempt on BOTH chips!
    let smem_opp = parse_k(".entry t\n .reg R0-R15\n [B------:R-:W-:-:S01] UMOV UR4, 0x0 ;\n [B------:R-:W-:-:S01] MOV R10, 0x0 ;\n [B------:R-:W-:-:S01] UBLKCP.S.G [UR4], [UR6] ;\n [B------:R-:W-:-:S01] LDSM.16.M88.4 R4, [R10+0x4000] ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert!(legality::rd12_tma_smem_partition_check(&smem_opp, "sm_120", Some(98_304)).is_empty());
    assert!(legality::rd12_tma_smem_partition_check(&smem_opp, "sm_103a", Some(229_376)).is_empty());

    // 11. TMA 7-swizzle 0x080 alignment checker
    assert_eq!(legality::rd13_tma_swizzle_alignment_check(0x480, "SWZ_128B"), Some("tma_swizzle_0x080_phase_shift_trap"));
    assert_eq!(legality::rd13_tma_swizzle_alignment_check(0x400, "SWZ_128B"), None);
    assert_eq!(legality::rd13_tma_swizzle_alignment_check(0x440, "SWZ_NONE"), Some("tma_smem_misaligned_128b_rc716"));

    // 12. SB0..SB5 54-op read+write warning (mixed W5 + R5 = 55 -> warns!)
    let mut sb_src = String::from(".entry sb54_rw\n .reg R0-R15\n");
    for _ in 0..30 {
        sb_src.push_str(" [B------:R-:W5:Y:S01] LDG.E R4, [R2.64] ;\n");
    }
    for _ in 0..25 {
        sb_src.push_str(" [B------:R5:W-:Y:S01] STG.E [R2.64], R4 ;\n");
    }
    sb_src.push_str(" [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    let sb_insns = parse_k(&sb_src);
    let sb_hits = legality::scoreboard_54_overflow_warnings(&sb_insns);
    assert_eq!(sb_hits.len(), 1);
    assert_eq!(sb_hits[0].bar, 5);
    assert_eq!(sb_hits[0].count, 55);
}

#[test]
fn rt3a_remediation_guards_and_encodings() {
    let (sm120, idx120) = load_arch("sm120");
    let (sm103, idx103) = load_arch("sm103a");
    let (sm100, idx100) = load_arch("sm100a");
    let dt103 = load_dep(DEP103_PATH);
    let parse_k = |src: &str| parse_sass_file_str_strict(src).unwrap().kernels[0].instructions.clone();

    // RT3A-01: LDG_R_dARI {128,64,32},E,LTC{64B,128B,256B},SM,STRONG across sm120/sm103a/sm100a
    // + exact witness 0x000ee2000c1ebd30_00000006100c7981 from glm54_loop_boundary_sm120.cubin.
    for (tbl, idx) in [(&sm120, &idx120), (&sm103, &idx103), (&sm100, &idx100)] {
        for spec in [
            "LDG.E.LTC64B.128.STRONG.SM R12, desc[UR6][R16.64]",
            "LDG.E.LTC128B.128.STRONG.SM R12, desc[UR6][R16.64]",
            "LDG.E.LTC256B.128.STRONG.SM R12, desc[UR6][R16.64]",
            "LDG.E.LTC64B.64.STRONG.SM R12, desc[UR6][R16.64+0x10]",
            "LDG.E.LTC128B.64.STRONG.SM R12, desc[UR6][R16.64+0x10]",
            "LDG.E.LTC256B.64.STRONG.SM R12, desc[UR6][R16.64+0x10]",
            "LDG.E.LTC64B.STRONG.SM R12, desc[UR6][R16.64+0x20]",
            "LDG.E.LTC128B.STRONG.SM R12, desc[UR6][R16.64+0x20]",
            "LDG.E.LTC256B.STRONG.SM R12, desc[UR6][R16.64+0x20]",
        ] {
            let w = roundtrip(tbl, idx, spec);
            assert_eq!(w & 0xfff, 0x981, "{spec}: opcode 0x981");
        }
    }
    let witness: u128 = 0x000ee200_0c1ebd30_00000006_100c7981;
    let d_wit = idx120.decode(witness, 0, &sm120).expect("witness must decode on sm120");
    assert_eq!(d_wit.key, "LDG_R_dARI");
    assert_eq!(d_wit.mod_group, "128,E,LTC256B,SM,STRONG");
    let wit_text = to_sass_lossless(&d_wit);
    assert!(wit_text.starts_with("LDG.E.LTC256B.128.STRONG.SM "), "got: {wit_text}");
    let re_ins = parse_sass(&wit_text, 0).unwrap();
    let re_w = encode_instruction(&re_ins, &sm120).unwrap();
    assert_eq!(re_w & INSN_MASK, witness & INSN_MASK, "witness bit-exact roundtrip");

    // RT3A-02: legality::compare fails closed when lowering B300 BAR.SYNC.DEFER_BLOCKING S08 -> S07
    // and when introducing a usetmaxreg_ungated_inc severity=="error" finding.
    let bar_s08 = parse_k(".entry b300_bar\n .reg R0-R7\n [B------:R-:W-:Y:S08] BAR.SYNC.DEFER_BLOCKING 0x0 ;\n [B------:R-:W-:Y:S06] MEMBAR.SC.CTA ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    let bar_s07 = parse_k(".entry b300_bar\n .reg R0-R7\n [B------:R-:W-:Y:S07] BAR.SYNC.DEFER_BLOCKING 0x0 ;\n [B------:R-:W-:Y:S06] MEMBAR.SC.CTA ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    let rep_seed = legality::report("b300_bar", &bar_s08, None, &dt103);
    let rep_cand = legality::report("b300_bar", &bar_s07, None, &dt103);
    let diff = legality::compare(&rep_seed, &rep_cand);
    assert!(!diff.is_clean(), "lowering B300 BAR.SYNC.DEFER_BLOCKING S08 -> S07 MUST fail legality::compare: {diff:?}");
    assert!(
        diff.new.iter().any(|f| f.list == "bar_defer_blocking_slip_past"),
        "expected bar_defer_blocking_slip_past finding in diff.new: {diff:?}"
    );
    // Also verify usetmaxreg_ungated_inc severity=="error" gate in compare():
    let mut rep_uset_cand = rep_seed.clone();
    rep_uset_cand["usetmaxreg_ungated_inc"] = serde_json::json!([{
        "kind": "usetmaxreg_3wg_cap_504",
        "severity": "error",
        "at": 0,
        "text": "USETMAXREG.TRY_ALLOC.CTAPOOL UP0, 0xb0 ;",
    }]);
    let diff_uset = legality::compare(&rep_seed, &rep_uset_cand);
    assert!(!diff_uset.is_clean() && diff_uset.new.iter().any(|f| f.list == "usetmaxreg_ungated_inc"));

    // RT3A-03: silicon_status="TRAP_715*" enforced fail-closed in encoder/assembler while decode stays alive.
    let ffma2_ins = parse_sass("FFMA2 R4, R6, R8, R10", 0).unwrap();
    let enc_err = encode_instruction(&ffma2_ins, &sm120)
        .expect_err("FFMA2 encode MUST fail closed on sm120")
        .to_string();
    assert!(
        enc_err.contains("TRAP_715"),
        "FFMA2 sm120 refusal must cite TRAP_715: {enc_err}"
    );
    let asm_err = cubit::assemble("FFMA2 R4, R6, R8, R10 ;\nEXIT ;\n", 0, &sm120)
        .expect_err("FFMA2 assemble MUST fail closed on sm120")
        .to_string();
    assert!(
        asm_err.contains("TRAP_715"),
        "FFMA2 sm120 assemble refusal must cite TRAP_715: {asm_err}"
    );
    // Forensic decode still succeeds on sm120!
    let ffma2_word: u128 = 0x000fc200_0000000a_00000008_06047249;
    let d_ffma2 = idx120.decode(ffma2_word, 0, &sm120).expect("forensic decode of FFMA2 must stay alive on sm120");
    assert_eq!(d_ffma2.key, "FFMA2_R_R_R_R");
    // And FFMA2 still encodes normally on sm103a!
    let ffma2_b300 = parse_sass("FFMA2 R4, R6.F32x2.HI_LO, R8.F32, R10.F32", 0).unwrap();
    assert!(encode_instruction(&ffma2_b300, &sm103).is_ok(), "FFMA2 must still encode on sm103a");

    // RT3A-07: rd12_tma_smem_partition_check never resolves unknown base_reg/ur_reg to Some(offset)/Some(0)
    // and only flags when dyn_smem_bytes >= split_bytes OR resolved addrs explicitly prove >= split_bytes.
    let dyn_base = parse_k(".entry t\n .reg R0-R15\n [B------:R-:W-:-:S01] UMOV UR4, 0x0 ;\n [B------:R-:W-:-:S01] UBLKCP.S.G [UR4], [UR6] ;\n [B------:R-:W-:-:S01] STS.128 [R10], R4 ;\n [B------:R-:W-:-:S01] STS.128 [R10+0x4000], R4 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert!(
        legality::rd12_tma_smem_partition_check(&dyn_base, "sm_120", Some(98_304)).is_empty(),
        "unknown dynamic base_reg R10 must return None and never false-positive"
    );
    let dyn_ur = parse_k(".entry t\n .reg R0-R15\n [B------:R-:W-:-:S01] MOV R10, 0x0 ;\n [B------:R-:W-:-:S01] UBLKCP.S.G [UR4], [UR6] ;\n [B------:R-:W-:-:S01] STS.128 [R10+0x4000], R4 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert!(
        legality::rd12_tma_smem_partition_check(&dyn_ur, "sm_120", Some(98_304)).is_empty(),
        "unknown dynamic ur_reg UR4 must return None and never false-positive"
    );
    let low_unknown_sz = parse_k(".entry t\n .reg R0-R15\n [B------:R-:W-:-:S01] UMOV UR4, 0x0 ;\n [B------:R-:W-:-:S01] MOV R10, 0x0 ;\n [B------:R-:W-:-:S01] UBLKCP.S.G [UR4], [UR6] ;\n [B------:R-:W-:-:S01] STS.128 [R10+0x4000], R4 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert!(
        legality::rd12_tma_smem_partition_check(&low_unknown_sz, "sm_120", None).is_empty(),
        "dyn_smem_bytes=None with all resolved addrs < 64 KiB must NOT false-positive"
    );
    let high_unknown_sz = parse_k(".entry t\n .reg R0-R15\n [B------:R-:W-:-:S01] UMOV UR4, 0x10000 ;\n [B------:R-:W-:-:S01] MOV R10, 0x10000 ;\n [B------:R-:W-:-:S01] UBLKCP.S.G [UR4], [UR6] ;\n [B------:R-:W-:-:S01] STS.128 [R10+0x4000], R4 ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert_eq!(
        legality::rd12_tma_smem_partition_check(&high_unknown_sz, "sm_120", None).len(),
        1,
        "dyn_smem_bytes=None with resolved addrs explicitly >= split_bytes sharing upper half MUST flag"
    );

    // RT3A-08: rd13_usetmaxreg_lint must NOT flag forward branches after USETMAXREG.TRY_ALLOC.
    let uset_fwd = parse_k(".entry t\n .reg R0-R7\n [B------:R-:W0:Y:S02] USETMAXREG.TRY_ALLOC.CTAPOOL UP0, 0xa8 ;\n [B0-----:R-:W-:Y:S05] @!UP0 BRA L_FALLBACK ;\n [B------:R-:W-:-:S01] NOP ;\nL_FALLBACK:\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert!(
        legality::rd13_usetmaxreg_lint(&uset_fwd, "sm_120", Some(384)).is_empty(),
        "forward branch after TRY_ALLOC must NOT be classified as ungated spin-wait loop"
    );

    // RT3A-09: unwaited_lds_addr_overwrites respects in-order MIO batch coalescing.
    let lds_coalesced_rb = parse_k(".entry t\n .reg R0-R23\n [B------:R-:W-:-:S01] STG.E [R2.64], R4 ;\n [B------:R-:W-:-:S01] LDS.128 R8, [R20] ;\n [B------:R0:W-:-:S01] LDS.128 R12, [R20+0x10] ;\n [B0-----:R-:W-:-:S01] IADD3 R20, R20, 0x20, RZ ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert!(
        legality::unwaited_lds_addr_overwrites(&lds_coalesced_rb).is_empty(),
        "later unguarded LDS arming R0 + waited [B0] before overwrite drains earlier in-order LDS"
    );
    let lds_coalesced_wb = parse_k(".entry t\n .reg R0-R23\n [B------:R-:W-:-:S01] STG.E [R2.64], R4 ;\n [B------:R-:W-:-:S01] LDS.128 R8, [R20] ;\n [B------:R-:W1:-:S01] LDS.128 R12, [R20+0x10] ;\n [B-1----:R-:W-:-:S01] IADD3 R20, R20, 0x20, RZ ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert!(
        legality::unwaited_lds_addr_overwrites(&lds_coalesced_wb).is_empty(),
        "later unguarded LDS arming W1 + waited [B1] before overwrite drains earlier in-order LDS"
    );
    let lds_guarded_later = parse_k(".entry t\n .reg R0-R23\n [B------:R-:W-:-:S01] STG.E [R2.64], R4 ;\n [B------:R-:W-:-:S01] LDS.128 R8, [R20] ;\n [B------:R0:W-:-:S01] @P0 LDS.128 R12, [R20+0x10] ;\n [B0-----:R-:W-:-:S01] IADD3 R20, R20, 0x20, RZ ;\n [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    assert_eq!(
        legality::unwaited_lds_addr_overwrites(&lds_guarded_later).len(),
        1,
        "guarded later @P0 LDS may not execute and MUST NOT clear earlier unguarded LDS"
    );
}
