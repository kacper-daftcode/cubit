//! Red-first tests for `cr18` RD5-RD6 silicon laws (`A116` / `A117` / `A118`):
//! 1. `R2UR` ignores hardware `W0..W5`/`B0..B5` scoreboards (`left_to_its_barrier` soundness fix);
//! 2. `FHADD` 4-cycle silicon latency cells on both `sm_103a` and `sm_120`;
//! 3. `cost_sm103a.json` & `cost_sm120.json` RD5-RD6 credits, ceilings, anti-pairing, and I$ limits;
//! 4. `isa9` backfills on `sm121a` (`MXINT8`, `E3M4`, `OMMA.SF` `4X` `E0M3`, `F2FP` `E0M3`) & `sm100a` (`F2FP` `E0M3` non-`.RS`).

use cubit::{
    decoder::DecodeIndex,
    dep_stall::{self, DepLatTable},
    encoder::encode_instruction,
    parser::parse_sass,
    printer::to_sass_lossless,
    sass_file::parse_sass_file_str_strict,
    sched::CostModel,
    table::IsaTable,
};
use serde_json::Value;
use std::path::Path;

const INSN_MASK: u128 = (1u128 << 105) - 1;
const COST103_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/cost_sm103a.json");
const COST120_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/cost_sm120.json");

fn load_arch(name: &str) -> (IsaTable, DecodeIndex) {
    let table = IsaTable::load(Path::new(&format!("tables/{name}.json"))).unwrap();
    let index = DecodeIndex::build(&table);
    (table, index)
}

fn roundtrip_exact(table: &IsaTable, index: &DecodeIndex, text: &str) -> u128 {
    let insn = parse_sass(text, 0).unwrap_or_else(|e| panic!("parse failed `{text}`: {e}"));
    let word = encode_instruction(&insn, table)
        .unwrap_or_else(|e| panic!("encode failed `{text}`: {e}"));
    let dec = index
        .decode(word, 0, table)
        .unwrap_or_else(|e| panic!("decode failed `{text}` ({word:032x}): {e}"));
    let printed = to_sass_lossless(&dec);
    assert_eq!(printed, text, "text parity mismatch for `{text}` ({word:032x})");
    let insn2 = parse_sass(&printed, 0).unwrap();
    let word2 = encode_instruction(&insn2, table).unwrap();
    assert_eq!(word2 & INSN_MASK, word & INSN_MASK, "word identity mismatch for `{text}`");
    word
}

#[test]
fn cr18_r2ur_ignores_w0_b0_and_enforces_fixed_8c_10c_floors() {
    let src = "\
.entry r2ur_sb_test
    .reg R0-R31
    .param u64 out
    [B------:R-:W0:Y:S06] R2UR UR10, R23 ;
    [B0-----:R-:W-:Y:S01] UIADD3 UR8, UPT, UPT, UR10, 0x1, URZ ;
    [B------:R-:W0:Y:S08] R2UR UR12, R23 ;
    [B0-----:R-:W-:Y:S01] FFMA R4, R2, R3, UR12 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    for (spec, sm) in [("sm120", 120u32), ("sm103a", 103u32)] {
        let dt = DepLatTable::from_spec(spec, sm).unwrap();
        let insns = parse_sass_file_str_strict(src).unwrap().kernels[0]
            .instructions
            .clone();

        let viol = dep_stall::check(&insns, &dt);
        assert_eq!(
            viol.len(),
            2,
            "{spec}: R2UR ignores W0/B0 and must report 2 fixed-latency violations: {viol:?}"
        );
        assert_eq!(
            (viol[0].producer, viol[0].consumer, viol[0].have, viol[0].need),
            (0, 1, 6, 8),
            "{spec}: R2UR -> UIADD3 must require 8c despite W0/B0"
        );
        assert_eq!(
            (viol[1].producer, viol[1].consumer, viol[1].have, viol[1].need),
            (2, 3, 8, 10),
            "{spec}: R2UR -> FFMA must require 10c despite W0/B0"
        );

        let mut fixed = insns.clone();
        for i in &mut fixed {
            i.hand_sched = false;
        }
        dep_stall::apply(&mut fixed, &dt);
        assert_eq!(fixed[0].ctrl.stall, 8, "{spec}: R2UR -> UIADD3 raised to S08");
        assert_eq!(fixed[2].ctrl.stall, 10, "{spec}: R2UR -> FFMA raised to S10");
        assert!(
            dep_stall::check(&fixed, &dt).is_empty(),
            "{spec}: DEP_VERIFY must be clean after dep_stall::apply"
        );
    }
}

#[test]
fn cr18_fhadd_4c_silicon_cells_on_sm103a_and_sm120() {
    let consumers = [
        "FHADD.BF16 R10, R4, R8 ;",
        "FHADD.BF16 R10, R8, R4 ;",
        "FFMA R10, R4, R8, R12 ;",
        "FFMA R10, R8, R4, R12 ;",
        "FFMA R10, R8, R12, R4 ;",
        "FADD R10, R4, R8 ;",
        "FADD R10, R8, R4 ;",
        "FMUL R10, R4, R8 ;",
    ];

    for (spec, sm) in [("sm103a", 103u32), ("sm120", 120u32)] {
        let dt = DepLatTable::from_spec(spec, sm).unwrap();
        for ctext in consumers {
            let pair_src = format!(
                ".entry fhadd_pair\n    .reg R0-R15\n    .param u64 out\n    [B------:R-:W-:Y:S01] FHADD.BF16 R4, R6, R8 ;\n    [B------:R-:W-:Y:S01] {ctext}\n    [B------:R-:W-:-:S05] EXIT ;\n.endentry\n"
            );
            let pair_insns = parse_sass_file_str_strict(&pair_src).unwrap().kernels[0]
                .instructions
                .clone();
            let edges = dep_stall::usage(&pair_insns, &dt);
            let e = edges
                .iter()
                .find(|u| u.producer == 0 && u.consumer == 1)
                .unwrap_or_else(|| panic!("{spec}: missing edge for `{ctext}`: {edges:?}"));
            assert_eq!(
                (e.need, e.defaulted),
                (4, false),
                "{spec}: FHADD.BF16 -> `{ctext}` must price at exact (4, false), got {e:?}"
            );
        }

        // End-to-end FHADD.BF16 reduction chain under dep_stall::apply + encode/decode roundtrip.
        let src = "\
.entry fhadd_chain
    .reg R0-R15
    .param u64 out
    [B------:R-:W-:Y:S01] FHADD.BF16 R4, R6, R8 ;
    [B------:R-:W-:Y:S01] FHADD.BF16 R4, R6, R4 ;
    [B------:R-:W-:Y:S01] FADD R10, R4, R8 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
        let mut insns = parse_sass_file_str_strict(src).unwrap().kernels[0]
            .instructions
            .clone();
        for i in &mut insns {
            i.hand_sched = false;
        }
        dep_stall::apply(&mut insns, &dt);
        assert_eq!(insns[0].ctrl.stall, 4, "{spec}: FHADD -> FHADD stall == 4");
        assert_eq!(insns[1].ctrl.stall, 4, "{spec}: FHADD -> FADD stall == 4");
        assert!(dep_stall::check(&insns, &dt).is_empty(), "{spec}: DEP_VERIFY clean");

        let (tbl, idx) = load_arch(spec);
        for w in &insns[..3] {
            let encoded = encode_instruction(w, &tbl).unwrap();
            let decoded = idx.decode(encoded, 0, &tbl).unwrap();
            let printed = to_sass_lossless(&decoded);
            let reparsed = parse_sass(&printed, 0).unwrap();
            let reenc = encode_instruction(&reparsed, &tbl).unwrap();
            assert_eq!(reenc & INSN_MASK, encoded & INSN_MASK, "{spec}: FHADD roundtrip");
        }
    }
}

#[test]
fn cr18_cost_sm103a_sts128_throttle_tmu_half_bus_credux_utcshift_and_icache() {
    let raw103: Value =
        serde_json::from_str(&std::fs::read_to_string(COST103_PATH).unwrap()).unwrap();
    let cm103 = CostModel::load(Path::new(COST103_PATH)).unwrap();
    let cm103_tbl = CostModel::load(Path::new("tables/sm103a.json")).unwrap();

    // sm103a.json["cost_model"] must match tables/cost_sm103a.json byte-for-key!
    let raw_tbl: Value = serde_json::from_slice(
        &cubit::table::read_table_bytes(Path::new("tables/sm103a.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        raw103, raw_tbl["cost_model"],
        "tables/cost_sm103a.json must equal sm103a.json[cost_model]"
    );

    let mut def = 0usize;
    let c_sts128 = cm103.credit_of(&parse_sass("STS.128 [R4], R8", 0).unwrap(), &mut def);
    let c_sts64 = cm103.credit_of(&parse_sass("STS.64 [R4], R8", 0).unwrap(), &mut def);
    let c_stsm4 = cm103.credit_of(&parse_sass("STSM.16.M88.4 [R4], R8", 0).unwrap(), &mut def);
    let c_stsm2 = cm103.credit_of(&parse_sass("STSM.16.M88.2 [R4], R8", 0).unwrap(), &mut def);
    let c_tex = cm103.credit_of(&parse_sass("TEX.B.NODEP R4, R8, RZ, 0x0, 2D, 0xf", 0).unwrap(), &mut def);
    let c_tld = cm103.credit_of(&parse_sass("TLD.B.LZ.P R4, R8, RZ, 0x0, 2D, 0xf", 0).unwrap(), &mut def);
    let c_tld4 = cm103.credit_of(&parse_sass("TLD4.B.R.NODEP R4, R8, RZ, 0x0, 2D, 0xf", 0).unwrap(), &mut def);
    let c_credux = cm103.credit_of(&parse_sass("CREDUX.MAX.F32 UR4, R8", 0).unwrap(), &mut def);
    let c_redux = cm103.credit_of(&parse_sass("REDUX.SUM.S32 UR4, R8", 0).unwrap(), &mut def);
    let c_utcshift = cm103.credit_of(&parse_sass("UTCSHIFT.DOWN 0x0", 0).unwrap(), &mut def);
    assert_eq!(def, 0, "all RD5-RD6 credits must be explicitly priced");

    assert!((c_sts128 - 1.143).abs() < 1e-9 && (c_sts64 - 1.0).abs() < 1e-9 && c_sts128 > c_sts64);
    assert!((c_stsm4 - 1.143).abs() < 1e-9 && (c_stsm2 - 1.0).abs() < 1e-9 && c_stsm4 > c_stsm2);
    assert!((c_tex - 2.0).abs() < 1e-9 && (c_tld - 2.0).abs() < 1e-9 && (c_tld4 - 4.0).abs() < 1e-9);
    assert!((c_credux - 1.0).abs() < 1e-9 && (c_redux - 3.0).abs() < 1e-9 && c_credux < c_redux);
    assert!((c_utcshift - 12.05).abs() < 1e-9);

    assert_eq!(raw103["icache_limits"]["l1_kb_per_tpc"].as_u64(), Some(32));
    assert_eq!(raw103["icache_limits"]["warn_threshold_bytes"].as_u64(), Some(32768));
    assert_eq!(raw103["var_latency_hide_cy"]["LDC"].as_f64(), Some(28.0));
    assert_eq!(raw103["var_latency_hide_cy"]["LDCU"].as_f64(), Some(10.0));
    assert_eq!(raw103["var_latency_hide_cy"]["CREDUX"].as_f64(), Some(18.0));
    assert_eq!(raw103["var_latency_hide_cy"]["REDUX"].as_f64(), Some(44.0));
    assert_eq!(raw103["var_latency_hide_cy"]["TEX"].as_f64(), Some(122.0));
    assert_eq!(raw103["var_latency_hide_cy"]["TLD"].as_f64(), Some(122.0));
    assert_eq!(raw103["var_latency_hide_cy"]["TLD4"].as_f64(), Some(176.0));

    let shift_ins = parse_sass("UTCSHIFT.DOWN 0x0", 0).unwrap();
    let mma_ins = parse_sass("UTCHMMA.16x256x16.F32.BF16 tmem[UR4], gdesc[UR6], gdesc[UR8], idesc[UR10], UP0", 0).unwrap();
    assert!((cm103.adjacent_penalty_cy(&shift_ins, &mma_ins) - 31.0).abs() < 1e-9);
    assert!((cm103_tbl.adjacent_penalty_cy(&shift_ins, &mma_ins) - 31.0).abs() < 1e-9);

    let raw120: Value =
        serde_json::from_str(&std::fs::read_to_string(COST120_PATH).unwrap()).unwrap();
    assert_eq!(raw120["var_latency_hide_cy"]["LDC"].as_f64(), Some(28.0));
    assert_eq!(raw120["var_latency_hide_cy"]["LDCU"].as_f64(), Some(10.0));
    assert_eq!(raw120["var_latency_hide_cy"]["REDUX"].as_f64(), Some(45.0));
    assert_eq!(raw120["var_latency_hide_cy"]["SHFL"].as_f64(), Some(29.0));
    assert_eq!(raw120["credits"]["FHADD"].as_f64(), Some(1.0));
}

#[test]
fn cr18_isa9_backfill_sm121a_and_sm100a_roundtrip() {
    let (sm121a, idx121a) = load_arch("sm121a");
    let (sm100a, idx100a) = load_arch("sm100a");
    let (sm120, _) = load_arch("sm120");
    let (sm103a, _) = load_arch("sm103a");

    // 1. sm121a 0x47e MXINT8 roundtrip + parity with sm120
    let mx_text = "QMMA.SF.16832.F32.MXINT8.MXINT8.E8 R4, R8, R12, R16, R20, R24, UR4";
    let w_mx_121 = roundtrip_exact(&sm121a, &idx121a, mx_text);
    let w_mx_120 = encode_instruction(&parse_sass(mx_text, 0).unwrap(), &sm120).unwrap();
    assert_eq!((w_mx_121 & 0xfff) as u32, 0x47e);
    assert_eq!(w_mx_121 & INSN_MASK, w_mx_120 & INSN_MASK);

    // 2. sm121a E3M4 A<->B fixed roundtrip
    let e3m4_ab = "@P2 QMMA.SF.16832.F32.E3M4.E4M3.E8 R16, -R24, -R32.reuse, R40, R48, R56.reuse, UR18";
    let w_e3m4_a = roundtrip_exact(&sm121a, &idx121a, e3m4_ab);
    assert_ne!(((w_e3m4_a >> 64) as u64) & 0x0004_0000, 0, "A=E3M4 hi[18]");
    assert_eq!(((w_e3m4_a >> 64) as u64) & 0x0010_0000, 0, "A=E3M4 !hi[20]");

    // 3. sm121a OMMA.SF 4X E0M3 roundtrip + 2X rejected
    let omma_dense = "OMMA.SF.16864.F32.E0M3.E2M1.E8.4X R16, R24, R32, R40, R48, R56, UR18";
    let omma_sparse = "OMMA.SF.SP.168128.F32.E0M3.E0M3.UE4M3.4X R16, R24, R32, R40, UP2, R48, R56, URZ, 0x3";
    assert_eq!((roundtrip_exact(&sm121a, &idx121a, omma_dense) & 0xfff) as u32, 0x47f);
    assert_eq!((roundtrip_exact(&sm121a, &idx121a, omma_sparse) & 0xfff) as u32, 0x47f);
    let bad_2x = parse_sass("OMMA.SF.16864.F32.E0M3.E0M3.E8 R16, R24, R32, R40, R48, R56, UR4", 0).unwrap();
    assert!(encode_instruction(&bad_2x, &sm121a).is_err(), "sm121a must reject 2X E0M3");

    // 4. sm121a & sm100a all 12 non-.RS F2FP E0M3 forms roundtrip + .RS strictly rejected on BOTH!
    let f2fp_12 = [
        "F2FP.BF16.E0M3.UNPACK_B R16, R32.B3, R40.B0",
        "F2FP.RELU.BF16.E0M3.UNPACK_B R16, R32.B1, R40.H0",
        "F2FP.SATFINITE.BF16.E0M3.UNPACK_B R16, R32.B2, R40.H1",
        "F2FP.SATFINITE.RELU.BF16.E0M3.UNPACK_B R16, R32, R40.B3",
        "F2FP.F16.E0M3.UNPACK_B R16, R32.B3",
        "F2FP.RELU.F16.E0M3.UNPACK_B R16, R32",
        "F2FP.SATFINITE.E0M3.F32.PACK_AB_MERGE_C R16, R24, R32, R40",
        "F2FP.SATFINITE.RELU.E0M3.F32.PACK_AB_MERGE_C R16, R24, R32, R40",
        "F2FP.SATFINITE.E0M3.F16.UNPACK_B_MERGE_C R16, R32, R40",
        "F2FP.SATFINITE.RELU.E0M3.F16.UNPACK_B_MERGE_C R16, R32, R40",
        "F2FP.SATFINITE.E0M3.BF16.UNPACK_B_MERGE_C R16, R32, R40",
        "F2FP.SATFINITE.RELU.E0M3.BF16.UNPACK_B_MERGE_C R16, R32, R40",
    ];
    for text in f2fp_12 {
        let w121 = roundtrip_exact(&sm121a, &idx121a, text);
        let w100 = roundtrip_exact(&sm100a, &idx100a, text);
        let w103 = encode_instruction(&parse_sass(text, 0).unwrap(), &sm103a).unwrap();
        assert_eq!(w121 & INSN_MASK, w103 & INSN_MASK, "sm121a parity `{text}`");
        assert_eq!(w100 & INSN_MASK, w103 & INSN_MASK, "sm100a parity `{text}`");
    }

    for rs_text in [
        "F2FP.E0M3.F32.PACK_AB_MERGE_C.RS R16, R24, R32, R40",
        "F2FP.SATFINITE.E0M3.F32.PACK_AB_MERGE_C.RS R16, R24, R32, R40",
        "F2FP.E0M3.F32.MERGE_C.RS R16, R24, R32, R40",
        "F2FP.SATFINITE.RELU.E0M3.F32.MERGE_C.RS R16, R24, R32, R40",
    ] {
        let parsed = parse_sass(rs_text, 0).unwrap();
        let w103 = encode_instruction(&parsed, &sm103a).unwrap();
        assert!(encode_instruction(&parsed, &sm100a).is_err(), "sm100a must reject .RS `{rs_text}`");
        assert!(idx100a.decode(w103, 0, &sm100a).is_err(), "sm100a decode must reject .RS");
        assert!(encode_instruction(&parsed, &sm121a).is_err(), "sm121a must reject .RS `{rs_text}`");
        assert!(idx121a.decode(w103, 0, &sm121a).is_err(), "sm121a decode must reject .RS");
    }
}
