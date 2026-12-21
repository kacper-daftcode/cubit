//! Red-first tests for `cr18` RD5-RD6 silicon laws (`A116` / `A117` / `A118`):
//! 1. `R2UR` ignores hardware `W0..W5`/`B0..B5` scoreboards (`left_to_its_barrier` + `legality` advisory);
//! 2. `FHADD` 4-cycle silicon latency cells on both `sm_103a` and `sm_120`;
//! 3. Single 64-bit-pair URF read port cost model (`max(II_ALU, r_64)`) on `sm_120` & `sm_103a`;
//! 4. `cost_sm103a.json` & `cost_sm120.json` RD5-RD6 credits, ceilings, anti-pairing, and I$ limits;
//! 5. `BAR.SYNC.DEFER_BLOCKING` slip-past + `sm_103a` `STS.128` throttle & 32 KB I$ advisories;
//! 6. Opt-in `sm_120`-only `CUBIT_SM120_SHFL_FFMA_Y0=1|s2` 1-bit `hi[45]: 1->0` pass;
//! 7. `isa9` backfills on `sm121a` (`MXINT8`, `E3M4`, `OMMA.SF` `4X` `E0M3`, `F2FP` `E0M3`) & `sm100a` (`F2FP` `E0M3` non-`.RS`).

use cubit::{
    decoder::DecodeIndex,
    dep_stall::{self, DepLatTable},
    encoder::encode_instruction,
    legality,
    parser::parse_sass,
    pipeline::{self, AsmOptions},
    printer::to_sass_lossless,
    sass_file::parse_sass_file_str_strict,
    sched::{urf_distinct_128b_source_quads, CostModel, Tier2CostHints},
    sched_config::{self, SchedConfig},
    table::IsaTable,
};
use serde_json::{json, Value};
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

        let rep = legality::report("r2ur_sb_test", &insns, None, &dt);
        let hits = rep["r2ur_scoreboard_ignored"]
            .as_array()
            .unwrap_or_else(|| panic!("{spec}: legality::report missing r2ur_scoreboard_ignored: {rep}"));
        let idxs: Vec<u64> = hits.iter().filter_map(|h| h["at"].as_u64()).collect();
        assert_eq!(idxs, vec![0, 2], "{spec}: both R2UR W0 sites must be flagged");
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

#[test]
fn cr18_single_64b_urf_read_port_cost_model_sm120_and_sm103a() {
    let cm120 = CostModel::load(Path::new(COST120_PATH)).unwrap();
    let cm103 = CostModel::load(Path::new(COST103_PATH)).unwrap();
    let h120 = Tier2CostHints::sm120();
    let h103 = Tier2CostHints::sm103a();

    // Migrated to RD7 #024 single 128-bit aligned quad URF read port (UR >> 2, Q_k = UR[4k:4k+3]).
    let cases = [
        ("UMOV UR8, UR4", 1usize, 1.0, 1.0),
        ("UIADD3 UR8, UPT, UPT, UR4, 0x1, URZ", 1usize, 1.0, 2.0),
        ("UIADD3 UR8, UPT, UPT, UR4, UR5, URZ", 1usize, 1.0, 2.0),
        ("UIADD3 UR8, UPT, UPT, UR4, UR6, UR7", 1usize, 1.0, 2.0),
        ("UIADD3 UR8, UPT, UPT, UR4, UR9, URZ", 2usize, 2.0, 2.0),
        ("UIADD3 UR8, UPT, UPT, UR4, UR9, UR14", 3usize, 3.0, 3.0),
    ];

    for (text, want_r128, want120, want103) in cases {
        let ins = parse_sass(text, 0).unwrap();
        assert_eq!(
            urf_distinct_128b_source_quads(&ins),
            want_r128,
            "r_128 mismatch for `{text}`"
        );
        let mut d120 = 0usize;
        let mut d103 = 0usize;
        let got120 = cm120.credit_of(&ins, &mut d120);
        let got103 = cm103.effective_credit_of(&ins, &mut d103);
        assert_eq!(d120, 0, "sm120 credit must not default for `{text}`");
        assert_eq!(d103, 0, "sm103a credit must not default for `{text}`");
        assert!(
            (got120 - want120).abs() < 1e-9,
            "sm120 credit_of(`{text}`): want {want120}, got {got120}"
        );
        assert!(
            (got103 - want103).abs() < 1e-9,
            "sm103a credit_of(`{text}`): want {want103}, got {got103}"
        );
        assert!(
            (h120.urf_port_cy(&ins) - want120).abs() < 1e-9,
            "sm120 Tier2CostHints::urf_port_cy(`{text}`)"
        );
        assert!(
            (h103.urf_port_cy(&ins) - want103).abs() < 1e-9,
            "sm103a Tier2CostHints::urf_port_cy(`{text}`)"
        );
    }

    // Legacy CostModel fixture without `urf_128b_quad_read_port` stays backward-compatible.
    let legacy = CostModel::from_str_json(
        r#"{"arch":"sm_120","quantum_cy":4.0,"dep_link_latency_slots":4.0,"credits_default":1.0,"credits":{"UIADD3":1.0}}"#,
    )
    .unwrap();
    assert!(legacy.urf_128b_quad_read_port.is_none());
    let mut def = 0usize;
    let ins3 = parse_sass("UIADD3 UR8, UPT, UPT, UR4, UR9, UR14", 0).unwrap();
    assert!((legacy.credit_of(&ins3, &mut def) - 1.0).abs() < 1e-9);
}

#[test]
fn cr18_bar_sync_defer_blocking_slip_past_and_b300_advisories() {
    let dt120 = DepLatTable::from_spec("sm120", 120).unwrap();
    let dt103 = DepLatTable::from_spec("sm103a", 103).unwrap();

    // (a) BAR.SYNC.DEFER_BLOCKING -> CS2R slips past (HIGH severity)
    let slip_src = "\
.entry bar_slip
    .reg R0-R15
    .param u64 out
    [B------:R-:W-:Y:S01] BAR.SYNC.DEFER_BLOCKING 0x1, 0x40 ;
    [B------:R-:W-:Y:S01] CS2R R2, SR_CLOCKLO ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let slip_insns = parse_sass_file_str_strict(slip_src).unwrap().kernels[0].instructions.clone();
    let rep_slip = legality::report("bar_slip", &slip_insns, None, &dt120);
    let slips = rep_slip["bar_defer_blocking_slip_past"]
        .as_array()
        .unwrap_or_else(|| panic!("expected bar_defer_blocking_slip_past finding: {rep_slip}"));
    assert_eq!(slips.len(), 1);
    assert_eq!(slips[0]["severity"].as_str(), Some("high"));
    assert_eq!(slips[0]["bar_at"].as_u64(), Some(0));
    assert_eq!(slips[0]["slip_at"].as_u64(), Some(1));

    // (b) MEMBAR.SC.CTA blocks before CS2R -> 0 slip-past (field omitted)
    let membar_src = "\
.entry bar_membar_ok
    .reg R0-R15
    .param u64 out
    [B------:R-:W-:Y:S01] BAR.SYNC.DEFER_BLOCKING 0x1, 0x40 ;
    [B------:R-:W-:Y:S01] MEMBAR.SC.CTA ;
    [B------:R-:W-:Y:S01] CS2R R2, SR_CLOCKLO ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let membar_insns = parse_sass_file_str_strict(membar_src).unwrap().kernels[0].instructions.clone();
    let rep_membar = legality::report("bar_membar_ok", &membar_insns, None, &dt120);
    assert!(
        rep_membar.get("bar_defer_blocking_slip_past").is_none(),
        "MEMBAR.SC.CTA must block BAR.SYNC.DEFER_BLOCKING before CS2R: {rep_membar}"
    );

    // (c) WARPSYNC.ALL blocks before CS2UR -> 0 slip-past (field omitted)
    let ws_src = "\
.entry bar_warpsync_ok
    .reg R0-R15
    .param u64 out
    [B------:R-:W-:Y:S01] BAR.SYNC.DEFER_BLOCKING 0x1, 0x40 ;
    [B------:R-:W-:Y:S01] WARPSYNC.ALL ;
    [B------:R-:W-:Y:S01] CS2UR UR6, SR_CLOCKLO ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let ws_insns = parse_sass_file_str_strict(ws_src).unwrap().kernels[0].instructions.clone();
    let rep_ws = legality::report("bar_warpsync_ok", &ws_insns, None, &dt103);
    assert!(
        rep_ws.get("bar_defer_blocking_slip_past").is_none(),
        "WARPSYNC.ALL must block BAR.SYNC.DEFER_BLOCKING before CS2UR: {rep_ws}"
    );

    // (d) 8x back-to-back STS.128 fires sm103a_sts128_throttle_bursts on sm_103a ONLY
    let sts_src = "\
.entry sts128_burst
    .reg R0-R15
    .param u64 out
    [B------:R-:W-:Y:S01] STS.128 [R2+0x0], R4 ;
    [B------:R-:W-:Y:S01] STS.128 [R2+0x10], R4 ;
    [B------:R-:W-:Y:S01] STS.128 [R2+0x20], R4 ;
    [B------:R-:W-:Y:S01] STS.128 [R2+0x30], R4 ;
    [B------:R-:W-:Y:S01] STS.128 [R2+0x40], R4 ;
    [B------:R-:W-:Y:S01] STS.128 [R2+0x50], R4 ;
    [B------:R-:W-:Y:S01] STS.128 [R2+0x60], R4 ;
    [B------:R-:W-:Y:S01] STS.128 [R2+0x70], R4 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let sts_insns = parse_sass_file_str_strict(sts_src).unwrap().kernels[0].instructions.clone();
    let rep_sts_103 = legality::report("sts128_burst", &sts_insns, None, &dt103);
    let bursts = rep_sts_103["sm103a_sts128_throttle_bursts"]
        .as_array()
        .unwrap_or_else(|| panic!("expected sm103a_sts128_throttle_bursts on sm_103a: {rep_sts_103}"));
    assert_eq!(bursts.len(), 1);
    assert_eq!(bursts[0]["count"].as_u64(), Some(8));
    let rep_sts_120 = legality::report("sts128_burst", &sts_insns, None, &dt120);
    assert!(
        rep_sts_120.get("sm103a_sts128_throttle_bursts").is_none(),
        "sm103a_sts128_throttle_bursts must be absent on sm_120"
    );

    // (e) > 2048-insn kernel fires sm103a_icache_32kb_warning on sm_103a ONLY
    let mut big_src = String::from(".entry big_icache\n    .reg R0-R7\n    .param u64 out\n");
    for _ in 0..2050 {
        big_src.push_str("    [B------:R-:W-:Y:S01] NOP ;\n");
    }
    big_src.push_str("    [B------:R-:W-:-:S05] EXIT ;\n.endentry\n");
    let big_insns = parse_sass_file_str_strict(&big_src).unwrap().kernels[0].instructions.clone();
    let rep_big_103 = legality::report("big_icache", &big_insns, None, &dt103);
    let ic = rep_big_103.get("sm103a_icache_32kb_warning").unwrap_or_else(|| {
        panic!("expected sm103a_icache_32kb_warning on >32KB sm_103a kernel: {rep_big_103}")
    });
    assert!(ic["code_bytes"].as_u64().unwrap() > 32768);
    assert_eq!(ic["l1_tpc_bytes"].as_u64(), Some(32768));
    let rep_big_120 = legality::report("big_icache", &big_insns, None, &dt120);
    assert!(
        rep_big_120.get("sm103a_icache_32kb_warning").is_none(),
        "sm103a_icache_32kb_warning must be absent on sm_120"
    );

    // (f) Coupled ALU chain (>= 4 ops) before first blocker emits info advisory
    let alu_slip_src = "\
.entry bar_alu_info
    .reg R0-R15
    .param u64 out
    [B------:R-:W-:Y:S01] BAR.SYNC.DEFER_BLOCKING 0x1, 0x40 ;
    [B------:R-:W-:Y:S01] FFMA R4, R2, R3, R4 ;
    [B------:R-:W-:Y:S01] FFMA R5, R2, R3, R5 ;
    [B------:R-:W-:Y:S01] FFMA R6, R2, R3, R6 ;
    [B------:R-:W-:Y:S01] FFMA R7, R2, R3, R7 ;
    [B------:R-:W-:Y:S01] FFMA R8, R2, R3, R8 ;
    [B------:R-:W0:Y:S01] LDS R9, [R2] ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let alu_insns = parse_sass_file_str_strict(alu_slip_src).unwrap().kernels[0].instructions.clone();
    let info_hits = legality::bar_defer_blocking_slip_past(&alu_insns);
    assert_eq!(info_hits.len(), 1);
    assert_eq!(info_hits[0].severity, "info");
    assert_eq!(info_hits[0].coupled_ops_before_block, 5);
    assert!(legality::sm103a_icache_32kb_warning(&big_insns).is_some());
    assert_eq!(legality::sm103a_sts128_throttle_bursts(&sts_insns).len(), 1);
}

#[test]
fn cr18_sm120_shfl_ffma_y0_flips_bit45_and_leaves_default_and_tensor_loops_untouched() {
    let (sm120, idx120) = load_arch("sm120");
    let (sm103a, _) = load_arch("sm103a");

    // Split-warp SM120 kernel:
    //  - L_ffma: non-tensor natural loop with 6 scalar vector FFMAs (including `.reuse`)
    //  - L_hmma: separate HMMA tensor natural loop with FFMAs (must stay untouched!)
    //  - L_shfl: SHFL.BFLY warp branch (satisfies kernel-level SHFL co-residency gate)
    let sass = "\
.entry split_shfl_ffma
    .reg R0-R63
    .param u64 out
    S2R R2, SR_TID.X ;
    ISETP.GE.AND P0, PT, R2, 0x10, PT ;
    MOV R3, 0x0 ;
    MOV R12, 0x3f800000 ;
    MOV R13, 0x3f800000 ;
    MOV R4, RZ ;
    MOV R5, RZ ;
    MOV R6, RZ ;
    MOV R7, RZ ;
    MOV R8, RZ ;
    MOV R9, RZ ;
    @P0 BRA L_shfl ;
L_ffma:
    FFMA R4, R12.reuse, R13, R4 ;
    FFMA R5, R12.reuse, R13, R5 ;
    FFMA R6, R12.reuse, R13, R6 ;
    FFMA R7, R12.reuse, R13, R7 ;
    FFMA R8, R12.reuse, R13, R8 ;
    FFMA R9, R12, R13, R9 ;
    IADD3 R3, PT, PT, R3, 0x1, RZ ;
    ISETP.LT.AND P1, PT, R3, 0x20, PT ;
    @P1 BRA L_ffma ;
    MOV R3, 0x0 ;
L_hmma:
    HMMA.16816.F32.BF16 R32, R16, R24, R32 ;
    FFMA R4, R12, R13, R4 ;
    FFMA R5, R12, R13, R5 ;
    FFMA R6, R12, R13, R6 ;
    FFMA R7, R12, R13, R7 ;
    IADD3 R3, PT, PT, R3, 0x1, RZ ;
    ISETP.LT.AND P2, PT, R3, 0x8, PT ;
    @P2 BRA L_hmma ;
    EXIT ;
L_shfl:
    SHFL.BFLY PT, R20, R4, 0x1, 0x1f ;
    EXIT ;
.endentry
";

    let asm_opts = AsmOptions {
        template_bytes: None,
        eiattr_bytes: None,
        only_kernel: None,
        mercury_stub: None,
        allow_regcount_change: false,
        allow_stale_metadata: false,
        relocate_metadata: false,
        driver_abi: 12,
        verbose: false,
        output_label: None,
    };

    let extract_words = |elf: &[u8]| -> Vec<u128> {
        let secs = pipeline::elf64_sections(elf).unwrap();
        let (_, off, sz) = secs
            .into_iter()
            .find(|(n, _, _)| n.starts_with(".text."))
            .expect(".text section");
        let bytes = &elf[off as usize..(off + sz) as usize];
        bytes
            .chunks_exact(16)
            .map(|c| u128::from_le_bytes(c.try_into().unwrap()))
            .collect()
    };

    // 1. Default SM120 recipe (flag OFF): all 6 FFMAs in L_ffma keep hi[45] == 1 (:Y:).
    let cfg_off = SchedConfig::from_json_value(&json!({
        "sync_classes": true,
        "sched2": true,
        "sched2_lat": "sm120",
        "wait_policy": true,
        "verify_flow": true
    }))
    .unwrap();
    let res_off = sched_config::with_config(&cfg_off, || {
        pipeline::assemble_directive_to_bytes(&sm120, sass, &asm_opts).unwrap()
    });
    let words_off = extract_words(&res_off.cubin_bytes);
    let ffma_indices_loop: Vec<usize> = words_off
        .iter()
        .enumerate()
        .filter_map(|(i, &w)| {
            let d = idx120.decode(w, (i * 16) as u32, &sm120).ok()?;
            if d.opcode == "FFMA" { Some(i) } else { None }
        })
        .collect();
    assert_eq!(ffma_indices_loop.len(), 10, "6 non-tensor FFMAs + 4 tensor-loop FFMAs");
    let non_tensor_ffmas = &ffma_indices_loop[..6];
    let tensor_ffmas = &ffma_indices_loop[6..];
    for &i in non_tensor_ffmas {
        assert_eq!(
            (words_off[i] >> 109) & 1,
            1,
            "default (flag OFF) FFMA[{i}] must keep hi[45]==1 (:Y:)"
        );
    }

    // 2. SchedConfig JSON parsing & unknown-key fail-closed check.
    let cfg_y0 = SchedConfig::from_json_value(&json!({
        "sync_classes": true,
        "sched2": true,
        "sched2_lat": "sm120",
        "wait_policy": true,
        "verify_flow": true,
        "sm120_shfl_ffma_y0": "1"
    }))
    .expect("SchedConfig must accept sm120_shfl_ffma_y0");
    assert!(
        SchedConfig::from_json_value(&json!({"sm120_shfl_ffma_y0": "1", "bogus_key": true})).is_err(),
        "SchedConfig must fail closed on unknown keys"
    );

    // 3. Opt-in CUBIT_SM120_SHFL_FFMA_Y0=1 flips all 6 non-tensor FFMAs to hi[45]==0 (:-:),
    //    clears .reuse, leaves tensor-loop FFMAs & barrier setters untouched, and passes
    //    CUBIT_VERIFY + CUBIT_VERIFY_FLOW + CUBIT_DEP_VERIFY + roundtrip-strict!
    let (res_y0, rep_y0) = sched_config::with_config(&cfg_y0, || {
        let r = pipeline::assemble_directive_to_bytes(&sm120, sass, &asm_opts).unwrap();
        let l = pipeline::legality_report_for_sass(&sm120, &idx120, sass, Some("sm120")).unwrap();
        (r, l)
    });
    let words_y0 = extract_words(&res_y0.cubin_bytes);
    assert_eq!(words_y0.len(), words_off.len());
    for &i in non_tensor_ffmas {
        assert_eq!(
            (words_y0[i] >> 109) & 1,
            0,
            "Y0=1 non-tensor FFMA[{i}] must flip hi[45] to 0 (:-:)"
        );
        // .reuse bits [124:122] must be cleared on every flipped FFMA
        assert_eq!(
            (words_y0[i] >> 122) & 0x7,
            0,
            "Y0=1 non-tensor FFMA[{i}] must clear .reuse bits"
        );
        // Strict decode/re-encode roundtrip on each flipped word
        let dec = idx120.decode(words_y0[i], (i * 16) as u32, &sm120).unwrap();
        let txt = to_sass_lossless(&dec);
        assert!(!txt.contains(".reuse"), "decoded flipped FFMA[{i}] must not print .reuse: {txt}");
        let re = encode_instruction(&parse_sass(&txt, 0).unwrap(), &sm120).unwrap();
        assert_eq!(re & INSN_MASK, words_y0[i] & INSN_MASK);
    }
    for &i in tensor_ffmas {
        assert_eq!(
            words_y0[i], words_off[i],
            "HMMA tensor-loop FFMA[{i}] must remain 100% untouched under Y0=1"
        );
    }
    // Barrier setters (e.g. S2R / SHFL) must stay untouched
    for (i, (&wo, &wy)) in words_off.iter().zip(&words_y0).enumerate() {
        if !non_tensor_ffmas.contains(&i) {
            assert_eq!(wy, wo, "non-FFMA / out-of-loop word[{i}] must stay untouched");
        }
    }
    // Legality: 0 RAW/WAR/FLOW/DEP/REUSE errors
    let r0 = &rep_y0[0];
    assert_eq!(r0["scoreboard"]["raw"].as_u64(), Some(0), "{r0}");
    assert_eq!(r0["scoreboard"]["war"].as_u64(), Some(0), "{r0}");
    assert_eq!(r0["flow"]["raw"].as_u64(), Some(0), "{r0}");
    assert_eq!(r0["flow"]["war"].as_u64(), Some(0), "{r0}");
    assert_eq!(r0["dep"]["below_cell"].as_u64(), Some(0), "{r0}");
    assert_eq!(r0["dep"]["barrier_arm"].as_u64(), Some(0), "{r0}");
    assert_eq!(r0["dep"]["below_resource"].as_u64(), Some(0), "{r0}");
    assert_eq!(r0["dep"]["below_default"].as_u64(), Some(0), "{r0}");
    assert_eq!(r0["reuse"]["rewritten"].as_u64(), Some(0), "{r0}");

    // 4. Mode "s2" additionally raises S01 -> S02 on flipped FFMAs
    let cfg_s2 = SchedConfig::from_json_value(&json!({
        "sync_classes": true,
        "sched2": true,
        "sched2_lat": "sm120",
        "wait_policy": true,
        "sm120_shfl_ffma_y0": "s2"
    }))
    .unwrap();
    let res_s2 = sched_config::with_config(&cfg_s2, || {
        pipeline::assemble_directive_to_bytes(&sm120, sass, &asm_opts).unwrap()
    });
    let words_s2 = extract_words(&res_s2.cubin_bytes);
    for &i in non_tensor_ffmas {
        assert_eq!((words_s2[i] >> 109) & 1, 0, "s2 FFMA[{i}] hi[45]==0");
        let stall = ((words_s2[i] >> 105) & 0xf) as u8;
        assert!(stall >= 2, "s2 FFMA[{i}] stall must be >= 2, got {stall}");
    }

    // 5. Conflict vs CUBIT_FLAG_RULE=1 must fail closed
    let cfg_conflict = SchedConfig::from_json_value(&json!({
        "sync_classes": true,
        "sched2": true,
        "sched2_lat": "sm120",
        "flag_rule": "1",
        "sm120_shfl_ffma_y0": "1"
    }))
    .unwrap();
    let err_conflict = sched_config::with_config(&cfg_conflict, || {
        pipeline::assemble_directive_to_bytes(&sm120, sass, &asm_opts)
    });
    assert!(
        err_conflict.is_err(),
        "combining CUBIT_SM120_SHFL_FFMA_Y0 with CUBIT_FLAG_RULE=1 must fail closed"
    );

    // 6. SM103a must fail closed on CUBIT_SM120_SHFL_FFMA_Y0=1
    let sm103_sass = "\
.entry sm103_no_y0
    .reg R0-R15
    .param u64 out
    EXIT ;
.endentry
";
    let cfg_103 = SchedConfig::from_json_value(&json!({
        "sync_classes": true,
        "sm120_shfl_ffma_y0": "1"
    }))
    .unwrap();
    let err_103 = sched_config::with_config(&cfg_103, || {
        pipeline::assemble_directive_to_bytes(&sm103a, sm103_sass, &asm_opts)
    });
    assert!(
        err_103.is_err(),
        "sm_103a must fail closed when CUBIT_SM120_SHFL_FFMA_Y0=1 is requested"
    );
}
