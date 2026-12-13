//! Round-trip encode/decode + nvdisasm 13.1 text parity tests for:
//! 1. All 44 Blackwell `E0M3` (`NVINT4`) forms (24 `OMMA.SF` 4X on `sm120`, 12 `F2FP` on `sm120`,
//!    and 20 `F2FP` including 8 `.RS` stochastic-rounding forms on `sm103a` ONLY);
//! 2. All 22 `QMMA.SF` / `QMMA.SF.SP` `E3M4` forms on `sm120` (verifying `hi[18]` = A,
//!    `hi[20]` = B, non-baked guard, `neg`/`reuse`/`ureg_shr3`/`imm`, and `0x7F/0xFF=NaN` note);
//! 3. Hardware legality rejections (`.E8`/`.UE4M3` 2X `E0M3` rejected on `sm120`; `.RS` rejected
//!    on `sm120`);
//! 4. B300 `sm_103a` `cost_sm103a.json` / `sm103a.json["cost_model"]` microarchitecture laws
//!    (`FFMA2 x IMAD/HFMA2` 0% overlap anti-pairing, `IMAD|LOP3=0.94`, `IMAD|SHF=0.923`,
//!    `1x FFMA2 : 2x MUFU.EX2` pacing, `LDTM.16dp256bit` vs `32x32b` credits).

use cubit::{
    decoder::DecodeIndex,
    encoder::encode_instruction,
    parser::parse_sass,
    printer::to_sass_lossless,
    sched::{run_file_cost, CostModel, SchedMode, SchedPlan},
    table::IsaTable,
};
use serde_json::Value;
use std::path::Path;

const INSN_MASK: u128 = (1u128 << 105) - 1;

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
fn omma_sf_all_24_e0m3_4x_forms_roundtrip_and_2x_rejected() {
    let (table, index) = load_arch("sm120");
    let mut tested = 0usize;

    let formats = [
        ("E0M3", "E2M1", 0x4000u64),
        ("E2M1", "E0M3", 0x8000u64),
        ("E0M3", "E0M3", 0xc000u64),
    ];
    let scales = [("E8.4X", 0x0u64), ("UE4M3.4X", 0x40000u64)];

    for (fa, fb, fmt_hi) in formats {
        for (sc, sc_hi) in scales {
            // Dense plain & _UP
            let dense_plain = format!(
                "OMMA.SF.16864.F32.{fa}.{fb}.{sc} R16, R24, R32, R40, R48, R56, UR18"
            );
            let w_dp = roundtrip_exact(&table, &index, &dense_plain);
            let hi_dp = ((w_dp >> 64) as u64) & 0x000f_c000;
            assert_eq!(hi_dp, sc_hi | fmt_hi, "hi bits mismatch for `{dense_plain}`");
            assert_eq!((w_dp & 0xfff) as u32, 0x47f);
            tested += 1;

            let dense_up = format!(
                "OMMA.SF.16864.F32.{fa}.{fb}.{sc} R16, R24, R32, R40, UP1, R48, R56, URZ"
            );
            let w_du = roundtrip_exact(&table, &index, &dense_up);
            let hi_du = ((w_du >> 64) as u64) & 0x000f_c000;
            assert_eq!(hi_du, sc_hi | fmt_hi, "hi bits mismatch for `{dense_up}`");
            tested += 1;

            // 2:4 Sparse plain & _UP
            let sp_plain = format!(
                "OMMA.SF.SP.168128.F32.{fa}.{fb}.{sc} R16, R24, R32, R40, R48, R56, UR18, 0x1"
            );
            let w_sp = roundtrip_exact(&table, &index, &sp_plain);
            let hi_sp = ((w_sp >> 64) as u64) & 0x000f_c000;
            assert_eq!(hi_sp, sc_hi | 0x10000 | fmt_hi, "hi bits mismatch for `{sp_plain}`");
            tested += 1;

            let sp_up = format!(
                "OMMA.SF.SP.168128.F32.{fa}.{fb}.{sc} R16, R24, R32, R40, UP2, R48, R56, URZ, 0x3"
            );
            let w_su = roundtrip_exact(&table, &index, &sp_up);
            let hi_su = ((w_su >> 64) as u64) & 0x000f_c000;
            assert_eq!(hi_su, sc_hi | 0x10000 | fmt_hi, "hi bits mismatch for `{sp_up}`");
            tested += 1;
        }
    }
    assert_eq!(tested, 24, "must test all 24 OMMA.SF E0M3 4X forms");

    // Verify hardware-illegal 2X (.E8 and .UE4M3 without .4X) with E0M3 are strictly REJECTED!
    for bad in [
        "OMMA.SF.16864.F32.E0M3.E2M1.E8 R16, R24, R32, R40, R48, R56, UR4",
        "OMMA.SF.16864.F32.E2M1.E0M3.E8 R16, R24, R32, R40, R48, R56, UR4",
        "OMMA.SF.16864.F32.E0M3.E0M3.E8 R16, R24, R32, R40, R48, R56, UR4",
        "OMMA.SF.16864.F32.E0M3.E0M3.UE4M3 R16, R24, R32, R40, R48, R56, UR4",
        "OMMA.SF.SP.168128.F32.E0M3.E0M3.E8 R16, R24, R32, R40, R48, R56, UR4, 0x1",
        "OMMA.SF.SP.168128.F32.E0M3.E2M1.UE4M3 R16, R24, R32, R40, R48, R56, UR4, 0x1",
    ] {
        let parsed = parse_sass(bad, 0).unwrap();
        assert!(
            encode_instruction(&parsed, &table).is_err(),
            "2X E0M3 must be rejected on sm120 (traps CUDA 715): `{bad}`"
        );
    }
    // Also verify raw 2X .E8 E0M3 bit patterns fail closed in DecodeIndex
    for hi_2x in [0x0008_4000u128, 0x0008_8000, 0x0008_c000, 0x0009_c000, 0x000c_c000] {
        let raw_word = (hi_2x << 64) | 0x0000_0000_0000_747f_u128;
        assert!(
            index.decode(raw_word, 0, &table).is_err(),
            "2X E0M3 word {raw_word:032x} must fail closed on decode"
        );
    }
}

#[test]
fn f2fp_all_20_e0m3_forms_roundtrip_and_rs_is_sm103a_only() {
    let (sm120, idx120) = load_arch("sm120");
    let (sm103a, idx103a) = load_arch("sm103a");

    // 12 common forms: legal on BOTH sm120 and sm103a (exact nvdisasm 13.1 canonical text)
    let common_12 = [
        // 4x 0x63e scaled BF16 unpack (testing .B0..B3 source byte + .B0/.H0/.H1 scale selectors)
        ("F2FP.BF16.E0M3.UNPACK_B R16, R32.B3, R40.B0", 0x63eu32),
        ("F2FP.RELU.BF16.E0M3.UNPACK_B R16, R32.B1, R40.H0", 0x63eu32),
        ("F2FP.SATFINITE.BF16.E0M3.UNPACK_B R16, R32.B2, R40.H1", 0x63eu32),
        ("F2FP.SATFINITE.RELU.BF16.E0M3.UNPACK_B R16, R32, R40.B3", 0x63eu32),
        // 2x 0x23e unscaled F16 unpack (.B0 omitted, .B1..B3 explicit)
        ("F2FP.F16.E0M3.UNPACK_B R16, R32.B3", 0x23eu32),
        ("F2FP.RELU.F16.E0M3.UNPACK_B R16, R32", 0x23eu32),
        // 2x 0x23e F32 -> E0M3 RN pack
        ("F2FP.SATFINITE.E0M3.F32.PACK_AB_MERGE_C R16, R24, R32, R40", 0x23eu32),
        ("F2FP.SATFINITE.RELU.E0M3.F32.PACK_AB_MERGE_C R16, R24, R32, R40", 0x23eu32),
        // 4x 0x23e BF16/F16 -> E0M3 pack
        ("F2FP.SATFINITE.E0M3.F16.UNPACK_B_MERGE_C R16, R32, R40", 0x23eu32),
        ("F2FP.SATFINITE.RELU.E0M3.F16.UNPACK_B_MERGE_C R16, R32, R40", 0x23eu32),
        ("F2FP.SATFINITE.E0M3.BF16.UNPACK_B_MERGE_C R16, R32, R40", 0x23eu32),
        ("F2FP.SATFINITE.RELU.E0M3.BF16.UNPACK_B_MERGE_C R16, R32, R40", 0x23eu32),
    ];
    assert_eq!(common_12.len(), 12);

    for (text, op12) in common_12 {
        let w120 = roundtrip_exact(&sm120, &idx120, text);
        let w103 = roundtrip_exact(&sm103a, &idx103a, text);
        assert_eq!((w120 & 0xfff) as u32, op12, "sm120 opcode for `{text}`");
        assert_eq!(
            w120 & INSN_MASK,
            w103 & INSN_MASK,
            "sm120 vs sm103a encoding parity for `{text}`"
        );
    }

    // 8x SM103a-ONLY .RS stochastic rounding forms (legal on sm103a, MUST fail closed on sm120!)
    let rs_8 = [
        ("F2FP.E0M3.F32.PACK_AB_MERGE_C.RS R16, R24, R32, R40", 0x0422_4000u64),
        ("F2FP.RELU.E0M3.F32.PACK_AB_MERGE_C.RS R16, R24, R32, R40", 0x0422_4800u64),
        ("F2FP.SATFINITE.E0M3.F32.PACK_AB_MERGE_C.RS R16, R24, R32, R40", 0x0422_6000u64),
        ("F2FP.SATFINITE.RELU.E0M3.F32.PACK_AB_MERGE_C.RS R16, R24, R32, R40", 0x0422_6800u64),
        ("F2FP.E0M3.F32.MERGE_C.RS R16, R24, R32, R40", 0x0022_4000u64),
        ("F2FP.RELU.E0M3.F32.MERGE_C.RS R16, R24, R32, R40", 0x0022_4800u64),
        ("F2FP.SATFINITE.E0M3.F32.MERGE_C.RS R16, R24, R32, R40", 0x0022_6000u64),
        ("F2FP.SATFINITE.RELU.E0M3.F32.MERGE_C.RS R16, R24, R32, R40", 0x0022_6800u64),
    ];
    assert_eq!(rs_8.len(), 8);

    for (text, expected_hi_lo) in rs_8 {
        let w103 = roundtrip_exact(&sm103a, &idx103a, text);
        assert_eq!((w103 & 0xfff) as u32, 0x23e);
        assert_eq!(
            ((w103 >> 64) as u64) & 0x0fff_ff00,
            expected_hi_lo,
            "sm103a .RS encoding for `{text}`"
        );
        // Must be strictly rejected on sm120 (both encode and decode!)
        let parsed = parse_sass(text, 0).unwrap();
        assert!(
            encode_instruction(&parsed, &sm120).is_err(),
            ".RS must be rejected by sm120 encoder (traps CUDA 715): `{text}`"
        );
        assert!(
            idx120.decode(w103, 0, &sm120).is_err(),
            ".RS word {w103:032x} must fail closed in sm120 decoder: `{text}`"
        );
    }
}

#[test]
fn qmma_sf_all_22_e3m4_forms_roundtrip_and_ab_bits_verified() {
    let (sm120, idx120) = load_arch("sm120");

    let expected: [(&str, &str, u64, u64); 11] = [
        ("E3M4", "E4M3", 0x0004_0000, 0x0005_0000),
        ("E3M4", "E5M2", 0x0004_8000, 0x0005_8000),
        ("E3M4", "E3M4", 0x0014_0000, 0x0015_0000),
        ("E3M4", "E3M2", 0x0014_8000, 0x0015_8000),
        ("E3M4", "E2M3", 0x0024_0000, 0x0025_0000),
        ("E3M4", "E2M1", 0x0024_8000, 0x0025_8000),
        ("E4M3", "E3M4", 0x0010_0000, 0x0011_0000),
        ("E5M2", "E3M4", 0x0010_4000, 0x0011_4000),
        ("E3M2", "E3M4", 0x0014_4000, 0x0015_4000),
        ("E2M3", "E3M4", 0x0018_0000, 0x0019_0000),
        ("E2M1", "E3M4", 0x0018_4000, 0x0019_4000),
    ];

    let mut tested = 0usize;
    for (fa, fb, dense_hi, sparse_hi) in expected {
        // Dense with explicit guard @P2, neg, reuse, and split UR18 (testing ureg_shr3!)
        let dense_text = format!(
            "@P2 QMMA.SF.16832.F32.{fa}.{fb}.E8 R16, -R24, -R32.reuse, R40, R48, R56.reuse, UR18"
        );
        let wd = roundtrip_exact(&sm120, &idx120, &dense_text);
        assert_eq!((wd & 0xfff) as u32, 0x47a);
        assert_eq!(((wd >> 12) & 0xf) as u32, 2, "guard must not be baked 7: `{dense_text}`");
        assert_eq!(((wd >> 64) as u64) & 0x003f_c000, dense_hi, "dense A/B bits for {fa}.{fb}");
        if fa == "E3M4" && fb == "E4M3" {
            // Explicitly assert A=E3M4 sets hi[18]=0x040000 and clears hi[20]=0x100000
            assert_ne!(((wd >> 64) as u64) & 0x0004_0000, 0, "A=E3M4 must set hi[18]");
            assert_eq!(((wd >> 64) as u64) & 0x0010_0000, 0, "A=E3M4 must not set hi[20]");
        }
        if fa == "E4M3" && fb == "E3M4" {
            // Explicitly assert B=E3M4 sets hi[20]=0x100000 and clears hi[18]=0x040000
            assert_ne!(((wd >> 64) as u64) & 0x0010_0000, 0, "B=E3M4 must set hi[20]");
            assert_eq!(((wd >> 64) as u64) & 0x0004_0000, 0, "B=E3M4 must not set hi[18]");
        }
        tested += 1;

        // 2:4 Sparse with explicit guard @!P1, URZ, and sparse metadata imm 0x2
        let sparse_text = format!(
            "@!P1 QMMA.SF.SP.16864.F32.{fa}.{fb}.E8 R16, R24, R32, R40, R48, R56, URZ, 0x2"
        );
        let ws = roundtrip_exact(&sm120, &idx120, &sparse_text);
        assert_eq!((ws & 0xfff) as u32, 0x47a);
        assert_eq!(((ws >> 12) & 0xf) as u32, 9, "negated guard @!P1 = 9: `{sparse_text}`");
        assert_eq!(((ws >> 48) & 0x3) as u32, 2, "sparse imm@48:2 = 2: `{sparse_text}`");
        assert_eq!(((ws >> 64) as u64) & 0x003f_c000, sparse_hi, "sparse A/B bits for {fa}.{fb}");
        tested += 1;
    }
    assert_eq!(tested, 22, "must test all 22 QMMA.SF E3M4 forms");

    // Verify provenance errata note records 0x7F/0xFF=NaN and max=30.0
    let raw: Value = serde_json::from_slice(
        &cubit::table::read_table_bytes(Path::new("tables/sm120.json")).unwrap(),
    )
    .unwrap();
    let src_note = raw["_meta"]["provenance"]["sources"]["undocumented-e3m4-2026-03"]["note"]
        .as_str()
        .unwrap();
    assert!(src_note.contains("0x7F/0xFF=NaN") && src_note.contains("30.0"), "{src_note}");
}

#[test]
fn b300_cost_model_microarch_laws_and_anti_pairing_scheduler() {
    let cm_file = CostModel::load(Path::new("tables/cost_sm103a.json")).unwrap();
    let cm_table = CostModel::load(Path::new("tables/sm103a.json")).unwrap();

    // Bare cost_sm103a.json carries the A112 sm_103a microarch update (pipes, var_latency_hide_cy,
    // LDTM/STTM 16dp256bit 2.78/3.24, UTCCP, QPIPE anti-pairing) on top of the embedded
    // sm103a.json["cost_model"] baseline.
    let raw_file: Value =
        serde_json::from_str(&std::fs::read_to_string("tables/cost_sm103a.json").unwrap()).unwrap();
    let raw_table: Value = serde_json::from_slice(
        &cubit::table::read_table_bytes(Path::new("tables/sm103a.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(raw_file["arch"], raw_table["cost_model"]["arch"]);
    assert_eq!(raw_file["quantum_cy"], raw_table["cost_model"]["quantum_cy"]);

    // Verify verified B300 dual-issue overlap ratios & pacing metadata
    assert_eq!(raw_file["ceilings_smsp_ipc"]["imad_lop3_overlap"], 0.94);
    assert_eq!(raw_file["ceilings_smsp_ipc"]["imad_shf_overlap"], 0.923);
    assert_eq!(raw_file["ceilings_smsp_ipc"]["ffma2_imad_overlap"], 0.0);
    assert_eq!(raw_file["ceilings_smsp_ipc"]["ffma2_hfma2_overlap"], 0.0);
    assert_eq!(raw_file["dual_issue_overlap"]["IMAD|LOP3"], 0.94);
    assert_eq!(raw_file["dual_issue_overlap"]["IMAD|SHF"], 0.923);
    assert_eq!(raw_file["pacing_notes"]["ffma2_mufu_ex2_ratio"], "1x FFMA2 : 2x MUFU.EX2");

    // Verify LDTM.16dp256bit (16x256b) vs LDTM.x32 (32x32b) credit differentiation
    for (cm, want_16x256) in [(&cm_file, 2.78f64), (&cm_table, 2.78f64)] {
        let mut def = 0usize;
        let c_16x256 = cm.credit_of(&parse_sass("LDTM.16dp256bit.x8 R4, tmem[UR5]", 0).unwrap(), &mut def);
        let c_32x32 = cm.credit_of(&parse_sass("LDTM.x32 R4, tmem[UR5]", 0).unwrap(), &mut def);
        assert_eq!(def, 0, "LDTM shapes must be explicitly priced (not defaulted)");
        assert!((c_16x256 - want_16x256).abs() < 1e-9, "LDTM.16dp256bit cliff = {want_16x256}, got {c_16x256}");
        assert!((c_32x32 - 1.0).abs() < 1e-9, "LDTM.x32 (32x32b) = 1.0, got {c_32x32}");

        // Anti-pairing checks: FFMA2/FMUL2/FADD2 x IMAD/HFMA2 = 0% overlap (penalty > 0)
        let ffma2 = parse_sass("FFMA2 R20, R16.F32x2.HI_LO, R18.F32, R19.F32", 0).unwrap();
        let fmul2 = parse_sass("FMUL2 R20, R16.F32x2.HI_LO, R18.F32", 0).unwrap();
        let imad = parse_sass("IMAD.MOV.U32 R6, RZ, RZ, R4", 0).unwrap();
        let hfma2 = parse_sass("HFMA2.BF16_V2 R8, R4, R5, R6", 0).unwrap();
        let lop3 = parse_sass("LOP3.LUT R10, R11, R12, RZ, 0x96, !PT", 0).unwrap();
        let ex2 = parse_sass("MUFU.EX2 R24, R20", 0).unwrap();

        assert!(cm.is_anti_paired(&ffma2, &imad));
        assert!(cm.is_anti_paired(&imad, &ffma2));
        assert!(cm.is_anti_paired(&fmul2, &hfma2));
        assert!(!cm.is_anti_paired(&ffma2, &lop3));
        assert!(!cm.is_anti_paired(&ffma2, &ex2));
        assert!(!cm.is_anti_paired(&imad, &lop3));
    }

    // End-to-end scheduler proof: given independent [FFMA2, IMAD, LOP3], list scheduler
    // inserts LOP3 between FFMA2 and IMAD to eliminate the d=1 anti-pairing collision!
    let (t103, _) = load_arch("sm103a");
    let sass = "\
.entry k
    [B------:R-:W-:-:S00] FFMA2 R20, R16.F32x2.HI_LO, R18.F32, R19.F32 ;
    [B------:R-:W-:-:S00] IMAD.MOV.U32 R6, RZ, RZ, R4 ;
    [B------:R-:W-:-:S00] LOP3.LUT R10, R11, R12, RZ, 0x96, !PT ;
    EXIT ;
.endentry
";
    let pl: SchedPlan = serde_json::from_str(r#"{"kernels":{"k":{"windows":[[0,3]]}}}"#).unwrap();
    let run = run_file_cost(sass, SchedMode::List(pl), &t103, Some(&cm_file)).unwrap();
    let w = &run.report.kernels[0].windows[0];
    assert!(
        w.cost_after < w.cost_before - 1.5,
        "anti-pairing should separate FFMA2 and IMAD via LOP3: {w:?}\n{}",
        run.out_text
    );
    let ops: Vec<&str> = run
        .out_text
        .lines()
        .filter(|l| l.contains('['))
        .collect();
    assert!(ops[0].contains("FFMA2") && ops[1].contains("LOP3") && ops[2].contains("IMAD"), "{ops:?}");
}
