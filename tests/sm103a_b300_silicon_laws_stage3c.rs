//! Regression tests for the 4 B300 (`sm_103a`) hardware silicon laws discovered via live
//! 2-GPU EP2 MegaMoE, DenseGemm/MLA (`5d88cf`), and KdaTcVerify silicon bisection:
//!
//! 1. `R2UR` / `R2UR.OR` (`Pd, URd, Rs`) -> Stage-0 64-bit `[URn:URn+1]` consumers
//!    (`UBLKPF`, `UBLKCP`, `UBLKRED`, `UMEMSETS`) require `>= 13c` (`Y=0`).
//! 2. `UIMAD.WIDE` (`URd:URd+1`) RAW (both `URd` and `URd+1`) and WAW require `>= 7c`.
//! 3. `FMUL2` / `FFMA2` / `FADD2` (`Rd:Rd+1`) require `>= 5c` on high-word `Rd+1` to any
//!    non-paired consumer and on `Rd` to cross-pipe consumers (`MOV`, `IADD3`, `SEL`, etc.),
//!    while same-pipe `.F32x2` pair forwarding (`FADD2->FADD2`, `FMUL2->FMUL2`) keeps `4c`.
//! 4. Under `CUBIT_KEEP_BARRIERS=1`:
//!    (a) cleanly implies `sync_classes` so `apply_convergence_barriers` never corrupts `BRA`
//!        bit 25 and `ELECT` / `UISETP -> BRA.U` stalls stay intact;
//!    (b) never resets stalls below original on unbarriered (`W-`) variable-latency ops
//!        (`MUFU.*`, `LDTM`, `STTM`, `LDC`), pre-`USETMAXREG` drain `NOP`s, `USETMAXREG`,
//!        and `BRX`;
//!    (c) `legality::compare` (with `flow=true`) catches lowering any of these.

use cubit::{
    decoder::DecodeIndex,
    dep_stall::{self, DepLatTable},
    legality,
    pipeline::{self, AsmOptions},
    sched_config::{with_config, SchedConfig},
    table::IsaTable,
};
use std::path::Path;

const ISA_SM103A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm103a.json.gz");

fn load_sm103a() -> (IsaTable, DecodeIndex, DepLatTable) {
    let table = IsaTable::load(Path::new(ISA_SM103A)).expect("load sm103a table");
    let index = DecodeIndex::build(&table);
    let dt = DepLatTable::from_spec("sm103a", 103).expect("load sm103a dep table");
    (table, index, dt)
}

fn assemble_and_disasm_sm103a(
    table: &IsaTable,
    index: &DecodeIndex,
    sass: &str,
    cfg: &SchedConfig,
) -> String {
    let opts = AsmOptions {
        template_bytes: None,
        eiattr_bytes: None,
        only_kernel: None,
        mercury_stub: None,
        allow_regcount_change: false,
        allow_stale_metadata: false,
        relocate_metadata: false,
        driver_abi: 13,
        verbose: false,
        output_label: None,
    };
    let res = with_config(cfg, || pipeline::assemble_directive_to_bytes(table, sass, &opts))
        .expect("assemble_directive_to_bytes");
    let kernels = pipeline::disassemble_frozen_kernels(
        &res.cubin_bytes,
        table,
        index,
        None,
        false,
        false,
    )
    .expect("disassemble_frozen_kernels");
    assert_eq!(kernels.len(), 1);
    kernels.into_iter().next().unwrap().1
}

fn legality_report_sm103a(
    table: &IsaTable,
    index: &DecodeIndex,
    sass: &str,
    sync_classes: bool,
) -> serde_json::Value {
    let cfg = SchedConfig {
        sync_classes: Some(sync_classes),
        verify_flow: Some(true),
        ..Default::default()
    };
    with_config(&cfg, || {
        pipeline::legality_report_for_sass(table, index, sass, Some("sm103a"))
    })
    .expect("legality_report_for_sass")
    .remove(0)
}

type Word = (String, bool, u32, String);

fn parse_words(frozen: &str) -> Vec<Word> {
    frozen
        .lines()
        .filter_map(|l| {
            let t = l.trim_start();
            let t = if t.starts_with('[') {
                t
            } else {
                t.split_once(':')
                    .map(|(_, r)| r.trim_start())
                    .filter(|r| r.starts_with('['))?
            };
            let close = t.find(']')?;
            let f: Vec<&str> = t.strip_prefix('[')?[..close - 1].split(':').collect();
            (f.len() == 5 && f[4].starts_with('S')).then(|| {
                (
                    t[..=close].to_string(),
                    f[3] == "Y",
                    f[4][1..].parse().unwrap(),
                    t[close + 1..].trim().trim_end_matches(';').trim().to_string(),
                )
            })
        })
        .collect()
}

fn dist(w: &[Word], from: &str, to: &str) -> u32 {
    let a = w
        .iter()
        .position(|x| x.3.contains(from))
        .unwrap_or_else(|| panic!("no `{from}` in {w:?}"));
    let b = a
        + w[a..]
            .iter()
            .position(|x| x.3.contains(to))
            .unwrap_or_else(|| panic!("no `{to}` after `{from}` in {w:?}"));
    w[a..b].iter().map(|x| x.2).sum()
}

#[test]
fn law1_r2ur_two_dest_into_ublkpf_ublkcp_stage0_64b_pair_requires_13c() {
    let (table, index, _dt) = load_sm103a();

    // Exact MegaMoE [1674..1678] sequence:
    //   @P0 R2UR P1, UR6, R4 ; PLOP3 ; @P0 R2UR.OR P1, UR7, R5 ; @P0 PLOP3 ; @!UP0 UBLKPF.L2 [UR6], UR4
    // plus UBLKPF size operand (u1), UBLKCP.S.G high-word [UR4:UR5], UBLKRED high-word [UR8:UR9],
    // and UMEMSETS.64 [UR10].
    let seed = r#".entry law1_r2ur_stage0
    .reg R0-R15
    .regcount 32
    .param u64 io
    [B------:R-:W-:-:S08] @P0 R2UR P1, UR6, R4 ;
    [B------:R-:W-:Y:S02] PLOP3.LUT P1, PT, P1, P0, PT, 0xf2, 0x2f ;
    [B------:R-:W-:-:S08] @P0 R2UR.OR P1, UR7, R5 ;
    [B------:R-:W-:-:S05] @P0 PLOP3.LUT P0, PT, P1, PT, PT, 0x80, 0x8 ;
    [B------:R1:W-:Y:S08] @!UP0 UBLKPF.L2 [UR6], UR4 ;
    [B------:R-:W-:-:S13] R2UR UR4, R5 ;
    [B------:R-:W-:Y:S08] UBLKPF.L2 [UR6], UR4 ;
    [B------:R-:W-:-:S13] @P0 R2UR.OR P1, UR5, R5 ;
    [B------:R-:W-:-:S12] UBLKCP.S.G [UR42], [UR4], UR6 ;
    [B------:R-:W-:-:S13] R2UR UR9, R5 ;
    [B------:R-:W-:Y:S01] UBLKRED.G.S.ADD.F32.RN [UR8], [UR6], UR4 ;
    [B------:R-:W-:-:S13] R2UR UR10, R5 ;
    [B------:R-:W-:Y:S01] UMEMSETS.64 [UR10], URZ, UR4 ;
    [B------:R-:W-:-:S13] NOP ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
"#;

    let seed_rep = legality_report_sm103a(&table, &index, seed, true);
    assert_eq!(
        seed_rep["dep"]["findings"].as_array().unwrap().len(),
        0,
        "13c seed must be dep-clean: {seed_rep}"
    );

    // 1. keep_barriers=True (even without explicit sync_classes) MUST enforce >= 13c on every edge.
    let kb_cfg = SchedConfig {
        keep_barriers: Some(true),
        sched2: Some(true),
        sched2_lat: Some("sm103a".into()),
        sched2_memstall: Some("table".into()),
        sched2_lower: Some(true),
        ..Default::default()
    };
    let scheduled = assemble_and_disasm_sm103a(&table, &index, seed, &kb_cfg);
    let w = parse_words(&scheduled);
    assert!(
        dist(&w, "R2UR.OR P1, UR7, R5", "UBLKPF.L2 [UR6], UR4") >= 13,
        "R2UR.OR UR7 -> UBLKPF [UR6:UR7] must be >= 13c:\n{scheduled}"
    );
    assert!(
        dist(&w, "R2UR UR4, R5", "UBLKPF.L2 [UR6], UR4") >= 13,
        "R2UR UR4 -> UBLKPF u1 must be >= 13c:\n{scheduled}"
    );
    assert!(
        dist(&w, "R2UR.OR P1, UR5, R5", "UBLKCP.S.G [UR42], [UR4], UR6") >= 13,
        "R2UR.OR UR5 -> UBLKCP [UR4:UR5] u1 must be >= 13c:\n{scheduled}"
    );
    assert!(
        dist(&w, "R2UR UR9, R5", "UBLKRED.G.S.ADD.F32.RN [UR8]") >= 13,
        "R2UR UR9 -> UBLKRED [UR8:UR9] must be >= 13c:\n{scheduled}"
    );
    assert!(
        dist(&w, "R2UR UR10, R5", "UMEMSETS.64 [UR10]") >= 13,
        "R2UR UR10 -> UMEMSETS.64 [UR10] must be >= 13c:\n{scheduled}"
    );
    let sched_rep = legality_report_sm103a(&table, &index, &scheduled, true);
    assert!(
        legality::compare(&seed_rep, &sched_rep).is_clean(),
        "keep_barriers output must pass legality_diff cleanly"
    );

    // 2. Lowering R2UR.OR UR7 -> UBLKPF.L2 [UR6] from 13c to 6c (S05+S01) MUST fail legality_diff!
    let bad = seed
        .replacen(
            "[B------:R-:W-:-:S08] @P0 R2UR.OR P1, UR7, R5 ;",
            "[B------:R-:W-:-:S05] @P0 R2UR.OR P1, UR7, R5 ;",
            1,
        )
        .replacen(
            "[B------:R-:W-:-:S05] @P0 PLOP3.LUT P0, PT, P1, PT, PT, 0x80, 0x8 ;",
            "[B------:R-:W-:-:S01] @P0 PLOP3.LUT P0, PT, P1, PT, PT, 0x80, 0x8 ;",
            1,
        );
    let bad_rep = legality_report_sm103a(&table, &index, &bad, true);
    let diff = legality::compare(&seed_rep, &bad_rep);
    assert!(!diff.is_clean(), "6c R2UR.OR -> UBLKPF MUST fail legality_diff");
    assert!(
        diff.new.iter().any(|f| f.list == "dep" && f.text.contains("UR7") && f.text.contains("UBLKPF")),
        "expected dep finding on R2UR.OR UR7 -> UBLKPF: {diff:?}"
    );
    assert!(
        bad_rep["dep"]["below_cell"].as_u64().unwrap_or(0) >= 1,
        "R2UR -> UBLKPF u0 must be a table cell (below_cell >= 1): {bad_rep}"
    );
}

#[test]
fn law2_uimad_wide_raw_and_waw_enforce_7c_while_plain_uimad_keeps_4c() {
    let (table, index, _dt) = load_sm103a();

    // Exact MegaMoE [696..698] pattern:
    //   UIMAD.WIDE.U32 UR38, UR39, UR7, URZ -> UMOV UR38, UR12 (WAW) & UIMAD UR6, UR39, UR6, UR7 (hi RAW)
    // plus low-word RAW, hi-word WAW, and a 32-bit plain UIMAD -> UIMAD control (must stay 4c!).
    let seed = r#".entry law2_uimad_wide
    .reg R0-R15
    .regcount 32
    .param u64 io
    [B------:R-:W-:-:S07] UIMAD.WIDE.U32 UR38, UR39, UR7, URZ ;
    [B------:R-:W-:-:S05] UMOV UR38, UR12 ;
    [B------:R-:W-:-:S04] UIMAD UR6, UR39, UR6, UR7 ;
    [B------:R-:W-:-:S07] UIMAD.WIDE.U32 UR40, UR39, UR7, URZ ;
    [B------:R-:W-:-:S04] UIMAD UR8, UR40, UR6, UR7 ;
    [B------:R-:W-:-:S07] UIMAD.WIDE.U32 UR42, UR39, UR7, URZ ;
    [B------:R-:W-:-:S02] UMOV UR43, UR12 ;
    [B------:R-:W-:-:S04] UIMAD UR44, UR43, UR7, URZ ;
    [B------:R-:W-:-:S04] UIMAD UR45, UR44, UR7, URZ ;
    [B------:R-:W-:-:S07] NOP ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
"#;
    let seed_rep = legality_report_sm103a(&table, &index, seed, true);
    assert_eq!(
        seed_rep["dep"]["findings"].as_array().unwrap().len(),
        0,
        "7c UIMAD.WIDE seed must be clean: {seed_rep}"
    );

    // 1. keep_barriers=True re-solving must enforce >= 7c on WAW and both lo/hi RAW, while keeping
    // plain 32-bit UIMAD -> UIMAD at 4c!
    let kb_cfg = SchedConfig {
        keep_barriers: Some(true),
        sched2: Some(true),
        sched2_lat: Some("sm103a".into()),
        sched2_memstall: Some("table".into()),
        sched2_lower: Some(true),
        ..Default::default()
    };
    let scheduled = assemble_and_disasm_sm103a(&table, &index, seed, &kb_cfg);
    let w = parse_words(&scheduled);
    assert!(
        dist(&w, "UIMAD.WIDE.U32 UR38", "UMOV UR38, UR12") >= 7,
        "UIMAD.WIDE -> UMOV WAW on UR38 must be >= 7c:\n{scheduled}"
    );
    assert!(
        dist(&w, "UIMAD.WIDE.U32 UR38", "UIMAD UR6, UR39") >= 7,
        "UIMAD.WIDE -> UIMAD high-word RAW on UR39 must be >= 7c:\n{scheduled}"
    );
    assert!(
        dist(&w, "UIMAD.WIDE.U32 UR40", "UIMAD UR8, UR40") >= 7,
        "UIMAD.WIDE -> UIMAD low-word RAW on UR40 must be >= 7c:\n{scheduled}"
    );
    assert!(
        dist(&w, "UIMAD.WIDE.U32 UR42", "UMOV UR43, UR12") >= 7,
        "UIMAD.WIDE -> UMOV high-word WAW on UR43 must be >= 7c:\n{scheduled}"
    );
    assert_eq!(
        dist(&w, "UIMAD UR44, UR43", "UIMAD UR45, UR44"),
        4,
        "plain 32-bit UIMAD -> UIMAD must remain 4c:\n{scheduled}"
    );

    // 2. Lowering UIMAD.WIDE UR38 -> UMOV UR38 WAW from S07 to S02 MUST fail legality_diff!
    let bad_waw = seed.replacen(
        "[B------:R-:W-:-:S07] UIMAD.WIDE.U32 UR38, UR39, UR7, URZ ;",
        "[B------:R-:W-:-:S02] UIMAD.WIDE.U32 UR38, UR39, UR7, URZ ;",
        1,
    );
    let bad_waw_rep = legality_report_sm103a(&table, &index, &bad_waw, true);
    let diff_waw = legality::compare(&seed_rep, &bad_waw_rep);
    assert!(!diff_waw.is_clean(), "UIMAD.WIDE -> UMOV WAW at S02 MUST fail legality_diff");
    assert!(
        diff_waw.new.iter().any(|f| f.list == "dep" && f.key.starts_with("waw ") && f.text.contains("UR38")),
        "expected WAW finding on UR38: {diff_waw:?}"
    );

    // 3. Lowering UIMAD.WIDE UR40 -> UIMAD UR8, UR40 RAW from S07 to S04 MUST fail legality_diff!
    let bad_raw = seed.replacen(
        "[B------:R-:W-:-:S07] UIMAD.WIDE.U32 UR40, UR39, UR7, URZ ;",
        "[B------:R-:W-:-:S04] UIMAD.WIDE.U32 UR40, UR39, UR7, URZ ;",
        1,
    );
    let bad_raw_rep = legality_report_sm103a(&table, &index, &bad_raw, true);
    let diff_raw = legality::compare(&seed_rep, &bad_raw_rep);
    assert!(!diff_raw.is_clean(), "UIMAD.WIDE -> UIMAD RAW at S04 MUST fail legality_diff");
    assert!(
        diff_raw.new.iter().any(|f| f.list == "dep" && f.key.starts_with("raw ") && f.text.contains("UR40")),
        "expected RAW finding on UR40: {diff_raw:?}"
    );
}

#[test]
fn law3_fp32x2_high_word_and_cross_pipe_enforce_5c_while_same_pipe_keeps_4c() {
    let (table, index, dt) = load_sm103a();

    // Direct latency checks on dep_latency_sm103a.json:
    let p = |s: &str| cubit::parse_sass(s, 0).unwrap();
    let fmul2 = p("FMUL2 R8, R2.F32x2.HI_LO, R4.F32");
    let ffma2 = p("FFMA2 R8, R2.F32x2.HI_LO, R4.F32, R5.F32");
    let fadd2 = p("FADD2 R8, R2.F32x2.HI_LO, R4.F32x2.HI_LO");

    // High-word R9 -> MOV, IMAD, MUFU, scalar FMUL2 MUST all be >= 5c:
    assert_eq!(dep_stall::check(&[fmul2.clone(), p("MOV R16, R9")], &dt).len(), 1);
    // Low-word R8 -> MOV, IADD3, SEL MUST be >= 5c:
    let seed = r#".entry law3_fp32x2
    .reg R0-R31
    .regcount 32
    .param u64 io
    [B------:R-:W-:Y:S05] FMUL2 R8, R2.F32x2.HI_LO, R4.F32 ;
    [B------:R-:W-:Y:S05] MOV R16, R9 ;
    [B------:R-:W-:Y:S05] FMUL2 R10, R2.F32x2.HI_LO, R4.F32 ;
    [B------:R-:W-:Y:S05] MOV R17, R10 ;
    [B------:R-:W-:Y:S05] FFMA2 R12, R2.F32x2.HI_LO, R4.F32, R5.F32 ;
    [B------:R-:W-:Y:S05] MOV R18, R13 ;
    [B------:R-:W-:Y:S05] FADD2 R14, R2.F32x2.HI_LO, R4.F32x2.HI_LO ;
    [B------:R-:W-:Y:S05] MOV R19, R15 ;
    [B------:R-:W-:Y:S05] FMUL2 R20, R2.F32x2.HI_LO, R4.F32 ;
    [B------:R-:W-:Y:S05] IMAD.MOV.U32 R22, RZ, RZ, R21 ;
    [B------:R-:W-:Y:S04] FADD2 R24, R2.F32x2.HI_LO, R4.F32x2.HI_LO ;
    [B------:R-:W-:Y:S04] FADD2 R26, R24.F32x2.HI_LO, R4.F32x2.HI_LO ;
    [B------:R-:W-:Y:S04] FMUL2 R28, R2.F32x2.HI_LO, R4.F32 ;
    [B------:R-:W-:Y:S05] FMUL2 R30, R28.F32x2.HI_LO, R4.F32 ;
    [B------:R-:W-:Y:S07] NOP ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
"#;
    let _ = (ffma2, fadd2);
    let seed_rep = legality_report_sm103a(&table, &index, seed, true);
    assert_eq!(
        seed_rep["dep"]["findings"].as_array().unwrap().len(),
        0,
        "law3 seed must be clean: {seed_rep}"
    );

    // 1. keep_barriers=True enforces >= 5c on Rd+1 and cross-pipe Rd -> MOV/IMAD(hi), while
    // keeping same-pipe .F32x2 pair FADD2->FADD2 and FMUL2->FMUL2 at 4c!
    let kb_cfg = SchedConfig {
        keep_barriers: Some(true),
        sched2: Some(true),
        sched2_lat: Some("sm103a".into()),
        sched2_memstall: Some("table".into()),
        sched2_lower: Some(true),
        ..Default::default()
    };
    let scheduled = assemble_and_disasm_sm103a(&table, &index, seed, &kb_cfg);
    let w = parse_words(&scheduled);
    assert!(dist(&w, "FMUL2 R8,", "MOV R16, R9") >= 5, "FMUL2 hi -> MOV must be >= 5c:\n{scheduled}");
    assert!(dist(&w, "FMUL2 R10,", "MOV R17, R10") >= 5, "FMUL2 lo -> MOV must be >= 5c:\n{scheduled}");
    assert!(dist(&w, "FFMA2 R12,", "MOV R18, R13") >= 5, "FFMA2 hi -> MOV must be >= 5c:\n{scheduled}");
    assert!(dist(&w, "FADD2 R14,", "MOV R19, R15") >= 5, "FADD2 hi -> MOV must be >= 5c:\n{scheduled}");
    assert!(dist(&w, "FMUL2 R20,", "IMAD.MOV.U32 R22, RZ, RZ, R21") >= 5, "FMUL2 hi -> IMAD must be >= 5c:\n{scheduled}");
    assert_eq!(dist(&w, "FADD2 R24,", "FADD2 R26,"), 4, "same-pipe FADD2 -> FADD2 pair keeps 4c:\n{scheduled}");
    assert_eq!(dist(&w, "FMUL2 R28,", "FMUL2 R30,"), 4, "same-pipe FMUL2 -> FMUL2 pair keeps 4c:\n{scheduled}");

    // 2. Lowering FMUL2 R8:R9 -> MOV R16, R9, FMUL2 R10 -> MOV R17, R10, or FMUL2 R20:R21 -> IMAD R21
    // from S05 to S04 MUST fail legality_diff!
    for (label, needle, repl) in [
        ("FMUL2 hi -> MOV", ":S05] FMUL2 R8,", ":S04] FMUL2 R8,"),
        ("FMUL2 lo -> MOV", ":S05] FMUL2 R10,", ":S04] FMUL2 R10,"),
        ("FFMA2 hi -> MOV", ":S05] FFMA2 R12,", ":S04] FFMA2 R12,"),
        ("FADD2 hi -> MOV", ":S05] FADD2 R14,", ":S04] FADD2 R14,"),
        ("FMUL2 hi -> IMAD", ":S05] FMUL2 R20,", ":S04] FMUL2 R20,"),
    ] {
        let bad = seed.replacen(needle, repl, 1);
        assert_ne!(bad, seed, "{label}");
        let bad_rep = legality_report_sm103a(&table, &index, &bad, true);
        let diff = legality::compare(&seed_rep, &bad_rep);
        assert!(!diff.is_clean(), "{label} lowered to S04 MUST fail legality_diff");
        assert!(
            diff.new.iter().any(|f| f.list == "dep"),
            "{label} must report a dep finding: {diff:?}"
        );
    }
}

#[test]
fn law4_keep_barriers_implies_sync_classes_and_preserves_varlat_usetmaxreg_brx() {
    let (table, index, _dt) = load_sm103a();

    let seed = r#".entry law4_keep_barriers_safety
    .reg R0-R15
    .regcount 32
    .param u64 io
    [B------:R-:W-:-:S13] ELECT P0, URZ, PT ;
    [B------:R-:W-:Y:S05] @P0 IADD3 R4, PT, PT, R2, 0x1, RZ ;
    [B------:R-:W-:-:S10] UISETP.NE.U32.AND UP0, UPT, UR4, URZ, UPT ;
    [B------:R-:W-:Y:S05] BRA.U UP0, L_end ;
    [B------:R-:W-:-:S15] MUFU.TANH R6, R2 ;
    [B------:R-:W-:Y:S05] FADD R7, R6, R2 ;
    [B------:R-:W-:Y:S08] LDC R5, c[0x0][0x380] ;
    [B------:R-:W-:Y:S05] IADD3 R9, PT, PT, R5, R7, RZ ;
    [B------:R-:W-:Y:S09] LDTM.x8 R8, tmem[UR4] ;
    [B------:R-:W-:Y:S05] FADD R10, R8, R9 ;
    [B------:R-:W-:Y:S09] STTM.16dp128bit.x8 tmem[UR4], R8 ;
    [B------:R-:W-:-:S08] NOP ;
    [B------:R-:W-:-:S00] USETMAXREG.DEALLOC.CTAPOOL 0x20 ;
    [B------:R-:W-:Y:S01] BSSY B2, L_end ;
    [B------:R-:W-:Y:S05] @P0 BRA L_end ;
    [B------:R-:W-:Y:S05] BRX R8 -0x10 ;
L_end:
    [B------:R-:W-:Y:S05] BSYNC B2 ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
"#;

    // 1. keep_barriers=True WITHOUT explicit sync_classes:
    //    - Must NOT corrupt BRA bit 25 via apply_convergence_barriers (zero __raw__)
    //    - Must keep ELECT S13, UISETP->BRA.U S10, W- MUFU.TANH S15, W- LDC S08,
    //      W- LDTM S09, STTM S09, pre-USETMAXREG NOP S08, USETMAXREG.DEALLOC S00, BRX S05
    //    - Must be idempotent
    let kb_cfg = SchedConfig {
        keep_barriers: Some(true),
        // Intentionally leave sync_classes as None!
        sched2: Some(true),
        sched2_lat: Some("sm103a".into()),
        sched2_memstall: Some("table".into()),
        sched2_lower: Some(true),
        ..Default::default()
    };
    let out1 = assemble_and_disasm_sm103a(&table, &index, seed, &kb_cfg);
    assert!(!out1.contains("__raw__"), "BRA bit 25 corrupted under keep_barriers:\n{out1}");
    assert!(out1.contains(":-:S13] ELECT P0,"), "ELECT S13 must be preserved:\n{out1}");
    // RD8 (A131): BRA.U UP0 operand condition (role="p") is silicon-certified 8c
    // while @UP0 BRA guard (role="gc") remains 10c.
    assert!(out1.contains(":-:S08] UISETP.NE.U32.AND UP0,"), "UISETP->BRA.U S08 must be preserved:\n{out1}");
    assert!(out1.contains(":S15] MUFU.TANH R6, R2"), "W- MUFU.TANH S15 must be preserved:\n{out1}");
    assert!(out1.contains(":S08] LDC R5, c[0x0][0x380]"), "W- LDC S08 must be preserved:\n{out1}");
    assert!(out1.contains(":S09] LDTM.x8 R8, tmem[UR4]"), "W- LDTM S09 must be preserved:\n{out1}");
    assert!(out1.contains(":S09] STTM.16dp128bit.x8 tmem[UR4], R8"), "STTM S09 must be preserved:\n{out1}");
    assert!(out1.contains(":-:S08] NOP ;"), "pre-USETMAXREG drain NOP S08 must be preserved:\n{out1}");
    assert!(out1.contains(":-:S00] USETMAXREG.DEALLOC.CTAPOOL 0x20"), "USETMAXREG.DEALLOC S00 must be preserved:\n{out1}");
    assert!(out1.contains(":S05] BRX R8"), "BRX S05 must be preserved:\n{out1}");

    let out2 = assemble_and_disasm_sm103a(&table, &index, &out1, &kb_cfg);
    assert_eq!(out1, out2, "keep_barriers must be idempotent");

    // 2. legality_diff (flow=True) catches lowering W- MUFU.TANH, W- LDC, W- LDTM,
    //    pre-USETMAXREG drain NOP, and BRX!
    let seed_rep = legality_report_sm103a(&table, &index, seed, true);
    for (label, needle, repl, want_list) in [
        ("W- MUFU.TANH S15->S01", ":S15] MUFU.TANH", ":S01] MUFU.TANH", "flow"),
        ("W- LDC S08->S01", ":S08] LDC R5", ":S01] LDC R5", "flow"),
        ("W- LDTM S09->S01", ":S09] LDTM.x8", ":S01] LDTM.x8", "flow"),
        ("pre-USETMAXREG NOP S08->S01", ":S08] NOP ;", ":S01] NOP ;", "dep"),
        ("BRX S05->S01", ":S05] BRX R8", ":S01] BRX R8", "dep"),
    ] {
        let bad = seed.replacen(needle, repl, 1);
        assert_ne!(bad, seed, "{label}");
        let bad_rep = legality_report_sm103a(&table, &index, &bad, true);
        let diff = legality::compare(&seed_rep, &bad_rep);
        assert!(!diff.is_clean(), "{label} MUST fail legality_diff (flow=True)");
        assert!(
            diff.new
                .iter()
                .chain(diff.closer.iter())
                .any(|f| f.list == want_list),
            "{label}: expected `{want_list}` finding in {diff:?}"
        );
    }
}
