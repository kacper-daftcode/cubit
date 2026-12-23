//! Red-first regression suite for RD8 & RD9 certified Blackwell silicon laws (`sm_120` & `sm_103a`).
//!
//! Covers:
//! - C1 (`A129`): `sm_103a` 5-tier `tcgen05` `UR/UP` latency matrix (`UISETP -> UTC*MMA acc_op` &
//!   `@UPx` guard closure), `default_latency`/`class_number` precedence fix, and `flag_rule`
//!   `UP0..UP6` carry/guard hold extension + non-frozen `stall >= 12` `Y=0` belt-and-suspenders.

use cubit::{
    decoder::DecodeIndex,
    dep_stall::{self, DepLatTable},
    flag_rule,
    ir::Instruction,
    legality,
    parse_sass,
    pipeline::{self, AsmOptions},
    sass_file::parse_sass_file_str_strict,
    sched_config::{self, SchedConfig},
    sync_class,
    table::IsaTable,
};
use std::path::Path;

fn mk_insn(src: &str, addr: u32, stall: u8, yield_flag: bool) -> Instruction {
    let mut ins = parse_sass(src, addr).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    ins.hand_sched = false;
    ins.ctrl.stall = stall;
    ins.ctrl.yield_flag = yield_flag;
    ins.ctrl.read_bar = 7;
    ins.ctrl.write_bar = 7;
    ins.ctrl.wait_mask = 0;
    ins
}

#[test]
fn c1_tcgen05_five_tier_sm103a_latencies_and_uisetp_acc_op_closure() {
    let tbl = DepLatTable::from_spec("sm103a", 103).expect("load sm103a dep_latency table");

    // Tier 1: UMOV -> UTCQMMA tmem (u2) passes at S01 (L=1).
    let tier1 = vec![
        mk_insn("UMOV UR11, 0x0", 0x00, 1, true),
        mk_insn(
            "UTCQMMA gdesc[UR12], gdesc[UR8], tmem[UR11], tmem[UR76], idesc[UR77], tmem[UR16], UPT",
            0x10,
            1,
            true,
        ),
    ];
    let rep1 = dep_stall::check(&tier1, &tbl);
    assert!(
        rep1.is_empty(),
        "Tier 1 UMOV->UTCQMMA u2 must pass at S01, got: {rep1:?}"
    );

    // Tier 2: UMOV -> UTCQMMA/UTCHMMA/UTCOMMA gdesc_{lo,hi} (u0, u1) fails at S01 (need=2, non-defaulted), passes at S02.
    for (prod_s, cons_s, label) in [
        (
            "UMOV UR12, 0x100",
            "UTCQMMA gdesc[UR12], gdesc[UR8], tmem[UR11], tmem[UR76], idesc[UR77], tmem[UR16], UPT",
            "UMOV lo -> UTCQMMA u0",
        ),
        (
            "UMOV UR13, 0x200",
            "UTCQMMA gdesc[UR12], gdesc[UR8], tmem[UR11], tmem[UR76], idesc[UR77], tmem[UR16], UPT",
            "UMOV hi -> UTCQMMA u0",
        ),
        (
            "UMOV UR9, 0x300",
            "UTCQMMA gdesc[UR12], gdesc[UR8], tmem[UR11], tmem[UR76], idesc[UR77], tmem[UR16], UPT",
            "UMOV hi -> UTCQMMA u1",
        ),
        (
            "UMOV UR5, 0x300",
            "UTCHMMA gdesc[UR24], gdesc[UR4], tmem[UR34], tmem[UR22], idesc[UR23], UPT",
            "UMOV hi -> UTCHMMA u1",
        ),
        (
            "UMOV UR11, 0x300",
            "UTCOMMA gdesc[UR8], gdesc[UR10], tmem[UR6], tmem[UR4], idesc[UR5], tmem[UR12], UPT",
            "UMOV hi -> UTCOMMA u1",
        ),
    ] {
        let bad = vec![mk_insn(prod_s, 0x00, 1, true), mk_insn(cons_s, 0x10, 1, true)];
        let rb = dep_stall::check(&bad, &tbl);
        assert!(
            rb.iter().any(|v| v.have == 1 && v.need == 2 && !v.defaulted),
            "{label}: S01 must report non-defaulted need=2 violation, got: {rb:?}"
        );
        let ok = vec![mk_insn(prod_s, 0x00, 2, true), mk_insn(cons_s, 0x10, 1, true)];
        let ro = dep_stall::check(&ok, &tbl);
        assert!(ro.is_empty(), "{label}: S02 must pass, got: {ro:?}");
    }

    // Tier 3: UIADD3 / ULOP3 / ULEA -> UTCQMMA/UTCHMMA/UTCOMMA gdesc_{lo,hi} (u0, u1): fails at S07 (need=9, non-defaulted), passes at S09.
    for (prod_s, cons_s, label) in [
        (
            "UIADD3 UR9, UR8, 0x10, URZ",
            "UTCQMMA gdesc[UR12], gdesc[UR8], tmem[UR11], tmem[UR76], idesc[UR77], tmem[UR16], UPT",
            "UIADD3 hi -> UTCQMMA u1",
        ),
        (
            "ULOP3.LUT UR4, UR6, UR8, URZ, 0xf0, !UPT",
            "UTCHMMA gdesc[UR24], gdesc[UR4], tmem[UR34], tmem[UR22], idesc[UR23], UPT",
            "ULOP3 -> UTCHMMA u1",
        ),
        (
            "ULEA UR24, UR6, UR8, 0x4",
            "UTCHMMA gdesc[UR24], gdesc[UR4], tmem[UR34], tmem[UR22], idesc[UR23], UPT",
            "ULEA -> UTCHMMA u0",
        ),
        (
            "ULEA UR9, UR6, UR8, 0x4",
            "UTCQMMA gdesc[UR12], gdesc[UR8], tmem[UR11], tmem[UR76], idesc[UR77], tmem[UR16], UPT",
            "ULEA hi -> UTCQMMA u1",
        ),
        (
            "ULOP3.LUT UR11, UR6, UR8, URZ, 0xf0, !UPT",
            "UTCOMMA gdesc[UR8], gdesc[UR10], tmem[UR6], tmem[UR4], idesc[UR5], tmem[UR12], UPT",
            "ULOP3 hi -> UTCOMMA u1",
        ),
    ] {
        let bad = vec![mk_insn(prod_s, 0x00, 7, false), mk_insn(cons_s, 0x10, 1, true)];
        let rb = dep_stall::check(&bad, &tbl);
        assert!(
            rb.iter().any(|v| v.have == 7 && v.need == 9 && !v.defaulted),
            "{label}: S07 must report non-defaulted need=9 violation, got: {rb:?}"
        );
        let ok = vec![mk_insn(prod_s, 0x00, 9, false), mk_insn(cons_s, 0x10, 1, true)];
        let ro = dep_stall::check(&ok, &tbl);
        assert!(ro.is_empty(), "{label}: S09 must pass, got: {ro:?}");
    }

    // Tier 4 (CRITICAL LIVE BUG CLOSURE): UISETP -> UTCQMMA / UTCHMMA / UTCOMMA acc_op (UPx, role p)
    // Previously fell through to defaults.pred_operand = 5! Must require need=10 (non-defaulted).
    for (cons_s, label) in [
        (
            "UTCQMMA gdesc[UR12], gdesc[UR8], tmem[UR11], tmem[UR76], idesc[UR77], tmem[UR16], UP3",
            "UISETP -> UTCQMMA acc_op",
        ),
        (
            "UTCHMMA gdesc[UR24], gdesc[UR4], tmem[UR34], tmem[UR22], idesc[UR23], UP3",
            "UISETP -> UTCHMMA acc_op",
        ),
        (
            "UTCOMMA gdesc[UR8], gdesc[UR10], tmem[UR6], tmem[UR4], idesc[UR5], tmem[UR12], UP3",
            "UISETP -> UTCOMMA acc_op",
        ),
    ] {
        let bad = vec![
            mk_insn("UISETP.NE.U32.AND UP3, UPT, UR4, URZ, UPT", 0x00, 8, false),
            mk_insn(cons_s, 0x10, 1, true),
        ];
        let rb = dep_stall::check(&bad, &tbl);
        assert!(
            rb.iter().any(|v| v.have == 8 && v.need == 10 && !v.defaulted),
            "{label}: S08 must report non-defaulted need=10 violation, got: {rb:?}"
        );
        let ok = vec![
            mk_insn("UISETP.NE.U32.AND UP3, UPT, UR4, URZ, UPT", 0x00, 10, false),
            mk_insn(cons_s, 0x10, 1, true),
        ];
        let ro = dep_stall::check(&ok, &tbl);
        assert!(ro.is_empty(), "{label}: S10 must pass, got: {ro:?}");
    }

    // Tier 5: UISETP -> @UPx guard on UTCQMMA / UTCHMMA / UTCOMMA / UTCBAR: fails at S09 (need=10, non-defaulted), passes at S10.
    for (cons_s, label) in [
        (
            "@UP0 UTCQMMA gdesc[UR12], gdesc[UR8], tmem[UR11], tmem[UR76], idesc[UR77], tmem[UR16], UPT",
            "UISETP -> @UP0 UTCQMMA guard",
        ),
        (
            "@UP0 UTCHMMA gdesc[UR24], gdesc[UR4], tmem[UR34], tmem[UR22], idesc[UR23], UPT",
            "UISETP -> @UP0 UTCHMMA guard",
        ),
        (
            "@UP0 UTCOMMA gdesc[UR8], gdesc[UR10], tmem[UR6], tmem[UR4], idesc[UR5], tmem[UR12], UPT",
            "UISETP -> @UP0 UTCOMMA guard",
        ),
        (
            "@UP0 UTCBAR [UR8], URZ",
            "UISETP -> @UP0 UTCBAR guard",
        ),
    ] {
        let bad = vec![
            mk_insn("UISETP.NE.U32.AND UP0, UPT, UR4, URZ, UPT", 0x00, 9, false),
            mk_insn(cons_s, 0x10, 1, true),
        ];
        let rb = dep_stall::check(&bad, &tbl);
        assert!(
            rb.iter().any(|v| v.have == 9 && v.need == 10 && !v.defaulted),
            "{label}: S09 must report non-defaulted need=10 violation, got: {rb:?}"
        );
        let ok = vec![
            mk_insn("UISETP.NE.U32.AND UP0, UPT, UR4, URZ, UPT", 0x00, 10, false),
            mk_insn(cons_s, 0x10, 1, true),
        ];
        let ro = dep_stall::check(&ok, &tbl);
        assert!(ro.is_empty(), "{label}: S10 must pass, got: {ro:?}");
    }

    // Default-latency soundness fallback for uncelled UP producers (e.g., UPLOP3 -> UTCQMMA acc_op and @UP0 HMMA guard):
    // Must NEVER drop to defaults.pred_operand (5) or defaults.mma_input (7)!
    let uncelled_acc = vec![
        mk_insn("UPLOP3.LUT UP3, UPT, UP0, UP1, UPT, 0x80, 0x0", 0x00, 8, false),
        mk_insn(
            "UTCQMMA gdesc[UR12], gdesc[UR8], tmem[UR11], tmem[UR76], idesc[UR77], tmem[UR16], UP3",
            0x10,
            1,
            true,
        ),
    ];
    let ru = dep_stall::check(&uncelled_acc, &tbl);
    assert!(
        ru.iter().any(|v| v.have == 8 && v.need >= 10),
        "uncelled UPLOP3 -> UTCQMMA acc_op must default to >= 10 (not pred_operand=5), got: {ru:?}"
    );

    let uncelled_hmma_guard = vec![
        mk_insn("UPLOP3.LUT UP0, UPT, UP1, UP2, UPT, 0x80, 0x0", 0x00, 8, false),
        mk_insn("@UP0 HMMA.16816.F32 R4, R8, R12, R4", 0x10, 1, true),
    ];
    let rg = dep_stall::check(&uncelled_hmma_guard, &tbl);
    assert!(
        rg.iter().any(|v| v.have == 8 && v.need >= 10),
        "uncelled @UP0 guard on HMMA must evaluate @UP BEFORE cons_mma (need >= 10, not mma_input=7), got: {rg:?}"
    );
}

#[test]
fn c1_f2_tc_fp8_base_sched2_lower_keeps_uisetp_to_utcqmma_ge_10_and_zero_y1_s12() {
    let sass = r#"
.entry f2_tc_fp8_base_regression
    .reg R0-R15
    .param ptr out
    UISETP.NE.U32.AND UP3, UPT, UR4, URZ, UPT ;
    UMOV UR9, 0x1000 ;
    UMOV UR13, 0x2000 ;
    UMOV UR11, 0x0 ;
    UMOV UR16, 0x0 ;
    ELECT P0, URZ, PT ;
    UTCQMMA gdesc[UR12], gdesc[UR8], tmem[UR11], tmem[UR76], idesc[UR77], tmem[UR16], UP3 ;
    EXIT ;
"#;
    let table_path = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm103a.json.gz"));
    let table = IsaTable::load(table_path).expect("load sm103a table");
    let decode_idx = DecodeIndex::build(&table);
    let opts = AsmOptions {
        template_bytes: None,
        eiattr_bytes: None,
        only_kernel: None,
        mercury_stub: None,
        allow_regcount_change: true,
        allow_stale_metadata: false,
        relocate_metadata: false,
        driver_abi: 13,
        verbose: false,
        output_label: None,
    };

    for flag_rule_opt in [Some("1"), Some("none")] {
        let cfg = SchedConfig {
            sched2: Some(true),
            sched2_lat: Some("sm103a".to_string()),
            sched2_memstall: Some("table".to_string()),
            sched2_lower: Some(true),
            flag_rule: flag_rule_opt.map(|s| s.to_string()),
            ..SchedConfig::default()
        };

        let asm_res = sched_config::with_config(&cfg, || {
            pipeline::assemble_directive_to_bytes(&table, sass, &opts)
        })
        .unwrap_or_else(|e| panic!("assemble flag_rule={flag_rule_opt:?} failed: {e}"));

        let frozen_list = pipeline::disassemble_frozen_kernels(
            &asm_res.cubin_bytes,
            &table,
            &decode_idx,
            None,
            false,
            false,
        )
        .expect("disassemble frozen");
        let frozen = &frozen_list[0].1;
        let parsed = parse_sass_file_str_strict(frozen).expect("parse frozen");
        let insns = &parsed.kernels[0].instructions;

        let uisetp_idx = insns
            .iter()
            .position(|i| i.opcode == "UISETP")
            .expect("UISETP present");
        let mma_idx = insns
            .iter()
            .position(|i| i.opcode == "UTCQMMA")
            .expect("UTCQMMA present");
        let elapsed: u32 = insns[uisetp_idx..mma_idx]
            .iter()
            .map(|i| i.ctrl.stall as u32)
            .sum();
        assert!(
            elapsed >= 10,
            "flag_rule={flag_rule_opt:?}: UISETP -> UTCQMMA acc_op elapsed={elapsed} < 10:\n{frozen}"
        );
        for ins in insns {
            assert!(
                !(ins.ctrl.stall >= 12 && ins.ctrl.yield_flag),
                "flag_rule={flag_rule_opt:?}: illegal [Y=1, S>=12] emitted on `{}`:\n{frozen}",
                ins.opcode_full
            );
        }
    }
}

#[test]
fn c1_guard_sm103a_carry_yield_tracks_up0_up6_and_clears_stall_ge_12() {
    // 1. UISETP UP3 hold feeding UTCQMMA acc_op must clear Y on non-frozen holds >= 3.
    let mut k_acc = vec![
        mk_insn("UISETP.NE.U32.AND UP3, UPT, UR4, URZ, UPT", 0x00, 6, true),
        mk_insn("UMOV UR9, 0x1000", 0x10, 4, true),
        mk_insn(
            "UTCQMMA gdesc[UR12], gdesc[UR8], tmem[UR11], tmem[UR76], idesc[UR77], tmem[UR16], UP3",
            0x20,
            1,
            true,
        ),
    ];
    let rep_acc = flag_rule::guard_sm103a_carry_yield(&mut k_acc);
    assert!(
        !k_acc[0].ctrl.yield_flag && !k_acc[1].ctrl.yield_flag,
        "UISETP UP3 and intermediate hold before UTCQMMA acc_op must have Y cleared (rep={rep_acc:?})"
    );

    // 2. UISETP UP0 hold feeding @UP0 UTCBAR guard must clear Y.
    let mut k_guard = vec![
        mk_insn("UISETP.NE.U32.AND UP0, UPT, UR4, URZ, UPT", 0x00, 5, true),
        mk_insn("UMOV UR8, 0x0", 0x10, 5, true),
        mk_insn("@UP0 UTCBAR [UR8], URZ", 0x20, 1, true),
    ];
    let rep_guard = flag_rule::guard_sm103a_carry_yield(&mut k_guard);
    assert!(
        !k_guard[0].ctrl.yield_flag && !k_guard[1].ctrl.yield_flag,
        "UISETP UP0 and intermediate hold before @UP0 UTCBAR must have Y cleared (rep={rep_guard:?})"
    );

    // 3. Belt-and-suspenders: any non-frozen instruction with stall >= 12 gets Y cleared.
    let mut k_s12 = vec![
        mk_insn("FFMA R4, R6, R8, R10", 0x00, 12, true),
        mk_insn("FFMA R12, R14, R16, R18", 0x10, 15, true),
    ];
    let mut frozen_s12 = mk_insn("FFMA R20, R22, R24, R26", 0x20, 12, true);
    frozen_s12.hand_sched = true;
    k_s12.push(frozen_s12);
    let rep_s12 = flag_rule::guard_sm103a_carry_yield(&mut k_s12);
    assert_eq!(rep_s12.cleared, 2);
    assert!(!k_s12[0].ctrl.yield_flag, "non-frozen S12 must clear Y");
    assert!(!k_s12[1].ctrl.yield_flag, "non-frozen S15 must clear Y");
    assert!(k_s12[2].ctrl.yield_flag, "hand_sched S12 must remain untouched");
}

// ============================================================================
// C2 (A130): Dynamic LDGDEPBAR[Wx] + RD8/RD9 P0 Soundness Linters
// ============================================================================

#[test]
fn c2_dynamic_ldgdepbar_wx_reservation_and_preservation_with_0x36_exclusion() {
    // 1. Dynamic W1 on LDGDEPBAR + DEPBAR.LE SB1 reserves ONLY SB1 (0x02), NOT SB0!
    let mut ld = mk_insn("LDGSTS.E.BYPASS.128 [R20], desc[UR4][R6.64], PT", 0x00, 1, true);
    let mut ldgdep = mk_insn("LDGDEPBAR", 0x10, 2, false);
    ldgdep.ctrl.write_bar = 1;
    let depbar = mk_insn("DEPBAR.LE SB1, 0x0", 0x20, 4, false);
    let alloc_drain = mk_insn("DEPBAR.LE SB5, 0x36", 0x30, 4, false);
    ld.ctrl.write_bar = 7;
    let mask = sync_class::depbar_reserved_mask(&[ld, ldgdep, depbar, alloc_drain]);
    assert_eq!(
        mask, 0x02,
        "LDGDEPBAR[W1] + DEPBAR.LE SB1 + tcgen05.alloc 0x36 must reserve ONLY SB1 (0x02), got 0x{mask:02x}"
    );

    // 2. Scheduling preserves LDGDEPBAR's valid write_bar == 1 (never clobbered to 0)
    //    and keeps general loads off SB1.
    let mut insns = vec![
        mk_insn("LDCU.64 UR4, c[0x0][0x358]", 0x00, 1, true),
        mk_insn("LDG.E.128 R8, desc[UR4][R2.64]", 0x10, 1, true),
        mk_insn("LDGSTS.E.BYPASS.128 [R20], desc[UR4][R6.64], PT", 0x20, 1, true),
        {
            let mut x = mk_insn("LDGDEPBAR", 0x30, 2, false);
            x.ctrl.write_bar = 1;
            x
        },
        mk_insn("DEPBAR.LE SB1, 0x0", 0x40, 4, false),
        mk_insn("IADD3 R8, PT, PT, R8, R9, RZ", 0x50, 1, true),
        mk_insn("EXIT", 0x60, 5, false),
    ];
    let table = IsaTable::load(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tables/sm120.json.gz"
    )))
    .expect("load sm120 table");
    let cfg = SchedConfig {
        sync_classes: Some(true),
        sched2: Some(true),
        sched2_lat: Some("sm120".into()),
        sched2_memstall: Some("table".into()),
        ..Default::default()
    };
    sched_config::with_config(&cfg, || {
        cubit::scheduling_pass::schedule(&mut insns, Some(&table));
    });
    assert_eq!(
        insns[3].ctrl.write_bar, 1,
        "scheduling must preserve LDGDEPBAR W1 instead of clobbering it to 0"
    );
    assert_ne!(
        insns[1].ctrl.write_bar, 1,
        "general LDG must not collide with LDGDEPBAR's reserved SB1"
    );
}

#[test]
fn c2_opex_y1_stall_ge12_legality_and_fail_closed_compare() {
    let tbl103 = DepLatTable::from_spec("sm103a", 103).expect("load sm103a dep table");
    let clean = vec![
        mk_insn("FFMA R4, R6, R8, R10", 0x00, 12, false),
        mk_insn("FFMA R12, R14, R16, R18", 0x10, 15, false),
        mk_insn("EXIT", 0x20, 5, false),
    ];
    let mut bad = clean.clone();
    bad[0].ctrl.yield_flag = true;
    bad[0].hand_sched = true; // even hand_sched must be flagged!
    bad[1].ctrl.yield_flag = true;

    let rep_clean = legality::report_with_config("k", &clean, None, &tbl103, true, false);
    assert!(
        rep_clean.get("opex_y1_stall_ge12").is_none(),
        "clean Y=0 S12/S15 must omit opex_y1_stall_ge12: {rep_clean}"
    );
    let rep_bad = legality::report_with_config("k", &bad, None, &tbl103, true, false);
    assert_eq!(
        rep_bad["opex_y1_stall_ge12"]["count"].as_u64(),
        Some(2),
        "must detect both [Y=1, S12] (hand_sched) and [Y=1, S15]: {rep_bad}"
    );
    let diff = legality::compare(&rep_clean, &rep_bad);
    assert!(
        !diff.is_clean(),
        "legality::compare must fail closed when candidate introduces [Y=1, S>=12]: {diff:?}"
    );
    let clean_diff = legality::compare(&rep_clean, &rep_clean);
    assert!(
        clean_diff.is_clean(),
        "clean seed vs clean cand must stay clean: {clean_diff:?}"
    );
}

#[test]
fn c2_universal_wx_y_s01_to_bx_ban_across_all_producers() {
    let tbl120 = DepLatTable::from_spec("sm120", 120).expect("load sm120 dep table");
    let tbl103 = DepLatTable::from_spec("sm103a", 103).expect("load sm103a dep table");
    let producers = [
        ("S2UR UR8, SR_CTAID.X", "UIADD3 UR10, UR8, 0x1, URZ", "S2UR"),
        ("LDCU UR8, c[0x0][0x358]", "UIADD3 UR10, UR8, 0x1, URZ", "LDCU"),
        ("S2R R8, SR_TID.X", "IADD3 R10, PT, PT, R8, 0x1, RZ", "S2R"),
        ("LDS R8, [R20]", "IADD3 R10, PT, PT, R8, 0x1, RZ", "LDS"),
        ("LDG.E R8, desc[UR4][R2.64]", "IADD3 R10, PT, PT, R8, 0x1, RZ", "LDG"),
        ("MUFU.EX2 R8, R4", "FFMA R10, R8, R6, R10", "MUFU"),
        ("SHFL.IDX PT, R8, R4, 0x1, 0x1f", "IADD3 R10, PT, PT, R8, 0x1, RZ", "SHFL"),
    ];
    for (prod_s, cons_s, label) in producers {
        for (arch, tbl) in [("sm120", &tbl120), ("sm103a", &tbl103)] {
            // [W0:Y:S01] -> [B0] => MUST report error!
            let mut p = mk_insn(prod_s, 0x00, 1, true);
            p.ctrl.write_bar = 0;
            let mut c = mk_insn(cons_s, 0x10, 1, true);
            c.ctrl.wait_mask = 1 << 0;
            let rep_bad = legality::report_with_config("k", &[p.clone(), c.clone()], None, tbl, true, false);
            assert!(
                rep_bad["wx_yield_s01_hazards"]
                    .as_array()
                    .is_some_and(|a| !a.is_empty() && a[0]["severity"] == "error"),
                "{arch}/{label}: [W0:Y:S01]->[B0] must emit wx_yield_s01_hazards error, got: {rep_bad}"
            );

            // [W0:-:S01] -> [B0] => SAFE (0 errors)
            let mut p_y0 = p.clone();
            p_y0.ctrl.yield_flag = false;
            let rep_y0 = legality::report_with_config("k", &[p_y0, c.clone()], None, tbl, true, false);
            assert!(
                rep_y0.get("wx_yield_s01_hazards").is_none(),
                "{arch}/{label}: [W0:-:S01]->[B0] must be clean, got: {rep_y0}"
            );

            // [W0:Y:S02] -> [B0] => SAFE (0 errors)
            let mut p_s02 = p.clone();
            p_s02.ctrl.stall = 2;
            let rep_s02 = legality::report_with_config("k", &[p_s02, c], None, tbl, true, false);
            assert!(
                rep_s02.get("wx_yield_s01_hazards").is_none(),
                "{arch}/{label}: [W0:Y:S02]->[B0] must be clean, got: {rep_s02}"
            );
        }
    }
}

#[test]
fn c2_depbar_unconditional_s4_floor_and_scoreboard_54_overflow() {
    let tbl120 = DepLatTable::from_spec("sm120", 120).expect("load sm120 dep table");
    let tbl103 = DepLatTable::from_spec("sm103a", 103).expect("load sm103a dep table");

    for (stall, y, expect_err) in [
        (3u8, true, true),
        (3, false, true),
        (2, false, true),
        (1, true, true),
        (4, true, false),
        (4, false, false),
    ] {
        let insns = vec![mk_insn("DEPBAR.LE SB0, 0x0", 0x00, stall, y)];
        for tbl in [&tbl120, &tbl103] {
            let rep = legality::report_with_config("k", &insns, None, tbl, false, false);
            let has_err = rep
                .get("depbar_stall_violations")
                .and_then(|v| v.as_array())
                .is_some_and(|a| !a.is_empty());
            assert_eq!(
                has_err, expect_err,
                "DEPBAR.LE S{stall:02} Y={y} on {} expect_err={expect_err}, got: {rep}",
                tbl.arch
            );
        }
    }

    // dep_stall::apply raises DEPBAR.LE below S04, and CUBIT_SCHED2_LOWER=1 with CUBIT_SYNC_CLASSES=0
    // NEVER lowers DEPBAR.LE below S04!
    let sass = r#"
.entry depbar_floor_lower_test
    .reg R0-R15
    .param ptr out
    LDGSTS.E.BYPASS.128 [R4], desc[UR4][R2.64], PT ;
    LDGDEPBAR ;
    DEPBAR.LE SB0, 0x0 ;
    LDS R8, [R4] ;
    EXIT ;
"#;
    let table120 = IsaTable::load(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tables/sm120.json.gz"
    )))
    .expect("load sm120 table");
    let decode_idx = DecodeIndex::build(&table120);
    let opts = AsmOptions {
        template_bytes: None,
        eiattr_bytes: None,
        only_kernel: None,
        mercury_stub: None,
        allow_regcount_change: true,
        allow_stale_metadata: false,
        relocate_metadata: false,
        driver_abi: 12,
        verbose: false,
        output_label: None,
    };
    let cfg = SchedConfig {
        sync_classes: Some(false),
        sched2: Some(true),
        sched2_lat: Some("sm120".into()),
        sched2_memstall: Some("table".into()),
        sched2_lower: Some(true),
        ..Default::default()
    };
    let res = sched_config::with_config(&cfg, || {
        pipeline::assemble_directive_to_bytes(&table120, sass, &opts)
    })
    .expect("assemble depbar floor test");
    let frozen = pipeline::disassemble_frozen_kernels(
        &res.cubin_bytes,
        &table120,
        &decode_idx,
        None,
        false,
        false,
    )
    .expect("disassemble frozen");
    let parsed = parse_sass_file_str_strict(&frozen[0].1).expect("parse frozen");
    let depbar_ins = parsed.kernels[0]
        .instructions
        .iter()
        .find(|i| i.opcode == "DEPBAR")
        .expect("DEPBAR present");
    assert!(
        depbar_ins.ctrl.stall >= 4,
        "CUBIT_SCHED2_LOWER=1 with sync_classes=0 must keep DEPBAR.LE stall >= 4, got S{:02}:\n{}",
        depbar_ins.ctrl.stall,
        frozen[0].1
    );

    // Scoreboard 6x54 saturation: 55 consecutive unwaited W0 loads -> warn; 54 -> clean.
    let mk_loads = |count: usize| -> Vec<Instruction> {
        (0..count)
            .map(|k| {
                let mut i = mk_insn("LDG.E.128 R8, desc[UR4][R2.64]", (k * 16) as u32, 1, true);
                i.ctrl.write_bar = 0;
                i
            })
            .collect()
    };
    let rep54 = legality::report_with_config("k", &mk_loads(54), None, &tbl120, false, false);
    assert!(
        rep54.get("scoreboard_54_overflow").is_none(),
        "54 unwaited W0 ops must NOT overflow: {rep54}"
    );
    let rep55 = legality::report_with_config("k", &mk_loads(55), None, &tbl120, false, false);
    assert!(
        rep55["scoreboard_54_overflow"]
            .as_array()
            .is_some_and(|a| !a.is_empty() && a[0]["severity"] == "warn"),
        "55 unwaited W0 ops must warn scoreboard_54_overflow: {rep55}"
    );
}

#[test]
fn c2_ldgsts_bypass_waw_s2ur_nonuniform_lds_addr_war_and_predicated_rfc_d8() {
    let tbl120 = DepLatTable::from_spec("sm120", 120).expect("load sm120 dep table");
    let tbl103 = DepLatTable::from_spec("sm103a", 103).expect("load sm103a dep table");

    // 1. LDGSTS.E.BYPASS single-buffered loop + DEPBAR.LE SB0, 0x1 => error!
    let loop_bad = vec![
        mk_insn("LDGSTS.E.BYPASS.128 [R4], desc[UR4][R2.64], PT", 0x00, 1, true),
        {
            let mut x = mk_insn("LDGDEPBAR", 0x10, 2, false);
            x.ctrl.write_bar = 0;
            x
        },
        mk_insn("DEPBAR.LE SB0, 0x1", 0x20, 4, false),
        mk_insn("@P0 BRA 0x0", 0x30, 5, false),
    ];
    let rep_waw_bad = legality::report_with_config("k", &loop_bad, None, &tbl120, false, false);
    assert!(
        rep_waw_bad["ldgsts_bypass_waw"]
            .as_array()
            .is_some_and(|a| !a.is_empty() && a[0]["severity"] == "error"),
        "single-buffered LDGSTS.BYPASS + wait_group=1 must emit ldgsts_bypass_waw error: {rep_waw_bad}"
    );
    // Changing to DEPBAR.LE SB0, 0x0 => clean
    let mut loop_drain0 = loop_bad.clone();
    loop_drain0[2] = mk_insn("DEPBAR.LE SB0, 0x0", 0x20, 4, false);
    let rep_waw_ok0 = legality::report_with_config("k", &loop_drain0, None, &tbl120, false, false);
    assert!(
        rep_waw_ok0.get("ldgsts_bypass_waw").is_none(),
        "DEPBAR.LE SB0, 0x0 drain must be clean: {rep_waw_ok0}"
    );
    // Double-buffered [R4+0x0] / [R4+0x400] => clean
    let loop_dbuf = vec![
        mk_insn("LDGSTS.E.BYPASS.128 [R4], desc[UR4][R2.64], PT", 0x00, 1, true),
        mk_insn("LDGSTS.E.BYPASS.128 [R4+0x400], desc[UR4][R2.64+0x400], PT", 0x10, 1, true),
        {
            let mut x = mk_insn("LDGDEPBAR", 0x20, 2, false);
            x.ctrl.write_bar = 0;
            x
        },
        mk_insn("DEPBAR.LE SB0, 0x1", 0x30, 4, false),
        mk_insn("@P0 BRA 0x0", 0x40, 5, false),
    ];
    let rep_waw_ok2 = legality::report_with_config("k", &loop_dbuf, None, &tbl120, false, false);
    assert!(
        rep_waw_ok2.get("ldgsts_bypass_waw").is_none(),
        "double-buffered LDGSTS.BYPASS must be clean: {rep_waw_ok2}"
    );

    // 2. S2UR non-uniform SR silent-zero + unbarriered S2UR
    for bad_s2ur in [
        "S2UR UR8, SR_TID.X",
        "S2UR UR8, SR_LANEID",
        "S2UR UR8, SR_VIRTID",
    ] {
        let mut s = mk_insn(bad_s2ur, 0x00, 2, true);
        s.ctrl.write_bar = 0;
        let rep = legality::report_with_config("k", &[s], None, &tbl120, false, false);
        assert!(
            rep["s2ur_hazards"]
                .as_array()
                .is_some_and(|a| !a.is_empty() && a[0]["severity"] == "error"),
            "`{bad_s2ur}` must emit s2ur_hazards error: {rep}"
        );
    }
    // Unbarriered CTA-uniform S2UR whose URd is read later => error
    let s2ur_unbar = vec![
        mk_insn("S2UR UR8, SR_CTAID.X", 0x00, 2, true),
        mk_insn("UIADD3 UR10, UR8, 0x1, URZ", 0x10, 1, true),
    ];
    let rep_s2ur_unbar = legality::report_with_config("k", &s2ur_unbar, None, &tbl120, false, false);
    assert!(
        rep_s2ur_unbar["s2ur_hazards"]
            .as_array()
            .is_some_and(|a| !a.is_empty() && a[0]["severity"] == "error"),
        "unbarriered S2UR must emit s2ur_hazards error: {rep_s2ur_unbar}"
    );
    // Properly barriered CTA-uniform S2UR => clean
    let mut s2ur_ok_p = mk_insn("S2UR UR8, SR_CTAID.X", 0x00, 2, true);
    s2ur_ok_p.ctrl.write_bar = 0;
    let mut s2ur_ok_c = mk_insn("UIADD3 UR10, UR8, 0x1, URZ", 0x10, 1, true);
    s2ur_ok_c.ctrl.wait_mask = 1 << 0;
    let rep_s2ur_ok = legality::report_with_config("k", &[s2ur_ok_p, s2ur_ok_c], None, &tbl120, false, false);
    assert!(
        rep_s2ur_ok.get("s2ur_hazards").is_none(),
        "barriered S2UR SR_CTAID.X must be clean: {rep_s2ur_ok}"
    );

    // 3. Universal post-FIFO LDS_ADDR WAR on BOTH sm_120 and sm_103a
    let stg = mk_insn("STG.E.128 [R2.64], R8", 0x00, 1, true);
    let mut lds_bare = mk_insn("LDS.128 R12, [R20]", 0x10, 1, true);
    lds_bare.ctrl.write_bar = 1;
    let ov_unwaited = mk_insn("IADD3 R20, PT, PT, R20, 0x10, RZ", 0x20, 1, true);
    for tbl in [&tbl120, &tbl103] {
        let rep = legality::report_with_config(
            "k",
            &[stg.clone(), lds_bare.clone(), ov_unwaited.clone()],
            None,
            tbl,
            false,
            false,
        );
        assert!(
            rep["lds_addr_war"]
                .as_array()
                .is_some_and(|a| !a.is_empty() && a[0]["severity"] == "error"),
            "{}: bare LDS_ADDR overwrite behind STG must emit lds_addr_war error: {rep}",
            tbl.arch
        );
        // Cured by unguarded R0 on LDS + B0 on overwriter
        let mut lds_rb = lds_bare.clone();
        lds_rb.ctrl.read_bar = 0;
        let mut ov_waited = ov_unwaited.clone();
        ov_waited.ctrl.wait_mask = 1 << 0;
        let rep_ok = legality::report_with_config(
            "k",
            &[stg.clone(), lds_rb.clone(), ov_waited],
            None,
            tbl,
            false,
            false,
        );
        assert!(
            rep_ok.get("lds_addr_war").is_none(),
            "{}: R0+B0 LDS_ADDR must be clean: {rep_ok}",
            tbl.arch
        );
        // Guarded `@P0 [B0]` / `@P0 [B1]` wait may not execute on active lanes -> must NOT mask LDS_ADDR WAR!
        let mut guarded_wait_rb = mk_insn("@P0 NOP", 0x18, 1, true);
        guarded_wait_rb.ctrl.wait_mask = 1 << 0;
        let rep_guarded_rb = legality::report_with_config(
            "k",
            &[stg.clone(), lds_rb.clone(), guarded_wait_rb, ov_unwaited.clone()],
            None,
            tbl,
            false,
            false,
        );
        assert!(
            rep_guarded_rb["lds_addr_war"]
                .as_array()
                .is_some_and(|a| !a.is_empty() && a[0]["severity"] == "error"),
            "{}: guarded @P0 [B0] wait must NOT clear lds_addr_war: {rep_guarded_rb}",
            tbl.arch
        );
        let mut guarded_wait_wb = mk_insn("@P0 NOP", 0x18, 1, true);
        guarded_wait_wb.ctrl.wait_mask = 1 << 1;
        let rep_guarded_wb = legality::report_with_config(
            "k",
            &[stg.clone(), lds_rb, guarded_wait_wb, ov_unwaited.clone()],
            None,
            tbl,
            false,
            false,
        );
        assert!(
            rep_guarded_wb["lds_addr_war"]
                .as_array()
                .is_some_and(|a| !a.is_empty() && a[0]["severity"] == "error"),
            "{}: guarded @P0 [B1] wait must NOT clear lds_addr_war: {rep_guarded_wb}",
            tbl.arch
        );
    }

    // 4. Predicated RFC d8 clear warning + conservative may-poison error
    let rfc_d8 = vec![
        mk_insn("@!P0 FFMA R20, R10.reuse, R12, R14", 0x00, 1, true),
        mk_insn("FFMA R22, R10, R12, R14", 0x10, 1, true),
    ];
    let rep_d8 = legality::report_with_config("k", &rfc_d8, None, &tbl120, false, false);
    assert!(
        rep_d8["rfc_zero_write_snoop"]["findings"]
            .as_array()
            .is_some_and(|a| a
                .iter()
                .any(|f| f["kind"] == "predicated_d8_reuse_clear" && f["severity"] == "warn")),
        "predicated .reuse must emit predicated_d8_reuse_clear warn: {rep_d8}"
    );
    let rfc_pred_poison = vec![
        mk_insn("FFMA R22, R10.reuse, R18, R20", 0x00, 1, true),
        mk_insn("@P0 FADD R10, R21, R23", 0x10, 6, true),
        mk_insn("FFMA R24, R10, R18, R20", 0x20, 1, true),
    ];
    let rep_poison = legality::report_with_config("k", &rfc_pred_poison, None, &tbl120, false, false);
    assert_eq!(
        rep_poison["rfc_zero_write_snoop"]["errors"].as_u64(),
        Some(1),
        "predicated writer overwriting .reuse slot at S06 must still emit error: {rep_poison}"
    );
}

#[test]
fn c2_opt_in_y0_s01_floor_advisory_and_sched_b300_wide_tensor_compat() {
    let tbl120 = DepLatTable::from_spec("sm120", 120).expect("load sm120 dep table");
    let run4 = vec![
        mk_insn("FFMA R4, R6, R8, R4", 0x00, 1, false),
        mk_insn("FFMA R10, R12, R14, R10", 0x10, 1, false),
        mk_insn("FADD R16, R18, R20", 0x20, 1, false),
        mk_insn("FFMA R22, R24, R26, R22", 0x30, 1, false),
    ];
    // Off by default (0 default-path diff!)
    let rep_off = legality::report_with_config("k", &run4, None, &tbl120, false, false);
    assert!(
        rep_off.get("y0_s01_floor_warnings").is_none(),
        "y0_s01_floor_warnings must stay off without CUBIT_ENERGY_HINTS=1: {rep_off}"
    );
    // Opt-in under CUBIT_ENERGY_HINTS=1
    let rep_on = sched_config::with_config(
        &SchedConfig {
            energy_hints: Some(true),
            ..Default::default()
        },
        || legality::report("k", &run4, None, &tbl120),
    );
    assert!(
        rep_on["y0_s01_floor_warnings"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "4x consecutive [Y=0, S01] FFMA/FADD must emit y0_s01_floor_warnings under CUBIT_ENERGY_HINTS=1: {rep_on}"
    );

    // sched_b300_wide_tensor compatibility on sm_103a:
    // (a) tensor_yield="auto" + flag_rule="1" MUST fail closed cleanly.
    // (b) sb_kind="wide" + sched2_pace="tensor" + tensor_yield="auto" (no flag_rule) assembles cleanly with 0 [Y=1, S>=12].
    let tc_sass = r#"
.entry b300_wide_tensor_test
    .reg R0-R15
    .param ptr out
    UISETP.NE.U32.AND UP3, UPT, UR4, URZ, UPT ;
    UMOV UR9, 0x1000 ;
    UMOV UR13, 0x2000 ;
    ELECT P0, URZ, PT ;
    UTCQMMA gdesc[UR12], gdesc[UR8], tmem[UR11], tmem[UR76], idesc[UR77], tmem[UR16], UP3 ;
    EXIT ;
"#;
    let table103 = IsaTable::load(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tables/sm103a.json.gz"
    )))
    .expect("load sm103a table");
    let decode_idx = DecodeIndex::build(&table103);
    let opts = AsmOptions {
        template_bytes: None,
        eiattr_bytes: None,
        only_kernel: None,
        mercury_stub: None,
        allow_regcount_change: true,
        allow_stale_metadata: false,
        relocate_metadata: false,
        driver_abi: 13,
        verbose: false,
        output_label: None,
    };

    let cfg_conflict = SchedConfig {
        sync_classes: Some(true),
        sched2: Some(true),
        sched2_lat: Some("sm103a".into()),
        sched2_memstall: Some("table".into()),
        tensor_yield: Some("auto".into()),
        flag_rule: Some("1".into()),
        ..Default::default()
    };
    let conflict_res = sched_config::with_config(&cfg_conflict, || {
        pipeline::assemble_directive_to_bytes(&table103, tc_sass, &opts)
    });
    assert!(
        conflict_res.is_err(),
        "combining tensor_yield=auto + flag_rule=1 must fail closed"
    );

    let cfg_clean = SchedConfig {
        sync_classes: Some(true),
        sched2: Some(true),
        sched2_lat: Some("sm103a".into()),
        sched2_memstall: Some("table".into()),
        sb_kind: Some("wide".into()),
        sched2_pace: Some("tensor".into()),
        tensor_yield: Some("auto".into()),
        ..Default::default()
    };
    let ok_res = sched_config::with_config(&cfg_clean, || {
        pipeline::assemble_directive_to_bytes(&table103, tc_sass, &opts)
    })
    .expect("sched_b300_wide_tensor without flag_rule must assemble cleanly");
    let frozen = pipeline::disassemble_frozen_kernels(
        &ok_res.cubin_bytes,
        &table103,
        &decode_idx,
        None,
        false,
        false,
    )
    .expect("disassemble frozen");
    let parsed = parse_sass_file_str_strict(&frozen[0].1).expect("parse frozen");
    let tbl103 = DepLatTable::from_spec("sm103a", 103).expect("load sm103a dep table");
    let rep = legality::report_with_config(
        "b300_wide_tensor_test",
        &parsed.kernels[0].instructions,
        Some(&table103),
        &tbl103,
        true,
        false,
    );
    assert!(
        rep.get("opex_y1_stall_ge12").is_none(),
        "sched_b300_wide_tensor must emit 0 [Y=1, S>=12]: {rep}"
    );
}

// ============================================================================
// C3 (A131): Vendor isa12, Retire FHFMA Workaround, & RD8 dep_latency Closure
// ============================================================================

#[test]
fn c3_fhfma_fp16_and_bf16_native_on_sm120_and_sm103a_with_no_workaround() {
    // 1. All 4 vendored JSON tables carry native FHFMA_R_R_R_R with 16 FP16+BF16 mod_groups.
    for arch in ["sm120", "sm103a", "sm100a", "sm121a"] {
        let raw: serde_json::Value = serde_json::from_slice(
            &cubit::table::read_table_bytes(Path::new(&format!("tables/{arch}.json"))).unwrap(),
        )
        .unwrap();
        let fh = raw["instructions"]
            .get("FHFMA_R_R_R_R")
            .unwrap_or_else(|| panic!("{arch}: missing native FHFMA_R_R_R_R in JSON table"));
        assert_eq!(
            fh["mod_groups"].as_object().unwrap().len(),
            16,
            "{arch}: FHFMA_R_R_R_R must carry all 16 FP16+BF16 mod_groups natively"
        );
    }

    // 2. Encode & decode-roundtrip all 16 FP16 + BF16 variants with .H1, signs, abs, .reuse on SM120 & SM103a.
    let variants = [
        ("", 0x20u128),
        (".SAT", 0x22),
        (".RM", 0x24),
        (".RM.SAT", 0x26),
        (".RP", 0x28),
        (".RP.SAT", 0x2a),
        (".RZ", 0x2c),
        (".RZ.SAT", 0x2e),
        (".BF16", 0x60),
        (".BF16.SAT", 0x62),
        (".BF16.RM", 0x64),
        (".BF16.RM.SAT", 0x66),
        (".BF16.RP", 0x68),
        (".BF16.RP.SAT", 0x6a),
        (".BF16.RZ", 0x6c),
        (".BF16.RZ.SAT", 0x6e),
    ];
    for arch in ["sm120", "sm103a"] {
        let tbl = IsaTable::load(Path::new(&format!("tables/{arch}.json.gz"))).unwrap();
        let idx = DecodeIndex::build(&tbl);
        for (mods, hi_nibbles) in variants {
            let src = format!(
                "[B------:R-:W-:Y:S04] FHFMA{mods} R4, -R2.H1.reuse, |R3.H1|, R5 ;"
            );
            let parsed = cubit::parse_cuasm_line(&src, 0).expect("parse FHFMA");
            let word = cubit::encoder::encode_instruction(&parsed, &tbl)
                .unwrap_or_else(|e| panic!("{arch}: encode `{src}` failed: {e}"));
            assert_eq!(word & 0xfff, 0x223, "{arch}/{mods}: opcode 0x223");
            assert_eq!(
                (word >> 76) & 0x7f,
                hi_nibbles,
                "{arch}/{mods}: bits [82:76] (BF16/FP16/rounding/SAT)"
            );
            assert_eq!(
                (word >> 83) & 0x3,
                0x3,
                "{arch}/{mods}: Ra.H1@83 and Rb.H1@84"
            );
            let dec = idx.decode(word, 0, &tbl).expect("decode FHFMA");
            assert_eq!(dec.key, "FHFMA_R_R_R_R");
            let rendered = cubit::printer::to_sass_lossless(&dec);
            let reparsed = cubit::parse_cuasm_line(
                &format!("[B------:R-:W-:Y:S04] {rendered} ;"),
                0,
            )
            .expect("reparse FHFMA");
            let reenc = cubit::encoder::encode_instruction(&reparsed, &tbl).expect("reencode");
            assert_eq!(reenc, word, "{arch}/{mods}: roundtrip mismatch");
        }
    }

    // 3. FHFMA -> {FADD r1/r2, FFMA r1/r2/r3, FHFMA r1/r2/r3, FMUL r1} = non-defaulted L=4 on both SKUs.
    for (spec, sm) in [("sm120", 120u32), ("sm103a", 103)] {
        let dt = DepLatTable::from_spec(spec, sm).unwrap();
        for (cons, label) in [
            ("FADD R10, R4, R6", "FHFMA->FADD r1"),
            ("FADD R10, R6, R4", "FHFMA->FADD r2"),
            ("FFMA R10, R4, R6, R8", "FHFMA->FFMA r1"),
            ("FFMA R10, R6, R4, R8", "FHFMA->FFMA r2"),
            ("FFMA R10, R6, R8, R4", "FHFMA->FFMA r3"),
            ("FHFMA R10, R4, R6, R8", "FHFMA->FHFMA r1"),
            ("FHFMA R10, R6, R4, R8", "FHFMA->FHFMA r2"),
            ("FHFMA R10, R6, R8, R4", "FHFMA->FHFMA r3"),
            ("FMUL R10, R4, R6", "FHFMA->FMUL r1"),
        ] {
            let bad = vec![
                mk_insn("FHFMA R4, R2, R3, R5", 0x00, 3, true),
                mk_insn(cons, 0x10, 1, true),
            ];
            let rb = dep_stall::check(&bad, &dt);
            assert!(
                rb.iter().any(|v| v.have == 3 && v.need == 4 && !v.defaulted),
                "{spec}/{label}: S03 must report non-defaulted need=4, got {rb:?}"
            );
            let ok = vec![
                mk_insn("FHFMA R4, R2, R3, R5", 0x00, 4, true),
                mk_insn(cons, 0x10, 1, true),
            ];
            assert!(
                dep_stall::check(&ok, &dt).is_empty(),
                "{spec}/{label}: S04 must pass"
            );
        }
    }
}

#[test]
fn c3_rd8_dep_latency_umov_desc_ur_r2ur_ldg_uiadd3_ldcu_and_uisetp_brau_split() {
    let dt120 = DepLatTable::from_spec("sm120", 120).unwrap();
    let dt103 = DepLatTable::from_spec("sm103a", 103).unwrap();

    // 1. UMOV -> LDG desc[UR] u1 = L=2 (non-defaulted) on BOTH sm120 and sm103a.
    for (spec, dt) in [("sm120", &dt120), ("sm103a", &dt103)] {
        let bad = vec![
            mk_insn("UMOV UR8, 0x12f00000", 0x00, 1, true),
            mk_insn("LDG.E.128 R4, desc[UR8][R2.64]", 0x10, 1, true),
        ];
        let rb = dep_stall::check(&bad, dt);
        assert!(
            rb.iter().any(|v| v.have == 1 && v.need == 2 && !v.defaulted),
            "{spec}: UMOV -> LDG u1 must be non-defaulted L=2, got {rb:?}"
        );
        let ok = vec![
            mk_insn("UMOV UR8, 0x12f00000", 0x00, 2, true),
            mk_insn("LDG.E.128 R4, desc[UR8][R2.64]", 0x10, 1, true),
        ];
        assert!(dep_stall::check(&ok, dt).is_empty(), "{spec}: UMOV -> LDG S02 must pass");
    }

    // 2. SM120 UMOV -> {LDCU, LDS} u1 = 2, R2UR -> LDG u1 = 12, UIADD3 -> LDCU u1 = 8 (non-defaulted).
    let cfg_sync = SchedConfig {
        sync_classes: Some(true),
        ..Default::default()
    };
    sched_config::with_config(&cfg_sync, || {
        for (prod, cons, want_l, label) in [
            ("UMOV UR8, 0x10", "LDCU UR4, c[0x0][UR8+0x10]", 2u8, "UMOV->LDCU u1"),
            ("UMOV UR8, 0x10", "LDS.128 R4, [R2+UR8]", 2, "UMOV->LDS u1"),
            ("R2UR UR8, R10", "LDG.E.128 R4, desc[UR8][R2.64]", 12, "R2UR->LDG u1"),
            ("UIADD3 UR8, UR4, 0x10, URZ", "LDCU UR4, c[0x0][UR8+0x10]", 8, "UIADD3->LDCU u1"),
        ] {
            let bad = vec![
                mk_insn(prod, 0x00, want_l - 1, false),
                mk_insn(cons, 0x10, 1, true),
            ];
            let rb = dep_stall::check(&bad, &dt120);
            assert!(
                rb.iter().any(|v| v.have == want_l - 1 && v.need == want_l && !v.defaulted),
                "sm120/{label}: S{} must report non-defaulted need={want_l}, got {rb:?}",
                want_l - 1
            );
            let ok = vec![mk_insn(prod, 0x00, want_l, false), mk_insn(cons, 0x10, 1, true)];
            assert!(
                dep_stall::check(&ok, &dt120).is_empty(),
                "sm120/{label}: S{want_l} must pass"
            );
        }

        // 3. UISETP -> BRA.U UP0, label (role p): SM120 retains scheduling floor L=13 (ablation
        //    proves L=8..12 regresses multi-token DRAM-wave-coalesced kernels by +0.37%..+0.98%),
        //    while B300 sm_103a uses silicon-certified L=8; @UP0 BRA guard (role gc) is L=10 on BOTH!
        for (spec, dt, want_p) in [("sm120", &dt120, 13u8), ("sm103a", &dt103, 8u8)] {
            // BRA.U operand-0 condition -> non-defaulted want_p (13 on sm120, 8 on sm103a)
            let brau_bad = vec![
                mk_insn("UISETP.NE.U32.AND UP0, UPT, UR4, URZ, UPT", 0x00, want_p - 1, false),
                mk_insn("BRA.U UP0, 0x20", 0x10, 5, false),
                mk_insn("EXIT", 0x20, 5, false),
            ];
            let rbb = dep_stall::check(&brau_bad, dt);
            assert!(
                rbb.iter().any(|v| v.have == want_p - 1 && v.need == want_p && !v.defaulted),
                "{spec}: UISETP -> BRA.U UP0 must report non-defaulted need={want_p}, got {rbb:?}"
            );
            let brau_ok = vec![
                mk_insn("UISETP.NE.U32.AND UP0, UPT, UR4, URZ, UPT", 0x00, want_p, false),
                mk_insn("BRA.U UP0, 0x20", 0x10, 5, false),
                mk_insn("EXIT", 0x20, 5, false),
            ];
            assert!(
                dep_stall::check(&brau_ok, dt).is_empty(),
                "{spec}: UISETP -> BRA.U UP0 at S{want_p} must pass"
            );

            // @UP0 BRA guard -> L=10 preserved on BOTH SKUs (K4-L L6-2!)
            let guard_bad = vec![
                mk_insn("UISETP.NE.U32.AND UP0, UPT, UR4, URZ, UPT", 0x00, 9, false),
                mk_insn("@UP0 BRA 0x20", 0x10, 5, false),
                mk_insn("EXIT", 0x20, 5, false),
            ];
            let rgb = dep_stall::check(&guard_bad, dt);
            assert!(
                rgb.iter().any(|v| v.have == 9 && v.need == 10 && !v.defaulted),
                "{spec}: UISETP -> @UP0 BRA guard must preserve non-defaulted need=10, got {rgb:?}"
            );
            let guard_ok = vec![
                mk_insn("UISETP.NE.U32.AND UP0, UPT, UR4, URZ, UPT", 0x00, 10, false),
                mk_insn("@UP0 BRA 0x20", 0x10, 5, false),
                mk_insn("EXIT", 0x20, 5, false),
            ];
            assert!(
                dep_stall::check(&guard_ok, dt).is_empty(),
                "{spec}: UISETP -> @UP0 BRA guard at S10 must pass"
            );
        }
    });
}

// ============================================================================
// C4 (A132): V3 Cost Tables (MIO / Scoreboard / Energy V3 / RD9 Special-Value & B/A)
// ============================================================================

#[test]
fn c4_cost_tables_v3_mio_scoreboard_and_rd9_special_value_ba_ratios() {
    let raw120: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tables/cost_sm120.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let raw103: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tables/cost_sm103a.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let raw_tbl103: serde_json::Value = serde_json::from_slice(
        &cubit::table::read_table_bytes(Path::new("tables/sm103a.json")).unwrap(),
    )
    .unwrap();

    // Exact byte-for-key parity between tables/cost_sm103a.json and sm103a.json["cost_model"]!
    assert_eq!(
        raw103, raw_tbl103["cost_model"],
        "tables/cost_sm103a.json must equal sm103a.json[cost_model] byte-for-key"
    );

    // 1. MIO credit queue: Q_hw = 5 (SM120) vs 10 (SM103a, exact 2.00x)
    assert_eq!(raw120["mio_credit_queue"]["vector_mio_q_hw"].as_u64(), Some(5));
    assert_eq!(raw103["mio_credit_queue"]["vector_mio_q_hw"].as_u64(), Some(10));
    assert_eq!(raw120["mio_credit_queue"]["y0_s01_per_warp_floor_cy"].as_f64(), Some(2.0));
    assert_eq!(raw103["mio_credit_queue"]["y0_s01_per_warp_floor_cy"].as_f64(), Some(2.0));

    // 2. Scoreboard HW: 6 x 54 (0x36), depbar_le_min_stall_both_y = 4
    for (label, raw) in [("sm120", &raw120), ("sm103a", &raw103)] {
        assert_eq!(raw["scoreboard_hw"]["num_barriers"].as_u64(), Some(6), "{label}");
        assert_eq!(raw["scoreboard_hw"]["counter_depth"].as_u64(), Some(54), "{label}");
        assert_eq!(raw["scoreboard_hw"]["depbar_le_min_stall_both_y"].as_u64(), Some(4), "{label}");
        assert_eq!(raw["scoreboard_hw"]["wx_y_s01_to_bx_illegal"].as_bool(), Some(true), "{label}");
        assert_eq!(raw["scoreboard_hw"]["ldgdepbar_dynamic_wx"].as_bool(), Some(true), "{label}");
        assert_eq!(raw["scoreboard_hw"]["lds_addr_post_fifo_war"].as_bool(), Some(true), "{label}");
    }

    // 3. RedTeam-S V3 (delta_XOR=0.50) energy tables (no VRM-step / 74-MiB spill bugs!)
    assert_eq!(raw120["energy_pj_warp_v3"]["FFMA"].as_f64(), Some(348.0));
    assert_eq!(raw103["energy_pj_warp_v3"]["FFMA"].as_f64(), Some(319.0));
    assert_eq!(raw120["energy_pj_warp_v3"]["STG_L2"].as_f64(), Some(30012.0));
    assert_eq!(raw103["energy_pj_warp_v3"]["STG_L2"].as_f64(), Some(29827.0));
    assert_eq!(raw120["energy_pj_warp_v3"]["LDS"].as_f64(), Some(2086.0));
    assert_eq!(raw103["energy_pj_warp_v3"]["LDS"].as_f64(), Some(2138.0));
    assert_eq!(raw120["subinsn_physics_v3"]["reuse_hit_save_pj"].as_f64(), Some(24.0));
    assert_eq!(raw103["subinsn_physics_v3"]["reuse_hit_save_pj"].as_f64(), Some(23.0));

    // 4. RD9 special-value multipliers & universal Blackwell A-stationary / B-streaming spatial ratios
    assert_eq!(raw120["special_value_mult_rd9"]["mufu_ex2_early_out_abs_x"].as_f64(), Some(128.0));
    assert_eq!(raw103["special_value_mult_rd9"]["mufu_ex2_early_out_abs_x"].as_f64(), Some(128.0));
    assert_eq!(raw120["tc_ba_spatial_ratio_rd9"]["QMMA_SF_E4M3"].as_f64(), Some(4.43));
    assert_eq!(raw103["tc_ba_spatial_ratio_rd9"]["UTCQMMA_SMEM_KMAJ"].as_f64(), Some(29.1));
    assert_eq!(raw103["tc_ba_spatial_ratio_rd9"]["UTCQMMA_ACOLLECTOR"].as_f64(), Some(208.5));

    // 5. Existing RD7 fields preserved 100% and CostModel/Tier2CostHints load cleanly.
    assert!(raw120.get("urf_128b_quad_read_port").is_some());
    assert!(raw103.get("urf_128b_quad_read_port").is_some());
    assert!(raw120.get("scalar_rf_banking").is_some());
    assert!(raw103.get("scalar_rf_banking").is_some());
    let cm120 = cubit::sched::CostModel::load(Path::new("tables/cost_sm120.json")).unwrap();
    let cm103 = cubit::sched::CostModel::load(Path::new("tables/cost_sm103a.json")).unwrap();
    assert_eq!(cm120.arch, "sm_120");
    assert_eq!(cm103.arch, "sm_103a");
    assert_eq!(cm120.mio_credit_queue.as_ref().unwrap().vector_mio_q_hw, 5);
    assert_eq!(cm103.mio_credit_queue.as_ref().unwrap().vector_mio_q_hw, 10);
    assert_eq!(cm120.scoreboard_hw.as_ref().unwrap().counter_depth, 54);
    assert_eq!(cm103.scoreboard_hw.as_ref().unwrap().counter_depth, 54);
    assert_eq!(cm120.scoreboard_hw.as_ref().unwrap().depbar_le_min_stall_both_y, 4);
    assert_eq!(cm103.scoreboard_hw.as_ref().unwrap().depbar_le_min_stall_both_y, 4);
    let h120 = cubit::sched::Tier2CostHints::sm120();
    let h103 = cubit::sched::Tier2CostHints::sm103a();
    assert!(!h120.energy_pj_iso_dyn.is_empty());
    assert!(!h103.energy_pj_iso_dyn.is_empty());
    assert_eq!(h120.mio_credit_queue.as_ref().unwrap().vector_mio_q_hw, 5);
    assert_eq!(h103.mio_credit_queue.as_ref().unwrap().vector_mio_q_hw, 10);
    assert_eq!(h120.energy_pj_warp_v3.get("FFMA").copied(), Some(348.0));
    assert_eq!(h103.energy_pj_warp_v3.get("FFMA").copied(), Some(319.0));
    assert_eq!(h120.energy_pj_warp_v3.get("STG_L2").copied(), Some(30012.0));
    assert_eq!(h103.energy_pj_warp_v3.get("STG_L2").copied(), Some(29827.0));
    assert_eq!(h120.energy_pj_warp_v3.get("LDS").copied(), Some(2086.0));
    assert_eq!(h103.energy_pj_warp_v3.get("LDS").copied(), Some(2138.0));
    assert!(h120.special_value_mult_rd9.is_some());
    assert!(h103.special_value_mult_rd9.is_some());
    assert!(h120.tc_ba_spatial_ratio_rd9.is_some());
    assert!(h103.tc_ba_spatial_ratio_rd9.is_some());
}
