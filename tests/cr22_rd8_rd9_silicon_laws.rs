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
    parse_sass,
    pipeline::{self, AsmOptions},
    sass_file::parse_sass_file_str_strict,
    sched_config::{self, SchedConfig},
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
        let mut cfg = SchedConfig::default();
        cfg.sched2 = Some(true);
        cfg.sched2_lat = Some("sm103a".to_string());
        cfg.sched2_memstall = Some("table".to_string());
        cfg.sched2_lower = Some(true);
        cfg.flag_rule = flag_rule_opt.map(|s| s.to_string());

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
