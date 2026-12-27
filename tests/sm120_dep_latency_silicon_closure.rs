//! SM120 Probe-C silicon closure (`RTX PRO 6000 Blackwell Workstation Edition`, GPU 6, 2026-12-27):
//!
//! Covers all 4 Probe-C findings across `src/dep_stall.rs` and `tables/dep_latency_sm120.json`:
//! 1. Unconditional `-> VOTEU (p)` & `-> VOTE (p)` = `13c` guard-stage floor under BOTH
//!    `sync_class::with_enabled(false, ...)` and `sync_class::with_enabled(true, ...)` (both via
//!    explicit silicon cells AND via code-level `default_latency`/`latency_at`/`class_number`
//!    promotion when cells are absent).
//! 2. Carry & predicate-operand floors (`IADD/IADD.64 -> IADD3.X = 5`, `IADD -> IADD.X = 5`,
//!    `IADD3 -> IADD3.X = 4`, `R2P -> SEL = 5`, `R2P -> @P IADD3 = 13`, `ISETP -> PLOP3 = 5`,
//!    `PLOP3 -> PLOP3 = 4`).
//! 3. Tiered uniform & `@UP` guard cells (`UISETP -> @UP1 UIADD3/UMOV = 10`, `UMOV -> IMAD u2 = 1`,
//!    `UMOV -> LDCU u1 = 2`, `UIADD3 -> UIADD3/ULOP3 u1 = 4`, `UIADD3 -> IMAD u2 = 6`,
//!    `R2UR -> UISETP/ULOP3/ULEA u1 = 8`, `R2UR -> IMAD/IADD3 u2 = 10`, `R2UR -> LDCU/LDS u1 = 12`).
//! 4. SM120 out-of-order URF writeback WAW clobber guard (`UIADD3/UIMAD.WIDE -> UMOV` = `6c`,
//!    `R2UR -> UMOV` = `10c`, `R2UR -> UDP-ALU` = `4c`) enforced identically in `dep_stall::check`
//!    and `dep_stall::apply`.

use cubit::{
    dep_stall::{self, DepLatTable, SM120_TABLE},
    ir::Instruction,
    parser::parse_sass,
    sync_class,
};
use serde_json::Value;

fn mk(src: &str, addr: u32, stall: u8) -> Instruction {
    let mut ins = parse_sass(src, addr).unwrap_or_else(|e| panic!("parse `{src}`: {e}"));
    ins.hand_sched = false;
    ins.ctrl.stall = stall;
    ins.ctrl.yield_flag = false;
    ins.ctrl.read_bar = 7;
    ins.ctrl.write_bar = 7;
    ins.ctrl.wait_mask = 0;
    ins
}

fn stripped_vote_table() -> DepLatTable {
    let mut j: Value = serde_json::from_str(SM120_TABLE).expect("parse SM120_TABLE");
    j["cells"]
        .as_array_mut()
        .expect("cells array")
        .retain(|c| !(matches!(c["consumer"].as_str(), Some("VOTE" | "VOTEU")) && c["role"] == "p"));
    DepLatTable::from_json(&j.to_string()).expect("parse stripped table")
}

#[test]
fn pred_to_voteu_and_vote_always_13_under_both_sync_classes_modes() {
    let raw: Value = serde_json::from_str(SM120_TABLE).expect("parse SM120_TABLE");
    let cells = raw["cells"].as_array().expect("cells array");

    // 1. All 17 explicit silicon-proven `-> VOTEU (p)` (9) & `-> VOTE (p)` (8) cells exist at L=13.
    let voteu_prods = ["ISETP", "FSETP", "DSETP", "HSETP2", "PLOP3", "LOP3", "ELECT", "R2P", "IADD3"];
    let vote_prods = ["ISETP", "FSETP", "DSETP", "HSETP2", "PLOP3", "LOP3", "ELECT", "R2P"];
    for prod in voteu_prods {
        let cell = cells
            .iter()
            .find(|c| c["producer"] == prod && c["consumer"] == "VOTEU" && c["role"] == "p")
            .unwrap_or_else(|| panic!("missing cell {prod} -> VOTEU p"));
        assert_eq!(cell["L"].as_u64(), Some(13), "{prod} -> VOTEU p");
        assert!(cell["silicon"].as_str().is_some_and(|s| !s.is_empty()), "{prod} -> VOTEU p silicon");
    }
    for prod in vote_prods {
        let cell = cells
            .iter()
            .find(|c| c["producer"] == prod && c["consumer"] == "VOTE" && c["role"] == "p")
            .unwrap_or_else(|| panic!("missing cell {prod} -> VOTE p"));
        assert_eq!(cell["L"].as_u64(), Some(13), "{prod} -> VOTE p");
        assert!(cell["silicon"].as_str().is_some_and(|s| !s.is_empty()), "{prod} -> VOTE p silicon");
    }

    let dt = DepLatTable::from_spec("sm120", 120).expect("load sm120 table");
    let dt_stripped = stripped_vote_table();

    // 2. `class_number` returns 13 for ALL producers into VOTEU & VOTE under BOTH sync_classes=false
    //    and sync_classes=true — both with the bundled cells AND when all VOTE/VOTEU cells are stripped.
    for sync_enabled in [false, true] {
        sync_class::with_enabled(sync_enabled, || {
            for (tbl_name, tbl) in [("bundled", &dt), ("stripped", &dt_stripped)] {
                for prod in voteu_prods {
                    assert_eq!(
                        tbl.class_number(prod, "VOTEU", "p"),
                        13,
                        "sync={sync_enabled} {tbl_name}: {prod} -> VOTEU p"
                    );
                }
                for prod in vote_prods {
                    assert_eq!(
                        tbl.class_number(prod, "VOTE", "p"),
                        13,
                        "sync={sync_enabled} {tbl_name}: {prod} -> VOTE p"
                    );
                }
            }
        });
    }

    // 3. End-to-end `dep_stall::check` & `dep_stall::apply` under BOTH sync_classes=false and true
    //    for producers whose predicate dests are tracked unconditionally (`ISETP`, `FSETP`, `DSETP`,
    //    `HSETP2`, `PLOP3`, `IADD3`) into VOTEU.ALL, VOTEU.ANY, VOTE.ALL, VOTE.ANY — on BOTH bundled
    //    and stripped tables!
    let always_tracked_prods = [
        ("ISETP", "ISETP.NE.U32.AND P2, PT, R4, RZ, PT"),
        ("FSETP", "FSETP.GT.FTZ.AND P2, PT, R4, R5, PT"),
        ("DSETP", "DSETP.GT.AND P2, PT, R4, R6, PT"),
        ("HSETP2", "HSETP2.GT.AND P2, PT, R4, R5, PT"),
        ("PLOP3", "PLOP3.LUT P2, PT, P0, P1, PT, 0x80, 0x0"),
        ("IADD3", "IADD3 R9, P2, PT, R4, R5, RZ"),
    ];
    let vote_consumers = [
        ("VOTEU.ALL", "VOTEU.ALL UP1, P2"),
        ("VOTEU.ANY", "VOTEU.ANY UR6, UP1, P2"),
        ("VOTE.ALL", "VOTE.ALL P3, P2"),
        ("VOTE.ANY", "VOTE.ANY R8, PT, P2"),
    ];

    for sync_enabled in [false, true] {
        sync_class::with_enabled(sync_enabled, || {
            for (tbl_name, tbl) in [("bundled", &dt), ("stripped", &dt_stripped)] {
                for (p_lbl, p_src) in always_tracked_prods {
                    for (c_lbl, c_src) in vote_consumers {
                        let bad = vec![mk(p_src, 0x00, 12), mk(c_src, 0x10, 1), mk("EXIT", 0x20, 5)];
                        let viols = dep_stall::check(&bad, tbl);
                        assert!(
                            viols.iter().any(|v| v.producer == 0 && v.consumer == 1 && v.have == 12 && v.need == 13),
                            "sync={sync_enabled} {tbl_name}: {p_lbl} -> {c_lbl} at S12 must fail with need=13, got: {viols:?}"
                        );

                        let mut seq = vec![mk(p_src, 0x00, 1), mk(c_src, 0x10, 1), mk("EXIT", 0x20, 5)];
                        let rep = dep_stall::apply(&mut seq, tbl);
                        assert!(rep.unresolved.is_empty(), "{rep:?}");
                        assert_eq!(
                            seq[0].ctrl.stall, 13,
                            "sync={sync_enabled} {tbl_name}: {p_lbl} -> {c_lbl} must raise to S13"
                        );
                        assert!(
                            dep_stall::check(&seq, tbl).is_empty(),
                            "sync={sync_enabled} {tbl_name}: {p_lbl} -> {c_lbl} clean after apply"
                        );
                    }
                }
            }
        });
    }

    // 4. Producers whose predicate defs are surfaced by `sync_classes=true` (`LOP3.LUT Pd`, `R2P`,
    //    `ELECT`) also enforce exact 13c into VOTEU & VOTE (both bundled & stripped).
    sync_class::with_enabled(true, || {
        for (tbl_name, tbl) in [("bundled", &dt), ("stripped", &dt_stripped)] {
            for (p_lbl, p_src) in [
                ("LOP3", "LOP3.LUT P2, RZ, R4, 0x8, RZ, 0xc0, !PT"),
                ("R2P", "R2P PR, R6, 0x4"),
                ("ELECT", "ELECT P2, URZ, PT"),
            ] {
                for (c_lbl, c_src) in vote_consumers {
                    let bad = vec![mk(p_src, 0x00, 12), mk(c_src, 0x10, 1), mk("EXIT", 0x20, 5)];
                    let viols = dep_stall::check(&bad, tbl);
                    assert!(
                        viols.iter().any(|v| v.producer == 0 && v.consumer == 1 && v.have == 12 && v.need == 13),
                        "sync=true {tbl_name}: {p_lbl} -> {c_lbl} at S12 must fail with need=13, got: {viols:?}"
                    );
                    let mut seq = vec![mk(p_src, 0x00, 1), mk(c_src, 0x10, 1), mk("EXIT", 0x20, 5)];
                    dep_stall::apply(&mut seq, tbl);
                    assert_eq!(seq[0].ctrl.stall, 13, "{tbl_name}: {p_lbl} -> {c_lbl} apply -> S13");
                    assert!(dep_stall::check(&seq, tbl).is_empty());
                }
            }
        }
    });
}

#[test]
fn carry_and_pred_operand_floors_match_probe_c_silicon() {
    let dt = DepLatTable::from_spec("sm120", 120).expect("load sm120 table");

    // Verify dep_class mapping for IADD / IADD.64 / IADD.X / IADD3.X
    assert_eq!(dep_stall::dep_class(&mk("IADD R9, P2, R4, R5", 0, 1)), "IADD");
    assert_eq!(dep_stall::dep_class(&mk("IADD.64 R8, P2, R4, R6", 0, 1)), "IADD");
    assert_eq!(dep_stall::dep_class(&mk("IADD.X R8, R16, R17, P2", 0, 1)), "IADD.X");
    assert_eq!(dep_stall::dep_class(&mk("IADD3.X R8, PT, PT, R16, R17, RZ, P2, !PT", 0, 1)), "IADD3.X");

    sync_class::with_enabled(true, || {
        let cases: &[(&str, &str, &str, u8)] = &[
            ("IADD -> IADD3.X p", "IADD R9, P2, R4, R5", "IADD3.X R8, PT, PT, R16, R17, RZ, P2, !PT", 5),
            ("IADD.64 -> IADD3.X p", "IADD.64 R8, P2, R4, R6", "IADD3.X R10, PT, PT, R16, R17, RZ, P2, !PT", 5),
            ("IADD -> IADD.X p", "IADD R9, P2, R4, R5", "IADD.X R8, R16, R17, P2", 5),
            ("IADD3 -> IADD3.X p", "IADD3 R9, P2, PT, R4, R5, RZ", "IADD3.X R8, PT, PT, R16, R17, RZ, P2, !PT", 4),
            ("R2P -> SEL p", "R2P PR, R6, 0x4", "SEL R8, R14, R15, P2", 5),
            ("R2P -> @P IADD3 g", "R2P PR, R6, 0x4", "@P2 IADD3 R8, PT, PT, R4, R5, RZ", 13),
            ("ISETP -> PLOP3 p", "ISETP.NE.U32.AND P2, PT, R4, RZ, PT", "PLOP3.LUT P3, PT, P2, PT, PT, 0xf0, 0x0", 5),
            ("PLOP3 -> PLOP3 p", "PLOP3.LUT P2, PT, P0, P1, PT, 0x80, 0x0", "PLOP3.LUT P3, PT, P2, PT, PT, 0xf0, 0x0", 4),
        ];
        for &(label, prod, cons, want) in cases {
            let bad = vec![mk(prod, 0x00, want - 1), mk(cons, 0x10, 1)];
            let viols = dep_stall::check(&bad, &dt);
            assert!(
                viols.iter().any(|v| v.producer == 0 && v.consumer == 1 && v.have == want - 1 && v.need == want && !v.defaulted),
                "{label}: S{} must report non-defaulted need={want}, got: {viols:?}",
                want - 1
            );

            let ok = vec![mk(prod, 0x00, want), mk(cons, 0x10, 1)];
            assert!(dep_stall::check(&ok, &dt).is_empty(), "{label}: S{want} must pass");

            let mut fixed = vec![mk(prod, 0x00, 1), mk(cons, 0x10, 1)];
            dep_stall::apply(&mut fixed, &dt);
            assert_eq!(fixed[0].ctrl.stall, want, "{label}: apply must raise to S{want}");
            assert!(dep_stall::check(&fixed, &dt).is_empty(), "{label}: clean after apply");
        }
    });
}

#[test]
fn tiered_uniform_and_uguard_cells_match_probe_c_silicon() {
    let dt = DepLatTable::from_spec("sm120", 120).expect("load sm120 table");

    sync_class::with_enabled(true, || {
        // UMOV -> IMAD u2 = 1 (passes at S01, non-defaulted cell)
        let umov_imad = vec![mk("UMOV UR8, 0x1357", 0x00, 1), mk("IMAD R8, R4, UR8, R5", 0x10, 1)];
        assert!(dep_stall::check(&umov_imad, &dt).is_empty());
        let edges = dep_stall::usage(&umov_imad, &dt);
        assert!(
            edges.iter().any(|e| e.producer == 0 && e.consumer == 1 && e.need == 1 && !e.defaulted),
            "UMOV -> IMAD u2 must be non-defaulted L=1: {edges:?}"
        );

        let cases: &[(&str, &str, &str, u8)] = &[
            ("UISETP -> @UP1 UIADD3 g", "UISETP.NE.U32.AND UP1, UPT, UR4, URZ, UPT", "@UP1 UIADD3 UR12, UPT, UPT, UR8, 0x1, URZ", 10),
            ("UISETP -> @UP1 UMOV g", "UISETP.NE.U32.AND UP1, UPT, UR4, URZ, UPT", "@UP1 UMOV UR12, UR11", 10),
            ("UMOV -> LDCU u1", "UMOV UR8, 0x4", "LDCU UR12, c[0x0][UR8+0x388]", 2),
            ("UIADD3 -> UIADD3 u1", "UIADD3 UR8, UPT, UPT, UR4, 0x1, URZ", "UIADD3 UR12, UPT, UPT, UR8, 0x5, URZ", 4),
            ("UIADD3 -> ULOP3 u1", "UIADD3 UR8, UPT, UPT, UR4, 0x1, URZ", "ULOP3.LUT UR12, UR8, UR11, URZ, 0xc0, !UPT", 4),
            ("UIADD3 -> IMAD u2", "UIADD3 UR8, UPT, UPT, UR4, 0x1, URZ", "IMAD R8, R4, UR8, R5", 6),
            ("R2UR -> UISETP u1", "R2UR UR8, R6", "UISETP.NE.U32.AND UP1, UPT, UR4, UR8, UPT", 8),
            ("R2UR -> ULOP3 u1", "R2UR UR8, R6", "ULOP3.LUT UR12, UR8, UR11, URZ, 0xc0, !UPT", 8),
            ("R2UR -> ULEA u1", "R2UR UR8, R6", "ULEA UR12, UR8, UR11, 0x1", 8),
            ("R2UR -> IMAD u2", "R2UR UR8, R6", "IMAD R8, R4, UR8, R5", 10),
            ("R2UR -> IADD3 u2", "R2UR UR8, R6", "IADD3 R8, PT, PT, R4, UR8, RZ", 10),
            ("R2UR -> LDCU u1", "R2UR UR8, R6", "LDCU UR12, c[0x0][UR8+0x388]", 12),
            ("R2UR -> LDS u1", "R2UR UR8, R6", "LDS R8, [UR8]", 12),
        ];

        for &(label, prod, cons, want) in cases {
            let bad = vec![mk(prod, 0x00, want - 1), mk(cons, 0x10, 1)];
            let viols = dep_stall::check(&bad, &dt);
            assert!(
                viols.iter().any(|v| v.producer == 0 && v.consumer == 1 && v.have == want - 1 && v.need == want && !v.defaulted),
                "{label}: S{} must report non-defaulted need={want}, got: {viols:?}",
                want - 1
            );

            let ok = vec![mk(prod, 0x00, want), mk(cons, 0x10, 1)];
            assert!(dep_stall::check(&ok, &dt).is_empty(), "{label}: S{want} must pass");

            let mut fixed = vec![mk(prod, 0x00, 1), mk(cons, 0x10, 1)];
            dep_stall::apply(&mut fixed, &dt);
            assert_eq!(fixed[0].ctrl.stall, want, "{label}: apply must raise to S{want}");
            assert!(dep_stall::check(&fixed, &dt).is_empty(), "{label}: clean after apply");
        }

        // UISETP -> BRA.U UP1 keeps conservative L=13 scheduling floor on SM120.
        let bra_bad = vec![
            mk("UISETP.NE.U32.AND UP1, UPT, UR4, URZ, UPT", 0x00, 12),
            mk("BRA.U UP1, 0x20", 0x10, 5),
            mk("EXIT", 0x20, 5),
        ];
        let v_bra = dep_stall::check(&bra_bad, &dt);
        assert!(v_bra.iter().any(|v| v.producer == 0 && v.consumer == 1 && v.need == 13 && !v.defaulted));
    });
}

#[test]
fn sm120_out_of_order_urf_waw_clobber_checked_and_repaired() {
    let dt120 = DepLatTable::from_spec("sm120", 120).expect("load sm120 table");
    let dt103 = DepLatTable::from_spec("sm103a", 103).expect("load sm103a table");

    let waw_cases: &[(&str, &str, &str, u8)] = &[
        ("UIADD3 -> UMOV WAW", "UIADD3 UR8, UPT, UPT, UR4, 0x1, URZ", "UMOV UR8, 0x1234", 6),
        ("UIMAD.WIDE lo -> UMOV WAW", "UIMAD.WIDE.U32 UR8, UR4, 0x5, URZ", "UMOV UR8, 0x1234", 6),
        ("UIMAD.WIDE hi -> UMOV WAW", "UIMAD.WIDE.U32 UR8, UR4, 0x5, URZ", "UMOV UR9, 0x1234", 6),
        ("ULEA -> UMOV WAW", "ULEA UR8, UR4, UR5, 0x2", "UMOV UR8, 0x1234", 6),
        ("R2UR -> UMOV WAW", "R2UR UR8, R6", "UMOV UR8, 0x1234", 10),
        ("R2UR -> UIADD3 WAW", "R2UR UR8, R6", "UIADD3 UR8, UPT, UPT, UR4, 0x1, URZ", 4),
        ("R2UR -> UIMAD WAW", "R2UR UR8, R6", "UIMAD UR8, UR4, 0x5, URZ", 4),
        ("R2UR -> ULOP3 WAW", "R2UR UR8, R6", "ULOP3.LUT UR8, UR4, UR5, URZ, 0xc0, !UPT", 4),
    ];

    for sync_enabled in [false, true] {
        sync_class::with_enabled(sync_enabled, || {
            for &(label, prod, cons, want) in waw_cases {
                // `check` flags at want - 1 with kind == "waw"
                let bad = vec![mk(prod, 0x00, want - 1), mk(cons, 0x10, 1)];
                let viols = dep_stall::check(&bad, &dt120);
                assert!(
                    viols
                        .iter()
                        .any(|v| v.producer == 0 && v.consumer == 1 && v.kind == "waw" && v.have == want - 1 && v.need == want),
                    "sync={sync_enabled} {label}: S{} must flag waw need={want}, got: {viols:?}",
                    want - 1
                );

                // `check` passes at want
                let ok = vec![mk(prod, 0x00, want), mk(cons, 0x10, 1)];
                assert!(
                    dep_stall::check(&ok, &dt120).is_empty(),
                    "sync={sync_enabled} {label}: S{want} must be clean"
                );

                // `apply` raises to exact want and leaves 0 violations
                let mut fixed = vec![mk(prod, 0x00, 1), mk(cons, 0x10, 1)];
                let rep = dep_stall::apply(&mut fixed, &dt120);
                assert!(rep.unresolved.is_empty(), "{label}: {rep:?}");
                assert_eq!(fixed[0].ctrl.stall, want, "sync={sync_enabled} {label}: apply must raise to {want}");
                assert!(
                    dep_stall::check(&fixed, &dt120).is_empty(),
                    "sync={sync_enabled} {label}: 0 violations after apply"
                );
            }
        });
    }

    // Negative controls: no spurious WAW!
    let neg_cases: &[(&str, Vec<Instruction>)] = &[
        ("different UR", vec![mk("UIADD3 UR8, UPT, UPT, UR4, 0x1, URZ", 0x00, 1), mk("UMOV UR10, 0x1234", 0x10, 1)]),
        ("faster before slower (UMOV -> UIADD3)", vec![mk("UMOV UR8, 0x1234", 0x00, 1), mk("UIADD3 UR8, UPT, UPT, UR4, 0x1, URZ", 0x10, 1)]),
        ("faster before slower (UIADD3 -> R2UR)", vec![mk("UIADD3 UR8, UPT, UPT, UR4, 0x1, URZ", 0x00, 1), mk("R2UR UR8, R6", 0x10, 1)]),
        ("same-pipe UDP-ALU (UIMAD.WIDE hi -> UIADD3)", vec![mk("UIMAD.WIDE.U32 UR8, UR4, 0x5, URZ", 0x00, 1), mk("UIADD3 UR9, UPT, UPT, UR4, 0x1, URZ", 0x10, 1)]),
        ("URZ dead write", vec![mk("UIADD3 URZ, UPT, UPT, UR4, 0x1, URZ", 0x00, 1), mk("UMOV URZ, 0x1234", 0x10, 1)]),
        (
            "intervening write kills earlier def",
            vec![
                mk("R2UR UR8, R6", 0x00, 10),
                mk("UMOV UR8, 0x1", 0x10, 1),
                mk("UMOV UR8, 0x2", 0x20, 1),
            ],
        ),
    ];
    for (label, seq) in neg_cases {
        let viols = dep_stall::check(seq, &dt120);
        assert!(viols.is_empty(), "negative control `{label}` must have 0 violations, got: {viols:?}");
    }

    // Arch isolation: sm_103a retains its own 7c UIMAD.WIDE rule without picking up sm_120's UIADD3 -> UMOV WAW.
    let sm103_uiadd_umov = vec![mk("UIADD3 UR8, UPT, UPT, UR4, 0x1, URZ", 0x00, 1), mk("UMOV UR8, 0x1234", 0x10, 1)];
    assert!(dep_stall::check(&sm103_uiadd_umov, &dt103).is_empty(), "sm_103a must remain untouched by sm_120 URF WAW");
}

#[test]
fn sm120_urf_waw_h4_completeness_and_sync_classes_zero_parity() {
    let dt120 = DepLatTable::from_spec("sm120", 120).expect("load sm120 table");

    // 2-instruction WAW pairs covering newly added UDP-ALU writers (`CS2UR`, `UCLEA`, `UIABS`, `UFMNMX`)
    // AND both `sync_classes=0` blind spots (`.64` high half `URd+1` and pred-dest `ULOP3.LUT UP0, URd`).
    let waw_pairs: &[(&str, &str, &str, u8)] = &[
        ("CS2UR lo -> UMOV WAW", "CS2UR UR8, SR_GLOBALTIMERLO", "UMOV UR8, 0x1234", 6),
        ("CS2UR hi -> UMOV WAW", "CS2UR UR8, SR_GLOBALTIMERLO", "UMOV UR9, 0x1234", 6),
        ("CS2UR.32 -> UMOV WAW", "CS2UR.32 UR8, SR_CLOCKLO", "UMOV UR8, 0x1234", 6),
        ("UCLEA -> UMOV WAW", "UCLEA UR8, UP1, UR4, UR6, 0x2", "UMOV UR8, 0x1234", 6),
        ("UIABS -> UMOV WAW", "UIABS UR8, UR4", "UMOV UR8, 0x1234", 6),
        ("UFMNMX -> UMOV WAW", "UFMNMX UR8, UR4, UR6, UPT", "UMOV UR8, 0x1234", 6),
        ("R2UR -> CS2UR WAW", "R2UR UR8, R6", "CS2UR UR8, SR_GLOBALTIMERLO", 4),
        ("R2UR -> UCLEA WAW", "R2UR UR8, R6", "UCLEA UR8, UP1, UR4, UR6, 0x2", 4),
        ("R2UR -> UIABS WAW", "R2UR UR8, R6", "UIABS UR8, UR4", 4),
        ("R2UR -> UFMNMX WAW", "R2UR UR8, R6", "UFMNMX UR8, UR4, UR6, UPT", 4),
        ("R2UR UR9 -> UMOV.64 UR8 WAW", "R2UR UR9, R6", "UMOV.64 UR8, UR4", 10),
        (
            "UIADD3.64 UR8 -> UMOV UR9 WAW",
            "UIADD3.64 UR8, UPT, UPT, UR4, UR6, URZ",
            "UMOV UR9, 0x1234",
            6,
        ),
        (
            "USEL.64 UR8 -> UMOV UR9 WAW",
            "USEL.64 UR8, UR4, UR6, UP0",
            "UMOV UR9, 0x1234",
            6,
        ),
        (
            "R2UR UR8 -> ULOP3.LUT UP0, UR8 WAW",
            "R2UR UR8, R6",
            "ULOP3.LUT UP0, UR8, UR4, UR5, URZ, 0xc0, !UPT",
            4,
        ),
        (
            "ULOP3.LUT UP0, UR8 -> UMOV UR8 WAW",
            "ULOP3.LUT UP0, UR8, UR4, UR5, URZ, 0xc0, !UPT",
            "UMOV UR8, 0x1234",
            6,
        ),
    ];

    for sync_enabled in [false, true] {
        sync_class::with_enabled(sync_enabled, || {
            for &(label, prod, cons, want) in waw_pairs {
                let bad = vec![mk(prod, 0x00, want - 1), mk(cons, 0x10, 1)];
                let viols = dep_stall::check(&bad, &dt120);
                assert!(
                    viols.iter().any(|v| {
                        v.producer == 0
                            && v.consumer == 1
                            && v.kind == "waw"
                            && v.have == want - 1
                            && v.need == want
                    }),
                    "sync={sync_enabled} {label}: S{} must flag waw need={want}, got: {viols:?}",
                    want - 1
                );

                let ok = vec![mk(prod, 0x00, want), mk(cons, 0x10, 1)];
                assert!(
                    dep_stall::check(&ok, &dt120).is_empty(),
                    "sync={sync_enabled} {label}: S{want} must pass"
                );

                let mut fixed = vec![mk(prod, 0x00, 1), mk(cons, 0x10, 1)];
                let rep = dep_stall::apply(&mut fixed, &dt120);
                assert!(rep.unresolved.is_empty(), "sync={sync_enabled} {label}: {rep:?}");
                assert_eq!(
                    fixed[0].ctrl.stall, want,
                    "sync={sync_enabled} {label}: apply must raise to {want}"
                );
                assert!(
                    dep_stall::check(&fixed, &dt120).is_empty(),
                    "sync={sync_enabled} {label}: clean after apply"
                );
            }

            // 3-instruction chains: `R2UR -> CS2UR -> UMOV` (4c + 6c) and
            // `R2UR -> ULOP3.LUT UP0, UR8 -> UMOV` (4c + 6c), verifying `ends_key` + both WAW stages.
            for (chain_label, mid) in [
                ("R2UR -> CS2UR -> UMOV", "CS2UR UR8, SR_GLOBALTIMERLO"),
                (
                    "R2UR -> ULOP3.LUT UP0, UR8 -> UMOV",
                    "ULOP3.LUT UP0, UR8, UR4, UR5, URZ, 0xc0, !UPT",
                ),
            ] {
                let bad_first = vec![
                    mk("R2UR UR8, R6", 0x00, 3),
                    mk(mid, 0x10, 6),
                    mk("UMOV UR8, 0x1234", 0x20, 1),
                ];
                let v1 = dep_stall::check(&bad_first, &dt120);
                assert!(
                    v1.iter().any(|v| v.producer == 0 && v.consumer == 1 && v.kind == "waw" && v.need == 4),
                    "sync={sync_enabled} {chain_label}: S0=3 must fail 4c WAW: {v1:?}"
                );

                let bad_second = vec![
                    mk("R2UR UR8, R6", 0x00, 4),
                    mk(mid, 0x10, 5),
                    mk("UMOV UR8, 0x1234", 0x20, 1),
                ];
                let v2 = dep_stall::check(&bad_second, &dt120);
                assert!(
                    v2.iter().any(|v| v.producer == 1 && v.consumer == 2 && v.kind == "waw" && v.need == 6),
                    "sync={sync_enabled} {chain_label}: S1=5 must fail 6c WAW: {v2:?}"
                );

                let mut seq = vec![
                    mk("R2UR UR8, R6", 0x00, 1),
                    mk(mid, 0x10, 1),
                    mk("UMOV UR8, 0x1234", 0x20, 1),
                ];
                let rep = dep_stall::apply(&mut seq, &dt120);
                assert!(rep.unresolved.is_empty(), "sync={sync_enabled} {chain_label}: {rep:?}");
                assert_eq!(seq[0].ctrl.stall, 4, "sync={sync_enabled} {chain_label}: S0=4");
                assert_eq!(seq[1].ctrl.stall, 6, "sync={sync_enabled} {chain_label}: S1=6");
                assert!(
                    dep_stall::check(&seq, &dt120).is_empty(),
                    "sync={sync_enabled} {chain_label}: clean after apply"
                );
            }

            // Negative controls under both modes:
            // - `CS2UR.32 UR8` writes only UR8 (not UR9).
            let cs2ur32_hi = vec![
                mk("CS2UR.32 UR8, SR_CLOCKLO", 0x00, 1),
                mk("UMOV UR9, 0x1234", 0x10, 1),
            ];
            assert!(
                dep_stall::check(&cs2ur32_hi, &dt120).is_empty(),
                "sync={sync_enabled}: CS2UR.32 must not claim UR9 WAW"
            );
            // - `ULOP3.LUT UP0, URZ, ...` writes no UR.
            let ulop3_urz = vec![
                mk("R2UR UR8, R6", 0x00, 1),
                mk("ULOP3.LUT UP0, URZ, UR4, UR5, URZ, 0xc0, !UPT", 0x10, 1),
            ];
            assert!(
                dep_stall::check(&ulop3_urz, &dt120).is_empty(),
                "sync={sync_enabled}: ULOP3 with URZ dest must not trigger WAW"
            );
            // - When `ULOP3.LUT UP0, UR8, UR8, ...` genuinely reads UR8 in operand 2,
            //   the RAW edge from R2UR (>= 8c) still dominates the 4c WAW edge.
            let mut ulop3_raw = vec![
                mk("R2UR UR8, R6", 0x00, 1),
                mk("ULOP3.LUT UP0, UR8, UR8, UR5, URZ, 0xc0, !UPT", 0x10, 1),
            ];
            let edges_raw = dep_stall::usage(&ulop3_raw, &dt120);
            assert!(
                edges_raw.iter().any(|e| e.producer == 0 && e.consumer == 1 && e.kind == "raw" && e.need >= 8),
                "sync={sync_enabled}: R2UR UR8 -> ULOP3.LUT UP0, UR8, UR8 must preserve RAW edge: {edges_raw:?}"
            );
            let rep_raw = dep_stall::apply(&mut ulop3_raw, &dt120);
            assert!(rep_raw.unresolved.is_empty());
            assert!(
                ulop3_raw[0].ctrl.stall >= 8,
                "sync={sync_enabled}: R2UR UR8 -> ULOP3.LUT UP0, UR8, UR8 must keep >= 8c RAW, got {}",
                ulop3_raw[0].ctrl.stall
            );
        });
    }
}
