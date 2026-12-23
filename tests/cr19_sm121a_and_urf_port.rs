//! Red-first tests for `cr19` (`A119` / `A120`, upgraded to 128-bit quad URF port in `A121`):
//! 1. Complete 21/21 UDP opcode coverage for Blackwell's single 128-bit-quad URF read port
//!    (`urf_distinct_128b_source_quads`, `CostModel::credit_of`, `Tier2CostHints::urf_port_cy`)
//!    on both `tables/cost_sm120.json` and `tables/cost_sm103a.json` (`N-URF1` closure);
//! 2. Edge cases: `URZ` / `255` exclusion, real `UR63` (`quad 15`), same-quad `UR4+UR6+UR7`,
//!    destination `UR` exclusion (incl. `ULOP3 UPd, URd` and `UIMNMX UP0, UP1, URd`),
//!    `.64`/`.U64`/`.S64`/`UIMAD.WIDE` 64-bit pair expansion across quad boundaries, legacy
//!    `CostModel` backward compatibility, and preservation of `reg_liveness::reg_xfer` invariants;
//! 3. `isa10` `sm121a.json` provenance & census verification (`qmma-omma-sm121a-fix-2026-12-13`).

use cubit::{
    ir::Operand,
    parser::parse_sass,
    reg_liveness::reg_xfer,
    sched::{is_udp_alu_or_mov, urf_distinct_128b_source_quads, CostModel, Tier2CostHints},
};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

const COST120_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/cost_sm120.json");
const COST103_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/cost_sm103a.json");

fn base_credit(cm: &CostModel, text: &str) -> f64 {
    let ins = parse_sass(text, 0).unwrap();
    let mut cand = vec![ins.opcode_full.clone()];
    for m in &ins.modifiers {
        cand.push(format!("{}{}", ins.opcode, m));
    }
    cand.push(ins.opcode.clone());
    for c in cand {
        if let Some(&v) = cm.credits.get(&c) {
            return v;
        }
    }
    cm.credits_default
}

#[test]
fn cr19_urf_64b_port_covers_all_21_udp_opcodes_on_sm120_and_sm103a() {
    let cm120 = CostModel::load(Path::new(COST120_PATH)).unwrap();
    let cm103 = CostModel::load(Path::new(COST103_PATH)).unwrap();
    let h120 = Tier2CostHints::sm120();
    let h103 = Tier2CostHints::sm103a();

    // Every single one of the 21 UDP opcodes in `is_udp_alu_or_mov`, covering r_64 = 0/1/2/3.
    let cases: &[(&str, &str, usize)] = &[
        // 1. UIADD3 (incl. .64)
        ("UIADD3", "UIADD3 UR8, UPT, UPT, UR4, UR5, URZ", 1),
        ("UIADD3", "UIADD3 UR8, UPT, UPT, UR4, UR9, URZ", 2),
        ("UIADD3", "UIADD3 UR8, UPT, UPT, UR4, UR9, UR14", 3),
        ("UIADD3", "UIADD3.64 UR8, UPT, UPT, UR4, UR10, URZ", 2),
        // 2. ULOP3 (both UR-first and UP-first dest slot 1)
        ("ULOP3", "ULOP3.LUT UR8, UR4, UR5, URZ, 0xf0, UPT", 1),
        ("ULOP3", "ULOP3.LUT UR8, UR4, UR9, URZ, 0xf0, UPT", 2),
        ("ULOP3", "ULOP3.LUT UR8, UR4, UR9, UR14, 0xf0, UPT", 3),
        ("ULOP3", "ULOP3.LUT UP0, UR8, UR4, UR5, URZ, 0xf0, UPT", 1),
        ("ULOP3", "ULOP3.LUT UP0, UR8, UR4, UR9, UR14, 0xf0, UPT", 3),
        // 3. UIMAD (incl. .WIDE 64-bit addend)
        ("UIMAD", "UIMAD UR8, UR4, UR5, URZ", 1),
        ("UIMAD", "UIMAD UR8, UR4, UR9, URZ", 2),
        ("UIMAD", "UIMAD UR8, UR4, UR9, UR14", 3),
        ("UIMAD", "UIMAD.WIDE UR8, UR4, UR9, UR14", 3),
        ("UIMAD", "UIMAD.WIDE UR8, UR4, UR5, UR5", 1),
        ("UIMAD", "UIMAD.WIDE UR8, UR4, UR5, UR7", 2),
        // 4. ULEA
        ("ULEA", "ULEA UR8, UR4, 0x2", 1),
        ("ULEA", "ULEA UR8, UR4, UR9, 0x2", 2),
        ("ULEA", "ULEA.HI UR8, UPT, UR4, UR9, UR14, 0x2", 3),
        // 5. USHF
        ("USHF", "USHF.L.U32 UR8, UR4, 0x4, URZ", 1),
        ("USHF", "USHF.L.U32 UR8, UR4, 0x4, UR9", 2),
        ("USHF", "USHF.L.U32 UR8, UR4, UR9, UR14", 3),
        // 6. UISETP (predicate-only dests; all URs are sources)
        ("UISETP", "UISETP.NE.AND UP0, UPT, UR4, 0x1, UPT", 1),
        ("UISETP", "UISETP.NE.AND UP0, UPT, UR4, UR5, UPT", 1),
        ("UISETP", "UISETP.NE.AND UP0, UPT, UR4, UR9, UPT", 2),
        ("UISETP", "UISETP.NE.U64.AND UP0, UPT, UR4, UR10, UPT", 2),
        // 7. USEL (incl. .64)
        ("USEL", "USEL UR8, UR4, 0x1, UP0", 1),
        ("USEL", "USEL UR8, UR4, UR5, UP0", 1),
        ("USEL", "USEL UR8, UR4, UR9, UP0", 2),
        ("USEL", "USEL.64 UR8, UR4, UR10, UP0", 2),
        // 8. UPRMT
        ("UPRMT", "UPRMT UR8, UR4, 0x3210, URZ", 1),
        ("UPRMT", "UPRMT UR8, UR4, 0x3210, UR9", 2),
        ("UPRMT", "UPRMT UR8, UR4, UR9, UR14", 3),
        // 9. UMOV (incl. .64)
        ("UMOV", "UMOV UR8, 0x42", 0),
        ("UMOV", "UMOV UR8, UR4", 1),
        ("UMOV", "UMOV.64 UR8, UR4", 1),
        ("UMOV", "UMOV.64 UR8, UR5", 1),
        ("UMOV", "UMOV.64 UR8, UR7", 2),
        // 10. UIMNMX (UP0, UP1, URd at slot 2 excluded!)
        ("UIMNMX", "UIMNMX.U32 UPT, UPT, UR8, UR4, 0x1, UPT, !UPT", 1),
        ("UIMNMX", "UIMNMX.U32 UPT, UPT, UR8, UR4, UR5, UPT, !UPT", 1),
        ("UIMNMX", "UIMNMX.U32 UPT, UPT, UR8, UR4, UR9, UPT, !UPT", 2),
        ("UIMNMX", "UIMNMX.U64 UPT, UPT, UR8, UR4, UR14, UPT, !UPT", 2),
        // 11. UVIMNMX
        ("UVIMNMX", "UVIMNMX.S32 UR8, UR4, 0x1, UPT", 1),
        ("UVIMNMX", "UVIMNMX.S32 UR8, UR4, UR5, UPT", 1),
        ("UVIMNMX", "UVIMNMX.S32 UR8, UR4, UR9, UPT", 2),
        // 12. UFLO
        ("UFLO", "UFLO.U32 UR8, UR4", 1),
        ("UFLO", "UFLO.U32 UR8, URZ", 0),
        // 13. UPOPC
        ("UPOPC", "UPOPC UR8, UR4", 1),
        ("UPOPC", "UPOPC UR8, URZ", 0),
        // 14. UBREV
        ("UBREV", "UBREV UR8, UR4", 1),
        ("UBREV", "UBREV UR8, URZ", 0),
        // 15. UFFMA
        ("UFFMA", "UFFMA UR8, UR4, 1.0, URZ", 1),
        ("UFFMA", "UFFMA UR8, UR4, UR9, URZ", 2),
        ("UFFMA", "UFFMA UR8, UR4, UR9, UR14", 3),
        // 16. UFADD
        ("UFADD", "UFADD UR8, UR4, 1.0", 1),
        ("UFADD", "UFADD UR8, UR4, UR5", 1),
        ("UFADD", "UFADD UR8, UR4, UR9", 2),
        // 17. UFMUL
        ("UFMUL", "UFMUL UR8, UR4, 2.0", 1),
        ("UFMUL", "UFMUL UR8, UR4, UR5", 1),
        ("UFMUL", "UFMUL UR8, UR4, UR9", 2),
        // 18. UF2FP
        ("UF2FP", "UF2FP.SATFINITE.E4M3.F32.PACK_AB_MERGE_C UR8, UR4, UR5, URZ", 1),
        ("UF2FP", "UF2FP.SATFINITE.E4M3.F32.PACK_AB_MERGE_C UR8, UR4, UR9, URZ", 2),
        ("UF2FP", "UF2FP.SATFINITE.E4M3.F32.PACK_AB_MERGE_C UR8, UR4, UR9, UR14", 3),
        // 19. UFSEL
        ("UFSEL", "UFSEL UR8, UR4, 1.0, UP0", 1),
        ("UFSEL", "UFSEL UR8, UR4, UR5, UP0", 1),
        ("UFSEL", "UFSEL UR8, UR4, UR9, UP0", 2),
        // 20. UFSETP (predicate-only dests; all URs are sources)
        ("UFSETP", "UFSETP.GT.AND UP0, UPT, UR4, 1.0, UPT", 1),
        ("UFSETP", "UFSETP.GT.AND UP0, UPT, UR4, UR5, UPT", 1),
        ("UFSETP", "UFSETP.GT.AND UP0, UPT, UR4, UR9, UPT", 2),
        // 21. UPLOP3 (predicate-only; 0 UR sources)
        ("UPLOP3", "UPLOP3.LUT UP0, UPT, UP1, UP2, UP3, 0xf0, 0x0", 0),
    ];

    let mut seen_ops = BTreeSet::new();
    for &(op, text, want_r128) in cases {
        seen_ops.insert(op);
        assert!(is_udp_alu_or_mov(op), "{op} must be in is_udp_alu_or_mov");
        let ins = parse_sass(text, 0).unwrap_or_else(|e| panic!("parse `{text}`: {e}"));
        assert_eq!(ins.opcode, op, "parsed opcode mismatch for `{text}`");

        let got_r128 = urf_distinct_128b_source_quads(&ins);
        assert_eq!(
            got_r128, want_r128,
            "r_128 mismatch for `{text}` (op={op}): got {got_r128}, want {want_r128}"
        );

        let want120 = base_credit(&cm120, text).max(want_r128 as f64);
        let want103 = base_credit(&cm103, text).max(want_r128 as f64);
        let mut d120 = 0usize;
        let mut d103 = 0usize;
        let got120 = cm120.credit_of(&ins, &mut d120);
        let got103 = cm103.credit_of(&ins, &mut d103);
        assert_eq!(d120, 0, "sm120 credit defaulted for `{text}`");
        assert!(
            (got120 - want120).abs() < 1e-9,
            "sm120 credit_of(`{text}`): got {got120}, want {want120}"
        );
        assert!(
            (got103 - want103).abs() < 1e-9,
            "sm103a credit_of(`{text}`): got {got103}, want {want103}"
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

    assert_eq!(seen_ops.len(), 21, "must cover all 21/21 UDP opcodes in is_udp_alu_or_mov");
}

#[test]
fn cr19_urf_edge_cases_urz_ur63_same_pair_dest_exclusion_and_legacy_model() {
    // 1. URZ excluded (is_zero=true), raw num=255 excluded, real UR63 counted in quad 15 (UR60..63).
    let all_urz = parse_sass("ULEA UR20, URZ, URZ, 0x2", 0).unwrap();
    assert_eq!(urf_distinct_128b_source_quads(&all_urz), 0);

    let mut raw255 = parse_sass("ULEA UR20, UR4, UR9, 0x2", 0).unwrap();
    raw255.operands[2] = Operand::UReg {
        num: 255,
        neg: false,
        abs: false,
        inv: false,
        reuse: false,
        is_zero: false,
    };
    assert_eq!(urf_distinct_128b_source_quads(&raw255), 1, "raw UR255 must be excluded");

    let ur62_ur63 = parse_sass("ULEA UR20, UR62, UR63, 0x2", 0).unwrap();
    assert_eq!(
        urf_distinct_128b_source_quads(&ur62_ur63),
        1,
        "UR62 + real UR63 share aligned 128b quad 15 (UR60..63)"
    );
    let ur4_ur63 = parse_sass("ULEA UR20, UR4, UR63, 0x2", 0).unwrap();
    assert_eq!(
        urf_distinct_128b_source_quads(&ur4_ur63),
        2,
        "UR4 (quad 1) + real UR63 (quad 15) = 2 quads"
    );

    // 2. Same-quad UR4+UR6+UR7 -> 1; destination UR20 excluded unless ALSO read as source.
    let same_quad = parse_sass("USHF.L.U32 UR20, UR4, UR6, UR7", 0).unwrap();
    assert_eq!(urf_distinct_128b_source_quads(&same_quad), 1);

    let dest_also_src = parse_sass("ULEA UR20, UR20, UR4, 0x2", 0).unwrap();
    assert_eq!(urf_distinct_128b_source_quads(&dest_also_src), 2);

    // 3. Legacy CostModel without `urf_128b_quad_read_port` stays strictly backward-compatible.
    let legacy = CostModel::from_str_json(
        r#"{"arch":"sm_120","quantum_cy":4.0,"dep_link_latency_slots":4.0,"credits_default":1.0,"credits":{"ULEA":1.0,"USHF":1.0,"UFFMA":1.0,"UPRMT":1.0}}"#,
    )
    .unwrap();
    assert!(legacy.urf_128b_quad_read_port.is_none());
    for text in [
        "ULEA.HI UR8, UPT, UR4, UR9, UR14, 0x2",
        "USHF.L.U32 UR8, UR4, UR9, UR14",
        "UFFMA UR8, UR4, UR9, UR14",
        "UPRMT UR8, UR4, UR9, UR14",
    ] {
        let mut def = 0usize;
        let ins = parse_sass(text, 0).unwrap();
        assert!(
            (legacy.credit_of(&ins, &mut def) - 1.0).abs() < 1e-9,
            "legacy CostModel must ignore URF read port for `{text}`"
        );
    }

    // 4. reg_liveness::reg_xfer tracks verified UDP ops (ULEA/USHF) while unlisted ops stay fail-closed.
    let ulea_x = reg_xfer(&parse_sass("ULEA UR8, UR4, UR9, 0x2", 0).unwrap());
    assert!(ulea_x.known && ulea_x.udefs.contains(&8) && ulea_x.uuses.contains(&4) && ulea_x.uuses.contains(&9));
    let ushf_x = reg_xfer(&parse_sass("USHF.L.U32 UR8, UR4, UR9, UR14", 0).unwrap());
    assert!(ushf_x.known && ushf_x.udefs.contains(&8) && ushf_x.uuses.contains(&4) && ushf_x.uuses.contains(&9) && ushf_x.uuses.contains(&14));
    assert!(
        !reg_xfer(&parse_sass("UNLISTEDOP UR8, UR4, UR9", 0).unwrap()).known,
        "reg_xfer must keep genuinely unlisted opcodes fail-closed (known=false)"
    );
}

#[test]
fn cr19_sm121a_qmma_omma_provenance_and_census() {
    let raw: Value = serde_json::from_slice(
        &cubit::table::read_table_bytes(Path::new("tables/sm121a.json")).unwrap(),
    )
    .unwrap();
    let ins = raw["instructions"].as_object().unwrap();
    let forms = ins.len();
    let variants: usize = ins
        .values()
        .filter_map(|e| e.get("mod_groups").and_then(Value::as_object))
        .map(|m| m.len())
        .sum();
    let cf: usize = ins
        .values()
        .filter_map(|e| e.get("mod_groups").and_then(Value::as_object))
        .flat_map(|m| m.values())
        .filter(|g| g.get("claim_forbid").and_then(Value::as_array).is_some_and(|a| !a.is_empty()))
        .count();
    assert_eq!((forms, variants, cf), (1658, 49965, 23525));
    assert_eq!(raw["_meta"]["provenance"]["rows_without_src"].as_u64(), Some(750));
    assert_eq!(
        raw["_meta"]["provenance"]["sources"]["qmma-omma-sm121a-fix-2026-12-13"]["rows"].as_u64(),
        Some(52)
    );
}
