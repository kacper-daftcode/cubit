//! Commit 2 (`A112`) red-first tests for `sm_103a` `K4-L` Phase 2 (`882 -> 897` cells,
//! `776 -> 792` silicon-measured) and `tables/cost_sm103a.json` B300 microarch updates.

use cubit::{
    dep_stall::{self, DepLatTable},
    sched::CostModel,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

const DEP103_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/dep_latency_sm103a.json");
const COST103_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/cost_sm103a.json");

#[test]
fn k4l_phase2_adds_16_silicon_cells_to_897_total_and_792_silicon() {
    let raw = std::fs::read_to_string(DEP103_PATH).expect("read dep_latency_sm103a.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse dep_latency_sm103a.json");
    let cells = doc["cells"].as_array().expect("cells array");

    assert_eq!(
        cells.len(),
        921,
        "dep_latency_sm103a.json must hold 921 cells (916 + 5 B300 silicon floors: F2FP/F2FP.PACK->STTM, LOP3->STS a0/r1, UISETP->SYNCS g), got {}",
        cells.len()
    );
    let silicon_count = cells.iter().filter(|c| c.get("silicon").is_some()).count();
    assert_eq!(
        silicon_count, 813,
        "dep_latency_sm103a.json must have 813 silicon-measured cells (808 + 5 B300 silicon floors), got {silicon_count}"
    );

    let mut keys: Vec<(String, String, String)> = Vec::with_capacity(cells.len());
    let mut by_key: BTreeMap<(String, String, String), (u64, bool)> = BTreeMap::new();
    for c in cells {
        let k = (
            c["producer"].as_str().unwrap().to_string(),
            c["consumer"].as_str().unwrap().to_string(),
            c["role"].as_str().unwrap().to_string(),
        );
        keys.push(k.clone());
        let l = c["L"].as_u64().unwrap();
        let has_si = c.get("silicon").and_then(Value::as_str).is_some_and(|s| !s.is_empty());
        assert!(by_key.insert(k.clone(), (l, has_si)).is_none(), "duplicate cell {k:?}");
    }
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted, "dep_latency_sm103a.json cells must stay strictly sorted");

    for (prod, cons, role, want_l) in [
        ("F2FP.PACK", "STL", "r1", 4),
        ("FADD", "FMUL", "r1", 4),
        ("FADD2", "FADD2", "r2", 4),
        ("FMUL", "FFMA2", "r3", 4),
        ("FMUL", "MUFU", "r1", 4),
        ("HFMA2", "STL", "r1", 4),
        ("IADD3", "ISETP", "r0", 4),
        ("ISETP", "ISETP", "p", 4),
        ("ISETP", "VOTEU", "p", 13),
        ("MOV", "LDC", "a1", 4),
        ("SHF", "ISETP", "r1", 4),
        ("UIADD3.X", "UTCBAR", "u2", 4),
        ("UIMAD", "UTCBAR", "u2", 4),
        ("UISETP", "UISETP", "p", 4),
        ("ULEA", "SYNCS", "u0", 9),
        ("USEL", "UTCBAR", "u2", 4),
    ] {
        let got = by_key.get(&(prod.to_string(), cons.to_string(), role.to_string()));
        assert_eq!(
            got,
            Some(&(want_l, true)),
            "K4-L Phase 2 cell ({prod}, {cons}, {role}) must have L={want_l} with silicon provenance, got {got:?}"
        );
    }

    // Parse into DepLatTable and verify live legalizer produces DEP=[0,0,0,0].
    let dt = DepLatTable::from_json(&raw).expect("DepLatTable::from_json");
    let src = "\
.entry k4l_p2_check
    .reg R0-R15
    .param u64 io
    [B------:R-:W-:Y:S01] FMUL R4, R2, R3 ;
    [B------:R-:W-:Y:S01] MUFU.EX2 R6, R4 ;
    [B------:R-:W-:Y:S01] HFMA2 R8, R2, R3, R4 ;
    [B------:R-:W-:Y:S01] STL [R2], R8 ;
    [B------:R-:W-:Y:S01] MOV R10, R2 ;
    [B------:R-:W-:Y:S01] LDC R12, c[0x0][R10] ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
";
    let mut insns = cubit::sass_file::parse_sass_file_str_strict(src).unwrap().kernels[0].instructions.clone();
    for i in &mut insns {
        i.hand_sched = false;
    }
    let _rep = dep_stall::apply(&mut insns, &dt);
    let viol = dep_stall::check(&insns, &dt);
    assert!(viol.is_empty(), "DEP_VERIFY must be clean after apply: {viol:?}");
    assert_eq!(insns[0].ctrl.stall, 4, "FMUL -> MUFU r1 must enforce L=4");
    assert_eq!(insns[2].ctrl.stall, 4, "HFMA2 -> STL r1 must enforce L=4 (not 2)");
    assert_eq!(insns[4].ctrl.stall, 4, "MOV -> LDC a1 must enforce L=4");
}

#[test]
fn cost_sm103a_has_b300_pipes_var_hide_tmem_credits_and_qpipe_anti_pairing() {
    let raw = std::fs::read_to_string(COST103_PATH).expect("read cost_sm103a.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse cost_sm103a.json");

    // (a) pipes section
    let pipes = doc["pipes"].as_object().expect("cost_sm103a.json must carry `pipes` section");
    for p in ["FP2", "FMA", "INT", "LSU", "UDP", "XU", "QPIPE"] {
        assert!(pipes.contains_key(p), "cost_sm103a.json pipes missing `{p}`");
    }

    // (b) var_latency_hide_cy section
    let hide = doc["var_latency_hide_cy"]
        .as_object()
        .expect("cost_sm103a.json must carry `var_latency_hide_cy` section");
    for (op, want) in [
        ("LDL", 24.0),
        ("LDTM", 32.0),
        ("MUFU", 16.0),
        ("LDG", 300.0),
        ("LDS", 48.0),
        ("LDC", 28.0),
    ] {
        assert_eq!(hide.get(op).and_then(Value::as_f64), Some(want), "var_latency_hide_cy[{op}]");
    }

    // (c) Updated LDTM/STTM 16dp256bit credits (2.78 / 3.24), UTCCP, and QPIPE anti_pairing
    assert_eq!(doc["credits"]["LDTM.16dp256bit"].as_f64(), Some(2.78));
    assert_eq!(doc["credits"]["STTM.16dp256bit"].as_f64(), Some(3.24));
    assert!(doc["credits"].get("UTCCP").is_some(), "cost_sm103a.json must price UTCCP");

    let cm = CostModel::load(Path::new(COST103_PATH)).unwrap();
    let qfma4 = cubit::parse_sass("QFMA4.E4M3x4.E4M3x4.E4M3x4.SATFINITE R22, R11.B3210, R4.B3210, R12.B3210", 0).unwrap();
    let hfma2 = cubit::parse_sass("HFMA2.BF16_V2 R8, R4, R5, R6", 0).unwrap();
    assert!(
        cm.is_anti_paired(&qfma4, &hfma2),
        "cost_sm103a.json anti_pairing must flag QPIPE x HFMA2 (0% overlap)"
    );
}
