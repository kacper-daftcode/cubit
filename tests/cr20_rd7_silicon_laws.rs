//! Red-first tests for `cr20` certified RD7 (`#024-#027`) silicon laws (`A121` / `A122` / `A123`):
//! 1. `A121`: `isa11` vendoring, 128-bit aligned quad URF read port (`UR >> 2`, superseding 64b-pair)
//!    across all 21/21 UDP opcodes, `cost_{sm103a,sm120}.json`, & sorted `MOV` pipe-flip cells
//!    (with mandatory SM120 `w32 = 5c` multi-occupancy soundness guard).

use cubit::{
    dep_stall::{self, DepLatTable},
    parser::parse_sass,
    sass_file::parse_sass_file_str_strict,
    sched::{urf_distinct_128b_source_quads, CostModel, Tier2CostHints},
};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

const COST120_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/cost_sm120.json");
const COST103_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/cost_sm103a.json");
const DEP103_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/dep_latency_sm103a.json");
const DEP120_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/dep_latency_sm120.json");
const SOURCE_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/SOURCE.json");

#[test]
fn cr20_urf_128b_quad_port_supersedes_64b_pair_on_sm120_and_sm103a() {
    let raw_src: Value = serde_json::from_str(&std::fs::read_to_string(SOURCE_PATH).unwrap()).unwrap();
    assert_eq!(
        raw_src["base_revision"].as_str(),
        Some("aae7f15f05fb385977d466a4cc0113aac16831c7"),
        "SOURCE.json must pin isa11 r4 C1 revision"
    );

    let raw120: Value = serde_json::from_str(&std::fs::read_to_string(COST120_PATH).unwrap()).unwrap();
    let raw103: Value = serde_json::from_str(&std::fs::read_to_string(COST103_PATH).unwrap()).unwrap();
    let raw_tbl103: Value = serde_json::from_slice(
        &cubit::table::read_table_bytes(Path::new("tables/sm103a.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        raw103, raw_tbl103["cost_model"],
        "tables/cost_sm103a.json must equal sm103a.json[cost_model] byte-for-key"
    );

    for (label, raw) in [("sm120", &raw120), ("sm103a", &raw103)] {
        assert!(
            raw.get("urf_64b_pair_read_port").is_none(),
            "{label}: stale urf_64b_pair_read_port key must be removed"
        );
        let q = raw
            .get("urf_128b_quad_read_port")
            .unwrap_or_else(|| panic!("{label}: missing urf_128b_quad_read_port"));
        assert_eq!(q["enabled"].as_bool(), Some(true), "{label}: quad port enabled");
        assert_eq!(q["quad_alignment"].as_u64(), Some(4), "{label}: quad_alignment == 4");
        assert_eq!(q["index_formula"].as_str(), Some("UR >> 2"), "{label}: index_formula == UR >> 2");
    }

    let cm120 = CostModel::load(Path::new(COST120_PATH)).unwrap();
    let cm103 = CostModel::load(Path::new(COST103_PATH)).unwrap();
    let h120 = Tier2CostHints::sm120();
    let h103 = Tier2CostHints::sm103a();

    let cases = [
        ("UMOV UR8, UR4", 1usize, 1.0f64, 1.0f64),
        ("UIADD3 UR8, UPT, UPT, UR4, UR6, UR7", 1, 1.0, 2.0),
        ("UIADD3 UR8, UPT, UPT, UR4, UR6, UR4", 1, 1.0, 2.0),
        ("UIADD3 UR8, UPT, UPT, UR10, UR12, UR10", 2, 2.0, 2.0),
        ("UIADD3 UR8, UPT, UPT, UR10, UR12, UR14", 2, 2.0, 2.0),
        ("UIADD3 UR8, UPT, UPT, UR4, UR9, UR14", 3, 3.0, 3.0),
    ];
    for (text, want_r128, want120, want103) in cases {
        let ins = parse_sass(text, 0).unwrap();
        assert_eq!(urf_distinct_128b_source_quads(&ins), want_r128, "r_128 for `{text}`");
        let mut d120 = 0usize;
        let mut d103 = 0usize;
        let got120 = cm120.credit_of(&ins, &mut d120);
        let got103 = cm103.credit_of(&ins, &mut d103);
        assert_eq!(d120, 0);
        assert_eq!(d103, 0);
        assert!((got120 - want120).abs() < 1e-9, "sm120 credit_of(`{text}`): want {want120}, got {got120}");
        assert!((got103 - want103).abs() < 1e-9, "sm103a credit_of(`{text}`): want {want103}, got {got103}");
        assert!((h120.urf_port_cy(&ins) - want120).abs() < 1e-9);
        assert!((h103.urf_port_cy(&ins) - want103).abs() < 1e-9);
    }
}

#[test]
fn cr20_mov_pipe_flip_cells_sorted_and_sm120_w32_sound() {
    for (label, path, want_len, want_silicon) in [
        ("sm103a", DEP103_PATH, 912usize, Some(807usize)),
        ("sm120", DEP120_PATH, 631usize, None),
    ] {
        let j: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let cells = j["cells"].as_array().unwrap();
        assert_eq!(cells.len(), want_len, "{label}: expected {want_len} cells, got {}", cells.len());
        let keys: Vec<(String, String, String)> = cells
            .iter()
            .map(|c| (
                c["producer"].as_str().unwrap().to_string(),
                c["consumer"].as_str().unwrap().to_string(),
                c["role"].as_str().unwrap().to_string(),
            ))
            .collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted, "{label}: cells must stay strictly lexicographically sorted");
        let uniq: BTreeSet<_> = keys.into_iter().collect();
        assert_eq!(uniq.len(), want_len, "{label}: 0 duplicate (producer, consumer, role) keys");
        if let Some(want_sil) = want_silicon {
            let sil = cells.iter().filter(|c| c.get("silicon").is_some()).count();
            assert_eq!(sil, want_sil, "{label}: silicon-measured cell count");
        }
    }

    let check_edge = |dt: &DepLatTable, consumer_text: &str, want_need: u8, want_defaulted: bool, label: &str| {
        let src = format!(
            ".entry mov_edge\n    .reg R0-R15\n    .param u64 out\n    [B------:R-:W-:Y:S01] MOV R4, 0x3f800000 ;\n    [B------:R-:W-:Y:S01] {consumer_text}\n    [B------:R-:W-:-:S05] EXIT ;\n.endentry\n"
        );
        let insns = parse_sass_file_str_strict(&src).unwrap().kernels[0].instructions.clone();
        let edges = dep_stall::usage(&insns, dt);
        let e = edges
            .iter()
            .find(|u| u.producer == 0 && u.consumer == 1)
            .unwrap_or_else(|| panic!("{label}: missing edge for `{consumer_text}`: {edges:?}"));
        assert_eq!((e.need, e.defaulted), (want_need, want_defaulted), "{label}: MOV -> `{consumer_text}`");
    };

    let dt103 = DepLatTable::from_spec("sm103a", 103).unwrap();
    for (ctext, need) in [
        ("FADD R10, R4, R8 ;", 5),
        ("FADD R10, R8, R4 ;", 5),
        ("FFMA R10, R4, R8, R12 ;", 5),
        ("FFMA R10, R8, R4, R12 ;", 5),
        ("FFMA R10, R8, R12, R4 ;", 5),
        ("FMUL R10, R4, R8 ;", 5),
        ("FMUL R10, R8, R4 ;", 5),
        ("IADD3 R10, R4, R8, RZ ;", 4),
        ("IADD3 R10, R8, R4, RZ ;", 4),
        ("IADD3 R10, R8, R12, R4 ;", 4),
        ("LOP3.LUT R10, R4, R8, R12, 0xf0, PT ;", 4),
        ("LOP3.LUT R10, R8, R4, R12, 0xf0, PT ;", 4),
        ("LOP3.LUT R10, R8, R12, R4, 0xf0, PT ;", 4),
    ] {
        check_edge(&dt103, ctext, need, false, "sm103a");
    }

    let dt120 = DepLatTable::from_spec("sm120", 120).unwrap();
    for ctext in [
        "FADD R10, R4, R8 ;",
        "FADD R10, R8, R4 ;",
        "FFMA R10, R4, R8, R12 ;",
        "FFMA R10, R8, R4, R12 ;",
        "FFMA R10, R8, R12, R4 ;",
        "FMUL R10, R4, R8 ;",
        "FMUL R10, R8, R4 ;",
        "IADD3 R10, R4, R8, RZ ;",
        "IMAD R10, R4, R8, R12 ;",
        "LOP3.LUT R10, R4, R8, R12, 0xf0, PT ;",
    ] {
        check_edge(&dt120, ctext, 5, false, "sm120");
    }
}
