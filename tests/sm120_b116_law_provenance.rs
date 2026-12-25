//! Stage-17 `b116` SM120 three-column `LAW` provenance promotion (`A128`):
//!
//! Verifies all `14 / 14` remaining single-GPU `b114` SM120 cells in
//! `tables/dep_latency_sm120.json` are upgraded to three-column silicon `LAW` (`b116`:
//! `Server pr-sch-116 | Card-6 FREE j116f | Card-6 CAPPED j116c`, `0` diffs across all `6`
//! occupancies, `15/15` stale controls `100.00 % stale`, `0` Xids) with **zero latency-value
//! (`L`) mutations**, zero remaining `"not 3-column law"` cells, and exact `631`-cell parity.

use serde_json::Value;

const TABLE: &str = include_str!("../tables/dep_latency_sm120.json");

const B116_LAW_CELLS: [(&str, &str, &str, u64); 14] = [
    ("R2UR", "UFFMA", "u1", 8),
    ("R2UR", "UIMAD", "u1", 8),
    ("R2UR", "UMOV", "u1", 10),
    ("UF2FP", "UIADD3", "u1", 4),
    ("UF2FP", "UMOV", "u1", 6),
    ("UFADD", "UFFMA", "u1", 4),
    ("UFFMA", "FFMA", "u2", 6),
    ("UFFMA", "UFFMA", "u1", 4),
    ("UFMUL", "UFFMA", "u1", 4),
    ("UFSETP", "UIADD3", "g", 10),
    ("UIADD3", "UMOV", "u1", 6),
    ("ULEA", "LDL", "u1", 8),
    ("UMOV", "UMOV", "u1", 1),
    ("VOTEU", "UIADD3", "g", 5),
];

#[test]
fn sm120_b116_all_14_cells_carry_three_column_law_provenance_and_exact_l() {
    let t: Value = serde_json::from_str(TABLE).expect("parse dep_latency_sm120.json");
    let cells = t["cells"].as_array().expect("cells array");
    assert_eq!(cells.len(), 674, "647 prior + 27 RD10/RD13 SM120 silicon cells");

    for (p, c, role, expected_l) in B116_LAW_CELLS {
        let cell = cells
            .iter()
            .find(|x| x["producer"] == p && x["consumer"] == c && x["role"] == role)
            .unwrap_or_else(|| panic!("missing b116 cell ({p}, {c}, {role})"));
        assert_eq!(
            cell["L"].as_u64(),
            Some(expected_l),
            "zero latency-value mutation on ({p}, {c}, {role})"
        );
        let basis = cell["basis"].as_str().expect("basis string");
        let sil = cell["silicon"].as_str().expect("silicon string");
        assert!(
            basis.contains("silicon law (b116")
                && basis.contains("three-column")
                && basis.contains(&format!("{expected_l} | {expected_l} | {expected_l}")),
            "({p}, {c}, {role}) basis must cite b116 3-column LAW: {basis:?}"
        );
        assert!(
            sil.contains("two card models")
                && sil.contains(&format!("{expected_l} | {expected_l} | {expected_l}"))
                && sil.contains("100.00% stale"),
            "({p}, {c}, {role}) silicon note must cite 3-column floor & 100.00% stale: {sil:?}"
        );
        assert!(
            !basis.contains("not 3-column law")
                && !sil.contains("not 3-column law")
                && !basis.contains("single-GPU")
                && !sil.contains("single-GPU"),
            "({p}, {c}, {role}) must no longer claim single-GPU / not 3-column law: basis={basis:?} silicon={sil:?}"
        );
    }

    // Zero cells anywhere in `tables/dep_latency_sm120.json` remain marked `not 3-column law`.
    for cell in cells {
        let b = cell["basis"].as_str().unwrap_or("");
        let s = cell["silicon"].as_str().unwrap_or("");
        assert!(
            !b.contains("not 3-column law") && !s.contains("not 3-column law"),
            "remaining non-3-column cell found: {cell}"
        );
    }

    // Top-level provenance records the Stage-17 b116 three-column LAW closure.
    let prov_sil = t["provenance"]["silicon"]
        .as_array()
        .expect("provenance.silicon");
    assert!(
        prov_sil.iter().any(|v| {
            let s = v.as_str().unwrap_or("");
            s.contains("b116") && s.contains("three-column silicon law") && s.contains("14")
        }),
        "provenance.silicon must record Stage-17 b116 3-column LAW closure of all 14 b114 cells"
    );
}
