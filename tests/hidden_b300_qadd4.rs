//! SM103a/SM100a QADD4: trap-715 `E2M1x4` retired in `isa8` (Note #009) and replaced by
//! silicon-legal 4-way FP8/FP6/INT8 forms (`E4M3x4`, `E5M2x4`, `E3M4x4`, `E3M2x4`, `E2M3x4`, `E8x4`).
include!("hb300_fixture.inc");

use cubit::{decoder::DecodeIndex, table::IsaTable};
use serde_json::Value;

const OLD_SRC: &str = "hidden-b300-qadd4-sm103-sm100-2026-11-07";
const NEW_SRC: &str = "rows-isa8-qpipe-2026-12-12";
const LEGAL_KEY: &str = "QADD4.E4M3x4.E4M3x4_R_R_R";
const LEGAL_SAT_KEY: &str = "QADD4.E4M3x4.E4M3x4.SATFINITE_R_R_R";

#[test]
fn qadd4_fixture_trap715_retired_and_legal_neighbors_vendor_exact() {
    let mut retired_e2m1 = 0;
    let mut legal_decoded = 0;
    for arch in ["sm103a", "sm100a"] {
        let table = IsaTable::load(std::path::Path::new(&format!("tables/{arch}.json"))).unwrap();
        let index = DecodeIndex::build(&table);
        for line in hb300_fixture("sm103_qadd4_nvdisasm.jsonl").lines() {
            let row: Value = serde_json::from_str(line).unwrap();
            if row["auxiliary_control_probe"] == true {
                continue;
            }
            let word = u128::from_str_radix(row["word"].as_str().unwrap(), 16).unwrap();
            let vendor = row["nvidia_sass"].as_str();
            if row["adopt"] == true {
                retired_e2m1 += 1;
                assert!(
                    index.decode(word, 0, &table).is_err(),
                    "{arch}: retired trap-715 E2M1x4 word {word:032x} must fail closed"
                );
            } else if let Ok(decoded) = index.decode(word, 0, &table) {
                assert!(!decoded.key.contains("E2M1x4") && !decoded.key.contains("E0M3x4"), "{arch}: {}", decoded.key);
                if let Some(nv) = vendor {
                    let text = cubit::printer::to_sass_lossless(&decoded);
                    assert_eq!(text, nv, "{arch}: {word:032x}: {}", decoded.key);
                    let ctrl = cubit::scheduling::format_control_code(
                        &cubit::scheduling::decode_sched_upper32((word >> 96) as u32),
                    );
                    let source = format!("[{ctrl}] {text} ;");
                    let parsed = cubit::parse_cuasm_line(&source, 0).unwrap();
                    assert_eq!(cubit::encoder::encode_instruction(&parsed, &table).unwrap(), word);
                    legal_decoded += 1;
                }
            }
        }
        // Selectors are mandatory: zero is B3210, never an absent-suffix default.
        assert!(cubit::encoder::encode_instruction(
            &cubit::parse_cuasm_line("QADD4.E4M3x4.E4M3x4.SATFINITE R22, R11, R4.B3210 ;", 0).unwrap(),
            &table
        )
        .is_err());
        assert!(cubit::encoder::encode_instruction(
            &cubit::parse_cuasm_line("QADD4.E4M3x4.E4M3x4.SATFINITE R22, R11.N3210, R4 ;", 0).unwrap(),
            &table
        )
        .is_err());
        assert!(cubit::encoder::encode_instruction(
            &cubit::parse_cuasm_line("QADD4.E4M3x4.E4M3x4.SATFINITE R22, R11.N3210, R4.INVALID5 ;", 0).unwrap(),
            &table
        )
        .is_err());
    }
    assert_eq!(retired_e2m1, 208, "all 208 trap-715 E2M1x4 probe words retired fail-closed");
    assert!(legal_decoded > 0, "silicon-legal QADD4 neighbors decode & re-encode vendor-exact");
}

#[test]
fn qadd4_legal_lattice_and_retired_provenance() {
    for arch in ["sm103a", "sm100a"] {
        let raw: Value = serde_json::from_slice(
            &cubit::table::read_table_bytes(std::path::Path::new(&format!("tables/{arch}.json")))
                .unwrap(),
        )
        .unwrap();
        let instructions = raw["instructions"].as_object().unwrap();
        assert_eq!(raw["_meta"]["provenance"]["sources"][OLD_SRC]["rows"], 0);
        assert!(instructions.get("QADD4.E4M3x4.E2M1x4_R_R_R").is_none());
        assert!(instructions.get("QADD4.E4M3x4.E2M1x4.SATFINITE_R_R_R").is_none());
        let ins = &instructions[LEGAL_KEY];
        assert_eq!(ins["_src"], NEW_SRC);
        assert!(instructions.contains_key(LEGAL_SAT_KEY));
        assert_eq!(
            instructions.keys().filter(|k| k.starts_with("QADD4.")).count(),
            36,
            "3 dst x 6 srcA x 2 SAT = 36 legal QADD4 keys (0 E2M1x4 / E0M3x4)"
        );
    }
}
