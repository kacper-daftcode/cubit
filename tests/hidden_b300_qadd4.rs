//! SM103a/SM100a QADD4: retired trap-715 E2M1x4 fail-closed guard + silicon-legal isa8 lattice.
include!("hb300_fixture.inc");

use cubit::{decoder::DecodeIndex, table::IsaTable};
use serde_json::Value;

const RETIRED_SRC: &str = "hidden-b300-qadd4-sm103-sm100-2026-11-07";
const ISA8_SRC: &str = "rows-isa8-qpipe-2026-12-12";
const RETIRED_KEY: &str = "QADD4.E4M3x4.E2M1x4_R_R_R";
const LEGAL_KEY: &str = "QADD4.E4M3x4.E4M3x4_R_R_R";

#[test]
fn qadd4_fixture_decode_render_encode_and_neighbors() {
    let mut retired_e2m1 = 0;
    let mut legal_roundtrip = 0;
    let mut unclaimed = 0;
    let mut auxiliary_control_probes = 0;
    for arch in ["sm103a", "sm100a"] {
        let table = IsaTable::load(std::path::Path::new(&format!("tables/{arch}.json"))).unwrap();
        let index = DecodeIndex::build(&table);
        for line in hb300_fixture("sm103_qadd4_nvdisasm.jsonl").lines() {
            let row: Value = serde_json::from_str(line).unwrap();
            let word = u128::from_str_radix(row["word"].as_str().unwrap(), 16).unwrap();
            let vendor = row["nvidia_sass"].as_str();
            if row["auxiliary_control_probe"] == true {
                auxiliary_control_probes += 1;
            } else if row["adopt"] == true {
                // Retired in blackwell-isa 052a510: E2M1x4 (code 5) traps CUDA_ERROR_ILLEGAL_INSTRUCTION (715)
                // on B300 silicon (Note #009) and MUST fail closed on decode & encode.
                retired_e2m1 += 1;
                assert!(
                    index.decode(word, 0, &table).is_err(),
                    "{arch}: retired trap-715 E2M1x4 word must fail closed: {word:032x} ({vendor:?})"
                );
            } else if let Ok(decoded) = index.decode(word, 0, &table) {
                // Silicon-legal QADD4 rows added in 052a510 (dst in {E5M2x4,E4M3x4,E3M4x4},
                // src in {E5M2x4,E4M3x4,E3M4x4,E3M2x4,E2M3x4,E8x4}; E3M4x4 is nvdisasm [ACCEPTED-NO-TEXT]).
                legal_roundtrip += 1;
                let text = cubit::printer::to_sass_lossless(&decoded);
                if let Some(v) = vendor {
                    assert_eq!(text, v, "{arch}: {word:032x}: {}", decoded.key);
                } else {
                    assert!(decoded.key.contains("E3M4x4"), "{arch}: unexpected None-vendor decode {word:032x} -> {}", decoded.key);
                }
                let ctrl = cubit::scheduling::format_control_code(
                    &cubit::scheduling::decode_sched_upper32((word >> 96) as u32),
                );
                let source = format!("[{ctrl}] {text} ;");
                cubit::roundtrip_audit::check_semantic_source(&source)
                    .unwrap_or_else(|e| panic!("{arch}: semantic {source}: {e}"));
                let parsed = cubit::parse_cuasm_line(&source, 0)
                    .unwrap_or_else(|e| panic!("{arch}: parse {source}: {e}"));
                assert_eq!(
                    cubit::encoder::encode_instruction(&parsed, &table)
                        .unwrap_or_else(|e| panic!("{arch}: encode {source}: {e}")),
                    word,
                    "{source}"
                );
            } else {
                unclaimed += 1;
            }
        }
        // Retired trap-715 E2M1x4 and mandatory-selector violations MUST fail closed on encode.
        for bad in [
            "QADD4.E4M3x4.E2M1x4.SATFINITE R22, R11.N3210, R4.B3210 ;",
            "QADD4.E4M3x4.E4M3x4.SATFINITE R22, R11, R4.B3210 ;",
            "QADD4.E4M3x4.E4M3x4.SATFINITE R22, R11.N3210, R4 ;",
            "QADD4.E4M3x4.E4M3x4.SATFINITE R22, R11.N3210, R4.INVALID5 ;",
        ] {
            assert!(
                cubit::encoder::encode_instruction(
                    &cubit::parse_cuasm_line(bad, 0).unwrap(),
                    &table
                )
                .is_err(),
                "{arch}: must refuse `{bad}`"
            );
        }
    }
    assert_eq!(retired_e2m1, 208, "all retired trap-715 E2M1x4 words fail closed");
    assert_eq!(legal_roundtrip, 504, "all silicon-legal QADD4 siblings roundtrip bit-exact");
    assert_eq!(unclaimed, 596, "trap-715 E0M3x4, invalid selectors, and unnamed holes stay closed");
    assert_eq!(auxiliary_control_probes, 60);
}

#[test]
fn qadd4_two_measured_groups_and_provenance() {
    for arch in ["sm103a", "sm100a"] {
        let raw: Value = serde_json::from_slice(
            &cubit::table::read_table_bytes(std::path::Path::new(&format!("tables/{arch}.json")))
                .unwrap(),
        )
        .unwrap();
        let instructions = raw["instructions"].as_object().unwrap();
        assert!(!instructions.contains_key(RETIRED_KEY), "{arch}: trap-715 E2M1x4 key must be retired");
        assert_eq!(raw["_meta"]["provenance"]["sources"][RETIRED_SRC]["rows"], 0);
        assert_eq!(raw["_meta"]["provenance"]["sources"][ISA8_SRC]["rows"], 468);
        assert_eq!(
            instructions
                .keys()
                .filter(|key| key.starts_with("QADD4"))
                .count(),
            36,
            "{arch}: 3 dst x 6 src x 2 (plain + SATFINITE) silicon-legal QADD4 keys"
        );
        let ins = &instructions[LEGAL_KEY];
        assert_eq!(ins["_src"], ISA8_SRC);
        let group = &ins["mod_groups"][""];
        assert_eq!(group["claim_forbid"][0]["shift"], 85);
        assert_eq!(group["claim_forbid"][0]["bits"], 3);
        assert_eq!(
            group["claim_forbid"][0]["values"],
            serde_json::json!([5, 6, 7])
        );
        let fields = group["fields"].as_array().unwrap();
        for (shift, bits, extraction, token) in [
            (12, 4, "guard", 0),
            (16, 8, "reg", 1),
            (24, 8, "reg", 2),
            (73, 1, "neg", 2),
            (72, 1, "abs", 2),
            (122, 1, "reuse", 2),
            (74, 3, "qadd4_ra_sel", 2),
            (64, 8, "reg", 3),
            (84, 1, "neg", 3),
            (83, 1, "abs", 3),
            (124, 1, "reuse", 3),
            (85, 3, "qadd4_rc_sel", 3),
        ] {
            assert!(
                fields.iter().any(|f| f["shift"] == shift
                    && f["bits"] == bits
                    && f["extraction"] == extraction
                    && f["token_idx"] == token),
                "{arch}: missing {extraction}@{shift}/{bits}, token {token}"
            );
        }
    }
}
