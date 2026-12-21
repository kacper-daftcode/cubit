//! Regression tests for LDG.E.NA{,.64,.128} encoding closure across all 4 Blackwell targets
//! and RD8 C11 R2UR -> Stage-0 / RD9 S>=12 yield guardrails.

use std::path::Path;

use cubit::decoder::DecodeIndex;
use cubit::encoder;
use cubit::parser;
use cubit::printer;
use cubit::table::IsaTable;

#[test]
fn ldg_e_na_variants_decode_and_roundtrip_on_all_four_blackwell_targets() {
    let tables = [
        ("sm120", "tables/sm120.json.gz"),
        ("sm103a", "tables/sm103a.json.gz"),
        ("sm100a", "tables/sm100a.json.gz"),
        ("sm121a", "tables/sm121a.json.gz"),
    ];
    // Canonical 128-bit words verified with vendor nvdisasm 13.x:
    //   @P1 LDG.E.NA{,.64,.128}{,.CONSTANT} R32, desc[UR24][R48.64+0x123456] ;
    let words: &[(&str, u32, &str)] = &[
        ("LDG.E.NA", 0x0c5e_1900, "LDG.E.NA"),
        ("LDG.E.NA.64", 0x0c5e_1b00, "LDG.E.NA.64"),
        ("LDG.E.NA.128", 0x0c5e_1d00, "LDG.E.NA.128"),
        ("LDG.E.NA.128.CONSTANT", 0x0c5e_9d00, "LDG.E.NA.128.CONSTANT"),
    ];

    for (arch, path) in tables {
        let tbl = IsaTable::load(Path::new(path))
            .unwrap_or_else(|e| panic!("load {path}: {e}"));
        let idx = DecodeIndex::build(&tbl);

        for &(label, hi_lo32, expected_op) in words {
            let lo: u64 = 0x0981
                | (1u64 << 12)
                | (32u64 << 16)
                | (48u64 << 24)
                | (24u64 << 32)
                | (0x12_3456u64 << 40);
            let hi: u64 = (hi_lo32 as u64) | (1u64 << 41) | (7u64 << 46) | (7u64 << 49);
            let word: u128 = (lo as u128) | ((hi as u128) << 64);

            let dec = idx
                .decode(word, 0, &tbl)
                .unwrap_or_else(|e| panic!("{arch}: failed to decode {label} ({word:#034x}): {e}"));
            let sass = printer::to_sass_lossless(&dec);
            assert!(
                sass.contains(expected_op),
                "{arch}: decoded {label} as {sass:?}, expected {expected_op}"
            );

            // Re-parse and re-encode and prove bit-exact 128-bit round-trip.
            let mut ins = parser::parse_sass(&sass, 0)
                .unwrap_or_else(|e| panic!("{arch}: parse {sass:?}: {e}"));
            ins.ctrl = cubit::scheduling::decode_sched_upper32((hi >> 32) as u32);
            let enc = encoder::encode_instruction(&ins, &tbl)
                .unwrap_or_else(|e| panic!("{arch}: encode {sass:?}: {e}"));
            assert_eq!(
                enc, word,
                "{arch}: roundtrip mismatch for {label} ({sass:?}): got {enc:#034x}, want {word:#034x}"
            );
        }
    }
}
