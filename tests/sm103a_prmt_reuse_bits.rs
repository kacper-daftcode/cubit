//! Regression test for `PRMT_R_R_R_R` scheduling-bit reuse overlap on `sm_103a` / `sm_100a` (A90).
//!
//! `PRMT_R_R_R_R` (`mod_groups[""]`) previously carried two erroneous era-2aE harvested
//! `reuse` fields at `shift: 109` (the `Y` yield scheduling bit, `token_idx: 3`) and
//! `shift: 121` (wait-barrier bit `B5`, `token_idx: 2`). Whenever `Y=1` or `B5` was set,
//! decoding falsely printed `.reuse` on operand 3 or 2 and re-encoding flipped bit 123 or 122
//! (causing 15 strict 128-bit round-trip mismatches on real `sm_103a` `tcgen05` kernels).

use cubit::{
    decoder::DecodeIndex,
    encoder::encode_instruction,
    parse_cuasm_line,
    printer::to_sass_lossless,
    scheduling::{decode_sched_upper32, format_control_code},
    table::{read_table_text, IsaTable},
};
use serde_json::Value;
use std::path::Path;

fn strict_roundtrip_word(table: &IsaTable, index: &DecodeIndex, word: u128) -> (String, u128) {
    let decoded = index
        .decode(word, 0, table)
        .unwrap_or_else(|e| panic!("decode {word:032x} failed: {e}"));
    let text = to_sass_lossless(&decoded);
    let ctrl = format_control_code(&decode_sched_upper32((word >> 96) as u32));
    let line = format!("[{ctrl}] {text} ;");
    let parsed = parse_cuasm_line(&line, 0)
        .unwrap_or_else(|e| panic!("parse `{line}` failed: {e}"));
    let reencoded = encode_instruction(&parsed, table)
        .unwrap_or_else(|e| panic!("encode `{line}` failed: {e}"));
    (text, reencoded)
}

#[test]
fn prmt_r_r_r_r_y_and_b5_do_not_decode_reuse_or_flip_bit_122_123() {
    for table_path in ["tables/sm103a.json", "tables/sm100a.json"] {
        let table = IsaTable::load(Path::new(table_path)).expect("load ISA table");
        let index = DecodeIndex::build(&table);

        // Real nvcc 13.3 sm_103a word: [B------:R-:W-:Y:S02] PRMT R12, R19, R10, RZ ;
        // bit 109 (Y) = 1, bit 123 (reuse op3) = 0, bit 122 (reuse op2) = 0.
        let word_y = 0x000fe400_000000ff_0000000a_130c7216u128;
        let (text_y, re_y) = strict_roundtrip_word(&table, &index, word_y);
        assert_eq!(
            text_y, "PRMT R12, R19, R10, RZ",
            "{table_path}: Y=1 (bit 109) must not decode .reuse on operand 3 (got `{text_y}`)"
        );
        assert_eq!(
            re_y, word_y,
            "{table_path}: Y=1 round-trip flipped bits: xor={:#034x}",
            re_y ^ word_y
        );

        // Same PRMT with wait-barrier B5 (bit 121 = 1) + Y=1 (bit 109 = 1), no reuse bits set.
        let word_b5 = word_y | (1u128 << 121);
        let (text_b5, re_b5) = strict_roundtrip_word(&table, &index, word_b5);
        assert_eq!(
            text_b5, "PRMT R12, R19, R10, RZ",
            "{table_path}: B5 (bit 121) must not decode .reuse on operand 2 (got `{text_b5}`)"
        );
        assert_eq!(
            re_b5, word_b5,
            "{table_path}: B5 round-trip flipped bits: xor={:#034x}",
            re_b5 ^ word_b5
        );

        // Genuine .reuse bits (122 on operand 2, 123 on operand 3) with Y=1 must still work.
        let word_r2 = word_y | (1u128 << 122);
        let (text_r2, re_r2) = strict_roundtrip_word(&table, &index, word_r2);
        assert_eq!(text_r2, "PRMT R12, R19.reuse, R10, RZ", "{table_path}");
        assert_eq!(re_r2, word_r2, "{table_path}");

        let word_r3 = word_y | (1u128 << 123);
        let (text_r3, re_r3) = strict_roundtrip_word(&table, &index, word_r3);
        assert_eq!(text_r3, "PRMT R12, R19, R10.reuse, RZ", "{table_path}");
        assert_eq!(re_r3, word_r3, "{table_path}");
    }
}

#[test]
fn all_four_tables_have_no_reuse_field_on_scheduling_control_bits() {
    for table_path in [
        "tables/sm100a.json",
        "tables/sm103a.json",
        "tables/sm120.json",
        "tables/sm121a.json",
    ] {
        let raw: Value =
            serde_json::from_str(&read_table_text(table_path).expect("read table")).expect("json");
        let ins = raw["instructions"].as_object().expect("instructions");
        let mut offenders = Vec::new();
        for (key, entry) in ins {
            let Some(mgs) = entry.get("mod_groups").and_then(Value::as_object) else {
                continue;
            };
            for (mg, variant) in mgs {
                let Some(fields) = variant.get("fields").and_then(Value::as_array) else {
                    continue;
                };
                for f in fields {
                    if f.get("extraction").and_then(Value::as_str) == Some("reuse") {
                        let shift = f.get("shift").and_then(Value::as_u64).unwrap_or(0);
                        // Scheduling control bits are [121:105] and [127:126]; valid reuse bits in [127:105] are 122..=125.
                        if (105..=121).contains(&shift) || shift >= 126 {
                            offenders.push(format!("{key}::{mg} shift={shift}"));
                        }
                    }
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "{table_path}: reuse field(s) overlap scheduling control bits: {offenders:?}"
        );
    }
}
