//! T8 closure: all 36/36 modifier groups of `HFMA2_R_R_R_FI_FI` and all 12
//! `HFMA2.*RELU_R_R_R_FI_FI_P` keys on SM103a and SM100a, measured against
//! nvdisasm 13.1.80 (`-b SM103` and `-b SM100`).
//!
//! Clears the legacy baked `0xff` in `and_base[71:64]` on the 34 remaining groups
//! and 12 RELU `_P` keys, adds `Rb.reuse@123` (and `Ra.reuse@122` on the RELU `_P`
//! keys), narrows `variable_mask` to the measured field union, and fails closed on
//! illegal bit 124 (`claim_forbid`).

use cubit::decoder::DecodeIndex;
use cubit::encoder::encode_instruction;
use cubit::table::IsaTable;
use serde_json::Value;
use std::path::Path;

const CTRL: u128 = 0x000f_e200u128 << 96;
const NOSCHED: u128 = (1u128 << 96) - 1;
const RELU_KEYS: [&str; 12] = [
    "HFMA2.RELU_R_R_R_FI_FI_P",
    "HFMA2.F32.RELU_R_R_R_FI_FI_P",
    "HFMA2.FMZ.RELU_R_R_R_FI_FI_P",
    "HFMA2.F32.FMZ.RELU_R_R_R_FI_FI_P",
    "HFMA2.BF16_V2.RELU_R_R_R_FI_FI_P",
    "HFMA2.BF16_V2.FMZ.RELU_R_R_R_FI_FI_P",
    "HFMA2.FTZ.RELU_R_R_R_FI_FI_P",
    "HFMA2.OOB.RELU_R_R_R_FI_FI_P",
    "HFMA2.F32.FTZ.RELU_R_R_R_FI_FI_P",
    "HFMA2.F32.OOB.RELU_R_R_R_FI_FI_P",
    "HFMA2.BF16_V2.FTZ.RELU_R_R_R_FI_FI_P",
    "HFMA2.BF16_V2.OOB.RELU_R_R_R_FI_FI_P",
];

fn load(arch: &str) -> (IsaTable, DecodeIndex) {
    let t = IsaTable::load(Path::new(&format!("tables/{arch}.json"))).unwrap();
    let idx = DecodeIndex::build(&t);
    (t, idx)
}

fn roundtrip_reuse(t: &IsaTable, idx: &DecodeIndex, word: u128, arch: &str, expect_frag: &str) {
    let d = idx
        .decode(word, 0, t)
        .unwrap_or_else(|e| panic!("{arch} 0x{word:032x}: decode failed: {e}"));
    let text = cubit::printer::to_sass_lossless(&d);
    assert!(
        text.contains(expect_frag),
        "{arch} 0x{word:032x}: expected {expect_frag:?} in {text:?}"
    );
    let ctrl = cubit::scheduling::format_control_code(
        &cubit::scheduling::decode_sched_upper32((word >> 96) as u32),
    );
    let src = format!("[{ctrl}] {text} ;");
    let parsed = cubit::parse_cuasm_line(&src, 0)
        .unwrap_or_else(|e| panic!("{arch} parse {src:?}: {e}"));
    let enc = encode_instruction(&parsed, t)
        .unwrap_or_else(|e| panic!("{arch} encode {src:?}: {e}"));
    assert_eq!(enc & NOSCHED, word & NOSCHED, "{arch} {text}: payload drift");
    assert_eq!(
        enc & (3u128 << 122),
        word & (3u128 << 122),
        "{arch} {text}: reuse bits [123:122] drift"
    );
}

#[test]
fn t8_all_36_groups_and_12_relu_keys_clear_legacy_rb_and_support_reuse() {
    for arch in ["sm103a", "sm100a"] {
        let (t, idx) = load(arch);
        let raw: Value = serde_json::from_slice(
            &cubit::table::read_table_bytes(Path::new(&format!("tables/{arch}.json"))).unwrap(),
        )
        .unwrap();
        let ins = raw["instructions"].as_object().unwrap();

        // 1. All 36 groups of HFMA2_R_R_R_FI_FI
        let mgs = ins["HFMA2_R_R_R_FI_FI"]["mod_groups"].as_object().unwrap();
        assert_eq!(mgs.len(), 36, "{arch}: expected 36 HFMA2_R_R_R_FI_FI groups");
        for (mg_name, row) in mgs {
            let ab = u128::from_str_radix(row["and_base"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            let vm = u128::from_str_radix(row["variable_mask"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            assert_eq!(ab & (0xFFu128 << 64), 0, "{arch} [{mg_name}]: legacy 0xff baked at [71:64]");
            assert_eq!(vm & (1u128 << 123), 1u128 << 123, "{arch} [{mg_name}]: missing bit 123 in vm");
            assert!(
                row["fields"].as_array().unwrap().iter().any(|f| {
                    f["extraction"] == "reuse" && f["shift"] == 123 && f["token_idx"] == 3
                }),
                "{arch} [{mg_name}]: missing reuse@123 field"
            );
            let imm = if mg_name.contains("BF16_V2") { 0x3f80_3f80u128 } else { 0x3c00_3c00u128 };
            let w_plain = CTRL | ab | (2 << 16) | (4 << 24) | (imm << 32) | (6 << 64);
            roundtrip_reuse(&t, &idx, w_plain, arch, ", R6,");
            roundtrip_reuse(&t, &idx, w_plain | (1u128 << 123), arch, "R6.reuse");
            // Bit 124 is illegal in nvdisasm and must fail closed via claim_forbid.
            assert!(
                idx.decode(w_plain | (1u128 << 124), 0, &t).is_err(),
                "{arch} [{mg_name}]: bit 124 must fail closed"
            );
        }

        // 2. All 12 HFMA2.*RELU_R_R_R_FI_FI_P keys (both Ra.reuse@122 and Rb.reuse@123)
        for key in RELU_KEYS {
            let row = &ins[key]["mod_groups"][""];
            let ab = u128::from_str_radix(row["and_base"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            let vm = u128::from_str_radix(row["variable_mask"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            assert_eq!(ab & (0xFFu128 << 64), 0, "{arch} {key}: legacy 0xff baked at [71:64]");
            assert_eq!(vm & (3u128 << 122), 3u128 << 122, "{arch} {key}: missing [123:122] in vm");
            let imm = if key.contains("BF16_V2") { 0x3f80_3f80u128 } else { 0x3c00_3c00u128 };
            let w_plain = CTRL | ab | (2 << 16) | (4 << 24) | (imm << 32) | (6 << 64) | (1 << 87);
            roundtrip_reuse(&t, &idx, w_plain, arch, ", P1");
            roundtrip_reuse(&t, &idx, w_plain | (1u128 << 122), arch, "R4.reuse");
            roundtrip_reuse(&t, &idx, w_plain | (1u128 << 123), arch, "R6.reuse");
            roundtrip_reuse(&t, &idx, w_plain | (3u128 << 122), arch, "R4.reuse, R6.reuse");
            assert!(
                idx.decode(w_plain | (1u128 << 124), 0, &t).is_err(),
                "{arch} {key}: bit 124 must fail closed"
            );
        }
    }
}
