//! SM103a / SM100a / SM121a `HMUL2_R_R_FI_FI` (opcode `0x0832`, 12 modifier groups):
//! packed f16/bf16 immediate twin of `HMUL2_R_R_R`, verified against `nvdisasm 13.3.73`
//! (`-b SM103`, `-b SM100`, `-b SM121`) on all 198 words of `tests/fixtures/sm120_hmul2_imm_nvdisasm.jsonl`
//! plus the RCM Triton Inductor witness `0x004fca00002008003d003d0002037832`.
use cubit::{decoder::DecodeIndex, table::IsaTable};
use serde_json::Value;
use std::collections::BTreeSet;

const SOURCE: &str = "hmul2-imm-sm103a-sm100a-sm121a-2026-12-15";
const KEY: &str = "HMUL2_R_R_FI_FI";
const CTRL: u128 = 0x000f_c400u128 << 96;
const RCM_WORD: u128 = 0x004f_ca00_0020_0800_3d00_3d00_0203_7832;
const RCM_SASS: &str = "HMUL2.BF16_V2 R3, R2.H0_H0, 0.03125, 0.03125";

fn fixture() -> Vec<Value> {
    include_str!("fixtures/sm120_hmul2_imm_nvdisasm.jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn reencode(table: &IsaTable, word: u128, text: &str) -> u128 {
    let control = cubit::scheduling::format_control_code(
        &cubit::scheduling::decode_sched_upper32((word >> 96) as u32),
    );
    let source = format!("[{control}] {text} ;");
    cubit::roundtrip_audit::check_semantic_source(&source).unwrap();
    let parsed = cubit::parse_cuasm_line(&source, 0).unwrap();
    assert!(parsed.hand_sched && parsed.rsd.is_none(), "{source}");
    cubit::encoder::encode_instruction(&parsed, table).unwrap_or_else(|e| panic!("{source}: {e}"))
}

fn check_arch(table_path: &str) {
    let table = IsaTable::load(std::path::Path::new(table_path)).unwrap();
    let index = DecodeIndex::build(&table);

    let check_word = |word: u128, vendor: &str| {
        let decoded = index
            .decode(word, 0, &table)
            .unwrap_or_else(|e| panic!("{table_path} {word:032x}: {e}"));
        assert_eq!(decoded.key.as_str(), KEY, "{table_path} {word:032x}");
        if vendor.contains("QNAN") {
            let display = format!("{decoded}");
            assert_eq!(
                display.trim_end_matches(" ;").trim_end_matches(';').trim(),
                vendor,
                "{table_path} {word:032x}"
            );
            return;
        }
        let own = cubit::printer::to_sass_lossless(&decoded);
        assert_eq!(own, vendor, "{table_path} {word:032x}");
        assert_eq!(reencode(&table, word, vendor), word, "{table_path} {vendor}");
    };

    // 1. All 169 form words across all 12 modifier groups + 29 lattice words
    let mut n_form = 0usize;
    let mut groups = BTreeSet::new();
    let (mut n_lat, mut undecoded, mut same_text) = (0usize, 0usize, 0usize);
    for row in fixture() {
        let word = u128::from_str_radix(row["word"].as_str().unwrap(), 16).unwrap() | CTRL;
        if row.get("lattice").is_none() {
            let vendor = row["nvidia_sass"].as_str().unwrap();
            check_word(word, vendor);
            groups.insert(index.decode(word, 0, &table).unwrap().mod_group.clone());
            n_form += 1;
        } else {
            n_lat += 1;
            let vendor = row["nvidia_sass"].as_str();
            match (index.decode(word, 0, &table), vendor) {
                (Err(_), _) => undecoded += 1,
                (Ok(d), Some(vendor)) => {
                    assert_eq!(
                        cubit::printer::to_sass_lossless(&d).replace(".reuse", ""),
                        vendor,
                        "{table_path} {word:032x}"
                    );
                    same_text += 1;
                }
                (Ok(d), None) => panic!(
                    "{table_path} {word:032x} is illegal for nvdisasm but decodes as {}",
                    cubit::printer::to_sass_lossless(&d)
                ),
            }
        }
    }
    assert_eq!(n_form, 169, "{table_path}: form words");
    assert_eq!(groups.len(), 12, "{table_path}: {groups:?}");
    assert_eq!(n_lat, 29, "{table_path}: lattice words");
    assert_eq!((undecoded, same_text), (25, 4), "{table_path}: lattice split");

    // 2. RCM Triton Inductor witness (triton_poi_fused_div_expand_slice_unsqueeze_0)
    check_word(RCM_WORD, RCM_SASS);

    // 3. Provenance & fail-closed masks
    let raw: Value = serde_json::from_slice(&cubit::table::read_table_bytes(table_path).unwrap()).unwrap();
    let raw_groups = raw["instructions"][KEY]["mod_groups"].as_object().unwrap();
    let parse_hex = |v: &Value| u128::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let mut measured = 0usize;
    for (name, g) in raw_groups {
        assert_eq!(g["_src"], SOURCE, "{table_path}::{name}");
        measured += 1;
        let mut field_mask = 0u128;
        for f in g["fields"].as_array().unwrap() {
            assert_eq!(f.get("_src").unwrap_or(&g["_src"]), SOURCE, "{table_path}::{name}");
            let bits = ((1u128 << f["bits"].as_u64().unwrap()) - 1) << f["shift"].as_u64().unwrap();
            assert_eq!(field_mask & bits, 0, "{table_path}::{name}: overlapping fields");
            field_mask |= bits;
        }
        assert_eq!(parse_hex(&g["variable_mask"]), field_mask, "{table_path}::{name}");
        assert_eq!(parse_hex(&g["and_base"]) >> 105, 0, "{table_path}::{name}");
        assert_eq!(parse_hex(&g["and_base"]) & field_mask, 0, "{table_path}::{name}");
        assert!(g["count"].is_null(), "{table_path}::{name}");
    }
    assert_eq!(measured, 12, "{table_path}: measured groups");
}

#[test]
fn sm103a_hmul2_imm_roundtrips_198_fixture_and_rcm_word() {
    check_arch("tables/sm103a.json");
}

#[test]
fn sm100a_hmul2_imm_roundtrips_198_fixture_and_rcm_word() {
    check_arch("tables/sm100a.json");
}

#[test]
fn sm121a_hmul2_imm_roundtrips_198_fixture_and_rcm_word() {
    check_arch("tables/sm121a.json");
}
