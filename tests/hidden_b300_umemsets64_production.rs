//! Production UMEMSETS.64 text and encoding evidence; no GPU execution.
include!("hb300_fixture.inc");

use cubit::{decoder::DecodeIndex, table::IsaTable};
use serde_json::Value;
use std::sync::OnceLock;

const SOURCE: &str = "rows-umemsets64-production-2026-11-09";
static ARCHES: std::sync::LazyLock<[(&str, &str); 2]> = std::sync::LazyLock::new(|| [
    ("sm103a", hb300_fixture("sm103a_umemsets64_production_nvdisasm.jsonl")),
    ("sm100a", hb300_fixture("sm100a_umemsets64_production_nvdisasm.jsonl")),
]);

fn tables() -> &'static Vec<(IsaTable, DecodeIndex)> {
    static TABLES: OnceLock<Vec<(IsaTable, DecodeIndex)>> = OnceLock::new();
    TABLES.get_or_init(|| ARCHES.iter().map(|(arch, _)| {
        let table = IsaTable::load(std::path::Path::new(&format!("tables/{arch}.json"))).unwrap();
        let index = DecodeIndex::build(&table);
        (table, index)
    }).collect())
}

fn rows(fixture: &str) -> impl Iterator<Item=Value> + '_ {
    fixture.lines().map(|line| serde_json::from_str(line).unwrap())
}

fn hex(value: &Value) -> u128 {
    u128::from_str_radix(value.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

fn encode(table: &IsaTable, word: u128, text: &str) -> u128 {
    let control = cubit::scheduling::format_control_code(
        &cubit::scheduling::decode_sched_upper32((word >> 96) as u32));
    let parsed = cubit::parse_cuasm_line(&format!("[{control}] {text} ;"), 0).unwrap();
    cubit::encoder::encode_instruction(&parsed, table).unwrap()
}

#[test]
fn measured_production_and_field_words_roundtrip() {
    for (index, (arch, fixture)) in ARCHES.iter().enumerate() {
        let (table, index) = &tables()[index];
        let (mut production, mut guards, mut bytes, mut total) =
            (0usize, 0usize, 0usize, 0usize);
        for row in rows(fixture) {
            if row["kind"] != "positive" { continue; }
            total += 1;
            match row["generation"].as_str().unwrap() {
                "production" => production += 1,
                "guard" => guards += 1,
                "byte_field" => bytes += 1,
                "base" | "single_lower_bit" => {},
                other => panic!("unexpected positive generation {other}"),
            }
            let word = hex(&row["word"]);
            let text = row["nvidia_sass"].as_str().unwrap();
            let decoded = index.decode(word, 0, table)
                .unwrap_or_else(|error| panic!("{arch} {word:032x}: {error}"));
            assert_eq!(decoded.key, "UMEMSETS_AURI_UR_UR");
            assert_eq!(decoded.mod_group, "64");
            assert_eq!(cubit::printer::to_sass_lossless(&decoded), text, "{arch} {word:032x}");
            assert_eq!(cubit::printer::to_sass(&decoded), text);
            assert_eq!(encode(table, word, text), word & !(7u128 << 125));
        }
        assert_eq!((production, guards, bytes, total),
                   (1, 15, 510, 527), "{arch}: positive census");
        let raw: Value = serde_json::from_slice(&cubit::table::read_table_bytes(
            std::path::Path::new(&format!("tables/{arch}.json"))).unwrap()).unwrap();
        assert_eq!(raw["_meta"]["provenance"]["sources"][SOURCE]["rows"], 1);
        let entry = &raw["instructions"]["UMEMSETS_AURI_UR_UR"];
        assert_eq!(entry["_src"], SOURCE);
        assert_eq!(entry["operand_sig"], "AURI_UR_UR");
        assert_eq!(entry["scheduling"]["latency_source"], "synthetic");
        let group = &entry["mod_groups"]["64"];
        assert_eq!(group["_src"], SOURCE);
        assert_eq!(group["and_base"], "0x0000000008000000000000ff000003cb");
        assert_eq!(group["variable_mask"], "0x00000000000000ffffffff00ff00f000");
        assert_eq!(hex(&group["and_base"]) >> 96, 0);
        assert_eq!(group["claim_forbid"].as_array().unwrap().len(), 51);
        let fields = group["fields"].as_array().unwrap();
        let expected = [(4, 12, 0, "guard"), (8, 24, 1, "sub_ur0"),
                        (24, 40, 1, "sub_imm1_s24"),
                        (8, 32, 2, "ureg_ff"), (8, 64, 3, "ureg_ff")];
        assert_eq!(fields.len(), expected.len());
        for (field, (bits, shift, token, extraction)) in fields.iter().zip(expected) {
            assert_eq!(field["bits"], bits);
            assert_eq!(field["shift"], shift);
            assert_eq!(field["token_idx"], token);
            assert_eq!(field["extraction"], extraction);
        }
    }
}

#[test]
fn unlicensed_encodings_do_not_enter_umemsets64() {
    for (index, (arch, fixture)) in ARCHES.iter().enumerate() {
        let (table, index) = &tables()[index];
        let (mut negative, mut adjacent_offset, mut adjacent_other, mut other, mut control) =
            (0usize, 0usize, 0usize, 0usize, 0usize);
        for row in rows(fixture) {
            let kind = row["kind"].as_str().unwrap();
            if matches!(kind, "positive" | "control_plane") {
                control += usize::from(kind == "control_plane");
                continue;
            }
            let word = hex(&row["word"]);
            match kind {
                "negative" => {
                    negative += 1;
                    assert!(index.decode(word, 0, table).is_err(),
                            "{arch}: invalid/text-inert word accepted {word:032x}");
                }
                "adjacent_modifier" => {
                    // Signed 24-bit offset [63:40] is now supported; non-URZ [39:32] must still fail closed.
                    if (word >> 40) & 0xff_ffff != 0 && ((word >> 32) & 0xff) == 0xff {
                        adjacent_offset += 1;
                        let text = row["nvidia_sass"].as_str().unwrap();
                        let decoded = index.decode(word, 0, table)
                            .unwrap_or_else(|e| panic!("{arch} offset {word:032x}: {e}"));
                        assert_eq!(decoded.key, "UMEMSETS_AURI_UR_UR");
                        assert_eq!(cubit::printer::to_sass_lossless(&decoded), text, "{arch} {word:032x}");
                        assert_eq!(encode(table, word, text), word & !(7u128 << 125));
                    } else {
                        adjacent_other += 1;
                        if let Ok(decoded) = index.decode(word, 0, table) {
                            assert_ne!(decoded.key, "UMEMSETS_AURI_UR_UR",
                                       "{arch} overmatch non-URZ {word:032x}");
                        }
                    }
                }
                "other_family" => {
                    other += 1;
                    if let Ok(decoded) = index.decode(word, 0, table) {
                        assert_ne!(decoded.key, "UMEMSETS_AURI_UR_UR",
                                   "{arch} overmatch other_family {word:032x}");
                    }
                }
                other => panic!("unexpected negative kind {other}"),
            }
        }
        assert_eq!((negative, adjacent_offset, adjacent_other, other, control),
                   (1032, 765, 255, 2, 35),
                   "{arch}: complete raw negative/offset/control census");
    }
}
