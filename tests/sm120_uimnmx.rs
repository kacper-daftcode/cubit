//! UIMNMX uniform integer min/max (`0x285` register form + `0x885` immediate form)
//! on SM120 and SM121a, measured against nvdisasm 13.1 (`-b SM120` / `-b SM121`, illegal
//! on `-b SM103` / `-b SM100`).
//!
//! Covers all four type encodings at bits `[74:73]` (`00`=`.U32`, `01`=plain signed 32-bit,
//! `10`=`.U64`, `11`=`.S64`) on both `UIMNMX_UP_UP_UR_UR_UR_UP_UP` (`0x285`) and
//! `UIMNMX_UP_UP_UR_UR_II_UP_UP` (`0x885`), closes the cuBLASLt SM120 decode hole
//! `0x020fe2000fffe40000000001100a7885`, and fixes the swapped `token_idx` 6/7 predicate
//! order on `sm121a.json` (`token 6` = `[89:87]`/`90`, `token 7` = `[79:77]`/`80`).

use cubit::decoder::DecodeIndex;
use cubit::encoder::encode_instruction;
use cubit::table::IsaTable;
use serde_json::Value;
use std::path::Path;

const CTRL: u128 = 0x000f_e200u128 << 96;
const NOSCHED: u128 = (1u128 << 96) - 1;

fn load(arch: &str) -> (IsaTable, DecodeIndex) {
    let t = IsaTable::load(Path::new(&format!("tables/{arch}.json"))).unwrap();
    let idx = DecodeIndex::build(&t);
    (t, idx)
}

fn roundtrip(t: &IsaTable, idx: &DecodeIndex, word: u128, want: &str, arch: &str) {
    let d = idx
        .decode(word, 0, t)
        .unwrap_or_else(|e| panic!("{arch} {word:032x} ({want}): decode failed: {e}"));
    let got = cubit::printer::to_sass_lossless(&d);
    assert_eq!(got, want, "{arch} {word:032x}: render drift");
    let ctrl = cubit::scheduling::format_control_code(
        &cubit::scheduling::decode_sched_upper32((word >> 96) as u32),
    );
    let src = format!("[{ctrl}] {want} ;");
    let parsed = cubit::parse_cuasm_line(&src, 0)
        .unwrap_or_else(|e| panic!("{arch} parse {src:?}: {e}"));
    let enc = encode_instruction(&parsed, t)
        .unwrap_or_else(|e| panic!("{arch} encode {src:?}: {e}"));
    assert_eq!(enc & NOSCHED, word & NOSCHED, "{arch} {want}: roundtrip bit drift");
    assert_eq!(enc, word, "{arch} {want}: full 128-bit roundtrip drift");
}

#[allow(clippy::too_many_arguments)]
fn build_word(
    op: u128,
    guard: u128,
    urd: u128,
    ura: u128,
    src_b: u128,
    tc: u128,
    upd1: u128,
    upd2: u128,
    upc1: u128,
    inv1: u128,
    upc2: u128,
    inv2: u128,
) -> u128 {
    CTRL | op
        | (guard << 12)
        | (urd << 16)
        | (ura << 24)
        | (src_b << 32)
        | (tc << 73)
        | (upc2 << 77)
        | (inv2 << 80)
        | (upd1 << 81)
        | (upd2 << 84)
        | (upc1 << 87)
        | (inv1 << 90)
        | (1u128 << 91)
}

#[test]
fn uimnmx_lib120_witness_and_asymmetric_pred_order_sm120_sm121a() {
    // Production cuBLASLt SM120 / GB10 witness (sole remaining lib120 decode hole prior to fix).
    const LIB120_WITNESS: u128 = 0x020fe2000fffe40000000001100a7885;
    const LIB120_TEXT: &str = "UIMNMX.U64 UPT, UPT, UR10, UR16, 0x1, !UPT, !UPT";

    // Asymmetric predicate order witness (UP3 at token 6 [89:87]/90, !UP2 at token 7 [79:77]/80):
    // catches the sm121a.json token_idx 6/7 swap bug on 0x885.
    let asym_885 = build_word(0x885, 7, 2, 4, 0x1234_5678, 2, 0, 1, 3, 0, 2, 1);
    let asym_285 = build_word(0x285, 7, 2, 4, 6, 1, 0, 1, 3, 0, 2, 1);

    for arch in ["sm120", "sm121a"] {
        let (t, idx) = load(arch);
        roundtrip(&t, &idx, LIB120_WITNESS, LIB120_TEXT, arch);
        roundtrip(
            &t,
            &idx,
            asym_885,
            "UIMNMX.U64 UP0, UP1, UR2, UR4, 0x12345678, UP3, !UP2",
            arch,
        );
        roundtrip(
            &t,
            &idx,
            asym_285,
            "UIMNMX UP0, UP1, UR2, UR4, UR6, UP3, !UP2",
            arch,
        );
    }
}

#[test]
fn uimnmx_all_four_types_both_opcodes_and_signed_immediates() {
    let type_cases = [
        (0u128, "UIMNMX.U32"),
        (1u128, "UIMNMX"),
        (2u128, "UIMNMX.U64"),
        (3u128, "UIMNMX.S64"),
    ];
    let imm_cases = [
        (0x0000_0000u128, "0x0"),
        (0x0000_0001u128, "0x1"),
        (0x1234_5678u128, "0x12345678"),
        (0x7fff_ffffu128, "0x7fffffff"),
        (0x8000_0000u128, "-0x80000000"),
        (0xffff_fff0u128, "-0x10"),
        (0xffff_ffffu128, "-0x1"),
    ];

    for arch in ["sm120", "sm121a"] {
        let (t, idx) = load(arch);
        for (tc, mnem) in type_cases {
            // 0x285 register form (unguarded and guarded)
            let w_reg = build_word(0x285, 7, 2, 4, 6, tc, 0, 1, 3, 0, 2, 1);
            roundtrip(&t, &idx, w_reg, &format!("{mnem} UP0, UP1, UR2, UR4, UR6, UP3, !UP2"), arch);
            let w_reg_g = build_word(0x285, 10, 2, 4, 6, tc, 7, 7, 5, 1, 4, 0);
            roundtrip(&t, &idx, w_reg_g, &format!("@!UP2 {mnem} UPT, UPT, UR2, UR4, UR6, !UP5, UP4"), arch);

            // 0x885 immediate form across positive and signed-negative 32-bit values
            for (iv, itxt) in imm_cases {
                let w_imm = build_word(0x885, 7, 2, 4, iv, tc, 0, 1, 3, 0, 2, 1);
                roundtrip(
                    &t,
                    &idx,
                    w_imm,
                    &format!("{mnem} UP0, UP1, UR2, UR4, {itxt}, UP3, !UP2"),
                    arch,
                );
            }
            let w_imm_g = build_word(0x885, 3, 10, 16, 1, tc, 7, 7, 7, 1, 7, 1);
            roundtrip(&t, &idx, w_imm_g, &format!("@UP3 {mnem} UPT, UPT, UR10, UR16, 0x1, !UPT, !UPT"), arch);
        }
    }
}

#[test]
fn uimnmx_fail_closed_on_inert_bits_b91_and_sm10x_targets() {
    let base_285 = build_word(0x285, 7, 2, 4, 6, 1, 0, 1, 3, 0, 2, 0);
    let base_885 = build_word(0x885, 7, 2, 4, 6, 2, 0, 1, 3, 0, 2, 0);

    for arch in ["sm120", "sm121a"] {
        let (t, idx) = load(arch);
        // Bit 91 = 0 is illegal in nvdisasm and must fail closed.
        assert!(idx.decode(base_285 ^ (1u128 << 91), 0, &t).is_err(), "{arch} 0x285 b91=0");
        assert!(idx.decode(base_885 ^ (1u128 << 91), 0, &t).is_err(), "{arch} 0x885 b91=0");
        // Text-inert bits outside fields must fail closed.
        for bit in [64u32, 68, 71, 72, 75, 76, 92, 95] {
            assert!(
                idx.decode(base_885 ^ (1u128 << bit), 0, &t).is_err(),
                "{arch} 0x885 inert bit {bit} must fail closed"
            );
            assert!(
                idx.decode(base_285 ^ (1u128 << bit), 0, &t).is_err(),
                "{arch} 0x285 inert bit {bit} must fail closed"
            );
        }
        // High bytes of 0x285 [63:40] are outside URb [39:32] and must fail closed.
        for bit in [40u32, 48, 56, 63] {
            assert!(
                idx.decode(base_285 ^ (1u128 << bit), 0, &t).is_err(),
                "{arch} 0x285 unused bit {bit} must fail closed"
            );
        }
    }

    // SM103a and SM100a do not support UIMNMX (illegal in nvdisasm -b SM103 / SM100).
    for arch in ["sm103a", "sm100a"] {
        let (t, idx) = load(arch);
        assert!(idx.decode(base_285, 0, &t).is_err(), "{arch} must not decode UIMNMX 0x285");
        assert!(idx.decode(base_885, 0, &t).is_err(), "{arch} must not decode UIMNMX 0x885");
    }
}

#[test]
fn uimnmx_canonical_keys_and_sm121a_alias_hygiene() {
    for arch in ["sm120", "sm121a"] {
        let raw: Value = serde_json::from_slice(
            &cubit::table::read_table_bytes(Path::new(&format!("tables/{arch}.json"))).unwrap(),
        )
        .unwrap();
        let ins = raw["instructions"].as_object().unwrap();
        for key in ["UIMNMX_UP_UP_UR_UR_UR_UP_UP", "UIMNMX_UP_UP_UR_UR_II_UP_UP"] {
            let mgs = ins[key]["mod_groups"].as_object().unwrap();
            for mg in ["", "U32", "U64", "S64"] {
                assert!(mgs.contains_key(mg), "{arch} {key} missing group {mg:?}");
                assert!(mgs[mg]["_src"].is_string(), "{arch} {key}[{mg}] missing _src");
            }
        }
        if arch == "sm121a" {
            let aliases = raw["_meta"]["key_aliases"].as_object().unwrap();
            assert_eq!(
                aliases["UIMNMX.U64_UP_UP_UR_UR_II_UP_UP"],
                "UIMNMX_UP_UP_UR_UR_II_UP_UP"
            );
            assert!(!ins.contains_key("UIMNMX.U64_UP_UP_UR_UR_II_UP_UP"));
        }
    }
}
