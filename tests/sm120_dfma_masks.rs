//! SM120 DFMA complete 5-opcode x 4-rounding-mode lattice (`0x22b`, `0x42b`, `0x82b`,
//! `0xc2b`, `0xe2b` x `""`/`RM`/`RP`/`RZ`), measured against nvdisasm 13.1.80 (`-b SM120`).
//!
//! Closes all 142 cuBLASLt SM120 DFMA mask misses (guard `[15:12]` missing on `RM`/`RP`/`FI`
//! and narrow `0x3e`/`0x7e` register masks clipping `R64`), adds `.RZ` (`[79:78]=3`) and
//! full per-operand `neg`/`abs` fields across all 20 rows, and fails closed on unmeasured bits.

use cubit::decoder::DecodeIndex;
use cubit::encoder::encode_instruction;
use cubit::table::IsaTable;
use serde_json::Value;
use std::path::Path;

const CTRL: u128 = 0x000f_e200u128 << 96;
const NOSCHED: u128 = (1u128 << 96) - 1;

fn load120() -> (IsaTable, DecodeIndex) {
    let t = IsaTable::load(Path::new("tables/sm120.json")).unwrap();
    let idx = DecodeIndex::build(&t);
    (t, idx)
}

fn roundtrip(t: &IsaTable, idx: &DecodeIndex, word: u128, want: &str) {
    let d = idx
        .decode(word, 0, t)
        .unwrap_or_else(|e| panic!("0x{word:032x} ({want}): decode failed: {e}"));
    let got = cubit::printer::to_sass_lossless(&d);
    assert_eq!(got, want, "0x{word:032x}: render drift");
    let ctrl = cubit::scheduling::format_control_code(
        &cubit::scheduling::decode_sched_upper32((word >> 96) as u32),
    );
    let src = format!("[{ctrl}] {want} ;");
    let parsed = cubit::parse_cuasm_line(&src, 0)
        .unwrap_or_else(|e| panic!("parse {src:?}: {e}"));
    let enc = encode_instruction(&parsed, t)
        .unwrap_or_else(|e| panic!("encode {src:?}: {e}"));
    assert_eq!(enc & NOSCHED, word & NOSCHED, "{want}: bit drift");
    assert_eq!(enc, word, "{want}: 128-bit roundtrip drift");
}

#[test]
fn dfma_all_20_rows_have_exact_guard_full_reg_and_sign_masks() {
    let raw: Value = serde_json::from_slice(
        &cubit::table::read_table_bytes(Path::new("tables/sm120.json")).unwrap(),
    )
    .unwrap();
    let ins = raw["instructions"].as_object().unwrap();

    for key in [
        "DFMA_R_R_R_R",
        "DFMA_R_R_R_FI",
        "DFMA_R_R_FI_R",
        "DFMA_R_R_UR_R",
        "DFMA_R_R_R_UR",
    ] {
        let mgs = ins[key]["mod_groups"].as_object().unwrap();
        for rm in ["", "RM", "RP", "RZ"] {
            let row = mgs
                .get(rm)
                .unwrap_or_else(|| panic!("{key} missing rounding group {rm:?}"));
            assert_eq!(
                row["_src"].as_str().or_else(|| ins[key]["_src"].as_str()),
                Some("rows-dfma-sm120-2026-12-04"),
                "{key}::{rm} must carry measured DFMA provenance"
            );
            let ab = u128::from_str_radix(row["and_base"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            let vm = u128::from_str_radix(row["variable_mask"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            // Full guard [15:12], Rd [23:16], Ra [31:24], Rc/Rb [71:64] must be open in variable_mask.
            let req = (0xFu128 << 12) | (0xFFu128 << 16) | (0xFFu128 << 24) | (0xFFu128 << 64);
            assert_eq!(vm & req, req, "{key}::{rm} missing guard or full 8-bit reg mask");
            assert_eq!(ab & vm, 0, "{key}::{rm} has baked bits under variable_mask");
            assert_eq!(ab >> 105, 0, "{key}::{rm} bakes control bits");
        }
    }
}

#[test]
fn dfma_all_five_opcodes_four_rounding_modes_and_high_regs_roundtrip() {
    let (t, idx) = load120();
    let f64_1: u128 = 0x3ff0_0000u128 << 32;

    for (rm_bits, sfx) in [(0u128, ""), (1, ".RM"), (2, ".RP"), (3, ".RZ")] {
        let rm = rm_bits << 78;
        // 0x22b R_R_R_R with R64/R66/R68/R70, @P2 guard, and neg/abs signs
        let w_rrrr = CTRL | 0x22b | (2 << 12) | (64 << 16) | (66 << 24) | (68 << 32) | (70 << 64)
            | (1 << 62) | (1 << 63) | (1 << 72) | (1 << 74) | rm;
        roundtrip(&t, &idx, w_rrrr, &format!("@P2 DFMA{sfx} R64, -R66, -|R68|, |R70|"));

        // 0x42b R_R_R_FI with guard @!P1 and signs
        let w_rrfi = CTRL | 0x42b | (9 << 12) | (64 << 16) | (66 << 24) | f64_1 | (68 << 64)
            | (1 << 73) | (1 << 75) | rm;
        roundtrip(&t, &idx, w_rrfi, &format!("@!P1 DFMA{sfx} R64, |R66|, -R68, 1"));

        // 0x82b R_R_FI_R with guard @P3 and signs
        let w_rfir = CTRL | 0x82b | (3 << 12) | (64 << 16) | (66 << 24) | f64_1 | (68 << 64)
            | (1 << 72) | (1 << 73) | (1 << 74) | (1 << 75) | rm;
        roundtrip(&t, &idx, w_rfir, &format!("@P3 DFMA{sfx} R64, -|R66|, 1, -|R68|"));

        // 0xc2b R_R_UR_R (b91=1) with UR62 and signs
        let w_rurr = CTRL | 0xc2b | (7 << 12) | (64 << 16) | (66 << 24) | (62 << 32) | (68 << 64)
            | (1 << 62) | (1 << 72) | (1 << 74) | rm | (1 << 91);
        roundtrip(&t, &idx, w_rurr, &format!("DFMA{sfx} R64, -R66, |UR62|, |R68|"));

        // 0xe2b R_R_R_UR (b91=1) with R64 and UR60 and guard @P0 ([15:12]=0)
        let w_rrur = CTRL | 0xe2b | (64 << 16) | (66 << 24) | (60 << 32) | (68 << 64)
            | (1 << 63) | (1 << 73) | (1 << 75) | rm | (1 << 91);
        roundtrip(&t, &idx, w_rrur, &format!("@P0 DFMA{sfx} R64, |R66|, -R68, -UR60"));
    }
}

#[test]
fn dfma_fails_closed_on_b91_polarity_and_unmeasured_bits() {
    let (t, idx) = load120();
    let w_22b = CTRL | 0x22b | (7 << 12) | (2 << 16) | (4 << 24) | (6 << 32) | (8 << 64);
    let w_e2b = CTRL | 0xe2b | (7 << 12) | (2 << 16) | (4 << 24) | (6 << 32) | (8 << 64) | (1 << 91);
    assert!(idx.decode(w_22b ^ (1u128 << 91), 0, &t).is_err(), "0x22b b91=1 must fail closed");
    assert!(idx.decode(w_e2b ^ (1u128 << 91), 0, &t).is_err(), "0xe2b b91=0 must fail closed");
    for bit in [40u32, 50, 76, 77, 80, 85, 92] {
        assert!(idx.decode(w_22b ^ (1u128 << bit), 0, &t).is_err(), "0x22b inert bit {bit}");
        assert!(idx.decode(w_e2b ^ (1u128 << bit), 0, &t).is_err(), "0xe2b inert bit {bit}");
    }
}
