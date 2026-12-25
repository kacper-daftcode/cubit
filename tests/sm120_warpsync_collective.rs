//! SM120 WARPSYNC.COLLECTIVE 56-bit signed PC-relative target law (`0x348` / `0x948`)
//! and `_meta.group_aliases` retirement of the final 7 unmeasured SM120 T1 rows (`7 -> 0`).
//!
//! Verified against nvdisasm 13.1.80 (`-b SM120`):
//! - Target formula: `target = pc + 0x10 + (sext56((word[81:34] << 8) | word[23:16]) << 2)`
//! - Optional predicate `[!]Pn` at `[89:87]` / `inv@90` (`[90:87] == 7` elided -> `WARPSYNC_R_II` / `WARPSYNC_II`;
//!   all other 15 values -> `WARPSYNC_P_R_II` / `WARPSYNC_P_II`)
//! - Text-inert bits `[33:32]`, `[84:82]` and illegal bits `85`, `91` fail closed.
//! - The 6 mixed-key harvest rows retire via `_meta.group_aliases`, and `WARPSYNC.COLLECTIVE_R_II`
//!   retires via `_meta.key_aliases`, bringing `sm120.json` `rows_without_src` to 0.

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

fn roundtrip(t: &IsaTable, idx: &DecodeIndex, word: u128, addr: u32, want: &str) {
    let d = idx
        .decode(word, addr, t)
        .unwrap_or_else(|e| panic!("0x{word:032x} @0x{addr:x} ({want}): decode failed: {e}"));
    let got = cubit::printer::to_sass_lossless(&d);
    assert_eq!(got, want, "0x{word:032x} @0x{addr:x}: render drift");
    let ctrl = cubit::scheduling::format_control_code(
        &cubit::scheduling::decode_sched_upper32((word >> 96) as u32),
    );
    let src = format!("[{ctrl}] {want} ;");
    let parsed = cubit::parse_cuasm_line(&src, addr)
        .unwrap_or_else(|e| panic!("parse {src:?}: {e}"));
    let enc = encode_instruction(&parsed, t)
        .unwrap_or_else(|e| panic!("encode {src:?}: {e}"));
    assert_eq!(enc & NOSCHED, word & NOSCHED, "{want} @0x{addr:x}: bit drift");
    assert_eq!(enc, word, "{want} @0x{addr:x}: 128-bit roundtrip drift");
}

#[test]
fn sm120_t1_has_zero_unmeasured_rows_and_group_aliases_valid() {
    let raw: Value = serde_json::from_slice(
        &cubit::table::read_table_bytes(Path::new("tables/sm120.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        raw["_meta"]["provenance"]["rows_without_src"], 0,
        "sm120.json must have 0 rows without _src (T1 closed)"
    );
    let ins = raw["instructions"].as_object().unwrap();
    for (k, entry) in ins {
        let key_src = entry.get("_src").and_then(Value::as_str);
        for (mg, row) in entry["mod_groups"].as_object().unwrap() {
            let row_src = row.get("_src").and_then(Value::as_str).or(key_src);
            assert!(row_src.is_some(), "{k}::{mg} still lacks _src");
        }
    }

    // All 6 mixed-key rows retired via _meta.group_aliases.
    let ga = raw["_meta"]["group_aliases"]
        .as_object()
        .expect("_meta.group_aliases must exist on sm120.json");
    for (old_spec, target_spec) in [
        ("F2FP_R_R::BF16,F32,PACK_AB", "F2FP_R_R_UR::BF16,F32,PACK_AB"),
        ("F2FP_R_R::F16,F32,PACK_AB", "F2FP_R_R_R::F16,F32,PACK_AB"),
        ("FLO_R_UR::SH,U32", "FLO_R_R::SH,U32"),
        ("WARPSYNC::", "WARPSYNC_R::"),
        ("WARPSYNC::COLLECTIVE", "WARPSYNC_R_II::COLLECTIVE"),
        ("WARPSYNC_R::COLLECTIVE", "WARPSYNC_R_II::COLLECTIVE"),
    ] {
        assert_eq!(
            ga.get(old_spec).and_then(Value::as_str),
            Some(target_spec),
            "missing group alias {old_spec} -> {target_spec}"
        );
        let (ok, omg) = old_spec.split_once("::").unwrap();
        assert!(
            !ins[ok]["mod_groups"].as_object().unwrap().contains_key(omg),
            "{old_spec} must be retired from mod_groups"
        );
    }

    // Legacy WARPSYNC.COLLECTIVE_R_II / _P_R_II retired via _meta.key_aliases.
    let ka = raw["_meta"]["key_aliases"].as_object().unwrap();
    assert_eq!(ka["WARPSYNC.COLLECTIVE_R_II"], "WARPSYNC_R_II");
    assert_eq!(ka["WARPSYNC.COLLECTIVE_P_R_II"], "WARPSYNC_P_R_II");
    assert!(!ins.contains_key("WARPSYNC.COLLECTIVE_R_II"));
    assert!(!ins.contains_key("WARPSYNC.COLLECTIVE_P_R_II"));

    // Loaded IsaTable exposes the retired group aliases as encode_only entries.
    let (t, _idx) = load120();
    for (old_k, old_mg) in [
        ("F2FP_R_R", "BF16,F32,PACK_AB"),
        ("F2FP_R_R", "F16,F32,PACK_AB"),
        ("FLO_R_UR", "SH,U32"),
        ("WARPSYNC", ""),
        ("WARPSYNC", "COLLECTIVE"),
        ("WARPSYNC_R", "COLLECTIVE"),
    ] {
        let g = &t.entries[old_k].mod_groups[old_mg];
        assert!(g.encode_only, "group alias {old_k}::{old_mg} must be encode_only");
    }
}

#[test]
fn warpsync_collective_s56_targets_and_predicates_roundtrip() {
    let (t, idx) = load120();
    let all_hi48: u128 = ((1u128 << 48) - 1) << 34;

    // 1. 56-bit target probe word from sm120_rows_control fixture (0x5a5a5a5a5a5a5a * 4 + 0x10)
    let w_50b = CTRL | 0x0000_0000_03c1_6969_6969_6968_205a_7348u128;
    roundtrip(&t, &idx, w_50b, 0, "WARPSYNC.COLLECTIVE R32, 0x169696969696978");

    // 2. 4-byte-aligned positive target (+0x4 -> 0x14 at pc=0; +0x4 -> 0x114 at pc=0x100)
    let w_r_p4 = CTRL | 0x348 | (7 << 12) | (1 << 16) | (2 << 24) | (1 << 86) | (7 << 87);
    roundtrip(&t, &idx, w_r_p4, 0, "WARPSYNC.COLLECTIVE R2, 0x14");
    roundtrip(&t, &idx, w_r_p4, 0x100, "WARPSYNC.COLLECTIVE R2, 0x114");

    // 3. Negative target: all-1s [23:16] and [81:34] => rq = -1 => pc + 0x10 - 4 = 0xc
    let w_r_m4 = CTRL | 0x348 | (7 << 12) | (0xFF << 16) | (2 << 24) | all_hi48 | (1 << 86) | (7 << 87);
    roundtrip(&t, &idx, w_r_m4, 0, "WARPSYNC.COLLECTIVE R2, 0xc");

    // 4. Sign bit (bit 81 alone): rq = -2^55 => target = 0x10 - 2^57 = -0x1fffffffffffff0
    let w_r_min = CTRL | 0x348 | (7 << 12) | (2 << 24) | (1u128 << 81) | (1 << 86) | (7 << 87);
    roundtrip(&t, &idx, w_r_min, 0, "WARPSYNC.COLLECTIVE R2, -0x1fffffffffffff0");

    // 5. Predicate-bearing R form (P0 = [89:87]=0, !P2, !PT) and guard @P3
    let w_p0 = CTRL | 0x348 | (7 << 12) | (4 << 16) | (2 << 24) | (1 << 86);
    roundtrip(&t, &idx, w_p0, 0, "WARPSYNC.COLLECTIVE P0, R2, 0x20");

    let w_np2 = CTRL | 0x348 | (3 << 12) | (0xFF << 16) | (2 << 24) | all_hi48 | (1 << 86) | (2 << 87) | (1 << 90);
    roundtrip(&t, &idx, w_np2, 0, "@P3 WARPSYNC.COLLECTIVE !P2, R2, 0xc");

    let w_npt = CTRL | 0x348 | (7 << 12) | (1 << 16) | (2 << 24) | (1 << 86) | (7 << 87) | (1 << 90);
    roundtrip(&t, &idx, w_npt, 0, "WARPSYNC.COLLECTIVE !PT, R2, 0x14");

    // 6. .ALL form (0x948) with PT elided and with explicit predicates (P1, !PT)
    // Note: cubit prints canonical sorted modifiers `WARPSYNC.ALL.COLLECTIVE` (BUG-116 / mk66).
    let w_all_p4 = CTRL | 0x948 | (7 << 12) | (1 << 16) | (1 << 86) | (7 << 87);
    roundtrip(&t, &idx, w_all_p4, 0, "WARPSYNC.ALL.COLLECTIVE 0x14");

    let w_all_m4 = CTRL | 0x948 | (7 << 12) | (0xFF << 16) | all_hi48 | (1 << 86) | (7 << 87);
    roundtrip(&t, &idx, w_all_m4, 0, "WARPSYNC.ALL.COLLECTIVE 0xc");

    let w_all_p1 = CTRL | 0x948 | (7 << 12) | (1 << 16) | (1 << 86) | (1 << 87);
    roundtrip(&t, &idx, w_all_p1, 0, "WARPSYNC.ALL.COLLECTIVE P1, 0x14");

    let w_all_npt = CTRL | 0x948 | (7 << 12) | (0xFF << 16) | all_hi48 | (1 << 86) | (7 << 87) | (1 << 90);
    roundtrip(&t, &idx, w_all_npt, 0, "WARPSYNC.ALL.COLLECTIVE !PT, 0xc");
}

#[test]
fn warpsync_collective_fails_closed_on_inert_and_illegal_bits() {
    let (t, idx) = load120();
    let base_r = CTRL | 0x348 | (7 << 12) | (4 << 16) | (2 << 24) | (1 << 86) | (7 << 87);
    let base_all = CTRL | 0x948 | (7 << 12) | (4 << 16) | (1 << 86) | (7 << 87);

    // Text-inert bits [33:32], [84:82] and illegal bits 85, 91 must fail closed.
    for bit in [32u32, 33, 82, 83, 84, 85, 91] {
        assert!(
            idx.decode(base_r ^ (1u128 << bit), 0, &t).is_err(),
            "0x348 bit {bit} must fail closed"
        );
        assert!(
            idx.decode(base_all ^ (1u128 << bit), 0, &t).is_err(),
            "0x948 bit {bit} must fail closed"
        );
    }
    // Unused Ra [31:24] on 0x948 (.ALL) is text-inert and must fail closed.
    for bit in [24u32, 27, 31] {
        assert!(
            idx.decode(base_all ^ (1u128 << bit), 0, &t).is_err(),
            "0x948 unused Ra bit {bit} must fail closed"
        );
    }
}

#[test]
fn retired_six_mixed_key_canonical_words_still_decode_vendor_true() {
    let (t, idx) = load120();
    for (word, want) in [
        (CTRL | 0x0000_0000_0800_10ff_0000_0004_ff00_7c3eu128, "F2FP.BF16.F32.PACK_AB R0, RZ, UR4"),
        (CTRL | 0x0000_0000_0000_00ff_0000_0008_ff00_723eu128, "F2FP.F16.F32.PACK_AB R0, RZ, R8"),
        (CTRL | 0x0000_0000_000e_0400_0000_0040_0041_7300u128, "FLO.U32.SH R65, R64"),
        (CTRL | 0x0000_0000_0380_0000_0000_0000_0000_7348u128, "WARPSYNC R0"),
        (CTRL | 0x0000_0000_03c0_0000_0000_0000_0008_7348u128, "WARPSYNC.COLLECTIVE R0, 0x30"),
    ] {
        let d = idx.decode(word, 0, &t).unwrap_or_else(|e| panic!("0x{word:032x}: {e}"));
        assert_eq!(cubit::printer::to_sass_lossless(&d), want);
    }
}

#[test]
fn warpsync_collective_symbolic_label_disasm_and_relocation_plus_0x20() {
    use cubit::pipeline::{assemble_directive_to_bytes, disassemble_frozen_kernels, AsmOptions};

    let (t, idx) = load120();
    let src = "\
.entry ws_sym_test
    .reg R0-R95
    .regcount 96
    [B------:R-:W-:Y:S01] MOV R81, 0xffffffff ;
    [B------:R-:W-:-:S05] WARPSYNC.COLLECTIVE R81, L_target ;
    [B------:R-:W0:Y:S02] SHFL.IDX P5, R53, R66, R67, R80 ;
    [B0-----:R-:W-:-:S05] ENDCOLLECTIVE ;
L_target:  [B------:R-:W-:Y:S01] MOV R66, R57 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let opts = AsmOptions {
        template_bytes: None,
        eiattr_bytes: None,
        only_kernel: None,
        mercury_stub: None,
        allow_regcount_change: false,
        allow_stale_metadata: false,
        relocate_metadata: true,
        driver_abi: 13,
        verbose: false,
        output_label: None,
    };
    let assembled = assemble_directive_to_bytes(&t, src, &opts).unwrap();
    let frozen = &disassemble_frozen_kernels(&assembled.cubin_bytes, &t, &idx, None, false, false)
        .unwrap()[0]
        .1;
    assert!(frozen.contains("WARPSYNC.COLLECTIVE R81, L_40 ;"), "{frozen}");
    assert!(frozen.contains("L_40:  ["), "{frozen}");

    // Insert 2 prologue instructions (+0x20 B) and re-assemble
    let with_prologue = frozen.replacen(
        "    [B------:R-:W-:Y:S01] MOV R81, 0xffffffff ;",
        "    [B------:R-:W-:Y:S01] UMOV UR24, URZ ;\n    [B------:R-:W-:-:S13] UMOV UR25, 0x12f00000 ;\n    [B------:R-:W-:Y:S01] MOV R81, 0xffffffff ;",
        1,
    );
    let opts_reloc = AsmOptions {
        template_bytes: Some(&assembled.cubin_bytes),
        only_kernel: Some("ws_sym_test"),
        ..opts
    };
    let relocated = assemble_directive_to_bytes(&t, &with_prologue, &opts_reloc).unwrap();
    let frozen2 = &disassemble_frozen_kernels(&relocated.cubin_bytes, &t, &idx, None, false, false)
        .unwrap()[0]
        .1;
    assert!(frozen2.contains("WARPSYNC.COLLECTIVE R81, L_60 ;"), "{frozen2}");
    assert!(frozen2.contains("L_60:  ["), "{frozen2}");
}
