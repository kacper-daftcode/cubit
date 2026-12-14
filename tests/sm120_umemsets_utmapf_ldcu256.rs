//! Measured encodings for `UMEMSETS.64` (`0x3cb`), `UTMAPF` (`0x5b8`), and
//! `LDCU.256` (`0xdac`), verified against nvdisasm 13.1.80 across SM120 / SM121a /
//! SM103a / SM100a.
//!
//! - `UMEMSETS.64` (`0x3cb`, `b91=1`, all 4 arches): uniform guard `@UPn`,
//!   `[URa+imm24_s]` signed 24-bit offset at `[63:40]`, constant `URZ` (`0xff`)
//!   baked at `[39:32]` (all other values fail closed), `URc` at `[71:64]`.
//! - `UTMAPF` (`0x5b8`, `b91=1`, all 4 arches): `1D..5D` at `[81:79]`,
//!   `.GATHER4` at bit 84, optional `desc[URc]` at bit 76 + `[47:40]`; invalid
//!   dims `5..7` and `[83:82] != 0` fail closed.
//! - `LDCU.256` (`0xdac`, `b91=1`, SM120 & SM121a only; illegal on SM103 / SM100):
//!   `URd1@[79:72]`, `URd2@[23:16]`, `c[bank][URa+s17]` (`sub_ur1@[31:24]` +
//!   `cm17_off@[58:37]`), and split 8-bit immediate `imm@[35:32] | imm_shr4@[83:80]`.

use cubit::decoder::DecodeIndex;
use cubit::encoder::encode_instruction;
use cubit::table::IsaTable;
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
        .unwrap_or_else(|e| panic!("{arch} 0x{word:032x} ({want}): decode failed: {e}"));
    let got = cubit::printer::to_sass_lossless(&d);
    assert_eq!(got, want, "{arch} 0x{word:032x}: render drift");
    let ctrl = cubit::scheduling::format_control_code(
        &cubit::scheduling::decode_sched_upper32((word >> 96) as u32),
    );
    let src = format!("[{ctrl}] {want} ;");
    let parsed = cubit::parse_cuasm_line(&src, 0)
        .unwrap_or_else(|e| panic!("{arch} parse {src:?}: {e}"));
    let enc = encode_instruction(&parsed, t)
        .unwrap_or_else(|e| panic!("{arch} encode {src:?}: {e}"));
    assert_eq!(enc & NOSCHED, word & NOSCHED, "{arch} {want}: payload bit drift");
    assert_eq!(enc, word, "{arch} {want}: 128-bit roundtrip drift");
}

#[test]
fn umemsets64_signed_offset_roundtrip_and_fail_closed_all_four_arches() {
    for arch in ["sm120", "sm121a", "sm103a", "sm100a"] {
        let (t, idx) = load(arch);
        let base = CTRL | 0x3cb | (7 << 12) | (4 << 24) | (0xff << 32) | (6 << 64) | (1 << 91);

        // Zero offset, positive offset, max positive, negative offset, min negative, URZ base/src, guarded
        roundtrip(&t, &idx, base, "UMEMSETS.64 [UR4], URZ, UR6", arch);
        roundtrip(&t, &idx, base | (0x10u128 << 40), "UMEMSETS.64 [UR4+0x10], URZ, UR6", arch);
        roundtrip(&t, &idx, base | (0x40_0000u128 << 40), "UMEMSETS.64 [UR4+0x400000], URZ, UR6", arch);
        roundtrip(&t, &idx, base | (0xff_fff0u128 << 40), "UMEMSETS.64 [UR4+-0x10], URZ, UR6", arch);
        roundtrip(&t, &idx, base | (0x80_0000u128 << 40), "UMEMSETS.64 [UR4+-0x800000], URZ, UR6", arch);
        let w_urz = CTRL | 0x3cb | (7 << 12) | (0xff << 24) | (0xff << 32) | (0xff << 64) | (1 << 91);
        roundtrip(&t, &idx, w_urz, "UMEMSETS.64 [URZ], URZ, URZ", arch);
        let w_guard = CTRL | 0x3cb | (10 << 12) | (8 << 24) | (0xff << 32) | (0x20u128 << 40) | (12 << 64) | (1 << 91);
        roundtrip(&t, &idx, w_guard, "@!UP2 UMEMSETS.64 [UR8+0x20], URZ, UR12", arch);

        // Non-URZ [39:32] (prints ???n in nvdisasm), b91=0 (illegal), and inert bits must fail closed.
        assert!(idx.decode(base ^ (1u128 << 32), 0, &t).is_err(), "{arch} non-URZ [39:32]");
        let bad_enc = cubit::parse_cuasm_line("[B------:R-:W-:Y:S01] UMEMSETS.64 [UR4], UR2, UR6 ;", 0).unwrap();
        assert!(encode_instruction(&bad_enc, &t).is_err(), "{arch} non-URZ operand 2 must refuse encode");
        assert!(idx.decode(base ^ (1u128 << 91), 0, &t).is_err(), "{arch} b91=0");
        for bit in [16u32, 23, 72, 75, 80, 92] {
            assert!(idx.decode(base ^ (1u128 << bit), 0, &t).is_err(), "{arch} inert bit {bit}");
        }
    }
}

#[test]
fn utmapf_all_dims_gather4_desc_roundtrip_and_fail_closed_all_four_arches() {
    for arch in ["sm120", "sm121a", "sm103a", "sm100a"] {
        let (t, idx) = load(arch);
        let base = CTRL | 0x5b8 | (7 << 12) | (4 << 24) | (6 << 32) | (1 << 91);

        for (d_bits, d_str) in [(0u128, "1D"), (1, "2D"), (2, "3D"), (3, "4D"), (4, "5D")] {
            for (g4_bit, g4_sfx) in [(0u128, ""), (1u128 << 84, ".GATHER4")] {
                let w = base | (d_bits << 79) | g4_bit;
                roundtrip(&t, &idx, w, &format!("UTMAPF.L2.{d_str}{g4_sfx} [UR6], [UR4]"), arch);

                let w_desc = w | (1u128 << 76) | (8u128 << 40);
                roundtrip(
                    &t,
                    &idx,
                    w_desc,
                    &format!("UTMAPF.L2.{d_str}{g4_sfx} [UR6], [UR4], desc[UR8]"),
                    arch,
                );
            }
        }

        // Guarded ptxas 13.3 SM120 witness shape
        let w_g = CTRL | 0x5b8 | (2 << 12) | (8 << 24) | (4 << 32) | (1u128 << 79) | (1 << 91);
        roundtrip(&t, &idx, w_g, "@UP2 UTMAPF.L2.2D [UR4], [UR8]", arch);

        // Fail closed: invalid dims 5..7, INVALID1/2 at [83:82], b91=0, inert bits
        for bad_d in [5u128, 6, 7] {
            assert!(idx.decode(base | (bad_d << 79), 0, &t).is_err(), "{arch} bad dims {bad_d}");
        }
        for bit in [82u32, 83, 91, 16, 48, 72, 75] {
            assert!(idx.decode(base ^ (1u128 << bit), 0, &t).is_err(), "{arch} bit {bit}");
        }
    }
}

#[test]
fn ldcu256_sm120_sm121a_roundtrip_and_sm10x_fail_closed() {
    let base = CTRL | 0xdac | (7 << 12) | (2 << 16) | (4 << 24) | (6 << 32) | (8 << 72) | (1 << 91);

    let cases = [
        (base, "LDCU.256 UR8, UR2, c[0x0][UR4], 0x6"),
        (base | (0x10u128 << 37) | (3u128 << 54) | (0xfu128 << 80), "LDCU.256 UR8, UR2, c[0x3][UR4+0x10], 0xf6"),
        ((base & !(0xfu128 << 32)) | (5 << 32) | (0x1ffe0u128 << 37) | (0xfu128 << 80), "LDCU.256 UR8, UR2, c[0x0][UR4+-0x20], 0xf5"),
        ((base & !(0xffu128 << 24)) | (0xffu128 << 24), "LDCU.256 UR8, UR2, c[0x0][URZ], 0x6"),
        (((base & !(0xffu128 << 24)) | (0xffu128 << 24)) | (0x10u128 << 37), "LDCU.256 UR8, UR2, c[0x0][0x10], 0x6"),
        ((base & !(0xfu128 << 12)) | (11u128 << 12), "@!UP3 LDCU.256 UR8, UR2, c[0x0][UR4], 0x6"),
    ];

    // SM120 (A111): decode & lossless print stay 100% intact for RE, while encode fails closed
    // because GB202GL traps CUDA_ERROR_ILLEGAL_INSTRUCTION (715) / Xid 13 on LDCU.256.
    {
        let (t, idx) = load("sm120");
        for (word, want) in cases {
            let d = idx.decode(word, 0, &t)
                .unwrap_or_else(|e| panic!("sm120 0x{word:032x} ({want}): decode failed: {e}"));
            assert_eq!(cubit::printer::to_sass_lossless(&d), want, "sm120 0x{word:032x}: render drift");
            let ctrl = cubit::scheduling::format_control_code(
                &cubit::scheduling::decode_sched_upper32((word >> 96) as u32),
            );
            let parsed = cubit::parse_cuasm_line(&format!("[{ctrl}] {want} ;"), 0).unwrap();
            let err = encode_instruction(&parsed, &t)
                .expect_err("sm120 LDCU.256 encode must fail closed (GB202GL trap 715 / Xid 13)");
            assert!(err.to_string().contains("715") && err.to_string().contains("Xid 13"), "{err}");
        }
        for bit in [36u32, 59, 64, 71, 84, 90, 91, 92] {
            assert!(idx.decode(base ^ (1u128 << bit), 0, &t).is_err(), "sm120 LDCU.256 bit {bit}");
        }
    }

    // SM121a: full decode + encode roundtrip stays intact.
    {
        let (t, idx) = load("sm121a");
        for (word, want) in cases {
            roundtrip(&t, &idx, word, want, "sm121a");
        }
        for bit in [36u32, 59, 64, 71, 84, 90, 91, 92] {
            assert!(idx.decode(base ^ (1u128 << bit), 0, &t).is_err(), "sm121a LDCU.256 bit {bit}");
        }
    }

    // SM103a and SM100a do not support LDCU.256 (illegal in nvdisasm -b SM103 / SM100).
    for arch in ["sm103a", "sm100a"] {
        let (t, idx) = load(arch);
        assert!(idx.decode(base, 0, &t).is_err(), "{arch} must not decode LDCU.256");
    }
}

#[test]
fn ldcu256_sm120_silicon_trap_caveat_is_recorded() {
    let raw = cubit::table::read_table_bytes(Path::new("tables/sm120.json")).unwrap();
    let val: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let note = val["_meta"]["provenance"]["sources"]["rows-ldcu256-2026-12-04"]["note"]
        .as_str()
        .expect("rows-ldcu256-2026-12-04 provenance note must exist in sm120.json");
    assert!(
        note.contains("CUDA_ERROR_ILLEGAL_INSTRUCTION (715)") && note.contains("Xid 13"),
        "SM120 LDCU.256 provenance note must document GB202GL trap (715 / Xid 13): {note}"
    );
    assert!(
        note.contains("GB202GL") && note.contains("LDCU.128 (0x77ac)"),
        "SM120 LDCU.256 provenance note must name GB202GL and LDCU.128 (0x77ac): {note}"
    );
}
