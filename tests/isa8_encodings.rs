//! Commit 1 (`A111`) red-first tests for `isa8` table sync, codec support, and legality:
//! - `LDTM.STAT` (`0x5ee`, `sm103a` only; illegal on `sm100a`)
//! - `.A_KEEP@84` / `.A_REUSE@86` token-1 operand modifiers across `UTC*MMA`
//! - `FFMA2_R_R_UR_R` (`0xc49`), `FMUL2_R_R_FI` (`0x84a`), `FFMA2_R_R_FI_R` (`0x849`)
//! - `QFMA4` (`0x27b`) / `QMUL4` (`0x27c`) / `QADD4` (`0x27d`) legal lattice + retired trap-715 `E2M1x4`
//! - `E3M4` `F2FP` (`0x23e` + `sm103a`-only `.RS`, `0x63e`) & `S2_6` `F2FP` (`0x23e` inverted SAT + `0x63e`)
//! - `UP2UR` (`0x883`/`0xc83`), `ATOMG_P_R_ARURI64_R` (`0x9a8`), `0x908 MUFU.RSQ -QNAN`
//! - `sm_103a` `FFMA2 .reuse @ Y=0` legality advisory

use cubit::{
    decoder::DecodeIndex,
    dep_stall::DepLatTable,
    encoder::encode_instruction,
    legality,
    printer::{to_sass, to_sass_lossless},
    table::IsaTable,
};
use std::path::Path;

const NOSCHED: u128 = (1u128 << 96) - 1;

fn load(arch: &str) -> (IsaTable, DecodeIndex) {
    let t = IsaTable::load(Path::new(&format!("tables/{arch}.json"))).unwrap();
    let idx = DecodeIndex::build(&t);
    (t, idx)
}

fn check_witness(t: &IsaTable, idx: &DecodeIndex, word: u128, want_text: &str, label: &str) {
    let d = idx
        .decode(word, 0, t)
        .unwrap_or_else(|e| panic!("{label} decode 0x{word:032x} failed: {e}"));
    let disp = to_sass(&d);
    assert_eq!(disp, want_text, "{label} display mismatch for 0x{word:032x}");
    let lossless = to_sass_lossless(&d);
    let ctrl = cubit::scheduling::format_control_code(
        &cubit::scheduling::decode_sched_upper32((word >> 96) as u32),
    );
    let src = format!("[{ctrl}] {lossless} ;");
    let parsed = cubit::parse_cuasm_line(&src, 0)
        .unwrap_or_else(|e| panic!("{label} parse `{src}` failed: {e}"));
    let reenc = encode_instruction(&parsed, t)
        .unwrap_or_else(|e| panic!("{label} encode `{src}` failed: {e}"));
    assert_eq!(reenc & NOSCHED, word & NOSCHED, "{label} payload drift for `{lossless}`");
    assert_eq!(reenc, word, "{label} 128-bit roundtrip drift for `{lossless}`");
}

#[test]
fn ldtm_stat_0x5ee_sm103a_only() {
    let (t103, i103) = load("sm103a");
    let (t100, i100) = load("sm100a");
    for (w, txt) in [
        (0x001fe200082c000600000004002475ee_u128, "LDTM.STAT.x32.MAXABS.F32 R0, R36, tmem[UR4]"),
        (0x000e2400082c000e00000004030475ee_u128, "LDTM.STAT.x32.MINABS.F32 R3, R4, tmem[UR4]"),
        (0x000e62000824000600001004022475ee_u128, "LDTM.STAT.x16.MAXABS.F32 R2, R36, tmem[UR4+0x10]"),
        (0x000fe2000890000600000004403475ee_u128, "LDTM.STAT.16dp32bit_t0_t15.x4.MAXABS.F32 R64, R52, tmem[UR4]"),
        (0x000f62000892000600000004403475ee_u128, "LDTM.STAT.16dp32bit_t16_t31.x4.MAXABS.F32 R64, R52, tmem[UR4]"),
        (0x000e22000814001600000004021475ee_u128, "LDTM.STAT.x4.MAXABS.F32.NAN R2, R20, tmem[UR4]"),
        (0x000e22000814001e00000004050c75ee_u128, "LDTM.STAT.x4.MINABS.F32.NAN R5, R12, tmem[UR4]"),
    ] {
        check_witness(&t103, &i103, w, txt, "sm103a LDTM.STAT");
        assert!(i100.decode(w, 0, &t100).is_err(), "sm100a must reject LDTM.STAT MAXABS/MINABS 0x{w:032x}");
    }
}

#[test]
fn utc_mma_acollector_a_keep_and_a_reuse_token1_roundtrip() {
    for arch in ["sm103a", "sm100a"] {
        let (t, idx) = load(arch);
        for (w, txt) in [
            (0x0011d8000810000600ff040a080075ea_u128, "UTCHMMA gdesc[UR8].A_KEEP, gdesc[UR10], tmem[UR6], tmem[UR4], idesc[UR5], UP0"),
            (0x0011d8000850000600ff040a080075ea_u128, "UTCHMMA gdesc[UR8].A_REUSE.A_KEEP, gdesc[UR10], tmem[UR6], tmem[UR4], idesc[UR5], UP0"),
            (0x0011d8000840000600ff040a080075ea_u128, "UTCHMMA gdesc[UR8].A_REUSE, gdesc[UR10], tmem[UR6], tmem[UR4], idesc[UR5], UP0"),
            (0x0011d8000810000600ff040a070079ea_u128, "UTCHMMA tmem[UR7].A_KEEP, gdesc[UR10], tmem[UR6], tmem[UR4], idesc[UR5], UP0"),
            (0x0011d8000830000c00ff04100e0075ea_u128, "UTCHMMA.2CTA gdesc[UR14].A_KEEP, gdesc[UR16], tmem[UR12], tmem[UR4], idesc[UR5], UP0"),
            (0x0011d8000870000c00ff04100e0075ea_u128, "UTCHMMA.2CTA gdesc[UR14].A_REUSE.A_KEEP, gdesc[UR16], tmem[UR12], tmem[UR4], idesc[UR5], UP0"),
            (0x0011d80008100306000c040a08007dea_u128, "UTCQMMA gdesc[UR8].A_KEEP, gdesc[UR10], tmem[UR6], tmem[UR4], idesc[UR5], tmem[UR12], UP0"),
            (0x0011d80008500306000c040a08007dea_u128, "UTCQMMA gdesc[UR8].A_REUSE.A_KEEP, gdesc[UR10], tmem[UR6], tmem[UR4], idesc[UR5], tmem[UR12], UP0"),
            (0x0001f2000830030c000a04100e007dea_u128, "UTCQMMA.2CTA gdesc[UR14].A_KEEP, gdesc[UR16], tmem[UR12], tmem[UR4], idesc[UR5], tmem[UR10], UP0"),
            (0x0011d80008100006c00c040a080075ea_u128, "UTCOMMA gdesc[UR8].A_KEEP, gdesc[UR10], tmem[UR6], tmem[UR4], idesc[UR5], tmem[UR12], UP0"),
            (0x0001f2000830000cc00a04100e0075ea_u128, "UTCOMMA.2CTA gdesc[UR14].A_KEEP, gdesc[UR16], tmem[UR12], tmem[UR4], idesc[UR5], tmem[UR10], UP0"),
        ] {
            check_witness(&t, &idx, w, txt, arch);
        }
    }
}

#[test]
fn ffma2_r_r_ur_r_fmul2_r_r_fi_and_ffma2_r_r_fi_r_roundtrip() {
    for arch in ["sm103a", "sm100a"] {
        let (t, idx) = load(arch);
        for (w, txt) in [
            (0x004fe4000900000e0000000c04047c49_u128, "FFMA2 R4, R4.F32x2.HI_LO, UR12.F32, R14.F32x2.HI_LO"),
            (0x004fc800090000040000000602087c49_u128, "FFMA2 R8, R2.F32x2.HI_LO, UR6.F32, R4.F32x2.HI_LO"),
            (0x004fe40001000000438000000414784a_u128, "FMUL2 R20, R4.F32x2.HI_LO, 256"),
            (0x000fe200010000003b8000001814784a_u128, "FMUL2 R20, R24.F32x2.HI_LO, 0.00390625"),
            (0x048fe4000100000043800000020a784a_u128, "FMUL2 R10, R2.reuse.F32x2.HI_LO, 256"),
            (0x040fe4000100c0003b800000020c784a_u128, "FMUL2.RZ R12, R2.reuse.F32x2.HI_LO, 0.00390625"),
            (0x000fe400010000044380000002087849_u128, "FFMA2 R8, R2.F32x2.HI_LO, 256, R4.F32x2.HI_LO"),
        ] {
            check_witness(&t, &idx, w, txt, arch);
        }
    }
}

#[test]
fn qfma4_qmul4_qadd4_legal_lattice_and_trap715_retired() {
    for arch in ["sm103a", "sm100a"] {
        let (t, idx) = load(arch);
        for (w, txt) in [
            (0x000fe2000501200c000000040b16727b_u128, "QFMA4.E4M3x4.E4M3x4.E4M3x4.SATFINITE R22, R11.B3210, R4.B3210, R12.B3210"),
            (0x000fe2000101200c000000040b16727b_u128, "QFMA4.E4M3x4.E4M3x4.E4M3x4 R22, R11.B3210, R4.B3210, R12.B3210"),
            (0x000fe2000400000c000000040b16727b_u128, "QFMA4.E5M2x4.E5M2x4.E5M2x4.SATFINITE R22, R11.B3210, R4.B3210, R12.B3210"),
            (0x000fe20005012000000000040b16727c_u128, "QMUL4.E4M3x4.E4M3x4.E4M3x4.SATFINITE R22, R11.B3210, R4.B3210"),
            (0x000fe2000500200c000000000b16727d_u128, "QADD4.E4M3x4.E4M3x4.SATFINITE R22, R11.B3210, R12.B3210"),
        ] {
            check_witness(&t, &idx, w, txt, arch);
        }
        // Retired trap-715 E2M1x4 (code 5) and E0M3x4 (code 6) MUST fail closed!
        for trap_w in [
            0x000fe2000501a000000000040b16727c_u128, // QMUL4.E4M3x4.E2M1x4.E4M3x4.SATFINITE
            0x000fe2000500a00c000000000b16727d_u128, // QADD4.E4M3x4.E2M1x4.SATFINITE
            0x000fe2000501c00c000000040b16727b_u128, // QFMA4 with E0M3x4 (code 6)
        ] {
            assert!(idx.decode(trap_w, 0, &t).is_err(), "{arch} trap-715 word 0x{trap_w:032x} must fail closed");
        }
    }
}

#[test]
fn f2fp_e3m4_and_s2_6_and_up2ur_and_atomg_and_mufu_qnan() {
    // E3M4 F2FP on sm103a (incl. .RS) & sm100a (non-.RS)
    let (t103, i103) = load("sm103a");
    let (t100, i100) = load("sm100a");
    check_witness(&t103, &i103, 0x000fe20004a0600a000000080908723e_u128, "F2FP.SATFINITE.E3M4.F32.PACK_AB_MERGE_C R8, R9, R8, R10", "sm103a E3M4 pack");
    check_witness(&t103, &i103, 0x000fe20004a2600a000000080908723e_u128, "F2FP.SATFINITE.E3M4.F32.PACK_AB_MERGE_C.RS R8, R9, R8, R10", "sm103a E3M4 pack .RS");
    check_witness(&t103, &i103, 0x000fe2000208100500000002020b763e_u128, "F2FP.BF16.E3M4.UNPACK_B R11, R2, R5.B0", "sm103a E3M4 0x63e");
    assert!(i100.decode(0x000fe20004a2600a000000080908723e_u128, 0, &t100).is_err(), "sm100a must reject sm103a-only E3M4 .RS");

    // Cross-arch S2_6 F2FP, UP2UR (0x883 & 0xc83), and ATOMG_P_R_ARURI64_R (0x9a8) across all 4 targets
    for arch in ["sm120", "sm121a", "sm103a", "sm100a"] {
        let (t, idx) = load(arch);
        check_witness(&t, &idx, 0x000fe20004a0500a000000080908723e_u128, "F2FP.SATFINITE.S2_6.F32.PACK_AB_MERGE_C R8, R9, R8, R10", arch);
        check_witness(&t, &idx, 0x000fe20004a0700a000000080908723e_u128, "F2FP.S2_6.F32.PACK_AB_MERGE_C R8, R9, R8, R10", arch);
        check_witness(&t, &idx, 0x000fe2000208140500000002020b763e_u128, "F2FP.BF16.S2_6.UNPACK_B R11, R2, R5.B0", arch);
        check_witness(&t, &idx, 0x000fe20004a8320500000002ff0b723e_u128, "F2FP.S2_6.BF16.UNPACK_B_MERGE_C R11, R2, R5", arch);
        check_witness(&t, &idx, 0x000fe2000800000000000001ff0c7883_u128, "UP2UR UR12, UPR, URZ, 0x1", arch);
        check_witness(&t, &idx, 0x000fe2000800000000000001ff0c7c83_u128, "UP2UR UR12, UPR, URZ, UR1", arch);
        check_witness(&t, &idx, 0x002368000c1ee1268000000304ff79a8_u128, "ATOMG.E.EXCH.STRONG.GPU PT, RZ, [R4.64+UR38], R3", arch);
        check_witness(&t, &idx, 0x00000000081ee10480000006020479a8_u128, "ATOMG.E.ADD.STRONG.GPU PT, R4, [R2.64+UR4], R6", arch);
    }

    // 0x908 MUFU.RSQ R4, -QNAN: lossless print `0xffc00000F` roundtrips 100% bit-exact (0 __raw__!)
    let (t120, i120) = load("sm120");
    let w_qnan: u128 = 0x000e220000001400ffc0000000047908;
    check_witness(&t120, &i120, w_qnan, "MUFU.RSQ R4, -QNAN", "sm120 0x908 -QNAN");

    // Verify sm_103a FFMA2 .reuse @ Y=0 legality highlight in legality::report JSON
    let dep103 = DepLatTable::from_spec("sm103a", 103).unwrap();
    let src = "\
.entry ffma2_y0_reuse
    .reg R0-R15
    .param u64 io
    [B------:R-:W-:-:S02] FFMA2 R4, R6.reuse.F32x2.HI_LO, R8.F32x2.HI_LO, R4.F32x2.HI_LO ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
";
    let insns = cubit::sass_file::parse_sass_file_str_strict(src).unwrap().kernels[0].instructions.clone();
    let rep = legality::report("ffma2_y0_reuse", &insns, Some(&t103), &dep103);
    assert_eq!(
        rep["ffma2_reuse_without_yield"].as_array().map(|a| a.len()),
        Some(1),
        "sm_103a legality::report must surface ffma2_reuse_without_yield advisory: {rep}"
    );
}
