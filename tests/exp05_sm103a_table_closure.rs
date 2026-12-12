//! Track 2A (`exp05_cubit_table_closure`) regression suite verifying all 7 surgical
//! `sm_103a` table/encoder closures, fail-closed negative controls (`__raw__` + `BUG-059` `IMNMX`),
//! and pre-built `DecodeIndex` reuse APIs in `cubit::vgpu_pipeline`.

use cubit::eiattr::KernelMeta;
use cubit::elf_builder::{build_cubin_for_arch, KernelEntry};
use cubit::encoder::encode_instruction;
use cubit::parser::parse_sass;
use cubit::printer::to_sass_lossless;
use cubit::scheduling::{decode_sched_upper32, format_control_code};
use cubit::table::IsaTable;
use cubit::vgpu_pipeline::{
    decode_cubin_kernels_only_with_index, decode_cubin_kernels_with_index,
    decode_cubin_kernels_with_index_and_config, PipelineConfig, SfiError,
    SFI_REJECTED_UNSUPPORTED_OP,
};
use std::path::Path;
use std::sync::OnceLock;

fn t103a() -> &'static IsaTable {
    static TABLE: OnceLock<IsaTable> = OnceLock::new();
    TABLE.get_or_init(|| IsaTable::load(Path::new("tables/sm103a.json")).unwrap())
}

fn roundtrip_exact(word: u128, expected_vendor: &str) {
    let t = t103a();
    let idx = t.decode_index();
    let decoded = idx
        .decode(word, 0, t)
        .unwrap_or_else(|e| panic!("decode failed for 0x{word:032x} ({expected_vendor}): {e}"));
    let sass = to_sass_lossless(&decoded);
    assert_eq!(sass, expected_vendor, "print drift for 0x{word:032x}");
    let ctrl = decode_sched_upper32((word >> 96) as u32);
    let mut parsed = parse_sass(&sass, 0)
        .unwrap_or_else(|e| panic!("parse failed for `{sass}` (0x{word:032x}): {e}"));
    parsed.ctrl = ctrl;
    parsed.hand_sched = true;
    let reenc = encode_instruction(&parsed, t)
        .unwrap_or_else(|e| panic!("encode failed for `{sass}` (0x{word:032x}): {e}"));
    assert_eq!(
        reenc, word,
        "128-bit roundtrip mismatch for `{sass}` (xor=0x{:032x})",
        reenc ^ word
    );
}

#[test]
fn gap1_bug088_unscaled_lds_sts_128_roundtrip_and_guards_preserved() {
    // Valid B300 unscaled 4-aligned quads >= R44 from real FLA cubins:
    roundtrip_exact(
        0x000fe80008000c0900a0002c35007988,
        "STS.128 [R53+UR9+0xa000], R44",
    );
    roundtrip_exact(
        0x000fe80008000c0900a0003c35007988,
        "STS.128 [R53+UR9+0xa000], R60",
    );
    roundtrip_exact(
        0x000f680008000c0000f18010153c7984,
        "LDS.128 R60, [R21+UR16+0xf180]",
    );
    roundtrip_exact(
        0x0003e40000000c0001a0002c1c007388,
        "STS.128 [R28+0x1a000], R44",
    );

    // Real BUG-088 protections stay enforced:
    let t = t103a();
    for bad in [
        "LDCU.64 UR5, c[0x0][0x358] ;",
        "LDC.64 R53, c[0x0][0x380] ;",
        "LDS.64 R5, [R8] ;",
        "STS.64 [R8], R5 ;",
        "LDS.128 R45, [R8] ;",
        "STS.128 [R8], R46 ;",
        "LDS.128 R252, [R8] ;",
        "STS.128 [R5.X16+0x10], R204 ;",
    ] {
        let p = parse_sass(bad, 0).unwrap();
        let err = encode_instruction(&p, t).expect_err(bad);
        assert!(err.to_string().contains("BUG-088"), "{bad}: {err}");
    }
}

#[test]
fn gap2_usgxt_u32_and_sgxt_signed_roundtrip() {
    roundtrip_exact(
        0x000fe400080000000000000f1212789a,
        "USGXT.U32 UR18, UR18, 0xf",
    );
    roundtrip_exact(
        0x000fe400080000000000000f0410789a,
        "USGXT.U32 UR16, UR4, 0xf",
    );
    roundtrip_exact(0x000fe40000000200000000012424781a, "SGXT R36, R36, 0x1");
    roundtrip_exact(0x000fc40000000200000000010705781a, "SGXT R5, R7, 0x1");
}

#[test]
fn gap3_dual_fp32_ffma2_fmul2_fadd2_roundtrip() {
    // 0x0c49 FFMA2_R_R_UR_R (paired HI_LO + UR.F32 + neg Rc)
    roundtrip_exact(
        0x000fe2000800000e00000008160e7c49,
        "FFMA2 R14, R22.F32x2.HI_LO, UR8.F32x2.HI_LO, R14.F32x2.HI_LO",
    );
    roundtrip_exact(
        0x000fe4000900003e0000000dd8d87c49,
        "FFMA2 R216, R216.F32x2.HI_LO, UR13.F32, R62.F32x2.HI_LO",
    );
    roundtrip_exact(
        0x000fc600090008040000004124047c49,
        "FFMA2 R4, R36.F32x2.HI_LO, UR65.F32, -R4.F32x2.HI_LO",
    );
    // 0x0849 FFMA2_R_R_FI_R (int-looking & decimal f32 immediates + reuse)
    roundtrip_exact(
        0x100fe4000120083e4440000014147849,
        "FFMA2 R20, R20.F32x2.HI_LO, 768, -R62.reuse.F32",
    );
    roundtrip_exact(
        0x000fca00010000103a83126f26107849,
        "FFMA2 R16, R38.F32x2.HI_LO, 0.0010000000474974513054, R16.F32x2.HI_LO",
    );
    // 0x0449 FFMA2_R_R_R_FI
    roundtrip_exact(
        0x000fe200002001023f80000002207449,
        "FFMA2 R32, -R2.F32x2.HI_LO, R2.F32x2.HI_LO, 1",
    );
    // 0x0249 FFMA2_R_R_R_R with LO_HI on tok 3
    roundtrip_exact(
        0x000fe400008000160000001804167249,
        "FFMA2 R22, R4.F32x2.HI_LO, R24.F32x2.LO_HI, R22.F32x2.HI_LO",
    );
    roundtrip_exact(
        0x040fe4000084001e0000001a0b1c7249,
        "FFMA2 R28, R11.reuse.F32, R26.F32x2.LO_HI, R30.F32x2.HI_LO",
    );
    // 0x084a FMUL2_R_R_FI
    roundtrip_exact(
        0x000fe400010000003fb8aa3b1010784a,
        "FMUL2 R16, R16.F32x2.HI_LO, 1.4426950216293334961",
    );
    // 0x044b FADD2_R_R_FI
    roundtrip_exact(
        0x000fc400002000003f8000000202744b,
        "FADD2 R2, R2.F32x2.HI_LO, 1",
    );
    roundtrip_exact(
        0x000fe400002400003f8000000b1a744b,
        "FADD2 R26, R11.F32, 1",
    );
    roundtrip_exact(
        0x040fe20000200000cb40007f120e744b,
        "FADD2 R14, R18.reuse.F32x2.HI_LO, -12583039",
    );
}

#[test]
fn gap4_syncs_cctl_iv_roundtrip() {
    roundtrip_exact(
        0x000e62000800000900e01000ff0029b1,
        "@P2 SYNCS.CCTL.IV [UR9+0xe010]",
    );
    roundtrip_exact(
        0x000ee4000800000600000000ff0049b1,
        "@P4 SYNCS.CCTL.IV [UR6]",
    );
}

#[test]
fn gap5_bug080_guarded_atoms_and_atomg_roundtrip() {
    roundtrip_exact(
        0x0007e8000a80000600001402ffff098c,
        "@P0 ATOMS.AND RZ, [UR6+0x14], R2",
    );
    roundtrip_exact(
        0x008ea200081ef1088000000b080b19a8,
        "@P1 ATOMG.E.ADD.STRONG.GPU PT, R11, desc[UR8][R8.64], R11",
    );
    roundtrip_exact(
        0x000564000b1ef1088000000502ff09a8,
        "@P0 ATOMG.E.OR.STRONG.GPU PT, RZ, desc[UR8][R2.64], R5",
    );
}

#[test]
fn gap6_ldgsts_negated_trailing_predicate_roundtrip() {
    roundtrip_exact(
        0x0005e2000d9a101211a00000043bcfae,
        "@!P4 LDGSTS.E [R59+0x11a00], desc[UR18][R4.64], !P3",
    );
    roundtrip_exact(
        0x0007e2000f1a140a00400040b8037fae,
        "LDGSTS.E.64 [R3+0x400], desc[UR10][R184.64+0x40], !P6",
    );
    roundtrip_exact(
        0x0003e2000f9a101804800000263f7fae,
        "LDGSTS.E [R63+0x4800], desc[UR24][R38.64], !PT",
    );
}

#[test]
fn gap7_ldg_el_u16_utchmma_ur66_shf_u64_reuse_roundtrip() {
    roundtrip_exact(
        0x000ea8000c2e1500000000040e0e7981,
        "LDG.E.EL.U16 R14, desc[UR4][R14.64]",
    );
    roundtrip_exact(
        0x000f28000c2e15000189000410107981,
        "LDG.E.EL.U16 R16, desc[UR4][R16.64+0x18900]",
    );
    roundtrip_exact(
        0x0003e2000f80004200ff26100a0075ea,
        "UTCHMMA gdesc[UR10], gdesc[UR16], tmem[UR66], tmem[UR38], idesc[UR39], !UPT",
    );
    roundtrip_exact(
        0x0c0fe400000102ff0000000009057219,
        "SHF.L.U64.HI R5, R9.reuse, R0.reuse, RZ",
    );
}

#[test]
fn vgpu_pipeline_index_reuse_and_fail_closed_negative_controls() {
    let t = t103a();
    let idx = t.decode_index();
    let cfg = PipelineConfig::sm103a_default();

    const EXIT: u128 = 0x000fea00_03800000_00000000_0000794d;
    let valid_words = [
        0x000fe400080000000000000f1212789au128, // USGXT.U32
        0x000fe40000000200000000012424781au128, // SGXT
        0x000e62000800000900e01000ff0029b1u128, // SYNCS.CCTL.IV
        0x100fe4000120083e4440000014147849u128, // FFMA2 R,R,768,-R.reuse.F32
        0x0005e2000d9a101211a00000043bcfaeu128, // LDGSTS.E ..., !P3
        0x0003e2000f80004200ff26100a0075eau128, // UTCHMMA tmem[UR66]
        0x0c0fe400000102ff0000000009057219u128, // SHF.L.U64.HI
        EXIT,
    ];
    let make_cubin = |words: &[u128]| -> Vec<u8> {
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        build_cubin_for_arch(
            &[KernelEntry {
                name: "exp05_probe".into(),
                code,
                meta: KernelMeta {
                    name: "exp05_probe".into(),
                    regcount: 64,
                    exit_offsets: vec![((words.len() - 1) * 16) as u32],
                    ..Default::default()
                },
                mercury_stub: None,
                opcodes: None,
            }],
            t.ef_flags,
        )
        .unwrap()
    };

    let valid_cubin = make_cubin(&valid_words);
    let dec_only = decode_cubin_kernels_only_with_index(&valid_cubin, t, &idx).unwrap();
    assert_eq!(dec_only.len(), 1);
    assert!(!dec_only[0].roundtrip_verified);
    assert_eq!(dec_only[0].strict_exact_words, 0);
    assert_eq!(dec_only[0].total_words, valid_words.len());
    assert!(dec_only[0].raw_words.is_empty());
    assert!(matches!(
        dec_only[0].enforce_fail_closed(&cfg),
        Err(SfiError::RejectedUnsupportedOp { .. })
    ));

    let dec_rt = decode_cubin_kernels_with_index(&valid_cubin, t, &idx).unwrap();
    assert!(dec_rt[0].roundtrip_verified);
    assert_eq!(dec_rt[0].strict_exact_words, valid_words.len());
    assert!(dec_rt[0].raw_words.is_empty());
    assert!(dec_rt[0].rsd_words.is_empty());
    assert!(dec_rt[0].enforce_fail_closed(&cfg).is_ok());
    assert_eq!(
        format_control_code(&dec_only[0].insns[0].ctrl),
        format_control_code(&dec_rt[0].insns[0].ctrl)
    );

    // Negative control 1: synthetic `__raw__` (`0x0fff`) MUST fail closed!
    let raw_cubin = make_cubin(&[0xdeadbeef_cafebabe_01234567_89abffffu128, EXIT]);
    let err_raw = decode_cubin_kernels_with_index_and_config(&raw_cubin, t, &idx, &cfg)
        .expect_err("synthetic __raw__ must fail closed");
    assert!(
        matches!(err_raw, SfiError::RejectedUnsupportedOp { .. })
            && err_raw.to_string().contains(SFI_REJECTED_UNSUPPORTED_OP),
        "unexpected raw error: {err_raw}"
    );

    // Negative control 2: silicon-illegal `IMNMX` (`BUG-059`) MUST fail closed!
    let imnmx_cubin = make_cubin(&[0x020fec00_03800200_0003ffff_dada7817u128, EXIT]);
    let err_imnmx = decode_cubin_kernels_with_index_and_config(&imnmx_cubin, t, &idx, &cfg)
        .expect_err("silicon-illegal IMNMX must fail closed");
    assert!(
        matches!(err_imnmx, SfiError::RejectedUnsupportedOp { .. })
            && err_imnmx.to_string().contains("BUG-059"),
        "unexpected IMNMX error: {err_imnmx}"
    );
}
