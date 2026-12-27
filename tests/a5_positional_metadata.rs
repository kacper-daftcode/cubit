//! A5 (KNOWN_ISSUES, 2026-11-06): a template rebuild (`asm -T` / `--eiattr-from`) copies the
//! template's `.nv.info.<kernel>` records verbatim. Four of them are lists of byte offsets into
//! the kernel's code (`EXIT_INSTR_OFFSETS`, `COOP_GROUP_INSTR_OFFSETS`,
//! `INT_WARP_WIDE_INSTR_OFFSETS`, `MBARRIER_INSTR_OFFSETS` — measured on 759 census kernels; the
//! EXIT list is exactly the EXIT words of the code on every one of them), so an edit that moves
//! the listed instructions leaves the copied records naming other words. The rebuild now checks
//! the opcode at every listed offset against the template's and refuses a stale set by default
//! (`RebuildResources::allow_stale_metadata` / `asm --allow-stale-metadata` writes the cubin
//! with the template's records as they are, with a warning per entry). Same-length edits and
//! schedule-only edits never trip it; the frozen path (`disassemble --frozen` → `asm -T`) is
//! unchanged by construction (identical positions).

use cubit::eiattr::{KernelMeta, NvInfoSection};
use cubit::elf::CubinFile;
use cubit::elf_builder::{
    build_cubin, rebuild_cubin, rebuild_cubin_with_resources, stale_positional_metadata, KernelEntry,
    RebuildResources,
};

const NOP: u128 = 0x000fc000000000000000000000007918;
const EXIT: u128 = 0x000fea0003800000000000000000794d;
/// `IMAD.MOV.U32 R1, RZ, RZ, 0x64` — a same-length payload edit of the first word.
const IMAD_MOV: u128 = 0x000fc400078e00ff0000006400017424;

fn template() -> Vec<u8> {
    build_cubin(&[KernelEntry {
        name: "kernel".into(),
        code: [NOP.to_le_bytes(), EXIT.to_le_bytes()].concat(),
        meta: KernelMeta { name: "kernel".into(), regcount: 32, exit_offsets: vec![0x10], ..Default::default() },
        mercury_stub: None,
        opcodes: None,
    }])
    .unwrap()
}

fn exit_record(bytes: &[u8]) -> Vec<u32> {
    let cubin = CubinFile::from_bytes(bytes.to_vec()).unwrap();
    let idx = cubin.find_section(".nv.info.kernel").unwrap();
    let sec = NvInfoSection::parse(".nv.info.kernel", cubin.section_bytes(idx).unwrap()).unwrap();
    let rec = sec.records.iter().find(|r| r.attr == 0x1c).expect("EXIT_INSTR_OFFSETS in the template");
    rec.data.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
}

fn words(ws: &[u128]) -> Vec<u8> {
    ws.iter().flat_map(|w| w.to_le_bytes()).collect()
}

#[test]
fn a5_1_the_template_names_its_exit_and_a_same_length_edit_keeps_it() {
    let original = template();
    assert_eq!(exit_record(&original), vec![0x10]);
    let cubin = CubinFile::from_bytes(original.clone()).unwrap();
    assert!(stale_positional_metadata(&cubin, "kernel", &words(&[NOP, EXIT]), &words(&[NOP, EXIT])).is_empty());
    assert!(stale_positional_metadata(&cubin, "kernel", &words(&[NOP, EXIT]), &words(&[IMAD_MOV, EXIT])).is_empty());
    let output = rebuild_cubin(&original, &[("kernel", words(&[IMAD_MOV, EXIT]), None)]).unwrap();
    assert_eq!(exit_record(&output), vec![0x10]);
}

#[test]
fn a5_2_a_shifting_edit_is_refused_with_the_record_and_both_offsets_named() {
    let original = template();
    // one instruction inserted before the EXIT: the record's 0x10 is a NOP now, the EXIT sits at 0x20
    let shifted = words(&[NOP, NOP, EXIT]);
    let cubin = CubinFile::from_bytes(original.clone()).unwrap();
    let stale = stale_positional_metadata(&cubin, "kernel", &words(&[NOP, EXIT]), &shifted);
    assert_eq!(stale.len(), 2, "{stale:?}");
    assert!(stale[0].contains("EIATTR_EXIT_INSTR_OFFSETS names offset 0x10") && stale[0].contains("0x94d") && stale[0].contains("0x918"), "{}", stale[0]);
    assert!(stale[1].contains("does not name the EXIT at offset 0x20"), "{}", stale[1]);
    let err = rebuild_cubin(&original, &[("kernel", shifted.clone(), None)]).unwrap_err().to_string();
    assert!(err.contains("would be stale") && err.contains("names offset 0x10") && err.contains("--allow-stale-metadata"), "{err}");
    // the EXIT removed altogether: the listed offset lies beyond the (NOP-padded) code
    let one = words(&[IMAD_MOV]);
    let stale = stale_positional_metadata(&cubin, "kernel", &words(&[NOP, EXIT]), &one);
    assert_eq!(stale.len(), 1, "{stale:?}");
    assert!(stale[0].contains("beyond the rebuilt code's 16 bytes"), "{}", stale[0]);
}

#[test]
fn a5_3_allow_stale_metadata_writes_the_template_records_verbatim() {
    let original = template();
    let shifted = words(&[NOP, NOP, EXIT]);
    let policy = RebuildResources { allow_stale_metadata: true, ..Default::default() };
    let output = rebuild_cubin_with_resources(&original, &[("kernel", shifted.clone(), None)], &policy).unwrap();
    // the code is the new one, the record is the template's (what the flag means: copied, not translated)
    let cubin = CubinFile::from_bytes(output.clone()).unwrap();
    assert_eq!(&cubin.text_bytes(0).unwrap()[..48], shifted.as_slice());
    assert_eq!(exit_record(&output), vec![0x10]);
}

#[test]
fn a5_4_schedule_only_edits_are_never_checked() {
    let original = template();
    // the EXIT's stall count changed and the NOP replaced by a zero word would be a payload edit;
    // a pure control-code edit of both words keeps every record (and is not a positional question)
    let resched = words(&[NOP ^ (5u128 << 105), EXIT ^ (3u128 << 105)]);
    let output = rebuild_cubin(&original, &[("kernel", resched.clone(), None)]).unwrap();
    assert_eq!(exit_record(&output), vec![0x10]);
    assert_eq!(&CubinFile::from_bytes(output).unwrap().text_bytes(0).unwrap()[..32], resched.as_slice());
}

#[test]
fn a5_5_relocate_positional_metadata_updates_exit_coop_and_annotations_fail_closed() {
    use cubit::eiattr::{EiFmt, EiRecord};
    // Build a cubin with EXIT + COOP_GROUP + ANNOTATIONS positional records
    const SHFL_DUMMY: u128 = 0x000fe200000000000000000000007f89; // opcode 0xf89
    const STL_DUMMY: u128 = 0x000fe200000000000000000000007387;  // opcode 0x387
    let mut tmpl = build_cubin(&[KernelEntry {
        name: "kernel".into(),
        code: words(&[IMAD_MOV, STL_DUMMY, SHFL_DUMMY, EXIT]),
        meta: KernelMeta { name: "kernel".into(), regcount: 32, exit_offsets: vec![0x30], ..Default::default() },
        mercury_stub: None,
        opcodes: None,
    }])
    .unwrap();
    // Inject COOP_GROUP_INSTR_OFFSETS (0x28 -> 0x20) and ANNOTATIONS (0x55 -> kind=1, off=0x10)
    {
        let mut cf = CubinFile::from_bytes(tmpl).unwrap();
        let idx = cf.find_section(".nv.info.kernel").unwrap();
        let mut sec = NvInfoSection::parse(".nv.info.kernel", cf.section_bytes(idx).unwrap()).unwrap();
        sec.records.push(EiRecord {
            attr: 0x0028,
            fmt: EiFmt::SVal,
            data: 0x20u32.to_le_bytes().to_vec(),
        });
        let mut annot = Vec::new();
        annot.extend_from_slice(&1u32.to_le_bytes());
        annot.extend_from_slice(&0x10u32.to_le_bytes());
        sec.records.push(EiRecord {
            attr: 0x0055,
            fmt: EiFmt::SVal,
            data: annot,
        });
        cf.patch_section_resize(idx, &sec.to_bytes()).unwrap();
        tmpl = cf.bytes;
    }

    // Insert 2 instructions before the body (+0x20 byte shift for STL, SHFL, EXIT!)
    let shifted = words(&[NOP, NOP, IMAD_MOV, STL_DUMMY, SHFL_DUMMY, EXIT]);
    let policy = RebuildResources {
        relocate_positional_metadata: true,
        ..Default::default()
    };
    let output = rebuild_cubin_with_resources(&tmpl, &[("kernel", shifted.clone(), None)], &policy).unwrap();
    assert_eq!(exit_record(&output), vec![0x50]);

    let cf_out = CubinFile::from_bytes(output).unwrap();
    let idx = cf_out.find_section(".nv.info.kernel").unwrap();
    let sec_out = NvInfoSection::parse(".nv.info.kernel", cf_out.section_bytes(idx).unwrap()).unwrap();
    let coop = sec_out.records.iter().find(|r| r.attr == 0x0028).unwrap();
    assert_eq!(u32::from_le_bytes(coop.data[0..4].try_into().unwrap()), 0x40);
    let ann = sec_out.records.iter().find(|r| r.attr == 0x0055).unwrap();
    assert_eq!(u32::from_le_bytes(ann.data[0..4].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(ann.data[4..8].try_into().unwrap()), 0x30);

    // Fail-closed: deleting the SHFL word causes relocation to refuse cleanly!
    let broken = words(&[NOP, IMAD_MOV, STL_DUMMY, EXIT]);
    let err = rebuild_cubin_with_resources(&tmpl, &[("kernel", broken, None)], &policy)
        .unwrap_err()
        .to_string();
    assert!(err.contains("EIATTR_COOP_GROUP_INSTR_OFFSETS") && err.contains("failed to relocate"), "{err}");
}

#[test]
fn a5_6_sm120_fhfma_fp16_and_bf16_roundtrip_bit_exact() {
    let table = cubit::table::IsaTable::load_default().unwrap();
    let index = table.decode_index();
    let cases: &[(u128, &str)] = &[
        (0x000fe200000200210000000414047223, "FHFMA R4, R20, R4, R33"),
        (0x040fe200000200040000000515047223, "FHFMA R4, R21.reuse, R5, R4"),
        (0x000fe200001a00040000000515057223, "FHFMA R5, R21.H1, R5.H1, R4"),
        (0x040fe200001a00080000000915097223, "FHFMA R9, R21.reuse.H1, R9.H1, R8"),
        (0x000fc8000006000b00000004040a7223, "FHFMA.BF16 R10, R4, R4, R11"),
        (0x000fc800001e000a00000005050b7223, "FHFMA.BF16 R11, R5.H1, R5.H1, R10"),
    ];
    for &(word, want) in cases {
        let dec = index.decode(word, 0, &table).unwrap_or_else(|e| panic!("decode {word:032x}: {e}"));
        let text = cubit::printer::to_sass_lossless(&dec);
        assert_eq!(text, want, "word {word:032x}");
        let ctrl = cubit::scheduling::format_control_code(&cubit::scheduling::decode_sched_upper32((word >> 96) as u32));
        let line = format!("[{ctrl}] {text} ;");
        let parsed = cubit::parse_cuasm_line(&line, 0).unwrap();
        let enc = cubit::encoder::encode_instruction(&parsed, &table).unwrap();
        assert_eq!(enc, word, "re-encode mismatch for {line}");
    }
}

#[test]
fn a5_7_sm120_ldg_el_ui2fp_uf2i_roundtrip_bit_exact() {
    // Served natively from canonical blackwell-isa@isa14 JSON (zero runtime supplemental_entries).
    let table = cubit::table::IsaTable::load_default().unwrap();
    let index = table.decode_index();
    let cases: &[(u128, &str)] = &[
        (0x0000a2000c2e1500000000040c097981, "LDG.E.EL.U16 R9, desc[UR4][R12.64]"),
        (0x0000a2000c2e15000001000a0403a981, "@!P2 LDG.E.EL.U16 R3, desc[UR10][R4.64+0x100]"),
        (0x0000a2000c2e1900000000040c087981, "LDG.E.EL R8, desc[UR4][R12.64]"),
        (0x0000a2000c2e1b000000000612029981, "@!P1 LDG.E.EL.64 R2, desc[UR6][R18.64]"),
        (0x0000e2000c2e1d0000000004241c8981, "@!P0 LDG.E.EL.128 R28, desc[UR4][R36.64]"),
        (0x000fe2000c3e1b00000000040c087981, "LDG.E.LU.64 R8, desc[UR4][R12.64]"),
        (0x000fc800082010000000000a0007725e, "UI2FP.F32.U32 UR7, UR10"),
        (0x000fe2000820d0000000000a0007725e, "UI2FP.F32.U32.RZ UR7, UR10"),
        (0x000fc8000820f000000000040004725c, "UF2I.U32.TRUNC.NTZ UR4, UR4"),
        (0x000fe20008204900000000040004725c, "UF2I.S16.FLOOR UR4, UR4"),
    ];
    for &(word, want) in cases {
        let dec = index.decode(word, 0, &table).unwrap_or_else(|e| panic!("decode {word:032x}: {e}"));
        let text = cubit::printer::to_sass_lossless(&dec);
        assert_eq!(text, want, "word {word:032x}");
        let ctrl = cubit::scheduling::format_control_code(&cubit::scheduling::decode_sched_upper32((word >> 96) as u32));
        let line = format!("[{ctrl}] {text} ;");
        let parsed = cubit::parse_cuasm_line(&line, 0).unwrap();
        let enc = cubit::encoder::encode_instruction(&parsed, &table).unwrap();
        assert_eq!(enc, word, "re-encode mismatch for {line}");
        let xfer = cubit::reg_liveness::reg_xfer(&parsed);
        assert!(xfer.known, "reg_liveness must know operand roles for {text}");
    }
    // Also confirm FHFMA now has known operand roles in reg_liveness
    let fhfma = cubit::parse_cuasm_line("[B------:R-:W-:Y:S06] FHFMA R4, R20, R4, R33 ;", 0).unwrap();
    let xf = cubit::reg_liveness::reg_xfer(&fhfma);
    assert!(xf.known && xf.rdefs.contains(&4) && xf.ruses.contains(&20) && xf.ruses.contains(&33));
}

#[test]
fn a5_8_verified_regcount_lowering_under_allow_regcount_change() {
    use cubit::pipeline::{assemble_directive_to_bytes, AsmOptions};

    let table = cubit::table::IsaTable::load_default().unwrap();
    let base_sass = "\
.entry reg_lower_k
    .reg R0-R80
    .regcount 96
    .param u64 p0 offset=0x0
    [B------:R-:W-:Y:S05] IMAD.MOV.U32 R80, RZ, RZ, 0x1 ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
";
    let standalone_opts = AsmOptions {
        template_bytes: None,
        eiattr_bytes: None,
        only_kernel: None,
        mercury_stub: None,
        allow_regcount_change: false,
        allow_stale_metadata: false,
        relocate_metadata: false,
        driver_abi: 13,
        verbose: false,
        output_label: None,
    };
    let tmpl = assemble_directive_to_bytes(&table, base_sass, &standalone_opts).unwrap();
    assert_eq!(tmpl.kernels[0].regcount, 96);

    // 1. Compacted kernel with .regcount 32 + allow_regcount_change=true -> lowers 96 -> 32!
    let compacted_sass = "\
.entry reg_lower_k
    .reg R0-R10
    .regcount 32
    .param u64 p0 offset=0x0
    [B------:R-:W-:Y:S05] IMAD.MOV.U32 R10, RZ, RZ, 0x1 ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
";
    let lower_opts = AsmOptions {
        template_bytes: Some(&tmpl.cubin_bytes),
        allow_regcount_change: true,
        ..standalone_opts
    };
    let lowered = assemble_directive_to_bytes(&table, compacted_sass, &lower_opts).unwrap();
    assert_eq!(lowered.kernels[0].regcount, 32, "EIATTR_REGCOUNT must lower 96 -> 32");

    // 2. Fail-closed floor enforcement: falsely declaring .regcount 16 while touching R40..R43
    //    (LDG.E.128 R40 spans R40..R43 -> floor = 43 + 3 = 46) must clamp UP to 46!
    let under_declared_sass = "\
.entry reg_lower_k
    .reg R0-R43
    .regcount 16
    .param u64 p0 offset=0x0
    [B------:R-:W0:Y:S04] LDG.E.128 R40, desc[UR4][R2.64] ;
    [B0-----:R-:W-:Y:S05] EXIT ;
.endentry
";
    let clamped = assemble_directive_to_bytes(&table, under_declared_sass, &lower_opts).unwrap();
    assert_eq!(clamped.kernels[0].regcount, 46, "verified ISA floor must block under-allocation (R40..R43 + 3 shadow = 46)");

    // 3. Default allow_regcount_change=false stays raise-only (never lowers template 96 -> 32).
    let no_change_opts = AsmOptions {
        template_bytes: Some(&tmpl.cubin_bytes),
        allow_regcount_change: false,
        ..standalone_opts
    };
    let kept = assemble_directive_to_bytes(&table, compacted_sass, &no_change_opts).unwrap();
    assert_eq!(kept.kernels[0].regcount, 96, "allow_regcount_change=false must preserve template regcount");
}

#[test]
fn a5_9_relocate_positional_metadata_refuses_pc_sensitive_offset_shift() {
    // 12-bit opcodes for CALL.REL (0x944), RET (0x950), BRX (0x949), BRXU (0x958), LEPC (0x94e)
    const CALL_REL: u128 = 0x000fea00000000000000000000007944;
    const RET_REL: u128 = 0x000fea00000000000000000000007950;
    const BRX_W: u128 = 0x000fea00000000000000000000007949;
    const BRXU_W: u128 = 0x000fea00000000000000000000007958;
    const LEPC_W: u128 = 0x000fea0000000000000000000000794e;

    let policy = RebuildResources {
        relocate_positional_metadata: true,
        ..Default::default()
    };

    // 1. CALL + RET kernel: inserting 2 prologue instructions shifts offsets EVEN WHEN
    //    the padded 128-byte section length does not grow (4 -> 6 words both pad to 128 B).
    let tmpl_call = build_cubin(&[KernelEntry {
        name: "call_k".into(),
        code: words(&[NOP, CALL_REL, EXIT, RET_REL]),
        meta: KernelMeta { name: "call_k".into(), regcount: 32, exit_offsets: vec![0x20], ..Default::default() },
        mercury_stub: None,
        opcodes: None,
    }])
    .unwrap();

    // Shifted within same 128B alignment padding -> MUST refuse fail-closed!
    let shifted_small = words(&[IMAD_MOV, IMAD_MOV, NOP, CALL_REL, EXIT, RET_REL]);
    let err_small = rebuild_cubin_with_resources(&tmpl_call, &[("call_k", shifted_small, None)], &policy)
        .unwrap_err()
        .to_string();
    assert!(
        err_small.contains("PC-sensitive instruction CALL") && err_small.contains("0x944"),
        "expected PC-sensitive CALL refusal, got: {err_small}"
    );

    // Shifted growing section length (> 128 B) -> MUST also refuse fail-closed!
    let shifted_large = words(&[
        IMAD_MOV, IMAD_MOV, IMAD_MOV, IMAD_MOV, IMAD_MOV, IMAD_MOV, NOP, CALL_REL, EXIT, RET_REL,
    ]);
    let err_large = rebuild_cubin_with_resources(&tmpl_call, &[("call_k", shifted_large, None)], &policy)
        .unwrap_err()
        .to_string();
    assert!(
        err_large.contains("PC-sensitive instruction CALL"),
        "expected PC-sensitive CALL refusal on grown section, got: {err_large}"
    );

    // Same-offset in-place edit (e.g. prologue NOP scavenging at offset 0x00) -> MUST succeed!
    let scavenged = words(&[IMAD_MOV, CALL_REL, EXIT, RET_REL]);
    let ok = rebuild_cubin_with_resources(&tmpl_call, &[("call_k", scavenged, None)], &policy);
    assert!(ok.is_ok(), "same-offset edit on CALL/RET kernel should succeed: {:?}", ok.err());

    // 2. BRX / BRXU / LEPC kernels also refuse any offset shift fail-closed (even with empty .rela.text).
    for (op_word, expected_name) in [(BRX_W, "BRX"), (BRXU_W, "BRXU"), (LEPC_W, "LEPC")] {
        let tmpl_op = build_cubin(&[KernelEntry {
            name: "pc_k".into(),
            code: words(&[NOP, op_word, EXIT]),
            meta: KernelMeta { name: "pc_k".into(), regcount: 32, exit_offsets: vec![0x20], ..Default::default() },
            mercury_stub: None,
            opcodes: None,
        }])
        .unwrap();
        let shifted = words(&[IMAD_MOV, NOP, op_word, EXIT]);
        let err = rebuild_cubin_with_resources(&tmpl_op, &[("pc_k", shifted, None)], &policy)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(&format!("PC-sensitive instruction {expected_name}")),
            "expected {expected_name} refusal, got: {err}"
        );
    }
}

#[test]
fn a5_9_canonical_isa14_no_supplemental_and_sm121a_repair() {
    use cubit::decoder::DecodedInst;
    use cubit::table::IsaTable;
    use std::path::Path;

    let sm120 = IsaTable::load(Path::new("tables/sm120.json.gz")).unwrap();
    let sm121a = IsaTable::load(Path::new("tables/sm121a.json.gz")).unwrap();
    let sm103a = IsaTable::load(Path::new("tables/sm103a.json.gz")).unwrap();
    let sm100a = IsaTable::load(Path::new("tables/sm100a.json.gz")).unwrap();

    let roundtrip = |table: &IsaTable, sass: &str| -> (u128, DecodedInst, String) {
        let line = format!("[B------:R-:W-:Y:S05] {sass} ;");
        let parsed = cubit::parse_cuasm_line(&line, 0)
            .unwrap_or_else(|e| panic!("parse '{sass}' failed: {e}"));
        let word = cubit::encoder::encode_instruction(&parsed, table)
            .unwrap_or_else(|e| panic!("encode '{sass}' failed: {e}"));
        let dec = table
            .decode_index_ref()
            .decode(word, 0, table)
            .unwrap_or_else(|e| panic!("decode '{sass}' ({word:032x}) failed: {e}"));
        let rendered = cubit::printer::to_sass_lossless(&dec);
        let ctrl = cubit::scheduling::format_control_code(
            &cubit::scheduling::decode_sched_upper32((word >> 96) as u32),
        );
        let line2 = format!("[{ctrl}] {rendered} ;");
        let parsed2 = cubit::parse_cuasm_line(&line2, 0)
            .unwrap_or_else(|e| panic!("re-parse '{line2}' failed: {e}"));
        let word2 = cubit::encoder::encode_instruction(&parsed2, table)
            .unwrap_or_else(|e| panic!("re-encode '{line2}' failed: {e}"));
        assert_eq!(word2, word, "bit-exact re-encode mismatch: '{sass}' -> '{rendered}'");
        (word, dec, rendered)
    };

    // 1. SM120 LDG_R_dARI native canonical coverage (EL/LU/EU + UR6 desc uncorrupted + @P1 unbaked)
    let sm120_ldg = &sm120
        .entries
        .get("LDG_R_dARI")
        .expect("LDG_R_dARI in canonical sm120.entries")
        .mod_groups;
    for mg in [
        "E,EL",
        "64,E,EL",
        "128,E,EL",
        "E,LU",
        "64,E,LU",
        "E,EU",
        "64,E,EU",
        "128,E,EU",
        "E,GPU,LTC64B,STRONG,U16",
        "128,E,LTC64B,STRONG,SYS",
    ] {
        assert!(
            sm120_ldg.contains_key(mg),
            "sm120 LDG_R_dARI missing native canonical mod_group '{mg}'"
        );
    }

    for sass in [
        "LDG.E.EL R8, desc[UR6][R12.64]",
        "LDG.E.EL.64 R8, desc[UR6][R12.64]",
        "LDG.E.EL.128 R8, desc[UR6][R12.64]",
        "LDG.E.LU R8, desc[UR6][R12.64]",
        "LDG.E.LU.64 R8, desc[UR6][R12.64]",
        "LDG.E.EU R8, desc[UR6][R12.64]",
        "LDG.E.EU.64 R8, desc[UR6][R12.64]",
        "LDG.E.EU.128 R8, desc[UR6][R12.64]",
    ] {
        let (word, _, rendered) = roundtrip(&sm120, sass);
        assert_eq!((word >> 32) & 0xFF, 6, "{sass}: desc UR must remain UR6");
        assert!(rendered.contains("desc[UR6][R12.64]"), "{sass} -> {rendered}");
    }

    let (w_gpu, _, s_gpu) = roundtrip(&sm120, "LDG.E.U16.LTC64B.STRONG.GPU R9, desc[UR6][R12.64]");
    assert_eq!(
        (w_gpu >> 32) & 0xFF,
        6,
        "sm120 LDG_R_dARI::E,GPU,LTC64B,STRONG,U16 must encode UR6 (not corrupt to UR14)"
    );
    assert!(s_gpu.contains("desc[UR6][R12.64]") && !s_gpu.contains("UR14"), "got: {s_gpu}");

    let (w_sys, _, s_sys) = roundtrip(&sm120, "@P1 LDG.E.128.LTC64B.STRONG.SYS R8, desc[UR6][R12.64]");
    assert_eq!(
        (w_sys >> 12) & 0xF,
        1,
        "sm120 LDG_R_dARI::128,E,LTC64B,STRONG,SYS must encode @P1 (guard unbaked)"
    );
    assert!(s_sys.starts_with("@P1 ") && s_sys.contains("desc[UR6][R12.64]"), "got: {s_sys}");

    // 2. SM103a and SM100a: LDG_R_dARI::E,SM,STRONG,U16 (UR6 not UR22) + IMAD_R_R_R_II::U32 (@P1)
    for (arch, tbl) in [("sm103a", &sm103a), ("sm100a", &sm100a)] {
        assert!(
            tbl.entries
                .get("LDG_R_dARI")
                .is_some_and(|e| e.mod_groups.contains_key("E,SM,STRONG,U16")),
            "{arch} LDG_R_dARI missing E,SM,STRONG,U16"
        );
        let (w_sm, _, s_sm) = roundtrip(tbl, "LDG.E.U16.STRONG.SM R9, desc[UR6][R12.64]");
        assert_eq!(
            (w_sm >> 32) & 0xFF,
            6,
            "{arch} LDG_R_dARI::E,SM,STRONG,U16 must encode UR6 (not corrupt to UR22)"
        );
        assert!(
            s_sm.contains("desc[UR6][R12.64]") && !s_sm.contains("UR22"),
            "{arch} got: {s_sm}"
        );

        assert!(
            tbl.entries
                .get("IMAD_R_R_R_II")
                .is_some_and(|e| e.mod_groups.contains_key("U32")),
            "{arch} IMAD_R_R_R_II missing U32"
        );
        let (w_imad, _, s_imad) = roundtrip(tbl, "@P1 IMAD.U32 R4, R8, R12, 0x10");
        assert_eq!((w_imad >> 12) & 0xF, 1, "{arch} IMAD.U32 must encode @P1 guard cleanly");
        assert_eq!(s_imad, "@P1 IMAD.U32 R4, R8, R12, 0x10", "{arch} IMAD.U32 mismatch");
    }

    // 3. SM120 and SM121a: UI2FP_UR_UR (all 4 rows) + UF2I_UR_UR + UF2I.FTZ.U32.TRUNC.NTZ_UR_UR
    for (arch, tbl) in [("sm120", &sm120), ("sm121a", &sm121a)] {
        let ui2fp = &tbl
            .entries
            .get("UI2FP_UR_UR")
            .unwrap_or_else(|| panic!("{arch} missing canonical UI2FP_UR_UR"))
            .mod_groups;
        for mg in ["F32,S32", "F32,U32", "F32,RZ,U32", "F32,RZ,S32"] {
            assert!(ui2fp.contains_key(mg), "{arch} UI2FP_UR_UR missing '{mg}'");
        }
        for sass in [
            "UI2FP.F32.S32 UR7, UR10",
            "UI2FP.F32.U32 UR7, UR10",
            "UI2FP.F32.U32.RZ UR7, UR10",
            "UI2FP.F32.S32.RZ UR7, UR10",
        ] {
            let (_, _, rendered) = roundtrip(tbl, sass);
            assert_eq!(rendered, sass, "{arch} UI2FP roundtrip mismatch");
        }

        let uf2i = &tbl
            .entries
            .get("UF2I_UR_UR")
            .unwrap_or_else(|| panic!("{arch} missing canonical UF2I_UR_UR"))
            .mod_groups;
        assert!(uf2i.contains_key("NTZ,TRUNC,U32"), "{arch} UF2I_UR_UR missing NTZ,TRUNC,U32");
        assert!(uf2i.contains_key("FLOOR,S16"), "{arch} UF2I_UR_UR missing FLOOR,S16");
        assert!(
            tbl.entries
                .get("UF2I.FTZ.U32.TRUNC.NTZ_UR_UR")
                .is_some_and(|e| e.mod_groups.contains_key("")),
            "{arch} missing UF2I.FTZ.U32.TRUNC.NTZ_UR_UR"
        );

        for sass in [
            "UF2I.U32.TRUNC.NTZ UR4, UR6",
            "UF2I.S16.FLOOR UR4, UR6",
            "@UP1 UF2I.FTZ.U32.TRUNC.NTZ UR20, -|UR22|",
        ] {
            let (word, _, rendered) = roundtrip(tbl, sass);
            assert_eq!(rendered, sass, "{arch} UF2I roundtrip mismatch");
            if sass.starts_with("@UP1") {
                assert_eq!((word >> 12) & 0xF, 1, "{arch} @UP1 guard bit");
                assert_eq!((word >> 16) & 0xFF, 20, "{arch} UR20 dst");
                assert_eq!((word >> 32) & 0xFF, 22, "{arch} UR22 src");
                assert_eq!((word >> 62) & 0x3, 3, "{arch} abs+neg bits");
            }
        }
    }

    // 4. DecodedInst::base_opcode() parity with parser::parse_sass().opcode on dotted keys
    //    (and underscore-preserving UCGABAR_ARV)
    let sm120_cases: &[(&str, &str, Option<&str>)] = &[
        ("MEMBAR.ALL.GPU", "MEMBAR", None),
        ("HMMA.16816.F32 R4, R8, R12, R4", "HMMA", Some("HMMA.16816.F32")),
        ("WARPSYNC.COLLECTIVE R4, 0x20", "WARPSYNC", None),
        ("UF2I.FTZ.U32.TRUNC.NTZ UR20, UR22", "UF2I", Some("UF2I.FTZ.U32.TRUNC.NTZ")),
        ("UCGABAR_ARV", "UCGABAR_ARV", Some("UCGABAR_ARV")),
    ];
    for &(sass, expected_base, expected_raw_opcode) in sm120_cases {
        let parsed = cubit::parser::parse_sass(sass, 0).unwrap();
        let (_, dec, _) = roundtrip(&sm120, sass);
        assert_eq!(parsed.opcode, expected_base, "parser opcode for '{sass}'");
        assert_eq!(
            dec.base_opcode(),
            parsed.opcode.as_str(),
            "DecodedInst::base_opcode() must match parse_sass().opcode for '{sass}'"
        );
        if let Some(raw_op) = expected_raw_opcode {
            assert_eq!(dec.opcode, raw_op, "DecodedInst.opcode key prefix for '{sass}'");
        }
    }
    // Also verify dotted MEMBAR.ALL.GPU and WARPSYNC.COLLECTIVE keys on sm121a where
    // DecodedInst.opcode itself carries key-baked modifiers while base_opcode() strips them.
    for &(sass, expected_raw_opcode, expected_base) in &[
        ("MEMBAR.ALL.GPU", "MEMBAR.ALL.GPU", "MEMBAR"),
        ("WARPSYNC.COLLECTIVE R4, 0x20", "WARPSYNC.COLLECTIVE", "WARPSYNC"),
    ] {
        let parsed = cubit::parser::parse_sass(sass, 0).unwrap();
        let (_, dec, _) = roundtrip(&sm121a, sass);
        assert_eq!(dec.opcode, expected_raw_opcode, "sm121a raw opcode for '{sass}'");
        assert_eq!(dec.base_opcode(), parsed.opcode.as_str(), "sm121a base_opcode parity for '{sass}'");
        assert_eq!(dec.base_opcode(), expected_base);
    }
}
