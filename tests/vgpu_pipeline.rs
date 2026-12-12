//! Track A (`exp01_cubit_api_census`) unit tests & regression gate for `cubit::vgpu_pipeline`.

use cubit::eiattr::{EiFmt, EiRecord, KernelMeta, NvInfoSection};
use cubit::elf::CubinFile;
use cubit::elf_builder::{build_cubin_for_arch, build_cubin_mercury_for_arch, KernelEntry};
use cubit::ir::{ControlCode, Instruction};
use cubit::sass_file::parse_sass_file_str_strict;
use cubit::table::IsaTable;
use cubit::vgpu_pipeline::{
    assemble_and_legalize, check_strict_roundtrip, decode_cubin_kernels,
    decode_cubin_kernels_with_config, liveness_sm103a, natural_loops_cfg, patch_cubin_text,
    PipelineConfig, SfiError, TextPatchSpec, SFI_REJECTED_UNSUPPORTED_OP,
};
use object::read::elf::{ElfFile, FileHeader, ProgramHeader as _, SectionHeader as _};
use object::{elf, Endianness};
use std::collections::BTreeMap;
use std::path::Path;

const ISA_SM103A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm103a.json.gz");

fn load_sm103a() -> IsaTable {
    IsaTable::load(Path::new(ISA_SM103A)).expect("load sm103a table")
}

fn parse_kernel(body: &str) -> Vec<Instruction> {
    let src = format!(".entry test_k\n    .param u64 out\n{body}.endentry\n");
    parse_sass_file_str_strict(&src)
        .expect("parse sass")
        .kernels[0]
        .instructions
        .clone()
}

fn stall_dist(insns: &[Instruction], from_prefix: &str, to_prefix: &str) -> u32 {
    let a = insns
        .iter()
        .position(|x| x.raw_text.trim().starts_with(from_prefix))
        .unwrap_or_else(|| panic!("no `{from_prefix}`"));
    let b = a
        + insns[a..]
            .iter()
            .position(|x| x.raw_text.trim().starts_with(to_prefix))
            .unwrap_or_else(|| panic!("no `{to_prefix}` behind `{from_prefix}`"));
    insns[a..b].iter().map(|x| x.ctrl.stall as u32).sum()
}

// ---------------------------------------------------------------------------
// 1. Round-trip & Lossless Binary <-> IR Decoding
// ---------------------------------------------------------------------------

#[test]
fn vgpu_pipeline_roundtrip_strict_exact_sm103a() {
    let table = load_sm103a();
    let insns = parse_kernel(
        "    LDCU.64 UR8, c[0x0][0x358] ;\n\
         LDC.64 R2, c[0x0][0x380] ;\n\
         S2R R4, SR_TID.X ;\n\
         MOV R5, RZ ;\n\
         IMAD R6, R4, 0x3, R5 ;\n\
         IADD3 R7, PT, PT, R6, 0x1, RZ ;\n\
         STG.E desc[UR8][R2.64], R7 ;\n\
         EXIT ;\n",
    );

    let cfg = PipelineConfig::sm103a_default();
    let legalized = assemble_and_legalize(&insns, &table, &cfg).expect("assemble_and_legalize");
    assert_eq!(legalized.code_bytes.len(), insns.len() * 16);

    let exit_off = ((insns.len() - 1) * 16) as u32;
    let cubin_bytes = build_cubin_for_arch(
        &[KernelEntry {
            name: "rt_kernel".into(),
            code: legalized.code_bytes.clone(),
            meta: KernelMeta {
                name: "rt_kernel".into(),
                regcount: legalized.regcount,
                exit_offsets: vec![exit_off],
                ..Default::default()
            },
            mercury_stub: None,
            opcodes: None,
        }],
        table.ef_flags,
    )
    .expect("build sm103a cubin");

    let decoded = decode_cubin_kernels(&cubin_bytes, &table).expect("decode_cubin_kernels");
    assert_eq!(decoded.len(), 1);
    let k = &decoded[0];
    assert_eq!(k.kernel_name, "rt_kernel");
    assert_eq!(k.sm, 103);
    assert_eq!(k.regcount, legalized.regcount);
    assert!(k.raw_words.is_empty(), "unexpected raw words: {:?}", k.non_exact_words);
    assert!(k.rsd_words.is_empty(), "unexpected rsd words: {:?}", k.non_exact_words);
    assert_eq!(k.strict_exact_words, k.total_words);
    assert!(k.insns.iter().all(|i| i.hand_sched));

    // Verify exact 128-bit round-trip check
    let rt = check_strict_roundtrip(k, &table);
    assert!(rt.passed, "strict roundtrip failed: {:?}", rt.failures);
    assert_eq!(rt.strict_exact_words, rt.total_words);
    assert_eq!(rt.raw_words, 0);
    assert_eq!(rt.encode_errors, 0);
    assert_eq!(rt.mismatches, 0);

    // Control codes preserved bit-exact between legalized IR and decoded IR
    for (a, b) in legalized.instructions.iter().zip(k.insns.iter()) {
        assert_eq!(a.ctrl, b.ctrl, "ControlCode drift on {}", a.opcode_full);
    }
}

// ---------------------------------------------------------------------------
// 2. dep_latency_sm103a Legalization, Env-Free Thread Safety & BUG-040/075
// ---------------------------------------------------------------------------

#[test]
fn vgpu_pipeline_dep_latency_sm103a_floors_and_env_free_concurrency() {
    let table = load_sm103a();
    let insns = parse_kernel(
        "    LDCU.64 UR8, c[0x0][0x358] ;\n\
         LDC.64 R2, c[0x0][0x380] ;\n\
         S2R R4, SR_TID.X ;\n\
         MOV R5, RZ ;\n\
         IMAD R6, R4, 0x3, R5 ;\n\
         IMAD R7, R6, 0x5, R5 ;\n\
         IMAD R8, R4, 0x7, R5 ;\n\
         LOP3.LUT R9, R8, 0xff, RZ, 0xc0, !PT ;\n\
         IADD3 R10, PT, PT, R9, 0x1, RZ ;\n\
         IMAD R11, R10, 0x3, R5 ;\n\
         FMUL R12, R4, R5 ;\n\
         F2FP.BF16.F32.PACK_AB R13, R12, R12 ;\n\
         IMAD.WIDE.U32 R14, R4, R5, RZ ;\n\
         LEA R16, R14, R5, 0x2 ;\n\
         IMAD.WIDE.U32 R18, R4, R5, RZ ;\n\
         R2UR UR4, R18 ;\n\
         IMAD.U32 R20, RZ, RZ, UR4 ;\n\
         IMAD.WIDE.U32 R22, R4, R5, RZ ;\n\
         IADD3 R24, PT, PT, R23, 0x1, RZ ;\n\
         UIADD3 UR5, UPT, UPT, UR4, 0x1, URZ ;\n\
         UIADD3 UR6, UPT, UPT, UR5, 0x2, URZ ;\n\
         UISETP.NE.U32.AND UP0, UPT, UR6, URZ, UPT ;\n\
         @UP0 UIADD3 UR7, UPT, UPT, UR6, 0x3, URZ ;\n\
         ISETP.NE.U32.AND P0, PT, R24, RZ, PT ;\n\
         @P0 IADD3 R25, PT, PT, R24, 0x1, RZ ;\n\
         LEA R26, R4, UR7, 0x4 ;\n\
         STS.128 [R26+0x29400], RZ ;\n\
         IADD3 R27, PT, PT, R7, R11, R13 ;\n\
         IADD3 R28, PT, PT, R16, R20, R25 ;\n\
         IADD3 R29, PT, PT, R27, R28, RZ ;\n\
         STG.E desc[UR8][R2.64], R29 ;\n\
         EXIT ;\n",
    );

    let cfg = PipelineConfig::sm103a_default();
    let res = assemble_and_legalize(&insns, &table, &cfg).expect("sm103a legalization");
    let w = &res.instructions;

    // Exact K4-L / K4-L2 / K4-L3 silicon floors:
    assert_eq!(stall_dist(w, "IMAD R6", "IMAD R7"), 4);
    assert_eq!(stall_dist(w, "IMAD R8", "LOP3.LUT R9"), 5);
    assert_eq!(stall_dist(w, "IADD3 R10", "IMAD R11"), 5);
    assert_eq!(stall_dist(w, "FMUL R12", "F2FP.BF16"), 5);
    assert_eq!(stall_dist(w, "IMAD.WIDE.U32 R14", "LEA R16"), 3);
    assert_eq!(stall_dist(w, "IMAD.WIDE.U32 R18", "R2UR UR4"), 3);
    assert_eq!(stall_dist(w, "R2UR UR4", "IMAD.U32 R20"), 10);
    assert_eq!(stall_dist(w, "IMAD.WIDE.U32 R22", "IADD3 R24"), 5);
    assert_eq!(stall_dist(w, "UIADD3 UR5", "UIADD3 UR6"), 4);
    assert_eq!(stall_dist(w, "UISETP.NE.U32.AND UP0", "@UP0 UIADD3 UR7"), 10);
    assert_eq!(stall_dist(w, "ISETP.NE.U32.AND P0", "@P0 IADD3 R25"), 13);
    let isetp = w
        .iter()
        .find(|x| x.raw_text.trim().starts_with("ISETP.NE.U32.AND P0"))
        .unwrap();
    assert!(!isetp.ctrl.yield_flag, "L5-2 guard: S13 ISETP->@P must be yield-free");
    assert_eq!(stall_dist(w, "LEA R26", "STS.128 [R26+0x29400]"), 5);

    // Zero legality findings
    assert_eq!(res.legality_report["dep"]["below_cell"], 0);
    assert_eq!(res.legality_report["dep"]["barrier_arm"], 0);
    assert_eq!(res.legality_report["dep"]["below_resource"], 0);
    assert_eq!(res.legality_report["dep"]["below_default"], 0);
    assert_eq!(res.legality_report["scoreboard"]["raw"], 0);
    assert_eq!(res.legality_report["store_paths"]["pairs"], 0);

    // Concurrent execution with differing configs on parallel threads must be race-free & deterministic.
    let expected_bytes = res.code_bytes.clone();
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for t in 0..4 {
            let ins_c = insns.clone();
            let tbl_c = &table;
            handles.push(s.spawn(move || {
                let mut c = PipelineConfig::sm103a_default();
                if t % 2 == 1 {
                    c.enable_sync_classes = false;
                }
                assemble_and_legalize(&ins_c, tbl_c, &c).expect("concurrent legalize")
            }));
        }
        for (t, h) in handles.into_iter().enumerate() {
            let out = h.join().unwrap();
            if t % 2 == 0 {
                assert_eq!(out.code_bytes, expected_bytes, "deterministic across threads");
            }
        }
    });
}

#[test]
fn vgpu_pipeline_bug040_075_regcount_shadow_is_hard_error() {
    let table = load_sm103a();
    // Uses R62 with declared_regcount = 64 -> R62 is R(regcount-2) shadow!
    let insns_r62 = parse_kernel(
        "    MOV R62, 0x2 ;\n\
         EXIT ;\n",
    );
    let mut cfg = PipelineConfig::sm103a_default();
    cfg.declared_regcount = Some(64);
    let err = assemble_and_legalize(&insns_r62, &table, &cfg).unwrap_err();
    match err {
        SfiError::RegcountShadowViolation { regcount, shadowed_regs } => {
            assert_eq!(regcount, 64);
            assert_eq!(shadowed_regs, vec![62]);
        }
        other => panic!("expected RegcountShadowViolation, got {other:?}"),
    }

    // Raising regcount to 66 makes R62 usable (R0..R63 usable).
    cfg.declared_regcount = Some(66);
    assert!(assemble_and_legalize(&insns_r62, &table, &cfg).is_ok());

    // Even with declared_regcount = None, R253/R254 cannot escape the N=255 shadow!
    let insns_r253 = parse_kernel(
        "    MOV R253, 0x1 ;\n\
         EXIT ;\n",
    );
    cfg.declared_regcount = None;
    let err253 = assemble_and_legalize(&insns_r253, &table, &cfg).unwrap_err();
    assert!(
        matches!(err253, SfiError::RegcountShadowViolation { regcount: 255, ref shadowed_regs } if shadowed_regs == &[253]),
        "expected hard shadow error for R253 at N=255, got {err253:?}"
    );
}

#[test]
fn vgpu_pipeline_unresolved_dep_fails_closed() {
    let table = load_sm103a();
    // Hand-scheduled IMAD R6 at S01 directly feeding non-frozen IMAD R7 (need 4, room 0 on frozen producer!)
    let insns = parse_kernel(
        "    MOV R4, 0x1 ;\n\
         [B------:R-:W-:-:S01] IMAD R6, R4, 0x3, RZ ;\n\
         IMAD R7, R6, 0x5, RZ ;\n\
         EXIT ;\n",
    );
    let mut cfg = PipelineConfig::sm103a_default();
    cfg.enable_sync_classes = false;
    let err = assemble_and_legalize(&insns, &table, &cfg).unwrap_err();
    assert!(
        matches!(err, SfiError::UnresolvedDependencies { count, .. } if count >= 1),
        "expected UnresolvedDependencies fail-closed, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 3. Natural Loops on cfg_flow::Cfg
// ---------------------------------------------------------------------------

#[test]
fn vgpu_pipeline_natural_loops_cfg_all_control_flow_forms() {
    // (a) Standard BRA + BRA.U nested loop with multiple backedges
    let nested = parse_kernel(
        "    MOV R0, 0x0 ;\n\
         L_outer:\n\
         IADD3 R0, PT, PT, R0, 0x1, RZ ;\n\
         L_inner:\n\
         IADD3 R1, PT, PT, R1, 0x1, RZ ;\n\
         ISETP.LT.U32.AND P0, PT, R1, 0x4, PT ;\n\
         @P0 BRA L_inner ;\n\
         UISETP.LT.U32.AND UP0, UPT, UR4, 0x8, UPT ;\n\
         @UP0 BRA.U L_outer ;\n\
         EXIT ;\n",
    );
    let loops = natural_loops_cfg(&nested);
    assert_eq!(loops.len(), 2, "expected outer and inner loops: {loops:?}");
    assert_eq!(loops[0].header, 1);
    assert_eq!(loops[0].backedges, vec![6]);
    assert_eq!(loops[0].body, vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(loops[1].header, 2);
    assert_eq!(loops[1].backedges, vec![4]);
    assert_eq!(loops[1].body, vec![2, 3, 4]);

    // (b) BRA.DIV slow path returning backward after EXIT is NOT a natural loop!
    let slow_path = parse_kernel(
        "    UMOV UR4, 0xffffffff ;\n\
         BRA.DIV UR4, L_slow ;\n\
         SHFL.IDX PT, R8, R4, RZ, 0x1f ;\n\
         L_join:\n\
         EXIT ;\n\
         L_slow:\n\
         MOV R8, R4 ;\n\
         BRA L_join ;\n",
    );
    assert!(
        natural_loops_cfg(&slow_path).is_empty(),
        "out-of-line BRA.DIV slow path returning to join must NOT be a natural loop"
    );

    // (c) Reachable self-loop IS a natural loop, dead spin-trap behind EXIT is NOT.
    let self_loop = parse_kernel(
        "    ISETP.NE.U32.AND P0, PT, R0, RZ, PT ;\n\
         L_spin:\n\
         @P0 BRA L_spin ;\n\
         EXIT ;\n\
         L_dead:\n\
         BRA L_dead ;\n\
         NOP ;\n",
    );
    let sloops = natural_loops_cfg(&self_loop);
    assert_eq!(sloops.len(), 1, "only live self-loop: {sloops:?}");
    assert_eq!(sloops[0].header, 1);
    assert_eq!(sloops[0].backedges, vec![1]);
    assert_eq!(sloops[0].body, vec![1]);

    // (d) Reachable unguarded infinite self-loop at end of stream IS detected.
    let inf_self = parse_kernel(
        "    MOV R0, 0x1 ;\n\
         L_inf:\n\
         BRA L_inf ;\n",
    );
    let iloops = natural_loops_cfg(&inf_self);
    assert_eq!(iloops.len(), 1, "reachable terminal self-loop: {iloops:?}");
    assert_eq!(iloops[0].header, 1);
    assert_eq!(iloops[0].backedges, vec![1]);
    assert_eq!(iloops[0].body, vec![1]);

    // (e) JMP loop + WARPSYNC.COLLECTIVE loop
    let jmp_loop = parse_kernel(
        "    MOV R0, 0x0 ;\n\
         L_jmp:\n\
         IADD3 R0, PT, PT, R0, 0x1, RZ ;\n\
         @P0 JMP L_jmp ;\n\
         EXIT ;\n",
    );
    let jloops = natural_loops_cfg(&jmp_loop);
    assert_eq!(jloops.len(), 1);
    assert_eq!(jloops[0].header, 1);
    assert_eq!(jloops[0].backedges, vec![2]);

    // (f) BRX indirect dispatch targeting a dominating header
    let brx_loop = parse_kernel(
        "    MOV R1, 0x0 ;\n\
         L_hdr:\n\
         IADD3 R1, PT, PT, R1, 0x1, RZ ;\n\
         BRA L_disp ;\n\
         L_case:\n\
         MOV R2, R1 ;\n\
         BRA L_hdr ;\n\
         L_disp:\n\
         BRX R50 -0x20 ;\n\
         EXIT ;\n",
    );
    let bloops = natural_loops_cfg(&brx_loop);
    assert!(
        bloops.iter().any(|l| l.header == 1 && l.backedges == vec![4] && l.body == vec![1, 2, 3, 4, 5]),
        "expected loop through indirect case block back to L_hdr: {bloops:?}"
    );

    // (g) WARPSYNC.COLLECTIVE backward collective target forming a natural loop
    let ws_loop = parse_kernel(
        "    MOV R1, 0x0 ;\n\
         L_ws:\n\
         IADD3 R1, PT, PT, R1, 0x1, RZ ;\n\
         WARPSYNC.COLLECTIVE R1, L_ws ;\n\
         EXIT ;\n",
    );
    let wloops = natural_loops_cfg(&ws_loop);
    assert_eq!(wloops.len(), 1, "expected WARPSYNC.COLLECTIVE loop: {wloops:?}");
    assert_eq!(wloops[0].header, 1);
    assert_eq!(wloops[0].backedges, vec![2]);
}

// ---------------------------------------------------------------------------
// 4. liveness_sm103a: Table Roles, UR63 vs URZ, UR0..UR254, BUG-040/075
// ---------------------------------------------------------------------------

#[test]
fn vgpu_pipeline_liveness_sm103a_ur63_vs_urz_and_bug040_exclusion() {
    let table = load_sm103a();
    let insns = parse_kernel(
        "    UMOV UR63, 0x42 ;\n\
         UMOV UR200, 0x7 ;\n\
         UMOV URZ, 0x99 ;\n\
         MOV R5, 0x1 ;\n\
         ISETP.NE.U32.AND P2, PT, R5, RZ, PT ;\n\
         UISETP.NE.U32.AND UP3, UPT, UR63, URZ, UPT ;\n\
         @P2 IADD3 R6, PT, PT, R5, UR63, RZ ;\n\
         @UP3 UIADD3 UR201, UPT, UPT, UR200, URZ, URZ ;\n\
         EXIT ;\n",
    );

    let live = liveness_sm103a(&insns, &table);
    assert!(live.unknown_ops.is_empty(), "unexpected unknown ops: {:?}", live.unknown_ops);

    // At point 3 (MOV R5, 0x1): UR63 and UR200 are live-in, URZ (255) is NOT live.
    assert!(live.ulive_in[3].contains(&63), "UR63 is a real sm_103a reg and must be live!");
    assert!(live.ulive_in[3].contains(&200), "UR200 must be live across full UR0..UR254 range!");
    assert!(!live.ulive_in[3].contains(&255), "URZ=255 must never appear in ulive_in!");

    let free_ur = live.free_uniform_regs(3);
    assert!(!free_ur.contains(&63), "live UR63 must NOT be in free_uniform_regs");
    assert!(!free_ur.contains(&200), "live UR200 must NOT be in free_uniform_regs");
    assert!(!free_ur.contains(&255), "URZ=255 must NEVER be in free_uniform_regs");
    assert!(free_ur.contains(&254), "unused UR254 must be available on sm_103a");

    // At point 8 (EXIT): UR63 is dead, so UR63 IS returned as free (real register)!
    let free_ur_exit = live.free_uniform_regs(8);
    assert!(free_ur_exit.contains(&63), "dead UR63 must be returned as a free sm_103a uniform reg");
    assert!(!free_ur_exit.contains(&255), "URZ=255 must never be returned");

    // Predicates P2 and UP3 live at point 6 / 7
    assert!(live.plive[6].0.contains(&2));
    assert!(!live.free_preds(6).contains(&2));
    assert!(!live.free_preds(6).contains(&7));
    assert!(live.uplive[7].0.contains(&3));
    assert!(!live.free_upreds(7).contains(&3));
    assert!(!live.free_upreds(7).contains(&7));

    // BUG-040/075 strict exclusion in free_vector_regs:
    // At point 4, R5 is live. With regcount=64, usable range is R0..=R61 (R62/R63 excluded!).
    let free_r_64 = live.free_vector_regs(4, 64);
    assert!(!free_r_64.contains(&5), "live R5 must be excluded");
    assert!(free_r_64.contains(&61), "R61 must be usable at regcount=64");
    assert!(!free_r_64.contains(&62), "BUG-040/075: R62 (regcount-2) must NEVER be returned");
    assert!(!free_r_64.contains(&63), "BUG-040/075: R63 (regcount-1) must NEVER be returned");

    // With regcount=255, usable range is R0..=R252 (R253/R254/R255 excluded!).
    let free_r_255 = live.free_vector_regs(4, 255);
    assert!(free_r_255.contains(&252));
    assert!(!free_r_255.contains(&253));
    assert!(!free_r_255.contains(&254));
    assert!(!free_r_255.contains(&255));

    // Proof that liveness_sm103a reads table.aux_section("operand_roles") and NOT bundled SM120:
    // A table without `operand_roles` yields unknown ops for register-carrying instructions!
    let empty_table = IsaTable::default();
    let live_empty = liveness_sm103a(&insns, &empty_table);
    assert!(
        !live_empty.unknown_ops.is_empty(),
        "empty IsaTable without operand_roles must NOT fall back to bundled SM120"
    );
}

// ---------------------------------------------------------------------------
// 5. Relocating Cubin Text Patcher (Growth + All 6 EIATTR Remaps + strip_capmerc)
// ---------------------------------------------------------------------------

#[test]
fn vgpu_pipeline_patch_cubin_text_growth_eiattr_remap_and_strip_capmerc() {
    let table = load_sm103a();
    const NOP: u128 = 0x000fc000_00000000_00000000_00007918;
    const EXIT: u128 = 0x000fea00_03800000_00000000_0000794d;

    // Build an initial cubin WITH Mercury sections and 4 instructions (64 bytes).
    let orig_code: Vec<u8> = [NOP, NOP, NOP, EXIT]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let mut base_cubin = build_cubin_mercury_for_arch(
        &[KernelEntry {
            name: "grow_k".into(),
            code: orig_code,
            meta: KernelMeta {
                name: "grow_k".into(),
                regcount: 24,
                exit_offsets: vec![0x30],
                ..Default::default()
            },
            mercury_stub: None,
            opcodes: None,
        }],
        table.ef_flags,
    )
    .expect("build mercury cubin");

    // Inject all 6 positional EIATTR records (0x1c, 0x1d, 0x28, 0x31, 0x34, 0x39) into `.nv.info.grow_k`
    // by building a synthetic `.nv.info.grow_k` and splicing via a same-code pre-patch or direct record setup.
    {
        let cf = CubinFile::from_bytes(base_cubin.clone()).unwrap();
        let info_idx = cf.find_section(".nv.info.grow_k").expect(".nv.info.grow_k");
        let mut sec = NvInfoSection::parse(".nv.info.grow_k", cf.section_bytes(info_idx).unwrap()).unwrap();
        // 0x1d: S2RCTAID at 0x00
        sec.records.push(EiRecord { attr: 0x001d, fmt: EiFmt::SVal, data: 0x00u32.to_le_bytes().to_vec() });
        // 0x28: COOP_GROUP at 0x10
        sec.records.push(EiRecord { attr: 0x0028, fmt: EiFmt::SVal, data: 0x10u32.to_le_bytes().to_vec() });
        // 0x31: INT_WARP_WIDE at 0x20
        sec.records.push(EiRecord { attr: 0x0031, fmt: EiFmt::SVal, data: 0x20u32.to_le_bytes().to_vec() });
        // 0x34: INDIRECT_BRANCH_TARGETS: branch=0x10, reserved=0, count=2, targets=[0x20, 0x30]
        let mut ibt = Vec::new();
        for w in [0x10u32, 0, 2, 0x20, 0x30] {
            ibt.extend_from_slice(&w.to_le_bytes());
        }
        sec.records.push(EiRecord { attr: 0x0034, fmt: EiFmt::SVal, data: ibt });
        // 0x39: MBARRIER_INSTR_OFFSETS: 16B entry (offset=0x20, 0xff, smem=0x100, flags=0x1)
        let mut mb = Vec::new();
        for w in [0x20u32, 0xff, 0x100, 0x1] {
            mb.extend_from_slice(&w.to_le_bytes());
        }
        sec.records.push(EiRecord { attr: 0x0039, fmt: EiFmt::SVal, data: mb });
        // 0x5f: MERCURY_ISA_VERSION (to verify strip_capmerc removes it too)
        sec.records.push(EiRecord { attr: 0x005f, fmt: EiFmt::HVal, data: vec![0x01, 0x01] });

        // Splice updated `.nv.info.grow_k` using ELF header offsets so base_cubin is a valid starting ELF.
        let new_info = sec.to_bytes();
        let e_shoff = u64::from_le_bytes(base_cubin[0x28..0x30].try_into().unwrap()) as usize;
        let sh = e_shoff + info_idx * 64;
        let old_off = u64::from_le_bytes(base_cubin[sh + 24..sh + 32].try_into().unwrap()) as usize;
        let old_sz = u64::from_le_bytes(base_cubin[sh + 32..sh + 40].try_into().unwrap()) as usize;
        let delta = new_info.len() as i64 - old_sz as i64;
        let mut rebuilt = Vec::new();
        rebuilt.extend_from_slice(&base_cubin[..old_off]);
        rebuilt.extend_from_slice(&new_info);
        rebuilt.extend_from_slice(&base_cubin[old_off + old_sz..]);
        let new_shoff = (e_shoff as i64 + delta) as u64;
        rebuilt[0x28..0x30].copy_from_slice(&new_shoff.to_le_bytes());
        let e_phoff = u64::from_le_bytes(rebuilt[0x20..0x28].try_into().unwrap());
        if e_phoff as usize > old_off {
            rebuilt[0x20..0x28].copy_from_slice(&((e_phoff as i64 + delta) as u64).to_le_bytes());
        }
        let e_shnum = u16::from_le_bytes(rebuilt[0x3c..0x3e].try_into().unwrap()) as usize;
        let shoff_u = new_shoff as usize;
        for s in 0..e_shnum {
            let p = shoff_u + s * 64;
            let o = u64::from_le_bytes(rebuilt[p + 24..p + 32].try_into().unwrap()) as usize;
            if s == info_idx {
                rebuilt[p + 32..p + 40].copy_from_slice(&(new_info.len() as u64).to_le_bytes());
            } else if o > old_off {
                rebuilt[p + 24..p + 32].copy_from_slice(&((o as i64 + delta) as u64).to_le_bytes());
            }
        }
        let e_phoff = u64::from_le_bytes(rebuilt[0x20..0x28].try_into().unwrap()) as usize;
        let e_phnum = u16::from_le_bytes(rebuilt[0x38..0x3a].try_into().unwrap()) as usize;
        for p in 0..e_phnum {
            let ph = e_phoff + p * 56;
            let po = u64::from_le_bytes(rebuilt[ph + 8..ph + 16].try_into().unwrap()) as usize;
            if po > old_off {
                rebuilt[ph + 8..ph + 16].copy_from_slice(&((po as i64 + delta) as u64).to_le_bytes());
            }
        }
        base_cubin = rebuilt;
    }

    // Grow `.text.grow_k` from 64B (4 insns) to 160B (10 insns -> 256B aligned!),
    // shifting every original instruction by +0x40 (4 prelude instructions) AND inserting a brand-new EXIT at 0x20!
    let mut new_words = vec![NOP; 10];
    new_words[2] = EXIT; // newly inserted early EXIT at 0x20!
    new_words[7] = EXIT; // original EXIT shifted 0x30 -> 0x70!
    let new_code: Vec<u8> = new_words.iter().flat_map(|w| w.to_le_bytes()).collect();

    let mut pc_map = BTreeMap::new();
    pc_map.insert(0x00, 0x40);
    pc_map.insert(0x10, 0x50);
    pc_map.insert(0x20, 0x60);
    pc_map.insert(0x30, 0x70);

    let patched = patch_cubin_text(
        &base_cubin,
        &TextPatchSpec {
            kernel_name: "grow_k",
            new_code: &new_code,
            old_to_new_pc: &pc_map,
            extra_exit_offsets: &[0x20],
            new_regcount: Some(48),
            strip_capmerc: true,
        },
    )
    .expect("patch_cubin_text with growth + remap + strip_capmerc");

    // Verify ELF structure via `object` crate
    let elf: ElfFile<'_, elf::FileHeader64<Endianness>> =
        ElfFile::parse(patched.as_slice()).expect("valid ELF64");
    let endian = elf.endian();
    let hdr = elf.elf_header();
    let sections = hdr.sections(endian, patched.as_slice()).unwrap();

    let mut text_off = 0u64;
    let mut text_size = 0u64;
    let mut text_idx = 0usize;
    let mut found_capmerc = false;

    for (idx, sec) in sections.enumerate() {
        let name = std::str::from_utf8(sections.section_name(endian, sec).unwrap()).unwrap();
        if name.starts_with(".nv.capmerc") || name.starts_with(".nv.merc.") {
            found_capmerc = true;
        }
        if name == ".text.grow_k" {
            text_idx = idx.0;
            text_off = sec.sh_offset(endian);
            text_size = sec.sh_size(endian);
            assert_eq!(text_off % 128, 0, ".text.grow_k sh_offset must be 128B aligned");
            assert_eq!(text_size, 256, "160B code padded to 128B multiple = 256B");
            assert!(sec.sh_addralign(endian) >= 128);
        }
    }
    assert!(!found_capmerc, "strip_capmerc=true must strip all .nv.capmerc.* / .nv.merc.* sections");
    assert_eq!(&patched[text_off as usize..text_off as usize + new_code.len()], new_code.as_slice());

    // Verify PHDR covering `.text.grow_k` matches new offset & size
    let phdrs = hdr.program_headers(endian, patched.as_slice()).unwrap();
    let text_phdr = phdrs
        .iter()
        .find(|p| p.p_type(endian) == elf::PT_LOAD && p.p_offset(endian) == text_off)
        .expect("PT_LOAD for .text.grow_k");
    assert_eq!(text_phdr.p_filesz(endian), text_size);
    assert_eq!(text_phdr.p_memsz(endian), text_size);

    // Verify matching kernel symbol st_size == text_size
    let symtab = sections
        .iter()
        .find(|s| s.sh_type(endian) == elf::SHT_SYMTAB)
        .expect(".symtab");
    let sym_data = symtab.data(endian, patched.as_slice()).unwrap();
    let mut found_func_sym = false;
    for chunk in sym_data.chunks_exact(24) {
        let st_info = chunk[4];
        let st_shndx = u16::from_le_bytes(chunk[6..8].try_into().unwrap()) as usize;
        let st_size = u64::from_le_bytes(chunk[16..24].try_into().unwrap());
        if st_shndx == text_idx && (st_info & 0x0f) == elf::STT_FUNC {
            assert_eq!(st_size, text_size);
            found_func_sym = true;
        }
    }
    assert!(found_func_sym, "kernel STT_FUNC symbol must match new text_size");

    // Verify EIATTR_REGCOUNT updated to 48
    let meta = cubit::eiattr::parse_cubin_metadata(&patched).expect("parse_cubin_metadata");
    assert_eq!(meta["grow_k"].regcount, 48);

    // Verify ALL 6 positional EIATTR records remapped accurately & 0x5f stripped!
    let cf_out = CubinFile::from_bytes(patched.clone()).unwrap();
    let info_idx = cf_out.find_section(".nv.info.grow_k").unwrap();
    let info = NvInfoSection::parse(".nv.info.grow_k", cf_out.section_bytes(info_idx).unwrap()).unwrap();
    assert!(info.records.iter().all(|r| r.attr != 0x005f), "0x5f must be stripped");

    let u32s = |attr: u16| -> Vec<u32> {
        let r = info.records.iter().find(|r| r.attr == attr).unwrap_or_else(|| panic!("missing attr {attr:#x}"));
        r.data.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
    };
    assert_eq!(u32s(0x001c), vec![0x20, 0x70], "0x1c EXIT_INSTR_OFFSETS remapped + new EXIT added");
    assert_eq!(u32s(0x001d), vec![0x40], "0x1d S2RCTAID remapped 0x00 -> 0x40");
    assert_eq!(u32s(0x0028), vec![0x50], "0x28 COOP_GROUP remapped 0x10 -> 0x50");
    assert_eq!(u32s(0x0031), vec![0x60], "0x31 INT_WARP_WIDE remapped 0x20 -> 0x60");
    assert_eq!(u32s(0x0034), vec![0x50, 0, 2, 0x60, 0x70], "0x34 INDIRECT_BRANCH_TARGETS remapped");
    assert_eq!(u32s(0x0039), vec![0x60, 0xff, 0x100, 0x1], "0x39 MBARRIER remapped preserving trailing fields");
}

// ---------------------------------------------------------------------------
// 6. Negative Control: Injecting `__raw__` MUST Return SFI_REJECTED_UNSUPPORTED_OP
// ---------------------------------------------------------------------------

#[test]
fn vgpu_pipeline_negative_control_raw_rejected_fail_closed() {
    let table = load_sm103a();
    let cfg = PipelineConfig::sm103a_default();

    // (a) Direct IR injection of `__raw__` into `assemble_and_legalize`
    let mut insns = parse_kernel("    MOV R4, 0x1 ;\n    EXIT ;\n");
    insns.insert(
        1,
        Instruction {
            addr: 0x10,
            opcode: "__raw__".into(),
            opcode_full: "__raw__".into(),
            key: String::new(),
            guard: None,
            operands: Vec::new(),
            modifiers: Vec::new(),
            ctrl: ControlCode::default(),
            hand_sched: true,
            rsd: None,
            raw_text: "__raw__0xdeadbeefcafebabe0123456789abcdef".into(),
        },
    );
    let err = assemble_and_legalize(&insns, &table, &cfg).unwrap_err();
    assert!(
        matches!(err, SfiError::RejectedUnsupportedOp { offset: 0x10, ref opcode, .. } if opcode == "__raw__"),
        "expected RejectedUnsupportedOp, got {err:?}"
    );
    assert!(
        err.to_string().contains(SFI_REJECTED_UNSUPPORTED_OP),
        "error display must carry canonical code: {err}"
    );

    // (b) Binary cubin injection of an undecodable 128-bit word into `.text.<K>`
    const NOP: u128 = 0x000fc000_00000000_00000000_00007918;
    const EXIT: u128 = 0x000fea00_03800000_00000000_0000794d;
    const BOGUS_RAW: u128 = 0xdeadbeef_cafebabe_01234567_89abffff;
    let code: Vec<u8> = [NOP, BOGUS_RAW, EXIT]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let cubin_bytes = build_cubin_for_arch(
        &[KernelEntry {
            name: "neg_ctrl".into(),
            code,
            meta: KernelMeta {
                name: "neg_ctrl".into(),
                regcount: 16,
                exit_offsets: vec![0x20],
                ..Default::default()
            },
            mercury_stub: None,
            opcodes: None,
        }],
        table.ef_flags,
    )
    .unwrap();

    // Unchecked decode tracks raw_words explicitly (build_cubin_for_arch pads to 128B = 8 words)
    let decoded = decode_cubin_kernels(&cubin_bytes, &table).expect("lossless decode");
    assert_eq!(decoded[0].raw_words, vec![(0x10, BOGUS_RAW)]);
    assert_eq!(decoded[0].total_words, 8);
    assert_eq!(decoded[0].strict_exact_words, 7);
    assert!(!check_strict_roundtrip(&decoded[0], &table).passed);

    // Fail-closed decode rejects with SFI_REJECTED_UNSUPPORTED_OP!
    let dec_err = decode_cubin_kernels_with_config(&cubin_bytes, &table, &cfg).unwrap_err();
    assert!(
        matches!(dec_err, SfiError::RejectedUnsupportedOp { offset: 0x10, ref opcode, .. } if opcode == "__raw__"),
        "expected RejectedUnsupportedOp on binary __raw__, got {dec_err:?}"
    );
    assert!(dec_err.to_string().contains(SFI_REJECTED_UNSUPPORTED_OP));
}
