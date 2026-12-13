//! Track A (`exp01_cubit_api_census`) unit tests & regression gate for `cubit::vgpu_pipeline`.

use cubit::eiattr::{EiFmt, EiRecord, KernelMeta, NvInfoSection};
use cubit::elf::CubinFile;
use cubit::elf_builder::{build_cubin_for_arch, build_cubin_mercury_for_arch, KernelEntry};
use cubit::ir::{ControlCode, Instruction};
use cubit::sass_file::parse_sass_file_str_strict;
use cubit::table::IsaTable;
use cubit::vgpu_pipeline::{
    assemble_and_legalize, check_strict_roundtrip, decode_cubin_kernels,
    decode_cubin_kernels_only_with_index, decode_cubin_kernels_with_config,
    decode_cubin_kernels_with_index, liveness_sm103a, natural_loops_cfg, patch_cubin_text,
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

// ---------------------------------------------------------------------------
// 7. PI Audit + Bugbot Regression Tests (Bugs 1..8)
// ---------------------------------------------------------------------------

#[test]
fn audit_bug1_reg_xfer_ldtm_desc_tma_wide_atomics_pred_dest_and_shadow() {
    use cubit::vgpu_pipeline::check_regcount_shadow_hard;
    let table = load_sm103a();

    // (a) LDTM.x8 writes R56..=R63 and reads tmem[UR5] -> shadow caught at regcount=64!
    let ldtm = parse_kernel("    LDTM.x8 R56, tmem[UR5] ;\n    EXIT ;\n");
    let live = liveness_sm103a(&ldtm, &table);
    for r in 56..=63u8 {
        assert!(live.rdefs[0].contains(&r), "LDTM.x8 missing R{r}: {:?}", live.rdefs[0]);
    }
    assert!(live.uuses[0].contains(&5), "LDTM.x8 missing tmem[UR5]: {:?}", live.uuses[0]);
    assert!(matches!(
        check_regcount_shadow_hard(&ldtm, &table, 64),
        Err(SfiError::RegcountShadowViolation { regcount: 64, ref shadowed_regs }) if shadowed_regs == &[62, 63]
    ));

    // (b) STTM.x4 reads R60..=R63 and tmem[UR6] -> shadow caught at regcount=64!
    let sttm = parse_kernel("    STTM.x4 tmem[UR6], R60 ;\n    EXIT ;\n");
    let live_s = liveness_sm103a(&sttm, &table);
    for r in 60..=63u8 {
        assert!(live_s.ruses[0].contains(&r), "STTM.x4 missing R{r}: {:?}", live_s.ruses[0]);
    }
    assert!(live_s.uuses[0].contains(&6));
    assert!(matches!(
        check_regcount_shadow_hard(&sttm, &table, 64),
        Err(SfiError::RegcountShadowViolation { regcount: 64, ref shadowed_regs }) if shadowed_regs == &[62, 63]
    ));

    // (c) Operand::Desc inserts BOTH ur_idx:ur_idx+1 AND base_reg:base_reg+1 -> R62 caught at rc=64!
    let desc = parse_kernel("    LDG.E R0, desc[UR8][R61.64] ;\n    EXIT ;\n");
    let live_d = liveness_sm103a(&desc, &table);
    assert!(live_d.uuses[0].contains(&8) && live_d.uuses[0].contains(&9), "{:?}", live_d.uuses[0]);
    assert!(live_d.ruses[0].contains(&61) && live_d.ruses[0].contains(&62), "{:?}", live_d.ruses[0]);
    assert!(matches!(
        check_regcount_shadow_hard(&desc, &table, 64),
        Err(SfiError::RegcountShadowViolation { regcount: 64, ref shadowed_regs }) if shadowed_regs == &[62]
    ));

    // (d) tcgen05 / TMA: UTMALDG.2D, UTMASTG.3D, UTCQMMA 7-op, UTCATOMSWS (DEF not USE!)
    let tma_tc = parse_kernel(
        "    UTMALDG.2D [UR10], [UR20] ;\n\
         UTMASTG.3D [UR30], [UR40] ;\n\
         UTCQMMA gdesc[UR38], gdesc[UR36], tmem[UR24], tmem[UR74], idesc[UR75], tmem[UR14], UPT ;\n\
         UTCATOMSWS.FIND_AND_SET UP0, UR12, UR14 ;\n\
         UTCATOMSWS.AND URZ, UR16 ;\n\
         EXIT ;\n",
    );
    let lt = liveness_sm103a(&tma_tc, &table);
    // UTMALDG.2D: UR10 (smem), UR11 (mbar), UR12..UR13 (2D coords), UR20..UR21 (tmap pair)
    for u in [10u8, 11, 12, 13, 20, 21] {
        assert!(lt.uuses[0].contains(&u), "UTMALDG.2D missing UR{u}: {:?}", lt.uuses[0]);
    }
    // UTMASTG.3D: UR30 (smem), UR31..UR33 (3D coords), UR40..UR41 (tmap pair)
    for u in [30u8, 31, 32, 33, 40, 41] {
        assert!(lt.uuses[1].contains(&u), "UTMASTG.3D missing UR{u}: {:?}", lt.uuses[1]);
    }
    // UTCQMMA 7-op: gdesc pairs + tmem + idesc + sf_tmem_pair UR14:UR15
    for u in [38u8, 39, 36, 37, 24, 74, 75, 14, 15] {
        assert!(lt.uuses[2].contains(&u), "UTCQMMA missing UR{u}: {:?}", lt.uuses[2]);
    }
    // UTCATOMSWS.FIND_AND_SET UP0, UR12, UR14: UR12 is DEF, NOT use!
    assert!(lt.udefs[3].contains(&12) && !lt.uuses[3].contains(&12), "UTCATOMSWS UR12 must be DEF only");
    assert!(lt.uuses[3].contains(&14));
    // UTCATOMSWS.AND URZ, UR16: URZ defines nothing, UR16 is use
    assert!(lt.udefs[4].is_empty() && lt.uuses[4].contains(&16));

    // (e) 64-bit sources (IADD.64, MOV.64, ISETP.*.U64, BRX, DFMA, FFMA2, HMMA) + vector atomics
    let wide = parse_kernel(
        "    IADD.64 R28, R28, UR4 ;\n\
         ISETP.GT.U64.AND P0, PT, R61, UR6, PT ;\n\
         DFMA R4, R6, R8, R4 ;\n\
         FFMA2 R10, R12, R14, R10 ;\n\
         ATOMG.E.ADD.F32x2.STRONG.GPU PT, R61, desc[UR8][R2.64], R16 ;\n\
         ATOMG.E.ADD.F32x4.STRONG.GPU PT, R60, desc[UR8][R2.64], R20 ;\n\
         EXIT ;\n",
    );
    let lw = liveness_sm103a(&wide, &table);
    assert!(lw.rdefs[0].contains(&28) && lw.rdefs[0].contains(&29));
    assert!(lw.ruses[0].contains(&28) && lw.ruses[0].contains(&29));
    assert!(lw.uuses[0].contains(&4) && lw.uuses[0].contains(&5));
    assert!(lw.ruses[1].contains(&61) && lw.ruses[1].contains(&62));
    assert!(lw.uuses[1].contains(&6) && lw.uuses[1].contains(&7));
    assert!(lw.rdefs[2].contains(&4) && lw.rdefs[2].contains(&5));
    assert!(lw.ruses[2].contains(&6) && lw.ruses[2].contains(&7) && lw.ruses[2].contains(&8) && lw.ruses[2].contains(&9));
    assert!(lw.rdefs[3].contains(&10) && lw.rdefs[3].contains(&11));
    assert!(lw.ruses[3].contains(&12) && lw.ruses[3].contains(&13) && lw.ruses[3].contains(&14) && lw.ruses[3].contains(&15));
    // ATOMG F32x2 -> 2 regs, F32x4 -> 4 regs
    assert!(lw.rdefs[4].contains(&61) && lw.rdefs[4].contains(&62));
    assert!(lw.ruses[4].contains(&16) && lw.ruses[4].contains(&17));
    for r in 60..=63u8 {
        assert!(lw.rdefs[5].contains(&r), "ATOMG.F32x4 missing R{r}");
    }
    for r in 20..=23u8 {
        assert!(lw.ruses[5].contains(&r), "ATOMG.F32x4 data missing R{r}");
    }
    assert!(matches!(
        check_regcount_shadow_hard(&wide[..2], &table, 64),
        Err(SfiError::RegcountShadowViolation { regcount: 64, ref shadowed_regs }) if shadowed_regs == &[62]
    ));

    // (f) Pred-dest forms: LOP3 Pd, Rd / ULOP3 UPd, URd / R2UR Pd, URd, Rs -> operand 1 is DEF!
    let pforms = parse_kernel(
        "    LOP3.LUT P1, R10, R2, R3, RZ, 0xc0, !PT ;\n\
         ULOP3.LUT UP1, UR63, UR2, URZ, URZ, 0xc0, !UPT ;\n\
         R2UR P2, UR10, R4 ;\n\
         EXIT ;\n",
    );
    let lp = liveness_sm103a(&pforms, &table);
    assert!(lp.rdefs[0].contains(&10) && !lp.ruses[0].contains(&10), "LOP3 Pd, Rd must DEF R10 only");
    assert!(lp.udefs[1].contains(&63) && !lp.uuses[1].contains(&63), "ULOP3 UPd, UR63 must DEF UR63 only");
    assert!(lp.udefs[2].contains(&10) && !lp.uuses[2].contains(&10), "R2UR Pd, UR10, R4 must DEF UR10 only");
    assert!(lp.ruses[2].contains(&4));
}

#[test]
fn audit_bug2_upred_key_separation_in_scheduling_pass() {
    use cubit::scheduling_pass::{report_hazards, report_hazards_on_paths, schedule_with_config, SchedPassConfig};

    // Unwaited UP0 produced by UTCATOMSWS (wb=0) read by @UP0 UIADD3 must be detected by BOTH
    // report_hazards (text walk) and report_hazards_on_paths (CFG walk), plus high UR200!
    let insns = parse_kernel(
        "    [B------:R-:W0:Y:S01] UTCATOMSWS.FIND_AND_SET UP0, UR200, UR14 ;\n\
         [B------:R-:W-:-:S01] @UP0 UIADD3 UR16, UPT, UPT, UR200, 0x1, URZ ;\n\
         [B------:R-:W-:Y:S05] EXIT ;\n",
    );
    let text_haz = report_hazards(&insns);
    let text_msgs: Vec<&str> = text_haz.iter().map(|h| h.msg.as_str()).collect();
    assert!(
        text_msgs.iter().any(|m| m.contains("UP0")),
        "hazards_in_text_order must catch unwaited UP0 RAW: {text_msgs:?}"
    );
    assert!(
        text_msgs.iter().any(|m| m.contains("UR200")),
        "hazards_in_text_order must catch unwaited UR200 RAW: {text_msgs:?}"
    );

    // On a branch path where text walk doesn't see the backedge/diamond, report_hazards_on_paths
    // must cover UR0..UR254 AND UP0..UP6 (256..263).
    let path_insns = parse_kernel(
        "    [B------:R-:W-:-:S01] BRA L_prod ;\n\
         L_use:\n\
         [B------:R-:W-:-:S01] @UP0 UIADD3 UR16, UPT, UPT, UR200, 0x1, URZ ;\n\
         [B------:R-:W-:Y:S05] EXIT ;\n\
         L_prod:\n\
         [B------:R-:W0:Y:S01] UTCATOMSWS.FIND_AND_SET UP0, UR200, UR14 ;\n\
         [B------:R-:W-:-:S01] BRA L_use ;\n",
    );
    let path_haz = report_hazards_on_paths(&path_insns);
    let path_msgs: Vec<&str> = path_haz.added.iter().map(|h| h.msg.as_str()).collect();
    assert!(
        path_msgs.iter().any(|m| m.contains("UP0")),
        "report_hazards_on_paths must catch unwaited UP0 on CFG path: {path_msgs:?}"
    );
    assert!(
        path_msgs.iter().any(|m| m.contains("UR200")),
        "report_hazards_on_paths must catch unwaited UR200 (>= 72) on CFG path: {path_msgs:?}"
    );

    // sched2_raw_deficit: UP0 must read ureg_defs[256], NOT vector pred_defs[0] (P0)!
    let mut sched_insns = parse_kernel(
        "    ISETP.NE.U32.AND P0, PT, R4, RZ, PT ;\n\
         MOV R5, 0x1 ;\n\
         MOV R6, 0x2 ;\n\
         UISETP.NE.U32.AND UP0, UPT, UR4, URZ, UPT ;\n\
         @UP0 UIADD3 UR7, UPT, UPT, UR4, 0x1, URZ ;\n\
         EXIT ;\n",
    );
    let table = load_sm103a();
    schedule_with_config(
        &mut sched_insns,
        Some(&table),
        SchedPassConfig {
            sched2: true,
            dep_legaliser_follows: false,
            sync_classes: true,
        },
    );
    // UISETP at index 3 must be charged the uniform RAW deficit for @UP0 at index 4 (not elapsed from P0 at index 0!).
    assert!(
        sched_insns[3].ctrl.stall >= 4,
        "UISETP->@UP0 must use ureg_defs[UP0] not pred_defs[P0]: stall={}",
        sched_insns[3].ctrl.stall
    );
}

#[test]
fn audit_bug3_sync_class_ur63_vs_urz_in_ulop3() {
    let ins = parse_kernel("    ULOP3.LUT UP0, UR63, UR1, URZ, URZ, 0xc0, !UPT ;\n    EXIT ;\n");
    let (defs, uses) = cubit::sync_class::certified_xfer(&ins[0]).expect("certified_xfer");
    assert!(defs.contains(&(true, 63)), "UR63 must be in defs: {defs:?}");
    assert!(
        !uses.contains(&(true, 63)),
        "URZ (num=63, is_zero=true) must NOT falsely trigger read_elsewhere for real UR63: {uses:?}"
    );
    assert!(uses.contains(&(true, 1)));
}

#[test]
fn audit_bug4_ctrl_reinjection_preserves_vendor_utc_ctrl_and_hand_sched_rsd() {
    let table = load_sm103a();

    // (a) Non-frozen UTCQMMA must retain its BUG-103/105 vendor ctrl word, NOT get overwritten by insn.ctrl!
    let tc_insns = parse_kernel(
        "    UMOV UR8, 0x0 ;\n\
         UMOV UR10, 0x0 ;\n\
         UMOV UR14, 0x0 ;\n\
         UMOV UR24, 0x0 ;\n\
         UMOV UR36, 0x0 ;\n\
         UMOV UR38, 0x0 ;\n\
         UMOV UR74, 0x0 ;\n\
         UMOV UR75, 0x0 ;\n\
         UTCQMMA gdesc[UR38], gdesc[UR36], tmem[UR24], tmem[UR74], idesc[UR75], tmem[UR14], UPT ;\n\
         EXIT ;\n",
    );
    let cfg = PipelineConfig::sm103a_default();
    let res = assemble_and_legalize(&tc_insns, &table, &cfg).expect("assemble UTCQMMA");
    let utc_idx = res.instructions.iter().position(|i| i.opcode == "UTCQMMA").unwrap();
    let expected_vendor_ctrl = cubit::ctrl_class::utc_mma_vendor_ctrl(&res.instructions[utc_idx])
        .expect("UTCQMMA has vendor ctrl");
    let emitted = u128::from_le_bytes(res.code_bytes[utc_idx * 16..utc_idx * 16 + 16].try_into().unwrap());
    let emitted_ctrl = cubit::scheduling::decode_sched_upper32((emitted >> 96) as u32);
    assert_eq!(
        emitted_ctrl, expected_vendor_ctrl,
        "reinjection must NOT clobber BUG-103/105 utc_mma_vendor_ctrl!"
    );

    // (b) Hand-scheduled static-ctrl instruction with `!rsd` inside sched bits [121:105] must NOT be clobbered!
    let mut mixed = parse_kernel(
        "    MOV R4, 0x1 ;\n\
         [B------:R-:W-:-:S05] EXIT ;\n",
    );
    // Flip bit 105 (LSB of stall field) via explicit !rsd on the frozen EXIT
    mixed[1].rsd = Some(vec![(105, 0)]);
    let mut cfg_rsd = PipelineConfig::sm103a_default();
    cfg_rsd.fail_closed_on_raw = false;
    let res2 = assemble_and_legalize(&mixed, &table, &cfg_rsd).expect("assemble with hand_sched rsd");
    let exit_word = u128::from_le_bytes(res2.code_bytes[16..32].try_into().unwrap());
    assert_eq!((exit_word >> 105) & 1, 0, "hand_sched !rsd bit inside [121:105] must survive untouched");
}

#[test]
fn audit_bug5_hold_operands_settle_reuse_flow_legality_and_encoder_env_free() {
    let table = load_sm103a();
    let cfg = PipelineConfig::sm103a_default();

    // (a) hold_operands: ULEA -> UMOV overwriting UR5 must get stall >= 3 (UNIFORM_OPERAND_HOLD)!
    let hold_insns = parse_kernel(
        "    UMOV UR4, 0x10 ;\n\
         UMOV UR5, 0x20 ;\n\
         ULEA UR4, UR5, UR4, 0x18 ;\n\
         UMOV UR5, 0xffffffff ;\n\
         EXIT ;\n",
    );
    let res = assemble_and_legalize(&hold_insns, &table, &cfg).expect("assemble ULEA->UMOV");
    assert!(
        res.instructions[2].ctrl.stall >= cubit::sync_class::UNIFORM_OPERAND_HOLD,
        "hold_operands must hold ULEA stall >= 3 before UMOV UR5: got S{:02}",
        res.instructions[2].ctrl.stall
    );
    // (b) legality_report MUST carry the flow object (include_flow = true)
    assert!(
        res.legality_report.get("flow").is_some(),
        "assemble_and_legalize legality_report must include `flow`"
    );

    // (c) settle_reuse: a non-frozen instruction with `.reuse` raised to stall >= 3 must drop `.reuse`!
    let reuse_insns = parse_kernel(
        "    MOV R4, 0x1 ;\n\
         MOV R5, 0x2 ;\n\
         IMAD R6, R4.reuse, 0x3, R5 ;\n\
         IMAD R7, R6, 0x5, R4 ;\n\
         EXIT ;\n",
    );
    let res_r = assemble_and_legalize(&reuse_insns, &table, &cfg).expect("assemble reuse");
    assert!(res_r.instructions[2].ctrl.stall >= 3);
    assert!(
        !res_r.instructions[2]
            .operands
            .iter()
            .any(|o| matches!(o, cubit::ir::Operand::Reg { reuse: true, .. })),
        "settle_reuse must clear `.reuse` when stall >= 3"
    );

    // (d) Flow / WAW hazard on a non-frozen instruction MUST fail closed in step 5!
    // Build a partially frozen kernel where we turn off the scheduler so an unwaited load RAW
    // + flow hazard survives to step 5 and gets caught!
    let bad_insns = parse_kernel(
        "    [B------:R-:W0:Y:S05] LDG.E R4, desc[UR8][R2.64] ;\n\
         IADD3 R5, PT, PT, R4, 0x1, RZ ;\n\
         [B------:R-:W-:Y:S05] EXIT ;\n",
    );
    let mut cfg_nosched = PipelineConfig::sm103a_default();
    cfg_nosched.run_scheduler = false;
    cfg_nosched.dep_latency_sm103a = None;
    cfg_nosched.enable_sched2 = false;
    let err = assemble_and_legalize(&bad_insns, &table, &cfg_nosched).unwrap_err();
    assert!(
        matches!(err, SfiError::LegalityViolation { .. }),
        "unwaited RAW/flow hazard must be rejected by step 5 legality check, got {err:?}"
    );
}

#[test]
fn audit_bug6_fail_closed_rejects_rsd_and_propagates_nv_info_errors() {
    let table = load_sm103a();
    let cfg = PipelineConfig::sm103a_default();

    // (a) Non-empty insn.rsd must be rejected by assemble_and_legalize under fail_closed_on_raw=true
    let mut insns = parse_kernel("    MOV R4, 0x1 ;\n    EXIT ;\n");
    insns[0].rsd = Some(vec![(72, 1)]);
    let err = assemble_and_legalize(&insns, &table, &cfg).unwrap_err();
    assert!(
        matches!(err, SfiError::RejectedUnsupportedOp { offset: 0, .. }),
        "expected RejectedUnsupportedOp for !rsd overlay, got {err:?}"
    );
    assert!(err.to_string().contains(SFI_REJECTED_UNSUPPORTED_OP));

    // (b) Corrupt `.nv.info.<K>` section in cubin must propagate SfiError::ElfError (not unwrap_or_default)
    const NOP: u128 = 0x000fc000_00000000_00000000_00007918;
    const EXIT: u128 = 0x000fea00_03800000_00000000_0000794d;
    let code: Vec<u8> = [NOP, EXIT].iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut cubin_bytes = build_cubin_for_arch(
        &[KernelEntry {
            name: "bad_info".into(),
            code,
            meta: KernelMeta {
                name: "bad_info".into(),
                regcount: 16,
                exit_offsets: vec![0x10],
                ..Default::default()
            },
            mercury_stub: None,
            opcodes: None,
        }],
        table.ef_flags,
    )
    .unwrap();
    // Corrupt first format byte of `.nv.info.bad_info` to unknown format 0xfe
    let cf = CubinFile::from_bytes(cubin_bytes.clone()).unwrap();
    let info_idx = cf.find_section(".nv.info.bad_info").unwrap();
    let e_shoff = u64::from_le_bytes(cubin_bytes[0x28..0x30].try_into().unwrap()) as usize;
    let sec_off = u64::from_le_bytes(cubin_bytes[e_shoff + info_idx * 64 + 24..e_shoff + info_idx * 64 + 32].try_into().unwrap()) as usize;
    cubin_bytes[sec_off] = 0xfe;

    let err = decode_cubin_kernels(&cubin_bytes, &table).unwrap_err();
    assert!(
        matches!(err, SfiError::ElfError(_)),
        "corrupt .nv.info must propagate SfiError::ElfError, got {err:?}"
    );
}

#[test]
fn audit_bug7_patch_cubin_text_hardening() {
    let table = load_sm103a();
    const NOP: u128 = 0x000fc000_00000000_00000000_00007918;
    const EXIT: u128 = 0x000fea00_03800000_00000000_0000794d;

    // Build a 2-kernel mercury cubin where BOTH kernels have the exact same original text size
    let orig_code: Vec<u8> = [NOP, EXIT].iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut base = build_cubin_mercury_for_arch(
        &[
            KernelEntry {
                name: "k_target".into(),
                code: orig_code.clone(),
                meta: KernelMeta { name: "k_target".into(), regcount: 24, exit_offsets: vec![0x10], ..Default::default() },
                mercury_stub: None,
                opcodes: None,
            },
            KernelEntry {
                name: "k_other".into(),
                code: orig_code.clone(),
                meta: KernelMeta { name: "k_other".into(), regcount: 20, exit_offsets: vec![0x10], ..Default::default() },
                mercury_stub: None,
                opcodes: None,
            },
        ],
        table.ef_flags,
    )
    .unwrap();

    // (a) Missing positional EIATTR offset in old_to_new_pc MUST fail closed with SfiError::ElfError!
    let empty_map = BTreeMap::new();
    let err_missing = patch_cubin_text(
        &base,
        &TextPatchSpec {
            kernel_name: "k_target",
            new_code: &orig_code,
            old_to_new_pc: &empty_map,
            extra_exit_offsets: &[],
            new_regcount: None,
            strip_capmerc: false,
        },
    )
    .unwrap_err();
    assert!(
        matches!(err_missing, SfiError::ElfError(ref m) if m.contains("missing from old_to_new_pc")),
        "missing positional EIATTR offset must fail closed: {err_missing:?}"
    );

    // (b) Inject EIATTR_MERCURY_ISA_VERSION (0x5f) into BOTH `.nv.info.k_target` and `.nv.info.k_other`,
    //     and verify strip_capmerc=true strips 0x5f from BOTH sections (not just k_target)!
    {
        for kname in ["k_target", "k_other"] {
            let cf = CubinFile::from_bytes(base.clone()).unwrap();
            let sec_name = format!(".nv.info.{kname}");
            let idx = cf.find_section(&sec_name).unwrap();
            let mut sec = NvInfoSection::parse(&sec_name, cf.section_bytes(idx).unwrap()).unwrap();
            sec.records.push(EiRecord { attr: 0x005f, fmt: EiFmt::HVal, data: vec![0x01, 0x01] });
            let new_bytes = sec.to_bytes();
            let e_shoff = u64::from_le_bytes(base[0x28..0x30].try_into().unwrap()) as usize;
            let sh = e_shoff + idx * 64;
            let old_off = u64::from_le_bytes(base[sh + 24..sh + 32].try_into().unwrap()) as usize;
            let old_sz = u64::from_le_bytes(base[sh + 32..sh + 40].try_into().unwrap()) as usize;
            let delta = new_bytes.len() as i64 - old_sz as i64;
            let mut rebuilt = Vec::new();
            rebuilt.extend_from_slice(&base[..old_off]);
            rebuilt.extend_from_slice(&new_bytes);
            rebuilt.extend_from_slice(&base[old_off + old_sz..]);
            let new_shoff = (e_shoff as i64 + delta) as u64;
            rebuilt[0x28..0x30].copy_from_slice(&new_shoff.to_le_bytes());
            let e_phoff = u64::from_le_bytes(rebuilt[0x20..0x28].try_into().unwrap());
            if e_phoff as usize > old_off {
                rebuilt[0x20..0x28].copy_from_slice(&((e_phoff as i64 + delta) as u64).to_le_bytes());
            }
            let e_shnum = u16::from_le_bytes(rebuilt[0x3c..0x3e].try_into().unwrap()) as usize;
            for s in 0..e_shnum {
                let p = new_shoff as usize + s * 64;
                let o = u64::from_le_bytes(rebuilt[p + 24..p + 32].try_into().unwrap()) as usize;
                if s == idx {
                    rebuilt[p + 32..p + 40].copy_from_slice(&(new_bytes.len() as u64).to_le_bytes());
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
            base = rebuilt;
        }
    }

    let grown: Vec<u8> = [NOP, NOP, NOP, NOP, NOP, NOP, NOP, NOP, NOP, EXIT]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let mut pc_map = BTreeMap::new();
    pc_map.insert(0x00, 0x00);
    pc_map.insert(0x10, 0x90);

    let patched = patch_cubin_text(
        &base,
        &TextPatchSpec {
            kernel_name: "k_target",
            new_code: &grown,
            old_to_new_pc: &pc_map,
            extra_exit_offsets: &[],
            new_regcount: Some(40),
            strip_capmerc: true,
        },
    )
    .expect("multi-kernel patch with strip_capmerc");

    let cf_out = CubinFile::from_bytes(patched.clone()).unwrap();
    for kname in ["k_target", "k_other"] {
        let sname = format!(".nv.info.{kname}");
        let idx = cf_out.find_section(&sname).unwrap();
        let sec = NvInfoSection::parse(&sname, cf_out.section_bytes(idx).unwrap()).unwrap();
        assert!(
            sec.records.iter().all(|r| r.attr != 0x005f),
            "strip_capmerc must strip 0x5f from ALL .nv.info.* sections (failed on {sname})"
        );
    }
    let meta = cubit::eiattr::parse_cubin_metadata(&patched).unwrap();
    assert_eq!(meta["k_target"].regcount, 40);
    assert_eq!(meta["k_other"].regcount, 20, "k_other regcount must stay untouched");

    // Verify `.debug_frame` FDE isolation via `.rela.debug_frame`: both kernels started with
    // identical FDE addr_range == 32, and ONLY k_target's FDE grew to 256 while k_other stays 32!
    let fde_ranges_of = |bytes: &[u8]| -> Vec<u64> {
        let cf = CubinFile::from_bytes(bytes.to_vec()).unwrap();
        let Some(df_idx) = cf.find_section(".debug_frame") else { return Vec::new() };
        let df = cf.section_bytes(df_idx).unwrap();
        let mut ranges = Vec::new();
        let mut pos = 0usize;
        while pos + 36 <= df.len() {
            let marker = u32::from_le_bytes(df[pos..pos + 4].try_into().unwrap());
            if marker != 0xFFFF_FFFF { break; }
            let length = u64::from_le_bytes(df[pos + 4..pos + 12].try_into().unwrap()) as usize;
            let cie_id = u64::from_le_bytes(df[pos + 12..pos + 20].try_into().unwrap());
            if cie_id != u64::MAX {
                ranges.push(u64::from_le_bytes(df[pos + 28..pos + 36].try_into().unwrap()));
            }
            pos += 12 + length;
        }
        ranges
    };
    let before_ranges = fde_ranges_of(&base);
    let after_ranges = fde_ranges_of(&patched);
    assert_eq!(before_ranges, vec![32, 32], "both FDEs start at identical size 32");
    assert_eq!(after_ranges, vec![256, 32], "only k_target's FDE should update via .rela.debug_frame");

    // Verify helper STT_FUNC symbol with st_value > 0 in `.text.k_target` is NOT resized!
    {
        let mut with_helper = base.clone();
        let cf_h = CubinFile::from_bytes(with_helper.clone()).unwrap();
        let sym_idx = cf_h.find_section(".symtab").unwrap();
        let text_idx = cf_h.find_section(".text.k_target").unwrap();
        let e_shoff = u64::from_le_bytes(with_helper[0x28..0x30].try_into().unwrap()) as usize;
        let sym_off = u64::from_le_bytes(with_helper[e_shoff + sym_idx * 64 + 24..e_shoff + sym_idx * 64 + 32].try_into().unwrap()) as usize;
        let sym_sz = u64::from_le_bytes(with_helper[e_shoff + sym_idx * 64 + 32..e_shoff + sym_idx * 64 + 40].try_into().unwrap()) as usize;
        // Turn the `k_other` STT_FUNC symbol into a synthetic non-entry helper at st_value=0x10 inside `.text.k_target`
        let mut helper_slot = None;
        for i in 0..(sym_sz / 24) {
            let so = sym_off + i * 24;
            let st_info = with_helper[so + 4];
            let st_shndx = u16::from_le_bytes(with_helper[so + 6..so + 8].try_into().unwrap()) as usize;
            if (st_info & 0x0f) == elf::STT_FUNC && st_shndx != text_idx {
                with_helper[so + 6..so + 8].copy_from_slice(&(text_idx as u16).to_le_bytes());
                with_helper[so + 8..so + 16].copy_from_slice(&0x10u64.to_le_bytes());
                with_helper[so + 16..so + 24].copy_from_slice(&16u64.to_le_bytes());
                helper_slot = Some(i);
                break;
            }
        }
        let helper_i = helper_slot.expect("found second STT_FUNC slot");
        let patched_h = patch_cubin_text(
            &with_helper,
            &TextPatchSpec {
                kernel_name: "k_target",
                new_code: &grown,
                old_to_new_pc: &pc_map,
                extra_exit_offsets: &[],
                new_regcount: Some(40),
                strip_capmerc: false,
            },
        )
        .unwrap();
        let cf_ph = CubinFile::from_bytes(patched_h.clone()).unwrap();
        let sym_idx2 = cf_ph.find_section(".symtab").unwrap();
        let syms = cf_ph.section_bytes(sym_idx2).unwrap();
        let helper_size = u64::from_le_bytes(syms[helper_i * 24 + 16..helper_i * 24 + 24].try_into().unwrap());
        assert_eq!(helper_size, 16, "non-entry STT_FUNC (st_value != 0 / different name) must NOT be resized");
    }

    // Verify PT_LOAD covering a non-SHF_ALLOC section (e.g. .nv.info) updates its p_offset/p_filesz!
    {
        let mut with_note_phdr = base.clone();
        let cf_n = CubinFile::from_bytes(with_note_phdr.clone()).unwrap();
        let info_idx = cf_n.find_section(".nv.info").unwrap();
        let e_shoff = u64::from_le_bytes(with_note_phdr[0x28..0x30].try_into().unwrap()) as usize;
        let info_off = u64::from_le_bytes(with_note_phdr[e_shoff + info_idx * 64 + 24..e_shoff + info_idx * 64 + 32].try_into().unwrap());
        let info_sz = u64::from_le_bytes(with_note_phdr[e_shoff + info_idx * 64 + 32..e_shoff + info_idx * 64 + 40].try_into().unwrap());
        let e_phoff = u64::from_le_bytes(with_note_phdr[0x20..0x28].try_into().unwrap()) as usize;
        let e_phnum = u16::from_le_bytes(with_note_phdr[0x38..0x3a].try_into().unwrap()) as usize;
        // Retarget one PT_LOAD to cover non-SHF_ALLOC `.nv.info`
        let mut patched_phdr_idx = None;
        for p in 0..e_phnum {
            let ph = e_phoff + p * 56;
            let p_type = u32::from_le_bytes(with_note_phdr[ph..ph + 4].try_into().unwrap());
            let p_off = u64::from_le_bytes(with_note_phdr[ph + 8..ph + 16].try_into().unwrap());
            if p_type == elf::PT_LOAD && p_off != e_phoff as u64 {
                with_note_phdr[ph + 8..ph + 16].copy_from_slice(&info_off.to_le_bytes());
                with_note_phdr[ph + 32..ph + 40].copy_from_slice(&info_sz.to_le_bytes());
                with_note_phdr[ph + 40..ph + 48].copy_from_slice(&info_sz.to_le_bytes());
                patched_phdr_idx = Some(p);
                break;
            }
        }
        let ph_i = patched_phdr_idx.expect("found PT_LOAD slot");
        let patched_n = patch_cubin_text(
            &with_note_phdr,
            &TextPatchSpec {
                kernel_name: "k_target",
                new_code: &grown,
                old_to_new_pc: &pc_map,
                extra_exit_offsets: &[],
                new_regcount: None,
                strip_capmerc: true,
            },
        )
        .unwrap();
        let elf_n: ElfFile<'_, elf::FileHeader64<Endianness>> = ElfFile::parse(patched_n.as_slice()).unwrap();
        let hdr_n = elf_n.elf_header();
        let secs_n = hdr_n.sections(elf_n.endian(), patched_n.as_slice()).unwrap();
        let new_info_sec = secs_n
            .iter()
            .find(|s| secs_n.section_name(elf_n.endian(), s).ok() == Some(b".nv.info".as_slice()))
            .unwrap();
        let phdrs_n = hdr_n.program_headers(elf_n.endian(), patched_n.as_slice()).unwrap();
        assert_eq!(
            phdrs_n[ph_i].p_offset(elf_n.endian()),
            new_info_sec.sh_offset(elf_n.endian()),
            "PT_LOAD covering non-SHF_ALLOC .nv.info must track relocated offset"
        );
        assert_eq!(
            phdrs_n[ph_i].p_filesz(elf_n.endian()),
            new_info_sec.sh_size(elf_n.endian()),
            "PT_LOAD covering non-SHF_ALLOC .nv.info must track relocated size"
        );
    }

    // (c) Verify shifting code fails closed when a non-empty `.nv.constant2.<K>` exists!
    // Rename `.nv.constant0.k_target` -> `.nv.constant2.k_target` in `.shstrtab` (same byte length!).
    let mut with_const2 = patched.clone();
    let needle = b".nv.constant0.k_target";
    let repl = b".nv.constant2.k_target";
    if let Some(pos) = with_const2.windows(needle.len()).position(|w| w == needle) {
        with_const2[pos..pos + needle.len()].copy_from_slice(repl);
        let err_c2 = patch_cubin_text(
            &with_const2,
            &TextPatchSpec {
                kernel_name: "k_target",
                new_code: &orig_code, // size changes -> shifted!
                old_to_new_pc: &pc_map,
                extra_exit_offsets: &[],
                new_regcount: None,
                strip_capmerc: false,
            },
        )
        .unwrap_err();
        assert!(
            matches!(err_c2, SfiError::ElfError(ref m) if m.contains(".nv.constant2.k_target")),
            "shifting with unrelocated .nv.constant2.<K> must fail closed: {err_c2:?}"
        );
    }
}

#[test]
fn audit_bug8_eiattr_strict_parse_and_cfg_nop_bridge_self_loop() {
    // (a) NvInfoSection::parse rejects truncated SVAL and unknown fmt_byte
    let trunc_sval = [0x04u8, 0x1c, 0x08, 0x00, 0x10, 0x00, 0x00, 0x00]; // declares 8 bytes, only 4 present
    assert!(NvInfoSection::parse(".nv.info.test", &trunc_sval).is_err());

    let bad_fmt = [0x99u8, 0x1c, 0x00, 0x00];
    assert!(NvInfoSection::parse(".nv.info.test", &bad_fmt).is_err());

    // Valid trailing zero padding still parses cleanly
    let valid_with_zero_pad = [0x03u8, 0x1b, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00];
    let ok_sec = NvInfoSection::parse(".nv.info.test", &valid_with_zero_pad).unwrap();
    assert_eq!(ok_sec.records.len(), 1);

    // (b) parse_cubin_metadata rejects truncated/corrupt ELF cleanly without panicking
    let mut corrupt_elf = vec![0u8; 64];
    corrupt_elf[..4].copy_from_slice(b"\x7fELF");
    corrupt_elf[40..48].copy_from_slice(&0xffff_0000u64.to_le_bytes()); // OOB e_shoff
    corrupt_elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    corrupt_elf[60..62].copy_from_slice(&4u16.to_le_bytes());
    corrupt_elf[62..64].copy_from_slice(&1u16.to_le_bytes());
    assert!(cubit::eiattr::parse_cubin_metadata(&corrupt_elf).is_err());

    // (c) Reachable NOP bridge into terminal self-loop: `MOV; NOP; L_inf: BRA L_inf` IS detected!
    let nop_bridge = parse_kernel(
        "    MOV R0, 0x1 ;\n\
         NOP ;\n\
         L_inf:\n\
         BRA L_inf ;\n",
    );
    let loops = natural_loops_cfg(&nop_bridge);
    assert_eq!(loops.len(), 1, "MOV; NOP; BRA L_inf must be detected as a live self-loop: {loops:?}");
    assert_eq!(loops[0].header, 2);
    assert_eq!(loops[0].backedges, vec![2]);
    assert_eq!(loops[0].body, vec![2]);

    // Dead NOP + self-loop behind EXIT remains excluded!
    let dead_bridge = parse_kernel(
        "    MOV R0, 0x1 ;\n\
         EXIT ;\n\
         NOP ;\n\
         L_dead:\n\
         BRA L_dead ;\n",
    );
    assert!(natural_loops_cfg(&dead_bridge).is_empty(), "dead NOP+BRA behind EXIT must stay excluded");
}

#[test]
fn vgpu_pipeline_decode_only_is_unverified_and_fails_closed() {
    let table = load_sm103a();
    let idx = table.decode_index();
    let cfg = PipelineConfig::sm103a_default();

    const NOP: u128 = 0x000fc000_00000000_00000000_00007918;
    const EXIT: u128 = 0x000fea00_03800000_00000000_0000794d;
    const IMNMX_BUG059: u128 = 0x020fec00_03800200_0003ffff_dada7817;

    let build = |name: &str, words: &[u128]| -> Vec<u8> {
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        build_cubin_for_arch(
            &[KernelEntry {
                name: name.into(),
                code,
                meta: KernelMeta {
                    name: name.into(),
                    regcount: 16,
                    exit_offsets: vec![((words.len() - 1) * 16) as u32],
                    ..Default::default()
                },
                mercury_stub: None,
                opcodes: None,
            }],
            table.ef_flags,
        )
        .unwrap()
    };

    // (a) Valid cubin decoded with decode_cubin_kernels_only_with_index:
    // roundtrip_verified MUST be false, strict_exact_words MUST be 0,
    // and enforce_fail_closed(&cfg) MUST reject with RejectedUnsupportedOp.
    let valid_cubin = build("decode_only_valid", &[NOP, EXIT]);
    let dec_only = decode_cubin_kernels_only_with_index(&valid_cubin, &table, &idx)
        .expect("decode_cubin_kernels_only_with_index");
    assert_eq!(dec_only.len(), 1);
    let k_only = &dec_only[0];
    assert!(!k_only.roundtrip_verified);
    assert_eq!(k_only.strict_exact_words, 0);
    assert_eq!(k_only.total_words, 8);
    assert!(k_only.raw_words.is_empty());

    let err = k_only
        .enforce_fail_closed(&cfg)
        .expect_err("decode-only kernel must fail closed under fail_closed_on_raw=true");
    assert!(
        matches!(err, SfiError::RejectedUnsupportedOp { ref reason, .. } if reason.contains("round-trip verification was skipped")),
        "expected RejectedUnsupportedOp mentioning skipped round-trip verification, got {err:?}"
    );
    assert!(err.to_string().contains(SFI_REJECTED_UNSUPPORTED_OP));

    // When fail_closed_on_raw == false, enforce_fail_closed is a no-op.
    let mut cfg_open = cfg.clone();
    cfg_open.fail_closed_on_raw = false;
    assert!(k_only.enforce_fail_closed(&cfg_open).is_ok());

    // Explicit round-trip verification via decode_cubin_kernels_with_index sets roundtrip_verified=true
    // and populates strict_exact_words so enforce_fail_closed passes.
    let dec_rt = decode_cubin_kernels_with_index(&valid_cubin, &table, &idx)
        .expect("decode_cubin_kernels_with_index");
    assert!(dec_rt[0].roundtrip_verified);
    assert_eq!(dec_rt[0].strict_exact_words, dec_rt[0].total_words);
    assert!(dec_rt[0].enforce_fail_closed(&cfg).is_ok());
    assert!(check_strict_roundtrip(k_only, &table).passed);

    // (b) Silicon-illegal BUG-059 IMNMX decoded with decode_cubin_kernels_only_with_index
    // MUST NOT bypass enforce_fail_closed!
    let imnmx_cubin = build("decode_only_imnmx", &[IMNMX_BUG059, EXIT]);
    let imnmx_only = decode_cubin_kernels_only_with_index(&imnmx_cubin, &table, &idx)
        .expect("decode-only IMNMX");
    assert!(!imnmx_only[0].roundtrip_verified);
    assert_eq!(imnmx_only[0].strict_exact_words, 0);
    let err_imnmx = imnmx_only[0]
        .enforce_fail_closed(&cfg)
        .expect_err("decode-only BUG-059 IMNMX must fail closed");
    assert!(
        matches!(err_imnmx, SfiError::RejectedUnsupportedOp { .. }),
        "expected RejectedUnsupportedOp for decode-only IMNMX, got {err_imnmx:?}"
    );
    assert!(err_imnmx.to_string().contains(SFI_REJECTED_UNSUPPORTED_OP));
}

#[test]
fn sync_class_with_enabled_unifies_onto_active_sched_config() {
    use cubit::sched_config::{self, SchedConfig};
    use cubit::scheduling_pass::{with_env_free, with_env_free_config};
    use cubit::sync_class;

    let assert_agrees = |expected: bool, expected_env: Option<&str>| {
        assert_eq!(sync_class::enabled(), expected);
        assert_eq!(
            sched_config::env_var("CUBIT_SYNC_CLASSES").as_deref(),
            expected_env
        );
        assert_eq!(
            sync_class::enabled(),
            sched_config::env_var("CUBIT_SYNC_CLASSES").as_deref() == Some("1")
        );
    };

    // 1. Nested `sched_config::with_config` overrides an outer `sync_class::with_enabled`.
    sync_class::with_enabled(true, || {
        assert_agrees(true, Some("1"));

        let disable_cfg = SchedConfig {
            sync_classes: Some(false),
            sched2: Some(true),
            ..Default::default()
        };
        sched_config::with_config(&disable_cfg, || {
            assert_agrees(false, Some("0"));
            assert_eq!(sched_config::env_var("CUBIT_SCHED2").as_deref(), Some("1"));

            // Nested `sync_class::with_enabled(true, ...)` preserves other active SchedConfig fields.
            sync_class::with_enabled(true, || {
                assert_agrees(true, Some("1"));
                assert_eq!(sched_config::env_var("CUBIT_SCHED2").as_deref(), Some("1"));
            });
            assert_agrees(false, Some("0"));
        });

        // Default `SchedConfig` (sync_classes: None) inside `with_config` also overrides outer `true`.
        sched_config::with_config(&SchedConfig::default(), || {
            assert_agrees(false, None);
        });

        // 2. Inside `with_env_free`, `sync_class::enabled()` agrees with `env_var("CUBIT_SYNC_CLASSES")`.
        with_env_free(|| {
            assert_agrees(false, None);
        });

        // 3. `with_env_free_config` drives both `sync_class::enabled()` and `env_var("CUBIT_SYNC_CLASSES")`
        //    from the explicit `SchedConfig`.
        with_env_free_config(
            &SchedConfig {
                sync_classes: Some(false),
                ..Default::default()
            },
            || {
                assert_agrees(false, Some("0"));
            },
        );
        with_env_free_config(
            &SchedConfig {
                sync_classes: Some(true),
                ..Default::default()
            },
            || {
                assert_agrees(true, Some("1"));
            },
        );

        // Outer `sync_class::with_enabled(true, ...)` is cleanly restored.
        assert_agrees(true, Some("1"));
    });

    // Symmetric direction: outer `false` overridden by inner `with_config(sync_classes: Some(true))`.
    sync_class::with_enabled(false, || {
        assert_agrees(false, Some("0"));
        sched_config::with_config(
            &SchedConfig {
                sync_classes: Some(true),
                ..Default::default()
            },
            || {
                assert_agrees(true, Some("1"));
            },
        );
        with_env_free(|| {
            assert_agrees(false, None);
        });
        assert_agrees(false, Some("0"));
    });

    assert!(!sched_config::is_active());
}
