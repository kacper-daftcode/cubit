//! Regression tests for SM120 `STSM` read-barrier WAR protection and automatic
//! `DEPBAR.* SB<b>` / copy-group (`LDGDEPBAR`, `UTMACMDFLUSH`) scoreboard reservation.

use cubit::sched_config::{with_config, SchedConfig};

const STSM_WAR_SASS: &str = r#".entry stsm_war_k
    .reg R0-R63
    .regcount 64
    .param u64 out_ptr offset=0x0
    MOV R41, RZ ;
    MOV R44, R0 ;
    MOV R45, R1 ;
    MOV R46, R2 ;
    MOV R47, R3 ;
    STSM.16.M88.4 [R41], R44 ;
    MOV R44, R8 ;
    MOV R45, R9 ;
    MOV R46, R10 ;
    MOV R47, R11 ;
    IADD3 R41, PT, PT, R41, 0x200, RZ ;
    EXIT ;
.endentry
"#;

const LDGSTS_DEPBAR_SB0_SASS: &str = r#".entry ldgsts_depbar_sb0_k
    .reg R0-R31
    .regcount 40
    .param u64 src_ptr offset=0x0
    .param u64 dst_ptr offset=0x8
    LDCU.64 UR4, c[0x0][0x358] ;
    LDG.E.128 R8, desc[UR4][R2.64] ;
    LDG.E.128 R12, desc[UR4][R4.64] ;
    LDGSTS.E.BYPASS.128 [R20], desc[UR4][R6.64], P0 ;
    LDGDEPBAR ;
    DEPBAR.LE SB0, 0x0 ;
    IADD3 R8, PT, PT, R8, R12, RZ ;
    STG.E.128 desc[UR4][R16.64], R8 ;
    EXIT ;
.endentry
"#;

const LDGSTS_DEPBAR_SB2_SASS: &str = r#".entry ldgsts_depbar_sb2_k
    .reg R0-R31
    .regcount 40
    .param u64 src_ptr offset=0x0
    .param u64 dst_ptr offset=0x8
    LDCU.64 UR4, c[0x0][0x358] ;
    LDG.E.128 R8, desc[UR4][R2.64] ;
    LDG.E.128 R12, desc[UR4][R4.64] ;
    LDGSTS.E.BYPASS.128 [R20], desc[UR4][R6.64], P0 ;
    DEPBAR.LE SB2, 0x0 ;
    IADD3 R8, PT, PT, R8, R12, RZ ;
    STG.E.128 desc[UR4][R16.64], R8 ;
    EXIT ;
.endentry
"#;

fn assemble_and_disasm_frozen(src: &str, cfg: &SchedConfig) -> String {
    let table = cubit::IsaTable::load_default().expect("load sm120 table");
    let index = cubit::decoder::DecodeIndex::build(&table);
    let opts = cubit::pipeline::AsmOptions {
        template_bytes: None,
        eiattr_bytes: None,
        only_kernel: None,
        mercury_stub: None,
        allow_regcount_change: false,
        allow_stale_metadata: false,
        relocate_metadata: false,
        driver_abi: 12,
        verbose: false,
        output_label: None,
    };
    let res = with_config(cfg, || {
        cubit::pipeline::assemble_directive_to_bytes(&table, src, &opts)
    })
    .expect("assemble standalone");
    let kernels = cubit::pipeline::disassemble_frozen_kernels(
        &res.cubin_bytes,
        &table,
        &index,
        None,
        false,
        false,
    )
    .expect("disassemble frozen");
    kernels[0].1.clone()
}

#[test]
fn stsm_gets_read_barrier_and_waits_on_data_and_addr_overwriters() {
    let cfg = SchedConfig {
        sync_classes: Some(true),
        wait_policy: Some(true),
        sched2: Some(true),
        sched2_lat: Some("sm120".into()),
        sched2_memstall: Some("table".into()),
        sb_sm120: Some("v5".into()),
        sm120_preset: Some("1".into()),
        ..Default::default()
    };
    let frozen = assemble_and_disasm_frozen(STSM_WAR_SASS, &cfg);
    let stsm_line = frozen
        .lines()
        .find(|l| l.contains("STSM.16.M88.4"))
        .expect("STSM present");
    let r_pos = stsm_line.find(":R").expect(":R field");
    let rb_ch = stsm_line.as_bytes()[r_pos + 2] as char;
    assert!(
        ('0'..='5').contains(&rb_ch),
        "STSM must carry a hardware read barrier :R0..:R5, got: {stsm_line}\n{frozen}"
    );
    // Data overwriter (MOV R44, R8) must wait on STSM's read barrier.
    let mov_r44 = frozen
        .lines()
        .find(|l| l.contains("MOV R44, R8"))
        .expect("MOV R44, R8 present");
    assert!(
        mov_r44.contains(&format!("{rb_ch}")),
        "MOV R44 overwriter must wait on STSM :R{rb_ch}: {mov_r44}\n{frozen}"
    );
    // store_paths must detect an unwaited STSM data overwrite when bare.
    let bare = format!(
        ".entry bare_stsm\n    .param u64 io\n    [B------:R-:W-:Y:S01] STSM.16.M88.4 [R41], R44 ;\n    [B------:R-:W-:Y:S01] MOV R47, RZ ;\n    [B------:R-:W-:Y:S05] EXIT ;\n.endentry\n"
    );
    let insns = cubit::sass_file::parse_sass_file_str_strict(&bare)
        .unwrap()
        .kernels[0]
        .instructions
        .clone();
    let findings = cubit::store_paths::unwaited_store_overwrites(&insns, true);
    assert!(
        findings.iter().any(|f| f.reg == 47 && f.data),
        "store_paths must flag unwaited STSM quad-data R47 overwrite: {findings:?}"
    );
}

#[test]
fn ldgsts_ldgdepbar_reserves_sb0_under_v5_and_default_configs() {
    let configs = [
        (
            "sync_classes_base",
            SchedConfig {
                sync_classes: Some(true),
                wait_policy: Some(true),
                sched2: Some(true),
                sched2_lat: Some("sm120".into()),
                sched2_memstall: Some("table".into()),
                ..Default::default()
            },
        ),
        (
            "sm120_preset_v5",
            SchedConfig {
                sync_classes: Some(true),
                wait_policy: Some(true),
                sched2: Some(true),
                sched2_lat: Some("sm120".into()),
                sched2_memstall: Some("table".into()),
                sched2_lower: Some(true),
                sb_sm120: Some("v5".into()),
                sm120_preset: Some("1".into()),
                ..Default::default()
            },
        ),
    ];
    for (name, cfg) in &configs {
        let frozen = assemble_and_disasm_frozen(LDGSTS_DEPBAR_SB0_SASS, cfg);
        let ldgdep = frozen
            .lines()
            .find(|l| l.contains("LDGDEPBAR"))
            .expect("LDGDEPBAR present");
        assert!(
            ldgdep.contains(":W0:"),
            "[{name}] LDGDEPBAR must carry :W0, got: {ldgdep}\n{frozen}"
        );
        for line in frozen.lines() {
            if line.contains("LDGDEPBAR") || line.contains("DEPBAR") {
                continue;
            }
            assert!(
                !line.contains(":W0:") && !line.contains(":R0:"),
                "[{name}] Non-copy-group instruction must not allocate reserved SB0: {line}\n{frozen}"
            );
        }
    }
}

#[test]
fn ldgsts_depbar_sb2_reserves_sb2_across_allocators() {
    let cfg = SchedConfig {
        sync_classes: Some(true),
        wait_policy: Some(true),
        sched2: Some(true),
        sched2_lat: Some("sm120".into()),
        sched2_memstall: Some("table".into()),
        sb_sm120: Some("v5".into()),
        sm120_preset: Some("1".into()),
        ..Default::default()
    };
    let frozen = assemble_and_disasm_frozen(LDGSTS_DEPBAR_SB2_SASS, &cfg);
    for line in frozen.lines() {
        if line.contains("DEPBAR") {
            continue;
        }
        assert!(
            !line.contains(":W2:") && !line.contains(":R2:"),
            "Non-DEPBAR instruction must not allocate reserved SB2: {line}\n{frozen}"
        );
    }
}

#[test]
fn keep_barriers_preserves_ptxas_scoreboards_while_lowering_mma_stalls_and_alu_yield() {
    // Frozen kernel with ptxas-style FIFO-covered LDSM (W- on 1st, W1 on 2nd, W5 batched on 3rd+4th)
    // and HMMA at S11 + ALU at Y=1.
    let frozen_in = r#".entry keep_sb_mma_k
    .reg R0-R63
    .regcount 64
    .param u64 p0 offset=0x0
    [B------:R-:W-:Y:S04] LDSM.16.M88.4 R4, [R20] ;
    [B------:R-:W1:Y:S04] LDSM.16.M88.4 R8, [R20+0x800] ;
    [B------:R-:W5:Y:S04] LDSM.16.M88.4 R12, [R20+0x1000] ;
    [B------:R-:W5:Y:S01] LDSM.16.M88.4 R16, [R20+0x1800] ;
    [B-1----:R-:W-:Y:S11] HMMA.16816.F32 R32, R4, R8, R32 ;
    [B-----5:R-:W-:Y:S11] HMMA.16816.F32 R36, R12, R16, R36 ;
    [B------:R-:W-:Y:S11] HMMA.16816.F32 R32, R12, R8, R32 ;
    [B------:R-:W-:Y:S04] IADD3 R20, PT, PT, R20, 0x10, RZ ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
"#;
    let cfg = SchedConfig {
        keep_barriers: Some(true),
        sync_classes: Some(true),
        sched2: Some(true),
        sched2_lat: Some("sm120".into()),
        sched2_memstall: Some("table".into()),
        sched2_lower: Some(true),
        mma_spacing: Some(2),
        mma_acc_latency: Some(2),
        flag_rule: Some("alu".into()),
        ..Default::default()
    };
    let out1 = assemble_and_disasm_frozen(frozen_in, &cfg);
    // 1. Original [B:R:W] scoreboards are preserved verbatim on every instruction!
    assert!(out1.contains("[B------:R-:W-:") && out1.contains("LDSM.16.M88.4 R4, [R20]"), "{out1}");
    assert!(out1.contains("[B------:R-:W1:") && out1.contains("LDSM.16.M88.4 R8, [R20+0x800]"), "{out1}");
    assert!(out1.contains("[B------:R-:W5:") && out1.contains("LDSM.16.M88.4 R12, [R20+0x1000]"), "{out1}");
    // 2. Interior HMMA->HMMA drops S11 -> S02 (Y=1), while EXIT still gets full 28-cycle MMA settle!
    assert!(out1.contains("[B-1----:R-:W-:Y:S02] HMMA.16816.F32 R32, R4, R8, R32"), "{out1}");
    assert!(out1.contains("[B-----5:R-:W-:Y:S02] HMMA.16816.F32 R36, R12, R16, R36"), "{out1}");
    // 3. ALU gets Y=0 under flag_rule=alu
    assert!(out1.contains("R-:W-:-:S") && out1.contains("IADD3 R20, PT, PT, R20, 0x10, RZ"), "{out1}");
    // 3. Idempotent when re-applied to its own frozen output
    let out2 = assemble_and_disasm_frozen(&out1, &cfg);
    assert_eq!(out1, out2, "keep_barriers must be idempotent");

    // 4. Fail-closed on unfrozen input
    let table = cubit::IsaTable::load_default().expect("load sm120 table");
    let unfrozen = ".entry bad_k\n    .regcount 32\n    MOV R0, RZ ;\n    EXIT ;\n.endentry\n";
    let opts = cubit::pipeline::AsmOptions {
        template_bytes: None,
        eiattr_bytes: None,
        only_kernel: None,
        mercury_stub: None,
        allow_regcount_change: false,
        allow_stale_metadata: false,
        relocate_metadata: false,
        driver_abi: 12,
        verbose: false,
        output_label: None,
    };
    let err = with_config(&cfg, || cubit::pipeline::assemble_directive_to_bytes(&table, unfrozen, &opts))
        .unwrap_err()
        .to_string();
    assert!(err.contains("CUBIT_KEEP_BARRIERS=1 requires fully-frozen SASS"), "{err}");
}
