//! `.F32x2` 64-bit pair-width & immutable-`R1` `rb_early` soundness fixes and `sm_103a`
//! Gap A/B/C barrier & FIFO allocation improvements (A107).
//!
//! Covers:
//! 1. Soundness Fix 1 (`FADD2`/`FMUL2`/`FFMA2` `.F32x2` 64-bit pair width vs scalar `.F32`).
//! 2. Soundness Fix 2 (immutable-register `rb_early` elimination when zero reachable overwriters exist).
//! 3. Gap A: cold prologue `LDC` unpinning, unified multi-SB `P0-4c` `LDG`/`LDL` burst collection
//!    with safe `TOKEN_FENCE` scoreboard reuse, `BRA.DIV` cold-exit guard on `enters_foreign_loop`,
//!    and strictly opt-in `CUBIT_ELIDE_MEMBAR_FENCE_RB=1` (default OFF, fail-closed on `BAR.SYNC`).
//! 4. Gap B: tight softmax `MUFU`/`STL :R` coalescing (`<= 12` insns, `0` early cuts) and selective
//!    cold prologue `LDCU`/`S2UR` unpinning.
//! 5. Gap C: single-insn pre-merge prologue `LDC` draining, 4-insn `SYNCS.PHASECHK` spin-loop
//!    `rb_early` exclusion, and `UTCBAR` `SB0` de-aliasing off `UTCCP`/`UTCOMMA`.

use cubit::parser::parse_sass;
use cubit::sync_class::{scheduler_xfer, wide_operand_uses};
use std::collections::HashSet;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const ISA_SM103A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm103a.json.gz");
const CLEAN_DEP: &str = "DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default";

fn cubit(args: &[&str], env: &[(&str, &str)]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(args)
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run cubit");
    (
        o.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

fn run_mode_a(src_text: &str, extra_env: &[(&str, &str)]) -> (bool, String, String) {
    let dir = std::env::temp_dir().join(format!(
        "sm103a_cr14_c2_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(&src, src_text).unwrap();
    let mut env = vec![
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_VERIFY", "1"),
        ("CUBIT_VERIFY_FLOW", "1"),
        ("CUBIT_DEP_VERIFY", "1"),
        ("CUBIT_HAZ", "1"),
    ];
    env.extend_from_slice(extra_env);
    let (ok, log) = cubit(
        &["asm", "-t", ISA_SM103A, src.to_str().unwrap(), "-o", out.to_str().unwrap()],
        &env,
    );
    let mut frozen = String::new();
    if ok {
        let (dok, dis) = cubit(
            &["disassemble", "-t", ISA_SM103A, "--frozen", out.to_str().unwrap()],
            &[],
        );
        assert!(dok, "disassemble failed:\n{dis}");
        frozen = dis;
    }
    let _ = std::fs::remove_dir_all(&dir);
    (ok, frozen, log)
}

fn insn_lines(frozen: &str) -> Vec<&str> {
    frozen
        .lines()
        .filter_map(|l| l.find('[').map(|i| l[i..].trim()))
        .collect()
}

fn wait_field(line: &str) -> &str {
    line.split(':').next().unwrap_or("")
}

fn rb_char(line: &str) -> char {
    line.split(":R").nth(1).and_then(|s| s.chars().next()).unwrap_or('-')
}

fn wb_char(line: &str) -> char {
    line.split(":W").nth(1).and_then(|s| s.chars().next()).unwrap_or('-')
}

#[test]
fn sm103a_fp32x2_pair_width_tracks_f32x2_pairs_and_keeps_f32_scalar_narrow() {
    // 1. Direct unit checks on wide_operand_uses & scheduler_xfer for FADD2/FMUL2/FFMA2.
    let fadd2 = parse_sass("FADD2 R128, R128.F32x2.HI_LO, R38.F32x2.HI_LO ;", 0).unwrap();
    let fmul2 = parse_sass("FMUL2 R24, R16.F32x2.HI_LO, R20.F32 ;", 16).unwrap();
    let ffma2 = parse_sass("FFMA2 R20, R16.F32x2.HI_LO, R18.F32, R22.F32x2.HI_LO ;", 32).unwrap();

    assert_eq!(
        wide_operand_uses(&fadd2),
        vec![(false, 129), (false, 39)],
        "FADD2 .F32x2 sources must include odd upper pair regs"
    );
    assert_eq!(
        wide_operand_uses(&fmul2),
        vec![(false, 17)],
        "FMUL2 scalar .F32 operand must NOT widen R20 -> R21"
    );
    assert_eq!(
        wide_operand_uses(&ffma2),
        vec![(false, 17), (false, 23)],
        "FFMA2 must widen .F32x2 sources (R16, R22) while keeping scalar .F32 (R18) narrow"
    );

    let (d_add, u_add) = scheduler_xfer(&fadd2);
    assert!(d_add.contains(&(false, 128)) && d_add.contains(&(false, 129)), "FADD2 dest pair: {d_add:?}");
    assert!(
        u_add.contains(&(false, 128))
            && u_add.contains(&(false, 129))
            && u_add.contains(&(false, 38))
            && u_add.contains(&(false, 39)),
        "FADD2 src pairs: {u_add:?}"
    );
    let (d_mul, u_mul) = scheduler_xfer(&fmul2);
    assert!(d_mul.contains(&(false, 24)) && d_mul.contains(&(false, 25)), "FMUL2 dest pair: {d_mul:?}");
    assert!(
        u_mul.contains(&(false, 16)) && u_mul.contains(&(false, 17)) && u_mul.contains(&(false, 20)) && !u_mul.contains(&(false, 21)),
        "FMUL2 src pair vs scalar .F32: {u_mul:?}"
    );

    // 2. End-to-end sm_103a: 12x same-line LDL.LU loading 6 F32x2 pairs (R24..R35) consumed ONLY
    //    via 6x FADD2 (odd regs R25/R27/R29/R31/R33/R35 are never named directly!).
    //    Previously odd LDLs had no consumer -> split_ok=false (all 12 collapsed on 1 SB) and odd
    //    LDL loads could lack waits on FADD2!
    let mut k = String::from(
        ".entry sm103a_fp32x2_ldl_split\n    .reg R0-R63\n    .param ptr out\n    LDCU.64 UR8, c[0x0][0x358] ;\n    LDC.64 R2, c[0x0][0x380] ;\n    MOV R1, 0x0 ;\n    MOV R40, 0x0 ;\n    MOV R41, 0x0 ;\n    MOV R42, 0x0 ;\n    MOV R43, 0x0 ;\n",
    );
    for idx in 0..12 {
        k.push_str(&format!("    LDL.LU R{}, [R1+{:#x}] ;\n", 16 + idx, 0x10 + idx * 4));
    }
    for _ in 0..10 {
        k.push_str("    IADD3 R50, PT, PT, R50, 0x1, RZ ;\n");
    }
    for pair in 0..6 {
        let acc = if pair % 2 == 0 { 40 } else { 42 };
        let src = 16 + pair * 2;
        k.push_str(&format!(
            "    FADD2 R{acc}, R{acc}.F32x2.HI_LO, R{src}.F32x2.HI_LO ;\n"
        ));
    }
    k.push_str("    FADD R44, R40, R41 ;\n    FADD R45, R42, R43 ;\n    IADD3 R46, PT, PT, R44, R45, R50 ;\n    STG.E desc[UR8][R2.64], R46 ;\n    EXIT ;\n.endentry\n");

    let (ok, frozen, log) = run_mode_a(&k, &[]);
    assert!(ok, "fp32x2 ldl split failed:\n{log}");
    assert!(log.contains(CLEAN_DEP), "DEP_VERIFY:\n{log}");
    assert!(log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "FLOW:\n{log}");
    assert!(!log.contains("HAZ RAW"), "HAZ RAW:\n{log}");

    let lines = insn_lines(&frozen);
    let ldl_wbs: HashSet<char> = lines
        .iter()
        .filter(|l| l.contains("LDL.LU"))
        .map(|l| wb_char(l))
        .collect();
    assert!(
        ldl_wbs.len() >= 3 && ldl_wbs.iter().all(|c| c.is_ascii_digit()),
        "12x LDL.LU feeding FADD2 .F32x2 pairs must split across >= 3 SBs, got {ldl_wbs:?}:\n{frozen}"
    );
}

#[test]
fn sm103a_immutable_register_rb_early_emits_zero_phantom_read_barriers() {
    // R1 is written ONLY at prologue @0 and NEVER overwritten inside L_loop or after.
    // 72 independent ALU instructions sit between LDL.LU R38, [R1+0x18] and its consumer (> rb_early=64).
    // Meanwhile R4 IS overwritten inside L_loop (mutable base control).
    let mut k = String::from(
        ".entry sm103a_immutable_r1_probe\n    .reg R0-R63\n    .param ptr out\n    LDCU.64 UR8, c[0x0][0x358] ;\n    LDC.64 R2, c[0x0][0x380] ;\n    MOV R1, 0x0 ;\n    MOV R4, 0x0 ;\n    MOV R5, 0x4 ;\n    MOV R10, 0x0 ;\n    MOV R11, 0x0 ;\nL_loop:\n    LDL.LU R38, [R1+0x18] ;\n    LDL.LU R39, [R1+0x1c] ;\n    LDL.LU R36, [R4+0x10] ;\n",
    );
    for step in 0..72 {
        let dst = 20 + (step % 8);
        k.push_str(&format!("    IADD3 R{dst}, PT, PT, R{dst}, 0x1, RZ ;\n"));
    }
    k.push_str(
        "    FADD2 R10, R10.F32x2.HI_LO, R38.F32x2.HI_LO ;\n    IADD3 R10, PT, PT, R10, R36, R20 ;\n    IADD3 R4, PT, PT, R4, 0x4, RZ ;\n    IADD3 R5, PT, PT, R5, -0x1, RZ ;\n    ISETP.NE.U32.AND P0, PT, R5, RZ, PT ;\n    @P0 BRA L_loop ;\n    STG.E desc[UR8][R2.64], R10 ;\n    EXIT ;\n.endentry\n",
    );

    let (ok, frozen, log) = run_mode_a(&k, &[]);
    assert!(ok, "immutable R1 probe failed:\n{log}");
    assert!(log.contains(CLEAN_DEP), "DEP_VERIFY:\n{log}");
    assert!(log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "FLOW:\n{log}");

    let lines = insn_lines(&frozen);
    for reg in ["LDL.LU R38, [R1+0x18]", "LDL.LU R39, [R1+0x1c]"] {
        let l = lines.iter().copied().find(|l| l.contains(reg)).unwrap();
        assert_eq!(
            rb_char(l),
            '-',
            "immutable stack-pointer load `{reg}` must NOT emit phantom :R via rb_early:\n{l}\n{frozen}"
        );
    }
    // Control: mutable base R4 (overwritten after raw_stop or around loop) still protects WAR cleanly.
    let mut_l = lines.iter().copied().find(|l| l.contains("LDL.LU R36, [R4+0x10]")).unwrap();
    assert!(
        wb_char(mut_l).is_ascii_digit(),
        "mutable load must keep its write barrier:\n{mut_l}"
    );
}

#[test]
fn sm103a_gap_a_cold_prologue_ldc_and_p04c_unified_fence_reuse() {
    // Reproduces the K-loop shape with:
    //  - cold prologue `LDC R63, c[0x0][0x39c]` consumed inside the K-loop (must drain in prologue!),
    //  - loop-carried `FENCE.VIEW.ASYNC.S` (`TOKEN_FENCE` -> `UTCHMMA`) occupying 1 SB across the loop,
    //  - 12x `LDG.E.128` feeding 12x `STS.128` -> `MEMBAR.ALL.CTA` -> `FENCE.VIEW.ASYNC.S` -> `UTCHMMA`.
    // With cold prologue LDC unpinned + unified P0-4c & safe TOKEN_FENCE reuse, the 12x LDG burst
    // must distribute across >= 5 distinct SBs (including splitting the overflow tail!) with 0 RAW/WAR.
    let mut k = String::from(
        ".entry sm103a_gap_a_ldc_and_fence_reuse\n    .reg R0-R71\n    .param ptr out\n    LDCU.64 UR6, c[0x0][0x358] ;\n    UMOV UR12, 0x0 ;\n    UMOV UR14, 0x0 ;\n    UMOV UR16, 0x0 ;\n    UMOV UR4, 0x0 ;\n    UMOV UR5, 0x8100010 ;\n    LDC R63, c[0x0][0x39c] ;\n    MOV R54, 0x0 ;\n    MOV R55, 0x0 ;\n    MOV R56, 0x0 ;\n    MOV R57, 0x0 ;\n    MOV R58, 0x0 ;\n    MOV R62, 0x0 ;\n    MOV R60, 0x4 ;\n    FENCE.VIEW.ASYNC.S ;\nL_kloop:\n",
    );
    for idx in 0..12 {
        k.push_str(&format!(
            "    LDG.E.128 R{}, desc[UR6][R56.64+{:#x}] ;\n",
            4 + idx * 4,
            idx * 0x200
        ));
    }
    k.push_str("    S2UR UR7, SR_CgaCtaId ;\n    IADD3 R64, PT, PT, R62, UR7, RZ ;\n");
    for idx in 0..12 {
        k.push_str(&format!(
            "    STS.128 [R64+{:#x}], R{} ;\n",
            idx * 0x200,
            4 + idx * 4
        ));
    }
    k.push_str(
        "    MEMBAR.ALL.CTA ;\n    FENCE.VIEW.ASYNC.S ;\n    UTCHMMA gdesc[UR16], gdesc[UR14], tmem[UR12], tmem[UR4], idesc[UR5], UPT ;\n    IMAD.WIDE R56, R63, 0x10, R56 ;\n    IADD3 R60, PT, PT, R60, -0x1, RZ ;\n    ISETP.NE.U32.AND P2, PT, R60, RZ, PT ;\n    @P2 BRA L_kloop ;\n    EXIT ;\n.endentry\n",
    );

    let (ok, frozen, log) = run_mode_a(&k, &[]);
    assert!(ok, "Gap A LDC + P0-4c fence reuse failed:\n{log}");
    assert!(log.contains(CLEAN_DEP), "DEP_VERIFY:\n{log}");
    assert!(log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "FLOW:\n{log}");
    assert!(!log.contains("HAZ RAW"), "HAZ RAW:\n{log}");

    let lines = insn_lines(&frozen);
    let ldc_i = lines.iter().position(|l| l.contains("LDC R63")).expect("LDC R63");
    let loop_i = lines.iter().position(|l| l.contains("LDG.E.128 R4,")).expect("loop top");
    let ldc_wb = wb_char(lines[ldc_i]);
    assert!(ldc_wb.is_ascii_digit());
    let ldc_drained_before_loop = lines[(ldc_i + 1)..loop_i]
        .iter()
        .any(|l| wait_field(l).contains(ldc_wb));
    assert!(
        ldc_drained_before_loop,
        "Gap A: cold prologue LDC R63 (W{ldc_wb}) must drain before K-loop:\n{frozen}"
    );

    let ldg_wbs: Vec<char> = lines
        .iter()
        .filter(|l| l.contains("LDG.E.128"))
        .map(|l| wb_char(l))
        .collect();
    assert_eq!(ldg_wbs.len(), 12);
    let uniq: HashSet<char> = ldg_wbs.iter().copied().collect();
    assert!(
        uniq.len() >= 5 && uniq.iter().all(|c| c.is_ascii_digit()),
        "Gap A: 12x LDG.E.128 burst must use >= 5 distinct SBs (tail split with freed SB / TOKEN_FENCE reuse), got {ldg_wbs:?}:\n{frozen}"
    );
}

#[test]
fn sm103a_gap_a_bra_div_cold_exit_defers_sts_rb_off_bra_div() {
    // Reproduces STS.128 inside K-loop followed by MEMBAR -> FENCE -> BRA.DIV UR4, L_cold_exit ->
    // IMAD R5 (true GPR overwriter). L_cold_exit has its own out-of-line loop (foreign ltop!).
    // BRA.DIV MUST NOT drain STS :R synchronously; STS :R defers cleanly to true overwriters!
    let k = "\
.entry sm103a_gap_a_bra_div_sts_defer
    .reg R0-R63
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    MOV R56, 0x0 ;
    MOV R57, 0x0 ;
    MOV R60, 0x4 ;
    MOV R62, 0x0 ;
    MOV R65, 0x1 ;
    UMOV UR4, 0xffffffff ;
L_kloop:
    LDG.E.128 R4, desc[UR6][R56.64+0x0] ;
    LDG.E.128 R8, desc[UR6][R56.64+0x200] ;
    STS.128 [R62+0x0], R4 ;
    STS.128 [R62+0x200], R8 ;
    MEMBAR.ALL.CTA ;
    FENCE.VIEW.ASYNC.S ;
    BRA.DIV UR4, L_cold_exit ;
    NOP ;
    IMAD R5, R65, 0x4, R56 ;
    IMAD R9, R65, 0x8, R56 ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.U32.AND P2, PT, R60, RZ, PT ;
    @P2 BRA L_kloop ;
    EXIT ;
L_cold_exit:
    MOV R4, 0x0 ;
    MOV R8, 0x0 ;
    IADD3 R65, PT, PT, R65, -0x1, RZ ;
    ISETP.NE.U32.AND P1, PT, R65, RZ, PT ;
    @P1 BRA L_cold_exit ;
    EXIT ;
.endentry
";
    let (ok, frozen, log) = run_mode_a(k, &[]);
    assert!(ok, "Gap A BRA.DIV defer failed:\n{log}");
    assert!(log.contains(CLEAN_DEP), "DEP_VERIFY:\n{log}");
    assert!(log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "FLOW:\n{log}");

    let lines = insn_lines(&frozen);
    let sts_rbs: HashSet<char> = lines
        .iter()
        .filter(|l| l.contains("STS.128"))
        .map(|l| rb_char(l))
        .collect();
    assert!(sts_rbs.iter().all(|c| c.is_ascii_digit()), "STS must arm :R:\n{frozen}");
    let bradiv = lines.iter().copied().find(|l| l.contains("BRA.DIV")).expect("BRA.DIV");
    for sr in &sts_rbs {
        assert!(
            !wait_field(bradiv).contains(*sr),
            "Gap A: BRA.DIV must NOT drain STS :R{sr} synchronously (must defer to true GPR overwriter):\n{bradiv}\n{frozen}"
        );
    }
}

#[test]
fn sm103a_gap_a_membar_fence_rb_default_on_and_opt_in_elide_only_intrawarp() {
    let intrawarp = "\
.entry sm103a_gap_a_membar_intrawarp
    .reg R0-R63
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    UMOV UR12, 0x0 ;
    UMOV UR14, 0x0 ;
    UMOV UR16, 0x0 ;
    UMOV UR4, 0x0 ;
    UMOV UR5, 0x8100010 ;
    MOV R56, 0x0 ;
    MOV R57, 0x0 ;
    MOV R62, 0x0 ;
    LDG.E.128 R4, desc[UR6][R56.64+0x0] ;
    STS.128 [R62+0x0], R4 ;
    MEMBAR.ALL.CTA ;
    FENCE.VIEW.ASYNC.S ;
    UTCHMMA gdesc[UR16], gdesc[UR14], tmem[UR12], tmem[UR4], idesc[UR5], UPT ;
    EXIT ;
.endentry
";
    // 1. Default (unset): 100% ptxas-faithful -> MEMBAR arms :R waited by FENCE.
    let (ok_d, fz_d, log_d) = run_mode_a(intrawarp, &[]);
    assert!(ok_d, "default membar failed:\n{log_d}");
    let ld = insn_lines(&fz_d);
    let mi_d = ld.iter().position(|l| l.contains("MEMBAR.ALL.CTA")).unwrap();
    let mr_d = rb_char(ld[mi_d]);
    assert!(mr_d.is_ascii_digit(), "default MEMBAR must keep :R:\n{fz_d}");
    assert!(wait_field(ld[mi_d + 1]).contains(mr_d), "default FENCE must wait MEMBAR R{mr_d}:\n{fz_d}");

    // 2. Opt-in CUBIT_ELIDE_MEMBAR_FENCE_RB=1 on intra-warp STS->MEMBAR->FENCE->UTCHMMA: elides :R.
    let (ok_e, fz_e, log_e) = run_mode_a(intrawarp, &[("CUBIT_ELIDE_MEMBAR_FENCE_RB", "1")]);
    assert!(ok_e, "opt-in elide membar failed:\n{log_e}");
    assert!(log_e.contains(CLEAN_DEP), "opt-in elide DEP_VERIFY:\n{log_e}");
    assert!(log_e.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "opt-in elide FLOW:\n{log_e}");
    let le = insn_lines(&fz_e);
    let mi_e = le.iter().position(|l| l.contains("MEMBAR.ALL.CTA")).unwrap();
    assert_eq!(rb_char(le[mi_e]), '-', "opt-in CUBIT_ELIDE_MEMBAR_FENCE_RB=1 must elide intra-warp MEMBAR :R:\n{fz_e}");

    // 3. Cross-warp BAR.SYNC between STS and MEMBAR: MUST fail closed and KEEP MEMBAR :R even with switch=1!
    let crosswarp = intrawarp.replace(
        "    MEMBAR.ALL.CTA ;",
        "    BAR.SYNC.DEFER_BLOCKING 0x1, 0x400 ;\n    MEMBAR.ALL.CTA ;",
    );
    let (ok_c, fz_c, log_c) = run_mode_a(&crosswarp, &[("CUBIT_ELIDE_MEMBAR_FENCE_RB", "1")]);
    assert!(ok_c, "cross-warp membar failed:\n{log_c}");
    let lc = insn_lines(&fz_c);
    let mi_c = lc.iter().position(|l| l.contains("MEMBAR.ALL.CTA")).unwrap();
    let mr_c = rb_char(lc[mi_c]);
    assert!(mr_c.is_ascii_digit(), "cross-warp BAR.SYNC must fail closed and KEEP MEMBAR :R:\n{fz_c}");
    assert!(wait_field(lc[mi_c + 1]).contains(mr_c), "cross-warp FENCE must wait MEMBAR R{mr_c}:\n{fz_c}");
}

#[test]
fn sm103a_gap_b_softmax_mufu_stl_coalescing_and_prologue_ldcu_selectivity() {
    // Tight softmax loop with cold prologue S2UR/LDCU consumed inside softmax + MUFU.EX2 + STL [R1]
    // where MUFU consumer FMUL sits <= 12 insns behind STL and BEFORE F2FP overwriter of STL's data.
    // STL :R must coalesce onto the post-dominating MUFU SB so FMUL drains STL :R for free and F2FP
    // carries NO extra stall/wait bit!
    let k = "\
.entry sm103a_gap_b_softmax_coalesce
    .reg R0-R63
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2UR UR37, SR_CgaCtaId ;
    LDCU UR44, c[0x0][0x390] ;
    MOV R1, 0x0 ;
    MOV R10, 0x0 ;
    MOV R11, 0x0 ;
    MOV R12, 0x0 ;
    MOV R13, 0x0 ;
    MOV R14, 0x0 ;
    MOV R15, 0x0 ;
    MOV R20, 0x4 ;
    MOV R37, 0x0 ;
    MOV R38, 0x0 ;
    MOV R40, 0x0 ;
    MOV R53, 0x0 ;
    MOV R54, 0x0 ;
    IADD3 R21, PT, PT, R20, 0x1, RZ ;
L_softmax:
    MUFU.EX2 R10, R10 ;
    MUFU.EX2 R11, R11 ;
    MUFU.EX2 R12, R12 ;
    STL [R1+0x50], R37 ;
    FADD R13, R13, R14 ;
    FMUL R14, R10, R15 ;
    FMUL R15, R11, R14 ;
    FMUL R16, R12, R15 ;
    F2FP.BF16.F32.PACK_AB R37, R53, R37 ;
    STL [R1+0x54], R40 ;
    MUFU.EX2 R10, R14 ;
    FADD R13, R13, R16 ;
    FMUL R14, R10, R15 ;
    F2FP.BF16.F32.PACK_AB R40, R54, R40 ;
    IADD3 R20, PT, PT, R20, -0x1, RZ ;
    ISETP.NE.U32.AND P0, PT, R20, RZ, PT ;
    @P0 BRA L_softmax ;
    UPRMT UR4, UR37, 0x654, UR44 ;
    IADD3 R30, PT, PT, R37, UR4, R40 ;
    STG.E desc[UR8][R2.64], R30 ;
    EXIT ;
.endentry
";
    let (ok, frozen, log) = run_mode_a(k, &[]);
    assert!(ok, "Gap B softmax probe failed:\n{log}");
    assert!(log.contains(CLEAN_DEP), "DEP_VERIFY:\n{log}");
    assert!(log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "FLOW:\n{log}");

    let lines = insn_lines(&frozen);
    // 1. Prologue S2UR UR37 must NOT be unnecessarily early-drained onto SB4 before L_softmax.
    let s2ur_i = lines.iter().position(|l| l.contains("S2UR UR37")).expect("S2UR UR37");
    let loop_i = lines.iter().position(|l| l.contains("MUFU.EX2 R10, R10")).expect("softmax top");
    let s2ur_wb = wb_char(lines[s2ur_i]);
    let early_drained = lines[(s2ur_i + 1)..loop_i]
        .iter()
        .any(|l| wait_field(l).contains(s2ur_wb));
    assert!(
        !early_drained,
        "Gap B: prologue S2UR UR37 (W{s2ur_wb}) spanning only softmax MUFU+STL loop must NOT early-drain:\n{frozen}"
    );

    // 2. F2FP overwriters of STL data (R37, R40) must NOT carry redundant wait bits because STL :R
    //    coalesced with the post-dominating MUFU consumer wait (FMUL)!
    for f2fp_pat in ["F2FP.BF16.F32.PACK_AB R37", "F2FP.BF16.F32.PACK_AB R40"] {
        let fl = lines.iter().copied().find(|l| l.contains(f2fp_pat)).unwrap();
        assert_eq!(
            wait_field(fl),
            "[B------",
            "Gap B: `{f2fp_pat}` must carry zero explicit wait bits (STL :R drained by MUFU consumer):\n{fl}\n{frozen}"
        );
    }
}

#[test]
fn sm103a_gap_c_fp4_prologue_premerge_ldc_spin_rb_early_and_utcbar_dealias() {
    // Reproduces all 3 Gap C mechanisms:
    //  (1) Single-insn pre-merge prologue block `L_cold_ldc: LDC R69, c[0x0][0xca0]` falling into
    //      merge block `L_merge: ... ; ULEA ; @P0 BRA L_mma` -> drains LDC R69 in L_merge!
    //  (2) `UTCBAR.MULTICAST` inside an `UTCCP`/`UTCOMMA.4X` loop with free non-SB0 SB -> takes
    //      a free non-SB0 SB (R != 0) instead of aliasing onto UTCCP/UTCOMMA's SB0!
    //  (3) 4-insn `SYNCS.PHASECHK` spin-loop at distance >= 64 from `UTCCP :R0` -> `NANOSLEEP.SYNCS`
    //      must NOT receive `rb_early` `B0` (defers cleanly to `BRA L_resume`)!
    let mut k = String::from(
        ".entry sm103a_gap_c_fp4_probe\n    .reg R0-R71\n    .param ptr out\n    LDCU.64 UR54, c[0x0][0x358] ;\n    UMOV UR20, 0x0 ;\n    UMOV UR21, 0x0 ;\n    UMOV UR22, 0x0 ;\n    UMOV UR28, 0x0 ;\n    UMOV UR29, 0x0 ;\n    UMOV UR36, 0x0 ;\n    UMOV UR51, 0x0 ;\n    UMOV UR4, 0x0 ;\n    UMOV UR5, 0x0 ;\n    UMOV UR6, 0x0 ;\n    UMOV UR7, 0x0 ;\n    UMOV UR8, 0x0 ;\n    UMOV UR10, 0x0 ;\n    UMOV UR12, 0x0 ;\n    UMOV UR16, 0x0 ;\n    MOV R0, 0x0 ;\n    MOV R2, 0x0 ;\n    MOV R8, 0x0 ;\n    MOV R11, 0x4 ;\n    UISETP.NE.U32.AND UP0, UPT, UR4, URZ, UPT ;\n    BRA.U !UP0, L_cold_ldc ;\n    LDC.64 R2, c[0x0][0xca8] ;\n    LDG.E R69, desc[UR54][R2.64] ;\n    BRA L_merge ;\nL_cold_ldc:\n    LDC R69, c[0x0][0xca0] ;\nL_merge:\n    MOV R12, R0 ;\n    ULEA UR51, UR4, UR51, 0x18 ;\n    ISETP.NE.U32.AND P0, PT, R11, RZ, PT ;\n    @!P0 BRA L_epilogue ;\nL_mma:\n    UTCCP.T.S.4x32dp128bit tmem[UR20+0x100], gdesc[UR8] ;\n    UTCCP.T.S.4x32dp128bit tmem[UR20+0x104], gdesc[UR16] ;\n    UTCBAR.MULTICAST [UR12], URZ, UR5 ;\n    UTCOMMA.4X gdesc[UR8], gdesc[UR4], tmem[UR28], tmem[UR6], idesc[UR7], tmem[UR36], UPT ;\n    UIADD3 UR5, UPT, UPT, UR22, 0x1, URZ ;\n    SYNCS.PHASECHK.TRANS64.TRYWAIT P1, [UR29], R8 ;\n",
    );
    // Add 60 independent filler instructions before branching to the 4-insn spin loop so
    // distance from UTCCP (@L_mma) reaches >= 64 right inside L_spin!
    for step in 0..60 {
        let r = 20 + (step % 8);
        k.push_str(&format!("    IADD3 R{r}, PT, PT, R{r}, 0x1, RZ ;\n"));
    }
    k.push_str(
        "    @!P1 BRA L_spin_entry ;\nL_resume:\n    UIADD3 UR8, UPT, UPT, UR21, 0x4, URZ ;\n    UIADD3 UR16, UPT, UPT, UR8, 0x20, URZ ;\n    IADD3 R11, PT, PT, R11, -0x1, RZ ;\n    ISETP.NE.U32.AND P0, PT, R11, RZ, PT ;\n    @P0 BRA L_mma ;\nL_epilogue:\n    IADD3 R30, PT, PT, R69, R20, RZ ;\n    STG.E desc[UR54][R2.64], R30 ;\n    EXIT ;\nL_spin_entry:\n    MOV R4, UR29 ;\nL_spin:\n    SYNCS.PHASECHK.TRANS64.TRYWAIT P1, [R4+URZ], R8 ;\n    @!P1 NANOSLEEP.SYNCS 0x989680 ;\n    @!P1 SYNCS.PHASECHK.TRANS64 P1, [R4+URZ], R8 ;\n    @!P1 BRA L_spin ;\n    BRA L_resume ;\n.endentry\n",
    );

    let (ok, frozen, log) = run_mode_a(&k, &[]);
    assert!(ok, "Gap C fp4 probe failed:\n{log}");
    assert!(log.contains(CLEAN_DEP), "DEP_VERIFY:\n{log}");
    assert!(log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "FLOW:\n{log}");
    assert!(!log.contains("HAZ RAW"), "HAZ RAW:\n{log}");

    let lines = insn_lines(&frozen);
    // 1. Single-insn pre-merge prologue LDC R69 must drain inside L_merge before L_mma!
    let ldc_i = lines.iter().position(|l| l.contains("LDC R69,")).expect("LDC R69");
    let mma_i = lines.iter().position(|l| l.contains("UTCCP.T.S")).expect("L_mma");
    let ldc_wb = wb_char(lines[ldc_i]);
    assert!(ldc_wb.is_ascii_digit());
    let drained_in_merge = lines[(ldc_i + 1)..mma_i]
        .iter()
        .any(|l| wait_field(l).contains(ldc_wb));
    assert!(
        drained_in_merge,
        "Gap C: single-insn pre-merge LDC R69 (W{ldc_wb}) must drain in merge block before L_mma:\n{frozen}"
    );

    // 2. UTCBAR.MULTICAST must de-alias off SB0 onto a free non-SB0 SB!
    let utcbar = lines.iter().copied().find(|l| l.contains("UTCBAR.MULTICAST")).expect("UTCBAR");
    let ur_rb = rb_char(utcbar);
    assert!(
        ur_rb.is_ascii_digit() && ur_rb != '0',
        "Gap C: UTCBAR.MULTICAST must de-alias off SB0 when a free non-SB0 SB exists, got R{ur_rb}:\n{utcbar}\n{frozen}"
    );

    // 3. Spin-loop NANOSLEEP.SYNCS must NOT receive rb_early B0!
    let ns = lines.iter().copied().find(|l| l.contains("NANOSLEEP.SYNCS")).expect("NANOSLEEP");
    assert!(
        !wait_field(ns).contains('0'),
        "Gap C: spin-loop NANOSLEEP.SYNCS must NOT carry rb_early B0:\n{ns}\n{frozen}"
    );
}

#[test]
fn sm103a_membar_elide_rejects_cfg_joins_and_skipped_sts() {
    let hdr = "\
.entry membar_elide_cfg_check
    .reg R0-R63
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    UMOV UR12, 0x0 ;
    UMOV UR14, 0x0 ;
    UMOV UR16, 0x0 ;
    UMOV UR4, 0x0 ;
    UMOV UR5, 0x8100010 ;
    MOV R56, 0x0 ;
    MOV R57, 0x0 ;
    MOV R62, 0x0 ;
    ISETP.NE.U32.AND P0, PT, R56, RZ, PT ;
";
    // 1. CFG_BAR_join: BAR.SYNC branch jumps into L_mb while STS immediately precedes L_mb in text.
    let cfg_bar_join = format!(
        "{hdr}    @P0 BRA L_bar ;\n    BRA L_sts ;\nL_bar:\n    BAR.SYNC.DEFER_BLOCKING 0x1, 0x400 ;\n    BRA L_mb ;\nL_sts:\n    LDG.E.128 R4, desc[UR6][R56.64+0x0] ;\n    STS.128 [R62+0x0], R4 ;\nL_mb:\n    MEMBAR.ALL.CTA ;\n    FENCE.VIEW.ASYNC.S ;\n    UTCHMMA gdesc[UR16], gdesc[UR14], tmem[UR12], tmem[UR4], idesc[UR5], UPT ;\n    EXIT ;\n.endentry\n"
    );
    // 2. CFG_STS_in_other_bb: @P0 BRA L_mb skips STS and joins at L_mb.
    let cfg_sts_other_bb = format!(
        "{hdr}    @P0 BRA L_mb ;\n    LDG.E.128 R4, desc[UR6][R56.64+0x0] ;\n    STS.128 [R62+0x0], R4 ;\nL_mb:\n    MEMBAR.ALL.CTA ;\n    FENCE.VIEW.ASYNC.S ;\n    UTCHMMA gdesc[UR16], gdesc[UR14], tmem[UR12], tmem[UR4], idesc[UR5], UPT ;\n    EXIT ;\n.endentry\n"
    );
    // 3. CFG_FENCE_join: branch jumps directly to FENCE (c.pred[idx+1] != [idx]).
    let cfg_fence_join = format!(
        "{hdr}    @P0 BRA L_fence ;\n    LDG.E.128 R4, desc[UR6][R56.64+0x0] ;\n    STS.128 [R62+0x0], R4 ;\n    MEMBAR.ALL.CTA ;\nL_fence:\n    FENCE.VIEW.ASYNC.S ;\n    UTCHMMA gdesc[UR16], gdesc[UR14], tmem[UR12], tmem[UR4], idesc[UR5], UPT ;\n    EXIT ;\n.endentry\n"
    );
    for (name, src) in [
        ("CFG_BAR_join", cfg_bar_join),
        ("CFG_STS_in_other_bb", cfg_sts_other_bb),
        ("CFG_FENCE_join", cfg_fence_join),
    ] {
        let (ok, fz, log) = run_mode_a(&src, &[("CUBIT_ELIDE_MEMBAR_FENCE_RB", "1")]);
        assert!(ok, "{name} failed:\n{log}");
        assert!(log.contains(CLEAN_DEP), "{name} DEP_VERIFY:\n{log}");
        let lines = insn_lines(&fz);
        let mi = lines.iter().position(|l| l.contains("MEMBAR.ALL.CTA")).unwrap();
        let mr = rb_char(lines[mi]);
        assert!(
            mr.is_ascii_digit(),
            "MEMBAR elide ({name}): MEMBAR :R must be PRESERVED on non-straight-line CFG, got R{mr}:\n{fz}"
        );
        assert!(
            wait_field(lines[mi + 1]).contains(mr),
            "MEMBAR elide ({name}): FENCE must wait MEMBAR R{mr}:\n{fz}"
        );
    }
}

#[test]
fn sm103a_membar_elide_rejects_async_proxy_post_blockers() {
    let base = "\
.entry membar_elide_post_check
    .reg R0-R63
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    UMOV UR12, 0x0 ;
    UMOV UR14, 0x0 ;
    UMOV UR16, 0x0 ;
    UMOV UR4, 0x0 ;
    UMOV UR5, 0x8100010 ;
    MOV R56, 0x0 ;
    MOV R57, 0x0 ;
    MOV R62, 0x0 ;
    LDG.E.128 R4, desc[UR6][R56.64+0x0] ;
    STS.128 [R62+0x0], R4 ;
    MEMBAR.ALL.CTA ;
    FENCE.VIEW.ASYNC.S ;
__POST__
    UTCHMMA gdesc[UR16], gdesc[UR14], tmem[UR12], tmem[UR4], idesc[UR5], UPT ;
    EXIT ;
.endentry
";
    for (name, post) in [
        ("UTCBAR_post", "    UTCBAR.MULTICAST [UR12], URZ, UR5 ;"),
        ("UTCCP_post", "    UTCCP.T.S.4x32dp128bit tmem[UR12+0x100], gdesc[UR16] ;"),
    ] {
        let src = base.replace("__POST__", post);
        let (ok, fz, log) = run_mode_a(&src, &[("CUBIT_ELIDE_MEMBAR_FENCE_RB", "1")]);
        assert!(ok, "{name} failed:\n{log}");
        assert!(log.contains(CLEAN_DEP), "{name} DEP_VERIFY:\n{log}");
        let lines = insn_lines(&fz);
        let mi = lines.iter().position(|l| l.contains("MEMBAR.ALL.CTA")).unwrap();
        let mr = rb_char(lines[mi]);
        assert!(
            mr.is_ascii_digit(),
            "MEMBAR elide ({name}): MEMBAR :R must be PRESERVED when {name} sits between FENCE and UTCHMMA, got R{mr}:\n{fz}"
        );
        assert!(
            wait_field(lines[mi + 1]).contains(mr),
            "MEMBAR elide ({name}): FENCE must wait MEMBAR R{mr}:\n{fz}"
        );
    }
    // Control: straight-line single-pred STS -> MEMBAR -> FENCE -> UTCHMMA STILL elides!
    let straight = base.replace("__POST__\n", "");
    let (ok_s, fz_s, log_s) = run_mode_a(&straight, &[("CUBIT_ELIDE_MEMBAR_FENCE_RB", "1")]);
    assert!(ok_s, "straight-line control failed:\n{log_s}");
    let ls = insn_lines(&fz_s);
    let mi_s = ls.iter().position(|l| l.contains("MEMBAR.ALL.CTA")).unwrap();
    assert_eq!(
        rb_char(ls[mi_s]),
        '-',
        "MEMBAR elide control: straight-line single-pred STS->MEMBAR->FENCE->UTCHMMA must still elide :R:\n{fz_s}"
    );
}

#[test]
fn sm103a_p04c_walks_past_fence_and_rejects_guarded_fence() {
    // Part 1 (F2_fence_hides_mufu, ZERO hand_sched): 6 live non-FENCE producers occupy all 6
    // SBs across the 12x LDG burst, forcing FENCE.VIEW.ASYNC.S to share an SB with an earlier
    // live non-FENCE producer. P0-4c MUST walk c.pred[p] past FENCE, discover the earlier live
    // non-FENCE producer, and refuse to reuse FENCE's SB for the LDG burst!
    let mut k1 = String::from(
        ".entry p04c_fence_hides_live_prod\n    .reg R0-R79\n    .param ptr out\n    LDCU.64 UR6, c[0x0][0x358] ;\n    UMOV UR12, 0x0 ;\n    UMOV UR14, 0x0 ;\n    UMOV UR16, 0x0 ;\n    UMOV UR4, 0x0 ;\n    UMOV UR5, 0x8100010 ;\n    MOV R54, 0x0 ;\n    MOV R55, 0x0 ;\n    MOV R56, 0x0 ;\n    MOV R57, 0x0 ;\n    MOV R58, 0x0 ;\n    MOV R60, 0x0 ;\n    MOV R62, 0x0 ;\n    LDC R70, c[0x0][0x390] ;\n    LDS R71, [R62+0x4] ;\n    LDL.LU R72, [R60+0x10] ;\n    LDG.E R73, desc[UR6][R56.64+0x1800] ;\n    MUFU.EX2 R54, R55 ;\n    MUFU.RCP R58, R55 ;\n    FENCE.VIEW.ASYNC.S ;\n",
    );
    for idx in 0..12 {
        k1.push_str(&format!(
            "    LDG.E.128 R{}, desc[UR6][R56.64+{:#x}] ;\n",
            4 + idx * 4,
            idx * 0x200
        ));
    }
    k1.push_str("    IADD3 R64, PT, PT, R62, 0x0, RZ ;\n");
    for idx in 0..12 {
        k1.push_str(&format!(
            "    STS.128 [R64+{:#x}], R{} ;\n",
            idx * 0x200,
            4 + idx * 4
        ));
    }
    k1.push_str(
        "    UTCHMMA gdesc[UR16], gdesc[UR14], tmem[UR12], tmem[UR4], idesc[UR5], UPT ;\n    IADD3 R66, PT, PT, R70, R71, R72 ;\n    IADD3 R66, PT, PT, R66, R73, R54 ;\n    IADD3 R66, PT, PT, R66, R58, RZ ;\n    STG.E desc[UR6][R56.64], R66 ;\n    EXIT ;\n.endentry\n",
    );
    let (ok1, fz1, log1) = run_mode_a(&k1, &[]);
    assert!(ok1, "F2a fence_hides_mufu failed:\n{log1}");
    assert!(log1.contains(CLEAN_DEP), "F2a DEP_VERIFY:\n{log1}");
    assert!(log1.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "F2a FLOW:\n{log1}");
    let l1 = insn_lines(&fz1);
    let fi1 = l1.iter().position(|l| l.contains("FENCE.VIEW.ASYNC.S")).unwrap();
    let fwb1 = wb_char(l1[fi1]);
    assert!(fwb1.is_ascii_digit());
    let has_prior_non_fence_on_fwb1 = l1[..fi1]
        .iter()
        .any(|l| !l.contains("FENCE") && !l.contains("LDCU") && wb_char(l) == fwb1);
    assert!(
        has_prior_non_fence_on_fwb1,
        "test precondition: FENCE W{fwb1} must share an SB with an earlier live non-FENCE producer:\n{fz1}"
    );
    let ldg_wbs1: Vec<char> = l1
        .iter()
        .filter(|l| l.contains("LDG.E.128"))
        .map(|l| wb_char(l))
        .collect();
    assert!(
        !ldg_wbs1.contains(&fwb1),
        "P0-4c (fence hides live producer): must NOT reuse FENCE W{fwb1} when an earlier non-FENCE producer is also live on W{fwb1}; LDG WBs={ldg_wbs1:?}:\n{fz1}"
    );

    // Part 2 (guarded @P0 FENCE.VIEW.ASYNC.S, ZERO hand_sched): 4 live non-FENCE producers occupy
    // 4 SBs, guarded @P0 FENCE gets the 5th SB cleanly. P0-4c MUST require `!guarded[p]` on FENCE
    // and refuse to reuse the guarded FENCE's SB!
    let mut k2 = String::from(
        ".entry p04c_guarded_fence\n    .reg R0-R79\n    .param ptr out\n    LDCU.64 UR6, c[0x0][0x358] ;\n    UMOV UR12, 0x0 ;\n    UMOV UR14, 0x0 ;\n    UMOV UR16, 0x0 ;\n    UMOV UR4, 0x0 ;\n    UMOV UR5, 0x8100010 ;\n    MOV R56, 0x0 ;\n    MOV R57, 0x0 ;\n    MOV R60, 0x0 ;\n    MOV R62, 0x0 ;\n    ISETP.NE.U32.AND P0, PT, R56, RZ, PT ;\n    LDC R70, c[0x0][0x390] ;\n    LDS R71, [R62+0x4] ;\n    LDL.LU R72, [R60+0x10] ;\n    LDG.E R73, desc[UR6][R56.64+0x1800] ;\n    @P0 FENCE.VIEW.ASYNC.S ;\n",
    );
    for idx in 0..12 {
        k2.push_str(&format!(
            "    LDG.E.128 R{}, desc[UR6][R56.64+{:#x}] ;\n",
            4 + idx * 4,
            idx * 0x200
        ));
    }
    k2.push_str("    IADD3 R64, PT, PT, R62, 0x0, RZ ;\n");
    for idx in 0..12 {
        k2.push_str(&format!(
            "    STS.128 [R64+{:#x}], R{} ;\n",
            idx * 0x200,
            4 + idx * 4
        ));
    }
    k2.push_str(
        "    UTCHMMA gdesc[UR16], gdesc[UR14], tmem[UR12], tmem[UR4], idesc[UR5], UPT ;\n    IADD3 R66, PT, PT, R70, R71, R72 ;\n    IADD3 R66, PT, PT, R66, R73, RZ ;\n    STG.E desc[UR6][R56.64], R66 ;\n    EXIT ;\n.endentry\n",
    );
    let (ok2, fz2, log2) = run_mode_a(&k2, &[]);
    assert!(ok2, "F2a guarded_fence failed:\n{log2}");
    assert!(log2.contains(CLEAN_DEP), "F2a guarded_fence DEP_VERIFY:\n{log2}");
    assert!(log2.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "F2a guarded_fence FLOW:\n{log2}");
    let l2 = insn_lines(&fz2);
    let fence2 = l2.iter().copied().find(|l| l.contains("FENCE.VIEW.ASYNC.S")).unwrap();
    let fwb2 = wb_char(fence2);
    assert!(fwb2.is_ascii_digit());
    let ldg_wbs2: Vec<char> = l2
        .iter()
        .filter(|l| l.contains("LDG.E.128"))
        .map(|l| wb_char(l))
        .collect();
    assert!(
        !ldg_wbs2.contains(&fwb2),
        "P0-4c (guarded FENCE): must require `!guarded[p]` on FENCE and NOT reuse W{fwb2}; LDG WBs={ldg_wbs2:?}:\n{fz2}"
    );
}

#[test]
fn sm103a_p04c_drains_bp_requires_single_unguarded_cfg_pred() {
    // Part 1 (multi-pred CFG join): @P1 BRA L_join skips SYNCS.PHASECHK [W5], jumping straight
    // into `L_join: [B5] @!P1 IADD3`. Because c.pred[L_join] != [L_join - 1], L_join does NOT
    // drain W5 on the @P1-taken path, so P0-4c MUST discover live `LDL.LU R55 [W5]` and NOT
    // reuse W5 for the following 8x LDL.LU burst!
    let k_multipred = "\
.entry p04c_drains_bp_multipred
    .reg R0-R63
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    MOV R1, 0x0 ;
    MOV R2, 0x1 ;
    MOV R3, 0x0 ;
    MOV R50, 0x0 ;
    MOV R54, 0x0 ;
    UMOV UR5, 0x0 ;
    ISETP.NE.U32.AND P1, PT, R2, RZ, PT ;
    [B------:R-:W5:Y:S04] LDL.LU R55, [R1+0x80] ;
    @P1 BRA L_join ;
    [B------:R-:W5:Y:S04] SYNCS.PHASECHK.TRANS64.TRYWAIT P1, [UR5], R2 ;
L_join:
    [B-----5:R-:W-:Y:S04] @!P1 IADD3 R54, PT, PT, R54, 0x1, RZ ;
    LDL.LU R40, [R1+0x10] ;
    LDL.LU R41, [R1+0x14] ;
    LDL.LU R42, [R1+0x18] ;
    LDL.LU R43, [R1+0x1c] ;
    LDL.LU R44, [R1+0x20] ;
    LDL.LU R45, [R1+0x24] ;
    LDL.LU R46, [R1+0x28] ;
    LDL.LU R47, [R1+0x2c] ;
    IADD3 R50, PT, PT, R50, R55, R54 ;
    IADD3 R50, PT, PT, R50, R40, R41 ;
    IADD3 R50, PT, PT, R50, R42, R43 ;
    IADD3 R50, PT, PT, R50, R44, R45 ;
    IADD3 R50, PT, PT, R50, R46, R47 ;
    STG.E desc[UR8][R2.64], R50 ;
    EXIT ;
.endentry
";
    let (ok1, fz1, log1) = run_mode_a(k_multipred, &[]);
    assert!(ok1, "F2b multipred failed:\n{log1}");
    assert!(log1.contains(CLEAN_DEP), "F2b multipred DEP_VERIFY:\n{log1}");
    assert!(log1.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "F2b multipred FLOW:\n{log1}");
    let l1 = insn_lines(&fz1);
    let burst_wbs1: Vec<char> = l1
        .iter()
        .filter(|l| l.contains("LDL.LU R4"))
        .map(|l| wb_char(l))
        .collect();
    assert!(
        !burst_wbs1.contains(&'5'),
        "P0-4c (multi-pred join): must NOT treat multi-pred L_join as draining W5; burst WBs={burst_wbs1:?}:\n{fz1}"
    );

    // Part 2 (guarded p-1): single CFG pred c.pred[p] == [p-1], but p-1 itself is guarded
    // (@P2 SYNCS.PHASECHK [W5]). When P2 is false, p-1 does not arm W5 or produce P1, so p
    // does NOT unconditionally drain W5; P0-4c MUST discover `LDL.LU R55 [W5]` and NOT reuse W5!
    let k_guarded_pred = "\
.entry p04c_drains_bp_guarded_pred
    .reg R0-R63
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    MOV R1, 0x0 ;
    MOV R2, 0x1 ;
    MOV R3, 0x0 ;
    MOV R50, 0x0 ;
    MOV R54, 0x0 ;
    UMOV UR5, 0x0 ;
    ISETP.NE.U32.AND P1, PT, R2, RZ, PT ;
    ISETP.NE.U32.AND P2, PT, R1, RZ, PT ;
    [B------:R-:W5:Y:S04] LDL.LU R55, [R1+0x80] ;
    [B------:R-:W5:Y:S04] @P2 SYNCS.PHASECHK.TRANS64.TRYWAIT P1, [UR5], R2 ;
    [B-----5:R-:W-:Y:S04] @!P1 IADD3 R54, PT, PT, R54, 0x1, RZ ;
    LDL.LU R40, [R1+0x10] ;
    LDL.LU R41, [R1+0x14] ;
    LDL.LU R42, [R1+0x18] ;
    LDL.LU R43, [R1+0x1c] ;
    LDL.LU R44, [R1+0x20] ;
    LDL.LU R45, [R1+0x24] ;
    LDL.LU R46, [R1+0x28] ;
    LDL.LU R47, [R1+0x2c] ;
    IADD3 R50, PT, PT, R50, R55, R54 ;
    IADD3 R50, PT, PT, R50, R40, R41 ;
    IADD3 R50, PT, PT, R50, R42, R43 ;
    IADD3 R50, PT, PT, R50, R44, R45 ;
    IADD3 R50, PT, PT, R50, R46, R47 ;
    STG.E desc[UR8][R2.64], R50 ;
    EXIT ;
.endentry
";
    let (ok2, fz2, log2) = run_mode_a(k_guarded_pred, &[]);
    assert!(ok2, "F2b guarded_pred failed:\n{log2}");
    assert!(log2.contains(CLEAN_DEP), "F2b guarded_pred DEP_VERIFY:\n{log2}");
    assert!(log2.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "F2b guarded_pred FLOW:\n{log2}");
    let l2 = insn_lines(&fz2);
    let burst_wbs2: Vec<char> = l2
        .iter()
        .filter(|l| l.contains("LDL.LU R4"))
        .map(|l| wb_char(l))
        .collect();
    assert!(
        !burst_wbs2.contains(&'5'),
        "P0-4c (guarded p-1): must require `!guarded[p - 1]` and NOT reuse W5; burst WBs={burst_wbs2:?}:\n{fz2}"
    );
}

#[test]
fn sm103a_p04c_no_fence_consumer_uses_token_reads() {
    // `no_fence_consumer_in_window` must check `sync_class::token_reads(&insns[x])` for both
    // TOKEN_FENCE (0x4000) and TOKEN_MBAR (0x4001) so BAR.SYNC (not covered by `classify()`)
    // and UTCHMMA (waits TOKEN_FENCE=0x4000) inside `on_b` block P0-4c from reusing FENCE's SB!
    for (name, mid) in [
        ("BAR_in_window", "    [B------:R-:W-:Y:S06] BAR.SYNC.DEFER_BLOCKING 0x1, 0x400 ;\n"),
        ("UTCHMMA_in_window", "    [B------:R-:W-:Y:S01] UTCHMMA gdesc[UR16], gdesc[UR14], tmem[UR12], tmem[UR4], idesc[UR5], UPT ;\n"),
    ] {
        let mut k = String::from(
            ".entry p04c_token_reads_check\n    .reg R0-R79\n    .param ptr out\n    LDCU.64 UR6, c[0x0][0x358] ;\n    UMOV UR12, 0x0 ;\n    UMOV UR14, 0x0 ;\n    UMOV UR16, 0x0 ;\n    UMOV UR4, 0x0 ;\n    UMOV UR5, 0x8100010 ;\n    MOV R56, 0x0 ;\n    MOV R57, 0x0 ;\n    MOV R60, 0x0 ;\n    MOV R62, 0x0 ;\n    LDC R70, c[0x0][0x390] ;\n    LDS R71, [R62+0x4] ;\n    LDL.LU R72, [R60+0x10] ;\n    LDG.E R73, desc[UR6][R56.64+0x1800] ;\n    FENCE.VIEW.ASYNC.S ;\n",
        );
        for idx in 0..12 {
            k.push_str(&format!(
                "    LDG.E.128 R{}, desc[UR6][R56.64+{:#x}] ;\n",
                4 + idx * 4,
                idx * 0x200
            ));
        }
        k.push_str(mid);
        k.push_str("    IADD3 R64, PT, PT, R62, 0x0, RZ ;\n");
        for idx in 0..12 {
            k.push_str(&format!(
                "    STS.128 [R64+{:#x}], R{} ;\n",
                idx * 0x200,
                4 + idx * 4
            ));
        }
        k.push_str(
            "    UTCHMMA gdesc[UR16], gdesc[UR14], tmem[UR12], tmem[UR4], idesc[UR5], UPT ;\n    IADD3 R66, PT, PT, R70, R71, R72 ;\n    IADD3 R66, PT, PT, R66, R73, RZ ;\n    STG.E desc[UR6][R56.64], R66 ;\n    EXIT ;\n.endentry\n",
        );
        let (ok, fz, log) = run_mode_a(&k, &[]);
        assert!(ok, "{name} failed:\n{log}");
        let lines = insn_lines(&fz);
        let fence = lines.iter().copied().find(|l| l.contains("FENCE.VIEW.ASYNC.S")).unwrap();
        let fwb = wb_char(fence);
        assert!(fwb.is_ascii_digit());
        let ldg_wbs: Vec<char> = lines
            .iter()
            .filter(|l| l.contains("LDG.E.128"))
            .map(|l| wb_char(l))
            .collect();
        assert!(
            !ldg_wbs.contains(&fwb),
            "P0-4c ({name}): must block TOKEN_FENCE reuse when {name} sits inside `on_b`; LDG WBs={ldg_wbs:?}:\n{fz}"
        );
    }
}
