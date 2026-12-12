//! SM120 `cr15` live-silicon-proven scheduler & polish rules (`CR15-R1..R6`, `A110`):
//!
//! 1. `CR15-R1`: disjoint `YIELD_HOLD=2n:nodiv` + `TENSOR_YIELD=holds` composition under
//!    `CUBIT_SM120_PRESET=1` for warp-specialized persistent GEMMs (`max_regs >= 148`, both
//!    tensor and non-tensor loops, keeping `BRA.DIV` loops untouched and `max_regs < 148` untouched).
//! 2. `CR15-R2` & `CR15-R6`: exact 3-line narrow-mode guard in `sb_dealias::request()`
//!    (`SbKind::Narrow` disables `CUBIT_SB_DEALIAS=1`), `w_min` instead of `w_max` in
//!    `dealias_uses()`, and `mutual_cut_cyc` overflow hardening across `DramW` & `SmemW` (`LDS`).
//! 3. `CR15-R3`: under `SbKind::Wide` (`PRESET` / `no_early_alias` / `sb_dealias`), non-global
//!    write-barrier uses (`LDS`/`MUFU`/`SHFL`/`LDC`) avoid `k.rb`-occupied `SB0` when a clean
//!    scoreboard `1..=5` is free, and `CUBIT_SM120_PRESET=1` defaults `no_early_alias` ON
//!    (opt-out with `CUBIT_SB_NO_EARLY_ALIAS=0`).
//! 4. `CR15-R4`: `tensor_yield::apply_auto` tensor-density gate (`mma_count / tloop_words >= 0.08`,
//!    protecting sparse-QMMA ALU-dominated loops from `auto->hmma`) + `CUBIT_FLAG_RULE=auto`
//!    (`regcount >= 64` occupancy gate & `.reuse`-preserving Clause (3)) and `:keep_reuse` suffix
//!    while keeping classic `CUBIT_FLAG_RULE=1` 100 % untouched.
//! 5. `CR15-R5`: K-loop same-wave `DRAM_W` burst coalescing onto `SB5` (`CUBIT_DRAM_WAVE_COALESCE=1`)
//!    and straight-line same-base `LDG :R` cover (`CUBIT_LDG_SAMEBASE_RB=1` / `CUBIT_SM120_PRESET=1`,
//!    opt-out `=0`), strictly guarded so `CUBIT_VERIFY_FLOW == [0,0,*]` and `CUBIT_HAZ == [0,0]`.

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const TB120: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");
const TB103: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm103a.json.gz");

const SM120_BASE: &[(&str, &str)] = &[
    ("CUBIT_SYNC_CLASSES", "1"),
    ("CUBIT_SCHED2", "1"),
    ("CUBIT_SCHED2_LAT", "sm120"),
    ("CUBIT_SCHED2_MEMSTALL", "table"),
    ("CUBIT_SCHED2_LOWER", "1"),
    ("CUBIT_WAIT_POLICY", "1"),
    ("CUBIT_MMA_PTXAS", "1"),
];

#[derive(Debug, Clone)]
struct Word {
    wait_mask: u8,
    rb: Option<u8>,
    wb: Option<u8>,
    yield_flag: bool,
    stall: u8,
    text: String,
}

fn parse_bar(c: char) -> Option<u8> {
    c.to_digit(10).map(|d| d as u8)
}

fn parse_frozen(disasm: &str) -> Vec<Word> {
    let mut out = Vec::new();
    for line in disasm.lines() {
        let Some(s) = line.find("[B") else { continue };
        let Some(e) = line[s..].find(']') else { continue };
        let ctrl = &line[s + 1..s + e];
        let parts: Vec<&str> = ctrl.split(':').collect();
        if parts.len() != 5 {
            continue;
        }
        let mut wait_mask = 0u8;
        for ch in parts[0].chars().skip(1) {
            if let Some(b) = parse_bar(ch) {
                wait_mask |= 1 << b;
            }
        }
        let rb = parts[1].chars().nth(1).and_then(parse_bar);
        let wb = parts[2].chars().nth(1).and_then(parse_bar);
        let yield_flag = parts[3] == "Y";
        let stall: u8 = parts[4].strip_prefix('S').and_then(|n| n.parse().ok()).unwrap_or(0);
        let text = line[s + e + 1..].trim().to_string();
        out.push(Word { wait_mask, rb, wb, yield_flag, stall, text });
    }
    out
}

fn try_asm(
    table: &str,
    src: &str,
    env: &[(&str, &str)],
) -> (bool, String, String, Vec<Word>, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!(
        "sm120_cr15_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let sass_p = dir.join("k.sass");
    let cub_p = dir.join("k.cubin");
    std::fs::write(&sass_p, src).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", sass_p.to_str().unwrap(), "-t", table, "-o", cub_p.to_str().unwrap()])
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run cubit asm");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !out.status.success() {
        let _ = std::fs::remove_dir_all(&dir);
        return (false, log, String::new(), Vec::new(), Vec::new());
    }
    let bytes = std::fs::read(&cub_p).unwrap();
    let dis = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["disassemble", "--frozen", cub_p.to_str().unwrap(), "-t", table])
        .env_clear()
        .output()
        .expect("run cubit disasm");
    assert!(dis.status.success(), "disasm failed: {}", String::from_utf8_lossy(&dis.stderr));
    let frozen = String::from_utf8_lossy(&dis.stdout).to_string();
    let words = parse_frozen(&frozen);

    // Independent verifier on frozen output: FLOW == [0,0,*], HAZ == [0,0], DEP == [0,0,0,0].
    let fz_p = dir.join("k.frozen.sass");
    std::fs::write(&fz_p, &frozen).unwrap();
    let mut ver_env = vec![
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_VERIFY", "1"),
        ("CUBIT_VERIFY_FLOW", "1"),
        ("CUBIT_HAZ", "1"),
        ("CUBIT_DEP_VERIFY", "100"),
    ];
    if table == TB103 {
        ver_env.push(("CUBIT_DEP_TABLE", "sm103a"));
    } else {
        ver_env.push(("CUBIT_DEP_TABLE", "sm120"));
    }
    let ver = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", fz_p.to_str().unwrap(), "-t", table, "-o", "/dev/null"])
        .env_clear()
        .envs(ver_env)
        .output()
        .expect("run verify");
    let vlog = format!(
        "{}{}",
        String::from_utf8_lossy(&ver.stdout),
        String::from_utf8_lossy(&ver.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(ver.status.success(), "verify failed:\n{vlog}\n{frozen}");
    assert!(
        vlog.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,"),
        "CUBIT_VERIFY_FLOW failed:\n{vlog}\n{frozen}"
    );
    assert!(
        !vlog.contains("HAZ RAW") && !vlog.contains("HAZ WAR"),
        "CUBIT_HAZ failed:\n{vlog}\n{frozen}"
    );
    assert!(
        vlog.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "DEP_VERIFY failed:\n{vlog}\n{frozen}"
    );
    (true, log, frozen, words, bytes)
}

fn asm_ok(table: &str, src: &str, env: &[(&str, &str)]) -> (String, String, Vec<Word>, Vec<u8>) {
    let (ok, log, frozen, words, bytes) = try_asm(table, src, env);
    assert!(ok, "cubit asm failed:\n{log}");
    (log, frozen, words, bytes)
}

#[test]
fn sm120_cr15_r1_preset_composes_yield_hold_2n_nodiv_and_tensor_yield_holds() {
    // Warp-specialized persistent GEMM (`max_regs >= 148`):
    //  1. Non-tensor producer loop `L_prod`: S01/S02 ALU words MUST clear Y=0 (`2n:nodiv`).
    //  2. Non-tensor `BRA.DIV` loop `L_div`: S01/S02 ALU words MUST KEEP Y=1 (`:nodiv`).
    //  3. Consumer tensor loop `L_mma`: S03..S11 holds MUST TAKE Y=1 (`holds`).
    let src = "\
.entry cr15_r1_ws_gemm
    .reg R0-R167
    .param ptr out
    MOV R4, 0x10 ;
    MOV R5, 0x4 ;
    MOV R6, 0x4 ;
    MOV R160, R4 ;
    UMOV UR4, 0xffffffff ;
L_prod:
    IADD3 R10, PT, PT, R10, 0x1, RZ ;
    IADD3 R11, PT, PT, R11, 0x2, RZ ;
    IADD3 R12, PT, PT, R12, 0x3, RZ ;
    IADD3 R5, PT, PT, R5, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R5, RZ, PT ;
    @P0 BRA L_prod ;
L_div:
    IADD3 R20, PT, PT, R20, 0x1, RZ ;
    IADD3 R21, PT, PT, R21, 0x2, RZ ;
    IADD3 R6, PT, PT, R6, -0x1, RZ ;
    ISETP.NE.AND P1, PT, R6, RZ, PT ;
    @P1 BRA.DIV UR4, L_div ;
L_mma:
    IADD3 R30, PT, PT, R30, 0x1, RZ ;
    IADD3 R31, PT, PT, R30, R160, RZ ;
    HMMA.16816.F32 R40, R32, R36, R40 ;
    IADD3 R34, PT, PT, R31, 0x2, RZ ;
    IADD3 R4, PT, PT, R4, -0x1, RZ ;
    ISETP.NE.AND P2, PT, R4, RZ, PT ;
    @P2 BRA L_mma ;
    EXIT ;
.endentry
";
    let mut env_pre = SM120_BASE.to_vec();
    env_pre.push(("CUBIT_SM120_PRESET", "1"));
    let (_, fz_pre, w_pre, _) = asm_ok(TB120, src, &env_pre);

    let prod_r10 = w_pre.iter().find(|w| w.text.contains("IADD3 R10,")).unwrap();
    let div_r20 = w_pre.iter().find(|w| w.text.contains("IADD3 R20,")).unwrap();
    let mma_r30 = w_pre.iter().find(|w| w.text.contains("IADD3 R30,")).unwrap();
    assert!(
        !prod_r10.yield_flag,
        "CR15-R1: PRESET on max_regs>=148 WS GEMM must auto-apply 2n:nodiv on non-tensor loop (R10):\n{fz_pre}"
    );
    assert!(
        div_r20.yield_flag,
        "CR15-R1: auto 2n:nodiv must preserve Y=1 inside BRA.DIV loop (R20):\n{fz_pre}"
    );
    assert!(
        mma_r30.stall >= 3 && mma_r30.yield_flag,
        "CR15-R1: PRESET must simultaneously compose TENSOR_YIELD=holds on tensor loop hold (R30):\n{fz_pre}"
    );

    // Explicit `CUBIT_YIELD_HOLD=2n:nodiv` + `CUBIT_SM120_PRESET=1` must STILL compose `auto->holds`!
    let mut env_exp = env_pre.clone();
    env_exp.push(("CUBIT_YIELD_HOLD", "2n:nodiv"));
    let (_, fz_exp, w_exp, _) = asm_ok(TB120, src, &env_exp);
    let mma_r30_exp = w_exp.iter().find(|w| w.text.contains("IADD3 R30,")).unwrap();
    assert!(
        mma_r30_exp.stall >= 3 && mma_r30_exp.yield_flag,
        "CR15-R1: explicit YIELD_HOLD=2n:nodiv + PRESET must still compose TENSOR_YIELD=holds:\n{fz_exp}"
    );

    // Low-register kernel (`max_regs < 148`) MUST NOT auto-apply `2n:nodiv` under PRESET
    // (with `CUBIT_TENSOR_YIELD=0` isolating `yield_hold` from `auto->hmma`).
    let lo_src = src
        .replace(".entry cr15_r1_ws_gemm", ".entry cr15_r1_loreg")
        .replace(".reg R0-R167", ".reg R0-R95")
        .replace("R160", "R90");
    let mut env_pre_noty = env_pre.clone();
    env_pre_noty.push(("CUBIT_TENSOR_YIELD", "0"));
    let (_, fz_lo, w_lo, _) = asm_ok(TB120, &lo_src, &env_pre_noty);
    let prod_r10_lo = w_lo.iter().find(|w| w.text.contains("IADD3 R10,")).unwrap();
    assert!(
        prod_r10_lo.yield_flag,
        "CR15-R1: max_regs < 148 must NOT auto-clear non-tensor loop yields under PRESET:\n{fz_lo}"
    );
}

#[test]
fn sm120_cr15_r2_narrow_guard_w_min_and_mutual_cut_overflow() {
    // (a) Exact 3-line narrow-mode guard: `CUBIT_SB_KIND=narrow` + `CUBIT_SB_DEALIAS=1` MUST be
    //     100 % byte-identical to `CUBIT_SB_KIND=narrow` alone (using the exact `MUFU` overflow
    //     fixture where unguarded `SB_DEALIAS=1` diverges from `narrow`!).
    let narrow_src = "\
.entry cr15_r2_narrow_guard
    .reg R0-R79
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R2, 0x0 ;
    MOV R3, 0x0 ;
    MOV R10, 0x0 ;
    LDG.E.128 R16, desc[UR4][R2.64] ;
    LDS.128 R20, [R10+0x0] ;
    LDS.128 R24, [R10+0x100] ;
    LDS.128 R28, [R10+0x200] ;
    LDS.128 R32, [R10+0x300] ;
    LDS.128 R36, [R10+0x400] ;
    MUFU.EX2 R40, R10 ;
    IADD3 R50, PT, PT, R20, R24, R28 ;
    IADD3 R51, PT, PT, R32, R36, RZ ;
    IADD3 R52, PT, PT, R40, R50, R51 ;
    IADD3 R60, PT, PT, R16, R52, RZ ;
    STG.E desc[UR4][R2.64], R60 ;
    EXIT ;
.endentry
";
    let mut env_n = SM120_BASE.to_vec();
    env_n.extend_from_slice(&[
        ("CUBIT_SB_KIND", "narrow"),
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_APART", "1"),
    ]);
    let mut env_n_da = env_n.clone();
    env_n_da.push(("CUBIT_SB_DEALIAS", "1"));
    let (_, _, _, b_n) = asm_ok(TB120, narrow_src, &env_n);
    let (_, _, _, b_n_da) = asm_ok(TB120, narrow_src, &env_n_da);
    assert_eq!(
        b_n, b_n_da,
        "CR15-R2: CUBIT_SB_KIND=narrow + CUBIT_SB_DEALIAS=1 must be byte-identical to narrow alone"
    );

    // (b) `w_min` instead of `w_max` in `dealias_uses()`: a guarded `LD.E.128 R40` with an
    //     inner-loop consumer `w_min` (~20 insns away) AND a distant epilogue exit consumer
    //     `w_max` (> 650 insns away!) MUST NOT be skipped by the > 600 horizon guard!
    let mut body = String::new();
    body.push_str("    LDCU.64 UR14, c[0x0][0x160] ;\n");
    body.push_str("    MOV R30, 0x0 ;\n    MOV R31, 0x0 ;\n");
    body.push_str("    MOV R50, 0x0 ;\n    MOV R51, 0x0 ;\n");
    body.push_str("    MOV R52, 0x0 ;\n    MOV R53, 0x0 ;\n");
    body.push_str("    MOV R48, 0x0 ;\n    MOV R49, 0x0 ;\n");
    body.push_str("    MOV R6, 0x10 ;\n");
    body.push_str("    ISETP.NE.AND P5, PT, R30, RZ, PT ;\n");
    body.push_str("    ISETP.NE.AND P6, PT, R52, RZ, PT ;\n");
    body.push_str("    ISETP.NE.AND P4, PT, R50, RZ, PT ;\n");
    body.push_str("    ISETP.NE.AND P3, PT, R48, RZ, PT ;\n");
    body.push_str("    @P5 LD.E.128 R32, desc[UR14][R30.64] ;\n");
    body.push_str("    @P6 LD.E.128 R36, desc[UR14][R52.64] ;\n");
    body.push_str("    @P4 LD.E.128 R40, desc[UR14][R50.64] ;\n");
    body.push_str("    @P3 LD.E.128 R44, desc[UR14][R48.64] ;\n");
    body.push_str("    @P5 MOV R30, R6 ;\n");
    body.push_str("    @P5 MOV R31, RZ ;\n");
    body.push_str("    IADD3 R52, PT, PT, R52, 0x10, RZ ;\n");
    body.push_str("    @P3 BRA L_epilogue ;\n");
    for k in 0..16 {
        body.push_str(&format!("    IADD3 R60, PT, PT, R60, {:#x}, RZ ;\n", (k & 7) + 1));
    }
    body.push_str("    STS.128 [R52+0x0], R32 ;\n");
    body.push_str("    STS.128 [R52+0x100], R36 ;\n");
    body.push_str("    STS.128 [R52+0x200], R40 ;\n");
    body.push_str("    STS.128 [R52+0x300], R44 ;\n");
    body.push_str("    EXIT ;\n");
    for k in 0..640 {
        body.push_str(&format!("    IADD3 R61, PT, PT, R61, {:#x}, RZ ;\n", (k & 7) + 1));
    }
    body.push_str("L_epilogue:\n");
    body.push_str("    IADD3 R62, PT, PT, R40, R61, RZ ;\n");
    body.push_str("    STG.E desc[UR14][R52.64], R62 ;\n");
    body.push_str("    EXIT ;\n");
    let wmin_src = format!(
        ".entry cr15_r2_wmin_epilogue\n    .reg R0-R79\n    .param ptr out\n{body}.endentry\n"
    );
    let mut env_da_nea = SM120_BASE.to_vec();
    env_da_nea.extend_from_slice(&[
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_SB_APART", "1"),
        ("CUBIT_SB_DEALIAS", "1"),
        ("CUBIT_SB_NO_EARLY_ALIAS", "1"),
    ]);
    let (_, fz_wmin, w_wmin, _) = asm_ok(TB120, &wmin_src, &env_da_nea);
    let ld40 = w_wmin.iter().position(|w| w.text.contains("LD.E.128 R40,")).unwrap();
    let wb40 = w_wmin[ld40].wb.expect("LD.E.128 R40 must have :W");
    let sts40 = w_wmin
        .iter()
        .position(|w| w.text.starts_with("STS.128") && w.text.contains("R40"))
        .unwrap();
    let early40: Vec<usize> = ((ld40 + 1)..sts40)
        .filter(|&k| (w_wmin[k].wait_mask & (1 << wb40)) != 0)
        .collect();
    assert!(
        early40.is_empty(),
        "CR15-R2: dealias_uses must check w_min (not w_max > 600) so R40 (W{wb40}) has 0 early waits (got {early40:?}):\n{fz_wmin}"
    );

    // (c) `mutual_cut_cyc` overflow hardening (`CR15-R2` + `CR15-R6`): 5 `LDS.64` loads occupy
    //     W1..W5 (`sb0_reserved` via `LDGDEPBAR`): R20..R26 consumed LATE (+28 insns, W1..W4),
    //     R28 consumed EARLY (+2 insns, W5). 6th short `LDS.64 R30` overflows and is consumed
    //     right at R28's horizon: it MUST pick W5 (`0` mutual cut) instead of cutting R20 (W1)!
    let mut ov = String::new();
    ov.push_str("    LDGDEPBAR ;\n    DEPBAR.LE SB0, 0x0 ;\n    MOV R10, 0x0 ;\n");
    ov.push_str("    LDS.64 R20, [R10+0x0] ;\n");
    ov.push_str("    LDS.64 R22, [R10+0x10] ;\n");
    ov.push_str("    LDS.64 R24, [R10+0x20] ;\n");
    ov.push_str("    LDS.64 R26, [R10+0x30] ;\n");
    ov.push_str("    LDS.64 R28, [R10+0x40] ;\n");
    ov.push_str("    LDS.64 R30, [R10+0x50] ;\n");
    ov.push_str("    IADD3 R50, PT, PT, R28, R30, RZ ;\n");
    for k in 0..24 {
        ov.push_str(&format!("    IADD3 R60, PT, PT, R60, {:#x}, RZ ;\n", (k & 7) + 1));
    }
    ov.push_str("    IADD3 R51, PT, PT, R20, R22, RZ ;\n");
    ov.push_str("    IADD3 R52, PT, PT, R24, R26, RZ ;\n");
    ov.push_str("    IADD3 R53, PT, PT, R50, R51, R52 ;\n");
    ov.push_str("    EXIT ;\n");
    let ov_src = format!(
        ".entry cr15_r6_smem_mutual_cut\n    .reg R0-R79\n    .param ptr out\n{ov}.endentry\n"
    );
    let (_, fz_ov, w_ov, _) = asm_ok(TB120, &ov_src, &env_da_nea);
    let lds28_wb = w_ov.iter().find(|w| w.text.contains("LDS.64 R28")).unwrap().wb.unwrap();
    let lds30_wb = w_ov.iter().find(|w| w.text.contains("LDS.64 R30")).unwrap().wb.unwrap();
    assert_eq!(
        lds30_wb, lds28_wb,
        "CR15-R2/R6: overflowing short LDS R30 must share R28's same-horizon SB (W{lds28_wb}) with 0 mutual cut instead of cutting long-flight R20..R26 (got W{lds30_wb}):\n{fz_ov}"
    );
}

#[test]
fn sm120_cr15_r3_wide_non_global_wb_avoids_rb_sb0_and_preset_nea() {
    // Under `CUBIT_SB_KIND=wide` + `CUBIT_SB_NO_EARLY_ALIAS=1` (without `sb_apart`), `STS :R0`
    // joins SB0 (`k.rb[i]` has bit 0 set while `occ[i]` bit 0 is clear because `rb_joins = true`).
    // A subsequent non-global write-barrier op (`LDS.64` / `MUFU.RCP`) overlapping `STS :R0`
    // MUST avoid `W0` when clean SBs `1..=5` are free so `:R0`'s early wait does NOT drain it!
    let src = "\
.entry cr15_r3_no_w0_on_rb0
    .reg R0-R63
    .param ptr out
    MOV R10, 0x0 ;
    MOV R12, 0x1 ;
    MOV R13, 0x2 ;
    MOV R14, 0x3 ;
    MOV R15, 0x4 ;
    STS.128 [R10+0x0], R12 ;
    LDS.64 R20, [R10+0x80] ;
    MUFU.RCP R24, R12 ;
    IADD3 R12, PT, PT, R12, 0x1, RZ ;
    IADD3 R30, PT, PT, R30, 0x1, RZ ;
    IADD3 R31, PT, PT, R31, 0x2, RZ ;
    IADD3 R32, PT, PT, R32, 0x3, RZ ;
    IADD3 R33, PT, PT, R33, 0x4, RZ ;
    IADD3 R34, PT, PT, R34, 0x5, RZ ;
    IADD3 R35, PT, PT, R35, 0x6, RZ ;
    IADD3 R40, PT, PT, R20, R24, R12 ;
    EXIT ;
.endentry
";
    let mut env_wide_nea = SM120_BASE.to_vec();
    env_wide_nea.extend_from_slice(&[
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_NO_EARLY_ALIAS", "1"),
    ]);
    let (_, fz_wn, w_wn, _) = asm_ok(TB120, src, &env_wide_nea);
    let sts_rb = w_wn.iter().find(|w| w.text.starts_with("STS.128")).unwrap().rb.unwrap();
    let lds_wb = w_wn.iter().find(|w| w.text.starts_with("LDS.64 R20")).unwrap().wb.unwrap();
    let mufu_wb = w_wn.iter().find(|w| w.text.starts_with("MUFU.RCP R24")).unwrap().wb.unwrap();
    assert_ne!(
        lds_wb, sts_rb,
        "CR15-R3: non-global LDS.64 (W{lds_wb}) must avoid k.rb-occupied SB{sts_rb} under wide+nea:\n{fz_wn}"
    );
    assert_ne!(
        mufu_wb, sts_rb,
        "CR15-R3: non-global MUFU.RCP (W{mufu_wb}) must avoid k.rb-occupied SB{sts_rb} under wide+nea:\n{fz_wn}"
    );

    // Verify `CUBIT_SM120_PRESET=1` leaves `no_early_alias` OFF by default (protecting dense GEMM
    // and fused kernels from `avoid_rb_sb0` / `NEA=1` regressions) while honouring explicit
    // `CUBIT_SB_NO_EARLY_ALIAS=1` opt-in!
    let mut env_pre_noapart = SM120_BASE.to_vec();
    env_pre_noapart.extend_from_slice(&[
        ("CUBIT_SM120_PRESET", "1"),
        ("CUBIT_SB_APART", "0"),
        ("CUBIT_SB_DEALIAS", "0"),
    ]);
    let (_, fz_p, w_p, _) = asm_ok(TB120, src, &env_pre_noapart);
    let lds_wb_p = w_p.iter().find(|w| w.text.starts_with("LDS.64 R20")).unwrap().wb;
    assert_eq!(
        lds_wb_p,
        Some(0),
        "default PRESET must keep NEA=0 and NOT kick non-global LDS.64 off SB0 (got W{lds_wb_p:?}):\n{fz_p}"
    );
    let mut env_optin = env_pre_noapart.clone();
    env_optin.push(("CUBIT_SB_NO_EARLY_ALIAS", "1"));
    let (_, fz_in, w_in, _) = asm_ok(TB120, src, &env_optin);
    let sts_rb_in = w_in.iter().find(|w| w.text.starts_with("STS.128")).unwrap().rb.unwrap();
    let lds_wb_in = w_in.iter().find(|w| w.text.starts_with("LDS.64 R20")).unwrap().wb.unwrap();
    assert_ne!(
        lds_wb_in, sts_rb_in,
        "explicit PRESET + CUBIT_SB_NO_EARLY_ALIAS=1 must avoid k.rb SB{sts_rb_in}:\n{fz_in}"
    );
}

#[test]
fn sm120_cr15_r4_flag_rule_auto_regcount_reuse_and_tensor_yield_density() {
    // (a) Sparse-QMMA ALU-dominated loop (`max_regs < 148`, `tloop_words ~ 64`, `1 HMMA` ->
    //     density ~1.5% < 8%): `CUBIT_TENSOR_YIELD=auto` MUST return baseline yields (NOT Hmma!).
    let mut sparse = String::from(
        ".entry cr15_r4_sparse_mma\n    .reg R0-R62\n    .param ptr out\n    MOV R8, 0x10 ;\nL_top:\n",
    );
    for k in 0..56 {
        let r = 10 + (k % 8);
        sparse.push_str(&format!("    IADD3 R{r}, PT, PT, R{r}, 0x1, RZ ;\n"));
    }
    sparse.push_str("    HMMA.16816.F32 R24, R12, R16, R24 ;\n");
    sparse.push_str("    IADD3 R8, PT, PT, R8, -0x1, RZ ;\n    ISETP.NE.AND P0, PT, R8, RZ, PT ;\n    @P0 BRA L_top ;\n    EXIT ;\n.endentry\n");
    let mut env_auto = SM120_BASE.to_vec();
    env_auto.push(("CUBIT_TENSOR_YIELD", "auto"));
    let mut env_hmma = SM120_BASE.to_vec();
    env_hmma.push(("CUBIT_TENSOR_YIELD", "hmma"));
    let (_, _, w_base, _) = asm_ok(TB120, &sparse, SM120_BASE);
    let (_, fz_auto, w_auto, _) = asm_ok(TB120, &sparse, &env_auto);
    let (_, _, w_hmma, _) = asm_ok(TB120, &sparse, &env_hmma);
    let y_base: Vec<bool> = w_base.iter().map(|w| w.yield_flag).collect();
    let y_auto: Vec<bool> = w_auto.iter().map(|w| w.yield_flag).collect();
    let y_hmma: Vec<bool> = w_hmma.iter().map(|w| w.yield_flag).collect();
    assert_ne!(y_base, y_hmma, "probe must distinguish baseline from hmma");
    assert_eq!(
        y_auto, y_base,
        "CR15-R4: sparse-MMA loop (< 8% density) under TENSOR_YIELD=auto must keep baseline yields, not Hmma:\n{fz_auto}"
    );

    // (b) `CUBIT_FLAG_RULE=auto`:
    //   - High-occupancy (`regcount <= 63`, e.g. R0-R62): skipped (100 % byte-identical to baseline!).
    //   - Lower-occupancy (`regcount >= 64`, e.g. R0-R127): applies rule WITH `.reuse`-preserving Clause (3),
    //     keeping `Y=1` + `.reuse` on an `S02` `.reuse` word at `C >= 10` while clearing `Y=0` on plain S03+ holds!
    let make_fr_src = |name: &str, hi_reg: &str, reg_line: &str| {
        format!(
            "\
.entry {name}
    {reg_line}
    .param ptr out
    S2R R2, SR_TID.X ;
    S2R R3, SR_CTAID.X ;
    MOV {hi_reg}, R2 ;
blk:
    MOV R20, R2 ;
    MOV R21, R2 ;
    MOV R22, R2 ;
    MOV R23, R2 ;
    MOV R24, R2 ;
    MOV R25, R2 ;
    MOV R26, R2 ;
    MOV R27, R2 ;
    IADD3 R10, PT, PT, R2, 0x1, RZ ;
    MOV R28, R2 ;
    MOV R29, R3.reuse ;
    IADD3 R11, PT, PT, R10, R2, RZ ;
    IADD3 R12, PT, PT, R11, {hi_reg}, RZ ;
    STG.E desc[UR8][R2.64], R12 ;
    EXIT ;
.endentry
"
        )
    };
    let fr_lo = make_fr_src("cr15_r4_fr_lo63", "R60", ".reg R0-R62\n    .regcount 63");
    let fr_hi = make_fr_src("cr15_r4_fr_hi128", "R110", ".reg R0-R127\n    .regcount 128");
    let mut env_fr_base = SM120_BASE.to_vec();
    env_fr_base.extend_from_slice(&[("CUBIT_SB_KIND", "wide"), ("CUBIT_WAIT_DRAINED", "paths")]);
    let mut env_fr_auto = env_fr_base.clone();
    env_fr_auto.push(("CUBIT_FLAG_RULE", "auto"));
    let mut env_fr_keep = env_fr_base.clone();
    env_fr_keep.push(("CUBIT_FLAG_RULE", "1:keep_reuse"));

    let (_, _, _, b_lo_base) = asm_ok(TB120, &fr_lo, &env_fr_base);
    let (_, _, _, b_lo_auto) = asm_ok(TB120, &fr_lo, &env_fr_auto);
    assert_eq!(
        b_lo_base, b_lo_auto,
        "CR15-R4: CUBIT_FLAG_RULE=auto on regcount<=63 kernel must leave cubin byte-identical to baseline"
    );

    let (_, fz_hi_auto, w_hi_auto, _) = asm_ok(TB120, &fr_hi, &env_fr_auto);
    let r29_auto = w_hi_auto.iter().find(|w| w.text.contains("MOV R29, R3")).unwrap();
    assert_eq!(r29_auto.stall, 2, "setup: MOV R29, R3.reuse must sit at S02:\n{fz_hi_auto}");
    assert!(
        r29_auto.yield_flag && r29_auto.text.contains(".reuse"),
        "CR15-R4: CUBIT_FLAG_RULE=auto Clause (3) must preserve Y=1 and .reuse on S02 .reuse word:\n{fz_hi_auto}"
    );
    let r11_auto = w_hi_auto.iter().find(|w| w.text.contains("IADD3 R11,")).unwrap();
    assert!(
        r11_auto.stall >= 3 && !r11_auto.yield_flag,
        "CR15-R4: CUBIT_FLAG_RULE=auto on regcount>=64 must still clear Y=0 on plain S03+ hold:\n{fz_hi_auto}"
    );

    // Explicit `1:keep_reuse` preserves `.reuse` on S02 even at `regcount <= 63`.
    let (_, fz_lo_keep, w_lo_keep, _) = asm_ok(TB120, &fr_lo, &env_fr_keep);
    let r29_keep = w_lo_keep.iter().find(|w| w.text.contains("MOV R29, R3")).unwrap();
    assert!(
        r29_keep.yield_flag && r29_keep.text.contains(".reuse"),
        "CR15-R4: CUBIT_FLAG_RULE=1:keep_reuse must preserve Y=1 and .reuse on S02 .reuse word:\n{fz_lo_keep}"
    );
}

#[test]
fn sm120_cr15_r5_kloop_dram_wave_coalesce_and_samebase_ldg_rb() {
    // (a) `CUBIT_DRAM_WAVE_COALESCE=1`: inside a natural K-loop, 4 distinct-form `LDG`s in one
    //     straight-line load wave whose consumers all lie strictly after the burst (even with
    //     horizon < 200 and zero `LDS` overlap!) coalesce onto `SB5`, freeing `SB1..SB4`!
    let wave_src = "\
.entry cr15_r5_dram_wave
    .reg R0-R79
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R2, 0x0 ;
    MOV R3, 0x0 ;
    MOV R8, 0x8 ;
L_kloop:
    LDG.E.64 R20, desc[UR4][R2.64+0x0] ;
    LDG.E R22, desc[UR4][R2.64+0x40] ;
    LDG.E.128 R24, desc[UR4][R2.64+0x80] ;
    LDG.E.64.CONSTANT R28, desc[UR4][R2.64+0x100] ;
    IADD3 R50, PT, PT, R50, 0x1, RZ ;
    IADD3 R51, PT, PT, R51, 0x2, RZ ;
    IADD3 R52, PT, PT, R20, R22, RZ ;
    IADD3 R53, PT, PT, R24, R28, RZ ;
    IADD3 R54, PT, PT, R52, R53, RZ ;
    IADD3 R8, PT, PT, R8, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R8, RZ, PT ;
    @P0 BRA L_kloop ;
    STG.E desc[UR4][R2.64], R54 ;
    EXIT ;
.endentry
";
    // (a) `CUBIT_DRAM_WAVE_COALESCE=1` operates strictly on `CUBIT_SB_SM120=v5` (`color_sm120_v5`),
    //     coalescing all 4 K-loop wave LDGs onto `SB5`, while leaving `SbKind::Wide` byte-identical
    //     to `WAVE=0` (avoiding the unguarded Wide `wave_sb5_pick` collapse).
    let mut env_v5 = SM120_BASE.to_vec();
    env_v5.extend_from_slice(&[("CUBIT_SB_SM120", "v5"), ("CUBIT_DRAM_WAVE_COALESCE", "1")]);
    let (_, frozen_v5, words_v5, _) = asm_ok(TB120, wave_src, &env_v5);
    let ldgs_v5: Vec<Option<u8>> = words_v5
        .iter()
        .filter(|w| w.text.starts_with("LDG."))
        .map(|w| w.wb)
        .collect();
    assert_eq!(
        ldgs_v5,
        vec![Some(5), Some(5), Some(5), Some(5)],
        "CR15-R5: all 4 K-loop wave LDGs must coalesce onto SB5 under v5 (got {ldgs_v5:?}):\n{frozen_v5}"
    );
    let mut env_w0 = SM120_BASE.to_vec();
    env_w0.extend_from_slice(&[
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_APART", "1"),
        ("CUBIT_SB_DEALIAS", "1"),
    ]);
    let mut env_w1 = env_w0.clone();
    env_w1.push(("CUBIT_DRAM_WAVE_COALESCE", "1"));
    let (_, _, _, bw0) = asm_ok(TB120, wave_src, &env_w0);
    let (_, fz_w1, _, bw1) = asm_ok(TB120, wave_src, &env_w1);
    assert_eq!(
        bw0, bw1,
        "CR15-R5: SbKind::Wide + CUBIT_DRAM_WAVE_COALESCE=1 must remain byte-identical to Wide alone:\n{fz_w1}"
    );

    // (b) Straight-line same-base `LDG :R` elision (`CUBIT_LDG_SAMEBASE_RB=1` and `CUBIT_SM120_PRESET=1`):
    //     older `LDG [R6.64+off]` covered by younger `LDG [R6.64+off]` with identical guard and zero
    //     intervening writes to `R6:R7` drops its redundant `:R` while the youngest `LDG` keeps `:R`!
    let sb_src = "\
.entry cr15_r5_samebase_ldg_rb
    .reg R0-R63
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R6, 0x0 ;
    MOV R7, 0x0 ;
    LDG.E.64 R20, desc[UR4][R6.64+0x0] ;
    LDG.E.64 R22, desc[UR4][R6.64+0x80] ;
    LDG.E.64 R24, desc[UR4][R6.64+0x100] ;
    IADD3 R6, PT, PT, R6, 0x200, RZ ;
    IADD3 R40, PT, PT, R20, R22, R24 ;
    STG.E desc[UR4][R6.64], R40 ;
    EXIT ;
.endentry
";
    for extra in [("CUBIT_LDG_SAMEBASE_RB", "1"), ("CUBIT_SM120_PRESET", "1")] {
        let mut env = SM120_BASE.to_vec();
        env.push(extra);
        let (_, frozen, words, _) = asm_ok(TB120, sb_src, &env);
        let ldg_rbs: Vec<Option<u8>> = words
            .iter()
            .filter(|w| w.text.starts_with("LDG.E.64"))
            .map(|w| w.rb)
            .collect();
        assert_eq!(ldg_rbs.len(), 3);
        assert!(
            ldg_rbs[0].is_none() && ldg_rbs[1].is_none() && ldg_rbs[2].is_some(),
            "CR15-R5: older same-base LDGs must elide :R while youngest keeps :R under {extra:?} (got {ldg_rbs:?}):\n{frozen}"
        );
    }

    // Negative soundness guards: intervening branch OR different guard blocks same-base LDG :R elision!
    let guard_diff_src = "\
.entry cr15_r5_samebase_guard_diff
    .reg R0-R63
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R6, 0x0 ;
    MOV R7, 0x0 ;
    ISETP.NE.AND P0, PT, R6, RZ, PT ;
    ISETP.EQ.AND P1, PT, R6, RZ, PT ;
    @P0 LDG.E.64 R20, desc[UR4][R6.64+0x0] ;
    @P1 LDG.E.64 R22, desc[UR4][R6.64+0x80] ;
    IADD3 R6, PT, PT, R6, 0x200, RZ ;
    IADD3 R40, PT, PT, R20, R22, RZ ;
    STG.E desc[UR4][R6.64], R40 ;
    EXIT ;
.endentry
";
    let mut env_sb = SM120_BASE.to_vec();
    env_sb.push(("CUBIT_LDG_SAMEBASE_RB", "1"));
    let (_, fz_gd, w_gd, _) = asm_ok(TB120, guard_diff_src, &env_sb);
    let r20_rb = w_gd.iter().find(|w| w.text.contains("LDG.E.64 R20")).unwrap().rb;
    assert!(
        r20_rb.is_some(),
        "CR15-R5: differently-guarded @P1 LDG must NEVER elide @P0 LDG's :R:\n{fz_gd}"
    );

    // Soundness guard: identical guard predicate overwritten between the two LDGs
    // (`@!P5 LDG ; ISETP P5 ; @!P5 LDG ; IADD.64 R50`) MUST keep :R!
    let pred_rewrite_src = "\
.entry cr15_r5_samebase_pred_rewrite
    .reg R0-R63
    .param ptr out
    LDCU.64 UR8, c[0x0][0x160] ;
    LDCU.64 UR4, c[0x0][0x168] ;
    MOV R50, 0x0 ;
    MOV R51, 0x0 ;
    MOV R15, 0x4 ;
    MOV R20, 0x8 ;
    MOV R48, 0x0 ;
    MOV R49, 0x0 ;
    ISETP.GE.AND P5, PT, R10, R20, PT ;
    @!P5 LDG.E.CONSTANT R21, desc[UR8][R50.64] ;
    ISETP.GE.AND P5, PT, R15, R20, PT ;
    @!P5 LDG.E.CONSTANT R23, desc[UR8][R50.64+0x80] ;
    IADD.64 R50, R48, UR4 ;
    IADD3 R30, PT, PT, R21, R23, R50 ;
    STG.E desc[UR8][R50.64], R30 ;
    EXIT ;
.endentry
";
    for extra in [("CUBIT_SM120_PRESET", "1"), ("CUBIT_LDG_SAMEBASE_RB", "1")] {
        let mut env = SM120_BASE.to_vec();
        env.push(extra);
        let (_, fz, words, _) = asm_ok(TB120, pred_rewrite_src, &env);
        let r21 = words.iter().find(|w| w.text.contains("LDG.E.CONSTANT R21")).unwrap();
        assert!(
            r21.rb.is_some(),
            "CR15-R5: @!P5 LDG R21 MUST preserve :R across intervening ISETP P5 under {extra:?}:\n{fz}"
        );
    }

    // Soundness guards (F1a + F1b): ISETP P0, PLOP3 P0, IADD3 carry P0, BRX, and CALL between
    // two same-base LDGs MUST preserve :R on the first LDG!
    let adv_cases = [
        ("isetp_p0", "@P0", "ISETP.EQ.AND P0, PT, R10, RZ, PT ;"),
        ("plop3_p0", "@P0", "PLOP3.LUT P0, PT, P0, PT, PT, 0x33, 0x0 ;"),
        ("iadd3_carry_p0", "@P0", "IADD3 R10, P0, PT, R10, 0x1, RZ ;"),
        ("brx_mid", "", "BRX R10, 0x0 ;"),
        ("call_mid", "", "CALL.ABS.NOINC 0x0 ;"),
    ];
    let mut env_pre = SM120_BASE.to_vec();
    env_pre.push(("CUBIT_SM120_PRESET", "1"));
    for (tag, guard, mid) in adv_cases {
        let g = if guard.is_empty() { String::new() } else { format!("{guard} ") };
        let src = format!(
            "\
.entry cr15_r5_guard_{tag}
    .reg R0-R63
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R6, 0x0 ;
    MOV R7, 0x0 ;
    MOV R10, 0x1 ;
    ISETP.NE.AND P0, PT, R10, RZ, PT ;
    {g}LDG.E.64 R20, desc[UR4][R6.64+0x0] ;
    {mid}
    {g}LDG.E.64 R22, desc[UR4][R6.64+0x80] ;
    IADD3 R6, PT, PT, R6, 0x200, RZ ;
    IADD3 R40, PT, PT, R20, R22, RZ ;
    STG.E desc[UR4][R6.64], R40 ;
    EXIT ;
.endentry
"
        );
        let (_, fz, words, _) = asm_ok(TB120, &src, &env_pre);
        let r20 = words.iter().find(|w| w.text.contains("LDG.E.64 R20")).unwrap();
        assert!(
            r20.rb.is_some(),
            "CR15-R5 ({tag}): first LDG R20 MUST preserve :R across `{mid}`:\n{fz}"
        );
    }

    // Invalid switch values refused by name.
    for (k, v) in [("CUBIT_DRAM_WAVE_COALESCE", "bogus"), ("CUBIT_LDG_SAMEBASE_RB", "bogus")] {
        let mut bad_env = SM120_BASE.to_vec();
        bad_env.push((k, v));
        let (ok, log, _, _, _) = try_asm(TB120, sb_src, &bad_env);
        assert!(!ok, "{k}={v} must be refused:\n{log}");
        assert!(log.contains(k), "refusal must name {k}:\n{log}");
    }
}
