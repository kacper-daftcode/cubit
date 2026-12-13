//! Regression tests for generalizable SM120 Beat-Vendor barrier & yield rules (`A104`):
//!
//! 1. `CUBIT_LOAD_COVER=all`: unified `LDS.*` + `LDSM.*` Clause-1 write-barrier load cover
//!    within straight-line basic blocks (preserving `CUBIT_LOAD_COVER=1` byte-for-byte).
//! 2. `CUBIT_SB_DEALIAS=1`: latency-class-aware overflow colouring guard, 2-pass multi-class
//!    `P0-4e` post-colouring de-aliaser (before `wait_drained`), consistent `:R` anchor across
//!    `LDG` bursts (preventing `R/W` cross-swaps), and `CUBIT_RB_EARLY=256` default under
//!    `wide + wait_drained`.
//! 3. `CUBIT_SB_SM120=v5`: CFG-proven dead prologue-waiter pruning before colouring, 1-SB
//!    in-loop long-horizon `DRAM_W` burst coalescing onto `SB5`, early-release of stale
//!    in-loop `STS`/`STG` `:R` before 5-way `SMEM_W` windows, and FIFO LRU free-SB rotation
//!    for `SMEM_W` and `RB` (capped to `[0..=3]`).
//! 4. `CUBIT_TENSOR_YIELD=auto` & `CUBIT_SM120_PRESET=1`: occupancy & loop-size-aware yield
//!    policy and SM120 opt-in preset with zero default / `sm_103a` regressions.

use std::collections::BTreeSet;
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
        let text = line[s + e + 1..].trim().to_string();
        out.push(Word { wait_mask, rb, wb, yield_flag, text });
    }
    out
}

fn try_asm_and_disasm(
    table: &str,
    src: &str,
    env: &[(&str, &str)],
) -> (bool, String, Vec<Word>, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!(
        "sm120_bv_{}_{}",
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
        return (false, log, Vec::new(), Vec::new());
    }
    let bytes = std::fs::read(&cub_p).unwrap();
    let dis = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["disassemble", "--frozen", cub_p.to_str().unwrap(), "-t", table])
        .env_clear()
        .output()
        .expect("run cubit disassemble");
    assert!(
        dis.status.success(),
        "disassemble failed: {}",
        String::from_utf8_lossy(&dis.stderr)
    );
    let fz_text = String::from_utf8_lossy(&dis.stdout).to_string();
    let words = parse_frozen(&fz_text);

    // Independent verify pass on the frozen output (`CUBIT_VERIFY_FLOW` + `CUBIT_HAZ` + `DEP_VERIFY`)
    let fz_p = dir.join("k.frozen.sass");
    std::fs::write(&fz_p, &fz_text).unwrap();
    let mut ver_env = vec![
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_VERIFY", "1"),
        ("CUBIT_VERIFY_FLOW", "1"),
        ("CUBIT_HAZ", "1"),
        ("CUBIT_DEP_VERIFY", "1"),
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
        .expect("run cubit verify");
    let vlog = format!(
        "{}{}",
        String::from_utf8_lossy(&ver.stdout),
        String::from_utf8_lossy(&ver.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(ver.status.success(), "verify failed:\n{vlog}");
    assert!(
        vlog.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"),
        "CUBIT_VERIFY_FLOW found RAW/WAR:\n{vlog}\n{fz_text}"
    );
    assert!(
        !vlog.contains("HAZ RAW") && !vlog.contains("HAZ WAR"),
        "CUBIT_HAZ found RAW/WAR:\n{vlog}\n{fz_text}"
    );
    (true, format!("{log}\n{vlog}"), words, bytes)
}

fn asm_ok(table: &str, src: &str, env: &[(&str, &str)]) -> (Vec<Word>, Vec<u8>, String) {
    let (ok, log, words, bytes) = try_asm_and_disasm(table, src, env);
    assert!(ok, "cubit asm failed under {env:?}:\n{log}");
    (words, bytes, log)
}

fn run_haz_audit(table: &str, src: &str) -> String {
    let dir = std::env::temp_dir().join(format!(
        "sm120_bv_haz_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let sass_p = dir.join("k.sass");
    std::fs::write(&sass_p, src).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", sass_p.to_str().unwrap(), "-t", table, "-o", "/dev/null"])
        .env_clear()
        .envs([("CUBIT_SYNC_CLASSES", "1"), ("CUBIT_HAZ", "1")])
        .output()
        .expect("run cubit haz audit");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "cubit haz audit failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn sm120_load_cover_all_drops_ldsm_and_lds128_wb_while_preserving_cover1() {
    let src = "\
.entry sm120_ldsm_cover_probe
    .reg R0-R79
    .param ptr out
    MOV R10, 0x0 ;
    LDSM.16.M88.4 R16, [R10] ;
    LDSM.16.M88.4 R20, [R10+0x200] ;
    LDS.128 R24, [R10+0x400] ;
    IADD3 R30, PT, PT, R24, R25, RZ ;
    IADD3 R31, PT, PT, R16, R20, RZ ;
    LDS R40, [R10+0x600] ;
    LDSM.16.M88.4 R44, [R10+0x800] ;
    IADD3 R48, PT, PT, R44, R40, RZ ;
    EXIT ;
.endentry
";
    let mut env1 = SM120_BASE.to_vec();
    env1.push(("CUBIT_LOAD_COVER", "1"));
    let (w1, _, _) = asm_ok(TB120, src, &env1);

    let mut env_all = SM120_BASE.to_vec();
    env_all.push(("CUBIT_LOAD_COVER", "all"));
    let (wall, _, _) = asm_ok(TB120, src, &env_all);

    // Under CUBIT_LOAD_COVER=1, LDSM & LDS.128 are NOT plain_shared_load so all 3 carry :W.
    let wb1_first3: Vec<Option<u8>> = w1[1..=3].iter().map(|w| w.wb).collect();
    assert!(
        wb1_first3.iter().all(|b| b.is_some()),
        "CUBIT_LOAD_COVER=1 must keep :W on LDSM/LDS.128: {wb1_first3:?}"
    );

    // Under CUBIT_LOAD_COVER=all, the two older LDSM.16.M88.4 are covered by the younger
    // LDS.128 (same in-order SMEM pipe, waited at R30 <= R31) and drop their :W barriers!
    assert_eq!(wall[1].wb, None, "first LDSM must be bare under CUBIT_LOAD_COVER=all: {:?}", wall);
    assert_eq!(wall[2].wb, None, "second LDSM must be bare under CUBIT_LOAD_COVER=all: {:?}", wall);
    assert!(wall[3].wb.is_some(), "covering LDS.128 must keep its :W: {:?}", wall[3]);

    // Safety invariant: an older LDS (R40, word 6) must NOT be covered by a younger LDSM (word 7)!
    assert!(
        wall[6].wb.is_some(),
        "older LDS must NOT be covered by younger LDSM: {:?}",
        wall[6]
    );
    assert!(wall[7].wb.is_some(), "younger LDSM keeps its :W: {:?}", wall[7]);
}

#[test]
fn sm120_sb_dealias_overflow_guard_and_2pass_p04e_protect_dram_wb() {
    // Exact v46 @862 MUFU.EX2 overflow defect: 1 long-horizon LDG.E.128 (live across the whole
    // flight) + 5 overlapping LDS.128s that finish BEFORE MUFU's consumer. Without latency-class
    // overflow guarding, MUFU picks LDG's scoreboard as the "busiest" (free=0) and drains LDG
    // early at MUFU's consumer! Under CUBIT_SB_DEALIAS=1, MUFU stays off LDG's DRAM scoreboard
    // and LDG has ZERO early waits strictly inside (ldg_i, ldg_cons_i).
    let src = "\
.entry sm120_dealias_probe
    .reg R0-R95
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R2, 0x0 ;
    MOV R3, 0x0 ;
    MOV R4, 0x0 ;
    LDG.E.128 R16, desc[UR4][R2.64] ;
    LDS.128 R20, [R4+0x0] ;
    LDS.128 R24, [R4+0x200] ;
    LDS.128 R28, [R4+0x400] ;
    LDS.128 R32, [R4+0x600] ;
    LDS.128 R36, [R4+0x800] ;
    MUFU.EX2 R40, R4 ;
    IADD3 R51, PT, PT, R20, 0x1, RZ ;
    IADD3 R52, PT, PT, R24, 0x1, RZ ;
    IADD3 R53, PT, PT, R28, 0x1, RZ ;
    IADD3 R54, PT, PT, R32, 0x1, RZ ;
    IADD3 R55, PT, PT, R36, 0x1, RZ ;
    IADD3 R56, PT, PT, R51, R52, RZ ;
    IADD3 R57, PT, PT, R53, R54, RZ ;
    IADD3 R58, PT, PT, R55, R56, RZ ;
    IADD3 R50, PT, PT, R40, R58, RZ ;
    IADD3 R59, PT, PT, R50, R57, RZ ;
    IADD3 R61, PT, PT, R59, 0x1, RZ ;
    IADD3 R62, PT, PT, R61, 0x2, RZ ;
    IADD3 R63, PT, PT, R62, 0x3, RZ ;
    IADD3 R60, PT, PT, R16, R63, RZ ;
    EXIT ;
.endentry
";
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_SB_APART", "1"),
        ("CUBIT_SB_DEALIAS", "1"),
    ]);
    let (words, _, _) = asm_ok(TB120, src, &env);

    let ldg_i = words.iter().position(|w| w.text.starts_with("LDG.E.128")).unwrap();
    let ldg_wb = words[ldg_i].wb.expect("LDG must have a write barrier");
    let mufu_i = words.iter().position(|w| w.text.starts_with("MUFU.EX2")).unwrap();
    let mufu_wb = words[mufu_i].wb.expect("MUFU must have a write barrier");
    let ldg_cons_i = words.iter().position(|w| w.text.contains("R60")).unwrap();

    assert_ne!(
        mufu_wb, ldg_wb,
        "overflowing MUFU must NEVER share LDG's DRAM scoreboard W{ldg_wb} under CUBIT_SB_DEALIAS=1"
    );
    // Zero early waits on LDG's scoreboard strictly inside (ldg_i, ldg_cons_i)!
    let early_wait: Vec<usize> = ((ldg_i + 1)..ldg_cons_i)
        .filter(|&k| (words[k].wait_mask & (1 << ldg_wb)) != 0)
        .collect();
    assert!(
        early_wait.is_empty(),
        "LDG W{ldg_wb} must have 0 early waits before R60 consumer (got {early_wait:?}):\n{words:#?}"
    );
}

#[test]
fn sm120_sb_dealias_unifies_ldg_burst_rb_and_defaults_rb_early_256() {
    // 10-LDG burst reusing address regs inside the burst + a far address rewrite ~80 insns later
    // (between 64 and 256) to verify both consistent RB anchor (zero W/R clash) and RB_EARLY=256.
    let mut body = String::new();
    body.push_str("    LDCU.64 UR4, c[0x0][0x160] ;\n");
    body.push_str("    MOV R2, 0x0 ;\n    MOV R3, 0x0 ;\n");
    body.push_str("    MOV R4, 0x0 ;\n    MOV R5, 0x0 ;\n");
    body.push_str("    MOV R6, 0x0 ;\n    MOV R7, 0x0 ;\n");
    for i in 0..10 {
        let dst = 16 + i * 2;
        let base = if i < 5 { "R2" } else { "R4" };
        body.push_str(&format!(
            "    LDG.E.64 R{dst}, desc[UR4][{base}.64+{:#x}] ;\n",
            i * 0x100
        ));
        if i == 4 {
            body.push_str("    IADD3 R2, PT, PT, R2, 0x80, RZ ;\n");
        }
    }
    body.push_str("    IADD3 R4, PT, PT, R4, 0x80, RZ ;\n");
    // 80 neutral ALU words so R6 (used by an earlier LDG) rewritten after 80 insns is >64 & <256.
    body.push_str("    LDG.E.64 R40, desc[UR4][R6.64] ;\n");
    for k in 0..80 {
        body.push_str(&format!("    IADD3 R60, PT, PT, R60, {:#x}, RZ ;\n", (k & 7) + 1));
    }
    body.push_str("    IADD3 R6, PT, PT, R6, 0x40, RZ ;\n");
    body.push_str("    IADD3 R61, PT, PT, R16, R26, RZ ;\n");
    body.push_str("    IADD3 R62, PT, PT, R34, R40, RZ ;\n");
    body.push_str("    EXIT ;\n");
    let src = format!(".entry sm120_burst_rb_probe\n    .reg R0-R79\n    .param ptr out\n{body}.endentry\n");

    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_SB_APART", "1"),
        ("CUBIT_SB_DEALIAS", "1"),
    ]);
    let (words, _, _) = asm_ok(TB120, &src, &env);

    // Check first 10 LDGs in burst: W scoreboards and R scoreboards must be strictly disjoint!
    let burst_ldgs: Vec<&Word> = words
        .iter()
        .filter(|w| w.text.starts_with("LDG.E.64") && !w.text.contains("R40"))
        .collect();
    assert_eq!(burst_ldgs.len(), 10);
    let w_sbs: BTreeSet<u8> = burst_ldgs.iter().filter_map(|w| w.wb).collect();
    let r_sbs: BTreeSet<u8> = burst_ldgs.iter().filter_map(|w| w.rb).collect();
    let clash: Vec<u8> = w_sbs.intersection(&r_sbs).copied().collect();
    assert!(
        clash.is_empty(),
        "LDG burst W scoreboards {w_sbs:?} and R scoreboards {r_sbs:?} must not clash (clash={clash:?})"
    );

    // Verify R6's LDG (word loading R40) was NOT prematurely early-waited at +64 (RB_EARLY=256)!
    let r40_i = words.iter().position(|w| w.text.contains("LDG.E.64 R40")).unwrap();
    let r6_rw = words.iter().position(|w| w.text.contains("IADD3 R6,")).unwrap();
    if let Some(rb) = words[r40_i].rb {
        let early_at_64 = ((r40_i + 1)..r6_rw)
            .any(|k| (words[k].wait_mask & (1 << rb)) != 0 && words[k].text.contains("R60"));
        assert!(
            !early_at_64,
            "RB_EARLY=256 default under CUBIT_SB_DEALIAS=1 must not emit synthetic early R{rb} wait on R60 ALU chain"
        );
    }
}

#[test]
fn sm120_sb_v5_prunes_prologue_coalesces_dram_sb5_early_rb_and_fifo_lru() {
    // v46-like loop exercising all 4 components of Rule 3 (`CUBIT_SB_SM120=v5`):
    //  1. Prologue LDG.E.128 R12..R15 waited at unguarded pre-loop R12 reader AND in-loop R14 reader;
    //  2. In-loop long-horizon LDGs (>= 200 est cyc before consumer) overlapping 5-way LDSM block;
    //  3. In-loop STS.128 :R spanning >= 20 insns into the 5-way LDSM block;
    //  4. W-free streaming burst of 6 STS.128 stores verifying FIFO LRU rotation across R0..R3.
    let mut body = String::new();
    body.push_str("    LDCU.64 UR4, c[0x0][0x160] ;\n");
    body.push_str("    MOV R2, 0x0 ;\n    MOV R3, 0x0 ;\n    MOV R4, 0x0 ;\n    MOV R5, 0x0 ;\n");
    body.push_str("    MOV R8, 0x10 ;\n    MOV R10, 0x0 ;\n");
    // Prologue multi-reg LDG
    body.push_str("    LDG.E.128 R12, desc[UR4][R2.64] ;\n");
    body.push_str("    IADD3 R6, PT, PT, R12, 0x1, RZ ;\n");
    body.push_str("L_loop:\n");
    // In-loop read of R14 (prologue load's 3rd reg, already drained at pre-loop R6!)
    body.push_str("    IADD3 R7, PT, PT, R14, R6, RZ ;\n");
    // Two long-horizon in-loop LDGs consumed far after the 5-way LDSM + MMA body
    body.push_str("    LDG.E.128 R20, desc[UR4][R2.64+0x100] ;\n");
    body.push_str("    LDG.E.128 R24, desc[UR4][R4.64+0x200] ;\n");
    // Stale STS.128 :R before the 5-way LDSM block (overwritten >= 25 insns later)
    body.push_str("    STS.128 [R10+0x0], R60 ;\n");
    body.push_str("    IADD3 R9, PT, PT, R9, 0x1, RZ ;\n");
    body.push_str("    IADD3 R9, PT, PT, R9, 0x2, RZ ;\n");
    body.push_str("    IADD3 R9, PT, PT, R9, 0x3, RZ ;\n");
    // 5 concurrent LDSM.16.M88.4 loads!
    body.push_str("    LDSM.16.M88.4 R32, [R10+0x100] ;\n");
    body.push_str("    LDSM.16.M88.4 R36, [R10+0x200] ;\n");
    body.push_str("    LDSM.16.M88.4 R40, [R10+0x300] ;\n");
    body.push_str("    LDSM.16.M88.4 R44, [R10+0x400] ;\n");
    body.push_str("    LDSM.16.M88.4 R48, [R10+0x500] ;\n");
    // 14 HMMA/ALU words giving >= 200 cycles before LDG consumers and >= 20 insns before R60 rewrite
    for k in 0..14 {
        body.push_str("    HMMA.16816.F32 R80, R32, R36, R80 ;\n");
        if k == 2 {
            body.push_str("    IADD3 R52, PT, PT, R40, R44, RZ ;\n");
            body.push_str("    IADD3 R53, PT, PT, R48, R52, RZ ;\n");
        }
    }
    // Now overwrite R60 (far after STS.128 [R10+0x0], R60) and consume LDGs R20/R24
    body.push_str("    MOV R60, R53 ;\n");
    body.push_str("    IADD3 R54, PT, PT, R20, R24, RZ ;\n");
    // W-free streaming burst of 6 STS.128 stores whose data regs are rewritten right after each burst
    for s in 0..6 {
        let base_r = 64 + (s % 4) * 4;
        body.push_str(&format!("    STS.128 [R10+{:#x}], R{base_r} ;\n", 0x600 + s * 0x10));
        body.push_str(&format!("    IADD3 R{base_r}, PT, PT, R{base_r}, 0x1, RZ ;\n"));
    }
    body.push_str("    IADD3 R8, PT, PT, R8, -0x1, RZ ;\n");
    body.push_str("    ISETP.NE.AND P0, PT, R8, RZ, PT ;\n");
    body.push_str("    @P0 BRA L_loop ;\n");
    body.push_str("    EXIT ;\n");

    let src = format!(".entry sm120_v5_probe\n    .reg R0-R95\n    .param ptr out\n{body}.endentry\n");
    let mut env = SM120_BASE.to_vec();
    env.push(("CUBIT_SB_SM120", "v5"));
    let (words, _, _) = asm_ok(TB120, &src, &env);

    // 1. Both long-horizon in-loop LDGs coalesce onto SB5!
    let lp_ldgs: Vec<Option<u8>> = words
        .iter()
        .filter(|w| w.text.contains("LDG.E.128 R20") || w.text.contains("LDG.E.128 R24"))
        .map(|w| w.wb)
        .collect();
    assert_eq!(lp_ldgs, vec![Some(5), Some(5)], "in-loop long-horizon LDGs must coalesce onto SB5");

    // 2. All 5 concurrent LDSM.16.M88.4 loads get 5 DISTINCT scoreboards in [0..=4] (zero SB5, zero overlap)!
    let ldsm_sbs: BTreeSet<u8> = words
        .iter()
        .filter(|w| w.text.starts_with("LDSM.16.M88.4"))
        .filter_map(|w| w.wb)
        .collect();
    assert_eq!(
        ldsm_sbs.len(),
        5,
        "5 concurrent LDSMs must receive 5 distinct scoreboards after early-RB release & SB5 coalescing: {ldsm_sbs:?}"
    );
    assert!(!ldsm_sbs.contains(&5), "LDSM must stay off DRAM SB5: {ldsm_sbs:?}");

    // 3. Prologue LDG.E.128 R12 does NOT carry an in-loop wait at R7 (pruned before colouring)!
    let r7_w = words.iter().find(|w| w.text.contains("IADD3 R7,")).unwrap();
    assert_eq!(
        r7_w.wait_mask, 0,
        "in-loop R7 reader of already-drained prologue LDG must carry 0 wait bits: {r7_w:?}"
    );

    // 4. Streaming STS.128 burst rotates FIFO across >= 3 distinct scoreboards in [0..=3] (never SB5)!
    let sts_rbs: Vec<u8> = words
        .iter()
        .filter(|w| w.text.starts_with("STS.128 [R10+0x6"))
        .filter_map(|w| w.rb)
        .collect();
    let sts_set: BTreeSet<u8> = sts_rbs.iter().copied().collect();
    assert!(
        sts_set.len() >= 3 && sts_set.iter().all(|&b| b <= 3),
        "streaming STS.128 burst must rotate FIFO across [0..=3] (got {sts_rbs:?})"
    );
}

#[test]
fn sm120_tensor_yield_auto_preset_and_zero_sm103a_regression() {
    // (a) Short tensor loop (<= 512 words) -> CUBIT_TENSOR_YIELD=auto selects Hmma
    let short_src = "\
.entry ty_auto_short
    .reg R0-R47
    .param ptr out
    MOV R8, 0x10 ;
L_top:
    IADD3 R10, PT, PT, R10, 0x1, RZ ;
    HMMA.16816.F32 R24, R12, R16, R24 ;
    IADD3 R11, PT, PT, R11, 0x2, RZ ;
    IADD3 R8, PT, PT, R8, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R8, RZ, PT ;
    @P0 BRA L_top ;
    EXIT ;
.endentry
";
    let mut env_auto = SM120_BASE.to_vec();
    env_auto.push(("CUBIT_TENSOR_YIELD", "auto"));
    let (ws_auto, _, _) = asm_ok(TB120, short_src, &env_auto);
    let mut env_hmma = SM120_BASE.to_vec();
    env_hmma.push(("CUBIT_TENSOR_YIELD", "hmma"));
    let (ws_hmma, _, _) = asm_ok(TB120, short_src, &env_hmma);
    let flags_auto: Vec<bool> = ws_auto.iter().map(|w| w.yield_flag).collect();
    let flags_hmma: Vec<bool> = ws_hmma.iter().map(|w| w.yield_flag).collect();
    assert_eq!(flags_auto, flags_hmma, "short tensor loop under auto must match hmma");

    // (b) Low-occupancy long tensor loop (max_r >= 148, > 512 words) -> auto selects Holds
    let mut long_hi_reg = String::from(".entry ty_auto_long_hireg\n    .reg R0-R167\n    .param ptr out\n    MOV R8, 0x10 ;\nL_top:\n");
    for k in 0..520 {
        let r = 10 + (k % 8);
        long_hi_reg.push_str(&format!("    IADD3 R{r}, PT, PT, R{r}, 0x1, RZ ;\n"));
    }
    long_hi_reg.push_str("    MOV R160, R10 ;\n");
    long_hi_reg.push_str("    HMMA.16816.F32 R24, R160, R16, R24 ;\n");
    long_hi_reg.push_str("    IADD3 R8, PT, PT, R8, -0x1, RZ ;\n    ISETP.NE.AND P0, PT, R8, RZ, PT ;\n    @P0 BRA L_top ;\n    EXIT ;\n.endentry\n");
    let (wl_auto, _, _) = asm_ok(TB120, &long_hi_reg, &env_auto);
    let mut env_holds = SM120_BASE.to_vec();
    env_holds.push(("CUBIT_TENSOR_YIELD", "holds"));
    let (wl_holds, _, _) = asm_ok(TB120, &long_hi_reg, &env_holds);
    assert_eq!(
        wl_auto.iter().map(|w| w.yield_flag).collect::<Vec<_>>(),
        wl_holds.iter().map(|w| w.yield_flag).collect::<Vec<_>>(),
        "low-occupancy long tensor loop (max_r>=148) under auto must match holds"
    );

    // (c) Higher-occupancy long tensor loop (max_r < 148, > 512 words) -> auto keeps baseline yields
    let mut long_lo_reg = String::from(".entry ty_auto_long_loreg\n    .reg R0-R127\n    .param ptr out\n    MOV R8, 0x10 ;\nL_top:\n");
    for k in 0..520 {
        let r = 10 + (k % 8);
        long_lo_reg.push_str(&format!("    IADD3 R{r}, PT, PT, R{r}, 0x1, RZ ;\n"));
    }
    long_lo_reg.push_str("    HMMA.16816.F32 R24, R12, R16, R24 ;\n");
    long_lo_reg.push_str("    IADD3 R8, PT, PT, R8, -0x1, RZ ;\n    ISETP.NE.AND P0, PT, R8, RZ, PT ;\n    @P0 BRA L_top ;\n    EXIT ;\n.endentry\n");
    let (wm_auto, _, _) = asm_ok(TB120, &long_lo_reg, &env_auto);
    let (wm_base, _, _) = asm_ok(TB120, &long_lo_reg, SM120_BASE);
    assert_eq!(
        wm_auto.iter().map(|w| w.yield_flag).collect::<Vec<_>>(),
        wm_base.iter().map(|w| w.yield_flag).collect::<Vec<_>>(),
        "higher-occupancy long tensor loop (max_r<148) under auto must keep baseline yields"
    );

    // (d) CUBIT_SM120_PRESET=1 works cleanly on SM120 and is a 100% byte-identical no-op on sm_103a!
    let mut env_pre = SM120_BASE.to_vec();
    env_pre.push(("CUBIT_SM120_PRESET", "1"));
    let _ = asm_ok(TB120, short_src, &env_pre);

    let sm103_src = "\
.entry sm103_preset_noop
    .reg R0-R31
    .param ptr out
    LDCU.64 UR4, c[0x0][0x160] ;
    MOV R2, 0x0 ;
    MOV R3, 0x0 ;
    LDG.E.64 R8, desc[UR4][R2.64] ;
    IADD3 R10, PT, PT, R8, 0x1, RZ ;
    EXIT ;
.endentry
";
    let sm103_base: &[(&str, &str)] = &[
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
    ];
    let mut sm103_pre = sm103_base.to_vec();
    sm103_pre.push(("CUBIT_SM120_PRESET", "1"));
    let (_, b0, _) = asm_ok(TB103, sm103_src, sm103_base);
    let (_, b1, _) = asm_ok(TB103, sm103_src, &sm103_pre);
    assert_eq!(b0, b1, "CUBIT_SM120_PRESET=1 must be a byte-identical no-op on sm_103a");

    // (e) Invalid opt-in switch values are refused by name
    for (k, v) in [
        ("CUBIT_LOAD_COVER", "bogus"),
        ("CUBIT_SB_DEALIAS", "bogus"),
        ("CUBIT_SB_SM120", "bogus"),
        ("CUBIT_SM120_PRESET", "bogus"),
    ] {
        let mut bad_env = SM120_BASE.to_vec();
        bad_env.push((k, v));
        let (ok, log, _, _) = try_asm_and_disasm(TB120, short_src, &bad_env);
        assert!(!ok, "{k}={v} must be refused:\n{log}");
        assert!(log.contains(k), "refusal must name {k}:\n{log}");
    }
}

#[test]
fn sm120_load_cover_all_guarded_waiter_never_covers_other_guard() {
    // Under CUBIT_LOAD_COVER=all and CUBIT_SM120_PRESET=1, a guarded waiter w (@P0, w < t) of a
    // younger SMEM load v MUST NOT cover a differently-guarded consumer t (@!P0 or @P1) of an
    // older SMEM load u (only !guarded[w] || w == t, and !never_executes(w)).
    let src_not_p0 = "\
.entry sm120_guarded_cover_p0_notp0
    .reg R0-R47
    .param ptr out
    MOV R10, 0x0 ;
    ISETP.NE.AND P0, PT, R10, RZ, PT ;
    LDSM.16.M88.4 R16, [R10] ;
    LDSM.16.M88.4 R20, [R10+0x200] ;
    @P0 IADD3 R30, PT, PT, R20, 0x1, RZ ;
    @!P0 IADD3 R31, PT, PT, R16, 0x1, RZ ;
    IADD3 R32, PT, PT, R30, R31, RZ ;
    EXIT ;
.endentry
";
    for extra in [("CUBIT_LOAD_COVER", "all"), ("CUBIT_SM120_PRESET", "1")] {
        let mut env = SM120_BASE.to_vec();
        env.push(extra);
        let (words, _, _) = asm_ok(TB120, src_not_p0, &env);
        let u = words.iter().find(|w| w.text.starts_with("LDSM.16.M88.4 R16")).unwrap();
        let wb = u.wb.unwrap_or_else(|| {
            panic!("older LDSM R16 must keep :W under {extra:?} when only @P0 waits younger LDSM:\n{words:#?}")
        });
        let r31 = words.iter().find(|w| w.text.contains("R31, PT, PT, R16")).unwrap();
        assert!(
            (r31.wait_mask & (1 << wb)) != 0,
            "@!P0 consumer R31 must wait W{wb} under {extra:?}:\n{words:#?}"
        );
    }

    // Distinct predicates (@P0 vs @P1) with younger LDS.128 covering older LDSM.16.M88.4.
    let src_p0_p1 = "\
.entry sm120_guarded_cover_p0_p1
    .reg R0-R47
    .param ptr out
    MOV R10, 0x0 ;
    ISETP.NE.AND P0, PT, R10, RZ, PT ;
    ISETP.EQ.AND P1, PT, R10, RZ, PT ;
    LDSM.16.M88.4 R16, [R10] ;
    LDS.128 R20, [R10+0x200] ;
    @P0 IADD3 R30, PT, PT, R20, 0x1, RZ ;
    @P1 IADD3 R31, PT, PT, R16, 0x1, RZ ;
    IADD3 R32, PT, PT, R30, R31, RZ ;
    EXIT ;
.endentry
";
    let mut env_all = SM120_BASE.to_vec();
    env_all.push(("CUBIT_LOAD_COVER", "all"));
    let (w_p1, _, _) = asm_ok(TB120, src_p0_p1, &env_all);
    let u_p1 = w_p1.iter().find(|w| w.text.starts_with("LDSM.16.M88.4 R16")).unwrap();
    let wb_p1 = u_p1.wb.expect("older LDSM R16 must keep :W when @P0 waits younger LDS and @P1 reads R16");
    let r31_p1 = w_p1.iter().find(|w| w.text.contains("R31, PT, PT, R16")).unwrap();
    assert!((r31_p1.wait_mask & (1 << wb_p1)) != 0, "@P1 consumer R31 must wait W{wb_p1}");

    // Same guarded instruction (w == t) consuming BOTH loads: cover IS permitted and HAZ=0!
    let src_same_w = "\
.entry sm120_guarded_cover_same_word
    .reg R0-R47
    .param ptr out
    MOV R10, 0x0 ;
    ISETP.NE.AND P0, PT, R10, RZ, PT ;
    LDSM.16.M88.4 R16, [R10] ;
    LDSM.16.M88.4 R20, [R10+0x200] ;
    @P0 IADD3 R30, PT, PT, R16, R20, RZ ;
    EXIT ;
.endentry
";
    let (w_same, _, _) = asm_ok(TB120, src_same_w, &env_all);
    let u_same = w_same.iter().find(|w| w.text.starts_with("LDSM.16.M88.4 R16")).unwrap();
    assert_eq!(u_same.wb, None, "same-word guarded waiter (w == t) may cover older LDSM");

    // Never-executing @!PT LDS must NEVER cover an older LDS.
    let src_never = "\
.entry sm120_guarded_cover_never_exec
    .reg R0-R47
    .param ptr out
    MOV R10, 0x0 ;
    LDS.128 R16, [R10] ;
    @!PT LDS.128 R20, [R10+0x200] ;
    IADD3 R30, PT, PT, R20, 0x1, RZ ;
    IADD3 R31, PT, PT, R16, 0x1, RZ ;
    EXIT ;
.endentry
";
    let (w_nev, _, _) = asm_ok(TB120, src_never, &env_all);
    let u_nev = w_nev.iter().find(|w| w.text.starts_with("LDS.128 R16")).unwrap();
    assert!(u_nev.wb.is_some(), "@!PT LDS must never cover older LDS.128 R16");
}

#[test]
fn sm120_haz_text_order_catches_cross_bb_bare_lds() {
    // Hand-frozen bare LDS R16 in BB1 followed by a branch into BB2 where a younger LDS R20 is
    // drained: BB2's drain MUST NOT cover BB1's bare LDS across the BB boundary (HAZ RAW restored).
    let src_cross_bb = "\
.entry sm120_haz_cross_bb_bare_lds
    .reg R0-R47
    .param ptr out
    [B------:R-:W-:Y:S01] MOV R10, 0x0 ;
    [B------:R-:W-:Y:S01] ISETP.NE.AND P0, PT, R10, RZ, PT ;
    [B------:R-:W-:Y:S01] LDS R16, [R10] ;
    [B------:R-:W-:Y:S01] @P0 BRA L_bb2 ;
    [B------:R-:W-:Y:S01] NOP ;
L_bb2:
    [B------:R-:W0:Y:S01] LDS R20, [R10+0x200] ;
    [B0-----:R-:W-:Y:S01] IADD3 R30, PT, PT, R20, 0x1, RZ ;
    [B------:R-:W-:Y:S01] IADD3 R31, PT, PT, R16, 0x1, RZ ;
    [B------:R-:W-:Y:S01] EXIT ;
.endentry
";
    let log = run_haz_audit(TB120, src_cross_bb);
    assert!(
        log.contains("HAZ RAW") && log.contains("reads R16"),
        "CUBIT_HAZ=1 must catch cross-BB bare LDS R16 instead of letting BB2's drain cover BB1:\n{log}"
    );

    // Also verify a never-executing @!PT waiter in the SAME BB does not count as draining SMEM.
    let src_never_drain = "\
.entry sm120_haz_never_exec_drain
    .reg R0-R47
    .param ptr out
    [B------:R-:W-:Y:S01] MOV R10, 0x0 ;
    [B------:R-:W-:Y:S01] LDS R16, [R10] ;
    [B------:R-:W0:Y:S01] LDS R20, [R10+0x200] ;
    [B0-----:R-:W-:Y:S01] @!PT NOP ;
    [B------:R-:W-:Y:S01] IADD3 R31, PT, PT, R16, 0x1, RZ ;
    [B------:R-:W-:Y:S01] EXIT ;
.endentry
";
    let log_nev = run_haz_audit(TB120, src_never_drain);
    assert!(
        log_nev.contains("HAZ RAW") && log_nev.contains("reads R16"),
        "CUBIT_HAZ=1 must not let @!PT waiter cover bare LDS R16:\n{log_nev}"
    );
}

#[test]
fn sm120_tensor_yield_auto_prioritizes_low_occupancy_holds_before_short_loop() {
    // Persistent GEMM shape: innermost MMA loop has <= 512 words, but kernel register footprint
    // is high (max_regs >= 148, low occupancy). `CUBIT_TENSOR_YIELD=auto` MUST select `Holds`
    // (checking max_regs >= 148 BEFORE tloop_words <= 512) while keeping `Hmma` for high-occupancy
    // (max_regs < 148) short tensor loops.
    let hi_reg_short = "\
.entry ty_auto_hireg_short_inner
    .reg R0-R167
    .param ptr out
    MOV R8, 0x10 ;
    MOV R160, R4 ;
L_top:
    IADD3 R10, PT, PT, R10, 0x1, RZ ;
    IADD3 R11, PT, PT, R10, R160, RZ ;
    HMMA.16816.F32 R24, R12, R16, R24 ;
    IADD3 R14, PT, PT, R11, 0x2, RZ ;
    IADD3 R15, PT, PT, R14, 0x3, RZ ;
    IADD3 R8, PT, PT, R8, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R8, RZ, PT ;
    @P0 BRA L_top ;
    EXIT ;
.endentry
";
    let mut env_auto = SM120_BASE.to_vec();
    env_auto.push(("CUBIT_TENSOR_YIELD", "auto"));
    let mut env_holds = SM120_BASE.to_vec();
    env_holds.push(("CUBIT_TENSOR_YIELD", "holds"));
    let mut env_hmma = SM120_BASE.to_vec();
    env_hmma.push(("CUBIT_TENSOR_YIELD", "hmma"));

    let (w_auto, _, _) = asm_ok(TB120, hi_reg_short, &env_auto);
    let (w_holds, _, _) = asm_ok(TB120, hi_reg_short, &env_holds);
    let (w_hmma, _, _) = asm_ok(TB120, hi_reg_short, &env_hmma);
    let f_auto: Vec<bool> = w_auto.iter().map(|w| w.yield_flag).collect();
    let f_holds: Vec<bool> = w_holds.iter().map(|w| w.yield_flag).collect();
    let f_hmma: Vec<bool> = w_hmma.iter().map(|w| w.yield_flag).collect();
    assert_ne!(f_holds, f_hmma, "probe must distinguish Holds from Hmma yields");
    assert_eq!(
        f_auto, f_holds,
        "low-occupancy (max_regs>=148) short inner MMA loop under auto must select Holds, not Hmma"
    );

    // Companion check: higher-occupancy (max_regs < 148) short inner MMA loop still selects Hmma!
    let lo_reg_short = hi_reg_short
        .replace(".entry ty_auto_hireg_short_inner", ".entry ty_auto_loreg_short_inner")
        .replace(".reg R0-R167", ".reg R0-R135")
        .replace("R160", "R132");
    let (wl_auto, _, _) = asm_ok(TB120, &lo_reg_short, &env_auto);
    let (wl_hmma, _, _) = asm_ok(TB120, &lo_reg_short, &env_hmma);
    assert_eq!(
        wl_auto.iter().map(|w| w.yield_flag).collect::<Vec<_>>(),
        wl_hmma.iter().map(|w| w.yield_flag).collect::<Vec<_>>(),
        "higher-occupancy (max_regs<148) short inner MMA loop under auto must keep Hmma"
    );
}

#[test]
fn sm120_sb_dealias_dealiases_guarded_dram_setters() {
    // Predicated `@P4 LD.E.128 R40` initially landing on W0 (aliased with R0 whose early wait
    // fires ~10 cyc later on address overwrite) while other scoreboards are free: `dealias_uses()`
    // MUST relocate predicate-guarded DRAM setters off W0 so R40 suffers zero early waits!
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
    for k in 0..16 {
        body.push_str(&format!("    IADD3 R60, PT, PT, R60, {:#x}, RZ ;\n", (k & 7) + 1));
    }
    body.push_str("    STS.128 [R52+0x0], R32 ;\n");
    body.push_str("    STS.128 [R52+0x100], R36 ;\n");
    body.push_str("    STS.128 [R52+0x200], R40 ;\n");
    body.push_str("    STS.128 [R52+0x300], R44 ;\n");
    body.push_str("    EXIT ;\n");
    let src = format!(
        ".entry sm120_dealias_guarded_dram\n    .reg R0-R79\n    .param ptr out\n{body}.endentry\n"
    );
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_SB_APART", "1"),
        ("CUBIT_SB_DEALIAS", "1"),
    ]);
    let (words, _, _) = asm_ok(TB120, &src, &env);

    for (reg, tag) in [("R32", "R32"), ("R36", "R36"), ("R40", "R40"), ("R44", "R44")] {
        let ld_i = words
            .iter()
            .position(|w| w.text.contains(&format!("LD.E.128 {reg},")))
            .unwrap();
        let wb = words[ld_i].wb.expect("LD.E.128 must have :W");
        let cons_i = words
            .iter()
            .position(|w| w.text.starts_with("STS.128") && w.text.contains(tag))
            .unwrap();
        let early: Vec<usize> = ((ld_i + 1)..cons_i)
            .filter(|&k| (words[k].wait_mask & (1 << wb)) != 0)
            .collect();
        assert!(
            early.is_empty(),
            "guarded LD.E.128 {reg} (W{wb}) must be de-aliased off R0 with 0 early waits before STS (got {early:?}):\n{words:#?}"
        );
    }
}

#[test]
fn sm120_sb_dealias_burst_rb_unify_refuses_dram_early_wait_cut() {
    // Under sb0_reserved (LDGDEPBAR present -> 5 SBs 1..=5), a >=6-LDG burst occupies all 5
    // scoreboards with staggered-consumer DRAM_W uses plus an address-rewrite `:R` clash.
    // `unify_ldg_burst_rb()` MUST NOT evict a DRAM_W blocker onto another DRAM_W scoreboard when
    // `mutual_cut_cyc > 0` (trading a 4-cy :R wait for a 100+-cy DRAM_W early-wait cut)!
    let mut body = String::new();
    body.push_str("    LDCU.64 UR10, c[0x0][0x160] ;\n");
    body.push_str("    LDGDEPBAR ;\n");
    body.push_str("    DEPBAR.LE SB0, 0x0 ;\n");
    body.push_str("    MOV R2, 0x0 ;\n    MOV R3, 0x0 ;\n");
    body.push_str("    MOV R4, 0x0 ;\n    MOV R5, 0x0 ;\n");
    body.push_str("    MOV R6, 0x0 ;\n    MOV R7, 0x0 ;\n");
    body.push_str("    MOV R8, 0x0 ;\n    MOV R9, 0x0 ;\n");
    body.push_str("    MOV R10, 0x0 ;\n    MOV R11, 0x0 ;\n");
    body.push_str("    MOV R12, 0x0 ;\n    MOV R13, 0x0 ;\n");
    // 5 address-preserved LDGs first -> occupy all 5 scoreboards W1..W5 with staggered consumers,
    // followed by a 6th LDG whose address R12 is rewritten right after the burst (forcing a :R
    // clash with W1..W5 and free_rb=None so unify_ldg_burst_rb enters its blocker-eviction path).
    body.push_str("    LDG.E.64 R20, desc[UR10][R2.64] ;\n");
    body.push_str("    LDG.E.64 R22, desc[UR10][R4.64] ;\n");
    body.push_str("    LDG.E.64 R24, desc[UR10][R6.64] ;\n");
    body.push_str("    LDG.E.64 R26, desc[UR10][R8.64] ;\n");
    body.push_str("    LDG.E.64 R28, desc[UR10][R10.64] ;\n");
    body.push_str("    LDG.E.64 R30, desc[UR10][R12.64] ;\n");
    body.push_str("    IADD3 R12, PT, PT, R12, 0x40, RZ ;\n");
    // Staggered consumers separated by 12 ALU words each (est_cyc >= 24 between every pair)
    body.push_str("    IADD3 R50, PT, PT, R20, 0x1, RZ ;\n");
    for k in 0..12 {
        body.push_str(&format!("    IADD3 R60, PT, PT, R60, {:#x}, RZ ;\n", (k & 7) + 1));
    }
    body.push_str("    IADD3 R51, PT, PT, R22, R50, RZ ;\n");
    for k in 0..12 {
        body.push_str(&format!("    IADD3 R60, PT, PT, R60, {:#x}, RZ ;\n", (k & 7) + 1));
    }
    body.push_str("    IADD3 R52, PT, PT, R24, R51, RZ ;\n");
    for k in 0..12 {
        body.push_str(&format!("    IADD3 R60, PT, PT, R60, {:#x}, RZ ;\n", (k & 7) + 1));
    }
    body.push_str("    IADD3 R53, PT, PT, R26, R52, RZ ;\n");
    for k in 0..12 {
        body.push_str(&format!("    IADD3 R60, PT, PT, R60, {:#x}, RZ ;\n", (k & 7) + 1));
    }
    body.push_str("    IADD3 R54, PT, PT, R28, R30, RZ ;\n");
    body.push_str("    IADD3 R55, PT, PT, R53, R54, RZ ;\n");
    body.push_str("    EXIT ;\n");
    let src = format!(
        ".entry sm120_burst_rb_refuse_cut\n    .reg R0-R79\n    .param ptr out\n{body}.endentry\n"
    );
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_SB_APART", "1"),
        ("CUBIT_SB_DEALIAS", "1"),
    ]);
    let (words, _, _) = asm_ok(TB120, &src, &env);

    // Every one of the 5 staggered loads R20..R28 must NOT have been merged onto the same
    // write barrier with a mutual early-wait cut! Specifically R28 (last long load, consumed at
    // R54) and R30 (consumed at R55) must not share their W scoreboard with the short R20 (R50).
    let wb_of = |reg: &str| {
        words
            .iter()
            .find(|w| w.text.contains(&format!("LDG.E.64 {reg},")))
            .and_then(|w| w.wb)
            .unwrap()
    };
    let w_r20 = wb_of("R20");
    let w_r22 = wb_of("R22");
    let w_r24 = wb_of("R24");
    let w_r26 = wb_of("R26");
    let w_r28 = wb_of("R28");
    let distinct: BTreeSet<u8> = [w_r20, w_r22, w_r24, w_r26, w_r28].into_iter().collect();
    assert_eq!(
        distinct.len(),
        5,
        "unify_ldg_burst_rb must NOT evict staggered DRAM_W blockers with cut>0 (got W=[{w_r20},{w_r22},{w_r24},{w_r26},{w_r28}]):\n{words:#?}"
    );
}
