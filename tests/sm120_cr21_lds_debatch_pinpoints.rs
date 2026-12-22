//! SM120 opt-in `CUBIT_LDS_DEBATCH=1` headroom pinpoints & WAR soundness tests (`A127`):
//!
//! 1. **Pinpoint A (post-`wait_drained` `CR17-R3` under 6-SB contention):**
//!    - Phase A `:R` anti-aliasing: relocates a short-lived `:R` that aliases and prematurely
//!      cuts a longer-flight `LDS`/`LDSM`/`MUFU` `:W` (`@2628 :R1 -> @2631 LDS :W1` pattern),
//!      shifting the `:W` wait to its real consumer when sole remaining setter (strictly guarding
//!      `read_bar != old_b` and `war_safe_to_defer()`), and falling back to strict same-pipe
//!      `LDS`/`LDSM` tail-sharing (with `bare_lds_cover_limit`) when all `6/6` SBs are saturated.
//!    - Phase B `SHFL`/`LDC`/`LDCU` free-SB de-batching, same-pipe `LDS`/`MUFU` tail-sharing over
//!      `k..target_w`, and surplus-SB reclamation for short-flight staggered `LDS` batches under
//!      6-SB saturation (`DRAM_W`-loop `SB5` reservation, `CR16-P0b` pipe isolation, and `B1`
//!      `0 W-` soundness preserved 100 %).
//!    - Strict `war_safe_to_defer()` enforcement across Phase A & Phase B (`0` broken WAR under
//!      both default `CUBIT_VERIFY_FLOW=1` and `CUBIT_VERIFY_RBPROBE=1`!).
//! 2. **Pinpoint B (`Wide` `CR17-R3` pre-coloring gate):**
//!    - Gates `Wide` pre-coloring `lds_batch` reshuffling cleanly so `Wide` without
//!      `CUBIT_DRAM_WAVE_COALESCE=1` runs `CR17-R3` strictly post-`wait_drained` (eliminating
//!      pre-coloring `Red2` flight cuts / extra waits and `MUFU.RCP` cuts), while 100 % preserving
//!      `v5`/`Wide+R4` `R3` gains and `regcount <= 63` byte-exact parity.

use std::collections::HashSet;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);

const TB120: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");

const SM120_BASE: &[(&str, &str)] = &[
    ("CUBIT_SYNC_CLASSES", "1"),
    ("CUBIT_SCHED2", "1"),
    ("CUBIT_SCHED2_LAT", "sm120"),
    ("CUBIT_SCHED2_MEMSTALL", "table"),
    ("CUBIT_SCHED2_LOWER", "1"),
    ("CUBIT_WAIT_POLICY", "1"),
    ("CUBIT_MMA_PTXAS", "1"),
    ("CUBIT_VERIFY", "1"),
    ("CUBIT_VERIFY_FLOW", "1"),
    ("CUBIT_DEP_VERIFY", "1"),
];

#[derive(Debug, Clone)]
struct Word {
    wait_mask: u8,
    rb: Option<u8>,
    wb: Option<u8>,
    stall: u8,
    text: String,
}

fn parse_frozen_words(frozen: &str) -> Vec<Word> {
    frozen
        .lines()
        .filter_map(|line| {
            let open = line.find("[B")?;
            let close = line[open..].find(']')? + open;
            let f: Vec<&str> = line[open + 1..close].split(':').collect();
            if f.len() != 5 {
                return None;
            }
            let mut wait_mask = 0u8;
            for ch in f[0].chars().skip(1) {
                if let Some(d) = ch.to_digit(10) {
                    wait_mask |= 1u8 << (d as u8);
                }
            }
            let rb = f[1].as_bytes()[1];
            let wb = f[2].as_bytes()[1];
            Some(Word {
                wait_mask,
                rb: if rb == b'-' { None } else { Some(rb - b'0') },
                wb: if wb == b'-' { None } else { Some(wb - b'0') },
                stall: f[4][1..].parse().ok()?,
                text: line[close + 1..].trim().trim_end_matches(';').trim().to_string(),
            })
        })
        .collect()
}

fn asm_ok(src: &str, env: &[(&str, &str)], tag: &str) -> (Vec<u8>, String, Vec<Word>, String) {
    let dir = std::env::temp_dir().join(format!(
        "sm120_cr21_r3_{}_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst),
        tag
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let s = dir.join("k.sass");
    let o = dir.join("k.cubin");
    std::fs::write(&s, src).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", "-t", TB120, s.to_str().unwrap(), "-o", o.to_str().unwrap()])
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run cubit asm");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "[{tag}] cubit asm failed:\n{log}");
    assert!(
        log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,"),
        "[{tag}] FLOW check failed:\n{log}"
    );
    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "[{tag}] DEP_VERIFY check failed:\n{log}"
    );
    assert!(
        !log.contains("REUSE FLAG:"),
        "[{tag}] REUSE finding detected:\n{log}"
    );
    let dis = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["disassemble", "-t", TB120, "--frozen", o.to_str().unwrap()])
        .output()
        .expect("run cubit disassemble");
    assert!(dis.status.success(), "[{tag}] disassemble failed");
    let fz = String::from_utf8_lossy(&dis.stdout).to_string();
    let bytes = std::fs::read(&o).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let words = parse_frozen_words(&fz);
    (bytes, fz, words, log)
}

/// Index of the first instruction after `idx` that waits on `idx`'s write barrier.
fn first_wait_idx(words: &[Word], idx: usize) -> Option<usize> {
    let wb = words[idx].wb?;
    ((idx + 1)..words.len()).find(|&j| (words[j].wait_mask & (1u8 << wb)) != 0)
}

/// Estimated issue-cycle flight from instruction `idx` to its first wait on `wb`.
fn flight_cycles(words: &[Word], idx: usize) -> u32 {
    let Some(wb) = words[idx].wb else {
        return 0;
    };
    let mut cyc = words[idx].stall as u32;
    for w in words.iter().skip(idx + 1) {
        if (w.wait_mask & (1u8 << wb)) != 0 {
            return cyc;
        }
        cyc += w.stall as u32;
    }
    cyc
}

#[test]
fn cr21_pinpoint_a_shfl_ldc_ldcu_post_wait_drained_debatch() {
    // Pinpoint A (`sparse_mla_dec` `SHFL`/`LDC`/`LDCU` post-wait_drained de-batching):
    // Consecutive `LDC` and `LDCU` batches (plus `SHFL.IDX` under free-SB recovery after
    // `wait_drained`) with staggered consumers (`>= 10 cy` apart) under
    // `PRESET + CUBIT_SB_NO_EARLY_ALIAS=1 + CUBIT_SHFL_STS_RB_ELIDE=1 + CUBIT_LDS_DEBATCH=1`.
    // Post-`wait_drained` `CR17-R3` MUST un-batch staggered `LDC`, `LDCU`, and `SHFL` onto
    // distinct free scoreboards while keeping `FLOW=[0,0,*]`, `DEP=[0,0,0,0]`, and `REUSE=0`.
    let src = "\
.entry cr21_pinpoint_a_shfl_ldc_ldcu
    .regcount 96
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R20, 0x1 ;
    MOV R21, 0x2 ;
    MOV R30, RZ ;
    IADD3 R2, PT, PT, R2, UR8, RZ ;
    LDC R10, c[0x0][0x390] ;
    LDC R11, c[0x0][0x394] ;
    LDCU UR12, c[0x0][0x3a0] ;
    LDCU UR13, c[0x0][0x3a4] ;
    SHFL.IDX PT, R12, R20, 0x1, 0x1f ;
    SHFL.IDX PT, R13, R21, 0x2, 0x1f ;
    IADD3 R30, PT, PT, R30, R10, RZ ;
    IADD3 R30, PT, PT, R30, 0x1, RZ ;
    IADD3 R30, PT, PT, R30, 0x2, RZ ;
    IADD3 R30, PT, PT, R30, 0x3, RZ ;
    IADD3 R30, PT, PT, R30, R12, RZ ;
    IADD3 R30, PT, PT, R30, 0x4, RZ ;
    IADD3 R30, PT, PT, R30, 0x5, RZ ;
    IADD3 R30, PT, PT, R30, 0x6, RZ ;
    IADD3 R30, PT, PT, R30, UR12, RZ ;
    IADD3 R30, PT, PT, R30, 0x7, RZ ;
    IADD3 R30, PT, PT, R30, 0x8, RZ ;
    IADD3 R30, PT, PT, R30, 0x9, RZ ;
    IADD3 R30, PT, PT, R30, R11, RZ ;
    IADD3 R30, PT, PT, R30, 0xa, RZ ;
    IADD3 R30, PT, PT, R30, 0xb, RZ ;
    IADD3 R30, PT, PT, R30, 0xc, RZ ;
    IADD3 R30, PT, PT, R30, R13, RZ ;
    IADD3 R30, PT, PT, R30, 0xd, RZ ;
    IADD3 R30, PT, PT, R30, 0xe, RZ ;
    IADD3 R30, PT, PT, R30, 0xf, RZ ;
    IADD3 R30, PT, PT, R30, UR13, RZ ;
    STG.E desc[UR8][R2.64], R30 ;
    EXIT ;
.endentry
";
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_SM120_PRESET", "1"),
        ("CUBIT_SB_NO_EARLY_ALIAS", "1"),
        ("CUBIT_SHFL_STS_RB_ELIDE", "1"),
        ("CUBIT_LDS_DEBATCH", "1"),
    ]);

    let (_, fz, words, _) = asm_ok(src, &env, "pa_shfl_ldc_ldcu");
    let ldc10 = words.iter().position(|w| w.text.starts_with("LDC R10,")).unwrap();
    let ldc11 = words.iter().position(|w| w.text.starts_with("LDC R11,")).unwrap();
    let ldcu12 = words.iter().position(|w| w.text.starts_with("LDCU UR12,")).unwrap();
    let ldcu13 = words.iter().position(|w| w.text.starts_with("LDCU UR13,")).unwrap();
    let shfl12 = words.iter().position(|w| w.text.starts_with("SHFL.IDX PT, R12")).unwrap();
    let shfl13 = words.iter().position(|w| w.text.starts_with("SHFL.IDX PT, R13")).unwrap();

    assert_ne!(
        words[ldc10].wb, words[ldc11].wb,
        "Pinpoint A: staggered LDC R10 & R11 must debatch onto distinct SBs:\n{fz}"
    );
    assert_ne!(
        words[ldcu12].wb, words[ldcu13].wb,
        "Pinpoint A: staggered LDCU UR12 & UR13 must debatch onto distinct SBs:\n{fz}"
    );
    assert_ne!(
        words[shfl12].wb, words[shfl13].wb,
        "Pinpoint A: staggered SHFL R12 & R13 must debatch onto distinct SBs:\n{fz}"
    );
    assert!(
        flight_cycles(&words, ldc11) > flight_cycles(&words, ldc10) + 10,
        "Pinpoint A: LDC R11 flight must not be cut at LDC R10's consumer:\n{fz}"
    );
    assert!(
        flight_cycles(&words, ldcu13) > flight_cycles(&words, ldcu12) + 10,
        "Pinpoint A: LDCU UR13 flight must not be cut at LDCU UR12's consumer:\n{fz}"
    );
    assert!(
        flight_cycles(&words, shfl13) > flight_cycles(&words, shfl12) + 10,
        "Pinpoint A: SHFL R13 flight must not be cut at SHFL R12's consumer:\n{fz}"
    );
}

#[test]
fn cr21_pinpoint_a_tail_sharing_fallback_under_6sb_saturation() {
    // Phase B same-pipe tail-sharing fallback under 6-SB saturation:
    // 4 long-flight `LDG`s occupy 4 SBs (`W2..W5`); `LDS R50` (early consumer), `LDS R51`
    // (mid-late consumer), and `LDS R52` (late consumer) are separated by `IADD3`s so
    // `CUBIT_LOAD_COVER` keeps a real `:W` on all three (`0 W-`). With 0 free SBs,
    // `LDS R52` overflows onto early-waited `LDS R50`'s SB, and post-`wait_drained`
    // same-pipe tail-sharing MUST move `LDS R52` onto late-waited same-pipe `LDS R51`'s SB,
    // lengthening `LDS R52`'s flight by `>= 15` cycles (`FLOW=[0,0,*]`, `DEP=[0,0,0,0]`).
    let tail_src = "\
.entry cr21_pinpoint_a_tail_share
    .regcount 96
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    LDC.64 R4, c[0x0][0x388] ;
    LDC.64 R6, c[0x0][0x390] ;
    LDC.64 R8, c[0x0][0x398] ;
    MOV R20, RZ ;
    MOV R60, RZ ;
    LDG.E R10, desc[UR8][R2.64] ;
    LDG.E R11, desc[UR8][R4.64] ;
    LDG.E R12, desc[UR8][R6.64] ;
    LDG.E R13, desc[UR8][R8.64] ;
    LDS R50, [R20+0x00] ;
    IADD3 R60, PT, PT, R60, 0x1, RZ ;
    LDS R51, [R20+0x20] ;
    IADD3 R60, PT, PT, R60, 0x2, RZ ;
    LDS R52, [R20+0x10] ;
    IADD3 R60, PT, PT, R60, R50, RZ ;
    IADD3 R60, PT, PT, R60, 0x3, RZ ;
    IADD3 R60, PT, PT, R60, 0x4, RZ ;
    IADD3 R60, PT, PT, R60, 0x5, RZ ;
    IADD3 R60, PT, PT, R60, 0x6, RZ ;
    IADD3 R60, PT, PT, R60, 0x7, RZ ;
    IADD3 R60, PT, PT, R60, R51, RZ ;
    IADD3 R60, PT, PT, R60, 0x8, RZ ;
    IADD3 R60, PT, PT, R60, R52, RZ ;
    IADD3 R60, PT, PT, R60, R10, R11 ;
    IADD3 R60, PT, PT, R60, R12, R13 ;
    STG.E desc[UR8][R2.64], R60 ;
    EXIT ;
.endentry
";
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_SM120_PRESET", "1"),
        ("CUBIT_SB_NO_EARLY_ALIAS", "1"),
        ("CUBIT_SHFL_STS_RB_ELIDE", "1"),
        ("CUBIT_LDS_DEBATCH", "1"),
    ]);

    let (_, fz_t, w_t, _) = asm_ok(tail_src, &env, "pa_tail_share");
    let i50 = w_t.iter().position(|w| w.text.starts_with("LDS R50,")).unwrap();
    let i51 = w_t.iter().position(|w| w.text.starts_with("LDS R51,")).unwrap();
    let i52 = w_t.iter().position(|w| w.text.starts_with("LDS R52,")).unwrap();
    let f50 = flight_cycles(&w_t, i50);
    let f52 = flight_cycles(&w_t, i52);
    assert!(
        w_t[i50].wb.is_some() && w_t[i51].wb.is_some() && w_t[i52].wb.is_some(),
        "B1 soundness: all 3 staggered LDS loads must keep valid :W:\n{fz_t}"
    );
    assert_eq!(
        w_t[i52].wb, w_t[i51].wb,
        "Pinpoint A tail-sharing: LDS R52 ({:?}) must tail-share late-waited same-pipe LDS R51 ({:?}), not early-waited LDS R50 ({:?}):\n{fz_t}",
        w_t[i52].wb, w_t[i51].wb, w_t[i50].wb
    );
    assert!(
        f52 >= f50 + 15,
        "Pinpoint A tail-sharing: LDS R52 flight ({f52} cy) must exceed LDS R50 ({f50} cy) by >= 15 cy:\n{fz_t}"
    );

    // Same-pipe `MUFU` tail-sharing under 6-SB saturation (exercises post-`wait_drained`
    // tail-sharing specifically — pre-coloring `tail_mate` never handles `MUFU`!):
    // 4 `LDG`s occupy 4 SBs; `MUFU R50` (early), `MUFU R51` (late), `MUFU R52` (late, after R51).
    let mufu_tail_src = "\
.entry cr21_pinpoint_a_mufu_tail_share
    .regcount 96
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    LDC.64 R4, c[0x0][0x388] ;
    LDC.64 R6, c[0x0][0x390] ;
    LDC.64 R8, c[0x0][0x398] ;
    MOV R20, 0x3f800000 ;
    MOV R21, 0x40000000 ;
    MOV R22, 0x40400000 ;
    MOV R60, RZ ;
    LDG.E R10, desc[UR8][R2.64] ;
    LDG.E R11, desc[UR8][R4.64] ;
    LDG.E R12, desc[UR8][R6.64] ;
    LDG.E R13, desc[UR8][R8.64] ;
    MUFU.RCP R50, R20 ;
    MUFU.RCP R51, R21 ;
    MUFU.RCP R52, R22 ;
    IADD3 R60, PT, PT, R60, R50, RZ ;
    IADD3 R60, PT, PT, R60, 0x3, RZ ;
    IADD3 R60, PT, PT, R60, 0x4, RZ ;
    IADD3 R60, PT, PT, R60, 0x5, RZ ;
    IADD3 R60, PT, PT, R60, 0x6, RZ ;
    IADD3 R60, PT, PT, R60, 0x7, RZ ;
    IADD3 R60, PT, PT, R60, R51, RZ ;
    IADD3 R60, PT, PT, R60, 0x8, RZ ;
    IADD3 R60, PT, PT, R60, R52, RZ ;
    IADD3 R60, PT, PT, R60, R10, R11 ;
    IADD3 R60, PT, PT, R60, R12, R13 ;
    STG.E desc[UR8][R2.64], R60 ;
    EXIT ;
.endentry
";
    let (_, fz_m, w_m, _) = asm_ok(mufu_tail_src, &env, "pa_mufu_tail");
    let m50 = w_m.iter().position(|w| w.text.starts_with("MUFU.RCP R50,")).unwrap();
    let m51 = w_m.iter().position(|w| w.text.starts_with("MUFU.RCP R51,")).unwrap();
    let m52 = w_m.iter().position(|w| w.text.starts_with("MUFU.RCP R52,")).unwrap();
    let fm50 = flight_cycles(&w_m, m50);
    let fm52 = flight_cycles(&w_m, m52);
    assert_eq!(
        w_m[m52].wb, w_m[m51].wb,
        "Pinpoint A MUFU tail-sharing: MUFU R52 ({:?}) must share late-waited same-pipe MUFU R51 ({:?}), not early-waited MUFU R50 ({:?}):\n{fz_m}",
        w_m[m52].wb, w_m[m51].wb, w_m[m50].wb
    );
    assert!(
        fm52 >= fm50 + 15,
        "Pinpoint A MUFU tail-sharing: MUFU R52 flight ({fm52} cy) must exceed MUFU R50 ({fm50} cy) by >= 15 cy:\n{fz_m}"
    );
}

#[test]
fn cr21_pinpoint_a_rb_antialias_preserves_lds_flight() {
    // Under `WDA_WIDE + CUBIT_LDS_DEBATCH=1` (no `SHFL_STS_RB_ELIDE` / `NEA`), `Wide` assigns
    // `SB0` to BOTH `MUFU.RCP :R0` (source `R40` overwritten 2 insns later at `MOV R40`) AND
    // `LDS R77 :W0` (real consumer ~28 cy later), while `SB2` is FREE over `[MUFU..MOV R40]`!
    // Without Phase A `:R` anti-aliasing, `MOV R40 [B0-----]` collapses `LDS R77`'s flight to
    // ~3 cy; WITH Phase A `:R` anti-aliasing, `MUFU.RCP :R` moves off `SB0` and `LDS R77 :W0`
    // shifts its wait straight to `IADD3 R60, R77` (`>= 20 cy`, `FLOW=[0,0,*]`, `DEP=[0,0,0,0]`)!
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_SB_APART", "1"),
        ("CUBIT_LOAD_TOP", "1"),
        ("CUBIT_LDS_DEBATCH", "1"),
    ]);

    let rb_src = "\
.entry cr21_pinpoint_a_rb_antialias
    .regcount 96
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    LDC.64 R4, c[0x0][0x388] ;
    LDC.64 R6, c[0x0][0x390] ;
    MOV R20, RZ ;
    MOV R40, 0x3f800000 ;
    MOV R60, RZ ;
    LDG.E R10, desc[UR8][R2.64] ;
    LDG.E R11, desc[UR8][R4.64] ;
    LDG.E R12, desc[UR8][R6.64] ;
    MUFU.RCP R41, R40 ;
    LDS R77, [R20+0x40] ;
    MOV R40, 0x40000000 ;
    IADD3 R60, PT, PT, R60, 0x1, RZ ;
    [B------:R-:W1:Y:S04] LDS R78, [R20+0x80] ;
    IADD3 R60, PT, PT, R60, 0x2, RZ ;
    IADD3 R60, PT, PT, R60, 0x3, RZ ;
    IADD3 R60, PT, PT, R60, 0x4, RZ ;
    IADD3 R60, PT, PT, R60, 0x5, RZ ;
    [B-1----:R-:W-:-:S04] IADD3 R60, PT, PT, R60, R78, RZ ;
    IADD3 R60, PT, PT, R60, R41, RZ ;
    IADD3 R60, PT, PT, R60, R77, R40 ;
    IADD3 R60, PT, PT, R60, R10, R11 ;
    IADD3 R60, PT, PT, R60, R12, RZ ;
    STG.E desc[UR8][R2.64], R60 ;
    EXIT ;
.endentry
";
    let (_, fz_rb, w_rb, _) = asm_ok(rb_src, &env, "pa_rb_aa");
    let i_lds77 = w_rb.iter().position(|w| w.text.starts_with("LDS R77,")).unwrap();
    let i_mufu = w_rb.iter().position(|w| w.text.starts_with("MUFU.RCP R41")).unwrap();
    let i_mov40 = w_rb.iter().position(|w| w.text.starts_with("MOV R40, 0x40000000")).unwrap();
    let wb77 = w_rb[i_lds77].wb.expect("LDS R77 must keep a valid :W");
    assert_ne!(
        w_rb[i_mufu].rb,
        Some(wb77),
        "Pinpoint A :R anti-alias: MUFU.RCP :R ({:?}) must not collide with LDS R77 :W ({wb77}):\n{fz_rb}",
        w_rb[i_mufu].rb
    );
    assert_eq!(
        w_rb[i_mov40].wait_mask & (1u8 << wb77),
        0,
        "Pinpoint A :R anti-alias: MOV R40 must not prematurely drain LDS R77 W{wb77}:\n{fz_rb}"
    );
    assert!(
        flight_cycles(&w_rb, i_lds77) >= 20,
        "Pinpoint A :R anti-alias: LDS R77 flight ({} cy) must stay >= 20 cy:\n{fz_rb}",
        flight_cycles(&w_rb, i_lds77)
    );
}

#[test]
fn cr21_pinpoint_b_wide_precolor_gate_protects_mt2_and_preserves_mt4_and_sk1() {
    // Pinpoint B (`woa_v3c_mt2` `Wide` pre-coloring reshuffle & `sparse_mla_dec` MUFU cuts):
    // Under `Wide + NEA + LOAD_TOP + LDG_SAMEBASE_RB + LDS_DEBATCH=1` (NO `DRAM_WAVE_COALESCE=1`),
    // a kernel with overlapping long-flight `LDS`s + a staggered `LDS` batch + `MUFU.RCP` in a
    // `Red2`-style loop MUST NOT lose flight on earlier `LDS`/`MUFU` loads (pre-coloring on
    // `A126` cut `LDS R50` from 70 cy -> 37 cy by colliding `LDS R54` onto `W2`!), while STILL
    // debatching staggered `LDS` loads monotonically post-`wait_drained`!
    let mt2_like = "\
.entry cr21_pinpoint_b_mt2_red2
    .regcount 96
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R48, RZ ;
    MOV R60, 0x4 ;
    MOV R70, RZ ;
    MOV R71, 0x3f800000 ;
L_red2:
    LDS R50, [R48+0x000] ;
    MUFU.RCP R51, R71 ;
    LDS R52, [R48+0x010] ;
    LDS R53, [R48+0x020] ;
    LDS R54, [R48+0x030] ;
    LDS R55, [R48+0x040] ;
    LDS R56, [R48+0x050] ;
    FADD.FTZ R70, R70, R52 ;
    FADD.FTZ R70, R70, R70 ;
    FADD.FTZ R70, R70, R53 ;
    FADD.FTZ R70, R70, R70 ;
    FADD.FTZ R70, R70, R54 ;
    FADD.FTZ R70, R70, R70 ;
    FADD.FTZ R70, R70, R55 ;
    FADD.FTZ R70, R70, R70 ;
    FADD.FTZ R70, R70, R56 ;
    FADD.FTZ R70, R70, R70 ;
    FADD.FTZ R70, R70, R51 ;
    FADD.FTZ R70, R70, R70 ;
    FADD.FTZ R70, R70, R50 ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R60, RZ, PT ;
    @P0 BRA L_red2 ;
    STG.E desc[UR8][R2.64], R70 ;
    EXIT ;
.endentry
";
    let mut env_nor3 = SM120_BASE.to_vec();
    env_nor3.extend_from_slice(&[
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_SB_APART", "1"),
        ("CUBIT_SB_NO_EARLY_ALIAS", "1"),
        ("CUBIT_LOAD_TOP", "1"),
        ("CUBIT_LDG_SAMEBASE_RB", "1"),
        ("CUBIT_FLAG_RULE", "1:keep_reuse:hold4"),
    ]);
    let mut env_r3 = env_nor3.clone();
    env_r3.push(("CUBIT_LDS_DEBATCH", "1"));

    let (_, fz_no, w_no, _) = asm_ok(mt2_like, &env_nor3, "pb_mt2_nor3");
    let (_, fz_r3, w_r3, _) = asm_ok(mt2_like, &env_r3, "pb_mt2_r3");

    let i_lds50_no = w_no.iter().position(|w| w.text.starts_with("LDS R50,")).unwrap();
    let i_mufu_no = w_no.iter().position(|w| w.text.starts_with("MUFU.RCP R51")).unwrap();
    let i_lds50_r3 = w_r3.iter().position(|w| w.text.starts_with("LDS R50,")).unwrap();
    let i_mufu_r3 = w_r3.iter().position(|w| w.text.starts_with("MUFU.RCP R51")).unwrap();

    let w50_no = first_wait_idx(&w_no, i_lds50_no).unwrap();
    let w50_r3 = first_wait_idx(&w_r3, i_lds50_r3).unwrap();
    let wm_no = first_wait_idx(&w_no, i_mufu_no).unwrap();
    let wm_r3 = first_wait_idx(&w_r3, i_mufu_r3).unwrap();
    let waits_no = w_no.iter().filter(|w| w.wait_mask != 0).count();
    let waits_r3 = w_r3.iter().filter(|w| w.wait_mask != 0).count();

    assert_eq!(
        w50_r3, w50_no,
        "Pinpoint B: Wide R3 must NOT cut earlier long-flight LDS R50 wait (@{w50_no} -> @{w50_r3}):\nNOR3:\n{fz_no}\nR3:\n{fz_r3}"
    );
    assert_eq!(
        wm_r3, wm_no,
        "Pinpoint B: Wide R3 must NOT cut earlier MUFU.RCP R51 wait (@{wm_no} -> @{wm_r3}):\nNOR3:\n{fz_no}\nR3:\n{fz_r3}"
    );
    assert!(
        waits_r3 <= waits_no + 1,
        "Pinpoint B: post-wait_drained R3 must add at most 1 wait for 1 newly debatched SB (no orphaned waits: {waits_no} -> {waits_r3}):\nNOR3:\n{fz_no}\nR3:\n{fz_r3}"
    );
    // And the staggered LDS R52..R56 batch MUST STILL debatch monotonically onto the free SB(s)
    // (taking W5 off W4 -> >= 2 distinct SBs while NEVER touching W2/W3/W0/W1)!
    let batch_sbs: HashSet<u8> = w_r3
        .iter()
        .filter(|w| {
            w.text.starts_with("LDS R52,")
                || w.text.starts_with("LDS R53,")
                || w.text.starts_with("LDS R54,")
                || w.text.starts_with("LDS R55,")
                || w.text.starts_with("LDS R56,")
        })
        .filter_map(|w| w.wb)
        .collect();
    assert!(
        batch_sbs.len() >= 2,
        "Pinpoint B: staggered LDS R52..R56 must still debatch monotonically across >= 2 SBs (got {batch_sbs:?}):\n{fz_r3}"
    );
    // 0 W- invariant across all LDS/MUFU instructions (`B1` soundness preserved!)
    for w in &w_r3 {
        if w.text.starts_with("LDS ") || w.text.starts_with("MUFU.") {
            assert!(w.wb.is_some(), "B1 soundness: 0 W- on LDS/MUFU: {w:?}\n{fz_r3}");
        }
    }

    // `regcount <= 63` (`woa_v3c_sk1`) non-regression: 100% byte-identical with vs without R3!
    let sk1_like = mt2_like.replace(".regcount 96", ".regcount 63");
    let (b_sk_no, _, _, _) = asm_ok(&sk1_like, &env_nor3, "pb_sk1_nor3");
    let (b_sk_r3, _, _, _) = asm_ok(&sk1_like, &env_r3, "pb_sk1_r3");
    assert_eq!(b_sk_no, b_sk_r3, "woa_v3c_sk1 (regcount=63) must remain 100% byte-identical");
}

#[test]
fn cr21_b1_5load_soundness_and_mt4_v5_r3_preserved() {
    // (a) B1 soundness (`@2029..@2033` 5-load staggered LDS under full `sparse_mla_dec` flags):
    //     0 `W-`, `FLOW=[0,0,*]`, `DEP=[0,0,0,0]`, `REUSE=0`.
    let b1_src = "\
.entry cr21_b1_5load_lds
    .regcount 96
    MOV R48, RZ ;
    MOV R55, RZ ;
    MOV R67, RZ ;
    LDS R47, [R48+0x00] ;
    LDS R66, [R48+0x10] ;
    LDS R53, [R48+0x20] ;
    LDS R68, [R48+0x30] ;
    LDS R69, [R48+0x40] ;
    FMNMX.FTZ R46, R47, R46, !PT ;
    FMNMX.FTZ R55, R66, R55, !PT ;
    FMNMX.FTZ R54, R53, R46, !PT ;
    FMNMX.FTZ R46, R68, R55, !PT ;
    FMNMX.FTZ R138, R54, R67, !PT ;
    FADD.FTZ R56, R47, -R54 ;
    FADD.FTZ R57, R66, -R54 ;
    FADD.FTZ R58, R53, -R54 ;
    FMNMX.FTZ R70, R69, R46, !PT ;
    IADD3 R60, PT, PT, R70, R138, R56 ;
    IADD3 R60, PT, PT, R60, R57, R58 ;
    EXIT ;
.endentry
";
    let mut env_smla = SM120_BASE.to_vec();
    env_smla.extend_from_slice(&[
        ("CUBIT_SM120_PRESET", "1"),
        ("CUBIT_CONST_ALONE", "1"),
        ("CUBIT_SB_NO_EARLY_ALIAS", "1"),
        ("CUBIT_SHFL_STS_RB_ELIDE", "1"),
        ("CUBIT_LDS_DEBATCH", "1"),
        ("CUBIT_SETTLE_SHFL_MUFU", "1"),
    ]);
    let (_, fz_b1, w_b1, _) = asm_ok(b1_src, &env_smla, "b1_5load");
    let lds_b1: Vec<&Word> = w_b1.iter().filter(|w| w.text.starts_with("LDS ")).collect();
    assert_eq!(lds_b1.len(), 5, "expected 5 LDS loads:\n{fz_b1}");
    for w in &lds_b1 {
        assert!(w.wb.is_some(), "B1 soundness: 0 W- on 5-load LDS: {w:?}\n{fz_b1}");
    }

    // (b) `woa_v3c_mt4` `v5 + DRAM_WAVE_COALESCE=1 + LDS_DEBATCH=1` R3 gains preserved
    //     (all 6 staggered Red2 LDS loads debatch onto 6 distinct SBs while K-loop keeps SB5!).
    let mt4_v5 = "\
.entry cr21_mt4_v5_red2
    .regcount 96
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R44, RZ ;
    MOV R60, 0x4 ;
    MOV R70, RZ ;
L_kloop:
    LDG.E R10, desc[UR8][R2.64] ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R60, RZ, PT ;
    IADD3 R70, PT, PT, R70, R10, RZ ;
    @P0 BRA L_kloop ;
    MOV R61, 0x4 ;
L_red2:
    LDS R20, [R44+0x0000] ;
    LDS R21, [R44+0x0800] ;
    LDS R22, [R44+0x1000] ;
    LDS R23, [R44+0x1800] ;
    LDS R24, [R44+0x2000] ;
    LDS R25, [R44+0x2800] ;
    FADD.FTZ R30, RZ, R20 ;
    FADD.FTZ R30, R30, R30 ;
    FADD.FTZ R31, RZ, R21 ;
    FADD.FTZ R31, R31, R31 ;
    FADD.FTZ R32, RZ, R22 ;
    FADD.FTZ R32, R32, R32 ;
    FADD.FTZ R33, RZ, R23 ;
    FADD.FTZ R33, R33, R33 ;
    FADD.FTZ R34, RZ, R24 ;
    FADD.FTZ R34, R34, R34 ;
    FADD.FTZ R35, RZ, R25 ;
    FADD.FTZ R70, R30, R31 ;
    FADD.FTZ R70, R70, R32 ;
    FADD.FTZ R70, R70, R33 ;
    FADD.FTZ R70, R70, R34 ;
    FADD.FTZ R70, R70, R35 ;
    IADD3 R61, PT, PT, R61, -0x1, RZ ;
    ISETP.NE.AND P1, PT, R61, RZ, PT ;
    @P1 BRA L_red2 ;
    STG.E desc[UR8][R2.64], R70 ;
    EXIT ;
.endentry
";
    let mut env_v5 = SM120_BASE.to_vec();
    env_v5.extend_from_slice(&[
        ("CUBIT_SB_SM120", "v5"),
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_LOAD_TOP", "1"),
        ("CUBIT_DRAM_WAVE_COALESCE", "1"),
        ("CUBIT_LDS_DEBATCH", "1"),
    ]);
    let (_, fz_v5, w_v5, _) = asm_ok(mt4_v5, &env_v5, "mt4_v5_r3");
    let red2_sbs: HashSet<u8> = w_v5
        .iter()
        .filter(|w| w.text.starts_with("LDS "))
        .filter_map(|w| w.wb)
        .collect();
    assert_eq!(
        red2_sbs.len(),
        6,
        "woa_v3c_mt4 v5 R3 must keep all 6 Red2 LDS loads on 6 distinct SBs:\n{fz_v5}"
    );
}

#[test]
fn cr21_war_soundness_rbprobe_zero_broken_war_all_probes() {
    // Regression guards for `war_safe_to_defer()` under `CUBIT_VERIFY_RBPROBE=1`:
    // When an `R-` load (`LDS` or indexed `LDC`) originally relied on its batched `:W` wait
    // ahead of a later address-register overwrite (`MOV R20` / `IADD3 R20`), post-`wait_drained`
    // Phase A & Phase B MUST NOT defer `:W` past the overwriter (which previously created 2-cycle
    // broken WARs across free-SB debatch, 6-SB tail-sharing, and indexed `LDC`!).
    type ProbeCase = (&'static str, &'static [(&'static str, &'static str)], &'static str);
    let cases: &[ProbeCase] = &[
        (
            "war_lds_batch_mov",
            &[("CUBIT_SM120_PRESET", "1"), ("CUBIT_LDS_DEBATCH", "1")],
            "\
.entry a1_lds_batch_war
    .regcount 96
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R20, 0x0 ;
    MOV R60, 0x0 ;
    LDS R50, [R20+0x00] ;
    LDS R51, [R20+0x10] ;
    IADD3 R60, PT, PT, R60, R50, RZ ;
    MOV R20, 0x100 ;
    IADD3 R60, PT, PT, R60, 0x1, RZ ;
    IADD3 R60, PT, PT, R60, 0x2, RZ ;
    IADD3 R60, PT, PT, R60, 0x3, RZ ;
    IADD3 R60, PT, PT, R60, R51, R20 ;
    STG.E desc[UR8][R2.64], R60 ;
    EXIT ;
.endentry
",
        ),
        (
            "war_lds_6sb_tail_share",
            &[
                ("CUBIT_SM120_PRESET", "1"),
                ("CUBIT_LDS_DEBATCH", "1"),
                ("CUBIT_SB_NO_EARLY_ALIAS", "1"),
                ("CUBIT_SHFL_STS_RB_ELIDE", "1"),
            ],
            "\
.entry a3_lds_tail_share_war
    .regcount 96
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    LDC.64 R4, c[0x0][0x388] ;
    LDC.64 R6, c[0x0][0x390] ;
    LDC.64 R8, c[0x0][0x398] ;
    MOV R20, RZ ;
    MOV R21, RZ ;
    MOV R60, RZ ;
    LDG.E R10, desc[UR8][R2.64] ;
    LDG.E R11, desc[UR8][R4.64] ;
    LDG.E R12, desc[UR8][R6.64] ;
    LDG.E R13, desc[UR8][R8.64] ;
    LDS R51, [R21+0x20] ;
    IADD3 R60, PT, PT, R60, 0x1, RZ ;
    LDS R50, [R20+0x00] ;
    LDS R52, [R20+0x10] ;
    IADD3 R60, PT, PT, R60, R50, RZ ;
    MOV R20, 0x100 ;
    IADD3 R60, PT, PT, R60, 0x3, RZ ;
    IADD3 R60, PT, PT, R60, 0x4, RZ ;
    IADD3 R60, PT, PT, R60, 0x5, RZ ;
    IADD3 R60, PT, PT, R60, 0x6, RZ ;
    IADD3 R60, PT, PT, R60, R51, RZ ;
    IADD3 R60, PT, PT, R60, 0x8, RZ ;
    IADD3 R60, PT, PT, R60, R52, R20 ;
    IADD3 R60, PT, PT, R60, R10, R11 ;
    IADD3 R60, PT, PT, R60, R12, R13 ;
    STG.E desc[UR8][R2.64], R60 ;
    EXIT ;
.endentry
",
        ),
        (
            "war_lds_batch_iadd3",
            &[("CUBIT_SM120_PRESET", "1"), ("CUBIT_LDS_DEBATCH", "1")],
            "\
.entry a4_lds_iadd3_war
    .regcount 96
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R20, 0x0 ;
    MOV R40, 0x3f800000 ;
    MOV R60, 0x0 ;
    LDS R50, [R20+0x00] ;
    LDS R51, [R20+0x10] ;
    IADD3 R60, PT, PT, R60, R50, RZ ;
    IADD3 R20, PT, PT, R20, 0x40, RZ ;
    IADD3 R60, PT, PT, R60, 0x1, RZ ;
    IADD3 R60, PT, PT, R60, 0x2, RZ ;
    IADD3 R60, PT, PT, R60, 0x3, RZ ;
    IADD3 R60, PT, PT, R60, R51, R20 ;
    STG.E desc[UR8][R2.64], R60 ;
    EXIT ;
.endentry
",
        ),
        (
            "war_ldc_indexed_batch",
            &[
                ("CUBIT_SM120_PRESET", "1"),
                ("CUBIT_LDS_DEBATCH", "1"),
                ("CUBIT_SHFL_STS_RB_ELIDE", "1"),
                ("CUBIT_SB_NO_EARLY_ALIAS", "1"),
            ],
            "\
.entry a5_ldc_indexed_batch_war
    .regcount 96
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R20, 0x0 ;
    MOV R30, RZ ;
    LDC R10, c[0x0][R20+0x390] ;
    LDC R11, c[0x0][R20+0x394] ;
    IADD3 R30, PT, PT, R30, R10, RZ ;
    MOV R20, 0x40 ;
    IADD3 R30, PT, PT, R30, 0x1, RZ ;
    IADD3 R30, PT, PT, R30, 0x2, RZ ;
    IADD3 R30, PT, PT, R30, 0x3, RZ ;
    IADD3 R30, PT, PT, R30, R11, R20 ;
    STG.E desc[UR8][R2.64], R30 ;
    EXIT ;
.endentry
",
        ),
    ];

    for &(tag, extra, src) in cases {
        let mut env = SM120_BASE.to_vec();
        env.push(("CUBIT_VERIFY_RBPROBE", "1"));
        env.extend_from_slice(extra);
        let (_, fz, _, log) = asm_ok(src, &env, tag);
        assert!(
            log.contains("CUBIT_VERIFY: 0 unprotected RAW, 0 broken WAR,"),
            "[{tag}] classic CUBIT_VERIFY under RBPROBE=1 reported broken WAR:\n{log}\n{fz}"
        );
    }
}

#[test]
fn cr21_pinpoint_a_6sb_tail_share_preserves_rbprobe_and_reused_dest_sb() {
    // End-to-end 6-SB saturated same-pipe tail-sharing when `dest_sb` (`W4`) is reused right AFTER
    // `w_sb` (which previously caused `k..=w_sb.max(real_c)` to falsely reject `W4`!):
    // `LDS R77` must tail-share onto late-waited same-pipe `LDS R85` (lengthening flight by
    // `>= 15 cy`) with `0` RAW / `0` WAR under `CUBIT_VERIFY_RBPROBE=1` and `DEP=[0,0,0,0]`.
    let src = "\
.entry cr21_pa_6sb_reuse_after_wsb
    .regcount 96
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    LDC.64 R4, c[0x0][0x388] ;
    LDC.64 R6, c[0x0][0x390] ;
    LDC.64 R8, c[0x0][0x398] ;
    MOV R20, RZ ;
    MOV R60, RZ ;
    LDG.E R10, desc[UR8][R2.64] ;
    LDG.E R11, desc[UR8][R4.64] ;
    LDG.E R12, desc[UR8][R6.64] ;
    LDG.E R13, desc[UR8][R8.64] ;
    LDS R50, [R20+0x00] ;
    IADD3 R60, PT, PT, R60, 0x1, RZ ;
    LDS R51, [R20+0x20] ;
    IADD3 R60, PT, PT, R60, 0x2, RZ ;
    LDS R52, [R20+0x10] ;
    IADD3 R60, PT, PT, R60, R50, RZ ;
    IADD3 R60, PT, PT, R60, 0x3, RZ ;
    IADD3 R60, PT, PT, R60, 0x4, RZ ;
    IADD3 R60, PT, PT, R60, 0x5, RZ ;
    IADD3 R60, PT, PT, R60, 0x6, RZ ;
    IADD3 R60, PT, PT, R60, 0x7, RZ ;
    IADD3 R60, PT, PT, R60, R51, RZ ;
    MUFU.RCP R53, R51 ;
    IADD3 R60, PT, PT, R60, 0x8, RZ ;
    IADD3 R60, PT, PT, R60, R52, R53 ;
    IADD3 R60, PT, PT, R60, R10, R11 ;
    IADD3 R60, PT, PT, R60, R12, R13 ;
    STG.E desc[UR8][R2.64], R60 ;
    EXIT ;
.endentry
";
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_VERIFY_RBPROBE", "1"),
        ("CUBIT_SM120_PRESET", "1"),
        ("CUBIT_SB_NO_EARLY_ALIAS", "1"),
        ("CUBIT_SHFL_STS_RB_ELIDE", "1"),
        ("CUBIT_LDS_DEBATCH", "1"),
    ]);
    let (_, fz, words, log) = asm_ok(src, &env, "pa_6sb_reuse_after_wsb");
    assert!(
        log.contains("CUBIT_VERIFY: 0 unprotected RAW, 0 broken WAR,"),
        "RBPROBE=1 must stay 0 WAR:\n{log}\n{fz}"
    );
    let i50 = words.iter().position(|w| w.text.starts_with("LDS R50,")).unwrap();
    let i51 = words.iter().position(|w| w.text.starts_with("LDS R51,")).unwrap();
    let i52 = words.iter().position(|w| w.text.starts_with("LDS R52,")).unwrap();
    assert!(
        words[i50].wb.is_some() && words[i51].wb.is_some() && words[i52].wb.is_some(),
        "0 W- on staggered LDS loads:\n{fz}"
    );
    assert_eq!(
        words[i52].wb, words[i51].wb,
        "LDS R52 ({:?}) must tail-share late-waited LDS R51 ({:?}) even when MUFU reuses its SB right after w_sb:\n{fz}",
        words[i52].wb, words[i51].wb
    );
    assert!(
        flight_cycles(&words, i52) >= flight_cycles(&words, i50) + 15,
        "LDS R52 flight ({} cy) must exceed LDS R50 ({} cy) by >= 15 cy:\n{fz}",
        flight_cycles(&words, i52),
        flight_cycles(&words, i50)
    );
}
