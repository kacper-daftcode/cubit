//! SM120 `cr17` Commit 2 (`A115`) opt-in headroom rules (`CR17-R2..R6`) & `SchedConfig` scoping:
//! 1. `CR17-R2`: `DRAM_W` vs `:R` isolation and short-on-long `LDG` separation under `Wide + NEA=1`.
//! 2. `CR17-R3`: `CUBIT_LDS_DEBATCH=1` (`lds_debatch`) staggered-consumer `LDS`/`MUFU` de-batching,
//!    strictly gated on `regcount >= 64` (preserving `regcount <= 63` 100 % byte-identical) with
//!    `DRAM_W`-loop `SB5` protection and tail-sharing fallback.
//! 3. `CR17-R4`: per-wave `wave_id` `SB5` coalescing in `dram_wave_uses()` / `color_sm120_v5()`
//!    and `Wide + SB_DEALIAS=1 + NEA=1 + CUBIT_DRAM_WAVE_COALESCE=1`, preserving staggered-wave rejection.
//! 4. `CR17-R5`: `CUBIT_SETTLE_SHFL_MUFU=1` (`settle_shfl_mufu`) settling non-recycling same-pipe
//!    `SHFL`/`MUFU` `CUBIT_RECYCLE_DRAIN=8` back to `dep_latency_sm120.json` table stalls (`DEP=[0,0,0,0]`).
//! 5. `CR17-R6`: `flag_rule` `:hold4` (`hold_min_stall = 4`, `.reuse`-guarded `S03`) and reset-`c=0`
//!    when `PlainTwoAtTen` is suppressed by `preserve_reuse` (without breaking `IADD.64` lookahead).
//! 6. Thread-safe `SchedConfig` JSON deserialization, fail-closed refusals, and `with_config` isolation.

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
            let rb = f[1].as_bytes()[1];
            let wb = f[2].as_bytes()[1];
            Some(Word {
                rb: if rb == b'-' { None } else { Some(rb - b'0') },
                wb: if wb == b'-' { None } else { Some(wb - b'0') },
                stall: f[4][1..].parse().ok()?,
                text: line[close + 1..].trim().trim_end_matches(';').trim().to_string(),
            })
        })
        .collect()
}

fn try_asm(src: &str, env: &[(&str, &str)], tag: &str) -> (bool, String, Vec<u8>, String, Vec<Word>) {
    let id = SCRATCH.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("cr17_c2_{}_{}_{}", std::process::id(), id, tag));
    std::fs::create_dir_all(&dir).unwrap();
    let src_p = dir.join("in.sass");
    let cub_p = dir.join("out.cubin");
    std::fs::write(&src_p, src).unwrap();

    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", src_p.to_str().unwrap(), "-t", TB120, "-o", cub_p.to_str().unwrap()])
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run cubit asm");
    let log = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    if !o.status.success() {
        let _ = std::fs::remove_dir_all(&dir);
        return (false, log, Vec::new(), String::new(), Vec::new());
    }
    let bytes = std::fs::read(&cub_p).unwrap();
    let od = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["disassemble", "--frozen", cub_p.to_str().unwrap(), "-t", TB120])
        .env_clear()
        .output()
        .expect("run cubit disassemble");
    assert!(od.status.success(), "{tag}: disassemble failed");
    let frozen = String::from_utf8_lossy(&od.stdout).to_string();
    let fz_p = dir.join("out.frozen.sass");
    std::fs::write(&fz_p, &frozen).unwrap();

    let ov = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", fz_p.to_str().unwrap(), "-t", TB120, "-o", "/dev/null"])
        .env_clear()
        .envs([
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_FLOW", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
            ("CUBIT_DEP_TABLE", "sm120"),
        ])
        .output()
        .expect("run cubit reverify");
    let vlog = format!("{}{}", String::from_utf8_lossy(&ov.stdout), String::from_utf8_lossy(&ov.stderr));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(ov.status.success(), "{tag}: reverify failed:\n{vlog}");
    assert!(
        vlog.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,"),
        "{tag}: reverify FLOW broken:\n{vlog}\n{frozen}"
    );
    assert!(
        vlog.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{tag}: reverify DEP broken:\n{vlog}\n{frozen}"
    );
    assert!(!vlog.contains("REUSE FLAG:"), "{tag}: reverify REUSE broken:\n{vlog}\n{frozen}");
    let words = parse_frozen_words(&frozen);
    (true, log, bytes, frozen, words)
}

fn asm_ok(src: &str, env: &[(&str, &str)], tag: &str) -> (Vec<u8>, String, Vec<Word>, String) {
    let (ok, log, bytes, fz, words) = try_asm(src, env, tag);
    assert!(ok, "{tag}: asm failed:\n{log}");
    (bytes, fz, words, log)
}

#[test]
fn cr17_r2_dram_w_vs_rb_and_short_on_long_ldg_antialias() {
    // (a) `DRAM_W` vs `:R` isolation inside a 6-LDG K-loop (`mt2 @247/@249` pattern):
    //     6 simultaneous long-horizon `LDG`s with address registers overwritten shortly after
    //     issue. Under `Wide + NEA=1`, NO `LDG` write barrier may share a scoreboard with an
    //     overlapping `:R` whose overwriter wait drains strictly before the `LDG`'s consumer!
    let mut filler = String::new();
    for k in 0..45 {
        filler.push_str(&format!("    IADD3 R90, PT, PT, R90, 0x{:x}, RZ ;\n", (k % 7) + 1));
    }
    let dram_rb_src = format!(
        "\
.entry cr17_r2_dram_vs_rb
    .regcount 112
    LDCU.64 UR24, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    LDC.64 R4, c[0x0][0x388] ;
    LDC.64 R6, c[0x0][0x390] ;
    LDC.64 R8, c[0x0][0x398] ;
    LDC.64 R10, c[0x0][0x3a0] ;
    LDC.64 R12, c[0x0][0x3a8] ;
    MOV R90, RZ ;
    MOV R92, 0x4 ;
L_kloop:
    LDG.E.64 R20, desc[UR24][R2.64] ;
    LDG.E R24, desc[UR24][R4.64] ;
    LDG.E.64 R26, desc[UR24][R6.64] ;
    LDG.E R30, desc[UR24][R8.64] ;
    LDG.E.64 R32, desc[UR24][R10.64] ;
    LDG.E R36, desc[UR24][R12.64] ;
    IADD.64 R2, R2, 0x40 ;
    IADD.64 R4, R4, 0x40 ;
    IADD.64 R6, R6, 0x40 ;
    IADD.64 R8, R8, 0x40 ;
    IADD.64 R10, R10, 0x40 ;
    IADD.64 R12, R12, 0x40 ;
{filler}    IADD3 R90, PT, PT, R90, R20, R24 ;
    IADD3 R90, PT, PT, R90, R26, R30 ;
    IADD3 R90, PT, PT, R90, R32, R36 ;
    IADD3 R92, PT, PT, R92, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R92, RZ, PT ;
    @P0 BRA L_kloop ;
    STG.E desc[UR24][R2.64], R90 ;
    EXIT ;
.endentry
"
    );
    let mut env_nea = SM120_BASE.to_vec();
    env_nea.extend_from_slice(&[
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_SB_APART", "1"),
        ("CUBIT_LOAD_TOP", "1"),
        ("CUBIT_SB_NO_EARLY_ALIAS", "1"),
    ]);
    let (_, fz_a, words_a, _) = asm_ok(&dram_rb_src, &env_nea, "r2_dram_rb");
    let ldg_wbs: HashSet<u8> = words_a
        .iter()
        .filter(|w| w.text.starts_with("LDG."))
        .filter_map(|w| w.wb)
        .collect();
    let ldg_rbs: HashSet<u8> = words_a
        .iter()
        .filter(|w| w.text.starts_with("LDG."))
        .filter_map(|w| w.rb)
        .collect();
    assert!(!ldg_rbs.is_empty(), "setup: LDG burst must carry :R barriers:\n{fz_a}");
    assert!(
        ldg_wbs.is_disjoint(&ldg_rbs),
        "CR17-R2: DRAM_W write barriers ({ldg_wbs:?}) must NOT alias with overlapping :R ({ldg_rbs:?}):\n{fz_a}"
    );

    // (b) Short-on-Long `LDG` separation (`sparse_mla_dec @57 [span=105] vs @70 [span=2]`):
    //     Long-horizon `LDG.E.CONSTANT R9` (consumed >60 insns later) and `LDG.E.CONSTANT R8`
    //     occupy `W5`/`W4`, followed by a short-horizon `LDG.E.CONSTANT R0` (consumed 2 insns
    //     later by `R2UR UR4, R0`). Under `Wide + NEA=1`, the short `LDG` MUST NOT share the
    //     long `LDG`'s write-barrier scoreboard!
    let mut long_body = String::new();
    for k in 0..64 {
        long_body.push_str(&format!("    IADD3 R50, PT, PT, R50, 0x{:x}, RZ ;\n", (k % 5) + 1));
    }
    let sol_src = format!(
        "\
.entry cr17_r2_short_on_long_ldg
    .regcount 80
    LDCU.64 UR14, c[0x0][0x358] ;
    LDC.64 R6, c[0x0][0x380] ;
    LDC.64 R14, c[0x0][0x388] ;
    LDC.64 R4, c[0x0][0x390] ;
    MOV R50, RZ ;
    LDG.E.CONSTANT R9, desc[UR14][R6.64] ;
    LDG.E.CONSTANT R8, desc[UR14][R14.64] ;
    LDCU UR5, c[0x0][0x3b0] ;
    LDCU UR6, c[0x0][0x3b8] ;
    LDCU UR7, c[0x0][0x3c0] ;
    IADD3 R50, PT, PT, R50, UR5, RZ ;
    LDG.E.CONSTANT R0, desc[UR14][R4.64] ;
    IADD3 R50, PT, PT, R50, UR6, RZ ;
    R2UR UR4, R0 ;
    IADD3 R50, PT, PT, R50, UR7, RZ ;
{long_body}    IADD3 R50, PT, PT, R50, R9, R8 ;
    IADD3 R50, PT, PT, R50, UR4, RZ ;
    STG.E desc[UR14][R6.64], R50 ;
    EXIT ;
.endentry
"
    );
    let (_, fz_b, words_b, _) = asm_ok(&sol_src, &env_nea, "r2_short_on_long");
    let w_long1 = words_b.iter().find(|w| w.text.starts_with("LDG.E.CONSTANT R9")).unwrap().wb.unwrap();
    let w_long2 = words_b.iter().find(|w| w.text.starts_with("LDG.E.CONSTANT R8")).unwrap().wb.unwrap();
    let w_short = words_b.iter().find(|w| w.text.starts_with("LDG.E.CONSTANT R0")).unwrap().wb.unwrap();
    assert!(
        w_short != w_long1 && w_short != w_long2,
        "CR17-R2: short LDG R0 (W{w_short}) must NOT alias onto long-horizon LDG R9 (W{w_long1}) / R8 (W{w_long2}):\n{fz_b}"
    );
}

#[test]
fn cr17_r3_lds_staggered_debatch_and_regcount64_gate() {
    let make_lds_src = |name: &str, rc: u32| -> String {
        format!(
            "\
.entry {name}
    .regcount {rc}
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R20, RZ ;
    MOV R30, RZ ;
    MOV R40, 0x4 ;
L_loop:
    LDG.E R10, desc[UR8][R2.64] ;
    LDS R12, [R20+0x0] ;
    LDS R13, [R20+0x10] ;
    LDS R14, [R20+0x20] ;
    LDS R15, [R20+0x30] ;
    IADD3 R30, PT, PT, R30, 0x1, RZ ;
    IADD3 R30, PT, PT, R30, 0x2, RZ ;
    IADD3 R30, PT, PT, R30, R12, RZ ;
    IADD3 R30, PT, PT, R30, 0x3, RZ ;
    IADD3 R30, PT, PT, R30, 0x4, RZ ;
    IADD3 R30, PT, PT, R30, R13, RZ ;
    IADD3 R30, PT, PT, R30, 0x5, RZ ;
    IADD3 R30, PT, PT, R30, 0x6, RZ ;
    IADD3 R30, PT, PT, R30, R14, RZ ;
    IADD3 R30, PT, PT, R30, 0x7, RZ ;
    IADD3 R30, PT, PT, R30, 0x8, RZ ;
    IADD3 R30, PT, PT, R30, R15, R10 ;
    IADD3 R40, PT, PT, R40, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R40, RZ, PT ;
    @P0 BRA L_loop ;
    STG.E desc[UR8][R2.64], R30 ;
    EXIT ;
.endentry
"
        )
    };
    let mut env_off = SM120_BASE.to_vec();
    env_off.extend_from_slice(&[
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_SB_APART", "1"),
        ("CUBIT_LOAD_TOP", "1"),
    ]);
    let mut env_on = env_off.clone();
    env_on.push(("CUBIT_LDS_DEBATCH", "1"));

    // (a) Critical `regcount <= 63` non-regression gate (`woa_v3c_sk1` protection!):
    let src63 = make_lds_src("cr17_r3_rc63", 63);
    let (b63_off, _, _, _) = asm_ok(&src63, &env_off, "r3_rc63_off");
    let (b63_on, fz63_on, _, _) = asm_ok(&src63, &env_on, "r3_rc63_on");
    assert_eq!(
        b63_off, b63_on,
        "CR17-R3: regcount=63 kernel MUST stay 100% byte-identical under CUBIT_LDS_DEBATCH=1:\n{fz63_on}"
    );

    // (b) `regcount >= 64`: staggered same-line LDS batch un-batches across >= 3 distinct SBs
    //     and NEVER steals SB5 inside a DRAM_W loop!
    let src128 = make_lds_src("cr17_r3_rc128", 128);
    let (_, fz_off, w_off, _) = asm_ok(&src128, &env_off, "r3_rc128_off");
    let (_, fz_on, w_on, _) = asm_ok(&src128, &env_on, "r3_rc128_on");
    let sbs_off: HashSet<u8> = w_off.iter().filter(|w| w.text.starts_with("LDS ")).filter_map(|w| w.wb).collect();
    let sbs_on: HashSet<u8> = w_on.iter().filter(|w| w.text.starts_with("LDS ")).filter_map(|w| w.wb).collect();
    assert_eq!(sbs_off.len(), 1, "setup: baseline batches 4 same-line LDS onto 1 SB:\n{fz_off}");
    assert!(
        sbs_on.len() >= 3,
        "CR17-R3: CUBIT_LDS_DEBATCH=1 on regcount=128 must debatch staggered LDS across >=3 SBs (got {sbs_on:?}):\n{fz_on}"
    );
    assert!(
        !sbs_on.contains(&5),
        "CR17-R3: LDS debatch must keep SB5 clear inside a DRAM_W loop (got {sbs_on:?}):\n{fz_on}"
    );
}

#[test]
fn cr17_r4_multiwave_kloop_sb5_coalesce_v5_and_wide_nea() {
    // Two-wave K-loop (`mt3`/`mt4` pattern): Wave 0 has 4 guarded `@P6 LDG`s (whose conservative
    // CFG `segs` overlap Wave 1!) and Wave 1 has 4 `@P5 LDG`s separated by compute & LDS!
    let two_wave_src = "\
.entry cr17_r4_two_wave_kloop
    .regcount 128
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    LDC.64 R4, c[0x0][0x388] ;
    LDC.64 R6, c[0x0][0x390] ;
    LDC.64 R8, c[0x0][0x398] ;
    MOV R20, RZ ;
    MOV R22, RZ ;
    MOV R24, RZ ;
    MOV R26, RZ ;
    MOV R30, RZ ;
    MOV R32, RZ ;
    MOV R34, RZ ;
    MOV R36, RZ ;
    MOV R50, RZ ;
    MOV R60, 0x8 ;
    ISETP.NE.AND P6, PT, R60, RZ, PT ;
    ISETP.NE.AND P5, PT, R60, RZ, PT ;
L_kloop:
    @P6 LDG.E R20, desc[UR8][R2.64] ;
    @P6 LDG.E.64 R22, desc[UR8][R4.64] ;
    @P6 LDG.E R24, desc[UR8][R6.64] ;
    @P6 LDG.E.64 R26, desc[UR8][R8.64] ;
    LDS R40, [R50+0x0] ;
    LDS R41, [R50+0x10] ;
    IADD3 R50, PT, PT, R50, R40, R41 ;
    IADD3 R50, PT, PT, R50, R20, R22 ;
    IADD3 R50, PT, PT, R50, R24, R26 ;
    IADD3 R50, PT, PT, R50, 0x1, RZ ;
    IADD3 R50, PT, PT, R50, 0x2, RZ ;
    IADD3 R50, PT, PT, R50, 0x3, RZ ;
    IADD3 R50, PT, PT, R50, 0x4, RZ ;
    IADD3 R50, PT, PT, R50, 0x5, RZ ;
    @P5 LDG.E R30, desc[UR8][R2.64+0x40] ;
    @P5 LDG.E.64 R32, desc[UR8][R4.64+0x40] ;
    @P5 LDG.E R34, desc[UR8][R6.64+0x40] ;
    @P5 LDG.E.64 R36, desc[UR8][R8.64+0x40] ;
    LDS R42, [R50+0x20] ;
    LDS R43, [R50+0x30] ;
    IADD3 R50, PT, PT, R50, R42, R43 ;
    IADD3 R50, PT, PT, R50, R30, R32 ;
    IADD3 R50, PT, PT, R50, R34, R36 ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R60, RZ, PT ;
    @P0 BRA L_kloop ;
    STG.E desc[UR8][R2.64], R50 ;
    EXIT ;
.endentry
";
    // (a) `CUBIT_SB_SM120=v5` + `CUBIT_DRAM_WAVE_COALESCE=1`: ALL 8/8 LDGs coalesce onto SB5!
    let mut env_v5 = SM120_BASE.to_vec();
    env_v5.extend_from_slice(&[
        ("CUBIT_SB_SM120", "v5"),
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_LOAD_TOP", "1"),
        ("CUBIT_DRAM_WAVE_COALESCE", "1"),
    ]);
    let (_, fz_v5, w_v5, _) = asm_ok(two_wave_src, &env_v5, "r4_v5");
    let ldg_v5: Vec<Option<u8>> = w_v5
        .iter()
        .filter(|w| w.text.contains("LDG."))
        .map(|w| w.wb)
        .collect();
    assert_eq!(ldg_v5.len(), 8);
    assert!(
        ldg_v5.iter().all(|&b| b == Some(5)),
        "CR17-R4 (v5): BOTH Wave 0 and Wave 1 (8/8 LDGs) must coalesce onto SB5 (got {ldg_v5:?}):\n{fz_v5}"
    );

    // (b) `Wide + SB_DEALIAS=1 + NEA=1 + CUBIT_DRAM_WAVE_COALESCE=1`: ALL 8/8 LDGs coalesce onto SB5
    //     and loop `LDS` stays off `SB5`!
    let mut env_wide = SM120_BASE.to_vec();
    env_wide.extend_from_slice(&[
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_APART", "1"),
        ("CUBIT_LOAD_TOP", "1"),
        ("CUBIT_SB_DEALIAS", "1"),
        ("CUBIT_SB_NO_EARLY_ALIAS", "1"),
        ("CUBIT_DRAM_WAVE_COALESCE", "1"),
    ]);
    let (_, fz_w, w_w, _) = asm_ok(two_wave_src, &env_wide, "r4_wide_da_nea");
    let ldg_w: Vec<Option<u8>> = w_w
        .iter()
        .filter(|w| w.text.contains("LDG."))
        .map(|w| w.wb)
        .collect();
    let lds_w: Vec<Option<u8>> = w_w
        .iter()
        .filter(|w| w.text.starts_with("LDS "))
        .map(|w| w.wb)
        .collect();
    assert!(
        ldg_w.iter().all(|&b| b == Some(5)),
        "CR17-R4 (Wide+DA+NEA): ALL 8/8 LDGs must coalesce onto SB5 (got {ldg_w:?}):\n{fz_w}"
    );
    assert!(
        lds_w.iter().all(|&b| b != Some(5)),
        "CR17-R4 (Wide+DA+NEA): loop LDS must stay off SB5 (got {lds_w:?}):\n{fz_w}"
    );
}

#[test]
fn cr17_r5_settle_recycle_drains_shfl_and_mufu() {
    // 8 back-to-back `MUFU.RCP` + 8 `SHFL.IDX` saturating the 6 scoreboards so the first pass
    // writes `CUBIT_RECYCLE_DRAIN=8` (`S08`), and the final allocation shares one scoreboard
    // among same-pipe `MUFU` / `SHFL` without recycling waits.
    let src = "\
.entry cr17_r5_shfl_mufu_drain
    .regcount 96
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R10, 0x3f800000 ;
    MOV R11, 0x40000000 ;
    MOV R12, 0x40400000 ;
    MOV R13, 0x40800000 ;
    MOV R14, 0x40a00000 ;
    MOV R15, 0x40c00000 ;
    MOV R16, 0x40e00000 ;
    MOV R17, 0x41000000 ;
    MUFU.RCP R20, R10 ;
    MUFU.RCP R21, R11 ;
    MUFU.RCP R22, R12 ;
    MUFU.RCP R23, R13 ;
    MUFU.RCP R24, R14 ;
    MUFU.RCP R25, R15 ;
    MUFU.RCP R26, R16 ;
    MUFU.RCP R27, R17 ;
    FADD R30, R20, R21 ;
    FADD R31, R22, R23 ;
    FADD R32, R24, R25 ;
    FADD R33, R26, R27 ;
    SHFL.IDX PT, R40, R30, 0x1, 0x1f ;
    SHFL.IDX PT, R41, R31, 0x1, 0x1f ;
    SHFL.IDX PT, R42, R32, 0x1, 0x1f ;
    SHFL.IDX PT, R43, R33, 0x1, 0x1f ;
    SHFL.IDX PT, R44, R30, 0x2, 0x1f ;
    SHFL.IDX PT, R45, R31, 0x2, 0x1f ;
    SHFL.IDX PT, R46, R32, 0x2, 0x1f ;
    SHFL.IDX PT, R47, R33, 0x2, 0x1f ;
    FADD R50, R40, R41 ;
    FADD R51, R42, R43 ;
    FADD R52, R44, R45 ;
    FADD R53, R46, R47 ;
    FADD R50, R50, R51 ;
    FADD R52, R52, R53 ;
    FADD R50, R50, R52 ;
    STG.E desc[UR8][R2.64], R50 ;
    EXIT ;
.endentry
";
    let mut env_off = SM120_BASE.to_vec();
    env_off.extend_from_slice(&[("CUBIT_SM120_PRESET", "1")]);
    let mut env_on = env_off.clone();
    env_on.push(("CUBIT_SETTLE_SHFL_MUFU", "1"));

    let (_, fz_off, w_off, _) = asm_ok(src, &env_off, "r5_off");
    let (_, fz_on, w_on, _) = asm_ok(src, &env_on, "r5_on");

    let s08_off = w_off
        .iter()
        .filter(|w| (w.text.starts_with("MUFU.") || w.text.starts_with("SHFL.")) && w.stall >= 8)
        .count();
    let s08_on = w_on
        .iter()
        .filter(|w| (w.text.starts_with("MUFU.") || w.text.starts_with("SHFL.")) && w.stall >= 8)
        .count();
    let sum_off: u32 = w_off.iter().map(|w| w.stall as u32).sum();
    let sum_on: u32 = w_on.iter().map(|w| w.stall as u32).sum();
    assert!(s08_off > 0, "setup: baseline must leave unsettled S08 on MUFU/SHFL:\n{fz_off}");
    assert!(
        s08_on < s08_off && sum_on < sum_off,
        "CR17-R5: CUBIT_SETTLE_SHFL_MUFU=1 must settle shared same-pipe SHFL/MUFU S08 ({s08_off}->{s08_on}, st {sum_off}->{sum_on}):\n{fz_on}"
    );
}

#[test]
fn cr17_r6_flag_rule_hold4_and_reset_c_on_reuse() {
    let mk = |s: &str, addr: u32, st: u8| {
        let mut i = cubit::parse_sass(s, addr).unwrap();
        i.hand_sched = false;
        i.ctrl.stall = st;
        i.ctrl.yield_flag = true;
        i
    };
    let labels = HashSet::new();

    // (a) `parse_request` supports `:hold4` cleanly (`auto:hold4`, `1:keep_reuse:hold4`, `1:hold4`)
    //     while leaving default `auto` / `1:keep_reuse` at `hold_min_stall == 3`.
    let r_auto = cubit::flag_rule::parse_request("auto").unwrap().unwrap();
    assert_eq!(r_auto.hold_min_stall, 3);
    let r_auto_h4 = cubit::flag_rule::parse_request("auto:hold4").unwrap().unwrap();
    assert_eq!(r_auto_h4.hold_min_stall, 4);
    assert_eq!(r_auto_h4.min_regcount, 64);
    assert!(r_auto_h4.preserve_reuse);
    let r_kr_h4 = cubit::flag_rule::parse_request("1:keep_reuse:hold4").unwrap().unwrap();
    assert_eq!(r_kr_h4.hold_min_stall, 4);
    assert_eq!(r_kr_h4.min_regcount, 0);
    assert!(r_kr_h4.preserve_reuse);

    // (b) `PlainHold` threshold: `hold_min_stall=4` keeps `Y=1` on plain S03 while clearing S04+;
    //     default `hold_min_stall=3` clears plain S03, EXCEPT when `preserve_reuse && has_reuse`!
    let seq_hold = vec![
        mk("IADD3 R4, PT, PT, R2, 0x1, RZ", 0x00, 3),            // plain S03
        mk("SHF.R.U32.HI R5, RZ, 0x1, R2.reuse", 0x10, 3),       // S03 with .reuse
        mk("IADD3 R6, PT, PT, R4, 0x2, RZ", 0x20, 4),            // plain S04
    ];
    let dec_h3 = cubit::flag_rule::evaluate_with_options(
        &seq_hold,
        &labels,
        cubit::flag_rule::Options::new(cubit::flag_rule::StripKinds::ALL).with_preserve_reuse(true),
    );
    assert!(!dec_h3[0].yield_flag, "default hold_min_stall=3 clears plain S03");
    assert!(dec_h3[1].yield_flag, "CR17-R6: preserve_reuse must protect S03 .reuse from PlainHold");
    assert!(!dec_h3[2].yield_flag, "S04 cleared");

    let dec_h4 = cubit::flag_rule::evaluate_with_options(
        &seq_hold,
        &labels,
        cubit::flag_rule::Options::new(cubit::flag_rule::StripKinds::ALL)
            .with_preserve_reuse(true)
            .with_hold_min_stall(4),
    );
    assert!(dec_h4[0].yield_flag, "CR17-R6: hold_min_stall=4 keeps Y=1 on plain S03");
    assert!(dec_h4[1].yield_flag, "CR17-R6: hold_min_stall=4 keeps Y=1 on S03 .reuse");
    assert!(!dec_h4[2].yield_flag, "CR17-R6: hold_min_stall=4 still clears S04");

    // (c) `CR17-R6b`: Reset `c = 0` when `PlainTwoAtTen` is suppressed solely by `preserve_reuse`!
    //     5 x S02 -> c == 10 at index 5 (`MOV R10, R2.reuse` at S02); index 6 is plain `MOV R11, R3`
    //     at S02 (NOT `IADD.64`). Index 5 keeps `Y=1` + `.reuse` AND resets `c = 0` so index 6 ALSO
    //     keeps `Y=1` (no spillover `PlainTwoAtTen` onto index 6!).
    let seq_reset = vec![
        mk("MOV R4, R1", 0x00, 2),
        mk("MOV R5, R1", 0x10, 2),
        mk("MOV R6, R1", 0x20, 2),
        mk("MOV R7, R1", 0x30, 2),
        mk("MOV R8, R1", 0x40, 2),          // after this: c == 10
        mk("MOV R10, R2.reuse", 0x50, 2),   // c==10 suppressed by preserve_reuse -> Y=1 AND c resets to 0!
        mk("MOV R11, R3", 0x60, 2),         // c==0 -> MUST keep Y=1 (no spillover)!
    ];
    let opts_kr = cubit::flag_rule::Options::new(cubit::flag_rule::StripKinds::ALL)
        .with_preserve_reuse(true)
        .with_iadd64_lookahead(true);
    let dec_r = cubit::flag_rule::evaluate_with_options(&seq_reset, &labels, opts_kr);
    assert!(dec_r[5].yield_flag, "index 5 .reuse S02 must keep Y=1");
    assert!(
        dec_r[6].yield_flag,
        "CR17-R6b: suppressing PlainTwoAtTen on .reuse word must reset c=0 so index 6 keeps Y=1 (got {:?})",
        dec_r[6]
    );
    let mut seq_apply = seq_reset.clone();
    cubit::flag_rule::apply_with_options(&mut seq_apply, &labels, opts_kr);
    assert!(seq_apply[5].ctrl.yield_flag && cubit::flag_rule::has_reuse(&seq_apply[5]));
    assert!(seq_apply[6].ctrl.yield_flag, "apply_with_options must match evaluate_with_options (no spillover)");

    // (d) `defer_to_next_iadd64` MUST STILL keep `c >= 10` so `IADD.64` at index 6 fires!
    let seq_iadd = vec![
        mk("MOV R4, R1", 0x00, 2),
        mk("MOV R5, R1", 0x10, 2),
        mk("MOV R6, R1", 0x20, 2),
        mk("MOV R7, R1", 0x30, 2),
        mk("MOV R8, R1", 0x40, 2),
        mk("MOV R10, R2", 0x50, 2),         // deferred to next IADD.64 (NOT suppressed by .reuse)
        mk("IADD.64 R12, R12, 0x10", 0x60, 2),
    ];
    let dec_i = cubit::flag_rule::evaluate_with_options(&seq_iadd, &labels, opts_kr);
    assert!(dec_i[5].yield_flag && !dec_i[6].yield_flag, "IADD.64 lookahead must still fire on index 6");
}

#[test]
fn cr17_sched_config_json_and_thread_local_scoping() {
    use cubit::sched_config::{with_config, SchedConfig};
    use serde_json::json;

    let v = json!({
        "sync_classes": true,
        "wait_policy": true,
        "lds_debatch": true,
        "settle_shfl_mufu": true,
        "dram_wave_coalesce": true,
        "sb_no_early_alias": "1",
        "flag_rule": "auto:hold4"
    });
    let cfg = SchedConfig::from_json_value(&v).unwrap();
    assert_eq!(cfg.lds_debatch, Some(true));
    assert_eq!(cfg.settle_shfl_mufu, Some(true));
    assert_eq!(cfg.flag_rule.as_deref(), Some("auto:hold4"));

    with_config(&cfg, || {
        assert_eq!(cubit::sb_dealias::lds_debatch_request(), Ok(true));
        assert_eq!(cubit::scheduling_pass::settle_shfl_mufu_request(), Ok(true));
        let fr = cubit::flag_rule::request_opts().unwrap().unwrap();
        assert_eq!(fr.hold_min_stall, 4);
        assert_eq!(fr.min_regcount, 64);
        assert!(fr.preserve_reuse);
    });

    let cfg_off = SchedConfig::default();
    with_config(&cfg_off, || {
        assert_eq!(cubit::sb_dealias::lds_debatch_request(), Ok(false));
        assert_eq!(cubit::scheduling_pass::settle_shfl_mufu_request(), Ok(false));
    });

    // Fail-closed refusals on misspelt env values.
    let tiny = ".entry t\n    .regcount 32\n    EXIT ;\n.endentry\n";
    for (k, val) in [
        ("CUBIT_LDS_DEBATCH", "bogus"),
        ("CUBIT_SETTLE_SHFL_MUFU", "bogus"),
        ("CUBIT_FLAG_RULE", "1:bogus"),
    ] {
        let mut bad = SM120_BASE.to_vec();
        bad.push((k, val));
        let (ok, log, _, _, _) = try_asm(tiny, &bad, "bad_env");
        assert!(!ok, "{k}={val} must be refused:\n{log}");
        assert!(log.contains(k), "refusal must name {k}:\n{log}");
    }
}

#[test]
fn cr17_r3_lds_debatch_transitive_leader_never_drops_w_minus() {
    // SM120 B1 (`sparse_mla_dec @2029..@2033` 5-load staggered `LDS` chain):
    // 5 consecutive same-line plain `LDS` loads whose earliest consumers sit at
    // `[+0, +1, +2, +3, +8]` instructions behind the chain. Non-transitive `lds_lead` pointed
    // `lds_lead[LDS R68]` to non-leader `LDS R66`, dropping `LDS R68` to `W-` with NO wait
    // before `FMNMX.FTZ R46, R68, R55, !PT`! Every `LDS` MUST get a real `wb < 6`!
    let src = "\
.entry b1_5load_staggered_lds_chain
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
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_SM120_PRESET", "1"),
        ("CUBIT_CONST_ALONE", "1"),
        ("CUBIT_SB_NO_EARLY_ALIAS", "1"),
        ("CUBIT_SHFL_STS_RB_ELIDE", "1"),
        ("CUBIT_LDS_DEBATCH", "1"),
    ]);
    let (_bytes, fz, words, _log) = asm_ok(src, &env, "b1_5load_lds");
    let lds_words: Vec<&Word> = words.iter().filter(|w| w.text.starts_with("LDS ")).collect();
    assert_eq!(lds_words.len(), 5, "expected 5 LDS instructions:\n{fz}");
    for w in &lds_words {
        assert!(
            w.wb.is_some(),
            "SM120 B1: LDS must NEVER be dropped to W- by non-transitive lds_lead: {w:?}\n{fz}"
        );
    }
}

#[test]
fn cr17_r3_tail_mate_rejects_intervening_branch_raw() {
    // CR17-R3 `tail_mate` straight-line guard: conditional branch `@P0 BRA L_far` between `v`'s
    // `LDS R10` and `u`'s `LDS R11` under 6-SB saturation + `CUBIT_LDS_DEBATCH=1`.
    // `tail_mate` MUST NOT join across an intervening branch (which dropped `R10`'s wait on the
    // taken branch -> `FLOW=[1,0,1]` unprotected RAW!).
    let mut pad = String::new();
    for k in 0..16 {
        pad.push_str(&format!("    IADD3 R30, PT, PT, R30, 0x{:x}, RZ ;\n", (k % 7) + 1));
    }
    let src = format!(
        "\
.entry p4c_tail_mate_exact_trap
    .regcount 96
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    LDC.64 R4, c[0x0][0x388] ;
    MOV R20, RZ ;
    MOV R30, RZ ;
    MOV R31, RZ ;
    ISETP.NE.AND P0, PT, R2, RZ, PT ;
    LDG.E R40, desc[UR8][R2.64] ;
    LDC R44, c[0x0][0x3a0] ;
    LDCU UR12, c[0x0][0x3a8] ;
    MUFU.RCP R46, R2 ;
    SHFL.IDX PT, R48, R2, 0x1, 0x1f ;
    LDS R10, [R20] ;
    @P0 BRA L_far ;
    LDS R11, [R20+0x100] ;
    IADD3 R30, PT, PT, R30, R11, RZ ;
{pad}    IADD3 R30, PT, PT, R30, R40, R44 ;
    IADD3 R30, PT, PT, R30, UR12, R46 ;
    IADD3 R30, PT, PT, R30, R48, RZ ;
L_far:
    IADD3 R31, PT, PT, R31, R10, R30 ;
    STG.E desc[UR8][R2.64], R31 ;
    EXIT ;
.endentry
"
    );
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_SB_APART", "1"),
        ("CUBIT_LOAD_TOP", "1"),
        ("CUBIT_LDS_DEBATCH", "1"),
    ]);
    // `asm_ok` asserts BOTH `CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,` and `DEP=[0,0,0,0]`.
    let (_bytes, _fz, _words, log) = asm_ok(&src, &env, "f1_tail_mate_trap");
    assert!(
        log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,"),
        "CR17-R3 tail_mate across branch must have 0 unprotected RAW:\n{log}"
    );
}

#[test]
fn cr17_r4_wide_nea_and_dealias_respect_pinned_sb5() {
    // CR17-R4 `Wide+NEA` pinned-SB5 guard: pinned `hand_sched [W5] LDCU.64 UR20` overlapping a
    // 4-LDG K-loop wave under `Wide + NEA + CUBIT_DRAM_WAVE_COALESCE=1`.
    // Wide+NEA MUST NOT pre-assign those 4 LDGs onto SB5 (mixing U-pipe + V-pipe on pinned W5
    // -> `FLOW=[0,0,4]` recycle-stale!).
    let mut filler = String::new();
    for k in 0..32 {
        filler.push_str(&format!("    IADD3 R50, PT, PT, R50, 0x{:x}, RZ ;\n", (k % 7) + 1));
    }
    let src = format!(
        "\
.entry f2_wide_nea_pinned_sb5
    .regcount 96
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    LDC.64 R4, c[0x0][0x388] ;
    LDC.64 R6, c[0x0][0x390] ;
    LDC.64 R8, c[0x0][0x398] ;
    MOV R50, RZ ;
    MOV R60, 0x4 ;
    [B------:R-:W5:Y:S02] LDCU.64 UR20, c[0x0][0x3c0] ;
L_kloop:
    LDG.E R20, desc[UR8][R2.64] ;
    LDG.E.64 R22, desc[UR8][R4.64] ;
    LDG.E R24, desc[UR8][R6.64] ;
    LDG.E.64 R26, desc[UR8][R8.64] ;
{filler}    IADD3 R50, PT, PT, R50, R20, R22 ;
    IADD3 R50, PT, PT, R50, R24, R26 ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R60, RZ, PT ;
    @P0 BRA L_kloop ;
    [B-----5:R-:W-:-:S05] IADD3 R50, PT, PT, R50, UR20, RZ ;
    STG.E desc[UR8][R2.64], R50 ;
    EXIT ;
.endentry
"
    );
    let mut env = SM120_BASE.to_vec();
    env.extend_from_slice(&[
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_SB_APART", "1"),
        ("CUBIT_LOAD_TOP", "1"),
        ("CUBIT_SB_DEALIAS", "1"),
        ("CUBIT_SB_NO_EARLY_ALIAS", "1"),
        ("CUBIT_DRAM_WAVE_COALESCE", "1"),
    ]);
    let (_bytes, fz, words, log) = asm_ok(&src, &env, "f2_wide_pinned_sb5");
    let ldg_wbs: Vec<Option<u8>> = words
        .iter()
        .filter(|w| w.text.starts_with("LDG."))
        .map(|w| w.wb)
        .collect();
    assert_eq!(ldg_wbs.len(), 4, "expected 4 LDGs:\n{fz}");
    assert!(
        ldg_wbs.iter().all(|&wb| wb != Some(5)),
        "CR17-R4 Wide+NEA must skip SB5 pre-assign when pinned [W5] LDCU overlaps: {ldg_wbs:?}\n{fz}"
    );
    assert!(
        log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR, 0 recycle-stale"),
        "CR17-R4 Wide+NEA pinned SB5 must produce FLOW=[0,0,0] (not [0,0,4]):\n{log}\n{fz}"
    );
}

#[test]
fn cr17_r3_lds_debatch_post_sched2_gap_and_v5_wiring() {
    // (a) Pre-SCHED2 `est_gap`: 2 consecutive same-line `LDS` loads whose consumers are 2 insns
    //     apart (`FADD R50, R44, R44` -> dependent `FADD R51, R50, R50` -> `FADD R52, R45, R51`).
    //     Pre-SCHED2 stalls are all `1` (`1 + 1 = 2 < 3`), whereas post-SCHED2 `FADD -> FADD`
    //     is `4 + 1 = 5 cy >= 3`! Under `CUBIT_LDS_DEBATCH=1`, MUST debatch onto 2 distinct SBs!
    let gap_src = "\
.entry g1_post_sched2_est_gap
    .regcount 96
    MOV R48, RZ ;
    LDS R44, [R48+0x00] ;
    LDS R45, [R48+0x10] ;
    FADD.FTZ R50, R44, R44 ;
    FADD.FTZ R51, R50, R50 ;
    FADD.FTZ R52, R45, R51 ;
    IADD3 R60, PT, PT, R52, R51, RZ ;
    EXIT ;
.endentry
";
    let mut env_gap = SM120_BASE.to_vec();
    env_gap.extend_from_slice(&[
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_SB_KIND", "wide"),
        ("CUBIT_SB_APART", "1"),
        ("CUBIT_LOAD_TOP", "1"),
        ("CUBIT_LDS_DEBATCH", "1"),
    ]);
    let (_b_gap, fz_gap, w_gap, _l_gap) = asm_ok(gap_src, &env_gap, "g1_est_gap");
    let gap_wbs: Vec<u8> = w_gap
        .iter()
        .filter(|w| w.text.starts_with("LDS "))
        .filter_map(|w| w.wb)
        .collect();
    assert_eq!(gap_wbs.len(), 2, "expected 2 LDS loads:\n{fz_gap}");
    assert_ne!(
        gap_wbs[0], gap_wbs[1],
        "SM120 G1: post-SCHED2 gap (5 cy >= 3) must debatch the 2 LDS loads onto distinct SBs: {gap_wbs:?}\n{fz_gap}"
    );

    // (b) `v5` `CR17-R3` wiring (`mt4 v5_wave_frauto_r4_r3` pattern): kernel with a K-loop `LDG`
    //     followed by a separate non-`DRAM_W` reduction loop (`Red2`) containing 6 overlapping
    //     non-batched `LDS` loads (`+0x000..+0x2800`) with staggered consumers.
    //     Under `CUBIT_SB_SM120=v5` WITHOUT `CUBIT_LDS_DEBATCH=1`, `has_loop_dram` locks SB5 off
    //     `SmemW` so the 6th `LDS` aliases an early-waited SB; WITH `CUBIT_LDS_DEBATCH=1`, `CR17-R3`
    //     MUST debatch the non-`DRAM_W` reduction loop onto the free 6th SB (`SB5`)!
    let v5_src = "\
.entry g1_v5_cr17_r3_red2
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
    let mut env_v5_off = SM120_BASE.to_vec();
    env_v5_off.extend_from_slice(&[
        ("CUBIT_SB_SM120", "v5"),
        ("CUBIT_WAIT_DRAINED", "paths"),
        ("CUBIT_LOAD_TOP", "1"),
        ("CUBIT_DRAM_WAVE_COALESCE", "1"),
    ]);
    let mut env_v5_on = env_v5_off.clone();
    env_v5_on.push(("CUBIT_LDS_DEBATCH", "1"));
    let (b_off, _fz_off, _w_off, _) = asm_ok(v5_src, &env_v5_off, "g1_v5_nor3");
    let (b_on, fz_on, w_on, _) = asm_ok(v5_src, &env_v5_on, "g1_v5_r3");
    let distinct_on: HashSet<u8> = w_on
        .iter()
        .filter(|w| w.text.starts_with("LDS "))
        .filter_map(|w| w.wb)
        .collect();
    assert!(
        b_on != b_off && distinct_on.len() == 6,
        "SM120 G1: v5 + CUBIT_LDS_DEBATCH=1 must debatch Red2 across all 6 SBs (got {} distinct SBs, eq_nor3={}):\n{fz_on}",
        distinct_on.len(),
        b_on == b_off
    );
}
