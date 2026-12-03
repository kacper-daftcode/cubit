//! `LDGSTS` trailing predicate latency on sm_120 (`tables/dep_latency_sm120.json`, `src/dep_stall.rs`):
//! the trailing predicate operand of `LDGSTS ..., Pn` is read at the guard stage (13 issue cycles),
//! not at the ALU predicate-operand stage (`defaults.pred_operand` = 6).
//!
//! Silicon (2026-12-03, three columns: a Server Edition card, a Workstation Edition card alone,
//! and that card at its 400-W limit; six occupancies, 40 launches per kernel, with `LDGDEPBAR`
//! + `DEPBAR.LE SB0, 0x0`):
//! - `LOP3.LUT P2, ... -> LDGSTS ..., P2`: floor 13 | 13 | 13 (100.00% not-good at 1..12,
//!   100.00% good at 13..30; stale control 100.00% not-good).
//! - `ISETP P2, ... -> LDGSTS ..., P2`: floor 13 | 13 | 13 (>= 99.22% not-good at 1..12,
//!   100.00% good at 13..30; stale control 100.00% not-good).
//!
//! Previously `tables/dep_latency_sm120.json` carried no `(producer, LDGSTS, p)` cells and
//! `dep_stall` priced `role == "p"` with `defaults.pred_operand` (6), scheduling `ISETP`/`LOP3`/
//! `PLOP3` -> `LDGSTS ..., P` 7 cycles below silicon law and reporting zero `DEP_VERIFY` findings
//! at distances 6..12. Both measured pairs now stand as silicon-annotated cells at `L = 13`, and
//! any defaulted `(producer, LDGSTS, p)` takes `defaults.guard` (13). Non-`LDGSTS` predicate
//! operands and the default path without `CUBIT_SCHED2_LAT` stay unchanged.

use serde_json::Value;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const ISA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");
const DEP_TABLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/dep_latency_sm120.json");
const TABLE_RECIPE: &[(&str, &str)] = &[
    ("CUBIT_SCHED2", "1"),
    ("CUBIT_SCHED2_LAT", "sm120"),
    ("CUBIT_MMA_PTXAS", "1"),
    ("CUBIT_DEP_VERIFY", "1"),
];
const SYNC_LOWER_RECIPE: &[(&str, &str)] = &[
    ("CUBIT_SYNC_CLASSES", "1"),
    ("CUBIT_SCHED2", "1"),
    ("CUBIT_SCHED2_LAT", "sm120"),
    ("CUBIT_MMA_PTXAS", "1"),
    ("CUBIT_SCHED2_MEMSTALL", "table"),
    ("CUBIT_SCHED2_LOWER", "1"),
    ("CUBIT_DEP_VERIFY", "1"),
];
const CLEAN: &str = "DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default";

fn scratch(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ldgsts_pred_{}_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst),
        tag
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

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

fn words(frozen: &str) -> Vec<(u32, String)> {
    frozen
        .lines()
        .filter_map(|l| {
            let t = l.trim_start();
            let open = t.find("[B")?;
            let close = open + t[open..].find(']')?;
            let f: Vec<&str> = t[open + 1..close].split(':').collect();
            (f.len() == 5 && f[4].starts_with('S')).then(|| {
                (
                    f[4][1..].parse().unwrap(),
                    t[close + 1..].trim().trim_end_matches(';').trim().to_string(),
                )
            })
        })
        .collect()
}

fn build(tag: &str, text: &str, env: &[(&str, &str)]) -> (Vec<(u32, String)>, String) {
    let dir = scratch(tag);
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(&src, text).unwrap();
    let (ok, log) = cubit(
        &["asm", "-t", ISA, src.to_str().unwrap(), "-o", out.to_str().unwrap()],
        env,
    );
    assert!(ok, "asm {tag} {env:?} failed:\n{log}\n{text}");
    let (ok, frozen) = cubit(&["disassemble", "-t", ISA, "--frozen", out.to_str().unwrap()], &[]);
    assert!(ok, "disassemble {tag} failed:\n{frozen}");
    let _ = std::fs::remove_dir_all(&dir);
    (words(&frozen), log)
}

fn dist(w: &[(u32, String)], from: &str, to: &str) -> u32 {
    let a = w
        .iter()
        .position(|x| x.1.starts_with(from))
        .unwrap_or_else(|| panic!("no `{from}` in {w:?}"));
    let b = a
        + w[a..]
            .iter()
            .position(|x| x.1.starts_with(to))
            .unwrap_or_else(|| panic!("no `{to}` behind `{from}` in {w:?}"));
    w[a..b].iter().map(|x| x.0).sum()
}

const KERNEL_ALL_THREE: &str = "\
.entry ldgsts_pred_lat
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R6, c[0x0][0x380] ;
    LDC R4, c[0x0][0x388] ;
    MOV R12, RZ ;
    ISETP.NE.AND P2, PT, R4, RZ, PT ;
    LDGSTS.E.BYPASS.128 [R12], desc[UR8][R6.64], P2 ;
    LOP3.LUT P3, RZ, R4, 0x8, RZ, 0xc0, !PT ;
    LDGSTS.E.BYPASS.128 [R12+0x80], desc[UR8][R6.64], P3 ;
    PLOP3.LUT P4, PT, P2, P3, PT, 0x80, 0x8 ;
    LDGSTS.E.BYPASS.128 [R12+0x100], desc[UR8][R6.64], P4 ;
    LDGDEPBAR ;
    DEPBAR.LE SB0, 0x0 ;
    EXIT ;
.endentry
";

/// Every predicate producer (`ISETP`, `LOP3.LUT Pd`, and defaulted `PLOP3.LUT`) feeding `LDGSTS`'s
/// trailing predicate operand must stand at least 13 issue cycles ahead of the `LDGSTS`.
#[test]
fn isetp_lop3_and_plop3_to_ldgsts_trailing_predicate_need_13_cycles() {
    let (w, log) = build("sync_lower", KERNEL_ALL_THREE, SYNC_LOWER_RECIPE);
    assert!(log.contains(CLEAN), "{log}");
    assert_eq!(
        dist(&w, "ISETP.NE.AND P2", "LDGSTS.E.BYPASS.128 [R12],"),
        13,
        "ISETP -> LDGSTS trailing P2 must be 13 cycles:\n{w:?}"
    );
    assert_eq!(
        dist(&w, "LOP3.LUT P3", "LDGSTS.E.BYPASS.128 [R12+0x80],"),
        13,
        "LOP3.LUT P3 -> LDGSTS trailing P3 must be 13 cycles:\n{w:?}"
    );
    assert_eq!(
        dist(&w, "PLOP3.LUT P4", "LDGSTS.E.BYPASS.128 [R12+0x100],"),
        13,
        "PLOP3.LUT P4 -> LDGSTS trailing P4 must take guard default 13 cycles:\n{w:?}"
    );

    // Without CUBIT_SYNC_CLASSES=1, ISETP and PLOP3 are still visible to dep_stall and must hold 13.
    let (w_plain, log_plain) = build("plain_lat", KERNEL_ALL_THREE, TABLE_RECIPE);
    assert!(
        dist(&w_plain, "ISETP.NE.AND P2", "LDGSTS.E.BYPASS.128 [R12],") >= 13,
        "plain table path: ISETP -> LDGSTS P2 must be >= 13:\n{w_plain:?}\n{log_plain}"
    );
    assert!(
        dist(&w_plain, "PLOP3.LUT P4", "LDGSTS.E.BYPASS.128 [R12+0x100],") >= 13,
        "plain table path: PLOP3 -> LDGSTS P4 must be >= 13:\n{w_plain:?}\n{log_plain}"
    );
}

fn frozen_pair(prod: &str, pred: &str, stall: u32) -> String {
    format!(
        "\
.entry ldgsts_pred_verify
    .reg R0-R31
    .regcount 32
    .param u64 p0 offset=0x0
    [B------:R-:W0:Y:S04] LDCU.64 UR8, c[0x0][0x358] ;
    [B------:R-:W1:Y:S08] LDC.64 R6, c[0x0][0x380] ;
    [B------:R-:W2:Y:S04] LDC R4, c[0x0][0x388] ;
    [B012---:R-:W-:Y:S06] MOV R12, RZ ;
    [B------:R-:W-:-:S{stall:02}] {prod} ;
    [B------:R0:W-:Y:S02] LDGSTS.E.BYPASS.128 [R12], desc[UR8][R6.64], {pred} ;
    [B0-----:R-:W-:Y:S01] LDGDEPBAR ;
    [B------:R-:W-:Y:S01] DEPBAR.LE SB0, 0x0 ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
"
    )
}

/// `CUBIT_DEP_VERIFY=1` must flag `ISETP`, `LOP3.LUT Pd`, and `PLOP3.LUT` -> `LDGSTS ..., Pn` at
/// distance 12 (the silicon cliff) and clear at distance 13 — including on an older table file
/// without the explicit `LDGSTS` predicate cells.
#[test]
fn dep_verify_catches_ldgsts_trailing_predicate_below_13_and_clears_13() {
    let env_sync = &[("CUBIT_SYNC_CLASSES", "1"), ("CUBIT_DEP_VERIFY", "1")];
    // 1. ISETP -> LDGSTS p: cell at 13
    let (_, log12) = build("isetp_12", &frozen_pair("ISETP.NE.AND P2, PT, R4, RZ, PT", "P2", 12), env_sync);
    assert!(
        log12.contains("DEP_VERIFY 1 below a table cell") && log12.contains("distance 12 < 13"),
        "ISETP -> LDGSTS P2 at S12 must fail cell check:\n{log12}"
    );
    let (_, log13) = build("isetp_13", &frozen_pair("ISETP.NE.AND P2, PT, R4, RZ, PT", "P2", 13), env_sync);
    assert!(log13.contains(CLEAN), "ISETP -> LDGSTS P2 at S13 must pass:\n{log13}");

    // 2. LOP3.LUT P2 -> LDGSTS p: cell at 13
    let (_, log12) = build("lop3_12", &frozen_pair("LOP3.LUT P2, RZ, R4, 0x8, RZ, 0xc0, !PT", "P2", 12), env_sync);
    assert!(
        log12.contains("DEP_VERIFY 1 below a table cell") && log12.contains("distance 12 < 13"),
        "LOP3 -> LDGSTS P2 at S12 must fail cell check:\n{log12}"
    );
    let (_, log13) = build("lop3_13", &frozen_pair("LOP3.LUT P2, RZ, R4, 0x8, RZ, 0xc0, !PT", "P2", 13), env_sync);
    assert!(log13.contains(CLEAN), "LOP3 -> LDGSTS P2 at S13 must pass:\n{log13}");

    // 3. PLOP3.LUT P2 -> LDGSTS p: defaulted guard stage at 13
    let (_, log12) = build("plop3_12", &frozen_pair("PLOP3.LUT P2, PT, PT, PT, PT, 0x80, 0x8", "P2", 12), env_sync);
    assert!(
        log12.contains("1 below a default") && log12.contains("distance 12 < 13"),
        "PLOP3 -> LDGSTS P2 at S12 must fail guard-default check:\n{log12}"
    );
    let (_, log13) = build("plop3_13", &frozen_pair("PLOP3.LUT P2, PT, PT, PT, PT, 0x80, 0x8", "P2", 13), env_sync);
    assert!(log13.contains(CLEAN), "PLOP3 -> LDGSTS P2 at S13 must pass:\n{log13}");

    // 4. An older table file without explicit (*, LDGSTS, p) cells still takes defaults.guard = 13.
    let dir = scratch("old_table");
    let mut j: Value = serde_json::from_str(&std::fs::read_to_string(DEP_TABLE).unwrap()).unwrap();
    j["cells"].as_array_mut().unwrap().retain(|c| !(c["consumer"] == "LDGSTS" && c["role"] == "p"));
    let old_path = dir.join("old_dep.json");
    std::fs::write(&old_path, j.to_string()).unwrap();
    let (_, log_old) = build(
        "old_tbl_12",
        &frozen_pair("ISETP.NE.AND P2, PT, R4, RZ, PT", "P2", 12),
        &[("CUBIT_DEP_VERIFY", "1"), ("CUBIT_DEP_TABLE", old_path.to_str().unwrap())],
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        log_old.contains("1 below a default") && log_old.contains("distance 12 < 13"),
        "old table without LDGSTS p cells must still default to guard=13:\n{log_old}"
    );
}

/// Non-`LDGSTS` predicate operands keep their existing cells / `pred_operand` default (6), and the
/// bundled table records the silicon-proven `LDGSTS` predicate cells and `PRMT -> LOP3 r1` floor.
#[test]
fn non_ldgsts_predicates_and_table_entries_are_exact() {
    let j: Value = serde_json::from_str(&std::fs::read_to_string(DEP_TABLE).unwrap()).unwrap();
    assert_eq!(j["defaults"]["pred_operand"], 6);
    assert_eq!(j["defaults"]["guard"], 13);
    let find = |p: &str, c: &str, r: &str| {
        j["cells"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["producer"] == p && e["consumer"] == c && e["role"] == r)
            .cloned()
    };
    for p in ["ISETP", "LOP3"] {
        let c = find(p, "LDGSTS", "p").unwrap_or_else(|| panic!("missing cell {p} -> LDGSTS p"));
        assert_eq!(c["L"].as_u64(), Some(13), "{p} -> LDGSTS p must be L=13: {c}");
        assert!(c["silicon"].as_str().is_some_and(|s| !s.is_empty()), "{p} -> LDGSTS p needs silicon note: {c}");
    }
    let prmt = find("PRMT", "LOP3", "r1").expect("PRMT -> LOP3 r1 cell");
    assert_eq!(prmt["L"].as_u64(), Some(4));
    assert!(prmt["silicon"].as_str().is_some_and(|s| !s.is_empty()), "PRMT -> LOP3 r1 needs silicon note: {prmt}");

    // Non-LDGSTS predicate operands remain untouched (ISETP -> SEL = 5, FSETP -> ISETP p = default 6).
    let non_ldgsts = "\
.entry pred_non_ldgsts
    .reg R0-R15
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    LDC R4, c[0x0][0x388] ;
    LDC R5, c[0x0][0x38c] ;
    ISETP.NE.AND P0, PT, R4, RZ, PT ;
    SEL R6, R4, R5, P0 ;
    FSETP.GT.FTZ.AND P1, PT, R4, R5, PT ;
    ISETP.NE.AND P2, PT, R4, R5, P1 ;
    SEL R7, R6, R5, P2 ;
    STG.E desc[UR8][R2.64], R7 ;
    EXIT ;
.endentry
";
    let (w, log) = build("non_ldgsts", non_ldgsts, TABLE_RECIPE);
    assert!(log.contains(CLEAN), "{log}");
    assert_eq!(dist(&w, "ISETP.NE.AND P0", "SEL R6"), 5, "ISETP -> SEL p stays 5:\n{w:?}");
    assert_eq!(dist(&w, "FSETP.GT.FTZ.AND P1", "ISETP.NE.AND P2"), 6, "FSETP -> ISETP p stays default 6:\n{w:?}");
}
