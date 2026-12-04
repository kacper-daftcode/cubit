//! Opt-in A54 finer uniform consumer-form split (`CUBIT_DEP_UNIFORM_FORMS=1`, with
//! `CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=sm120` or `CUBIT_DEP_VERIFY`):
//!
//! Two `UMOV` uniform consumer patterns measured at silicon floor `1 | 1` on both Server Edition
//! and Workstation Edition (`tools/stallfloor/probe_sm120_20261113_b63*.json`, requests
//! `u13_umov_ushf` and `u15_umov_ulop3`, 100% stale controls) remained at `defaults.uniform = 13`
//! in `tables/dep_latency_sm120.json` only because generic `(UMOV, USHF, u1)` / `(UMOV, ULOP3, u1)`
//! cells would also lower distinct forms that ptxas keeps farther apart (`USHF.L.U32` at 6,
//! two-source `ULOP3.LUT` at 12, non-in-place `ULOP3.LUT` at 7; KNOWN_ISSUES A54).
//!
//! Under `CUBIT_DEP_UNIFORM_FORMS=1` on `sm_120`:
//! - `UMOV URx, ... -> USHF.R.U32 URx, URx, ...` (in-place `u0+u1`): priced at `2` (ptxas census min 2);
//! - `UMOV URx, ... -> ULOP3.LUT URx, URx, op2, URy, lut, !UPT` (3-source in-place, `URy != URZ`):
//!   priced at `2` (ptxas census min 2);
//! - Every other `USHF` / `ULOP3` form (`USHF.L.U32`, non-in-place `USHF.R.U32`, 2-source `ULOP3.LUT`
//!   with `URZ` in source 3, non-in-place `ULOP3.LUT`) stays at `defaults.uniform = 13`.
//! - Without `CUBIT_DEP_UNIFORM_FORMS=1` (and on the default path without `CUBIT_SCHED2_LAT`),
//!   nothing changes byte for byte.

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const ISA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");
const BASE_LAT: &[(&str, &str)] = &[
    ("CUBIT_SYNC_CLASSES", "1"),
    ("CUBIT_SCHED2", "1"),
    ("CUBIT_SCHED2_LAT", "sm120"),
    ("CUBIT_MMA_PTXAS", "1"),
    ("CUBIT_DEP_VERIFY", "1"),
];

fn cubit(args: &[&str], env: &[(&str, &str)]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(args)
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run cubit");
    (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}

type Word = (String, u32, String);

fn words(frozen: &str) -> Vec<Word> {
    frozen
        .lines()
        .filter_map(|l| {
            let t = l.trim_start();
            let close = t.find(']')?;
            let f: Vec<&str> = t.strip_prefix('[')?[..close - 1].split(':').collect();
            (f.len() == 5 && f[4].starts_with('S')).then(|| {
                (
                    t[..=close].to_string(),
                    f[4][1..].parse().unwrap(),
                    t[close + 1..].trim().trim_end_matches(';').trim().to_string(),
                )
            })
        })
        .collect()
}

fn build(body: &str, env: &[(&str, &str)]) -> (bool, Vec<Word>, Vec<u8>, String) {
    let dir = std::env::temp_dir().join(format!("ufsplit_{}_{}", std::process::id(), SCRATCH.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(&src, format!(".entry uniform_form_split_probe\n    .reg R0-R31\n    .param ptr out\n{body}.endentry\n")).unwrap();
    let (ok, log) = cubit(&["asm", "-t", ISA, src.to_str().unwrap(), "-o", out.to_str().unwrap()], env);
    let mut w = Vec::new();
    let mut cubin = Vec::new();
    if ok {
        let (dok, frozen) = cubit(&["disassemble", "-t", ISA, "--frozen", out.to_str().unwrap()], &[]);
        assert!(dok, "disassemble failed: {frozen}");
        w = words(&frozen);
        cubin = std::fs::read(&out).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
    (ok, w, cubin, log)
}

fn dist(w: &[Word], from: &str, to: &str) -> u32 {
    let a = w.iter().position(|x| x.2.starts_with(from)).unwrap_or_else(|| panic!("no `{from}` in {w:?}"));
    let b = a + w[a..].iter().position(|x| x.2.starts_with(to)).unwrap_or_else(|| panic!("no `{to}` behind `{from}` in {w:?}"));
    w[a..b].iter().map(|x| x.1).sum()
}

const MATCHING_KERNEL: &str = "\
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    UMOV UR4, 0xf0 ;
    USHF.R.U32 UR4, UR4, 0x4, URZ ;
    IADD3 R7, PT, PT, R2, 0x1, RZ ;
    IADD3 R8, PT, PT, R7, 0x2, RZ ;
    UMOV UR5, 0x120 ;
    ULOP3.LUT UR5, UR5, 0xf, UR4, 0xf8, !UPT ;
    MOV R6, UR5 ;
    STG.E desc[UR8][R2.64], R6 ;
    EXIT ;
";

const NON_MATCHING_KERNEL: &str = "\
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    UMOV UR4, 0xf0 ;
    USHF.L.U32 UR4, UR4, 0x4, URZ ;
    UMOV UR5, 0x120 ;
    USHF.R.U32 UR6, UR5, 0x4, URZ ;
    UMOV UR7, 0x140 ;
    ULOP3.LUT UR7, UR7, 0xf, URZ, 0xc0, !UPT ;
    UMOV UR10, 0x160 ;
    ULOP3.LUT UR11, UR10, 0xf, UR4, 0xf8, !UPT ;
    MOV R6, UR11 ;
    STG.E desc[UR8][R2.64], R6 ;
    EXIT ;
";

#[test]
fn opt_in_uniform_form_split_lowers_matching_inplace_forms_from_13_to_2() {
    // Without CUBIT_DEP_UNIFORM_FORMS: both stay at default 13 (flagless).
    let (ok0, w0, _, log0) = build(MATCHING_KERNEL, BASE_LAT);
    assert!(ok0, "{log0}");
    assert_eq!(dist(&w0, "UMOV UR4", "USHF.R.U32 UR4"), 13, "baseline must stay at 13:\n{w0:?}");
    assert_eq!(dist(&w0, "UMOV UR5", "ULOP3.LUT UR5"), 13, "baseline must stay at 13:\n{w0:?}");

    // Under CUBIT_DEP_UNIFORM_FORMS=1: both drop 13 -> 2, carry the yield flag, and DEP_VERIFY is clean.
    let mut env = BASE_LAT.to_vec();
    env.push(("CUBIT_DEP_UNIFORM_FORMS", "1"));
    let (ok1, w1, _, log1) = build(MATCHING_KERNEL, &env);
    assert!(ok1, "{log1}");
    assert_eq!(dist(&w1, "UMOV UR4", "USHF.R.U32 UR4"), 2, "UMOV -> USHF.R.U32 in-place must be 2:\n{w1:?}");
    assert_eq!(dist(&w1, "UMOV UR5", "ULOP3.LUT UR5"), 2, "UMOV -> ULOP3.LUT 3-src in-place must be 2:\n{w1:?}");
    assert!(
        log1.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log1}"
    );
    assert!(log1.contains("uniform-forms"), "label must record opt-in uniform-forms:\n{log1}");
}

#[test]
fn non_matching_ushf_l_and_two_src_or_non_inplace_ulop3_stay_at_default_13() {
    let mut env = BASE_LAT.to_vec();
    env.push(("CUBIT_DEP_UNIFORM_FORMS", "1"));
    let (ok, w, _, log) = build(NON_MATCHING_KERNEL, &env);
    assert!(ok, "{log}");
    // USHF.L.U32 in-place (ptxas min 6), non-in-place USHF.R.U32, 2-src ULOP3.LUT (URZ, ptxas min 12),
    // and non-in-place ULOP3.LUT (ptxas min 7) must all keep default 13.
    assert_eq!(dist(&w, "UMOV UR4", "USHF.L.U32 UR4"), 13, "USHF.L.U32 must stay at 13:\n{w:?}");
    assert_eq!(dist(&w, "UMOV UR5", "USHF.R.U32 UR6"), 13, "non-in-place USHF.R.U32 must stay at 13:\n{w:?}");
    assert_eq!(dist(&w, "UMOV UR7", "ULOP3.LUT UR7"), 13, "2-src ULOP3.LUT (URZ) must stay at 13:\n{w:?}");
    assert_eq!(dist(&w, "UMOV UR10", "ULOP3.LUT UR11"), 13, "non-in-place ULOP3.LUT must stay at 13:\n{w:?}");
}

#[test]
fn default_path_unchanged_and_invalid_value_refused() {
    let (ok_d, _, c_d, log_d) = build(MATCHING_KERNEL, &[]);
    assert!(ok_d, "{log_d}");
    let (ok_0, _, c_0, log_0) = build(MATCHING_KERNEL, &[("CUBIT_DEP_UNIFORM_FORMS", "0")]);
    assert!(ok_0, "{log_0}");
    assert_eq!(c_d, c_0, "default path must be byte-identical");

    let mut bad = BASE_LAT.to_vec();
    bad.push(("CUBIT_DEP_UNIFORM_FORMS", "2"));
    let (ok_bad, _, _, log_bad) = build(MATCHING_KERNEL, &bad);
    assert!(!ok_bad && log_bad.contains("CUBIT_DEP_UNIFORM_FORMS"), "invalid value must be refused:\n{log_bad}");
}
