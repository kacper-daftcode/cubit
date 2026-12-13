//! Three-column SM120 silicon-law promotion into `tables/dep_latency_sm120.json`:
//!
//! 1. Seven three-column-verified non-64-bit-add cells plus `IADD -> LEA r1` (each cross-checked
//!    against the committed Server Edition, Workstation Edition alone, and 400-W-capped
//!    Workstation Edition probe digests in `tools/stallfloor/probe_sm120_20261111_b46*.json`,
//!    with 100% stale controls and floor <= ptxas census minimum):
//!    `F2FP.PACK -> IMAD r1 = 5`, `F2FP.PACK -> SEL r1 = 5`, `IADD3 -> I2FP r1 = 4`,
//!    `IADD3 -> SHF r1 = 4`, `PRMT -> SEL r1 = 5`, `SEL -> MOV r1 = 5`, `SEL -> PRMT r3 = 5`,
//!    and `IADD -> LEA r1 = 5`.
//! 2. Five three-column-verified SM120 cells covering decode and prefill hot paths:
//!    - `LEA -> LEA p = 4` (floor 4 | 4 | 4, ptxas min 4; silicon-annotated),
//!    - `VOTEU -> UMOV g = 5` (existing census cell lowered 6 -> 5; floor 5 | 5 | 5 bare and
//!      yield, ptxas min 5; silicon-annotated),
//!    - `R2UR -> ARRIVES u0 = 12` (floor 12 | 12 | 12; silicon-annotated),
//!    - `IMAD -> LDC a1 = 4` (ptxas min 4; three-column floor 3 | 3 | 3 recorded in `basis`
//!      without a `silicon` lock so `CUBIT_CELL_ROWS` may still apply 3),
//!    - `LEA -> SYNCS a0 = 4` (existing census cell lowered 6 -> 4 to ptxas min 4; three-column
//!      floor 3 | 3 | 3 recorded in `basis` without a `silicon` lock so `CUBIT_CELL_ROWS` may
//!      still apply 3).
//! 3. Boundaries kept outside the base table (behind `CUBIT_CELL_ROWS`): `SHF -> SEL r1 = 5`
//!    (kept outside the base table so the five pinned SM120 attention cubins
//!    `v41s1`/`v42`/`v43`/`v43b`/`v41s1b` built under `CUBIT_SCHED2_LAT=sm120` stay
//!    byte-for-byte identical), plus unmeasured / form-scoped pairs (`SHF -> BRX r0` whose
//!    high word is unmeasured, `MOV/LOP3 -> QMMA *` where `*` also matches accumulator `Rc`, and
//!    `MOV/IADD -> IADD`). The default path without `CUBIT_SCHED2_LAT` is unchanged.

use serde_json::Value;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const ISA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");
const TABLE: &str = include_str!("../tables/dep_latency_sm120.json");
const B46_PROBES: [(&str, &str); 3] = [
    ("Server Edition", include_str!("../tools/stallfloor/probe_sm120_20261111_b46.json")),
    ("Workstation Edition alone", include_str!("../tools/stallfloor/probe_sm120_20261111_b46_ws_2eabe5dcdba4_alone.json")),
    ("Workstation Edition capped", include_str!("../tools/stallfloor/probe_sm120_20261111_b46_ws_2eabe5dcdba4_capped.json")),
];

/// The eight b46-verified cells promoted into `tables/dep_latency_sm120.json`:
/// (producer, consumer, role, L, request ids in b46).
/// `SHF -> SEL r1 = 5` stays outside the base table (behind `CUBIT_CELL_ROWS`) so pinned SM120
/// attention cubins built under `CUBIT_SCHED2_LAT=sm120` stay byte-for-byte identical.
const B46_CELLS: [(&str, &str, &str, u64, &[&str]); 8] = [
    ("F2FP.PACK", "IMAD", "r1", 5, &["pc_f2fp_imad_r1", "pc_f2fp_imadshl_r1"]),
    ("F2FP.PACK", "SEL", "r1", 5, &["pc_f2fp_sel_r1"]),
    ("IADD3", "I2FP", "r1", 4, &["pc_iadd3_i2fp_r1"]),
    ("IADD3", "SHF", "r1", 4, &["pc_iadd3_shf_r1"]),
    ("IADD", "LEA", "r1", 5, &["pc_iadd_lea_r1"]),
    ("PRMT", "SEL", "r1", 5, &["pc_prmt_sel_r1"]),
    ("SEL", "MOV", "r1", 5, &["pc_sel_mov_r1"]),
    ("SEL", "PRMT", "r3", 5, &["pc_sel_prmt_r3"]),
];

/// Five additional three-column-verified SM120 cells:
/// (producer, consumer, role, L, carries_silicon_note).
const LAW_CELLS: [(&str, &str, &str, u64, bool); 5] = [
    ("LEA", "LEA", "p", 4, true),
    ("VOTEU", "UMOV", "g", 5, true),
    ("R2UR", "ARRIVES", "u0", 12, true),
    ("IMAD", "LDC", "a1", 4, false),
    ("LEA", "SYNCS", "a0", 4, false),
];

const SCHED_LAT: &[(&str, &str)] = &[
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

fn find_cell(producer: &str, consumer: &str, role: &str) -> Option<Value> {
    let t: Value = serde_json::from_str(TABLE).unwrap();
    t["cells"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["producer"] == producer && c["consumer"] == consumer && c["role"] == role)
        .cloned()
}

type Word = (String, u32, String);

fn words(frozen: &str) -> Vec<Word> {
    frozen
        .lines()
        .filter_map(|l| {
            let t = l.trim_start();
            let t = if t.starts_with('[') {
                t
            } else {
                t.split_once(':').map(|(_, r)| r.trim_start()).filter(|r| r.starts_with('['))?
            };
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

fn build(text: &str, env: &[(&str, &str)]) -> (bool, Vec<Word>, Vec<u8>, String) {
    let dir = std::env::temp_dir().join(format!("sm120_law_{}_{}", std::process::id(), SCRATCH.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(&src, text).unwrap();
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

#[test]
fn promoted_three_column_law_cells_are_present_and_cross_checked() {
    for (p, c, role, l, reqs) in B46_CELLS {
        let cell = find_cell(p, c, role).unwrap_or_else(|| panic!("missing promoted cell {p} -> {c} {role}"));
        assert_eq!(cell["L"].as_u64(), Some(l), "{p} -> {c} {role}");
        assert!(cell["silicon"].as_str().is_some_and(|s| !s.is_empty()), "{p} -> {c} {role} missing silicon note");
        for (col, text) in B46_PROBES {
            let doc: Value = serde_json::from_str(text).unwrap();
            let list = doc["requests"].as_array().unwrap();
            for rid in reqs {
                let req = list.iter().find(|q| q["id"] == *rid).unwrap_or_else(|| panic!("{col}: missing {rid}"));
                assert_eq!(req["errors"].as_u64(), Some(0), "{col} {rid}");
                assert!(req["floor"]["oracle_failures"].as_array().unwrap().is_empty(), "{col} {rid}");
                let fl = req["floor"]["binding"].as_u64().unwrap();
                assert!(fl <= l, "{col} {rid}: floor {fl} > cell {l}");
                let ctrl_id = format!("{rid}_c");
                let ctrl = list.iter().find(|q| q["id"] == ctrl_id).unwrap_or_else(|| panic!("{col}: missing {ctrl_id}"));
                assert!(
                    ctrl["series"].as_array().unwrap().iter().all(|s| s["good_at"].as_array().unwrap().is_empty()),
                    "{col} {ctrl_id}: control not 100% stale"
                );
            }
        }
    }

    for (p, c, role, l, expect_sil) in LAW_CELLS {
        let cell = find_cell(p, c, role).unwrap_or_else(|| panic!("missing promoted cell {p} -> {c} {role}"));
        assert_eq!(cell["L"].as_u64(), Some(l), "{p} -> {c} {role}");
        assert_eq!(
            cell.get("silicon").and_then(|v| v.as_str()).is_some(),
            expect_sil,
            "{p} -> {c} {role} silicon note expectation mismatch"
        );
    }

    // Boundaries kept outside the base table (behind CUBIT_CELL_ROWS):
    // SHF -> SEL r1 preserves byte-for-byte identity of pinned SM120 attention cubins built
    // under CUBIT_SCHED2_LAT=sm120; the remaining entries are form-scoped or high-word-unmeasured.
    for (p, c, role) in [
        ("SHF", "SEL", "r1"),
        ("F2FP.UNPACK", "STS", "r1h"),
        ("SHF", "BRX", "r0"),
        ("MOV", "QMMA", "*"),
        ("LOP3", "QMMA", "*"),
        ("MOV", "IADD", "r1"),
    ] {
        assert!(find_cell(p, c, role).is_none(), "{p} -> {c} {role} must stay outside base table");
    }
}

const PROBE_KERNEL: &str = "\
.entry sm120_law_cells_probe
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2R R4, SR_TID.X ;
    MOV R5, RZ ;
    LEA R6, P2, R4, R2, 0x2 ;
    LEA.HI.X R7, R4, R3, R5, 0x2, P2 ;
    IMAD.SHL.U32 R8, R6, 0x4, RZ ;
    LDC R9, c[0x0][R8+0x380] ;
    LEA R10, R4, R5, 0x2 ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P1, [R10+URZ], R9 ;
    VOTEU.ANY UP0, P1 ;
    @UP0 UMOV UR4, 0x9 ;
    IADD3 R12, PT, PT, R7, R9, RZ ;
    I2FP.F32.S32 R13, R12 ;
    IADD3 R14, PT, PT, R12, 0x1, RZ ;
    SHF.L.U32 R15, R14, 0x2, RZ ;
    R2UR UR6, R15 ;
    ARRIVES.LDGSTSBAR.64.ARVCNT [UR6] ;
    STG.E desc[UR8][R2.64], R13 ;
    EXIT ;
.endentry
";

#[test]
fn scheduler_schedules_promoted_law_pairs_at_new_cells_and_verifier_is_clean() {
    let (ok, w, _, log) = build(PROBE_KERNEL, SCHED_LAT);
    assert!(ok, "asm failed:\n{log}");
    assert_eq!(dist(&w, "LEA R6, P2", "LEA.HI.X R7"), 4, "LEA -> LEA.HI.X p must be 4:\n{w:?}");
    assert_eq!(dist(&w, "IMAD.SHL.U32 R8", "LDC R9"), 4, "IMAD -> LDC a1 must be 4:\n{w:?}");
    assert_eq!(dist(&w, "LEA R10", "SYNCS.PHASECHK"), 4, "LEA -> SYNCS a0 must be 4:\n{w:?}");
    assert_eq!(dist(&w, "VOTEU.ANY UP0", "@UP0 UMOV UR4"), 5, "VOTEU -> UMOV g must be 5:\n{w:?}");
    assert_eq!(dist(&w, "IADD3 R12", "I2FP.F32.S32 R13"), 4, "IADD3 -> I2FP r1 must be 4:\n{w:?}");
    assert_eq!(dist(&w, "IADD3 R14", "SHF.L.U32 R15"), 4, "IADD3 -> SHF r1 must be 4:\n{w:?}");
    assert_eq!(dist(&w, "R2UR UR6", "ARRIVES.LDGSTSBAR"), 12, "R2UR -> ARRIVES u0 must be 12:\n{w:?}");
    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log}"
    );
}

#[test]
fn cell_rows_locks_silicon_annotated_cells_and_still_allows_sub_ptxas_three_cycle_law() {
    let dir = std::env::temp_dir().join(format!("sm120_law_cr_{}_{}", std::process::id(), SCRATCH.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("k.sass");
    let out = dir.join("k.cubin");
    std::fs::write(&src, PROBE_KERNEL).unwrap();

    // Silicon-annotated cells refuse undercutting below their floor.
    for (p, c, role, l) in [
        ("LEA", "LEA", "p", 3),
        ("VOTEU", "UMOV", "g", 4),
        ("R2UR", "ARRIVES", "u0", 11),
        ("IADD3", "I2FP", "r1", 3),
    ] {
        let rf = dir.join(format!("refuse_{p}_{c}_{role}.json"));
        std::fs::write(
            &rf,
            format!(
                r#"{{"schema":"cubit-cell-rows-1","arch":"sm_120","name":"bad","rows":[{{"kind":"trial","producer":"{p}","consumer":"{c}","role":"{role}","L":{l}}}]}}"#
            ),
        )
        .unwrap();
        let mut env = SCHED_LAT.to_vec();
        env.push(("CUBIT_CELL_ROWS", rf.to_str().unwrap()));
        let (ok, log) = cubit(&["asm", "-t", ISA, src.to_str().unwrap(), "-o", out.to_str().unwrap()], &env);
        assert!(!ok && log.contains("silicon note"), "{p} -> {c} {role} at {l} must be refused:\n{log}");
    }

    // IMAD -> LDC a1 (ptxas 4, law 3) and LEA -> SYNCS a0 (ptxas 4, law 3) keep no silicon lock so
    // CUBIT_CELL_ROWS can lower them from 4 to their three-column silicon floor 3.
    let ok_rf = dir.join("allow_sub_ptxas.json");
    std::fs::write(
        &ok_rf,
        r#"{"schema":"cubit-cell-rows-1","arch":"sm_120","name":"sub3","rows":[
            {"kind":"trial","producer":"IMAD","consumer":"LDC","role":"a1","L":3},
            {"kind":"trial","producer":"LEA","consumer":"SYNCS","role":"a0","L":3}
        ]}"#,
    )
    .unwrap();
    let mut env = SCHED_LAT.to_vec();
    env.push(("CUBIT_CELL_ROWS", ok_rf.to_str().unwrap()));
    let (ok, log) = cubit(&["asm", "-t", ISA, src.to_str().unwrap(), "-o", out.to_str().unwrap()], &env);
    assert!(ok, "CUBIT_CELL_ROWS 4->3 must be accepted:\n{log}");
    let (dok, frozen) = cubit(&["disassemble", "-t", ISA, "--frozen", out.to_str().unwrap()], &[]);
    assert!(dok, "disassemble failed: {frozen}");
    let w = words(&frozen);
    assert_eq!(dist(&w, "IMAD.SHL.U32 R8", "LDC R9"), 3, "IMAD -> LDC a1 under CUBIT_CELL_ROWS must be 3");
    assert_eq!(dist(&w, "LEA R10", "SYNCS.PHASECHK"), 3, "LEA -> SYNCS a0 under CUBIT_CELL_ROWS must be 3");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Twelve three-column-verified `b113` silicon-law cells covering all 14 promoted `b113` keys
/// (Server Edition | Workstation Edition uncapped | Workstation Edition 400-W capped, 100% stale
/// controls across every condition; `UMOV -> QMMA u6` and `SHF -> SYNCS r1` were each verified
/// both bare and with the yield flag set):
/// (producer, consumer, role, L).
const B113_LAW_CELLS: [(&str, &str, &str, u64); 12] = [
    ("UMOV", "QMMA", "u6", 1),
    ("SHF", "SYNCS", "r1", 1),
    ("LEA", "STG", "a0", 1),
    ("SEL", "SEL", "r2", 5),
    ("SHF", "FFMA", "r1", 5),
    ("FADD", "FFMA", "r1", 4),
    ("FFMA", "FMUL", "r2", 4),
    ("IMAD", "FFMA", "r1", 4),
    ("UMOV", "IADD", "u2", 1),
    ("USHF", "IMAD", "u2", 6),
    ("UIMAD", "ULEA", "u1", 4),
    ("ULEA", "LDS", "u1", 8),
];

#[test]
fn b113_promoted_three_column_law_cells_replace_stale_v6_imad_ffma() {
    for (p, c, role, l) in B113_LAW_CELLS {
        let cell = find_cell(p, c, role)
            .unwrap_or_else(|| panic!("missing promoted b113 cell {p} -> {c} {role}"));
        assert_eq!(cell["L"].as_u64(), Some(l), "{p} -> {c} {role}");
        let sil = cell["silicon"]
            .as_str()
            .unwrap_or_else(|| panic!("{p} -> {c} {role} missing three-column silicon note"));
        assert!(!sil.is_empty(), "{p} -> {c} {role} empty silicon note");
        if (p, c, role) == ("IMAD", "FFMA", "r1") {
            assert!(
                !sil.starts_with("v6 ") && sil.contains("4 | 4 | 4"),
                "IMAD -> FFMA r1 must replace stale v6 S07 note with 3-col silicon law: {sil}"
            );
        }
    }
    // SHF -> SEL r1 stays outside the base table so pinned SM120 attention cubins stay unchanged.
    assert!(find_cell("SHF", "SEL", "r1").is_none(), "SHF -> SEL r1 must stay outside base table");
}

const B113_PROBE_KERNEL: &str = "\
.entry sm120_b113_law_probe
    .reg R0-R47
    .param ptr out
    LDCU.64 UR4, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2R R12, SR_TID.X ;
    MOV R13, RZ ;
    MOV R14, RZ ;
    MOV R15, RZ ;
    MOV R16, RZ ;
    MOV R17, RZ ;
    MOV R18, RZ ;
    MOV R19, RZ ;
    MOV R20, RZ ;
    MOV R21, RZ ;
    MOV R22, RZ ;
    MOV R23, RZ ;
    MOV R24, RZ ;
    MOV R25, RZ ;
    MOV R26, RZ ;
    MOV R27, RZ ;
    MOV R40, RZ ;
    MOV R41, RZ ;
    MOV R42, RZ ;
    MOV R43, RZ ;
    ISETP.NE.U32.AND P0, PT, R12, RZ, PT ;
    SHF.L.U32 R28, R12, 0x2, RZ ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P1, [R12+URZ], R28 ;
    SEL R29, R12, R13, P0 ;
    SEL R30, R14, R29, P0 ;
    SHF.L.U32 R31, R12, 0x1, RZ ;
    FFMA R32, R31, R14, R15 ;
    FADD R33, R12, R14 ;
    FFMA R34, R33, R14, R15 ;
    FFMA R35, R12, R14, R15 ;
    FMUL R36, R14, R35 ;
    IMAD.SHL.U32 R37, R12, 0x4, RZ ;
    FFMA R38, R37, R14, R15 ;
    UMOV UR6, 0x9 ;
    QMMA.SF.16832.F32.E4M3.E4M3.E8 R40, R16, R20, R40, R12, R13, UR6 ;
    UMOV UR8, 0x10 ;
    IADD.64 R24, R24, UR8 ;
    USHF.R.U32.HI UR9, URZ, 0x4, UR8 ;
    IMAD R39, R12, UR9, RZ ;
    UIMAD UR10, UR8, UR8, URZ ;
    ULEA UR11, UR10, URZ, 0x2 ;
    LDS R44, [R12+UR11] ;
    LEA R6, P2, R12, R2, 0x2 ;
    LEA.HI.X R7, R12, R3, RZ, 0x2, P2 ;
    STG.E.128 desc[UR4][R6.64], R40 ;
    IADD3 R45, PT, PT, R30, R32, R34 ;
    IADD3 R46, PT, PT, R36, R38, R39 ;
    IADD3 R47, PT, PT, R44, R45, R46 ;
    IADD3 R47, PT, PT, R47, R24, R25 ;
    STG.E desc[UR4][R2.64], R47 ;
    EXIT ;
.endentry
";

#[test]
fn b113_scheduler_schedules_new_law_pairs_and_locks_floors() {
    let (ok, w, _, log) = build(B113_PROBE_KERNEL, SCHED_LAT);
    assert!(ok, "asm b113 probe failed:\n{log}");

    assert_eq!(dist(&w, "UMOV UR6", "QMMA.SF"), 1, "UMOV -> QMMA u6 must be 1:\n{w:?}");
    assert_eq!(dist(&w, "SHF.L.U32 R28", "SYNCS.PHASECHK"), 1, "SHF -> SYNCS r1 must be 1:\n{w:?}");
    assert_eq!(dist(&w, "SEL R29", "SEL R30"), 5, "SEL -> SEL r2 must be 5:\n{w:?}");
    assert_eq!(dist(&w, "SHF.L.U32 R31", "FFMA R32"), 5, "SHF -> FFMA r1 must be 5:\n{w:?}");
    assert_eq!(dist(&w, "FADD R33", "FFMA R34"), 4, "FADD -> FFMA r1 must be 4:\n{w:?}");
    assert_eq!(dist(&w, "FFMA R35", "FMUL R36"), 4, "FFMA -> FMUL r2 must be 4:\n{w:?}");
    assert_eq!(dist(&w, "IMAD.SHL.U32 R37", "FFMA R38"), 4, "IMAD -> FFMA r1 must be 4:\n{w:?}");
    assert_eq!(dist(&w, "UMOV UR8", "IADD.64 R24"), 1, "UMOV -> IADD u2 must be 1:\n{w:?}");
    assert_eq!(dist(&w, "USHF.R.U32.HI UR9", "IMAD R39"), 6, "USHF -> IMAD u2 must be 6:\n{w:?}");
    assert_eq!(dist(&w, "UIMAD UR10", "ULEA UR11"), 4, "UIMAD -> ULEA u1 must be 4:\n{w:?}");
    assert_eq!(dist(&w, "ULEA UR11", "LDS R44"), 8, "ULEA -> LDS u1 must be 8:\n{w:?}");
    assert_eq!(dist(&w, "LEA.HI.X R7", "STG.E.128"), 1, "LEA.HI.X -> STG.E.128 a0/a0h must be 1:\n{w:?}");
    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log}"
    );

    // Silicon-locked b113 cells refuse undercutting via CUBIT_CELL_ROWS.
    let dir = std::env::temp_dir().join(format!("sm120_b113_cr_{}_{}", std::process::id(), SCRATCH.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("k.sass");
    let out = dir.join("k.cubin");
    std::fs::write(&src, B113_PROBE_KERNEL).unwrap();
    for (p, c, role, l) in [
        ("IMAD", "FFMA", "r1", 3),
        ("ULEA", "LDS", "u1", 7),
        ("USHF", "IMAD", "u2", 5),
        ("SEL", "SEL", "r2", 4),
    ] {
        let rf = dir.join(format!("refuse_{p}_{c}_{role}.json"));
        std::fs::write(
            &rf,
            format!(
                r#"{{"schema":"cubit-cell-rows-1","arch":"sm_120","name":"bad","rows":[{{"kind":"trial","producer":"{p}","consumer":"{c}","role":"{role}","L":{l}}}]}}"#
            ),
        )
        .unwrap();
        let mut env = SCHED_LAT.to_vec();
        env.push(("CUBIT_CELL_ROWS", rf.to_str().unwrap()));
        let (ok, log) = cubit(&["asm", "-t", ISA, src.to_str().unwrap(), "-o", out.to_str().unwrap()], &env);
        assert!(!ok && log.contains("silicon note"), "{p} -> {c} {role} at {l} must be refused:\n{log}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
