//! B300 `sm_103a` silicon stall-floor dependency table (`tables/dep_latency_sm103a.json`,
//! opt-in `CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=sm103a` and `CUBIT_DEP_TABLE=sm103a`).
//!
//! Covers all 32 silicon-measured `sm_103a` cells (22 K4-L cells `L0`..`L7-2` + 10 K4-L2 cells
//! `M1`..`M10`, 1w and 8w/SMSP, 655 360 thread-runs per kernel):
//! - Vector ALU / IMAD / FMA / F2FP / SHFL pair floors (`L1-1`..`L1-8`, `M1`..`M10`);
//! - `IMAD.WIDE` low-word (`3` into `R2UR` / `LEA` / `LOP3`) vs upper-word (`result_high.floor = 5`,
//!   `L2-1`..`L2-3`, `M9`);
//! - Uniform ALU floors (`L3-1`..`L3-3`: `4/3/0` vector filler, `4/0/0` uniform filler);
//! - `R2UR` -> vector (`L4`: `10/8/6`) and `R2UR` -> uniform (`8/6/4`);
//! - `@P` guard no-yield (`L5-1` / `L6-1`: `13/11/9/7/5/3` for `d0..d5`) and `@UP` uniform guard
//!   (`L6-2`: `10/8/6/4/0/0` for `d0..d5`), with explicit `L5-2` + `L7` yield-hazard record
//!   (`L5-2`: `@P` guard with yield flag on pair reads `14/14/14` @1w and `NEEDS_SCOREBOARD` at all
//!   rungs through `S15` @8w; `dep_stall::apply` keeps every `>= 12` stall flagless).
//!
//! Pinned here:
//! 1. `tables/dep_latency_sm103a.json` exists, parses as `DepLatTable` for `sm_103a`, and carries
//!    complete silicon provenance for all 32 K4-L + K4-L2 cells plus explicit `d0`/`d1` and
//!    `L5-2`/`L7` yield-hazard guard metadata.
//! 2. `CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=sm103a` schedules a synthetic `sm_103a` kernel at exact
//!    silicon floors (`IMAD->IMAD 4`, `IMAD->LOP3 5`, `IADD3->IMAD 5`, `FMUL->F2FP 5`,
//!    `IMAD.WIDE` low `-> LEA 3` / `-> R2UR 3` vs high `-> IADD3 5`, `UIADD3->UIADD3 4`,
//!    `R2UR->IMAD 10`, `ISETP->@P 13` flagless, `UISETP->@UP 10`), passes `CUBIT_DEP_VERIFY` with
//!    0 findings, and agrees with `cubit::stallfix` (`tables/sm103a.json` v3 rules: 0 violations).
//! 3. `CUBIT_SCHED2_LAT=sm103a` fails closed without `CUBIT_SCHED2=1` and on SM120 (`arch` lock),
//!    and the default path on SM103a without `CUBIT_SCHED2_LAT` stays unchanged.

use cubit::stallfix::{run_file, StallFixPlan, StallKernelPlan, StallRules};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const TABLE_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/dep_latency_sm103a.json");
const ISA_SM103A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm103a.json.gz");
const ISA_SM120: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");

const K4L_CELL_IDS: [&str; 22] = [
    "L0", "L1-1", "L1-2", "L1-3", "L1-4", "L1-5", "L1-6", "L1-7", "L1-8", "L2-1", "L2-2", "L2-3",
    "L3-1", "L3-2", "L3-3", "L4", "L5-1", "L5-2", "L6-1", "L6-2", "L7-1", "L7-2",
];
const K4L2_CELL_IDS: [&str; 10] = ["M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9", "M10"];

fn cubit(args: &[&str], env: &[(&str, &str)]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(args)
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run cubit");
    (o.status.success(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}

type Word = (String, bool, u32, String);

fn parse_words(frozen: &str) -> Vec<Word> {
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
                    f[3] == "Y",
                    f[4][1..].parse().unwrap(),
                    t[close + 1..].trim().trim_end_matches(';').trim().to_string(),
                )
            })
        })
        .collect()
}

fn dist(w: &[Word], from: &str, to: &str) -> u32 {
    let a = w.iter().position(|x| x.3.starts_with(from)).unwrap_or_else(|| panic!("no `{from}` in {w:?}"));
    let b = a + w[a..].iter().position(|x| x.3.starts_with(to)).unwrap_or_else(|| panic!("no `{to}` behind `{from}` in {w:?}"));
    w[a..b].iter().map(|x| x.2).sum()
}

fn build_sm103a(src_text: &str, isa: &str, env: &[(&str, &str)]) -> (bool, String, Vec<Word>, Vec<u8>, String) {
    let dir = std::env::temp_dir().join(format!("sm103a_lat_{}_{}", std::process::id(), SCRATCH.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(&src, src_text).unwrap();
    let (ok, log) = cubit(&["asm", "-t", isa, src.to_str().unwrap(), "-o", out.to_str().unwrap()], env);
    let mut frozen = String::new();
    let mut w = Vec::new();
    let mut cubin = Vec::new();
    if ok {
        let (dok, fz) = cubit(&["disassemble", "-t", isa, "--frozen", out.to_str().unwrap()], &[]);
        assert!(dok, "disassemble failed: {fz}");
        w = parse_words(&fz);
        frozen = fz;
        cubin = std::fs::read(&out).unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
    (ok, frozen, w, cubin, log)
}

#[test]
fn sm103a_table_carries_all_32_k4l_and_k4l2_silicon_cells_and_yield_hazard_guard() {
    let text = std::fs::read_to_string(TABLE_PATH)
        .unwrap_or_else(|e| panic!("missing {TABLE_PATH}: {e}"));
    let doc: Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(doc["arch"], "sm_103a");
    assert_eq!(doc["schema"], 1);
    assert_eq!(doc["defaults"]["data"], 5);
    assert_eq!(doc["defaults"]["guard"], 13);
    assert_eq!(doc["defaults"]["uguard"], 10);
    assert_eq!(doc["defaults"]["uniform"], 10);
    assert_eq!(doc["result_high"]["producers"], serde_json::json!(["IMAD.WIDE"]));
    assert_eq!(doc["result_high"]["floor"], 5);

    // Every one of the 22 K4-L + 10 K4-L2 silicon cells is recorded with provenance.
    let k4l = doc["provenance"]["k4l_cells"].as_object().expect("provenance.k4l_cells");
    for id in K4L_CELL_IDS {
        assert!(k4l.contains_key(id), "missing K4-L cell {id} in provenance.k4l_cells");
    }
    let k4l2 = doc["provenance"]["k4l2_cells"].as_object().expect("provenance.k4l2_cells");
    for id in K4L2_CELL_IDS {
        assert!(k4l2.contains_key(id), "missing K4-L2 cell {id} in provenance.k4l2_cells");
    }
    assert_eq!(k4l.len() + k4l2.len(), 32);

    // Explicit d0/d1/d2 guard-no-Y 13/11/9 and L5-2 + L7 yield-hazard guard note.
    let yh = &doc["yield_hazards"];
    assert_eq!(yh["guard_no_y_d0_d1_d2"], serde_json::json!([13, 11, 9]));
    assert_eq!(yh["uguard_d0_d1_d2"], serde_json::json!([10, 8, 6]));
    assert!(yh["l5_2_guard_with_yield"].as_str().is_some_and(|s| s.contains("NEEDS_SCOREBOARD")));
    assert!(yh["l7_occupied_yield_timing"].as_str().is_some_and(|s| s.contains("L7-1") && s.contains("L7-2")));

    // Parses cleanly into DepLatTable and arch-matches SM103 only.
    let t = cubit::dep_stall::DepLatTable::from_json(&text).expect("DepLatTable::from_json");
    assert!(t.arch_matches(103) && !t.arch_matches(120) && !t.arch_matches(121));
}

const SYNTHETIC_SM103A_KERNEL: &str = "\
.entry sm103a_silicon_probe
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2R R4, SR_TID.X ;
    MOV R5, RZ ;
    IMAD R6, R4, 0x3, R5 ;
    IMAD R7, R6, 0x5, R5 ;
    IMAD R8, R4, 0x7, R5 ;
    LOP3.LUT R9, R8, 0xff, RZ, 0xc0, !PT ;
    IADD3 R10, PT, PT, R9, 0x1, RZ ;
    IMAD R11, R10, 0x3, R5 ;
    FMUL R12, R4, R5 ;
    F2FP.BF16.F32.PACK_AB R13, R12, R12 ;
    IMAD.WIDE.U32 R14, R4, R5, RZ ;
    LEA R16, R14, R5, 0x2 ;
    IMAD.WIDE.U32 R18, R4, R5, RZ ;
    R2UR UR4, R18 ;
    IMAD.U32 R20, RZ, RZ, UR4 ;
    IMAD.WIDE.U32 R22, R4, R5, RZ ;
    IADD3 R24, PT, PT, R23, 0x1, RZ ;
    UIADD3 UR5, UPT, UPT, UR4, 0x1, URZ ;
    UIADD3 UR6, UPT, UPT, UR5, 0x2, URZ ;
    UISETP.NE.U32.AND UP0, UPT, UR6, URZ, UPT ;
    @UP0 UIADD3 UR7, UPT, UPT, UR6, 0x3, URZ ;
    ISETP.NE.U32.AND P0, PT, R24, RZ, PT ;
    @P0 IADD3 R25, PT, PT, R24, 0x1, RZ ;
    IADD3 R26, PT, PT, R7, R11, R13 ;
    IADD3 R27, PT, PT, R16, R20, R25 ;
    IADD3 R28, PT, PT, R26, UR7, R27 ;
    STG.E desc[UR8][R2.64], R28 ;
    EXIT ;
.endentry
";

#[test]
fn sched2_lat_sm103a_schedules_all_k4l_floors_and_enforces_guard_no_y() {
    let env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_DEP_VERIFY", "1"),
    ];
    let (ok, _fz, w, _, log) = build_sm103a(SYNTHETIC_SM103A_KERNEL, ISA_SM103A, &env);
    assert!(ok, "asm sm103a failed:\n{log}");

    // L1-1: IMAD -> IMAD = 4
    assert_eq!(dist(&w, "IMAD R6", "IMAD R7"), 4, "L1-1 IMAD->IMAD:\n{w:?}");
    // L1-4: IMAD -> LOP3 = 5
    assert_eq!(dist(&w, "IMAD R8", "LOP3.LUT R9"), 5, "L1-4 IMAD->LOP3:\n{w:?}");
    // L1-5: IADD3 -> IMAD = 5
    assert_eq!(dist(&w, "IADD3 R10", "IMAD R11"), 5, "L1-5 IADD3->IMAD:\n{w:?}");
    // L1-7: FMUL -> F2FP = 5
    assert_eq!(dist(&w, "FMUL R12", "F2FP.BF16"), 5, "L1-7 FMUL->F2FP:\n{w:?}");
    // L2-2: IMAD.WIDE low -> LEA = 3
    assert_eq!(dist(&w, "IMAD.WIDE.U32 R14", "LEA R16"), 3, "L2-2 IMAD.WIDE lo->LEA:\n{w:?}");
    // L2-1: IMAD.WIDE low -> R2UR = 3
    assert_eq!(dist(&w, "IMAD.WIDE.U32 R18", "R2UR UR4"), 3, "L2-1 IMAD.WIDE lo->R2UR:\n{w:?}");
    // L4: R2UR -> vector IMAD.U32 = 10
    assert_eq!(dist(&w, "R2UR UR4", "IMAD.U32 R20"), 10, "L4 R2UR->IMAD:\n{w:?}");
    // L2-3: IMAD.WIDE high (R23) -> IADD3 = 5 (result_high)
    assert_eq!(dist(&w, "IMAD.WIDE.U32 R22", "IADD3 R24"), 5, "L2-3 IMAD.WIDE hi->IADD3:\n{w:?}");
    // L3-1: UIADD3 -> UIADD3 = 4
    assert_eq!(dist(&w, "UIADD3 UR5", "UIADD3 UR6"), 4, "L3-1 UIADD3->UIADD3:\n{w:?}");
    // L6-2: UISETP -> @UP guard = 10
    assert_eq!(dist(&w, "UISETP.NE.U32.AND UP0", "@UP0 UIADD3 UR7"), 10, "L6-2 UISETP->@UP:\n{w:?}");
    // L5-1 / L6-1 / L5-2: ISETP -> @P guard = 13 AND yield_flag MUST be false (L5-2 guard!)
    assert_eq!(dist(&w, "ISETP.NE.U32.AND P0", "@P0 IADD3 R25"), 13, "L5-1/L6-1 ISETP->@P:\n{w:?}");
    let isetp = w.iter().find(|x| x.3.starts_with("ISETP.NE.U32.AND P0")).unwrap();
    assert!(!isetp.1, "L5-2 yield hazard: ISETP holding @P guard at S13 MUST be yield-free: {isetp:?}");

    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log}"
    );
    assert!(log.contains("table sm_103a"), "{log}");
}

#[test]
fn stallfix_agrees_with_sm103a_scheduled_kernel_and_raises_under_stalled_copy() {
    // A straight-line SM103a kernel without guard-at-d0 (since stallfix v3 cap_stall=11 forbids
    // raising guard-at-d0 directly and requires either d1/d2 separation or pre-set S13 no-Y).
    let kernel = "\
.entry sm103a_stallfix_check
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2R R4, SR_TID.X ;
    MOV R5, RZ ;
    IMAD R6, R4, 0x3, R5 ;
    IMAD R7, R6, 0x5, R5 ;
    IMAD R8, R4, 0x7, R5 ;
    LOP3.LUT R9, R8, 0xff, RZ, 0xc0, !PT ;
    IADD3 R10, PT, PT, R9, 0x1, RZ ;
    IMAD R11, R10, 0x3, R5 ;
    FMUL R12, R4, R5 ;
    F2FP.BF16.F32.PACK_AB R13, R12, R12 ;
    ISETP.NE.U32.AND P0, PT, R11, RZ, PT ;
    @P0 IADD3 R25, PT, PT, R11, 0x1, RZ ;
    IADD3 R26, PT, PT, R7, R13, R25 ;
    STG.E desc[UR8][R2.64], R26 ;
    EXIT ;
.endentry
";
    let env = [("CUBIT_SCHED2", "1"), ("CUBIT_SCHED2_LAT", "sm103a")];
    let (ok, frozen, w, _, log) = build_sm103a(kernel, ISA_SM103A, &env);
    assert!(ok, "{log}");
    let rules = StallRules::load(Path::new(ISA_SM103A)).expect("load sm103a stallfix rules");
    let mut kernels = BTreeMap::new();
    kernels.insert(
        "sm103a_stallfix_check".to_string(),
        StallKernelPlan { windows: vec![(3, w.len().saturating_sub(2) as u32)] },
    );
    let plan = StallFixPlan { arch: "sm_103a".to_string(), kernels };
    // The CUBIT_SCHED2_LAT=sm103a schedule must pass stallfix v3 cleanly (0 guard violations:
    // ISETP -> @P is already at measured_guard_d0=13 without Y, and IMAD->LOP3 / IADD3->IMAD /
    // FMUL->F2FP already satisfy their d0 dependency floors with zero dependency-specific raises;
    // stallfix only applies its blanket R1 global floor on independent S01/S02 words).
    let run = run_file(&frozen, &plan, &rules).expect("stallfix on sm103a scheduled kernel");
    assert_eq!(run.report.kernels.len(), 1);
    for r in &run.report.kernels[0].raises {
        assert!(
            !r.rules.iter().any(|x| x.contains("R17") || x.contains("guard") || x.contains("fma")),
            "unexpected dependency raise on CUBIT_SCHED2_LAT=sm103a schedule: {r:?}"
        );
    }

    // Lowering IADD3 R10 -> IMAD R11 from S05 to S02 must be caught and raised back to S05 by stallfix
    // AND caught by CUBIT_DEP_TABLE=sm103a CUBIT_DEP_VERIFY=1.
    let broken = frozen.replace(
        "[B------:R-:W-:-:S05] IADD3 R10,",
        "[B------:R-:W-:-:S02] IADD3 R10,",
    );
    assert_ne!(broken, frozen, "expected S05 on IADD3 R10 in:\n{frozen}");
    let run_bad = run_file(&broken, &plan, &rules).expect("stallfix on under-stalled kernel");
    assert!(
        run_bad.report.kernels[0].raises.iter().any(|r| r.old_stall == 2 && r.new_stall == 5),
        "stallfix must raise IADD3->IMAD from 2 to 5: {:?}",
        run_bad.report.kernels[0].raises
    );
    let (vok, _, _, _, vlog) = build_sm103a(&broken, ISA_SM103A, &[("CUBIT_DEP_TABLE", "sm103a"), ("CUBIT_DEP_VERIFY", "1")]);
    assert!(vok, "{vlog}");
    assert!(vlog.contains("DEP_VERIFY 1 below a table cell"), "DEP_VERIFY must catch lowered IADD3->IMAD:\n{vlog}");
}

#[test]
fn sm103a_switches_fail_closed_and_default_path_is_unchanged() {
    // Refused without CUBIT_SCHED2=1.
    let (ok, _, _, _, log) = build_sm103a(SYNTHETIC_SM103A_KERNEL, ISA_SM103A, &[("CUBIT_SCHED2_LAT", "sm103a")]);
    assert!(!ok && log.contains("CUBIT_SCHED2_LAT needs CUBIT_SCHED2=1"), "{log}");

    // Arch lock: sm103a table refused on SM120 ISA table.
    let (ok, _, _, _, log) = build_sm103a(
        SYNTHETIC_SM103A_KERNEL,
        ISA_SM120,
        &[("CUBIT_SCHED2", "1"), ("CUBIT_SCHED2_LAT", "sm103a")],
    );
    assert!(!ok && log.contains("is for sm_103a but the ISA table is SM120"), "{log}");

    // Default path on sm103a (no CUBIT_SCHED2_LAT) is unchanged vs explicit off ("0").
    let (ok_d, _, _, c_d, log_d) = build_sm103a(SYNTHETIC_SM103A_KERNEL, ISA_SM103A, &[]);
    let (ok_0, _, _, c_0, log_0) = build_sm103a(SYNTHETIC_SM103A_KERNEL, ISA_SM103A, &[("CUBIT_SCHED2_LAT", "0")]);
    assert!(ok_d && ok_0, "{log_d}\n{log_0}");
    assert_eq!(c_d, c_0);
}
