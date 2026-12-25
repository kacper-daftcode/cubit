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
    assert_eq!(
        doc["result_high"]["producers"],
        serde_json::json!(["IMAD.WIDE", "FMUL2", "FFMA2", "FADD2"])
    );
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

const K4L3_CELL_IDS: [&str; 13] = [
    "K4L3-lea_lds",
    "K4L3-iadd3_lds",
    "K4L3-imad_lds",
    "K4L3-lea_sts",
    "K4L3-iadd3_sts",
    "K4L3-imad_sts",
    "K4L3-e30-sts128",
    "K4L3-imadwide_ldg",
    "K4L3-imadwide_stg",
    "K4L3-umov_utcqmma_idesc",
    "K4L3-umov_utcqmma_gdesc",
    "K4L3-umov_utccp_gdesc",
    "K4L3-umov_utcqmma_tmem_second",
];

#[test]
fn sm103a_table_carries_all_45_k4l_k4l2_k4l3_cells_bra_div_exclusions_and_hw_levers_floors() {
    let text = std::fs::read_to_string(TABLE_PATH)
        .unwrap_or_else(|e| panic!("missing {TABLE_PATH}: {e}"));
    let doc: Value = serde_json::from_str(&text).expect("valid JSON");

    // 22 K4-L + 10 K4-L2 + 13 K4-L3 = 45 total source cells (162 exported rows).
    let k4l = doc["provenance"]["k4l_cells"].as_object().expect("provenance.k4l_cells");
    let k4l2 = doc["provenance"]["k4l2_cells"].as_object().expect("provenance.k4l2_cells");
    let k4l3 = doc["provenance"]["k4l3_cells"].as_object().expect("provenance.k4l3_cells");
    for id in K4L3_CELL_IDS {
        assert!(k4l3.contains_key(id), "missing K4-L3 cell {id} in provenance.k4l3_cells");
    }
    assert_eq!(k4l.len() + k4l2.len() + k4l3.len(), 45);
    assert_eq!(doc["provenance"]["k4l3_export"]["source_cells"].as_u64(), Some(45));
    assert_eq!(doc["provenance"]["k4l3_export"]["exported_rows"].as_u64(), Some(162));
    assert_eq!(
        doc["provenance"]["k4l3_export"]["floors_sha256"].as_str(),
        Some("b93d5742e99b136a607209c1470d1450c3cc94b03e6e556a7fd498c81224703f")
    );

    // Value-inert exact second-TMEM cell carries explicit scope and live scale-pair control.
    let tmem2 = &k4l3["K4L3-umov_utcqmma_tmem_second"];
    assert_eq!(tmem2["operand_semantics"].as_str(), Some("value_inert_exact_idesc_0x8820280"));
    assert_eq!(tmem2["negative_control_sensitive"].as_bool(), Some(false));
    assert_eq!(tmem2["scale_pair_control_sensitive"].as_bool(), Some(true));

    // All 8 unmeasured BRA.DIV listing pairs remain explicitly excluded (no inferred floor).
    let excl = &doc["provenance"]["unmeasured_exclusions"];
    assert_eq!(
        excl["inventory_sha256"].as_str(),
        Some("80edbe302261c5ca83acdae7e6646c17b3a5ca4ab21870700dc3b197717071e8")
    );
    let pairs = excl["pairs"].as_array().expect("unmeasured_exclusions.pairs");
    assert_eq!(pairs.len(), 8, "expected 8 unmeasured BRA.DIV pairs");
    assert!(pairs.iter().all(|p| p["status"] == "not_measured_hang_risk" && p["consumer"].as_str().unwrap_or("").contains("BRA.DIV")));

    // d0/d1/d2 summaries cover K4-L3 + all 3 B300 hardware-lever soundness floors.
    let dsum = &doc["provenance"]["d0_d1_d2_summary"];
    assert_eq!(dsum["lds_addr_d0_d2"], serde_json::json!([5, 4, 0]));
    assert_eq!(dsum["sts_bare_addr_d0_d2"], serde_json::json!([2, 0, 0]));
    assert_eq!(dsum["sts128_e30_addr_d0_d2"], serde_json::json!([5, 3, 0]));
    assert_eq!(dsum["imad_wide_u32_ldg_stg_exact_d0_d2"], serde_json::json!([0, 0, 0]));
    assert_eq!(dsum["umov_tensor_exact_d0_d2"], serde_json::json!([0, 0, 0]));
    assert_eq!(dsum["lop3_to_viadd_d0_d2"], serde_json::json!([5, 4, 0]));
    assert_eq!(dsum["imad_shl_to_lop3_d0_d2"], serde_json::json!([5, 3, 0]));
    assert_eq!(dsum["imad_wide_signed_high_to_ldg_d0_d2"], serde_json::json!([5, 5, 0]));

    // Every silicon-locked K4-L3 + B300 guardrail cell is present at L >= 5 with a silicon note.
    let cells = doc["cells"].as_array().expect("cells array");
    let find = |p: &str, c: &str, r: &str| {
        cells
            .iter()
            .find(|x| x["producer"] == p && x["consumer"] == c && x["role"] == r)
    };
    for (p, c, r, want) in [
        ("LEA", "LDS", "a1", 5u64),
        ("IADD3", "LDS", "a1", 5),
        ("IMAD", "LDS", "a1", 5),
        // STS.128 aliasing guardrail: combined STS class MUST stay silicon-locked at 5, never 2!
        ("LEA", "STS", "a0", 5),
        ("IADD3", "STS", "a0", 5),
        ("IMAD", "STS", "a0", 5),
        // Signed IMAD.WIDE high-word -> LDG.E >= 5 (and conservative STG.E >= 5)
        ("IMAD.WIDE", "LDG", "a1", 5),
        ("IMAD.WIDE", "LDG", "a1h", 5),
        ("IMAD.WIDE", "STG", "a0", 5),
        ("IMAD.WIDE", "STG", "a0h", 5),
        // LOP3.LUT -> VIADD @ d0 >= 5
        ("LOP3", "VIADD", "r1", 5),
        ("LOP3", "VIADD", "r2", 5),
        ("LOP3", "VIADD", "r3", 5),
        // IMAD.SHL -> LOP3 @ d0/d1 >= 5/3/0
        ("IMAD", "LOP3", "r1", 5),
        ("IMAD", "LOP3", "r2", 5),
        ("IMAD", "LOP3", "r3", 5),
    ] {
        let cell = find(p, c, r).unwrap_or_else(|| panic!("missing sm_103a cell {p} -> {c} {r}"));
        assert_eq!(cell["L"].as_u64(), Some(want), "{p} -> {c} {r} must be {want}");
        assert!(
            cell["silicon"].as_str().is_some_and(|s| !s.is_empty()),
            "{p} -> {c} {r} must carry a silicon lock note"
        );
    }
    // result_high.cells explicitly pins IMAD.WIDE -> LDG a1 at 5 as well.
    let rh_cells = doc["result_high"]["cells"].as_array().expect("result_high.cells");
    assert!(
        rh_cells.iter().any(|x| x["producer"] == "IMAD.WIDE" && x["consumer"] == "LDG" && x["role"] == "a1" && x["L"] == 5),
        "result_high.cells must explicitly pin IMAD.WIDE -> LDG a1 = 5"
    );
}

const K4L3_GUARDRAIL_KERNEL: &str = "\
.entry sm103a_k4l3_guardrails
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2R R4, SR_TID.X ;
    MOV R5, RZ ;
    LEA R6, R4, URZ, 0x0 ;
    LDS R8, [R6] ;
    IADD3 R7, PT, PT, R4, URZ, RZ ;
    LDS R9, [R7] ;
    IMAD R10, R4, 0x3, RZ ;
    LDS R11, [R10] ;
    LEA R12, R4, UR7, 0x4 ;
    STS.128 [R12+0x29400], RZ ;
    IADD3 R13, PT, PT, R4, URZ, RZ ;
    STS.128 [R13], RZ ;
    IMAD R16, R4, 0x3, RZ ;
    STS.128 [R16], RZ ;
    IMAD.WIDE R14, R4, R5, R2 ;
    LDG.E R18, desc[UR8][R14.64] ;
    LOP3.LUT R20, R4, 0xff, RZ, 0xc0, !PT ;
    VIADD R21, R20, 0x1 ;
    IMAD.SHL.U32 R22, R4, 0x2, RZ ;
    LOP3.LUT R23, R22, 0xff, RZ, 0xc0, !PT ;
    IADD3 R24, PT, PT, R8, R9, R11 ;
    IADD3 R25, PT, PT, R18, R21, R23 ;
    IADD3 R26, PT, PT, R24, R25, RZ ;
    STG.E desc[UR8][R2.64], R26 ;
    EXIT ;
.endentry
";

#[test]
fn sm103a_k4l3_lds_sts128_aliasing_guardrail_and_hw_levers_floors() {
    let env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_DEP_VERIFY", "1"),
    ];
    let (ok, fz, w, _, log) = build_sm103a(K4L3_GUARDRAIL_KERNEL, ISA_SM103A, &env);
    assert!(ok, "asm sm103a k4l3 guardrails failed:\n{log}");

    // K4-L3 LDS address floors: all 5 (5/4/0 @8w).
    assert_eq!(dist(&w, "LEA R6", "LDS R8"), 5, "K4L3-lea_lds must be 5:\n{w:?}");
    assert_eq!(dist(&w, "IADD3 R7", "LDS R9"), 5, "K4L3-iadd3_lds must be 5:\n{w:?}");
    assert_eq!(dist(&w, "IMAD R10", "LDS R11"), 5, "K4L3-imad_lds must be 5:\n{w:?}");

    // Guardrail 1: STS.128 MUST stay >= 5 (NEVER lowered to bare STS = 2!).
    assert_eq!(dist(&w, "LEA R12", "STS.128 [R12+0x29400]"), 5, "K4L3-e30-sts128 LEA->STS.128 must be 5:\n{w:?}");
    assert_eq!(dist(&w, "IADD3 R13", "STS.128 [R13]"), 5, "IADD3->STS.128 must stay 5:\n{w:?}");
    assert_eq!(dist(&w, "IMAD R16", "STS.128 [R16]"), 5, "IMAD->STS.128 must stay 5:\n{w:?}");

    // Guardrail 2a: signed IMAD.WIDE high-word -> LDG.E >= 5.
    assert_eq!(dist(&w, "IMAD.WIDE R14", "LDG.E R18"), 5, "signed IMAD.WIDE -> LDG.E must be 5:\n{w:?}");
    // Guardrail 2b: LOP3.LUT -> VIADD @ d0 >= 5.
    assert_eq!(dist(&w, "LOP3.LUT R20", "VIADD R21"), 5, "LOP3.LUT -> VIADD must be 5:\n{w:?}");
    // Guardrail 2c: IMAD.SHL -> LOP3 >= 5.
    assert_eq!(dist(&w, "IMAD.SHL.U32 R22", "LOP3.LUT R23"), 5, "IMAD.SHL -> LOP3 must be 5:\n{w:?}");

    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log}"
    );

    // Lowering STS.128 (0xe30), LOP3->VIADD, or IMAD.WIDE->LDG.E below 5 MUST be caught as
    // `below a table cell` (NOT merely a default!).
    for (label, needle, repl) in [
        ("0xe30 LEA->STS.128 S05->S04", "S05] LEA R12,", "S04] LEA R12,"),
        ("LOP3->VIADD S05->S04", "S05] LOP3.LUT R20,", "S04] LOP3.LUT R20,"),
        ("IMAD.WIDE->LDG.E S05->S02", "S05] IMAD.WIDE R14,", "S02] IMAD.WIDE R14,"),
        ("IMAD.SHL->LOP3 S05->S04", "S05] IMAD.SHL.U32 R22,", "S04] IMAD.SHL.U32 R22,"),
    ] {
        let broken = fz.replacen(needle, repl, 1);
        assert_ne!(broken, fz, "{label}: expected `{needle}` in:\n{fz}");
        let (vok, _, _, _, vlog) = build_sm103a(
            &broken,
            ISA_SM103A,
            &[("CUBIT_DEP_TABLE", "sm103a"), ("CUBIT_DEP_VERIFY", "1")],
        );
        assert!(vok, "{label}: {vlog}");
        assert!(
            vlog.contains("DEP_VERIFY 1 below a table cell"),
            "{label} must be caught as 1 below a table cell:\n{vlog}"
        );
    }

    // d1 exact-cycle checks:
    // (a) signed IMAD.WIDE [S01] + SHF [S03] -> LDG.E = 4 real cycles (< 5, must fail DEP_VERIFY; S01+S04 = 5 passes)
    // (c) IMAD.SHL.U32 [S01] + MOV [S02] -> LOP3.LUT = 3 real cycles (< 5, must fail DEP_VERIFY; S01+S04 = 5 passes)
    let d1_bad = "\
.entry sm103a_d1_guardrail
    .reg R0-R31
    .param ptr out
    [B------:R-:W0:Y:S04] LDCU.64 UR8, c[0x0][0x358] ;
    [B------:R-:W1:Y:S04] LDC.64 R2, c[0x0][0x380] ;
    [B------:R-:W2:Y:S04] S2R R4, SR_TID.X ;
    [B------:R-:W-:Y:S05] MOV R5, RZ ;
    [B-12---:R-:W-:-:S01] IMAD.WIDE R14, R4, R5, R2 ;
    [B------:R-:W-:-:S03] SHF.L.U32 R16, R4, 0x1, RZ ;
    [B0-----:R-:W3:Y:S04] LDG.E R18, desc[UR8][R14.64] ;
    [B------:R-:W-:-:S01] IMAD.SHL.U32 R22, R4, 0x2, RZ ;
    [B------:R-:W-:-:S02] MOV R24, R5 ;
    [B------:R-:W-:-:S05] LOP3.LUT R23, R22, 0xff, RZ, 0xc0, !PT ;
    [B---3--:R-:W-:-:S05] IADD3 R25, PT, PT, R18, R23, R16 ;
    [B------:R-:W-:-:S05] IADD3 R25, PT, PT, R25, R24, RZ ;
    [B------:R-:W-:Y:S04] STG.E desc[UR8][R2.64], R25 ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
";
    let (vok, _, _, _, vlog) = build_sm103a(
        d1_bad,
        ISA_SM103A,
        &[("CUBIT_DEP_TABLE", "sm103a"), ("CUBIT_DEP_VERIFY", "1")],
    );
    assert!(vok, "{vlog}");
    assert!(
        vlog.contains("DEP_VERIFY 2 below a table cell"),
        "both signed IMAD.WIDE[S01]+SHF[S03]->LDG.E (4<5) and IMAD.SHL[S01]+MOV[S02]->LOP3 (3<5) must be caught:\n{vlog}"
    );
    let d1_good = d1_bad
        .replace(":S03] SHF.L.U32", ":S04] SHF.L.U32")
        .replace(":S02] MOV R24", ":S04] MOV R24");
    let (vok2, _, _, _, vlog2) = build_sm103a(
        &d1_good,
        ISA_SM103A,
        &[("CUBIT_DEP_TABLE", "sm103a"), ("CUBIT_DEP_VERIFY", "1")],
    );
    assert!(vok2, "{vlog2}");
    assert!(
        vlog2.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "S01+S04=5 real cycles must clear DEP_VERIFY:\n{vlog2}"
    );

    // CUBIT_CELL_ROWS must refuse undercutting STS.128, IMAD.WIDE->LDG, LOP3->VIADD, and IMAD->LOP3.
    let dir = std::env::temp_dir().join(format!("sm103a_cr_{}_{}", std::process::id(), SCRATCH.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("k.sass");
    let out = dir.join("k.cubin");
    std::fs::write(&src, K4L3_GUARDRAIL_KERNEL).unwrap();
    for (p, c, role, l) in [
        ("LEA", "STS", "a0", 2u8),
        ("LEA", "STS", "a0", 4),
        ("IMAD.WIDE", "LDG", "a1", 2),
        ("IMAD.WIDE", "LDG", "a1h", 2),
        ("LOP3", "VIADD", "r1", 4),
        ("IMAD", "LOP3", "r1", 4),
    ] {
        let rf = dir.join(format!("refuse_{p}_{c}_{role}_{l}.json"));
        std::fs::write(
            &rf,
            format!(
                r#"{{"schema":"cubit-cell-rows-1","arch":"sm_103a","name":"bad","rows":[{{"kind":"trial","producer":"{p}","consumer":"{c}","role":"{role}","L":{l}}}]}}"#
            ),
        )
        .unwrap();
        let mut cenv = env.to_vec();
        cenv.push(("CUBIT_CELL_ROWS", rf.to_str().unwrap()));
        let (rok, rlog) = cubit(&["asm", "-t", ISA_SM103A, src.to_str().unwrap(), "-o", out.to_str().unwrap()], &cenv);
        assert!(!rok && rlog.contains("silicon note"), "{p} -> {c} {role} at {l} must be refused:\n{rlog}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm103a_variable_latency_excludes_fixed_latency_and_cs2r_producer_form_enforces_floor6() {
    const TABLE_SM120: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/dep_latency_sm120.json");
    const FIXED_LATENCY_BUG_OPS: [&str; 6] = ["CS2R", "I2FP", "VOTEU", "VOTE", "FRND", "UFLO"];

    let doc103: Value = serde_json::from_str(&std::fs::read_to_string(TABLE_PATH).unwrap()).unwrap();
    let doc120: Value = serde_json::from_str(&std::fs::read_to_string(TABLE_SM120).unwrap()).unwrap();
    let vl103: Vec<&str> = doc103["variable_latency"]
        .as_array()
        .expect("sm103a variable_latency")
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let vl120: Vec<&str> = doc120["variable_latency"]
        .as_array()
        .expect("sm120 variable_latency")
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();

    for op in FIXED_LATENCY_BUG_OPS {
        assert!(
            !vl103.contains(&op),
            "fixed-latency opcode {op} must NOT appear in tables/dep_latency_sm103a.json variable_latency (scheduling_pass assigns W-)"
        );
        assert!(
            !vl120.contains(&op),
            "fixed-latency opcode {op} must NOT appear in tables/dep_latency_sm120.json variable_latency"
        );
    }

    // 64-bit CS2R (without .32) carries producer_forms L=6 (> defaults.data=5) on sm_103a.
    let forms = doc103["producer_forms"]
        .as_array()
        .expect("sm103a table must carry producer_forms for 64-bit CS2R");
    assert!(
        forms.iter().any(|f| {
            f["producer"] == "CS2R"
                && f["without"] == serde_json::json!([".32"])
                && f["L"].as_u64() == Some(6)
        }),
        "missing 64-bit CS2R producer_form L=6 in sm103a producer_forms: {forms:?}"
    );

    // End-to-end sm_103a scheduling: I2FP, VOTEU, and 64-bit CS2R all get W- and MUST be
    // priced by dep_stall (never dropped to S01 with DEP_VERIFY [0,0,0,0]!).
    let kernel = "\
.entry sm103a_varlat_soundness_probe
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2R R4, SR_TID.X ;
    MOV R5, RZ ;
    I2FP.F32.S32 R6, R4 ;
    FMUL R7, R6, R5 ;
    ISETP.NE.U32.AND P0, PT, R4, RZ, PT ;
    VOTEU.ALL UP0, P0 ;
    @!UP0 ULEA UR6, UR8, URZ, 0x2 ;
    CS2R R20, SRZ ;
    IADD3 R22, PT, PT, R20, 0x1, RZ ;
    CS2R R24, SRZ ;
    IADD3 R26, PT, PT, R25, 0x1, RZ ;
    CS2R R28, SRZ ;
    STG.E.64 desc[UR8][R2.64], R28 ;
    CS2R.32 R16, SRZ ;
    MOV R17, R16 ;
    IADD3 R18, PT, PT, R7, R22, R26 ;
    IADD3 R19, PT, PT, R18, UR6, R17 ;
    STG.E desc[UR8][R2.64+0x8], R19 ;
    EXIT ;
.endentry
";
    let env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_DEP_VERIFY", "1"),
    ];
    let (ok, fz, w, _, log) = build_sm103a(kernel, ISA_SM103A, &env);
    assert!(ok, "asm sm103a varlat soundness probe failed:\n{log}");

    // I2FP -> FMUL must be >= 5 (was S01 on b9443184 when I2FP was in variable_latency).
    let i2fp_w = w.iter().find(|x| x.3.starts_with("I2FP.F32.S32 R6")).unwrap();
    assert!(i2fp_w.0.contains(":W-:"), "I2FP is fixed-latency W-: {i2fp_w:?}");
    assert!(dist(&w, "I2FP.F32.S32 R6", "FMUL R7") >= 5, "I2FP->FMUL must be >= 5:\n{w:?}");

    // VOTEU -> @!UP0 ULEA must be >= 5 (was S01 on b9443184 when VOTEU was in variable_latency).
    let voteu_w = w.iter().find(|x| x.3.starts_with("VOTEU.ALL UP0")).unwrap();
    assert!(voteu_w.0.contains(":W-:"), "VOTEU is fixed-latency W-: {voteu_w:?}");
    assert!(dist(&w, "VOTEU.ALL UP0", "@!UP0 ULEA UR6") >= 5, "VOTEU->@!UP0 must be >= 5:\n{w:?}");

    // 64-bit CS2R -> IADD3 (low & high) and STG.E.64 must be == 6 (producer_forms L=6 > default 5).
    for (prod, cons) in [
        ("CS2R R20, SRZ", "IADD3 R22"),
        ("CS2R R24, SRZ", "IADD3 R26"),
        ("CS2R R28, SRZ", "STG.E.64"),
    ] {
        let cw = w.iter().find(|x| x.3.starts_with(prod)).unwrap();
        assert!(cw.0.contains(":W-:"), "{prod} is fixed-latency W-: {cw:?}");
        assert_eq!(dist(&w, prod, cons), 6, "64-bit {prod} -> {cons} must be 6:\n{w:?}");
    }
    // 32-bit CS2R.32 -> MOV keeps defaults.data = 5 (not raised by 64-bit producer_form).
    assert_eq!(dist(&w, "CS2R.32 R16, SRZ", "MOV R17"), 4, "RD13 B300 silicon: CS2R.32 -> MOV must be 4:\n{w:?}");

    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log}"
    );

    // Lowering I2FP -> FMUL to S01 or 64-bit CS2R -> IADD3 to S05 MUST be caught by DEP_VERIFY.
    let bad_i2fp = fz.replacen("S05] I2FP.F32.S32 R6,", "S01] I2FP.F32.S32 R6,", 1);
    assert_ne!(bad_i2fp, fz, "expected S05 on I2FP in:\n{fz}");
    let (vok, _, _, _, vlog) = build_sm103a(
        &bad_i2fp,
        ISA_SM103A,
        &[("CUBIT_SYNC_CLASSES", "1"), ("CUBIT_DEP_TABLE", "sm103a"), ("CUBIT_DEP_VERIFY", "1")],
    );
    assert!(vok, "{vlog}");
    assert!(
        !vlog.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "DEP_VERIFY must catch I2FP -> FMUL at S01:\n{vlog}"
    );

    let bad_cs2r = fz.replacen("S06] CS2R R20, SRZ", "S05] CS2R R20, SRZ", 1);
    assert_ne!(bad_cs2r, fz, "expected S06 on 64-bit CS2R R20 in:\n{fz}");
    let (vok2, _, _, _, vlog2) = build_sm103a(
        &bad_cs2r,
        ISA_SM103A,
        &[("CUBIT_SYNC_CLASSES", "1"), ("CUBIT_DEP_TABLE", "sm103a"), ("CUBIT_DEP_VERIFY", "1")],
    );
    assert!(vok2, "{vlog2}");
    assert!(
        vlog2.contains("DEP_VERIFY 1 below a table cell"),
        "DEP_VERIFY must catch 64-bit CS2R -> IADD3 at S05 (< 6):\n{vlog2}"
    );
}

#[test]
fn sm103a_uniform_only_ldl_stl_address_operands_are_priced_and_waited() {
    let kernel = "\
.entry sm103a_ldl_stl_auri_probe
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2R R4, SR_TID.X ;
    UMOV UR4, 0x0 ;
    UMOV UR5, 0x10 ;
    ISETP.NE.U32.AND P2, PT, R4, RZ, PT ;
    @!P2 MOV R18, R4 ;
    ULEA UR6, UR5, UR4, 0x2 ;
    @!P2 LDL R20, [UR6] ;
    ULEA UR10, UR5, UR4, 0x2 ;
    STL.128 [UR10], R20 ;
    S2UR UR7, SR_CgaCtaId ;
    @!P2 LDL R23, [UR7+0x8] ;
    IADD3 R24, PT, PT, R20, R23, R18 ;
    STG.E desc[UR8][R2.64], R24 ;
    EXIT ;
.endentry
";
    let env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_DEP_VERIFY", "1"),
        ("CUBIT_VERIFY", "1"),
        ("CUBIT_VERIFY_FLOW", "1"),
    ];
    let (ok, fz, w, _, log) = build_sm103a(kernel, ISA_SM103A, &env);
    assert!(ok, "asm sm103a LDL/STL [UR] probe failed:\n{log}");

    // ULEA UR6 -> @!P2 LDL [UR6] and ULEA UR10 -> STL.128 [UR10] MUST be priced at >= 9
    // (uniform_alu_to_stage0 = 9 on sm_103a; silicon floor 8 + 1 margin).
    assert!(
        dist(&w, "ULEA UR6", "@!P2 LDL R20, [UR6]") >= 9,
        "ULEA UR6 -> LDL [UR6] must be priced (>= 9):\n{w:?}"
    );
    assert!(
        dist(&w, "ULEA UR10", "STL.128 [UR10]") >= 9,
        "ULEA UR10 -> STL.128 [UR10] must be priced (>= 9):\n{w:?}"
    );
    // S2UR UR7 -> @!P2 LDL [UR7+0x8] must carry a write barrier on S2UR, waited before/on LDL.
    let s2ur_w = w.iter().find(|x| x.3.starts_with("S2UR UR7")).unwrap();
    assert!(!s2ur_w.0.contains(":W-:"), "S2UR UR7 feeding LDL [UR7+0x8] must carry a write barrier: {s2ur_w:?}");
    let ldl_ur7 = w.iter().find(|x| x.3.starts_with("@!P2 LDL R23, [UR7+0x8]")).unwrap();
    let wb_char = s2ur_w.0.split(':').nth(2).unwrap().strip_prefix('W').unwrap();
    assert!(
        ldl_ur7.0.split(':').next().unwrap().contains(wb_char),
        "LDL [UR7+0x8] must wait S2UR UR7 write barrier W{wb_char}: s2ur={s2ur_w:?} ldl={ldl_ur7:?}"
    );
    assert!(
        log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"),
        "S2UR -> LDL [UR7+0x8] flow check failed:\n{log}"
    );
    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log}"
    );

    // Lowering ULEA UR6 -> LDL [UR6] or ULEA UR10 -> STL.128 [UR10] to S01 MUST be caught by DEP_VERIFY.
    let bad_ldl = fz.replacen("S09] ULEA UR6,", "S01] ULEA UR6,", 1);
    assert_ne!(bad_ldl, fz, "expected S09 on ULEA UR6 in:\n{fz}");
    let (vok1, _, _, _, vlog1) = build_sm103a(
        &bad_ldl,
        ISA_SM103A,
        &[("CUBIT_SYNC_CLASSES", "1"), ("CUBIT_DEP_TABLE", "sm103a"), ("CUBIT_DEP_VERIFY", "1")],
    );
    assert!(vok1, "{vlog1}");
    assert!(
        vlog1.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 1 below a default"),
        "DEP_VERIFY must catch lowered ULEA UR6 -> LDL [UR6]:\n{vlog1}"
    );

    let bad_stl = fz.replacen("S09] ULEA UR10,", "S01] ULEA UR10,", 1);
    assert_ne!(bad_stl, fz, "expected S09 on ULEA UR10 in:\n{fz}");
    let (vok2, _, _, _, vlog2) = build_sm103a(
        &bad_stl,
        ISA_SM103A,
        &[("CUBIT_SYNC_CLASSES", "1"), ("CUBIT_DEP_TABLE", "sm103a"), ("CUBIT_DEP_VERIFY", "1")],
    );
    assert!(vok2, "{vlog2}");
    assert!(
        vlog2.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 1 below a default"),
        "DEP_VERIFY must catch lowered ULEA UR10 -> STL.128 [UR10]:\n{vlog2}"
    );
}

#[test]
fn sm103a_carry_yield_guardrail_forbids_y_on_predicate_carry_holds() {
    // Reproduces the exact k4_deepgemm_mxfp8 carry chains (T1-BUG-04):
    //   @!P1 IADD3 R14, P2 -> @!P1 IADD3.X R15 (P2) @ d0 (S05)
    //   @!P0 IADD3 R12, P3 -> LDG -> @!P0 IADD3.X R13 (P3) @ d1 (S04)
    //   IADD3 R16, P2 -> LEA.HI.X.SX32 R17 (P2) @ d0 (S05)
    // plus an ordinary non-carry ALU hold (IMAD R28 -> IADD3 R29 @ S05) which keeps Y under
    // CUBIT_FLAG_RULE=none.
    let kernel = "\
.entry sm103a_carry_yield_probe
    .reg R0-R31
    .param ptr out
    LDCU.64 UR12, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    LDC.64 R12, c[0x0][0x398] ;
    LDC.64 R14, c[0x0][0x388] ;
    S2R R18, SR_TID.X ;
    UMOV UR6, 0x10 ;
    MOV R16, R18 ;
    MOV R17, RZ ;
    MOV R19, R18 ;
    ISETP.GT.U32.AND P1, PT, R18, 0x3f, PT ;
    ISETP.NE.U32.AND P0, PT, R18, 0x40, PT ;
    IADD3 R20, P2, PT, R18, UR6, RZ ;
    LEA.HI.X.SX32 R21, R20, RZ, 0x1, P2 ;
    @!P1 IADD3 R14, P2, PT, R19, R14, RZ ;
    @!P1 IADD3.X R15, PT, PT, RZ, R15, RZ, P2, !PT ;
    @!P0 IADD3 R12, P3, PT, R16, R12, RZ ;
    @!P1 LDG.E.U8.CONSTANT R22, desc[UR12][R14.64] ;
    @!P0 IADD3.X R13, PT, PT, R17, R13, RZ, P3, !PT ;
    IMAD R28, R18, 0x3, R21 ;
    IADD3 R29, PT, PT, R28, R15, R13 ;
    IADD3 R30, PT, PT, R29, R22, RZ ;
    STG.E desc[UR12][R2.64], R30 ;
    EXIT ;
.endentry
";

    for rule in ["none", "mma"] {
        let env = [
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_SCHED2_LOWER", "1"),
            ("CUBIT_FLAG_RULE", rule),
            ("CUBIT_DEP_VERIFY", "1"),
        ];
        let (ok, fz, w, _, log) = build_sm103a(kernel, ISA_SM103A, &env);
        assert!(ok, "asm sm103a carry yield probe ({rule}) failed:\n{log}");

        for carry_prod in [
            "IADD3 R20, P2,",
            "@!P1 IADD3 R14, P2,",
            "@!P0 IADD3 R12, P3,",
        ] {
            let pw = w
                .iter()
                .find(|x| x.3.starts_with(carry_prod))
                .unwrap_or_else(|| panic!("missing `{carry_prod}` in:\n{fz}"));
            assert!(
                pw.2 >= 3,
                "carry hold `{carry_prod}` should hold >= 3 cycles ({rule}): {pw:?}"
            );
            assert!(
                !pw.1,
                "T1-BUG-04 guardrail ({rule}): sm_103a carry hold `{carry_prod}` at S{:02} MUST be flagless (-), got Y:\n{fz}",
                pw.2
            );
        }

        // Plain non-carry ALU hold keeps Y under CUBIT_FLAG_RULE=none/mma (surgical guard).
        let imad_w = w.iter().find(|x| x.3.starts_with("IMAD R28,")).unwrap();
        assert!(imad_w.2 >= 3 && imad_w.2 < 12, "IMAD R28 stall={}", imad_w.2);
        assert!(
            imad_w.1,
            "non-carry IMAD R28 hold under CUBIT_FLAG_RULE={rule} should keep Y:\n{fz}"
        );

        assert!(
            log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
            "{log}"
        );
    }

    // SM120 is unaffected: CUBIT_FLAG_RULE=none keeps Y on fixed-latency holds at S03..S11.
    let env_sm120 = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_FLAG_RULE", "none"),
    ];
    let (ok120, fz120, w120, _, log120) = build_sm103a(kernel, ISA_SM120, &env_sm120);
    assert!(ok120, "asm sm120 carry yield probe failed:\n{log120}");
    let p120 = w120.iter().find(|x| x.3.starts_with("@!P1 IADD3 R14, P2,")).unwrap();
    assert!(
        p120.1,
        "SM120 CUBIT_FLAG_RULE=none must stay untouched (Y on S03..S11):\n{fz120}"
    );
}

#[test]
fn sm103a_carry_yield_survives_intervening_plop3_pt_dest_reader() {
    let env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_FLAG_RULE", "none"),
        ("CUBIT_DEP_VERIFY", "1"),
    ];

    // PLOP3.LUT P4, PT, P2, PT, PT reads P2 with PT in destination slot 1.
    // It must NOT kill live P2 before IADD3.X consumes P2 as carry-in.
    let pred_kill_kernel = "\
.entry repro_pred_kill
    .reg R0-R15
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2R R4, SR_TID.X ;
    MOV R5, R4 ;
    IADD3 R6, P2, PT, R4, 0x1, RZ ;
    PLOP3.LUT P4, PT, P2, PT, PT, 0xf0, 0x0 ;
    IADD3.X R7, PT, PT, RZ, R5, RZ, P2, !PT ;
    @P4 IADD3 R8, PT, PT, R6, R7, RZ ;
    STG.E desc[UR8][R2.64], R8 ;
    EXIT ;
.endentry
";
    let (ok1, fz1, w1, _, log1) = build_sm103a(pred_kill_kernel, ISA_SM103A, &env);
    assert!(ok1, "asm repro_pred_kill failed:\n{log1}");
    let iadd3_p2 = w1
        .iter()
        .find(|x| x.3.starts_with("IADD3 R6, P2, PT,"))
        .unwrap_or_else(|| panic!("missing IADD3 R6, P2, PT in:\n{fz1}"));
    assert!(iadd3_p2.2 >= 3, "IADD3 P2 carry hold stall should be >= 3: {iadd3_p2:?}");
    assert!(
        !iadd3_p2.1,
        "IADD3 P2 carry hold MUST be flagless (-) despite intervening PLOP3.LUT P4, PT, P2:\n{fz1}"
    );
    assert!(
        log1.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log1}"
    );

    // SM120 stays untouched under CUBIT_FLAG_RULE=none.
    let env_sm120 = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_FLAG_RULE", "none"),
    ];
    let (ok120, fz120, w120, _, log120) = build_sm103a(pred_kill_kernel, ISA_SM120, &env_sm120);
    assert!(ok120, "asm sm120 repro_pred_kill failed:\n{log120}");
    let p120 = w120.iter().find(|x| x.3.starts_with("IADD3 R6, P2, PT,")).unwrap();
    assert!(p120.1, "SM120 CUBIT_FLAG_RULE=none must keep Y:\n{fz120}");
}

#[test]
fn sm103a_carry_yield_survives_intervening_isetp_pt_dest_reader() {
    let env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_FLAG_RULE", "none"),
        ("CUBIT_DEP_VERIFY", "1"),
    ];

    // ISETP.GT.U32.AND P4, PT, R5, 0x3, P2 reads P2 with PT in destination slot 1.
    // It must NOT kill live P2 before @P2 IADD3 consumes P2 as a guard.
    let isetp_kill_kernel = "\
.entry repro_isetp_kill
    .reg R0-R15
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2R R4, SR_TID.X ;
    MOV R5, R4 ;
    ISETP.NE.U32.AND P2, PT, R4, RZ, PT ;
    ISETP.GT.U32.AND P4, PT, R5, 0x3, P2 ;
    @P2 IADD3 R6, PT, PT, R4, R5, RZ ;
    @P4 IADD3 R7, PT, PT, R6, R4, RZ ;
    STG.E desc[UR8][R2.64], R7 ;
    EXIT ;
.endentry
";
    let (ok2, fz2, w2, _, log2) = build_sm103a(isetp_kill_kernel, ISA_SM103A, &env);
    assert!(ok2, "asm repro_isetp_kill failed:\n{log2}");
    let isetp_p2 = w2
        .iter()
        .find(|x| x.3.starts_with("ISETP.NE.U32.AND P2, PT,"))
        .unwrap_or_else(|| panic!("missing ISETP.NE P2 in:\n{fz2}"));
    assert!(isetp_p2.2 >= 3, "ISETP P2 guard hold stall should be >= 3: {isetp_p2:?}");
    assert!(
        !isetp_p2.1,
        "ISETP P2 guard hold MUST be flagless (-) despite intervening ISETP.GT P4, PT, ..., P2:\n{fz2}"
    );
    let isetp_p4 = w2
        .iter()
        .find(|x| x.3.starts_with("ISETP.GT.U32.AND P4, PT,"))
        .unwrap_or_else(|| panic!("missing ISETP.GT P4 in:\n{fz2}"));
    assert!(!isetp_p4.1, "ISETP P4 guard hold MUST be flagless (-):\n{fz2}");
    assert!(
        log2.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log2}"
    );
}

const K4L4_CELL_IDS: [&str; 30] = [
    "K4L4_01_fmul2_f2fppack_r2",
    "K4L4_02_f2fpunpack_hadd2f32_r2",
    "K4L4_03_f2fppack_imad_r3",
    "K4L4_04_ffma2_mufu_r1",
    "K4L4_05_fadd2_fadd2_r1",
    "K4L4_06_fadd_fmul2_r2",
    "K4L4_07_viadd_viadd_r1",
    "K4L4_08_viadd_isetp_r0",
    "K4L4_09_viadd_r2ur_r1",
    "K4L4_10_imad_viadd_r1",
    "K4L4_11_hadd2f32_f2fppack_r1",
    "K4L4_12_f2fppack_hmul2_r1",
    "K4L4_13_fmnmx3_fmnmx3_r1",
    "K4L4_14_fmul2_imad_r3",
    "K4L4_15_lop3_isetp_r0",
    "K4L4_16_uiadd3_umov_u1",
    "K4L4_17_umov_umov_u1",
    "K4L4_18_uiadd3_uiadd3x_p",
    "K4L4_19_r2ur_umov_u1",
    "K4L4_20_hmul2_sts128_r1h",
    "K4L4_21_f2fppack_sts128_r1h",
    "K4L4_22_shf_f2fpunpack_r1",
    "K4L4_23_lop3_fsel_p",
    "K4L4_24_fadd_ffma_r1",
    "K4L4_25_i2fp_fmul_r1",
    "K4L4_26_voteu_uguard",
    "K4L4_27_cs2r_iadd3_r1",
    "K4L4_28_cs2r_hi_iadd3_r1",
    "K4L4_29_ushf_imad_u2",
    "K4L4_30_ulea_lds_u1",
];

#[test]
fn sm103a_table_carries_all_75_k4l_through_k4l4_cells_and_preserves_guardrails() {
    let text = std::fs::read_to_string(TABLE_PATH)
        .unwrap_or_else(|e| panic!("missing {TABLE_PATH}: {e}"));
    let doc: Value = serde_json::from_str(&text).expect("valid JSON");

    // 22 K4-L + 10 K4-L2 + 13 K4-L3 + 30 K4-L4 = 75 total source cells (252 exported rows).
    let k4l = doc["provenance"]["k4l_cells"].as_object().expect("provenance.k4l_cells");
    let k4l2 = doc["provenance"]["k4l2_cells"].as_object().expect("provenance.k4l2_cells");
    let k4l3 = doc["provenance"]["k4l3_cells"].as_object().expect("provenance.k4l3_cells");
    let k4l4 = doc["provenance"]["k4l4_cells"].as_object().expect("provenance.k4l4_cells");
    for id in K4L4_CELL_IDS {
        assert!(k4l4.contains_key(id), "missing K4-L4 cell {id} in provenance.k4l4_cells");
    }
    assert_eq!(k4l.len() + k4l2.len() + k4l3.len() + k4l4.len(), 75);

    let exp = &doc["provenance"]["k4l4_export"];
    assert_eq!(exp["source_cells"].as_u64(), Some(30));
    assert_eq!(exp["total_source_cells"].as_u64(), Some(75));
    assert_eq!(exp["exported_rows"].as_u64(), Some(90));
    assert_eq!(exp["total_exported_rows"].as_u64(), Some(252));
    assert_eq!(exp["unmeasured_bra_div_pairs"].as_u64(), Some(8));
    assert_eq!(exp["memcheck_errors"].as_u64(), Some(0));
    assert_eq!(exp["probe_new_xids"].as_u64(), Some(0));
    assert_eq!(
        exp["floors_sha256"].as_str(),
        Some("f29038b9cddb68018c21e7bd3a632cb54cae3a2d3b3bd4560318261d5ca65971")
    );

    // All 30 K4-L4 silicon cells + VOTEU uniform-guarded siblings present and silicon-locked.
    let cells = doc["cells"].as_array().expect("cells array");
    let find = |p: &str, c: &str, r: &str| {
        cells
            .iter()
            .find(|x| x["producer"] == p && x["consumer"] == c && x["role"] == r)
    };
    for (p, c, r, want) in [
        ("FMUL2", "F2FP.PACK", "r2", 5u64),
        ("F2FP.UNPACK", "HADD2.F32", "r2", 5),
        ("F2FP.PACK", "IMAD", "r3", 5),
        ("FFMA2", "MUFU", "r1", 4),
        ("FADD2", "FADD2", "r1", 4),
        ("FADD", "FMUL2", "r2", 4),
        ("VIADD", "VIADD", "r1", 4),
        ("VIADD", "ISETP", "r0", 5),
        ("VIADD", "R2UR", "r1", 5),
        ("IMAD", "VIADD", "r1", 4),
        ("HADD2.F32", "F2FP.PACK", "r1", 5),
        ("F2FP.PACK", "HMUL2", "r1", 5),
        ("FMNMX3", "FMNMX3", "r1", 4),
        ("FMUL2", "IMAD", "r3", 4),
        ("LOP3", "ISETP", "r0", 4),
        ("UIADD3", "UMOV", "u1", 6),
        ("UMOV", "UMOV", "u1", 1),
        ("UIADD3", "UIADD3.X", "p", 4),
        ("R2UR", "UMOV", "u1", 10),
        ("HMUL2", "STS", "r1h", 2),
        ("F2FP.PACK", "STS", "r1h", 2),
        ("SHF", "F2FP.UNPACK", "r1", 4),
        ("LOP3", "FSEL", "p", 4),
        ("FADD", "FFMA", "r1", 4),
        ("I2FP", "FMUL", "r1", 5),
        ("VOTEU", "UIADD3", "g", 5),
        ("VOTEU", "ULEA", "g", 5),
        ("VOTEU", "UMOV", "g", 5),
        ("VOTEU", "ULOP3", "g", 5),
        ("VOTEU", "USHF", "g", 5),
        ("VOTEU", "UIMAD", "g", 5),
        ("VOTEU", "BRA", "gc", 5),
        ("CS2R", "IADD3", "r1", 6),
        ("CS2R", "IADD3", "r1h", 6),
        ("USHF", "IMAD", "u2", 6),
        ("ULEA", "LDS", "u1", 8),
        // Guardrails MUST stay locked at 5:
        ("LEA", "STS", "a0", 5),
        ("IADD3", "STS", "a0", 5),
        ("IMAD", "STS", "a0", 5),
        ("IMAD.WIDE", "LDG", "a1", 5),
        ("IMAD.WIDE", "LDG", "a1h", 5),
        ("LOP3", "VIADD", "r1", 5),
        ("IMAD", "LOP3", "r1", 5),
    ] {
        let cell = find(p, c, r).unwrap_or_else(|| panic!("missing sm_103a cell {p} -> {c} {r}"));
        assert_eq!(cell["L"].as_u64(), Some(want), "{p} -> {c} {r} must be {want}");
        assert!(
            cell["silicon"].as_str().is_some_and(|s| !s.is_empty()),
            "{p} -> {c} {r} must carry a silicon lock note"
        );
    }

    // All 8 unmeasured BRA.DIV exclusions preserved untouched.
    let pairs = doc["provenance"]["unmeasured_exclusions"]["pairs"]
        .as_array()
        .expect("unmeasured_exclusions.pairs");
    assert_eq!(pairs.len(), 8);
}

#[test]
fn sm103a_k4l4_schedules_new_floors_and_preserves_sts128_a0_vs_r1h_split() {
    let kernel = "\
.entry sm103a_k4l4_floor_probe
    .reg R0-R39
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2R R4, SR_TID.X ;
    MOV R5, R4 ;
    MOV R16, R4 ;
    MOV R17, R5 ;
    MOV R18, R4 ;
    MOV R19, R5 ;
    MOV R28, R4 ;
    MOV R29, R5 ;
    UMOV UR10, 0x10 ;
    UMOV UR11, UR10 ;
    UIADD3 UR12, UPT, UPT, UR11, 0x7, URZ ;
    UMOV UR13, UR12 ;
    UIADD3 UR14, UP0, UPT, UR13, UR10, URZ ;
    UIADD3.X UR15, UPT, UPT, URZ, UR10, URZ, UP0, !UPT ;
    R2UR UR16, R4 ;
    UMOV UR17, UR16 ;
    USHF.L.U32 UR18, UR17, 0x1, URZ ;
    IMAD R6, R4, UR18, R5 ;
    ULEA UR19, UR15, URZ, 0x2 ;
    LDS R7, [R4+UR19] ;
    FFMA2 R20, R16.F32x2.HI_LO, R18.F32, R19.F32 ;
    MUFU.EX2 R21, R20 ;
    FADD2 R22, R16.F32x2.HI_LO, R18.F32x2.HI_LO ;
    FADD2 R23, R22.F32x2.HI_LO, R18.F32x2.HI_LO ;
    FADD.FTZ R24, R16, R18 ;
    FMUL2 R25, R16.F32x2.HI_LO, R24.F32 ;
    FADD.FTZ R26, R16, R17 ;
    FFMA R27, R26, R18, R19 ;
    IMAD R30, R4, 0x3, R5 ;
    VIADD R31, R30, 0x7 ;
    VIADD R32, R31, 0x3 ;
    ISETP.GE.U32.AND P4, PT, R32, R5, PT ;
    VIADD R33, R4, 0x5 ;
    R2UR UR20, R33 ;
    FMNMX3 R34, R16, R17, R18, !PT ;
    FMNMX3 R35, R34, R17, R19, !PT ;
    FMUL2 R36, R16.F32x2.HI_LO, R18.F32 ;
    IMAD.MOV.U32 R37, RZ, RZ, R36 ;
    LOP3.LUT R38, R4, R5, RZ, 0x3c, !PT ;
    ISETP.NE.U32.AND P5, PT, R38, R6, PT ;
    LOP3.LUT P1, RZ, R4, 0x1, RZ, 0xc0, !PT ;
    FSEL R39, R16, R18, P1 ;
    SHF.R.U32.HI R8, R28, 0x8, R28 ;
    F2FP.F16.E4M3.UNPACK_B R9, R8 ;
    I2FP.F32.S32 R10, R4 ;
    FMUL R11, R10, R18 ;
    VOTEU.ALL UP1, P4 ;
    @UP1 UIADD3 UR21, UPT, UPT, UR20, UR10, URZ ;
    LEA R12, R4, URZ, 0x4 ;
    STS.128 [R12], R20 ;
    HMUL2.BF16_V2 R21, R29, R29 ;
    STS.128 [R12+0x10], R20 ;
    F2FP.BF16.F32.PACK_AB R21, R16, R17 ;
    STS.128 [R12+0x20], R20 ;
    IADD3 R13, PT, PT, R7, R21, R23 ;
    IADD3 R14, PT, PT, R25, R27, R35 ;
    IADD3 R15, PT, PT, R37, R39, R9 ;
    IADD3 R13, PT, PT, R13, R14, R15 ;
    IADD3 R13, PT, PT, R13, UR21, R11 ;
    STG.E desc[UR8][R2.64], R13 ;
    EXIT ;
.endentry
";
    let env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_DEP_VERIFY", "1"),
    ];
    let (ok, _fz, w, _, log) = build_sm103a(kernel, ISA_SM103A, &env);
    assert!(ok, "asm sm103a K4-L4 floor probe failed:\n{log}");

    // Tightened uniform & cross-domain K4-L4 floors:
    assert_eq!(dist(&w, "UMOV UR10", "UMOV UR11"), 1, "K4L4_17 UMOV->UMOV u1 = 1:\n{w:?}");
    assert_eq!(dist(&w, "UIADD3 UR12", "UMOV UR13"), 6, "K4L4_16 UIADD3->UMOV u1 = 6:\n{w:?}");
    assert_eq!(dist(&w, "UIADD3 UR14, UP0", "UIADD3.X UR15"), 4, "K4L4_18 UIADD3->UIADD3.X p = 4:\n{w:?}");
    assert_eq!(dist(&w, "R2UR UR16", "UMOV UR17"), 10, "K4L4_19 R2UR->UMOV u1 = 10:\n{w:?}");
    assert_eq!(dist(&w, "USHF.L.U32 UR18", "IMAD R6"), 6, "K4L4_29 USHF->IMAD u2 = 6:\n{w:?}");
    assert_eq!(dist(&w, "ULEA UR19", "LDS R7"), 8, "K4L4_30 ULEA->LDS u1 = 8:\n{w:?}");

    // Tightened FP32x2 / VIADD / FMNMX3 / predicate / SHF K4-L4 floors:
    assert_eq!(dist(&w, "FFMA2 R20", "MUFU.EX2 R21"), 4, "K4L4_04 FFMA2->MUFU r1 = 4:\n{w:?}");
    assert_eq!(dist(&w, "FADD2 R22", "FADD2 R23"), 4, "K4L4_05 FADD2->FADD2 r1 = 4:\n{w:?}");
    assert_eq!(dist(&w, "FADD.FTZ R24", "FMUL2 R25"), 4, "K4L4_06 FADD->FMUL2 r2 = 4:\n{w:?}");
    assert_eq!(dist(&w, "FADD.FTZ R26", "FFMA R27"), 4, "K4L4_24 FADD->FFMA r1 = 4:\n{w:?}");
    assert_eq!(dist(&w, "IMAD R30", "VIADD R31"), 4, "K4L4_10 IMAD->VIADD r1 = 4:\n{w:?}");
    assert_eq!(dist(&w, "VIADD R31", "VIADD R32"), 4, "K4L4_07 VIADD->VIADD r1 = 4:\n{w:?}");
    assert_eq!(dist(&w, "VIADD R32", "ISETP.GE.U32.AND P4"), 5, "K4L4_08 VIADD->ISETP r0 = 5:\n{w:?}");
    assert_eq!(dist(&w, "VIADD R33", "R2UR UR20"), 5, "K4L4_09 VIADD->R2UR r1 = 5:\n{w:?}");
    assert_eq!(dist(&w, "FMNMX3 R34", "FMNMX3 R35"), 4, "K4L4_13 FMNMX3->FMNMX3 r1 = 4:\n{w:?}");
    assert_eq!(dist(&w, "FMUL2 R36", "IMAD.MOV.U32 R37"), 4, "K4L4_14 FMUL2->IMAD r3 = 4:\n{w:?}");
    assert_eq!(dist(&w, "LOP3.LUT R38", "ISETP.NE.U32.AND P5"), 4, "K4L4_15 LOP3->ISETP r0 = 4:\n{w:?}");
    assert_eq!(dist(&w, "LOP3.LUT P1", "FSEL R39"), 4, "K4L4_23 LOP3->FSEL p = 4:\n{w:?}");
    assert_eq!(dist(&w, "SHF.R.U32.HI R8", "F2FP.F16.E4M3.UNPACK_B R9"), 4, "K4L4_22 SHF->F2FP.UNPACK r1 = 4:\n{w:?}");
    assert_eq!(dist(&w, "I2FP.F32.S32 R10", "FMUL R11"), 5, "K4L4_25 I2FP->FMUL r1 = 5:\n{w:?}");
    assert_eq!(dist(&w, "VOTEU.ALL UP1", "@UP1 UIADD3 UR21"), 5, "K4L4_26 VOTEU->@UP UIADD3 g = 5:\n{w:?}");

    // STS.128 split: address a0 MUST stay locked at 5 while upper store data r1h tightens to 2!
    assert_eq!(dist(&w, "LEA R12", "STS.128 [R12], R20"), 5, "STS.128 a0 MUST stay locked at 5:\n{w:?}");
    assert_eq!(dist(&w, "HMUL2.BF16_V2 R21", "STS.128 [R12+0x10]"), 2, "K4L4_20 HMUL2->STS.128 r1h = 2:\n{w:?}");
    assert_eq!(dist(&w, "F2FP.BF16.F32.PACK_AB R21", "STS.128 [R12+0x20]"), 2, "K4L4_21 F2FP.PACK->STS.128 r1h = 2:\n{w:?}");

    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log}"
    );

    // CUBIT_CELL_ROWS must refuse undercutting newly silicon-locked K4-L4 cells.
    let dir = std::env::temp_dir().join(format!("sm103a_k4l4_cr_{}_{}", std::process::id(), SCRATCH.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("k.sass");
    let out = dir.join("k.cubin");
    std::fs::write(&src, kernel).unwrap();
    for (p, c, role, l) in [
        ("UIADD3", "UMOV", "u1", 5u8),
        ("ULEA", "LDS", "u1", 7),
        ("VOTEU", "UIADD3", "g", 4),
        ("CS2R", "IADD3", "r1", 5),
        ("LEA", "STS", "a0", 2),
    ] {
        let rf = dir.join(format!("refuse_{p}_{c}_{role}_{l}.json"));
        std::fs::write(
            &rf,
            format!(
                r#"{{"schema":"cubit-cell-rows-1","arch":"sm_103a","name":"bad","rows":[{{"kind":"trial","producer":"{p}","consumer":"{c}","role":"{role}","L":{l}}}]}}"#
            ),
        )
        .unwrap();
        let mut cenv = env.to_vec();
        cenv.push(("CUBIT_CELL_ROWS", rf.to_str().unwrap()));
        let (rok, rlog) = cubit(&["asm", "-t", ISA_SM103A, src.to_str().unwrap(), "-o", out.to_str().unwrap()], &cenv);
        assert!(!rok && rlog.contains("silicon note"), "{p} -> {c} {role} at {l} must be refused:\n{rlog}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm103a_table_carries_conservative_pred_to_voteu_floor_13_cells() {
    let text = std::fs::read_to_string(TABLE_PATH)
        .unwrap_or_else(|e| panic!("missing {TABLE_PATH}: {e}"));
    let doc: Value = serde_json::from_str(&text).expect("valid JSON");
    let cells = doc["cells"].as_array().expect("cells array");
    for prod in ["ISETP", "FSETP", "DSETP", "HSETP2", "PLOP3", "ELECT", "LOP3"] {
        let cell = cells
            .iter()
            .find(|x| x["producer"] == prod && x["consumer"] == "VOTEU" && x["role"] == "p")
            .unwrap_or_else(|| panic!("missing conservative {prod} -> VOTEU p cell in {TABLE_PATH}"));
        assert_eq!(cell["L"].as_u64(), Some(13), "{prod} -> VOTEU p must be L=13");
        if prod == "ISETP" {
            // A112 K4-L Phase 2 upgraded `ISETP -> VOTEU p = 13` to silicon-measured provenance.
            assert!(
                cell.get("silicon").is_some(),
                "ISETP -> VOTEU p must carry K4-L Phase 2 silicon provenance: {cell}"
            );
        } else {
            assert!(
                cell.get("silicon").is_none(),
                "{prod} -> VOTEU p must NOT claim a K4-L silicon sweep (omit `silicon` field): {cell}"
            );
            let basis = cell["basis"].as_str().unwrap_or("");
            assert!(
                basis.contains("ptxas=13") && basis.contains("conservative soundness floor"),
                "{prod} -> VOTEU p basis must honestly document conservative ptxas=13 floor: {basis:?}"
            );
        }
    }
    // K4-L..K4-L4 silicon-swept source cell count stays honestly at 75.
    assert_eq!(doc["provenance"]["k4l4_export"]["total_source_cells"].as_u64(), Some(75));
}

#[test]
fn sm103a_isetp_to_voteu_enforces_13_cycles_and_no_y_in_scheduler() {
    // Reproduces the live sm_103a k3_fullreg_prefill S2_lower sequence:
    //   ISETP.LT.AND P2, PT, R24, UR6, PT -> VOTEU.ALL UP0, P2 -> @!UP0 ULEA UR6 -> @!P2 LDL R20, [UR6]
    // plus d1 separation and sibling predicate producers (FSETP, DSETP, HSETP2, PLOP3).
    let kernel = "\
.entry sm103a_voteu_pred_floor_probe
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2R R24, SR_TID.X ;
    UMOV UR6, 0x10 ;
    MOV R4, R24 ;
    MOV R5, R24 ;
    MOV R6, R24 ;
    MOV R7, R24 ;
    ISETP.LT.AND P2, PT, R24, UR6, PT ;
    VOTEU.ALL UP0, P2 ;
    @!UP0 ULEA UR6, UR8, URZ, 0x2 ;
    @!P2 LDL R20, [UR6] ;
    ISETP.NE.U32.AND P3, PT, R24, RZ, PT ;
    MOV R12, R24 ;
    VOTEU.ALL UP1, P3 ;
    FSETP.GT.FTZ.AND P4, PT, R4, RZ, PT ;
    VOTEU.ALL UP2, P4 ;
    DSETP.GT.AND P5, PT, R4, R6, PT ;
    VOTEU.ALL UP3, P5 ;
    HSETP2.GT.AND P6, PT, R4, R5, PT ;
    VOTEU.ALL UP4, P6 ;
    PLOP3.LUT P1, PT, P2, P3, PT, 0x80, 0x0 ;
    VOTEU.ALL UP5, P1 ;
    @UP1 UMOV UR10, 0x1 ;
    @UP2 UMOV UR11, 0x2 ;
    @UP3 UMOV UR12, 0x3 ;
    @UP4 UMOV UR13, 0x4 ;
    @UP5 UMOV UR14, 0x5 ;
    IADD3 R26, PT, PT, R20, UR10, R12 ;
    IADD3 R27, PT, PT, R26, UR11, RZ ;
    IADD3 R27, PT, PT, R27, UR12, RZ ;
    IADD3 R28, PT, PT, R27, UR13, RZ ;
    IADD3 R28, PT, PT, R28, UR14, RZ ;
    STG.E desc[UR8][R2.64], R28 ;
    EXIT ;
.endentry
";
    for extra in [
        vec![],
        vec![("CUBIT_SCHED2_MEMSTALL", "table"), ("CUBIT_SCHED2_LOWER", "1"), ("CUBIT_FLAG_RULE", "none")],
    ] {
        let mut env = vec![
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_DEP_VERIFY", "1"),
        ];
        env.extend(extra.iter().copied());
        let (ok, fz, w, _, log) = build_sm103a(kernel, ISA_SM103A, &env);
        assert!(ok, "asm sm103a VOTEU probe failed ({extra:?}):\n{log}");

        // Every producer -> VOTEU.ALL UPn, Pm MUST hold >= 13 effective cycles and be flagless (no-Y).
        for (prod, cons) in [
            ("ISETP.LT.AND P2,", "VOTEU.ALL UP0, P2"),
            ("ISETP.NE.U32.AND P3,", "VOTEU.ALL UP1, P3"),
            ("FSETP.GT.FTZ.AND P4,", "VOTEU.ALL UP2, P4"),
            ("DSETP.GT.AND P5,", "VOTEU.ALL UP3, P5"),
            ("HSETP2.GT.AND P6,", "VOTEU.ALL UP4, P6"),
            ("PLOP3.LUT P1,", "VOTEU.ALL UP5, P1"),
        ] {
            let d = dist(&w, prod, cons);
            assert!(d >= 13, "{prod} -> {cons} dist={d} < 13 ({extra:?}):\n{fz}");
            let pw = w.iter().find(|x| x.3.starts_with(prod)).unwrap();
            if pw.2 >= 3 {
                assert!(!pw.1, "{prod} feeding {cons} must be flagless ({extra:?}): {pw:?}\n{fz}");
            }
        }
        assert!(
            log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
            "{log}"
        );

        // Lowering ISETP.LT.AND P2 -> VOTEU.ALL UP0, P2 from S13 to S05 or S12 MUST be caught
        // as `1 below a table cell` by CUBIT_DEP_VERIFY=1.
        if extra.is_empty() {
            for bad_s in ["S05", "S12"] {
                let broken = fz.replacen(
                    "S13] ISETP.LT.AND P2,",
                    &format!("{bad_s}] ISETP.LT.AND P2,"),
                    1,
                );
                assert_ne!(broken, fz, "expected S13 on ISETP.LT.AND P2 in:\n{fz}");
                let (vok, _, _, _, vlog) = build_sm103a(
                    &broken,
                    ISA_SM103A,
                    &[("CUBIT_SYNC_CLASSES", "1"), ("CUBIT_DEP_TABLE", "sm103a"), ("CUBIT_DEP_VERIFY", "1")],
                );
                assert!(vok, "{bad_s}: {vlog}");
                assert!(
                    vlog.contains("DEP_VERIFY 1 below a table cell"),
                    "DEP_VERIFY must catch ISETP -> VOTEU lowered to {bad_s} as below a table cell:\n{vlog}"
                );
            }
        }
    }
}

#[test]
fn sm103a_async_tcgen05_utcqmma_not_capped_by_sync_mma_spacing_16() {
    let text = std::fs::read_to_string(TABLE_PATH).expect("read dep_latency_sm103a.json");
    let doc: Value = serde_json::from_str(&text).expect("valid JSON");
    let mma_res = doc["resources"]
        .as_array()
        .expect("resources array")
        .iter()
        .find(|r| r["name"] == "mma")
        .expect("mma resource");
    let members: Vec<&str> = mma_res["members"]
        .as_array()
        .expect("mma members")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    // Warp-synchronous HMMA/QMMA/IMMA/DMMA keep spacing 16, whereas Blackwell tcgen05
    // asynchronous UTCQMMA/UTCHMMA are single-thread descriptor-issued back-to-back at S01/S02
    // (putting UTCQMMA in spacing=16 makes adjacent UTCQMMA unschedulable since max stall is S15).
    assert_eq!(mma_res["spacing"], 16);
    assert!(members.contains(&"HMMA") && members.contains(&"QMMA"));
    assert!(
        !members.contains(&"UTCQMMA") && !members.contains(&"UTCHMMA"),
        "async tcgen05 UTCQMMA/UTCHMMA must not be placed in sync mma spacing=16 resource: {members:?}"
    );
    // Async tcgen05 UTCQMMA is excluded from warp-synchronous mma.classes (priced via explicit
    // cells and domain-typed uniform defaults instead of defaults.mma_input = 7).
    let mma_classes: Vec<&str> = doc["mma"]["classes"]
        .as_array()
        .expect("mma.classes")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        !mma_classes.contains(&"UTCQMMA"),
        "async tcgen05 UTCQMMA must not be in warp-sync mma.classes: {mma_classes:?}"
    );

    // Adjacent UTCQMMA instructions (as emitted by ptxas at S01 in tcgen05 kernels) must
    // assemble cleanly under CUBIT_SCHED2=1 CUBIT_SCHED2_LAT=sm103a with 0 resource violations.
    let tcgen05_kernel = "\
.entry sm103a_utcqmma_back_to_back
    .reg R0-R15
    .param ptr out
    UMOV UR8, 0x0 ;
    UMOV UR10, 0x0 ;
    UMOV UR14, 0x0 ;
    UMOV UR24, 0x0 ;
    UMOV UR32, 0x0 ;
    UMOV UR34, 0x0 ;
    UMOV UR36, 0x0 ;
    UMOV UR38, 0x0 ;
    UMOV UR72, 0x0 ;
    UMOV UR73, 0x0 ;
    UMOV UR74, 0x0 ;
    UMOV UR75, 0x0 ;
    UTCQMMA gdesc[UR38], gdesc[UR36], tmem[UR24], tmem[UR74], idesc[UR75], tmem[UR14], UPT ;
    UTCQMMA gdesc[UR34], gdesc[UR32], tmem[UR24], tmem[UR72], idesc[UR73], tmem[UR14], UPT ;
    EXIT ;
.endentry
";
    let env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_DEP_VERIFY", "1"),
    ];
    let (ok, _fz, w, _, log) = build_sm103a(tcgen05_kernel, ISA_SM103A, &env);
    assert!(ok, "adjacent UTCQMMA must assemble under CUBIT_SCHED2_LAT=sm103a:\n{log}");
    assert!(
        log.contains("0 below a resource spacing"),
        "adjacent UTCQMMA must have 0 resource-spacing findings:\n{log}"
    );
    let u0 = w.iter().position(|x| x.3.starts_with("UTCQMMA gdesc[UR38]")).unwrap();
    assert!(w[u0].2 <= 2, "adjacent UTCQMMA should not be inflated to S15: {:?}", w[u0]);

    // Frozen ptxas-style S01 back-to-back UTCQMMA must pass DEP_VERIFY with 0 resource findings.
    let frozen_s01 = "\
.entry sm103a_utcqmma_frozen_s01
    .reg R0-R15
    .param ptr out
    [B------:R-:W-:-:S01] UTCQMMA gdesc[UR38], gdesc[UR36], tmem[UR24], tmem[UR74], idesc[UR75], tmem[UR14], UPT ;
    [B------:R-:W-:-:S01] UTCQMMA gdesc[UR34], gdesc[UR32], tmem[UR24], tmem[UR72], idesc[UR73], tmem[UR14], UPT ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let (fok, _, _, _, flog) = build_sm103a(
        frozen_s01,
        ISA_SM103A,
        &[("CUBIT_DEP_TABLE", "sm103a"), ("CUBIT_DEP_VERIFY", "1")],
    );
    assert!(fok, "{flog}");
    assert!(
        flog.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "frozen S01 UTCQMMA->UTCQMMA must clear DEP_VERIFY cleanly:\n{flog}"
    );

    // Warp-synchronous HMMA -> HMMA must still be caught at distance < 16.
    let sync_hmma_bad = "\
.entry sm103a_hmma_spacing_still_16
    .reg R0-R15
    .param ptr out
    [B------:R-:W-:-:S04] HMMA.16816.F32 R4, R8, R12, R4 ;
    [B------:R-:W-:-:S05] HMMA.16816.F32 R0, R8, R12, R0 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let (hok, _, _, _, hlog) = build_sm103a(
        sync_hmma_bad,
        ISA_SM103A,
        &[("CUBIT_DEP_TABLE", "sm103a"), ("CUBIT_DEP_VERIFY", "1")],
    );
    assert!(hok, "{hlog}");
    assert!(
        hlog.contains("1 below a resource spacing"),
        "sync HMMA->HMMA at S04 must still trigger mma spacing 16:\n{hlog}"
    );
}

#[test]
fn sm103a_table_carries_r2ur_and_ualu_to_tcgen05_and_tma_cells() {
    let text = std::fs::read_to_string(TABLE_PATH)
        .unwrap_or_else(|e| panic!("missing {TABLE_PATH}: {e}"));
    let doc: Value = serde_json::from_str(&text).expect("valid JSON");
    let cells = doc["cells"].as_array().expect("cells array");

    // 726 prior cells + A102/A103 (+146 -> 872) + A106 K4-L (-1 mis-roled UTCBAR u1 + 11 measured -> 882)
    // + A112 K4-L Phase 2 (+15 new + 1 upgraded silicon -> 897) + 8 FHADD (-> 905)
    // + 7 RD7 MOV->FP32 (-> 912) + 4 live B300 EP2 MegaMoE silicon cells (-> 916)
    // + 5 B300 silicon floors (F2FP/F2FP.PACK->STTM r1=4, LOP3->STS a0/r1=3, UISETP->SYNCS g=11 -> 921)
    // + 29 RD9 5-tier tcgen05 UR/UP cells (A129 -> 950).
    assert_eq!(cells.len(), 993, "expected 993 cells in {TABLE_PATH}, got {}", cells.len());
    let keys: Vec<(&str, &str, &str)> = cells
        .iter()
        .map(|c| {
            (
                c["producer"].as_str().expect("producer"),
                c["consumer"].as_str().expect("consumer"),
                c["role"].as_str().expect("role"),
            )
        })
        .collect();
    let mut sorted_keys = keys.clone();
    sorted_keys.sort();
    assert_eq!(keys, sorted_keys, "{TABLE_PATH} cells must stay strictly sorted by (producer, consumer, role)");
    sorted_keys.dedup();
    assert_eq!(sorted_keys.len(), 993, "{TABLE_PATH} must have 0 duplicate (producer, consumer, role) cells");

    // K4-L..K4-L4 source-cell provenance stays honestly unchanged at 75 source cells / 252 rows.
    let exp = &doc["provenance"]["k4l4_export"];
    assert_eq!(exp["source_cells"].as_u64(), Some(30));
    assert_eq!(exp["total_source_cells"].as_u64(), Some(75));
    assert_eq!(exp["exported_rows"].as_u64(), Some(90));
    assert_eq!(exp["total_exported_rows"].as_u64(), Some(252));

    let find = |p: &str, c: &str, r: &str| {
        cells
            .iter()
            .find(|x| x["producer"] == p && x["consumer"] == c && x["role"] == r)
    };

    // Exact 27 silicon-measured cells carrying explicit "silicon" provenance (25 prior + ULEA/ULOP3 -> UTCQMMA u0 upgraded in A129).
    const MEASURED_27: [(&str, &str, &str, u64); 27] = [
        ("R2UR", "LDTM", "u1", 13),
        ("R2UR", "UBLKCP", "u0", 7),
        ("R2UR", "UBLKCP", "u1", 13),
        ("R2UR", "UTCATOMSWS", "u1", 13),
        ("R2UR", "UTCBAR", "u0", 13),
        ("R2UR", "UTCCP", "u0", 13),
        ("R2UR", "UTCCP", "u1", 8),
        ("R2UR", "UTCHMMA", "u0", 13),
        ("R2UR", "UTCHMMA", "u1", 8),
        ("R2UR", "UTCHMMA", "u2", 7),
        ("R2UR", "UTCHMMA", "u4", 6),
        ("R2UR", "UTCQMMA", "u0", 13),
        ("R2UR", "UTCQMMA", "u2", 7),
        ("R2UR", "UTCQMMA", "u4", 6),
        ("R2UR", "UTMALDG", "u0", 8),
        ("R2UR", "UTMALDG", "u1", 13),
        ("R2UR", "UTMASTG", "u0", 8),
        ("R2UR", "UTMASTG", "u1", 13),
        ("UIADD3", "LDTM", "u1", 9),
        ("UIADD3", "UBLKCP", "u1", 9),
        ("UIADD3", "UTCBAR", "u0", 9),
        ("UIADD3", "UTCCP", "u0", 9),
        ("UIADD3", "UTCHMMA", "u0", 9),
        ("UIADD3", "UTCQMMA", "u0", 9),
        ("UIADD3", "UTMALDG", "u1", 9),
        ("ULEA", "UTCQMMA", "u0", 9),
        ("ULOP3", "UTCQMMA", "u0", 9),
    ];
    for (p, c, r, want) in MEASURED_27 {
        let cell = find(p, c, r).unwrap_or_else(|| panic!("missing measured cell {p} -> {c} {r}"));
        assert_eq!(cell["L"].as_u64(), Some(want), "{p} -> {c} {r} must be L={want}");
        assert!(
            cell["silicon"].as_str().is_some_and(|s| !s.is_empty()),
            "measured cell {p} -> {c} {r} must carry non-empty silicon provenance: {cell}"
        );
    }

    // Exact 21 remaining conservative sibling cells omitting "silicon" and stating conservative soundness floor
    // (mis-roled R2UR -> UTCBAR u1=13 replaced by K4-L silicon-measured R2UR -> UTCBAR u2=8 in A106;
    // ULEA/ULOP3 -> UTCQMMA u0 upgraded to RD9 silicon-measured in A129).
    const CONSERVATIVE_21: [(&str, &str, &str, u64); 21] = [
        ("R2UR", "UBLKCP", "u2", 13),
        ("R2UR", "UTCHMMA", "u3", 13),
        ("R2UR", "UTCIMMA", "u0", 13),
        ("R2UR", "UTCIMMA", "u1", 13),
        ("R2UR", "UTCIMMA", "u2", 13),
        ("R2UR", "UTCIMMA", "u3", 13),
        ("R2UR", "UTCIMMA", "u4", 13),
        ("R2UR", "UTCMMA", "u0", 13),
        ("R2UR", "UTCMMA", "u1", 13),
        ("R2UR", "UTCMMA", "u2", 13),
        ("R2UR", "UTCMMA", "u3", 13),
        ("R2UR", "UTCMMA", "u4", 13),
        ("R2UR", "UTCQMMA", "u1", 13),
        ("R2UR", "UTCQMMA", "u3", 13),
        ("R2UR", "UTCQMMA", "u5", 13),
        ("R2UR", "UTMALDG", "u2", 13),
        ("R2UR", "UTMASTG", "u2", 13),
        ("UIADD3.X", "UTCQMMA", "u0", 9),
        ("UIMAD", "UTCQMMA", "u0", 9),
        ("USEL", "UTCQMMA", "u0", 9),
        ("USHF", "UTCQMMA", "u0", 9),
    ];
    for (p, c, r, want) in CONSERVATIVE_21 {
        let cell = find(p, c, r).unwrap_or_else(|| panic!("missing conservative cell {p} -> {c} {r}"));
        assert_eq!(cell["L"].as_u64(), Some(want), "{p} -> {c} {r} must be L={want}");
        assert!(
            cell.get("silicon").is_none(),
            "conservative sibling {p} -> {c} {r} must omit silicon field: {cell}"
        );
        let basis = cell["basis"].as_str().unwrap_or("");
        assert!(
            basis.contains("conservative soundness floor"),
            "conservative sibling {p} -> {c} {r} must state conservative soundness floor: {basis:?}"
        );
    }

    // CUBIT_CELL_ROWS must refuse undercutting newly silicon-locked tcgen05/TMA cells.
    let dir = std::env::temp_dir().join(format!(
        "sm103a_r2ur_utc_cr_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("k.sass");
    let out = dir.join("k.cubin");
    std::fs::write(&src, SYNTHETIC_SM103A_KERNEL).unwrap();
    let base_env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
    ];
    for (p, c, role, l) in [
        ("R2UR", "UTCHMMA", "u0", 11u8),
        ("R2UR", "UTCBAR", "u0", 11),
        ("UIADD3", "UTCQMMA", "u0", 7),
    ] {
        let rf = dir.join(format!("refuse_{p}_{c}_{role}_{l}.json"));
        std::fs::write(
            &rf,
            format!(
                r#"{{"schema":"cubit-cell-rows-1","arch":"sm_103a","name":"bad","rows":[{{"kind":"trial","producer":"{p}","consumer":"{c}","role":"{role}","L":{l}}}]}}"#
            ),
        )
        .unwrap();
        let mut cenv = base_env.to_vec();
        cenv.push(("CUBIT_CELL_ROWS", rf.to_str().unwrap()));
        let (rok, rlog) = cubit(
            &["asm", "-t", ISA_SM103A, src.to_str().unwrap(), "-o", out.to_str().unwrap()],
            &cenv,
        );
        assert!(
            !rok && rlog.contains("silicon note"),
            "{p} -> {c} {role} at {l} must be refused by silicon lock:\n{rlog}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sm103a_table_carries_conservative_ldtm_u2_cells() {
    let text = std::fs::read_to_string(TABLE_PATH)
        .unwrap_or_else(|e| panic!("missing {TABLE_PATH}: {e}"));
    let doc: Value = serde_json::from_str(&text).expect("valid JSON");
    let cells = doc["cells"].as_array().expect("cells array");

    assert_eq!(cells.len(), 993, "expected 993 cells in {TABLE_PATH}, got {}", cells.len());
    let exp = &doc["provenance"]["k4l4_export"];
    assert_eq!(exp["total_source_cells"].as_u64(), Some(75));
    assert_eq!(exp["total_exported_rows"].as_u64(), Some(252));

    for (prod, want_l, floor_note) in [
        ("R2UR", 13u64, "sibling LDTM:u1 silicon floor=12"),
        ("UIADD3", 9u64, "sibling LDTM:u1 silicon floor=8"),
    ] {
        let cell = cells
            .iter()
            .find(|x| x["producer"] == prod && x["consumer"] == "LDTM" && x["role"] == "u2")
            .unwrap_or_else(|| panic!("missing conservative {prod} -> LDTM u2 cell in {TABLE_PATH}"));
        assert_eq!(cell["L"].as_u64(), Some(want_l), "{prod} -> LDTM u2 must be L={want_l}");
        assert!(
            cell.get("silicon").is_none(),
            "conservative sibling {prod} -> LDTM u2 must omit silicon field: {cell}"
        );
        let basis = cell["basis"].as_str().unwrap_or("");
        assert!(
            basis.contains("conservative") && basis.contains(floor_note),
            "{prod} -> LDTM u2 basis must state conservative sibling basis ({floor_note}): {basis:?}"
        );
    }
}
