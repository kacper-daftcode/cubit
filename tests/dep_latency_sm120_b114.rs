//! Single-GPU SM120 silicon-measured `b114` stall-floor promotion into `tables/dep_latency_sm120.json`:
//!
//! Covers all 20 SM120 (`RTX PRO 6000 Blackwell Server Edition`, `1w` & `8w` occupancies across
//! `d0/d1/d2`, `100%` stale-control sensitivity, `0` memcheck errors, `0` certified probe Xids;
//! honestly classified as single-GPU SM120 silicon, NOT three-column silicon law):
//!
//! - Group A (`LDCU.128` hoisting): `USHF -> UIMAD u1 = 4` (covers both `UIMAD` and
//!   `UIMAD.WIDE.U32`, which share `dep_class == "UIMAD"`, both measured `4/3/0 @8w`).
//! - Group B (uniform FP offload): `UFFMA -> UFFMA u1 = 4`, `UFMUL -> UFFMA u1 = 4`,
//!   `UFADD -> UFFMA u1 = 4`, `UFFMA -> FFMA u2 = 6`, `R2UR -> UFFMA u1 = 8`,
//!   `R2UR -> UIMAD u1 = 8`, `UFSETP -> UIADD3 g = 10` (`10/8/6`, uses `UP1` — never `UP0` on
//!   SM120), `UF2FP -> UIADD3 u1 = 4`, `UF2FP -> UMOV u1 = 6`.
//! - Group C (cross-arch soundness on SM120): `I2FP -> FMUL r1 = 5` (`5/4/0`),
//!   `VOTEU -> UIADD3 g = 5` (`5/4/0`), `ULEA -> LDL u1 = 8` (`8/6/4`, matching confirmed
//!   three-column `ULEA -> LDS u1 = 8`), plus `b114` confirmation of 64-bit `CS2R -> IADD3`
//!   (`6/4/2` low / `6/4/0` high) recorded while preserving `producer_forms` `L = 7` (ptxas margin).
//! - Group D (`UMOV` read-port asymmetry): `UMOV -> UMOV u1 = 1` (`0/0/0`, lowered from ptxas
//!   census clamp `4`), `UIADD3 -> UMOV u1 = 6` (`6/4/2`, lowered from census `7`),
//!   `R2UR -> UMOV u1 = 10` (`10/8/6`).
//!
//! Also verifies `UFSETP` uniform-predicate def/use tracking so `UFSETP UPd0, UPd1, ... -> @UPn`
//! dependencies are priced accurately (10 cycles into `UIADD3`, safe `defaults.guard = 13` into
//! unmeasured consumers) without leaving `UFSETP` unpriced at `S01`.

use cubit::parser::parse_sass;
use cubit::pred_liveness::{pred_xfer, XferMode};
use serde_json::Value;
use std::collections::BTreeSet;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const ISA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");
const TABLE: &str = include_str!("../tables/dep_latency_sm120.json");

/// All 16 distinct `(producer, consumer, role)` cells added (`14`) or updated (`2`) by `b114`
/// (covering 17 of the 20 `b114` probes: `USHF -> UIMAD u1` covers both `UIMAD` and `UIMAD.WIDE`;
/// `ULEA -> LDS u1 = 8` keeps its existing 3-column law cell; 64-bit `CS2R -> IADD3` lo/hi are
/// recorded on `producer_forms` while keeping `L = 7`).
const B114_CELLS: [(&str, &str, &str, u64); 16] = [
    ("USHF", "UIMAD", "u1", 4),
    ("UFFMA", "UFFMA", "u1", 4),
    ("UFMUL", "UFFMA", "u1", 4),
    ("UFADD", "UFFMA", "u1", 4),
    ("UFFMA", "FFMA", "u2", 6),
    ("R2UR", "UFFMA", "u1", 8),
    ("R2UR", "UIMAD", "u1", 8),
    ("UFSETP", "UIADD3", "g", 10),
    ("UF2FP", "UIADD3", "u1", 4),
    ("UF2FP", "UMOV", "u1", 6),
    ("I2FP", "FMUL", "r1", 5),
    ("VOTEU", "UIADD3", "g", 5),
    ("ULEA", "LDL", "u1", 8),
    ("UMOV", "UMOV", "u1", 1),
    ("UIADD3", "UMOV", "u1", 6),
    ("R2UR", "UMOV", "u1", 10),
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
    (
        o.status.success(),
        format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)),
    )
}

fn find_cell(t: &Value, producer: &str, consumer: &str, role: &str) -> Option<Value> {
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

fn build(text: &str, env: &[(&str, &str)]) -> (bool, Vec<Word>, String) {
    let dir = std::env::temp_dir().join(format!(
        "sm120_b114_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(&src, text).unwrap();
    let (ok, log) = cubit(&["asm", "-t", ISA, src.to_str().unwrap(), "-o", out.to_str().unwrap()], env);
    let mut w = Vec::new();
    if ok {
        let (dok, frozen) = cubit(&["disassemble", "-t", ISA, "--frozen", out.to_str().unwrap()], &[]);
        assert!(dok, "disassemble failed: {frozen}");
        w = words(&frozen);
    }
    let _ = std::fs::remove_dir_all(&dir);
    (ok, w, log)
}

fn dist(w: &[Word], from: &str, to: &str) -> u32 {
    let a = w
        .iter()
        .position(|x| x.2.starts_with(from))
        .unwrap_or_else(|| panic!("no `{from}` in {w:?}"));
    let b = a
        + w[a..]
            .iter()
            .position(|x| x.2.starts_with(to))
            .unwrap_or_else(|| panic!("no `{to}` behind `{from}` in {w:?}"));
    w[a..b].iter().map(|x| x.1).sum()
}

#[test]
fn b114_single_gpu_silicon_cells_present_with_honest_provenance() {
    let t: Value = serde_json::from_str(TABLE).unwrap();
    assert_eq!(t["cells"].as_array().unwrap().len(), 631, "627 + 4 RD7 MOV->FFMA/FMUL silicon cells");

    for (p, c, role, l) in B114_CELLS {
        let cell = find_cell(&t, p, c, role)
            .unwrap_or_else(|| panic!("missing b114 cell {p} -> {c} {role}"));
        assert_eq!(cell["L"].as_u64(), Some(l), "{p} -> {c} {role}");
        let basis = cell["basis"].as_str().expect("basis string");
        let sil = cell["silicon"]
            .as_str()
            .unwrap_or_else(|| panic!("{p} -> {c} {role} missing silicon floor note"));
        if matches!((p, c, role), ("I2FP", "FMUL", "r1") | ("USHF", "UIMAD", "u1")) {
            // Promoted from single-GPU b114 to 3-column silicon law in b115b.
            assert!(
                basis.contains("b115b") && basis.contains("three-column") && sil.contains(&format!("{l} | {l} | {l}")),
                "{p} -> {c} {role} promoted to 3-column law (b115b): basis={basis:?} silicon={sil:?}"
            );
            continue;
        }
        // Promoted from single-GPU b114 to 3-column silicon law in Stage-17 b116 (A128).
        assert!(
            basis.contains("silicon law (b116")
                && basis.contains("three-column")
                && sil.contains("two card models")
                && sil.contains(&format!("{l} | {l} | {l}"))
                && sil.contains("100.00% stale"),
            "{p} -> {c} {role} must carry b116 3-column silicon law provenance: basis={basis:?} silicon={sil:?}"
        );
        assert!(
            !basis.contains("not 3-column law")
                && !sil.contains("not 3-column law")
                && !basis.contains("single-GPU")
                && !sil.contains("single-GPU"),
            "{p} -> {c} {role} must no longer claim single-GPU / not 3-column law: basis={basis:?} silicon={sil:?}"
        );
    }

    // Confirmed existing 3-column b113 silicon-law cell preserves its 3-column provenance unchanged.
    let ulea_lds = find_cell(&t, "ULEA", "LDS", "u1").expect("ULEA -> LDS u1");
    assert_eq!(ulea_lds["L"].as_u64(), Some(8));
    assert!(ulea_lds["basis"].as_str().unwrap().contains("three-column"));
    assert!(ulea_lds["silicon"].as_str().unwrap().contains("8 | 8 | 8"));

    // 64-bit CS2R producer_form preserves ptxas's L=7 margin and records b114 6/4/2 & 6/4/0 confirmation.
    let cs2r_form = &t["producer_forms"][0];
    assert_eq!(cs2r_form["producer"], "CS2R");
    assert_eq!(cs2r_form["L"].as_u64(), Some(7));
    let cs2r_sil = cs2r_form["silicon"].as_str().unwrap();
    assert!(
        cs2r_sil.contains("6/4/2") && cs2r_sil.contains("6/4/0"),
        "CS2R producer_form silicon note must record b114 6/4/2 & 6/4/0 confirmation: {cs2r_sil}"
    );

    // Provenance records the single-GPU b114 sweep honestly.
    let prov_sil = t["provenance"]["silicon"].as_array().unwrap();
    assert!(
        prov_sil.iter().any(|v| {
            let s = v.as_str().unwrap_or("");
            s.contains("b114") && s.contains("single-GPU") && s.contains("not 3-column law")
        }),
        "provenance.silicon must record single-GPU b114 sweep honestly"
    );

    // Guardrail: SHF -> SEL r1 stays outside the base table behind CUBIT_CELL_ROWS.
    assert!(find_cell(&t, "SHF", "SEL", "r1").is_none());
}

const B114_PROBE_KERNEL: &str = "\
.entry sm120_b114_probe
    .reg R0-R39
    .param ptr out
    LDCU.64 UR4, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2R R4, SR_TID.X ;
    MOV R5, 0x3 ;
    MOV R9, 0x5 ;
    MOV R16, 0x3f800000 ;
    MOV R18, 0x40000000 ;
    UMOV UR8, 0x10 ;
    UMOV UR9, 0x20 ;
    UMOV UR11, 0x0 ;
    UMOV UR12, 0x4 ;
    UMOV UR16, 0x3f800000 ;
    UMOV UR17, 0x40000000 ;
    UMOV UR18, 0x40400000 ;
    UMOV UR19, 0x40800000 ;
    UMOV UR20, 0x40a00000 ;
    ISETP.NE.U32.AND P0, PT, R4, RZ, PT ;
    USHF.R.U32.HI UR6, URZ, 0x5, UR8 ;
    UIMAD UR7, UR6, 0x5, UR9 ;
    USHF.R.U32.HI UR10, URZ, 0x5, UR8 ;
    UIMAD.WIDE.U32 UR14, UR10, 0x5, UR8 ;
    UFFMA UR22, UR16, UR17, UR18 ;
    UFFMA UR23, UR22, UR18, UR19 ;
    UFMUL UR24, UR16, UR17 ;
    UFFMA UR25, UR24, UR18, UR19 ;
    UFADD UR26, UR16, UR17 ;
    UFFMA UR27, UR26, UR18, UR19 ;
    UFFMA UR28, UR16, UR17, UR18 ;
    FFMA R24, R16, UR28, R18 ;
    R2UR UR29, R16 ;
    UFFMA UR30, UR29, UR17, UR18 ;
    R2UR UR31, R4 ;
    UIMAD UR21, UR31, 0x5, UR9 ;
    UFSETP.GT.FTZ.AND UP1, UPT, UR20, UR16, UPT ;
    @UP1 UIADD3 UR7, UPT, UPT, UR7, UR8, URZ ;
    UFSETP.GT.FTZ.AND UP3, UP4, UR20, UR16, UPT ;
    @UP4 UIADD3 UR21, UPT, UPT, UR21, UR8, URZ ;
    UFSETP.GT.FTZ.AND UP5, UPT, UR20, UR16, UPT ;
    @UP5 UMOV UR13, UR8 ;
    UF2FP.SATFINITE.E4M3.F32.PACK_AB_MERGE_C UR22, UR16, UR17, UR18 ;
    UIADD3 UR23, UPT, UPT, UR22, UR8, URZ ;
    UF2FP.SATFINITE.E4M3.F32.PACK_AB_MERGE_C UR24, UR16, UR17, UR18 ;
    UMOV UR25, UR24 ;
    CS2R R20, SRZ ;
    IADD3 R25, PT, PT, R20, R4, RZ ;
    CS2R R22, SRZ ;
    IADD3 R26, PT, PT, R23, R5, RZ ;
    I2FP.F32.S32 R27, R9 ;
    FMUL R28, R27, R18 ;
    VOTEU.ALL UP2, P0 ;
    @UP2 UIADD3 UR25, UPT, UPT, UR25, UR8, URZ ;
    ULEA UR6, UR11, UR12, 0x2 ;
    LDL R29, [UR6] ;
    ULEA UR10, UR11, URZ, 0x2 ;
    LDS R30, [R4+UR10] ;
    UMOV UR26, UR8 ;
    UMOV UR27, UR26 ;
    UIADD3 UR28, UPT, UPT, UR8, 0x7, URZ ;
    UMOV UR29, UR28 ;
    R2UR UR30, R4 ;
    UMOV UR31, UR30 ;
    IADD3 R31, PT, PT, R24, R25, R26 ;
    IADD3 R31, PT, PT, R31, R28, R29 ;
    IADD3 R31, PT, PT, R31, UR21, R30 ;
    IADD3 R31, PT, PT, R31, UR13, RZ ;
    IADD3 R31, PT, PT, R31, UR23, RZ ;
    IADD3 R31, PT, PT, R31, UR25, RZ ;
    IADD3 R31, PT, PT, R31, UR27, RZ ;
    IADD3 R31, PT, PT, R31, UR29, RZ ;
    IADD3 R31, PT, PT, R31, UR30, RZ ;
    IADD3 R31, PT, PT, R31, UR31, RZ ;
    IADD3 R31, PT, PT, R31, UR7, RZ ;
    IADD3 R31, PT, PT, R31, UR14, RZ ;
    STG.E desc[UR4][R2.64], R31 ;
    EXIT ;
.endentry
";

#[test]
fn b114_scheduler_prices_all_groups_including_uimad_wide_ufsetp_and_ldl() {
    let (ok, w, log) = build(B114_PROBE_KERNEL, SCHED_LAT);
    assert!(ok, "asm b114 probe failed:\n{log}");

    // Group A (LDCU.128 hoisting: USHF -> UIMAD & UIMAD.WIDE share dep_class "UIMAD")
    assert_eq!(dist(&w, "USHF.R.U32.HI UR6", "UIMAD UR7"), 4, "USHF -> UIMAD u1:\n{w:?}");
    assert_eq!(dist(&w, "USHF.R.U32.HI UR10", "UIMAD.WIDE.U32 UR14"), 4, "USHF -> UIMAD.WIDE u1:\n{w:?}");

    // Group B (uniform FP offload)
    assert_eq!(dist(&w, "UFFMA UR22", "UFFMA UR23"), 4, "UFFMA -> UFFMA u1:\n{w:?}");
    assert_eq!(dist(&w, "UFMUL UR24", "UFFMA UR25"), 4, "UFMUL -> UFFMA u1:\n{w:?}");
    assert_eq!(dist(&w, "UFADD UR26", "UFFMA UR27"), 4, "UFADD -> UFFMA u1:\n{w:?}");
    assert_eq!(dist(&w, "UFFMA UR28", "FFMA R24"), 6, "UFFMA -> FFMA u2:\n{w:?}");
    assert_eq!(dist(&w, "R2UR UR29", "UFFMA UR30"), 8, "R2UR -> UFFMA u1:\n{w:?}");
    assert_eq!(dist(&w, "R2UR UR31", "UIMAD UR21"), 8, "R2UR -> UIMAD u1:\n{w:?}");
    assert_eq!(dist(&w, "UFSETP.GT.FTZ.AND UP1", "@UP1 UIADD3 UR7"), 10, "UFSETP -> UIADD3 g (UP1):\n{w:?}");
    assert_eq!(dist(&w, "UFSETP.GT.FTZ.AND UP3, UP4", "@UP4 UIADD3 UR21"), 10, "UFSETP -> UIADD3 g (secondary dest UP4):\n{w:?}");
    assert_eq!(dist(&w, "UFSETP.GT.FTZ.AND UP5", "@UP5 UMOV UR13"), 13, "UFSETP -> unmeasured UMOV g keeps defaults.guard=13:\n{w:?}");
    assert_eq!(dist(&w, "UF2FP.SATFINITE.E4M3.F32.PACK_AB_MERGE_C UR22", "UIADD3 UR23"), 4, "UF2FP -> UIADD3 u1:\n{w:?}");
    assert_eq!(dist(&w, "UF2FP.SATFINITE.E4M3.F32.PACK_AB_MERGE_C UR24", "UMOV UR25"), 6, "UF2FP -> UMOV u1:\n{w:?}");

    // Group C (cross-arch soundness on SM120)
    assert_eq!(dist(&w, "CS2R R20", "IADD3 R25"), 7, "64-bit CS2R lo -> IADD3 keeps producer_form L=7:\n{w:?}");
    assert_eq!(dist(&w, "CS2R R22", "IADD3 R26"), 7, "64-bit CS2R hi -> IADD3 keeps producer_form L=7:\n{w:?}");
    assert_eq!(dist(&w, "I2FP.F32.S32 R27", "FMUL R28"), 5, "I2FP -> FMUL r1:\n{w:?}");
    assert_eq!(dist(&w, "VOTEU.ALL UP2", "@UP2 UIADD3 UR25"), 5, "VOTEU -> UIADD3 g:\n{w:?}");
    assert_eq!(dist(&w, "ULEA UR6", "LDL R29"), 8, "ULEA -> LDL [UR6] u1:\n{w:?}");
    assert_eq!(dist(&w, "ULEA UR10", "LDS R30"), 8, "ULEA -> LDS u1:\n{w:?}");

    // Group D (UMOV read-port asymmetry)
    assert_eq!(dist(&w, "UMOV UR26", "UMOV UR27"), 1, "UMOV -> UMOV u1:\n{w:?}");
    assert_eq!(dist(&w, "UIADD3 UR28", "UMOV UR29"), 6, "UIADD3 -> UMOV u1:\n{w:?}");
    assert_eq!(dist(&w, "R2UR UR30", "UMOV UR31"), 10, "R2UR -> UMOV u1:\n{w:?}");

    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log}"
    );

    // Silicon-locked b114 cells refuse undercutting via CUBIT_CELL_ROWS.
    let dir = std::env::temp_dir().join(format!(
        "sm120_b114_cr_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("k.sass");
    let out = dir.join("k.cubin");
    std::fs::write(&src, B114_PROBE_KERNEL).unwrap();
    for (p, c, role, l) in [
        ("USHF", "UIMAD", "u1", 3),
        ("UFFMA", "UFFMA", "u1", 3),
        ("UFSETP", "UIADD3", "g", 9),
        ("I2FP", "FMUL", "r1", 4),
        ("VOTEU", "UIADD3", "g", 4),
        ("ULEA", "LDL", "u1", 7),
        ("UIADD3", "UMOV", "u1", 5),
        ("R2UR", "UMOV", "u1", 9),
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
        assert!(
            !ok && log.contains("silicon note"),
            "{p} -> {c} {role} at {l} must be refused:\n{log}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ufsetp_pred_liveness_tracks_up_defs_and_input_pred() {
    let i1 = parse_sass("UFSETP.GT.FTZ.AND UP1, UPT, UR20, UR16, UPT ;", 0).unwrap();
    let x1 = pred_xfer(&i1, XferMode::Strict);
    assert!(x1.known, "UFSETP must be known in Strict pred_xfer");
    assert_eq!(x1.udefs, BTreeSet::from([1u8]));
    assert!(x1.uuses.is_empty());

    let i2 = parse_sass("UFSETP.GT.FTZ.AND UP1, UP2, UR20, UR16, UP3 ;", 0).unwrap();
    let x2 = pred_xfer(&i2, XferMode::Strict);
    assert!(x2.known, "dual-dest UFSETP must be known in Strict pred_xfer");
    assert_eq!(x2.udefs, BTreeSet::from([1u8, 2u8]));
    assert_eq!(x2.uuses, BTreeSet::from([3u8]));

    let c2 = pred_xfer(&i2, XferMode::Compat);
    assert!(c2.known && c2.udefs.is_empty() && c2.uuses.is_empty(), "Compat ignores UP");
}
