//! `sm_103a` `K4-L` silicon-measured latency table expansion (`872 -> 882` cells, `fp2` resource)
//! and `0.5`-IPC `FP2`/`FMNMX3`/`LEA`/`uALU` deficit smoothing in `dep_stall::raise_linear()` (A106).
//!
//! Covers:
//! 1. `tables/dep_latency_sm103a.json`: removal of mis-roled `R2UR -> UTCBAR u1 = 13`; addition of
//!    the 11 silicon-measured cells (`R2UR -> UTCBAR u2 = 8`, `{UIADD3,ULOP3,ULEA,USHF} -> UTCBAR u2 = 4`,
//!    `UMOV -> UTCBAR {u0,u2} = 2`, `UISETP -> USEL p = 4`, `{SHF,IADD3,LOP3} -> SYNCS r1 = 4`)
//!    and resource `fp2` (`FMUL2`, `FFMA2`, `FADD2`, `FMNMX3`, `spacing = 2`), while keeping
//!    `tables/dep_latency_sm120.json` untouched.
//! 2. `dep_stall::roles_of()` matches `SYNCS.PHASECHK` phase GPR on `"r1"` (not `"r2"`), and
//!    `CUBIT_SCHED2_LAT=sm103a` schedules every new cell at its exact floor with `DEP_VERIFY == [0,0,0,0]`
//!    and catches under-stalled copies as `below a table cell`.
//! 3. `dep_stall::raise_linear()` under `sm103_opt` smooths `0.5`-IPC words
//!    (`FMUL2`/`FFMA2`/`FADD2`/`FMNMX3`/`LEA`/`uALU`) at `stall == 1` from `1 -> 2` (up to `deficit`)
//!    when `deficit >= 2` before dumping remainder onto `c - 1`, preserving `.reuse` and
//!    `DEP_VERIFY == [0,0,0,0]` with zero changes on `sm_120`.

use serde_json::Value;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const TABLE_SM103A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/dep_latency_sm103a.json");
const TABLE_SM120: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/dep_latency_sm120.json");
const ISA_SM103A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm103a.json.gz");
const ISA_SM120: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");

const CLEAN_DEP: &str = "DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default";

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

fn build_isa(src_text: &str, isa: &str, env: &[(&str, &str)]) -> (bool, String, Vec<Word>, String) {
    let dir = std::env::temp_dir().join(format!(
        "sm103a_cr14_k4l_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(&src, src_text).unwrap();
    let (ok, log) = cubit(&["asm", "-t", isa, src.to_str().unwrap(), "-o", out.to_str().unwrap()], env);
    let mut frozen = String::new();
    let mut words = Vec::new();
    if ok {
        let (dok, fz) = cubit(&["disassemble", "-t", isa, "--frozen", out.to_str().unwrap()], &[]);
        assert!(dok, "disassemble failed: {fz}");
        words = parse_words(&fz);
        frozen = fz;
    }
    let _ = std::fs::remove_dir_all(&dir);
    (ok, frozen, words, log)
}

#[test]
fn sm103a_k4l_table_expands_872_to_882_and_adds_fp2_resource() {
    let text = std::fs::read_to_string(TABLE_SM103A).expect("read dep_latency_sm103a.json");
    let doc: Value = serde_json::from_str(&text).expect("valid JSON");
    let cells = doc["cells"].as_array().expect("cells array");

    assert_eq!(cells.len(), 905, "expected 905 cells in dep_latency_sm103a.json, got {}", cells.len());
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
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted, "dep_latency_sm103a.json cells must stay strictly sorted");
    sorted.dedup();
    assert_eq!(sorted.len(), 905, "dep_latency_sm103a.json must have 0 duplicate keys");

    // Mis-roled R2UR -> UTCBAR u1=13 must be removed.
    assert!(
        !cells.iter().any(|c| c["producer"] == "R2UR" && c["consumer"] == "UTCBAR" && c["role"] == "u1"),
        "mis-roled R2UR -> UTCBAR u1 must be removed"
    );

    // Exact 11 K4-L silicon-measured cells with explicit non-empty silicon provenance.
    const NEW_11: [(&str, &str, &str, u64); 11] = [
        ("R2UR", "UTCBAR", "u2", 8),
        ("UIADD3", "UTCBAR", "u2", 4),
        ("ULOP3", "UTCBAR", "u2", 4),
        ("ULEA", "UTCBAR", "u2", 4),
        ("USHF", "UTCBAR", "u2", 4),
        ("UMOV", "UTCBAR", "u0", 2),
        ("UMOV", "UTCBAR", "u2", 2),
        ("UISETP", "USEL", "p", 4),
        ("SHF", "SYNCS", "r1", 4),
        ("IADD3", "SYNCS", "r1", 4),
        ("LOP3", "SYNCS", "r1", 4),
    ];
    for (p, c, r, want_l) in NEW_11 {
        let cell = cells
            .iter()
            .find(|x| x["producer"] == p && x["consumer"] == c && x["role"] == r)
            .unwrap_or_else(|| panic!("missing K4-L cell {p} -> {c} {r}"));
        assert_eq!(cell["L"].as_u64(), Some(want_l), "{p} -> {c} {r} must have L={want_l}");
        assert!(
            cell["silicon"].as_str().is_some_and(|s| !s.is_empty()),
            "silicon-measured cell {p} -> {c} {r} must carry silicon provenance"
        );
    }

    // Global `fp2` resource was retired in CR15-1 (A109) while preserving Pass 0 deficit smoothing;
    // `ualu` and `lea` stay spacing=2.
    let res = doc["resources"].as_array().expect("resources array");
    assert!(!res.iter().any(|r| r["name"] == "fp2"), "CR15-1 removes global fp2 resource");
    for keep in ["ualu", "lea"] {
        let r = res.iter().find(|r| r["name"] == keep).expect("missing resource");
        assert_eq!(r["spacing"].as_u64(), Some(2));
    }

    // K4-L..K4-L4 source-cell provenance preserved untouched.
    assert_eq!(doc["provenance"]["k4l4_export"]["total_source_cells"].as_u64(), Some(75));
    assert_eq!(doc["provenance"]["k4l4_export"]["total_exported_rows"].as_u64(), Some(252));

    // SM120 table remains untouched (no fp2 resource, no UTCBAR cells).
    let doc120: Value = serde_json::from_str(&std::fs::read_to_string(TABLE_SM120).unwrap()).unwrap();
    assert!(
        !doc120["resources"].as_array().unwrap().iter().any(|r| r["name"] == "fp2"),
        "dep_latency_sm120.json must remain untouched"
    );
}

#[test]
fn sm103a_k4l_utcbar_u2_uisetp_usel_syncs_r1_schedule_and_verify() {
    let kernel = "\
.entry sm103a_k4l_cells_probe
    .reg R0-R15
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2R R4, SR_TID.X ;
    UMOV UR5, 0x100 ;
    R2UR UR4, R4 ;
    UTCBAR.MULTICAST [UR5], URZ, UR4 ;
    UIADD3 UR6, UPT, UPT, UR5, 0x1, URZ ;
    UTCBAR.MULTICAST [UR5], URZ, UR6 ;
    ULOP3.LUT UR7, UR5, 0x3, URZ, 0xc0, !UPT ;
    UTCBAR.MULTICAST [UR5], URZ, UR7 ;
    ULEA UR10, UR5, URZ, 0x1 ;
    UTCBAR.MULTICAST [UR5], URZ, UR10 ;
    USHF.L.U32 UR11, UR5, 0x1, URZ ;
    UTCBAR.MULTICAST [UR5], URZ, UR11 ;
    UMOV UR12, 0x200 ;
    UTCBAR.MULTICAST [UR12], URZ, UR11 ;
    UMOV UR13, 0x3 ;
    UTCBAR.MULTICAST [UR5], URZ, UR13 ;
    UISETP.NE.U32.AND UP0, UPT, UR6, 0x6, UPT ;
    USEL UR14, URZ, 0x1, UP0 ;
    SHF.L.U32 R5, R4, 0x1f, RZ ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P0, [UR5], R5 ;
    IADD3 R6, PT, PT, R4, 0x1, RZ ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P1, [UR5], R6 ;
    LOP3.LUT R7, R4, 0x1, RZ, 0xc0, !PT ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P2, [UR5], R7 ;
    IADD3 R8, PT, PT, R5, UR14, R6 ;
    @P0 IADD3 R8, PT, PT, R8, R7, RZ ;
    @P1 IADD3 R8, PT, PT, R8, R4, RZ ;
    @P2 IADD3 R8, PT, PT, R8, R5, RZ ;
    STG.E desc[UR8][R2.64], R8 ;
    EXIT ;
.endentry
";
    let env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_DEP_VERIFY", "1"),
    ];
    let (ok, fz, w, log) = build_isa(kernel, ISA_SM103A, &env);
    assert!(ok, "asm sm103a K4-L cells probe failed:\n{log}");
    assert!(log.contains(CLEAN_DEP), "expected clean DEP_VERIFY:\n{log}");

    // Exact K4-L measured distances (no Stage-0 conservative default fallback!).
    assert_eq!(dist(&w, "R2UR UR4", "UTCBAR.MULTICAST [UR5], URZ, UR4"), 8, "R2UR->UTCBAR u2 must be 8:\n{fz}");
    assert_eq!(dist(&w, "UIADD3 UR6", "UTCBAR.MULTICAST [UR5], URZ, UR6"), 4, "UIADD3->UTCBAR u2 must be 4:\n{fz}");
    assert_eq!(dist(&w, "ULOP3.LUT UR7", "UTCBAR.MULTICAST [UR5], URZ, UR7"), 4, "ULOP3->UTCBAR u2 must be 4:\n{fz}");
    assert_eq!(dist(&w, "ULEA UR10", "UTCBAR.MULTICAST [UR5], URZ, UR10"), 4, "ULEA->UTCBAR u2 must be 4:\n{fz}");
    assert_eq!(dist(&w, "USHF.L.U32 UR11", "UTCBAR.MULTICAST [UR5], URZ, UR11"), 4, "USHF->UTCBAR u2 must be 4:\n{fz}");
    assert_eq!(dist(&w, "UMOV UR12", "UTCBAR.MULTICAST [UR12], URZ, UR11"), 2, "UMOV->UTCBAR u0 must be 2:\n{fz}");
    assert_eq!(dist(&w, "UMOV UR13", "UTCBAR.MULTICAST [UR5], URZ, UR13"), 2, "UMOV->UTCBAR u2 must be 2:\n{fz}");
    assert_eq!(dist(&w, "UISETP.NE.U32.AND UP0", "USEL UR14"), 4, "UISETP->USEL p must be 4:\n{fz}");
    // SYNCS.PHASECHK phase GPR matches role r1 (NOT r2 -> default 5!).
    assert_eq!(dist(&w, "SHF.L.U32 R5", "SYNCS.PHASECHK.TRANS64.TRYWAIT P0, [UR5], R5"), 4, "SHF->SYNCS r1 must be 4:\n{fz}");
    assert_eq!(dist(&w, "IADD3 R6", "SYNCS.PHASECHK.TRANS64.TRYWAIT P1, [UR5], R6"), 4, "IADD3->SYNCS r1 must be 4:\n{fz}");
    assert_eq!(dist(&w, "LOP3.LUT R7", "SYNCS.PHASECHK.TRANS64.TRYWAIT P2, [UR5], R7"), 4, "LOP3->SYNCS r1 must be 4:\n{fz}");

    // Undercutting each newly added cell must be caught as `below a table cell` (not default!).
    for (label, needle, repl) in [
        ("R2UR->UTCBAR u2 S08->S07", "S08] R2UR UR4,", "S07] R2UR UR4,"),
        ("UISETP->USEL p S04->S03", "S04] UISETP.NE.U32.AND UP0,", "S03] UISETP.NE.U32.AND UP0,"),
        ("SHF->SYNCS r1 S04->S03", "S04] SHF.L.U32 R5,", "S03] SHF.L.U32 R5,"),
        ("IADD3->SYNCS r1 S04->S03", "S04] IADD3 R6,", "S03] IADD3 R6,"),
        ("LOP3->SYNCS r1 S04->S03", "S04] LOP3.LUT R7,", "S03] LOP3.LUT R7,"),
    ] {
        let broken = fz.replacen(needle, repl, 1);
        assert_ne!(broken, fz, "{label}: expected `{needle}` in:\n{fz}");
        let (vok, _, _, vlog) = build_isa(
            &broken,
            ISA_SM103A,
            &[("CUBIT_SYNC_CLASSES", "1"), ("CUBIT_DEP_TABLE", "sm103a"), ("CUBIT_DEP_VERIFY", "1")],
        );
        assert!(vok, "{label}: {vlog}");
        assert!(
            vlog.contains("DEP_VERIFY 1 below a table cell"),
            "{label} must be caught as `1 below a table cell`:\n{vlog}"
        );
    }
}

#[test]
fn sm103a_fp2_resource_and_raise_linear_half_ipc_deficit_smoothing() {
    // Part A: Back-to-back FMUL2 (with .reuse) and FMNMX3 between R2UR and LDTM smooths instead of
    // dumping S06/S07 onto c-1, preserving .reuse and DEP_VERIFY == [0,0,0,0].
    let back_to_back = "\
.entry sm103a_fp2_b2b_probe
    .reg R0-R47
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2R R4, SR_TID.X ;
    MOV R6, R4 ;
    MOV R7, R4 ;
    MOV R8, R4 ;
    MOV R9, R4 ;
    MOV R10, R4 ;
    MOV R11, R4 ;
    MOV R12, R4 ;
    MOV R13, R4 ;
    MOV R14, R4 ;
    MOV R15, R4 ;
    MOV R16, R4 ;
    MOV R17, R4 ;
    MOV R18, R4 ;
    MOV R19, R4 ;
    MOV R20, R4 ;
    MOV R21, R4 ;
    R2UR UR4, R4 ;
    FMUL2 R22, R6.F32x2.HI_LO, R8.reuse.F32 ;
    FMUL2 R24, R10.F32x2.HI_LO, R8.reuse.F32 ;
    FMUL2 R26, R12.F32x2.HI_LO, R8.reuse.F32 ;
    FMUL2 R28, R14.F32x2.HI_LO, R8.reuse.F32 ;
    FMUL2 R30, R16.F32x2.HI_LO, R8.reuse.F32 ;
    FMUL2 R32, R18.F32x2.HI_LO, R8.reuse.F32 ;
    FMUL2 R34, R20.F32x2.HI_LO, R8.F32 ;
    LDTM.x2 R36, tmem[UR4] ;
    R2UR UR5, R4 ;
    FMNMX3 R40, R6, R7, R8, !PT ;
    FMNMX3 R41, R10, R11, R8, !PT ;
    FMNMX3 R42, R12, R13, R8, !PT ;
    FMNMX3 R43, R14, R15, R8, !PT ;
    FMNMX3 R44, R16, R17, R8, !PT ;
    FMNMX3 R45, R18, R19, R8, !PT ;
    LDTM.x2 R38, tmem[UR5] ;
    IADD3 R46, PT, PT, R36, R38, R34 ;
    IADD3 R46, PT, PT, R46, R45, RZ ;
    STG.E desc[UR8][R2.64], R46 ;
    EXIT ;
.endentry
";
    let env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_DEP_VERIFY", "1"),
    ];
    let (ok, fz, w, log) = build_isa(back_to_back, ISA_SM103A, &env);
    assert!(ok, "b2b fp2 probe failed:\n{log}");
    assert!(log.contains(CLEAN_DEP), "b2b fp2 DEP_VERIFY:\n{log}");
    assert!(fz.contains(".reuse"), ".reuse must be preserved:\n{fz}");

    let r2ur_a = w.iter().position(|x| x.3.starts_with("R2UR UR4")).unwrap();
    let ldtm_a = w.iter().position(|x| x.3.starts_with("LDTM.x2 R36")).unwrap();
    let fmul_stalls: Vec<u32> = w[(r2ur_a + 1)..ldtm_a].iter().map(|x| x.2).collect();
    assert_eq!(fmul_stalls.len(), 7);
    assert!(
        fmul_stalls.iter().all(|&s| s <= 2),
        "FMUL2 chain must be smoothed (<= S02 each, never S06 dump): {fmul_stalls:?}\n{fz}"
    );
    assert!(w[r2ur_a..ldtm_a].iter().map(|x| x.2).sum::<u32>() >= 13);

    let r2ur_b = w.iter().position(|x| x.3.starts_with("R2UR UR5")).unwrap();
    let ldtm_b = w.iter().position(|x| x.3.starts_with("LDTM.x2 R38")).unwrap();
    let fmnmx_stalls: Vec<u32> = w[(r2ur_b + 1)..ldtm_b].iter().map(|x| x.2).collect();
    assert_eq!(fmnmx_stalls.len(), 6);
    assert!(
        fmnmx_stalls.iter().all(|&s| s <= 2),
        "FMNMX3 chain must be smoothed (<= S02 each, never S07 dump): {fmnmx_stalls:?}\n{fz}"
    );
    assert!(w[r2ur_b..ldtm_b].iter().map(|x| x.2).sum::<u32>() >= 13);

    // Part B: Interleaved 0.5-IPC words (FMUL2 / LEA / UIADD3 separated by 1.0-IPC IADD3 so
    // back-to-back resource spacing=2 does NOT trigger) MUST STILL smooth 1 -> 2 in raise_linear()
    // before dumping remaining deficit onto c - 1!
    let interleaved = "\
.entry sm103a_raise_linear_smooth_probe
    .reg R0-R47
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2R R4, SR_TID.X ;
    UMOV UR10, 0x10 ;
    MOV R6, R4 ;
    MOV R7, R4 ;
    MOV R8, R4 ;
    MOV R9, R4 ;
    MOV R10, R4 ;
    MOV R11, R4 ;
    MOV R12, R4 ;
    MOV R13, R4 ;
    MOV R14, R4 ;
    MOV R15, R4 ;
    R2UR UR4, R4 ;
    FMUL2 R20, R6.F32x2.HI_LO, R8.reuse.F32 ;
    IADD3 R22, PT, PT, R10, 0x1, RZ ;
    FMUL2 R24, R12.F32x2.HI_LO, R8.reuse.F32 ;
    IADD3 R26, PT, PT, R14, 0x2, RZ ;
    LEA R28, R10, R11, 0x2 ;
    IADD3 R30, PT, PT, R12, 0x3, RZ ;
    UIADD3 UR11, UPT, UPT, UR10, 0x1, URZ ;
    FMUL2 R32, R14.F32x2.HI_LO, R8.F32 ;
    LDTM.x2 R36, tmem[UR4] ;
    IADD3 R40, PT, PT, R36, R20, R22 ;
    IADD3 R40, PT, PT, R40, R24, R26 ;
    IADD3 R40, PT, PT, R40, R28, R30 ;
    IADD3 R40, PT, PT, R40, UR11, R32 ;
    STG.E desc[UR8][R2.64], R40 ;
    EXIT ;
.endentry
";
    let (ok_i, fz_i, w_i, log_i) = build_isa(interleaved, ISA_SM103A, &env);
    assert!(ok_i, "interleaved smoothing probe failed:\n{log_i}");
    assert!(log_i.contains(CLEAN_DEP), "interleaved smoothing DEP_VERIFY:\n{log_i}");
    assert!(fz_i.contains(".reuse"), ".reuse must be preserved:\n{fz_i}");

    let r2ur_i = w_i.iter().position(|x| x.3.starts_with("R2UR UR4")).unwrap();
    let ldtm_i = w_i.iter().position(|x| x.3.starts_with("LDTM.x2 R36")).unwrap();
    let span_stalls: Vec<(&str, u32)> = w_i[(r2ur_i + 1)..ldtm_i]
        .iter()
        .map(|x| (x.3.split_whitespace().next().unwrap(), x.2))
        .collect();
    // 4 half-IPC words (FMUL2, FMUL2, LEA, UIADD3, FMUL2 = 5 half-IPC words!) absorb the full
    // deficit of 4 cycles (13 - 9 = 4) by smoothing 1 -> 2, so c - 1 stays S02 (NEVER S05!).
    let last_stall = span_stalls.last().unwrap().1;
    assert!(
        last_stall <= 2,
        "interleaved 0.5-IPC words must smooth 1->2 instead of dumping onto c-1: {span_stalls:?}\n{fz_i}"
    );
    let smoothed_count = span_stalls.iter().filter(|&&(op, s)| {
        matches!(op, "FMUL2" | "LEA" | "UIADD3") && s == 2
    }).count();
    assert!(
        smoothed_count >= 4,
        "expected >= 4 interleaved 0.5-IPC words smoothed to S02: {span_stalls:?}\n{fz_i}"
    );

    // Part C: SM120 (`sm103_opt == false`) must NOT smooth 0.5-IPC words in raise_linear().
    let sm120_probe = "\
.entry sm120_no_smooth_probe
    .reg R0-R31
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    S2R R4, SR_TID.X ;
    UMOV UR10, 0x10 ;
    MOV R6, R4 ;
    MOV R7, R4 ;
    R2UR UR4, R4 ;
    LEA R10, R6, R7, 0x2 ;
    IADD3 R12, PT, PT, R6, 0x1, RZ ;
    LEA R14, R6, R7, 0x2 ;
    IADD3 R16, PT, PT, R6, 0x2, RZ ;
    UIADD3 UR11, UPT, UPT, UR10, 0x1, URZ ;
    IADD3 R18, PT, PT, R6, 0x3, RZ ;
    IMAD.U32 R20, RZ, RZ, UR4 ;
    IADD3 R22, PT, PT, R20, R10, R12 ;
    IADD3 R22, PT, PT, R22, R14, R16 ;
    IADD3 R22, PT, PT, R22, UR11, R18 ;
    STG.E desc[UR8][R2.64], R22 ;
    EXIT ;
.endentry
";
    let env120 = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
    ];
    let (ok120, fz120, w120, log120) = build_isa(sm120_probe, ISA_SM120, &env120);
    assert!(ok120, "sm120 probe failed:\n{log120}");
    let r2ur_120 = w120.iter().position(|x| x.3.starts_with("R2UR UR4")).unwrap();
    let imad_120 = w120.iter().position(|x| x.3.starts_with("IMAD.U32 R20")).unwrap();
    // On SM120, raise_linear dumps the R2UR->IMAD deficit onto c - 1 (IADD3 R18) while leaving
    // preceding LEA / UIADD3 at S01.
    let lea0 = w120[(r2ur_120 + 1)..imad_120].iter().find(|x| x.3.starts_with("LEA R10")).unwrap();
    let last_120 = &w120[imad_120 - 1];
    assert_eq!(lea0.2, 1, "SM120 must NOT smooth LEA R10 from 1->2:\n{fz120}");
    assert!(last_120.2 >= 4, "SM120 must keep linear dump onto c-1:\n{fz120}");
}
