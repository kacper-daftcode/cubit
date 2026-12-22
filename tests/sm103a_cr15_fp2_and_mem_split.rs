//! `sm_103a` `cr15` `CR15-1` (remove global `"fp2"` resource while preserving `raise_linear()`
//! Pass 0 deficit smoothing) and `CR15-2` (`mem`-resource spacing placed on producer
//! `[mem S03:Y, mid S01:Y]`) regression tests (`A109`).

use serde_json::Value;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const TABLE_SM103A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/dep_latency_sm103a.json");
const ISA_SM103A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm103a.json.gz");
const ISA_SM120: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");
const CLEAN_DEP: &str = "DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default";

type Word = (String, bool, u32, String);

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

fn build_isa(src_text: &str, isa: &str, env: &[(&str, &str)]) -> (bool, String, Vec<Word>, String) {
    let dir = std::env::temp_dir().join(format!(
        "sm103a_cr15_fp2_{}_{}",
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
        let (dok, dis) = cubit(&["disassemble", "-t", isa, "--frozen", out.to_str().unwrap()], &[]);
        assert!(dok, "disassemble failed: {dis}");
        words = parse_words(&dis);
        frozen = dis;
    }
    let _ = std::fs::remove_dir_all(&dir);
    (ok, frozen, words, log)
}

#[test]
fn sm103a_cr15_1_removes_fp2_resource_keeps_pass0_and_882_cells() {
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(TABLE_SM103A).unwrap()).expect("valid JSON");
    let cells = doc["cells"].as_array().expect("cells");
    assert_eq!(cells.len(), 916, "all 916 sm_103a cells must remain intact");
    let res = doc["resources"].as_array().expect("resources");
    assert!(
        !res.iter().any(|r| r["name"] == "fp2"),
        "CR15-1: global fp2 resource must be removed from dep_latency_sm103a.json"
    );
    for keep in ["ualu", "lea"] {
        let r = res.iter().find(|r| r["name"] == keep).expect("missing resource");
        assert_eq!(r["spacing"].as_u64(), Some(2), "{keep} spacing=2 must stay intact");
    }

    // Independent back-to-back FMNMX3 / FADD2 stay S01:Y, while R2UR -> 6x FMUL2 -> LDTM
    // still smooths via raise_linear() Pass 0 (<= S02 each) with DEP_VERIFY == [0,0,0,0].
    let src = "\
.entry sm103a_cr15_1_probe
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
    MOV R19, R4 ;
    FMNMX3 R16, R6, R7, R8, !PT ;
    FMNMX3 R17, R9, R10, R11, !PT ;
    FMNMX3 R18, R12, R13, R14, !PT ;
    FADD2 R20, R6.F32x2.HI_LO, R8.F32x2.HI_LO ;
    FADD2 R22, R10.F32x2.HI_LO, R12.F32x2.HI_LO ;
    R2UR UR4, R4 ;
    FMUL2 R24, R6.F32x2.HI_LO, R8.reuse.F32 ;
    FMUL2 R26, R8.F32x2.HI_LO, R8.reuse.F32 ;
    FMUL2 R28, R10.F32x2.HI_LO, R8.reuse.F32 ;
    FMUL2 R30, R12.F32x2.HI_LO, R8.reuse.F32 ;
    FMUL2 R32, R14.F32x2.HI_LO, R8.reuse.F32 ;
    FMUL2 R34, R6.F32x2.HI_LO, R8.F32 ;
    LDTM.x2 R36, tmem[UR4] ;
    IADD3 R40, PT, PT, R16, R17, R18 ;
    IADD3 R40, PT, PT, R40, R20, R22 ;
    IADD3 R40, PT, PT, R40, R24, R26 ;
    IADD3 R40, PT, PT, R40, R28, R30 ;
    IADD3 R40, PT, PT, R40, R32, R34 ;
    IADD3 R40, PT, PT, R40, R36, RZ ;
    STG.E desc[UR8][R2.64], R40 ;
    EXIT ;
.endentry
";
    let env = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_DEP_VERIFY", "100"),
    ];
    let (ok, frozen, w, log) = build_isa(src, ISA_SM103A, &env);
    assert!(ok, "cr15_1 probe failed:\n{log}");
    assert!(log.contains(CLEAN_DEP), "DEP_VERIFY not clean:\n{log}");
    let fmnmx0 = w.iter().find(|x| x.3.starts_with("FMNMX3 R16")).unwrap();
    let fmnmx1 = w.iter().find(|x| x.3.starts_with("FMNMX3 R17")).unwrap();
    assert_eq!((fmnmx0.1, fmnmx0.2), (true, 1), "independent FMNMX3 R16 must stay S01:Y:\n{frozen}");
    assert_eq!((fmnmx1.1, fmnmx1.2), (true, 1), "independent FMNMX3 R17 must stay S01:Y:\n{frozen}");
    let fadd0 = w.iter().find(|x| x.3.starts_with("FADD2 R20")).unwrap();
    assert_eq!((fadd0.1, fadd0.2), (true, 1), "independent FADD2 R20 must stay S01:Y:\n{frozen}");

    let r2ur = w.iter().position(|x| x.3.starts_with("R2UR UR4")).unwrap();
    let ldtm = w.iter().position(|x| x.3.starts_with("LDTM.x2 R36")).unwrap();
    let fmul_stalls: Vec<u32> = w[(r2ur + 1)..ldtm].iter().map(|x| x.2).collect();
    assert_eq!(fmul_stalls.len(), 6);
    assert!(
        fmul_stalls.iter().all(|&s| s <= 2),
        "Pass 0 deficit smoothing must keep all 6 FMUL2 <= S02 (got {fmul_stalls:?}):\n{frozen}"
    );
    assert!(w[r2ur..ldtm].iter().map(|x| x.2).sum::<u32>() >= 13);
}

#[test]
fn sm103a_cr15_2_mem_resource_places_spacing_on_producer_keeping_yield() {
    // Interleaved LDL.LU ; PRMT ; LDL.LU (mem spacing = 4, c == def + 2) where PRMT is non-RAW-bound,
    // plus a RAW-bound mid (LDG -> IMAD R44 -> LDG -> IMAD R44) whose IMAD must keep its RAW stall.
    let src = "\
.entry sm103a_cr15_2_probe
    .reg R0-R63
    .param ptr out
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R1, 0x0 ;
    MOV R20, 0x1 ;
    MOV R21, 0x2 ;
    MOV R22, 0x3 ;
    MOV R23, 0x4 ;
    LDL.LU R10, [R1+0x10] ;
    PRMT R30, R20, 0x5410, R21 ;
    LDL.LU R11, [R1+0x20] ;
    PRMT R31, R22, 0x5410, R23 ;
    LDL.LU R12, [R1+0x30] ;
    IADD3 R44, PT, PT, R20, 0x1, RZ ;
    LDG.E R14, desc[UR8][R2.64+0x0] ;
    IMAD R44, R44, 0x3, R21 ;
    LDG.E R15, desc[UR8][R2.64+0x10] ;
    IMAD R45, R44, 0x5, R22 ;
    IADD3 R50, PT, PT, R10, R11, R12 ;
    IADD3 R50, PT, PT, R50, R30, R31 ;
    IADD3 R50, PT, PT, R50, R14, R15 ;
    IADD3 R50, PT, PT, R50, R45, RZ ;
    STG.E desc[UR8][R2.64], R50 ;
    EXIT ;
.endentry
";
    let env103 = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_DEP_VERIFY", "100"),
    ];
    let (ok, frozen, w, log) = build_isa(src, ISA_SM103A, &env103);
    assert!(ok, "cr15_2 sm103a probe failed:\n{log}");
    assert!(log.contains(CLEAN_DEP), "cr15_2 sm103a DEP_VERIFY:\n{log}");

    let ldl0 = w.iter().position(|x| x.3.starts_with("LDL.LU R10")).unwrap();
    let prmt0 = ldl0 + 1;
    let ldl1 = ldl0 + 2;
    let prmt1 = ldl0 + 3;
    assert!(w[prmt0].3.starts_with("PRMT R30"));
    assert!(w[ldl1].3.starts_with("LDL.LU R11"));
    assert!(w[prmt1].3.starts_with("PRMT R31"));
    assert_eq!(
        (w[ldl0].1, w[ldl0].2, w[prmt0].1, w[prmt0].2),
        (true, 3, true, 1),
        "CR15-2 must schedule LDL.LU; PRMT; LDL.LU as [S03:Y, S01:Y]:\n{frozen}"
    );
    assert_eq!(
        (w[ldl1].1, w[ldl1].2, w[prmt1].1, w[prmt1].2),
        (true, 3, true, 1),
        "CR15-2 must schedule second LDL.LU; PRMT; LDL.LU as [S03:Y, S01:Y]:\n{frozen}"
    );

    // RAW-bound IMAD R44 -> LDG -> IMAD R45 keeps its >= 4 cycle RAW spacing cleanly.
    let imad0 = w.iter().position(|x| x.3.starts_with("IMAD R44")).unwrap();
    let imad1 = w.iter().position(|x| x.3.starts_with("IMAD R45")).unwrap();
    assert!(w[imad0..imad1].iter().map(|x| x.2).sum::<u32>() >= 4);

    // SM120 (`sm103_opt == false`) MUST NOT apply CR15-2 (`LDL.LU` stays S01:Y, `PRMT` gets S03:-).
    let env120 = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
    ];
    let (ok120, frozen120, w120, log120) = build_isa(src, ISA_SM120, &env120);
    assert!(ok120, "cr15_2 sm120 probe failed:\n{log120}");
    let ldl0_120 = w120.iter().position(|x| x.3.starts_with("LDL.LU R10")).unwrap();
    assert_eq!(
        (w120[ldl0_120].2, w120[ldl0_120 + 1].2),
        (1, 3),
        "SM120 must remain unchanged by CR15-2:\n{frozen120}"
    );
}
