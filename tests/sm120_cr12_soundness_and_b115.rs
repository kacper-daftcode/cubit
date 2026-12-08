//! SM120 soundness fixes (`MMA -> non-MMA` WAW >= 25 cyc, `LDSM`/`STSM` multi-reg spans,
//! 64-bit `ISETP.{S64,U64}` predicate floor >= 6 cyc) and 3-column silicon-law `b115a+b115b`
//! promotion into `tables/dep_latency_sm120.json` (A101).

use cubit::dep_stall::{self, DepLatTable, SM120_TABLE};
use cubit::ir::Instruction;
use cubit::parser::parse_sass;
use cubit::reg_liveness::{reg_xfer, RegDom};
use serde_json::Value;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const ISA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");

fn ins(text: &str) -> Instruction {
    parse_sass(&format!("{text} ;"), 0).unwrap_or_else(|e| panic!("parse `{text}`: {e}"))
}

fn kernel(lines: &[&str]) -> Vec<Instruction> {
    lines
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let mut w = parse_sass(t, (i * 16) as u32).unwrap_or_else(|e| panic!("parse `{t}`: {e}"));
            w.ctrl.stall = 1;
            w.ctrl.yield_flag = true;
            w
        })
        .collect()
}

fn cubit_run(args: &[&str], env: &[(&str, &str)]) -> (bool, String) {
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

type Word = (String, u32, String);

fn words(frozen: &str) -> Vec<Word> {
    frozen
        .lines()
        .filter_map(|l| {
            let t = l.trim_start();
            let t = if t.starts_with('[') {
                t
            } else {
                t.split_once(':')
                    .map(|(_, r)| r.trim_start())
                    .filter(|r| r.starts_with('['))?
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

fn build_sm120(text: &str, env: &[(&str, &str)]) -> (bool, Vec<Word>, String) {
    let dir = std::env::temp_dir().join(format!(
        "sm120_cr12_a101_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(&src, text).unwrap();
    let (ok, log) = cubit_run(
        &["asm", "-t", ISA, src.to_str().unwrap(), "-o", out.to_str().unwrap()],
        env,
    );
    let mut w = Vec::new();
    if ok {
        let (dok, frozen) = cubit_run(
            &["disassemble", "-t", ISA, "--frozen", out.to_str().unwrap()],
            &[],
        );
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
fn sm120_mma_waw_non_mma_overwriter_raised() {
    let t = DepLatTable::from_json(SM120_TABLE).unwrap();

    // Exact moe_fused [865..872] pattern: QMMA.SF writes R44..R47; SHF overwrites dead R47.
    let mut seq = kernel(&[
        "QMMA.SF.16832.F32.E4M3.E2M1.E8 R44, R36, R44, RZ, R116, R55, URZ ;",
        "LOP3.LUT R31, R35, 0x3c3c3c3c, RZ, 0xc0, !PT ;",
        "MOV R34, R27 ;",
        "MOV R35, R27 ;",
        "MOV R60, R26 ;",
        "MOV R62, R27 ;",
        "NOP ;",
        "SHF.R.U32.HI R47, RZ, R32, R41 ;",
        "EXIT ;",
    ]);

    // At 7 cycles (1*7), dep_stall::check MUST report a "waw" violation on R47 needing >= 25.
    let v_before = dep_stall::check(&seq, &t);
    assert!(
        v_before
            .iter()
            .any(|v| v.producer == 0 && v.consumer == 7 && v.kind == "waw" && v.need >= 25),
        "expected MMA->non-MMA WAW violation >= 25 cyc at gap 7, got: {v_before:?}"
    );

    // dep_stall::apply MUST raise the total distance [0..7) to >= 25 cyc and leave 0 violations.
    let rep = dep_stall::apply(&mut seq, &t);
    assert!(rep.unresolved.is_empty(), "unresolved: {:?}", rep.unresolved);
    let gap: u32 = seq[0..7].iter().map(|w| w.ctrl.stall as u32).sum();
    assert!(gap >= 25, "MMA->SHF WAW gap must be >= 25, got {gap}");
    assert!(dep_stall::check(&seq, &t).is_empty());

    // Negative 1: QMMA -> QMMA on same destination is NOT a "waw" (governed by mma resource=16).
    let mut mma2 = kernel(&[
        "QMMA.SF.16832.F32.E4M3.E2M1.E8 R44, R36, R40, RZ, R116, R55, URZ ;",
        "NOP ;",
        "QMMA.SF.16832.F32.E4M3.E2M1.E8 R44, R48, R52, RZ, R116, R55, URZ ;",
    ]);
    mma2[0].ctrl.stall = 8;
    mma2[1].ctrl.stall = 8;
    let v_mma2 = dep_stall::check(&mma2, &t);
    assert!(
        !v_mma2.iter().any(|v| v.kind == "waw"),
        "QMMA->QMMA must not emit non-MMA WAW violation: {v_mma2:?}"
    );

    // Negative 2: ALU -> ALU WAW retires in issue order at S01 (no spurious WAW).
    let alu2 = kernel(&[
        "LOP3.LUT R12, R2, 0xff, RZ, 0xc0, !PT ;",
        "@!P0 MOV R12, 0xffffffff ;",
    ]);
    assert!(
        dep_stall::check(&alu2, &t).is_empty(),
        "ALU->ALU WAW must remain legal at S01"
    );

    // End-to-end cubit asm with CUBIT_SCHED2_LOWER=1 MUST preserve gap >= 25 and clean DEP_VERIFY.
    let asm_src = "\
.entry sm120_mma_waw_e2e
    .reg R0-R63
    .param ptr out
    MOV R26, 0x1 ;
    MOV R27, 0x2 ;
    MOV R32, 0x3 ;
    MOV R35, 0x4 ;
    MOV R41, 0x5 ;
    MOV R55, 0x6 ;
    QMMA.SF.16832.F32.E4M3.E2M1.E8 R44, R36, R44, RZ, R52, R55, URZ ;
    LOP3.LUT R31, R35, 0x3c3c3c3c, RZ, 0xc0, !PT ;
    MOV R34, R27 ;
    MOV R35, R27 ;
    MOV R60, R26 ;
    MOV R62, R27 ;
    NOP ;
    SHF.R.U32.HI R47, RZ, R32, R41 ;
    EXIT ;
.endentry
";
    let (ok, w, log) = build_sm120(
        asm_src,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm120"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_SCHED2_LOWER", "1"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_MMA_PTXAS", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "asm failed:\n{log}");
    let e2e_gap = dist(&w, "QMMA.SF", "SHF.R.U32.HI R47");
    assert!(e2e_gap >= 25, "CUBIT_SCHED2_LOWER must keep MMA->SHF WAW >= 25, got {e2e_gap}:\n{w:?}");
    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log}"
    );
}

#[test]
fn sm120_ldsm_mt1616_2_dest_regs_4_and_wp_wait() {
    // 1. reg_liveness must report exact multi-reg spans for all LDSM / STSM shapes.
    let x_mt1616_2 = reg_xfer(&ins("LDSM.8.MT1616.2 R64, [R141+UR18+0x2600]"));
    assert!(x_mt1616_2.known);
    for r in 64u8..=67 {
        assert!(
            x_mt1616_2.rdefs.contains(&r),
            "LDSM.8.MT1616.2 R64 must def R{r}: {:?}",
            x_mt1616_2.rdefs
        );
    }
    assert!(
        x_mt1616_2
            .spans
            .iter()
            .any(|s| s.dom == RegDom::R && s.base == 64 && s.width == 4 && s.is_def),
        "expected 4-reg def span for LDSM.8.MT1616.2: {:?}",
        x_mt1616_2.spans
    );

    let x_m88_2 = reg_xfer(&ins("LDSM.16.M88.2 R16, [R24]"));
    assert!(x_m88_2.rdefs.contains(&16) && x_m88_2.rdefs.contains(&17));
    assert!(!x_m88_2.rdefs.contains(&18));

    let x_stsm = reg_xfer(&ins("STSM.16.MT168 [R24], R16"));
    assert!(x_stsm.ruses.contains(&16) && x_stsm.ruses.contains(&17));

    // 2. End-to-end CUBIT_WAIT_POLICY=1 on sparse_mla_dec [2952..2965] pattern:
    //    MOV R81, R66 hoisted ahead of MOV R80, R64 behind LDSM.8.MT1616.2 R64 MUST wait LDSM's W-bar!
    let asm_src = "\
.entry sm120_ldsm_mt1616_2_wait
    .reg R0-R95
    .param ptr out
    LDCU.64 UR4, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R24, 0x0 ;
    UMOV UR18, 0x0 ;
    LDSM.8.MT1616.2 R64, [R24+UR18+0x2600] ;
    MOV R81, R66 ;
    MOV R80, R64 ;
    IADD3 R82, PT, PT, R80, R81, RZ ;
    STG.E desc[UR4][R2.64], R82 ;
    EXIT ;
.endentry
";
    let (ok, w, log) = build_sm120(
        asm_src,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm120"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_SCHED2_LOWER", "1"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_VERIFY_FLOW", "1"),
        ],
    );
    assert!(ok, "asm failed:\n{log}");
    let ldsm = w
        .iter()
        .find(|x| x.2.starts_with("LDSM.8.MT1616.2"))
        .expect("LDSM.8.MT1616.2");
    let wb = ldsm.0.split(":W").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert!(wb.is_ascii_digit(), "LDSM must arm a write barrier: {ldsm:?}");
    let mov66 = w
        .iter()
        .find(|x| x.2.starts_with("MOV R81, R66"))
        .expect("MOV R81, R66");
    assert!(
        mov66.0.split(':').next().unwrap().contains(wb),
        "MOV R81, R66 MUST wait LDSM write barrier W{wb}: ldsm={ldsm:?} mov66={mov66:?}\n{w:?}"
    );
}

#[test]
fn sm120_isetp_s64_and_u64_predicate_floor_6_while_u32_stays_5() {
    let t = DepLatTable::from_json(SM120_TABLE).unwrap();
    for (label, prod) in [
        ("S64", "ISETP.NE.S64.AND P0, PT, R70, RZ, PT ;"),
        ("U64", "ISETP.NE.U64.AND P0, PT, R70, RZ, PT ;"),
    ] {
        let mut seq = kernel(&[prod, "ISETP.GT.U32.OR P0, PT, R0, 0x1f, !P0 ;"]);
        seq[0].ctrl.stall = 5;
        let viols = dep_stall::check(&seq, &t);
        assert!(
            viols.iter().any(|v| v.producer == 0 && v.consumer == 1 && v.need >= 6),
            "ISETP.*.{label} -> ISETP.p at S05 must fail dep_stall::check (need >= 6): {viols:?}"
        );
        dep_stall::apply(&mut seq, &t);
        assert_eq!(seq[0].ctrl.stall, 6, "ISETP.*.{label} -> ISETP.p must raise to S06");
    }
    let mut seq32 = kernel(&[
        "ISETP.LT.U32.AND P0, PT, R70, RZ, PT ;",
        "ISETP.GT.U32.OR P0, PT, R0, 0x1f, !P0 ;",
    ]);
    dep_stall::apply(&mut seq32, &t);
    assert_eq!(seq32[0].ctrl.stall, 5, "32-bit ISETP -> ISETP.p stays S05");
}

#[test]
fn sm120_b115a_b115b_three_column_law_cells_present_and_enforced() {
    let t: Value = serde_json::from_str(SM120_TABLE).unwrap();
    let cells = t["cells"].as_array().unwrap();
    assert_eq!(cells.len(), 611, "587 + 24 new b115a/b115b 3-column LAW cells (F2FP.UNPACK->STS r1h gated behind CUBIT_CELL_ROWS; MOV->IADD r1 bridge kept outside base table)");

    let find = |p: &str, c: &str, r: &str| {
        cells
            .iter()
            .find(|x| x["producer"] == p && x["consumer"] == c && x["role"] == r)
    };

    let expected: &[(&str, &str, &str, u64)] = &[
        // b115a (14 keys)
        ("MOV", "IADD", "r2", 5),
        ("IMAD.WIDE", "IADD", "r1", 1),
        ("IADD", "IADD", "r1", 4),
        ("IADD", "IADD", "r2", 4),
        ("SHF", "IADD", "r2h", 3),
        ("ULEA", "ARRIVES", "u0", 8),
        ("USHF", "ULOP3", "u1", 4),
        ("ULEA", "SYNCS", "u0", 8),
        ("ULEA", "UMOV", "u1", 6),
        ("USEL", "UIADD3", "u1", 4),
        ("UIMAD", "USHF", "u1", 4),
        ("UIMAD", "ULEA", "u3", 4),
        ("MOV", "SHFL", "r1", 3),
        ("IMAD", "FMNMX", "r1", 5),
        // b115b (13 in-table keys; F2FP.UNPACK->STS r1h=1 gated behind CUBIT_CELL_ROWS)
        ("USHF", "UISETP", "u1", 4),
        ("UIADD3", "UISETP", "u1", 4),
        ("ULEA", "UVIMNMX", "u2", 4),
        ("IMAD.WIDE", "IMAD", "r2", 4),
        ("PRMT", "STG", "r1", 3),
        ("SEL", "PRMT", "r1", 5),
        ("IMAD", "IMAD.WIDE", "r2", 4),
        ("SEL", "REDUX", "r1", 3),
        ("SHF", "IADD3", "r2", 4),
        ("MOV", "MOV", "r1", 5),
        ("CS2R", "STG", "r1", 3),
        ("I2FP", "FMUL", "r1", 5),
        ("USHF", "UIMAD", "u1", 4),
    ];

    for &(p, c, r, want) in expected {
        let cell = find(p, c, r).unwrap_or_else(|| panic!("missing b115 cell {p} -> {c} {r}"));
        assert_eq!(cell["L"].as_u64(), Some(want), "{p} -> {c} {r}");
        let sil = cell["silicon"].as_str().expect("3-column silicon note");
        assert!(
            sil.contains(&format!("{want} | {want} | {want}")),
            "{p} -> {c} {r} must carry 3-column LAW provenance: {sil}"
        );
    }

    // Option-B guard: F2FP.UNPACK -> STS r1h stays outside base table behind CUBIT_CELL_ROWS
    // so 6/6 committed SM120 attention cubins and memstall 18/18 remain 100% byte-identical,
    // and bridge MOV -> IADD r1 stays outside base table for CUBIT_CELL_ROWS law tests.
    assert!(find("F2FP.UNPACK", "STS", "r1h").is_none());
    assert!(find("SHF", "SEL", "r1").is_none());
    assert!(find("MOV", "IADD", "r1").is_none());

    // Full 64-bit pair IMAD.WIDE R6 -> IADD.64 R18, R6, R12 STILL charges 5 cycles via result_high
    // on upper register R7 (preserving the 2026-11-10 pairs_e floor=4 on R6:R7), while low-word r1=1.
    let lat = DepLatTable::from_json(SM120_TABLE).unwrap();
    let mut seq64 = kernel(&[
        "IMAD.WIDE.U32 R6, R4, 0x240, R12 ;",
        "IADD.64 R18, R6, R12 ;",
    ]);
    dep_stall::apply(&mut seq64, &lat);
    assert_eq!(seq64[0].ctrl.stall, 5, "IMAD.WIDE R6:R7 -> IADD.64 must hold 5 via result_high on R7");

    // result_high carries IMAD.WIDE -> IMAD r2 = 4, and CS2R producer_form exempts STG r1.
    let rh = t["result_high"]["cells"].as_array().unwrap();
    assert!(rh
        .iter()
        .any(|c| c["producer"] == "IMAD.WIDE" && c["consumer"] == "IMAD" && c["role"] == "r2" && c["L"] == 4));
    let cs2r_ex = t["producer_forms"][0]["except"].as_array().unwrap();
    assert!(cs2r_ex
        .iter()
        .any(|e| e["consumer"] == "STG" && e["role"] == "r1"));
    assert_eq!(t["mma"]["to_waw"].as_u64(), Some(25));
}
