//! B300 `sm_103a` CUTLASS 4.x Mode A rules (`STTM`, `USETMAXREG.DEALLOC`, `SYNCS.EXCH.64`,
//! `UGETNEXTWORKID`, `UTMAPF` + `tma_rank` `.GATHER4`, `MEMBAR.ALL.CTA`/`UTCATOMSWS.AND`/`LDCU`),
//! `UTCOMMA.4X`, `UTMALDG S02:Y`, `LDTM` no-`:R`, `+26` CUTLASS + `47`-pair `UMOV`/`uALU`/`R2UR`
//! silicon floors, `ualu`/`lea` `spacing=2`, and `SYNCS.PHASECHK` Stage-0 `[URn]` (A102).

use cubit::dep_stall::{self, DepLatTable, SM103A_TABLE};
use cubit::parser::parse_sass;
use cubit::sync_class::{classify, source_regs, TOKEN_FENCE};
use serde_json::Value;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const ISA_SM103A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm103a.json.gz");

fn run_asm_sm103a(kernel: &str, env: &[(&str, &str)]) -> (bool, String, String) {
    let dir = std::env::temp_dir().join(format!(
        "sm103a_cr12_a102_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(&src, kernel).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", "-t", ISA_SM103A, src.to_str().unwrap(), "-o", out.to_str().unwrap()])
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run cubit asm");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    let mut fz = String::new();
    if o.status.success() {
        let d = Command::new(env!("CARGO_BIN_EXE_cubit"))
            .args(["disassemble", "-t", ISA_SM103A, "--frozen", out.to_str().unwrap()])
            .env_clear()
            .output()
            .expect("run cubit disassemble");
        assert!(d.status.success(), "disassemble failed: {}", String::from_utf8_lossy(&d.stderr));
        fz = String::from_utf8_lossy(&d.stdout).to_string();
    }
    let _ = std::fs::remove_dir_all(&dir);
    (o.status.success(), fz, log)
}

#[test]
fn sm103a_cutlass_sttm_ldcu_syncs_utmastg_r2ur_and_uiadd3_floors() {
    let kernel = "\
.entry sm103a_cr12_floors
    .reg R0-R63
    .param ptr out
    MOV R2, 0x0 ;
    UMOV UR4, 0x0 ;
    UMOV UR6, 0x0 ;
    UMOV UR7, 0x0 ;
    UMOV UR8, 0x0 ;
    UMOV UR14, 0x0 ;
    R2UR UR4, R2 ;
    STTM.x32 tmem[UR4], R16 ;
    LDL R47, [R1+0x6c] ;
    R2UR UR7, R2 ;
    LDCU UR7, c[0x0][UR7+0x2b0] ;
    UIADD3 UR7, UPT, UPT, UR7, 0x10, URZ ;
    LDCU.64 UR10, c[0x0][UR7+0x2b0] ;
    R2UR.BROADCAST UR6, R2 ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P0, [UR6], R2 ;
    R2UR UR14, R2 ;
    UTMASTG.5D [UR8], [UR14] ;
    R2UR UR13, R2 ;
    UTMASTG.5D [UR8], [UR14] ;
    UMOV UR18, 0x0 ;
    LDCU UR20, c[0x0][UR18+0x10] ;
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm_sm103a(
        kernel,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "floors test failed:\n{log}");
    let insns: Vec<&str> = fz.lines().map(str::trim).filter(|l| l.starts_with('[')).collect();
    // 1. R2UR -> STTM.x32 u0, R2UR -> LDCU u1, R2UR -> SYNCS u0, R2UR -> UTMASTG.5D u1 ALL carry S13 no-Y.
    for target in ["R2UR UR4", "R2UR UR7", "R2UR.BROADCAST UR6", "R2UR UR14"] {
        let line = insns.iter().copied().find(|l| l.contains(target)).expect(target);
        assert!(line.contains(":-:S13]"), "{target} must carry S13 no-Y:\n{line}\n{fz}");
    }
    // 2. R2UR -> UTMASTG.5D u0 (coord4 UR13) stays S08 (silicon floor=6/7).
    let r13 = insns.iter().copied().find(|l| l.contains("R2UR UR13")).expect("R2UR UR13");
    assert!(r13.contains(":S08]"), "R2UR -> UTMASTG.5D u0 must carry S08:\n{r13}\n{fz}");
    // 3. UIADD3 -> LDCU.64 u1 carries S09; UMOV -> LDCU u1 carries S02 (Stage-0 Y-safe!).
    let u7 = insns.iter().copied().find(|l| l.contains("UIADD3 UR7")).expect("UIADD3 UR7");
    assert!(u7.contains(":S09]"), "UIADD3 -> LDCU.64 u1 must carry S09:\n{u7}\n{fz}");
    let um18 = insns.iter().copied().find(|l| l.contains("UMOV UR18")).expect("UMOV UR18");
    assert!(um18.contains(":S02]"), "UMOV -> LDCU u1 must carry S02:\n{um18}\n{fz}");
    // 4. STTM.x32 sets :R<bar> and LDL R47 (inside R16..R47) waits it!
    let sttm = insns.iter().copied().find(|l| l.contains("STTM.x32")).expect("STTM.x32");
    let rb = sttm.split(":R").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert!(rb.is_ascii_digit(), "STTM.x32 must arm a read barrier for R16..R47:\n{fz}");
    let ldl = insns.iter().copied().find(|l| l.contains("LDL R47")).expect("LDL R47");
    assert!(ldl.split(':').next().unwrap().contains(rb), "LDL R47 must wait STTM.x32 R{rb}:\n{fz}");
    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log}"
    );
}

#[test]
fn sm103a_cutlass_usetmaxreg_ugetnextworkid_syncsexch_utmapf_membar_barriers() {
    let kernel = "\
.entry sm103a_cr12_barriers
    .reg R0-R15
    .param ptr out
    UMOV UR4, 0x0 ;
    UMOV UR5, 0x0 ;
    UMOV UR8, 0x0 ;
    UMOV UR37, 0x0 ;
    NOP ;
    USETMAXREG.DEALLOC.CTAPOOL 0x40 ;
    IMAD.MOV.U32 R0, RZ, RZ, 0x1 ;
    FENCE.VIEW.ASYNC.S ;
    SYNCS.EXCH.64 URZ, [UR37], UR4 ;
    SYNCS.EXCH.64 URZ, [UR37+0x8], UR4 ;
    UMOV UR4, 0x20 ;
    UGETNEXTWORKID.BROADCAST [UR4], [UR5] ;
    USEL UR4, URZ, 0x1, UP0 ;
    UTMAPF.L2.4D [UR4], [UR8] ;
    UMOV UR7, 0x1 ;
    MEMBAR.ALL.CTA ;
    FENCE.VIEW.ASYNC.S ;
    UTCATOMSWS.AND URZ, UR8 ;
    ISETP.EQ.U32.AND P0, PT, R2, UR8, PT ;
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm_sm103a(
        kernel,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "barriers test failed:\n{log}");
    let insns: Vec<&str> = fz.lines().map(str::trim).filter(|l| l.starts_with('[')).collect();
    // 1. USETMAXREG.DEALLOC sets :W<bar> at S00 no-Y; preceding NOP keeps S08 no-Y; next IMAD waits it.
    let di = insns.iter().position(|l| l.contains("USETMAXREG.DEALLOC")).unwrap();
    assert!(insns[di - 1].contains(":-:S08]"), "pre-USETMAXREG NOP must stay S08 no-Y:\n{}", insns[di - 1]);
    assert!(insns[di].contains(":-:S00]"), "DEALLOC must stay S00 no-Y:\n{}", insns[di]);
    let dw = insns[di].split(":W").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert!(
        dw.is_ascii_digit() && insns[di + 1].split(':').next().unwrap().contains(dw),
        "DEALLOC W{dw} must be waited by next insn:\n{fz}"
    );
    // 2. BOTH SYNCS.EXCH.64 carry :R<bar> (never dropped by raw_stop!).
    let exchs: Vec<&str> = insns.iter().copied().filter(|l| l.contains("SYNCS.EXCH.64")).collect();
    assert_eq!(exchs.len(), 2);
    for e in &exchs {
        let r = e.split(":R").nth(1).and_then(|s| s.chars().next()).unwrap();
        assert!(r.is_ascii_digit(), "every SYNCS.EXCH.64 must keep :R:\n{e}\n{fz}");
    }
    // 3. UGETNEXTWORKID carries :R<bar> waited by USEL UR4.
    let gi = insns.iter().position(|l| l.contains("UGETNEXTWORKID")).unwrap();
    let gr = insns[gi].split(":R").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert!(
        gr.is_ascii_digit() && insns[gi + 1].split(':').next().unwrap().contains(gr),
        "UGETNEXTWORKID R{gr} must be waited by USEL UR4:\n{fz}"
    );
    // 4. UTMAPF.L2.4D carries :R<bar> waited by UMOV UR7 (coord3 = UR4+3!).
    let pi = insns.iter().position(|l| l.contains("UTMAPF.L2.4D")).unwrap();
    let pr = insns[pi].split(":R").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert!(
        pr.is_ascii_digit() && insns[pi + 1].split(':').next().unwrap().contains(pr),
        "UTMAPF R{pr} must protect UR7 (UR4+3):\n{fz}"
    );
    // 5. MEMBAR.ALL.CTA carries :R<bar> waited by FENCE.VIEW.ASYNC.S.
    let mi = insns.iter().position(|l| l.contains("MEMBAR.ALL.CTA")).unwrap();
    let mr = insns[mi].split(":R").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert!(
        mr.is_ascii_digit() && insns[mi + 1].split(':').next().unwrap().contains(mr),
        "MEMBAR R{mr} must be waited by FENCE:\n{fz}"
    );
    // 6. UTCATOMSWS.AND carries :R<bar> waited by next insn.
    let ai = insns.iter().position(|l| l.contains("UTCATOMSWS.AND")).unwrap();
    let ar = insns[ai].split(":R").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert!(
        ar.is_ascii_digit() && insns[ai + 1].split(':').next().unwrap().contains(ar),
        "UTCATOMSWS.AND R{ar} must be waited by next insn:\n{fz}"
    );
    // 7. tma_rank .GATHER4 tracks all 7 URs (UR16..UR22: smem, mbar, col, row0..row3).
    let g4 = parse_sass("UTMALDG.2D.GATHER4.2CTA [UR16], [UR4], desc[UR24] ;", 0).unwrap();
    let g4_srcs = source_regs(&g4);
    for u in 16u16..=22 {
        assert!(g4_srcs.contains(&(true, u)), "UTMALDG.2D.GATHER4.2CTA missing UR{u}: {g4_srcs:?}");
    }
}

#[test]
fn sm103a_utcomma_4x_and_utmaldg_s02_yield_and_ldtm_no_rb() {
    // 1. UTCOMMA.4X unit checks: classified as tcgen05 mma, late_operands, waits TOKEN_FENCE, 7-op URs.
    let utcomma = parse_sass(
        "UTCOMMA.4X gdesc[UR4], gdesc[UR6], tmem[UR8], tmem[UR10], idesc[UR11], tmem[UR12], UP0 ;",
        0,
    )
    .unwrap();
    let sc = classify(&utcomma).expect("UTCOMMA.4X must be classified");
    assert!(sc.late_operands && sc.waits.contains(&TOKEN_FENCE));
    let srcs = source_regs(&utcomma);
    for u in [4u16, 5, 6, 7, 8, 10, 11, 12, 13] {
        assert!(srcs.contains(&(true, u)), "UTCOMMA.4X missing UR{u}: {srcs:?}");
    }

    // 2. End-to-end Mode A check: UTCOMMA.4X :R + UMOV->UTCOMMA=2 + UTMALDG S02:Y + LDTM.STAT no-:R.
    let kernel = "\
.entry sm103a_utcomma_utmaldg_ldtm
    .reg R0-R63
    .param ptr out
    MOV R2, 0x0 ;
    UMOV UR4, 0x0 ;
    UMOV UR6, 0x0 ;
    UMOV UR8, 0x0 ;
    UMOV UR10, 0x0 ;
    UMOV UR11, 0x0 ;
    UMOV UR12, 0x0 ;
    FENCE.VIEW.ASYNC.S ;
    UTCOMMA.4X gdesc[UR4], gdesc[UR6], tmem[UR8], tmem[UR10], idesc[UR11], tmem[UR12], UP0 ;
    UIADD3 UR12, UPT, UPT, UR12, 0x4, URZ ;
    UTMALDG.1D [UR4], [UR6] ;
    MOV R3, R2 ;
    LDTM.F32.MAX.STAT.x32 R7, R16, tmem[UR8] ;
    MOV R16, R2 ;
    IADD3 R50, PT, PT, R7, R16, RZ ;
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm_sm103a(
        kernel,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "utcomma/utmaldg/ldtm test failed:\n{log}");
    let insns: Vec<&str> = fz.lines().map(str::trim).filter(|l| l.starts_with('[')).collect();
    // UTCOMMA.4X carries :R waited by UIADD3 UR12
    let ui = insns.iter().position(|l| l.contains("UTCOMMA.4X")).unwrap();
    let ur = insns[ui].split(":R").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert!(
        ur.is_ascii_digit() && insns[ui + 1].split(':').next().unwrap().contains(ur),
        "UTCOMMA.4X R{ur} must be waited by UIADD3 UR12:\n{fz}"
    );
    // UTMALDG lowered to S02:Y (NOT SM120's S12:-)
    let tma = insns.iter().copied().find(|l| l.contains("UTMALDG.1D")).unwrap();
    assert!(tma.contains(":Y:S02]"), "sm_103a UTMALDG must issue at S02:Y:\n{tma}\n{fz}");
    // LDTM.STAT.x32.MAX.F32 MUST NEVER emit a :R read barrier!
    let ldtm = insns
        .iter()
        .copied()
        .find(|l| l.contains("LDTM.STAT.x32.MAX.F32"))
        .unwrap();
    assert!(ldtm.contains(":R-:"), "LDTM.STAT must NEVER carry a :R read barrier:\n{ldtm}\n{fz}");
}

#[test]
fn sm103a_ualu_lea_spacing_2_and_syncs_phasechk_stage0_urn_and_47_ualu_cells() {
    let doc: Value = serde_json::from_str(SM103A_TABLE).unwrap();
    // 1. resources carries ualu (spacing=2) and lea (spacing=2).
    let res = doc["resources"].as_array().unwrap();
    let ualu = res.iter().find(|r| r["name"] == "ualu").expect("missing ualu resource");
    let lea = res.iter().find(|r| r["name"] == "lea").expect("missing lea resource");
    assert_eq!(ualu["spacing"].as_u64(), Some(2));
    assert_eq!(lea["spacing"].as_u64(), Some(2));
    // 2. UTCQMMA removed from warp-sync mma.classes; domain-typed uniform defaults present.
    let mma_classes: Vec<&str> = doc["mma"]["classes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(!mma_classes.contains(&"UTCQMMA"), "async UTCQMMA must not be in warp-sync mma.classes");
    let defs = &doc["defaults"];
    assert_eq!(defs["uniform_from_umov"].as_u64(), Some(2));
    assert_eq!(defs["uniform_alu_to_uniform"].as_u64(), Some(4));
    assert_eq!(defs["uniform_alu_to_vector"].as_u64(), Some(6));
    assert_eq!(defs["uniform_alu_to_stage0"].as_u64(), Some(9));
    assert_eq!(defs["r2ur_to_uniform"].as_u64(), Some(8));
    assert_eq!(defs["r2ur_to_vector"].as_u64(), Some(10));
    assert_eq!(defs["r2ur_to_stage0"].as_u64(), Some(13));

    // 3. ualu/lea spacing=2 in dep_stall::apply!
    let t = DepLatTable::from_json(SM103A_TABLE).unwrap();
    let mut seq: Vec<_> = [
        "UIADD3 UR4, UPT, UPT, UR6, 0x1, URZ ;",
        "ULEA UR5, UR7, UR8, 0x2 ;",
        "LEA R4, R6, R7, 0x2 ;",
        "LEA R5, R8, R9, 0x2 ;",
    ]
    .iter()
    .enumerate()
    .map(|(i, s)| {
        let mut w = parse_sass(s, (i * 16) as u32).unwrap();
        w.ctrl.stall = 1;
        w
    })
    .collect();
    dep_stall::apply(&mut seq, &t);
    assert!(seq[0].ctrl.stall >= 2, "UIADD3 -> ULEA must pace at >= S02: {}", seq[0].ctrl.stall);
    assert!(seq[2].ctrl.stall >= 2, "LEA -> LEA must pace at >= S02: {}", seq[2].ctrl.stall);

    // 4. SYNCS.PHASECHK Stage-0 [URn]: overwriting UR6 right after SYNCS.PHASECHK does NOT wait :R,
    //    while overwriting GPR phase register R2 STILL waits :R!
    let kernel = "\
.entry sm103a_syncs_stage0_urn
    .reg R0-R15
    .param ptr out
    MOV R2, 0x0 ;
    UMOV UR6, 0x0 ;
    UMOV UR8, 0x0 ;
    UMOV UR9, 0x0 ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P0, [UR6], R2 ;
    ULEA UR6, UR8, UR9, 0x1 ;
    MOV R2, 0x1 ;
    @!P0 BRA L_end ;
L_end:
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm_sm103a(
        kernel,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_FLOW", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "SYNCS Stage-0 test failed:\n{log}");
    let insns: Vec<&str> = fz.lines().map(str::trim).filter(|l| l.starts_with('[')).collect();
    let si = insns.iter().position(|l| l.contains("SYNCS.PHASECHK")).unwrap();
    let sr = insns[si].split(":R").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert!(sr.is_ascii_digit(), "SYNCS.PHASECHK must arm :R for GPR R2:\n{fz}");
    assert!(
        !insns[si + 1].split(':').next().unwrap().contains(sr),
        "ULEA UR6 must NOT stall waiting SYNCS.PHASECHK R{sr} (Stage-0 [URn]):\n{fz}"
    );
    assert!(
        insns[si + 2].split(':').next().unwrap().contains(sr),
        "MOV R2 (GPR phase reg) MUST wait SYNCS.PHASECHK R{sr}:\n{fz}"
    );
    assert!(log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "{log}");
}
