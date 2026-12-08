//! End-to-end regression tests for Blackwell `sm_103a` `tcgen05` / TMA operand, `UR64..UR254` /
//! `UPRED_KEY=256`, predicate (`ELECT`/`UPLOP3`/`ULOP3`/`ULEA`/`VOTE`/`VOTEU`/`UFSETP`),
//! `LDTM.xN` / `TOKEN_TMEM` / `TOKEN_CCTL` / `UTMACMDFLUSH` / `FENCE<->BAR` scheduling (A92),
//! `R2UR` / uniform-ALU -> `tcgen05` & TMA/bulk-copy silicon latency floors (A93),
//! `TOKEN_FENCE` waits on `tcgen05` async-proxy ops (`UTCQMMA`/`UTCHMMA`/`UTCIMMA`/`UTCMMA`/
//! `UTCCP`/`UTCBAR`) under `CUBIT_WAIT_POLICY=1` (A94), and two-destination
//! `LDTM.F32.MAX.STAT.xN` `tmem[UR]` role `LDTM:u2` conservative floors (A96).

use cubit::pred_liveness::{pred_xfer, XferMode};
use cubit::sync_class::{classify, scheduler_xfer, source_regs, token_reads, WriteBar};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static SYNC_ENV_LOCK: Mutex<()> = Mutex::new(());

const ISA_SM103A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm103a.json");
const P: u16 = 256;
const UP: u16 = 256;

fn unique_tmp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "cubit_sm103a_tcgen05_tma_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn parse_one(line: &str) -> cubit::ir::Instruction {
    let text = format!(".entry k\n    [B------:R-:W-:-:S01] {line} ;\n.endentry\n");
    cubit::sass_file::parse_sass_file_str(&text)
        .unwrap()
        .kernels
        .remove(0)
        .instructions
        .remove(0)
}

fn run_asm_sm103a(src: &str, extra_env: &[(&str, &str)]) -> (bool, String, String) {
    let dir = unique_tmp_dir("asm");
    let sass_path = dir.join("k.sass");
    let cubin_path = dir.join("k.cubin");
    std::fs::write(&sass_path, src).expect("write sass");
    let bin = env!("CARGO_BIN_EXE_cubit");
    let mut cmd = Command::new(bin);
    cmd.args([
        "asm",
        "--table",
        ISA_SM103A,
        sass_path.to_str().unwrap(),
        "-o",
        cubin_path.to_str().unwrap(),
    ]);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn cubit asm");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let frozen = if out.status.success() {
        let dis = Command::new(bin)
            .args([
                "disassemble",
                "-t",
                ISA_SM103A,
                "--frozen",
                cubin_path.to_str().unwrap(),
            ])
            .output()
            .expect("spawn cubit disassemble");
        assert!(
            dis.status.success(),
            "disassemble failed: {}",
            String::from_utf8_lossy(&dis.stderr)
        );
        String::from_utf8_lossy(&dis.stdout).into_owned()
    } else {
        String::new()
    };
    let _ = std::fs::remove_dir_all(&dir);
    (out.status.success(), frozen, log)
}

#[test]
fn sm103a_high_ur_and_upred_key_256_never_collide_including_ufsetp_and_voteu() {
    let _guard = SYNC_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("CUBIT_SYNC_CLASSES", "1");

    // 1. Real UR63..UR77 tracked without stripping UR63 or colliding with UP0..UP6 (at UP=256).
    let (d, u) = scheduler_xfer(&parse_one("ULOP3.LUT UR63, UR14, 0x10000, URZ, 0xfc, !UPT"));
    assert!(d.contains(&(true, 63)), "real UR63 must be tracked as def: {d:?}");
    assert!(u.contains(&(true, 14)) && !u.contains(&(true, 63)), "{u:?}");

    let (d, u) = scheduler_xfer(&parse_one("ULEA UR22, UP1, UR18, UR67, 0x6"));
    assert!(d.contains(&(true, 22)) && d.contains(&(true, UP + 1)), "ULEA must def UR22 and UP1: {d:?}");
    assert!(u.contains(&(true, 18)) && u.contains(&(true, 67)), "ULEA must use UR18 and UR67: {u:?}");

    // 2. A85 UFSETP writes UP0..UP6 at UPRED_KEY=256, never colliding with UR64..UR70.
    let (d, u) = scheduler_xfer(&parse_one("UFSETP.GT.FTZ.AND UP1, UPT, UR65, UR66, UPT"));
    assert!(d.contains(&(true, UP + 1)), "UFSETP must def UP1 at UPRED_KEY=256: {d:?}");
    assert!(!d.contains(&(true, 65)), "UFSETP UP1 must not collide with UR65: {d:?}");
    assert!(u.contains(&(true, 65)) && u.contains(&(true, 66)), "UFSETP must read UR65/UR66: {u:?}");

    // 3. VOTEU (both 2-op UPd, Ps and 3-op URd, UPd, Ps): Strict mode treats P as USE, UP as DEF.
    let v2 = parse_one("VOTEU.ALL UP0, P2");
    let px2 = pred_xfer(&v2, XferMode::Strict);
    assert!(px2.known && px2.udefs.contains(&0) && px2.uses.contains(&2) && px2.defs.is_empty(), "{px2:?}");
    let px2_compat = pred_xfer(&v2, XferMode::Compat);
    assert!(px2_compat.known && px2_compat.defs.contains(&2) && px2_compat.udefs.is_empty(), "Compat parity: {px2_compat:?}");
    let (d, u) = scheduler_xfer(&v2);
    assert_eq!(d, vec![(true, UP)], "VOTEU.ALL UP0, P2 defs: {d:?}");
    assert_eq!(u, vec![(false, P + 2)], "VOTEU.ALL UP0, P2 uses: {u:?}");

    let v3 = parse_one("VOTEU.ANY UR64, UP3, P5");
    let px3 = pred_xfer(&v3, XferMode::Strict);
    assert!(px3.known && px3.udefs.contains(&3) && px3.uses.contains(&5) && px3.uuses.is_empty(), "{px3:?}");
    let (d, u) = scheduler_xfer(&v3);
    assert!(d.contains(&(true, 64)) && d.contains(&(true, UP + 3)), "VOTEU 3-op must def UR64 and UP3: {d:?}");
    assert!(u.contains(&(false, P + 5)) && !u.contains(&(true, UP + 3)), "VOTEU 3-op must use P5, not UP3: {u:?}");

    // 4. ELECT, UPLOP3, and canonical BUG-045 ULOP3 (slot-0 UPd vs trailing UPin).
    let (d, _) = scheduler_xfer(&parse_one("ELECT P0, UR10, PT"));
    assert!(d.contains(&(false, P)) && d.contains(&(true, 10)), "ELECT must def P0 and UR10: {d:?}");
    let (d, u) = scheduler_xfer(&parse_one("UPLOP3.LUT UP5, UPT, UPT, UPT, UP2, 0x80, 0x8"));
    assert_eq!(d, vec![(true, UP + 5)]);
    assert_eq!(u, vec![(true, UP + 2)]);
    let (d, u) = scheduler_xfer(&parse_one("ULOP3.LUT UP4, URZ, UR9, UR66, URZ, 0xc0, !UPT"));
    assert!(d.contains(&(true, UP + 4)), "canonical ULOP3 slot-0 UP4 must be UPd: {d:?}");
    assert!(u.contains(&(true, 9)) && u.contains(&(true, 66)) && !u.contains(&(true, UP + 4)), "{u:?}");
    let (d, u) = scheduler_xfer(&parse_one("ULOP3.LUT UR6, UR10, UR6, UR7, 0xb8, UP4"));
    assert!(d.contains(&(true, 6)) && !d.contains(&(true, UP + 4)), "trailing UP4 must be UPin, not UPd: {d:?}");
    assert!(u.contains(&(true, UP + 4)) && u.contains(&(true, 10)) && u.contains(&(true, 7)), "{u:?}");
}

#[test]
fn sm103a_tcgen05_tma_descriptors_multi_ur_ldtm_and_token_ordering() {
    let _guard = SYNC_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("CUBIT_SYNC_CLASSES", "1");

    // 1. tcgen05 label descriptors & late-operand classification.
    let qmma = parse_one("UTCQMMA gdesc[UR12], gdesc[UR8], tmem[UR11], tmem[UR76], idesc[UR77], tmem[UR16], UP6");
    assert!(classify(&qmma).expect("UTCQMMA class").late_operands);
    let qs = source_regs(&qmma);
    for req in [(true, 12), (true, 13), (true, 8), (true, 9), (true, 11), (true, 76), (true, 77), (true, 16), (true, 17), (true, UP + 6)] {
        assert!(qs.contains(&req), "UTCQMMA missing {req:?} in {qs:?}");
    }

    let dealloc = parse_one("UTCATOMSWS.AND URZ, UR8");
    assert!(classify(&dealloc).expect("UTCATOMSWS.AND URZ class").late_operands);
    assert!(source_regs(&dealloc).contains(&(true, 8)));

    // 2. TMA 3D & UBLKCP multi-UR tuples.
    let tma = parse_one("UTMALDG.3D [UR8], [UR66], desc[UR14]");
    let ts = source_regs(&tma);
    for req in [(true, 8), (true, 9), (true, 10), (true, 11), (true, 12), (true, 66), (true, 67), (true, 14), (true, 15)] {
        assert!(ts.contains(&req), "UTMALDG.3D missing {req:?} in {ts:?}");
    }

    // 3. CCTL.E.C.LDCU -> TOKEN_CCTL -> UTMACCTL.IV, FENCE <-> BAR, and LDTM.x8 -> TOKEN_TMEM -> SYNCS.ARRIVE.
    let cctl = parse_one("CCTL.E.C.LDCU.IV.DEEP [UR14]");
    let cc = classify(&cctl).expect("CCTL.LDCU class");
    assert!(matches!(cc.write_bar, WriteBar::Token(0x4002)), "{cc:?}");
    let utma_iv = parse_one("UTMACCTL.IV [UR14]");
    let uc = classify(&utma_iv).expect("UTMACCTL class");
    assert!(uc.late_operands && uc.waits.contains(&0x4002), "{uc:?}");

    let bar = parse_one("BAR.SYNC.DEFER_BLOCKING 0x1, 0x400");
    assert!(token_reads(&bar).contains(&cubit::sync_class::TOKEN_FENCE));

    let syncs_arv = parse_one("SYNCS.ARRIVE.TRANS64.A1T0 RZ, [UR8], RZ");
    assert!(classify(&syncs_arv).unwrap().waits.contains(&0x4004), "SYNCS.ARRIVE must wait TOKEN_TMEM");

    // 4. End-to-end assembly on sm_103a: LDTM.x8 + SYNCS.ARRIVE gets write barrier waited before SYNCS.ARRIVE,
    // and UTMACMDFLUSH ; NOP ; UTMACCTL.PF waits SB0 on the intervening NOP.
    let kernel = "\
.entry sm103a_ldtm_tmem_and_flush_order
    .reg R0-R15
    .param ptr out
    UMOV UR5, 0x0 ;
    UMOV UR8, 0x0 ;
    UMOV UR14, 0x0 ;
    UMOV UR15, 0x0 ;
    LDTM.x8 R4, tmem[UR5] ;
    SYNCS.ARRIVE.TRANS64.A1T0 RZ, [R2+UR8], RZ ;
    IADD3 R0, PT, PT, R11, 0x1, RZ ;
    UTMACMDFLUSH ;
    NOP ;
    UTMACCTL.PF [UR14] ;
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm_sm103a(
        kernel,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "sm_103a LDTM/SYNCS/UTMACMDFLUSH assembly failed:\n{log}");
    // LDTM.x8 must arm a write barrier, and SYNCS.ARRIVE must wait it directly (since no intervening slot exists).
    let ldtm_line = fz.lines().find(|l| l.contains("LDTM.x8")).expect("LDTM.x8 line");
    let syncs_line = fz.lines().find(|l| l.contains("SYNCS.ARRIVE")).expect("SYNCS.ARRIVE line");
    let wb_digit = ldtm_line
        .split(":W")
        .nth(1)
        .and_then(|s| s.chars().next())
        .expect("LDTM write barrier");
    assert!(wb_digit.is_ascii_digit(), "LDTM.x8 must carry a write barrier:\n{fz}");
    assert!(
        syncs_line.contains('B') && syncs_line.split(']').next().unwrap().contains(wb_digit),
        "SYNCS.ARRIVE must wait LDTM's write barrier {wb_digit}:\n{fz}"
    );
    // UTMACMDFLUSH arms R0 and the intervening NOP before UTMACCTL.PF must wait B0.
    let flush_idx = fz.lines().position(|l| l.contains("UTMACMDFLUSH")).expect("UTMACMDFLUSH");
    let lines: Vec<&str> = fz.lines().collect();
    assert!(lines[flush_idx].contains(":R0:"), "UTMACMDFLUSH must arm R0:\n{fz}");
    assert!(
        lines[flush_idx + 1].contains("B0") && lines[flush_idx + 1].contains("NOP"),
        "NOP between UTMACMDFLUSH and UTMACCTL.PF must wait B0:\n{fz}"
    );

    // 5. Uniform predicate write-barrier hazard check (UP0 at UPRED_KEY=256 is not silently dropped
    // as a vector predicate in hazards_in_text_order / report_hazards_on_paths).
    let unwaited_up0 = "\
.entry sm103a_up0_wb_hazard
    .reg R0-R7
    .param ptr out
    [B------:R-:W0:-:S01] UTCATOMSWS.OR UP0, UR4, UR8 ;
    [B------:R-:W-:-:S01] @UP0 UMOV UR10, 0x1 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let file = cubit::sass_file::parse_sass_file_str(unwaited_up0).unwrap();
    let insns = &file.kernels[0].instructions;
    let haz = cubit::scheduling_pass::report_hazards(insns);
    let haz_msgs: Vec<&str> = haz.iter().map(|h| h.msg.as_str()).collect();
    assert!(
        haz.iter().any(|h| h.msg.contains("NOT waited") && h.msg.contains("wb0")),
        "unwaited UTCATOMSWS UP0 write barrier must be reported by report_hazards: {haz_msgs:?}"
    );
    let path_haz = cubit::scheduling_pass::report_hazards_on_paths(insns);
    assert!(
        path_haz.on_paths >= 1,
        "unwaited UTCATOMSWS UP0 write barrier must be reported by report_hazards_on_paths: on_paths={}",
        path_haz.on_paths
    );
}

#[test]
fn sm103a_ublkcp_all_directions_ur_pairs_and_gs_barriers() {
    let _guard = SYNC_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("CUBIT_SYNC_CLASSES", "1");

    // 1. UBLKCP.G.S [UR38], [UR42], UR4: 64-bit global dst UR38:UR39 included, 32-bit smem src UR42 (UR43 excluded).
    let gs_srcs = source_regs(&parse_one("UBLKCP.G.S [UR38], [UR42], UR4"));
    for req in [(true, 38), (true, 39), (true, 42), (true, 4)] {
        assert!(gs_srcs.contains(&req), "UBLKCP.G.S missing {req:?} in {gs_srcs:?}");
    }
    assert!(
        !gs_srcs.contains(&(true, 43)),
        "UBLKCP.G.S must exclude unrelated UR43 (32-bit smem src): {gs_srcs:?}"
    );

    // 2. UBLKCP.S.G [UR42], [UR38], UR4: (smem_dst, mbarrier) UR42:UR43 AND 64-bit global src UR38:UR39 included.
    let sg_srcs = source_regs(&parse_one("UBLKCP.S.G [UR42], [UR38], UR4"));
    for req in [(true, 42), (true, 43), (true, 38), (true, 39), (true, 4)] {
        assert!(sg_srcs.contains(&req), "UBLKCP.S.G missing {req:?} in {sg_srcs:?}");
    }

    // 3. UBLKCP.G.G [UR38], [UR42], UR4: both 64-bit global dst UR38:UR39 and 64-bit global src UR42:UR43 included.
    let gg_srcs = source_regs(&parse_one("UBLKCP.G.G [UR38], [UR42], UR4"));
    for req in [(true, 38), (true, 39), (true, 42), (true, 43), (true, 4)] {
        assert!(gg_srcs.contains(&req), "UBLKCP.G.G missing {req:?} in {gg_srcs:?}");
    }

    // 4. UBLKCP.S.S [UR42], [UR38], UR4: (smem_dst, mbarrier) UR42:UR43 included, UR39 excluded.
    let ss_srcs = source_regs(&parse_one("UBLKCP.S.S [UR42], [UR38], UR4"));
    for req in [(true, 42), (true, 43), (true, 38), (true, 4)] {
        assert!(ss_srcs.contains(&req), "UBLKCP.S.S missing {req:?} in {ss_srcs:?}");
    }
    assert!(
        !ss_srcs.contains(&(true, 39)),
        "UBLKCP.S.S must exclude unrelated UR39 (32-bit smem src): {ss_srcs:?}"
    );

    // 5. End-to-end sm_103a assembly: UBLKCP.G.S [UR38], [UR42], UR4 MUST price RAW on UIADD3 UR39
    // and arm R0/B0 before UMOV UR39, 0xdead.
    let env_sched = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_DEP_VERIFY", "1"),
    ];
    let gs_war_kernel = "\
.entry sm103a_ublkcp_gs_ur39_raw_war
    .reg R0-R7
    .param ptr out
    UMOV UR38, 0x0 ;
    UMOV UR42, 0x0 ;
    UMOV UR4, 0x100 ;
    UIADD3 UR39, UPT, UPT, UR38, 0x1, URZ ;
    UBLKCP.G.S [UR38], [UR42], UR4 ;
    UMOV UR39, 0xdead ;
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm_sm103a(gs_war_kernel, &env_sched);
    assert!(ok, "UBLKCP.G.S UR39 RAW/WAR assembly failed:\n{log}");
    let uiadd_line = fz.lines().find(|l| l.contains("UIADD3 UR39")).expect("UIADD3 UR39 line");
    let blk_line = fz.lines().find(|l| l.contains("UBLKCP.G.S")).expect("UBLKCP.G.S line");
    let umov_line = fz.lines().find(|l| l.contains("UMOV UR39, 0xdead")).expect("UMOV UR39 line");
    assert!(
        uiadd_line.contains(":S09]"),
        "UIADD3 UR39 must carry Stage-0 9-cy RAW stall before UBLKCP.G.S:\n{fz}"
    );
    assert!(
        blk_line.contains(":R0:"),
        "UBLKCP.G.S must arm R0 read barrier for UR39 WAR:\n{fz}"
    );
    assert!(
        umov_line.contains("[B0-----:"),
        "UMOV UR39, 0xdead must wait B0 before clobbering global dst hi-half:\n{fz}"
    );

    // 6. End-to-end sm_103a assembly: UBLKCP.G.S [UR38], [UR42], UR4 MUST NOT arm a spurious read
    // barrier before UMOV UR43, 0x1234 (smem src [UR42] is 32-bit, not a pair).
    let gs_no_fp_kernel = "\
.entry sm103a_ublkcp_gs_ur43_no_spurious_rb
    .reg R0-R7
    .param ptr out
    UMOV UR38, 0x0 ;
    UMOV UR39, 0x0 ;
    UMOV UR42, 0x0 ;
    UMOV UR4, 0x100 ;
    UBLKCP.G.S [UR38], [UR42], UR4 ;
    UMOV UR43, 0x1234 ;
    EXIT ;
.endentry
";
    let (ok, fz_fp, log_fp) = run_asm_sm103a(gs_no_fp_kernel, &env_sched);
    assert!(ok, "UBLKCP.G.S UR43 control assembly failed:\n{log_fp}");
    let blk_fp = fz_fp.lines().find(|l| l.contains("UBLKCP.G.S")).expect("UBLKCP.G.S fp line");
    let umov_fp = fz_fp.lines().find(|l| l.contains("UMOV UR43, 0x1234")).expect("UMOV UR43 line");
    assert!(
        blk_fp.contains(":R-:"),
        "UBLKCP.G.S must not arm a spurious read barrier for unrelated UR43:\n{fz_fp}"
    );
    assert!(
        umov_fp.contains("[B------:"),
        "UMOV UR43, 0x1234 must not wait a spurious read barrier:\n{fz_fp}"
    );

    // 7. End-to-end sm_103a assembly: UBLKCP.S.G [UR42], [UR38], UR4 protects BOTH UR43 (mbarrier)
    // and UR39 (64-bit global src) independently with R0/B0 read barriers.
    for (tag, clobber) in [("ur39", "UMOV UR39, 0xdead"), ("ur43", "UMOV UR43, 0xbeef")] {
        let sg_war_kernel = format!(
            "\
.entry sm103a_ublkcp_sg_{tag}_war
    .reg R0-R7
    .param ptr out
    UMOV UR38, 0x0 ;
    UMOV UR39, 0x0 ;
    UMOV UR42, 0x0 ;
    UMOV UR43, 0x0 ;
    UMOV UR4, 0x100 ;
    UBLKCP.S.G [UR42], [UR38], UR4 ;
    {clobber} ;
    EXIT ;
.endentry
"
        );
        let (ok, fz_sg, log_sg) = run_asm_sm103a(&sg_war_kernel, &env_sched);
        assert!(ok, "UBLKCP.S.G {tag} assembly failed:\n{log_sg}");
        let blk_sg = fz_sg.lines().find(|l| l.contains("UBLKCP.S.G")).expect("UBLKCP.S.G line");
        let umov_sg = fz_sg.lines().find(|l| l.contains(clobber)).expect("UMOV clobber line");
        assert!(
            blk_sg.contains(":R0:") && umov_sg.contains("[B0-----:"),
            "UBLKCP.S.G must arm R0 and wait B0 before {clobber}:\n{fz_sg}"
        );
    }
}

#[test]
fn sm103a_ulop3_trailing_upred_default_path_symmetry() {
    let _guard = SYNC_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prev = std::env::var_os("CUBIT_SYNC_CLASSES");
    let upin_insn = parse_one("ULOP3.LUT UR6, UR10, UR6, UR7, 0xb8, UP4");
    let upd_insn = parse_one("ULOP3.LUT UP4, URZ, UR9, UR66, URZ, 0xc0, !UPT");

    // Under canonical BUG-045 ULOP3 encoding across all four Blackwell targets, trailing UP4
    // on ULOP3_UR_UR_UR_UR_II_UP is ALWAYS a true input (UPin at [90:87]), NEVER a destination,
    // on both the default path and CUBIT_SYNC_CLASSES=1; slot-0 UP4 is UPd under CUBIT_SYNC_CLASSES=1.
    std::env::remove_var("CUBIT_SYNC_CLASSES");
    assert!(!cubit::sync_class::enabled());
    let (d_off, u_off) = scheduler_xfer(&upin_insn);

    std::env::set_var("CUBIT_SYNC_CLASSES", "1");
    assert!(cubit::sync_class::enabled());
    let (d_on, u_on) = scheduler_xfer(&upin_insn);
    let (d_upd, u_upd) = scheduler_xfer(&upd_insn);

    match prev {
        Some(v) => std::env::set_var("CUBIT_SYNC_CLASSES", v),
        None => std::env::remove_var("CUBIT_SYNC_CLASSES"),
    }

    assert!(
        !d_off.contains(&(true, UP + 4)) && u_off.contains(&(true, UP + 4)),
        "default path must treat trailing UP4 as source (UPin): d={d_off:?} u={u_off:?}"
    );
    assert!(
        !d_on.contains(&(true, UP + 4)) && u_on.contains(&(true, UP + 4)),
        "CUBIT_SYNC_CLASSES=1 must treat trailing UP4 as source (UPin), not dest: d={d_on:?} u={u_on:?}"
    );
    assert!(
        d_upd.contains(&(true, UP + 4)) && !u_upd.contains(&(true, UP + 4)),
        "CUBIT_SYNC_CLASSES=1 must treat slot-0 UP4 as dest (UPd): d={d_upd:?} u={u_upd:?}"
    );
}

#[test]
fn sm103a_r2ur_and_uiadd3_to_tcgen05_and_tma_floors_and_no_yield() {
    let _guard = SYNC_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let kernel = "\
.entry sm103a_r2ur_utc_floors
    .reg R0-R39
    .param ptr out
    MOV R2, 0x0 ;
    UMOV UR4, 0x0 ;
    UMOV UR5, 0x0 ;
    UMOV UR6, 0x0 ;
    UMOV UR7, 0x0 ;
    UMOV UR8, 0x0 ;
    UMOV UR9, 0x0 ;
    UMOV UR10, 0x0 ;
    UMOV UR11, 0x0 ;
    UMOV UR12, 0x0 ;
    UMOV UR13, 0x0 ;
    UMOV UR14, 0x0 ;
    UMOV UR15, 0x0 ;
    UMOV UR16, 0x0 ;
    UMOV UR17, 0x0 ;
    R2UR.BROADCAST UR12, R2 ;
    UTCHMMA gdesc[UR12], gdesc[UR14], tmem[UR6], tmem[UR16], idesc[UR17], !UPT ;
    R2UR.BROADCAST UR14, R2 ;
    UTCQMMA gdesc[UR14], gdesc[UR12], tmem[UR6], tmem[UR16], idesc[UR17], !UPT ;
    UIADD3 UR14, UPT, UPT, UR14, 0x10, URZ ;
    UTCQMMA gdesc[UR14], gdesc[UR12], tmem[UR6], tmem[UR16], idesc[UR17], !UPT ;
    ULEA UR14, UR14, URZ, 0x1 ;
    UTCQMMA gdesc[UR14], gdesc[UR12], tmem[UR6], tmem[UR16], idesc[UR17], !UPT ;
    R2UR.BROADCAST UR8, R2 ;
    UTCBAR [UR8], URZ ;
    R2UR.BROADCAST UR6, R2 ;
    UTCCP.T.S tmem[UR6], gdesc[UR10] ;
    R2UR.BROADCAST UR8, R2 ;
    UTCATOMSWS.FIND_AND_SET.ALIGN UP0, UR4, UR8 ;
    R2UR.BROADCAST UR4, R2 ;
    LDTM.x32 R4, tmem[UR4] ;
    R2UR.BROADCAST UR6, R2 ;
    UBLKCP.S.G [UR4], [UR6], UR10 ;
    R2UR.BROADCAST UR7, R2 ;
    UBLKCP.G.S [UR4], [UR7], UR10 ;
    R2UR.BROADCAST UR10, R2 ;
    UTMALDG.1D [UR4], [UR10] ;
    R2UR.BROADCAST UR10, R2 ;
    UTMASTG.2D [UR4], [UR10] ;
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm_sm103a(
        kernel,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "sm_103a R2UR->tcgen05/TMA assembly failed:\n{log}");
    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "expected clean DEP_VERIFY on scheduled R2UR->tcgen05/TMA kernel:\n{log}"
    );
    let insns: Vec<&str> = fz.lines().map(str::trim).filter(|l| l.starts_with('[')).collect();
    // Every R2UR.BROADCAST feeding a Stage-0 consumer must carry S13 and NO yield flag (-).
    let r2ur_lines: Vec<&str> = insns.iter().copied().filter(|l| l.contains("R2UR.BROADCAST")).collect();
    assert_eq!(r2ur_lines.len(), 10, "expected 10 R2UR.BROADCAST probes:\n{fz}");
    for line in &r2ur_lines {
        assert!(
            line.contains(":-:S13]"),
            "R2UR.BROADCAST into Stage-0 tcgen05/LDTM/UBLKCP/UTMA* must carry S13 no-Y (sm_103a silicon floor=12, S12..S15+Y collapses to 0/592):\n{line}\n{fz}"
        );
    }
    // UIADD3 and uniform-ALU sibling ULEA -> UTCQMMA u0 must carry S09 (closing defaults.mma_input=7 < silicon floor 8).
    let uiadd = insns.iter().copied().find(|l| l.contains("UIADD3 UR14")).expect("UIADD3 UR14 line");
    assert!(
        uiadd.contains(":S09]") || uiadd.contains(":S10]"),
        "UIADD3 -> UTCQMMA u0 must carry >= S09 (sm_103a silicon floor=8, ptxas=9):\n{uiadd}\n{fz}"
    );
    let ulea = insns.iter().copied().find(|l| l.contains("ULEA UR14")).expect("ULEA UR14 line");
    assert!(
        ulea.contains(":S09]") || ulea.contains(":S10]"),
        "ULEA -> UTCQMMA u0 conservative sibling must carry >= S09 (closing defaults.mma_input=7):\n{ulea}\n{fz}"
    );

    // Lowering R2UR->UTCHMMA u0 from S13 to S11 and UIADD3->UTCQMMA u0 from S09 to S07 must be
    // caught by CUBIT_DEP_VERIFY=1 as below a table cell.
    let broken_r2ur = fz.replacen(":-:S13] R2UR.BROADCAST UR12, R2", ":-:S11] R2UR.BROADCAST UR12, R2", 1);
    assert_ne!(broken_r2ur, fz, "expected S13 on R2UR.BROADCAST UR12 in:\n{fz}");
    let (ok_b1, _, log_b1) = run_asm_sm103a(
        &broken_r2ur,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_DEP_TABLE", "sm103a"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok_b1, "broken R2UR DEP_VERIFY assembly failed:\n{log_b1}");
    assert!(
        log_b1.contains("DEP_VERIFY 1 below a table cell"),
        "DEP_VERIFY must catch R2UR->UTCHMMA u0 lowered to S11 as below a table cell:\n{log_b1}"
    );

    let broken_uiadd = fz.replacen("S09] UIADD3 UR14,", "S07] UIADD3 UR14,", 1);
    assert_ne!(broken_uiadd, fz, "expected S09 on UIADD3 UR14 in:\n{fz}");
    let (ok_b2, _, log_b2) = run_asm_sm103a(
        &broken_uiadd,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_DEP_TABLE", "sm103a"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok_b2, "broken UIADD3 DEP_VERIFY assembly failed:\n{log_b2}");
    assert!(
        log_b2.contains("DEP_VERIFY 1 below a table cell"),
        "DEP_VERIFY must catch UIADD3->UTCQMMA u0 lowered to S07 as below a table cell:\n{log_b2}"
    );
}

#[test]
fn sm103a_utc_ops_wait_token_fence_under_wait_policy_1() {
    let _guard = SYNC_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("CUBIT_SYNC_CLASSES", "1");

    let mut failures: Vec<String> = Vec::new();

    // 1. Unit check: UTCHMMA, UTCQMMA, UTCIMMA, UTCMMA, UTCCP, and UTCBAR all wait TOKEN_FENCE.
    for op in [
        "UTCHMMA gdesc[UR14], gdesc[UR12], tmem[UR6], tmem[UR4], idesc[UR5], !UPT",
        "UTCQMMA gdesc[UR14], gdesc[UR12], tmem[UR6], tmem[UR4], idesc[UR5], !UPT",
        "UTCIMMA gdesc[UR14], gdesc[UR12], tmem[UR6], tmem[UR4], idesc[UR5], !UPT",
        "UTCMMA gdesc[UR14], gdesc[UR12], tmem[UR6], tmem[UR4], idesc[UR5], !UPT",
        "UTCCP.T.S tmem[UR6], gdesc[UR10]",
        "UTCBAR [UR8], URZ",
    ] {
        let cls = classify(&parse_one(op)).expect(op);
        if !cls.waits.contains(&cubit::sync_class::TOKEN_FENCE) {
            failures.push(format!("{op} must wait TOKEN_FENCE: {cls:?}"));
        }
    }

    // 2. End-to-end check under CUBIT_WAIT_POLICY=1: FENCE.VIEW.ASYNC.S write barrier MUST be
    //    waited on or before UTCHMMA, UTCCP, and UTCBAR.
    let env_wp1 = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_DEP_VERIFY", "1"),
    ];
    for (tag, consumer_op, consumer_needle) in [
        (
            "utchmma",
            "UTCHMMA gdesc[UR14], gdesc[UR12], tmem[UR6], tmem[UR4], idesc[UR5], !UPT",
            "UTCHMMA",
        ),
        ("utccp", "UTCCP.T.S tmem[UR6], gdesc[UR10]", "UTCCP"),
        ("utcbar", "UTCBAR [UR8], URZ", "UTCBAR"),
    ] {
        let kernel = format!(
            "\
.entry sm103a_fence_before_{tag}_wp1
    .reg R0-R15
    .param ptr out
    UMOV UR4, 0x0 ;
    UMOV UR5, 0x0 ;
    UMOV UR6, 0x0 ;
    UMOV UR8, 0x0 ;
    UMOV UR10, 0x0 ;
    UMOV UR11, 0x0 ;
    UMOV UR12, 0x0 ;
    UMOV UR13, 0x0 ;
    UMOV UR14, 0x0 ;
    UMOV UR15, 0x0 ;
    STS.128 [R2+0x200], R4 ;
    MEMBAR.ALL.CTA ;
    FENCE.VIEW.ASYNC.S ;
    NOP ;
    {consumer_op} ;
    BAR.SYNC.DEFER_BLOCKING 0x1, 0x400 ;
    EXIT ;
.endentry
"
        );
        let (ok, fz, log) = run_asm_sm103a(&kernel, &env_wp1);
        assert!(ok, "FENCE->{consumer_needle} wp1 assembly failed:\n{log}");
        let insns: Vec<&str> = fz.lines().map(str::trim).filter(|l| l.starts_with('[')).collect();
        let fi = insns
            .iter()
            .position(|l| l.contains("FENCE.VIEW.ASYNC.S"))
            .expect("FENCE line");
        let ui = insns
            .iter()
            .position(|l| l.contains(consumer_needle))
            .expect("consumer line");
        let wb = insns[fi]
            .split(':')
            .nth(2)
            .and_then(|s| s.strip_prefix('W'))
            .and_then(|s| s.chars().next())
            .unwrap_or('-');
        if !wb.is_ascii_digit() {
            failures.push(format!(
                "FENCE.VIEW.ASYNC.S must arm a write barrier before {consumer_needle}:\n{fz}"
            ));
        } else {
            let waited = (fi + 1..=ui).any(|k| {
                let bfield = insns[k].split(':').next().unwrap_or("");
                bfield.starts_with("[B") && bfield.contains(wb)
            });
            if !waited {
                failures.push(format!(
                    "FENCE.VIEW.ASYNC.S write barrier W{wb} must be waited on or before {consumer_needle} under CUBIT_WAIT_POLICY=1:\n{fz}"
                ));
            }
        }
    }

    assert!(
        failures.is_empty(),
        "TOKEN_FENCE wait assertions failed ({}):\n{}",
        failures.len(),
        failures.join("\n---\n")
    );
}

#[test]
fn sm103a_ldtm_max_stat_u2_r2ur_and_uiadd3_floors_and_no_yield() {
    let _guard = SYNC_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let kernel = "\
.entry sm103a_ldtm_u2_floors
    .reg R0-R39
    .param ptr out
    MOV R2, 0x0 ;
    UMOV UR4, 0x0 ;
    UMOV UR6, 0x0 ;
    R2UR.BROADCAST UR4, R2 ;
    LDTM.F32.MAX.STAT.x32 RZ, R4, tmem[UR4] ;
    UIADD3 UR6, UPT, UPT, UR4, 0x10, URZ ;
    LDTM.F32.MAX.STAT.x32 RZ, R4, tmem[UR6] ;
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm_sm103a(
        kernel,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "sm_103a LDTM.F32.MAX.STAT.x32 assembly failed:\n{log}");
    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "expected clean DEP_VERIFY on LDTM:u2 kernel:\n{log}"
    );
    assert!(
        !log.contains("R2UR -> LDTM") && !log.contains("UIADD3 -> LDTM"),
        "R2UR -> LDTM:u2 and UIADD3 -> LDTM:u2 must be priced by table cells, not defaults:\n{log}"
    );
    let insns: Vec<&str> = fz.lines().map(str::trim).filter(|l| l.starts_with('[')).collect();
    let r2ur = insns
        .iter()
        .copied()
        .find(|l| l.contains("R2UR.BROADCAST UR4, R2"))
        .expect("R2UR.BROADCAST UR4 line");
    assert!(
        r2ur.contains(":-:S13]"),
        "R2UR.BROADCAST -> LDTM.F32.MAX.STAT.x32 (role u2) must carry S13 no-Y:\n{r2ur}\n{fz}"
    );
    let uiadd = insns
        .iter()
        .copied()
        .find(|l| l.contains("UIADD3 UR6,"))
        .expect("UIADD3 UR6 line");
    assert!(
        uiadd.contains(":S09]") || uiadd.contains(":S10]"),
        "UIADD3 -> LDTM.F32.MAX.STAT.x32 (role u2) must carry >= S09:\n{uiadd}\n{fz}"
    );

    // Lowering R2UR -> LDTM:u2 from S13 to S11 and UIADD3 -> LDTM:u2 from S09 to S07 must both
    // be caught by CUBIT_DEP_VERIFY=1 as `1 below a table cell` (not `below a default`).
    let broken_r2ur = fz.replacen(":-:S13] R2UR.BROADCAST UR4, R2", ":-:S11] R2UR.BROADCAST UR4, R2", 1);
    assert_ne!(broken_r2ur, fz, "expected S13 on R2UR.BROADCAST UR4 in:\n{fz}");
    let (ok_b1, _, log_b1) = run_asm_sm103a(
        &broken_r2ur,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_DEP_TABLE", "sm103a"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok_b1, "broken R2UR->LDTM:u2 DEP_VERIFY failed:\n{log_b1}");
    assert!(
        log_b1.contains("DEP_VERIFY 1 below a table cell"),
        "DEP_VERIFY must catch R2UR -> LDTM:u2 lowered to S11 as below a table cell:\n{log_b1}"
    );

    let broken_uiadd = fz.replacen("S09] UIADD3 UR6,", "S07] UIADD3 UR6,", 1);
    assert_ne!(broken_uiadd, fz, "expected S09 on UIADD3 UR6 in:\n{fz}");
    let (ok_b2, _, log_b2) = run_asm_sm103a(
        &broken_uiadd,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_DEP_TABLE", "sm103a"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok_b2, "broken UIADD3->LDTM:u2 DEP_VERIFY failed:\n{log_b2}");
    assert!(
        log_b2.contains("DEP_VERIFY 1 below a table cell"),
        "DEP_VERIFY must catch UIADD3 -> LDTM:u2 lowered to S07 as below a table cell:\n{log_b2}"
    );
}
