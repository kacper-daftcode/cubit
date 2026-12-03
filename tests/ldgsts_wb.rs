//! Issue 1: `LDGSTS` async global->shared write-barrier tracking in `reallocate_barriers`
//! and verification in `CUBIT_VERIFY` / `CUBIT_VERIFY_FLOW`.
//!
//! When a kernel uses direct `LDGSTS` without `LDGDEPBAR` / `ARRIVES.LDGSTSBAR`:
//! - `LDGSTS` writes shared memory asynchronously and carries a hardware write barrier (`W<bar>`).
//! - Consecutive `LDGSTS` instructions (before any SMEM consumer / barrier / control flow) batch
//!   onto one counting write barrier.
//! - The first reachable SMEM reader (`LDS`, `LDSM`, `LD`, `ATOMS`, `ATOM`) or CTA/warp sync
//!   (`BAR`, `BARRIER`, `SYNCS`, `MEMBAR`, `WARPSYNC`, `FENCE`) on every path waits that barrier
//!   (or, when `!can_wait`, the latest waitable instruction on each incoming live CFG path).
//! - `STS` does NOT prematurely drain `LDGSTS`, allowing full overlap of async A-tile copies with
//!   decoded-weight `STS` writes until `BAR.SYNC`.
//! - Kernels using the ptxas copy-group protocol (`LDGDEPBAR` / `ARRIVES.LDGSTSBAR`) keep `LDGSTS`
//!   at `W-` and synchronize through the group commit instead.

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const TABLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");

#[derive(Debug, Clone)]
struct Line {
    wait: u8,
    #[allow(dead_code)]
    rb: Option<u8>,
    wb: Option<u8>,
    text: String,
}

impl Line {
    fn waits(&self, b: u8) -> bool {
        self.wait & (1 << b) != 0
    }
}

fn parse_line(l: &str) -> Option<Line> {
    let t = l.trim_start();
    let rest = match t.find("[B") {
        Some(p) => &t[p..],
        None => return None,
    };
    let close = rest.find(']')?;
    let f: Vec<&str> = rest[1..close].split(':').collect();
    if f.len() != 5 || !f[0].starts_with('B') || !f[4].starts_with('S') {
        return None;
    }
    let wait = f[0][1..]
        .chars()
        .filter_map(|c| c.to_digit(10))
        .fold(0u8, |m, b| m | (1 << b));
    let bar = |s: &str| s[1..].parse::<u8>().ok();
    Some(Line {
        wait,
        rb: bar(f[1]),
        wb: bar(f[2]),
        text: rest[close + 1..].trim().trim_end_matches(';').trim().to_string(),
    })
}

fn build(src_text: &str, env: &[(&str, &str)]) -> (Vec<Line>, String) {
    let dir = std::env::temp_dir().join(format!(
        "ldgsts_wb_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(&src, src_text).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", "-t", TABLE, src.to_str().unwrap(), "-o", out.to_str().unwrap()])
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run cubit asm");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.status.success(), "asm {env:?} failed:\n{log}\n{src_text}");
    let d = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["disassemble", "-t", TABLE, "--frozen", out.to_str().unwrap()])
        .env_clear()
        .output()
        .expect("run cubit disassemble");
    let frozen = String::from_utf8_lossy(&d.stdout).into_owned();
    assert!(d.status.success(), "disassemble failed:\n{frozen}");
    let _ = std::fs::remove_dir_all(&dir);
    let lines: Vec<Line> = frozen.lines().filter_map(parse_line).collect();
    (lines, log)
}

/// EXL3 warp-specialized pattern: `!P0` producer issues 2x `LDGSTS.E.BYPASS.128`, overlaps with
/// `STS.128`, advances address, and jumps via `BRA L_bar` over the `@P0` arm to `BAR.SYNC.DEFER_BLOCKING`.
const WS_BAR_KERNEL: &str = "\
.entry ldgsts_ws_bar
    .reg R0-R47
    .bar B0-B0
    .param u64 d_a
    .param u64 d_c
    .shared .align 16 smem[16384]
    LDCU.64 UR4, c[0x0][0x358] ;
    S2R R7, SR_TID.X ;
    LDC.64 R14, c[0x0][0x380] ;
    LDC.64 R16, c[0x0][0x388] ;
    SHF.R.U32.HI R5, RZ, 0x5, R7 ;
    ISETP.LT.AND P0, PT, R5, 0x8, PT ;
    MOV R40, 0x2000 ;
    MOV R4, RZ ;
    MOV R26, 0x800 ;
    @P0 BRA L_MMA ;
    LDGSTS.E.BYPASS.128 [R40+0x0], desc[UR4][R14.64+0x0] ;
    LDGSTS.E.BYPASS.128 [R40+0x800], desc[UR4][R14.64+0x200] ;
    MOV R20, R7 ;
    MOV R21, R7 ;
    MOV R22, R7 ;
    MOV R23, R7 ;
    STS.128 [R4+0x0], R20 ;
    MOV R0, RZ ;
    IMAD.WIDE.U32 R14, R26, 0x1, R14 ;
    BRA L_BAR ;
L_MMA:
    MOV R24, RZ ;
    MOV R25, RZ ;
L_BAR:
    BAR.SYNC.DEFER_BLOCKING 0x0 ;
    LDS.128 R12, [R40+0x0] ;
    STG.E.128 desc[UR4][R16.64], R12 ;
    EXIT ;
.endentry
";

/// Same-warp EXL3 decode ring pattern (no `BAR.SYNC`): `LDGSTS.E.64` stages into SMEM,
/// ALU work overlaps, then `LDS` / `LDS.128` reads the SMEM buffer.
const RING_LDS_KERNEL: &str = "\
.entry ldgsts_ring_lds
    .reg R0-R31
    .param u64 d_a
    .param u64 d_c
    .shared .align 16 smem[4096]
    LDCU.64 UR4, c[0x0][0x358] ;
    LDC.64 R12, c[0x0][0x380] ;
    LDC.64 R16, c[0x0][0x388] ;
    MOV R10, RZ ;
    MOV R11, RZ ;
    LDGSTS.E.64 [R10+0x0], desc[UR4][R12.64] ;
    IADD3 R6, PT, PT, R10, 0x10, RZ ;
    IADD3 R7, PT, PT, R6, 0x20, RZ ;
    LDS R2, [R11+0x0] ;
    IADD3 R2, PT, PT, R2, R7, RZ ;
    STG.E desc[UR4][R16.64], R2 ;
    EXIT ;
.endentry
";

/// ptxas copy-group pattern (`LDGDEPBAR` + `DEPBAR.LE SB0`): `LDGSTS` stays `W-`.
const COPY_GROUP_KERNEL: &str = "\
.entry ldgsts_copy_group
    .reg R0-R31
    .param u64 d_a
    .param u64 d_c
    .shared .align 16 smem[4096]
    LDCU.64 UR4, c[0x0][0x358] ;
    LDC.64 R12, c[0x0][0x380] ;
    LDC.64 R16, c[0x0][0x388] ;
    MOV R10, RZ ;
    LDGSTS.E.BYPASS.128 [R10+0x0], desc[UR4][R12.64] ;
    LDGDEPBAR ;
    DEPBAR.LE SB0, 0x0 ;
    LDS.128 R20, [R10+0x0] ;
    STG.E.128 desc[UR4][R16.64], R20 ;
    EXIT ;
.endentry
";

#[test]
fn ldgsts_sets_wb_and_waits_before_bar_sync_not_prematurely_on_sts() {
    let modes: &[&[(&str, &str)]] = &[
        &[("CUBIT_VERIFY", "1"), ("CUBIT_VERIFY_FLOW", "1")],
        &[("CUBIT_SCHED2", "1"), ("CUBIT_VERIFY", "1"), ("CUBIT_VERIFY_FLOW", "1")],
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm120"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_FLOW", "1"),
        ],
    ];
    for env in modes {
        let (lines, log) = build(WS_BAR_KERNEL, env);
        let c0 = lines.iter().position(|l| l.text.contains("LDGSTS") && !l.text.contains("0x800")).unwrap();
        let c1 = lines.iter().position(|l| l.text.contains("LDGSTS") && l.text.contains("0x800")).unwrap();
        let sts = lines.iter().position(|l| l.text.starts_with("STS.128")).unwrap();
        let bra = lines.iter().position(|l| l.text.starts_with("BRA ")).unwrap();
        let bar = lines.iter().position(|l| l.text.starts_with("BAR.SYNC")).unwrap();

        let wb0 = lines[c0].wb.unwrap_or_else(|| panic!("{env:?}: LDGSTS #0 missing write barrier:\n{lines:#?}"));
        let wb1 = lines[c1].wb.unwrap_or_else(|| panic!("{env:?}: LDGSTS #1 missing write barrier:\n{lines:#?}"));
        assert_eq!(wb0, wb1, "{env:?}: consecutive LDGSTS should batch on one counting write barrier:\n{lines:#?}");

        // STS writes a disjoint region and must NOT drain LDGSTS prematurely.
        assert!(!lines[sts].waits(wb0), "{env:?}: STS should not prematurely wait LDGSTS wb{wb0}:\n{lines:#?}");

        // On the DECODE path (c1+1..=bra) or on BAR.SYNC itself, wb0 MUST be waited!
        let waited_on_decode_path = lines[c1 + 1..=bra].iter().any(|l| l.waits(wb0)) || lines[bar].waits(wb0);
        assert!(
            waited_on_decode_path,
            "{env:?}: LDGSTS wb{wb0} was NOT waited on DECODE path before BAR.SYNC (must not park only in L_MMA!):\n{lines:#?}"
        );

        assert!(
            log.contains("CUBIT_VERIFY: 0 unprotected RAW, 0 broken WAR, 0 recycle-stale"),
            "{env:?}: verifier failed:\n{log}"
        );
        assert!(
            log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR, 0 recycle-stale"),
            "{env:?}: flow verifier failed:\n{log}"
        );
    }
}

#[test]
fn ldgsts_sets_wb_and_waits_before_same_warp_lds() {
    let modes: &[&[(&str, &str)]] = &[
        &[("CUBIT_VERIFY", "1"), ("CUBIT_VERIFY_FLOW", "1")],
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm120"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_FLOW", "1"),
        ],
    ];
    for env in modes {
        let (lines, log) = build(RING_LDS_KERNEL, env);
        let copy = lines.iter().position(|l| l.text.contains("LDGSTS")).unwrap();
        let lds = lines.iter().position(|l| l.text.starts_with("LDS ")).unwrap();
        let wb = lines[copy].wb.unwrap_or_else(|| panic!("{env:?}: LDGSTS missing write barrier:\n{lines:#?}"));
        let waited = lines[copy + 1..=lds].iter().any(|l| l.waits(wb));
        assert!(waited, "{env:?}: LDGSTS wb{wb} not waited before LDS:\n{lines:#?}");
        assert!(
            log.contains("CUBIT_VERIFY: 0 unprotected RAW, 0 broken WAR, 0 recycle-stale"),
            "{env:?}:\n{log}"
        );
        assert!(
            log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR, 0 recycle-stale"),
            "{env:?}:\n{log}"
        );
    }
}

#[test]
fn ldgsts_with_ldgdepbar_keeps_group_protocol_without_direct_wb() {
    let env = &[
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
    ];
    let (lines, _) = build(COPY_GROUP_KERNEL, env);
    let copy = lines.iter().find(|l| l.text.contains("LDGSTS")).unwrap();
    let commit = lines.iter().find(|l| l.text.starts_with("LDGDEPBAR")).unwrap();
    assert_eq!(copy.wb, None, "LDGDEPBAR kernel must not assign direct wb to LDGSTS:\n{lines:#?}");
    assert_eq!(commit.wb, Some(0), "LDGDEPBAR commits copy group on SB0:\n{lines:#?}");
}

#[test]
fn verify_flow_catches_unwaited_ldgsts_wb_reaching_bar_sync() {
    let bad = "\
.entry ldgsts_unwaited_bar
    .reg R0-R47
    .bar B0-B0
    .param u64 d_a
    .shared .align 16 smem[4096]
    [B------:R-:W4:-:S02] LDCU.64 UR4, c[0x0][0x358] ;
    [B------:R-:W3:-:S02] LDC.64 R14, c[0x0][0x380] ;
    [B------:R-:W-:-:S02] MOV R40, RZ ;
    [B---34-:R-:W0:-:S02] LDGSTS.E.BYPASS.128 [R40+0x0], desc[UR4][R14.64+0x0] ;
    [B------:R-:W-:-:S06] MOV R0, RZ ;
    [B------:R-:W-:Y:S06] BAR.SYNC.DEFER_BLOCKING 0x0 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let (_, log) = build(bad, &[("CUBIT_VERIFY", "1"), ("CUBIT_VERIFY_FLOW", "1")]);
    assert!(
        log.contains("FLOW RAW:") && log.contains("BAR.SYNC.DEFER_BLOCKING") && log.contains("LDGSTS"),
        "CUBIT_VERIFY_FLOW must catch unwaited LDGSTS wb reaching BAR.SYNC:\n{log}"
    );

    let good = bad.replace("[B------:R-:W-:-:S06] MOV R0, RZ ;", "[B0-----:R-:W-:-:S06] MOV R0, RZ ;");
    let (_, log_ok) = build(&good, &[("CUBIT_VERIFY", "1"), ("CUBIT_VERIFY_FLOW", "1")]);
    assert!(
        log_ok.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR, 0 recycle-stale"),
        "waited LDGSTS before BAR.SYNC must be clean:\n{log_ok}"
    );
}
