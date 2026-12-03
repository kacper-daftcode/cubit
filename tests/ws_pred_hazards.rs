//! Issue 3: Predicate-invariant path sensitivity for warp-specialized kernels (`@P0 BRA` / `@!P0 BRA`
//! and `@UP0 BRA` / `BRA.U UP0`).
//!
//! Proves BOTH:
//! 1. Zero false-positive `HAZ RAW`, `HAZ paths`, `FLOW RAW`, and cross-role `WRITE AFTER WRITE`
//!    warnings when producer and consumer live in predicate-disjoint warp roles (`P0` or `UP0` set
//!    once in the prologue and never modified in the loop/epilogue).
//! 2. 100% detection of real intra-role RAW hazards (epilogue `LDS.128 R24` clobbering `R27` before
//!    `IMAD R0, R27`, unwaited `LDG` in DECODE, unwaited `LDS` in MMA) AND hazards across a
//!    non-invariant (reassigned) predicate.

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const TABLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");

fn run_asm(src_text: &str, env: &[(&str, &str)]) -> String {
    let dir = std::env::temp_dir().join(format!(
        "wspred_{}_{}",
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
    let _ = std::fs::remove_dir_all(&dir);
    assert!(o.status.success(), "asm {env:?} failed:\n{log}\n{src_text}");
    log
}

/// Warp-specialized kernel modelled directly after `uk3_m16x4cf_k6144_n512.sass`:
/// - `P0` is set once in the prologue (`tid/32 < 8` -> MMA, `>= 8` -> DECODE) and never modified.
/// - DECODE (`!P0`) loads `R44..R47` via `LDG` on `W3` and uses them inside DECODE (waiting `B3`
///   at the next iteration's DECODE head, leaving `W3` unwaited along the text fallthrough into
///   `L_ODD_MMA:` and along the loop-exit path to `L_FOLD_BAR`).
/// - MMA (`P0`) accumulates `R44..R47` with `HMMA.16816.F32` and converts them in the epilogue
///   with `F2FP.F16.F32.PACK_AB`.
const WS_CLEAN_P0: &str = "\
.entry ws_clean_p0
    .reg R0-R59
    .bar B0-B0
    .param u64 d_tr
    .param u64 d_c
    .shared .align 16 smem[16384]
    [B------:R-:W4:-:S02] LDCU.64 UR4, c[0x0][0x358] ;
    [B------:R-:W5:-:S02] S2R R7, SR_TID.X ;
    [B------:R-:W1:-:S02] LDC.64 R12, c[0x0][0x380] ;
    [B-----5:R-:W-:-:S06] SHF.R.U32.HI R5, RZ, 0x5, R7 ;
    [B------:R-:W-:-:S14] ISETP.LT.AND P0, PT, R5, 0x8, PT ;
    [B------:R-:W-:-:S02] MOV R10, 0x4 ;
    [B------:R-:W-:-:S06] @P0 BRA L_INIT_MMA ;
    [B-1--4-:R-:W3:-:S02] LDG.E.LTC128B R44, desc[UR4][R12.64+0x0] ;
    [B------:R-:W3:-:S02] LDG.E.LTC128B R45, desc[UR4][R12.64+0x4] ;
    [B------:R-:W3:-:S02] LDG.E.LTC128B R46, desc[UR4][R12.64+0x8] ;
    [B------:R-:W3:-:S02] LDG.E.LTC128B R47, desc[UR4][R12.64+0xc] ;
    [B------:R-:W-:-:S06] BRA L_PRIME_BAR ;
L_INIT_MMA:
    [B------:R-:W-:-:S01] MOV R16, RZ ;
    [B------:R-:W-:-:S01] MOV R17, RZ ;
    [B------:R-:W-:-:S01] MOV R18, RZ ;
    [B------:R-:W-:-:S01] MOV R19, RZ ;
    [B------:R-:W-:-:S01] MOV R22, RZ ;
    [B------:R-:W-:-:S01] MOV R23, RZ ;
    [B------:R-:W-:-:S01] MOV R44, RZ ;
    [B------:R-:W-:-:S01] MOV R45, RZ ;
    [B------:R-:W-:-:S01] MOV R46, RZ ;
    [B------:R-:W-:-:S01] MOV R47, RZ ;
    [B----4-:R-:W-:-:S02] MOV R0, RZ ;
L_PRIME_BAR:
    [B------:R-:W-:Y:S06] BAR.SYNC.DEFER_BLOCKING 0x0 ;
L_LOOP_TOP:
    [B------:R-:W-:-:S06] IADD3 R10, PT, PT, R10, -0x1, RZ ;
    [B------:R-:W-:-:S14] ISETP.GT.AND P3, PT, R10, RZ, PT ;
    [B------:R-:W-:-:S06] @P0 BRA L_ODD_MMA ;
    [B---3--:R-:W-:-:S04] IADD3 R8, PT, PT, R44, R45, R46 ;
    [B------:R-:W-:-:S04] IADD3 R9, PT, PT, R8, R47, RZ ;
    [B------:R-:W-:-:S06] @!P3 BRA L_BAR_ODD ;
    [B------:R-:W3:-:S02] LDG.E.LTC128B R44, desc[UR4][R12.64+0x0] ;
    [B------:R-:W3:-:S02] LDG.E.LTC128B R45, desc[UR4][R12.64+0x4] ;
    [B------:R-:W3:-:S02] LDG.E.LTC128B R46, desc[UR4][R12.64+0x8] ;
    [B------:R-:W3:-:S02] LDG.E.LTC128B R47, desc[UR4][R12.64+0xc] ;
    [B------:R-:W-:-:S06] BRA L_BAR_ODD ;
L_ODD_MMA:
    [B------:R-:W-:-:S14] HMMA.16816.F32 R44, R16, R22, R44 ;
L_BAR_ODD:
    [B------:R-:W-:Y:S06] BAR.SYNC.DEFER_BLOCKING 0x0 ;
    [B------:R-:W-:-:S06] @P3 BRA L_LOOP_TOP ;
    [B------:R-:W-:-:S06] @!P0 BRA L_FOLD_BAR ;
    [B------:R-:W-:-:S06] F2FP.F16.F32.PACK_AB R44, R45, R44 ;
    [B------:R-:W-:-:S06] F2FP.F16.F32.PACK_AB R46, R47, R46 ;
    [B------:R0:W-:-:S02] STS [R0+0x0], R44 ;
    [B0-----:R-:W-:-:S02] MOV R0, RZ ;
L_FOLD_BAR:
    [B------:R-:W-:Y:S06] BAR.SYNC.DEFER_BLOCKING 0x0 ;
    [B------:R-:W2:-:S02] LDC.64 R16, c[0x0][0x388] ;
    [B------:R-:W0:-:S02] LDS.128 R24, [R0+0x0] ;
    [B0-2---:R-:W-:-:S04] STG.E.128 desc[UR4][R16.64], R24 ;
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";

/// Uniform-predicate warp-specialized kernel (`UISETP` -> `@UP0 BRA` / `@!UP0 BRA`).
const WS_CLEAN_UP0: &str = "\
.entry ws_clean_up0
    .reg R0-R59
    .bar B0-B0
    .param u64 d_tr
    .shared .align 16 smem[4096]
    [B------:R-:W4:-:S02] LDCU.64 UR4, c[0x0][0x358] ;
    [B------:R-:W5:-:S02] S2UR UR6, SR_TID.X ;
    [B------:R-:W1:-:S02] LDC.64 R12, c[0x0][0x380] ;
    [B-----5:R-:W-:-:S06] UISETP.LT.AND UP0, UPT, UR6, 0x100, UPT ;
    [B------:R-:W-:-:S06] BRA.U UP0, L_MMA ;
    [B-1--4-:R-:W3:-:S02] LDG.E.LTC128B R44, desc[UR4][R12.64+0x0] ;
    [B------:R-:W3:-:S02] LDG.E.LTC128B R45, desc[UR4][R12.64+0x4] ;
    [B------:R-:W3:-:S02] LDG.E.LTC128B R46, desc[UR4][R12.64+0x8] ;
    [B------:R-:W3:-:S02] LDG.E.LTC128B R47, desc[UR4][R12.64+0xc] ;
    [B------:R-:W-:-:S06] BRA L_DONE ;
L_MMA:
    [B------:R-:W-:-:S01] MOV R16, RZ ;
    [B------:R-:W-:-:S01] MOV R17, RZ ;
    [B------:R-:W-:-:S01] MOV R18, RZ ;
    [B------:R-:W-:-:S01] MOV R19, RZ ;
    [B------:R-:W-:-:S01] MOV R22, RZ ;
    [B------:R-:W-:-:S01] MOV R23, RZ ;
    [B------:R-:W-:-:S14] HMMA.16816.F32 R44, R16, R22, R44 ;
L_DONE:
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";

#[test]
fn predicate_disjoint_warp_specialized_roles_produce_zero_false_positive_hazards() {
    let env_all = &[
        ("CUBIT_HAZ", "1"),
        ("CUBIT_VERIFY", "1"),
        ("CUBIT_VERIFY_FLOW", "1"),
    ];
    for (name, src) in [("P0", WS_CLEAN_P0), ("UP0", WS_CLEAN_UP0)] {
        let log_def = run_asm(src, &[]);
        assert!(!log_def.contains("HAZ RAW"), "{name} default must have 0 HAZ RAW:\n{log_def}");

        let log = run_asm(src, env_all);
        assert!(!log.contains("HAZ RAW"), "{name} CUBIT_HAZ=1 must have 0 HAZ RAW:\n{log}");
        assert!(!log.contains("HAZ paths:"), "{name} CUBIT_HAZ=1 must have 0 HAZ paths:\n{log}");
        assert!(
            log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR, 0 recycle-stale"),
            "{name} CUBIT_VERIFY_FLOW must be clean:\n{log}"
        );
        assert!(!log.contains("WRITE AFTER WRITE:"), "{name} must have 0 cross-role WAW:\n{log}");
    }
}

#[test]
fn real_epilogue_lds128_clobber_raw_hazard_is_still_caught() {
    // Epilogue bug class from x4c-ws8-v3 bringup: `LDS.128 R24, [R23]` writes R24..R27 on W0,
    // and `IMAD R0, R27, 0x10, R0` reads R27 BEFORE waiting B0!
    let epilogue_bug = WS_CLEAN_P0.replace(
        "[B------:R-:W0:-:S02] LDS.128 R24, [R0+0x0] ;",
        "[B------:R-:W0:-:S02] LDS.128 R24, [R0+0x0] ;\n    [B------:R-:W-:-:S06] IMAD R0, R27, 0x10, R0 ;",
    );
    let log_def = run_asm(&epilogue_bug, &[]);
    assert!(
        log_def.contains("HAZ RAW") && log_def.contains("IMAD") && log_def.contains("reads R27"),
        "default HAZ RAW must catch epilogue LDS.128 R24 -> IMAD R27:\n{log_def}"
    );
    let log_all = run_asm(
        &epilogue_bug,
        &[("CUBIT_HAZ", "1"), ("CUBIT_VERIFY", "1"), ("CUBIT_VERIFY_FLOW", "1")],
    );
    assert!(
        log_all.contains("HAZ RAW") && log_all.contains("reads R27"),
        "CUBIT_HAZ=1 must catch epilogue LDS.128 -> IMAD R27:\n{log_all}"
    );
    assert!(
        log_all.contains("FLOW RAW:") && log_all.contains("reads R27"),
        "CUBIT_VERIFY_FLOW must catch epilogue LDS.128 -> IMAD R27:\n{log_all}"
    );
}

#[test]
fn real_intra_role_unwaited_ldg_read_is_still_caught() {
    // Remove B3 wait from DECODE's `IADD3 R8, ..., R44, R45, R46` (same `!P0` role as `LDG R44..47`)!
    let same_role_bug = WS_CLEAN_P0.replace(
        "[B---3--:R-:W-:-:S04] IADD3 R8, PT, PT, R44, R45, R46 ;",
        "[B------:R-:W-:-:S04] IADD3 R8, PT, PT, R44, R45, R46 ;",
    );
    let log_all = run_asm(
        &same_role_bug,
        &[("CUBIT_HAZ", "1"), ("CUBIT_VERIFY", "1"), ("CUBIT_VERIFY_FLOW", "1")],
    );
    assert!(
        log_all.contains("HAZ RAW") && log_all.contains("IADD3 R8") && log_all.contains("reads R44"),
        "same-role unwaited LDG read must be caught by HAZ RAW:\n{log_all}"
    );
    assert!(
        log_all.contains("FLOW RAW:") && log_all.contains("IADD3") && log_all.contains("reads R44"),
        "same-role unwaited LDG read must be caught by CUBIT_VERIFY_FLOW:\n{log_all}"
    );
}

#[test]
fn non_invariant_reassigned_predicate_hazard_is_still_caught() {
    // P0 is reassigned between `!P0` producer and `@P0` consumer -> NOT predicate-disjoint!
    let reassigned = "\
.entry ws_reassigned_pred
    .reg R0-R47
    .param u64 d_tr
    [B------:R-:W4:-:S02] LDCU.64 UR4, c[0x0][0x358] ;
    [B------:R-:W1:-:S02] LDC.64 R12, c[0x0][0x380] ;
    [B------:R-:W-:-:S02] MOV R5, 0x9 ;
    [B------:R-:W-:-:S14] ISETP.LT.AND P0, PT, R5, 0x8, PT ;
    [B------:R-:W-:-:S06] @P0 BRA L_SKIP ;
    [B-1--4-:R-:W3:-:S02] LDG.E R44, desc[UR4][R12.64+0x0] ;
    [B------:R-:W-:-:S14] ISETP.EQ.AND P0, PT, RZ, RZ, PT ;
L_SKIP:
    [B------:R-:W-:-:S06] @!P0 BRA L_END ;
    [B------:R-:W-:-:S02] MOV R8, R44 ;
L_END:
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let log = run_asm(
        reassigned,
        &[("CUBIT_HAZ", "1"), ("CUBIT_VERIFY", "1"), ("CUBIT_VERIFY_FLOW", "1")],
    );
    assert!(
        log.contains("HAZ RAW") && log.contains("MOV R8, R44") && log.contains("reads R44"),
        "reassigned P0 hazard must be caught by HAZ RAW:\n{log}"
    );
    assert!(
        log.contains("FLOW RAW:") && log.contains("MOV") && log.contains("reads R44"),
        "reassigned P0 hazard must be caught by CUBIT_VERIFY_FLOW:\n{log}"
    );
}

#[test]
fn vector_pred_does_not_suppress_uniform_register_raw_hazard() {
    // Vector predicates P0..P6 are per-thread, whereas uniform registers UR are shared warp-wide:
    // inside a diverged warp, Thread 0 (!P0) writing UR8 on W3 and Thread 16 (P0) reading UR8
    // without waiting B3 STILL race. Only uniform predicates (UP0..UP6) make UR accesses disjoint.
    let vec_pred_ur = "\
.entry ws_vec_pred_ur_race
    .reg R0-R15
    .param u64 d_tr
    [B------:R-:W5:-:S02] S2R R7, SR_TID.X ;
    [B-----5:R-:W-:-:S14] ISETP.LT.AND P0, PT, R7, 0x10, PT ;
    [B------:R-:W-:-:S06] @P0 BRA L_READ ;
    [B------:R-:W3:-:S02] S2UR UR8, SR_TID.X ;
    [B------:R-:W-:-:S06] BRA L_END ;
L_READ:
    [B------:R-:W-:-:S02] UMOV UR9, UR8 ;
L_END:
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let log_vec = run_asm(vec_pred_ur, &[("CUBIT_HAZ", "1")]);
    assert!(
        log_vec.contains("HAZ RAW") && log_vec.contains("UMOV") && log_vec.contains("reads UR8"),
        "vector P0 must NOT suppress warp-wide UR RAW hazard:\n{log_vec}"
    );

    // Control: uniform predicate UP0 IS warp-wide, so !UP0 writing UR8 and UP0 reading UR8 are disjoint.
    let upred_ur = "\
.entry ws_upred_ur_disjoint
    .reg R0-R15
    .param u64 d_tr
    [B------:R-:W5:-:S02] S2UR UR6, SR_TID.X ;
    [B-----5:R-:W-:-:S14] UISETP.LT.AND UP0, UPT, UR6, 0x100, UPT ;
    [B------:R-:W-:-:S06] BRA.U UP0, L_READ ;
    [B------:R-:W3:-:S02] S2UR UR8, SR_TID.X ;
    [B------:R-:W-:-:S06] BRA L_END ;
L_READ:
    [B------:R-:W-:-:S02] UMOV UR9, UR8 ;
L_END:
    [B------:R-:W-:-:S05] EXIT ;
.endentry
";
    let log_up = run_asm(upred_ur, &[("CUBIT_HAZ", "1")]);
    assert!(
        !log_up.contains("HAZ RAW"),
        "uniform UP0 disjoint roles must produce 0 HAZ RAW on UR:\n{log_up}"
    );
}
