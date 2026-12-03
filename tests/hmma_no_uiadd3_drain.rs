//! Issue 2: Scheduling SM120 `HMMA.16816.F32` kernels under `CUBIT_SYNC_CLASSES=1`
//! (with or without `CUBIT_SCHED2` / `CUBIT_SCHED2_LAT=sm120`) must NOT bloat code with
//! legacy `@!UPT UIADD3` writeback drains even when `CUBIT_MMA_PTXAS=1` is not explicitly set,
//! while still maintaining 0 `TENSOR HOLD`, 0 `TENSOR LANDING`, and 0 `DEP` deficits.

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const TABLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");

fn run_asm(src_text: &str, env: &[(&str, &str)]) -> (String, String) {
    let dir = std::env::temp_dir().join(format!(
        "hmma_nodrain_{}_{}",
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
    (frozen, log)
}

/// Unrolled EXL3-style HMMA body (independent ALU work between HMMAs + accumulator consumer at end)
/// plus a tight MMA loop with back-edge branch (exercises both unrolled and looped HMMA paths).
const EXL3_HMMA_KERNEL: &str = "\
.entry hmma_exl3_style
    .reg R0-R47
    .param u64 out
    LDCU.64 UR4, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    MOV R12, RZ ;
    MOV R13, RZ ;
    MOV R14, RZ ;
    MOV R15, RZ ;
    MOV R16, RZ ;
    MOV R17, RZ ;
    MOV R24, RZ ;
    MOV R25, RZ ;
    MOV R26, RZ ;
    MOV R27, RZ ;
    MOV R28, RZ ;
    MOV R29, RZ ;
    MOV R30, RZ ;
    MOV R31, RZ ;
    MOV R20, RZ ;
L_top:
    HMMA.16816.F32 R24, R12, R16, R24 ;
    IADD3 R6, PT, PT, R20, 0x1, RZ ;
    IMAD R7, R6, 0x3, RZ ;
    IADD3 R8, PT, PT, R7, 0x5, RZ ;
    HMMA.16816.F32 R28, R12, R16, R28 ;
    IADD3 R12, PT, PT, R8, 0x1, RZ ;
    IADD3 R20, PT, PT, R20, 0x1, RZ ;
    ISETP.NE.AND P0, PT, R20, 0x4, PT ;
    @P0 BRA L_top ;
    HMMA.16816.F32 R24, R12, R16, R24 ;
    FADD R24, R24, R25 ;
    FADD R26, R26, R27 ;
    FADD R24, R24, R26 ;
    FADD R28, R28, R29 ;
    FADD R24, R24, R28 ;
    STG.E desc[UR4][R2.64], R24 ;
    EXIT ;
.endentry
";

#[test]
fn sync_classes_sm120_emits_zero_uiadd3_drains_and_zero_tensor_or_dep_deficits() {
    let modes: &[&[(&str, &str)]] = &[
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm120"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
            ("CUBIT_DEP_TABLE", "sm120"),
            ("CUBIT_VERIFY_TENSOR", "1"),
        ],
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_TENSOR", "1"),
        ],
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_TENSOR", "1"),
        ],
    ];
    for env in modes {
        let (frozen, log) = run_asm(EXL3_HMMA_KERNEL, env);
        let uiadd3 = frozen.lines().filter(|l| l.contains("UIADD3")).count();
        assert_eq!(uiadd3, 0, "{env:?}: expected 0 @!UPT UIADD3 drains, got {uiadd3}:\n{frozen}");
        assert!(
            log.contains("CUBIT_VERIFY_TENSOR: 0 source register(s) of a tensor instruction rewritten by a fixed-latency word closer than 8 issue cycles behind it, 0 branch(es) closer than 14"),
            "{env:?}: tensor laws failed:\n{log}\n{frozen}"
        );
        if env.iter().any(|&(k, _)| k == "CUBIT_DEP_VERIFY") {
            assert!(
                log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
                "{env:?}: DEP_VERIFY failed:\n{log}\n{frozen}"
            );
        }
    }
}

#[test]
fn explicit_mma_ptxas_zero_opts_back_into_legacy_drains() {
    let env = &[
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm120"),
        ("CUBIT_MMA_PTXAS", "0"),
    ];
    let (frozen, _) = run_asm(EXL3_HMMA_KERNEL, env);
    assert!(
        frozen.lines().any(|l| l.contains("@!UPT UIADD3")),
        "CUBIT_MMA_PTXAS=0 must allow opting back into legacy drains:\n{frozen}"
    );
}

#[test]
fn sm103a_sync_classes_keeps_mma_backedge_stall_11_and_drains() {
    const TABLE_103A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm103a.json.gz");
    let dir = std::env::temp_dir().join(format!(
        "hmma_sm103a_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(&src, EXL3_HMMA_KERNEL).unwrap();
    let env = &[("CUBIT_SYNC_CLASSES", "1"), ("CUBIT_SCHED2", "1")];
    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", "-t", TABLE_103A, src.to_str().unwrap(), "-o", out.to_str().unwrap()])
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run cubit asm sm103a");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.status.success(), "sm103a asm failed:\n{log}");
    let d = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["disassemble", "-t", TABLE_103A, "--frozen", out.to_str().unwrap()])
        .env_clear()
        .output()
        .expect("run cubit disassemble sm103a");
    let frozen = String::from_utf8_lossy(&d.stdout).into_owned();
    assert!(d.status.success(), "sm103a disassemble failed:\n{frozen}");
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        frozen.lines().any(|l| l.contains("@!UPT UIADD3")),
        "sm_103a under CUBIT_SYNC_CLASSES=1 must keep legacy @!UPT UIADD3 drains:\n{frozen}"
    );
    let backedge = frozen
        .lines()
        .find(|l| l.contains("@P0 BRA"))
        .unwrap_or_else(|| panic!("back-edge @P0 BRA not found:\n{frozen}"));
    assert!(
        backedge.contains(":S11]"),
        "sm_103a under CUBIT_SYNC_CLASSES=1 must keep MMA back-edge stall S11 (not drop to S05):\n{backedge}\n{frozen}"
    );
}
