//! SM120 `cr17` Commit 1 (`A114`) regression & soundness tests:
//! 1. `CR17-P1` #1: `ISETP.*.S64/U64` `S14` stall bump (`Y=0`) strips BOTH operand `.reuse`
//!    marks AND covert `!rsd[122..=124:1]` reuse residue bits on non-frozen instructions
//!    (`0` `REUSE FLAG` findings).
//! 2. `CR17-P1` #2: Store descriptor/base uniform register (`STG.E.* desc[URn]` /
//!    `STS [R+URn]`) WAR tracking protects non-straight-line CFG paths (loop back-edges &
//!    conditional branches) so `R2UR URn` waits the store's `:R` barrier (`FLOW=[0,0,*]`).
//! 3. `CR17-R1`: `wait_drained::may_fly_together` permits same-pipe vector global loads
//!    (`LDG`/`LD`, any width, guarded or unguarded, `!hand_sched`) to fly together on one
//!    scoreboard while strictly preserving `CR16-P0b` cross-pipe uniform/vector protection.

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);

const TB120: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");

const SM120_PRESET: &[(&str, &str)] = &[
    ("CUBIT_SYNC_CLASSES", "1"),
    ("CUBIT_SCHED2", "1"),
    ("CUBIT_SCHED2_LAT", "sm120"),
    ("CUBIT_SCHED2_MEMSTALL", "table"),
    ("CUBIT_SCHED2_LOWER", "1"),
    ("CUBIT_WAIT_POLICY", "1"),
    ("CUBIT_MMA_PTXAS", "1"),
    ("CUBIT_SM120_PRESET", "1"),
    ("CUBIT_VERIFY", "1"),
    ("CUBIT_VERIFY_FLOW", "1"),
    ("CUBIT_DEP_VERIFY", "1"),
];

const SM120_WDA_WIDE: &[(&str, &str)] = &[
    ("CUBIT_SYNC_CLASSES", "1"),
    ("CUBIT_SCHED2", "1"),
    ("CUBIT_SCHED2_LAT", "sm120"),
    ("CUBIT_SCHED2_MEMSTALL", "table"),
    ("CUBIT_SCHED2_LOWER", "1"),
    ("CUBIT_WAIT_POLICY", "1"),
    ("CUBIT_MMA_PTXAS", "1"),
    ("CUBIT_WAIT_DRAINED", "paths"),
    ("CUBIT_SB_KIND", "wide"),
    ("CUBIT_SB_APART", "1"),
    ("CUBIT_LOAD_TOP", "1"),
    ("CUBIT_VERIFY", "1"),
    ("CUBIT_VERIFY_FLOW", "1"),
    ("CUBIT_DEP_VERIFY", "1"),
];

#[derive(Debug, Clone)]
struct Word {
    wait: u8,
    rb: Option<u8>,
    wb: Option<u8>,
    yield_flag: bool,
    stall: u8,
    text: String,
}

fn parse_frozen_words(frozen: &str) -> Vec<Word> {
    frozen
        .lines()
        .filter_map(|line| {
            let open = line.find("[B")?;
            let close = line[open..].find(']')? + open;
            let f: Vec<&str> = line[open + 1..close].split(':').collect();
            if f.len() != 5 {
                return None;
            }
            let mut wait = 0u8;
            for (i, ch) in f[0][1..].chars().enumerate() {
                if ch != '-' {
                    wait |= 1 << i;
                }
            }
            let rb = f[1].as_bytes()[1];
            let wb = f[2].as_bytes()[1];
            Some(Word {
                wait,
                rb: if rb == b'-' { None } else { Some(rb - b'0') },
                wb: if wb == b'-' { None } else { Some(wb - b'0') },
                yield_flag: f[3] == "Y",
                stall: f[4][1..].parse().ok()?,
                text: line[close + 1..].trim().trim_end_matches(';').trim().to_string(),
            })
        })
        .collect()
}

fn asm_and_reverify(src: &str, env: &[(&str, &str)], tag: &str) -> (String, Vec<Word>, String, String) {
    let id = SCRATCH.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("cr17_c1_{}_{}_{}", std::process::id(), id, tag));
    std::fs::create_dir_all(&dir).unwrap();
    let src_p = dir.join("in.sass");
    let cub_p = dir.join("out.cubin");
    let fz_p = dir.join("out.frozen.sass");
    std::fs::write(&src_p, src).unwrap();

    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", src_p.to_str().unwrap(), "-t", TB120, "-o", cub_p.to_str().unwrap()])
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run cubit asm");
    let log = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert!(o.status.success(), "{tag}: cubit asm failed:\n{log}");

    let od = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["disassemble", "--frozen", cub_p.to_str().unwrap(), "-t", TB120])
        .env_clear()
        .output()
        .expect("run cubit disassemble");
    assert!(od.status.success(), "{tag}: disassemble failed");
    let frozen = String::from_utf8_lossy(&od.stdout).to_string();
    std::fs::write(&fz_p, &frozen).unwrap();

    // Re-verify the final frozen cubin (matching production audit protocol).
    let ov = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", fz_p.to_str().unwrap(), "-t", TB120, "-o", "/dev/null"])
        .env_clear()
        .envs([
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_FLOW", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
            ("CUBIT_DEP_TABLE", "sm120"),
        ])
        .output()
        .expect("run cubit reverify");
    let vlog = format!("{}{}", String::from_utf8_lossy(&ov.stdout), String::from_utf8_lossy(&ov.stderr));
    assert!(ov.status.success(), "{tag}: reverify failed:\n{vlog}");

    let _ = std::fs::remove_dir_all(&dir);
    let words = parse_frozen_words(&frozen);
    (frozen, words, log, vlog)
}

#[test]
fn cr17_p0_isetp_u64_s14_strips_operand_and_rsd_reuse() {
    // (a) Direct dep_stall::apply on ISETP.GE.U64.AND with operand `.reuse`:
    //     raising stall to S14 (Y=0) must strip `.reuse` marks immediately.
    let dt = cubit::dep_stall::DepLatTable::from_spec("sm120", 120).unwrap();
    let direct_src = "\
.entry direct_isetp_u64
    .regcount 32
    ISETP.GE.U64.AND P0, PT, R5.reuse, R15.reuse, PT ;
    @P0 BRA L_done ;
    MOV R5, 0x1 ;
    IADD3 R6, PT, PT, R5, R15, RZ ;
L_done:
    EXIT ;
.endentry
";
    let mut sf = cubit::sass_file::parse_sass_file_str_strict(direct_src).unwrap();
    let insns = &mut sf.kernels[0].instructions;
    for ins in insns.iter_mut() {
        ins.hand_sched = false;
        ins.ctrl.stall = 1;
        ins.ctrl.yield_flag = true;
    }
    cubit::dep_stall::apply(insns, &dt);
    assert_eq!(insns[0].ctrl.stall, 14, "ISETP.GE.U64.AND -> @P0 BRA must get S14");
    assert!(!insns[0].ctrl.yield_flag, "S14 must clear yield_flag");
    assert!(
        insns[0].operands.iter().all(|o| !matches!(
            o,
            cubit::ir::Operand::Reg { reuse: true, .. } | cubit::ir::Operand::UReg { reuse: true, .. }
        )),
        "CR17-P1: dep_stall::apply raising ISETP.GE.U64.AND to S14 must strip operand .reuse: {:?}",
        insns[0].operands
    );

    // (b) Full cubit asm on disassembled vendor `!rsd[122:1,123:1]` (what `disassemble --frozen`
    //     emits when vendor ptxas leaves reuse bits set on a Y=0 word like fp4_gemm @2646/@6377):
    //     `settle_reuse` MUST strip covert reuse bits 122..=124 on non-frozen words so REUSE == 0!
    let rsd_src = "\
.entry isetp_u64_rsd_reuse
    .regcount 32
    ISETP.GE.U64.AND P0, PT, R5, R15, PT !rsd[122:1,123:1] ;
    @P0 BRA L_done ;
    MOV R5, 0x1 ;
    IADD3 R6, PT, PT, R5, R15, RZ ;
L_done:
    EXIT ;
.endentry
";
    let (fz_rsd, words_rsd, log_rsd, vlog_rsd) = asm_and_reverify(rsd_src, SM120_PRESET, "isetp_rsd");
    assert_eq!(words_rsd[0].stall, 14, "expected S14:\n{fz_rsd}");
    assert!(!words_rsd[0].yield_flag, "expected Y=0:\n{fz_rsd}");
    assert!(
        !words_rsd[0].text.contains(".reuse") && !words_rsd[0].text.contains("!rsd["),
        "CR17-P1: non-frozen ISETP.GE.U64.AND at S14 must carry neither .reuse nor !rsd[122..124]:\n{fz_rsd}"
    );
    assert!(
        !log_rsd.contains("REUSE FLAG:") && !vlog_rsd.contains("REUSE FLAG:"),
        "CR17-P1: REUSE FLAG must be 0:\nasm:\n{log_rsd}\nreverify:\n{vlog_rsd}"
    );
    assert!(
        vlog_rsd.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "expected DEP=[0,0,0,0]:\n{vlog_rsd}"
    );

    // (c) Full cubit asm on authored `.reuse` on ISETP.GE.U64.AND -> @P0 BRA:
    let (fz_op, words_op, log_op, vlog_op) = asm_and_reverify(direct_src, SM120_PRESET, "isetp_op");
    assert_eq!(words_op[0].stall, 14, "expected S14:\n{fz_op}");
    assert!(!words_op[0].yield_flag, "expected Y=0:\n{fz_op}");
    assert!(
        !words_op[0].text.contains(".reuse") && !words_op[0].text.contains("!rsd["),
        "CR17-P1: authored .reuse must be stripped on S14:\n{fz_op}"
    );
    assert!(
        !log_op.contains("REUSE FLAG:") && !vlog_op.contains("REUSE FLAG:"),
        "CR17-P1: REUSE FLAG must be 0:\nasm:\n{log_op}\nreverify:\n{vlog_op}"
    );
}

#[test]
fn cr17_p0_stg_desc_ur_war_backedge_and_branch_protected() {
    // (a) Exact `silu_and_mul.so` back-edge loop topology:
    //     `STG.E.128 desc[UR8][R8.64], R4 [S01]` -> `@P0 BRA L_loop [S05]` -> `R2UR UR8, R10`
    //     (6 issue cycles < 7 across loop back-edge!). `R2UR UR8` MUST wait `STG`'s `:R` barrier
    //     so `CUBIT_VERIFY_FLOW` reports `0 broken WAR`!
    let loop_src = "\
.entry stg_desc_ur_backedge
    .regcount 32
    MOV R4, 0x1 ;
    MOV R5, 0x2 ;
    MOV R6, 0x3 ;
    MOV R7, 0x4 ;
    MOV R8, 0x0 ;
    MOV R9, 0x0 ;
    MOV R10, 0x0 ;
    MOV R12, 0x8 ;
    MOV R14, 0x1 ;
L_loop:
    R2UR UR8, R10 ;
    IADD3 R10, PT, PT, R10, 0x1, RZ ;
    ISETP.LT.AND P0, PT, R10, R12, PT ;
    IADD3 R4, PT, PT, R4, 0x1, RZ ;
    IADD3 R8, PT, PT, R8, 0x10, RZ ;
    IMAD R14, R14, R4, R8 ;
    IADD3 R14, PT, PT, R14, 0x3, RZ ;
    IADD3 R14, PT, PT, R14, 0x5, RZ ;
    STG.E.128 desc[UR8][R8.64], R4 ;
    @P0 BRA L_loop ;
    EXIT ;
.endentry
";
    let (fz_loop, words_loop, log_loop, vlog_loop) =
        asm_and_reverify(loop_src, SM120_PRESET, "stg_desc_loop");
    let stg = words_loop
        .iter()
        .find(|w| w.text.starts_with("STG.E.128"))
        .expect("STG.E.128 present");
    let r2ur = words_loop
        .iter()
        .find(|w| w.text.starts_with("R2UR UR8"))
        .expect("R2UR UR8 present");
    let rb = stg.rb.expect("STG.E.128 must carry a read barrier");
    assert!(
        r2ur.wait & (1 << rb) != 0,
        "CR17-P1: R2UR UR8 must wait STG.E.128's read barrier R{rb}:\n{fz_loop}"
    );
    assert!(
        log_loop.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,")
            && vlog_loop.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,"),
        "CR17-P1: back-edge STG desc[UR8] -> R2UR UR8 must have 0 broken WAR:\nasm:\n{log_loop}\nreverify:\n{vlog_loop}\n{fz_loop}"
    );
    assert!(
        vlog_loop.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "expected DEP=[0,0,0,0]:\n{vlog_loop}"
    );

    // (b) Store whose GPRs (R4..R7, R8:R9) are completely immutable in the loop — ONLY `desc[UR8]`
    //     is overwritten on the back-edge! Must STILL allocate `:R` on `STG` and wait on `R2UR`!
    let immut_gpr_loop = "\
.entry stg_desc_ur_immut_gpr
    .regcount 32
    MOV R4, 0x1 ;
    MOV R5, 0x2 ;
    MOV R6, 0x3 ;
    MOV R7, 0x4 ;
    MOV R8, 0x0 ;
    MOV R9, 0x0 ;
    MOV R10, 0x0 ;
    MOV R12, 0x8 ;
    MOV R14, 0x1 ;
L_loop:
    R2UR UR8, R10 ;
    IADD3 R10, PT, PT, R10, 0x1, RZ ;
    ISETP.LT.AND P0, PT, R10, R12, PT ;
    IMAD R14, R14, R10, R12 ;
    IADD3 R14, PT, PT, R14, 0x3, RZ ;
    IADD3 R14, PT, PT, R14, 0x5, RZ ;
    STG.E.128 desc[UR8][R8.64], R4 ;
    @P0 BRA L_loop ;
    EXIT ;
.endentry
";
    let (fz_im, words_im, log_im, vlog_im) =
        asm_and_reverify(immut_gpr_loop, SM120_PRESET, "stg_desc_immut");
    let stg_im = words_im.iter().find(|w| w.text.starts_with("STG.E.128")).unwrap();
    let r2ur_im = words_im.iter().find(|w| w.text.starts_with("R2UR UR8")).unwrap();
    let rb_im = stg_im
        .rb
        .unwrap_or_else(|| panic!("STG with mutable desc[UR8] must carry :R even when GPRs are immutable:\n{fz_im}"));
    assert!(
        r2ur_im.wait & (1 << rb_im) != 0,
        "CR17-P1: R2UR UR8 must wait STG's R{rb_im} when GPRs are immutable:\n{fz_im}"
    );
    assert!(
        log_im.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,")
            && vlog_im.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,"),
        "CR17-P1: immutable-GPR loop must have 0 broken WAR:\nasm:\n{log_im}\nreverify:\n{vlog_im}"
    );

    // (c) Non-straight-line forward branch (`STG.E.128 desc[UR8] [S01] -> @P0 BRA L_rw [S05] -> R2UR UR8`):
    let fwd_branch_src = "\
.entry stg_desc_ur_fwd_branch
    .regcount 32
    MOV R4, 0x1 ;
    MOV R5, 0x2 ;
    MOV R6, 0x3 ;
    MOV R7, 0x4 ;
    MOV R8, 0x0 ;
    MOV R9, 0x0 ;
    MOV R14, 0x1 ;
    ISETP.NE.AND P0, PT, R4, RZ, PT ;
    IMAD R14, R14, R4, R8 ;
    IADD3 R14, PT, PT, R14, 0x3, RZ ;
    IADD3 R14, PT, PT, R14, 0x5, RZ ;
    R2UR UR8, R4 ;
    STG.E.128 desc[UR8][R8.64], R4 ;
    @P0 BRA L_rw ;
    EXIT ;
L_rw:
    R2UR UR8, R8 ;
    IADD3 R4, PT, PT, R4, 0x1, RZ ;
    EXIT ;
.endentry
";
    let (fz_fb, words_fb, log_fb, vlog_fb) =
        asm_and_reverify(fwd_branch_src, SM120_PRESET, "stg_desc_fwd");
    let stg_fb = words_fb.iter().find(|w| w.text.starts_with("STG.E.128")).unwrap();
    let r2ur_fb = words_fb.iter().rfind(|w| w.text.starts_with("R2UR UR8")).unwrap();
    let rb_fb = stg_fb.rb.expect("STG must carry :R");
    assert!(
        r2ur_fb.wait & (1 << rb_fb) != 0,
        "CR17-P1: forward-branch R2UR UR8 must wait STG's R{rb_fb}:\n{fz_fb}"
    );
    assert!(
        log_fb.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,")
            && vlog_fb.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,"),
        "CR17-P1: forward-branch STG desc[UR8] -> R2UR UR8 must have 0 broken WAR:\nasm:\n{log_fb}\nreverify:\n{vlog_fb}"
    );
}

#[test]
fn cr17_r1_wait_drained_same_pipe_ldg_cofly_and_cross_pipe_guard() {
    // (a) Direct unit proof of `wait_drained::may_fly_together`:
    let mk = |s: &str, hand: bool| {
        let mut ins = cubit::parse_sass(s, 0).unwrap();
        ins.hand_sched = hand;
        ins
    };
    let insns = vec![
        mk("LDG.E R10, desc[UR8][R2.64]", false),              // 0: unguarded LDG.E
        mk("LDG.E.64 R12, desc[UR8][R4.64]", false),           // 1: unguarded LDG.E.64 (mixed width!)
        mk("@P1 LDG.E.128 R16, desc[UR8][R6.64]", false),      // 2: guarded LDG.E.128
        mk("LD.E.128 R20, [R2.64]", false),                    // 3: vector LD.E.128
        mk("LDCU UR10, c[0x0][0x360]", false),                 // 4: uniform load (MUST NOT mix!)
        mk("LDS R24, [R30]", false),                           // 5: shared load (MUST NOT mix!)
        mk("LDC.64 R26, c[0x0][0x380]", false),                // 6: const load (MUST NOT mix!)
        mk("ATOMG.E.ADD.STRONG.GPU PT, R28, [R2.64], R30", false), // 7: atomic (MUST NOT mix!)
        mk("LDG.E R32, desc[UR8][R2.64]", true),               // 8: hand_sched (MUST NOT mix!)
    ];
    assert!(
        cubit::wait_drained::may_fly_together(&insns, &[0, 1], 0, 1),
        "CR17-R1: mixed-width LDG.E + LDG.E.64 must be permitted to co-fly"
    );
    assert!(
        cubit::wait_drained::may_fly_together(&insns, &[0, 1, 2, 3], 0, 2),
        "CR17-R1: guarded/unguarded LDG.* + LD.* set must be permitted to co-fly"
    );
    assert!(
        !cubit::wait_drained::may_fly_together(&insns, &[0, 4], 0, 4),
        "CR16-P0b invariant: LDG + LDCU (cross-pipe) MUST NEVER co-fly"
    );
    assert!(
        !cubit::wait_drained::may_fly_together(&insns, &[0, 5], 0, 5),
        "LDG + LDS MUST NOT co-fly"
    );
    assert!(
        !cubit::wait_drained::may_fly_together(&insns, &[0, 6], 0, 6),
        "LDG + LDC MUST NOT co-fly"
    );
    assert!(
        !cubit::wait_drained::may_fly_together(&insns, &[0, 7], 0, 7),
        "LDG + ATOMG MUST NOT co-fly"
    );
    assert!(
        !cubit::wait_drained::may_fly_together(&insns, &[0, 8], 0, 8),
        "hand_sched LDG MUST NOT co-fly"
    );

    // (b) E2E `qwen38_gemv_1x4_aligned` K-loop pattern:
    //     Mixed-width software-pipelined prefetch wave (`LDG.E` + `LDG.E.64` on one SB) with an
    //     intervening `CS2R R34, SRZ` (WAW waiter of previous iteration's already-drained `LDG`)
    //     + cross-pipe epilogue (`LDC.64` + `LDCU` -> `ISETP.NE.S64.AND` S14).
    //     Under `CUBIT_WAIT_DRAINED=paths`, `CS2R`'s redundant WAW wait MUST be elided so the
    //     prefetch wave stays overlapped, while the cross-pipe `LDC.64`/`LDCU` wait & S14 stay intact!
    let q38_1x4_pattern = "\
.entry cr17_r1_q38_1x4_pattern
    .regcount 64
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    LDC.64 R4, c[0x0][0x388] ;
    MOV R30, RZ ;
    MOV R32, RZ ;
    MOV R34, RZ ;
    MOV R35, RZ ;
    MOV R40, RZ ;
    MOV R41, RZ ;
    MOV R50, RZ ;
    MOV R60, 0x8 ;
L_kloop:
    IADD3 R50, PT, PT, R50, R30, R32 ;
    IADD3 R50, PT, PT, R50, R34, R35 ;
    IADD3 R50, PT, PT, R50, R40, R41 ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R60, RZ, PT ;
    LDG.E R30, desc[UR8][R2.64] ;
    LDG.E R32, desc[UR8][R2.64+0x10] ;
    CS2R R34, SRZ ;
    LDG.E.64 R34, desc[UR8][R4.64] ;
    CS2R R40, SRZ ;
    LDG.E.64 R40, desc[UR8][R4.64+0x20] ;
    @P0 BRA L_kloop ;
    LDC.64 R10, c[0x0][0x3a0] ;
    LDCU.64 UR10, c[0x0][0x3a8] ;
    UMOV UR12, UR10 ;
    ISETP.NE.S64.AND P1, PT, R10, UR12, PT ;
    @P1 BRA L_out ;
    STG.E desc[UR8][R2.64], R50 ;
L_out:
    EXIT ;
.endentry
";
    let (fz_1x4, words_1x4, log_1x4, vlog_1x4) =
        asm_and_reverify(q38_1x4_pattern, SM120_PRESET, "q38_1x4_r1");
    let cs2r_waits: Vec<u8> = words_1x4
        .iter()
        .filter(|w| w.text.starts_with("CS2R "))
        .map(|w| w.wait)
        .collect();
    assert_eq!(cs2r_waits.len(), 2, "expected 2 CS2R words:\n{fz_1x4}");
    let ldg_sbs: u8 = words_1x4
        .iter()
        .filter(|w| w.text.starts_with("LDG."))
        .filter_map(|w| w.wb)
        .fold(0u8, |m, b| m | (1 << b));
    assert!(
        cs2r_waits.iter().all(|&wm| (wm & ldg_sbs) == 0),
        "CR17-R1: CS2R WAW waiters inside already-drained LDG prefetch wave must elide their LDG wait (ldg_sbs={ldg_sbs:#x}, cs2r_waits={cs2r_waits:?}):\n{fz_1x4}"
    );
    let isetp64 = words_1x4
        .iter()
        .find(|w| w.text.starts_with("ISETP.NE.S64.AND"))
        .expect("ISETP.NE.S64.AND present");
    assert_eq!(isetp64.stall, 14, "SM120 B1 S14 preserved:\n{fz_1x4}");
    assert!(
        log_1x4.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,")
            && vlog_1x4.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,"),
        "CR17-R1: FLOW must be [0,0,*]:\nasm:\n{log_1x4}\nreverify:\n{vlog_1x4}"
    );
    assert!(
        vlog_1x4.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "CR17-R1: DEP must be [0,0,0,0]:\n{vlog_1x4}"
    );

    // (c) E2E `qwen38_gemv_8x5` K-loop pattern (`SEL` WAW waiter inside already-drained `LDG` wave):
    let q38_8x5_pattern = "\
.entry cr17_r1_q38_8x5_pattern
    .regcount 64
    LDCU.64 UR8, c[0x0][0x358] ;
    LDC.64 R2, c[0x0][0x380] ;
    LDC.64 R4, c[0x0][0x388] ;
    MOV R30, RZ ;
    MOV R32, RZ ;
    MOV R42, RZ ;
    MOV R43, RZ ;
    MOV R50, RZ ;
    MOV R60, 0x8 ;
    ISETP.NE.AND P2, PT, R2, RZ, PT ;
L_kloop:
    IADD3 R50, PT, PT, R50, R30, R32 ;
    IADD3 R50, PT, PT, R50, R42, R43 ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.AND P0, PT, R60, RZ, PT ;
    LDG.E R30, desc[UR8][R2.64] ;
    LDG.E R32, desc[UR8][R2.64+0x10] ;
    SEL R43, R50, RZ, P2 ;
    LDG.E.64 R42, desc[UR8][R4.64] ;
    @P0 BRA L_kloop ;
    STG.E desc[UR8][R2.64], R50 ;
    EXIT ;
.endentry
";
    let (fz_8x5, words_8x5, log_8x5, vlog_8x5) =
        asm_and_reverify(q38_8x5_pattern, SM120_WDA_WIDE, "q38_8x5_r1");
    let sel = words_8x5
        .iter()
        .find(|w| w.text.starts_with("SEL R43"))
        .expect("SEL R43 present");
    let ldg_sbs_8 = words_8x5
        .iter()
        .filter(|w| w.text.starts_with("LDG."))
        .filter_map(|w| w.wb)
        .fold(0u8, |m, b| m | (1 << b));
    assert_eq!(
        sel.wait & ldg_sbs_8,
        0,
        "CR17-R1: SEL R43 WAW waiter inside already-drained LDG wave must elide its LDG wait:\n{fz_8x5}"
    );
    assert!(
        log_8x5.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,")
            && vlog_8x5.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,"),
        "CR17-R1 8x5: FLOW must be [0,0,*]:\nasm:\n{log_8x5}\nreverify:\n{vlog_8x5}"
    );
}

#[test]
fn cr17_p0_imnmx_u64_wide_operand_uses_and_reuse_zero() {
    // (a) `sync_class::wide_operand_uses` MUST include `IMNMX` and `UIMNMX` (skip_dest = true),
    //     widening `Ra`/`Rb` by +1 without widening `Rd` as a source unless `Rd` is also read.
    let imnmx_same = cubit::parse_sass("IMNMX.U64 PT, PT, R14, R4, R14, PT, !PT", 0).unwrap();
    let w_im = cubit::sync_class::wide_operand_uses(&imnmx_same);
    assert!(
        w_im.contains(&(false, 5)) && w_im.contains(&(false, 15)),
        "SM120 B2: IMNMX.U64 wide_operand_uses must cover R5 and R15, got {w_im:?}"
    );

    let uimnmx = cubit::parse_sass("UIMNMX.U64 UPT, UPT, UR14, UR4, UR14, UPT, !UPT", 0).unwrap();
    let w_uim = cubit::sync_class::wide_operand_uses(&uimnmx);
    assert!(
        w_uim.contains(&(true, 5)) && w_uim.contains(&(true, 15)),
        "SM120 B2: UIMNMX.U64 wide_operand_uses must cover UR5 and UR15, got {w_uim:?}"
    );

    // Distinct destination `Rd = R10` (`R10:R11`) must be defined in `certified_xfer` and NOT
    // misclassified as a source register; `wide_operand_uses` must cover ONLY `R5` and `R15`.
    let imnmx_dist = cubit::parse_sass("IMNMX.U64 PT, PT, R10, R4, R14, PT, !PT", 0).unwrap();
    let w_dist = cubit::sync_class::wide_operand_uses(&imnmx_dist);
    assert_eq!(
        w_dist,
        vec![(false, 5), (false, 15)],
        "SM120 B2: IMNMX.U64 Rd must be skipped in wide_operand_uses, got {w_dist:?}"
    );
    let (c_defs, c_uses) = cubit::sync_class::certified_xfer(&imnmx_dist).expect("IMNMX certified_xfer");
    assert!(
        c_defs.contains(&(false, 10)) && c_defs.contains(&(false, 11)),
        "SM120 B2: IMNMX.U64 certified_xfer must define Rd:Rd+1 (R10:R11), got defs={c_defs:?}"
    );
    assert!(
        !c_uses.contains(&(false, 10)),
        "SM120 B2: IMNMX.U64 distinct Rd must not appear in certified_xfer uses={c_uses:?}"
    );

    // (b) Exact `fp4_gemm_cutlass_sm120.so` `@2646`/`@6377` pattern:
    //     `ISETP.GE.U64.AND P1, PT, R4.reuse, R14.reuse, PT` (`Y:S01`) immediately followed by
    //     `IMNMX.U64 PT, PT, R14, R4, R14, PT, !PT`, then `SEL.64 R4` / `SHF.R.S32.HI R15` /
    //     `IADD.64` — MUST report `REUSE == 0` (NOT `REUSE=6`!).
    let fp4_src = "\
.entry b2_fp4_imnmx_u64_reuse
    .regcount 32
    [B------:R-:W-:Y:S01] ISETP.GE.U64.AND P1, PT, R4.reuse, R14.reuse, PT ;
    [B------:R-:W-:Y:S01] IMNMX.U64 PT, PT, R14, R4, R14, PT, !PT ;
    [B------:R-:W-:-:S04] IMAD R20, R20, R18, R0 ;
    [B------:R-:W-:Y:S01] SEL.64 R4, RZ, 0x1, P1 ;
    [B------:R-:W-:-:S05] IADD3 R55, PT, PT, R14, R20, RZ ;
    [B------:R-:W-:Y:S02] IADD.64 R4, R6, R4 ;
    [B------:R-:W-:-:S05] SHF.R.S32.HI R15, RZ, 0x1, R20 ;
    [B------:R-:W-:Y:S01] IADD.64 R10, R4, R14 ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
";
    let (_fz, _words, _log, vlog) = asm_and_reverify(fp4_src, SM120_PRESET, "b2_imnmx_u64");
    assert!(
        !vlog.contains("REUSE FLAG:"),
        "SM120 B2: ISETP.GE.U64.AND -> IMNMX.U64 must report REUSE == 0:\n{vlog}"
    );
}

#[test]
fn cr17_p0_sb_flow_catches_bare_w_minus_scoreboarded_producer() {
    // (a) Uncovered `W-` scoreboarded producer (`sparse_mla_dec @2032 LDS R68` B1 failure shape):
    //     `LDS R68` has `W-`, younger `LDS R69` sets `W3`, `FMNMX` reads `R68` BEFORE `B3` wait!
    //     `sb_flow::walk` MUST report `raw >= 1`!
    let bare_bug = "\
.entry b1_bare_w_minus_lds
    .regcount 96
    [B------:R-:W-:Y:S04] LDS R68, [R48+UR18+0xadc0] ;
    [B------:R-:W3:Y:S01] LDS R69, [R48+UR18+0xae00] ;
    [B------:R-:W-:Y:S04] FMNMX.FTZ R46, R68, R55, !PT ;
    [B---3--:R-:W-:Y:S01] FMNMX.FTZ R70, R69, R46, !PT ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
";
    let mut k_bug = cubit::sass_file::parse_sass_file_str(bare_bug)
        .unwrap()
        .kernels
        .remove(0)
        .instructions;
    for (i, ins) in k_bug.iter_mut().enumerate() {
        ins.addr = (i * 16) as u32;
    }
    let rep_bug = cubit::sb_flow::walk(&k_bug, None, false);
    assert!(
        rep_bug.count("raw") >= 1,
        "sb_flow.rs:454 blind spot: uncovered W- LDS R68 before FMNMX must report raw >= 1, got {rep_bug:?}"
    );

    // (b) Legally FIFO-covered `W-` `LDS` (`CUBIT_LOAD_COVER` / ptxas):
    //     older `LDS R47 [W-]` -> younger same-pipe `LDS R46 [W2]` -> `[B--2---]` -> reader of `R47`!
    //     MUST report `0 unprotected RAW` (0 false positives!).
    let covered_ok = "\
.entry covered_w_minus_lds_ok
    .regcount 96
    [B------:R-:W-:Y:S01] LDS R47, [R48+UR18+0xaea0] ;
    [B------:R-:W2:Y:S01] LDS R46, [R48+UR18+0xae60] ;
    [B--2---:R-:W-:Y:S01] FFMA.FTZ R55, R46, R55, RZ ;
    [B------:R-:W-:Y:S01] FFMA.FTZ R46, R47, R57, R46 ;
    [B------:R-:W-:Y:S05] EXIT ;
.endentry
";
    let mut k_ok = cubit::sass_file::parse_sass_file_str(covered_ok)
        .unwrap()
        .kernels
        .remove(0)
        .instructions;
    for (i, ins) in k_ok.iter_mut().enumerate() {
        ins.addr = (i * 16) as u32;
    }
    let rep_ok = cubit::sb_flow::walk(&k_ok, None, false);
    assert_eq!(
        rep_ok.count("raw"),
        0,
        "FIFO-covered W- LDS behind younger LDS [W2] + [B2] must report 0 RAW, got {rep_ok:?}"
    );
}

#[test]
fn cr17_p0_store_ur_dijkstra_resists_pass1_stall_toctou() {
    // Pass-1 stall TOCTOU hardening: 6 live variable-latency producers occupy SB0..SB5
    // across `MUFU.RCP`, so Pass-1 recycle drain inflates `MUFU.RCP` to `S08` (recorded in
    // `DRAIN_WORDS` with `base=2`), tricking naive Pass-1 Dijkstra (`1 + 8 + 1 = 10 >= 7`) into
    // skipping `:R` on `STG.E.128 desc[UR8]` before `hand_sched [B012345:S01] @P0 BRA L_150 ->
    // R2UR UR8`; then `settle_recycle_drains` lowers `MUFU.RCP` `S08 -> S02`, leaving
    // `STG -> R2UR` at `4 cy < 7`!
    let src = "\
.entry h1_toctou8_mufu_settled_war
    .regcount 64
    MOV R8, RZ ;
    MOV R9, RZ ;
    MOV R10, 0x1 ;
    MOV R12, 0x2 ;
    MOV R14, 0x3 ;
    MOV R30, RZ ;
    ISETP.NE.AND P0, PT, R8, RZ, PT ;
    MUFU.RCP R40, R14 ;
    MUFU.RCP R41, R14 ;
    MUFU.RCP R42, R14 ;
    MUFU.RCP R43, R14 ;
    MUFU.RCP R44, R14 ;
    MUFU.RCP R45, R14 ;
    R2UR UR8, R10 ;
    STG.E.128 desc[UR8][R8.64], R4 ;
    MUFU.RCP R26, R14 ;
    [B012345:R-:W-:Y:S01] @P0 BRA L_150 ;
    IADD3 R30, PT, PT, R40, R41, R42 ;
    IADD3 R30, PT, PT, R43, R44, R45 ;
L_150:
    R2UR UR8, R12 ;
    FADD R30, R30, R26 ;
    IADD3 R30, PT, PT, R40, R41, R42 ;
    IADD3 R30, PT, PT, R43, R44, R45 ;
    EXIT ;
.endentry
";
    let mut env = SM120_PRESET.to_vec();
    env.push(("CUBIT_RECYCLE_DRAIN", "8"));
    env.push(("CUBIT_SETTLE_SHFL_MUFU", "1"));
    let (fz, words, _log, _vlog) = asm_and_reverify(src, &env, "h1_toctou8");

    // Re-verify with `CUBIT_VERIFY_RBPROBE=1` (checks store-UR < 7 cy even when `R-`!).
    let id = SCRATCH.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("cr17_h1_rbprobe_{}_{}", std::process::id(), id));
    std::fs::create_dir_all(&dir).unwrap();
    let fz_p = dir.join("out.frozen.sass");
    std::fs::write(&fz_p, &fz).unwrap();
    let ov = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", fz_p.to_str().unwrap(), "-t", TB120, "-o", "/dev/null"])
        .env_clear()
        .envs([
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_FLOW", "1"),
            ("CUBIT_VERIFY_RBPROBE", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
            ("CUBIT_DEP_TABLE", "sm120"),
        ])
        .output()
        .expect("run cubit rbprobe");
    let _ = std::fs::remove_dir_all(&dir);
    let plog = format!("{}{}", String::from_utf8_lossy(&ov.stdout), String::from_utf8_lossy(&ov.stderr));
    let stg = words
        .iter()
        .find(|w| w.text.starts_with("STG.E.128"))
        .expect("STG.E.128 present");
    assert!(
        stg.rb.is_some() && plog.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR,"),
        "CR17-P1 store-UR Dijkstra: STG.E.128 before settled MUFU + hand_sched BRA S01 -> R2UR must arm :R (0 RBPROBE WAR):\n{plog}\n{fz}"
    );
}
