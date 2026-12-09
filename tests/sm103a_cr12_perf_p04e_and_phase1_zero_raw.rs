//! B300 Mode A `P0-1..P0-4e`, `BSYNC` join-NOP relaxation & multi-predecessor join awareness,
//! and synced `blackwell-isa` Phase 1 zero-`__raw__` (`0x75b4`, `0x723e .H1`, `UTCHMMA` 8-bit
//! `tmem_ur` & `2CTA tmem[UR]`) regression tests (A103).

use cubit::decoder::DecodeIndex;
use cubit::dep_stall::{self, DepLatTable, SM103A_TABLE, SM120_TABLE};
use cubit::encoder::encode_instruction;
use cubit::parser::parse_sass;
use cubit::table::IsaTable;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SCRATCH: AtomicUsize = AtomicUsize::new(0);
const ISA_SM103A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm103a.json.gz");
const ISA_SM100A: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm100a.json.gz");
const ISA_SM120: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tables/sm120.json.gz");

fn run_asm(isa: &str, kernel: &str, env: &[(&str, &str)]) -> (bool, String, String) {
    let dir = std::env::temp_dir().join(format!(
        "sm103a_cr12_a103_{}_{}",
        std::process::id(),
        SCRATCH.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, out) = (dir.join("k.sass"), dir.join("k.cubin"));
    std::fs::write(&src, kernel).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_cubit"))
        .args(["asm", "-t", isa, src.to_str().unwrap(), "-o", out.to_str().unwrap()])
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
            .args(["disassemble", "-t", isa, "--frozen", out.to_str().unwrap()])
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
fn sm103a_bsync_join_nop_relaxed_and_multi_pred_join_avoids_dump() {
    // 1. Divergent reconvergent join before BSYNC: on sm_103a the shared join NOP stays S01:Y
    //    instead of getting bumped to S06:- / S07:- across all divergent paths!
    let bsync_kernel = "\
.entry sm103a_bsync_join
    .reg R0-R15
    .param ptr out
    MOV R2, 0x1 ;
    ISETP.NE.U32.AND P1, PT, R2, RZ, PT ;
    BSSY.RECONVERGENT B0, L_join ;
    @!P1 BRA L_arm2 ;
    IMAD.MOV.U32 R4, RZ, RZ, 0x10 ;
    BRA L_join ;
L_arm2:
    IMAD.MOV.U32 R4, RZ, RZ, 0x20 ;
L_join:
    NOP ;
    BSYNC.RECONVERGENT B0 ;
    IADD3 R5, PT, PT, R4, R2, RZ ;
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm(
        ISA_SM103A,
        bsync_kernel,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_SCHED2_LOWER", "1"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "sm_103a BSYNC join failed:\n{log}");
    let join_nop = fz
        .lines()
        .find(|l| l.contains("NOP ;") && l.contains("L_"))
        .unwrap_or_else(|| {
            let lines: Vec<&str> = fz.lines().collect();
            let bi = lines.iter().position(|l| l.contains("BSYNC.RECONVERGENT")).unwrap();
            lines[bi - 1]
        });
    assert!(
        join_nop.contains(":Y:S01]"),
        "sm_103a BSYNC join NOP must stay S01:Y (not dumped to S06:-/S07:-):\n{join_nop}\n{fz}"
    );

    // 2. Multi-predecessor join node with a RAW dependency across the join: Phase 1 must NOT
    //    dump the RAW deficit onto the shared join NOP; Phase 2 repairs each arm individually!
    let t103 = DepLatTable::from_json(SM103A_TABLE).unwrap();
    let mut seq: Vec<_> = [
        "ISETP.NE.U32.AND P1, PT, R2, RZ, PT ;",
        "@!P1 BRA 0x40 ;",
        "IMAD R4, R2, 0x3, RZ ;",
        "BRA 0x50 ;",
        "IMAD R4, R2, 0x5, RZ ;",
        "NOP ;",
        "LOP3.LUT R6, R4, 0xff, RZ, 0xc0, !PT ;",
        "EXIT ;",
    ]
    .iter()
    .enumerate()
    .map(|(i, s)| {
        let mut w = parse_sass(s, (i * 16) as u32).unwrap();
        w.ctrl.stall = 1;
        w.ctrl.yield_flag = true;
        w
    })
    .collect();
    // 0x40 = insn[4] (arm2 IMAD), 0x50 = insn[5] (join NOP)
    let rep = dep_stall::apply(&mut seq, &t103);
    assert!(rep.unresolved.is_empty(), "{:?}", rep.unresolved);
    assert_eq!(
        seq[5].ctrl.stall, 1,
        "multi-predecessor join NOP (insn[5]) must stay at S01 (deficit placed on arms 3 & 4): stalls={:?}",
        seq.iter().map(|w| w.ctrl.stall).collect::<Vec<_>>()
    );
    assert!(seq[4].ctrl.stall >= 4, "arm 2 must carry the RAW stall: {}", seq[4].ctrl.stall);

    // 3. SM120 keeps BSYNC register settle = 7 unchanged.
    let t120 = DepLatTable::from_json(SM120_TABLE).unwrap();
    let mut seq120: Vec<_> = [
        "IMAD.MOV.U32 R4, RZ, RZ, 0x10 ;",
        "BSYNC.RECONVERGENT B0 ;",
    ]
    .iter()
    .enumerate()
    .map(|(i, s)| {
        let mut w = parse_sass(s, (i * 16) as u32).unwrap();
        w.ctrl.stall = 1;
        w
    })
    .collect();
    let mut t120_land = t120;
    t120_land.landing_rows = true;
    dep_stall::apply(&mut seq120, &t120_land);
    assert_eq!(seq120[0].ctrl.stall, 7, "SM120 BSYNC register settle must remain 7");
}

#[test]
fn sm103a_p01_overlap_aware_sttm_and_p04_lepc_and_deferred_sttm_rb() {
    let kernel = "\
.entry sm103a_p01_p04_sttm_lepc
    .reg R0-R47
    .param ptr out
    MOV R2, 0x1 ;
    MOV R3, 0x2 ;
    UMOV UR4, 0x0 ;
    LEPC R20, 0x80 ;
    MOV R22, R20 ;
    ISETP.NE.U32.AND P0, PT, R3, RZ, PT ;
    STTM.x16 tmem[UR4], R16 ;
    @!P0 BRA L_skip ;
    MOV R10, R2 ;
    LDL R31, [R1+0x40] ;
L_skip:
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm(
        ISA_SM103A,
        kernel,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_SCHED2_LOWER", "1"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "P0-1/P0-4 test failed:\n{log}");
    let insns: Vec<&str> = fz.lines().map(str::trim).filter(|l| l.starts_with('[')).collect();

    // 1. P0-4b: LEPC carries NO write barrier (:W-:) on sm_103a and keeps fixed S07 before MOV R22.
    let lepc = insns.iter().copied().find(|l| l.contains("LEPC R20")).expect("LEPC");
    assert!(lepc.contains(":W-:"), "sm_103a LEPC must carry NO write barrier (:W-:):\n{lepc}\n{fz}");
    assert!(lepc.contains(":S07]"), "sm_103a LEPC must be priced at fixed S07:\n{lepc}\n{fz}");

    // 2. P0-1: Overlap-aware stall placement on ISETP -> STTM.x16 -> @!P0 BRA:
    //    stall lands on ISETP (not STTM.x16) so STTM.x16 stays low (<= S02), NOT S12:-!
    let ii = insns.iter().position(|l| l.contains("ISETP.NE.U32.AND P0")).unwrap();
    let stall_of = |line: &str| -> u32 {
        line.split(":S").nth(1).unwrap()[..2].parse::<u32>().unwrap()
    };
    let s_isetp = stall_of(insns[ii]);
    let s_sttm = stall_of(insns[ii + 1]);
    assert!(
        s_sttm <= 2 && s_isetp >= 11,
        "P0-1 overlap-aware placement must put stall on ISETP (not dump S12 on STTM): isetp={s_isetp} sttm={s_sttm}\n{fz}"
    );

    // 3. P0-4a: Deferred STTM :R — @!P0 BRA must NOT wait STTM's :R; LDL R31 waits it!
    let rb = insns[ii + 1].split(":R").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert!(rb.is_ascii_digit(), "STTM.x16 must arm :R for R16..R31:\n{fz}");
    let bra = insns[ii + 2];
    assert!(
        !bra.split(':').next().unwrap().contains(rb),
        "@!P0 BRA must NOT synchronously drain STTM.x16 R{rb}:\n{bra}\n{fz}"
    );
    let ldl = insns.iter().copied().find(|l| l.contains("LDL R31")).expect("LDL R31");
    assert!(
        ldl.split(':').next().unwrap().contains(rb),
        "LDL R31 (overwriter of R31 in R16..R31) must wait STTM.x16 R{rb}:\n{ldl}\n{fz}"
    );
}

#[test]
fn sm103a_p04e_no_early_wait_alias_default_on_sm103a_and_opt_in_sm120_long_wb_only() {
    // Reproduces BOTH halves of the exact fmha_fwd_fp8 @1389 SYNCS.PHASECHK early-wait aliasing
    // hazard:
    //  (a) Under sm_103a Mode A (wide+drained+apart + P0-4e default ON), an STS read barrier
    //      joins SB0 via `rb_joins` (skipping occ[i]), with its overwriter `MOV R10, R3` sitting
    //      immediately behind SYNCS.PHASECHK while SYNCS.PHASECHK waits far downstream at `@!P2 BRA`.
    //      Without P0-4e checking `early_wait_cut` across BOTH wb and rb uses, SYNCS.PHASECHK
    //      aliases onto SB0 and `MOV R10, R3` synchronously drains SYNCS.PHASECHK!
    //  (b) Under CUBIT_SB_SHARE=1 with 6 live MUFUs (one consumed immediately behind the 7th
    //      long-latency wb), P0-4e avoids the early-waiter scoreboard on sm_103a (default ON) and
    //      on SM120 ONLY when CUBIT_SB_NO_EARLY_ALIAS=1 is explicitly opted in!
    let kernel_rb_joins = "\
.entry sm103a_p04e_syncs_rb_joins_no_early_alias
    .reg R0-R47
    .param ptr out
    MOV R0, 0x0 ;
    MOV R3, 0x3f800000 ;
    MOV R10, 0x1 ;
    UMOV UR4, 0x0 ;
    UMOV UR43, 0x0 ;
    LDG.E R14, desc[UR4][R2.64] ;
    STS [R1+0x10], R10 ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P2, [UR43], R0 ;
    MOV R10, R3 ;
    FADD R2, R3, R3 ;
    FADD R2, R2, R3 ;
    FADD R2, R2, R3 ;
    FADD R2, R2, R3 ;
    FADD R2, R2, R3 ;
    FADD R2, R2, R3 ;
    FADD R2, R2, R3 ;
    FADD R2, R2, R3 ;
    FADD R2, R2, R3 ;
    @!P2 BRA L_done ;
    IADD3 R2, PT, PT, R10, R14, RZ ;
L_done:
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm(
        ISA_SM103A,
        kernel_rb_joins,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "P0-4e sm_103a test failed:\n{log}");
    let insns: Vec<&str> = fz.lines().map(str::trim).filter(|l| l.starts_with('[')).collect();
    let ldg = insns.iter().copied().find(|l| l.contains("LDG.E R14")).expect("LDG.E");
    let ldg_wb = ldg.split(":W").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert_eq!(
        ldg_wb, '5',
        "Mode A default wide must place global load LDG.E on top scoreboard W5:\n{fz}"
    );
    let si = insns.iter().position(|l| l.contains("SYNCS.PHASECHK")).unwrap();
    let syncs_wb = insns[si].split(":W").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert!(syncs_wb.is_ascii_digit(), "SYNCS.PHASECHK must arm a write barrier:\n{fz}");
    let mov_r10 = insns[si + 1];
    assert!(mov_r10.contains("MOV R10, R3"), "expected MOV R10, R3 right behind SYNCS:\n{fz}");
    assert!(
        !mov_r10.split(':').next().unwrap().contains(syncs_wb),
        "P0-4e: MOV R10, R3 (STS rb_joins waiter) MUST NOT drain SYNCS.PHASECHK W{syncs_wb} early!\n{fz}"
    );
    let sts = insns[si - 1];
    let sts_rb = sts.split(":R").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert!(
        sts_rb.is_ascii_digit() && sts_rb != syncs_wb,
        "Mode A wide + P0-4e must separate STS R{sts_rb} from SYNCS.PHASECHK W{syncs_wb}:\n{fz}"
    );

    // (b) On SM120, default (without CUBIT_SB_NO_EARLY_ALIAS=1) is unchanged, while explicit
    //     CUBIT_SB_NO_EARLY_ALIAS=1 avoids early-wait aliasing on long-latency wb (MUFU) under
    //     6-scoreboard saturation (CUBIT_SB_SHARE=1).
    let sm120_k = "\
.entry sm120_p04e_optin
    .reg R0-R31
    .param ptr out
    MOV R3, 0x3f800000 ;
    MUFU.RCP R10, R3 ;
    MUFU.EX2 R11, R3 ;
    MUFU.SIN R12, R3 ;
    MUFU.COS R13, R3 ;
    MUFU.LG2 R14, R3 ;
    MUFU.RSQ R15, R3 ;
    FADD R6, R3, R3 ;
    FADD R6, R6, R3 ;
    FADD R6, R6, R3 ;
    FADD R6, R6, R3 ;
    FADD R6, R6, R3 ;
    FADD R6, R6, R3 ;
    FADD R6, R6, R3 ;
    FADD R6, R6, R3 ;
    MUFU.EX2 R20, R3 ;
    FMUL R5, R10, R3 ;
    FADD R5, R5, R3 ;
    FADD R5, R5, R3 ;
    FADD R5, R5, R3 ;
    FADD R5, R5, R20 ;
    IADD3 R5, PT, PT, R11, R12, R13 ;
    IADD3 R5, PT, PT, R5, R14, R15 ;
    EXIT ;
.endentry
";
    let (ok120, fz120, log120) = run_asm(
        ISA_SM120,
        sm120_k,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm120"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_SB_SHARE", "1"),
            ("CUBIT_SB_NO_EARLY_ALIAS", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok120, "SM120 opt-in P0-4e failed:\n{log120}");
    let ins120: Vec<&str> = fz120.lines().map(str::trim).filter(|l| l.starts_with('[')).collect();
    let mi = ins120.iter().position(|l| l.contains("MUFU.EX2 R20")).unwrap();
    let mwb = ins120[mi].split(":W").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert!(mwb.is_ascii_digit());
    assert!(
        !ins120[mi + 1].split(':').next().unwrap().contains(mwb),
        "SM120 opt-in CUBIT_SB_NO_EARLY_ALIAS=1 must avoid early-wait aliasing on MUFU R20 W{mwb}:\n{fz120}"
    );
}

#[test]
fn sm103a_and_sm100a_phase1_zero_raw_utmaldg_2cta_f2fp_h1_and_utchmma() {
    let cases: &[(u128, &str)] = &[
        (0x0003e4000822100000001008360075b4, "UTMALDG.5D.2CTA [UR8], [UR54], desc[UR16]"),
        (0x0003e2000830900000001808040075b4, "UTMALDG.2D.GATHER4.2CTA [UR8], [UR4], desc[UR24]"),
        (0x0003e2000820100000001808040075b4, "UTMALDG.1D.2CTA [UR8], [UR4], desc[UR24]"),
        (0x084fe200030816ff00000008ff1f723e, "F2FP.BF16.E8.UNPACK_B R31, R8.reuse.H1"),
        (0x000fe200030816ff00000016ff16723e, "F2FP.BF16.E8.UNPACK_B R22, R22.H1"),
        (0x0007e2000820002200ff1604180075ea, "UTCHMMA.2CTA gdesc[UR24], gdesc[UR4], tmem[UR34], tmem[UR22], idesc[UR23], UP0"),
        (0x0005e2000fa0002a00ff08042c0079ea, "UTCHMMA.2CTA tmem[UR44], gdesc[UR4], tmem[UR42], tmem[UR8], idesc[UR9], !UPT"),
        (0x000fe2000b80004800ff4c10470079ea, "UTCHMMA tmem[UR71], gdesc[UR16], tmem[UR72], tmem[UR76], idesc[UR77], UPT"),
    ];

    for (arch, path) in [("sm103a", ISA_SM103A), ("sm100a", ISA_SM100A)] {
        let table = IsaTable::load(std::path::Path::new(path)).unwrap();
        let index = DecodeIndex::build(&table);
        for &(word, want) in cases {
            let d = index
                .decode(word, 0, &table)
                .unwrap_or_else(|e| panic!("{arch} failed to decode {word:032x} ({want}): {e}"));
            let got = cubit::printer::to_sass_lossless(&d);
            assert_eq!(got, want, "{arch} {word:032x}");
            let ctrl = cubit::scheduling::format_control_code(
                &cubit::scheduling::decode_sched_upper32((word >> 96) as u32),
            );
            let parsed = cubit::parse_cuasm_line(&format!("[{ctrl}] {got} ;"), 0).unwrap();
            let enc = encode_instruction(&parsed, &table).unwrap();
            assert_eq!(enc, word & !(7u128 << 125), "{arch} roundtrip mismatch for {want}");
        }
        // Fail-closed refused reuse bits on 0x75b4 (bits 122, 123, 124) and 0x723e (bits 122, 124).
        for bit in [122u32, 123, 124] {
            let bad = 0x0003e4000822100000001008360075b4u128 | (1u128 << bit);
            assert!(index.decode(bad, 0, &table).is_err(), "{arch} UTMALDG.5D.2CTA must refuse reuse bit {bit}");
        }
        for bit in [122u32, 124] {
            let bad = 0x000fe200030816ff00000016ff16723eu128 | (1u128 << bit);
            assert!(index.decode(bad, 0, &table).is_err(), "{arch} F2FP.BF16.E8.UNPACK_B must refuse reuse bit {bit}");
        }
    }
}

#[test]
fn sm103a_lepc_keeps_write_bar_without_dep_lat_and_uses_s07_in_mode_a() {
    let kernel = "\
.entry sm103a_lepc_f1
    .reg R0-R15
    .param ptr out
    LEPC R2, 0x80 ;
    MOV R4, R2 ;
    EXIT ;
.endentry
";
    // Without CUBIT_SCHED2_LAT=sm103a (default, plain CUBIT_SCHED2=1, or SYNC_CLASSES+SCHED2),
    // LEPC MUST retain its scoreboard write barrier (and MOV must wait it) — never leaving
    // LEPC -> MOV at S04:Y with :W-:.
    for (label, env) in [
        ("default", &[][..]),
        ("sched2_only", &[("CUBIT_SCHED2", "1")][..]),
        ("sync_sched2_nolat", &[("CUBIT_SYNC_CLASSES", "1"), ("CUBIT_SCHED2", "1")][..]),
    ] {
        let (ok, fz, log) = run_asm(ISA_SM103A, kernel, env);
        assert!(ok, "{label} LEPC assembly failed:\n{log}");
        let insns: Vec<&str> = fz.lines().map(str::trim).filter(|l| l.starts_with('[')).collect();
        let lepc = insns.iter().copied().find(|l| l.contains("LEPC R2")).expect("LEPC");
        let mov = insns.iter().copied().find(|l| l.contains("MOV R4, R2")).expect("MOV");
        let wb = lepc.split(":W").nth(1).and_then(|s| s.chars().next()).unwrap();
        assert!(
            wb.is_ascii_digit(),
            "[{label}] LEPC without CUBIT_SCHED2_LAT must keep a write barrier (:W0..:W5), not :W-:\n{fz}"
        );
        assert!(
            mov.split(':').next().unwrap().contains(wb),
            "[{label}] MOV R4, R2 must wait LEPC's write barrier W{wb}:\n{fz}"
        );
    }

    // With CUBIT_SCHED2_LAT=sm103a (Mode A), producer_forms[LEPC]=7 prices LEPC at fixed S07
    // with no write barrier (:W-:).
    let (ok, fz, log) = run_asm(
        ISA_SM103A,
        kernel,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_SCHED2_LOWER", "1"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "Mode A LEPC assembly failed:\n{log}");
    let insns: Vec<&str> = fz.lines().map(str::trim).filter(|l| l.starts_with('[')).collect();
    let lepc = insns.iter().copied().find(|l| l.contains("LEPC R2")).expect("LEPC");
    assert!(lepc.contains(":W-:"), "Mode A LEPC must drop :W cleanly:\n{fz}");
    assert!(lepc.contains(":S07]"), "Mode A LEPC must hold fixed S07:\n{fz}");
}

#[test]
fn sm103a_syncs_phasechk_stage0_ur_no_false_haz_war_and_gpr_war_caught() {
    // 1. Mode A + CUBIT_HAZ=1 on SYNCS.PHASECHK Stage-0 [URn] overwrite: 0 HAZ WAR false positives.
    let kernel = "\
.entry sm103a_syncs_phasechk_haz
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
    let (ok, fz, log) = run_asm(
        ISA_SM103A,
        kernel,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_SCHED2_LOWER", "1"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_FLOW", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
            ("CUBIT_HAZ", "1"),
        ],
    );
    assert!(ok, "sm_103a Mode A SYNCS.PHASECHK HAZ assembly failed:\n{log}");
    let war_lines: Vec<&str> = log.lines().filter(|l| l.contains("HAZ WAR")).collect();
    assert!(
        war_lines.is_empty(),
        "CUBIT_HAZ=1 must report 0 HAZ WAR false positives on SYNCS.PHASECHK Stage-0 [URn]:\n{war_lines:#?}\n{fz}"
    );
    let insns: Vec<&str> = fz.lines().map(str::trim).filter(|l| l.starts_with('[')).collect();
    let si = insns.iter().position(|l| l.contains("SYNCS.PHASECHK")).unwrap();
    let rb = insns[si].split(":R").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert!(rb.is_ascii_digit(), "SYNCS.PHASECHK must arm :R for GPR R2:\n{fz}");
    assert!(
        !insns[si + 1].split(':').next().unwrap().contains(rb),
        "ULEA UR6 must not wait SYNCS.PHASECHK R{rb}:\n{fz}"
    );
    assert!(
        insns[si + 2].split(':').next().unwrap().contains(rb),
        "MOV R2 must wait SYNCS.PHASECHK R{rb}:\n{fz}"
    );

    // 2. Genuine WAR on SYNCS.PHASECHK GPR phase operand (R2) MUST still be caught by CUBIT_HAZ=1
    //    when MOV R2 loses its wait on SYNCS.PHASECHK's read barrier.
    let mov_line = fz.lines().find(|l| l.contains("MOV R2, 0x1")).expect("MOV R2");
    let tag_start = mov_line.find("[B").unwrap();
    let tag_end = mov_line.find(']').unwrap() + 1;
    let tag = &mov_line[tag_start..tag_end];
    let bare = format!("{}{}{}", &tag[..2], tag[2..8].replace(rb, "-"), &tag[8..]);
    let broken_fz = fz.replace(mov_line, &mov_line.replace(tag, &bare));
    assert_ne!(broken_fz, fz, "failed to strip wait bit R{rb} from MOV R2");

    let (ok_b, _, log_b) = run_asm(
        ISA_SM103A,
        &broken_fz,
        &[("CUBIT_SYNC_CLASSES", "1"), ("CUBIT_HAZ", "1")],
    );
    assert!(ok_b, "broken frozen listing assembly failed:\n{log_b}");
    let war_b: Vec<&str> = log_b.lines().filter(|l| l.contains("HAZ WAR")).collect();
    assert_eq!(
        war_b.len(),
        1,
        "CUBIT_HAZ=1 must catch exactly 1 genuine GPR WAR on SYNCS.PHASECHK R2 (and 0 on UR6):\n{war_b:#?}\n{log_b}"
    );
    assert!(
        war_b[0].contains("MOV R2, 0x1") && war_b[0].contains("rewrites R2 <- 0x") && war_b[0].contains("SYNCS"),
        "unexpected HAZ WAR line: {}",
        war_b[0]
    );
}

#[test]
fn sm103a_bug1_uimad_wide_and_ualu_to_umov_floors() {
    let kernel = "\
.entry sm103a_bug1_uimad_umov
    .reg R0-R15
    .param ptr out
    MOV R2, 0x1 ;
    UMOV UR8, 0x3 ;
    UMOV UR9, 0x5 ;
    UIMAD.WIDE.U32 UR4, UR8, UR9, URZ ;
    UMOV UR4, UR5 ;
    ULEA UR10, UR8, UR9, 0x2 ;
    UMOV UR12, UR10 ;
    R2UR UR14, R2 ;
    UMOV UR16, UR14 ;
    UIADD3 UR18, UPT, UPT, UR4, UR12, UR16 ;
    IADD3 R3, PT, PT, R2, UR18, RZ ;
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm(
        ISA_SM103A,
        kernel,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_SCHED2_LOWER", "1"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "BUG-1 assembly failed:\n{log}");
    let insns: Vec<&str> = fz.lines().map(str::trim).filter(|l| l.starts_with('[')).collect();
    let stall_of = |line: &str| -> u32 {
        line.split(":S").nth(1).unwrap()[..2].parse::<u32>().unwrap()
    };
    let dist_between = |from: &str, to: &str| -> u32 {
        let a = insns.iter().position(|l| l.contains(from)).expect(from);
        let b = a + insns[a..].iter().position(|l| l.contains(to)).expect(to);
        insns[a..b].iter().map(|l| stall_of(l)).sum()
    };

    let d_uimad = dist_between("UIMAD.WIDE.U32 UR4", "UMOV UR4, UR5");
    assert!(
        d_uimad >= 7,
        "BUG-1: UIMAD.WIDE.U32 UR4 -> UMOV UR4, UR5 must be >= 7 cyc (ptxas=7, 5 FAIL / 6 PASS cliff), got {d_uimad}:\n{fz}"
    );
    let d_ulea = dist_between("ULEA UR10", "UMOV UR12, UR10");
    assert!(
        d_ulea >= 6,
        "BUG-1: uALU (ULEA) -> UMOV must be >= 6 cyc (K4L4_16 floor=6), got {d_ulea}:\n{fz}"
    );
    let d_r2ur = dist_between("R2UR UR14", "UMOV UR16, UR14");
    assert!(
        d_r2ur >= 10,
        "BUG-1: R2UR -> UMOV must be >= 10 cyc (K4L4_19 floor=10), got {d_r2ur}:\n{fz}"
    );
    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log}"
    );
}

#[test]
fn sm103a_bug2_fchk_emits_write_bar_waited_by_bra() {
    let kernel = "\
.entry sm103a_bug2_fchk
    .reg R0-R39
    .param ptr out
    MOV R3, 0x3f800000 ;
    MOV R5, 0x3f800000 ;
    MOV R24, 0x40000000 ;
    MOV R32, 0x3f800000 ;
    UMOV UR4, 0x3f800000 ;
    FCHK P0, R3, R24 ;
    FFMA R0, -R24, R5, UR4 ;
    FFMA R32, R32, R0, R5 ;
    @!P0 BRA L_end ;
    MOV R4, 0x1 ;
L_end:
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm(
        ISA_SM103A,
        kernel,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_SCHED2_LOWER", "1"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_FLOW", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "BUG-2 FCHK assembly failed:\n{log}");
    let insns: Vec<&str> = fz.lines().map(str::trim).filter(|l| l.starts_with('[')).collect();
    let fchk = insns.iter().copied().find(|l| l.contains("FCHK P0")).expect("FCHK");
    let wb = fchk.split(":W").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert!(
        wb.is_ascii_digit(),
        "BUG-2: FCHK P0, R3, R24 on sm_10x MUST emit a :W write barrier, got:\n{fchk}\n{fz}"
    );
    let bra = insns.iter().copied().find(|l| l.contains("@!P0 BRA")).expect("@!P0 BRA");
    assert!(
        bra.split(':').next().unwrap().contains(wb),
        "BUG-2: @!P0 BRA must wait FCHK write barrier W{wb}:\n{bra}\n{fz}"
    );
    assert!(log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "{log}");
}

#[test]
fn sm103a_bug3_p04e_wide_rb_joins_never_cuts_assigned_long_wb() {
    // Reproduces the exact fmha_fwd_fp8 / mla_fwd_bf16 colouring-order hazard:
    // LDTM.x16 (with sb0_reserved + @UP0 so sb_apart skips guarded uses) is coloured BEFORE
    // short STS / STTM rb uses inside its flight; wide's rb_joins MUST NOT join LDTM.x16's
    // scoreboard and drain LDTM.x16 early!
    let kernel = "\
.entry sm103a_bug3_p04e_rb_joins
    .reg R0-R79
    .param ptr out
    MOV R1, 0x0 ;
    MOV R2, 0x3f800000 ;
    MOV R10, 0x1 ;
    UMOV UR4, 0x0 ;
    UMOV UR6, 0x10 ;
    UISETP.NE.U32.AND UP0, UPT, UR6, URZ, UPT ;
    LDGDEPBAR ;
    @UP0 LDTM.x16 R56, tmem[UR4] ;
    FADD R3, R2, R2 ;
    STS [R1+0x10], R10 ;
    STTM.x16 tmem[UR6], R16 ;
    FADD R3, R3, R2 ;
    MOV R10, R2 ;
    MOV R16, R2 ;
    FADD R3, R3, R2 ;
    FADD R3, R3, R2 ;
    FADD R3, R3, R2 ;
    FADD R3, R3, R2 ;
    FADD R3, R3, R2 ;
    FADD R3, R3, R2 ;
    FADD R3, R3, R2 ;
    FMUL R24, R2, R56 ;
    IADD3 R25, PT, PT, R24, R3, R10 ;
    IADD3 R25, PT, PT, R25, R16, RZ ;
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm(
        ISA_SM103A,
        kernel,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_SCHED2_LOWER", "1"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_FLOW", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "BUG-3 assembly failed:\n{log}");
    let insns: Vec<&str> = fz
        .lines()
        .filter_map(|l| l.find('[').map(|i| l[i..].trim()))
        .collect();
    let li = insns.iter().position(|l| l.contains("LDTM.x16 R56")).expect("LDTM");
    let fi = insns.iter().position(|l| l.contains("FMUL R24, R2, R56")).expect("FMUL");
    let wb = insns[li].split(":W").nth(1).and_then(|s| s.chars().next()).unwrap();
    assert!(wb.is_ascii_digit(), "LDTM.x16 must arm a write barrier:\n{fz}");
    let early: Vec<&str> = insns[(li + 1)..fi]
        .iter()
        .copied()
        .filter(|l| l.split(':').next().unwrap().contains(wb))
        .collect();
    assert!(
        early.is_empty(),
        "BUG-3: short rb_joins uses MUST NOT cut LDTM.x16 W{wb} early before FMUL:\nearly={early:#?}\n{fz}"
    );
    assert!(
        insns[fi].split(':').next().unwrap().contains(wb),
        "FMUL must wait LDTM.x16 W{wb}:\n{fz}"
    );
    assert!(log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "{log}");
}

#[test]
fn sm103a_bug4_p04c_fifo_load_burst_stl_pingpong_and_prologue_ldcu() {
    // 1. Cold prologue LDCUs (consumed after the mainloop) must not pin 2 SBs across the mainloop,
    //    AND consecutive >= 6 LDG.E.128 and same-line LDL bursts must FIFO-bucket across free SBs!
    let kernel_fifo = "\
.entry sm103a_bug4_fifo_and_ldcu
    .reg R0-R63
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    LDCU UR11, c[0x0][0x390] ;
    LDCU UR10, c[0x0][0x3d8] ;
    LDCU.64 UR8, c[0x0][0x3e0] ;
    MOV R1, 0x0 ;
    MOV R2, 0x0 ;
    MOV R3, 0x0 ;
    MOV R56, 0x0 ;
    MOV R57, 0x0 ;
    MOV R62, 0x0 ;
    IADD3 R60, PT, PT, R2, 0x1, RZ ;
    IADD3 R60, PT, PT, R60, 0x1, RZ ;
    IADD3 R60, PT, PT, R60, 0x1, RZ ;
    ISETP.NE.U32.AND P0, PT, R60, RZ, PT ;
L_loop:
    LDG.E.128 R4, desc[UR6][R56.64+0x0] ;
    LDG.E.128 R8, desc[UR6][R56.64+0x200] ;
    LDG.E.128 R12, desc[UR6][R56.64+0x400] ;
    LDG.E.128 R16, desc[UR6][R56.64+0x600] ;
    LDG.E.128 R20, desc[UR6][R56.64+0x800] ;
    LDG.E.128 R24, desc[UR6][R56.64+0xa00] ;
    LDG.E.128 R28, desc[UR6][R56.64+0xc00] ;
    LDG.E.128 R32, desc[UR6][R56.64+0xe00] ;
    STS.128 [R62+0x0], R4 ;
    STS.128 [R62+0x200], R8 ;
    STS.128 [R62+0x400], R12 ;
    STS.128 [R62+0x600], R16 ;
    STS.128 [R62+0x800], R20 ;
    STS.128 [R62+0xa00], R24 ;
    STS.128 [R62+0xc00], R28 ;
    STS.128 [R62+0xe00], R32 ;
    LDL.LU R40, [R1+0x10] ;
    LDL.LU R41, [R1+0x14] ;
    LDL.LU R42, [R1+0x18] ;
    LDL.LU R43, [R1+0x1c] ;
    LDL.LU R44, [R1+0x20] ;
    LDL.LU R45, [R1+0x24] ;
    LDL.LU R46, [R1+0x28] ;
    LDL.LU R47, [R1+0x2c] ;
    IADD3 R50, PT, PT, R40, R50, RZ ;
    IADD3 R50, PT, PT, R41, R50, RZ ;
    IADD3 R50, PT, PT, R42, R50, RZ ;
    IADD3 R50, PT, PT, R43, R50, RZ ;
    IADD3 R50, PT, PT, R44, R50, RZ ;
    IADD3 R50, PT, PT, R45, R50, RZ ;
    IADD3 R50, PT, PT, R46, R50, RZ ;
    IADD3 R50, PT, PT, R47, R50, RZ ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.U32.AND P0, PT, R60, RZ, PT ;
    @P0 BRA L_loop ;
    IADD3 R51, PT, PT, R50, UR11, RZ ;
    IADD3 R51, PT, PT, R51, UR10, RZ ;
    IADD3 R51, PT, PT, R51, UR8, RZ ;
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm(
        ISA_SM103A,
        kernel_fifo,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_SCHED2_LOWER", "1"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_FLOW", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "BUG-4 FIFO assembly failed:\n{log}");
    let insns: Vec<&str> = fz
        .lines()
        .filter_map(|l| l.find('[').map(|i| l[i..].trim()))
        .collect();
    let wb_of = |l: &str| l.split(":W").nth(1).and_then(|s| s.chars().next()).unwrap();
    // Cold prologue LDCUs (UR11/UR10/UR8) must drain BEFORE the mainloop so they don't pin 2 SBs!
    let loop_idx = insns.iter().position(|l| l.contains("LDG.E.128 R4,")).expect("loop top");
    for ur in ["LDCU UR11", "LDCU UR10", "LDCU.64 UR8"] {
        let li = insns.iter().position(|l| l.contains(ur)).expect(ur);
        let wb = wb_of(insns[li]);
        assert!(wb.is_ascii_digit());
        let drained_before_loop = insns[(li + 1)..loop_idx]
            .iter()
            .any(|l| l.split(':').next().unwrap().contains(wb));
        assert!(
            drained_before_loop,
            "BUG-4: cold prologue {ur} (W{wb}) must drain before entering the mainloop (not pin SB across loop):\n{fz}"
        );
    }
    let ldg_wbs: std::collections::HashSet<char> = insns
        .iter()
        .filter(|l| l.contains("LDG.E.128"))
        .map(|l| wb_of(l))
        .collect();
    assert!(
        ldg_wbs.len() >= 4 && ldg_wbs.iter().all(|c| c.is_ascii_digit()),
        "BUG-4: 8x LDG.E.128 burst must FIFO-bucket across >= 4 SBs once prologue LDCUs are unpinned, got {ldg_wbs:?}:\n{fz}"
    );
    let ldl_wbs: std::collections::HashSet<char> = insns
        .iter()
        .filter(|l| l.contains("LDL.LU"))
        .map(|l| wb_of(l))
        .collect();
    assert!(
        ldl_wbs.len() >= 3 && ldl_wbs.iter().all(|c| c.is_ascii_digit()),
        "BUG-4: 8x same-line LDL.LU burst must FIFO-bucket across >= 3 SBs (not collapse onto 1 W), got {ldl_wbs:?}:\n{fz}"
    );
    assert!(log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "{log}");

    // 2. Consecutive STL burst ping-pongs across R1/R2 rather than collapsing all STLs onto one :R.
    let kernel_stl = "\
.entry sm103a_bug4_stl_pingpong
    .reg R0-R47
    .param ptr out
    MOV R1, 0x0 ;
    MOV R2, 0x1 ;
    STL [R1+0x60], R36 ;
    STL [R1+0x64], R37 ;
    STL [R1+0x68], R38 ;
    STL [R1+0x6c], R39 ;
    STL [R1+0x70], R40 ;
    STL [R1+0x74], R41 ;
    MOV R36, R2 ;
    MOV R37, R2 ;
    MOV R38, R2 ;
    MOV R39, R2 ;
    MOV R40, R2 ;
    MOV R41, R2 ;
    IADD3 R10, PT, PT, R36, R37, R38 ;
    IADD3 R10, PT, PT, R10, R39, R40 ;
    IADD3 R10, PT, PT, R10, R41, RZ ;
    EXIT ;
.endentry
";
    let (ok2, fz2, log2) = run_asm(
        ISA_SM103A,
        kernel_stl,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_SCHED2_LOWER", "1"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_FLOW", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok2, "BUG-4 STL ping-pong assembly failed:\n{log2}");
    let stl_rbs: Vec<char> = fz2
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('[') && l.contains("STL ["))
        .map(|l| l.split(":R").nth(1).and_then(|s| s.chars().next()).unwrap())
        .collect();
    assert_eq!(stl_rbs.len(), 6);
    assert!(
        stl_rbs.windows(2).all(|w| w[0] != w[1])
            && stl_rbs.iter().all(|c| *c == '1' || *c == '2'),
        "BUG-4: consecutive STL burst must ping-pong across R1/R2, got {stl_rbs:?}:\n{fz2}"
    );
    assert!(log2.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "{log2}");
}

#[test]
fn sm103a_bug5_membar_rb_disjoint_from_preceding_sts() {
    // Reproduces q11/kda K-loop: 8x STS.128 followed by MEMBAR.ALL.CTA + FENCE.VIEW.ASYNC.S.
    // MEMBAR :R MUST use a scoreboard disjoint from preceding STS :R so FENCE does NOT drain STS!
    let kernel = "\
.entry sm103a_bug5_membar_sts_disjoint
    .reg R0-R63
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    MOV R56, 0x0 ;
    MOV R57, 0x0 ;
    MOV R60, 0x4 ;
    MOV R62, 0x0 ;
L_kloop:
    LDG.E.128 R4, desc[UR6][R56.64+0x0] ;
    LDG.E.128 R8, desc[UR6][R56.64+0x200] ;
    LDG.E.128 R12, desc[UR6][R56.64+0x400] ;
    LDG.E.128 R16, desc[UR6][R56.64+0x600] ;
    STS.128 [R62+0x0], R4 ;
    STS.128 [R62+0x200], R8 ;
    STS.128 [R62+0x400], R12 ;
    STS.128 [R62+0x600], R16 ;
    MEMBAR.ALL.CTA ;
    FENCE.VIEW.ASYNC.S ;
    IADD3 R60, PT, PT, R60, -0x1, RZ ;
    ISETP.NE.U32.AND P0, PT, R60, RZ, PT ;
    @P0 BRA L_kloop ;
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm(
        ISA_SM103A,
        kernel,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_SCHED2_LOWER", "1"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_FLOW", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "BUG-5 assembly failed:\n{log}");
    let insns: Vec<&str> = fz.lines().map(str::trim).filter(|l| l.starts_with('[')).collect();
    let rb_of = |l: &str| l.split(":R").nth(1).and_then(|s| s.chars().next()).unwrap();
    let sts_rbs: std::collections::HashSet<char> = insns
        .iter()
        .filter(|l| l.contains("STS.128"))
        .map(|l| rb_of(l))
        .collect();
    assert!(sts_rbs.iter().all(|c| c.is_ascii_digit()), "STS must arm :R:\n{fz}");
    let mi = insns.iter().position(|l| l.contains("MEMBAR.ALL.CTA")).expect("MEMBAR");
    let mr = rb_of(insns[mi]);
    assert!(mr.is_ascii_digit(), "MEMBAR must arm :R:\n{fz}");
    let fence = insns[mi + 1];
    assert!(fence.contains("FENCE.VIEW.ASYNC.S"), "expected FENCE after MEMBAR:\n{fz}");
    assert!(
        fence.split(':').next().unwrap().contains(mr),
        "FENCE must wait MEMBAR R{mr}:\n{fz}"
    );
    assert!(
        !sts_rbs.contains(&mr),
        "BUG-5: MEMBAR R{mr} MUST be disjoint from preceding STS :R {sts_rbs:?} so FENCE does not drain STS:\n{fz}"
    );
    for sr in &sts_rbs {
        assert!(
            !fence.split(':').next().unwrap().contains(*sr),
            "BUG-5: FENCE must NOT wait STS R{sr}:\n{fence}\n{fz}"
        );
    }
    assert!(log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "{log}");
}

#[test]
fn sm103a_bug6_syncs_phasechk_rb_off_sb0_upt_pad_stalls_and_nanosleep_spin_b0() {
    let kernel = "\
.entry sm103a_bug6_fp4_mma_and_spin
    .reg R0-R31
    .param ptr out
    MOV R1, 0x0 ;
    MOV R2, 0x0 ;
    MOV R3, 0x1 ;
    MOV R10, 0x1 ;
    MOV R12, 0x0 ;
    UMOV UR4, 0x0 ;
    UMOV UR6, 0x0 ;
    UMOV UR8, 0x0 ;
    UMOV UR10, 0x0 ;
    UMOV UR11, 0x0 ;
    UMOV UR12, 0x0 ;
    UMOV UR20, 0x0 ;
    UMOV UR43, 0x0 ;
    FENCE.VIEW.ASYNC.S ;
    UTCCP.T.S.4x32dp128bit tmem[UR10], gdesc[UR4] ;
    UTCOMMA.4X gdesc[UR4], gdesc[UR6], tmem[UR8], tmem[UR10], idesc[UR11], tmem[UR12], UP0 ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P2, [UR43], R12 ;
    FADD R5, R2, R3 ;
    UIADD3 UR12, UPT, UPT, UR12, 0x4, URZ ;
    FADD R5, R5, R3 ;
    FADD R5, R5, R3 ;
    FADD R5, R5, R3 ;
    FADD R5, R5, R3 ;
    MOV R12, R3 ;
    R2UR UR8, R3 ;
    @!UPT UIADD3 URZ, UPT, UPT, URZ, URZ, URZ ;
    UTCBAR [UR8], URZ ;
    UIADD3 UR10, UPT, UPT, UR12, 0x4, URZ ;
    @!UPT UIADD3 URZ, UPT, UPT, URZ, URZ, URZ ;
    UTCBAR [UR10], URZ ;
    STS [R1+0x0], R10 ;
    @!P2 BRA L_spin ;
    MOV R10, R3 ;
    BRA L_done ;
L_spin:
    SYNCS.PHASECHK.TRANS64.TRYWAIT P0, [UR20], R12 ;
    @!P0 NANOSLEEP.SYNCS 0x989680 ;
    @!P0 SYNCS.PHASECHK.TRANS64 P0, [UR20], R12 ;
    @!P0 BRA L_spin ;
    MOV R10, R2 ;
L_done:
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm(
        ISA_SM103A,
        kernel,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm103a"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_SCHED2_LOWER", "1"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_VERIFY", "1"),
            ("CUBIT_VERIFY_FLOW", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok, "BUG-6 assembly failed:\n{log}");
    let insns: Vec<&str> = fz
        .lines()
        .filter_map(|l| l.find('[').map(|i| l[i..].trim()))
        .collect();
    let rb_of = |l: &str| l.split(":R").nth(1).and_then(|s| s.chars().next()).unwrap();
    let wb_of = |l: &str| l.split(":W").nth(1).and_then(|s| s.chars().next()).unwrap();
    let stall_of = |l: &str| l.split(":S").nth(1).unwrap()[..2].parse::<u32>().unwrap();

    // (a) SYNCS.PHASECHK :R stays off SB0 when UTCCP/UTCOMMA/UTCBAR occupy SB0,
    //     so UIADD3 UR12 (waiting UTCOMMA's R0) does NOT drain SYNCS.PHASECHK :R!
    let si = insns.iter().position(|l| l.contains("SYNCS.PHASECHK.TRANS64.TRYWAIT P2")).unwrap();
    let sr = rb_of(insns[si]);
    assert!(
        sr.is_ascii_digit() && sr != '0',
        "BUG-6a: SYNCS.PHASECHK :R must stay off SB0 when UTCCP/UTCOMMA/UTCBAR occupy SB0, got R{sr}:\n{fz}"
    );
    let ui12 = insns.iter().copied().find(|l| l.contains("UIADD3 UR12")).unwrap();
    assert!(
        !ui12.split(':').next().unwrap().contains(sr),
        "BUG-6a: UIADD3 UR12 must NOT drain prefetched SYNCS.PHASECHK R{sr}:\n{ui12}\n{fz}"
    );

    // (b) @!UPT UIADD3 URZ pads ahead of UTCBAR must NOT absorb S11/S12 (stay <= S02),
    //     keeping the stall on preceding R2UR / UIADD3 producers!
    let pads: Vec<usize> = insns
        .iter()
        .enumerate()
        .filter(|(_, l)| l.contains("@!UPT UIADD3"))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(pads.len(), 2, "expected 2 @!UPT pads:\n{fz}");
    for pi in pads {
        assert!(
            stall_of(insns[pi]) <= 2,
            "BUG-6b: @!UPT pad must not absorb S11/S12 (got S{:02}):\n{}\n{fz}",
            stall_of(insns[pi]),
            insns[pi]
        );
        assert!(
            stall_of(insns[pi - 1]) >= 8,
            "BUG-6b: preceding producer must carry stall (got S{:02}):\n{}\n{fz}",
            stall_of(insns[pi - 1]),
            insns[pi - 1]
        );
    }

    // (c) NANOSLEEP.SYNCS in 4-insn spin loop must NOT carry stale outer B0 when TRYWAIT W != 0!
    let ni = insns.iter().position(|l| l.contains("NANOSLEEP.SYNCS")).unwrap();
    let tw_wb = wb_of(insns[ni - 1]);
    assert!(tw_wb.is_ascii_digit() && tw_wb != '0', "expected TRYWAIT W != 0:\n{fz}");
    let n_wait = insns[ni].split(':').next().unwrap();
    assert!(
        n_wait.contains(tw_wb) && !n_wait.contains('0'),
        "BUG-6c: spin-loop NANOSLEEP.SYNCS must wait TRYWAIT W{tw_wb} only (no stale outer B0):\n{}\n{fz}",
        insns[ni]
    );

    assert!(log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "{log}");
    assert!(
        log.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log}"
    );
}

#[test]
fn sm103a_f3_cold_prologue_ldcu_ldg_w_early_requires_unguarded() {
    let mode_a_haz = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_VERIFY", "1"),
        ("CUBIT_VERIFY_FLOW", "1"),
        ("CUBIT_DEP_VERIFY", "1"),
        ("CUBIT_HAZ", "1"),
    ];

    // 1. F3 repro (f3c_prologue_ldcu_known_false_guard): @!P0 MOV sits right before L_loop;
    //    w_early MUST skip guarded @!P0 MOV and place the wait on unguarded MOV R3, 0x1!
    let k_f3c = "\
.entry sm103a_f3c_prologue_ldcu_known_false_guard
    .reg R0-R31
    .param ptr out
    MOV R2, 0x1 ;
    ISETP.NE.U32.AND P0, PT, R2, RZ, PT ;
    @!P0 BRA L_other ;
    LDCU UR11, c[0x0][0x390] ;
    MOV R3, 0x1 ;
    @!P0 MOV R4, 0x2 ;
L_loop:
    IADD3 R2, PT, PT, R2, -0x1, RZ ;
    ISETP.NE.U32.AND P1, PT, R2, RZ, PT ;
    @P1 BRA L_loop ;
    IADD3 R5, PT, PT, R3, UR11, RZ ;
L_other:
    EXIT ;
.endentry
";
    let (ok1, fz1, log1) = run_asm(ISA_SM103A, k_f3c, &mode_a_haz);
    assert!(ok1, "F3c assembly failed:\n{log1}");
    assert!(
        !log1.contains("HAZ RAW"),
        "F3c: cold prologue LDCU must produce 0 HAZ RAW (never park sole wait on guarded @!P0 MOV):\n{log1}\n{fz1}"
    );
    assert!(
        log1.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"),
        "F3c FLOW RAW:\n{log1}\n{fz1}"
    );
    let ins1: Vec<&str> = fz1.lines().filter_map(|l| l.find('[').map(|i| l[i..].trim())).collect();
    let ldcu1 = ins1.iter().copied().find(|l| l.contains("LDCU UR11")).unwrap();
    let wb1 = ldcu1.split(":W").nth(1).and_then(|s| s.chars().next()).unwrap();
    let g_mov = ins1.iter().copied().find(|l| l.contains("@!P0 MOV R4")).unwrap();
    assert!(
        !g_mov.split(':').next().unwrap().contains(wb1),
        "F3c: guarded @!P0 MOV R4 must NOT hold the sole wait for LDCU W{wb1}:\n{fz1}"
    );

    // 2. Cold prologue LDCU/LDG immediately followed by a guarded @!P0 BRA with NO unguarded
    //    waitable instruction before it: must NOT park sole wait onto @!P0 BRA!
    let k_f3_bra = "\
.entry sm103a_f3_prologue_ldg_before_guarded_bra
    .reg R0-R31
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    MOV R2, 0x1 ;
    MOV R6, 0x0 ;
    MOV R7, 0x0 ;
    ISETP.NE.U32.AND P0, PT, R2, RZ, PT ;
    LDG.E.CONSTANT R14, desc[UR6][R6.64] ;
    @!P0 BRA L_loop ;
L_loop:
    IADD3 R2, PT, PT, R2, -0x1, RZ ;
    ISETP.NE.U32.AND P1, PT, R2, RZ, PT ;
    @P1 BRA L_loop ;
    IADD3 R5, PT, PT, R14, R2, RZ ;
    EXIT ;
.endentry
";
    let (ok2, fz2, log2) = run_asm(ISA_SM103A, k_f3_bra, &mode_a_haz);
    assert!(ok2, "F3 guarded-BRA assembly failed:\n{log2}");
    assert!(
        !log2.contains("HAZ RAW"),
        "F3 guarded-BRA: cold prologue LDG must produce 0 HAZ RAW:\n{log2}\n{fz2}"
    );
    assert!(
        log2.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"),
        "F3 guarded-BRA FLOW RAW:\n{log2}\n{fz2}"
    );
}

#[test]
fn sm103a_f4_p04c_preserves_ool_side_entry_sb0_and_guarded_live_in() {
    let mode_a_haz = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_VERIFY", "1"),
        ("CUBIT_VERIFY_FLOW", "1"),
        ("CUBIT_DEP_VERIFY", "1"),
        ("CUBIT_HAZ", "1"),
    ];

    // 1. F4a repro (f4a_ool_side_entry): out-of-line L_ool arms sb0 (W5) and jumps into
    //    L_join inside (last_ld+1)..clr_end of an 8x LDL.LU burst. P0-4c MUST NOT strip B5!
    let k_f4a = "\
.entry sm103a_f4a_ool_side_entry
    .reg R0-R63
    .param ptr out
    MOV R1, 0x0 ;
    MOV R2, 0x1 ;
    MOV R40, 0x0 ;
    MOV R41, 0x0 ;
    MOV R42, 0x0 ;
    MOV R43, 0x0 ;
    MOV R44, 0x0 ;
    MOV R45, 0x0 ;
    MOV R46, 0x0 ;
    MOV R47, 0x0 ;
    MOV R55, 0x0 ;
    MOV R50, 0x0 ;
    ISETP.NE.U32.AND P0, PT, R2, RZ, PT ;
    @P0 BRA L_ool ;
    LDL.LU R40, [R1+0x10] ;
    LDL.LU R41, [R1+0x14] ;
    LDL.LU R42, [R1+0x18] ;
    LDL.LU R43, [R1+0x1c] ;
    LDL.LU R44, [R1+0x20] ;
    LDL.LU R45, [R1+0x24] ;
    LDL.LU R46, [R1+0x28] ;
    LDL.LU R47, [R1+0x2c] ;
    IADD3 R50, PT, PT, R50, R40, RZ ;
    IADD3 R50, PT, PT, R50, R41, RZ ;
    IADD3 R50, PT, PT, R50, R42, RZ ;
L_join:
    IADD3 R50, PT, PT, R50, R43, R55 ;
    IADD3 R50, PT, PT, R50, R44, RZ ;
    IADD3 R50, PT, PT, R50, R45, RZ ;
    IADD3 R50, PT, PT, R50, R46, RZ ;
    IADD3 R50, PT, PT, R50, R47, RZ ;
    EXIT ;
L_ool:
    LDL.LU R55, [R1+0x80] ;
    BRA L_join ;
.endentry
";
    let (ok1, fz1, log1) = run_asm(ISA_SM103A, k_f4a, &mode_a_haz);
    assert!(ok1, "F4a assembly failed:\n{log1}");
    assert!(
        log1.contains("CUBIT_VERIFY: 0 unprotected RAW, 0 broken WAR"),
        "F4a: UNPROTECTED RAW on out-of-line side-entry:\n{log1}\n{fz1}"
    );
    assert!(
        log1.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"),
        "F4a: FLOW RAW on out-of-line side-entry:\n{log1}\n{fz1}"
    );
    assert!(
        !log1.contains("HAZ RAW"),
        "F4a: HAZ RAW on out-of-line side-entry:\n{log1}\n{fz1}"
    );

    // 2. F4b repro: live-in LDL.LU R55 followed by ONLY a GUARDED waiter `@P0 IADD3 R54, R55`
    //    before an 8x LDL.LU burst, where R55 is read unconditionally BEFORE R40 (so bucket 0's
    //    wait on R40 cannot mask stripping B5 from the R55 reader!). sb_live_in() MUST require
    //    `!guarded[p]` so it sees R55's sb0 live-in and NEVER strips its wait!
    let k_f4b = "\
.entry sm103a_f4b_guarded_live_in_sb0
    .reg R0-R63
    .param ptr out
    MOV R1, 0x0 ;
    MOV R2, 0x1 ;
    MOV R50, 0x0 ;
    ISETP.NE.U32.AND P0, PT, R2, RZ, PT ;
    LDL.LU R55, [R1+0x80] ;
    @P0 IADD3 R54, PT, PT, R55, 0x1, RZ ;
    LDL.LU R40, [R1+0x10] ;
    LDL.LU R41, [R1+0x14] ;
    LDL.LU R42, [R1+0x18] ;
    LDL.LU R43, [R1+0x1c] ;
    LDL.LU R44, [R1+0x20] ;
    LDL.LU R45, [R1+0x24] ;
    LDL.LU R46, [R1+0x28] ;
    LDL.LU R47, [R1+0x2c] ;
    IADD3 R50, PT, PT, R50, R55, RZ ;
    IADD3 R50, PT, PT, R50, R40, RZ ;
    IADD3 R50, PT, PT, R50, R41, RZ ;
    IADD3 R50, PT, PT, R50, R42, RZ ;
    IADD3 R50, PT, PT, R50, R43, RZ ;
    IADD3 R50, PT, PT, R50, R44, RZ ;
    IADD3 R50, PT, PT, R50, R45, RZ ;
    IADD3 R50, PT, PT, R50, R46, RZ ;
    IADD3 R50, PT, PT, R50, R47, RZ ;
    EXIT ;
.endentry
";
    let (ok2, fz2, log2) = run_asm(ISA_SM103A, k_f4b, &mode_a_haz);
    assert!(ok2, "F4b assembly failed:\n{log2}");
    assert!(
        log2.contains("CUBIT_VERIFY: 0 unprotected RAW, 0 broken WAR"),
        "F4b: UNPROTECTED RAW on guarded live-in:\n{log2}\n{fz2}"
    );
    assert!(
        log2.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"),
        "F4b: FLOW RAW on guarded live-in:\n{log2}\n{fz2}"
    );
    assert!(
        !log2.contains("HAZ RAW"),
        "F4b: HAZ RAW on guarded live-in:\n{log2}\n{fz2}"
    );
}

#[test]
fn sm103a_reg1_gap3_backedge_p04e_prologue_ldg_and_spin_nanosleep_beside() {
    let mode_a = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_VERIFY", "1"),
        ("CUBIT_VERIFY_FLOW", "1"),
        ("CUBIT_DEP_VERIFY", "1"),
        ("CUBIT_HAZ", "1"),
    ];

    // 1. REG-1 (bf16_gemm / fp8_gemm MMA inner loop + cold prologue LDGs):
    //    - Two cold non-loop prologue LDG.E.CONSTANTs consumed after the MMA loop MUST drain in
    //      the prologue (freeing SB4/SB5 across the loop!).
    //    - Inside L_mma, a loop-carried backedge prefetch `@P0 SYNCS.PHASECHK P1, [UR18], R0`
    //      whose sole waiter `@!P1 BRA L_spin` sits BEFORE it (across the backedge!) MUST NOT be
    //      cut by `UTCHMMA` #1's 1-insn `rb` (waiter `UPLOP3.LUT UP4`)!
    let k_reg1 = "\
.entry sm103a_reg1_backedge_syncs_and_prologue_ldg
    .reg R0-R47
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    MOV R0, 0x0 ;
    MOV R2, 0x4 ;
    MOV R3, 0x0 ;
    MOV R4, 0x0 ;
    MOV R5, 0x0 ;
    MOV R6, 0x0 ;
    MOV R7, 0x0 ;
    UMOV UR10, 0x0 ;
    UMOV UR11, 0x0 ;
    UMOV UR12, 0x0 ;
    UMOV UR16, 0x0 ;
    UMOV UR18, 0x0 ;
    UMOV UR20, 0x0 ;
    UMOV UR22, 0x0 ;
    UMOV UR30, 0x0 ;
    UMOV UR32, 0x0 ;
    UMOV UR34, 0x0 ;
    UMOV UR36, 0x0 ;
    LDG.E.CONSTANT R20, desc[UR6][R4.64] ;
    LDG.E.CONSTANT R22, desc[UR6][R6.64+0x100] ;
    MOV R8, 0x1 ;
    ISETP.NE.U32.AND P0, PT, R2, RZ, PT ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P1, [UR18], R0 ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P2, [UR20], R3 ;
    FENCE.VIEW.ASYNC.S ;
L_mma:
    @!P1 BRA L_spin ;
L_resume:
    @P0 SYNCS.PHASECHK.TRANS64.TRYWAIT P1, [UR18], R0 ;
    FADD R9, R8, R8 ;
    FADD R9, R9, R8 ;
    UTCHMMA gdesc[UR30], gdesc[UR32], tmem[UR12], tmem[UR10], idesc[UR11], UP4 ;
    UPLOP3.LUT UP4, UPT, UPT, UPT, UPT, 0x80, 0x8 ;
    UTCHMMA gdesc[UR30], gdesc[UR32], tmem[UR12], tmem[UR10], idesc[UR11], UP4 ;
    UTCHMMA gdesc[UR30], gdesc[UR32], tmem[UR12], tmem[UR10], idesc[UR11], UP4 ;
    UTCHMMA gdesc[UR30], gdesc[UR32], tmem[UR12], tmem[UR10], idesc[UR11], UP4 ;
    UTCBAR [UR22], URZ ;
    IADD3 R2, PT, PT, R2, -0x1, RZ ;
    ISETP.NE.U32.AND P0, PT, R2, RZ, PT ;
    @P0 BRA L_mma ;
    @!P2 BRA L_after ;
    IADD3 R10, PT, PT, R20, R22, R9 ;
    BRA L_after ;
L_spin:
    SYNCS.PHASECHK.TRANS64.TRYWAIT P1, [UR18], R0 ;
    @!P1 NANOSLEEP.SYNCS 0x989680 ;
    @!P1 SYNCS.PHASECHK.TRANS64 P1, [UR18], R0 ;
    @!P1 BRA L_spin ;
    BRA L_resume ;
L_after:
    EXIT ;
.endentry
";
    let (ok, fz, log) = run_asm(ISA_SM103A, k_reg1, &mode_a);
    assert!(ok, "REG-1 assembly failed:\n{log}");
    let insns: Vec<&str> = fz.lines().filter_map(|l| l.find('[').map(|i| l[i..].trim())).collect();
    let wb_of = |l: &str| l.split(":W").nth(1).and_then(|s| s.chars().next()).unwrap();
    let loop_top = insns.iter().position(|l| l.contains("@!P1 BRA L_")).expect("L_mma top");
    // (a) Both cold prologue LDG.E.CONSTANTs MUST drain before L_mma!
    for reg in ["LDG.E.CONSTANT R20", "LDG.E.CONSTANT R22"] {
        let li = insns.iter().position(|l| l.contains(reg)).expect(reg);
        let wb = wb_of(insns[li]);
        assert!(wb.is_ascii_digit());
        let drained = insns[(li + 1)..loop_top]
            .iter()
            .any(|l| l.split(':').next().unwrap().contains(wb));
        assert!(
            drained,
            "REG-1/GAP-3: cold prologue {reg} (W{wb}) MUST drain before entering L_mma:\n{fz}"
        );
    }
    // (b) Backedge-carried `@P0 SYNCS.PHASECHK` W MUST NOT be cut by `UPLOP3.LUT UP4`!
    let si = insns.iter().position(|l| l.contains("@P0 SYNCS.PHASECHK")).expect("prefetch SYNCS");
    let swb = wb_of(insns[si]);
    assert!(swb.is_ascii_digit(), "prefetch SYNCS must arm :W:\n{fz}");
    let uplop = insns.iter().copied().find(|l| l.contains("UPLOP3.LUT UP4")).expect("UPLOP3");
    assert!(
        !uplop.split(':').next().unwrap().contains(swb),
        "REG-1: UPLOP3.LUT UP4 (UTCHMMA #1 rb waiter) MUST NOT drain backedge-carried @P0 SYNCS W{swb}!\n{uplop}\n{fz}"
    );
    // (c) Also verify backedge cuts_assigned_p04e when all other SBs are busy (no prologue LDG escape):
    let k_backedge_sat = "\
.entry sm103a_reg1_backedge_saturated
    .reg R0-R47
    .param ptr out
    MOV R0, 0x0 ;
    MOV R2, 0x4 ;
    MOV R3, 0x0 ;
    MOV R4, 0x0 ;
    MOV R5, 0x0 ;
    MOV R8, 0x1 ;
    UMOV UR10, 0x0 ;
    UMOV UR11, 0x0 ;
    UMOV UR12, 0x0 ;
    UMOV UR18, 0x0 ;
    UMOV UR20, 0x0 ;
    UMOV UR22, 0x0 ;
    UMOV UR24, 0x0 ;
    UMOV UR30, 0x0 ;
    UMOV UR32, 0x0 ;
    LDGDEPBAR ;
    ISETP.NE.U32.AND P0, PT, R2, RZ, PT ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P1, [UR18], R0 ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P2, [UR20], R3 ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P3, [UR22], R4 ;
    SYNCS.PHASECHK.TRANS64.TRYWAIT P4, [UR24], R5 ;
    FENCE.VIEW.ASYNC.S ;
L_mma:
    @!P1 BRA L_after ;
    @P0 SYNCS.PHASECHK.TRANS64.TRYWAIT P1, [UR18], R0 ;
    FADD R9, R8, R8 ;
    UTCHMMA gdesc[UR30], gdesc[UR32], tmem[UR12], tmem[UR10], idesc[UR11], UP4 ;
    UPLOP3.LUT UP4, UPT, UPT, UPT, UPT, 0x80, 0x8 ;
    UTCHMMA gdesc[UR30], gdesc[UR32], tmem[UR12], tmem[UR10], idesc[UR11], UP4 ;
    IADD3 R2, PT, PT, R2, -0x1, RZ ;
    ISETP.NE.U32.AND P0, PT, R2, RZ, PT ;
    @P0 BRA L_mma ;
L_after:
    @!P2 BRA L_exit ;
    @!P3 BRA L_exit ;
    @!P4 BRA L_exit ;
    IADD3 R10, PT, PT, R9, R8, RZ ;
L_exit:
    EXIT ;
.endentry
";
    let (ok_s, fz_s, log_s) = run_asm(ISA_SM103A, k_backedge_sat, &mode_a);
    assert!(ok_s, "REG-1 saturated backedge assembly failed:\n{log_s}");
    let ins_s: Vec<&str> = fz_s.lines().filter_map(|l| l.find('[').map(|i| l[i..].trim())).collect();
    let si_s = ins_s.iter().position(|l| l.contains("@P0 SYNCS.PHASECHK")).unwrap();
    let swb_s = wb_of(ins_s[si_s]);
    let uplop_s = ins_s.iter().copied().find(|l| l.contains("UPLOP3.LUT UP4")).unwrap();
    assert!(
        !uplop_s.split(':').next().unwrap().contains(swb_s),
        "REG-1 saturated: UPLOP3.LUT UP4 MUST NOT cut backedge-carried @P0 SYNCS W{swb_s}!\n{uplop_s}\n{fz_s}"
    );
    // (d) Spin-loop NANOSLEEP.SYNCS must NOT carry stale outer B0 (even after sb_apart::armed_beside!).
    let ni = insns.iter().position(|l| l.contains("NANOSLEEP.SYNCS")).unwrap();
    let tw_wb = wb_of(insns[ni - 1]);
    assert!(tw_wb.is_ascii_digit() && tw_wb != '0', "expected TRYWAIT W != 0:\n{fz}");
    assert!(
        !insns[ni].split(':').next().unwrap().contains('0'),
        "GAP-3: spin-loop NANOSLEEP must NOT carry stale outer B0:\n{}\n{fz}",
        insns[ni]
    );
    assert!(log.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "{log}");
    assert!(!log.contains("HAZ RAW"), "{log}");
}

#[test]
fn sm103a_gap2_ldtm_split_umov_bradiv_s03_stg_preheader_and_kda_sts_ldc() {
    let mode_a = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_VERIFY", "1"),
        ("CUBIT_VERIFY_FLOW", "1"),
        ("CUBIT_DEP_VERIFY", "1"),
        ("CUBIT_HAZ", "1"),
    ];

    // (a) q11 LDTM.x32 un-merging: two LDTM.x32 whose first consumers are separated by 16 STG.Es
    //     MUST NOT merge into one wb (first STG.E R36 must not drain LDTM.x32 R4 early!).
    let mut k_ldtm = String::from(
        ".entry sm103a_gap2_ldtm_split\n    .reg R0-R71\n    .param ptr out\n    LDCU.64 UR6, c[0x0][0x358] ;\n    UMOV UR4, 0x0 ;\n    MOV R68, 0x0 ;\n    MOV R69, 0x0 ;\n    LDTM.x32 R36, tmem[UR4] ;\n    NOP ;\n    LDTM.x32 R4, tmem[UR4+0x20] ;\n",
    );
    for idx in 0..16 {
        k_ldtm.push_str(&format!(
            "    STG.E desc[UR6][R68.64+{:#x}], R{} ;\n",
            idx * 4,
            36 + idx
        ));
    }
    for idx in 0..8 {
        k_ldtm.push_str(&format!(
            "    STG.E desc[UR6][R68.64+{:#x}], R{} ;\n",
            0x80 + idx * 4,
            4 + idx
        ));
    }
    k_ldtm.push_str("    EXIT ;\n.endentry\n");
    let (ok_l, fz_l, log_l) = run_asm(ISA_SM103A, &k_ldtm, &mode_a);
    assert!(ok_l, "GAP-2a LDTM assembly failed:\n{log_l}");
    let ins_l: Vec<&str> = fz_l.lines().filter_map(|l| l.find('[').map(|i| l[i..].trim())).collect();
    let wb_of = |l: &str| l.split(":W").nth(1).and_then(|s| s.chars().next()).unwrap();
    let rb_of = |l: &str| l.split(":R").nth(1).and_then(|s| s.chars().next()).unwrap();
    let l1 = ins_l.iter().copied().find(|l| l.contains("LDTM.x32 R36")).unwrap();
    let l2 = ins_l.iter().copied().find(|l| l.contains("LDTM.x32 R4")).unwrap();
    let w1 = wb_of(l1);
    let w2 = wb_of(l2);
    assert!(
        w1.is_ascii_digit() && w2.is_ascii_digit() && w1 != w2,
        "GAP-2a: two LDTM.x32 with separated consumers (R36 vs R4 16 insns later) MUST use distinct W barriers (got W{w1} & W{w2}):\n{fz_l}"
    );
    let stg_r36 = ins_l.iter().copied().find(|l| l.contains(", R36 ;")).unwrap();
    let stg_r4 = ins_l.iter().copied().find(|l| l.contains(", R4 ;")).unwrap();
    assert!(
        !stg_r36.split(':').next().unwrap().contains(w2),
        "GAP-2a: STG.E R36 must NOT drain LDTM R4 W{w2} early:\n{stg_r36}\n{fz_l}"
    );
    assert!(
        l2.split(':').next().unwrap().contains(w1) || stg_r36.split(':').next().unwrap().contains(w1),
        "GAP-2a: LDTM R36 W{w1} must be waited by LDTM R4 or STG.E R36:\n{fz_l}"
    );
    assert!(
        stg_r4.split(':').next().unwrap().contains(w2),
        "GAP-2a: STG.E R4 must wait LDTM R4 W{w2}:\n{stg_r4}\n{fz_l}"
    );

    // (b) UMOV -> BRA.DIV = 3 on sm_103a ONLY (ZERO change on sm_120!).
    let k_bradiv = "\
.entry gap2_umov_bradiv
    .reg R0-R15
    .param ptr out
    UMOV UR4, 0xffffffff ;
    BRA.DIV UR4, L_slow ;
    NOP ;
L_slow:
    EXIT ;
.endentry
";
    let (ok_b103, fz_b103, log_b103) = run_asm(ISA_SM103A, k_bradiv, &mode_a);
    assert!(ok_b103, "GAP-2b sm_103a BRA.DIV assembly failed:\n{log_b103}");
    let umov_103 = fz_b103.lines().find(|l| l.contains("UMOV UR4, 0xffffffff")).unwrap();
    assert!(
        umov_103.contains(":S03]"),
        "GAP-2b: sm_103a UMOV -> BRA.DIV must be S03 (not S10):\n{umov_103}\n{fz_b103}"
    );
    assert!(
        log_b103.contains("DEP_VERIFY 0 below a table cell, 0 waits closer than the arming distance to their barrier's setter, 0 below a resource spacing, 0 below a default"),
        "{log_b103}"
    );
    let (ok_b120, fz_b120, log_b120) = run_asm(
        ISA_SM120,
        k_bradiv,
        &[
            ("CUBIT_SYNC_CLASSES", "1"),
            ("CUBIT_SCHED2", "1"),
            ("CUBIT_SCHED2_LAT", "sm120"),
            ("CUBIT_SCHED2_MEMSTALL", "table"),
            ("CUBIT_SCHED2_LOWER", "1"),
            ("CUBIT_WAIT_POLICY", "1"),
            ("CUBIT_DEP_VERIFY", "1"),
        ],
    );
    assert!(ok_b120, "GAP-2b sm_120 BRA.DIV assembly failed:\n{log_b120}");
    let umov_120 = fz_b120.lines().find(|l| l.contains("UMOV UR4, 0xffffffff")).unwrap();
    let s120: u32 = umov_120.split(":S").nth(1).unwrap()[..2].parse().unwrap();
    assert_eq!(
        s120, 4,
        "GAP-2b: sm_120 UMOV -> BRA.DIV must remain untouched at S04 (sm_120 uniform default), got S{s120:02}:\n{fz_b120}"
    );

    // (c1) q11 consumer STG.E R0 must drain at pre-header before producer K-loop (NOT spray
    //      spurious B0 waits across BSSY/BSYNC/YIELD inside the inner K-loop!).
    let mut k_leak = String::from(
        ".entry sm103a_gap2_stg_no_kloop_leak\n    .reg R0-R71\n    .param ptr out\n    LDCU.64 UR6, c[0x0][0x358] ;\n    MOV R56, 0x0 ;\n    MOV R57, 0x0 ;\n    MOV R62, 0x0 ;\n    MOV R68, 0x0 ;\n    MOV R69, 0x0 ;\n    MOV R60, 0x4 ;\n    MOV R61, 0x4 ;\nL_outer:\n",
    );
    for _ in 0..38 {
        k_leak.push_str("    IADD3 R50, PT, PT, R50, 0x1, RZ ;\n");
    }
    k_leak.push_str(
        "    IMAD.MOV.U32 R54, RZ, RZ, R50 ;\nL_kloop:\n    YIELD ;\n    BSSY B1, L_after_sync ;\n    ISETP.NE.U32.AND P0, PT, R60, RZ, PT ;\n    @!P0 BRA L_bsync ;\n    IADD3 R51, PT, PT, R51, 0x1, RZ ;\nL_bsync:\n    BSYNC B1 ;\nL_after_sync:\n    LDG.E.128 R28, desc[UR6][R56.64+0x0] ;\n    LDG.E.128 R32, desc[UR6][R56.64+0x200] ;\n    STS.128 [R62+0x0], R28 ;\n    STS.128 [R62+0x200], R32 ;\n    IADD3 R60, PT, PT, R60, -0x1, RZ ;\n    ISETP.NE.U32.AND P0, PT, R60, RZ, PT ;\n    @P0 BRA L_kloop ;\nL_cons:\n",
    );
    for idx in 0..8 {
        k_leak.push_str(&format!(
            "    STG.E desc[UR6][R68.64+{:#x}], R{} ;\n",
            idx * 4,
            28 + idx
        ));
    }
    k_leak.push_str(
        "    IADD3 R61, PT, PT, R61, -0x1, RZ ;\n    ISETP.NE.U32.AND P1, PT, R61, RZ, PT ;\n    @P1 BRA L_outer ;\n    EXIT ;\n.endentry\n",
    );
    let (ok_c, fz_c, log_c) = run_asm(ISA_SM103A, &k_leak, &mode_a);
    assert!(ok_c, "GAP-2c1 STG pre-header assembly failed:\n{log_c}");
    let ins_c: Vec<&str> = fz_c.lines().filter_map(|l| l.find('[').map(|i| l[i..].trim())).collect();
    for op_pat in ["YIELD ;", "BSSY B1", "BSYNC B1"] {
        let line = ins_c.iter().copied().find(|l| l.contains(op_pat)).expect(op_pat);
        assert!(
            !line.split(':').next().unwrap().contains('0'),
            "GAP-2c1: consumer STG.E must NOT leak spurious B0 onto `{op_pat}` inside producer K-loop:\n{line}\n{fz_c}"
        );
    }
    assert!(log_c.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "{log_c}");

    // (c2) kda: 3x short forward-WAR STS.128 -> wave-2 LDG must not collapse all 3 onto R0 when
    //      free SBs exist, AND 4x differently-guarded @!Px LDC must use distinct :W barriers!
    let k_kda = "\
.entry sm103a_gap2_kda_sts_and_ldc
    .reg R0-R63
    .param ptr out
    LDCU.64 UR6, c[0x0][0x358] ;
    MOV R45, 0x0 ;
    MOV R50, 0x0 ;
    MOV R51, 0x0 ;
    MOV R2, 0x1 ;
    ISETP.NE.U32.AND P1, PT, R2, RZ, PT ;
    ISETP.NE.U32.AND P2, PT, R2, 0x2, PT ;
    ISETP.NE.U32.AND P3, PT, R2, 0x3, PT ;
    ISETP.NE.U32.AND P4, PT, R2, 0x4, PT ;
    LDG.E.EF.128 R12, desc[UR6][R50.64+0x0] ;
    LDG.E.EF.128 R16, desc[UR6][R50.64+0x200] ;
    LDG.E.EF.128 R20, desc[UR6][R50.64+0x400] ;
    STS.128 [R45+0x0], R12 ;
    STS.128 [R45+0x200], R16 ;
    STS.128 [R45+0x400], R20 ;
    LDG.E.EF.128 R12, desc[UR6][R50.64+0x600] ;
    LDG.E.EF.128 R16, desc[UR6][R50.64+0x800] ;
    LDG.E.EF.128 R20, desc[UR6][R50.64+0xa00] ;
    STS.128 [R45+0x600], R12 ;
    STS.128 [R45+0x800], R16 ;
    STS.128 [R45+0xa00], R20 ;
    @!P3 LDC R23, c[0x0][0x3bc] ;
    IADD3 R30, PT, PT, R30, 0x1, RZ ;
    @!P1 LDC R21, c[0x0][0x3bc] ;
    IADD3 R30, PT, PT, R30, 0x1, RZ ;
    @!P2 LDC R14, c[0x0][0x3bc] ;
    IADD3 R30, PT, PT, R30, 0x1, RZ ;
    @!P4 LDC R18, c[0x0][0x3bc] ;
    IADD3 R30, PT, PT, R30, 0x1, RZ ;
    @!P1 FMUL R4, R4, R21 ;
    @!P2 FMUL R5, R5, R14 ;
    @!P3 FMUL R6, R6, R23 ;
    @!P4 FMUL R7, R7, R18 ;
    EXIT ;
.endentry
";
    let (ok_k, fz_k, log_k) = run_asm(ISA_SM103A, k_kda, &mode_a);
    assert!(ok_k, "GAP-2c2 kda assembly failed:\n{log_k}");
    let ins_k: Vec<&str> = fz_k.lines().filter_map(|l| l.find('[').map(|i| l[i..].trim())).collect();
    let sts_first3: Vec<char> = ins_k
        .iter()
        .filter(|l| l.contains("STS.128 [R45]") || l.contains("STS.128 [R45+0x200]") || l.contains("STS.128 [R45+0x400]"))
        .map(|l| rb_of(l))
        .collect();
    assert_eq!(sts_first3.len(), 3, "expected 3 wave-1 STS.128:\n{fz_k}");
    let sts_uniq: std::collections::HashSet<char> = sts_first3.iter().copied().collect();
    assert!(
        sts_uniq.len() >= 2 && sts_uniq.iter().all(|c| c.is_ascii_digit()),
        "GAP-2c2: wave-1 short forward-WAR STS.128 must not collapse all 3 onto one R barrier, got {sts_first3:?}:\n{fz_k}"
    );
    let ldc_wbs: std::collections::HashSet<char> = ins_k
        .iter()
        .filter(|l| l.contains("LDC R"))
        .map(|l| wb_of(l))
        .collect();
    assert_eq!(
        ldc_wbs.len(),
        4,
        "GAP-2c2: 4x differently-guarded @!Px LDC must get 4 distinct W barriers (not collapse onto W1), got {ldc_wbs:?}:\n{fz_k}"
    );
    assert!(log_k.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "{log_k}");
}

#[test]
fn sm103a_gap4_premerged_ldl_burst_splits_0_2_5_11_l() {
    let mode_a = [
        ("CUBIT_SYNC_CLASSES", "1"),
        ("CUBIT_SCHED2", "1"),
        ("CUBIT_SCHED2_LAT", "sm103a"),
        ("CUBIT_SCHED2_MEMSTALL", "table"),
        ("CUBIT_SCHED2_LOWER", "1"),
        ("CUBIT_WAIT_POLICY", "1"),
        ("CUBIT_VERIFY", "1"),
        ("CUBIT_VERIFY_FLOW", "1"),
        ("CUBIT_DEP_VERIFY", "1"),
        ("CUBIT_HAZ", "1"),
    ];

    // 1. mla_fwd_bf16 exact shape: 31x pre-merged same-line LDL.LU with 60-insn gap before
    //    consumers and > 160 insns to last consumer! Must split across 4 SBs as [2, 3, 6, 20]!
    let mut k_mla = String::from(
        ".entry sm103a_gap4_mla_31_ldl\n    .reg R0-R71\n    .param ptr out\n    MOV R1, 0x0 ;\n    MOV R60, 0x0 ;\n    MOV R61, 0x1 ;\n    LDGDEPBAR ;\n",
    );
    for idx in 0..31 {
        k_mla.push_str(&format!("    LDL.LU R{}, [R1+{:#x}] ;\n", 10 + idx, idx * 4));
    }
    for _ in 0..60 {
        k_mla.push_str("    IADD3 R61, PT, PT, R61, 0x1, RZ ;\n");
    }
    for idx in 0..31 {
        k_mla.push_str(&format!("    IADD3 R60, PT, PT, R60, R{}, RZ ;\n", 10 + idx));
        for _ in 0..4 {
            k_mla.push_str("    IADD3 R61, PT, PT, R61, 0x1, RZ ;\n");
        }
    }
    k_mla.push_str("    EXIT ;\n.endentry\n");
    let (ok1, fz1, log1) = run_asm(ISA_SM103A, &k_mla, &mode_a);
    assert!(ok1, "GAP-4 mla 31x LDL assembly failed:\n{log1}");
    let ins1: Vec<&str> = fz1.lines().filter_map(|l| l.find('[').map(|i| l[i..].trim())).collect();
    let wb_of = |l: &str| l.split(":W").nth(1).and_then(|s| s.chars().next()).unwrap();
    let mut runs1: Vec<(char, usize)> = Vec::new();
    for l in ins1.iter().filter(|l| l.contains("LDL.LU R")) {
        let w = wb_of(l);
        if let Some(last) = runs1.last_mut().filter(|(c, _)| *c == w) {
            last.1 += 1;
        } else {
            runs1.push((w, 1));
        }
    }
    let lens1: Vec<usize> = runs1.iter().map(|&(_, c)| c).collect();
    assert!(
        lens1.len() >= 4
            && lens1[0] == 2
            && lens1[1] == 3
            && lens1[2] == 6
            && lens1.iter().sum::<usize>() == 31,
        "GAP-4: 31x pre-merged LDL.LU burst must split across >= 4 SBs starting [2,3,6,...], got {runs1:?}:\n{fz1}"
    );
    assert!(log1.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "{log1}");
    assert!(!log1.contains("HAZ RAW"), "{log1}");

    // 2. fmha_fwd_fp8 exact shape: 6x STL (R1/R2 ping-pong) immediately before 22x same-line
    //    LDL.LU (whose loads #0/#1 overwrite STL regs -> B1/B2 inside burst!), followed by
    //    consumers and another LDL burst right after consumer #0. Must split into [2, 3, 6, 11]!
    let mut k_fp8 = String::from(
        ".entry sm103a_gap4_fp8_22_ldl\n    .reg R0-R71\n    .param ptr out\n    MOV R1, 0x0 ;\n    MOV R60, 0x0 ;\n    LDGDEPBAR ;\n",
    );
    for idx in 0..6 {
        k_fp8.push_str(&format!("    STL [R1+{:#x}], R{} ;\n", 0x68 + idx * 4, 36 + idx));
    }
    for idx in 0..22 {
        let dst = if idx < 6 { 36 + idx } else { 10 + (idx - 6) };
        k_fp8.push_str(&format!("    LDL.LU R{}, [R1+{:#x}] ;\n", dst, 0x10 + idx * 4));
    }
    for idx in 0..22 {
        let src = if idx < 6 { 36 + idx } else { 10 + (idx - 6) };
        k_fp8.push_str(&format!("    IADD3 R60, PT, PT, R60, R{}, RZ ;\n", src));
        if idx == 0 {
            k_fp8.push_str("    LDL.LU R55, [R1+0x7c] ;\n");
        }
    }
    k_fp8.push_str("    IADD3 R60, PT, PT, R60, R55, RZ ;\n    EXIT ;\n.endentry\n");
    let (ok2, fz2, log2) = run_asm(ISA_SM103A, &k_fp8, &mode_a);
    assert!(ok2, "GAP-4 fp8 22x LDL assembly failed:\n{log2}");
    let ins2: Vec<&str> = fz2.lines().filter_map(|l| l.find('[').map(|i| l[i..].trim())).collect();
    let mut runs2: Vec<(char, usize)> = Vec::new();
    for l in ins2.iter().filter(|l| l.contains("LDL.LU R") && !l.contains("R55")) {
        let w = wb_of(l);
        if let Some(last) = runs2.last_mut().filter(|(c, _)| *c == w) {
            last.1 += 1;
        } else {
            runs2.push((w, 1));
        }
    }
    let lens2: Vec<usize> = runs2.iter().map(|&(_, c)| c).collect();
    assert!(
        lens2.len() >= 4 && lens2[0] == 2 && lens2[1] == 3 && lens2.iter().sum::<usize>() == 22,
        "GAP-4: 22x LDL.LU burst (behind STL R1/R2) must split across >= 4 SBs starting [2,3,...], got {runs2:?}:\n{fz2}"
    );
    assert!(log2.contains("CUBIT_VERIFY_FLOW: 0 unprotected RAW, 0 broken WAR"), "{log2}");
    assert!(!log2.contains("HAZ RAW"), "{log2}");
}
